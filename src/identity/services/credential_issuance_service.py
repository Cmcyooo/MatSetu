"""
ChainVote Identity Realm - Anonymous Credential Issuance Service (Phase 3B)
===========================================================================

Implements the Phase 3B Credential Issuer contract:

* RFC 9474 ``RSABSSA-SHA384-PSSZERO-Deterministic`` blind signing with a
  4096-bit RSA issuer key.
* One credential per ``(voter_id, election_id)`` enforced by an atomic
  ``BEGIN IMMEDIATE`` SQLite transaction plus a compound UNIQUE constraint.
* Safe idempotency: retransmitting the same blinded message returns the
  cached blind signature; a different blinded message returns a 409-style
  ``CREDENTIAL_ALREADY_ISSUED`` error.
* Eligibility validation via the locked Phase 2 ``EligibilityService``.
"""

from __future__ import annotations

import hashlib
import math
import threading
from typing import Tuple

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.common.exceptions import ChainVoteError, IneligibleVoterError, VoterNotFoundError
from src.common.security import utc_now
from src.crypto.rsabssa import (
    DEFAULT_KEY_SIZE,
    InvalidInputError,
    blind_sign,
    generate_issuer_keypair,
    public_key_fingerprint,
)
from src.identity.models.credential_issuance import CredentialIssuanceModel
from src.identity.models.voter import VoterModel
from src.identity.repositories.voter_repo import VoterRepository
from src.identity.services.eligibility_service import EligibilityService


class CredentialAlreadyIssuedError(ChainVoteError):
    """A credential has already been issued to this voter for this election."""

    def __init__(self, message: str = "A credential has already been issued for this election."):
        super().__init__(
            message=message,
            code="CREDENTIAL_ALREADY_ISSUED",
            status_code=409,
        )


class InvalidBlindedMessageError(ChainVoteError):
    """The submitted blinded message is malformed or out of range."""

    def __init__(self, detail: str = "Malformed blinded message."):
        super().__init__(
            message=detail,
            code="INVALID_BLINDED_MESSAGE",
            status_code=400,
        )


class IssuerKeyManager:
    """
    In-process holder of the issuer RSA key pair.

    Prototype note: keys are generated lazily once per process and kept in
    memory. Production deployments must move key custody to an HSM and use
    a formal key ceremony.
    """

    def __init__(self, key_size: int = DEFAULT_KEY_SIZE):
        self._key_size = key_size
        self._lock = threading.Lock()
        self._private_key = None
        self._public_key = None
        self._fingerprint = None

    def _ensure_keys(self) -> None:
        if self._private_key is not None and self._public_key is not None:
            return
        with self._lock:
            if self._private_key is None or self._public_key is None:
                private_key, public_key = generate_issuer_keypair(self._key_size)
                self._private_key = private_key
                self._public_key = public_key

    @property
    def private_key(self):
        self._ensure_keys()
        return self._private_key

    @property
    def public_key(self):
        self._ensure_keys()
        return self._public_key

    @property
    def key_size(self) -> int:
        return self.public_key.key_size

    @property
    def fingerprint_sha256(self) -> str:
        if self._fingerprint is None:
            self._fingerprint = public_key_fingerprint(self.public_key)
        return self._fingerprint

    @property
    def key_id(self) -> str:
        return f"cv-issuer-{self.fingerprint_sha256[:16]}"


# Global issuer key manager shared by the credential issuance API.
default_issuer_key_manager = IssuerKeyManager()

# Serializes issuance across threads within this process. Cross-process
# safety is provided by the database UNIQUE(voter_id, election_id) constraint
# plus SQLite's BEGIN IMMEDIATE reserved lock.
_ISSUANCE_LOCK = threading.RLock()


class CredentialIssuanceService:
    """Orchestrates one-per-election blind credential issuance."""

    def __init__(self, db: Session, key_manager: IssuerKeyManager | None = None):
        self.db = db
        self.key_manager = key_manager or default_issuer_key_manager
        self.voter_repo = VoterRepository(db)
        self.eligibility_service = EligibilityService(db)

    def issue_credential(
        self,
        voter_id: str,
        election_id: str,
        constituency_code: str,
        blinded_message: bytes,
    ) -> Tuple[str, bool]:
        """
        Validate eligibility and return a blind signature over the blinded
        message.

        Args:
            voter_id: Authenticated voter's synthetic ID from the session.
            election_id: Election scope (UTF-8, <= 64 bytes).
            constituency_code: Requested constituency scope (<= 32 bytes);
                must match the voter's registered constituency.
            blinded_message: Fixed-width big-endian bytes of the blinded
                message representative (modulus length, 512 bytes for 4096).

        Returns:
            ``(blind_signature_hex, created)`` where ``created`` is False when
            an identical request was safely replayed and the cached signature
            was returned.

        Raises:
            VoterNotFoundError: Unknown voter.
            IneligibleVoterError: Voter fails eligibility or constituency check.
            InvalidBlindedMessageError: Malformed / out-of-range blinded message.
            CredentialAlreadyIssuedError: A different credential was already
                issued to this voter for this election.
        """
        clean_election = (election_id or "").strip()
        clean_constituency = (constituency_code or "").strip().upper()

        if not clean_election or len(clean_election.encode("utf-8")) > 64:
            raise InvalidBlindedMessageError("election_id must be 1..64 UTF-8 bytes.")
        if not clean_constituency or len(clean_constituency.encode("utf-8")) > 32:
            raise InvalidBlindedMessageError("constituency_code must be 1..32 UTF-8 bytes.")

        public_key = self.key_manager.public_key
        modulus = public_key.public_numbers().n
        modulus_len = (public_key.key_size + 7) // 8

        if not isinstance(blinded_message, (bytes, bytearray)):
            raise InvalidBlindedMessageError("blinded_message must be bytes.")
        blinded_message = bytes(blinded_message)
        if len(blinded_message) != modulus_len:
            raise InvalidBlindedMessageError(
                f"blinded_message must be exactly {modulus_len} bytes."
            )
        m_prime = int.from_bytes(blinded_message, "big")
        if not (1 < m_prime < modulus) or math.gcd(m_prime, modulus) != 1:
            raise InvalidBlindedMessageError(
                "blinded_message representative is out of range or not co-prime with modulus."
            )

        blinded_hash = hashlib.sha256(blinded_message).hexdigest()

        with _ISSUANCE_LOCK:
            # Ensure a clean transaction boundary before taking the SQLite
            # write lock (the auth dependency may have left a read txn open).
            self.db.rollback()
            if self.db.get_bind().dialect.name == "sqlite":
                self.db.execute(text("BEGIN IMMEDIATE"))

            try:
                voter = self.voter_repo.get_by_voter_id(voter_id)
                if not voter:
                    self.db.rollback()
                    raise VoterNotFoundError(f"Voter ID '{voter_id}' not found.")

                is_eligible, reason = self.eligibility_service.evaluate(voter)
                if not is_eligible:
                    self.db.rollback()
                    raise IneligibleVoterError(reason)

                if voter.constituency_code.strip().upper() != clean_constituency:
                    self.db.rollback()
                    raise IneligibleVoterError(
                        "Requested constituency does not match voter registration."
                    )

                existing = (
                    self.db.query(CredentialIssuanceModel)
                    .filter_by(voter_id=voter_id, election_id=clean_election)
                    .first()
                )
                if existing is not None:
                    same_blinded = existing.blinded_token_hash == blinded_hash
                    cached_signature = existing.blind_signature
                    self.db.rollback()
                    if same_blinded:
                        return cached_signature, False
                    raise CredentialAlreadyIssuedError()

                try:
                    s_prime = blind_sign(m_prime, self.key_manager.private_key)
                except InvalidInputError as exc:
                    self.db.rollback()
                    raise InvalidBlindedMessageError(str(exc)) from exc

                signature_hex = s_prime.to_bytes(modulus_len, "big").hex()

                record = CredentialIssuanceModel(
                    voter_id=voter_id,
                    election_id=clean_election,
                    constituency_code=clean_constituency,
                    blinded_token_hash=blinded_hash,
                    blind_signature=signature_hex,
                    status="ISSUED",
                    issued_at=utc_now(),
                )
                self.db.add(record)
                try:
                    self.db.commit()
                except IntegrityError:
                    # Concurrent writer won the UNIQUE(voter_id, election_id) race.
                    self.db.rollback()
                    existing = (
                        self.db.query(CredentialIssuanceModel)
                        .filter_by(voter_id=voter_id, election_id=clean_election)
                        .first()
                    )
                    if existing is not None and existing.blinded_token_hash == blinded_hash:
                        cached_signature = existing.blind_signature
                        self.db.rollback()
                        return cached_signature, False
                    self.db.rollback()
                    raise CredentialAlreadyIssuedError() from None

                return signature_hex, True
            except ChainVoteError:
                raise
            except Exception:
                self.db.rollback()
                raise
