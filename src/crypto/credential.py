"""
ChainVote Cryptographic Engine - Anonymous Credential Structure (Phase 3B)
=========================================================================

Defines the anonymous credential token ``T`` and its canonical binary
serialization per ``docs/anonymous-credential-protocol.md``:

    version            uint8 (fixed at 0x01)
    election_id        UTF-8 string (<= 64 bytes)
    constituency_code  UTF-8 string (<= 32 bytes)
    token_id           32-byte CSPRNG nonce (s_token)
    nullifier_seed     32-byte CSPRNG secret scalar (s_null)

Canonical serialization (Section 4.1)::

    B_T = 0x01 || uint16_be(len(E)) || E || uint16_be(len(C)) || C
            || TokenID || NullifierSeed

Deterministic nullifier (Section 5)::

    Nullifier = SHA-256(
        "ChainVote-Nullifier-v1:" || uint16_be(len(E)) || E || S
    )

The credential is generated exclusively on the voter client device. The
issuer only ever sees the blinded message and never the plaintext token or
the nullifier seed.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

PROTOCOL_VERSION = 0x01
TOKEN_ID_LENGTH = 32
NULLIFIER_SEED_LENGTH = 32
MAX_ELECTION_ID_BYTES = 64
MAX_CONSTITUENCY_CODE_BYTES = 32
NULLIFIER_DOMAIN_SEPARATOR = b"ChainVote-Nullifier-v1:"


def _uint16_be(value: int) -> bytes:
    """Encode an integer as an unsigned 16-bit big-endian byte string."""
    if not (0 <= value <= 0xFFFF):
        raise ValueError("value out of uint16 range")
    return value.to_bytes(2, "big")


@dataclass(frozen=True)
class AnonymousCredential:
    """
    ChainVote anonymous voting credential token (T).

    Attributes:
        election_id: Election scope (UTF-8, <= 64 bytes).
        constituency_code: Constituency scope (UTF-8, <= 32 bytes).
        token_id: 32-byte random identifier (s_token).
        nullifier_seed: 32-byte secret scalar (s_null).
        version: Protocol version tag (fixed at 0x01).
    """

    election_id: str
    constituency_code: str
    token_id: bytes
    nullifier_seed: bytes
    version: int = PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if self.version != PROTOCOL_VERSION:
            raise ValueError("unsupported credential version")
        if not isinstance(self.election_id, str) or not self.election_id:
            raise ValueError("election_id must be a non-empty string")
        if not isinstance(self.constituency_code, str) or not self.constituency_code:
            raise ValueError("constituency_code must be a non-empty string")
        if not isinstance(self.token_id, (bytes, bytearray)):
            raise ValueError("token_id must be bytes")
        if not isinstance(self.nullifier_seed, (bytes, bytearray)):
            raise ValueError("nullifier_seed must be bytes")
        if len(self.token_id) != TOKEN_ID_LENGTH:
            raise ValueError("token_id must be exactly 32 bytes")
        if len(self.nullifier_seed) != NULLIFIER_SEED_LENGTH:
            raise ValueError("nullifier_seed must be exactly 32 bytes")
        if len(self.election_id.encode("utf-8")) > MAX_ELECTION_ID_BYTES:
            raise ValueError("election_id exceeds 64 UTF-8 bytes")
        if len(self.constituency_code.encode("utf-8")) > MAX_CONSTITUENCY_CODE_BYTES:
            raise ValueError("constituency_code exceeds 32 UTF-8 bytes")

    @property
    def nullifier(self) -> str:
        """Deterministic hex-encoded nullifier for this credential."""
        return derive_nullifier(self.election_id, self.nullifier_seed)


def generate_credential(election_id: str, constituency_code: str) -> AnonymousCredential:
    """Generate a fresh credential with 512 bits of CSPRNG entropy."""
    return AnonymousCredential(
        election_id=election_id,
        constituency_code=constituency_code,
        token_id=secrets.token_bytes(TOKEN_ID_LENGTH),
        nullifier_seed=secrets.token_bytes(NULLIFIER_SEED_LENGTH),
    )


def canonical_serialize(credential: AnonymousCredential) -> bytes:
    """
    Canonical length-prefixed binary serialization of credential ``T``.

    Returns:
        ``B_T`` as defined in Section 4.1 of the protocol specification.
    """
    e_bytes = credential.election_id.encode("utf-8")
    c_bytes = credential.constituency_code.encode("utf-8")

    if len(e_bytes) > MAX_ELECTION_ID_BYTES:
        raise ValueError("election_id exceeds 64 UTF-8 bytes")
    if len(c_bytes) > MAX_CONSTITUENCY_CODE_BYTES:
        raise ValueError("constituency_code exceeds 32 UTF-8 bytes")

    return (
        bytes([credential.version])
        + _uint16_be(len(e_bytes))
        + e_bytes
        + _uint16_be(len(c_bytes))
        + c_bytes
        + bytes(credential.token_id)
        + bytes(credential.nullifier_seed)
    )


def canonical_encode_nullifier(election_id: str, nullifier_seed: bytes) -> bytes:
    """
    Domain-separated canonical nullifier preimage (Section 5).

    ``CanonicalEncodeNullifier(E, S) =
    "ChainVote-Nullifier-v1:" || uint16_be(len(E)) || E || S``
    """
    if not isinstance(election_id, str) or not election_id:
        raise ValueError("election_id must be a non-empty string")
    e_bytes = election_id.encode("utf-8")
    if len(e_bytes) > MAX_ELECTION_ID_BYTES:
        raise ValueError("election_id exceeds 64 UTF-8 bytes")
    if not isinstance(nullifier_seed, (bytes, bytearray)) or len(nullifier_seed) != NULLIFIER_SEED_LENGTH:
        raise ValueError("nullifier_seed must be exactly 32 bytes")

    return NULLIFIER_DOMAIN_SEPARATOR + _uint16_be(len(e_bytes)) + e_bytes + bytes(nullifier_seed)


def derive_nullifier(election_id: str, nullifier_seed: bytes) -> str:
    """
    Deterministically derive the hex-encoded 256-bit nullifier.

    ``Nullifier = SHA-256(CanonicalEncodeNullifier(election_id, nullifier_seed))``
    """
    preimage = canonical_encode_nullifier(election_id, nullifier_seed)
    return hashlib.sha256(preimage).hexdigest()
