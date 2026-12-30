"""
Phase 3B Tests - Anonymous Credential Issuance (RFC 9474 RSABSSA)
=================================================================

Covers the Phase 3B implementation contract:

* Issuer public key exposure (N, e, ciphersuite, SHA-256 fingerprint).
* Authenticated blind signature issuance + client-side unblinding and
  verification with pyca/cryptography RSASSA-PSS.
* Safe idempotency (identical m' -> cached s') and conflict detection
  (different m' -> 409 CREDENTIAL_ALREADY_ISSUED).
* Eligibility and constituency enforcement.
* Cross-election isolation.
* Concurrent double-issuance exactly-once behavior under SQLite.
* Privacy boundary reflection (no unblinded tokens / nullifiers stored).
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import date

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from src.common.database import Base
from src.crypto.credential import (
    AnonymousCredential,
    canonical_serialize,
    derive_nullifier,
    generate_credential,
)
from src.crypto.rsabssa import (
    blind,
    finalize_signature,
    verify_credential_signature,
)
from src.identity.models.credential_issuance import CredentialIssuanceModel
from src.identity.models.voter import VoterModel
from src.identity.security.password import password_service
from src.identity.services.credential_issuance_service import (
    CredentialAlreadyIssuedError,
    CredentialIssuanceService,
    IssuerKeyManager,
)

VOTER_ID = "CV-MOCK-100001"
PASSWORD = "SecurePass@2026!"
CONSTITUENCY = "KA-PC-26"
ISSUER_KEY_URL = "/api/v1/credentials/issuer-key"
ISSUE_URL = "/api/v1/credentials/issue"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _auth_headers(client, voter_id: str = VOTER_ID, password: str = PASSWORD) -> dict:
    resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": voter_id, "password": password},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["session_token"]
    assert token
    return {"Authorization": f"Bearer {token}"}


def _issuer_public_key(client) -> tuple[rsa.RSAPublicKey, dict]:
    resp = client.get(ISSUER_KEY_URL)
    assert resp.status_code == 200, resp.text
    meta = resp.json()
    n = int(meta["modulus_hex"], 16)
    e = int(meta["public_exponent"])
    public_key = rsa.RSAPublicNumbers(e, n).public_key()
    return public_key, meta


def _prepare_blinded_request(public_key: rsa.RSAPublicKey, cred: AnonymousCredential):
    """Client-side Phase A steps 3-6: encode, blind, serialize fixed-width m'."""
    msg = canonical_serialize(cred)
    m_prime, r = blind(msg, public_key)
    modulus_len = (public_key.key_size + 7) // 8
    blinded_bytes = m_prime.to_bytes(modulus_len, "big")
    return msg, blinded_bytes, r


def _issue_payload(cred: AnonymousCredential, blinded_bytes: bytes) -> dict:
    return {
        "elec_id": cred.election_id,
        "const_code": cred.constituency_code,
        "blinded_message": blinded_bytes.hex(),
    }


def _unblind_and_verify(
    public_key: rsa.RSAPublicKey,
    msg: bytes,
    blind_signature_hex: str,
    r: int,
) -> bytes:
    """Client-side Phase B steps 17-20: unblind and verify (stdlib + pyca)."""
    modulus_len = (public_key.key_size + 7) // 8
    s_prime = int(blind_signature_hex, 16)
    blind_sig_bytes = s_prime.to_bytes(modulus_len, "big")
    sig_bytes = finalize_signature(public_key, msg, blind_sig_bytes, r)

    assert verify_credential_signature(public_key, msg, sig_bytes)
    # Standard library verifier interoperability (pyca/cryptography / OpenSSL).
    public_key.verify(
        sig_bytes,
        msg,
        padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=0),
        hashes.SHA384(),
    )
    return sig_bytes


# ---------------------------------------------------------------------------
# Issuer key endpoint
# ---------------------------------------------------------------------------

class TestIssuerKeyEndpoint:
    def test_exposes_4096bit_rfc9474_public_key(self, client):
        public_key, meta = _issuer_public_key(client)

        assert meta["ciphersuite"] == "RSABSSA-SHA384-PSSZERO-Deterministic"
        assert meta["key_size"] == 4096
        assert meta["public_exponent"] == 65537
        assert meta["hash_algorithm"] == "SHA-384"
        assert meta["mgf"] == "MGF1-SHA-384"
        assert meta["pss_salt_length"] == 0
        assert len(meta["modulus_hex"]) == 1024  # 512 bytes
        assert public_key.key_size == 4096
        assert meta["issuer_key_id"].startswith("cv-issuer-")
        assert len(meta["issuer_key_id"]) == len("cv-issuer-") + 16

        # Fingerprint is SHA-256 over DER SubjectPublicKeyInfo of the key.
        der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        assert meta["fingerprint_sha256"] == hashlib.sha256(der).hexdigest()
        assert meta["issuer_key_id"] == f"cv-issuer-{meta['fingerprint_sha256'][:16]}"

    def test_key_is_stable_across_requests(self, client):
        first = client.get(ISSUER_KEY_URL).json()
        second = client.get(ISSUER_KEY_URL).json()
        assert first == second

    def test_key_endpoint_requires_no_auth(self, client):
        assert client.get(ISSUER_KEY_URL).status_code == 200


# ---------------------------------------------------------------------------
# End-to-end issuance flow
# ---------------------------------------------------------------------------

class TestCredentialIssuanceAPI:
    def test_full_blind_sign_unblind_verify_flow(self, client, db_session, sample_voter):
        headers = _auth_headers(client)
        public_key, meta = _issuer_public_key(client)

        cred = generate_credential("GE-2026", CONSTITUENCY)
        msg, blinded_bytes, r = _prepare_blinded_request(public_key, cred)

        resp = client.post(
            ISSUE_URL,
            json=_issue_payload(cred, blinded_bytes),
            headers=headers,
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert set(body.keys()) == {"blind_signature", "issuer_key_id"}
        assert body["issuer_key_id"] == meta["issuer_key_id"]
        assert len(body["blind_signature"]) == 1024  # 512-byte s'

        sig_bytes = _unblind_and_verify(public_key, msg, body["blind_signature"], r)
        assert len(sig_bytes) == 512

        # Persisted issuance record matches exactly what the contract requires.
        db_session.expire_all()
        rows = db_session.query(CredentialIssuanceModel).all()
        assert len(rows) == 1
        row = rows[0]
        assert row.voter_id == sample_voter.voter_id
        assert row.election_id == "GE-2026"
        assert row.constituency_code == CONSTITUENCY
        assert row.blinded_token_hash == hashlib.sha256(blinded_bytes).hexdigest()
        assert row.blind_signature == body["blind_signature"]
        assert row.status == "ISSUED"
        assert row.issued_at is not None

    def test_requires_bearer_authentication(self, client, db_session, sample_voter):
        public_key, _ = _issuer_public_key(client)
        cred = generate_credential("GE-2026", CONSTITUENCY)
        _, blinded_bytes, _ = _prepare_blinded_request(public_key, cred)
        payload = _issue_payload(cred, blinded_bytes)

        assert client.post(ISSUE_URL, json=payload).status_code == 401
        bad = {"Authorization": "Bearer not-a-real-token"}
        assert client.post(ISSUE_URL, json=payload, headers=bad).status_code == 401
        assert db_session.query(CredentialIssuanceModel).count() == 0

    def test_safe_idempotent_retransmission_returns_cached_signature(
        self, client, db_session, sample_voter
    ):
        headers = _auth_headers(client)
        public_key, _ = _issuer_public_key(client)
        cred = generate_credential("GE-2026", CONSTITUENCY)
        msg, blinded_bytes, r = _prepare_blinded_request(public_key, cred)
        payload = _issue_payload(cred, blinded_bytes)

        first = client.post(ISSUE_URL, json=payload, headers=headers)
        assert first.status_code == 201
        second = client.post(ISSUE_URL, json=payload, headers=headers)
        assert second.status_code == 200
        assert second.json() == first.json()

        sig = _unblind_and_verify(public_key, msg, second.json()["blind_signature"], r)
        assert len(sig) == 512
        assert db_session.query(CredentialIssuanceModel).count() == 1

    def test_different_blinded_message_for_same_election_conflicts(
        self, client, db_session, sample_voter
    ):
        headers = _auth_headers(client)
        public_key, _ = _issuer_public_key(client)

        cred_a = generate_credential("GE-2026", CONSTITUENCY)
        _, blinded_a, _ = _prepare_blinded_request(public_key, cred_a)
        first = client.post(
            ISSUE_URL, json=_issue_payload(cred_a, blinded_a), headers=headers
        )
        assert first.status_code == 201

        # A fresh client-side blinding factor (or new credential) changes m'.
        cred_b = generate_credential("GE-2026", CONSTITUENCY)
        _, blinded_b, _ = _prepare_blinded_request(public_key, cred_b)
        assert blinded_a != blinded_b
        conflict = client.post(
            ISSUE_URL, json=_issue_payload(cred_b, blinded_b), headers=headers
        )
        assert conflict.status_code == 409
        body = conflict.json()
        assert body["error_code"] == "CREDENTIAL_ALREADY_ISSUED"
        assert conflict.json()["error_code"] == "CREDENTIAL_ALREADY_ISSUED"
        assert db_session.query(CredentialIssuanceModel).count() == 1

        # Original record and signature remain untouched.
        db_session.expire_all()
        row = db_session.query(CredentialIssuanceModel).one()
        assert row.blind_signature == first.json()["blind_signature"]

    def test_same_code_for_new_election_blinding_still_conflicts(
        self, client, db_session, sample_voter
    ):
        """Retransmission requires identical m', even for the same credential."""
        headers = _auth_headers(client)
        public_key, _ = _issuer_public_key(client)
        cred = generate_credential("GE-2026", CONSTITUENCY)
        msg = canonical_serialize(cred)

        m1, r1 = blind(msg, public_key)
        m2, r2 = blind(msg, public_key)
        assert m1 != m2

        modulus_len = 512
        first = client.post(
            ISSUE_URL,
            json={
                "elec_id": "GE-2026",
                "const_code": CONSTITUENCY,
                "blinded_message": m1.to_bytes(modulus_len, "big").hex(),
            },
            headers=headers,
        )
        assert first.status_code == 201
        second = client.post(
            ISSUE_URL,
            json={
                "elec_id": "GE-2026",
                "const_code": CONSTITUENCY,
                "blinded_message": m2.to_bytes(modulus_len, "big").hex(),
            },
            headers=headers,
        )
        assert second.status_code == 409
        assert second.json()["error_code"] == "CREDENTIAL_ALREADY_ISSUED"

        # The first blind signature unblinds with r1 to a valid credential.
        _unblind_and_verify(public_key, msg, first.json()["blind_signature"], r1)

    def test_cross_election_isolation(self, client, db_session, sample_voter):
        headers = _auth_headers(client)
        public_key, _ = _issuer_public_key(client)

        cred_a = generate_credential("GE-2026", CONSTITUENCY)
        msg_a, blinded_a, r_a = _prepare_blinded_request(public_key, cred_a)
        resp_a = client.post(
            ISSUE_URL, json=_issue_payload(cred_a, blinded_a), headers=headers
        )
        assert resp_a.status_code == 201
        sig_a = _unblind_and_verify(
            public_key, msg_a, resp_a.json()["blind_signature"], r_a
        )

        # Same secrets and constituency but scoped to a different election.
        cred_b = AnonymousCredential(
            election_id="GE-2027",
            constituency_code=cred_a.constituency_code,
            token_id=cred_a.token_id,
            nullifier_seed=cred_a.nullifier_seed,
        )
        msg_b = canonical_serialize(cred_b)
        assert msg_a != msg_b
        assert verify_credential_signature(public_key, msg_a, sig_a)
        assert not verify_credential_signature(public_key, msg_b, sig_a)

        # A separate credential for the other election is issued independently.
        _, blinded_b, r_b = _prepare_blinded_request(public_key, cred_b)
        resp_b = client.post(
            ISSUE_URL, json=_issue_payload(cred_b, blinded_b), headers=headers
        )
        assert resp_b.status_code == 201
        _unblind_and_verify(public_key, msg_b, resp_b.json()["blind_signature"], r_b)
        assert db_session.query(CredentialIssuanceModel).count() == 2

    def test_nullifier_is_deterministic_and_election_bound(self):
        cred_a = generate_credential("GE-2026", CONSTITUENCY)
        cred_b = AnonymousCredential(
            election_id="GE-2027",
            constituency_code=cred_a.constituency_code,
            token_id=cred_a.token_id,
            nullifier_seed=cred_a.nullifier_seed,
        )
        assert cred_a.nullifier == derive_nullifier("GE-2026", cred_a.nullifier_seed)
        assert cred_a.nullifier != cred_b.nullifier
        assert len(cred_a.nullifier) == 64


# ---------------------------------------------------------------------------
# Eligibility, constituency & input validation
# ---------------------------------------------------------------------------

class TestIssuanceValidation:
    def test_wrong_constituency_rejected(self, client, db_session, sample_voter):
        headers = _auth_headers(client)
        public_key, _ = _issuer_public_key(client)
        cred = generate_credential("GE-2026", "DL-PC-04")
        _, blinded_bytes, _ = _prepare_blinded_request(public_key, cred)

        resp = client.post(
            ISSUE_URL, json=_issue_payload(cred, blinded_bytes), headers=headers
        )
        assert resp.status_code == 403
        assert resp.json()["error_code"] == "INELIGIBLE_VOTER"
        assert db_session.query(CredentialIssuanceModel).count() == 0

    def test_ineligible_voter_with_valid_session_rejected(
        self, client, db_session, sample_voter
    ):
        headers = _auth_headers(client)

        # Simulate administrative change after session was established.
        voter = db_session.query(VoterModel).filter_by(voter_id=VOTER_ID).one()
        voter.is_eligible = False
        db_session.commit()

        public_key, _ = _issuer_public_key(client)
        cred = generate_credential("GE-2026", CONSTITUENCY)
        _, blinded_bytes, _ = _prepare_blinded_request(public_key, cred)
        resp = client.post(
            ISSUE_URL, json=_issue_payload(cred, blinded_bytes), headers=headers
        )
        assert resp.status_code == 403
        assert resp.json()["error_code"] == "INELIGIBLE_VOTER"
        assert db_session.query(CredentialIssuanceModel).count() == 0

    def test_malformed_blinded_messages_rejected(self, client, db_session, sample_voter):
        headers = _auth_headers(client)
        base = {"elec_id": "GE-2026", "const_code": CONSTITUENCY}

        cases = [
            ("not-hex-zz", "INVALID_BLINDED_MESSAGE"),
            ("abc", "INVALID_BLINDED_MESSAGE"),  # odd length
            ("00" * 512, "INVALID_BLINDED_MESSAGE"),  # m' == 0
            ("00" * 511 + "01", "INVALID_BLINDED_MESSAGE"),  # m' == 1
            ("ab" * 16, "INVALID_BLINDED_MESSAGE"),  # wrong width
        ]
        for bad, expected_code in cases:
            resp = client.post(
                ISSUE_URL,
                json={**base, "blinded_message": bad},
                headers=headers,
            )
            assert resp.status_code == 400, (bad[:16], resp.text)
            assert resp.json()["error_code"] == expected_code
        assert db_session.query(CredentialIssuanceModel).count() == 0

    def test_m_prime_equal_to_modulus_rejected(self, client, db_session, sample_voter):
        headers = _auth_headers(client)
        _, meta = _issuer_public_key(client)
        modulus_hex = meta["modulus_hex"]
        assert len(modulus_hex) == 1024

        resp = client.post(
            ISSUE_URL,
            json={
                "elec_id": "GE-2026",
                "const_code": CONSTITUENCY,
                "blinded_message": modulus_hex,
            },
            headers=headers,
        )
        assert resp.status_code == 400
        assert resp.json()["error_code"] == "INVALID_BLINDED_MESSAGE"

    def test_missing_or_oversized_fields_rejected(self, client, sample_voter):
        headers = _auth_headers(client)
        valid_blinded = "ab" * 512

        resp = client.post(
            ISSUE_URL,
            json={"elec_id": "E" * 65, "const_code": CONSTITUENCY, "blinded_message": valid_blinded},
            headers=headers,
        )
        assert resp.status_code == 422

        resp = client.post(
            ISSUE_URL,
            json={"elec_id": "GE-2026", "const_code": "C" * 33, "blinded_message": valid_blinded},
            headers=headers,
        )
        assert resp.status_code == 422

        resp = client.post(
            ISSUE_URL,
            json={"elec_id": "GE-2026", "const_code": CONSTITUENCY},
            headers=headers,
        )
        assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Concurrency & database invariants
# ---------------------------------------------------------------------------

class TestConcurrencyAndInvariants:
    @staticmethod
    def _make_file_db(tmp_path):
        engine = create_engine(
            f"sqlite:///{tmp_path / 'concurrency.db'}",
            connect_args={"check_same_thread": False, "timeout": 30},
        )
        Base.metadata.create_all(bind=engine)
        SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        setup = SessionLocal()
        try:
            setup.add(
                VoterModel(
                    voter_id=VOTER_ID,
                    epic_number="MOCK-IND-KA-100001",
                    full_name="Test Citizen One",
                    date_of_birth=date(1990, 1, 1),
                    constituency_code=CONSTITUENCY,
                    state_code="KA",
                    email="citizen1@example.org",
                    password_hash=password_service.hash_password(PASSWORD),
                    mfa_secret=None,
                    mfa_enabled=False,
                    is_active=True,
                    is_eligible=True,
                    failed_login_attempts=0,
                    locked_until=None,
                )
            )
            setup.commit()
        finally:
            setup.close()
        return engine, SessionLocal

    def test_parallel_distinct_requests_yield_exactly_one_issuance(self, tmp_path):
        engine, SessionLocal = self._make_file_db(tmp_path)
        key_manager = IssuerKeyManager(key_size=2048)
        public_key = key_manager.public_key  # pre-generate before threading
        modulus_len = 256
        n_threads = 6

        blinded_messages = []
        for _ in range(n_threads):
            cred = generate_credential("GE-2026", CONSTITUENCY)
            msg = canonical_serialize(cred)
            m_prime, _ = blind(msg, public_key)
            blinded_messages.append(m_prime.to_bytes(modulus_len, "big"))

        barrier = threading.Barrier(n_threads)
        outcomes: list = []
        lock = threading.Lock()

        def worker(blinded: bytes):
            session = SessionLocal()
            try:
                barrier.wait(timeout=10)
                service = CredentialIssuanceService(session, key_manager=key_manager)
                result = service.issue_credential(
                    voter_id=VOTER_ID,
                    election_id="GE-2026",
                    constituency_code=CONSTITUENCY,
                    blinded_message=blinded,
                )
                with lock:
                    outcomes.append(("ok", result[0], result[1]))
            except CredentialAlreadyIssuedError as exc:
                with lock:
                    outcomes.append(("conflict", exc.code, None))
            finally:
                session.close()

        threads = [threading.Thread(target=worker, args=(b,)) for b in blinded_messages]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
            assert not t.is_alive()

        assert len(outcomes) == n_threads
        ok = [o for o in outcomes if o[0] == "ok"]
        conflicts = [o for o in outcomes if o[0] == "conflict"]
        assert len(ok) == 1, outcomes
        assert ok[0][2] is True  # exactly one created record
        assert len(conflicts) == n_threads - 1
        assert all(o[1] == "CREDENTIAL_ALREADY_ISSUED" for o in conflicts)

        verify = SessionLocal()
        try:
            rows = verify.query(CredentialIssuanceModel).all()
            assert len(rows) == 1
            assert len(rows[0].blind_signature) == 2 * modulus_len
            # The single stored signature is s' = (m')^d mod n for the
            # winning request's blinded message m'.
            winner_index = next(
                i for i, b in enumerate(blinded_messages)
                if hashlib.sha256(b).hexdigest() == rows[0].blinded_token_hash
            )
            nums = public_key.public_numbers()
            stored_s_prime = int(rows[0].blind_signature, 16)
            winner_m_prime = int.from_bytes(blinded_messages[winner_index], "big")
            assert pow(stored_s_prime, nums.e, nums.n) == winner_m_prime
        finally:
            verify.close()
        engine.dispose()

    def test_parallel_identical_retransmissions_are_all_idempotent(self, tmp_path):
        engine, SessionLocal = self._make_file_db(tmp_path)
        key_manager = IssuerKeyManager(key_size=2048)
        public_key = key_manager.public_key
        modulus_len = 256
        n_threads = 5

        cred = generate_credential("GE-2026", CONSTITUENCY)
        m_prime, _ = blind(canonical_serialize(cred), public_key)
        blinded = m_prime.to_bytes(modulus_len, "big")

        barrier = threading.Barrier(n_threads)
        results: list = []
        lock = threading.Lock()

        def worker():
            session = SessionLocal()
            try:
                barrier.wait(timeout=10)
                service = CredentialIssuanceService(session, key_manager=key_manager)
                signature_hex, created = service.issue_credential(
                    voter_id=VOTER_ID,
                    election_id="GE-2026",
                    constituency_code=CONSTITUENCY,
                    blinded_message=blinded,
                )
                with lock:
                    results.append((signature_hex, created))
            finally:
                session.close()

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
            assert not t.is_alive()

        assert len(results) == n_threads
        assert len({sig for sig, _ in results}) == 1
        assert sum(1 for _, created in results if created) == 1

        check = SessionLocal()
        try:
            assert check.query(CredentialIssuanceModel).count() == 1
        finally:
            check.close()
        engine.dispose()

    def test_compound_unique_constraint_enforced(self, db_session, sample_voter):
        def make_record(blinded_hash: str) -> CredentialIssuanceModel:
            return CredentialIssuanceModel(
                voter_id=sample_voter.voter_id,
                election_id="GE-2026",
                constituency_code=CONSTITUENCY,
                blinded_token_hash=blinded_hash,
                blind_signature="ab" * 16,
                status="ISSUED",
            )

        db_session.add(make_record("11" * 32))
        db_session.commit()

        db_session.add(make_record("22" * 32))
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()
        assert db_session.query(CredentialIssuanceModel).count() == 1

    def test_different_elections_can_both_be_issued_in_db(self, db_session, sample_voter):
        for election in ("GE-2026", "GE-2027"):
            db_session.add(
                CredentialIssuanceModel(
                    voter_id=sample_voter.voter_id,
                    election_id=election,
                    constituency_code=CONSTITUENCY,
                    blinded_token_hash=hashlib.sha256(election.encode()).hexdigest(),
                    blind_signature="ab" * 16,
                    status="ISSUED",
                )
            )
        db_session.commit()
        assert db_session.query(CredentialIssuanceModel).count() == 2


# ---------------------------------------------------------------------------
# Privacy boundary reflection
# ---------------------------------------------------------------------------

class TestPrivacyBoundaryReflection:
    def test_issuance_table_columns_match_contract_without_secret_fields(self):
        cols = {c.name for c in CredentialIssuanceModel.__table__.columns}
        assert cols == {
            "id",
            "voter_id",
            "election_id",
            "constituency_code",
            "blinded_token_hash",
            "blind_signature",
            "status",
            "issued_at",
        }
        forbidden_substrings = ("nullifier", "seed", "plaintext", "unblinded", "signature_unblinded")
        for col in cols:
            for term in forbidden_substrings:
                assert term not in col, f"Credential record leaks forbidden field: {col}"
        # The only 'token' column is a blinded hash, never the plaintext token.
        token_cols = [c for c in cols if "token" in c]
        assert token_cols == ["blinded_token_hash"]

        unique_cols = [
            tuple(c.name for c in constraint.columns)
            for constraint in CredentialIssuanceModel.__table__.constraints
            if constraint.__class__.__name__ == "UniqueConstraint"
        ]
        assert ("voter_id", "election_id") in unique_cols

    def test_stored_record_contains_no_unblinded_token_or_nullifier(
        self, client, db_session, sample_voter
    ):
        headers = _auth_headers(client)
        public_key, _ = _issuer_public_key(client)

        cred = generate_credential("GE-2026", CONSTITUENCY)
        msg, blinded_bytes, r = _prepare_blinded_request(public_key, cred)
        expected_nullifier = cred.nullifier

        resp = client.post(
            ISSUE_URL, json=_issue_payload(cred, blinded_bytes), headers=headers
        )
        assert resp.status_code == 201
        body = resp.json()
        # Response exposes only the blind signature and key id.
        for forbidden_key in ("token", "nullifier", "credential", "signature", "r"):
            if forbidden_key == "signature":
                continue  # blind_signature is allowed
            assert forbidden_key not in body
        assert json.dumps(body) == json.dumps(
            {"blind_signature": body["blind_signature"], "issuer_key_id": body["issuer_key_id"]}
        )

        db_session.expire_all()
        row = db_session.query(CredentialIssuanceModel).one()
        stored_values = [
            str(v)
            for k, v in row.__dict__.items()
            if not k.startswith("_")
        ]
        combined = "\n".join(stored_values).lower()
        secrets_to_forbid = [
            msg.hex(),
            cred.token_id.hex(),
            cred.nullifier_seed.hex(),
            expected_nullifier,
            expected_nullifier.upper(),
        ]
        for secret in secrets_to_forbid:
            assert secret.lower() not in combined, "Unblinded credential material stored in DB!"
        # Sanity: stored hash and blind signature are present.
        assert row.blinded_token_hash == hashlib.sha256(blinded_bytes).hexdigest()
        assert row.blind_signature == body["blind_signature"]

    def test_response_body_never_includes_private_client_material(
        self, client, db_session, sample_voter
    ):
        headers = _auth_headers(client)
        public_key, _ = _issuer_public_key(client)
        cred = generate_credential("GE-2026", CONSTITUENCY)
        msg, blinded_bytes, r = _prepare_blinded_request(public_key, cred)

        resp = client.post(
            ISSUE_URL, json=_issue_payload(cred, blinded_bytes), headers=headers
        )
        assert resp.status_code == 201
        raw = resp.text.lower()
        assert msg.hex() not in raw
        assert cred.token_id.hex() not in raw
        assert cred.nullifier_seed.hex() not in raw
        assert cred.nullifier not in raw


# ---------------------------------------------------------------------------
# Unit-level service checks (fast 2048-bit key manager)
# ---------------------------------------------------------------------------

class TestServiceKeyManagerAndCrossElection:
    def test_key_manager_key_id_derived_from_fingerprint(self):
        km = IssuerKeyManager(key_size=2048)
        assert km.key_id == f"cv-issuer-{km.fingerprint_sha256[:16]}"
        assert km.key_size == 2048
        assert km.private_key.public_key().public_numbers() == km.public_key.public_numbers()

    def test_blind_signature_verifies_with_issuer_key_from_endpoint(self, client, sample_voter):
        headers = _auth_headers(client)
        public_key, meta = _issuer_public_key(client)
        cred_a = generate_credential("Election-A", CONSTITUENCY)
        cred_b = AnonymousCredential(
            election_id="Election-B",
            constituency_code=CONSTITUENCY,
            token_id=cred_a.token_id,
            nullifier_seed=cred_a.nullifier_seed,
        )
        msg_a, blinded_a, r_a = _prepare_blinded_request(public_key, cred_a)
        resp = client.post(
            ISSUE_URL, json=_issue_payload(cred_a, blinded_a), headers=headers
        )
        assert resp.status_code == 201
        assert resp.json()["issuer_key_id"] == meta["issuer_key_id"]
        sig = _unblind_and_verify(public_key, msg_a, resp.json()["blind_signature"], r_a)
        assert verify_credential_signature(public_key, msg_a, sig)
        assert not verify_credential_signature(public_key, canonical_serialize(cred_b), sig)
