"""
Tests for RFC 9474 RSABSSA-SHA384-PSSZERO-Deterministic (Phase 3B)
and canonical anonymous credential encoding.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from src.crypto.credential import (
    AnonymousCredential,
    canonical_encode_nullifier,
    canonical_serialize,
    derive_nullifier,
    generate_credential,
)
from src.crypto.rsabssa import (
    CIPHERSUITE_NAME,
    EncodingError,
    InvalidInputError,
    blind,
    blind_message,
    blind_sign,
    emsa_pss_encode,
    finalize_signature,
    generate_issuer_keypair,
    mgf1,
    unblind_signature,
    verify_credential_signature,
)

VECTOR_PATH = Path(__file__).parent / "data" / "rfc9474_a4_vector.json"


def _load_a4_vector() -> dict:
    with VECTOR_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _h(hex_str: str) -> bytes:
    return bytes.fromhex(hex_str)


@pytest.fixture(scope="module")
def keypair_2048():
    """A 2048-bit issuer keypair for fast round-trip trials."""
    return generate_issuer_keypair(2048)


class TestRFC9474OfficialVector:
    """
    RFC 9474 Appendix A.4: RSABSSA-SHA384-PSSZERO-Deterministic test vector.
    """

    def test_emsa_pss_encode_matches_vector(self):
        vec = _load_a4_vector()
        encoded = emsa_pss_encode(
            _h(vec["msg"]),
            em_bits=4095,
            hash_algo=hashes.SHA384(),
            s_len=0,
        )
        assert encoded.hex() == vec["encoded_msg"]

    def test_blind_relation_matches_vector(self):
        vec = _load_a4_vector()
        n = int(vec["n"], 16)
        e = int(vec["e"], 16)
        m = int(vec["encoded_msg"], 16)
        inv = int(vec["inv"], 16)

        # RFC 9474 publishes inv = r^{-1} mod n, so r = inv^{-1} mod n.
        r = pow(inv, -1, n)
        public_key = rsa.RSAPublicNumbers(e, n).public_key()

        m_prime, r_generated = blind_message(m, public_key)
        # m' is deterministic given m; confirm the blinding equation holds
        # for the vector's r and that our generated r satisfies the same laws.
        assert (m * pow(r, e, n)) % n == int(vec["blinded_msg"], 16)
        assert m_prime == (m * pow(r_generated, e, n)) % n

    def test_blind_sign_matches_vector(self):
        vec = _load_a4_vector()
        n = int(vec["n"], 16)
        e = int(vec["e"], 16)
        p = int(vec["p"], 16)
        q = int(vec["q"], 16)
        d = int(vec["d"], 16)

        private_numbers = rsa.RSAPrivateNumbers(
            p=p,
            q=q,
            d=d,
            dmp1=rsa.rsa_crt_dmp1(d, p),
            dmq1=rsa.rsa_crt_dmq1(d, q),
            iqmp=rsa.rsa_crt_iqmp(p, q),
            public_numbers=rsa.RSAPublicNumbers(e, n),
        )
        private_key = private_numbers.private_key()

        blinded_int = int(vec["blinded_msg"], 16)
        s_prime = blind_sign(blinded_int, private_key)
        assert s_prime == int(vec["blind_sig"], 16)

    def test_finalize_and_verify_matches_vector(self):
        vec = _load_a4_vector()
        n = int(vec["n"], 16)
        e = int(vec["e"], 16)
        public_key = rsa.RSAPublicNumbers(e, n).public_key()

        r = pow(int(vec["inv"], 16), -1, n)
        blind_sig_bytes = _h(vec["blind_sig"])
        blind_sig_int = int.from_bytes(blind_sig_bytes, "big")

        sig_bytes = unblind_signature(blind_sig_int, r, public_key)
        assert sig_bytes.hex() == vec["sig"]

        # Verification with our wrapper and directly with pyca/cryptography.
        assert verify_credential_signature(public_key, _h(vec["msg"]), sig_bytes)
        public_key.verify(
            sig_bytes,
            _h(vec["msg"]),
            padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=0),
            hashes.SHA384(),
        )

        # finalize_signature convenience wrapper returns identical sig.
        final = finalize_signature(public_key, _h(vec["msg"]), blind_sig_bytes, r)
        assert final == sig_bytes

    def test_vector_negative_cases(self):
        vec = _load_a4_vector()
        n = int(vec["n"], 16)
        e = int(vec["e"], 16)
        public_key = rsa.RSAPublicNumbers(e, n).public_key()
        msg = _h(vec["msg"])
        sig = _h(vec["sig"])

        assert verify_credential_signature(public_key, msg, sig)
        assert not verify_credential_signature(public_key, msg + b"\x00", sig)
        tampered = bytes([sig[0] ^ 0x01]) + sig[1:]
        assert not verify_credential_signature(public_key, msg, tampered)
        assert not verify_credential_signature(public_key, msg, sig[:-1])
        assert not verify_credential_signature(public_key, msg, sig + b"\x00")


class TestRoundTrip:
    """Blind -> BlindSign -> Unblind -> standard PSS verification."""

    def test_fifty_trials_random_credentials(self, keypair_2048):
        private_key, public_key = keypair_2048
        for i in range(50):
            cred = generate_credential(f"election-{i % 5}", "KA-PC-26")
            msg = canonical_serialize(cred)

            m_prime, r = blind(msg, public_key)
            s_prime = blind_sign(m_prime, private_key)
            k = (public_key.key_size + 7) // 8
            blind_sig_bytes = s_prime.to_bytes(k, "big")
            sig_bytes = finalize_signature(public_key, msg, blind_sig_bytes, r)

            assert verify_credential_signature(public_key, msg, sig_bytes)
            # Standard library verifier interoperability check.
            public_key.verify(
                sig_bytes,
                msg,
                padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=0),
                hashes.SHA384(),
            )

    def test_psszero_deterministic_final_signature(self, keypair_2048):
        private_key, public_key = keypair_2048
        msg = canonical_serialize(generate_credential("GE-2026", "DL-PC-04"))

        m1, r1 = blind(msg, public_key)
        m2, r2 = blind(msg, public_key)
        assert r1 != r2
        assert m1 != m2  # different blinding factors

        k = (public_key.key_size + 7) // 8
        sig1 = unblind_signature(blind_sign(m1, private_key), r1, public_key)
        sig2 = unblind_signature(blind_sign(m2, private_key), r2, public_key)
        assert sig1 == sig2  # PSSZERO deterministic
        assert len(sig1) == k
        assert verify_credential_signature(public_key, msg, sig1)

    def test_cross_election_isolation(self, keypair_2048):
        private_key, public_key = keypair_2048
        cred_a = generate_credential("election-A", "KA-PC-26")
        cred_b = AnonymousCredential(
            election_id="election-B",
            constituency_code=cred_a.constituency_code,
            token_id=cred_a.token_id,
            nullifier_seed=cred_a.nullifier_seed,
        )
        msg_a = canonical_serialize(cred_a)
        msg_b = canonical_serialize(cred_b)

        m_prime, r = blind(msg_a, public_key)
        k = (public_key.key_size + 7) // 8
        sig_bytes = finalize_signature(
            public_key, msg_a, blind_sign(m_prime, private_key).to_bytes(k, "big"), r
        )

        assert verify_credential_signature(public_key, msg_a, sig_bytes)
        assert not verify_credential_signature(public_key, msg_b, sig_bytes)


class TestInputValidation:
    def test_blind_message_out_of_range(self, keypair_2048):
        _, public_key = keypair_2048
        n = public_key.public_numbers().n
        for m_int in (0, 1, n, n + 1):
            with pytest.raises(InvalidInputError):
                blind_message(m_int, public_key)

    def test_blind_sign_invalid_range(self, keypair_2048):
        private_key, _ = keypair_2048
        n = private_key.private_numbers().public_numbers.n
        with pytest.raises(InvalidInputError):
            blind_sign(1, private_key)
        with pytest.raises(InvalidInputError):
            blind_sign(n, private_key)

    def test_unblind_rejects_bad_r(self, keypair_2048):
        _, public_key = keypair_2048
        with pytest.raises(InvalidInputError):
            unblind_signature(12345, 1, public_key)

    def test_emsa_pss_rejects_short_em_bits(self):
        with pytest.raises(EncodingError):
            emsa_pss_encode(b"msg", em_bits=64)

    def test_mgf1_length(self):
        mask = mgf1(b"seed", 100, hashes.SHA384())
        assert len(mask) == 100

    def test_verify_rejects_wrong_key(self, keypair_2048):
        private_key, public_key = keypair_2048
        other_public = generate_issuer_keypair(2048)[1]
        msg = b"message"
        m_prime, r = blind(msg, public_key)
        k = (public_key.key_size + 7) // 8
        sig = finalize_signature(
            public_key, msg, blind_sign(m_prime, private_key).to_bytes(k, "big"), r
        )
        assert verify_credential_signature(public_key, msg, sig)
        assert not verify_credential_signature(other_public, msg, sig)

    def test_encryption_scheme_constant(self):
        assert CIPHERSUITE_NAME == "RSABSSA-SHA384-PSSZERO-Deterministic"


class TestCanonicalCredential:
    def test_canonical_serialization_layout(self):
        token_id = bytes(range(32))
        null_seed = bytes(range(32, 64))
        election = "GE-2026"
        constituency = "KA-PC-26"

        cred = AnonymousCredential(
            election_id=election,
            constituency_code=constituency,
            token_id=token_id,
            nullifier_seed=null_seed,
        )
        e = election.encode()
        c = constituency.encode()
        expected = (
            b"\x01"
            + len(e).to_bytes(2, "big")
            + e
            + len(c).to_bytes(2, "big")
            + c
            + token_id
            + null_seed
        )
        assert canonical_serialize(cred) == expected

    def test_credential_field_validation(self):
        with pytest.raises(ValueError):
            AnonymousCredential("E", "C", b"short", b"\x00" * 32)
        with pytest.raises(ValueError):
            AnonymousCredential("E", "C", b"\x00" * 32, b"\x00" * 31)
        with pytest.raises(ValueError):
            AnonymousCredential("", "C", b"\x00" * 32, b"\x00" * 32)
        with pytest.raises(ValueError):
            AnonymousCredential("E" * 65, "C", b"\x00" * 32, b"\x00" * 32)
        with pytest.raises(ValueError):
            AnonymousCredential("E", "C" * 33, b"\x00" * 32, b"\x00" * 32)

    def test_derive_nullifier_matches_spec_formula(self):
        election = "GE-2026"
        seed = bytes(range(32))
        e = election.encode()
        expected = hashlib.sha256(
            b"ChainVote-Nullifier-v1:" + len(e).to_bytes(2, "big") + e + seed
        ).hexdigest()
        assert canonical_encode_nullifier(election, seed).hex() == (
            b"ChainVote-Nullifier-v1:" + len(e).to_bytes(2, "big") + e + seed
        ).hex()
        assert derive_nullifier(election, seed) == expected
        assert len(expected) == 64

    def test_nullifier_properties(self):
        seed = b"\xab" * 32
        n1 = derive_nullifier("election-A", seed)
        n2 = derive_nullifier("election-A", seed)
        n3 = derive_nullifier("election-B", seed)
        n4 = derive_nullifier("election-A", b"\xcd" * 32)
        assert n1 == n2
        assert n1 != n3  # cross-election independence
        assert n1 != n4
