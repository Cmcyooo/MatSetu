"""
ChainVote Cryptographic Engine - RFC 9474 RSABSSA (Phase 3B)
================================================================

This module implements the ``RSABSSA-SHA384-PSSZERO-Deterministic``
ciphersuite defined in RFC 9474 ("RSA Blind Signatures with Appendix"):

    * RSA modulus size: 4096 bits (k = 512 bytes)
    * Public exponent: e = 65537
    * EMSA-PSS encoding: Hash = SHA-384, MGF1-SHA-384, sLen = 0
    * Message preparation: PrepareIdentity (raw input message)
    * Verification: standard RFC 8017 RSASSA-PSS-VERIFY with sLen = 0

Only the modular arithmetic protocol layer is implemented here. Key
generation, hashing primitives (``hashlib``) and standard RSASSA-PSS
verification (``cryptography``) are delegated to vetted library code.

SECURITY NOTICE
---------------
This is an academic research prototype. It uses the high-level integer
operations of the Python runtime instead of a constant-time RSA
implementation and keeps issuer private keys in process memory. It is
**not** suitable for real elections. Production use requires HSM-backed
key custody, constant-time / side-channel resistant implementations,
formal verification and independent cryptographic audits.
"""

from __future__ import annotations

import hashlib
import math
import secrets
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

# Ciphersuite identifier (RFC 9474 Section 5)
CIPHERSUITE_NAME = "RSABSSA-SHA384-PSSZERO-Deterministic"

DEFAULT_KEY_SIZE = 4096
DEFAULT_PUBLIC_EXPONENT = 65537
HASH_ALGORITHM_NAME = "SHA-384"
PSS_SALT_LENGTH = 0

# Digest sizes in bytes for supported SHA-2 hash algorithms
_DIGEST_SIZES = {
    hashes.SHA256.name: (hashes.SHA256, 32, "sha256"),
    hashes.SHA384.name: (hashes.SHA384, 48, "sha384"),
    hashes.SHA512.name: (hashes.SHA512, 64, "sha512"),
}


class RSABSSAError(Exception):
    """Base exception for RFC 9474 RSABSSA operations."""


class EncodingError(RSABSSAError):
    """Raised when EMSA-PSS encoding fails (RFC 8017 Section 9.1.1)."""


class BlindingError(RSABSSAError):
    """Raised when the blinding factor cannot be inverted or is unusable."""


class InvalidInputError(RSABSSAError):
    """Raised when an input representative violates protocol bounds."""


class SigningError(RSABSSAError):
    """Raised when the blind signing self-check fails."""


class InvalidSignatureError(RSABSSAError):
    """Raised when finalization fails RSASSA-PSS verification."""


# ---------------------------------------------------------------------------
# Low-level helpers (RFC 8017)
# ---------------------------------------------------------------------------


def _hash_spec(hash_algo) -> Tuple[type, int, str]:
    """Return (cryptography class, digest length, hashlib name) for a hash."""
    if isinstance(hash_algo, type):
        algo_instance = hash_algo()
    else:
        algo_instance = hash_algo
    name = algo_instance.name
    if name not in _DIGEST_SIZES:
        raise ValueError(f"Unsupported hash algorithm: {name}")
    return _DIGEST_SIZES[name]


def _digest(data: bytes, hash_algo) -> bytes:
    _, _, hashlib_name = _hash_spec(hash_algo)
    return hashlib.new(hashlib_name, data).digest()


def mgf1(seed: bytes, mask_len: int, hash_algo=hashes.SHA384()) -> bytes:
    """
    RFC 8017 Appendix B.2.1 - MGF1 mask generation function.

    Args:
        seed: MGF seed bytes.
        mask_len: Desired mask length in bytes.
        hash_algo: Hash algorithm (SHA-384 for the selected ciphersuite).
    """
    if mask_len < 0:
        raise ValueError("mask_len must be non-negative")
    _, h_len, _ = _hash_spec(hash_algo)
    if mask_len > (1 << 32) * h_len:
        raise ValueError("mask length too long for MGF1")

    output = bytearray()
    counter = 0
    while len(output) < mask_len:
        c = counter.to_bytes(4, "big")
        output.extend(_digest(seed + c, hash_algo))
        counter += 1
    return bytes(output[:mask_len])


def emsa_pss_encode(
    msg: bytes,
    em_bits: int = 4095,
    hash_algo=hashes.SHA384(),
    s_len: int = 0,
) -> bytes:
    """
    RFC 8017 Section 9.1.1 - EMSA-PSS-ENCODE.

    The selected ciphersuite fixes ``hash_algo=SHA-384`` and ``s_len=0``
    (PSSZERO). For ``s_len=0`` the encoding is fully deterministic.

    Args:
        msg: Message to be encoded.
        em_bits: Maximum bit length of the encoded message (|N| - 1).
        hash_algo: Hash algorithm (SHA-384).
        s_len: Salt length in bytes (0 for PSSZERO).

    Returns:
        Encoded message of length ``ceil(em_bits / 8)`` bytes.
    """
    if not isinstance(msg, (bytes, bytearray)):
        raise TypeError("msg must be bytes")
    msg = bytes(msg)
    if s_len < 0:
        raise EncodingError("salt length must be non-negative")

    _, h_len, _ = _hash_spec(hash_algo)

    em_len = (em_bits + 7) // 8
    if em_len < h_len + s_len + 2:
        raise EncodingError("encoding error: intended encoded message length too short")

    m_hash = _digest(msg, hash_algo)

    if s_len == 0:
        salt = b""
    else:
        salt = secrets.token_bytes(s_len)

    m_prime = b"\x00" * 8 + m_hash + salt
    h = _digest(m_prime, hash_algo)

    # RFC 8017 Section 9.1.1 step 3: PS is emLen - sLen - hLen - 2 zero
    # octets, followed by 0x01 and the salt (DB length = emLen - hLen - 1).
    ps_len = em_len - s_len - h_len - 2
    if ps_len < 0:
        raise EncodingError("encoding error: salt too long")
    db = b"\x00" * ps_len + b"\x01" + salt

    db_mask = mgf1(h, em_len - h_len - 1, hash_algo)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))

    # Set the leftmost (8*emLen - emBits) bits to zero.
    unused_bits = 8 * em_len - em_bits
    if unused_bits:
        masked_db = bytes([masked_db[0] & (0xFF >> unused_bits)]) + masked_db[1:]

    return masked_db + h + b"\xbc"


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------


def generate_issuer_keypair(
    key_size: int = DEFAULT_KEY_SIZE,
) -> Tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate an RSA issuer key pair (default 4096-bit, e = 65537)."""
    if key_size < 2048:
        raise ValueError("key_size must be at least 2048 bits")
    private_key = rsa.generate_private_key(
        public_exponent=DEFAULT_PUBLIC_EXPONENT,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def public_key_fingerprint(public_key: RSAPublicKey) -> str:
    """Return the SHA-256 fingerprint (hex) of the DER SubjectPublicKeyInfo."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


# ---------------------------------------------------------------------------
# RFC 9474 protocol: Blind / BlindSign / Finalize / Verify
# ---------------------------------------------------------------------------


def blind_message(m_int: int, public_key: RSAPublicKey) -> Tuple[int, int]:
    """
    Blind an encoded message representative using the issuer's public key.

    Implements the core blinding equation from RFC 9474 Section 4.2:
        ``m' = m * r^e mod n``

    Args:
        m_int: Message representative (OS2IP of the EMSA-PSS encoded message).
        public_key: Issuer RSA public key.

    Returns:
        ``(m_prime, r)`` where ``m_prime`` is the blinded message
        representative and ``r`` is the secret blinding factor
        (uniform in ``(1, n)`` with ``gcd(r, n) == 1``).

    The caller retains ``r`` privately and uses it in
    :func:`unblind_signature`.
    """
    if not isinstance(public_key, RSAPublicKey):
        raise InvalidInputError("public_key must be an RSAPublicKey")

    nums = public_key.public_numbers()
    n, e = nums.n, nums.e

    if not (1 < m_int < n):
        raise InvalidInputError("message representative out of range")
    if math.gcd(m_int, n) != 1:
        raise InvalidInputError("message representative is not co-prime with n")

    # Rejection sampling for r uniform in (1, n), co-prime to n (RFC 9474 Section 4.2)
    while True:
        r = secrets.randbelow(n - 1) + 2  # [2, n-1]
        if math.gcd(r, n) != 1:
            continue
        try:
            r_inv = pow(r, -1, n)
        except ValueError:
            continue
        if r_inv == 1:  # r == 1 would be a no-op blinding factor
            continue
        break

    m_prime = (m_int * pow(r, e, n)) % n
    if m_prime == 0:
        raise BlindingError("blinding produced a zero representative")
    return m_prime, r


def blind(msg: bytes, public_key: RSAPublicKey) -> Tuple[int, int]:
    """
    RFC 9474 Section 4.2 ``Blind(pk, msg)`` for the selected ciphersuite.

    Performs EMSA-PSS encoding (SHA-384, sLen=0, emBits = |N| - 1) followed
    by blinding with a fresh random factor.

    Returns:
        ``(blinded_message_as_int, r)``. The HTTP layer serializes
        ``blinded_message_as_int`` as a fixed-width hex string of length
        ``modulus_len`` bytes.
    """
    modulus_bits = public_key.key_size
    em_bits = modulus_bits - 1
    encoded_msg = emsa_pss_encode(
        msg,
        em_bits=em_bits,
        hash_algo=hashes.SHA384(),
        s_len=PSS_SALT_LENGTH,
    )
    m_int = int.from_bytes(encoded_msg, "big")
    return blind_message(m_int, public_key)


def blind_sign(m_prime: int, private_key: RSAPrivateKey) -> int:
    """
    RFC 9474 Section 4.3 ``BlindSign(sk, blinded_msg)``.

    Computes ``s' = (m')^d mod n`` and performs the RFC self-check
    ``RSAVP1(pk, s') == m'``.
    """
    if not isinstance(private_key, RSAPrivateKey):
        raise InvalidInputError("private_key must be an RSAPrivateKey")

    private_numbers = private_key.private_numbers()
    public_numbers = private_numbers.public_numbers
    n = public_numbers.n
    e = public_numbers.e
    d = private_numbers.d

    if not (1 < m_prime < n):
        raise InvalidInputError("blinded message representative out of range")
    if math.gcd(m_prime, n) != 1:
        raise InvalidInputError("blinded message representative is not co-prime with n")

    s_prime = pow(m_prime, d, n)

    # RFC 9474 Section 4.3 steps 3-4: signing failure self-check
    if pow(s_prime, e, n) != m_prime:
        raise SigningError("signing failure: RSA verification of blind signature failed")

    return s_prime


def unblind_signature(
    s_prime: int,
    r: int,
    public_key: RSAPublicKey,
) -> bytes:
    """
    RFC 9474 Section 4.4 finalization step for the selected ciphersuite.

    Computes ``s = (s' * r^{-1}) mod n`` and converts it to a fixed-width
    big-endian byte string (``k = modulus_len``). Callers should verify the
    resulting signature with :func:`verify_credential_signature` or
    :func:`finalize_signature`.

    Args:
        s_prime: Blind signature returned by the issuer.
        r: Blinding factor produced by :func:`blind` / :func:`blind_message`.
        public_key: Issuer RSA public key.

    Returns:
        ``sig_bytes`` of length ``modulus_len``.
    """
    if not isinstance(public_key, RSAPublicKey):
        raise InvalidInputError("public_key must be an RSAPublicKey")

    nums = public_key.public_numbers()
    n = nums.n
    k = (n.bit_length() + 7) // 8

    if not (1 < s_prime < n):
        raise InvalidInputError("blind signature representative out of range")
    if r <= 1 or r >= n:
        raise InvalidInputError("blinding factor out of range")

    try:
        r_inv = pow(r, -1, n)
    except ValueError as exc:
        raise BlindingError("blinding error: inverse of r does not exist") from exc

    s = (s_prime * r_inv) % n
    return s.to_bytes(k, "big")


def verify_credential_signature(
    public_key: RSAPublicKey,
    msg: bytes,
    sig_bytes: bytes,
) -> bool:
    """
    Verify an unblinded credential signature with standard RSASSA-PSS.

    Uses ``cryptography``'s audited RSA-PSS verifier with SHA-384 and
    salt length 0 (``RSASSA-PSS-VERIFY`` from RFC 8017), as required by
    RFC 9474 Section 4.5. No custom verification math is involved.
    """
    if not isinstance(public_key, RSAPublicKey):
        return False
    if not isinstance(sig_bytes, (bytes, bytearray)):
        return False
    sig_bytes = bytes(sig_bytes)

    modulus_len = (public_key.key_size + 7) // 8
    if len(sig_bytes) != modulus_len:
        return False

    try:
        public_key.verify(
            sig_bytes,
            msg,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA384()),
                salt_length=PSS_SALT_LENGTH,
            ),
            hashes.SHA384(),
        )
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def finalize_signature(
    public_key: RSAPublicKey,
    msg: bytes,
    blind_sig_bytes: bytes,
    r: int,
) -> bytes:
    """
    Convenience wrapper performing unblinding and verification, and returning
    the final credential signature bytes.

    Mirrors the combined ``Finalize`` + verification flow used by the voter
    client after receiving the issuer's blind signature.
    """
    if not isinstance(public_key, RSAPublicKey):
        raise InvalidInputError("public_key must be an RSAPublicKey")
    if not isinstance(blind_sig_bytes, (bytes, bytearray)):
        raise InvalidInputError("blind_sig_bytes must be bytes")
    blind_sig_bytes = bytes(blind_sig_bytes)

    modulus_len = (public_key.key_size + 7) // 8
    if len(blind_sig_bytes) != modulus_len:
        raise InvalidInputError("unexpected blind signature size")

    s_prime = int.from_bytes(blind_sig_bytes, "big")
    sig_bytes = unblind_signature(s_prime, r, public_key)
    if not verify_credential_signature(public_key, msg, sig_bytes):
        raise InvalidSignatureError("invalid signature after unblinding")
    return sig_bytes
