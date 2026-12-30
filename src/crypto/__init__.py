"""
ChainVote Cryptographic Primitives Package (Phase 3B)
RFC 9474 RSABSSA anonymous credentials and canonical credential encoding.
"""

from src.crypto.rsabssa import (
    CIPHERSUITE_NAME,
    DEFAULT_KEY_SIZE,
    BlindingError,
    EncodingError,
    InvalidInputError,
    InvalidSignatureError,
    RSABSSAError,
    SigningError,
    blind,
    blind_message,
    blind_sign,
    emsa_pss_encode,
    finalize_signature,
    generate_issuer_keypair,
    mgf1,
    public_key_fingerprint,
    unblind_signature,
    verify_credential_signature,
)
from src.crypto.credential import (
    PROTOCOL_VERSION,
    AnonymousCredential,
    canonical_encode_nullifier,
    canonical_serialize,
    derive_nullifier,
    generate_credential,
)

__all__ = [
    "CIPHERSUITE_NAME",
    "DEFAULT_KEY_SIZE",
    "RSABSSAError",
    "EncodingError",
    "BlindingError",
    "InvalidInputError",
    "SigningError",
    "InvalidSignatureError",
    "mgf1",
    "emsa_pss_encode",
    "generate_issuer_keypair",
    "public_key_fingerprint",
    "blind_message",
    "blind",
    "blind_sign",
    "unblind_signature",
    "verify_credential_signature",
    "finalize_signature",
    "PROTOCOL_VERSION",
    "AnonymousCredential",
    "generate_credential",
    "canonical_serialize",
    "canonical_encode_nullifier",
    "derive_nullifier",
]
