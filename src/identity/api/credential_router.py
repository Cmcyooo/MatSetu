"""
ChainVote Identity Realm - Anonymous Credential API (Phase 3B)
REST endpoints for the RFC 9474 RSABSSA credential issuer.

Endpoints:
    GET  /api/v1/credentials/issuer-key  - expose issuer public key (N, e)
                                            and SHA-256 fingerprint.
    POST /api/v1/credentials/issue       - authenticated, one-per-election
                                            blind signature issuance.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from src.common.database import get_db
from src.crypto.rsabssa import (
    CIPHERSUITE_NAME,
    HASH_ALGORITHM_NAME,
    PSS_SALT_LENGTH,
)
from src.identity.api.dependencies import get_current_voter
from src.identity.models.voter import VoterModel
from src.identity.services.credential_issuance_service import (
    CredentialIssuanceService,
    InvalidBlindedMessageError,
    default_issuer_key_manager,
)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


class IssuerKeyResponse(BaseModel):
    """Issuer public key metadata for client-side blinding and verification."""

    issuer_key_id: str = Field(..., description="Stable identifier derived from key fingerprint")
    ciphersuite: str = Field(..., description="RFC 9474 ciphersuite name")
    key_size: int = Field(..., description="RSA modulus size in bits")
    public_exponent: int = Field(..., description="RSA public exponent e")
    modulus_hex: str = Field(..., description="RSA modulus N as hex (big-endian, fixed width)")
    fingerprint_sha256: str = Field(..., description="SHA-256 fingerprint of DER public key (hex)")
    hash_algorithm: str = Field(HASH_ALGORITHM_NAME, description="EMSA-PSS hash algorithm")
    mgf: str = Field("MGF1-SHA-384", description="Mask generation function")
    pss_salt_length: int = Field(PSS_SALT_LENGTH, description="EMSA-PSS salt length in bytes")


class CredentialIssueRequest(BaseModel):
    """Client blinds the canonical credential message and submits m'."""

    elec_id: str = Field(..., min_length=1, max_length=64, description="Election identifier")
    const_code: str = Field(..., min_length=1, max_length=32, description="Constituency code")
    blinded_message: str = Field(
        ...,
        description=(
            "Hex-encoded blinded message representative m' = m * r^e mod N, "
            "fixed width equal to the RSA modulus length"
        ),
    )


class CredentialIssueResponse(BaseModel):
    """Blind signature returned by the issuer."""

    blind_signature: str = Field(
        ...,
        description="Hex-encoded blind signature representative s' = (m')^d mod N",
    )
    issuer_key_id: str = Field(..., description="Identifier of the issuer key used")


credential_router = APIRouter(prefix="/credentials", tags=["Anonymous Credentials (Phase 3B)"])


@credential_router.get(
    "/issuer-key",
    response_model=IssuerKeyResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Issuer Public Key",
    description=(
        "Exposes the issuer's RSA public key (N, e) and its SHA-256 fingerprint for "
        "RFC 9474 RSABSSA-SHA384-PSSZERO-Deterministic credential issuance."
    ),
)
def get_issuer_key():
    """Return issuer public key parameters and fingerprint."""
    km = default_issuer_key_manager
    public_key = km.public_key
    numbers = public_key.public_numbers()
    modulus_len = (public_key.key_size + 7) // 8
    modulus_hex = numbers.n.to_bytes(modulus_len, "big").hex()

    return IssuerKeyResponse(
        issuer_key_id=km.key_id,
        ciphersuite=CIPHERSUITE_NAME,
        key_size=public_key.key_size,
        public_exponent=numbers.e,
        modulus_hex=modulus_hex,
        fingerprint_sha256=km.fingerprint_sha256,
    )


@credential_router.post(
    "/issue",
    response_model=CredentialIssueResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue Blind Credential",
    description=(
        "Validates the authenticated voter's eligibility, enforces one credential per "
        "election and returns a blind signature over the submitted blinded message. "
        "Retransmitting the identical blinded message returns the cached signature."
    ),
)
def issue_credential(
    payload: CredentialIssueRequest,
    response: Response,
    current_voter: VoterModel = Depends(get_current_voter),
    db: Session = Depends(get_db),
):
    """Issue (or idempotently replay) a blind signature for the voter."""
    if not _HEX_RE.match(payload.blinded_message) or len(payload.blinded_message) % 2 != 0:
        raise InvalidBlindedMessageError("blinded_message must be an even-length hex string.")

    try:
        blinded_bytes = bytes.fromhex(payload.blinded_message)
    except ValueError:
        raise InvalidBlindedMessageError("blinded_message is not valid hex.")

    voter_id = current_voter.voter_id
    service = CredentialIssuanceService(db)
    signature_hex, created = service.issue_credential(
        voter_id=voter_id,
        election_id=payload.elec_id,
        constituency_code=payload.const_code,
        blinded_message=blinded_bytes,
    )

    if not created:
        response.status_code = status.HTTP_200_OK

    return CredentialIssueResponse(
        blind_signature=signature_hex,
        issuer_key_id=default_issuer_key_manager.key_id,
    )
