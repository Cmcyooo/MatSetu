"""
ChainVote Identity Realm - MFA Schemas
Pydantic v2 schemas for TOTP setup and verification.
"""

from pydantic import BaseModel, Field


class MfaSetupResponse(BaseModel):
    """Returned when a voter initiates TOTP MFA setup."""
    secret: str = Field(
        ...,
        description="Base32 TOTP secret key (to be stored in Authenticator app). Displayed strictly once.",
    )
    provisioning_uri: str = Field(
        ...,
        description="Standard otpauth:// URI for QR code generation in client authenticator apps",
    )
    message: str = (
        "MFA setup initiated. Enter the 6-digit code from your authenticator app to finalize."
    )


class MfaVerifySetupRequest(BaseModel):
    """Request to verify initial MFA setup code and activate MFA on the account."""
    totp_code: str = Field(
        ...,
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$",
        description="6-digit TOTP verification code",
        examples=["123456"],
    )


class MfaVerifyLoginRequest(BaseModel):
    """Request to verify TOTP code during secondary login step."""
    mfa_challenge_token: str = Field(
        ...,
        description="Temporary challenge token issued by /auth/login endpoint",
    )
    totp_code: str = Field(
        ...,
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$",
        description="6-digit TOTP verification code",
        examples=["123456"],
    )


class MfaStatusResponse(BaseModel):
    """Status of MFA enrollment for the authenticated voter."""
    mfa_enabled: bool
    message: str
