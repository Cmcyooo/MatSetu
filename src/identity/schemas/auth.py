"""
ChainVote Identity Realm - Authentication Schemas
Pydantic v2 schemas for login, MFA challenges, and session management.
"""

from typing import Optional, Literal
from pydantic import BaseModel, Field
from src.identity.schemas.voter import VoterProfileResponse


class LoginRequest(BaseModel):
    """Schema for voter login initiation."""
    voter_identifier: str = Field(
        ...,
        description="Voter identifier (voter_id, epic_number, or email)",
        examples=["CV-MOCK-000001", "MOCK-IND-KA-094181", "aarav.demo@example.org"],
    )
    password: str = Field(
        ...,
        description="Plaintext password submitted over encrypted channel",
    )


class LoginResponse(BaseModel):
    """Response returned upon authentication attempt."""
    status: Literal["SUCCESS", "MFA_REQUIRED"]
    message: str
    session_token: Optional[str] = Field(
        None,
        description="Bearer session token returned when authentication is complete",
    )
    token_type: Optional[str] = Field("bearer", description="Token type")
    expires_in_seconds: Optional[int] = Field(
        None, description="Session token validity in seconds"
    )
    mfa_challenge_token: Optional[str] = Field(
        None,
        description="Short-lived challenge token required to complete MFA step if enabled",
    )
    voter: Optional[VoterProfileResponse] = Field(
        None, description="Authenticated voter profile"
    )


class LogoutResponse(BaseModel):
    """Response returned upon successful session termination."""
    message: str = "Session successfully terminated and revoked."
    session_id: str
