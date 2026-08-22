"""
ChainVote Identity Realm - Voter Schemas
Pydantic v2 schemas for voter registration and profiles.
NOTE: Zero ballot or candidate fields exist in this domain.
"""

from datetime import date, datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
import re


class VoterRegisterRequest(BaseModel):
    """Schema for synthetic mock voter registration."""
    epic_number: str = Field(
        ...,
        description="Synthetic EPIC-like voter identifier (e.g. MOCK-IND-KA-094181)",
        examples=["MOCK-IND-KA-094181"],
    )
    full_name: str = Field(
        ...,
        min_length=2,
        max_length=150,
        description="Mock voter full name",
        examples=["Rohan Sharma (Demo Citizen)"],
    )
    date_of_birth: date = Field(
        ...,
        description="Date of birth for age eligibility verification",
        examples=["1995-06-15"],
    )
    constituency_code: str = Field(
        ...,
        min_length=2,
        max_length=32,
        description="Parliamentary / Assembly constituency code (e.g. KA-PC-26)",
        examples=["KA-PC-26"],
    )
    state_code: str = Field(
        ...,
        min_length=2,
        max_length=4,
        description="Two-letter state / UT code (e.g. KA, DL, MH)",
        examples=["KA"],
    )
    email: EmailStr = Field(
        ...,
        description="Voter email address for simulated notifications",
        examples=["rohan.demo@example.org"],
    )
    password: str = Field(
        ...,
        min_length=8,
        max_length=128,
        description="Strong voter password",
    )

    @field_validator("epic_number")
    @classmethod
    def validate_epic(cls, v: str) -> str:
        clean = v.strip().upper()
        if not clean.startswith("MOCK-"):
            raise ValueError(
                "In this prototype, all EPIC numbers must start with 'MOCK-' to ensure synthetic distinction."
            )
        return clean

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not re.search(r"[a-z]", v):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not re.search(r"[0-9]", v):
            raise ValueError("Password must contain at least one number.")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", v):
            raise ValueError("Password must contain at least one special character.")
        return v


class VoterProfileResponse(BaseModel):
    """Publicly safe view of a voter profile. Excludes password hashes and MFA secrets."""
    model_config = ConfigDict(from_attributes=True)

    voter_id: str
    epic_number: str
    full_name: str
    constituency_code: str
    state_code: str
    email: str
    is_active: bool
    is_eligible: bool
    mfa_enabled: bool
    created_at: datetime


class VoterRegisterResponse(BaseModel):
    """Response returned upon successful voter registration."""
    voter_id: str
    epic_number: str
    full_name: str
    constituency_code: str
    state_code: str
    email: str
    is_active: bool
    is_eligible: bool
    mfa_enabled: bool
    created_at: datetime
    message: str = "Mock voter successfully registered."


from src.common.security import utc_now


class EligibilityResponse(BaseModel):
    """Result of deterministic voter eligibility evaluation."""
    voter_id: str
    epic_number: str
    constituency_code: str
    is_eligible: bool
    reason: str
    evaluation_timestamp: datetime = Field(default_factory=utc_now)
