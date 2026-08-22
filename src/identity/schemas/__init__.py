"""
ChainVote Identity Schemas Package
"""

from src.identity.schemas.voter import (
    VoterRegisterRequest,
    VoterRegisterResponse,
    VoterProfileResponse,
    EligibilityResponse,
)
from src.identity.schemas.auth import (
    LoginRequest,
    LoginResponse,
    LogoutResponse,
)
from src.identity.schemas.mfa import (
    MfaSetupResponse,
    MfaVerifySetupRequest,
    MfaVerifyLoginRequest,
    MfaStatusResponse,
)

__all__ = [
    "VoterRegisterRequest",
    "VoterRegisterResponse",
    "VoterProfileResponse",
    "EligibilityResponse",
    "LoginRequest",
    "LoginResponse",
    "LogoutResponse",
    "MfaSetupResponse",
    "MfaVerifySetupRequest",
    "MfaVerifyLoginRequest",
    "MfaStatusResponse",
]
