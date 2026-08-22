"""
ChainVote Identity Realm - Authentication Router
REST endpoints for registration, login, MFA, logout, and session verification.
"""

from typing import Optional
from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session
from src.common.database import get_db
from src.identity.models.voter import VoterModel
from src.identity.schemas.auth import (
    LoginRequest,
    LoginResponse,
    LogoutResponse,
)
from src.identity.schemas.voter import (
    VoterRegisterRequest,
    VoterRegisterResponse,
    VoterProfileResponse,
)
from src.identity.schemas.mfa import (
    MfaSetupResponse,
    MfaVerifySetupRequest,
    MfaVerifyLoginRequest,
    MfaStatusResponse,
)
from src.identity.services.auth_service import AuthService
from src.identity.services.voter_service import VoterService
from src.identity.api.dependencies import (
    get_client_ip,
    enforce_rate_limit,
    get_current_voter,
)
from src.common.exceptions import (
    DuplicateVoterError,
    AuthenticationFailedError,
    AccountLockedError,
    AccountInactiveError,
    IneligibleVoterError,
    InvalidMfaCodeError,
)

auth_router = APIRouter(prefix="/auth", tags=["Authentication & Identity"])


@auth_router.post(
    "/register",
    response_model=VoterRegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register Mock Voter",
    description="Registers a synthetic voter record. Checks EPIC and email uniqueness, hashes password with Argon2id.",
    dependencies=[Depends(enforce_rate_limit)],
)
def register_voter(
    payload: VoterRegisterRequest,
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    voter_service = VoterService(db)
    saved_voter = voter_service.register_voter(payload, client_ip=client_ip)
    return VoterRegisterResponse(
        voter_id=saved_voter.voter_id,
        epic_number=saved_voter.epic_number,
        full_name=saved_voter.full_name,
        constituency_code=saved_voter.constituency_code,
        state_code=saved_voter.state_code,
        email=saved_voter.email,
        is_active=saved_voter.is_active,
        is_eligible=saved_voter.is_eligible,
        mfa_enabled=saved_voter.mfa_enabled,
        created_at=saved_voter.created_at,
    )


@auth_router.post(
    "/login",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate Voter",
    description="Primary login endpoint. Verifies password with Argon2id, checks account active/eligibility status, routes to MFA if enabled.",
    dependencies=[Depends(enforce_rate_limit)],
)
def login_voter(
    payload: LoginRequest,
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    auth_service = AuthService(db)
    return auth_service.login(
        identifier=payload.voter_identifier,
        plain_password=payload.password,
        client_ip=client_ip,
    )


@auth_router.post(
    "/mfa/setup",
    response_model=MfaSetupResponse,
    status_code=status.HTTP_200_OK,
    summary="Initiate MFA Setup",
    description="Generates a fresh TOTP secret key and provisioning URI for enrollment in an authenticator app.",
)
def setup_mfa(
    current_voter: VoterModel = Depends(get_current_voter),
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    auth_service = AuthService(db)
    secret, uri = auth_service.setup_mfa(current_voter.voter_id, client_ip=client_ip)
    return MfaSetupResponse(secret=secret, provisioning_uri=uri)


@auth_router.post(
    "/mfa/verify-setup",
    response_model=MfaStatusResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify & Enable MFA",
    description="Verifies the initial 6-digit TOTP code and activates MFA on the voter account.",
)
def verify_setup_mfa(
    payload: MfaVerifySetupRequest,
    current_voter: VoterModel = Depends(get_current_voter),
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    auth_service = AuthService(db)
    auth_service.verify_and_enable_mfa(
        current_voter.voter_id, payload.totp_code, client_ip=client_ip
    )
    return MfaStatusResponse(
        mfa_enabled=True,
        message="MFA has been successfully verified and enabled on your account.",
    )


@auth_router.post(
    "/mfa/verify-login",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify MFA Challenge during Login",
    description="Validates the temporary MFA challenge token and TOTP code, issuing a full authenticated session.",
    dependencies=[Depends(enforce_rate_limit)],
)
def verify_login_mfa(
    payload: MfaVerifyLoginRequest,
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    auth_service = AuthService(db)
    return auth_service.verify_mfa_login(
        challenge_token=payload.mfa_challenge_token,
        totp_code=payload.totp_code,
        client_ip=client_ip,
    )


@auth_router.post(
    "/logout",
    response_model=LogoutResponse,
    status_code=status.HTTP_200_OK,
    summary="Terminate Session",
    description="Revokes the active bearer session token.",
)
def logout_voter(
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization Bearer token required for logout.",
        )
    bearer_token = authorization.split(" ")[1]
    auth_service = AuthService(db)
    session_id = auth_service.logout(bearer_token, client_ip=client_ip)
    return LogoutResponse(session_id=session_id)


@auth_router.get(
    "/me",
    response_model=VoterProfileResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Authenticated Voter Profile",
    description="Returns the profile of the authenticated voter. Excludes password hashes and secrets.",
)
def get_me(current_voter: VoterModel = Depends(get_current_voter)):
    return VoterProfileResponse.model_validate(current_voter)
