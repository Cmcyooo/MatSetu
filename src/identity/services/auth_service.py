"""
ChainVote Identity Realm - Authentication & Session Orchestration Service
Handles login, lockout defense, Argon2id verification, TOTP MFA, and session lifecycle.
"""

import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, Tuple
from sqlalchemy.orm import Session
from src.config import settings
from src.common.security import utc_now
from src.identity.models.voter import VoterModel
from src.identity.models.session import SessionModel
from src.identity.repositories.voter_repo import VoterRepository
from src.identity.repositories.session_repo import SessionRepository
from src.identity.services.audit_service import AuditService
from src.identity.services.eligibility_service import EligibilityService
from src.identity.security.password import password_service
from src.identity.security.mfa import mfa_service
from src.identity.security.token_manager import token_manager
from src.identity.security.rate_limiter import rate_limiter
from src.identity.schemas.auth import LoginResponse
from src.identity.schemas.voter import VoterProfileResponse
from src.common.exceptions import (
    AuthenticationFailedError,
    AccountLockedError,
    AccountInactiveError,
    IneligibleVoterError,
    InvalidMfaCodeError,
    InvalidSessionError,
    VoterNotFoundError,
)


class AuthService:
    """Orchestrates authentication, MFA challenge flows, and session management."""

    # Dummy Argon2id hash for constant-time failure response against timing analysis
    _DUMMY_HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$pU9XhG9P+qL0XhG9P+qL0XhG9P+qL0XhG9P+qL0XhG8"

    def __init__(self, db: Session):
        self.db = db
        self.voter_repo = VoterRepository(db)
        self.session_repo = SessionRepository(db)
        self.audit_service = AuditService(db)
        self.eligibility_service = EligibilityService(db)

    def _create_session(self, voter: VoterModel) -> Tuple[str, SessionModel]:
        """Generate a cryptographically secure session token and persist its SHA-256 hash."""
        raw_token = token_manager.generate_bearer_token(32)
        token_hash = token_manager.hash_token(raw_token)
        now = utc_now()
        expires_at = now + timedelta(seconds=settings.SESSION_LIFETIME_SECONDS)

        session_record = SessionModel(
            session_id=f"sess-{uuid.uuid4().hex[:16]}",
            voter_id=voter.voter_id,
            token_hash=token_hash,
            is_revoked=False,
            created_at=now,
            expires_at=expires_at,
            last_activity_at=now,
        )
        self.session_repo.create(session_record)
        return raw_token, session_record

    def login(
        self,
        identifier: str,
        plain_password: str,
        client_ip: Optional[str] = None,
    ) -> LoginResponse:
        """
        Execute Primary Authentication Flow:
        1. Rate limit & lockout check.
        2. Voter lookup (constant-time behavior).
        3. Argon2id password verification.
        4. Account active & eligibility check.
        5. MFA routing (issue challenge vs create session).
        """
        clean_id = identifier.strip()

        # 1. Check brute-force lockout
        is_locked, remaining = rate_limiter.check_lockout(clean_id)
        if is_locked:
            self.audit_service.log_event(
                event_type="AUTH_BLOCKED_LOCKED_ACCOUNT",
                severity="WARNING",
                voter_id=clean_id,
                client_ip=client_ip,
                details={"remaining_lockout_seconds": remaining},
            )
            raise AccountLockedError(retry_after_seconds=remaining)

        # 2. Look up voter
        voter = self.voter_repo.find_by_identifier(clean_id)

        if not voter:
            # Perform dummy verification to neutralize timing oracle for account enumeration
            password_service.verify_password(self._DUMMY_HASH, plain_password)
            is_locked, retry_sec = rate_limiter.record_failed_attempt(clean_id)
            self.audit_service.log_event(
                event_type="AUTH_FAILED_USER_NOT_FOUND",
                severity="WARNING",
                client_ip=client_ip,
                details={"identifier": clean_id[:4] + "***"},
            )
            if is_locked:
                raise AccountLockedError(retry_after_seconds=retry_sec)
            raise AuthenticationFailedError("Invalid voter identifier or password.")

        # 3. Verify Argon2id Password
        is_valid_pw = password_service.verify_password(voter.password_hash, plain_password)
        if not is_valid_pw:
            voter.failed_login_attempts += 1
            is_locked, retry_sec = rate_limiter.record_failed_attempt(voter.voter_id)
            
            if is_locked:
                voter.locked_until = utc_now() + timedelta(seconds=retry_sec)
                self.voter_repo.update(voter)
                self.audit_service.log_event(
                    event_type="AUTH_ACCOUNT_LOCKOUT_TRIGGERED",
                    severity="CRITICAL",
                    voter_id=voter.voter_id,
                    client_ip=client_ip,
                    details={"failed_attempts": voter.failed_login_attempts},
                )
                raise AccountLockedError(retry_after_seconds=retry_sec)

            self.voter_repo.update(voter)
            self.audit_service.log_event(
                event_type="AUTH_FAILED_INCORRECT_PASSWORD",
                severity="WARNING",
                voter_id=voter.voter_id,
                client_ip=client_ip,
                details={"failed_attempts": voter.failed_login_attempts},
            )
            raise AuthenticationFailedError("Invalid voter identifier or password.")

        # 4. Check Account Active Status
        if not voter.is_active:
            self.audit_service.log_event(
                event_type="AUTH_FAILED_INACTIVE_ACCOUNT",
                severity="WARNING",
                voter_id=voter.voter_id,
                client_ip=client_ip,
            )
            raise AccountInactiveError("Voter account is inactive or suspended.")

        # 5. Check Eligibility
        is_eligible, elig_reason = self.eligibility_service.evaluate(voter)
        if not is_eligible:
            self.audit_service.log_event(
                event_type="AUTH_FAILED_INELIGIBLE_VOTER",
                severity="WARNING",
                voter_id=voter.voter_id,
                client_ip=client_ip,
                details={"reason": elig_reason},
            )
            raise IneligibleVoterError(elig_reason)

        # Reset failed attempts upon successful password verification
        voter.failed_login_attempts = 0
        voter.locked_until = None
        self.voter_repo.update(voter)
        rate_limiter.reset_failed_attempts(voter.voter_id)

        # 6. MFA Routing
        if voter.mfa_enabled and voter.mfa_secret:
            challenge_token = token_manager.create_mfa_challenge_token(voter.voter_id)
            self.audit_service.log_event(
                event_type="AUTH_MFA_CHALLENGE_ISSUED",
                severity="INFO",
                voter_id=voter.voter_id,
                client_ip=client_ip,
            )
            return LoginResponse(
                status="MFA_REQUIRED",
                message="Password verified. Please enter the 6-digit TOTP code from your authenticator app.",
                mfa_challenge_token=challenge_token,
            )

        # 7. Issue Session (MFA not enrolled)
        raw_session_token, session_rec = self._create_session(voter)
        self.audit_service.log_event(
            event_type="AUTH_SUCCESS_PASSWORD_ONLY",
            severity="INFO",
            voter_id=voter.voter_id,
            client_ip=client_ip,
            details={"session_id": session_rec.session_id},
        )

        return LoginResponse(
            status="SUCCESS",
            message="Authentication successful.",
            session_token=raw_session_token,
            token_type="bearer",
            expires_in_seconds=settings.SESSION_LIFETIME_SECONDS,
            voter=VoterProfileResponse.model_validate(voter),
        )

    def verify_mfa_login(
        self,
        challenge_token: str,
        totp_code: str,
        client_ip: Optional[str] = None,
    ) -> LoginResponse:
        """
        Complete Secondary MFA Authentication Step.
        """
        payload = token_manager.verify_mfa_challenge_token(challenge_token)
        if not payload:
            self.audit_service.log_event(
                event_type="AUTH_MFA_CHALLENGE_INVALID_OR_EXPIRED",
                severity="WARNING",
                client_ip=client_ip,
            )
            raise InvalidMfaCodeError("MFA challenge token is invalid or has expired. Please log in again.")

        voter_id = payload["voter_id"]
        voter = self.voter_repo.get_by_voter_id(voter_id)
        if not voter or not voter.mfa_secret or not voter.mfa_enabled:
            raise AuthenticationFailedError("MFA is not configured for this account.")

        is_valid_totp = mfa_service.verify_code(voter.mfa_secret, totp_code)
        if not is_valid_totp:
            self.audit_service.log_event(
                event_type="AUTH_MFA_CODE_VERIFICATION_FAILED",
                severity="WARNING",
                voter_id=voter.voter_id,
                client_ip=client_ip,
            )
            raise InvalidMfaCodeError("Invalid 6-digit TOTP verification code.")

        # Issue Session
        raw_session_token, session_rec = self._create_session(voter)
        self.audit_service.log_event(
            event_type="AUTH_SUCCESS_MFA_VERIFIED",
            severity="INFO",
            voter_id=voter.voter_id,
            client_ip=client_ip,
            details={"session_id": session_rec.session_id},
        )

        return LoginResponse(
            status="SUCCESS",
            message="MFA authentication verified successfully.",
            session_token=raw_session_token,
            token_type="bearer",
            expires_in_seconds=settings.SESSION_LIFETIME_SECONDS,
            voter=VoterProfileResponse.model_validate(voter),
        )

    def setup_mfa(self, voter_id: str, client_ip: Optional[str] = None) -> Tuple[str, str]:
        """
        Initiate TOTP MFA enrollment for an authenticated voter.
        Returns (base32_secret, provisioning_uri).
        """
        voter = self.voter_repo.get_by_voter_id(voter_id)
        if not voter:
            raise VoterNotFoundError("Voter record not found.")

        secret = mfa_service.generate_secret()
        voter.mfa_secret = secret
        voter.mfa_enabled = False  # Not enabled until verified
        self.voter_repo.update(voter)

        uri = mfa_service.get_provisioning_uri(voter.voter_id, secret)

        self.audit_service.log_event(
            event_type="MFA_SETUP_INITIATED",
            severity="INFO",
            voter_id=voter.voter_id,
            client_ip=client_ip,
        )

        return secret, uri

    def verify_and_enable_mfa(
        self,
        voter_id: str,
        totp_code: str,
        client_ip: Optional[str] = None,
    ) -> bool:
        """
        Confirm initial TOTP code to activate MFA on voter record.
        """
        voter = self.voter_repo.get_by_voter_id(voter_id)
        if not voter or not voter.mfa_secret:
            raise InvalidMfaCodeError("MFA setup was not initiated.")

        is_valid = mfa_service.verify_code(voter.mfa_secret, totp_code)
        if not is_valid:
            self.audit_service.log_event(
                event_type="MFA_SETUP_VERIFICATION_FAILED",
                severity="WARNING",
                voter_id=voter.voter_id,
                client_ip=client_ip,
            )
            raise InvalidMfaCodeError("Invalid TOTP verification code. Setup could not be verified.")

        voter.mfa_enabled = True
        self.voter_repo.update(voter)

        self.audit_service.log_event(
            event_type="MFA_SETUP_COMPLETED_ENABLED",
            severity="INFO",
            voter_id=voter.voter_id,
            client_ip=client_ip,
        )
        return True

    def authenticate_session(self, bearer_token: str) -> VoterModel:
        """
        Validate bearer session token and return authenticated VoterModel.
        """
        if not bearer_token:
            raise InvalidSessionError("Bearer session token is missing.")

        token_hash = token_manager.hash_token(bearer_token)
        session_rec = self.session_repo.get_active_session_by_token_hash(token_hash)

        if not session_rec:
            raise InvalidSessionError("Session is invalid, expired, or has been revoked.")

        voter = self.voter_repo.get_by_voter_id(session_rec.voter_id)
        if not voter or not voter.is_active:
            raise InvalidSessionError("Voter account is inactive or does not exist.")

        self.session_repo.update_activity(session_rec)
        return voter

    def logout(self, bearer_token: str, client_ip: Optional[str] = None) -> str:
        """
        Revoke active session and log event.
        """
        token_hash = token_manager.hash_token(bearer_token)
        session_rec = self.session_repo.get_by_token_hash(token_hash)

        if session_rec and not session_rec.is_revoked:
            self.session_repo.revoke_session(session_rec)
            self.audit_service.log_event(
                event_type="LOGOUT_SUCCESS",
                severity="INFO",
                voter_id=session_rec.voter_id,
                client_ip=client_ip,
                details={"session_id": session_rec.session_id},
            )
            return session_rec.session_id

        return "unknown_session"
