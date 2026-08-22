"""
ChainVote Identity Realm - Domain Exceptions
Provides standardized error codes and exception classes.
"""

from typing import Optional, Dict, Any


class ChainVoteError(Exception):
    """Base exception for all ChainVote domain errors."""

    def __init__(
        self,
        message: str,
        code: str = "INTERNAL_ERROR",
        status_code: int = 500,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}


class DuplicateVoterError(ChainVoteError):
    """Raised when registering a voter with an existing EPIC, email, or ID."""

    def __init__(self, message: str = "A voter record with these attributes already exists."):
        super().__init__(
            message=message,
            code="DUPLICATE_VOTER_RECORD",
            status_code=409,
        )


class AuthenticationFailedError(ChainVoteError):
    """Raised when authentication credentials fail validation."""

    def __init__(self, message: str = "Invalid identifier or password."):
        super().__init__(
            message=message,
            code="AUTHENTICATION_FAILED",
            status_code=401,
        )


class AccountLockedError(ChainVoteError):
    """Raised when an account is temporarily locked due to excessive failed attempts."""

    def __init__(self, retry_after_seconds: int = 300):
        super().__init__(
            message=f"Account is temporarily locked due to multiple failed attempts. Please retry after {retry_after_seconds} seconds.",
            code="ACCOUNT_LOCKED",
            status_code=423,
            details={"retry_after_seconds": retry_after_seconds},
        )


class AccountInactiveError(ChainVoteError):
    """Raised when the voter account is marked inactive/suspended."""

    def __init__(self, message: str = "Voter account is inactive or suspended."):
        super().__init__(
            message=message,
            code="ACCOUNT_INACTIVE",
            status_code=403,
        )


class IneligibleVoterError(ChainVoteError):
    """Raised when a voter fails eligibility criteria."""

    def __init__(self, reason: str = "Voter is not eligible to participate."):
        super().__init__(
            message=f"Eligibility check failed: {reason}",
            code="INELIGIBLE_VOTER",
            status_code=403,
            details={"reason": reason},
        )


class MfaRequiredError(ChainVoteError):
    """Raised when MFA verification is required to complete authentication."""

    def __init__(self, challenge_token: str):
        super().__init__(
            message="Multi-Factor Authentication (MFA) verification required.",
            code="MFA_REQUIRED",
            status_code=401,
            details={"challenge_token": challenge_token},
        )


class InvalidMfaCodeError(ChainVoteError):
    """Raised when an invalid or expired TOTP code is provided."""

    def __init__(self, message: str = "Invalid or expired MFA verification code."):
        super().__init__(
            message=message,
            code="INVALID_MFA_CODE",
            status_code=401,
        )


class InvalidSessionError(ChainVoteError):
    """Raised when a session token is invalid, expired, or revoked."""

    def __init__(self, message: str = "Session token is invalid or has expired."):
        super().__init__(
            message=message,
            code="INVALID_SESSION",
            status_code=401,
        )


class RateLimitExceededError(ChainVoteError):
    """Raised when client exceeds allowed request thresholds."""

    def __init__(self, retry_after_seconds: int = 60):
        super().__init__(
            message=f"Rate limit exceeded. Please retry after {retry_after_seconds} seconds.",
            code="RATE_LIMIT_EXCEEDED",
            status_code=429,
            details={"retry_after_seconds": retry_after_seconds},
        )


class VoterNotFoundError(ChainVoteError):
    """Raised when a voter record is not found."""

    def __init__(self, message: str = "Voter record not found."):
        super().__init__(
            message=message,
            code="VOTER_NOT_FOUND",
            status_code=404,
        )
