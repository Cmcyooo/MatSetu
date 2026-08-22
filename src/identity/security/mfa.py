"""
ChainVote Identity Realm - Multi-Factor Authentication Subsystem
Implements standard TOTP (RFC 6238) using pyotp for demonstration MFA.
"""

import pyotp
from src.config import settings


class MfaService:
    """TOTP-based Multi-Factor Authentication manager."""

    @staticmethod
    def generate_secret() -> str:
        """Generate a random 32-character Base32 TOTP secret key."""
        return pyotp.random_base32()

    @staticmethod
    def get_provisioning_uri(voter_id: str, secret: str) -> str:
        """Generate standard otpauth:// URI for authenticator app enrollment."""
        totp = pyotp.TOTP(secret)
        return totp.provisioning_uri(
            name=voter_id,
            issuer_name=settings.APP_NAME,
        )

    @staticmethod
    def verify_code(secret: str, code: str, valid_window: int = 1) -> bool:
        """
        Verify a 6-digit TOTP code against a secret key.
        valid_window=1 allows +/- 30 seconds time drift for realistic mobile clocks.
        """
        if not secret or not code:
            return False
        clean_code = str(code).strip()
        if len(clean_code) != 6 or not clean_code.isdigit():
            return False
        try:
            totp = pyotp.TOTP(secret)
            return totp.verify(clean_code, valid_window=valid_window)
        except Exception:
            return False


# Global singleton instance
mfa_service = MfaService()
