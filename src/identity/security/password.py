"""
ChainVote Identity Realm - Password Security Subsystem
Implements Argon2id password hashing compliant with OWASP and Phase 1 specifications.
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from src.config import settings


class PasswordService:
    """Argon2id password hashing and verification service."""

    def __init__(
        self,
        time_cost: int = settings.ARGON2_TIME_COST,
        memory_cost: int = settings.ARGON2_MEMORY_COST,
        parallelism: int = settings.ARGON2_PARALLELISM,
        hash_len: int = settings.ARGON2_HASH_LEN,
        salt_len: int = settings.ARGON2_SALT_LEN,
    ):
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len,
        )

    def hash_password(self, plain_password: str) -> str:
        """Hash a plaintext password using Argon2id."""
        if not plain_password or not isinstance(plain_password, str):
            raise ValueError("Password must be a non-empty string.")
        return self._hasher.hash(plain_password)

    def verify_password(self, hash_str: str, plain_password: str) -> bool:
        """
        Verify a plaintext password against an Argon2id hash.
        Performs constant-time verification to prevent timing side-channels.
        """
        if not hash_str or not plain_password:
            return False
        try:
            return self._hasher.verify(hash_str, plain_password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, hash_str: str) -> bool:
        """Check if a hash needs to be upgraded to match current Argon2id parameters."""
        try:
            return self._hasher.check_needs_rehash(hash_str)
        except Exception:
            return True


# Global singleton instance
password_service = PasswordService()
