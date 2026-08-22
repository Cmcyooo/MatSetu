"""
ChainVote Identity Realm - Token & Session Security Manager
Handles cryptographically secure token generation, hashing, and HMAC-signed MFA challenges.
"""

import hashlib
import hmac
import json
import base64
import secrets
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any
from src.config import settings


class TokenManager:
    """Manages session tokens and short-lived MFA challenge tokens."""

    @staticmethod
    def generate_bearer_token(num_bytes: int = 32) -> str:
        """Generate a 256-bit CSPRNG URL-safe bearer token."""
        return secrets.token_urlsafe(num_bytes)

    @staticmethod
    def hash_token(token: str) -> str:
        """
        Compute SHA-256 hash of a bearer token for safe database persistence.
        Ensures a database breach cannot directly harvest active session tokens.
        """
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def hash_ip(ip_address: Optional[str]) -> Optional[str]:
        """
        Compute a keyed hash of client IP for privacy-preserving security logging.
        Prevents raw IP storage while enabling telemetry anomaly clustering.
        """
        if not ip_address:
            return None
        return hmac.new(
            settings.SESSION_SECRET_KEY.encode("utf-8"),
            ip_address.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:16]

    @staticmethod
    def create_mfa_challenge_token(voter_id: str, lifetime_seconds: int = settings.MFA_CHALLENGE_LIFETIME_SECONDS) -> str:
        """
        Create a tamper-evident, short-lived HMAC-signed challenge token for MFA login step.
        """
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=lifetime_seconds)
        payload = {
            "voter_id": voter_id,
            "exp": int(expires_at.timestamp()),
            "nonce": secrets.token_hex(8),
            "purpose": "MFA_LOGIN_CHALLENGE",
        }
        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("utf-8").rstrip("=")
        
        signature = hmac.new(
            settings.SESSION_SECRET_KEY.encode("utf-8"),
            payload_b64.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        
        return f"{payload_b64}.{signature}"

    @staticmethod
    def verify_mfa_challenge_token(token: str) -> Optional[Dict[str, Any]]:
        """
        Verify an MFA challenge token signature and expiration.
        Returns payload dict if valid, None otherwise.
        """
        if not token or "." not in token:
            return None
        try:
            payload_b64, signature = token.split(".", 1)
            # Verify HMAC signature in constant time
            expected_sig = hmac.new(
                settings.SESSION_SECRET_KEY.encode("utf-8"),
                payload_b64.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            
            if not hmac.compare_digest(signature, expected_sig):
                return None
            
            # Decode payload
            padding = "=" * ((4 - len(payload_b64) % 4) % 4)
            payload_bytes = base64.urlsafe_b64decode(payload_b64 + padding)
            payload = json.loads(payload_bytes.decode("utf-8"))
            
            if payload.get("purpose") != "MFA_LOGIN_CHALLENGE":
                return None
            
            # Check expiration
            exp = payload.get("exp", 0)
            now_ts = int(datetime.now(timezone.utc).timestamp())
            if now_ts > exp:
                return None
            
            return payload
        except Exception:
            return None


# Global singleton instance
token_manager = TokenManager()
