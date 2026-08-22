"""
ChainVote Identity Realm - Rate Limiter & Lockout Subsystem
Implements sliding-window rate limiting and brute-force lockout tracking.
"""

import time
import threading
from typing import Dict, List, Tuple
from src.config import settings


class RateLimiter:
    """Thread-safe sliding-window rate limiter and brute-force tracking."""

    def __init__(
        self,
        default_window_seconds: int = settings.RATE_LIMIT_WINDOW_SECONDS,
        default_max_requests: int = settings.RATE_LIMIT_MAX_REQUESTS,
        max_failed_attempts: int = settings.MAX_FAILED_LOGIN_ATTEMPTS,
        lockout_duration_seconds: int = settings.LOCKOUT_DURATION_SECONDS,
    ):
        self._window_seconds = default_window_seconds
        self._max_requests = default_max_requests
        self._max_failed_attempts = max_failed_attempts
        self._lockout_duration = lockout_duration_seconds
        
        self._lock = threading.Lock()
        # key -> list of timestamps
        self._requests: Dict[str, List[float]] = {}
        # identifier -> (failed_count, locked_until_ts)
        self._lockouts: Dict[str, Tuple[int, float]] = {}

    def check_rate_limit(
        self,
        key: str,
        max_requests: int = None,
        window_seconds: int = None,
    ) -> bool:
        """
        Check if key has exceeded request rate.
        Returns True if ALLOWED, False if RATE LIMITED.
        """
        limit = max_requests or self._max_requests
        window = window_seconds or self._window_seconds
        now = time.time()
        
        with self._lock:
            timestamps = self._requests.get(key, [])
            # Filter timestamps within window
            timestamps = [t for t in timestamps if now - t < window]
            
            if len(timestamps) >= limit:
                self._requests[key] = timestamps
                return False
            
            timestamps.append(now)
            self._requests[key] = timestamps
            return True

    def record_failed_attempt(self, identifier: str) -> Tuple[bool, int]:
        """
        Record a failed authentication attempt for an identifier.
        Returns (is_locked_out, retry_after_seconds).
        """
        now = time.time()
        with self._lock:
            count, locked_until = self._lockouts.get(identifier, (0, 0.0))
            
            if locked_until > now:
                return True, int(locked_until - now)
            
            count += 1
            if count >= self._max_failed_attempts:
                locked_until = now + self._lockout_duration
                self._lockouts[identifier] = (count, locked_until)
                return True, self._lockout_duration
            
            self._lockouts[identifier] = (count, 0.0)
            return False, 0

    def check_lockout(self, identifier: str) -> Tuple[bool, int]:
        """
        Check if an identifier is currently locked out.
        Returns (is_locked_out, remaining_seconds).
        """
        now = time.time()
        with self._lock:
            count, locked_until = self._lockouts.get(identifier, (0, 0.0))
            if locked_until > now:
                return True, int(locked_until - now)
            return False, 0

    def reset_failed_attempts(self, identifier: str) -> None:
        """Reset failed attempt counters upon successful login."""
        with self._lock:
            if identifier in self._lockouts:
                del self._lockouts[identifier]

    def reset_all(self) -> None:
        """Clear all rate limit and lockout state (used primarily in test teardown)."""
        with self._lock:
            self._requests.clear()
            self._lockouts.clear()


# Global singleton instance
rate_limiter = RateLimiter()
