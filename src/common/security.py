"""
ChainVote Common - Security & Datetime Utilities
"""

from datetime import datetime, timezone


def utc_now() -> datetime:
    """Return current naive UTC datetime for database compatibility."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
