"""
ChainVote Identity Realm - Security Audit Log Model
SQLAlchemy model for recording structured, tamper-evident security telemetry.
NOTE: Zero-PII and zero-secret logging policy strictly enforced.
"""

from datetime import datetime
from typing import Optional
from sqlalchemy import String, Integer, DateTime, Text, Index
from sqlalchemy.orm import Mapped, mapped_column
from src.common.database import Base
from src.common.security import utc_now


class SecurityAuditLogModel(Base):
    __tablename__ = "security_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    
    # Anonymized / Pseudonymous voter identifier if known
    voter_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    
    # Salted hash of client IP to prevent direct IP profiling while enabling anomaly clustering
    client_ip_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    
    # JSON-encoded sanitized metadata string
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_audit_event_timestamp", "event_type", "timestamp"),
    )
