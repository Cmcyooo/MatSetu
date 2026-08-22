"""
ChainVote Identity Realm - Voter Model
SQLAlchemy model for synthetic voter records.
NOTE: Strictly decoupled from ballot, vote, and candidate choice data.
"""

from datetime import datetime, date
from typing import Optional
from sqlalchemy import String, Integer, Boolean, DateTime, Date, Index
from sqlalchemy.orm import Mapped, mapped_column
from src.common.database import Base
from src.common.security import utc_now


class VoterModel(Base):
    __tablename__ = "voters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    voter_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    epic_number: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    date_of_birth: Mapped[date] = mapped_column(Date, nullable=False)
    constituency_code: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    state_code: Mapped[str] = mapped_column(String(8), index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    
    # Password security (Argon2id hash string)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    
    # MFA Configuration (Base32 TOTP secret)
    mfa_secret: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    
    # Account & Eligibility Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_eligible: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    
    # Brute-force & Lockout Counters
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    
    # Timestamps
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, onupdate=utc_now, nullable=False
    )

    __table_args__ = (
        Index("ix_voters_constituency_eligibility", "constituency_code", "is_eligible"),
    )
