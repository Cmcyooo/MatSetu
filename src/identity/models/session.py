"""
ChainVote Identity Realm - Session Model
SQLAlchemy model for managing authenticated voter sessions.
"""

from datetime import datetime
from sqlalchemy import String, Integer, Boolean, DateTime, Index
from sqlalchemy.orm import Mapped, mapped_column
from src.common.database import Base
from src.common.security import utc_now


class SessionModel(Base):
    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    voter_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    
    # Store SHA-256 hash of the bearer token so stolen DB dumps do not expose valid tokens
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_activity_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, onupdate=utc_now, nullable=False
    )

    __table_args__ = (
        Index("ix_sessions_voter_active", "voter_id", "is_revoked", "expires_at"),
    )
