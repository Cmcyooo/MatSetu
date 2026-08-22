"""
ChainVote Identity Realm - Session Repository
Data access layer for active and revoked voter sessions.
"""

from datetime import datetime, timezone
from typing import Optional, List
from sqlalchemy.orm import Session
from sqlalchemy import select, update
from src.identity.models.session import SessionModel
from src.common.security import utc_now


class SessionRepository:
    """Repository handling database operations for SessionModel."""

    def __init__(self, db: Session):
        self.db = db

    def create(self, session: SessionModel) -> SessionModel:
        """Persist a new session record."""
        self.db.add(session)
        self.db.commit()
        self.db.refresh(session)
        return session

    def get_by_token_hash(self, token_hash: str) -> Optional[SessionModel]:
        """Fetch session matching token hash."""
        stmt = select(SessionModel).where(SessionModel.token_hash == token_hash)
        return self.db.scalars(stmt).first()

    def get_by_session_id(self, session_id: str) -> Optional[SessionModel]:
        """Fetch session by session_id."""
        stmt = select(SessionModel).where(SessionModel.session_id == session_id)
        return self.db.scalars(stmt).first()

    def get_active_session_by_token_hash(self, token_hash: str) -> Optional[SessionModel]:
        """
        Fetch an active, non-expired, non-revoked session.
        """
        now = utc_now()
        stmt = select(SessionModel).where(
            SessionModel.token_hash == token_hash,
            SessionModel.is_revoked == False,
            SessionModel.expires_at > now,
        )
        return self.db.scalars(stmt).first()

    def revoke_session(self, session: SessionModel) -> SessionModel:
        """Mark a session as revoked."""
        session.is_revoked = True
        self.db.commit()
        self.db.refresh(session)
        return session

    def revoke_all_for_voter(self, voter_id: str) -> int:
        """Revoke all active sessions for a voter (e.g. after password reset or security breach)."""
        stmt = (
            update(SessionModel)
            .where(
                SessionModel.voter_id == voter_id,
                SessionModel.is_revoked == False,
            )
            .values(is_revoked=True)
        )
        result = self.db.execute(stmt)
        self.db.commit()
        return result.rowcount

    def update_activity(self, session: SessionModel) -> None:
        """Update last activity timestamp on an active session."""
        session.last_activity_at = utc_now()
        self.db.commit()
