"""
ChainVote Identity Realm - Security Audit Repository
Data access layer for security telemetry and audit event logs.
"""

from typing import List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import select, desc
from src.identity.models.audit_log import SecurityAuditLogModel


class AuditRepository:
    """Repository handling persistence and queries for SecurityAuditLogModel."""

    def __init__(self, db: Session):
        self.db = db

    def record_event(self, log_entry: SecurityAuditLogModel) -> SecurityAuditLogModel:
        """Persist a sanitized security audit event."""
        self.db.add(log_entry)
        self.db.commit()
        self.db.refresh(log_entry)
        return log_entry

    def get_recent_events(
        self,
        limit: int = 100,
        offset: int = 0,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> List[SecurityAuditLogModel]:
        """Fetch recent security audit logs with optional filtering."""
        stmt = select(SecurityAuditLogModel).order_by(desc(SecurityAuditLogModel.timestamp))
        if event_type:
            stmt = stmt.where(SecurityAuditLogModel.event_type == event_type)
        if severity:
            stmt = stmt.where(SecurityAuditLogModel.severity == severity)
        stmt = stmt.offset(offset).limit(limit)
        return list(self.db.scalars(stmt).all())
