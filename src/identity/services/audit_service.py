"""
ChainVote Identity Realm - Security Audit Service
Centralized security event logger enforcing Zero-PII and zero-secret logging policies.
"""

import json
import uuid
from typing import Optional, Dict, Any
from sqlalchemy.orm import Session
from src.identity.models.audit_log import SecurityAuditLogModel
from src.identity.repositories.audit_repo import AuditRepository
from src.identity.security.token_manager import token_manager


class AuditService:
    """Security audit event service ensuring safe telemetry logging."""

    # Explicit list of keys that must NEVER be persisted in audit logs
    SENSITIVE_KEYS = {
        "password",
        "password_hash",
        "mfa_secret",
        "session_token",
        "token",
        "mfa_challenge_token",
        "totp_code",
        "secret",
        "authorization",
    }

    def __init__(self, db: Session):
        self.repo = AuditRepository(db)

    def _sanitize_details(self, details: Optional[Dict[str, Any]]) -> Optional[str]:
        """Strip all sensitive keys recursively and return serialized JSON."""
        if not details:
            return None

        def _clean_dict(d: Dict[str, Any]) -> Dict[str, Any]:
            cleaned = {}
            for k, v in d.items():
                if k.lower() in self.SENSITIVE_KEYS:
                    cleaned[k] = "[REDACTED_SECRET]"
                elif isinstance(v, dict):
                    cleaned[k] = _clean_dict(v)
                else:
                    cleaned[k] = v
            return cleaned

        return json.dumps(_clean_dict(details), sort_keys=True)

    def log_event(
        self,
        event_type: str,
        severity: str = "INFO",
        voter_id: Optional[str] = None,
        client_ip: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> SecurityAuditLogModel:
        """
        Record a structured security event.
        Hashes client IP and sanitizes all metadata fields.
        """
        log_entry = SecurityAuditLogModel(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            event_type=event_type,
            severity=severity,
            voter_id=voter_id,
            client_ip_hash=token_manager.hash_ip(client_ip),
            details=self._sanitize_details(details),
        )
        return self.repo.record_event(log_entry)
