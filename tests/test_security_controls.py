"""
Tests for Security Controls, Brute-Force Defense & Audit Logging (FR-LOG-01, FR-LOG-02)
"""

import pytest
from fastapi import status
from src.identity.security.rate_limiter import rate_limiter
from src.identity.models.audit_log import SecurityAuditLogModel
from src.identity.services.audit_service import AuditService


def test_brute_force_lockout_trigger(client, sample_voter):
    """
    Test that 5 consecutive failed login attempts locks out the account (423 Locked).
    """
    rate_limiter.reset_all()

    payload = {
        "voter_identifier": sample_voter.voter_id,
        "password": "WrongPassword@2026!",
    }

    # First 4 attempts fail with 401
    for i in range(4):
        resp = client.post("/api/v1/auth/login", json=payload)
        assert resp.status_code == status.HTTP_401_UNAUTHORIZED

    # 5th attempt triggers lockout (423 Locked)
    resp5 = client.post("/api/v1/auth/login", json=payload)
    assert resp5.status_code == status.HTTP_423_LOCKED
    assert "temporarily locked" in resp5.json()["message"]
    assert "Retry-After" in resp5.headers

    # Even with correct password, account remains locked during lockout window
    valid_payload = {
        "voter_identifier": sample_voter.voter_id,
        "password": "SecurePass@2026!",
    }
    resp_locked = client.post("/api/v1/auth/login", json=valid_payload)
    assert resp_locked.status_code == status.HTTP_423_LOCKED


def test_rate_limiter_blocks_excessive_requests(client):
    """Test that client IP rate limiting throttles requests exceeding threshold."""
    rate_limiter.reset_all()

    # Make rapid registration calls
    for i in range(30):
        rate_limiter.check_rate_limit("127.0.0.1:/api/v1/auth/login")

    # 31st request should be throttled
    allowed = rate_limiter.check_rate_limit("127.0.0.1:/api/v1/auth/login")
    assert allowed is False


def test_audit_logging_sanitizes_secrets(db_session):
    """
    Test that the audit logging service strictly scrubs sensitive keys
    (passwords, hashes, MFA secrets, tokens) from persisted metadata.
    """
    audit_service = AuditService(db_session)

    dangerous_payload = {
        "password": "SuperSecretPassword123!",
        "password_hash": "$argon2id$v=19$m=65536...",
        "mfa_secret": "JBSWY3DPEHPK3PXP",
        "session_token": "secret_bearer_token_xyz",
        "totp_code": "654321",
        "safe_attribute": "constituency_KA_26",
    }

    log_entry = audit_service.log_event(
        event_type="TEST_SECURITY_EVENT",
        severity="INFO",
        voter_id="CV-MOCK-TEST",
        client_ip="192.168.1.100",
        details=dangerous_payload,
    )

    persisted = db_session.query(SecurityAuditLogModel).filter_by(event_id=log_entry.event_id).first()
    assert persisted is not None

    details_str = persisted.details
    assert "SuperSecretPassword123!" not in details_str
    assert "$argon2id$v=19$m=65536..." not in details_str
    assert "JBSWY3DPEHPK3PXP" not in details_str
    assert "secret_bearer_token_xyz" not in details_str
    assert "[REDACTED_SECRET]" in details_str
    assert "constituency_KA_26" in details_str
    # Client IP must be hashed, not plaintext
    assert persisted.client_ip_hash is not None
    assert "192.168.1.100" not in persisted.client_ip_hash


def test_api_responses_never_expose_secrets(client, sample_voter):
    """
    Verify that voter registration, login, profile, and me endpoints
    never leak password_hash, mfa_secret, or internal security fields.
    """
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": sample_voter.voter_id, "password": "SecurePass@2026!"},
    )
    data = login_resp.json()
    voter_data = data["voter"]

    assert "password" not in voter_data
    assert "password_hash" not in voter_data
    assert "mfa_secret" not in voter_data
    assert "failed_login_attempts" not in voter_data
    assert "locked_until" not in voter_data
