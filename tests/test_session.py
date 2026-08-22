"""
Tests for Session Management & Access Control
"""

from datetime import datetime, timedelta
import pytest
from fastapi import status
from src.identity.models.session import SessionModel


def test_protected_endpoint_with_valid_session(client, sample_voter):
    """Test that a valid session token accesses /auth/me successfully."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": sample_voter.voter_id, "password": "SecurePass@2026!"},
    )
    token = login_resp.json()["session_token"]

    headers = {"Authorization": f"Bearer {token}"}
    me_resp = client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == status.HTTP_200_OK
    assert me_resp.json()["voter_id"] == sample_voter.voter_id
    assert me_resp.json()["email"] == sample_voter.email


def test_protected_endpoint_missing_token(client):
    """Test that missing Authorization header returns 401 Unauthorized."""
    response = client.get("/api/v1/auth/me")
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


def test_protected_endpoint_invalid_token(client):
    """Test that forged or non-existent token returns 401 Unauthorized."""
    headers = {"Authorization": "Bearer non_existent_token_123456789"}
    response = client.get("/api/v1/auth/me", headers=headers)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


def test_logout_revokes_session(client, sample_voter):
    """Test that calling /auth/logout immediately invalidates the bearer token."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": sample_voter.voter_id, "password": "SecurePass@2026!"},
    )
    token = login_resp.json()["session_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Verify session is active
    assert client.get("/api/v1/auth/me", headers=headers).status_code == status.HTTP_200_OK

    # Logout
    logout_resp = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == status.HTTP_200_OK
    assert "revoked" in logout_resp.json()["message"]

    # Verify session is no longer active
    assert client.get("/api/v1/auth/me", headers=headers).status_code == status.HTTP_401_UNAUTHORIZED


def test_expired_session_rejected(client, db_session, sample_voter):
    """Test that an expired session record is rejected."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": sample_voter.voter_id, "password": "SecurePass@2026!"},
    )
    token = login_resp.json()["session_token"]

    # Manually expire the session in the database
    from src.identity.security.token_manager import token_manager
    from src.common.security import utc_now
    token_hash = token_manager.hash_token(token)
    session_rec = db_session.query(SessionModel).filter_by(token_hash=token_hash).first()
    session_rec.expires_at = utc_now() - timedelta(minutes=10)
    db_session.commit()

    headers = {"Authorization": f"Bearer {token}"}
    response = client.get("/api/v1/auth/me", headers=headers)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
