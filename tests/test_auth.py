"""
Tests for Voter Authentication Flow (FR-AUT-01, FR-AUT-02)
"""

import pytest
from fastapi import status


def test_login_with_voter_id_success(client, sample_voter):
    """Test successful primary login using synthetic voter_id."""
    payload = {
        "voter_identifier": sample_voter.voter_id,
        "password": "SecurePass@2026!",
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["status"] == "SUCCESS"
    assert data["session_token"] is not None
    assert data["token_type"] == "bearer"
    assert data["voter"]["voter_id"] == sample_voter.voter_id
    assert "password_hash" not in data["voter"]


def test_login_with_epic_number_success(client, sample_voter):
    """Test successful primary login using synthetic EPIC number."""
    payload = {
        "voter_identifier": sample_voter.epic_number,
        "password": "SecurePass@2026!",
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["status"] == "SUCCESS"
    assert data["session_token"] is not None


def test_login_with_email_success(client, sample_voter):
    """Test successful primary login using registered mock email."""
    payload = {
        "voter_identifier": sample_voter.email,
        "password": "SecurePass@2026!",
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["status"] == "SUCCESS"


def test_login_invalid_password(client, sample_voter):
    """Test login with wrong password fails with 401 Unauthorized."""
    payload = {
        "voter_identifier": sample_voter.voter_id,
        "password": "WrongPassword@2026!",
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Invalid voter identifier or password" in response.json()["message"]


def test_login_unknown_voter(client):
    """Test login with non-existent identifier fails with 401 Unauthorized without account enumeration."""
    payload = {
        "voter_identifier": "CV-MOCK-999999",
        "password": "AnyPassword@2026!",
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Invalid voter identifier or password" in response.json()["message"]


def test_login_inactive_voter(client, db_session, sample_voter):
    """Test that inactive/suspended accounts are rejected with 403 Forbidden."""
    sample_voter.is_active = False
    db_session.commit()

    payload = {
        "voter_identifier": sample_voter.voter_id,
        "password": "SecurePass@2026!",
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert "inactive or suspended" in response.json()["message"]


def test_login_ineligible_voter(client, db_session, sample_voter):
    """Test that ineligible voter accounts are rejected with 403 Forbidden."""
    sample_voter.is_eligible = False
    db_session.commit()

    payload = {
        "voter_identifier": sample_voter.voter_id,
        "password": "SecurePass@2026!",
    }
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert "Eligibility check failed" in response.json()["message"]
