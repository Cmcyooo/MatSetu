"""
Tests for Mock Voter Registration (FR-REG-01, FR-REG-02)
"""

import pytest
from fastapi import status


def test_valid_voter_registration(client):
    """Test successful mock voter registration with valid attributes."""
    payload = {
        "epic_number": "MOCK-IND-MH-990011",
        "full_name": "Rohan Deshmukh (Demo)",
        "date_of_birth": "1994-08-12",
        "constituency_code": "MH-PC-14",
        "state_code": "MH",
        "email": "rohan.deshmukh@example.org",
        "password": "StrongPassword@2026!",
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == status.HTTP_201_CREATED
    data = response.json()
    assert data["epic_number"] == "MOCK-IND-MH-990011"
    assert data["full_name"] == "Rohan Deshmukh (Demo)"
    assert data["voter_id"].startswith("CV-MOCK-")
    assert data["is_active"] is True
    assert data["is_eligible"] is True
    assert data["mfa_enabled"] is False
    # Ensure sensitive data is not in response
    assert "password" not in data
    assert "password_hash" not in data
    assert "mfa_secret" not in data


def test_registration_duplicate_epic(client, sample_voter):
    """Test that registering with an existing EPIC number fails with 409 Conflict."""
    payload = {
        "epic_number": sample_voter.epic_number,  # Duplicate
        "full_name": "Different Name",
        "date_of_birth": "1995-01-01",
        "constituency_code": "KA-PC-26",
        "state_code": "KA",
        "email": "different_email@example.org",
        "password": "StrongPassword@2026!",
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == status.HTTP_409_CONFLICT
    assert "already exists" in response.json()["detail"]


def test_registration_duplicate_email(client, sample_voter):
    """Test that registering with an existing email fails with 409 Conflict."""
    payload = {
        "epic_number": "MOCK-IND-KA-999888",
        "full_name": "Different Name",
        "date_of_birth": "1995-01-01",
        "constituency_code": "KA-PC-26",
        "state_code": "KA",
        "email": sample_voter.email,  # Duplicate
        "password": "StrongPassword@2026!",
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == status.HTTP_409_CONFLICT


def test_registration_invalid_epic_prefix(client):
    """Test that non-MOCK EPIC numbers are rejected to prevent confusion with real government IDs."""
    payload = {
        "epic_number": "REAL-IND-KA-123456",  # Missing MOCK- prefix
        "full_name": "Test Citizen",
        "date_of_birth": "1990-01-01",
        "constituency_code": "KA-PC-26",
        "state_code": "KA",
        "email": "real.fail@example.org",
        "password": "StrongPassword@2026!",
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_registration_weak_password(client):
    """Test that weak passwords (too short or missing required character classes) are rejected."""
    payload = {
        "epic_number": "MOCK-IND-KA-112233",
        "full_name": "Test Citizen",
        "date_of_birth": "1990-01-01",
        "constituency_code": "KA-PC-26",
        "state_code": "KA",
        "email": "weak.pw@example.org",
        "password": "simplepassword",  # Missing uppercase, number, special char
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
