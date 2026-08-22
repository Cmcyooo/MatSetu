"""
Tests for Voter Eligibility Evaluation (FR-CRD-01)
"""

from datetime import date
import pytest
from fastapi import status
from src.identity.models.voter import VoterModel
from src.identity.services.eligibility_service import EligibilityService


def test_eligibility_service_rules(db_session):
    """Test unit rules of EligibilityService."""
    service = EligibilityService(db_session)

    # 1. Eligible Adult
    voter = VoterModel(
        voter_id="CV-MOCK-E01",
        epic_number="MOCK-IND-KA-001",
        full_name="Adult Citizen",
        date_of_birth=date(1990, 1, 1),
        constituency_code="KA-PC-26",
        state_code="KA",
        email="adult@example.org",
        password_hash="dummy",
        is_active=True,
        is_eligible=True,
    )
    is_elig, reason = service.evaluate(voter)
    assert is_elig is True
    assert "eligible" in reason.lower()

    # 2. Underage Voter (< 18)
    voter.date_of_birth = date(2012, 1, 1)
    is_elig, reason = service.evaluate(voter)
    assert is_elig is False
    assert "underage" in reason.lower()

    # 3. Inactive Account
    voter.date_of_birth = date(1990, 1, 1)
    voter.is_active = False
    is_elig, reason = service.evaluate(voter)
    assert is_elig is False
    assert "inactive" in reason.lower()

    # 4. Ineligible Flag
    voter.is_active = True
    voter.is_eligible = False
    is_elig, reason = service.evaluate(voter)
    assert is_elig is False
    assert "ineligible" in reason.lower()

    # 5. Missing Constituency
    voter.is_eligible = True
    voter.constituency_code = ""
    is_elig, reason = service.evaluate(voter)
    assert is_elig is False
    assert "constituency" in reason.lower()


def test_authenticated_voter_eligibility_endpoint(client, sample_voter):
    """Test GET /voter/eligibility endpoint for authenticated voter."""
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": sample_voter.voter_id, "password": "SecurePass@2026!"},
    )
    token = login_resp.json()["session_token"]
    headers = {"Authorization": f"Bearer {token}"}

    resp = client.get("/api/v1/voter/eligibility", headers=headers)
    assert resp.status_code == status.HTTP_200_OK
    data = resp.json()
    assert data["voter_id"] == sample_voter.voter_id
    assert data["is_eligible"] is True
    assert data["constituency_code"] == sample_voter.constituency_code


def test_eligibility_by_id_endpoint(client, sample_voter):
    """Test GET /voter/eligibility/{voter_id} endpoint."""
    resp = client.get(f"/api/v1/voter/eligibility/{sample_voter.voter_id}")
    assert resp.status_code == status.HTTP_200_OK
    data = resp.json()
    assert data["voter_id"] == sample_voter.voter_id
    assert data["is_eligible"] is True


def test_eligibility_by_id_not_found(client):
    """Test query for non-existent voter returns 404."""
    resp = client.get("/api/v1/voter/eligibility/CV-MOCK-NONEXISTENT")
    assert resp.status_code == status.HTTP_404_NOT_FOUND
