"""
Tests for Multi-Factor Authentication (MFA / TOTP)
"""

import pyotp
import pytest
from fastapi import status


def test_mfa_login_challenge_flow(client, sample_mfa_voter):
    """
    Test full MFA challenge flow:
    1. Primary login returns MFA_REQUIRED + challenge token.
    2. Challenge token + valid TOTP returns final session token.
    """
    # Step 1: Primary Login
    login_payload = {
        "voter_identifier": sample_mfa_voter.voter_id,
        "password": "SecurePass@2026!",
    }
    resp1 = client.post("/api/v1/auth/login", json=login_payload)
    assert resp1.status_code == status.HTTP_200_OK
    data1 = resp1.json()
    assert data1["status"] == "MFA_REQUIRED"
    assert data1["mfa_challenge_token"] is not None
    assert data1["session_token"] is None

    # Step 2: Generate valid TOTP code
    totp = pyotp.TOTP(sample_mfa_voter.mfa_secret)
    current_code = totp.now()

    # Step 3: Verify MFA Challenge
    verify_payload = {
        "mfa_challenge_token": data1["mfa_challenge_token"],
        "totp_code": current_code,
    }
    resp2 = client.post("/api/v1/auth/mfa/verify-login", json=verify_payload)
    assert resp2.status_code == status.HTTP_200_OK
    data2 = resp2.json()
    assert data2["status"] == "SUCCESS"
    assert data2["session_token"] is not None
    assert data2["voter"]["voter_id"] == sample_mfa_voter.voter_id


def test_mfa_login_invalid_totp_code(client, sample_mfa_voter):
    """Test that submitting an invalid 6-digit TOTP code fails with 401 Unauthorized."""
    login_payload = {
        "voter_identifier": sample_mfa_voter.voter_id,
        "password": "SecurePass@2026!",
    }
    resp1 = client.post("/api/v1/auth/login", json=login_payload)
    challenge_token = resp1.json()["mfa_challenge_token"]

    verify_payload = {
        "mfa_challenge_token": challenge_token,
        "totp_code": "000000",  # Incorrect code
    }
    resp2 = client.post("/api/v1/auth/mfa/verify-login", json=verify_payload)
    assert resp2.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Invalid 6-digit TOTP" in resp2.json()["message"]


def test_mfa_login_invalid_challenge_token(client):
    """Test that submitting a forged or expired challenge token fails."""
    verify_payload = {
        "mfa_challenge_token": "forged.challenge.token",
        "totp_code": "123456",
    }
    response = client.post("/api/v1/auth/mfa/verify-login", json=verify_payload)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


def test_mfa_setup_and_activation_flow(client, sample_voter):
    """
    Test MFA enrollment workflow:
    1. Log in (non-MFA voter).
    2. Call /mfa/setup to get secret.
    3. Call /mfa/verify-setup with valid code to enable MFA.
    4. Next login requires MFA challenge.
    """
    # 1. Log in
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": sample_voter.voter_id, "password": "SecurePass@2026!"},
    )
    token = login_resp.json()["session_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Initiate Setup
    setup_resp = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup_resp.status_code == status.HTTP_200_OK
    secret = setup_resp.json()["secret"]
    assert secret is not None
    assert setup_resp.json()["provisioning_uri"].startswith("otpauth://")

    # 3. Verify & Enable Setup
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()
    verify_setup_resp = client.post(
        "/api/v1/auth/mfa/verify-setup",
        json={"totp_code": valid_code},
        headers=headers,
    )
    assert verify_setup_resp.status_code == status.HTTP_200_OK
    assert verify_setup_resp.json()["mfa_enabled"] is True

    # 4. Confirm subsequent login triggers MFA challenge
    next_login_resp = client.post(
        "/api/v1/auth/login",
        json={"voter_identifier": sample_voter.voter_id, "password": "SecurePass@2026!"},
    )
    assert next_login_resp.json()["status"] == "MFA_REQUIRED"
