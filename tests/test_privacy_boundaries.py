"""
Tests for Privacy Domain Boundaries (Strict Identity vs. Ballot Realm Isolation)
"""

import pytest
from src.identity.models.voter import VoterModel
from src.identity.models.session import SessionModel
from src.identity.models.audit_log import SecurityAuditLogModel
from src.identity.schemas.voter import VoterRegisterRequest, VoterProfileResponse, EligibilityResponse
from src.identity.schemas.auth import LoginResponse


def test_voter_model_has_no_ballot_or_candidate_fields():
    """
    CRITICAL ARCHITECTURAL TEST:
    Assert that VoterModel does not contain any ballot, candidate, choice, or vote fields.
    """
    forbidden_terms = [
        "ballot",
        "candidate",
        "choice",
        "selection",
        "ciphertext",
        "encrypted_ballot",
        "receipt",
        "nullifier",
        "voted_for",
        "vote_choice",
        "cast_vote",
    ]

    column_names = [col.name.lower() for col in VoterModel.__table__.columns]

    for term in forbidden_terms:
        matching = [col for col in column_names if term in col]
        assert (
            len(matching) == 0
        ), f"Privacy Violation: VoterModel contains forbidden ballot/vote field: {matching}"


def test_session_model_has_no_ballot_fields():
    """Assert that SessionModel contains no ballot or vote attributes."""
    forbidden_terms = [
        "ballot",
        "candidate",
        "choice",
        "ciphertext",
        "nullifier",
        "voted_for",
        "vote_choice",
    ]
    column_names = [col.name.lower() for col in SessionModel.__table__.columns]

    for term in forbidden_terms:
        matching = [col for col in column_names if term in col]
        assert len(matching) == 0, f"Privacy Violation: SessionModel contains {matching}"


def test_audit_log_model_has_no_ballot_fields():
    """Assert that SecurityAuditLogModel contains no ballot or vote attributes."""
    forbidden_terms = ["ballot", "candidate", "choice", "ciphertext", "voted_for"]
    column_names = [col.name.lower() for col in SecurityAuditLogModel.__table__.columns]

    for term in forbidden_terms:
        matching = [col for col in column_names if term in col]
        assert len(matching) == 0, f"Privacy Violation: AuditLogModel contains {matching}"


def test_schemas_have_no_ballot_attributes():
    """Assert that all Pydantic schemas in Identity Realm have zero ballot attributes."""
    schemas_to_check = [
        VoterRegisterRequest,
        VoterProfileResponse,
        EligibilityResponse,
        LoginResponse,
    ]
    forbidden_terms = [
        "ballot",
        "candidate",
        "choice",
        "ciphertext",
        "nullifier",
        "voted_for",
        "vote_choice",
    ]

    for schema in schemas_to_check:
        field_names = [f.lower() for f in schema.model_fields.keys()]
        for term in forbidden_terms:
            matching = [f for f in field_names if term in f]
            assert (
                len(matching) == 0
            ), f"Privacy Violation: Schema {schema.__name__} contains forbidden field: {matching}"
