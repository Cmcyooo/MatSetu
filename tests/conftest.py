"""
ChainVote Identity Realm - Pytest Configuration & Test Fixtures
Provides in-memory SQLite database sessions and FastAPI test clients.
"""

import pytest
from datetime import date
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from src.common.database import Base, get_db
from src.main import app
from src.identity.models.voter import VoterModel
from src.identity.security.password import password_service
from src.identity.security.rate_limiter import rate_limiter

# In-memory SQLite engine for tests using StaticPool to share state across connections
TEST_DB_URL = "sqlite:///:memory:"
test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(scope="function")
def db_session():
    """Create a fresh in-memory database schema for each test."""
    Base.metadata.create_all(bind=test_engine)
    db = TestingSessionLocal()
    # Reset rate limiter state between tests
    rate_limiter.reset_all()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture(scope="function")
def client(db_session):
    """FastAPI TestClient with overridden get_db dependency."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture(scope="function")
def sample_voter(db_session) -> VoterModel:
    """Pre-seed an active, eligible mock voter in the test database."""
    voter = VoterModel(
        voter_id="CV-MOCK-100001",
        epic_number="MOCK-IND-KA-100001",
        full_name="Test Citizen One",
        date_of_birth=date(1990, 1, 1),
        constituency_code="KA-PC-26",
        state_code="KA",
        email="citizen1@example.org",
        password_hash=password_service.hash_password("SecurePass@2026!"),
        mfa_secret=None,
        mfa_enabled=False,
        is_active=True,
        is_eligible=True,
        failed_login_attempts=0,
        locked_until=None,
    )
    db_session.add(voter)
    db_session.commit()
    db_session.refresh(voter)
    return voter


@pytest.fixture(scope="function")
def sample_mfa_voter(db_session) -> VoterModel:
    """Pre-seed an active mock voter with MFA enabled."""
    from src.identity.security.mfa import mfa_service
    secret = mfa_service.generate_secret()
    voter = VoterModel(
        voter_id="CV-MOCK-100002",
        epic_number="MOCK-IND-DL-100002",
        full_name="Test Citizen MFA",
        date_of_birth=date(1992, 5, 20),
        constituency_code="DL-PC-04",
        state_code="DL",
        email="citizen2_mfa@example.org",
        password_hash=password_service.hash_password("SecurePass@2026!"),
        mfa_secret=secret,
        mfa_enabled=True,
        is_active=True,
        is_eligible=True,
        failed_login_attempts=0,
        locked_until=None,
    )
    db_session.add(voter)
    db_session.commit()
    db_session.refresh(voter)
    return voter
