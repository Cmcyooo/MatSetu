"""
ChainVote Identity Realm - Voter Management Service
Handles registration of synthetic mock voters and profile management.
"""

import json
import os
import secrets
from datetime import datetime, date
from typing import Optional, List
from sqlalchemy.orm import Session
from src.identity.models.voter import VoterModel
from src.identity.schemas.voter import VoterRegisterRequest, VoterProfileResponse
from src.identity.repositories.voter_repo import VoterRepository
from src.identity.security.password import password_service
from src.identity.services.audit_service import AuditService
from src.common.security import utc_now
from src.common.exceptions import DuplicateVoterError, VoterNotFoundError


class VoterService:
    """Service managing synthetic voter enrollment and profiles."""

    def __init__(self, db: Session):
        self.db = db
        self.voter_repo = VoterRepository(db)
        self.audit_service = AuditService(db)

    def _generate_voter_id(self) -> str:
        """Generate a random synthetic voter ID: CV-MOCK-XXXXXX."""
        random_digits = secrets.randbelow(900000) + 100000  # 100000..999999
        return f"CV-MOCK-{random_digits}"

    def register_voter(
        self,
        request: VoterRegisterRequest,
        client_ip: Optional[str] = None,
    ) -> VoterModel:
        """
        Register a new mock voter:
        1. Validate uniqueness of EPIC and email.
        2. Securely hash password with Argon2id.
        3. Persist record.
        4. Emit security audit event.
        """
        epic = request.epic_number.strip().upper()
        email = request.email.strip().lower()

        if self.voter_repo.exists_by_attributes(epic, email):
            self.audit_service.log_event(
                event_type="REGISTRATION_FAILED_DUPLICATE",
                severity="WARNING",
                client_ip=client_ip,
                details={"epic_number": epic, "email": email},
            )
            raise DuplicateVoterError(
                f"A mock voter record with EPIC '{epic}' or email '{email}' already exists."
            )

        # Generate unique voter_id
        voter_id = self._generate_voter_id()
        while self.voter_repo.get_by_voter_id(voter_id) is not None:
            voter_id = self._generate_voter_id()

        # Hash password using Argon2id (plaintext is immediately discarded)
        pw_hash = password_service.hash_password(request.password)

        voter = VoterModel(
            voter_id=voter_id,
            epic_number=epic,
            full_name=request.full_name.strip(),
            date_of_birth=request.date_of_birth,
            constituency_code=request.constituency_code.strip().upper(),
            state_code=request.state_code.strip().upper(),
            email=email,
            password_hash=pw_hash,
            mfa_secret=None,
            mfa_enabled=False,
            is_active=True,
            is_eligible=True,
            failed_login_attempts=0,
            locked_until=None,
            created_at=utc_now(),
            updated_at=utc_now(),
        )

        saved_voter = self.voter_repo.create(voter)

        self.audit_service.log_event(
            event_type="REGISTRATION_SUCCESS",
            severity="INFO",
            voter_id=saved_voter.voter_id,
            client_ip=client_ip,
            details={
                "epic_number": saved_voter.epic_number,
                "constituency_code": saved_voter.constituency_code,
            },
        )

        return saved_voter

    def get_voter_profile(self, voter_id: str) -> VoterProfileResponse:
        """Fetch sanitized voter profile."""
        voter = self.voter_repo.get_by_voter_id(voter_id)
        if not voter:
            raise VoterNotFoundError(f"Voter ID '{voter_id}' not found.")
        return VoterProfileResponse.model_validate(voter)

    def load_seed_data_if_empty(self, json_path: str = "data/mock_voters.json") -> int:
        """
        Preload synthetic demo voters from JSON if database is empty.
        Returns count of seeded records.
        """
        if len(self.voter_repo.get_all(limit=1)) > 0:
            return 0  # Already initialized

        if not os.path.exists(json_path):
            return 0

        with open(json_path, "r", encoding="utf-8") as f:
            demo_records = json.load(f)

        count = 0
        for item in demo_records:
            dob = datetime.strptime(item["date_of_birth"], "%Y-%m-%d").date()
            pw = item.get("password_plain_for_testing", "DemoPass@2026!Sec")
            pw_hash = password_service.hash_password(pw)

            voter = VoterModel(
                voter_id=item["voter_id"],
                epic_number=item["epic_number"],
                full_name=item["full_name"],
                date_of_birth=dob,
                constituency_code=item["constituency_code"],
                state_code=item["state_code"],
                email=item["email"],
                password_hash=pw_hash,
                mfa_secret=None,
                mfa_enabled=item.get("mfa_enabled", False),
                is_active=item.get("is_active", True),
                is_eligible=item.get("is_eligible", True),
                failed_login_attempts=0,
                locked_until=None,
            )
            self.voter_repo.create(voter)
            count += 1

        return count
