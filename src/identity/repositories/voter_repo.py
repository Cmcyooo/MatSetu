"""
ChainVote Identity Realm - Voter Repository
Data access layer for voter records.
"""

from typing import Optional, List
from sqlalchemy.orm import Session
from sqlalchemy import select, or_
from src.identity.models.voter import VoterModel


class VoterRepository:
    """Repository handling database operations for VoterModel."""

    def __init__(self, db: Session):
        self.db = db

    def get_by_id(self, internal_id: int) -> Optional[VoterModel]:
        """Fetch voter by primary key ID."""
        return self.db.get(VoterModel, internal_id)

    def get_by_voter_id(self, voter_id: str) -> Optional[VoterModel]:
        """Fetch voter by synthetic voter ID (e.g. CV-MOCK-000001)."""
        stmt = select(VoterModel).where(VoterModel.voter_id == voter_id)
        return self.db.scalars(stmt).first()

    def get_by_epic_number(self, epic_number: str) -> Optional[VoterModel]:
        """Fetch voter by synthetic EPIC number."""
        stmt = select(VoterModel).where(VoterModel.epic_number == epic_number)
        return self.db.scalars(stmt).first()

    def get_by_email(self, email: str) -> Optional[VoterModel]:
        """Fetch voter by email address."""
        stmt = select(VoterModel).where(VoterModel.email == email.lower().strip())
        return self.db.scalars(stmt).first()

    def find_by_identifier(self, identifier: str) -> Optional[VoterModel]:
        """
        Fetch voter matching any candidate identifier (voter_id, epic_number, or email).
        """
        clean = identifier.strip()
        stmt = select(VoterModel).where(
            or_(
                VoterModel.voter_id == clean,
                VoterModel.epic_number == clean.upper(),
                VoterModel.email == clean.lower(),
            )
        )
        return self.db.scalars(stmt).first()

    def exists_by_attributes(
        self, epic_number: str, email: str
    ) -> bool:
        """Check if a voter record with the given EPIC or email already exists."""
        stmt = select(VoterModel).where(
            or_(
                VoterModel.epic_number == epic_number.upper().strip(),
                VoterModel.email == email.lower().strip(),
            )
        )
        return self.db.scalars(stmt).first() is not None

    def create(self, voter: VoterModel) -> VoterModel:
        """Persist a new voter record."""
        self.db.add(voter)
        self.db.commit()
        self.db.refresh(voter)
        return voter

    def update(self, voter: VoterModel) -> VoterModel:
        """Save updates to an existing voter record."""
        self.db.commit()
        self.db.refresh(voter)
        return voter

    def get_all(self, limit: int = 100, offset: int = 0) -> List[VoterModel]:
        """Fetch paginated list of voter records."""
        stmt = select(VoterModel).offset(offset).limit(limit)
        return list(self.db.scalars(stmt).all())
