"""
ChainVote Identity Realm - Eligibility Service
Deterministic voter eligibility evaluation.
Decoupled strictly from authentication and ballot management.
"""

from datetime import date
from typing import Tuple
from sqlalchemy.orm import Session
from src.identity.models.voter import VoterModel
from src.identity.repositories.voter_repo import VoterRepository
from src.identity.services.audit_service import AuditService
from src.common.exceptions import VoterNotFoundError, IneligibleVoterError


class EligibilityService:
    """Evaluates voter eligibility based on demographic and status criteria."""

    MIN_VOTING_AGE_YEARS = 18

    def __init__(self, db: Session):
        self.voter_repo = VoterRepository(db)
        self.audit_service = AuditService(db)

    @classmethod
    def calculate_age(cls, birth_date: date) -> int:
        """Calculate age from date of birth."""
        today = date.today()
        return (
            today.year
            - birth_date.year
            - ((today.month, today.day) < (birth_date.month, birth_date.day))
        )

    def evaluate(self, voter: VoterModel) -> Tuple[bool, str]:
        """
        Evaluate deterministic eligibility rules for a voter record:
        1. Account must be active (is_active == True)
        2. Voter must have reached the minimum voting age (>= 18 years)
        3. Voter must be explicitly flagged eligible (is_eligible == True)
        4. Voter must have an assigned constituency code
        """
        if not voter.is_active:
            return False, "Account is inactive or administratively suspended."

        age = self.calculate_age(voter.date_of_birth)
        if age < self.MIN_VOTING_AGE_YEARS:
            return False, f"Voter is underage ({age} years old; minimum required is {self.MIN_VOTING_AGE_YEARS})."

        if not voter.is_eligible:
            return False, "Voter record is marked ineligible in the electoral register."

        if not voter.constituency_code or len(voter.constituency_code.strip()) == 0:
            return False, "Voter has no valid constituency assignment."

        return True, "Voter is fully eligible to participate."

    def check_voter_id(self, voter_id: str, client_ip: str = None) -> Tuple[bool, str, VoterModel]:
        """
        Look up a voter by ID, evaluate eligibility, and log audit event.
        """
        voter = self.voter_repo.get_by_voter_id(voter_id)
        if not voter:
            self.audit_service.log_event(
                event_type="ELIGIBILITY_CHECK_UNKNOWN_VOTER",
                severity="WARNING",
                client_ip=client_ip,
                details={"voter_id": voter_id},
            )
            raise VoterNotFoundError(f"Voter ID '{voter_id}' not found.")

        is_eligible, reason = self.evaluate(voter)
        
        self.audit_service.log_event(
            event_type="ELIGIBILITY_EVALUATED",
            severity="INFO" if is_eligible else "WARNING",
            voter_id=voter.voter_id,
            client_ip=client_ip,
            details={
                "is_eligible": is_eligible,
                "reason": reason,
                "constituency_code": voter.constituency_code,
            },
        )
        
        return is_eligible, reason, voter
