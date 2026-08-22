"""
ChainVote Identity Realm - Voter & Eligibility Router
REST endpoints for eligibility assessment, voter profiles, and security telemetry.
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from src.common.database import get_db
from src.identity.models.voter import VoterModel
from src.identity.schemas.voter import EligibilityResponse, VoterProfileResponse
from src.identity.services.eligibility_service import EligibilityService
from src.identity.services.voter_service import VoterService
from src.identity.repositories.audit_repo import AuditRepository
from src.identity.api.dependencies import get_current_voter, get_client_ip
from src.common.exceptions import VoterNotFoundError

voter_router = APIRouter(prefix="/voter", tags=["Voter & Eligibility"])


@voter_router.get(
    "/eligibility",
    response_model=EligibilityResponse,
    status_code=status.HTTP_200_OK,
    summary="Check Voter Eligibility",
    description="Deterministically evaluates eligibility for the authenticated voter.",
)
def check_current_voter_eligibility(
    current_voter: VoterModel = Depends(get_current_voter),
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    eligibility_service = EligibilityService(db)
    is_eligible, reason, voter = eligibility_service.check_voter_id(
        current_voter.voter_id, client_ip=client_ip
    )
    return EligibilityResponse(
        voter_id=voter.voter_id,
        epic_number=voter.epic_number,
        constituency_code=voter.constituency_code,
        is_eligible=is_eligible,
        reason=reason,
    )


@voter_router.get(
    "/eligibility/{voter_id}",
    response_model=EligibilityResponse,
    status_code=status.HTTP_200_OK,
    summary="Check Eligibility by Voter ID",
    description="Evaluates eligibility for an arbitrary voter ID (administrative/auditor endpoint).",
)
def check_voter_eligibility_by_id(
    voter_id: str,
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
):
    eligibility_service = EligibilityService(db)
    try:
        is_eligible, reason, voter = eligibility_service.check_voter_id(
            voter_id, client_ip=client_ip
        )
        return EligibilityResponse(
            voter_id=voter.voter_id,
            epic_number=voter.epic_number,
            constituency_code=voter.constituency_code,
            is_eligible=is_eligible,
            reason=reason,
        )
    except VoterNotFoundError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


audit_router = APIRouter(prefix="/audit", tags=["Security & Telemetry"])


@audit_router.get(
    "/logs",
    status_code=status.HTTP_200_OK,
    summary="Get Sanitized Security Audit Logs",
    description="Fetches recent security event logs. All secrets and raw PII are strictly filtered and omitted.",
)
def get_security_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
):
    audit_repo = AuditRepository(db)
    logs = audit_repo.get_recent_events(
        limit=limit, offset=offset, event_type=event_type, severity=severity
    )
    return [
        {
            "event_id": log.event_id,
            "timestamp": log.timestamp.isoformat() + "Z",
            "event_type": log.event_type,
            "severity": log.severity,
            "voter_id": log.voter_id,
            "client_ip_hash": log.client_ip_hash,
            "details": log.details,
        }
        for log in logs
    ]
