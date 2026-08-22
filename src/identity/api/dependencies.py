"""
ChainVote Identity Realm - FastAPI Dependencies
Dependency injection for DB sessions, client IP extraction, rate limiting, and session authentication.
"""

from typing import Optional
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session
from src.common.database import get_db
from src.identity.models.voter import VoterModel
from src.identity.services.auth_service import AuthService
from src.identity.security.rate_limiter import rate_limiter
from src.common.exceptions import RateLimitExceededError, InvalidSessionError


def get_client_ip(request: Request) -> str:
    """Safely extract client IP from request headers or client socket."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        # Take the first untrusted client IP
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()
    if request.client:
        return request.client.host
    return "127.0.0.1"


def enforce_rate_limit(
    request: Request,
    client_ip: str = Depends(get_client_ip),
) -> None:
    """FastAPI Dependency enforcing client request thresholds."""
    path = request.url.path
    key = f"{client_ip}:{path}"
    if not rate_limiter.check_rate_limit(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please slow down your requests.",
        )


def get_current_voter(
    authorization: Optional[str] = Header(None, description="Bearer <session_token>"),
    db: Session = Depends(get_db),
) -> VoterModel:
    """
    FastAPI Dependency: Extract Bearer token from header, validate session, and return VoterModel.
    """
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parts = authorization.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization format. Format: Bearer <session_token>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    bearer_token = parts[1]
    auth_service = AuthService(db)

    try:
        return auth_service.authenticate_session(bearer_token)
    except InvalidSessionError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=exc.message,
            headers={"WWW-Authenticate": "Bearer"},
        )
