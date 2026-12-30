"""
ChainVote Identity Realm - Main Application Entrypoint
Research & Academic Prototype - Phase 2 (Identity & Authentication)
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from src.config import settings
from src.common.database import init_db, SessionLocal
from src.identity.services.voter_service import VoterService
from src.identity.api.auth_router import auth_router
from src.identity.api.voter_router import voter_router, audit_router
from src.identity.api.credential_router import credential_router
from src.common.exceptions import ChainVoteError


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown lifespan events."""
    # 1. Initialize SQLite database schemas
    init_db()

    # 2. Seed mock demo voters if empty
    db = SessionLocal()
    try:
        voter_service = VoterService(db)
        seeded_count = voter_service.load_seed_data_if_empty("data/mock_voters.json")
        if seeded_count > 0:
            print(f"[ChainVote Startup] Successfully seeded {seeded_count} synthetic mock voters.")
    finally:
        db.close()

    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "ChainVote Identity Realm (Research & Academic Prototype).\n\n"
        "**CRITICAL NOTICE:** This is a research prototype utilizing synthetic mock voter data. "
        "It is NOT integrated with Aadhaar (UIDAI), the Election Commission of India (ECI), "
        "or live government databases, and is NOT for production election use."
    ),
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS Middleware (Restricted to safe development defaults)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if settings.DEBUG else ["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(ChainVoteError)
async def chainvote_exception_handler(request: Request, exc: ChainVoteError):
    """Global handler for domain exceptions."""
    headers = {}
    if "retry_after_seconds" in exc.details:
        headers["Retry-After"] = str(exc.details["retry_after_seconds"])

    return JSONResponse(
        status_code=exc.status_code,
        headers=headers,
        content={
            "detail": exc.message,
            "error_code": exc.code,
            "message": exc.message,
            "details": exc.details,
        },
    )


# Mount API Routers under /api/v1
app.include_router(auth_router, prefix="/api/v1")
app.include_router(voter_router, prefix="/api/v1")
app.include_router(audit_router, prefix="/api/v1")
app.include_router(credential_router, prefix="/api/v1")


@app.get(
    "/",
    tags=["System Status"],
    summary="Health Check & Prototype Metadata",
)
def root():
    """Health check endpoint exposing system status and prototype notice."""
    return {
        "system": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "HEALTHY",
        "realm": "IDENTITY_REALM + CREDENTIAL_ISSUER (Phase 3B)",
        "ballot_functionality_active": False,
        "disclaimer": (
            "RESEARCH PROTOTYPE ONLY - NO LIVE GOVERNMENT SYSTEM INTEGRATION - SYNTHETIC DATA ONLY"
        ),
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("src.main:app", host="127.0.0.1", port=8000, reload=True)
