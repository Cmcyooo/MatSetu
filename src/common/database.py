"""
ChainVote Identity Realm - Database Management
Provides connection engine, session factory, and base model declarative.
"""

from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from src.config import settings

# For SQLite, enable check_same_thread=False for multithreaded FastAPI workers
connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=False,  # Security: Disable raw SQL query logging with parameters in production/debug
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """FastAPI Dependency for obtaining transactional database sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Initialize database tables for Identity Realm."""
    # Import all models before create_all
    import src.identity.models.voter  # noqa: F401
    import src.identity.models.session  # noqa: F401
    import src.identity.models.audit_log  # noqa: F401
    import src.identity.models.credential_issuance  # noqa: F401

    Base.metadata.create_all(bind=engine)
