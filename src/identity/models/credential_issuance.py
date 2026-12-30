"""
ChainVote Identity Realm - Credential Issuance Record Model (Phase 3B)
SQLAlchemy model for one-per-election blind credential issuance tracking.

Privacy boundary: records the blind credential hash and blind signature
only. Unblinded tokens, credential plaintext and nullifier seeds are never
stored in this table.
"""

from datetime import datetime
from sqlalchemy import String, Integer, DateTime, Text, Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from src.common.database import Base
from src.common.security import utc_now


class CredentialIssuanceModel(Base):
    """One-per-election credential issuance record (Phase 3B contract)."""

    __tablename__ = "credential_issuances"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    voter_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    election_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    constituency_code: Mapped[str] = mapped_column(String(32), nullable=False)

    # SHA-256 hex digest of the blinded message bytes submitted by the client.
    blinded_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # Fixed-width hex encoding of the blind signature representative s'.
    blind_signature: Mapped[str] = mapped_column(Text, nullable=False)

    status: Mapped[str] = mapped_column(String(16), default="ISSUED", nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime, default=utc_now, nullable=False)

    __table_args__ = (
        UniqueConstraint("voter_id", "election_id", name="uq_credential_issuance_voter_election"),
        Index("ix_credential_issuances_election_status", "election_id", "status"),
    )
