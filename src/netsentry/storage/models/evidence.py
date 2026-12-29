from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from netsentry.storage.base import Base

if TYPE_CHECKING:
    from netsentry.storage.models.incident import IncidentRecord


class IncidentEvidenceRecord(Base):
    __tablename__ = "incident_evidence"
    __table_args__ = (
        UniqueConstraint(
            "correlation_id",
            name="uq_incident_evidence_correlation_global",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
    )

    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    evidence_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
    )

    incident: Mapped[IncidentRecord] = relationship(
        back_populates="evidence",
    )