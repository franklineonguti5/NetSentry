from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from netsentry.incidents.models import IncidentStatus
from netsentry.storage.base import Base

if TYPE_CHECKING:
    from netsentry.storage.models.incident import IncidentRecord

class IncidentAuditRecord(Base):
    __tablename__ = "incident_audit"
    __table_args__ = (
        Index("ix_incident_audit_incident_timestamp", "incident_id", "timestamp"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
    )

    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    previous_status: Mapped[IncidentStatus | None] = mapped_column(
        String(32),
        nullable=True,
    )
    new_status: Mapped[IncidentStatus | None] = mapped_column(
        String(32),
        nullable=True,
    )

    incident: Mapped[IncidentRecord] = relationship(
        back_populates="audit_entries",
    )