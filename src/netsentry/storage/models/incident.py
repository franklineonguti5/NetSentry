from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    Index,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from netsentry.incidents.models import IncidentPriority, IncidentStatus
from netsentry.storage.base import Base

if TYPE_CHECKING:
    from netsentry.storage.models.audit import IncidentAuditRecord
    from netsentry.storage.models.evidence import IncidentEvidenceRecord


class IncidentRecord(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint("length(incident_id) > 0", name="incident_id_nonempty"),
        Index("ix_incidents_status_priority", "status", "priority"),
        Index("ix_incidents_fingerprint", "fingerprint"),
    )

    incident_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    priority: Mapped[IncidentPriority] = mapped_column(
        Enum(
            IncidentPriority,
            native_enum=False,
            values_callable=lambda enum: [item.value for item in enum],
            name="incident_priority",
        ),
        nullable=False,
    )

    status: Mapped[IncidentStatus] = mapped_column(
        Enum(
            IncidentStatus,
            native_enum=False,
            values_callable=lambda enum: [item.value for item in enum],
            name="incident_status",
        ),
        nullable=False,
        default=IncidentStatus.OPEN,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    evidence: Mapped[list[IncidentEvidenceRecord]] = relationship(
        back_populates="incident",
        order_by="IncidentEvidenceRecord.id",
    )
    audit_entries: Mapped[list[IncidentAuditRecord]] = relationship(
        back_populates="incident",
        order_by="IncidentAuditRecord.timestamp, IncidentAuditRecord.id",
    )