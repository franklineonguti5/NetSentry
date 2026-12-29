from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from netsentry.correlation.models import CorrelationGroup
from netsentry.incidents.manager import IncidentManager
from netsentry.incidents.models import Incident, IncidentStatus
from netsentry.storage.repositories import IncidentRepository

if TYPE_CHECKING:
    from sqlalchemy.orm import Session, sessionmaker


class IncidentService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        deduplication_window: timedelta | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.manager = IncidentManager(
            deduplication_window=deduplication_window
            if deduplication_window is not None
            else IncidentManager().deduplication_window
        )

    def create_or_update(
        self,
        group: CorrelationGroup,
        actor: str,
        timestamp: datetime | None = None,
    ) -> Incident:
        with self.session_factory.begin() as session:
            repository = IncidentRepository(session)

            fingerprint = IncidentManager.fingerprint_for(group)

            repository.lock_fingerprint(fingerprint)

            duplicate = repository.find_by_correlation_id(
                group.correlation_id
            )

            if duplicate is not None:
                return duplicate

            fingerprint = IncidentManager.fingerprint_for(group)

            candidates = repository.list_by_fingerprint(fingerprint)

            manager = IncidentManager(
                deduplication_window=self.manager.deduplication_window
            )
            manager.load_incidents(candidates)

            incident = manager.create_or_update(
                group=group,
                actor=actor,
                timestamp=timestamp,
            )

            repository.save(incident)

            return incident

    def get_incident(self, incident_id: str) -> Incident | None:
        with self.session_factory() as session:
            return IncidentRepository(session).get(incident_id)

    def list_incidents(
        self,
        status: IncidentStatus | None = None,
    ) -> tuple[Incident, ...]:
        with self.session_factory() as session:
            return IncidentRepository(session).list(status)