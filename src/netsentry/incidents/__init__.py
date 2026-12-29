from typing import TYPE_CHECKING, Any

from netsentry.incidents.lifecycle import transition_incident
from netsentry.incidents.models import (
    Incident,
    IncidentAuditEntry,
    IncidentPriority,
    IncidentStatus,
)

if TYPE_CHECKING:
    from netsentry.incidents.service import IncidentService

__all__ = [
    "Incident",
    "IncidentAuditEntry",
    "IncidentPriority",
    "IncidentStatus",
    "transition_incident",
    "IncidentService",
]


def __getattr__(name: str) -> Any:
    if name == "IncidentService":
        from netsentry.incidents.service import IncidentService

        return IncidentService
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")