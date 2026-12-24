from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from netsentry.normalization.models import NormalizedEvent


class DetectionSeverity(IntEnum):
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


@dataclass(frozen=True, slots=True)
class DetectionFinding:
    rule_id: str
    title: str
    description: str
    severity: DetectionSeverity
    event: NormalizedEvent
    evidence: Mapping[str, Any]

    def __post_init__(self) -> None:
        if not self.rule_id.strip():
            raise ValueError("rule_id cannot be empty")
        if not self.title.strip():
            raise ValueError("title cannot be empty")
        if not self.description.strip():
            raise ValueError("description cannot be empty")
        if not isinstance(self.severity, DetectionSeverity):
            raise ValueError("invalid detection severity")
        if not isinstance(self.evidence, Mapping):
            raise TypeError("evidence must be a mapping")

        object.__setattr__(self, "evidence", dict(self.evidence))
