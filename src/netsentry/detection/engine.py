from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from netsentry.detection.models import DetectionFinding
from netsentry.normalization.models import NormalizedEvent


class DetectionRule(Protocol):
    @property
    def rule_id(self) -> str: ...

    def evaluate(self, event: NormalizedEvent) -> DetectionFinding | None: ...


class DetectionEngine:
    def __init__(self, rules: Iterable[DetectionRule]) -> None:
        self.rules = tuple(rules)

        identifiers = [rule.rule_id for rule in self.rules]

        if len(identifiers) != len(set(identifiers)):
            raise ValueError("Detection rule IDs must be unique")

        if any(not identifier.strip() for identifier in identifiers):
            raise ValueError("Detection rule IDs cannot be empty")

    def evaluate_event(self, event: NormalizedEvent) -> list[DetectionFinding]:
        findings = []

        for rule in self.rules:
            finding = rule.evaluate(event)
            if finding is not None:
                findings.append(finding)

        return findings

    def evaluate(
        self,
        events: Iterable[NormalizedEvent],
    ) -> list[DetectionFinding]:
        findings = []

        for event in events:
            findings.extend(self.evaluate_event(event))

        return findings
