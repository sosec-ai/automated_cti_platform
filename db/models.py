"""Shared dataclasses for the closed-loop pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class Indicator:
    """Canonical IOC model."""

    value: str
    type: str
    sources: list[str]
    first_seen: str
    last_seen: str
    risk_score: int = 0
    severity: str = "low"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class AlertRecord:
    """SIEM alert derived from IOC matches."""

    ioc_value: str
    ioc_type: str
    severity: str
    enrichment: dict[str, Any]
    matched_field: str
    source_event: dict[str, Any]


@dataclass(slots=True)
class IncidentRecord:
    """Persisted feedback-loop incident."""

    ioc: str
    action_taken: str
    status: str
    timestamp: str
    severity: str
    enrichment: dict[str, Any] = field(default_factory=dict)
    external_ref: str = ""
