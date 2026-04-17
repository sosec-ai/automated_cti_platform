"""IOC correlation and deduplication."""

from __future__ import annotations

from typing import Iterable

from db.models import Indicator
from utils.helpers import normalize_ioc, severity_from_score


class IOCCorrelator:
    """Deduplicates indicators and merges shared context."""

    def __init__(self, logger) -> None:
        self.logger = logger

    def correlate(self, indicators: Iterable[Indicator]) -> list[Indicator]:
        merged: dict[tuple[str, str], Indicator] = {}

        for indicator in indicators:
            normalized_value = normalize_ioc(indicator.value, indicator.type)
            key = (normalized_value, indicator.type)
            if key not in merged:
                indicator.value = normalized_value
                merged[key] = indicator
                continue

            existing = merged[key]
            existing.sources = sorted(set(existing.sources + indicator.sources))
            existing.risk_score = max(existing.risk_score, indicator.risk_score)
            existing.last_seen = max(existing.last_seen, indicator.last_seen)
            existing.metadata.update(indicator.metadata)
            existing.severity = severity_from_score(existing.risk_score)

        for indicator in merged.values():
            related_key = "domain" if indicator.type in {"URL", "Domain"} else "network"
            indicator.metadata["correlation_key"] = related_key
            indicator.metadata["source_count"] = len(indicator.sources)

        correlated = list(merged.values())
        self.logger.info("Correlation complete", extra={"input_count": len(list(indicators)), "output_count": len(correlated)})
        return correlated
