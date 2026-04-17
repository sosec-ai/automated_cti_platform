"""IOC enrichment services."""

from __future__ import annotations

import asyncio
from typing import Iterable

from db.models import Indicator
from utils.helpers import severity_from_score, utc_now_iso


class IOCEnricher:
    """Adds simulated enrichment data to indicators."""

    def __init__(self, logger) -> None:
        self.logger = logger

    async def enrich(self, indicators: Iterable[Indicator]) -> list[Indicator]:
        tasks = [self._enrich_indicator(indicator) for indicator in indicators]
        return await asyncio.gather(*tasks)

    async def _enrich_indicator(self, indicator: Indicator) -> Indicator:
        await asyncio.sleep(0.01)
        geo = self._geoip(indicator.value)
        reputation = self._reputation(indicator)
        score = self._risk_score(indicator, reputation)
        indicator.metadata.update(
            {
                "geoip": geo,
                "reputation": reputation,
                "source": ",".join(sorted(indicator.sources)),
                "timestamp": utc_now_iso(),
            }
        )
        indicator.risk_score = score
        indicator.severity = severity_from_score(score)
        self.logger.info("Enriched indicator", extra={"ioc": indicator.value, "severity": indicator.severity})
        return indicator

    def _geoip(self, value: str) -> dict[str, str]:
        if value.startswith("185."):
            return {"country": "DE", "region": "Berlin"}
        if value.startswith("45."):
            return {"country": "US", "region": "Virginia"}
        return {"country": "unknown", "region": "unknown"}

    def _reputation(self, indicator: Indicator) -> str:
        if indicator.type == "IP":
            return "high-risk"
        if indicator.type == "URL":
            return "malicious"
        return "suspicious"

    def _risk_score(self, indicator: Indicator, reputation: str) -> int:
        base = {"IP": 80, "Domain": 70, "URL": 85}.get(indicator.type, 50)
        rep_bonus = {"high-risk": 10, "malicious": 8, "suspicious": 5}.get(reputation, 0)
        source_bonus = min(10, 3 * len(indicator.sources))
        return min(100, base + rep_bonus + source_bonus)
