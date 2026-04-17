"""Closed-loop CTI → MISP → SIEM → SOAR orchestration."""

from __future__ import annotations

from db.database import SQLiteDatabase
from db.models import IncidentRecord
from utils.helpers import utc_now_iso


class ClosedLoopOrchestrator:
    """Runs the full SOC automation pipeline."""

    def __init__(
        self,
        collector,
        enricher,
        correlator,
        misp_client,
        misp_sync_service,
        wazuh_exporter,
        shuffle_client,
        database: SQLiteDatabase,
        logger,
    ) -> None:
        self.collector = collector
        self.enricher = enricher
        self.correlator = correlator
        self.misp_client = misp_client
        self.misp_sync_service = misp_sync_service
        self.wazuh_exporter = wazuh_exporter
        self.shuffle_client = shuffle_client
        self.database = database
        self.logger = logger

    async def run_once(self) -> dict[str, object]:
        collected = await self.collector.collect()
        enriched = await self.enricher.enrich(collected)
        correlated = self.correlator.correlate(enriched)

        if not correlated:
            raise RuntimeError("No correlated indicators were produced by the pipeline")

        await self.misp_client.push_indicators(correlated)
        sync_result = await self.misp_sync_service.sync()
        attributes = sync_result["attributes"]

        if not attributes:
            self.logger.warning("No attributes returned from MISP sync", extra={"correlated_count": len(correlated)})

        alerts = self.wazuh_exporter.detect_matches(attributes)
        incidents: list[IncidentRecord] = []
        for alert in alerts:
            dispatch_result = await self.shuffle_client.send_alert(alert)
            response_result = await self.shuffle_client.execute_response(alert)
            incident_status = response_result["status"]
            if dispatch_result["status"] == "failed":
                incident_status = "dispatch_failed"
            incidents.append(
                IncidentRecord(
                    ioc=alert.ioc_value,
                    action_taken=response_result["action_taken"],
                    status=incident_status,
                    timestamp=utc_now_iso(),
                    severity=alert.severity,
                    enrichment=alert.enrichment | {"dispatch": dispatch_result["status"], "matched_field": alert.matched_field},
                    external_ref=dispatch_result["status"],
                )
            )

        summary = {
            "executed_at": utc_now_iso(),
            "collected_count": len(collected),
            "correlated_count": len(correlated),
            "alert_count": len(alerts),
            "incident_count": len(incidents),
        }
        run_id = self.database.save_pipeline_state(correlated, incidents, summary)
        summary["run_id"] = run_id
        self.logger.info("Closed-loop run completed", extra=summary)
        return {
            "summary": summary,
            "correlated_iocs": correlated,
            "alerts": alerts,
            "incidents": incidents,
            "sync_result": sync_result,
        }
