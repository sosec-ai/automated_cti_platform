"""SQLite persistence for indicators, incidents, and run summaries."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

from db.models import IncidentRecord, Indicator
from utils.helpers import ensure_directory


class SQLiteDatabase:
    """Stores pipeline state and feedback-loop results."""

    def __init__(self, db_path: str, logger) -> None:
        self.db_path = Path(db_path)
        self.logger = logger
        ensure_directory(self.db_path.parent)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS pipeline_runs (
                    run_id TEXT PRIMARY KEY,
                    executed_at TEXT NOT NULL,
                    collected_count INTEGER NOT NULL,
                    correlated_count INTEGER NOT NULL,
                    alert_count INTEGER NOT NULL,
                    incident_count INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS iocs (
                    ioc_value TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    sources TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    PRIMARY KEY (ioc_value, ioc_type)
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    ioc TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    enrichment_json TEXT NOT NULL,
                    external_ref TEXT
                );
                """
            )
            connection.commit()

    def save_run_summary(self, summary: dict[str, Any]) -> str:
        run_id = summary.get("run_id", f"run-{uuid.uuid4().hex[:10]}")
        with closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO pipeline_runs (run_id, executed_at, collected_count, correlated_count, alert_count, incident_count)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    summary["executed_at"],
                    summary["collected_count"],
                    summary["correlated_count"],
                    summary["alert_count"],
                    summary["incident_count"],
                ),
            )
            connection.commit()
        self.logger.info("Saved run summary", extra={"run_id": run_id})
        return run_id

    def save_iocs(self, indicators: list[Indicator]) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            connection.executemany(
                """
                INSERT INTO iocs (ioc_value, ioc_type, severity, risk_score, sources, first_seen, last_seen, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_value, ioc_type) DO UPDATE SET
                    severity=excluded.severity,
                    risk_score=excluded.risk_score,
                    sources=excluded.sources,
                    first_seen=excluded.first_seen,
                    last_seen=excluded.last_seen,
                    metadata_json=excluded.metadata_json
                """,
                [
                    (
                        indicator.value,
                        indicator.type,
                        indicator.severity,
                        indicator.risk_score,
                        ",".join(sorted(indicator.sources)),
                        indicator.first_seen,
                        indicator.last_seen,
                        json.dumps(indicator.metadata),
                    )
                    for indicator in indicators
                ],
            )
            connection.commit()
        self.logger.info("Saved indicators", extra={"indicator_count": len(indicators)})

    def save_incidents(self, incidents: list[IncidentRecord]) -> None:
        if not incidents:
            return
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            connection.executemany(
                """
                INSERT INTO incidents (incident_id, ioc, action_taken, status, severity, timestamp, enrichment_json, external_ref)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f"inc-{uuid.uuid4().hex[:10]}",
                        incident.ioc,
                        incident.action_taken,
                        incident.status,
                        incident.severity,
                        incident.timestamp,
                        json.dumps(incident.enrichment),
                        incident.external_ref,
                    )
                    for incident in incidents
                ],
            )
            connection.commit()
        self.logger.info("Saved incidents", extra={"incident_count": len(incidents)})

    def list_incidents(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT * FROM incidents ORDER BY timestamp DESC").fetchall()
        return [dict(row) for row in rows]

    def save_pipeline_state(self, indicators: list[Indicator], incidents: list[IncidentRecord], summary: dict[str, Any]) -> str:
        run_id = summary.get("run_id", f"run-{uuid.uuid4().hex[:10]}")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            connection.executemany(
                """
                INSERT INTO iocs (ioc_value, ioc_type, severity, risk_score, sources, first_seen, last_seen, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_value, ioc_type) DO UPDATE SET
                    severity=excluded.severity,
                    risk_score=excluded.risk_score,
                    sources=excluded.sources,
                    first_seen=excluded.first_seen,
                    last_seen=excluded.last_seen,
                    metadata_json=excluded.metadata_json
                """,
                [
                    (
                        indicator.value,
                        indicator.type,
                        indicator.severity,
                        indicator.risk_score,
                        ",".join(sorted(indicator.sources)),
                        indicator.first_seen,
                        indicator.last_seen,
                        json.dumps(indicator.metadata),
                    )
                    for indicator in indicators
                ],
            )
            if incidents:
                connection.executemany(
                    """
                    INSERT INTO incidents (incident_id, ioc, action_taken, status, severity, timestamp, enrichment_json, external_ref)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            f"inc-{uuid.uuid4().hex[:10]}",
                            incident.ioc,
                            incident.action_taken,
                            incident.status,
                            incident.severity,
                            incident.timestamp,
                            json.dumps(incident.enrichment),
                            incident.external_ref,
                        )
                        for incident in incidents
                    ],
                )
            connection.execute(
                """
                INSERT INTO pipeline_runs (run_id, executed_at, collected_count, correlated_count, alert_count, incident_count)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    summary["executed_at"],
                    summary["collected_count"],
                    summary["correlated_count"],
                    summary["alert_count"],
                    summary["incident_count"],
                ),
            )
            connection.commit()
        self.logger.info(
            "Saved pipeline state",
            extra={"run_id": run_id, "indicator_count": len(indicators), "incident_count": len(incidents)},
        )
        return run_id
