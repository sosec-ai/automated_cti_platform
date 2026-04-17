"""CLI entry point for the closed-loop CTI platform."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from cti.collector import ThreatFeedCollector
from cti.correlator import IOCCorrelator
from cti.enricher import IOCEnricher
from db.database import SQLiteDatabase
from misp.misp_client import MISPClient
from misp.misp_sync import MISPSyncService
from pipeline.orchestrator import ClosedLoopOrchestrator
from siem.wazuh_exporter import WazuhExporter
from soar.shuffle_client import ShuffleClient
from utils.helpers import load_config
from utils.logger import get_logger


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Closed-loop CTI → SIEM → SOAR automation")
    parser.add_argument("command", nargs="?", default="run", choices=["run", "incidents"], help="Command to execute")
    parser.add_argument("--config", default=str(Path("config") / "config.yaml"), help="Path to YAML config file")
    parser.add_argument("--interval", type=int, default=None, help="Repeat execution every N seconds")
    parser.add_argument("--iterations", type=int, default=1, help="Number of scheduled executions")
    return parser


def build_orchestrator(config_path: str) -> tuple[ClosedLoopOrchestrator, SQLiteDatabase]:
    config = load_config(config_path)
    logger = get_logger("closed_loop_cti", config["app"]["log_level"])
    database = SQLiteDatabase(config["paths"]["sqlite_db"], logger)
    collector = ThreatFeedCollector(config, logger)
    enricher = IOCEnricher(logger)
    correlator = IOCCorrelator(logger)
    misp_client = MISPClient(config, logger)
    wazuh_exporter = WazuhExporter(config, logger)
    misp_sync_service = MISPSyncService(misp_client, wazuh_exporter, logger)
    shuffle_client = ShuffleClient(config, logger)
    orchestrator = ClosedLoopOrchestrator(
        collector=collector,
        enricher=enricher,
        correlator=correlator,
        misp_client=misp_client,
        misp_sync_service=misp_sync_service,
        wazuh_exporter=wazuh_exporter,
        shuffle_client=shuffle_client,
        database=database,
        logger=logger,
    )
    return orchestrator, database


async def run_pipeline(args: argparse.Namespace) -> None:
    orchestrator, database = build_orchestrator(args.config)
    if args.command == "incidents":
        for incident in database.list_incidents():
            print(incident)
        return

    interval = args.interval
    remaining = args.iterations
    while True:
        result = await orchestrator.run_once()
        print(result["summary"])
        if not interval:
            break
        remaining -= 1
        if remaining <= 0:
            break
        await asyncio.sleep(interval)


def main() -> None:
    args = build_parser().parse_args()
    asyncio.run(run_pipeline(args))


if __name__ == "__main__":
    main()
