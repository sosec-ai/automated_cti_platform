import json
import os
import tempfile
import unittest
from unittest.mock import patch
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


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.logger = get_logger("test_pipeline", "DEBUG")
        self.config = {
            "app": {
                "request_timeout_seconds": 5,
                "retry_attempts": 2,
                "retry_backoff_seconds": 0,
                "log_level": "DEBUG",
            },
            "paths": {
                "sqlite_db": str(self.base / "cti_soc.db"),
                "misp_state_file": str(self.base / "misp_state.json"),
                "siem_json_export": str(self.base / "wazuh_iocs.json"),
                "siem_cdb_export": str(self.base / "wazuh_iocs.cdb"),
                "siem_stream_export": str(self.base / "wazuh_iocs.jsonl"),
                "siem_events_input": str(self.base / "wazuh_events.jsonl"),
                "feed_metrics_file": str(self.base / "feed_metrics.json"),
            },
            "feeds": [
                {
                    "name": "feed_a",
                    "type": "mock",
                    "enabled": True,
                    "payload": ["IOC 185.220.101.1 and http://bad.example/login"],
                },
                {
                    "name": "feed_b",
                    "type": "mock",
                    "enabled": True,
                    "payload": ["IOC 185.220.101.1 and https://evil.test/portal"],
                },
            ],
            "misp": {
                "simulate": True,
                "base_url": "",
                "api_key": "",
                "verify_tls": True,
                "distribution": 0,
                "threat_level_id": 2,
                "analysis": 2,
                "publish": False,
                "event_info_prefix": "ClosedLoop CTI Test",
                "tags": ["tlp:amber"],
            },
            "siem": {
                "cdb_label": "malicious",
                "events_format": "jsonl",
                "input_source": "file",
                "api_url": "https://wazuh.example:55000",
                "api_username": "wazuh",
                "api_password": "password",
                "api_verify_tls": False,
                "api_auth_endpoint": "/security/user/authenticate?raw=true",
                "api_events_endpoint": "/cti/events",
                "api_events_method": "GET",
                "api_response_items_path": "data.affected_items",
            },
            "soar": {
                "simulate": True,
                "shuffle_webhook_url": "",
                "api_key": "",
                "playbooks": {
                    "critical": "block_and_isolate",
                    "high": "isolate_host",
                    "medium": "enrich_and_notify",
                    "low": "notify_only",
                },
            },
        }
        Path(self.config["paths"]["siem_events_input"]).write_text(
            "\n".join(
                [
                    json.dumps({"agent": {"id": "001", "name": "ws-01"}, "data": {"srcip": "185.220.101.1", "url": "https://benign.example"}}),
                    json.dumps({"agent": {"id": "002", "name": "ws-02"}, "data": {"srcip": "10.0.0.1", "url": "https://evil.test/portal"}}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

    async def asyncTearDown(self):
        self.temp_dir.cleanup()

    async def test_collector_extracts_multiple_ioc_types(self):
        collector = ThreatFeedCollector(self.config, self.logger)
        indicators = await collector.collect()
        values = {indicator.value for indicator in indicators}
        self.assertIn("185.220.101.1", values)
        self.assertIn("http://bad.example/login", values)
        self.assertIn("https://evil.test/portal", values)
        self.assertTrue(Path(self.config["paths"]["feed_metrics_file"]).exists())

    async def test_collector_parses_structured_json_meaningful_fields_only(self):
        config = self.config | {
            "feeds": [
                {
                    "name": "json_feed",
                    "type": "http_get",
                    "enabled": True,
                    "url": "https://example.test/feed.json",
                    "parser": "json",
                }
            ]
        }
        collector = ThreatFeedCollector(config, self.logger)

        class Response:
            status_code = 200
            headers = {"content-type": "application/json"}
            content = json.dumps(
                {
                    "data": [
                        {"url": "https://bad.example/payload", "description": "seen at 10.0.0.1"},
                        {"domain": "evil.test", "note": "ignore 8.8.8.8 in prose"},
                    ]
                }
            ).encode("utf-8")

        with patch("cti.collector.requests.request", return_value=Response()):
            indicators = await collector.collect()

        values = {(indicator.value, indicator.type) for indicator in indicators}
        self.assertIn(("https://bad.example/payload", "URL"), values)
        self.assertIn(("evil.test", "Domain"), values)
        self.assertNotIn(("10.0.0.1", "IP"), values)
        self.assertNotIn(("8.8.8.8", "IP"), values)

    async def test_collector_supports_threatfox_post_parser(self):
        config = self.config | {
            "feeds": [
                {
                    "name": "threatfox_live",
                    "type": "http_post",
                    "enabled": True,
                    "url": "https://threatfox-api.abuse.ch/api/v1/",
                    "method": "POST",
                    "body": {"query": "get_iocs", "days": 1},
                    "parser": "threatfox",
                }
            ]
        }
        collector = ThreatFeedCollector(config, self.logger)

        class Response:
            status_code = 200
            headers = {"content-type": "application/json"}
            content = json.dumps(
                {
                    "data": [
                        {"ioc": "185.220.101.1", "ioc_type": "ip:port", "confidence_level": 90},
                        {"ioc": "https://evil.test/portal", "ioc_type": "url", "confidence_level": 75},
                    ]
                }
            ).encode("utf-8")

        with patch("cti.collector.requests.request", return_value=Response()) as request_mock:
            indicators = await collector.collect()

        self.assertEqual(request_mock.call_args.kwargs["method"], "POST")
        values = {(indicator.value, indicator.type) for indicator in indicators}
        self.assertIn(("185.220.101.1", "IP"), values)
        self.assertIn(("https://evil.test/portal", "URL"), values)

    async def test_collector_supports_gzip_csv_feeds(self):
        config = self.config | {
            "feeds": [
                {
                    "name": "urlhaus_live",
                    "type": "http_get",
                    "enabled": True,
                    "url": "https://example.test/feed.csv.gz",
                    "parser": "urlhaus",
                }
            ]
        }
        collector = ThreatFeedCollector(config, self.logger)
        csv_body = b"# comment\nid,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n1,2024-01-01,https://bad.example/a,online,2024-01-01,malware,,,team\n"

        class Response:
            status_code = 200
            headers = {"content-type": "application/gzip"}
            content = __import__("gzip").compress(csv_body)

        with patch("cti.collector.requests.request", return_value=Response()):
            indicators = await collector.collect()

        values = {(indicator.value, indicator.type) for indicator in indicators}
        self.assertIn(("https://bad.example/a", "URL"), values)

    async def test_correlator_deduplicates_and_preserves_sources(self):
        collector = ThreatFeedCollector(self.config, self.logger)
        enricher = IOCEnricher(self.logger)
        correlator = IOCCorrelator(self.logger)

        collected = await collector.collect()
        enriched = await enricher.enrich(collected)
        correlated = correlator.correlate(enriched)
        ip_record = next(indicator for indicator in correlated if indicator.value == "185.220.101.1")
        self.assertEqual(sorted(ip_record.sources), ["feed_a", "feed_b"])
        self.assertIn(ip_record.severity, {"high", "critical"})

    async def test_full_orchestrator_generates_exports_and_incidents(self):
        collector = ThreatFeedCollector(self.config, self.logger)
        enricher = IOCEnricher(self.logger)
        correlator = IOCCorrelator(self.logger)
        misp_client = MISPClient(self.config, self.logger)
        wazuh_exporter = WazuhExporter(self.config, self.logger)
        misp_sync_service = MISPSyncService(misp_client, wazuh_exporter, self.logger)
        shuffle_client = ShuffleClient(self.config, self.logger)
        database = SQLiteDatabase(self.config["paths"]["sqlite_db"], self.logger)
        orchestrator = ClosedLoopOrchestrator(
            collector,
            enricher,
            correlator,
            misp_client,
            misp_sync_service,
            wazuh_exporter,
            shuffle_client,
            database,
            self.logger,
        )

        result = await orchestrator.run_once()
        self.assertGreaterEqual(result["summary"]["alert_count"], 2)
        self.assertEqual(len(database.list_incidents()), result["summary"]["incident_count"])

        cdb_content = Path(self.config["paths"]["siem_cdb_export"]).read_text(encoding="utf-8")
        self.assertIn("185.220.101.1:malicious", cdb_content)

        misp_state = json.loads(Path(self.config["paths"]["misp_state_file"]).read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(misp_state), 3)

    async def test_wazuh_detection_matches_domain_from_url_attribute(self):
        wazuh_exporter = WazuhExporter(self.config, self.logger)
        Path(self.config["paths"]["siem_events_input"]).write_text(
            json.dumps({"agent": {"id": "002", "name": "ws-02"}, "data": {"domain": "evil.test"}}) + "\n",
            encoding="utf-8",
        )
        attributes = [
            {
                "value": "https://evil.test/portal",
                "type": "url",
                "tags": ["severity:high"],
                "metadata": {"source": "feed_b"},
            }
        ]
        alerts = wazuh_exporter.detect_matches(attributes)
        self.assertTrue(any(alert.ioc_value == "https://evil.test/portal" for alert in alerts))

    async def test_wazuh_detection_can_poll_api(self):
        config = self.config | {
            "siem": self.config["siem"] | {
                "input_source": "api",
                "api_url": "https://wazuh.example:55000",
            }
        }
        wazuh_exporter = WazuhExporter(config, self.logger)
        attributes = [
            {
                "value": "185.220.101.1",
                "type": "ip-dst",
                "tags": ["severity:critical"],
                "metadata": {},
            }
        ]

        class TokenResponse:
            status_code = 200
            text = "token-123"

            def raise_for_status(self):
                return None

        class EventsResponse:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"data": {"affected_items": [{"agent": {"id": "001"}, "data": {"srcip": "185.220.101.1"}}]}}

        with patch("siem.wazuh_exporter.requests.post", return_value=TokenResponse()), patch(
            "siem.wazuh_exporter.requests.get", return_value=EventsResponse()
        ):
            alerts = wazuh_exporter.detect_matches(attributes)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].ioc_value, "185.220.101.1")

    async def test_shuffle_send_alert_failure_is_captured(self):
        config = self.config | {
            "soar": {
                "simulate": False,
                "shuffle_webhook_url": "https://shuffle.example/hook",
                "response_webhook_url": "https://shuffle.example/response",
                "api_key": "token",
                "playbooks": {
                    "critical": "block_and_isolate",
                    "high": "isolate_host",
                    "medium": "enrich_and_notify",
                    "low": "notify_only",
                },
            }
        }
        client = ShuffleClient(config, self.logger)
        client._post_webhook = lambda url, payload: (_ for _ in ()).throw(RuntimeError("webhook down"))
        result = await client.send_alert(
            type(
                "Alert",
                (),
                {
                    "ioc_value": "185.220.101.1",
                    "ioc_type": "ip-dst",
                    "severity": "critical",
                    "enrichment": {},
                    "matched_field": "srcip",
                    "source_event": {"hostname": "ws-01"},
                },
            )()
        )
        self.assertEqual(result["status"], "failed")

    def test_load_config_rejects_invalid_production_integrations(self):
        config_path = self.base / "invalid.yaml"
        config_path.write_text(
            """
app:
  request_timeout_seconds: 5
  retry_attempts: 2
paths:
  sqlite_db: ./data/test.db
  misp_state_file: ./data/misp.json
  siem_json_export: ./data/iocs.json
  siem_cdb_export: ./data/iocs.cdb
  siem_stream_export: ./data/iocs.jsonl
  siem_events_input: ./data/events.jsonl
feeds:
  - name: one
    type: mock
    payload: ["185.220.101.1"]
misp:
  simulate: false
  base_url: ""
  api_key: ""
  event_info_prefix: ClosedLoop CTI
siem:
  cdb_label: malicious
  events_format: jsonl
soar:
  simulate: true
""",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "misp.base_url is required"):
            load_config(str(config_path))

    def test_load_config_supports_env_or_file_secret_resolution(self):
        secret_path = self.base / "misp_secret.txt"
        secret_path.write_text("secret-from-file\n", encoding="utf-8")
        os.environ["MISP_URL"] = "https://localhost:8443"
        os.environ["MISP_API_KEY_FILE"] = str(secret_path)
        os.environ["SHUFFLE_WEBHOOK_URL"] = "http://localhost:3001/api/v1/hooks/ingest"
        os.environ["SHUFFLE_RESPONSE_WEBHOOK_URL"] = "http://localhost:3001/api/v1/hooks/respond"
        os.environ["SHUFFLE_API_KEY"] = "shuffle-token"
        os.environ["WAZUH_API_URL"] = "https://localhost:55000"
        os.environ["WAZUH_API_USERNAME"] = "wazuh"
        os.environ["WAZUH_API_PASSWORD"] = "wazuh-pass"
        config_path = self.base / "valid.yaml"
        config_path.write_text(
            """
app:
  request_timeout_seconds: 5
  retry_attempts: 2
paths:
  sqlite_db: ./data/test.db
  siem_json_export: ./data/iocs.json
  siem_cdb_export: ./data/iocs.cdb
  siem_stream_export: ./data/iocs.jsonl
  siem_events_input: ./data/events.jsonl
feeds:
  - name: one
    type: mock
    payload: ["185.220.101.1"]
misp:
  simulate: false
  base_url: ${ENV:MISP_URL}
  api_key: ${ENV_OR_FILE:MISP_API_KEY}
  event_info_prefix: ClosedLoop
siem:
  cdb_label: malicious
  events_format: jsonl
  input_source: api
  api_url: ${ENV:WAZUH_API_URL}
  api_username: ${ENV_OR_FILE:WAZUH_API_USERNAME}
  api_password: ${ENV_OR_FILE:WAZUH_API_PASSWORD}
soar:
  simulate: false
  shuffle_webhook_url: ${ENV:SHUFFLE_WEBHOOK_URL}
  response_webhook_url: ${ENV:SHUFFLE_RESPONSE_WEBHOOK_URL}
  api_key: ${ENV_OR_FILE:SHUFFLE_API_KEY}
  playbooks:
    critical: block_and_isolate
""",
            encoding="utf-8",
        )
        try:
            config = load_config(str(config_path))
        finally:
            for key in (
                "MISP_URL",
                "MISP_API_KEY_FILE",
                "SHUFFLE_WEBHOOK_URL",
                "SHUFFLE_RESPONSE_WEBHOOK_URL",
                "SHUFFLE_API_KEY",
                "WAZUH_API_URL",
                "WAZUH_API_USERNAME",
                "WAZUH_API_PASSWORD",
            ):
                os.environ.pop(key, None)

        self.assertEqual(config["misp"]["api_key"], "secret-from-file")


if __name__ == "__main__":
    unittest.main()
