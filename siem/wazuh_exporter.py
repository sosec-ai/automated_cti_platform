"""Export MISP indicators into Wazuh formats and detect matches from local Wazuh events."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import requests

from db.models import AlertRecord
from utils.helpers import atomic_write_text, ensure_directory, extract_domain, normalize_for_matching, utc_now_iso


class WazuhExporter:
    """Creates Wazuh-compatible IOC exports and inspects local Wazuh event files for matches."""

    def __init__(self, config: dict[str, Any], logger) -> None:
        self.config = config
        self.logger = logger
        self.paths = config["paths"]
        self.siem_config = config["siem"]
        self.app_config = config["app"]

    def export(self, attributes: list[dict[str, Any]]) -> dict[str, str]:
        json_path = Path(self.paths["siem_json_export"])
        cdb_path = Path(self.paths["siem_cdb_export"])
        stream_path = Path(self.paths["siem_stream_export"])
        ensure_directory(json_path.parent)

        atomic_write_text(json_path, json.dumps(attributes, indent=2))
        cdb_values = sorted({self._cdb_key(attribute) for attribute in attributes if self._cdb_key(attribute)})
        cdb_lines = [f"{value}:{self.siem_config['cdb_label']}" for value in cdb_values]
        atomic_write_text(cdb_path, "\n".join(cdb_lines) + ("\n" if cdb_lines else ""))
        self._append_stream(stream_path, attributes)

        self.logger.info(
            "Wazuh exports written",
            extra={"json_path": str(json_path), "cdb_path": str(cdb_path), "stream_path": str(stream_path), "attribute_count": len(attributes)},
        )
        return {
            "json_export": str(json_path),
            "cdb_export": str(cdb_path),
            "stream_export": str(stream_path),
        }

    def detect_matches(self, attributes: list[dict[str, Any]]) -> list[AlertRecord]:
        alerts: list[AlertRecord] = []
        seen_alert_keys: set[tuple[str, str, str]] = set()
        attribute_index: dict[str, list[dict[str, Any]]] = {}
        for attribute in attributes:
            for candidate in self._attribute_candidates(attribute):
                attribute_index.setdefault(candidate, []).append(attribute)

        events = self._load_events()
        for event in events:
            candidates = self._event_candidates(event)
            for candidate in candidates:
                for attribute in attribute_index.get(candidate, []):
                    severity = self._severity_from_tags(attribute.get("tags", []))
                    matched_field = self._matched_field(event, candidate)
                    dedupe_key = (self._event_identifier(event), matched_field, attribute["value"])
                    if dedupe_key in seen_alert_keys:
                        continue
                    seen_alert_keys.add(dedupe_key)
                    alerts.append(
                        AlertRecord(
                            ioc_value=attribute["value"],
                            ioc_type=attribute["type"],
                            severity=severity,
                            enrichment=attribute.get("metadata", {}),
                            matched_field=matched_field,
                            source_event=event,
                        )
                    )

        self.logger.info(
            "Wazuh detection completed",
            extra={"event_count": len(events), "attribute_count": len(attributes), "alert_count": len(alerts)},
        )
        return alerts

    def _append_stream(self, stream_path: Path, attributes: list[dict[str, Any]]) -> None:
        ensure_directory(stream_path.parent)
        with stream_path.open("a", encoding="utf-8") as handle:
            for attribute in attributes:
                handle.write(
                    json.dumps(
                        {
                            "exported_at": utc_now_iso(),
                            "source": "closed_loop_cti",
                            "attribute": attribute,
                        }
                    )
                )
                handle.write("\n")

    def _load_events(self) -> list[dict[str, Any]]:
        if self.siem_config.get("input_source", "file").lower() == "api":
            return self._load_events_from_api()

        events_path = Path(self.paths["siem_events_input"])
        if not events_path.exists():
            self.logger.warning("Wazuh events input file not found", extra={"events_path": str(events_path)})
            return []

        content = events_path.read_text(encoding="utf-8").strip()
        if not content:
            return []

        events_format = self.siem_config.get("events_format", "jsonl").lower()
        try:
            if events_format == "json":
                data = json.loads(content)
                if isinstance(data, list):
                    return [event for event in data if isinstance(event, dict)]
                if isinstance(data, dict):
                    return [data]
                return []
            return [json.loads(line) for line in content.splitlines() if line.strip()]
        except json.JSONDecodeError as error:
            self.logger.error("Malformed Wazuh events input", extra={"events_path": str(events_path), "error": str(error)})
            return []

    def _load_events_from_api(self) -> list[dict[str, Any]]:
        attempts = self.app_config["retry_attempts"]
        last_error: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                return self._fetch_events_from_api()
            except Exception as error:
                last_error = error
                self.logger.warning(
                    "Retrying Wazuh API polling",
                    extra={"attempt": attempt, "error": str(error)},
                )
                if attempt < attempts:
                    time.sleep(self.app_config["retry_backoff_seconds"] * attempt)
        self.logger.error("Wazuh API polling failed", extra={"error": str(last_error) if last_error else "unknown"})
        return []

    def _fetch_events_from_api(self) -> list[dict[str, Any]]:
        token = self._fetch_api_token()
        endpoint = self.siem_config["api_url"].rstrip("/") + self.siem_config.get("api_events_endpoint", "")
        method = self.siem_config.get("api_events_method", "GET").upper()
        query = self.siem_config.get("api_events_query", {})
        body = self.siem_config.get("api_events_body", {})

        request_kwargs: dict[str, Any] = {
            "headers": {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            "timeout": self.app_config["request_timeout_seconds"],
            "verify": self.siem_config.get("api_verify_tls", True),
        }
        if method == "GET":
            request_kwargs["params"] = query
            response = requests.get(endpoint, **request_kwargs)
        else:
            request_kwargs["json"] = body or query
            response = requests.post(endpoint, **request_kwargs)

        response.raise_for_status()
        payload = response.json()
        items = self._extract_api_items(payload)
        self.logger.info("Polled Wazuh events from API", extra={"event_count": len(items), "endpoint": endpoint})
        return items

    def _fetch_api_token(self) -> str:
        auth_endpoint = self.siem_config["api_url"].rstrip("/") + self.siem_config.get("api_auth_endpoint", "/security/user/authenticate?raw=true")
        response = requests.post(
            auth_endpoint,
            auth=(self.siem_config["api_username"], self.siem_config["api_password"]),
            timeout=self.app_config["request_timeout_seconds"],
            verify=self.siem_config.get("api_verify_tls", True),
        )
        response.raise_for_status()
        token = response.text.strip()
        if token.startswith('"') and token.endswith('"'):
            token = token[1:-1]
        return token

    def _extract_api_items(self, payload: Any) -> list[dict[str, Any]]:
        response_path = self.siem_config.get("api_response_items_path", "")
        if response_path:
            current = payload
            for part in response_path.split("."):
                if not isinstance(current, dict) or part not in current:
                    current = []
                    break
                current = current[part]
            if isinstance(current, list):
                return [item for item in current if isinstance(item, dict)]
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        for candidate in ("affected_items", "items"):
            if isinstance(payload, dict) and isinstance(payload.get(candidate), list):
                return [item for item in payload[candidate] if isinstance(item, dict)]
        if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
            data = payload["data"]
            for candidate in ("affected_items", "items"):
                if isinstance(data.get(candidate), list):
                    return [item for item in data[candidate] if isinstance(item, dict)]
        return []

    def _event_candidates(self, event: dict[str, Any]) -> list[str]:
        values = []
        srcip = self._lookup_event_value(event, "srcip", "data.srcip", "data.src_ip", "input.srcip")
        url = self._lookup_event_value(event, "url", "data.url", "data.uri", "input.url")
        domain = self._lookup_event_value(event, "domain", "data.domain", "input.domain")
        sha256 = self._lookup_event_value(event, "sha256", "data.sha256", "syscheck.sha256_after")
        md5 = self._lookup_event_value(event, "md5", "data.md5", "syscheck.md5_after")

        for value in (srcip, domain, sha256, md5):
            if value:
                values.append(normalize_for_matching(str(value)))
        if url:
            normalized_url = normalize_for_matching(str(url))
            values.append(normalized_url)
            extracted = extract_domain(normalized_url)
            if extracted:
                values.append(extracted)
        return list(dict.fromkeys(values))

    def _attribute_candidates(self, attribute: dict[str, Any]) -> list[str]:
        value = normalize_for_matching(attribute["value"])
        candidates = [value]
        if attribute.get("type") == "url":
            domain = extract_domain(value)
            if domain:
                candidates.append(domain)
        return list(dict.fromkeys(candidates))

    def _matched_field(self, event: dict[str, Any], candidate: str) -> str:
        field_checks = {
            "srcip": self._lookup_event_value(event, "srcip", "data.srcip", "data.src_ip", "input.srcip"),
            "domain": self._lookup_event_value(event, "domain", "data.domain", "input.domain"),
            "sha256": self._lookup_event_value(event, "sha256", "data.sha256", "syscheck.sha256_after"),
            "md5": self._lookup_event_value(event, "md5", "data.md5", "syscheck.md5_after"),
        }
        for field_name, value in field_checks.items():
            if normalize_for_matching(str(value or "")) == candidate:
                return field_name
        return "url"

    def _event_identifier(self, event: dict[str, Any]) -> str:
        return str(
            self._lookup_event_value(event, "id", "rule.id", "agent.id", "agent.name", "timestamp")
            or "unknown"
        )

    def _lookup_event_value(self, event: dict[str, Any], *paths: str) -> Any:
        for path in paths:
            current: Any = event
            for part in path.split("."):
                if not isinstance(current, dict) or part not in current:
                    current = None
                    break
                current = current[part]
            if current is not None and current != "":
                return current
        return None

    def _cdb_key(self, attribute: dict[str, Any]) -> str:
        attribute_type = attribute.get("type", "")
        value = normalize_for_matching(attribute.get("value", ""))
        if attribute_type == "url":
            return extract_domain(value)
        return value

    def _severity_from_tags(self, tags: list[str]) -> str:
        for tag in tags:
            if tag.startswith("severity:"):
                return tag.split(":", 1)[1]
        return "medium"
