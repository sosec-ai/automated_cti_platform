"""MISP API client with optional local simulation mode for tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from db.models import Indicator
from utils.helpers import atomic_write_text, ensure_directory, retry_async, utc_now_iso


class MISPClient:
    """Pushes indicators to a real MISP instance and retrieves searchable attributes."""

    def __init__(self, config: dict[str, Any], logger) -> None:
        self.config = config
        self.logger = logger
        self.misp_config = config["misp"]
        self.paths = config["paths"]
        self.timeout = config["app"]["request_timeout_seconds"]
        self.retry_attempts = config["app"]["retry_attempts"]
        self.retry_backoff = config["app"]["retry_backoff_seconds"]

    async def push_indicators(self, indicators: list[Indicator]) -> list[dict[str, Any]]:
        if not indicators:
            return []
        if self.misp_config.get("simulate", False):
            return await self._push_simulated(indicators)
        return await retry_async(
            lambda: self._push_remote(indicators),
            attempts=self.retry_attempts,
            backoff_seconds=self.retry_backoff,
            logger=self.logger,
            operation_name="misp_push",
        )

    async def fetch_latest_attributes(self) -> list[dict[str, Any]]:
        if self.misp_config.get("simulate", False):
            return await self._fetch_simulated()
        return await retry_async(
            self._fetch_remote,
            attempts=self.retry_attempts,
            backoff_seconds=self.retry_backoff,
            logger=self.logger,
            operation_name="misp_fetch",
        )

    async def _push_simulated(self, indicators: list[Indicator]) -> list[dict[str, Any]]:
        state_path = Path(self.paths["misp_state_file"])
        ensure_directory(state_path.parent)
        existing: list[dict[str, Any]] = []
        if state_path.exists():
            existing = json.loads(state_path.read_text(encoding="utf-8"))
        known_keys = {
            (event["attribute"]["value"], event["attribute"]["type"])
            for event in existing
            if "attribute" in event
        }

        created: list[dict[str, Any]] = []
        event_id = f"sim-{utc_now_iso()}"
        for indicator in indicators:
            attribute = self._attribute_payload(indicator)
            if (attribute["value"], attribute["type"]) in known_keys:
                continue
            created_event = {
                "event_id": event_id,
                "info": f"{self.misp_config.get('event_info_prefix', 'ClosedLoop CTI')} {utc_now_iso()}",
                "timestamp": utc_now_iso(),
                "tags": self.misp_config.get("tags", []),
                "attribute": attribute
                | {
                    "tags": [tag["name"] for tag in attribute.get("Tag", [])],
                    "metadata": indicator.metadata,
                },
            }
            created.append(created_event)
            known_keys.add((attribute["value"], attribute["type"]))

        existing.extend(created)
        atomic_write_text(state_path, json.dumps(existing, indent=2))
        self.logger.info(
            "Stored MISP events in simulator",
            extra={"event_count": len(created), "state_file": str(state_path)},
        )
        return created

    async def _fetch_simulated(self) -> list[dict[str, Any]]:
        state_path = Path(self.paths["misp_state_file"])
        if not state_path.exists():
            return []
        events = json.loads(state_path.read_text(encoding="utf-8"))
        attributes = []
        for event in events:
            attribute = event["attribute"] | {"event_id": event["event_id"]}
            if "tags" not in attribute and "Tag" in attribute:
                attribute["tags"] = [tag["name"] for tag in attribute["Tag"] if isinstance(tag, dict) and tag.get("name")]
            attributes.append(attribute)
        self.logger.info("Loaded attributes from simulated MISP", extra={"attribute_count": len(attributes)})
        return attributes

    async def _push_remote(self, indicators: list[Indicator]) -> list[dict[str, Any]]:
        existing = await asyncio.to_thread(self._search_attributes, [indicator.value for indicator in indicators])
        existing_keys = {(item["value"], item["type"]) for item in existing}

        event_id = await asyncio.to_thread(self._create_event)
        created: list[dict[str, Any]] = []
        for indicator in indicators:
            attribute = self._attribute_payload(indicator)
            key = (attribute["value"], attribute["type"])
            if key in existing_keys:
                self.logger.info(
                    "Skipping MISP attribute already present",
                    extra={"ioc": attribute["value"], "attribute_type": attribute["type"]},
                )
                continue
            response = await asyncio.to_thread(self._add_attribute, event_id, attribute)
            created.append(response)
            existing_keys.add(key)
            self.logger.info(
                "Pushed MISP attribute",
                extra={"event_id": event_id, "ioc": attribute["value"], "attribute_type": attribute["type"]},
            )

        if created and self.misp_config.get("publish", False):
            await asyncio.to_thread(self._publish_event, event_id)
            self.logger.info("Published MISP event", extra={"event_id": event_id})
        return created

    async def _fetch_remote(self) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._search_attributes, None)

    def _create_event(self) -> str:
        payload = {
            "Event": {
                "info": f"{self.misp_config['event_info_prefix']} {utc_now_iso()}",
                "distribution": self.misp_config["distribution"],
                "threat_level_id": self.misp_config["threat_level_id"],
                "analysis": self.misp_config["analysis"],
                "Tag": [{"name": tag} for tag in self.misp_config.get("tags", [])],
            }
        }
        response = requests.post(
            f"{self.misp_config['base_url'].rstrip('/')}/events/add",
            json=payload,
            headers=self._headers(),
            timeout=self.timeout,
            verify=self.misp_config.get("verify_tls", True),
        )
        response.raise_for_status()
        data = response.json()
        event_id = str(data.get("Event", {}).get("id") or data.get("id") or "")
        if not event_id:
            raise RuntimeError("MISP create event response did not include an event id")
        return event_id

    def _add_attribute(self, event_id: str, attribute: dict[str, Any]) -> dict[str, Any]:
        response = requests.post(
            f"{self.misp_config['base_url'].rstrip('/')}/attributes/add/{event_id}",
            json={"Attribute": attribute},
            headers=self._headers(),
            timeout=self.timeout,
            verify=self.misp_config.get("verify_tls", True),
        )
        response.raise_for_status()
        return response.json()

    def _publish_event(self, event_id: str) -> None:
        response = requests.post(
            f"{self.misp_config['base_url'].rstrip('/')}/events/publish/{event_id}",
            headers=self._headers(),
            timeout=self.timeout,
            verify=self.misp_config.get("verify_tls", True),
        )
        response.raise_for_status()

    def _search_attributes(self, values: list[str] | None) -> list[dict[str, Any]]:
        search_payload: dict[str, Any] = {
            "returnFormat": "json",
            "to_ids": True,
            "limit": 5000,
        }
        if values:
            search_payload["value"] = values

        response = requests.post(
            f"{self.misp_config['base_url'].rstrip('/')}/attributes/restSearch",
            json=search_payload,
            headers=self._headers(),
            timeout=self.timeout,
            verify=self.misp_config.get("verify_tls", True),
        )
        response.raise_for_status()
        data = response.json()
        raw_attributes = data.get("response", {}).get("Attribute", [])
        return [self._normalize_attribute(attribute) for attribute in raw_attributes]

    def _normalize_attribute(self, attribute: dict[str, Any]) -> dict[str, Any]:
        value = attribute.get("value", "")
        return {
            "event_id": str(attribute.get("event_id", "")),
            "value": value,
            "type": attribute.get("type", "text"),
            "category": attribute.get("category", "Network activity"),
            "to_ids": attribute.get("to_ids", True),
            "comment": attribute.get("comment", ""),
            "tags": [
                tag.get("name", "")
                for tag in attribute.get("Tag", []) + attribute.get("tags", [])
                if isinstance(tag, dict) and tag.get("name")
            ],
            "metadata": {
                "domain": (urlparse(value).hostname or "").lower() if value.startswith(("http://", "https://")) else "",
            },
        }

    def _attribute_payload(self, indicator: Indicator) -> dict[str, Any]:
        comment_parts = [
            f"severity={indicator.severity}",
            f"score={indicator.risk_score}",
            f"sources={','.join(sorted(indicator.sources))}",
        ]
        return {
            "type": self._misp_type(indicator.type),
            "category": "Payload delivery" if indicator.type == "Hash" else "Network activity",
            "to_ids": True,
            "value": indicator.value,
            "comment": ";".join(comment_parts),
            "Tag": [{"name": f"severity:{indicator.severity}"}]
            + [{"name": f"source:{source}"} for source in sorted(indicator.sources)],
        }

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": self.misp_config["api_key"],
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _misp_type(self, indicator_type: str) -> str:
        if indicator_type == "Hash":
            return "sha256"
        return {"IP": "ip-dst", "Domain": "domain", "URL": "url"}.get(indicator_type, "text")
