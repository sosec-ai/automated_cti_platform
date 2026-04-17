"""Shuffle webhook client with optional local simulation mode for tests."""

from __future__ import annotations

import asyncio
from typing import Any

import requests

from db.models import AlertRecord
from utils.helpers import retry_async, utc_now_iso


class ShuffleClient:
    """Dispatches alerts and response actions to local SOAR webhooks."""

    def __init__(self, config: dict[str, Any], logger) -> None:
        self.config = config
        self.logger = logger
        self.soar_config = config["soar"]
        self.timeout = config["app"]["request_timeout_seconds"]
        self.retry_attempts = config["app"]["retry_attempts"]
        self.retry_backoff = config["app"]["retry_backoff_seconds"]

    async def send_alert(self, alert: AlertRecord) -> dict[str, Any]:
        payload = {
            "ioc": alert.ioc_value,
            "ioc_type": alert.ioc_type,
            "severity": alert.severity,
            "enrichment": alert.enrichment,
            "matched_field": alert.matched_field,
            "event": alert.source_event,
            "timestamp": utc_now_iso(),
            "playbook": self._playbook_for(alert.severity),
        }

        if self.soar_config.get("simulate", False):
            self.logger.info("Simulated Shuffle alert dispatch", extra={"ioc": alert.ioc_value, "severity": alert.severity})
            return {"status": "simulated", "payload": payload}

        try:
            response = await retry_async(
                lambda: asyncio.to_thread(self._post_webhook, self.soar_config["shuffle_webhook_url"], payload),
                attempts=self.retry_attempts,
                backoff_seconds=self.retry_backoff,
                logger=self.logger,
                operation_name="shuffle_webhook",
            )
            self.logger.info(
                "Shuffle alert dispatched",
                extra={"ioc": alert.ioc_value, "severity": alert.severity, "playbook": payload["playbook"]},
            )
            return {"status": "sent", "payload": payload, "response": response}
        except Exception as error:
            self.logger.error("Shuffle alert dispatch failed", extra={"ioc": alert.ioc_value, "error": str(error)})
            return {"status": "failed", "payload": payload, "error": str(error)}

    async def execute_response(self, alert: AlertRecord) -> dict[str, str]:
        playbook = self._playbook_for(alert.severity)
        action = self._action_for(playbook)
        payload = {
            "ioc": alert.ioc_value,
            "ioc_type": alert.ioc_type,
            "severity": alert.severity,
            "action": action,
            "playbook": playbook,
            "matched_field": alert.matched_field,
            "event": alert.source_event,
            "timestamp": utc_now_iso(),
        }

        if self.soar_config.get("simulate", False):
            self.logger.warning("Simulated response action", extra={"ioc": alert.ioc_value, "action": action})
            return {"action_taken": action, "status": "completed"}

        response_url = self.soar_config.get("response_webhook_url") or self.soar_config["shuffle_webhook_url"]
        try:
            await retry_async(
                lambda: asyncio.to_thread(self._post_webhook, response_url, payload),
                attempts=self.retry_attempts,
                backoff_seconds=self.retry_backoff,
                logger=self.logger,
                operation_name="shuffle_response",
            )
            self.logger.info("Shuffle response executed", extra={"ioc": alert.ioc_value, "action": action, "playbook": playbook})
            return {"action_taken": action, "status": "completed"}
        except Exception as error:
            self.logger.error("Shuffle response execution failed", extra={"ioc": alert.ioc_value, "action": action, "error": str(error)})
            return {"action_taken": action, "status": "failed"}

    def _post_webhook(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        response = requests.post(
            url,
            json=payload,
            timeout=self.timeout,
            headers=self._headers(),
        )
        response.raise_for_status()
        if response.content:
            try:
                return response.json()
            except ValueError:
                return {"text": response.text, "status_code": response.status_code}
        return {"status_code": response.status_code}

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        api_key = self.soar_config.get("api_key")
        if api_key:
            headers["Authorization"] = api_key
        return headers

    def _playbook_for(self, severity: str) -> str:
        playbooks = self.soar_config.get("playbooks", {})
        return playbooks.get(severity, playbooks.get("default", "notify_only"))

    def _action_for(self, playbook: str) -> str:
        if "block" in playbook and "isolate" in playbook:
            return "block_ip_and_isolate_host"
        if "block" in playbook:
            return "block_ip"
        if "isolate" in playbook:
            return "isolate_host"
        if "enrich" in playbook:
            return "enrich_and_notify"
        return "notify_only"
