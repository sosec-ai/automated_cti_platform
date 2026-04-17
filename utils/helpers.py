"""Utility helpers used across modules."""

from __future__ import annotations

import asyncio
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import yaml


IOC_PATTERNS = {
    "IP": r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}\b",
    "URL": r"https?://[^\s'\"<>]+",
    "Domain": r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",
    "Hash": r"\b(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\b",
}


def load_config(config_path: str) -> dict[str, Any]:
    with open(config_path, "r", encoding="utf-8") as handle:
        raw_config = yaml.safe_load(handle)
    config = resolve_env_placeholders(raw_config)
    validate_config(config)
    return config


def resolve_env_placeholders(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: resolve_env_placeholders(item) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_env_placeholders(item) for item in value]
    if isinstance(value, str):
        env_match = re.fullmatch(r"\$\{ENV:([A-Z0-9_]+)\}", value)
        if env_match:
            return os.getenv(env_match.group(1), "")
        env_or_file_match = re.fullmatch(r"\$\{ENV_OR_FILE:([A-Z0-9_]+)\}", value)
        if env_or_file_match:
            return resolve_env_or_file(env_or_file_match.group(1))
        file_match = re.fullmatch(r"\$\{FILE:([^}]+)\}", value)
        if file_match:
            return read_secret_file(file_match.group(1))
    return value


def resolve_env_or_file(variable_name: str) -> str:
    direct_value = os.getenv(variable_name, "")
    if direct_value:
        return direct_value
    file_path = os.getenv(f"{variable_name}_FILE", "")
    if file_path:
        return read_secret_file(file_path)
    return ""


def read_secret_file(path: str) -> str:
    file_path = Path(path)
    if not file_path.exists():
        return ""
    return file_path.read_text(encoding="utf-8").strip()


def ensure_directory(path: str | Path) -> None:
    Path(path).mkdir(parents=True, exist_ok=True)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def detect_ioc_type(value: str) -> str:
    for indicator_type, pattern in IOC_PATTERNS.items():
        if re.fullmatch(pattern, value):
            return indicator_type
    return "unknown"


def extract_iocs(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for indicator_type, pattern in IOC_PATTERNS.items():
        for match in re.findall(pattern, text):
            found.append((match, indicator_type))
    return found


def normalize_ioc(value: str, indicator_type: str) -> str:
    normalized = value.strip()
    if indicator_type in {"URL", "Domain", "Hash"}:
        normalized = normalized.lower().rstrip("/")
    return normalized


def validate_config(config: dict[str, Any]) -> None:
    app = config.get("app", {})
    paths = config.get("paths", {})
    misp = config.get("misp", {})
    siem = config.get("siem", {})
    soar = config.get("soar", {})
    feeds = config.get("feeds", [])

    required_paths = ["sqlite_db", "siem_json_export", "siem_cdb_export", "siem_stream_export", "siem_events_input"]
    missing_paths = [path_key for path_key in required_paths if not paths.get(path_key)]
    if missing_paths:
        raise ValueError(f"Missing required path settings: {', '.join(missing_paths)}")

    if not feeds:
        raise ValueError("At least one feed must be configured")
    if app.get("request_timeout_seconds", 0) <= 0:
        raise ValueError("request_timeout_seconds must be greater than zero")
    if app.get("retry_attempts", 0) <= 0:
        raise ValueError("retry_attempts must be greater than zero")

    if misp.get("simulate", False):
        if not paths.get("misp_state_file"):
            raise ValueError("paths.misp_state_file is required when MISP simulate mode is enabled")
    else:
        if not misp.get("base_url"):
            raise ValueError("misp.base_url is required when MISP simulate mode is disabled")
        if not misp.get("api_key"):
            raise ValueError("misp.api_key is required when MISP simulate mode is disabled")
        if not misp.get("event_info_prefix"):
            raise ValueError("misp.event_info_prefix is required when MISP simulate mode is disabled")

    if not soar.get("simulate", False):
        if not soar.get("shuffle_webhook_url"):
            raise ValueError("soar.shuffle_webhook_url is required when SOAR simulate mode is disabled")
        if not soar.get("playbooks"):
            raise ValueError("soar.playbooks is required when SOAR simulate mode is disabled")

    if not siem.get("cdb_label"):
        raise ValueError("siem.cdb_label is required")
    if not siem.get("events_format"):
        raise ValueError("siem.events_format is required")
    if siem.get("input_source", "file") == "api":
        if not siem.get("api_url"):
            raise ValueError("siem.api_url is required when siem.input_source is api")
        if not siem.get("api_username"):
            raise ValueError("siem.api_username is required when siem.input_source is api")
        if not siem.get("api_password"):
            raise ValueError("siem.api_password is required when siem.input_source is api")


def atomic_write_text(path: str | Path, content: str) -> None:
    path_obj = Path(path)
    ensure_directory(path_obj.parent)
    temp_path = path_obj.with_suffix(path_obj.suffix + ".tmp")
    temp_path.write_text(content, encoding="utf-8")
    temp_path.replace(path_obj)


def atomic_write_json(path: str | Path, payload: Any) -> None:
    atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True))


def severity_from_score(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 75:
        return "high"
    if score >= 60:
        return "medium"
    return "low"


def extract_domain(value: str) -> str:
    if value.startswith("http://") or value.startswith("https://"):
        return (urlparse(value).hostname or "").lower()
    return value.lower()


def normalize_for_matching(value: str) -> str:
    return value.strip().lower().rstrip("/")


async def retry_async(
    operation: Callable[[], Awaitable[Any]] | Callable[[], Any],
    *,
    attempts: int,
    backoff_seconds: float,
    logger,
    operation_name: str,
) -> Any:
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            result = operation()
            if asyncio.iscoroutine(result):
                return await result
            return result
        except Exception as error:  # pragma: no cover - exercised by integration-style paths
            last_error = error
            logger.warning(
                "Retryable operation failed",
                extra={"operation": operation_name, "attempt": attempt, "error": str(error)},
            )
            if attempt < attempts:
                await asyncio.sleep(backoff_seconds * attempt)
    if last_error is None:
        raise RuntimeError(f"Operation {operation_name} failed without exception")
    raise last_error
