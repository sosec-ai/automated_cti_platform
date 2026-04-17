"""Collect indicators from mock and OSINT feeds."""

from __future__ import annotations

import asyncio
import csv
import gzip
import io
import json
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from db.models import Indicator
from utils.helpers import atomic_write_json, detect_ioc_type, ensure_directory, extract_iocs, normalize_ioc, utc_now_iso


MEANINGFUL_FIELDS = {
    "indicator",
    "indicator_value",
    "ioc",
    "ioc_value",
    "ip",
    "ip_address",
    "src_ip",
    "dst_ip",
    "domain",
    "hostname",
    "host",
    "url",
    "uri",
    "link",
    "md5",
    "sha1",
    "sha256",
    "sha512",
    "hash",
    "hash_value",
}

USER_AGENT = "ClosedLoopCTI/1.0"


class FeedCollectionError(Exception):
    """Raised when a feed cannot be collected safely."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class ThreatFeedCollector:
    """Collects IOCs from mock, HTTP GET, and HTTP POST feeds."""

    def __init__(self, config: dict[str, Any], logger) -> None:
        self.config = config
        self.logger = logger
        self.timeout = config["app"]["request_timeout_seconds"]
        self.retry_attempts = config["app"]["retry_attempts"]
        self.retry_backoff = config["app"]["retry_backoff_seconds"]
        default_metrics_path = str(Path(config.get("paths", {}).get("data_dir", "./data")) / "feed_metrics.json")
        self.metrics_path = Path(config.get("paths", {}).get("feed_metrics_file", default_metrics_path))

    async def collect(self) -> list[Indicator]:
        tasks = [
            self._collect_from_feed(feed)
            for feed in self.config.get("feeds", [])
            if feed.get("enabled", True)
        ]
        if not tasks:
            return []
        feed_results = await asyncio.gather(*tasks)
        indicators = [indicator for result in feed_results for indicator in result]
        self.logger.info("IOC collection completed", extra={"feed_count": len(tasks), "indicator_count": len(indicators)})
        return indicators

    async def _collect_from_feed(self, feed: dict[str, Any]) -> list[Indicator]:
        feed_name = feed["name"]
        feed_type = feed.get("type", "mock")
        self.logger.info("Collecting feed", extra={"feed_name": feed_name, "feed_type": feed_type})

        try:
            if feed_type == "mock":
                await asyncio.sleep(0.05)
                indicators = self._indicators_from_payload(feed_name, feed.get("payload", []), feed)
            elif feed_type in {"http_get", "http_post"}:
                payload = await self._fetch_http_feed(feed)
                indicators = self._indicators_from_payload(feed_name, payload, feed)
            else:
                raise FeedCollectionError(f"Unsupported feed type: {feed_type}")
        except FeedCollectionError as error:
            self._record_feed_metric(feed, status="failed", ioc_count=0, error=str(error))
            self.logger.error(
                "Feed collection failed",
                extra={"feed_name": feed_name, "feed_type": feed_type, "error": str(error)},
            )
            return []
        except Exception as error:  # pragma: no cover - defensive guard
            self._record_feed_metric(feed, status="failed", ioc_count=0, error=str(error))
            self.logger.exception(
                "Unhandled feed collection failure",
                extra={"feed_name": feed_name, "feed_type": feed_type, "error": str(error)},
            )
            return []

        self._record_feed_metric(feed, status="success", ioc_count=len(indicators))
        self.logger.info(
            "Feed collection succeeded",
            extra={"feed_name": feed_name, "feed_type": feed_type, "ioc_count": len(indicators)},
        )
        return indicators

    async def _fetch_http_feed(self, feed: dict[str, Any]) -> Any:
        attempts = max(1, self.retry_attempts)
        for attempt in range(1, attempts + 1):
            try:
                return await asyncio.to_thread(self._request_feed, feed)
            except FeedCollectionError as error:
                if not error.retryable or attempt >= attempts:
                    raise
                self.logger.warning(
                    "Retrying feed after error",
                    extra={"feed_name": feed["name"], "attempt": attempt, "error": str(error)},
                )
                await asyncio.sleep(self.retry_backoff * attempt)
            except Exception as error:
                if attempt >= attempts:
                    raise FeedCollectionError(str(error), retryable=False) from error
                self.logger.warning(
                    "Retrying feed after unexpected error",
                    extra={"feed_name": feed["name"], "attempt": attempt, "error": str(error)},
                )
                await asyncio.sleep(self.retry_backoff * attempt)
        raise FeedCollectionError(f"Feed failed after {attempts} attempts", retryable=False)

    def _request_feed(self, feed: dict[str, Any]) -> Any:
        method = feed.get("method") or ("POST" if feed.get("type") == "http_post" else "GET")
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"} | dict(feed.get("headers", {}))
        body = feed.get("body")

        request_kwargs: dict[str, Any] = {
            "method": method.upper(),
            "url": feed["url"],
            "headers": headers,
            "timeout": self.timeout,
        }
        if request_kwargs["method"] == "POST" and body is not None:
            if isinstance(body, (dict, list)):
                request_kwargs["json"] = body
            else:
                request_kwargs["data"] = body

        try:
            response = requests.request(**request_kwargs)
        except requests.Timeout as error:
            raise FeedCollectionError(f"Timeout while collecting {feed['name']}", retryable=True) from error
        except requests.RequestException as error:
            raise FeedCollectionError(f"HTTP error while collecting {feed['name']}: {error}", retryable=True) from error

        if response.status_code == 403:
            raise FeedCollectionError(f"Access forbidden for {feed['name']} (HTTP 403)", retryable=False)
        if response.status_code == 429:
            retry_after = self._retry_after_seconds(response.headers.get("Retry-After"))
            if retry_after:
                time.sleep(retry_after)
            raise FeedCollectionError(f"Rate limited by {feed['name']} (HTTP 429)", retryable=True)
        if 500 <= response.status_code < 600:
            raise FeedCollectionError(f"Server error from {feed['name']} (HTTP {response.status_code})", retryable=True)
        if 400 <= response.status_code < 500:
            raise FeedCollectionError(f"Client error from {feed['name']} (HTTP {response.status_code})", retryable=False)

        return self._decode_response(feed, response)

    def _decode_response(self, feed: dict[str, Any], response: requests.Response) -> Any:
        content = response.content
        content_type = response.headers.get("content-type", "").lower()
        parser = str(feed.get("parser", "auto")).lower()
        encoding = self._detect_encoding(feed["url"], content_type, content, parser)

        try:
            if encoding == "gzip":
                content = gzip.decompress(content)
            elif encoding == "zip":
                content = self._read_zip_payload(content, feed["name"])
        except (OSError, zipfile.BadZipFile) as error:
            raise FeedCollectionError(f"Malformed compressed payload from {feed['name']}: {error}", retryable=False) from error

        if parser in {"threatfox", "malwarebazaar"}:
            try:
                return json.loads(content.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise FeedCollectionError(f"Malformed JSON payload from {feed['name']}: {error}", retryable=False) from error

        if parser in {"csv", "urlhaus"} or "csv" in content_type or ".csv" in feed["url"].lower():
            return self._parse_csv_text(content, feed["name"])

        if parser == "json" or "json" in content_type or feed["url"].lower().endswith(".json"):
            try:
                return json.loads(content.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise FeedCollectionError(f"Malformed JSON payload from {feed['name']}: {error}", retryable=False) from error

        try:
            return content.decode("utf-8")
        except UnicodeDecodeError as error:
            raise FeedCollectionError(f"Malformed text payload from {feed['name']}: {error}", retryable=False) from error

    def _indicators_from_payload(self, source: str, payload: Any, feed: dict[str, Any]) -> list[Indicator]:
        parser = str(feed.get("parser", "auto")).lower()
        now = utc_now_iso()

        if parser == "openphish":
            extracted = self._extract_plain_text(payload, preferred_type="URL")
        elif parser == "urlhaus":
            extracted = self._extract_urlhaus(payload)
        elif parser == "threatfox":
            extracted = self._extract_threatfox(payload)
        elif parser == "malwarebazaar":
            extracted = self._extract_malwarebazaar(payload)
        elif isinstance(payload, list) and payload and all(isinstance(item, dict) for item in payload):
            extracted = self._extract_csv_rows(payload)
        elif isinstance(payload, list):
            extracted = self._extract_plain_text(payload)
        elif isinstance(payload, (dict, list)):
            extracted = self._extract_structured_iocs(payload)
        else:
            extracted = self._extract_plain_text(payload)

        deduped: dict[tuple[str, str], Indicator] = {}
        for value, indicator_type, metadata in extracted:
            normalized_value = normalize_ioc(value, indicator_type)
            if detect_ioc_type(normalized_value) == "unknown":
                continue
            key = (normalized_value, indicator_type)
            if key not in deduped:
                deduped[key] = Indicator(
                    value=normalized_value,
                    type=indicator_type,
                    sources=[source],
                    first_seen=now,
                    last_seen=now,
                    metadata={"raw_source": source, "feed_name": source, "parser": parser or "auto"} | metadata,
                )

        return list(deduped.values())

    def _extract_plain_text(self, payload: Any, *, preferred_type: str | None = None) -> list[tuple[str, str, dict[str, Any]]]:
        if isinstance(payload, list):
            text = "\n".join(str(item) for item in payload)
        else:
            text = str(payload)
        extracted: list[tuple[str, str, dict[str, Any]]] = []
        for value, indicator_type in extract_iocs(text):
            actual_type = preferred_type or indicator_type
            extracted.append((value, actual_type, {}))
        return extracted

    def _extract_structured_iocs(self, payload: Any) -> list[tuple[str, str, dict[str, Any]]]:
        extracted: list[tuple[str, str, dict[str, Any]]] = []

        def walk(item: Any) -> None:
            if isinstance(item, dict):
                for key, value in item.items():
                    normalized_key = key.strip().lower()
                    if normalized_key in MEANINGFUL_FIELDS:
                        extracted.extend(self._extract_from_field(normalized_key, value))
                    elif isinstance(value, (dict, list)):
                        walk(value)
            elif isinstance(item, list):
                for sub_item in item:
                    walk(sub_item)

        walk(payload)
        return extracted

    def _extract_csv_rows(self, rows: list[dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
        extracted: list[tuple[str, str, dict[str, Any]]] = []
        for row in rows:
            for key, value in row.items():
                normalized_key = key.strip().lower()
                if normalized_key in MEANINGFUL_FIELDS:
                    extracted.extend(self._extract_from_field(normalized_key, value))
        return extracted

    def _extract_urlhaus(self, payload: Any) -> list[tuple[str, str, dict[str, Any]]]:
        extracted: list[tuple[str, str, dict[str, Any]]] = []
        rows = payload if isinstance(payload, list) else []
        for row in rows:
            if not isinstance(row, dict):
                continue
            for field_name in ("url", "host"):
                if row.get(field_name):
                    extracted.extend(self._extract_from_field(field_name, row[field_name]))
        return extracted

    def _extract_threatfox(self, payload: Any) -> list[tuple[str, str, dict[str, Any]]]:
        extracted: list[tuple[str, str, dict[str, Any]]] = []
        for item in payload.get("data", []) if isinstance(payload, dict) else []:
            if not isinstance(item, dict):
                continue
            ioc_value = item.get("ioc") or item.get("indicator")
            if not ioc_value:
                continue
            ioc_type = str(item.get("ioc_type", "")).lower()
            normalized_value = str(ioc_value).split(":", 1)[0] if ioc_type.startswith("ip:") else str(ioc_value)
            indicator_type = self._coerce_indicator_type(normalized_value, field_name=ioc_type or "indicator")
            if indicator_type == "unknown":
                continue
            extracted.append(
                (
                    normalized_value,
                    indicator_type,
                    {
                        "threat_type": item.get("threat_type"),
                        "confidence_level": item.get("confidence_level"),
                        "reference": item.get("reference"),
                    },
                )
            )
        return extracted

    def _extract_malwarebazaar(self, payload: Any) -> list[tuple[str, str, dict[str, Any]]]:
        extracted: list[tuple[str, str, dict[str, Any]]] = []
        for item in payload.get("data", []) if isinstance(payload, dict) else []:
            if not isinstance(item, dict):
                continue
            for field_name in ("sha256_hash", "sha1_hash", "md5_hash"):
                if item.get(field_name):
                    extracted.extend(
                        self._extract_from_field(
                            field_name,
                            item[field_name],
                            {"signature": item.get("signature"), "file_type": item.get("file_type_mime")},
                        )
                    )
        return extracted

    def _extract_from_field(
        self,
        field_name: str,
        value: Any,
        metadata: dict[str, Any] | None = None,
    ) -> list[tuple[str, str, dict[str, Any]]]:
        extracted: list[tuple[str, str, dict[str, Any]]] = []
        base_metadata = metadata or {}

        if isinstance(value, list):
            for item in value:
                extracted.extend(self._extract_from_field(field_name, item, base_metadata))
            return extracted
        if isinstance(value, dict):
            for nested_key, nested_value in value.items():
                extracted.extend(self._extract_from_field(nested_key, nested_value, base_metadata))
            return extracted

        indicator_value = str(value).strip()
        if not indicator_value:
            return extracted
        indicator_type = self._coerce_indicator_type(indicator_value, field_name=field_name)
        if indicator_type == "unknown":
            return extracted
        extracted.append((indicator_value, indicator_type, base_metadata))
        return extracted

    def _coerce_indicator_type(self, value: str, *, field_name: str) -> str:
        normalized_field = field_name.strip().lower()
        if normalized_field in {"ip", "ip_address", "src_ip", "dst_ip"}:
            return "IP"
        if normalized_field in {"domain", "hostname", "host"}:
            return "Domain"
        if normalized_field in {"url", "uri", "link"}:
            return "URL"
        if normalized_field in {"md5", "sha1", "sha256", "sha512", "hash", "hash_value", "md5_hash", "sha1_hash", "sha256_hash"}:
            return "Hash"
        detected = detect_ioc_type(value)
        return detected

    def _parse_csv_text(self, content: bytes, feed_name: str) -> list[dict[str, str]]:
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise FeedCollectionError(f"Malformed CSV payload from {feed_name}: {error}", retryable=False) from error
        rows = [line for line in text.splitlines() if line and not line.startswith("#")]
        if not rows:
            return []
        reader = csv.DictReader(rows)
        if not reader.fieldnames:
            return []
        return [dict(row) for row in reader]

    def _read_zip_payload(self, content: bytes, feed_name: str) -> bytes:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            for member in archive.infolist():
                if not member.is_dir():
                    with archive.open(member) as handle:
                        return handle.read()
        raise FeedCollectionError(f"ZIP payload from {feed_name} did not contain a file", retryable=False)

    def _detect_encoding(self, url: str, content_type: str, content: bytes, parser: str) -> str:
        lower_url = url.lower()
        if parser == "gzip" or "gzip" in content_type or lower_url.endswith(".gz") or content[:2] == b"\x1f\x8b":
            return "gzip"
        if parser == "zip" or "zip" in content_type or lower_url.endswith(".zip") or content[:4] == b"PK\x03\x04":
            return "zip"
        return "plain"

    def _retry_after_seconds(self, header_value: str | None) -> int:
        if not header_value:
            return 0
        try:
            return max(0, int(header_value))
        except ValueError:
            return 0

    def _record_feed_metric(self, feed: dict[str, Any], *, status: str, ioc_count: int, error: str = "") -> None:
        ensure_directory(self.metrics_path.parent)
        metrics: dict[str, Any] = {}
        if self.metrics_path.exists():
            try:
                metrics = json.loads(self.metrics_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                metrics = {}

        feed_name = feed["name"]
        now = utc_now_iso()
        stale_after_seconds = int(feed.get("stale_after_seconds", 86400))
        current = metrics.get(feed_name, {})
        last_success_at = current.get("last_success_at", "")
        if status == "success":
            last_success_at = now

        metrics[feed_name] = {
            "feed_type": feed.get("type", "mock"),
            "status": status,
            "enabled": feed.get("enabled", True),
            "last_attempted_at": now,
            "last_success_at": last_success_at,
            "ioc_count": ioc_count,
            "stale_after_seconds": stale_after_seconds,
            "is_stale": self._is_stale(last_success_at, stale_after_seconds),
            "error": error,
        }
        atomic_write_json(self.metrics_path, metrics)

    def _is_stale(self, last_success_at: str, stale_after_seconds: int) -> bool:
        if not last_success_at:
            return True
        try:
            last_success = datetime.fromisoformat(last_success_at.replace("Z", "+00:00"))
            age_seconds = (datetime.now(timezone.utc) - last_success.astimezone(timezone.utc)).total_seconds()
            return age_seconds > stale_after_seconds
        except ValueError:
            return True
