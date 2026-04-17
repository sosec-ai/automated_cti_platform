"""Synchronize MISP data into SIEM export formats."""

from __future__ import annotations

from typing import Any


class MISPSyncService:
    """Pulls MISP attributes and hands them to the SIEM exporter."""

    def __init__(self, misp_client, wazuh_exporter, logger) -> None:
        self.misp_client = misp_client
        self.wazuh_exporter = wazuh_exporter
        self.logger = logger

    async def sync(self) -> dict[str, Any]:
        attributes = await self.misp_client.fetch_latest_attributes()
        export_result = self.wazuh_exporter.export(attributes)
        self.logger.info("MISP to SIEM sync completed", extra={"attribute_count": len(attributes)})
        return {"attributes": attributes, "export_result": export_result}
