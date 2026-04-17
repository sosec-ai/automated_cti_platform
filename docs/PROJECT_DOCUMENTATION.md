# Project Documentation

## Overview

This repository implements a closed-loop cyber threat intelligence pipeline designed to run locally:

```text
OSINT feeds
  -> collector
  -> enrichment
  -> correlation
  -> MISP
  -> Wazuh exports
  -> local Wazuh events
  -> Shuffle
  -> SQLite incidents
```

The codebase is Python-first, with local Docker-based service scaffolding under `deployment/local-soc/`.

## Goals

The platform is intended to:

- pull real IOC data from OSINT sources
- normalize and enrich indicators
- persist them in a local MISP instance
- export them for local Wazuh ingestion
- detect matches against local Wazuh events
- trigger local SOAR workflows in Shuffle
- persist incident outcomes for the feedback loop

## Main Components

### Collector

File:

- [cti/collector.py](/home/sola/automated_cti_platform/cti/collector.py:1)

Responsibilities:

- load enabled feeds from config
- support `mock`, `http_get`, and `http_post`
- send safe default headers including `User-Agent: ClosedLoopCTI/1.0`
- decode text, JSON, CSV, gzip, and zip payloads
- apply feed-specific parsing for:
  - OpenPhish
  - URLhaus
  - ThreatFox
  - MalwareBazaar
- extract IOCs only from meaningful fields
- preserve per-feed deduplication

### Enricher

File:

- [cti/enricher.py](/home/sola/automated_cti_platform/cti/enricher.py:1)

Responsibilities:

- add enrichment metadata
- compute score and severity
- keep the indicator model compatible with downstream modules

### Correlator

File:

- [cti/correlator.py](/home/sola/automated_cti_platform/cti/correlator.py:1)

Responsibilities:

- normalize values
- merge duplicate indicators across sources
- preserve shared source information
- emit correlated indicators for MISP ingestion

### MISP Client

File:

- [misp/misp_client.py](/home/sola/automated_cti_platform/misp/misp_client.py:1)

Responsibilities:

- create a real MISP event through the REST API
- add attributes to that event
- optionally publish the event
- search attributes through `attributes/restSearch`
- normalize returned attributes for SIEM export

Simulation mode still exists for tests, but real mode is the default.

### MISP Sync

File:

- [misp/misp_sync.py](/home/sola/automated_cti_platform/misp/misp_sync.py:1)

Responsibilities:

- fetch latest MISP attributes
- hand attributes to the Wazuh exporter

### Wazuh Exporter

File:

- [siem/wazuh_exporter.py](/home/sola/automated_cti_platform/siem/wazuh_exporter.py:1)

Responsibilities:

- export IOC data to:
  - JSON snapshot
  - CDB list
  - JSONL stream
- read local Wazuh events from disk
- optionally poll Wazuh events from an API endpoint
- detect matches between local events and IOC attributes
- create alert records for SOAR dispatch

### Shuffle Client

File:

- [soar/shuffle_client.py](/home/sola/automated_cti_platform/soar/shuffle_client.py:1)

Responsibilities:

- send real alert webhooks
- pick playbooks based on severity
- send real response-execution webhooks
- return dispatch and response execution status

### Database Layer

Files:

- [db/database.py](/home/sola/automated_cti_platform/db/database.py:1)
- [db/models.py](/home/sola/automated_cti_platform/db/models.py:1)

Responsibilities:

- persist pipeline runs
- persist IOC state
- persist incidents
- expose stored incidents for CLI queries

### Orchestrator

File:

- [pipeline/orchestrator.py](/home/sola/automated_cti_platform/pipeline/orchestrator.py:1)

Responsibilities:

- run the pipeline in order
- collect
- enrich
- correlate
- push to MISP
- sync into Wazuh exports
- detect matches from local Wazuh events
- dispatch alerts to Shuffle
- store incident results in SQLite

### CLI Entry Point

File:

- [main.py](/home/sola/automated_cti_platform/main.py:1)

Supported commands:

- `python3 main.py`
- `python3 main.py --config config/config.yaml`
- `python3 main.py --interval 300 --iterations 3`
- `python3 main.py incidents`

## Configuration

Primary config file:

- [config/config.yaml](/home/sola/automated_cti_platform/config/config.yaml:1)
- [config/local-api-example.yaml](/home/sola/automated_cti_platform/config/local-api-example.yaml:1)
- [config/local-file-example.yaml](/home/sola/automated_cti_platform/config/local-file-example.yaml:1)

Key sections:

- `app`
- `paths`
- `feeds`
- `misp`
- `siem`
- `soar`

Notable options:

- `siem.input_source: file|api`
- `siem.api_url`
- `siem.api_auth_endpoint`
- `siem.api_events_endpoint`
- `feeds[].stale_after_seconds`

Validation is enforced in:

- [utils/helpers.py](/home/sola/automated_cti_platform/utils/helpers.py:1)

### Important Runtime Paths

- `paths.sqlite_db`
- `paths.siem_json_export`
- `paths.siem_cdb_export`
- `paths.siem_stream_export`
- `paths.siem_events_input`

`paths.misp_state_file` is only required when test-mode simulation is enabled for MISP.

## IOC Types

The helper layer currently recognizes:

- IP
- URL
- Domain
- Hash

Files:

- [utils/helpers.py](/home/sola/automated_cti_platform/utils/helpers.py:1)

## Default Local Runtime Model

The expected local layout is:

- MISP on `https://localhost:8443`
- Wazuh dashboard on `https://localhost`
- Wazuh API on `https://localhost:55000`
- Shuffle on `http://localhost:3001`

This is documented in:

- [deployment/local-soc/MACHINE_SETUP.md](/home/sola/automated_cti_platform/deployment/local-soc/MACHINE_SETUP.md:1)

## Data Flow

### 1. Feed Collection

The collector fetches enabled feeds and returns `Indicator` objects.

### 2. Enrichment

The enricher adds risk context and severity metadata.

### 3. Correlation

The correlator merges duplicate IOCs and expands source context.

### 4. MISP Ingestion

The MISP client creates an event and pushes IOC attributes.

### 5. SIEM Export

The sync service pulls MISP attributes and writes Wazuh-friendly exports.

### 6. Local Detection

The exporter reads local Wazuh event files and checks for IOC matches.

### 7. SOAR Dispatch

Shuffle receives alert and response webhooks.

### 8. Incident Persistence

The database stores incidents and run summaries.

## Output Artifacts

Generated under `data/`:

- `cti_soc.db`
- `wazuh_iocs.json`
- `wazuh_iocs.cdb`
- `wazuh_iocs.jsonl`
- `wazuh_events.jsonl`
- `feed_metrics.json`

Optional in simulation tests:

- `misp_state.json`

## Deployment

Local deployment support files:

- [deployment/local-soc/README.md](/home/sola/automated_cti_platform/deployment/local-soc/README.md:1)
- [deployment/local-soc/MACHINE_SETUP.md](/home/sola/automated_cti_platform/deployment/local-soc/MACHINE_SETUP.md:1)

Wrapper scripts:

- [deployment/local-soc/bootstrap-all.sh](/home/sola/automated_cti_platform/deployment/local-soc/bootstrap-all.sh:1)
- [deployment/local-soc/start-all.sh](/home/sola/automated_cti_platform/deployment/local-soc/start-all.sh:1)
- [deployment/local-soc/stop-all.sh](/home/sola/automated_cti_platform/deployment/local-soc/stop-all.sh:1)
- [deployment/local-soc/verify-local-soc.sh](/home/sola/automated_cti_platform/deployment/local-soc/verify-local-soc.sh:1)
- [deployment/local-soc/healthchecks.sh](/home/sola/automated_cti_platform/deployment/local-soc/healthchecks.sh:1)

Systemd assets:

- [deployment/systemd/closed-loop-cti.service](/home/sola/automated_cti_platform/deployment/systemd/closed-loop-cti.service:1)
- [deployment/systemd/closed-loop-cti.timer](/home/sola/automated_cti_platform/deployment/systemd/closed-loop-cti.timer:1)
- [scripts/install_systemd_units.sh](/home/sola/automated_cti_platform/scripts/install_systemd_units.sh:1)

These scripts bootstrap upstream service repositories rather than maintaining large forked copies in this repo.

## Testing

Primary test file:

- [tests/test_pipeline.py](/home/sola/automated_cti_platform/tests/test_pipeline.py:1)

Covered areas include:

- collector extraction behavior
- JSON field filtering
- POST API parsing
- gzip CSV parsing
- correlation and source merging
- Wazuh event matching
- Shuffle error handling
- config validation

Recommended command:

```bash
python3 -m unittest tests.test_pipeline -v
```

In this environment, running the entire suite through discovery sometimes does not terminate cleanly even when targeted cases pass. Use targeted test execution if needed.

## Operational Notes

- The project expects local MISP and Shuffle credentials through environment variables.
- The project does not yet pull live events directly from the Wazuh API; it reads a local file exported or forwarded from Wazuh.
- Vendor service compose files are not pinned inside this repository beyond the bootstrap flow.
- If you need fully reproducible service manifests inside this repo, the next step would be to vendor and maintain pinned compose overrides for MISP, Wazuh, and Shuffle.

## Recommended Next Improvements

- add direct MISP healthcheck and bootstrap validation against the exact local docker port mapping
- add pinned compose override files for vendor stacks to reduce manual local edits
- add richer feed freshness alerting and threshold-based notifications
- add direct Wazuh indexer queries as an additional event retrieval option
