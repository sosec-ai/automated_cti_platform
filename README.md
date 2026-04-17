# Closed-loop CTI → SIEM → SOAR Automation

This project implements a modular Python SOC automation pipeline that is now designed to run against local real services by default:

1. Collect IOCs from real OSINT feeds
2. Enrich and correlate indicators
3. Push enriched indicators into a local MISP instance
4. Sync MISP indicators into Wazuh-compatible exports
5. Read local Wazuh event data and detect IOC matches
6. Send real webhook alerts to a local Shuffle instance
7. Execute webhook-driven response actions
8. Store incidents and run state in SQLite

Detailed operator documentation is available in:

- [docs/BEGINNER_GUIDE.md](/home/sola/automated_cti_platform/docs/BEGINNER_GUIDE.md:1)
- [docs/PROJECT_DOCUMENTATION.md](/home/sola/automated_cti_platform/docs/PROJECT_DOCUMENTATION.md:1)
- [deployment/local-soc/README.md](/home/sola/automated_cti_platform/deployment/local-soc/README.md:1)
- [deployment/local-soc/MACHINE_SETUP.md](/home/sola/automated_cti_platform/deployment/local-soc/MACHINE_SETUP.md:1)
- [deployment/systemd/closed-loop-cti.service](/home/sola/automated_cti_platform/deployment/systemd/closed-loop-cti.service:1)

## Structure

```text
config/
  config.yaml
cti/
  collector.py
  enricher.py
  correlator.py
misp/
  misp_client.py
  misp_sync.py
siem/
  wazuh_exporter.py
  detection_rules/wazuh_rules.xml
soar/
  shuffle_client.py
  playbook_payload.json
db/
  database.py
  models.py
pipeline/
  orchestrator.py
utils/
  logger.py
  helpers.py
deployment/
  local-soc/
docs/
  PROJECT_DOCUMENTATION.md
main.py
```

## Install

```bash
python3 -m pip install -r requirements.txt
chmod +x scripts/cti-helper.sh
```

Beginner-friendly entrypoints:

```bash
./scripts/cti-helper.sh help
make help
```

## Configuration

Default configuration is in [config/config.yaml](/home/sola/automated_cti_platform/config/config.yaml).
An API-polling example for Wazuh is available in [config/local-api-example.yaml](/home/sola/automated_cti_platform/config/local-api-example.yaml:1).
A file-intake example for Wazuh is available in [config/local-file-example.yaml](/home/sola/automated_cti_platform/config/local-file-example.yaml:1).

Environment-backed values:

```bash
export MISP_URL="https://localhost:8443"
export MISP_API_KEY="your_local_misp_api_key"
export WAZUH_API_URL="https://localhost:55000"
export WAZUH_API_USERNAME="wazuh"
export WAZUH_API_PASSWORD="your_local_wazuh_api_password"
export SHUFFLE_WEBHOOK_URL="http://localhost:3001/api/v1/hooks/cti-ingest"
export SHUFFLE_RESPONSE_WEBHOOK_URL="http://localhost:3001/api/v1/hooks/cti-response"
export SHUFFLE_API_KEY="your_local_shuffle_api_key"
```

The shipped config is local-service-first:

- `misp.simulate: false`
- `soar.simulate: false`
- live OSINT feeds enabled by default

If you want test-only simulation, enable it explicitly in config.

## Local Service Setup

Bootstrap the official local service stacks:

```bash
cd deployment/local-soc
cp .env.example .env
./bootstrap-all.sh
```

Then follow the machine-specific setup guide:

- [deployment/local-soc/MACHINE_SETUP.md](/home/sola/automated_cti_platform/deployment/local-soc/MACHINE_SETUP.md:1)

Optional local operations:

- API healthchecks: [deployment/local-soc/healthchecks.sh](/home/sola/automated_cti_platform/deployment/local-soc/healthchecks.sh:1)
- user systemd install helper: [scripts/install_systemd_units.sh](/home/sola/automated_cti_platform/scripts/install_systemd_units.sh:1)
- local secret file layout: [deployment/local-soc/secrets/README.md](/home/sola/automated_cti_platform/deployment/local-soc/secrets/README.md:1)
- beginner guide: [docs/BEGINNER_GUIDE.md](/home/sola/automated_cti_platform/docs/BEGINNER_GUIDE.md:1)

## Run

Execute one closed-loop run:

```bash
python3 main.py
```

Run with an explicit config file:

```bash
python3 main.py --config config/config.yaml
```

Run with the Wazuh API polling example:

```bash
python3 main.py --config config/local-api-example.yaml
```

Run with the Wazuh file-intake example:

```bash
python3 main.py --config config/local-file-example.yaml
```

Beginner-friendly wrappers:

```bash
./scripts/cti-helper.sh bootstrap
./scripts/cti-helper.sh doctor
./scripts/cti-helper.sh run-file
./scripts/cti-helper.sh run-api
./scripts/cti-helper.sh incidents
```

Schedule repeated runs:

```bash
python3 main.py --interval 300 --iterations 3
```

Show stored incidents:

```bash
python3 main.py incidents
```

## Outputs

The pipeline writes these artifacts under `data/` by default:

- `cti_soc.db` for IOC and incident persistence
- `wazuh_iocs.json` for Wazuh snapshot export
- `wazuh_iocs.cdb` for Wazuh CDB list ingestion
- `wazuh_iocs.jsonl` for append-only IOC stream export
- `wazuh_events.jsonl` as the local Wazuh event input file the pipeline reads for IOC match correlation
- `feed_metrics.json` for feed freshness, success/failure state, and IOC counts

`misp_state.json` is only used when MISP simulation is explicitly enabled for tests.

Wazuh example rules are provided in [siem/detection_rules/wazuh_rules.xml](/home/sola/automated_cti_platform/siem/detection_rules/wazuh_rules.xml).

## Testing

```bash
python3 -m unittest tests.test_pipeline -v
```
