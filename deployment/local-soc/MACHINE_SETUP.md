# Machine-specific Local SOC Setup

This guide fixes the local port plan and the exact integration points for this repository.

## Final Port Plan

Use this layout on the local machine:

- Wazuh dashboard: `https://localhost`
- Wazuh API: `https://localhost:55000`
- MISP: `https://localhost:8443`
- Shuffle: `http://localhost:3001`

Reason:

- Wazuh commonly ships on `443`
- MISP also often defaults to `443`
- moving MISP to `8443` is the least disruptive option for this project

## 1. Bootstrap Vendor Stacks

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc
cp .env.example .env
./bootstrap-all.sh
```

## 2. Configure MISP on `8443`

Work in:

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc/vendor/misp-docker
```

Do this:

1. The bootstrap script should already have prepared `.env` and the compose override. Confirm these values in `.env`:

```dotenv
BASE_URL=https://localhost:8443
CORE_HTTPS_PORT=8443
ADMIN_EMAIL=admin@admin.test
ADMIN_PASSWORD=admin
```

2. Start MISP:

```bash
docker compose pull
docker compose up -d
```

3. Open:

```text
https://localhost:8443
```

4. Log in and create or retrieve the API key for the admin user.

## 3. Configure Wazuh on `443`

Work in:

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc/vendor/wazuh-docker/single-node
```

Follow the official Wazuh single-node Docker flow:

1. Generate certificates using the official generator files in the stack.
2. Start the single-node deployment:

```bash
docker compose up -d
```

3. Confirm access:

```text
https://localhost
```

Default credentials from the official Wazuh docs:

- user: `admin`
- password: `SecretPassword`

4. Configure your local Wazuh/Filebeat/event-forwarding path so alerts or events end up in:

```text
/home/sola/automated_cti_platform/data/wazuh_events.jsonl
```

The Python pipeline reads this file for IOC match correlation.

### Expected Event Shape

The current code reads values from these paths when present:

- `agent.id`
- `agent.name`
- `data.srcip`
- `data.url`
- `data.domain`
- `data.sha256`
- `data.md5`
- `syscheck.sha256_after`
- `syscheck.md5_after`

JSONL example:

```json
{"agent":{"id":"001","name":"workstation-01"},"data":{"srcip":"185.220.101.1","url":"https://evil.test/portal"}}
```

## 4. Configure Shuffle on `3001`

Work in:

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc/vendor/shuffle
```

Review the upstream `docker-compose.yml` and ensure the frontend/backend are exposed on local ports that do not conflict with MISP or Wazuh. For this repo, standardize on:

- Shuffle UI/API base: `http://localhost:3001`

Then start it:

```bash
docker compose up -d
```

Inside Shuffle:

1. Create an inbound webhook for CTI alert ingestion
2. Create an inbound webhook for CTI response execution
3. Copy both webhook URLs
4. Create or copy the Shuffle API key if your deployment uses one

## 5. Configure This Python Project

Edit:

- [deployment/local-soc/.env.example](/home/sola/automated_cti_platform/deployment/local-soc/.env.example:1)
- or your local `deployment/local-soc/.env`

Final expected values:

```dotenv
MISP_URL=https://localhost:8443
MISP_API_KEY=replace_with_local_misp_api_key
WAZUH_API_URL=https://localhost:55000
WAZUH_API_USERNAME=wazuh
WAZUH_API_PASSWORD=replace_with_local_wazuh_api_password
SHUFFLE_WEBHOOK_URL=http://localhost:3001/api/v1/hooks/cti-ingest
SHUFFLE_RESPONSE_WEBHOOK_URL=http://localhost:3001/api/v1/hooks/cti-response
SHUFFLE_API_KEY=replace_with_local_shuffle_api_key
```

If you prefer mounted secret files instead of plaintext env vars, set `*_FILE` variables and use the files documented in:

- [secrets/README.md](/home/sola/automated_cti_platform/deployment/local-soc/secrets/README.md:1)

Load them and run:

```bash
cd /home/sola/automated_cti_platform
set -a
source deployment/local-soc/.env
set +a
python3 -m pip install -r requirements.txt
python3 main.py
```

If you want Wazuh API polling instead of file-based intake:

```bash
python3 main.py --config config/local-api-example.yaml
```

Then adjust `siem.api_events_endpoint` in that file to match your local Wazuh API route if `/security/events` is not the correct endpoint in your deployment.

If you want explicit file-based intake instead of API polling:

```bash
python3 main.py --config config/local-file-example.yaml
```

## 6. Continuous Operation

Install user-level systemd units:

```bash
cd /home/sola/automated_cti_platform
chmod +x scripts/install_systemd_units.sh
./scripts/install_systemd_units.sh
```

This installs:

- [deployment/systemd/closed-loop-cti.service](/home/sola/automated_cti_platform/deployment/systemd/closed-loop-cti.service:1)
- [deployment/systemd/closed-loop-cti.timer](/home/sola/automated_cti_platform/deployment/systemd/closed-loop-cti.timer:1)

The timer runs a single pipeline pass every 5 minutes.

## 7. Verification Checklist

Verify local services:

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc
./verify-local-soc.sh
./healthchecks.sh
```

Verify the Python pipeline:

1. `config/config.yaml` has real local service values loaded from env
2. `python3 main.py` completes without integration errors
3. MISP contains created events and attributes
4. `data/wazuh_iocs.json`, `data/wazuh_iocs.cdb`, and `data/wazuh_iocs.jsonl` are updated
5. `data/wazuh_events.jsonl` contains local Wazuh events
6. Incidents appear in SQLite:

```bash
python3 main.py incidents
```

## 8. Known Constraints

- This repo scaffolds the vendor stacks but does not vendor-lock their internals.
- Wazuh Docker setup is certificate-sensitive; follow upstream docs exactly.
- Shuffle webhook paths depend on how you create inbound webhooks in your local instance.
- Wazuh intake can now use local files or direct API polling, but the exact event endpoint may vary by your local Wazuh deployment.
