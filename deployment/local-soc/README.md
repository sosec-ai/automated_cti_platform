# Local SOC Stack

This directory scaffolds a real local deployment for the Python CTI pipeline using upstream-maintained service stacks:

- MISP from `MISP/misp-docker`
- Wazuh single-node Docker deployment from `wazuh/wazuh-docker`
- Shuffle from `Shuffle/Shuffle`

The Python app in this repository runs separately and talks to those local services over `localhost`.

## What This Scaffold Does

- bootstraps vendor deployment repositories into `deployment/local-soc/vendor/`
- provides wrapper scripts to clone or update the upstream stacks
- provides a local env template for the Python CTI pipeline
- documents the local URLs and run order

This approach is intentional:

- Wazuh needs its official single-node certificates and container topology
- MISP has a large official Docker deployment with initialization logic
- Shuffle ships its own deployment compose file

## Layout

```text
deployment/local-soc/
  README.md
  .env.example
  bootstrap-all.sh
  bootstrap-misp.sh
  bootstrap-wazuh.sh
  bootstrap-shuffle.sh
  start-all.sh
  stop-all.sh
  verify-local-soc.sh
  healthchecks.sh
  secrets/
  vendor/
```

## Prerequisites

- Docker Engine
- Docker Compose / `docker compose`
- Git
- Enough memory for Wazuh single-node
  - Wazuh's official docs describe the single-node Docker deployment as needing at least 8 GB RAM and 50 GB disk.

## Bootstrap

Run:

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc
cp .env.example .env
./bootstrap-all.sh
```

This clones:

- `vendor/misp-docker`
- `vendor/wazuh-docker`
- `vendor/shuffle`

For MISP, the bootstrap also:

- creates `vendor/misp-docker/.env` if missing
- sets `BASE_URL=https://localhost:8443`
- sets `CORE_HTTPS_PORT=8443`
- sets default admin credentials for first login
- installs a compose override to make `misp-core` less sensitive to `misp-modules` healthcheck timing

## Start Order

1. MISP
2. Wazuh
3. Shuffle
4. Python CTI pipeline

Start everything:

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc
./start-all.sh
```

Stop everything:

```bash
./stop-all.sh
```

Run healthchecks:

```bash
./healthchecks.sh
```

## Local Endpoints

Default endpoints expected by the Python app:

- MISP: `https://localhost`
- Wazuh dashboard: `https://localhost`
- Wazuh API: `https://localhost:55000`
- Shuffle frontend/backend: depends on the upstream Shuffle compose file you keep in `vendor/shuffle`

Because both MISP and Wazuh may want port `443`, you will almost certainly need to change one of them when you finalize the local stack. The safest choice is:

- keep Wazuh on `https://localhost`
- expose MISP on another local port such as `https://localhost:8443`

When you do that, set:

```bash
export MISP_URL="https://localhost:8443"
```

## Python App Configuration

Use the env values from `.env.example`, then run:

```bash
cd /home/sola/automated_cti_platform
set -a
source deployment/local-soc/.env
set +a
python3 -m pip install -r requirements.txt
python3 main.py
```

For local secret files, see:

- [secrets/README.md](/home/sola/automated_cti_platform/deployment/local-soc/secrets/README.md:1)

## Important Service Notes

### MISP

The official `MISP/misp-docker` docs say:

- run `docker compose pull`
- run `docker compose up`

The same docs note the default login is:

- user: `admin@admin.test`
- password: `admin`

After first login:

1. create or copy the MISP API key
2. put it in `deployment/local-soc/.env`
3. update `MISP_URL` if you changed the exposed port

### Wazuh

The official Wazuh Docker docs recommend the single-node deployment and require generated certificates before `docker compose up -d`.

This scaffold checks out the official single-node stack so you can follow that exact flow under:

```bash
deployment/local-soc/vendor/wazuh-docker/single-node
```

### Shuffle

The official Shuffle repo includes its own `docker-compose.yml`. This scaffold checks out the upstream repo locally so you can use that maintained deployment directly under:

```bash
deployment/local-soc/vendor/shuffle
```

## Verify

Once services are up:

```bash
cd /home/sola/automated_cti_platform/deployment/local-soc
./verify-local-soc.sh
./healthchecks.sh
```

Then run the pipeline:

```bash
cd /home/sola/automated_cti_platform
set -a
source deployment/local-soc/.env
set +a
python3 main.py
```

## Sources

- Wazuh official Docker deployment docs: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html
- MISP official Docker repo: https://github.com/MISP/misp-docker
- Shuffle official repo: https://github.com/Shuffle/Shuffle
