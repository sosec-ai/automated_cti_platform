# Beginner Guide

This is the simplest way to use the project.

## What This Project Does

It collects threat indicators from OSINT feeds, sends them to MISP, exports them for Wazuh, looks for matches, sends alerts to Shuffle, and stores incidents in SQLite.

## Easiest Commands

You do not need to remember the full internal paths. Use:

```bash
./scripts/cti-helper.sh help
```

or:

```bash
make help
```

## First-Time Setup

### 1. Prepare the local stack

```bash
./scripts/cti-helper.sh bootstrap
```

This creates:

- `deployment/local-soc/.env`
- vendor stack folders under `deployment/local-soc/vendor/`

### 2. Edit your local `.env`

Open:

- [deployment/local-soc/.env](/home/sola/automated_cti_platform/deployment/local-soc/.env:1)

Fill in:

- MISP URL and API key
- Wazuh API values
- Shuffle webhook values

### 3. Bring up local services

Follow:

- [deployment/local-soc/MACHINE_SETUP.md](/home/sola/automated_cti_platform/deployment/local-soc/MACHINE_SETUP.md:1)

## Check Everything

Run:

```bash
./scripts/cti-helper.sh doctor
```

This runs:

- basic reachability checks
- API healthcheck hints

## Run The Pipeline

### Simple mode: file-based Wazuh intake

```bash
./scripts/cti-helper.sh run-file
```

Equivalent:

```bash
make run-file
```

### API mode: poll Wazuh directly

```bash
./scripts/cti-helper.sh run-api
```

Equivalent:

```bash
make run-api
```

Use API mode only after you set the correct Wazuh event endpoint in:

- [config/local-api-example.yaml](/home/sola/automated_cti_platform/config/local-api-example.yaml:1)

## View Incidents

```bash
./scripts/cti-helper.sh incidents
```

Equivalent:

```bash
make incidents
```

## Run Automatically

Install the user timer:

```bash
./scripts/cti-helper.sh install-timer
```

Equivalent:

```bash
make install-timer
```

## Recommended Beginner Path

1. `./scripts/cti-helper.sh bootstrap`
2. edit `deployment/local-soc/.env`
3. start MISP, Wazuh, and Shuffle
4. `./scripts/cti-helper.sh doctor`
5. `./scripts/cti-helper.sh run-file`
6. `./scripts/cti-helper.sh incidents`

## If You Get Stuck

Read these in order:

1. [README.md](/home/sola/automated_cti_platform/README.md:1)
2. [deployment/local-soc/MACHINE_SETUP.md](/home/sola/automated_cti_platform/deployment/local-soc/MACHINE_SETUP.md:1)
3. [docs/PROJECT_DOCUMENTATION.md](/home/sola/automated_cti_platform/docs/PROJECT_DOCUMENTATION.md:1)
