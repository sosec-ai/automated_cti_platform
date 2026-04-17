#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
misp_dir="$script_dir/vendor/misp-docker"
wazuh_dir="$script_dir/vendor/wazuh-docker/single-node"
shuffle_dir="$script_dir/vendor/shuffle"

if [ ! -d "$misp_dir" ] || [ ! -d "$wazuh_dir" ] || [ ! -d "$shuffle_dir" ]; then
  printf 'Vendor stacks are missing. Run ./bootstrap-all.sh first.\n' >&2
  exit 1
fi

printf 'Starting MISP...\n'
(cd "$misp_dir" && docker compose up -d)

printf 'Starting Wazuh single-node...\n'
(cd "$wazuh_dir" && docker compose up -d)

printf 'Starting Shuffle...\n'
(cd "$shuffle_dir" && docker compose up -d)

printf 'Local SOC services start requested.\n'
