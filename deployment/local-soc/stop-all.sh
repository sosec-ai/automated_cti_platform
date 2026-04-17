#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -d "$script_dir/vendor/shuffle" ]; then
  (cd "$script_dir/vendor/shuffle" && docker compose down) || true
fi

if [ -d "$script_dir/vendor/wazuh-docker/single-node" ]; then
  (cd "$script_dir/vendor/wazuh-docker/single-node" && docker compose down) || true
fi

if [ -d "$script_dir/vendor/misp-docker" ]; then
  (cd "$script_dir/vendor/misp-docker" && docker compose down) || true
fi

printf 'Local SOC services stop requested.\n'
