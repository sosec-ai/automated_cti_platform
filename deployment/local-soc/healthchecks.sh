#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$script_dir/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  source "$script_dir/.env"
  set +a
fi

check_url() {
  local name="$1"
  local url="$2"
  if curl -kfsS --max-time 10 "$url" >/dev/null; then
    printf '[OK] %s -> %s\n' "$name" "$url"
  else
    printf '[WARN] %s -> %s\n' "$name" "$url"
  fi
}

check_url "MISP" "${MISP_URL:-https://localhost:8443}"
check_url "Wazuh API" "${WAZUH_API_URL:-https://localhost:55000}"
check_url "Shuffle" "${SHUFFLE_WEBHOOK_URL:-http://localhost:3001}"

printf '\nRecommended API checks:\n'
printf 'curl -k %s\n' "${MISP_URL:-https://localhost:8443}/servers/getVersion"
printf 'curl -k -u <wazuh-user>:<wazuh-pass> %s/security/user/authenticate?raw=true\n' "${WAZUH_API_URL:-https://localhost:55000}"
printf 'curl -s %s\n' "${SHUFFLE_WEBHOOK_URL:-http://localhost:3001}"
