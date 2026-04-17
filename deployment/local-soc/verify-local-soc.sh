#!/usr/bin/env bash
set -euo pipefail

check() {
  local url="$1"
  local name="$2"

  if curl -kfsS --max-time 10 "$url" >/dev/null; then
    printf '[OK] %s -> %s\n' "$name" "$url"
  else
    printf '[WARN] %s not reachable at %s\n' "$name" "$url"
  fi
}

check "https://localhost:8443" "MISP"
check "https://localhost" "Wazuh dashboard"
check "https://localhost:55000" "Wazuh API"
check "http://localhost:3001" "Shuffle"
