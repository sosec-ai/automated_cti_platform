#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
vendor_dir="$script_dir/vendor"
repo_dir="$vendor_dir/misp-docker"
override_source="$script_dir/misp/docker-compose.override.yml"

mkdir -p "$vendor_dir"

if [ ! -d "$repo_dir/.git" ]; then
  git clone --depth 1 https://github.com/MISP/misp-docker.git "$repo_dir"
else
  git -C "$repo_dir" pull --ff-only
fi

if [ ! -f "$repo_dir/.env" ]; then
  cp "$repo_dir/template.env" "$repo_dir/.env"
fi

set_env_value() {
  local key="$1"
  local value="$2"
  local env_file="$repo_dir/.env"

  if grep -Eq "^${key}=" "$env_file"; then
    sed -i "s#^${key}=.*#${key}=${value}#" "$env_file"
  elif grep -Eq "^# ${key}=" "$env_file"; then
    sed -i "s#^# ${key}=.*#${key}=${value}#" "$env_file"
  elif grep -Eq "^#${key}=" "$env_file"; then
    sed -i "s#^#${key}=.*#${key}=${value}#" "$env_file"
  else
    printf '\n%s=%s\n' "$key" "$value" >>"$env_file"
  fi
}

set_env_value "BASE_URL" "https://localhost:8443"
set_env_value "CORE_HTTPS_PORT" "8443"
set_env_value "ADMIN_EMAIL" "admin@admin.test"
set_env_value "ADMIN_PASSWORD" "admin"

cp "$override_source" "$repo_dir/docker-compose.override.yml"

printf 'MISP scaffold ready at %s\n' "$repo_dir"
printf 'Configured MISP for https://localhost:8443 with admin@admin.test / admin.\n'
printf 'Next: run docker compose up -d inside %s\n' "$repo_dir"
