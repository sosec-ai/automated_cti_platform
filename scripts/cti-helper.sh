#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
soc_dir="$repo_root/deployment/local-soc"
env_file="$soc_dir/.env"

print_help() {
  cat <<'EOF'
Closed Loop CTI Helper

Usage:
  ./scripts/cti-helper.sh help
  ./scripts/cti-helper.sh bootstrap
  ./scripts/cti-helper.sh doctor
  ./scripts/cti-helper.sh run-demo
  ./scripts/cti-helper.sh run-file
  ./scripts/cti-helper.sh run-api
  ./scripts/cti-helper.sh incidents
  ./scripts/cti-helper.sh install-timer

Commands:
  help           Show this message
  bootstrap      Prepare local service scaffolding and .env
  doctor         Run local service checks
  run-demo       Run a local end-to-end demo with simulated MISP/SOAR
  run-file       Run pipeline with file-based Wazuh intake
  run-api        Run pipeline with Wazuh API polling
  incidents      Show stored incidents
  install-timer  Install user-level systemd timer
EOF
}

ensure_env_file() {
  if [ ! -f "$env_file" ]; then
    cp "$soc_dir/.env.example" "$env_file"
    printf 'Created %s from template. Edit it before running the pipeline.\n' "$env_file"
  fi
}

load_env() {
  ensure_env_file
  set -a
  # shellcheck disable=SC1090
  source "$env_file"
  set +a
}

cmd_bootstrap() {
  ensure_env_file
  (cd "$soc_dir" && ./bootstrap-all.sh)
  printf '\nNext:\n'
  printf '1. Edit %s\n' "$env_file"
  printf '2. Follow %s\n' "$soc_dir/MACHINE_SETUP.md"
  printf '3. Run: ./scripts/cti-helper.sh doctor\n'
}

cmd_doctor() {
  ensure_env_file
  (cd "$soc_dir" && ./verify-local-soc.sh)
  printf '\n'
  (cd "$soc_dir" && ./healthchecks.sh)
}

cmd_run_file() {
  load_env
  cd "$repo_root"
  python3 main.py --config config/local-file-example.yaml
}

cmd_run_demo() {
  load_env
  cd "$repo_root"
  python3 main.py --config config/local-demo.yaml
}

cmd_run_api() {
  load_env
  cd "$repo_root"
  python3 main.py --config config/local-api-example.yaml
}

cmd_incidents() {
  load_env
  cd "$repo_root"
  python3 main.py incidents
}

cmd_install_timer() {
  load_env
  cd "$repo_root"
  ./scripts/install_systemd_units.sh
}

command="${1:-help}"
case "$command" in
  help|-h|--help) print_help ;;
  bootstrap) cmd_bootstrap ;;
  doctor) cmd_doctor ;;
  run-demo) cmd_run_demo ;;
  run-file) cmd_run_file ;;
  run-api) cmd_run_api ;;
  incidents) cmd_incidents ;;
  install-timer) cmd_install_timer ;;
  *)
    printf 'Unknown command: %s\n\n' "$command" >&2
    print_help
    exit 1
    ;;
esac
