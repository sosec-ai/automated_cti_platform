#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

"$script_dir/bootstrap-misp.sh"
"$script_dir/bootstrap-wazuh.sh"
"$script_dir/bootstrap-shuffle.sh"

printf 'Bootstrap complete.\n'
