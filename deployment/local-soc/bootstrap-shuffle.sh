#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
vendor_dir="$script_dir/vendor"
repo_dir="$vendor_dir/shuffle"

mkdir -p "$vendor_dir"

if [ ! -d "$repo_dir/.git" ]; then
  git clone --depth 1 https://github.com/Shuffle/Shuffle.git "$repo_dir"
else
  git -C "$repo_dir" pull --ff-only
fi

printf 'Shuffle scaffold ready at %s\n' "$repo_dir"
printf 'Next: review docker-compose.yml and set the local webhook/API values you want to use.\n'
