#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
vendor_dir="$script_dir/vendor"
repo_dir="$vendor_dir/wazuh-docker"
version="${WAZUH_DOCKER_VERSION:-v4.14.4}"

mkdir -p "$vendor_dir"

if [ ! -d "$repo_dir/.git" ]; then
  git clone --depth 1 --branch "$version" https://github.com/wazuh/wazuh-docker.git "$repo_dir"
else
  git -C "$repo_dir" fetch --tags origin
  git -C "$repo_dir" checkout "$version"
  git -C "$repo_dir" pull --ff-only origin "$version"
fi

printf 'Wazuh scaffold ready at %s\n' "$repo_dir"
printf 'Next: use the official single-node flow in %s/single-node\n' "$repo_dir"
