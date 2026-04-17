#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target_dir="$HOME/.config/systemd/user"

mkdir -p "$target_dir"
cp "$repo_root/deployment/systemd/closed-loop-cti.service" "$target_dir/"
cp "$repo_root/deployment/systemd/closed-loop-cti.timer" "$target_dir/"

systemctl --user daemon-reload
systemctl --user enable --now closed-loop-cti.timer

printf 'Installed user systemd units in %s\n' "$target_dir"
