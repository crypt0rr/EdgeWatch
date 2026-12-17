#!/usr/bin/env bash
# Only change the Docker daemon on a disposable GitHub-hosted runner.
set -euo pipefail
if [[ "${CI_RUNNER_ENVIRONMENT:-}" != github-hosted ]]; then
  echo 'Expected a GitHub-hosted runner' >&2
  exit 1
fi

# Docker uses this mirror for Hub pulls (QEMU, BuildKit and Grype) and
# falls back to Hub on a miss. Keep any existing runner settings.
config=/etc/docker/daemon.json
updated=$(mktemp)
trap 'rm -f "$updated"' EXIT
if sudo test -f "$config"; then
  sudo cat "$config"
else
  echo '{}'
fi | jq --arg mirror https://mirror.gcr.io '
  ."registry-mirrors" |= ([$mirror] + ((. // []) - [$mirror]))
' > "$updated"
sudo dockerd --validate --config-file "$updated"
sudo install -D -m 0600 "$updated" "$config"
sudo systemctl restart docker
