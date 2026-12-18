#!/usr/bin/env bash
# Firewall test in a real WordPress (trusted clients, public REST reads, both firewall modes).
# Needs only Docker. Usage: tests/e2e/run-waf.sh
set -euo pipefail

cd "$(dirname "$0")"
trap 'docker compose down -v --remove-orphans >/dev/null 2>&1' EXIT

docker compose pull --quiet
# Git Bash on Windows would turn the container path into a Windows path
MSYS_NO_PATHCONV=1 docker compose run --rm --entrypoint bash cli /src/tests/e2e/waf-inside.sh
