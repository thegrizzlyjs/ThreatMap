#!/usr/bin/env bash
# Heroku-24 classic buildpacks: Python has already installed the locked dependencies.
set -euo pipefail
cd "$(dirname "$0")/.."

# A fresh build has no persistent withdrawal register. Only collect public advisories.
if [[ -n ${RANSOMWARE_LIVE_API_KEY:-} ]]; then
  echo "Les revendications exigent le pipeline avec registre des retraits persistant." >&2
  exit 1
fi
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
export CYBERCARTE_DB_PATH="$workdir/collecte.sqlite3"
export CYBERCARTE_EXPORT_DIR=web/data

python -m pipeline actualiser
npm --prefix web ci --include=dev --no-audit --no-fund
npm run build
