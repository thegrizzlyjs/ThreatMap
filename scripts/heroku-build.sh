#!/usr/bin/env bash
# Heroku-26 classic buildpacks. All private material stays outside the slug.
set -euo pipefail
cd "$(dirname "$0")/.."
unset THREATMAP_REFRESH_SECRET THREATMAP_WEBHOOK_SECRET
# Only a fresh, signed workflow request may enable the in-memory national counter.
# Neither builds, restarts nor registry deliveries contact the supplier.
unset THREATMAP_COUNT_UNTIL
if [[ ${1:-} == --refresh && ${2:-} =~ ^[0-9]{10}$ && -n ${DYNO:-} ]]; then
  export THREATMAP_COUNT_UNTIL="$2"
else
  unset RANSOMWARE_LIVE_API_KEY
fi
# Heroku-26 ships Git only in the build image. Keep the matching client for SSH.
if [[ ${1:-} == --refresh ]]; then
  export PATH="$PWD/.runtime-bin:$PATH"
  export RAYON_NUM_THREADS=2
  export NODE_OPTIONS="--max-old-space-size=288"
elif [[ $(uname -s) == Linux ]]; then
  mkdir -p .runtime-bin
  install -m 755 "$(command -v git)" .runtime-bin/git
fi
phase=registry
trap 'echo "refresh-stage=$phase" >&2' ERR
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
export CYBERCARTE_DB_PATH="$workdir/collecte.sqlite3"
export CYBERCARTE_EXPORT_DIR=web/data

# The public test job has neither private data nor permission to collect claims.
if [[ ${THREATMAP_PUBLIC_CI:-} == 1 && ${GITHUB_ACTIONS:-} == true && -z ${SOURCE_VERSION:-} ]]; then
  [[ -z ${RANSOMWARE_LIVE_API_KEY:-} && -z ${THREATMAP_REGISTRY_KEY:-} && -z ${THREATMAP_HMAC_KEY:-} ]]
else
  : "${THREATMAP_REGISTRY_KEY:?}" "${THREATMAP_HMAC_KEY:?}"
  registry=ssh://git@ssh.github.com:443/thegrizzlyjs/ThreatMap-Registry.git
  printf '%s' "$THREATMAP_REGISTRY_KEY" | base64 -d > "$workdir/key"
  unset THREATMAP_REGISTRY_KEY
  chmod 600 "$workdir/key"
  # GitHub's published Ed25519 host key, pinned rather than trusting a first connection.
  echo '[ssh.github.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "$workdir/hosts"
  ssh_cmd="ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$workdir/hosts -i $workdir/key"
  GIT_SSH_COMMAND="$ssh_cmd" git clone -q --depth=1 --no-tags --no-checkout -b main "$registry" "$workdir/repo"
  revision=$(git -C "$workdir/repo" rev-parse HEAD)
  git -C "$workdir/repo" show HEAD:exclusions.json > "$workdir/exclusions.json"
  python -m pipeline.registre --file "$workdir/exclusions.json" import
fi

phase=pipeline
python -m pipeline actualiser
phase=astro
unset THREATMAP_HMAC_KEY RANSOMWARE_LIVE_API_KEY NVD_API_KEY
if [[ ${1:-} != --refresh ]]; then
  npm --prefix web ci --include=dev --no-audit --no-fund
fi
npm run build
phase=verify
if [[ -n ${revision:-} ]]; then
  latest=$(GIT_SSH_COMMAND="$ssh_cmd" git ls-remote --exit-code "$registry" refs/heads/main | cut -f1)
  if [[ "$latest" != "$revision" ]]; then
    echo "Registre modifié pendant la compilation, publication interrompue." >&2
    exit 1
  fi
fi
