#!/usr/bin/env bash
# Package only audited public output. Never send the repository, database or credentials.
set -euo pipefail
cd "$(dirname "$0")/.."
npm --prefix web run audit
archive="$(mktemp)"
trap 'rm -f "$archive"' EXIT
tar -czf "$archive" project.toml -C web dist
if [[ ${1:-} == --check ]]; then
  tar -tzf "$archive" | awk '!/^(project.toml|dist\/.*)$/ { exit 1 }'
  exit 0
fi
: "${HEROKU_APP_NAME:?}" "${HEROKU_API_KEY:?}"
[[ "$HEROKU_APP_NAME" =~ ^[a-z][a-z0-9-]+$ ]]
api() {
  local endpoint=$1
  shift
  curl -fsS --max-time 60 "https://api.heroku.com/apps/$HEROKU_APP_NAME/$endpoint" \
    -H "Authorization: Bearer $HEROKU_API_KEY" -H 'Accept: application/vnd.heroku+json; version=3' "$@"
}
blob=$(api sources -X POST)
put=$(jq -er '.source_blob.put_url' <<<"$blob")
get=$(jq -er '.source_blob.get_url' <<<"$blob")
curl -fsS --max-time 120 --proto '=https' -X PUT -H 'Content-Type:' --data-binary "@$archive" "$put" >/dev/null
body=$(jq -nc --arg url "$get" --arg version "${GITHUB_SHA:-$(git rev-parse HEAD)}" '{source_blob:{url:$url,version:$version}}')
build=$(api builds -H 'Content-Type: application/json' --data "$body" | jq -er .id)
for attempt in {1..120}; do
  status=$(api "builds/$build" | jq -er .status)
  case "$status" in
    successful) echo "Heroku build $build succeeded"; exit 0 ;;
    pending) sleep 5 ;;
    *) echo "Heroku build $build: $status" >&2; exit 1 ;;
  esac
done
echo 'Heroku build timed out' >&2
exit 1
