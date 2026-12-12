#!/usr/bin/env bash
# Build and start the Docker Compose stack, then verify reachability and the
# HTTP security guard from the host. Used by CI; safe to run locally.
# Usage: scripts/ci/docker-smoke.sh   (requires docker + docker compose v2)
set -euo pipefail

cd "$(dirname "$0")/../.."

PORT=8088
BASE="http://127.0.0.1:${PORT}"
export API_TOKEN="${API_TOKEN:-ci-smoke-$(date +%s)-${RANDOM}}"
PROJECT="nas-sentinel-ci-smoke"
failures=0

cleanup() {
  docker compose -p "$PROJECT" logs --no-color || true
  docker compose -p "$PROJECT" down -v --remove-orphans || true
}
trap cleanup EXIT

docker compose -p "$PROJECT" up -d --build

echo "Waiting for ${BASE}/ ..."
for _ in $(seq 1 30); do
  if curl -fsS -o /dev/null "${BASE}/"; then break; fi
  sleep 1
done

expect() {
  local want="$1" desc="$2"; shift 2
  local got
  got="$(curl -s -o /dev/null -w '%{http_code}' "$@")" || got="curl-error"
  if [[ "$got" == "$want" ]]; then
    echo "PASS  ${desc}: ${got}"
  else
    echo "FAIL  ${desc}: expected ${want}, got ${got}"
    failures=$((failures + 1))
  fi
}

expect 200 "dashboard reachable via published port" "${BASE}/"
expect 401 "API without token" "${BASE}/api/status"
expect 200 "API with Bearer token" -H "Authorization: Bearer ${API_TOKEN}" "${BASE}/api/status"
expect 403 "local-token refused for non-loopback peer (docker gateway)" "${BASE}/api/auth/local-token"
expect 403 "DNS-rebinding Host refused" -H "Host: attacker.example:${PORT}" "${BASE}/"
expect 403 "cross-origin API request refused" -H "Authorization: Bearer ${API_TOKEN}" \
  -H "Origin: http://evil.example" "${BASE}/api/status"

headers="$(curl -s -D - -o /dev/null "${BASE}/")"
if grep -qi '^x-frame-options: DENY' <<<"$headers" && grep -qi "^content-security-policy:.*frame-ancestors 'none'" <<<"$headers"; then
  echo "PASS  security headers present"
else
  echo "FAIL  security headers missing"; echo "$headers"
  failures=$((failures + 1))
fi

if (( failures > 0 )); then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "All Docker smoke checks passed"
