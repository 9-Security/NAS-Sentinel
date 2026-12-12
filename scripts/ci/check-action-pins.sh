#!/usr/bin/env bash
# Fail if any GitHub Actions `uses:` reference is not pinned to a full
# 40-character commit SHA. Local actions (./...) and docker:// images are
# exempt. Tags such as @v5 are mutable and can be repointed upstream.
# Usage: scripts/ci/check-action-pins.sh [workflow-dir]
set -euo pipefail

dir="${1:-.github}"
status=0

while IFS= read -r match; do
  file="${match%%:*}"
  rest="${match#*:}"
  line="${rest%%:*}"
  ref="$(sed -E 's/^[[:space:]-]*uses:[[:space:]]*//; s/[[:space:]]+#.*$//; s/^["'\'']//; s/["'\'']$//' <<<"${rest#*:}")"
  case "$ref" in
    ./*|docker://*) continue ;;
  esac
  if [[ ! "$ref" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$ ]]; then
    echo "::error file=${file},line=${line}::Action not pinned to a full commit SHA: ${ref}"
    status=1
  fi
done < <(grep -rnE '^[[:space:]-]*uses:' "$dir" --include='*.yml' --include='*.yaml' || true)

if (( status == 0 )); then
  echo "All action references are pinned to full commit SHAs."
fi
exit "$status"
