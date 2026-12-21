#!/bin/bash
# Named readiness checks for the five appliance services. Exit 0 only when ALL are ready.
# Usage: hoss-apps-health.sh [--wait SECONDS]   (reads $HOSS_APPS_DIR/inventory.json; HTTP on 127.0.0.1 only)
set -uo pipefail
APPS=${HOSS_APPS_DIR:-/var/lib/hoss/apps}
INV="$APPS/inventory.json"
wait=0
[ "${1:-}" = "--wait" ] && wait=${2:-0}
command -v jq >/dev/null && [ -r "$INV" ] || { echo "hoss-apps-health: inventory unavailable" >&2; exit 2; }
deadline=$((SECONDS + wait))
squash() { tr -d ' \t\r\n'; }
while :; do
  bad=0; out=""
  while read -r svc check url expect chart app; do
    body=$(curl -fsS --max-time 5 "$url" 2>/dev/null | squash) || body=""
    if [[ $body == *"$(printf '%s' "$expect" | squash)"* ]]; then
      out+="READY $svc $check chart=$chart app=$app"$'\n'
    else
      out+="NOT-READY $svc $check url=$url"$'\n'; bad=1
    fi
  done < <(jq -r '.services[] | "\(.name) \(.readiness.name) \(.readiness.url) \(.readiness.expect | gsub(" "; "")) \(.chart_version) \(.app_version)"' "$INV")
  if [ "$bad" -eq 0 ] || [ "$SECONDS" -ge "$deadline" ]; then printf '%s' "$out"; exit "$bad"; fi
  sleep 5
done
