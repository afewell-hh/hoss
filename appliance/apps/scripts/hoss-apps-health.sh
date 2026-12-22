#!/bin/bash
# Named readiness checks for the five appliance services. Exit 0 only when ALL are ready.
# Usage: hoss-apps-health.sh [--wait SECONDS]   (reads $HOSS_APPS_DIR/inventory.json; HTTP on 127.0.0.1 only)
set -uo pipefail
export KUBECONFIG=${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}
APPS=${HOSS_APPS_DIR:-/var/lib/hoss/apps}
INV="$APPS/inventory.json"
wait=0
[ "${1:-}" = "--wait" ] && wait=${2:-0}
command -v jq >/dev/null && [ -r "$INV" ] || { echo "hoss-apps-health: inventory unavailable" >&2; exit 2; }
deadline=$((SECONDS + wait))
squash() { tr -d ' \t\r\n'; }
# Every probe is bounded by min(5s, time left before the deadline), at least 1s so `--wait 0` still probes once.
probe_budget() { local left=$((deadline - SECONDS)); [ "$left" -gt 5 ] && left=5; [ "$left" -lt 1 ] && left=1; echo "$left"; }
while :; do
  bad=0; out=""
  while read -r svc check url expect chart app; do
    if [[ $url == kube:/* ]]; then  # ClusterIP-only service: authenticated via the node's kubeconfig through the apiserver proxy
      t=$(probe_budget)
      body=$(timeout -k 1 "$t" "${HOSS_K3S:-/var/lib/hoss/bin/k3s}" kubectl --request-timeout="${t}s" get --raw "${url#kube:}" 2>/dev/null | squash) || body=""
    else
      body=$(curl -fsS --max-time "$(probe_budget)" "$url" 2>/dev/null | squash) || body=""
    fi
    if [[ $body == *"$(printf '%s' "$expect" | squash)"* ]]; then
      out+="READY $svc $check chart=$chart app=$app"$'\n'
    else
      out+="NOT-READY $svc $check url=$url"$'\n'; bad=1
    fi
  done < <(jq -r '.services[] | "\(.name) \(.readiness.name) \(.readiness.url) \(.readiness.expect | gsub(" "; "")) \(.chart_version) \(.app_version)"' "$INV")
  if [ "$bad" -eq 0 ] || [ "$SECONDS" -ge "$deadline" ]; then printf '%s' "$out"; exit "$bad"; fi
  sleep 5
done
