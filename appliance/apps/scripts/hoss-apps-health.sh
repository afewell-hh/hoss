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
# External TLS front (#81): when the profile config exists, READY also requires every front endpoint to answer over TLS verified
# against the published CA, anonymous bearer endpoints to be refused (401), a management path to be refused (403) and the
# authorized route to answer. No config = the front is intentionally closed: nothing is probed and nothing is waited for.
FRONT_CFG=${HOSS_FRONT_CONFIG:-$(jq -r '.front.config_path // empty' "$INV")}
FRONT_CA=${HOSS_FRONT_PUBLIC_DIR:-/var/lib/hoss/apps-front}/ca.crt
fcode() {  # fcode URL [token]: HTTP status over verified TLS, bounded; 000 on any transport/TLS failure. Token goes via stdin, never argv.
  if [ -n "${2:-}" ]; then printf 'Authorization: Bearer %s\n' "$2" | curl -sS -o /dev/null -w '%{http_code}' --max-time "$(probe_budget)" --cacert "$FRONT_CA" -H @- "$1" 2>/dev/null || true
  else curl -sS -o /dev/null -w '%{http_code}' --max-time "$(probe_budget)" --cacert "$FRONT_CA" "$1" 2>/dev/null || true; fi
}
front_checks() {  # prints READY/NOT-READY lines; returns 1 if any check failed
  local rc=0 bind name port base pt lt code tok probe
  [ -n "$FRONT_CFG" ] && [ -e "$FRONT_CFG" ] || return 0   # intentionally closed: no probe, no wait, no output
  bind=$(jq -er '.bind_address' "$FRONT_CFG" 2>/dev/null) || { echo "NOT-READY front config unreadable"; return 1; }
  [ -r "$FRONT_CA" ] || { echo "NOT-READY front CA certificate $FRONT_CA missing"; return 1; }
  local k3s=${HOSS_K3S:-/var/lib/hoss/bin/k3s} t
  t=$(probe_budget)
  pt=$(timeout -k 1 "$t" "$k3s" kubectl --request-timeout="${t}s" -n monitoring get secret hoss-front-auth -o 'jsonpath={.data.prometheus-token}' 2>/dev/null | base64 -d 2>/dev/null)
  lt=$(timeout -k 1 "$t" "$k3s" kubectl --request-timeout="${t}s" -n monitoring get secret hoss-front-auth -o 'jsonpath={.data.loki-token}' 2>/dev/null | base64 -d 2>/dev/null)
  while read -r name port; do
    base="https://$bind:$port"
    case "$name" in
      prometheus|loki)
        tok=$pt; probe=/api/v1/labels; [ "$name" = loki ] && { tok=$lt; probe=/ready; }
        if [ -z "$tok" ]; then echo "NOT-READY front $name auth token unavailable"; rc=1; continue; fi
        code=$(fcode "$base$probe"); [ "$code" = 401 ] || { echo "NOT-READY front $name anonymous request got $code, want 401 (TLS/CA/front down or open)"; rc=1; continue; }
        code=$(fcode "$base/-/reload" "$tok"); [ "$code" = 403 ] || { echo "NOT-READY front $name management path got $code, want 403"; rc=1; continue; }
        code=$(fcode "$base$probe" "$tok"); [[ $code == 2* ]] || { echo "NOT-READY front $name authorized route got $code (backend or routing failure)"; rc=1; continue; };;
      *)
        code=$(fcode "$base/"); { [ "$code" != 000 ] && [ "$code" -lt 500 ]; } || { echo "NOT-READY front $name got $code over verified TLS (front, CA or backend failure)"; rc=1; continue; };;
    esac
    echo "READY front $name https://$bind:$port"
  done < <(jq -r '.ports | to_entries[] | "\(.key) \(.value)"' "$FRONT_CFG" 2>/dev/null)
  return $rc
}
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
  fout=$(front_checks) || bad=1
  [ -z "$fout" ] || out+="$fout"$'\n'
  if [ "$bad" -eq 0 ] || [ "$SECONDS" -ge "$deadline" ]; then printf '%s' "$out"; exit "$bad"; fi
  sleep 5
done
