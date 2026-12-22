#!/bin/bash
# Runtime persistence proof for the operational suite (run as root ON the appliance; no egress needed).
#   hoss-apps-proof.sh seed    create a Gitea repo+commit, an Argo CD Application, a Loki log line; record markers
#   hoss-apps-proof.sh verify  after a reboot, assert every marker survived; print storage usage
# Credentials are read from the in-cluster Secrets and handed to curl on stdin; they are never printed or stored.
set -euo pipefail
K3S=${HOSS_K3S:-/var/lib/hoss/bin/k3s}
export KUBECONFIG=${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}
STATE=${HOSS_PROOF_STATE:-/var/lib/hoss/apps-proof.json}
# Every service is ClusterIP-only. Prometheus and Loki are reached through the kube-apiserver service proxy (TLS, needs the
# node's root-only kubeconfig credential). Gitea needs its own application login, and the apiserver proxy would consume the
# Authorization header, so it is reached through a transient `kubectl port-forward` bound to 127.0.0.1 only (also
# authenticated by the kubeconfig; stopped on exit). Nothing listens on the node network.
PROM_PROXY=/api/v1/namespaces/monitoring/services/prometheus-server:80/proxy
LOKI_PROXY=/api/v1/namespaces/monitoring/services/loki:3100/proxy
PF_LOG=$(mktemp); PF_PID=""
# Public stage label (never a credential): a failing command under `set -e` is reported as `proof-stage-failed: <stage>`.
STAGE=""
stage() { STAGE="$*"; }
cleanup() {
  local rc=$?
  [ "$rc" -eq 0 ] || [ -z "$STAGE" ] || echo "proof-stage-failed: $STAGE (exit $rc)" >&2
  if [ -n "$PF_PID" ]; then kill "$PF_PID" 2>/dev/null || true; wait "$PF_PID" 2>/dev/null || true; fi
  if [ -n "${LOKI_PF_PID:-}" ]; then kill "$LOKI_PF_PID" 2>/dev/null || true; wait "$LOKI_PF_PID" 2>/dev/null || true; fi
  rm -f "$PF_LOG" "${LOKI_PF_LOG:-}"
}
trap cleanup EXIT
k() { "$K3S" kubectl "$@"; }
gitea_forward() {
  [ -z "$GITEA" ] || return 0
  # exec the real binary in the background subshell so $! is the port-forward process itself (a `k` function wrapper would
  # leave the child orphaned when only the wrapper shell is killed)
  exec "$K3S" kubectl -n gitea port-forward --address 127.0.0.1 svc/gitea-http :3000 >"$PF_LOG" 2>&1 & PF_PID=$!
  local port
  for _ in $(seq 1 30); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$PF_LOG" | head -n1)
    if [ -n "$port" ]; then GITEA=http://127.0.0.1:$port; return 0; fi
    sleep 1
  done
  echo "cannot open the Gitea port-forward" >&2; return 1
}
GITEA=""
prom_range() { k get --raw "$PROM_PROXY/api/v1/query_range?query=up%7Bjob%3D%22prometheus%22%7D&start=$1&end=$2&step=5"; }
# `kubectl create --raw` does not let us set Content-Type, and Loki answered it with a bare 400 (kubectl: "the server rejected our
# request for an unknown reason"). Push with curl and an explicit application/json through a second loopback-only port-forward.
LOKI_PF_LOG=$(mktemp); LOKI_PF_PID=""; LOKI=""
loki_forward() {
  [ -z "$LOKI" ] || return 0
  exec "$K3S" kubectl -n monitoring port-forward --address 127.0.0.1 svc/loki :3100 >"$LOKI_PF_LOG" 2>&1 & LOKI_PF_PID=$!
  local port
  for _ in $(seq 1 30); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$LOKI_PF_LOG" | head -n1)
    if [ -n "$port" ]; then LOKI=http://127.0.0.1:$port; return 0; fi
    sleep 1
  done
  echo "cannot open the Loki port-forward" >&2; return 1
}
loki_push() { # JSON body on stdin
  loki_forward || return 1
  curl -sS --max-time 20 -o /dev/null -w '' --fail-with-body -X POST -H 'Content-Type: application/json' --data-binary @- "$LOKI/loki/api/v1/push"
}
loki_query() { # $1 = start ns, $2 = end ns
  k get --raw "$LOKI_PROXY/loki/api/v1/query_range?query=%7Bjob%3D%22hoss-proof%22%7D&start=$1&end=$2"
}
sec() { k -n "$1" get secret "$2" -o "jsonpath={.data.$3}" | base64 -d; }
gcurl() { # authenticated Gitea call; credential via stdin config, not argv
  local u p; u=$(sec gitea gitea-admin username); p=$(sec gitea gitea-admin password)
  printf 'user = "%s:%s"\n' "$u" "$p" | curl -fsS --max-time 20 -K - "$@"
}
owner() { sec gitea gitea-admin username; }
case "${1:-}" in
seed)
  [ ! -e "$STATE" ] || { echo "proof state $STATE already exists; refusing to reseed" >&2; exit 1; }
  stage "seed: gitea port-forward"
  gitea_forward   # main shell (not a $( ) subshell) so the forward and $GITEA persist
  stage "seed: read gitea admin username"
  o=$(owner); repo=hoss-proof-$(date +%s)
  stage "seed: gitea create repository (POST /api/v1/user/repos)"
  gcurl -X POST -H 'Content-Type: application/json' -d "{\"name\":\"$repo\",\"auto_init\":true,\"default_branch\":\"main\",\"private\":false}" "$GITEA/api/v1/user/repos" >/dev/null
  cm=$(printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: hoss-proof, namespace: default}\ndata: {marker: persisted}\n' | base64 -w0)
  stage "seed: gitea create file commit (POST contents/cm.yaml)"
  commit=$(gcurl -X POST -H 'Content-Type: application/json' -d "{\"content\":\"$cm\",\"message\":\"proof\"}" "$GITEA/api/v1/repos/$o/$repo/contents/cm.yaml" | jq -er .commit.sha)
  stage "seed: kubectl apply Argo CD Application"
  k apply -f - >/dev/null <<APP
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: hoss-proof, namespace: argocd}
spec:
  project: default
  source: {repoURL: "http://gitea-http.gitea.svc.cluster.local:3000/$o/$repo.git", targetRevision: main, path: .}
  destination: {server: "https://kubernetes.default.svc", namespace: default}
  syncPolicy: {automated: {prune: true, selfHeal: true}}
APP
  stage "seed: loki port-forward"
  loki_forward   # main shell, so the forward pid is tracked and reaped by cleanup
  stage "seed: loki push (POST /loki/api/v1/push, application/json)"
  marker=hoss-proof-$(date +%s)-$RANDOM; ts=$(date +%s)
  printf '{"streams":[{"stream":{"job":"hoss-proof"},"values":[["%s","%s"]]}]}' "$((ts*1000000000))" "$marker" | loki_push
  stage "seed: write proof state"
  sleep 20   # let Prometheus take at least one scrape after $ts
  jq -n --arg o "$o" --arg r "$repo" --arg c "$commit" --arg m "$marker" --argjson t "$ts" '{owner:$o,repo:$r,commit:$c,loki_marker:$m,ts:$t}' > "$STATE"
  chmod 600 "$STATE"; echo "seeded: repo=$o/$repo commit=${commit:0:12} loki_marker=$marker ts=$ts" ;;
verify)
  [ -r "$STATE" ] || { echo "no proof state at $STATE; run seed first" >&2; exit 1; }
  stage "verify: gitea port-forward"
  gitea_forward
  stage "verify: read proof state"
  o=$(jq -r .owner "$STATE"); repo=$(jq -r .repo "$STATE"); want=$(jq -r .commit "$STATE")
  m=$(jq -r .loki_marker "$STATE"); ts=$(jq -r .ts "$STATE"); rc=0
  chk() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1"; rc=1; fi; }
  gitea_ok() { [ "$(gcurl "$GITEA/api/v1/repos/$o/$repo/commits?limit=50" | jq -r --arg c "$want" '[.[]|select(.sha==$c)]|length')" = 1 ]; }
  argo_ok()  { [ "$(k -n argocd get application hoss-proof -o jsonpath='{.status.sync.status}')" = Synced ] && [ "$(k -n default get cm hoss-proof -o jsonpath='{.data.marker}')" = persisted ]; }
  loki_ok()  { [ "$(loki_query "$(((ts-60)*1000000000))" "$(((ts+3600)*1000000000))" | jq -r --arg m "$m" '[.data.result[].values[]|select(.[1]==$m)]|length')" -ge 1 ]; }
  prom_ok()  { [ "$(prom_range "$((ts-30))" "$((ts+30))" | jq -r '[.data.result[].values[]]|length')" -ge 1 ]; }
  chk "gitea repo $o/$repo has commit ${want:0:12}" gitea_ok
  chk "argo Application hoss-proof Synced, its ConfigMap present" argo_ok
  chk "loki log line survived (marker $m)" loki_ok
  chk "prometheus has a pre-reboot sample of up{job=prometheus} around ts=$ts" prom_ok
  stage "verify: storage usage report"
  echo "--- storage usage (restore inputs: see docs/appliance/APPS.md) ---"
  # Real appliance: /var/lib/hoss (a missing path there is a real failure). Host fixtures name their storage explicitly.
  df -h "${HOSS_STORAGE_PATH:-/var/lib/hoss}" | tail -n1
  du -sh /var/lib/hoss/k3s/storage/* 2>/dev/null || true
  du -sh /var/lib/hoss/k3s/server/db 2>/dev/null || true
  exit "$rc" ;;
*) echo "usage: $0 seed|verify" >&2; exit 2 ;;
esac
