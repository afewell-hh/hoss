#!/bin/bash
# HOSS appliance: install/refresh the offline operational suite (Gitea, Argo CD, Grafana, Prometheus, Loki) on the
# node's k3s from the verified bundle in $HOSS_APPS_DIR. Runs under systemd (hoss-apps.service) after hoss-k3s.service;
# systemd owns host/k3s bootstrap, Kubernetes owns the workloads (Fabricator separation, see docs/appliance/APPS.md).
# Idempotent: safe at every boot. Never prints or stores a credential outside Kubernetes Secrets. No network access.
set -euo pipefail
APPS=${HOSS_APPS_DIR:-/var/lib/hoss/apps}
K3S=${HOSS_K3S:-/var/lib/hoss/bin/k3s}
export KUBECONFIG=${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}
API_WAIT=${HOSS_API_WAIT_SECONDS:-600}
READY_WAIT=${HOSS_READY_WAIT_SECONDS:-1200}
INV="$APPS/inventory.json"

say()  { echo "hoss-apps: $*"; }
fail() { echo "hoss-apps: REFUSED: $*" >&2; exit 1; }
k()    { "$K3S" kubectl "$@"; }
ctr()  { "$K3S" ctr -n k8s.io "$@"; }

# ---- 1. preflight (no cluster needed): everything required is present and intact ----
command -v jq >/dev/null || fail "jq is required"
[ -r "$INV" ] || fail "inventory $INV missing; the apps bundle is not installed"
missing=0
while read -r svc chart manifest; do
  [ -f "$APPS/$chart" ]    || { echo "hoss-apps: REFUSED: [$svc] required chart $chart is absent from the bundle" >&2; missing=1; }
  [ -f "$APPS/$manifest" ] || { echo "hoss-apps: REFUSED: [$svc] rendered manifest $manifest is absent from the bundle" >&2; missing=1; }
done < <(jq -r '.services[] | "\(.name) \(.chart) \(.manifest)"' "$INV")
while read -r svc img archive; do
  [ -n "$archive" ] && [ -f "$APPS/$archive" ] || { echo "hoss-apps: REFUSED: [$svc] required image $img is absent from the bundle" >&2; missing=1; }
done < <(jq -r '. as $r | .services[] | .name as $s | .images[] | . as $i | "\($s) \($r.images[$i].ref) \($r.images[$i].archive // "")"' "$INV")
[ "$missing" -eq 0 ] || fail "bundle incomplete; nothing was installed"
(cd "$APPS" && sha256sum --check --quiet SHA256SUMS) >/dev/null 2>&1 || fail "bundle integrity check failed (SHA256SUMS); nothing was installed"
# `sha256sum --check` ignores files that are not listed, so also require the bundle tree to equal the checksum list exactly
# (no unlisted file anywhere, no symlinks). Only the installer's own .applied-* markers are allowed to be extra.
listed=$(sed -n 's/^[0-9a-f]\{64\}  //p' "$APPS/SHA256SUMS" | LC_ALL=C sort)
present=$(cd "$APPS" && find . \( -type f -o -type l \) ! -name 'SHA256SUMS' ! -name '.applied-*' | sed 's|^\./||' | LC_ALL=C sort)
[ -z "$(find "$APPS/" -type l)" ] || fail "bundle contains symlinks; nothing was installed"
if [ "$listed" != "$present" ]; then
  unlisted=$(comm -13 <(printf '%s\n' "$listed") <(printf '%s\n' "$present") | head -n 5 | tr '\n' ' ')
  fail "bundle has files not covered by SHA256SUMS (${unlisted:-checksum entries absent from the bundle}); nothing was installed"
fi
say "bundle verified"

# ---- 2. wait for the k3s API ----
deadline=$((SECONDS + API_WAIT))
until k get --raw /readyz >/dev/null 2>&1; do
  [ "$SECONDS" -lt "$deadline" ] || fail "k3s API not ready after ${API_WAIT}s"
  sleep 3
done
until [ "$(k get nodes -o jsonpath='{range .items[*]}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' 2>/dev/null | grep -c '^True$')" -ge 1 ]; do
  [ "$SECONDS" -lt "$deadline" ] || fail "node not Ready after ${API_WAIT}s"
  sleep 3
done

# ---- 3. import images into containerd and verify the imported digest (skip when already present) ----
while read -r svc name ref want archive; do
  have=$(ctr images ls "name==$ref" 2>/dev/null | awk -v r="$ref" '$1==r {print $3}' | head -n1)
  if [ "$have" != "$want" ]; then
    say "[$svc] importing image $ref"
    ctr images import "$APPS/$archive" >/dev/null 2>&1 || fail "[$svc] cannot import image $ref"
    have=$(ctr images ls "name==$ref" 2>/dev/null | awk -v r="$ref" '$1==r {print $3}' | head -n1)
    [ "$have" = "$want" ] || fail "[$svc] image $ref digest after import does not match the bundle pin"
  fi
done < <(jq -r '. as $r | .services[] | .name as $s | .images[] | . as $i | "\($s) \($i) \($r.images[$i].ref) \($r.images[$i].platform_manifest_digest) \($r.images[$i].archive)"' "$INV")

# ---- 4. per-install credentials: created once, in-cluster only, never rotated or overwritten here ----
rand() { local v; v=$( (set +o pipefail; LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32) ); [ "${#v}" -eq 32 ] || fail "cannot generate a credential"; printf '%s' "$v"; }
ensure_secret() {  # namespace secret-name username username-key password-key
  local ns=$1 name=$2 user=$3 ukey=$4 pkey=$5 pw
  if k -n "$ns" get secret "$name" >/dev/null 2>&1; then return 0; fi
  pw=$(rand) || exit 1   # generated here (not inside <( )) so a failure cannot yield an empty password
  k -n "$ns" create secret generic "$name" --from-file="$ukey"=<(printf '%s' "$user") --from-file="$pkey"=<(printf '%s' "$pw") >/dev/null \
    || fail "cannot create Secret $ns/$name"
  say "created per-install Secret $ns/$name"
}
grep -qxF 'manifests/00-namespaces.yaml' <<<"$listed" || fail "manifests/00-namespaces.yaml is not covered by SHA256SUMS"
k apply -f "$APPS/manifests/00-namespaces.yaml" >/dev/null || fail "cannot create namespaces"
ensure_secret gitea gitea-admin hoss-admin username password
ensure_secret monitoring grafana-admin hoss-admin admin-user admin-password

# ---- 4b. remove exposure left by an earlier bundle (idempotent; runs on EVERY boot, not once per bundle) ----
# An earlier bundle created monitoring/loki-nodeport (unauthenticated Loki on a node port). `kubectl apply` never deletes
# resources that a newer bundle no longer contains, so remove it explicitly. Absent is fine; any other failure is fatal.
legacy_services=(monitoring/loki-nodeport)
for legacy in "${legacy_services[@]}"; do
  k -n "${legacy%%/*}" delete service "${legacy#*/}" --ignore-not-found >/dev/null || fail "cannot remove legacy exposed Service $legacy"
done

# ---- 5. apply the pinned, pre-rendered manifests once per bundle (reboots just restart the persisted workloads) ----
marker="$APPS/.applied-$(sha256sum "$APPS/SHA256SUMS" | cut -c1-16)"
if [ ! -e "$marker" ]; then
  # Apply ONLY the explicit paths named by the (checksum-verified) inventory.json, never a directory glob.
  while read -r rel; do
    [[ "$rel" =~ ^manifests/[A-Za-z0-9._-]+\.yaml$ ]] || fail "manifest path '$rel' in the inventory is not an allowed bundle path"
    grep -qxF -- "$rel" <<<"$listed" || fail "manifest $rel is not covered by SHA256SUMS"
    k apply --server-side --force-conflicts -f "$APPS/$rel" >/dev/null || fail "applying $(basename "$rel") failed"
  done < <(jq -r '(.static_manifests[]?), (.services[].manifest)' "$INV")
  : > "$marker"
  say "manifests applied"
fi

# ---- 5b. fail closed: no Service in the appliance namespaces may be reachable from the node network ----
# (every raw backend is ClusterIP-only; access is via the credential-protected kube-apiserver). Runs on every boot.
for ns in gitea argocd monitoring; do
  svcs=$(k get service -n "$ns" -o jsonpath='{range .items[*]}{.metadata.name} {.spec.type} {.spec.externalIPs}{"\n"}{end}') || fail "cannot list Services in $ns"
  bad=$(awk 'NF && ($2 != "ClusterIP" || NF > 2) {printf "%s(%s%s) ", $1, $2, (NF > 2 ? " externalIPs" : "")}' <<<"$svcs")
  [ -z "$bad" ] || fail "externally reachable Service(s) in namespace $ns: $bad"
done

# ---- 6. named readiness of all five services ----
exec "$APPS/bin/hoss-apps-health.sh" --wait "$READY_WAIT"
