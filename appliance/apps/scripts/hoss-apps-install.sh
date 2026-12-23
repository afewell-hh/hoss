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
done < <(jq -r '. as $r | ((.services[] | .name as $s | .images[] | {s: $s, i: .}), {s: "front", i: .front.image}) | . as $x | "\($x.s) \($r.images[$x.i].ref) \($r.images[$x.i].archive // "")"' "$INV")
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
# Every probe is killed after min(10s, time left to the deadline) (1s floor), so a stalled API cannot outlive API_WAIT.
kt() {
  local left=$((deadline - SECONDS)); [ "$left" -ge 1 ] || left=1; [ "$left" -le 10 ] || left=10
  timeout -k 2 "$left" "$K3S" kubectl --request-timeout="${left}s" "$@"
}
until kt get --raw /readyz >/dev/null 2>&1; do
  [ "$SECONDS" -lt "$deadline" ] || fail "k3s API not ready after ${API_WAIT}s"
  sleep 3
done
until [ "$(kt get nodes -o jsonpath='{range .items[*]}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' 2>/dev/null | grep -c '^True$')" -ge 1 ]; do
  [ "$SECONDS" -lt "$deadline" ] || fail "node not Ready after ${API_WAIT}s"
  sleep 3
done

# ---- 3. import images into containerd and verify the imported digest (skip when already present) ----
# Digest of an image reference in containerd. An absent image is NOT an error (empty result); a failing ctr IS, with a short
# bounded stderr tail (no secrets are involved), so a broken containerd CLI is never mistaken for "not imported yet".
image_digest() {  # ref -> digest on stdout
  local out err
  err=$(mktemp) || fail "cannot create a temporary file"
  if ! out=$(ctr images ls "name==$1" 2>"$err"); then
    local why; why=$(tail -n 3 "$err" | cut -c1-200 | tr '\n' ' '); rm -f "$err"
    fail "containerd image listing failed for $1: ${why:-no error output}"
  fi
  rm -f "$err"
  awk -v r="$1" '$1==r {print $3; exit}' <<<"$out"
}
while read -r svc name ref want archive; do
  [ -n "$ref" ] && [ -n "$want" ] && [ -n "$archive" ] || fail "[$svc] inventory entry for image $name is incomplete"
  have=$(image_digest "$ref")
  if [ "$have" != "$want" ]; then
    say "[$svc] importing image $ref"
    ctr images import "$APPS/$archive" >/dev/null 2>&1 || fail "[$svc] cannot import image $ref"
    have=$(image_digest "$ref")
    [ "$have" = "$want" ] || fail "[$svc] image $ref digest after import does not match the bundle pin"
  fi
done < <(jq -r '. as $r | ((.services[] | .name as $s | .images[] | {s: $s, i: .}), {s: "front", i: .front.image}) | . as $x | "\($x.s) \($x.i) \($r.images[$x.i].ref) \($r.images[$x.i].platform_manifest_digest) \($r.images[$x.i].archive)"' "$INV")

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

# ---- 5. apply the pinned, pre-rendered manifests when the CURRENT bundle is not the one deployed (reboots just restart) ----
# The record of what is deployed lives in the cluster (annotation on monitoring/hoss-apps-state), not in per-bundle files:
# a surviving file for an older bundle must not make A->B->A skip the rollback to A. Recorded only after every apply succeeded.
bundle_id=$(sha256sum "$APPS/SHA256SUMS" | cut -c1-16)
applied_id=$(k -n monitoring get secret hoss-apps-state -o 'jsonpath={.metadata.annotations.hoss\.io/applied-bundle}' 2>/dev/null || true)
if [ "$applied_id" != "$bundle_id" ]; then
  # Apply ONLY the explicit paths named by the (checksum-verified) inventory.json, never a directory glob.
  while read -r rel; do
    [[ "$rel" =~ ^manifests/[A-Za-z0-9._-]+\.yaml$ ]] || fail "manifest path '$rel' in the inventory is not an allowed bundle path"
    grep -qxF -- "$rel" <<<"$listed" || fail "manifest $rel is not covered by SHA256SUMS"
    k apply --server-side --force-conflicts -f "$APPS/$rel" >/dev/null || fail "applying $(basename "$rel") failed"
  done < <(jq -r '(.static_manifests[]?), (.services[].manifest)' "$INV")
  if ! k -n monitoring get secret hoss-apps-state >/dev/null 2>&1; then
    k -n monitoring create secret generic hoss-apps-state --from-file=note=<(printf 'deployment-state marker, holds no credential') >/dev/null \
      || fail "cannot create the deployment-state marker"
  fi
  k -n monitoring annotate secret hoss-apps-state "hoss.io/applied-bundle=$bundle_id" --overwrite >/dev/null || fail "cannot record the applied bundle"
  say "manifests applied"
fi

# ---- 5b. fail closed: no Service in the appliance namespaces may be reachable from the node network ----
# (every raw backend is ClusterIP-only; access is via the credential-protected kube-apiserver). Runs on every boot.
for ns in gitea argocd monitoring; do
  svcs=$(k get service -n "$ns" -o jsonpath='{range .items[*]}{.metadata.name} {.spec.type} {.spec.externalIPs}{"\n"}{end}') || fail "cannot list Services in $ns"
  bad=$(awk 'NF && ($2 != "ClusterIP" || NF > 2) {printf "%s(%s%s) ", $1, $2, (NF > 2 ? " externalIPs" : "")}' <<<"$svcs")
  [ -z "$bad" ] || fail "externally reachable Service(s) in namespace $ns: $bad"
done

# ---- 5c. external authenticated TLS front (#81 C2/C3/T2/T3); runs on EVERY boot ----
# Listen address/ports come ONLY from the node config file (written by the installer from the profile, never from Git/ISO).
# Absent config => the front Deployment is removed and nothing listens. Any invalid input => removed and REFUSED (fail closed).
# Credentials (bearer tokens, CA key) are generated here, live only in Kubernetes Secrets, and are never printed.
FRONT_CFG=${HOSS_FRONT_CONFIG:-$(jq -r '.front.config_path' "$INV")}
FRONT_PUB=${HOSS_FRONT_PUBLIC_DIR:-/var/lib/hoss/apps-front}
FRONT_TMP=""
trap '[ -z "$FRONT_TMP" ] || rm -rf "$FRONT_TMP"' EXIT
front_remove() { k -n monitoring delete deployment hoss-front --ignore-not-found >/dev/null 2>&1; }
front_fail()   { front_remove || true; fail "front: $*"; }
secret_field() { k -n monitoring get secret "$1" -o "jsonpath={.data.$2}" 2>/dev/null | base64 -d 2>/dev/null; }
apply_stdin_secret() { k -n monitoring apply -f - >/dev/null || front_fail "cannot write a Secret"; }

setup_front() {
  [ -f "$FRONT_CFG" ] && [ ! -L "$FRONT_CFG" ] || front_fail "$FRONT_CFG is not a regular file"
  read -r owner mode < <(stat -c '%u %a' "$FRONT_CFG")
  [ "$owner" = "$(id -u)" ] && [ $((8#$mode & 8#022)) -eq 0 ] || front_fail "$FRONT_CFG must be owned by the installer user and not group/world-writable"
  local bind ports_json
  bind=$(jq -er '.bind_address' "$FRONT_CFG" 2>/dev/null) || front_fail "config lacks bind_address"
  [[ "$bind" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || front_fail "bind_address must be an IPv4 address"
  for o in ${bind//./ }; do [ "$o" -le 255 ] || front_fail "bind_address octet out of range"; done
  ports_json=$(jq -ec '.ports' "$FRONT_CFG" 2>/dev/null) || front_fail "config lacks ports"
  jq -e --argjson want "$(jq -c '.front.endpoints | keys' "$INV")" --argjson p "$ports_json" '
      ($p | keys) == ($want | sort) and ([$p[]] | all(type == "number" and . == floor and . >= 1024 and . <= 65535)) and ([$p[]] | unique | length) == ($p | length)' \
    "$INV" >/dev/null || front_fail "ports must give each of $(jq -r '.front.endpoints | keys | join(",")' "$INV") a distinct integer in 1024-65535"
  command -v openssl >/dev/null || front_fail "openssl is required to create the per-install certificate"
  local fm; fm=$(jq -r '.front.manifest' "$INV")
  [[ "$fm" =~ ^manifests/[A-Za-z0-9._-]+\.yaml$ ]] || front_fail "front manifest path is not an allowed bundle path"
  grep -qxF -- "$fm" <<<"$listed" || front_fail "front manifest $fm is not covered by SHA256SUMS"

  # per-install bearer tokens for the endpoints that have no login of their own (created once)
  if ! k -n monitoring get secret hoss-front-auth >/dev/null 2>&1; then
    local pt lt; pt=$(rand) || exit 1; lt=$(rand) || exit 1
    k -n monitoring create secret generic hoss-front-auth --from-file=prometheus-token=<(printf '%s' "$pt") --from-file=loki-token=<(printf '%s' "$lt") >/dev/null \
      || front_fail "cannot create Secret monitoring/hoss-front-auth"
    say "created per-install Secret monitoring/hoss-front-auth"
  fi
  # per-install CA (key stays in the Secret) and a leaf for the configured address; reissued on address change or near expiry
  FRONT_TMP=$(umask 077; mktemp -d)
  if ! k -n monitoring get secret hoss-front-ca >/dev/null 2>&1; then
    # Explicit X.509 extensions (own minimal config, independent of the host openssl.cnf) so strict clients (Python/OpenSSL 3
    # X509_STRICT, Go, browsers) accept it as a trust anchor: critical CA:true, keyCertSign/cRLSign, subjectKeyIdentifier.
    printf '[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3_ca\n[dn]\nCN=HOSS appliance front CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n' >"$FRONT_TMP/ca.cnf"
    ( umask 077; openssl req -x509 -newkey rsa:3072 -nodes -config "$FRONT_TMP/ca.cnf" -keyout "$FRONT_TMP/ca.key" -out "$FRONT_TMP/ca.crt" -days 3650 >/dev/null 2>&1 ) \
      || front_fail "cannot create the per-install CA"
    k -n monitoring create secret tls hoss-front-ca --cert="$FRONT_TMP/ca.crt" --key="$FRONT_TMP/ca.key" >/dev/null || front_fail "cannot store the CA"
    say "created per-install Secret monitoring/hoss-front-ca"
  fi
  secret_field hoss-front-ca 'tls\.crt' >"$FRONT_TMP/ca.crt"; ( umask 077; secret_field hoss-front-ca 'tls\.key' >"$FRONT_TMP/ca.key" )
  # An existing CA from an earlier prototype may lack the CA extensions: fail closed (never silently keep a trust anchor that
  # strict clients reject). Explicit replacement path for a test appliance: delete both Secrets, then rerun; clients must
  # then re-fetch the newly published CA certificate.
  { openssl x509 -in "$FRONT_TMP/ca.crt" -noout -ext basicConstraints,keyUsage 2>/dev/null | grep -q 'CA:TRUE'; } \
    && openssl x509 -in "$FRONT_TMP/ca.crt" -noout -ext keyUsage 2>/dev/null | grep -q 'Certificate Sign' \
    || front_fail "existing CA Secret monitoring/hoss-front-ca lacks CA basicConstraints/keyCertSign (old prototype CA); replace it explicitly: kubectl -n monitoring delete secret hoss-front-ca hoss-front-tls, rerun, and redistribute the new $FRONT_PUB/ca.crt"
  local have_bind; have_bind=$(k -n monitoring get secret hoss-front-tls -o 'jsonpath={.metadata.annotations.hoss\.io/bind}' 2>/dev/null || true)
  secret_field hoss-front-tls 'tls\.crt' >"$FRONT_TMP/leaf.crt" || true
  if [ "$have_bind" != "$bind" ] || ! openssl x509 -in "$FRONT_TMP/leaf.crt" -noout -checkend 2592000 >/dev/null 2>&1 || ! openssl verify -x509_strict -purpose sslserver -CAfile "$FRONT_TMP/ca.crt" "$FRONT_TMP/leaf.crt" >/dev/null 2>&1; then
    printf 'subjectAltName=IP:%s,DNS:hoss-front.local\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$bind" >"$FRONT_TMP/ext"
    ( umask 077
      openssl req -newkey rsa:3072 -nodes -keyout "$FRONT_TMP/leaf.key" -out "$FRONT_TMP/leaf.csr" -subj "/CN=hoss-front" >/dev/null 2>&1 &&
      openssl x509 -req -in "$FRONT_TMP/leaf.csr" -CA "$FRONT_TMP/ca.crt" -CAkey "$FRONT_TMP/ca.key" -CAcreateserial -out "$FRONT_TMP/leaf.crt" -days 825 -extfile "$FRONT_TMP/ext" >/dev/null 2>&1
    ) || front_fail "cannot issue the front certificate"
    k -n monitoring create secret tls hoss-front-tls --cert="$FRONT_TMP/leaf.crt" --key="$FRONT_TMP/leaf.key" --dry-run=client -o yaml | apply_stdin_secret
    k -n monitoring annotate secret hoss-front-tls "hoss.io/bind=$bind" --overwrite >/dev/null || front_fail "cannot record the bound address"
    say "issued front certificate for $bind"
  fi
  # public trust anchor for clients (certificate only; the key never leaves the cluster)
  if ! { mkdir -p "$FRONT_PUB" && install -m 0644 "$FRONT_TMP/ca.crt" "$FRONT_PUB/ca.crt"; }; then front_fail "cannot publish the CA certificate to $FRONT_PUB"; fi

  # Caddyfile (contains the tokens, so it is a Secret); tokens go to jq through the environment, not argv
  PTOKEN=$(secret_field hoss-front-auth prometheus-token) LTOKEN=$(secret_field hoss-front-auth loki-token)
  [[ "$PTOKEN" =~ ^[A-Za-z0-9]{32}$ && "$LTOKEN" =~ ^[A-Za-z0-9]{32}$ ]] || front_fail "front auth Secret is malformed"
  export PTOKEN LTOKEN
  jq -r --arg bind "$bind" --argjson ports "$ports_json" '
    def tok($n): if $n == "prometheus" then $ENV.PTOKEN else $ENV.LTOKEN end;
    "{\n  admin off\n  auto_https off\n  persist_config off\n  servers {\n    protocols h1 h2\n  }\n}\n",
    (.front.endpoints | to_entries[] | .key as $n | .value as $e |
      "https://:\($ports[$n]) {\n  bind \($bind)\n  tls /etc/hoss-front-tls/tls.crt /etc/hoss-front-tls/tls.key\n  header Strict-Transport-Security \"max-age=31536000\"\n" +
      (if $e.auth == "backend" then "  reverse_proxy \($e.upstream)\n"
       else "  @authed header Authorization \"Bearer \(tok($n))\"\n  handle @authed {\n    @allowed path \($e.paths | join(" "))\n    handle @allowed {\n      reverse_proxy \($e.upstream) {\n        header_up -Authorization\n      }\n    }\n    handle {\n      respond \"forbidden\" 403\n    }\n  }\n  handle {\n    respond \"unauthorized\" 401\n  }\n" end) + "}\n")' "$INV" >"$FRONT_TMP/Caddyfile" \
    || front_fail "cannot generate the front configuration"
  unset PTOKEN LTOKEN
  k -n monitoring create secret generic hoss-front-config --from-file=Caddyfile="$FRONT_TMP/Caddyfile" --dry-run=client -o yaml | apply_stdin_secret
  k apply --server-side --force-conflicts -f "$APPS/$fm" >/dev/null || front_fail "applying the front manifest failed"
  # externally advertised HTTPS root URLs, derived from the validated profile address/ports (never from Git/ISO)
  k -n gitea set env deployment/gitea "GITEA__server__ROOT_URL=https://$bind:$(jq -r '.gitea' <<<"$ports_json")/" >/dev/null || front_fail "cannot set the Gitea root URL"
  k -n monitoring set env deployment/grafana "GF_SERVER_ROOT_URL=https://$bind:$(jq -r '.grafana' <<<"$ports_json")/" >/dev/null || front_fail "cannot set the Grafana root URL"
  # roll the pod when its config or certificate changed (Secret volume updates are not picked up by Caddy on their own)
  local h; h=$(cat "$FRONT_TMP/Caddyfile" "$FRONT_TMP/leaf.crt" | sha256sum | cut -c1-32)
  k -n monitoring patch deployment hoss-front --type merge -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"hoss.io/front-config\":\"$h\"}}}}}" >/dev/null \
    || front_fail "cannot record the front configuration fingerprint"
  rm -rf "$FRONT_TMP"; FRONT_TMP=""
  say "front: HTTPS on $bind ports $(jq -c '.' <<<"$ports_json"); CA certificate at $FRONT_PUB/ca.crt"
}
if [ -e "$FRONT_CFG" ]; then setup_front
else front_remove || fail "cannot remove the front"; say "front: no $FRONT_CFG; external access stays closed"
fi

# ---- 6. named readiness of all five services ----
exec "$APPS/bin/hoss-apps-health.sh" --wait "$READY_WAIT"
