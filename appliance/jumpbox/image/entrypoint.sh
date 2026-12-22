#!/bin/bash
# HOSS jumpbox PID 1 (root with a minimal capability set: CHOWN SETUID SETGID SYS_CHROOT KILL; read-only rootfs).
# Syncs operators from per-operator Secrets in namespace hoss-jumpbox (written by the host agent `hoss-jumpbox`),
# materializes accounts / authorized_keys / kubeconfig, kills sessions of removed operators, and runs sshd.
# Never logs key or token values.
set -uo pipefail
umask 077
RUN=/run/hoss; DATA=/data; NS=hoss-jumpbox; GID=20000
API=/var/run/jumpbox-api
POLL=${HOSS_POLL:-5}; FAILCLOSED=${HOSS_FAILCLOSED_AFTER:-120}
KEYRE='^ssh-(ed25519|rsa) [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?$'
log() { printf 'hoss-jumpbox: %s\n' "$*"; }

mkdir -p "$RUN/etc" "$RUN/keys" "$RUN/creds" "$RUN/sshd" "$DATA/home" "$DATA/hostkeys"
chmod 0755 "$RUN" "$RUN/etc" "$RUN/keys"; chmod 0700 "$RUN/creds" "$DATA/hostkeys"; chmod 0755 "$DATA/home"
for f in passwd group shadow; do cp /usr/share/hoss/$f "$RUN/etc/$f"; done
chmod 0644 "$RUN/etc/passwd" "$RUN/etc/group"; chmod 0600 "$RUN/etc/shadow"

# Per-instance SSH host key, generated on first start and persisted on the data volume. Never in the image.
if [ ! -s "$DATA/hostkeys/ssh_host_ed25519_key" ]; then
  ssh-keygen -q -t ed25519 -N '' -C "hoss-jumpbox-$(cat /proc/sys/kernel/random/uuid)" -f "$DATA/hostkeys/ssh_host_ed25519_key" || exit 1
  log "generated a new SSH host key (first start on this volume)"
fi

# Root-only kubeconfig for the sync loop (projected pod token; mode 0400 and root-owned, not readable by operators).
SYNCKC=$RUN/sync.kubeconfig
cat > "$SYNCKC" <<KC
apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://kubernetes.default.svc:443", certificate-authority: $API/ca.crt}}]
users: [{name: u, user: {tokenFile: $API/token}}]
contexts: [{name: c, context: {cluster: c, user: u, namespace: $NS}}]
current-context: c
KC
export KUBECONFIG=$SYNCKC

declare -A UIDS=()   # active operator -> uid
sync_once() {
  local json; json=$(kubectl get secrets -n "$NS" -l hoss.dev/operator=true -o json 2>/dev/null) || return 1
  local -A want=()
  local name uid
  while IFS=$'\t' read -r name uid; do
    [[ $name =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ $uid =~ ^[0-9]+$ ]] && [ "$uid" -ge 20001 ] || { log "ignoring malformed operator entry"; continue; }
    want[$name]=$uid
  done < <(jq -r '.items[] | [(.metadata.labels["hoss.dev/operator-name"]), (.data.uid // "" | @base64d)] | @tsv' <<<"$json")
  # remove operators that are gone: delete keys first (blocks new sessions), then kill live ones, then the account
  local n
  for n in "${!UIDS[@]}"; do
    if [ -z "${want[$n]:-}" ]; then revoke "$n" "${UIDS[$n]}"; fi
  done
  for n in "${!want[@]}"; do
    uid=${want[$n]}
    local item; item=$(jq -c --arg n "$n" '.items[] | select(.metadata.labels["hoss.dev/operator-name"]==$n)' <<<"$json")
    provision "$n" "$uid" "$item"
  done
  return 0
}
revoke() {
  local n=$1 uid=$2
  rm -f "$RUN/keys/$n"; rm -rf "$RUN/creds/$n"
  sed -i "/^$n:/d" "$RUN/etc/passwd" "$RUN/etc/shadow" 2>/dev/null || true
  pkill -KILL -u "$uid" 2>/dev/null || true
  unset "UIDS[$n]"
  log "operator $n revoked: keys removed, sessions killed"
}
provision() {
  local n=$1 uid=$2 item=$3 tmp
  if ! grep -q "^$n:" "$RUN/etc/passwd"; then
    echo "$n:x:$uid:$GID:operator $n:$DATA/home/$n:/bin/bash" >> "$RUN/etc/passwd"
    echo "$n:*:19000:0:99999:7:::" >> "$RUN/etc/shadow"
  fi
  UIDS[$n]=$uid
  mkdir -p "$RUN/creds/$n" "$DATA/home/$n/.kube"
  jq -r '.data.token // "" | @base64d' <<<"$item" > "$RUN/creds/$n/token.new"
  jq -r '.data["ca.crt"] // "" | @base64d' <<<"$item" > "$RUN/creds/$n/ca.crt.new"
  if [ -s "$RUN/creds/$n/token.new" ]; then mv "$RUN/creds/$n/token.new" "$RUN/creds/$n/token"; else rm -f "$RUN/creds/$n/token.new"; fi
  if [ -s "$RUN/creds/$n/ca.crt.new" ]; then mv "$RUN/creds/$n/ca.crt.new" "$RUN/creds/$n/ca.crt"; else rm -f "$RUN/creds/$n/ca.crt.new"; fi
  chown -R "$uid:$GID" "$RUN/creds/$n"; chmod 0700 "$RUN/creds/$n"; chmod 0400 "$RUN/creds/$n"/* 2>/dev/null || true
  # authorized_keys: validated again here; restrict = no forwarding/agent/X11/user-rc; pty re-enabled for the shell.
  tmp=$RUN/keys/.$n.new; : > "$tmp"
  local k
  while IFS= read -r k; do
    [[ $k =~ $KEYRE ]] && printf 'restrict,pty %s\n' "$k" >> "$tmp"
  done < <(jq -r '.data.authorized_keys // "" | @base64d' <<<"$item")
  if [ -s "$tmp" ]; then chmod 0644 "$tmp"; mv "$tmp" "$RUN/keys/$n"; else rm -f "$tmp" "$RUN/keys/$n"; fi
  # Home persists on the data volume. Only the `hoss` entries of the kubeconfig are (re)written: other contexts
  # (e.g. fabric-<name> added by the registration story) are preserved.
  local kc=$DATA/home/$n/.kube/config
  kubectl config --kubeconfig "$kc" set-cluster hoss --server=https://kubernetes.default.svc:443 --certificate-authority="$RUN/creds/$n/ca.crt" >/dev/null
  kubectl config --kubeconfig "$kc" set users.hoss.tokenFile "$RUN/creds/$n/token" >/dev/null
  kubectl config --kubeconfig "$kc" set-context hoss --cluster=hoss --user=hoss >/dev/null
  grep -q '^current-context: .\+' "$kc" || kubectl config --kubeconfig "$kc" use-context hoss >/dev/null
  chown -R "$uid:$GID" "$DATA/home/$n"; chmod 0700 "$DATA/home/$n"; chmod 0600 "$kc"
}
revoke_all() { local n; for n in "${!UIDS[@]}"; do revoke "$n" "${UIDS[$n]}"; done; }

# First sync before sshd starts: the endpoint stays closed until at least the API answered once.
until sync_once; do log "waiting for the Kubernetes API"; sleep 3; done
log "initial sync done: ${#UIDS[@]} operator(s)"
/usr/sbin/sshd -D -e -f /etc/hoss/sshd_config &
SSHD=$!
trap 'kill "$SSHD" 2>/dev/null; exit 0' TERM INT
fails=0
while kill -0 "$SSHD" 2>/dev/null; do
  sleep "$POLL"
  if sync_once; then fails=0; else
    fails=$((fails + POLL))
    if [ "$fails" -ge "$FAILCLOSED" ] && [ "${#UIDS[@]}" -gt 0 ]; then log "API unreachable for ${fails}s: failing closed"; revoke_all; fi
  fi
done
exit 1
