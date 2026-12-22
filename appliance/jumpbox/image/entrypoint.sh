#!/bin/bash
# HOSS jumpbox PID 1 (root with a minimal capability set: CHOWN SETUID SETGID SYS_CHROOT KILL; read-only rootfs).
# Syncs operators from per-operator Secrets in namespace hoss-jumpbox (written by the host agent `hoss-jumpbox`),
# materializes accounts / authorized_keys / kubeconfig, kills sessions of removed operators, and runs sshd.
# Never logs key or token values.
set -uo pipefail
umask 077
RUN=${HOSS_RUN:-/run/hoss}; DATA=${HOSS_DATA:-/data}; NS=hoss-jumpbox; GID=20000
BASE=${HOSS_BASE:-/usr/share/hoss}   # base image account files (overridable only so the sync path can be tested unprivileged)
API=/var/run/jumpbox-api
POLL=${HOSS_POLL:-5}; FAILCLOSED=${HOSS_FAILCLOSED_AFTER:-120}
KCTIMEOUT=${HOSS_KUBECONFIG_TIMEOUT:-10}; REQTIMEOUT=${HOSS_REQUEST_TIMEOUT:-10}
# Global wall-clock budget for ALL operator-file work in one sync pass, independent of operator count; an operator whose
# kubeconfig step failed/timed out is not retried for KCBACKOFF seconds so it cannot starve others or the next revocation poll.
PASSBUDGET=${HOSS_PASS_BUDGET:-10}; KCBACKOFF=${HOSS_KUBECONFIG_BACKOFF:-60}
KEYRE='^ssh-(ed25519|rsa) [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?$'
log() { printf 'hoss-jumpbox: %s\n' "$*"; }

setup() {
  local f
  # emptyDir/PVC roots are created 0777; sshd StrictModes refuses keys under a group/world-writable parent.
  chmod 0755 "$(dirname "$RUN")" "$DATA"
  mkdir -p "$RUN/etc" "$RUN/keys" "$RUN/creds" "$RUN/sshd" "$DATA/home" "$DATA/hostkeys"
  # creds is traverse-only; each <op> dir inside is root-owned, group = that operator's own gid, mode 0750
  chmod 0755 "$RUN" "$RUN/etc" "$RUN/keys" "$DATA/home"; chmod 0711 "$RUN/creds"; chmod 0700 "$DATA/hostkeys"
  for f in passwd group shadow; do cp "$BASE/$f" "$RUN/etc/$f"; done   # base accounts (ssh-keygen needs uid 0 to resolve)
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
}

declare -A UIDS=()   # active operator -> uid
declare -A GEN=()    # active operator -> identity generation (the Secret's metadata.uid) it was provisioned from
declare -A WANTGEN=() # per sync pass: operator -> generation currently in the cluster
declare -A QUAR=()   # operator name -> retired uid whose processes could not be verified gone (nothing published for the name)
declare -A REFUSE=() # operator name -> generation that reuses a retired uid (never published)
KILLWAIT=${HOSS_KILL_WAIT:-5}
declare -A KCFAIL=() # operator -> $SECONDS of the last failed/timed-out kubeconfig attempt
LAST_OK=$SECONDS     # $SECONDS at the last successful API read (stamped inside sync_once, before any provisioning)
PASS_END=0
# Names colliding with base image accounts/groups are never operators (the first passwd entry would win at login).
reserved_name() { grep -q "^$1:" "$BASE/passwd" "$BASE/group"; }
declare -A KCDONE=() # operator -> 1 once the hoss kubeconfig entries were written in this process lifetime
# Run a command in its own session/process group with a hard deadline; on timeout the whole group is SIGKILLed and reaped.
# Anything touching operator-controlled files (their home, ~/.kube/config) MUST go through this: an operator can point it at a
# blocking object (FIFO, /dev/zero symlink) and must never be able to stall revocation or the fail-closed deadline.
run_bounded() {
  local secs=$1 pid i; shift
  setsid "$@" & pid=$!
  for ((i = 0; i < secs * 10; i++)); do
    kill -0 "$pid" 2>/dev/null || { wait "$pid"; return $?; }
    sleep 0.1
  done
  kill -KILL -- "-$pid" 2>/dev/null; kill -KILL "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  return 124
}
sync_once() {
  local json; json=$(kubectl get secrets --request-timeout="${REQTIMEOUT}s" -n "$NS" -l hoss.dev/operator=true -o json 2>/dev/null) || return 1
  LAST_OK=$SECONDS   # outage clock is stamped at the API read, not after (possibly slow) provisioning
  PASS_END=$((SECONDS + PASSBUDGET))
  local -A want=()
  local name uid gen
  WANTGEN=()
  while IFS=$'\t' read -r name uid gen; do
    ! reserved_name "$name" || { log "ignoring operator name that collides with an image account"; continue; }
    [[ $name =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ $uid =~ ^[0-9]+$ ]] && [ "$uid" -ge 20001 ] && [[ $gen =~ ^[A-Za-z0-9-]{8,64}$ ]] || { log "ignoring malformed operator entry"; continue; }
    want[$name]=$uid; WANTGEN[$name]=$gen
  done < <(jq -r '.items[] | [(.metadata.labels["hoss.dev/operator-name"]), (.data.uid // "" | @base64d | rtrimstr("\n")), (.metadata.uid // "")] | @tsv' <<<"$json")
  # Remove operators that are gone OR whose identity was recreated (different Secret uid / unix uid, e.g. remove+re-add between
  # two polls): delete keys first (blocks new sessions), then kill live ones, then the account. Done before anything is published.
  local n
  for n in "${!UIDS[@]}"; do
    if [ -z "${want[$n]:-}" ] || [ "${GEN[$n]:-}" != "${WANTGEN[$n]:-}" ] || [ "${UIDS[$n]}" != "${want[$n]}" ]; then
      # a new generation that keeps the old unix uid would inherit the old home/credential ownership: never publish it
      [ -z "${want[$n]:-}" ] || [ "${UIDS[$n]}" != "${want[$n]}" ] || REFUSE[$n]=${WANTGEN[$n]}
      revoke "$n" "${UIDS[$n]}"
    fi
  done
  # retry verification for names whose old processes survived earlier; they stay withheld until a scan finds none
  for n in "${!QUAR[@]}"; do
    if reap_uid "${QUAR[$n]}"; then unset "QUAR[$n]"; log "operator $n: old identity verified gone"; fi
  done
  # Fair kubeconfig scheduling under the pass budget: never-attempted operators first, then the least recently failed one.
  # Operators still in backoff are skipped without consuming budget, so blocked earlier operators cannot starve later ones.
  local order; order=$(for n in "${!want[@]}"; do printf '%s %s\n' "${KCFAIL[$n]:--1}" "$n"; done | sort -n -k1,1 -k2,2 | cut -d' ' -f2)
  for n in $order; do
    uid=${want[$n]}
    local item; item=$(jq -c --arg n "$n" '.items[] | select(.metadata.labels["hoss.dev/operator-name"]==$n)' <<<"$json")
    provision "$n" "$uid" "$item"
  done
  return 0
}
# Account files are rebuilt from the active set: a per-operator primary group (gid == uid) lets root-owned credential files be
# readable by exactly one operator, so this root process never needs to read/write inside operator-owned directories
# (it has no DAC_OVERRIDE/FOWNER) after the one-time creation below.
rebuild_accounts() {
  local n m=""
  { cat "$BASE"/passwd
    for n in "${!UIDS[@]}"; do echo "$n:x:${UIDS[$n]}:${UIDS[$n]}:operator $n:$DATA/home/$n.${UIDS[$n]}:/bin/bash"; done; } > "$RUN/etc/.passwd" && mv "$RUN/etc/.passwd" "$RUN/etc/passwd"
  { cat "$BASE"/shadow
    for n in "${!UIDS[@]}"; do echo "$n:*:19000:0:99999:7:::"; done; } > "$RUN/etc/.shadow" && mv "$RUN/etc/.shadow" "$RUN/etc/shadow"
  for n in "${!UIDS[@]}"; do m="${m:+$m,}$n"; done
  { grep -v '^hoss-operators:' "$BASE/group"
    for n in "${!UIDS[@]}"; do echo "$n:x:${UIDS[$n]}:"; done
    echo "hoss-operators:x:$GID:$m"; } > "$RUN/etc/.group" && mv "$RUN/etc/.group" "$RUN/etc/group"
  chmod 0644 "$RUN/etc/passwd" "$RUN/etc/group"; chmod 0600 "$RUN/etc/shadow"
}
# True if any process still has $1 as real/effective/saved/fs uid (reads /proc; no privilege needed).
uid_alive() {
  local f
  for f in /proc/[0-9]*/status; do
    awk -v u="$1" '/^Uid:/ { for (i = 2; i <= 5; i++) if ($i == u) found = 1 } END { exit !found }' "$f" 2>/dev/null && return 0
  done
  return 1
}
# Kill every process of a retired uid and VERIFY none is left. Not a single signal: kill, rescan, repeat until a scan finds nothing
# (bounded by KILLWAIT seconds). Returns 1 if survivors remain; the caller then withholds all replacement credentials.
reap_uid() {
  local i
  for ((i = 0; i < KILLWAIT * 10; i++)); do
    pkill -KILL -u "$1" 2>/dev/null || true
    uid_alive "$1" || return 0
    sleep 0.1
  done
  return 1
}
# Identity lifecycle (one transition, owned here): remove keys+creds+account -> kill+verify the old uid is gone -> only then can a
# replacement identity be published. A recreated operator always has a NEW unix uid (the host agent never reuses one), so even a
# survivor could neither read the new root:<newgid> credentials nor enter the new per-uid home. If survivors cannot be reaped within
# KILLWAIT the operator name is quarantined (QUAR): nothing is published for that name until a later pass verifies the uid is gone.
# Other operators are unaffected and the pass stays bounded.
revoke() {
  local n=$1 uid=$2
  rm -f "$RUN/keys/$n"; rm -rf "$RUN/creds/$n"
  unset "UIDS[$n]" "GEN[$n]" "KCDONE[$n]" "KCFAIL[$n]"
  rebuild_accounts
  if reap_uid "$uid"; then unset "QUAR[$n]"; log "operator $n revoked: keys removed, sessions killed and verified gone"
  else QUAR[$n]=$uid; log "operator $n revoked but old processes survive; replacement credentials withheld until they are gone"; fi
}
provision() {
  local n=$1 uid=$2 item=$3 tmp k
  [ -z "${QUAR[$n]:-}" ] || { log "operator $n quarantined: old identity still running, not publishing"; return 0; }
  [ "${REFUSE[$n]:-}" != "${WANTGEN[$n]:-}" ] || { log "operator $n refused: recreated identity reuses a retired uid"; return 0; }
  if [ -z "${UIDS[$n]:-}" ]; then UIDS[$n]=$uid; GEN[$n]=${WANTGEN[$n]:-}; rebuild_accounts; fi
  # credentials: root-owned dir/files, group = the operator's own gid, so only that operator (and root) can read them
  mkdir -p "$RUN/creds/$n"; chown "0:$uid" "$RUN/creds/$n"; chmod 0750 "$RUN/creds/$n"
  jq -r '.data.token // "" | @base64d' <<<"$item" > "$RUN/creds/$n/token.new"
  jq -r '.data["ca.crt"] // "" | @base64d' <<<"$item" > "$RUN/creds/$n/ca.crt.new"
  for k in token ca.crt; do
    if [ -s "$RUN/creds/$n/$k.new" ]; then chown "0:$uid" "$RUN/creds/$n/$k.new"; chmod 0440 "$RUN/creds/$n/$k.new"; mv "$RUN/creds/$n/$k.new" "$RUN/creds/$n/$k"; else rm -f "$RUN/creds/$n/$k.new"; fi
  done
  # authorized_keys: validated again here; restrict = no forwarding/agent/X11/user-rc; pty re-enabled for the shell.
  tmp=$RUN/keys/.$n.new; : > "$tmp"
  while IFS= read -r k; do
    [[ $k =~ $KEYRE ]] && printf 'restrict,pty %s\n' "$k" >> "$tmp"
  done < <(jq -r '.data.authorized_keys // "" | @base64d' <<<"$item")
  if [ -s "$tmp" ]; then chmod 0644 "$tmp"; mv "$tmp" "$RUN/keys/$n"; else rm -f "$tmp" "$RUN/keys/$n"; fi
  # Home persists on the data volume. Created and chowned exactly once; afterwards only the operator touches it.
  # The `hoss` kubeconfig entries are (re)written AS the operator (su: needs SETUID/SETGID only); other contexts
  # (e.g. fabric-<name> added by the registration story) are preserved.
  # Home is keyed by uid ($DATA/home/<name>.<uid>): a recreated identity (new uid) starts with an empty home; the old generation's
  # home stays on the volume owned by the retired uid, is never trusted/read/reused, and is purged by the admin (see JUMPBOX.md).
  if [ ! -d "$DATA/home/$n.$uid" ]; then mkdir -p "$DATA/home/$n.$uid"; chown "$uid:$uid" "$DATA/home/$n.$uid"; chmod 0700 "$DATA/home/$n.$uid"; fi
  # Done once per process lifetime (entries are static: they point at root-managed token/ca files refreshed in place),
  # with a hard deadline and process-group kill, after revocation was already applied in this sync pass.
  local left=$((PASS_END - SECONDS)) lim=$KCTIMEOUT
  [ "$left" -lt "$lim" ] && lim=$left
  if [ -z "${KCDONE[$n]:-}" ] && [ "$lim" -ge 1 ] && { [ -z "${KCFAIL[$n]:-}" ] || [ $((SECONDS - KCFAIL[$n])) -ge "$KCBACKOFF" ]; }; then
    if run_bounded "$lim" su -s /bin/bash "$n" -c '
      set -e; umask 077; mkdir -p "$HOME/.kube"; kc="$HOME/.kube/config"; d=/run/hoss/creds/'"$n"'
      kubectl config --kubeconfig "$kc" set-cluster hoss --server=https://kubernetes.default.svc:443 --certificate-authority="$d/ca.crt" >/dev/null
      kubectl config --kubeconfig "$kc" set users.hoss.tokenFile "$d/token" >/dev/null
      kubectl config --kubeconfig "$kc" set-context hoss --cluster=hoss --user=hoss >/dev/null
      [ -n "$(kubectl config --kubeconfig "$kc" current-context 2>/dev/null)" ] || kubectl config --kubeconfig "$kc" use-context hoss >/dev/null
      chmod 0600 "$kc"'; then KCDONE[$n]=1; unset "KCFAIL[$n]"; else KCFAIL[$n]=$SECONDS; log "could not update kubeconfig for $n (bounded ${lim}s; retry after ${KCBACKOFF}s)"; fi
  fi
}
revoke_all() { local n; for n in "${!UIDS[@]}"; do revoke "$n" "${UIDS[$n]}"; done; }

# Test hook: sourcing with HOSS_SOURCE_ONLY=1 defines the functions (sync_once, provision, revoke, ...) without starting anything.
if [ -n "${HOSS_SOURCE_ONLY:-}" ]; then return 0 2>/dev/null || exit 0; fi

setup
rebuild_accounts   # base accounts only (no operators yet) so sshd always has valid account files
# First sync before sshd starts: the endpoint stays closed until at least the API answered once.
until sync_once; do log "waiting for the Kubernetes API"; sleep 3; done
log "initial sync done: ${#UIDS[@]} operator(s)"
/usr/sbin/sshd -D -e -f /etc/hoss/sshd_config &
SSHD=$!
trap 'kill "$SSHD" 2>/dev/null; exit 0' TERM INT
while kill -0 "$SSHD" 2>/dev/null; do
  sleep "$POLL"
  # fail-closed deadline is wall-clock since the last successful API read (LAST_OK is stamped inside sync_once)
  sync_once || true
  fails=$((SECONDS - LAST_OK))
  if [ "$fails" -ge "$FAILCLOSED" ] && [ "${#UIDS[@]}" -gt 0 ]; then log "API unreachable for ${fails}s: failing closed"; revoke_all; fi
done
exit 1
