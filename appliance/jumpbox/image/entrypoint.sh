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

# Storage isolation (fail closed): operator-writable homes ($DATA/home) must be a DIFFERENT filesystem from the control state
# ($DATA: identities ledger, retired uids, host keys). The pod mounts a separate fixed-size, inode-limited volume there, so a full
# or inode-exhausted home can never stop control records from being written. No silent fallback to the shared state filesystem.
# HOSS_ALLOW_SHARED_HOME=1 exists only for unprivileged test fixtures and is never set by the manifests.
home_isolated() {
  [ "${HOSS_ALLOW_SHARED_HOME:-}" != 1 ] || return 0
  local dd hd
  [ -d "$DATA/home" ] || { log "storage isolation: $DATA/home is not mounted; refusing to start (no fallback to shared state)"; return 1; }
  dd=$(stat -c %d "$DATA") && hd=$(stat -c %d "$DATA/home") || { log "storage isolation: cannot stat state/home; refusing to start"; return 1; }
  [ "$dd" != "$hd" ] || { log "storage isolation: $DATA/home shares a filesystem with the control state; refusing to start"; return 1; }
}

setup() {
  local f
  home_isolated || exit 1
  # emptyDir/PVC roots are created 0777; sshd StrictModes refuses keys under a group/world-writable parent.
  chmod 0755 "$(dirname "$RUN")" "$DATA"
  mkdir -p "$RUN/etc" "$RUN/keys" "$RUN/creds" "$RUN/sshd" "$DATA/home" "$DATA/hostkeys"
  # creds is traverse-only; each <op> dir inside is root-owned, group = that operator's own gid, mode 0750
  chmod 0755 "$RUN" "$RUN/etc" "$RUN/keys" "$DATA/home"; chmod 0711 "$RUN/creds"; chmod 0700 "$DATA/hostkeys"
  for f in passwd group shadow; do cp "$BASE/$f" "$RUN/etc/$f"; done   # base accounts (ssh-keygen needs uid 0 to resolve)
  chmod 0644 "$RUN/etc/passwd" "$RUN/etc/group"; chmod 0600 "$RUN/etc/shadow"
  # emptyDir contents survive a container restart: drop every key/credential a previous container published, so only this
  # container's first successful sync can publish anything (fail closed if that is not possible).
  rm -rf -- "$RUN/keys/"* "$RUN/keys/".[!.]* "$RUN/creds/"* || { log "cannot clear stale keys/credentials; refusing to start"; exit 1; }
  # Validate durable identity state at startup; missing/corrupt/legacy state keeps the jumpbox from serving at all.
  ledger_init || exit 1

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
RETIRED=$DATA/retired-uids   # ledger of unix uids of withdrawn identities: a uid is never published again (never trust an old home)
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
    [[ $name =~ ^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$ ]] && [[ $uid =~ ^[0-9]+$ ]] && [ "$uid" -ge 20001 ] && [[ $gen =~ ^[A-Za-z0-9-]{8,64}$ ]] || { log "ignoring malformed operator entry"; continue; }
    want[$name]=$uid; WANTGEN[$name]=$gen
  done < <(jq -r '.items[] | [(.metadata.labels["hoss.dev/operator-name"]), (.data.uid // "" | @base64d | rtrimstr("\n")), (.metadata.uid // "")] | @tsv' <<<"$json")
  # Remove operators that are gone OR whose identity was recreated (different Secret uid / unix uid, e.g. remove+re-add between
  # two polls): delete keys first (blocks new sessions), then kill live ones, then the account. Done before anything is published.
  # Lifecycle boundary: ANY removal or identity replacement withdraws the affected identities' keys/credentials and then
  # terminates PID 1. Nothing for the new snapshot is published by this process (sync_once returns 70 immediately); the container's
  # PID namespace dies with PID 1, taking every old session/process with it, and only the restarted container publishes.
  local -a stale=()
  for n in "${!UIDS[@]}"; do
    if [ -z "${want[$n]:-}" ] || [ "${GEN[$n]:-}" != "${WANTGEN[$n]:-}" ] || [ "${UIDS[$n]}" != "${want[$n]}" ]; then stale+=("$n"); fi
  done
  if [ "${#stale[@]}" -gt 0 ]; then
    for n in "${stale[@]}"; do withdraw "$n" "${UIDS[$n]}"; done
    restart_boundary "identity removed or replaced (${stale[*]})"
    return 70
  fi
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
# Identity lifecycle. This script is the container's PID 1 (enforced at startup by require_private_pid_ns), so its exit destroys the
# container's PID namespace and the kernel SIGKILLs every process in it atomically: that is the only teardown relied on (no uid scans,
# no cgroup, no extra privilege). Order on removal / identity-generation replacement / API outage:
#   1. withdraw: remove keys + credentials + account entry, record the retired uid in the ledger (nothing new published)
#   2. restart_boundary: exit PID 1 non-zero; the pod restarts the container (new PID namespace)
#   3. the restarted container wipes stale keys/creds (emptyDir survives restarts), then publishes the current snapshot only
# Cost (accepted): all live SSH sessions drop on such an event; they reconnect only if still authorized after the restart.
# Same-generation credential refreshes never reach this path.
withdraw() {
  local n=$1 uid=$2 retire=${3:-retire}   # retire=keep (API outage): the identity itself is unchanged, only its publication stops
  rm -f "$RUN/keys/$n"; rm -rf "$RUN/creds/$n"
  # Retirement write failures are reported, not hidden. The identities ledger still records this uid/generation, so the restarted
  # container retires it (or refuses the name) before anything can be published again.
  if [ "$retire" = retire ]; then retire_uid "$uid" || log "ERROR: could not persist retirement of uid $uid (ledger association remains; fails closed on restart)"; fi
  unset "UIDS[$n]" "GEN[$n]" "KCDONE[$n]" "KCFAIL[$n]"
  rebuild_accounts
  log "operator $n withdrawn: keys and credentials removed"
}
# Tests override this; the default never returns. Callers must still stop (sync_once returns 70, the main loop exits) if it does.
restart_boundary() {
  log "$1: terminating PID 1 so the PID namespace and all sessions in it are torn down before anything is republished"
  trap - TERM INT
  exit 70
}
# Fail closed (and keep failing closed) unless PID 1 of a private PID namespace: with hostPID or shareProcessNamespace this process
# is not PID 1, exiting would not tear anything down, so the jumpbox must not serve at all.
require_private_pid_ns() {
  [ "$$" = 1 ] || { log "refusing to start: not PID 1 of a private PID namespace (hostPID/shareProcessNamespace?)"; exit 78; }
}
# Durable identity state on the data volume (root-owned, outside every operator home; operators cannot write $DATA/ itself):
#   $IDENT   "<name> <unix uid> <Secret generation>" for every identity ever published (written BEFORE anything is published)
#   $RETIRED unix uids that must never be published again
# A restarted container (or one started after downtime) compares the cluster snapshot with $IDENT, so a Secret recreated while the
# jumpbox was down (even with the same uid) is recognised as a new generation and never inherits the old uid/home.
# Missing/corrupt/unreadable/unwritable state => fail closed (nothing published); never "treat as unretired".
# Pre-ledger state (homes or a retired ledger but no $IDENT) is NOT trusted: refuse until the admin purges $DATA/home/* and
# $DATA/retired-uids (see JUMPBOX.md), because the old homes cannot be associated with a generation.
IDENT=$DATA/identities; IDENT_HDR='# hoss-jumpbox identities v1'; LEDGER_OK=""
declare -A DURABLE=()   # operator -> "uid gen" whose ledger association was confirmed flushed by a successful barrier in this process
ledger_bad() { log "identity state $1: refusing to publish any identity (fail closed)"; return 1; }
ledger_init() {
  [ -z "$LEDGER_OK" ] || return 0
  local rc out
  if [ -e "$IDENT" ] || [ -L "$IDENT" ]; then
    { [ -f "$IDENT" ] && [ ! -L "$IDENT" ] && [ -r "$IDENT" ]; } || { ledger_bad "ledger unreadable or not a regular file"; return 1; }
    [ "$(head -n 1 "$IDENT" 2>/dev/null)" = "$IDENT_HDR" ] || { ledger_bad "ledger header missing/corrupt"; return 1; }
    tail -n +2 "$IDENT" | grep -qvE '^[a-z]([a-z0-9-]{0,29}[a-z0-9])? [0-9]+ [A-Za-z0-9-]{8,64}$'; rc=$?
    [ "$rc" -eq 1 ] || { ledger_bad "ledger has a malformed line (or is unreadable)"; return 1; }
    out=$(tail -n +2 "$IDENT" | awk '{print "n" $1; print "u" $2}' | sort | uniq -d) || { ledger_bad "ledger unreadable"; return 1; }
    [ -z "$out" ] || { ledger_bad "ledger has duplicate names/uids"; return 1; }
    if [ -e "$RETIRED" ]; then
      { [ -f "$RETIRED" ] && [ ! -L "$RETIRED" ] && [ -r "$RETIRED" ]; } || { ledger_bad "retired-uid ledger unreadable"; return 1; }
      grep -qvE '^[0-9]+$' "$RETIRED"; rc=$?
      [ "$rc" -eq 1 ] || { ledger_bad "retired-uid ledger malformed"; return 1; }
    fi
  else
    if [ -d "$DATA/home" ]; then
      out=$(ls -A "$DATA/home") || { ledger_bad "cannot inspect homes"; return 1; }
      out=$(printf '%s\n' "$out" | grep -vx 'lost+found' || true)   # a freshly made ext4 home filesystem has lost+found
      # a host-mounted, still-empty per-operator home filesystem (distinct device, only lost+found) is not legacy state
      local e keep="" hdev; hdev=$(stat -c %d "$DATA/home") || { ledger_bad "cannot inspect homes"; return 1; }
      for e in $out; do
        if [ -d "$DATA/home/$e" ] && [ "$(stat -c %d "$DATA/home/$e")" != "$hdev" ]; then
          # enumeration failure (e.g. an operator-owned 0700 surviving slot we cannot read) is NOT emptiness: fail closed
          local fo; fo=$(find "$DATA/home/$e" -mindepth 1 -maxdepth 1 ! -name 'lost+found' 2>/dev/null); local frc=$?
          [ "$frc" -eq 0 ] || { ledger_bad "cannot inspect surviving home slot (inaccessible); refusing to initialise a new ledger over it"; return 1; }
          [ -z "$fo" ] && continue
        fi
        keep="$keep $e"
      done
      out=${keep# }
    else out=""; fi
    if [ -n "$out" ] || [ -e "$RETIRED" ]; then
      ledger_bad "found homes/retired uids from before the identity ledger existed and cannot associate them with a generation (purge per JUMPBOX.md)"; return 1
    fi
    { printf '%s\n' "$IDENT_HDR" > "$IDENT.new" && persist_replace "$IDENT.new" "$IDENT"; } || { rm -f "$IDENT.new"; ledger_bad "cannot initialise ledger"; return 1; }
  fi
  LEDGER_OK=1
}
# Durable atomic replace: flush the new file's data, rename, then flush again so the rename (directory metadata) is on disk too.
# Success is reported only after BOTH barriers; any failure is a failure of the caller's admission (fail closed).
persist_replace() { sync && mv -f "$1" "$2" && sync; }
ledger_put() {   # replace-or-add one association atomically; failure is reported to the caller
  { awk -v n="$1" '$1 != n' "$IDENT" > "$IDENT.new" && printf '%s %s %s\n' "$1" "$2" "$3" >> "$IDENT.new" && persist_replace "$IDENT.new" "$IDENT"; } \
    || { rm -f "$IDENT.new"; return 1; }
}
retire_uid() { printf '%s\n' "$1" >> "$RETIRED" && sync; }
# 0 = retired, 1 = not retired, 2 = state unreadable
retired_state() { [ -e "$RETIRED" ] || return 1; grep -qx "$1" "$RETIRED"; local rc=$?; [ "$rc" -le 1 ] && return "$rc"; return 2; }
# Decide whether identity (name, uid, generation) may be published; persists the association BEFORE returning success.
identity_admit() {
  local n=$1 uid=$2 gen=$3 rec ouid ogen rc=0
  ledger_init || return 1
  retired_state "$uid" || rc=$?
  case $rc in 0) log "operator $n refused: uid is retired (identity reuse)"; return 1;; 1) ;; *) ledger_bad "retired-uid ledger unreadable"; return 1;; esac
  awk -v n="$n" -v u="$uid" '$2 == u && $1 != n {f = 1} END {exit !f}' "$IDENT" && { log "operator $n refused: uid belongs to another identity"; return 1; }
  rec=$(awk -v n="$n" '$1 == n {print $2, $3}' "$IDENT") || { ledger_bad "ledger unreadable"; return 1; }
  if [ -n "$rec" ]; then
    read -r ouid ogen <<<"$rec"
    if [ "$ouid" = "$uid" ] && [ "$ogen" = "$gen" ]; then
      # Matching association: it may be visible only because an earlier persist_replace renamed it but failed its final barrier (or
      # it predates this process). Admit only after a successful barrier in THIS process, then latch that it is durable.
      if [ "${DURABLE[$n]:-}" != "$uid $gen" ]; then
        sync || { log "operator $n refused: identity association not confirmed durable (flush failed)"; return 1; }
        DURABLE[$n]="$uid $gen"
      fi
      return 0
    fi
    if [ "$ouid" = "$uid" ]; then log "operator $n refused: new generation arrived with the old uid (old home not trusted)"; return 1; fi
    retire_uid "$ouid" || { log "operator $n refused: cannot persist retirement of the previous uid"; return 1; }
  fi
  ledger_put "$n" "$uid" "$gen" || { log "operator $n refused: cannot persist identity association"; return 1; }
  DURABLE[$n]="$uid $gen"
}
# Per-operator quota isolation (fail closed): an identity's home must be its OWN fixed-size, inode-limited filesystem (mounted by the
# host, never created here) - a different device than the shared home parent and the control state. Otherwise nothing is published.
home_slot_ok() {
  { [ "${HOSS_ALLOW_SHARED_HOME:-}" != 1 ] && [ "${HOSS_ALLOW_SHARED_SLOTS:-}" != 1 ]; } || return 0   # fixtures only, never in manifests
  local h=$DATA/home/$1.$2 hd pd dd
  [ -d "$h" ] || { log "operator $1 refused: no dedicated home filesystem for it (host has not provisioned the slot)"; return 1; }
  hd=$(stat -c %d "$h") && pd=$(stat -c %d "$DATA/home") && dd=$(stat -c %d "$DATA") || return 1
  { [ "$hd" != "$pd" ] && [ "$hd" != "$dd" ]; } || { log "operator $1 refused: its home is not a dedicated filesystem (quota isolation)"; return 1; }
}
# Slot-root permissions (fail closed). The container has CHOWN but NOT FOWNER, so once the slot root belongs to the operator this
# process can no longer chmod it. Therefore the mode is forced to 0700 (and verified) while it is still root-owned, BEFORE ownership
# transfers and before any key/credential is published. A slot already owned by the operator with any other mode, or owned by
# someone else we cannot chmod, is refused (nothing published) rather than trusted.
home_mode_ok() {
  local h=$DATA/home/$1.$2 owner mode
  owner=$(stat -c %u "$h") && mode=$(stat -c %a "$h") || { log "operator $1 refused: cannot stat its home slot"; return 1; }
  if [ "$owner" != "$2" ]; then
    chmod 0700 "$h" 2>/dev/null; mode=$(stat -c %a "$h") || return 1
  fi
  [ "$mode" = 700 ] || { log "operator $1 refused: home slot root has unsafe mode $mode (must be 0700; cannot be repaired once operator-owned)"; return 1; }
}
home_handover() {   # after the mode is 0700 and the identity is admitted: hand the slot root to the operator once
  local h=$DATA/home/$1.$2
  if [ "$(stat -c %u "$h")" != "$2" ]; then
    chown "$2:$2" "$h" || { log "operator $1 refused: cannot hand over its home slot"; return 1; }
    [ "$(stat -c %a "$h")" = 700 ] || { log "operator $1 refused: home slot mode changed during handover"; return 1; }
  fi
}
# Per-identity process limit. RLIMIT_NPROC is enforced by the kernel against the number of processes owned by the REAL UID, so a
# hard limit inherited from sshd bounds each operator uid separately (and uid 0 - sshd/sync - separately again: reserved control
# capacity that no operator process can consume). Set as a HARD limit before sshd starts; operators cannot raise it (no
# CAP_SYS_RESOURCE). Aggregate per-identity memory/CPU cannot be enforced without cgroups (see JUMPBOX.md).
start_sshd_limited() {   # MUST be called in its own subshell: it execs sshd (so $! is sshd itself) and exits 1 if a limit cannot be set
  # soft first, then hard: lowering the hard limit below an inherited higher soft limit fails with EINVAL
  ulimit -S -u "${HOSS_OP_NPROC:-256}" && ulimit -H -u "${HOSS_OP_NPROC:-256}" \
    && ulimit -S -n "${HOSS_OP_NOFILE:-1024}" && ulimit -H -n "${HOSS_OP_NOFILE:-1024}" \
    && ulimit -S -c 0 && ulimit -H -c 0 || { log "cannot apply per-identity limits; refusing to start sshd"; exit 1; }
  exec /usr/sbin/sshd -D -e -f /etc/hoss/sshd_config
}
provision() {
  local n=$1 uid=$2 item=$3 tmp k
  home_slot_ok "$n" "$uid" || return 0   # nothing published for this operator until the host provides its bounded home
  # Production: the host-provided slot always exists here (home_slot_ok refused otherwise). Fixture mode only (shared device) may
  # lack it; it is then created AFTER admission, so a not-yet-admitted identity never leaves a home that ledger_init would read
  # as pre-ledger legacy state.
  local fixture_new=""
  if [ ! -d "$DATA/home/$n.$uid" ]; then fixture_new=1; else home_mode_ok "$n" "$uid" || return 0; fi   # mode check before admission
  if [ -z "${UIDS[$n]:-}" ]; then
    identity_admit "$n" "$uid" "${WANTGEN[$n]:-}" || return 0   # nothing published for this operator
    UIDS[$n]=$uid; GEN[$n]=${WANTGEN[$n]:-}; rebuild_accounts
  fi
  if [ -n "$fixture_new" ]; then mkdir -p "$DATA/home/$n.$uid" && home_mode_ok "$n" "$uid" || return 0; fi
  home_handover "$n" "$uid" || return 0   # still before any key/credential is published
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
  # The slot's filesystem root starts root-owned: hand it to the operator once (never recreated here; no mkdir on shared storage).
  # (mode 0700 + handover already done above, before publication)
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
fail_closed_restart() { local n; for n in "${!UIDS[@]}"; do withdraw "$n" "${UIDS[$n]}" keep; done; restart_boundary "$1"; }

# Test hook: sourcing with HOSS_SOURCE_ONLY=1 defines the functions (sync_once, provision, withdraw, ...) without starting anything.
if [ -n "${HOSS_SOURCE_ONLY:-}" ]; then return 0 2>/dev/null || exit 0; fi

require_private_pid_ns
# Shared /tmp is a quota bypass (outside every per-identity filesystem): operators get no write access to it. Their TMPDIR is
# ~/.tmp on their own bounded home filesystem (set by the sshd ForceCommand wrapper hoss-session). Fail closed if not possible.
chmod 0700 /tmp || { log "cannot restrict /tmp to root; refusing to start"; exit 1; }
setup
rebuild_accounts   # base accounts only (no operators yet) so sshd always has valid account files
# First sync before sshd starts: the endpoint stays closed until at least the API answered once.
until sync_once; do rc=$?; [ "$rc" -ne 70 ] || exit 70; log "waiting for the Kubernetes API"; sleep 3; done
log "initial sync done: ${#UIDS[@]} operator(s)"
( start_sshd_limited ) &
SSHD=$!
trap 'kill "$SSHD" 2>/dev/null; exit 0' TERM INT
while kill -0 "$SSHD" 2>/dev/null; do
  sleep "$POLL"
  # fail-closed deadline is wall-clock since the last successful API read (LAST_OK is stamped inside sync_once)
  sync_once; rc=$?
  [ "$rc" -ne 70 ] || exit 70    # teardown was requested: never continue to provision after it
  fails=$((SECONDS - LAST_OK))
  if [ "$fails" -ge "$FAILCLOSED" ] && [ "${#UIDS[@]}" -gt 0 ]; then
    log "API unreachable for ${fails}s: failing closed"; fail_closed_restart "API outage"; exit 70
  fi
done
exit 1
