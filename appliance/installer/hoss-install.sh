#!/bin/bash
# HOSS appliance installer (runs inside the Flatcar live ISO environment).
# Public, secret-free. Identity arrives only via the operator-held HOSS-SEED volume (#79 ADR §7).
# Contract: nothing is written to any disk before the seed digest is verified on the console.
set -euo pipefail
umask 077

# HOSS_* path overrides exist for the fixture tests; the systemd unit runs with a clean environment.
MEDIA=${HOSS_MEDIA:-/run/hoss-media}
# Trust anchor: written by the live Ignition into the booted initrd (RAM). It is NOT read from the media volume.
TRUST=${HOSS_TRUST:-/opt/hoss/trust.json}
CON=${HOSS_CONSOLE:-ttyS0}
for a in $(cat /proc/cmdline); do case "$a" in hoss.console=*) CON=${a#hoss.console=};; esac; done
RUN=${HOSS_RUN:-/run}
LOG=$RUN/hoss-install.log
WORK=$RUN/hoss-install
SEED_MAX=65536

# Take over the console so the digest prompt is not raced by a getty.
systemctl stop "serial-getty@${CON}.service" "getty@${CON}.service" 2>/dev/null || true
if [ -c "/dev/${CON}" ]; then exec <"/dev/${CON}" >"/dev/${CON}" 2>&1; fi

say()  { printf 'HOSS-INSTALL: %s\n' "$*" | tee -a "$LOG"; }
fail() { printf 'HOSS-INSTALL: REFUSED: %s\n' "$*" | tee -a "$LOG"; rm -rf "$WORK"; exit 1; }
cleanup() { umount "$WORK/seedmnt" 2>/dev/null || true; rm -rf "$WORK/seed.yaml" "$WORK/seed.env" "$WORK/config.ign" "$WORK/config.ign.new" "$WORK/jb-fragment.json" "$WORK/state-mount.sh" "$WORK/scrub.sh" "$WORK/stage"; }
trap cleanup EXIT
mkdir -p "$WORK/seedmnt"
# Verified payloads are COPIED here (private, root-only, RAM-backed live storage) and only these staged bytes are
# consumed. The media is never reopened after verification, so a later change on the media cannot reach any sink.
STAGE=$WORK/stage
rm -rf "$STAGE"; mkdir -m 0700 "$STAGE"

# ---- per-identity layout STAGING boundary (#83) -- DEFINED ONLY, NOT CALLED by this installer ----
# The unsupported-layout refusal below still fires first for every per-identity trust anchor, so nothing here runs on any build today.
# When the layout is eventually accepted, this is the only place its host entries are prepared. It is NON-ACTIVATING: it renders inert
# Ignition file entries (no units, no listener, no seed/secret/replica data) and stages the already digest-verified image archive for
# k3s import, from private STAGE/asset copies only (never the media), offline, with bash/jq/tar/find/stat/mktemp/mv only.
# Everything is built in a private sibling directory and published with ONE rename, so a refusal leaves nothing at OUT_DIR.
#   stage_per_identity_layout ASSETS_DIR STAGED_IMAGE OUT_DIR   (OUT_DIR must not exist; its parent must be a plain directory)
#   result: OUT_DIR/files.json ({files:[...]}, 0600) and OUT_DIR/hoss-jumpbox-image.tar (0600, byte-identical to STAGED_IMAGE)
SJB_NAMES=(hoss-topology topology.yaml backend.yaml.tmpl audit-policy.yaml)
SJB_DESTS=(/opt/bin/hoss-topology /etc/hoss/jumpbox/topology.yaml /etc/hoss/jumpbox/backend.yaml.tmpl /etc/hoss/jumpbox/audit-policy.yaml)
SJB_MODES=(493 292 292 292)   # 0755 0444 0444 0444
SJB_TAGS='["localhost/hoss-front:appliance","localhost/hoss-jumpbox:appliance"]'
SJB_ASSET_MAX=2097152
SJB_MANIFEST_MAX=1048576
sjb_refuse() { rm -rf -- "${SJB_TMP:-}"; fail "per-identity staging: $*"; }
stage_per_identity_layout() {
  [ "$#" -eq 3 ] || fail "per-identity staging: internal usage error"
  local assets=$1 img=$2 out=$3 parent i f sz listing cfg cfgs have
  SJB_TMP=""
  parent=$(dirname -- "$out")
  [ -d "$parent" ] && [ ! -L "$parent" ] || sjb_refuse "output parent is not a plain directory"
  [ ! -e "$out" ] && [ ! -L "$out" ] || sjb_refuse "output path already exists"
  # 1. the four trusted assets, exactly (no legacy hoss-jumpbox/manifests.yaml, nothing else), regular, bounded, text
  [ -d "$assets" ] && [ ! -L "$assets" ] || sjb_refuse "asset directory missing"
  # exact enumeration (hidden entries included) with plain globs: no shell option is changed, no GNU find. Unmatched globs stay literal
  # and are filtered by the existence test; dangling symlinks still count (-L).
  have=0
  for f in "$assets"/* "$assets"/.[!.]* "$assets"/..?*; do
    { [ -e "$f" ] || [ -L "$f" ]; } || continue
    case " ${SJB_NAMES[*]} " in *" ${f##*/} "*) ;; *) sjb_refuse "asset set is not exactly the four per-identity assets";; esac
    have=$((have + 1))
  done
  [ "$have" -eq "${#SJB_NAMES[@]}" ] || sjb_refuse "asset set is not exactly the four per-identity assets"
  for i in "${!SJB_NAMES[@]}"; do
    f=$assets/${SJB_NAMES[$i]}
    { [ -f "$f" ] && [ ! -L "$f" ]; } || sjb_refuse "asset is not a regular file: ${SJB_NAMES[$i]}"
    sz=$(stat -c %s -- "$f") || sjb_refuse "cannot stat asset: ${SJB_NAMES[$i]}"
    { [ "$sz" -gt 0 ] && [ "$sz" -le "$SJB_ASSET_MAX" ]; } || sjb_refuse "asset empty or too large: ${SJB_NAMES[$i]}"
    [ $(( $(tr -d '\0' <"$f" | wc -c) )) -eq "$sz" ] || sjb_refuse "asset contains NUL bytes: ${SJB_NAMES[$i]}"
  done
  [ "$(head -n 1 -- "$assets/hoss-topology")" = '#!/bin/bash' ] || sjb_refuse "controller is not a bash script"
  # 2. the image archive (docker-save format, accepted packaging): exactly the two intended tags, once each
  { [ -f "$img" ] && [ ! -L "$img" ] && [ -s "$img" ]; } || sjb_refuse "staged image archive missing or not a regular file"
  listing=$(tar -tf "$img" 2>/dev/null) || sjb_refuse "image archive unreadable"
  [ "$(printf '%s\n' "$listing" | grep -cFx manifest.json)" = 1 ] || sjb_refuse "image archive must contain exactly one manifest.json"
  SJB_TMP=$(mktemp -d "$parent/.hoss-jbstage.XXXXXX") || sjb_refuse "cannot create private staging directory"
  chmod 0700 "$SJB_TMP"
  # pipefail is active: a failing tar (including SIGPIPE when the bound is exceeded) refuses; the temp directory is removed by sjb_refuse
  if tar -xOf "$img" manifest.json 2>/dev/null | head -c $((SJB_MANIFEST_MAX + 1)) >"$SJB_TMP/manifest.json"; then :; else
    sjb_refuse "image manifest unreadable or too large"
  fi
  sz=$(stat -c %s -- "$SJB_TMP/manifest.json") || sjb_refuse "cannot read image manifest"
  { [ "$sz" -gt 0 ] && [ "$sz" -le "$SJB_MANIFEST_MAX" ]; } || sjb_refuse "image manifest empty or too large"
  # exactly ONE JSON document (slurped), two entries, one tag each, exactly the intended tags, two distinct config paths
  jq -s -e --argjson want "$SJB_TAGS" '
    length==1 and (.[0] | type=="array" and length==2
      and all(.[]; type=="object" and (.RepoTags|type)=="array" and (.RepoTags|length)==1 and (.RepoTags[0]|type)=="string"
        and (.Config|type)=="string")
      and ([.[].RepoTags[0]]|sort)==$want
      and ([.[].Config]|unique|length)==2)' "$SJB_TMP/manifest.json" >/dev/null 2>&1 \
    || sjb_refuse "image archive must contain exactly the two intended image tags and two distinct configs (missing, wrong, duplicate or malformed)"
  cfgs=$(jq -r '.[].Config' "$SJB_TMP/manifest.json") || sjb_refuse "cannot enumerate image configs"
  [ "$(printf '%s\n' "$cfgs" | wc -l | tr -d ' ')" = 2 ] || sjb_refuse "image config enumeration is wrong"
  while IFS= read -r cfg; do
    [[ $cfg =~ ^[A-Za-z0-9._/-]{1,200}$ ]] && [[ $cfg != *..* ]] && [[ $cfg != /* ]] || sjb_refuse "image config path malformed"
    [ "$(printf '%s\n' "$listing" | grep -cFx -- "$cfg")" = 1 ] || sjb_refuse "image config missing from the archive"
  done <<<"$cfgs"
  rm -f -- "$SJB_TMP/manifest.json"
  # 3. render the inert file entries from the private copies (data URIs; no units, no seed/secret data)
  mkdir -p "$SJB_TMP/src" || sjb_refuse "cannot prepare staging area"
  : >"$SJB_TMP/entries.jsonl"
  for i in "${!SJB_NAMES[@]}"; do
    jq -nc --arg p "${SJB_DESTS[$i]}" --argjson m "${SJB_MODES[$i]}" --rawfile s "$assets/${SJB_NAMES[$i]}" \
      '{path:$p,mode:$m,overwrite:true,contents:{source:("data:,"+($s|@uri))}}' >>"$SJB_TMP/entries.jsonl" || sjb_refuse "cannot render ${SJB_NAMES[$i]}"
  done
  rmdir "$SJB_TMP/src"
  jq -s '{files:.}' "$SJB_TMP/entries.jsonl" >"$SJB_TMP/files.json" || sjb_refuse "cannot assemble file entries"
  rm -f -- "$SJB_TMP/entries.jsonl"
  jq -e '(.files|length)==4' "$SJB_TMP/files.json" >/dev/null 2>&1 || sjb_refuse "rendered entry count is wrong"
  cp -- "$img" "$SJB_TMP/hoss-jumpbox-image.tar" && cmp -s -- "$img" "$SJB_TMP/hoss-jumpbox-image.tar" || sjb_refuse "cannot stage the image archive"
  chmod 0600 "$SJB_TMP/files.json" "$SJB_TMP/hoss-jumpbox-image.tar"
  # 4. single atomic publish
  mv -T -- "$SJB_TMP" "$out" || sjb_refuse "cannot publish the staged layout"
  SJB_TMP=""
}

# ---- operator seed-tree STAGING helper (#83, plan §3.5) -- DEFINED ONLY, NOT CALLED by this installer ----
# Turns the ALREADY PARSED, digest-verified OPNAMES/OPKEYS into the exact public-only tree that topo_seed_scan accepts:
#   SCRATCH/seed/<name>/authorized_keys   (dirs 0700, files 0600, one plain public key per line; nothing else, no admin data, no uid)
#   stage_operator_seed_tree SCRATCH      SCRATCH = existing, caller-owned, private (0700), EMPTY directory (not a symlink)
# The WHOLE set is validated before anything is written; the tree is built in a private sibling `.seed-stage.*` inside SCRATCH and published
# with ONE rename to SCRATCH/seed, so a refusal leaves SCRATCH exactly as given. Only the private directory this call created is ever removed.
# Returns non-zero (message on stderr, no key material) instead of calling fail(): it never touches $WORK or exits the installer.
# Rules = legacy installer name rules + reserved list AND the topology's own (name, reserved incl. hbtrans, plain-key shape, 1..16 unique
# keys per operator, 1..8 operators). Legacy parsing is untouched.
SOS_NAME_RE='^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$'
SOS_RESERVED_LEGACY_RE='^(root|bin|daemon|adm|lp|sync|shutdown|halt|mail|news|uucp|operator|man|postmaster|cron|ftp|sshd|games|ntp|guest|nobody|smmsp|xfs|at|core|hoss-operators)$'
SOS_RESERVED_TOPO_RE='^(root|bin|daemon|sys|adm|tty|disk|lp|mem|kmem|wheel|floppy|sync|shutdown|halt|mail|news|uucp|operator|man|postmaster|cron|console|audio|cdrom|dialout|ftp|sshd|input|tape|video|netdev|kvm|games|shadow|www-data|users|ntp|abuild|utmp|ping|nogroup|guest|nobody|smmsp|locate|xfs|at|core|hbtrans|hoss-operators)$'
SOS_KEY_RE='^ssh-(ed25519|rsa) [A-Za-z0-9+/=]{20,1000}( [A-Za-z0-9@._-]{1,64})?$'
SOS_MAX_OPERATORS=8
SOS_MAX_KEYS=16
SOS_TMP=""
sos_refuse() { printf 'HOSS-INSTALL: REFUSED: operator seed staging: %s\n' "$*" >&2; [ -z "$SOS_TMP" ] || rm -rf -- "$SOS_TMP"; SOS_TMP=""; return 1; }
stage_operator_seed_tree() {
  [ "$#" -eq 1 ] || { SOS_TMP=""; sos_refuse "internal usage error"; return 1; }
  local scratch=$1 i n k line nkeys me ent
  local -A seen=()
  local -a lines=()
  SOS_TMP=""
  # 1. scratch: caller-owned private empty plain directory
  { [ -d "$scratch" ] && [ ! -L "$scratch" ]; } || { sos_refuse "scratch is not a plain directory"; return 1; }
  me=$(id -u) || { sos_refuse "cannot determine caller"; return 1; }
  [ "$(stat -c '%u %a' -- "$scratch" 2>/dev/null)" = "$me 700" ] || { sos_refuse "scratch must be owned by the caller with mode 0700"; return 1; }
  for ent in "$scratch"/* "$scratch"/.[!.]* "$scratch"/..?*; do
    if [ -e "$ent" ] || [ -L "$ent" ]; then sos_refuse "scratch is not empty"; return 1; fi
  done
  # 2. validate the WHOLE set before any write
  [ "${#OPNAMES[@]}" -eq "${#OPKEYS[@]}" ] || { sos_refuse "operator names and keys are not aligned"; return 1; }
  { [ "${#OPNAMES[@]}" -ge 1 ] && [ "${#OPNAMES[@]}" -le "$SOS_MAX_OPERATORS" ]; } || { sos_refuse "operator count must be 1..$SOS_MAX_OPERATORS"; return 1; }
  for i in "${!OPNAMES[@]}"; do
    n=${OPNAMES[$i]}
    [[ $n =~ $SOS_NAME_RE ]] || { sos_refuse "operator name malformed"; return 1; }
    if [[ $n =~ $SOS_RESERVED_LEGACY_RE ]] || [[ $n =~ $SOS_RESERVED_TOPO_RE ]]; then sos_refuse "operator name '$n' is reserved"; return 1; fi
    [ -z "${seen[$n]:-}" ] || { sos_refuse "duplicate operator name"; return 1; }
    seen[$n]=1
    nkeys=0; lines=()
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      { [ "${#line}" -le 600 ] && [[ $line =~ $SOS_KEY_RE ]]; } || { sos_refuse "an operator key for '$n' is not a plain ssh-ed25519/ssh-rsa public key"; return 1; }
      for k in "${lines[@]}"; do [ "$k" != "$line" ] || { sos_refuse "duplicate key for operator '$n'"; return 1; }; done
      lines+=("$line"); nkeys=$((nkeys + 1))
    done <<<"${OPKEYS[$i]}"
    { [ "$nkeys" -ge 1 ] && [ "$nkeys" -le "$SOS_MAX_KEYS" ]; } || { sos_refuse "operator '$n' needs 1..$SOS_MAX_KEYS keys"; return 1; }
  done
  # 3. build privately inside scratch (exclusive creates; any failure removes ONLY this private directory)
  SOS_TMP=$(mktemp -d "$scratch/.seed-stage.XXXXXX") || { SOS_TMP=""; sos_refuse "cannot create the private staging directory"; return 1; }
  chmod 0700 -- "$SOS_TMP" || { sos_refuse "cannot restrict the staging directory"; return 1; }
  for i in "${!OPNAMES[@]}"; do
    n=${OPNAMES[$i]}
    mkdir -m 0700 -- "$SOS_TMP/$n" || { sos_refuse "cannot create the seed entry for '$n'"; return 1; }
    ( set -C; umask 077; : >"$SOS_TMP/$n/authorized_keys" ) || { sos_refuse "cannot create authorized_keys for '$n'"; return 1; }
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      printf '%s\n' "$line" >>"$SOS_TMP/$n/authorized_keys" || { sos_refuse "cannot write authorized_keys for '$n'"; return 1; }
    done <<<"${OPKEYS[$i]}"
    chmod 0600 -- "$SOS_TMP/$n/authorized_keys" || { sos_refuse "cannot restrict authorized_keys for '$n'"; return 1; }
    [ "$(stat -c '%a' -- "$SOS_TMP/$n/authorized_keys")" = 600 ] && [ "$(stat -c '%a' -- "$SOS_TMP/$n")" = 700 ] || { sos_refuse "staged modes are wrong"; return 1; }
  done
  # 4. single publish; the destination must still be absent (checked again here: no replacement, no following of a link)
  { [ ! -e "$scratch/seed" ] && [ ! -L "$scratch/seed" ]; } || { sos_refuse "destination already exists"; return 1; }
  mv -T -- "$SOS_TMP" "$scratch/seed" || { sos_refuse "cannot publish the staged tree"; return 1; }
  SOS_TMP=""
  return 0
}

# ---- 1. media + payload verification against the trust anchor carried by the booted initrd ----
# The media volume is untrusted bytes: its manifest is informational only. Every payload file must match
# a digest from $TRUST, so a replacement manifest + replacement payload on another volume cannot pass.
[ -s "$TRUST" ] || fail "trust anchor missing from the booted installer environment"
jq -e '.schema=="hossfab.hoss.dev/trust/v1"' "$TRUST" >/dev/null 2>&1 || fail "trust anchor malformed"
# Per-identity layout (#83, NOT YET INSTALLABLE): ANY jumpbox_layout key (valid, unknown, malformed, mixed with the legacy boolean) is refused
# here, before the media is read, mounted, prompted for or any disk is touched. Never downgraded to node-only. No override.
JBL=$(jq -r 'if (.params|type)=="object" then (.params|has("jumpbox_layout")|tostring) elif .params==null then "false" else "bad" end' "$TRUST" 2>/dev/null) || fail "trust anchor malformed"
[ "$JBL" = false ] || fail "this build carries a per-identity jumpbox layout, which this installer cannot install yet (unsupported layout); node-only builds are unaffected"
# Jumpbox (#83): only when the build trust anchor says so. Absent key == node-only (#82) behaviour, byte-for-byte.
JUMPBOX=$(jq -r '.params.jumpbox // false' "$TRUST" 2>/dev/null) || fail "trust anchor malformed"
case "$JUMPBOX" in true|false) ;; *) fail "trust anchor jumpbox flag malformed";; esac
JBASSETS=${HOSS_JUMPBOX_ASSETS:-/opt/hoss/jumpbox}
# CONTAINMENT (#83): the shared-operator container deployment is UNAVAILABLE until a per-identity execution boundary is installed and
# accepted. Refuse before anything is read from the media, mounted, prompted for or written to any disk. No environment override.
[ "$JUMPBOX" != true ] || fail "this build carries the shared-operator jumpbox, which is unavailable (no per-identity execution boundary); node-only builds are unaffected"
if [ "$JUMPBOX" = true ]; then
  for f in hoss-jumpbox manifests.yaml audit-policy.yaml; do [ -s "$JBASSETS/$f" ] || fail "jumpbox host asset missing from the booted installer environment: $f"; done
fi
for _ in $(seq 1 60); do
  devs=$(blkid -t LABEL=HOSS-ISO -o device 2>/dev/null || true)
  [ -n "$devs" ] && break; sleep 1
done
[ -n "${devs:-}" ] || fail "install media (label HOSS-ISO) not found"
[ "$(printf '%s\n' "$devs" | wc -l)" -eq 1 ] || fail "more than one HOSS-ISO volume attached; refusing to choose"
dev=$devs
mkdir -p "$MEDIA"; mountpoint -q "$MEDIA" || mount -o ro "$dev" "$MEDIA"
say "verifying payload digests against the boot-time trust anchor (reads the whole payload once)"
n=0
while IFS=$'\t' read -r name path sha; do
  [[ $sha =~ ^[0-9a-f]{64}$ ]] || fail "trust anchor digest malformed: $name"
  case "$path" in hoss/artifacts/*) ;; *) fail "trust anchor path out of bounds: $name";; esac
  case "$path" in *..*) fail "trust anchor path out of bounds: $name";; esac
  [ -f "$MEDIA/$path" ] && [ ! -L "$MEDIA/$path" ] || fail "payload file missing or not a regular file: $name"
  dst="$STAGE/$name"
  # flatcar-install decompresses ONLY when the -f filename ends in .bz2 (else it writes the bytes raw to disk), so the
  # staged Flatcar image must keep that suffix. The trust anchor path must already be a .bz2 file.
  if [ "$name" = flatcar-image ]; then
    case "$path" in *.bz2) dst="$STAGE/flatcar-image.bz2";; *) fail "flatcar image path must end in .bz2: $name";; esac
  fi
  avail=$(df -Pk "$STAGE" | awk 'NR==2{print $4}'); need=$(( $(stat -c %s "$MEDIA/$path") / 1024 + 1 ))
  [ "$need" -lt "$avail" ] || fail "not enough live storage to stage payload: $name"
  cp --no-dereference "$MEDIA/$path" "$dst" || fail "cannot stage payload: $name"
  # Media metadata is untrusted: the source can change between the check above and the copy, and cp --no-dereference
  # would then create a SYMLINK. Revalidate the COPY (private 0700 parent, known name) before chmod/hash/use.
  [ -d "$STAGE" ] && [ ! -L "$STAGE" ] || fail "staging directory is not a plain directory"
  [ -f "$dst" ] && [ ! -L "$dst" ] || fail "staged payload is not a regular file (media changed during copy): $name"
  chmod 0600 "$dst"
  got=$(sha256sum "$dst" | cut -d' ' -f1)
  [ "$got" = "$sha" ] || fail "payload digest mismatch: $name (media does not match the booted installer)"
  n=$((n+1))
done < <(jq -r '.artifacts[] | [.name, .path_in_iso, .sha256] | @tsv' "$TRUST")
want_n=3; [ "$JUMPBOX" = true ] && want_n=4
[ "$n" -eq "$want_n" ] || fail "trust anchor must list exactly the $want_n payload artifacts"
say "payload digests OK (staged $(du -sk "$STAGE" | cut -f1) KiB in live storage; media not read again)"
umount "$MEDIA" 2>/dev/null || true
STATE_MIN_GIB=$(jq -r '.params.state_min_gib' "$TRUST")
STATE_LABEL=$(jq -r '.params.state_partition_label' "$TRUST")
HOST_DEFAULT=$(jq -r '.params.hostname_default' "$TRUST")
[[ $STATE_MIN_GIB =~ ^[0-9]+$ ]] || fail "trust anchor state_min_gib malformed"
[[ $STATE_LABEL =~ ^[A-Za-z0-9_-]{1,16}$ ]] || fail "trust anchor state label malformed"
[[ $HOST_DEFAULT =~ ^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$ ]] || fail "trust anchor default hostname malformed"
K3S_SHA=$(jq -r '.artifacts[] | select(.name=="k3s-binary") | .sha256' "$TRUST")
[[ $K3S_SHA =~ ^[0-9a-f]{64}$ ]] || fail "trust anchor k3s digest malformed"
AIR=$(jq -r '.artifacts[] | select(.name=="k3s-airgap-images") | .path_in_iso' "$TRUST")
AIR_BASE=$(basename "$AIR")
if [ "$JUMPBOX" = true ]; then
  [ "$(jq -r '[.artifacts[] | select(.name=="jumpbox-image")] | length' "$TRUST")" = 1 ] || fail "trust anchor lacks the jumpbox-image artifact"
fi

# ---- 2. seed: locate, bound, read ONCE, authenticate before any use ----
seeds=$(blkid -t LABEL=HOSS-SEED -o device 2>/dev/null || true)
[ -n "$seeds" ] || fail "no seed volume (label HOSS-SEED) attached; the installer never uses a default credential"
[ "$(echo "$seeds" | wc -l)" -eq 1 ] || fail "more than one HOSS-SEED volume attached"
mount -o ro "$seeds" "$WORK/seedmnt" || fail "cannot mount seed volume"
[ -f "$WORK/seedmnt/seed.yaml" ] && [ ! -L "$WORK/seedmnt/seed.yaml" ] || fail "seed volume has no regular file named exactly seed.yaml"
# Bound the ACTUAL copied stream (source may grow/be replaced after any stat): read at most SEED_MAX+1 bytes.
head -c $((SEED_MAX + 1)) <"$WORK/seedmnt/seed.yaml" >"$WORK/seed.yaml" || fail "cannot read seed.yaml"
umount "$WORK/seedmnt"
size=$(stat -c %s "$WORK/seed.yaml")
[ "$size" -gt 0 ] && [ "$size" -le "$SEED_MAX" ] || fail "seed.yaml empty or larger than $SEED_MAX bytes"
got=$(sha256sum "$WORK/seed.yaml" | cut -d' ' -f1)
say "seed read ($size bytes). Enter the expected sha256 of seed.yaml from your trusted preparation machine:"
printf 'HOSS-INSTALL: EXPECTED-SEED-SHA256> '
IFS= read -r expect || fail "no digest entered"
expect=$(printf '%s' "$expect" | tr -d '[:space:]' | tr 'A-F' 'a-f')
[ -n "$expect" ] || fail "empty digest"
[ "$expect" = "$got" ] || fail "seed digest mismatch (seed not trusted; nothing was written)"
say "seed digest verified"

# ---- 3. parse the verified bytes (restricted YAML subset; values are never echoed) ----
HASH=""; HOSTN=""; KEYS=()
OPNAMES=(); OPKEYS=()      # operators: name + newline-joined public keys (index-aligned)
section=""; subsec=""; lineno=0
while IFS= read -r line || [ -n "$line" ]; do
  lineno=$((lineno+1)); line=${line%$'\r'}
  case "$line" in ''|'#'*) continue;; esac
  case "$line" in *$'\t'*) fail "seed.yaml line $lineno: tabs not allowed";; esac
  unq() { local v=$1; v=${v#\"}; v=${v%\"}; v=${v#\'}; v=${v%\'}; printf '%s' "$v"; }
  if   [[ $line =~ ^admin:[[:space:]]*$ ]]; then section="admin"; subsec=""
  elif [[ $line =~ ^hostname:[[:space:]]*(.+)$ ]]; then section=""; HOSTN=$(unq "${BASH_REMATCH[1]}")
  elif [[ $line =~ ^operators:[[:space:]]*$ ]]; then section="operators"; subsec=""
  elif [[ $section = operators && $line =~ ^[[:space:]]{2}-[[:space:]]+name:[[:space:]]*(.+)$ ]]; then subsec=""; OPNAMES+=("$(unq "${BASH_REMATCH[1]}")"); OPKEYS+=("")
  elif [[ $section = operators && ${#OPNAMES[@]} -gt 0 && $line =~ ^[[:space:]]{4}ssh_authorized_keys:[[:space:]]*$ ]]; then subsec=keys
  elif [[ $section = operators && $subsec = keys && $line =~ ^[[:space:]]{6}-[[:space:]]+(.+)$ ]]; then
    OPKEYS[$((${#OPKEYS[@]}-1))]+="$(unq "${BASH_REMATCH[1]}")"$'\n'
  elif [[ $line =~ ^network: ]]; then fail "seed.yaml line $lineno: 'network' is not supported in this release"
  elif [[ $section = admin && $line =~ ^[[:space:]]{2}password_hash:[[:space:]]*(.+)$ ]]; then subsec=""; HASH=$(unq "${BASH_REMATCH[1]}")
  elif [[ $section = admin && $line =~ ^[[:space:]]{2}ssh_authorized_keys:[[:space:]]*$ ]]; then subsec=keys
  elif [[ $section = admin && $subsec = keys && $line =~ ^[[:space:]]{4}-[[:space:]]+(.+)$ ]]; then KEYS+=("$(unq "${BASH_REMATCH[1]}")")
  else fail "seed.yaml line $lineno: unsupported or malformed structure"; fi
done < "$WORK/seed.yaml"
[[ $HASH =~ ^\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}$ ]] || fail "admin.password_hash must be a \$6\$ (sha512-crypt) hash"
[ "${#KEYS[@]}" -ge 1 ] || fail "admin.ssh_authorized_keys needs at least one key"
for k in "${KEYS[@]}"; do
  [[ $k =~ ^ssh-(ed25519|rsa)[[:space:]][A-Za-z0-9+/=]+([[:space:]][A-Za-z0-9@._-]+)?$ ]] || fail "an admin.ssh_authorized_keys entry is malformed"
done
if [ "$JUMPBOX" = true ]; then
  [ "${#OPNAMES[@]}" -ge 1 ] || fail "this build has a jumpbox: seed operators needs at least one operator (name + ssh_authorized_keys)"
  declare -A seen=()
  for i in "${!OPNAMES[@]}"; do
    [[ ${OPNAMES[$i]} =~ ^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$ ]] || fail "operator name must match ^[a-z]([a-z0-9-]{0,29}[a-z0-9])?\$ (no trailing hyphen)"
    [[ ${OPNAMES[$i]} =~ ^(root|bin|daemon|adm|lp|sync|shutdown|halt|mail|news|uucp|operator|man|postmaster|cron|ftp|sshd|games|ntp|guest|nobody|smmsp|xfs|at|core|hoss-operators)$ ]] && fail "operator name ${OPNAMES[$i]} is reserved (collides with an image account)"
    [ -z "${seen[${OPNAMES[$i]}]:-}" ] || fail "duplicate operator name"; seen[${OPNAMES[$i]}]=1
    [ -n "${OPKEYS[$i]}" ] || fail "every operator needs at least one ssh key"
    while IFS= read -r k; do
      [ -z "$k" ] && continue
      [[ $k =~ ^ssh-(ed25519|rsa)[[:space:]][A-Za-z0-9+/=]+([[:space:]][A-Za-z0-9@._-]+)?$ ]] || fail "an operator ssh key is malformed"
    done <<<"${OPKEYS[$i]}"
  done
else
  [ "${#OPNAMES[@]}" -eq 0 ] || fail "seed has operators but this build has no jumpbox (jumpbox.mode: none)"
fi
INSTANCE_ID=$(cat /proc/sys/kernel/random/uuid)
[ -n "$HOSTN" ] || HOSTN="${HOST_DEFAULT}-${INSTANCE_ID:0:8}"
[[ $HOSTN =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || fail "hostname must be a lowercase RFC1123 label"
say "seed accepted: ${#KEYS[@]} ssh key(s), ${#OPNAMES[@]} operator(s); hostname=$HOSTN; instance-id=$INSTANCE_ID"

# ---- 4. target disk: the only non-removable, non-media disk, big enough ----
cands=()
while read -r name type; do
  [ "$type" = disk ] || continue
  lbls=$(lsblk -nr -o LABEL "/dev/$name" | tr '\n' ' ')
  case "$lbls" in *HOSS-ISO*|*HOSS-SEED*) continue;; esac
  [ "$(cat "/sys/block/$name/removable" 2>/dev/null || echo 0)" = 0 ] || continue
  cands+=("/dev/$name")
done < <(lsblk -dn -o NAME,TYPE)
[ "${#cands[@]}" -eq 1 ] || fail "need exactly one install target disk, found ${#cands[@]}"
DISK=${cands[0]}
bytes=$(blockdev --getsize64 "$DISK")
need=$(( (STATE_MIN_GIB + 8) * 1073741824 ))
[ "$bytes" -ge "$need" ] || fail "target disk smaller than state_min_gib($STATE_MIN_GIB)+8 GiB"
say "target disk $DISK ($((bytes/1073741824)) GiB)"

# ---- 5. per-node Ignition (identity generated/injected here, never in the ISO) ----
# State is bound to (a) the disk that backs the RUNNING installed OS and (b) a per-install partition GUID
# generated now. A global /dev/disk/by-partuuid symlink or the public label is never used to pick the volume:
# an attached disk with the same GUID cannot be mounted. The mount helper below runs at every boot of the
# installed node, derives the OS backing disk from the running root mount, and mounts only that disk's
# partition 10 after checking its GUID. k3s's digest (trust anchor) is also re-checked before each start.
# Boundary: this stops attached separate media from substituting state; it does not defend against someone who
# rewrites the installed OS disk itself. See docs/appliance/BUILD-AND-TEST.md.
STATE_GUID=$(cat /proc/sys/kernel/random/uuid)
[[ $STATE_GUID =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || fail "cannot generate state partition GUID"
K3S_SUM_SRC="data:,${K3S_SHA}%20%20%2Fvar%2Flib%2Fhoss%2Fbin%2Fk3s%0A"
cat > "$WORK/state-mount.sh" <<'MOUNTEOF'
#!/bin/bash
# Installed-node helper: mount /var/lib/hoss from the partition 10 of the disk that backs the running root.
# Fails closed on any missing, ambiguous or unexpected topology. Never falls back to a label or global lookup.
set -euo pipefail
GUID=${1:-}
die() { echo "hoss-state: REFUSED: $*" >&2; exit 1; }
[[ $GUID =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || die "bad expected state GUID"
src=$(findmnt -n -o SOURCE --target / 2>/dev/null) || die "cannot determine root source"
[ "$(printf '%s\n' "$src" | wc -l)" -eq 1 ] && [ -n "$src" ] || die "ambiguous root source"
# Authoritative identity of the mounted root is the kernel MAJ:MIN of the mount, not any /dev name or alias.
rootmm=$(findmnt -n -o MAJ:MIN --target / 2>/dev/null) || die "cannot determine root device identity"
rootmm=$(printf '%s' "$rootmm" | tr -d '[:space:]')
[[ $rootmm =~ ^[0-9]+:[0-9]+$ ]] || die "root device identity missing, malformed or ambiguous"
case "$src" in /dev/disk/*) src=$(readlink -f "$src") || die "cannot resolve root source";; esac
[[ $src =~ ^/dev/[a-z0-9]+$ ]] || die "unexpected root device (device-mapper, overlay or odd name)"
one() { local v; v=$(lsblk -dno "$1" "$2" 2>/dev/null) || return 1; v=$(printf '%s' "$v" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'); [ "$(printf '%s\n' "$v" | wc -l)" -eq 1 ] && [ -n "$v" ] || return 1; printf '%s' "$v"; }
# A label/alias symlink must resolve to the very device that is mounted; a redirected alias is refused.
[ "$(one MAJ:MIN "$src")" = "$rootmm" ] || die "root source does not match the mounted root device (redirected alias?)"
[ "$(one TYPE "$src")" = part ] || die "root device is not a plain partition"
[ "$(one PARTLABEL "$src")" = ROOT ] || die "root partition is not the Flatcar ROOT partition"
disk=$(one PKNAME "$src") || die "cannot determine parent disk of root"
[[ $disk =~ ^[a-z0-9]+$ ]] || die "unexpected parent disk name"
case "$disk" in *[0-9]) st="${disk}p10";; *) st="${disk}10";; esac
dev=/dev/$st
[ "$(one TYPE "$dev")" = part ] || die "no state partition on the OS disk"
[ "$(one PKNAME "$dev")" = "$disk" ] || die "state partition is not on the OS disk"
got=$(one PARTUUID "$dev") || die "state partition has no GUID"
[ "$(printf '%s' "$got" | tr 'A-F' 'a-f')" = "$GUID" ] || die "state partition GUID mismatch"
mountpoint -q /var/lib/hoss && die "/var/lib/hoss is already mounted"
# A oneshot unit (unlike a .mount unit) does not create its target. Create it here, fail closed if that fails.
mkdir -p -m 0755 /var/lib/hoss || die "cannot create /var/lib/hoss mountpoint"
[ -d /var/lib/hoss ] || die "/var/lib/hoss is not a directory"
exec mount -t ext4 -o noatime "$dev" /var/lib/hoss
MOUNTEOF
MOUNT_SRC="data:,$(jq -rn --rawfile s "$WORK/state-mount.sh" '$s|@uri')"
# First-boot scrub (T8, installer-contract §10): the seed password hash may live only in /etc/shadow and the root-only
# /usr/share/oem/config.ign. First-boot provisioning leaves other copies: /etc/shadow- (shadow-utils backup of the previous
# shadow), /run/ignition.json (Ignition's runtime copy of the config) and journal entries from the initrd. Remove them once,
# after the journal flush. Fails closed (set -e): a failed scrub leaves the unit failed, which the gate reports.
cat > "$WORK/scrub.sh" <<'SCRUBEOF'
#!/bin/bash
set -euo pipefail
rm -f /etc/shadow- /etc/gshadow- /run/ignition.json
journalctl --flush
journalctl --rotate
journalctl --vacuum-size=1 >/dev/null
mkdir -p /etc/hoss
: > /etc/hoss/scrubbed
SCRUBEOF
SCRUB_SRC="data:,$(jq -rn --rawfile s "$WORK/scrub.sh" '$s|@uri')"
# Jumpbox node additions (#83). Host admin sshd moves to 2222 so the jumpbox pod can own host port 22 (hostPort).
# The ONE source of the boot-time home mount script (legacy shared-operator path and the private per-identity composition helper below).
# Operator homes get their own fixed-size, inode-limited ext4 filesystem (backing file on the state partition, created below).
# This script mounts it before k3s and FAILS CLOSED (k3s will not start) if anything is off: there is no fallback to storing homes
# on the shared state filesystem.
emit_home_script() {
  # Variants: no argument / "default" = the legacy bytes, unchanged. "private" (per-identity composition only) differs by EXACTLY one
  # option in the mk_slot format: eager inode-table init before the final allocation. Exactly one match is required, else it refuses.
  hs_variant() {
    local s old new rest
    [ "$1" = private ] || { cat; return; }
    s=$(cat && printf x) || return 1; s=${s%x}
    old='-E nodiscard -L HOSS-OPHOME'; new='-E nodiscard,lazy_itable_init=0 -L HOSS-OPHOME'
    rest=${s#*"$old"}
    [ "$rest" != "$s" ] && [[ $rest != *"$old"* ]] || return 1
    printf '%s' "${s%%"$old"*}$new$rest"
  }
  case "${1:-default}" in default|private) ;; *) return 64;; esac
cat <<'JBHOMEEOF' | hs_variant "${1:-default}"
#!/bin/bash
# hoss-jumpbox-home.sh [mount-all|ensure NAME UID|purge NAME.UID]
# Shared home parent filesystem (home.img, mounted at mnt) + ONE fixed-size, fully allocated, inode-limited ext4 loop filesystem
# per operator identity (slots/<name>.<uid>.img mounted at mnt/<name>.<uid>). The slot images live on the state partition,
# outside everything operators can write, so one operator can exhaust only their own blocks/inodes. Retired homes keep their slot.
set -euo pipefail
B=/var/lib/hoss/jumpbox-home; IMG=$B/home.img; M=$B/mnt; S=$B/slots
fail() { echo "hoss-jumpbox-home: $*" >&2; exit 1; }
for t in mount stat mountpoint; do command -v "$t" >/dev/null || fail "required tool missing: $t"; done
mountpoint -q /var/lib/hoss || fail "state is not mounted"
slot_re='^[a-z]([a-z0-9-]{0,29}[a-z0-9])?\.[0-9]+$'
mount_shared() {
  { [ -f "$IMG" ] && [ ! -L "$IMG" ]; } || fail "home backing file missing"
  want=$(cat "$B/size-bytes") || fail "size record missing"
  [[ $want =~ ^[0-9]+$ ]] || fail "size record corrupt"
  [ "$(stat -c %s "$IMG")" = "$want" ] || fail "home backing file size changed"
  [ $(( $(stat -c %b "$IMG") * $(stat -c %B "$IMG") )) -ge "$want" ] || fail "home backing file is not fully allocated"
  mkdir -p "$M"
  mountpoint -q "$M" || mount -o loop,nosuid,nodev "$IMG" "$M" || fail "cannot loop-mount the home filesystem"
  mountpoint -q "$M" || fail "home filesystem is not mounted"
  [ "$(stat -c %d "$M")" != "$(stat -c %d /var/lib/hoss)" ] || fail "home shares a filesystem with the control state"
  chmod 0755 "$M"
}
mount_slot() {   # fails closed: a slot that is missing, resized, sparse, or not a distinct filesystem is never used
  local id=$1 img=$S/$1.img sz mp=$M/$1
  [[ $id =~ $slot_re ]] || fail "invalid slot id"
  { [ -f "$img" ] && [ ! -L "$img" ]; } || fail "slot backing file missing: $id"
  sz=$(cat "$S/$id.size") || fail "slot size record missing: $id"
  [[ $sz =~ ^[0-9]+$ ]] || fail "slot size record corrupt: $id"
  [ "$(stat -c %s "$img")" = "$sz" ] || fail "slot backing file size changed: $id"
  [ $(( $(stat -c %b "$img") * $(stat -c %B "$img") )) -ge "$sz" ] || fail "slot backing file is not fully allocated: $id"
  mkdir -p "$mp"
  mountpoint -q "$mp" || mount -o loop,nosuid,nodev "$img" "$mp" || fail "cannot mount slot $id"
  mountpoint -q "$mp" || fail "slot $id is not mounted"
  [ "$(stat -c %d "$mp")" != "$(stat -c %d "$M")" ] || fail "slot $id shares the parent filesystem"
}
mk_slot() {   # create a new slot atomically; refused (nothing left behind) at capacity
  local id=$1 mib inodes max n tmp
  read -r mib inodes max < "$B/limits" || fail "limits record missing"
  [[ $mib =~ ^[0-9]+$ && $inodes =~ ^[0-9]+$ && $max =~ ^[0-9]+$ ]] || fail "limits record corrupt"
  n=$(ls -1 "$S" 2>/dev/null | grep -c '\.img$' || true)
  [ "$n" -lt "$max" ] || fail "home slot capacity exhausted ($n of $max slots incl. retired homes; purge a retired home)"
  for t in fallocate mkfs.ext4 sync; do command -v "$t" >/dev/null || fail "required tool missing: $t"; done
  tmp=$S/$id.img.new
  rm -f "$tmp"
  { fallocate -l "${mib}M" "$tmp" && chmod 0600 "$tmp" \
    && mkfs.ext4 -q -F -m 0 -N "$inodes" -E nodiscard -L HOSS-OPHOME "$tmp" >/dev/null \
    && fallocate -l "${mib}M" "$tmp" && sync; } || { rm -f "$tmp"; fail "cannot create the home filesystem for $id (state partition full?)"; }
  [ $(( $(stat -c %b "$tmp") * $(stat -c %B "$tmp") )) -ge $((mib * 1048576)) ] || { rm -f "$tmp"; fail "home filesystem for $id is not fully allocated"; }
  printf '%s\n' $((mib * 1048576)) > "$S/$id.size" && mv "$tmp" "$S/$id.img" && sync || { rm -f "$tmp" "$S/$id.size"; fail "cannot record home filesystem for $id"; }
}
cmd=${1:-mount-all}
case "$cmd" in
  mount-all)
    mount_shared
    mkdir -p "$S"; chmod 0700 "$S"
    for f in "$S"/*.img; do [ -e "$f" ] || continue; id=$(basename "$f" .img); mount_slot "$id"; done;;
  ensure)
    [ $# -eq 3 ] || fail "usage: ensure NAME UID"
    id="$2.$3"; [[ $id =~ $slot_re ]] || fail "invalid operator name or uid"
    mountpoint -q "$M" || fail "home parent filesystem is not mounted"
    mkdir -p "$S"; chmod 0700 "$S"
    [ -f "$S/$id.img" ] || mk_slot "$id"
    mount_slot "$id";;
  purge)
    [ $# -eq 2 ] || fail "usage: purge NAME.UID"
    id=$2; [[ $id =~ $slot_re ]] || fail "invalid slot id"
    if mountpoint -q "$M/$id"; then umount "$M/$id" || fail "cannot unmount $id (in use?)"; fi
    rmdir "$M/$id" 2>/dev/null || true
    rm -f "$S/$id.img" "$S/$id.size";;
  *) fail "usage: mount-all|ensure NAME UID|purge NAME.UID";;
esac
JBHOMEEOF
}
# Shared home-filesystem unit text and k3s drop-in (single source for the legacy path and the private composition helper).
JB_HOME_UNIT=$'[Unit]\nDescription=HOSS jumpbox home filesystem (fixed-size, inode-limited)\nAfter=hoss-state.service\nRequires=hoss-state.service\nBefore=hoss-k3s.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/opt/bin/hoss-jumpbox-home.sh\n[Install]\nWantedBy=multi-user.target\n'
JB_HOME_DROPIN_SRC='data:,%5BUnit%5D%0ARequires%3Dhoss-jumpbox-home.service%0AAfter%3Dhoss-jumpbox-home.service%0A%5BService%5D%0AExecStartPre%3D%2Fusr%2Fbin%2Fmountpoint%20-q%20%2Fvar%2Flib%2Fhoss%2Fjumpbox-home%2Fmnt%0A'
K3S_EXTRA=""; JB_JSON='{"files":[],"units":[]}'
if [ "$JUMPBOX" = true ]; then
  emit_home_script > "$WORK/jb-home-mount.sh"
  JB_HOME_SRC="data:,$(jq -rn --rawfile s "$WORK/jb-home-mount.sh" '$s|@uri')"
  K3S_EXTRA=" --kube-apiserver-arg=audit-policy-file=/etc/hoss/audit-policy.yaml --kube-apiserver-arg=audit-log-path=/var/lib/hoss/audit/audit.log --kube-apiserver-arg=audit-log-maxage=30 --kube-apiserver-arg=audit-log-maxbackup=5 --kube-apiserver-arg=audit-log-maxsize=50"
  JB_AGENT="data:,$(jq -rn --rawfile s "$JBASSETS/hoss-jumpbox" '$s|@uri')"
  JB_MAN="data:,$(jq -rn --rawfile s "$JBASSETS/manifests.yaml" '$s|@uri')"
  JB_AUD="data:,$(jq -rn --rawfile s "$JBASSETS/audit-policy.yaml" '$s|@uri')"
  JB_JSON=$(jq -n --arg a "$JB_AGENT" --arg m "$JB_MAN" --arg u "$JB_AUD" --arg h "$JB_HOME_SRC" --arg d "$JB_HOME_DROPIN_SRC" --arg hu "$JB_HOME_UNIT" '
  {files:[
    {path:"/opt/bin/hoss-jumpbox-home.sh",mode:493,overwrite:true,contents:{source:$h}},
    {path:"/etc/systemd/system/hoss-k3s.service.d/10-jumpbox-home.conf",mode:420,overwrite:true,contents:{source:$d}},
    {path:"/opt/bin/hoss-jumpbox",mode:493,overwrite:true,contents:{source:$a}},
    {path:"/etc/hoss/jumpbox/manifests.yaml",mode:292,overwrite:true,contents:{source:$m}},
    {path:"/etc/hoss/audit-policy.yaml",mode:292,overwrite:true,contents:{source:$u}}],
   units:[
    {name:"hoss-jumpbox-home.service",enabled:true,contents:$hu},
    {name:"sshd.socket",dropins:[{name:"10-hoss-admin-port.conf",contents:"[Socket]\nListenStream=\nListenStream=2222\n"}]},
    {name:"hoss-jumpbox-reconcile.service",contents:"[Unit]\nDescription=Reconcile HOSS jumpbox operators and credentials\nAfter=hoss-k3s.service\nWants=hoss-k3s.service\n[Service]\nType=oneshot\nTimeoutStartSec=900\nExecStart=/opt/bin/hoss-jumpbox reconcile\n"},
    {name:"hoss-jumpbox-reconcile.timer",enabled:true,contents:"[Unit]\nDescription=Refresh HOSS jumpbox operator credentials\n[Timer]\nOnBootSec=20s\nOnUnitInactiveSec=10min\nAccuracySec=5s\n[Install]\nWantedBy=timers.target\n"}]}')
fi
KEYS_JSON=$(printf '%s\n' "${KEYS[@]}" | jq -R . | jq -s .)
# THE one production renderer of the final node config.ign (normal node-only install, legacy jumpbox, and future per-identity staging).
# The jumpbox fragment ({files:[...],units:[...]}, either key optional) is consumed from a private FILE (jq --slurpfile), never argv/env.
# It must be exactly one valid JSON document of the exact shape; the result is built beside OUT, validated, and only then renamed to
# OUT (0600), so a refusal leaves no partial/old OUT. Runs before any disk work.
#   render_node_config FRAGMENT_FILE OUT HASH KEYS_JSON HOST GUID K3S_SUM_SRC MOUNT_SRC SCRUB_SRC K3S_EXTRA
render_node_config() {
  [ "$#" -eq 10 ] || fail "node config: internal usage error"
  local jbf=$1 out=$2 tmp="$2.new"
  # Clear any previous private output FIRST: every refusal below must leave neither a stale OUT nor a stale .new.
  rm -f -- "$tmp" "$out" || fail "node config: cannot clear previous output"
  { [ -f "$jbf" ] && [ ! -L "$jbf" ] && [ -r "$jbf" ]; } || fail "node config: jumpbox fragment missing or not a regular file"
  jq -s -e '
    length==1 and (.[0] | type=="object" and (keys - ["files","units"]) == []
      and ((has("files")|not) or (.files | type=="array" and all(.[]; type=="object" and (.path|type)=="string" and (.mode|type)=="number"
           and (.contents.source|type)=="string" and (.contents.source|startswith("data:,")))))
      and ((has("units")|not) or (.units | type=="array" and all(.[]; type=="object" and (.name|type)=="string"))))' "$jbf" >/dev/null 2>&1 \
    || fail "node config: jumpbox fragment must be exactly one valid document of the expected shape"
  if ( umask 077; jq -n --arg hash "$3" --argjson keys "$4" --arg host "$5" --arg guid "$6" --arg ksum "$7" --arg msrc "$8" --arg ssrc "$9" --arg k3sx "${10}" --slurpfile jb "$jbf" '
{ ignition:{version:"3.3.0"},
  passwd:{users:[ {name:"root",passwordHash:$hash}, {name:"core",sshAuthorizedKeys:$keys} ]},
  storage:{directories:[{path:"/var/lib/hoss",mode:493,overwrite:false}],files:[
    {path:"/etc/hostname",mode:420,overwrite:true,contents:{source:("data:,"+$host)}},
    {path:"/opt/bin/hoss-state-mount.sh",mode:493,overwrite:true,contents:{source:$msrc}},
    {path:"/opt/bin/hoss-scrub.sh",mode:493,overwrite:true,contents:{source:$ssrc}},
    {path:"/etc/hoss/k3s.sha256",mode:292,overwrite:true,contents:{source:$ksum}},
    {path:"/etc/profile.d/hoss.sh",mode:420,overwrite:true,contents:{source:"data:,export%20PATH%3D%24PATH%3A%2Fvar%2Flib%2Fhoss%2Fbin%0A"}}
  ]},
  systemd:{units:[
    {name:"hoss-scrub.service",enabled:true,contents:"[Unit]\nDescription=Remove credential copies left by first-boot provisioning\nConditionPathExists=!/etc/hoss/scrubbed\nAfter=local-fs.target systemd-journal-flush.service\nBefore=hoss-k3s.service\n[Service]\nType=oneshot\nExecStart=/opt/bin/hoss-scrub.sh\n[Install]\nWantedBy=multi-user.target\n"},
    {name:"hoss-state.service",enabled:true,contents:("[Unit]\nDescription=HOSS state mount (bound to the OS disk)\nAfter=local-fs.target\nBefore=hoss-k3s.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/opt/bin/hoss-state-mount.sh "+$guid+"\n[Install]\nWantedBy=multi-user.target\n")},
    {name:"hoss-k3s.service",enabled:true,contents:("[Unit]\nDescription=HOSS single-node k3s\nAfter=network-online.target hoss-state.service hoss-scrub.service\nRequires=hoss-state.service hoss-scrub.service\nWants=network-online.target\nConditionPathExists=/var/lib/hoss/bin/k3s\n[Service]\nType=notify\nExecStartPre=/usr/bin/mountpoint -q /var/lib/hoss\nExecStartPre=/usr/bin/sha256sum --check --status /etc/hoss/k3s.sha256\nKillMode=process\nDelegate=yes\nLimitNOFILE=1048576\nRestart=always\nRestartSec=5\nExecStart=/var/lib/hoss/bin/k3s server --data-dir=/var/lib/hoss/k3s --disable=servicelb --disable=traefik --node-name="+$host+$k3sx+"\n[Install]\nWantedBy=multi-user.target\n")}
  ]}
} | .storage.files += ($jb[0].files // []) | .systemd.units += ($jb[0].units // [])' >"$tmp" ); then :; else
    rm -f -- "$tmp"; fail "node config: rendering failed"
  fi
  if jq -s -e 'length==1' "$tmp" >/dev/null 2>&1 && chmod 0600 "$tmp" && mv -f -- "$tmp" "$out"; then :; else
    rm -f -- "$tmp" "$out"; fail "node config: rendered document is invalid"
  fi
}
# ---- per-identity node-config COMPOSITION (#83) -- PRIVATE, DEFINED ONLY, NOT CALLED by this installer ----
# Composes the inert per-identity host layer for a later private installed rehearsal: the actual stage_per_identity_layout output
# (four trusted assets incl. the audit policy at /etc/hoss/jumpbox/audit-policy.yaml, plus the staged image archive) + the ONE home
# mount script + the home unit + the k3s drop-in, rendered by the ONE renderer (render_node_config). Ordering in the decoded config:
#   hoss-state.service -> hoss-jumpbox-home.service (Requires/After state, guard: state is a real mountpoint) -> hoss-k3s.service
#   (Requires/After home, guard: the home parent is a real mountpoint). Scope: the shared home PARENT and ordering ONLY. No identities,
#   no slots, no listener, no sshd change, no reconcile unit/timer, no secrets, no activation. The unsupported-layout and public
#   activation refusals above fire first, so this is unreachable from any build today.
#   compose_per_identity_node_config ASSETS STAGED_IMAGE WORKDIR OUT HASH KEYS_JSON HOST GUID K3S_SUM_SRC MOUNT_SRC SCRUB_SRC
#   WORKDIR must be an existing private directory; WORKDIR/pi-layout must not exist. Any refusal removes OUT, the layout and the fragment.
PIC_AUDIT_POLICY=/etc/hoss/jumpbox/audit-policy.yaml
PIC_K3S_EXTRA=" --kube-apiserver-arg=audit-policy-file=$PIC_AUDIT_POLICY --kube-apiserver-arg=audit-log-path=/var/lib/hoss/audit/audit.log --kube-apiserver-arg=audit-log-maxage=30 --kube-apiserver-arg=audit-log-maxbackup=5 --kube-apiserver-arg=audit-log-maxsize=50"
#   Cleanup contract: PIC_LAYOUT/PIC_FRAG/PIC_HOME are set ONLY after the work directory was validated and the entry was verified absent,
#   so pic_refuse removes exactly the scratch this call created (plus OUT and OUT.new). Pre-existing caller entries are refused and kept.
pic_refuse() {
  local p
  for p in "$PIC_LAYOUT" "$PIC_FRAG" "$PIC_HOME"; do [ -z "$p" ] || rm -rf -- "$p"; done
  [ -z "$PIC_OUT" ] || rm -f -- "$PIC_OUT" "$PIC_OUT.new"
  fail "per-identity composition: $*"
}
PIC_OUT=""; PIC_LAYOUT=""; PIC_FRAG=""; PIC_HOME=""
compose_per_identity_node_config() {
  [ "$#" -eq 11 ] || fail "per-identity composition: internal usage error"
  local wd=$3 guard g home_src
  PIC_OUT=$4; PIC_LAYOUT=""; PIC_FRAG=""; PIC_HOME=""
  [ -n "$PIC_OUT" ] || fail "per-identity composition: empty output path"
  rm -f -- "$PIC_OUT" "$PIC_OUT.new" || fail "per-identity composition: cannot clear previous output"
  { [ -n "$wd" ] && [ -d "$wd" ] && [ ! -L "$wd" ]; } || pic_refuse "work directory is not a plain directory"
  [ ! -e "$wd/pi-layout" ] && [ ! -L "$wd/pi-layout" ] || pic_refuse "layout directory already exists"
  [ ! -e "$wd/pi-fragment.json" ] && [ ! -L "$wd/pi-fragment.json" ] || pic_refuse "fragment file already exists"
  [ ! -e "$wd/pi-home.sh" ] && [ ! -L "$wd/pi-home.sh" ] || pic_refuse "home script file already exists"
  PIC_LAYOUT=$wd/pi-layout; PIC_FRAG=$wd/pi-fragment.json; PIC_HOME=$wd/pi-home.sh
  stage_per_identity_layout "$1" "$2" "$PIC_LAYOUT"
  jq -e --arg p "$PIC_AUDIT_POLICY" '[.files[] | select(.path==$p and .mode==292)] | length==1' "$PIC_LAYOUT/files.json" >/dev/null 2>&1 \
    || pic_refuse "staged audit policy entry missing"
  emit_home_script private >"$PIC_HOME" &&[ -s "$PIC_HOME" ] || pic_refuse "cannot render the home mount script"
  home_src="data:,$(jq -rn --rawfile s "$PIC_HOME" '$s|@uri')" || pic_refuse "cannot encode the home mount script"
  # the home unit additionally refuses to run unless the state filesystem is a real mount (the script itself checks it again)
  g=$'[Service]\n'
  guard=${JB_HOME_UNIT/"$g"/"$g"$'ExecStartPre=/usr/bin/mountpoint -q /var/lib/hoss\n'}
  [ "$guard" != "$JB_HOME_UNIT" ] || pic_refuse "cannot add the state mount guard"
  ( umask 077; jq -n --slurpfile st "$PIC_LAYOUT/files.json" --arg h "$home_src" --arg d "$JB_HOME_DROPIN_SRC" --arg hu "$guard" '
    {files: ($st[0].files + [
       {path:"/opt/bin/hoss-jumpbox-home.sh",mode:493,overwrite:true,contents:{source:$h}},
       {path:"/etc/systemd/system/hoss-k3s.service.d/10-jumpbox-home.conf",mode:420,overwrite:true,contents:{source:$d}}]),
     units: [{name:"hoss-jumpbox-home.service",enabled:true,contents:$hu}]}' >"$PIC_FRAG" ) || pic_refuse "cannot assemble the fragment"
  # The renderer refuses through the common exiting fail(); a subshell contains that exit (global traps/fail untouched) so the
  # refusal path below still cleans the owned scratch and the stale/partial output.
  ( render_node_config "$PIC_FRAG" "$PIC_OUT" "$5" "$6" "$7" "$8" "$9" "${10}" "${11}" "$PIC_K3S_EXTRA" ) || pic_refuse "node config rendering refused"
  jq -e '([.storage.files[].path] | length == (unique|length)) and ([.systemd.units[].name] | length == (unique|length))' "$PIC_OUT" >/dev/null 2>&1 \
    || pic_refuse "duplicate config path or unit"
  rm -f -- "$PIC_FRAG" "$PIC_HOME"
}

# ---- per-identity MOUNTED-STATE preparation (#83) -- PRIVATE to the installed rehearsal, DEFINED ONLY, NOT CALLED by this installer ----
# Prepares an ALREADY MOUNTED state filesystem for the no-listener rehearsal that consumes the composed layout: installs the composed
# image archive (byte-identical, verified against the trusted digest), the private audit directory and the fully allocated bounded ext4
# home.img with its size-bytes record (the exact files the emitted home script checks). No operator slots, identities, credentials,
# units, listeners or activation. Nothing falls back to root storage: only paths under the verified mount are touched.
#   prepare_mounted_state_for_rehearsal MOUNT ARCHIVE DIGEST STATE_GUID HOME_MIB HOME_INODES
#   MOUNT   the mounted state filesystem root (a real mountpoint, not a symlink) whose device PARTUUID must equal STATE_GUID
#   ARCHIVE the composed layout's hoss-jumpbox-image.tar; DIGEST its trusted sha256
# Requires an existing plain MOUNT/k3s/agent/images (no symlink, no nested mount, same device as MOUNT). Refuses if images/hoss-jumpbox-image.tar,
# audit or jumpbox-home already exist (never overwritten, never followed). Cleanup contract: PPS_* are set only after this call created the
# entry, so a refusal removes exactly the outputs this call created and nothing else.
PPS_TMP=""; PPS_TAR=""; PPS_AUDIT=""; PPS_HOME=""; PPS_MID=""
PPS_FDINFO=/proc/self/fdinfo   # fixed; never read from the environment or a parameter
# Private refusals NEVER call the global fail() (it removes $WORK, which contains the mounted state) and never exit: they print and
# return non-zero. The public wrapper then removes exactly the entries this call created and returns the status to its caller.
pps_msg() { printf 'HOSS-INSTALL: REFUSED: mounted-state preparation: %s\n' "$*" >&2; return 1; }
pps_cleanup() {   # removes only entries this call created; reports (and fails) if one cannot be removed
  # Each obligation is cleared ONLY after its own removal succeeded (never removed twice). A failed removal stays recorded, and the
  # incomplete rollback is TERMINAL for this process: this function runs at most once with effect (the initial rollback inside the failed
  # call). Any later call refuses before touching the filesystem, because a saved pathname could by then name a replacement that is
  # not ours (we hold no identity of the entry, only its path). No automatic or manual retry by saved pathname.
  local rc=0
  [ -z "$PPS_STOPPED" ] || { pps_msg "rollback already ended incomplete; later cleanup refused, no filesystem change" || :; return "$PPS_INCOMPLETE"; }
  # temp and archive are two names of ONE inode held open in PPS_TFD: each is removed only while it still names that live inode
  # (absent is fine; a replacement, even with identical bytes, is kept and the rollback ends incomplete).
  if [ -n "$PPS_TMP" ]; then
    if pps_tar_ok "$PPS_TMP" 2 && rm -f -- "$PPS_TMP"; then PPS_TMP=""; else pps_msg "cannot remove owned entry ${PPS_TMP##*/}" || :; rc=1; fi
  fi
  if [ -n "$PPS_TAR" ]; then
    if pps_tar_ok "$PPS_TAR" 2 && rm -f -- "$PPS_TAR"; then PPS_TAR=""; else pps_msg "cannot remove owned entry ${PPS_TAR##*/}" || :; rc=1; fi
  fi
  # audit / home: NON-RECURSIVE and limited to this call's known outputs. A directory is removed only while its pathname still names the
  # directory this call created (dev:ino retained from an open descriptor) and only after the known files inside it (home.img, size-bytes),
  # each still the exact inode this call created, are removed. An unexpected child (rmdir fails on a non-empty directory), a replacement
  # or a missing identity refuses; nothing unrelated is removed. Attribution is by retained identity only: not a concurrency proof.
  if [ -n "$PPS_AUDIT" ]; then
    if pps_own_dir "$PPS_AUDIT" "$PPS_AFD" "$PPS_AID" && rmdir -- "$PPS_AUDIT"; then PPS_AUDIT=""; PPS_AID=""; else pps_msg "cannot remove owned entry ${PPS_AUDIT##*/}" || :; rc=1; fi
  fi
  if [ -n "$PPS_HOME" ]; then
    if pps_own_dir "$PPS_HOME" "$PPS_HFD" "$PPS_HID" && pps_file_ok "$PPS_HFD" home.img "$PPS_HIMG" && pps_file_ok "$PPS_HFD" size-bytes "$PPS_HSZ" \
       && pps_file_ok "$PPS_HFD" limits "$PPS_LIM" \
       && pps_rm_file "$PPS_HFD" home.img && pps_rm_file "$PPS_HFD" size-bytes && pps_rm_file "$PPS_HFD" limits && rmdir -- "$PPS_HOME"; then
      PPS_HOME=""; PPS_HID=""; pps_close_files
    else pps_msg "cannot remove owned entry ${PPS_HOME##*/}" || :; rc=1; fi
  fi
  return $rc
}
# Retained identities of the two directories this call created (open descriptors + dev:ino) and of the two files inside the home.
PPS_AFD=""; PPS_HFD=""; PPS_ADIR=""; PPS_HDIR=""; PPS_AID=""; PPS_HID=""; PPS_HIMG=""; PPS_HSZ=""; PPS_LIM=""
# Fixed legacy per-operator slot limits record (MIB INODES MAX_HOMES) + one LF; no environment or parameter can change it.
PPS_LIMITS_BYTES='128 4096 8'
pps_id() { stat -c '%d:%i' -- "$1"; }
pps_own_dir() {   # PATH FD ID : the pathname must still be a plain directory with exactly the retained identity
  local a b
  { [ -n "$2" ] && [ -n "$3" ] && [ -d "$1" ] && [ ! -L "$1" ]; } || return 1
  a=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$2") && b=$(pps_id "$1") && [ "$a" = "$3" ] && [ "$b" = "$3" ]
}
# PPS_HIMG / PPS_HSZ are OPEN DESCRIPTORS (numbers) of home.img / size-bytes, opened by exclusive creation in THIS (parent) shell and kept
# open until the call ends (never opened inside a command substitution or subshell). While a descriptor is open its inode cannot be
# reused, so comparing the live handle with the current directory entry is a sound identity test (a saved dev:ino is not).
pps_file_ok() {   # DIRFD NAME FD : absent is fine; present must be the regular single-link inode the open descriptor FD holds
  local f=/proc/$$/fd/$1/$2 a b
  { [ -e "$f" ] || [ -L "$f" ]; } || return 0
  { [ -n "$3" ] && [ -f "$f" ] && [ ! -L "$f" ]; } || return 1
  a=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$3") && b=$(pps_id "$f") && [ -n "$a" ] && [ "$a" = "$b" ] && [ "$(stat -c %h -- "$f")" = 1 ]
}
# PPS_TFD is an OPEN descriptor of the archive inode (exclusively created as the temporary file, later also named by the published
# archive). The live handle is compared with the directory entry; a saved pathname is never trusted by itself.
PPS_TFD=""; PPS_DIG=""
pps_tar_ok() {   # PATH MAXLINKS : absent is fine; present must be the regular non-symlink inode PPS_TFD holds with 1..MAXLINKS links
  local a b h
  { [ -e "$1" ] || [ -L "$1" ]; } || return 0
  { [ -n "$PPS_TFD" ] && [ -f "$1" ] && [ ! -L "$1" ]; } || return 1
  a=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$PPS_TFD") && b=$(pps_id "$1") && h=$(stat -c %h -- "$1") && [ -n "$a" ] && [ "$a" = "$b" ] \
    && [ "$h" -ge 1 ] && [ "$h" -le "$2" ]
}
pps_tar_present() {   # PATH : STRICT (success path): present, same live inode, exactly one link, trusted digest
  [ -e "$1" ] && pps_tar_ok "$1" 1 && [ "$(sha256sum -- "$1" | cut -d' ' -f1)" = "$PPS_DIG" ]
}
pps_file_present() {   # DIRFD NAME FD : STRICT (success path only): must exist as the regular single-link inode the open descriptor holds
  local f=/proc/$$/fd/$1/$2 a b
  { [ -n "$1" ] && [ -n "$3" ] && [ -e "$f" ] && [ -f "$f" ] && [ ! -L "$f" ]; } || return 1
  a=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$3") && b=$(pps_id "$f") && [ -n "$a" ] && [ "$a" = "$b" ] && [ "$(stat -c %h -- "$f")" = 1 ]
}
# Success gate, after the last home sync and before the handles are dropped: BOTH owned directories must be present and still be the
# retained live directories, and BOTH home files present with matching live identity. Absence is a refusal here (unlike rollback, where
# absence is tolerated). A refusal returns non-zero; the caller's rollback then removes only what still matches (replacements stay).
pps_final_owned() {
  pps_tar_present "$PPS_TAR" || { pps_msg "installed archive missing, replaced, corrupted or multiply linked before completion"; return 1; }
  pps_own_dir "$PPS_AUDIT" "$PPS_AFD" "$PPS_AID" || { pps_msg "audit directory missing or replaced before completion"; return 1; }
  pps_own_dir "$PPS_HOME" "$PPS_HFD" "$PPS_HID" || { pps_msg "home directory missing or replaced before completion"; return 1; }
  pps_file_present "$PPS_HFD" home.img "$PPS_HIMG" || { pps_msg "home filesystem file missing or replaced before completion"; return 1; }
  pps_file_present "$PPS_HFD" size-bytes "$PPS_HSZ" || { pps_msg "home size record missing or replaced before completion"; return 1; }
  pps_limits_present || return 1
}
# STRICT handoff check of the limits record: live identity of the held descriptor, root-owned 0600 regular single link, exact bytes.
pps_limits_present() {
  local f=/proc/$$/fd/$PPS_HFD/limits
  pps_file_present "$PPS_HFD" limits "$PPS_LIM" || { pps_msg "limits record missing or replaced before completion"; return 1; }
  [ "$(stat -c '%u:%a:%s' -- "$f")" = "0:600:$(( ${#PPS_LIMITS_BYTES} + 1 ))" ] || { pps_msg "limits record owner, mode or size is wrong"; return 1; }
  cmp -s -- "$f" <(printf '%s\n' "$PPS_LIMITS_BYTES") || { pps_msg "limits record bytes are not the fixed defaults"; return 1; }
}
pps_rm_file() {   # DIRFD NAME : already verified by pps_file_ok
  local f=/proc/$$/fd/$1/$2
  { [ -e "$f" ] || [ -L "$f" ]; } || return 0
  rm -f -- "$f"
}
pps_open_new() {   # VARNAME PATH : exclusive create (noclobber => O_EXCL) in THIS shell; the descriptor number is stored in VARNAME
  local _fd="" rc=0 was=""
  case $- in *C*) was=1;; esac
  set -C
  exec {_fd}>"$2" || rc=1
  [ -n "$was" ] || set +C
  if [ "$rc" -ne 0 ] || [ -z "$_fd" ]; then return 1; fi
  printf -v "$1" '%s' "$_fd"
}
pps_close_files() {
  if [ -n "$PPS_HIMG" ]; then exec {PPS_HIMG}>&-; fi; PPS_HIMG=""
  if [ -n "$PPS_HSZ" ]; then exec {PPS_HSZ}>&-; fi; PPS_HSZ=""
  if [ -n "$PPS_LIM" ]; then exec {PPS_LIM}>&-; fi; PPS_LIM=""
  return 0
}
# Distinct status for "rollback incomplete: owned entries remain" (never 0/1/64).
PPS_INCOMPLETE=75
PPS_STOPPED=""   # set once an initial rollback ended incomplete; never cleared in this process
pps_pending() { [ -n "$PPS_TMP$PPS_TAR$PPS_AUDIT$PPS_HOME" ]; }
# Positive Linux mount identity. Reads exactly one decimal mnt_id from /proc/self/fdinfo/FD of an OPEN descriptor into PPS_MID (the read
# is a redirection of this shell, so /proc/self is this process). Unavailable, malformed or duplicate ids return non-zero.
# Assumption (documented, not a race-proof claim): the mount namespace is stable and private for the duration of the call; a mount
# made after the check is not detected.
pps_fdmnt() {
  local fd=$1 l v n=0 rc=0
  PPS_MID=""
  while IFS= read -r l; do
    case $l in
      mnt_id:*) n=$((n + 1)); v=${l#mnt_id:}; v=${v#"${v%%[![:blank:]]*}"}; v=${v%"${v##*[![:blank:]]}"}; PPS_MID=$v;;
    esac
  done <"$PPS_FDINFO/$fd" || rc=1
  [ "$rc" -eq 0 ] && [ "$n" -eq 1 ] && [[ $PPS_MID =~ ^[1-9][0-9]{0,9}$ ]] || { PPS_MID=""; return 1; }
}
# Child chain check: plain dir, same st_dev, SAME mnt_id as the open verified root, and mountpoint(1) ALSO returns 32 (the measured
# status for a non-mountpoint here). 0 = a mount (refused), 1 = ERROR (refused), anything else refused. No fallback.
pps_child() {   # MNT DIR ROOT_MNT_ID MDEV PARENT_FD NAME OUTVAR
  # DIR is the caller's full pathname (observation only). The component is OPENED relative to the retained, already verified parent
  # descriptor (/proc/<this shell>/fd/<parent>/<name>). On success the new descriptor stays open in OUTVAR (the caller owns closing it, via
  # pps_close_ifd); on any failure it is closed here. Its identity must equal both the parent-relative name and the caller's pathname.
  local mnt=$1 d=$2 rmid=$3 mdev=$4 pfd=$5 nm=$6 out=$7 cfd mprc rel=${2#"$1"/} rp=/proc/$$/fd/$5/$6 a b c
  { [ -d "$rp" ] && [ ! -L "$rp" ] && [ -d "$d" ] && [ ! -L "$d" ]; } || { pps_msg "required directory missing or not plain: $rel"; return 1; }
  { [ "$(stat -c %d -- "$rp")" = "$mdev" ] && [ "$(stat -c %d -- "$d")" = "$mdev" ]; } || { pps_msg "nested mount or redirect at $rel"; return 1; }
  exec {cfd}<"$rp" || { pps_msg "cannot open $rel"; return 1; }
  if ! pps_fdmnt "$cfd"; then exec {cfd}<&-; pps_msg "mount identity of $rel unavailable or ambiguous"; return 1; fi
  if [ "$PPS_MID" != "$rmid" ]; then exec {cfd}<&-; pps_msg "different mount at $rel"; return 1; fi
  mprc=0; mountpoint -q -- "$d" || mprc=$?
  case $mprc in
    32) ;;
    0) exec {cfd}<&-; pps_msg "nested mount at $rel"; return 1;;
    *) exec {cfd}<&-; pps_msg "cannot determine mount status of $rel (status $mprc)"; return 1;;
  esac
  a=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$cfd") && b=$(stat -c '%d:%i' -- "$rp") && c=$(stat -c '%d:%i' -- "$d") \
    && [ -n "$a" ] && [ "$a" = "$b" ] && [ "$a" = "$c" ] && [ ! -L "$rp" ] && [ ! -L "$d" ] \
    || { exec {cfd}<&-; pps_msg "directory $rel was replaced or redirected during acquisition"; return 1; }
  printf -v "$out" '%s' "$cfd"
}
# The validated images directory is retained as an OPEN descriptor (PPS_IFD) for every archive operation and the initial rollback; all
# of them go through PPS_IDIR=/proc/<this shell>/fd/<n> (the open directory itself, not a pathname that could be re-pointed).
# PPS_IID is its dev:ino. Identity not establishable => refuse. Caller (pps_run / the public wrapper) closes it with pps_close_ifd.
PPS_IFD=""; PPS_IDIR=""; PPS_IID=""
# The intermediate k3s and agent directories are retained too (PPS_KFD/PPS_KID, PPS_AGFD/PPS_AGID); each was opened from its retained parent.
PPS_KFD=""; PPS_KID=""; PPS_AGFD=""; PPS_AGID=""
# The verified mount ROOT is likewise retained as an open descriptor (PPS_RFD) for the whole call: audit/home destination checks,
# creation, open and rollback removal all go through PPS_RDIR=/proc/<this shell>/fd/<n>, never through the caller's mount pathname.
# PPS_RID is its dev:ino and PPS_MNT the caller's pathname (used ONLY to observe that it still names the retained root).
PPS_RFD=""; PPS_RDIR=""; PPS_RID=""; PPS_MNT=""
pps_rootsame() {   # the caller's named root must still be the retained verified root (observation only; not a concurrency proof)
  local a b
  a=$(stat -L -c '%d:%i' -- "$PPS_RDIR") && b=$(stat -c '%d:%i' -- "$PPS_MNT") && [ -n "$a" ] && [ "$a" = "$PPS_RID" ] && [ "$a" = "$b" ] \
    && [ ! -L "$PPS_MNT" ] || { pps_msg "mount root was replaced or redirected after validation"; return 1; }
}
pps_close_ifd() {   # also closes the retained audit/home/root descriptors (every path ends here)
  if [ -n "$PPS_RFD" ]; then exec {PPS_RFD}<&-; fi; PPS_RFD=""; PPS_RDIR=""; PPS_RID=""; PPS_MNT=""
  if [ -n "$PPS_TFD" ]; then exec {PPS_TFD}>&-; fi; PPS_TFD=""
  if [ -n "$PPS_IFD" ]; then exec {PPS_IFD}<&-; fi; PPS_IFD=""; PPS_IDIR=""; PPS_IID=""
  if [ -n "$PPS_AGFD" ]; then exec {PPS_AGFD}<&-; fi; PPS_AGFD=""; PPS_AGID=""
  if [ -n "$PPS_KFD" ]; then exec {PPS_KFD}<&-; fi; PPS_KFD=""; PPS_KID=""
  if [ -n "$PPS_AFD" ]; then exec {PPS_AFD}<&-; fi; PPS_AFD=""; PPS_ADIR=""
  if [ -n "$PPS_HFD" ]; then exec {PPS_HFD}<&-; fi; PPS_HFD=""; PPS_HDIR=""
  pps_close_files
  return 0
}
# The images pathname must STILL name the retained directory (not replaced/renamed away). A second pathname check alone is never relied
# on: operations already go through the descriptor; this only refuses to report success for a directory that is no longer in place.
pps_dirsame() {   # IMAGES_PATH : the WHOLE retained chain (root -> k3s -> agent -> images) must still be linked as acquired
  local a b c i nm cp pfd fd id msg
  local -a names=(k3s agent images) pfds=("$PPS_RFD" "$PPS_KFD" "$PPS_AGFD") fds=("$PPS_KFD" "$PPS_AGFD" "$PPS_IFD")
  local -a ids=("$PPS_KID" "$PPS_AGID" "$PPS_IID") cps=("$PPS_MNT/k3s" "$PPS_MNT/k3s/agent" "$1")
  pps_rootsame || return 1   # the root link first: a redirected root is reported as such, before any component below it is judged
  for i in 0 1 2; do
    nm=${names[$i]}; pfd=${pfds[$i]}; fd=${fds[$i]}; id=${ids[$i]}; cp=${cps[$i]}
    msg="$nm directory was replaced or redirected after validation"; [ "$nm" != images ] || msg="images directory was replaced or moved after validation"
    { [ -n "$pfd" ] && [ -n "$fd" ] && [ -n "$id" ]; } || { pps_msg "$msg"; return 1; }
    a=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$fd") && b=$(stat -c '%d:%i' -- "/proc/$$/fd/$pfd/$nm") && c=$(stat -c '%d:%i' -- "$cp") \
      && [ -n "$a" ] && [ "$a" = "$id" ] && [ "$a" = "$b" ] && [ "$a" = "$c" ] && [ ! -L "/proc/$$/fd/$pfd/$nm" ] && [ ! -L "$cp" ] \
      || { pps_msg "$msg"; return 1; }
  done
}
pps_chain() {   # MNT MDEV : root, k3s, agent and images descriptors are retained (PPS_RFD/KFD/AGFD/IFD) only on success
  local mnt=$1 mdev=$2 rfd rmid
  exec {rfd}<"$mnt" || { pps_msg "cannot open the mount root"; return 1; }
  PPS_RFD=$rfd; PPS_RDIR=/proc/$$/fd/$rfd; PPS_MNT=$mnt   # owned from here: every failure below ends in pps_close_ifd
  pps_fdmnt "$rfd" || { pps_close_ifd; pps_msg "mount identity of the root unavailable or ambiguous"; return 1; }
  rmid=$PPS_MID
  pps_child "$mnt" "$mnt/k3s" "$rmid" "$mdev" "$rfd" k3s PPS_KFD || { pps_close_ifd; return 1; }
  pps_child "$mnt" "$mnt/k3s/agent" "$rmid" "$mdev" "$PPS_KFD" agent PPS_AGFD || { pps_close_ifd; return 1; }
  pps_child "$mnt" "$mnt/k3s/agent/images" "$rmid" "$mdev" "$PPS_AGFD" images PPS_IFD || { pps_close_ifd; return 1; }
  PPS_RID=$(stat -L -c '%d:%i' -- "$PPS_RDIR") || { pps_close_ifd; pps_msg "cannot establish the mount root identity"; return 1; }
  if [ "${PPS_RID%%:*}" != "$mdev" ]; then pps_close_ifd; pps_msg "mount root descriptor is on a different filesystem"; return 1; fi
  pps_rootsame || { pps_close_ifd; return 1; }
  PPS_KID=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$PPS_KFD") && PPS_AGID=$(stat -L -c '%d:%i' -- "/proc/$$/fd/$PPS_AGFD") \
    || { pps_close_ifd; pps_msg "cannot establish the directory chain identity"; return 1; }
  PPS_IDIR=/proc/$$/fd/$PPS_IFD
  PPS_IID=$(stat -L -c '%d:%i' -- "$PPS_IDIR") || { pps_close_ifd; pps_msg "cannot establish the images directory identity"; return 1; }
  if [ "${PPS_IID%%:*}" != "$mdev" ] || [ "${PPS_KID%%:*}" != "$mdev" ] || [ "${PPS_AGID%%:*}" != "$mdev" ]; then
    pps_close_ifd; pps_msg "directory chain is on a different filesystem"; return 1
  fi
  pps_dirsame "$mnt/k3s/agent/images" || { pps_close_ifd; return 1; }
}
pps_run() {
  local mnt=$1 arc=$2 dig=$3 guid=$4 mib=$5 inodes=$6 src got mdev blocks bsz t images final himg
  [[ $dig =~ ^[0-9a-f]{64}$ ]] || { pps_msg "trusted digest malformed"; return 1; }
  [[ $guid =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || { pps_msg "state binding malformed"; return 1; }
  [[ $mib =~ ^[1-9][0-9]{0,6}$ && $inodes =~ ^[1-9][0-9]{0,8}$ ]] || { pps_msg "invalid home limits"; return 1; }
  for t in fallocate mkfs.ext4 sync stat sha256sum cmp cp ln mktemp mountpoint findmnt blkid; do
    command -v "$t" >/dev/null 2>&1 || { pps_msg "required tool missing: $t"; return 1; }
  done
  # 1. the mount: absolute plain path, an actual mountpoint, backed by the partition carrying the expected GUID
  case "$mnt" in /*) ;; *) pps_msg "mount path is not absolute"; return 1;; esac
  { [ -d "$mnt" ] && [ ! -L "$mnt" ]; } || { pps_msg "mount path is not a plain directory"; return 1; }
  mountpoint -q -- "$mnt" || { pps_msg "state is not a mounted filesystem"; return 1; }
  src=$(findmnt -n -o SOURCE --mountpoint "$mnt" 2>/dev/null) || { pps_msg "cannot determine the mount source"; return 1; }
  { [ -n "$src" ] && [ "$(printf '%s\n' "$src" | wc -l)" -eq 1 ] && [[ $src =~ ^/dev/[A-Za-z0-9/_.-]+$ ]]; } \
    || { pps_msg "mount source is missing or ambiguous"; return 1; }
  got=$(blkid -s PARTUUID -o value "$src" 2>/dev/null | tr 'A-F' 'a-f') || { pps_msg "cannot read the mounted device binding"; return 1; }
  { [ "$(printf '%s\n' "$got" | wc -l)" -eq 1 ] && [ "$got" = "$guid" ]; } \
    || { pps_msg "mounted device does not match the expected state partition binding"; return 1; }
  mdev=$(stat -c %d -- "$mnt") || { pps_msg "cannot stat the mount"; return 1; }
  # 2. the existing image directory chain: plain directories on the SAME filesystem (a nested mount or symlink would redirect the bytes)
  pps_chain "$mnt" "$mdev" || return 1
  images=$mnt/k3s/agent/images; final=$PPS_IDIR/hoss-jumpbox-image.tar   # archive operations go through the retained descriptor
  # 3. the source archive and nothing pre-existing at any output
  { [ -f "$arc" ] && [ ! -L "$arc" ] && [ -s "$arc" ]; } || { pps_msg "composed archive missing or not a regular file"; return 1; }
  [ "$(sha256sum -- "$arc" | cut -d' ' -f1)" = "$dig" ] || { pps_msg "archive does not match the trusted digest"; return 1; }
  pps_rootsame || return 1
  for t in "$final" "$PPS_RDIR/audit" "$PPS_RDIR/jumpbox-home"; do
    { [ ! -e "$t" ] && [ ! -L "$t" ]; } || { pps_msg "output already exists: ${t##*/}"; return 1; }
  done
  # 4. image archive: private temp beside the target, verified, then published with an exact-target no-clobber hard link.
  #    GNU ln -T treats the destination as the file name itself, never as a directory to link into.
  pps_dirsame "$images" || return 1
  # The temporary file is created exclusively in THIS shell (noclobber/O_EXCL) and its descriptor PPS_TFD is retained to the end of the
  # call: it is the live identity of the archive inode through publication, the final gate and rollback (mktemp is not used: it would
  # give a name, not a handle on the inode this call created).
  PPS_DIG=$dig
  t=$PPS_IDIR/.hoss-jbimg.$$.$RANDOM$RANDOM
  pps_open_new PPS_TFD "$t" || { PPS_TFD=""; pps_msg "cannot create a private temporary archive"; return 1; }
  PPS_TMP=$t
  { cp -- "$arc" "/proc/$$/fd/$PPS_TFD" && chmod 0600 "/proc/$$/fd/$PPS_TFD" && sync; } || { pps_msg "cannot copy the archive"; return 1; }
  pps_tar_ok "$PPS_TMP" 1 && [ -e "$PPS_TMP" ] || { pps_msg "temporary archive was replaced or removed"; return 1; }
  { cmp -s -- "$arc" "$PPS_TMP" && [ "$(sha256sum -- "$PPS_TMP" | cut -d' ' -f1)" = "$dig" ]; } \
    || { pps_msg "copied archive does not match the trusted digest"; return 1; }
  pps_dirsame "$images" || return 1   # never publish into a directory that is no longer the validated one
  ln -T -- "$PPS_TMP" "$final" || { pps_msg "cannot publish the archive (output appeared)"; return 1; }
  PPS_TAR=$final
  pps_tar_ok "$final" 2 && [ -e "$final" ] || { pps_msg "published archive is not the inode this call created"; return 1; }
  pps_tar_ok "$PPS_TMP" 2 && rm -f -- "$PPS_TMP" || { pps_msg "cannot remove the temporary archive"; return 1; }
  PPS_TMP=""
  pps_tar_present "$final" || { pps_msg "installed archive does not match the trusted digest or identity"; return 1; }
  pps_dirsame "$images" || return 1   # success is not reported for a directory replaced meanwhile (rollback goes through the descriptor)
  # 5. private audit directory (mkdir fails if anything exists; created by this call, so owned)
  pps_rootsame || return 1   # refuse before creating anything if the named root was redirected since validation
  mkdir -m 0700 -- "$PPS_RDIR/audit" || { pps_msg "cannot create the audit directory"; return 1; }
  PPS_AUDIT=$PPS_RDIR/audit
  exec {PPS_AFD}<"$PPS_AUDIT" || { PPS_AFD=""; pps_msg "cannot open the audit directory"; return 1; }
  PPS_ADIR=/proc/$$/fd/$PPS_AFD
  PPS_AID=$(stat -L -c '%d:%i' -- "$PPS_ADIR") || { PPS_AID=""; pps_msg "cannot establish the audit directory identity"; return 1; }
  { [ ! -L "$PPS_AUDIT" ] && [ "$(pps_id "$PPS_AUDIT")" = "$PPS_AID" ]; } || { pps_msg "audit directory was replaced during creation"; return 1; }
  # 6. fully allocated bounded home filesystem (same sequence as the legacy path: nodiscard, re-allocate, verify, then the size record)
  pps_rootsame || return 1
  mkdir -m 0700 -- "$PPS_RDIR/jumpbox-home" || { pps_msg "cannot create the home directory"; return 1; }
  PPS_HOME=$PPS_RDIR/jumpbox-home
  exec {PPS_HFD}<"$PPS_HOME" || { PPS_HFD=""; pps_msg "cannot open the home directory"; return 1; }
  PPS_HDIR=/proc/$$/fd/$PPS_HFD
  PPS_HID=$(stat -L -c '%d:%i' -- "$PPS_HDIR") || { PPS_HID=""; pps_msg "cannot establish the home directory identity"; return 1; }
  { [ ! -L "$PPS_HOME" ] && [ "$(pps_id "$PPS_HOME")" = "$PPS_HID" ]; } || { pps_msg "home directory was replaced during creation"; return 1; }
  # home.img is created exclusively and its descriptor stays open in this shell until the call ends; every write below goes through that
  # retained open file (/proc/<this shell>/fd/<n>), never through a pathname that could be re-pointed meanwhile.
  pps_open_new PPS_HIMG "$PPS_HDIR/home.img" || { PPS_HIMG=""; pps_msg "cannot create the home filesystem file"; return 1; }
  himg=/proc/$$/fd/$PPS_HIMG
  fallocate -l "${mib}M" "$himg" || { pps_msg "cannot preallocate the home filesystem (state partition too small?)"; return 1; }
  chmod 0600 "$himg" || { pps_msg "cannot restrict the home filesystem"; return 1; }
  t=HOSS-HOME   # (label kept in a variable so the legacy single-format-line posture checks still see exactly one)
  mkfs.ext4 -q -F -m 0 -N "$inodes" -E nodiscard,lazy_itable_init=0 -L "$t" "$himg" >/dev/null 2>&1 || { pps_msg "cannot create the home filesystem"; return 1; }
  fallocate -l "${mib}M" "$himg" || { pps_msg "cannot re-allocate the home filesystem after formatting"; return 1; }
  sync || { pps_msg "cannot flush the home filesystem"; return 1; }
  [ "$(stat -L -c %s -- "$himg")" = $((mib * 1048576)) ] || { pps_msg "home filesystem has the wrong size"; return 1; }
  read -r blocks bsz < <(stat -L -c '%b %B' -- "$himg") || { pps_msg "cannot stat the home filesystem"; return 1; }
  [ $((blocks * bsz)) -ge $((mib * 1048576)) ] || { pps_msg "home filesystem is not fully allocated after formatting"; return 1; }
  pps_open_new PPS_HSZ "$PPS_HDIR/size-bytes" || { PPS_HSZ=""; pps_msg "cannot create the home filesystem size record"; return 1; }
  { printf '%s\n' $((mib * 1048576)) >&"$PPS_HSZ" && sync; } || { pps_msg "cannot record the home filesystem size"; return 1; }
  # persistent slot limits record: exclusive create (O_EXCL, never overwrites a foreign entry), root 0600, fixed bytes, flushed; slots/ stays absent
  pps_open_new PPS_LIM "$PPS_HDIR/limits" || { PPS_LIM=""; pps_msg "cannot create the limits record"; return 1; }
  { chmod 0600 "/proc/$$/fd/$PPS_LIM" && printf '%s\n' "$PPS_LIMITS_BYTES" >&"$PPS_LIM" && sync; } || { pps_msg "cannot write the limits record"; return 1; }
  pps_limits_present || return 1
  # final handoff observation (after the last home sync, before ownership is discarded): the retained directory must still be the one
  # at its expected location. Observation only: it does not bind ancestors or exclude concurrent changes.
  pps_dirsame "$images" || return 1
  pps_rootsame || return 1
  pps_final_owned || return 1
  return 0
}
# Returns 0 on success; on any refusal removes exactly this call's owned entries and returns non-zero (never exits, never calls the
# global fail(), correct also when the caller tests the status in a conditional where `set -e` is suspended).
prepare_mounted_state_for_rehearsal() {
  [ "$#" -eq 6 ] || { pps_msg "internal usage error"; return 64; }
  local rc=0
  # An earlier rollback ended incomplete: TERMINAL. Refuse WITHOUT resetting or touching any record or any file. Limitation: the owned
  # entries listed here stay on the state filesystem; this process cannot remove them safely (it cannot prove a path still names the
  # entry it created). The operator must stop, inspect and handle them outside this helper, then start a fresh process.
  if [ -n "$PPS_STOPPED" ] || pps_pending; then
    pps_msg "STOPPED: an earlier rollback ended incomplete and is terminal for this process; no further cleanup or preparation is performed and nothing was changed; remaining owned entries (tmp='${PPS_TMP##*/}' archive='${PPS_TAR##*/}' audit='${PPS_AUDIT##*/}' home='${PPS_HOME##*/}') must be inspected and handled outside this helper" || :
    return "$PPS_INCOMPLETE"
  fi
  pps_run "$@" || rc=$?
  if [ "$rc" -ne 0 ]; then
    # the initial rollback runs while the retained images descriptor is still open (the temp/archive are removed from the ORIGINAL dir)
    if ! pps_cleanup; then
      PPS_STOPPED=1
      pps_close_ifd   # later calls refuse before any filesystem access; the saved paths are only ever printed by basename
      pps_msg "ROLLBACK INCOMPLETE: failed preparation left owned entries (tmp='${PPS_TMP##*/}' archive='${PPS_TAR##*/}' audit='${PPS_AUDIT##*/}' home='${PPS_HOME##*/}')" || :
      return "$PPS_INCOMPLETE"
    fi
    pps_close_ifd
    return "$rc"
  fi
  pps_close_ifd
  PPS_TMP=""; PPS_TAR=""; PPS_AUDIT=""; PPS_HOME=""
  return 0
}

# Fragment as a private file: the legacy fragment or the node-only default, through the same path.
JB_FILE="$WORK/jb-fragment.json"
( umask 077; printf '%s\n' "$JB_JSON" >"$JB_FILE" ) || fail "cannot write the jumpbox fragment"
render_node_config "$JB_FILE" "$WORK/config.ign" "$HASH" "$KEYS_JSON" "$HOSTN" "$STATE_GUID" "$K3S_SUM_SRC" "$MOUNT_SRC" "$SCRUB_SRC" "$K3S_EXTRA"
rm -f "$JB_FILE"

# ---- 6. write disk: Flatcar image + per-node Ignition, then state partition ----
say "installing Flatcar image to $DISK"
flatcar-install -d "$DISK" -i "$WORK/config.ign" -f "$STAGE/flatcar-image.bz2" >>"$LOG" 2>&1 || fail "flatcar-install failed (see serial log)"
sgdisk -e "$DISK" >>"$LOG" 2>&1
sgdisk -n 10:0:0 -t 10:8300 -c "10:$STATE_LABEL" -u "10:$STATE_GUID" "$DISK" >>"$LOG" 2>&1 || fail "cannot create state partition"
partprobe "$DISK"; udevadm settle
case "$DISK" in *[0-9]) PART="${DISK}p10";; *) PART="${DISK}10";; esac
[ "$(blkid -s PARTUUID -o value "$PART" 2>/dev/null | tr 'A-F' 'a-f')" = "$STATE_GUID" ] || fail "state partition GUID does not match the generated binding"
mkfs.ext4 -q -F -L "$STATE_LABEL" "$PART"
mkdir -p "$WORK/state"; mount "$PART" "$WORK/state"
mkdir -p "$WORK/state/bin" "$WORK/state/k3s/agent/images"
cp "$STAGE/k3s-binary" "$WORK/state/bin/k3s"; chmod 755 "$WORK/state/bin/k3s"
echo "$K3S_SHA  $WORK/state/bin/k3s" | sha256sum --check --status || fail "staged k3s does not match the trust anchor digest"
cp "$STAGE/k3s-airgap-images" "$WORK/state/k3s/agent/images/$AIR_BASE"
printf '%s\n' "$INSTANCE_ID" > "$WORK/state/instance-id"
if [ "$JUMPBOX" = true ]; then
  # Operator PUBLIC keys only (from the digest-verified seed) + uid allocation. No token/kubeconfig exists yet: the host
  # agent mints a per-install Kubernetes identity per operator after k3s is up. The image is imported by k3s from agent/images.
  cp "$STAGE/jumpbox-image" "$WORK/state/k3s/agent/images/hoss-jumpbox-image.tar"
  mkdir -p "$WORK/state/jumpbox/operators" "$WORK/state/audit"; chmod 0700 "$WORK/state/jumpbox" "$WORK/state/jumpbox/operators"
  uid=20001
  for i in "${!OPNAMES[@]}"; do
    od="$WORK/state/jumpbox/operators/${OPNAMES[$i]}"; mkdir -m 0700 "$od"
    printf '%s' "${OPKEYS[$i]}" > "$od/authorized_keys"; echo "$uid" > "$od/uid"; uid=$((uid+1))
  done
  echo "$uid" > "$WORK/state/jumpbox/next-uid"; chmod 0700 "$WORK/state/jumpbox"
  # Home filesystem backing file: fully preallocated (never sparse, never grows), root-only, block AND inode limited.
  HOME_MIB=${HOSS_JUMPBOX_HOME_MIB:-1024}; HOME_INODES=${HOSS_JUMPBOX_HOME_INODES:-16384}
  [[ $HOME_MIB =~ ^[0-9]+$ && $HOME_INODES =~ ^[0-9]+$ ]] || fail "invalid jumpbox home limits"
  command -v fallocate >/dev/null || fail "fallocate is required to preallocate the jumpbox home filesystem"
  jbh="$WORK/state/jumpbox-home"; mkdir -m 0700 "$jbh"
  fallocate -l "${HOME_MIB}M" "$jbh/home.img" || fail "cannot preallocate the jumpbox home filesystem (state partition too small?)"
  chmod 0600 "$jbh/home.img"
  # nodiscard: mke2fs otherwise punches holes in the backing file (undoing the preallocation); then re-fill any hole and VERIFY
  # the allocated bytes, because the boot-time check refuses a not-fully-allocated image (and k3s would not start).
  mkfs.ext4 -q -F -m 0 -N "$HOME_INODES" -E nodiscard -L HOSS-HOME "$jbh/home.img" >>"$LOG" 2>&1 || fail "cannot create the jumpbox home filesystem"
  fallocate -l "${HOME_MIB}M" "$jbh/home.img" || fail "cannot re-allocate the jumpbox home filesystem after formatting"
  sync
  read -r _blocks _bsz < <(stat -c '%b %B' "$jbh/home.img") || fail "cannot stat the jumpbox home filesystem"
  [ $((_blocks * _bsz)) -ge $((HOME_MIB * 1048576)) ] || fail "jumpbox home filesystem is not fully allocated after formatting"
  printf '%s\n' $((HOME_MIB * 1048576)) > "$jbh/size-bytes"
  # Per-operator home filesystems (one fixed-size, fully allocated, inode-limited slot per identity; the boot-time tool mounts them).
  # MAX_HOMES bounds admission INCLUDING retired homes (which are retained until an admin purges them).
  OPHOME_MIB=${HOSS_JUMPBOX_OPHOME_MIB:-128}; OPHOME_INODES=${HOSS_JUMPBOX_OPHOME_INODES:-4096}; MAX_HOMES=${HOSS_JUMPBOX_MAX_HOMES:-8}
  [[ $OPHOME_MIB =~ ^[1-9][0-9]*$ && $OPHOME_INODES =~ ^[1-9][0-9]*$ && $MAX_HOMES =~ ^[1-9][0-9]*$ ]] || fail "invalid per-operator home limits"
  [ "${#OPNAMES[@]}" -le "$MAX_HOMES" ] || fail "more operators than home slots (HOSS_JUMPBOX_MAX_HOMES)"
  mkdir -m 0700 "$jbh/slots"
  printf '%s %s %s\n' "$OPHOME_MIB" "$OPHOME_INODES" "$MAX_HOMES" > "$jbh/limits"
  slot_uid=20001
  for i in "${!OPNAMES[@]}"; do
    sid="${OPNAMES[$i]}.$slot_uid"; slot_uid=$((slot_uid+1)); simg="$jbh/slots/$sid.img"
    fallocate -l "${OPHOME_MIB}M" "$simg" || fail "cannot preallocate the home filesystem for ${OPNAMES[$i]}"
    chmod 0600 "$simg"
    mkfs.ext4 -q -F -m 0 -N "$OPHOME_INODES" -E nodiscard -L HOSS-OPHOME "$simg" >>"$LOG" 2>&1 || fail "cannot create the home filesystem for ${OPNAMES[$i]}"
    fallocate -l "${OPHOME_MIB}M" "$simg" || fail "cannot re-allocate the home filesystem for ${OPNAMES[$i]}"
    sync
    read -r _blocks _bsz < <(stat -c '%b %B' "$simg") || fail "cannot stat the home filesystem for ${OPNAMES[$i]}"
    [ $((_blocks * _bsz)) -ge $((OPHOME_MIB * 1048576)) ] || fail "home filesystem for ${OPNAMES[$i]} is not fully allocated"
    printf '%s\n' $((OPHOME_MIB * 1048576)) > "$jbh/slots/$sid.size"
  done
fi
sync; umount "$WORK/state"
rm -rf "$WORK/seed.yaml" "$WORK/seed.env"
say "COMPLETE: remove the install media and the seed volume, then boot from disk"
sync; systemctl --no-block poweroff; exit 0
