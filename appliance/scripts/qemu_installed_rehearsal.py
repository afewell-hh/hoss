#!/usr/bin/env python3
"""#83 TEST-ONLY generator of the private "installed disk" rehearsal guest script (UNRUN: it launches no VM and publishes nothing).

    qemu_installed_rehearsal.py --seed SEED.yaml --out NEW_SCRIPT_FILE

Question it prepares: can the REAL per-identity installer helpers prepare a private installed Flatcar disk that a LATER, separate step
boots disk-only? Production correctly refuses every per-identity layout, so this is a separate private guest entry point. It is never a
runtime override of the installer, never removes a check from it, and the installer is never executed or modified.

How the guest script is built: exact installer text is SLICED from appliance/installer/hoss-install.sh at checked unique boundaries
(each marker must occur exactly once, each slice must contain its witness strings and none of its forbidden ones). Any drift raises
DriftError and nothing is generated. Slices: the per-identity staging boundary, the one home-script emitter + unit text, the ONE node
config renderer, the composition helper, the mounted-state helper, the payload verification loop, the seed parser, the state-binding /
mount-helper block and the Flatcar disk write. The glue between slices is this file's own code:
trust gate (internal per-identity/v1 only), target gate (unique fresh private disk by expected serial), seed digest, order, markers.

Guest order (trust, target, seed and composition must pass before flatcar-install writes the disk):
  tools -> trust gate -> target gate -> payload (exact four pinned artifacts, staged digests) -> seed digest + parse
  -> compose_per_identity_node_config (actual composition, before flatcar-install) -> target gate again -> flatcar-install + state partition
  -> prepare_mounted_state_for_rehearsal (composed archive, trusted digest, new state GUID) -> sync/unmount/remount verify/unmount.
Never done: activation, SSH, listeners, operator slots, identities, shared mutable trees, reboot of the installed OS.
Python 3 standard library only.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import sys
from urllib.parse import quote, unquote

HERE = os.path.dirname(os.path.abspath(__file__))
APPLIANCE = os.path.dirname(HERE)
sys.path.insert(0, APPLIANCE)
from hossfab import build as _build      # noqa: E402  (artifact names/paths: the builder is the single source)
from hossfab import payload              # noqa: E402

INSTALLER = os.path.join(APPLIANCE, "installer", "hoss-install.sh")
LAYOUT = payload.JUMPBOX_LAYOUT
ARTIFACTS = [(n, p) for n, p in {**_build.ART_PATH, **_build.JUMPBOX_ART_PATH}.items()]
assert [n for n, _ in ARTIFACTS] == ["flatcar-image", "k3s-binary", "k3s-airgap-images", "jumpbox-image"]
JBASSETS_DIR = "/opt/hoss/jumpbox"
DISK_BYTES = 60 * 1024 ** 3  # same sparse disk as the offline boot gate
STATE_MIN_GIB = 40           # installer needs (state_min_gib + 8) GiB <= disk
HOME_MIB, HOME_INODES = 8, 512
SEED_MAX = 65536
VALUE_RE = re.compile(r"[0-9A-Za-z-]+")
STEPS = ("TOOLS", "TRUST_GATE", "TARGET_OWNED", "MEDIA_STAGED", "SEED_VERIFIED", "CONFIG_COMPOSED", "DISK_WRITTEN",
         "STATE_PREPARED", "UNMOUNTED", "REMOUNTED", "STATE_VERIFIED", "FINAL_UNMOUNT")
EXPECTED = ["STEP %s OK" % s for s in STEPS] + ["RESULT PASS", "END rc=0"]


class DriftError(Exception):
    """The installer no longer has the exact shape this generator was written against. Nothing is generated."""


# ------------------------------------------------------------------------------------------------------------------ slicing
def _once(text, marker):
    n = text.count(marker)
    if n != 1:
        raise DriftError(f"installer boundary {marker[:60]!r} occurs {n} times (must be exactly once)")
    return text.index(marker)


def _fn_end(text, start, end="\n}\n"):
    e = text.find(end, start)
    if e < 0:
        raise DriftError("function end not found")
    return e + len(end)


def _line_end(text, pos):
    e = text.find("\n", pos)
    if e < 0:
        raise DriftError("unterminated line")
    return e + 1


def fn_block(text, name, end="\n}\n"):
    s = _once(text, f"\n{name}() {{\n") + 1
    return text[s:_fn_end(text, s, end)]


def line_block(text, prefix):
    s = _once(text, "\n" + prefix) + 1
    return text[s:_line_end(text, s)]


def region(text, start, end, inclusive_line=False):
    s, e = _once(text, start), _once(text, end)
    if e <= s:
        raise DriftError(f"boundary order changed: {start[:40]!r} .. {end[:40]!r}")
    return text[s:_line_end(text, e + 1) if inclusive_line else e]


def _span(text, start_marker, fn_name):
    s = _once(text, start_marker)
    f = _once(text, f"\n{fn_name}() {{\n") + 1
    if f <= s:
        raise DriftError(f"boundary order changed for {fn_name}")
    return text[s:_fn_end(text, f)]


# name -> (extractor, must-contain, must-not-contain)
SLICES = {
    "SJB": (lambda t: _span(t, "SJB_NAMES=(", "stage_per_identity_layout"),
            ('mv -T -- "$SJB_TMP" "$out"', "sjb_refuse() {", "SJB_NAMES=(hoss-topology topology.yaml backend.yaml.tmpl audit-policy.yaml)",
             '  SJB_TMP=""\n}\n'), ()),
    # the emitted script has column-0 closing braces of its own: the function ends at its heredoc terminator
    "HOME": (lambda t: fn_block(t, "emit_home_script", end="\nJBHOMEEOF\n}\n"),
             ("mount-all|ensure NAME UID|purge NAME.UID", "mount_shared() {", "\nJBHOMEEOF\n}\n"), ()),
    "HOMEUNIT": (lambda t: line_block(t, "JB_HOME_UNIT=$'") + line_block(t, "JB_HOME_DROPIN_SRC='"), ("Before=hoss-k3s.service",), ()),
    "RENDER": (lambda t: fn_block(t, "render_node_config"),
               ("jumpbox fragment must be exactly one valid document", 'mv -f -- "$tmp" "$out"', "node config: rendered document is invalid"), ()),
    "COMPOSE": (lambda t: _span(t, "PIC_AUDIT_POLICY=", "compose_per_identity_node_config"),
                ('render_node_config "$PIC_FRAG"', "stage_per_identity_layout \"$1\" \"$2\" \"$PIC_LAYOUT\"", "pic_refuse() {",
                 'rm -f -- "$PIC_FRAG" "$PIC_HOME"\n}\n'), ()),
    "PPS": (lambda t: _span(t, 'PPS_TMP=""; PPS_TAR=""; PPS_AUDIT=""; PPS_HOME=""; PPS_MID=""', "prepare_mounted_state_for_rehearsal"),
            ("PPS_INCOMPLETE=75", "pps_run() {", "does not match the expected state partition binding"), ()),
    "STATEBLK": (lambda t: region(t, "STATE_GUID=$(cat /proc/sys/kernel/random/uuid)", "\nSCRUB_SRC=", inclusive_line=True),
                 ("state-mount.sh", "scrub.sh", "K3S_SUM_SRC=", "MOUNT_SRC="), ()),
    "KEYS": (lambda t: line_block(t, "KEYS_JSON=$(printf"), ("jq -s",), ()),
    "PAYLOAD": (lambda t: region(t, 'say "verifying payload digests', "\n# ---- 2. seed:"),
                ("payload digest mismatch", 'trust anchor must list exactly the $want_n payload artifacts',
                 "trust anchor lacks the jumpbox-image artifact", "K3S_SHA=$(jq"), ()),
    "SOS": (lambda t: _span(t, "SOS_NAME_RE=", "stage_operator_seed_tree"),
            ("SOS_KEY_RE=", "hbtrans", 'mv -T -- "$SOS_TMP" "$scratch/seed"', "sos_refuse() {", "SOS_MAX_KEYS=16", "  return 0\n}\n"),
            ('fail "', "flatcar-install", "poweroff", "reboot")),
    "SEEDPARSE": (lambda t: region(t, "# ---- 3. parse the verified bytes", "\n# ---- 4. target disk"),
                  ("unsupported or malformed structure", "INSTANCE_ID=$(cat /proc/sys/kernel/random/uuid)"), ()),
    "DISKWRITE": (lambda t: region(t, 'say "installing Flatcar image to $DISK"', 'printf \'%s\\n\' "$INSTANCE_ID" > "$WORK/state/instance-id"', inclusive_line=True),
                  ('flatcar-install -d "$DISK" -i "$WORK/config.ign"', "sgdisk -n 10:0:0", 'mkfs.ext4 -q -F -L "$STATE_LABEL" "$PART"',
                   'mount "$PART" "$WORK/state"', "state partition GUID does not match"), ("poweroff", "reboot")),
}


def build_slices(text):
    out = {}
    for name, (fn, must, mustnot) in SLICES.items():
        s = fn(text)
        for w in must:
            if w not in s:
                raise DriftError(f"slice {name} no longer contains {w[:60]!r}")
        for w in mustnot:
            if w in s:
                raise DriftError(f"slice {name} now contains forbidden {w!r}")
        if "@@" in s:
            raise DriftError(f"slice {name} contains a template marker")
        out[name] = s
    return out


# ------------------------------------------------------------------------------------------------------------------ guest glue
GUEST = r'''#!/bin/bash
# GENERATED test-only private installed-disk rehearsal guest (qemu_installed_rehearsal.py). Output goes ONLY to the serial console.
set -euo pipefail
umask 077
exec >/dev/ttyS0 2>&1
N=@NONCE@
DISKSER=@DISKSER@; MEDIASER=@MEDIASER@; DISK_BYTES=@DISK_BYTES@; SEED_SHA=@SEED_SHA@; HOME_MIB=@MIB@; HOME_INODES=@INODES@
RH_LAYOUT='@LAYOUT@'
RH_WANT='@WANT@'
RUN=/run; LOG=$RUN/hoss-rh-install.log; WORK=$RUN/hoss-rh; MEDIA=$RUN/hoss-rh-media; STAGE=$WORK/stage; OPS_SCR=$WORK/ops-scratch
RH_AK='authorized_keys'
TRUST=/opt/hoss/trust.json; JBASSETS=/opt/hoss/jumpbox; SEED_SRC=/opt/hoss/rehearsal-seed.yaml; SEED_MAX=@SEED_MAX@
JUMPBOX=true   # input of the sliced payload loop (it then expects the 4th artifact) and, again, of the seed-parse slice only; false before composition
DISK=""; MEDIADEV=""; CLEAN_BAD=0
# Cleanup eligibility is OWNERSHIP, not a fixed path. Each flag is raised only by this run's own EXCLUSIVE creation (mkdir without -p, which
# fails if the path already exists), so a refusal before acquisition, or a pre-existing WORK/MEDIA, leaves every such path untouched.
OWN_WORK=0; OWN_MEDIA=0
# Raised only after this run's own EXCLUSIVE mkdir of the persistent seed directory on the mounted state volume (never for a pre-existing path).
OWN_TOPO=0; RH_TOPO='topology'; RH_TOPO_REC=''
RH_STEPS=(@STEPLIST@)
RH_DONE=0; RH_LAST=none
# Serial output that can never abort the caller: the inherited stdout first, then a fresh open of the console; a failure of both is ignored.
# shellcheck disable=SC2059
emit() { { printf "$@"; } 2>/dev/null || { printf "$@" >/dev/ttyS0; } 2>/dev/null || :; }
say() { emit 'HOSS-RH[%s]: NOTE %s\n' "$N" "$*"; }
ok() { emit 'HOSS-RH[%s]: STEP %s OK\n' "$N" "$1"; RH_LAST=$1; RH_DONE=$((RH_DONE+1)); }
# NEVER removes $WORK recursively: the state filesystem is mounted below it.
fail() { emit 'HOSS-RH[%s]: FAIL %s\n' "$N" "$*"; exit 1; }
# Mount state of PATH: 0 = mounted, 1 = not mounted (confirmed unmounted or absent), 2 = uncertain (inspection itself failed). An
# uncertain mount is never acted on. util-linux mountpoint(1): 0 = is a mountpoint, 32 = is not a mountpoint, 1 = inspection failure.
rh_mnt_state() {
  local rc=0
  mountpoint -q "$1" 2>/dev/null || rc=$?
  [ "$rc" -ne 0 ] || return 0
  if [ ! -e "$1" ] && [ ! -L "$1" ]; then return 1; fi
  [ "$rc" -eq 32 ] && return 1
  return 2
}
# Positive proof of "unmounted" for the mainline sequence (distinct from rh_mnt_state, which tolerates absence/uncertainty for cleanup):
# PATH must be an existing plain directory (not a symlink) AND util-linux mountpoint(1) must report exactly 32 (= not a mountpoint).
# Mounted (0), inspection error (1), any other status, or a missing/non-directory path all return non-zero.
rh_confirm_unmounted() {
  local rc=0
  { [ -d "$1" ] && [ ! -L "$1" ]; } || return 1
  mountpoint -q "$1" 2>/dev/null || rc=$?
  [ "$rc" -eq 32 ]
}
# Every failure is recorded in CLEAN_BAD and in the return status; each step stays independent so the remaining cleanup still runs.
rh_cleanup() {
  local rc=0 st
  # WORK was created by this run (exclusive mkdir), so anything mounted below it, and the files named here, are this run's own.
  if [ "$OWN_WORK" = 1 ]; then
    st=0; rh_mnt_state "$WORK/state" || st=$?
    case $st in
      0) if [ "${OWN_TOPO:-0}" = 1 ]; then rh_rollback_topo_seed || { rc=1; say "persistent seed staging rollback incomplete; left in place"; }; fi
         sync || { rc=1; say "state sync failed"; }
         if umount "$WORK/state"; then
           st=0; rh_mnt_state "$WORK/state" || st=$?
           [ "$st" -eq 1 ] || { rc=1; say "state still mounted or uncertain after unmount"; }
         else rc=1; say "state unmount failed"; fi ;;
      1) ;;
      *) rc=1; say "state mount status uncertain; left untouched" ;;
    esac
    rm -rf -- "$STAGE" "$OPS_SCR" "$WORK/seed.yaml" "$WORK/seed.env" "$WORK/config.ign" "$WORK/config.ign.new" "$WORK/state-mount.sh" "$WORK/scrub.sh" \
      "$WORK/pi-layout" "$WORK/pi-fragment.json" "$WORK/pi-home.sh" || { rc=1; say "work file removal failed"; }
  fi
  # MEDIA is released only if this run created the directory itself; a still-mounted media is never left behind or removed unowned.
  if [ "$OWN_MEDIA" = 1 ]; then
    st=0; rh_mnt_state "$MEDIA" || st=$?
    case $st in
      0) if umount "$MEDIA"; then
           st=0; rh_mnt_state "$MEDIA" || st=$?
           [ "$st" -eq 1 ] || { rc=1; say "media still mounted or uncertain after unmount"; }
         else rc=1; st=2; say "media unmount failed"; fi ;;
      1) ;;
      *) rc=1; say "media mount status uncertain; left untouched" ;;
    esac
    if [ "$st" -eq 1 ] && { [ -e "$MEDIA" ] || [ -L "$MEDIA" ]; }; then
      rmdir -- "$MEDIA" || { rc=1; say "media directory removal failed"; }
    fi
  fi
  [ "$rc" -eq 0 ] || CLEAN_BAD=1
  return "$rc"
}
# EXIT handler: a function (not an inline trap string) so the status variable is a plain local; `$?` is read first, before anything else runs.
rh_exit() {
  local r=$?
  # Nothing below may end the handler early: errexit is off and every step is individually allowed to fail. Shutdown is always attempted.
  set +e +u +o pipefail
  rh_cleanup || CLEAN_BAD=1
  if [ "$r" -eq 0 ] && [ "$CLEAN_BAD" -ne 0 ]; then r=1; fi
  # success is claimed only when every STEP marker was emitted by this run
  if [ "$r" -eq 0 ] && [ "$RH_DONE" -ne "${#RH_STEPS[@]}" ]; then r=1; fi
  sync || r=1
  # bounded, nonsecret hint: stage names and a status number only (never a command, path, value or message text)
  emit 'HOSS-RH[%s]: NOTE hint last_ok=%s next=%s status=%s clean_bad=%s\n' "$N" "$RH_LAST" "${RH_STEPS[$RH_DONE]:-none}" "$r" "$CLEAN_BAD"
  emit 'HOSS-RH[%s]: END rc=%s\n' "$N" "$r"
  # If the guest cannot power off, fail and let the host watchdog reap QEMU.
  poweroff -f || { emit 'HOSS-RH[%s]: FAIL poweroff\n' "$N"; r=1; }
  exit "$r"
}
trap rh_exit EXIT

for t in jq tar find stat mktemp mv cp sgdisk mkfs.ext4 blkid lsblk blockdev wipefs flock udevadm mount umount partprobe fallocate sha256sum cmp \
         sync mountpoint findmnt df du awk basename dirname head tail cut tr sort readlink wc unshare flatcar-install; do
  command -v "$t" >/dev/null 2>&1 || fail "required tool missing: $t"
done
ok TOOLS

# ---- mount-namespace guard: runs BEFORE the trust gate, any media mount or any disk write. The unit starts this script under
# `unshare --mount --propagation unchanged`, so propagation is still whatever was inherited until THIS guard proves separation and then
# makes propagation private in this namespace only. Missing, ambiguous, same-namespace or shared evidence refuses; nothing is written.
RH_PROC=/proc
rh_mountinfo_private() {   # MOUNTINFO_FILE: 0 = records read, root mount present, no mount carries propagation fields; 1 = shared/malformed; 2 = unavailable
  local f=$1 c
  # /proc files report size 0, so the CONTENT is read and judged, never the reported size; any read failure is unavailable evidence.
  { [ -f "$f" ] && [ -r "$f" ]; } || return 2
  c=$(<"$f") 2>/dev/null || return 2
  [ -n "$c" ] || return 2
  printf '%s\n' "$c" | awk 'BEGIN{root=0; bad=0}
       { dash=0; for (i=7;i<=NF;i++) if ($i=="-") { dash=i; break }
         if (dash==0 || NF<10) { bad=1; next }
         if ($5=="/") root=1
         if (dash>7) bad=1 }
       END{ if (bad) exit 1; if (!root) exit 2; exit 0 }'
}
rh_ns_guard() {
  local self pid1 rc
  self=$(readlink "$RH_PROC/self/ns/mnt" 2>/dev/null) || fail "mount namespace of this process is not readable"
  pid1=$(readlink "$RH_PROC/1/ns/mnt" 2>/dev/null) || fail "mount namespace of PID 1 is not readable"
  [[ $self =~ ^mnt:\[[0-9]+\]$ ]] || fail "mount namespace evidence for this process is malformed"
  [[ $pid1 =~ ^mnt:\[[0-9]+\]$ ]] || fail "mount namespace evidence for PID 1 is malformed"
  [ "$self" != "$pid1" ] || fail "running in the mount namespace of PID 1 (live isolation missing); refusing before any change"
  mount --make-rprivate / || fail "cannot make mount propagation private in the isolated namespace"
  rc=0; rh_mountinfo_private "$RH_PROC/self/mountinfo" || rc=$?
  [ "$rc" -ne 2 ] || fail "mount propagation evidence unavailable or has no root mount"
  [ "$rc" -eq 0 ] || fail "mount propagation is not private after isolation"
}
rh_ns_guard   # gate-ns
say "mount namespace isolated from PID 1 and propagation private"

# ---- trust gate: ONLY the internal per-identity/v1 OEM trust; the legacy boolean, mixed or unknown layouts and any other shape refuse ----
rh_trust_gate() {   # TRUST_FILE
  local t=$1
  { [ -f "$t" ] && [ ! -L "$t" ] && [ -s "$t" ]; } || fail "trust anchor missing or not a regular file"
  # --slurp: the file must hold EXACTLY ONE JSON document (a second document, even a valid one, or an empty file refuses).
  jq -e -s --argjson want "$RH_WANT" --arg layout "$RH_LAYOUT" '
    length==1 and (.[0] |
    type=="object" and (keys==["artifacts","params","schema"]) and .schema=="hossfab.hoss.dev/trust/v1"
    and (.params|type=="object") and (.params|keys==["hostname_default","jumpbox_layout","state_min_gib","state_partition_label"])
    and .params.jumpbox_layout==$layout
    and (.artifacts|type=="array") and ([.artifacts[]|[.name,.path_in_iso]]==$want)
    and all(.artifacts[]; (keys==["name","path_in_iso","sha256"]) and (.sha256|type=="string" and test("^[0-9a-f]{64}$"))))' "$t" >/dev/null 2>&1 \
    || fail "trust anchor is not exactly the internal per-identity layout with the four pinned artifacts"
}
rh_trust_gate "$TRUST"   # gate-trust
ok TRUST_GATE

# ---- target gate: a unique, fresh, private test disk found ONLY by its expected serial; refused before any write ----
byser() { local p=/dev/disk/by-id/virtio-$1; [ -e "$p" ] || return 1; readlink -f "$p"; }
rh_target_gate() {
  local d m wf c name type bytes
  d=$(byser "$DISKSER") || fail "test target disk not found by its expected serial"
  m=$(byser "$MEDIASER") || fail "media disk not found by its expected serial"
  [ "$d" != "$m" ] || fail "test target and media resolve to the same device"
  [ "$(blockdev --getsize64 "$d")" = "$DISK_BYTES" ] || fail "test target has an unexpected size"
  [ "$(blockdev --getro "$d")" = 0 ] || fail "test target is read-only"
  [ "$(blockdev --getro "$m")" = 1 ] || fail "media disk is not read-only"
  wf=$(wipefs -n "$d" 2>/dev/null) || fail "wipefs probe of the test target failed"
  [ -z "$wf" ] || fail "test target already carries a signature"
  [ "$(lsblk -nr -o NAME "$d" | wc -l)" -eq 1 ] || fail "test target already has partitions"
  ! grep -q "^$d" /proc/mounts || fail "test target is mounted"
  cmp -s -n 1048576 "$d" /dev/zero || fail "test target is not fresh (non-zero head)"
  c=0
  while read -r name type; do
    [ "$type" = disk ] || continue
    [ "/dev/$name" != "$m" ] || continue
    c=$((c+1))
    [ "/dev/$name" = "$d" ] || fail "an unexpected extra disk is attached"
  done < <(lsblk -dn -o NAME,TYPE)
  [ "$c" = 1 ] || fail "the test target is not the only non-media disk"
  if [ -n "${STATE_MIN_GIB:-}" ]; then
    bytes=$(blockdev --getsize64 "$d")
    [ "$bytes" -ge $(( (STATE_MIN_GIB + 8) * 1073741824 )) ] || fail "test target smaller than state_min_gib($STATE_MIN_GIB)+8 GiB"
  fi
  DISK=$d; MEDIADEV=$m
}
mkdir -m 0700 "$WORK" || fail "private work directory already exists"
OWN_WORK=1
: >"$LOG"
rh_target_gate # gate-1
ok TARGET_OWNED

# ---- media + payload verification (exact installer text) ----
mkdir -m 0700 "$STAGE"
mkdir -m 0700 "$MEDIA" || fail "media mount directory already exists (not owned by this run)"
OWN_MEDIA=1
[ "$(blkid -s LABEL -o value "$MEDIADEV" 2>/dev/null)" = HOSS-ISO ] || fail "media disk does not carry the HOSS-ISO label"
mount -o ro "$MEDIADEV" "$MEDIA" || fail "cannot mount the media"
@@PAYLOAD@@
ok MEDIA_STAGED

# ---- seed: bounded read, digest verified BEFORE any use (the digest is pinned by the host-generated script), then the installer parser ----
{ [ -f "$SEED_SRC" ] && [ ! -L "$SEED_SRC" ]; } || fail "rehearsal seed missing"
head -c $((SEED_MAX + 1)) <"$SEED_SRC" >"$WORK/seed.yaml" || fail "cannot read the seed"
size=$(stat -c %s "$WORK/seed.yaml")
[ "$size" -gt 0 ] && [ "$size" -le "$SEED_MAX" ] || fail "seed empty or larger than $SEED_MAX bytes"
got=$(sha256sum "$WORK/seed.yaml" | cut -d' ' -f1)
[ "$got" = "$SEED_SHA" ] || fail "seed digest mismatch (seed not trusted; nothing was written)"
JUMPBOX=true   # the full installer parser incl. its seed validation, confined to this one slice; reset below before any composition
@@SEEDPARSE@@
JUMPBOX=false

# ---- seed tree: the REAL staging helper builds the public-only tree in an exclusive private scratch; the glue verifies it exactly and
# removes it BEFORE composition and long before any disk write. Any refusal here leaves OPS_SCR to the EXIT cleanup (owned by WORK).
@@SOS@@
rh_verify_staged_tree() {   # SEED_DIR: exactly one entry per parsed name, one plain public-key file each, modes 0700/0600, no admin data
  local d=$1 i n f me k out cnt
  rh_nomatch() { local r=0; grep "$@" || r=$?; [ "$r" -eq 1 ]; }   # ONLY grep status 1 (no match) passes; a match (0) or an error (>=2) refuses
  me=$(id -u) || return 1
  { [ -d "$d" ] && [ ! -L "$d" ] && [ "$(stat -c '%u %a' -- "$d")" = "$me 700" ]; } || return 1
  out=$(find "$d" -mindepth 1 -maxdepth 1) || return 1      # enumeration must SUCCEED before its entries are counted
  cnt=0; [ -z "$out" ] || cnt=$(printf '%s\n' "$out" | wc -l) || return 1
  [ "$cnt" -eq "${#OPNAMES[@]}" ] || return 1
  for i in "${!OPNAMES[@]}"; do
    n=${OPNAMES[$i]}
    { [ -d "$d/$n" ] && [ ! -L "$d/$n" ] && [ "$(stat -c '%u %a' -- "$d/$n")" = "$me 700" ]; } || return 1
    out=$(find "$d/$n" -mindepth 1) || return 1
    cnt=0; [ -z "$out" ] || cnt=$(printf '%s\n' "$out" | wc -l) || return 1
    [ "$cnt" -eq 1 ] || return 1
    f=$d/$n/$RH_AK
    { [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c '%u %a' -- "$f")" = "$me 600" ]; } || return 1
    printf '%s' "${OPKEYS[$i]}" | cmp -s -- "$f" - || return 1
    rh_nomatch -qv -E '^ssh-(ed25519|rsa) [A-Za-z0-9+/=]{20,1000}( [A-Za-z0-9@._-]{1,64})?$' "$f" || return 1
    rh_nomatch -qF -- "$HASH" "$f" || return 1
    for k in "${KEYS[@]}"; do rh_nomatch -qF -- "$k" "$f" || return 1; done
  done
}
# Persistent public-only seed tree on the mounted state volume (consumed later only as an input to an isolated scratch render).
# Verifier: the directory holds exactly `seed`; the seed tree passes the real verifier above; every key file has exactly one link.
rh_verify_topo_seed() {   # DIR
  local t=$1 me out n
  me=$(id -u) || return 1
  { [ -d "$t" ] && [ ! -L "$t" ] && [ "$(stat -c '%u %a' -- "$t")" = "$me 700" ]; } || return 1
  out=$(find "$t" -mindepth 1 -maxdepth 1) || return 1
  [ "$out" = "$t/seed" ] || return 1
  rh_verify_staged_tree "$t/seed" || return 1
  for n in "${OPNAMES[@]}"; do [ "$(stat -c %h -- "$t/seed/$n/$RH_AK")" = 1 ] || return 1; done
}
# Stage on the SAME verified state volume: exclusive private directory (mkdir without -p fails on any collision, leaving prior state alone).
# The mounted state volume is the verified one: mounted (exactly), the expected source partition and the expected PARTUUID.
rh_state_bound() {   # MOUNTPOINT
  rh_mnt_state "$1" || return 1
  [ "$(findmnt -n -o SOURCE --mountpoint "$1")" = "$PART" ] || return 1
  [ "$(blkid -s PARTUUID -o value "$PART" | tr 'A-F' 'a-f')" = "$STATE_GUID" ] || return 1
}
# Identity snapshot: device:inode of WORK, the state mountpoint root, the topology dir, seed dir and every entry dir and key file (lstat, never
# followed). Any stat failure fails the snapshot. Equality of two snapshots means the SAME objects on the SAME volume (single-writer assumption).
rh_topo_snapshot() {
  local t=$WORK/state/$RH_TOPO p n id
  for p in "$WORK" "$WORK/state" "$t" "$t/seed"; do
    id=$(stat -c '%d:%i' -- "$p") || return 1
    printf '%s %s\n' "$p" "$id"
  done
  for n in "${OPNAMES[@]}"; do
    for p in "$t/seed/$n" "$t/seed/$n/$RH_AK"; do
      id=$(stat -c '%d:%i' -- "$p") || return 1
      printf '%s %s\n' "$p" "$id"
    done
  done
}
# Stage on the SAME verified state volume: exclusive private directory (mkdir without -p fails on any collision, leaving prior state alone).
# The identity record is taken ONLY after the whole tree verified; before that OWN_TOPO=1 with an empty record means "acquired but not proven".
rh_stage_topo_seed() {
  local s=$WORK/state t
  t=$s/$RH_TOPO
  RH_TOPO_REC=""
  rh_state_bound "$s" || return 1
  mkdir -m 0700 -- "$t" || return 1
  OWN_TOPO=1
  stage_operator_seed_tree "$t" || return 1
  rh_verify_topo_seed "$t" || return 1
  RH_TOPO_REC=$(rh_topo_snapshot) || { RH_TOPO_REC=""; return 1; }
  [ -n "$RH_TOPO_REC" ] || return 1
}
# Rollback of ONLY what this run positively owns AND can still prove is the same object: every precondition is checked BEFORE the first
# deletion, and any failure refuses (returns 1, OWN_TOPO stays 1, nothing touched). Preconditions: an identity record exists (acquisition
# completed), the state volume is currently the verified mount (an unmounted or different volume refuses), the full tree still verifies
# exactly (bytes, modes, single links, no extras), and the current identity snapshot equals the recorded one (replaced files, moved or replaced
# ancestors and a different mount all differ). Then named files and directories are removed one by one (no recursion, no glob).
# Assumptions: disposable, private, single-writer volume; no concurrent actor between the check and the removal.
rh_rollback_topo_seed() {
  local t=$WORK/state/$RH_TOPO rc=0 n f d now
  [ "${OWN_TOPO:-0}" = 1 ] || return 0
  [ -n "${RH_TOPO_REC:-}" ] || return 1
  rh_state_bound "$WORK/state" || return 1
  rh_verify_topo_seed "$t" || return 1
  now=$(rh_topo_snapshot) || return 1
  [ "$now" = "$RH_TOPO_REC" ] || return 1
  for n in "${OPNAMES[@]}"; do
    f=$t/seed/$n/$RH_AK; d=$t/seed/$n
    rm -f -- "$f" || rc=1
    rmdir -- "$d" || rc=1
  done
  rmdir -- "$t/seed" || rc=1
  rmdir -- "$t" || rc=1
  [ "$rc" -ne 0 ] || { OWN_TOPO=0; RH_TOPO_REC=""; }
  return "$rc"
}
{ [ "${#OPNAMES[@]}" -ge 1 ] && [ "${#KEYS[@]}" -ge 1 ]; } || fail "seed parse produced no operator or admin data"
mkdir -m 0700 "$OPS_SCR" || fail "private seed scratch already exists or cannot be created"
stage_operator_seed_tree "$OPS_SCR" || fail "seed tree staging refused"
rh_verify_staged_tree "$OPS_SCR/seed" || fail "staged seed tree does not match the verified seed"
rm -rf -- "$OPS_SCR" || fail "cannot remove the staged seed tree"
{ [ ! -e "$OPS_SCR" ] && [ ! -L "$OPS_SCR" ]; } || fail "staged seed tree still present"
ok SEED_VERIFIED

# ---- composition (actual installer helpers) BEFORE flatcar-install ----
@@KEYS@@
@@STATEBLK@@
@@SJB@@
@@HOME@@
@@HOMEUNIT@@
@@RENDER@@
@@COMPOSE@@
@@PPS@@
compose_per_identity_node_config "$JBASSETS" "$STAGE/jumpbox-image" "$WORK" "$WORK/config.ign" "$HASH" "$KEYS_JSON" "$HOSTN" "$STATE_GUID" \
  "$K3S_SUM_SRC" "$MOUNT_SRC" "$SCRUB_SRC"
[ -s "$WORK/config.ign" ] && [ ! -L "$WORK/config.ign" ] || fail "composed node config missing"
ok CONFIG_COMPOSED

# ---- disk write (exact installer text), after the target is proven once more ----
rh_target_gate # gate-2
@@DISKWRITE@@
ok DISK_WRITTEN

# ---- the REAL mounted-state helper on the freshly mounted bound state ----
JB_DIGEST=$(jq -r '.artifacts[] | select(.name=="jumpbox-image") | .sha256' "$TRUST")
[[ $JB_DIGEST =~ ^[0-9a-f]{64}$ ]] || fail "trusted jumpbox-image digest malformed"
ARC=$WORK/pi-layout/hoss-jumpbox-image.tar
{ [ -f "$ARC" ] && [ ! -L "$ARC" ] && [ "$(sha256sum <"$ARC" | cut -d' ' -f1)" = "$JB_DIGEST" ]; } || fail "composed archive does not match the trusted digest"
prepare_mounted_state_for_rehearsal "$WORK/state" "$ARC" "$JB_DIGEST" "$STATE_GUID" "$HOME_MIB" "$HOME_INODES" || fail "mounted-state preparation refused"
rh_stage_topo_seed || fail "persistent seed staging refused"
sync || fail "cannot sync the staged persistent seed"
rh_verify_topo_seed "$WORK/state/$RH_TOPO" || fail "persistent seed tree differs before unmount"
ok STATE_PREPARED

sync; umount "$WORK/state" || fail "cannot unmount the state"
rh_confirm_unmounted "$WORK/state" || fail "state not confirmed unmounted after umount"
ok UNMOUNTED
mount -o nosuid,nodev "$PART" "$WORK/state" || fail "cannot remount the state"
[ "$(findmnt -n -o SOURCE --mountpoint "$WORK/state")" = "$PART" ] || fail "remount source mismatch"
[ "$(blkid -s PARTUUID -o value "$PART" | tr 'A-F' 'a-f')" = "$STATE_GUID" ] || fail "remounted partition GUID mismatch"
ok REMOUNTED

M=$WORK/state
TARF=$M/k3s/agent/images/hoss-jumpbox-image.tar
{ [ -f "$TARF" ] && [ ! -L "$TARF" ] && [ "$(sha256sum <"$TARF" | cut -d' ' -f1)" = "$JB_DIGEST" ] && [ "$(stat -c %a "$TARF")" = 600 ]; } || fail "persisted archive differs"
H=$M/jumpbox-home
{ [ -d "$M/audit" ] && [ -f "$H/home.img" ] && [ "$(stat -c %s "$H/home.img")" = $((HOME_MIB * 1048576)) ]; } || fail "persisted audit/home state differs"
read -r blocks bsz < <(stat -c '%b %B' "$H/home.img")
[ $((blocks * bsz)) -ge $((HOME_MIB * 1048576)) ] || fail "home.img is not fully allocated after remount"
{ [ -f "$H/limits" ] && [ ! -L "$H/limits" ] && [ "$(stat -c '%u:%a:%h:%s' "$H/limits")" = "0:600:1:11" ]; } || fail "limits record missing or has wrong owner, mode, links or size after remount"
cmp -s "$H/limits" <(echo "128 4096 8") || fail "limits record bytes are not the fixed defaults after remount"
[ "$(ls -A "$H" | sort | tr '\n' ' ')" = "home.img limits size-bytes " ] || fail "unexpected entries in jumpbox-home after remount"
[ "$(cat "$M/instance-id")" = "$INSTANCE_ID" ] || fail "instance-id differs"
echo "$K3S_SHA  $M/bin/k3s" | sha256sum --check --status || fail "persisted k3s differs"
rh_verify_topo_seed "$M/$RH_TOPO" || fail "persistent seed tree differs after remount"
ok STATE_VERIFIED
sync; umount "$WORK/state" || fail "cannot unmount at the end"
rh_confirm_unmounted "$WORK/state" || fail "state not confirmed unmounted at the end"
ok FINAL_UNMOUNT
emit 'HOSS-RH[%s]: RESULT PASS\n' "$N"
exit 0
'''

SLICE_PLACEHOLDERS = ("PAYLOAD", "SEEDPARSE", "SOS", "KEYS", "STATEBLK", "SJB", "HOME", "HOMEUNIT", "RENDER", "COMPOSE", "PPS", "DISKWRITE")


def guest_script(nonce, diskser, mediaser, seed_sha, installer_text, with_slices=True):
    for k, v in (("NONCE", nonce), ("DISKSER", diskser), ("MEDIASER", mediaser), ("SEED_SHA", seed_sha)):
        if not VALUE_RE.fullmatch(v):
            raise ValueError(f"unsafe value for {k}")
    if diskser == mediaser:
        raise ValueError("target and media serials must differ")
    if not re.fullmatch(r"[0-9a-f]{64}", seed_sha):
        raise ValueError("seed digest must be 64 lowercase hex characters")
    want = json.dumps([[n, p] for n, p in ARTIFACTS], separators=(",", ":"))
    if "'" in want or "@@" in want:
        raise ValueError("artifact table is not safe to embed")
    s = GUEST
    for k, v in (("NONCE", nonce), ("DISKSER", diskser), ("MEDIASER", mediaser), ("DISK_BYTES", str(DISK_BYTES)), ("SEED_SHA", seed_sha),
                 ("MIB", str(HOME_MIB)), ("INODES", str(HOME_INODES)), ("SEED_MAX", str(SEED_MAX)), ("LAYOUT", LAYOUT), ("WANT", want),
                 ("STEPLIST", " ".join(STEPS))):
        s = s.replace(f"@{k}@", v)
    sl = build_slices(installer_text) if with_slices else {k: "" for k in SLICE_PLACEHOLDERS}
    for name in SLICE_PLACEHOLDERS:
        if s.count(f"@@{name}@@") != 1:
            raise DriftError(f"template placeholder {name} is not unique")
    for name in SLICE_PLACEHOLDERS:
        s = s.replace(f"@@{name}@@", sl[name].rstrip("\n"))
    return s


def make_trust(shas, state_min_gib=STATE_MIN_GIB, label="HOSS-STATE", host="hoss-appliance"):
    """The internal per-identity/v1 trust anchor, built by the real builder helper. shas: {artifact name: sha256}."""
    if sorted(shas) != sorted(n for n, _ in ARTIFACTS):
        raise ValueError("exactly the four pinned artifacts are required")
    params = {"state_min_gib": state_min_gib, "state_partition_label": label, "hostname_default": host, "jumpbox_layout": LAYOUT}
    return payload.trust_bytes([(n, p, shas[n]) for n, p in ARTIFACTS], params)


LIVE_MASKED_UNIT = "serial-getty@ttyS0.service"

UNIT = """[Unit]
Description=HOSS installed-disk rehearsal guest (standalone, no network)
After=systemd-udev-settle.service
Wants=systemd-udev-settle.service

[Service]
Type=oneshot
ExecStart=/usr/bin/unshare --mount --propagation unchanged -- /opt/hoss/rehearsal-guest.sh
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
"""


def carried_assets(live_ign, trust):
    """Strictly validate the builder's exact live Ignition bytes and return ONLY its four per-identity asset entries, verbatim.

    Nothing is reconstructed, extracted or read from disk: the entries come from the same Ignition bytes the caller already bound to
    the builder's OEM. Refuses (DriftError) on any deviation: unknown keys, missing/extra/duplicate/legacy files, other modes,
    overwrite != true, non-inline data sources, or a trust entry that differs from `trust`."""
    try:
        ign = json.loads(live_ign)
    except (ValueError, TypeError) as e:
        raise DriftError("live Ignition is not valid JSON") from e
    if not isinstance(ign, dict) or set(ign) != {"ignition", "storage", "systemd"}:
        raise DriftError("live Ignition has unexpected top-level keys")
    st = ign["storage"]
    if not isinstance(st, dict) or set(st) != {"files"} or not isinstance(st["files"], list):
        raise DriftError("live Ignition storage is not exactly a file list")
    units = ign["systemd"].get("units") if isinstance(ign["systemd"], dict) else None
    if not isinstance(units, list) or [u.get("name") if isinstance(u, dict) else None for u in units] != ["hoss-install.service"]:
        raise DriftError("live Ignition units are not exactly the installer unit")
    expected = {"/opt/hoss/hoss-install.sh": 0o755, "/opt/hoss/trust.json": 0o444}
    for name, dest, mode in payload.PER_IDENTITY_ASSETS:
        if dest != f"{JBASSETS_DIR}/{name}":
            raise DriftError("asset destination contract changed")
        expected[dest] = mode
    files = st["files"]
    paths = [x.get("path") if isinstance(x, dict) else None for x in files]
    if len(set(paths)) != len(paths):
        raise DriftError("live Ignition has duplicate file entries")
    if sorted(map(str, paths)) != sorted(expected):
        raise DriftError("live Ignition file set is not exactly installer, trust and the four per-identity assets")
    by = {}
    for x in files:
        if set(x) != {"path", "mode", "overwrite", "contents"} or type(x["mode"]) is not int or x["mode"] != expected[x["path"]]:
            raise DriftError("live Ignition entry has unexpected fields or mode")
        c = x["contents"]
        if x["overwrite"] is not True or not isinstance(c, dict) or set(c) != {"source"} or not isinstance(c["source"], str) \
                or not c["source"].startswith("data:,"):
            raise DriftError("live Ignition entry is not an inline overwrite data source")
        by[x["path"]] = x
    if unquote(by["/opt/hoss/trust.json"]["contents"]["source"][len("data:,"):]).encode() != trust:
        raise DriftError("live Ignition trust differs from the verified trust")
    return [json.loads(json.dumps(by[dest])) for _n, dest, _m in payload.PER_IDENTITY_ASSETS]


def build_ignition(script, trust, seed, live_ign):
    """OEM Ignition for the later live boot: trust anchor, the four per-identity asset entries carried VERBATIM from the verified builder
    live Ignition (live_ign), the pinned seed and the guest script. No fallback: live_ign is required."""
    def f(path, mode, raw):
        return {"path": path, "mode": mode, "overwrite": True, "contents": {"source": "data:," + quote(raw.decode(), safe="")}}
    files = [f("/opt/hoss/rehearsal-guest.sh", 0o700, script.encode()), f("/opt/hoss/trust.json", 0o444, trust),
             f("/opt/hoss/rehearsal-seed.yaml", 0o600, seed)]
    files.extend(carried_assets(live_ign, trust))
    ign = {"ignition": {"version": "3.3.0"}, "storage": {"files": files},
           # The live diagnostic owns ttyS0 exclusively: the live serial getty is masked in THIS (live-only) OEM Ignition. The installed
           # disk is written by flatcar-install with a different config, so its getty is untouched.
           "systemd": {"units": [{"name": "hoss-installed-rehearsal.service", "enabled": True, "contents": UNIT},
                                 {"name": LIVE_MASKED_UNIT, "mask": True}]}}
    return (json.dumps(ign, indent=1, sort_keys=True) + "\n").encode()


def evaluate_serial(text, nonce):
    """(ok, reason): the exact STEP/RESULT/END markers once each in order; NOTE lines ignored; foreign nonce or FAIL fails."""
    pre = f"HOSS-RH[{nonce}]: "
    got = []
    for line in text.replace("\r", "").split("\n"):
        if line.startswith(pre):
            body = line[len(pre):].rstrip()
            if not body.startswith("NOTE "):
                got.append(body)
        elif "HOSS-RH[" in line:
            return False, "marker line with a foreign nonce or position (possible spoof)"
    for g in got:
        if g.startswith("FAIL"):
            return False, "guest reported: " + g
    if got != EXPECTED:
        return False, "marker sequence differs from the expected one"
    return True, "ok"


HINT_RE = re.compile(r"hint last_ok=([A-Za-z_]+) next=([A-Za-z_]+) status=([0-9]{1,3}) clean_bad=([01])")


def serial_summary(text, nonce):
    """Bounded nonsecret facts from the live serial, valid even for a partial/timed-out run: the last completed STEP marker, whether
    FAIL/END were seen, and the guest's own hint (stage names + status numbers only). Only this run's nonce is read."""
    pre = f"HOSS-RH[{nonce}]: "
    last, fail, end, hint = "none", False, None, None
    for line in text.replace("\r", "").split("\n"):
        if not line.startswith(pre):
            continue
        body = line[len(pre):].rstrip()
        m = re.fullmatch(r"STEP ([A-Z_]+) OK", body)
        if m and m.group(1) in STEPS:
            last = m.group(1)
        elif body.startswith("FAIL"):
            fail = True
        elif re.fullmatch(r"END rc=[0-9]{1,3}", body):
            end = body[len("END rc="):]
        else:
            h = HINT_RE.fullmatch(body[len("NOTE "):]) if body.startswith("NOTE ") else None
            if h and h.group(1) in STEPS + ("none",) and h.group(2) in STEPS + ("none",):
                hint = {"last_ok": h.group(1), "next": h.group(2), "status": int(h.group(3)), "clean_bad": h.group(4) == "1"}
    return {"last_marker": last, "fail_seen": fail, "end_rc": end, "guest_hint": hint}


def main(argv=None):
    p = argparse.ArgumentParser(description="Generate (never run) the private installed-disk rehearsal guest script.")
    p.add_argument("--seed", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    if os.path.exists(a.out) or os.path.islink(a.out):
        print("installed-rehearsal: REFUSED: --out must not exist", file=sys.stderr)
        return 2
    if os.path.islink(a.seed) or not os.path.isfile(a.seed):
        print("installed-rehearsal: REFUSED: --seed must be a regular file", file=sys.stderr)
        return 2
    seed = open(a.seed, "rb").read()
    if not 0 < len(seed) <= SEED_MAX:
        print("installed-rehearsal: REFUSED: seed empty or too large", file=sys.stderr)
        return 2
    nonce, dser, mser = secrets.token_hex(8), "HOSSIRD" + secrets.token_hex(7)[:13], "HOSSIRM" + secrets.token_hex(7)[:13]
    try:
        text = open(INSTALLER).read()
        script = guest_script(nonce, dser, mser, hashlib.sha256(seed).hexdigest(), text)
    except (DriftError, ValueError) as e:
        print(f"installed-rehearsal: REFUSED: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(script)
    print(json.dumps({"script_sha256": hashlib.sha256(script.encode()).hexdigest(), "installer_sha256": hashlib.sha256(text.encode()).hexdigest(),
                      "nonce": nonce, "disk_serial": dser, "media_serial": mser, "vm_launched": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
