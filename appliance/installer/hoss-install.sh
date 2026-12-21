#!/bin/bash
# HOSS appliance installer (runs inside the Flatcar live ISO environment).
# Public, secret-free. Identity arrives only via the operator-held HOSS-SEED volume (#79 ADR §7).
# Contract: nothing is written to any disk before the seed digest is verified on the console.
set -euo pipefail
umask 077

MEDIA=/run/hoss-media
CON=${HOSS_CONSOLE:-ttyS0}
for a in $(cat /proc/cmdline); do case "$a" in hoss.console=*) CON=${a#hoss.console=};; esac; done
LOG=/run/hoss-install.log
WORK=/run/hoss-install
SEED_MAX=65536

# Take over the console so the digest prompt is not raced by a getty.
systemctl stop "serial-getty@${CON}.service" "getty@${CON}.service" 2>/dev/null || true
if [ -c "/dev/${CON}" ]; then exec <"/dev/${CON}" >"/dev/${CON}" 2>&1; fi

say()  { printf 'HOSS-INSTALL: %s\n' "$*" | tee -a "$LOG"; }
fail() { printf 'HOSS-INSTALL: REFUSED: %s\n' "$*" | tee -a "$LOG"; rm -rf "$WORK"; exit 1; }
cleanup() { umount "$WORK/seedmnt" 2>/dev/null || true; rm -rf "$WORK/seed.yaml" "$WORK/seed.env" "$WORK/config.ign"; }
trap cleanup EXIT
mkdir -p "$WORK/seedmnt"

# ---- 1. media + payload verification (against the manifest embedded in the ISO) ----
for _ in $(seq 1 60); do
  dev=$(blkid -t LABEL=HOSS-ISO -o device 2>/dev/null | head -n1 || true)
  [ -n "$dev" ] && break; sleep 1
done
[ -n "${dev:-}" ] || fail "install media (label HOSS-ISO) not found"
mkdir -p "$MEDIA"; mountpoint -q "$MEDIA" || mount -o ro "$dev" "$MEDIA"
MAN="$MEDIA/hoss/manifest.json"; PARAMS="$MEDIA/hoss/install-params.json"
[ -r "$MAN" ] && [ -r "$PARAMS" ] || fail "embedded manifest or install params missing"
say "verifying payload digests (this reads the whole payload once)"
while IFS=$'\t' read -r name path sha; do
  [ -f "$MEDIA/$path" ] || fail "payload file missing: $name"
  got=$(sha256sum "$MEDIA/$path" | cut -d' ' -f1)
  [ "$got" = "$sha" ] || fail "payload digest mismatch: $name"
done < <(jq -r '.artifacts[] | [.name, .path_in_iso, .sha256] | @tsv' "$MAN")
say "payload digests OK"
STATE_MIN_GIB=$(jq -r '.state_min_gib' "$PARAMS")
STATE_LABEL=$(jq -r '.state_partition_label' "$PARAMS")
HOST_DEFAULT=$(jq -r '.hostname_default' "$PARAMS")
IMG=$(jq -r '.artifacts[] | select(.name=="flatcar-image") | .path_in_iso' "$MAN")
K3S=$(jq -r '.artifacts[] | select(.name=="k3s-binary") | .path_in_iso' "$MAN")
AIR=$(jq -r '.artifacts[] | select(.name=="k3s-airgap-images") | .path_in_iso' "$MAN")
AIR_BASE=$(basename "$AIR")

# ---- 2. seed: locate, bound, read ONCE, authenticate before any use ----
seeds=$(blkid -t LABEL=HOSS-SEED -o device 2>/dev/null || true)
[ -n "$seeds" ] || fail "no seed volume (label HOSS-SEED) attached; the installer never uses a default credential"
[ "$(echo "$seeds" | wc -l)" -eq 1 ] || fail "more than one HOSS-SEED volume attached"
mount -o ro "$seeds" "$WORK/seedmnt" || fail "cannot mount seed volume"
[ -f "$WORK/seedmnt/seed.yaml" ] || fail "seed volume has no file named exactly seed.yaml"
size=$(stat -c %s "$WORK/seedmnt/seed.yaml")
[ "$size" -gt 0 ] && [ "$size" -le "$SEED_MAX" ] || fail "seed.yaml empty or larger than $SEED_MAX bytes"
cp "$WORK/seedmnt/seed.yaml" "$WORK/seed.yaml"; umount "$WORK/seedmnt"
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
section=""; subsec=""; lineno=0
while IFS= read -r line || [ -n "$line" ]; do
  lineno=$((lineno+1)); line=${line%$'\r'}
  case "$line" in ''|'#'*) continue;; esac
  case "$line" in *$'\t'*) fail "seed.yaml line $lineno: tabs not allowed";; esac
  unq() { local v=$1; v=${v#\"}; v=${v%\"}; v=${v#\'}; v=${v%\'}; printf '%s' "$v"; }
  if   [[ $line =~ ^admin:[[:space:]]*$ ]]; then section="admin"; subsec=""
  elif [[ $line =~ ^hostname:[[:space:]]*(.+)$ ]]; then section=""; HOSTN=$(unq "${BASH_REMATCH[1]}")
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
INSTANCE_ID=$(cat /proc/sys/kernel/random/uuid)
[ -n "$HOSTN" ] || HOSTN="${HOST_DEFAULT}-${INSTANCE_ID:0:8}"
[[ $HOSTN =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || fail "hostname must be a lowercase RFC1123 label"
say "seed accepted: ${#KEYS[@]} ssh key(s); hostname=$HOSTN; instance-id=$INSTANCE_ID"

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
KEYS_JSON=$(printf '%s\n' "${KEYS[@]}" | jq -R . | jq -s .)
jq -n --arg hash "$HASH" --argjson keys "$KEYS_JSON" --arg host "$HOSTN" --arg label "$STATE_LABEL" '
{ ignition:{version:"3.3.0"},
  passwd:{users:[ {name:"root",passwordHash:$hash}, {name:"core",sshAuthorizedKeys:$keys} ]},
  storage:{files:[
    {path:"/etc/hostname",mode:420,overwrite:true,contents:{source:("data:,"+$host)}},
    {path:"/etc/profile.d/hoss.sh",mode:420,overwrite:true,contents:{source:"data:,export%20PATH%3D%24PATH%3A%2Fvar%2Flib%2Fhoss%2Fbin%0A"}}
  ]},
  systemd:{units:[
    {name:"var-lib-hoss.mount",enabled:true,contents:("[Unit]\nDescription=HOSS state\n[Mount]\nWhat=/dev/disk/by-label/"+$label+"\nWhere=/var/lib/hoss\nType=ext4\nOptions=noatime\n[Install]\nWantedBy=local-fs.target\n")},
    {name:"hoss-k3s.service",enabled:true,contents:("[Unit]\nDescription=HOSS single-node k3s\nAfter=network-online.target var-lib-hoss.mount\nRequires=var-lib-hoss.mount\nWants=network-online.target\nConditionPathExists=/var/lib/hoss/bin/k3s\n[Service]\nType=notify\nKillMode=process\nDelegate=yes\nLimitNOFILE=1048576\nRestart=always\nRestartSec=5\nExecStart=/var/lib/hoss/bin/k3s server --data-dir=/var/lib/hoss/k3s --disable=servicelb --disable=traefik --node-name="+$host+"\n[Install]\nWantedBy=multi-user.target\n")}
  ]}
}' > "$WORK/config.ign"
chmod 600 "$WORK/config.ign"

# ---- 6. write disk: Flatcar image + per-node Ignition, then state partition ----
say "installing Flatcar image to $DISK"
flatcar-install -d "$DISK" -i "$WORK/config.ign" -f "$MEDIA/$IMG" >>"$LOG" 2>&1 || fail "flatcar-install failed (see serial log)"
sgdisk -e "$DISK" >>"$LOG" 2>&1
sgdisk -n 10:0:0 -t 10:8300 -c "10:$STATE_LABEL" "$DISK" >>"$LOG" 2>&1 || fail "cannot create state partition"
partprobe "$DISK"; udevadm settle
case "$DISK" in *[0-9]) PART="${DISK}p10";; *) PART="${DISK}10";; esac
mkfs.ext4 -q -F -L "$STATE_LABEL" "$PART"
mkdir -p "$WORK/state"; mount "$PART" "$WORK/state"
mkdir -p "$WORK/state/bin" "$WORK/state/k3s/agent/images"
cp "$MEDIA/$K3S" "$WORK/state/bin/k3s"; chmod 755 "$WORK/state/bin/k3s"
cp "$MEDIA/$AIR" "$WORK/state/k3s/agent/images/$AIR_BASE"
printf '%s\n' "$INSTANCE_ID" > "$WORK/state/instance-id"
sync; umount "$WORK/state"
rm -rf "$WORK/seed.yaml" "$WORK/seed.env"
say "COMPLETE: remove the install media and the seed volume, then boot from disk"
sync; systemctl --no-block poweroff; exit 0
