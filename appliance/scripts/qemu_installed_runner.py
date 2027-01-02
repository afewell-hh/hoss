#!/usr/bin/env python3
"""#83 MANUAL host diagnostic (never called by CI or the product; UNRUN when authored): can the accepted private installed-disk
rehearsal guest prepare a disk that then boots twice, disk-only, with no installation inputs?

    qemu_installed_runner.py --cache CACHE_DIR --archive hoss-jumpbox-image.tar --sha256 ARCHIVE_SHA256 --out NEW_EVIDENCE_DIR
                             [--max-seconds N] [--mem MIB] [--no-kvm]

Host: unprivileged Ubuntu with KVM, OVMF, xorriso, qemu-system-x86_64, openssl, ssh-keygen and gpg. Nothing is downloaded: the pinned example
config (examples/hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml, Flatcar 4757.2.6) is resolved OFFLINE from --cache (hossfab.artifacts.resolve:
sha256 of all four upstream inputs, GPG signature where the pin carries one) and the --archive is digest-checked against --sha256.

What it does (reusing, unmodified: qemu_installed_rehearsal = guest generator/markers, qemu_state_rehearsal = isolated direct-kernel
live boot argv/teardown, qemu_offline_boot_test = Lab/guarded cleanup/serial/boot_installed/readiness/leak checks):
  1. trust: the exact internal builder (build.assemble_payload, layout per-identity/v1) must equal the generator's trust bytes;
  2. a private data ISO labelled HOSS-ISO with exactly the four payload paths, a generated OEM overlay and an EPHEMERAL seed with a fresh test
     identity (seed, password and keys stay in the private scratch dir and are redacted/never written to evidence);
  3. ONE fresh private 60 GiB sparse raw disk (unique matching virtio serial), the media read-only, no caller disk, no shared tree;
  4. isolated live boot (no NIC, no forwards) -> exact guest serial markers, exit 0, verified teardown of the owned process group;
  5. disk-only UEFI boot twice (no kernel/initrd/seed/media arguments; #82 restricted networking WITHOUT forwards), each: state mount,
     k3s Ready, both core images + the jumpbox archive imported, guest egress blocked, no failed units, no secret leaks;
     both boots: distinct boot ids, same instance, same state binding (PARTUUID/label/disk serial), persistent marker,
     home on its own loop filesystem, actual audit path/policy, hoss-state -> home -> k3s dependencies, NO operator activation.
Bounded by --max-seconds (SIGALRM watchdog + per-phase deadlines), no retry. Every guest, helper process and scratch file is torn down and
verified on success, failure and interruption. Boot2 only additionally proves ONE synthetic A2 home slot (guest-only, disposable, no purge, no persistence claim).
Not a product, activation, SSH, operator, topology or two-instance acceptance.
Exit: 0 pass, 1 failed, 2 refused (nothing created). Python 3 standard library plus the repo's own modules.
"""
import argparse
from pathlib import Path
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
APPLIANCE = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, APPLIANCE)
import qemu_installed_rehearsal as R      # noqa: E402  guest generator, markers, trust, OEM ignition
import qemu_offline_boot_test as O        # noqa: E402  Lab, guarded, boot_installed, verify_node, leak scan ...
import qemu_state_rehearsal as S          # noqa: E402  isolated live argv, oem cpio, run_vm/teardown/verified_gone
from hossfab import artifacts, build as _build, config, payload   # noqa: E402
from hossfab.errors import HossfabError   # noqa: E402

EXAMPLE = os.path.join(APPLIANCE, "examples", "hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml")
UPSTREAM = ["flatcar-live-iso", "flatcar-image", "k3s-binary", "k3s-airgap-images"]
SIGNED = {"flatcar-live-iso", "flatcar-image"}   # the pins that carry a GPG signature; the k3s pins are digest-only upstream
TOOLS = ("xorriso", "qemu-system-x86_64", "openssl", "ssh-keygen", "gpg")
DEFAULT_SECONDS, MAX_SECONDS_CAP, MIN_SECONDS = 5400, 7200, 600
LIVE_SECONDS = 2400
LIVE_MEM_MIB = 6144
SHA_RE = re.compile(r"[0-9a-f]{64}")
UUID_ANY = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
JB_TAG = "localhost/hoss-jumpbox:appliance"
FRONT_TAG = "localhost/hoss-front:appliance"
HOME_MNT ="/var/lib/hoss/jumpbox-home/mnt"
HOME_IMG = "/var/lib/hoss/jumpbox-home/home.img"
AUDIT_LOG = "/var/lib/hoss/audit/audit.log"
AUDIT_POLICY = "/etc/hoss/jumpbox/audit-policy.yaml"
FORBIDDEN_NS = ("hoss-front", "hoss-backend", "hoss-jumpbox")
FORBIDDEN_UNITS = ("hoss-jumpbox-reconcile.service", "hoss-jumpbox-reconcile.timer")
REQUIRED_UNITS = ("hoss-state.service", "hoss-jumpbox-home.service", "hoss-k3s.service", "hoss-scrub.service")


class Refused(Exception):
    """Unsafe or unsatisfiable precondition: nothing may be created/launched."""


# ------------------------------------------------------------------------------------------------------------------ preflight
def preflight(a, which=shutil.which, kvm_ok=lambda: os.access("/dev/kvm", os.R_OK | os.W_OK), euid=os.geteuid, ovmf=lambda: (O.OVMF_CODE, O.OVMF_VARS)):
    """Problems (empty = proceed). Nothing is created before this passes."""
    errs = []
    if euid() == 0:
        errs.append("must run unprivileged (not root)")
    if not SHA_RE.fullmatch(a.sha256 or ""):
        errs.append("--sha256 must be 64 lowercase hex characters")
    if not a.archive or os.path.islink(a.archive) or not os.path.isfile(a.archive) or os.path.getsize(a.archive) == 0:
        errs.append("--archive must be an existing non-empty regular file (not a symlink)")
    if not a.cache or os.path.islink(a.cache) or not os.path.isdir(a.cache):
        errs.append("--cache must be an existing directory (not a symlink)")
    if not a.out or os.path.lexists(a.out):
        errs.append("--out must not exist (a new evidence directory is created)")
    elif a.archive and os.path.abspath(a.archive).startswith(os.path.abspath(a.out) + os.sep):
        errs.append("--archive must not live inside --out")
    for t in TOOLS:
        if not which(t):
            errs.append(f"missing tool: {t}")
    code, vars_ = ovmf()
    if not code or not vars_:
        errs.append("OVMF code/vars not found")
    if not getattr(a, "no_kvm", False) and not kvm_ok():
        errs.append("/dev/kvm is not accessible (KVM is required)")
    ms, mem = a.max_seconds, a.mem
    if not isinstance(ms, int) or isinstance(ms, bool) or not MIN_SECONDS <= ms <= MAX_SECONDS_CAP:
        errs.append(f"--max-seconds must be an integer from {MIN_SECONDS} to {MAX_SECONDS_CAP}")
    if not isinstance(mem, int) or isinstance(mem, bool) or not 2048 <= mem <= 32768:
        errs.append("--mem must be an integer MiB from 2048 to 32768")
    return errs


# ------------------------------------------------------------------------------------------------------------------ offline inputs
def resolve_inputs(cache, resolver=artifacts.resolve, example=EXAMPLE):
    """OFFLINE resolution of the pinned example: digest (+signature where pinned) of all four upstream inputs. Returns (doc, resolved)."""
    doc, _raw = config.load(example)
    if [a["name"] for a in doc["artifacts"]] != UPSTREAM:
        raise Refused("the example no longer lists exactly the four expected upstream inputs")
    if doc["versions"]["flatcar"] != "v" + S.FLATCAR_VERSION:
        raise Refused("the example is not the pinned Flatcar release")
    doc["build"] = dict(doc["build"], cache_dir=os.path.abspath(cache), offline=True)
    for a in doc["artifacts"]:
        if (a["name"] in SIGNED) != bool(a.get("signature")):
            raise Refused(f"signature pinning of {a['name']} changed")
    live = next(a for a in doc["artifacts"] if a["name"] == "flatcar-live-iso")
    if live["sha256"] != S.ISO_SHA256:
        raise Refused("example live ISO digest differs from the one pinned by the live-boot module")
    try:
        res = resolver(doc, os.path.dirname(example))
    except HossfabError as e:
        raise Refused(f"offline resolution failed: {e}")
    for n in UPSTREAM:
        if n not in res or not SHA_RE.fullmatch(res[n]["sha256"]):
            raise Refused(f"input {n} was not resolved")
        if (n in SIGNED) != bool(res[n].get("signature_verified")):
            raise Refused(f"input {n}: signature verification state is not as pinned")
    return doc, res


def resolve_archive(archive, dst, expected, producer=None):
    """Producer is a CI attribution, never a signature or a download location."""
    if producer is not None and not re.fullmatch(
            r"https://github[.]com/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*"
            r"#source_sha=[0-9a-f]{40}&member=hoss-jumpbox-image[.]tar", producer):
        raise Refused("invalid archive producer")
    digest = S.copy_hashed(archive, dst)
    os.chmod(dst, 0o400)
    if digest != expected:
        raise Refused("archive does not match --sha256")
    return {"path": dst, "size": os.stat(dst).st_size, "sha256": digest,
            "source": producer or "urn:sha256:" + digest, "signature_verified": False}


def internal_payload(doc, res, epoch=S.EPOCH):
    """(trust, oem, live_ignition) from the exact internal builder (build.assemble_payload, per-identity layout).

    trust must equal the generator's trust bytes, and the builder's OEM must be byte-identical to the OEM this harness would build from
    payload.live_ignition(trust) at S.EPOCH. That binds the live Ignition bytes (installer, trust and the four assets) to the builder's
    own packaging, so drift in asset files/paths/modes is refused before any guest launch."""
    _art, _params, trust, oem = _build.assemble_payload(doc, res, epoch, layout=payload.JUMPBOX_LAYOUT)
    if list(_art.items()) != R.ARTIFACTS:
        raise Refused("builder paths differ from rehearsal media")
    shas = {n: res[n]["sha256"] for n, _ in R.ARTIFACTS}
    if trust != R.make_trust(shas, state_min_gib=doc["node"]["disk"]["state_min_gib"],
                             label=doc["node"]["disk"]["state_partition_label"], host=doc["node"]["hostname_default"]):
        raise Refused("builder trust differs from the generator's trust bytes")
    live = payload.live_ignition(trust)
    if S.oem_cpio_gz(live) != oem:
        raise Refused("builder OEM differs from the OEM built from its live Ignition (packaging drift)")
    try:
        R.carried_assets(live, trust)      # contract check before anything is built from it
    except R.DriftError as e:
        raise Refused(f"live Ignition contract differs: {e}")
    return trust, oem, live


def internal_trust(doc, resolved, epoch=S.EPOCH):
    """The exact internal builder trust (see internal_payload)."""
    return internal_payload(doc, resolved, epoch)[0]


# ------------------------------------------------------------------------------------------------------------------ media
def media_map(resolved):
    """[(host_file, path_in_iso)] for exactly the four payload artifacts, in the builder's order."""
    return [(resolved[n]["path"], "/" + p) for n, p in R.ARTIFACTS]


def media_cmd(out_iso, pairs):
    cmd = ["xorriso", "-outdev", out_iso, "-volid", "HOSS-ISO"]
    for host, dest in pairs:
        cmd += ["-map", host, dest]
    return cmd


def parse_find(text):
    """xorriso -find output: one single-quoted path per line."""
    return sorted(l.strip().strip("'") for l in text.splitlines() if l.strip().startswith("'/"))


def parse_volid(text):
    m = re.search(r"^Volume Id\s*:\s*(\S+)\s*$", text, re.M)
    return m.group(1) if m else None


def build_media(resolved, iso, runner=subprocess.run):
    """Private data ISO HOSS-ISO with EXACTLY the four paths; verified by re-reading it."""
    pairs = media_map(resolved)
    r = runner(media_cmd(iso, pairs), capture_output=True, text=True, timeout=1200)
    if r.returncode != 0 or not os.path.isfile(iso):
        raise Refused("cannot build the private media ISO")
    f = runner(["xorriso", "-indev", iso, "-find", "/", "-type", "f"], capture_output=True, text=True, timeout=300)
    v = runner(["xorriso", "-indev", iso, "-pvd_info"], capture_output=True, text=True, timeout=300)
    if f.returncode != 0 or v.returncode != 0:
        raise Refused("cannot re-read the private media ISO")
    if parse_find(f.stdout) != sorted(d for _h, d in pairs):
        raise Refused("media ISO does not hold exactly the four payload paths")
    if parse_volid(v.stdout) != "HOSS-ISO":
        raise Refused("media ISO volume label is not HOSS-ISO")
    os.chmod(iso, 0o400)
    return [d for _h, d in pairs]


def extract_live(iso_copy, scratch, runner=subprocess.run):
    ex = os.path.join(scratch, "live")
    os.mkdir(ex, 0o700)
    for member in ("vmlinuz", "cpio.gz"):
        dst = os.path.join(ex, member)
        r = runner(["xorriso", "-osirrox", "on", "-indev", iso_copy, "-extract", f"/flatcar/{member}", dst], capture_output=True, timeout=300)
        if r.returncode != 0 or not os.path.isfile(dst) or os.path.getsize(dst) == 0:
            raise Refused(f"cannot extract /flatcar/{member} from the pinned live ISO")
    return os.path.join(ex, "vmlinuz"), os.path.join(ex, "cpio.gz")


# ------------------------------------------------------------------------------------------------------------------ seed / disk
def make_seed(lab, hasher=None):
    """Fresh test identity. Everything secret is registered for redaction and stays in memory / the private lab dir."""
    hasher = hasher or O.passwd_hash
    pw = secrets.token_urlsafe(18)
    lab.secrets_.append(pw)
    h = hasher(pw)
    lab.secrets_.append(h)
    key, pub = lab.new_keypair("rehearsal")
    if pub.split()[:2] == AD_SEED_KEY.split()[:2]:
        raise Refused("admin key must differ from the operator test key")
    # one operator carrying the existing disposable PUBLIC test key (never the admin key); the same bytes feed the digest and live Ignition
    body = (f'admin:\n  password_hash: "{h}"\n  ssh_authorized_keys:\n    - "{pub}"\n'
            f'operators:\n  - name: {AD_SEED_NAME}\n    ssh_authorized_keys:\n      - "{AD_SEED_KEY}"\n').encode()
    return {"bytes": body, "password": pw, "hash": h, "admin_key": key}


def register_adapter_seed_redaction(lab):
    """Register ONLY the disposable public AD_SEED_KEY (base64 blob and the full key line) for log redaction, so the adapter command
    echoes on the installed serial console cannot persist it. Must run AFTER the live-phase secret refusal (the live seed legitimately
    carries this key, and registering earlier would turn that into a false refusal) and BEFORE any adapter command or later exception."""
    for s in (AD_SEED_KEY.split()[1], AD_SEED_KEY):
        if s not in lab.secrets_:
            lab.secrets_.append(s)


def new_target_disk(path):
    """The ONE fresh private sparse disk (exclusive create; an existing path is refused)."""
    with open(path, "xb") as f:
        f.truncate(R.DISK_BYTES)
    os.chmod(path, 0o600)
    st = os.stat(path)
    if st.st_size != R.DISK_BYTES or st.st_blocks != 0:
        raise Refused("target disk is not a fresh sparse file of the expected size")


# ------------------------------------------------------------------------------------------------------------------ argv (isolation)
def live_argv(vmlinuz, initrd, disk, media, log, diskser, mediaser, kvm=True, mem=LIVE_MEM_MIB):
    argv = S.qemu_argv(vmlinuz, initrd, disk, media, log, diskser, mediaser, kvm=kvm)
    argv[argv.index("-m") + 1] = str(mem)
    assert_live_isolated(argv)
    return argv


def assert_live_isolated(argv):
    j = " ".join(argv)
    for bad in ("hostfwd", "-netdev", "virtfs", "-fsdev", "virtio-9p", "usb-storage", "ide-cd", "-cdrom", "-drive if=pflash", "bootindex"):
        if bad in j:
            raise Refused(f"live argv contains forbidden {bad!r}")
    if "-nodefaults" not in argv or argv[argv.index("-nic") + 1] != "none":
        raise Refused("live boot must have no default devices and no NIC")
    devs = [x for x in argv if x.startswith("virtio-blk-pci")]
    drives = [x for x in argv if x.startswith("file=") and "format=raw" in x]
    if len(devs) != 2 or len(drives) != 2:
        raise Refused("live boot must have exactly two virtio disks")
    if sum("readonly=on" in d for d in drives) != 1:
        raise Refused("exactly the media disk must be read-only")


def disk_only_argv(name, workdir, disk, vars_fd, diskser, kvm=True, mem=8192, cpus=4, ovmf_code=None):
    """UEFI boot of the installed disk ONLY: no kernel/initrd/append, no media, no seed, no forwards. #82 restricted user networking."""
    ovmf_code = ovmf_code or O.OVMF_CODE
    sock, log = os.path.join(workdir, f"{name}.sock"), os.path.join(workdir, f"{name}.serial.log")
    argv = ["qemu-system-x86_64", "-machine", "q35" + (",accel=kvm" if kvm else ""), "-cpu", "host" if kvm else "max",
            "-smp", str(cpus), "-m", str(mem), "-display", "none", "-no-reboot",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}", "-drive", f"if=pflash,format=raw,file={vars_fd}",
            "-drive", f"file={disk},if=none,id=osdisk,format=raw",
            "-device", f"virtio-blk-pci,drive=osdisk,bootindex=0,serial={diskser}",
            "-netdev", "user,id=n0,restrict=on", "-device", "virtio-net-pci,netdev=n0",
            "-chardev", f"socket,id=ser,path={sock},server=on,wait=off,logfile={log}", "-serial", "chardev:ser"]
    assert_disk_only(argv, diskser)
    return argv


def assert_disk_only(argv, diskser):
    j = " ".join(argv)
    for bad in ("-kernel", "-initrd", "-append", "-cdrom", "ide-cd", "usb-storage", "qemu-xhci", "hostfwd", "virtfs", "-fsdev", "virtio-9p"):
        if bad in j:
            raise Refused(f"disk-only argv contains forbidden {bad!r}")
    if "restrict=on" not in j:
        raise Refused("disk-only boot must use restricted user networking")
    devs = [x for x in argv if x.startswith("virtio-blk-pci")]
    if len(devs) != 1 or "bootindex=0" not in devs[0] or f"serial={diskser}" not in devs[0]:
        raise Refused("disk-only boot must have exactly the one installed disk, first in boot order, with its serial")


# ------------------------------------------------------------------------------------------------------------------ live phase
def final_verdict(serial, nonce, timed_out, returncode, torn_down):
    """PASS needs the exact generator marker set AND qemu exit 0 AND no deadline hit AND verified teardown of the owned group."""
    ok, reason = R.evaluate_serial(serial, nonce)
    if timed_out:
        return False, "deadline exceeded: " + reason
    if returncode != 0:
        return False, f"QEMU exit status {returncode!r} (must be 0); serial: {reason}"
    if not torn_down:
        return False, "teardown of the owned process group could not be verified"
    return ok, reason


def run_live(argv, log, deadline, lab, popen=subprocess.Popen):
    """Isolated live guest. The process is registered with the lab BEFORE anything can interrupt; the group is torn down on every path."""
    holder = []

    def reg(*a, **k):
        p = popen(*a, **k)
        # sticky marker: Lab.finish drains this as an OWNED GROUP (never as an ordinary helper) even if this function never returns
        p._hoss_group = (lambda q: S.teardown(q), lambda pgid: S.group_gone(pgid))
        holder.append(p)
        lab.procs.append(p)
        return p
    try:
        timed_out, proc = S.run_vm(argv, log, None, deadline, popen=reg)
    finally:
        for p in holder:
            S.teardown(p)
    return timed_out, proc, S.verified_gone(proc)


def live_evidence(log, nonce):
    """Nonsecret, bounded summary of whatever the live serial holds (also after a timeout/interrupt). Unreadable log -> marker 'unreadable'."""
    try:
        with open(log, "rb") as f:
            text = f.read(8 * 1024 * 1024).decode("utf-8", "replace")
    except OSError:
        return {"last_marker": "unreadable", "fail_seen": False, "end_rc": None, "guest_hint": None}
    return R.serial_summary(text, nonce)


def secret_in(text, secrets_):
    return any(s and s in text for s in secrets_)


# ------------------------------------------------------------------------------------------------------------------ guest probes
def parse_show(text):
    d = {}
    for l in text.splitlines():
        if "=" in l:
            k, v = l.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def units_in(text):
    return {l.split()[0] for l in text.splitlines() if l.strip() and l.split()[0].endswith((".service", ".timer", ".socket", ".mount"))}


def probe(vm, field, cmd, rx, timeout=60):
    rc, out = vm.run(cmd, timeout)
    if rc != 0:
        raise O.InstrumentationError(f"probe {field} failed (exit {rc})")
    v = out.strip()
    if not v or "\n" in v or not rx.fullmatch(v):
        raise O.InstrumentationError(f"probe {field} returned empty or malformed output")
    return v


STATE_SRC = "p=$(findmnt -n -o SOURCE --mountpoint /var/lib/hoss) && "
HOME_PROBE = (f"m={HOME_MNT}; s=$(findmnt -n -o SOURCE --mountpoint $m) && t=$(findmnt -n -o FSTYPE --mountpoint $m) && "
              f"b=$(losetup -nO BACK-FILE \"$s\") && [ \"$(stat -c %d $m)\" != \"$(stat -c %d /var/lib/hoss)\" ] && echo \"SEP $t $b\"")
HOME_RX = re.compile(r"SEP ext4 " + re.escape(HOME_IMG))


HOME_BASE = os.path.dirname(HOME_MNT)
SLOTS_OK = "NOSLOTS"
SLOTS_RX = re.compile(SLOTS_OK)


def slots_cmd(base):
    """Guest probe proving NO operator home slot exists. Exits non-zero with no output unless: slots/ and mnt/ are real non-symlink
    directories, every enumeration succeeds (ls -A: hidden entries included; its exit status is checked, never piped away),
    slots/ is empty, and mnt/ holds nothing but (optionally) a real lost+found directory. Subshell: a failure cannot end the console."""
    b = shlex.quote(base)
    return ("( b=" + b + "; export LC_ALL=C; "
            'for d in "$b/slots" "$b/mnt"; do [ -d "$d" ] && [ ! -L "$d" ] || exit 11; done; '
            # Presence is established from FULL paths ("$b/slots/<entry>"), so every unexpected entry yields output with a non-newline
            # prefix even when its basename is only newlines (command substitution strips trailing newlines, never a path prefix).
            # find reports hidden entries; its status is checked on the assignment itself (no pipeline).
            's=$(find "$b/slots" -mindepth 1 -maxdepth 1) || exit 12; [ -z "$s" ] || exit 13; '
            # mnt/: only a genuine lost+found DIRECTORY (find without -L: a symlink is not type d) is tolerated; anything else is listed.
            'm=$(find "$b/mnt" -mindepth 1 -maxdepth 1 ! \\( -name lost+found -type d \\)) || exit 14; [ -z "$m" ] || exit 15; '
            "echo " + SLOTS_OK + " )")


LIMITS_OK = "LIMITSOK"
LIMITS_RX = re.compile(LIMITS_OK)


def limits_cmd(base):
    """Guest probe of the persistent slot-limits record: a real non-symlink regular file, root-owned 0600, one link, exactly 11 bytes
    equal to '128 4096 8' + LF. Prints LIMITSOK only on success; any failure exits non-zero with no output. Read-only; subshell."""
    b = shlex.quote(base)
    return ("( f=" + b + '/limits; [ -f "$f" ] && [ ! -L "$f" ] || exit 21; '
            '[ "$(stat -c %u:%a:%h:%s "$f")" = 0:600:1:11 ] || exit 22; '
            'cmp -s "$f" <(echo "128 4096 8") || exit 23; echo ' + LIMITS_OK + " )")


# ---- read-only diagnosis of a FAILED hoss-jumpbox-home.service (runs after check_state_mount, before verify_node, on every boot).
# Exactly the messages emitted by the installed /opt/bin/hoss-jumpbox-home.sh (shared-home path) via fail(); matched as WHOLE journal
# lines of this boot/unit entirely inside the guest. Only counts leave the guest: never journal text, paths or user text.
HOME_UNIT = "hoss-jumpbox-home.service"
HOME_REASONS = (   # (finite code, exact emitted message)
    ("tool_missing", "required tool missing: mount"), ("tool_missing", "required tool missing: stat"),
    ("tool_missing", "required tool missing: mountpoint"),
    ("state_not_mounted", "state is not mounted"), ("backing_missing", "home backing file missing"),
    ("size_record_missing", "size record missing"), ("size_record_corrupt", "size record corrupt"),
    ("size_changed", "home backing file size changed"), ("not_fully_allocated", "home backing file is not fully allocated"),
    ("loop_mount_failed", "cannot loop-mount the home filesystem"), ("not_mounted_after_mount", "home filesystem is not mounted"),
    ("shares_state_fs", "home shares a filesystem with the control state"))
HOME_CODES = tuple(dict.fromkeys(c for c, _ in HOME_REASONS))
ALLOC_REASONS = {"not_fully_allocated", "size_changed"}
MOUNT_REASONS = {"loop_mount_failed", "not_mounted_after_mount", "shares_state_fs"}
SHOW_CMD = f"systemctl show {HOME_UNIT} -p ActiveState -p Result -p ExecMainStatus --no-pager"
SHOW_RX = {"ActiveState": re.compile(r"(active|inactive|activating|deactivating|failed|reloading|maintenance|refreshing)"),
           "Result": re.compile(r"[a-z-]{1,24}"), "ExecMainStatus": re.compile(r"[0-9]{1,3}")}


def home_diag_cmd(base="/var/lib/hoss/jumpbox-home"):
    """Read-only guest probe. Each measurement is validated separately (command success, digits only, bounded length, no leading
    zeros, no stderr); anything missing/invalid stays 'unknown' for it and for every dependent measurement. Allocation is only
    computed when the size already matches the record."""
    msgs = " ".join(shlex.quote(m) for _, m in HOME_REASONS)
    return (f"( export LC_ALL=C; B={shlex.quote(base)}; I=$B/home.img; "
            f"j=$(journalctl -b -u {HOME_UNIT} -o cat --no-pager -n 300 2>/dev/null) && jr=ok || jr=unavailable; "
            'c=""; for m in ' + msgs + '; do n=$(printf "%s\\n" "$j" | grep -cxF -- "hoss-jumpbox-home: $m" || true); '
            'case "$n" in ""|*[!0-9]*) n=x;; esac; c="$c,$n"; done; c=${c#,}; '
            'img=missing; size=unknown; alloc=unknown; dfc=unknown; '
            'if [ -f "$I" ] && [ ! -L "$I" ]; then img=present; '
            # file size: command must succeed; positive decimal without leading zero, at most 15 digits
            'sz=$(stat -c %s "$I" 2>/dev/null) || sz=""; '
            'case "$sz" in [1-9]*) case "$sz" in *[!0-9]*) sz="";; esac; [ "${#sz}" -le 15 ] || sz="";; *) sz="";; esac; '
            # recorded size: head must succeed; a record longer than the bounded read is invalid (never truncated into a number)
            'want=$(head -c 24 "$B/size-bytes" 2>/dev/null) || want=""; '
            'case "$want" in [1-9]*) case "$want" in *[!0-9]*) want="";; esac; [ "${#want}" -le 15 ] || want="";; *) want="";; esac; '
            'if [ -n "$sz" ] && [ -n "$want" ]; then if [ "$sz" = "$want" ]; then size=match; else size=mismatch; fi; fi; '
            # allocation only against a matching size; block count and block size validated separately
            'if [ "$size" = match ]; then bl=$(stat -c "%b %B" "$I" 2>/dev/null) || bl=""; '
            'nb=${bl%% *}; bs=${bl#* }; '
            'case "$bl" in ""|*" "*" "*|*" ") nb=""; bs="";; *" "*) ;; *) nb=""; bs="";; esac; '
            'case "$nb" in 0|[1-9]*) case "$nb" in *[!0-9]*) nb="";; esac; [ "${#nb}" -le 15 ] || nb="";; *) nb="";; esac; '
            'case "$bs" in [1-9]*) case "$bs" in *[!0-9]*) bs="";; esac; [ "${#bs}" -le 9 ] || bs="";; *) bs="";; esac; '
            'if [ -n "$nb" ] && [ -n "$bs" ]; then if [ $(( nb * bs )) -ge "$want" ]; then alloc=full; else alloc=sparse; fi; '
            # allocation deficit bucket (want - allocated bytes), only when both block measurements validated: finite, never a raw number
            'dv=$(( want - nb * bs )); if [ "$dv" -le 0 ]; then dfc=zero; elif [ "$dv" -le 262144 ]; then dfc=le256k; else dfc=gt256k; fi; fi; fi; '
            'elif [ -e "$I" ] || [ -L "$I" ]; then img=unknown; fi; '
            'echo "DIAG jr=$jr c=$c img=$img size=$size alloc=$alloc deficit=$dfc" )')


DIAG_RX = re.compile(r"DIAG jr=(ok|unavailable) c=((?:[0-9]{1,6}|x)(?:,(?:[0-9]{1,6}|x))*) img=(present|missing|unknown) "
                     r"size=(match|mismatch|unknown) alloc=(full|sparse|unknown)(?: deficit=(zero|le256k|gt256k|unknown))?")


def parse_home_diag(text):
    """Finite, validated summary; anything unparseable, hostile or ambiguous stays 'unknown'. Never echoes input text."""
    d = {"reason": "unknown", "image": "unknown", "size": "unknown", "alloc": "unknown", "sparse_explanation": "unknown",
         "deficit": "unknown"}
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    ms = [m for m in (DIAG_RX.fullmatch(l) for l in lines) if m]
    if len(ms) != 1:
        return d
    jr, counts, img, size, alloc, deficit = ms[0].groups()
    if size != "match":
        alloc = "unknown"   # allocation is only meaningful against a matching size; never trust a conflicting report
    deficit = deficit or "unknown"
    # the deficit must agree with the allocation verdict (full <-> zero, sparse <-> positive bucket); a conflict stays unknown
    if alloc == "unknown" or (alloc == "full") != (deficit == "zero") or (alloc == "sparse" and deficit == "unknown"):
        deficit = "unknown"
    d.update(image=img, size=size, alloc=alloc, deficit=deficit)
    cs = counts.split(",")
    if jr == "ok" and len(cs) == len(HOME_REASONS) and "x" not in cs:
        hit = {c for (c, _), n in zip(HOME_REASONS, cs) if int(n) > 0}
        d["reason"] = next(iter(hit)) if len(hit) == 1 else ("ambiguous" if hit else "unknown")
    r = d["reason"]
    if r == "not_fully_allocated" and size == "match" and alloc == "sparse":
        d["sparse_explanation"] = "supported"
    elif r in MOUNT_REASONS and size == "match" and alloc == "full":
        d["sparse_explanation"] = "disproved"
    return d


# ---- boot3-only read-only diagnosis of the ONE fixed synthetic A2 slot (mount_slot of the installed hoss-jumpbox-home.sh).
# Same rules as the shared diagnosis: whole-line journal counts of the exact emitted messages, every measurement validated separately,
# only finite codes leave the guest (never journal text, names, paths or raw numbers), anything missing/invalid/ambiguous is 'unknown'.
SLOT_REASON_FMT = (   # (finite code, exact message emitted by mount_slot via fail(); {id} is the fixed synthetic slot id)
    ("slot_backing_missing", "slot backing file missing: {id}"),
    ("slot_size_record_missing", "slot size record missing: {id}"),
    ("slot_size_record_corrupt", "slot size record corrupt: {id}"),
    ("slot_size_changed", "slot backing file size changed: {id}"),
    ("slot_not_fully_allocated", "slot backing file is not fully allocated: {id}"),
    ("slot_mount_failed", "cannot mount slot {id}"),
    ("slot_not_mounted", "slot {id} is not mounted"),
    ("slot_shares_parent", "slot {id} shares the parent filesystem"))
SLOT_MOUNT_REASONS = {"slot_mount_failed", "slot_not_mounted", "slot_shares_parent"}


def slot_diag_cmd(base=None, sid=None, want=None):
    """Read-only guest probe for the fixed A2 slot. Allocation, file size and the size record are each measured independently against
    the expected size; parent and slot mount status via mountpoint (rc 0 yes, rc 32 no, anything else unknown). No stderr, no mutation."""
    base = HOME_BASE if base is None else base
    sid = A2_ID if sid is None else sid
    want = A2_BYTES if want is None else want
    msgs = " ".join(shlex.quote(m.format(id=sid)) for _, m in SLOT_REASON_FMT)
    num = ('case "$%s" in [1-9]*) case "$%s" in *[!0-9]*) %s="";; esac; [ "${#%s}" -le %d ] || %s="";; *) %s="";; esac; ')

    def v(name, limit):
        return num % (name, name, name, name, limit, name, name)
    return (f"( export LC_ALL=C; B={shlex.quote(base)}; I=$B/slots/{shlex.quote(sid)}.img; R=$B/slots/{shlex.quote(sid)}.size; "
            f"M=$B/mnt; P=$M/{shlex.quote(sid)}; W={int(want)}; "
            "mp() { if [ -d \"$1\" ] && [ ! -L \"$1\" ] && command -v mountpoint >/dev/null 2>&1; then mountpoint -q \"$1\" >/dev/null 2>&1; "
            "case $? in 0) echo yes;; 32) echo no;; *) echo unknown;; esac; "
            "elif [ ! -e \"$1\" ] && [ ! -L \"$1\" ]; then echo no; else echo unknown; fi; }; "
            f"j=$(journalctl -b -u {HOME_UNIT} -o cat --no-pager -n 300 2>/dev/null) && jr=ok || jr=unavailable; "
            'c=""; for m in ' + msgs + '; do n=$(printf "%s\\n" "$j" | grep -cxF -- "hoss-jumpbox-home: $m" || true); '
            'case "$n" in ""|*[!0-9]*) n=x;; esac; c="$c,$n"; done; c=${c#,}; '
            'img=missing; fs=unknown; alloc=unknown; dfc=unknown; rec=missing; rx=unknown; '
            'if [ -f "$I" ] && [ ! -L "$I" ]; then img=present; '
            'sz=$(stat -c %s "$I" 2>/dev/null) || sz=""; ' + v("sz", 15) +
            'if [ -n "$sz" ]; then if [ "$sz" = "$W" ]; then fs=match; else fs=mismatch; fi; fi; '
            'bl=$(stat -c "%b %B" "$I" 2>/dev/null) || bl=""; nb=${bl%% *}; bs=${bl#* }; '
            'case "$bl" in ""|*" "*" "*|*" ") nb=""; bs="";; *" "*) ;; *) nb=""; bs="";; esac; '
            'case "$nb" in 0|[1-9]*) case "$nb" in *[!0-9]*) nb="";; esac; [ "${#nb}" -le 15 ] || nb="";; *) nb="";; esac; ' + v("bs", 9) +
            'if [ -n "$nb" ] && [ -n "$bs" ]; then dv=$(( W - nb * bs )); '
            'if [ "$dv" -le 0 ]; then alloc=full; dfc=zero; elif [ "$dv" -le 262144 ]; then alloc=sparse; dfc=le256k; '
            'else alloc=sparse; dfc=gt256k; fi; fi; '
            'elif [ -e "$I" ] || [ -L "$I" ]; then img=unknown; fi; '
            'if [ -f "$R" ] && [ ! -L "$R" ]; then if rv=$(head -c 24 "$R" 2>/dev/null); then '
            'case "$rv" in [1-9]*) case "$rv" in *[!0-9]*) rec=malformed;; *) if [ "${#rv}" -le 15 ]; then rec=numeric; '
            'if [ "$rv" = "$W" ]; then rx=match; else rx=mismatch; fi; else rec=malformed; fi;; esac;; *) rec=malformed;; esac; '
            'else rec=unknown; fi; elif [ -e "$R" ] || [ -L "$R" ]; then rec=unknown; fi; '
            'pm=$(mp "$M"); sm=$(mp "$P"); '
            'echo "SLOT jr=$jr c=$c img=$img rec=$rec recx=$rx fsz=$fs alloc=$alloc deficit=$dfc pm=$pm sm=$sm" )')


SLOT_RX = re.compile(r"SLOT jr=(ok|unavailable) c=((?:[0-9]{1,6}|x)(?:,(?:[0-9]{1,6}|x))*) img=(present|missing|unknown) "
                     r"rec=(numeric|missing|malformed|unknown) recx=(match|mismatch|unknown) fsz=(match|mismatch|unknown) "
                     r"alloc=(full|sparse|unknown) deficit=(zero|le256k|gt256k|unknown) pm=(yes|no|unknown) sm=(yes|no|unknown)")


def parse_slot_diag(text):
    """Finite, validated slot summary; unparseable/hostile/ambiguous/conflicting input stays 'unknown'. Never echoes input text."""
    d = {"slot_reason": "unknown", "slot_image": "unknown", "slot_record": "unknown", "slot_record_vs_expected": "unknown",
         "slot_size_vs_expected": "unknown", "slot_alloc": "unknown", "slot_deficit": "unknown", "slot_parent_mounted": "unknown",
         "slot_mounted": "unknown", "slot_sparse_explanation": "unknown"}
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    ms = [m for m in (SLOT_RX.fullmatch(l) for l in lines) if m]
    if len(ms) != 1:
        return d
    jr, counts, img, rec, rx, fs, alloc, deficit, pm, sm = ms[0].groups()
    if img != "present":
        fs = alloc = deficit = "unknown"
    if rec != "numeric":
        rx = "unknown"
    # allocation and its deficit come from one measurement: they must agree (full <-> zero, sparse <-> a positive bucket), else both unknown
    if alloc == "unknown" or deficit == "unknown" or (alloc == "full") != (deficit == "zero"):
        alloc = deficit = "unknown"
    d.update(slot_image=img, slot_record=rec, slot_record_vs_expected=rx, slot_size_vs_expected=fs, slot_alloc=alloc,
             slot_deficit=deficit, slot_parent_mounted=pm, slot_mounted=sm)
    cs = counts.split(",")
    if jr == "ok" and len(cs) == len(SLOT_REASON_FMT) and "x" not in cs:
        hit = {c for (c, _), n in zip(SLOT_REASON_FMT, cs) if int(n) > 0}
        d["slot_reason"] = next(iter(hit)) if len(hit) == 1 else ("ambiguous" if hit else "unknown")
    r = d["slot_reason"]
    if r == "slot_not_fully_allocated" and fs == "match" and alloc == "sparse":
        d["slot_sparse_explanation"] = "supported"
    elif r in SLOT_MOUNT_REASONS and fs == "match" and alloc == "full":
        d["slot_sparse_explanation"] = "disproved"
    return d


def diagnose_home(lab, vm, tag, slot=False):
    """Read-only. Not failed (active/activating/unknown/unavailable query) -> no-op. ActiveState=failed confirmed -> bounded diagnosis,
    evidence, and the run FAILS whether or not the diagnosis succeeded. No retry/repair/reallocation. slot=True (boot3 only) additionally
    measures the fixed synthetic A2 slot before the failing step; its failure or ambiguity never masks the original failure."""
    try:
        rc, out = vm.run(SHOW_CMD, 30)
    except O.InstrumentationError:
        return None
    if rc != 0:
        return None
    props = parse_show(out)
    if SHOW_RX["ActiveState"].fullmatch(props.get("ActiveState", "")) is None or props["ActiveState"] != "failed":
        return None
    res = props.get("Result", "")
    ex = props.get("ExecMainStatus", "")
    info = {"service_result": res if SHOW_RX["Result"].fullmatch(res) else "unknown",
            "exit_status": int(ex) if SHOW_RX["ExecMainStatus"].fullmatch(ex) else "unknown"}
    try:
        drc, dout = vm.run(home_diag_cmd(), 60)
        info.update(parse_home_diag(dout) if drc == 0 else parse_home_diag(""))
    except O.InstrumentationError:
        info.update(parse_home_diag(""))
    if slot:
        try:
            src, sout = vm.run(slot_diag_cmd(), 60)
            info.update(parse_slot_diag(sout if src == 0 else ""))
        except O.InstrumentationError:
            info.update(parse_slot_diag(""))
    lab.ev.setdefault("home_failure_diagnosis", {})[tag] = info
    lab.step(f"{tag}: {HOME_UNIT} did not fail (diagnosis recorded in evidence)", False, **info)
    return info


def count_probe(vm, field, cmd):
    return probe(vm, field, f"n=$({cmd} || true); echo \"$n\"", re.compile(r"[0-9]+"))


K8S_IDENTITY_KEYS = ("node_uid", "cluster_ca_sha256")
K3S_BIN = "/var/lib/hoss/bin/k3s"
DIGEST_RX = re.compile(r"[0-9a-f]{64}")
# The raw node UID and the CA checksum line are NEVER echoed on the serial console (QEMU logs the console independently of our JSON,
# and Lab.save_log/finish persist it). The guest validates strictly and emits ONLY sha256(value); every failure emits nothing, exits
# nonzero, and suppresses tool stderr. The command echo contains no value either, so malformed/nonzero/interrupted probes leak nothing.
_DIG = ("d=$(printf '%s' \"$v\" | sha256sum) || exit 1; d=${d%% *}; [ ${#d} -eq 64 ] || exit 1; "
        "case \"$d\" in *[!0-9a-f]*) exit 1;; esac; echo \"$d\"")


def node_uid_digest_cmd(k3s=K3S_BIN):
    # [*]: a second node makes the value ambiguous -> rejected by the length/charset/format checks
    return (f"( v=$({k3s} kubectl get nodes -o jsonpath='{{.items[*].metadata.uid}}' 2>/dev/null) || exit 1; "
            "[ ${#v} -eq 36 ] || exit 1; case \"$v\" in *[!0-9a-f-]*) exit 1;; esac; "
            "printf '%s' \"$v\" | grep -Eqx '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' || exit 1; " + _DIG + " )")


def ca_digest_cmd(path=O.CA_PATH):
    # sha256sum's own line must carry the exact path; no trailing pipeline masks its failure; only the digest of the hex is printed
    return (f"( l=$(sha256sum {path} 2>/dev/null) || exit 1; v=${{l%% *}}; [ \"$l\" = \"$v  {path}\" ] || exit 1; "
            "[ ${#v} -eq 64 ] || exit 1; case \"$v\" in *[!0-9a-f]*) exit 1;; esac; " + _DIG + " )")


def k8s_identity(vm):
    """Kubernetes identity of one installed boot as guest-computed full SHA256 digests: sha256(exactly one node UID) and
    sha256(hex sha256 of the PUBLIC server CA file). Strict; errors name only the field, never the output."""
    return {"node_uid": probe(vm, "node_uid", node_uid_digest_cmd(), DIGEST_RX),
            "cluster_ca_sha256": probe(vm, "cluster_ca_sha256", ca_digest_cmd(), DIGEST_RX)}


def k8s_identity_digests(f):
    """Deterministic full-length comparison digests (already digests; validated, never a raw value)."""
    for k in K8S_IDENTITY_KEYS:
        if not isinstance(f.get(k), str) or not DIGEST_RX.fullmatch(f[k]):
            raise O.InstrumentationError(f"identity digest {k} missing or malformed")
    return {k + "_digest": f[k] for k in K8S_IDENTITY_KEYS}


def installed_facts(lab, vm, tag, diskser, baseline=True):
    """Exact-value probes of one installed boot. Raises on any instrumentation fault; returns the facts to compare across boots."""
    f = {"boot_id": probe(vm, "boot_id", "cat /proc/sys/kernel/random/boot_id", UUID_ANY).lower()}
    f["instance_id"] = probe(vm, "instance_id", "cat /var/lib/hoss/instance-id", UUID_ANY).lower()
    f["state_partuuid"] = probe(vm, "state_partuuid", STATE_SRC + 'blkid -s PARTUUID -o value "$p"', UUID_ANY).lower()
    f["state_label"] = probe(vm, "state_label", STATE_SRC + 'blkid -s LABEL -o value "$p"', re.compile(r"[A-Za-z0-9_-]+"))
    f["state_disk_serial"] = probe(vm, "state_disk_serial", STATE_SRC + 'd=$(lsblk -no PKNAME "$p") && cat /sys/block/$d/serial', re.compile(r"[0-9A-Za-z]+"))
    lab.step(f"{tag}: state is the HOSS-STATE partition on the rehearsal disk (serial {diskser[:7]}...)",
             f["state_label"] == "HOSS-STATE" and f["state_disk_serial"] == diskser)
    lab.step(f"{tag}: home on its own ext4 loop filesystem (not the state filesystem)", bool(HOME_RX.fullmatch(probe(vm, "home", HOME_PROBE, HOME_RX))))
    if baseline:   # boots 1 and 2 only; boot3 deliberately EXPECTS the one persisted A2 slot (verified by verify_persisted_home instead)
        slots = probe(vm, "home_slots", slots_cmd(HOME_BASE), SLOTS_RX)
        lab.step(f"{tag}: no operator home slots", slots == SLOTS_OK)
    lim = probe(vm, "home_limits", limits_cmd(HOME_BASE), LIMITS_RX)
    lab.step(f"{tag}: persistent slot limits record is exactly the fixed defaults (root 0600, one link)", lim == LIMITS_OK)
    unit = probe(vm, "k3s_unit", "systemctl cat hoss-k3s.service --no-pager | grep -cF -- "
                 f"'--kube-apiserver-arg=audit-log-path={AUDIT_LOG}'", re.compile(r"[0-9]+"))
    pol = probe(vm, "k3s_policy", "systemctl cat hoss-k3s.service --no-pager | grep -cF -- "
                f"'--kube-apiserver-arg=audit-policy-file={AUDIT_POLICY}'", re.compile(r"[0-9]+"))
    rc, _ = vm.run(f"test -d /var/lib/hoss/audit && test -s {AUDIT_POLICY}", 30)
    lab.step(f"{tag}: audit policy and log path are the actual k3s arguments", unit == "1" and pol == "1" and rc == 0)
    deadline, seen = time.time() + 120, False
    while time.time() < deadline:
        rc, _ = vm.run(f"test -s {AUDIT_LOG}", 30)
        if rc == 0:
            seen = True
            break
        time.sleep(5)
    lab.step(f"{tag}: audit log is being written at the actual path", seen)
    props = {}
    for u in ("hoss-state.service", "hoss-jumpbox-home.service", "hoss-k3s.service"):
        rc, out = vm.run(f"systemctl show {u} -p ActiveState -p Result -p Requires -p After -p Before --no-pager", 30)
        if rc != 0:
            raise O.InstrumentationError(f"systemctl show {u} failed")
        props[u] = parse_show(out)
    ok_state = all(props[u].get("ActiveState") == "active" and props[u].get("Result") == "success" for u in props)
    k, h = props["hoss-k3s.service"], props["hoss-jumpbox-home.service"]
    deps = (set(("hoss-state.service", "hoss-scrub.service", "hoss-jumpbox-home.service")) <= set(k.get("Requires", "").split())
            and set(("hoss-state.service", "hoss-jumpbox-home.service")) <= set(k.get("After", "").split())
            and "hoss-state.service" in h.get("Requires", "").split() and "hoss-k3s.service" in h.get("Before", "").split())
    lab.step(f"{tag}: hoss-state -> hoss-jumpbox-home -> hoss-k3s active with the expected dependencies", ok_state and deps)
    f.update(k8s_identity(vm))
    return f


def no_activation(lab, vm, tag):
    rc, out = vm.run("systemctl list-units --all --no-legend --plain --no-pager 'hoss-*'", 60)
    if rc != 0:
        raise O.InstrumentationError("unit listing failed")
    units = units_in(out)
    lab.step(f"{tag}: only the expected hoss units, no reconcile unit/timer",
             set(REQUIRED_UNITS) <= units and not (units & set(FORBIDDEN_UNITS)), units=sorted(units))
    rc, out = vm.run("systemctl cat sshd.socket --no-pager", 30)
    if rc != 0:
        raise O.InstrumentationError("sshd.socket query failed")
    lab.step(f"{tag}: sshd.socket has no host-admin port change", "2222" not in out)
    rc, out = vm.run("/var/lib/hoss/bin/k3s kubectl get ns --no-headers -o custom-columns=N:.metadata.name", 60)
    names = out.split()
    if rc != 0 or "kube-system" not in names:
        raise O.InstrumentationError("namespace listing failed or malformed")
    lab.step(f"{tag}: no jumpbox/front/backend namespace", not set(names) & set(FORBIDDEN_NS))
    rc, _ = vm.run("test ! -e /var/lib/hoss/jumpbox", 30)
    lab.step(f"{tag}: no operator state directory", rc == 0)
    rc, out = vm.run("ss -ltnH", 30)
    if rc != 0:
        raise O.InstrumentationError("listener query failed")
    ports = {l.split()[3].rsplit(":", 1)[-1] for l in out.splitlines() if len(l.split()) >= 4}
    lab.step(f"{tag}: no jumpbox listener ports (2200/2222)", not ports & {"2200", "2222"}, ports=sorted(ports))


# Fixed, trusted installed destinations/modes of the four per-identity assets (mirrors installer SJB_NAMES/SJB_DESTS/SJB_MODES; a test
# pins the equality). The host asset files are never reread: expected bytes come from the verified in-memory live Ignition only.
SJB_INSTALLED = {"hoss-topology": ("/opt/bin/hoss-topology", 0o755),
                 "topology.yaml": ("/etc/hoss/jumpbox/topology.yaml", 0o444),
                 "backend.yaml.tmpl": ("/etc/hoss/jumpbox/backend.yaml.tmpl", 0o444),
                 "audit-policy.yaml": ("/etc/hoss/jumpbox/audit-policy.yaml", 0o444)}
ABSENT_STATE = ("/var/lib/hoss/jumpbox",)     # legacy state only; the topology directory is seed-only evidence (check_topology_seed)
PAYLOAD_DONE = "PAYLOAD-DONE"


def expected_installed_assets(live_ign, trust):
    """{installed dest: (mode, sha256)} from the verified in-memory builder Ignition (R.carried_assets). Raises Refused on any drift."""
    entries = R.carried_assets(live_ign, trust)
    names = [n for n, _d, _m in payload.PER_IDENTITY_ASSETS]
    if names != list(SJB_INSTALLED) or len(entries) != len(names):
        raise Refused("per-identity asset set differs from the trusted installed destination mapping")
    out = {}
    for name, e in zip(names, entries):
        raw = R.unquote(e["contents"]["source"][len("data:,"):]).encode()
        if not raw:
            raise Refused("per-identity asset is empty")
        dest, mode = SJB_INSTALLED[name]
        out[dest] = (mode, hashlib.sha256(raw).hexdigest())
    return out


def payload_cmd():
    absent = " ".join(ABSENT_STATE)
    dests = " ".join(d for d, _m in SJB_INSTALLED.values())
    return (f'for p in {absent}; do if [ -e "$p" ] || [ -L "$p" ]; then echo "PRESENT $p"; else echo "ABSENT $p"; fi; done; '
            f'for p in {dests}; do if [ -f "$p" ] && [ ! -L "$p" ]; then echo "F $p $(stat -c \'%u %g %a\' -- "$p") $(sha256sum -- "$p" | cut -d\' \' -f1)"; '
            f'else echo "N $p $(if [ -L "$p" ]; then echo symlink; elif [ -e "$p" ]; then echo other; else echo missing; fi)"; fi; done; echo {PAYLOAD_DONE}')


_PL_RX = (re.compile(r"(ABSENT|PRESENT) (/[A-Za-z0-9_./-]+)"), re.compile(r"F (/[A-Za-z0-9_./-]+) (\d+) (\d+) ([0-7]{3,4}) ([0-9a-f]{64})"),
          re.compile(r"N (/[A-Za-z0-9_./-]+) (symlink|other|missing)"))


def evaluate_payload(rc, out, expected):
    """(absent_problems, asset_problems): fixed reason codes only, never guest data. Malformed/incomplete output is an InstrumentationError."""
    if rc != 0:
        raise O.InstrumentationError(f"payload probe failed (exit {rc})")
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    if not lines or lines[-1] != PAYLOAD_DONE:
        raise O.InstrumentationError("payload probe did not complete")
    absent, files = {}, {}
    for l in lines[:-1]:
        m = _PL_RX[0].fullmatch(l)
        if m:
            if m.group(2) in absent:
                raise O.InstrumentationError("payload probe repeated a path")
            absent[m.group(2)] = m.group(1)
            continue
        m = _PL_RX[1].fullmatch(l)
        if m:
            if m.group(1) in files:
                raise O.InstrumentationError("payload probe repeated a path")
            files[m.group(1)] = ("F",) + m.groups()[1:]
            continue
        m = _PL_RX[2].fullmatch(l)
        if m:
            if m.group(1) in files:
                raise O.InstrumentationError("payload probe repeated a path")
            files[m.group(1)] = ("N", m.group(2))
            continue
        raise O.InstrumentationError("payload probe returned a malformed line")
    if set(absent) != set(ABSENT_STATE) or set(files) != set(expected):
        raise O.InstrumentationError("payload probe paths are not exactly the expected set")
    ap = [f"present:{p}" for p in ABSENT_STATE if absent[p] != "ABSENT"]
    fp = []
    for dest, (mode, sha) in expected.items():
        got = files[dest]
        if got[0] == "N":
            fp.append(f"{dest}:{'not-regular' if got[1] != 'missing' else 'missing'}")
            continue
        _k, uid, gid, gmode, gsha = got
        if (uid, gid) != ("0", "0"):
            fp.append(f"{dest}:owner")
        if gmode.lstrip("0") != format(mode, "o"):
            fp.append(f"{dest}:mode")
        if gsha != sha:
            fp.append(f"{dest}:digest")
    return ap, fp


def check_installed_payload(lab, vm, tag, expected):
    rc, out = vm.run(payload_cmd(), 60)
    ap, fp = evaluate_payload(rc, out, expected)
    lab.ev.setdefault("installed_payload", {})[tag] = {"absent_problems": ap, "asset_problems": fp,
                                                       "expected": {d: {"mode": format(m, "o"), "sha256": s} for d, (m, s) in expected.items()}}
    lab.step(f"{tag}: no legacy jumpbox state (dangling symlinks included)", not ap, problems=ap)
    lab.step(f"{tag}: installed per-identity assets are exact regular root-owned files, trusted modes and digests", not fp, problems=fp)


# --- persistent public seed tree: strict seed-only evidence (the ONLY content permitted under the default topology directory) -----------
TOPO_DIR = "/var/lib/hoss/topology"
SEED_DIR = TOPO_DIR + "/seed"
SEED_ENTRY = SEED_DIR + "/" + "adaptertest"
SEED_FILE = SEED_ENTRY + "/authorized_keys"
SEED_DONE = "SEED-DONE"
_SEED_E = re.compile(r"E ([a-z]) (\d+) (\d+) ([0-7]{3,4}) (/[A-Za-z0-9_./-]+)")
_SEED_D = re.compile(r"D ([0-9a-f]{64})")


def seed_probe_cmd(topo=TOPO_DIR, seed_file=SEED_FILE):
    """Read-only guest probe: bounded enumeration (must succeed), type/owner/mode per entry, link count and digest of the one key file.
    Never prints key text, follows nothing (find does not follow links; the file is read only when it is a plain regular file)."""
    for v in (topo, seed_file):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", v):
            raise ValueError("unsafe path")
    return (f'(o=$(find {topo} -printf "%y %U %G %m %p\\n" 2>/dev/null) || {{ echo SEED-ENUM-FAILED; exit 1; }}; '
            'printf "%s\\n" "$o" | LC_ALL=C sort | sed "s/^/E /"; '
            f'if [ -f {seed_file} ] && [ ! -L {seed_file} ]; then echo "H $(stat -c %h -- {seed_file})"; '
            f'd=$(sha256sum < {seed_file}) && echo "D ${{d%% *}}"; fi; echo {SEED_DONE})')


def evaluate_topology_seed(rc, out, topo=TOPO_DIR, owner=("0", "0"), digest=None):
    """Problem codes (fixed text only, never guest data) for anything but exactly: topology (d 0700), seed (d 0700), adaptertest (d 0700),
    authorized_keys (f 0600, one link, exact digest), all owned by `owner`, nothing else. Malformed/incomplete output raises."""
    digest = AD_SEED_DIGEST if digest is None else digest
    if rc != 0:
        raise O.InstrumentationError(f"seed probe failed (exit {rc})")
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    if not lines or lines[-1] != SEED_DONE:
        raise O.InstrumentationError("seed probe did not complete")
    ents, hl, dg = [], [], []
    for l in lines[:-1]:
        m = _SEED_E.fullmatch(l)
        if m:
            ents.append(m.groups())
            continue
        if re.fullmatch(r"H [0-9]+", l):
            hl.append(l[2:])
            continue
        m = _SEED_D.fullmatch(l)
        if m:
            dg.append(m.group(1))
            continue
        raise O.InstrumentationError("seed probe returned a malformed line")
    if len(hl) > 1 or len(dg) > 1:
        raise O.InstrumentationError("seed probe repeated a record")
    want = [("d", topo), ("d", topo + "/seed"), ("d", topo + "/seed/adaptertest"), ("f", topo + "/seed/adaptertest/authorized_keys")]
    got = sorted((t, p) for t, _u, _g, _m, p in ents)
    prob = []
    if got != sorted(want):
        prob.append("tree-shape")          # missing entries, extras, links (type l), devices, anything else
    for t, u, g, m, p in ents:
        if (u, g) != owner:
            prob.append("owner")
            break
    for t, u, g, m, p in ents:
        if (t == "d" and m.lstrip("0") != "700") or (t == "f" and m.lstrip("0") != "600"):
            prob.append("mode")
            break
    if hl != ["1"]:
        prob.append("links")
    if dg != [digest]:
        prob.append("digest")
    return prob


def check_topology_seed(lab, vm, tag, when):
    rc, out = vm.run(seed_probe_cmd(), 60)
    prob = evaluate_topology_seed(rc, out)
    lab.ev.setdefault("topology_seed", {})[f"{tag}:{when}"] = {"problems": prob, "expected_sha256": AD_SEED_DIGEST}
    lab.step(f"{tag}: persistent topology directory is seed-only {when} the isolated render: exactly root-owned 0700 seed/adaptertest "
             "directories and one 0600 single-link key file with the pinned digest (key text never printed), no extras or links", not prob, problems=prob)

PF_TOPO = "/opt/bin/hoss-topology"
PF_K3S = "/var/lib/hoss/bin/k3s"
PF_TS, PF_EPOCH = "2001-09-09T01:46:40Z", "1000000000"      # fixed synthetic UTC timestamp and its known epoch
PF_LINES = ("BASH-SYNTAX-OK", "SSH-KEYGEN-OK", "FLOCK-OK", "KUBECTL-OK", "TIMEOUT-OK", "JQ-DATE-OK", "PREFLIGHT-DONE")


def preflight_cmd(topo=PF_TOPO, k3s=PF_K3S):
    """Read-only guest probe of hoss-topology's host prerequisites. Never executes the controller (bash -n only parses it), creates no
    key/file/state, touches no cluster (kubectl --client only) and no network. Each fixed marker is printed only on success."""
    js = '{"status":{"expirationTimestamp":"%s"}}' % PF_TS
    return (f'bash -n {topo} >/dev/null 2>&1 && echo BASH-SYNTAX-OK; '
            'command -v ssh-keygen >/dev/null 2>&1 && echo SSH-KEYGEN-OK; '
            'command -v flock >/dev/null 2>&1 && flock --version >/dev/null 2>&1 && echo FLOCK-OK; '
            # exit status must be 0 AND one whole line must be an anchored client version (optional +k3sN); other lines (Kustomize) are ignored
            "rx='^Client Version: v[0-9]+\\.[0-9]+\\.[0-9]+(\\+k3s[0-9]+)?$'; kok=; "
            f'o=$(timeout -k 1 20 {k3s} kubectl version --client 2>/dev/null) && '
            'while IFS= read -r l; do [[ $l =~ $rx ]] && kok=1; done <<<"$o"; [ -n "$kok" ] && echo KUBECTL-OK; '
            'timeout -k 1 1 sleep 5 >/dev/null 2>&1; [ "$?" = 124 ] && echo TIMEOUT-OK; '
            # date's own exit status is checked (command substitution in its own assignment) AND the exact epoch
            f"e=$(printf %s '{js}' | jq -r .status.expirationTimestamp 2>/dev/null) && [ \"$e\" = {PF_TS} ] && "
            f't=$(date -u -d "$e" +%s 2>/dev/null) && [ "$t" = {PF_EPOCH} ] && echo JQ-DATE-OK; '
            'echo PREFLIGHT-DONE')


def evaluate_preflight(rc, out):
    """Fail closed: exactly the fixed marker lines, in order, exit 0. Anything else is an InstrumentationError naming no guest data."""
    if rc != 0:
        raise O.InstrumentationError(f"controller preflight failed (exit {rc})")
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    if tuple(lines) != PF_LINES:
        missing = [m for m in PF_LINES if m not in lines]
        raise O.InstrumentationError("controller preflight incomplete or malformed" + (f" (missing: {', '.join(missing)})" if missing and all(m in PF_LINES for m in lines) else ""))


def check_controller_preflight(lab, vm, tag):
    rc, out = vm.run(preflight_cmd(), 90)
    evaluate_preflight(rc, out)
    lab.step(f"{tag}: installed controller host prerequisites (bash syntax, ssh-keygen, flock, timeout -k, kubectl --client, jq, date -u -d) pass read-only", True)


# --- manager-timeout containment probe (synthetic; proves the mechanism only, no production watchdog) ---------------------------------
MP_LINES = ("PROBE-STARTED", "PROBE-MEMBER", "PROBE-LOCK-HELD", "PROBE-TIMEOUT-OBSERVED", "PROBE-LOCK-REACQUIRED", "PROBE-CGROUP-EMPTY",
            "PROBE-CLEANED", "PROBE-DONE")
MP_HEX_RX = re.compile(r"[0-9a-f]{12}")
MP_MGR = 10            # seconds: hard bound on every service-manager call
MP_LIMIT = 18         # seconds from start by which the manager must have stopped everything (natural helper expiry is 40 s)
_MP_TEMPLATE = (
    "(set +e; U=hoss-probe-@HEX@; D=@RUN@/$U; L=$D/lock; G=@CGROOT@; T0=$SECONDS; SVC=0; DIRO=0; "
    "F=$(command -v flock); TO=$(command -v timeout); "
    'w() { s=$SECONDS; while ! eval "$1"; do [ $((SECONDS-s)) -ge $2 ] && return 1; sleep 0.5; done; }; '
    # A manager read is trusted only if the bounded call COMPLETED successfully (timeout 124 / any failure => no value at all, so partial
    # output is never used). systemctl show exits 0 with LoadState=not-found for an absent unit, so not-found is a successful read.
    "sv() { o=$($TO -k 2 @MGR@ systemctl show -p $1 --value $U.service 2>/dev/null) || return 1; printf %s \"$o\"; }; "
    'sveq() { v=$(sv $1) || return 1; [ "$v" = "$2" ]; }; '
    # cgroup v2 cgroup.events: exactly one "populated 0|1" line; "gone" = the owned cgroup directory was removed; anything else is bad
    r"""pop() { [ -d $G$cg ] || { echo gone; return; }; [ -r $G$cg/cgroup.events ] || { echo bad; return; }; n=0; x=bad; """
    r"""while IFS= read -r l || [ -n "$l" ]; do case "$l" in "populated "*) n=$((n+1)); x=${l#populated }; """
    r"""case "$x" in 0|1) ;; *) x=bad;; esac;; esac; done 2>/dev/null < $G$cg/cgroup.events; [ $n = 1 ] && echo $x || echo bad; }; """
    'em() { p=$(pop); [ "$p" = 0 ] || [ "$p" = gone ]; }; '
    # cleanup touches ONLY what this run positively acquired (SVC after a successful systemd-run, DIRO after a successful mkdir), is
    # verified, and clears its own flags so the EXIT trap cannot repeat it
    "q() { r=0; if [ $SVC = 1 ]; then $TO -k 2 @MGR@ systemctl stop $U.service >/dev/null 2>&1; "
    "$TO -k 2 @MGR@ systemctl reset-failed $U.service >/dev/null 2>&1; "
    "if w 'sveq LoadState not-found' @CLEAN@; then SVC=0; else r=1; fi; fi; "
    "if [ $DIRO = 1 ]; then rm -rf $D; if [ ! -e $D ]; then DIRO=0; else r=1; fi; fi; return $r; }; "
    "trap 'q || exit 1' EXIT; "
    '[ -n "$F" ] && [ -n "$TO" ] || exit 1; '
    "mkdir -m 0700 $D || exit 1; DIRO=1; : > $L || exit 1; "
    r"""printf '#!/bin/sh\nsh -c \047trap "" TERM; cat @SELFCG@ > %s/cg; exec sleep 40\047 &\nwait\n' "$D" > $D/h.sh || exit 1; """
    'sveq LoadState not-found || exit 1; '
    "$TO -k 2 @MGR@ systemd-run --unit=$U --service-type=oneshot --no-block --quiet -p TimeoutStartSec=5 -p TimeoutStopSec=5 "
    "-p KillMode=control-group -p Restart=no $F -x $L $TO -k 1 60 /bin/sh $D/h.sh >/dev/null 2>&1 || exit 1; SVC=1; T0=$SECONDS; "
    "w '[ -s $D/cg ]' 3 || exit 1; "
    'cg=$(sv ControlGroup) || exit 1; [ "$cg" = /system.slice/$U.service ] && sveq ActiveState activating && echo PROBE-STARTED || exit 1; '
    '[ "$(cat $D/cg)" = "0::$cg" ] && [ "$(pop)" = 1 ] && echo PROBE-MEMBER || exit 1; '
    "$F -n $L /bin/true; [ $? = 1 ] && echo PROBE-LOCK-HELD || exit 1; "
    "w 'sveq ActiveState failed' @OBS@ && sveq Result timeout && echo PROBE-TIMEOUT-OBSERVED || exit 1; "
    "w '$F -n $L /bin/true' @LIMIT@ && [ $((SECONDS-T0)) -le @LIMIT@ ] && echo PROBE-LOCK-REACQUIRED || exit 1; "
    "w em @LIMIT2@ && echo PROBE-CGROUP-EMPTY || exit 1; "
    "q && echo PROBE-CLEANED || exit 1; "
    "echo PROBE-DONE)")


def manager_probe_cmd(hexid, run="/run", cgroot="/sys/fs/cgroup", selfcg="/proc/self/cgroup", limit=MP_LIMIT, mgr=MP_MGR, clean=None):
    """One disposable transient oneshot unit (unique name, short Start/Stop timeouts, KillMode=control-group, no restart) running
    `flock -x LOCK timeout -k 1 60 sh helper`; the helper's descendant ignores SIGTERM, reports its own cgroup, and sleeps 40 s.
    Only the exact owned unit is ever addressed; nothing is signalled by PID. Scratch lives under RUN/<unit>.
    Acquisition is separate for the directory (mkdir succeeded) and the unit (unknown to the manager beforehand, systemd-run succeeded);
    cleanup touches only what was acquired, is verified, and runs at most once per acquisition. Every manager call is bounded by `mgr` s."""
    if not MP_HEX_RX.fullmatch(hexid):
        raise ValueError("probe id must be 12 lowercase hex characters")
    for v in (run, cgroot, selfcg):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", v):
            raise ValueError("unsafe path")
    for v in (limit, mgr, 0 if clean is None else clean):
        if type(v) is not int or v < 0:
            raise ValueError("bounds must be non-negative integers")
    clean = limit + 6 if clean is None else clean
    c = _MP_TEMPLATE
    for k, v in (("@HEX@", hexid), ("@RUN@", run), ("@CGROOT@", cgroot), ("@SELFCG@", selfcg), ("@OBS@", str(limit - 4)),
                 ("@LIMIT@", str(limit)), ("@LIMIT2@", str(limit + 2)), ("@MGR@", str(mgr)), ("@CLEAN@", str(clean))):
        c = c.replace(k, v)
    return c


def evaluate_manager_probe(rc, out):
    """Fail closed: exactly the fixed ordered markers and exit 0; messages name no guest data."""
    if rc != 0:
        raise O.InstrumentationError(f"manager-timeout probe failed (exit {rc})")
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    if tuple(lines) != MP_LINES:
        raise O.InstrumentationError("manager-timeout probe incomplete or malformed")


def check_manager_timeout_probe(lab, vm, tag):
    rc, out = vm.run(manager_probe_cmd(secrets.token_hex(6)), 120)
    evaluate_manager_probe(rc, out)
    lab.step(f"{tag}: synthetic transient unit with a timeout-wrapped helper and descendant is stopped by the service manager "
             "(cgroup membership and lock observed, timeout observed, cgroup empty, lock reacquired early, scratch removed)", True)


# --- installed manager-adapter rehearsal (#83 §6.1b): the EXACT installed topo_locked topo_mgr_op, once, isolated state ----------------
AD_LINES = ("ADAPTER-SEED-ONLY-BEFORE", "ADAPTER-FRESH-DIR", "ADAPTER-RAN", "ADAPTER-PAYLOAD-ONE", "ADAPTER-NO-RESIDUE",
            "ADAPTER-LOCK-FREE", "ADAPTER-UNIT-ABSENT", "ADAPTER-CLEANED", "ADAPTER-SEED-ONLY-AFTER", "ADAPTER-DONE")
AD_RUN = 120          # seconds: hard outer bound on the one adapter run (client default 30 s is NOT overridden)
# disposable PUBLIC test key: a real, ssh-keygen-parseable ed25519 public key generated for this fixture; no private material was
# retained, so nothing can authenticate with it. Never logged by the adapter.
AD_SEED_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPLzMl6GF7GSW1ixJqOSpo/bqE+Y6/kTfNQyZ293OvI hoss-adapter-test"
AD_SEED_NAME = "adaptertest"
# Pinned on the HOST from the fixture constant (never read back from the guest): the public key line plus its final LF.
AD_SEED_DIGEST = hashlib.sha256((AD_SEED_KEY + "\n").encode()).hexdigest()
AD_POLLS = 5        # bounded fresh manager reads (1 s apart) for the collected unit to read absent
_AD_TEMPLATE = (
    "(set +e; D=@RUN@/hoss-adapter-@HEX@; S=$D/state; DS=@DEFSTATE@; KS=$DS/seed/adaptertest/authorized_keys; TOPO=@TOPO@; "
    "absent() { [ ! -e \"$1\" ] && [ ! -L \"$1\" ]; }; "
    # seedok: the persistent default topology directory holds EXACTLY the verified public seed tree (find enumeration must succeed; exact
    # type/owner/mode listing; the key file is a plain single-link regular file whose digest equals the host-pinned one). Read-only.
    "seedok() { o=$(find $DS -printf '%y %U %G %m %p\\n' 2>/dev/null) || return 1; "
    "w=$(printf 'd @OWNER@ 700 %s\\nd @OWNER@ 700 %s/seed\\nd @OWNER@ 700 %s/seed/adaptertest\\nf @OWNER@ 600 %s/seed/adaptertest/authorized_keys' $DS $DS $DS $DS); "
    "[ \"$(printf '%s\\n' \"$o\" | LC_ALL=C sort)\" = \"$w\" ] && [ -f $KS ] && [ ! -L $KS ] && [ \"$(stat -c %h -- $KS)\" = 1 ] && "
    "d=$(sha256sum < $KS) && [ \"${d%% *}\" = @SEEDDIGEST@ ]; }; "
    # 1. the persistent seed-only tree must be intact before; nothing below writes to it
    "seedok || exit 1; echo ADAPTER-SEED-ONLY-BEFORE; "
    # 2. fresh exclusive root-only directory: plain mkdir (no -p) fails on ANY collision; owner and mode verified
    "mkdir -m 0700 $D || exit 1; [ \"$(stat -c '%u %a' $D)\" = \"$(id -u) 700\" ] || exit 1; "
    # 2b. stage ONE disposable PUBLIC test key (no private counterpart exists) as the only seed entry, only inside this exclusive scratch;
    #     its digest is recorded so the same input can be proven unchanged. Never staged in the default state.
    "SK=$S/seed/adaptertest/authorized_keys; mkdir -m 0700 $S $S/seed $S/seed/adaptertest || exit 1; "
    "cat -- $KS > $SK && chmod 0600 $SK || exit 1; K0=$(sha256sum < $SK | cut -c1-64); "
    "[ \"$K0\" = @SEEDDIGEST@ ] || exit 1; echo ADAPTER-FRESH-DIR; "
    # 3. the one run: clean environment (no HOSS_TOPO_MGR_TIMEOUT/LOCK_WAIT override => defaults), source-only, no command dispatch,
    #    only topo_locked topo_mgr_op; all output kept inside $D. No retry. Outer timeout is bounded; nothing is ever stopped by name.
    "timeout -k 5 @RUNLIM@ env -i PATH=\"$PATH\" HOME=/root HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S "
    "bash -c 'source \"$1\" && topo_locked topo_mgr_op' x $TOPO >$D/out 2>&1 </dev/null; rc=$?; "
    "[ $rc = 0 ] || exit 1; echo ADAPTER-RAN; "
    # 4. exactly one payload line holding one valid 24-hex id (file is 25 bytes: id + LF)
    "P=$S/.mgr-payload-log; [ -f $P ] && [ ! -L $P ] && [ \"$(stat -c %s $P)\" = 25 ] && id=$(cat $P) && "
    "[[ $id =~ ^[0-9a-f]{24}$ ]] || exit 1; echo ADAPTER-PAYLOAD-ONE; "
    # 5. state holds ONLY the lock, the payload log and the one staged seed tree: no barrier, operation record, settlement marker or temp
    #    file; the seed tree is exactly the staged entry and its key file is byte-identical (not consumed, rewritten or added to)
    "[ \"$(LC_ALL=C ls -A $S)\" = \"$(printf '.lock\\n.mgr-payload-log\\nseed')\" ] || exit 1; "
    "[ \"$(cd $S/seed && find . | LC_ALL=C sort)\" = \"$(printf '.\\n./adaptertest\\n./adaptertest/authorized_keys')\" ] || exit 1; "
    "[ -f $SK ] && [ ! -L $SK ] && [ \"$(stat -c '%u %a' $SK)\" = \"$(id -u) 600\" ] && [ \"$(sha256sum < $SK | cut -c1-64)\" = \"$K0\" ] || exit 1; "
    "echo ADAPTER-NO-RESIDUE; "
    "( flock -n 9 ) 9>>$S/.lock || exit 1; echo ADAPTER-LOCK-FREE; "
    # 6. fresh successful manager reads (each bounded) of exactly this unit: Id matches, not-found/inactive. A failed read is never proof.
    "U=hoss-topo-op-$id.service; want=$(printf 'ActiveState=inactive\\nId=%s\\nLoadState=not-found' $U); ok=; n=0; "
    "while [ $n -lt @POLLS@ ]; do o=$(timeout -k 2 10 systemctl show --no-pager -p Id -p LoadState -p ActiveState -- $U 2>/dev/null) && "
    "[ \"$(printf %s \"$o\" | LC_ALL=C sort)\" = \"$want\" ] && { ok=1; break; }; n=$((n+1)); sleep 1; done; "
    "[ -n \"$ok\" ] || exit 1; echo ADAPTER-UNIT-ABSENT; "
    # 7. cleanup of the owned scratch only (mkdir succeeded above), verified; any failure above leaves $D as refusal evidence
    "rm -rf $D; absent $D || exit 1; echo ADAPTER-CLEANED; "
    "seedok || exit 1; echo ADAPTER-SEED-ONLY-AFTER; echo ADAPTER-DONE)")


def adapter_rehearsal_cmd(hexid, run="/run", topo=PF_TOPO, defstate="/var/lib/hoss/topology", runlim=AD_RUN, polls=AD_POLLS, owner="0 0"):
    if not MP_HEX_RX.fullmatch(hexid):
        raise ValueError("id must be 12 lowercase hex characters")
    for v in (run, topo, defstate):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", v):
            raise ValueError("unsafe path")
    if not isinstance(owner, str) or not re.fullmatch(r"[0-9]+ [0-9]+", owner):
        raise ValueError("owner must be 'uid gid'")
    for v in (runlim, polls):
        if type(v) is not int or v < 1:
            raise ValueError("bounds must be positive integers")
    c = _AD_TEMPLATE
    for k, v in (("@OWNER@", owner), ("@SEEDDIGEST@", AD_SEED_DIGEST), ("@HEX@", hexid), ("@RUN@", run), ("@TOPO@", topo), ("@DEFSTATE@", defstate), ("@RUNLIM@", str(runlim)), ("@POLLS@", str(polls))):
        c = c.replace(k, v)
    return c


def evaluate_adapter_rehearsal(rc, out):
    """Fail closed: exactly the fixed ordered markers and exit 0 (partial output or nonzero status is a refusal); names no guest data."""
    if rc != 0:
        raise O.InstrumentationError(f"installed manager-adapter rehearsal refused (exit {rc}); scratch retained for the disposable guest")
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    if tuple(lines) != AD_LINES:
        raise O.InstrumentationError("installed manager-adapter rehearsal incomplete or malformed")


def check_manager_adapter_rehearsal(lab, vm, tag):
    rc, out = vm.run(adapter_rehearsal_cmd(secrets.token_hex(6)), AD_RUN + 60)
    evaluate_adapter_rehearsal(rc, out)
    lab.step(f"{tag}: installed manager adapter (topo_locked topo_mgr_op, isolated state, default 30 s client) ran its fixed workload once: "
             "the one scanned seed identity (candidate uid selected locally by the normal ledger contracts in a fresh private scratch ledger, "
             "removed afterwards; the production ledger is never written; operation id as generation), a real A0 pending add written in that "
             "scratch ledger (scanned name, normalized seed key digest, scratch ledger id, operation, generation, seed provenance) was reopened "
             "and matched field for field, excluded the candidate uid (occupied) with a strictly higher valid next uid and the counter untouched, "
             "and only after verified scratch removal the scanned identity rendered a matching canonical backend Pod "
             "from the installed template (identity, uid, generation, home claim; render only, nothing applied or logged), "
             "one valid payload id, no barrier/operation/settlement residue, lock reacquirable, collected unit absent on a fresh read, "
             "scratch removed, default state still holds exactly the verified seed-only tree (before and after)", True)


CRI_ID_RX = re.compile(r"sha256:[0-9a-f]{64}")
JB_REPO = JB_TAG.rsplit(":", 1)[0]                                  # localhost/hoss-jumpbox
REPO_DIGEST_RX = re.compile(re.escape(JB_REPO) + r"@sha256:[0-9a-f]{64}")
BACKEND_RD = "backend_repo_digest"                                  # key in the ids dict returned by jumpbox_archive_imported


def backend_repo_digest(record):
    """The ONE repository digest of the unique imported backend CRI record, or None. Registry-normalised (docker.io/ stripped); the record
    must carry exactly one repoDigests entry, in the backend repository, with a full sha256: anything else is malformed/foreign/ambiguous."""
    rd = record.get("repoDigests") if isinstance(record, dict) else None
    if not isinstance(rd, list) or len(rd) != 1 or not isinstance(rd[0], str):
        return None
    n = O._norm_image(rd[0])
    return n if REPO_DIGEST_RX.fullmatch(n) else None


def jumpbox_archive_imported(lab, vm, tag, archive_sha):
    rc, out = vm.run(O.CRICTL_CMD, 120)
    O.check_images(rc, out)
    seen = {}   # normalized tag -> list of CRI image ids carrying it (one entry per occurrence)
    recs = {}   # normalized tag -> list of the CRI records carrying it (the SAME occurrences)
    for i in json.loads(out)["images"]:
        for t in i.get("repoTags", []):
            seen.setdefault(O._norm_image(t), []).append(i.get("id"))
            recs.setdefault(O._norm_image(t), []).append(i)
    ids = {}
    for name, want in (("jumpbox backend", JB_TAG), ("front", FRONT_TAG)):   # BOTH images of the one digest-bound archive
        occ = seen.get(want, [])
        iid = occ[0] if len(occ) == 1 else None
        ok = len(occ) == 1 and isinstance(iid, str) and CRI_ID_RX.fullmatch(iid) is not None
        ids[want] = iid if ok else None
        # observed tag + CRI id are recorded for lead comparison with build-manifest.json archive_config_ids (not a source/operator proof)
        lab.step(f"{tag}: {name} image ({want}) imported by k3s exactly once with a full sha256 CRI id", ok,
                 observed_tag=want, observed_cri_id=ids[want], occurrences=len(occ))
    lab.step(f"{tag}: the two imported images have distinct CRI ids",
             ids[JB_TAG] is not None and ids[FRONT_TAG] is not None and ids[JB_TAG] != ids[FRONT_TAG],
             backend_cri_id=ids[JB_TAG], front_cri_id=ids[FRONT_TAG])
    occ = recs.get(JB_TAG, [])
    rd = backend_repo_digest(occ[0]) if len(occ) == 1 and ids[JB_TAG] is not None else None
    ids[BACKEND_RD] = rd
    lab.step(f"{tag}: the unique imported backend CRI record carries exactly one repository digest in the backend repository",
             rd is not None, backend_repo_digest=rd)
    rc, out = vm.run("sha256sum /var/lib/hoss/k3s/agent/images/hoss-jumpbox-image.tar", 120)
    lab.step(f"{tag}: persisted archive digest is the trusted one", rc == 0 and out.split()[:1] == [archive_sha])
    return ids


def compare_boots(lab, a, b):
    lab.step("boot ids differ between the two boots", a["boot_id"] != b["boot_id"])
    for k in ("instance_id", "state_partuuid", "state_label", "state_disk_serial"):
        lab.step(f"same {k} across both boots", a[k] == b[k])
    for k in K8S_IDENTITY_KEYS:
        if not a.get(k) or not b.get(k):
            raise O.InstrumentationError(f"{k} missing; cannot compare")
        lab.step(f"same Kubernetes {k} across both boots", a[k] == b[k])   # full values compared in memory; none is recorded


# --- guest-only A2 home-preparation proof (#83 §3.1; boot2 only, once, after BOTH no-slot baselines, adapter, seed and persistence checks) ---
# ONE synthetic identity (fixed non-reserved name, uid from a fresh scratch ledger) is driven through the REAL installed hoss-topology under
# topo_locked in a fresh private /run scratch ledger: real ledger init, a valid synthetic production A0 intent, the real A1 counter advance,
# then topo_home_prepare exactly once (the real fixed home script creates the dedicated slot). No operator, no production add, no seed
# consumption, no purge (the disposable disk/guest is destroyed and verified gone by the runner). NOT a persistence-across-reboot proof.
A2_NAME, A2_UID = "a2probe", 20001
A2_ID = f"{A2_NAME}.{A2_UID}"
A2_MIB, A2_BYTES = 128, 128 * 1048576
A2_INODES = A2_INODES_MAX = 4096            # the installed fixed limit (mke2fs -N 4096; qemu_offline_boot_test.py allows <= 4096): no tolerance
A2_RUN = 240                              # outer bound on the one worker (the home script itself is bounded at 120 s inside topo_home_run)
A2_LINES = ("A2-NOSLOTS-BEFORE", "A2-FRESH-DIR", "A2-LEDGER-A0-A1-PREPARED", "A2-MOUNT-EXACT", "A2-BACKING-FULL", "A2-ISOLATED",
            "A2-ROOT-0700", "A2-INODES-BOUNDED", "A2-MARKER-READBACK", "A2-ONLY-THIS-SLOT", "A2-SCRATCH-LEDGER-ONLY", "A2-CLEANED",
            "A2-LIMITS-AFTER", "A2-DONE")
_A2_WORKER = (
    'source "$1" || exit 90; '
    'a2() { topo_ledger_init || return 91; led=$(topo_ledger_id) && [[ $led =~ ^[0-9a-f]{32}$ ]] || return 92; '
    'uid=$(topo_next_uid) && [ "$uid" = @UID@ ] || return 93; '
    'op=$(rand_hex 12) && gen=$(rand_hex 12) && [[ $op =~ ^[0-9a-f]{24}$ ]] && [[ $gen =~ ^[0-9a-f]{24}$ ]] || return 94; '
    'PEND_EXTRA=$(printf "mode=prod\\nepoch=1\\nsa=op-%s-e1\\ncrb=hoss-op-%s-e1" $uid $uid) '
    'pend_write @NAME@ $led $op $uid $gen $(printf %064d 0 | tr 0 a) A0 || return 95; '
    'topo_counter_advance $uid || return 96; '
    'topo_home_prepare @NAME@ $uid $op $gen || return 97; }; '
    'topo_locked a2')
_A2_TEMPLATE = (
    "(set +e; D=@RUN@/hoss-a2-@HEX@; S=$D/state; TOPO=@TOPO@; B=@BASE@; SR=@STATEROOT@; ID=@ID@; IMG=$B/slots/$ID.img; MP=$B/mnt/$ID; "
    "WANT=@WANT@; absent() { [ ! -e \"$1\" ] && [ ! -L \"$1\" ]; }; "
    # 0. the unchanged no-slot baseline and the fixed limits record, re-read immediately before the one effect (no repair, no wildcard)
    "o=$( @SLOTS@ ) && [ \"$o\" = NOSLOTS ] || exit 1; o=$( @LIMITS@ ) && [ \"$o\" = LIMITSOK ] || exit 1; echo A2-NOSLOTS-BEFORE; "
    # 1. fresh exclusive root-only scratch: plain mkdir fails on ANY collision; the scratch ledger lives only here (never the default state)
    "mkdir -m 0700 $D || exit 1; [ \"$(stat -c %u:%a $D)\" = @OWN@:700 ] || exit 1; echo A2-FRESH-DIR; "
    # 2. the one run: clean environment, source-only, private ledger; worker output stays in $D (never shown). No retry.
    "timeout -k 5 @RUNLIM@ env -i PATH=\"$PATH\" HOME=/root HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S "
    "bash -c '" + _A2_WORKER + "' x $TOPO >$D/out 2>&1 </dev/null; rc=$?; [ $rc = 0 ] || exit 1; echo A2-LEDGER-A0-A1-PREPARED; "
    # 3. exactly one mount of the slot: ext4, loop-backed by exactly this id's image, that image backing exactly one loop device
    "mi=$(awk -v mp=$MP '$5 == mp {c++; for (i = 1; i <= NF; i++) if ($i == \"-\") t = $(i + 1)} END {print c + 0, t}' @MINFO@) && "
    "[ \"$mi\" = \"1 ext4\" ] || exit 1; "
    "mm=$(awk -v mp=$MP '$5 == mp {print $3}' @MINFO@) && [[ $mm =~ ^7:[0-9]+$ ]] || exit 1; "
    "bf=$(cat @SYS@/dev/block/$mm/loop/backing_file) && [ \"$bf\" = \"$IMG\" ] || exit 1; "
    "n=0; for f in @SYS@/block/loop*/loop/backing_file; do [ -e \"$f\" ] || continue; v=$(cat \"$f\") || exit 1; [ \"$v\" = \"$IMG\" ] && n=$((n + 1)); done; "
    "[ $n = 1 ] || exit 1; echo A2-MOUNT-EXACT; "
    # 4. the backing file: root-owned 0600 single-link regular file, exactly the recorded size, fully allocated
    "{ [ -f $IMG ] && [ ! -L $IMG ] && [ \"$(stat -c %u:%a:%h $IMG)\" = @OWN@:600:1 ] && [ \"$(stat -c %s $IMG)\" = $WANT ] && "
    "[ \"$(cat $B/slots/$ID.size)\" = $WANT ] && bl=$(stat -c '%b %B' $IMG) && [ $(( ${bl% *} * ${bl#* } )) -ge $WANT ]; } || exit 1; echo A2-BACKING-FULL; "
    # 5. a filesystem distinct from both the parent home mount and the control state
    "cd=$(stat -c %d $MP) && cm=$(stat -c %d $B/mnt) && cs=$(stat -c %d $SR) && [ -n \"$cd\" ] && [ \"$cd\" != \"$cm\" ] && [ \"$cd\" != \"$cs\" ] && "
    "[ \"$cm\" != \"$cs\" ] || exit 1; echo A2-ISOLATED; "
    "[ \"$(stat -c %u:%a $MP)\" = @OWN@:700 ] || exit 1; echo A2-ROOT-0700; "
    "ni=$(stat -f -c %c $MP) && [[ $ni =~ ^[1-9][0-9]{0,8}$ ]] && [ $ni -ge @INOMIN@ ] && [ $ni -le @INOMAX@ ] || exit 1; echo A2-INODES-BOUNDED; "
    # 6. marker written, flushed, read back byte-exact (value never printed), removed again; the home holds nothing else
    "tok=$(cat /proc/sys/kernel/random/uuid) && [ ${#tok} = 36 ] && M=$MP/.a2-marker && printf %s \"$tok\" > $M && sync && "
    "[ \"$(cat $M)\" = \"$tok\" ] && rm -f $M && sync && absent $M || exit 1; "
    "l=$(ls -A $MP) || exit 1; r=$(printf '%s\\n' \"$l\" | grep -vx lost+found); [ -z \"$r\" ] || exit 1; echo A2-MARKER-READBACK; "
    # 7. exactly this one slot exists (image + size record; the parent mnt holds only it and an optional lost+found)
    "l=$(LC_ALL=C ls -A $B/slots) || exit 1; [ \"$l\" = \"$(printf '%s\\n%s' $ID.img $ID.size)\" ] || exit 1; "
    "l=$(ls -A $B/mnt) || exit 1; r=$(printf '%s\\n' \"$l\" | grep -vx lost+found); [ \"$r\" = \"$ID\" ] || exit 1; echo A2-ONLY-THIS-SLOT; "
    # 8. the scratch ledger still holds exactly the A0 intent (nothing committed or admitted) and the advanced counter
    "P=$S/pending/@NAME@.add; [ -f $P ] && [ ! -L $P ] && grep -qx phase=A0 $P && grep -qx mode=prod $P && grep -qx uid=@UID@ $P && "
    "[ -z \"$(ls -A $S/ident)\" ] && [ \"$(cat $S/next-uid)\" = @NEXTUID@ ] || exit 1; echo A2-SCRATCH-LEDGER-ONLY; "
    # 9. owned scratch removed and verified; slot, mount and image stay (no purge: the disposable disk is destroyed instead)
    "rm -rf $D; absent $D || exit 1; echo A2-CLEANED; "
    "o=$( @LIMITS@ ) && [ \"$o\" = LIMITSOK ] || exit 1; echo A2-LIMITS-AFTER; echo A2-DONE)")


def home_a2_cmd(hexid, run="/run", topo=PF_TOPO, base=HOME_BASE, stateroot="/var/lib/hoss", runlim=A2_RUN, owner="0",
                minfo="/proc/self/mountinfo", sysroot="/sys", want=A2_BYTES, inomin=A2_INODES, inomax=A2_INODES_MAX):
    if not MP_HEX_RX.fullmatch(hexid):
        raise ValueError("id must be 12 lowercase hex characters")
    for v in (run, topo, base, stateroot, minfo, sysroot):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", v):
            raise ValueError("unsafe path")
    if not isinstance(owner, str) or not re.fullmatch(r"[0-9]+", owner):
        raise ValueError("owner must be a numeric uid")
    for v in (runlim, want, inomin, inomax):
        if type(v) is not int or v < 1:
            raise ValueError("bounds must be positive integers")
    c = _A2_TEMPLATE
    for k, v in (("@SLOTS@", slots_cmd(base)), ("@LIMITS@", limits_cmd(base)), ("@RUN@", run), ("@HEX@", hexid), ("@TOPO@", topo), ("@BASE@", base),
                 ("@STATEROOT@", stateroot), ("@ID@", A2_ID), ("@NAME@", A2_NAME), ("@UID@", str(A2_UID)), ("@NEXTUID@", str(A2_UID + 1)),
                 ("@OWN@", owner), ("@RUNLIM@", str(runlim)), ("@MINFO@", minfo), ("@SYS@", sysroot), ("@WANT@", str(want)),
                 ("@INOMIN@", str(inomin)), ("@INOMAX@", str(inomax))):
        c = c.replace(k, v)
    return c


def evaluate_home_a2(rc, out):
    """Fail closed: exactly the fixed ordered markers and exit 0 (partial output or a nonzero status is a refusal); names no guest data."""
    if rc != 0:
        raise O.InstrumentationError(f"installed A2 home-preparation proof refused (exit {rc}); scratch and any slot retained for the disposable guest")
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    if tuple(lines) != A2_LINES:
        raise O.InstrumentationError("installed A2 home-preparation proof incomplete or malformed")


def check_home_a2(lab, vm, tag):
    rc, out = vm.run(home_a2_cmd(secrets.token_hex(6)), A2_RUN + 120)
    evaluate_home_a2(rc, out)
    lab.ev.setdefault("home_a2", {})[tag] = {"id": A2_ID, "backing_bytes": A2_BYTES, "inode_bounds": [A2_INODES, A2_INODES_MAX],
                                             "scope": "guest-only, disposable boot2, one synthetic slot, no purge, no persistence claim"}
    lab.step(f"{tag}: guest-only A2 proof on the disposable guest: after the unchanged no-slot baselines, the installed hoss-topology under "
             "topo_locked in a fresh private /run scratch ledger (real ledger init, valid synthetic production A0, real A1) ran topo_home_prepare "
             f"exactly once for the one fixed synthetic identity {A2_ID} (no operator, no production add, seed not consumed); that slot is mounted "
             f"exactly once as ext4 on a loop device backed by its own image ({A2_MIB} MiB, root 0600, fully allocated, exact recorded size), "
             "on a filesystem distinct from the parent home mount and the control state, mount root root-owned 0700, inode count bounded, "
             "marker written and read back byte-exact then removed, exactly this one slot present, scratch ledger still at A0 with the counter "
             "advanced, scratch removed; nothing purged and nothing claimed about persistence across a reboot (the disposable disk is destroyed)", True)


# --- reboot persistence of the SAME synthetic A2 home (boot2 writes a fresh marker; boot3 verifies it after the REAL startup mount) ---
# Boot2 (after the A2 proof) creates ONE fresh random marker inside the verified slot, flushes it, and the guest emits only sha256 digests:
# of the marker and of the filesystem identity (ext4 UUID + backing inode + size). The host keeps only those digests in memory. Boot3 is a
# clean reboot of the same disk with no network; the guest re-derives both digests read-only and the host compares them. Nothing in the
# boot3 verification runs ensure/prepare/purge or creates a slot; the unit must have been started by the system (arg-less ExecStart).
P_MARK = ".persist-marker"
P_RUN = 120
_P_SHOW = ("o=$(systemctl show hoss-jumpbox-home.service -p ActiveState -p Result -p ActiveEnterTimestampMonotonic -p ExecStart --no-pager) && "
           "printf '%s\\n' \"$o\" | grep -qx ActiveState=active && printf '%s\\n' \"$o\" | grep -qx Result=success && "
           "printf '%s\\n' \"$o\" | grep -Eqx 'ActiveEnterTimestampMonotonic=[1-9][0-9]*' && "
           "[ \"$(printf '%s\\n' \"$o\" | grep -cF 'argv[]=/opt/bin/hoss-jumpbox-home.sh ;')\" = 1 ] && "
           "printf '%s\\n' \"$o\" | grep -q '^ExecStart={ path=/opt/bin/hoss-jumpbox-home.sh ;' || exit 1; echo P3-STARTUP-MOUNT; ")
_P_COMMON = (
    "mi=$(awk -v mp=$MP '$5 == mp {c++; for (i = 1; i <= NF; i++) if ($i == \"-\") t = $(i + 1)} END {print c + 0, t}' @MINFO@) && "
    "[ \"$mi\" = \"1 ext4\" ] || exit 1; "
    "mm=$(awk -v mp=$MP '$5 == mp {print $3}' @MINFO@) && [[ $mm =~ ^7:[0-9]+$ ]] || exit 1; "
    "bf=$(cat @SYS@/dev/block/$mm/loop/backing_file) && [ \"$bf\" = \"$IMG\" ] || exit 1; "
    "n=0; for f in @SYS@/block/loop*/loop/backing_file; do [ -e \"$f\" ] || continue; v=$(cat \"$f\") || exit 1; [ \"$v\" = \"$IMG\" ] && n=$((n + 1)); done; "
    "[ $n = 1 ] || exit 1; echo @T@-MOUNT-EXACT; "
    "{ [ -f $IMG ] && [ ! -L $IMG ] && [ \"$(stat -c %u:%a:%h $IMG)\" = @OWN@:600:1 ] && [ \"$(stat -c %s $IMG)\" = $WANT ] && "
    "[ \"$(cat $B/slots/$ID.size)\" = $WANT ] && bl=$(stat -c '%b %B' $IMG) && [ $(( ${bl% *} * ${bl#* } )) -ge $WANT ]; } || exit 1; echo @T@-BACKING-FULL; "
    "cd=$(stat -c %d $MP) && cm=$(stat -c %d $B/mnt) && cs=$(stat -c %d $SR) && [ -n \"$cd\" ] && [ \"$cd\" != \"$cm\" ] && [ \"$cd\" != \"$cs\" ] && "
    "[ \"$cm\" != \"$cs\" ] || exit 1; echo @T@-ISOLATED; "
    "[ \"$(stat -c %u:%a $MP)\" = @OWN@:700 ] || exit 1; echo @T@-ROOT-0700; "
    "ni=$(stat -f -c %c $MP) && [[ $ni =~ ^[1-9][0-9]{0,8}$ ]] && [ $ni -ge @INOMIN@ ] && [ $ni -le @INOMAX@ ] || exit 1; echo @T@-INODES-BOUNDED; "
    "l=$(LC_ALL=C ls -A $B/slots) || exit 1; [ \"$l\" = \"$(printf '%s\\n%s' $ID.img $ID.size)\" ] || exit 1; "
    "r=$(ents $B/mnt) || exit 1; [ \"$r\" = \"$B/mnt/$ID\" ] || exit 1; echo @T@-ONLY-SLOT; "
    "o=$( @LIMITS@ ) && [ \"$o\" = LIMITSOK ] || exit 1; echo @T@-LIMITS; ")
_P_IDENT = (
    "dev=$(findmnt -n -o SOURCE --mountpoint $MP) && u=$(blkid -s UUID -o value \"$dev\") && [[ $u =~ ^[0-9a-f-]{36}$ ]] && "
    "ino=$(stat -c %i $IMG) && sz=$(stat -c %s $IMG) && idg=$(printf '%s:%s:%s' \"$u\" \"$ino\" \"$sz\" | sha256sum) && idg=${idg%% *} && "
    "[[ $idg =~ ^[0-9a-f]{64}$ ]] || exit 1; echo @T@-IDENT $idg; ")
_P_VARS = ("(set +e; export LC_ALL=C; B=@BASE@; SR=@STATEROOT@; ID=@ID@; IMG=$B/slots/$ID.img; MP=$B/mnt/$ID; WANT=@WANT@; M=$MP/@MARK@; "
           # Fail-closed enumeration: FULL paths of every entry (hidden included) except a genuine lost+found DIRECTORY (ext4 creates one
           # in a fresh filesystem; find without -L, so a symlink/file of that name is listed). find's status is checked on the
           # assignment (never piped away); the path prefix survives command-substitution newline stripping, so newline names are caught.
           "ents() { find \"$1\" -mindepth 1 -maxdepth 1 ! \\( -name lost+found -type d \\); }; ")
_P_WRITE = (
    _P_VARS + _P_COMMON.replace("@T@", "P2") +
    "[ ! -e $M ] && [ ! -L $M ] && r=$(ents $MP) && [ -z \"$r\" ] || exit 1; "
    "tok=$(cat /proc/sys/kernel/random/uuid) && [ ${#tok} = 36 ] && { umask 077; printf %s \"$tok\" > $M; } && chmod 0600 $M && sync && "
    "[ \"$(cat $M)\" = \"$tok\" ] && r=$(ents $MP) && [ \"$r\" = \"$M\" ] || exit 1; echo P2-MARKER-FLUSHED; " +
    _P_IDENT.replace("@T@", "P2") +
    "md=$(printf %s \"$tok\" | sha256sum) && md=${md%% *} && [[ $md =~ ^[0-9a-f]{64}$ ]] || exit 1; echo P2-MARK $md; echo P2-DONE)")
_P_VERIFY = (
    _P_VARS + _P_SHOW + _P_COMMON.replace("@T@", "P3") +
    "[ -f $M ] && [ ! -L $M ] && [ \"$(stat -c %u:%a:%h:%s $M)\" = @OWN@:600:1:36 ] && "
    "r=$(ents $MP) && [ \"$r\" = \"$M\" ] || exit 1; echo P3-MARKER-PRESENT; " +
    _P_IDENT.replace("@T@", "P3") +
    "md=$(sha256sum < $M) && md=${md%% *} && [[ $md =~ ^[0-9a-f]{64}$ ]] || exit 1; echo P3-MARK $md; echo P3-DONE)")
P2_TAGS = ("P2-MOUNT-EXACT", "P2-BACKING-FULL", "P2-ISOLATED", "P2-ROOT-0700", "P2-INODES-BOUNDED", "P2-ONLY-SLOT", "P2-LIMITS",
           "P2-MARKER-FLUSHED", "P2-IDENT", "P2-MARK", "P2-DONE")
P3_TAGS = ("P3-STARTUP-MOUNT", "P3-MOUNT-EXACT", "P3-BACKING-FULL", "P3-ISOLATED", "P3-ROOT-0700", "P3-INODES-BOUNDED", "P3-ONLY-SLOT",
           "P3-LIMITS", "P3-MARKER-PRESENT", "P3-IDENT", "P3-MARK", "P3-DONE")


def _persist_cmd(template, base, stateroot, minfo, sysroot, want, inomin, inomax, owner):
    for v in (base, stateroot, minfo, sysroot):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", v):
            raise ValueError("unsafe path")
    if not isinstance(owner, str) or not re.fullmatch(r"[0-9]+", owner):
        raise ValueError("owner must be a numeric uid")
    for v in (want, inomin, inomax):
        if type(v) is not int or v < 1:
            raise ValueError("bounds must be positive integers")
    c = template
    for k, v in (("@LIMITS@", limits_cmd(base)), ("@BASE@", base), ("@STATEROOT@", stateroot), ("@ID@", A2_ID), ("@OWN@", owner),
                 ("@MINFO@", minfo), ("@SYS@", sysroot), ("@WANT@", str(want)), ("@INOMIN@", str(inomin)), ("@INOMAX@", str(inomax)),
                 ("@MARK@", P_MARK)):
        c = c.replace(k, v)
    return c


def persist_write_cmd(base=HOME_BASE, stateroot="/var/lib/hoss", minfo="/proc/self/mountinfo", sysroot="/sys", want=A2_BYTES,
                      inomin=A2_INODES, inomax=A2_INODES_MAX, owner="0"):
    return _persist_cmd(_P_WRITE, base, stateroot, minfo, sysroot, want, inomin, inomax, owner)


def persist_verify_cmd(base=HOME_BASE, stateroot="/var/lib/hoss", minfo="/proc/self/mountinfo", sysroot="/sys", want=A2_BYTES,
                       inomin=A2_INODES, inomax=A2_INODES_MAX, owner="0"):
    return _persist_cmd(_P_VERIFY, base, stateroot, minfo, sysroot, want, inomin, inomax, owner)


def parse_persist(rc, out, tags, digest_tags):
    """Fail closed: exit 0 and EXACTLY the ordered tags (digest tags carry one 64-hex digest). Returns {digest tag: digest}.
    Duplicate, reordered, missing, extra or malformed lines are instrumentation faults; no guest text is echoed."""
    if rc != 0:
        raise O.InstrumentationError(f"persistence proof refused (exit {rc})")
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    if len(lines) != len(tags):
        raise O.InstrumentationError("persistence proof incomplete or malformed")
    got = {}
    for line, tag in zip(lines, tags):
        if tag in digest_tags:
            m = re.fullmatch(re.escape(tag) + r" ([0-9a-f]{64})", line)
            if not m:
                raise O.InstrumentationError("persistence proof incomplete or malformed")
            got[tag] = m.group(1)
        elif line != tag:
            raise O.InstrumentationError("persistence proof incomplete or malformed")
    return got


def persist_marker(lab, vm, tag):
    """Boot2 only, after the A2 proof: ONE fresh marker inside the verified home. Returns the two digests, kept in host memory only."""
    rc, out = vm.run(persist_write_cmd(), P_RUN + 60)
    d = parse_persist(rc, out, P2_TAGS, ("P2-IDENT", "P2-MARK"))
    lab.step(f"{tag}: a separate fresh marker was written, flushed and read back inside the verified {A2_ID} home (only digests leave the guest; "
             "the host keeps them in memory for the post-reboot comparison)", True)
    return {"ident": d["P2-IDENT"], "mark": d["P2-MARK"]}


def verify_persisted_home(lab, vm, tag, expect, when):
    """Boot3, read-only: the unit's own startup mount (no ensure/prepare/purge, no new slot) brought back the SAME filesystem and marker."""
    rc, out = vm.run(persist_verify_cmd(), P_RUN + 60)
    d = parse_persist(rc, out, P3_TAGS, ("P3-IDENT", "P3-MARK"))
    lab.step(f"{tag} ({when}): the {A2_ID} slot came back through the real startup mount only (system-started arg-less unit), exactly one ext4 loop mount "
             "of its own fully allocated backing, isolated, root-owned 0700, inode-bounded, the only slot, limits unchanged", True)
    lab.step(f"{tag} ({when}): same filesystem identity as before the reboot (not recreated)", d["P3-IDENT"] == expect["ident"])
    lab.step(f"{tag} ({when}): the boot2 marker is present with the same digest and nothing else is in the home", d["P3-MARK"] == expect["mark"])
# --- read-only comparison of the synthetic slot/marker with the RUNNING hoss-k3s.service mount view (/proc/<MainPID>/root) ---
# Boot2 (after the marker write) and boot3 (after readiness + persistence checks). Pure observation: no namespace entry, no write, no
# service action. It shows that the service's own mount namespace sees the SAME single dedicated loop mount, slot and marker; it does NOT
# prove that a kubelet backend pod is placed on this storage. Only fixed tags and ONE marker digest leave the guest.
SV_TAGS = ("SV-ACTIVE", "SV-MOUNT-ONE", "SV-NO-SYMLINK", "SV-SAME-OBJECT", "SV-MARK", "SV-STABLE", "SV-DONE")
_SV_SNAP = (
    "snap() { o=$(systemctl show hoss-k3s.service -p ActiveState -p MainPID --no-pager) && "
    "[ \"$(printf '%s\\n' \"$o\" | grep -c '^ActiveState=')\" = 1 ] && [ \"$(printf '%s\\n' \"$o\" | grep -c '^MainPID=')\" = 1 ] && "
    "printf '%s\\n' \"$o\" | grep -qx ActiveState=active && p=$(printf '%s\\n' \"$o\" | sed -n 's/^MainPID=//p') && "
    "[[ $p =~ ^[1-9][0-9]*$ ]] && [ \"$p\" -gt 1 ] && st=$(cat /proc/$p/stat) && st=${st##*) } && "
    "s=$(printf '%s\\n' \"$st\" | awk '{print $20}') && [[ $s =~ ^[1-9][0-9]*$ ]] && "
    "ns=$(readlink /proc/$p/ns/mnt) && [[ $ns =~ ^mnt:\\[[0-9]+\\]$ ]] && SNAP=\"$p $s $ns\"; }; ")
_P_SVC = (
    _P_VARS + _SV_SNAP +
    "snap || exit 1; S1=$SNAP; V=/proc/$p/root; PID=$p; echo SV-ACTIVE; "
    "hm=$(awk -v mp=$MP '$5 == mp {print $3}' @MINFO@) && vm=$(awk -v mp=$MP '$5 == mp {print $3}' /proc/$PID/mountinfo) && "
    "[[ $vm =~ ^7:[0-9]+$ ]] && [ \"$vm\" = \"$hm\" ] && "
    "vi=$(awk -v mp=$MP '$5 == mp {c++; for (i = 1; i <= NF; i++) if ($i == \"-\") t = $(i + 1)} END {print c + 0, t}' /proc/$PID/mountinfo) && "
    "[ \"$vi\" = \"1 ext4\" ] || exit 1; echo SV-MOUNT-ONE; "
    "for x in $MP $M; do [ ! -L \"$x\" ] && [ ! -L \"$V$x\" ] && [ \"$(readlink -f \"$V$x\")\" = \"$x\" ] || exit 1; done; "
    "[ -d \"$V$MP\" ] && [ -f \"$V$M\" ] && [ -f $M ] && [ \"$(stat -c %h:%s \"$V$M\")\" = 1:36 ] || exit 1; echo SV-NO-SYMLINK; "
    "hs=$(stat -c %d:%i $MP) && ss=$(stat -c %d:%i \"$V$MP\") && hk=$(stat -c %d:%i $M) && sk=$(stat -c %d:%i \"$V$M\") && "
    "[ -n \"$hs\" ] && [ \"$hs\" = \"$ss\" ] && [ \"$hk\" = \"$sk\" ] && [ \"${hs%%:*}\" = \"${hk%%:*}\" ] || exit 1; echo SV-SAME-OBJECT; "
    "md=$(sha256sum < \"$V$M\") && md=${md%% *} && [[ $md =~ ^[0-9a-f]{64}$ ]] || exit 1; echo SV-MARK $md; "
    "snap || exit 1; [ \"$SNAP\" = \"$S1\" ] || exit 1; echo SV-STABLE; echo SV-DONE)")


def service_view_cmd(base=HOME_BASE, stateroot="/var/lib/hoss", minfo="/proc/self/mountinfo", sysroot="/sys", want=A2_BYTES,
                     inomin=A2_INODES, inomax=A2_INODES_MAX, owner="0"):
    return _persist_cmd(_P_SVC, base, stateroot, minfo, sysroot, want, inomin, inomax, owner)


def verify_service_view(lab, vm, tag, expect, when):
    """Read-only; the evidence is fixed tags and one digest compared in memory with the already accepted marker digest (never recorded)."""
    rc, out = vm.run(service_view_cmd(), P_RUN + 60)
    d = parse_persist(rc, out, SV_TAGS, ("SV-MARK",))
    lab.step(f"{tag} ({when}): the running hoss-k3s.service mount view (read-only, via its main process root, no namespace entry) shows the same "
             "single dedicated loop mount, slot and marker object with an unchanged service process and mount namespace; this does not prove "
             "kubelet backend pod placement", d["SV-MARK"] == expect["mark"])


# --- boot3 only: can KUBELET mount the SAME persisted slot read-only through a local PV/PVC using the actual imported backend image? ---
# One bounded, one-shot, listener-less diagnostic Pod in a fresh uniquely labelled namespace. It uses the storage semantics of the installed
# backend template (local PV at the slot path, Retain, Filesystem, RWO, 128Mi, linux node affinity, PVC bound by volumeName) with fresh names
# and a private storage class. NOT the production backend: no entry script, no .tmp, no Secret/token/Service/port/hostPath/host namespace,
# no capability, no credential, no SSH. Only fixed tags and one marker digest (compared in memory with the boot2 digest) leave the guest.
KS_RUN = 420
KS_KCT = 20                                     # per-kubectl bound inside the guest; every wait loop is additionally deadline-bounded
KS_LABEL = "hoss.dev/a2ks"
KS_TAGS = ("KS-PRECHECK", "KS-RENDER", "KS-STORAGE", "KS-BOUND", "KS-POD-DONE", "KS-IMAGE", "KS-SPEC", "KS-RO", "KS-MARK", "KS-CLEANED",
           "KS-HOME-UNCHANGED", "KS-DONE")
KS_READER = ("set -e; f=/home/op/" + P_MARK + "; [ -f \"$f\" ] && [ ! -L \"$f\" ] && [ \"$(stat -c %s \"$f\")\" = 36 ]; "
             "[ \"$(awk '$2==\"/home/op\"{print $4}' /proc/mounts | wc -l)\" = 1 ]; "
             "awk '$2==\"/home/op\"{print $4}' /proc/mounts | grep -q '^ro,'; echo KS-RO; "
             "d=$(sha256sum < \"$f\"); echo \"KS-MARK ${d%% *}\"")
# hostPID/hostNetwork/hostIPC (core/v1 bool, omitempty) are read back separately in the guest script: omitted or "false" accepted, else refused.
KS_SPEC_PATH = ("{.spec.containers[0].image}|{.spec.containers[0].imagePullPolicy}|{.spec.automountServiceAccountToken}|"
                "{.spec.restartPolicy}|{.spec.volumes[*].name}|"
                "{.spec.volumes[0].persistentVolumeClaim.claimName}|{.spec.volumes[0].persistentVolumeClaim.readOnly}|"
                "{.spec.containers[0].securityContext.privileged}|{.spec.containers[0].securityContext.allowPrivilegeEscalation}|"
                "{.spec.containers[0].securityContext.readOnlyRootFilesystem}|{.spec.containers[0].securityContext.capabilities.drop[*]}|"
                "{.spec.containers[0].ports}|{.spec.containers[0].volumeMounts[*].mountPath}|{.spec.containers[0].volumeMounts[0].readOnly}|"
                "{.spec.securityContext.seccompProfile.type}|{.spec.containers[0].command[0]}")


def ks_names(hexid):
    if not MP_HEX_RX.fullmatch(hexid):
        raise ValueError("id must be 12 lowercase hex characters")
    return {"ns": f"a2ks-{hexid}", "pv": f"a2ks-{hexid}", "pvc": f"a2ks-{hexid}", "pod": f"a2ks-{hexid}", "sc": f"a2ks-{hexid}"}


def ks_manifests(hexid, base=HOME_BASE):
    """(storage_json, pod_json): the minimal objects. Fresh names, one ownership label, nothing but the one slot."""
    n = ks_names(hexid)
    lab = {KS_LABEL: hexid}
    path = f"{base}/mnt/{A2_ID}"
    storage = {"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n["ns"], "labels": dict(lab)}},
        {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": n["pv"], "labels": dict(lab)},
         "spec": {"capacity": {"storage": f"{A2_MIB}Mi"}, "accessModes": ["ReadWriteOnce"], "persistentVolumeReclaimPolicy": "Retain",
                  "storageClassName": n["sc"], "volumeMode": "Filesystem", "local": {"path": path},
                  "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                      {"key": "kubernetes.io/os", "operator": "In", "values": ["linux"]}]}]}}}},
        {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": n["pvc"], "namespace": n["ns"], "labels": dict(lab)},
         "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": n["sc"], "volumeName": n["pv"],
                  "resources": {"requests": {"storage": f"{A2_MIB}Mi"}}}}]}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": n["pod"], "namespace": n["ns"], "labels": dict(lab)},
           "spec": {"automountServiceAccountToken": False, "enableServiceLinks": False, "hostPID": False, "hostNetwork": False,
                    "hostIPC": False, "restartPolicy": "Never", "activeDeadlineSeconds": 90,
                    "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{"name": "reader", "image": JB_TAG, "imagePullPolicy": "Never", "command": ["/bin/sh", "-c", KS_READER],
                                    "securityContext": {"privileged": False, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                        "runAsUser": 0, "capabilities": {"drop": ["ALL"]}},
                                    "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}},
                                    "volumeMounts": [{"name": "home", "mountPath": "/home/op", "readOnly": True}]}],
                    "volumes": [{"name": "home", "persistentVolumeClaim": {"claimName": n["pvc"], "readOnly": True}}]}}
    return json.dumps(storage, sort_keys=True, separators=(",", ":")), json.dumps(pod, sort_keys=True, separators=(",", ":"))


# --- production storage linkage (checked in the guest BEFORE any KS object is created) -----------------------------------------------
# The REAL installed hoss-topology `render` (sourced with HOSS_TOPO_SOURCE_ONLY, clean env, scratch state under /run) renders the INSTALLED
# backend template for the prepared A2 name/uid with a valid synthetic generation. The output stays in a root-only scratch file that is
# NEVER printed and is NEVER applied; only awk-derived facts are compared (in the guest) with the expectation built here from the SAME
# values the private reader objects use (path, size, reclaim, mode, access, affinity). Only awk/bash/timeout/mktemp/stat (already used).
# Explicitly ACCOUNTED differences (production value on the left is checked, the reader's differs by design):
RN_ACCOUNTED = {
    "object_names": "production hjb-home-<uid> for PV/PVC/claim; reader uses private a2ks-<hex>",
    "storage_class": "production hoss-backend-home; reader uses a private per-run class",
    "namespace": "production hoss-backend; reader uses a private per-run namespace",
    "claim_ref": "neither side pre-sets claimRef; both bind through PVC.volumeName",
    "read_only": "reader PVC volume and mount are readOnly (diagnostic); production Pod mounts the claim read-write",
    "labels": "production hoss.dev/uid label; reader hoss.dev/a2ks ownership label",
    "pod_only": "production Pod additionally carries the generation label, HOSS_UID env, /tmp subpath mount and credential Secret volume",
}
RN_PROD_CLASS, RN_PROD_NS = "hoss-backend-home", "hoss-backend"


def _rn_one(prefix):
    return 'one("%s")' % prefix


# (fact key, awk expression) per kind; the expected value is produced by render_expectation in the same order.
_RN_PV = (("name", _rn_one("  name: ")), ("uid", _rn_one("    hoss.dev/uid: ")), ("cap", _rn_one("    storage: ")),
          ("access", _rn_one("  accessModes: ")), ("reclaim", _rn_one("  persistentVolumeReclaimPolicy: ")),
          ("class", _rn_one("  storageClassName: ")), ("mode", _rn_one("  volumeMode: ")), ("path", _rn_one("    path: ")),
          ("aff", _rn_one("            - ")),
          ("chk", 'has("path:") "/" has("host" "Path") "/" has("claimRef") "/" has("nodeAffinity:") "/" has("required:")'))
_RN_PVC = (("name", _rn_one("  name: ")), ("ns", _rn_one("  namespace: ")), ("uid", _rn_one("    hoss.dev/uid: ")),
           ("access", _rn_one("  accessModes: ")), ("class", _rn_one("  storageClassName: ")), ("vol", _rn_one("  volumeName: ")),
           ("req", _rn_one("      storage: ")))
_RN_POD = (("name", _rn_one("  name: ")), ("ns", _rn_one("  namespace: ")), ("uid", _rn_one("    hoss.dev/uid: ")),
           ("gen", _rn_one("    hoss.dev/generation: ")), ("claim", _rn_one("        claimName: ")), ("hvol", "hv()"), ("tail", "tl()"),
           ("env", _rn_one("        - {name: HOSS_UID, value: ")),
           ("m_home", 'eq("        - {name: home, mountPath: /home/op}")'),
           ("m_tmp", 'cnt("        - {name: home, mountPath: /tmp, subPath: ")'),
           ("chk", 'has("claimName:") "/" has("host" "Path") "/" has("{name: home, ") "/" has("persistentVolumeClaim:")'))


# The expected normalized Pod tail (volumeMounts through the end of the Pod document), pinned HERE for the prepared A2 uid and
# independent of the live template. Production values: home claim, credential Secret of THIS uid (mode 256 = 0400), exact .tmp subPath,
# read-only credential mount, in-memory etc volume, and no other mount or volume.
RN_TAIL = ("      volumeMounts:",
           "        - {name: home, mountPath: /home/op}",
           "        - {name: home, mountPath: /tmp, subPath: .tmp}",
           "        - {name: cred, mountPath: /run/hoss/cred, readOnly: true}",
           "        - {name: etc, mountPath: /run/hoss/etc}",
           "  volumes:",
           "    - name: etc",
           "      emptyDir: {medium: Memory, sizeLimit: 4Mi}",
           "    - name: home",
           "      persistentVolumeClaim:",
           "        claimName: hjb-home-%d" % A2_UID,
           "    - name: cred",
           "      secret:",
           "        secretName: hjb-cred-%d" % A2_UID,
           "        defaultMode: 256")
RN_TAIL_BEGIN = "BEGIN{" + "".join('E[%d]="%s"; ' % (i + 1, l) for i, l in enumerate(RN_TAIL)) + "NT=%d} " % len(RN_TAIL)


def _rn_awk():
    """ONE single-line awk program (no quote characters, no '@'): per-document facts, document/kind counts and cross-object agreement."""
    def facts(tag, fields):
        return "f=\"\"; " + " ".join('f=f "%s.%s=" %s ";"; ' % (tag, k, e) for k, e in fields)
    return (
        RN_TAIL_BEGIN +
        'function eq(s,  i,c){c=0;for(i=1;i<=n;i++)if(L[i]==s)c++;return c} '
        'function cnt(p,  i,c){c=0;for(i=1;i<=n;i++)if(substr(L[i],1,length(p))==p)c++;return c} '
        'function one(p,  i,c,v){c=0;v="";for(i=1;i<=n;i++)if(substr(L[i],1,length(p))==p){c++;v=substr(L[i],length(p)+1)}return c==1?v:"?"} '
        'function has(s,  i,c){c=0;for(i=1;i<=n;i++)if(index(L[i],s))c++;return c} '
        # tl(): EXACT positive comparison of the unique normalized tail of the Pod document, from its one `      volumeMounts:` line to the
        # end of the document (line count, indentation, order, values, end), against RN_TAIL pinned in this file (E[], set in BEGIN),
        # not derived from the live template. Direct whole-line equality: no delimiter parsing. Comments/blank lines are already dropped.
        'function tl(  i,s,c,j){c=0;s=0;for(i=1;i<=n;i++)if(L[i]==E[1]){c++;s=i} if(c!=1||has("volumeMounts:")!=1||n-s+1!=NT)return 0; '
        'for(j=1;j<=NT;j++)if(L[s+j-1]!=E[j])return 0; TS=s; return 1} '
        # hv(): the claimName of the home volume, read from the claim line of the exactly matched tail; anything else => "?".
        'function hv(){if(!tl())return "?"; return substr(L[TS+' + str(RN_TAIL.index("        claimName: hjb-home-%d" % A2_UID)) + '],20)} '
        'function doc(  k,f){if(n==0)return; nd++; k=one("kind: "); K[k]++; '
        'if(k=="PersistentVolume"){' + facts("PV", _RN_PV) + 'PVf=f; pvn=one("  name: ")} '
        'else if(k=="PersistentVolumeClaim"){' + facts("PVC", _RN_PVC) + 'PCf=f; pcn=one("  name: "); pcns=one("  namespace: "); pcv=one("  volumeName: ")} '
        'else if(k=="Pod"){' + facts("POD", _RN_POD) + 'PDf=f; pdc=one("        claimName: "); pdh=hv(); pdns=one("  namespace: ")}} '
        '/^---[ \\t]*$/ {doc(); n=0; split("",L); next} '
        '/^[ \\t]*#/ || /^[ \\t]*$/ {next} '
        '{sub(/[ \\t]+$/,""); L[++n]=$0} '
        'END{doc(); a=(pvn!="?" && pvn!="" && pvn==pcv && pcn==pdc && pcn==pdh && pcns==pdns && pcn!="?")?1:0; '
        'printf "docs=%d;kinds=%d/%d/%d/%d;%s%s%sagree=%d;", nd, K["PersistentVolume"], K["PersistentVolumeClaim"], K["Service"], K["Pod"], PVf, PCf, PDf, a}')


RN_AWK = _rn_awk()


def ks_render_gen(hexid):
    return "ksr" + hexid


def render_expectation(hexid, base=HOME_BASE, name=A2_NAME, uid=A2_UID, gen=None):
    """The exact fact string the guest must derive from the rendered installed template. Storage semantics are taken from the SAME objects
    the private reader creates (ks_manifests), so the two cannot drift apart; names/class/namespace are the production ones (accounted)."""
    gen = gen or ks_render_gen(hexid)
    st = json.loads(ks_manifests(hexid, base)[0])
    pv = next(i for i in st["items"] if i["kind"] == "PersistentVolume")["spec"]
    pvc = next(i for i in st["items"] if i["kind"] == "PersistentVolumeClaim")["spec"]
    me = pv["nodeAffinity"]["required"]["nodeSelectorTerms"][0]["matchExpressions"][0]
    aff = "{key: %s, operator: %s, values: [%s]}" % (me["key"], me["operator"], ", ".join(me["values"]))
    flow = lambda l: "[" + ", ".join('"%s"' % x for x in l) + "]"
    pvn = f"hjb-home-{uid}"
    q = '"%s"' % uid
    f = []
    f.append("docs=4;kinds=1/1/1/1;")
    f += [f"PV.name={pvn};", f"PV.uid={q};", f"PV.cap={pv['capacity']['storage']};", f"PV.access={flow(pv['accessModes'])};",
          f"PV.reclaim={pv['persistentVolumeReclaimPolicy']};", f"PV.class={RN_PROD_CLASS};", f"PV.mode={pv['volumeMode']};",
          f"PV.path={pv['local']['path']};", f"PV.aff={aff};", "PV.chk=1/0/0/1/1;"]
    f += [f"PVC.name={pvn};", f"PVC.ns={RN_PROD_NS};", f"PVC.uid={q};", f"PVC.access={flow(pvc['accessModes'])};", f"PVC.class={RN_PROD_CLASS};",
          f"PVC.vol={pvn};", f"PVC.req={pvc['resources']['requests']['storage']};"]
    f += [f"POD.name=hjb-{name}-{uid};", f"POD.ns={RN_PROD_NS};", f"POD.uid={q};", f'POD.gen="{gen}";', f"POD.claim={pvn};", f"POD.hvol={pvn};", "POD.tail=1;",
          'POD.env=%s};' % q, "POD.m_home=1;", "POD.m_tmp=1;", "POD.chk=1/0/2/1;"]
    f.append("agree=1;")
    return "".join(f)


def ks_expected_spec(hexid):
    n = ks_names(hexid)
    return f"{JB_TAG}|Never|false|Never|home|{n['pvc']}|true|false|false|true|ALL||/home/op|true|RuntimeDefault|/bin/sh"


_KS_TEMPLATE = r"""
(set +e; export LC_ALL=C;
HEX=@HEX@; NS=@NS@; PV=@PV@; PVC=@PVC@; POD=@POD@; SC=@SC@; CRI=@CRI@; RD=@RD@; K=@K3S@; MP=@BASE@/mnt/@ID@; M=$MP/@MARK@;
kc() { timeout -k 5 @KCT@ $K kubectl "$@"; };
own() { [ "$(kc get "$@" -o jsonpath='{.metadata.labels.hoss\.dev/a2ks}' --ignore-not-found)" = "$HEX" ]; };
gone() { o=$(kc get "$@" -o name --ignore-not-found) && [ -z "$o" ]; };
del() { if own "$@"; then kc delete "$@" --wait=true --timeout=60s >/dev/null || return 1; fi; };
homeh() { o=$(find $MP -mindepth 1 -printf '%p|%y|%s|%m|%u|%T@\n') && r=$(stat -c %u:%a:%Y $MP) && printf '%s\n%s\n' "$r" "$o" | sort | sha256sum | cut -d' ' -f1; };
rend() { f=$RN/r; timeout -k 5 20 env -i PATH="$PATH" HOME=/root HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$RN/s HOSS_JUMPBOX_ASSETS=@ASSETS@ bash -c 'source "$1" && render "$2" "$3" "$4"' x @TOPO@ @NAME@ @UID@ @RGEN@ >$f 2>/dev/null </dev/null || return 1;
 [ -f $f ] && [ ! -L $f ] && [ -s $f ] && [ "$(stat -c %s $f)" -le 16384 ] || return 1;
 got=$(awk @RAWK@ $f) || return 1; [ "$got" = @RWANT@ ]; };
cleanup() { c=0; del pod $POD -n $NS || c=1; del pvc $PVC -n $NS || c=1; del pv $PV || c=1; del namespace $NS || c=1;
 end=$((SECONDS+60)); while [ $SECONDS -lt $end ]; do gone namespace $NS && gone pv $PV && break; sleep 2; done;
 gone namespace $NS && gone pv $PV && gone pod $POD -n $NS && gone pvc $PVC -n $NS || c=1; return $c; };
main() {
 [ -d $MP ] && [ ! -L $MP ] && [ -f $M ] && [ ! -L $M ] || return 1;
 gone namespace $NS && gone pv $PV || return 1;
 h1=$(homeh) && [[ $h1 =~ ^[0-9a-f]{64}$ ]] || return 1; echo KS-PRECHECK;
 RN=$(mktemp -d @RUN@/hoss-a2rn-XXXXXX) && [ -d "$RN" ] && [ ! -L "$RN" ] || return 1; rend; rr=$?; rm -rf "$RN"; [ $rr = 0 ] && [ ! -e "$RN" ] || return 1; echo KS-RENDER;
 printf %s @STORAGE@ | kc create -f - >/dev/null || return 1; echo KS-STORAGE;
 end=$((SECONDS+60)); while [ $SECONDS -lt $end ]; do p=$(kc get pvc $PVC -n $NS -o jsonpath='{.status.phase}'); [ "$p" = Bound ] && break; sleep 2; done;
 [ "$(kc get pvc $PVC -n $NS -o jsonpath='{.status.phase}|{.spec.volumeName}|{.spec.storageClassName}|{.spec.accessModes[0]}')" = "Bound|$PV|$SC|ReadWriteOnce" ] || return 1;
 [ "$(kc get pv $PV -o jsonpath='{.status.phase}|{.spec.claimRef.namespace}|{.spec.claimRef.name}|{.spec.local.path}|{.spec.persistentVolumeReclaimPolicy}|{.spec.volumeMode}|{.spec.capacity.storage}|{.spec.storageClassName}')" = "Bound|$NS|$PVC|$MP|Retain|Filesystem|@MIB@Mi|$SC" ] || return 1; echo KS-BOUND;
 printf %s @POD_JSON@ | kc create -f - >/dev/null || return 1;
 end=$((SECONDS+120)); while [ $SECONDS -lt $end ]; do p=$(kc get pod $POD -n $NS -o jsonpath='{.status.phase}'); case $p in Succeeded|Failed) break;; esac; sleep 2; done;
 [ "$(kc get pod $POD -n $NS -o jsonpath='{.status.phase}|{.status.containerStatuses[0].state.terminated.exitCode}|{.status.containerStatuses[0].state.terminated.reason}')" = "Succeeded|0|Completed" ] || return 1; echo KS-POD-DONE;
 iid=$(kc get pod $POD -n $NS -o jsonpath='{.status.containerStatuses[0].imageID}') || return 1; [ -n "$iid" ] || return 1;
 { [ "$iid" = "$CRI" ] || [ "$iid" = "$RD" ]; } || return 1; echo KS-IMAGE;
 [ "$(kc get pod $POD -n $NS -o jsonpath='@SPECPATH@')" = '@SPEC@' ] || return 1;
 for f in hostPID hostNetwork hostIPC; do v=$(kc get pod $POD -n $NS -o jsonpath="{.spec.$f}") || return 1; [ -z "$v" ] || [ "$v" = false ] || return 1; done; echo KS-SPEC;
 lg=$(kc logs $POD -n $NS --limit-bytes=512) && [ "$(printf '%s\n' "$lg" | wc -l)" = 2 ] && [ "$(printf '%s\n' "$lg" | sed -n 1p)" = KS-RO ] || return 1; echo KS-RO;
 l2=$(printf '%s\n' "$lg" | sed -n 2p) && [[ $l2 =~ ^KS-MARK\ [0-9a-f]{64}$ ]] || return 1; echo "$l2"; return 0; };
main; rc=$?; cleanup; crc=$?; [ $rc = 0 ] && [ $crc = 0 ] || exit 1; echo KS-CLEANED;
h2=$(homeh) && [ "$h2" = "$h1" ] || exit 1; echo KS-HOME-UNCHANGED; echo KS-DONE)
"""


def kubelet_slot_cmd(hexid, cri_id, base=HOME_BASE, k3s=K3S_BIN, repo_digest=None, topo=PF_TOPO, assets="/etc/hoss/jumpbox", run="/run"):
    """The guest accepts the Pod imageID only if it EQUALS the config id or the repository digest, both taken from the one imported record."""
    n = ks_names(hexid)
    if not isinstance(cri_id, str) or not CRI_ID_RX.fullmatch(cri_id):
        raise ValueError("cri id must be a full sha256 image id")
    if not isinstance(repo_digest, str) or not REPO_DIGEST_RX.fullmatch(repo_digest):
        raise ValueError("repo digest must be the backend repository digest of the imported record")
    for v in (base, k3s, topo, assets, run):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", v):
            raise ValueError("unsafe path")
    storage, pod = ks_manifests(hexid, base)
    c = " ".join(l.strip() for l in _KS_TEMPLATE.strip().splitlines())
    for k, v in (("@STORAGE@", shlex.quote(storage)), ("@POD_JSON@", shlex.quote(pod)), ("@SPECPATH@", KS_SPEC_PATH), ("@SPEC@", ks_expected_spec(hexid)),
                 ("@HEX@", hexid), ("@NS@", n["ns"]), ("@PV@", n["pv"]), ("@PVC@", n["pvc"]), ("@POD@", n["pod"]), ("@SC@", n["sc"]),
                 ("@CRI@", cri_id), ("@RD@", repo_digest), ("@K3S@", k3s), ("@BASE@", base), ("@ID@", A2_ID), ("@MARK@", P_MARK), ("@KCT@", str(KS_KCT)),
                 ("@MIB@", str(A2_MIB)), ("@ASSETS@", assets), ("@TOPO@", topo), ("@RUN@", run), ("@NAME@", A2_NAME), ("@UID@", str(A2_UID)),
                 ("@RGEN@", ks_render_gen(hexid)), ("@RAWK@", shlex.quote(RN_AWK)),
                 ("@RWANT@", shlex.quote(render_expectation(hexid, base)))):
        c = c.replace(k, v)
    return c


# --- bounded placement transport: the generated command is far longer than one tty line (the serial console cut a 4095-byte echo
# mid-JSON). It is moved into a guest SHELL VARIABLE (memory only, no disk) as base64 in short framed lines that only ASSIGN (nothing is
# executed), its length and sha256 are verified, and only then is it eval'd exactly once. ONE overall deadline; no retry.
PL_CHUNK = 700          # base64 characters per assignment line; physical line (with `; echo __ENDxxxxxxxx__$?` framing) stays < PL_MAX_LINE
PL_MAX_LINE = 1024      # far below the 4095-byte tty line limit
PL_RESERVE = 10         # seconds of the single deadline reserved for the final best-effort `unset`


def placement_lines(cmd, var):
    """(assignment lines, exec line, verify line, length, sha). Pure; the guest reconstructs the exact bytes of `cmd`."""
    import base64
    raw = cmd.encode()
    b64 = base64.b64encode(raw).decode()
    sha = hashlib.sha256(raw).hexdigest()
    parts = [b64[i:i + PL_CHUNK] for i in range(0, len(b64), PL_CHUNK)]
    # The expansion MUST be delimited: the shell parses `$HOSSPLabcb3Qt` as the (unset) variable `HOSSPLabcb3Qt`, silently dropping
    # the accumulated prefix whenever the next chunk starts with [A-Za-z0-9_]. `${var}` appends correctly.
    assigns = [f"{var}={parts[0]}"] + [f"{var}=${{{var}}}{p}" for p in parts[1:]]
    chk = f'[ "${{#{var}}}" = {len(b64)} ] && [ "$(printf %s "${var}" | base64 -d | sha256sum | cut -d" " -f1)" = {sha} ]'
    run = f'{{ {chk} && eval "$(printf %s "${var}" | base64 -d)"; }}; r=$?; unset {var}; (exit $r)'
    return assigns, run, chk, len(b64), sha


def run_placed(vm, cmd, timeout, clock=time.monotonic, final=None):
    """Run `cmd` in the guest via the chunked transport under ONE absolute deadline (never extended, including failure cleanup).
    Raises on any chunk failure/mismatch BEFORE executing. `clock` is injectable so tests control elapsed time."""
    end = clock() + timeout
    var = "HOSSPL" + secrets.token_hex(4)
    assigns, run, chk, _n, _sha = placement_lines(cmd, var)
    if max(len(l) for l in assigns + [chk, run]) + 32 >= PL_MAX_LINE:
        raise O.InstrumentationError("placement line exceeds the physical line bound")

    cap = []   # the first per-call timeout; no later call may be granted more (timeouts never grow)

    def left(reserve=0):
        r = end - clock() - reserve
        if r <= 0:
            raise TimeoutError("placement deadline exhausted")
        if cap:
            r = min(r, cap[0])
        else:
            cap.append(r)
        return r
    try:
        for l in assigns:
            rc, _ = vm.run(l, left(PL_RESERVE))
            if rc != 0:
                raise O.InstrumentationError("placement staging failed (exit %d)" % rc)
        rc, _ = vm.run(chk, left(PL_RESERVE))
        if rc != 0:
            raise O.InstrumentationError("placement integrity check failed; nothing executed")
    except BaseException:
        # best-effort unset strictly inside the same absolute deadline: no minimum grant; skipped when nothing is left
        # (the variable lives only in guest shell memory)
        rem = end - clock()
        if rem > 0:
            try:
                vm.run(f"unset {var}", min(PL_RESERVE, rem))
            except BaseException:
                pass
        raise
    return (final or (lambda line, t: vm.run(line, t)))(run, left())


def check_kubelet_slot_mount(lab, vm, tag, expect, cri_id, repo_digest=None, hexid=None):
    """Boot3 only. One attempt: fail closed on mismatch, ambiguity, timeout or cleanup failure (the guest removes only objects carrying its
    own ownership label and verifies absence; the remaining home/activation rechecks are the existing checks run right after)."""
    rc, out = run_placed(vm, kubelet_slot_cmd(hexid or secrets.token_hex(6), cri_id, repo_digest=repo_digest), KS_RUN + 60)
    d = parse_persist(rc, out, KS_TAGS, ("KS-MARK",))
    lab.ev.setdefault("kubelet_slot_mount", {})[tag] = {"id": A2_ID, "image_tag": JB_TAG, "cri_id": cri_id, "repo_digest": repo_digest, "listener": False, "production_pod": False,
                                                        "scope": "one-shot read-only diagnostic pod, fresh owned objects removed and verified absent",
                                                        "production_render_linkage": {"checked_before_creation": True, "rendered_not_applied": True,
                                                                                      "accounted_differences": sorted(RN_ACCOUNTED)}}
    lab.step(f"{tag}: before any reader object was created, the REAL installed hoss-topology render of the installed backend template for "
             f"{A2_ID} (valid synthetic generation; rendered into a root-only /run scratch, never printed, never applied, removed and verified absent) "
             "yielded exactly one PV, PVC and Pod whose home references agree end-to-end (PV name = PVC volumeName, PVC name = Pod claim, same "
             f"namespace) with that slot's exact path, {A2_MIB}Mi, Retain, Filesystem, ReadWriteOnce, local linux node affinity and class, equal to "
             "the reader's storage semantics; names/class/namespace, ownership labels, read-only diagnostic mounts and Pod-only extras are the "
             "explicitly accounted differences", True)
    lab.step(f"{tag}: kubelet mounted the persisted {A2_ID} slot read-only through a fresh local PV/PVC (installed backend semantics, bound, owned "
             "names) into a one-shot listener-less pod of the imported backend image (Never; image id matched; fixed spec: no token/Secret/Service/"
             "port/host namespace/hostPath/capability, read-only root and home); owned objects removed and verified absent, home listing/metadata "
             "digest unchanged", True)
    lab.step(f"{tag}: the marker read by the kubelet-mounted pod has the same digest as the boot2 marker", d["KS-MARK"] == expect["mark"])


# --- boot3-only installed seed-commit COMPONENT proof (test-only; never a claim about the public CLI) -----------------------------------
# After every earlier boot3 proof, in the disposable offline guest, the shipped controller is SOURCED in a clean environment (no override of
# kc, the home helper, NOAPPLY or any other function) and, under topo_locked, the same topo_guard and then topo_seed_pass run ONCE on one fresh
# private /run ledger holding ONE synthetic seed. topo_seed_pass does the real A0..A6 commit for it (fresh exclusively owned home slot via the
# shipped helper, ServiceAccount, binding, TokenRequest, identity gate, credential Secret, commit, seed-consumption marker) and stops before any
# publication. Only the two absent prerequisites of the installed topology (namespace hoss-backend and the node-read-only ClusterRole
# hoss-operator) are created, create-only, labelled with a fresh random tag; everything the run creates is removed by ownership labels
# (the private ledger id / the random tag), never by name. Nothing is ever printed from a Secret, token, key or controller log: only fixed tags.
SC_NAME = "seedcommit"
SC_UID = A2_UID + 1  # reserve the existing synthetic slot's UID before seed processing
SC_ID = f"{SC_NAME}.{SC_UID}"
SC_RUN = 940                                     # outer bound on the one controller run (the controller's own ceiling is 900 s)
SC_REPLAY_RUN = 120                              # outer bound on the ONE replay run (guard + a seed pass that must only retire the entry)
SC_TOTAL = 1400                                  # one absolute deadline for transport + run + replay run + cleanup
SC_RM_PROVE_RUN = 25                             # outer bound on the ONE locked tombstone-stage + topo_rm_prove run (inside the existing >=200 s margin)
SC_RM_FINISH_RUN = 25                            # outer bound on the ONE locked topo_rot_finish_removed run (same margin)
SC_POLLS = 30                                    # bounded fresh reads (2 s apart) of the namespace reading absent
SC_RPOLLS = 10                                   # bounded fresh reads (1 s apart) while the node-list permission still reads exactly "yes" after the binding is gone
SC_LINES = ("SC-PRECONDITIONS", "SC-FRESH-DIR", "SC-PREREQS-CREATED", "SC-GATE-DELIVERED", "SC-RAN", "SC-A6-COMMITTED", "SC-SEED-CONSUMED", "SC-SLOT-FRESH",
            "SC-OBJECT-RECEIPTS", "SC-AUTHZ", "SC-REPLAY", "SC-NO-PUBLICATION", "SC-EXISTING-UNCHANGED", "SC-RM-PROVED", "SC-REVOKED", "SC-RM-FINISHED", "SC-CLEANED-API", "SC-CLEANED-LOCAL", "SC-DONE")
SC_FAIL_TAGS = ("PRE-SEED", "PRE-SLOTS", "PRE-MNT", "PRE-FRESH", "PRE-A2", "PRE-SHIPPED", "PRE-API", "PRE-API-PRESENT", "FRESH-DIR", "PREREQ-NS",
                "PREREQ-ROLE", "STAGE", "RUN-TIMEOUT", "RUN-REFUSED", "GATE-PROD", "GATE-RUN", "GATE-SCRATCH", "POST-LEDGER", "POST-A6", "POST-IDENT", "POST-GRANT", "POST-SEED", "POST-SLOT", "POST-SA",
                "POST-CRB", "POST-SECRET", "AUTHZ-SA", "AUTHZ-CM", "AUTHZ-NODES", "AUTHZ-SECRETS", "AUTHZ-CMCREATE", "AUTHZ-FORBIDDEN",
                "REPLAY-PRE", "REPLAY-RUN", "REPLAY-RETIRED", "REPLAY-KEY", "REPLAY-MARKER", "REPLAY-IDENT", "REPLAY-OBJECTS",
                "POST-PUBLISHED", "POST-DEFAULT", "POST-A2", "RMP-TIMEOUT", "RMP-STAGE", "RMP-PROVE", "RMP-STATE", "CLEAN-RMFIN", "CLEAN-RMRECEIPT", "CLEAN-REVOKE", "CLEAN-API", "CLEAN-LOCAL", "PHASE-FILE")
# Fixed phase breadcrumbs of the ONE locked run (appended by the guest to a private file in the stage, outside dlv, readable after a timeout).
# The label is the LAST phase STARTED; its completion is never claimed. Anything but an exact ordered prefix is UNKNOWN.
SC_PHASES = ("PRELOCK", "CALLBACK", "GUARD", "SEED", "PROD", "GATE", "SCRATCH", "RETURN")
SC_PHASE_TEXT = {"PRELOCK": "before the lock callback started (source/lock)", "CALLBACK": "locked callback entered, before the guard (ledger init)",
                 "GUARD": "topo_guard", "SEED": "topo_seed_pass", "PROD": "production-identity checks", "GATE": "topo_deliver_gate",
                 "SCRATCH": "scratch removal", "RETURN": "callback return (after scratch verified absent)", "UNKNOWN": "unknown"}
SC_RUN_TAGS = ("RUN-TIMEOUT", "RUN-REFUSED", "GATE-PROD", "GATE-RUN", "GATE-SCRATCH", "PHASE-FILE")
SC_TOPOLOGY_YAML = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(R.__file__))), "jumpbox", "host", "topology.yaml")
SC_GUEST_TOPOLOGY_YAML = "/etc/hoss/jumpbox/topology.yaml"
SC_WANT_BYTES = A2_BYTES
# Distinct, valid, synthetic PUBLIC ed25519 key (same shape as AD_SEED_KEY with a changed middle of the base64 blob) re-presented for the consumed name.
SC_REPLAY_KEY = AD_SEED_KEY.replace("LzMl6GF7GSW1ixJqOSpo", "Q9rTnW4Xb2KcV7eYdMhU").replace("hoss-adapter-test", "hoss-replay-test")
SC_REPLAY_DIGEST = hashlib.sha256((SC_REPLAY_KEY + "\n").encode()).hexdigest()
assert SC_REPLAY_KEY != AD_SEED_KEY and SC_REPLAY_KEY.split()[1] != AD_SEED_KEY.split()[1] and len(SC_REPLAY_KEY.split()[1]) == len(AD_SEED_KEY.split()[1])


def sc_doc_digest(text, kind, name):
    """Python mirror of the guest `docdig`: documents split on '---' lines, comment lines dropped, the ONE document holding the line
    `kind: <kind>` and the line `  name: <name>` is hashed. Exactly one document must match."""
    docs, d = [], ""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for line in lines:
        if line == "---":
            docs.append(d)
            d = ""
        elif not line.startswith("#"):
            d += line + "\n"
    docs.append(d)
    hit = [x for x in docs if ("\n" + x).find(f"\n  name: {name}\n") >= 0 and ("\n" + x).find(f"\nkind: {kind}\n") >= 0]
    if len(hit) != 1:
        raise ValueError("shipped topology document not found exactly once")
    return hashlib.sha256(hit[0].encode()).hexdigest()


_SC_FUNCS = r'''
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
k() { timeout -k 5 60 $K3S kubectl "$@" 2>/dev/null; }
fail() { echo "SC-FAIL $1"; return 1; }
pv() { n=$(grep -c "^$2=" "$1") && [ "$n" = 1 ] && sed -n "s/^$2=//p" "$1"; }
seedok() { o=$(find $DS -printf '%y %U %G %m %p\n' 2>/dev/null) || return 1;
  w=$(printf 'd @OWNER@ 700 %s\nd @OWNER@ 700 %s/seed\nd @OWNER@ 700 %s/seed/adaptertest\nf @OWNER@ 600 %s/seed/adaptertest/authorized_keys' $DS $DS $DS $DS);
  [ "$(printf '%s\n' "$o" | LC_ALL=C sort)" = "$w" ] && [ -f $KS ] && [ ! -L $KS ] && [ "$(stat -c %h -- $KS)" = 1 ] &&
  d=$(sha256sum < $KS) && [ "${d%% *}" = @SEEDDIGEST@ ]; }
a2fp() { o=$( { stat -c '%i:%s:%Y:%u:%a' $B/slots/$A2.img $B/slots/$A2.size $B/mnt/$A2 $B/mnt/$A2/@MARK@ &&
  sha256sum < $B/mnt/$A2/@MARK@ && LC_ALL=C ls -A $B/mnt/$A2 &&
  awk -v mp=$B/mnt/$A2 '$5 == mp' /proc/self/mountinfo; } ) || return 1; printf '%s\n' "$o" | sha256sum | cut -c1-64; }
docdig() { awk -v k="kind: $1" -v n="  name: $2" 'function f() { if (index("\n" d, "\n" k "\n") && index("\n" d, "\n" n "\n")) printf "%s", d; d = "" }
  /^---$/ { f(); next } /^#/ { next } { d = d $0 "\n" } END { f() }' $TY | sha256sum | cut -c1-64; }
kx() { XOUT=$(timeout -k 5 60 $K3S kubectl --as=$SAU $GR "$@" 2>&1 </dev/null); XRC=$?; }
want() { [ "$XRC" = "$1" ] && [ "$XOUT" = "$2" ]; }
sauid() { o=$(k get serviceaccount $SA -n $NSB -o 'jsonpath={.metadata.uid}') && [ -n "$o" ] && [ "$o" = "$1" ]; }
cmabsent() { o=$(k get configmap $CM -n $NSB --ignore-not-found -o name) && [ -z "$o" ]; }
nodesok() { [ "$XRC" = 0 ] && [ -n "$XOUT" ] && [ -z "$(printf '%s\n' "$XOUT" | grep -Ev '^node/[a-z0-9][a-z0-9.-]*$')" ]; }
authz() {
  sauid "$sau" || { fail AUTHZ-SA; return 1; }
  cmabsent || { fail AUTHZ-CM; return 1; }
  kx auth can-i list nodes -A; want 0 yes || { fail AUTHZ-NODES; return 1; }
  kx get nodes -o name; nodesok || { fail AUTHZ-NODES; return 1; }
  REV=1
  kx auth can-i get secrets -n $NSB; want 1 no || { fail AUTHZ-SECRETS; return 1; }
  kx auth can-i create configmaps -n $NSB; want 1 no || { fail AUTHZ-CMCREATE; return 1; }
  kx create configmap $CM -n $NSB --dry-run=server; want 1 "error: failed to create configmap: $FORB" || want 1 "Error from server (Forbidden): $FORB" || { fail AUTHZ-FORBIDDEN; return 1; }
  cmabsent || { fail AUTHZ-CM; return 1; }
  sauid "$sau" || { fail AUTHZ-SA; return 1; }
}
revoke() {
  sauid "$sau" || return 1
  n=0
  while [ $n -lt @RPOLLS@ ]; do
    kx auth can-i list nodes -A
    if want 1 no; then break; fi
    want 0 yes || return 1
    n=$((n + 1)); sleep 1
  done
  [ $n -lt @RPOLLS@ ] || return 1
  kx get nodes -o name; want 1 "$FORBN" || return 1
  sauid "$sau"
}
snap() (
  set -o pipefail
  local a b c d e f g
  a=$(cd $S && find . -type f -exec sha256sum {} + | LC_ALL=C sort -k2) && [ -n "$a" ] || return 1
  b=$(find $S -printf '%y %U %G %m %P\n' | LC_ALL=C sort) && [ -n "$b" ] || return 1
  c=$(k get serviceaccount,secret,clusterrolebinding -A -l hoss.dev/ledger=$led -o "$JPL" | LC_ALL=C sort) && [ -n "$c" ] || return 1
  d=$(k get secret $SEC -n $NSB -o "$JPR") && [ -n "$d" ] || return 1
  e=$(k get serviceaccount,secret,configmap,pod,deployment,service -n $NSB -o name | LC_ALL=C sort) && [ -n "$e" ] || return 1
  f=$( { ls -A $B/slots | LC_ALL=C sort && ls -A $B/mnt | LC_ALL=C sort && awk -v p=$B/mnt/ 'index($5, p) == 1' @MINFO@ | LC_ALL=C sort &&
    stat -c '%i:%s:%u:%a:%h' $B/slots/$ID.img $B/slots/$ID.size; } ) || return 1
  g=$(for lf in @SYS@/block/loop*/loop/backing_file; do [ -e "$lf" ] || continue; v=$(cat "$lf") || exit 1; printf '%s %s\n' "${lf#@SYS@/block/}" "$v"; done | LC_ALL=C sort) || return 1
  printf '%s\n--\n%s\n--\n%s\n--\n%s\n--\n%s\n--\n%s\n--\n%s\n' "$a" "$b" "$c" "$d" "$e" "$f" "$g" | sha256sum | cut -c1-64
)
apisnap() (
  # API + storage state ONLY. Never names the private state tree (ledger, journal, proof), so intentional local ledger changes cannot affect it
  # and no private file is ever traversed or read. Every read must succeed before anything is hashed.
  set -o pipefail
  local c d e f g
  c=$(k get serviceaccount,secret,clusterrolebinding -A -l hoss.dev/ledger=$led -o "$JPL" | LC_ALL=C sort) && [ -n "$c" ] || return 1
  d=$(k get secret $SEC -n $NSB -o "$JPR") && [ -n "$d" ] || return 1
  e=$(k get serviceaccount,secret,configmap,pod,deployment,service -n $NSB -o name | LC_ALL=C sort) && [ -n "$e" ] || return 1
  f=$( { ls -A $B/slots | LC_ALL=C sort && ls -A $B/mnt | LC_ALL=C sort && awk -v p=$B/mnt/ 'index($5, p) == 1' @MINFO@ | LC_ALL=C sort &&
    stat -c '%i:%s:%u:%a:%h' $B/slots/$ID.img $B/slots/$ID.size; } ) || return 1
  g=$(for lf in @SYS@/block/loop*/loop/backing_file; do [ -e "$lf" ] || continue; v=$(cat "$lf") || exit 1; printf '%s %s\n' "${lf#@SYS@/block/}" "$v"; done | LC_ALL=C sort) || return 1
  printf '%s\n--\n%s\n--\n%s\n--\n%s\n--\n%s\n' "$c" "$d" "$e" "$f" "$g" | sha256sum | cut -c1-64
)
second() {
  timeout -k 5 @REPLAYLIM@ env -i PATH="$PATH" HOME=/root HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S \
    bash -c 'source "$1" || exit 90; sr() { topo_guard || return 91; topo_seed_pass || return 92; }; topo_locked sr' x $TOPO >$D/out2 2>&1 </dev/null
  rc=$?
  [ $rc != 124 ] && [ $rc != 137 ] || { fail REPLAY-RUN; return 1; }
  [ $rc = 0 ] || { fail REPLAY-RUN; return 1; }
}
replay() {
  s0=$(snap) && [[ $s0 =~ ^[0-9a-f]{64}$ ]] || { fail REPLAY-PRE; return 1; }
  n0=$(cat $S/next-uid) && [[ $n0 =~ ^[1-9][0-9]{4,9}$ ]] || { fail REPLAY-PRE; return 1; }
  c0=$(pv $M consumed_at) && [[ $c0 =~ ^[0-9]+$ ]] || { fail REPLAY-PRE; return 1; }
  v0=$(k get secret $SEC -n $NSB -o "$JPR") && [ -n "$v0" ] || { fail REPLAY-PRE; return 1; }
  absent $S/seed/$N && [ -z "$(find $S/seed -mindepth 1)" ] || { fail REPLAY-PRE; return 1; }
  mkdir -m 0700 $S/seed/$N && printf '%s\n' '@RKEY@' > $S/seed/$N/authorized_keys && chmod 0600 $S/seed/$N/authorized_keys &&
    [ "$(sha256sum < $S/seed/$N/authorized_keys | cut -c1-64)" = @RDIGEST@ ] || { fail REPLAY-PRE; return 1; }
  second || return 1
  absent $S/seed/$N && [ -z "$(find $S/seed -mindepth 1)" ] || { fail REPLAY-RETIRED; return 1; }
  { [ "$(sha256sum < $I/authorized_keys | cut -c1-64)" = @SEEDDIGEST@ ] && [ "$(sha256sum < $I/authorized_keys | cut -c1-64)" != @RDIGEST@ ]; } || { fail REPLAY-KEY; return 1; }
  { [ -f $M ] && [ ! -L $M ] && [ "$(pv $M ledger)" = $led ] && [ "$(pv $M name)" = $N ] && [ "$(pv $M key_sha256)" = @SEEDDIGEST@ ] &&
    [ "$(pv $M uid)" = $U ] && [ "$(pv $M gen)" = $gen ] && [ "$(pv $M op)" = $op ] && [ "$(pv $M source)" = commit ] &&
    [ "$(pv $M consumed_at)" = "$c0" ] && [ "$(LC_ALL=C ls -A $S/seed.consumed)" = $N ]; } || { fail REPLAY-MARKER; return 1; }
  { [ "$(cat $I/uid)" = $U ] && [ "$(cat $I/op)" = $op ] && [ "$(cat $I/gen)" = $gen ] && [ "$(cat $I/ledger)" = $led ] && [ "$(cat $I/sa.uid)" = "$sau" ] &&
    [ "$(cat $I/crb.uid)" = "$cru" ] && [ "$(LC_ALL=C ls -A $S/ident)" = $N ] && [ "$(pv $P op)" = $op ] && [ "$(pv $P gen)" = $gen ] && [ "$(pv $P phase)" = A6 ] &&
    [ "$(pv $P sa_uid)" = "$sau" ] && [ "$(pv $P crb_uid)" = "$cru" ] && [ "$(cat $S/next-uid)" = "$n0" ] &&
    o=$(k get serviceaccount $SA -n $NSB -o "$JPS") && [ "$o" = "$sau/$led/$op/$U/1" ] &&
    o=$(k get clusterrolebinding $CRB -o "$JPB") && [ "$o" = "$cru/$led/$op/$U/1/hoss-operator/ClusterRole/ServiceAccount/$SA/$NSB" ] &&
    v1=$(k get secret $SEC -n $NSB -o "$JPR") && [ "$v1" = "$v0" ]; } || { fail REPLAY-IDENT; return 1; }
  s1=$(snap) && [ "$s1" = "$s0" ] || { fail REPLAY-OBJECTS; return 1; }
}
rmprove() {
  local t f rop ax0 ax1
  absent $D/tomb || { fail RMP-STAGE; return 1; }
  ax0=$(apisnap) && [[ $ax0 =~ ^[0-9a-f]{64}$ ]] || { fail RMP-STAGE; return 1; }
  timeout -k 5 @RMPLIM@ env -i PATH="$PATH" HOME=/root HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S \
    bash -c 'source "$1" || exit 90; rp() { n=$1; i="$TOPO_STATE/ident/$n"; t="$TOPO_STATE/ident/.removed-$n.$$.$(date +%s%N).$RANDOM"; { [ ! -e "$t" ] && [ ! -L "$t" ]; } || return 91; { mv -T -n "$i" "$t" && [ ! -e "$i" ] && [ -f "$t/uid" ] && sync; } || return 91; printf "%s\n" "$t" > "$2" || return 91; [ -f "$TOPO_STATE/pending/$n.add" ] && [ -f "$t/op" ] && [ "$(pend_get "$TOPO_STATE/pending/$n.add" op 2>/dev/null)" = "$(cat "$t/op")" ] && topo_absorb_add "$n" "$t" || return 92; topo_rm_prove "$n" "$t" || return 93; }; topo_locked rp "$2" "$3"' x $TOPO $N $D/tomb >$D/outp 2>&1 </dev/null
  rc=$?
  [ $rc != 124 ] && [ $rc != 137 ] || { fail RMP-TIMEOUT; return 1; }
  case $rc in 0) ;; 91|92) fail RMP-STAGE; return 1;; *) fail RMP-PROVE; return 1;; esac
  t=$(cat $D/tomb) && [[ ${t##*/} =~ ^\.removed-$N\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$t" = "$S/ident/${t##*/}" ] && [ -d $t ] && [ ! -L $t ] || { fail RMP-STATE; return 1; }
  f=$S/pending/$N.rot
  { [ -f $f ] && [ ! -L $f ] && rop=$(pv $f rop) && [[ $rop =~ ^[0-9a-f]{24}$ ]] && [ "$(pv $f phase)" = R1 ] && [ "$(pv $f ledger)" = $led ] && [ "$(pv $f op)" = $op ] &&
    [ "$(pv $f name)" = $N ] && [ "$(pv $f uid)" = $U ] && [ "$(pv $f gen)" = $gen ] && [ "$(pv $f from)" = 1 ] && [ "$(pv $f to)" = 2 ] &&
    [ "$(pv $f from_sa_uid)" = "$sau" ] && [ "$(pv $f from_crb_uid)" = "$cru" ]; } || { fail RMP-STATE; return 1; }
  { [ "$(cat $t/uid)" = $U ] && [ "$(cat $t/op)" = $op ] && [ "$(cat $t/gen)" = $gen ] && [ "$(cat $t/ledger)" = $led ] && [ "$(cat $t/sa.uid)" = "$sau" ] &&
    [ "$(cat $t/crb.uid)" = "$cru" ] && [ -f $t/absorbed-add ] && [ ! -L $t/absorbed-add ] && absent $P && absent $I && absent $t/cleaned && absent $t/rm.receipt &&
    [ "$(LC_ALL=C ls -A $S/ident)" = "${t##*/}" ] && [ "$(LC_ALL=C ls -A $S/pending)" = $N.rot ] && [ "$(LC_ALL=C ls -A $S/pending-private)" = $rop ]; } || { fail RMP-STATE; return 1; }
  d=$S/pending-private/$rop
  { [ -d $d ] && [ ! -L $d ] && [ -f $d/old-epoch.token ] && [ ! -L $d/old-epoch.token ] && [ -s $d/old-epoch.token ] && [ "$(stat -c %a $d/old-epoch.token)" = 600 ] &&
    [ -f $d/rm-cur.same ] && [ ! -L $d/rm-cur.same ] && [ "$(stat -c %s $d/rm-cur.same)" = 5 ] && [ "$(cat $d/rm-cur.same)" = same ] && absent $d/rm-cur.token &&
    absent $d/rm-cur.ckpt && absent $d/revoked.ckpt; } || { fail RMP-STATE; return 1; }
  { [ -f $M ] && [ ! -L $M ] && [ "$(pv $M ledger)" = $led ] && [ "$(pv $M op)" = $op ] && [ "$(pv $M uid)" = $U ] && [ "$(LC_ALL=C ls -A $S/seed.consumed)" = $N ]; } || { fail RMP-STATE; return 1; }
  ax1=$(apisnap) && [ "$ax1" = "$ax0" ] || { fail RMP-STATE; return 1; }
  RMROP=$rop
  echo SC-RM-PROVED
}
rmfinish() {
  local t rop f d
  t=$(cat $D/tomb) && [[ ${t##*/} =~ ^\.removed-$N\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$t" = "$S/ident/${t##*/}" ] && [ -d $t ] && [ ! -L $t ] && absent $t/rm.receipt &&
    [ -f $S/pending/$N.rot ] && rop=$(pv $S/pending/$N.rot rop) && [[ $rop =~ ^[0-9a-f]{24}$ ]] || return 1
  [ -z "$RMROP" ] || [ "$RMROP" = "$rop" ] || return 1
  timeout -k 5 @RMFLIM@ env -i PATH="$PATH" HOME=/root HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S \
    bash -c 'source "$1" || exit 90; rf() { topo_rot_finish_removed "$1" "$2" || return 93; topo_rm_receipt_ok "$1" "$2" || return 94; }; topo_locked rf "$2" "$3"' x $TOPO $N $t >$D/outf 2>&1 </dev/null
  rc=$?
  [ $rc = 0 ] || return 1
  f=$t/rm.receipt; d=$S/pending-private/$rop
  { [ -f $f ] && [ ! -L $f ] && [ "$(pv $f ledger)" = $led ] && [ "$(pv $f op)" = $op ] && [ "$(pv $f name)" = $N ] && [ "$(pv $f uid)" = $U ] && [ "$(pv $f rop)" = $rop ] &&
    [ "$(pv $f from_epoch)" = 1 ] && [ "$(pv $f verified_epoch)" = 1 ] && absent $S/pending/$N.rot && absent $d && absent $t/cleaned &&
    [ -z "$(LC_ALL=C ls -A $S/pending)" ] && [ -z "$(LC_ALL=C ls -A $S/pending-private)" ] && [ "$(LC_ALL=C ls -A $S/ident)" = "${t##*/}" ] &&
    [ "$(cat $t/uid)" = $U ] && [ "$(cat $t/op)" = $op ]; } || return 2
  seedok && fp1=$(a2fp) && [ "$fp1" = "$fp0" ] || return 2
}
pre() {
  seedok || { fail PRE-SEED; return 1; }
  [ "$(LC_ALL=C ls -A $B/slots | sort)" = "$(printf '%s\n%s' $A2.img $A2.size)" ] || { fail PRE-SLOTS; return 1; }
  r=$(ls -A $B/mnt) && [ "$(printf '%s\n' "$r" | grep -vx lost+found)" = "$A2" ] || { fail PRE-MNT; return 1; }
  for v in $B/slots/$ID.img $B/slots/$ID.img.new $B/slots/$ID.size $B/mnt/$ID; do absent $v || { fail PRE-FRESH; return 1; }; done
  fp0=$(a2fp) && [[ $fp0 =~ ^[0-9a-f]{64}$ ]] || { fail PRE-A2; return 1; }
  [ "$(docdig Namespace $NSB)" = @NSDIG@ ] && [ "$(docdig ClusterRole hoss-operator)" = @ROLEDIG@ ] || { fail PRE-SHIPPED; return 1; }
  for q in "namespace hoss-backend" "namespace hoss-front" "clusterrole hoss-operator" "clusterrolebinding $CRB"; do
    o=$(k get $q --ignore-not-found -o name) || { fail PRE-API; return 1; }
    [ -z "$o" ] || { fail PRE-API-PRESENT; return 1; }
  done
}
prereq() {
  printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: hoss-backend\n  labels:\n    hossjb-seedcommit: "@HEX@"\n' > $D/ns.yaml || { fail PREREQ-NS; return 1; }
  printf 'apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: hoss-operator\n  labels:\n    hossjb-seedcommit: "@HEX@"\nrules:\n- apiGroups: [""]\n  resources: ["nodes"]\n  verbs: ["get", "list", "watch"]\n' > $D/role.yaml || { fail PREREQ-ROLE; return 1; }
  k create -f $D/ns.yaml >/dev/null && o=$(k get namespace $NSB -o 'jsonpath={.metadata.labels.hossjb-seedcommit}/{.status.phase}') && [ "$o" = "@HEX@/Active" ] || { fail PREREQ-NS; return 1; }
  k create -f $D/role.yaml >/dev/null && o=$(k get clusterrole hoss-operator -o 'jsonpath={.metadata.labels.hossjb-seedcommit}/{.rules}') &&
    [ "$o" = '@HEX@/[{"apiGroups":[""],"resources":["nodes"],"verbs":["get","list","watch"]}]' ] || { fail PREREQ-ROLE; return 1; }
}
owned_stage() {
  [ "$D" = @RUN@/hoss-seedcommit-@HEX@ ] && [ "$S" = "$D/state" ] &&
  [ -d "$D" ] && [ ! -L "$D" ] && [ "$(stat -c %u:%a:%d:%i "$D")" = "@OWN@:700:$D_ID" ]
}
state_stamp() {
  owned_stage && [ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c %u:%a "$S")" = @OWN@:700 ] &&
  [ -f "$S/.lock" ] && [ ! -L "$S/.lock" ] && [ "$(stat -c %u:%a:%h "$S/.lock")" = @OWN@:600:1 ] &&
  stat -c %d:%i "$S" "$S/.lock"
}
bound_stage() {
  local now
  if [ -z "$SC_BIND" ]; then owned_stage && absent "$S"; return; fi
  now=$(state_stamp) && [ "$now" = "$SC_BIND" ]
}
stage() {
  local key=$S/seed/$N/authorized_keys
  owned_stage && mkdir -m 0700 "$S" && mkdir -m 0700 "$S/seed" "$S/seed/$N" &&
  (umask 077; set -C; printf '%s\n' '@KEY@' > "$key" && : > "$S/.lock") &&
  [ "$(stat -c %u:%a:%h "$key")" = @OWN@:600:1 ] && [ ! -L "$key" ] &&
  [ "$(sha256sum < "$key" | cut -c1-64)" = @SEEDDIGEST@ ] &&
  absent "$S/ledger.id" && absent "$S/ledger.version" && SC_BIND=$(state_stamp) && bound_stage || { fail STAGE; return 1; }
}
phase_label() {
  local f=$D/phase c acc='' l last=''
  { [ -f $f ] && [ ! -L $f ] && [ "$(stat -c %s $f)" -le 128 ]; } || { echo UNKNOWN; return; }
  c=$(cat $f) || { echo UNKNOWN; return; }
  for l in PRELOCK CALLBACK GUARD SEED PROD GATE SCRATCH RETURN; do acc="${acc:+$acc$'\n'}$l"; [ "$c" = "$acc" ] && last=$l; done
  echo "${last:-UNKNOWN}"
}
rfail() { fail "$1"; echo "SC-PHASE $(phase_label)"; return 1; }
run() {
  { [ ! -e $D/phase ] && [ ! -L $D/phase ] && printf 'PRELOCK\n' > $D/phase; } || { fail PHASE-FILE; return 1; }
  timeout -k 5 @RUNLIM@ env -i PATH="$PATH" HOME=/root HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S \
    bash -c 'source "$1" || exit 90; ph() { printf "%s\n" "$1" >> "$PF"; }; sc() { PF=$3; ph CALLBACK || return 97; topo_ledger_init && [ "$(topo_next_uid)" = @OLDUID@ ] && topo_counter_advance @OLDUID@ && [ "$(topo_next_uid)" = @UID@ ] || return 89; ph GUARD || return 97; topo_guard || return 91; ph SEED || return 97; topo_seed_pass || return 92; ph PROD || return 97; dd="$TOPO_STATE/ident/$2"; m=$(topo_ident_mode "$dd") && [ "$m" = prod ] && [ -f "$dd/cred.state" ] && [ ! -e "$dd/fixture" ] && [ "$(topo_rot_cur_epoch "$dd")" = 1 ] || return 93; [ ! -e "$1" ] && [ ! -L "$1" ] && mkdir -m 0700 "$1" || return 95; ph GATE || return 97; topo_deliver_gate "$1" "$2"; g=$?; ph SCRATCH || return 97; find "$1" -mindepth 1 -delete; rmdir "$1"; [ ! -e "$1" ] && [ ! -L "$1" ] || return 96; ph RETURN || return 97; [ $g = 0 ] || return 94; }; topo_locked sc "$2" "$3" "$4"' x $TOPO $D/dlv $N $D/phase >$D/out 2>&1 </dev/null
  rc=$?
  [ $rc != 124 ] && [ $rc != 137 ] || { rfail RUN-TIMEOUT; return 1; }
  case $rc in 0) ;; 93) rfail GATE-PROD; return 1;; 94) rfail GATE-RUN; return 1;; 95|96) rfail GATE-SCRATCH; return 1;; *) rfail RUN-REFUSED; return 1;; esac
  absent $D/dlv || { rfail GATE-SCRATCH; return 1; }
  [ "$(phase_label)" = RETURN ] || { rfail RUN-REFUSED; return 1; }
  echo SC-GATE-DELIVERED
}
# Same grant bounds as topology runtime 06b. Only the guest reads the A6 receipt.
sc_grant_ok() {
  local f=$1 now=$2 issued expiry grant
  [ -f "$f" ] && [ ! -L "$f" ] &&
    issued=$(pv "$f" issued_wall) && expiry=$(pv "$f" server_expiry_wall) && grant=$(pv "$f" granted_seconds) &&
    [[ $issued =~ ^[1-9][0-9]{0,10}$ && $expiry =~ ^[1-9][0-9]{0,10}$ && $now =~ ^[1-9][0-9]{0,10}$ && $grant =~ ^[1-9][0-9]{3}$ ]] &&
    (( grant >= 1860 && grant <= 3720 && expiry - issued == grant && issued <= now && now < expiry ))
}
post() {
  led=$(cat $S/ledger.id) && [[ $led =~ ^[0-9a-f]{32}$ ]] || { fail POST-LEDGER; return 1; }
  P=$S/pending/$N.add; I=$S/ident/$N
  { [ -f $P ] && [ ! -L $P ]; } || { fail POST-A6; return 1; }
  op=$(pv $P op) && gen=$(pv $P gen) && sau=$(pv $P sa_uid) && cru=$(pv $P crb_uid) && [[ $op =~ ^[0-9a-f]{24}$ ]] && [[ $gen =~ ^[0-9a-f]{24}$ ]] &&
    [ -n "$sau" ] && [ -n "$cru" ] && [ "$(pv $P phase)" = A6 ] && [ "$(pv $P mode)" = prod ] && [ "$(pv $P uid)" = $U ] &&
    [ "$(pv $P seed_src)" = $N ] && [ "$(pv $P ledger)" = $led ] && [ "$(pv $P name)" = $N ] || { fail POST-A6; return 1; }
  echo SC-RAN
  [ -d $I ] && [ ! -L $I ] && [ "$(cat $I/uid)" = $U ] && [ "$(cat $I/op)" = $op ] && [ "$(cat $I/gen)" = $gen ] && [ "$(cat $I/ledger)" = $led ] &&
    [ "$(cat $I/sa.uid)" = "$sau" ] && [ "$(cat $I/crb.uid)" = "$cru" ] && [ "$(LC_ALL=C ls -A $S/ident)" = $N ] || { fail POST-IDENT; return 1; }
  sc_grant_ok "$I/cred.state" "$(date +%s)" 2>/dev/null || { fail POST-GRANT; return 1; }
  echo SC-A6-COMMITTED
  M=$S/seed.consumed/$N
  { [ -f $M ] && [ ! -L $M ] && [ "$(pv $M ledger)" = $led ] && [ "$(pv $M name)" = $N ] && [ "$(pv $M key_sha256)" = @SEEDDIGEST@ ] &&
    [ "$(pv $M uid)" = $U ] && [ "$(pv $M gen)" = $gen ] && [ "$(pv $M op)" = $op ] && [ "$(pv $M source)" = commit ] &&
    [[ $(pv $M consumed_at) =~ ^[0-9]+$ ]] && [ "$(LC_ALL=C ls -A $S/seed.consumed)" = $N ] && absent $S/seed/$N && [ -z "$(find $S/seed -mindepth 1)" ]; } ||
    { fail POST-SEED; return 1; }
  echo SC-SEED-CONSUMED
  IMG=$B/slots/$ID.img; MP=$B/mnt/$ID
  mi=$(awk -v mp=$MP '$5 == mp {c++; for (i = 1; i <= NF; i++) if ($i == "-") t = $(i + 1)} END {print c + 0, t}' @MINFO@) && [ "$mi" = "1 ext4" ] &&
    mm=$(awk -v mp=$MP '$5 == mp {print $3}' @MINFO@) && [[ $mm =~ ^7:[0-9]+$ ]] && bf=$(cat @SYS@/dev/block/$mm/loop/backing_file) && [ "$bf" = "$IMG" ] || { fail POST-SLOT; return 1; }
  c=0; for f in @SYS@/block/loop*/loop/backing_file; do [ -e "$f" ] || continue; v=$(cat "$f") || { fail POST-SLOT; return 1; }; [ "$v" = "$IMG" ] && c=$((c + 1)); done
  [ $c = 1 ] || { fail POST-SLOT; return 1; }
  { [ -f $IMG ] && [ ! -L $IMG ] && [ "$(stat -c %u:%a:%h $IMG)" = @OWN@:600:1 ] && [ "$(stat -c %s $IMG)" = @WANT@ ] && [ "$(cat $B/slots/$ID.size)" = @WANT@ ] &&
    bl=$(stat -c '%b %B' $IMG) && [ $(( ${bl% *} * ${bl#* } )) -ge @WANT@ ]; } || { fail POST-SLOT; return 1; }
  cd=$(stat -c %d $MP) && cm=$(stat -c %d $B/mnt) && cs=$(stat -c %d $SR) && ca=$(stat -c %d $B/mnt/$A2) && [ -n "$cd" ] && [ "$cd" != "$cm" ] && [ "$cd" != "$cs" ] &&
    [ "$cd" != "$ca" ] && [ "$(stat -c %u:%a $MP)" = @OWN@:700 ] || { fail POST-SLOT; return 1; }
  [ "$(LC_ALL=C ls -A $B/slots | sort)" = "$(printf '%s\n%s\n%s\n%s' $A2.img $A2.size $ID.img $ID.size | sort)" ] &&
    r=$(ls -A $B/mnt) && [ "$(printf '%s\n' "$r" | grep -vx lost+found | sort)" = "$(printf '%s\n%s' $A2 $ID | sort)" ] || { fail POST-SLOT; return 1; }
  echo SC-SLOT-FRESH
  o=$(k get serviceaccount $SA -n $NSB -o "$JPS") && [ "$o" = "$sau/$led/$op/$U/1" ] || { fail POST-SA; return 1; }
  o=$(k get clusterrolebinding $CRB -o "$JPB") && [ "$o" = "$cru/$led/$op/$U/1/hoss-operator/ClusterRole/ServiceAccount/$SA/$NSB" ] || { fail POST-CRB; return 1; }
  o=$(k get secret $SEC -n $NSB -o "$JPK") && [[ $o =~ ^[0-9a-f-]{36}/$led/$op/$U/Opaque$ ]] &&
    o=$(k get secret $SEC -n $NSB -o "$GTK") && [ "$o" = "authorized_keys ca.crt hostkey relay.pub token " ] &&
    o=$(k get secret -n $NSB -o name) && [ "$o" = "secret/$SEC" ] || { fail POST-SECRET; return 1; }
  echo SC-OBJECT-RECEIPTS
  authz || return 1
  echo SC-AUTHZ
  replay || return 1
  echo SC-REPLAY
  for q in "pods" "deployment,daemonset,statefulset,job,cronjob,service"; do
    o=$(k get $q -n $NSB -o name) || { fail POST-PUBLISHED; return 1; }
    [ -z "$o" ] || { fail POST-PUBLISHED; return 1; }
  done
  o=$(k get namespace hoss-front --ignore-not-found -o name) || { fail POST-PUBLISHED; return 1; }
  [ -z "$o" ] && absent $S/front || { fail POST-PUBLISHED; return 1; }
  echo SC-NO-PUBLICATION
  seedok || { fail POST-DEFAULT; return 1; }
  fp1=$(a2fp) && [ "$fp1" = "$fp0" ] || { fail POST-A2; return 1; }
  echo SC-EXISTING-UNCHANGED
  rmprove || return 1
}
clean() {
  [ -n "$DMADE" ] || return 0
  ca=0; rv=0; bg=0; l=
  if [ -f $S/ledger.id ] && [ ! -L $S/ledger.id ]; then l=$(cat $S/ledger.id) && [[ $l =~ ^[0-9a-f]{32}$ ]] || { ca=1; l=; }; fi
  if [ -n "$l" ]; then
    k delete clusterrolebinding -l hoss.dev/ledger=$l --ignore-not-found --wait=true --timeout=60s >/dev/null || ca=1
    o=$(k get clusterrolebinding -l hoss.dev/ledger=$l -o name) && [ -z "$o" ] && bg=1 || ca=1
    if [ -n "$REV" ]; then
      if [ $bg = 1 ] && revoke; then echo SC-REVOKED; else fail CLEAN-REVOKE; rv=1; fi
    fi
    for v in "secret -n $NSB" "serviceaccount -n $NSB"; do
      k delete $v -l hoss.dev/ledger=$l --ignore-not-found --wait=true --timeout=60s >/dev/null || ca=1
    done
    sg=1
    for v in "secret,serviceaccount -n $NSB" "clusterrolebinding"; do
      o=$(k get $v -l hoss.dev/ledger=$l -o name) && [ -z "$o" ] || { ca=1; sg=0; }
    done
    if [ -s $D/tomb ]; then
      fr=1
      if [ $bg = 1 ] && [ $sg = 1 ]; then rmfinish; fr=$?; fi
      case $fr in 0) echo SC-RM-FINISHED;; 2) fail CLEAN-RMRECEIPT; rv=1;; *) fail CLEAN-RMFIN; rv=1;; esac
    fi
  fi
  if [ -n "$REV" ] && [ -z "$l" ]; then fail CLEAN-REVOKE; rv=1; fi
  if [ -s $D/tomb ] && [ -z "$l" ]; then fail CLEAN-RMFIN; rv=1; fi
  o=$(k get clusterrole -l hossjb-seedcommit=@HEX@ -o name) || ca=1
  if [ -n "$o" ]; then
    if [ "$o" = clusterrole.rbac.authorization.k8s.io/hoss-operator ]; then
      k delete clusterrole -l hossjb-seedcommit=@HEX@ --ignore-not-found --wait=true --timeout=60s >/dev/null || ca=1
    else ca=1; fi
  fi
  o=$(k get clusterrole -l hossjb-seedcommit=@HEX@ -o name) && [ -z "$o" ] || ca=1
  o=$(k get namespace -l hossjb-seedcommit=@HEX@ -o name) || ca=1
  if [ -n "$o" ]; then
    c=$(k get serviceaccount,configmap,secret,pod,deployment,service -n $NSB -o name) && [ "$(printf '%s\n' "$c" | sort)" = "$(printf 'configmap/kube-root-ca.crt\nserviceaccount/default')" ] || ca=1
    if [ "$o" = namespace/hoss-backend ] && [ $ca = 0 ]; then
      k delete namespace -l hossjb-seedcommit=@HEX@ --ignore-not-found --wait=true --timeout=90s >/dev/null || ca=1
    else ca=1; fi
  fi
  n=0; while [ $n -lt @POLLS@ ]; do o=$(k get namespace $NSB --ignore-not-found -o name) && [ -z "$o" ] && break; n=$((n + 1)); sleep 2; done
  [ $n -lt @POLLS@ ] || ca=1
  if [ $ca = 0 ]; then echo SC-CLEANED-API; else fail CLEAN-API; fi
  cl=0
  if [ -n "$DMADE" ]; then rm -rf $D; absent $D || cl=1; fi
  if [ $cl = 0 ]; then echo SC-CLEANED-LOCAL; else fail CLEAN-LOCAL; fi
  [ $ca = 0 ] && [ $cl = 0 ] && [ $rv = 0 ]
}
'''
_SC_HEAD = r'''(set +e; export LC_ALL=C KUBECONFIG=@KUBECONFIG@
D=@RUN@/hoss-seedcommit-@HEX@; S=$D/state; TOPO=@TOPO@; K3S=@K3S@; DS=@DEFSTATE@; B=@BASE@; SR=@STATEROOT@; TY=@TYAML@
ID=@ID@; A2=@A2ID@; N=@NAME@; U=@UID@; NSB=hoss-backend; SA=op-@UID@-e1; CRB=hoss-op-@UID@-e1; SEC=hjb-cred-@UID@; KS=$DS/seed/adaptertest/authorized_keys
LB='{.metadata.labels.hoss\.dev/ledger}/{.metadata.labels.hoss\.dev/op}/{.metadata.labels.hoss\.dev/uid}'
JPS='jsonpath={.metadata.uid}/{.metadata.labels.hoss\.dev/ledger}/{.metadata.labels.hoss\.dev/op}/{.metadata.labels.hoss\.dev/uid}/{.metadata.labels.hoss\.dev/epoch}'
JPB="${JPS}/{.roleRef.name}/{.roleRef.kind}{range .subjects[*]}/{.kind}/{.name}/{.namespace}{end}"
JPK="jsonpath={.metadata.uid}/${LB}/{.type}"
JPL='jsonpath={range .items[*]}{.kind}/{.metadata.namespace}/{.metadata.name}/{.metadata.uid}{"\n"}{end}'
JPR='jsonpath={.metadata.uid}/{.metadata.resourceVersion}'
GTK='go-template={{range $k, $v := .data}}{{$k}} {{end}}'
SAU=system:serviceaccount:$NSB:$SA; CM=hossjb-seedcommit-absent; GR="--as-group=system:serviceaccounts --as-group=system:serviceaccounts:$NSB --as-group=system:authenticated"
FORB="configmaps is forbidden: User \"$SAU\" cannot create resource \"configmaps\" in API group \"\" in the namespace \"$NSB\""
FORBN="Error from server (Forbidden): nodes is forbidden: User \"$SAU\" cannot list resource \"nodes\" in API group \"\" at the cluster scope"
REV=
DMADE=
D_ID=
SC_BIND=
RMROP=
'''
_SC_TAIL = r'''
body() {
  pre || return 1
  echo SC-PRECONDITIONS
  mkdir -m 0700 $D && DMADE=1 && D_ID=$(stat -c %d:%i "$D") && owned_stage || { fail FRESH-DIR; return 1; }
  echo SC-FRESH-DIR
  prereq || return 1
  echo SC-PREREQS-CREATED
  stage || return 1
  run || return 1
  bound_stage || { fail STAGE; return 1; }
  post || return 1
}
body; brc=$?
if [ -n "$DMADE" ] && ! bound_stage; then fail CLEAN-LOCAL; exit 1; fi
clean; crc=$?
[ $brc = 0 ] && [ $crc = 0 ] || exit 1
echo SC-DONE)'''
_SC_TEMPLATE = _SC_HEAD + _SC_FUNCS + _SC_TAIL


# Boot three uses a derived preparation Pod without sshd, a Service, a front or a host port.
# Admission charges the rehearsal against unused controller/replay time within the existing deadline.
SC_BK_RUN = 60                                   # ONE absolute bound (SECONDS, 1 s granularity) for create..probes..cleanup; never exceeded, never extended
SC_BK_CLEAN = 40                                 # cleanup reserve carved out of SC_BK_RUN BEFORE any work starts (work gets SC_BK_RUN - SC_BK_CLEAN = 20 s)
SC_BK_OP = 10                                    # cap of ONE blocking kubectl call (its kill grace of 5 s is charged inside the phase deadline, not on top)
SC_BK_GRACE = 5                                  # `timeout -k` kill grace, same as the shared k()
SC_BK_POLLS = 15                                 # bounded fresh reads (2 s apart) of Pod Ready, and of each object reading absent after delete
SC_BK_LINES = ("SC-BK-ABSENT", "SC-BK-CREATED", "SC-BK-PREPARED", "SC-BK-PLACED", "SC-BK-IDENTITY", "SC-BK-API", "SC-BK-CLEANED")
SC_BK_FAIL_TAGS = ("BK-GEN", "BK-RENDER", "BK-SPEC", "BK-PRESENT", "BK-DRIFT", "BK-CREATE", "BK-TIMEOUT", "BK-PREPARE", "BK-LISTENER", "BK-IMAGE", "BK-PLACE", "BK-IDENTITY",
                   "BK-WHOAMI", "BK-NODES", "BK-FORBIDDEN", "BK-CLEAN-POD", "BK-CLEAN-PVC", "BK-CLEAN-PV", "BK-UNCERTAIN", "BK-ADMIT")
SC_BK_EXPECT_SPEC = "localhost/hoss-jumpbox:appliance|Never|0|false"
# PREPARATION is not production Ready. The offline rehearsal creates a strictly checked test-only DERIVATIVE of the shipped rendered Pod that differs in
# exactly three hunks (command, ports, readinessProbe). Its PID 1 sources the image's own entry (source-only, real paths, no fixture override), runs the
# shipped sequence through write_kubeconfig verbatim (extracted from the repo file at generation time, whose sha256 the pod re-checks against the image's
# copy), and ONLY THEN publishes a private root-controlled marker. No sshd is ever started; the pod has no port, Service or new privilege.
SC_BK_ENTRY = Path(__file__).resolve().parents[1] / "jumpbox/image/hoss-backend-entry"
SC_BK_MARKER = "/run/hoss/etc/prep.ok"
SC_BK_LIFE = 100                                 # bounded lifetime of the preparation pod's PID 1 (s); the rehearsal deletes it long before
SC_BK_SHIPPED_CMD = '      command: ["/usr/local/bin/hoss-backend-entry"]'
SC_BK_SHIPPED_PORTS = '      ports: [{name: ssh, containerPort: 2200, protocol: TCP}]'
SC_BK_SHIPPED_PROBE = '        tcpSocket: {port: ssh}'
SC_BK_GUARD = 'if [ -n "${HOSS_SOURCE_ONLY:-}" ]; then return 0 2>/dev/null || exit 0; fi'
SC_BK_SEQ_END = 'log "identity validated'


def sc_backend_prepare_sequence(entry_text):
    """The shipped main sequence from the source-only guard up to write_kubeconfig, exactly as in the entry file; anything unexpected raises."""
    lines = entry_text.split("\n")
    if lines.count(SC_BK_GUARD) != 1:
        raise ValueError("entry source-only guard drifted")
    i = lines.index(SC_BK_GUARD) + 1
    j = [n for n, l in enumerate(lines) if l.startswith(SC_BK_SEQ_END)]
    if len(j) != 1 or j[0] <= i:
        raise ValueError("entry sequence end drifted")
    seq = [l for l in lines[i:j[0]] if l.strip()]
    want = ["require_pid1", "validate_env", "validate_cred", "slot_ok", "setup_accounts", 'fix_mode "$HOMED"; fix_mode "$TMPD"', 'hand_over "$HOMED"; hand_over "$TMPD"',
            'publish_creds || die 74 "cannot publish credentials"', 'write_kubeconfig || die 74 "cannot write the hoss kubeconfig context (bounded ${KCTIMEOUT}s)"']
    if seq != want:
        raise ValueError("entry preparation sequence drifted")
    return seq


def sc_backend_prepare_script(entry_bytes):
    """PID 1 script of the preparation pod (no single quotes, no @..@ placeholders). Fails closed before any marker; never starts a listener."""
    seq = sc_backend_prepare_sequence(entry_bytes.decode("utf-8"))
    dig = hashlib.sha256(entry_bytes).hexdigest()
    out = ['rm -f %s %s.new || exit 70' % (SC_BK_MARKER, SC_BK_MARKER),
           '[ -z "${HOSS_SOURCE_ONLY:-}${HOSS_BE_PREFIX:-}${HOSS_BE_ALLOW_SHARED:-}" ] || exit 70',
           '[ "$(sha256sum < /usr/local/bin/hoss-backend-entry | cut -d" " -f1)" = %s ] || exit 71' % dig,
           'HOSS_SOURCE_ONLY=1; . /usr/local/bin/hoss-backend-entry; unset HOSS_SOURCE_ONLY',
           '[ -z "$P" ] && [ "$CRED" = /run/hoss/cred ] && [ "$ETC" = /run/hoss/etc ] && [ "$HOMED" = /home/op ] && [ "$TMPD" = /tmp ] && [ "$BASE" = /usr/share/hoss ] || exit 72']
    out += seq
    # A foreground sleep defers Bash traps. Make PID 1 interruptible before advertising readiness
    # so a normal Pod deletion can finish within the existing cleanup window.
    out += ['prep_stop() { trap - TERM INT; if [ -n "$prep_pid" ]; then kill "$prep_pid" 2>/dev/null; wait "$prep_pid" 2>/dev/null; fi; exit 143; }',
            'prep_pid=; trap prep_stop TERM INT',
            '(umask 077; printf prepared > %s.new) && chmod 0600 %s.new && mv -f %s.new %s || exit 73' % ((SC_BK_MARKER,) * 4),
            'sleep %d & prep_pid=$!' % SC_BK_LIFE, 'wait "$prep_pid"', 'exit 1']
    t = "\n".join(out)
    if "'" in t or re.search(r"@[A-Z0-9]+@", t) or "sshd" in t.replace("hoss-backend-entry", ""):
        raise ValueError("unsafe preparation script")
    return t


def sc_backend_derived_blocks(entry_bytes):
    """(command block, readinessProbe block) replacing the shipped command line and tcpSocket line."""
    cmd = ["      command:", "        - /bin/bash", "        - -c", "        - |"] + ["          " + l for l in sc_backend_prepare_script(entry_bytes).split("\n")]
    chk = "'[ \"$(stat -c %u:%a MK 2>/dev/null)\" = 0:600 ] && [ \"$(cat MK)\" = prepared ]'".replace("\\\"", '"').replace("MK", SC_BK_MARKER)
    probe = ["        exec:", "          command:", "            - /bin/bash", "            - -c", "            - " + chk]
    return "\n".join(cmd), "\n".join(probe)


_SC_BACKEND_FUNCS = r'''
# Timing model. backend() fixes T0 and two absolute deadlines: BKWEND = T0 + LIM - CLEAN (work) and BKEND = T0 + LIM (cleanup, which gets its whole
# reserve PLUS any unspent work time). BKDL is the deadline of the CURRENT phase. Every blocking call runs under `timeout -k GRACE cap` with
# cap = min(OP, BKDL - SECONDS - GRACE - 1) (the 1 s absorbs SECONDS granularity), so cap + kill grace ends before BKDL; every sleep is capped to the
# time left. A call that cannot be given cap >= 1 is NOT run and reads as failure. The shared k() (60 s + 5 s per call) is not used here and not changed.
bkdl() { [ $SECONDS -lt $BKDL ] || { fail BK-TIMEOUT; return 1; }; }
bkc() { local r=$((BKDL - SECONDS - @BKGRACE@ - 1)); [ $r -ge 1 ] || return 1; [ $r -gt @BKOP@ ] && r=@BKOP@; BKC=$r; }
bkk() { bkc || return 1; timeout -k @BKGRACE@ $BKC $K3S kubectl "$@" 2>/dev/null; }
bksl() { local s=$((BKDL - SECONDS - 1)); [ $s -ge 1 ] || return 1; [ $s -gt 2 ] && s=2; sleep $s; }
# topo_render_doc enforces the Pod name. Volumes have their own canonical hjb-home-<uid> name.
bkdoc() (
  export HOSS_TOPO_SOURCE_ONLY=1
  . "$TOPO" >/dev/null 2>&1 || exit 1
  case "$1" in
    Pod) topo_render_doc Pod "$N" "$U" "$gen" ;;
    PersistentVolume|PersistentVolumeClaim)
      render "$N" "$U" "$gen" | awk -v kind="$1" -v name="hjb-home-$U" '
        function finish() {
          if (selected) {
            if (++matches != 1 || kinds != 1 || names != 1 || !correct) bad = 1
            result = doc
          }
          selected = kinds = names = correct = 0
          doc = ""
        }
        /^---[ \t]*$/ { finish(); next }
        /^kind:/ { kinds++; if ($0 == "kind: " kind) selected = 1 }
        /^  name:/ { names++; if ($0 == "  name: " name) correct = 1 }
        { doc = doc $0 "\n" }
        END { finish(); if (bad || matches != 1) exit 1; printf "%s", result }' ;;
    *) exit 1 ;;
  esac
) 2>/dev/null
bkkind() { case $1 in PersistentVolume) echo "persistentvolume hjb-home-$U";; PersistentVolumeClaim) echo "persistentvolumeclaim hjb-home-$U -n $NSB";; Pod) echo "pod $BKPOD -n $NSB";; esac; }
bkget() { bkk get $(bkkind $1) --ignore-not-found -o "$2"; }
bksu() {   # __T__ in the command is the in-pod `timeout` seconds: the outer cap minus 2, so the pod-side process ends before the client is killed
  local c
  XOUT=; XRC=124
  bkc && [ $BKC -ge 3 ] || return 0
  c=${1//__T__/$((BKC - 2))}
  XOUT=$(bkk exec -n $NSB $BKPOD -c backend -- su -s /bin/bash op -c "$c" </dev/null); XRC=$?
}
bkderive() {   # shipped render $D/bk.Pod -> strictly checked test-only derivative (exactly 3 hunks, each shipped line present exactly once), kept in $D/bk.Pod
  cat > $D/bk.cmd <<'BKCMDEOF'
@BKCMD@
BKCMDEOF
  cat > $D/bk.probe <<'BKPROBEEOF'
@BKPROBE@
BKPROBEEOF
  cp $D/bk.Pod $D/bk.Pod.ship || return 1
  BKC0='@BKSHCMD@' BKP0='@BKSHPORTS@' BKR0='@BKSHPROBE@' awk -v cf=$D/bk.cmd -v pf=$D/bk.probe '
    $0 == ENVIRON["BKC0"] {a++; while ((getline l < cf) > 0) print l; close(cf); next}
    $0 == ENVIRON["BKP0"] {b++; next}
    $0 == ENVIRON["BKR0"] {c++; while ((getline l < pf) > 0) print l; close(pf); next}
    {print}
    END {exit !(a == 1 && b == 1 && c == 1)}' $D/bk.Pod.ship > $D/bk.Pod.prep || return 1
  [ -s $D/bk.Pod.prep ] && [ "$(grep -c '^kind: ' $D/bk.Pod.prep)" = 1 ] && ! grep -v '^ *#' $D/bk.Pod.prep | grep -qE 'containerPort|hostPort|tcpSocket|sshd|kind: Service|privileged: true' || return 1
  mv -f $D/bk.Pod.prep $D/bk.Pod
}
bkrun() {
  local kd o i ok en bku
  BKPOD=hjb-$N-$U
  [[ $gen =~ ^[0-9a-f]{24}$ ]] || { fail BK-GEN; return 1; }
  for kd in PersistentVolume PersistentVolumeClaim Pod; do
    bkdoc $kd > $D/bk.$kd && [ -s $D/bk.$kd ] && [ "$(grep -c '^kind: ' $D/bk.$kd)" = 1 ] && grep -qx "kind: $kd" $D/bk.$kd || { fail BK-RENDER; return 1; }
  done
  grep -qx '      image: localhost/hoss-jumpbox:appliance' $D/bk.Pod && grep -qx '      imagePullPolicy: Never' $D/bk.Pod &&
    grep -qx '        runAsUser: 0' $D/bk.Pod && ! grep -qE '^ +(hostPort|hostNetwork: true|privileged: true)' $D/bk.Pod || { fail BK-SPEC; return 1; }
  bkderive || { fail BK-DRIFT; return 1; }
  for kd in PersistentVolume PersistentVolumeClaim Pod; do
    o=$(bkget $kd name) || { fail BK-PRESENT; return 1; }
    [ -z "$o" ] || { fail BK-PRESENT; return 1; }
  done
  o=$(bkk get service -n $NSB -o name) && [ -z "$o" ] || { fail BK-PRESENT; return 1; }
  echo SC-BK-ABSENT
  bkdl || return 1
  BKX=1
  for kd in PersistentVolume PersistentVolumeClaim Pod; do
    case $kd in Pod) en=$BKPOD;; *) en=hjb-home-$U;; esac
    # the ownership receipt is the UID in THIS create's own response (kind/name/uid); a later GET is never a receipt. A failed or
    # ambiguous create records nothing: whatever exists under that name is then unproven and is never deleted (bkclean gates revocation).
    # Pre-call exhaustion (no time for even one capped call) is NOT uncertain: the create was never started, so nothing can commit later.
    bkc || { fail BK-TIMEOUT; return 1; }
    # From here the create is ATTEMPTED: a timeout, kill, failure or malformed response cannot exclude a server-side commit that lands after any
    # empty read. BKUNC latches until THIS create's own validated receipt is safely recorded; while it is set nothing is deleted and nothing is
    # declared clean (bkclean), because the objects created before it are its dependencies and it may still appear under them.
    BKUNC=$kd
    o=$(bkk create -f $D/bk.$kd -o 'jsonpath={.kind}/{.metadata.name}/{.metadata.uid}') || { fail BK-CREATE; return 1; }
    [ "${o%/*}" = "$kd/$en" ] && bku=${o##*/} && [[ $bku =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || { fail BK-CREATE; return 1; }
    printf '%s\n' "$bku" > $D/bk.uid.$kd || { fail BK-CREATE; return 1; }
    BKUNC=
  done
  o=$(bkk get service -n $NSB -o name) && [ -z "$o" ] || { fail BK-CREATE; return 1; }
  echo SC-BK-CREATED
  i=0; ok=
  while [ $i -lt @BKPOLLS@ ]; do
    bkdl || return 1
    o=$(bkget Pod 'jsonpath={.metadata.uid}/{.status.conditions[?(@.type=="Ready")].status}')
    [ "$o" = "$(cat $D/bk.uid.Pod)/True" ] && { ok=1; break; }
    i=$((i + 1)); bksl || { fail BK-TIMEOUT; return 1; }
  done
  [ -n "$ok" ] || { fail BK-PREPARE; return 1; }
  # Ready here means ONLY that the marker probe passed (preparation through write_kubeconfig succeeded), never a production Ready. The live object must
  # still be the derivative: the test command, no ports, EXPLICIT privileged=false (typed core/v1 serialization keeps an explicit false), no tcpSocket probe,
  # the exec marker probe, and hostNetwork omitted (typed serialization omits false; an explicit true is refused).
  o=$(bkget Pod 'jsonpath={.spec.containers[0].command[0]}|{.spec.containers[0].ports}|{.spec.containers[0].securityContext.privileged}|{.spec.containers[0].readinessProbe.tcpSocket}|{.spec.containers[0].readinessProbe.exec.command[0]}|{.spec.hostNetwork}') &&
    [ "$o" = "/bin/bash||false||/bin/bash|" ] || { fail BK-LISTENER; return 1; }
  echo SC-BK-PREPARED
  o=$(bkget Pod 'jsonpath={.spec.containers[0].image}|{.spec.containers[0].imagePullPolicy}|{.spec.containers[0].securityContext.runAsUser}|{.spec.automountServiceAccountToken}') &&
    [ "$o" = "@BKSPEC@" ] || { fail BK-IMAGE; return 1; }
  o=$(bkget Pod 'jsonpath={.status.containerStatuses[0].imageID}') && { [ "$o" = "@CRIID@" ] || [ "$o" = "@REPODIG@" ]; } || { fail BK-IMAGE; return 1; }
  bkdl || return 1
  MP=$B/mnt/$ID
  bksu 'stat -c %d:%i /home/op /home/op/.tmp /tmp; stat -c %d /'
  [ "$XRC" = 0 ] || { fail BK-PLACE; return 1; }
  o=$(printf '%s\n' "$XOUT" | sed -n 1p); hd=$(stat -c %d:%i $MP) && [ -n "$hd" ] && [ "$o" = "$hd" ] || { fail BK-PLACE; return 1; }
  o=$(printf '%s\n' "$XOUT" | sed -n '2p;3p'); ht=$(stat -c %d:%i $MP/.tmp) && [ "$o" = "$(printf '%s\n%s' $ht $ht)" ] || { fail BK-PLACE; return 1; }
  o=$(printf '%s\n' "$XOUT" | sed -n 4p); [ -n "$o" ] && [ "$o" != "${hd%%:*}" ] && [ "$(printf '%s\n' "$XOUT" | wc -l | tr -d ' ')" = 4 ] || { fail BK-PLACE; return 1; }
  [ "$(stat -c %u:%g:%a $MP)" = "@BKOWN@:700" ] && [ "$(stat -c %u:%g $MP/.tmp)" = "@BKOWN@" ] || { fail BK-PLACE; return 1; }
  echo SC-BK-PLACED
  bkdl || return 1
  # identity FIRST, through the image's own supported drop (the same su the backend entry uses), before any API probe; never as root
  # exact intended uid, primary gid, COMPLETE group set (the real setup_accounts puts op in its own group U and in hoss-operators 20000; id and the kernel
  # Groups must both equal exactly {20000, U}: none missing, none extra, none duplicated, supplementary groups never ignored), zero capabilities, and
  # no listening socket / sshd process in the pod; all of it before any API probe
  bksu 'id -u; id -g; echo $(id -G | tr " " "\n" | sort -n); echo $(printf "%s\n" $(awk "/^Groups:/ {for (i = 2; i <= NF; i++) print \$i}" /proc/self/status) $(id -g) | sort -nu); awk "/^Cap(Inh|Prm|Eff|Amb):/ {print \$1 \$2}" /proc/self/status; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk "\$4 == \"0A\" {n++} END {print \"Listen:\" n + 0}"; echo Sshd:$(cat /proc/[0-9]*/comm 2>/dev/null | grep -c "^sshd\$")'
  [ "$XRC" = 0 ] && [ "$XOUT" = "$(printf '%s\n%s\n20000 %s\n20000 %s\nCapInh:0000000000000000\nCapPrm:0000000000000000\nCapEff:0000000000000000\nCapAmb:0000000000000000\nListen:0\nSshd:0' $U $U $U $U)" ] || { fail BK-IDENTITY; return 1; }
  echo SC-BK-IDENTITY
  bkdl || return 1
  KC='kubectl --kubeconfig "$HOME/.kube/config" --context hoss'
  bksu "timeout -s KILL __T__ $KC auth whoami -o jsonpath='{.status.userInfo.username}'"
  [ "$XRC" = 0 ] && [ "$XOUT" = "$SAU" ] || { fail BK-WHOAMI; return 1; }
  bksu "timeout -s KILL __T__ $KC get nodes -o jsonpath='{range .items[*]}{.status.conditions[?(@.type==\"Ready\")].status}{\"\\n\"}{end}'"
  [ "$XRC" = 0 ] && [ "$XOUT" = True ] || { fail BK-NODES; return 1; }
  bksu "timeout -s KILL __T__ $KC create configmap $CM -n $NSB --dry-run=server 2>&1"
  { [ "$XRC" = 1 ] && { [ "$XOUT" = "error: failed to create configmap: $FORB" ] || [ "$XOUT" = "Error from server (Forbidden): $FORB" ]; }; } || { fail BK-FORBIDDEN; return 1; }
  o=$(bkk get configmap $CM -n $NSB --ignore-not-found -o name) && [ -z "$o" ] || { fail BK-FORBIDDEN; return 1; }
  bkdl || return 1   # no success marker after the work deadline
  echo SC-BK-API
}
bkgone() {   # kind: bounded fresh reads until THAT object reads absent
  local i=0 o
  while [ $i -lt @BKPOLLS@ ]; do o=$(bkget $1 name) && [ -z "$o" ] && return 0; i=$((i + 1)); bksl || return 1; done
  return 1
}
bkpath() {
  case $1 in
    PersistentVolume) echo /api/v1/persistentvolumes/hjb-home-$U;;
    PersistentVolumeClaim) echo /api/v1/namespaces/$NSB/persistentvolumeclaims/hjb-home-$U;;
    Pod) echo /api/v1/namespaces/$NSB/pods/$BKPOD;;
  esac
}
bkclean() {   # Pod, then PVC, then PV. Deletes ONLY an object whose live UID equals the UID receipt from this run's own create response, and the
              # DELETE itself carries preconditions.uid (server-enforced: a replacement answers 409 and nothing is removed). No receipt + object present
              # = unproven ownership: never deleted, gate stays closed. Absence is verified before returning.
  local kd tag cu ru bad=0
  BKLEFT=
  [ -n "$BKX" ] || return 0
  if [ -n "$BKUNC" ]; then   # an attempted create has no validated receipt: no read, delete or CLEANED; the gate stays closed (residual object possible)
    fail BK-UNCERTAIN
    rm -f $D/bk.PersistentVolume $D/bk.PersistentVolumeClaim $D/bk.Pod $D/bk.Pod.ship $D/bk.Pod.prep $D/bk.cmd $D/bk.probe $D/bk.uid.* $D/bk.del
    BKLEFT=1; return 1
  fi
  for kd in Pod PersistentVolumeClaim PersistentVolume; do
    case $kd in Pod) tag=BK-CLEAN-POD;; PersistentVolumeClaim) tag=BK-CLEAN-PVC;; *) tag=BK-CLEAN-PV;; esac
    ru=
    if [ -e $D/bk.uid.$kd ]; then
      ru=$(cat $D/bk.uid.$kd) && [[ $ru =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || { fail $tag; bad=1; break; }
    fi
    cu=$(bkget $kd 'jsonpath={.metadata.uid}') || { fail $tag; bad=1; break; }
    if [ -n "$cu" ]; then
      [ -n "$ru" ] && [ "$cu" = "$ru" ] || { fail $tag; bad=1; break; }
      printf '{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"%s"}}\n' "$ru" > $D/bk.del || { fail $tag; bad=1; break; }
      bkk delete --raw "$(bkpath $kd)" -f $D/bk.del >/dev/null || { fail $tag; bad=1; break; }
    fi
    bkgone $kd || { fail $tag; bad=1; break; }
  done
  rm -f $D/bk.PersistentVolume $D/bk.PersistentVolumeClaim $D/bk.Pod $D/bk.Pod.ship $D/bk.Pod.prep $D/bk.cmd $D/bk.probe $D/bk.uid.* $D/bk.del
  if [ $bad = 0 ]; then echo SC-BK-CLEANED; else BKLEFT=1; return 1; fi
}
bkgate() { [ -z "$BKLEFT" ]; }   # the caller MUST NOT revoke / delete the identity while this fails (an owned backend object may still exist)
backend() {
  BKX=; BKUNC=; BKLEFT=; BKT0=$SECONDS; BKEND=$((BKT0 + @BKLIM@)); BKWEND=$((BKEND - @BKCLEAN@))
  BKDL=$BKWEND; bkrun; brc=$?     # work: ends at BKWEND at the latest
  BKDL=$BKEND; bkclean; bcc=$?    # cleanup ALWAYS runs (also after a work timeout) and gets the reserve plus unspent work time
  [ $brc = 0 ] && [ $bcc = 0 ]
}
'''


def sc_backend_funcs(cri_id, repo_digest, polls=SC_BK_POLLS, lim=SC_BK_RUN, owner=None, clean=SC_BK_CLEAN, op=SC_BK_OP):
    """Generated guest functions of the offline backend rehearsal. Needs the seed-commit guest globals (D B ID N U NSB SAU CM FORB TOPO K3S gen
    and k/fail). The pinned image id and repository digest come from the one imported record, like the kubelet-slot stage."""
    if not CRI_ID_RX.fullmatch(cri_id or "") or not REPO_DIGEST_RX.fullmatch(repo_digest or ""):
        raise ValueError("unsafe image pin")
    for v in (polls, lim):
        if type(v) is not int or v < 1:
            raise ValueError("bounds must be positive integers")
    if owner is not None and not re.fullmatch(r"[0-9]+:[0-9]+", owner):
        raise ValueError("owner must be uid:gid")
    if type(clean) is not int or type(op) is not int or clean < 1 or op < 1 or clean >= lim:
        raise ValueError("cleanup reserve must be positive and smaller than the bound")
    c = _SC_BACKEND_FUNCS
    cmd_block, probe_block = sc_backend_derived_blocks(SC_BK_ENTRY.read_bytes())
    for key, v in (("@BKCMD@", cmd_block), ("@BKPROBE@", probe_block), ("@BKSHCMD@", SC_BK_SHIPPED_CMD), ("@BKSHPORTS@", SC_BK_SHIPPED_PORTS), ("@BKSHPROBE@", SC_BK_SHIPPED_PROBE)):
        if "'" in v and key.startswith("@BKSH"):
            raise ValueError("unsafe shipped line")
        c = c.replace(key, v)
    for key, v in (("@BKOWN@", owner or "$U:$U"), ("@BKPOLLS@", str(polls)), ("@BKLIM@", str(lim)), ("@BKCLEAN@", str(clean)), ("@BKOP@", str(op)), ("@BKGRACE@", str(SC_BK_GRACE)), ("@CRIID@", cri_id), ("@REPODIG@", repo_digest), ("@BKSPEC@", SC_BK_EXPECT_SPEC)):
        c = c.replace(key, v)
    if re.search(r"@[A-Z0-9]+@", c):
        raise ValueError("unreplaced placeholder")
    return c


# ---- composition of the ACTUAL generated seed command with the backend rehearsal ------------------
# The default seed command calls clean UNCONDITIONALLY from its tail, and clean deletes the binding BEFORE revoke and later the namespace and the
# scratch dir, so guarding revoke alone would be too late. The variant therefore (1) runs backend in post() in the SAME shell after
# SC-EXISTING-UNCHANGED and before rmprove and stops post() on any backend failure or closed gate, and (2) makes clean() itself refuse at its very
# first line while bkgate fails: no binding/revoke/secret/SA/clusterrole/namespace deletion, no scratch destruction, no SC-CLEANED-*, and the tail
# then exits 1 without SC-DONE (the body failure is never overwritten). A confirmed backend cleanup (SC-BK-CLEANED) leaves the gate open and the
# normal cleanup runs. The default command is built from _SC_TEMPLATE and is byte-for-byte unchanged by this variant.
_SC_BK_POST_OLD = '  echo SC-EXISTING-UNCHANGED\n  rmprove || return 1\n}\nclean() {\n  [ -n "$DMADE" ] || return 0\n'
_SC_BK_POST_NEW = '  echo SC-EXISTING-UNCHANGED\n  bkadmit || return 1\n  backend || return 1\n  bkgate || return 1\n  rmprove || return 1\n}\nclean() {\n  [ -n "$DMADE" ] || return 0\n  bkgate || return 1\n'


# ---- conditional admission of the backend probe (offline variant only). The backend needs its full SC_BK_RUN (work + cleanup reserve, unchanged).
# It is admitted ONLY if the conservative elapsed time since before body() (covering every completed earlier phase) plus SC_BK_RUN still fits in
# the run and replay bounds, SC_RUN + SC_REPLAY_RUN. Those two bounds are exclusive of their 5 s kill graces, the rm-prove/finish 25 s bounds (+5 s
# graces each), the polls (SC_POLLS*2 + SC_RPOLLS) and the 200 s margin, so none of those reserves is consumed, and no bound is changed.
# Clock: /proc/uptime (CLOCK_BOOTTIME, monotonic, 10 ms resolution). Readings are truncated, so elapsed is rounded UP to whole seconds and one more
# second is added (covers two truncations). Missing, malformed, regressing readings or an over-budget elapsed refuse before any backend side effect.
SC_BK_ADMIT_BUDGET = SC_RUN + SC_REPLAY_RUN          # 1060
SC_BK_ADMIT_MAX_ELAPSED = SC_BK_ADMIT_BUDGET - SC_BK_RUN   # 1000 conservative seconds
_SC_BK_ADMIT_FUNCS = r'''
bkup() { local u; u=$(head -c 64 @BKUPT@ 2>/dev/null) || return 1; [[ $u =~ ^([0-9]{1,9})\.([0-9]{2})\ [0-9]{1,9}\.[0-9]{2}$ ]] || return 1; BKU=$((10#${BASH_REMATCH[1]} * 100 + 10#${BASH_REMATCH[2]})); }
bkadmit() {
  local e
  [[ $BKU0 =~ ^[0-9]{1,11}$ ]] || { fail BK-ADMIT; return 1; }
  bkup && [ $BKU -ge $BKU0 ] || { fail BK-ADMIT; return 1; }
  e=$(( (BKU - BKU0 + 99) / 100 + 1 ))
  [ $((e + @BKLIM@)) -le @BKBUDGET@ ] || { fail BK-ADMIT; return 1; }
}
'''
_SC_BK_T0_OLD = "\nbody; brc=$?\n"
_SC_BK_T0_NEW = "\nBKU0=; bkup && BKU0=$BKU\nbody; brc=$?\n"


def seed_commit_cmd_with_backend_offline(hexid, cri_id, repo_digest, bk=None, uptime="/proc/uptime", budget=SC_BK_ADMIT_BUDGET, **kw):
    """Boot-three variant of seed_commit_cmd(): identical text plus the backend functions, the backend call between SC-EXISTING-UNCHANGED and
    rmprove, and the bkgate refusal at the top of clean(). Only tests call it; the generated text is never sent to a guest."""
    c = seed_commit_cmd(hexid, **kw)
    if c.count(_SC_BK_POST_OLD) != 1 or c.count("\nbody() {") != 1 or c.count(_SC_BK_T0_OLD) != 1:
        raise ValueError("seed command drifted")
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", uptime) or type(budget) is not int or budget < 1:
        raise ValueError("unsafe admission parameters")
    lim = (bk or {}).get("lim", SC_BK_RUN)
    adm = _SC_BK_ADMIT_FUNCS.replace("@BKUPT@", uptime).replace("@BKLIM@", str(lim)).replace("@BKBUDGET@", str(budget))
    c = c.replace(_SC_BK_POST_OLD, _SC_BK_POST_NEW).replace(_SC_BK_T0_OLD, _SC_BK_T0_NEW)
    return c.replace("\nbody() {", "\n" + sc_backend_funcs(cri_id, repo_digest, **(bk or {})) + adm + "\nbody() {")


def evaluate_backend_rehearsal(out):
    """Fixed facts of a rehearsal output; never guest text. ok only for the exact ordered marker tuple and no failure tag."""
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    tags = [l.split(" ", 1)[1] for l in lines if re.fullmatch(r"SC-FAIL [A-Z0-9-]+", l)]
    known = [t for t in tags if t in SC_BK_FAIL_TAGS]
    marks = [l for l in lines if l in SC_BK_LINES]
    ok = marks == list(SC_BK_LINES) and not tags and len(lines) == len(marks)
    return {"ok": ok, "tags": known, "unknown_tags": len(tags) - len(known), "markers": marks}


def seed_commit_cmd(hexid, run="/run", topo=PF_TOPO, k3s=K3S_BIN, defstate="/var/lib/hoss/topology", base=HOME_BASE, stateroot="/var/lib/hoss",
                    runlim=SC_RUN, replaylim=SC_REPLAY_RUN, rmplim=SC_RM_PROVE_RUN, rmflim=SC_RM_FINISH_RUN, polls=SC_POLLS, rpolls=SC_RPOLLS, owner="0", topology_yaml=None, minfo="/proc/self/mountinfo", sysroot="/sys",
                    kubeconfig="/etc/rancher/k3s/k3s.yaml", tyaml=SC_GUEST_TOPOLOGY_YAML, want=SC_WANT_BYTES):
    if not MP_HEX_RX.fullmatch(hexid):
        raise ValueError("id must be 12 lowercase hex characters")
    for v in (run, topo, k3s, defstate, base, stateroot, minfo, sysroot, kubeconfig, tyaml):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", v):
            raise ValueError("unsafe path")
    if not isinstance(owner, str) or not re.fullmatch(r"[0-9]+", owner):
        raise ValueError("owner must be a numeric uid")
    for v in (runlim, replaylim, rmplim, rmflim, polls, rpolls, want):
        if type(v) is not int or v < 1:
            raise ValueError("bounds must be positive integers")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]{20,100} [A-Za-z0-9@._-]{1,64}", AD_SEED_KEY):
        raise ValueError("unsafe seed key")
    text = topology_yaml if topology_yaml is not None else Path(SC_TOPOLOGY_YAML).read_text()
    nsdig, roledig = sc_doc_digest(text, "Namespace", "hoss-backend"), sc_doc_digest(text, "ClusterRole", "hoss-operator")
    c = _SC_TEMPLATE
    for key, v in (("@RUN@", run), ("@HEX@", hexid), ("@TOPO@", topo), ("@K3S@", k3s), ("@DEFSTATE@", defstate), ("@BASE@", base), ("@STATEROOT@", stateroot),
                   ("@ID@", SC_ID), ("@OLDUID@", str(A2_UID)), ("@A2ID@", A2_ID), ("@NAME@", SC_NAME), ("@UID@", str(SC_UID)), ("@OWNER@", "0 0"), ("@OWN@", owner),
                   ("@RUNLIM@", str(runlim)), ("@REPLAYLIM@", str(replaylim)), ("@RMPLIM@", str(rmplim)), ("@RMFLIM@", str(rmflim)), ("@RKEY@", SC_REPLAY_KEY), ("@RDIGEST@", SC_REPLAY_DIGEST),
                   ("@POLLS@", str(polls)), ("@RPOLLS@", str(rpolls)), ("@MINFO@", minfo), ("@SYS@", sysroot), ("@WANT@", str(want)),
                   ("@KUBECONFIG@", kubeconfig), ("@TYAML@", tyaml), ("@KEY@", AD_SEED_KEY), ("@SEEDDIGEST@", AD_SEED_DIGEST),
                   ("@NSDIG@", nsdig), ("@ROLEDIG@", roledig), ("@MARK@", P_MARK)):
        c = c.replace(key, v)
    if re.search(r"@[A-Z0-9]+@", c):
        raise ValueError("unreplaced placeholder")
    return c


def sc_refusal_facts(out):
    """Allowlisted facts of a REFUSED guest run; never guest text. phase: the fixed label of the last STARTED phase of the one locked run, taken
    only from exactly ONE `SC-PHASE <label>` line that follows a run-stage failure tag; otherwise UNKNOWN. cleanup_api / cleanup_local:
    'verified' only from exactly one success marker, ordered after the first non-cleanup failure tag (and local after api), with no conflicting
    cleanup failure tag, no SC-DONE and no duplicate; 'failed' when the guest reported the failure tag; else 'unverified'."""
    lines = _exact_lines(out) or []
    fails = [(i, l.split(" ", 1)[1]) for i, l in enumerate(lines) if re.fullmatch(r"SC-FAIL [A-Z0-9-]+", l)]
    tags = [t for _i, t in fails]
    run_idx = [i for i, t in fails if t in SC_RUN_TAGS]
    ph = [(i, l.split(" ", 1)[1]) for i, l in enumerate(lines) if re.fullmatch(r"SC-PHASE [A-Z]+", l)]
    phase = "UNKNOWN"
    if len(ph) == 1 and ph[0][1] in SC_PHASES and len(run_idx) == 1 and ph[0][0] > run_idx[0]:
        phase = ph[0][1]
    body = [i for i, t in fails if t not in ("CLEAN-API", "CLEAN-LOCAL", "CLEAN-REVOKE", "CLEAN-RMFIN", "CLEAN-RMRECEIPT")]
    first = min(body) if body else None
    conflict = "SC-DONE" in lines or first is None

    def pos(m):
        return [i for i, l in enumerate(lines) if l == m]
    api, loc = pos("SC-CLEANED-API"), pos("SC-CLEANED-LOCAL")
    if "CLEAN-API" in tags:
        a = "failed"
    elif not conflict and len(api) == 1 and api[0] > first:
        a = "verified"
    else:
        a = "unverified"
    if "CLEAN-LOCAL" in tags:
        loc_s = "failed"
    elif not conflict and len(loc) == 1 and loc[0] > first and (not api or (len(api) == 1 and loc[0] > api[0])):
        loc_s = "verified"
    else:
        loc_s = "unverified"
    return {"phase": phase, "cleanup_api": a, "cleanup_local": loc_s}


def evaluate_seed_commit(rc, out):
    """Fail closed: exactly the fixed ordered markers and exit 0. A fixed reason tag from the guest is surfaced; nothing else is ever echoed."""
    lines = [l.strip() for l in out.replace("\r", "").split("\n") if l.strip()]
    tags = [l.split(" ", 1)[1] for l in lines if re.fullmatch(r"SC-FAIL [A-Z0-9-]+", l)]
    known = [t for t in tags if t in SC_FAIL_TAGS]
    if rc != 0 or tags:
        why = ",".join(known) if known else "unspecified"
        f = sc_refusal_facts(out)
        raise O.InstrumentationError(f"installed seed-commit component proof refused (exit {rc}; reason tags: {why}; last started run phase: {f['phase']} "
                                     f"({SC_PHASE_TEXT[f['phase']]}); guest cleanup API: {f['cleanup_api']}, local: {f['cleanup_local']}); "
                                     "the disposable guest is destroyed afterwards")
    if tuple(lines) != SC_LINES:
        raise O.InstrumentationError("installed seed-commit component proof incomplete or malformed")


SC_BK_COMPOSED_LINES = SC_LINES[:SC_LINES.index("SC-RM-PROVED")] + SC_BK_LINES + SC_LINES[SC_LINES.index("SC-RM-PROVED"):]


def _exact_lines(out):
    """Lines of `out` split on LF only; ONE trailing CR per line (CRLF) and one final LF are tolerated. No other stripping: embedded CR,
    trailing blanks/tabs, leading blanks and blank lines are preserved and therefore never match. Returns None when out is not text."""
    if not isinstance(out, str) or not out:
        return None
    lines = out.split("\n")
    if lines[-1] == "":
        lines.pop()
    elif lines[-1].endswith("\r"):
        return None          # an unterminated final line never carries a CR: a bare terminal CR is not a line ending
    return [l[:-1] if l.endswith("\r") else l for l in lines]


def evaluate_seed_commit_with_backend(rc, out):
    """Evaluator for the composed (seed command + backend rehearsal) output. Accepts only exit 0 and
    EXACTLY the 26 ordered markers (SC_BK_LINES between SC-EXISTING-UNCHANGED and SC-RM-PROVED), each a whole line. Any failure tag, extra,
    malformed, missing, duplicate or reordered line is refused. Only allowlisted tags are ever named; no guest text is echoed."""
    lines = _exact_lines(out)
    if lines is None:
        raise O.InstrumentationError("composed seed-commit and backend proof incomplete or malformed")
    allowed = set(SC_FAIL_TAGS) | set(SC_BK_FAIL_TAGS)
    tags = [l[len("SC-FAIL "):] for l in lines if re.fullmatch(r"SC-FAIL [A-Z0-9-]+", l)]
    known = [t for t in tags if t in allowed]
    if rc != 0 or tags:
        why = ",".join(known) if known else "unspecified"
        raise O.InstrumentationError(f"composed seed-commit and backend proof refused (exit {rc}; reason tags: {why})")
    if tuple(lines) != SC_BK_COMPOSED_LINES:
        raise O.InstrumentationError("composed seed-commit and backend proof incomplete or malformed")


# ---- raw serial capture for the composed proof (VM.ingest/frame/run are untouched) -----------------
# VM.ingest deletes terminal controls and VM.frame strips whitespace BEFORE the composed evaluator sees the bytes, so a malformed payload
# (a CR or ESC[31m inside a marker) could be normalised into a passing one. This capture reads the serial socket directly, keeps every byte,
# and frames the payload between two tagged lines that the command echo cannot contain (the tag is emitted by printf from two separate
# words, so the echoed command text never holds the contiguous token). Exit status must be a complete, terminated END line.
RAW_CAP = 65536                 # total raw bytes ever held (echo, prompt and payload together)
RAW_TAG_RX = re.compile(r"[0-9a-f]{12}")


def raw_wrap(line, tag):
    """Shell text that runs `line` between the tagged BEGIN and END lines. Each line is emitted from two words so the echo holds neither."""
    if not isinstance(tag, str) or not RAW_TAG_RX.fullmatch(tag):
        raise ValueError("bad raw capture tag")
    # Interactive Bash may emit a bracketed-paste control ending in CR before command output.
    # Start BEGIN on a new line outside the payload. END must still follow the unmodified payload.
    # the placed command's own status is saved IMMEDIATELY after the group (nothing runs in between) and is what the END line reports
    return (f"printf '\\n%s%s\\n' HOSSRAW- {tag}-B; {{ {line}; }}; HOSSRC{tag}=$?; printf '%s%s rc=%s\\n' HOSSRAW- {tag}-E \"$HOSSRC{tag}\"")


def raw_challenge(tag, nonce):
    """Second command, sent only after the provisional END. The same foreground shell runs it after the real END, and it reports the
    status saved by raw_wrap (split-printed like the tokens, so neither the echo nor the guest payload can contain the response)."""
    if not isinstance(tag, str) or not RAW_TAG_RX.fullmatch(tag) or not isinstance(nonce, str) or not RAW_TAG_RX.fullmatch(nonce):
        raise ValueError("bad raw capture tag")
    return f"printf '\\n%s%s rc=%s\\n' HOSSCF- {nonce} \"${{HOSSRC{tag}:-}}\"; unset HOSSRC{tag}"


class RawFramer:
    """Pure, chunk-agnostic framer over RAW serial bytes. feed() never normalises. result() is (rc, payload_str) only when exactly one
    BEGIN line, exactly one END line with a complete exit status, and no other token occurrence exist; anything else raises a fixed message."""

    def __init__(self, tag, cap=RAW_CAP):
        if not isinstance(tag, str) or not RAW_TAG_RX.fullmatch(tag):
            raise ValueError("bad raw capture tag")
        self.pre = b"HOSSRAW-" + tag.encode() + b"-"
        self.rx_b = re.compile(rb"(?<![^\n])" + re.escape(self.pre + b"B") + rb"\r?\n")
        self.rx_e = re.compile(rb"(?<![^\n])" + re.escape(self.pre + b"E rc=") + rb"(0|[1-9][0-9]{0,2})\r?\n")
        self.cap, self.buf, self.done = cap, bytearray(), False

    def feed(self, data):
        if self.done:
            return True
        self.buf += data
        if len(self.buf) > self.cap:
            raise O.InstrumentationError("raw serial capture exceeded its byte bound")
        if b"\n" in data:
            self._scan()
        return self.done

    def _scan(self):
        b = bytes(self.buf)
        e = self.rx_e.search(b)
        if e is not None:
            self.done = True
            self._end = e

    def result(self):
        if not self.done:
            raise O.InstrumentationError("raw serial capture incomplete (no complete END line)")
        b = bytes(self.buf)
        e = self._end
        head = b[:e.end()]
        if head.count(self.pre) != 2:
            raise O.InstrumentationError("raw serial framing ambiguous")
        bs = list(self.rx_b.finditer(head))
        if len(bs) != 1 or bs[0].end() > e.start():
            raise O.InstrumentationError("raw serial framing ambiguous")
        payload = head[bs[0].end():e.start()]
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            raise O.InstrumentationError("raw serial payload is not valid text") from None
        return int(e.group(1)), text


class RawChallengeFramer(RawFramer):
    """RawFramer plus a challenge confirmation. The first complete END line is only PROVISIONAL (`provisional`); after expect(nonce) the
    framer keeps buffering (same byte bound) until the fresh challenge response arrives. result() requires the WHOLE buffer to hold exactly
    one BEGIN, one END, one response and no other token occurrence (so a later/duplicate/conflicting END is refused), the response after the
    END, and both statuses equal. No quiet-time drain: nothing is judged from bytes that were never read."""

    def __init__(self, tag, cap=RAW_CAP):
        super().__init__(tag, cap)
        self.provisional, self.confirmed, self.nonce, self.rx_c = False, False, None, None

    def expect(self, nonce):
        if not isinstance(nonce, str) or not RAW_TAG_RX.fullmatch(nonce) or self.nonce is not None or not self.provisional:
            raise ValueError("bad raw challenge")
        self.nonce = nonce
        self.rx_c = re.compile(rb"(?<![^\n])HOSSCF-" + nonce.encode() + rb" rc=(0|[1-9][0-9]{0,2})\r?\n")
        self._scan_c()

    def feed(self, data):
        self.buf += data
        if len(self.buf) > self.cap:
            raise O.InstrumentationError("raw serial capture exceeded its byte bound")
        if b"\n" in data:
            if not self.provisional:
                self._scan()
                self.provisional = self.done
            if self.rx_c is not None:
                self._scan_c()
        return self.confirmed

    def _scan_c(self):
        if self.rx_c.search(bytes(self.buf)) is not None:
            self.confirmed = True

    def result(self):
        if not self.provisional:
            raise O.InstrumentationError("raw serial capture incomplete (no complete END line)")
        if not self.confirmed:
            raise O.InstrumentationError("raw serial capture incomplete (no challenge confirmation)")
        b = bytes(self.buf)
        es, bs, cs = list(self.rx_e.finditer(b)), list(self.rx_b.finditer(b)), list(self.rx_c.finditer(b))
        if b.count(self.pre) != 2 or len(re.findall(rb"HOSSCF-[0-9a-f]{12}", b)) != 1 or len(es) != 1 or len(bs) != 1 or len(cs) != 1:
            raise O.InstrumentationError("raw serial framing ambiguous")
        e, bg, c = es[0], bs[0], cs[0]
        if bg.end() > e.start() or c.start() < e.end():
            raise O.InstrumentationError("raw serial framing ambiguous")
        if int(e.group(1)) != int(c.group(1)):
            raise O.InstrumentationError("raw serial status confirmation conflicts")
        try:
            text = b[bg.end():e.start()].decode("utf-8")
        except UnicodeDecodeError:
            raise O.InstrumentationError("raw serial payload is not valid text") from None
        return int(e.group(1)), text


def _raw_io(vm, end, clock, feed, chunk, data=None, last_by=None):
    """One select step on the raw socket: read what is available into `feed`; write at most `chunk` bytes of `data` with MSG_DONTWAIT
    (never changes the socket's blocking mode; a stalled or partial write simply waits under the same deadline). Returns bytes written."""
    import select
    import socket
    rem = end - clock()
    if rem <= 0:
        raise TimeoutError("raw serial capture deadline exhausted")
    r, w, _ = select.select([vm.s], [vm.s] if data else [], [], min(rem, 0.5))
    if r:
        try:
            d = vm.s.recv(chunk, socket.MSG_DONTWAIT)
        except (BlockingIOError, InterruptedError):
            d = None
        if d == b"":
            raise O.InstrumentationError("serial closed during raw capture")
        if d:
            feed(d)
    if w and data:
        # the slice that carries the terminating newline is the commit point: re-read the clock AFTER the select and immediately before
        # the send; past `last_by` the newline is never transmitted (nothing executes without it)
        if last_by is not None and len(data) <= min(chunk, 256) and clock() > last_by:
            raise O.InstrumentationError("raw serial commit point passed; newline not sent")
        try:
            return vm.s.send(data[:min(chunk, 256)], socket.MSG_DONTWAIT)
        except (BlockingIOError, InterruptedError):
            return 0
    return 0


def _raw_ready(vm, end, clock, feed, chunk):
    """After the confirmation: judge bytes ALREADY delivered to the socket (never waits for more; no quiet-time drain). Same byte cap."""
    import socket
    while True:
        if end - clock() <= 0:
            raise TimeoutError("raw serial capture deadline exhausted")
        try:
            d = vm.s.recv(chunk, socket.MSG_DONTWAIT)
        except (BlockingIOError, InterruptedError):
            return
        if not d:
            return
        feed(d)


class RawLineUncertain(O.InstrumentationError):
    """Some bytes of a line reached the serial socket but its terminating newline did not: the guest shell holds a partial line. Nothing
    further may be written (a follow-up would be appended to it and could execute buffered input)."""


def _raw_send(vm, text, end, clock, feed, chunk, last_by=None):
    if "\n" in text or "\r" in text or len(text) + 32 >= PL_MAX_LINE:
        raise O.InstrumentationError("raw serial line exceeds the physical line bound")
    view = memoryview(text.encode() + b"\n")
    total, sent = len(view), 0
    try:
        while len(view):
            n = _raw_io(vm, end, clock, feed, chunk, view, last_by)
            sent += n
            view = view[n:]
    except BaseException as e:
        if 0 < sent < total:
            raise RawLineUncertain("raw serial line left partial; no follow-up written") from e
        raise


def raw_capture_run(vm, line, timeout, clock=time.monotonic, cap=RAW_CAP, chunk=4096, end=None, commit_by=None):
    """Send `line` in the tagged frame, read the raw socket until the provisional END, then a fresh challenge whose response (same shell,
    saved status) must confirm it. Bypasses vm.ingest and VM.send. Every write and read is bounded by the ONE remaining deadline, physical
    lines and the byte cap. Raises only fixed messages."""
    tag = secrets.token_hex(6)
    fr = RawChallengeFramer(tag, cap)
    if end is None:
        end = clock() + timeout
    # `end` (when given) is the caller's ORIGINAL absolute deadline and is never re-derived; `commit_by` is the latest instant the
    # terminating newline of the command line may be sent. Reads after the commit keep the whole remaining budget up to `end`.
    _raw_send(vm, raw_wrap(line, tag), end, clock, fr.feed, chunk, commit_by)
    while not fr.provisional:
        _raw_io(vm, end, clock, fr.feed, chunk)
    nonce = secrets.token_hex(6)
    fr.expect(nonce)
    _raw_send(vm, raw_challenge(tag, nonce), end, clock, fr.feed, chunk)
    while not fr.confirmed:
        _raw_io(vm, end, clock, fr.feed, chunk)
    _raw_ready(vm, end, clock, fr.feed, chunk)
    return fr.result()


# Whole guest envelope of the composed command that must REMAIN when the final run starts: controller run 940 + replay run 120 + the two
# `timeout -k 5` kill graces (10) + removal proof/finish 2 x (25 + 5 grace) = 60 + bounded polls (SC_POLLS 2 s each + SC_RPOLLS 1 s each) 70.
# Transport and overhead may only use the remainder of the existing SC_TOTAL (the 200 s margin); neither deadline is ever reset or extended.
SC_COMPOSED_ENVELOPE = SC_RUN + SC_REPLAY_RUN + 10 + 2 * (SC_RM_PROVE_RUN + SC_BK_GRACE) + 2 * SC_POLLS + SC_RPOLLS
SC_SEED_TOTAL_HOST = 5400     # the enclosing runner deadline; documented only: placement never gets more than its own `timeout` and never resets it


def _stage_raw(vm, line, end, clock):
    """ONE staging line through the raw transport (every write and read under the single absolute deadline). The line must succeed
    and print nothing; anything else is a fixed-message refusal."""
    rem = end - clock()
    if rem <= 0:
        raise TimeoutError("placement deadline exhausted")
    rc, out = raw_capture_run(vm, line, rem, clock=clock, end=end)
    if rc != 0 or out != "":
        raise O.InstrumentationError("placement staging failed; nothing executed")


def run_placed_raw(vm, cmd, timeout, envelope=SC_COMPOSED_ENVELOPE, clock=time.monotonic, final=None):
    """Placement for the composed path. Same integrity contract as run_placed (length and sha256 verified in the guest before
    eval), but assignments, the integrity check and the best-effort unset all use the raw deadline-aware transport under ONE absolute
    deadline, so a stalled write cannot outlive it. The final run is refused (nothing executed) unless at least `envelope` seconds of the
    deadline still remain; the deadline is never reset or extended and `timeout` may not exceed SC_TOTAL."""
    if type(timeout) is not int and type(timeout) is not float or timeout <= 0 or timeout > SC_TOTAL:
        raise O.InstrumentationError("placement deadline must be positive and within the existing total")
    if envelope < 0 or timeout < envelope:
        raise O.InstrumentationError("placement deadline cannot hold the guest envelope; refused before any write")
    end = clock() + timeout
    var = "HOSSPL" + secrets.token_hex(4)
    assigns, run, chk, _n, _sha = placement_lines(cmd, var)

    def reserve():
        if end - clock() < envelope:
            raise O.InstrumentationError("placement consumed the guest envelope reserve; refused before execution")
    try:
        for l in assigns:
            reserve()
            _stage_raw(vm, l, end, clock)
        reserve()
        _stage_raw(vm, chk, end, clock)
        reserve()                                    # the last check before the guest may start: the WHOLE envelope must remain
    except BaseException as e:
        rem = end - clock()
        # never after a partial line (the unset would be appended to buffered input); best-effort, strictly inside the same absolute deadline
        if rem > 0 and not isinstance(e, RawLineUncertain):
            try:
                raw_capture_run(vm, f"unset {var}", min(PL_RESERVE, rem), clock=clock, end=min(end, clock() + PL_RESERVE))
            except BaseException:
                pass
        raise
    rem = end - clock()
    commit_by = end - envelope                       # the terminating newline of the final command must leave the host by here
    return (final or (lambda line, t: raw_capture_run(vm, line, t, clock=clock, end=end, commit_by=commit_by)))(run, rem)


def run_composed_raw(vm, cmd, timeout, clock=time.monotonic, envelope=SC_COMPOSED_ENVELOPE):
    """Test helper: placed composed command (raw, deadline- and envelope-bound placement) whose final run is captured raw, then judged by
    the strict composed evaluator before anything else may proceed. The guest wrapper records refusal facts between these steps."""
    rc, out = run_placed_raw(vm, cmd, timeout, envelope=envelope, clock=clock)
    evaluate_seed_commit_with_backend(rc, out)
    return rc, out


def check_seed_commit_stage(lab, vm, tag, cri_id, repo_digest):
    cmd = seed_commit_cmd_with_backend_offline(secrets.token_hex(6), cri_id, repo_digest)
    rec = lab.ev.setdefault("seed_commit", {})
    rec[tag] = {"outcome": "started"}
    try:
        rc, out = run_placed_raw(vm, cmd, SC_TOTAL)
    except BaseException as e:      # transport/deadline failure: the guest outcome is UNKNOWN; only the class is recorded
        rec[tag] = {"outcome": "interrupted", "exception": type(e).__name__,
                    "guest_cleanup": "not observed; the disposable guest and its disk are destroyed by the runner"}
        raise
    try:
        evaluate_seed_commit_with_backend(rc, out)
    except O.InstrumentationError:
        allowed = set(SC_FAIL_TAGS + SC_BK_FAIL_TAGS)
        lines = _exact_lines(out) or []
        tags = [line[8:] for line in lines if line.startswith("SC-FAIL ") and line[8:] in allowed]
        rec[tag] = {"outcome": "refused", "exit": rc, "reason_tags": tags, **sc_refusal_facts(out)}
        raise
    rec[tag] = {"outcome": "passed", "slot": SC_ID, "backend": "preparation only, no listener", "scope": "component proof only: topo_guard + topo_seed_pass under topo_locked on one private "
                "/run ledger, disposable offline guest; not the public CLI, no publication, no SSH"}
    lab.step(f"{tag}: installed seed-commit COMPONENT proof (test-only, after every earlier boot3 proof; not the public CLI): the shipped "
             "controller sourced in a clean environment with no overrides; under topo_locked the same topo_guard then topo_seed_pass ran once "
             "on one fresh private /run ledger with one synthetic seed and really committed A0..A6 (a fresh exclusively owned home slot distinct "
             "from the existing A2 slot, ServiceAccount, binding and credential Secret with owner-label and server-UID receipts, seed "
             "consumption marker, seed entry retired); only the absent namespace and node-read-only role were created (create-only, labelled); "
             "inside that same first locked invocation, after the seed pass and before any publication (none permitted), the UNCHANGED installed "
             "topo_deliver_gate ran once for the exact committed identity (confirmed production state, no fixture marker, epoch 1) on a new "
             "root-private scratch under the private stage, and confirmed the delivered Secret ownership, token/CA well-formedness, the exact "
             "epoch-qualified ServiceAccount identity and an own Ready node read (this is not delivery to an actual pod and not a login); the "
             "scratch was removed and verified absent; "
             "no frontend, deployment, publication, reconcile or SSH; the persistent seed-only tree and the existing A2 home were "
             "unchanged; before cleanup, control-side kubectl --as this exact ServiceAccount (with its SA groups) was allowed to list nodes and was "
             "denied get Secrets and create ConfigMaps, with the exact Forbidden outcome on one fixed absent ConfigMap create --dry-run=server "
             "(absent before and after, SA UID unchanged); after that and before any cleanup, ONE further clean-environment locked topo_guard then topo_seed_pass re-presented the consumed name "
             "with a distinct valid synthetic public key in the owned private seed dir (no UID advance, no override, publication or reconcile): "
             "the replay entry was retired, the committed authorized-key digest, consumption marker, ledger receipts, next UID, ServiceAccount, "
             "binding and Secret identities, the Secret resourceVersion and every owned object, slot and mount were unchanged (component evidence for a "
             "consumed-name replay of the committed identity only; not a removed-identity replay, public login, test_06b/06c or real revocation); "
             "the derived preparation Pod used the verified image without starting sshd. The unprivileged operator matched the home and "
             "/tmp placement, authenticated as the expected ServiceAccount, read a Ready node and received Forbidden on a dry-run mutation. "
             "Owned Pod, PVC and PV were removed before the removal proof. "
             "During cleanup, after only the owned binding was removed and with the same SA UID "
             "still live, node list was denied (authorization only: no token read, no public access, login or revocation claim); "
             "before that, after all earlier proofs, the harness staged an exact no-clobber tombstone of the committed identity in the owned private "
             "ledger only (absorbing the matching pending add) and the unchanged shipped topo_rm_prove captured the delivered credential proof "
             "(controller-only token handling; objects untouched); after the owned ServiceAccount, binding and Secret were proven absent, the unchanged "
             "shipped topo_rot_finish_removed ran under the lock on that tombstone and verified actual rejection of the deleted credential, leaving a "
             "matching terminal receipt with proof/record disposed and the persistent tree and A2 unchanged (component evidence only: no public "
             "remove/apply/reconcile, CLI, SSH or end-to-end claim); every created API object and the private scratch were removed by ownership and verified absent (the new slot stays "
             "on the disposable disk, no purge)", True)


# ------------------------------------------------------------------------------------------------------------------ orchestration
def boot_disk_only(lab, name, disk, vars_fd, diskser, password, a):
    lab.cmd_override = disk_only_argv(name, lab.tmp, disk, vars_fd, diskser, kvm=lab.kvm, mem=a.mem)
    try:
        return O.boot_installed(lab, name, disk, vars_fd, password)
    finally:
        lab.cmd_override = None


# A component check on the disposable state disk, outside the seed-only topology.
# Only the first boot of this check can create a key. The second must never repair it.
def front_pin_cmd(hexid, *, create):
    if not MP_HEX_RX.fullmatch(hexid):
        raise ValueError("invalid front rehearsal id")
    init = (
        'mkdir -m 0700 "$d" && timeout -k 5 30 env -i PATH="$PATH" HOME=/root '
        'HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE="$d" bash -c '
        f"'source {PF_TOPO} && topo_front_hostkey' </dev/null >/dev/null || exit 1; "
    ) if create else ""
    return (
        f"(set -o pipefail; d=/var/lib/hoss/.front-test-{hexid}; k=$d/front/hostkey; "
        "a=/etc/ssh/ssh_host_ed25519_key.pub; old=/var/lib/hoss/jumpbox; "
        'findmnt --mountpoint /var/lib/hoss >/dev/null && [ ! -e "$old" ] && [ ! -L "$old" ] || exit 1; '
        + init +
        'for p in "$d" "$d/front"; do [ -d "$p" ] && [ ! -L "$p" ] && '
        """[ "$(stat -c '%u:%g:%a' "$p")" = 0:0:700 ] || exit 1; done; """
        """[ -f "$k" ] && [ ! -L "$k" ] && [ "$(stat -c '%u:%g:%a:%h' "$k")" = 0:0:600:1 ] && """
        '[ -f "$a" ] && [ ! -L "$a" ] || exit 1; '
        # Strip comments in the guest. Never read key file contents into the serial stream.
        """pub() { awk 'NR != 1 || $1 != "ssh-ed25519" || NF < 2 {exit 1} """
        """{print $1, $2} END {if (NR != 1) exit 1}'; }; """
        """ssh-keygen -y -P '' -f "$k" | pub && pub < "$a") 2>/dev/null"""
    )


def read_front_pin(vm, hexid, *, create):
    rc, out = vm.run(front_pin_cmd(hexid, create=create), 45)
    lines = out.splitlines()
    if rc or len(lines) != 2:
        raise O.InstrumentationError("front or admin public identity unavailable")
    keys = []
    for line in lines:
        key = O.parse_pubkey_line(line)
        # Canonical OpenSSH Ed25519 wire encoding, including the 32-byte key length.
        if key != line or not re.fullmatch(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}", key):
            raise O.InstrumentationError("invalid public identity")
        keys.append(key)
    if keys[0] == keys[1]:
        raise O.InstrumentationError("front identity aliases host admin")
    return keys[0]


def verify_front_pin(lab, vm, hexid, expected):
    observed = read_front_pin(vm, hexid, create=False)
    lab.step("boot3: disposable front key matches the independent boot2 serial pin and differs from host admin",
             observed == expected)


def instance_identity(result):
    """Compare only full digests from successful, cleaned three-boot runs."""
    if (result.get("result") != "PASS" or result.get("guests_surviving_cleanup") != []
            or result.get("guests_started") != ["rehearsal-boot1", "rehearsal-boot2", "rehearsal-boot3"]
            or result.get("cleanup_errors") or result.get("teardown_failed")):
        raise O.InstrumentationError("installed run or cleanup incomplete")
    boots = result.get("k8s_identity_digests")
    if not isinstance(boots, list) or len(boots) != 3 or not isinstance(boots[0], dict) or not boots[0] == boots[1] == boots[2]:
        raise O.InstrumentationError("missing or unstable Kubernetes identity")
    fields = {k: boots[0].get(k + "_digest") for k in K8S_IDENTITY_KEYS}
    fields["front_pin"] = result.get("front_pin_sha256")
    if any(not isinstance(v, str) or not DIGEST_RX.fullmatch(v) for v in fields.values()):
        raise O.InstrumentationError("missing or malformed installed identity")
    return fields


def verify_instance_pair(first, second):
    a, b = instance_identity(first), instance_identity(second)
    for field in a:
        if a[field] == b[field]:
            raise O.InstrumentationError(f"shared installed identity: {field}")


def execute(lab, a):
    """The whole diagnostic; raises on the first failed requirement. Everything lives under lab.tmp (removed by Lab.finish)."""
    t_start = time.time()
    scratch = lab.tmp
    doc, res = resolve_inputs(a.cache)
    lab.step("four upstream inputs resolved offline: digests verified, signatures verified where pinned", True,
             inputs={n: {"sha256": res[n]["sha256"], "signature_verified": res[n]["signature_verified"]} for n in UPSTREAM})
    arc = os.path.join(scratch, "archive.tar")
    res["jumpbox-image"] = resolve_archive(a.archive, arc, a.sha256, a.producer)
    archive_row, = _build.artifact_rows(res, _build.JUMPBOX_ART_PATH)
    lab.step("archive matches --sha256 (private read-only copy)", True)
    trust, oem, live_ign = internal_payload(doc, res)
    lab.step("exact internal builder trust equals the generator trust; builder OEM is byte-identical to its live Ignition OEM", True,
             trust_sha256=hashlib.sha256(trust).hexdigest(), oem_sha256=hashlib.sha256(oem).hexdigest())
    iso_copy = os.path.join(scratch, "flatcar-live.iso")
    lab.step("live ISO copy matches the pinned digest", S.copy_hashed(res["flatcar-live-iso"]["path"], iso_copy) == S.ISO_SHA256)
    vmlinuz, cpio = extract_live(iso_copy, scratch)
    media = os.path.join(scratch, "media.iso")
    paths = build_media(res, media)
    lab.step("private media ISO HOSS-ISO holds exactly the four payload paths", True, paths=paths, sha256=O.sha256(media))
    seed = make_seed(lab)
    nonce, dser, mser = secrets.token_hex(8), "HOSSIRD" + secrets.token_hex(7)[:13], "HOSSIRM" + secrets.token_hex(7)[:13]
    installer_text = open(R.INSTALLER).read()
    script = R.guest_script(nonce, dser, mser, hashlib.sha256(seed["bytes"]).hexdigest(), installer_text)
    try:
        ign = R.build_ignition(script, trust, seed["bytes"], live_ign)
    except R.DriftError as e:
        raise Refused(f"live Ignition contract differs: {e}")
    expected_assets = expected_installed_assets(live_ign, trust)
    initrd = os.path.join(scratch, "initrd.img")
    with open(initrd, "wb") as f:
        f.write(open(cpio, "rb").read() + S.oem_cpio_gz(ign))
    disk = os.path.join(scratch, "rehearsal.raw")
    new_target_disk(disk)
    vars_fd = os.path.join(scratch, "rehearsal.vars.fd")
    shutil.copyfile(O.OVMF_VARS, vars_fd)
    lab.ev["rehearsal"] = {"runner_sha256": O.sha256(os.path.abspath(__file__)), "generator_sha256": O.sha256(R.__file__),
                           "installer_sha256": O.sha256(R.INSTALLER), "guest_script_sha256": hashlib.sha256(script.encode()).hexdigest(),
                           "archive_sha256": archive_row["sha256"], "archive_record": archive_row,
                           "trust_sha256": hashlib.sha256(trust).hexdigest(),
                           "oem_sha256": hashlib.sha256(oem).hexdigest(), "live_iso_sha256": S.ISO_SHA256, "media_sha256": O.sha256(media),
                           "disk_bytes": R.DISK_BYTES, "disk_serial": dser, "media_serial": mser, "network_live": "none",
                           "network_installed": "user,restrict=on (no forwards)"}
    log = os.path.join(scratch, "live.serial.log")
    argv = live_argv(vmlinuz, initrd, disk, media, log, dser, mser, kvm=lab.kvm, mem=LIVE_MEM_MIB)
    left = a.max_seconds - (time.time() - t_start)
    live = lab.ev["rehearsal"]["live"] = {"phase": "started"}
    try:
        timed_out, proc, gone = run_live(argv, log, max(60, min(LIVE_SECONDS, int(left) - 1800)), lab)
    except BaseException as e:      # evidence of an interrupted live phase: only the exception class, never its text
        live.update(phase="interrupted", exception=type(e).__name__, **live_evidence(log, nonce))
        raise
    serial = open(log, "rb").read().decode("utf-8", "replace")
    live.update(phase="finished", timed_out=timed_out, qemu_exit=proc.returncode, process_group_gone=gone, **live_evidence(log, nonce))
    if secret_in(serial, lab.secrets_):
        raise O.InstrumentationError("a secret appeared on the live serial console; evidence withheld")
    with open(os.path.join(lab.out, "live.serial.sanitized.log"), "w") as f:
        f.write(lab.redact(O.ANSI.sub(b"", serial.encode()).decode("utf-8", "replace")))
    ok, why = final_verdict(serial, nonce, timed_out, proc.returncode, gone)
    lab.step("live rehearsal: exact markers, exit 0, owned process group verified gone", ok, reason=why)
    register_adapter_seed_redaction(lab)            # before any installed-boot adapter command echoes the public blob
    for p in (initrd, media):                       # live inputs are removed before the disk-only boots
        os.unlink(p)
    seed["bytes"] = b""
    facts = []
    for i, name in enumerate(("rehearsal-boot1", "rehearsal-boot2")):
        vm, t_login = boot_disk_only(lab, name, disk, vars_fd, dser, seed["password"], a)
        tag = f"boot{i + 1}"
        lab.step(f"{tag}: disk-only UEFI boot, root console login", True, seconds_to_login=round(t_login, 1))
        O.check_state_mount(lab, vm, tag)
        diagnose_home(lab, vm, tag)
        O.verify_node(lab, vm, tag)
        jumpbox_archive_imported(lab, vm, tag, a.sha256)
        facts.append(installed_facts(lab, vm, tag, dser))
        no_activation(lab, vm, tag)
        check_installed_payload(lab, vm, tag, expected_assets)
        check_topology_seed(lab, vm, tag, "before")
        check_controller_preflight(lab, vm, tag)
        check_manager_timeout_probe(lab, vm, tag)
        check_manager_adapter_rehearsal(lab, vm, tag)
        check_topology_seed(lab, vm, tag, "after")
        if i == 0:
            rc, _ = vm.run("echo marker-$RANDOM > /var/lib/hoss/marker; cat /var/lib/hoss/marker > /var/lib/hoss/marker.ref; "
                           "/var/lib/hoss/bin/k3s kubectl create configmap hoss-marker --from-literal=a=b && sync", 120)
            lab.step(f"{tag}: persistent marker written", rc == 0)
        else:
            O.check_persistence(lab, vm, tag)
            check_home_a2(lab, vm, tag)                                    # boot2 only, once; boot1 is unchanged
            check_topology_seed(lab, vm, tag, "after A2")
            no_activation(lab, vm, f"{tag} after A2")
            persisted = persist_marker(lab, vm, tag)                       # boot2 only, once, after the A2 proof; digests stay in memory
            verify_service_view(lab, vm, tag, persisted, "after the marker write")
            front_id = secrets.token_hex(6)
            front_pin = read_front_pin(vm, front_id, create=True)
        O.check_no_failed_units(lab, vm, tag)
        O.check_no_secret_leaks(lab, vm, tag, seed)
        vm.send("reboot")                                                  # clean reboot of the same disk (boot1 -> boot2, boot2 -> boot3)
        vm.wait_exit(180)
        lab.save_log(vm)
    # boot3: the same disk, disk-only, no network. The persisted A2 home must return through the unit's own startup mount BEFORE anything else.
    vm, t_login = boot_disk_only(lab, "rehearsal-boot3", disk, vars_fd, dser, seed["password"], a)
    tag = "boot3"
    lab.step(f"{tag}: disk-only UEFI boot, root console login", True, seconds_to_login=round(t_login, 1))
    O.check_state_mount(lab, vm, tag)
    diagnose_home(lab, vm, tag, slot=True)
    verify_persisted_home(lab, vm, tag, persisted, "before any other check")
    O.verify_node(lab, vm, tag)
    b3_ids = jumpbox_archive_imported(lab, vm, tag, a.sha256)
    facts.append(installed_facts(lab, vm, tag, dser, baseline=False))
    no_activation(lab, vm, tag)
    check_topology_seed(lab, vm, tag, "after the reboot, with the seed intact, and after")
    verify_persisted_home(lab, vm, tag, persisted, "after the other checks: still the same home, no recreation")
    verify_service_view(lab, vm, tag, persisted, "after readiness and persistence checks")
    verify_front_pin(lab, vm, front_id, front_pin)
    lab.ev["front_pin_sha256"] = hashlib.sha256(front_pin.encode("ascii")).hexdigest()
    check_kubelet_slot_mount(lab, vm, tag, persisted, b3_ids[JB_TAG], b3_ids[BACKEND_RD])
    verify_persisted_home(lab, vm, tag, persisted, "after the kubelet read-only mount probe: unchanged home, no recreation")
    no_activation(lab, vm, f"{tag} after the kubelet mount probe")
    O.check_no_failed_units(lab, vm, tag)
    O.check_no_secret_leaks(lab, vm, tag, seed)
    check_seed_commit_stage(lab, vm, tag, b3_ids[JB_TAG], b3_ids[BACKEND_RD])  # boot3 only, once, LAST: it commits a second (disposable) slot
    no_activation(lab, vm, f"{tag} after the seed-commit stage")
    vm.kill()
    lab.save_log(vm)
    compare_boots(lab, facts[0], facts[1])
    compare_boots(lab, facts[1], facts[2])
    lab.ev["facts_redacted"] = [{k: hashlib.sha256(v.encode()).hexdigest()[:12] for k, v in x.items() if k not in K8S_IDENTITY_KEYS} for x in facts]
    lab.ev["k8s_identity_digests"] = [k8s_identity_digests(x) for x in facts]
    lab.ev["elapsed_seconds"] = round(time.time() - t_start, 1)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--cache", required=True, help="local hossfab artifact cache populated for the pinned 4757.2.6 example")
    p.add_argument("--archive", required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--producer", help="optional same-run CI attribution for evidence only")
    p.add_argument("--out", required=True, help="NEW evidence directory")
    p.add_argument("--max-seconds", type=int, default=DEFAULT_SECONDS)
    p.add_argument("--mem", type=int, default=8192)
    p.add_argument("--no-kvm", action="store_true", help="smoke only; far too slow for k3s Ready")
    a = p.parse_args(argv)
    errs = preflight(a)
    if errs:
        for e in errs:
            print("installed-runner: REFUSED:", e, file=sys.stderr)
        return 2
    lab = O.Lab(None, a.out, kvm=not a.no_kvm, disk_gib=60, mem=a.mem)
    lab_tmp = lab.tmp
    lab.ev.update({"schema": "hoss.installed-runner-evidence/v1", "qemu": O.sh("qemu-system-x86_64", "--version").splitlines()[0],
                   "host_kernel": os.uname().release, "max_seconds": a.max_seconds})
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, O._raise_interrupt)
    signal.alarm(a.max_seconds)

    def body():
        try:
            execute(lab, a)
        except Refused as e:
            raise AssertionError(f"refused: {e}")
    rc = O.guarded(lab, body)
    signal.alarm(0)
    if os.path.exists(lab_tmp):
        print("installed-runner: WARNING: scratch directory could not be removed", file=sys.stderr)
        rc = rc or 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
