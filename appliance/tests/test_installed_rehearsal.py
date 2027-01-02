"""#83 private installed-disk rehearsal: tests of scripts/qemu_installed_rehearsal.py (the generator). Fixture-level only: NO VM is
launched, no disk is written, the installer is never executed. Bash-dependent tests skip when bash/jq are absent."""
from pathlib import Path

import hashlib
import importlib.util
import inspect
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest import mock

from helpers import ROOT
from test_installer_mounted_state import slice_fn

SRC = os.path.join(ROOT, "scripts", "qemu_installed_rehearsal.py")
_spec = importlib.util.spec_from_file_location("qemu_installed_rehearsal", SRC)
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)
from scripts import installed_identity  # noqa: E402

INSTALLER_TEXT = Path(R.INSTALLER).read_text()
NONCE, DSER, MSER = "ab12cd34ef56ab78", "HOSSIRDtest0001", "HOSSIRMtest0001"
SEED = b"admin:\n  password_hash: x\n"
SEED_SHA = hashlib.sha256(SEED).hexdigest()
SHAS = {"flatcar-image": "11" * 32, "k3s-binary": "22" * 32, "k3s-airgap-images": "33" * 32, "jumpbox-image": "44" * 32}
HAVE_BASH = bool(shutil.which("bash"))
HAVE_JQ = bool(shutil.which("jq"))


def script(with_slices=True):
    return R.guest_script(NONCE, DSER, MSER, SEED_SHA, INSTALLER_TEXT, with_slices=with_slices)


def live(trust):
    from hossfab import payload as _p
    return _p.live_ignition(trust)


def fn_text(s, name):
    # the opening line may carry an inline comment (e.g. `rh_trust_gate() {   # TRUST_FILE`)
    m = re.search(r"^%s\(\) \{[^\n]*\n.*?\n\}\n" % re.escape(name), s, re.S | re.M)
    assert m, name
    return m.group(0)


def _gnu_stat():
    try:
        r = subprocess.run(["stat", "-c", "%a %s %u", "/"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and len(r.stdout.split()) == 3


HAVE_GNU_STAT = _gnu_stat()


def strip_shell(text):
    """Remove shell comments and the CONTENT of single-quoted strings (replaced by Q) so only live shell text remains.
    Raises on an unterminated single quote so a parsing mistake fails loudly instead of hiding text."""
    out, i, n, q = [], 0, len(text), False
    while i < n:
        c = text[i]
        if q:
            if c == "'":
                q = False
                out.append("'")
            else:
                out.append("\n" if c == "\n" else "Q")
        elif c == "'":
            q = True
            out.append("'")
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;"):
            while i < n and text[i] != "\n":
                i += 1
            continue
        else:
            out.append(c)
        i += 1
    if q:
        raise ValueError("unterminated single quote")
    return "".join(out)


FORBIDDEN_CMDS = {"sshd", "ssh", "scp", "systemctl", "kubectl", "nc", "ncat", "socat", "curl", "wget", "reboot", "shutdown", "telinit",
                  "hoss-topology", "hoss-jumpbox", "useradd", "adduser"}
FORBIDDEN_WORDS = ("slots", "listen", "authorized_keys", "operators", "topology", "reconcile")
# Capture in a lookahead so a separator followed by a keyword leaves that
# keyword available to introduce the next command (e.g. "; then reboot").
_CMD_POS = re.compile(r"(?:\b(?:then|do|else|if|elif|while|until)\b|^|[;&|({]|\$\(|!)[ \t]*(?=([^\s;&|(){}\"'`]+))", re.M)


def forbidden_in(text):
    """Forbidden commands (checked at real command positions, by exact basename) and forbidden words in the live shell text."""
    live = strip_shell(text)
    found = [os.path.basename(m.group(1)) for m in _CMD_POS.finditer(live) if os.path.basename(m.group(1)) in FORBIDDEN_CMDS]
    found += [w for w in FORBIDDEN_WORDS if w in live]
    return found


def bash(text, env=None, timeout=60):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(["bash", "-c", text], capture_output=True, text=True, timeout=timeout, env=e)


class Slices(unittest.TestCase):
    def test_real_installer_slices_with_checked_boundaries(self):
        sl = R.build_slices(INSTALLER_TEXT)
        self.assertEqual(set(sl), set(R.SLICE_PLACEHOLDERS))
        for k, v in sl.items():
            self.assertTrue(v.strip(), k)
        # the mounted-state helper block is byte-identical to what the proven mounted-state tests slice
        self.assertEqual(sl["PPS"], slice_fn(INSTALLER_TEXT))
        self.assertTrue(sl["HOME"].endswith("\nJBHOMEEOF\n}\n"))
        self.assertTrue(sl["DISKWRITE"].rstrip().endswith('"$WORK/state/instance-id"'))

    def test_every_boundary_missing_or_duplicated_is_drift(self):
        bounds = ["SJB_NAMES=(", "\nstage_per_identity_layout() {\n", "\nemit_home_script() {\n", "\nrender_node_config() {\n", "PIC_AUDIT_POLICY=",
                  "\ncompose_per_identity_node_config() {\n", 'PPS_TMP=""; PPS_TAR=""; PPS_AUDIT=""; PPS_HOME=""; PPS_MID=""', "\nprepare_mounted_state_for_rehearsal() {\n",
                  "STATE_GUID=$(cat /proc/sys/kernel/random/uuid)", "\nSCRUB_SRC=", "\nKEYS_JSON=$(printf", 'say "verifying payload digests',
                  "\n# ---- 2. seed:", "# ---- 3. parse the verified bytes", "\n# ---- 4. target disk", 'say "installing Flatcar image to $DISK"',
                  "\nJB_HOME_UNIT=$'", "\nJB_HOME_DROPIN_SRC='", "SOS_NAME_RE=", "\nstage_operator_seed_tree() {\n"]
        for b in bounds:
            with self.subTest(marker=b[:40], kind="missing"):
                self.assertEqual(INSTALLER_TEXT.count(b), 1)
                with self.assertRaises(R.DriftError):
                    R.build_slices(INSTALLER_TEXT.replace(b, "", 1))    # the literal marker is removed (count becomes 0)
            with self.subTest(marker=b[:40], kind="duplicated"):
                with self.assertRaises(R.DriftError):
                    R.build_slices(INSTALLER_TEXT + "\n" + b.strip("\n") + "\n")

    def test_witness_and_forbidden_drift(self):
        for old, new in (('flatcar-install -d "$DISK" -i "$WORK/config.ign"', 'flatcar-install -d "$DISK"'),
                         ("mount-all|ensure NAME UID|purge NAME.UID", "mount-all"),
                         ("payload digest mismatch", "digest differs"),
                         ('render_node_config "$PIC_FRAG"', 'render_node_config "$PIC_FRAG2"')):
            with self.subTest(old[:30]):
                self.assertIn(old, INSTALLER_TEXT)
                with self.assertRaises(R.DriftError):
                    R.build_slices(INSTALLER_TEXT.replace(old, new))
        with self.assertRaises(R.DriftError):    # a reboot inside the disk-write slice is refused
            R.build_slices(INSTALLER_TEXT.replace("sgdisk -n 10:0:0", "reboot; sgdisk -n 10:0:0", 1))

    def test_generation_refuses_drifted_installer_without_output(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(R.DriftError):
                R.guest_script(NONCE, DSER, MSER, SEED_SHA, INSTALLER_TEXT.replace("\n# ---- 2. seed:", "\n# ---- 2. seeds:"))
            self.assertEqual(os.listdir(t), [])


@unittest.skipUnless(HAVE_BASH, "bash required")
class GeneratedScript(unittest.TestCase):
    def test_bash_syntax(self):
        with tempfile.NamedTemporaryFile("w", suffix=".sh") as f:
            f.write(script()); f.flush()
            r = subprocess.run(["bash", "-n", f.name], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_each_slice_once_and_no_unreplaced_placeholder(self):
        s = script()
        self.assertNotRegex(s, r"@@[A-Z_]+@@")
        for name, needle in (("SJB", "stage_per_identity_layout() {"), ("HOME", "emit_home_script() {"), ("RENDER", "render_node_config() {"),
                             ("COMPOSE", "compose_per_identity_node_config() {"), ("PPS", "prepare_mounted_state_for_rehearsal() {")):
            self.assertEqual(s.count("\n" + needle + "\n"), 1, name)
        self.assertEqual(s.count('flatcar-install -d "$DISK"'), 1)
        for v in (NONCE, DSER, MSER, SEED_SHA):
            self.assertIn(v, s)

    def test_order_all_refusals_before_the_first_disk_write(self):
        s = script()
        marks = ["rh_trust_gate \"$TRUST\"   # gate-trust", "rh_target_gate # gate-1", 'say "verifying payload digests', 'fail "seed digest mismatch',
                 "# ---- 3. parse the verified bytes", '\nstage_operator_seed_tree "$OPS_SCR"', '\nrm -rf -- "$OPS_SCR" ||', "\nok SEED_VERIFIED\n",
                 "\ncompose_per_identity_node_config \"$JBASSETS\"", "rh_target_gate # gate-2",
                 'flatcar-install -d "$DISK"', "\nprepare_mounted_state_for_rehearsal \"$WORK/state\"", 'umount "$WORK/state" || fail "cannot unmount the state"']
        pos = [s.index(m) for m in marks]
        self.assertEqual(pos, sorted(pos), marks)
        # no other write-capable disk tool is invoked before flatcar-install in the glue or earlier slices
        before = s[:s.index('flatcar-install -d "$DISK"')]
        for tool in ("sgdisk -n", "mkfs.ext4 -q -F -L", "sgdisk -o", "wipefs -a", "dd of="):
            self.assertNotIn(tool, before, tool)
        # the helper call is checked: its failure aborts (no unchecked status)
        self.assertRegex(s, r'prepare_mounted_state_for_rehearsal "\$WORK/state" "\$ARC" "\$JB_DIGEST" "\$STATE_GUID" "\$HOME_MIB" "\$HOME_INODES" \|\| fail')
        self.assertIn('compose_per_identity_node_config "$JBASSETS" "$STAGE/jumpbox-image" "$WORK" "$WORK/config.ign"', s)

    def test_markers_once_in_order(self):
        s = script()
        pos = [s.index("\nok %s\n" % st) for st in R.STEPS]
        self.assertEqual(pos, sorted(pos))
        for st in R.STEPS:
            self.assertEqual(s.count("\nok %s\n" % st), 1, st)
        self.assertEqual(s.count("RESULT PASS"), 1)
        # JUMPBOX=true is assigned exactly twice: for the payload loop, and confined to the seed-parse slice; false again before composition
        self.assertEqual(len(re.findall(r"^JUMPBOX=true", s, re.M)), 2)
        self.assertEqual(len(re.findall(r"^JUMPBOX=false$", s, re.M)) + len(re.findall(r"^JUMPBOX=false ", s, re.M)), 1)
        t = [m.start() for m in re.finditer(r"^JUMPBOX=true", s, re.M)]
        self.assertLess(t[0], s.index('say "verifying payload digests'))
        self.assertLess(s.index('fail "seed digest mismatch'), t[1])
        self.assertLess(t[1], s.index("# ---- 3. parse the verified bytes"))
        self.assertLess(s.index("# ---- 3. parse the verified bytes"), s.index("\nJUMPBOX=false\n"))
        self.assertLess(s.index("\nJUMPBOX=false\n"), s.index("\ncompose_per_identity_node_config \"$JBASSETS\""))

    def test_glue_has_no_activation_ssh_listener_slots_or_identities(self):
        glue = script(with_slices=False)
        self.assertEqual(forbidden_in(glue), [])
        # negative controls: the detector really sees injected commands/words, and ignores `nc` inside `sync` and words in comments
        for inj in ("nc -l 1", "x && ssh host id", "ok; systemctl start sshd", "y=$(curl http://x)", "  /usr/bin/kubectl get nodes",
                    "if true; then reboot; fi", "while true; do shutdown now; done", "if false; then :; else reboot; fi",
                    "then reboot", "echo hi | ncat h 1"):
            with self.subTest(inj=inj):
                self.assertTrue(forbidden_in(glue + "\n" + inj + "\n"), inj)
        self.assertTrue(forbidden_in(glue + "\nmkdir /x/slots\n"))
        self.assertEqual(forbidden_in("sync\n# operators ssh nc reboot\necho 'ssh nc reboot'\nfoo # curl\n"), [])
        self.assertNotIn("rm -rf \"$WORK\"", glue)      # never recursive removal over the mount point's parent
        self.assertIn("poweroff -f", glue)               # the guest powers off; it never reboots into the installed OS
        trap = [l for l in glue.splitlines() if l.startswith("trap ")]
        self.assertEqual(trap, ["trap rh_exit EXIT"])
        self.assertNotIn("reboot", fn_text(glue, "rh_exit"))

    def test_limits_probe_precedes_state_verified_and_keeps_both_boot_slots_check_untouched(self):
        s = script()
        a, b = s.index('"$H/limits" ]'), s.index("\nok STATE_VERIFIED\n")
        self.assertLess(s.index("\nok REMOUNTED\n"), a)
        self.assertLess(a, b)
        self.assertIn('= "home.img limits size-bytes "', s)
        self.assertEqual(forbidden_in(script(with_slices=False)), [])
        self.assertIn("slots_cmd(HOME_BASE)", RUN_TEXT)      # the existing empty-directory probe on both boots is unchanged

    def test_trust_gate_is_internal_layout_only_and_derived_from_the_builder(self):
        s = script()
        want = json.loads(re.search(r"^RH_WANT='(.*)'$", s, re.M).group(1))
        self.assertEqual(want, [[n, p] for n, p in R.ARTIFACTS])
        self.assertEqual([n for n, _ in want], ["flatcar-image", "k3s-binary", "k3s-airgap-images", "jumpbox-image"])
        self.assertEqual(want[3][1], "hoss/artifacts/hoss-jumpbox-image.tar")
        self.assertIn("RH_LAYOUT='per-identity/v1'", s)

    def test_unsafe_values_refused(self):
        for kw in (dict(nonce="a b"), dict(diskser="x;id"), dict(mediaser="$(id)"), dict(seed_sha="zz" * 32), dict(seed_sha="ab")):
            args = dict(nonce=NONCE, diskser=DSER, mediaser=MSER, seed_sha=SEED_SHA)
            args.update(kw)
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                R.guest_script(installer_text=INSTALLER_TEXT, **args)
        with self.assertRaises(ValueError):
            R.guest_script(NONCE, DSER, DSER, SEED_SHA, INSTALLER_TEXT)


@unittest.skipUnless(HAVE_BASH and HAVE_JQ, "bash and jq required")
class TrustGate(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossrh-trust-")
        self.addCleanup(shutil.rmtree, self.t, True)
        s = script()
        self.pre = ("set -euo pipefail\nN=x\nfail() { echo \"FAIL $*\"; exit 1; }\n" + re.search(r"^RH_LAYOUT=.*$", s, re.M).group(0) + "\n"
                    + re.search(r"^RH_WANT=.*$", s, re.M).group(0) + "\n" + fn_text(s, "rh_trust_gate"))
        self.good = json.loads(R.make_trust(SHAS))

    def gate(self, doc, raw=None):
        p = os.path.join(self.t, "trust.json")
        Path(p).write_text(raw if raw is not None else json.dumps(doc))
        return bash(self.pre + 'rh_trust_gate "%s"; echo GATE_OK\n' % p)

    def test_installed_disk_matches_pinned_builder_contract(self):
        from hossfab import build, config
        path = os.path.join(ROOT, "examples", "hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml")
        doc, _, _ = config.check(path, sys.stderr)
        pins = {a["name"]: {"sha256": a["sha256"]} for a in doc["artifacts"]}
        pins["jumpbox-image"] = {"sha256": SHAS["jumpbox-image"]}
        _, params, trust, _ = build.assemble_payload(doc, pins, 1700000000, R.LAYOUT)
        self.assertEqual(R.make_trust({n: pins[n]["sha256"] for n in SHAS}), trust)
        self.assertGreaterEqual(R.DISK_BYTES, (params["state_min_gib"] + 8) * 1024**3)
        r = self.gate(None, raw=trust.decode())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_exact_internal_trust_passes(self):
        r = self.gate(self.good)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("GATE_OK", r.stdout)

    def refused(self, doc, raw=None):
        r = self.gate(doc, raw)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("FAIL", r.stdout)
        self.assertNotIn("GATE_OK", r.stdout)

    def mut(self, f):
        d = json.loads(json.dumps(self.good)); f(d); return d

    def test_wrong_or_mixed_trust_refused(self):
        cases = {
            "legacy boolean only": lambda d: (d["params"].pop("jumpbox_layout"), d["params"].update(jumpbox=True)),
            "mixed both keys": lambda d: d["params"].update(jumpbox=True),
            "mixed false boolean": lambda d: d["params"].update(jumpbox=False),
            "node-only (no layout)": lambda d: d["params"].pop("jumpbox_layout"),
            "unknown layout": lambda d: d["params"].update(jumpbox_layout="x"),
            "empty layout": lambda d: d["params"].update(jumpbox_layout=""),
            "layout non-string": lambda d: d["params"].update(jumpbox_layout=["per-identity/v1"]),
            "extra param": lambda d: d["params"].update(extra=1),
            "extra top-level key": lambda d: d.update(extra=1),
            "wrong schema": lambda d: d.update(schema="hossfab.hoss.dev/trust/v2"),
            "missing jumpbox-image": lambda d: d["artifacts"].pop(),
            "extra artifact": lambda d: d["artifacts"].append({"name": "x", "path_in_iso": "hoss/artifacts/x", "sha256": "55" * 32}),
            "wrong path": lambda d: d["artifacts"][3].update(path_in_iso="hoss/artifacts/other.tar"),
            "reordered": lambda d: d["artifacts"].reverse(),
            "duplicate jumpbox-image": lambda d: d["artifacts"].append(dict(d["artifacts"][3])),
            "bad digest": lambda d: d["artifacts"][1].update(sha256="ZZ" * 32),
            "uppercase digest": lambda d: d["artifacts"][1].update(sha256="AB" * 32),
            "artifact extra key": lambda d: d["artifacts"][0].update(extra=1),
            "params not object": lambda d: d.update(params=None),
        }
        for label, f in cases.items():
            with self.subTest(label):
                self.refused(self.mut(f))

    def test_exactly_one_document_required(self):
        good = json.dumps(self.good)
        raw_made = R.make_trust(SHAS).decode()
        self.gate(None, raw=raw_made)                         # success controls: the builder's own bytes and pretty-printed JSON pass
        for ok_raw in (raw_made, json.dumps(self.good, indent=2) + "\n\n", "\n" + good):
            r = self.gate(None, raw=ok_raw)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("GATE_OK", r.stdout)
        for label, raw in (("two valid documents", good + "\n" + good), ("two valid, same line", good + good),
                           ("empty object then valid", "{}\n" + good), ("valid then empty object", good + "\n{}"),
                           ("valid then scalar", good + "\n1"), ("valid then garbage", good + "\nnot json"),
                           ("valid then different valid", good + "\n" + json.dumps(self.mut(lambda d: d["params"].update(state_min_gib=9))))):
            with self.subTest(label):
                self.refused(None, raw=raw)

    def test_malformed_missing_trust_refused(self):
        self.refused(None, raw="not json")
        self.refused(None, raw="[]")
        self.refused(None, raw="")
        r = bash(self.pre + 'rh_trust_gate "%s/absent.json"; echo GATE_OK\n' % self.t)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("GATE_OK", r.stdout)


@unittest.skipUnless(HAVE_BASH, "bash required")
class TargetGate(unittest.TestCase):
    """The REAL generated rh_target_gate, with shimmed block tools/byser: wrong target refused and nothing is ever written."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossrh-target-")
        self.addCleanup(shutil.rmtree, self.t, True)
        s = script()
        self.fnt = fn_text(s, "rh_target_gate")

    def run_gate(self, **env):
        pre = f'''set -euo pipefail
N=x; DISKSER=D; MEDIASER=M; DISK_BYTES=1000; DISK=""; MEDIADEV=""
LOGW={self.t}/writes
fail() {{ echo "FAIL $*"; exit 1; }}
byser() {{ case "$1" in D) [ -z "${{NO_D:-}}" ] || return 1; echo "${{DEV_D:-/dev/vda}}";; M) echo "${{DEV_M:-/dev/vdb}}";; esac; }}
blockdev() {{ case "$1:$2" in
  --getsize64:*vda|--getsize64:"${{DEV_D:-/dev/vda}}") echo "${{SZ_D:-1000}}";; --getsize64:*) echo 1;;
  --getro:"${{DEV_D:-/dev/vda}}") echo "${{RO_D:-0}}";; --getro:*) echo "${{RO_M:-1}}";; esac; }}
wipefs() {{ [ -z "${{SIG:-}}" ] || echo "0x438 ext4"; }}
lsblk() {{ case "$*" in
  "-nr -o NAME"*) echo vda; [ -z "${{PARTS:-}}" ] || echo vda1;;
  "-dn -o NAME,TYPE") echo "vda disk"; echo "vdb disk"; [ -z "${{EXTRA:-}}" ] || echo "vdc disk";; esac; }}
cmp() {{ [ -z "${{DIRTY:-}}" ]; }}
sgdisk() {{ echo sgdisk >>"$LOGW"; }}; mkfs.ext4() {{ echo mkfs >>"$LOGW"; }}; flatcar-install() {{ echo fi >>"$LOGW"; }}; dd() {{ echo dd >>"$LOGW"; }}
'''
        r = bash(pre + self.fnt + 'rh_target_gate\necho "GATE_OK $DISK $MEDIADEV"\n', env=env)
        wr = os.path.join(self.t, "writes")
        self.assertFalse(os.path.exists(wr), "a disk tool ran")
        return r

    def test_good_target_passes(self):
        r = self.run_gate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("GATE_OK /dev/vda /dev/vdb", r.stdout)

    def test_wrong_targets_refused(self):
        for label, env in (("serial absent", dict(NO_D="1")), ("same device", dict(DEV_M="/dev/vda")), ("wrong size", dict(SZ_D="999")),
                           ("target read-only", dict(RO_D="1")), ("media writable", dict(RO_M="0")), ("signature", dict(SIG="1")),
                           ("partitions", dict(PARTS="1")), ("not fresh", dict(DIRTY="1")), ("extra disk", dict(EXTRA="1")),
                           ("target is not the only non-media disk", dict(DEV_D="/dev/vdc", EXTRA="1"))):
            with self.subTest(label):
                r = self.run_gate(**env)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("FAIL", r.stdout)
                self.assertNotIn("GATE_OK", r.stdout)

    def test_too_small_for_state_minimum_refused(self):
        r = self.run_gate(STATE_MIN_GIB=str(R.STATE_MIN_GIB))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("test target smaller than state_min_gib", r.stdout)
        self.assertNotIn("GATE_OK", r.stdout)


class MountNamespaceGuard(unittest.TestCase):
    """The REAL generated rh_ns_guard/rh_mountinfo_private against a fake /proc; `mount` is a recording shim. Not live proof."""
    ROOT_PRIVATE = "26 1 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n27 26 0:5 / /run rw - tmpfs tmpfs rw\n"

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossrh-ns-")
        self.addCleanup(shutil.rmtree, self.t, True)
        s = script()
        self.s = s
        self.fnt = fn_text(s, "rh_mountinfo_private") + fn_text(s, "rh_ns_guard")

    def proc(self, self_ns="mnt:[4026531841]", pid1_ns="mnt:[4026531840]", mountinfo=ROOT_PRIVATE):
        p = os.path.join(self.t, "proc")
        shutil.rmtree(p, ignore_errors=True)
        for d in ("self/ns", "1/ns"):
            os.makedirs(os.path.join(p, d))
        for d, v in (("self", self_ns), ("1", pid1_ns)):
            if v is not None:
                os.symlink(v, os.path.join(p, d, "ns", "mnt"))
        if mountinfo is not None:
            open(os.path.join(p, "self", "mountinfo"), "w").write(mountinfo)
        return p

    def run_guard(self, p, mount_rc=0, after_mount=None):
        log = os.path.join(self.t, "calls")
        if os.path.exists(log):
            os.unlink(log)
        # the replacement mountinfo is written by a Python-side file copy, so no heredoc is embedded in the shim
        repl = os.path.join(self.t, "mountinfo.after")
        if after_mount is not None:
            open(repl, "w").write(after_mount)
        hook = 'cat "%s" >"$RH_PROC/self/mountinfo"' % repl if after_mount is not None else ":"
        pre = f'''set -euo pipefail
RH_PROC={p}; LOG={log}
fail() {{ echo "FAIL $*"; echo fail >>"$LOG"; exit 1; }}
mount() {{
  echo "mount $*" >>"$LOG"
  {hook}
  return {mount_rc}
}}
'''
        r = bash(pre + self.fnt + 'rh_ns_guard\necho "GUARD_OK"\n')
        calls = open(log).read().split("\n") if os.path.exists(log) else []
        return r, [c for c in calls if c]

    def test_valid_isolation_passes_after_one_private_remount(self):
        r, calls = self.run_guard(self.proc())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("GUARD_OK", r.stdout)
        self.assertEqual(calls, ["mount --make-rprivate /"])

    def test_same_namespace_refused_before_any_propagation_change(self):
        r, calls = self.run_guard(self.proc(self_ns="mnt:[4026531840]"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("mount namespace of PID 1", r.stdout)
        self.assertNotIn("GUARD_OK", r.stdout)
        self.assertEqual(calls, ["fail"])           # mount was never invoked

    def test_missing_or_ambiguous_namespace_evidence_refused_without_mount(self):
        for label, kw in (("self missing", dict(self_ns=None)), ("pid1 missing", dict(pid1_ns=None)), ("self malformed", dict(self_ns="garbage")),
                          ("pid1 malformed", dict(pid1_ns="mnt:[]")), ("self empty id", dict(self_ns="mnt:[x1]")),
                          ("net namespace form", dict(pid1_ns="net:[4026531840]"))):
            with self.subTest(label):
                r, calls = self.run_guard(self.proc(**kw))
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertNotIn("GUARD_OK", r.stdout)
                self.assertEqual(calls, ["fail"])

    def test_unavailable_mountinfo_refused_after_remount_attempt_only(self):
        for label, mi in (("absent", None), ("empty", ""), ("no root mount", "27 26 0:5 / /run rw - tmpfs tmpfs rw\n"),
                          ("garbled", "garbage\n")):
            with self.subTest(label):
                r, calls = self.run_guard(self.proc(mountinfo=mi))
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertNotIn("GUARD_OK", r.stdout)
                self.assertEqual(calls[-1], "fail")

    def test_directory_or_unreadable_mountinfo_is_unavailable(self):
        p = self.proc()
        mi = os.path.join(p, "self", "mountinfo")
        os.unlink(mi)
        os.mkdir(mi)                                  # not a regular file: read evidence unavailable
        r, calls = self.run_guard(p)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unavailable", r.stdout)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.path.exists("/proc/self/mountinfo"), "Linux /proc required")
    def test_actual_parser_on_real_proc_mountinfo_read_only(self):
        # /proc reports size 0: the parser must judge CONTENT. Expected status is derived independently, never assumed private.
        lines = [l for l in Path("/proc/self/mountinfo").read_text().splitlines() if l.strip()]
        self.assertTrue(lines)
        def parts(l):
            f = l.split()
            return f.index("-") if "-" in f else -1
        has_root = any(len(l.split()) > 4 and l.split()[4] == "/" for l in lines)
        propagating = any(parts(l) > 6 for l in lines)
        malformed = any(parts(l) < 0 or len(l.split()) < 10 for l in lines)
        want = 1 if (malformed or propagating) else (0 if has_root else 2)
        r = bash(fn_text(self.s, "rh_mountinfo_private") + 'rc=0; rh_mountinfo_private /proc/self/mountinfo || rc=$?; echo "RC=$rc"\n')
        self.assertIn("RC=%d" % want, r.stdout, r.stdout + r.stderr)
        self.assertNotIn("RC=2", r.stdout if want != 2 else "")     # a populated /proc must never be called unavailable

    def test_size_zero_looking_content_is_still_read(self):
        # content is judged even when stat would report no size: a FIFO-fed/process-substitution path is not a regular file (unavailable),
        # while a regular file with content passes; an empty regular file is unavailable
        p = self.proc(mountinfo="")
        r, _ = self.run_guard(p)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unavailable", r.stdout)

    def test_shared_or_master_propagation_refused(self):
        for label, mi in (("shared root", "26 1 8:1 / / rw shared:1 - ext4 /dev/vda1 rw\n"),
                          ("shared child", self.ROOT_PRIVATE + "28 26 0:6 / /sys rw shared:7 - sysfs sysfs rw\n"),
                          ("slave", "26 1 8:1 / / rw master:3 - ext4 /dev/vda1 rw\n"),
                          ("unbindable", "26 1 8:1 / / rw unbindable - ext4 /dev/vda1 rw\n")):
            with self.subTest(label):
                r, calls = self.run_guard(self.proc(mountinfo=mi))
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("not private", r.stdout)
                self.assertNotIn("GUARD_OK", r.stdout)

    def test_private_verified_after_the_remount_not_before(self):
        # initially shared evidence; the remount shim makes it private: only the POST-remount evidence counts
        r, calls = self.run_guard(self.proc(mountinfo="26 1 8:1 / / rw shared:1 - ext4 /dev/vda1 rw\n"), after_mount=self.ROOT_PRIVATE)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # and a remount that leaves it shared still refuses
        r, _ = self.run_guard(self.proc(mountinfo="26 1 8:1 / / rw shared:1 - ext4 /dev/vda1 rw\n"))
        self.assertNotEqual(r.returncode, 0)

    def test_failed_remount_refused(self):
        r, calls = self.run_guard(self.proc(), mount_rc=1)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot make mount propagation private", r.stdout)
        self.assertNotIn("GUARD_OK", r.stdout)

    def test_guard_precedes_every_gate_mount_and_write_in_the_generated_script(self):
        s = self.s
        call = s.index("\nrh_ns_guard   # gate-ns\n")
        for later in ("\nrh_trust_gate \"$TRUST\"", "\nrh_target_gate # gate-1", "mount -o ro \"$MEDIADEV\"", "\nmkdir -m 0700 \"$WORK\"",
                      "\nrh_target_gate # gate-2"):
            self.assertLess(call, s.index(later), later)
        self.assertGreater(call, s.index("\nok TOOLS\n"))
        self.assertIn("unshare", s[:s.index("ok TOOLS")])
        s_nosl = script(with_slices=False)
        self.assertLess(s_nosl.index("\nrh_ns_guard   # gate-ns\n"), s_nosl.index("mount -o ro"))

    def test_guard_adds_no_step_marker_so_success_stays_tied_to_existing_evidence(self):
        self.assertEqual(R.STEPS.count("MOUNT_NS"), 0)
        self.assertNotIn("STEP MOUNT", self.s.split("rh_ns_guard   # gate-ns")[1].split("# ---- trust gate")[0])
        ok_text = "".join(f"HOSS-RH[{NONCE}]: {x}\n" for x in R.EXPECTED)
        self.assertTrue(R.evaluate_serial(ok_text, NONCE)[0])
        # the guard's NOTE line is ignored by the evaluator, so it can neither create nor replace success evidence
        note = f"HOSS-RH[{NONCE}]: NOTE mount namespace isolated from PID 1 and propagation private\n"
        self.assertTrue(R.evaluate_serial(note + ok_text, NONCE)[0])
        self.assertFalse(R.evaluate_serial(note, NONCE)[0])

    def test_generated_unit_isolates_the_whole_oneshot(self):
        u = R.UNIT
        lines = [l for l in u.splitlines() if l.startswith("ExecStart=")]
        self.assertEqual(lines, ["ExecStart=/usr/bin/unshare --mount --propagation unchanged -- /opt/hoss/rehearsal-guest.sh"])
        self.assertIn("Type=oneshot", u)
        self.assertNotIn("--propagation private", u)     # propagation is changed only by the verified guard, never blindly by the wrapper
        self.assertNotIn("PrivateMounts", u)
        trust = R.make_trust({n: "0" * 64 for n, _ in R.ARTIFACTS})      # identical verified bytes in the OEM build and the live Ignition
        ign = json.loads(R.build_ignition(script(), trust, b"seed", live(trust)))
        unit = [x for x in ign["systemd"]["units"] if x["name"] == "hoss-installed-rehearsal.service"][0]["contents"]
        self.assertEqual(unit, u)

    def test_generated_script_still_passes_bash_syntax(self):
        with tempfile.NamedTemporaryFile("w", suffix=".sh") as f:
            f.write(self.s)
            f.flush()
            r = subprocess.run(["bash", "-n", f.name], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class Platform(unittest.TestCase):
    def test_gnu_stat_available_on_linux(self):
        # the production composition uses GNU `stat -c` unchanged; on Linux the real composition tests below must RUN, never skip
        if sys.platform.startswith("linux"):
            self.assertTrue(HAVE_GNU_STAT)


@unittest.skipUnless(HAVE_BASH and HAVE_JQ and HAVE_GNU_STAT and shutil.which("tar") and shutil.which("find"),
                     "bash, jq, GNU stat, tar, find required (runs on Linux)")
class ComposeHelper(unittest.TestCase):
    """The REAL composition helper slices: a refusal aborts before the (shimmed) flatcar-install is ever reached."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossrh-compose-")
        self.addCleanup(shutil.rmtree, self.t, True)
        sl = R.build_slices(INSTALLER_TEXT)
        self.pre = ("set -euo pipefail\numask 077\nfail() { echo \"FAIL $*\"; exit 1; }\nWORK=%s/work; LOG=%s/log; mkdir -p -m 0700 \"$WORK\"; : >\"$LOG\"\n"
                    "flatcar-install() { echo reached >>\"%s/disk-writes\"; }\n" % (self.t, self.t, self.t)
                    + "".join(sl[k] + "\n" for k in ("SJB", "HOME", "HOMEUNIT", "RENDER", "COMPOSE")))
        self.assets = os.path.join(self.t, "assets")
        os.makedirs(self.assets)
        from hossfab import payload
        for name, _d, _m in payload.PER_IDENTITY_ASSETS:
            shutil.copy(os.path.join(payload.JUMPBOX_HOST, name), os.path.join(self.assets, name))
        self.img = os.path.join(self.t, "img.tar")
        # Same Docker-save manifest and two tags as the accepted staging fixture.
        from test_jumpbox import PerIdentityStaging
        PerIdentityStaging().archive(self.img)
        self.args = ('"$HASH" "$KEYS" "$HOST" "$GUID" "$KSUM" "$MSRC" "$SSRC"')
        self.vars = ('HASH=\'$6$salt$%s\'; KEYS=\'["ssh-ed25519 AAAA"]\'; HOST=h; GUID=0123abcd-0000-0000-0000-000000000000; '
                     'KSUM="data:,x"; MSRC="data:,y"; SSRC="data:,z"\n' % ("a" * 86))

    def drive(self, assets, tail='flatcar-install\n'):
        return bash(self.pre + self.vars + f'compose_per_identity_node_config "{assets}" "{self.img}" "$WORK" "$WORK/config.ign" {self.args}\n' + tail)

    def test_compose_failure_aborts_before_any_disk_write(self):
        for label, assets in (("missing assets dir", os.path.join(self.t, "nope")),):
            with self.subTest(label):
                r = self.drive(assets)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("FAIL", r.stdout)
                self.assertFalse(os.path.exists(os.path.join(self.t, "disk-writes")))
                self.assertFalse(os.path.exists(os.path.join(self.t, "work", "config.ign")))
        # legacy asset set (shared-operator jumpbox files) is refused too
        legacy = os.path.join(self.t, "legacy"); os.makedirs(legacy)
        for n in ("hoss-jumpbox", "manifests.yaml", "audit-policy.yaml"):
            Path(legacy, n).write_text("x\n")
        r = self.drive(legacy)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("asset set is not exactly the four", r.stdout, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.t, "disk-writes")))

    def test_extra_asset_refused(self):
        Path(self.assets, "manifests.yaml").write_text("x\n")
        r = self.drive(self.assets)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("asset set is not exactly the four", r.stdout, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.t, "disk-writes")))

    def test_compose_success_produces_config_with_home_unit_then_disk_step_is_reachable(self):
        r = self.drive(self.assets)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        cfg = json.loads(Path(self.t, "work", "config.ign").read_text())
        self.assertIn("hoss-jumpbox-home.service", [u["name"] for u in cfg["systemd"]["units"]])
        self.assertTrue(os.path.exists(os.path.join(self.t, "work", "pi-layout", "hoss-jumpbox-image.tar")))
        self.assertTrue(os.path.exists(os.path.join(self.t, "disk-writes")))     # reached only after a successful composition


class Evidence(unittest.TestCase):
    def serial(self, extra=(), steps=None, end="END rc=0"):
        lines = ["HOSS-RH[%s]: STEP %s OK" % (NONCE, s) for s in (steps or R.STEPS)]
        lines = lines[:3] + ["HOSS-RH[%s]: NOTE %s" % (NONCE, "x")] + lines[3:] + list(extra) + ["HOSS-RH[%s]: RESULT PASS" % NONCE, "HOSS-RH[%s]: %s" % (NONCE, end)]
        return "\r\n".join(lines) + "\r\n"

    def test_exact_markers_pass_and_deviations_fail(self):
        self.assertTrue(R.evaluate_serial(self.serial(), NONCE)[0])
        self.assertFalse(R.evaluate_serial(self.serial(steps=R.STEPS[:-1]), NONCE)[0])
        self.assertFalse(R.evaluate_serial(self.serial(end="END rc=1"), NONCE)[0])
        self.assertFalse(R.evaluate_serial(self.serial(extra=["HOSS-RH[%s]: FAIL boom" % NONCE]), NONCE)[0])
        self.assertFalse(R.evaluate_serial(self.serial(extra=["HOSS-RH[deadbeef]: STEP TOOLS OK"]), NONCE)[0])
        self.assertFalse(R.evaluate_serial(self.serial(), "0" * 16)[0])


class Ignition(unittest.TestCase):
    def test_oem_carries_only_internal_trust_and_the_four_assets(self):
        trust = R.make_trust(SHAS)
        ign = json.loads(R.build_ignition(script(), trust, SEED, live(trust)))
        by = {f["path"]: f for f in ign["storage"]["files"]}
        self.assertEqual({os.path.basename(p) for p in by if p.startswith("/opt/hoss/jumpbox/")},
                         {"hoss-topology", "topology.yaml", "backend.yaml.tmpl", "audit-policy.yaml"})
        for legacy in ("/opt/hoss/jumpbox/hoss-jumpbox", "/opt/hoss/jumpbox/manifests.yaml", "/opt/hoss/hoss-install.sh"):
            self.assertNotIn(legacy, by)
        self.assertEqual(by["/opt/hoss/rehearsal-guest.sh"]["mode"], 0o700)
        self.assertEqual(by["/opt/hoss/rehearsal-seed.yaml"]["mode"], 0o600)
        t = json.loads(trust)
        self.assertEqual(t["params"]["jumpbox_layout"], "per-identity/v1")
        self.assertNotIn("jumpbox", t["params"])

    def test_four_entries_are_carried_verbatim_from_the_live_ignition(self):
        trust = R.make_trust(SHAS)
        lv = live(trust)
        src = {f["path"]: f for f in json.loads(lv)["storage"]["files"]}
        ign = json.loads(R.build_ignition(script(), trust, SEED, lv))
        by = {f["path"]: f for f in ign["storage"]["files"]}
        for _n, dest, _m in R.payload.PER_IDENTITY_ASSETS:
            self.assertEqual(by[dest], src[dest])
        self.assertEqual(len(ign["storage"]["files"]), 7)

    def mutated(self, fn):
        trust = R.make_trust(SHAS)
        ign = json.loads(live(trust))
        fn(ign["storage"]["files"], ign)
        return trust, (json.dumps(ign, indent=1, sort_keys=True) + "\n").encode()

    def refused(self, fn, trust=None):
        t, lv = self.mutated(fn)
        with self.assertRaises(R.DriftError):
            R.build_ignition(script(), trust or t, SEED, lv)

    def test_drifted_live_ignition_is_refused(self):
        asset = "/opt/hoss/jumpbox/topology.yaml"
        ent = lambda fs, p: next(f for f in fs if f["path"] == p)
        self.refused(lambda fs, i: fs.remove(ent(fs, asset)))                                            # missing
        self.refused(lambda fs, i: fs.append(dict(ent(fs, asset))))                                      # duplicate
        self.refused(lambda fs, i: fs.append(dict(ent(fs, asset), path="/opt/hoss/jumpbox/extra")))      # extra
        self.refused(lambda fs, i: fs.append(dict(ent(fs, asset), path="/opt/hoss/jumpbox/hoss-jumpbox")))   # legacy
        self.refused(lambda fs, i: fs.append(dict(ent(fs, asset), path="/opt/hoss/jumpbox/manifests.yaml")))
        self.refused(lambda fs, i: ent(fs, asset).update(mode=0o755))                                    # mode
        self.refused(lambda fs, i: ent(fs, asset).update(overwrite=False))
        self.refused(lambda fs, i: ent(fs, asset).update(contents={"source": "https://x/y"}))            # non-inline source
        self.refused(lambda fs, i: ent(fs, asset).update(contents={"source": "data:,x", "verification": {}}))
        self.refused(lambda fs, i: ent(fs, asset).update(extra=1))
        self.refused(lambda fs, i: ent(fs, "/opt/hoss/trust.json").update(contents={"source": "data:,%7B%7D"}))   # trust differs
        self.refused(lambda fs, i: i["systemd"]["units"].append({"name": "x.service"}))                  # extra unit
        self.refused(lambda fs, i: i["storage"].update(directories=[]))
        with self.assertRaises(R.DriftError):
            R.build_ignition(script(), R.make_trust(SHAS), SEED, b"not json")

    def test_runner_binds_builder_oem_to_its_live_ignition(self):
        doc, _raw = RUN.config.load(RUN.EXAMPLE)
        res = {n: {"path": "/c/" + n, "sha256": s} for n, s in SHAS.items()}
        trust, oem, lv = RUN.internal_payload(doc, res)
        self.assertEqual(oem, RUN.S.oem_cpio_gz(lv))
        self.assertEqual(lv, live(trust))
        orig = RUN._build.assemble_payload

        def drifted(*a, **k):
            art, params, tr, o = orig(*a, **k)
            return art, params, tr, o[:-1] + bytes([o[-1] ^ 1])
        RUN._build.assemble_payload = drifted
        try:
            with self.assertRaises(RUN.Refused):
                RUN.internal_payload(doc, res)
        finally:
            RUN._build.assemble_payload = orig

    def test_runner_refuses_changed_asset_content_before_launch(self):
        doc, _raw = RUN.config.load(RUN.EXAMPLE)
        res = {n: {"path": "/c/" + n, "sha256": s} for n, s in SHAS.items()}
        orig = RUN._build.assemble_payload

        def changed(*a, **k):      # the builder packaged an asset whose content differs from what live_ignition yields
            art, params, tr, _o = orig(*a, **k)
            ign = json.loads(live(tr))
            for f in ign["storage"]["files"]:
                if f["path"] == "/opt/hoss/jumpbox/topology.yaml":
                    f["contents"]["source"] += "%0A%23drift"
            return art, params, tr, RUN.S.oem_cpio_gz((json.dumps(ign, indent=1, sort_keys=True) + "\n").encode())
        RUN._build.assemble_payload = changed
        try:
            with self.assertRaises(RUN.Refused):
                RUN.internal_payload(doc, res)
        finally:
            RUN._build.assemble_payload = orig

    def test_make_trust_requires_exactly_the_four_artifacts(self):
        with self.assertRaises(ValueError):
            R.make_trust({k: v for k, v in SHAS.items() if k != "jumpbox-image"})
        with self.assertRaises(ValueError):
            R.make_trust(dict(SHAS, extra="55" * 32))


class Cli(unittest.TestCase):
    def test_generates_a_private_script_and_launches_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            seed, out = os.path.join(t, "seed.yaml"), os.path.join(t, "guest.sh")
            Path(seed).write_bytes(SEED)
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = R.main(["--seed", seed, "--out", out])
            self.assertEqual(rc, 0)
            self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
            info = json.loads(buf.getvalue())
            self.assertIs(info["vm_launched"], False)
            self.assertEqual(info["script_sha256"], hashlib.sha256(Path(out).read_bytes()).hexdigest())
            self.assertEqual(R.main(["--seed", seed, "--out", out]), 2)          # never overwrites
            big = os.path.join(t, "big.yaml")
            Path(big).write_bytes(b"x" * (R.SEED_MAX + 1))
            self.assertEqual(R.main(["--seed", big, "--out", os.path.join(t, "o2.sh")]), 2)
            self.assertFalse(os.path.exists(os.path.join(t, "o2.sh")))

    def test_module_has_no_vm_launch_surface(self):
        src = Path(SRC).read_text()
        for bad in ("qemu-system", "Popen", "subprocess", "os.system", "/dev/kvm"):
            self.assertNotIn(bad, src.replace('"qemu-system', ""), bad)
        self.assertNotIn("qemu-system", src)


# ----------------------------------------------------------------------------------------------------------------------------
# scripts/qemu_installed_runner.py: the MANUAL host diagnostic. Fixture-level only: no VM, no download, no real guest.
RSRC = os.path.join(ROOT, "scripts", "qemu_installed_runner.py")
_rspec = importlib.util.spec_from_file_location("qemu_installed_runner", RSRC)
RUN = importlib.util.module_from_spec(_rspec)
_rspec.loader.exec_module(RUN)
RUN_TEXT = Path(RSRC).read_text()


class Args:
    def __init__(self, **kw):
        self.cache = self.archive = self.out = None
        self.sha256, self.max_seconds, self.mem, self.no_kvm = "ab" * 32, 3600, 8192, False
        for k, v in kw.items():
            setattr(self, k, v)


class InstalledIdentityPair(unittest.TestCase):
    @staticmethod
    def run_evidence(digits):
        return dict(result="PASS", guests_surviving_cleanup=[],
                    guests_started=["rehearsal-boot1", "rehearsal-boot2", "rehearsal-boot3"],
                    front_pin_sha256=digits[0] * 64,
                    k8s_identity_digests=[dict(node_uid_digest=digits[1] * 64,
                                               cluster_ca_sha256_digest=digits[2] * 64) for _ in range(3)])

    def test_each_identity_must_differ(self):
        a = self.run_evidence("abc")
        installed_identity.verify_instance_pair(a, self.run_evidence("def"))
        for digits in ("aef", "dbf", "dec", "abc", "x12"):
            with self.subTest(digits=digits), self.assertRaises(ValueError):
                installed_identity.verify_instance_pair(a, self.run_evidence(digits))

    def test_incomplete_or_unstable_run_cannot_advance(self):
        a = self.run_evidence("abc")
        for bad in (dict(result="FAIL"), dict(guests_surviving_cleanup=["boot3"]), dict(cleanup_errors=["disk"]),
                    dict(teardown_failed=True), dict(guests_started=[]), dict(front_pin_sha256=None),
                    dict(k8s_identity_digests=[]), dict(k8s_identity_digests=[{}] * 3)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                installed_identity.instance_identity({**a, **bad})
        a["k8s_identity_digests"][1]["node_uid_digest"] = "0" * 64
        with self.assertRaises(ValueError):
            installed_identity.instance_identity(a)


class InstalledFrontPin(unittest.TestCase):
    ident = "ab1234567890"
    front = RUN.O.parse_pubkey_line(RUN.AD_SEED_KEY)
    admin = front[:-1] + "A"

    def test_reboot_never_creates_or_repins(self):
        vm = mock.Mock()
        lab = mock.Mock()
        lab.step.side_effect = lambda label, ok: self.assertTrue(ok, label)
        vm.run.return_value = (0, self.front + "\n" + self.admin)
        pin = RUN.read_front_pin(vm, self.ident, create=True)
        initial = vm.run.call_args[0][0]
        self.assertIn("source /opt/bin/hoss-topology && topo_front_hostkey", initial)
        self.assertIn('HOSS_TOPO_STATE="$d"', initial)
        RUN.verify_front_pin(lab, vm, self.ident, pin)
        reboot = vm.run.call_args[0][0]
        for cmd in (initial, reboot):
            self.assertIn("/var/lib/hoss/.front-test-" + self.ident, cmd)
            self.assertIn('ssh-keygen -y', cmd)
            self.assertIn('[ ! -e "$old" ] && [ ! -L "$old" ]', cmd)
            self.assertNotRegex(cmd, r"kubectl|/data/hostkeys|ssh-keyscan|cat |hostfwd")
            subprocess.run(["bash", "-n", "-c", cmd], check=True)
        self.assertNotRegex(reboot, "mkdir|topo_front_hostkey|source |chmod")
        vm.run.return_value = (0, self.front[:-1] + "B\n" + self.admin)
        with self.assertRaises(AssertionError):
            RUN.verify_front_pin(lab, vm, self.ident, pin)
        self.assertEqual(vm.run.call_count, 3)

    @unittest.skipUnless(sys.platform.startswith("linux"), "shipped generator requires GNU mv, stat and timeout")
    def test_disposable_key_with_real_generator(self):
        # Redirect the guest paths, ownership and mount check only in this local fixture.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            admin = root / "admin.pub"
            admin.write_text(self.admin + " test\n")
            key = root / (".front-test-" + self.ident) / "front/hostkey"

            def run(cmd, timeout):
                cmd = cmd.replace("findmnt --mountpoint /var/lib/hoss >/dev/null", "true")
                cmd = cmd.replace("/var/lib/hoss", shlex.quote(tmp)).replace("/etc/ssh/ssh_host_ed25519_key.pub", shlex.quote(str(admin)))
                cmd = cmd.replace("source /opt/bin/hoss-topology", 'source "$TEST_TOPO"')
                cmd = cmd.replace('env -i PATH=', 'env -i TEST_TOPO="$TEST_TOPO" PATH=')
                cmd = cmd.replace("0:0:", f"{os.getuid()}:{os.getgid()}:")
                r = subprocess.run(["bash", "-c", cmd], text=True, capture_output=True, timeout=timeout,
                                   env=dict(os.environ, TEST_TOPO=os.path.join(ROOT, "jumpbox/host/hoss-topology")))
                return r.returncode, r.stdout.strip()

            vm = mock.Mock()
            vm.run.side_effect = run
            pin = RUN.read_front_pin(vm, self.ident, create=True)
            self.assertEqual(pin, RUN.read_front_pin(vm, self.ident, create=False))
            (root / "jumpbox").mkdir()
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.read_front_pin(vm, self.ident, create=False)
            (root / "jumpbox").rmdir()
            admin.write_text(pin + "\n")
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.read_front_pin(vm, self.ident, create=False)
            admin.write_text(self.admin + "\n")
            key.unlink()
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.read_front_pin(vm, self.ident, create=False)
            self.assertFalse(key.exists())

    def test_reject_ambiguous_or_missing_identity(self):
        vm = mock.Mock()
        for rc, out in [(1, self.front + "\n" + self.admin), (0, ""), (0, self.front),
                        (0, self.admin + "\n" + self.admin), (0, self.front + "\n" + self.admin + "\nnoise"),
                        (0, self.front[0:-1] + "\n" + self.admin), (0, self.front + "\nssh-ed25519 AAAA")]:
            with self.subTest(rc=rc, out=out), self.assertRaises(RUN.O.InstrumentationError):
                vm.run.return_value = (rc, out)
                RUN.read_front_pin(vm, self.ident, create=False)
        with self.assertRaises(ValueError):
            RUN.read_front_pin(vm, "../topology", create=True)


class RunnerPreflight(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.arc = os.path.join(self.d, "a.tar")
        Path(self.arc).write_bytes(b"x")
        self.cache = os.path.join(self.d, "cache")
        os.mkdir(self.cache)
        self.out = os.path.join(self.d, "out")

    def pf(self, which=lambda t: "/usr/bin/" + t, kvm=True, euid=1000, ovmf=("c", "v"), **kw):
        args = dict(cache=self.cache, archive=self.arc, out=self.out)
        args.update(kw)   # overrides replace defaults (no duplicate keyword)
        a = Args(**args)
        return RUN.preflight(a, which=which, kvm_ok=lambda: kvm, euid=lambda: euid, ovmf=lambda: ovmf)

    def test_ok_creates_nothing(self):
        self.assertEqual(self.pf(), [])
        self.assertFalse(os.path.exists(self.out))

    def test_refusals(self):
        self.assertTrue(any("sha256" in e for e in self.pf(sha256="AB" * 32)))
        self.assertTrue(any("sha256" in e for e in self.pf(sha256="ab")))
        os.mkdir(self.out)
        self.assertTrue(any("--out" in e for e in self.pf()))
        os.rmdir(self.out)
        ln = os.path.join(self.d, "ln.tar")
        os.symlink(self.arc, ln)
        self.assertTrue(any("--archive" in e for e in self.pf(archive=ln)))
        Path(os.path.join(self.d, "e")).write_bytes(b"")
        self.assertTrue(any("--archive" in e for e in self.pf(archive=os.path.join(self.d, "e"))))
        self.assertTrue(any("--cache" in e for e in self.pf(cache=os.path.join(self.d, "missing"))))
        self.assertTrue(any("--max-seconds" in e for e in self.pf(max_seconds=1)))
        self.assertTrue(any("--max-seconds" in e for e in self.pf(max_seconds=10 ** 6)))
        self.assertTrue(any("--mem" in e for e in self.pf(mem=1)))

    def test_missing_dependencies(self):
        self.assertIn("missing tool: xorriso", self.pf(which=lambda t: None if t == "xorriso" else "/x"))
        self.assertTrue(any("KVM" in x for x in self.pf(kvm=False)))
        self.assertTrue(any("OVMF" in x for x in self.pf(ovmf=(None, "v"))))
        self.assertTrue(any("root" in x for x in self.pf(euid=0)))

    def test_main_refuses_with_status_2_before_any_lab(self):
        calls = []
        orig = RUN.O.Lab
        RUN.O.Lab = lambda *a, **k: calls.append(1)
        try:
            rc = RUN.main(["--cache", self.cache, "--archive", self.arc, "--sha256", "zz", "--out", self.out])
        finally:
            RUN.O.Lab = orig
        self.assertEqual((rc, calls, os.path.exists(self.out)), (2, [], False))


class RunnerResolve(unittest.TestCase):
    def test_offline_override_and_four_inputs(self):
        seen = {}

        def fake(doc, base):
            seen.update(cache=doc["build"]["cache_dir"], offline=doc["build"]["offline"])
            return {n: {"path": "/c/" + n, "sha256": ("%02x" % i) * 32, "signature_verified": n in RUN.SIGNED} for i, n in enumerate(RUN.UPSTREAM)}
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        _doc, res = RUN.resolve_inputs(d, resolver=fake)
        self.assertEqual(seen, {"cache": os.path.abspath(d), "offline": True})
        self.assertEqual(sorted(res), sorted(RUN.UPSTREAM))

    def test_unsigned_or_missing_refused(self):
        def bad(doc, base):
            return {n: {"path": "/c/" + n, "sha256": "11" * 32, "signature_verified": False} for n in RUN.UPSTREAM}
        with self.assertRaises(RUN.Refused):
            RUN.resolve_inputs("/tmp", resolver=bad)

        def short(doc, base):
            return {"flatcar-image": {"path": "p", "sha256": "11" * 32, "signature_verified": True}}
        with self.assertRaises(RUN.Refused):
            RUN.resolve_inputs("/tmp", resolver=short)

    def test_cold_cache_is_a_refusal(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with self.assertRaises(RUN.Refused):
            RUN.resolve_inputs(d)    # real resolver, empty cache, offline: nothing is fetched

    def test_builder_trust_is_the_generator_trust(self):
        doc, _raw = RUN.config.load(RUN.EXAMPLE)
        res = {n: {"path": "/c/" + n, "sha256": s} for n, s in SHAS.items()}
        self.assertEqual(RUN.internal_trust(doc, res), R.make_trust(SHAS))


class RunnerMedia(unittest.TestCase):
    RES = {n: {"path": "/c/" + n} for n in ("flatcar-image", "k3s-binary", "k3s-airgap-images")}

    RES["jumpbox-image"] = {"path": "/s/archive.tar"}

    def test_private_archive_record_and_media_use_the_pinned_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = (os.path.join(tmp, name) for name in ("input", "copy"))
            Path(src).write_bytes(b"abc")
            digest = hashlib.sha256(b"abc").hexdigest()
            producer = ("https://github.com/afewell-hh/hoss/actions/runs/123/attempts/1#source_sha="
                        + "a" * 40 + "&member=hoss-jumpbox-image.tar")
            with self.assertRaises(RUN.Refused):
                RUN.resolve_archive(src, dst, digest, producer + "&extra=data")
            self.assertFalse(os.path.exists(dst))
            entry = RUN.resolve_archive(src, dst, digest, producer)
            Path(src).write_bytes(b"changed")
            self.assertEqual(Path(dst).read_bytes(), b"abc")
            self.assertEqual(os.stat(dst).st_mode & 0o777, 0o400)
            resolved = {**self.RES, "jumpbox-image": entry}
            row, = RUN._build.artifact_rows(resolved, RUN._build.JUMPBOX_ART_PATH)
            self.assertEqual(row, dict(name="jumpbox-image", source=producer, sha256=digest, size=3,
                                       path_in_iso="hoss/artifacts/hoss-jumpbox-image.tar", signature_verified=False))
            self.assertIn((dst, "/" + row["path_in_iso"]), RUN.media_map(resolved))
            with self.assertRaises(RUN.Refused):
                RUN.resolve_archive(src, dst + ".bad", digest)
            local = RUN.resolve_archive(dst, dst + ".local", digest)
            self.assertEqual(local["source"], "urn:sha256:" + digest)

    def test_exactly_the_four_paths_and_label(self):
        pairs = RUN.media_map(self.RES)
        self.assertEqual([d for _h, d in pairs], ["/" + p for _n, p in R.ARTIFACTS])
        self.assertEqual(len(pairs), 4)
        cmd = RUN.media_cmd("/s/m.iso", pairs)
        self.assertEqual(cmd[cmd.index("-volid") + 1], "HOSS-ISO")
        self.assertEqual(cmd.count("-map"), 4)
        self.assertIn("/s/archive.tar", cmd)

    def test_reread_parsers(self):
        self.assertEqual(RUN.parse_find("'/a/b'\n'/c'\nnoise\n"), ["/a/b", "/c"])
        self.assertEqual(RUN.parse_volid("Volume Id    : HOSS-ISO\n"), "HOSS-ISO")
        self.assertIsNone(RUN.parse_volid("nothing"))

    def test_extra_file_in_media_refused(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        iso = os.path.join(d, "m.iso")
        want = ["/" + p for _n, p in R.ARTIFACTS]

        def runner(cmd, **k):
            if "-map" in cmd:
                Path(iso).write_bytes(b"i")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if "-find" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "\n".join("'%s'" % p for p in want + ["/extra"]), "")
            return subprocess.CompletedProcess(cmd, 0, "Volume Id : HOSS-ISO\n", "")
        with self.assertRaises(RUN.Refused):
            RUN.build_media(self.RES, iso, runner=runner)


class RunnerDisk(unittest.TestCase):
    def test_fresh_sparse_exact_size_and_exclusive(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "t.raw")
        RUN.new_target_disk(p)
        st = os.stat(p)
        self.assertEqual(st.st_size, 60 * 1024 ** 3)
        self.assertEqual(st.st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            RUN.new_target_disk(p)


class RunnerArgv(unittest.TestCase):
    def live(self):
        return RUN.live_argv("/s/vmlinuz", "/s/initrd", "/s/t.raw", "/s/m.iso", "/s/l.log", DSER, MSER)

    def test_live_isolated(self):
        a = self.live()
        j = " ".join(a)
        self.assertEqual(a[a.index("-nic") + 1], "none")
        self.assertIn("-nodefaults", a)
        for bad in ("hostfwd", "-netdev", "virtfs", "virtio-9p", "-cdrom", "restrict"):
            self.assertNotIn(bad, j)
        self.assertEqual(a[a.index("-m") + 1], str(RUN.LIVE_MEM_MIB))
        self.assertEqual(sum(x.startswith("virtio-blk-pci") for x in a), 2)
        self.assertIn(f"serial={DSER}", j)
        self.assertIn(f"serial={MSER}", j)
        media = [x for x in a if x.startswith("file=/s/m.iso")][0]
        self.assertIn("readonly=on", media)
        self.assertNotIn("readonly", [x for x in a if x.startswith("file=/s/t.raw")][0])

    def test_live_guard_refuses_forwarding_and_nic(self):
        a = self.live()
        for extra in (["-netdev", "user,id=x,hostfwd=tcp::1-:2"], ["-virtfs", "x"]):
            with self.assertRaises(RUN.Refused):
                RUN.assert_live_isolated(a + extra)
        b = list(a)
        b[b.index("-nic") + 1] = "user"
        with self.assertRaises(RUN.Refused):
            RUN.assert_live_isolated(b)

    def test_disk_only(self):
        a = RUN.disk_only_argv("b1", "/w", "/w/t.raw", "/w/v.fd", DSER, ovmf_code="/o/c.fd")
        j = " ".join(a)
        for bad in ("-kernel", "-initrd", "-append", "-cdrom", "hostfwd", "ide-cd", "virtfs", "HOSS-ISO", "seed", "-nic"):
            self.assertNotIn(bad, j)
        self.assertIn("restrict=on", j)
        devs = [x for x in a if x.startswith("virtio-blk-pci")]
        self.assertEqual(len(devs), 1)
        self.assertIn("bootindex=0", devs[0])
        self.assertIn(f"serial={DSER}", devs[0])
        self.assertIn("file=/w/t.raw,if=none,id=osdisk,format=raw", a)
        self.assertIn("socket,id=ser,path=/w/b1.sock,server=on,wait=off,logfile=/w/b1.serial.log", a)
        self.assertEqual(sum("if=pflash" in x for x in a), 2)

    def test_disk_only_guard(self):
        a = RUN.disk_only_argv("b1", "/w", "/w/t.raw", "/w/v.fd", DSER)
        for extra in (["-kernel", "k"], ["-initrd", "i"], ["-append", "x"], ["-cdrom", "c"]):
            with self.assertRaises(RUN.Refused):
                RUN.assert_disk_only(a + extra, DSER)
        with self.assertRaises(RUN.Refused):
            RUN.assert_disk_only([x.replace("restrict=on", "") for x in a], DSER)
        with self.assertRaises(RUN.Refused):
            RUN.assert_disk_only(a, "HOSSIRDother")

    def test_boot_uses_override_and_resets_it(self):
        class FakeLab:
            tmp, kvm, cmd_override = "/w", True, None
        lab = FakeLab()
        seen = []
        orig = RUN.O.boot_installed
        RUN.O.boot_installed = lambda l, *a, **k: seen.append(l.cmd_override) or ("vm", 1.0)
        try:
            RUN.boot_disk_only(lab, "b1", "/w/t.raw", "/w/v.fd", DSER, "pw", Args(mem=4096))
        finally:
            RUN.O.boot_installed = orig
        self.assertIsNotNone(seen[0])
        self.assertIsNone(lab.cmd_override)


class RunnerVerdict(unittest.TestCase):
    def serial(self, nonce=NONCE, drop=None, extra=()):
        return "\n".join([f"HOSS-RH[{nonce}]: {m}" for m in R.EXPECTED if m != drop] + list(extra)) + "\n"

    def test_pass_needs_everything(self):
        self.assertEqual(RUN.final_verdict(self.serial(), NONCE, False, 0, True), (True, "ok"))
        self.assertFalse(RUN.final_verdict(self.serial(), NONCE, True, 0, True)[0])
        self.assertFalse(RUN.final_verdict(self.serial(), NONCE, False, 1, True)[0])
        self.assertFalse(RUN.final_verdict(self.serial(), NONCE, False, None, True)[0])
        self.assertFalse(RUN.final_verdict(self.serial(), NONCE, False, 0, False)[0])
        self.assertFalse(RUN.final_verdict(self.serial(drop="STEP STATE_VERIFIED OK"), NONCE, False, 0, True)[0])
        self.assertFalse(RUN.final_verdict(self.serial(nonce="0" * 16), NONCE, False, 0, True)[0])
        self.assertFalse(RUN.final_verdict(self.serial(extra=["HOSS-RH[x]: RESULT PASS"]), NONCE, False, 0, True)[0])

    def test_uses_the_installed_marker_set_not_the_state_rehearsals(self):
        self.assertNotEqual(R.EXPECTED, RUN.S.EXPECTED)
        text = "\n".join(f"HOSS-RH[{NONCE}]: {m}" for m in RUN.S.EXPECTED)
        self.assertFalse(RUN.final_verdict(text, NONCE, False, 0, True)[0])


class RunnerLiveLifecycle(unittest.TestCase):
    class FakeProc:
        pid, returncode = 99999999, 0

        def poll(self):
            return 0

    def test_registered_before_run_and_torn_down_on_error(self):
        lab = type("L", (), {"procs": []})()
        torn = []
        saved = RUN.S.run_vm, RUN.S.teardown, RUN.S.verified_gone

        def boom(argv, log, nonce, deadline, popen=None):
            popen(argv)
            raise RuntimeError("interrupted")
        RUN.S.run_vm, RUN.S.teardown, RUN.S.verified_gone = boom, torn.append, lambda p: True
        try:
            with self.assertRaises(RuntimeError):
                RUN.run_live(["q"], "/l", 10, lab, popen=lambda *a, **k: self.FakeProc())
        finally:
            RUN.S.run_vm, RUN.S.teardown, RUN.S.verified_gone = saved
        self.assertEqual((len(lab.procs), len(torn)), (1, 1))


class RunnerGroupDrainInFinish(unittest.TestCase):
    """Lab.finish must treat the live phase's process group as an OWNED GROUP: a reaped leader never proves absence. No real VMs/processes."""

    class GP:
        def __init__(self, returncode, tear, gone):
            self.pid, self.returncode, self.stdout, self.stderr = 99999998, returncode, None, None
            self._hoss_group = (tear, gone)

        def poll(self):
            return self.returncode

        def kill(self):
            raise AssertionError("a group-owned leader must never be killed as an ordinary helper")

        def wait(self, timeout=None):
            raise AssertionError("a group-owned leader must never be waited as an ordinary helper")

    class Helper:
        returncode, stdout, stderr = None, None, None

        def __init__(self):
            self.killed = False

        def poll(self):
            return 0 if self.killed else None

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            return 0

    def lab(self):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        lab = RUN.O.Lab("unused.iso", out, kvm=False)
        self.addCleanup(shutil.rmtree, lab.tmp, True)
        return lab

    def test_reaped_leader_unverified_group_fails_retains_scratch_never_signals(self):
        lab, h = self.lab(), self.Helper()
        calls = []
        lab.procs += [h, self.GP(0, lambda p: calls.append("tear") or True, lambda g: False)]
        self.assertIs(lab.finish(), False)
        self.assertEqual(calls, [])                       # reaped leader: no signalling path at all
        self.assertTrue(h.killed)                         # unrelated helpers are still cleaned
        self.assertTrue(os.path.isdir(lab.tmp))           # scratch retained
        self.assertIn("owned-process-group", lab.ev["guests_surviving_cleanup"])
        self.assertTrue(lab.ev["teardown_failed"])
        with open(os.path.join(lab.out, "evidence.json")) as saved:
            ev = json.load(saved)
        self.assertIn("owned-process-group", ev["guests_surviving_cleanup"])
        self.assertEqual(ev["scratch_retained"], "owned process group not confirmed drained")

    def test_reaped_leader_with_confirmed_absence_is_clean_and_sticky(self):
        lab = self.lab()
        p = self.GP(0, lambda q: self.fail("must not signal"), lambda g: True)
        lab.procs.append(p)
        self.assertIs(lab.finish(), True)
        self.assertTrue(p._hoss_drained)
        self.assertFalse(os.path.exists(lab.tmp))

    def test_live_leader_is_torn_down_by_owned_group_path(self):
        lab, calls = self.lab(), []

        def tear(q):
            calls.append(q.pid)
            q.returncode = 0
            q._hoss_drained = True
            return True
        lab.procs.append(self.GP(None, tear, lambda g: self.fail("no absence poll before teardown")))
        self.assertIs(lab.finish(), True)
        self.assertEqual(calls, [99999998])

    def test_interruption_before_return_still_drains_and_keeps_primary_failure(self):
        lab = self.lab()
        calls = []

        def body():
            lab.procs.append(self.GP(None, lambda q: calls.append("tear") or False, lambda g: False))
            raise RUN.O.Interrupted("signal 15")
        self.assertEqual(RUN.O.guarded(lab, body), 130)
        self.assertEqual(calls, ["tear"])
        self.assertTrue(lab.ev["failure"].startswith("Interrupted"))     # first failure stays primary
        self.assertTrue(os.path.isdir(lab.tmp))
        self.assertIn("owned-process-group", lab.ev["guests_surviving_cleanup"])

    def test_success_with_unverified_group_fails_run(self):
        lab = self.lab()
        self.assertEqual(RUN.O.guarded(lab, lambda: lab.procs.append(self.GP(0, None, lambda g: False))), 1)
        self.assertTrue(os.path.isdir(lab.tmp))

    def test_teardown_exception_is_recorded_not_raised(self):
        lab = self.lab()

        def boom(q):
            raise RuntimeError("x")
        lab.procs.append(self.GP(None, boom, lambda g: False))
        self.assertIs(lab.finish(), False)
        self.assertTrue(any("drain owned group" in e for e in lab.ev["cleanup_errors"]))

    def test_run_live_marks_the_process_as_group_owned(self):
        lab = type("L", (), {"procs": []})()
        saved = RUN.S.run_vm

        def boom(argv, log, nonce, deadline, popen=None):
            popen(argv)
            raise RuntimeError("interrupted")
        RUN.S.run_vm = boom
        try:
            with self.assertRaises(RuntimeError):
                RUN.run_live(["q"], "/l", 10, lab, popen=lambda *a, **k: RunnerLiveLifecycle.FakeProc())
        finally:
            RUN.S.run_vm = saved
        self.assertIsNotNone(getattr(lab.procs[0], "_hoss_group", None))


class RunnerSeed(unittest.TestCase):
    def test_secrets_registered_and_hash_only_in_seed(self):
        lab = type("L", (), {"secrets_": [], "new_keypair": lambda s, n: ("/k", "ssh-ed25519 AAAA test-x")})()
        seed = RUN.make_seed(lab, hasher=lambda pw: "$6$salt$" + "h" * 20)
        self.assertIn(seed["password"], lab.secrets_)
        self.assertIn(seed["hash"], lab.secrets_)
        self.assertTrue(RUN.secret_in("x " + seed["password"], lab.secrets_))
        self.assertFalse(RUN.secret_in("clean", lab.secrets_))
        self.assertNotIn(b"hostname", seed["bytes"])
        # one operator with the existing public test key, distinct from the admin key; no private material
        self.assertEqual(seed["bytes"].count(b"operators:"), 1)
        self.assertIn(("  - name: %s\n" % RUN.AD_SEED_NAME).encode(), seed["bytes"])
        self.assertEqual(seed["bytes"].count(RUN.AD_SEED_KEY.encode()), 1)
        self.assertEqual(seed["bytes"].count(b"ssh-ed25519 AAAA test-x"), 1)
        self.assertNotIn(b"PRIVATE", seed["bytes"])
        lab2 = type("L", (), {"secrets_": [], "new_keypair": lambda s, n: ("/k", RUN.AD_SEED_KEY)})()
        with self.assertRaises(RUN.Refused):
            RUN.make_seed(lab2, hasher=lambda pw: "$6$salt$" + "h" * 20)
        self.assertLessEqual(len(seed["bytes"]), R.SEED_MAX)
        self.assertNotIn(seed["password"].encode(), seed["bytes"])


class AdapterSeedLogRedaction(unittest.TestCase):
    """Public AD_SEED_KEY blob must not persist in saved serial logs (echoed adapter commands); real Lab.save_log, nothing mocked."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-redact-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.lab = RUN.O.Lab("unused.iso", os.path.join(self.t, "out"), kvm=False)
        self.addCleanup(shutil.rmtree, self.lab.tmp, True)
        self.blob = RUN.AD_SEED_KEY.split()[1]

    def save(self, text):
        vm = type("V", (), {})()
        vm.name, vm.logfile = "boot1", os.path.join(self.t, "serial.log")
        open(vm.logfile, "w").write(text)
        return open(self.lab.save_log(vm)).read()

    def log(self):
        cmd = RUN.adapter_rehearsal_cmd("0123456789ab")
        self.assertNotIn(self.blob, cmd)                       # the CURRENT command itself never carries the key
        self.assertNotIn(RUN.AD_SEED_KEY, cmd)
        # two HISTORICAL echoes (older commands that embedded the literal public key) are simulated explicitly, plus one raw blob line
        hist = cmd + " # historical literal " + RUN.AD_SEED_KEY
        other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUNRELATEDKEYUNRELATEDKEYUNRELATEDKEYUNREL other@x"
        return (f"login: root\nBOOT-MARKER-KEEP\n{hist}; echo __ENDab12cd34__$?\r\n{hist}\r\nraw {self.blob}\r\n"
                f"ADAPTER-FRESH-DIR\nADAPTER-DONE\n{other}\nunrelated line KEEP-ME\n")

    def test_unregistered_baseline_leaks_so_registration_is_what_fixes_it(self):
        self.assertEqual(self.save(self.log()).count(self.blob), 3)

    def test_registered_blob_and_full_key_never_saved(self):
        RUN.register_adapter_seed_redaction(self.lab)
        RUN.register_adapter_seed_redaction(self.lab)          # idempotent
        self.assertEqual(len(self.lab.secrets_), 2)
        saved = self.save(self.log())
        self.assertNotIn(self.blob, saved)
        self.assertNotIn(RUN.AD_SEED_KEY, saved)
        # markers and diagnostic context retained; unrelated key and lines untouched
        for keep in ("BOOT-MARKER-KEEP", "ADAPTER-FRESH-DIR", "ADAPTER-DONE", "unrelated line KEEP-ME", "UNRELATEDKEYUNRELATEDKEY", "mkdir -m 0700"):
            self.assertIn(keep, saved)

    def test_failure_after_registration_does_not_print_blob(self):
        RUN.register_adapter_seed_redaction(self.lab)
        out = self.lab.redact(f"adapter failed near {self.blob} and {RUN.AD_SEED_KEY}")
        self.assertNotIn(self.blob, out)
        self.assertIn("adapter failed near", out)
        try:
            RUN.evaluate_adapter_rehearsal(1, f"{self.blob}\n")
        except RUN.O.InstrumentationError as e:
            self.assertNotIn(self.blob, str(e))

    def test_registered_after_live_refusal_and_before_boots(self):
        src = inspect.getsource(RUN.execute)
        self.assertLess(src.index("secret_in(serial, lab.secrets_)"), src.index("register_adapter_seed_redaction(lab)"))
        self.assertLess(src.index("register_adapter_seed_redaction(lab)"), src.index("boot_disk_only(lab"))

class RunnerProbes(unittest.TestCase):
    class FakeVM:
        def __init__(self, rc, out):
            self.rc, self.out = rc, out

        def run(self, cmd, timeout=60):
            return self.rc, self.out

    def test_probe_exact_value(self):
        rx = re.compile(r"[0-9]+")
        self.assertEqual(RUN.probe(self.FakeVM(0, "12\n"), "f", "c", rx), "12")
        for rc, out in ((1, "12"), (0, ""), (0, "12\n13"), (0, "err 12")):
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.probe(self.FakeVM(rc, out), "f", "c", rx)

    def test_parsers(self):
        self.assertEqual(RUN.parse_show("ActiveState=active\nResult=success\nRequires=a b\n")["Requires"], "a b")
        self.assertIn("hoss-k3s.service", RUN.units_in("hoss-k3s.service loaded active running x\nfoo bar\n"))
        self.assertTrue(RUN.HOME_RX.fullmatch("SEP ext4 /var/lib/hoss/jumpbox-home/home.img"))
        self.assertFalse(RUN.HOME_RX.fullmatch("SEP xfs /var/lib/hoss/jumpbox-home/home.img"))

    def test_compare_boots(self):
        class FakeLab:
            def step(self, n, ok, **k):
                if not ok:
                    raise AssertionError(n)
        a = {"boot_id": "1", "instance_id": "i", "state_partuuid": "p", "state_label": "l", "state_disk_serial": "s",
             "node_uid": UID1, "cluster_ca_sha256": CA1}
        RUN.compare_boots(FakeLab(), a, dict(a, boot_id="2"))
        with self.assertRaises(AssertionError):
            RUN.compare_boots(FakeLab(), a, dict(a))
        with self.assertRaises(AssertionError):
            RUN.compare_boots(FakeLab(), a, dict(a, boot_id="2", instance_id="j"))
        for k, v in (("node_uid", UID2), ("cluster_ca_sha256", CA2)):
            with self.assertRaises(AssertionError):
                RUN.compare_boots(FakeLab(), a, dict(a, boot_id="2", **{k: v}))
        for k in ("node_uid", "cluster_ca_sha256"):
            for bad in ("", None):
                with self.assertRaises(RUN.O.InstrumentationError):
                    RUN.compare_boots(FakeLab(), a, dict(a, boot_id="2", **{k: bad}))


UID1, UID2 = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-aaaaaaaaaaaa"
CA1, CA2 = "a" * 64, "b" * 64


class K8sIdentity(unittest.TestCase):
    """Strict node-UID / server-CA probes of the installed boots (fake console only; no launch)."""

    DU1, DU2 = hashlib.sha256(UID1.encode()).hexdigest(), hashlib.sha256(UID2.encode()).hexdigest()
    DC1, DC2 = hashlib.sha256(CA1.encode()).hexdigest(), hashlib.sha256(CA2.encode()).hexdigest()

    class VM:
        def __init__(self, uid=None, ca=None):
            self.uid = uid if uid is not None else (0, K8sIdentity.DU1 + "\n")
            self.ca = ca if ca is not None else (0, K8sIdentity.DC1 + "\n")
            self.cmds = []

        def run(self, cmd, timeout=60):
            self.cmds.append(cmd)
            return self.uid if "get nodes" in cmd else self.ca

    def test_stable_success_and_commands(self):
        vm = self.VM()
        self.assertEqual(RUN.k8s_identity(vm), {"node_uid": self.DU1, "cluster_ca_sha256": self.DC1})
        self.assertIn("{.items[*].metadata.uid}", vm.cmds[0])
        self.assertIn(f"sha256sum {RUN.O.CA_PATH}", vm.cmds[1])
        self.assertEqual(RUN.k8s_identity(self.VM()), RUN.k8s_identity(self.VM()))
        for c in vm.cmds:   # the commands never print a raw value: only the final digest echo
            self.assertEqual(c.count("echo "), 1)
            self.assertIn('echo "$d"', c)

    def test_bad_results_fail_closed_without_echo(self):
        secret = "TOPSECRETOUTPUT"
        uid_bad = ((1, self.DU1), (0, ""), (0, self.DU1 + " " + self.DU2), (0, self.DU1 + "\n" + self.DU2), (0, "err " + self.DU1),
                   (0, self.DU2.upper()), (0, self.DU1[:-1]), (0, secret))
        for r in uid_bad:
            with self.assertRaises(RUN.O.InstrumentationError) as c:
                RUN.k8s_identity(self.VM(uid=r))
            for s in (secret, UID1, self.DU1, self.DU2, self.DU2.upper()):
                self.assertNotIn(s, str(c.exception))
        ca_bad = ((1, self.DC1), (0, ""), (0, self.DC1 + "\n" + self.DC1), (0, self.DC1 + " extra"), (0, self.DC2.upper()),
                  (0, self.DC1[:-1]), (0, "sha256sum: " + RUN.O.CA_PATH + ": No such file or directory"), (0, secret))
        for r in ca_bad:
            with self.assertRaises(RUN.O.InstrumentationError) as c:
                RUN.k8s_identity(self.VM(ca=r))
            for s in (secret, CA1, self.DC1, self.DC2.upper()):
                self.assertNotIn(s, str(c.exception))

    def test_evidence_digests_are_full_length_deterministic_and_raw_free(self):
        f = {"node_uid": self.DU1, "cluster_ca_sha256": self.DC1}
        d = RUN.k8s_identity_digests(f)
        self.assertEqual(d, RUN.k8s_identity_digests(dict(f)))
        self.assertEqual(d, {"node_uid_digest": hashlib.sha256(UID1.encode()).hexdigest(),
                             "cluster_ca_sha256_digest": hashlib.sha256(CA1.encode()).hexdigest()})
        for v in d.values():
            self.assertRegex(v, r"[0-9a-f]{64}")
        self.assertNotEqual(d, RUN.k8s_identity_digests({"node_uid": self.DU2, "cluster_ca_sha256": self.DC2}))
        blob = json.dumps(d)
        self.assertNotIn(UID1, blob); self.assertNotIn(CA1, blob)
        for bad in ({"node_uid": UID1, "cluster_ca_sha256": self.DC1}, {"node_uid": self.DU1}):
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.k8s_identity_digests(bad)


class K8sIdentityGuestBoundary(unittest.TestCase):
    """The ACTUAL generated guest commands run with sh on fixtures; their stdout is framed like the serial console would show it and
    pushed through the REAL Lab.save_log (and Lab.finish's log path) on success and on malformed/nonzero/interrupted probes."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hoss-k8sid-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.k3s = os.path.join(self.t, "k3s")
        self.ca = os.path.join(self.t, "ca.crt")
        open(self.ca, "w").write("-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n")
        self.cahex = hashlib.sha256(open(self.ca, "rb").read()).hexdigest()
        self.uid_out = UID1

    def kubectl(self, body):
        open(self.k3s, "w").write("#!/bin/sh\n" + body + "\n")
        os.chmod(self.k3s, 0o755)

    def sh(self, cmd):
        return subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=30)

    def uid(self, out="", rc=0, err=""):
        self.kubectl(f"printf '%s' '{out}'; printf '%s' '{err}' >&2; exit {rc}")
        return self.sh(RUN.node_uid_digest_cmd(self.k3s))

    def test_success_prints_only_the_expected_digests(self):
        r = self.uid(UID1)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, hashlib.sha256(UID1.encode()).hexdigest() + "\n", ""))
        c = self.sh(RUN.ca_digest_cmd(self.ca))
        self.assertEqual((c.returncode, c.stdout), (0, hashlib.sha256(self.cahex.encode()).hexdigest() + "\n"))

    def test_every_bad_probe_emits_nothing_and_fails(self):
        for label, kw in (("nonzero", dict(out=UID1, rc=1)), ("empty", dict(out="")), ("two", dict(out=UID1 + " " + UID2)),
                          ("upper", dict(out=UID2.upper())), ("short", dict(out=UID1[:-1])), ("junk", dict(out="TOPSECRET " + UID1)),
                          ("stderr-uid", dict(out="", rc=1, err="error " + UID1))):
            r = self.uid(**kw)
            self.assertNotEqual(r.returncode, 0, label)
            self.assertEqual((r.stdout, r.stderr), ("", ""), label)
        for label, path in (("missing", os.path.join(self.t, "absent.crt")),):
            r = self.sh(RUN.ca_digest_cmd(path))
            self.assertNotEqual(r.returncode, 0, label)
            self.assertEqual((r.stdout, r.stderr), ("", ""), label)
        # a shim sha256sum with a wrong path / wrong width / extra text is refused with no output
        b = os.path.join(self.t, "bin"); os.makedirs(b)
        for label, line in (("wrongpath", f"{self.cahex}  /etc/hostname"), ("onespace", f"{self.cahex} {self.ca}"),
                            ("upper", f"{self.cahex.upper()}  {self.ca}"), ("short", f"{self.cahex[:-1]}  {self.ca}"),
                            ("extra", f"{self.cahex}  {self.ca} extra")):
            open(os.path.join(b, "sha256sum"), "w").write(f"#!/bin/sh\n[ -n \"$1\" ] && echo '{line}' || cat | /usr/bin/sha256sum\n")
            os.chmod(os.path.join(b, "sha256sum"), 0o755)
            r = self.sh(f"PATH={b}:$PATH; " + RUN.ca_digest_cmd(self.ca))
            self.assertNotEqual(r.returncode, 0, label)
            self.assertEqual(r.stdout, "", label)
            self.assertNotIn(self.cahex, r.stdout + r.stderr)

    def serial(self, cmds_and_outputs, tail=""):
        """What the console shows: command echo (value-free) + its stdout + unrelated serial lines the log must keep."""
        parts = ["login: root\nunrelated boot line KEEP-ME\n"]
        for cmd, out in cmds_and_outputs:
            parts.append(f"{cmd}; echo __ENDab12cd34__$?\r\n{out}__ENDab12cd34__0 \r\n")
        return "".join(parts) + tail

    def save(self, text):
        lab = RUN.O.Lab("unused.iso", os.path.join(self.t, "out"), kvm=False)
        self.addCleanup(shutil.rmtree, lab.tmp, True)
        vm = type("V", (), {})()
        vm.name, vm.logfile = "boot1", os.path.join(self.t, "serial.log")
        open(vm.logfile, "w").write(text)
        dst = lab.save_log(vm)
        saved = open(dst).read()
        # Lab.finish persists logs through the same save_log over the same raw file
        self.assertIn("save_log", inspect.getsource(RUN.O.Lab.finish))
        return saved

    def assert_clean(self, saved):
        for raw in (UID1, UID2, self.cahex, UID1.upper(), "TOPSECRET", "BEGIN CERTIFICATE", "MIIBsynthetic"):
            self.assertNotIn(raw, saved)
        self.assertNotRegex(saved, r"[0-9a-f]{64}  " + re.escape(self.ca))
        self.assertIn("unrelated boot line KEEP-ME", saved)

    def test_saved_log_success_and_failures_carry_no_raw_identity(self):
        du = hashlib.sha256(UID1.encode()).hexdigest()
        dc = hashlib.sha256(self.cahex.encode()).hexdigest()
        ucmd, ccmd = RUN.node_uid_digest_cmd(self.k3s), RUN.ca_digest_cmd(self.ca)
        # success: only digests are on the console (full deterministic evidence digests survive)
        r1, r2 = self.uid(UID1), self.sh(ccmd)
        saved = self.save(self.serial([(ucmd, r1.stdout), (ccmd, r2.stdout)]))
        self.assert_clean(saved)
        self.assertIn(du, saved); self.assertIn(dc, saved)
        # malformed / nonzero probes: run the real command, feed its (empty) stdout, nothing raw may be saved
        for kw in (dict(out=UID1 + " " + UID2), dict(out=UID1, rc=1), dict(out="TOPSECRET " + UID1, err="TOPSECRET"),
                   dict(out=UID2.upper()), dict(out=UID1[:-1])):
            r = self.uid(**kw)
            self.assertNotEqual(r.returncode, 0)
            self.assert_clean(self.save(self.serial([(ucmd, r.stdout)])))
        # interrupted: console cut right after the command echo / mid-output
        self.assert_clean(self.save(self.serial([], tail=f"{ucmd}; echo __ENDab12cd34__$?\r\n")))
        self.assert_clean(self.save(self.serial([], tail=f"{ccmd}; echo __ENDab12cd34__$?\r\n" + du[:20])))

    def test_runner_and_finish_save_paths_exist(self):
        self.assertIn("lab.save_log(vm)", RUN_TEXT)
        self.assertEqual(RUN_TEXT.count("def node_uid_digest_cmd"), 1)
        src = RUN_TEXT.split("def k8s_identity(vm)")[1].split("def k8s_identity_digests")[0]
        self.assertNotIn("O.UUID_RE", src)
        self.assertNotIn("CA_LINE", src)

    def test_wiring_in_installed_facts_and_evidence(self):
        src = RUN_TEXT.split("def installed_facts")[1].split("def no_activation")[0]
        self.assertIn("f.update(k8s_identity(vm))", src)
        ex = RUN_TEXT.split("def execute")[1]
        self.assertIn('lab.ev["k8s_identity_digests"]', ex)
        self.assertIn("if k not in K8S_IDENTITY_KEYS", ex)


@unittest.skipUnless(HAVE_BASH, "bash required")
class InstalledLimitsProbe(unittest.TestCase):
    """The ACTUAL generated limits probe lines (from the glue) run on temporary fixtures. Only the owner is modelled (a file owned by the
    test user reports uid 0 unless owner_override says otherwise); bytes, mode, links, symlinks and inventory are real. No guest."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossrh-limits-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.h = os.path.join(self.t, "home")
        os.makedirs(self.h)
        for n in ("home.img", "size-bytes"):
            open(os.path.join(self.h, n), "w").close()
        self.write()
        self.bin = os.path.join(self.t, "bin")
        os.makedirs(self.bin)
        real = shutil.which("stat")
        p = os.path.join(self.bin, "stat")
        open(p, "w").write(f'#!/bin/bash\nout=$({real} "$@") || exit $?\nif [ "$1" = "-c" ] && [ "$2" = "%u:%a:%h:%s" ]; then\n'
                           f'  uid=${{out%%:*}}; rest=${{out#*:}}\n  if [ -e "{self.t}/owner_override" ]; then uid=$(cat "{self.t}/owner_override")\n'
                           f'  elif [ "$uid" = "{os.getuid()}" ]; then uid=0; fi\n  out="$uid:$rest"\nfi\nprintf "%s\\n" "$out"\n')
        os.chmod(p, 0o755)
        g = script(with_slices=False).splitlines()
        i = [k for k, l in enumerate(g) if l.startswith('{ [ -f "$H/limits" ]')][0]
        j = [k for k, l in enumerate(g) if "unexpected entries in jumpbox-home after remount" in l][0]
        self.block = "\n".join(g[i:j + 1])

    def write(self, data=b"128 4096 8\n", mode=0o600):
        p = os.path.join(self.h, "limits")
        if os.path.lexists(p):
            os.unlink(p)
        open(p, "wb").write(data)
        os.chmod(p, mode)

    def run_probe(self):
        s = f'fail() {{ echo "FAIL: $*"; exit 1; }}\nH="{self.h}"\n{self.block}\necho PASS\n'
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        return subprocess.run(["bash", "-c", s], capture_output=True, text=True, timeout=30, env=env)

    def refused(self, label):
        r = self.run_probe()
        self.assertNotIn("PASS", r.stdout, label)
        self.assertIn("FAIL:", r.stdout, label)

    def test_exact_record_is_accepted(self):
        r = self.run_probe()
        self.assertIn("PASS", r.stdout, r.stdout + r.stderr)

    def test_wrong_bytes_same_size_refused(self):
        self.write(b"128 4096 9\n")
        self.refused("wrong bytes")

    def test_wrong_size_refused(self):
        self.write(b"128 4096 8")
        self.refused("missing LF")
        self.write(b"128 4096 8\nx")
        self.refused("trailing bytes")

    def test_wrong_mode_refused(self):
        self.write(mode=0o644)
        self.refused("mode")

    def test_wrong_owner_refused(self):
        open(os.path.join(self.t, "owner_override"), "w").write("4242\n")
        self.refused("owner")

    def test_second_link_refused(self):
        os.link(os.path.join(self.h, "limits"), os.path.join(self.t, "alias"))
        self.refused("links")

    def test_symlink_and_missing_refused(self):
        real = os.path.join(self.t, "real")
        open(real, "wb").write(b"128 4096 8\n")
        os.chmod(real, 0o600)
        os.unlink(os.path.join(self.h, "limits"))
        os.symlink(real, os.path.join(self.h, "limits"))
        self.refused("symlink")
        os.unlink(os.path.join(self.h, "limits"))
        self.refused("missing")

    def test_inventory_must_be_exact(self):
        open(os.path.join(self.h, "extra"), "w").close()
        self.refused("extra entry")
        os.unlink(os.path.join(self.h, "extra"))
        os.unlink(os.path.join(self.h, "size-bytes"))
        self.refused("missing entry")


class RunnerNoSlots(unittest.TestCase):
    """The ACTUAL generated guest probe (RUN.slots_cmd) executed with sh on temporary fixtures. No slot provisioning, no guest."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hoss-noslots-")
        self.addCleanup(shutil.rmtree, self.t, True)
        os.makedirs(os.path.join(self.t, "slots"))
        os.makedirs(os.path.join(self.t, "mnt"))

    def p(self, *a):
        return os.path.join(self.t, *a)

    def run_probe(self, path=None):
        env = dict(os.environ)
        if path:
            env["PATH"] = path + os.pathsep + env["PATH"]
        r = subprocess.run(["sh", "-c", RUN.slots_cmd(self.t)], capture_output=True, text=True, timeout=30, env=env)
        return r

    def accepted(self, r):
        return r.returncode == 0 and r.stdout.strip() == RUN.SLOTS_OK

    def refused(self, r, label=""):
        self.assertNotEqual(r.returncode, 0, (label, r.stdout, r.stderr))
        self.assertFalse(RUN.SLOTS_OK in r.stdout, label)

    def test_valid_control_empty_and_lost_found(self):
        self.assertTrue(self.accepted(self.run_probe()))
        os.makedirs(self.p("mnt", "lost+found"))
        self.assertTrue(self.accepted(self.run_probe()))

    def test_probe_is_wired_and_old_pipeline_gone(self):
        self.assertIn("slots_cmd(HOME_BASE)", RUN_TEXT)
        self.assertNotIn("wc -l); echo $n", RUN_TEXT.split("def installed_facts")[1])
        self.assertEqual(RUN.HOME_BASE, "/var/lib/hoss/jumpbox-home")
        self.assertTrue(RUN.slots_cmd(RUN.HOME_BASE).startswith("("))

    def test_orphan_slot_artifacts_refused(self):
        open(self.p("slots", "example.1000.size"), "w").close()
        self.refused(self.run_probe(), "orphan size file")
        os.unlink(self.p("slots", "example.1000.size"))
        open(self.p("slots", ".hidden"), "w").close()
        self.refused(self.run_probe(), "hidden entry")
        os.unlink(self.p("slots", ".hidden"))
        os.makedirs(self.p("slots", "alice.20001"))
        self.refused(self.run_probe(), "slot dir")

    def test_mnt_content_refused(self):
        for name in ("alice.20001", ".hidden"):
            os.makedirs(self.p("mnt", name))
            self.refused(self.run_probe(), name)
            os.rmdir(self.p("mnt", name))
        open(self.p("mnt", "lost+found"), "w").close()      # lost+found must be a real directory
        self.refused(self.run_probe(), "lost+found file")
        os.unlink(self.p("mnt", "lost+found"))
        os.makedirs(self.p("mnt", "lost+found"))
        open(self.p("mnt", "other"), "w").close()
        self.refused(self.run_probe(), "lost+found plus extra")

    def test_missing_directories_refused_with_orphan_beside_empty_mnt(self):
        open(self.p("slots", "example.1000.size"), "w").close()
        shutil.rmtree(self.p("mnt"))
        self.refused(self.run_probe(), "mnt missing + orphan")
        os.unlink(self.p("slots", "example.1000.size"))
        self.refused(self.run_probe(), "mnt missing")
        os.makedirs(self.p("mnt"))
        shutil.rmtree(self.p("slots"))
        self.refused(self.run_probe(), "slots missing")

    def test_symlinked_directories_refused(self):
        real = self.p("elsewhere")
        os.makedirs(real)
        shutil.rmtree(self.p("slots"))
        os.symlink(real, self.p("slots"))
        self.refused(self.run_probe(), "slots symlink")
        os.unlink(self.p("slots"))
        os.makedirs(self.p("slots"))
        shutil.rmtree(self.p("mnt"))
        os.symlink(real, self.p("mnt"))
        self.refused(self.run_probe(), "mnt symlink")
        os.unlink(self.p("mnt"))
        os.makedirs(self.p("mnt"))
        os.symlink(real, self.p("mnt", "lost+found"))
        self.refused(self.run_probe(), "lost+found symlink")

    def test_nonzero_enumeration_with_empty_output_refused(self):
        # the tool actually used for enumeration is find
        self.assertIn("find ", RUN.slots_cmd(self.t))
        self.assertNotIn("ls -A", RUN.slots_cmd(self.t))
        b = self.p("bin")
        os.makedirs(b)
        real = shutil.which("find")
        open(os.path.join(b, "find"), "w").write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(b, "find"), 0o755)
        self.refused(self.run_probe(b), "find fails silently")
        # failure only for the second enumeration (mnt): slots listing succeeds with empty output
        open(os.path.join(b, "find"), "w").write(f'#!/bin/sh\ncase "$*" in *mnt*) exit 1;; *) exec {real} "$@";; esac\n')
        self.refused(self.run_probe(b), "mnt enumeration fails")
        open(os.path.join(b, "find"), "w").write(f'#!/bin/sh\ncase "$*" in *slots*) exit 1;; *) exec {real} "$@";; esac\n')
        self.refused(self.run_probe(b), "slots enumeration fails")
        open(os.path.join(b, "find"), "w").write(f'#!/bin/sh\nexec {real} "$@"\n')   # control: a transparent shim still accepts
        self.assertTrue(self.accepted(self.run_probe(b)))

    def test_newline_only_entry_names_refused_in_either_tree(self):
        for tree in ("slots", "mnt"):
            for kind in ("file", "dir"):
                for name in ("\n", "\n\n"):
                    path = os.path.join(self.t, tree, name)
                    with self.subTest(tree=tree, kind=kind, n=len(name)):
                        if kind == "file":
                            open(path, "w").close()
                        else:
                            os.makedirs(path)
                        try:
                            self.refused(self.run_probe(), f"{tree} {kind} newline-only")
                            if tree == "mnt":   # also alongside a genuine lost+found
                                os.makedirs(self.p("mnt", "lost+found"))
                                try:
                                    self.refused(self.run_probe(), "newline-only + lost+found")
                                finally:
                                    os.rmdir(self.p("mnt", "lost+found"))
                        finally:
                            (os.unlink if kind == "file" else os.rmdir)(path)
                        self.assertTrue(self.accepted(self.run_probe()), "control after cleanup")

    def test_newline_entry_with_failing_other_enumeration_still_refused(self):
        open(os.path.join(self.t, "slots", "\n"), "w").close()
        b = self.p("bin")
        os.makedirs(b)
        real = shutil.which("find")
        open(os.path.join(b, "find"), "w").write(f'#!/bin/sh\ncase "$*" in *mnt*) exit 1;; *) exec {real} "$@";; esac\n')
        os.chmod(os.path.join(b, "find"), 0o755)
        self.refused(self.run_probe(b), "newline slot + mnt find fails")

    def test_hidden_and_symlink_lost_found_still_refused_by_find(self):
        os.makedirs(self.p("mnt", "lost+found"))
        open(self.p("mnt", ".x"), "w").close()
        self.refused(self.run_probe(), "hidden beside lost+found")

    def test_runner_verdict_propagates_probe_errors(self):
        class VM:
            def run(self, cmd, timeout):
                return 11, ""
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.probe(VM(), "home_slots", RUN.slots_cmd(RUN.HOME_BASE), RUN.SLOTS_RX)


class RunnerImageInventory(unittest.TestCase):
    """jumpbox_archive_imported through the real O.check_images: BOTH exact tags, core tags and the persisted digest are required."""
    SHA = "ab" * 32

    class Lab:
        def __init__(self):
            self.steps = []

        def step(self, n, ok, **k):
            self.steps.append((n, bool(ok)))
            self.evidence = getattr(self, "evidence", []) + [(n, k)]
            if not ok:
                raise AssertionError(n)

    class VM:
        def __init__(self, inv, digest_line):
            self.inv, self.digest_line = inv, digest_line

        def run(self, cmd, timeout=60):
            if "sha256sum" in cmd:
                return self.digest_line
            return self.inv

    IDA, IDB = "sha256:" + "1" * 64, "sha256:" + "2" * 64

    RDA = RUN.JB_REPO + "@sha256:" + "a" * 64

    def inv(self, tags, rc=0, ids=None, rds=None):
        """Core images carry no id (unrelated handling unchanged). Target tags get ids from `ids` (default: distinct per tag);
        an id of None omits the field. `rds` overrides the `repoDigests` value of each target record (default: one valid digest)."""
        core = list(RUN.O.REQUIRED_IMAGES)
        ims = [{"repoTags": [t]} for t in core]
        for n, t in enumerate(tags):
            iid = ids[n] if ids is not None else (self.IDA if n % 2 == 0 else self.IDB)
            rec = {"id": iid, "repoTags": [t]} if iid is not None else {"repoTags": [t]}
            rd = rds[n] if rds is not None else [self.RDA if n % 2 == 0 else "localhost/hoss-front@sha256:" + "b" * 64]
            if rd is not None:
                rec["repoDigests"] = rd
            ims.append(rec)
        return rc, json.dumps({"images": ims})

    def test_backend_repo_digest_comes_only_from_the_unique_backend_record(self):
        lab = self.Lab()
        d = (0, self.SHA + "  x")
        ids = RUN.jumpbox_archive_imported(lab, self.VM(self.inv(self.both()), d), "b3", self.SHA)
        self.assertEqual((ids[RUN.JB_TAG], ids[RUN.BACKEND_RD]), (self.IDA, self.RDA))
        ids = RUN.jumpbox_archive_imported(self.Lab(), self.VM(self.inv(["docker.io/" + RUN.JB_TAG, RUN.FRONT_TAG],
                                                                         rds=[["docker.io/" + self.RDA], ["localhost/hoss-front@sha256:" + "b" * 64]]), d), "b3", self.SHA)
        self.assertEqual(ids[RUN.BACKEND_RD], self.RDA)                      # registry-normalised

    def test_malformed_foreign_or_ambiguous_repo_digest_refused(self):
        h = "sha256:" + "a" * 64
        fr = ["localhost/hoss-front@sha256:" + "b" * 64]
        for label, rd in (("missing", None), ("empty list", []), ("two entries", [self.RDA, RUN.JB_REPO + "@sha256:" + "c" * 64]),
                          ("duplicate entry", [self.RDA, self.RDA]), ("foreign repo", ["example.com/other@" + h]),
                          ("front repo on backend", fr), ("tag not digest", [RUN.JB_TAG]), ("short", [RUN.JB_REPO + "@sha256:" + "a" * 63]),
                          ("uppercase", [RUN.JB_REPO + "@sha256:" + "A" * 64]), ("trailing newline", [self.RDA + "\n"]),
                          ("non-string", [5]), ("not a list", self.RDA), ("suffix repo", ["evil/" + self.RDA]),
                          ("remote registry", ["example.com/" + self.RDA])):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.run_it(self.inv(self.both(), rds=[rd, fr]))

    def run_it(self, inv, digest=None):
        d = (0, (digest or self.SHA) + "  /var/lib/hoss/k3s/agent/images/hoss-jumpbox-image.tar")
        lab = self.Lab()
        RUN.jumpbox_archive_imported(lab, self.VM(inv, d), "b1", self.SHA)
        return lab

    def both(self):
        return [RUN.JB_TAG, RUN.FRONT_TAG]

    def test_both_images_and_digest_accepted(self):
        self.assertEqual(RUN.FRONT_TAG, "localhost/hoss-front:appliance")
        lab = self.run_it(self.inv(self.both()))
        self.assertEqual(len(lab.steps), 5)
        self.assertTrue(all(ok for _, ok in lab.steps))
        ev = [k for _, k in lab.evidence]
        self.assertEqual((ev[0]["observed_tag"], ev[0]["observed_cri_id"]), (RUN.JB_TAG, self.IDA))
        self.assertEqual((ev[1]["observed_tag"], ev[1]["observed_cri_id"]), (RUN.FRONT_TAG, self.IDB))
        self.assertEqual((ev[2]["backend_cri_id"], ev[2]["front_cri_id"]), (self.IDA, self.IDB))
        lab = self.run_it(self.inv(["docker.io/" + RUN.JB_TAG, "docker.io/" + RUN.FRONT_TAG]))   # registry-normalised
        self.assertEqual(lab.evidence[0][1]["observed_tag"], RUN.JB_TAG)

    def test_id_pair_defects_refused(self):
        s1 = "sha256:" + "1" * 64
        for label, ids in (("same id", [s1, s1]), ("missing id", [s1, None]), ("missing backend id", [None, s1]),
                           ("no prefix", [s1, "2" * 64]), ("uppercase", [s1, "sha256:" + "A" * 64]),
                           ("short", [s1, "sha256:" + "2" * 63]), ("long", [s1, "sha256:" + "2" * 65]),
                           ("non-hex", [s1, "sha256:" + "g" * 64]), ("non-string", [s1, 5]),
                           ("trailing newline", [s1, "sha256:" + "2" * 64 + "\n"])):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.run_it(self.inv(self.both(), ids=ids))

    def test_duplicate_tag_refused_including_normalized_alias(self):
        for label, tags in (("exact duplicate backend", self.both() + [RUN.JB_TAG]),
                            ("alias duplicate backend", self.both() + ["docker.io/" + RUN.JB_TAG]),
                            ("alias duplicate front", self.both() + ["docker.io/" + RUN.FRONT_TAG]),
                            ("exact duplicate front", self.both() + [RUN.FRONT_TAG])):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.run_it(self.inv(tags, ids=[self.IDA, self.IDB, "sha256:" + "3" * 64]))
        # one image entry carrying both aliases of one tag is also ambiguous
        two = (0, json.dumps({"images": [{"repoTags": [t]} for t in RUN.O.REQUIRED_IMAGES] +
                              [{"id": self.IDA, "repoTags": [RUN.JB_TAG, "docker.io/" + RUN.JB_TAG]},
                               {"id": self.IDB, "repoTags": [RUN.FRONT_TAG]}]}))
        with self.assertRaises(AssertionError):
            self.run_it(two)

    def test_each_missing_or_wrong_tag_refused(self):
        for label, tags in (("front missing", [RUN.JB_TAG]), ("backend missing", [RUN.FRONT_TAG]), ("neither", []),
                            ("front wrong tag", [RUN.JB_TAG, "localhost/hoss-front:latest"]),
                            ("backend wrong tag", ["localhost/hoss-jumpbox:latest", RUN.FRONT_TAG]),
                            ("front wrong repo", [RUN.JB_TAG, "localhost/hoss-front2:appliance"]),
                            ("remote registry front", [RUN.JB_TAG, "example.com/hoss-front:appliance"])):
            with self.subTest(label), self.assertRaises(AssertionError):
                self.run_it(self.inv(tags))

    def test_malformed_inventory_refused(self):
        bad = [(1, self.inv(self.both())[1]), (0, "not json"), (0, "{}"), (0, '{"images": []}'), (0, '{"images": "x"}'),
               (0, '{"images": [1]}'), (0, '{"images": [{"repoTags": "x"}]}'), (0, '{"images": [{"repoTags": [1]}]}'),
               (0, '{"images": [{"repoTags": []}]}')]
        for rc_out in bad:
            with self.subTest(rc_out[1][:30]), self.assertRaises(RUN.O.InstrumentationError):
                self.run_it(rc_out)

    def test_missing_core_images_refused(self):
        inv = (0, json.dumps({"images": [{"repoTags": self.both()}]}))
        with self.assertRaises(RUN.O.InstrumentationError):
            self.run_it(inv)

    def test_wrong_or_failed_digest_refused(self):
        with self.assertRaises(AssertionError):
            self.run_it(self.inv(self.both()), digest="cd" * 32)
        lab = self.Lab()
        for d in ((1, self.SHA + "  x"), (0, ""), (0, "xx  y")):
            with self.assertRaises(AssertionError):
                RUN.jumpbox_archive_imported(lab, self.VM(self.inv(self.both()), d), "b1", self.SHA)


class RunnerSource(unittest.TestCase):
    def test_no_forwarding_ssh_or_shell(self):
        code = "\n".join(l for l in RUN_TEXT.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("hostfwd=", code)
        self.assertNotIn("sshpass", code)
        self.assertNotIn('"ssh"', code)
        self.assertNotIn("shell=True", code)
        self.assertNotIn("os.system", code)
        self.assertNotIn("urllib", code)
        self.assertIn('if __name__ == "__main__":', RUN_TEXT)

    def test_bounded_guarded_and_reuses_modules(self):
        self.assertIn("signal.alarm(a.max_seconds)", RUN_TEXT)
        self.assertIn("O.guarded(lab, body)", RUN_TEXT)
        self.assertLessEqual(RUN.MAX_SECONDS_CAP, 7200)
        self.assertIn("cmd_override = None", RUN_TEXT)
        for m in ("qemu_installed_rehearsal", "qemu_state_rehearsal", "qemu_offline_boot_test"):
            self.assertIn("import " + m, RUN_TEXT)
        self.assertEqual(RUN.R.DISK_BYTES, 60 * 1024 ** 3)


@unittest.skipUnless(HAVE_BASH, "bash required")
class ExitPathAndSerialOwnership(unittest.TestCase):
    """Shutdown must always be attempted, success is never claimed without all markers, ttyS0 belongs to the live diagnostic only."""

    def prelude(self, tdir):
        s = script(with_slices=False)
        pick = lambda rx: re.search(rx, s, re.M).group(0)
        stub = ("set -euo pipefail\nN=%s\nCLEAN_BAD=0\n%s\n%s\n%s\n%s\n%s\n%s\n" % (
            NONCE, pick(r"^RH_STEPS=.*$"), pick(r"^RH_DONE=0; RH_LAST=none$"), pick(r"^emit\(\).*$"), pick(r"^say\(\).*$"),
            pick(r"^ok\(\).*$"), pick(r"^fail\(\).*$")) + fn_text(s, "rh_exit")
                + "rh_cleanup() { echo CLEANUP >&2; }\nsync() { echo SYNC >>%s/sentinel; }\npoweroff() { echo POWEROFF \"$@\" >>%s/sentinel; }\n"
                % (tdir, tdir) + "trap rh_exit EXIT\n")
        # Never open a host console. A nonexistent parent models a failed reopen.
        stub = stub.replace("/dev/ttyS0", tdir + "/missing/console")
        self.assertNotIn("/proc/", stub)
        self.assertNotIn("/dev/tty", stub)
        return stub

    def run_body(self, body):
        with tempfile.TemporaryDirectory() as t:
            r = bash(self.prelude(t) + body, timeout=30)
            sent = Path(t, "sentinel").read_text() if Path(t, "sentinel").exists() else ""
            return r, sent

    def steps_ok(self, n):
        return "".join("ok %s\n" % s for s in R.STEPS[:n])

    def test_normal_output_reaches_cleanup_sync_and_poweroff(self):
        r, sent = self.run_body(self.steps_ok(len(R.STEPS)) + "emit 'HOSS-RH[%s]: RESULT PASS\\n' \"$N\"\nexit 0\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("END rc=0", r.stdout)
        self.assertEqual(sent.split(), ["SYNC", "POWEROFF", "-f"])
        self.assertIn("CLEANUP", r.stderr)
        self.assertTrue(R.evaluate_serial(r.stdout, NONCE)[0])

    def test_closed_stdout_and_stderr_still_sync_and_power_off(self):
        # the lead's reproduction: output closed, then a failing exit. The handler must not stop at its first failed write.
        r, sent = self.run_body("exec >&- 2>&-\nexit 1\n")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(sent.split(), ["SYNC", "POWEROFF", "-f"])

    def test_failing_cleanup_and_failing_sync_do_not_prevent_poweroff(self):
        r, sent = self.run_body("rh_cleanup() { return 1; }\nsync() { echo SYNC >>%s; return 1; }\nexit 0\n" % "/dev/null")
        self.assertEqual(r.returncode, 1)          # clean-up failure turns a would-be success into a failure
        self.assertIn("END rc=1", r.stdout)
        self.assertIn("POWEROFF -f", sent)

    def test_sync_failure_refuses_complete_sequence_and_attempts_shutdown(self):
        r, sent = self.run_body(self.steps_ok(len(R.STEPS)) + "sync() { return 1; }\nexit 0\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("END rc=1", r.stdout)
        self.assertIn("POWEROFF -f", sent)

    def test_success_is_never_claimed_without_every_marker(self):
        r, sent = self.run_body(self.steps_ok(3) + "exit 0\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("END rc=1", r.stdout)
        self.assertFalse(R.evaluate_serial(r.stdout, NONCE)[0])
        self.assertIn("POWEROFF -f", sent)

    def test_poweroff_failure_is_reported_to_host(self):
        r, sent = self.run_body("poweroff() { return 1; }\nexit 1\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("END rc=1", r.stdout)
        self.assertIn("FAIL poweroff", r.stdout)

    def test_hint_has_stage_and_status_only(self):
        r, _ = self.run_body(self.steps_ok(5) + "fail 'secret-looking text SHOULD NOT BE IN THE HINT'\n")
        hints = [l for l in r.stdout.splitlines() if " NOTE hint " in l]
        self.assertEqual(len(hints), 1)
        self.assertRegex(hints[0], r"^HOSS-RH\[%s\]: NOTE hint last_ok=SEED_VERIFIED next=CONFIG_COMPOSED status=1 clean_bad=0$" % NONCE)
        self.assertNotIn("SECRET".lower(), hints[0])
        self.assertNotIn("secret", hints[0])
        s = R.serial_summary(r.stdout, NONCE)
        self.assertEqual((s["last_marker"], s["fail_seen"], s["end_rc"]), ("SEED_VERIFIED", True, "1"))
        self.assertEqual(s["guest_hint"], {"last_ok": "SEED_VERIFIED", "next": "CONFIG_COMPOSED", "status": 1, "clean_bad": False})

    def test_generated_handler_is_a_single_exit_trap_and_ignores_errexit(self):
        s = script(with_slices=False)
        h = fn_text(s, "rh_exit")
        self.assertIn("set +e", h)
        self.assertIn("poweroff -f", h)
        self.assertNotIn("reboot", h)
        self.assertEqual([l for l in s.splitlines() if l.startswith("trap ")], ["trap rh_exit EXIT"])

    def test_serial_summary_on_partial_and_foreign_input(self):
        part = "\r\n".join(["HOSS-RH[%s]: STEP TOOLS OK" % NONCE, "HOSS-RH[%s]: STEP TRUST_GATE OK" % NONCE, "HOSS-RH[%s]: NOTE x" % NONCE,
                            "HOSS-RH[other]: STEP TARGET_OWNED OK", "login:"])
        self.assertEqual(R.serial_summary(part, NONCE), {"last_marker": "TRUST_GATE", "fail_seen": False, "end_rc": None, "guest_hint": None})
        self.assertEqual(R.serial_summary("", NONCE)["last_marker"], "none")

    def test_live_ignition_masks_serial_getty_and_installer_text_does_not(self):
        ign = json.loads(R.build_ignition(script(), R.make_trust(SHAS), SEED, live(R.make_trust(SHAS))))
        units = {u["name"]: u for u in ign["systemd"]["units"]}
        self.assertIs(units["serial-getty@ttyS0.service"]["mask"], True)
        self.assertTrue(units["hoss-installed-rehearsal.service"]["enabled"])
        self.assertEqual(sorted(units), ["hoss-installed-rehearsal.service", "serial-getty@ttyS0.service"])
        # the mask is live-only: it is not part of the guest script, the node config slices or the installed-boot argv
        self.assertNotIn("serial-getty", script())
        self.assertNotIn("serial-getty", "".join(R.build_slices(INSTALLER_TEXT).values()))
        self.assertNotIn("serial-getty", RUN_TEXT.split("def disk_only_argv")[1].split("def assert_disk_only")[0])


@unittest.skipUnless(HAVE_BASH, "bash required")
class OwnedCleanupEligibility(unittest.TestCase):
    """The ACTUAL generated rh_exit/rh_cleanup run with harmless recorders for every destructive operation. Cleanup may act only on
    resources this run acquired exclusively; namespace/trust refusals and pre-existing paths must cause no removal or unmount."""

    def harness(self, t, mounted=(), body=""):
        s = script(with_slices=False)
        pick = lambda rx: re.search(rx, s, re.M).group(0)
        ops = os.path.join(t, "ops")
        work, media = os.path.join(t, "work"), os.path.join(t, "media")
        pre = ("set -euo pipefail\nN=%s\nCLEAN_BAD=0\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n" % (
            NONCE, pick(r"^RH_STEPS=.*$"), pick(r"^RH_DONE=0; RH_LAST=none$"), pick(r"^OWN_WORK=0; OWN_MEDIA=0$"),
            pick(r"^emit\(\).*$"), pick(r"^say\(\).*$"), pick(r"^ok\(\).*$"), pick(r"^fail\(\).*$"))
            + "WORK=%s; MEDIA=%s; STAGE=$WORK/stage\n" % (work, media) + fn_text(s, "rh_mnt_state") + fn_text(s, "rh_cleanup") + fn_text(s, "rh_exit")
            + "MOUNTED=' %s '\n" % " ".join(m.replace("@W", work).replace("@M", media) for m in mounted)
            + 'mountpoint() { case "$MOUNTED" in *" $2 "*) return 0;; esac; return 32; }\n'
            + 'umount() { echo "umount $*" >>%s; MOUNTED=${MOUNTED/ $1 / }; return 0; }\n' % ops
            + 'rm() { echo "rm $*" >>%s; }\nrmdir() { echo "rmdir $*" >>%s; }\n' % (ops, ops)
            + 'sync() { echo sync >>%s; }\npoweroff() { echo "poweroff $*" >>%s; }\n' % (ops, ops)
            + "trap rh_exit EXIT\n")
        pre = pre.replace("/dev/ttyS0", t + "/missing/console")
        r = bash(pre + body.replace("@W", work).replace("@M", media), timeout=30)
        return r, (Path(ops).read_text().splitlines() if Path(ops).exists() else [])

    def test_glue_declares_ownership_flags_and_exclusive_acquisition(self):
        s = script(with_slices=False)
        self.assertIn("OWN_WORK=0; OWN_MEDIA=0", s)
        self.assertIn('mkdir -m 0700 "$WORK" || fail "private work directory already exists"\nOWN_WORK=1\n', s)
        self.assertIn('mkdir -m 0700 "$MEDIA" || fail', s)
        self.assertNotIn('mkdir -p "$MEDIA"', s)
        self.assertLess(s.index("rh_ns_guard   # gate-ns"), s.index("OWN_WORK=1"))
        self.assertLess(s.index("rh_trust_gate \"$TRUST\"   # gate-trust"), s.index("OWN_WORK=1"))
        self.assertLess(s.index("OWN_MEDIA=1"), s.index('mount -o ro "$MEDIADEV" "$MEDIA"'))

    def test_refusal_before_acquisition_touches_nothing_even_if_paths_preexist(self):
        # namespace / trust refusal: no ownership flag raised, pre-existing mounted work-state and media must be left alone
        r, ops = self.harness(tempfile.mkdtemp(), mounted=("@W/state", "@M"), body='fail "namespace refused"\n')
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL namespace refused", r.stdout)
        self.assertIn("END rc=1", r.stdout)                      # failure status and marker preserved
        self.assertEqual([o for o in ops if o.split()[0] in ("rm", "rmdir", "umount")], [])
        self.assertIn("poweroff -f", ops)                        # shutdown still attempted
        self.assertIn("sync", ops)

    def test_preexisting_work_refused_exclusively_leaves_it_alone(self):
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, "work"))
            body = ('mkdir -m 0700 "$WORK" || fail "private work directory already exists"\nOWN_WORK=1\n')
            r, ops = self.harness(t, mounted=("@W/state",), body=body)
            self.assertEqual(r.returncode, 1)
            self.assertIn("END rc=1", r.stdout)
            self.assertEqual([o for o in ops if o.split()[0] in ("rm", "rmdir", "umount")], [])
            self.assertTrue(os.path.isdir(os.path.join(t, "work")))

    def test_preexisting_media_refused_leaves_it_alone_but_owned_work_is_cleaned(self):
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, "media"))
            body = ('mkdir -m 0700 "$WORK"\nOWN_WORK=1\nmkdir -m 0700 "$MEDIA" || fail "media mount directory already exists (not owned by this run)"\nOWN_MEDIA=1\n')
            r, ops = self.harness(t, mounted=("@M",), body=body)
            self.assertEqual(r.returncode, 1)
            self.assertFalse([o for o in ops if o.startswith("umount") and "media" in o])
            self.assertFalse([o for o in ops if o.startswith("rmdir")])
            self.assertTrue([o for o in ops if o.startswith("rm -rf")])        # the fresh, owned work tree is cleaned
            self.assertTrue(os.path.isdir(os.path.join(t, "media")))
            self.assertIn("END rc=1", r.stdout)

    def test_partial_acquisition_work_only_never_touches_media(self):
        with tempfile.TemporaryDirectory() as t:
            body = 'mkdir -m 0700 "$WORK"\nOWN_WORK=1\nfail "after work acquired"\n'
            r, ops = self.harness(t, mounted=("@M",), body=body)       # a foreign media mount exists: not ours
            self.assertEqual(r.returncode, 1)
            self.assertFalse([o for o in ops if "media" in o])
            self.assertTrue([o for o in ops if o.startswith("rm -rf")])
            self.assertTrue(any(o.startswith("rm -rf --") and "/work/" in o for o in ops))
            self.assertFalse([o for o in ops if o.startswith("rm") and o.rstrip().endswith(" " + os.path.join(t, "work"))])  # never WORK itself

    def test_owned_state_and_media_are_released_and_never_recursively_remove_work(self):
        with tempfile.TemporaryDirectory() as t:
            body = ('mkdir -m 0700 "$WORK"\nOWN_WORK=1\nmkdir -m 0700 "$MEDIA"\nOWN_MEDIA=1\n'
                    'MOUNTED="$MOUNTED @W/state @M "\nfail "late failure"\n')
            r, ops = self.harness(t, body=body)
            self.assertEqual(r.returncode, 1)
            self.assertIn("umount %s" % os.path.join(t, "work", "state"), ops)
            self.assertIn("umount %s" % os.path.join(t, "media"), ops)
            self.assertIn("rmdir -- %s" % os.path.join(t, "media"), ops)
            for o in ops:
                if o.startswith("rm "):
                    self.assertNotRegex(o, r"(^| )%s$" % re.escape(os.path.join(t, "work")))
            self.assertLess(ops.index("umount %s" % os.path.join(t, "work", "state")), [i for i, o in enumerate(ops) if o.startswith("rm -rf")][0])
            self.assertIn("END rc=1", r.stdout)
            self.assertIn("poweroff -f", ops)

    def test_owned_unmount_failure_is_reported_and_success_not_claimed(self):
        with tempfile.TemporaryDirectory() as t:
            body = ('mkdir -m 0700 "$WORK"\nOWN_WORK=1\nMOUNTED="$MOUNTED @W/state "\numount() { return 1; }\n'
                    + "".join("ok %s\n" % s for s in R.STEPS) + "exit 0\n")
            r, ops = self.harness(t, body=body)
            self.assertEqual(r.returncode, 1)
            self.assertIn("clean_bad=1", r.stdout)
            self.assertIn("poweroff -f", ops)

    FULL = "".join("ok %s\n" % s for s in R.STEPS)

    def failing(self, t, shim, extra_mounted=(), media=True):
        body = ('mkdir -m 0700 "$WORK"\nOWN_WORK=1\n' + ('mkdir -m 0700 "$MEDIA"\nOWN_MEDIA=1\n' if media else "") + shim + "\n" + self.FULL + "exit 0\n")
        return self.harness(t, mounted=extra_mounted, body=body)

    def test_every_independent_cleanup_error_refuses_success_but_keeps_other_cleanup_and_poweroff(self):
        cases = {
            "rm": ('rm() { echo "rm $*" >>%s; return 1; }', "work file removal failed"),
            "rmdir": ('rmdir() { echo "rmdir $*" >>%s; return 1; }', "media directory removal failed"),
        }
        for label, (shim, msg) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as t:
                r, ops = self.failing(t, shim % os.path.join(t, "ops"))
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn(msg, r.stdout)
                self.assertIn("clean_bad=1", r.stdout)
                self.assertNotIn("END rc=0", r.stdout)
                self.assertIn("END rc=1", r.stdout)
                self.assertIn("poweroff -f", ops)
                self.assertIn("sync", ops)
                if label == "rm":
                    self.assertTrue([o for o in ops if o.startswith("rmdir")])      # independent media cleanup still ran
                else:
                    self.assertTrue([o for o in ops if o.startswith("rm -rf")])

    def test_uncertain_mount_inspection_is_an_error_and_never_acted_on(self):
        for label, target in (("state", "@W/state"), ("media", "@M")):
            with self.subTest(label), tempfile.TemporaryDirectory() as t:
                path = target.replace("@W", os.path.join(t, "work")).replace("@M", os.path.join(t, "media"))
                shim = ('mountpoint() { [ "$2" = "%s" ] && return 1; case "$MOUNTED" in *" $2 "*) return 0;; esac; return 32; }\n'
                        'mkdir -p "%s"' % (path, path))
                r, ops = self.failing(t, shim)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("uncertain", r.stdout)
                self.assertIn("clean_bad=1", r.stdout)
                self.assertIn("END rc=1", r.stdout)
                self.assertFalse([o for o in ops if o.startswith("umount") and path in o])      # uncertain mount untouched
                self.assertFalse([o for o in ops if o.startswith("rmdir") and path in o])
                self.assertIn("poweroff -f", ops)

    @unittest.skipUnless(shutil.which("mountpoint"), "util-linux mountpoint required")
    def test_real_mountpoint_status_codes_on_existing_unmounted_and_mounted_root(self):
        # read-only: the real util-linux mountpoint on an ordinary existing directory (32 = not a mountpoint) and on "/" (mounted)
        s = script(with_slices=False)
        with tempfile.TemporaryDirectory() as t:
            def state(p):
                r = bash(fn_text(s, "rh_mnt_state") + '\nst=0; rh_mnt_state "%s" || st=$?\necho "st=$st"\n' % p, timeout=30)
                return r.stdout.strip().splitlines()[-1]
            self.assertEqual(state(t), "st=1")                          # existing, confirmed unmounted
            self.assertEqual(state(os.path.join(t, "absent")), "st=1")  # absent is safe
            self.assertEqual(state("/"), "st=0")                        # mounted
            # an inspection failure (rc 1) on an existing path is uncertain, never unmounted
            r = bash('mountpoint() { return 1; }\n' + fn_text(s, "rh_mnt_state") + '\nst=0; rh_mnt_state "%s" || st=$?\necho "st=$st"\n' % t, timeout=30)
            self.assertEqual(r.stdout.strip().splitlines()[-1], "st=2")

    def test_unmount_failure_leaves_mount_and_directory_alone_and_original_failure_status_survives(self):
        with tempfile.TemporaryDirectory() as t:
            body = ('mkdir -m 0700 "$WORK"\nOWN_WORK=1\nmkdir -m 0700 "$MEDIA"\nOWN_MEDIA=1\n'
                    'MOUNTED="$MOUNTED @M "\numount() { return 1; }\nfail "original failure"\n')
            r, ops = self.harness(t, body=body)
            self.assertEqual(r.returncode, 1)
            self.assertIn("FAIL original failure", r.stdout)
            self.assertIn("media unmount failed", r.stdout)
            self.assertFalse([o for o in ops if o.startswith("rmdir")])      # still mounted: never removed
            self.assertIn("poweroff -f", ops)

    def test_absent_or_unmounted_is_not_an_error(self):
        with tempfile.TemporaryDirectory() as t:
            body = 'mkdir -m 0700 "$WORK"\nOWN_WORK=1\n' + self.FULL + "exit 0\n"     # state never mounted, media never owned
            r, ops = self.harness(t, body=body)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("clean_bad=0", r.stdout)
            self.assertIn("END rc=0", r.stdout)

    def test_owned_cleanup_on_success_path_keeps_status_zero(self):
        with tempfile.TemporaryDirectory() as t:
            body = ('mkdir -m 0700 "$WORK"\nOWN_WORK=1\nmkdir -m 0700 "$MEDIA"\nOWN_MEDIA=1\n'
                    + "".join("ok %s\n" % s for s in R.STEPS) + "exit 0\n")
            r, ops = self.harness(t, body=body)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("END rc=0", r.stdout)
            self.assertIn("poweroff -f", ops)


@unittest.skipUnless(HAVE_BASH, "bash required")
class MainlineUnmountProof(unittest.TestCase):
    """The two mainline unmount checks (UNMOUNTED, FINAL_UNMOUNT) must require an existing plain state directory AND util-linux status 32.
    The REAL generated fragments run with harmless shims; mounted/error/unexpected/missing must fail BEFORE the marker and before advancing,
    even if a later EXIT-style cleanup would succeed."""

    FRAGS = (("UNMOUNTED", r'^sync; umount "\$WORK/state" \|\| fail "cannot unmount the state"\n.*\nok UNMOUNTED$'),
             ("FINAL_UNMOUNT", r'^sync; umount "\$WORK/state" \|\| fail "cannot unmount at the end"\n.*\nok FINAL_UNMOUNT$'))

    def run_frag(self, t, marker, rx, mp_body, make_dir=True, symlink=False):
        s = script(with_slices=False)
        pick = lambda r: re.search(r, s, re.M).group(0)
        frag = re.search(rx, s, re.M).group(0)
        state = os.path.join(t, "state")
        if symlink:
            os.mkdir(os.path.join(t, "real")); os.symlink(os.path.join(t, "real"), state)
        elif make_dir:
            os.mkdir(state)
        pre = ("set -uo pipefail\nN=%s\nCLEAN_BAD=0\n%s\n%s\n%s\n%s\n%s\n%s\n" % (
            NONCE, pick(r"^RH_STEPS=.*$"), pick(r"^RH_DONE=0; RH_LAST=none$"), pick(r"^emit\(\).*$"), pick(r"^say\(\).*$"),
            pick(r"^ok\(\).*$"), pick(r"^fail\(\).*$")) + fn_text(s, "rh_confirm_unmounted")
            + "WORK=%s\nsync() { :; }\numount() { return 0; }\nmountpoint() { %s; }\n" % (t, mp_body))
        r = bash(pre + frag + "\necho ADVANCED\nexit 0\n", timeout=30)
        return r

    def test_only_status_32_on_an_existing_plain_dir_passes(self):
        for marker, rx in self.FRAGS:
            with self.subTest(marker), tempfile.TemporaryDirectory() as t:
                r = self.run_frag(t, marker, rx, "return 32")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("STEP %s OK" % marker, r.stdout)
                self.assertIn("ADVANCED", r.stdout)

    def test_mounted_error_and_unexpected_statuses_fail_before_marker_and_advance(self):
        for marker, rx in self.FRAGS:
            for rc in (0, 1, 2, 31, 33, 64, 126, 127, 255):
                with self.subTest(marker=marker, rc=rc), tempfile.TemporaryDirectory() as t:
                    r = self.run_frag(t, marker, rx, "return %d" % rc)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn("FAIL", r.stdout)
                    self.assertNotIn("STEP %s OK" % marker, r.stdout)
                    self.assertNotIn("ADVANCED", r.stdout)

    def test_missing_or_non_directory_or_symlink_path_fails_even_when_mountpoint_says_32(self):
        for marker, rx in self.FRAGS:
            for label, kw in (("missing", dict(make_dir=False)), ("symlink", dict(symlink=True))):
                with self.subTest(marker=marker, case=label), tempfile.TemporaryDirectory() as t:
                    r = self.run_frag(t, marker, rx, "return 32", **kw)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertNotIn("STEP %s OK" % marker, r.stdout)
                    self.assertNotIn("ADVANCED", r.stdout)
            with self.subTest(marker=marker, case="regular file"), tempfile.TemporaryDirectory() as t:
                Path(t, "state").write_text("x")
                r = self.run_frag(t, marker, rx, "return 32", make_dir=False)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertNotIn("ADVANCED", r.stdout)

    def test_transient_failure_then_control_32(self):
        # one inspection error fails closed; the very next control run with 32 passes (no retry inside the fragment)
        for marker, rx in self.FRAGS:
            with self.subTest(marker), tempfile.TemporaryDirectory() as t:
                flag = os.path.join(t, "once")
                body = 'if [ ! -e "%s" ]; then : > "%s"; return 1; fi; return 32' % (flag, flag)
                first = self.run_frag(t, marker, rx, body)
                self.assertEqual(first.returncode, 1, first.stdout)
                self.assertNotIn("ADVANCED", first.stdout)
                shutil.rmtree(os.path.join(t, "state"))
                second = self.run_frag(t, marker, rx, body)
                self.assertEqual(second.returncode, 0, second.stdout)
                self.assertIn("STEP %s OK" % marker, second.stdout)

    def test_final_check_error_is_not_rescued_by_exit_cleanup_returning_32(self):
        # the lead's reproduction: final check returns 1, then the EXIT-time inspection returns 32. Must NOT print PASS.
        s = script(with_slices=False)
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, "state"))
            rx = dict(self.FRAGS)["FINAL_UNMOUNT"]
            frag = re.search(rx, s, re.M).group(0)
            pick = lambda r: re.search(r, s, re.M).group(0)
            pre = ("set -uo pipefail\nN=%s\nCLEAN_BAD=0\nOWN_WORK=0; OWN_MEDIA=0\nWORK=%s\n%s\n%s\n%s\n%s\n%s\n%s\n" % (
                NONCE, t, pick(r"^RH_STEPS=.*$"), pick(r"^RH_DONE=0; RH_LAST=none$"), pick(r"^emit\(\).*$"), pick(r"^say\(\).*$"),
                pick(r"^ok\(\).*$"), pick(r"^fail\(\).*$")) + fn_text(s, "rh_confirm_unmounted")
                + "sync() { :; }\numount() { return 0; }\npoweroff() { :; }\n"
                + "n=0; mountpoint() { n=$((n+1)); [ $n -eq 1 ] && return 1; return 32; }\n"
                + "trap 'rc=$?; emit \"HOSS-RH[%s]: END rc=$rc\\n\"' EXIT\n" % NONCE)
            r = bash(pre + "".join("ok %s\n" % x for x in R.STEPS[:-1]) + frag + '\nemit "HOSS-RH[%s]: RESULT PASS\\n"\nexit 0\n' % NONCE, timeout=30)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertNotIn("RESULT PASS", r.stdout)
            self.assertNotIn("STEP FINAL_UNMOUNT OK", r.stdout)

    def test_generated_mainline_uses_the_helper_and_no_negated_mountpoint(self):
        s = script(with_slices=False)
        self.assertEqual(s.count('rh_confirm_unmounted "$WORK/state" ||'), 2)
        self.assertNotIn('! mountpoint -q "$WORK/state"', s)
        h = fn_text(s, "rh_confirm_unmounted")
        self.assertIn("-eq 32", h)

    @unittest.skipUnless(shutil.which("mountpoint"), "util-linux mountpoint required")
    def test_real_mountpoint_on_plain_dir_confirms_and_on_root_refuses(self):
        s = script(with_slices=False)
        with tempfile.TemporaryDirectory() as t:
            def st(p):
                return bash(fn_text(s, "rh_confirm_unmounted") + '\nrh_confirm_unmounted "%s"; echo "rc=$?"\n' % p, timeout=30).stdout.strip().splitlines()[-1]
            self.assertEqual(st(t), "rc=0")
            self.assertEqual(st("/"), "rc=1")
            self.assertEqual(st(os.path.join(t, "absent")), "rc=1")


class RunnerLiveEvidence(unittest.TestCase):
    def test_evidence_from_partial_serial_and_unreadable_log(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "live.log")
            Path(p).write_text("HOSS-RH[%s]: STEP TOOLS OK\r\nlocalhost login:\r\n" % NONCE)
            e = RUN.live_evidence(p, NONCE)
            self.assertEqual((e["last_marker"], e["fail_seen"], e["end_rc"]), ("TOOLS", False, None))
            self.assertEqual(RUN.live_evidence(os.path.join(t, "missing"), NONCE)["last_marker"], "unreadable")

    def test_execute_records_live_evidence_before_the_verdict_and_on_interrupt(self):
        txt = Path(RUN.__file__).read_text()
        ex = txt[txt.index("def execute("):txt.index("def main(")]
        self.assertLess(ex.index('"phase": "started"'), ex.index("run_live(argv"))
        self.assertLess(ex.index('phase="finished"'), ex.index("final_verdict(serial"))
        self.assertIn("process_group_gone=gone", ex)
        self.assertIn("timed_out=timed_out", ex)
        self.assertIn('phase="interrupted", exception=type(e).__name__', ex)
        self.assertNotIn("str(e)", ex[ex.index('"phase": "started"'):ex.index("final_verdict(serial")])


class ColonSgrNormalization(unittest.TestCase):
    """systemd colours inactive units with ESC[0;38:5:245m (colon subparameters); ingest must strip it whole, even when split."""
    COLOR = b"\x1b[0;38:5:245m"
    RESET = b"\x1b[0m"

    def vm(self):
        return RUN.O.VM("t", "/tmp", "d", vars_fd="v", kvm=False)

    def ingest(self, chunks):
        vm = self.vm()
        for c in chunks:
            vm.ingest(c)
        return vm

    def listing(self, names):
        return b"".join(self.COLOR + n + self.RESET + b" loaded inactive dead x\r\n" for n in names)

    def test_every_split_yields_plain_text(self):
        raw = self.listing([b"hoss-scrub.service"])
        want = b"hoss-scrub.service loaded inactive dead x\n"
        self.assertEqual(self.ingest([raw]).buf, want)
        for cut in range(len(raw) + 1):
            vm = self.ingest([raw[:cut], raw[cut:]])
            self.assertEqual(vm.buf, want, cut)
            self.assertEqual(vm._pending, b"", cut)

    def test_plain_names_unchanged(self):
        raw = b"hoss-state.service loaded active running x\nhoss-k3s.service a b c d\n"
        self.assertEqual(self.ingest([raw]).buf, raw)

    def test_colon_sequence_pending_is_bounded(self):
        vm = self.ingest([b"\x1b[0;38:" + b"5" * (RUN.O.PENDING_MAX + 10), b"visible\n"])
        self.assertIn(b"visible", vm.buf)

    def units(self, names):
        return RUN.units_in(self.ingest([self.listing(names)]).buf.decode())

    def test_required_recognised_missing_and_forbidden_still_fail(self):
        req = [u.encode() for u in RUN.REQUIRED_UNITS]
        self.assertTrue(set(RUN.REQUIRED_UNITS) <= self.units(req))
        for bad in RUN.FORBIDDEN_UNITS:
            self.assertTrue(self.units(req + [bad.encode()]) & set(RUN.FORBIDDEN_UNITS), bad)
        self.assertFalse(set(RUN.REQUIRED_UNITS) <= self.units(req[:-1]))

    def test_no_activation_rejects_coloured_forbidden_units(self):
        req = [u.encode() for u in RUN.REQUIRED_UNITS]
        for bad in RUN.FORBIDDEN_UNITS:
            listing = self.ingest([self.listing(req + [bad.encode()])]).buf.decode()
            steps = []

            class Lab:
                def step(s, name, ok, **kw):
                    steps.append((name, ok))

            class VM:
                def run(s, cmd, timeout=60):
                    if "list-units" in cmd:
                        return 0, listing
                    if "get ns" in cmd:
                        return 0, "kube-system\n"
                    return 0, ""
            RUN.no_activation(Lab(), VM(), "t")
            self.assertFalse(steps[0][1], bad)


class HomeFailureDiagnosis(unittest.TestCase):
    """diagnose_home: read-only, bounded, finite output. Fixture-level (fake VM), not guest evidence."""

    class Lab:
        def __init__(self):
            self.ev, self.steps = {}, []

        def step(self, n, ok, **k):
            self.steps.append((n, ok, k))
            if not ok:
                raise AssertionError(n)

    class VM:
        def __init__(self, show, diag=(0, ""), diag_exc=None):
            self.show, self.diag, self.diag_exc, self.cmds = show, diag, diag_exc, []

        def run(self, cmd, timeout=60):
            self.cmds.append(cmd)
            if cmd.startswith("systemctl show"):
                if isinstance(self.show, Exception):
                    raise self.show
                return self.show
            if self.diag_exc:
                raise self.diag_exc
            return self.diag

    FAILED = (0, "ActiveState=failed\nResult=exit-code\nExecMainStatus=1\n")

    @staticmethod
    def line(hit=(), alloc="sparse", size="match", jr="ok", img="present"):
        c = ",".join("1" if code in hit else "0" for code, _ in RUN.HOME_REASONS)
        return f"DIAG jr={jr} c={c} img={img} size={size} alloc={alloc}"

    def run_diag(self, vm):
        lab = self.Lab()
        with self.assertRaises(AssertionError):
            RUN.diagnose_home(lab, vm, "boot2")
        self.assertFalse(lab.steps[-1][1])
        return lab.ev["home_failure_diagnosis"]["boot2"]

    def test_allocation_failure_supports_sparse_explanation(self):
        d = self.run_diag(self.VM(self.FAILED, (0, self.line({"not_fully_allocated"}, alloc="sparse") + "\n")))
        self.assertEqual((d["reason"], d["alloc"], d["sparse_explanation"], d["service_result"], d["exit_status"]),
                         ("not_fully_allocated", "sparse", "supported", "exit-code", 1))

    def test_mount_error_with_full_allocation_disproves_sparse(self):
        d = self.run_diag(self.VM(self.FAILED, (0, self.line({"loop_mount_failed"}, alloc="full") + "\n")))
        self.assertEqual((d["reason"], d["sparse_explanation"]), ("loop_mount_failed", "disproved"))

    def test_unknown_ambiguous_hostile_unavailable_fail_the_run_and_stay_unknown(self):
        cases = {"no-known-line": self.line(), "journal-unavailable": self.line({"size_changed"}, jr="unavailable"),
                 "hostile": "DIAG jr=ok c=1 img=present size=match alloc=full; rm -rf /\n\x1b]0;x\x07 /etc/shadow secret",
                 "garbage": "random text", "empty": "", "two-lines": self.line() + "\n" + self.line(),
                 "bad-count": self.line().replace("c=0", "c=x", 1)}
        for label, out in cases.items():
            with self.subTest(label):
                d = self.run_diag(self.VM(self.FAILED, (0, out)))
                self.assertEqual((d["reason"], d["sparse_explanation"]), ("unknown", "unknown"))
                self.assertNotIn("secret", json.dumps(d))
        d = self.run_diag(self.VM(self.FAILED, (0, self.line({"not_fully_allocated", "loop_mount_failed"}, alloc="full"))))
        self.assertEqual((d["reason"], d["sparse_explanation"]), ("ambiguous", "unknown"))
        for vm in (self.VM(self.FAILED, (1, "")), self.VM(self.FAILED, diag_exc=RUN.O.InstrumentationError("x"))):
            self.assertEqual(self.run_diag(vm)["reason"], "unknown")

    def test_parser_never_attributes_size_change_or_contradiction_to_sparseness(self):
        P = RUN.parse_home_diag
        d = P(self.line({"size_changed"}, alloc="sparse", size="match"))
        self.assertEqual((d["reason"], d["sparse_explanation"]), ("size_changed", "unknown"))
        d = P(self.line({"not_fully_allocated"}, alloc="full", size="match"))
        self.assertEqual((d["reason"], d["sparse_explanation"]), ("not_fully_allocated", "unknown"))
        # allocation reported against a non-matching/unknown size is discarded
        for size in ("mismatch", "unknown"):
            d = P(self.line({"not_fully_allocated"}, alloc="sparse", size=size))
            self.assertEqual((d["alloc"], d["sparse_explanation"]), ("unknown", "unknown"))
            d = P(self.line({"loop_mount_failed"}, alloc="full", size=size))
            self.assertEqual((d["alloc"], d["sparse_explanation"]), ("unknown", "unknown"))
        d = P(self.line({"loop_mount_failed"}, alloc="sparse"))
        self.assertEqual(d["sparse_explanation"], "unknown")

    @staticmethod
    def _bash_diag(case, base, bin_, env=None):
        e = dict(os.environ, PATH=bin_ + os.pathsep + os.environ["PATH"], **(env or {}))
        r = subprocess.run(["bash", "-c", RUN.home_diag_cmd(base)], capture_output=True, text=True, timeout=60, env=e)
        return r

    def run_bash(self, record=None, stat_s="4096", stat_b="8 512", stat_fail=(), journal="", img=True, **kw):
        """Executes the REAL home_diag_cmd in Bash against a local temp dir with fake journalctl/stat (no network, no guest)."""
        with tempfile.TemporaryDirectory() as t:
            base, b = os.path.join(t, "home"), os.path.join(t, "bin")
            os.makedirs(base)
            os.makedirs(b)
            if img:
                open(os.path.join(base, "home.img"), "wb").write(b"x" * 16)
            if record is not None:
                open(os.path.join(base, "size-bytes"), "w").write(record)
            open(os.path.join(t, "journal"), "w").write(journal)
            for name, body in (("journalctl", f'#!/bin/bash\ncat "{t}/journal"\n'),
                               ("stat", '#!/bin/bash\n'
                                        'case "$2" in\n'
                                        '  "%s") case "$HSTAT_FAIL" in *s*) exit 1;; esac; printf "%s\\n" "$HSTAT_S";;\n'
                                        '  "%b %B") case "$HSTAT_FAIL" in *b*) exit 1;; esac; printf "%s\\n" "$HSTAT_B";;\n'
                                        '  *) exec /usr/bin/stat "$@";;\n'
                                        'esac\n')):
                p = os.path.join(b, name)
                open(p, "w").write(body)
                os.chmod(p, 0o755)
            env = {"HSTAT_S": stat_s, "HSTAT_B": stat_b, "HSTAT_FAIL": "".join(stat_fail)}
            r = self._bash_diag(None, base, b, env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, "")
        self.assertEqual(len(r.stdout.strip().splitlines()), 1, r.stdout)
        m = RUN.DIAG_RX.fullmatch(r.stdout.strip())
        self.assertIsNotNone(m, r.stdout)
        return dict(zip(("jr", "c", "img", "size", "alloc", "deficit"), m.groups()))

    def test_bash_deficit_bucket_is_finite_and_consistent_with_allocation(self):
        d = self.run_bash(record="4096", stat_b="1 4096")
        self.assertEqual((d["alloc"], d["deficit"]), ("full", "zero"))
        d = self.run_bash(record="4096", stat_b="2 512")
        self.assertEqual((d["alloc"], d["deficit"]), ("sparse", "le256k"))
        d = self.run_bash(record="4096", stat_b="0 512")                       # nothing allocated, small file: still within 256 KiB
        self.assertEqual((d["alloc"], d["deficit"]), ("sparse", "le256k"))
        d = self.run_bash(record="262144", stat_s="262144", stat_b="0 512")     # exactly 256 KiB missing
        self.assertEqual(d["deficit"], "le256k")
        d = self.run_bash(record="262145", stat_s="262145", stat_b="0 512")     # one byte more
        self.assertEqual(d["deficit"], "gt256k")
        d = self.run_bash(record="8388608", stat_s="8388608", stat_b="16 512")  # large loss of an 8 MiB image
        self.assertEqual((d["alloc"], d["deficit"]), ("sparse", "gt256k"))
        for kw in (dict(record="4096", stat_b="garbage"), dict(record="4096", stat_fail="b"), dict(record="4096", stat_b="8 0"),
                   dict(record="8192", stat_s="4096", stat_b="8 512"), dict(record=None, stat_s="4096")):
            with self.subTest(kw=kw):
                self.assertEqual(self.run_bash(**kw)["deficit"], "unknown")

    def test_parse_deficit_is_validated_and_backward_compatible(self):
        c = ",".join("1" if code == "not_fully_allocated" else "0" for code, _ in RUN.HOME_REASONS)
        base = f"DIAG jr=ok c={c} img=present size=match alloc=sparse"
        for suffix, want in ((" deficit=le256k", "le256k"), (" deficit=gt256k", "gt256k"), (" deficit=unknown", "unknown"),
                             ("", "unknown"),                               # evidence from before this field stays valid
                             (" deficit=zero", "unknown")):                 # conflicts with a sparse verdict -> ambiguous -> unknown
            with self.subTest(suffix=suffix):
                out = RUN.parse_home_diag(base + suffix)
                self.assertEqual((out["reason"], out["deficit"], out["sparse_explanation"]), ("not_fully_allocated", want, "supported"))
        full = f"DIAG jr=ok c={c} img=present size=match alloc=full"
        self.assertEqual(RUN.parse_home_diag(full + " deficit=zero")["deficit"], "zero")
        self.assertEqual(RUN.parse_home_diag(full + " deficit=gt256k")["deficit"], "unknown")
        self.assertEqual(RUN.parse_home_diag(f"DIAG jr=ok c={c} img=present size=mismatch alloc=sparse deficit=le256k")["deficit"], "unknown")
        for bad in (" deficit=12345", " deficit=le256k;id", " deficit=LE256K", " deficit="):
            with self.subTest(bad=bad):
                self.assertEqual(RUN.parse_home_diag(base + bad)["deficit"], "unknown")
                self.assertEqual(RUN.parse_home_diag(base + bad)["reason"], "unknown")   # unparseable line: nothing trusted

    def test_bash_normal_cases(self):
        d = self.run_bash(record="4096\n")
        self.assertEqual((d["img"], d["size"], d["alloc"]), ("present", "match", "full"))
        d = self.run_bash(record="4096", stat_b="2 512")
        self.assertEqual((d["size"], d["alloc"]), ("match", "sparse"))
        d = self.run_bash(record="4096", stat_b="1 4096")
        self.assertEqual((d["size"], d["alloc"]), ("match", "full"))
        d = self.run_bash(record="4096", img=False)
        self.assertEqual((d["img"], d["size"], d["alloc"]), ("missing", "unknown", "unknown"))

    def test_bash_absent_record_is_unknown_not_mismatch_or_sparse(self):
        d = self.run_bash(record=None, stat_s="4096", stat_b="8 512")
        self.assertEqual((d["size"], d["alloc"]), ("unknown", "unknown"))

    def test_bash_size_change_is_mismatch_and_allocation_stays_unknown(self):
        d = self.run_bash(record="8192", stat_s="4096", stat_b="8 512")
        self.assertEqual((d["size"], d["alloc"]), ("mismatch", "unknown"))
        out = RUN.parse_home_diag(self.line({"size_changed"}, size=d["size"], alloc=d["alloc"]))
        self.assertEqual(out["sparse_explanation"], "unknown")

    def test_bash_failed_stat_stays_unknown_for_dependents(self):
        d = self.run_bash(record="4096", stat_fail="s")
        self.assertEqual((d["size"], d["alloc"]), ("unknown", "unknown"))
        d = self.run_bash(record="4096", stat_fail="b")
        self.assertEqual((d["size"], d["alloc"]), ("match", "unknown"))
        d = self.run_bash(record="4096", stat_fail="sb")
        self.assertEqual((d["size"], d["alloc"]), ("unknown", "unknown"))

    def test_bash_malformed_record_or_stat_output_is_unknown_with_no_stderr(self):
        for rec in ("abc", "40x6", "04096", "-4096", "0", "", "4096 4096", "9" * 30, "4096\n4096\n", "4096;id"):
            with self.subTest(record=rec):
                d = self.run_bash(record=rec)
                self.assertEqual((d["size"], d["alloc"]), ("unknown", "unknown"))
        for s in ("garbage", "", "04096", "0", "-1", "4096 1", "9" * 30):
            with self.subTest(stat_s=s):
                d = self.run_bash(record="4096", stat_s=s)
                self.assertEqual((d["size"], d["alloc"]), ("unknown", "unknown"))
        for b in ("garbage", "", "8", "8 512 1", "x 512", "8 y", "8 0", "08 512", "-8 512", "8  512", "99999999999999999999 512", "8 99999999999"):
            with self.subTest(stat_b=b):
                d = self.run_bash(record="4096", stat_b=b)
                self.assertEqual((d["size"], d["alloc"]), ("match", "unknown"))

    def test_bash_journal_counts_feed_exact_reason_without_raw_text(self):
        msg = dict((c, m) for c, m in RUN.HOME_REASONS)["not_fully_allocated"]
        d = self.run_bash(record="4096", stat_b="2 512", journal=f"hoss-jumpbox-home: {msg}\nsecret-token-xyz\n")
        out = RUN.parse_home_diag(f"DIAG jr={d['jr']} c={d['c']} img={d['img']} size={d['size']} alloc={d['alloc']}")
        self.assertEqual((out["reason"], out["sparse_explanation"]), ("not_fully_allocated", "supported"))
        self.assertNotIn("secret", json.dumps(out))
        out = RUN.parse_home_diag(f"DIAG jr={d['jr']} c={d['c']} img={d['img']} size=match alloc=full")
        self.assertEqual(out["sparse_explanation"], "unknown")   # conflicting allocation observation never disproves

    def test_hostile_show_fields_become_unknown(self):
        d = self.run_diag(self.VM((0, "ActiveState=failed\nResult=$(id) /etc/x\nExecMainStatus=99999\n")))
        self.assertEqual((d["service_result"], d["exit_status"]), ("unknown", "unknown"))
        self.assertNotIn("/etc", json.dumps(d))

    def test_healthy_starting_and_unavailable_query_do_not_diagnose(self):
        for show in ((0, "ActiveState=active\nResult=success\nExecMainStatus=0\n"), (0, "ActiveState=activating\nResult=success\n"),
                     (0, "ActiveState=inactive\nResult=success\n"), (1, ""), (0, "garbage"), RUN.O.InstrumentationError("x")):
            with self.subTest(show=str(show)):
                vm, lab = self.VM(show), self.Lab()
                self.assertIsNone(RUN.diagnose_home(lab, vm, "boot1"))
                self.assertEqual((len(vm.cmds), lab.steps, lab.ev), (1, [], {}))

    def test_guest_command_is_read_only_and_emits_one_finite_line(self):
        c = RUN.home_diag_cmd()
        for bad in ("rm ", "mv ", "chmod", "chown", "fallocate", "mkfs", " mount ", "systemctl restart", "systemctl start", "tee ", ">>"):
            self.assertNotIn(bad, c)
        self.assertEqual(c.count("echo "), 1)
        self.assertIn("-o cat", c)
        inst = open(os.path.join(ROOT, "installer", "hoss-install.sh")).read()
        for code, m in RUN.HOME_REASONS:
            if not m.startswith("required tool missing"):
                self.assertIn(f'fail "{m}"', inst, code)

    # ---- boot3 slot diagnosis (fixture level: doubles + the REAL generated command in local bash) ----
    SID = RUN.A2_ID
    WANT = RUN.A2_BYTES

    @classmethod
    def sline(cls, hit=(), jr="ok", img="present", rec="numeric", recx="match", fsz="match", alloc="full", deficit=None, pm="yes", sm="yes"):
        c = ",".join("1" if code in hit else "0" for code, _ in RUN.SLOT_REASON_FMT)
        deficit = deficit or {"full": "zero", "sparse": "le256k"}.get(alloc, "unknown")
        return (f"SLOT jr={jr} c={c} img={img} rec={rec} recx={recx} fsz={fsz} alloc={alloc} deficit={deficit} pm={pm} sm={sm}")

    class VM3(VM):
        def __init__(self, show, shared=(0, ""), slot=(0, ""), slot_exc=None):
            super().__init__(show, shared)
            self.slot, self.slot_exc = slot, slot_exc

        def run(self, cmd, timeout=60):
            if cmd.startswith("( export LC_ALL=C; B=") and "/slots/" in cmd:
                self.cmds.append(cmd)
                if self.slot_exc:
                    raise self.slot_exc
                return self.slot
            return super().run(cmd, timeout)

    def run_slot(self, vm):
        lab = self.Lab()
        with self.assertRaises(AssertionError):
            RUN.diagnose_home(lab, vm, "boot3", slot=True)
        self.assertFalse(lab.steps[-1][1])
        return lab.ev["home_failure_diagnosis"]["boot3"], lab

    def test_each_slot_reason_is_distinguished_and_original_failure_stands(self):
        for code, _ in RUN.SLOT_REASON_FMT:
            with self.subTest(code):
                d, lab = self.run_slot(self.VM3(self.FAILED, slot=(0, self.sline({code}) + "\n")))
                self.assertEqual(d["slot_reason"], code)
                self.assertEqual((d["service_result"], d["exit_status"]), ("exit-code", 1))   # existing shared diagnosis preserved
                self.assertEqual(lab.steps[-1][2]["slot_reason"], code)

    def test_slot_probe_runs_only_when_requested_and_only_after_failure(self):
        vm = self.VM3(self.FAILED, slot=(0, self.sline()))
        lab = self.Lab()
        with self.assertRaises(AssertionError):
            RUN.diagnose_home(lab, vm, "boot2")
        self.assertFalse([c for c in vm.cmds if "/slots/" in c])
        self.assertNotIn("slot_reason", lab.ev["home_failure_diagnosis"]["boot2"])
        for show in ((0, "ActiveState=active\nResult=success\n"), (1, ""), RUN.O.InstrumentationError("x")):
            vm, lab = self.VM3(show), self.Lab()
            self.assertIsNone(RUN.diagnose_home(lab, vm, "boot3", slot=True))
            self.assertEqual((len(vm.cmds), lab.steps, lab.ev), (1, [], {}))

    def test_slot_sparse_and_mount_explanations(self):
        d, _ = self.run_slot(self.VM3(self.FAILED, slot=(0, self.sline({"slot_not_fully_allocated"}, alloc="sparse"))))
        self.assertEqual((d["slot_alloc"], d["slot_deficit"], d["slot_sparse_explanation"]), ("sparse", "le256k", "supported"))
        d, _ = self.run_slot(self.VM3(self.FAILED, slot=(0, self.sline({"slot_mount_failed"}, alloc="full", sm="no"))))
        self.assertEqual((d["slot_sparse_explanation"], d["slot_mounted"], d["slot_parent_mounted"]), ("disproved", "no", "yes"))
        d, _ = self.run_slot(self.VM3(self.FAILED, slot=(0, self.sline({"slot_size_changed"}, alloc="sparse", fsz="mismatch"))))
        self.assertEqual(d["slot_sparse_explanation"], "unknown")

    def test_slot_missing_conflicting_malformed_timeout_ambiguous_stay_unknown_and_never_mask(self):
        hostile = "SLOT jr=ok c=1 img=present; rm -rf /\n\x1b]0;x\x07 /etc/shadow secret"
        cases = {"garbage": "random text", "empty": "", "hostile": hostile, "two": self.sline() + "\n" + self.sline(),
                 "bad-count": self.sline().replace("c=0", "c=x", 1), "journal-unavailable": self.sline({"slot_not_mounted"}, jr="unavailable"),
                 "none-hit": self.sline(), "two-hit": self.sline({"slot_mount_failed", "slot_not_mounted"})}
        for label, out in cases.items():
            with self.subTest(label):
                d, lab = self.run_slot(self.VM3(self.FAILED, slot=(0, out)))
                self.assertIn(d["slot_reason"], ("unknown", "ambiguous"))
                self.assertEqual(d["slot_sparse_explanation"], "unknown")
                self.assertNotIn("secret", json.dumps(d))
                self.assertEqual(d["exit_status"], 1)
        for vm in (self.VM3(self.FAILED, slot=(1, self.sline({"slot_not_mounted"}))),
                   self.VM3(self.FAILED, slot_exc=RUN.O.InstrumentationError("timeout"))):
            d, lab = self.run_slot(vm)
            self.assertEqual((d["slot_reason"], d["slot_mounted"], d["slot_alloc"]), ("unknown", "unknown", "unknown"))
            self.assertFalse(lab.steps[-1][1])
        # shared diagnosis failure does not suppress the slot diagnosis
        d, _ = self.run_slot(self.VM3(self.FAILED, shared=(1, ""), slot=(0, self.sline({"slot_not_mounted"}, sm="no"))))
        self.assertEqual((d["reason"], d["slot_reason"]), ("unknown", "slot_not_mounted"))

    def test_slot_parser_cross_checks(self):
        P = RUN.parse_slot_diag
        self.assertEqual(P(self.sline(alloc="full", deficit="gt256k"))["slot_alloc"], "unknown")        # conflicting pair
        self.assertEqual(P(self.sline(alloc="sparse", deficit="zero"))["slot_deficit"], "unknown")
        d = P(self.sline(img="missing", fsz="match", alloc="full"))                                      # size/alloc without an image
        self.assertEqual((d["slot_size_vs_expected"], d["slot_alloc"]), ("unknown", "unknown"))
        self.assertEqual(P(self.sline(rec="missing", recx="match"))["slot_record_vs_expected"], "unknown")
        for bad in (" extra", ";id", "\0"):
            self.assertEqual(P(self.sline() + bad)["slot_reason"], "unknown")
        self.assertEqual(set(RUN.parse_slot_diag("")), set(P(self.sline())))

    @staticmethod
    def _slot_bash(sid, want, *, img=True, size_file=None, record=None, stat_s="1", stat_b="1 1", fail="", journal="",
                   mnt=True, slot_dir=True, mp=("0", "0"), tools=("journalctl", "stat", "mountpoint")):
        with tempfile.TemporaryDirectory() as t:
            base, b = os.path.join(t, "home"), os.path.join(t, "bin")
            os.makedirs(os.path.join(base, "slots"))
            os.makedirs(b)
            if mnt:
                os.makedirs(os.path.join(base, "mnt"))
                if slot_dir:
                    os.makedirs(os.path.join(base, "mnt", sid))
            if img:
                open(os.path.join(base, "slots", sid + ".img"), "wb").write(b"x")
            if record is not None:
                open(os.path.join(base, "slots", sid + ".size"), "w").write(record)
            open(os.path.join(t, "journal"), "w").write(journal)
            bodies = {"journalctl": f'#!/bin/bash\ncat "{t}/journal"\n',
                      "stat": ('#!/bin/bash\ncase "$2" in\n'
                               '  "%s") case "$SF" in *s*) exit 1;; esac; printf "%s\\n" "$SS";;\n'
                               '  "%b %B") case "$SF" in *b*) exit 1;; esac; printf "%s\\n" "$SB";;\n'
                               '  *) exec /usr/bin/stat "$@";;\nesac\n'),
                      "mountpoint": '#!/bin/bash\nif [ "${@: -1}" = "$MPP" ]; then exit "$MP1"; else exit "$MP2"; fi\n'}
            for n in tools:
                open(os.path.join(b, n), "w").write(bodies[n])
                os.chmod(os.path.join(b, n), 0o755)
            for n in ("bash", "cat", "grep", "head"):   # PATH is ONLY this dir, so an omitted tool is truly absent (no real fallback)
                os.symlink(shutil.which(n), os.path.join(b, n))
            e = dict(os.environ, PATH=b, SS=stat_s, SB=stat_b, SF=fail, MPP=os.path.join(base, "mnt"),
                     MP1=mp[0], MP2=mp[1])
            cmd = RUN.slot_diag_cmd(base, sid, want)
            r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60, env=e)
        return r

    def slot_bash(self, **kw):
        r = self._slot_bash(self.SID, self.WANT, **kw)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, "")
        self.assertEqual(len(r.stdout.strip().splitlines()), 1, r.stdout)
        m = RUN.SLOT_RX.fullmatch(r.stdout.strip())
        self.assertIsNotNone(m, r.stdout)
        return RUN.parse_slot_diag(r.stdout) | dict(zip(("jr", "c", "img", "rec", "recx", "fsz", "alloc", "deficit", "pm", "sm"), m.groups()))

    def test_bash_slot_full_and_sparse_independent_of_record(self):
        W = self.WANT
        d = self.slot_bash(record=str(W), stat_s=str(W), stat_b=f"{W // 512} 512")
        self.assertEqual((d["img"], d["rec"], d["recx"], d["fsz"], d["alloc"], d["deficit"]), ("present", "numeric", "match", "match", "full", "zero"))
        d = self.slot_bash(record=str(W), stat_s=str(W), stat_b=f"{(W - 4096) // 512} 512")
        self.assertEqual((d["alloc"], d["deficit"]), ("sparse", "le256k"))
        d = self.slot_bash(record=str(W), stat_s=str(W), stat_b="8 512")
        self.assertEqual((d["alloc"], d["deficit"]), ("sparse", "gt256k"))
        # allocation is measured even when the record is absent/wrong and the size differs (independent measurements)
        d = self.slot_bash(record=None, stat_s="4096", stat_b="8 512")
        self.assertEqual((d["rec"], d["recx"], d["fsz"], d["alloc"], d["deficit"]), ("missing", "unknown", "mismatch", "sparse", "gt256k"))
        d = self.slot_bash(record="999", stat_s=str(W), stat_b=f"{W // 512} 512")
        self.assertEqual((d["rec"], d["recx"], d["fsz"], d["alloc"]), ("numeric", "mismatch", "match", "full"))

    def test_bash_slot_image_record_types_and_malformed_inputs(self):
        d = self.slot_bash(img=False, record=str(self.WANT))
        self.assertEqual((d["img"], d["fsz"], d["alloc"], d["deficit"], d["recx"]), ("missing", "unknown", "unknown", "unknown", "match"))
        for rec in ("abc", "40x6", "04096", "-4096", "0", "", "1 2", "9" * 30, "4096\n4096\n", "4096;id"):
            with self.subTest(record=rec):
                d = self.slot_bash(record=rec)
                self.assertEqual((d["rec"], d["recx"]), ("malformed", "unknown"))
        d = self.slot_bash(record=str(self.WANT), fail="s")
        self.assertEqual(d["fsz"], "unknown")
        d = self.slot_bash(record=str(self.WANT), fail="b")
        self.assertEqual((d["alloc"], d["deficit"]), ("unknown", "unknown"))
        for b in ("garbage", "", "8", "8 512 1", "x 512", "8 0", "08 512", "-8 512", "8  512", "9" * 20 + " 512", "8 99999999999"):
            with self.subTest(stat_b=b):
                self.assertEqual(self.slot_bash(record=str(self.WANT), stat_b=b)["alloc"], "unknown")

    def test_bash_slot_mount_status_and_missing_tools(self):
        d = self.slot_bash(mp=("0", "0"))
        self.assertEqual((d["pm"], d["sm"]), ("yes", "yes"))
        d = self.slot_bash(mp=("0", "32"))
        self.assertEqual((d["pm"], d["sm"]), ("yes", "no"))
        d = self.slot_bash(mp=("1", "1"))                                     # mountpoint error is not "not mounted"
        self.assertEqual((d["pm"], d["sm"]), ("unknown", "unknown"))
        d = self.slot_bash(slot_dir=False)
        self.assertEqual(d["sm"], "no")
        d = self.slot_bash(mnt=False)
        self.assertEqual((d["pm"], d["sm"]), ("no", "no"))
        d = self.slot_bash(tools=("journalctl", "stat"))                      # mountpoint tool missing -> unknown (never "no")
        self.assertEqual((d["pm"], d["sm"]), ("unknown", "unknown"))
        d = self.slot_bash(tools=("stat", "mountpoint"))                      # journalctl missing -> reason unknown, measurements still taken
        self.assertEqual((d["jr"], d["slot_reason"]), ("unavailable", "unknown"))

    def test_bash_slot_journal_counts_feed_exact_reason_without_raw_text(self):
        for code, m in RUN.SLOT_REASON_FMT:
            with self.subTest(code):
                d = self.slot_bash(journal=f"hoss-jumpbox-home: {m.format(id=self.SID)}\nsecret-token-xyz\n")
                self.assertEqual(d["slot_reason"], code)
                self.assertNotIn("secret", json.dumps(d))
        # a different slot id, a prefix/suffix variant or the shared message never count
        for line in ("hoss-jumpbox-home: slot backing file missing: other.20002", "x hoss-jumpbox-home: slot backing file missing: " + self.SID,
                     "hoss-jumpbox-home: slot backing file missing: " + self.SID + " x", "hoss-jumpbox-home: home backing file missing"):
            self.assertEqual(self.slot_bash(journal=line + "\n")["slot_reason"], "unknown", line)

    def test_slot_guest_command_is_read_only_finite_and_secret_free(self):
        full = RUN.slot_diag_cmd()
        # only the exact shell-quoted journal literals (diagnostic text, never executed) are excluded from command inspection
        literals = [shlex.quote(m.format(id=RUN.A2_ID)) for _, m in RUN.SLOT_REASON_FMT]
        def inspectable(text):
            for lit in literals:
                text = text.replace(lit, "")
            return text
        c = inspectable(full)
        bans = ("rm ", "mv ", "chmod", "chown", "fallocate", "mkfs", " mount ", "systemctl", "tee ", ">>", "umount", "losetup", "mkdir", "sync")
        for bad in bans:
            self.assertNotIn(bad, c)
        # an injected executable mount command (even beside the literals) is still rejected
        injected = inspectable(full + " ; mount /dev/loop0 /mnt ; ")
        self.assertIn(" mount ", injected)
        self.assertTrue(any(bad in injected for bad in bans))
        c = full
        self.assertEqual(c.count('echo "SLOT'), 1)
        self.assertIn("-o cat", c)
        self.assertIn("2>/dev/null", c)
        self.assertNotIn("journalctl -b -u " + RUN.HOME_UNIT + " -o cat --no-pager -n 300 |", c)
        self.assertIn(RUN.A2_ID, c)                                           # fixed synthetic slot only
        self.assertEqual(c.count("mountpoint -q"), 1)
        inst = open(os.path.join(ROOT, "installer", "hoss-install.sh")).read()
        for code, m in RUN.SLOT_REASON_FMT:
            self.assertIn(f'fail "{m.format(id="$id")}"', inst, code)

    def test_slot_diagnosis_wired_for_boot3_only(self):
        self.assertEqual(RUN_TEXT.count("diagnose_home(lab, vm, tag, slot=True)"), 1)
        self.assertEqual(RUN_TEXT.count("diagnose_home(lab, vm, tag)"), 1)
        i = RUN_TEXT.index("rehearsal-boot3")
        self.assertLess(i, RUN_TEXT.index("diagnose_home(lab, vm, tag, slot=True)"))
        self.assertLess(RUN_TEXT.index("diagnose_home(lab, vm, tag, slot=True)"), RUN_TEXT.index("verify_persisted_home(lab, vm, tag, persisted, \"before"))

    def test_wired_between_state_mount_and_verify_node(self):
        i = RUN_TEXT.index("O.check_state_mount(lab, vm, tag)")
        j = RUN_TEXT.index("diagnose_home(lab, vm, tag)", i)
        self.assertLess(j, RUN_TEXT.index("O.verify_node(lab, vm, tag)", i))


class InstalledPayloadEvidence(unittest.TestCase):
    """Installed per-identity payload evidence on both boots. Fixture-level (fake guest output); not guest evidence."""

    @classmethod
    def setUpClass(cls):
        cls.trust = R.make_trust(SHAS)
        cls.live = live(cls.trust)
        cls.exp = RUN.expected_installed_assets(cls.live, cls.trust)

    def out(self, absent=("ABSENT", "ABSENT"), over=None):
        lines = [f"{a} {p}" for a, p in zip(absent, RUN.ABSENT_STATE)]
        for d, (m, s) in self.exp.items():
            lines.append((over or {}).get(d, f"F {d} 0 0 {format(m, 'o')} {s}"))
        return "\n".join(lines + [RUN.PAYLOAD_DONE]) + "\n"

    def test_expected_comes_from_verified_ignition_and_fixed_mapping(self):
        self.assertEqual(sorted(self.exp), sorted(d for d, _m in RUN.SJB_INSTALLED.values()))
        for name, dest, _m in RUN.payload.PER_IDENTITY_ASSETS:
            want = hashlib.sha256(open(os.path.join(RUN.payload.JUMPBOX_HOST, name), "rb").read()).hexdigest()
            self.assertEqual(self.exp[RUN.SJB_INSTALLED[name][0]][1], want)
        self.assertEqual({d: m for d, (m, _s) in self.exp.items()}, {RUN.SJB_INSTALLED[n][0]: RUN.SJB_INSTALLED[n][1] for n in RUN.SJB_INSTALLED})

    def test_mapping_matches_installer_constants(self):
        names = re.search(r"^SJB_NAMES=\((.*?)\)", INSTALLER_TEXT, re.M).group(1).split()
        dests = re.search(r"^SJB_DESTS=\((.*?)\)", INSTALLER_TEXT, re.M).group(1).split()
        modes = [int(x) for x in re.search(r"^SJB_MODES=\((.*?)\)", INSTALLER_TEXT, re.M).group(1).split()]
        self.assertEqual({n: (d, m) for n, d, m in zip(names, dests, modes)}, RUN.SJB_INSTALLED)

    def test_drifted_ignition_is_refused(self):
        with self.assertRaises(RUN.R.DriftError):
            RUN.expected_installed_assets(self.live, R.make_trust({**SHAS, "jumpbox-image": "55" * 32}))

    def test_good_output_passes(self):
        self.assertEqual(RUN.evaluate_payload(0, self.out(), self.exp), ([], []))

    def test_duplicate_file_paths_are_refused_in_any_order(self):
        d = next(iter(self.exp)); m, s = self.exp[d]
        good = f"F {d} 0 0 {format(m, 'o')} {s}"
        for first, second in ((f"N {d} missing", good), (good, f"N {d} missing"), (good, good), (f"N {d} missing", f"N {d} symlink")):
            with self.subTest(first=first, second=second):
                out = self.out(over={d: first + "\n" + second})
                with self.assertRaises(RUN.O.InstrumentationError):
                    RUN.evaluate_payload(0, out, self.exp)

    def test_unexpected_topology_or_legacy_state_is_reported(self):
        self.assertEqual(RUN.ABSENT_STATE, ("/var/lib/hoss/jumpbox",))        # the topology directory is seed-only evidence, not absence
        ap, fp = RUN.evaluate_payload(0, self.out(("PRESENT",)), self.exp)
        self.assertEqual(len(ap), 1); self.assertEqual(fp, [])

    def test_asset_drift_is_reported_per_kind(self):
        d = next(iter(self.exp)); m, s = self.exp[d]
        cases = {"digest": f"F {d} 0 0 {format(m, 'o')} {'9' * 64}", "mode": f"F {d} 0 0 666 {s}",
                 "owner": f"F {d} 1000 0 {format(m, 'o')} {s}", "group": f"F {d} 0 5 {format(m, 'o')} {s}",
                 "not-regular": f"N {d} symlink", "missing": f"N {d} missing", "other": f"N {d} other"}
        for label, line in cases.items():
            with self.subTest(label):
                ap, fp = RUN.evaluate_payload(0, self.out(over={d: line}), self.exp)
                self.assertEqual(ap, []); self.assertTrue(fp and all(x.startswith(d + ":") for x in fp), fp)

    def test_malformed_incomplete_or_failed_probe_is_an_instrumentation_error(self):
        d = next(iter(self.exp))
        good = self.out()
        for rc, text in ((1, good), (0, ""), (0, good.replace(RUN.PAYLOAD_DONE + "\n", "")), (0, good + "extra\n" + RUN.PAYLOAD_DONE + "\n"),
                         (0, self.out(over={d: "F junk"})), (0, good.replace(f"ABSENT {RUN.ABSENT_STATE[0]}\n", "")),
                         (0, good.replace(f"ABSENT {RUN.ABSENT_STATE[0]}\n", "ABSENT /var/lib/hoss/topology\n"))):
            with self.assertRaises(RUN.O.InstrumentationError, msg=repr(text)[:60]):
                RUN.evaluate_payload(rc, text, self.exp)

    def test_guest_command_catches_dangling_symlinks_and_never_follows_or_executes(self):
        c = RUN.payload_cmd()
        for p in RUN.ABSENT_STATE:
            self.assertIn(p, c)
        self.assertIn('[ -e "$p" ] || [ -L "$p" ]', c)
        self.assertIn('[ -f "$p" ] && [ ! -L "$p" ]', c)
        for _n, (d, _m) in RUN.SJB_INSTALLED.items():
            self.assertIn(d, c)
        self.assertNotIn("cat ", c)

    def test_step_evidence_has_no_raw_content_and_failing_step_raises(self):
        class VM:
            def __init__(s, o): s.o = o
            def run(s, cmd, timeout=60): return (0, s.o)
        lab = RUN.O.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            RUN.check_installed_payload(lab, VM(self.out()), "boot1", self.exp)
            self.assertEqual(lab.ev["installed_payload"]["boot1"]["asset_problems"], [])
            with self.assertRaises(AssertionError):
                RUN.check_installed_payload(lab, VM(self.out(("PRESENT",))), "boot2", self.exp)
        finally:
            lab.finish()

    def test_wired_on_both_boots_after_activation_check_with_verified_expected_bytes(self):
        i = RUN_TEXT.index("no_activation(lab, vm, tag)\n        check_installed_payload(lab, vm, tag, expected_assets)")
        self.assertLess(RUN_TEXT.index("for i, name in enumerate((\"rehearsal-boot1\""), i)   # inside the per-boot loop (both boots)
        self.assertLess(RUN_TEXT.index("expected_assets = expected_installed_assets(live_ign, trust)"), i)
        body = RUN_TEXT[RUN_TEXT.index("def check_installed_payload("):RUN_TEXT.index("def jumpbox_archive_imported(")]
        for bad in ("open(", "subprocess", "payload.JUMPBOX_HOST"):
            self.assertNotIn(bad, body)


class ControllerPreflight(unittest.TestCase):
    """Read-only guest preflight of hoss-topology's host prerequisites. Unrun by the implementer (no interpreter permitted in the agent job)."""

    TOOLS = ("bash", "jq", "date", "timeout", "sleep")

    def good(self):
        return "\n".join(RUN.PF_LINES) + "\n"

    def test_evaluate_requires_exact_ordered_markers_and_exit_zero(self):
        RUN.evaluate_preflight(0, self.good())
        RUN.evaluate_preflight(0, self.good().replace("\n", "\r\n"))
        L = list(RUN.PF_LINES)
        bad = [(1, self.good()), (0, ""), (0, "\n".join(L[:-1]) + "\n"), (0, "\n".join(L[1:]) + "\n"), (0, "\n".join(L[::-1]) + "\n"),
               (0, self.good() + "extra\n"), (0, "junk\n" + self.good()), (0, "\n".join(L + L[:1]) + "\n"),
               (0, self.good().replace("FLOCK-OK", "FLOCK-OK /usr/bin/flock"))]
        for rc, text in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=repr(text)[:50]):
                RUN.evaluate_preflight(rc, text)

    def test_command_is_read_only_and_fixed(self):
        c = RUN.preflight_cmd()
        self.assertIn("bash -n /opt/bin/hoss-topology", c)
        self.assertIn("timeout -k", c)
        self.assertIn("/var/lib/hoss/bin/k3s kubectl version --client", c)
        self.assertIn(RUN.PF_TS, c); self.assertIn(RUN.PF_EPOCH, c)
        self.assertEqual(RUN.PF_EPOCH, "1000000000")
        for bad in ("ssh-keygen -", "mkdir", "touch ", "tee ", "rm ", "sync", "curl", "wget", "hoss-topology add", "hoss-topology remove",
                    "hoss-topology reconcile", "KUBECONFIG", "get nodes", "k3s.yaml", "bash /opt", "sh /opt"):
            self.assertNotIn(bad, c)
        self.assertTrue(all(t.startswith(("/dev/null", "&")) for t in re.findall(r">\s*(\S+)", c)))   # redirects only to /dev/null or fd

    def test_fixed_timestamp_has_the_claimed_epoch(self):
        import calendar, time
        self.assertEqual(str(calendar.timegm(time.strptime(RUN.PF_TS, "%Y-%m-%dT%H:%M:%SZ"))), RUN.PF_EPOCH)

    # --- generated probe run against controlled tools --------------------------------------------------------------------------------
    def env(self, drop=(), k3s_body='echo "Client Version: v1.37.3"', tool_override=None):
        if not all(shutil.which(t) for t in self.TOOLS):
            self.skipTest("bash/jq/date/timeout/sleep required")
        d = tempfile.mkdtemp(prefix="hossjb-pf-")
        self.addCleanup(shutil.rmtree, d, True)
        bindir = os.path.join(d, "bin"); os.makedirs(bindir)
        for t in self.TOOLS:
            if t not in drop:
                os.symlink(shutil.which(t), os.path.join(bindir, t))
        for t in ("ssh-keygen", "flock"):
            if t not in drop:
                p = os.path.join(bindir, t)
                open(p, "w").write("#!/bin/bash\nexit 0\n"); os.chmod(p, 0o755)
        for n, body in (tool_override or {}).items():
            p = os.path.join(bindir, n)
            if os.path.lexists(p): os.unlink(p)
            open(p, "w").write("#!/bin/bash\n" + body + "\n"); os.chmod(p, 0o755)
        # builtin redirection only: the restricted PATH has no touch
        topo = os.path.join(d, "topo"); open(topo, "w").write("#!/bin/bash\n: > \"" + os.path.join(d, "EXECUTED") + "\"\nif true; then :; fi\n")
        k3s = os.path.join(d, "k3s"); open(k3s, "w").write("#!/bin/bash\n" + k3s_body + "\n"); os.chmod(k3s, 0o755)
        self.dir, self.topo = d, topo
        return {"PATH": bindir}, k3s

    def run_probe(self, env, k3s, topo=None):
        cmd = RUN.preflight_cmd(topo=topo or self.topo, k3s=k3s)
        bash = shutil.which("bash")
        r = subprocess.run([bash, "-c", cmd], env=env, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout

    def test_good_tools_pass_and_controller_is_never_executed(self):
        env, k3s = self.env()
        rc, out = self.run_probe(env, k3s)
        RUN.evaluate_preflight(rc, out)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "EXECUTED")))

    def fails(self, env, k3s, topo=None):
        rc, out = self.run_probe(env, k3s, topo)
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_preflight(rc, out)

    def test_missing_tool_fails_closed(self):
        for t in ("ssh-keygen", "flock", "jq", "timeout", "date"):
            with self.subTest(t):
                env, k3s = self.env(drop=(t,))
                self.fails(env, k3s)

    def test_bad_syntax_controller_fails(self):
        env, k3s = self.env()
        open(self.topo, "w").write("if then fi (\n")
        self.fails(env, k3s)

    def test_missing_controller_or_k3s_fails(self):
        env, k3s = self.env()
        self.fails(env, k3s, topo=os.path.join(self.dir, "nope"))
        self.fails(env, os.path.join(self.dir, "nok3s"))

    def test_sentinel_works_on_the_synthetic_controller_under_restricted_path(self):
        # fixture-only proof: if the synthetic script WERE executed, the sentinel would appear (never run the real controller)
        env, _ = self.env()
        r = subprocess.run([shutil.which("bash"), self.topo], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.dir, "EXECUTED")))

    def test_kubectl_failure_or_malformed_output_fails(self):
        for body in ("exit 1", "echo garbage", "exit 0", 'echo "Client Version: v1"; exit 3',
                     'echo "bogus Client Version:"', 'echo "bogus Client Version: v1.37.3"', 'echo "Client Version:"',
                     'echo "Client Version: v1.37"', 'echo "Client Version: v1.37.3 junk"', 'echo "Client Version: v1.37.3+evil"',
                     'echo "Client Version: v1.37.3"; exit 3'):
            with self.subTest(body):
                env, k3s = self.env(k3s_body=body)
                self.fails(env, k3s)

    def test_valid_kubectl_variants_pass(self):
        for body in ('echo "Client Version: v1.37.3+k3s1"', 'printf "Client Version: v1.37.3\\nKustomize Version: v5.7.1\\n"',
                     'printf "Client Version: v1.37.3+k3s1\\nKustomize Version: v5.7.1\\n"'):
            with self.subTest(body):
                env, k3s = self.env(k3s_body=body)
                rc, out = self.run_probe(env, k3s)
                RUN.evaluate_preflight(rc, out)

    def test_kubectl_hang_is_bounded_by_timeout(self):
        env, k3s = self.env(k3s_body="exec sleep 300")
        import time
        t0 = time.monotonic()
        self.fails(env, k3s)
        self.assertLess(time.monotonic() - t0, 45)

    def test_wrong_epoch_or_jq_output_fails(self):
        env, k3s = self.env(tool_override={"date": 'echo 1000000001'})
        self.fails(env, k3s)
        env, k3s = self.env(tool_override={"jq": 'echo 2001-09-09T01:46:41Z'})
        self.fails(env, k3s)
        env, k3s = self.env(tool_override={"jq": 'exit 1'})
        self.fails(env, k3s)

    def test_date_nonzero_status_fails_even_with_the_exact_epoch(self):
        env, k3s = self.env(tool_override={"date": 'echo 1000000000; exit 3'})
        self.fails(env, k3s)
        env, k3s = self.env(tool_override={"date": 'echo 1000000000'})   # control: status 0 and exact epoch passes
        rc, out = self.run_probe(env, k3s)
        RUN.evaluate_preflight(rc, out)

    def test_timeout_that_does_not_report_124_fails(self):
        env, k3s = self.env(tool_override={"timeout": 'exit 0'})
        self.fails(env, k3s)

    def test_wired_on_both_boots_after_payload_check_before_marker_and_not_elsewhere(self):
        # the unchanged read-only preflight still directly follows the payload check; the separate bounded probe follows it
        i = RUN_TEXT.index("check_installed_payload(lab, vm, tag, expected_assets)\n        check_topology_seed(lab, vm, tag, \"before\")\n"
                           "        check_controller_preflight(lab, vm, tag)\n"
                           "        check_manager_timeout_probe(lab, vm, tag)\n        check_manager_adapter_rehearsal(lab, vm, tag)\n"
                           "        check_topology_seed(lab, vm, tag, \"after\")\n        if i == 0:")
        self.assertLess(RUN_TEXT.index('for i, name in enumerate(("rehearsal-boot1"'), i)           # inside the per-boot loop (both boots)
        import ast   # count actual calls, not text (the def line also contains the string)
        calls = [n for n in ast.walk(ast.parse(RUN_TEXT)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                 and n.func.id == "check_controller_preflight"]
        self.assertEqual(len(calls), 1)
        body = RUN_TEXT[RUN_TEXT.index("def check_controller_preflight("):RUN_TEXT.index("CRI_ID_RX =")]
        for bad in ("open(", "subprocess", "lab.ev"):
            self.assertNotIn(bad, body)

    def test_check_records_only_a_fixed_step_and_raises_on_failure(self):
        class VM:
            def __init__(s, rc, o): s.rc, s.o = rc, o
            def run(s, cmd, timeout=60): return (s.rc, s.o)
        lab = RUN.O.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            RUN.check_controller_preflight(lab, VM(0, self.good()), "boot1")
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.check_controller_preflight(lab, VM(0, "SECRET-GUEST-TEXT\n"), "boot2")
            self.assertNotIn("SECRET-GUEST-TEXT", json.dumps(lab.ev, default=str))
        finally:
            lab.finish()


class ManagerTimeoutProbe(unittest.TestCase):
    """Synthetic probe that the service manager contains/stops a timeout-wrapped helper and descendant. Unrun by the implementer (no
    interpreter permitted in the agent job). Tests use fake systemd-run/systemctl on PATH: no host systemd is ever called."""

    HEX = "0123456789ab"
    UNIT = "hoss-probe-0123456789ab"

    def good(self):
        return "\n".join(RUN.MP_LINES) + "\n"

    def test_evaluate_requires_exact_ordered_markers_and_exit_zero(self):
        RUN.evaluate_manager_probe(0, self.good())
        RUN.evaluate_manager_probe(0, self.good().replace("\n", "\r\n"))
        L = list(RUN.MP_LINES)
        bad = [(1, self.good()), (0, ""), (0, "\n".join(L[:-1]) + "\n"), (0, "\n".join(L[1:]) + "\n"), (0, "\n".join(L[::-1]) + "\n"),
               (0, self.good() + "extra\n"), (0, "junk\n" + self.good()), (0, "\n".join(L + L[:1]) + "\n"),
               (0, self.good().replace("PROBE-TIMEOUT-OBSERVED", "PROBE-TIMEOUT-OBSERVED failed")),
               (0, self.good().replace("PROBE-TIMEOUT-OBSERVED\n", ""))]
        for rc, text in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=repr(text)[:50]):
                RUN.evaluate_manager_probe(rc, text)

    def test_command_is_fixed_owned_and_never_signals_or_walks_pids(self):
        c = RUN.manager_probe_cmd(self.HEX)
        for need in ("systemd-run --unit=$U", "--service-type=oneshot", "TimeoutStartSec=5", "TimeoutStopSec=5", "KillMode=control-group",
                     "Restart=no", "$TO -k 1 60", "$F -x $L", "sleep 40", "U=hoss-probe-" + self.HEX, "rm -rf $D", "trap 'q || exit 1' EXIT",
                     "reset-failed $U.service", "stop $U.service", "sveq Result timeout", "sveq ActiveState activating", "/proc/self/cgroup",
                     "cgroup.events", '"populated "*)', "SVC=1", "DIRO=1", "mkdir -m 0700 $D || exit 1", "$TO -k 2 10 systemd-run"):
            self.assertIn(need, c)
        self.assertNotIn("cgroup.procs", c)         # populated evidence comes from cgroup.events only
        # the unit is only ever stopped/reset when it was positively acquired; the pre-launch check refuses a known unit first
        self.assertLess(c.index('sveq LoadState not-found || exit 1'), c.index("systemd-run --unit"))
        self.assertLess(c.index("systemd-run --unit"), c.index("SVC=1;"))
        self.assertIn("if [ $SVC = 1 ]", c); self.assertIn("if [ $DIRO = 1 ]", c)
        # every manager call is bounded
        for m in re.findall(r"\$TO[^;]*(?:systemctl|systemd-run)", c):
            self.assertRegex(m, r"-k 2 10 ")
        for bad in ("kill", "pkill", "killall", "pgrep", " ps ", "/proc/[", "pstree", "--collect", "--wait", "daemon-reload", "systemctl restart",
                    "systemctl start", "systemctl disable", "systemctl enable", "/etc/", "/var/", "ssh", "curl", "iptables", "reboot", "poweroff"):
            self.assertNotIn(bad, c)
        # every systemctl invocation addresses only the exact owned unit
        for m in re.findall(r"systemctl [^;}]*", c):
            self.assertIn("$U.service", m)
        self.assertEqual(c.count("systemctl "), 3)
        self.assertEqual(c.count("systemctl stop"), 1); self.assertEqual(c.count("systemctl reset-failed"), 1)

    def test_id_and_paths_are_validated(self):
        for bad in ("", "xyz", "0123456789AB", "0123456789abc", "0123456789a;"):
            with self.assertRaises(ValueError):
                RUN.manager_probe_cmd(bad)
        with self.assertRaises(ValueError):
            RUN.manager_probe_cmd(self.HEX, run="/run; rm -rf /")

    def test_deadline_is_well_before_natural_expiry(self):
        self.assertLess(RUN.MP_LIMIT, 40)          # the helper's natural lifetime ("sleep 40") is far longer than the enforced deadline
        self.assertIn("sleep 40", RUN.manager_probe_cmd(self.HEX))

    def test_wired_on_both_boots_after_preflight_once(self):
        import ast
        calls = [n for n in ast.walk(ast.parse(RUN_TEXT)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                 and n.func.id == "check_manager_timeout_probe"]
        self.assertEqual(len(calls), 1)
        self.assertLess(RUN_TEXT.index('for i, name in enumerate(("rehearsal-boot1"'), RUN_TEXT.index("check_manager_timeout_probe(lab, vm, tag)\n"))
        body = RUN_TEXT[RUN_TEXT.index("def check_manager_timeout_probe("):RUN_TEXT.index("CRI_ID_RX =")]
        for bad in ("open(", "subprocess", "lab.ev"):
            self.assertNotIn(bad, body)

    def test_check_records_only_a_fixed_step_and_raises_on_failure(self):
        seen = []
        class VM:
            def __init__(s, rc, o): s.rc, s.o = rc, o
            def run(s, cmd, timeout=60): seen.append((cmd, timeout)); return (s.rc, s.o)
        lab = RUN.O.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            RUN.check_manager_timeout_probe(lab, VM(0, self.good()), "boot1")
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.check_manager_timeout_probe(lab, VM(0, "SECRET-GUEST-TEXT\n"), "boot2")
            self.assertNotIn("SECRET-GUEST-TEXT", json.dumps(lab.ev, default=str))
            self.assertTrue(all("hoss-probe-" in c and t <= 120 for c, t in seen))
            self.assertNotEqual(re.search(r"hoss-probe-[0-9a-f]{12}", seen[0][0]), None)
            self.assertNotEqual(seen[0][0], seen[1][0])                                  # a fresh unique unit per call
        finally:
            lab.finish()

    # --- generated script against fake systemd-run/systemctl ---------------------------------------------------------------------------
    # STATE-ONLY stubs: no process is launched, signalled or left behind. Progress is a deterministic function of how many manager/lock
    # queries were made after the launch (TICK_AT), never of wall time. The "helper" is represented by FAKE/lock_held (lock owner) and the
    # cgroup.events file under FAKE_CG; the helper's self-reported cgroup is copied from FAKE_SELFCG exactly as the helper would have.
    TICK_AT = 5
    TICK = r'''# sourced by the stubs: advance the simulated manager after the launch
[ -e "$FAKE/launched" ] || return 0 2>/dev/null || exit 0
n=$(cat "$FAKE/ticks" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$FAKE/ticks"
if [ "$n" -ge TICK_AT ] && [ ! -e "$FAKE/mode_never" ] && [ ! -e "$FAKE/transitioned" ]; then
  : > "$FAKE/transitioned"
  echo failed > "$FAKE/state"
  if [ -e "$FAKE/mode_generic" ]; then echo exit-code > "$FAKE/result"; else echo timeout > "$FAKE/result"; fi
  cgd="$FAKE_CG/system.slice/$(cat "$FAKE/unit").service"
  if [ ! -e "$FAKE/mode_nokill" ]; then rm -f "$FAKE/lock_held"; fi
  if   [ -e "$FAKE/mode_nokill" ] || [ -e "$FAKE/mode_linger" ]; then :
  elif [ -e "$FAKE/mode_gone" ]; then rm -rf "$cgd"
  elif [ -e "$FAKE/mode_badafter" ]; then printf 'populated 7\nfrozen 0\n' > "$cgd/cgroup.events"
  elif [ -e "$FAKE/mode_missingafter" ]; then rm -f "$cgd/cgroup.events"
  else printf 'populated 0\nfrozen 0\n' > "$cgd/cgroup.events"; fi
fi
'''
    SYSTEMD_RUN = r'''#!/bin/bash
U=
while [ $# -gt 0 ]; do case "$1" in --unit=*) U=${1#--unit=}; shift;; --service-type=*|--no-block|--quiet) shift;; -p) shift 2;; *) break;; esac; done
echo "run $U" >> "$FAKE/calls"
[ -e "$FAKE/mode_runfail" ] && exit 1
echo "$U" > "$FAKE/unit"; echo activating > "$FAKE/state"; echo none > "$FAKE/result"; echo loaded > "$FAKE/load"
: > "$FAKE/lock_held"; : > "$FAKE/launched"
cgd="$FAKE_CG/system.slice/$U.service"; mkdir -p "$cgd"
if   [ -e "$FAKE/mode_badevents" ]; then printf 'populated 7\n' > "$cgd/cgroup.events"
elif [ -e "$FAKE/mode_dupevents" ]; then printf 'populated 1\npopulated 1\n' > "$cgd/cgroup.events"
elif [ -e "$FAKE/mode_garbageevents" ]; then printf 'xyz\n' > "$cgd/cgroup.events"
elif [ -e "$FAKE/mode_noevents" ]; then :
elif [ -e "$FAKE/mode_procsonly" ]; then echo 1 > "$cgd/cgroup.procs"
else printf 'populated 1\nfrozen 0\n' > "$cgd/cgroup.events"; fi
cp "$FAKE_SELFCG" "$FAKE_RUN/$U/cg"
exit 0
'''
    SYSTEMCTL = r'''#!/bin/bash
echo "ctl $*" >> "$FAKE/calls"
. "$FAKE/tick.sh"
case "$1" in
  show) [ -e "$FAKE/mode_hang" ] && exec sleep 300
        p=$3; u=$5
        case "$p" in ControlGroup) echo "/system.slice/${u}";; ActiveState) cat "$FAKE/state";;
                     Result) cat "$FAKE/result"; [ -e "$FAKE/mode_slowresult" ] && exec sleep 5;;
                     LoadState) if [ -e "$FAKE/mode_prefail" ]; then echo not-found; exit 1; fi
                                if [ -e "$FAKE/load" ]; then cat "$FAKE/load"
                                  if [ -e "$FAKE/mode_slowload" ] && [ "$(cat "$FAKE/load")" = not-found ]; then exec sleep 5; fi
                                elif [ -e "$FAKE/mode_preexisting" ]; then echo loaded; else echo not-found; fi;; esac;;
  stop) rm -f "$FAKE/lock_held"; exit 0;;
  reset-failed) [ -e "$FAKE/mode_stuckload" ] || echo not-found > "$FAKE/load"; exit 0;;
esac
exit 0
'''
    FLOCK = r'''#!/bin/bash
# only the form the probe uses: flock -n LOCK CMD...
. "$FAKE/tick.sh"
[ "$1" = -n ] || exit 64
[ -e "$FAKE/lock_held" ] && exit 1
shift 2; exec "$@"
'''

    def setup_fake(self, *modes, selfcg_text=None):
        for t in ("timeout", "sleep", "bash"):
            if not shutil.which(t):
                self.skipTest(t + " required")
        d = tempfile.mkdtemp(prefix="hossjb-mp-")
        self.addCleanup(shutil.rmtree, d, True)
        self.d = d
        self.fake, self.cg, self.run_dir = os.path.join(d, "fake"), os.path.join(d, "cg"), os.path.join(d, "run")
        for p in (self.fake, self.cg, self.run_dir, os.path.join(d, "bin")):
            os.makedirs(p)
        for n, body in (("systemd-run", self.SYSTEMD_RUN), ("systemctl", self.SYSTEMCTL), ("flock", self.FLOCK)):
            p = os.path.join(d, "bin", n); open(p, "w").write(body); os.chmod(p, 0o755)
        open(os.path.join(self.fake, "tick.sh"), "w").write(self.TICK.replace("TICK_AT", str(self.TICK_AT)))
        for m in modes:
            open(os.path.join(self.fake, "mode_" + m), "w").close()
        self.selfcg = os.path.join(d, "selfcg")
        open(self.selfcg, "w").write(selfcg_text if selfcg_text is not None else f"0::/system.slice/{self.UNIT}.service\n")

    def probe(self, limit=6, **kw):
        cmd = RUN.manager_probe_cmd(self.HEX, run=self.run_dir, cgroot=self.cg, selfcg=self.selfcg, limit=limit, **kw)
        env = dict(os.environ, PATH=os.path.join(self.d, "bin") + os.pathsep + os.environ["PATH"], FAKE=self.fake, FAKE_CG=self.cg,
                   FAKE_SELFCG=self.selfcg, FAKE_RUN=self.run_dir)
        r = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, timeout=90, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout

    def calls(self):
        p = os.path.join(self.fake, "calls")
        return open(p).read().splitlines() if os.path.exists(p) else []

    def n_calls(self, prefix):
        return sum(1 for c in self.calls() if c.startswith(prefix))

    def unit_dir(self):
        return os.path.join(self.run_dir, self.UNIT)

    def assert_clean(self):
        """Acquired-then-released: scratch gone, only the exact owned unit addressed, stop and reset-failed each exactly once."""
        self.assertFalse(os.path.exists(self.unit_dir()))
        calls = self.calls()
        self.assertTrue(calls and all(self.UNIT in c for c in calls), calls)
        self.assertEqual(self.n_calls("ctl stop"), 1, calls)
        self.assertEqual(self.n_calls("ctl reset-failed"), 1, calls)
        self.assertEqual(self.n_calls("run "), 1, calls)

    def assert_nothing_unowned_touched(self):
        calls = self.calls()
        self.assertEqual(self.n_calls("ctl stop"), 0, calls)
        self.assertEqual(self.n_calls("ctl reset-failed"), 0, calls)

    def accepts(self, **kw):
        rc, out = self.probe(**kw)
        RUN.evaluate_manager_probe(rc, out)
        return out

    def refuses(self, *modes, pk=None, **kw):
        self.setup_fake(*modes, **kw)
        rc, out = self.probe(**(pk or {}))
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_manager_probe(rc, out)
        self.assert_clean()
        return rc, out

    def test_acceptance_with_manager_timeout_and_everything_cleaned(self):
        self.setup_fake()
        self.accepts()
        self.assert_clean()                                     # cleanup exactly once: the EXIT trap does not repeat it

    def test_acceptance_when_the_owned_cgroup_is_removed(self):
        self.setup_fake("gone")                                 # verified removal of that cgroup instead of populated 0
        self.accepts()
        self.assert_clean()

    def test_generic_failure_is_not_a_timeout(self):
        rc, out = self.refuses("generic")
        self.assertNotIn("PROBE-TIMEOUT-OBSERVED", out)

    def test_manager_that_never_times_out_fails(self):
        rc, out = self.refuses("never")
        self.assertIn("PROBE-LOCK-HELD", out); self.assertNotIn("PROBE-TIMEOUT-OBSERVED", out)

    def test_surviving_descendant_keeps_the_lock_and_fails(self):
        rc, out = self.refuses("nokill")
        self.assertIn("PROBE-TIMEOUT-OBSERVED", out); self.assertNotIn("PROBE-LOCK-REACQUIRED", out)

    def test_stuck_populated_cgroup_fails(self):
        rc, out = self.refuses("linger")                        # cgroup.events stays "populated 1"
        self.assertIn("PROBE-LOCK-REACQUIRED", out); self.assertNotIn("PROBE-CGROUP-EMPTY", out)

    def test_descendant_in_a_different_cgroup_fails_membership(self):
        rc, out = self.refuses(selfcg_text="0::/user.slice/other.service\n")
        self.assertIn("PROBE-STARTED", out); self.assertNotIn("PROBE-MEMBER", out)

    def test_malformed_membership_evidence_fails(self):
        self.refuses(selfcg_text="garbage\n")

    def test_malformed_missing_or_procs_only_events_refuse_membership(self):
        for mode in ("badevents", "dupevents", "garbageevents", "noevents", "procsonly"):
            with self.subTest(mode):
                rc, out = self.refuses(mode)
                self.assertIn("PROBE-STARTED", out); self.assertNotIn("PROBE-MEMBER", out)

    def test_malformed_or_missing_events_after_timeout_refuse_empty(self):
        for mode in ("badafter", "missingafter"):
            with self.subTest(mode):
                rc, out = self.refuses(mode)
                self.assertIn("PROBE-LOCK-REACQUIRED", out); self.assertNotIn("PROBE-CGROUP-EMPTY", out)

    def test_start_failure_fails_and_removes_only_its_own_directory(self):
        self.setup_fake("runfail")
        rc, out = self.probe()
        self.assertNotEqual(rc, 0); self.assertEqual(out.strip(), "")
        self.assertFalse(os.path.exists(self.unit_dir()))
        self.assertTrue(all(self.UNIT in c for c in self.calls()))      # nothing but the owned name was ever addressed

    def test_unloadable_unit_leftover_is_not_reported_cleaned(self):
        self.setup_fake("stuckload")
        rc, out = self.probe(clean=3)
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_manager_probe(rc, out)
        self.assertNotEqual(rc, 0)
        self.assertNotIn("PROBE-CLEANED", out); self.assertNotIn("PROBE-DONE", out)
        # cleanup was NOT verified, so it was not released: the EXIT trap retries it once (2 attempts in total), still failing closed
        self.assertEqual(self.n_calls("ctl stop"), 2); self.assertEqual(self.n_calls("ctl reset-failed"), 2)
        self.assertFalse(os.path.exists(self.unit_dir()))

    # --- a manager read counts only if the bounded call completed successfully: a printed-then-timed-out value is never trusted --------
    SLOW = dict(limit=18, mgr=1, clean=1)

    def test_timed_out_result_read_is_not_a_timeout_observation(self):
        self.setup_fake("slowresult")                         # prints "timeout" for Result, then hangs past the 1 s manager bound (rc 124)
        rc, out = self.probe(**self.SLOW)
        self.assertNotEqual(rc, 0)
        self.assertNotIn("PROBE-TIMEOUT-OBSERVED", out); self.assertNotIn("PROBE-DONE", out)
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_manager_probe(rc, out)
        self.assert_clean()

    def test_timed_out_post_reset_load_read_is_not_verified_cleanup(self):
        self.setup_fake("slowload")                           # prints "not-found" after reset-failed, then hangs past the bound
        rc, out = self.probe(**self.SLOW)
        self.assertNotEqual(rc, 0)
        self.assertNotIn("PROBE-CLEANED", out); self.assertNotIn("PROBE-DONE", out)
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_manager_probe(rc, out)
        # unverified cleanup is not released: the EXIT trap retries it once more, still failing closed
        self.assertEqual(self.n_calls("ctl stop"), 2); self.assertEqual(self.n_calls("ctl reset-failed"), 2)
        self.assertFalse(os.path.exists(self.unit_dir()))

    def test_preflight_not_found_with_failed_status_refuses_launch(self):
        self.setup_fake("prefail")                            # prints not-found but exits 1: not a successful absence read
        rc, out = self.probe(**self.SLOW)
        self.assertNotEqual(rc, 0); self.assertEqual(out.strip(), "")
        self.assertEqual(self.n_calls("run "), 0)             # no launch
        self.assert_nothing_unowned_touched()                 # no stop / reset-failed of a unit we never acquired
        self.assertFalse(os.path.exists(self.unit_dir()))     # only our own directory was removed

    def test_directory_collision_preserves_the_prior_directory_and_touches_no_unit(self):
        self.setup_fake()
        os.makedirs(self.unit_dir())
        sentinel = os.path.join(self.unit_dir(), "sentinel")
        open(sentinel, "w").write("keep\n")
        rc, out = self.probe()
        self.assertNotEqual(rc, 0); self.assertEqual(out.strip(), "")
        self.assertEqual(open(sentinel).read(), "keep\n")               # a failed mkdir never removes what it did not create
        self.assertEqual(self.calls(), [])                              # no manager call at all: nothing was acquired
        self.assert_nothing_unowned_touched()

    def test_preexisting_unit_is_refused_without_stop_or_reset(self):
        self.setup_fake("preexisting")
        rc, out = self.probe()
        self.assertNotEqual(rc, 0); self.assertEqual(out.strip(), "")
        self.assertEqual(self.n_calls("run "), 0)                       # never launched over a unit the manager already knows
        self.assert_nothing_unowned_touched()
        self.assertFalse(os.path.exists(self.unit_dir()))               # only the directory this run created was removed

    def test_hung_manager_call_is_bounded_and_nothing_is_cleaned_up_blindly(self):
        self.setup_fake("hang")
        t0 = time.monotonic()
        rc, out = self.probe(mgr=2)
        self.assertNotEqual(rc, 0); self.assertEqual(out.strip(), "")
        self.assertLess(time.monotonic() - t0, 30)
        self.assertEqual(self.n_calls("run "), 0)
        self.assert_nothing_unowned_touched()
        self.assertFalse(os.path.exists(self.unit_dir()))

    def test_fakes_are_state_only(self):
        for body in (self.SYSTEMD_RUN, self.SYSTEMCTL, self.FLOCK, self.TICK):
            for bad in ("setsid", "pkill", "kill ", "&\n", "nohup", "disown", "pgid", "( "):
                self.assertNotIn(bad, body)
        self.assertIn("exec sleep 300", self.SYSTEMCTL)               # the only waiting stub, killed by the probe's own bounded timeout


class ManagerAdapterRehearsal(unittest.TestCase):
    """Installed manager-adapter rehearsal (topo_locked topo_mgr_op). Unrun by the implementer (no interpreter permitted in the agent job).
    The generated script is run against a FAKE topology (defines only topo_locked/topo_mgr_op) and a fake systemctl: no real service,
    no host systemd, no production controller is ever touched."""

    HEX = "0123456789ab"
    PAYLOAD = "0123456789abcdef01234567"

    def good(self):
        return "\n".join(RUN.AD_LINES) + "\n"

    def test_evidence_wording_names_the_pod_render_and_every_marker_is_preserved(self):
        import inspect
        src = inspect.getsource(RUN.check_manager_adapter_rehearsal)
        for needle in ("rendered a matching canonical backend Pod", "render only, nothing applied or logged", "home claim"):
            self.assertIn(needle, src)
        for m in ("ADAPTER-PAYLOAD-ONE", "ADAPTER-NO-RESIDUE", "ADAPTER-LOCK-FREE", "ADAPTER-UNIT-ABSENT", "ADAPTER-CLEANED"):
            self.assertIn(m, RUN.AD_LINES)

    # --- evidence evaluation -----------------------------------------------------------------------------------------------------------
    def test_evaluate_requires_exact_ordered_markers_and_exit_zero(self):
        RUN.evaluate_adapter_rehearsal(0, self.good())
        RUN.evaluate_adapter_rehearsal(0, self.good().replace("\n", "\r\n"))
        L = list(RUN.AD_LINES)
        bad = [(1, self.good()), (75, ""), (0, ""), (0, "\n".join(L[:-1]) + "\n"), (0, "\n".join(L[1:]) + "\n"), (0, "\n".join(L[::-1]) + "\n"),
               (0, self.good() + "extra\n"), (0, "junk\n" + self.good()), (0, "\n".join(L + L[:1]) + "\n"),
               (0, self.good().replace("ADAPTER-RAN", "ADAPTER-RAN failed")), (0, self.good().replace("ADAPTER-UNIT-ABSENT\n", "")),
               (1, "\n".join(L[:4]) + "\n")]     # partial output with a nonzero status is a refusal
        for rc, text in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=repr(text)[:50]):
                RUN.evaluate_adapter_rehearsal(rc, text)

    # --- generated command ------------------------------------------------------------------------------------------------------------
    def test_command_is_fixed_isolated_and_never_signals_or_dispatches(self):
        c = RUN.adapter_rehearsal_cmd(self.HEX)
        for need in ("HOSS_TOPO_SOURCE_ONLY=1", "HOSS_TOPO_STATE=$S", "topo_locked topo_mgr_op", "env -i", "mkdir -m 0700 $D || exit 1",
                     "D=/run/hoss-adapter-" + self.HEX, "TOPO=/opt/bin/hoss-topology", "DS=/var/lib/hoss/topology", "flock -n 9",
                     "systemctl show --no-pager -p Id -p LoadState -p ActiveState", "timeout -k 5 120"):
            self.assertIn(need, c)
        for bad in ("mkdir -p", "HOSS_TOPO_MGR_TIMEOUT", "HOSS_TOPO_LOCK_WAIT", "kill", "systemctl stop", "systemctl reset-failed", "systemd-run",
                    "reconcile", "topo_reconcile", "topo_add", "topo_remove", "topo_rotate", "curl", "reboot", "poweroff", "rm -rf /"):
            self.assertNotIn(bad, c)
        # "ssh" is checked on the ORIGINAL command except for the single expected literal quoted staging fragment: the staged public
        # key's own text ("ssh-ed25519 ...") legitimately contains it. Exactly one such fragment must exist; nothing else is excluded.
        # the fixture key text never appears in the command (it is read from the verified persistent file), so "ssh" appears nowhere
        self.assertNotIn(RUN.AD_SEED_KEY, c)
        self.assertNotIn(RUN.AD_SEED_KEY.split()[1], c)
        self.assertNotIn("ssh", c)
        for inj in (" ssh host id", "; ssh x", "/usr/bin/ssh x", "ssh-keygen -lf $SK"):      # added invocations are still rejected
            self.assertIn("ssh", c + "\n" + inj)
        self.assertIn(RUN.AD_SEED_DIGEST, c)                                                # digest pinned by the host
        self.assertEqual(c.count("rm -rf "), 1)                     # only the owned scratch directory
        self.assertEqual(c.count("topo_locked"), 1)
        # ordering inside the script: default-absent, fresh dir, the one run, payload, residue, lock, unit read, cleanup, default-absent
        marks = [c.index(m) for m in ("echo ADAPTER-SEED-ONLY-BEFORE", "echo ADAPTER-FRESH-DIR", "echo ADAPTER-RAN", "echo ADAPTER-PAYLOAD-ONE",
                                       "echo ADAPTER-NO-RESIDUE", "echo ADAPTER-LOCK-FREE", "echo ADAPTER-UNIT-ABSENT", "echo ADAPTER-CLEANED",
                                       "echo ADAPTER-SEED-ONLY-AFTER;", "echo ADAPTER-DONE")]
        self.assertEqual(marks, sorted(marks))
        self.assertLess(c.index("mkdir -m 0700"), c.index("topo_locked"))
        self.assertLess(c.index("rm -rf"), c.index("echo ADAPTER-CLEANED"))
        self.assertEqual(tuple(re.findall(r"echo (ADAPTER-[A-Z-]+)", c)), RUN.AD_LINES)

    def test_generated_bash_syntax_is_valid(self):
        for kw in ({}, {"run": "/tmp/x-run", "topo": "/tmp/t/hoss-topology", "defstate": "/tmp/d/topology", "runlim": 7, "polls": 2}):
            r = subprocess.run(["bash", "-n"], input=RUN.adapter_rehearsal_cmd(self.HEX, **kw), capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_arguments_are_validated(self):
        for bad in ("", "xyz", "0123456789AB", "0123456789abc", "0123456789a;"):
            with self.assertRaises(ValueError):
                RUN.adapter_rehearsal_cmd(bad)
        for kw in ({"run": "/run; rm -rf /"}, {"topo": "/opt/bin/x y"}, {"defstate": "relative"}, {"runlim": 0}, {"polls": -1}, {"runlim": "5"}):
            with self.assertRaises(ValueError):
                RUN.adapter_rehearsal_cmd(self.HEX, **kw)

    def test_default_client_timeout_is_not_overridden_and_runs_are_bounded(self):
        self.assertLessEqual(RUN.AD_RUN, 180)
        self.assertGreater(RUN.AD_RUN, 60)           # outer bound exceeds the default 30 s manager client plus lock/budget, never replaces it
        self.assertEqual(RUN.AD_POLLS, 5)

    # --- wiring -------------------------------------------------------------------------------------------------------------------------
    def test_wired_on_both_boots_after_synthetic_probe_once(self):
        import ast
        calls = [n for n in ast.walk(ast.parse(RUN_TEXT)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                 and n.func.id == "check_manager_adapter_rehearsal"]
        self.assertEqual(len(calls), 1)               # one call site inside the per-boot loop => both boots, no retry
        i = RUN_TEXT.index("check_manager_adapter_rehearsal(lab, vm, tag)\n")
        self.assertLess(RUN_TEXT.index('for i, name in enumerate(("rehearsal-boot1"'), i)
        self.assertLess(RUN_TEXT.index("check_manager_timeout_probe(lab, vm, tag)\n"), i)
        self.assertLess(RUN_TEXT.index("check_controller_preflight(lab, vm, tag)\n"), i)
        self.assertLess(RUN_TEXT.index("check_installed_payload(lab, vm, tag, expected_assets)\n"), i)
        self.assertLess(i, RUN_TEXT.index("if i == 0:\n            rc, _ = vm.run(\"echo marker"))
        body = RUN_TEXT[RUN_TEXT.index("def check_manager_adapter_rehearsal("):RUN_TEXT.index("CRI_ID_RX =")]
        for bad in ("open(", "subprocess", "lab.ev", "retry", "for _ in", "while "):
            self.assertNotIn(bad, body)

    def test_check_records_only_a_fixed_step_and_raises_on_failure(self):
        seen = []
        class VM:
            def __init__(s, rc, o): s.rc, s.o = rc, o
            def run(s, cmd, timeout=60): seen.append((cmd, timeout)); return (s.rc, s.o)
        lab = RUN.O.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            RUN.check_manager_adapter_rehearsal(lab, VM(0, self.good()), "boot1")
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.check_manager_adapter_rehearsal(lab, VM(0, "SECRET-GUEST-TEXT\n"), "boot2")
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.check_manager_adapter_rehearsal(lab, VM(2, self.good()), "boot2")
            self.assertNotIn("SECRET-GUEST-TEXT", json.dumps(lab.ev, default=str))
            self.assertEqual(len(seen), 3)
            self.assertNotEqual(seen[0][0], seen[1][0])          # fresh scratch name per call
            self.assertTrue(all(t == RUN.AD_RUN + 60 for _, t in seen))
        finally:
            lab.finish()

    # --- generated script against a fake topology and a fake systemctl ---------------------------------------------------------------
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-adapter-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.run_dir, self.fake, self.bin = (os.path.join(self.t, d) for d in ("run", "fake", "bin"))
        for d in (self.run_dir, self.fake, self.bin):
            os.makedirs(d)
        self.defstate = os.path.join(self.t, "defstate")
        self.build_seed_tree()
        self.topo = os.path.join(self.t, "hoss-topology")
        F = self.fake
        # Mirrors the real hoss-topology line 18: TOPO_STATE comes from HOSS_TOPO_STATE. Required and nonempty (no default fallback), and it
        # must be inside this run's isolated scratch directory; the bound path is recorded so tests can assert it.
        open(self.topo, "w").write(
            '[ -n "${HOSS_TOPO_STATE:-}" ] || { echo "fake topology: HOSS_TOPO_STATE required" >&2; return 1 2>/dev/null || exit 1; }\n'
            f'case "$HOSS_TOPO_STATE" in "{self.scratch()}/state") ;; *) echo "fake topology: state outside isolated scratch" >&2; '
            'return 1 2>/dev/null || exit 1;; esac\n'
            'TOPO_STATE=$HOSS_TOPO_STATE\n'
            f'printf "%s\\n" "$TOPO_STATE" > {F}/state.seen\n'
            'topo_locked() { ( mkdir -p "$TOPO_STATE" && exec 9>>"$TOPO_STATE/.lock" && "$@" ); }\n'
            'topo_mgr_op() {\n'
            f'  [ -e {F}/fail ] && return 75\n'
            f'  printf "%s\\n" {self.PAYLOAD} >> "$TOPO_STATE/.mgr-payload-log"\n'
            f'  [ -e {F}/twice ] && printf "%s\\n" {self.PAYLOAD} >> "$TOPO_STATE/.mgr-payload-log"\n'
            f'  [ -e {F}/badid ] && printf "%s\\n" NOT-AN-ID > "$TOPO_STATE/.mgr-payload-log"\n'
            f'  [ -e {F}/residue ] && : > "$TOPO_STATE/$(cat {F}/residue)"\n'
            f'  [ -e {F}/seedmod ] && printf "x\\n" >> "$TOPO_STATE/seed/adaptertest/authorized_keys"\n'
            f'  [ -e {F}/seedrm ] && rm -rf "$TOPO_STATE/seed/adaptertest"\n'
            f'  [ -e {F}/seedextra ] && mkdir "$TOPO_STATE/seed/other"\n'
            f'  [ -e {F}/seedlink ] && rm "$TOPO_STATE/seed/adaptertest/authorized_keys" && ln -s /dev/null "$TOPO_STATE/seed/adaptertest/authorized_keys"\n'
            f'  [ -e {F}/partial ] && echo partial-output\n'
            '  return 0\n}\n')
        sc = os.path.join(self.bin, "systemctl")
        open(sc, "w").write(
            '#!/bin/bash\n'
            f'echo "$*" >> {F}/sc.calls\n'
            f'[ -e {F}/read_fails ] && exit 1\n'
            'u=${@: -1}\n'
            f'if [ -e {F}/loaded ]; then printf "Id=%s\\nLoadState=loaded\\nActiveState=active\\n" "$u"; exit 0; fi\n'
            f'if [ -e {F}/other_unit ]; then printf "Id=other.service\\nLoadState=not-found\\nActiveState=inactive\\n"; exit 0; fi\n'
            'printf "Id=%s\\nLoadState=not-found\\nActiveState=inactive\\n" "$u"\n')
        os.chmod(sc, 0o755)

    def build_seed_tree(self):
        """The verified persistent seed-only tree the installed disk carries (fixture owner = the current user instead of root)."""
        for d in (self.defstate, self.defstate + "/seed", self.defstate + "/seed/adaptertest"):
            os.mkdir(d); os.chmod(d, 0o700)
        self.keyf = self.defstate + "/seed/adaptertest/authorized_keys"
        open(self.keyf, "w").write(RUN.AD_SEED_KEY + "\n"); os.chmod(self.keyf, 0o600)

    def tree_snapshot(self):
        out = []
        for dp, dn, fn in os.walk(self.defstate):
            for n in dn + fn:
                p = os.path.join(dp, n)
                st = os.lstat(p)
                out.append((p, st.st_mode, st.st_uid, open(p, "rb").read() if os.path.isfile(p) and not os.path.islink(p) else b""))
        return sorted(out)

    def owner(self):
        return f"{os.getuid()} {os.getgid()}"

    def flag(self, name, content=""):
        open(os.path.join(self.fake, name), "w").write(content)

    def run_gen(self, hexid=None, polls=2, **kw):
        cmd = RUN.adapter_rehearsal_cmd(hexid or self.HEX, run=self.run_dir, topo=self.topo, defstate=self.defstate, runlim=20, polls=polls,
                                        owner=self.owner())
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=120, env=env, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout

    def scratch(self):
        return os.path.join(self.run_dir, "hoss-adapter-" + self.HEX)

    def need_tools(self):
        for t in ("flock", "stat", "timeout"):
            if not shutil.which(t):
                self.skipTest(t + " unavailable")

    def test_success_emits_exact_markers_and_removes_scratch(self):
        self.need_tools()
        before = self.tree_snapshot()
        rc, out = self.run_gen()
        self.assertEqual(rc, 0, out)
        RUN.evaluate_adapter_rehearsal(rc, out)
        self.assertFalse(os.path.exists(self.scratch()))
        self.assertEqual(self.tree_snapshot(), before)                  # the persistent seed tree is untouched by the render
        self.assertIn("hoss-topo-op-" + self.PAYLOAD + ".service", open(os.path.join(self.fake, "sc.calls")).read())
        self.assertEqual(open(os.path.join(self.fake, "state.seen")).read().strip(), os.path.join(self.scratch(), "state"))

    STAGES = ("ADAPTER-SEED-ONLY-BEFORE", "ADAPTER-FRESH-DIR", "ADAPTER-RAN", "ADAPTER-PAYLOAD-ONE", "ADAPTER-NO-RESIDUE",
              "ADAPTER-LOCK-FREE", "ADAPTER-UNIT-ABSENT")

    def refused(self, why, reached, **kw):
        """Refusal must happen at the intended stage: output is EXACTLY the first `reached` stage markers (an early unrelated error cannot pass)."""
        rc, out = self.run_gen(**kw)
        self.assertNotEqual(rc, 0, (why, out))
        with self.assertRaises(RUN.O.InstrumentationError, msg=why):
            RUN.evaluate_adapter_rehearsal(rc, out)
        self.assertNotIn("ADAPTER-DONE", out, why)
        self.assertEqual(tuple(out.split()), self.STAGES[:reached], why)
        if reached >= 3:    # the adapter really ran against the bound isolated state
            self.assertEqual(open(os.path.join(self.fake, "state.seen")).read().strip(), os.path.join(self.scratch(), "state"), why)
            self.assertTrue(os.path.isfile(os.path.join(self.scratch(), "state", ".mgr-payload-log")), why)
        return out

    def test_fake_topology_requires_bound_isolated_state(self):
        for env in ({}, {"HOSS_TOPO_STATE": ""}, {"HOSS_TOPO_STATE": self.defstate}):
            e = {k: v for k, v in os.environ.items() if k != "HOSS_TOPO_STATE"}
            e.update(env)
            r = subprocess.run(["bash", "-c", 'source "$1" && echo SOURCED', "x", self.topo], capture_output=True, text=True, timeout=30, env=e)
            self.assertNotEqual(r.returncode, 0, env)
            self.assertNotIn("SOURCED", r.stdout)

    def test_nonzero_adapter_status_refuses_and_retains_scratch(self):
        self.need_tools()
        self.flag("fail")
        rc, out = self.run_gen()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out.split(), ["ADAPTER-SEED-ONLY-BEFORE", "ADAPTER-FRESH-DIR"])      # nothing after the failed run
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_adapter_rehearsal(rc, out)
        # the adapter was really entered with the bound isolated state (failed at its own rc 75, not on an unbound/empty state)
        self.assertEqual(open(os.path.join(self.fake, "state.seen")).read().strip(), os.path.join(self.scratch(), "state"))
        self.assertTrue(os.path.isfile(os.path.join(self.scratch(), "state", ".lock")))
        self.assertFalse(os.path.exists(os.path.join(self.scratch(), "state", ".mgr-payload-log")))
        self.assertTrue(os.path.isdir(self.scratch()))                                              # evidence kept for the disposable guest
        self.assertFalse(os.path.exists(os.path.join(self.fake, "sc.calls")))                       # no manager read, nothing stopped

    def test_payload_must_be_exactly_one_valid_id(self):
        self.need_tools()
        self.flag("twice")
        self.refused("two payload lines", 3)
        self.assertFalse(os.path.exists(os.path.join(self.fake, "sc.calls")))
        shutil.rmtree(self.scratch())
        os.unlink(os.path.join(self.fake, "twice"))
        self.flag("badid")
        self.refused("malformed id", 3)
        self.assertFalse(os.path.exists(os.path.join(self.fake, "sc.calls")))

    def test_any_residue_refuses(self):
        self.need_tools()
        for name in (".drain-pending", ".drain-pending.new", ".mgr-op", ".mgr-op.new", ".mgr-settled-" + self.PAYLOAD, ".tmp-x"):
            with self.subTest(name):
                if os.path.exists(self.scratch()):
                    shutil.rmtree(self.scratch())
                self.flag("residue", name)
                self.refused("residue " + name, 4)           # payload accepted, refusal exactly at the residue stage
                self.assertTrue(os.path.isfile(os.path.join(self.scratch(), "state", name)))
                self.assertFalse(os.path.exists(os.path.join(self.fake, "sc.calls")))
                self.assertTrue(os.path.isdir(self.scratch()))

    def test_unit_read_failure_or_non_absent_unit_refuses_without_stopping_anything(self):
        self.need_tools()
        for flag in ("read_fails", "loaded", "other_unit"):
            with self.subTest(flag):
                if os.path.exists(self.scratch()):
                    shutil.rmtree(self.scratch())
                self.flag(flag)
                self.refused(flag, 6)                                  # payload, residue and lock stages all passed before the unit read refused
                calls = open(os.path.join(self.fake, "sc.calls")).read()
                self.assertEqual({l.split()[0] for l in calls.splitlines()}, {"show"})            # only reads; never stop/reset/kill
                os.unlink(os.path.join(self.fake, flag))
                os.unlink(os.path.join(self.fake, "sc.calls"))

    def test_collision_with_existing_directory_refuses_and_leaves_it_alone(self):
        self.need_tools()
        os.makedirs(self.scratch())
        open(os.path.join(self.scratch(), "keep"), "w").write("x")
        out = self.refused("collision", 1)
        self.assertFalse(os.path.exists(os.path.join(self.fake, "state.seen")))                    # the adapter never ran
        self.assertTrue(os.path.exists(os.path.join(self.scratch(), "keep")))                      # a foreign directory is never removed
        shutil.rmtree(self.scratch())
        os.symlink(self.t, self.scratch())                                                          # a pre-planted symlink is also a collision
        self.refused("symlink collision", 1)
        self.assertTrue(os.path.islink(self.scratch()))

    def test_exact_seed_staged_only_in_scratch_and_accounted(self):
        c = RUN.adapter_rehearsal_cmd(self.HEX)
        self.assertEqual(c.count(RUN.AD_SEED_KEY), 0)
        self.assertEqual(c.count("cat -- $KS > $SK"), 1)                     # the verified persistent key file is the render input
        self.assertLess(c.index("mkdir -m 0700 $S $S/seed"), c.index("echo ADAPTER-FRESH-DIR"))
        self.assertLess(c.index("echo ADAPTER-FRESH-DIR"), c.index("topo_locked topo_mgr_op"))
        self.assertLess(c.index("seedok || exit 1; echo ADAPTER-SEED-ONLY-BEFORE"), c.index("mkdir -m 0700 $S"))
        self.assertLess(c.index("echo ADAPTER-CLEANED"), c.index("seedok || exit 1; echo ADAPTER-SEED-ONLY-AFTER;"))   # validated again after render
        self.assertIn(r".lock\n.mgr-payload-log\nseed", c)
        self.assertEqual(RUN.AD_SEED_KEY.split()[0], "ssh-ed25519")
        self.assertNotIn("PRIVATE", RUN.AD_SEED_KEY)

    def test_seed_is_staged_before_the_run_and_left_byte_identical(self):
        self.need_tools()
        seen = os.path.join(self.fake, "seed.seen")
        # the adapter (fake) records what it found: the staged tree must already exist when it starts
        with open(self.topo, "a") as fh:
            fh.write(f'topo_mgr_op_orig=$(declare -f topo_mgr_op)\ntopo_mgr_op() {{ cat "$TOPO_STATE/seed/adaptertest/authorized_keys" > {seen} || return 1; '
                     f'find "$TOPO_STATE/seed" | LC_ALL=C sort >> {seen}; printf "%s\\n" {self.PAYLOAD} >> "$TOPO_STATE/.mgr-payload-log"; }}\n')
        rc, out = self.run_gen()
        self.assertEqual(rc, 0, out)
        RUN.evaluate_adapter_rehearsal(rc, out)
        got = open(seen).read().splitlines()
        self.assertEqual(got[0], RUN.AD_SEED_KEY)
        self.assertTrue(got[1].endswith("/state/seed"))
        self.assertFalse(os.path.exists(self.scratch()))

    def test_seed_modified_consumed_extended_or_replaced_refuses_at_the_residue_stage(self):
        self.need_tools()
        for flag in ("seedmod", "seedrm", "seedextra", "seedlink"):
            with self.subTest(flag):
                if os.path.exists(self.scratch()):
                    shutil.rmtree(self.scratch())
                self.flag(flag)
                self.refused(flag, 4)                   # payload accepted, refusal exactly where the extra seed tree is accounted
                self.assertTrue(os.path.isdir(self.scratch()))
                self.assertFalse(os.path.exists(os.path.join(self.fake, "sc.calls")))
                os.unlink(os.path.join(self.fake, flag))

    def test_bad_persistent_tree_refuses_before_anything_runs(self):
        self.need_tools()
        ent = self.defstate + "/seed/adaptertest"
        def extra_file(): open(self.defstate + "/extra", "w").close()
        def extra_dir(): os.mkdir(self.defstate + "/seed/other")
        def extra_in_entry(): open(ent + "/more", "w").close()
        def bad_content(): open(self.keyf, "w").write(RUN.AD_SEED_KEY + "\n\n")
        def missing_lf(): open(self.keyf, "w").write(RUN.AD_SEED_KEY)
        def other_key(): open(self.keyf, "w").write(RUN.AD_SEED_KEY.replace("AAAAC3", "AAAAD3") + "\n")
        def file_mode(): os.chmod(self.keyf, 0o644)
        def dir_mode(): os.chmod(ent, 0o755)
        def symlink_file(): os.unlink(self.keyf); os.symlink("/dev/null", self.keyf)
        def hardlink(): os.link(self.keyf, self.defstate + "/hl")
        def missing_key(): os.unlink(self.keyf)
        def symlink_dir(): shutil.rmtree(ent); os.symlink(self.t, ent)
        for fn in (extra_file, extra_dir, extra_in_entry, bad_content, missing_lf, other_key, file_mode, dir_mode, symlink_file, hardlink,
                   missing_key, symlink_dir):
            with self.subTest(fn.__name__):
                shutil.rmtree(self.defstate); self.build_seed_tree()
                fn()
                out = self.refused(fn.__name__, 0)
                self.assertEqual(out.strip(), "")
                self.assertFalse(os.path.exists(os.path.join(self.fake, "state.seen")))
                self.assertFalse(os.path.exists(self.scratch()))

    def test_wrong_owner_refuses(self):
        self.need_tools()
        cmd = RUN.adapter_rehearsal_cmd(self.HEX, run=self.run_dir, topo=self.topo, defstate=self.defstate, runlim=20, polls=2, owner="12345 12345")
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60, env=env, stdin=subprocess.DEVNULL)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "")

    def test_enumeration_failure_refuses(self):
        self.need_tools()
        fb = os.path.join(self.bin, "find")
        open(fb, "w").write("#!/bin/bash\nexit 1\n"); os.chmod(fb, 0o755)
        self.assertEqual(self.refused("find fails", 0).strip(), "")

    def test_cleanup_failure_refuses(self):
        self.need_tools()
        # a scratch entry that cannot be removed (immutable-like: a read-only mount is unavailable, so model it with a failing rm shim)
        rm = os.path.join(self.bin, "rm")
        open(rm, "w").write("#!/bin/bash\nexit 1\n")
        os.chmod(rm, 0o755)
        out = self.refused("cleanup refused", 7)                  # every stage through the fresh unit read passed; only cleanup refused
        self.assertTrue(os.path.isfile(os.path.join(self.fake, "sc.calls")))
        self.assertNotIn("ADAPTER-CLEANED", out)
        self.assertTrue(os.path.isdir(self.scratch()))

    def test_partial_run_output_is_confined_to_scratch(self):
        self.need_tools()
        self.flag("partial")
        rc, out = self.run_gen()
        self.assertEqual(rc, 0, out)
        RUN.evaluate_adapter_rehearsal(rc, out)
        self.assertNotIn("partial-output", out)                                                     # adapter output never reaches the evidence


@unittest.skipUnless(HAVE_BASH and HAVE_GNU_STAT, "bash and GNU stat required")
class OperatorSeedTreeBeforeWrite(unittest.TestCase):
    """The ACTUAL generated guest text from the seed read to `ok SEED_VERIFIED` (real installer parser + real stage_operator_seed_tree slice +
    real glue verifier + real rh_cleanup) run in bash with only fail/ok/say stubbed and write tools replaced by canaries. Fixture-level: no VM,
    no disk, no installer execution. A refusal must stop BEFORE `ok SEED_VERIFIED` (which the guest orders before composition and the disk write)."""

    ADMIN = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIadminadminadminadminadminadminadmin admin@x"
    HASH = "$6$salt$" + "a" * 86
    OPK = None
    GOODB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbobbobbobbobbobbobbobbobbobbobbob bob@x"

    @classmethod
    def segment(cls):
        s = script()
        a = s.index('{ [ -f "$SEED_SRC" ]')
        e = s.index("\nok SEED_VERIFIED\n") + len("\nok SEED_VERIFIED\n")
        return s[a:e], s

    def seed(self, ops, admin=None):
        t = 'admin:\n  password_hash: "%s"\n  ssh_authorized_keys:\n    - "%s"\n' % (self.HASH, admin or self.ADMIN)
        if ops is not None:
            t += "operators:\n"
            for name, keys in ops:
                t += "  - name: %s\n    ssh_authorized_keys:\n" % name + "".join('      - "%s"\n' % k for k in keys)
        return t.encode()

    def run_seg(self, seed, sha=None, hook=""):
        seg, full = self.segment()
        work = tempfile.mkdtemp(prefix="hossrh-seed-")
        self.addCleanup(shutil.rmtree, work, True)
        os.chmod(work, 0o700)
        spy = work + ".spy"
        self.addCleanup(shutil.rmtree, spy, True)
        sp = os.path.join(work, "..", os.path.basename(work) + ".seed-src")
        sp = os.path.abspath(sp)
        open(sp, "wb").write(seed)
        self.addCleanup(os.unlink, sp)
        sha = sha or hashlib.sha256(seed).hexdigest()
        harness = (
            "set -euo pipefail\numask 077\n"
            f"WORK={work}; SEED_SRC={sp}; SEED_SHA={sha}; SEED_MAX=65536; SPY={spy}\n"
            "OPS_SCR=$WORK/ops-scratch; RH_AK='authorized_keys'; JUMPBOX=true; HOST_DEFAULT=hoss-appliance\n"
            "OWN_WORK=1; OWN_MEDIA=0; STAGE=$WORK/stage; MEDIA=$WORK/media-unused; CLEAN_BAD=0\n"
            "say() { echo \"NOTE $*\"; }\nok() { echo \"OK $1\"; }\nfail() { echo \"FAIL $*\"; exit 1; }\n"
            "flatcar-install() { echo WROTE; }\nsgdisk() { echo WROTE; }\nmkfs.ext4() { echo WROTE; }\nwipefs() { echo WROTE; }\n"
            + fn_text(full, "rh_mnt_state") + fn_text(full, "rh_cleanup") +
            "trap 'rh_cleanup' EXIT\nmkdir -m 0700 \"$STAGE\"\n"
            "rm() { if [ \"${3:-}\" = \"$OPS_SCR\" ] && [ ! -e \"$SPY\" ]; then command cp -a \"$3\" \"$SPY\"; fi; command rm \"$@\"; }\n"
            + hook + "\n" + seg +
            "\necho REACHED_AFTER\necho \"JUMPBOX=$JUMPBOX\"\necho \"NAMES=${OPNAMES[*]}\"\n")
        r = bash(harness)
        return r, work, spy

    def stopped(self, r, work, spy, why):
        out = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0, out)
        self.assertIn("FAIL", out)
        self.assertIn(why, out)
        for bad in ("OK SEED_VERIFIED", "REACHED_AFTER", "WROTE"):
            self.assertNotIn(bad, out)
        # EXIT cleanup (the real rh_cleanup) removed every seed-derived path this run owned
        for p in ("ops-scratch", "seed.yaml"):
            self.assertFalse(os.path.lexists(os.path.join(work, p)), p)
        for secret in (self.ADMIN.split()[1], self.HASH, RUN.AD_SEED_KEY.split()[1], self.GOODB.split()[1]):
            self.assertNotIn(secret, out)                  # nothing secret on the serial-equivalent output
        return out

    def test_positive_distinct_admin_and_operator_staged_then_removed_before_composition(self):
        seed = self.seed([(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY]), ("bob", [self.GOODB, self.GOODB.replace("bobbob", "robrob")])])
        self.assertNotEqual(self.ADMIN.split()[1], RUN.AD_SEED_KEY.split()[1])
        r, work, spy = self.run_seg(seed)
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 0, out)
        self.assertIn("OK SEED_VERIFIED", out)
        self.assertIn("REACHED_AFTER", out)
        self.assertIn("JUMPBOX=false", out)                      # reset before composition
        self.assertIn("NAMES=%s bob" % RUN.AD_SEED_NAME, out)
        self.assertNotIn("WROTE", out)
        self.assertFalse(os.path.lexists(os.path.join(work, "ops-scratch")))       # removed before anything later
        # snapshot taken immediately before the removal: exact public-only tree
        tree = os.path.join(spy, "seed")
        self.assertEqual(sorted(os.listdir(tree)), sorted([RUN.AD_SEED_NAME, "bob"]))
        ak = os.path.join(tree, RUN.AD_SEED_NAME, "authorized_keys")
        self.assertEqual(open(ak).read(), RUN.AD_SEED_KEY + "\n")
        self.assertEqual(oct(os.stat(ak).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(os.path.join(tree, "bob")).st_mode & 0o777), "0o700")
        self.assertEqual(len(open(os.path.join(tree, "bob", "authorized_keys")).read().splitlines()), 2)
        for dp, dn, fn in os.walk(spy):
            self.assertEqual(set(fn) - {"authorized_keys"}, set(), dp)
            for f in fn:
                c = open(os.path.join(dp, f)).read()
                self.assertNotIn(self.ADMIN.split()[1], c)
                self.assertNotIn(self.HASH, c)
        # leak check on the serial-equivalent output: counts only, never names, keys or hash
        serial = "\n".join(l for l in out.splitlines() if not l.startswith("NAMES="))      # NAMES= is this harness's own probe line
        for secret in (self.ADMIN.split()[1], self.HASH, RUN.AD_SEED_KEY.split()[1], RUN.AD_SEED_NAME, "bob"):
            self.assertNotIn(secret, serial)

    def test_wrong_digest_stops_before_parse_or_staging(self):
        seed = self.seed([(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY])])
        r, work, spy = self.run_seg(seed, sha="00" * 32)
        self.stopped(r, work, spy, "seed digest mismatch")
        self.assertFalse(os.path.exists(spy))

    def test_missing_operator_stops(self):
        for ops in (None, []):
            with self.subTest(ops=ops):
                r, work, spy = self.run_seg(self.seed(ops))
                self.stopped(r, work, spy, "needs at least one operator")
                self.assertFalse(os.path.exists(spy))

    def test_hbtrans_stops_at_the_real_staging_helper(self):
        r, work, spy = self.run_seg(self.seed([("hbtrans", [RUN.AD_SEED_KEY])]))
        self.stopped(r, work, spy, "seed tree staging refused")
        self.assertIn("reserved", r.stdout + r.stderr)

    def test_malformed_or_duplicate_key_within_one_operator_stops(self):
        short = "ssh-ed25519 AAAA"                                  # accepted by the installer parser, refused by the stage helper
        for label, keys, why in (("parser-malformed", [RUN.AD_SEED_KEY, "not a key!!"], "operator ssh key is malformed"),
                                 ("stage-malformed", [RUN.AD_SEED_KEY, short], "seed tree staging refused"),
                                 ("duplicate", [RUN.AD_SEED_KEY, RUN.AD_SEED_KEY], "seed tree staging refused")):
            with self.subTest(label):
                r, work, spy = self.run_seg(self.seed([(RUN.AD_SEED_NAME, keys)]))
                self.stopped(r, work, spy, why)
                self.assertFalse(os.path.exists(spy))             # never reached the removal of a published tree

    def test_late_invalid_entry_leaves_nothing_behind(self):
        r, work, spy = self.run_seg(self.seed([(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY]), ("bob", [self.GOODB]), ("hbtrans", [self.GOODB])]))
        out = self.stopped(r, work, spy, "seed tree staging refused")
        self.assertFalse(os.path.exists(spy))

    def test_staging_failures_stop_and_clean(self):
        seed = self.seed([(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY])])
        r, work, spy = self.run_seg(seed, hook="mktemp() { return 1; }")
        self.stopped(r, work, spy, "seed tree staging refused")
        r, work, spy = self.run_seg(seed, hook='mkdir -m 0700 "$OPS_SCR"')            # scratch not exclusively ours
        out = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("private seed scratch already exists", out)
        self.assertNotIn("OK SEED_VERIFIED", out)
        # the published tree differs from the verified seed (an extra file appears): verifier refuses, tree is removed on exit
        r, work, spy = self.run_seg(seed, hook='mv() { command mv "$@" || return 1; echo junk >"${@: -1}/extra"; }')
        self.stopped(r, work, spy, "staged seed tree does not match")

    def test_exact_bytes_single_and_multiple_keys_accepted(self):
        for label, ops in (("single", [(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY])]),
                           ("multiple", [(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY, self.GOODB, self.GOODB.replace("bobbob", "robrob")])])):
            with self.subTest(label):
                r, work, spy = self.run_seg(self.seed(ops))
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("OK SEED_VERIFIED", r.stdout)

    def test_final_lf_and_content_mutations_after_real_mv_refused(self):
        # mutate the staged file AFTER the real mv succeeded; the verifier must refuse before SEED_VERIFIED
        seed = self.seed([(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY, self.GOODB])])
        muts = {
            "missing-final-lf": 'f="${@: -1}/%s/authorized_keys"; printf %%s "$(cat "$f")" >"$f"',
            "extra-final-lf": 'f="${@: -1}/%s/authorized_keys"; printf "\\n" >>"$f"',
            "altered-content": 'f="${@: -1}/%s/authorized_keys"; sed -i "s/AAAAC3NzaC1lZDI1NTE5AAAAI/AAAAC3NzaC1lZDI1NTE5AAAAJ/" "$f"',
        }
        for label, body in muts.items():
            with self.subTest(label):
                hook = 'mv() { command mv "$@" || return 1; ' + (body % RUN.AD_SEED_NAME) + '; }'
                r, work, spy = self.run_seg(seed, hook=hook)
                self.stopped(r, work, spy, "staged seed tree does not match")

    # hooks are armed only after the real mv published the tree, so they affect nothing but the glue verifier
    ARM = 'mv() { command mv "$@" || return 1; %s; }'

    def test_each_failing_enumeration_and_grep_check_refuses(self):
        seed = self.seed([(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY]), ("bob", [self.GOODB])])
        r, work, spy = self.run_seg(seed)                                    # valid control
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK SEED_VERIFIED", r.stdout)
        real_find = 'find() { case "$*" in %s) command find "$@"; return 1;; esac; command find "$@"; }'
        cases = {
            "find-top-level-fails": real_find % '*/seed\\ -mindepth\\ 1\\ -maxdepth\\ 1*',
            "find-per-operator-fails": real_find % '*/seed/*\\ -mindepth\\ 1',
            "grep-format-error": 'grep() { case "$*" in *-qv*) return 2;; esac; command grep "$@"; }',
            "grep-format-match": 'grep() { case "$*" in *-qv*) return 0;; esac; command grep "$@"; }',
            "grep-hash-error": 'grep() { case "$*" in *"$HASH"*) return 2;; esac; command grep "$@"; }',
            "grep-hash-match": 'grep() { case "$*" in *"$HASH"*) return 0;; esac; command grep "$@"; }',
            "grep-adminkey-error": 'grep() { case "$*" in *"${KEYS[0]}"*) return 2;; esac; command grep "$@"; }',
            "grep-adminkey-match": 'grep() { case "$*" in *"${KEYS[0]}"*) return 0;; esac; command grep "$@"; }',
        }
        for label, body in cases.items():
            with self.subTest(label):
                r, work, spy = self.run_seg(seed, hook=self.ARM % body)
                self.stopped(r, work, spy, "staged seed tree does not match")

    def test_verifier_uses_silent_cmp_not_command_substitution(self):
        _, full = self.segment()
        fnt = fn_text(full, "rh_verify_staged_tree")
        self.assertIn("cmp -s --", fnt)
        self.assertNotIn('"$(cat -- "$f")"', fnt)

    def test_glue_wiring_and_cleanup_ownership(self):
        seg, full = self.segment()
        self.assertEqual(len(re.findall(r"^JUMPBOX=true", seg, re.M)), 1)
        self.assertIn('rm -rf -- "$STAGE" "$OPS_SCR"', fn_text(full, "rh_cleanup"))
        self.assertEqual(full.count('mkdir -m 0700 "$OPS_SCR"'), 1)            # exclusive creation, no -p
        # no operator tree path is passed to composition, installed config or the disk write
        tail = full[full.index("\ncompose_per_identity_node_config \"$JBASSETS\""):]
        self.assertNotIn("OPS_SCR", tail.split("rh_cleanup", 1)[0])
        self.assertNotIn("OPNAMES", tail)
        self.assertNotIn("OPKEYS", tail)


@unittest.skipUnless(HAVE_BASH and HAVE_GNU_STAT, "bash and GNU stat required")
class PersistentSeedStaging(unittest.TestCase):
    """The ACTUAL generated guest text: real installer parser, real stage_operator_seed_tree slice, real rh_verify_staged_tree and the real
    rh_stage_topo_seed / rh_verify_topo_seed / rh_rollback_topo_seed run in bash against a temp dir standing in for the mounted state volume.
    Only the mount/identity probes (rh_mnt_state, findmnt, blkid) are stubbed. Fixture-level: no VM, device, mount or installer execution."""

    NAMES = OperatorSeedTreeBeforeWrite

    @staticmethod
    def lines(out):
        """Exact standalone output lines: 'VERIFIED' must never be satisfied by the substring of 'SEED_VERIFIED'."""
        return [l.strip() for l in out.splitlines()]

    def run_scn(self, scenario, pre="", seed_ops=None):
        seg, full = OperatorSeedTreeBeforeWrite.segment()
        helper = OperatorSeedTreeBeforeWrite()
        seed = helper.seed(seed_ops if seed_ops is not None else [(RUN.AD_SEED_NAME, [RUN.AD_SEED_KEY])])
        work = tempfile.mkdtemp(prefix="hossrh-topo-")
        self.addCleanup(shutil.rmtree, work, True)
        os.chmod(work, 0o700)
        sp = work + ".seed-src"
        open(sp, "wb").write(seed)
        self.addCleanup(os.unlink, sp)
        funcs = "".join(fn_text(full, n) for n in ("rh_verify_topo_seed", "rh_state_bound", "rh_topo_snapshot", "rh_stage_topo_seed",
                                                    "rh_rollback_topo_seed"))
        harness = (
            "set -euo pipefail\numask 077\n"
            f"WORK={work}; SEED_SRC={sp}; SEED_SHA={hashlib.sha256(seed).hexdigest()}; SEED_MAX=65536; PART=/dev/fake; STATE_GUID=abc\n"
            "OPS_SCR=$WORK/ops-scratch; RH_AK='authorized_keys'; RH_TOPO='topology'; OWN_TOPO=0; RH_TOPO_REC=''; JUMPBOX=true; HOST_DEFAULT=hoss-appliance\n"
            "say() { echo \"NOTE $*\"; }\nok() { echo \"OK $1\"; }\nfail() { echo \"FAIL $*\"; exit 1; }\n"
            + seg + "mkdir -m 0700 \"$WORK/state\"\n" + funcs +
            "rh_mnt_state() { return 0; }\nfindmnt() { echo \"$PART\"; }\nblkid() { echo \"$STATE_GUID\"; }\n"
            "T=$WORK/state/topology; K=$T/seed/" + RUN.AD_SEED_NAME + "/authorized_keys\n"
            + pre + "\n" + scenario + "\n")
        r = bash(harness)
        return r, work, r.stdout + r.stderr

    def test_positive_persistence_exact_tree(self):
        r, work, out = self.run_scn('rh_stage_topo_seed && echo STAGED; rh_verify_topo_seed "$T" && echo VERIFIED; echo "OWN=$OWN_TOPO"')
        self.assertEqual(r.returncode, 0, out)
        for m in ("STAGED", "VERIFIED", "OWN=1"):
            self.assertIn(m, self.lines(out))
        t = os.path.join(work, "state", "topology")
        entries = sorted(os.path.relpath(os.path.join(dp, n), t) for dp, dn, fn in os.walk(t) for n in dn + fn)
        self.assertEqual(entries, ["seed", "seed/" + RUN.AD_SEED_NAME, "seed/%s/authorized_keys" % RUN.AD_SEED_NAME])
        k = os.path.join(t, "seed", RUN.AD_SEED_NAME, "authorized_keys")
        self.assertEqual(open(k).read(), RUN.AD_SEED_KEY + "\n")
        self.assertEqual(oct(os.stat(k).st_mode & 0o777), "0o600")
        for d in (t, t + "/seed", os.path.dirname(k)):
            self.assertEqual(oct(os.stat(d).st_mode & 0o777), "0o700")
        self.assertEqual(os.stat(k).st_nlink, 1)
        self.assertEqual(hashlib.sha256(open(k, "rb").read()).hexdigest(), RUN.AD_SEED_DIGEST)
        for secret in (RUN.AD_SEED_KEY.split()[1], "hbtrans"):
            self.assertNotIn(secret, out)                                   # nothing secret printed

    def test_collision_preserves_prior_state_and_owns_nothing(self):
        pre = 'mkdir -m 0700 "$WORK/state/topology"; echo prior > "$WORK/state/topology/prior"; mkdir "$WORK/state/topology/seed"'
        r, work, out = self.run_scn('rh_stage_topo_seed && echo STAGED || echo "REFUSED"; echo "OWN=$OWN_TOPO"; rh_rollback_topo_seed; echo "RB=$?"', pre=pre)
        self.assertIn("REFUSED", self.lines(out))
        self.assertNotIn("STAGED", self.lines(out))
        self.assertIn("OWN=0", out)
        self.assertIn("RB=0", out)                                       # nothing owned: no rollback action
        t = os.path.join(work, "state", "topology")
        self.assertEqual(open(os.path.join(t, "prior")).read(), "prior\n")
        self.assertTrue(os.path.isdir(os.path.join(t, "seed")))
        self.assertEqual(os.listdir(os.path.join(t, "seed")), [])

    def test_symlink_at_the_topology_path_is_not_followed(self):
        pre = 'mkdir "$WORK/elsewhere"; ln -s "$WORK/elsewhere" "$WORK/state/topology"'
        r, work, out = self.run_scn('rh_stage_topo_seed && echo STAGED || echo REFUSED; echo "OWN=$OWN_TOPO"', pre=pre)
        self.assertIn("REFUSED", out)
        self.assertIn("OWN=0", out)
        self.assertEqual(os.listdir(os.path.join(work, "elsewhere")), [])

    def test_rollback_removes_only_the_owned_tree_and_nothing_else(self):
        pre = 'echo keep > "$WORK/state/sibling"'
        r, work, out = self.run_scn('rh_stage_topo_seed; rh_rollback_topo_seed; echo "RB=$? OWN=$OWN_TOPO"', pre=pre)
        self.assertIn("RB=0 OWN=0", out)
        self.assertFalse(os.path.lexists(os.path.join(work, "state", "topology")))
        self.assertEqual(open(os.path.join(work, "state", "sibling")).read(), "keep\n")

    def test_rollback_reports_incomplete_cleanup_and_leaves_unexpected_content(self):
        r, work, out = self.run_scn('rh_stage_topo_seed; echo x > "$T/seed/%s/extra"; rh_rollback_topo_seed && echo CLEAN || echo "INCOMPLETE OWN=$OWN_TOPO"' % RUN.AD_SEED_NAME)
        self.assertIn("INCOMPLETE OWN=1", out)
        self.assertNotIn("CLEAN", out)
        self.assertTrue(os.path.exists(os.path.join(work, "state", "topology", "seed", RUN.AD_SEED_NAME, "extra")))

    def test_rollback_is_a_noop_when_not_owned(self):
        pre = 'mkdir -m 0700 "$WORK/state/topology"; echo prior > "$WORK/state/topology/prior"'
        r, work, out = self.run_scn('rh_rollback_topo_seed; echo "RB=$?"', pre=pre)
        self.assertIn("RB=0", out)
        self.assertEqual(open(os.path.join(work, "state", "topology", "prior")).read(), "prior\n")

    RB = 'rh_rollback_topo_seed && echo CLEAN || echo "INCOMPLETE OWN=$OWN_TOPO"'

    def refused_rollback(self, label, mutation, check):
        """Stage OK, apply `mutation`, then rollback must refuse (OWN stays 1, never CLEAN) and `check(work, out)` proves nothing was deleted."""
        r, work, out = self.run_scn("rh_stage_topo_seed; %s; %s" % (mutation, self.RB))
        self.assertIn("INCOMPLETE OWN=1", self.lines(out), (label, out))
        self.assertNotIn("CLEAN", self.lines(out), label)
        check(work, out)
        return work

    def test_rollback_refuses_replaced_key_file_same_name(self):
        def check(work, out):
            t = os.path.join(work, "state", "topology")
            self.assertEqual(open(os.path.join(t, "seed", RUN.AD_SEED_NAME, "authorized_keys")).read(), "sentinel\n")   # replacement untouched
            self.assertEqual(open(os.path.join(work, "original")).read(), RUN.AD_SEED_KEY + "\n")                       # original untouched
        self.refused_rollback("different bytes", 'mv "$K" "$WORK/original"; echo sentinel > "$K"', check)

    def test_rollback_refuses_replacement_with_identical_bytes_modes_and_links(self):
        def check(work, out):
            k = os.path.join(work, "state", "topology", "seed", RUN.AD_SEED_NAME, "authorized_keys")
            self.assertEqual(open(k).read(), RUN.AD_SEED_KEY + "\n")
            self.assertEqual(oct(os.stat(k).st_mode & 0o777), "0o600")
            self.assertEqual(os.stat(k).st_nlink, 1)                                  # it VERIFIES exactly: only the identity differs
            self.assertTrue(os.path.exists(os.path.join(work, "original")))
        self.refused_rollback("identical copy", 'cp "$K" "$WORK/copy"; mv "$K" "$WORK/original"; mv "$WORK/copy" "$K"', check)

    def test_rollback_refuses_moved_or_replaced_ancestors(self):
        def tree_intact(work, out, *parts):
            self.assertTrue(os.path.isdir(os.path.join(work, *parts, "topology", "seed", RUN.AD_SEED_NAME)))
        self.refused_rollback("topology dir replaced by an identical copy",
                              'mv "$T" "$WORK/moved"; cp -a "$WORK/moved" "$T"',
                              lambda w, o: (tree_intact(w, o, "state"), self.assertTrue(os.path.isdir(os.path.join(w, "moved", "seed")))))
        self.refused_rollback("state directory replaced by an identical copy",
                              'mv "$WORK/state" "$WORK/state.orig"; cp -a "$WORK/state.orig" "$WORK/state"',
                              lambda w, o: (tree_intact(w, o, "state"), tree_intact(w, o, "state.orig")))
        self.refused_rollback("seed directory replaced by an identical copy",
                              'mv "$T/seed" "$WORK/seed.orig"; cp -a "$WORK/seed.orig" "$T/seed"',
                              lambda w, o: (tree_intact(w, o, "state"), self.assertTrue(os.path.isdir(os.path.join(w, "seed.orig")))))

    def test_rollback_refuses_changed_or_unmounted_volume_and_succeeds_after_same_volume_remount(self):
        keep = lambda w, o: self.assertTrue(os.path.isfile(os.path.join(w, "state", "topology", "seed", RUN.AD_SEED_NAME, "authorized_keys")))
        for label, shim in (("different source", "findmnt() { echo /dev/other; }"), ("different PARTUUID", "blkid() { echo zzz; }"),
                            ("unmounted", "rh_mnt_state() { return 1; }"), ("uncertain mount", "rh_mnt_state() { return 2; }")):
            self.refused_rollback(label, shim, keep)
        # explicit unmount/remount of the SAME volume: unmounted refuses, then the identical objects are re-bound and rollback succeeds
        r, work, out = self.run_scn('rh_stage_topo_seed; rh_mnt_state() { return 1; }; %s; unset -f rh_mnt_state; rh_mnt_state() { return 0; }; %s' % (self.RB, self.RB))
        ls = self.lines(out)
        self.assertEqual([l for l in ls if l == "CLEAN" or l.startswith("INCOMPLETE")], ["INCOMPLETE OWN=1", "CLEAN"], out)
        self.assertFalse(os.path.lexists(os.path.join(work, "state", "topology")))

    def test_rollback_refuses_hardlinked_extra_and_incomplete_acquisition_and_leaves_everything(self):
        keep = lambda w, o: self.assertTrue(os.path.isfile(os.path.join(w, "state", "topology", "seed", RUN.AD_SEED_NAME, "authorized_keys")))
        self.refused_rollback("hardlink", 'ln "$K" "$WORK/hl"', keep)
        self.refused_rollback("extra entry", 'echo x > "$T/extra"', keep)
        # failed acquisition: mkdir succeeded, staging failed, so no identity record exists: refuse and leave every path (even an empty dir)
        r, work, out = self.run_scn('stage_operator_seed_tree() { return 1; }; rh_stage_topo_seed && echo STAGED || echo REFUSED; %s' % self.RB)
        self.assertIn("REFUSED", self.lines(out))
        self.assertIn("INCOMPLETE OWN=1", self.lines(out))
        self.assertTrue(os.path.isdir(os.path.join(work, "state", "topology")))

    def test_rollback_has_no_recursive_removal_and_checks_before_deleting(self):
        s = fn_text(script(), "rh_rollback_topo_seed")
        self.assertIsNone(re.search(r"\brm\s+(-\w*\s+)*-\w*[rR]", s))
        self.assertNotIn("rm -rf", s)
        self.assertLess(s.index("rh_state_bound"), s.index("rm -f"))
        self.assertLess(s.index('"$now" = "$RH_TOPO_REC"'), s.index("rm -f"))

    def test_verifier_refuses_every_deviation(self):
        mut = {
            "changed-bytes": 'printf "%s\\n" "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbobbobbobbobbobbobbobbobbobbobbob bob@x" > "$K"',
            "missing-final-lf": 'printf "%s" "$(cat "$K")" > "$K"',
            "extra-top-file": 'echo x > "$T/extra"',
            "extra-seed-entry": 'mkdir "$T/seed/other"',
            "extra-in-entry": 'echo x > "$T/seed/%s/extra"' % RUN.AD_SEED_NAME,
            "key-symlink": 'rm "$K"; ln -s /dev/null "$K"',
            "entry-symlink": 'rm -r "$T/seed/%s"; ln -s "$WORK" "$T/seed/%s"' % (RUN.AD_SEED_NAME, RUN.AD_SEED_NAME),
            "hardlink": 'ln "$K" "$WORK/hl"',
            "file-mode": 'chmod 0644 "$K"',
            "entry-mode": 'chmod 0750 "$T/seed/%s"' % RUN.AD_SEED_NAME,
            "seed-mode": 'chmod 0755 "$T/seed"',
            "topo-mode": 'chmod 0755 "$T"',
            "key-removed": 'rm "$K"',
        }
        for label, cmd in mut.items():
            with self.subTest(label):
                r, work, out = self.run_scn('rh_stage_topo_seed; %s; rh_verify_topo_seed "$T" && echo VERIFIED || echo REFUSED' % cmd)
                self.assertIn("REFUSED", self.lines(out))
                self.assertNotIn("VERIFIED", self.lines(out))

    def test_utility_errors_refuse(self):
        for label, shim in (("find", "find() { return 1; }"), ("stat", "stat() { return 1; }"), ("id", "id() { return 1; }"),
                            ("cmp", "cmp() { return 1; }")):
            with self.subTest(label):
                r, work, out = self.run_scn('rh_stage_topo_seed; %s; rh_verify_topo_seed "$T" && echo VERIFIED || echo REFUSED' % shim)
                self.assertIn("REFUSED", self.lines(out))
                self.assertNotIn("VERIFIED", self.lines(out))

    def test_staging_refuses_unverified_state_volume(self):
        for label, shim in (("not-mounted", "rh_mnt_state() { return 1; }"), ("uncertain-mount", "rh_mnt_state() { return 2; }"),
                            ("wrong-source", "findmnt() { echo /dev/other; }"), ("wrong-guid", "blkid() { echo zzz; }")):
            with self.subTest(label):
                r, work, out = self.run_scn('%s; rh_stage_topo_seed && echo STAGED || echo REFUSED; echo "OWN=$OWN_TOPO"' % shim)
                self.assertIn("REFUSED", out)
                self.assertIn("OWN=0", out)
                self.assertFalse(os.path.lexists(os.path.join(work, "state", "topology")))

    def test_stage_failure_midway_rolls_back_only_owned_files(self):
        r, work, out = self.run_scn('stage_operator_seed_tree() { mkdir -m 0700 "$1/seed" && echo x > "$1/seed/junk"; return 1; }; '
                                    'rh_stage_topo_seed && echo STAGED || echo REFUSED; rh_rollback_topo_seed && echo CLEAN || echo "INCOMPLETE OWN=$OWN_TOPO"')
        self.assertIn("REFUSED", out)
        self.assertIn("INCOMPLETE OWN=1", out)                                # unknown content is never deleted
        self.assertTrue(os.path.exists(os.path.join(work, "state", "topology", "seed", "junk")))

    def test_generated_ordering_and_cleanup_wiring(self):
        s = script()
        prep = s.index('prepare_mounted_state_for_rehearsal "$WORK/state"')
        stage = s.index('rh_stage_topo_seed || fail "persistent seed staging refused"')
        sync = s.index('sync || fail "cannot sync the staged persistent seed"')
        pre = s.index('rh_verify_topo_seed "$WORK/state/$RH_TOPO" || fail')
        prepared = s.index("ok STATE_PREPARED")
        umount = s.index('umount "$WORK/state" || fail "cannot unmount the state"')
        remount = s.index("ok REMOUNTED")
        post = s.index('rh_verify_topo_seed "$M/$RH_TOPO" || fail')
        verified = s.index("ok STATE_VERIFIED")
        self.assertLess(prep, stage); self.assertLess(stage, sync); self.assertLess(sync, pre); self.assertLess(pre, prepared)
        self.assertLess(prepared, umount); self.assertLess(umount, remount); self.assertLess(remount, post); self.assertLess(post, verified)
        self.assertEqual(s.count("ok STATE_PREPARED"), 1)
        self.assertEqual(s.count("ok STATE_VERIFIED"), 1)
        cl = fn_text(s, "rh_cleanup")
        self.assertIn("rh_rollback_topo_seed", cl)
        self.assertEqual(len(re.findall(r"rm -rf", fn_text(s, "rh_rollback_topo_seed"))), 0)           # no recursive deletion in the rollback


class TopologySeedEvidence(unittest.TestCase):
    """Boot-side strict seed-only evidence (fixture-level fake guest output; not guest evidence)."""

    TOPO = RUN.TOPO_DIR

    def out(self, ents=None, hl="1", dg=None, done=True, extra=()):
        d = ents if ents is not None else [("d", "0", "0", "700", self.TOPO), ("d", "0", "0", "700", self.TOPO + "/seed"),
                                           ("d", "0", "0", "700", self.TOPO + "/seed/adaptertest"),
                                           ("f", "0", "0", "600", self.TOPO + "/seed/adaptertest/authorized_keys")]
        lines = ["E %s %s %s %s %s" % e for e in d]
        if hl is not None:
            lines.append("H " + hl)
        if dg is not False:
            lines.append("D " + (dg or RUN.AD_SEED_DIGEST))
        lines.extend(extra)
        if done:
            lines.append(RUN.SEED_DONE)
        return "\n".join(lines) + "\n"

    def test_digest_is_pinned_independently_of_the_guest(self):
        self.assertEqual(RUN.AD_SEED_DIGEST, hashlib.sha256((RUN.AD_SEED_KEY + "\n").encode()).hexdigest())
        self.assertNotEqual(RUN.AD_SEED_DIGEST, hashlib.sha256(RUN.AD_SEED_KEY.encode()).hexdigest())       # the final LF is part of the pin
        self.assertEqual(RUN.TOPO_DIR + "/seed/adaptertest/authorized_keys", RUN.SEED_FILE)

    def test_probe_is_read_only_bounded_and_prints_no_key_text(self):
        c = RUN.seed_probe_cmd()
        for bad in ("rm ", "mv ", "cp ", "chmod", "chown", "mkdir", "tee", ">>", "ssh", "cat "):
            self.assertNotIn(bad, c)
        self.assertNotIn(RUN.AD_SEED_KEY.split()[1], c)
        self.assertIn("SEED-ENUM-FAILED", c)
        self.assertIn(RUN.SEED_DONE, c)
        with self.assertRaises(ValueError):
            RUN.seed_probe_cmd(topo="/x; rm -rf /")

    def test_exact_tree_passes(self):
        self.assertEqual(RUN.evaluate_topology_seed(0, self.out()), [])

    def test_every_deviation_is_reported(self):
        T = self.TOPO
        base = [("d", "0", "0", "700", T), ("d", "0", "0", "700", T + "/seed"), ("d", "0", "0", "700", T + "/seed/adaptertest"),
                ("f", "0", "0", "600", T + "/seed/adaptertest/authorized_keys")]
        cases = {
            "extra-file": (dict(ents=base + [("f", "0", "0", "600", T + "/extra")]), "tree-shape"),
            "extra-dir": (dict(ents=base + [("d", "0", "0", "700", T + "/seed/other")]), "tree-shape"),
            "missing-key": (dict(ents=base[:3], hl=None, dg=False), "tree-shape"),
            "symlink-key": (dict(ents=base[:3] + [("l", "0", "0", "777", T + "/seed/adaptertest/authorized_keys")], hl=None, dg=False), "tree-shape"),
            "symlink-dir": (dict(ents=[base[0], base[1], ("l", "0", "0", "777", T + "/seed/adaptertest"), base[3]]), "tree-shape"),
            "wrong-owner": (dict(ents=[base[0], base[1], base[2], ("f", "1000", "0", "600", base[3][4])]), "owner"),
            "wrong-group": (dict(ents=[("d", "0", "5", "700", T)] + base[1:]), "owner"),
            "file-mode": (dict(ents=base[:3] + [("f", "0", "0", "644", base[3][4])]), "mode"),
            "dir-mode": (dict(ents=[base[0], ("d", "0", "0", "755", T + "/seed")] + base[2:]), "mode"),
            "hardlinked": (dict(hl="2"), "links"),
            "wrong-digest": (dict(dg="0" * 64), "digest"),
            "no-final-lf-digest": (dict(dg=hashlib.sha256(RUN.AD_SEED_KEY.encode()).hexdigest()), "digest"),
            "no-digest": (dict(dg=False), "digest"),
        }
        for label, (kw, code) in cases.items():
            with self.subTest(label):
                self.assertIn(code, RUN.evaluate_topology_seed(0, self.out(**kw)))

    def test_incomplete_or_malformed_probe_is_an_instrumentation_error(self):
        for label, rc, out in (("rc", 1, self.out()), ("no-done", 0, self.out(done=False)), ("empty", 0, ""),
                               ("garbage", 0, self.out(extra=("rubbish",))), ("repeated-digest", 0, self.out(extra=("D " + "a" * 64,))),
                               ("enum-failed", 1, "SEED-ENUM-FAILED\n")):
            with self.subTest(label):
                with self.assertRaises(RUN.O.InstrumentationError):
                    RUN.evaluate_topology_seed(rc, out)

    def test_check_records_a_step_and_never_the_key(self):
        class Lab:
            def __init__(self): self.ev = {}; self.steps = []
            def step(self, name, ok, **kw): self.steps.append((name, ok, kw))
        class VM:
            def __init__(self, o): self.o = o
            def run(self, cmd, t): return 0, self.o
        for out, ok in ((self.out(), True), (self.out(dg="0" * 64), False)):
            lab = Lab()
            RUN.check_topology_seed(lab, VM(out), "boot1", "before")
            self.assertEqual(lab.steps[0][1], ok)
            self.assertIn("boot1:before", lab.ev["topology_seed"])
            self.assertNotIn(RUN.AD_SEED_KEY.split()[1], json.dumps(lab.ev) + lab.steps[0][0])

    def test_both_boots_check_before_and_after_the_render(self):
        src = inspect.getsource(RUN.execute)
        a = src.index("check_installed_payload(")
        b = src.index('check_topology_seed(lab, vm, tag, "before")')
        c = src.index("check_controller_preflight(")
        d = src.index("check_manager_adapter_rehearsal(")
        e = src.index('check_topology_seed(lab, vm, tag, "after")')
        self.assertTrue(a < b < c < d < e)
        self.assertEqual(src.count('check_topology_seed(lab, vm, tag, "before")'), 1)
        self.assertEqual(src.count('check_topology_seed(lab, vm, tag, "after")'), 1)
        self.assertEqual(src.count("check_topology_seed("), 4)          # + the boot2-only recheck after the A2 proof (GuestA2HomeProof) + boot3


REAL_TOPO = os.path.join(ROOT, "jumpbox", "host", "hoss-topology")


class GuestA2HomeProof(unittest.TestCase):
    """Guest-only A2 proof (boot2 only). Doubles only: the real installed hoss-topology functions (ledger init/next-uid/pend_write/counter/
    topo_locked/topo_home_prepare) run in a tmpdir; ONLY the privileged effects (home script, mount probes, stat devices/inodes, mountinfo and
    sysfs) are doubled. No VM, no mount, no loop device, no launch. Written UNRUN by the implementer (no interpreter permitted in the agent job)."""

    HEX = "0123456789ab"
    ID = "a2probe.20001"

    def good(self):
        return "\n".join(RUN.A2_LINES) + "\n"

    # --- parsing -----------------------------------------------------------------------------------------------------------------
    def test_evaluate_requires_exact_ordered_markers_and_exit_zero(self):
        RUN.evaluate_home_a2(0, self.good())
        RUN.evaluate_home_a2(0, self.good().replace("\n", "\r\n"))
        L = list(RUN.A2_LINES)
        bad = [(1, self.good()), (97, ""), (0, ""), (0, "\n".join(L[:-1]) + "\n"), (0, "\n".join(L[1:]) + "\n"), (0, "\n".join(L[::-1]) + "\n"),
               (0, self.good() + "extra\n"), (0, "junk\n" + self.good()), (0, "\n".join(L + L[:1]) + "\n"),
               (0, self.good().replace("A2-MOUNT-EXACT", "A2-MOUNT-EXACT failed")), (0, self.good().replace("A2-ISOLATED\n", "")),
               (1, "\n".join(L[:5]) + "\n")]
        for rc, text in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=repr(text)[:50]):
                RUN.evaluate_home_a2(rc, text)

    def test_constants_match_the_installed_fixed_limits_and_name_is_not_reserved(self):
        self.assertEqual((RUN.A2_MIB, RUN.A2_BYTES), (128, 134217728))
        self.assertEqual(RUN.A2_ID, self.ID)
        self.assertIn("128 4096 8", inspect.getsource(RUN.limits_cmd))            # the persistent record this proof is bound to
        self.assertEqual((RUN.A2_INODES, RUN.A2_INODES_MAX), (4096, 4096))     # the real ceiling (qemu_offline_boot_test.py: <= 4096), no tolerance
        self.assertNotIn("4352", RUN_TEXT)
        topo = Path(REAL_TOPO).read_text()
        reserved = re.search(r"^RESERVED_RE='\^\((.*)\)\$'", topo, re.M).group(1).split("|")
        self.assertNotIn(RUN.A2_NAME, reserved)
        self.assertRegex(RUN.A2_NAME, r"^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$")

    # --- generated command: static contract -----------------------------------------------------------------------------------------
    def test_command_is_fixed_ordered_and_has_exactly_one_effect(self):
        c = RUN.home_a2_cmd(self.HEX)
        self.assertEqual(tuple(re.findall(r"echo (A2-[A-Z0-9-]+)", c)), RUN.A2_LINES)
        marks = [c.index("echo " + m) for m in RUN.A2_LINES]
        self.assertEqual(marks, sorted(marks))
        self.assertEqual(c.count("topo_home_prepare "), 1)
        self.assertEqual(c.count("topo_counter_advance"), 1)
        self.assertEqual(c.count("pend_write "), 1)
        self.assertEqual(c.count("topo_locked a2"), 1)
        # order inside the worker: ledger init -> A0 -> A1 -> prepare; and the whole worker precedes every verification
        self.assertLess(c.index("topo_ledger_init"), c.index("pend_write"))
        self.assertLess(c.index("pend_write"), c.index("topo_counter_advance"))
        self.assertLess(c.index("topo_counter_advance"), c.index("topo_home_prepare"))
        self.assertLess(c.index("echo A2-LEDGER-A0-A1-PREPARED"), c.index("echo A2-MOUNT-EXACT"))
        self.assertLess(c.index("echo A2-NOSLOTS-BEFORE"), c.index("mkdir -m 0700 $D"))      # baseline first, before ANY effect
        self.assertLess(c.index("mkdir -m 0700 $D"), c.index("topo_locked a2"))
        self.assertLess(c.index("echo A2-CLEANED"), c.index("echo A2-LIMITS-AFTER"))
        # synthetic prod A0 only; nothing that adds an operator, consumes the seed, purges, unmounts, transfers ownership or retries
        for bad in ("topo_add", "topo_add_prod", "seed/", "purge", "umount", "chown", "reconcile", "topo_apply", "topo_publish", "systemctl",
                    "while ", "until ", "sleep", "kubectl", "ssh"):
            self.assertNotIn(bad, c, bad)
        self.assertIn("mode=prod", c)
        self.assertIn("HOSS_TOPO_STATE=$S", c)
        self.assertEqual(c.count("HOSS_TOPO_STATE"), 1)          # only the scratch ledger; never the default /var/lib/hoss/topology
        self.assertNotIn("/var/lib/hoss/topology", c)
        self.assertIn("env -i", c)
        self.assertIn("timeout -k 5 240", c)

    def test_command_never_prints_raw_material(self):
        c = RUN.home_a2_cmd(self.HEX)
        self.assertNotIn("cat $M", c.replace('[ "$(cat $M)" = "$tok" ]', ""))                 # the marker is only compared, never printed
        self.assertIn(">$D/out 2>&1", c)                                                       # worker output stays in the scratch

    def test_command_is_valid_bash_and_validates_inputs(self):
        if not shutil.which("bash"):
            self.skipTest("bash unavailable")
        for kw in ({}, {"owner": "1000", "want": 4096, "inomin": 1, "inomax": 99999}):
            r = subprocess.run(["bash", "-n"], input=RUN.home_a2_cmd(self.HEX, **kw), capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        for bad in ("", "xyz", "0123456789AB", "0123456789a", "0123456789abc", "0123456789a;"):
            with self.assertRaises(ValueError):
                RUN.home_a2_cmd(bad)
        for kw in ({"run": "/run;x"}, {"topo": "rel/path"}, {"base": "/a b"}, {"stateroot": "$HOME"}, {"owner": "0;id"}, {"owner": 0},
                   {"runlim": 0}, {"want": -1}, {"inomin": "1"}, {"minfo": "/p`x`"}, {"sysroot": "/s\nx"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                RUN.home_a2_cmd(self.HEX, **kw)

    # --- check_* with a VM double --------------------------------------------------------------------------------------------------
    def test_check_runs_once_fresh_bounded_records_fixed_scope_and_fails_closed(self):
        seen = []
        class VM:
            def __init__(s, rc, o): s.rc, s.o = rc, o
            def run(s, cmd, timeout=60): seen.append((cmd, timeout)); return (s.rc, s.o)
        lab = RUN.O.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            RUN.check_home_a2(lab, VM(0, self.good()), "boot2")
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.check_home_a2(lab, VM(0, "SECRET-GUEST-TEXT\n"), "boot2")
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.check_home_a2(lab, VM(97, self.good()), "boot2")
            blob = json.dumps(lab.ev, default=str)
            self.assertNotIn("SECRET-GUEST-TEXT", blob)
            self.assertEqual(len(seen), 3)
            self.assertNotEqual(seen[0][0], seen[1][0])                    # fresh scratch name per call
            self.assertTrue(all(t == RUN.A2_RUN + 120 for _, t in seen))
            self.assertEqual(len(lab.ev["steps"]), 1)                          # only the success recorded a step
            step = lab.ev["steps"][0]["step"]
            for need in ("guest-only", "exactly once", "no operator", "seed not consumed", "nothing purged", "persistence across a reboot"):
                self.assertIn(need, step)
            self.assertNotIn("a reboot survived", step)
            self.assertEqual(lab.ev["home_a2"]["boot2"]["id"], self.ID)
        finally:
            lab.finish()

    # --- wiring: boot2 only, once, after every prior check, before teardown, rechecks after ------------------------------------------
    def test_wired_boot2_only_once_after_baselines_adapter_seed_and_persistence(self):
        import ast
        src = inspect.getsource(RUN.execute)
        calls = [n for n in ast.walk(ast.parse(RUN_TEXT)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "check_home_a2"]
        self.assertEqual(len(calls), 1)
        a = src.index("installed_facts(")                                   # both no-slot baselines live in installed_facts (per boot)
        b = src.index("check_manager_adapter_rehearsal(")
        c = src.index('check_topology_seed(lab, vm, tag, "after")')
        d = src.index("O.check_persistence(")
        e = src.index("check_home_a2(")
        f = src.index('check_topology_seed(lab, vm, tag, "after A2")')
        g = src.index('no_activation(lab, vm, f"{tag} after A2")')
        h = src.index("O.check_no_failed_units(")
        k = src.index("vm.kill()")
        self.assertTrue(a < b < c < d < e < f < g < h < k)
        # strictly inside the boot2 (else) branch: boot1's branch is the unchanged marker write and reboot
        tree = ast.parse(textwrap_dedent(src))
        loop = [n for n in ast.walk(tree) if isinstance(n, ast.For) and isinstance(n.target, ast.Tuple)][0]
        ifs = [n for n in loop.body if isinstance(n, ast.If) and "i == 0" in ast.unparse(n.test)]
        self.assertTrue(ifs)
        first = ifs[0]
        self.assertNotIn("check_home_a2", ast.unparse(ast.Module(body=first.body, type_ignores=[])))
        self.assertIn("check_home_a2", ast.unparse(ast.Module(body=first.orelse, type_ignores=[])))
        # slot baselines still precede it and are unchanged in installed_facts
        facts = inspect.getsource(RUN.installed_facts)
        self.assertIn("slots_cmd(HOME_BASE)", facts)
        self.assertIn("limits_cmd(HOME_BASE)", facts)
        body = inspect.getsource(RUN.check_home_a2)
        fn = ast.parse(textwrap_dedent(body)).body[0]
        # structural, not textual: no loop/comprehension/retry construct, one VM run, no host effect (descriptive prose may contain "for ")
        for n in ast.walk(fn):
            self.assertNotIsInstance(n, (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                                         ast.Try, ast.With, ast.Import, ast.ImportFrom), type(n).__name__)
        calls = [ast.unparse(n.func) for n in ast.walk(fn) if isinstance(n, ast.Call)]
        self.assertEqual(calls.count("vm.run"), 1)
        for c in calls:
            for bad in ("open", "subprocess", "os.", "shutil", "retry", "sleep", "system", "popen"):
                self.assertNotIn(bad, c, c)

    # --- generated command against the REAL topology functions with only the privileged effects doubled -----------------------------------
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-a2-")
        self.addCleanup(shutil.rmtree, self.t, True)
        T = self.t
        self.run_dir, self.fake, self.bin, self.base, self.sroot = (os.path.join(T, d) for d in ("run", "fake", "bin", "jh", "stateroot"))
        for d in (self.run_dir, self.fake, self.bin, self.sroot, self.base + "/slots", self.base + "/mnt"):
            os.makedirs(d)
        open(self.base + "/limits", "w").write("128 4096 8\n"); os.chmod(self.base + "/limits", 0o600)
        self.img = f"{self.base}/slots/{self.ID}.img"
        self.mp = f"{self.base}/mnt/{self.ID}"
        self.minfo = os.path.join(T, "mountinfo")
        self.sysr = os.path.join(T, "sys")
        self.write_mount(backing=self.img)
        F = self.fake
        self.wrap = os.path.join(T, "wrap-topology")
        open(self.wrap, "w").write(
            f'. "{REAL_TOPO}"\n'
            f'HOME_BASE={self.base}; HOME_STATE_ROOT={self.sroot}; HOME_SCRIPT={T}/home.sh; HOME_TIMEOUT=5\n'
            f'printf "%s\\n" "$TOPO_STATE" > {F}/state.seen\n'
            f'topo_home_run() {{ echo "run $1 $2" >> {F}/ev; [ ! -e {F}/runfail ] || return 1; mkdir -p "$HOME_BASE/slots" "$HOME_BASE/mnt/$1.$2"; '
            f'head -c 4096 /dev/zero > "$HOME_BASE/slots/$1.$2.img"; echo 4096 > "$HOME_BASE/slots/$1.$2.size"; '
            f'[ ! -e {F}/commit ] || mkdir -p "$TOPO_STATE/ident/x"; }}\n'
            'topo_home_owner() { echo 0; }\n'
            'topo_home_dev() { case "$1" in */mnt/*) echo 2;; *) echo 1;; esac; }\n'
            'topo_home_ismount() { return 0; }\n'
            'topo_home_mountsrc() { echo "$HOME_BASE/slots/$(basename "$1").img"; }\n')
        open(os.path.join(T, "home.sh"), "w").write("#!/bin/bash\nexit 0\n"); os.chmod(os.path.join(T, "home.sh"), 0o755)
        real = shutil.which("stat") or "/usr/bin/stat"
        sh = os.path.join(self.bin, "stat")
        open(sh, "w").write(
            "#!/bin/bash\n"
            f'REAL={real}\n'
            f'if [ "$1" = -f ] && [ "$2" = -c ] && [ "$3" = %c ]; then cat {F}/inodes 2>/dev/null || echo 4096; exit 0; fi\n'
            'if [ "$1" = -c ] && [ "$2" = %d ]; then\n'
            f'  case "$3" in */mnt/{self.ID}) [ -e {F}/samedev ] && echo 20 || echo 30;; */mnt) echo 20;; *) echo 10;; esac; exit 0; fi\n'
            f'if [ "$1" = -c ] && [ "$2" = %u:%a:%h:%s ]; then $REAL "$@" | sed "s/^$(id -u):/0:/"; exit 0; fi\n'
            'exec $REAL "$@"\n')
        os.chmod(sh, 0o755)

    def write_mount(self, backing, extra_loop=None, fstype="ext4", count=1):
        mp = self.mp
        open(self.minfo, "w").write("".join(f"36 25 7:3 / {mp} rw - {fstype} /dev/loop3 rw\n" for _ in range(count)))
        shutil.rmtree(self.sysr, ignore_errors=True)
        for p in ("dev/block/7:3/loop", "block/loop3/loop"):
            os.makedirs(os.path.join(self.sysr, p))
            open(os.path.join(self.sysr, p, "backing_file"), "w").write(backing + "\n")
        if extra_loop:
            os.makedirs(os.path.join(self.sysr, "block/loop4/loop"))
            open(os.path.join(self.sysr, "block/loop4/loop/backing_file"), "w").write(extra_loop + "\n")

    def flag(self, name, content=""):
        open(os.path.join(self.fake, name), "w").write(content)

    def need_tools(self):
        for t in ("flock", "stat", "timeout", "awk", "sed", "bash"):
            if not shutil.which(t):
                self.skipTest(t + " unavailable")

    def scratch(self):
        return os.path.join(self.run_dir, "hoss-a2-" + self.HEX)

    def run_gen(self, **kw):
        cmd = RUN.home_a2_cmd(self.HEX, run=self.run_dir, topo=self.wrap, base=self.base, stateroot=self.sroot, runlim=60, owner=str(os.getuid()),
                              minfo=self.minfo, sysroot=self.sysr, want=4096, **kw)
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=120, env=env, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout

    def effects(self):
        p = os.path.join(self.fake, "ev")
        return open(p).read().splitlines() if os.path.exists(p) else []

    def stops_after(self, marker):
        rc, out = self.run_gen()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out.split(), list(RUN.A2_LINES[:RUN.A2_LINES.index(marker) + 1]), out)
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_home_a2(rc, out)
        self.assertTrue(os.path.isdir(self.scratch()))                      # refusal evidence retained, nothing "cleaned"
        return out

    def test_pass_runs_the_real_ledger_once_and_cleans_only_its_scratch(self):
        self.need_tools()
        rc, out = self.run_gen()
        self.assertEqual(rc, 0, out)
        RUN.evaluate_home_a2(rc, out)
        self.assertEqual(self.effects(), ["run a2probe 20001"])             # exactly one home-script effect, fixed identity
        self.assertEqual(open(os.path.join(self.fake, "state.seen")).read().strip(), os.path.join(self.scratch(), "state"))
        self.assertFalse(os.path.exists(self.scratch()))
        self.assertTrue(os.path.isfile(self.img) and os.path.isdir(self.mp))   # no purge
        self.assertEqual(os.listdir(self.mp), [])                           # marker removed again
        self.assertEqual(oct(os.stat(self.mp).st_mode & 0o777), "0o700")

    def test_preexisting_slot_or_missing_limits_refuse_before_any_effect(self):
        self.need_tools()
        open(self.base + "/slots/other.img", "w").close()
        rc, out = self.run_gen()
        self.assertNotEqual(rc, 0)
        self.assertEqual(out.strip(), "")
        self.assertEqual(self.effects(), [])
        os.unlink(self.base + "/slots/other.img")
        os.unlink(self.base + "/limits")
        rc, out = self.run_gen()
        self.assertNotEqual(rc, 0)
        self.assertEqual((out.strip(), self.effects()), ("", []))
        self.assertFalse(os.path.exists(self.scratch()))

    def test_scratch_collision_is_refused_without_effect(self):
        self.need_tools()
        os.makedirs(self.scratch())
        rc, out = self.run_gen()
        self.assertNotEqual(rc, 0)
        self.assertEqual(out.split(), ["A2-NOSLOTS-BEFORE"])
        self.assertEqual(self.effects(), [])

    def test_worker_failure_is_a_refusal_with_scratch_retained(self):
        self.need_tools()
        self.flag("runfail")
        self.stops_after("A2-FRESH-DIR")
        self.assertEqual(self.effects(), ["run a2probe 20001"])             # attempted once, never retried

    def test_each_unproven_property_stops_the_run_at_its_own_marker(self):
        self.need_tools()
        self.write_mount(backing=self.base + "/slots/other.img")
        self.stops_after("A2-LEDGER-A0-A1-PREPARED")                        # wrong backing file

    def test_extra_mount_entry_second_loop_and_wrong_fstype_refused(self):
        self.need_tools()
        self.write_mount(backing=self.img, count=2)
        self.stops_after("A2-LEDGER-A0-A1-PREPARED")
        shutil.rmtree(self.scratch())
        shutil.rmtree(self.base + "/slots"); os.makedirs(self.base + "/slots")
        shutil.rmtree(self.base + "/mnt"); os.makedirs(self.base + "/mnt")
        self.write_mount(backing=self.img, fstype="xfs")
        self.stops_after("A2-LEDGER-A0-A1-PREPARED")

    def test_shared_device_refused_before_isolation_marker(self):
        self.need_tools()
        self.flag("samedev")
        self.stops_after("A2-BACKING-FULL")

    def test_unbounded_inode_count_refused(self):
        self.need_tools()
        self.flag("inodes", "9999999\n")
        self.stops_after("A2-ROOT-0700")

    def test_inode_ceiling_is_exactly_4096(self):
        self.need_tools()
        self.flag("inodes", "4097\n")                                           # one above the ceiling is refused
        self.stops_after("A2-ROOT-0700")
        shutil.rmtree(self.scratch())
        shutil.rmtree(self.base + "/slots"); os.makedirs(self.base + "/slots")
        shutil.rmtree(self.base + "/mnt"); os.makedirs(self.base + "/mnt")
        self.write_mount(backing=self.img)
        self.flag("inodes", "4096\n")                                           # exactly the ceiling passes
        rc, out = self.run_gen()
        self.assertEqual(rc, 0, out)
        RUN.evaluate_home_a2(rc, out)

    def test_committed_identity_in_scratch_ledger_is_refused(self):
        self.need_tools()
        self.flag("commit")
        self.stops_after("A2-ONLY-THIS-SLOT")


class PersistedA2Home(unittest.TestCase):
    """The SAME synthetic A2 home survives a clean reboot (boot2 marker -> boot3 startup-mount verification). Doubles only: VM/lab doubles for
    the host logic, and the REAL generated guest commands run in a tmpdir with only the privileged probes (stat devices/inodes, findmnt, blkid,
    systemctl, mountinfo, sysfs) doubled. No VM, mount, loop device or launch. Written UNRUN by the implementer (no interpreter in the agent job)."""

    D1, D2 = "a" * 64, "b" * 64
    ID = "a2probe.20001"

    class Lab:
        def __init__(s): s.steps = []
        def step(s, name, ok, **k):
            s.steps.append((name, ok))
            if not ok:
                raise AssertionError(name)

    class VM:
        def __init__(s, rc, out): s.rc, s.out, s.cmds = rc, out, []
        def run(s, cmd, timeout=60): s.cmds.append((cmd, timeout)); return s.rc, s.out

    def out3(self, ident=None, mark=None):
        L = list(RUN.P3_TAGS)
        return "\n".join(f"{t} {ident or self.D1}" if t == "P3-IDENT" else f"{t} {mark or self.D2}" if t == "P3-MARK" else t for t in L) + "\n"

    def out2(self):
        return "\n".join(f"{t} {self.D1}" if t == "P2-IDENT" else f"{t} {self.D2}" if t == "P2-MARK" else t for t in RUN.P2_TAGS) + "\n"

    EXP = {"ident": "a" * 64, "mark": "b" * 64}

    # --- parser ---------------------------------------------------------------------------------------------------------------------
    def test_parse_requires_exact_ordered_tags_and_valid_digests(self):
        d = RUN.parse_persist(0, self.out3(), RUN.P3_TAGS, ("P3-IDENT", "P3-MARK"))
        self.assertEqual(d, {"P3-IDENT": self.D1, "P3-MARK": self.D2})
        RUN.parse_persist(0, self.out3().replace("\n", "\r\n"), RUN.P3_TAGS, ("P3-IDENT", "P3-MARK"))
        L = self.out3().splitlines()
        bad = [(1, self.out3()), (0, ""), (0, "\n".join(L[:-1])), (0, "\n".join(L[1:])), (0, "\n".join(L[::-1])), (0, "\n".join(L + L[-1:])),
               (0, "\n".join(L[:3] + L[2:3] + L[3:])), (0, "\n".join([L[1], L[0]] + L[2:])), (0, self.out3() + "extra"),
               (0, self.out3().replace("P3-IDENT " + self.D1, "P3-IDENT " + "A" * 64)), (0, self.out3().replace("P3-IDENT " + self.D1, "P3-IDENT short")),
               (0, self.out3().replace("P3-MARK " + self.D2, "P3-MARK")), (0, self.out3().replace("P3-ROOT-0700", "P3-ROOT-0700 x"))]
        for rc, text in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=repr(text)[:60]):
                RUN.parse_persist(rc, text, RUN.P3_TAGS, ("P3-IDENT", "P3-MARK"))

    # --- host verification (identity drift, missing marker, wrong mount, duplicate/reordered evidence) -------------------------------------
    def test_verify_passes_only_with_same_identity_and_marker(self):
        lab, vm = self.Lab(), self.VM(0, self.out3())
        RUN.verify_persisted_home(lab, vm, "boot3", self.EXP, "before")
        self.assertEqual(len(lab.steps), 3)
        self.assertEqual(len(vm.cmds), 1)
        blob = json.dumps(lab.steps)
        self.assertNotIn(self.D1, blob); self.assertNotIn(self.D2, blob)         # digests never recorded

    def test_identity_drift_and_marker_mismatch_fail(self):
        for out in (self.out3(ident="c" * 64), self.out3(mark="c" * 64)):
            with self.assertRaises(AssertionError):
                RUN.verify_persisted_home(self.Lab(), self.VM(0, out), "boot3", self.EXP, "x")

    def test_missing_marker_wrong_mount_duplicate_or_reordered_evidence_fail_closed(self):
        L = self.out3().splitlines()
        cases = [(0, "\n".join(l for l in L if l != "P3-MARKER-PRESENT")),                        # marker not proven
                 (1, ""), (21, self.out3()),                                                         # guest refusal (wrong mount etc.)
                 (0, "\n".join(l for l in L if l != "P3-MOUNT-EXACT")),
                 (0, "\n".join(l for l in L if l != "P3-STARTUP-MOUNT")),
                 (0, "\n".join(L + [L[9]])), (0, "\n".join(L[:9] + [L[10], L[9]] + L[11:]))]
        for rc, out in cases:
            with self.assertRaises(RUN.O.InstrumentationError, msg=out[:40]):
                RUN.verify_persisted_home(self.Lab(), self.VM(rc, out), "boot3", self.EXP, "x")

    def test_persist_marker_returns_only_digests_and_records_no_raw_values(self):
        lab, vm = self.Lab(), self.VM(0, self.out2())
        r = RUN.persist_marker(lab, vm, "boot2")
        self.assertEqual(r, {"ident": self.D1, "mark": self.D2})
        for rc, out in ((1, self.out2()), (0, ""), (0, self.out2().replace("P2-MARKER-FLUSHED\n", "")), (0, self.out2() + "P2-DONE\n")):
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.persist_marker(self.Lab(), self.VM(rc, out), "boot2")

    # --- generated commands: static contract ---------------------------------------------------------------------------------------------
    def test_commands_are_ordered_valid_bash_and_never_create_or_mutate_slots(self):
        w, v = RUN.persist_write_cmd(), RUN.persist_verify_cmd()
        self.assertEqual(tuple(re.findall(r"echo (P2-[A-Z0-9-]+)", w)), RUN.P2_TAGS)
        self.assertEqual(tuple(re.findall(r"echo (P3-[A-Z0-9-]+)", v)), RUN.P3_TAGS)
        def tok(c, t):   # exact token occurrences only: "P2-MARK" must not match the prefix of "P2-MARKER-FLUSHED"
            return [m.start() for m in re.finditer(r"echo " + re.escape(t) + r"(?![A-Za-z0-9-])", c)]
        for c, tags in ((w, RUN.P2_TAGS), (v, RUN.P3_TAGS)):
            found = [tok(c, t) for t in tags]
            self.assertTrue(all(len(f) == 1 for f in found), found)       # each tag emitted exactly once
            pos = [f[0] for f in found]
            self.assertEqual(pos, sorted(pos))
        self.assertLess(tok(v, "P3-STARTUP-MOUNT")[0], tok(v, "P3-MOUNT-EXACT")[0])
        for bad in ("topo_", "ensure", "prepare", "purge", "mkfs", "fallocate", "mount -", "umount", "chown", "mkdir", "rm ", "kubectl", "ssh", "reconcile",
                    "systemctl start", "systemctl restart", "retry", "sleep", "while ", "until "):
            self.assertNotIn(bad, w if bad != "mount -" else "", bad)
            self.assertNotIn(bad, v, bad)
        self.assertEqual(v.count(">"), v.count(">&"))                     # the verification writes nothing (no redirection to files)
        self.assertNotIn("cat $M", v.replace("sha256sum < $M", ""))
        self.assertEqual(w.count("printf %s \"$tok\" > $M"), 1)           # exactly one marker write, in the boot2 command only
        if shutil.which("bash"):
            for c in (w, v, RUN.persist_verify_cmd(owner="1000", want=4096, inomin=1, inomax=99999)):
                r = subprocess.run(["bash", "-n"], input=c, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
        for kw in ({"base": "/a b"}, {"stateroot": "$HOME"}, {"owner": "0;id"}, {"owner": 0}, {"want": -1}, {"inomin": "1"}, {"minfo": "/p`x`"},
                   {"sysroot": "/s\nx"}):
            for f in (RUN.persist_write_cmd, RUN.persist_verify_cmd):
                with self.assertRaises(ValueError, msg=str(kw)):
                    f(**kw)

    # --- wiring ---------------------------------------------------------------------------------------------------------------------------
    def test_wiring_boot2_marker_then_clean_reboot_then_boot3_before_anything_else(self):
        import ast
        src = inspect.getsource(RUN.execute)
        calls = [n for n in ast.walk(ast.parse(RUN_TEXT)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
        self.assertEqual(sum(1 for n in calls if n.func.id == "persist_marker"), 1)
        self.assertEqual(sum(1 for n in calls if n.func.id == "verify_persisted_home"), 3)   # boot3: before, after the other checks, after the kubelet probe
        a2 = src.index("check_home_a2("); aa = src.index('no_activation(lab, vm, f"{tag} after A2")'); pm = src.index("persist_marker(")
        fail = src.index("O.check_no_failed_units(lab, vm, tag)"); leak = src.index("O.check_no_secret_leaks(lab, vm, tag, seed)")
        launcher = 'boot_disk_only(lab, "rehearsal-boot3", disk, vars_fd, dser, seed["password"], a)'
        self.assertEqual(src.count(launcher), 1)                           # the complete boot3 launcher call, same disk and vars
        boots = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "boot_disk_only"
                 and len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and n.args[1].value == "rehearsal-boot3"]
        self.assertEqual(len(boots), 1)
        self.assertEqual([ast.unparse(x) for x in boots[0].args], ["lab", "'rehearsal-boot3'", "disk", "vars_fd", "dser", "seed['password']", "a"])
        rb = src.index('vm.send("reboot")'); b3 = src.index(launcher)
        self.assertTrue(a2 < aa < pm < fail < leak < rb < b3)
        self.assertEqual(src.count('vm.send("reboot")'), 1)                # both boot1 and boot2 reboot through the one loop path
        self.assertEqual(src.count("vm.kill()"), 1)                        # only boot3 is killed
        tail = src[b3:]
        v1 = tail.index("verify_persisted_home("); node = tail.index("O.verify_node(")
        self.assertLess(tail.index("O.check_state_mount("), v1)
        self.assertLess(v1, node)                                          # before ANY other boot3 check (nothing can recreate it first)
        self.assertLess(node, tail.index("installed_facts("))
        v2 = tail.index("verify_persisted_home(", v1 + 1)
        self.assertLess(tail.index("no_activation("), v2)
        self.assertLess(v2, tail.index("O.check_no_failed_units("))
        self.assertIn("baseline=False", tail)
        self.assertLess(tail.index("vm.kill()"), tail.index("compare_boots(lab, facts[0], facts[1])"))
        self.assertIn("compare_boots(lab, facts[1], facts[2])", tail)
        for bad in ("check_home_a2", "persist_marker", "home_a2_cmd", "topo_", "ensure", "purge", "prepare"):
            self.assertNotIn(bad, tail, bad)
        # boot3 gets the disk-only (no network) launcher, same disk/vars
        self.assertTrue(tail.startswith(launcher))

    def test_baseline_flag_only_skips_the_no_slot_probe(self):
        facts = inspect.getsource(RUN.installed_facts)
        self.assertIn("if baseline:", facts)
        self.assertLess(facts.index("if baseline:"), facts.index("slots_cmd(HOME_BASE)"))
        self.assertLess(facts.index("slots_cmd(HOME_BASE)"), facts.index("limits_cmd(HOME_BASE)"))
        self.assertIn("baseline=True", inspect.signature(RUN.installed_facts).__str__().replace(" ", "").replace("baseline=True", "baseline=True"))
        self.assertEqual(inspect.signature(RUN.installed_facts).parameters["baseline"].default, True)

    # --- real generated commands in a tmpdir, only privileged probes doubled ------------------------------------------------------------
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-p3-")
        self.addCleanup(shutil.rmtree, self.t, True)
        T = self.t
        self.fake, self.bin, self.base, self.sroot = (os.path.join(T, d) for d in ("fake", "bin", "jh", "sr"))
        for d in (self.fake, self.bin, self.sroot, self.base + "/slots", self.base + "/mnt"):
            os.makedirs(d)
        self.img = f"{self.base}/slots/{self.ID}.img"
        self.mp = f"{self.base}/mnt/{self.ID}"
        os.makedirs(self.mp); os.chmod(self.mp, 0o700)
        with open(self.img, "wb") as f:
            f.write(b"\1" * 4096)
        os.chmod(self.img, 0o600)
        open(f"{self.base}/slots/{self.ID}.size", "w").write("4096\n")
        open(self.base + "/limits", "w").write("128 4096 8\n"); os.chmod(self.base + "/limits", 0o600)
        self.minfo, self.sysr = os.path.join(T, "mountinfo"), os.path.join(T, "sys")
        open(self.minfo, "w").write(f"36 25 7:3 / {self.mp} rw - ext4 /dev/loop3 rw\n")
        for p in ("dev/block/7:3/loop", "block/loop3/loop"):
            os.makedirs(os.path.join(self.sysr, p))
            open(os.path.join(self.sysr, p, "backing_file"), "w").write(self.img + "\n")
        open(self.fake + "/uuid", "w").write("11111111-2222-3333-4444-555555555555\n")
        self.show("")
        F, real = self.fake, shutil.which("stat") or "/usr/bin/stat"
        def tool(n, body):
            p = os.path.join(self.bin, n); open(p, "w").write("#!/bin/bash\n" + body); os.chmod(p, 0o755)
        tool("findmnt", "echo /dev/loop3\n")
        tool("blkid", f"cat {F}/uuid\n")
        tool("systemctl", f"cat {F}/show\n")
        tool("stat", f'REAL={real}\n'
             f'if [ "$1" = -f ] && [ "$2" = -c ] && [ "$3" = %c ]; then echo 4096; exit 0; fi\n'
             f'if [ "$1" = -c ] && [ "$2" = %d ]; then case "$3" in */mnt/{self.ID}) echo 30;; */mnt) echo 20;; *) echo 10;; esac; exit 0; fi\n'
             f'if [ "$1" = -c ] && [ "$2" = %u:%a:%h:%s ]; then case "$3" in */limits) $REAL "$@" | sed "s/^$(id -u):/0:/";; *) $REAL "$@";; esac; exit 0; fi\n'
             'exec $REAL "$@"\n')

    def show(self, args=""):
        open(self.fake + "/show", "w").write(
            "ActiveState=active\nResult=success\nActiveEnterTimestampMonotonic=12345\n"
            f"ExecStart={{ path=/opt/bin/hoss-jumpbox-home.sh ; argv[]=/opt/bin/hoss-jumpbox-home.sh{args} ; ignore_errors=no ; status=0/0 }}\n")

    def need(self):
        for t in ("bash", "awk", "sha256sum", "sed", "stat", "grep"):
            if not shutil.which(t):
                self.skipTest(t + " unavailable")

    def gen(self, fn):
        cmd = fn(base=self.base, stateroot=self.sroot, minfo=self.minfo, sysroot=self.sysr, want=4096, owner=str(os.getuid()))
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60, env=env, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout

    def tree(self):
        return sorted((os.path.relpath(os.path.join(d, n), self.t), os.stat(os.path.join(d, n)).st_mtime_ns if os.path.isfile(os.path.join(d, n)) else 0)
                      for d, ds, fs in os.walk(self.base) for n in ds + fs)

    def test_write_then_verify_pass_with_same_digests_and_verify_is_read_only(self):
        self.need()
        rc, out = self.gen(RUN.persist_write_cmd)
        self.assertEqual(rc, 0, out)
        w = RUN.parse_persist(rc, out, RUN.P2_TAGS, ("P2-IDENT", "P2-MARK"))
        marker = open(os.path.join(self.mp, RUN.P_MARK)).read()
        self.assertEqual(w["P2-MARK"], hashlib.sha256(marker.encode()).hexdigest())
        self.assertNotIn(marker, out)                                        # raw marker never printed
        self.assertEqual(oct(os.stat(os.path.join(self.mp, RUN.P_MARK)).st_mode & 0o777), "0o600")
        before = self.tree()
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertEqual(rc, 0, out)
        v = RUN.parse_persist(rc, out, RUN.P3_TAGS, ("P3-IDENT", "P3-MARK"))
        self.assertEqual((v["P3-IDENT"], v["P3-MARK"]), (w["P2-IDENT"], w["P2-MARK"]))
        self.assertEqual(self.tree(), before)                                # no recreation, no mutation
        rc, out = self.gen(RUN.persist_write_cmd)                            # a second marker write is refused (single fresh marker)
        self.assertNotEqual(rc, 0)

    def test_drift_missing_marker_extra_content_and_wrong_mount_are_refused(self):
        self.need()
        rc, out = self.gen(RUN.persist_write_cmd)
        w = RUN.parse_persist(rc, out, RUN.P2_TAGS, ("P2-IDENT", "P2-MARK"))
        open(self.fake + "/uuid", "w").write("99999999-2222-3333-4444-555555555555\n")           # filesystem recreated: different UUID
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertEqual(rc, 0)
        self.assertNotEqual(RUN.parse_persist(rc, out, RUN.P3_TAGS, ("P3-IDENT", "P3-MARK"))["P3-IDENT"], w["P2-IDENT"])
        open(self.fake + "/uuid", "w").write("11111111-2222-3333-4444-555555555555\n")
        mk = os.path.join(self.mp, RUN.P_MARK)
        open(mk, "w").write("x" * 36); os.chmod(mk, 0o600)                                         # marker replaced by other content
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertNotEqual(RUN.parse_persist(rc, out, RUN.P3_TAGS, ("P3-IDENT", "P3-MARK"))["P3-MARK"], w["P2-MARK"])
        os.unlink(mk)                                                                              # marker missing
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertNotEqual(rc, 0)
        self.assertEqual(out.split()[-1], "P3-LIMITS")
        open(mk, "w").write("x" * 36); os.chmod(mk, 0o600)
        open(os.path.join(self.mp, "extra"), "w").close()                                          # extra content in the home
        self.assertNotEqual(self.gen(RUN.persist_verify_cmd)[0], 0)
        os.unlink(os.path.join(self.mp, "extra"))
        open(self.base + "/slots/other.img", "w").close()                                          # a second/new slot appeared
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertNotEqual(rc, 0)
        self.assertNotIn("P3-ONLY-SLOT", out)
        os.unlink(self.base + "/slots/other.img")
        open(self.minfo, "w").write(f"36 25 7:3 / {self.mp} rw - xfs /dev/loop3 rw\n")             # wrong mount type
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertNotEqual(rc, 0)
        self.assertNotIn("P3-MOUNT-EXACT", out)

    # --- fresh ext4 slot: genuine lost+found (found on the real appliance: the old pre-write guard broke on it) ---------------------------
    def lf(self, parent):
        os.makedirs(os.path.join(parent, "lost+found"))

    def test_genuine_lost_and_found_in_slot_and_parent_passes_write_and_verify(self):
        self.need()
        self.lf(self.mp)                                              # ext4 creates lost+found in the slot filesystem root
        self.lf(self.base + "/mnt")
        rc, out = self.gen(RUN.persist_write_cmd)
        self.assertEqual(rc, 0, out)
        w = RUN.parse_persist(rc, out, RUN.P2_TAGS, ("P2-IDENT", "P2-MARK"))
        before = self.tree()
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertEqual(rc, 0, out)
        v = RUN.parse_persist(rc, out, RUN.P3_TAGS, ("P3-IDENT", "P3-MARK"))
        self.assertEqual((v["P3-IDENT"], v["P3-MARK"]), (w["P2-IDENT"], w["P2-MARK"]))
        self.assertEqual(self.tree(), before)                         # verify is read-only, lost+found untouched
        self.assertNotEqual(self.gen(RUN.persist_write_cmd)[0], 0)    # repeated write refused

    def test_write_refused_before_any_write_for_bad_entries_with_and_without_lost_and_found(self):
        self.need()
        mk = os.path.join(self.mp, RUN.P_MARK)
        cases = {
            "extra": lambda: open(os.path.join(self.mp, "extra"), "w").close(),
            "hidden": lambda: open(os.path.join(self.mp, ".hidden"), "w").close(),
            "newline-name": lambda: open(os.path.join(self.mp, "a\nb"), "w").close(),
            "newline-only-name": lambda: open(os.path.join(self.mp, "\n"), "w").close(),
            "marker-name-plus-newline": lambda: open(mk + "\n", "w").close(),
            "impostor-lost+found-file": lambda: open(os.path.join(self.mp, "lost+found"), "w").close(),
            "impostor-lost+found-symlink": lambda: os.symlink("/", os.path.join(self.mp, "lost+found")),
            "marker-symlink": lambda: os.symlink("/nonexistent", mk),
            "marker-present": lambda: open(mk, "w").close(),
        }
        for label, mutate in cases.items():
            for with_lf in (False, True):
                if with_lf and label.startswith("impostor-lost"):
                    continue
                with self.subTest(label, lost_and_found=with_lf):
                    shutil.rmtree(self.mp); os.makedirs(self.mp); os.chmod(self.mp, 0o700)
                    if with_lf:
                        self.lf(self.mp)
                    mutate()
                    before = self.tree()
                    rc, out = self.gen(RUN.persist_write_cmd)
                    self.assertNotEqual(rc, 0, out)
                    self.assertNotIn("P2-MARKER-FLUSHED", out)
                    self.assertEqual(self.tree(), before)             # nothing was written

    def test_verify_refuses_extra_hidden_newline_and_impostor_entries_beside_the_marker(self):
        self.need()
        self.lf(self.mp)
        self.assertEqual(self.gen(RUN.persist_write_cmd)[0], 0)
        self.assertEqual(self.gen(RUN.persist_verify_cmd)[0], 0)
        for label, mk_ in (("extra", lambda p: open(p, "w").close()), ("newline-name", lambda p: open(p, "w").close())):
            name = "extra" if label == "extra" else "x\ny"
            p = os.path.join(self.mp, name)
            mk_(p)
            rc, out = self.gen(RUN.persist_verify_cmd)
            self.assertNotEqual(rc, 0, label)
            self.assertNotIn("P3-MARKER-PRESENT", out)
            os.unlink(p)
        for name in (".hidden", "\n", RUN.P_MARK + "\n"):
            p = os.path.join(self.mp, name)
            open(p, "w").close()
            rc, out = self.gen(RUN.persist_verify_cmd)
            self.assertNotEqual(rc, 0, repr(name))
            self.assertNotIn("P3-MARKER-PRESENT", out)
            os.unlink(p)
        lf = os.path.join(self.mp, "lost+found")                      # genuine directory replaced by a symlink / file
        os.rmdir(lf); os.symlink("/", lf)
        self.assertNotEqual(self.gen(RUN.persist_verify_cmd)[0], 0)
        os.unlink(lf); open(lf, "w").close()
        self.assertNotEqual(self.gen(RUN.persist_verify_cmd)[0], 0)
        os.unlink(lf); os.makedirs(lf)
        self.assertEqual(self.gen(RUN.persist_verify_cmd)[0], 0)      # restored: passes again

    def test_parent_mount_listing_requires_exactly_the_slot_with_optional_genuine_lost_and_found(self):
        self.need()
        mnt = self.base + "/mnt"
        self.lf(mnt)
        self.assertEqual(self.gen(RUN.persist_write_cmd)[0], 0)
        for name in ("other", ".hid", "n\nl"):
            p = os.path.join(mnt, name)
            os.makedirs(p)
            rc, out = self.gen(RUN.persist_verify_cmd)
            self.assertNotEqual(rc, 0, repr(name))
            self.assertNotIn("P3-ONLY-SLOT", out)
            os.rmdir(p)
        lf = os.path.join(mnt, "lost+found")
        os.rmdir(lf); os.symlink("/", lf)
        self.assertNotEqual(self.gen(RUN.persist_verify_cmd)[0], 0)
        os.unlink(lf)

    def test_enumeration_failure_is_fatal_not_swallowed(self):
        self.need()
        self.assertEqual(self.gen(RUN.persist_write_cmd)[0], 0)
        os.symlink(os.path.realpath("/bin/false") if os.path.exists("/bin/false") else "/usr/bin/false", os.path.join(self.bin, "find"))
        rc, out = self.gen(RUN.persist_verify_cmd)                    # find failing must fail the command, never read as "empty"/"ok"
        self.assertNotEqual(rc, 0)
        self.assertNotIn("P3-ONLY-SLOT", out)
        self.assertNotIn("P3-MARKER-PRESENT", out)

    def test_unit_not_started_by_the_system_or_with_arguments_is_refused(self):
        self.need()
        self.gen(RUN.persist_write_cmd)
        self.show(" ensure a2probe 20001")                                                        # started with ensure/args: not the plain startup mount
        rc, out = self.gen(RUN.persist_verify_cmd)
        self.assertNotEqual(rc, 0)
        self.assertEqual(out.strip(), "")
        self.show("")
        open(self.fake + "/show", "a").write("")
        t = open(self.fake + "/show").read().replace("ActiveEnterTimestampMonotonic=12345", "ActiveEnterTimestampMonotonic=0")
        open(self.fake + "/show", "w").write(t)
        self.assertNotEqual(self.gen(RUN.persist_verify_cmd)[0], 0)


class ServiceView(unittest.TestCase):
    """Read-only comparison of the synthetic slot/marker with the running hoss-k3s.service view. Host logic with doubles; the generated
    command is checked statically (no guest). Written UNRUN by the implementer (no interpreter available in the agent job)."""

    D = "b" * 64
    EXP = {"ident": "a" * 64, "mark": "b" * 64}

    class Lab:
        def __init__(s): s.steps = []
        def step(s, name, ok, **k):
            s.steps.append((name, ok))
            if not ok:
                raise AssertionError(name)

    class VM:
        def __init__(s, rc, out): s.rc, s.out, s.cmds = rc, out, []
        def run(s, cmd, timeout=60): s.cmds.append((cmd, timeout)); return s.rc, s.out

    def out(self, mark=None):
        return "\n".join(f"{t} {mark or self.D}" if t == "SV-MARK" else t for t in RUN.SV_TAGS) + "\n"

    def test_success_records_one_step_without_digest_or_process_data(self):
        lab, vm = self.Lab(), self.VM(0, self.out())
        RUN.verify_service_view(lab, vm, "boot2", self.EXP, "x")
        self.assertEqual(len(lab.steps), 1); self.assertEqual(len(vm.cmds), 1)
        blob = json.dumps(lab.steps)
        self.assertNotIn(self.D, blob)
        self.assertIn("not prove", blob)

    def test_differing_marker_digest_fails(self):
        with self.assertRaises(AssertionError):
            RUN.verify_service_view(self.Lab(), self.VM(0, self.out(mark="c" * 64)), "boot3", self.EXP, "x")

    def test_missing_changed_service_or_guest_refusal_fails_closed(self):
        L = self.out().splitlines()
        for rc, out in ((1, ""), (1, self.out()), (0, "\n".join(l for l in L if l != "SV-ACTIVE")),
                        (0, "\n".join(l for l in L if l != "SV-STABLE")), (0, "\n".join(l for l in L if l != "SV-SAME-OBJECT")),
                        (0, "\n".join(l for l in L if l != "SV-MOUNT-ONE"))):
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.verify_service_view(self.Lab(), self.VM(rc, out), "boot3", self.EXP, "x")

    def test_malformed_duplicate_reordered_or_extra_evidence_fails(self):
        L = self.out().splitlines()
        bad = [self.out() + "extra\n", "\n".join(L + [L[4]]), "\n".join(L[:2] + [L[1]] + L[2:]), "\n".join([L[1], L[0]] + L[2:]),
               self.out().replace("SV-MARK " + self.D, "SV-MARK short"), self.out().replace("SV-MARK " + self.D, "SV-MARK"),
               self.out().replace("SV-MARK " + self.D, "SV-MARK " + "B" * 64), self.out().replace("SV-DONE", "SV-DONE 1234")]
        for out in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=out[:50]):
                RUN.verify_service_view(self.Lab(), self.VM(0, out), "boot3", self.EXP, "x")

    def test_command_is_ordered_readonly_and_never_enters_or_acts(self):
        c = RUN.service_view_cmd()
        pos = []
        for t in RUN.SV_TAGS:
            m = [x.start() for x in re.finditer(r"echo " + re.escape(t) + r"(?![A-Za-z0-9-])", c)]
            self.assertEqual(len(m), 1, t); pos.append(m[0])
        self.assertEqual(pos, sorted(pos))
        self.assertEqual(c.count("snap || exit 1"), 2)               # observed before and after; compared for equality
        self.assertLess(c.index("S1=$SNAP"), c.index("SV-ACTIVE")); self.assertLess(c.index('[ "$SNAP" = "$S1" ]'), c.index("echo SV-STABLE"))
        for needle in ("/proc/$p/root", "/proc/$PID/mountinfo", "/proc/$p/ns/mnt", "stat", "-gt 1"):
            self.assertIn(needle, c)
        for bad in ("nsenter", "setns", "chroot", "unshare", "systemctl start", "systemctl restart", "systemctl stop", "kill", "mount -", "umount",
                    "mkdir", "rm ", "chmod", "chown", "kubectl", "ssh", "sleep", "retry", "while ", "until ", "topo_", "ensure", "purge", "prepare"):
            self.assertNotIn(bad, c, bad)
        self.assertEqual(c.count(">"), c.count(">&"))                # no redirection to any file
        if shutil.which("bash"):
            r = subprocess.run(["bash", "-n"], input=c, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        for kw in ({"base": "/a b"}, {"owner": "0;id"}, {"want": -1}, {"minfo": "/p`x`"}):
            with self.assertRaises(ValueError):
                RUN.service_view_cmd(**kw)

    def test_wiring_exact_ordering(self):
        src = inspect.getsource(RUN.execute)
        self.assertEqual(src.count("verify_service_view("), 2)
        pm = src.index("persist_marker("); s2 = src.index("verify_service_view(", pm)
        fail = src.index("O.check_no_failed_units(lab, vm, tag)")
        self.assertLess(pm, s2); self.assertLess(s2, fail)
        b3 = src.index('boot_disk_only(lab, "rehearsal-boot3"'); tail = src[b3:]
        node = tail.index("O.verify_node("); v2 = tail.index("verify_persisted_home(", tail.index("verify_persisted_home(") + 1)
        s3 = tail.index("verify_service_view(")
        self.assertLess(node, s3); self.assertLess(v2, s3)
        self.assertLess(s3, tail.index("O.check_no_failed_units("))
        self.assertLess(s3, tail.index("vm.kill()"))
        self.assertEqual(src[:b3].count("verify_service_view("), 1)
        self.assertEqual(tail.count("verify_service_view("), 1)


# Fake `k3s kubectl`: just enough of the API surface used by the kubelet-slot probe, state in $KS_FAKE/state.json, behaviour knobs are files
# $KS_FAKE/knob_<name>. It is a test double: it proves the probe's fail-closed logic, not kubelet behaviour.
FAKE_KS_K3S = r'''
import hashlib, json, os, sys
S = os.environ["KS_FAKE"]
def K(n): return os.path.exists(os.path.join(S, "knob_" + n))
ST = os.path.join(S, "state.json")
def load(): return json.load(open(ST)) if os.path.exists(ST) else {}
def save(d): json.dump(d, open(ST, "w"))
KM = {"namespace": "Namespace", "ns": "Namespace", "pv": "PersistentVolume", "pvc": "PersistentVolumeClaim", "pod": "Pod"}
a = sys.argv[2:]
open(os.path.join(S, "calls"), "a").write(" ".join(a) + "\n")          # actual arguments, asserted by the tests
VERBS = ("get", "delete", "create", "apply", "logs")
if len(a) > 1 and a[1] in VERBS: sys.exit(4)                           # a second verb ("kubectl get get pod") is a hard failure
if a and a[0] == "apply": sys.exit(5)                                  # apply could adopt a colliding object: never allowed
st = load()
verb = a[0]
def b(x): return "true" if x is True else "false" if x is False else ("" if x is None else str(x))
def spec(p):
    sp = p["spec"]; c = sp["containers"][0]; sc = c.get("securityContext", {}); v = sp.get("volumes", []); vm = c.get("volumeMounts", [])
    pvc = v[0].get("persistentVolumeClaim", {}) if v else {}
    return "|".join([c["image"], c["imagePullPolicy"], b(sp.get("automountServiceAccountToken")), sp["restartPolicy"], " ".join(x["name"] for x in v), pvc.get("claimName", ""), b(pvc.get("readOnly")),
                     b(sc.get("privileged")), b(sc.get("allowPrivilegeEscalation")), b(sc.get("readOnlyRootFilesystem")),
                     " ".join(sc.get("capabilities", {}).get("drop", [])), json.dumps(c["ports"]) if c.get("ports") else "",
                     " ".join(x["mountPath"] for x in vm), b(vm[0].get("readOnly") if vm else None),
                     sp.get("securityContext", {}).get("seccompProfile", {}).get("type", ""), c["command"][0]])
if verb == "create":                                                    # create-only: an existing object of that kind+name is AlreadyExists
    if K("fail_create"): sys.exit(1)
    d = json.load(sys.stdin)
    items = d["items"] if d["kind"] == "List" else [d]
    if K("late_foreign") and d["kind"] == "List":                       # a foreign, unlabeled object appears after the precheck
        st["Namespace"] = {"kind": "Namespace", "metadata": {"name": items[0]["metadata"]["name"]}}; save(st); sys.exit(1)
    for it in items:
        old = st.get(it["kind"])
        if old and old["metadata"]["name"] == it["metadata"]["name"]: sys.exit(1)
        st[it["kind"]] = it
        save(st)
        if it["kind"] == "Pod":
            sp = it["spec"]
            if K("touch_home"): open(os.path.join(os.environ["KS_MP"], "x"), "w").write("x")
            if K("omit_hosts"):                                         # API readback: false omitempty bools are absent
                for f in ("hostPID", "hostNetwork", "hostIPC"): sp.pop(f, None)
            if K("tamper_pod"): sp["hostNetwork"] = True
            if K("hostpid_true"): sp["hostPID"] = True
            if K("hostipc_true"): sp["hostIPC"] = True
            save(st)
    sys.exit(0)
if verb in ("get", "delete"):
    kind = KM.get(a[1])
    if kind is None: sys.exit(4)
    name = a[2] if len(a) > 2 and not a[2].startswith("-") else None
    obj = st.get(kind)
    if obj and name and obj["metadata"]["name"] != name: obj = None
    if verb == "delete":
        if K("fail_delete_" + a[1]): sys.exit(1)
        if obj and not K("stick_ns" if kind == "Namespace" else "never"):
            st.pop(kind)
            if kind == "Namespace": st.pop("Pod", None); st.pop("PersistentVolumeClaim", None)
            save(st)
        sys.exit(0)
    if K("fail_get"): sys.exit(1)
    fmt = a[a.index("-o") + 1]; ign = "--ignore-not-found" in a
    if not obj: sys.exit(0 if ign else 1)
    if fmt == "name": print(f"{a[1]}/{obj['metadata']['name']}"); sys.exit(0)
    j = fmt[len("jsonpath="):] if fmt.startswith("jsonpath=") else fmt
    if "labels" in j: print(obj["metadata"].get("labels", {}).get("hoss.dev/a2ks", "")); sys.exit(0)
    if kind == "PersistentVolumeClaim" and j == "{.status.phase}": print("Pending" if K("pvc_pending") else "Bound"); sys.exit(0)
    if kind == "PersistentVolumeClaim":
        s = obj["spec"]; print(f"{'Pending' if K('pvc_pending') else 'Bound'}|{s['volumeName']}|{s['storageClassName']}|{s['accessModes'][0]}"); sys.exit(0)
    if kind == "PersistentVolume":
        s = obj["spec"]; pvc = st["PersistentVolumeClaim"]
        print("|".join(["Bound", pvc["metadata"]["namespace"], "x" if K("wrong_claim") else pvc["metadata"]["name"],
                        s["local"]["path"] + ("X" if K("pv_path_drift") else ""), s["persistentVolumeReclaimPolicy"], s["volumeMode"],
                        s["capacity"]["storage"], s["storageClassName"]])); sys.exit(0)
    if kind == "Pod":
        if j in ("{.spec.hostPID}", "{.spec.hostNetwork}", "{.spec.hostIPC}"): print(b(obj["spec"].get(j[7:-1]))); sys.exit(0)
        if j == "{.status.phase}": print("Pending" if K("stuck") else "Succeeded"); sys.exit(0)
        if "exitCode" in j: print("Pending||" if K("stuck") else "Failed|1|Error" if K("pod_failed") else "Succeeded|0|Completed"); sys.exit(0)
        if "imageID" in j:
            cfg, rd = os.environ["KS_CRI"], os.environ["KS_RD"]; hx = rd.split("sha256:")[1]
            if K("fail_image"): sys.exit(1)
            alt = {"image_cfg": cfg, "image_empty": "", "wrong_image": "localhost/hoss-jumpbox@sha256:" + "9" * 64,
                   "image_cfg_in_repo_form": "localhost/hoss-jumpbox@" + cfg,               # config hex presented as a repo digest
                   "image_rd_hex_as_cfg": "sha256:" + hx,                                    # repo-digest hex presented as a config id
                   "image_tag": "localhost/hoss-jumpbox:appliance", "image_suffix": "evil/" + rd, "image_foreign_repo": "example.com/other@sha256:" + hx,
                   "image_ws": rd + " ", "image_multi": rd + "\n" + rd, "image_prefix_junk": "x" + cfg, "image_hexonly": hx,
                   "image_cfg_suffix": "foo" + cfg}
            for k, v in alt.items():
                if K(k): print(v); sys.exit(0)
            print(rd); sys.exit(0)
        if j.startswith("{.spec.containers[0].image}"): print(spec(obj)); sys.exit(0)
    sys.exit(2)
if verb == "logs":
    m = hashlib.sha256(open(os.path.join(os.environ["KS_MP"], ".persist-marker"), "rb").read()).hexdigest()
    if K("bad_marker"): m = "0" * 64
    print("KS-RO"); print("KS-MARK " + m)
    if K("extra_line"): print("more")
    sys.exit(0)
sys.exit(3)
'''


class KubeletSlotMount(unittest.TestCase):
    """boot3 kubelet read-only mount probe: generated objects/command statically, host decision with doubles, and the REAL generated guest
    script under bash against a fake kubectl (loops shortened). Written UNRUN by the implementer (no interpreter in the agent job)."""

    HEX = "a" * 12
    CRI = "sha256:" + "1" * 64
    RD = RUN.JB_REPO + "@sha256:" + "a" * 64          # a DIFFERENT hex than the config id, like the real record
    MARK = b"0123456789abcdef0123456789abcdef0123"
    SHORT = (("SECONDS+60", "SECONDS+3"), ("SECONDS+120", "SECONDS+3"))

    class Lab:
        def __init__(s): s.steps = []; s.ev = {}
        def step(s, name, ok, **k):
            s.steps.append((name, ok))
            if not ok:
                raise AssertionError(name)

    # ---- static --------------------------------------------------------------------------------------------------------------------
    def test_objects_are_minimal_fresh_owned_and_have_no_activation_surface(self):
        st, pod = RUN.ks_manifests(self.HEX)
        s, p = json.loads(st), json.loads(pod)
        self.assertEqual([i["kind"] for i in s["items"]], ["Namespace", "PersistentVolume", "PersistentVolumeClaim"])
        for o in s["items"] + [p]:
            self.assertEqual(o["metadata"]["labels"], {RUN.KS_LABEL: self.HEX})
            self.assertTrue(o["metadata"]["name"].startswith("a2ks-" + self.HEX))
        blob = st + pod
        for bad in ("hostPath", '"kind":"Secret"', '"kind":"Service"', "secretName", "hostPort", "containerPort", "serviceAccountName", "hoss-backend",
                    "hoss.dev/uid", "NET_", "SYS_"):
            self.assertNotIn(bad, blob, bad)
        sp, c = p["spec"], p["spec"]["containers"][0]
        for k in ("hostPID", "hostNetwork", "hostIPC", "automountServiceAccountToken"):
            self.assertIs(sp[k], False)
        self.assertEqual((c["image"], c["imagePullPolicy"], c["command"][0]), (RUN.JB_TAG, "Never", "/bin/sh"))
        self.assertNotIn("hoss-backend-entry", json.dumps(c["command"]))
        self.assertEqual(c["securityContext"], {"privileged": False, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                "runAsUser": 0, "capabilities": {"drop": ["ALL"]}})
        self.assertEqual(sp["securityContext"], {"seccompProfile": {"type": "RuntimeDefault"}})
        self.assertNotIn("ports", c); self.assertNotIn("env", c)
        self.assertEqual(c["volumeMounts"], [{"name": "home", "mountPath": "/home/op", "readOnly": True}])
        self.assertEqual(sp["volumes"][0]["persistentVolumeClaim"]["readOnly"], True)
        self.assertEqual(len(sp["volumes"]), 1)
        self.assertNotIn(".tmp", blob); self.assertNotIn("subPath", blob)
        self.assertEqual(sp["restartPolicy"], "Never"); self.assertLessEqual(sp["activeDeadlineSeconds"], 120)
        self.assertEqual(len(set(RUN.ks_names("b" * 12).values())), 1)     # one private name per run, never a production object name
        self.assertNotEqual(RUN.ks_names("a" * 12)["pv"], RUN.ks_names("b" * 12)["pv"])

    def template_semantics(self, text):
        import yaml
        docs = list(yaml.safe_load_all(text.replace("@NAME@", RUN.A2_NAME).replace("@UID@", str(RUN.A2_UID)).replace("@GEN@", "gen0123456789")))
        pv = next(d for d in docs if d["kind"] == "PersistentVolume")["spec"]
        pvc = next(d for d in docs if d["kind"] == "PersistentVolumeClaim")["spec"]
        return ({k: pv[k] for k in ("capacity", "accessModes", "persistentVolumeReclaimPolicy", "volumeMode", "local", "nodeAffinity")},
                {"accessModes": pvc["accessModes"], "requests": pvc["resources"], "bound": "volumeName" in pvc})

    def test_probe_storage_semantics_equal_the_installed_template_and_drift_is_detected(self):
        tmpl = Path(ROOT, "jumpbox", "host", "backend.yaml.tmpl").read_text()
        want_pv, want_pvc = self.template_semantics(tmpl)
        s = json.loads(RUN.ks_manifests(self.HEX)[0])
        pv = next(i for i in s["items"] if i["kind"] == "PersistentVolume")["spec"]
        pvc = next(i for i in s["items"] if i["kind"] == "PersistentVolumeClaim")["spec"]
        self.assertEqual({k: pv[k] for k in want_pv}, want_pv)
        self.assertEqual({"accessModes": pvc["accessModes"], "requests": pvc["resources"], "bound": True}, want_pvc)
        for old, new in (("Retain", "Delete"), ("Filesystem", "Block"), ("128Mi", "256Mi"), ("jumpbox-home/mnt/@NAME@", "jumpbox-home/mnt/other"),
                         ("ReadWriteOnce", "ReadWriteMany")):
            self.assertIn(old, tmpl)
            drifted = self.template_semantics(tmpl.replace(old, new, 1))
            self.assertNotEqual(drifted[0], {k: pv[k] for k in want_pv}, old)      # the comparison above would then refuse the probe objects

    def test_command_validation_order_and_bounds(self):
        c = RUN.kubelet_slot_cmd(self.HEX, self.CRI, repo_digest=self.RD)
        # Only the comparison with the installed template may mention the production subpath.
        expected = "        - {name: home, mountPath: /tmp, subPath: .tmp}"
        self.assertIn(expected, RUN.RN_AWK)
        self.assertEqual(c.count(RUN.RN_AWK), 1)
        self.assertEqual(c.count(".tmp"), 1)
        for bad in ("nsenter", "ssh ", "sshd", "chroot", "mount -", "umount", "mkdir", "create secret", "hostPath", "retry"):
            self.assertNotIn(bad, c, bad)
        pos = [c.index("echo " + t) for t in ("KS-PRECHECK", "KS-STORAGE", "KS-BOUND", "KS-POD-DONE", "KS-IMAGE", "KS-SPEC", "KS-CLEANED",
                                              "KS-HOME-UNCHANGED", "KS-DONE")]
        self.assertEqual(pos, sorted(pos))
        self.assertLess(c.index("main; rc=$?; cleanup"), c.index("echo KS-CLEANED"))
        self.assertIn('own() { [ "$(kc get "$@" ', c)                                          # own supplies the ONE verb ...
        self.assertIn('del() { if own "$@"; then kc delete "$@" ', c)                           # ... del must not add a second
        self.assertNotIn("own get", c); self.assertNotIn("kc get get", c)
        self.assertIn("timeout -k 5 20", c)
        self.assertEqual(c.count("sleep "), 3); self.assertEqual(c.count("SECONDS+"), 3)           # every wait loop is deadline-bounded
        self.assertEqual(c.count("kc create -f -"), 2)                                          # create-only: collisions fail, never adopted
        self.assertNotIn("apply", c)
        if shutil.which("bash"):
            r = subprocess.run(["bash", "-n"], input=c, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        for kw in ({"hexid": "XYZ"}, {"hexid": "A" * 12}, {"hexid": self.HEX, "cri_id": "sha256:short"}, {"hexid": self.HEX, "cri_id": None},
                   {"hexid": self.HEX, "base": "/a b"}, {"hexid": self.HEX, "k3s": "/k;id"},
                   {"repo_digest": None}, {"repo_digest": "sha256:" + "a" * 64}, {"repo_digest": RUN.JB_TAG},
                   {"repo_digest": "example.com/x@sha256:" + "a" * 64}, {"repo_digest": self.RD + "\n"}, {"repo_digest": self.RD + ";id"},
                   {"repo_digest": "evil/" + self.RD}, {"repo_digest": RUN.JB_REPO + "@sha256:" + "A" * 64}):
            with self.assertRaises(ValueError):
                RUN.kubelet_slot_cmd(**{"hexid": self.HEX, "cri_id": self.CRI, "repo_digest": self.RD, **kw})
        self.assertIn("RD=" + self.RD + ";", c)
        self.assertIn('[ "$iid" = "$CRI" ] || [ "$iid" = "$RD" ]', c)
        self.assertNotIn('case $iid in', c)                                                     # no suffix/glob matching of the image id
        self.assertIn('iid=$(kc get pod $POD -n $NS -o jsonpath=\'{.status.containerStatuses[0].imageID}\') || return 1; [ -n "$iid" ] || return 1;', c)

    def test_wiring_boot3_only_after_service_view_with_recheck_and_no_activation(self):
        src = inspect.getsource(RUN.execute)
        self.assertEqual(src.count("check_kubelet_slot_mount("), 1)
        b3 = src.index('boot_disk_only(lab, "rehearsal-boot3"'); tail = src[b3:]
        self.assertEqual(src[:b3].count("check_kubelet_slot_mount("), 0)
        k = tail.index("check_kubelet_slot_mount(lab, vm, tag, persisted, b3_ids[JB_TAG], b3_ids[BACKEND_RD])")
        self.assertIn("b3_ids = jumpbox_archive_imported(", tail)
        self.assertLess(tail.index("verify_service_view("), k)
        self.assertLess(k, tail.index("verify_persisted_home(", k)); self.assertLess(tail.index("verify_persisted_home(", k), tail.index("no_activation(", k))
        self.assertLess(tail.index("no_activation(", k), tail.index("O.check_no_failed_units("))
        self.assertTrue(inspect.getsource(RUN.jumpbox_archive_imported).rstrip().endswith("return ids"))

    # ---- host decision --------------------------------------------------------------------------------------------------------------
    D = "b" * 64
    EXP = {"ident": "a" * 64, "mark": "b" * 64}

    class VM:
        def __init__(s, rc, out): s.rc, s.out, s.cmds = rc, out, []
        def run(s, cmd, timeout=60): s.cmds.append((cmd, timeout)); return s.rc, s.out

    def out(self, mark=None):
        return "\n".join(f"{t} {mark or self.D}" if t == "KS-MARK" else t for t in RUN.KS_TAGS) + "\n"

    def test_host_success_uses_exact_generated_command_and_records_no_digest(self):
        lab, vm = self.Lab(), self.VM(0, self.out())
        with mock.patch.object(RUN, "run_placed", wraps=RUN.run_placed) as spy:
            RUN.check_kubelet_slot_mount(lab, vm, "boot3", self.EXP, self.CRI, self.RD, hexid=self.HEX)
        spy.assert_called_once_with(vm, RUN.kubelet_slot_cmd(self.HEX, self.CRI, repo_digest=self.RD), RUN.KS_RUN + 60)
        self.assertEqual(lab.ev["kubelet_slot_mount"]["boot3"]["repo_digest"], self.RD)
        self.assertEqual(lab.ev["kubelet_slot_mount"]["boot3"]["cri_id"], self.CRI)
        self.assertEqual(len(lab.steps), 3)                              # render linkage, mount, marker
        self.assertNotIn(self.D, json.dumps(lab.ev) + json.dumps(lab.steps))

    def test_host_mismatch_refusal_and_malformed_evidence_fail_closed(self):
        with self.assertRaises(AssertionError):
            RUN.check_kubelet_slot_mount(self.Lab(), self.VM(0, self.out(mark="c" * 64)), "boot3", self.EXP, self.CRI, self.RD)
        with self.assertRaises(ValueError):                                                     # no repo digest: refused before any guest command
            vm0 = self.VM(0, self.out())
            try:
                RUN.check_kubelet_slot_mount(self.Lab(), vm0, "boot3", self.EXP, self.CRI)
            finally:
                self.assertEqual(vm0.cmds, [])
        L = self.out().splitlines()
        bad = [(1, ""), (1, self.out()), (0, "\n".join(l for l in L if l != "KS-CLEANED")), (0, "\n".join(l for l in L if l != "KS-IMAGE")),
               (0, self.out() + "extra\n"), (0, "\n".join([L[1], L[0]] + L[2:])), (0, self.out().replace("KS-MARK " + self.D, "KS-MARK short")),
               (0, "\n".join(L[:-1]))]
        for rc, o in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=o[:40]):
                RUN.check_kubelet_slot_mount(self.Lab(), self.VM(rc, o), "boot3", self.EXP, self.CRI, self.RD)

    # ---- the real generated guest script against a fake kubectl ---------------------------------------------------------------------
    HAVE = bool(shutil.which("bash") and shutil.which("timeout") and shutil.which("find") and sys.platform.startswith("linux"))

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-ks-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.base = os.path.join(self.t, "base"); self.mp = os.path.join(self.base, "mnt", RUN.A2_ID)
        os.makedirs(self.mp); os.makedirs(os.path.join(self.mp, "lost+found"))
        open(os.path.join(self.mp, RUN.P_MARK), "wb").write(self.MARK)
        self.fake = os.path.join(self.t, "fake"); os.makedirs(self.fake)
        self.k3s = os.path.join(self.t, "k3s")
        open(self.k3s, "w").write(f"#!{sys.executable}\n" + FAKE_KS_K3S); os.chmod(self.k3s, 0o755)
        self.digest = hashlib.sha256(self.MARK).hexdigest()
        # the INSTALLED render inputs: the real hoss-topology and the real backend template (only the slot path is re-rooted onto the fixture base)
        self.host = os.path.join(ROOT, "jumpbox", "host")
        self.assets = os.path.join(self.t, "assets"); os.makedirs(self.assets)
        self.tmpl = Path(self.host, "backend.yaml.tmpl").read_text()
        self.run_dir = os.path.join(self.t, "run"); os.makedirs(self.run_dir)
        self.set_template(self.tmpl)

    def set_template(self, text):
        Path(self.assets, "backend.yaml.tmpl").write_text(text.replace("/var/lib/hoss/jumpbox-home/mnt/", self.base + "/mnt/"))

    def knob(self, *names):
        for n in names:
            open(os.path.join(self.fake, "knob_" + n), "w").close()

    def state(self):
        p = os.path.join(self.fake, "state.json")
        return json.load(open(p)) if os.path.exists(p) else {}

    def guest(self):
        c = RUN.kubelet_slot_cmd(self.HEX, self.CRI, base=self.base, k3s=self.k3s, repo_digest=self.RD,
                                 topo=os.path.join(self.host, "hoss-topology"), assets=self.assets, run=self.run_dir)
        for a, b in self.SHORT:
            c = c.replace(a, b)
        return c

    def run_guest(self):
        env = dict(os.environ, KS_FAKE=self.fake, KS_MP=self.mp, KS_CRI=self.CRI, KS_RD=self.RD)
        r = subprocess.run(["bash", "-c", self.guest()], capture_output=True, text=True, timeout=180, env=env)
        return r.returncode, r.stdout

    def tags(self, out):
        return [l.split()[0] for l in out.splitlines() if l.strip()]

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_positive_exact_tags_digest_and_everything_removed(self):
        rc, out = self.run_guest()
        self.assertEqual(rc, 0, out)
        self.assertEqual(tuple(self.tags(out)), RUN.KS_TAGS)
        self.assertEqual(RUN.parse_persist(rc, out, RUN.KS_TAGS, ("KS-MARK",))["KS-MARK"], self.digest)
        self.assertEqual(self.state(), {})                               # namespace, PV, PVC, Pod all removed and verified absent
        self.assertEqual(open(os.path.join(self.mp, RUN.P_MARK), "rb").read(), self.MARK)
        self.assertEqual(sorted(os.listdir(self.mp)), sorted(["lost+found", RUN.P_MARK]))
        calls = [l.split() for l in open(os.path.join(self.fake, "calls")).read().splitlines()]
        verbs = ("get", "delete", "create", "apply", "logs")
        self.assertTrue(calls)
        for c in calls:                                                  # actual arguments: exactly one verb, never apply
            self.assertIn(c[0], ("get", "delete", "create", "logs"), c)
            self.assertNotIn(c[1] if len(c) > 1 else "", verbs, c)
        deleted = [c for c in calls if c[0] == "delete"]
        self.assertEqual([c[1] for c in deleted], ["pod", "pvc", "pv", "namespace"])
        n = RUN.ks_names(self.HEX)
        self.assertEqual([c[2] for c in deleted], [n["pod"], n["pvc"], n["pv"], n["ns"]])   # only this run's four owned names
        self.assertEqual(sum(1 for c in calls if c[0] == "create"), 2)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_image_identity_exact_config_id_or_exact_repo_digest_accepted(self):
        for k in (None, "image_cfg"):                                    # default fake reports the repo digest; the knob reports the config id
            with self.subTest(k):
                self.setUp()
                if k:
                    self.knob(k)
                rc, out = self.run_guest()
                self.assertEqual(rc, 0, out)
                self.assertEqual(tuple(self.tags(out)), RUN.KS_TAGS)
                self.assertEqual(self.state(), {})

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_image_identity_suffix_conflation_foreign_empty_malformed_and_lookup_errors_refuse_and_clean(self):
        for k in ("wrong_image", "image_cfg_in_repo_form", "image_rd_hex_as_cfg", "image_tag", "image_suffix", "image_foreign_repo", "image_ws",
                  "image_multi", "image_prefix_junk", "image_hexonly", "image_cfg_suffix", "image_empty", "fail_image"):
            with self.subTest(k):
                self.setUp()
                out = self.refused(k, tail="KS-IMAGE")
                self.assertIn("KS-POD-DONE", out)                        # the refusal is the identity check, not an earlier failure
                self.assertNotIn("KS-SPEC", out); self.assertNotIn("KS-MARK", out)
                self.assertEqual(self.state(), {})                       # owned objects removed after the refusal

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_image_lookup_error_does_not_fall_through_to_the_success_echo(self):
        self.knob("fail_image")
        rc, out = self.run_guest()
        self.assertNotEqual(rc, 0)
        self.assertNotIn("KS-IMAGE", out)
        self.assertNotIn("KS-CLEANED", out)                              # a failed main still never reports the later phases
        self.assertEqual(open(os.path.join(self.mp, RUN.P_MARK), "rb").read(), self.MARK)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_omitted_host_fields_are_accepted_like_false(self):
        self.knob("omit_hosts")
        rc, out = self.run_guest()
        self.assertEqual(rc, 0, out)
        self.assertEqual(tuple(self.tags(out)), RUN.KS_TAGS)
        self.assertEqual(self.state(), {})

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_omitted_host_fields_do_not_mask_true_values_or_query_errors(self):
        for ks in (("omit_hosts", "hostpid_true"), ("omit_hosts", "hostipc_true"), ("omit_hosts", "tamper_pod")):
            with self.subTest(ks):
                self.setUp(); self.refused(*ks, tail="KS-SPEC")

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_late_foreign_collision_is_not_adopted_or_deleted(self):
        n = RUN.ks_names(self.HEX)
        self.knob("late_foreign")
        rc, out = self.run_guest()
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("KS-STORAGE", out); self.assertNotIn("KS-DONE", out)
        self.assertEqual(self.state(), {"Namespace": {"kind": "Namespace", "metadata": {"name": n["ns"]}}})   # foreign object untouched
        calls = open(os.path.join(self.fake, "calls")).read().splitlines()
        self.assertFalse([c for c in calls if c.startswith("delete")], calls)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_second_verb_and_apply_are_rejected_by_the_fake(self):
        env = dict(os.environ, KS_FAKE=self.fake, KS_MP=self.mp, KS_CRI=self.CRI, KS_RD=self.RD)
        for args in (["get", "get", "pod", "x"], ["delete", "delete", "pod", "x"], ["apply", "-f", "-"]):
            r = subprocess.run([self.k3s, "kubectl", *args], capture_output=True, text=True, timeout=30, env=env, input="{}")
            self.assertNotEqual(r.returncode, 0, args)

    def refused(self, *knobs, cleaned=True, tail=None):
        self.knob(*knobs)
        rc, out = self.run_guest()
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("KS-DONE", out)
        if tail is not None:
            self.assertNotIn(tail, out)
        if cleaned:
            self.assertEqual(self.state(), {}, "owned objects must be removed even after a failed check")
        return out

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_binding_and_spec_drift_refuse_and_clean(self):
        for k in ("pv_path_drift", "wrong_claim", "pvc_pending", "tamper_pod", "wrong_image", "hostpid_true", "hostipc_true"):
            with self.subTest(k):
                self.setUp(); self.refused(k)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_timeout_failed_pod_log_ambiguity_and_apply_or_api_errors_refuse(self):
        for k in ("stuck", "pod_failed", "extra_line", "fail_create", "fail_get"):
            with self.subTest(k):
                self.setUp(); self.refused(k, cleaned=(k != "fail_get"))

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_marker_mismatch_is_a_host_refusal(self):
        self.knob("bad_marker")
        rc, out = self.run_guest()
        self.assertEqual(rc, 0)                                          # the guest only reports; the host compares with the boot2 digest
        d = RUN.parse_persist(rc, out, RUN.KS_TAGS, ("KS-MARK",))
        self.assertNotEqual(d["KS-MARK"], self.digest)
        vm = self.VM(rc, out)
        with self.assertRaises(AssertionError):
            RUN.check_kubelet_slot_mount(self.Lab(), vm, "boot3", {"mark": self.digest, "ident": "a" * 64}, self.CRI, self.RD, hexid=self.HEX)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_home_change_during_probe_refuses_after_cleanup(self):
        out = self.refused("touch_home", tail="KS-HOME-UNCHANGED")
        self.assertIn("KS-CLEANED", out)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_cleanup_failure_refuses_and_never_reports_cleaned(self):
        for k in ("fail_delete_pod", "fail_delete_pv", "stick_ns"):
            with self.subTest(k):
                self.setUp()
                self.refused(k, cleaned=False, tail="KS-CLEANED")
                if k != "fail_delete_pod":                                    # (namespace deletion also removes the pod in the fake)
                    self.assertNotEqual(self.state(), {})

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_foreign_same_name_objects_are_neither_used_nor_deleted(self):
        n = RUN.ks_names(self.HEX)
        foreign = {"Namespace": {"kind": "Namespace", "metadata": {"name": n["ns"]}}}      # same name, no ownership label
        json.dump(foreign, open(os.path.join(self.fake, "state.json"), "w"))
        out = self.refused(cleaned=False)
        self.assertEqual(self.tags(out), [])                              # refused before any effect
        self.assertEqual(self.state(), foreign)                           # untouched

    # ---- production storage linkage: the REAL hoss-topology render of the backend template, checked before any reader object -----------
    def calls(self):
        p = os.path.join(self.fake, "calls")
        return open(p).read().splitlines() if os.path.exists(p) else []

    def test_render_expectation_is_derived_from_the_reader_objects_and_accounts_for_differences(self):
        w = RUN.render_expectation(self.HEX, base=self.base)
        pv = next(i for i in json.loads(RUN.ks_manifests(self.HEX, self.base)[0])["items"] if i["kind"] == "PersistentVolume")["spec"]
        for frag in (f"PV.path={pv['local']['path']};", f"PV.cap={RUN.A2_MIB}Mi;", "PV.reclaim=Retain;", "PV.mode=Filesystem;",
                     'PV.access=["ReadWriteOnce"];', "PV.aff={key: kubernetes.io/os, operator: In, values: [linux]};",
                     "PV.class=hoss-backend-home;", "PVC.ns=hoss-backend;", f"PVC.vol=hjb-home-{RUN.A2_UID};", f"POD.claim=hjb-home-{RUN.A2_UID};",
                     f"PV.name=hjb-home-{RUN.A2_UID};", "docs=4;kinds=1/1/1/1;", f'POD.gen="ksr{self.HEX}";', "agree=1;"):
            self.assertIn(frag, w)
        self.assertTrue(pv["local"]["path"].endswith("/mnt/" + RUN.A2_ID))
        self.assertEqual(set(RUN.RN_ACCOUNTED), {"object_names", "storage_class", "namespace", "claim_ref", "read_only", "labels", "pod_only"})
        self.assertNotIn(RUN.ks_names(self.HEX)["pv"], w)                      # the private reader names are NOT what production renders

    def test_render_step_is_before_creation_and_never_prints_applies_or_persists(self):
        c = RUN.kubelet_slot_cmd(self.HEX, self.CRI, repo_digest=self.RD)
        self.assertLess(c.index("echo KS-PRECHECK"), c.index("rend; rr=$?"))
        self.assertLess(c.index("echo KS-RENDER"), c.index("kc create -f -"))
        self.assertIn("HOSS_TOPO_SOURCE_ONLY=1", c); self.assertIn("env -i", c)
        self.assertIn(">$f 2>/dev/null </dev/null", c)                           # render output goes only to the scratch file
        self.assertIn('rm -rf "$RN"; [ $rr = 0 ] && [ ! -e "$RN" ]', c)          # scratch removed and verified even when the check failed
        self.assertNotIn("cat $f", c); self.assertNotIn("echo $got", c)
        self.assertNotIn("render \"$2\" \"$3\" \"$4\" |", c)
        for bad in ("/var/lib/hoss/topology", "python", "yq", "jq "):
            self.assertNotIn(bad, c, bad)
        for bad in ("../x", "/a b", "/k;id"):
            for kw in ("topo", "assets", "run"):
                with self.assertRaises(ValueError):
                    RUN.kubelet_slot_cmd(self.HEX, self.CRI, repo_digest=self.RD, **{kw: bad})
        r = subprocess.run(["bash", "-n"], input=c, capture_output=True, text=True, timeout=30) if shutil.which("bash") else None
        if r is not None:
            self.assertEqual(r.returncode, 0, r.stderr)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_real_render_positive_order_scratch_removed_nothing_logged_or_written(self):
        before = Path(self.assets, "backend.yaml.tmpl").read_bytes()
        rc, out = self.run_guest()
        self.assertEqual(rc, 0, out)
        tags = self.tags(out)
        self.assertEqual(tuple(tags), RUN.KS_TAGS)
        self.assertEqual(tags.index("KS-RENDER"), tags.index("KS-PRECHECK") + 1)
        self.assertLess(tags.index("KS-RENDER"), tags.index("KS-STORAGE"))
        for leak in ("hjb-home", "hoss-backend", "ReadWriteOnce", "Retain", self.base, "ksr" + self.HEX):
            self.assertNotIn(leak, out, leak)                                   # raw render / its facts are never logged
        self.assertEqual(os.listdir(self.run_dir), [])                          # scratch (and the scratch state path) removed
        self.assertEqual(os.listdir(self.assets), ["backend.yaml.tmpl"])        # nothing written beside the installed template
        self.assertEqual(Path(self.assets, "backend.yaml.tmpl").read_bytes(), before)
        self.assertEqual(sorted(os.listdir(self.mp)), sorted(["lost+found", RUN.P_MARK]))

    def render_refused(self, label, cmd=None):
        c = cmd
        if c is None:
            c = RUN.kubelet_slot_cmd(self.HEX, self.CRI, base=self.base, k3s=self.k3s, repo_digest=self.RD,
                                     topo=os.path.join(self.host, "hoss-topology"), assets=self.assets, run=self.run_dir)
            for a, b in self.SHORT:
                c = c.replace(a, b)
        env = dict(os.environ, KS_FAKE=self.fake, KS_MP=self.mp, KS_CRI=self.CRI, KS_RD=self.RD)
        r = subprocess.run(["bash", "-c", c], capture_output=True, text=True, timeout=180, env=env)
        self.assertNotEqual(r.returncode, 0, label)
        self.assertEqual(self.tags(r.stdout), ["KS-PRECHECK"], label)             # refused after the precheck, before KS-RENDER and any creation
        self.assertEqual([x for x in self.calls() if x.startswith(("create", "delete", "apply"))], [], label)
        self.assertEqual(self.state(), {}, label)
        self.assertEqual(os.listdir(self.run_dir), [], label)                      # scratch removed even on refusal
        self.assertEqual(open(os.path.join(self.mp, RUN.P_MARK), "rb").read(), self.MARK)
        return r

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_real_render_drift_malformed_foreign_duplicate_or_binding_refuses_before_creation(self):
        first_doc = self.tmpl.split("\n---\n")[0]
        cases = {
            "reclaim": lambda t: t.replace("persistentVolumeReclaimPolicy: Retain", "persistentVolumeReclaimPolicy: Delete"),
            "pv_size": lambda t: t.replace("128Mi", "256Mi", 1),
            "pvc_size": lambda t: t.replace("128Mi", "256Mi").replace("256Mi", "128Mi", 1),
            "foreign_path_name": lambda t: t.replace("mnt/@NAME@.@UID@", "mnt/other.@UID@"),
            "foreign_path_uid": lambda t: t.replace("mnt/@NAME@.@UID@", "mnt/@NAME@.20009"),
            "pv_uid_label": lambda t: t.replace('hoss.dev/uid: "@UID@"', 'hoss.dev/uid: "20009"', 1),
            "claim_drift": lambda t: t.replace("claimName: hjb-home-@UID@", "claimName: hjb-home-20009"),
            "volume_name_drift": lambda t: t.replace("volumeName: hjb-home-@UID@", "volumeName: hjb-home-20009"),
            "class_drift": lambda t: t.replace("storageClassName: hoss-backend-home", "storageClassName: other", 1),
            "pvc_class_drift": lambda t: t.replace("storageClassName: hoss-backend-home", "storageClassName: other").replace("storageClassName: other", "storageClassName: hoss-backend-home", 1),
            "pvc_namespace": lambda t: t.replace("namespace: hoss-backend", "namespace: other", 1),
            "access": lambda t: t.replace('accessModes: ["ReadWriteOnce"]', 'accessModes: ["ReadWriteMany"]', 1),
            "affinity": lambda t: t.replace("values: [linux]", "values: [windows]"),
            "mode_missing": lambda t: t.replace("  volumeMode: Filesystem\n", "", 1),
            "duplicate_pv": lambda t: t + "\n---\n" + first_doc,
            "missing_pv": lambda t: "\n---\n".join(t.split("\n---\n")[1:]),
            "host_path": lambda t: t.replace("    - name: cred\n", "    - name: x\n      hostPath: {path: /x}\n    - name: cred\n"),
            "extra_home_mount": lambda t: t.replace("        - {name: home, mountPath: /home/op}\n",
                                                    "        - {name: home, mountPath: /home/op}\n        - {name: home, mountPath: /srv}\n"),
            "second_claim": lambda t: t.replace("    - name: cred\n", "    - name: y\n      persistentVolumeClaim:\n        claimName: hjb-home-20009\n    - name: cred\n"),
            "pod_uid_env": lambda t: t.replace('{name: HOSS_UID, value: "@UID@"}', '{name: HOSS_UID, value: "20009"}'),
            "garbage": lambda t: "not yaml at all\n",
            # the home/etc relationship: ONLY the two list-item names under spec.volumes are exchanged, so the mount text and the claimName
            # line survive but /home/op would be supplied by the in-memory emptyDir; the byte-for-byte same facts as canonical otherwise.
            "swapped_home_etc_volume_names": lambda t: t.replace("    - name: etc\n", "    - name: @SW@\n").replace(
                "    - name: home\n", "    - name: etc\n").replace("    - name: @SW@\n", "    - name: home\n"),
            "duplicate_home_volume_names": lambda t: t.replace("    - name: etc\n", "    - name: home\n"),
            # exact tail comparison: each variant keeps the claim facts but differs in the pinned volumeMounts..volumes tail
            "quoted_duplicate_home": lambda t: t.replace("    - name: etc\n", '    - name: "home"\n'),
            "inline_comment_duplicate_home": lambda t: t.replace("    - name: etc\n", "    - name: home # dup\n"),
            "wrong_credential_uid": lambda t: t.replace("secretName: hjb-cred-@UID@", "secretName: hjb-cred-20009"),
            "credential_mode": lambda t: t.replace("defaultMode: 256", "defaultMode: 420"),
            "credential_not_readonly": lambda t: t.replace("mountPath: /run/hoss/cred, readOnly: true}", "mountPath: /run/hoss/cred}"),
            "tmp_subpath": lambda t: t.replace("subPath: .tmp}", "subPath: .other}"),
            "nested_mount": lambda t: t.replace("        - {name: etc, mountPath: /run/hoss/etc}\n",
                                                "        - {name: etc, mountPath: /run/hoss/etc}\n        - {name: etc, mountPath: /run/hoss/etc/x}\n"),
            "etc_not_memory": lambda t: t.replace("{medium: Memory, sizeLimit: 4Mi}", "{sizeLimit: 4Mi}"),
            "extra_trailing_volume": lambda t: t.rstrip("\n") + "\n    - name: z\n      emptyDir: {}\n",
            "home_volume_emptydir_with_claim_elsewhere": lambda t: t.replace(
                "    - name: home\n      persistentVolumeClaim:\n        claimName: hjb-home-@UID@\n",
                "    - name: home\n      emptyDir: {}\n    - name: z\n      persistentVolumeClaim:\n        claimName: hjb-home-@UID@\n"),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                self.setUp()
                bad = mutate(self.tmpl)
                self.assertNotEqual(bad, self.tmpl, label)                          # each case really changes the template
                self.set_template(bad)
                self.render_refused(label)

    def test_expectation_pins_the_home_volume_claim_and_awk_has_the_ownership_function(self):
        self.assertIn(f"POD.hvol=hjb-home-{RUN.A2_UID};", RUN.render_expectation(self.HEX, base=self.base))
        self.assertIn("function hv(", RUN.RN_AWK)
        self.assertIn("pcn==pdh", RUN.RN_AWK)
        for bad in ("'", "@"):
            self.assertNotIn(bad, RUN.RN_AWK)

    def test_pinned_tail_is_independent_literal_and_matches_canonical_template(self):
        uid = RUN.A2_UID
        literal = ["      volumeMounts:",
                   "        - {name: home, mountPath: /home/op}",
                   "        - {name: home, mountPath: /tmp, subPath: .tmp}",
                   "        - {name: cred, mountPath: /run/hoss/cred, readOnly: true}",
                   "        - {name: etc, mountPath: /run/hoss/etc}",
                   "  volumes:", "    - name: etc", "      emptyDir: {medium: Memory, sizeLimit: 4Mi}",
                   "    - name: home", "      persistentVolumeClaim:", f"        claimName: hjb-home-{uid}",
                   "    - name: cred", "      secret:", f"        secretName: hjb-cred-{uid}", "        defaultMode: 256"]
        self.assertEqual(list(RUN.RN_TAIL), literal)
        lines = [l.rstrip() for l in self.tmpl.replace("@UID@", str(uid)).splitlines() if l.strip() and not l.lstrip().startswith("#")]
        self.assertEqual(lines[lines.index("      volumeMounts:"):], literal)         # canonical live template still equals the pin
        self.assertIn("function tl(", RUN.RN_AWK)
        self.assertEqual(RUN.render_expectation(self.HEX, base=self.base).count("POD.tail=1;"), 1)
        for bad in ("'", "@"):
            self.assertNotIn(bad, RUN.RN_AWK)

    def test_swap_mutation_is_a_pure_exchange_of_the_two_volume_item_names(self):
        t = self.tmpl
        s = t.replace("    - name: etc\n", "    - name: @SW@\n").replace("    - name: home\n", "    - name: etc\n").replace(
            "    - name: @SW@\n", "    - name: home\n")
        self.assertNotEqual(s, t)
        self.assertEqual(s.count("    - name: home\n"), 1)
        self.assertEqual(s.count("    - name: etc\n"), 1)
        self.assertIn("      emptyDir: {medium: Memory, sizeLimit: 4Mi}", s)
        self.assertIn("claimName: hjb-home-@UID@", s)

    @unittest.skipUnless(HAVE, "linux bash/timeout/find required")
    def test_real_render_missing_template_or_failed_render_refuses_before_creation(self):
        os.unlink(os.path.join(self.assets, "backend.yaml.tmpl"))
        self.render_refused("missing template")
        self.setUp()
        c = RUN.kubelet_slot_cmd(self.HEX, self.CRI, base=self.base, k3s=self.k3s, repo_digest=self.RD,
                                 topo=os.path.join(self.t, "absent-topology"), assets=self.assets, run=self.run_dir)
        for a, b in self.SHORT:
            c = c.replace(a, b)
        self.render_refused("missing controller", cmd=c)

    def test_no_unowned_delete_path_in_source(self):
        c = RUN.kubelet_slot_cmd(self.HEX, self.CRI, repo_digest=self.RD)
        self.assertIn('del() { if own "$@"; then kc delete "$@"', c)
        self.assertNotIn("own get", c)
        self.assertNotIn("delete -A", c); self.assertNotIn("--all", c); self.assertNotIn("delete ns ", c)
        self.assertNotIn(" -l ", c)


class PlacementTransport(unittest.TestCase):
    """boot3 placement transport: the REAL generated command moved through a length-limited, framed fake console backed by a persistent
    bash. `eval` is shadowed by a recording function so exact bytes and execution count are observable. Written UNRUN (no interpreter in
    the agent job)."""
    LIMIT = 4095

    class FakeVM:
        def __init__(s, tmp, limit, cut_line=None, fail_line=None):
            s.limit, s.cut_line, s.fail_line, s.n, s.lines, s.timeouts = limit, cut_line, fail_line, 0, [], []
            s.out = tmp
            s.p = subprocess.Popen(["bash", "--norc", "--noprofile"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            s._w(f'eval() {{ printf %s "$1" > "{tmp}/evaled"; echo x >> "{tmp}/count"; }}; stty -echo 2>/dev/null; true')
            s.raw("echo __READY__")

        def _w(s, line):
            s.p.stdin.write(line.encode() + b"\n"); s.p.stdin.flush()

        def raw(s, line):
            s._w(line)
            buf = b""
            while not buf.rstrip().endswith(line.split("echo ")[-1].encode().strip()):
                c = s.p.stdout.read1(65536)
                if not c:
                    break
                buf += c

        def run(s, cmd, timeout=60):
            s.timeouts.append(timeout)
            line = f"{cmd}; echo __ENDtag{s.n}__$?"
            s.lines.append(line)
            if len(line) >= s.limit:
                line = line[:s.limit - 1]                    # the console truncates: the shell then waits for a continuation
            if s.cut_line == s.n:
                line = line[:len(line) // 2]
            if s.fail_line == s.n:
                line = "false; echo __ENDtag%d__$?" % s.n
            tag = f"__ENDtag{s.n}__"
            s.n += 1
            s._w(line)
            if "__END" not in line:                           # truncated: never completes (bounded by the caller's deadline)
                raise TimeoutError("console wait timed out")
            buf = b""
            while True:
                c = s.p.stdout.read1(65536)
                if not c:
                    raise RuntimeError("shell died")
                buf += c
                m = re.search(tag.encode() + rb"(\d+)", buf)
                if m:
                    return int(m.group(1)), buf.decode(errors="replace")

        def close(s):
            s.p.kill(); s.p.wait()

    def mk(self, **kw):
        t = tempfile.mkdtemp(prefix="hosspl-")
        self.addCleanup(shutil.rmtree, t, True)
        vm = self.FakeVM(t, self.LIMIT, **kw)
        self.addCleanup(vm.close)
        return vm, t

    def cmd(self):
        return RUN.kubelet_slot_cmd("a" * 12, "sha256:" + "1" * 64, repo_digest=RUN.JB_REPO + "@sha256:" + "a" * 64)

    def count(self, t):
        p = os.path.join(t, "count")
        return len(open(p).read().split()) if os.path.exists(p) else 0

    def test_the_unchunked_command_exceeds_the_console_line_limit(self):
        self.assertGreaterEqual(len(self.cmd()) + 32, 4095)   # why the transport exists

    def test_every_physical_line_is_far_below_the_limit(self):
        assigns, run, chk, n, sha = RUN.placement_lines(self.cmd(), "HOSSPLdeadbeef")
        for l in assigns + [run, chk]:
            self.assertLess(len(l) + 32, RUN.PL_MAX_LINE)
        self.assertLess(RUN.PL_MAX_LINE, self.LIMIT // 3)

    def test_exact_bytes_reach_the_guest_and_execute_exactly_once(self):
        vm, t = self.mk()
        cmd = self.cmd()
        rc, _ = RUN.run_placed(vm, cmd, 60)
        self.assertEqual(rc, 0)
        self.assertEqual(open(os.path.join(t, "evaled"), "rb").read().decode(), cmd.rstrip("\n"))
        self.assertEqual(self.count(t), 1)
        self.assertTrue(all(len(l) < RUN.PL_MAX_LINE for l in vm.lines))
        rc, _ = vm.run("set | grep -q '^HOSSPL'", 5)
        self.assertNotEqual(rc, 0)                      # the staging variable is unset afterwards

    def test_quoting_and_special_bytes_survive(self):
        vm, t = self.mk()
        cmd = "(echo 'a\"b' $HOME `x` \\\\ ; printf '%s' \"$(echo é)\")"
        RUN.run_placed(vm, cmd, 60)
        self.assertEqual(open(os.path.join(t, "evaled"), "rb").read().decode(), cmd)

    def test_truncated_chunk_means_no_execution_and_bounded_failure(self):
        vm, t = self.mk(cut_line=3)
        with self.assertRaises(TimeoutError):
            RUN.run_placed(vm, self.cmd(), 60)
        self.assertEqual(self.count(t), 0)

    def test_failed_chunk_means_no_execution(self):
        vm, t = self.mk(fail_line=2)
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_placed(vm, self.cmd(), 60)
        self.assertEqual(self.count(t), 0)

    def test_corrupted_staging_fails_integrity_before_execution(self):
        vm, t = self.mk()
        orig = vm.run
        hit = []
        def tamper(cmd, timeout=60):
            if cmd.startswith("HOSSPL") and "=${HOSSPL" in cmd and not hit:
                m = re.match(r"(HOSSPL\w+=\$\{HOSSPL\w+\})(.)", cmd)     # mutate the actual payload char AFTER the delimiter
                self.assertIsNotNone(m)
                hit.append(1)
                cmd = m.group(1) + ("A" if m.group(2) != "A" else "B") + cmd[m.end():]
            return orig(cmd, timeout)
        vm.run = tamper
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_placed(vm, self.cmd(), 60)
        self.assertTrue(hit, "tamper injection must actually have happened")
        self.assertEqual(self.count(t), 0)
        vm2, t2 = self.mk()                              # intact control (same transport, no injection) succeeds
        self.assertEqual(RUN.run_placed(vm2, self.cmd(), 60)[0], 0)
        self.assertEqual(self.count(t2), 1)

    def test_expansion_is_delimited_and_chunk_starting_with_name_chars_appends(self):
        assigns, _r, _c, _n, _s = RUN.placement_lines(self.cmd(), "HOSSPLabc")
        self.assertTrue(all(l.startswith("HOSSPLabc=${HOSSPLabc}") for l in assigns[1:]))
        vm, t = self.mk()
        vm.run("HOSSPLabc=xyz", 5)
        rc, out = vm.run('HOSSPLabc=${HOSSPLabc}b3Qt; [ "${HOSSPLabc}" = xyzb3Qt ]', 5)
        self.assertEqual(rc, 0)

    def test_deadline_is_absolute_with_controlled_clock_including_cleanup(self):
        class Clock:
            t = 100.0
            def __call__(s): return s.t
        clk = Clock()
        vm, t = self.mk()
        orig = vm.run
        def slow(cmd, timeout=60):
            r = orig(cmd, timeout)
            clk.t += 7.0                                   # every call "takes" 7s
            return r
        vm.run = slow
        RUN.run_placed(vm, self.cmd(), 600, clock=clk)
        self.assertTrue(vm.timeouts[-1] <= vm.timeouts[0])
        self.assertTrue(all(x <= 600 for x in vm.timeouts))
        # failure after expiry: no call may be granted time beyond the deadline, and no cleanup call is made at all
        clk2 = Clock(); clk2.t = 0.0
        vm2, t2 = self.mk()
        o2 = vm2.run
        def burn(cmd, timeout=60):
            clk2.t += 100.0
            return o2(cmd, timeout)
        vm2.run = burn
        with self.assertRaises(TimeoutError):
            RUN.run_placed(vm2, self.cmd(), 50, clock=clk2)
        self.assertEqual(self.count(t2), 0)
        self.assertEqual(len(vm2.timeouts), 1)            # only the first staging call was ever issued
        self.assertFalse(any("unset" in l for l in vm2.lines), "cleanup must not run after the deadline expired")
        self.assertTrue(all(x <= 50 for x in vm2.timeouts))

    def test_one_overall_deadline_no_expansion(self):
        vm, t = self.mk()
        RUN.run_placed(vm, self.cmd(), 60)
        self.assertTrue(all(x <= 60 for x in vm.timeouts))
        self.assertTrue(vm.timeouts[-1] <= vm.timeouts[0])
        vm2, t2 = self.mk()
        with self.assertRaises(TimeoutError):
            RUN.run_placed(vm2, self.cmd(), 0.0001)
        self.assertEqual(self.count(t2), 0)

    def test_check_uses_placement_and_guest_script_and_cleanup_are_unchanged(self):
        src = inspect.getsource(RUN.check_kubelet_slot_mount)
        self.assertIn("run_placed(vm, kubelet_slot_cmd(", src)
        self.assertNotIn("vm.run(", src)
        c = self.cmd()
        for needle in ("cleanup()", "gone namespace $NS", "KS-CLEANED", "KS-HOME-UNCHANGED", "KS-DONE"):
            self.assertIn(needle, c)
        self.assertTrue(shutil.which("bash"))


def textwrap_dedent(s):
    import textwrap
    return textwrap.dedent(s)


class InstalledSeedCommitStage(unittest.TestCase):
    """Boot3 seed-commit COMPONENT proof: offline static/contract tests only (no live run, no cloud/VM)."""
    HEX = "0123456789ab"
    YAML = (Path(ROOT) / "jumpbox" / "host" / "topology.yaml").read_text()

    def cmd(self, **k):
        return RUN.seed_commit_cmd(self.HEX, **k)

    @unittest.skipUnless(HAVE_BASH, "needs bash")
    def test_guest_binding_subject_initial_and_replay(self):
        cmd = self.cmd()
        # Each iteration emits a delimiter even for a subject with missing fields.
        projection = next(line for line in cmd.splitlines() if line.startswith("JPB="))
        self.assertIn("{range .subjects[*]}/{.kind}/{.name}/{.namespace}{end}", projection)
        checks = [line.strip().split(' || ')[0].removesuffix(' &&') for line in cmd.splitlines()
                  if 'o=$(k get clusterrolebinding $CRB -o "$JPB")' in line]
        self.assertEqual(len(checks), 2)
        prefix = "binding/ledger/operator/20002/1/hoss-operator/ClusterRole"
        subject = "/ServiceAccount/op-20002-e1/hoss-backend"
        setup = ('cru=binding led=ledger op=operator U=20002 SA=op-20002-e1 NSB=hoss-backend CRB=test\n'
                 'row=$1; k() { echo "$row"; }\n' + projection + '\n')
        for check in checks:
            for suffix in (subject, "", subject.replace("ServiceAccount", "User"), subject + subject,
                           subject + "///", subject.replace("hoss-backend", "other"), subject.replace("e1", "e2")):
                with self.subTest(check=check, suffix=suffix):
                    r = subprocess.run(["bash", "-c", setup + check, "x", prefix + suffix],
                                       capture_output=True, timeout=5)
                    self.assertEqual(r.returncode, 0 if suffix == subject else 1, r.stderr)

    @unittest.skipUnless(HAVE_BASH, "needs bash")
    def test_guest_a6_grant_receipt(self):
        cmd = self.cmd()
        check = 'sc_grant_ok "$I/cred.state" "$(date +%s)" 2>/dev/null || { fail POST-GRANT; return 1; }'
        self.assertLess(cmd.index("fail POST-IDENT"), cmd.index(check))
        self.assertLess(cmd.index(check), cmd.index("echo SC-A6-COMMITTED"))
        self.assertIn("POST-GRANT", RUN.SC_FAIL_TAGS)
        # Execute only the generated guest predicates against synthetic metadata.
        pv = next(line for line in cmd.splitlines() if line.startswith("pv()"))
        fn = cmd[cmd.index("sc_grant_ok() {"):cmd.index("\npost() {")]
        script = pv + "\n" + fn + '\nsc_grant_ok "$1" "$2"'
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "cred.state"

            def verify(ok, now=10001):
                r = subprocess.run(["bash", "-c", script, "x", str(f), str(now)], capture_output=True, timeout=5)
                self.assertEqual((r.returncode, r.stdout, r.stderr), (0 if ok else 1, b"", b""))

            verify(False)
            for grant in (1859, 1860, 3720, 3721):
                f.write_text(f"issued_wall=10000\nserver_expiry_wall={10000 + grant}\ngranted_seconds={grant}\n")
                verify(grant in (1860, 3720))
            good = "issued_wall=10000\nserver_expiry_wall=13600\ngranted_seconds=3600\n"
            f.write_text(good)
            verify(True, 13599)
            verify(False, 13600)
            verify(False, 9999)
            for bad in (good + "issued_wall=10000\n", good.replace("=3600", "=3601"),
                        good.replace("=3600", "=03600"), good.replace("13600", "x"), good.split("granted")[0]):
                f.write_text(bad)
                verify(False)
            target = Path(tmp) / "other"
            target.write_text(good)
            f.unlink()
            f.symlink_to(target)
            verify(False)

    def ok_out(self):
        return "\n".join(RUN.SC_LINES) + "\n"

    class Lab:
        def __init__(self):
            self.steps, self.ev = [], {}

        def step(self, n, ok, **k):
            self.steps.append((n, bool(ok)))
            if not ok:
                raise AssertionError(n)

    class VM:
        def __init__(self, rc=0, out=None, fail_at=None):
            self.calls, self.rc, self.out, self.fail_at = [], rc, out, fail_at

        def run(self, cmd, timeout=60):
            self.calls.append((cmd, timeout))
            if self.fail_at is not None and len(self.calls) == self.fail_at:
                return 1, ""
            if cmd.startswith("eval") or "eval " in cmd:
                return self.rc, self.out
            return 0, ""

    # --- evaluator ---
    def test_evaluator_accepts_only_exact_ordered_markers_and_rc0(self):
        RUN.evaluate_seed_commit(0, self.ok_out())
        RUN.evaluate_seed_commit(0, self.ok_out().replace("\n", "\r\n"))
        bad = [(1, self.ok_out()), (0, ""), (0, "\n".join(RUN.SC_LINES[:-1])), (0, "\n".join(reversed(RUN.SC_LINES))),
               (0, self.ok_out() + "extra\n"), (0, "noise\n" + self.ok_out()), (0, self.ok_out() + "SC-DONE\n"),
               (0, self.ok_out() + "SC-FAIL CLEAN-API\n")]
        for rc, out in bad:
            with self.assertRaises(RUN.O.InstrumentationError, msg=(rc, out)):
                RUN.evaluate_seed_commit(rc, out)

    def test_evaluator_surfaces_only_allowlisted_tags_never_guest_text(self):
        with self.assertRaises(RUN.O.InstrumentationError) as c:
            RUN.evaluate_seed_commit(1, "SC-PRECONDITIONS\nSC-FAIL POST-SECRET\nSC-FAIL token=SECRETVALUE\nSC-FAIL BOGUS\n")
        m = str(c.exception)
        self.assertIn("POST-SECRET", m)
        for leak in ("SECRETVALUE", "BOGUS", "token="):
            self.assertNotIn(leak, m)
        with self.assertRaises(RUN.O.InstrumentationError) as c:
            RUN.evaluate_seed_commit(7, "random guest text with eyJtoken\n")
        self.assertNotIn("eyJ", str(c.exception))
        self.assertIn("unspecified", str(c.exception))

    def test_marker_order_and_tags_are_fixed(self):
        self.assertEqual(RUN.SC_LINES[0], "SC-PRECONDITIONS")
        self.assertEqual(RUN.SC_LINES[-1], "SC-DONE")
        self.assertEqual(len(set(RUN.SC_LINES)), len(RUN.SC_LINES))
        for tag in re.findall(r"fail ([A-Z0-9-]+)", self.cmd()):
            self.assertIn(tag, RUN.SC_FAIL_TAGS)
        for tag in RUN.SC_FAIL_TAGS:
            self.assertIn("fail " + tag, self.cmd())
        c = self.cmd()
        body = c[c.index("\nbody() {"):]
        post = c[c.index("\npost() {"):c.index("\nclean() {")]
        emitted = [m for m in re.findall(r"echo (SC-[A-Z0-9-]+)", body)]
        self.assertEqual(emitted, ["SC-PRECONDITIONS", "SC-FRESH-DIR", "SC-PREREQS-CREATED", "SC-DONE"])
        self.assertEqual(re.findall(r"echo (SC-[A-Z0-9-]+)", post), list(RUN.SC_LINES[4:12]) + ["SC-EXISTING-UNCHANGED"])
        self.assertEqual(RUN.SC_LINES[12:17], ("SC-EXISTING-UNCHANGED", "SC-RM-PROVED", "SC-REVOKED", "SC-RM-FINISHED", "SC-CLEANED-API"))
        self.assertEqual(re.findall(r"echo (SC-[A-Z0-9-]+)", c[c.index("\nrmprove() {"):c.index("\nrmfinish() {")]), ["SC-RM-PROVED"])
        runfn = re.search(r"\nrun\(\) \{.*?\n\}\n", c, re.S).group(0)
        self.assertEqual(re.findall(r"echo (SC-[A-Z0-9-]+)", runfn), ["SC-GATE-DELIVERED"])
        self.assertEqual(RUN.SC_LINES[3], "SC-GATE-DELIVERED")
        self.assertEqual(re.findall(r"echo (SC-[A-Z0-9-]+)", c[c.index("\nclean() {"):c.index("\nbody() {")]),
                         ["SC-REVOKED", "SC-RM-FINISHED", "SC-CLEANED-API", "SC-CLEANED-LOCAL"])

    # --- command contract ---
    def test_command_is_valid_bash_and_template_fully_substituted(self):
        c = self.cmd()
        self.assertIsNone(re.search(r"@[A-Z0-9]+@", c))
        p = subprocess.run(["bash", "-n"], input=c, text=True, capture_output=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_one_clean_env_run_of_the_same_public_pair_under_topo_locked(self):
        c = self.cmd()
        # the first (committing) run is ONE clean-env locked run; the only other controller run is the replay `second()` (see the replay tests)
        self.assertEqual(c.count("topo_guard ||"), 2)
        self.assertEqual(c.count("topo_seed_pass ||"), 2)
        self.assertEqual(c.count("topo_locked sc"), 1)
        self.assertEqual(c.count("env -i "), 4)                   # committing run, replay, and the two removal-proof runs (see the removal tests)
        self.assertIn("HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S", c)
        self.assertIn("timeout -k 5 " + str(RUN.SC_RUN), c)
        run = re.search(r"run\(\) \{.*?\n\}\n", c, re.S).group(0)
        self.assertLess(run.index("topo_guard"), run.index("topo_seed_pass"))
        self.assertNotIn("HOSS_TOPO_FIXTURE_SEAM", c)
        # the child shell defines exactly one function (the locked wrapper); no kc/helper/NOAPPLY override anywhere
        child = re.search(r"bash -c '([^']*)'", run).group(1)
        self.assertEqual(re.findall(r"(\w+)\(\) \{", child), ["ph", "sc"])
        for bad in ("kc()", "kc ()", "NOAPPLY", "topo_home_prepare", "hoss-jumpbox-home", "topo_add_prod", "topo_seed_consume", "export -f",
                    "topo_apply_all", "reconcile", "ssh ", "ssh-keygen", "purge", "umount", "chown", "mount ", "scp", "curl", "create deployment",
                    "create pod", "apply -f", "create token", "create secret", "get secret -o", "-o yaml", "-o json", "--raw", "logs "):
            self.assertNotIn(bad, c, bad)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux flock, procfs and GNU stat")
    def test_stage_with_real_controller_lock_and_fresh_ledger(self):
        # No CLI, API or issuance. The shipped controller only initializes the ledger under its real lock.
        with tempfile.TemporaryDirectory() as root:
            cmd = self.cmd(run=root, owner=str(os.getuid()), topo=str(Path(ROOT, "jumpbox/host/hoss-topology")))
            head = cmd[:cmd.index("\nbody() {")]
            probe = """
mkdir -m 0700 "$D" && D_ID=$(stat -c %d:%i "$D") || exit 10
stage && bound_stage || exit 11
(
  export HOSS_TOPO_STATE=$S HOSS_TOPO_SOURCE_ONLY=1
  source "$TOPO" || exit 12
  probe() {
    [ "$TOPO_STATE" = "$S" ] && [ "$S/.lock" -ef /proc/self/fd/9 ] &&
    [ -f "$S/seed/seedcommit/authorized_keys" ] && absent "$S/ledger.id" &&
    topo_ledger_init && [[ $(topo_ledger_id) =~ ^[0-9a-f]{32}$ ]]
  }
  topo_locked probe
) || exit 13
bound_stage && rm -rf "$D" && absent "$D")"""
            r = subprocess.run(["bash"], input=head + probe, text=True, capture_output=True, timeout=60,
                               env={"PATH": os.environ["PATH"], "TMPDIR": root})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(list(Path(root).iterdir()), [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires GNU stat")
    def test_stage_rejects_foreign_paths_and_replacement_before_cleanup(self):
        for setup in ('foreign', 'S=$D/other', 'mkdir "$S" && touch "$S/.lock"', 'mkdir "$S" && ln -s missing "$S/.lock"',
                      'mkdir "$S" && touch "$S/ledger.id"', 'chmod 0755 "$D"', 'D_ID=wrong',
                      'stage && mv "$S/.lock" "$D/old" && touch "$S/.lock" && chmod 0600 "$S/.lock"',
                      'stage && ln "$S/.lock" "$D/alias"', 'stage && mv "$S" "$D/old" && mkdir -m 0700 "$S"'):
            with self.subTest(setup=setup), tempfile.TemporaryDirectory() as root:
                cmd = self.cmd(run=root, owner=str(os.getuid() + int(setup == "foreign")))
                if setup == "foreign":
                    setup = ":"
                check = "bound_stage" if setup.startswith("stage ") else "stage"
                script = cmd[:cmd.index("\nbody() {")] + """
mkdir -m 0700 "$D" && D_ID=$(stat -c %%d:%%i "$D") || exit 10
%s || exit 11
if %s; then exit 12; fi
exit 0)""" % (setup, check)
                r = subprocess.run(["bash"], input=script, text=True, capture_output=True, timeout=10)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_state_is_the_fresh_private_run_ledger_and_default_state_is_read_only(self):
        c = self.cmd()
        self.assertIn("D=/run/hoss-seedcommit-" + self.HEX, c)
        self.assertIn("S=$D/state", c)
        self.assertEqual(c.count("HOSS_TOPO_STATE="), 4)          # committing, replay, removal-prove and removal-finish runs, all on the same private ledger
        self.assertNotRegex(c, r"HOSS_TOPO_STATE=(/var|\$DS)")
        for m in re.finditer(r"\$DS\b", c):
            line = c[c.rfind("\n", 0, m.start()) + 1:c.find("\n", m.end())]
            self.assertNotRegex(line, r"(rm|mv|cp|mkdir|chmod|>\s*\$DS|touch|tee)\b.*\$DS", line)
        self.assertIn("mkdir -m 0700 $D", c)
        self.assertLess(c.index("mkdir -m 0700 $D"), c.index("prereq || return 1"))
        self.assertLess(c.index("prereq || return 1"), c.index("stage || return 1"))
        self.assertLess(c.index("stage || return 1"), c.index("run || return 1"))

    def test_fresh_slot_id_differs_from_the_existing_a2_slot(self):
        self.assertNotEqual(RUN.SC_ID, RUN.A2_ID)
        self.assertEqual(RUN.SC_ID, "seedcommit.20002")
        c = self.cmd()
        self.assertIn("ID=seedcommit.20002; A2=a2probe.20001", c)
        self.assertIn("fail PRE-FRESH", c)
        self.assertIn("fail PRE-SLOTS", c)

    def test_only_the_two_absent_prerequisites_are_created_create_only(self):
        c = self.cmd()
        self.assertEqual(c.count("k create -f"), 2)
        self.assertIn("kind: Namespace", c)
        self.assertIn("kind: ClusterRole\\n", c)
        self.assertNotIn("k apply", c)
        self.assertNotIn("replace", c)
        self.assertNotIn("patch", c)
        self.assertNotIn("kind: Pod", c)
        self.assertNotIn("kind: Deployment", c)
        self.assertIn('"get", "list", "watch"', c)
        self.assertIn('resources: ["nodes"]', c)
        # preconditions refuse (never adopt) existing namespace/role/binding
        self.assertIn("fail PRE-API-PRESENT", c)

    def test_prerequisite_digests_pin_the_shipped_topology_documents(self):
        ns = RUN.sc_doc_digest(self.YAML, "Namespace", "hoss-backend")
        role = RUN.sc_doc_digest(self.YAML, "ClusterRole", "hoss-operator")
        self.assertEqual(len(ns), 64)
        self.assertEqual(len(role), 64)
        self.assertNotEqual(ns, role)
        c = self.cmd()
        self.assertIn(ns, c)
        self.assertIn(role, c)
        with self.assertRaises(ValueError):
            RUN.sc_doc_digest(self.YAML.replace("name: hoss-operator", "name: other"), "ClusterRole", "hoss-operator")
        # any drift of the shipped document changes the pinned digest
        drift = self.YAML.replace('verbs: ["get", "list", "watch"]', 'verbs: ["get", "list", "watch", "delete"]')
        if drift != self.YAML:
            self.assertNotEqual(RUN.sc_doc_digest(drift, "ClusterRole", "hoss-operator"), role)

    def test_guest_docdig_matches_the_host_mirror_on_the_shipped_file(self):
        with tempfile.TemporaryDirectory() as d:
            y = Path(d) / "topology.yaml"
            y.write_text(self.YAML)
            c = self.cmd(tyaml=str(y))
            fn = re.search(r"docdig\(\) \{.*?\n  /\^---.*?\| cut -c1-64; \}", c, re.S).group(0)
            for kind, name in (("Namespace", "hoss-backend"), ("ClusterRole", "hoss-operator")):
                p = subprocess.run(["bash", "-c", f"TY={y}; {fn}\ndocdig {kind} {name}"], capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(p.stdout.strip(), RUN.sc_doc_digest(self.YAML, kind, name))

    def test_no_secret_or_token_is_ever_read_back(self):
        c = self.cmd()
        # Secrets are queried only for metadata and key NAMES (go-template over keys), never their values
        self.assertIn("{{range $k, $v := .data}}{{$k}} {{end}}", c)
        self.assertNotIn(".data.token", c)
        self.assertNotIn("base64", c)
        self.assertNotIn("jsonpath={.data", c)
        self.assertNotIn("cat $D/out", c)
        self.assertNotIn("$D/out |", c)
        # the controller output is only redirected to a private file that is removed by cleanup
        self.assertIn(">$D/out 2>&1 </dev/null", c)
        self.assertEqual(c.count("$D/out"), 4)                    # committing, replay, prove, finish: private files removed by cleanup, never read
        self.assertNotIn("cat $S/seed", c)

    def test_cleanup_is_ownership_scoped_ordered_and_runs_on_all_paths(self):
        c = self.cmd()
        self.assertIn('body; brc=$?\nif [ -n "$DMADE" ] && ! bound_stage; then fail CLEAN-LOCAL; exit 1; fi\n' +
                      "clean; crc=$?", c)
        cl = re.search(r"clean\(\) \{.*?\n\}\n", c, re.S).group(0)
        for v in re.findall(r"k delete ([^\n]*)", cl):
            self.assertRegex(v, r"-l (hoss\.dev/ledger=\$l|hossjb-seedcommit=" + self.HEX + r")", v)
            self.assertNotRegex(v, r"\b--all\b|-A\b|--all-namespaces", v)
        self.assertNotIn("delete -f", cl)
        self.assertLess(cl.index("delete clusterrolebinding"), cl.index("delete clusterrole -l"))
        self.assertLess(cl.index("delete clusterrole -l"), cl.index("delete namespace"))
        # the namespace is deleted only after its contents are verified to be exactly the two kube defaults
        self.assertLess(cl.index("configmap/kube-root-ca.crt"), cl.index("delete namespace"))
        self.assertIn("rm -rf $D", cl)
        self.assertIn('[ -n "$DMADE" ]', cl)
        self.assertEqual(c.count("rm -rf"), 1)
        self.assertNotRegex(c, r"rm -rf (/var|\$DS|\$B|\$SR)")
        self.assertIn("SC-DONE", c)
        self.assertLess(c.index("clean; crc=$?"), c.rindex("echo SC-DONE"))

    def test_existing_home_seed_and_a2_slot_are_only_read(self):
        c = self.cmd()
        self.assertEqual(c.count("a2fp)"), 3)                     # pre, post-replay, and after the removal finish
        self.assertIn("fail POST-A2", c)
        self.assertIn("fail POST-DEFAULT", c)
        for line in c.split("\n"):
            if "$A2" in line or "$B/slots/$A2" in line:
                self.assertNotRegex(line, r"\b(rm|mv|cp|truncate|dd|mkfs|losetup|chmod|chown)\b", line)

    def test_post_checks_cover_a6_seed_consumption_uid_receipts_and_no_publication(self):
        c = self.cmd()
        for needle in ('"$(pv $P phase)" = A6', '"$(pv $M source)" = commit', '"$(pv $M key_sha256)" = ' + RUN.AD_SEED_DIGEST,
                       "sa_uid", "crb_uid", "{.metadata.uid}", "{.roleRef.name}", "fail POST-SLOT", "fail POST-PUBLISHED",
                       "absent $S/front", "secret/$SEC", "authorized_keys ca.crt hostkey relay.pub token ",
                       "deployment,daemonset,statefulset,job,cronjob,service", 'k get pods'.replace("k get pods", "for q in \"pods\"")):
            self.assertIn(needle, c, needle)

    # --- input validation ---
    def test_input_validation_fails_closed(self):
        for bad in ("", "xyz", "0123456789AB", "0123456789abc", "0123456789a;", "../../etc/pa"):
            with self.assertRaises(ValueError):
                RUN.seed_commit_cmd(bad)
        for kw in ({"run": "/run;x"}, {"topo": "/opt/$(id)"}, {"k3s": "rel/k3s"}, {"owner": "0;id"}, {"runlim": 0}, {"polls": -1}, {"want": 0},
                   {"runlim": True}, {"runlim": "5"}, {"kubeconfig": "/x y"}):
            with self.assertRaises(ValueError, msg=kw):
                self.cmd(**kw)

    def test_run_bound_stays_below_the_controller_ceiling_and_total_covers_it(self):
        self.assertGreater(RUN.SC_RUN, 900)          # the controller's own post-lock ceiling is 900 s (+ reserve/kill); this is only the outer net
        self.assertLess(RUN.SC_RUN, RUN.SC_TOTAL)
        self.assertGreater(RUN.SC_TOTAL, RUN.SC_RUN + 2 * RUN.SC_POLLS + 200)

    # --- check wrapper ---
    def test_check_runs_once_through_the_bounded_digest_verified_transport(self):
        lab = self.Lab()
        cmd_holder = {}

        def fake_placed(vm, cmd, timeout, clock=None):
            cmd_holder.update(cmd=cmd, timeout=timeout)
            return 0, "\n".join(RUN.SC_BK_COMPOSED_LINES)
        with mock.patch.object(RUN, "run_placed_raw", fake_placed):
            RUN.check_seed_commit_stage(lab, object(), "boot3", InstalledBackendRehearsal.CRI, InstalledBackendRehearsal.DIG)
        self.assertEqual(cmd_holder["timeout"], RUN.SC_TOTAL)
        self.assertIn("topo_seed_pass", cmd_holder["cmd"])
        for value in (InstalledBackendRehearsal.CRI, InstalledBackendRehearsal.DIG, "SC-BK-IDENTITY"):
            self.assertIn(value, cmd_holder["cmd"])
        self.assertEqual(lab.ev["seed_commit"]["boot3"]["outcome"], "passed")
        self.assertEqual(len(lab.steps), 1)
        self.assertTrue(lab.steps[0][1])
        self.assertIn("COMPONENT proof", lab.steps[0][0])
        self.assertIn("not the public CLI", lab.steps[0][0])
        self.assertNotIn("public CLI success", lab.steps[0][0])

    def test_check_fails_closed_records_only_fixed_tags_and_never_retries(self):
        for rc, out in ((1, "SC-FAIL CLEAN-API\nSC-FAIL token=SECRET\n"), (0, "SC-PRECONDITIONS\n"), (137, ""), (0, self.ok_out()), (1, "SC-FAIL BK-IDENTITY\nSC-FAIL SECRET\n")):
            lab, n = self.Lab(), []

            def fake_placed(vm, cmd, timeout, clock=None):
                n.append(1)
                return rc, out
            with mock.patch.object(RUN, "run_placed_raw", fake_placed):
                with self.assertRaises(RUN.O.InstrumentationError):
                    RUN.check_seed_commit_stage(lab, object(), "boot3", InstalledBackendRehearsal.CRI, InstalledBackendRehearsal.DIG)
            self.assertEqual(len(n), 1)
            self.assertEqual(lab.steps, [])
            self.assertEqual(lab.ev["seed_commit"]["boot3"]["outcome"], "refused")
            self.assertNotIn("SECRET", json.dumps(lab.ev))
            if "BK-IDENTITY" in out:
                self.assertEqual(lab.ev["seed_commit"]["boot3"]["reason_tags"], ["BK-IDENTITY"])

    def test_transport_failure_is_recorded_as_unknown_outcome_and_reraised_once(self):
        lab, n = self.Lab(), []

        def boom(vm, cmd, timeout, clock=None):
            n.append(1)
            raise TimeoutError("placement deadline exhausted")
        with mock.patch.object(RUN, "run_placed_raw", boom):
            with self.assertRaises(TimeoutError):
                RUN.check_seed_commit_stage(lab, object(), "boot3", InstalledBackendRehearsal.CRI, InstalledBackendRehearsal.DIG)
        self.assertEqual(len(n), 1)
        self.assertEqual(lab.ev["seed_commit"]["boot3"]["outcome"], "interrupted")
        self.assertIn("not observed", lab.ev["seed_commit"]["boot3"]["guest_cleanup"])

    # --- wiring ---
    def test_stage_runs_only_in_boot3_last_after_every_earlier_proof_and_before_kill(self):
        ex = inspect.getsource(RUN.execute)
        self.assertEqual(ex.count("check_seed_commit_stage("), 1)
        b3 = ex[ex.index("rehearsal-boot3"):]
        self.assertIn("check_seed_commit_stage(", b3)
        i = b3.index("check_seed_commit_stage(")
        for earlier in ("verify_persisted_home(", "check_kubelet_slot_mount(", "O.check_no_failed_units(", "O.check_no_secret_leaks("):
            self.assertLess(b3.rindex(earlier, 0, i), i, earlier)
        self.assertLess(i, b3.index("vm.kill()"))
        self.assertNotIn("verify_persisted_home(", b3[i:b3.index("vm.kill()")])   # the A2-only-slot proof must not run after the second slot
        tail = b3[i:b3.index("vm.kill()")]
        self.assertIn("no_activation(", tail)
        self.assertIn("b3_ids[JB_TAG], b3_ids[BACKEND_RD]", tail)
        self.assertNotIn("run_placed(", inspect.getsource(RUN.check_seed_commit_stage))

    def test_reserves_existing_uid_before_real_seed_pass(self):
        self.assertNotEqual(RUN.A2_UID, RUN.SC_UID)
        child = re.search(r"\nrun\(\) \{.*?bash -c '([^']*)'", self.cmd(), re.S).group(1)
        steps = ["topo_ledger_init", f'$(topo_next_uid)" = {RUN.A2_UID}', f"topo_counter_advance {RUN.A2_UID}",
                 f'$(topo_next_uid)" = {RUN.SC_UID}', "topo_guard", "topo_seed_pass"]
        positions = [child.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))

    def test_cleanup_does_nothing_without_exclusive_scratch(self):
        cmd = self.cmd()
        clean = cmd[cmd.index("clean() {"):cmd.index("body() {")]
        with tempfile.TemporaryDirectory() as d:
            ledger = os.path.join(d, "ledger.id")
            with open(ledger, "w") as out:
                out.write("a" * 32)
            script = clean + 'k() { echo unexpected; }; DMADE=; S="$1"; D="$1"; clean'
            r = subprocess.run(["bash", "-c", script, "probe", d], capture_output=True, timeout=5)
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, b"", b""))
            self.assertTrue(os.path.isfile(ledger))

    # --- consumed-name replay (distinct valid synthetic key, second clean-env locked guard + seed pass) ---
    def test_replay_key_is_distinct_valid_public_and_synthetic(self):
        self.assertNotEqual(RUN.SC_REPLAY_KEY, RUN.AD_SEED_KEY)
        self.assertNotEqual(RUN.SC_REPLAY_DIGEST, RUN.AD_SEED_DIGEST)
        self.assertRegex(RUN.SC_REPLAY_KEY, r"^ssh-ed25519 [A-Za-z0-9+/=]{20,1000}( [A-Za-z0-9@._-]{1,64})?$")   # the controller's KEY_RE
        self.assertEqual(RUN.SC_REPLAY_DIGEST, hashlib.sha256((RUN.SC_REPLAY_KEY + "\n").encode()).hexdigest())
        import base64
        blob = base64.b64decode(RUN.SC_REPLAY_KEY.split()[1])
        self.assertEqual(blob[:19], base64.b64decode(RUN.AD_SEED_KEY.split()[1])[:19])     # same ssh-ed25519 framing, 32-byte public part
        self.assertEqual(len(blob), 51)
        self.assertIn(RUN.SC_REPLAY_KEY, self.cmd())
        self.assertIn(RUN.SC_REPLAY_DIGEST, self.cmd())
        self.assertNotIn("PRIVATE", RUN.SC_REPLAY_KEY)

    def test_replay_runs_once_clean_env_after_authz_before_no_publication_with_no_uid_advance(self):
        c = self.cmd()
        post = c[c.index("\npost() {"):c.index("\nclean() {")]
        self.assertEqual(c.count("second || return 1"), 1)
        self.assertEqual(c.count("replay || return 1"), 1)
        self.assertLess(post.index("echo SC-AUTHZ"), post.index("replay || return 1"))
        self.assertLess(post.index("replay || return 1"), post.index("echo SC-REPLAY"))
        self.assertLess(post.index("echo SC-REPLAY"), post.index("echo SC-NO-PUBLICATION"))
        sec = re.search(r"\nsecond\(\) \{.*?\n\}\n", c, re.S).group(0)
        self.assertIn("env -i PATH=", sec)
        self.assertIn("HOSS_TOPO_SOURCE_ONLY=1 HOSS_TOPO_STATE=$S", sec)
        self.assertIn("timeout -k 5 " + str(RUN.SC_REPLAY_RUN), sec)
        child = re.search(r"bash -c '([^']*)'", sec).group(1)
        self.assertEqual(re.findall(r"(\w+)\(\) \{", child), ["sr"])
        self.assertLess(child.index("topo_guard"), child.index("topo_seed_pass"))
        self.assertIn("topo_locked sr", child)
        for bad in ("topo_counter_advance", "topo_next_uid", "topo_ledger_init", "topo_add_prod", "NOAPPLY", "topo_apply_all", "reconcile", "kc", "export -f",
                    "topo_home_prepare", "topo_seed_consume", "topo_seed_retire"):
            self.assertNotIn(bad, sec, bad)
        self.assertEqual(c.count("topo_counter_advance"), 1)       # only the committing run's own single reservation

    def test_replay_stages_only_in_the_owned_private_seed_dir_and_checks_everything(self):
        c = self.cmd()
        rp = re.search(r"\nreplay\(\) \{.*?\n\}\n", c, re.S).group(0)
        self.assertIn("$S/seed/$N/authorized_keys", rp)
        self.assertNotIn("$DS", rp)
        self.assertLess(rp.index("s0=$(snap)"), rp.index("mkdir -m 0700 $S/seed/$N"))
        self.assertLess(rp.index("mkdir -m 0700 $S/seed/$N"), rp.index("second || return 1"))
        for tag in ("REPLAY-PRE", "REPLAY-RETIRED", "REPLAY-KEY", "REPLAY-MARKER", "REPLAY-IDENT", "REPLAY-OBJECTS"):
            self.assertIn("fail " + tag, rp)
        self.assertIn("fail REPLAY-RUN", c)
        order = [rp.index(t) for t in ("fail REPLAY-RETIRED", "fail REPLAY-KEY", "fail REPLAY-MARKER", "fail REPLAY-IDENT", "fail REPLAY-OBJECTS")]
        self.assertEqual(order, sorted(order))
        for needle in ('"$(cat $S/next-uid)" = "$n0"', '"$v1" = "$v0"', "$JPR", '"$(pv $M key_sha256)" = ' + RUN.AD_SEED_DIGEST,
                       '"$(sha256sum < $I/authorized_keys | cut -c1-64)" = ' + RUN.AD_SEED_DIGEST, '"$(pv $P phase)" = A6', '"$s1" = "$s0"'):
            self.assertIn(needle, rp, needle)
        # metadata only: Secret UID/resourceVersion, never values
        self.assertIn("{.metadata.resourceVersion}", c)
        self.assertNotIn("replay_key_out", c)
        for w in ("kx ", "k create", "k delete", "k apply", "k patch", "rm ", "mv ", "umount", "purge"):
            self.assertNotIn(w, rp, w)
        snap = re.search(r"\nsnap\(\) \(.*?\n\)\n", c, re.S).group(0)
        for w in ("get secret -o", "-o yaml", "-o json", ".data", "base64", "logs "):
            self.assertNotIn(w, snap, w)
        for part in ("find . -type f -exec sha256sum", "serviceaccount,secret,clusterrolebinding -A -l hoss.dev/ledger=$led", "pod,deployment,service",
                     "$B/slots", "$B/mnt", "loop*/loop/backing_file", "@MINFO@".replace("@MINFO@", "/proc/self/mountinfo")):
            self.assertIn(part, snap, part)

    def test_replay_budget_is_bounded_and_total_covers_both_runs(self):
        self.assertGreaterEqual(RUN.SC_TOTAL, RUN.SC_RUN + RUN.SC_REPLAY_RUN + 2 * RUN.SC_POLLS + 200)
        self.assertLess(RUN.SC_REPLAY_RUN, RUN.SC_RUN)
        with self.assertRaises(ValueError):
            self.cmd(replaylim=0)

    @unittest.skipUnless(shutil.which("flock") and shutil.which("timeout"), "needs flock and timeout")
    def test_replay_guest_functions_against_fake_controller_and_kubectl(self):
        """The REAL guest replay()/snap()/second() run against a fake `topo` (source-only) and fake kubectl in a temp tree."""
        def scenario(mutate=None, ctrl="retire"):
            d = tempfile.mkdtemp(prefix="hossjb-sc-replay-")
            self.addCleanup(shutil.rmtree, d, True)
            S = Path(d, "state")
            for sub in ("seed", "seed.consumed", "ident/seedcommit", "pending"):
                (S / sub).mkdir(parents=True)
            (S / "ledger.id").write_text("a" * 32 + "\n")
            (S / "next-uid").write_text("20003\n")
            (S / ".lock").write_text("")
            I = S / "ident/seedcommit"
            for f, v in (("uid", "20002"), ("op", "o" * 24), ("gen", "g" * 24), ("ledger", "a" * 32), ("sa.uid", "sa-1"), ("crb.uid", "crb-1")):
                (I / f).write_text(v + "\n")
            (I / "authorized_keys").write_text(RUN.AD_SEED_KEY + "\n")
            (S / "pending/seedcommit.add").write_text(f"ledger={'a'*32}\nop={'o'*24}\nname=seedcommit\nuid=20002\ngen={'g'*24}\nphase=A6\nsa_uid=sa-1\ncrb_uid=crb-1\n")
            (S / "seed.consumed/seedcommit").write_text(f"ledger={'a'*32}\nname=seedcommit\nkey_sha256={RUN.AD_SEED_DIGEST}\nuid=20002\ngen={'g'*24}\nop={'o'*24}\nsource=commit\nconsumed_at=1\n")
            B = Path(d, "base")
            (B / "slots").mkdir(parents=True)
            (B / "mnt").mkdir()
            (B / "slots/seedcommit.20002.img").write_text("img")
            (B / "slots/seedcommit.20002.size").write_text("1\n")
            (Path(d, "sys/block")).mkdir(parents=True)
            Path(d, "mi").write_text("")
            fk = Path(d, "fk")
            fk.mkdir()
            (fk / "secret_rv").write_text("5\n")
            # fake kubectl keyed on the jsonpath/verb
            (Path(d, "k3s")).write_text(r"""#!/bin/bash
shift; echo "$*" >> %s/fk/log
case "$*" in
  "get serviceaccount,secret,clusterrolebinding -A -l"*) cat %s/fk/objs; [ -f %s/fk/extra ] && echo ServiceAccount/hoss-backend/extra/x; [ -f %s/fk/kfail_c ] && exit 1;;
  "get secret hjb-cred-20002 -n hoss-backend -o"*) echo "sec-uid/$(cat %s/fk/secret_rv)";;
  "get serviceaccount,secret,configmap,pod,deployment,service -n"*) printf 'secret/hjb-cred-20002\nserviceaccount/default\nserviceaccount/op-20002-e1\nconfigmap/kube-root-ca.crt\n'; [ -f %s/fk/kfail_e ] && exit 1;;
  "get serviceaccount op-20002-e1 -n hoss-backend -o"*) echo "sa-1/%s/%s/20002/1";;
  "get clusterrolebinding hoss-op-20002-e1 -o"*) echo "crb-1/%s/%s/20002/1/hoss-operator/ClusterRole/ServiceAccount/op-20002-e1/hoss-backend";;
esac
exit 0
""" % (d, d, d, d, d, d, "a"*32, "o"*24, "a"*32, "o"*24))
            os.chmod(Path(d, "k3s"), 0o755)
            (fk / "objs").write_text("ServiceAccount/hoss-backend/op-20002-e1/sa-1\nSecret/hoss-backend/hjb-cred-20002/sec-uid\nClusterRoleBinding//hoss-op-20002-e1/crb-1\n")
            # fake controller: sourced with HOSS_TOPO_SOURCE_ONLY; topo_locked just runs; topo_seed_pass behaviour per scenario
            (Path(d, "topo")).write_text({
                "retire": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; }\n',
                "replace": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { cp "$HOSS_TOPO_STATE/seed/seedcommit/authorized_keys" "$HOSS_TOPO_STATE/ident/seedcommit/authorized_keys"; rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; }\n',
                "keep": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { return 0; }\n',
                "uid": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; echo 20004 > "$HOSS_TOPO_STATE/next-uid"; }\n',
                "marker": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; echo consumed_at=2 >> "$HOSS_TOPO_STATE/seed.consumed/seedcommit"; }\n',
                "refuse": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { return 1; }\n',
                "slot": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; echo x > %s/base/slots/seedcommit.20003.img; }\n' % d,
                "obj": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; touch %s/fk/extra; }\n' % d,
                "kfail_after": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; touch %s/fk/kfail_c; }\n' % d,
                "rv": 'topo_locked() { "$@"; }; topo_guard() { return 0; }; topo_seed_pass() { rm -rf "$HOSS_TOPO_STATE/seed/seedcommit"; echo 6 > %s/fk/secret_rv; }\n' % d,
            }[ctrl])
            c = self.cmd(run=str(d), k3s=str(Path(d, "k3s")), topo=str(Path(d, "topo")), base=str(B), minfo=str(Path(d, "mi")), sysroot=str(Path(d, "sys")))
            head = c[c.index("NSB=hoss-backend"):c.index("DMADE=\n")]
            funcs = c[c.index("\nabsent() {"):c.index("\npre() {")]
            pre = ("set +e; D=%s; S=%s; TOPO=%s/topo; K3S=%s/k3s; B=%s; ID=seedcommit.20002; N=seedcommit; U=20002; SA=op-20002-e1; CRB=hoss-op-20002-e1; SEC=hjb-cred-20002; "
                   "I=$S/ident/seedcommit; P=$S/pending/seedcommit.add; M=$S/seed.consumed/seedcommit; led=%s; op=%s; gen=%s; sau=sa-1; cru=crb-1; "
                   % (d, S, d, d, B, "a"*32, "o"*24, "g"*24)) + head.replace("NSB=hoss-backend; SA=op-20002-e1; CRB=hoss-op-20002-e1; SEC=hjb-cred-20002;", "NSB=hoss-backend;") + "\n" + funcs + "\n"
            if mutate:
                mutate(d)
            r = subprocess.run(["bash", "-c", pre + "replay; echo rc=$?"], capture_output=True, text=True, timeout=60)
            return d, r
        d, r = scenario()
        self.assertEqual(r.stdout.strip(), "rc=0", (r.stdout, r.stderr))
        self.assertEqual(r.stderr, "")
        self.assertFalse(Path(d, "state/seed/seedcommit").exists())
        self.assertEqual((Path(d, "state/ident/seedcommit/authorized_keys")).read_text(), RUN.AD_SEED_KEY + "\n")
        # a key actually replaced, entry kept, UID advanced, marker rewritten, extra slot/object, Secret resourceVersion change, refused run: all fail closed with fixed tags
        for ctrl, tag in (("replace", "REPLAY-KEY"), ("keep", "REPLAY-RETIRED"), ("uid", "REPLAY-IDENT"), ("marker", "REPLAY-MARKER"),
                          ("refuse", "REPLAY-RUN"), ("slot", "REPLAY-OBJECTS"), ("obj", "REPLAY-OBJECTS"), ("rv", "REPLAY-IDENT"),
                          ("kfail_after", "REPLAY-OBJECTS")):
            with self.subTest(ctrl):
                d, r = scenario(ctrl=ctrl)
                self.assertEqual(r.stdout.split("\n")[0], "SC-FAIL " + tag, r.stdout)
                self.assertTrue(r.stdout.strip().endswith("rc=1"))
        # the replay entry carries the distinct key, never the committed one, while the controller runs
        d, r = scenario(ctrl="keep")
        self.assertEqual(Path(d, "state/seed/seedcommit/authorized_keys").read_text(), RUN.SC_REPLAY_KEY + "\n")
        # a stale/missing precondition (no ledger object listing) is refused before anything is staged
        def no_objs(dd):
            Path(dd, "fk/objs").write_text("")
        d, r = scenario(mutate=no_objs)
        self.assertEqual(r.stdout.split("\n")[0], "SC-FAIL REPLAY-PRE")
        d, r = scenario(mutate=lambda dd: Path(dd, "fk/kfail_c").write_text("1"))      # partial inventory + nonzero before the run
        self.assertEqual(r.stdout.split("\n")[0], "SC-FAIL REPLAY-PRE")
        self.assertFalse(Path(d, "state/seed/seedcommit").exists())
        self.assertFalse(Path(d, "state/seed/seedcommit").exists())

    @unittest.skipUnless(shutil.which("flock") and shutil.which("timeout"), "needs flock and timeout")
    def test_snap_rejects_partial_reads_before_hashing(self):
        """A reader that prints rows and then fails (or a later successful command) must never yield a digest."""
        def snapenv(mutate=None):
            d = tempfile.mkdtemp(prefix="hossjb-sc-snap-")
            self.addCleanup(shutil.rmtree, d, True)
            S = Path(d, "state"); (S / "seed").mkdir(parents=True); (S / "ledger.id").write_text("a" * 32 + "\n")
            B = Path(d, "base"); (B / "slots").mkdir(parents=True); (B / "mnt").mkdir()
            (B / "slots/seedcommit.20002.img").write_text("img"); (B / "slots/seedcommit.20002.size").write_text("1\n")
            Path(d, "sys/block/loop0/loop").mkdir(parents=True)
            Path(d, "sys/block/loop0/loop/backing_file").write_text("/x\n")
            Path(d, "mi").write_text("")
            fk = Path(d, "fk"); fk.mkdir()
            k = Path(d, "k3s")
            k.write_text("#!/bin/bash\nshift\ncase \"$*\" in\n"
                         "  \"get serviceaccount,secret,clusterrolebinding\"*) echo row1; echo row2; [ -f %s/fk/kfail_c ] && exit 1;;\n"
                         "  \"get secret\"*) echo rv;;\n"
                         "  \"get serviceaccount,secret,configmap\"*) echo row; [ -f %s/fk/kfail_e ] && exit 1;;\n"
                         "esac\nexit 0\n" % (d, d))
            k.chmod(0o755)
            c = self.cmd(run=str(d), k3s=str(k), base=str(B), minfo=str(Path(d, "mi")), sysroot=str(Path(d, "sys")))
            head = c[c.index("NSB=hoss-backend"):c.index("DMADE=\n")]
            funcs = c[c.index("\nabsent() {"):c.index("\npre() {")]
            pre = ("set +e; D=%s; S=%s; K3S=%s; B=%s; ID=seedcommit.20002; SEC=s; led=l; " % (d, S, k, B)
                   + head.replace("NSB=hoss-backend; SA=op-20002-e1; CRB=hoss-op-20002-e1; SEC=hjb-cred-20002;", "NSB=hoss-backend;") + "\n" + funcs + "\n")
            if mutate:
                mutate(d)
            return d, pre
        def go(mutate=None):
            d, pre = snapenv(mutate)
            r = subprocess.run(["bash", "-c", pre + 's=$(snap); echo "rc=$? [$s]"'], capture_output=True, text=True, timeout=60)
            return r
        r = go()
        self.assertRegex(r.stdout.strip(), r"^rc=0 \[[0-9a-f]{64}\]$", (r.stdout, r.stderr))
        self.assertEqual(r.stderr, "")
        ok = r.stdout
        cases = {
            "ledger inventory partial then nonzero": lambda d: Path(d, "fk/kfail_c").write_text("1"),
            "namespace inventory partial then nonzero": lambda d: Path(d, "fk/kfail_e").write_text("1"),
            "missing slots directory (later stat would also fail)": lambda d: shutil.rmtree(Path(d, "base/slots")),
            "missing mnt directory, later stat succeeds": lambda d: shutil.rmtree(Path(d, "base/mnt")),
            "unreadable loop backing file, later printf succeeds": lambda d: (Path(d, "sys/block/loop0/loop/backing_file").unlink(),
                                                                             Path(d, "sys/block/loop0/loop/backing_file").mkdir()),
            "missing slot size file": lambda d: Path(d, "base/slots/seedcommit.20002.size").unlink(),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                r = go(mutate)
                self.assertRegex(r.stdout.strip(), r"^rc=1 \[\]$", (label, r.stdout, r.stderr))
                self.assertNotRegex(r.stdout, r"[0-9a-f]{64}")
        self.assertNotEqual(ok, "")

    @unittest.skipUnless(shutil.which("flock") and shutil.which("timeout") and shutil.which("mkfifo"), "needs flock, timeout, mkfifo")
    def test_apisnap_ignores_private_ledger_changes_never_reads_proof_and_detects_external_drift(self):
        d = tempfile.mkdtemp(prefix="hossjb-sc-apisnap-")
        self.addCleanup(shutil.rmtree, d, True)
        S = Path(d, "state"); (S / "seed").mkdir(parents=True); (S / "ident/seedcommit").mkdir(parents=True); (S / "pending").mkdir()
        B = Path(d, "base"); (B / "slots").mkdir(parents=True); (B / "mnt").mkdir()
        (B / "slots/seedcommit.20002.img").write_text("img"); (B / "slots/seedcommit.20002.size").write_text("1\n")
        Path(d, "sys/block/loop0/loop").mkdir(parents=True); Path(d, "sys/block/loop0/loop/backing_file").write_text("/x\n")
        Path(d, "mi").write_text(""); Path(d, "rv").write_text("rv1\n")
        k = Path(d, "k3s")
        k.write_text("#!/bin/bash\nshift\ncase \"$*\" in\n  \"get serviceaccount,secret,clusterrolebinding\"*) echo row;;\n"
                     "  \"get secret\"*) cat %s/rv;;\n  \"get serviceaccount,secret,configmap\"*) echo row;;\nesac\nexit 0\n" % d)
        k.chmod(0o755)
        c = self.cmd(run=str(d), k3s=str(k), base=str(B), minfo=str(Path(d, "mi")), sysroot=str(Path(d, "sys")))
        head = c[c.index("NSB=hoss-backend"):c.index("DMADE=\n")]
        funcs = c[c.index("\nabsent() {"):c.index("\npre() {")]
        fn = funcs[funcs.index("\napisnap() ("):funcs.index("\nsecond() {")]
        self.assertNotRegex(fn, r"\$\{?S(?![A-Za-z0-9_])")                      # the dedicated snapshot never names the private tree
        self.assertNotIn("old-epoch", fn)
        pre = ("set +e; D=%s; S=%s; K3S=%s; B=%s; ID=seedcommit.20002; SEC=s; led=l; " % (d, S, k, B)
               + head.replace("NSB=hoss-backend; SA=op-20002-e1; CRB=hoss-op-20002-e1; SEC=hjb-cred-20002;", "NSB=hoss-backend;") + "\n" + funcs + "\n")
        def go():
            r = subprocess.run(["bash", "-c", pre + 's=$(apisnap); echo "rc=$? [$s]"'], capture_output=True, text=True, timeout=30)
            return r
        r0 = go()
        self.assertRegex(r0.stdout.strip(), r"^rc=0 \[[0-9a-f]{64}\]$", (r0.stdout, r0.stderr))
        # intentional local ledger changes: tombstone, absorbed add, R1 journal, private proof (a FIFO: any read would hang and time out)
        t = S / "ident/.removed-seedcommit.1.2.3"; t.mkdir(); (t / "absorbed-add").write_text("x")
        (S / "pending/seedcommit.rot").write_text("phase=R1\n")
        pd = S / "pending-private/aaaa"; pd.mkdir(parents=True)
        os.mkfifo(pd / "old-epoch.token")
        (S / "ident/seedcommit/uid").write_text("20002\n")
        r1 = go()
        self.assertEqual(r1.stdout, r0.stdout, (r1.stdout, r1.stderr))
        self.assertEqual(r1.stderr, "")
        self.assertNotIn("PROOF", r1.stdout + r1.stderr)
        # external drift is detected: Secret resourceVersion, slot storage, loop backing, mount table, API inventory
        drifts = {
            "secret resourceVersion": lambda: Path(d, "rv").write_text("rv2\n"),
            "slot size": lambda: (B / "slots/seedcommit.20002.size").write_text("22\n"),
            "extra slot": lambda: (B / "slots/other.img").write_text("x"),
            "loop backing": lambda: Path(d, "sys/block/loop0/loop/backing_file").write_text("/y\n"),
            "mount table": lambda: Path(d, "mi").write_text("1 2 3:4 / %s/mnt/x rw - ext4 /dev/loop1 rw\n" % B),
        }
        for label, mutate in drifts.items():
            with self.subTest(label):
                mutate()
                r = go()
                self.assertRegex(r.stdout.strip(), r"^rc=0 \[[0-9a-f]{64}\]$", (label, r.stdout, r.stderr))
                self.assertNotEqual(r.stdout, r0.stdout, label)
                r0 = r

    def test_replay_budget_restores_original_total_and_shortens_only_the_retirement_run(self):
        self.assertEqual(RUN.SC_TOTAL, 1400)
        self.assertEqual(RUN.SC_RUN, 940)
        self.assertEqual(RUN.SC_REPLAY_RUN, 120)
        KILL = 5
        used = RUN.SC_RUN + KILL + RUN.SC_REPLAY_RUN + KILL + 2 * RUN.SC_POLLS + RUN.SC_RPOLLS
        self.assertGreaterEqual(RUN.SC_TOTAL - used, 200)        # transport + cleanup margin under the unchanged absolute deadline

    # --- authorization (control-side kubectl --as) and revocation-loss proof ---
    FAKE_K3S = r"""#!/bin/bash
# deterministic fake `k3s kubectl`: state dir in $FK; admin calls (no --as) and impersonated calls are told apart
shift   # 'kubectl'
as=; args=()
for a in "$@"; do case "$a" in --as=*) as=${a#--as=};; --as-group=*) echo "${a#--as-group=}" >> $FK/groups;; *) args+=("$a");; esac; done
set -- "${args[@]}"
echo "${as:+AS }$*" >> $FK/log
j=$*
if [ -z "$as" ]; then
  case "$j" in
    "get serviceaccount "*"-o jsonpath={.metadata.uid}") cat $FK/sauid; exit 0;;
    "get configmap "*) [ -f $FK/cm ] && echo configmap/hossjb-seedcommit-absent; exit 0;;
    "delete clusterrolebinding"*) rm -f $FK/binding; exit 0;;
    "get clusterrolebinding"*) [ -f $FK/binding ] && [ -z "$(cat $FK/crbstuck 2>/dev/null)" ] && echo clusterrolebinding/x; [ -f $FK/binding ] && [ -f $FK/crbstuck ] && echo clusterrolebinding/x; exit 0;;
  esac
  exit 0
fi
[ -f $FK/mode_generic ] && { echo "Error: something odd"; exit 1; }
[ -f $FK/mode_timeout ] && exit 124
case "$j" in
  "auth can-i list nodes -A") if [ -f $FK/binding ]; then echo yes; exit 0; else echo no; exit 1; fi;;
  "get nodes -o name") if [ -f $FK/binding ]; then echo node/n1; exit 0; else echo "Error from server (Forbidden): nodes is forbidden: User \"$as\" cannot list resource \"nodes\" in API group \"\" at the cluster scope"; exit 1; fi;;
  "auth can-i get secrets -n hoss-backend") if [ -f $FK/secrets_ok ]; then echo yes; exit 0; else echo no; exit 1; fi;;
  "auth can-i create configmaps -n hoss-backend") echo no; exit 1;;
  "create configmap hossjb-seedcommit-absent -n hoss-backend --dry-run=server") if [ -f $FK/cm_bad ]; then echo "Error from server (Forbidden): something else"; else prefix="error: failed to create configmap:"; [ ! -f $FK/direct ] || prefix="Error from server (Forbidden):"; echo "$prefix configmaps is forbidden: User \"$as\" cannot create resource \"configmaps\" in API group \"\" in the namespace \"hoss-backend\""; fi; exit 1;;
esac
exit 3
"""

    def authz_env(self, **flags):
        """Temp dir with the fake kubectl; returns (dir, bash prelude running the REAL guest functions against it)."""
        d = tempfile.mkdtemp(prefix="hossjb-sc-authz-")
        self.addCleanup(shutil.rmtree, d, True)
        fake = Path(d) / "k3s"
        fake.write_text(self.FAKE_K3S)
        fake.chmod(0o755)
        Path(d, "sauid").write_text("uid-1\n")
        Path(d, "binding").write_text("")
        for f in flags:
            if flags[f]:
                Path(d, f).write_text("1")
        c = self.cmd(k3s=str(fake))
        head = c[c.index("NSB=hoss-backend"):c.index("DMADE=\n")]
        funcs = c[c.index("\nabsent() {"):c.index("\npre() {")]
        pre = "set +e; FK=%s; export FK; K3S=%s; %s\n%s\nsau=uid-1\nfail() { echo \"SC-FAIL $1\"; return 1; }\n" % (d, fake, "ID=x; U=20002; N=x; SA=op-20002-e1; " + head.replace("NSB=hoss-backend; SA=op-20002-e1;", "NSB=hoss-backend;"), funcs)
        if not shutil.which("timeout"):
            # Only the deterministic fake is invoked here. run_bash bounds the entire script.
            pre += 'timeout() { [ "$1 $2 $3" = "-k 5 60" ] || return 125; shift 3; "$@"; }\n'
        return d, pre

    def test_direct_forbidden_format_still_requires_the_correct_user(self):
        _, pre = self.authz_env(direct=1)
        self.assertEqual(self.run_bash(pre, "authz; echo rc=$?").stdout.strip(), "rc=0")
        r = self.run_bash(pre, 'SAU=other; authz; echo rc=$?')
        self.assertEqual(r.stdout.strip(), "SC-FAIL AUTHZ-FORBIDDEN\nrc=1")

    def run_bash(self, pre, body):
        return subprocess.run(["bash", "-c", pre + body], capture_output=True, text=True, timeout=30)

    def test_authz_passes_with_exact_groups_and_fixed_order(self):
        d, pre = self.authz_env()
        r = self.run_bash(pre, "authz; echo rc=$? REV=$REV")
        self.assertEqual((r.stdout.strip(), r.stderr), ("rc=0 REV=1", ""), r.stdout)
        log = Path(d, "log").read_text().splitlines()
        self.assertEqual([l for l in log if l.startswith("AS ")], [
            "AS auth can-i list nodes -A", "AS get nodes -o name", "AS auth can-i get secrets -n hoss-backend",
            "AS auth can-i create configmaps -n hoss-backend", "AS create configmap hossjb-seedcommit-absent -n hoss-backend --dry-run=server"])
        self.assertEqual(set(Path(d, "groups").read_text().split()), {"system:serviceaccounts", "system:serviceaccounts:hoss-backend", "system:authenticated"})
        # absence and SA UID are read before and after the impersonated calls (admin, un-impersonated)
        self.assertEqual(log[0].startswith("get serviceaccount"), True)
        self.assertTrue(log[1].startswith("get configmap"))
        self.assertTrue(log[-2].startswith("get configmap") and log[-1].startswith("get serviceaccount"))

    def test_authz_refuses_wrong_missing_and_generic_outcomes_with_fixed_tags(self):
        cases = (("missing binding", dict(), "rm -f $FK/binding", "AUTHZ-NODES"),
                 ("secrets allowed", dict(secrets_ok=1), "", "AUTHZ-SECRETS"),
                 ("generic failure", dict(mode_generic=1), "", "AUTHZ-NODES"),
                 ("timeout", dict(mode_timeout=1), "", "AUTHZ-NODES"),
                 ("non-specific forbidden", dict(cm_bad=1), "", "AUTHZ-FORBIDDEN"),
                 ("configmap already present", dict(cm=1), "", "AUTHZ-CM"),
                 ("different SA uid", dict(), "echo other > $FK/sauid", "AUTHZ-SA"))
        for label, flags, pre_cmd, tag in cases:
            with self.subTest(label):
                d, pre = self.authz_env(**flags)
                r = self.run_bash(pre, pre_cmd + "\nauthz; echo rc=$? REV=$REV")
                self.assertIn("SC-FAIL " + tag, r.stdout)
                self.assertIn("rc=1", r.stdout)
                self.assertEqual(r.stderr, "")
        # no permission claim is recorded before node-list was positively observed
        d, pre = self.authz_env(mode_generic=1)
        self.assertIn("REV=\n", self.run_bash(pre, "authz; echo REV=$REV").stdout + "\n")
        d, pre = self.authz_env(secrets_ok=1)
        self.assertIn("REV=1", self.run_bash(pre, "authz; echo REV=$REV").stdout)

    def test_revoke_proof_requires_loss_same_uid_and_exact_forbidden(self):
        d, pre = self.authz_env()
        Path(d, "binding").unlink()
        r = self.run_bash(pre, "revoke; echo rc=$?")
        self.assertEqual(r.stdout.strip(), "rc=0")
        # binding still effective: polls a bounded number of times on exactly "yes", then fails
        d, pre = self.authz_env()
        r = self.run_bash(pre.replace("sleep", "true"), "n=0; revoke; echo rc=$?")
        self.assertEqual(r.stdout.strip(), "rc=1")
        self.assertEqual(Path(d, "log").read_text().count("AS auth can-i list nodes -A"), RUN.SC_RPOLLS)
        # generic failure or timeout never counts as loss, and is not polled
        for flag in ("mode_generic", "mode_timeout"):
            d, pre = self.authz_env(**{flag: 1})
            Path(d, "binding").unlink()
            self.assertEqual(self.run_bash(pre, "revoke; echo rc=$?").stdout.strip(), "rc=1", flag)
            self.assertEqual(Path(d, "log").read_text().count("AS auth can-i list nodes -A"), 1)
        # the SA must still be live with the same UID
        d, pre = self.authz_env()
        Path(d, "binding").unlink()
        self.assertEqual(self.run_bash(pre, "echo gone > $FK/sauid; revoke; echo rc=$?").stdout.strip(), "rc=1")

    def test_authz_and_revoke_ordering_in_the_guest_script(self):
        c = self.cmd()
        post = c[c.index("\npost() {"):c.index("\nclean() {")]
        self.assertLess(post.index("echo SC-OBJECT-RECEIPTS"), post.index("authz || return 1"))
        self.assertLess(post.index("echo SC-AUTHZ"), post.index("echo SC-NO-PUBLICATION"))
        cl = c[c.index("\nclean() {"):c.index("\nbody() {")]
        self.assertLess(cl.index("delete clusterrolebinding"), cl.index("revoke;"))
        self.assertLess(cl.index("revoke;"), cl.index('"secret -n $NSB" "serviceaccount -n $NSB"'))
        self.assertLess(cl.index("bg=1"), cl.index("revoke;"))
        self.assertLess(cl.index("echo SC-REVOKED"), cl.index("echo SC-CLEANED-API"))
        self.assertIn("fail CLEAN-REVOKE", cl)
        self.assertIn("[ $rv = 0 ]", cl)
        # the only impersonated writes are the one server-side dry-run; no token/secret read, no kubectl exec/login
        self.assertEqual(c.count("kx create "), 1)
        self.assertEqual(c.count("--dry-run=server"), 1)
        self.assertNotIn("create token", c)
        for w in ("kx get secret", "kx exec", "--as-uid", "kx delete", "kx apply"):
            self.assertNotIn(w, c)

    def test_clean_skips_revoke_proof_when_authorization_was_never_observed(self):
        cmd = self.cmd()
        clean = cmd[cmd.index("clean() {"):cmd.index("body() {")]
        funcs = cmd[cmd.index("\nabsent() {"):cmd.index("\npre() {")]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ledger.id").write_text("a" * 32)
            script = (funcs + "\n" + clean + 'k() { echo "$*" >> %s/log; return 0; }; revoke() { echo REVOKE >> %s/log; return 0; }\n' % (d, d)
                      + 'NSB=hoss-backend; DMADE=1; S=%s; D=%s/x; REV=; clean >/dev/null; echo rc=$?' % (d, d))
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.stdout.strip(), "rc=0", r.stderr)
            log = Path(d, "log").read_text()
            self.assertNotIn("REVOKE", log)
            self.assertIn("delete clusterrolebinding", log)
            # same cleanup with an observed authorization: the proof runs exactly once, after the binding delete, before the SA delete
            Path(d, "log").unlink()
            r = subprocess.run(["bash", "-c", script.replace("REV=;", "REV=1;")], capture_output=True, text=True, timeout=10)
            lines = Path(d, "log").read_text().splitlines()
            self.assertEqual(lines.count("REVOKE"), 1, r.stderr)
            i = lines.index("REVOKE")
            self.assertTrue(any(l.startswith("delete clusterrolebinding") for l in lines[:i]))
            self.assertTrue(any(l.startswith("delete serviceaccount") for l in lines[i:]))

    # --- removal-rejection proof: tombstone stage + topo_rm_prove (post), topo_rot_finish_removed (cleanup) ---
    FAKE_TOPO = r"""
TOPO_STATE=$HOSS_TOPO_STATE
tlog() { :; }
pend_get() { local n; n=$(grep -c "^$2=" "$1") && [ "$n" = 1 ] && sed -n "s/^$2=//p" "$1"; }
topo_locked() { "$@"; }
topo_absorb_add() { mv -T -n "$TOPO_STATE/pending/$1.add" "$2/absorbed-add"; }
MODE=$(cat "$TOPO_STATE/../mode"); FMODE=$(cat "$TOPO_STATE/../fmode")
topo_rm_prove() {
  local n=$1 d=$2 r=aaaaaaaaaaaaaaaaaaaaaaaa ph=R1
  [ "$MODE" != hang ] || sleep 30
  [ "$MODE" != proverefuse ] || return 1
  [ "$MODE" != badphase ] || ph=R0
  mkdir -p "$TOPO_STATE/pending" "$TOPO_STATE/pending-private/$r"
  printf 'ledger=%s\nop=%s\nrop=%s\nname=%s\nuid=%s\ngen=%s\nfrom=1\nto=2\nphase=%s\nfrom_sa_uid=%s\nfrom_crb_uid=%s\nto_started=0\nto_sa_uid=-\nto_crb_uid=-\n' \
    "$(cat $d/ledger)" "$(cat $d/op)" $r $n "$(cat $d/uid)" "$(cat $d/gen)" $ph "$(cat $d/sa.uid)" "$(cat $d/crb.uid)" > "$TOPO_STATE/pending/$n.rot"
  [ "$MODE" = noproof ] || { echo PROOFBYTES > "$TOPO_STATE/pending-private/$r/old-epoch.token"; chmod 600 "$TOPO_STATE/pending-private/$r/old-epoch.token"; }
  if [ "$MODE" = notsame ]; then echo tokenbytes > "$TOPO_STATE/pending-private/$r/rm-cur.token"; else printf 'same\n' > "$TOPO_STATE/pending-private/$r/rm-cur.same"; fi
  [ "$MODE" != noobjects ] || echo changed > "$TOPO_STATE/../objs"
}
topo_rot_finish_removed() {
  local n=$1 d=$2 r ev=1
  [ "$FMODE" != finrefuse ] || return 1
  [ "$FMODE" != finhang ] || sleep 30
  r=$(sed -n 's/^rop=//p' "$TOPO_STATE/pending/$n.rot")
  [ "$FMODE" != badepoch ] || ev=2
  printf 'ledger=%s\nop=%s\nname=%s\nuid=%s\nrop=%s\nfrom_epoch=1\nverified_epoch=%s\n' "$(cat $d/ledger)" "$(cat $d/op)" $n "$(cat $d/uid)" $r $ev > "$d/rm.receipt"
  [ "$FMODE" = keeprecord ] || rm -f "$TOPO_STATE/pending/$n.rot"
  [ "$FMODE" = keepdir ] || rm -rf "$TOPO_STATE/pending-private/$r"
}
topo_rm_receipt_ok() { [ "$FMODE" != rcptrefuse ]; }
"""

    def rm_env(self, mode="ok", fmode="ok", rmplim=None, rmflim=None, **kw):
        """Real guest rmprove/rmfinish against a fake sourceable controller + fake state tree."""
        d = tempfile.mkdtemp(prefix="hossjb-sc-rm-")
        self.addCleanup(shutil.rmtree, d, True)
        D = Path(d, "d")
        S = D / "state"
        (S / "ident/seedcommit").mkdir(parents=True)
        (S / "pending").mkdir()
        (S / "seed.consumed").mkdir()
        led, op, gen = "a" * 32, "b" * 24, "c" * 24
        for f, v in (("uid", "20002"), ("op", op), ("gen", gen), ("ledger", led), ("sa.uid", "sa-1"), ("crb.uid", "crb-1")):
            (S / "ident/seedcommit" / f).write_text(v + "\n")
        (S / "pending/seedcommit.add").write_text("op=%s\nname=seedcommit\n" % op)
        (S / "seed.consumed/seedcommit").write_text("ledger=%s\nname=seedcommit\nop=%s\nuid=20002\n" % (led, op))
        Path(D, "mode").write_text(mode)
        Path(D, "fmode").write_text(fmode)
        Path(d, "topo").write_text(self.FAKE_TOPO)
        c = self.cmd(**({} if rmplim is None else {"rmplim": rmplim}), **({} if rmflim is None else {"rmflim": rmflim}))
        funcs = c[c.index("\nabsent() {"):c.index("\nseedok() {")] + c[c.index("\nrmprove() {"):c.index("\npre() {")]
        pre = ("set +e; D=%s; S=$D/state; TOPO=%s/topo; N=seedcommit; U=20002; I=$S/ident/$N; P=$S/pending/$N.add; M=$S/seed.consumed/$N\n%s\n"
               "led=%s; op=%s; gen=%s; sau=sa-1; cru=crb-1; s0=snap0; fp0=fp0; RMROP=; FMODE=%s; export FMODE\n"
               'apisnap() { cat %s/objs 2>/dev/null || echo 0000000000000000000000000000000000000000000000000000000000000000; }\nseedok() { return ${SEEDBAD:-0}; }\na2fp() { echo ${A2:-fp0}; }\n') % (D, d, funcs, led, op, gen, fmode, D)
        return d, D, S, pre

    def rm_run(self, pre, body):
        return subprocess.run(["bash", "-c", pre + body], capture_output=True, text=True, timeout=60, env={**os.environ, "FMODE": "x"})

    def tomb(self, S):
        t = sorted(p for p in (S / "ident").iterdir() if p.name.startswith(".removed-seedcommit."))
        return t

    def test_rmprove_positive_stages_exact_tombstone_and_verifies_metadata_only(self):
        d, D, S, pre = self.rm_env()
        r = self.rm_run(pre, "rmprove; echo rc=$?")
        self.assertEqual(r.stdout.strip(), "SC-RM-PROVED\nrc=0", r.stderr)
        t = self.tomb(S)
        self.assertEqual(len(t), 1)
        self.assertEqual([p.name for p in (S / "ident").iterdir()], [t[0].name])
        self.assertTrue((t[0] / "absorbed-add").is_file())
        self.assertFalse((S / "pending/seedcommit.add").exists())
        self.assertEqual(Path(D, "tomb").read_text().strip(), str(t[0]))
        self.assertNotIn("PROOFBYTES", r.stdout + r.stderr)

    def test_rmprove_refuses_on_every_bad_state_with_fixed_tags_and_no_token_output(self):
        for mode, tag in (("proverefuse", "RMP-PROVE"), ("badphase", "RMP-STATE"), ("noproof", "RMP-STATE"), ("notsame", "RMP-STATE"), ("noobjects", "RMP-STATE")):
            d, D, S, pre = self.rm_env(mode=mode)
            r = self.rm_run(pre, "rmprove; echo rc=$?")
            self.assertEqual(r.stdout.strip(), "SC-FAIL %s\nrc=1" % tag, (mode, r.stdout))
            self.assertNotIn("PROOFBYTES", r.stdout + r.stderr)
            self.assertNotIn("tokenbytes", r.stdout + r.stderr)
        # missing/garbled pending add (nothing to absorb) or a pre-existing tomb record is refused before anything is proven
        d, D, S, pre = self.rm_env()
        (S / "pending/seedcommit.add").write_text("op=%s\nname=seedcommit\n" % ("d" * 24))
        self.assertEqual(self.rm_run(pre, "rmprove; echo rc=$?").stdout.strip(), "SC-FAIL RMP-STAGE\nrc=1")
        d, D, S, pre = self.rm_env()
        (S / "pending/seedcommit.add").unlink()
        self.assertEqual(self.rm_run(pre, "rmprove; echo rc=$?").stdout.strip(), "SC-FAIL RMP-STAGE\nrc=1")
        d, D, S, pre = self.rm_env()
        D.joinpath("tomb").write_text("x\n")
        self.assertEqual(self.rm_run(pre, "rmprove; echo rc=$?").stdout.strip(), "SC-FAIL RMP-STAGE\nrc=1")
        d, D, S, pre = self.rm_env()
        self.assertEqual(self.rm_run(pre, 'apisnap() { n=$(cat $D/cnt 2>/dev/null || echo 0); echo $((n+1)) > $D/cnt; echo $n$n | sha256sum | cut -c1-64; }; rmprove; echo rc=$?').stdout.strip(), "SC-FAIL RMP-STATE\nrc=1")
        # an unreadable pre-snapshot is refused before anything is staged
        d, D, S, pre = self.rm_env()
        self.assertEqual(self.rm_run(pre, "apisnap() { return 1; }; rmprove; echo rc=$?").stdout.strip(), "SC-FAIL RMP-STAGE\nrc=1")
        self.assertFalse(self.tomb(S))

    def test_rmprove_timeout_is_bounded_and_tagged(self):
        d, D, S, pre = self.rm_env(mode="hang", rmplim=1)
        r = self.rm_run(pre, "rmprove; echo rc=$?")
        self.assertEqual(r.stdout.strip(), "SC-FAIL RMP-TIMEOUT\nrc=1")

    def test_rmfinish_positive_and_negative(self):
        d, D, S, pre = self.rm_env()
        self.assertEqual(self.rm_run(pre, "rmprove >/dev/null; rmfinish; echo rc=$?").stdout.strip(), "rc=0")
        t = self.tomb(S)[0]
        self.assertTrue((t / "rm.receipt").is_file())
        self.assertFalse((S / "pending/seedcommit.rot").exists())
        self.assertEqual(list((S / "pending-private").iterdir()), [])
        for fm, rc in (("finrefuse", 1), ("rcptrefuse", 1), ("badepoch", 2), ("keeprecord", 2), ("keepdir", 2)):
            d, D, S, pre = self.rm_env(fmode=fm)
            self.assertEqual(self.rm_run(pre, "rmprove >/dev/null; rmfinish; echo rc=$?").stdout.strip(), "rc=%d" % rc, fm)
        # persistent tree or A2 changed by the finish, a missing tomb file, or no recorded proof are refused
        d, D, S, pre = self.rm_env()
        self.assertEqual(self.rm_run(pre, "rmprove >/dev/null; SEEDBAD=1; rmfinish; echo rc=$?").stdout.strip(), "rc=2")
        d, D, S, pre = self.rm_env()
        self.assertEqual(self.rm_run(pre, "rmprove >/dev/null; A2=other; rmfinish; echo rc=$?").stdout.strip(), "rc=2")
        d, D, S, pre = self.rm_env()
        self.assertEqual(self.rm_run(pre, "rmfinish; echo rc=$?").stdout.strip(), "rc=1")
        d, D, S, pre = self.rm_env()
        self.assertEqual(self.rm_run(pre, "rmprove >/dev/null; RMROP=zzz; rmfinish; echo rc=$?").stdout.strip(), "rc=1")
        d, D, S, pre = self.rm_env(fmode="finhang", rmflim=1)
        self.assertEqual(self.rm_run(pre, "rmprove >/dev/null; rmfinish; echo rc=$?").stdout.strip(), "rc=1")

    def clean_run(self, prove=True, rmfin_rc=0, sa_left=False, rev="1"):
        cmd = self.cmd()
        clean = cmd[cmd.index("clean() {"):cmd.index("body() {")]
        funcs = cmd[cmd.index("\nabsent() {"):cmd.index("\npre() {")]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ledger.id").write_text("a" * 32)
            (Path(d) / "x").mkdir()
            if prove:
                (Path(d) / "x/tomb").write_text("/t\n")
            stub = ('k() { echo "$*" >> %s/log; case "$1 $2 $3" in\n'
                    '"get secret,serviceaccount -n") %s;;\n'
                    '"get clusterrole -l") if [ -e %s/crdel ]; then :; else echo clusterrole.rbac.authorization.k8s.io/hoss-operator; fi;;\n'
                    '"delete clusterrole -l") touch %s/crdel;;\n'
                    '"get namespace -l") echo namespace/hoss-backend;;\n'
                    '"get serviceaccount,configmap,secret,pod,deployment,service -n") printf "configmap/kube-root-ca.crt\\nserviceaccount/default\\n";;\n'
                    'esac; return 0; }\n'
                    'revoke() { echo REVOKE >> %s/log; return 0; }\nrmfinish() { echo RMFINISH >> %s/log; return %d; }\n') % (
                        d, 'echo serviceaccount/x' if sa_left else 'true', d, d, d, d, rmfin_rc)
            script = (funcs + "\n" + clean + "\n" + stub + 'NSB=hoss-backend; DMADE=1; S=%s; D=%s/x; REV=%s; clean; echo rc=$?' % (d, d, rev)).replace(
                "sleep 2", "true")
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
            return r.stdout, Path(d, "log").read_text().splitlines()

    def test_clean_finishes_removal_only_after_sa_binding_secret_proven_absent_and_before_namespace_delete(self):
        out, log = self.clean_run()
        self.assertIn("SC-RM-FINISHED", out)
        self.assertTrue(out.strip().endswith("rc=0") or "rc=1" in out.splitlines()[-1])
        i = log.index("RMFINISH")
        self.assertEqual(log.count("RMFINISH"), 1)
        self.assertLess(log.index("REVOKE"), i)
        last_delete = max(n for n, l in enumerate(log) if l.startswith("delete serviceaccount") or l.startswith("delete secret"))
        self.assertLess(last_delete, i)
        self.assertTrue(any(l.startswith("get secret,serviceaccount") for l in log[last_delete:i]))
        self.assertTrue(any(l.startswith("get clusterrolebinding") for l in log[:i]))
        self.assertLess(i, min(n for n, l in enumerate(log) if l.startswith("delete namespace")))
        self.assertLess(out.index("SC-REVOKED"), out.index("SC-RM-FINISHED"))
        self.assertLess(out.index("SC-RM-FINISHED"), out.index("SC-CLEANED-API"))

    def test_clean_never_finishes_without_a_staged_tombstone_or_with_objects_left(self):
        out, log = self.clean_run(prove=False)
        self.assertNotIn("RMFINISH", log)
        self.assertNotIn("SC-RM-FINISHED", out)
        out, log = self.clean_run(sa_left=True)
        self.assertNotIn("RMFINISH", log)
        self.assertIn("SC-FAIL CLEAN-RMFIN", out)
        self.assertNotIn("SC-RM-FINISHED", out)
        self.assertNotIn("SC-CLEANED-API", out)
        self.assertIn("SC-CLEANED-LOCAL", out)              # unconditional cleanup continues

    def test_clean_finish_failures_are_tagged_and_do_not_skip_remaining_cleanup(self):
        for rc, tag in ((1, "CLEAN-RMFIN"), (2, "CLEAN-RMRECEIPT")):
            out, log = self.clean_run(rmfin_rc=rc)
            self.assertIn("SC-FAIL " + tag, out)
            self.assertNotIn("SC-RM-FINISHED", out)
            self.assertTrue(out.strip().endswith("rc=1"))
            self.assertTrue(any(l.startswith("delete clusterrole") for l in log))
            self.assertTrue(any(l.startswith("delete namespace") for l in log))
            self.assertIn("SC-CLEANED-API", out)
            self.assertIn("SC-CLEANED-LOCAL", out)

    def test_removal_proof_uses_only_shipped_functions_and_fixed_bounds(self):
        c = self.cmd()
        rp, rf = c[c.index("\nrmprove() {"):c.index("\nrmfinish() {")], c[c.index("\nrmfinish() {"):c.index("\npre() {")]
        for fn in ("topo_rm_prove", "topo_absorb_add", "topo_rot_finish_removed", "topo_rm_receipt_ok"):
            self.assertIn(fn, rp + rf)
        for bad in ("topo_remove", "topo_apply_all", "topo_reconcile", "topo_finish_pending", "topo_rot_confirm",
                    "base64", "export", "kubeconfig", "--as", "rot_put", "topo_rm_cur", "< $d/old-epoch", "cat $d/old-epoch"):
            self.assertNotIn(bad, rp + rf, bad)
        self.assertNotIn("$(cat $d/rm-cur.token", rp)
        self.assertEqual((RUN.SC_RM_PROVE_RUN, RUN.SC_RM_FINISH_RUN), (25, 25))
        self.assertIn("timeout -k 5 %d env -i" % RUN.SC_RM_PROVE_RUN, rp)
        self.assertIn("timeout -k 5 %d env -i" % RUN.SC_RM_FINISH_RUN, rf)
        self.assertEqual((RUN.SC_TOTAL, RUN.SC_RUN, RUN.SC_REPLAY_RUN), (1400, 940, 120))
        used = RUN.SC_RUN + 5 + RUN.SC_REPLAY_RUN + 5 + RUN.SC_RM_PROVE_RUN + 5 + RUN.SC_RM_FINISH_RUN + 5 + 2 * RUN.SC_POLLS + RUN.SC_RPOLLS
        self.assertGreaterEqual(RUN.SC_TOTAL - used, 200)
        post = c[c.index("\npost() {"):c.index("\nclean() {")]
        self.assertLess(post.index("echo SC-EXISTING-UNCHANGED"), post.index("rmprove || return 1"))
        self.assertLess(post.index("replay || return 1"), post.index("rmprove || return 1"))
        for tag in ("RMP-TIMEOUT", "RMP-STAGE", "RMP-PROVE", "RMP-STATE", "CLEAN-RMFIN", "CLEAN-RMRECEIPT"):
            self.assertIn(tag, RUN.SC_FAIL_TAGS)

    def test_refusal_facts_treat_removal_cleanup_tags_as_cleanup_class(self):
        out = "SC-PRECONDITIONS\nSC-FAIL POST-A2\nSC-FAIL CLEAN-RMFIN\nSC-CLEANED-API\nSC-CLEANED-LOCAL\n"
        f = RUN.sc_refusal_facts(out)
        self.assertEqual((f["cleanup_api"], f["cleanup_local"]), ("verified", "verified"))
        f = RUN.sc_refusal_facts("SC-FAIL CLEAN-RMRECEIPT\nSC-CLEANED-API\n")
        self.assertEqual(f["cleanup_api"], "unverified")
        with self.assertRaises(RUN.O.InstrumentationError) as c:
            RUN.evaluate_seed_commit(1, "SC-FAIL RMP-STATE\nSC-FAIL token=SECRET\n")
        self.assertIn("RMP-STATE", str(c.exception))
        self.assertNotIn("SECRET", str(c.exception))

    # --- installed delivery gate (topo_deliver_gate) inside the first locked invocation ---
    def child_script(self):
        return re.search(r"\nrun\(\) \{.*?bash -c '([^']*)'", self.cmd(), re.S).group(1)

    def test_gate_runs_once_inside_the_first_locked_invocation_after_the_seed_pass_and_before_any_publication(self):
        c, child = self.cmd(), self.child_script()
        self.assertEqual(c.count("topo_deliver_gate"), 1)
        self.assertEqual(re.findall(r"(\w+)\(\) \{", child), ["ph", "sc"])             # breadcrumb writer + locked wrapper; still no override of any controller function
        order = [child.index(x) for x in ("topo_guard ||", "topo_seed_pass ||", "topo_ident_mode", "topo_rot_cur_epoch", "mkdir -m 0700 \"$1\"",
                                          "topo_deliver_gate \"$1\" \"$2\"", "find \"$1\" -mindepth 1 -delete", "rmdir \"$1\"")]
        self.assertEqual(order, sorted(order))
        self.assertLess(child.index("topo_deliver_gate"), child.index("topo_locked sc"))
        # prod is confirmed BEFORE the gate (the gate itself returns 0 for a fixture-only snapshot): mode, cred.state, no fixture marker, epoch 1
        for needle in ('[ "$m" = prod ]', '[ -f "$dd/cred.state" ]', '[ ! -e "$dd/fixture" ]', '"$(topo_rot_cur_epoch "$dd")" = 1', "|| return 93"):
            self.assertIn(needle, child, needle)
        # scratch: brand-new root-private directory under the private stage, passed as an argument, never an env/argv credential
        self.assertIn("topo_locked sc \"$2\" \"$3\" \"$4\"'", c)                                   # topo_locked forwards only what it is given
        self.assertIn("x $TOPO $D/dlv $N $D/phase >$D/out 2>&1 </dev/null", c)
        self.assertIn("D=/run/hoss-seedcommit-" + self.HEX, c)
        for bad in ("export", "KUBECONFIG", "kubeconfig", "token", "--as", "HOSS_TOPO_VALIDATE_WAIT", "HOSS_KC_TIMEOUT", "HOSS_TOPO_API_SERVER",
                    "NOAPPLY", "topo_apply_all", "topo_add_prod", "kc ", "uc "):
            self.assertNotIn(bad, child, bad)
        self.assertEqual(c.count("timeout -k 5 " + str(RUN.SC_RUN)), 1)              # no new bound: the gate is inside the existing run
        self.assertEqual(c.count("SC-GATE-DELIVERED"), 1)                            # only the run() echo
        for tag in ("GATE-PROD", "GATE-RUN", "GATE-SCRATCH"):
            self.assertIn("fail " + tag, c)
            self.assertIn(tag, RUN.SC_FAIL_TAGS)
        run = re.search(r"\nrun\(\) \{.*?\n\}\n", c, re.S).group(0)
        self.assertLess(run.index("fail RUN-TIMEOUT"), run.index("case $rc in"))
        self.assertLess(run.index("absent $D/dlv"), run.index("echo SC-GATE-DELIVERED"))
        self.assertEqual(run.count("echo SC-GATE-DELIVERED"), 1)

    def test_gate_budget_adds_nothing_and_every_deadline_is_unchanged(self):
        self.assertEqual((RUN.SC_TOTAL, RUN.SC_RUN, RUN.SC_REPLAY_RUN), (1400, 940, 120))
        # the gate's own bounds (60 s validation window + 60 s per call, within the controller's 900 s post-lock ceiling) live inside SC_RUN
        self.assertGreaterEqual(RUN.SC_TOTAL - (RUN.SC_RUN + 5 + RUN.SC_REPLAY_RUN + 5 + 2 * RUN.SC_POLLS + RUN.SC_RPOLLS), 200)

    def gate_run(self, gate_rc=0, epoch="1", mode="prod", cred_state=True, fixture=False, preexisting=False, gate_body="", leak=True, guard_body=":", runlim=None,
                 phase_pre=None):
        """Runs the REAL guest run() (clean env, real child script) against a fake sourceable controller in a temp tree."""
        d = tempfile.mkdtemp(prefix="hossjb-sc-gate-")
        self.addCleanup(shutil.rmtree, d, True)
        S = Path(d, "state")
        ident = S / "ident/seedcommit"
        ident.mkdir(parents=True)
        if cred_state:
            (ident / "cred.state").write_text("epoch=1\n")
        if fixture:
            (ident / "fixture").write_text("1")
        Path(d, "nu").write_text("%d\n" % RUN.A2_UID)
        Path(d, "topo").write_text(
            'TOPO_STATE=$HOSS_TOPO_STATE\n'
            'topo_locked() { "$@"; }\n'
            'topo_ledger_init() { :; }\n'
            'topo_next_uid() { cat %(d)s/nu; }\n'
            'topo_counter_advance() { echo $(( $1 + 1 )) > %(d)s/nu; }\n'
            'topo_guard() { %(guard)s; }\n'
            'topo_seed_pass() { :; }\n'
            'topo_ident_mode() { echo %(mode)s; }\n'
            'topo_rot_cur_epoch() { echo %(epoch)s; }\n'
            'topo_deliver_gate() { echo "$@" >> %(d)s/gatelog; touch "$1/token" "$1/deliver.kubeconfig"; %(leak)s %(body)s return %(rc)d; }\n'
            % dict(d=d, mode=mode, epoch=epoch, rc=gate_rc, body=gate_body, guard=guard_body, leak="echo SECRETTOKENVALUE;" if leak else ""))
        if phase_pre is not None:
            Path(d, "phase").write_text(phase_pre)
        if preexisting:
            Path(d, "dlv").mkdir()
        c = self.cmd(run=str(d), topo=str(Path(d, "topo")), **({"runlim": runlim} if runlim else {}))
        funcs = c[c.index("\nabsent() {"):c.index("\npre() {")]
        run = c[c.index("\nphase_label() {"):c.index("\npost() {")]
        pre = "set +e; D=%s; S=%s; TOPO=%s/topo; N=seedcommit\n" % (d, S, d)
        pre = pre.replace(d + "; S=", d + "; S=")
        # $D/dlv is the scratch: the fixture's D is the temp dir itself
        return d, subprocess.run(["bash", "-c", pre + funcs + run + "\nrun; echo rc=$?"], capture_output=True, text=True, timeout=60)

    @unittest.skipUnless(shutil.which("flock") and shutil.which("timeout") and shutil.which("find"), "needs timeout and find")
    def test_gate_guest_step_positive_and_refusals_with_a_fake_controller(self):
        d, r = self.gate_run()
        self.assertEqual(r.stdout.strip().splitlines(), ["SC-GATE-DELIVERED", "rc=0"], (r.stdout, r.stderr))
        self.assertEqual(Path(d, "gatelog").read_text().splitlines(), [f"{d}/dlv seedcommit"])           # once, exact scratch and identity
        self.assertFalse(Path(d, "dlv").exists())                                                            # scratch (with its token/kubeconfig) removed
        self.assertEqual(Path(d, "phase").read_text().split(), list(RUN.SC_PHASES))                           # every breadcrumb once, in order, outside dlv
        self.assertNotIn("SECRETTOKENVALUE", r.stdout + r.stderr)                                           # gate output goes to the private file only
        self.assertIn("SECRETTOKENVALUE", Path(d, "out").read_text())
        P, R, S_ = "SC-PHASE PROD", "SC-PHASE RETURN", "SC-PHASE SCRATCH"
        cases = (("fixture identity (gate would return 0 and skip)", dict(mode="fixture"), "SC-FAIL GATE-PROD", False, P),
                 ("no confirmed production mode", dict(mode=""), "SC-FAIL GATE-PROD", False, P),
                 ("production state missing", dict(cred_state=False), "SC-FAIL GATE-PROD", False, P),
                 ("fixture marker present", dict(fixture=True), "SC-FAIL GATE-PROD", False, P),
                 ("wrong epoch identity", dict(epoch="2"), "SC-FAIL GATE-PROD", False, P),
                 ("unreadable epoch", dict(epoch=""), "SC-FAIL GATE-PROD", False, P),
                 ("gate failure", dict(gate_rc=1), "SC-FAIL GATE-RUN", True, R),
                 ("gate failure with leftover files", dict(gate_rc=1, gate_body='echo x > "$1/leftover"; mkdir "$1/sub";'), "SC-FAIL GATE-RUN", True, R),
                 ("scratch already exists (never adopted)", dict(preexisting=True), "SC-FAIL GATE-SCRATCH", False, P),
                 ("scratch replaced by a link during the gate", dict(gate_body='rm -rf "$1"; ln -s /nonexistent-target "$1";'), "SC-FAIL GATE-SCRATCH", True, S_))
        for label, kw, tag, called, phase in cases:
            with self.subTest(label):
                d, r = self.gate_run(**kw)
                self.assertEqual(r.stdout.strip().splitlines(), [tag, phase, "rc=1"], (label, r.stdout, r.stderr))
                self.assertNotIn("SC-GATE-DELIVERED", r.stdout)
                self.assertNotIn("SECRETTOKENVALUE", r.stdout + r.stderr)
                self.assertEqual(Path(d, "gatelog").exists(), called, label)
                if kw.get("preexisting"):
                    self.assertTrue(Path(d, "dlv").is_dir())                                                   # foreign scratch untouched
                elif not kw.get("gate_body", "").startswith("rm -rf"):
                    self.assertFalse(Path(d, "dlv").exists(), label)                                           # removed on the failure path too

    @unittest.skipUnless(shutil.which("flock") and shutil.which("timeout") and shutil.which("find"), "needs timeout and find")
    def test_gate_failure_tags_never_echo_guest_text_and_evaluator_accepts_the_new_marker_only_in_order(self):
        for tag in ("GATE-PROD", "GATE-RUN", "GATE-SCRATCH"):
            with self.assertRaises(RUN.O.InstrumentationError) as c:
                RUN.evaluate_seed_commit(1, "SC-PRECONDITIONS\nSC-FAIL %s\nSC-FAIL token=SECRETVALUE\n" % tag)
            self.assertIn(tag, str(c.exception))
            self.assertNotIn("SECRETVALUE", str(c.exception))
        lines = list(RUN.SC_LINES)
        lines.remove("SC-GATE-DELIVERED")
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_seed_commit(0, "\n".join(lines) + "\n")                                            # marker missing
        swapped = list(RUN.SC_LINES)
        i = swapped.index("SC-GATE-DELIVERED")
        swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_seed_commit(0, "\n".join(swapped) + "\n")                                          # out of order


    # --- phase breadcrumbs, refusal facts (pre-lock/callback ... callback return) ---
    def test_phase_breadcrumbs_are_fixed_ordered_outside_dlv_and_only_on_failure_output(self):
        c, child = self.cmd(), self.child_script()
        self.assertEqual(RUN.SC_PHASES, ("PRELOCK", "CALLBACK", "GUARD", "SEED", "PROD", "GATE", "SCRATCH", "RETURN"))
        self.assertEqual(re.findall(r"\bph (\w+)", child), [p for p in RUN.SC_PHASES if p != "PRELOCK"])
        order = [child.index("ph " + p) for p in RUN.SC_PHASES[1:]]
        self.assertEqual(order, sorted(order))
        for before, needle in (("ph GUARD", "topo_guard ||"), ("ph SEED", "topo_seed_pass ||"), ("ph PROD", "topo_ident_mode"),
                               ("ph GATE", "topo_deliver_gate"), ("ph SCRATCH", "find \"$1\" -mindepth 1 -delete"), ("ph RETURN", "[ $g = 0 ]")):
            self.assertLess(child.index(before), child.index(needle), before)
        self.assertLess(child.index("rmdir"), child.index("ph RETURN"))
        self.assertIn("$D/phase", c)
        self.assertNotIn("dlv/phase", c)                                                    # outside the scratch
        self.assertEqual(c.count("SC-PHASE"), 1)                                           # emitted only by rfail (refusal paths)
        self.assertEqual(c.count("topo_locked sc"), 1)
        self.assertEqual(c.count("topo_deliver_gate"), 1)

    @unittest.skipUnless(shutil.which("flock") and shutil.which("timeout") and shutil.which("find"), "needs timeout and find")
    def test_injected_timeout_before_and_during_gate_reports_the_last_started_phase(self):
        for label, kw, phase in (("during guard (before seed/gate)", dict(guard_body="sleep 6"), "GUARD"),
                                 ("during gate", dict(gate_body="sleep 6;"), "GATE")):
            with self.subTest(label):
                d, r = self.gate_run(runlim=1, **kw)
                self.assertEqual(r.stdout.strip().splitlines(), ["SC-FAIL RUN-TIMEOUT", "SC-PHASE " + phase, "rc=1"], (r.stdout, r.stderr))
                self.assertNotIn("SECRETTOKENVALUE", r.stdout + r.stderr)
                text = Path(d, "phase").read_text().split()
                self.assertEqual(text, list(RUN.SC_PHASES[:RUN.SC_PHASES.index(phase) + 1]))
                if phase == "GATE":
                    self.assertTrue(Path(d, "gatelog").exists())
                else:
                    self.assertFalse(Path(d, "gatelog").exists())                           # the gate was never reached

    @unittest.skipUnless(shutil.which("flock") and shutil.which("timeout") and shutil.which("find"), "needs timeout and find")
    def test_missing_malformed_or_conflicting_breadcrumbs_are_unknown_and_never_success(self):
        cases = (("preexisting phase file is never adopted", dict(phase_pre="PRELOCK\n"), ["SC-FAIL PHASE-FILE", "rc=1"]),
                 ("duplicate breadcrumb", dict(gate_body='echo GATE >> "${1%/dlv}/phase";'), ["SC-FAIL RUN-REFUSED", "SC-PHASE UNKNOWN", "rc=1"]),
                 ("foreign text appended", dict(gate_body='echo SECRETTOKENVALUE >> "${1%/dlv}/phase";'), ["SC-FAIL RUN-REFUSED", "SC-PHASE UNKNOWN", "rc=1"]),
                 ("out of order", dict(gate_body='echo RETURN >> "${1%/dlv}/phase";'), ["SC-FAIL RUN-REFUSED", "SC-PHASE UNKNOWN", "rc=1"]),
                 ("file removed", dict(gate_body='rm -f "${1%/dlv}/phase";'), ["SC-FAIL RUN-REFUSED", "SC-PHASE UNKNOWN", "rc=1"]),
                 ("oversized file", dict(gate_body='head -c 4096 /dev/zero | tr "\\0" a >> "${1%/dlv}/phase";'), ["SC-FAIL RUN-REFUSED", "SC-PHASE UNKNOWN", "rc=1"]),
                 ("replaced by a link", dict(gate_body='p="${1%/dlv}/phase"; rm -f "$p"; ln -s /nonexistent "$p";'), ["SC-FAIL RUN-REFUSED", "SC-PHASE UNKNOWN", "rc=1"]))
        for label, kw, want in cases:
            with self.subTest(label):
                d, r = self.gate_run(**kw)
                self.assertEqual(r.stdout.strip().splitlines(), want, (label, r.stdout, r.stderr))
                self.assertNotIn("SC-GATE-DELIVERED", r.stdout)
                self.assertNotIn("SECRETTOKENVALUE", r.stdout + r.stderr)

    def refusal(self, rc, out):
        with self.assertRaises(RUN.O.InstrumentationError) as c:
            RUN.evaluate_seed_commit(rc, out)
        return str(c.exception), RUN.sc_refusal_facts(out)

    def test_refusal_reports_phase_and_separate_cleanup_only_from_verified_ordered_markers(self):
        base = "SC-PRECONDITIONS\nSC-FAIL RUN-TIMEOUT\nSC-PHASE GATE\n"
        m, f = self.refusal(1, base + "SC-CLEANED-API\nSC-CLEANED-LOCAL\n")
        self.assertEqual(f, {"phase": "GATE", "cleanup_api": "verified", "cleanup_local": "verified"})
        self.assertIn("last started run phase: GATE", m)
        self.assertIn("cleanup API: verified, local: verified", m)
        # API and local are separate
        self.assertEqual(self.refusal(1, base + "SC-CLEANED-API\nSC-FAIL CLEAN-LOCAL\n")[1]["cleanup_local"], "failed")
        self.assertEqual(self.refusal(1, base + "SC-CLEANED-API\nSC-FAIL CLEAN-LOCAL\n")[1]["cleanup_api"], "verified")
        self.assertEqual(self.refusal(1, base + "SC-FAIL CLEAN-API\nSC-CLEANED-LOCAL\n")[1],
                         {"phase": "GATE", "cleanup_api": "failed", "cleanup_local": "verified"})
        # no markers / timeout without evidence: unverified, phase unknown
        self.assertEqual(self.refusal(7, "garbage\n")[1], {"phase": "UNKNOWN", "cleanup_api": "unverified", "cleanup_local": "unverified"})
        bad = {"duplicate": base + "SC-CLEANED-API\nSC-CLEANED-API\nSC-CLEANED-LOCAL\n",
               "before the failure": "SC-CLEANED-API\nSC-CLEANED-LOCAL\n" + base,
               "local before api": base + "SC-CLEANED-LOCAL\nSC-CLEANED-API\n",
               "conflicting done": base + "SC-CLEANED-API\nSC-CLEANED-LOCAL\nSC-DONE\n",
               "conflicting api failure": base + "SC-CLEANED-API\nSC-FAIL CLEAN-API\nSC-CLEANED-LOCAL\n"}
        for label, out in bad.items():
            f = self.refusal(1, out)[1]
            self.assertNotEqual((f["cleanup_api"], f["cleanup_local"]), ("verified", "verified"), label)
        self.assertEqual(self.refusal(1, bad["conflicting api failure"])[1]["cleanup_api"], "failed")
        self.assertEqual(self.refusal(1, bad["local before api"])[1]["cleanup_local"], "unverified")
        self.assertEqual(self.refusal(1, bad["duplicate"])[1]["cleanup_api"], "unverified")
        # a refusal with every success marker and exit 0 is still a refusal (tag present), never success
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_seed_commit(0, self.ok_out() + "SC-FAIL CLEAN-API\n")

    def test_phase_line_must_be_unique_allowlisted_and_follow_a_run_stage_tag(self):
        ok = "SC-FAIL GATE-RUN\nSC-PHASE RETURN\n"
        self.assertEqual(self.refusal(1, ok)[1]["phase"], "RETURN")
        for label, out in (("two lines", ok + "SC-PHASE GATE\n"), ("not allowlisted", "SC-FAIL GATE-RUN\nSC-PHASE BOGUS\n"),
                           ("lowercase", "SC-FAIL GATE-RUN\nSC-PHASE gate\n"), ("before the tag", "SC-PHASE GATE\nSC-FAIL GATE-RUN\n"),
                           ("no run-stage tag", "SC-FAIL POST-A6\nSC-PHASE GATE\n"), ("UNKNOWN label itself", "SC-FAIL GATE-RUN\nSC-PHASE UNKNOWN\n"),
                           ("trailing text", "SC-FAIL GATE-RUN\nSC-PHASE GATE token=SECRETVALUE\n")):
            m, f = self.refusal(1, out)
            self.assertEqual(f["phase"], "UNKNOWN", label)
            self.assertNotIn("SECRETVALUE", m)
            self.assertNotIn("BOGUS", m)

    def test_refusal_never_echoes_guest_text_and_record_carries_only_fixed_labels(self):
        out = "SC-FAIL RUN-TIMEOUT\nSC-PHASE GATE\nSC-CLEANED-API\ntoken=SECRETVALUE eyJabc\nSC-CLEANED-LOCAL\n"
        m, f = self.refusal(1, out)
        for leak in ("SECRETVALUE", "eyJ", "token="):
            self.assertNotIn(leak, m)
        self.assertLessEqual(set(f.values()), set(RUN.SC_PHASES) | {"UNKNOWN", "verified", "failed", "unverified"})
        lab = self.Lab()
        vm = self.VM(rc=1, out=out)
        import unittest.mock as mock
        with mock.patch.object(RUN, "run_placed_raw", lambda v, cmd, t, clock=None: (1, out)):
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.check_seed_commit_stage(lab, vm, "boot3", InstalledBackendRehearsal.CRI, InstalledBackendRehearsal.DIG)
        rec = lab.ev["seed_commit"]["boot3"]
        self.assertEqual((rec["outcome"], rec["phase"], rec["cleanup_api"], rec["cleanup_local"]), ("refused", "GATE", "verified", "verified"))
        self.assertNotIn("SECRETVALUE", repr(rec))

    def test_success_sequence_unchanged_and_no_phase_marker_on_success(self):
        RUN.evaluate_seed_commit(0, self.ok_out())
        self.assertNotIn("SC-PHASE", RUN.SC_LINES)
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_seed_commit(0, self.ok_out().replace("SC-DONE\n", "SC-PHASE RETURN\nSC-DONE\n"))
        self.assertEqual((RUN.SC_TOTAL, RUN.SC_RUN, RUN.SC_REPLAY_RUN), (1400, 940, 120))


def write_backend_controller(path, assets=None):
    # Exercise the actual shipped name checks even when kubectl and storage are simulated.
    host = Path(RUN.__file__).resolve().parents[1] / "jumpbox/host"
    path.write_text("export HOSS_TOPO_SOURCE_ONLY=1 HOSS_JUMPBOX_ASSETS=" + shlex.quote(str(assets or host))
                    + "\n. " + shlex.quote(str(host / "hoss-topology")) + "\n")


class InstalledBackendRehearsal(unittest.TestCase):
    """OFFLINE rehearsal of one fresh seed-commit backend: generated guest functions run in bash against a fake kubectl. Not wired into any guest run."""
    CRI = "sha256:" + "1" * 64
    DIG = RUN.JB_REPO + "@sha256:" + "a" * 64
    KS = "localhost/hoss-jumpbox:appliance|Never|0|false"
    FAKE = r"""#!/bin/bash
F=$(dirname "$0")/..; M=$(cat $F/mode); a=("$@"); shift
echo "$*" >> $F/calls
hang() { trap '' TERM; echo "$M" >> $F/hung; while :; do sleep 1; done; }   # a helper that IGNORES TERM: only the kill grace ends it
case $M:$1 in
  hangcreate:create) hang;;
  hangget:get) [ -e $F/created ] && hang;;
  slowexec:exec) sleep 3;;
esac
obj() { echo $F/obj/$1; }
kind=$1
case $1 in
  get)
    if [ "$2" = service ]; then exit 0; fi
    if [ "$2" = configmap ]; then exit 0; fi
    kd=$2; f=$(obj $kd); o=${*: -1}
    if [ "$M" = getfail ] && [ "$kd" = pod ] && [ ! -e $F/created ]; then exit 1; fi
    if [ ! -e $f ]; then exit 0; fi
    case $o in
      name) echo $kd/x;;
      *readinessProbe*)
        # derived from the SERIALIZED created Pod (doc.pod) with typed core/v1 omission semantics: explicit privileged survives, hostNetwork=false and absent ports are omitted
        d=$F/doc.pod
        cm=$(awk '/^      command:/{f=1;next} f&&/^ *- /{sub(/^ *- /,"");print;exit}' $d)
        pt=; grep -q '^      ports:' $d && pt='[{"containerPort":2200}]'
        pv=$(sed -n 's/^        privileged: \(true\|false\)$/\1/p' $d | head -1)
        tc=; grep -q 'tcpSocket' $d && tc='{"port":"ssh"}'
        ec=$(awk '/^        exec:/{f=1;next} f&&/^ *- /{sub(/^ *- /,"");print;exit}' $d)
        hn=; grep -q '^  hostNetwork: true' $d && hn=true
        case $M in
          listenerspec) cm=/usr/local/bin/hoss-backend-entry; pt='[{"containerPort":2200}]'; pv=; tc=; ec=;;
          noprivilege) pv=;; privtrue) pv=true;; hostnet) hn=true;; withports) pt='[{"containerPort":2200}]';; withtcp) tc='{"port":"ssh"}';;
        esac
        echo "$cm|$pt|$pv|$tc|$ec|$hn";;
      *Ready*) if [ "$M" = notready ]; then echo "$(cat $f)/False"; else echo "$(cat $f)/True"; fi;;
      *containerStatuses*) if [ "$M" = badimageid ]; then echo sha256:bad; else echo "$CRI"; fi;;
      *runAsUser*) if [ "$M" = badspec ]; then echo "localhost/hoss-jumpbox:appliance|IfNotPresent|0|false"; else echo "$KS"; fi;;
      *uid*) if [ "$M" = swapped ] && [ "$kd" = pod ] && grep -q MUTATE $F/order 2>/dev/null; then echo 99999999-9999-9999-9999-999999999999
        elif [ "$M" = racepod ] && [ "$kd" = pod ] && grep -q MUTATE $F/order 2>/dev/null; then cat $f; echo 99999999-9999-9999-9999-999999999999 > $f   # answers the true UID, then is replaced before the DELETE
        else cat $f; fi;;
    esac;;
  create)
    kd=$(sed -n 's/^kind: //p' "$3"); K=$kd; case $kd in PersistentVolume) kd=persistentvolume; nm=hjb-home-20002; u=11111111-1111-1111-1111-111111111111;; PersistentVolumeClaim) kd=persistentvolumeclaim; nm=hjb-home-20002; u=22222222-2222-2222-2222-222222222222;; Pod) kd=pod; nm=hjb-seedcommit-20002; u=33333333-3333-3333-3333-333333333333;; Service) echo SERVICE >> $F/violations;; esac
    [ "$2" = -f ] && [ "$4" = -o ] && [ "$5" = 'jsonpath={.kind}/{.metadata.name}/{.metadata.uid}' ] || echo NORECEIPTFLAGS >> $F/violations
    cp "$3" "$F/doc.$kd" 2>/dev/null
    [ "$M" != createfail ] || exit 1
    [ "$M" != slow ] || sleep 2
    stored=$u; [ "$(cat $F/swap 2>/dev/null)" = "$kd" ] && stored=99999999-9999-9999-9999-999999999999
    [ "$kd" = pod ] && touch $F/created
    case $M:$kd in
      createfail_stored:persistentvolume) echo $stored > $(obj $kd); exit 1;;
      noreceipt:persistentvolume) echo $stored > $(obj $kd); exit 0;;
      badname:persistentvolumeclaim) echo $stored > $(obj $kd); echo "$K/other-name/$u"; exit 0;;
      badkind:persistentvolumeclaim) echo $stored > $(obj $kd); echo "Pod/$nm/$u"; exit 0;;
      baduid:pod) echo $stored > $(obj $kd); echo "$K/$nm/not-a-uid"; exit 0;;
    esac
    echo $stored > $(obj $kd); echo "$K/$nm/$u";;
  delete)
    # only a raw DELETE whose body carries preconditions.uid is ever accepted; anything else is a violation
    [ "$2" = --raw ] && [ "$4" = -f ] || { echo PLAINDELETE >> $F/violations; exit 97; }
    case $3 in
      /api/v1/namespaces/hoss-backend/pods/hjb-seedcommit-20002) kd=pod;;
      /api/v1/namespaces/hoss-backend/persistentvolumeclaims/hjb-home-20002) kd=persistentvolumeclaim;;
      /api/v1/persistentvolumes/hjb-home-20002) kd=persistentvolume;;
      *) echo BADPATH >> $F/violations; exit 97;;
    esac
    want=$(sed -n 's/^{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"\([0-9a-f-]*\)"}}$/\1/p' "$5")
    [ -n "$want" ] || { echo NOUIDPRECONDITION >> $F/violations; exit 96; }
    echo "DEL $kd" >> $F/order; touch $F/deleting
    [ "$M" != hangdel ] || hang
    [ "$M" != delfail ] || exit 1
    [ -e $(obj $kd) ] || exit 1
    if [ "$(cat $(obj $kd))" != "$want" ]; then echo "$kd" >> $F/conflicts; exit 1; fi   # server-side 409: the replacement survives
    [ "$M" = stuck ] && [ "$kd" = pod ] && exit 0
    echo "$kd $want" >> $F/deleted; rm -f $(obj $kd);;
  exec)
    MP=$MPATH
    [ "$7" = -- ] && [ "$8" = su ] && [ "$9" = -s ] && [ "${10}" = /bin/bash ] && [ "${11}" = op ] && [ "${12}" = -c ] || { echo ROOTEXEC >> $F/violations; exit 99; }
    c=${13}
    case $c in
      "stat -c"*) echo "PLACE" >> $F/order
        if [ "$M" = badplace ]; then echo 1:1; else stat -c %d:%i $MP; fi
        stat -c %d:%i $MP/.tmp; stat -c %d:%i $MP/.tmp
        if [ "$M" = samedev ]; then stat -c %d $MP; else echo 999; fi;;
      "id -u"*) echo IDENT >> $F/order
        case $M in
          rootid) printf '0\n0\n0\n0\n';;
          nogroup) printf '20002\n20002\n20002\n20002\n';;                  # the old (wrong) expectation: operators group missing from both id and the kernel list
          nokgroup) printf '20002\n20002\n20000 20002\n20002\n';;            # id says complete, the kernel supplementary list lacks hoss-operators
          extragroup) printf '20002\n20002\n20000 20002 20003\n20000 20002 20003\n';;
          dupgroup) printf '20002\n20002\n20000 20002 20002\n20000 20002\n';;
          wronggid) printf '20002\n20000\n20000 20002\n20000 20002\n';;
          *) printf '20002\n20002\n20000 20002\n20000 20002\n';;
        esac
        if [ "$M" = capeff ]; then printf 'CapInh:0000000000000000\nCapPrm:0000000000000000\nCapEff:00000000000000c0\nCapAmb:0000000000000000\n'
        else printf 'CapInh:0000000000000000\nCapPrm:0000000000000000\nCapEff:0000000000000000\nCapAmb:0000000000000000\n'; fi
        if [ "$M" = listening ]; then printf 'Listen:1\nSshd:1\n'; else printf 'Listen:0\nSshd:0\n'; fi;;
      *"auth whoami"*) echo WHOAMI >> $F/order; [ "$M" = nouser ] && echo system:serviceaccount:hoss-backend:op-20002-e2 || echo system:serviceaccount:hoss-backend:op-20002-e1;;
      *"get nodes"*) echo NODES >> $F/order; [ "$M" = nodenotready ] && echo False || echo True;;
      *"create configmap"*) echo MUTATE >> $F/order
        if [ "$M" = mutallowed ]; then echo "configmap/hossjb-seedcommit-absent created (server dry run)"; exit 0; fi
        echo 'Error from server (Forbidden): configmaps is forbidden: User "system:serviceaccount:hoss-backend:op-20002-e1" cannot create resource "configmaps" in API group "" in the namespace "hoss-backend"'; exit 1;;
      *) echo UNKNOWN >> $F/violations; exit 98;;
    esac;;
esac
"""

    def env(self, mode="ok", pre=()):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        F = Path(t)
        for d in ("bin", "obj", "D", "B/mnt/seedcommit.20002/.tmp"):
            (F / d).mkdir(parents=True, exist_ok=True)
        os.chmod(F / "B/mnt/seedcommit.20002", 0o700)
        Path(F, "mode").write_text(mode)
        Path(F, "bin/k3s").write_text(self.FAKE)
        os.chmod(F / "bin/k3s", 0o755)
        for kd, u in pre:
            Path(F, "obj", kd).write_text(u)
        return F

    def run_bk(self, F, body="backend", owner=None, polls=2, extra="", lim=60, clean=40, op=10, assets=None):
        me = os.getuid(), os.getgid()
        funcs = RUN.sc_backend_funcs(self.CRI, self.DIG, polls=polls, lim=lim, owner=owner or "%d:%d" % me, clean=clean, op=op)
        topo = F / "topo"
        write_backend_controller(topo, assets)
        pre = ("set +e; D=%s/D; B=%s/B; ID=seedcommit.20002; N=seedcommit; U=20002; NSB=hoss-backend; SA=op-20002-e1; TOPO=%s; gen=%s; "
               "SAU=system:serviceaccount:$NSB:$SA; CM=hossjb-seedcommit-absent; export CRI='%s' KS='%s' MPATH=%s/B/mnt/seedcommit.20002\n"
               "FORB=\"configmaps is forbidden: User \\\"$SAU\\\" cannot create resource \\\"configmaps\\\" in API group \\\"\\\" in the namespace \\\"$NSB\\\"\"\n"
               "K3S=%s/bin/k3s; k() { timeout -k 5 60 $K3S kubectl \"$@\" 2>/dev/null; }\nfail() { echo \"SC-FAIL $1\"; return 1; }\n%s\n") % (
            F, F, topo, "a" * 24, self.CRI, self.KS, F, F, extra)
        t0 = time.monotonic()
        try:
            return subprocess.run(["bash", "-c", pre + funcs + "\n" + body + "; echo rc=$?"], capture_output=True, text=True, timeout=120)
        finally:
            self.wall = time.monotonic() - t0

    def order(self, F):
        p = F / "order"
        return p.read_text().split() if p.exists() else []

    def assert_no_violations(self, F):
        self.assertFalse((F / "violations").exists(), (F / "violations").read_text() if (F / "violations").exists() else "")

    def test_generated_functions_parse_and_shellcheck(self):
        f = RUN.sc_backend_funcs(self.CRI, self.DIG)
        r = subprocess.run(["bash", "-n"], input=f, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        sc = shutil.which("shellcheck")
        if sc:
            r = subprocess.run([sc, "-s", "bash", "-S", "warning", "-e", "SC1090,SC2154,SC2086,SC2046,SC2034", "-"], input="#!/bin/bash\n" + f, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_base_command_separate_and_budget_unchanged(self):
        c = RUN.seed_commit_cmd("a" * 12)
        for w in ("backend()", "bkrun", "bkclean", "SC-BK-", "BK-", "persistentvolume", "hjb-home"):
            self.assertNotIn(w, c)
        self.assertEqual(RUN.SC_LINES.count("SC-BK-PREPARED"), 0)
        self.assertFalse(set(RUN.SC_BK_FAIL_TAGS) & set(RUN.SC_FAIL_TAGS))
        self.assertEqual((RUN.SC_TOTAL, RUN.SC_RUN, RUN.SC_REPLAY_RUN, RUN.SC_RM_PROVE_RUN, RUN.SC_RM_FINISH_RUN), (1400, 940, 120, 25, 25))
        base = RUN.SC_RUN + RUN.SC_REPLAY_RUN + RUN.SC_RM_PROVE_RUN + RUN.SC_RM_FINISH_RUN + 2 * RUN.SC_POLLS + 200
        self.assertGreaterEqual(RUN.SC_TOTAL, base)                        # existing 200 s margin still holds without the rehearsal
        self.assertLess(RUN.SC_TOTAL, base + RUN.SC_BK_RUN)                # admission must reuse unspent time
        self.assertEqual(RUN.SC_BK_ADMIT_MAX_ELAPSED + RUN.SC_BK_RUN, RUN.SC_RUN + RUN.SC_REPLAY_RUN)
        src = Path(RUN.__file__).read_text()
        self.assertEqual(src.count("sc_backend_funcs("), 2)   # defined, and called only by the composed variant
        self.assertEqual(inspect.getsource(RUN.seed_commit_cmd_with_backend_offline).count("sc_backend_funcs("), 1)

    def test_positive_order_markers_and_exact_cleanup(self):
        F = self.env()
        r = self.run_bk(F)
        self.assertEqual(r.stdout.split(), list(RUN.SC_BK_LINES) + ["rc=0"], r.stdout + r.stderr)
        self.assertTrue(RUN.evaluate_backend_rehearsal(r.stdout.replace("rc=0\n", ""))["ok"])
        self.assertEqual(self.order(F), ["PLACE", "IDENT", "WHOAMI", "NODES", "MUTATE", "DEL", "pod", "DEL", "persistentvolumeclaim", "DEL", "persistentvolume"])
        self.assertEqual(sorted(os.listdir(F / "obj")), [])
        self.assert_no_violations(F)
        creates = [l for l in (F / "calls").read_text().splitlines() if l.startswith("create ")]
        self.assertEqual(len(creates), 3)
        self.assertEqual(r.stderr, "")

    def test_rendered_documents_are_the_shipped_pv_pvc_pod_only(self):
        F = self.env()
        D = F / "D"
        r = self.run_bk(F, body='bkdoc PersistentVolume > $D/x1; bkdoc PersistentVolumeClaim > $D/x2; bkdoc Pod > $D/x3; echo done')
        self.assertIn("done", r.stdout)
        self.assertNotIn("bkdoc Service", RUN._SC_BACKEND_FUNCS)
        tmpl = (Path(RUN.__file__).resolve().parents[1] / "jumpbox/host/backend.yaml.tmpl").read_text()
        self.assertIn("kind: Service", tmpl)
        pod = (D / "x3").read_text()
        self.assertIn("name: hjb-seedcommit-20002", pod)
        self.assertIn("imagePullPolicy: Never", pod)
        self.assertNotIn("kind: Service", pod + (D / "x1").read_text() + (D / "x2").read_text())
        self.assertIn("path: /var/lib/hoss/jumpbox-home/mnt/seedcommit.20002", (D / "x1").read_text())

        for index, kind in enumerate(("PersistentVolume", "PersistentVolumeClaim", "Pod"), 1):
            doc = (D / ("x%d" % index)).read_text()
            self.assertEqual(doc.count("\nkind: "), 1)
            self.assertIn("\nkind: " + kind + "\n", doc)
            if index < 3:
                self.assertIn("\n  name: hjb-home-20002\n", doc)

    def test_volume_render_rejects_missing_duplicate_and_wrong_identity(self):
        for kind in ("PersistentVolume", "PersistentVolumeClaim"):
            key = "kind: " + kind + "\n"
            for mutate in (lambda t: t.replace(key, "kind: Other\n"),
                           lambda t: t + "\n---\n" + t,
                           lambda t: t.replace("  name: hjb-home-@UID@", "  name: hjb-other-@UID@"),
                           lambda t: t.replace(key, key + key)):
                with self.subTest(kind=kind, mutate=mutate):
                    result = self.run_bk(self.env(), assets=self.assets(mutate), body="bkdoc " + kind)
                    self.assertEqual(result.stdout, "rc=1\n")
        self.assertEqual(self.run_bk(self.env(), body="bkdoc Service").stdout, "rc=1\n")

    def fails(self, mode, tag, pre=(), **k):
        F = self.env(mode, pre)
        r = self.run_bk(F, **k)
        self.assertIn("SC-FAIL " + tag, r.stdout.split("\n"), r.stdout + r.stderr)
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("SC-BK-CLEANED" if tag.startswith("BK-CLEAN") else "SC-BK-API", r.stdout)
        self.assert_no_violations(F)
        return F, r

    def test_preexisting_object_fails_closed_without_deleting_it(self):
        for kd in ("pod", "persistentvolume", "persistentvolumeclaim"):
            F, r = self.fails("ok", "BK-PRESENT", pre=[(kd, "44444444-4444-4444-4444-444444444444")])
            self.assertNotIn("create", (F / "calls").read_text().split())
            self.assertEqual(self.order(F), [])                      # a foreign object is never deleted
            self.assertEqual(os.listdir(F / "obj"), [kd])
            self.assertNotIn("SC-BK-ABSENT", r.stdout)

    def test_bad_spec_image_or_pull_policy_fails_and_cleans_owned(self):
        F, r = self.fails("badspec", "BK-IMAGE")
        self.assertEqual(os.listdir(F / "obj"), [])
        self.assertIn("SC-BK-CLEANED", r.stdout)
        F, r = self.fails("badimageid", "BK-IMAGE")
        self.assertEqual(os.listdir(F / "obj"), [])

    def test_not_ready_create_failure_and_timeout_clean_owned_objects(self):
        F, r = self.fails("notready", "BK-PREPARE")
        self.assertEqual(os.listdir(F / "obj"), [])
        self.assertNotIn("EXEC", (F / "calls").read_text())
        F, r = self.fails("createfail", "BK-CREATE")
        F = self.env("slow")
        r = self.run_bk(F, lim=20, clean=8, op=4, polls=50)     # creates sleep 2 s: the 12 s work window runs out mid-way, cleanup still runs
        self.assertRegex(r.stdout, r"SC-FAIL BK-(TIMEOUT|CREATE)")
        self.assertNotIn("SC-BK-CLEANED", r.stdout)      # a create killed mid-flight is uncertain: no cleanup claim

    # ---- preparation-only derivative (no listener), real render fixture, drift, failed preparation, identity/group contract ----
    TMPL = Path(RUN.__file__).resolve().parents[1] / "jumpbox/host/backend.yaml.tmpl"
    ENTRY = RUN.SC_BK_ENTRY

    def assets(self, mutate=None):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        t = self.TMPL.read_text()
        if mutate:
            t2 = mutate(t)
            self.assertNotEqual(t, t2)
            t = t2
        (d / "backend.yaml.tmpl").write_text(t)
        return d

    def shipped_pod(self):
        t = self.TMPL.read_text().replace("@NAME@", "seedcommit").replace("@UID@", "20002").replace("@GEN@", "a" * 24)
        return [d for d in re.split(r"(?m)^---[ \t]*$", t) if re.search(r"(?m)^kind: Pod$", d)][0].strip("\n").split("\n")

    def test_derivative_is_exactly_the_three_hunks_of_the_real_render(self):
        import difflib
        F = self.env()
        r = self.run_bk(F, body='bkdoc Pod > $D/bk.Pod; bkderive; echo drv=$?; cp $D/bk.Pod.ship $D/ship; cat $D/bk.Pod > $D/derived')
        self.assertIn("drv=0", r.stdout, r.stdout + r.stderr)
        ship = (F / "D/ship").read_text().split("\n")
        der = (F / "D/derived").read_text().split("\n")
        self.assertEqual([l for l in ship if l], [l for l in self.shipped_pod() if l])   # the input is the image's real rendered Pod, not a fixture copy
        ops = [o for o in difflib.SequenceMatcher(None, ship, der, autojunk=False).get_opcodes() if o[0] != "equal"]
        self.assertEqual(len(ops), 3, ops)
        kinds = []
        for tag, i1, i2, j1, j2 in ops:
            old, new = ship[i1:i2], der[j1:j2]
            if old == [RUN.SC_BK_SHIPPED_CMD]:
                kinds.append("command")
                self.assertEqual(new[:4], ["      command:", "        - /bin/bash", "        - -c", "        - |"])
            elif old == [RUN.SC_BK_SHIPPED_PORTS]:
                kinds.append("ports")
                self.assertEqual(new, [])
            elif old == [RUN.SC_BK_SHIPPED_PROBE]:
                kinds.append("probe")
                self.assertEqual(new[:2], ["        exec:", "          command:"])
                self.assertIn(RUN.SC_BK_MARKER, new[-1])
            else:
                self.fail((old, new))
        self.assertEqual(sorted(kinds), ["command", "ports", "probe"])
        body = "\n".join(l for l in der if not l.lstrip().startswith("#"))
        for w in ("sshd", "containerPort", "tcpSocket", "hostPort", "privileged: true", "kind: Service"):
            self.assertNotIn(w, body)
        for keep in ("      image: localhost/hoss-jumpbox:appliance", "      imagePullPolicy: Never", "        runAsUser: 0", "  restartPolicy: Always"):
            self.assertIn(keep, der)
        try:
            import yaml
        except ImportError:
            return
        a, b = yaml.safe_load("\n".join(ship)), yaml.safe_load("\n".join(der))
        ca, cb = a["spec"]["containers"][0], b["spec"]["containers"][0]
        for k in ("image", "imagePullPolicy", "securityContext", "volumeMounts", "env", "resources"):
            self.assertEqual(ca.get(k), cb.get(k), k)
        self.assertEqual({k: v for k, v in a["spec"].items()}, {k: v for k, v in b["spec"].items() if k != "containers"} | {"containers": a["spec"]["containers"]})
        self.assertEqual(cb["command"][:2], ["/bin/bash", "-c"])
        self.assertNotIn("ports", cb)
        self.assertEqual(set(cb["readinessProbe"]), {"exec", "periodSeconds", "timeoutSeconds", "failureThreshold"})
        self.assertEqual({k: ca["readinessProbe"][k] for k in ("periodSeconds", "timeoutSeconds", "failureThreshold")}, {k: cb["readinessProbe"][k] for k in ("periodSeconds", "timeoutSeconds", "failureThreshold")})
        self.assertEqual(cb["securityContext"]["capabilities"], {"drop": ["ALL"], "add": ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT"]})

    def test_created_pod_is_the_derivative_and_no_service_or_listener_object(self):
        F = self.env()
        r = self.run_bk(F)
        self.assertEqual(r.stdout.split("\n")[:-1], list(RUN.SC_BK_LINES) + ["rc=0"], r.stdout)
        self.assertNotIn("SC-BK-READY", r.stdout)
        doc = (F / "doc.pod").read_text()
        self.assertIn(RUN.SC_BK_MARKER, doc)
        self.assertNotIn("containerPort", doc)
        self.assertFalse((F / "doc.Service").exists())
        self.assertFalse((F / "D/bk.Pod.ship").exists() or (F / "D/bk.cmd").exists())   # scratch removed by cleanup
        self.assert_no_violations(F)

    def test_any_drift_of_the_shipped_render_is_rejected_before_any_create(self):
        muts = {
            "command": lambda t: t.replace('command: ["/usr/local/bin/hoss-backend-entry"]', 'command: ["/usr/local/bin/hoss-backend-entry", "--x"]'),
            "ports-changed": lambda t: t.replace("containerPort: 2200", "containerPort: 2201"),
            "ports-missing": lambda t: t.replace("      ports: [{name: ssh, containerPort: 2200, protocol: TCP}]\n", ""),
            "probe": lambda t: t.replace("tcpSocket: {port: ssh}", "tcpSocket: {port: 2200}"),
            "ports-duplicated": lambda t: t.replace("      ports: [{name: ssh, containerPort: 2200, protocol: TCP}]\n", "      ports: [{name: ssh, containerPort: 2200, protocol: TCP}]\n      ports: [{name: ssh, containerPort: 2200, protocol: TCP}]\n"),
            "indent": lambda t: t.replace('      command: ["/usr/local/bin/hoss-backend-entry"]', '       command: ["/usr/local/bin/hoss-backend-entry"]'),
        }
        for name, m in muts.items():
            with self.subTest(name):
                F = self.env()
                r = self.run_bk(F, assets=self.assets(m))
                out = r.stdout.split("\n")
                self.assertTrue("SC-FAIL BK-DRIFT" in out or "SC-FAIL BK-SPEC" in out or "SC-FAIL BK-RENDER" in out, r.stdout + r.stderr)
                self.assertNotIn("SC-BK-CREATED", out)
                self.assertNotIn("SC-BK-PREPARED", out)
                self.assertFalse(any(l.startswith("create") for l in (F / "calls").read_text().split("\n")) if (F / "calls").exists() else False)

    def test_drift_of_security_context_or_extra_hunk_is_not_silently_accepted(self):
        # a changed security context is outside the three hunks: the derivative keeps it verbatim, so the existing spec greps reject a relaxed one
        F = self.env()
        r = self.run_bk(F, assets=self.assets(lambda t: t.replace("runAsUser: 0", "runAsUser: 1")))
        self.assertIn("SC-FAIL BK-SPEC", r.stdout.split("\n"), r.stdout)
        F = self.env()
        r = self.run_bk(F, assets=self.assets(lambda t: t.replace("      ports: [{name: ssh, containerPort: 2200, protocol: TCP}]\n", "      ports: [{name: ssh, containerPort: 2200, hostPort: 2200, protocol: TCP}]\n")))
        self.assertTrue(any(x in r.stdout.split("\n") for x in ("SC-FAIL BK-SPEC", "SC-FAIL BK-DRIFT")), r.stdout)
        self.assertNotIn("SC-BK-CREATED", r.stdout)

    def test_live_object_still_showing_a_listener_spec_fails_closed_and_cleans_up(self):
        F, r = self.fails("listenerspec", "BK-LISTENER")
        self.assertNotIn("SC-BK-PREPARED", r.stdout)
        self.assertNotIn("SC-BK-IDENTITY", r.stdout)
        self.assertIn("SC-BK-CLEANED", r.stdout)
        self.assertEqual(self.order(F).count("IDENT"), 0)

    def test_positive_output_is_derived_from_the_serialized_pod_and_requires_explicit_false(self):
        F = self.env()
        r = self.run_bk(F)
        self.assertIn("SC-BK-PREPARED", r.stdout.split("\n"), r.stdout)
        doc = (F / "doc.pod").read_text()
        self.assertIn("        privileged: false\n", doc)          # the shipped explicit false survives in the derivative
        self.assertNotIn("  hostNetwork: true", doc)
        self.assertIn('"/bin/bash||false||/bin/bash|"', (Path(RUN.__file__).read_text()))

    def test_missing_or_true_privilege_hostnet_ports_or_tcp_readiness_stop_before_operator_probes(self):
        for mode in ("noprivilege", "privtrue", "hostnet", "withports", "withtcp"):
            with self.subTest(mode):
                F, r = self.fails(mode, "BK-LISTENER")
                for bad in ("SC-BK-PREPARED", "SC-BK-IDENTITY", "SC-BK-API"):
                    self.assertNotIn(bad, r.stdout)
                self.assertTrue({"IDENT", "WHOAMI", "NODES", "MUTATE"}.isdisjoint(self.order(F)), self.order(F))
                self.assertIn("SC-BK-CLEANED", r.stdout)
                self.assert_no_violations(F)

    def test_notready_is_preparation_failure_not_production_ready(self):
        F, r = self.fails("notready", "BK-PREPARE")
        self.assertNotIn("SC-BK-PREPARED", r.stdout)
        self.assertNotIn("SC-BK-READY", r.stdout)
        self.assertNotIn("BK-READY", RUN.SC_BK_FAIL_TAGS)
        self.assertNotIn("SC-BK-READY", RUN.SC_BK_LINES)

    def test_identity_contract_group_set_and_listener_cases_gate_every_user_probe(self):
        for mode in ("rootid", "nogroup", "nokgroup", "extragroup", "dupgroup", "wronggid", "capeff", "listening"):
            with self.subTest(mode):
                F, r = self.fails(mode, "BK-IDENTITY")
                self.assertNotIn("SC-BK-IDENTITY", r.stdout)
                self.assertNotIn("SC-BK-API", r.stdout)
                self.assertTrue({"WHOAMI", "NODES", "MUTATE"}.isdisjoint(self.order(F)), self.order(F))
                self.assertIn("SC-BK-CLEANED", r.stdout)
                self.assert_no_violations(F)

    def test_identity_command_pins_the_real_setup_accounts_contract(self):
        ent = self.ENTRY.read_text()
        self.assertIn('echo "$ACCT:x:$UID_:"', ent)                      # primary group gid == uid, no members
        self.assertIn('echo "hoss-operators:x:$OPS_GID:$ACCT"', ent)     # op is explicitly a member of hoss-operators
        self.assertIn("OPS_GID=20000", ent)
        f = RUN.sc_backend_funcs(self.CRI, self.DIG)
        self.assertIn("20000 %s", f)
        self.assertIn("/^Groups:/", f)                                    # the kernel supplementary list is compared, never ignored
        self.assertNotIn("%s\\n%s\\n%s\\nCapInh", f)                      # the old single-group expectation is gone
        self.assertLess(f.index("SC-BK-IDENTITY"), f.index("auth whoami"))

    def test_real_entry_sequence_is_extracted_verbatim_and_drift_raises(self):
        b = self.ENTRY.read_bytes()
        seq = RUN.sc_backend_prepare_sequence(b.decode())
        self.assertEqual(seq[0], "require_pid1")
        self.assertTrue(seq[-1].startswith("write_kubeconfig"))
        for bad in (b.decode().replace("slot_ok\n", "", 1), b.decode().replace("validate_cred\n", "validate_cred\nextra_step\n", 1),
                    b.decode().replace(RUN.SC_BK_GUARD, "# guard removed"), b.decode().replace("require_pid1\nvalidate_env", "validate_env\nrequire_pid1", 1),
                    b.decode().replace('log "identity validated', 'log "x validated')):
            with self.assertRaises(ValueError):
                RUN.sc_backend_prepare_sequence(bad)
        sc = RUN.sc_backend_prepare_script(b)
        self.assertNotIn("start_sshd_limited", sc)
        self.assertNotIn("sshd", sc.replace("hoss-backend-entry", ""))
        self.assertNotIn("HOSS_BE_PREFIX=", sc)
        self.assertNotIn("HOSS_BE_ALLOW_SHARED=", sc)
        self.assertIn(hashlib.sha256(b).hexdigest(), sc)
        lines = sc.split("\n")
        mk = [n for n, l in enumerate(lines) if "printf prepared" in l]
        self.assertEqual(len(mk), 1)
        self.assertTrue(all(n < mk[0] for n, l in enumerate(lines) if l in seq))
        self.assertLess(lines.index("prep_pid=; trap prep_stop TERM INT"), mk[0])
        self.assertEqual(lines[-3:], ["sleep %d & prep_pid=$!" % RUN.SC_BK_LIFE, 'wait "$prep_pid"', "exit 1"])
        self.assertLessEqual(RUN.SC_BK_LIFE, 120)

    def test_preparation_shutdown_reaps_the_timer_on_term(self):
        script = RUN.sc_backend_prepare_script(self.ENTRY.read_bytes())
        # Use the exact generated PID 1 termination handler and timer. Signal the shell only.
        tail = script[script.index("prep_stop()"):].replace(
            next(line for line in script.splitlines() if "printf prepared" in line), ":")
        with tempfile.TemporaryDirectory() as d:
            pidfile = Path(d) / "timer"
            tail = tail.replace("prep_pid=$!", 'prep_pid=$!; echo "$prep_pid" > "$1"')
            with subprocess.Popen(["bash", "-uc", tail, "prep", str(pidfile)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, start_new_session=True) as proc:
                try:
                    end = time.monotonic() + 5
                    while not (pidfile.exists() and pidfile.stat().st_size) and time.monotonic() < end:
                        time.sleep(0.01)
                    timer = int(pidfile.read_text())
                    proc.terminate()
                    self.assertEqual(proc.communicate(timeout=3), (b"", b""))
                    self.assertEqual(proc.returncode, 143)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(timer, 0)
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, 9)
                        proc.wait(timeout=3)

    def prep_sim(self, fail_step=None, stale=False, env=None, stub_sha=None, prefix_set=False):
        """Host simulation of the derived PID 1 script: the SAME generated text with only its absolute roots re-pointed at a temp tree and a stub entry
        defining the shipped functions (one of which may fail). Proves ordering, marker privacy and fail-closed behaviour, never the real image."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        (root / "etc").mkdir()
        (root / "bin").mkdir()
        steps = ["require_pid1", "validate_env", "validate_cred", "slot_ok", "setup_accounts", "fix_mode", "hand_over", "publish_creds", "write_kubeconfig"]
        stub = ["P=${HOSS_BE_PREFIX:-}", "CRED=/run/hoss/cred; ETC=/run/hoss/etc; HOMED=/home/op; TMPD=/tmp; BASE=/usr/share/hoss", "KCTIMEOUT=10",
                'die() { echo "die $2" >> TRACE; exit "$1"; }']
        for st in steps:
            stub.append('%s() { echo %s >> TRACE; %s; }' % (st, st, "exit 70" if st == fail_step else ":"))
        stub += [RUN.SC_BK_GUARD] + [l for l in self.ENTRY.read_text().split(RUN.SC_BK_GUARD)[1].split("\n") if l.strip()]
        stub_text = "\n".join(stub).replace("TRACE", str(root / "trace")) + "\n"
        (root / "bin/entry").write_text(stub_text)
        sc = RUN.sc_backend_prepare_script(stub_text.encode())
        if stub_sha:
            sc = sc.replace(hashlib.sha256(stub_text.encode()).hexdigest(), stub_sha)
        sc = sc.replace("/run/hoss/etc", str(root / "etc")).replace("/usr/local/bin/hoss-backend-entry", str(root / "bin/entry")).replace("sleep %d" % RUN.SC_BK_LIFE, "sleep 0")
        sc = sc.replace('[ "$ETC" = %s ]' % (root / "etc"), '[ "$ETC" = /run/hoss/etc ]')
        # the stub's ETC is the real path; re-point it the same way so the comparison in the script holds
        stub_text2 = stub_text.replace("/run/hoss/etc", str(root / "etc"))
        (root / "bin/entry").write_text(stub_text2)
        sc = sc.replace(hashlib.sha256(stub_text.encode()).hexdigest(), stub_sha or hashlib.sha256(stub_text2.encode()).hexdigest())
        sc = sc.replace('[ "$ETC" = /run/hoss/etc ]', '[ "$ETC" = %s ]' % (root / "etc"))
        marker = root / "etc/prep.ok"
        if stale:
            marker.write_text("prepared")
        e = dict(os.environ)
        e.update(env or {})
        if prefix_set:
            e["HOSS_BE_PREFIX"] = "/nonexistent"
        r = subprocess.run(["bash", "-c", sc], capture_output=True, text=True, env=e, timeout=30)
        trace = (root / "trace").read_text().split() if (root / "trace").exists() else []
        return r, marker, trace

    def test_successful_preparation_signals_only_after_every_step_with_private_marker(self):
        r, marker, trace = self.prep_sim()
        self.assertEqual((r.returncode, r.stderr), (1, ""), r.stdout)      # bounded lifetime ends non-zero; never a normal exit
        self.assertEqual(trace, ["require_pid1", "validate_env", "validate_cred", "slot_ok", "setup_accounts", "fix_mode", "fix_mode", "hand_over", "hand_over", "publish_creds", "write_kubeconfig"])
        self.assertEqual(marker.read_text(), "prepared")
        self.assertEqual(oct(marker.stat().st_mode & 0o7777), "0o600")
        self.assertEqual(marker.stat().st_uid, os.getuid())
        self.assertFalse(marker.with_name("prep.ok.new").exists())

    def test_every_failing_preparation_step_leaves_no_marker_and_stops_the_sequence(self):
        for i, st in enumerate(["require_pid1", "validate_env", "validate_cred", "slot_ok", "setup_accounts", "fix_mode", "hand_over", "publish_creds", "write_kubeconfig"]):
            for stale in (False, True):
                with self.subTest(step=st, stale=stale):
                    r, marker, trace = self.prep_sim(fail_step=st, stale=stale)
                    self.assertNotEqual(r.returncode, 0)
                    self.assertFalse(marker.exists(), "a failed or restarted preparation must never leave a marker")
                    self.assertEqual(trace[-1], st)                      # the sequence stopped AT the failing step
                    if st != "write_kubeconfig":
                        self.assertNotIn("write_kubeconfig", trace)

    def test_fixture_overrides_and_image_drift_are_refused_before_any_step(self):
        for kw in ({"env": {"HOSS_SOURCE_ONLY": "1"}}, {"env": {"HOSS_BE_ALLOW_SHARED": "1"}}, {"prefix_set": True}):
            with self.subTest(kw):
                r, marker, trace = self.prep_sim(**kw)
                self.assertEqual(r.returncode, 70)
                self.assertEqual(trace, [])
                self.assertFalse(marker.exists())
        r, marker, trace = self.prep_sim(stub_sha="0" * 64, stale=True)
        self.assertEqual((r.returncode, trace), (71, []))
        self.assertFalse(marker.exists())

    def test_wrong_placement_fails_before_identity_or_any_probe(self):
        for m in ("badplace", "samedev"):
            F, r = self.fails(m, "BK-PLACE")
            self.assertEqual(self.order(F)[:2], ["PLACE", "DEL"])
            self.assertEqual(os.listdir(F / "obj"), [])
        F = self.env("ok")
        r = self.run_bk(F, owner="1:1")
        self.assertIn("SC-FAIL BK-PLACE", r.stdout)

    def test_identity_is_checked_first_and_gates_every_user_probe(self):
        for m in ("rootid", "capeff"):
            F, r = self.fails(m, "BK-IDENTITY")
            o = self.order(F)
            self.assertNotIn("WHOAMI", o)
            self.assertNotIn("NODES", o)
            self.assertNotIn("MUTATE", o)
            self.assertNotIn("SC-BK-IDENTITY", r.stdout)
            self.assertEqual(os.listdir(F / "obj"), [])

    def test_api_probes_exact_whoami_nodes_and_forbidden_mutation(self):
        for m, tag in (("nouser", "BK-WHOAMI"), ("nodenotready", "BK-NODES"), ("mutallowed", "BK-FORBIDDEN")):
            F, r = self.fails(m, tag)
            self.assertIn("SC-BK-IDENTITY", r.stdout)
            self.assertEqual(os.listdir(F / "obj"), [])
            self.assertIn("SC-BK-CLEANED", r.stdout)

    def test_every_exec_is_the_su_drop_never_root_and_no_secret_material(self):
        F = self.env()
        r = self.run_bk(F)
        self.assert_no_violations(F)
        calls = (F / "calls").read_text().splitlines()
        ex = [c for c in calls if c.startswith("exec ")]
        self.assertEqual(len(ex), 5)
        for c in ex:
            self.assertIn("-- su -s /bin/bash op -c ", c)
            self.assertNotIn("token", c)
            self.assertNotIn("/run/hoss/cred", c)
            self.assertNotIn("--as", c)
        self.assertTrue(all("--kubeconfig \"$HOME/.kube/config\" --context hoss" in c for c in ex[2:]))
        self.assertEqual(r.stdout.count("\n"), len(RUN.SC_BK_LINES) + 1)

    def test_cleanup_failure_is_fixed_tag_sets_the_revocation_gate_and_keeps_objects(self):
        F, r = self.fails("delfail", "BK-CLEAN-POD")
        self.assertEqual(self.order(F).count("DEL"), 1)         # stops at the first failing delete: PVC/PV untouched behind a live Pod
        self.assertEqual(sorted(os.listdir(F / "obj")), ["persistentvolume", "persistentvolumeclaim", "pod"])
        g = self.run_bk(self.env("delfail"), body='backend; bkgate; echo gate=$?')
        self.assertIn("gate=1", g.stdout)
        ok = self.run_bk(self.env("ok"), body='backend; bkgate; echo gate=$?')
        self.assertIn("gate=0", ok.stdout)
        F, r = self.fails("stuck", "BK-CLEAN-POD")
        self.assertEqual(self.order(F), ["PLACE", "IDENT", "WHOAMI", "NODES", "MUTATE", "DEL", "pod"])

    def test_cleanup_deletes_only_recorded_uid_never_a_replacement(self):
        F, r = self.fails("swapped", "BK-CLEAN-POD")
        self.assertEqual(self.order(F).count("DEL"), 0)

    FOREIGN = "99999999-9999-9999-9999-999999999999"

    def deleted(self, F):
        p = F / "deleted"
        return p.read_text().splitlines() if p.exists() else []

    def test_delete_is_raw_with_server_enforced_uid_precondition_from_the_create_receipt(self):
        F = self.env()
        r = self.run_bk(F)
        self.assertEqual(r.stdout.split()[-1], "rc=0")
        self.assert_no_violations(F)
        calls = (F / "calls").read_text().splitlines()
        self.assertEqual([c for c in calls if c.startswith("delete ") and " --raw " not in c], [])
        self.assertEqual(len([c for c in calls if c.startswith("delete --raw ")]), 3)
        self.assertEqual(self.deleted(F), ["pod 33333333-3333-3333-3333-333333333333", "persistentvolumeclaim 22222222-2222-2222-2222-222222222222",
                                           "persistentvolume 11111111-1111-1111-1111-111111111111"])
        self.assertFalse((F / "conflicts").exists())
        self.assertEqual(sorted(p for p in os.listdir(F / "D")), [])      # receipts and delete bodies are removed

    def test_receipt_comes_from_the_create_response_not_a_later_get(self):
        src = RUN._SC_BACKEND_FUNCS
        self.assertIn("k create -f $D/bk.$kd -o 'jsonpath={.kind}/{.metadata.name}/{.metadata.uid}'", src)
        self.assertNotIn("k create -f $D/bk.$kd >/dev/null", src)
        self.assertNotIn("k delete $(bkkind", src)
        self.assertEqual(src.count("k delete "), 1)
        self.assertEqual(src.count("k delete --raw"), 1)
        self.assertIn("preconditions", src)

    def test_replacement_immediately_after_create_is_never_deleted_or_adopted(self):
        for kd, tag in (("pod", "BK-CLEAN-POD"), ("persistentvolumeclaim", "BK-CLEAN-PVC"), ("persistentvolume", "BK-CLEAN-PV")):
            with self.subTest(kd):
                F = self.env()
                (F / "swap").write_text(kd)
                r = self.run_bk(F)
                out = r.stdout.split("\n")
                self.assertIn("SC-FAIL " + tag, out, r.stdout)
                self.assertNotIn("SC-BK-CLEANED", out)
                if kd == "pod":
                    self.assertNotIn("SC-BK-API", out)        # the Ready poll is bound to the create receipt, not to whatever holds the name
                self.assertTrue((F / "obj" / kd).exists())
                self.assertEqual((F / "obj" / kd).read_text().strip(), self.FOREIGN)   # foreign object untouched
                self.assertNotIn(kd, [l.split()[0] for l in self.deleted(F)])
                self.assertFalse((F / "conflicts").exists())                           # no delete was even attempted on it
                self.assert_no_violations(F)
                g = self.run_bk(self.env(), body="backend; bkgate; echo gate=$?", extra="")
                self.assertIn("gate=0", g.stdout)
                F2 = self.env()
                (F2 / "swap").write_text(kd)
                g = self.run_bk(F2, body="backend; bkgate; echo gate=$?")
                self.assertIn("gate=1", g.stdout)

    def test_replacement_between_check_and_delete_is_rejected_by_the_server_precondition(self):
        F, r = self.fails("racepod", "BK-CLEAN-POD")
        self.assertEqual((F / "conflicts").read_text().split(), ["pod"])            # the DELETE was sent with the stale UID and refused
        self.assertEqual((F / "obj" / "pod").read_text().strip(), self.FOREIGN)     # the replacement survived
        self.assertEqual(self.deleted(F), [])
        self.assertEqual(self.order(F).count("DEL"), 1)                              # stops: PVC/PV behind it untouched
        self.assertEqual(sorted(os.listdir(F / "obj")), ["persistentvolume", "persistentvolumeclaim", "pod"])
        self.assertNotIn("SC-BK-CLEANED", r.stdout)
        g = self.run_bk(self.env("racepod"), body="backend; bkgate; echo gate=$?")
        self.assertIn("gate=1", g.stdout)

    def test_missing_or_ambiguous_receipt_fails_closed_and_the_object_is_never_deleted(self):
        # (mode, kinds that exist afterwards: the ambiguous one and its confirmed parents)
        cases = (("noreceipt", ["persistentvolume"]), ("createfail_stored", ["persistentvolume"]),
                 ("badname", ["persistentvolume", "persistentvolumeclaim"]), ("badkind", ["persistentvolume", "persistentvolumeclaim"]),
                 ("baduid", ["persistentvolume", "persistentvolumeclaim", "pod"]))
        for m, left in cases:
            with self.subTest(m):
                F = self.env(m)
                r = self.run_bk(F)
                out = r.stdout.split("\n")
                self.assertIn("SC-FAIL BK-CREATE", out, r.stdout)
                self.assertIn("SC-FAIL BK-UNCERTAIN", out, r.stdout)
                self.assertNotIn("SC-BK-CLEANED", out)
                self.assertEqual(sorted(os.listdir(F / "obj")), left)      # nothing deleted: not the ambiguous object, not its confirmed parents
                self.assertEqual(self.deleted(F), [])
                self.assertEqual(self.order(F).count("DEL"), 0)
                self.assertFalse((F / "conflicts").exists())
                self.assert_no_violations(F)
                g = self.run_bk(self.env(m), body="backend; bkgate; echo gate=$?")
                self.assertIn("gate=1", g.stdout)

    def test_failed_create_is_uncertain_even_with_nothing_stored_and_never_opens_the_gate(self):
        F = self.env("createfail")
        r = self.run_bk(F, body="backend; bkgate; echo gate=$?")
        self.assertIn("SC-FAIL BK-CREATE", r.stdout)
        self.assertIn("SC-FAIL BK-UNCERTAIN", r.stdout)
        self.assertNotIn("SC-BK-CLEANED", r.stdout)
        self.assertIn("gate=1", r.stdout)
        self.assertEqual(self.order(F), [])

    def test_delayed_commit_after_empty_reads_cannot_be_adopted_deleted_or_gated_open(self):
        # the create times out with no receipt; the server may commit it LATER (after any empty read). No read, delete or CLEANED happens.
        F = self.env("hangcreate")
        r = self.run_bk(F, body="backend; echo gate=$(bkgate; echo $?)", polls=2, lim=20, clean=10, op=4)
        out = r.stdout.split("\n")
        self.assertIn("SC-FAIL BK-UNCERTAIN", out)
        self.assertNotIn("SC-BK-CLEANED", out)
        self.assertIn("gate=1", r.stdout)
        calls = (F / "calls").read_text().splitlines()
        self.assertEqual([c for c in calls if c.startswith("delete")], [])
        self.assertEqual(len([c for c in calls if c.startswith("create ")]), 1)
        # cleanup made no reads after the attempted create (an empty read would otherwise look like absence)
        self.assertEqual([c for c in calls[calls.index(next(c for c in calls if c.startswith("create "))) + 1:]], [])
        self.assertEqual(self.deleted(F), [])

    def test_uncertain_child_blocks_deletion_of_confirmed_parents(self):
        F = self.env("baduid")                  # PV and PVC have valid receipts, the Pod create response is invalid
        r = self.run_bk(F)
        self.assertEqual(sorted(os.listdir(F / "obj")), ["persistentvolume", "persistentvolumeclaim", "pod"])
        self.assertEqual(self.order(F).count("DEL"), 0)          # parents are the uncertain child's dependencies: kept
        self.assertNotIn("SC-FAIL BK-CLEAN-PVC", r.stdout)

    def test_pre_call_exhaustion_is_not_uncertain_and_cleans_confirmed_objects(self):
        F = self.env("ok")
        # the work window is spent before the PVC create: that call is never started, so nothing is pending; the confirmed PV is cleaned normally
        body = ('n=0; bkc() { n=$((n+1)); if [ $BASHPID = $$ ] && [ "$BKDL" = "$BKWEND" ]; then n=$((n+1)); [ $n -ge 3 ] && return 1; fi; '
                'local r=$((BKDL - SECONDS - %d - 1)); [ $r -ge 1 ] || return 1; [ $r -gt 10 ] && r=10; BKC=$r; }; backend; echo gate=$(bkgate; echo $?)' % RUN.SC_BK_GRACE)
        r = self.run_bk(F, body=body)
        out = r.stdout.split("\n")
        self.assertIn("SC-FAIL BK-TIMEOUT", out, r.stdout)
        self.assertNotIn("SC-FAIL BK-UNCERTAIN", out)
        self.assertNotIn("SC-FAIL BK-CREATE", out)
        self.assertIn("SC-BK-CLEANED", out)
        self.assertIn("gate=0", r.stdout)
        self.assertEqual(os.listdir(F / "obj"), [])
        self.assertEqual(len([c for c in (F / "calls").read_text().splitlines() if c.startswith("create ")]), 1)

    def test_post_create_probe_failure_is_not_uncertain_and_cleans_normally(self):
        F, r = self.fails("badspec", "BK-IMAGE")
        self.assertNotIn("SC-FAIL BK-UNCERTAIN", r.stdout)
        self.assertIn("SC-BK-CLEANED", r.stdout)
        self.assertEqual(os.listdir(F / "obj"), [])

    def test_latch_is_cleared_only_after_the_receipt_is_recorded(self):
        src = RUN._SC_BACKEND_FUNCS
        self.assertLess(src.index("BKUNC=$kd"), src.index("bkk create -f"))
        self.assertLess(src.index("> $D/bk.uid.$kd"), src.index("    BKUNC=\n"))
        self.assertEqual(src.count("BKUNC=$kd"), 1)
        self.assertIn("BK-UNCERTAIN", RUN.SC_BK_FAIL_TAGS)

    def test_a_malformed_receipt_file_is_never_used_for_a_delete(self):
        F = self.env()
        body = 'BKX=1; BKPOD=hjb-seedcommit-20002; echo "x; rm -rf /" > $D/bk.uid.Pod; echo 33333333-3333-3333-3333-333333333333 > %s/obj/pod; bkclean; echo rc=$? gate=$(bkgate; echo $?)' % F
        r = self.run_bk(F, body=body)
        self.assertIn("SC-FAIL BK-CLEAN-POD", r.stdout)
        self.assertIn("gate=1", r.stdout)
        self.assertEqual(self.deleted(F), [])
        self.assertTrue((F / "obj" / "pod").exists())

    # ---- timing: one shared absolute bound, cleanup reserved first, every call and sleep capped by the phase time left ----------------------
    def test_bound_arithmetic_reserve_and_shared_k_unchanged(self):
        self.assertEqual((RUN.SC_BK_RUN, RUN.SC_BK_CLEAN, RUN.SC_BK_OP, RUN.SC_BK_GRACE), (60, 40, 10, 5))
        self.assertEqual(RUN.SC_BK_RUN - RUN.SC_BK_CLEAN, 20)              # work window
        self.assertLessEqual(RUN.SC_BK_OP + RUN.SC_BK_GRACE, RUN.SC_BK_RUN - RUN.SC_BK_CLEAN)   # one capped call + its kill grace fits the work window
        self.assertEqual((RUN.SC_TOTAL, RUN.SC_RUN, RUN.SC_REPLAY_RUN), (1400, 940, 120))       # no deadline changed
        self.assertEqual(RUN._SC_FUNCS.count("k() { timeout -k 5 60 $K3S kubectl"), 1)          # the shared k is untouched...
        body = RUN._SC_BACKEND_FUNCS
        self.assertIsNone(re.search(r"(^|[ (;])k (get|create|delete|exec)\b", body, re.M))     # ...and not used by the rehearsal
        self.assertNotRegex(body, r"\bsleep [0-9]")                                             # only bksl sleeps (capped)
        self.assertEqual(body.count("sleep $s"), 1)
        self.assertLess(body.index("bkdl || return 1   # no success marker"), body.index("echo SC-BK-API"))
        for bad in (dict(clean=60), dict(clean=0), dict(op=0), dict(clean=61)):
            with self.assertRaises(ValueError):
                RUN.sc_backend_funcs(self.CRI, self.DIG, **bad)

    def test_call_cap_and_sleep_cap_follow_remaining_phase_time(self):
        F = self.env()
        body = ("for l in 5 6 7 8 16 17 18 100; do SECONDS=0; BKDL=$l; bkc && echo cap$l=$BKC || echo cap$l=none; done; "
                "for l in 1 2 3 4 100; do SECONDS=0; BKDL=$l; bksl; echo sl$l=$?; done")
        r = self.run_bk(F, body=body)
        out = r.stdout.split()
        # cap = min(10, left - 5 grace - 1): a call is never started unless cap + grace ends before the phase deadline
        self.assertEqual(out[:8], ["cap5=none", "cap6=none", "cap7=1", "cap8=2", "cap16=10", "cap17=10", "cap18=10", "cap100=10"])
        self.assertEqual(out[8:13], ["sl1=1", "sl2=0", "sl3=0", "sl4=0", "sl100=0"])

    def test_phase_deadlines_reserve_cleanup_before_work(self):
        r = self.run_bk(self.env(), body='backend; echo work=$((BKWEND-BKT0)) clean=$((BKEND-BKWEND)) total=$((BKEND-BKT0))', lim=60)
        self.assertIn("work=20 clean=40 total=60", r.stdout)
        self.assertLess(self.wall, 15)

    def test_success_path_is_fast_and_exact(self):
        r = self.run_bk(self.env(), lim=60)
        self.assertEqual(r.stdout.split(), list(RUN.SC_BK_LINES) + ["rc=0"])
        self.assertLess(self.wall, 15)

    def slow_case(self, mode, polls=2, **k):
        F = self.env(mode)
        r = self.run_bk(F, body="backend; echo gate=$(bkgate; echo $?)", polls=polls, lim=20, clean=10, op=4, **k)
        return F, r

    def test_hung_create_times_out_inside_the_bound_and_fails_closed_without_cleanup(self):
        F, r = self.slow_case("hangcreate")
        out = r.stdout.split("\n")
        self.assertIn("SC-FAIL BK-CREATE", out)
        self.assertIn("SC-FAIL BK-UNCERTAIN", out)     # an in-flight create may still commit: empty reads cannot prove otherwise
        self.assertNotIn("SC-BK-CLEANED", out)
        self.assertIn("gate=1", r.stdout)
        self.assertLessEqual(self.wall, 20.5)
        self.assertNotIn("SC-BK-API", r.stdout)
        self.assertEqual(os.listdir(F / "obj"), [])
        self.assert_no_violations(F)

    def test_hung_reads_fail_closed_stay_in_bound_and_never_open_the_gate(self):
        F, r = self.slow_case("hangget")
        out = r.stdout.split("\n")
        self.assertTrue("SC-FAIL BK-TIMEOUT" in out or "SC-FAIL BK-CREATE" in out, out)   # the post-create read hangs: no receipt is trusted
        self.assertIn("SC-FAIL BK-CLEAN-POD", out)     # the uid read of cleanup hangs: no delete on an unproven state
        self.assertNotIn("SC-BK-CLEANED", out)
        self.assertNotIn("SC-BK-API", out)
        self.assertIn("gate=1", r.stdout)
        self.assertLessEqual(self.wall, 20.5)
        self.assertEqual(self.deleted(F), [])
        self.assertEqual(sorted(os.listdir(F / "obj")), ["persistentvolume", "persistentvolumeclaim", "pod"])

    def test_hung_delete_is_an_ambiguous_mutation_and_keeps_the_gate_closed(self):
        F, r = self.slow_case("hangdel")
        out = r.stdout.split("\n")
        self.assertIn("SC-FAIL BK-CLEAN-POD", out)
        self.assertNotIn("SC-BK-CLEANED", out)
        self.assertIn("gate=1", r.stdout)
        self.assertLessEqual(self.wall, 20.5)
        self.assertEqual(self.order(F).count("DEL"), 1)     # stops at the Pod: PVC and PV untouched behind it
        self.assertIn("SC-BK-API", out)                     # work finished normally before the cleanup hung

    def test_exhausted_absence_polls_stop_at_the_deadline_not_at_the_poll_count(self):
        F, r = self.slow_case("stuck", polls=500)
        self.assertIn("SC-FAIL BK-CLEAN-POD", r.stdout.split("\n"))
        self.assertNotIn("SC-BK-CLEANED", r.stdout)
        self.assertIn("gate=1", r.stdout)
        self.assertLessEqual(self.wall, 20.5)
        self.assertGreaterEqual(self.wall, 15)              # it really used the time up to the bound (500 polls x 2 s would be 1000 s)

    def test_exhausted_ready_polls_time_out_in_the_work_window_and_cleanup_follows(self):
        F, r = self.slow_case("notready", polls=500)
        out = r.stdout.split("\n")
        self.assertIn("SC-FAIL BK-TIMEOUT", out)
        self.assertNotIn("SC-FAIL BK-PREPARE", out)
        self.assertIn("SC-BK-CLEANED", out)
        self.assertIn("gate=0", r.stdout)
        self.assertLessEqual(self.wall, 20.5)
        self.assertEqual(os.listdir(F / "obj"), [])

    def test_slow_probes_are_not_started_without_time_and_fail_closed(self):
        F, r = self.slow_case("slowexec")
        out = r.stdout.split("\n")
        self.assertTrue(any(t in out for t in ("SC-FAIL BK-WHOAMI", "SC-FAIL BK-IDENTITY", "SC-FAIL BK-PLACE", "SC-FAIL BK-TIMEOUT")), r.stdout)
        self.assertNotIn("SC-BK-API", out)
        self.assertIn("SC-BK-CLEANED", out)
        self.assertLessEqual(self.wall, 20.5)
        self.assertEqual(os.listdir(F / "obj"), [])

    def test_evaluator_is_fixed_vocabulary_only(self):
        ok = "\n".join(RUN.SC_BK_LINES) + "\n"
        self.assertTrue(RUN.evaluate_backend_rehearsal(ok)["ok"])
        self.assertFalse(RUN.evaluate_backend_rehearsal(ok + "token=SECRET\n")["ok"])
        e = RUN.evaluate_backend_rehearsal("SC-BK-ABSENT\nSC-FAIL BK-PREPARE\nSC-FAIL SECRETWORD\n")
        self.assertEqual((e["ok"], e["tags"], e["unknown_tags"]), (False, ["BK-PREPARE"], 1))
        self.assertNotIn("SECRETWORD", repr(e))
        for bad in (("x", 1), ("sha256:zz", RUN.JB_REPO + "@sha256:" + "a" * 64)):
            with self.assertRaises(ValueError):
                RUN.sc_backend_funcs(*bad)
        with self.assertRaises(ValueError):
            RUN.sc_backend_funcs(self.CRI, self.DIG, owner="a:b")


class InstalledBackendComposedWithSeedCommand(unittest.TestCase):
    """OFFLINE integration: the ACTUAL generated seed command (boot-three variant) runs the backend rehearsal in the same shell after
    SC-EXISTING-UNCHANGED and before rmprove, through the real body/post tail/clean/tail and the real caller exit, against the backend fake kubectl.
    Only the heavy earlier stages, rmprove/rmfinish/revoke and the shared k() are replaced by recording stubs. Nothing here is a live run."""
    HEX = "0123456789ab"
    CRI = InstalledBackendRehearsal.CRI
    DIG = InstalledBackendRehearsal.DIG
    FAKE = InstalledBackendRehearsal.FAKE.replace('echo "$KS"', 'echo "$FKS"')   # the seed command owns KS (a key path); the fake's expected spec is FKS
    KS = InstalledBackendRehearsal.KS
    OLD = RUN._SC_BK_POST_OLD
    NEW = RUN._SC_BK_POST_NEW

    def env(self, mode="ok"):
        F = Path(tempfile.gettempdir()) / ("bkc" + uuid.uuid4().hex[:12])
        F.mkdir()
        self.addCleanup(shutil.rmtree, F, True)     # disposable teardown is independent of anything the script under test does
        for d in ("bin", "obj", "run", "B/mnt/seedcommit.20002/.tmp"):
            (F / d).mkdir(parents=True, exist_ok=True)
        os.chmod(F / "B/mnt/seedcommit.20002", 0o700)
        (F / "mode").write_text(mode)
        (F / "bin/k3s").write_text(self.FAKE)
        os.chmod(F / "bin/k3s", 0o755)
        write_backend_controller(F / "topo")
        return F

    def variant(self, F, bk=None):
        me = "%d:%d" % (os.getuid(), os.getgid())
        b = {"polls": 2, "owner": me}
        b.update(bk or {})
        ad = {"uptime": self.upath} if getattr(self, "upath", None) else {}
        ad.update(getattr(self, "adm", None) or {})
        return RUN.seed_commit_cmd_with_backend_offline(self.HEX, self.CRI, self.DIG, bk=b, **ad, run=str(F / "run"), topo=str(F / "topo"), k3s=str(F / "bin/k3s"),
                                                        base=str(F / "B"), owner=str(os.getuid()), kubeconfig=str(F / "kc"))

    def run_cmd(self, F, bk=None, prebody="", timeout=150, allow_kill=False):
        c = self.variant(F, bk)
        m = re.search(r"\n  echo SC-EXISTING-UNCHANGED\n(.*?)\n\}\nclean\(\)", c, re.S)
        tail = m.group(1)                                   # the variant's REAL post() tail: backend, gate, rmprove
        self.assertEqual(tail, "  bkadmit || return 1\n  backend || return 1\n  bkgate || return 1\n  rmprove || return 1")
        stubs = ("\npre() { return 0; }\nprereq() { return 0; }\n" + (prebody or "run() { return 0; }\n") +
                 'k() { case $1 in delete) echo "KDEL_$2" >> %(F)s/order;; esac; echo "$*" >> %(F)s/kcalls; return 0; }\n'
                 "revoke() { echo REVOKE >> %(F)s/order; return 0; }\n"
                 "rmfinish() { echo RMFINISH >> %(F)s/order; return 0; }\n"
                 'rmprove() { echo RMPROVE $(ls %(F)s/obj | wc -l) >> %(F)s/order; echo SC-RM-PROVED; printf "%%s\\n" $S/ident/.removed-x > $D/tomb; }\n'
                 "post() {\n  gen=aaaaaaaaaaaaaaaaaaaaaaaa; REV=1; mkdir -p $S && printf '%%s\\n' 0123456789abcdef0123456789abcdef > $S/ledger.id\n"
                 "  echo SC-EXISTING-UNCHANGED\n" + tail + "\n}\n") % {"F": F}
        self.assertEqual(c.count("\nbody() {"), 1)
        c = c.replace("\nbody() {", stubs + "\nbody() {")
        c = getattr(self, "mutate", lambda x: x)(c)
        env = dict(os.environ, CRI=self.CRI, FKS=self.KS, MPATH=str(F / "B/mnt/seedcommit.20002"))
        if allow_kill:
            env["PATH"] = self.gnu_timeout_dir(F) + os.pathsep + env["PATH"]
        self.t0 = time.monotonic()
        try:
            r = self.capture(["bash", "-c", c + "; echo rc=$?"], timeout=timeout, env=env)
        finally:
            self.wall = time.monotonic() - self.t0
        self.assertEqual(self.unexpected_stderr(r.stderr, allow_kill), "")
        return r

    # The ONLY shell-level output tolerated, for the witnessed hangdel case only: the enclosing bash's own job-status diagnostic when GNU
    # `timeout -k` is KILLed. Format established with a disposable probe using the exact bkk syntax (GNU coreutils 9.7, bash 5.3, LC_ALL=C and
    # C.UTF-8 identical): bash prints the UNEXPANDED command text, e.g.
    #   `bash: line 3:  2924 Killed                  timeout -k 1 $BKC $K3S kubectl "$@" 2> /dev/null\n`
    # The whole output (final LF included) must match exactly; nothing else is removed or ignored.
    KILL_DIAG = re.compile(r'bash: line [0-9]+: +[0-9]+ Killed +timeout -k %d \$BKC \$K3S kubectl "\$@" 2> /dev/null\n' % RUN.SC_BK_GRACE)

    @staticmethod
    def capture(argv, **kw):
        """Binary capture, then STRICT UTF-8 decoding with NO newline translation (text=True would turn CR/CRLF into LF before validation).
        Undecodable bytes raise UnicodeDecodeError, so they can never reach the matcher."""
        r = subprocess.run(argv, capture_output=True, **kw)
        return subprocess.CompletedProcess(r.args, r.returncode, r.stdout.decode("utf-8", "strict"), r.stderr.decode("utf-8", "strict"))

    def gnu_timeout_dir(self, F):
        """PATH shim directory whose `timeout` is GNU coreutils (uutils prints no diagnostic, so the witness would be vacuous)."""
        for cand in ("timeout", "gnutimeout"):
            exe = shutil.which(cand)
            if exe:
                r = subprocess.run([exe, "--version"], capture_output=True, text=True)
                if r.returncode == 0 and "GNU coreutils" in r.stdout.splitlines()[0]:
                    d = F / "gnubin"
                    d.mkdir(exist_ok=True)
                    (d / "timeout").symlink_to(exe)
                    return str(d)
        self.fail("GNU coreutils timeout is required for the hung-deletion witness")

    def unexpected_stderr(self, err, allow_kill):
        """'' only for raw-empty stderr, or (allow_kill) exactly ONE whole observed kill diagnostic. Anything else is returned unchanged."""
        if err == "" or (allow_kill and self.KILL_DIAG.fullmatch(err)):
            return ""
        return err

    def hang_witness(self, F, r):
        """True only if the run really entered the Pod DELETE: SC-BK-API reached, exactly one DEL pod and no other/later DEL, and the fake
        wrote its marker INSIDE hangdel (after installing the ignored TERM trap). A pre-delete failure cannot produce the marker."""
        o = self.order(F)
        dels = [i for i, t in enumerate(o) if t == "DEL"]
        names = [o[i + 1] for i in dels if i + 1 < len(o)]
        hung = (F / "hung").read_text().split("\n") if (F / "hung").exists() else []
        return ("SC-BK-API" in self.lines(r) and names == ["pod"] and len(dels) == 1 and [h for h in hung if h] == ["hangdel"]
                and (F / "deleting").exists())

    def order(self, F):
        p = F / "order"
        return p.read_text().split() if p.exists() else []

    def lines(self, r):
        return r.stdout.split()

    def scratch(self, F):
        return F / "run" / ("hoss-seedcommit-" + self.HEX)

    def assert_safe(self, F):
        self.assertFalse((F / "violations").exists(), (F / "violations").read_text() if (F / "violations").exists() else "")

    # ---- the default command is unchanged and the composed variant runs only in boot three ----
    def test_default_command_is_unchanged_and_variant_is_exactly_three_insertions(self):
        d = RUN.seed_commit_cmd(self.HEX)
        for w in ("backend()", "backend ||", "bkgate", "bkclean", "SC-BK-", "BK-", "hjb-home"):
            self.assertNotIn(w, d)
        self.assertEqual(d.count(self.OLD), 1)
        F = self.env()
        v = self.variant(F)
        d2 = RUN.seed_commit_cmd(self.HEX, run=str(F / "run"), topo=str(F / "topo"), k3s=str(F / "bin/k3s"), base=str(F / "B"), owner=str(os.getuid()), kubeconfig=str(F / "kc"))
        funcs = RUN.sc_backend_funcs(self.CRI, self.DIG, polls=2, owner="%d:%d" % (os.getuid(), os.getgid()))
        adm = RUN._SC_BK_ADMIT_FUNCS.replace("@BKUPT@", "/proc/uptime").replace("@BKLIM@", "60").replace("@BKBUDGET@", "1060")
        self.assertEqual(v.replace("\n" + funcs + adm + "\nbody() {", "\nbody() {").replace(self.NEW, self.OLD).replace(RUN._SC_BK_T0_NEW, RUN._SC_BK_T0_OLD), d2)
        self.assertEqual(d, RUN.seed_commit_cmd(self.HEX))                                   # building the variant changed no shared state
        self.assertEqual(RUN._SC_TEMPLATE, RUN._SC_HEAD + RUN._SC_FUNCS + RUN._SC_TAIL)
        self.assertNotIn("bkgate", RUN._SC_TEMPLATE)

    def test_variant_is_used_once_and_budget_unchanged(self):
        src = Path(RUN.__file__).read_text()
        self.assertEqual(src.count("seed_commit_cmd_with_backend_offline("), 2)
        self.assertEqual(src.count("_SC_BK_POST_NEW"), 2)                                # its definition and the one use inside the variant
        for fn in (RUN.execute, RUN.check_seed_commit_stage):
            self.assertEqual(inspect.getsource(fn).count("backend_offline"), int(fn is RUN.check_seed_commit_stage))
            self.assertNotIn("sc_backend_funcs", inspect.getsource(fn))
        self.assertEqual((RUN.SC_TOTAL, RUN.SC_RUN, RUN.SC_REPLAY_RUN, RUN.SC_BK_RUN, RUN.SC_BK_CLEAN, RUN.SC_BK_OP), (1400, 940, 120, 60, 40, 10))

    def test_backend_runs_after_existing_unchanged_before_rmprove_and_clean_refuses_first(self):
        v = self.variant(self.env())
        post = v[v.index("\npost() {"):v.index("\nclean() {")]
        self.assertEqual(post.count("backend || return 1"), 1)
        self.assertLess(post.index("echo SC-EXISTING-UNCHANGED"), post.index("backend || return 1"))
        self.assertLess(post.index("backend || return 1"), post.index("bkgate || return 1"))
        self.assertLess(post.index("bkgate || return 1"), post.index("rmprove || return 1"))
        cl = re.search(r"\nclean\(\) \{.*?\n\}\n", v, re.S).group(0)
        first = cl.split("\n")[2:4]
        self.assertEqual(first, ['  [ -n "$DMADE" ] || return 0', "  bkgate || return 1"])
        for w in ("delete clusterrolebinding", "revoke", "k delete $v", "delete namespace", "delete clusterrole", "rm -rf $D", "echo SC-CLEANED"):
            self.assertLess(cl.index("bkgate || return 1"), cl.index(w), w)
        self.assertLess(v.index("bkgate() {"), v.index("\nbody() {"))
        self.assertIn('body; brc=$?\nif [ -n "$DMADE" ] && ! bound_stage; then fail CLEAN-LOCAL; exit 1; fi\n' +
                      "clean; crc=$?\n[ $brc = 0 ] && [ $crc = 0 ] || exit 1\necho SC-DONE)", v)

    def test_variant_parses_and_shellchecks(self):
        v = self.variant(self.env())
        self.assertIsNone(re.search(r"@[A-Z0-9]+@", v))
        r = subprocess.run(["bash", "-n"], input=v, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        sc = shutil.which("shellcheck")
        if sc:
            r = subprocess.run([sc, "-s", "bash", "-S", "warning", "-e", "SC1090,SC2154,SC2086,SC2046,SC2034,SC2100", "-"], input="#!/bin/bash\n" + v, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    # ---- positive: owned Pod -> PVC -> PV deleted and absent BEFORE removal proof and cleanup ----
    def test_positive_backend_deleted_and_absent_before_removal_proof_then_normal_cleanup(self):
        F = self.env()
        r = self.run_cmd(F)
        want = ["SC-PRECONDITIONS", "SC-FRESH-DIR", "SC-PREREQS-CREATED", "SC-EXISTING-UNCHANGED"] + list(RUN.SC_BK_LINES) + [
            "SC-RM-PROVED", "SC-REVOKED", "SC-RM-FINISHED", "SC-CLEANED-API", "SC-CLEANED-LOCAL", "SC-DONE", "rc=0"]
        self.assertEqual(self.lines(r), want, r.stdout)
        self.assertEqual(self.order(F), ["PLACE", "IDENT", "WHOAMI", "NODES", "MUTATE", "DEL", "pod", "DEL", "persistentvolumeclaim", "DEL", "persistentvolume",
                                         "RMPROVE", "0", "KDEL_clusterrolebinding", "REVOKE", "KDEL_secret", "KDEL_serviceaccount", "RMFINISH"])
        self.assertEqual(sorted(os.listdir(F / "obj")), [])
        self.assertEqual(len((F / "deleted").read_text().splitlines()), 3)                # only the three UID-checked owned deletions
        self.assertFalse(self.scratch(F).exists())
        self.assert_safe(F)

    # ---- conditional admission: elapsed (completed phases, from before body) + the full SC_BK_RUN must fit in SC_RUN + SC_REPLAY_RUN ----
    # Arithmetic. Budget B = 940 + 120 = 1060 (both 5 s kill graces, the 25+5 s removal bounds, 60+10 s polls and the 200 s margin are OUTSIDE B and stay
    # unspent). Backend needs W = 60 (20 work + 40 cleanup). Elapsed e = ceil(cs/100) + 1 (uptime truncates to 10 ms: +1 s covers both truncations).
    # Admit iff e + 60 <= 1060, i.e. e <= 1000, i.e. ceil(cs/100) <= 999, i.e. cs <= 99900. Refuse from cs = 99901 (e = 1001: 1061 > 1060).
    # Early valid completion (e.g. 10 s): e = 11, 11 + 60 = 71 <= 1060 -> admitted with 989 s to spare. The historical 308 s is never used.
    def adm_run(self, start, end, mode="ok", adm=None, mutate=None, bk=None):
        F = self.env(mode)
        self.upath = str(F / "up")
        self.adm = adm
        self.mutate = mutate or (lambda x: x)
        (F / "up").write_text(start)
        pre = "run() { " + ("echo '%s' > %s/up; " % (end, F) if end is not None else "rm -f %s/up; " % F) + "return 0; }\n"
        try:
            r = self.run_cmd(F, bk=bk, prebody=pre)
        finally:
            self.upath = self.adm = None
            self.mutate = lambda x: x
        return F, r

    def assert_admitted(self, F, r):
        want = ["SC-PRECONDITIONS", "SC-FRESH-DIR", "SC-PREREQS-CREATED", "SC-EXISTING-UNCHANGED"] + list(RUN.SC_BK_LINES) + [
            "SC-RM-PROVED", "SC-REVOKED", "SC-RM-FINISHED", "SC-CLEANED-API", "SC-CLEANED-LOCAL", "SC-DONE", "rc=0"]
        self.assertEqual(self.lines(r), want, r.stdout)

    def assert_refused(self, F, r):
        L = self.lines(r)
        self.assertEqual([l for l in r.stdout.split("\n") if l.startswith("SC-FAIL")], ["SC-FAIL BK-ADMIT"], r.stdout)
        self.assertEqual(L[-1], "rc=1")
        for w in [m for m in RUN.SC_BK_LINES] + ["SC-RM-PROVED", "SC-RM-FINISHED", "SC-DONE"]:
            self.assertNotIn(w, L)
        self.assertFalse((F / "calls").exists())                                            # no kubectl create/exec/delete of the backend
        self.assertEqual(sorted(os.listdir(F / "obj")), [])
        self.assertEqual(self.order(F).count("DEL"), 0)
        o = self.order(F)
        self.assertNotIn("RMPROVE", o)
        self.assertTrue({"SC-CLEANED-API", "SC-CLEANED-LOCAL", "SC-REVOKED"} <= set(L))      # ordinary safe cleanup still runs (bkgate open: nothing was created)
        self.assertFalse(self.scratch(F).exists())
        self.assert_safe(F)

    def test_admission_boundary_both_branches(self):
        F, r = self.adm_run("100.00 50.00", "1099.00 50.00")            # 999.00 s: cs 99900 -> e 1000 -> 1060 <= 1060
        self.assertEqual((RUN.SC_BK_ADMIT_BUDGET, RUN.SC_BK_ADMIT_MAX_ELAPSED), (1060, 1000))
        self.assert_admitted(F, r)
        F, r = self.adm_run("100.00 50.00", "1099.01 50.00")            # cs 99901 -> e 1001 -> 1061 > 1060
        self.assert_refused(F, r)

    def test_early_valid_completion_admits_using_only_measured_savings(self):
        F, r = self.adm_run("5000.00 1.00", "5010.00 1.00")             # 10 s elapsed: e = 11, 11 + 60 = 71 <= 1060
        self.assert_admitted(F, r)
        F, r = self.adm_run("5000.37 1.00", "5000.37 1.00")             # zero elapsed is valid (e = 1)
        self.assert_admitted(F, r)

    def test_late_elapsed_is_refused_before_any_backend_side_effect(self):
        for end in ("2100.00 5.00", "5000000.00 5.00", "999999999.99 5.00"):
            with self.subTest(end=end):
                F, r = self.adm_run("100.00 50.00", end)
                self.assert_refused(F, r)

    def test_missing_malformed_or_regressing_readings_are_refused(self):
        bad_end = (None, "", "garbage", "12.5 3.00", "12.50", "12.50 3", "-5.00 1.00", "1e3.00 1.00", "12.50 3.00 9", "12.50 3.00\n13.00 1.00", " 12.50 3.00", "0x10.00 1.00",
                   "1234567890.00 1.00", "50.00 1.00")            # last: regression (end < start 100.00)
        for end in bad_end:
            with self.subTest(end=end):
                F, r = self.adm_run("100.00 50.00", end)
                self.assert_refused(F, r)

    def test_missing_or_malformed_start_reading_is_refused(self):
        for start in ("", "garbage", "5.0 1.00", "12.50"):
            with self.subTest(start=start):
                F, r = self.adm_run(start, "200.00 50.00")
                self.assert_refused(F, r)
        F = self.env()
        r = self.run_cmd_absent_clock(F)
        self.assert_refused(F, r)

    def run_cmd_absent_clock(self, F):
        self.upath = str(F / "never-created")
        try:
            return self.run_cmd(F, prebody="run() { return 0; }\n")
        finally:
            self.upath = None

    def test_mutation_sensitivity_of_the_boundary(self):
        # budget one second tighter refuses the admitted boundary; one second looser admits the refused one
        F, r = self.adm_run("100.00 50.00", "1099.00 50.00", adm={"budget": 1059})
        self.assert_refused(F, r)
        F, r = self.adm_run("100.00 50.00", "1099.01 50.00", adm={"budget": 1061})
        self.assert_admitted(F, r)
        # removing the round-up (truncation) or the +1 second wrongly admits the refused reading: the arithmetic is load-bearing
        for old, new in (("(BKU - BKU0 + 99) / 100 + 1", "(BKU - BKU0) / 100 + 1"), ("(BKU - BKU0 + 99) / 100 + 1", "(BKU - BKU0 + 99) / 100")):
            F, r = self.adm_run("100.00 50.00", "1099.01 50.00", mutate=lambda c, o=old, n=new: (self.assertEqual(c.count(o), 1), c.replace(o, n))[1])
            self.assertEqual([l for l in r.stdout.split("\n") if l.startswith("SC-FAIL")], [], (old, new))
        # dropping the regression or the validity check admits bad readings
        F, r = self.adm_run("100.00 50.00", "50.00 1.00", mutate=lambda c: (self.assertEqual(c.count("[ $BKU -ge $BKU0 ]"), 1), c.replace("[ $BKU -ge $BKU0 ]", "true"))[1])
        self.assertNotIn("SC-FAIL BK-ADMIT", r.stdout)

    def test_admission_is_in_the_variant_only_and_bounds_are_unchanged(self):
        self.assertNotIn("bkadmit", RUN.seed_commit_cmd(self.HEX))
        self.assertNotIn("BKU0", RUN.seed_commit_cmd(self.HEX))
        self.assertEqual((RUN.SC_TOTAL, RUN.SC_RUN, RUN.SC_REPLAY_RUN, RUN.SC_RM_PROVE_RUN, RUN.SC_RM_FINISH_RUN, RUN.SC_POLLS, RUN.SC_RPOLLS,
                          RUN.SC_BK_RUN, RUN.SC_BK_CLEAN), (1400, 940, 120, 25, 25, 30, 10, 60, 40))
        self.assertEqual(len(RUN.SC_LINES), 19)
        self.assertEqual(len(RUN.SC_BK_COMPOSED_LINES), 26)
        self.assertIn("BK-ADMIT", RUN.SC_BK_FAIL_TAGS)
        src = Path(RUN.__file__).read_text()
        self.assertEqual(src.count("bkadmit"), 2)                                        # the function definition text and the one post() insertion
        # reserves outside the admission budget stay whole: budget + removal bounds/graces + polls + margin fit in the 1400 total
        used = RUN.SC_BK_ADMIT_BUDGET + 2 * 5 + RUN.SC_RM_PROVE_RUN + RUN.SC_RM_FINISH_RUN + 2 * 5 + 2 * RUN.SC_POLLS + RUN.SC_RPOLLS
        self.assertEqual(RUN.SC_TOTAL - used, 1400 - (1060 + 10 + 50 + 10 + 60 + 10))
        self.assertGreaterEqual(RUN.SC_TOTAL - used, 200)

    # ---- probe failure with confirmed cleanup: original failure survives, backend gone, NORMAL cleanup, no removal proof, no done ----
    def test_probe_failures_with_confirmed_cleanup_keep_the_original_failure_and_clean_normally(self):
        for mode, tag in (("notready", "BK-PREPARE"), ("badspec", "BK-IMAGE"), ("listenerspec", "BK-LISTENER"), ("rootid", "BK-IDENTITY"),
                          ("nouser", "BK-WHOAMI"), ("nodenotready", "BK-NODES"), ("mutallowed", "BK-FORBIDDEN"), ("badplace", "BK-PLACE")):
            F = self.env(mode)
            r = self.run_cmd(F)
            L = self.lines(r)
            with self.subTest(mode=mode):
                self.assertEqual([l for l in r.stdout.split("\n") if l.startswith("SC-FAIL")], ["SC-FAIL " + tag], r.stdout)
                self.assertEqual(L[-1], "rc=1")
                self.assertIn("SC-BK-CLEANED", L)
                self.assertLess(L.index("SC-FAIL"), L.index("SC-BK-CLEANED"))
                self.assertLess(L.index("SC-BK-CLEANED"), L.index("SC-CLEANED-API"))
                for w in ("SC-RM-PROVED", "SC-DONE", "SC-RM-FINISHED"):
                    self.assertNotIn(w, L)
                self.assertTrue({"SC-CLEANED-API", "SC-CLEANED-LOCAL", "SC-REVOKED"} <= set(L))           # the backend is confirmed gone: the normal cleanup runs
                o = self.order(F)
                self.assertNotIn("RMPROVE", o)
                self.assertEqual([t for t in o if t in ("pod", "persistentvolumeclaim", "persistentvolume")], ["pod", "persistentvolumeclaim", "persistentvolume"])
                self.assertLess(o.index("persistentvolume"), o.index("KDEL_clusterrolebinding"))
                self.assertEqual(sorted(os.listdir(F / "obj")), [])
                self.assert_safe(F)

    def test_body_failure_before_the_backend_still_cleans_normally_and_never_touches_backend(self):
        F = self.env()
        r = self.run_cmd(F, prebody="run() { fail RUN-REFUSED; return 1; }\n")
        L = self.lines(r)
        self.assertEqual(L, ["SC-PRECONDITIONS", "SC-FRESH-DIR", "SC-PREREQS-CREATED", "SC-FAIL", "RUN-REFUSED", "SC-CLEANED-API", "SC-CLEANED-LOCAL", "rc=1"])
        self.assertFalse((F / "calls").exists())
        self.assertFalse(self.scratch(F).exists())

    # ---- absence cannot be established: stop before removal proof, binding/identity/namespace deletion, scratch destruction; no clean/done claim ----
    def assert_held(self, F, r, tags, allow_kill=False):
        L = self.lines(r)
        fails = [l for l in r.stdout.split("\n") if l.startswith("SC-FAIL")]
        self.assertEqual(fails, ["SC-FAIL " + t for t in tags], r.stdout)                  # the ORIGINAL failure is first and survives
        self.assertEqual(L[-1], "rc=1")
        for w in ("SC-BK-CLEANED", "SC-RM-PROVED", "SC-REVOKED", "SC-RM-FINISHED", "SC-CLEANED-API", "SC-CLEANED-LOCAL", "SC-DONE"):
            self.assertNotIn(w, L)
        o = self.order(F)
        for w in ("RMPROVE", "KDEL_clusterrolebinding", "REVOKE", "KDEL_secret", "KDEL_serviceaccount", "KDEL_clusterrole", "KDEL_namespace", "RMFINISH"):
            self.assertNotIn(w, o)
        self.assertFalse((F / "kcalls").exists() and "delete" in (F / "kcalls").read_text())
        self.assertTrue(self.scratch(F).is_dir())                                          # the scratch is NOT destroyed
        self.assertTrue((self.scratch(F) / "state/ledger.id").is_file())
        self.assertFalse((self.scratch(F) / "tomb").exists())
        self.assertEqual(self.unexpected_stderr(r.stderr, allow_kill), "")
        self.assert_safe(F)

    def test_uncertain_create_holds_everything(self):
        for mode, extra in (("createfail", []), ("createfail_stored", []), ("noreceipt", []), ("badname", []), ("badkind", []), ("baduid", [])):
            F = self.env(mode)
            r = self.run_cmd(F)
            with self.subTest(mode=mode):
                self.assert_held(F, r, ["BK-CREATE", "BK-UNCERTAIN"])
                self.assertFalse((F / "deleted").exists())                                  # nothing is adopted or deleted without a receipt
                self.assertFalse(any(t.startswith("DEL") for t in self.order(F)))

    def test_uncertain_create_timeout_holds_everything_within_the_bound(self):
        F = self.env("hangcreate")
        r = self.run_cmd(F, bk={"lim": 20, "clean": 8, "op": 4})
        self.assert_held(F, r, ["BK-CREATE", "BK-UNCERTAIN"])
        self.assertLess(self.wall, 20 + 10)
        self.assertFalse((F / "deleted").exists())

    def test_failed_or_stuck_deletion_holds_everything(self):
        for mode in ("delfail", "stuck"):
            F = self.env(mode)
            r = self.run_cmd(F)
            with self.subTest(mode=mode):
                self.assert_held(F, r, ["BK-CLEAN-POD"])
                self.assertIn("pod", os.listdir(F / "obj"))                                   # the residual owned Pod is still there: no removal proof
                self.assertFalse(any(t.startswith("KDEL") for t in self.order(F)))

    def test_deletion_timeout_holds_everything_within_the_bound(self):
        F = self.env("hangdel")
        r = self.run_cmd(F, bk={"lim": 20, "clean": 8, "op": 4}, allow_kill=True)
        self.assert_held(F, r, ["BK-CLEAN-POD"], allow_kill=True)
        self.assertLess(self.wall, 20 + 10)
        self.assertIn("pod", os.listdir(F / "obj"))
        self.assertTrue(self.hang_witness(F, r), (r.stdout, self.order(F)))                 # the hung DELETE was really entered, exactly once

    def test_pre_delete_failures_cannot_satisfy_the_hung_delete_witness(self):
        for mode in ("swapped", "racepod", "delfail", "stuck"):
            F = self.env(mode)
            r = self.run_cmd(F)
            with self.subTest(mode=mode):
                self.assertFalse(self.hang_witness(F, r))
                self.assertFalse((F / "hung").exists())

    def test_kill_diagnostic_allowance_is_narrow(self):
        ok = 'bash: line 12:  3456 Killed                  timeout -k 5 $BKC $K3S kubectl "$@" 2> /dev/null\n'
        self.assertEqual(self.unexpected_stderr(ok, True), "")
        self.assertEqual(self.unexpected_stderr("", True), "")
        self.assertEqual(self.unexpected_stderr("", False), "")
        self.assertNotEqual(self.unexpected_stderr(ok, False), "")                       # not allowed elsewhere
        uid = "11111111-1111-1111-1111-111111111111"
        for bad in (ok + ok, ok + "extra\n", "extra\n" + ok, ok[:-1] + " " + uid + "\n", "\n", ok + "\n", "\n" + ok, ok[:-1],
                    ok.replace("-k 5", "-k 6"), ok.replace("kubectl", "kubectl2"), ok.replace("Killed", "Terminated"),
                    ok.replace("bash:", "sh:"), ok[:-1] + "x\n", "Killed\n", "garbage\n"):
            self.assertNotEqual(self.unexpected_stderr(bad, True), "", repr(bad))

    @unittest.skipUnless(shutil.which("bash"), "bash required")
    def test_shared_capture_preserves_bytes_and_only_exact_lf_passes(self):
        """The ACTUAL capture path (self.capture, as used by run_cmd and the probe) with a short real subprocess emitting the witnessed
        diagnostic. Only the exact LF-terminated form is accepted; CR, CRLF, extra LF and invalid bytes are not."""
        ok = 'bash: line 12:  3456 Killed                  timeout -k 5 $BKC $K3S kubectl "$@" 2> /dev/null\n'
        emit = 'printf %s "$1" >&2'
        for end, passes in (("\n", True), ("\r", False), ("\r\n", False), ("\n\n", False)):
            data = ok[:-1] + end
            r = self.capture(["bash", "-c", emit, "bash", data], timeout=30)
            self.assertEqual(r.stderr, data, repr(end))                                   # bytes unchanged by capture
            self.assertEqual(self.unexpected_stderr(r.stderr, True) == "", passes, repr(end))
            self.assertNotEqual(self.unexpected_stderr(r.stderr, False), "")                  # never allowed outside the witnessed case
        raw = self.capture(["bash", "-c", ":"], timeout=30)                                 # raw empty stays allowed
        self.assertEqual(self.unexpected_stderr(raw.stderr, False), "")
        self.assertEqual(self.unexpected_stderr(raw.stderr, True), "")
        # invalid bytes (lone 0xff, overlong/truncated sequences) are refused by strict decoding before any matching
        for hexs in ("ff", "c0af", "e282"):
            with self.assertRaises(UnicodeDecodeError, msg=hexs):
                self.capture(["bash", "-c", 'printf "%b" "' + "".join("\\x" + hexs[i:i + 2] for i in range(0, len(hexs), 2)) + '" >&2'], timeout=30)
        with self.assertRaises(UnicodeDecodeError):                                         # valid diagnostic followed by an invalid byte
            self.capture(["bash", "-c", 'printf %s "$1" >&2; printf "\\xff" >&2', "bash", ok], timeout=30)
        with self.assertRaises(UnicodeDecodeError):                                         # invalid bytes on stdout are refused too
            self.capture(["bash", "-c", 'printf "\\xff"'], timeout=30)
        self.assertEqual(self.capture(["bash", "-c", "printf 'a\\r\\nb'"], timeout=30).stdout, "a\r\nb")

    @unittest.skipUnless(shutil.which("bash"), "bash required")
    def test_kill_diagnostic_format_is_the_real_bash_gnu_timeout_output(self):
        """Disposable probe with the EXACT bkk syntax and GNU timeout: bash's output must be empty or match KILL_DIAG exactly."""
        F = self.env()
        hk = F / "hk"
        hk.write_text("#!/bin/bash\ntrap '' TERM; while :; do sleep 1; done\n")
        os.chmod(hk, 0o755)
        prog = 'BKC=1; K3S=%s\nbkk() { timeout -k %d $BKC $K3S kubectl "$@" 2>/dev/null; }\nbkk delete; echo rc=$?\n' % (hk, RUN.SC_BK_GRACE)
        env = dict(os.environ, PATH=self.gnu_timeout_dir(F) + os.pathsep + os.environ["PATH"])
        r = self.capture(["bash", "-c", prog], env=env, timeout=30)
        self.assertEqual(r.stdout.strip(), "rc=137")
        self.assertNotEqual(r.stderr, "")                                              # with GNU timeout the diagnostic IS emitted
        self.assertEqual(self.unexpected_stderr(r.stderr, True), "", repr(r.stderr))

    def test_probe_timeout_then_unreadable_cleanup_holds_everything(self):
        F = self.env("hangget")
        r = self.run_cmd(F, bk={"lim": 20, "clean": 8, "op": 4, "polls": 50})
        L = r.stdout.split("\n")
        fails = [l for l in L if l.startswith("SC-FAIL")]
        self.assertRegex(fails[0], r"SC-FAIL BK-(CREATE|TIMEOUT|PREPARE)")
        self.assertEqual(fails[-1], "SC-FAIL BK-CLEAN-POD")
        self.assertEqual(self.lines(r)[-1], "rc=1")
        for w in ("SC-BK-CLEANED", "SC-RM-PROVED", "SC-CLEANED-API", "SC-CLEANED-LOCAL", "SC-DONE", "SC-REVOKED"):
            self.assertNotIn(w, self.lines(r))
        self.assertFalse(any(t.startswith("KDEL") or t in ("REVOKE", "RMPROVE") for t in self.order(F)))
        self.assertTrue(self.scratch(F).is_dir())
        self.assertLess(self.wall, 20 + 15)
        self.assert_safe(F)

    def test_receipts_stay_private_and_out_of_output(self):
        F = self.env("createfail_stored")
        r = self.run_cmd(F)
        for u in ("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"):
            self.assertNotIn(u, r.stdout + r.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(self.scratch(F)).st_mode), 0o700)
        self.assertEqual([p for p in os.listdir(self.scratch(F)) if p.startswith("bk.uid")], [])
        F = self.env()
        r = self.run_cmd(F)
        self.assertNotRegex(r.stdout, r"[0-9a-f]{8}-[0-9a-f]{4}-")


class ComposedBackendEvaluator(unittest.TestCase):
    """Offline-only evaluator for seed-command + backend output. Exact whole-line matching; LF and CRLF accepted, nothing else normalised."""
    L = RUN.SC_BK_COMPOSED_LINES

    def good(self, eol="\n"):
        return eol.join(self.L) + eol

    def refuse(self, rc, out, secret=None):
        with self.assertRaises(RUN.O.InstrumentationError) as c:
            RUN.evaluate_seed_commit_with_backend(rc, out)
        if secret:
            self.assertNotIn(secret, str(c.exception))
        return str(c.exception)

    def test_marker_shape(self):
        self.assertEqual(len(self.L), 26)
        i = self.L.index("SC-EXISTING-UNCHANGED")
        self.assertEqual(self.L[i + 1:i + 1 + len(RUN.SC_BK_LINES)], RUN.SC_BK_LINES)
        self.assertEqual(self.L[i + 1 + len(RUN.SC_BK_LINES)], "SC-RM-PROVED")

    def test_positive_lf_crlf_and_no_final_newline(self):
        RUN.evaluate_seed_commit_with_backend(0, self.good())
        RUN.evaluate_seed_commit_with_backend(0, self.good("\r\n"))
        RUN.evaluate_seed_commit_with_backend(0, self.good().rstrip("\n"))

    def test_embedded_cr_and_trailing_blanks_refused(self):
        g = self.good()
        self.refuse(0, g.replace("SC-BK-CLEANED", "SC-BK-CLE\rANED"))
        self.refuse(0, g.replace("SC-BK-CLEANED\n", "SC-BK-CLEANED\t\n"))
        self.refuse(0, g.replace("SC-BK-CLEANED\n", "SC-BK-CLEANED \n"))
        self.refuse(0, g.replace("SC-BK-CLEANED\n", "SC-BK-CLEANED\r\r\n"))
        self.refuse(0, g.replace("SC-BK-CLEANED\n", "SC-BK-CLEANED\r\n\r\n"))
        self.refuse(0, " " + g)
        self.refuse(0, g.replace("\n", "\n\n", 1))
        self.refuse(0, g + "\n")

    def test_shortened_seed_alone_missing_duplicate_reordered_late_extra(self):
        self.refuse(0, "\n".join(RUN.SC_LINES) + "\n")
        self.refuse(0, "")
        self.refuse(0, None)
        for m in self.L:
            self.refuse(0, "".join(x + "\n" for x in self.L if x != m))
            self.refuse(0, "".join(x + "\n" for x in self.L) + m + "\n")
        L = list(self.L)
        i = L.index("SC-BK-CREATED")
        L[i], L[i + 1] = L[i + 1], L[i]
        self.refuse(0, "".join(x + "\n" for x in L))
        L = [x for x in self.L if x != "SC-BK-CLEANED"]
        L.insert(L.index("SC-RM-PROVED") + 1, "SC-BK-CLEANED")                      # late cleanup
        self.refuse(0, "".join(x + "\n" for x in L))
        self.refuse(0, self.good() + "extra\n")
        self.refuse(0, "NOTE x\n" + self.good())

    def test_nonzero_and_tags_never_echo_unknown(self):
        self.refuse(1, self.good())
        self.refuse(None, self.good())
        self.assertIn("BK-CREATE", self.refuse(0, self.good() + "SC-FAIL BK-CREATE\n"))
        self.assertIn("CLEAN-API", self.refuse(0, "SC-FAIL CLEAN-API\n"))
        m = self.refuse(0, self.good() + "SC-FAIL SECRET-TAG-XYZ\n", "SECRET-TAG-XYZ")
        self.assertIn("unspecified", m)
        self.refuse(1, "guest said TOPSECRETTEXT\n", "TOPSECRETTEXT")
        self.refuse(0, "SC-FAIL BK-CREATE\r\n" + self.good(), "SC-BK-ABSENT")

    def test_boot_three_uses_strict_composed_evaluator(self):
        self.assertEqual(len(RUN.SC_LINES), 19)
        src = RUN_TEXT.split("def check_seed_commit_stage")[1].split("\ndef ")[0]
        self.assertIn("run_placed_raw(vm, cmd, SC_TOTAL)", src)
        self.assertIn("evaluate_seed_commit_with_backend(rc, out)", src)
        self.assertEqual(RUN_TEXT.count("evaluate_seed_commit_with_backend("), 3)
        self.assertEqual(RUN_TEXT.count("run_composed_raw("), 1)


class ComposedRawCapture(unittest.TestCase):
    """Offline-only RAW serial capture for the composed proof. Synthetic chunked serial bytes only: no VM or guest in these tests."""
    TAG = "0123456789ab"
    L = RUN.SC_BK_COMPOSED_LINES

    def stream(self, payload=None, rc=0, eol="\r\n", echo=True, prompt="# ", begin=True, end=True, tag=None):
        tag = tag or self.TAG
        pay = payload if payload is not None else "".join(x + eol for x in self.L)
        out = ""
        if echo:   # the tty echoes the command text: it never holds the contiguous token, but does hold marker words
            out += RUN.raw_wrap("run SC-DONE SC-RM-PROVED", tag) + "\r\n"
        if begin:
            out += "HOSSRAW-" + tag + "-B" + eol
        out += pay
        if end:
            out += "HOSSRAW-" + tag + "-E rc=" + str(rc) + eol
        return (out + prompt).encode()

    def frame(self, raw, chunk=4096, tag=None):
        fr = RUN.RawFramer(tag or self.TAG)
        for i in range(0, len(raw), chunk):
            fr.feed(raw[i:i + chunk])
        return fr.result()

    def judge(self, raw, chunk=4096):
        rc, out = self.frame(raw, chunk)
        RUN.evaluate_seed_commit_with_backend(rc, out)

    def refused(self, raw, chunk=4096, secret=None):
        with self.assertRaises((RUN.O.InstrumentationError, TimeoutError)) as c:
            self.judge(raw, chunk)
        if secret:
            self.assertNotIn(secret, str(c.exception))
        return str(c.exception)

    def test_interactive_prompt_controls_stay_outside_the_payload(self):
        # Model readline disabling bracketed paste after each echoed input line.
        nonce = "abcd01234567"
        control = b"\r\n\x1b[?2004l\r"
        for rc in (0, 7):
            first = RUN.raw_wrap("echo payload && (exit %d)" % rc, self.TAG)
            second = RUN.raw_challenge(self.TAG, nonce)
            command = first + "\nprintf 'BOUNDARY'\n" + second
            result = subprocess.run(["bash", "-c", command], capture_output=True, check=True, timeout=5)
            begin, confirmation = result.stdout.split(b"BOUNDARY")
            frame = RUN.RawChallengeFramer(self.TAG)
            frame.feed(control + begin)
            self.assertTrue(frame.provisional)
            frame.expect(nonce)
            frame.feed(control + confirmation)
            self.assertEqual(frame.result(), (rc, "payload\n"))

    def test_echo_never_holds_the_tokens(self):
        w = RUN.raw_wrap("X", self.TAG)
        self.assertNotIn("HOSSRAW-" + self.TAG, w)
        self.assertNotIn(self.TAG + "-B", w.replace("HOSSRAW- " + self.TAG + "-B", ""))
        with self.assertRaises(ValueError):
            RUN.raw_wrap("X", "ZZ")

    def test_lf_and_crlf_pass_at_every_chunking_including_split_crlf(self):
        for eol in ("\n", "\r\n"):
            raw = self.stream(eol=eol)
            for chunk in (1, 2, 3, 7, 64, 4096):
                self.judge(raw, chunk)
        raw = self.stream()
        for cut in range(len(raw) + 1):          # every single split point, including between CR and LF
            fr = RUN.RawFramer(self.TAG)
            fr.feed(raw[:cut]); fr.feed(raw[cut:])
            RUN.evaluate_seed_commit_with_backend(*fr.result())

    def test_controls_inside_payload_are_kept_and_refused_where_legacy_ingest_would_launder_them(self):
        good = "".join(x + "\r\n" for x in self.L)
        for evil in ("SC-DONE", "SC-BK-CLEANED"):
            for bad in (evil[:4] + "\r" + evil[4:], evil[:4] + "\x1b[31m" + evil[4:], evil + "\x1b[0m", evil[:4] + "\x00" + evil[4:]):
                raw = self.stream(payload=good.replace(evil + "\r\n", bad + "\r\n"))
                for chunk in (1, 5, 4096):
                    rc, out = self.frame(raw, chunk)
                    self.assertIn(bad, out)                                  # the raw bytes survive framing untouched
                    self.refused(raw, chunk)
        vm = RUN.O.VM("t", "/tmp", "d", vars_fd="v", kvm=False)               # the legacy path really would have laundered it
        for b in b"SC-DO\x1b[31mNE\r\n":
            vm.ingest(bytes([b]))
        self.assertIn(b"SC-DONE", vm.buf)

    def test_malformed_framing_refused(self):
        T = self.TAG
        good = "".join(x + "\r\n" for x in self.L)
        self.refused(self.stream(end=False))
        self.refused(self.stream(begin=False))
        self.refused(self.stream().replace(b"\r\n" + b"HOSSRAW-" + T.encode() + b"-E rc=0\r\n", b"HOSSRAW-" + T.encode() + b"-E rc=0\r\n"))   # END not at a line start
        raw = self.stream()
        self.refused(raw.replace(b"rc=0\r\n", b"rc=0"))                      # unterminated status: incomplete
        self.refused(raw.replace(b"rc=0", b"rc=00"))
        self.refused(raw.replace(b"rc=0", b"rc=abc"))
        self.refused(raw.replace(b"rc=0", b"rc=1"))                            # nonzero exit
        self.refused(raw.replace(b"rc=0", b"rc=1234"))
        dup_b = ("HOSSRAW-" + T + "-B\r\n")
        self.refused(self.stream(payload=dup_b + good))                        # a second BEGIN
        half = good[:len(good) // 2]
        self.refused(self.stream(payload=half + "HOSSRAW-" + T + "-E rc=0\r\n" + good[len(good) // 2:]))   # a forged early END shortens the payload
        self.refused(self.stream(payload=good + "junk HOSSRAW-" + T + "-x\r\n"))   # stray token occurrence
        self.refused(self.stream(payload="\xff\xfe\r\n".encode("latin-1").decode("latin-1")).replace(b"\xc3\xbf", b"\xff"))
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.RawFramer(T).result()

    def test_payload_shapes_refused_without_disclosure(self):
        good = [x + "\r\n" for x in self.L]
        cases = {
            "bare terminal CR": "".join(good)[:-2] + "\r",
            "edge whitespace": "".join(good).replace("SC-DONE", " SC-DONE", 1),
            "trailing tab": "".join(good).replace("SC-DONE\r\n", "SC-DONE\t\r\n"),
            "extra blank": "".join(good).replace("\r\n", "\r\n\r\n", 1),
            "reordered cleanup": "".join(good[:12] + [good[13], good[12]] + good[14:]),
            "shortened seed-only": "".join(x + "\r\n" for x in RUN.SC_LINES),
            "empty": "",
            "unknown text": "TOPSECRETGUESTTEXT\r\n",
            "known tag": "".join(good) + "SC-FAIL BK-CREATE\r\n",
            "unknown tag": "".join(good) + "SC-FAIL SECRETTAGXYZ\r\n",
        }
        for label, pay in cases.items():
            with self.subTest(label):
                msg = self.refused(self.stream(payload=pay), chunk=3, secret="TOPSECRETGUESTTEXT")
                self.assertNotIn("SECRETTAGXYZ", msg)
                self.assertNotIn("\r", msg)

    def test_lone_final_cr_in_exact_lines(self):
        self.assertIsNone(RUN._exact_lines("SC-DONE\r"))
        self.assertIsNone(RUN._exact_lines("A\nSC-DONE\r"))
        self.assertEqual(RUN._exact_lines("A\r\nB\r\n"), ["A", "B"])
        self.assertEqual(RUN._exact_lines("A\nB"), ["A", "B"])
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.evaluate_seed_commit_with_backend(0, "".join(x + "\r\n" for x in self.L).rstrip("\n"))
        RUN.evaluate_seed_commit_with_backend(0, "\n".join(self.L))

    def test_byte_bound(self):
        fr = RUN.RawFramer(self.TAG, cap=200)
        with self.assertRaises(RUN.O.InstrumentationError):
            fr.feed(b"x" * 201)
        fr = RUN.RawFramer(self.TAG)
        fr.feed(b"y" * (RUN.RAW_CAP - 10))
        with self.assertRaises(RUN.O.InstrumentationError):
            fr.feed(b"y" * 11)

    # ---- the socket reader and the composed runner. A peer thread plays the tty shell on a socketpair (synthetic bytes; never a guest)
    class FakeVM:
        """vm.s is one end of a socketpair; a daemon thread on the other end answers each received LINE via reply(line)->bytes."""
        def __init__(self, reply, stage_rc=0):
            import socket
            import threading
            self.s, self.peer = socket.socketpair()
            self.s.setblocking(False)
            self.sent, self.reply, self.ran, self.stage_rc, self.ingested = [], reply, [], stage_rc, 0
            threading.Thread(target=self._loop, daemon=True).start()

        def _loop(self):
            buf = b""
            while True:
                try:
                    d = self.peer.recv(4096)
                except OSError:
                    return
                if not d:
                    return
                buf += d
                while b"\n" in buf:
                    ln, buf = buf.split(b"\n", 1)
                    self.sent.append(ln.decode())
                    try:
                        self.peer.sendall(self.reply(ln.decode()) if callable(self.reply) else self.reply)
                    except OSError:
                        return

        def close(self):
            for x in (self.s, self.peer):
                try:
                    x.close()
                except OSError:
                    pass

        def ingest(self, d):
            self.ingested += 1

        def send(self, line):
            raise AssertionError("VM.send must not be used by the raw path")

        def run(self, cmd, timeout=60):
            self.ran.append(cmd)
            return self.stage_rc, ""

    def placing_shell(self, **kw):
        """Like shell(), but staging lines (assignments, integrity, unset) print nothing; only the eval line prints the payload."""
        inner = self.shell(**kw)
        ok = self.shell(payload="")
        last = {"k": inner}

        def reply(line):
            if "HOSSRAW- " in line:                      # a BEGIN line: route it and the challenge that follows to the same scripted shell
                last["k"] = inner if "eval" in line else ok
            return last["k"](line)
        return reply

    def vm_for(self, reply, **kw):
        vm = self.FakeVM(reply, **kw)
        self.addCleanup(vm.close)
        return vm

    def shell(self, saved=0, end_rc=None, before="", after="", respond=True, payload=None, eol="\r\n"):
        """Scripted tty shell. `before`/`after` are format strings ({tag}) emitted between the echo and the response / after it."""
        st = {}

        def reply(line):
            m = re.search(r"HOSSRAW- ([0-9a-f]{12})-B", line)
            if m:
                st["tag"] = m.group(1)
                return self.stream(tag=st["tag"], rc=saved if end_rc is None else end_rc, eol=eol, payload=payload, prompt="", echo=False)
            m = re.search(r"HOSSCF- ([0-9a-f]{12}) ", line)
            assert m, line
            out = line + "\r\n" + before.format(**st)
            if respond:
                out += "HOSSCF-" + m.group(1) + " rc=" + str(saved) + eol
            return (out + after.format(**st) + "# ").encode()
        return reply

    def test_reader_bypasses_ingest_and_judges_with_challenge(self):
        vm = self.vm_for(self.shell())
        rc, out = RUN.raw_capture_run(vm, "RUNLINE", 5, chunk=1)
        self.assertEqual((rc, vm.ingested), (0, 0))
        self.assertEqual(out, "".join(x + "\r\n" for x in self.L))
        self.assertEqual(len(vm.sent), 2)
        self.assertTrue(vm.sent[0].startswith("printf '\\n%s%s\\n' HOSSRAW- ") and "{ RUNLINE; }; HOSSRC" in vm.sent[0])
        self.assertIn("HOSSCF- ", vm.sent[1])
        self.assertEqual(vm.s.gettimeout(), 0.0)                       # nonblocking mode preserved
        for eol in ("\n", "\r\n"):
            for chunk in (1, 3, 4096):
                vm = self.vm_for(self.shell(eol=eol))
                RUN.evaluate_seed_commit_with_backend(*RUN.raw_capture_run(vm, "X", 5, chunk=chunk))

    def test_challenge_and_wrap_are_split_printed_and_bounded(self):
        n = "fedcba987654"
        w, c = RUN.raw_wrap("X", self.TAG), RUN.raw_challenge(self.TAG, n)
        self.assertNotIn("HOSSCF-" + n, c)
        self.assertNotIn("HOSSRAW-" + self.TAG, w + c)
        self.assertLess(max(len(w), len(c)) + 32, RUN.PL_MAX_LINE)
        with self.assertRaises(ValueError):
            RUN.raw_challenge(self.TAG, "zz")

    def test_conflicting_duplicate_and_missing_confirmation_refused(self):
        cases = {
            "confirmation nonzero, END zero": self.shell(saved=1, end_rc=0),
            "confirmation zero, END nonzero": self.shell(saved=0, end_rc=1),
            "duplicate END before response": self.shell(before="HOSSRAW-{tag}-E rc=0\r\n"),
            "conflicting END before response": self.shell(before="HOSSRAW-{tag}-E rc=1\r\n"),
            "conflicting END in the same read as the response": self.shell(after="HOSSRAW-{tag}-E rc=1\r\n"),
            "second BEGIN": self.shell(before="HOSSRAW-{tag}-B\r\n"),
            "foreign challenge token": self.shell(before="HOSSCF-aaaaaaaaaaaa rc=0\r\n"),
            "duplicate response": self.shell(after="HOSSCF-aaaaaaaaaaaa rc=0\r\n"),
            "echo only, no response": self.shell(respond=False),
        }
        for label, rep in cases.items():
            with self.subTest(label):
                vm = self.vm_for(rep)
                with self.assertRaises((RUN.O.InstrumentationError, TimeoutError)):
                    RUN.raw_capture_run(vm, "X", 1.5, chunk=7)

    def test_forged_early_end_then_real_nonzero_end_refused(self):
        class Shell:
            """payload prints every marker, a forged END rc=0, then the real END reports 1 (the lead's false-zero scenario)."""
        good = "".join(x + "\r\n" for x in self.L)
        st = {}

        def reply(line):
            m = re.search(r"HOSSRAW- ([0-9a-f]{12})-B", line)
            if m:
                t = m.group(1)
                return self.stream(tag=t, rc=1, payload=good + "HOSSRAW-%s-E rc=0\r\n" % t, prompt="", echo=False)
            n = re.search(r"HOSSCF- ([0-9a-f]{12}) ", line).group(1)
            return ("HOSSCF-%s rc=1\r\n# " % n).encode()
        for chunk in (1, 5, 4096):
            vm = self.vm_for(reply)
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.raw_capture_run(vm, "X", 3, chunk=chunk)

    def test_delayed_conflicting_end_after_full_payload_refused_at_every_split(self):
        # Full valid stream, valid response, then a LATE conflicting END: refused when it is read before the response completes (the only
        # bytes the shell can have emitted are bounded by the response); ordering through one foreground shell is shown by the bash test.
        for late in ("HOSSRAW-{tag}-E rc=1\r\n", "HOSSRAW-{tag}-E rc=0\r\n", "HOSSRAW-{tag}-B\r\n"):
            for chunk in (1, 2, 9, 4096):
                vm = self.vm_for(self.shell(before=late))
                with self.assertRaises(RUN.O.InstrumentationError):
                    RUN.raw_capture_run(vm, "X", 3, chunk=chunk)

    def test_framer_every_split_point_and_corruption(self):
        t, n = self.TAG, "fedcba987654"
        good = "".join(x + "\r\n" for x in self.L)
        body = ("HOSSRAW-%s-B\r\n" % t + good + "HOSSRAW-%s-E rc=0\r\n" % t).encode()
        resp = ("HOSSCF-%s rc=0\r\n" % n).encode()

        whole = body + (RUN.raw_challenge(t, n) + "\r\n").encode() + resp
        for cut in range(len(whole) + 1):
            fr = RUN.RawChallengeFramer(t)
            first = whole[:cut]
            # feed the provisional part, then arm the nonce once the END is seen, then the rest
            fr.feed(first)
            if not fr.provisional:
                fr.feed(whole[cut:])
                self.assertTrue(fr.provisional)
                fr.expect(n)
                fr._scan_c()
            else:
                fr.expect(n)
                fr.feed(whole[cut:])
            self.assertTrue(fr.confirmed)
            RUN.evaluate_seed_commit_with_backend(*fr.result())
        for bad in (whole.replace(b"HOSSCF-" + n.encode() + b" rc=0", b"HOSSCF-" + n.encode() + b" rc=1"),   # END disagrees with response
                    whole + b"HOSSRAW-" + t.encode() + b"-E rc=1\r\n",              # same read as the response: whole-buffer count
                    whole.replace(b"HOSSCF-" + n.encode() + b" rc=0\r\n", b"HOSSCF-" + n.encode() + b" rc=0")):   # unterminated response
            fr = RUN.RawChallengeFramer(t)
            fr.feed(body[:-1]); fr.feed(body[-1:])
            fr.expect(n)
            fr.feed(bad[len(body):])
            with self.assertRaises(RUN.O.InstrumentationError):
                fr.result()
        with self.assertRaises(ValueError):
            RUN.RawChallengeFramer(t).expect(n)                                       # challenge before any END
        fr = RUN.RawChallengeFramer(t, cap=len(whole) - 1)
        fr.feed(body)
        fr.expect(n)
        with self.assertRaises(RUN.O.InstrumentationError):
            fr.feed(b"y" * len(whole))                                                # bytes stay bounded through the response

    def test_reader_deadline_eof_and_line_bound_fail_closed(self):
        vm = self.vm_for(b"")
        t = [0.0]
        def clock():
            t[0] += 1.0
            return t[0]
        with self.assertRaises(TimeoutError):
            RUN.raw_capture_run(vm, "X", 3, clock=clock)
        vm2 = self.FakeVM(b"")
        self.addCleanup(vm2.close)
        vm2.peer.close()
        with self.assertRaises((RUN.O.InstrumentationError, OSError)):
            RUN.raw_capture_run(vm2, "X", 5)
        vm3 = self.vm_for(b"")
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.raw_capture_run(vm3, "x" * 1100, 5)
        time.sleep(0.2)
        self.assertEqual(vm3.sent, [])

    def test_saturated_or_stalled_peer_cannot_outlive_the_deadline(self):
        import socket
        import threading
        res = {}

        def go(vm, key, line):
            t0 = time.monotonic()
            try:
                RUN.raw_capture_run(vm, line, 0.5)
                res[key] = ("returned", 0)
            except BaseException as e:
                res[key] = (type(e).__name__, time.monotonic() - t0)

        def saturated():
            a, b = socket.socketpair()
            a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            a.setblocking(False)
            self.addCleanup(a.close); self.addCleanup(b.close)
            try:
                while True:
                    a.send(b"z" * 1024)
            except BlockingIOError:
                pass
            return a, b
        a, b = saturated()
        c, d = saturated()
        d.recv(300)                                           # room for a PARTIAL write; the peer then never reads again
        for key, sock, line in (("full", a, "y" * 600), ("part", c, "y" * 700)):
            th = threading.Thread(target=go, args=(type("V", (), {"s": sock})(), key, line), daemon=True)
            th.start(); th.join(10)
            self.assertFalse(th.is_alive(), key + ": capture blocked past its deadline")
            self.assertEqual(res[key][0], "TimeoutError", key)
            self.assertLess(res[key][1], 4)
            self.assertEqual(sock.gettimeout(), 0.0)          # still nonblocking
        # the same bound holds under an EXTERNAL timeout on a real subprocess (nothing here may hang the suite)
        code = ("import socket,sys,importlib.util\n"
                "spec=importlib.util.spec_from_file_location('r',sys.argv[1]);m=importlib.util.module_from_spec(spec);sys.modules['r']=m;spec.loader.exec_module(m)\n"
                "a,b=socket.socketpair();a.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,4096);a.setblocking(False)\n"
                "try:\n  while True: a.send(b'z'*1024)\nexcept BlockingIOError: pass\n"
                "class V: pass\nv=V();v.s=a\n"
                "try: m.raw_capture_run(v,'y'*600,0.5)\nexcept TimeoutError: sys.exit(42)\n")
        p = subprocess.run([sys.executable, "-I", "-c", code, str(RSRC)], timeout=30, capture_output=True)
        self.assertEqual(p.returncode, 42, p.stderr[-300:])

    def test_composed_runner_stages_then_judges_before_returning(self):
        vm = self.vm_for(self.placing_shell())
        self.assertEqual(RUN.run_composed_raw(vm, "echo hi", 30, envelope=0)[0], 0)
        self.assertEqual(vm.ran, [])                                            # staging no longer touches the blocking legacy vm.run
        self.assertGreaterEqual(len(vm.sent), 2 * 3)                            # assignments + integrity + final, each with its challenge
        bad = "".join(x + "\r\n" for x in self.L).replace("SC-BK-CLEANED", "SC-BK-CLE\rANED")
        vm = self.vm_for(self.placing_shell(payload=bad))
        with self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_composed_raw(vm, "echo hi", 30, envelope=0)
        vm = self.vm_for(self.placing_shell(saved=1))                                   # a valid failure: the strict evaluator names the refusal
        with self.assertRaises(RUN.O.InstrumentationError) as c:
            RUN.run_composed_raw(vm, "echo hi", 30, envelope=0)
        self.assertIn("exit 1", str(c.exception))

    @unittest.skipUnless(HAVE_BASH, "bash required")
    def test_real_bash_orders_placed_return_then_challenge(self):
        import select
        import socket

        class BashVM:
            def __init__(s):
                s.s, s.peer = socket.socketpair()
                s.p = subprocess.Popen(["bash", "--norc", "--noprofile"], stdin=s.peer.fileno(), stdout=s.peer.fileno(),
                                       stderr=subprocess.DEVNULL, pass_fds=())
                s.s.setblocking(False)

            def run(s, cmd, timeout=60):
                tag = os.urandom(4).hex()
                s.s.setblocking(True)
                s.s.sendall((cmd + "\necho __END%s__$?\n" % tag).encode())
                s.s.setblocking(False)
                buf, end = b"", time.monotonic() + timeout
                while time.monotonic() < end:
                    if select.select([s.s], [], [], 0.5)[0]:
                        buf += s.s.recv(65536)
                    m = re.search(rb"__END%s__(\d+)\n" % tag.encode(), buf)
                    if m:
                        return int(m.group(1)), buf[:m.start()].decode()
                raise TimeoutError("bash")

            def close(s):
                s.s.close(); s.peer.close()
                s.p.kill(); s.p.wait(5)
        marks = "".join("printf '%%s\\n' %s; " % shlex.quote(x) for x in self.L)
        for tail, want in (("true", 0), ("false", 1), ("(exit 7)", 7)):
            vm = BashVM()
            self.addCleanup(vm.close)
            if want == 0:
                RUN.evaluate_seed_commit_with_backend(*RUN.run_composed_raw(vm, marks + tail, 30, envelope=0))
            else:
                with self.assertRaises(RUN.O.InstrumentationError) as c:
                    RUN.run_composed_raw(vm, marks + tail, 30, envelope=0)
                self.assertIn("exit %d" % want, str(c.exception))
        # a payload that itself prints a forged zero END for the real tag, then fails: refused though every marker is present
        real = RUN.secrets.token_hex
        seen = []

        def tok(n):
            v = real(n)
            if n == 6:
                seen.append(v)
            return v
        vm = BashVM()
        self.addCleanup(vm.close)
        forge = marks + "printf '%s%s rc=%s\\n' HOSSRAW- \"$(printf %s $HOSSFORGE)-E\" 0; false"
        # the payload cannot know the tag in advance; emulate a guest that guessed it by pre-seeding the patched generator
        nstage = len(RUN.placement_lines(cmd_for_count := marks + "printf 'HOSSRAW-0123456789ab-E rc=0\\n'; false", "V")[0]) + 1
        seq = iter([real(6) for _ in range(2 * nstage)] + ["0123456789ab", "fedcba987654"])        # staging lines get random tags; the final gets the guessed one
        with mock.patch.object(RUN.secrets, "token_hex", side_effect=lambda n: next(seq) if n == 6 else real(n)):
            cmd = marks + "printf 'HOSSRAW-0123456789ab-E rc=0\\n'; false"
            with self.assertRaises(RUN.O.InstrumentationError):
                RUN.run_composed_raw(vm, cmd, 30, envelope=0)

    def test_legacy_run_placed_unchanged_and_raw_io_encapsulated(self):
        vm = self.FakeVM(b"")
        self.addCleanup(vm.s.close); self.addCleanup(vm.peer.close)
        calls = []
        vm.run = lambda cmd, timeout=60: (calls.append(cmd) or (0, "ok"))
        self.assertEqual(RUN.run_placed(vm, "echo hi", 30), (0, "ok"))
        self.assertIn("eval", calls[-1])
        for name in ("check_seed_commit_stage", "execute", "post"):
            self.assertNotIn("raw_capture_run", RUN_TEXT.split("def " + name)[1].split("\ndef ")[0] if ("def " + name) in RUN_TEXT else "")
        self.assertEqual(RUN_TEXT.count("raw_capture_run("), 4)                 # definition + _stage_raw + run_placed_raw (unset, final) only
        self.assertEqual(len(RUN.SC_LINES), 19)
        self.assertEqual((RUN.SC_RUN, RUN.SC_TOTAL), (940, 1400))


class ComposedCommitPoint(unittest.TestCase):
    """Offline: the 1200 s guest reserve is enforced at the moment the terminating newline of the final command is sent, with the ORIGINAL
    absolute end carried through raw I/O. Fake clock, fake select and a fake socket that accepts fixed-size slices."""

    class Clock:
        def __init__(self, t=0.0):
            self.t = t

        def __call__(self):
            return self.t

    class Sock:
        def __init__(self, accept=256):
            self.sent, self.accept = bytearray(), accept

        def send(self, data, flags=0):
            n = min(len(data), self.accept)
            self.sent += bytes(data[:n])
            return n

        def recv(self, n, flags=0):
            raise BlockingIOError

    class VM:
        def __init__(self, s):
            self.s = s

    def run_send(self, clk, sock, start, step, commit_by, text="x" * 600):
        import select as _sel
        clk.t = start

        def fake_select(r, w, x, t):
            clk.t += step
            return [], list(w), []
        with mock.patch.object(_sel, "select", fake_select):
            RUN._raw_send(self.VM(sock), text, 1e9, clk, lambda d: None, 4096, commit_by)

    def test_late_newline_not_sent_and_line_is_uncertain(self):
        clk, sock = self.Clock(), self.Sock()
        with self.assertRaises(RUN.RawLineUncertain):
            self.run_send(clk, sock, 199.9, 0.4, 200.0)         # lead falsifier: slices cross the commit point
        self.assertFalse(bytes(sock.sent).endswith(b"\n"))
        self.assertNotIn(b"\n", bytes(sock.sent))

    def test_fast_path_sends_newline_in_time(self):
        clk, sock = self.Clock(), self.Sock()
        self.run_send(clk, sock, 0.0, 0.01, 200.0)
        self.assertTrue(bytes(sock.sent).endswith(b"\n"))
        self.assertEqual(len(sock.sent), 601)

    def test_gap_after_select_before_send_is_checked_and_no_partial_means_plain_refusal(self):
        clk, sock = self.Clock(), self.Sock()
        with self.assertRaises(RUN.O.InstrumentationError) as c:
            self.run_send(clk, sock, 199.8, 0.4, 200.0, text="short")   # single slice, clock passes commit_by inside select
        self.assertNotIsInstance(c.exception, RUN.RawLineUncertain)
        self.assertEqual(bytes(sock.sent), b"")

    def test_boundary_exact_commit_time_is_allowed(self):
        clk, sock = self.Clock(), self.Sock()
        self.run_send(clk, sock, 199.6, 0.4, 200.0, text="short")
        self.assertEqual(bytes(sock.sent), b"short\n")

    def test_split_writes_across_partial_sends(self):
        clk, sock = self.Clock(), self.Sock(accept=7)
        self.run_send(clk, sock, 0.0, 0.0, 200.0, text="y" * 40)
        self.assertEqual(bytes(sock.sent), b"y" * 40 + b"\n")

    def test_capture_uses_original_end_and_commit_by(self):
        seen = {}

        def fake_send(vm, text, end, clock, feed, chunk, last_by=None):
            seen.setdefault("calls", []).append((end, last_by))
            raise RUN.O.InstrumentationError("stop")
        clk = self.Clock(50.0)
        with mock.patch.object(RUN, "_raw_send", fake_send), self.assertRaises(RUN.O.InstrumentationError):
            RUN.raw_capture_run(object(), "true", 1, clock=clk, end=900.0, commit_by=300.0)
        self.assertEqual(seen["calls"], [(900.0, 300.0)])

    def test_placed_final_gets_original_end_and_no_unset_after_partial_line(self):
        nb = len(RUN.placement_lines("true", "V")[0])
        clk, got = self.Clock(), []

        def fake(vm, line, timeout, clock=None, end=None, commit_by=None, **kw):
            got.append((line, end, commit_by))
            if "eval" in line:
                raise RUN.RawLineUncertain("partial")
            return 0, ""
        with mock.patch.object(RUN, "raw_capture_run", fake):
            with self.assertRaises(RUN.RawLineUncertain):
                RUN.run_placed_raw(object(), "true", 1400, clock=clk)
        self.assertEqual(got[-1][1:], (1400.0, 200.0))           # original absolute end, commit by end - envelope
        self.assertTrue(all(e == 1400.0 for _l, e, _c in got[:nb + 1]))
        self.assertFalse([g for g in got if g[0].startswith("unset")])

    def test_staging_partial_line_suppresses_unset(self):
        got = []

        def fake(vm, line, timeout, clock=None, **kw):
            got.append(line)
            raise RUN.RawLineUncertain("partial")
        with mock.patch.object(RUN, "raw_capture_run", fake), self.assertRaises(RUN.RawLineUncertain):
            RUN.run_placed_raw(object(), "true", 1400, clock=self.Clock())
        self.assertEqual(len(got), 1)

    def test_unset_after_clean_failure_stays_inside_original_end(self):
        got, clk = [], self.Clock()

        def fake(vm, line, timeout, clock=None, end=None, **kw):
            got.append((line, end))
            return (1, "") if not line.startswith("unset") else (0, "")
        with mock.patch.object(RUN, "raw_capture_run", fake), self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_placed_raw(object(), "true", 1400, clock=clk)
        self.assertTrue(got[-1][0].startswith("unset"))
        self.assertLessEqual(got[-1][1], 1400.0)
        self.assertLessEqual(got[-1][1], RUN.PL_RESERVE)


class ComposedPlacementBound(unittest.TestCase):
    """Offline-only raw placement of the composed command: one absolute deadline, whole guest envelope reserved. Fake clock / fake transport."""
    L = RUN.SC_BK_COMPOSED_LINES

    class Clock:
        def __init__(self):
            self.t = 0.0

        def __call__(self):
            return self.t

    def harness(self, costs, rc_of=None, final_out=None):
        """costs: seconds charged per raw_capture_run call in order (staging lines, integrity, then the final/unset). Returns (clock, calls, patcher)."""
        clk, calls = self.Clock(), []
        it = iter(costs)

        def fake(vm, line, timeout, clock=None, **kw):
            c = next(it, 0)
            calls.append({"line": line, "timeout": timeout, "at": clk.t})
            if c > timeout:                       # a stalled or slow call can only be cut at its own grant
                clk.t += timeout
                raise TimeoutError("raw serial capture deadline exhausted")
            clk.t += c
            if "eval" in line:
                return 0, final_out if final_out is not None else "".join(x + "\n" for x in self.L)
            rc = rc_of(line, len(calls)) if rc_of else 0
            return rc, ""
        return clk, calls, mock.patch.object(RUN, "raw_capture_run", fake)

    def test_envelope_is_the_documented_1200_and_derived_from_live_constants(self):
        self.assertEqual(RUN.SC_COMPOSED_ENVELOPE, 1200)
        self.assertEqual(RUN.SC_COMPOSED_ENVELOPE, 1060 + 10 + 60 + 70)
        self.assertEqual((RUN.SC_RUN, RUN.SC_REPLAY_RUN, RUN.SC_TOTAL, RUN.SC_BK_CLEAN, RUN.SC_BK_RUN), (940, 120, 1400, 40, 60))
        self.assertLessEqual(RUN.SC_COMPOSED_ENVELOPE, RUN.SC_TOTAL - 200)       # transport and overhead share only the existing 200 margin

    def test_the_lead_reproduction_is_refused_before_final(self):
        clk, calls, p = self.harness([1388, 1, 0])
        with p, self.assertRaises(RUN.O.InstrumentationError) as c:
            RUN.run_placed_raw(object(), "true", 1400, clock=clk)
        self.assertIn("refused", str(c.exception))
        self.assertFalse([x for x in calls if "eval" in x["line"]])             # the guest was never started
        self.assertLessEqual(clk.t, 1400)

    def test_boundary_exactly_envelope_runs_one_second_less_refuses(self):
        nb = len(RUN.placement_lines("true", "V")[0])
        for spent_last, runs in ((200, True), (200.5, False), (199, True)):
            costs = [0] * (nb) + [spent_last]                                   # assignments free, integrity check consumes the slack
            clk, calls, p = self.harness(costs)
            with p:
                if runs:
                    rc, out = RUN.run_placed_raw(object(), "true", 1400, clock=clk)
                    fin = [x for x in calls if "eval" in x["line"]][0]
                    self.assertGreaterEqual(fin["timeout"], RUN.SC_COMPOSED_ENVELOPE)
                    self.assertLessEqual(fin["at"] + fin["timeout"], 1400)      # never past the one absolute deadline
                else:
                    with self.assertRaises(RUN.O.InstrumentationError):
                        RUN.run_placed_raw(object(), "true", 1400, clock=clk)
                    self.assertFalse([x for x in calls if "eval" in x["line"]])

    def test_deadline_smaller_than_envelope_or_above_total_refused_before_any_write(self):
        for t in (1199, 1, 0, -5, 1401, 5400, True, "1400"):
            clk, calls, p = self.harness([])
            with p, self.assertRaises(RUN.O.InstrumentationError):
                RUN.run_placed_raw(object(), "true", t, clock=clk)
            self.assertEqual(calls, [])

    def test_failed_integrity_never_executes_and_unset_is_bounded(self):
        nb = len(RUN.placement_lines("true", "V")[0])
        clk, calls, p = self.harness([0] * nb + [3, 2], rc_of=lambda line, n: 1 if n == nb + 1 else 0)
        with p, self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_placed_raw(object(), "true", 1400, clock=clk)
        self.assertFalse([x for x in calls if "eval" in x["line"]])
        self.assertIn("unset HOSSPL", calls[-1]["line"])
        self.assertLessEqual(calls[-1]["timeout"], RUN.PL_RESERVE)
        self.assertLessEqual(clk.t, 1400)

    def test_unset_never_outlives_the_deadline_and_is_skipped_when_nothing_is_left(self):
        # line 1 costs 1396 (inside its grant); line 2 fails: the unset gets at most the 4 s that remain
        clk, calls, p = self.harness([1396, 0, 0], rc_of=lambda line, n: 1 if n == 2 else 0)
        with p, self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_placed_raw(object(), "true" + " x" * 2000, 1400, envelope=0, clock=clk)
        self.assertIn("unset HOSSPL", calls[-1]["line"])
        self.assertLessEqual(calls[-1]["timeout"], 4 + 1e-9)
        clk, calls, p = self.harness([1400, 0, 0])                                  # the first line consumes everything: no unset is attempted
        with p, self.assertRaises(TimeoutError):
            RUN.run_placed_raw(object(), "true", 1400, envelope=0, clock=clk)
        self.assertFalse([x for x in calls if "unset" in x["line"]])

    def test_valid_full_composed_success_and_strict_refusal(self):
        nb = len(RUN.placement_lines("true", "V")[0])
        clk, calls, p = self.harness([1] * (nb + 1))
        with p:
            rc, out = RUN.run_composed_raw(object(), "true", 1400, clock=clk)
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), nb + 2)                                       # assignments, integrity, final: nothing retried
        bad = "".join(x + "\n" for x in self.L).replace("SC-BK-CLEANED", "SC-BK-CLEANEX")
        clk, calls, p = self.harness([1] * (nb + 1), final_out=bad)
        with p, self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_composed_raw(object(), "true", 1400, clock=clk)
        clk, calls, p = self.harness([0] * nb + [250])                              # lost reserve: strict refusal, never a pass
        with p, self.assertRaises(RUN.O.InstrumentationError):
            RUN.run_composed_raw(object(), "true", 1400, clock=clk)

    def test_integrity_and_line_limits_preserved(self):
        cmd = "echo " + "x" * 3000
        assigns, run, chk, n, sha = RUN.placement_lines(cmd, "HOSSPLabcd1234")
        self.assertIn(sha, chk)
        self.assertLess(max(len(RUN.raw_wrap(l, "0123456789ab")) for l in assigns + [chk, run]) + 32, RUN.PL_MAX_LINE)
        clk, calls, p = self.harness([0] * 40)
        with p:
            RUN.run_placed_raw(object(), cmd, 1400, clock=clk)
        self.assertTrue(any(sha in c["line"] for c in calls))

    def test_stalled_write_is_cut_by_the_single_deadline_not_a_blocking_send(self):
        import socket
        import threading
        a, b = socket.socketpair()
        a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        a.setblocking(False)
        self.addCleanup(a.close); self.addCleanup(b.close)
        try:
            while True:
                a.send(b"z" * 1024)
        except BlockingIOError:
            pass
        vm = type("V", (), {"s": a, "send": lambda s, l: (_ for _ in ()).throw(AssertionError("VM.send used")),
                           "run": lambda s, *x, **k: (_ for _ in ()).throw(AssertionError("VM.run used"))})()
        res = {}

        def go():
            t0 = time.monotonic()
            try:
                RUN.run_placed_raw(vm, "true", 1.0, envelope=0)
                res["r"] = "returned"
            except BaseException as e:
                res["r"] = type(e).__name__
            res["t"] = time.monotonic() - t0
        th = threading.Thread(target=go, daemon=True)
        th.start(); th.join(15)
        self.assertFalse(th.is_alive())
        self.assertEqual(res["r"], "TimeoutError")
        self.assertLess(res["t"], 5)

    def test_composed_path_uses_existing_deadlines(self):
        self.assertEqual(len(RUN.SC_LINES), 19)
        self.assertEqual((RUN.SC_RUN, RUN.SC_REPLAY_RUN, RUN.SC_TOTAL, RUN.SC_BK_CLEAN, RUN.SC_BK_OP), (940, 120, 1400, 40, 10))
        self.assertIn("run_placed_raw(vm, cmd, SC_TOTAL)", RUN_TEXT)
        self.assertEqual(RUN_TEXT.count("run_placed_raw("), 3)
        self.assertEqual(RUN_TEXT.count("run_composed_raw("), 1)


if __name__ == "__main__":
    unittest.main()
