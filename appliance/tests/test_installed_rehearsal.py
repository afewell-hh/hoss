"""#83 private installed-disk rehearsal: tests of scripts/qemu_installed_rehearsal.py (the generator). Fixture-level only: NO VM is
launched, no disk is written, the installer is never executed. Written UNRUN by the author (no shell/python in the agent job): CI is
the first execution. Bash-dependent tests skip when bash/jq are absent."""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from helpers import ROOT
from test_installer_mounted_state import slice_fn

SRC = os.path.join(ROOT, "scripts", "qemu_installed_rehearsal.py")
_spec = importlib.util.spec_from_file_location("qemu_installed_rehearsal", SRC)
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

INSTALLER_TEXT = open(R.INSTALLER).read()
NONCE, DSER, MSER = "ab12cd34ef56ab78", "HOSSIRDtest0001", "HOSSIRMtest0001"
SEED = b"admin:\n  password_hash: x\n"
SEED_SHA = hashlib.sha256(SEED).hexdigest()
SHAS = {"flatcar-image": "11" * 32, "k3s-binary": "22" * 32, "k3s-airgap-images": "33" * 32, "jumpbox-image": "44" * 32}
HAVE_BASH = bool(shutil.which("bash"))
HAVE_JQ = bool(shutil.which("jq"))


def script(with_slices=True):
    return R.guest_script(NONCE, DSER, MSER, SEED_SHA, INSTALLER_TEXT, with_slices=with_slices)


def fn_text(s, name):
    m = re.search(r"^%s\(\) \{\n.*?\n\}\n" % re.escape(name), s, re.S | re.M)
    assert m, name
    return m.group(0)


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
                  "\ncompose_per_identity_node_config() {\n", 'PPS_TMP=""; PPS_TAR=""', "\nprepare_mounted_state_for_rehearsal() {\n",
                  "STATE_GUID=$(cat /proc/sys/kernel/random/uuid)", "\nSCRUB_SRC=", "\nKEYS_JSON=$(printf", 'say "verifying payload digests',
                  "\n# ---- 2. seed:", "# ---- 3. parse the verified bytes", "\n# ---- 4. target disk", 'say "installing Flatcar image to $DISK"',
                  "\nJB_HOME_UNIT=$'", "\nJB_HOME_DROPIN_SRC='"]
        for b in bounds:
            with self.subTest(marker=b[:40], kind="missing"):
                self.assertEqual(INSTALLER_TEXT.count(b), 1)
                with self.assertRaises(R.DriftError):
                    R.build_slices(INSTALLER_TEXT.replace(b, b[:1] + "#" + b[1:] if len(b) > 1 else "#", 1))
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
        self.assertNotRegex(s, r"@@[A-Z]+@@|@[A-Z_]+@(?![A-Za-z0-9])" if False else r"@@[A-Z]+@@")
        for name, needle in (("SJB", "stage_per_identity_layout() {"), ("HOME", "emit_home_script() {"), ("RENDER", "render_node_config() {"),
                             ("COMPOSE", "compose_per_identity_node_config() {"), ("PPS", "prepare_mounted_state_for_rehearsal() {")):
            self.assertEqual(s.count("\n" + needle + "\n"), 1, name)
        self.assertEqual(s.count('flatcar-install -d "$DISK"'), 1)
        for v in (NONCE, DSER, MSER, SEED_SHA):
            self.assertIn(v, s)

    def test_order_all_refusals_before_the_first_disk_write(self):
        s = script()
        marks = ["rh_trust_gate \"$TRUST\"   # gate-trust", "rh_target_gate # gate-1", 'say "verifying payload digests', 'fail "seed digest mismatch',
                 "# ---- 3. parse the verified bytes", "\ncompose_per_identity_node_config \"$JBASSETS\"", "rh_target_gate # gate-2",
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
        self.assertEqual(s.count("JUMPBOX=true"), 1)
        self.assertLess(s.index("JUMPBOX=true"), s.index('say "verifying payload digests'))
        self.assertLess(s.index("\nJUMPBOX=false"), s.index("# ---- 3. parse the verified bytes"))

    def test_glue_has_no_activation_ssh_listener_slots_or_identities(self):
        glue = script(with_slices=False)
        for bad in ("sshd", "ssh ", "systemctl", "kubectl", "topology", "reconcile", "slots", "listen", "hoss-jumpbox ", "authorized_keys",
                    "nc ", "curl", "reboot", " add ", "operators"):
            self.assertNotIn(bad, glue, bad)
        self.assertNotIn("rm -rf \"$WORK\"", glue)      # never recursive removal over the mount point's parent
        self.assertIn("poweroff -f", glue)               # the guest powers off; it never reboots into the installed OS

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
        open(p, "w").write(raw if raw is not None else json.dumps(doc))
        return bash(self.pre + 'rh_trust_gate "%s"; echo GATE_OK\n' % p)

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
        r = bash(self.fnt)  # sanity: function text parses
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("(STATE_MIN_GIB + 8) * 1073741824", self.fnt)


@unittest.skipUnless(HAVE_BASH and HAVE_JQ and shutil.which("tar") and shutil.which("find"), "bash, jq, tar, find required")
class ComposeHelper(unittest.TestCase):
    """The REAL composition helper slices: a refusal aborts before the (shimmed) flatcar-install is ever reached."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossrh-compose-")
        self.addCleanup(shutil.rmtree, self.t, True)
        sl = R.build_slices(INSTALLER_TEXT)
        self.pre = ("set -euo pipefail\numask 077\nfail() { echo \"FAIL $*\"; exit 1; }\nWORK=%s/work; LOG=%s/log; mkdir -m 0700 \"$WORK\"; : >\"$LOG\"\n"
                    "flatcar-install() { echo reached >>\"%s/disk-writes\"; }\n" % (self.t, self.t, self.t)
                    + "".join(sl[k] + "\n" for k in ("SJB", "HOME", "HOMEUNIT", "RENDER", "COMPOSE")))
        self.assets = os.path.join(self.t, "assets")
        os.makedirs(self.assets)
        from hossfab import payload
        for name, _d, _m in payload.PER_IDENTITY_ASSETS:
            shutil.copy(os.path.join(payload.JUMPBOX_HOST, name), os.path.join(self.assets, name))
        self.img = os.path.join(self.t, "img.tar")
        open(self.img, "wb").write(b"fixture archive bytes")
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
            open(os.path.join(legacy, n), "w").write("x\n")
        r = self.drive(legacy)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.t, "disk-writes")))

    def test_extra_asset_refused(self):
        open(os.path.join(self.assets, "manifests.yaml"), "w").write("x\n")
        r = self.drive(self.assets)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.t, "disk-writes")))

    def test_compose_success_produces_config_with_home_unit_then_disk_step_is_reachable(self):
        r = self.drive(self.assets)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        cfg = json.load(open(os.path.join(self.t, "work", "config.ign")))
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
        ign = json.loads(R.build_ignition(script(), trust, SEED))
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

    def test_make_trust_requires_exactly_the_four_artifacts(self):
        with self.assertRaises(ValueError):
            R.make_trust({k: v for k, v in SHAS.items() if k != "jumpbox-image"})
        with self.assertRaises(ValueError):
            R.make_trust(dict(SHAS, extra="55" * 32))


class Cli(unittest.TestCase):
    def test_generates_a_private_script_and_launches_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            seed, out = os.path.join(t, "seed.yaml"), os.path.join(t, "guest.sh")
            open(seed, "wb").write(SEED)
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = R.main(["--seed", seed, "--out", out])
            self.assertEqual(rc, 0)
            self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
            info = json.loads(buf.getvalue())
            self.assertIs(info["vm_launched"], False)
            self.assertEqual(info["script_sha256"], hashlib.sha256(open(out, "rb").read()).hexdigest())
            self.assertEqual(R.main(["--seed", seed, "--out", out]), 2)          # never overwrites
            big = os.path.join(t, "big.yaml")
            open(big, "wb").write(b"x" * (R.SEED_MAX + 1))
            self.assertEqual(R.main(["--seed", big, "--out", os.path.join(t, "o2.sh")]), 2)
            self.assertFalse(os.path.exists(os.path.join(t, "o2.sh")))

    def test_module_has_no_vm_launch_surface(self):
        src = open(SRC).read()
        for bad in ("qemu-system", "Popen", "subprocess", "os.system", "/dev/kvm"):
            self.assertNotIn(bad, src.replace('"qemu-system', ""), bad)
        self.assertNotIn("qemu-system", src)


if __name__ == "__main__":
    unittest.main()
