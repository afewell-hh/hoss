"""#83 private prepare_mounted_state_for_rehearsal (hoss-install.sh): sliced out and run against a temp 'mount' with fake mountpoint/findmnt/
blkid shims (real fallocate/mkfs.ext4/sha256sum where present). Fixture-level; NOT a real mount. Written unrun by the author (no shell in
the agent job): CI is its first execution."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import ROOT

INSTALLER = os.path.join(ROOT, "installer", "hoss-install.sh")
GUID = "0123abcd-0000-0000-0000-000000000000"


def slice_fn(text):
    a = text.index("PPS_TMP=")
    return text[a:text.index("\n}\n", text.index("prepare_mounted_state_for_rehearsal() {")) + 3]


@unittest.skipUnless(shutil.which("bash") and shutil.which("fallocate") and shutil.which("mkfs.ext4") and shutil.which("findmnt")
                     and shutil.which("mountpoint"), "bash, fallocate, mkfs.ext4, findmnt, mountpoint required")
class MountedState(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-pps-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mnt = os.path.join(self.t, "state")
        os.makedirs(os.path.join(self.mnt, "k3s", "agent", "images"))
        self.arc = os.path.join(self.t, "a.tar")
        open(self.arc, "wb").write(b"archive-bytes" * 100)
        self.dig = hashlib.sha256(open(self.arc, "rb").read()).hexdigest()
        self.bin = os.path.join(self.t, "bin")
        os.makedirs(self.bin)
        # util-linux semantics: 0 mountpoint, 1 not a mountpoint, 32 error; "mpstatus" lines "<path> <code>" force a status
        self.shim("mountpoint", f'#!/bin/bash\nfor a; do :; done\nf=$(grep -F "$a " "{self.t}/mpstatus" 2>/dev/null | head -n1 | cut -d" " -f2)\n'
                  f'[ -z "$f" ] || exit "$f"\ngrep -qxF "$a" "{self.t}/mounts" && exit 0\nexit 1\n')
        self.shim("findmnt", "#!/bin/bash\necho /dev/vda10\n")
        self.shim("blkid", f'#!/bin/bash\necho "$(cat "{self.t}/guid")"\n')
        open(os.path.join(self.t, "mounts"), "w").write(self.mnt + "\n")
        open(os.path.join(self.t, "guid"), "w").write(GUID.upper() + "\n")

    def shim(self, n, body):
        p = os.path.join(self.bin, n)
        open(p, "w").write(body)
        os.chmod(p, 0o755)

    def run_fn(self, mnt=None, arc=None, dig=None, guid=GUID, mib="2", inodes="128", args=None, cond=False):
        """Runs the sliced helper with the REAL installer fail() (installer line 24: it removes $WORK, which here contains the state
        mount and the caller's archive) under set -e. cond=True tests the status in an `if` (set -e suspended)."""
        text = open(INSTALLER).read()
        realfail = [l for l in text.splitlines() if l.startswith("fail() { printf 'HOSS-INSTALL: REFUSED")][0]
        call = 'prepare_mounted_state_for_rehearsal "$@"'
        call = ('if %s; then rc=0; else rc=$?; fi' % call) if cond else ('rc=0; %s || rc=$?' % call)
        s = (f'WORK="{self.t}"; LOG="{self.t}.log"; : > "$LOG"\n{realfail}\nset -euo pipefail\numask 077\n' + slice_fn(text) +
             f'\n{call}\necho "rc=$rc"\nexit "$rc"\n')
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        a = args if args is not None else [mnt or self.mnt, arc or self.arc, dig or self.dig, guid, mib, inodes]
        return subprocess.run(["bash", "-c", s, "x", *a], capture_output=True, text=True, timeout=120, env=env)

    def prior(self):
        p = os.path.join(self.mnt, "k3s/agent/images/prior.tar")
        open(p, "wb").write(b"prior-bytes")
        return p

    def assert_intact(self, p):
        self.assertTrue(os.path.isdir(self.t), "WORK was removed")
        self.assertEqual(open(p, "rb").read(), b"prior-bytes")
        self.assertEqual(open(self.arc, "rb").read(), b"archive-bytes" * 100)
        self.assertEqual(self.leftovers(), ["prior.tar"])
        self.assertEqual(self.outputs(), [False, False, False])

    def test_early_and_late_refusal_never_run_global_cleanup(self):
        p = self.prior()
        for cond in (False, True):
            for kw in (dict(dig="zz"), dict(guid="nope"), dict(args=["a", "b"])):
                with self.subTest(cond=cond, kw=kw):
                    r = self.run_fn(cond=cond, **kw)
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn("rc=", r.stdout)                       # returned, did not exit via fail()
                    self.assert_intact(p)
        self.shim("mkfs.ext4", "#!/bin/bash\nexit 1\n")
        r = self.run_fn(cond=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("rc=", r.stdout)
        self.assert_intact(p)

    def test_one_shot_unlink_failure_after_publication_leaves_no_residue(self):
        p = self.prior()
        flag = os.path.join(self.t, "rmfail")
        real = shutil.which("rm")
        self.shim("rm", f'#!/bin/bash\ncase "$*" in *.hoss-jbimg.*) if [ ! -e "{flag}" ]; then : > "{flag}"; exit 1; fi;; esac\nexec {real} "$@"\n')
        for cond in (False, True):
            if os.path.exists(flag):
                os.unlink(flag)
            r = self.run_fn(cond=cond)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertTrue(os.path.exists(flag))
            self.assert_intact(p)

    def test_destination_directory_appearing_before_publication_is_not_followed_or_removed(self):
        p = self.prior()
        final = os.path.join(self.mnt, "k3s/agent/images/hoss-jumpbox-image.tar")
        real = shutil.which("cp")
        self.shim("cp", f'#!/bin/bash\n{real} "$@" || exit 1\nmkdir "{final}"\n')
        r = self.run_fn()
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(final))
        self.assertEqual(os.listdir(final), [])                          # nothing linked inside it, and the foreign dir is kept
        self.assertEqual(sorted(self.leftovers()), ["hoss-jumpbox-image.tar", "prior.tar"])
        self.assertEqual(open(p, "rb").read(), b"prior-bytes")

    def test_ambiguous_mount_source_refused(self):
        self.shim("findmnt", "#!/bin/bash\nprintf '/dev/vda10\\n/dev/vdb1\\n'\n")
        p = self.prior()
        r = self.run_fn()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ambiguous", r.stderr)
        self.assert_intact(p)

    def test_success_with_prior_state_and_in_conditional(self):
        p = self.prior()
        r = self.run_fn(cond=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(self.leftovers()), ["hoss-jumpbox-image.tar", "prior.tar"])
        self.assertEqual(open(p, "rb").read(), b"prior-bytes")

    def outputs(self):
        return [os.path.exists(os.path.join(self.mnt, p)) for p in ("audit", "jumpbox-home", "k3s/agent/images/hoss-jumpbox-image.tar")]

    def leftovers(self):
        return [f for f in os.listdir(os.path.join(self.mnt, "k3s/agent/images"))]

    def test_success_installs_identical_archive_audit_and_allocated_home(self):
        r = self.run_fn()
        self.assertEqual(r.returncode, 0, r.stderr)
        img = os.path.join(self.mnt, "k3s/agent/images/hoss-jumpbox-image.tar")
        self.assertEqual(open(img, "rb").read(), open(self.arc, "rb").read())
        self.assertEqual(oct(os.stat(os.path.join(self.mnt, "audit")).st_mode & 0o777), "0o700")
        h = os.path.join(self.mnt, "jumpbox-home")
        st = os.stat(os.path.join(h, "home.img"))
        self.assertEqual(st.st_size, 2 * 1048576)
        self.assertGreaterEqual(st.st_blocks * 512, st.st_size)
        self.assertEqual(open(os.path.join(h, "size-bytes")).read().strip(), str(2 * 1048576))
        self.assertEqual(self.leftovers(), ["hoss-jumpbox-image.tar"])
        self.assertEqual(sorted(os.listdir(self.mnt)), ["audit", "jumpbox-home", "k3s"])    # no slots, no credentials, nothing else

    def test_wrong_digest_binding_and_mount_refused_with_nothing_created(self):
        cases = [dict(dig="0" * 64), dict(guid="ffffffff-0000-0000-0000-000000000000"), dict(mib="0"), dict(inodes="x")]
        for kw in cases:
            with self.subTest(kw):
                r = self.run_fn(**kw)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.outputs(), [False, False, False])
                self.assertEqual(self.leftovers(), [])
        open(os.path.join(self.t, "mounts"), "w").write("")          # not a mountpoint
        self.assertNotEqual(self.run_fn().returncode, 0)
        self.assertEqual(self.outputs(), [False, False, False])

    def test_nested_mount_symlink_and_missing_directories_refused(self):
        open(os.path.join(self.t, "mounts"), "a").write(os.path.join(self.mnt, "k3s/agent/images") + "\n")
        r = self.run_fn()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nested mount", r.stderr)
        self.assertEqual(self.outputs(), [False, False, False])
        open(os.path.join(self.t, "mounts"), "w").write(self.mnt + "\n")
        imgs = os.path.join(self.mnt, "k3s/agent/images")
        os.rmdir(imgs)
        os.makedirs(os.path.join(self.t, "elsewhere"))
        os.symlink(os.path.join(self.t, "elsewhere"), imgs)
        self.assertNotEqual(self.run_fn().returncode, 0)
        self.assertEqual(os.listdir(os.path.join(self.t, "elsewhere")), [])
        os.unlink(imgs)
        self.assertNotEqual(self.run_fn().returncode, 0)             # missing: never created here
        self.assertFalse(os.path.exists(imgs))

    def test_child_mountpoint_requires_affirmative_not_a_mount_status(self):
        p = self.prior()
        sentinel = os.path.join(self.t, "cp-called")
        real = shutil.which("cp")
        self.shim("cp", f'#!/bin/bash\n: > "{sentinel}"\nexec {real} "$@"\n')
        shim_mktemp = os.path.join(self.t, "mktemp-called")
        realmk = shutil.which("mktemp")
        self.shim("mktemp", f'#!/bin/bash\n: > "{shim_mktemp}"\nexec {realmk} "$@"\n')
        for rel in ("k3s", "k3s/agent", "k3s/agent/images"):
            child = os.path.join(self.mnt, rel)
            for code in (0, 2, 32, 127, 255):
                with self.subTest(depth=rel, status=code):
                    open(os.path.join(self.t, "mpstatus"), "w").write(f"{child} {code}\n")
                    r = self.run_fn()
                    self.assertNotEqual(r.returncode, 0, r.stdout)
                    self.assertIn("rc=", r.stdout)
                    self.assertFalse(os.path.exists(sentinel), "copy reached")
                    self.assertFalse(os.path.exists(shim_mktemp), "temporary file created")
                    self.assert_intact(p)
        # error text distinguishes an error from a real nested mount
        open(os.path.join(self.t, "mpstatus"), "w").write(f"{self.mnt}/k3s 32\n")
        self.assertIn("cannot determine", self.run_fn().stderr)
        open(os.path.join(self.t, "mpstatus"), "w").write(f"{self.mnt}/k3s 0\n")
        self.assertIn("nested mount", self.run_fn().stderr)
        # status 1 (the normal plain child) is the only accepted one, and the positive path still publishes
        open(os.path.join(self.t, "mpstatus"), "w").write(f"{self.mnt}/k3s 1\n{self.mnt}/k3s/agent 1\n{self.mnt}/k3s/agent/images 1\n")
        r = self.run_fn()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(sentinel))

    def test_root_mount_error_status_is_refused(self):
        open(os.path.join(self.t, "mpstatus"), "w").write(f"{self.mnt} 32\n")
        self.assertNotEqual(self.run_fn().returncode, 0)
        self.assertEqual(self.outputs(), [False, False, False])

    def test_existing_outputs_are_never_overwritten_or_followed(self):
        imgs = os.path.join(self.mnt, "k3s/agent/images")
        target = os.path.join(self.t, "victim")
        open(target, "w").write("keep")
        os.symlink(target, os.path.join(imgs, "hoss-jumpbox-image.tar"))
        self.assertNotEqual(self.run_fn().returncode, 0)
        self.assertEqual(open(target).read(), "keep")
        os.unlink(os.path.join(imgs, "hoss-jumpbox-image.tar"))
        for name in ("audit", "jumpbox-home"):
            os.mkdir(os.path.join(self.mnt, name))
            open(os.path.join(self.mnt, name, "mine"), "w").write("x")
            self.assertNotEqual(self.run_fn().returncode, 0, name)
            self.assertEqual(open(os.path.join(self.mnt, name, "mine")).read(), "x")
            shutil.rmtree(os.path.join(self.mnt, name))
        self.assertEqual(self.leftovers(), [])

    def test_partial_failure_removes_only_owned_outputs(self):
        self.shim("mkfs.ext4", "#!/bin/bash\nexit 1\n")              # shadows the real tool: formatting fails after archive+audit+home were created
        r = self.run_fn()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.outputs(), [False, False, False])
        self.assertEqual(self.leftovers(), [])

    def test_symlinked_or_relative_mount_and_bad_archive_refused(self):
        link = os.path.join(self.t, "lnk")
        os.symlink(self.mnt, link)
        self.assertNotEqual(self.run_fn(mnt=link).returncode, 0)
        self.assertNotEqual(self.run_fn(mnt="state").returncode, 0)
        alias = os.path.join(self.t, "alias.tar")
        os.symlink(self.arc, alias)
        self.assertNotEqual(self.run_fn(arc=alias).returncode, 0)
        self.assertEqual(self.outputs(), [False, False, False])

    def test_defined_only_and_defaults_unchanged(self):
        s = open(INSTALLER).read()
        lines = [l for l in s.splitlines() if "prepare_mounted_state_for_rehearsal" in l and not l.lstrip().startswith("#")]
        self.assertEqual(lines, ["prepare_mounted_state_for_rehearsal() {"])                # no caller
        self.assertLess(s.index("unsupported layout"), s.index("blkid -t LABEL=HOSS-ISO"))
        self.assertLess(s.index("shared-operator jumpbox, which is unavailable"), s.index("blkid -t LABEL=HOSS-ISO"))
        self.assertNotIn("emit_home_script", slice_fn(s))                                    # the home script source is untouched
