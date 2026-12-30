"""#83 private prepare_mounted_state_for_rehearsal (hoss-install.sh): sliced out and run against a temp 'mount' with fake mountpoint/findmnt/
blkid shims (real fallocate/mkfs.ext4/sha256sum where present). Fixture-level; NOT a real mount. Written unrun by the author (no shell in
the agent job): CI is its first execution."""
import hashlib
import os
import re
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
        # The state root is an ordinary temp dir, so ONLY it (and paths listed in "mounts") is answered by the shim. Every other path goes
        # to the REAL mountpoint(1); "mpstatus" lines "<path> <code>" may force a status for error injection.
        realmp = shutil.which("mountpoint")
        self.shim("mountpoint", f'#!/bin/bash\nfor a; do :; done\nf=$(grep -F "$a " "{self.t}/mpstatus" 2>/dev/null | head -n1 | cut -d" " -f2)\n'
                  f'[ -z "$f" ] || exit "$f"\ngrep -qxF "$a" "{self.t}/mounts" && exit 0\n[ "$a" = "{self.mnt}" ] && exit 1\nexec {realmp} "$@"\n')
        # Unprivileged fixtures cannot create root-owned files. Model ONLY the owner in the '%u:%a:%s' probe: a file owned by the running
        # test user reports uid 0 (the production expectation). $t/owner_override, when present, forces another reported uid (wrong-owner
        # denial). Mode, size, link count, bytes and live-descriptor identity are the real values; the installer is unchanged.
        realstat = shutil.which("stat")
        self.shim("stat", f'#!/bin/bash\nout=$({realstat} "$@") || exit $?\nif [ "$1" = "-c" ] && [ "$2" = "%u:%a:%s" ]; then\n'
                  f'  uid=${{out%%:*}}; rest=${{out#*:}}\n  if [ -e "{self.t}/owner_override" ]; then uid=$(cat "{self.t}/owner_override")\n'
                  f'  elif [ "$uid" = "{os.getuid()}" ]; then uid=0; fi\n  out="$uid:$rest"\nfi\nprintf "%s\\n" "$out"\n')
        self.shim("findmnt", "#!/bin/bash\necho /dev/vda10\n")
        self.shim("blkid", f'#!/bin/bash\necho "$(cat "{self.t}/guid")"\n')
        open(os.path.join(self.t, "mounts"), "w").write(self.mnt + "\n")
        open(os.path.join(self.t, "guid"), "w").write(GUID.upper() + "\n")

    def shim(self, n, body):
        p = os.path.join(self.bin, n)
        open(p, "w").write(body)
        os.chmod(p, 0o755)

    def run_fn(self, mnt=None, arc=None, dig=None, guid=GUID, mib="2", inodes="128", args=None, cond=False, fdinfo=None):
        """Runs the sliced helper with the REAL installer fail() (installer line 24: it removes $WORK, which here contains the state
        mount and the caller's archive) under set -e. cond=True tests the status in an `if` (set -e suspended)."""
        text = open(INSTALLER).read()
        realfail = [l for l in text.splitlines() if l.startswith("fail() { printf 'HOSS-INSTALL: REFUSED")][0]
        call = 'prepare_mounted_state_for_rehearsal "$@"'
        call = ('if %s; then rc=0; else rc=$?; fi' % call) if cond else ('rc=0; %s || rc=$?' % call)
        hook = ""
        if fdinfo:   # {call_index: fake-fdinfo-dir}: call 1 = root, 2 = k3s, 3 = agent, 4 = images. Other calls read the REAL /proc fdinfo.
            sw = " ".join(f'{i}) PPS_FDINFO="{d}";;' for i, d in fdinfo.items())
            hook = ('PPS_N=0\neval "$(declare -f pps_fdmnt | sed "1s/pps_fdmnt/pps_fdmnt_real/")"\n'
                    'pps_fdmnt() { PPS_N=$((PPS_N+1)); local real=/proc/self/fdinfo rc=0; case $PPS_N in %s esac; '
                    'pps_fdmnt_real "$1" || rc=$?; PPS_FDINFO=$real; return $rc; }\n' % sw)
        s = (f'WORK="{self.t}"; LOG="{self.t}.log"; : > "$LOG"\n{realfail}\nset -euo pipefail\numask 077\n' + slice_fn(text) + hook +
             f'\n{call}\necho "rc=$rc"\nexit "$rc"\n')
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        a = args if args is not None else [mnt or self.mnt, arc or self.arc, dig or self.dig, guid, mib, inodes]
        return subprocess.run(["bash", "-c", s, "x", *a], capture_output=True, text=True, timeout=120, env=env)

    def run_script(self, body):
        """Like run_fn but runs several calls in ONE shell so pending ownership persists between them."""
        text = open(INSTALLER).read()
        realfail = [l for l in text.splitlines() if l.startswith("fail() { printf 'HOSS-INSTALL: REFUSED")][0]
        s = (f'WORK="{self.t}"; LOG="{self.t}.log"; : > "$LOG"\n{realfail}\numask 077\n' + slice_fn(text) +
             f'\nA=("{self.mnt}" "{self.arc}" "{self.dig}" "{GUID}" 2 128)\n' + body)
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        return subprocess.run(["bash", "-c", s], capture_output=True, text=True, timeout=120, env=env)

    @staticmethod
    def lineval(out, key):
        return [l.split("=", 1)[1].strip() for l in out.splitlines() if l.startswith(key + "=")][0]

    def test_incomplete_rollback_is_terminal_audit_pending(self):
        self.assert_terminal("audit")

    def test_incomplete_rollback_is_terminal_jumpbox_home_pending(self):
        self.assert_terminal("jumpbox-home")

    def assert_terminal(self, target):
        """One case per unittest method (fresh setUp: archive, logs, flags). The shared helper keeps every assertion for both targets."""
        real = shutil.which("rm")
        rmlog = os.path.join(self.t, "rmlog")
        flag = os.path.join(self.t, "rmfail_%s")
        if True:
            with self.subTest(target=target):
                shutil.rmtree(os.path.join(self.mnt, "audit"), True)
                shutil.rmtree(os.path.join(self.mnt, "jumpbox-home"), True)
                open(rmlog, "w").close()
                open(flag % target, "w").close()
                # audit / jumpbox-home are removed by a NON-recursive rmdir of the directory itself; archive/temp/known files by rm -f.
                # Both removal commands are logged to the same file so the "no further removal" counts cover every removal command.
                self.shim("rm", f'#!/bin/bash\necho "rm $*" >> "{rmlog}"\nexec {real} "$@"\n')
                # While the retained root descriptor is live, the shim independently records the EXACT target argument it was asked to
                # remove and the device:inode of that argument's parent (stat -L follows the descriptor path). Never dereferenced later.
                att = os.path.join(self.t, "attempt")
                attp = os.path.join(self.t, "attempt_parent")
                self.shim("rmdir", f'#!/bin/bash\necho "rmdir $*" >> "{rmlog}"\nfor a; do case "$a" in */{target}) '
                                   f'echo "$a" >> "{att}"; stat -L -c "%d:%i" -- "$(dirname -- "$a")" >> "{attp}"; '
                                   f'[ -e "{flag % target}" ] && exit 1;; esac; done\n'
                                   f'exec {shutil.which("rmdir")} "$@"\n')
                root_st = os.stat(self.mnt)
                root_id = f"{root_st.st_dev}:{root_st.st_ino}"
                self.shim("mkfs.ext4", "#!/bin/bash\nexit 1\n")          # preparation fails after every output was created
                other = "jumpbox-home" if target == "audit" else "audit"
                tar = f"{self.mnt}/k3s/agent/images/hoss-jumpbox-image.tar"
                kept = f"{self.mnt}/{target}"
                state = 'echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n'
                r = self.run_script(
                    'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "first=$rc"\n'
                    + state.replace("pending=", "pending1=") +
                    # presence is captured INSIDE the shell, immediately after the failed call and before any later call
                    f'[ -e "{kept}" ] && echo "kept_present1=yes" || echo "kept_present1=no"\n'
                    f'[ -e "{self.mnt}/{other}" ] && echo "other_present1=yes" || echo "other_present1=no"\n'
                    f'[ -e "{tar}" ] && echo "tar_present1=yes" || echo "tar_present1=no"\n'
                    f'echo "rmcalls1=$(wc -l < "{rmlog}")"\n'
                    # an outside party replaces the entries that were cleared (a saved pathname now names something that is NOT ours)
                    f': > "{tar}"; echo sentinel > "{tar}"\n'
                    f'mkdir -p "{self.mnt}/{other}"; echo sentinel > "{self.mnt}/{other}/sentinel"\n'
                    # the PENDING directory itself is moved to a sibling and a sentinel replacement takes its pending path
                    f'mv "{kept}" "{kept}.orig" && mkdir "{kept}" && echo sentinel > "{kept}/sentinel"; echo "swap=$?"\n'
                    # later calls: new preparation, explicit cleanup, with the fault still present
                    'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "second=$rc"\n'
                    + state.replace("pending=", "pending2=") +
                    'rc=0; pps_cleanup || rc=$?; echo "cleanup2=$rc"\n'
                    # fault lifted: still no removal by saved pathname, no preparation
                    # lift the fault with the captured ABSOLUTE real rm, NOT the logged shim, so the helper-removal count is untouched
                    f'"{real}" -f "{flag % target}"; echo "lift=$?"\n'
                    f'[ -e "{flag % target}" ] && echo "flag_present=yes" || echo "flag_present=no"\n'
                    'rc=0; pps_cleanup || rc=$?; echo "cleanup3=$rc"\n'
                    'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "third=$rc"\n'
                    + state.replace("pending=", "pending3=") +
                    f'echo "rmcalls3=$(wc -l < "{rmlog}")"\n')
                out = r.stdout
                self.assertIn("first=75", out, out + r.stderr)
                self.assertIn("ROLLBACK INCOMPLETE", r.stderr)
                self.assertIn(f"cannot remove owned entry {target}", r.stderr)
                # only the entry whose removal failed stays recorded; successfully removed ones were cleared individually, once
                # the pending record is the retained-descriptor path of the attempted target, captured independently by the shim
                attempts = open(att).read().splitlines()
                parents = open(attp).read().splitlines()
                self.assertEqual(len(attempts), 1, attempts)                    # one failed attempt, no retry
                self.assertEqual(parents, [root_id], parents)                   # parent is the original root by device/inode
                arg = attempts[0]
                self.assertRegex(arg, r"^/proc/[0-9]+/fd/[0-9]+/" + re.escape(target) + r"$")
                self.assertEqual(os.path.basename(arg), target)                 # leaf is the intended target
                expect = f"[|||{arg}]" if target == "jumpbox-home" else f"[||{arg}|]"   # exactly one slot, no other pending entry
                self.assertIn("pending1=" + expect, out)
                self.assertIn("kept_present1=yes", out)
                self.assertIn("other_present1=no", out)      # the cleared entry really was removed during the failed call
                self.assertIn("tar_present1=no", out)
                # every later call is refused with the persistent distinct status, records unchanged
                for k in ("second", "cleanup2", "cleanup3", "third"):
                    self.assertIn(f"{k}=75", out, out + r.stderr)
                for k in ("pending2=", "pending3="):
                    self.assertIn(k + expect, out)
                self.assertIn("STOPPED", r.stderr)
                self.assertIn("terminal", r.stderr)
                # no filesystem change after the initial rollback: not one further rm, the original stays, replacements survive
                self.assertEqual(self.lineval(out, "rmcalls1"), self.lineval(out, "rmcalls3"), out)
                self.assertIn("swap=0", out, out + r.stderr)
                self.assertIn("lift=0", out, out + r.stderr)
                self.assertIn("flag_present=no", out, out + r.stderr)
                self.assertFalse(os.path.exists(flag % target))
                self.assertTrue(os.path.isdir(kept + ".orig"))                       # the original pending directory survived
                self.assertEqual(open(os.path.join(kept, "sentinel")).read(), "sentinel\n")   # and so did the replacement at its path
                self.assertEqual(open(tar).read(), "sentinel\n")
                self.assertEqual(open(os.path.join(self.mnt, other, "sentinel")).read(), "sentinel\n")
                calls = open(rmlog).read().splitlines()
                self.assertEqual(sum(1 for c in calls if c.endswith("hoss-jumpbox-image.tar")), 1, calls)   # cleared entry removed exactly once
                self.assertEqual(sum(1 for c in calls if c.endswith("/" + other)), 1, calls)
                self.assertEqual(sum(1 for c in calls if c.endswith("/" + target)), 1, calls)               # one failed attempt, no retry

    def test_ordinary_refusal_and_success_leave_nothing_pending(self):
        r = self.run_script('rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" x || rc=$?; echo "bad=$rc"\n'
                            'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "ok=$rc"\n'
                            'echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n')
        self.assertIn("bad=64", r.stdout, r.stdout + r.stderr)
        self.assertIn("ok=0", r.stdout)
        self.assertIn("pending=[|||]", r.stdout)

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

    # --- retained images directory descriptor (SECURITY 5066858909, first slice). Audit/home and leaf-entry ownership stay OPEN. ---------
    def swap_images(self):
        """Shell snippet: move the validated images dir aside and put a replacement with an unrelated file in its place."""
        im = os.path.join(self.mnt, "k3s/agent/images")
        return f'mv "{im}" "{im}.orig" && mkdir "{im}" && echo unrelated > "{im}/unrelated"\n'

    def test_replacement_after_publication_is_refused_and_rollback_cleans_the_original(self):
        im = os.path.join(self.mnt, "k3s/agent/images")
        self.shim("mkfs.ext4", f'#!/bin/bash\n{self.swap_images()}exit 1\n')   # runs after publication, before the initial rollback
        r = self.run_fn()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(sorted(os.listdir(im)), ["unrelated"])                  # replacement holds nothing of ours, unrelated kept
        self.assertEqual(open(os.path.join(im, "unrelated")).read(), "unrelated\n")
        self.assertEqual(os.listdir(im + ".orig"), [])                           # published archive removed from the ORIGINAL directory
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "jumpbox-home")))

    def test_replacement_during_successful_home_work_is_refused_at_final_handoff(self):
        """Real mkfs.ext4 succeeds; images is moved aside during the LAST home sync (after size-bytes is recorded). Only the final
        handoff observation can catch it. Final observation only: ancestors / concurrent changes are not claimed."""
        im = os.path.join(self.mnt, "k3s/agent/images")
        flag = os.path.join(self.t, "swapped")
        realsync = shutil.which("sync")
        self.shim("sync", f'#!/bin/bash\nif [ -e "{self.mnt}/jumpbox-home/size-bytes" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n'
                          f'{self.swap_images()}fi\nexec {realsync} "$@"\n')
        r = self.run_script('n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
                            'n2=$(ls /proc/$$/fd | wc -l)\necho "rc=$rc"; echo "fds=$n1/$n2"; echo "ifd=[$PPS_IFD]"\n'
                            'echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n')
        self.assertTrue(os.path.exists(flag), "late swap point was not reached: " + r.stdout + r.stderr)
        self.assertEqual(self.lineval(r.stdout, "rc"), "1", r.stdout + r.stderr)   # refusal, not 75 and not success
        self.assertIn("images directory was replaced or moved", r.stderr)
        self.assertNotIn("cannot", r.stderr)                                      # refused on identity, not on a home-step failure
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2)                                                   # no leaked descriptor
        self.assertEqual(self.lineval(r.stdout, "ifd"), "[]")
        self.assertEqual(self.lineval(r.stdout, "pending"), "[|||]")
        self.assertEqual(os.listdir(im), ["unrelated"])                            # replacement and its contents untouched
        self.assertEqual(open(os.path.join(im, "unrelated")).read(), "unrelated\n")
        self.assertEqual(os.listdir(im + ".orig"), [])                             # original archive removed via the descriptor
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "jumpbox-home")))

    def test_replacement_before_publication_never_stages_into_the_detached_directory(self):
        im = os.path.join(self.mnt, "k3s/agent/images")
        real = shutil.which("cp")
        self.shim("cp", f'#!/bin/bash\n{real} "$@" || exit 1\n{self.swap_images()}')   # swap after the copy, before publication
        r = self.run_fn()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("replaced or moved", r.stderr)
        self.assertEqual(os.listdir(im), ["unrelated"])
        self.assertEqual(os.listdir(im + ".orig"), [])                           # temp removed from the original, nothing published
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))

    # --- retained mount-root descriptor: audit/home anchored to the verified root, not the caller's pathname (SECURITY 5066858909) -------
    def swap_root(self):
        """Shell snippet: move the validated state root aside and put a REPLACEMENT root at the caller's path. The replacement's k3s is a
        symlink to the original k3s so the images-directory observation still passes: only the root check can catch the redirect. It also
        holds foreign audit/ and jumpbox-home/ directories (with files) that must never be created in, entered or removed."""
        m = self.mnt
        return (f'mv "{m}" "{m}.orig" && mkdir "{m}" && ln -s "{m}.orig/k3s" "{m}/k3s" && mkdir "{m}/audit" "{m}/jumpbox-home" '
                f'&& echo foreign-a > "{m}/audit/foreign" && echo foreign-h > "{m}/jumpbox-home/foreign" && echo unrelated > "{m}/unrelated"\n')

    def assert_replacement_untouched(self):
        m = self.mnt
        self.assertEqual(sorted(os.listdir(m)), ["audit", "jumpbox-home", "k3s", "unrelated"])
        self.assertEqual(os.listdir(os.path.join(m, "audit")), ["foreign"])
        self.assertEqual(os.listdir(os.path.join(m, "jumpbox-home")), ["foreign"])
        self.assertEqual(open(os.path.join(m, "audit", "foreign")).read(), "foreign-a\n")
        self.assertEqual(open(os.path.join(m, "jumpbox-home", "foreign")).read(), "foreign-h\n")
        self.assertEqual(open(os.path.join(m, "unrelated")).read(), "unrelated\n")

    def root_redirect_case(self, shim_name, shim_body, expect_created, expect_msg):
        """expect_msg: the one specific diagnostic this case must produce (format refusal for mkfs; redirect diagnostic for the sync cases)."""
        self.shim(shim_name, shim_body)
        r = self.run_script('n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
                            'n2=$(ls /proc/$$/fd | wc -l)\necho "rc=$rc"; echo "fds=$n1/$n2"; echo "rfd=[$PPS_RFD] ifd=[$PPS_IFD]"\n'
                            'echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n')
        self.assertTrue(os.path.exists(os.path.join(self.t, "swapped")), "redirect point was not reached: " + r.stdout + r.stderr)
        self.assertEqual(self.lineval(r.stdout, "rc"), "1", r.stdout + r.stderr)          # refusal: not success, not 75
        self.assertIn(expect_msg, r.stderr)
        self.assertTrue(os.path.isdir(self.mnt + ".orig"))                                  # the swap completed
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2)                                                           # no leaked descriptor (root included)
        self.assertEqual(self.lineval(r.stdout, "rfd"), "[] ifd=[]")
        self.assertEqual(self.lineval(r.stdout, "pending"), "[|||]")
        self.assert_replacement_untouched()                                                # nothing created, entered or removed there
        orig = self.mnt + ".orig"
        self.assertEqual(os.listdir(os.path.join(orig, "k3s/agent/images")), [])            # archive/temp cleaned from the ORIGINAL
        self.assertEqual(sorted(e for e in os.listdir(orig) if e != "k3s"), [])             # audit/home cleaned from the ORIGINAL
        return r

    def test_root_redirected_before_audit_creation_is_refused_and_nothing_is_created_there(self):
        flag = os.path.join(self.t, "swapped")
        realsync = shutil.which("sync")
        # first sync = the archive copy (after the existing-output checks, before audit/home creation)
        self.root_redirect_case("sync", f'#!/bin/bash\nif [ ! -e "{flag}" ]; then : > "{flag}"\n{self.swap_root()}fi\nexec {realsync} "$@"\n', False,
                               "mount root was replaced or redirected")

    def test_root_redirected_before_forced_rollback_cleans_the_original_not_the_replacement(self):
        flag = os.path.join(self.t, "swapped")
        # audit and home already exist in the original; the failing mkfs swaps the root, then the initial rollback runs
        self.root_redirect_case("mkfs.ext4", f'#!/bin/bash\n: > "{flag}"\n{self.swap_root()}exit 1\n', True,
                               "cannot create the home filesystem")   # installer returns at the failed format, before any handoff observation

    def test_root_redirected_during_last_home_sync_is_refused_at_handoff(self):
        flag = os.path.join(self.t, "swapped")
        realsync = shutil.which("sync")
        self.root_redirect_case("sync", f'#!/bin/bash\nif [ -e "{self.mnt}/jumpbox-home/size-bytes" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n'
                                        f'{self.swap_root()}fi\nexec {realsync} "$@"\n', True,
                                "mount root was replaced or redirected")

    # --- intermediate k3s / agent directories are retained and bound, not re-opened by pathname (SECURITY 5066858909, chain slice) -------
    def swap_dir(self, which):
        """Shell snippet: move an INTERMEDIATE directory aside and put a replacement chain with an unrelated file in its place."""
        m = self.mnt
        if which == "k3s":
            return (f'mv "{m}/k3s" "{m}/k3s.orig" && mkdir -p "{m}/k3s/agent/images" && echo unrelated > "{m}/k3s/agent/images/unrelated"\n')
        return (f'mv "{m}/k3s/agent" "{m}/k3s/agent.orig" && mkdir -p "{m}/k3s/agent/images" && echo unrelated > "{m}/k3s/agent/images/unrelated"\n')

    def orig_images(self, which):
        return os.path.join(self.mnt, "k3s.orig/agent/images" if which == "k3s" else "k3s/agent.orig/images")

    CHAIN_SCRIPT = ('n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
                    'n2=$(ls /proc/$$/fd | wc -l)\necho "rc=$rc"; echo "fds=$n1/$n2"\n'
                    'echo "held=[$PPS_RFD|$PPS_KFD|$PPS_AGFD|$PPS_IFD|$PPS_AFD|$PPS_HFD]"; echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n')

    def assert_chain_refusal(self, r, which, msg):
        self.assertEqual(self.lineval(r.stdout, "rc"), "1", r.stdout + r.stderr)          # refusal: not success, not 75
        self.assertIn(msg, r.stderr)
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2)                                                           # every retained descriptor released
        self.assertEqual(self.lineval(r.stdout, "held"), "[|||||]")
        self.assertEqual(self.lineval(r.stdout, "pending"), "[|||]")
        rep = os.path.join(self.mnt, "k3s/agent/images")
        self.assertEqual(os.listdir(rep), ["unrelated"])                                  # nothing staged, published or removed in the replacement
        self.assertEqual(open(os.path.join(rep, "unrelated")).read(), "unrelated\n")
        self.assertEqual(os.listdir(self.orig_images(which)), [])                         # originals cleaned of anything this call created
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "jumpbox-home")))

    def test_intermediate_directory_changed_during_acquisition_is_refused(self):
        flag = os.path.join(self.t, "swapped")
        base = os.path.join(self.bin, "mountpoint.base")
        shutil.copy(os.path.join(self.bin, "mountpoint"), base)
        for which, hook in (("k3s", f"{self.mnt}/k3s"), ("agent", f"{self.mnt}/k3s/agent"), ("agent", f"{self.mnt}/k3s/agent/images"),
                            ("k3s", f"{self.mnt}/k3s/agent/images")):
            with self.subTest(swap=which, at=hook[len(self.mnt):]):
                self.tearDown_fixture()
                self.shim("mountpoint", f'#!/bin/bash\nfor a; do :; done\nif [ "$a" = "{hook}" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n'
                                        f'{self.swap_dir(which)}fi\nexec {base} "$@"\n')
                r = self.run_script(self.CHAIN_SCRIPT)
                self.assertTrue(os.path.exists(flag), "acquisition swap point was not reached: " + r.stdout + r.stderr)
                self.assertIn("replaced or redirected", r.stderr)
                self.assertEqual(self.lineval(r.stdout, "rc"), "1", r.stdout + r.stderr)
                n1, n2 = self.lineval(r.stdout, "fds").split("/")
                self.assertEqual(n1, n2)                                                   # partial acquisition released every descriptor
                self.assertEqual(self.lineval(r.stdout, "held"), "[|||||]")
                self.assertEqual(os.listdir(os.path.join(self.mnt, "k3s/agent/images")), ["unrelated"])
                self.assertEqual(os.listdir(self.orig_images(which)), [])                  # nothing was ever written into the original
                self.assertEqual(self.outputs()[:2], [False, False])
                os.unlink(flag)

    def tearDown_fixture(self):
        """Restore the pristine directory chain between subTests (the swap helpers move things aside)."""
        m = self.mnt
        if os.path.exists(os.path.join(self.t, "swapped")):
            os.unlink(os.path.join(self.t, "swapped"))
        shutil.rmtree(os.path.join(m, "k3s"), ignore_errors=True)
        shutil.rmtree(m + "/k3s.orig", ignore_errors=True)
        for e in ("audit", "jumpbox-home"):
            shutil.rmtree(os.path.join(m, e), ignore_errors=True)
        os.makedirs(os.path.join(m, "k3s", "agent", "images"))

    def test_intermediate_directory_changed_before_publication_never_stages_into_it(self):
        real = shutil.which("cp")
        for which in ("k3s", "agent"):
            with self.subTest(swap=which):
                self.tearDown_fixture()
                self.shim("cp", f'#!/bin/bash\n{real} "$@" || exit 1\n{self.swap_dir(which)}')   # after the staging copy, before publication
                r = self.run_script(self.CHAIN_SCRIPT)
                self.assert_chain_refusal(r, which, f"{which} directory was replaced or redirected")
                self.assertEqual(os.listdir(os.path.join(self.mnt, "k3s/agent/images")), ["unrelated"])   # no archive appeared in the replacement

    def test_intermediate_directory_changed_at_final_handoff_is_refused_and_rollback_uses_originals(self):
        realsync = shutil.which("sync")
        flag = os.path.join(self.t, "swapped")
        for which in ("k3s", "agent"):
            with self.subTest(swap=which):
                self.tearDown_fixture()
                if os.path.exists(flag):
                    os.unlink(flag)
                self.shim("sync", f'#!/bin/bash\nif [ -e "{self.mnt}/jumpbox-home/size-bytes" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n'
                                  f'{self.swap_dir(which)}fi\nexec {realsync} "$@"\n')
                r = self.run_script(self.CHAIN_SCRIPT)
                self.assertTrue(os.path.exists(flag), "late swap point was not reached: " + r.stdout + r.stderr)
                self.assertNotIn("cannot", r.stderr)                                       # refused on linkage, not on a home-step failure
                self.assert_chain_refusal(r, which, f"{which} directory was replaced or redirected")

    def test_failed_acquisition_at_each_depth_leaks_no_descriptor(self):
        for rel in ("k3s", "k3s/agent", "k3s/agent/images"):
            with self.subTest(depth=rel):
                open(os.path.join(self.t, "mpstatus"), "w").write(f"{self.mnt}/{rel} 1\n")
                r = self.run_script(self.CHAIN_SCRIPT)
                self.assertEqual(self.lineval(r.stdout, "rc"), "1", r.stdout + r.stderr)
                n1, n2 = self.lineval(r.stdout, "fds").split("/")
                self.assertEqual(n1, n2)
                self.assertEqual(self.lineval(r.stdout, "held"), "[|||||]")
        os.unlink(os.path.join(self.t, "mpstatus"))

    def test_success_retains_the_whole_chain_during_the_call_and_releases_it(self):
        r = self.run_script('n1=$(ls /proc/$$/fd | wc -l)\n'
                            'sync() { echo "mid=[$PPS_RFD|$PPS_KFD|$PPS_AGFD|$PPS_IFD]" >> "$WORK/mid"; command sync "$@"; }\n'
                            'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
                            'n2=$(ls /proc/$$/fd | wc -l)\necho "rc=$rc"; echo "fds=$n1/$n2"; echo "held=[$PPS_RFD|$PPS_KFD|$PPS_AGFD|$PPS_IFD]"\n')
        self.assertEqual(self.lineval(r.stdout, "rc"), "0", r.stdout + r.stderr)
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2)
        self.assertEqual(self.lineval(r.stdout, "held"), "[|||]")
        mids = [l for l in open(os.path.join(self.t, "mid")).read().splitlines()]
        self.assertTrue(mids)
        for l in mids:                                                                      # all four descriptors live while the work ran
            self.assertRegex(l, r"^mid=\[\d+\|\d+\|\d+\|\d+\]$")

    def test_success_is_unchanged_and_leaks_no_descriptor(self):
        r = self.run_script('n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
                            'n2=$(ls /proc/$$/fd | wc -l)\necho "rc=$rc"; echo "fds=$n1/$n2"; echo "ifd=[$PPS_IFD]"\n')
        self.assertEqual(self.lineval(r.stdout, "rc"), "0", r.stdout + r.stderr)
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2)
        self.assertEqual(self.lineval(r.stdout, "ifd"), "[]")
        self.assertEqual(open(os.path.join(self.mnt, "k3s/agent/images/hoss-jumpbox-image.tar"), "rb").read(), open(self.arc, "rb").read())

    def test_refusal_and_terminal_75_close_the_descriptor(self):
        real = shutil.which("rm")
        self.shim("mkfs.ext4", "#!/bin/bash\nexit 1\n")
        self.shim("rmdir", f'#!/bin/bash\nfor a; do case "$a" in */audit) exit 1;; esac; done\nexec {shutil.which("rmdir")} "$@"\n')
        r = self.run_script('n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
                            'n2=$(ls /proc/$$/fd | wc -l)\necho "rc=$rc"; echo "fds=$n1/$n2"\n')
        self.assertEqual(self.lineval(r.stdout, "rc"), "75", r.stdout + r.stderr)
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2)
        self.assertIn("audit='audit'", r.stderr)                                 # retained diagnostics by basename

    # --- non-recursive audit/home rollback: retained directory + file identity (SECURITY 5066858909, audit/home part) ------------------
    def failed_with(self, mkfs_body):
        """Runs one preparation whose mkfs.ext4 shim runs `mkfs_body` and fails (after every output exists), then a second call in the same
        shell after the unexpected state is cleared by the test. Returns (result, listing-before-second-call-marker)."""
        self.shim("mkfs.ext4", f'#!/bin/bash\n{mkfs_body}\nexit 1\n')
        return self.run_script(
            'n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
            'n2=$(ls /proc/$$/fd | wc -l)\necho "first=$rc"; echo "fds=$n1/$n2"; echo "afd=[$PPS_AFD] hfd=[$PPS_HFD] ifd=[$PPS_IFD]"\n'
            'echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n'
            # the unexpected state is removed (fault lifted) and the helper is called again: still terminal, no filesystem change
            f'find "{self.mnt}" -mindepth 1 -maxdepth 3 ! -path "{self.mnt}/k3s*" | LC_ALL=C sort > "{self.t}/before"\n'
            'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "second=$rc"\n'
            'rc=0; pps_cleanup || rc=$?; echo "cleanup=$rc"\n'
            f'find "{self.mnt}" -mindepth 1 -maxdepth 3 ! -path "{self.mnt}/k3s*" | LC_ALL=C sort > "{self.t}/after"\n')

    def assert_terminal_and_unchanged(self, r, images=()):
        """`images` = the exact expected listing of the retained images directory (empty for every caller except replacement_case)."""
        out = r.stdout
        self.assertEqual(self.lineval(out, "first"), "75", out + r.stderr)
        self.assertIn("ROLLBACK INCOMPLETE", r.stderr)
        n1, n2 = self.lineval(out, "fds").split("/")
        self.assertEqual(n1, n2, "descriptor leaked on the terminal path")
        self.assertEqual(self.lineval(out, "afd").replace(" ", ""), "[]hfd=[]ifd=[]")
        self.assertEqual(self.lineval(out, "second"), "75")
        self.assertEqual(self.lineval(out, "cleanup"), "75")
        self.assertEqual(open(os.path.join(self.t, "before")).read(), open(os.path.join(self.t, "after")).read())   # no later mutation
        self.assertEqual(sorted(os.listdir(os.path.join(self.mnt, "k3s/agent/images"))), sorted(images))   # exact listing

    def test_unexpected_children_of_audit_and_home_are_preserved_and_refuse(self):
        a, h = os.path.join(self.mnt, "audit"), os.path.join(self.mnt, "jumpbox-home")
        r = self.failed_with(f'echo keep-a > "{a}/unexpected"; mkdir "{h}/sub"; echo keep-h > "{h}/sub/unexpected"; echo keep-h2 > "{h}/unexpected2"')
        self.assert_terminal_and_unchanged(r)
        self.assertEqual(open(os.path.join(a, "unexpected")).read(), "keep-a\n")
        self.assertEqual(open(os.path.join(h, "sub", "unexpected")).read(), "keep-h\n")
        self.assertEqual(open(os.path.join(h, "unexpected2")).read(), "keep-h2\n")
        self.assertFalse(os.path.exists(os.path.join(h, "home.img")))      # the known file this call created is gone; nothing else was removed

    def test_audit_directory_replaced_before_rollback_is_not_removed(self):
        a = os.path.join(self.mnt, "audit")
        r = self.failed_with(f'mv "{a}" "{a}.orig" && mkdir "{a}" && echo sentinel > "{a}/sentinel"')
        self.assert_terminal_and_unchanged(r)
        self.assertEqual(open(os.path.join(a, "sentinel")).read(), "sentinel\n")
        self.assertTrue(os.path.isdir(a + ".orig"))
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "jumpbox-home")))   # the independent, unreplaced home was rolled back

    def test_home_directory_replaced_before_rollback_is_not_removed_or_entered(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        r = self.failed_with(f'mv "{h}" "{h}.orig" && mkdir "{h}" && echo sentinel > "{h}/sentinel"')
        self.assert_terminal_and_unchanged(r)
        self.assertEqual(os.listdir(h), ["sentinel"])
        self.assertEqual(open(os.path.join(h, "sentinel")).read(), "sentinel\n")
        self.assertTrue(os.path.exists(os.path.join(h + ".orig", "home.img")))     # the original is not touched either: uncertain ownership
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))

    def test_home_file_replaced_before_rollback_is_not_removed(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        real = shutil.which("rm")
        r = self.failed_with(f'{real} -f "{h}/home.img" && echo replacement > "{h}/home.img"')
        self.assert_terminal_and_unchanged(r)
        self.assertEqual(open(os.path.join(h, "home.img")).read(), "replacement\n")
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))

    def test_size_record_replaced_before_rollback_is_not_removed(self):
        """size-bytes exists only after mkfs/allocation, so the replacement is injected from the last `sync` (which runs right after the
        size record is written); then a later step fails. Both the replacement and the original home.img must survive untouched."""
        h = os.path.join(self.mnt, "jumpbox-home")
        real_rm, real_sync = shutil.which("rm"), shutil.which("sync")
        flag = os.path.join(self.t, "szswap")
        self.shim("sync", f'#!/bin/bash\nif [ -e "{h}/size-bytes" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n'
                          f'{real_rm} -f "{h}/size-bytes" && echo replacement > "{h}/size-bytes"; exit 1; fi\nexec {real_sync} "$@"\n')
        r = self.run_script(
            'n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
            'n2=$(ls /proc/$$/fd | wc -l)\necho "first=$rc"; echo "fds=$n1/$n2"; echo "afd=[$PPS_AFD] hfd=[$PPS_HFD] ifd=[$PPS_IFD]"\n'
            f'find "{self.mnt}" -mindepth 1 -maxdepth 3 ! -path "{self.mnt}/k3s*" | LC_ALL=C sort > "{self.t}/before"\n'
            'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "second=$rc"\n'
            'rc=0; pps_cleanup || rc=$?; echo "cleanup=$rc"\n'
            f'find "{self.mnt}" -mindepth 1 -maxdepth 3 ! -path "{self.mnt}/k3s*" | LC_ALL=C sort > "{self.t}/after"\n')
        self.assert_terminal_and_unchanged(r)
        self.assertEqual(open(os.path.join(h, "size-bytes")).read(), "replacement\n")
        self.assertTrue(os.path.exists(os.path.join(h, "home.img")))              # uncertain identity of one file: neither is removed
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))

    # --- strict success gate: a SUCCESSFUL final sync must still not report success for an incomplete/detached home or audit --------------
    def final_sync_mutation(self, snippet, twice=True):
        """The LAST sync (right after size-bytes is recorded) SUCCEEDS but first runs `snippet` against the owned entries. Fixture only:
        one injection point, no concurrency claim."""
        h = os.path.join(self.mnt, "jumpbox-home")
        flag = os.path.join(self.t, "finalswap")
        real_sync = shutil.which("sync")
        self.shim("sync", f'#!/bin/bash\nif [ -e "{h}/size-bytes" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n{snippet}\nfi\nexec {real_sync} "$@"\n')
        tp = self.tarpath()
        tail = ('find "%s" -mindepth 1 -maxdepth 3 ! -path "%s/k3s*" | LC_ALL=C sort > "%s/before"\n'
                'stat -c "%%d:%%i:%%s:%%h" "%s" > "%s/tar_before" 2>/dev/null; cat "%s" > "%s/tar_before_bytes" 2>/dev/null\n'
                'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "second=$rc"\n'
                'rc=0; pps_cleanup || rc=$?; echo "cleanup=$rc"\n'
                'find "%s" -mindepth 1 -maxdepth 3 ! -path "%s/k3s*" | LC_ALL=C sort > "%s/after"\n'
                'stat -c "%%d:%%i:%%s:%%h" "%s" > "%s/tar_after" 2>/dev/null\n'
                % (self.mnt, self.mnt, self.t, tp, self.t, tp, self.t, self.mnt, self.mnt, self.t, tp, self.t)) if twice else ""
        r = self.run_script(
            'n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
            'n2=$(ls /proc/$$/fd | wc -l)\necho "first=$rc"; echo "fds=$n1/$n2"; echo "afd=[$PPS_AFD] hfd=[$PPS_HFD] ifd=[$PPS_IFD]"\n'
            'echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n' + tail)
        self.assertTrue(os.path.exists(flag), "final-sync injection point was not reached: " + r.stdout + r.stderr)
        return r

    def assert_clean_refusal(self, r, msg):
        """Everything removable was removed: ordinary refusal (1), never success (0), never terminal (75)."""
        self.assertEqual(self.lineval(r.stdout, "first"), "1", r.stdout + r.stderr)
        self.assertIn(msg, r.stderr)
        self.assertNotIn("ROLLBACK INCOMPLETE", r.stderr)
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2, "descriptor leaked")
        self.assertEqual(self.lineval(r.stdout, "afd").replace(" ", ""), "[]hfd=[]ifd=[]")
        self.assertEqual(self.lineval(r.stdout, "pending"), "[|||]")
        self.assertEqual(os.listdir(os.path.join(self.mnt, "k3s/agent/images")), [])
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "jumpbox-home")))

    def test_final_sync_success_with_missing_home_image_is_refused_not_success(self):
        r = self.final_sync_mutation(f'rm -f "{self.mnt}/jumpbox-home/home.img"', twice=False)
        self.assert_clean_refusal(r, "home filesystem file missing or replaced before completion")

    def test_final_sync_success_with_missing_size_record_is_refused_not_success(self):
        r = self.final_sync_mutation(f'rm -f "{self.mnt}/jumpbox-home/size-bytes"', twice=False)
        self.assert_clean_refusal(r, "home size record missing or replaced before completion")

    def test_final_sync_success_with_missing_audit_directory_is_refused_and_terminal(self):
        a, h = os.path.join(self.mnt, "audit"), os.path.join(self.mnt, "jumpbox-home")
        r = self.final_sync_mutation(f'rmdir "{a}"')
        self.assert_terminal_and_unchanged(r)
        self.assertIn("audit directory missing or replaced before completion", r.stderr)
        self.assertFalse(os.path.exists(a))
        self.assertFalse(os.path.exists(h))                                  # the independent, intact home was rolled back

    def test_final_sync_success_with_missing_home_directory_is_refused_and_terminal(self):
        a, h = os.path.join(self.mnt, "audit"), os.path.join(self.mnt, "jumpbox-home")
        r = self.final_sync_mutation(f'rm -f "{h}/home.img" "{h}/size-bytes" && rmdir "{h}"')
        self.assert_terminal_and_unchanged(r)
        # the limits record is now created after the size record, through the retained directory handle: a vanished directory is refused there
        self.assertRegex(r.stderr, "cannot create the limits record|home directory missing or replaced before completion")
        self.assertFalse(os.path.exists(h))
        self.assertFalse(os.path.exists(a))

    # --- persistent limits record (fixed legacy defaults '128 4096 8' + LF) --------------------------------------------------------------
    def limits_mutation(self, snippet):
        """The sync that flushes the limits record SUCCEEDS but first runs `snippet` (fixture only; one injection point)."""
        h = os.path.join(self.mnt, "jumpbox-home")
        flag = os.path.join(self.t, "limswap")
        real_sync = shutil.which("sync")
        self.shim("sync", f'#!/bin/bash\nif [ -e "{h}/limits" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n{snippet}\nfi\nexec {real_sync} "$@"\n')
        r = self.run_script(
            'n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
            'n2=$(ls /proc/$$/fd | wc -l)\necho "first=$rc"; echo "fds=$n1/$n2"; echo "afd=[$PPS_AFD] hfd=[$PPS_HFD] ifd=[$PPS_IFD]"\n'
            'echo "pending=[$PPS_TMP|$PPS_TAR|$PPS_AUDIT|$PPS_HOME]"\n'
            # filesystem state observed immediately after the FIRST refusal, before the second call (present = exists OR dangling link)
            'for p in "%s" "%s" "%s"; do if [ -e "$p" ] || [ -L "$p" ]; then echo "obs=present:$p"; else echo "obs=absent:$p"; fi; done\n'
            'rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "second=$rc"\n'
            % (h, os.path.join(self.mnt, "audit"), self.tarpath()))
        self.assertTrue(os.path.exists(flag), "limits injection point was not reached: " + r.stdout + r.stderr)
        return r

    def first_refusal_observed_absent(self, r):
        """Home, audit and the published archive were all (really) absent right after the first refusal, before the second call."""
        obs = [l.split("=", 1)[1] for l in r.stdout.splitlines() if l.startswith("obs=")]
        self.assertEqual(sorted(obs), sorted([f"absent:{os.path.join(self.mnt, 'jumpbox-home')}", f"absent:{os.path.join(self.mnt, 'audit')}",
                                              f"absent:{self.tarpath()}"]), r.stdout + r.stderr)
        self.assertEqual(self.lineval(r.stdout, "pending"), "[|||]")                  # pending ownership cleared
        self.assertNotIn("ROLLBACK INCOMPLETE", r.stderr)

    def test_success_creates_exact_limits_record_root_0600_single_link_and_no_slots(self):
        r = self.run_fn()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        f = os.path.join(self.mnt, "jumpbox-home", "limits")
        self.assertEqual(open(f, "rb").read(), b"128 4096 8\n")
        st = os.lstat(f)
        self.assertEqual((oct(st.st_mode & 0o777), st.st_nlink, st.st_uid), ("0o600", 1, os.getuid()))
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "jumpbox-home", "slots")))

    def test_limits_ignore_environment_overrides(self):
        for k, v in (("HOSS_JUMPBOX_OPHOME_MIB", "1"), ("HOSS_JUMPBOX_OPHOME_INODES", "9"), ("HOSS_JUMPBOX_MAX_HOMES", "2")):
            os.environ[k] = v
            self.addCleanup(os.environ.pop, k, None)
        r = self.run_fn()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(open(os.path.join(self.mnt, "jumpbox-home", "limits"), "rb").read(), b"128 4096 8\n")

    def test_limits_collision_is_refused_foreign_entry_kept_and_rollback_is_terminal(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        real_rm = shutil.which("rm")
        r = self.limits_mutation(f'{real_rm} -f "{h}/limits" && echo foreign > "{h}/limits"')
        self.assertIn("limits record missing or replaced before completion", r.stderr)
        self.assertEqual(open(os.path.join(h, "limits")).read(), "foreign\n")      # never removed
        self.assertEqual(self.lineval(r.stdout, "first"), "75", r.stdout + r.stderr)
        self.assertEqual(self.lineval(r.stdout, "second"), "75")
        self.assertTrue(os.path.exists(os.path.join(h, "home.img")))

    def test_limits_trailing_bytes_refused(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        r = self.limits_mutation(f'printf "x" >> "{h}/limits"')
        self.assertIn("limits record", r.stderr)
        self.assertEqual(self.lineval(r.stdout, "first"), "1", r.stdout + r.stderr)
        self.first_refusal_observed_absent(r)                                        # our own (same inode) entries rolled back, seen before call 2
        self.assertEqual(self.lineval(r.stdout, "second"), "0", r.stdout + r.stderr)  # fresh run succeeds
        self.assertEqual(open(os.path.join(h, "limits"), "rb").read(), b"128 4096 8\n")

    def test_limits_malformed_bytes_refused(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        r = self.limits_mutation(f'printf "128 4096 9\\n" > "{h}/limits"')
        self.assertIn("bytes are not the fixed defaults", r.stderr)
        self.assertEqual(self.lineval(r.stdout, "first"), "1", r.stdout + r.stderr)
        self.first_refusal_observed_absent(r)
        self.assertEqual(self.lineval(r.stdout, "second"), "0", r.stdout + r.stderr)  # fresh run succeeds
        self.assertEqual(open(os.path.join(h, "limits"), "rb").read(), b"128 4096 8\n")

    def test_limits_wrong_mode_refused(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        r = self.limits_mutation(f'chmod 0644 "{h}/limits"')
        self.assertIn("owner, mode or size is wrong", r.stderr)
        self.assertEqual(self.lineval(r.stdout, "first"), "1", r.stdout + r.stderr)

    def test_limits_wrong_owner_refused(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        r = self.limits_mutation(f'echo 4242 > "{self.t}/owner_override"')
        self.assertIn("owner, mode or size is wrong", r.stderr)
        self.assertEqual(self.lineval(r.stdout, "first"), "1", r.stdout + r.stderr)

    def test_limits_precreate_collision_is_refused_and_foreign_entry_kept(self):
        # a foreign limits entry appears AFTER size-bytes is flushed and BEFORE the exclusive create: O_EXCL must refuse it
        h = os.path.join(self.mnt, "jumpbox-home")
        flag = os.path.join(self.t, "precreate")
        real_sync = shutil.which("sync")
        self.shim("sync", f'#!/bin/bash\nif [ -e "{h}/size-bytes" ] && [ ! -e "{h}/limits" ] && [ ! -e "{flag}" ]; then : > "{flag}"\n'
                          f'echo foreign > "{h}/limits"\nfi\nexec {real_sync} "$@"\n')
        r = self.run_script('rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "first=$rc"\n')
        self.assertTrue(os.path.exists(flag), "pre-create injection point was not reached: " + r.stdout + r.stderr)
        self.assertIn("cannot create the limits record", r.stderr)
        self.assertEqual(open(os.path.join(h, "limits")).read(), "foreign\n")         # never overwritten or removed
        self.assertNotEqual(self.lineval(r.stdout, "first"), "0")

    def test_limits_interrupted_sync_rolls_back_owned_entries(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        real_sync = shutil.which("sync")
        self.shim("sync", f'#!/bin/bash\n[ -e "{h}/limits" ] && exit 1\nexec {real_sync} "$@"\n')
        r = self.run_script('rc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?; echo "first=$rc"\n')
        self.assertIn("cannot write the limits record", r.stderr)
        self.assertEqual(self.lineval(r.stdout, "first"), "1", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(h))                                            # home.img, size-bytes, limits and dir rolled back
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))

    def test_limits_second_link_refused(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        r = self.limits_mutation(f'ln "{h}/limits" "{self.t}/limits.alias"')
        self.assertIn("limits record missing or replaced before completion", r.stderr)
        self.assertNotEqual(self.lineval(r.stdout, "first"), "0")

    def test_limits_cleanup_failure_is_terminal_and_keeps_foreign_entries(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        real_rm = shutil.which("rm")
        # limits replaced by a foreign entry, then rollback: replacement and home.img must survive untouched, status 75, later calls refuse
        r = self.limits_mutation(f'{real_rm} -f "{h}/limits" && echo foreign > "{h}/limits"')
        self.assertEqual(self.lineval(r.stdout, "first"), "75")
        self.assertIn("ROLLBACK INCOMPLETE", r.stderr)
        self.assertEqual(open(os.path.join(h, "limits")).read(), "foreign\n")

    def test_limits_symlink_replacement_is_not_followed(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        victim = os.path.join(self.t, "victim")
        open(victim, "w").write("victim\n")
        real_rm = shutil.which("rm")
        self.limits_mutation(f'{real_rm} -f "{h}/limits" && ln -s "{victim}" "{h}/limits"')
        self.assertEqual(open(victim).read(), "victim\n")

    def test_final_sync_success_with_replaced_audit_directory_keeps_the_replacement(self):
        a, h = os.path.join(self.mnt, "audit"), os.path.join(self.mnt, "jumpbox-home")
        r = self.final_sync_mutation(f'mv "{a}" "{a}.orig" && mkdir "{a}" && echo sentinel > "{a}/sentinel"')
        self.assert_terminal_and_unchanged(r)
        self.assertIn("audit directory missing or replaced before completion", r.stderr)
        self.assertEqual(os.listdir(a), ["sentinel"])
        self.assertTrue(os.path.isdir(a + ".orig"))
        self.assertFalse(os.path.exists(h))

    def test_final_sync_success_with_replaced_home_directory_keeps_replacement_and_original(self):
        a, h = os.path.join(self.mnt, "audit"), os.path.join(self.mnt, "jumpbox-home")
        r = self.final_sync_mutation(f'mv "{h}" "{h}.orig" && mkdir "{h}" && echo sentinel > "{h}/sentinel"')
        self.assert_terminal_and_unchanged(r)
        self.assertIn("home directory missing or replaced before completion", r.stderr)
        self.assertEqual(os.listdir(h), ["sentinel"])
        self.assertTrue(os.path.exists(os.path.join(h + ".orig", "home.img")))
        self.assertFalse(os.path.exists(a))

    def test_final_sync_success_with_replaced_home_image_keeps_the_replacement(self):
        a, h = os.path.join(self.mnt, "audit"), os.path.join(self.mnt, "jumpbox-home")
        r = self.final_sync_mutation(f'rm -f "{h}/home.img" && echo replacement > "{h}/home.img"')
        self.assert_terminal_and_unchanged(r)
        self.assertIn("home filesystem file missing or replaced before completion", r.stderr)
        self.assertEqual(open(os.path.join(h, "home.img")).read(), "replacement\n")
        self.assertFalse(os.path.exists(a))

    def test_final_sync_success_with_replaced_size_record_keeps_replacement_and_image(self):
        a, h = os.path.join(self.mnt, "audit"), os.path.join(self.mnt, "jumpbox-home")
        r = self.final_sync_mutation(f'rm -f "{h}/size-bytes" && echo replacement > "{h}/size-bytes"')
        self.assert_terminal_and_unchanged(r)
        self.assertIn("home size record missing or replaced before completion", r.stderr)
        self.assertEqual(open(os.path.join(h, "size-bytes")).read(), "replacement\n")
        self.assertTrue(os.path.exists(os.path.join(h, "home.img")))
        self.assertFalse(os.path.exists(a))

    # --- installed archive ownership: retained live identity through publication, final gate and rollback ----------------------------
    def tarpath(self):
        return os.path.join(self.mnt, "k3s/agent/images/hoss-jumpbox-image.tar")

    def test_final_sync_success_with_missing_archive_is_refused_cleanly(self):
        r = self.final_sync_mutation(f'rm -f "{self.tarpath()}"', twice=False)
        self.assert_clean_refusal(r, "installed archive missing, replaced, corrupted or multiply linked before completion")

    def test_final_sync_success_with_in_place_corrupted_archive_is_refused_and_our_inode_removed(self):
        r = self.final_sync_mutation(f'echo corrupt >> "{self.tarpath()}"', twice=False)
        self.assert_clean_refusal(r, "installed archive missing, replaced, corrupted or multiply linked before completion")

    def test_final_sync_success_with_extra_hard_link_is_refused(self):
        extra = os.path.join(self.mnt, "k3s/agent/images/foreign-link")
        r = self.final_sync_mutation(f'ln "{self.tarpath()}" "{extra}"', twice=False)
        self.assertEqual(self.lineval(r.stdout, "first"), "1", r.stdout + r.stderr)
        self.assertIn("installed archive missing, replaced, corrupted or multiply linked", r.stderr)
        self.assertTrue(os.path.exists(extra))                                   # the foreign name is never removed

    def replacement_case(self, content):
        tar = self.tarpath()
        r = self.final_sync_mutation(f'rm -f "{tar}" && cat "{self.arc}" > "{tar}"' if content == "same" else f'rm -f "{tar}" && echo other > "{tar}"')
        self.assert_terminal_and_unchanged(r, images=["hoss-jumpbox-image.tar"])   # exactly the foreign replacement survives
        self.assertIn("installed archive missing, replaced, corrupted or multiply linked", r.stderr)
        self.assertTrue(os.path.exists(tar))                                      # the replacement is kept, never removed by name
        # identity (dev:inode:size:nlink) and bytes of the injected replacement are the same before and after the later calls
        ident = open(os.path.join(self.t, "tar_before")).read()
        self.assertEqual(ident, open(os.path.join(self.t, "tar_after")).read())
        self.assertTrue(ident.strip().endswith(":1"), ident)
        self.assertEqual(open(os.path.join(self.t, "tar_before_bytes"), "rb").read(), open(tar, "rb").read())
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "audit")))
        self.assertFalse(os.path.exists(os.path.join(self.mnt, "jumpbox-home")))
        return open(tar, "rb").read()

    def test_final_sync_success_with_replaced_archive_different_bytes_keeps_the_replacement(self):
        self.assertEqual(self.replacement_case("other"), b"other\n")

    def test_final_sync_success_with_replaced_archive_same_bytes_keeps_the_replacement(self):
        self.assertEqual(self.replacement_case("same"), open(self.arc, "rb").read())

    def test_archive_replaced_during_forced_failure_is_kept_and_rollback_is_terminal(self):
        tar = self.tarpath()
        self.shim("mkfs.ext4", f'#!/bin/bash\nrm -f "{tar}" && cat "{self.arc}" > "{tar}"; exit 1\n')   # after publication, before rollback
        r = self.run_script('n1=$(ls /proc/$$/fd | wc -l)\nrc=0; prepare_mounted_state_for_rehearsal "${A[@]}" || rc=$?\n'
                            'n2=$(ls /proc/$$/fd | wc -l)\necho "rc=$rc"; echo "fds=$n1/$n2"\n')
        self.assertEqual(self.lineval(r.stdout, "rc"), "75", r.stdout + r.stderr)
        n1, n2 = self.lineval(r.stdout, "fds").split("/")
        self.assertEqual(n1, n2)                                                  # descriptors closed, including the archive handle
        self.assertEqual(open(tar, "rb").read(), open(self.arc, "rb").read())     # replacement untouched although its bytes are trusted
        self.assertEqual(os.listdir(os.path.join(self.mnt, "k3s/agent/images")), ["hoss-jumpbox-image.tar"])

    def test_final_gate_runs_after_the_last_sync_and_before_success(self):
        body = open(INSTALLER).read()
        body = body[body.index("pps_run() {"):body.index("prepare_mounted_state_for_rehearsal() {")]
        self.assertLess(body.index('cannot record the home filesystem size'), body.index("pps_final_owned || return 1"))
        self.assertLess(body.index("pps_final_owned || return 1"), body.index("return 0\n}"))

    def test_symlinked_home_file_is_not_followed_or_removed(self):
        h = os.path.join(self.mnt, "jumpbox-home")
        victim = os.path.join(self.t, "victim")
        open(victim, "w").write("victim\n")
        real = shutil.which("rm")
        r = self.failed_with(f'{real} -f "{h}/home.img" && ln -s "{victim}" "{h}/home.img"')
        self.assert_terminal_and_unchanged(r)
        self.assertEqual(open(victim).read(), "victim\n")
        self.assertTrue(os.path.islink(os.path.join(h, "home.img")))

    def test_ordinary_failure_and_success_still_clean_or_keep_exactly_our_outputs(self):
        self.shim("mkfs.ext4", "#!/bin/bash\nexit 1\n")
        r = self.run_fn()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.outputs(), [False, False, False])
        self.assertEqual(self.leftovers(), [])
        os.unlink(os.path.join(self.bin, "mkfs.ext4"))
        r = self.run_fn()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(os.listdir(os.path.join(self.mnt, "audit")), [])
        self.assertEqual(sorted(os.listdir(os.path.join(self.mnt, "jumpbox-home"))), ["home.img", "limits", "size-bytes"])

    def test_installer_has_no_recursive_removal_in_the_mounted_state_helper(self):
        text = open(INSTALLER).read()
        helper = text[text.index("PPS_TMP="):text.index("\n}\n", text.index("prepare_mounted_state_for_rehearsal() {")) + 3]
        for line in helper.splitlines():
            code = line.split("#", 1)[0]
            self.assertNotRegex(code, r"\brm\s+(-\w*r|-\w*R|--recursive)", line)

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

    def test_rehearsal_format_initialises_inode_tables_eagerly_and_nothing_else_changed(self):
        text = open(INSTALLER).read()
        body = slice_fn(text)
        fmt = [l for l in body.splitlines() if "mkfs.ext4 -q" in l]
        self.assertEqual(len(fmt), 1)
        self.assertIn('-m 0 -N "$inodes" -E nodiscard,lazy_itable_init=0 -L "$t"', fmt[0])
        # ordering unchanged: format -> re-allocate -> sync -> size check -> allocation check -> size record
        for a, b in (("-E nodiscard,lazy_itable_init=0", "cannot re-allocate the home filesystem after formatting"),
                     ("cannot re-allocate", "home filesystem has the wrong size"),
                     ("home filesystem has the wrong size", "not fully allocated after formatting"),
                     ("not fully allocated after formatting", "pps_open_new PPS_HSZ")):   # the actual size-record creation, not a cleanup mention
            self.assertLess(body.index(a), body.index(b), (a, b))
        self.assertLess(body.index("pps_open_new PPS_HSZ"), body.index('printf \'%s\\n\' $((mib * 1048576)) >&"$PPS_HSZ"'))
        # both files are created exclusively in the parent shell (never inside a command substitution) and written through the retained handle
        self.assertIn('pps_open_new PPS_HIMG "$PPS_HDIR/home.img"', body)
        self.assertNotRegex(body, r"PPS_H(IMG|SZ)=\$\(")
        self.assertNotIn("pps_create", body)
        # the legacy (public) formats are untouched
        legacy = [l for l in text.splitlines() if "mkfs.ext4" in l and "HOSS-HOME" in l and "-E nodiscard" in l]
        self.assertEqual(len(legacy), 1)
        self.assertNotIn("lazy_itable_init", legacy[0])
        # whole-file count: the private mounted-state format (1) + the single exact private-only variant literal in the home script source (1)
        self.assertEqual(text.count("lazy_itable_init=0"), 2)
        variant = [l for l in text.splitlines() if "new='-E nodiscard,lazy_itable_init=0 -L HOSS-OPHOME'" in l]
        self.assertEqual(len(variant), 1)
        self.assertNotIn("mkfs.ext4", variant[0])

    def test_real_format_with_the_flag_keeps_allocation_and_sparse_guard_rejects_loss(self):
        d = os.path.join(self.t, "real")
        os.makedirs(d)
        img = os.path.join(d, "home.img")
        subprocess.run(["fallocate", "-l", "8M", img], check=True)
        r = subprocess.run(["mkfs.ext4", "-q", "-F", "-m", "0", "-N", "512", "-E", "nodiscard,lazy_itable_init=0", "-L", "HOSS-HOME", img],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)           # the option is accepted by the real tool
        subprocess.run(["fallocate", "-l", "8M", img], check=True)
        st = os.stat(img)
        self.assertEqual(st.st_size, 8 * 1048576)
        self.assertGreaterEqual(st.st_blocks * 512, st.st_size)
        # where the filesystem supports hole punching, the guard arithmetic (blocks*512 >= size) must flag the loss
        if subprocess.run(["fallocate", "-p", "-o", "0", "-l", "1M", img], capture_output=True).returncode == 0:
            st = os.stat(img)
            self.assertLess(st.st_blocks * 512, st.st_size)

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
            for code in (0, 1, 2, 127, 255):     # 1 is an ERROR here; only 32 continues
                with self.subTest(depth=rel, status=code):
                    open(os.path.join(self.t, "mpstatus"), "w").write(f"{child} {code}\n")
                    r = self.run_fn()
                    self.assertNotEqual(r.returncode, 0, r.stdout)
                    self.assertIn("rc=", r.stdout)
                    self.assertFalse(os.path.exists(sentinel), "copy reached")
                    self.assertFalse(os.path.exists(shim_mktemp), "temporary file created")
                    self.assert_intact(p)
        # error text distinguishes an error from a real nested mount
        open(os.path.join(self.t, "mpstatus"), "w").write(f"{self.mnt}/k3s 1\n")
        self.assertIn("cannot determine", self.run_fn().stderr)
        open(os.path.join(self.t, "mpstatus"), "w").write(f"{self.mnt}/k3s 0\n")
        self.assertIn("nested mount", self.run_fn().stderr)
        # status 32 is the only accepted one; with NO forced status the REAL mountpoint on ordinary directories must also give it
        os.unlink(os.path.join(self.t, "mpstatus"))
        r = self.run_fn()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(sentinel))

    def test_real_mnt_id_and_real_mountpoint_accept_ordinary_directories(self):
        # actual Linux descriptors/fdinfo and the actual mountpoint binary, no forced status, no mount changes
        r = self.run_fn()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.leftovers(), ["hoss-jumpbox-image.tar"])

    def fake_fdinfo(self, name, body):
        d = os.path.join(self.t, "fdinfo-" + name)
        os.makedirs(d, exist_ok=True)
        for fd in range(3, 64):
            open(os.path.join(d, str(fd)), "w").write(body)
        return d

    def refused_before_write(self, p, **kw):
        sentinel = os.path.join(self.t, "mktemp-called")
        realmk = shutil.which("mktemp")
        self.shim("mktemp", f'#!/bin/bash\n: > "{sentinel}"\nexec {realmk} "$@"\n')
        r = self.run_fn(**kw)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("rc=", r.stdout)
        self.assertFalse(os.path.exists(sentinel), "temporary file created")
        self.assert_intact(p)
        return r

    def test_different_unavailable_malformed_duplicate_mnt_id_at_each_depth(self):
        p = self.prior()
        cases = {"different": ("mnt_id:\t424242\n", "different mount"),
                 "malformed": ("mnt_id:\tabc\n", "unavailable or ambiguous"),
                 "signed": ("mnt_id:\t-5\n", "unavailable or ambiguous"),
                 "empty": ("mnt_id:\t\n", "unavailable or ambiguous"),
                 "missing": ("pos:\t0\nflags:\t0100000\n", "unavailable or ambiguous"),
                 "duplicate": ("mnt_id:\t7\nmnt_id:\t7\n", "unavailable or ambiguous")}
        for name, (body, msg) in cases.items():
            d = self.fake_fdinfo(name, body)
            for depth in (1, 2, 3, 4):          # 1 = root, 2 = k3s, 3 = agent, 4 = images
                if name == "different" and depth == 1:
                    continue                    # a different root id makes every real child differ: covered by depth 2..4 below
                with self.subTest(case=name, depth=depth):
                    r = self.refused_before_write(p, fdinfo={depth: d})
                    if not (name == "different" and depth > 1):
                        self.assertIn(msg, r.stderr)
        # unreadable fdinfo directory (descriptor identity unavailable)
        for depth in (1, 2, 3, 4):
            with self.subTest(case="nonexistent", depth=depth):
                r = self.refused_before_write(p, fdinfo={depth: os.path.join(self.t, "no-such-dir")})
                self.assertIn("unavailable or ambiguous", r.stderr)

    def test_split_digit_mnt_id_is_ambiguous_at_each_depth_with_valid_77_elsewhere(self):
        p = self.prior()
        good = self.fake_fdinfo("good77", "pos:\t0\nmnt_id:\t77\n")
        for sep_name, sep in (("space", " "), ("tab", "\t")):
            bad = self.fake_fdinfo("split-" + sep_name, f"pos:\t0\nmnt_id:\t7{sep}7\n")
            for depth in (1, 2, 3, 4):
                with self.subTest(sep=sep_name, depth=depth):
                    fd = {i: good for i in (1, 2, 3, 4)}
                    fd[depth] = bad
                    r = self.refused_before_write(p, fdinfo=fd)
                    self.assertIn("unavailable or ambiguous", r.stderr)
                    self.assertNotIn("different mount", r.stderr)

    def test_surrounding_blanks_around_single_mnt_id_are_accepted(self):
        d = self.fake_fdinfo("blanks", "pos:\t0\nmnt_id: \t77 \t\n")
        r = self.run_fn(fdinfo={1: d, 2: d, 3: d, 4: d})
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_root_and_children_with_equal_fake_ids_are_accepted_only_when_all_match(self):
        d = self.fake_fdinfo("same", "pos:\t0\nmnt_id:\t77\n")
        r = self.run_fn(fdinfo={1: d, 2: d, 3: d, 4: d})
        self.assertEqual(r.returncode, 0, r.stderr)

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


# ---------------------------------------------------------------------------------------------------------------------------------
# stage_operator_seed_tree (dormant, plan §3.5): the REAL installer parser loop produces OPNAMES/OPKEYS from a seed.yaml, the REAL helper
# stages SCRATCH/seed, and the REAL source-only topo_seed_scan of hoss-topology must accept exactly that tree. Written unrun by the author
# (no shell in the agent job): CI is its first execution.
TOPO = os.path.join(ROOT, "jumpbox", "host", "hoss-topology")
ADMIN_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIADMINADMINADMINADMINADM admin@lab"


def op_key(tag, kind="ed25519"):
    return f"ssh-{kind} AAAAC3NzaC1lZDI1NTE5AAAAI{tag}{'X' * 24} {tag}@lab"


def parser_slice(text):
    a = text.index('HASH=""; HOSTN=""; KEYS=()')
    return text[a:text.index('done < "$WORK/seed.yaml"\n', a) + len('done < "$WORK/seed.yaml"\n')]


def helper_slice(text):
    a = text.index("SOS_NAME_RE=")
    return text[a:text.index("\n}\n", text.index("\nstage_operator_seed_tree() {")) + 3]


def seed_yaml(ops):
    """ops: list of (name, [keys]); a None key list emits the name without ssh_authorized_keys."""
    s = 'admin:\n  password_hash: "$6$salt$' + "a" * 86 + '"\n  ssh_authorized_keys:\n    - "' + ADMIN_KEY + '"\n'
    if ops:
        s += "operators:\n"
    for n, keys in ops:
        s += f"  - name: {n}\n"
        if keys is not None:
            s += "    ssh_authorized_keys:\n" + "".join(f'      - "{k}"\n' for k in keys)
    return s


@unittest.skipUnless(shutil.which("bash"), "bash required")
class OperatorSeedTree(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-sos-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.work = os.path.join(self.t, "work")
        os.makedirs(self.work)
        self.scr = os.path.join(self.t, "scratch")
        os.mkdir(self.scr, 0o700)
        self.text = open(INSTALLER).read()

    def stage(self, ops, pre="", scratch=None):
        open(os.path.join(self.work, "seed.yaml"), "w").write(seed_yaml(ops))
        scr = scratch or self.scr
        s = (f'WORK="{self.work}"; SCR="{scr}"\nfail() {{ echo "PARSEFAIL $*" >&2; exit 97; }}\nset -euo pipefail\numask 077\n'
             + parser_slice(self.text) + helper_slice(self.text) +
             f'\n{pre}\nrc=0; stage_operator_seed_tree "$SCR" || rc=$?\necho "rc=$rc"\nprintf "parsed=%s\\n" "${{OPNAMES[*]:-}}"\n')
        r = subprocess.run(["bash", "-c", s], capture_output=True, text=True, timeout=120)
        self.assertNotEqual(r.returncode, 97, r.stderr)
        self.assertEqual(r.returncode, 0, r.stderr)
        return int(re.search(r"^rc=(\d+)$", r.stdout, re.M).group(1)), r

    def scan(self, scratch=None):
        scr = scratch or self.scr
        s = (f'source "{TOPO}"\nrc=0; topo_seed_scan || rc=$?\necho "rc=$rc"\nprintf "name=%s\\n" "${{SEED_NAMES[@]}}"\necho "empty=${{#SEED_EMPTY[@]}}"\n')
        e = dict(os.environ, HOSS_TOPO_STATE=scr, HOSS_JUMPBOX_ASSETS=os.path.join(ROOT, "jumpbox", "host"), HOSS_TOPO_SOURCE_ONLY="1")
        r = subprocess.run(["bash", "-c", s], capture_output=True, text=True, timeout=120, env=e)
        self.assertEqual(r.returncode, 0, r.stderr)
        return int(re.search(r"^rc=(\d+)$", r.stdout, re.M).group(1)), re.findall(r"^name=(.+)$", r.stdout, re.M), r

    def tree(self, root):
        out = {}
        for d, ds, fs in os.walk(root, followlinks=False):
            for n in ds + fs:
                p = os.path.join(d, n)
                out[os.path.relpath(p, root)] = (oct(os.lstat(p).st_mode & 0o7777), None if os.path.isdir(p) else open(p, "rb").read())
        return out

    def assert_untouched_empty(self, label=""):
        self.assertEqual(os.listdir(self.scr), [], label)

    # --- accepted shapes: exactly what the real scanner accepts ----------------------------------------------------------------------
    def check_accepts(self, ops):
        rc, r = self.stage(ops)
        self.assertEqual(rc, 0, r.stderr)
        for _, keys in ops:
            for k in keys:
                self.assertNotIn(k, r.stdout + r.stderr)
        self.assertEqual(os.listdir(self.scr), ["seed"])                     # no staging leftovers, nothing but the one tree
        got = self.tree(os.path.join(self.scr, "seed"))
        want = {}
        for n, keys in ops:
            want[n] = ("0o700", None)
            want[f"{n}/authorized_keys"] = ("0o600", ("\n".join(keys) + "\n").encode())
        self.assertEqual(got, want)
        blob = b"".join(v[1] or b"" for v in got.values())
        self.assertNotIn(ADMIN_KEY.encode(), blob)                           # no admin data
        self.assertEqual(oct(os.stat(os.path.join(self.scr, "seed")).st_mode & 0o777), "0o700")
        rc2, names, r2 = self.scan()
        self.assertEqual((rc2, names), (0, sorted(n for n, _ in ops)), r2.stderr)
        self.assertIn("empty=0", r2.stdout)

    def test_one_operator_accepted_by_the_real_scanner(self):
        self.check_accepts([("alice", [op_key("ALICE")])])

    def test_eight_operators_with_multiple_keys_accepted_by_the_real_scanner(self):
        ops = [(f"op{i}", [op_key(f"K{i}A"), op_key(f"K{i}B", "rsa")]) for i in range(8)]
        self.check_accepts(ops)

    # --- refusals: nothing written, scratch exactly as given -------------------------------------------------------------------------
    def check_refuses(self, ops, **kw):
        rc, r = self.stage(ops, **kw)
        self.assertEqual(rc, 1, r.stderr)
        self.assertIn("REFUSED: operator seed staging", r.stderr)
        for _, keys in ops:
            for k in keys or []:
                self.assertNotIn(k, r.stdout + r.stderr)
        return r

    def test_zero_and_nine_operators_refused(self):
        r = self.check_refuses([])
        self.assertIn("parsed=\n", r.stdout)
        self.assert_untouched_empty()
        self.check_refuses([(f"op{i}", [op_key(f"K{i}")]) for i in range(9)])
        self.assert_untouched_empty()

    def test_reserved_names_refused_including_hbtrans_which_the_legacy_check_accepts(self):
        for bad in ("hbtrans", "root", "nobody", "core", "hoss-operators", "kvm", "tty"):
            with self.subTest(bad):
                r = self.check_refuses([("alice", [op_key("ALICE")]), (bad, [op_key("BAD")])])
                self.assertIn(f"parsed=alice {bad}", r.stdout)               # the real parser did produce it
                self.assert_untouched_empty(bad)

    def test_malformed_names_refused(self):
        for bad in ("Alice", "alice-", "-alice", "a_b", "1abc", "a" * 32):
            with self.subTest(bad):
                self.check_refuses([(bad, [op_key("ALICE")])])
                self.assert_untouched_empty(bad)

    def test_duplicate_name_and_duplicate_key_refused(self):
        self.check_refuses([("alice", [op_key("A")]), ("alice", [op_key("B")])])
        self.assert_untouched_empty()
        k = op_key("DUP")
        self.check_refuses([("alice", [k, k])])
        self.assert_untouched_empty()

    def test_malformed_options_short_or_missing_keys_refused(self):
        cases = {"options": ["command=x " + op_key("A")], "type": ["ssh-dss AAAAB3NzaC1kc3MAAACBAAAAAAAAAAAAAAAA x"],
                 "short": ["ssh-ed25519 AAAA x"], "bad-comment": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIXXXXXXXXXXXXXXXXX a b"],
                 "none": []}
        for label, keys in cases.items():
            with self.subTest(label):
                self.check_refuses([("alice", keys)])
                self.assert_untouched_empty(label)
        self.check_refuses([("alice", None)])                               # name without any ssh_authorized_keys
        self.assert_untouched_empty()
        self.check_refuses([("alice", [op_key(f"K{i}") for i in range(17)])])  # more than 16 keys
        self.assert_untouched_empty()

    def test_late_invalid_entry_leaves_nothing_behind(self):
        ops = [(f"op{i}", [op_key(f"K{i}")]) for i in range(7)] + [("hbtrans", [op_key("LATE")])]
        self.check_refuses(ops)
        self.assert_untouched_empty()
        ops = [(f"op{i}", [op_key(f"K{i}")]) for i in range(7)] + [("op7", ["ssh-ed25519 short"])]
        self.check_refuses(ops)
        self.assert_untouched_empty()

    # --- scratch / destination safety ------------------------------------------------------------------------------------------------
    def test_destination_collision_and_links_refused_and_foreign_state_untouched(self):
        ops = [("alice", [op_key("ALICE")])]
        os.mkdir(os.path.join(self.scr, "seed"))
        open(os.path.join(self.scr, "seed", "foreign"), "w").write("keep")
        before = self.tree(self.scr)
        self.check_refuses(ops)
        self.assertEqual(self.tree(self.scr), before)
        shutil.rmtree(os.path.join(self.scr, "seed"))
        victim = os.path.join(self.t, "victim")
        os.mkdir(victim)
        os.symlink(victim, os.path.join(self.scr, "seed"))
        self.check_refuses(ops)
        self.assertTrue(os.path.islink(os.path.join(self.scr, "seed")))
        self.assertEqual(os.listdir(victim), [])
        os.unlink(os.path.join(self.scr, "seed"))
        os.symlink("/nonexistent-target", os.path.join(self.scr, "seed"))   # dangling link still counts
        self.check_refuses(ops)
        self.assertEqual(os.listdir(self.scr), ["seed"])

    def test_scratch_must_be_a_private_empty_plain_directory(self):
        ops = [("alice", [op_key("ALICE")])]
        open(os.path.join(self.scr, ".hidden"), "w").write("x")
        self.check_refuses(ops)
        self.assertEqual(os.listdir(self.scr), [".hidden"])
        os.unlink(os.path.join(self.scr, ".hidden"))
        os.chmod(self.scr, 0o750)
        self.check_refuses(ops)
        os.chmod(self.scr, 0o700)
        link = os.path.join(self.t, "scratch-link")
        os.symlink(self.scr, link)
        rc, r = self.stage(ops, scratch=link)
        self.assertEqual(rc, 1, r.stderr)
        self.assertEqual(os.listdir(self.scr), [])
        rc, r = self.stage(ops, scratch=os.path.join(self.t, "missing"))
        self.assertEqual(rc, 1, r.stderr)

    def test_write_failure_removes_only_the_private_directory(self):
        # real EFBIG: SIGXFSZ ignored and the file-size limit set to 0, so the key write itself fails (creating empty files still works)
        self.check_refuses([("alice", [op_key("ALICE")]), ("bob", [op_key("BOB")])], pre="trap '' XFSZ; ulimit -f 0")
        self.assert_untouched_empty()
        rc, _ = self.stage([("alice", [op_key("ALICE")])])                  # the very same scratch is usable afterwards
        self.assertEqual(rc, 0)

    # --- scope -----------------------------------------------------------------------------------------------------------------------
    def test_helper_is_dormant_and_legacy_parser_is_unchanged(self):
        s = self.text
        calls = [l for l in s.splitlines() if "stage_operator_seed_tree" in l and not l.lstrip().startswith("#")]
        self.assertEqual(calls, ["stage_operator_seed_tree() {"])           # defined, never called
        h = helper_slice(s)
        code = re.sub(r"#.*", "", h)
        for needle in (r"uid", r"ledger", r"admin", r"\bKEYS\b", r"\bHASH\b", r"\$WORK", r"mount"):
            self.assertIsNone(re.search(needle, code), needle)
        self.assertIn('[[ ${OPNAMES[$i]} =~ ^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$ ]]', s)   # legacy checks still in place
        self.assertNotIn("hbtrans", s[s.index("# ---- 3. parse"):s.index("INSTANCE_ID=$(cat")])
