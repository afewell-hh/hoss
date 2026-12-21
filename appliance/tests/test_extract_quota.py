"""Kernel-enforced extraction destination (#82 scanner). Real tmpfs mounts are made in a private user+mount namespace
(`unshare -Urm`), so no root and no sudo; if the host forbids that the kernel-enforcement test is SKIPPED, never mocked."""
import json, os, shutil, subprocess, sys, tempfile, unittest

import helpers  # noqa: F401
from hossfab import diskscan, scan
from hossfab.errors import HossfabError, SCAN

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


class Unprivileged(unittest.TestCase):
    def setUp(self):
        self.old = os.environ.pop(diskscan.EXTRACT_ROOT_ENV, None)
        self.addCleanup(lambda: os.environ.__setitem__(diskscan.EXTRACT_ROOT_ENV, self.old) if self.old else None)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def refused(self, env=None):
        if env is not None:
            os.environ[diskscan.EXTRACT_ROOT_ENV] = env
        with self.assertRaises(HossfabError) as cm:
            diskscan.verify_extract_root()
        self.assertEqual(cm.exception.code, SCAN)
        return cm.exception.message

    def test_unset(self):
        self.assertIn("HOSSFAB_EXTRACT_ROOT is not set", self.refused())

    def test_relative_symlink_plain_dir_and_non_tmpfs(self):
        self.refused("relative/dir")
        self.refused(self.d)                       # a plain directory is not a mount point
        link = os.path.join(self.d, "l")
        os.symlink(self.d, link)
        self.assertIn("symlink", self.refused(link))
        self.refused(os.path.join(self.d, "missing"))
        if os.path.ismount("/proc"):
            self.assertIn("not tmpfs", self.refused("/proc"))

    def test_extractor_never_launched_without_root(self):
        launched = []
        orig = diskscan._run
        diskscan._run = lambda *a, **k: launched.append(a) or (0, "", [])
        self.addCleanup(setattr, diskscan, "_run", orig)
        with self.assertRaises(HossfabError) as cm:
            diskscan._inspect_fs("ext", "/nonexistent", self.d, "fs", "t", [], 0, self.d, False, lambda *a: None)
        self.assertEqual(cm.exception.code, SCAN)
        self.assertEqual(launched, [])


def _ns_available():
    if not (shutil.which("unshare") and shutil.which("mount")):
        return False
    r = subprocess.run(["unshare", "-Urm", "sh", "-c", "d=$(mktemp -d) && mount -t tmpfs tmpfs $d && umount $d && rmdir $d"],
                       capture_output=True)
    return r.returncode == 0


@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs") and _ns_available(),
                     "needs e2fsprogs and permission to mount tmpfs in a user namespace (unshare -Urm)")
class KernelQuota(unittest.TestCase):
    def img(self, name, files, mb):
        src = os.path.join(self.d, name + "-src")
        os.makedirs(src)
        for n, data in files:
            with open(os.path.join(src, n), "wb") as f:
                f.write(data)
        out = os.path.join(self.d, name + ".img")
        with open(out, "wb") as f:
            f.truncate(mb << 20)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", src, out], check=True, capture_output=True)
        return out

    def test_real_tmpfs_enforcement(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        hsrc = os.path.join(self.d, "hl-src")
        os.makedirs(hsrc)
        with open(os.path.join(hsrc, "f0"), "wb") as f:
            f.write(os.urandom(256 << 10))
        for i in range(1, 8):
            os.link(os.path.join(hsrc, "f0"), os.path.join(hsrc, "f%d" % i))
        hard = os.path.join(self.d, "hard.img")
        with open(hard, "wb") as f:
            f.truncate(8 << 20)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", hsrc, hard], check=True, capture_output=True)
        many = self.img("many", [("e%03d" % i, b"") for i in range(200)], 8)
        ok = self.img("ok", [("a", b"clean")], 4)
        work = os.path.join(self.d, "w")
        os.makedirs(work)
        r = subprocess.run(["unshare", "-Urm", sys.executable, os.path.join(HERE, "_extract_ns_child.py"), ROOT, work, hard, many, ok],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-500:])
        res = json.loads(r.stdout.splitlines()[-1])
        for k, frag in (("unbounded", "explicit size="), ("big_bytes", "capacity"), ("big_inodes", "inode limit"),
                        ("no_flags", "lacks option"), ("symlink", "symlink")):
            self.assertTrue(res[k].startswith("refused(6)") and frag in res[k], (k, res[k]))
        self.assertTrue(res["good"].startswith("ok:"), res["good"])
        self.assertEqual(res["control_clean"], "clean")
        self.assertEqual(res["hardlinks"], "refused(6)")
        self.assertEqual(res["inodes"], "refused(6)")
        for k in ("after_clean_left", "after_hard_left", "after_inodes_left"):
            self.assertEqual(res[k], [], k)           # private dirs always removed
        self.assertTrue(res["within_quota"])


if __name__ == "__main__":
    unittest.main()
