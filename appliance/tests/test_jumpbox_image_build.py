"""#83 packaging: build-image.sh builds BOTH production images into ONE archive. Deterministic command/context/tag/archive selection with a
PATH-shimmed `docker` that records its arguments and the build-context file lists. This is NOT build or runtime proof (no real Docker)."""
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

from helpers import ROOT

SCRIPT = os.path.join(ROOT, "jumpbox", "image", "build-image.sh")
DIGEST = "alpine@sha256:" + "a" * 64
FAKE = r'''#!/bin/bash
echo "$*" >> "$LOG"
case "$1" in
  build)
    shift; f=""; ctx=""
    while [ $# -gt 0 ]; do case "$1" in -f) f=$2; shift;; -t|--build-arg) shift;; *) ctx=$1;; esac; shift; done
    echo "CTX $f $(cd "$ctx" && find . -type f | sort | tr '\n' ' ')" >> "$LOG"
    [ "${FAIL_BUILD:-}" = "$(basename "$f")" ] && exit 1
    exit 0;;
  save)
    [ -z "${FAIL_SAVE:-}" ] || { printf partial > "${@: -1}"; exit 1; }
    echo ARCHIVE > "${@: -1}"; exit 0;;
esac
exit 0
'''


@unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "bash/sha256sum required")
class ImageBuild(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-imgbuild-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.tmpd = os.path.join(self.t, "tmpd"); os.makedirs(self.tmpd)
        self.bin = os.path.join(self.t, "bin"); os.makedirs(self.bin)
        p = os.path.join(self.bin, "docker")
        open(p, "w").write(FAKE); os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        self.log = os.path.join(self.t, "log")
        self.kc, self.hh = os.path.join(self.t, "kubectl"), os.path.join(self.t, "hhfctl")
        open(self.kc, "wb").write(b"kubectl-bytes"); open(self.hh, "wb").write(b"hhfctl-bytes")
        self.outdir = os.path.join(self.t, "out"); os.makedirs(self.outdir)
        self.out = os.path.join(self.outdir, "img.tar")

    def pins(self, **over):
        d = dict(BASE_IMAGE=DIGEST, KUBECTL_FILE=self.kc, KUBECTL_SHA256=hashlib.sha256(b"kubectl-bytes").hexdigest(),
                 HHFCTL_FILE=self.hh, HHFCTL_SHA256=hashlib.sha256(b"hhfctl-bytes").hexdigest())
        d.update(over)
        p = os.path.join(self.t, "pins")
        open(p, "w").write("".join(f"{k}={v}\n" for k, v in d.items() if v is not None))
        return p

    def run_build(self, pins=None, script=SCRIPT, **env):
        e = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], LOG=self.log, TMPDIR=self.tmpd)
        e.update(env)
        open(self.log, "a").close()
        return subprocess.run(["bash", script, pins or self.pins(), self.out], env=e, capture_output=True, text=True, timeout=60)

    def lines(self):
        return open(self.log).read().splitlines()

    def leftovers(self):
        return os.listdir(self.tmpd) + [f for f in os.listdir(self.outdir) if f != "img.tar"]

    def test_both_images_built_then_saved_together(self):
        r = self.run_build()
        self.assertEqual(r.returncode, 0, r.stderr)
        L = self.lines()
        builds = [l for l in L if l.startswith("build ")]
        self.assertEqual(len(builds), 2)
        self.assertIn("-t localhost/hoss-jumpbox:appliance", builds[0])
        self.assertIn("-t localhost/hoss-front:appliance", builds[1])
        for b in builds:
            self.assertIn("--build-arg BASE_IMAGE=" + DIGEST, b)
        save = [l for l in L if l.startswith("save ")]
        self.assertEqual(len(save), 1)
        self.assertTrue(save[0].startswith("save localhost/hoss-jumpbox:appliance localhost/hoss-front:appliance -o "))
        self.assertGreater(L.index(save[0]), max(L.index(b) for b in builds))
        self.assertEqual(open(self.out).read(), "ARCHIVE\n")
        self.assertIn(hashlib.sha256(b"ARCHIVE\n").hexdigest(), r.stdout)
        self.assertEqual(self.leftovers(), [])

    def test_contexts_contain_exactly_the_required_sources(self):
        self.run_build()
        ctx = {l.split()[1].rsplit("/", 1)[1]: set(l.split()[2:]) for l in self.lines() if l.startswith("CTX ")}
        self.assertEqual(ctx["Containerfile"], {"./Containerfile", "./sshd_config", "./entrypoint.sh", "./hoss-session", "./sshd_config.backend",
                                                "./hoss-backend-entry", "./tools/kubectl", "./tools/hhfctl"})
        self.assertEqual(ctx["Containerfile.front"], {"./Containerfile.front", "./sshd_config.front", "./hoss_broker.py", "./hoss_front_stage.py",
                                                      "./hoss_front_entry.py", "./hoss_front_client.py"})

    def test_every_containerfile_copy_source_is_in_its_context(self):
        # what the production Containerfiles COPY must be present in the context the script assembles (no drift)
        jb = os.path.join(ROOT, "jumpbox", "image")
        self.run_build()
        ctx = {l.split()[1].rsplit("/", 1)[1]: {p[2:] for p in l.split()[2:]} for l in self.lines() if l.startswith("CTX ")}
        for cf in ("Containerfile", "Containerfile.front"):
            for l in open(os.path.join(jb, cf)).read().splitlines():
                if l.startswith("COPY "):
                    for src in l.split()[1:-1]:
                        self.assertIn(src, ctx[cf], (cf, src))

    def test_tool_digest_mismatch_refuses_before_any_docker_call(self):
        r = self.run_build(self.pins(KUBECTL_SHA256="0" * 64))
        self.assertEqual(r.returncode, 3)
        self.assertEqual(self.lines(), [])
        self.assertFalse(os.path.exists(self.out))

    def test_missing_or_unpinned_inputs_refused(self):
        for over in (dict(BASE_IMAGE="alpine:3.25"), dict(HHFCTL_SHA256=None), dict(BASE_IMAGE=None)):
            with self.subTest(over):
                r = self.run_build(self.pins(**over))
                self.assertEqual(r.returncode, 2)
                self.assertEqual(self.lines(), [])

    def test_missing_front_source_refused_before_any_build(self):
        d = os.path.join(self.t, "copy")
        shutil.copytree(os.path.dirname(SCRIPT), d)
        os.unlink(os.path.join(d, "hoss_broker.py"))
        r = self.run_build(script=os.path.join(d, "build-image.sh"))
        self.assertEqual(r.returncode, 4)
        self.assertIn("hoss_broker.py", r.stderr)
        self.assertEqual(self.lines(), [])

    def test_either_build_failure_leaves_no_archive_and_no_save(self):
        for failing in ("Containerfile", "Containerfile.front"):
            with self.subTest(failing):
                open(self.log, "w").close()
                r = self.run_build(FAIL_BUILD=failing)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse([l for l in self.lines() if l.startswith("save ")])
                self.assertFalse(os.path.exists(self.out))
                self.assertEqual(self.leftovers(), [])

    def test_save_failure_leaves_no_partial_archive_and_keeps_previous(self):
        open(self.out, "w").write("previous")
        r = self.run_build(FAIL_SAVE="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(open(self.out).read(), "previous")
        self.assertEqual(self.leftovers(), [])


if __name__ == "__main__":
    unittest.main()
