"""Installer media-trust tests: run the real hoss-install.sh with fake blkid/mount/etc. No boot, no disk writes.
They prove the pre-seed gates (duplicate media, substituted manifest+payload); they are NOT runtime evidence."""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
INSTALLER = os.path.join(os.path.dirname(HERE), "installer", "hoss-install.sh")
PATHS = {"flatcar-image": "hoss/artifacts/flatcar_production_image.bin.bz2", "k3s-binary": "hoss/artifacts/k3s",
         "k3s-airgap-images": "hoss/artifacts/k3s-airgap-images-amd64.tar.zst"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fake(path, body):
    with open(path, "w") as f:
        f.write("#!/bin/bash\n" + body)
    os.chmod(path, 0o755)


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "jq required")
class InstallerTrust(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hoss-inst-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.media = os.path.join(self.t, "media")
        self.bin = os.path.join(self.t, "bin")
        self.run_dir = os.path.join(self.t, "run")
        for d in (self.bin, self.run_dir):
            os.makedirs(d)
        self.calls = os.path.join(self.t, "calls.log")
        self.payload = {n: (n + "-bytes").encode() for n in PATHS}
        self.write_media(self.payload)
        self.trust = os.path.join(self.t, "trust.json")
        self.write_trust(self.payload)

    def write_media(self, payload):
        shutil.rmtree(self.media, ignore_errors=True)
        for n, p in PATHS.items():
            os.makedirs(os.path.dirname(os.path.join(self.media, p)), exist_ok=True)
            with open(os.path.join(self.media, p), "wb") as f:
                f.write(payload[n])

    def write_trust(self, payload):
        doc = {"schema": "hossfab.hoss.dev/trust/v1", "params": {"state_min_gib": 40, "state_partition_label": "HOSS-STATE", "hostname_default": "hoss-appliance"},
               "artifacts": [{"name": n, "path_in_iso": PATHS[n], "sha256": sha(payload[n])} for n in PATHS]}
        json.dump(doc, open(self.trust, "w"))

    def plant_substituted_manifest(self, payload):
        """Attacker volume: replacement manifest (+ install-params) matching replacement payload bytes."""
        man = {"artifacts": [{"name": n, "path_in_iso": PATHS[n], "sha256": sha(payload[n])} for n in PATHS]}
        os.makedirs(os.path.join(self.media, "hoss"), exist_ok=True)
        json.dump(man, open(os.path.join(self.media, "hoss", "manifest.json"), "w"))

    def run_installer(self, iso_devs):
        log = f'echo "$(basename "$0") $*" >> {self.calls}\n'
        fake(os.path.join(self.bin, "blkid"), log + f'''case "$*" in *HOSS-ISO*) printf '%s' "{iso_devs}";; *HOSS-SEED*) exit 2;; esac; exit 0\n''')
        for c in ("mount", "umount", "systemctl", "flatcar-install", "sgdisk", "mkfs.ext4", "partprobe", "udevadm"):
            fake(os.path.join(self.bin, c), log)
        fake(os.path.join(self.bin, "mountpoint"), "exit 0\n")   # media already "mounted" at $HOSS_MEDIA
        fake(os.path.join(self.bin, "sleep"), "exit 0\n")
        env = {"PATH": self.bin + ":" + os.environ["PATH"], "HOSS_MEDIA": self.media, "HOSS_TRUST": self.trust,
               "HOSS_RUN": self.run_dir, "HOSS_CONSOLE": "null"}
        r = subprocess.run(["bash", INSTALLER], env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        lp = os.path.join(self.run_dir, "hoss-install.log")
        text = open(lp).read() if os.path.exists(lp) else ""
        calls = open(self.calls).read() if os.path.exists(self.calls) else ""
        return r.returncode, text, calls

    def assertNoSeedOrWrites(self, calls):
        for forbidden in ("flatcar-install", "sgdisk", "mkfs.ext4"):
            self.assertNotIn(forbidden, calls)
        self.assertNotIn("HOSS-SEED", calls, "seed volume must not be probed before payload verification")

    def test_duplicate_install_media_rejected_before_seed_or_writes(self):
        rc, log, calls = self.run_installer("/dev/sr0\n/dev/sdb")
        self.assertNotEqual(rc, 0)
        self.assertIn("more than one HOSS-ISO volume", log)
        self.assertNoSeedOrWrites(calls)

    def test_substituted_manifest_and_payload_fail_before_seed(self):
        evil = {n: b"attacker-" + b for n, b in self.payload.items()}
        self.write_media(evil)
        self.plant_substituted_manifest(evil)   # self-consistent on the media; trust anchor still has the real digests
        rc, log, calls = self.run_installer("/dev/sr0")
        self.assertNotEqual(rc, 0)
        self.assertIn("payload digest mismatch", log)
        self.assertNoSeedOrWrites(calls)

    def test_single_payload_file_substitution_fails(self):
        with open(os.path.join(self.media, PATHS["k3s-binary"]), "wb") as f:
            f.write(b"tampered")
        rc, log, calls = self.run_installer("/dev/sr0")
        self.assertNotEqual(rc, 0)
        self.assertIn("payload digest mismatch: k3s-binary", log)
        self.assertNoSeedOrWrites(calls)

    def test_missing_trust_anchor_refuses(self):
        os.unlink(self.trust)
        rc, log, calls = self.run_installer("/dev/sr0")
        self.assertNotEqual(rc, 0)
        self.assertIn("trust anchor missing", log)
        self.assertNoSeedOrWrites(calls)

    def test_genuine_single_iso_passes_verification_then_needs_seed(self):
        self.plant_substituted_manifest(self.payload)
        rc, log, calls = self.run_installer("/dev/sr0")
        self.assertIn("payload digests OK", log)
        self.assertIn("no seed volume", log)       # proceeds past media trust to the seed gate, still refusing without a seed
        self.assertNotIn("flatcar-install", calls)
        self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
