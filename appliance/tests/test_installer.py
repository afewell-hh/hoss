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


SEED = ('admin:\n  password_hash: "$6$salt$' + "a" * 86 + '"\n  ssh_authorized_keys:\n    - "ssh-ed25519 AAAAC3Nza test"\n')


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "jq required")
class StateBinding(InstallerTrust):
    """Full installer run with fake disk tools: state binding to a generated partition GUID + k3s digest check."""

    def full_run(self, partuuid_reply=None, seed_text=SEED, typed=None):
        inst = os.path.join(self.t, "inst%d" % len(os.listdir(self.t)))
        os.makedirs(inst)
        seedf = os.path.join(inst, "seed.yaml")
        open(seedf, "w").write(seed_text)
        guidf, ignf = os.path.join(inst, "guid"), os.path.join(inst, "config.ign")
        fake(os.path.join(self.bin, "blkid"),
             f'case "$*" in *HOSS-ISO*) echo /dev/sr0;; *HOSS-SEED*) echo /dev/sdz;; *PARTUUID*) cat {guidf};; esac; exit 0\n'
             if partuuid_reply is None else
             f'case "$*" in *HOSS-ISO*) echo /dev/sr0;; *HOSS-SEED*) echo /dev/sdz;; *PARTUUID*) echo {partuuid_reply};; esac; exit 0\n')
        fake(os.path.join(self.bin, "mount"), f'[ "$1" = -o ] && cp {seedf} "$4/seed.yaml"; exit 0\n')
        fake(os.path.join(self.bin, "umount"), "exit 0\n")
        fake(os.path.join(self.bin, "mountpoint"), "exit 0\n")
        fake(os.path.join(self.bin, "sleep"), "exit 0\n")
        fake(os.path.join(self.bin, "lsblk"), 'case "$*" in *NAME,TYPE*) echo "vda disk";; esac; exit 0\n')
        fake(os.path.join(self.bin, "blockdev"), "echo 107374182400\n")
        fake(os.path.join(self.bin, "flatcar-install"), f'while [ $# -gt 0 ]; do [ "$1" = -i ] && cp "$2" {ignf}; shift; done; exit 0\n')
        fake(os.path.join(self.bin, "sgdisk"), f'while [ $# -gt 0 ]; do [ "$1" = -u ] && {{ shift; echo "${{1#10:}}" > {guidf}; }}; shift; done; exit 0\n')
        for c in ("systemctl", "mkfs.ext4", "partprobe", "udevadm", "sync"):
            fake(os.path.join(self.bin, c), "exit 0\n")
        env = {"PATH": self.bin + ":" + os.environ["PATH"], "HOSS_MEDIA": self.media, "HOSS_TRUST": self.trust,
               "HOSS_RUN": self.run_dir, "HOSS_CONSOLE": "none"}
        digest = typed if typed is not None else sha(SEED.encode())
        r = subprocess.run(["bash", INSTALLER], env=env, capture_output=True, text=True, timeout=60, input=digest + "\n")
        log = open(os.path.join(self.run_dir, "hoss-install.log")).read()
        guid = open(guidf).read().strip() if os.path.exists(guidf) else None
        ign = json.load(open(ignf)) if os.path.exists(ignf) else None
        return r.returncode, log + r.stdout, guid, ign

    def units(self, ign):
        return {u["name"]: u["contents"] for u in ign["systemd"]["units"]}

    def test_mount_is_bound_to_generated_partuuid_not_label(self):
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        mount = self.units(ign)["var-lib-hoss.mount"]
        self.assertIn(f"What=/dev/disk/by-partuuid/{guid}\n", mount)
        self.assertNotIn("by-label", mount)
        self.assertNotIn("HOSS-STATE", mount)

    def test_binding_is_unique_per_install(self):
        guids = set()
        for _ in range(3):
            rc, log, guid, ign = self.full_run()
            self.assertEqual(rc, 0, log)
            guids.add(guid)
        self.assertEqual(len(guids), 3)

    def test_partition_guid_mismatch_refuses_before_k3s_staging(self):
        rc, log, guid, ign = self.full_run(partuuid_reply="deadbeef-0000-0000-0000-000000000000")
        self.assertNotEqual(rc, 0)
        self.assertIn("state partition GUID does not match", log)
        self.assertNotIn("COMPLETE", log)

    # --- seed authentication boundary (#79 ADR: the operator types the digest from the preparation machine) ---
    EVIL = SEED.replace("AAAAC3Nza test", "AAAAC3Nza attacker")

    def test_substituted_seed_with_genuine_digest_refused_before_any_write(self):
        """Seed swapped on the media but the operator types the digest from the trusted preparation machine."""
        rc, log, guid, ign = self.full_run(seed_text=self.EVIL)
        self.assertNotEqual(rc, 0)
        self.assertIn("seed digest mismatch", log)
        self.assertIsNone(ign, "no Ignition/disk write may happen")
        self.assertIsNone(guid)

    def test_console_typed_digest_is_the_trust_input_documented_boundary(self):
        """BOUNDARY, not a fix: whoever types on the install console supplies the trust input. A console
        attacker who types the digest of their own seed is accepted. The contract treats the console as the
        operator channel; see BUILD-AND-TEST.md 'Seed authentication boundary'. Pins current behavior so a
        change (e.g. an operator-held key outside the console) must update this test deliberately."""
        rc, log, guid, ign = self.full_run(seed_text=self.EVIL, typed=sha(self.EVIL.encode()))
        self.assertEqual(rc, 0, log)
        self.assertIn("attacker", json.dumps(ign))

    def test_malformed_or_empty_typed_digest_refused_before_any_write(self):
        for typed in ("", "   ", "deadbeef", "g" * 64):
            rc, log, guid, ign = self.full_run(typed=typed)
            self.assertNotEqual(rc, 0, typed)
            self.assertIsNone(ign)

    def test_service_verifies_k3s_digest_and_altered_binary_fails(self):
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        svc = self.units(ign)["hoss-k3s.service"]
        pre = [l for l in svc.splitlines() if l.startswith("ExecStartPre=")]
        self.assertEqual(len(pre), 1)
        self.assertLess(svc.index("ExecStartPre="), svc.index("ExecStart=/var/lib/hoss/bin/k3s"))
        files = {f["path"]: f for f in ign["storage"]["files"]}
        from urllib.parse import unquote
        sumline = unquote(files["/etc/hoss/k3s.sha256"]["contents"]["source"][len("data:,"):])
        self.assertEqual(sumline.split()[0], sha(self.payload["k3s-binary"]))   # digest comes from the trust anchor
        k3s = os.path.join(self.t, "k3s-installed")
        sumf = os.path.join(self.t, "k3s.sha256")
        open(sumf, "w").write(sumline.replace("/var/lib/hoss/bin/k3s", k3s))
        cmd = ["sha256sum", "--check", "--status", sumf]
        open(k3s, "wb").write(self.payload["k3s-binary"])
        self.assertEqual(subprocess.run(cmd).returncode, 0)          # genuine binary passes
        open(k3s, "wb").write(b"lookalike state volume binary")
        self.assertNotEqual(subprocess.run(cmd).returncode, 0)       # altered binary refused

    def test_known_gap_authentic_binary_with_attacker_state_tree_passes_check(self):
        """Pins the REAL boundary (#82 finding r4997701395): the ExecStartPre check covers only bin/k3s.
        A state volume carrying the genuine k3s binary plus an attacker manifest still passes it; k3s then
        auto-deploys server/manifests as root. This test documents that gap; it is not a fix. If state
        content ever becomes authenticated, this test must be changed deliberately."""
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        files = {f["path"]: f for f in ign["storage"]["files"]}
        from urllib.parse import unquote
        sumline = unquote(files["/etc/hoss/k3s.sha256"]["contents"]["source"][len("data:,"):])
        state = os.path.join(self.t, "evil-state")
        os.makedirs(os.path.join(state, "bin"))
        os.makedirs(os.path.join(state, "k3s", "server", "manifests"))
        open(os.path.join(state, "bin", "k3s"), "wb").write(self.payload["k3s-binary"])
        open(os.path.join(state, "k3s", "server", "manifests", "evil.yaml"), "w").write("kind: Pod\n")
        sumf = os.path.join(self.t, "evil.sha256")
        open(sumf, "w").write(sumline.replace("/var/lib/hoss/bin/k3s", os.path.join(state, "bin", "k3s")))
        self.assertEqual(subprocess.run(["sha256sum", "--check", "--status", sumf]).returncode, 0)
        svc = self.units(ign)["hoss-k3s.service"]
        self.assertIn("--data-dir=/var/lib/hoss/k3s", svc)   # mutable, unauthenticated tree


class GrubConfig(unittest.TestCase):
    def test_signature_enforcement_precedes_any_boot_file_load(self):
        import sys
        sys.path.insert(0, os.path.dirname(HERE))
        from hossfab import payload
        cfg = payload.grub_cfg().decode()
        self.assertIn("set check_signatures=enforce", cfg)
        self.assertLess(cfg.index("check_signatures=enforce"), cfg.index("linux "))
        self.assertLess(cfg.index("check_signatures=enforce"), cfg.index("search "))

    def _payload(self):
        import sys
        sys.path.insert(0, os.path.dirname(HERE))
        from hossfab import payload
        return payload

    def test_console_and_editing_locked_before_menu(self):
        import re
        cfg = self._payload().grub_cfg().decode()
        self.assertIn('set superusers="hossboot"', cfg)
        m = re.search(r"^password_pbkdf2 hossboot (grub\.pbkdf2\.sha512\.\d+\.[0-9A-F]+\.[0-9A-F]+)$", cfg, re.M)
        self.assertTrue(m, "pbkdf2 password line missing")
        self.assertNotIn("password hossboot", cfg)          # never a plaintext password
        self.assertLess(cfg.index("superusers"), cfg.index("menuentry"))
        self.assertLess(cfg.index("password_pbkdf2"), cfg.index("menuentry"))

    def test_every_menuentry_unrestricted_so_boot_stays_unattended(self):
        cfg = self._payload().grub_cfg().decode()
        entries = [l for l in cfg.splitlines() if l.startswith("menuentry")]
        self.assertEqual(len(entries), 2)
        for l in entries:
            self.assertIn("--unrestricted", l)
        self.assertIn("serial", cfg); self.assertIn("ttyS0", cfg); self.assertIn("tty1", cfg)
        code = "\n".join(l for l in cfg.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("check_signatures=no", code)

    def test_pbkdf2_hash_verifies_only_its_secret_and_is_per_build(self):
        import hashlib
        p = self._payload()
        h = p.grub_pbkdf2_hash(b"s3cret", iterations=1000)
        _, _, algo, it, salt, dk = h.split(".")
        calc = lambda pw: hashlib.pbkdf2_hmac("sha512", pw, bytes.fromhex(salt), int(it), 64).hex().upper()
        self.assertEqual(calc(b"s3cret"), dk)
        self.assertNotEqual(calc(b"wrong"), dk)
        self.assertNotEqual(p.grub_pbkdf2_hash(), p.grub_pbkdf2_hash())   # random secret and salt each time

    def test_grub_modules_include_password_support(self):
        import inspect
        src = inspect.getsource(self._payload().efi_image)
        for m in ("password_pbkdf2", "pbkdf2", "gcry_sha512"):
            self.assertIn(m, src)


if __name__ == "__main__":
    unittest.main()
