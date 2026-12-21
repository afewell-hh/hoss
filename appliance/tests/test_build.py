"""Build-path tests on tiny local fixtures (T2a/T2b/T9/T10 + fail-closed/atomicity). Real xorriso/grub required.

These prove the builder's gates; they are NOT boot evidence (see scripts/qemu_offline_boot_test.py).
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import Fixture, have_build_tools, run_cli, ROOT


@unittest.skipUnless(have_build_tools(), "build tools (xorriso, grub-mkstandalone, mtools, gpg, zstd) not installed")
class Build(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hossfab-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, fx, env=None):
        old = dict(os.environ)
        os.environ.update(env or {})
        try:
            return run_cli("build", "-f", fx.cfg())
        finally:
            os.environ.clear(); os.environ.update(old)

    def assertNoOutput(self, fx):
        out = fx.out_dir()
        leftovers = [f for f in (os.listdir(out) if os.path.isdir(out) else []) if not f.startswith(".hossfab-build-")]
        self.assertEqual(leftovers, [], "partial/published output left behind")

    def test_yaml_comment_canary_never_reaches_iso_config_payload(self):
        """A credential-like token in a YAML comment is not validated, so it must never be embedded."""
        canary = "Zk9QmX7vB2nLw4Rt8YcEh3JdAs6UfGpV1oNi5KxT"
        fx = Fixture(self.tmp)
        cfg = fx.cfg()
        with open(cfg, "a") as f:
            f.write(f"# operator note: api credential {canary}\n")
        code, out, err = run_cli("build", "-f", cfg)
        self.assertEqual(code, 0, out + err)
        iso = os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.iso")
        got = os.path.join(self.tmp, "embedded.yaml")
        r = subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/hoss/hossfab.yaml", got], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = open(got, "rb").read()
        self.assertNotIn(canary.encode(), data)
        self.assertNotIn(b"#", data)
        self.assertIn(b"apiVersion: hossfab.hoss.dev/v1alpha1", data)   # meaningful config retained
        with open(iso, "rb") as f:
            self.assertNotIn(canary.encode(), f.read())
        man = json.load(open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")))
        self.assertNotEqual(man["built_from"]["source_config_sha256"], man["built_from"]["config_sha256"])

    def test_trust_anchor_is_in_initrd_overlay_not_only_on_media(self):
        import gzip
        fx = Fixture(self.tmp)
        code, out, err = self.build(fx)
        self.assertEqual(code, 0, out + err)
        iso = os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.iso")
        got = os.path.join(self.tmp, "oem.cpio.gz")
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/hoss/oem.cpio.gz", got], check=True, capture_output=True)
        raw = gzip.decompress(open(got, "rb").read())
        man = json.load(open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")))
        self.assertIn(b"trust.json", raw)
        for a in man["artifacts"]:
            self.assertIn(a["sha256"].encode(), raw)

    def _publish_fail_on(self, fail_name):
        from hossfab import build as bmod
        real = bmod._replace
        def flaky(src, dst):
            if os.path.basename(dst) == fail_name and ".hossfab-build-" in src and "prev-" not in os.path.basename(src):
                raise OSError(5, "injected publish failure")
            real(src, dst)
        bmod._replace = flaky
        self.addCleanup(setattr, bmod, "_replace", real)

    def test_second_publish_failure_removes_new_output_and_reports_assembly_error(self):
        fx = Fixture(self.tmp)
        self._publish_fail_on("hoss-appliance-0.1.0-dev.manifest.json")
        code, out, err = self.build(fx)
        self.assertEqual(code, 7, out + err)
        self.assertIn("publishing output failed", err)
        self.assertNoOutput(fx)

    def test_second_publish_failure_restores_prior_valid_pair(self):
        fx = Fixture(self.tmp)
        code, out, err = self.build(fx, {"SOURCE_DATE_EPOCH": "1700000000"})
        self.assertEqual(code, 0, out + err)
        iso = os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.iso")
        man = os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")
        before = (open(iso, "rb").read(), open(man, "rb").read())
        self._publish_fail_on("hoss-appliance-0.1.0-dev.manifest.json")
        code, out, err = self.build(fx, {"SOURCE_DATE_EPOCH": "1700001234"})
        self.assertEqual(code, 7, out + err)
        self.assertEqual((open(iso, "rb").read(), open(man, "rb").read()), before, "prior pair must be restored intact")
        self.assertEqual(json.load(open(man))["iso"]["sha256"], __import__("hashlib").sha256(before[0]).hexdigest())

    def test_happy_path_emits_real_iso_and_manifest(self):
        fx = Fixture(self.tmp)
        code, out, err = self.build(fx, {"SOURCE_DATE_EPOCH": "1700000000"})
        self.assertEqual(code, 0, out + err)
        iso = os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.iso")
        man = json.load(open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")))
        with open(iso, "rb") as f:
            f.seek(0x8000)
            self.assertEqual(f.read(6), b"\x01CD001")  # ISO9660 primary volume descriptor, not a tar/renamed file
        toc = subprocess.run(["xorriso", "-indev", iso, "-find", "/", "-type", "f"], capture_output=True, text=True).stdout
        for p in ("/hoss/oem.cpio.gz", "/hoss/manifest.json", "/hoss/artifacts/k3s", "/boot/efiboot.img", "/flatcar/vmlinuz"):
            self.assertIn(f"'{p}'", toc)
        et = subprocess.run(["xorriso", "-indev", iso, "-report_el_torito", "plain"], capture_output=True, text=True).stdout
        self.assertIn("UEFI", et)
        self.assertEqual(man["secrets_in_iso"], False)
        self.assertEqual(man["scan"]["result"], "clean")
        self.assertEqual({a["name"] for a in man["artifacts"]}, {"flatcar-image", "k3s-binary", "k3s-airgap-images"})
        import hashlib
        self.assertEqual(man["iso"]["sha256"], hashlib.sha256(open(iso, "rb").read()).hexdigest())
        self.assertEqual(man["built_from"]["built_at"], "2023-11-14T22:13:20Z")
        self.assertNotIn("password", json.dumps(man).lower().replace("password_hash", ""))

    def _extract(self, iso, path, dest):
        r = subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", path, dest], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def _gpg_verify(self, home, blob, sig):
        return subprocess.run(["gpg", "--batch", "--status-fd", "1", "--verify", sig, blob],
                              env={**os.environ, "GNUPGHOME": home}, capture_output=True, text=True).returncode

    def test_boot_files_are_signed_and_modification_fails_verification(self):
        """UEFI GRUB enforces <file>.sig against the embedded key; here the same detached sigs are checked with gpg."""
        fx = Fixture(self.tmp)
        code, out, err = self.build(fx, {"SOURCE_DATE_EPOCH": "1700000000"})
        self.assertEqual(code, 0, out + err)
        iso = os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.iso")
        man = json.load(open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")))
        self.assertEqual(sorted(man["boot_auth"]["signed"]), ["/flatcar/cpio.gz", "/flatcar/vmlinuz", "/hoss/oem.cpio.gz"])
        work = tempfile.mkdtemp(dir=self.tmp)
        home = os.path.join(work, "gh"); os.mkdir(home, 0o700)
        pub = os.path.join(work, "pub.gpg")
        self._extract(iso, "/hoss/boot-pubkey.gpg", pub)
        subprocess.run(["gpg", "--batch", "--import", pub], env={**os.environ, "GNUPGHOME": home}, capture_output=True, check=True)
        for p in man["boot_auth"]["signed"]:
            blob, sig = os.path.join(work, "b" + p.replace("/", "_")), os.path.join(work, "s" + p.replace("/", "_"))
            self._extract(iso, p, blob); self._extract(iso, p + ".sig", sig)
            self.assertEqual(self._gpg_verify(home, blob, sig), 0, p)
            with open(blob, "ab") as f:
                f.write(b"x")                       # modified boot file
            self.assertNotEqual(self._gpg_verify(home, blob, sig), 0, p)
        # a signature from a different (attacker) key must not verify against the embedded key
        evil = os.path.join(work, "eh"); os.mkdir(evil, 0o700)
        e = {**os.environ, "GNUPGHOME": evil}
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", "evil", "rsa3072", "sign", "never"], env=e, capture_output=True, check=True)
        blob = os.path.join(work, "k"); open(blob, "wb").write(b"kernel")
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--detach-sign", "-o", blob + ".sig", blob], env=e, capture_output=True, check=True)
        self.assertNotEqual(self._gpg_verify(home, blob, blob + ".sig"), 0)

    def test_private_boot_key_not_in_iso_or_output(self):
        fx = Fixture(self.tmp)
        code, out, err = self.build(fx, {"SOURCE_DATE_EPOCH": "1700000000"})
        self.assertEqual(code, 0, out + err)
        iso = open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.iso"), "rb").read()
        self.assertNotIn(b"BEGIN PGP PRIVATE KEY", iso)
        self.assertEqual([f for f in os.listdir(fx.out_dir()) if "bootkey" in f], [])

    def test_rebuild_is_content_identical(self):
        fx = Fixture(self.tmp)
        env = {"SOURCE_DATE_EPOCH": "1700000000"}
        self.assertEqual(self.build(fx, env)[0], 0)
        man1 = json.load(open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")))
        self.assertEqual(self.build(fx, env)[0], 0)
        man2 = json.load(open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")))
        for k in ("artifacts", "hoss_files", "base_iso", "versions"):
            self.assertEqual(man1[k], man2[k])

    def test_t9_corrupt_cached_artifact_exit5_nothing_published(self):
        fx = Fixture(self.tmp)
        victim = fx.doc["artifacts"][2]["sha256"]
        with open(os.path.join(fx.cfg_dir, "cache", "sha256", victim), "ab") as f:
            f.write(b"tamper")
        code, out, err = self.build(fx)
        self.assertEqual(code, 5, err)
        self.assertIn("sha256 mismatch", err)
        self.assertNoOutput(fx)

    def test_missing_artifact_offline_fails_validate_before_build(self):
        fx = Fixture(self.tmp)
        os.unlink(os.path.join(fx.cfg_dir, "cache", "sha256", fx.doc["artifacts"][3]["sha256"]))
        code, out, err = self.build(fx)
        self.assertEqual(code, 3)
        self.assertNoOutput(fx)

    def test_online_fetch_digest_mismatch_exit5(self):
        fx = Fixture(self.tmp, offline=False)
        shutil.rmtree(os.path.join(fx.cfg_dir, "cache"))
        with open(os.path.join(fx.dl, "k3s"), "ab") as f:  # upstream bytes changed after pinning
            f.write(b"x")
        code, out, err = self.build(fx)
        self.assertEqual(code, 5, err)
        self.assertNoOutput(fx)

    def test_t10_bundled_app_pack_no_iso(self):
        fx = Fixture(self.tmp)
        fx.doc["app_pack"]["mode"] = "bundled"
        code, out, err = self.build(fx)
        self.assertEqual(code, 3)
        self.assertIn("not supported in this release", out)
        self.assertNoOutput(fx)

    def test_t2a_exclusion_canaries_in_env_and_home_never_reach_iso(self):
        fx = Fixture(self.tmp)
        canary = "CANARY-9f3b7c1d-ambient-secret"
        cf = os.path.join(self.tmp, "canaries.txt")
        open(cf, "w").write(canary + "\n")
        fake_home = os.path.join(self.tmp, "home", ".ssh")
        os.makedirs(fake_home)
        open(os.path.join(fake_home, "id_ed25519"), "w").write(canary)
        code, out, err = self.build(fx, {"HOSSFAB_SCAN_CANARY_FILE": cf, "HOME": os.path.dirname(fake_home), "HOSS_TEST_SECRET": canary})
        self.assertEqual(code, 0, err)
        iso = open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.iso"), "rb").read()
        self.assertNotIn(canary.encode(), iso)

    def _scanner_control_run(self, make):
        canary = b"CANARY-5e2a-contaminated-payload"
        cf = os.path.join(self.tmp, "c.txt")
        open(cf, "wb").write(canary + b"\n")
        fx = Fixture(self.tmp, **make(canary))
        code, out, err = self.build(fx, {"HOSSFAB_SCAN_CANARY_FILE": cf})
        self.assertEqual(code, 6, err)
        self.assertNotIn(canary.decode(), out + err)
        self.assertNoOutput(fx)

    def test_t2b_canary_in_inherited_base_iso_member_outside_hoss_trees(self):
        import gzip
        for name, wrap in (("docs/readme.txt", lambda c: c), ("docs/blob.gz", gzip.compress)):
            with self.subTest(name):
                self.tearDown(); self.setUp()
                self._scanner_control_run(lambda c: {"base_extra": {name: wrap(c)}})

    def test_inherited_base_iso_member_clean_builds(self):
        fx = Fixture(self.tmp, base_extra={"docs/readme.txt": b"harmless\n", "docs/PRIVATE-KEY-notes.txt": b"-----BEGIN PRIVATE KEY upstream test string"})
        code, out, err = self.build(fx)
        self.assertEqual(code, 0, err)   # canary-only policy for inherited upstream members

    def test_t2b_canary_in_tarball_layer_inside_zstd(self):
        self._scanner_control_run(lambda c: {"extra_airgap_tar_member": c})

    def test_t2b_unpackable_fixture_fails_closed(self):
        fx = Fixture(self.tmp)
        # a zstd-magic file that is not a valid stream, pinned with its real digest
        bad = b"\x28\xb5\x2f\xfd" + b"garbage" * 50
        p = os.path.join(fx.dl, "air.tar.zst")
        open(p, "wb").write(bad)
        import hashlib
        fx.doc["artifacts"][3]["sha256"] = hashlib.sha256(bad).hexdigest()
        fx.warm_cache()
        code, out, err = self.build(fx)
        self.assertEqual(code, 6, err)
        self.assertNoOutput(fx)

    def test_scan_patterns_catch_embedded_crypt_hash_in_hoss_files(self):
        from hossfab import lint
        self.assertEqual(lint.scan_bytes(b'x "$6$saltsalt$' + b"A" * 86 + b'"'), "crypt-hash")
        self.assertIsNone(lint.scan_bytes(open(os.path.join(ROOT, "installer", "hoss-install.sh"), "rb").read()))


if __name__ == "__main__":
    unittest.main()


class TarVariantRecognition(unittest.TestCase):
    """Compressed V7 (non-ustar) tar members must still be recursed into."""
    def _v7(self, name, data):
        hdr = bytearray(512)
        hdr[0:len(name)] = name.encode(); hdr[100:108] = b"0000644\0"; hdr[108:116] = b"0000000\0"; hdr[116:124] = b"0000000\0"
        hdr[124:136] = b"%011o\0" % len(data); hdr[136:148] = b"00000000000\0"; hdr[156:157] = b"0"
        hdr[148:156] = b"        "
        hdr[148:156] = b"%06o\0 " % sum(hdr)
        return bytes(hdr) + data + b"\0" * (-len(data) % 512) + b"\0" * 1024

    def test_header_detection(self):
        from hossfab import scan
        t = self._v7("a", b"hello")
        self.assertNotEqual(t[257:262], b"ustar")
        self.assertTrue(scan._is_tar_header(t[:512]))
        self.assertFalse(scan._is_tar_header(b"\0" * 512))
        self.assertFalse(scan._is_tar_header(b"BZ" + b"x" * 510))
        bad = bytearray(t[:512]); bad[0] ^= 1
        self.assertFalse(scan._is_tar_header(bytes(bad)))

    def test_gzip_wrapped_v7_tar_with_gzip_member_canary_is_found(self):
        import gzip, tempfile
        from hossfab import scan
        from hossfab.errors import HossfabError
        canary = b"CANARY-V7-0123456789"
        inner = gzip.compress(b"x" * 100 + canary)
        outer = gzip.compress(self._v7("m.gz", inner))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.tar.gz"); open(p, "wb").write(outer)
            with self.assertRaises(scan.Finding):
                scan._scan_file(p, "t", [canary], 0, d)
            clean = os.path.join(d, "c.tar.gz")
            open(clean, "wb").write(gzip.compress(self._v7("m.gz", gzip.compress(b"nothing"))))
            scan._scan_file(clean, "t", [canary], 0, d)   # control: no finding
