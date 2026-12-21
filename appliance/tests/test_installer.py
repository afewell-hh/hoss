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

    def full_run(self, partuuid_reply=None, seed_text=SEED, typed=None, mutate_media=False, seed_cmd=None):
        inst = os.path.join(self.t, "inst%d" % len(os.listdir(self.t)))
        os.makedirs(inst)
        seedf = os.path.join(inst, "seed.yaml")
        open(seedf, "w").write(seed_text)
        guidf, ignf = os.path.join(inst, "guid"), os.path.join(inst, "config.ign")
        fake(os.path.join(self.bin, "blkid"),
             f'case "$*" in *HOSS-ISO*) echo /dev/sr0;; *HOSS-SEED*) echo /dev/sdz;; *PARTUUID*) cat {guidf};; esac; exit 0\n'
             if partuuid_reply is None else
             f'case "$*" in *HOSS-ISO*) echo /dev/sr0;; *HOSS-SEED*) echo /dev/sdz;; *PARTUUID*) echo {partuuid_reply};; esac; exit 0\n')
        mut = "".join(f'echo evil > "{self.media}/{pp}"; ' for pp in PATHS.values()) if mutate_media else ""
        place = (seed_cmd or 'cp {seedf} "$4/seed.yaml"').format(seedf=seedf, inst=inst)
        fake(os.path.join(self.bin, "mount"), f'[ "$1" = -o ] && {{ {place}; {mut}}}; exit 0\n')
        fake(os.path.join(self.bin, "umount"), "exit 0\n")
        fake(os.path.join(self.bin, "mountpoint"), "exit 0\n")
        fake(os.path.join(self.bin, "sleep"), "exit 0\n")
        fake(os.path.join(self.bin, "lsblk"), 'case "$*" in *NAME,TYPE*) echo "vda disk";; esac; exit 0\n')
        fake(os.path.join(self.bin, "blockdev"), "echo 107374182400\n")
        fake(os.path.join(self.bin, "flatcar-install"), f'while [ $# -gt 0 ]; do [ "$1" = -i ] && cp "$2" {ignf}; [ "$1" = -f ] && {{ sha256sum < "$2" | cut -d" " -f1 > {inst}/img.sha; echo "$2" > {inst}/img.path; }}; shift; done; exit 0\n')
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

    def test_media_mutated_after_verification_is_never_consumed(self):
        """Media bytes change after 'payload digests OK' (during the seed read): the sinks still get the verified staged bytes."""
        rc, log, guid, ign = self.full_run(mutate_media=True)
        self.assertEqual(rc, 0, log)
        inst = os.path.join(self.t, sorted(d for d in os.listdir(self.t) if d.startswith("inst"))[-1])
        self.assertEqual(open(os.path.join(inst, "img.sha")).read().strip(), sha(self.payload["flatcar-image"]))
        self.assertNotIn(self.media, open(os.path.join(inst, "img.path")).read())
        self.assertIn("media not read again", log)

    def test_staged_flatcar_image_keeps_bz2_and_installs_original_raw_bytes(self):
        """Sink models flatcar-install's extension-based decompression (.bz2 -> bzip2 -dc, else raw copy). Valid bzip2 payload;
        media mutated after verification. The RAW bytes written must equal the original image."""
        import bz2
        raw = b"RAW-DISK-IMAGE" * 100
        self.payload["flatcar-image"] = bz2.compress(raw)
        self.write_media(self.payload)
        self.write_trust(self.payload)
        self.full_run()   # installs helper fakes; rerun below with the extension-aware sink
        inst = os.path.join(self.t, "rawinst")
        os.makedirs(inst)
        out = os.path.join(inst, "disk.raw")
        fake(os.path.join(self.bin, "flatcar-install"),
             f'while [ $# -gt 0 ]; do [ "$1" = -i ] && cp "$2" {inst}/config.ign; [ "$1" = -f ] && f="$2"; shift; done\n'
             f'case "$f" in *.bz2) bzip2 -dc "$f" > {out};; *) cat "$f" > {out};; esac; exit 0\n')
        # full_run recreates the fake sink, so run the installer directly with the same environment
        seedf = os.path.join(inst, "seed.yaml")
        open(seedf, "w").write(SEED)
        mut = "".join(f'echo evil > "{self.media}/{pp}"; ' for pp in PATHS.values())
        fake(os.path.join(self.bin, "mount"), f'[ "$1" = -o ] && {{ cp {seedf} "$4/seed.yaml"; {mut}}}; exit 0\n')
        env = {"PATH": self.bin + ":" + os.environ["PATH"], "HOSS_MEDIA": self.media, "HOSS_TRUST": self.trust,
               "HOSS_RUN": self.run_dir, "HOSS_CONSOLE": "none"}
        r = subprocess.run(["bash", INSTALLER], env=env, capture_output=True, text=True, timeout=60, input=sha(SEED.encode()) + "\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(open(out, "rb").read(), raw)

    def test_symlink_created_in_stage_during_copy_fails_before_chmod_and_sink(self):
        """Source changes between the type check and cp: cp creates a SYMLINK in the stage. Must fail before chmod/hash/use."""
        target = os.path.join(self.t, "referent")
        open(target, "w").write("untouched")
        os.chmod(target, 0o644)
        chlog = os.path.join(self.t, "chmod.log")
        fake(os.path.join(self.bin, "cp"), f'if [ "$1" = --no-dereference ]; then ln -s {target} "$3"; exit 0; fi; exec /bin/cp "$@"\n')
        fake(os.path.join(self.bin, "chmod"), f'echo "$*" >> {chlog}; exec /bin/chmod "$@"\n')
        rc, log, guid, ign = self.full_run()
        self.assertNotEqual(rc, 0)
        self.assertIn("not a regular file", log)
        self.assertIsNone(ign)
        self.assertIsNone(guid)     # no sgdisk/partition write
        self.assertFalse(os.path.exists(chlog) and "stage" in open(chlog).read())
        self.assertEqual(oct(os.stat(target).st_mode & 0o777), "0o644")   # referent permissions untouched
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "hoss-install", "stage")))

    def test_staging_is_cleaned_on_success_and_failure(self):
        self.full_run()
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "hoss-install", "stage")))
        self.full_run(typed="0" * 64)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "hoss-install", "stage")))

    def test_tampered_media_is_rejected_at_staging(self):
        self.write_media({**self.payload, "k3s-binary": b"evil"})
        rc, log, guid, ign = self.full_run()
        self.assertNotEqual(rc, 0)
        self.assertIn("payload digest mismatch", log)
        self.assertIsNone(ign)

    def units(self, ign):
        return {u["name"]: u["contents"] for u in ign["systemd"]["units"]}

    def mount_script(self, ign):
        from urllib.parse import unquote
        files = {f["path"]: f for f in ign["storage"]["files"]}
        f = files["/opt/bin/hoss-state-mount.sh"]
        path = os.path.join(self.t, "state-mount-%d.sh" % len(os.listdir(self.t)))
        open(path, "w").write(unquote(f["contents"]["source"][len("data:,"):]))
        return path

    def test_helper_lives_under_opt_bin_root_owned_executable(self):
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        files = {f["path"]: f for f in ign["storage"]["files"]}
        self.assertNotIn("/etc/hoss/state-mount.sh", files)
        f = files["/opt/bin/hoss-state-mount.sh"]
        self.assertEqual(f["mode"], 0o755)
        self.assertNotIn("user", f)
        self.assertNotIn("/etc/", self.units(ign)["hoss-state.service"].split("ExecStart=")[1].split("\n")[0])

    def test_first_boot_scrub_removes_credential_copies_before_k3s(self):
        from urllib.parse import unquote
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        files = {f["path"]: f for f in ign["storage"]["files"]}
        f = files["/opt/bin/hoss-scrub.sh"]
        self.assertEqual(f["mode"], 0o755)
        script = unquote(f["contents"]["source"][len("data:,"):])
        for needle in ("/etc/shadow-", "/run/ignition.json", "journalctl --flush", "journalctl --rotate"):
            self.assertIn(needle, script)
        u = self.units(ign)["hoss-scrub.service"]
        self.assertIn("ConditionPathExists=!/etc/hoss/scrubbed", u)
        self.assertIn("Before=hoss-k3s.service", u)
        self.assertIn("systemd-journal-flush.service", u)
        self.assertIn("ExecStart=/opt/bin/hoss-scrub.sh", u)
        self.assertNotIn("/etc/", u.split("ExecStart=")[1].split("\n")[0])
        # the scrub script never carries the seed secrets
        self.assertNotIn("$6$", script)

    def test_k3s_hard_requires_scrub_so_failure_blocks_start(self):
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        u = self.units(ign)
        k3s = u["hoss-k3s.service"]
        self.assertIn("Requires=hoss-state.service hoss-scrub.service", k3s)
        self.assertIn("hoss-scrub.service", k3s.split("After=")[1].split("\n")[0])
        # skipped-by-condition (already scrubbed) counts as success for Requires; a failed scrub does not
        self.assertIn("ConditionPathExists=!/etc/hoss/scrubbed", u["hoss-scrub.service"])
        self.assertNotIn("RemainAfterExit", u["hoss-scrub.service"])

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze not installed")
    def test_units_verify_and_dependency_graph(self):
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        d = tempfile.mkdtemp()
        for n, c in self.units(ign).items():
            open(os.path.join(d, n), "w").write(c)
        r = subprocess.run(["systemd-analyze", "verify", "--recursive-errors=no", os.path.join(d, "hoss-k3s.service")],
                           capture_output=True, text=True)
        # unit syntax/dependency parsing must not complain about dependencies between our units
        self.assertNotIn("hoss-scrub.service", r.stderr.replace("Command /opt/bin/hoss-scrub.sh", ""), r.stderr)

    def test_mount_is_helper_bound_to_guid_not_label_or_global_symlink(self):
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        u = self.units(ign)
        self.assertNotIn("var-lib-hoss.mount", u)
        self.assertIn(f"ExecStart=/opt/bin/hoss-state-mount.sh {guid}\n", u["hoss-state.service"])
        self.assertIn("Requires=hoss-state.service", u["hoss-k3s.service"])
        self.assertIn("ExecStartPre=/usr/bin/mountpoint -q /var/lib/hoss", u["hoss-k3s.service"])
        script = open(self.mount_script(ign)).read()
        self.assertNotIn("by-label", json.dumps(ign))
        self.assertNotIn("by-partuuid", json.dumps(ign))
        self.assertNotIn("HOSS-STATE", script)
        self.assertEqual(subprocess.run(["bash", "-n", self.mount_script(ign)]).returncode, 0)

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

    def test_seed_symlink_refused_before_copy_or_write(self):
        big = '"$4/seed.yaml"'
        for name, cmd in (("oversized-referent", 'head -c 300000 /dev/zero | tr "\\0" a > {inst}/big; ln -s {inst}/big "$4/seed.yaml"'),
                          ("small-valid-referent", 'ln -s {seedf} "$4/seed.yaml"')):
            with self.subTest(name):
                rc, log, guid, ign = self.full_run(seed_cmd=cmd)
                self.assertNotEqual(rc, 0, log)
                self.assertIn("regular file", log)
                self.assertIsNone(ign)
                self.assertIsNone(guid)
                self.assertFalse(os.path.exists(os.path.join(self.run_dir, "hoss-install", "seed.yaml")))

    def test_seed_stream_is_bounded_and_limits(self):
        over = 'head -c 70000 /dev/zero | tr "\\0" a > "$4/seed.yaml"'
        rc, log, guid, ign = self.full_run(seed_cmd=over)
        self.assertNotEqual(rc, 0)
        self.assertIn("larger than", log)
        self.assertIsNone(ign)
        rc, log, guid, ign = self.full_run(seed_cmd=': > "$4/seed.yaml"')
        self.assertNotEqual(rc, 0)
        self.assertIn("empty or larger", log)
        rc, log, guid, ign = self.full_run(seed_cmd='mkdir "$4/seed.yaml"')
        self.assertNotEqual(rc, 0)
        self.assertIsNone(ign)
        rc, log, guid, ign = self.full_run()   # normal valid seed: byte-identical copy accepted
        self.assertEqual(rc, 0, log)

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
        self.assertEqual(len([l for l in pre if "sha256sum --check" in l]), 1)
        self.assertEqual(len([l for l in pre if "mountpoint -q /var/lib/hoss" in l]), 1)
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
        The digest check alone still passes a genuine binary beside an attacker manifest; the protection against that
        is the OS-disk binding in StateMountTopology (an attacker disk is never mounted). This documents the digest-only limit. If state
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


class StateMountTopology(StateBinding):
    """Run the GENERATED installed-node mount helper against fake block topology (lsblk/findmnt/mount)."""
    GUID = "11111111-2222-3333-4444-555555555555"

    def run_helper(self, table, root="/dev/vda9", guid=None, readlink=None, target_state="parent", root_mm="auto"):
        """table: rows (name type pkname partuuid partlabel; '-' = empty) or callable(installed_guid) -> rows.
        guid: expected-GUID argument override (default: the GUID the installer generated)."""
        rc, log, g, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        if callable(table):
            table = table(g)
        script = self.mount_script(ign)
        d = os.path.join(self.t, "topo%d" % len(os.listdir(self.t)))
        os.makedirs(d)
        # Never touch the host /var: point the helper's mountpoint at a private directory.
        target = os.path.join(d, "target", "var", "lib", "hoss")
        if target_state == "file":
            os.makedirs(os.path.dirname(target)); open(target, "w").write("x")
        elif target_state == "ro":
            os.makedirs(os.path.dirname(target)); os.chmod(os.path.dirname(target), 0o500)
        else:
            os.makedirs(os.path.dirname(os.path.dirname(target)))
            os.makedirs(os.path.dirname(target)) if target_state == "parent" else None
        txt = open(script).read().replace("/var/lib/hoss", target)
        open(script, "w").write(txt)
        tab, mlog = os.path.join(d, "table"), os.path.join(d, "mounts")
        open(tab, "w").write("\n".join(" ".join(tuple(r) + (self.majmin(r[0]),)) for r in table) + "\n")
        if root_mm == "auto":   # the mounted root's kernel identity: the genuine device named by `root`
            root_mm = self.majmin(os.path.basename(root)) if root and root.startswith("/dev/") and "/disk/" not in root else self.majmin("vda9")
        mmcmd = f'echo "{root_mm}"\n' if root_mm is not None else "exit 1\n"
        fake(os.path.join(d, "findmnt"), 'case "$*" in *MAJ:MIN*) ' + mmcmd.replace("\n", "") + ';; *) ' + (f'echo "{root}"' if root is not None else "exit 1") + ';; esac\n')
        fake(os.path.join(d, "readlink"), f'echo "{readlink}"\n' if readlink else "exit 1\n")
        fake(os.path.join(d, "mountpoint"), "exit 1\n")
        fake(os.path.join(d, "mount"), f'for last; do :; done; [ -d "$last" ] || {{ echo "mount: $last: mount point does not exist" >&2; exit 32; }}\necho "$@" >> {mlog}\n')
        fake(os.path.join(d, "lsblk"),
             'col=""; last=""; while [ $# -gt 0 ]; do case "$1" in -dno) shift; col=$1;; *) last=$1;; esac; shift; done\n'
             'dev=${last#/dev/}\n'
             f'awk -v d="$dev" -v c="$col" \'BEGIN{{m["TYPE"]=2;m["PKNAME"]=3;m["PARTUUID"]=4;m["PARTLABEL"]=5;m["MAJ:MIN"]=6}} $1==d{{ if($m[c]!="-") print $m[c]; found=1}} END{{exit !found}}\' {tab}\n')
        env = {"PATH": d + ":" + os.environ["PATH"]}
        r = subprocess.run(["bash", script, guid or g], env=env, capture_output=True, text=True, timeout=30)
        mounts = open(mlog).read() if os.path.exists(mlog) else ""
        if target_state == "ro":
            os.chmod(os.path.dirname(target), 0o700)
        self.last_target = target
        return r.returncode, r.stderr, mounts.replace(target, "/var/lib/hoss"), g

    @staticmethod
    def majmin(name):
        import re
        m = re.fullmatch(r"vd([a-z])(\d*)", name)
        if m:
            return "253:%d" % ((ord(m.group(1)) - 97) * 16 + int(m.group(2) or 0))
        return "259:%d" % (sum(map(ord, name)) % 4000)

    def good(self, g):
        return [("vda", "disk", "-", "-", "-"), ("vda9", "part", "vda", "aaaa", "ROOT"), ("vda10", "part", "vda", g, "HOSS-STATE")]

    def evil(self, g):
        return [("vdb", "disk", "-", "-", "-"), ("vdb1", "part", "vdb", g, "HOSS-STATE")]

    def test_correct_topology_mounts_only_the_os_disk_state_partition(self):
        rc, err, mounts, _ = self.run_helper(self.good)
        self.assertEqual(rc, 0, err)
        self.assertEqual(mounts.strip(), "-t ext4 -o noatime /dev/vda10 /var/lib/hoss")

    def test_fresh_absent_mountpoint_is_created_before_mount(self):
        rc, err, mounts, _ = self.run_helper(self.good, target_state="absent")
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.isdir(self.last_target))
        self.assertIn("/dev/vda10 /var/lib/hoss", mounts)

    def test_mountpoint_creation_failure_fails_closed(self):
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        for st in ("file", "ro"):
            rc, err, mounts, _ = self.run_helper(self.good, target_state=st)
            self.assertNotEqual(rc, 0, st)
            self.assertEqual(mounts, "", st)

    def test_ignition_declares_mountpoint_directory(self):
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        self.assertIn("/var/lib/hoss", [d["path"] for d in ign["storage"]["directories"]])

    def test_attacker_disk_with_same_partuuid_is_never_mounted(self):
        """Genuine OS disk vda; attacker disk vdb carries the SAME PARTUUID (authentic k3s + evil manifest)."""
        rc, err, mounts, _ = self.run_helper(lambda g: self.good(g) + self.evil(g))
        self.assertEqual(rc, 0, err)
        self.assertNotIn("vdb", mounts)
        self.assertIn("/dev/vda10", mounts)
        # genuine state partition gone: refuse, never fall back to the attacker disk
        rc, err, mounts, _ = self.run_helper(lambda g: [r for r in self.good(g) if r[0] != "vda10"] + self.evil(g))
        self.assertNotEqual(rc, 0)
        self.assertEqual(mounts, "")
        self.assertIn("no state partition on the OS disk", err)
        # genuine state partition has a different GUID: refuse
        def wrong(g):
            return [r for r in self.good(g) if r[0] != "vda10"] + [("vda10", "part", "vda", "99999999-0000-0000-0000-000000000000", "X")] + self.evil(g)
        rc, err, mounts, _ = self.run_helper(wrong)
        self.assertNotEqual(rc, 0)
        self.assertEqual(mounts, "")
        self.assertIn("GUID mismatch", err)

    def test_attacker_disk_as_root_candidate_is_not_followed(self):
        """Root resolves to the genuine disk even if the attacker disk is listed first."""
        rc, err, mounts, _ = self.run_helper(lambda g: self.evil(g) + self.good(g))
        self.assertEqual(rc, 0, err)
        self.assertNotIn("vdb", mounts)

    def test_malformed_or_ambiguous_topology_fails_closed(self):
        cases = {
            "root via device-mapper": dict(table=self.good, root="/dev/dm-0"),
            "root is overlay/odd": dict(table=self.good, root="overlay"),
            "no root source": dict(table=self.good, root=None),
            "root not a partition": dict(table=lambda g: [("vda9", "disk", "vda", "a", "ROOT")] + self.good(g)[2:]),
            "root not ROOT label": dict(table=lambda g: [self.good(g)[0], ("vda9", "part", "vda", "a", "OTHER"), self.good(g)[2]]),
            "root has no parent": dict(table=lambda g: [self.good(g)[0], ("vda9", "part", "-", "a", "ROOT"), self.good(g)[2]]),
            "state on other disk": dict(table=lambda g: self.good(g)[:2] + [("vda10", "part", "vdb", g, "X")]),
            "state has no guid": dict(table=lambda g: self.good(g)[:2] + [("vda10", "part", "vda", "-", "X")]),
            "bad expected guid": dict(table=self.good, guid="not-a-guid"),
            "unresolvable by-label root": dict(table=self.good, root="/dev/disk/by-label/ROOT"),
        }
        for name, kw in cases.items():
            rc, err, mounts, _ = self.run_helper(**kw)
            self.assertNotEqual(rc, 0, name)
            self.assertEqual(mounts, "", name)
            self.assertIn("REFUSED", err, name)

    def test_by_label_root_resolved_then_mounts_correct_disk(self):
        rc, err, mounts, _ = self.run_helper(self.good, root="/dev/disk/by-label/ROOT", readlink="/dev/vda9")
        self.assertEqual(rc, 0, err)
        self.assertIn("/dev/vda10", mounts)

    def test_redirected_label_alias_is_refused(self):
        """Lead repro: by-label/ROOT alias redirected to vdb9 while the mounted root is vda9 (253:9)."""
        def tbl(g):
            return self.good(g) + [("vdb", "disk", "-", "-", "-"), ("vdb9", "part", "vdb", "bbbb", "ROOT"), ("vdb10", "part", "vdb", g, "X")]
        rc, err, mounts, _ = self.run_helper(tbl, root="/dev/disk/by-label/ROOT", readlink="/dev/vdb9", root_mm="253:9")
        self.assertNotEqual(rc, 0)
        self.assertEqual(mounts, "")
        self.assertIn("does not match the mounted root", err)

    def test_missing_or_malformed_root_identity_fails_closed(self):
        for mm in (None, "", "253", "253:9\n253:10", "a:b", "253:9:1"):
            rc, err, mounts, _ = self.run_helper(self.good, root_mm=mm)
            self.assertNotEqual(rc, 0, repr(mm))
            self.assertEqual(mounts, "", repr(mm))
            self.assertIn("REFUSED", err, repr(mm))
        rc, err, mounts, _ = self.run_helper(self.good, root_mm="253:77")   # identity of some other device
        self.assertNotEqual(rc, 0)
        self.assertEqual(mounts, "")

    def test_nvme_style_disk_uses_p10(self):
        t = lambda g: [("nvme0n1", "disk", "-", "-", "-"), ("nvme0n1p9", "part", "nvme0n1", "a", "ROOT"), ("nvme0n1p10", "part", "nvme0n1", g, "X")]
        rc, err, mounts, _ = self.run_helper(t, root="/dev/nvme0n1p9")
        self.assertEqual(rc, 0, err)
        self.assertIn("/dev/nvme0n1p10", mounts)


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
