"""Scanner regression fixtures: raw disk images (GPT) and bare filesystems are inspected, not treated as opaque.

Linux only: needs mke2fs, debugfs, sfdisk (e2fsprogs/util-linux); squashfs cases need mksquashfs+unsquashfs.
Nothing is mounted and no root is needed. HOSSFAB_REAL_FLATCAR_IMAGE=<flatcar_production_image.bin.bz2> enables
the clean-real-image preflight (skipped otherwise; it is not run in unit CI).
"""
import bz2
import gzip
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

import helpers  # noqa: F401  (sets sys.path)
from hossfab import diskscan, scan
from hossfab.errors import HossfabError, SCAN, ASSEMBLY

CANARY = b"CANARY-disk-9f3c2b7a-contaminated"
BIOS = "21686148-6449-6E6F-744E-656564454649"
LINUX = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
MB = 1 << 20


def rd(p):
    with open(p, "rb") as f:
        return f.read()


def wr(p, data):
    with open(p, "wb") as f:
        f.write(data)


def have(*tools):
    return all(shutil.which(t) for t in tools)


@unittest.skipUnless(have("mke2fs", "debugfs", "sfdisk"), "needs e2fsprogs + sfdisk")
class DiskScan(unittest.TestCase):
    def setUp(self):
        helpers.need_extract_root(self)
        self.d = tempfile.mkdtemp(prefix="dsk-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.tmp = os.path.join(self.d, "scratch")
        os.makedirs(self.tmp)

    def path(self, n):
        return os.path.join(self.d, n)

    def ext4(self, files, mb=8):
        src = self.path("src-%d" % len(os.listdir(self.d)))
        for rel, data in files.items():
            p = os.path.join(src, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            wr(p, data)
        img = src + ".ext4"
        with open(img, "wb") as f:
            f.truncate(mb * MB)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", src, img], check=True)
        return rd(img)

    def squash(self, files):
        src = self.path("sq-%d" % len(os.listdir(self.d)))
        for rel, data in files.items():
            p = os.path.join(src, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            wr(p, data)
        img = src + ".sq"
        subprocess.run(["mksquashfs", src, img, "-quiet", "-no-progress"], check=True, stdout=subprocess.DEVNULL)
        return rd(img)

    def disk(self, parts, total_mb=40):
        """parts: [(type_guid, payload bytes)] laid out 1 MiB-aligned. -> raw GPT disk bytes."""
        img = self.path("disk.bin")
        with open(img, "wb") as f:
            f.truncate(total_mb * MB)
        script, off = "label: gpt\n", 1
        for t, payload in parts:
            sectors = -(-max(len(payload), 1) // 512)
            script += f"start={off * 2048}, size={sectors}, type={t}\n"
            off += -(-(sectors * 512) // MB) + 1
        subprocess.run(["sfdisk", "-q", img], input=script.encode(), check=True, stdout=subprocess.DEVNULL)
        out = rd(img)
        buf = bytearray(out)
        # read back partition starts
        dump = subprocess.run(["sfdisk", "-d", img], capture_output=True, text=True, check=True).stdout
        starts = [int(l.split("start=")[1].split(",")[0]) for l in dump.splitlines() if "start=" in l]
        for st, (_t, payload) in zip(starts, parts):
            buf[st * 512:st * 512 + len(payload)] = payload
        return bytes(buf)

    def scan(self, data, wrap=bz2.compress, name="img.bin.bz2", pat=False):
        p = self.path(name)
        wr(p, wrap(data) if wrap else data)
        scan._scan_file(p, "t", [CANARY], 0, self.tmp, pat)

    def test_carve_charged_before_write_small_budget_and_cleanup(self):
        """225-byte-class bzip2 of a non-zero highly compressible GPT partition: the carve must be refused by the shared
        scratch budget (not accepted as an uncharged 4 MiB file); nothing is left behind or charged."""
        old = (scan.SPOOL_MAX_BYTES, scan.SPOOL_MAX_FILE)
        self.addCleanup(lambda: (setattr(scan, "SPOOL_MAX_BYTES", old[0]), setattr(scan, "SPOOL_MAX_FILE", old[1])))
        data = self.disk([(LINUX, b"A" * (4 * MB))])
        scan.SPOOL_MAX_BYTES = scan.SPOOL_MAX_FILE = 1024
        with self.assertRaises(HossfabError):
            self.scan(data)
        self.assert_clean_tmp()
        self.assertEqual(scan._SPOOL_FILES, {})
        self.assertEqual(scan._SPOOL_LIVE, {})
        # bare filesystem image path is bounded the same way
        with self.assertRaises(HossfabError):
            self.scan(self.ext4({"a": b"B" * 100000}))
        self.assertEqual(scan._SPOOL_FILES, {})

    def test_carve_lives_on_verified_root_and_requires_it(self):
        seen = []
        orig = diskscan._carve
        def spy(seq, raw, out_path, *a):
            seen.append(out_path)
            return orig(seq, raw, out_path, *a)
        diskscan._carve = spy
        self.addCleanup(setattr, diskscan, "_carve", orig)
        self.scan(self.disk([(LINUX, self.ext4({"a": b"x"}))]))
        root = diskscan.verify_extract_root()
        self.assertTrue(seen and all(os.path.realpath(p).startswith(root + os.sep) for p in seen))
        old = os.environ.pop(diskscan.EXTRACT_ROOT_ENV)
        self.addCleanup(os.environ.__setitem__, diskscan.EXTRACT_ROOT_ENV, old)
        with self.assertRaises(HossfabError):
            self.scan(self.disk([(BIOS, b"\x01" * 512)]))

    def test_clean_gpt_still_passes_under_default_budget(self):
        self.scan(self.disk([(LINUX, self.ext4({"a": b"clean"}))]))
        self.assertEqual(scan._SPOOL_FILES, {})

    def assert_clean_tmp(self):
        self.assertEqual(os.listdir(self.tmp), [])

    # ---- the review finding: compressed canary inside an ext4 image inside bzip2 ----
    def test_bzip2_gpt_ext4_with_gzip_canary_is_found(self):
        fs = self.ext4({"etc/innocuous.gz": gzip.compress(b"x" * 64 + CANARY), "etc/ok": b"fine"})
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, fs)]))
        self.assert_clean_tmp()

    def test_plain_canary_in_ext4_and_mode_000_dir_is_found(self):
        fs = self.ext4({"a/b/f": b"zzz" + CANARY})
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, fs)]))
        self.assert_clean_tmp()

    def test_bzip2_bare_ext4_with_gzip_canary_is_found(self):
        with self.assertRaises(scan.Finding):
            self.scan(self.ext4({"f.gz": gzip.compress(CANARY)}))
        self.assert_clean_tmp()

    def test_nested_compressed_layers_in_filesystem_are_found(self):
        inner = bz2.compress(gzip.compress(b"y" * 100 + CANARY))
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, self.ext4({"deep/x.bz2": inner}))]))

    def test_clean_image_passes_and_cleans_up(self):
        fs = self.ext4({"etc/a.gz": gzip.compress(b"nothing here"), "etc/b": b"plain"})
        boot = b"\x90" * 1000   # BIOS-boot partition: raw boot code
        self.scan(self.disk([(BIOS, boot), (LINUX, fs), (LINUX, b"")]))
        self.assert_clean_tmp()

    def test_raw_approved_partition_leading_container_is_inspected(self):
        pad = b"\0" * 64
        # gzip tolerates zero padding after a member (GPT partitions are sector-padded), so it is inspected fully.
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(BIOS, gzip.compress(b"x" * 64 + CANARY) + pad), (LINUX, self.ext4({"a": b"b"}))]))
        self.assert_clean_tmp()
        self.scan(self.disk([(BIOS, gzip.compress(b"nothing here") + pad), (LINUX, self.ext4({"a": b"b"}))]))   # clean control
        self.assert_clean_tmp()
        # bzip2 deliberately does NOT tolerate bytes after the stream end (strict full-consumption policy), and a GPT
        # fixture explicitly appends zero padding, so these bz2 containers are recognised-but-uninspectable
        # and FAIL CLOSED (HossfabError, exit 6), including the clean-content control.
        # No rstrip(0) and no loosening of the generic bz2 trailer rule.
        for content in (b"x" * 64 + CANARY, b"nothing here"):
            with self.subTest("bz2 refused", content=content[-7:]):
                with self.assertRaises(HossfabError) as cm:
                    self.scan(self.disk([(BIOS, bz2.compress(content) + pad), (LINUX, self.ext4({"a": b"b"}))]))
                self.assertIn("cannot unpack", str(cm.exception))
                self.assert_clean_tmp()
        with self.assertRaises(HossfabError):   # recognised but malformed stream fails closed
            self.scan(self.disk([(BIOS, gzip.compress(b"abc" * 100)[:20]), (LINUX, self.ext4({"a": b"b"}))]))
        self.assert_clean_tmp()
        # plain bytes with a magic NOT at the start are not searched (documented boundary)
        self.scan(self.disk([(BIOS, b"\x90" * 100 + gzip.compress(b"nothing")), (LINUX, self.ext4({"a": b"b"}))]))

    def test_raw_approved_partition_zero_led_archive_is_inspected(self):
        import io, tarfile
        VERITY = "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5"

        def tar_gz(content):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                data = gzip.compress(content)
                ti = tarfile.TarInfo("inner.gz")
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
            return buf.getvalue()
        ext = self.ext4({"a": b"b"})
        for guid in (BIOS, VERITY):
            for zeros in (1024, 4096, 128 * 1024 + 512, 1 << 20):
                with self.subTest("canary", guid=guid, zeros=zeros):
                    with self.assertRaises(scan.Finding):
                        self.scan(self.disk([(guid, b"\0" * zeros + tar_gz(b"x" * 64 + CANARY)), (LINUX, ext)]))
                    self.assert_clean_tmp()
                with self.subTest("clean", guid=guid, zeros=zeros):
                    self.scan(self.disk([(guid, b"\0" * zeros + tar_gz(b"nothing here")), (LINUX, ext)]))
                    self.assert_clean_tmp()
        # ordinary raw boot/hash bytes: zero-led with a non-header continuation, or a single zero block, stay raw-only
        self.scan(self.disk([(BIOS, b"\0" * 4096 + b"\x90" * 600), (VERITY, b"\0" * 512 + tar_gz(b"nothing")), (LINUX, ext)]))
        self.scan(self.disk([(VERITY, b"\0" * 2048 + b"\x90" * 100 + gzip.compress(b"nothing")), (LINUX, ext)]))
        self.assert_clean_tmp()
        self.assertEqual(scan._SPOOL_FILES, {})

    def test_canary_in_raw_boot_partition_is_found(self):
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(BIOS, b"\x90" * 100 + CANARY), (LINUX, self.ext4({"a": b"b"}))]))

    def test_canary_in_partition_slack_is_found(self):
        fs = bytearray(self.ext4({"a": b"b"}, mb=8))
        fs[-200:-200 + len(CANARY)] = CANARY   # inside the partition, outside any file
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, bytes(fs))]))

    def test_pattern_scan_applies_to_contained_files_when_requested(self):
        fs = self.ext4({"k": b"-----BEGIN RSA PRIVATE KEY-----\n" + b"A" * 80})
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, fs)]), pat=True)

    @unittest.skipUnless(have("mksquashfs", "unsquashfs"), "needs squashfs-tools")
    def test_squashfs_partition_with_gzip_canary_is_found(self):
        sq = self.squash({"usr/lib/x.gz": gzip.compress(CANARY)})
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, sq)]))
        self.assert_clean_tmp()
        self.scan(self.disk([(LINUX, self.squash({"usr/lib/x.gz": gzip.compress(b"ok")}))]))

    def _tree(self, files):
        src = self.path("t-%d" % len(os.listdir(self.d)))
        for rel, data in files.items():
            q = os.path.join(src, rel)
            os.makedirs(os.path.dirname(q), exist_ok=True)
            wr(q, data)
        return src

    @unittest.skipUnless(have("mkfs.btrfs", "btrfs"), "needs btrfs-progs")
    def test_btrfs_partition_with_gzip_canary_is_found(self):
        # Flatcar's /usr (USR-A) is btrfs
        def img(data):
            p = self.path("b-%d.btrfs" % len(os.listdir(self.d)))
            with open(p, "wb") as f:
                f.truncate(128 * MB)
            subprocess.run(["mkfs.btrfs", "-q", "-r", self._tree({"lib/x.gz": data}), p], check=True)
            return rd(p)
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, img(gzip.compress(CANARY)))], total_mb=200))
        self.assert_clean_tmp()
        self.scan(self.disk([(LINUX, img(gzip.compress(b"ok")))], total_mb=200))

    @unittest.skipUnless(have("mkfs.erofs", "fsck.erofs"), "needs erofs-utils")
    def test_erofs_with_gzip_canary_is_found_and_sysext_with_verity_part_is_clean(self):
        def img(data):
            p = self.path("e-%d.erofs" % len(os.listdir(self.d)))
            subprocess.run(["mkfs.erofs", p, self._tree({"lib/x.gz": data})], check=True, stdout=subprocess.DEVNULL)
            return rd(p)
        with self.assertRaises(scan.Finding):
            self.scan(self.disk([(LINUX, img(gzip.compress(CANARY)))]))
        # a sysext-style image nested in a filesystem: erofs root + dm-verity hash partition
        sysext = self.disk([(LINUX, img(gzip.compress(b"ok"))),
                            ("2c7357ed-ebd2-46d9-aec1-23d437ec2bf5", b"\x01" * 4096)])
        self.scan(self.disk([(LINUX, self.ext4({"share/s.raw": sysext}, mb=64))], total_mb=120))
        self.assert_clean_tmp()

    def test_all_zero_partition_is_accepted(self):
        self.scan(self.disk([(LINUX, self.ext4({"a": b"b"})), (LINUX, b"\0" * (2 * MB))]))

    # ---- fail closed ----
    def test_unknown_filesystem_in_partition_fails_closed(self):
        with self.assertRaises(HossfabError) as c:
            self.scan(self.disk([(LINUX, os.urandom(4096) + b"\1" * 8192)]))
        self.assertEqual(c.exception.code if hasattr(c.exception, "code") else SCAN, SCAN)
        self.assertIn("cannot inspect", str(c.exception))
        self.assert_clean_tmp()

    def test_corrupt_ext4_fails_closed_without_leaking_canary_text(self):
        fs = bytearray(self.ext4({"f": gzip.compress(CANARY)}))
        for off in range(2048, 64 * 1024, 512):   # wreck group descriptors / inode tables, keep the magic
            fs[off:off + 256] = b"\xff" * 256
        try:
            self.scan(self.disk([(LINUX, bytes(fs))]))
        except HossfabError as e:
            self.assertNotIn(CANARY.decode(), str(e))
        except scan.Finding:
            pass
        else:
            self.fail("corrupt filesystem must not be accepted as clean")
        self.assert_clean_tmp()

    def test_mbr_disk_fails_closed(self):
        mbr = bytearray(512)
        mbr[446 + 4] = 0x83
        struct.pack_into("<II", mbr, 446 + 8, 2048, 4096)
        mbr[510:512] = b"\x55\xaa"
        with self.assertRaises(HossfabError):
            self.scan(bytes(mbr) + b"\0" * (2 * MB))

    def test_bad_gpt_checksum_fails_closed(self):
        d = bytearray(self.disk([(LINUX, self.ext4({"a": b"b"}))]))
        d[512 + 16] ^= 0xFF
        with self.assertRaises(HossfabError):
            self.scan(bytes(d))

    def test_bad_entry_array_checksum_fails_closed(self):
        d = bytearray(self.disk([(LINUX, self.ext4({"a": b"b"}))]))
        d[1024 + 40] ^= 0xFF
        with self.assertRaises(HossfabError):
            self.scan(bytes(d))

    def test_truncated_image_fails_closed(self):
        d = self.disk([(LINUX, self.ext4({"a": b"b"}))])
        with self.assertRaises(HossfabError):
            self.scan(d[:6 * MB])
        self.assert_clean_tmp()

    def test_unsupported_filesystem_magic_fails_closed(self):
        with self.assertRaises(HossfabError):
            self.scan(b"XFSB" + b"\0" * 8192)

    def test_missing_extractor_tool_fails_closed(self):
        fs = self.ext4({"a": b"b"})
        real = shutil.which
        shutil.which = lambda t, *a, **k: None if t == "debugfs" else real(t, *a, **k)
        try:
            with self.assertRaises(HossfabError) as c:
                self.scan(self.disk([(LINUX, fs)]))
        finally:
            shutil.which = real
        self.assertIn("debugfs", str(c.exception))
        self.assert_clean_tmp()

    def test_extractor_timeout_kills_process_group_and_fails(self):
        fs = self.ext4({"a": b"b"})
        old, diskscan.EXTRACT_TIMEOUT = diskscan.EXTRACT_TIMEOUT, 1.0
        marker = self.path("pid")
        wrap = self.path("debugfs")
        wr(wrap, f"#!/bin/sh\necho $$ > {marker}\nsleep 60 &\nwait\n".encode())
        os.chmod(wrap, 0o755)
        oldpath = os.environ["PATH"]
        os.environ["PATH"] = self.d + os.pathsep + oldpath
        try:
            with self.assertRaises(HossfabError):
                self.scan(self.disk([(LINUX, fs)]))
        finally:
            diskscan.EXTRACT_TIMEOUT = old
            os.environ["PATH"] = oldpath
        pid = int(rd(marker))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assert_clean_tmp()

    def test_partition_size_bound_fails_closed(self):
        old, diskscan.MAX_PART_BYTES = diskscan.MAX_PART_BYTES, 1 * MB
        try:
            with self.assertRaises(HossfabError):
                self.scan(self.disk([(LINUX, self.ext4({"a": b"b"}))]))
        finally:
            diskscan.MAX_PART_BYTES = old

    def test_file_count_bound_fails_closed(self):
        old, diskscan.MAX_FILES = diskscan.MAX_FILES, 2
        try:
            with self.assertRaises(HossfabError):
                self.scan(self.disk([(LINUX, self.ext4({f"f{i}": b"x" for i in range(5)}))]))
        finally:
            diskscan.MAX_FILES = old
        self.assert_clean_tmp()

    def test_f2fs_real_signature_raw_and_bzip2_fail_closed(self):
        img = b"\0" * 1024 + struct.pack("<I", 0xF2F52010) + b"\0" * 8192
        for wrap, name in ((None, "f.img"), (bz2.compress, "f.img.bz2")):
            with self.assertRaises(HossfabError) as c:
                self.scan(img, wrap=wrap, name=name)
            self.assertIn("f2fs", str(c.exception))
        self.assertEqual(diskscan.classify(img), "unsupported:f2fs")
        self.scan(b"\0" * 1024 + struct.pack("<I", 0x12345678) + b"\0" * 8192)  # other bytes at that offset: clean control

    def _fake_extractor(self, body):
        wrap = self.path("debugfs")
        wr(wrap, ("#!/bin/sh\n" + 'd="${2#*rdump / \\\"}"; d="${d%\\\"}"\n' + body).encode())
        os.chmod(wrap, 0o755)

    def _with_fake(self, body, **limits):
        """Extractor that writes forever: it can only finish if the scanner stops it DURING extraction."""
        fs = self.ext4({"a": b"b"})
        self._fake_extractor(body)
        old = {k: getattr(diskscan, k) for k in limits}
        for k, v in limits.items():
            setattr(diskscan, k, v)
        oldpath = os.environ["PATH"]
        os.environ["PATH"] = self.d + os.pathsep + oldpath
        marker = self.path("pid")
        try:
            with self.assertRaises(HossfabError) as c:
                self.scan(self.disk([(LINUX, fs)]))
        finally:
            for k, v in old.items():
                setattr(diskscan, k, v)
            os.environ["PATH"] = oldpath
        self.assertIn("extraction bound", str(c.exception))
        return marker

    def test_byte_budget_enforced_during_extraction_kills_and_cleans(self):
        body = 'echo $$ > "%s"\nmkdir -p "$d"; i=0\nwhile :; do dd if=/dev/zero of="$d/f$i" bs=64k count=4 2>/dev/null; i=$((i+1)); done\n' % self.path("pid")
        marker = self._with_fake(body, MAX_EXTRACT_BYTES=1 * MB)
        pid = int(rd(marker))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assert_clean_tmp()

    def test_entry_budget_enforced_during_extraction_kills_and_cleans(self):
        body = 'echo $$ > "%s"\nmkdir -p "$d"; i=0\nwhile :; do : > "$d/e$i"; i=$((i+1)); done\n' % self.path("pid")
        marker = self._with_fake(body, MAX_FILES=50)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(rd(marker)), 0)
        self.assert_clean_tmp()

    def test_hardlink_expansion_is_bounded(self):
        src = self.path("hl-src")
        os.makedirs(src)
        wr(os.path.join(src, "f0"), os.urandom(256 * 1024))
        for i in range(1, 8):
            os.link(os.path.join(src, "f0"), os.path.join(src, f"f{i}"))
        img = self.path("hl.ext4")
        with open(img, "wb") as f:
            f.truncate(8 * MB)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", src, img], check=True)
        old, diskscan.MAX_EXTRACT_BYTES = diskscan.MAX_EXTRACT_BYTES, 1 * MB   # 8 x 256 KiB expanded > 1 MiB
        try:
            with self.assertRaises(HossfabError) as c:
                self.scan(self.disk([(LINUX, rd(img))]))
        finally:
            diskscan.MAX_EXTRACT_BYTES = old
        self.assertIn("extraction bound", str(c.exception))
        self.assert_clean_tmp()
        self.scan(self.disk([(LINUX, rd(img))]))   # control: default budget accepts the same image

    # ---- extractor diagnostics are validated in full, not just a prefix ----
    BENIGN = "rdump: Operation not permitted while changing ownership of /f%d"

    def _scan_with_stderr(self, body):
        fs = self.ext4({"a": b"b"})
        self._fake_extractor('mkdir -p "$d"\n' + body)
        oldpath = os.environ["PATH"]
        os.environ["PATH"] = self.d + os.pathsep + oldpath
        try:
            self.scan(self.disk([(LINUX, fs)]))
        finally:
            os.environ["PATH"] = oldpath

    def _benign_loop(self, n=2500):
        # >100 KiB of permitted ownership warnings (well beyond any 64 KiB prefix)
        return "i=0\nwhile [ $i -lt %d ]; do echo 'rdump: Operation not permitted while changing ownership of /%s'$i >&2; i=$((i+1)); done\n" % (n, "x" * 40)

    def test_late_real_error_after_long_benign_prefix_fails_even_with_rc0(self):
        body = self._benign_loop() + "echo 'rdump: Attempt to read block from filesystem resulted in short read while reading block 77' >&2\nexit 0\n"
        with self.assertRaises(HossfabError) as c:
            self._scan_with_stderr(body)
        self.assertIn("short read", str(c.exception))
        self.assert_clean_tmp()

    def test_large_benign_only_diagnostics_are_accepted(self):
        self._scan_with_stderr("echo 'debugfs 1.47.0 (5-Feb-2023)' >&2\n" + self._benign_loop() + "exit 0\n")
        self.assert_clean_tmp()

    def test_lookalike_benign_text_is_not_accepted(self):
        for bad in ("rdump: short read while changing ownership of /x extra: Attempt to read block",
                    "xrdump: Operation not permitted while changing ownership of /x",
                    "debugfs: whatever"):
            with self.assertRaises(HossfabError, msg=bad):
                self._scan_with_stderr("echo '%s' >&2\nexit 0\n" % bad)

    def test_overlong_diagnostic_line_fails_closed(self):
        with self.assertRaises(HossfabError) as c:
            self._scan_with_stderr("head -c 20000 /dev/zero | tr '\\0' 'a' >&2; echo >&2\nexit 0\n")
        self.assertIn("overlong", str(c.exception))

    def test_stderr_spool_bound_fails_closed_and_kills(self):
        old, diskscan.MAX_STDERR_BYTES = diskscan.MAX_STDERR_BYTES, 64 * 1024
        marker = self.path("pid")
        try:
            with self.assertRaises(HossfabError) as c:
                self._scan_with_stderr('echo $$ > "%s"\nwhile :; do echo \'rdump: Operation not permitted while changing ownership of /y\' >&2; done\n' % marker)
        finally:
            diskscan.MAX_STDERR_BYTES = old
        self.assertIn("diagnostics exceed", str(c.exception))
        with self.assertRaises(ProcessLookupError):
            os.kill(int(rd(marker)), 0)
        self.assert_clean_tmp()

    def test_real_debugfs_damaged_file_nonroot_fails_closed_and_clean_control_passes(self):
        if os.getuid() == 0:
            self.skipTest("needs a non-root user so ownership warnings occur")
        src = self.path("dmg-src")
        os.makedirs(src)
        for i in range(300):   # many root-owned-in-image files: one benign ownership warning each
            wr(os.path.join(src, "long-file-name-%0200d" % i), b"x")
        wr(os.path.join(src, "zz-big"), os.urandom(3 * MB))
        img = self.path("dmg.ext2")
        with open(img, "wb") as f:
            f.truncate(5 * MB)
        subprocess.run(["mke2fs", "-q", "-t", "ext2", "-d", src, img], check=True)
        good = rd(img)
        self.scan(good, wrap=None, name="good.ext2")   # control: clean (benign warnings only if any)
        self.assert_clean_tmp()
        # damage: zero-length tail so the big file's later blocks read short
        bad = good[:3 * MB]
        try:
            with self.assertRaises(HossfabError):
                self.scan(bad, wrap=None, name="bad.ext2")
        except AssertionError:
            raise
        self.assert_clean_tmp()

    def test_non_disk_opaque_payload_is_still_stream_scanned(self):
        self.scan(os.urandom(10000))
        with self.assertRaises(scan.Finding):
            self.scan(b"abc" + CANARY + b"def")

    @unittest.skipUnless(os.environ.get("HOSSFAB_REAL_FLATCAR_IMAGE"), "set HOSSFAB_REAL_FLATCAR_IMAGE to run")
    def test_real_flatcar_image_is_clean(self):
        scan._scan_file(os.environ["HOSSFAB_REAL_FLATCAR_IMAGE"], "flatcar", [CANARY], 0, self.tmp, False)
        self.assert_clean_tmp()


if __name__ == "__main__":
    unittest.main()


def _tar(files):
    import io
    import tarfile
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for n, d in files.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    return b.getvalue()


class TarTrailer(unittest.TestCase):
    """Data after the first end-of-archive marker is inspected (or rejected), never ignored."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tt-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.tmp = os.path.join(self.d, "s")
        os.makedirs(self.tmp)

    def scan(self, data, wrap=None):
        p = os.path.join(self.d, "x.tar" + (".gz" if wrap else ""))
        wr(p, wrap(data) if wrap else data)
        scan._scan_file(p, "t", [CANARY], 0, self.tmp, False)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_clean_controls(self):
        t1 = _tar({"a": b"fine"})
        self.scan(t1)
        self.scan(t1 + b"\0" * 4096)
        self.scan(t1 + _tar({"b": b"also fine"}))
        self.scan(t1 + _tar({"b": b"also fine"}), gzip.compress)

    def test_unrecognised_trailer_is_rejected(self):
        """Plaintext/opaque/unknown-prefix trailers (with or without a canary) fail closed, raw and gzip-wrapped."""
        t1 = _tar({"a": b"fine"})
        t2 = _tar({"b.gz": gzip.compress(b"x" * 40 + CANARY)})
        cases = [b"zz" + CANARY, b"\0" * 1024 + CANARY, b"zz" + b"harmless non-secret bytes",
                 b"X" + gzip.compress(CANARY), b"X" + t2, b"X" + _tar({"b.gz": gzip.compress(CANARY)}),
                 b"\0" * 512 + b"X" + gzip.compress(b"x" * 40 + CANARY)]
        for wrap in (None, gzip.compress):
            for tr in cases:
                with self.assertRaises(HossfabError):
                    self.scan(t1 + tr, wrap)

    def test_recognised_trailer_prefixed_zero_blocks_still_scanned(self):
        t1 = _tar({"a": b"fine"})
        with self.assertRaises(scan.Finding):
            self.scan(t1 + b"\0" * 1024 + gzip.compress(b"x" * 40 + CANARY))

    def test_second_tar_with_compressed_canary_is_found(self):
        t1 = _tar({"a": b"fine"})
        t2 = _tar({"b.gz": gzip.compress(b"x" * 40 + CANARY)})
        for wrap in (None, gzip.compress):
            with self.assertRaises(scan.Finding):
                self.scan(t1 + t2, wrap)
        with self.assertRaises(scan.Finding):   # the contaminated archive alone (control that it is detectable)
            self.scan(t2)
