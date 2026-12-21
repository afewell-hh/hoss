"""Compressed-stream trailers, newc cpio inspection, mode-000 files, debugfs ownership warnings (#82 scanner)."""
import bz2, gzip, io, lzma, os, shutil, stat, subprocess, tempfile, unittest

import helpers  # noqa: F401
from hossfab import diskscan, scan
from hossfab.errors import HossfabError

C = b"CANARY-fmt-4d2e9a-contaminated"


def newc(entries, pad=0):
    out = b""
    for i, (name, data, mode) in enumerate(entries + [("TRAILER!!!", b"", 0)]):
        nm = name.encode() + b"\0"
        out += (b"070701" + b"".join(b"%08X" % v for v in (i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nm), 0))) + nm
        out += b"\0" * ((4 - len(out) % 4) % 4) + data
        out += b"\0" * ((4 - len(out) % 4) % 4)
    return out + b"\0" * pad


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def run_scan(self, data, pat=False):
        p = os.path.join(self.d, "f")
        with open(p, "wb") as f:
            f.write(data)
        scan._scan_file(p, "t", [C], 0, self.d, pat=pat)

    def clean(self, data):
        self.run_scan(data)

    def bad(self, data, exc=(Exception,)):
        with self.assertRaises(exc):
            self.run_scan(data)


class Trailers(Base):
    def test_codecs(self):
        for name, comp in (("bz2", bz2.compress), ("xz", lzma.compress), ("gz", gzip.compress)):
            with self.subTest(name):
                self.clean(comp(b"clean"))
                self.clean(comp(b"clean") + comp(b"clean2"))
                self.bad(comp(b"clean") + comp(C))
                self.bad(comp(b"clean") + C)
                self.bad(comp(b"clean") + gzip.compress(C))
                self.bad(comp(b"clean") + b"X" + comp(C))
                self.bad(comp(b"clean")[:-6])
        self.clean(lzma.compress(b"clean") + b"\0" * 8)
        self.clean(gzip.compress(b"clean") + b"\0" * 8)
        self.bad(bz2.compress(b"clean") + b"\0" * 8)

    @unittest.skipUnless(shutil.which("zstd"), "zstd")
    def test_zstd(self):
        z = lambda b: subprocess.run(["zstd", "-q", "-c"], input=b, capture_output=True).stdout
        self.clean(z(b"clean") + z(b"x"))
        self.bad(z(b"clean") + C)
        self.bad(z(b"clean") + gzip.compress(C))
        self.bad(z(b"clean") + b"\0" * 8)

    @unittest.skipUnless(shutil.which("zstd"), "zstd")
    def test_zstd_skippable_frames(self):
        import struct
        z = lambda b: subprocess.run(["zstd", "-q", "-c"], input=b, capture_output=True).stdout
        skip = lambda b, m=0x184D2A50: struct.pack("<II", m, len(b)) + b
        # valid frames, benign skippable payload: clean positive controls (leading, trailing, both)
        self.clean(z(b"clean") + skip(b"harmless"))
        self.clean(skip(b"harmless") + z(b"clean"))
        self.clean(skip(b"x", 0x184D2A5F) + z(b"clean") + skip(b"y"))
        # canary only in a skippable payload (zstd -d discards it): must be found in the encoded bytes
        self.bad(z(b"clean") + skip(C), scan.Finding)
        self.bad(skip(C) + z(b"clean"), scan.Finding)
        self.bad(z(b"clean") + skip(b"ok") + skip(C), scan.Finding)
        # decoded-content controls still work, including behind a leading skippable frame
        self.bad(z(C), scan.Finding)
        self.bad(skip(b"ok") + z(C), scan.Finding)
        # decoded archive classification behind a leading skippable frame
        self.bad(skip(b"ok") + z(gzip.compress(C)), scan.Finding)


class MalformedTar(Base):
    @staticmethod
    def _hdr(size_field):
        h = bytearray(512)
        h[0:1] = b"m"
        h[100:108] = b"0000644\0"
        h[124:136] = size_field
        h[156:157] = b"0"
        h[148:156] = b"        "
        h[148:156] = b"%06o\0 " % sum(h)
        return bytes(h)

    def test_checksum_valid_but_unparseable_tar_fails_closed(self):
        data = self._hdr(b"zzzzzzzzzzz\0") + gzip.compress(C) + b"\0" * 1024
        for wrap in (lambda b: b, gzip.compress, bz2.compress):
            with self.subTest(wrap=wrap):
                self.bad(wrap(data), HossfabError)

    def test_truncated_tar_fails_closed_and_clean_tar_passes(self):
        data = self._hdr(b"00000010000\0") + b"short"   # declares 4096 bytes, has 5
        self.bad(data, HossfabError)
        EmptyTarLead._tar(self, b"x")
        self.clean(EmptyTarLead._tar(self, b"clean"))
        self.clean(b"opaque non-archive bytes" * 50)


class EmptyTarLead(Base):
    def _tar(self, data):
        import tarfile
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t:
            ti = tarfile.TarInfo("m")
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        return b.getvalue()

    def test_empty_tar_then_archive(self):
        Z = b"\0" * 1024
        self.clean(Z)                                   # empty tar / zero padding
        self.clean(Z + self._tar(b"clean"))
        for wrap in (lambda b: b, gzip.compress, bz2.compress, lzma.compress):
            with self.subTest(wrap=wrap):
                self.bad(wrap(Z + self._tar(gzip.compress(C))), scan.Finding)
                self.bad(wrap(Z + gzip.compress(C)), scan.Finding)
                self.bad(wrap(Z * 3 + self._tar(C)), scan.Finding)
        self.clean(Z + gzip.compress(b"clean"))

    def test_zero_padding_across_classification_window(self):
        H = diskscan.HEAD
        for n in (1024, H - 512, H - 1, H, H + 512, H + 1024, 1 << 20, (1 << 20) + 512):
            n -= n % 512
            Z = b"\0" * n
            for wrap in (gzip.compress, bz2.compress, lzma.compress):
                with self.subTest(n=n, wrap=wrap):
                    self.bad(wrap(Z + self._tar(gzip.compress(C))), scan.Finding)
                    self.bad(wrap(Z + gzip.compress(C)), scan.Finding)
                    self.bad(wrap(Z + b"070701" + b"0" * 104 + b"\0" * 4), HossfabError)  # truncated cpio tail
                    self.bad(wrap(Z + gzip.compress(b"clean")[:-6]), HossfabError)         # truncated tail
                    self.clean(wrap(Z))                                                    # all-zero EOF
                    self.clean(wrap(Z + self._tar(b"clean")))
                    self.bad(wrap(Z + b"plain " + C), scan.Finding)                        # opaque tail still searched

    def test_unknown_and_truncated_after_empty_tar(self):
        Z = b"\0" * 1024
        self.bad(Z + self._tar(b"x")[:700], HossfabError)       # truncated recognised trailer
        self.bad(Z + gzip.compress(b"clean")[:-6], HossfabError)
        self.bad(Z + self._tar(b"x") + b"X" * 600, HossfabError)  # unknown trailer after the nested tar
        self.bad(Z + b"plain " + C, scan.Finding)                 # opaque bytes are still searched

    def test_disk_classification_preserved(self):
        # bare ext-like head (1024 zero bytes, then superblock magic) must NOT be treated as an empty tar
        head = bytearray(4096)
        head[1080:1082] = b"\x53\xef"
        self.assertEqual(diskscan.classify(bytes(head)), ("fs", "ext"))
        p = os.path.join(self.d, "f")
        with open(p, "wb") as f:
            f.write(bytes(head))
        self.assertFalse(scan._zero_led_archive(p))


class InheritedPolicy(Base):
    PK = b"-----BEGIN PRIVATE KEY-----\nabc\n"

    @unittest.skipUnless(shutil.which("zstd"), "zstd")
    def test_zstd_skippable_pattern_policy(self):
        import struct
        z = lambda b: subprocess.run(["zstd", "-q", "-c"], input=b, capture_output=True).stdout
        skip = lambda b: struct.pack("<II", 0x184D2A50, len(b)) + b
        data = z(b"clean") + skip(self.PK)
        with self.assertRaises(scan.Finding):      # HOSS-authored policy: patterns apply to skippable payloads
            self.run_scan(data, pat=True)
        self.run_scan(data, pat=False)            # upstream exemption: canary-only
        with self.assertRaises(scan.Finding):
            self.run_scan(z(b"clean") + skip(C), pat=False)
        self.run_scan(z(b"clean") + skip(b"harmless"), pat=True)

    @unittest.skipUnless(shutil.which("xorriso"), "xorriso")
    def test_scan_iso_oem_suffix(self):
        from hossfab import payload
        raw = payload.oem_cpio_gz(0, b'{"a":1}\n')
        nested = gzip.compress(newc([("m", gzip.compress(C), 0o100644)]))

        def iso(files):
            root = os.path.join(self.d, "root")
            shutil.rmtree(root, True)
            for rel, data in files.items():
                os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
                with open(os.path.join(root, rel), "wb") as f:
                    f.write(data)
            out = os.path.join(self.d, "t.iso")
            subprocess.run(["xorriso", "-as", "mkisofs", "-o", out, root], check=True, capture_output=True)
            return out
        scan.scan_iso(iso({"hoss/oem.cpio.gz": raw}), {}, [C])                 # generated overlay: clean
        scan.scan_iso(iso({"docs/oem.cpio.gz": raw}), {}, [C])                 # inherited, clean: recursive scan passes
        with self.assertRaises(scan.Finding):                                  # inherited nested-codec canary
            scan.scan_iso(iso({"docs/oem.cpio.gz": nested}), {}, [C])
        with self.assertRaises(scan.Finding):                                  # same suffix under /hoss subdir
            scan.scan_iso(iso({"hoss/sub/oem.cpio.gz": nested}), {}, [C])


@unittest.skipUnless(shutil.which("xorriso"), "xorriso")
class IsoPathMetadata(Base):
    def iso(self, files, dirs=(), links=()):
        root = os.path.join(self.d, "root")
        shutil.rmtree(root, True)
        os.makedirs(root)
        for dn in dirs:
            os.makedirs(os.path.join(root, dn), exist_ok=True)
        for rel, data in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "wb") as f:
                f.write(data)
        for rel, tgt in links:
            os.symlink(tgt, os.path.join(root, rel))
        out = os.path.join(self.d, "p.iso")
        subprocess.run(["xorriso", "-as", "mkisofs", "-R", "-o", out, root], check=True, capture_output=True)
        return out

    def hit(self, iso):
        with self.assertRaises(scan.Finding) as cm:
            scan.scan_iso(iso, {}, [C])
        self.assertNotIn(C.decode(), str(cm.exception))      # no disclosure of the secret-bearing name
        self.assertIn("path metadata", str(cm.exception))

    def test_file_name_canary_with_clean_body(self):
        self.hit(self.iso({"docs/" + C.decode(): b"clean body"}))

    def test_directory_name_canary_including_empty_dir(self):
        self.hit(self.iso({}, dirs=["docs/" + C.decode()]))

    def test_symlink_name_and_target_canary(self):
        self.hit(self.iso({"a": b"x"}, links=[(C.decode(), "a")]))
        self.hit(self.iso({"a": b"x"}, links=[("lnk", C.decode())]))

    def test_benign_paths_and_content_control(self):
        scan.scan_iso(self.iso({"docs/readme.txt": b"hello", "a/b/c": b"x"}, dirs=["empty"], links=[("l", "a")]), {}, [C])
        with self.assertRaises(scan.Finding):      # content negative control (compressed canary)
            scan.scan_iso(self.iso({"docs/f.gz": gzip.compress(C)}), {}, [C])

    def test_pattern_policy_applies_only_to_own_trees(self):
        # name carrying a secret-shaped pattern: enforced under /hoss, exempt (canary-only) for inherited members
        scan.scan_iso(self.iso({"docs/$6$abcdefgh$" + "A" * 86: b"x"}), {}, [C])

    def test_unreadable_directory_not_skipped_and_symlink_not_followed(self):
        root = os.path.join(self.d, "root")
        shutil.rmtree(root, True)
        os.makedirs(os.path.join(root, "a", "b"))
        with open(os.path.join(root, "a", "b", "f.gz"), "wb") as f:
            f.write(gzip.compress(C))
        out = os.path.join(self.d, "u.iso")
        subprocess.run(["xorriso", "-as", "mkisofs", "-R", "-dir-mode", "000", "-o", out, root], check=True, capture_output=True)
        with self.assertRaises(scan.Finding):      # mode-000 nested compressed canary must be found
            scan.scan_iso(out, {}, [C])
        # readable control and symlink-to-outside control stay clean
        outside = os.path.join(self.d, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "x.gz"), "wb") as f:
            f.write(gzip.compress(C))
        scan.scan_iso(self.iso({"docs/r.txt": b"ok"}, links=[("ln", outside)]), {}, [C])


class CpioNamePolicy(Base):
    H = b"$6$abcdefgh$" + b"A" * 86

    def blob(self, comp):
        d = newc([(self.H.decode(), b"", 0o100644)])
        return comp(d)

    def test_member_name_pattern_policy_inherited(self):
        for comp in (lambda b: b, gzip.compress):
            with self.subTest(comp=comp):
                self.run_scan(self.blob(comp), pat=False)       # intentional canary-only
                with self.assertRaises(scan.Finding):
                    self.run_scan(self.blob(comp), pat=True)

    def test_member_name_canary_rejected_under_both(self):
        d = newc([(C.decode(), b"", 0o100644)])
        for comp in (lambda b: b, gzip.compress):
            for pat in (False, True):
                with self.assertRaises(scan.Finding):
                    self.run_scan(comp(d), pat=pat)


def gz_meta(payload, name=None, comment=None, extra=None):
    import struct, zlib
    flg = (4 if extra is not None else 0) | (8 if name is not None else 0) | (16 if comment is not None else 0)
    h = b"\x1f\x8b\x08" + bytes([flg]) + b"\0\0\0\0\0\xff"
    if extra is not None:
        h += struct.pack("<H", len(extra)) + extra
    if name is not None:
        h += name + b"\0"
    if comment is not None:
        h += comment + b"\0"
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = co.compress(payload) + co.flush()
    return h + body + struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload))


class SplitMembers(Base):
    CODECS = (("gz", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress))

    def _tar(self, inner):
        b = io.BytesIO()
        import tarfile
        with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as t:
            ti = tarfile.TarInfo("m"); ti.size = len(inner); t.addfile(ti, io.BytesIO(inner))
        return b.getvalue()

    def test_split_tar_header(self):
        for name, comp in self.CODECS:
            for cut in (1, 100, 511, 512):
                with self.subTest(name, cut=cut):
                    t = self._tar(gzip.compress(C))
                    self.bad(comp(t[:cut]) + comp(t[cut:]))
                    ok = self._tar(gzip.compress(b"clean"))
                    self.clean(comp(ok[:cut]) + comp(ok[cut:]))

    def test_split_newc_header(self):
        for name, comp in self.CODECS:
            for cut in (1, 4, 6, 109):
                with self.subTest(name, cut=cut):
                    n = newc([("a", gzip.compress(C), 0o100644)])
                    self.bad(comp(n[:cut]) + comp(n[cut:]))
                    ok = newc([("a", gzip.compress(b"clean"), 0o100644)])
                    self.clean(comp(ok[:cut]) + comp(ok[cut:]))

    def test_short_eof_and_chunks(self):
        for name, comp in self.CODECS:
            self.clean(comp(b"x"))
            self.clean(comp(b"ab") + comp(b"cd"))
        # one-byte members, canary spread over tiny members, raw (non-archive) path
        self.bad(b"".join(gzip.compress(bytes([c])) for c in C))


class GzipMeta(Base):
    def test_fname_fcomment_extra(self):
        E = (Exception,)
        self.bad(gz_meta(b"clean", name=C), E)
        self.bad(gz_meta(b"clean", comment=C), E)
        self.bad(gz_meta(b"clean", extra=C), E)
        self.bad(gz_meta(b"clean") + gz_meta(b"clean", comment=C), E)
        self.bad(gz_meta(b"clean", name=b"a" * 70000), (HossfabError,))
        self.bad(gz_meta(b"clean", name=b"abc")[:12], (HossfabError,))
        self.bad(gz_meta(b"clean", extra=b"x" * 10)[:14], (HossfabError,))

    def test_clean_metadata(self):
        self.clean(gz_meta(b"clean", name=b"file.txt", comment=b"hello", extra=b"xx"))
        self.clean(gz_meta(b"clean", name=b"a") + gz_meta(b"more", comment=b"b"))
        self.clean(gzip.compress(b"clean"))


class Cpio(Base):
    def test_cpio(self):
        self.clean(newc([("a", b"clean", 0o100644)], pad=512))
        self.clean(gzip.compress(newc([("a", gzip.compress(b"clean"), 0o100644)])))
        self.bad(newc([("a", C, 0o100644)]))
        self.bad(newc([("a", gzip.compress(C), 0o100644)]))
        self.bad(gzip.compress(newc([("a", gzip.compress(C), 0o100644)])))
        self.bad(newc([("a", b"x", 0o100644)]) + C)                 # plaintext trailer
        self.bad(newc([("a", b"x", 0o100644)])[:-20])               # truncated
        self.bad(newc([("a", b"x" * 40, 0o100644)])[:150])          # truncated member
        self.bad(b"070707" + b"0" * 100)                            # odc unsupported
        self.bad(newc([("a", b"x", 0o100644)]) + gzip.compress(C))  # recognised trailer, inspected

    def _fix(self, data, off, val):
        b = bytearray(data)
        b[off:off + 8] = b"%08X" % val
        return bytes(b)

    def _trailer_off(self, data):
        return data.index(b"TRAILER!!!") - 110

    def test_header_metadata_is_scanned(self):
        # 32-hex canary spanning valid devmajor/devminor/rdevmajor/rdevminor (header bytes 70..102)
        K = b"0123456789abcdef0123456789ABCDEF"

        def with_dev(data, at):
            b = bytearray(data)
            b[at + 70:at + 102] = K
            return bytes(b)
        plain = newc([("a", b"clean", 0o100644)])
        poisoned = with_dev(plain, 0)
        self.assertEqual(poisoned.count(K), 1)
        p = os.path.join(self.d, "h")
        open(p, "wb").write(plain)
        scan._scan_file(p, "t", [K], 0, self.d, pat=False)        # clean control, same canary configured
        for data in (poisoned, with_dev(plain, self._trailer_off(plain)), gzip.compress(poisoned)):
            open(p, "wb").write(data)
            with self.assertRaises(scan.Finding):
                scan._scan_file(p, "t", [K], 0, self.d, pat=False)

    def test_strict_structure(self):
        E = (HossfabError, scan.Finding)
        g = gzip.compress(C)
        # TRAILER!!! declaring data (the reported fail-open #1): data size field is bytes 54:62 of the header
        t = newc([])
        t = self._fix(t, 54, len(g)) + g
        self.bad(t, E)
        # non-regular members carrying data (#2)
        for mode in (0o040755, 0o020644, 0o060644, 0o010644, 0o140644):
            self.bad(newc([("d", g, mode)]), E)
        self.bad(newc([("x", b"y", 0o170000)]), E)                    # invalid type
        self.clean(newc([("d", b"", 0o040755), ("f", b"clean", 0o100644)]))
        # truncated alignment / header / name
        full = newc([("a", b"xyz", 0o100644)])
        self.bad(full[:full.index(b"xyz") + 3], E)                    # data alignment missing
        self.bad(newc([("abc", b"", 0o100644)])[:110 + 2], E)         # truncated name
        self.bad(newc([("a", b"x", 0o100644)])[:60], E)               # truncated header
        n = newc([("a", b"", 0o100644)])
        self.bad(n[:n.index(b"a\0") + 2], E)                          # name padding missing
        # non-zero padding hides bytes
        self.bad(full.replace(b"xyz\0", b"xyzQ", 1), E)
        # truncated extent is not clamped
        self.bad(self._fix(full, full.index(b"xyz") - 110 + 54, 4000), E)

    def _crc(self, entries):
        out = newc(entries)
        out = out.replace(b"070701", b"070702")
        for name, data, mode in entries:
            off = out.index(name.encode() + b"\0") - 110 + 102
            out = self._fix(out, off, sum(data) & 0xFFFFFFFF)
        return out

    def test_crc(self):
        E = (HossfabError, scan.Finding)
        self.clean(self._crc([("a", b"clean", 0o100644)]))
        good = self._crc([("a", b"clean", 0o100644)])
        off = good.index(b"a\0") - 110 + 102
        self.bad(self._fix(good, off, 1), E)
        self.bad(self._crc([("a", C, 0o100644)]), E)

    def test_unsupported_after_decompression(self):
        E = (HossfabError,)
        self.bad(gzip.compress(b"070707" + b"0" * 100), E)
        self.bad(gzip.compress(b"\xc7\x71" + b"0" * 100), E)

    def test_hoss_oem(self):
        from hossfab import payload
        raw = payload.oem_cpio_gz(0, b'{"a":1}\n')
        self.clean(raw)


@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "e2fsprogs")
class Ext(Base):
    def setUp(self):
        helpers.need_extract_root(self)
        super().setUp()

    def img(self, files):
        src = os.path.join(self.d, "src")
        os.makedirs(src, exist_ok=True)
        for n, data, mode in files:
            with open(os.path.join(src, n), "wb") as f:
                f.write(data)
        im = os.path.join(self.d, "fs.img")
        subprocess.run(["mke2fs", "-q", "-t", "ext2", "-d", src, im, "4M"], check=True, capture_output=True)
        for n, _, mode in files:   # set the mode inside the image (an unprivileged build can't populate unreadable files)
            subprocess.run(["debugfs", "-w", "-R", f"set_inode_field /{n} mode 0{0o100000 | mode:o}", im], check=True, capture_output=True)
        return open(im, "rb").read()

    def test_mode000(self):
        self.clean(self.img([("a.gz", gzip.compress(b"clean"), 0)]))
        with self.assertRaises(scan.Finding):
            self.run_scan(self.img([("a.gz", gzip.compress(C), 0)]))

    def test_dump_file_warning_regexes(self):
        ok = ["dump_file: Operation not permitted while changing ownership of /x/y", "rdump: Operation not permitted while changing ownership of /x"]
        for l in ok:
            self.assertTrue(any(r.fullmatch(l) for r in diskscan._DEBUGFS_BENIGN), l)
        for l in ["dump_file: Attempt to read block from filesystem resulted in short read while reading", "xdump_file: Operation not permitted while changing ownership of /x",
                  "dump_file: Operation not permitted while reading"]:
            self.assertFalse(any(r.fullmatch(l) for r in diskscan._DEBUGFS_BENIGN), l)



class TarMetadata(Base):
    def _tar(self, fmt, name="m", linkname="", pax=None, typ=None):
        import tarfile
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w", format=fmt, pax_headers=pax or {}) as t:
            ti = tarfile.TarInfo(name)
            if typ:
                ti.type = typ; ti.linkname = linkname
            else:
                ti.size = 5
            t.addfile(ti, None if typ else io.BytesIO(b"clean"))
        return b.getvalue()

    def test_clean_archives_pass_all_formats(self):
        import tarfile
        for fmt in (tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
            self.clean(self._tar(fmt))
            self.clean(gzip.compress(self._tar(fmt)))

    def test_canary_in_metadata_rejected_plain_and_compressed(self):
        import tarfile
        cn = C.decode()
        cases = [self._tar(tarfile.USTAR_FORMAT, name=cn),
                 self._tar(tarfile.USTAR_FORMAT, name="l", linkname=cn, typ=tarfile.SYMTYPE),
                 self._tar(tarfile.GNU_FORMAT, name=cn + "x" * 120),
                 self._tar(tarfile.GNU_FORMAT, name="l", linkname=cn + "y" * 120, typ=tarfile.SYMTYPE),
                 self._tar(tarfile.PAX_FORMAT, pax={"comment": cn}),
                 self._tar(tarfile.PAX_FORMAT, name="p" + cn)]
        for t in cases:
            for wrap in (lambda x: x, gzip.compress):
                with self.assertRaises(scan.Finding):
                    self.run_scan(wrap(t))


class TarPaddingAndBudget(Base):
    def _raw_tar(self, typ=b"0", data=b"x", size=None):
        import tarfile
        ti = tarfile.TarInfo("m")
        ti.size = len(data) if size is None else size
        ti.type = typ
        return ti.tobuf(tarfile.USTAR_FORMAT)

    def _with_pad(self, pad_byte_at=0, payload=b"x"):
        blk = self._raw_tar(data=payload) + payload + b"\0" * (512 - len(payload))
        blk = bytearray(blk)
        blk[512 + len(payload) + pad_byte_at] = 0x41
        return bytes(blk) + b"\0" * 1024

    def test_clean_tar_passes(self):
        t = self._raw_tar() + b"x" + b"\0" * 511 + b"\0" * 1024
        self.run_scan(t)
        self.run_scan(gzip.compress(t))

    def test_nonzero_padding_rejected_plain_and_compressed(self):
        t = bytearray(self._raw_tar() + b"x" + b"\0" * 511 + b"\0" * 1024)
        t[513:513 + len(C)] = C
        for wrap in (lambda x: x, gzip.compress):
            with self.assertRaises(HossfabError):
                self.run_scan(wrap(bytes(t)))

    def test_unsupported_type_with_data_rejected(self):
        inner = gzip.compress(C)
        t = self._raw_tar(typ=b"Z", data=inner) + inner + b"\0" * (512 - len(inner)) + b"\0" * 1024
        for wrap in (lambda x: x, gzip.compress):
            with self.assertRaises(HossfabError):
                self.run_scan(wrap(t))

    def test_decoded_budget_exhaustion_and_cleanup(self):
        old = (scan.SPOOL_MAX_BYTES, scan.SPOOL_MAX_FILE)
        self.addCleanup(lambda: setattr(scan, "SPOOL_MAX_BYTES", old[0]) or setattr(scan, "SPOOL_MAX_FILE", old[1]))
        t = self._raw_tar(data=b"y" * 4096) + b"y" * 4096 + b"\0" * 1024
        wrapped = gzip.compress(t)
        scan.SPOOL_MAX_BYTES = scan.SPOOL_MAX_FILE = 2048     # smaller than the decoded archive
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(self.d, "f")
            open(p, "wb").write(wrapped)
            with self.assertRaises(HossfabError):
                scan._scan_file(p, "t", [C], 0, tmp, pat=False)
            self.assertEqual(os.listdir(tmp), [])
            self.assertEqual(scan._SPOOL_FILES, {})
            self.assertEqual(scan._SPOOL_LIVE, {})
        # member budget: archive fits, member does not
        scan.SPOOL_MAX_BYTES = scan.SPOOL_MAX_FILE = 1 << 20
        scan.SPOOL_MAX_FILE = 1000
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(HossfabError):
                scan._scan_file(p, "t", [C], 0, tmp, pat=False)
            self.assertEqual(os.listdir(tmp), [])


if __name__ == "__main__":
    unittest.main()
