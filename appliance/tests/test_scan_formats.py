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

    def run_scan(self, data):
        p = os.path.join(self.d, "f")
        with open(p, "wb") as f:
            f.write(data)
        scan._scan_file(p, "t", [C], 0, self.d, pat=False)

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

    def test_hoss_oem(self):
        from hossfab import payload
        raw = payload.oem_cpio_gz(0, b'{"a":1}\n')
        self.clean(raw)


@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "e2fsprogs")
class Ext(Base):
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


if __name__ == "__main__":
    unittest.main()
