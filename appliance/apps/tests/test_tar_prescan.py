"""Tiny fixtures for the raw tar header prescan (no large or exhausting payloads)."""
import io
import os
import tarfile
import tempfile
import unittest
from unittest import mock

import helpers as h  # noqa: F401  (puts appliance/apps on sys.path)
from hossapps import bundle
from hossapps.errors import AppsError


def make(entries, fmt=tarfile.GNU_FORMAT):
    fd, path = tempfile.mkstemp(suffix=".tar")
    os.close(fd)
    with tarfile.open(path, "w", format=fmt) as t:
        for name, kind in entries:
            ti = tarfile.TarInfo(name)
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                t.addfile(ti)
            elif kind == "link":
                ti.type, ti.linkname = tarfile.SYMTYPE, "x"
                t.addfile(ti)
            else:
                ti.size = 3
                t.addfile(ti, io.BytesIO(b"abc"))
    return path


def bad(why):
    return AppsError("t", why)


class PrescanTests(unittest.TestCase):
    def scan(self, entries, **kw):
        p = make(entries, **kw)
        self.addCleanup(os.unlink, p)
        bundle._prescan_tar_headers(p, bad)

    def test_plain_files_and_dirs_pass(self):
        self.scan([("d", "dir"), ("d/a", "file")])

    def test_directories_count_toward_the_limit(self):
        with mock.patch.object(bundle, "MAX_ARCHIVE_MEMBERS", 3):
            self.scan([("a", "dir"), ("b", "dir"), ("c", "dir")])
            with self.assertRaises(AppsError):
                self.scan([("a", "dir"), ("b", "dir"), ("c", "dir"), ("d", "dir")])

    def test_symlink_entry_is_refused(self):
        with self.assertRaises(AppsError):
            self.scan([("l", "link")])

    def test_directory_with_nonzero_size_is_refused(self):
        fd, p = tempfile.mkstemp(suffix=".tar")
        os.close(fd)
        self.addCleanup(os.unlink, p)
        with tarfile.open(p, "w", format=tarfile.GNU_FORMAT) as t:
            ti = tarfile.TarInfo("d")
            ti.type, ti.size = tarfile.DIRTYPE, 512
            t.addfile(ti)
        with self.assertRaises(AppsError):
            bundle._prescan_tar_headers(p, bad)

    def test_long_name_extended_header_is_refused(self):
        with self.assertRaises(AppsError):
            self.scan([("n" * 150, "file")], fmt=tarfile.GNU_FORMAT)
        with self.assertRaises(AppsError):
            self.scan([("n" * 150, "file")], fmt=tarfile.PAX_FORMAT)


if __name__ == "__main__":
    unittest.main()
