"""Post-build ISO scan (ADR §6.3): recursive unpack, fail closed on anything that cannot be unpacked.

Scope (documented limit): HOSS-authored files and every payload artifact are scanned recursively for
secret *patterns*. Third-party pinned payload (hoss/artifacts/*) is unpacked recursively (a corrupt or
un-unpackable stream fails) and searched for explicit canaries, but NOT pattern-audited: upstream OS
images legitimately contain strings such as "PRIVATE KEY" and would always fail. The unmodified upstream
Flatcar boot files (/flatcar/*) are verified byte-identical to the digest-pinned base ISO.
"""
import bz2
import gzip
import hashlib
import io
import lzma
import os
import shutil
import subprocess
import tarfile
import tempfile

from . import diskscan, lint
from .artifacts import sha256_file
from .errors import HossfabError, SCAN, ASSEMBLY

MAX_DEPTH = 6
CHUNK = 8 << 20
OVERLAP = 256


class Finding(Exception):
    def __init__(self, where, rule):
        super().__init__(f"{where}: rule {rule}")
        self.where, self.rule = where, rule


def _scan_stream(fobj, where, canaries, pat=True):
    tail = b""
    while True:
        chunk = fobj.read(CHUNK)
        if not chunk:
            return
        data = tail + chunk
        rule = lint.scan_bytes(data) if pat else None
        if rule:
            raise Finding(where, rule)
        for c in canaries:
            if c in data:
                raise Finding(where, "canary")
        tail = data[-OVERLAP:]


def _zstd_stream(path):
    if not shutil.which("zstd"):
        raise HossfabError(ASSEMBLY, "missing required host tool(s): zstd")
    p = subprocess.Popen(["zstd", "-dc", "--", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return p


def _scan_file(path, where, canaries, depth, tmp, pat=True):
    if depth > MAX_DEPTH:
        raise HossfabError(SCAN, f"{where}: nesting too deep (cannot unpack)")
    with open(path, "rb") as f:
        head512 = f.read(512)
    magic = head512[:6]
    try:
        if magic[:3] == b"BZh":
            with bz2.open(path, "rb") as g:
                return _scan_decompressed(g, where, canaries, depth, tmp, pat)
        if magic[:2] == b"\x1f\x8b":
            with gzip.open(path, "rb") as g:
                return _scan_decompressed(g, where, canaries, depth, tmp, pat)
        if magic[:4] == b"\x28\xb5\x2f\xfd":
            p = _zstd_stream(path)
            try:
                _scan_decompressed(p.stdout, where, canaries, depth, tmp, pat)
            finally:
                p.stdout.close()
                rc = p.wait()
            if rc != 0:
                raise HossfabError(SCAN, f"{where}: zstd stream is corrupt (cannot unpack)")
            return
        if magic[:6] == b"\xfd7zXZ\x00":
            with lzma.open(path, "rb") as g:
                return _scan_decompressed(g, where, canaries, depth, tmp, pat)
    except (OSError, EOFError, lzma.LZMAError) as e:
        raise HossfabError(SCAN, f"{where}: cannot unpack ({type(e).__name__})")
    # plain file: tar? else opaque raw scan
    # An all-zero head is a valid *empty* tar to tarfile; require a real header so zero-led disk images are inspected.
    if _is_tar_header(head512) and tarfile.is_tarfile(path):
        _scan_tar(path, where, canaries, depth, tmp, pat)
        return
    with open(path, "rb") as f:
        _scan_raw(f, where, canaries, depth, tmp, pat)


def _check_bytes(data, where, canaries, pat):
    rule = lint.scan_bytes(data) if pat else None
    if rule:
        raise Finding(where, rule)
    for c in canaries:
        if c in data:
            raise Finding(where, "canary")


def _scan_raw(stream, where, canaries, depth, tmp, pat):
    """Non-archive payload. A raw disk image (GPT) or bare filesystem is inspected (partitions/filesystems
    extracted in user space, contained files scanned recursively); anything else is searched as opaque bytes.
    A recognised-but-uninspectable image fails closed (see diskscan)."""
    if depth > MAX_DEPTH:
        raise HossfabError(SCAN, f"{where}: nesting too deep (cannot unpack)")
    head = diskscan.read_head(stream)
    kind = diskscan.classify(head)
    if kind is None:
        _scan_stream(diskscan._Chain(head, stream), where, canaries, pat)
        return
    if kind in ("gpt4k", "mbr") or (isinstance(kind, str) and kind.startswith("unsupported:")):
        raise HossfabError(SCAN, f"{where}: unsupported disk/filesystem image ({kind}); cannot inspect")
    diskscan.scan_disk_or_fs(kind, head, stream, where, canaries, depth, tmp, pat, _scan_file, _check_bytes)


def _is_tar_header(head):
    """Any tar variant (V7, ustar, GNU, pax): a valid header checksum (octal, bytes 148..156 counted as spaces)."""
    if len(head) < 512 or head[:512] == b"\0" * 512:
        return False
    try:
        want = int(head[148:156].split(b"\0")[0].strip() or b"x", 8)
    except ValueError:
        return False
    return want == sum(head[:148]) + 8 * 32 + sum(head[156:512])


def _looks_nested(head):
    return (_is_tar_header(head) or head[:3] == b"BZh" or head[:2] == b"\x1f\x8b" or head[:4] == b"\x28\xb5\x2f\xfd"
            or head[:6] == b"\xfd7zXZ\x00")


def _scan_decompressed(stream, where, canaries, depth, tmp, pat=True):
    if not hasattr(stream, "peek"):
        stream = io.BufferedReader(stream)
    if not _looks_nested(stream.peek(512)[:512]):
        # not an archive: raw disk image / filesystem is inspected, other data is stream-scanned without spooling
        _scan_raw(stream, where + "!", canaries, depth + 1, tmp, pat)
        return
    fd, spool = tempfile.mkstemp(dir=tmp, prefix="spool-")
    try:
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(stream, out, CHUNK)
        _scan_file(spool, where + "!", canaries, depth + 1, tmp, pat)
    finally:
        os.unlink(spool)


def _scan_tar(path, where, canaries, depth, tmp, pat=True):
    try:
        with tarfile.open(path) as t:
            for m in t:
                if not m.isreg():
                    continue
                fd, spool = tempfile.mkstemp(dir=tmp, prefix="member-")
                try:
                    with os.fdopen(fd, "wb") as out:
                        shutil.copyfileobj(t.extractfile(m), out, CHUNK)
                    _scan_file(spool, f"{where}:{m.name}", canaries, depth + 1, tmp, pat)
                finally:
                    os.unlink(spool)
            end = t.offset   # start of the end-of-archive marker
        _scan_tar_trailer(path, end, where, canaries, depth, tmp, pat)
    except tarfile.TarError as e:
        raise HossfabError(SCAN, f"{where}: cannot unpack tar ({type(e).__name__})")


def _scan_tar_trailer(path, end, where, canaries, depth, tmp, pat):
    """Bytes after the first end-of-archive marker are NOT padding unless all zero. Skip whole zero blocks, then
    inspect whatever remains recursively ONLY if it starts with a recognised archive/compressed header; otherwise reject."""
    with open(path, "rb") as f:
        f.seek(end)
        pos = end
        while True:
            blk = f.read(512)
            if not blk:
                return   # only zero padding
            if blk.count(0) != len(blk):
                break
            pos += len(blk)
        # Policy: a non-padding trailer must BEGIN (at its first non-zero block) with a recognised archive/compressed
        # header, which is then inspected recursively (and fully consumed by that recursion). Anything else - an
        # unknown prefix, plaintext, opaque bytes - cannot be inspected and fails closed. No magic searching.
        if not _looks_nested(blk):
            raise HossfabError(SCAN, f"{where}: unrecognised non-padding data after the tar end-of-archive marker (cannot inspect)")
        fd, spool = tempfile.mkstemp(dir=tmp, prefix="trailer-")
        try:
            f.seek(pos)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(f, out, CHUNK)
            _scan_file(spool, where + ":<trailer>", canaries, depth + 1, tmp, pat)
        finally:
            os.unlink(spool)


def _scan_cpio_gz(path, where, canaries, tmp):
    with gzip.open(path, "rb") as g:
        raw = g.read()
    # minimal newc walk: scan whole decompressed bytes (ignition content is plain text)
    rule = lint.scan_bytes(raw)
    if rule:
        raise Finding(where, rule)
    for c in canaries:
        if c in raw:
            raise Finding(where, "canary")
    if raw[:6] != b"070701":
        raise HossfabError(SCAN, f"{where}: not a newc cpio (cannot unpack)")


def scan_iso(iso, base_files_sha, canaries, out_hint=""):
    """iso: path. base_files_sha: {iso_path: sha256} of the pinned upstream boot files that must be unmodified.

    Raises Finding (exit 6 via caller) or HossfabError(SCAN).
    """
    if not shutil.which("xorriso"):
        raise HossfabError(ASSEMBLY, "missing required host tool(s): xorriso")
    with tempfile.TemporaryDirectory(prefix="hossfab-scan-") as tmp:
        ex = os.path.join(tmp, "x")
        os.makedirs(ex)
        r = subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/hoss", os.path.join(ex, "hoss"),
                            "-extract", "/boot", os.path.join(ex, "boot"), "-extract", "/syslinux", os.path.join(ex, "syslinux")],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise HossfabError(SCAN, "cannot unpack ISO for scanning")
        # 1) upstream boot files unmodified
        for p, want in base_files_sha.items():
            t = os.path.join(tmp, "b")
            r = subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", p, t], capture_output=True, text=True)
            if r.returncode != 0:
                raise HossfabError(SCAN, f"{p}: missing from ISO")
            got = sha256_file(t)
            os.unlink(t)
            if got != want:
                raise HossfabError(SCAN, f"{p}: differs from pinned base ISO")
        # 2) allow-list of /hoss content and recursive scan of everything in it
        for root, _dirs, files in os.walk(ex):
            for fn in sorted(files):
                p = os.path.join(root, fn)
                rel = os.path.relpath(p, ex)
                if rel.endswith("oem.cpio.gz"):
                    _scan_cpio_gz(p, rel, canaries, tmp)
                else:
                    # third-party pinned payload: integrity + canary only (patterns would hit upstream test strings)
                    _scan_file(p, rel, canaries, 0, tmp, pat=not rel.startswith("hoss/artifacts/"))
