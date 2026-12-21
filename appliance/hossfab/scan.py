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
import zlib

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


# Decoded-byte budgets for scanner scratch spools (archive/member/trailer/cpio copies). Charged BEFORE each write, so a
# small compressed bomb is refused while writing, not after it has filled the scratch filesystem. Aggregate = all spools
# currently live under one scan temp dir (nested spools coexist); released when the spool is removed.
SPOOL_MAX_BYTES = 16 << 30
SPOOL_MAX_FILE = 4 << 30
_SPOOL_LIVE = {}    # tmp -> live bytes
_SPOOL_FILES = {}   # path -> (tmp, bytes)


def _charge(tmp, path, n, where):
    t, cur = _SPOOL_FILES.get(path, (tmp, 0))
    if cur + n > SPOOL_MAX_FILE or _SPOOL_LIVE.get(tmp, 0) + n > SPOOL_MAX_BYTES:
        raise HossfabError(SCAN, f"{where}: decoded data exceeds the scratch budget (cannot inspect)")
    _SPOOL_FILES[path] = (tmp, cur + n)
    _SPOOL_LIVE[tmp] = _SPOOL_LIVE.get(tmp, 0) + n


def _spool_new(tmp, prefix):
    fd, path = tempfile.mkstemp(dir=tmp, prefix=prefix)
    _SPOOL_FILES[path] = (tmp, 0)
    return fd, path


def _spool_release(path):
    t, n = _SPOOL_FILES.pop(path, (None, 0))
    if t is not None:
        _SPOOL_LIVE[t] = max(0, _SPOOL_LIVE.get(t, 0) - n)
        if not _SPOOL_LIVE[t]:
            _SPOOL_LIVE.pop(t, None)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _spool_copy(src, tmp, prefix, where, head=b""):
    """Copy head+src to a new private spool, charging the budget before every write. Returns the path; on any
    failure the partial spool is removed and its charge released."""
    fd, path = _spool_new(tmp, prefix)
    try:
        with os.fdopen(fd, "wb") as out:
            if head:
                _charge(tmp, path, len(head), where)
                out.write(head)
            while True:
                c = src.read(CHUNK)
                if not c:
                    break
                _charge(tmp, path, len(c), where)
                out.write(c)
    except BaseException:
        _spool_release(path)
        raise
    return path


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
        kind = _codec(magic)
        if kind == "zstd":
            # zstd -d silently discards skippable-frame payloads, so also search the ENCODED container bytes
            # under the inherited policy (patterns only where pat=True; upstream pat=False stays canary-only)
            with open(path, "rb") as ef:
                _scan_stream(ef, where + ":<zstd-encoded>", canaries, pat)
            p = _zstd_stream(path)
            try:
                _scan_decompressed(p.stdout, where, canaries, depth, tmp, pat)
                # zstd -d rejects (rc != 0) trailing garbage and zero padding; a clean exit means every frame was valid
            finally:
                p.stdout.close()
                rc = p.wait()
            if rc != 0:
                raise HossfabError(SCAN, f"{where}: zstd stream is corrupt or has trailing data (cannot unpack)")
            return
        if kind:
            with io.BufferedReader(_Decomp(path, kind, where, canaries, pat), CHUNK) as g:
                return _scan_decompressed(g, where, canaries, depth, tmp, pat)
    except (OSError, EOFError, lzma.LZMAError, zlib.error) as e:
        raise HossfabError(SCAN, f"{where}: cannot unpack ({type(e).__name__})")
    # plain file: tar? else opaque raw scan
    # An all-zero head is a valid *empty* tar to tarfile; require a real header so zero-led disk images are inspected.
    if _is_tar_header(head512):
        # a checksum-valid tar header identifies a tar: parse it or fail closed, never downgrade to opaque bytes
        _scan_tar(path, where, canaries, depth, tmp, pat)
        return
    if len(head512) == 512 and head512.count(0) == 512 and _zero_led_archive(path):
        # >=2 zero blocks (an empty tar) followed by a recognised archive/codec header: apply the trailer policy
        _scan_trailer(path, 0, where, canaries, depth, tmp, pat, "empty-tar")
        return
    if head512[:6] in CPIO_MAGICS:
        _scan_cpio(path, where, canaries, depth, tmp, pat)
        return
    if head512[:6] == b"070707" or head512[:2] in (b"\xc7\x71", b"\x71\xc7"):
        raise HossfabError(SCAN, f"{where}: unsupported cpio variant (only newc 070701/070702 is inspected)")
    with open(path, "rb") as f:
        _scan_raw(f, where, canaries, depth, tmp, pat)


def _zero_led_archive(path):
    """True when a zero-led file is an empty tar (>= 2 all-zero 512-byte blocks) whose first non-zero block starts a
    recognised archive/codec header. Disk/filesystem classification wins first (bare ext, GPT etc. are zero-led too),
    so real images keep their inspection path. Streams in 512-byte blocks; no magic searching beyond that block."""
    with open(path, "rb") as f:
        if diskscan.classify(diskscan.read_head(f)) is not None:
            return False
        f.seek(0)
        pos = 0
        while True:
            blk = f.read(512)
            if not blk:
                return False
            if blk.count(0) != len(blk):
                return pos >= 1024 and _looks_nested(blk)
            pos += len(blk)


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
    if head[:6] == b"070707" or head[:2] in (b"\xc7\x71", b"\x71\xc7"):
        raise HossfabError(SCAN, f"{where}: unsupported cpio variant (only newc 070701/070702 is inspected)")
    kind = diskscan.classify(head)
    if kind is None:
        _scan_stream(diskscan._Chain(head, stream), where, canaries, pat)
        return
    if kind in ("gpt4k", "mbr") or (isinstance(kind, str) and kind.startswith("unsupported:")):
        raise HossfabError(SCAN, f"{where}: unsupported disk/filesystem image ({kind}); cannot inspect")
    diskscan.scan_disk_or_fs(kind, head, stream, where, canaries, depth, tmp, pat, _scan_file, _check_bytes,
                             charge=(lambda path, n: _charge(tmp, path, n, where), _spool_release))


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
            or _zstd_skippable(head) or head[:6] == b"\xfd7zXZ\x00" or head[:6] in CPIO_MAGICS)


class _ZerosThen:
    """Replays `zeros` virtual zero bytes, then `blk`, then the rest of `stream` (for the raw scan after the
    classification head has already been consumed)."""

    def __init__(self, stream, zeros, blk):
        self.s, self.z, self.blk = stream, zeros, blk

    def read(self, n):
        if self.z:
            k = min(n, self.z)
            self.z -= k
            return b"\0" * k
        if self.blk:
            out, self.blk = self.blk[:n], self.blk[n:]
            return out
        return self.s.read(n)


def _scan_decompressed(stream, where, canaries, depth, tmp, pat=True):
    if not hasattr(stream, "peek"):
        stream = io.BufferedReader(stream)
    # Classify on a COMPLETE prefix (512 bytes or true EOF): a decompressor may return short reads at member
    # boundaries, so peek() is not enough. The bytes are preserved and re-fed to whichever path is chosen.
    head = diskscan.read_head(stream, 512)
    nested = _looks_nested(head)
    if not nested and len(head) == 512 and head.count(0) == 512:
        # zero-led: disk/filesystem classification first; else an empty tar followed by a recognised header within
        # the classification window is an archive (trailer policy applies after spooling).
        head += diskscan.read_head(stream, diskscan.HEAD - 512)
        if diskscan.classify(head) is None:
            for i in range(1024, len(head), 512):
                blk = head[i:i + 512]
                if blk.count(0) != 512:
                    nested = _looks_nested(blk)
                    break
            else:
                # Zeros run past the classification window: stream forward (counting, never storing) to the first
                # non-zero 512-byte block. Bounded by RAM (one block) and by the decoder; no zeros are spooled.
                zeros, blk = 0, b""
                while True:
                    blk = diskscan.read_head(stream, 512)
                    if blk.count(0) != len(blk) or len(blk) < 512:
                        break
                    zeros += 512
                if blk.count(0) != len(blk) and _looks_nested(blk):
                    # an empty tar followed by an archive/codec header: spool only 2 zero blocks + the remainder;
                    # the extra zero padding carries no data and the trailer policy applies to the rest.
                    spool = _spool_copy(stream, tmp, "spool-", where, head[:1024] + blk)
                    try:
                        _scan_file(spool, where + "!", canaries, depth + 1, tmp, pat)
                    finally:
                        _spool_release(spool)
                    return
                stream = _ZerosThen(stream, zeros, blk)
    if not nested:
        # not an archive: raw disk image / filesystem is inspected, other data is stream-scanned without spooling
        _scan_raw(diskscan._Chain(head, stream), where + "!", canaries, depth + 1, tmp, pat)
        while stream.read(CHUNK):   # force full consumption so trailing-data checks in the decompressor always run
            pass
        return
    spool = _spool_copy(stream, tmp, "spool-", where, head)
    try:
        _scan_file(spool, where + "!", canaries, depth + 1, tmp, pat)
    finally:
        _spool_release(spool)


def _scan_tar(path, where, canaries, depth, tmp, pat=True):
    try:
        with tarfile.open(path) as t:
            with open(path, "rb") as raw:
                prev_end = 0
                for m in t:
                    # Complete header bytes incl. GNU longname/longlink and PAX extension blocks (names, link targets,
                    # metadata) are searched under the same canary/pattern policy as contents. Bounded: header blocks only,
                    # read in chunks.
                    # The span starts at the previous member's end (not m.offset) so PAX *global* headers, which
                    # tarfile consumes without yielding, are covered too.
                    raw.seek(prev_end)
                    left = m.offset_data - prev_end
                    prev_end = t.offset
                    where_h = f"{where}:<tar-header>"
                    tail = b""
                    while left > 0:
                        c = raw.read(min(CHUNK, left))
                        if not c:
                            raise HossfabError(SCAN, f"{where}: truncated tar header (cannot inspect)")
                        left -= len(c)
                        _check_bytes(tail + c, where_h, canaries, pat)
                        tail = c[-OVERLAP:]
                    nxt = t.offset
                    if m.issparse():
                        raise HossfabError(SCAN, f"{where}: sparse tar member (cannot inspect)")
                    if not m.isreg() and m.size:
                        # symlink/dir/device/fifo/unknown-type flags must carry no data: it would be uninspected
                        raise HossfabError(SCAN, f"{where}: tar member of unsupported type carries data (cannot inspect)")
                    if m.isreg():
                        _scan_tar_member(t, m, where, canaries, depth, tmp, pat)
                    # alignment padding after the data must exist completely and be all zero
                    dend = m.offset_data + m.size
                    raw.seek(dend)
                    pad = raw.read(nxt - dend)
                    if len(pad) != nxt - dend or pad.count(0) != len(pad):
                        raise HossfabError(SCAN, f"{where}: non-zero or truncated tar member padding (cannot inspect)")
            end = t.offset   # start of the end-of-archive marker
        _scan_tar_trailer(path, end, where, canaries, depth, tmp, pat)
    except (tarfile.TarError, EOFError, ValueError, OverflowError) as e:
        raise HossfabError(SCAN, f"{where}: cannot unpack tar ({type(e).__name__})")


def _scan_tar_member(t, m, where, canaries, depth, tmp, pat):
    spool = _spool_copy(t.extractfile(m), tmp, "member-", f"{where}:{m.name}")
    try:
        _scan_file(spool, f"{where}:{m.name}", canaries, depth + 1, tmp, pat)
    finally:
        _spool_release(spool)


def _scan_tar_trailer(path, end, where, canaries, depth, tmp, pat):
    _scan_trailer(path, end, where, canaries, depth, tmp, pat, "tar")


def _scan_trailer(path, end, where, canaries, depth, tmp, pat, what):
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
            raise HossfabError(SCAN, f"{where}: unrecognised non-padding data after the {what} end-of-archive marker (cannot inspect)")
        f.seek(pos)
        spool = _spool_copy(f, tmp, "trailer-", where)
        try:
            _scan_file(spool, where + ":<trailer>", canaries, depth + 1, tmp, pat)
        finally:
            _spool_release(spool)


CPIO_MAGICS = (b"070701", b"070702")   # newc and newc+crc; odc/binary variants are rejected (fail closed)
CPIO_MAX_NAME = 4096
CPIO_MAX_FILE = 4 << 30
CPIO_MAX_ENTRIES = 1_000_000


CPIO_TYPES = (0o100000, 0o120000, 0o040000, 0o020000, 0o060000, 0o010000, 0o140000)   # reg lnk dir chr blk fifo sock


def _cpio_zero(f, start, end, where, what):
    """Alignment padding must exist completely and be all zero: non-zero padding would hide uninspected bytes."""
    f.seek(start)
    pad = f.read(end - start)
    if len(pad) != end - start:
        raise HossfabError(SCAN, f"{where}: truncated cpio {what} alignment (cannot inspect)")
    if pad.count(0) != len(pad):
        raise HossfabError(SCAN, f"{where}: non-zero cpio {what} padding (cannot inspect)")


def _scan_cpio(path, where, canaries, depth, tmp, pat=True):
    """Strict newc (070701) / crc (070702) walk. Fail-closed structural policy: complete 110-byte headers and
    NUL-terminated names; name/data alignment present and all-zero; no extent is clamped (truncation rejects);
    TRAILER!!! must have zero data; only reg/symlink members may carry data (any other type with data is rejected, since
    it would be uninspected); invalid mode types reject; 070702 checksums are verified (sum of data bytes mod 2^32).
    Every regular/symlink payload is streamed to a private generated spool name (member names are never paths) and
    scanned recursively. Bytes after TRAILER!!! are zero padding or a recognised archive/compressed header (inspected)."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        pos, entries = 0, 0
        while True:
            f.seek(pos)
            hdr = f.read(110)
            if len(hdr) < 110 or hdr[:6] not in CPIO_MAGICS:
                raise HossfabError(SCAN, f"{where}: truncated or malformed cpio header (cannot inspect)")
            try:
                v = [int(hdr[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
            except ValueError:
                raise HossfabError(SCAN, f"{where}: malformed cpio header field (cannot inspect)")
            # The 13 numeric fields (incl. devmajor/devminor/rdevmajor/rdevminor) are valid hex but still arbitrary bytes:
            # search the complete validated header (every entry, TRAILER!!! included) with the canary/pattern policy.
            _check_bytes(hdr, f"{where}:<cpio header>", canaries, pat)
            mode, fsize, nsize, check = v[1], v[6], v[11], v[12]
            entries += 1
            if entries > CPIO_MAX_ENTRIES or not 1 <= nsize <= CPIO_MAX_NAME or fsize > CPIO_MAX_FILE:
                raise HossfabError(SCAN, f"{where}: cpio entry exceeds inspection bounds")
            name = f.read(nsize)
            if len(name) < nsize or name[-1:] != b"\0":
                raise HossfabError(SCAN, f"{where}: truncated cpio name (cannot inspect)")
            name = name[:-1]
            nend = pos + 110 + nsize
            dpos = nend + (4 - nend % 4) % 4
            _cpio_zero(f, nend, dpos, where, "name")
            nxt = dpos + fsize
            nxt += (4 - nxt % 4) % 4
            if name == b"TRAILER!!!":
                if fsize:
                    raise HossfabError(SCAN, f"{where}: cpio TRAILER!!! declares data (cannot inspect)")
                _scan_trailer(path, dpos, where, canaries, depth, tmp, pat, "cpio")
                return
            if dpos + fsize > size:
                raise HossfabError(SCAN, f"{where}: truncated cpio member data (cannot inspect)")
            _check_bytes(name, where, canaries, pat)
            label = name.decode("utf-8", "replace")[:200]
            ftype = mode & 0o170000
            if ftype not in CPIO_TYPES:
                raise HossfabError(SCAN, f"{where}: invalid cpio member type (cannot inspect)")
            if fsize and ftype not in (0o100000, 0o120000):
                raise HossfabError(SCAN, f"{where}: cpio non-regular member carries data (cannot inspect)")
            csum = 0
            if fsize:
                fd, spool = _spool_new(tmp, "cpio-")
                try:
                    f.seek(dpos)
                    left = fsize
                    with os.fdopen(fd, "wb") as out:
                        while left:
                            c = f.read(min(CHUNK, left))
                            if not c:
                                raise HossfabError(SCAN, f"{where}: truncated cpio member data (cannot inspect)")
                            _charge(tmp, spool, len(c), where)
                            out.write(c)
                            csum = (csum + sum(c)) & 0xFFFFFFFF
                            left -= len(c)
                    if hdr[:6] == b"070702" and csum != check:
                        raise HossfabError(SCAN, f"{where}: cpio checksum mismatch (cannot inspect)")
                    _scan_file(spool, f"{where}:{label}", canaries, depth + 1, tmp, pat)
                finally:
                    _spool_release(spool)
            elif hdr[:6] == b"070702" and check != 0:
                raise HossfabError(SCAN, f"{where}: cpio checksum mismatch (cannot inspect)")
            _cpio_zero(f, dpos + fsize, nxt, where, "data")
            pos = nxt


_CODECS = ((b"BZh", "bz2"), (b"\x1f\x8b", "gzip"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"\xfd7zXZ\x00", "xz"))


def _zstd_skippable(head):
    return len(head) >= 4 and 0x50 <= head[0] <= 0x5F and head[1:4] == b"\x2a\x4d\x18"


def _codec(head):
    if _zstd_skippable(head):
        return "zstd"
    for m, k in _CODECS:
        if head.startswith(m):
            return k
    return None


class _Decomp(io.RawIOBase):
    """Streaming decompressor over a file that requires COMPLETE input consumption. Concatenated members/streams are
    handled; after a stream ends, only zero padding (gzip/xz) followed by end of input or another stream of the same
    codec is allowed, anything else is rejected. Output buffering is bounded (max_length) so a 32 GiB image streams."""

    def __init__(self, path, kind, where, canaries=(), pat=True):
        super().__init__()
        self.f, self.kind, self.where = open(path, "rb"), kind, where
        self.canaries, self.pat = canaries, pat
        self.magic = {"bz2": b"BZh", "gzip": b"\x1f\x8b", "xz": b"\xfd7zXZ\x00"}[kind]
        self.d, self.pending, self.out, self.done, self.started = None, b"", b"", False, False

    def readable(self):
        return True

    def close(self):
        try:
            self.f.close()
        finally:
            super().close()

    def _bad(self, why):
        raise HossfabError(SCAN, f"{self.where}: {why} (cannot unpack)")

    GZ_META_MAX = 65536

    def _more(self, n):
        """Ensure len(pending) >= n (EOF first -> truncated)."""
        while len(self.pending) < n:
            c = self.f.read(CHUNK)
            if not c:
                self._bad("truncated gzip header")
            self.pending += c

    def _cstr_end(self, pos):
        """Index of the NUL ending a zero-terminated header field starting at pos (bounded)."""
        start = pos
        while True:
            i = self.pending.find(b"\0", pos)
            if i >= 0:
                if i - start > self.GZ_META_MAX:
                    self._bad("gzip header field exceeds the inspection bound")
                return i
            if len(self.pending) - start > self.GZ_META_MAX:
                self._bad("gzip header field exceeds the inspection bound")
            pos = len(self.pending)
            self._more(pos + 1)

    def _scan_gzip_header(self):
        """Canary/pattern-scan the encoded gzip header metadata (FEXTRA/FNAME/FCOMMENT), which zlib consumes without
        ever surfacing it. Complete fields, bounded; an over-long or truncated header is rejected."""
        self._more(10)
        flg, pos = self.pending[3], 10
        if flg & 4:
            self._more(pos + 2)
            xlen = int.from_bytes(self.pending[pos:pos + 2], "little")
            self._more(pos + 2 + xlen)
            pos += 2 + xlen
        for bit in (8, 16):
            if flg & bit:
                pos = self._cstr_end(pos) + 1
        if flg & 2:
            pos += 2
            self._more(pos)
        if pos > 3 * self.GZ_META_MAX:
            self._bad("gzip header exceeds the inspection bound")
        _check_bytes(self.pending[:pos], self.where + ":<gzip-header>", self.canaries, self.pat)

    def _new(self):
        if self.kind == "bz2":
            return bz2.BZ2Decompressor()
        if self.kind == "xz":
            return lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        return zlib.decompressobj(wbits=31)

    def _step(self):
        d = self.d
        if d is None:
            while len(self.pending) < len(self.magic):
                c = self.f.read(CHUNK)
                if not c:
                    break
                self.pending += c
                if self.started and not self.pending.strip(b"\0"):
                    self.pending = b""          # zero padding between/after streams
            if self.started and self.kind != "bz2":
                self.pending = self.pending.lstrip(b"\0")
                while not self.pending:
                    c = self.f.read(CHUNK)
                    if not c:
                        break
                    self.pending = c.lstrip(b"\0")
            if not self.pending:
                if self.started:
                    self.done = True
                    return
                self._bad("empty compressed stream")
            while len(self.pending) < len(self.magic):
                c = self.f.read(CHUNK)
                if not c:
                    break
                self.pending += c
            if not self.pending.startswith(self.magic):
                self._bad("unrecognised data after the end of a compressed stream")
            if self.kind == "gzip":
                self._scan_gzip_header()
            self.d, self.started = self._new(), True
            return
        if self.kind == "gzip":
            data = d.unconsumed_tail or self.pending or self.f.read(CHUNK)
            self.pending = b""
            if not data and not d.eof:
                self._bad("truncated compressed stream")
            self.out = d.decompress(data, CHUNK) if data else b""
        else:
            if d.needs_input:
                data = self.pending or self.f.read(CHUNK)
                self.pending = b""
                if not data and not d.eof:
                    self._bad("truncated compressed stream")
            else:
                data = b""
            self.out = d.decompress(data, CHUNK)
        if d.eof:
            self.pending, self.d = d.unused_data, None

    def readinto(self, b):
        while not self.out and not self.done:
            try:
                self._step()
            except (EOFError, lzma.LZMAError, zlib.error, OSError) as e:
                if isinstance(e, HossfabError):
                    raise
                self._bad(f"corrupt compressed stream ({type(e).__name__})")
        n = min(len(b), len(self.out))
        b[:n] = self.out[:n]
        self.out = self.out[n:]
        return n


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
        # Extract the COMPLETE resulting ISO: inherited base-ISO members outside /hoss,/boot,/syslinux are published too.
        r = subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/", os.path.join(ex, "iso")],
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
        def own_of(rel):
            r0 = rel.split(os.sep, 1)[1] if os.sep in rel else rel
            return r0.split(os.sep, 1)[0] in ("hoss", "boot", "syslinux") and not r0.startswith("hoss" + os.sep + "artifacts" + os.sep)

        def meta(rel, target=None):
            # Path (and symlink target) are published metadata: search them under the applicable policy BEFORE contents.
            # Generic location only: a hit never echoes the secret-bearing name.
            r0 = rel.split(os.sep, 1)[1] if os.sep in rel else rel
            data = os.fsencode(r0) + (b"\0" + os.fsencode(target) if target is not None else b"")
            _check_bytes(data, "<ISO path metadata>", canaries, own_of(rel))
        def walk_err(e):
            raise HossfabError(SCAN, "cannot traverse extracted ISO tree (" + type(e).__name__ + ")")

        def normalise_dirs(top):
            # Rock Ridge may extract mode-000 directories; give the owner rwx so traversal cannot silently skip them.
            # Never follow symlinks; only real directories are chmod'ed.
            stack = [top]
            while stack:
                d = stack.pop()
                try:
                    os.chmod(d, 0o700)
                    with os.scandir(d) as it:
                        for e in it:
                            if e.is_dir(follow_symlinks=False):
                                stack.append(e.path)
                except OSError as e:
                    walk_err(e)
        normalise_dirs(ex)
        for root, dirs, files in os.walk(ex, onerror=walk_err):
            for dn in sorted(dirs):
                dp = os.path.join(root, dn)
                meta(os.path.relpath(dp, ex), os.readlink(dp) if os.path.islink(dp) else None)
            for fn in sorted(files):
                p = os.path.join(root, fn)
                rel = os.path.relpath(p, ex)
                if os.path.islink(p):
                    meta(rel, os.readlink(p))
                    continue          # never follow links out of the extracted tree
                meta(rel)
                if rel == os.path.join("iso", "hoss", "oem.cpio.gz"):   # ONLY the generated overlay; any other suffix match is scanned recursively
                    _scan_cpio_gz(p, rel, canaries, tmp)
                else:
                    # third-party pinned payload: integrity + canary only (patterns would hit upstream test strings)
                    # Patterns apply to HOSS-authored trees and boot/syslinux config; third-party pinned payload and
                    # inherited upstream base-ISO members (anything else) get the canary search only, because upstream
                    # binaries legitimately contain strings such as "PRIVATE KEY".
                    r0 = rel.split(os.sep, 1)[1] if os.sep in rel else rel
                    own = r0.split(os.sep, 1)[0] in ("hoss", "boot", "syslinux") and not r0.startswith("hoss" + os.sep + "artifacts" + os.sep)
                    _scan_file(p, rel, canaries, 0, tmp, pat=own)
