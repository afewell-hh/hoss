"""Disk-image inspection for the post-build scan (ADR §6.3).

A decompressed raw disk image (the Flatcar ``.bin.bz2``) or a bare filesystem image is *not* opaque: a
compressed canary inside a file in the image must be found. This module walks a GPT, carves each partition
out of the sequential stream, extracts the filesystem **in user space** (no mounts, no loop devices, no
root), and hands every regular file to the caller's recursive scanner.

Supported: GPT (512-byte sectors) and bare ext2/3/4, btrfs (Flatcar /usr), squashfs, vfat, erofs. Everything that looks like a disk
or filesystem but cannot be inspected fails closed (HossfabError SCAN): MBR tables, 4Kn GPT, a bad GPT
checksum, overlapping/out-of-range/truncated partitions, a non-empty partition with an unknown filesystem
(only BIOS-boot / dm-verity partitions, which hold no filesystem, and all-zero partitions are accepted un-extracted),
a missing extractor tool, an extractor error or timeout.

Resource bounds: total image bytes, bytes per partition, bytes per extracted file (RLIMIT_FSIZE), total
extracted bytes, file count and wall time per extractor. Partitions are carved sparsely, one at a time, and
removed before the next. Extractors run in their own process group and are killed on timeout or error.
Nothing is mounted, so there are no mounts to clean up; temp dirs are always removed (permissions are
normalised first because extractors preserve mode bits such as 000).

Documented limit: bytes in a partition outside its filesystem (slack, dm-verity trees, deleted blocks) and
in gaps between partitions are scanned only as raw bytes (plain-text canaries), not unpacked.
"""
import os
import re
import resource
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import time
import uuid
import zlib

from .errors import HossfabError, SCAN, ASSEMBLY

HEAD = 1 << 17
SECTOR = 512
MAX_IMAGE_BYTES = 32 << 30
MAX_PART_BYTES = 16 << 30
MAX_FILE_BYTES = 4 << 30
MAX_EXTRACT_BYTES = 16 << 30
MAX_FILES = 1_000_000
MAX_PARTITIONS = 128
EXTRACT_TIMEOUT = 1800
BLOCK = 1 << 16
READ = 1 << 20
# Partition types that hold no filesystem: raw boot code and dm-verity hash trees / signatures (Discoverable
# Partitions Spec, x86-64). They are raw-scanned as they stream by; nothing inside can be unpacked.
RAW_OK = {
    "21686148-6449-6e6f-744e-656564454649": "BIOS boot",
    "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5": "root-x86-64-verity",
    "77ff5f63-e7b6-4633-acf4-1565b864c0e6": "usr-x86-64-verity",
    "41092b05-9fc8-4523-994f-2def0408b176": "root-x86-64-verity-sig",
    "e7bb33fb-06cf-4e81-8273-e543b413e2e2": "usr-x86-64-verity-sig",
}

# debugfs rdump as a non-root user cannot chown: each such file yields exactly one of these lines (plus a version banner).
# Matching is exact (anchored); anything else on stderr is an unexpected diagnostic and fails closed even when rc == 0.
_DEBUGFS_BENIGN = (re.compile(r"debugfs \d[\w.]* \([^)]*\)"),
                   re.compile(r"rdump: Operation not permitted while changing ownership of .*"),
                   re.compile(r"dump_file: Operation not permitted while changing ownership of .*"))
MAX_STDERR_BYTES = 256 << 20   # spooled extractor stderr (on disk, not memory); exceeding it fails closed
STDERR_LINE_MAX = 8192         # longer lines are not valid benign diagnostics
STDERR_REPORT = 4096           # bytes of stderr tail retained for messages


def _fail(where, msg):
    raise HossfabError(SCAN, f"{where}: {msg}")


# ---- classification -------------------------------------------------------------------------------------

def fs_type(head):
    """Filesystem of a bare image/partition from its first bytes (needs >= 4096), else None."""
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        return "ext"
    if head[:4] in (b"hsqs", b"sqsh"):
        return "squashfs"
    if len(head) >= 1028 and struct.unpack_from("<I", head, 1024)[0] == 0xE0F5E1E2:
        return "erofs"
    if len(head) >= 0x10048 and head[0x10040:0x10048] == b"_BHRfS_M":
        return "btrfs"
    if len(head) >= 512 and head[510:512] == b"\x55\xaa" and (head[54:57] == b"FAT" or head[82:85] == b"FAT"):
        return "vfat"
    return None


_UNSUPPORTED_FS = ((0, b"XFSB", "xfs"), (3, b"NTFS    ", "ntfs"), (0x8001, b"CD001", "iso9660"),
                   (0, b"\xe0\xf5\xe1\xe2", "erofs-be"))
F2FS_MAGIC = 0xF2F52010   # little-endian u32 at superblock offset 1024 (include/uapi/linux/magic.h)


_CONTAINER_MAGICS = (b"\x1f\x8b\x08", b"BZh", b"\x28\xb5\x2f\xfd", b"\xfd7zXZ\x00", b"070701", b"070702")


def _starts_container(head):
    if any(head.startswith(m) for m in _CONTAINER_MAGICS):
        return True
    if len(head) >= 4 and 0x50 <= head[0] <= 0x5F and head[1:4] == b"\x2a\x4d\x18":
        return True
    # checksum-valid tar header (same rule as scan._is_tar_header)
    if len(head) >= 512 and head[:512] != b"\0" * 512:
        try:
            return int(head[148:156].split(b"\0")[0].strip() or b"x", 8) == sum(head[:148]) + 256 + sum(head[156:512])
        except ValueError:
            return False
    return False


def _zero_led_archive(img, head):
    """Zero-led carved partition: >= 2 zero blocks then a recognised archive/codec header (scan._zero_led_archive,
    streamed, no buffering of the padding). Called only after disk/filesystem classification found nothing."""
    if len(head) < 512 or head[:512] != b"\0" * 512:
        return False
    from . import scan   # late import: scan imports this module
    return scan._zero_led_archive(img)


def _unsupported_fs(head):
    for off, sig, name in _UNSUPPORTED_FS:
        if head[off:off + len(sig)] == sig:
            return name
    if len(head) >= 1028 and struct.unpack_from("<I", head, 1024)[0] == F2FS_MAGIC:
        return "f2fs"
    return None


def _mbr_table(head):
    """True when sector 0 carries a plausible MBR partition table: reserved word zero, every entry either all zero
    or fully valid (status 0/0x80, type, LBA, length), >=1 used entry. Strict on purpose: x86 kernel images
    (bzImage, which carries a decoy entry) also end sector 0 with 0x55AA and must not be mistaken for a disk."""
    if len(head) < 512 or head[510:512] != b"\x55\xaa" or head[444:446] != b"\0\0":
        return False
    if head[514:518] == b"HdrS":   # Linux boot-protocol header: a kernel image carries a decoy partition entry
        return False
    used = 0
    for i in range(4):
        e = head[446 + 16 * i:462 + 16 * i]
        if e == b"\0" * 16:
            continue
        ptype, lba, n = e[4], struct.unpack_from("<I", e, 8)[0], struct.unpack_from("<I", e, 12)[0]
        if e[0] not in (0, 0x80) or not ptype or not lba or not n:
            return False
        used += 1
    return used > 0


def classify(head):
    """-> 'gpt' | 'gpt4k' | ('fs', type) | 'unsupported:<name>' | 'mbr' | None (opaque data)."""
    if head[512:520] == b"EFI PART":
        return "gpt"
    if len(head) >= 4104 and head[4096:4104] == b"EFI PART":
        return "gpt4k"
    t = fs_type(head)
    if t == "vfat" and _mbr_table(head):
        t = None
    if t:
        return ("fs", t)
    u = _unsupported_fs(head)
    if u:
        return "unsupported:" + u
    if _mbr_table(head):
        return "mbr"
    return None


# ---- GPT --------------------------------------------------------------------------------------------------

class Part:
    def __init__(self, n, type_guid, start, size, name):
        self.n, self.type_guid, self.start, self.size, self.name = n, type_guid, start, size, name
        self.end = start + size

    def label(self):
        return f"p{self.n}" + (f"[{self.name}]" if self.name else "")


def parse_gpt(head, where):
    if len(head) < 1024:
        _fail(where, "truncated GPT header")
    h = head[512:512 + 92]
    sig, _rev, hsize, hcrc = struct.unpack_from("<8sIII", h, 0)
    if sig != b"EFI PART" or not 92 <= hsize <= 512:
        _fail(where, "invalid GPT header (cannot inspect)")
    raw = bytearray(head[512:512 + hsize])
    raw[16:20] = b"\0\0\0\0"
    if zlib.crc32(bytes(raw)) & 0xFFFFFFFF != hcrc:
        _fail(where, "GPT header checksum mismatch (cannot inspect)")
    first_usable, last_usable = struct.unpack_from("<QQ", head, 512 + 40)
    ent_lba, nent, esize, ecrc = struct.unpack_from("<QIII", head, 512 + 72)
    if esize < 128 or esize > 512 or esize % 8 or not 0 < nent <= 1024:
        _fail(where, "unsupported GPT entry geometry")
    off, total = ent_lba * SECTOR, nent * esize
    if off + total > len(head):
        _fail(where, "GPT entry array outside the inspected range")
    tbl = head[off:off + total]
    if zlib.crc32(tbl) & 0xFFFFFFFF != ecrc:
        _fail(where, "GPT entry array checksum mismatch (cannot inspect)")
    parts = []
    for i in range(nent):
        e = tbl[i * esize:(i + 1) * esize]
        if e[:16] == b"\0" * 16:
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        if not (first_usable <= first <= last <= last_usable):
            _fail(where, f"GPT partition {i + 1} out of range")
        name = e[56:128].decode("utf-16-le", "replace").split("\0")[0]
        name = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:24]
        guid = str(uuid.UUID(bytes_le=bytes(e[:16])))
        size = (last - first + 1) * SECTOR
        if size > MAX_PART_BYTES:
            _fail(where, f"partition {i + 1} exceeds the {MAX_PART_BYTES >> 30} GiB inspection bound")
        parts.append(Part(i + 1, guid, first * SECTOR, size, name))
        if len(parts) > MAX_PARTITIONS:
            _fail(where, "too many partitions")
    if not parts:
        _fail(where, "GPT with no partitions (cannot inspect)")
    parts.sort(key=lambda p: p.start)
    for a, b in zip(parts, parts[1:]):
        if b.start < a.end:
            _fail(where, f"GPT partitions {a.n} and {b.n} overlap")
    return parts


# ---- extraction ---------------------------------------------------------------------------------------------

def _need(tool, where):
    if not shutil.which(tool):
        raise HossfabError(ASSEMBLY, f"missing required host tool(s): {tool} (needed to inspect {where})")


def _limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE_BYTES, MAX_FILE_BYTES))
    os.setsid()


POLL = 0.05

# ---- kernel-enforced extraction destination ----------------------------------------------------------------------
# Extractor output AND its diagnostic spool must live on an explicitly provisioned Linux tmpfs, so the KERNEL (not polling)
# bounds aggregate bytes and inodes. The admin mounts it; the builder stays unprivileged and never mounts or uses sudo:
#   mount -t tmpfs -o size=16g,nr_inodes=1000000,nodev,nosuid,noexec,mode=1777 tmpfs /path/to/extract-root
#   export HOSSFAB_EXTRACT_ROOT=/path/to/extract-root
# There is no default and no fallback: a missing/unsafe/unbounded root refuses BEFORE any extractor is launched (exit 6).
EXTRACT_ROOT_ENV = "HOSSFAB_EXTRACT_ROOT"
ROOT_MAX_BYTES = 16 << 30
ROOT_MAX_INODES = 1_000_000
_MOUNTINFO = "/proc/self/mountinfo"


def _unesc(s):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _mount_entry(path):
    """(fstype, per-mount options, super options) of the LAST mountinfo entry whose mount point is exactly `path`."""
    found = None
    with open(_MOUNTINFO, encoding="utf-8", errors="replace") as f:
        for line in f:
            left, sep, right = line.partition(" - ")
            fl = left.split()
            rt = right.split()
            if not sep or len(fl) < 6 or len(rt) < 3:
                continue
            if _unesc(fl[4]) == path:
                found = (rt[0], set(fl[5].split(",")), set(rt[2].split(",")))
    return found


def verify_extract_root():
    """Return the verified extraction root, or raise HossfabError(SCAN) with a sanitized, actionable message.
    Checks (all must hold): env set; absolute, no symlink components; is exactly a mount point; the mount's fstype is
    tmpfs; per-mount options nosuid,nodev,noexec; explicit size= and nr_inodes= superblock options; statvfs capacity
    <= ROOT_MAX_BYTES and inode count <= ROOT_MAX_INODES (an unlimited tmpfs reports far more); directory usable
    by the unprivileged scanner."""
    raw = os.environ.get(EXTRACT_ROOT_ENV, "")
    hint = (f"set {EXTRACT_ROOT_ENV} to an admin-provisioned tmpfs mount point "
            f"(mount -t tmpfs -o size=16g,nr_inodes={ROOT_MAX_INODES},nodev,nosuid,noexec tmpfs <dir>)")
    if not raw:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} is not set; filesystem extraction needs a kernel-bounded destination ({hint})")
    if not os.path.isabs(raw) or "\0" in raw:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} must be an absolute path ({hint})")
    if os.path.realpath(raw) != os.path.normpath(raw):
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} must not contain symlinks or be non-normalised")
    path = os.path.normpath(raw)
    try:
        st = os.lstat(path)
        ent = _mount_entry(path)
        vfs = os.statvfs(path)
    except OSError as e:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} cannot be inspected ({type(e).__name__})")
    if not stat.S_ISDIR(st.st_mode):
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} is not a directory")
    if ent is None:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} is not itself a mount point ({hint})")
    fstype, mopts, sopts = ent
    if fstype != "tmpfs":
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} is a {fstype[:20]} mount, not tmpfs")
    missing = [o for o in ("nosuid", "nodev", "noexec") if o not in mopts]
    if missing:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} mount lacks option(s): {','.join(missing)}")
    names = {o.split("=", 1)[0] for o in sopts}
    if "size" not in names or "nr_inodes" not in names:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} tmpfs must set explicit size= and nr_inodes= ({hint})")
    cap = vfs.f_blocks * vfs.f_frsize
    if not 0 < cap <= ROOT_MAX_BYTES:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} capacity {cap} bytes is not within 1..{ROOT_MAX_BYTES}")
    if not 0 < vfs.f_files <= ROOT_MAX_INODES:
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} inode limit {vfs.f_files} is not within 1..{ROOT_MAX_INODES}")
    if not os.access(path, os.W_OK | os.X_OK):
        _fail("extract-root", f"{EXTRACT_ROOT_ENV} is not writable by the scanner user")
    return path


def _check_not_exhausted(private, where):
    """A tmpfs that ran out of space/inodes may have silently truncated an extraction: treat exhaustion as failure."""
    v = os.statvfs(private)
    if v.f_bavail == 0 or v.f_ffree == 0:
        _fail(where, "extraction destination was exhausted (byte or inode quota reached); cannot inspect completely")


def _usage(top, where):
    """(entries, bytes) currently under `top`. Stops and fails as soon as either aggregate budget is exceeded, so one
    pass is itself bounded. Bytes are max(apparent size, allocated blocks): hard links that an extractor expands into
    separate files are each counted."""
    entries = total = 0
    stack = [top]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except PermissionError:
            try:
                os.chmod(d, 0o700)
                it = os.scandir(d)
            except OSError:
                continue
        except OSError:
            continue
        with it:
            for e in it:
                entries += 1
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    stack.append(e.path)
                elif stat.S_ISREG(st.st_mode):
                    total += max(st.st_size, st.st_blocks * 512)
                if entries > MAX_FILES or total > MAX_EXTRACT_BYTES:
                    _fail(where, "filesystem exceeds the extraction bound (cannot inspect)")
    return entries, total


def _kill_group(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except OSError:
        pass
    if p.poll() is None:
        p.kill()
    p.wait()


def _validate_stderr(errf, benign):
    """Validate the COMPLETE spooled stderr incrementally (constant memory, one bounded line at a time).
    -> (unexpected_lines (first 5, truncated), tail_text). With benign=None nothing is validated, only the tail kept."""
    size = os.fstat(errf.fileno()).st_size
    bad = []
    if benign is not None:
        errf.seek(0)
        while True:
            line = errf.readline(STDERR_LINE_MAX + 1)
            if not line:
                break
            complete = line.endswith(b"\n")
            text = line.rstrip(b"\n").decode("utf-8", "replace")
            if not complete and len(line) > STDERR_LINE_MAX:
                bad.append("overlong diagnostic line")
                while True:   # discard the remainder of the overlong line
                    rest = errf.readline(STDERR_LINE_MAX)
                    if not rest or rest.endswith(b"\n"):
                        break
            elif text.strip() and not any(rx.fullmatch(text) for rx in benign):
                bad.append(text[:200])
            if len(bad) >= 5:
                break
    errf.seek(max(0, size - STDERR_REPORT))
    return bad, errf.read(STDERR_REPORT).decode("utf-8", "replace")


def _run(argv, where, dest=None, benign=None, spool=None):
    """Run an extractor in its own process group. -> (rc, stderr_tail, unexpected_stderr_lines).

    The hard bound on aggregate bytes and inodes is the kernel-enforced tmpfs that `dest` and `spool` live on
    (verify_extract_root); the extractor gets ENOSPC at the limit. Polling `dest` every POLL seconds (early kill), the
    per-file RLIMIT_FSIZE and the timeout are defense in depth only. CPU/memory are not bounded beyond the timeout.
    stderr is spooled to an anonymous temp file whose size is polled against MAX_STDERR_BYTES (exceeding it fails
    closed); with `benign` given, every stderr line is validated after exit, so a genuine error after any number of
    permitted warnings is still seen. Killed and reaped on timeout, overflow or any error."""
    with tempfile.TemporaryFile(dir=spool) as errf:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errf, preexec_fn=_limits)
        try:
            deadline = time.monotonic() + EXTRACT_TIMEOUT
            while True:
                try:
                    p.wait(timeout=POLL)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if time.monotonic() >= deadline:
                    _fail(where, f"{argv[0]} timed out after {EXTRACT_TIMEOUT}s (cannot inspect)")
                if os.fstat(errf.fileno()).st_size > MAX_STDERR_BYTES:
                    _fail(where, f"{argv[0]} diagnostics exceed {MAX_STDERR_BYTES >> 20} MiB (cannot inspect)")
                if dest is not None:
                    _usage(dest, where)
            if dest is not None:
                _usage(dest, where)
            if os.fstat(errf.fileno()).st_size > MAX_STDERR_BYTES:
                _fail(where, f"{argv[0]} diagnostics exceed {MAX_STDERR_BYTES >> 20} MiB (cannot inspect)")
            bad, tail = _validate_stderr(errf, benign)
            return p.returncode, tail, bad
        finally:
            _kill_group(p)   # also reaps stragglers left in the group


def _extract(kind, img, dest, where, spool=None):
    os.makedirs(dest)
    if kind == "ext":
        _need("debugfs", where)
        rc, err, bad = _run(["debugfs", "-R", f'rdump / "{dest}"', img], where, dest, benign=_DEBUGFS_BENIGN, spool=spool)
        if rc != 0 or bad:
            _fail(where, "ext filesystem cannot be inspected: " + (bad[0][:120] if bad else f"debugfs exit {rc}"))
    elif kind == "squashfs":
        _need("unsquashfs", where)
        rc, err, _ = _run(["unsquashfs", "-no-progress", "-no-xattrs", "-f", "-d", os.path.join(dest, "fs"), img], where, dest, spool=spool)
        if rc != 0:
            _fail(where, f"squashfs cannot be inspected (unsquashfs exit {rc}: {err.strip()[:120]})")
    elif kind == "vfat":
        _need("7z", where)
        rc, err, _ = _run(["7z", "x", "-y", "-snld", f"-o{dest}", img], where, dest, spool=spool)
        if rc != 0:
            _fail(where, f"vfat cannot be inspected (7z exit {rc})")
    elif kind == "btrfs":
        _need("btrfs", where)
        rc, err, _ = _run(["btrfs", "restore", "-S", img, dest], where, dest, spool=spool)
        if rc != 0:
            _fail(where, f"btrfs cannot be inspected (btrfs restore exit {rc}: {err.strip()[:120]})")
    elif kind == "erofs":
        _need("fsck.erofs", where)
        rc, err, _ = _run(["fsck.erofs", f"--extract={dest}", img], where, dest, spool=spool)
        if rc != 0:
            _fail(where, f"erofs cannot be inspected (fsck.erofs exit {rc})")
    else:  # pragma: no cover
        _fail(where, f"no extractor for {kind}")


def _normalise(top):
    """Make an extracted tree readable/removable (extractors preserve mode bits such as 000)."""
    for root, dirs, files in os.walk(top):
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
        for d in dirs:
            p = os.path.join(root, d)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass


def _regular_files(top, where):
    count = total = 0
    stack = [top]
    while stack:
        d = stack.pop()
        os.chmod(d, 0o700)
        with os.scandir(d) as it:
            ents = sorted(it, key=lambda e: e.name)
        for e in ents:
            st = e.stat(follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                stack.append(e.path)
            elif stat.S_ISREG(st.st_mode):
                # Extractors preserve mode bits (e.g. 000). Make this extracted REGULAR file owner-readable so it is
                # genuinely scanned (not skipped or swallowed as PermissionError). lstat said regular, we are in private scratch.
                if not st.st_mode & 0o400:
                    os.chmod(e.path, st.st_mode | 0o600, follow_symlinks=False)
                count += 1
                total += st.st_size
                if count > MAX_FILES or total > MAX_EXTRACT_BYTES:
                    _fail(where, "filesystem exceeds the extraction bound (cannot inspect)")
                yield e.path, st


def _rmtree(path):
    if os.path.lexists(path):
        _normalise(path)
        shutil.rmtree(path, ignore_errors=True)


# ---- driver -------------------------------------------------------------------------------------------------------

class _Chain:
    """Sequential reader: already-read head bytes, then the rest of the stream."""

    def __init__(self, head, stream):
        self.buf, self.s = memoryview(head), stream

    def read(self, n):
        if len(self.buf):
            out, self.buf = bytes(self.buf[:n]), self.buf[n:]
            return out
        return self.s.read(n)


class _Raw:
    """Raw-bytes canary/pattern search over everything that streams through (same semantics as scan._scan_stream)."""

    def __init__(self, where, canaries, pat, check):
        self.where, self.canaries, self.pat, self.check, self.tail = where, canaries, pat, check, b""

    def feed(self, chunk):
        data = self.tail + chunk
        self.check(data, self.where, self.canaries, self.pat)
        self.tail = data[-256:]


def read_head(stream, n=HEAD):
    buf = b""
    while len(buf) < n:
        c = stream.read(n - len(buf))
        if not c:
            break
        buf += c
    return buf


def scan_disk_or_fs(kind, head, stream, where, canaries, depth, tmp, pat, scan_file, check_bytes, charge=None):
    """kind from classify(). scan_file(path, where, canaries, depth, tmp, pat) is the recursive file scanner and
    check_bytes(data, where, canaries, pat) raises Finding on a hit.

    Storage contract: partition/filesystem carves (part.img/fs.img) live in a private 0700 directory on the VERIFIED
    kernel-bounded extraction tmpfs (same as extractor output), never in ordinary scratch. Every non-zero block is
    charged (charge=(charge(path, n), release(path)), the shared scanner scratch budget) BEFORE it is written; all-zero blocks become
    holes, which tmpfs does not charge, but their logical size is bounded by MAX_PART_BYTES (checked before any write
    and before truncate). Refuses (exit 6) before reading the image if no verified root is configured."""
    root = verify_extract_root()
    work = tempfile.mkdtemp(dir=root, prefix="disk-")
    global _CHARGE
    old_charge, _CHARGE = _CHARGE, charge
    try:
        seq = _Chain(head, stream)
        raw = _Raw(where, canaries, pat, check_bytes)
        try:
            if isinstance(kind, tuple):
                _scan_bare_fs(kind[1], seq, raw, work, where, canaries, depth, tmp, pat, scan_file)
            else:
                _scan_gpt(head, seq, raw, work, where, canaries, depth, tmp, pat, scan_file)
        except OSError as e:
            _fail(where, f"cannot inspect disk image ({type(e).__name__}: {e.strerror or e})")
    finally:
        _CHARGE = old_charge
        _rmtree(work)


_CHARGE = None


def _carve(seq, raw, out_path, size, where, counted):
    """Copy up to `size` bytes to a sparse file, raw-scanning as they pass. -> (bytes, nonzero).
    Non-zero blocks are charged to the shared budget before being written; holes cost nothing but are bounded by size."""
    if size > MAX_PART_BYTES + 1:
        _fail(where, "carve size exceeds the inspection bound")
    nonzero, got = False, 0
    with open(out_path, "wb") as out:
        while got < size:
            chunk = seq.read(min(READ, size - got))
            if not chunk:
                break
            raw.feed(chunk)
            counted(len(chunk))
            for i in range(0, len(chunk), BLOCK):
                blk = chunk[i:i + BLOCK]
                if blk.count(0) == len(blk):
                    out.seek(len(blk), os.SEEK_CUR)
                else:
                    if _CHARGE is not None:
                        _CHARGE[0](out_path, len(blk))   # budget check BEFORE the write
                    out.write(blk)
                    nonzero = True
            got += len(chunk)
        out.truncate(got)
    return got, nonzero


def _release_carve(path):
    if _CHARGE is not None:
        _CHARGE[1](path)
    elif os.path.exists(path):
        os.unlink(path)


def _inspect_fs(kind, img, work, label, where, canaries, depth, tmp, pat, scan_file):
    root = verify_extract_root()   # refuse BEFORE any extractor is launched
    private = tempfile.mkdtemp(dir=root, prefix="x-")   # generated name, mode 0700, on the bounded tmpfs
    dest = os.path.join(private, "out")
    try:
        _extract(kind, img, dest, f"{where}:{label}", spool=private)
        _check_not_exhausted(private, f"{where}:{label}")
        _normalise(dest)
        for path, _st in _regular_files(dest, f"{where}:{label}"):
            rel = os.path.relpath(path, dest)
            scan_file(path, f"{where}:{label}:/{rel}", canaries, depth + 1, tmp, pat)
    finally:
        _rmtree(private)


def _scan_bare_fs(kind, seq, raw, work, where, canaries, depth, tmp, pat, scan_file):
    img = os.path.join(work, "fs.img")
    total = [0]

    def counted(n):
        total[0] += n
        if total[0] > MAX_PART_BYTES:
            _fail(where, f"filesystem image exceeds the {MAX_PART_BYTES >> 30} GiB inspection bound")

    try:
        _carve(seq, raw, img, MAX_PART_BYTES + 1, where, counted)
        _inspect_fs(kind, img, work, "fs", where, canaries, depth, tmp, pat, scan_file)
    finally:
        _release_carve(img)


def _scan_gpt(head, seq, raw, work, where, canaries, depth, tmp, pat, scan_file):
    parts = parse_gpt(head, where)
    total = [0]

    def counted(n):
        total[0] += n
        if total[0] > MAX_IMAGE_BYTES:
            _fail(where, f"image exceeds the {MAX_IMAGE_BYTES >> 30} GiB inspection bound")

    pos = 0
    for p in parts:
        # gap before the partition (protective MBR, GPT, padding): raw scan only
        while pos < p.start:
            chunk = seq.read(min(READ, p.start - pos))
            if not chunk:
                _fail(where, f"truncated image before partition {p.n} (cannot inspect)")
            raw.feed(chunk)
            counted(len(chunk))
            pos += len(chunk)
        img = os.path.join(work, "part.img")
        try:
            got, nonzero = _carve(seq, raw, img, p.size, where, counted)
            if got != p.size:
                _fail(where, f"truncated image inside partition {p.n} (cannot inspect)")
            pos += got
            if not nonzero:
                continue
            with open(img, "rb") as f:
                phead = read_head(f, HEAD)
            t = fs_type(phead)
            if t is None:
                if p.type_guid in RAW_OK and _unsupported_fs(phead) is None:
                    if _starts_container(phead) or _zero_led_archive(img, phead):
                        # a recognised supported container at the START of the partition (or after an empty-tar
                        # zero prefix, same bounded rule as a standalone file) is inspected recursively (or fails
                        # closed); arbitrary embedded/slack encodings are NOT searched for.
                        scan_file(img, f"{where}:{p.label()}", canaries, depth + 1, tmp, pat)
                    continue  # otherwise raw boot/hash bytes: raw-scanned only
                u = _unsupported_fs(phead)
                _fail(where, f"partition {p.label()} (type {p.type_guid}) holds "
                      f"{'an unsupported ' + u + ' filesystem' if u else 'unrecognised data'}; cannot inspect")
            _inspect_fs(t, img, work, p.label(), where, canaries, depth, tmp, pat, scan_file)
        finally:
            _release_carve(img)
    # trailing bytes (backup GPT): raw scan, bounded
    while True:
        chunk = seq.read(READ)
        if not chunk:
            break
        raw.feed(chunk)
        counted(len(chunk))
