#!/usr/bin/env python3
"""#83 standalone, NON-DISCOVERED probe (name does not match test*.py; never imported by `make test`). NOT run by the implementer.

    cd appliance/tests && HOSS_LOOP_PROBE=1 python3 probe_home_loop.py        # lead opt-in, disposable GitHub-hosted Linux x86_64 runner, root

Question answered: with the REAL LinuxLoopObserver and REAL cleanup_report, is the staged parent image retained while a loop device is
attached to it, and is its release credited (and the file deleted) only after the final close?

Exactly one attach of one free loop device, read-only, autoclear, configured atomically (LOOP_CONFIGURE) on a read-only backing descriptor.
No mount, no format, no detach ioctl, no retry, no udev change, no child process, no external command, no container/docker/k3s/SSH, no
argument. Python stdlib + the existing fixture helpers only. Every descriptor this script opens is closed in `finally`; closing the loop
descriptor is the ONLY release path (AUTOCLEAR). Another attachment is never opened for write or touched.
On any uncertainty the backing files are PRESERVED and a fixed code is printed (never a path, errno text, traceback or raw output).
Outcome lines: `phase <name> ok` or `FAIL <code>`; exit 0 only if every phase passed.
"""
import os
import platform
import signal
import stat
import struct
import sys

LOOP_CTL_GET_FREE = 0x4C82
LOOP_CONFIGURE = 0x4C0A
LOOP_GET_STATUS64 = 0x4C05
LO_FLAGS_READ_ONLY = 1
LO_FLAGS_AUTOCLEAR = 4
WANT_FLAGS = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR
SIZE = 1 << 20
LOOP_MAJOR = 7
INFO = struct.Struct("<QQQQQIIII64s64s32s2Q")      # struct loop_info64 (232 bytes)
CONFIG_SIZE = 8 + INFO.size + 64                   # struct loop_config: fd, block_size, info, reserved[8]


class Fail(Exception):
    """Carries only a fixed code."""


def phase(name):
    print(f"phase {name} ok", flush=True)


def _on_term(_sig, _frm):
    raise Fail("terminated")


def run():
    if os.environ.get("HOSS_LOOP_PROBE") != "1":
        raise Fail("not_opted_in")
    if len(sys.argv) != 1:
        raise Fail("arguments_not_allowed")
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise Fail("not_linux_x86_64")
    if os.geteuid() != 0:
        raise Fail("not_root")
    try:
        import test_jumpbox_topology_runtime as T
    except Exception:
        raise Fail("helpers_unavailable")

    import tempfile
    fx = tempfile.mkdtemp(prefix="hossjb-loopprobe-")        # private (0700), fresh, owned; deliberately never removed except by cleanup_report
    tracked = []
    observer = T.LinuxLoopObserver()
    ctl_fd = loop_fd = back_fd = -1
    try:
        # 1. complete baseline (before anything is created): a complete observation is required
        base = observer()
        if not isinstance(base, dict) or base.get("complete") is not True:
            reason = observer.last_missing
            raise Fail("baseline_" + reason if reason in T.MISSING_CODES else "baseline_incomplete")
        phase("baseline")

        # 2. stage the REAL parent image, then size it to exactly 1 MiB on the SAME owned inode
        try:
            path, ident = T.stage_home_image(fx, tracked)
        except (ValueError, OSError):
            raise Fail("stage_failed")
        if tracked != [ident] or ident in [tuple(e) for e in base["entries"]]:
            raise Fail("baseline_unclean")
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino) != ident or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise Fail("stage_identity_changed")
            os.ftruncate(fd, SIZE)
            if os.fstat(fd).st_size != SIZE or os.fstat(fd).st_ino != ident[2]:
                raise Fail("size_failed")
        finally:
            os.close(fd)
        phase("stage")

        # 3. one free loop device, exact block node 7:N, one atomic read-only+autoclear configure on a read-only backing descriptor
        import fcntl
        ctl_fd = os.open("/dev/loop-control", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        n = fcntl.ioctl(ctl_fd, LOOP_CTL_GET_FREE)
        if type(n) is not int or n < 0 or n > T.MAX_LOOP_NUMBER:
            raise Fail("free_loop_invalid")
        loop_fd = os.open(f"/dev/loop{n}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
        lst = os.fstat(loop_fd)
        if not stat.S_ISBLK(lst.st_mode) or (os.major(lst.st_rdev), os.minor(lst.st_rdev)) != (LOOP_MAJOR, n):
            raise Fail("loop_node_invalid")
        back_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        bst = os.fstat(back_fd)
        if (os.major(bst.st_dev), os.minor(bst.st_dev), bst.st_ino) != ident:
            raise Fail("backing_identity_changed")
        info = INFO.pack(0, 0, 0, 0, 0, 0, 0, 0, WANT_FLAGS, b"", b"", b"", 0, 0)
        cfg = struct.pack("<II", back_fd, 0) + info + bytes(64)
        assert len(cfg) == CONFIG_SIZE
        try:
            fcntl.ioctl(loop_fd, LOOP_CONFIGURE, cfg)
        except OSError:
            raise Fail("configure_failed")                    # no fallback, no retry
        os.close(back_fd)
        back_fd = -1
        phase("attach")

        # 4. kernel status: both flags and the exact backing identity
        buf = bytearray(INFO.size)
        try:
            fcntl.ioctl(loop_fd, LOOP_GET_STATUS64, buf, True)
        except OSError:
            raise Fail("status_failed")
        if T.decode_status64(buf, n) != ident:
            raise Fail("status_identity_mismatch")
        if INFO.unpack(bytes(buf))[8] & WANT_FLAGS != WANT_FLAGS:
            raise Fail("status_flags_missing")
        phase("verify_status")

        # 5. the real observer sees the attachment exactly once
        held = observer()
        if not isinstance(held, dict) or held.get("complete") is not True:
            raise Fail("held_observation_incomplete")
        if [tuple(e) for e in held["entries"]].count(ident) != 1:
            raise Fail("held_identity_not_observed")
        phase("observe_held")

        # 6. real cleanup_report with the real observer and an explicit no-container reaper: must refuse and retain the file
        class NoContainerReaper:
            def reap(self):
                return {"removed": {}, "errors": [], "remaining": {}, "verified_absent": True}
        rep = T.cleanup_report(True, NoContainerReaper(), fx, tracked_backing=tracked, observe_loops=observer)
        if not isinstance(rep, dict) or "loop_backing_still_attached" not in rep.get("errors", []) or rep.get("loop_release_verified") is not False:
            raise Fail("held_not_refused")
        if rep.get("private_dir_removed") is not False or rep.get("verified_absent") is not False or not os.path.isfile(path):
            raise Fail("held_file_not_retained")
        kept = os.stat(path, follow_symlinks=False)
        if (not stat.S_ISREG(kept.st_mode) or kept.st_nlink != 1 or kept.st_size != SIZE
                or (os.major(kept.st_dev), os.minor(kept.st_dev), kept.st_ino) != ident):
            raise Fail("retained_identity_changed")
        phase("refuse_held")

        # 7. final close (autoclear is the only release path), then ONE fresh positive observation inside cleanup_report and deletion
        os.close(loop_fd)
        loop_fd = -1
        phase("close")
        rep = T.cleanup_report(True, NoContainerReaper(), fx, tracked_backing=tracked, observe_loops=observer)
        if (not isinstance(rep, dict) or rep.get("errors") or rep.get("loop_release_verified") is not True
                or rep.get("private_dir_removed") is not True or rep.get("verified_absent") is not True or os.path.exists(fx)):
            raise Fail("release_not_credited")
        phase("release_verified")
    finally:
        for f in (back_fd, loop_fd, ctl_fd):
            if f >= 0:
                try:
                    os.close(f)
                except OSError:
                    pass


def main():
    signal.signal(signal.SIGTERM, _on_term)
    try:
        run()
    except Fail as e:
        print(f"FAIL {e.args[0]}", flush=True)
        return 1
    except BaseException:
        print("FAIL unexpected", flush=True)
        return 1
    print("PASS", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
