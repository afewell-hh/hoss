"""#83 connection-lifetime ownership experiment (TEST ONLY; no production code, no SSH, no credentials, no listener).

Question: can a dedicated per-connection supervisor, acting as a Linux child subreaper, attribute an orphaned descendant to its
connection so that a slot is released only after the whole owned tree is reaped?

The supervisor is a forked child of the test process that sets PR_SET_CHILD_SUBREAPER on ITSELF only; the unittest runner's own
child handling is never changed and the runner never waits on anything but the supervisor it created. Tree:

    test process --(socketpair)--> supervisor (subreaper) -> worker (exits early) -> grandchild (benign, blocks on a pipe)

Every process has an independent alarm() lifetime, every wait has a monotonic deadline, unused inherited descriptors are closed, and the
only signal ever sent is SIGKILL to a supervisor pid this test created and has not yet reaped (cleanup only).
NOT capacity evidence: nothing here bounds task counts or speaks to D3/D5 or production readiness.
"""
import ctypes
import errno
import json
import os
import select
import signal
import socket
import sys
import time
import unittest

LINUX = sys.platform.startswith("linux")
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37
WORKER_STATUS = 7
SUP_LIFETIME = 30
WORKER_LIFETIME = 10
GRAND_LIFETIME = 20
STEP = 10.0          # deadline for each normal handshake step (monotonic seconds)


class SlotTable:
    """Single-slot reservation; release only with the matching token."""

    def __init__(self):
        self.token = None
        self.n = 0

    def reserve(self):
        if self.token is not None:
            return None
        self.n += 1
        self.token = object()
        return self.token

    def release(self, token):
        if token is None or token is not self.token:
            raise ValueError("stale or foreign release")
        self.token = None


def close_except(keep):
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd not in keep:
            try:
                os.close(fd)
            except OSError:
                pass


class Lines:
    """Newline-delimited JSON over a stream socket/fd with monotonic deadlines."""

    def __init__(self, fd):
        self.fd, self.buf = fd, b""

    def get(self, timeout):
        end = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = end - time.monotonic()
            if left <= 0:
                return "timeout"
            if not select.select([self.fd], [], [], left)[0]:
                return "timeout"
            d = os.read(self.fd, 4096)
            if not d:
                return "eof"
            self.buf += d
        line, _, self.buf = self.buf.partition(b"\n")
        return json.loads(line)


def put(fd, obj):
    os.write(fd, (json.dumps(obj) + "\n").encode())


def set_subreaper():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        return False
    v = ctypes.c_int(0)
    return libc.prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(v), 0, 0, 0) == 0 and v.value == 1


def _worker(hold_r, wr_w, keep_extra):
    """Direct worker: starts one grandchild, waits until it is alive, reports its pid, then exits WORKER_STATUS leaving it behind."""
    code = 99
    try:
        signal.alarm(WORKER_LIFETIME)
        gr_r, gr_w = os.pipe()
        g = os.fork()
        if g == 0:
            try:
                signal.alarm(GRAND_LIFETIME)
                close_except({0, 1, 2, hold_r, gr_w})
                put(gr_w, {"gpid": os.getpid()})
                os.close(gr_w)
                os.read(hold_r, 1)          # blocks until the supervisor closes the hold pipe (EOF) or the alarm fires
                os._exit(0)
            finally:
                os._exit(98)
        os.close(gr_w)
        os.close(hold_r)
        m = Lines(gr_r).get(STEP)
        if isinstance(m, dict):
            put(wr_w, m)
            code = WORKER_STATUS
    finally:
        os._exit(code)


def _supervisor(ctl, mode):
    code = 97
    try:
        signal.alarm(SUP_LIFETIME)
        close_except({0, 1, 2, ctl})
        ok = set_subreaper()
        put(ctl, {"subreaper": ok})
        if not ok:
            code = 4
            return
        hold_r, hold_w = os.pipe()
        wr_r, wr_w = os.pipe()
        w = os.fork()
        if w == 0:
            os.close(hold_w)
            os.close(wr_r)
            os.close(ctl)
            _worker(hold_r, wr_w, None)
        os.close(hold_r)
        os.close(wr_w)
        m = Lines(wr_r).get(STEP)
        os.close(wr_r)
        if not isinstance(m, dict):
            code = 5
            return
        gpid = m["gpid"]
        _, wst = os.waitpid(w, 0)                                     # the direct worker's real wait status
        worker_exit = os.WEXITSTATUS(wst) if os.WIFEXITED(wst) else None
        nohang = os.waitpid(-1, os.WNOHANG)                           # live adopted child: (0, 0), NOT ECHILD
        child_nohang = os.waitpid(gpid, os.WNOHANG)
        put(ctl, {"workers": 1, "worker_exit": worker_exit, "nohang_zero": nohang == (0, 0), "child_live": child_nohang == (0, 0)})
        cmd = Lines(ctl).get(STEP + 5)
        if mode == "crash":
            code = 9
            return
        if mode == "silent" or not (isinstance(cmd, dict) and cmd.get("cmd") == "release"):
            time.sleep(SUP_LIFETIME)
            return
        os.close(hold_w)                                              # cooperative release: grandchild sees EOF and exits
        _, gst = os.waitpid(gpid, 0)
        try:
            os.waitpid(-1, os.WNOHANG)
            echild = False
        except ChildProcessError as e:
            echild = e.errno == errno.ECHILD
        put(ctl, {"ack": True, "grand_exit": os.WEXITSTATUS(gst) if os.WIFEXITED(gst) else None, "echild": echild})
        code = 0
    except BaseException:
        code = 96
    finally:
        os._exit(code)


class Conn:
    def __init__(self, table, mode="ok"):
        self.table, self.mode = table, mode
        self.token = table.reserve()                                  # reserve BEFORE any process exists
        if self.token is None:
            raise RuntimeError("slot busy")
        self.pid, self.reaped, self.status, self.sock = None, False, None, None
        try:
            parent, child = socket.socketpair()
            pid = os.fork()
            if pid == 0:
                parent.close()
                _supervisor(child.detach(), mode)                     # never returns
            child.close()
            self.pid, self.sock = pid, parent
            self.rd = Lines(parent.fileno())
        except BaseException:
            self.cleanup()
            raise

    def reap(self, block=True):
        if self.pid is None or self.reaped:
            return
        p, st = os.waitpid(self.pid, 0 if block else os.WNOHANG)
        if p:
            self.reaped, self.status = True, st

    def cleanup(self):
        """Test cleanup only: SIGKILL the supervisor THIS test created (if unreaped), reap it, close the channel. Never releases the slot."""
        if self.pid is not None and not self.reaped:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                self.reap()
            except ChildProcessError:
                self.reaped = True
        if self.sock is not None:
            self.sock.close()
            self.sock = None


class SlotLogic(unittest.TestCase):
    def test_single_slot_rules(self):
        t = SlotTable()
        a = t.reserve()
        self.assertIsNotNone(a)
        self.assertIsNone(t.reserve())
        with self.assertRaises(ValueError):
            t.release(object())
        t.release(a)
        with self.assertRaises(ValueError):
            t.release(a)
        self.assertIsNotNone(t.reserve())
        self.assertEqual(t.n, 2)


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc/self/fd are Linux primitives")
class SubreaperLifetime(unittest.TestCase):
    def conn(self, table, mode="ok"):
        c = Conn(table, mode)
        self.addCleanup(c.cleanup)
        return c

    def handshake(self, c):
        m = c.rd.get(STEP)
        self.assertEqual(m, {"subreaper": True}, "required Linux primitive unavailable: PR_SET_CHILD_SUBREAPER")
        t = c.rd.get(STEP)
        self.assertIsInstance(t, dict, t)
        return t

    def test_primitive_available_in_isolated_child(self):
        t = SlotTable()
        c = self.conn(t)
        self.assertEqual(c.rd.get(STEP), {"subreaper": True})

    def test_full_lifecycle_release_only_after_ack_and_reap(self):
        table = SlotTable()
        c = self.conn(table)
        tree = self.handshake(c)
        self.assertEqual(tree["workers"], 1)
        self.assertEqual(tree["worker_exit"], WORKER_STATUS)          # direct worker's real wait status
        self.assertTrue(tree["nohang_zero"])                          # WNOHANG returned 0, not ECHILD
        self.assertTrue(tree["child_live"])                           # adopted grandchild still alive
        # direct-worker exit alone does not free the slot; early reuse is refused and creates nothing
        self.assertIsNone(table.reserve())
        with self.assertRaises(RuntimeError):
            Conn(table)
        self.assertEqual(table.n, 1)
        os.write(c.sock.fileno(), b'{"cmd": "release"}\n')
        ack = c.rd.get(STEP)
        self.assertEqual(ack, {"ack": True, "grand_exit": 0, "echild": True})   # known child reaped, real ECHILD
        self.assertIsNone(table.reserve(), "ack alone must not free the slot")
        c.reap()                                                      # supervisor itself must be reaped by the parent
        self.assertTrue(os.WIFEXITED(c.status) and os.WEXITSTATUS(c.status) == 0)
        table.release(c.token)
        fresh = table.reserve()
        self.assertIsNotNone(fresh)
        self.assertEqual(table.n, 2)

    def _no_false_release(self, mode, ack_wait):
        table = SlotTable()
        c = self.conn(table, mode)
        self.handshake(c)
        os.write(c.sock.fileno(), b'{"cmd": "release"}\n')
        r = c.rd.get(ack_wait)
        self.assertIn(r, ("eof", "timeout"))                          # no acknowledgment
        self.assertIsNone(table.reserve())                            # slot stays held: no false release
        self.assertEqual(table.n, 1)
        return table, c

    def test_crash_does_not_release(self):
        table, c = self._no_false_release("crash", STEP)
        c.reap()
        self.assertFalse(os.WIFEXITED(c.status) and os.WEXITSTATUS(c.status) == 0)
        self.assertIsNone(table.reserve())

    def test_missing_ack_deadline_does_not_release(self):
        t0 = time.monotonic()
        table, c = self._no_false_release("silent", 1.0)
        self.assertLess(time.monotonic() - t0, 5)
        c.cleanup()                                                   # bounded, owned-child cleanup
        self.assertTrue(c.reaped)
        self.assertIsNone(table.reserve())                            # cleanup never frees the slot either


if __name__ == "__main__":
    unittest.main()
