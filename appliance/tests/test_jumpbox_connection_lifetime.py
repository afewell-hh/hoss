"""#83 connection-lifetime ownership experiment (TEST ONLY; no production code, no SSH, no credentials, no listener).

Question: can a dedicated per-connection supervisor, acting as a Linux child subreaper, attribute an orphaned descendant to its
connection so that a slot is released only after the whole owned tree is reaped?

Per scenario the test process forks ONE isolated outer guard, which sets PR_SET_CHILD_SUBREAPER on itself and reports readiness BEFORE any
worker exists. The guard forks the per-connection supervisor (also a subreaper), waits for it with pidfd (no polling), reports its real
wait status, then drains its OWN tree with waitpid(-1) to ECHILD under a real deadline, even if the supervisor crashed or was aborted:

    test process --(guard channel)--> guard (subreaper) -> supervisor (subreaper; own channel to the test process)
                                                              -> worker (exits early) -> grandchild (benign, blocks on a pipe)

The unittest runner never becomes a subreaper and never makes a wildcard wait: it reaps only the guard it forked. The guard's drain
result is recorded separately from supervisor success. The slot has ONE guarded completion path (Conn.complete): it releases only for the
current token, only on a valid success ack (exact clean grandchild status + ECHILD), a normal zero supervisor exit reported by its parent
(the guard), and the guard reaped by the test; every incomplete/timed-out/invalid/failed outcome stays held, also through cleanup.
Every process has an independent alarm() lifetime, every wait has a monotonic deadline, unused inherited descriptors are closed, and the
only signal ever sent is SIGKILL to a pid this test (or its guard) created and has not yet reaped.
NOT capacity evidence: nothing here bounds task counts or speaks to D3/D5 or production readiness.
"""
import collections
import ctypes
import errno
import json
import math
import os
import select
import selectors
import signal
import socket
import sys
import time
import unittest
from unittest import mock

LINUX = sys.platform.startswith("linux") and hasattr(os, "pidfd_open")
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37
WORKER_STATUS = 7
SUP_LIFETIME = 30
WORKER_LIFETIME = 10
GRAND_LIFETIME = 20
STEP = 10.0          # deadline for each normal handshake step (monotonic seconds)
DRAIN = 10.0         # deadline for the guard to drain its own tree to ECHILD
FINAL = 10.0         # bounded final reap after a missed drain deadline (children also have independent alarm lifetimes)
DRAIN_WAIT = DRAIN + FINAL + STEP   # how long the test waits for the guard's drain message: both drain phases plus a handshake step


def lifetime_secs(*parts):
    """signal.alarm() accepts only an int: the positive whole-second lifetime for the sum of `parts`, rounded UP (never reduces margin)."""
    return max(1, math.ceil(sum(parts)))


GUARD_LIFETIME = lifetime_secs(SUP_LIFETIME, DRAIN, FINAL, 20)   # supervisor lifetime + both drain phases + margin (int seconds)
EXPECTED_ACK = {"ack": True, "grand_exit": 0, "echild": True}


def evidence_ok(e):
    """Strict success evidence: exact valid ack, integer supervisor wait status of a normal zero exit, the guard's own successful wait
    status (normal zero exit), guard drained to ECHILD."""
    if not isinstance(e, dict) or set(e) != {"ack", "sup_status", "guard_status", "reaped", "drain"}:
        return False
    a, st, gst = e["ack"], e["sup_status"], e["guard_status"]
    return (isinstance(a, dict) and set(a) == {"ack", "grand_exit", "echild"} and a["ack"] is True
            and type(a["grand_exit"]) is int and a["grand_exit"] == 0 and a["echild"] is True
            and type(st) is int and os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0
            and type(gst) is int and os.WIFEXITED(gst) and os.WEXITSTATUS(gst) == 0     # guard's own actual normal zero wait status
            and e["reaped"] is True and e["drain"] == "echild")


class SlotTable:
    """Single-slot reservation. The ONLY way to free it is complete(token, evidence); there is no token-only release."""

    def __init__(self):
        self.token = None
        self.n = 0

    def reserve(self):
        if self.token is not None:
            return None
        self.n += 1
        self.token = object()
        return self.token

    def complete(self, token, evidence):
        """Wrong/stale/None token: ValueError (slot untouched). Right token but blank/invalid/unsuccessful evidence: False, still held."""
        if token is None or token is not self.token:
            raise ValueError("stale or foreign completion token")
        if not evidence_ok(evidence):
            return False
        self.token = None
        return True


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


def put_safe(fd, obj):
    try:
        put(fd, obj)
    except OSError:
        pass


def set_subreaper():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        return False
    v = ctypes.c_int(0)
    return libc.prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(v), 0, 0, 0) == 0 and v.value == 1


def _worker(hold_r, wr_w):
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
        if mode == "primitive":                                       # primitive-only: no worker tree is launched
            code = 0
            return
        hold_r, hold_w = os.pipe()
        wr_r, wr_w = os.pipe()
        w = os.fork()
        if w == 0:
            os.close(hold_w)
            os.close(wr_r)
            os.close(ctl)
            _worker(hold_r, wr_w)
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
        grand_exit = os.WEXITSTATUS(gst) if os.WIFEXITED(gst) else None
        if mode == "noack_clean":                                     # clean exit, never acknowledges
            code = 0
            return
        if mode == "badack":                                          # invalid acknowledgment, then clean exit
            put(ctl, {"ack": True, "grand_exit": 1, "echild": False})
            code = 0
            return
        put(ctl, {"ack": True, "grand_exit": grand_exit, "echild": echild})
        code = 3 if mode == "ack_bad_exit" else 0                     # valid ack, then (optionally) a failing exit
    except BaseException:
        code = 96
    finally:
        os._exit(code)


def _drain(deadline=DRAIN, final=FINAL):
    """Guard-only: reap every child of THIS (subreaper) process to ECHILD. No signal is sent and no alarm is touched: the owned children
    end by their own independent alarm lifetimes. Phase 1 has `deadline`; if it is missed the result stays "timeout" and a bounded final
    reap (`final`) still tries to reach the terminal ECHILD. Returns (result, n_reaped, final_result)."""
    n = 0

    def phase(limit):
        nonlocal n
        end = time.monotonic() + limit
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return True
            if pid:
                n += 1
                continue
            if time.monotonic() >= end:
                return False
            time.sleep(0.02)
    if phase(deadline):
        return "echild", n, "echild"
    fin = "echild" if phase(final) else "timeout"                     # run the final phase FIRST so n includes what it reaped
    return "timeout", n, fin


def _drain_probe(wfd):
    """Isolated test-owned helper: forces the initial drain deadline against ITS OWN short-lived child, then proves terminal ECHILD."""
    code = 97
    try:
        signal.alarm(GUARD_LIFETIME)
        c = os.fork()
        if c == 0:
            try:
                signal.alarm(WORKER_LIFETIME)
                close_except({0, 1, 2})
                time.sleep(1.0)
                os._exit(0)
            finally:
                os._exit(98)
        t0 = time.monotonic()
        res, n, fin = _drain(0.2, 8.0)
        elapsed = time.monotonic() - t0
        try:
            os.waitpid(-1, os.WNOHANG)
            terminal = False
        except ChildProcessError as e:
            terminal = e.errno == errno.ECHILD
        put_safe(wfd, {"res": res, "n": n, "final": fin, "terminal_echild": terminal, "elapsed": elapsed})
        code = 0
    except BaseException:
        code = 96
    finally:
        os._exit(code)


def _kill(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _guard(gch, sch, mode):
    """Outer isolated subreaper for ONE scenario. Alive (and reporting so) before the supervisor or any worker forks."""
    code, pid, reaped, drained = 97, None, False, False
    try:
        signal.alarm(GUARD_LIFETIME)
        close_except({0, 1, 2, gch, sch})
        ok = set_subreaper()
        put_safe(gch, {"guard_subreaper": ok})
        if not ok:
            code = 4
            return
        pid = os.fork()
        if pid == 0:
            try:
                os.setpgid(0, 0)
                os.close(gch)
                _supervisor(sch, mode)
            finally:
                os._exit(95)
        try:
            os.setpgid(pid, pid)
        except OSError:
            pass
        os.close(sch)
        pfd = os.pidfd_open(pid)
        buf, listen = b"", True
        while True:
            r = select.select([pfd] + ([gch] if listen else []), [], [])[0]
            if pfd in r:
                break
            d = os.read(gch, 4096)
            if not d:                                                 # test process vanished: do not leave the tree running
                listen = False
                _kill(pid)
                continue
            buf += d
            while b"\n" in buf:
                line, _, buf = buf.partition(b"\n")
                try:
                    c = json.loads(line).get("cmd")
                except Exception:
                    c = None
                if c == "abort":
                    _kill(pid)
                elif c == "probe":
                    alive = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
                    put_safe(gch, {"alive": alive})
        _, st = os.waitpid(pid, 0)
        reaped = True
        put_safe(gch, {"sup_status": st})
        res, n, fin = _drain()
        drained = True
        put_safe(gch, {"drain": res, "extra": n, "final": fin})
        code = 0 if res == "echild" else 2
    except BaseException:
        code = 96
    finally:
        try:
            if pid:
                if not reaped:
                    _kill(pid)
                    try:
                        os.waitpid(pid, 0)
                    except ChildProcessError:
                        pass
                if not drained:
                    _drain()
        except BaseException:
            pass
        os._exit(code)


class Conn:
    def __init__(self, table, mode="ok"):
        self.table, self.mode = table, mode
        self.token = table.reserve()                                  # reserve BEFORE any process exists
        if self.token is None:
            raise RuntimeError("slot busy")
        self.pid, self.reaped, self.status = None, False, None       # reaped = bookkeeping (never wait on this pid again); status = PROOF
        self.guard_waited = False                                     # True only after a waitpid on the guard actually returned a status
        self.sock = self.gsock = None
        self.g, self.ack, self.released = {}, None, False
        try:
            gp, gc = socket.socketpair()
            sp, sc = socket.socketpair()
            pid = os.fork()
            if pid == 0:
                gp.close()
                sp.close()
                _guard(gc.detach(), sc.detach(), mode)                # never returns
            gc.close()
            sc.close()
            self.pid, self.gsock, self.sock = pid, gp, sp
            self.rd, self.gd = Lines(sp.fileno()), Lines(gp.fileno())
        except BaseException:
            self.cleanup()
            raise

    # ---- channels ------------------------------------------------------------------------------------------------------------
    def recv(self, timeout):
        """Next message from the supervisor; an ack is recorded as this connection's terminal message."""
        m = self.rd.get(timeout)
        if isinstance(m, dict) and "ack" in m:
            self.ack = m
        return m

    def send(self, obj):
        put(self.sock.fileno(), obj)

    def guard_get(self, key, timeout=STEP):
        end = time.monotonic() + timeout
        while key not in self.g:
            m = self.gd.get(max(end - time.monotonic(), 0.001))
            if not isinstance(m, dict):
                return m
            self.g.update(m)
        return self.g[key]

    def sup_alive(self):
        """Nonblocking liveness proof from the supervisor's parent (guard): waitid(WNOHANG|WNOWAIT) saw no exit."""
        self.g.pop("alive", None)
        put(self.gsock.fileno(), {"cmd": "probe"})
        v = self.guard_get("alive")
        if type(v) is not bool:                                       # "eof"/"timeout"/anything else is a failed guard, never "alive"
            raise AssertionError(f"guard gave no boolean liveness answer: {v!r}")
        return v

    def sup_status(self):
        """The supervisor's actual integer wait status as reported by its parent (the guard); anything else fails explicitly."""
        v = self.guard_get("sup_status")
        if type(v) is not int:
            raise AssertionError(f"guard reported no integer supervisor wait status: {v!r}")
        return v

    @property
    def sup_exit(self):
        st = self.g.get("sup_status")
        return os.WEXITSTATUS(st) if type(st) is int and os.WIFEXITED(st) else None

    # ---- the guard process owned by THIS test (the only child the runner ever waits for) ---------------------------------------
    def reap(self, timeout=STEP * 2):
        if self.pid is None or self.reaped:
            return True
        pfd = os.pidfd_open(self.pid)
        try:
            ready = select.select([pfd], [], [], timeout)[0]
        finally:
            os.close(pfd)
        if not ready:
            return False
        self.reaped = True                                            # bookkeeping first: never wait on this pid twice (it may be recycled)
        try:
            _, st = os.waitpid(self.pid, 0)
        except ChildProcessError:
            return True                                               # no wait status: stays unproven, completion evidence will fail
        self.status, self.guard_waited = st, True
        return True

    def finish(self):
        """Collect the supervisor's wait status and the guard's drain result, then reap the guard."""
        self.sup_status()
        d = self.guard_get("drain", DRAIN_WAIT)
        if "drain" not in self.g or d not in ("echild", "timeout"):   # a LOCAL read timeout/eof is no drain report; a REPORTED timeout stays one
            raise AssertionError(f"guard reported no drain result: {d!r}")
        if not self.reap():
            raise AssertionError("guard did not exit")

    # ---- the one guarded completion path (delegates to SlotTable.complete; there is no token-only release) -----------------------
    def complete(self, token):
        """Free the slot iff `token` is this live connection's reservation AND SlotTable accepts the full success evidence."""
        if self.released or token is not self.token:
            raise ValueError("stale or foreign completion token")
        ev = {"ack": self.ack, "sup_status": self.g.get("sup_status"), "guard_status": self.status if self.guard_waited else None,
              "reaped": self.guard_waited, "drain": self.g.get("drain")}
        if not self.table.complete(self.token, ev):
            return False
        self.released = True
        return True

    def cleanup(self):
        """Test cleanup only: abort the guard's supervisor, let the guard drain its own tree, reap ONLY the guard. Never releases the slot."""
        try:
            self._cleanup_guard()
        finally:
            for name in ("sock", "gsock"):                            # sockets are closed even if the bounded reap itself raised
                s = getattr(self, name)
                if s is not None:
                    setattr(self, name, None)
                    s.close()

    def _cleanup_guard(self):
        if self.pid is not None and not self.reaped:
            if self.gsock is not None:
                try:
                    put(self.gsock.fileno(), {"cmd": "abort"})
                    self.guard_get("drain", DRAIN_WAIT)
                except OSError:
                    pass                                              # a reset/closed channel is never proof of anything: fall through to the bounded reap
            if not self.reap(STEP):
                try:
                    os.kill(self.pid, signal.SIGKILL)                 # last resort: the helper this test created
                except ProcessLookupError:
                    pass
                self.reaped = True
                try:
                    os.waitpid(self.pid, 0)                           # cleanup bookkeeping only: never recorded as completion proof
                except ChildProcessError:
                    pass


def good_evidence():
    return {"ack": dict(EXPECTED_ACK), "sup_status": 0, "guard_status": 0, "reaped": True, "drain": "echild"}


class SlotLogic(unittest.TestCase):
    """Portable (no Linux primitives): the only way to free the slot is SlotTable.complete(token, evidence)."""

    def test_no_token_only_release_exists(self):
        self.assertFalse(hasattr(SlotTable, "release"))

    def test_blank_and_unsuccessful_evidence_keep_the_slot(self):
        bad = [None, {}, {"ack": None}, dict(good_evidence(), ack=None), dict(good_evidence(), sup_status=None),
               dict(good_evidence(), sup_status="eof"), dict(good_evidence(), sup_status=True), dict(good_evidence(), sup_status=3 << 8),
               dict(good_evidence(), sup_status=9), dict(good_evidence(), reaped=False), dict(good_evidence(), reaped=1),
               dict(good_evidence(), drain="timeout"), dict(good_evidence(), drain=None),
               dict(good_evidence(), ack={"ack": True, "grand_exit": 1, "echild": False}),
               dict(good_evidence(), ack={"ack": True, "grand_exit": 0, "echild": True, "x": 1}),
               dict(good_evidence(), ack={"ack": 1, "grand_exit": 0, "echild": True}),
               dict(good_evidence(), extra=1), dict(good_evidence(), guard_status=None), dict(good_evidence(), guard_status=9),
               dict(good_evidence(), guard_status=1 << 8), dict(good_evidence(), guard_status=True), dict(good_evidence(), guard_status="eof"),
               {k: v for k, v in good_evidence().items() if k != "guard_status"}]
        for i, ev in enumerate(bad):
            with self.subTest(i=i):
                t = SlotTable()
                a = t.reserve()
                self.assertIs(t.complete(a, ev), False)
                self.assertIs(t.token, a)
                self.assertIsNone(t.reserve())
                self.assertEqual(t.n, 1)

    def test_wrong_and_none_token_rejected_even_with_good_evidence(self):
        t = SlotTable()
        a = t.reserve()
        for tok in (object(), None):
            with self.assertRaises(ValueError):
                t.complete(tok, good_evidence())
        self.assertIs(t.token, a)

    def test_success_frees_and_stale_token_cannot_touch_a_fresh_reservation(self):
        t = SlotTable()
        a = t.reserve()
        self.assertIsNone(t.reserve())
        self.assertIs(t.complete(a, good_evidence()), True)
        self.assertIsNone(t.token)
        fresh = t.reserve()
        self.assertIsNotNone(fresh)
        self.assertEqual(t.n, 2)
        with self.assertRaises(ValueError):
            t.complete(a, good_evidence())                            # stale token + valid evidence against a live fresh reservation
        self.assertIs(t.token, fresh)
        self.assertIsNone(t.reserve())


class LifetimeAndCleanupLogic(unittest.TestCase):
    """Portable (no Linux primitives, no real processes): alarm lifetimes are valid ints; cleanup is bounded and never counts a reset as proof."""

    def test_lifetimes_are_positive_integers_that_never_shrink_the_margin(self):
        self.assertIs(type(GUARD_LIFETIME), int)
        self.assertGreater(GUARD_LIFETIME, 0)
        self.assertGreaterEqual(GUARD_LIFETIME, SUP_LIFETIME + DRAIN + FINAL + 20)    # sufficient: supervisor + both drain phases + margin
        self.assertGreater(GUARD_LIFETIME, SUP_LIFETIME + DRAIN + FINAL)
        self.assertEqual(lifetime_secs(70.0), 70)
        self.assertEqual(lifetime_secs(70.01), 71)                                     # rounds UP
        self.assertEqual(lifetime_secs(0.2), 1)
        self.assertEqual(lifetime_secs(0), 1)
        for v in (lifetime_secs(DRAIN, FINAL), lifetime_secs(SUP_LIFETIME, DRAIN, FINAL, 20.5)):
            self.assertIs(type(v), int)

    @unittest.skipUnless(hasattr(signal, "alarm"), "signal.alarm unavailable")
    def test_guard_lifetime_is_accepted_by_signal_alarm(self):
        # the exact failure seen in CI: alarm(float) raised TypeError before any readiness. Armed then immediately cancelled.
        try:
            signal.alarm(GUARD_LIFETIME)
        finally:
            signal.alarm(0)

    def _fake_conn(self, guard_get_exc=None, reap_result=False):
        class Sock:
            def __init__(self):
                self.closed = False

            def fileno(self):
                return 99

            def close(self):
                self.closed = True
        c = object.__new__(Conn)
        c.pid, c.reaped, c.status, c.guard_waited = 424242, False, None, False
        c.sock, c.gsock, c.g = Sock(), Sock(), {}
        sock, gsock = c.sock, c.gsock
        c.guard_get = mock.Mock(side_effect=guard_get_exc)
        c.reap = mock.Mock(return_value=reap_result)
        return c, sock, gsock

    def test_cleanup_survives_connection_reset_and_still_reaps_once_and_closes(self):
        mod = sys.modules[__name__]
        for where in ("put", "guard_get"):
            with self.subTest(where):
                c, sock, gsock = self._fake_conn(guard_get_exc=ConnectionResetError(errno.ECONNRESET, "reset") if where == "guard_get" else None)
                put_exc = ConnectionResetError(errno.ECONNRESET, "reset") if where == "put" else None
                with mock.patch.object(mod, "put", side_effect=put_exc), mock.patch.object(os, "kill") as kill, \
                        mock.patch.object(os, "waitpid", return_value=(424242, 0)) as wp:
                    c.cleanup()
                kill.assert_called_once_with(424242, signal.SIGKILL)   # bounded owned-guard fallback when the channel is dead
                self.assertEqual(wp.call_count, 1)                     # exactly one wait on the owned guard
                self.assertTrue(c.reaped)
                self.assertFalse(c.guard_waited)                       # cleanup bookkeeping: never completion proof
                self.assertIsNone(c.status)
                self.assertNotIn("drain", c.g)                         # a reset is not a drain report
                self.assertTrue(sock.closed and gsock.closed)
                self.assertIsNone(c.sock)
                self.assertIsNone(c.gsock)

    def test_cleanup_closes_sockets_even_if_the_bounded_reap_raises(self):
        c, sock, gsock = self._fake_conn()
        c.reap = mock.Mock(side_effect=OSError(errno.EBADF, "boom"))
        with mock.patch.object(sys.modules[__name__], "put"):
            with self.assertRaises(OSError):
                c.cleanup()
        self.assertTrue(sock.closed and gsock.closed)

    def test_cleanup_does_not_wait_again_when_already_reaped(self):
        c, sock, gsock = self._fake_conn()
        c.reaped = True
        with mock.patch.object(os, "waitpid") as wp, mock.patch.object(os, "kill") as kill:
            c.cleanup()
        wp.assert_not_called()
        kill.assert_not_called()
        self.assertTrue(sock.closed and gsock.closed)


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER, pidfd and /proc/self/fd are Linux primitives")
class SubreaperLifetime(unittest.TestCase):
    def conn(self, table, mode="ok"):
        c = Conn(table, mode)
        self.addCleanup(c.cleanup)
        return c

    def handshake(self, c):
        self.assertIs(c.guard_get("guard_subreaper"), True, "outer guard must be a live subreaper before any worker forks")
        m = c.recv(STEP)
        self.assertEqual(m, {"subreaper": True}, "required Linux primitive unavailable: PR_SET_CHILD_SUBREAPER")
        t = c.recv(STEP)
        self.assertIsInstance(t, dict, t)
        self.assertEqual(t["workers"], 1)
        self.assertEqual(t["worker_exit"], WORKER_STATUS)             # direct worker's real wait status
        self.assertTrue(t["nohang_zero"])                             # WNOHANG returned 0, not ECHILD
        self.assertTrue(t["child_live"])                              # adopted grandchild still alive
        return t

    def held(self, table, c):
        """The slot is still held: current token cannot be re-reserved and the table is unchanged."""
        self.assertIsNone(table.reserve())
        self.assertEqual(table.n, 1)
        self.assertIs(table.token, c.token)

    def assert_drain(self, c, extra):
        self.assertEqual(c.g.get("drain"), "echild")                  # outer cleanup result, separate from supervisor success
        self.assertEqual(c.g.get("extra"), extra)

    # ---- primitive only: no worker tree --------------------------------------------------------------------------------------
    def test_primitive_available_in_isolated_child(self):
        table = SlotTable()
        c = self.conn(table, "primitive")
        self.assertIs(c.guard_get("guard_subreaper"), True)
        self.assertEqual(c.recv(STEP), {"subreaper": True})
        self.assertEqual(c.recv(STEP), "eof")                         # nothing else was launched
        c.finish()
        self.assertEqual(c.sup_exit, 0)
        self.assert_drain(c, 0)                                       # no worker tree existed to drain
        self.assertFalse(c.complete(c.token))                         # no ack: never released
        self.held(table, c)

    # ---- success path: the same completion path is exercised at every stage --------------------------------------------------
    def test_full_lifecycle_release_only_after_ack_status_and_reap(self):
        table = SlotTable()
        c = self.conn(table)
        self.handshake(c)
        # direct-worker exit alone does not free the slot; early reuse is refused and creates nothing
        self.assertFalse(c.complete(c.token))                         # before acknowledgment
        self.assertIsNone(table.reserve())
        with self.assertRaises(RuntimeError):
            Conn(table)
        self.assertEqual(table.n, 1)
        c.send({"cmd": "release"})
        self.assertEqual(c.recv(STEP), EXPECTED_ACK)                  # known child reaped, real ECHILD
        self.assertFalse(c.complete(c.token), "ack alone must not free the slot")            # after ack, before status/reap
        self.assertIs(type(c.sup_status()), int)
        self.assertFalse(c.complete(c.token), "supervisor status without parent reap must not free the slot")
        self.guard_drain_then_reap(c)
        self.held_before_complete(table, c)
        self.assertTrue(c.complete(c.token))                          # after success
        fresh = table.reserve()
        self.assertIsNotNone(fresh)
        self.assertEqual(table.n, 2)
        with self.assertRaises(ValueError):                           # stale token: this connection already completed
            c.complete(c.token)
        with self.assertRaises(ValueError):
            c.complete(object())                                      # foreign token
        self.assertIs(table.token, fresh)                             # the fresh reservation is untouched
        self.assert_drain(c, 0)

    def guard_drain_then_reap(self, c):
        self.assertEqual(c.guard_get("drain"), "echild")
        self.assertTrue(c.reap())
        self.assertEqual(c.sup_exit, 0)

    def held_before_complete(self, table, c):
        self.assertIsNone(table.reserve())
        self.assertEqual(table.n, 1)

    # ---- failure / incomplete outcomes: all stay held, including through cleanup ---------------------------------------------
    def _release(self, mode):
        table = SlotTable()
        c = self.conn(table, mode)
        self.handshake(c)
        c.send({"cmd": "release"})
        return table, c

    def _finish_held(self, table, c, extra):
        c.finish()
        self.assertFalse(c.complete(c.token))
        self.held(table, c)
        c.cleanup()
        self.assertTrue(c.reaped)
        self.assertFalse(c.complete(c.token))
        self.held(table, c)
        self.assert_drain(c, extra)

    def test_crash_does_not_release(self):
        table, c = self._release("crash")
        self.assertEqual(c.recv(STEP), "eof")                         # channel closed by the dying supervisor, not a timeout
        self.assertIsNone(c.ack)
        c.finish()
        self.assertEqual(c.sup_exit, 9)                               # normal exit status 9, not a signal
        self._finish_held(table, c, 1)                                # its adopted grandchild was drained by the outer guard

    def test_missing_ack_deadline_does_not_release(self):
        t0 = time.monotonic()
        table, c = self._release("silent")
        self.assertEqual(c.recv(1.0), "timeout")                      # must be a timeout: neither ack nor EOF
        self.assertIs(c.sup_alive(), True)                            # nonblocking wait: supervisor is still running before cleanup
        self.assertIsNone(c.ack)
        self.assertFalse(c.complete(c.token))
        self.held(table, c)
        self.assertLess(time.monotonic() - t0, 5)                     # upper deadline preserved
        c.cleanup()                                                   # abort + owned-tree drain + guard reap, bounded
        self.assertTrue(c.reaped)
        self.assertEqual(c.sup_exit, None)                            # killed by the abort, no normal exit
        self.assertFalse(c.complete(c.token))
        self.held(table, c)
        self.assert_drain(c, 1)

    def test_clean_exit_without_ack_does_not_release(self):
        table, c = self._release("noack_clean")
        self.assertEqual(c.recv(STEP), "eof")
        c.finish()
        self.assertEqual(c.sup_exit, 0)                               # clean exit alone is not success
        self.assertIsNone(c.ack)
        self._finish_held(table, c, 0)

    def test_invalid_ack_does_not_release(self):
        table, c = self._release("badack")
        self.assertEqual(c.recv(STEP), {"ack": True, "grand_exit": 1, "echild": False})
        c.finish()
        self.assertEqual(c.sup_exit, 0)
        self._finish_held(table, c, 0)

    def test_valid_ack_then_nonzero_exit_does_not_release(self):
        table, c = self._release("ack_bad_exit")
        self.assertEqual(c.recv(STEP), EXPECTED_ACK)                  # a valid acknowledgment alone is not success
        c.finish()
        self.assertEqual(c.sup_exit, 3)
        self._finish_held(table, c, 0)

    # ---- guard wait proof: bookkeeping is not proof; no retry of a possibly recycled pid -------------------------------------------
    def _until_guard_exit(self):
        table = SlotTable()
        c = self.conn(table)
        self.handshake(c)
        c.send({"cmd": "release"})
        self.assertEqual(c.recv(STEP), EXPECTED_ACK)
        c.sup_status()
        self.assertEqual(c.guard_get("drain", DRAIN_WAIT), "echild")
        return table, c

    def test_guard_wait_failure_or_abnormal_guard_status_never_releases(self):
        cases = {"echild": ChildProcessError(errno.ECHILD, "no child"), "signal9": 9, "exit1": 1 << 8}
        for label, fault in cases.items():
            with self.subTest(label):
                table, c = self._until_guard_exit()
                real = os.waitpid
                if isinstance(fault, int):
                    kw = dict(side_effect=lambda pid, fl, st=fault: (pid, st))
                else:
                    kw = dict(side_effect=fault)
                try:
                    try:
                        with mock.patch.object(os, "waitpid", **kw) as wp:
                            self.assertTrue(c.reap())
                            self.assertTrue(c.reaped)                 # bookkeeping only
                            self.assertTrue(c.reap())                 # must NOT wait again on a pid that may be recycled
                            self.assertEqual(wp.call_count, 1)
                    finally:
                        # Outside the mock, even if an assertion above failed: the mock consumed the wait, so if the connection is marked
                        # reaped the REAL guard is still an uncollected zombie that this test owns (no recycle possible while it is
                        # a zombie). Collect it exactly once. If it is not marked reaped, cleanup() below really reaps it instead.
                        if c.reaped:
                            try:
                                real(c.pid, 0)
                            except ChildProcessError:
                                pass
                    if label == "echild":
                        self.assertFalse(c.guard_waited)
                    self.assertFalse(c.complete(c.token), label)
                    self.held(table, c)
                finally:
                    c.cleanup()                                       # runs on failure too; skips the guard wait when already collected
                self.assertFalse(c.complete(c.token), label)
                self.held(table, c)

    def test_successful_guard_wait_releases_control(self):
        table, c = self._until_guard_exit()
        self.assertTrue(c.reap())
        self.assertTrue(c.guard_waited)
        self.assertEqual(c.status, 0)
        self.assertTrue(c.complete(c.token))
        self.assertIsNone(table.token)

    def test_finish_requires_an_actual_drain_message(self):
        table = SlotTable()
        c = self.conn(table, "primitive")
        with mock.patch.object(c, "sup_status", return_value=0), mock.patch.object(c, "guard_get", return_value="timeout"):
            with self.assertRaises(AssertionError):                   # a local read timeout is not a reported drain timeout
                c.finish()
        self.assertNotIn("drain", c.g)
        self.assertFalse(c.complete(c.token))
        self.held(table, c)
        # a REPORTED drain timeout is accepted by finish but stays a failure for completion
        table2 = SlotTable()
        c2 = self.conn(table2, "primitive")
        c2.g["drain"] = "timeout"
        with mock.patch.object(c2, "sup_status", return_value=0), mock.patch.object(c2, "guard_get", return_value="timeout"):
            c2.finish()
        self.assertFalse(c2.complete(c2.token))
        self.held(table2, c2)

    def test_foreign_and_stale_tokens_are_rejected(self):
        table = SlotTable()
        c = self.conn(table, "primitive")
        with self.assertRaises(ValueError):
            c.complete(object())
        with self.assertRaises(ValueError):
            c.complete(None)
        self.held(table, c)

    # ---- outer subreaper drains the owned tree when the test aborts early (exception path) -----------------------------------
    def test_cleanup_after_incomplete_connection_drains_owned_tree(self):
        table = SlotTable()
        c = self.conn(table)
        self.handshake(c)                                             # supervisor + worker + adopted grandchild are all live
        c.cleanup()                                                   # as an exception in the test body would trigger
        self.assertTrue(c.reaped)
        self.assertEqual(c.g.get("drain"), "echild")
        self.assertEqual(c.g.get("extra"), 1)                         # the orphaned grandchild was reaped by the outer guard
        self.assertFalse(c.complete(c.token))
        self.held(table, c)

    # ---- forced initial drain deadline against a test-owned child (isolated helper; the runner never wildcard-waits) ----------------
    def test_forced_drain_deadline_keeps_timeout_then_reaches_terminal_echild(self):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            _drain_probe(w)                                           # never returns
        os.close(w)
        try:
            m = Lines(r).get(STEP * 2)
        finally:
            os.close(r)
            pfd = os.pidfd_open(pid)
            try:
                ready = select.select([pfd], [], [], STEP * 2)[0]
            finally:
                os.close(pfd)
            if not ready:                                             # last resort: only the helper this test created
                _kill(pid)
            _, st = os.waitpid(pid, 0)
        self.assertIsInstance(m, dict, m)
        self.assertEqual(m["res"], "timeout")                         # the missed initial deadline is preserved, not upgraded
        self.assertEqual(m["final"], "echild")                        # bounded final reap reached ECHILD
        self.assertIs(m["terminal_echild"], True)                     # confirmed by an independent nonblocking wait
        self.assertEqual(m["n"], 1)                                   # the child reaped by the FINAL phase is counted
        self.assertGreaterEqual(m["elapsed"], 0.2)
        self.assertLess(m["elapsed"], 8.0)
        self.assertTrue(os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, st)


def _load_broker():
    import importlib.util
    p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jumpbox", "image", "hoss_broker.py")
    spec = importlib.util.spec_from_file_location("hoss_broker_lifetime", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class _PreReserved:
    """Lets the existing Conn fixture run under a reservation the broker component already took: Conn's own reserve() returns that identity."""

    def __init__(self, res):
        self.res, self.given = res, False

    def reserve(self):
        if self.given:
            return None
        self.given = True
        return self.res


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER, pidfd and /proc/self/fd are Linux primitives")
class BrokerReservationWithRealSupervisor(unittest.TestCase):
    """Connects the REAL private-fixture owned supervisor (Conn: guard + subreaper supervisor + benign grandchild) to the ACTUAL
    broker.ConnectionReservations. Evidence is derived only from what the fixture really observed: the supervisor's ack/ECHILD result
    (-> terminal report) and the wait status its parent (the guard) collected (-> supervisor_exit). Benign children only; no listener, no SSH."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()

    def setUp(self):
        self.rs = self.B.ConnectionReservations(2)
        self.conns = []
        self.addCleanup(self.cleanup_all)

    def cleanup_all(self):
        for c in self.conns:
            c.cleanup()                                           # instrumentation only: never reports to the component

    def start(self, mode="ok"):
        def starter(res):
            c = Conn(_PreReserved(res), mode)
            self.conns.append(c)
            return c
        res, why = self.rs.reserve(starter)
        return res, why, (self.conns[-1] if res is not None and why is None else None)

    def handshake(self, c):
        self.assertIs(c.guard_get("guard_subreaper"), True)
        self.assertEqual(c.recv(STEP), {"subreaper": True})
        t = c.recv(STEP)
        self.assertIsInstance(t, dict, t)

    def terminal(self, c):
        """What the fixture actually proved about cleanup: valid ack + guard-reported drain to ECHILD (never assumed)."""
        clean = c.ack == EXPECTED_ACK and c.g.get("drain") == "echild"
        return {"terminal": True, "clean": clean, "remaining_children": 0 if clean else 1}

    def exit_status(self, c):
        """The supervisor wait status collected by its parent; None (unproven) unless the guard actually reported one."""
        st = c.g.get("sup_status")
        return st if type(st) is int else None

    def drive(self, c, mode):
        self.handshake(c)
        c.send({"cmd": "release"})
        if mode != "silent":
            c.recv(STEP)                                          # ack, or EOF for crash/noack_clean
        c.finish()

    def test_two_interleaved_real_supervisors_free_independently_in_both_orders(self):
        a, _, ca = self.start()
        b, _, cb = self.start()
        self.assertEqual(self.rs.held(), 2)
        n = len(self.conns)
        self.assertEqual(self.rs.reserve(lambda r: self.fail("starter invoked while full")), (None, "full"))
        self.assertEqual(len(self.conns), n)                      # nothing forked when full
        self.drive(ca, "ok")
        self.drive(cb, "ok")
        self.assertFalse(self.rs.terminal_report(a, ca, self.terminal(ca)))            # terminal first for a
        self.assertFalse(self.rs.supervisor_exit(b, cb, self.exit_status(cb)))     # exit first for b
        self.assertEqual(self.rs.held(), 2)                        # no cross-credit
        with self.assertRaises(ValueError):
            self.rs.supervisor_exit(a, cb, self.exit_status(cb))                   # wrong owner
        self.assertTrue(self.rs.supervisor_exit(a, ca, self.exit_status(ca)))
        self.assertEqual(self.rs.held(), 1)
        self.assertTrue(self.rs.terminal_report(b, cb, self.terminal(cb)))
        self.assertEqual(self.rs.held(), 0)
        with self.assertRaises(ValueError):                        # stale after completion
            self.rs.terminal_report(a, ca, self.terminal(ca))
        again, why, c3 = self.start()                              # the freed slots are reusable
        self.assertIsNone(why)
        self.assertIsNot(again, a)

    def test_real_wrong_source_and_duplicate_owner_are_rejected(self):
        a, _, ca = self.start()
        b, _, cb = self.start()
        self.drive(ca, "ok")
        self.drive(cb, "ok")
        for call in (lambda: self.rs.terminal_report(a, cb, self.terminal(ca)), lambda: self.rs.channel_eof(a, cb)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual((a.terminal, a.poisoned, b.terminal, b.poisoned), (None,) * 4)
        self.rs = self.B.ConnectionReservations(3)
        a, _, ca = self.start()
        dup, why = self.rs.reserve(lambda r: ca)                   # the live owner's handle again: held, original untouched
        self.assertEqual(why, "ambiguous")
        self.drive(ca, "ok")
        self.assertFalse(self.rs.terminal_report(a, ca, self.terminal(ca)))
        self.assertTrue(self.rs.supervisor_exit(a, ca, self.exit_status(ca)))
        self.assertEqual(self.rs.held(), 1)

    def _failure(self, mode):
        res, why, c = self.start(mode)
        self.assertIsNone(why)
        self.drive(c, mode)
        return res, c

    def test_real_failure_outcomes_never_free_the_slot(self):
        for mode in ("crash", "noack_clean", "badack", "ack_bad_exit"):
            with self.subTest(mode):
                self.rs = self.B.ConnectionReservations(1)
                res, c = self._failure(mode)
                term, st = self.terminal(c), self.exit_status(c)
                if mode in ("crash", "noack_clean"):
                    self.assertFalse(term["clean"])               # no ack: nothing proved cleanup
                    self.rs.channel_eof(res, c)                   # the report channel hit EOF without a report
                elif mode == "badack":
                    self.assertFalse(term["clean"])
                else:
                    self.assertTrue(term["clean"])                # valid ack but the supervisor then exited non-zero
                    self.assertEqual(c.sup_exit, 3)
                self.rs.terminal_report(res, c, term)
                if st is not None:
                    self.assertFalse(self.rs.supervisor_exit(res, c, st))
                self.assertEqual(self.rs.held(), 1)
                self.assertEqual(self.rs.reserve(lambda r: self.fail("starter invoked while held")), (None, "full"))

    def test_real_missing_ack_deadline_then_abort_never_frees(self):
        self.rs = self.B.ConnectionReservations(1)
        res, why, c = self.start("silent")
        self.handshake(c)
        c.send({"cmd": "release"})
        self.assertEqual(c.recv(1.0), "timeout")                   # neither ack nor EOF
        # nothing has been reported: still held
        self.assertEqual(self.rs.held(), 1)
        c.cleanup()                                                # abort + owned-tree drain + guard reap (instrumentation)
        st = self.exit_status(c)
        self.assertFalse(self.terminal(c)["clean"])                # no ack was ever received
        self.rs.terminal_report(res, c, self.terminal(c))
        if st is not None:
            self.assertFalse(self.rs.supervisor_exit(res, c, st))  # aborted: not a normal zero exit
        self.assertEqual(self.rs.held(), 1)

    def test_real_start_failure_is_ambiguous_not_freed(self):
        self.rs = self.B.ConnectionReservations(1)
        with mock.patch.object(os, "fork", side_effect=OSError(errno.EAGAIN, "fork")):
            res, why = self.rs.reserve(lambda r: Conn(_PreReserved(r), "ok"))
        self.assertEqual(why, "ambiguous")                         # a failed Conn() start is not proof that no child exists
        self.assertEqual(self.rs.held(), 1)
        self.assertEqual(self.rs.reserve(lambda r: self.fail("starter invoked while held")), (None, "full"))


def _open_fds():
    """Open descriptors of THIS process (the /proc listing's own descriptor is already closed when fstat is tried)."""
    out = []
    for n in os.listdir("/proc/self/fd"):
        try:
            os.fstat(int(n))
            out.append(int(n))
        except OSError:
            pass
    return sorted(out)


def _lib_worker(mode):
    """Benign worker body for the library supervisor. It runs in a process forked by the supervisor, so it may only see fds 0/1/2 and conn.
    "ok": report its descriptors, start ONE grandchild (blocks reading conn; alarm lifetime), exit 0 leaving the grandchild to be adopted.
    "nochild": report its descriptors, exit 0.  "fail": report its descriptors, exit 3."""
    def worker(conn):
        conn.settimeout(None)
        conn.sendall((json.dumps({"fds": _open_fds(), "conn": conn.fileno()}) + "\n").encode())
        if mode == "fail":
            return 3
        if mode == "ok":
            g = os.fork()
            if g == 0:
                try:
                    signal.alarm(GRAND_LIFETIME)
                    conn.sendall((json.dumps({"gpid": os.getpid()}) + "\n").encode())
                    conn.recv(16)                 # blocks until the test sends data or closes its end (EOF); the alarm is the backstop
                    os._exit(0)
                finally:
                    os._exit(98)
        return 0
    return worker


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc/self/fd are Linux primitives")
class LibrarySupervisorHandoff(unittest.TestCase):
    """Broker.handoff_connection -> hoss_broker.make_supervisor_spawn (the trusted child-side supervisor LIBRARY) on private socketpairs,
    driven through the real Broker.poll() (selector for the report pipe, exact-pid collector for the supervisor exit). The report frame is
    produced by the supervisor from what it really collected (direct worker status + adopted descendant + ECHILD), not by a fixture
    self-report. Benign children only; no SSH, listener or deployment. FIXTURE proof, not runtime acceptance. The runner never makes a
    wildcard wait (the broker is built without reap_orphans) and signals only SIGKILL to supervisor pids its own collector still owns."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()

    def setUp(self):
        self.socks, self.peers, self.brokers = [], [], []
        self.addCleanup(self.cleanup)
        self.new_broker(1)

    def new_broker(self, cap):
        self.table = self.B.ConnectionReservations(cap)
        ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(ls)
        self.b = self.B.Broker("unused", None, None, listener=ls, collector=self.B.SupervisorCollector(self.table))
        self.brokers.append(self.b)

    def cleanup(self):
        for p in self.peers:
            p.close()                               # EOF releases every grandchild (they exit 0); their alarm lifetime is the backstop
        left = 0
        for b in self.brokers:
            end = time.monotonic() + STEP
            while b.collector.pending() and time.monotonic() < end:
                b.poll(0.02)
            for pid in b.collector.pids():          # only supervisors this broker's collector still owns (unreaped)
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            end = time.monotonic() + STEP
            while b.collector.pending() and time.monotonic() < end:
                b.poll(0.02)
            left += b.collector.pending()
            b._report_close_all()
        for s in self.socks:
            s.close()
        for b in self.brokers:
            b.sel.close()
        self.assertEqual(left, 0, "a supervisor was not collected")

    def hand(self, worker, deadline=None):
        a, p = socket.socketpair()
        self.peers.append(p)
        res, why = self.b.handoff_connection(a, self.B.make_supervisor_spawn(worker, deadline))
        return res, why, Lines(p.fileno()), p

    def pump(self, cond, timeout=2 * STEP):
        end = time.monotonic() + timeout
        while not cond():
            if time.monotonic() >= end:
                return False
            self.b.poll(0.02)
        return True

    @staticmethod
    def ppid(pid):
        try:
            return int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            return None

    def watch(self):
        """Record every evidence event the broker delivers, with the held count right after it."""
        ev = []
        o_t, o_e = self.table.terminal_report, self.table.supervisor_exit

        def t(*a):
            r = o_t(*a)
            ev.append(("report", r, self.table.held(), a[2]))
            return r

        def e(*a):
            r = o_e(*a)
            ev.append(("exit", r, self.table.held(), a[2]))
            return r
        self.table.terminal_report, self.table.supervisor_exit = t, e
        return ev

    def test_frame_constant_is_exactly_the_clean_shape_and_bad_arguments_fork_nothing(self):
        rep, why = self.B.parse_report(self.B.SUPERVISOR_FRAME)
        self.assertEqual((rep, why), ({"terminal": True, "clean": True, "remaining_children": 0}, None))
        rs = self.B.ConnectionReservations(1)
        sup = object()
        res, _ = rs.reserve(lambda r: sup)
        rs.terminal_report(res, sup, rep)
        self.assertEqual(res.terminal, "clean")
        w = self.B.ReportWriter(-1)
        for args in ((object(), w, lambda c: 0, None), (object(), object(), lambda c: 0, None)):
            self.assertEqual(self.B._supervise(*args), self.B.SUP_SETUP)      # returns before any prctl/fork/close
        a, p = socket.socketpair()
        self.peers += [a, p]
        r, wfd = os.pipe()
        self.addCleanup(os.close, r)
        wr = self.B.ReportWriter(wfd)
        self.addCleanup(wr.close)
        for bad in (0, -1, "x"):
            self.assertEqual(self.B._supervise(a, wr, lambda c: 0, bad), self.B.SUP_SETUP)
        self.assertEqual(self.B._supervise(a, wr, "not callable", None), self.B.SUP_SETUP)

    def test_fork_failure_is_a_definite_no_child_and_frees_the_slot(self):
        a, p = socket.socketpair()
        self.peers.append(p)
        with mock.patch.object(os, "fork", side_effect=OSError(errno.EAGAIN, "fork")):
            out = self.b.handoff_connection(a, self.B.make_supervisor_spawn(_lib_worker("nochild")))
        self.assertEqual(out, (None, "no_child"))
        self.assertEqual(self.table.held(), 0)
        self.assertEqual(Lines(p.fileno()).get(STEP), "eof")

    def test_capacity_refusal_while_descendant_lives_then_report_and_exact_wait_before_reuse(self):
        res, why, ln, p = self.hand(_lib_worker("ok"))
        self.assertIsNone(why)
        sup = res.supervisor.pid
        m1, m2 = ln.get(STEP), ln.get(STEP)
        self.assertIsInstance(m1, dict, m1)
        self.assertIsInstance(m2, dict, m2)
        # descriptor hygiene: the worker saw ONLY 0/1/2 and the accepted socket (no report writer, no broker read end, nothing else)
        self.assertEqual(m1["fds"], sorted({0, 1, 2, m1["conn"]}))
        g = m2["gpid"]
        # the worker has exited and its orphaned child is ADOPTED by this connection's supervisor (the subreaper), not by the runner
        self.assertTrue(self.pump(lambda: self.ppid(g) == sup), "grandchild was not adopted by the supervisor")
        a2, p2 = socket.socketpair()
        self.peers.append(p2)
        self.assertEqual(self.b.handoff_connection(a2, lambda *x: self.fail("starter invoked while full")), (None, "full"))
        self.assertEqual(Lines(p2.fileno()).get(STEP), "eof")
        self.pump(lambda: False, 0.5)                                    # descriptor still alive: nothing may free the slot
        self.assertEqual(self.table.held(), 1)
        self.assertEqual(self.b.collector.pending(), 1)                  # the supervisor is still running (live descendant)
        self.assertEqual(self.ppid(g), sup)
        ev = self.watch()
        p.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: self.table.held() == 0), ev)
        self.assertEqual(sorted(e[0] for e in ev), ["exit", "report"])
        first, second = ev
        self.assertEqual((first[1], first[2]), (False, 1))               # either evidence alone never frees the slot
        self.assertEqual((second[1], second[2]), (True, 0))
        st = [e[3] for e in ev if e[0] == "exit"][0]
        self.assertTrue(os.WIFEXITED(st) and os.WEXITSTATUS(st) == self.B.SUP_OK, st)   # the supervisor's real wait status
        self.assertEqual([e[3] for e in ev if e[0] == "report"], [{"terminal": True, "clean": True, "remaining_children": 0}])
        self.assertIsNone(self.ppid(g))                                  # the adopted descendant was really collected
        self.assertEqual(self.b.collector.pending(), 0)
        # the slot is reusable only now
        res2, why2, ln2, p2b = self.hand(_lib_worker("nochild"))
        self.assertIsNone(why2)
        self.assertTrue(self.pump(lambda: self.table.held() == 0))

    def _held_without_frame(self, code, patch=None, deadline=None, mode="ok"):
        self.new_broker(1)
        import contextlib
        with (patch if patch is not None else contextlib.nullcontext()):
            res, why, ln, p = self.hand(_lib_worker(mode), deadline)
        self.assertIsNone(why)
        ev = self.watch()
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0), "supervisor never exited")
        self.pump(lambda: res.poisoned is not None, 2.0)
        st = [e[3] for e in ev if e[0] == "exit"]
        self.assertEqual(len(st), 1, ev)
        self.assertTrue(os.WIFEXITED(st[0]) and os.WEXITSTATUS(st[0]) == code, st)
        self.assertEqual([e for e in ev if e[0] == "report" and e[3] == {"terminal": True, "clean": True, "remaining_children": 0}], [])
        self.assertIsNone(res.terminal)                                  # nothing was ever claimed
        self.assertIsNotNone(res.poisoned)
        self.assertEqual(self.table.held(), 1)
        a3, p3 = socket.socketpair()
        self.peers.append(p3)
        self.assertEqual(self.b.handoff_connection(a3, lambda *x: self.fail("started while held")), (None, "full"))
        return res, ln

    def test_missed_explicit_deadline_with_live_descendant_gives_no_evidence(self):
        self.new_broker(1)
        res, why, ln, p = self.hand(_lib_worker("ok"), deadline=1.0)
        self.assertIsNone(why)
        g = [ln.get(STEP), ln.get(STEP)][1]["gpid"]
        ev = self.watch()
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0), "the explicit deadline did not end the supervisor")
        st = [e[3] for e in ev if e[0] == "exit"]
        self.assertEqual(len(st), 1)
        self.assertTrue(os.WIFEXITED(st[0]) and os.WEXITSTATUS(st[0]) == self.B.SUP_DEADLINE, st)
        self.pump(lambda: res.poisoned is not None, 2.0)
        self.assertIsNotNone(res.poisoned)
        self.assertIsNone(res.terminal)
        self.assertEqual(self.table.held(), 1)                           # held for good: no deadline-based release
        self.assertIsNotNone(self.ppid(g))                               # the descendant was still live (cleanup releases it via the peer)

    def test_setup_error_subreaper_not_verified_starts_no_worker_and_gives_no_evidence(self):
        res, ln = self._held_without_frame(self.B.SUP_SETUP, patch=mock.patch.object(self.B, "_set_subreaper", return_value=False))
        self.assertEqual(ln.get(STEP), "eof")                            # the worker never ran: no message ever arrived

    def test_report_write_failure_gives_no_evidence(self):
        # _collect_and_report binds its writer as a DEFAULT PARAMETER at definition time, so patching _write_report_frame has no effect.
        # Instead wrap the real collection function (saved original, real waits/deadline/SUP_REPORT mapping) and hand it an explicit
        # writer that fails. The forked supervisor inherits the patched module global; the parent never calls it.
        orig = self.B._collect_and_report

        def failing_write(*a, **k):
            raise OSError("boom")

        def wrapper(w, rfd, end, **kw):
            kw["write"] = failing_write
            return orig(w, rfd, end, **kw)
        self._held_without_frame(self.B.SUP_REPORT, patch=mock.patch.object(self.B, "_collect_and_report", wrapper), mode="nochild")

    def test_worker_failure_with_complete_cleanup_reports_clean_but_still_holds_the_slot(self):
        self.new_broker(1)
        res, why, ln, p = self.hand(_lib_worker("fail"))
        self.assertIsNone(why)
        ev = self.watch()
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0))
        self.pump(lambda: any(e[0] == "report" for e in ev), 2.0)
        rep = [e for e in ev if e[0] == "report"]
        self.assertEqual([r[3] for r in rep], [{"terminal": True, "clean": True, "remaining_children": 0}])   # cleanup completeness
        st = [e[3] for e in ev if e[0] == "exit"][0]
        self.assertTrue(os.WIFEXITED(st) and os.WEXITSTATUS(st) == self.B.SUP_WORKER_FAILED, st)            # worker outcome
        self.assertEqual(self.table.held(), 1)                           # never freed by completeness alone
        self.assertIsNotNone(res.poisoned)


class DualReceiptObserver:
    """TEST-ONLY prototype of a dual-result receipt, for evaluating a future protocol. It is NOT production code, holds no reference to any
    ConnectionReservations table and can never release, poison or credit anything: it only computes a verdict from two independent pieces
    of evidence bound to the SAME reservation:
      (1) the supervisor's ONE exact cleanup frame, read through END OF STREAM from a fixture channel whose peer is identified by the kernel
          (SO_PEERCRED pid == the owned supervisor's pid, never anything the bytes say);
      (2) that same owned supervisor's actual collected wait status (a normal exit with code SUP_OK or SUP_WORKER_FAILED only).
    The worker outcome is retained SEPARATELY from cleanup completeness: code 0 -> worker "ok", code SUP_WORKER_FAILED -> worker "failed".
    Any other status (signalled, setup/report/deadline/evidence codes, anything else incl. 255) or any missing, truncated, duplicated,
    non-EOF, mismatched or unbound evidence yields NO receipt. A duplicate of either piece invalidates the reservation for good."""

    def __init__(self, broker_module):
        self.B = broker_module
        self.codes = {broker_module.SUP_OK: "ok", broker_module.SUP_WORKER_FAILED: "failed"}
        self.by_pid, self.s, self.rejected = {}, {}, []
        self.ambiguous = set()     # pids ever registered more than once: unusable for the rest of this one-shot observation window

    def register(self, key, sup_pid):
        """One-shot: a pid or key may be registered ONCE. A second registration of either (a recycled pid, a re-used key) makes every
        reservation touching that pid/key invalid for good and the pid binds nothing, so a delayed event of an earlier reservation
        can never be credited to a later one."""
        dup_key = key in self.s
        if sup_pid in self.by_pid or sup_pid in self.ambiguous:
            for k in ([self.by_pid[sup_pid]] if sup_pid in self.by_pid else []) + [key]:
                self.s.setdefault(k, {"frame": None, "status": None, "invalid": None})["invalid"] = "ambiguous_pid"
            self.ambiguous.add(sup_pid)
            self.by_pid.pop(sup_pid, None)
            return
        if dup_key:
            self.s[key]["invalid"] = "duplicate_key"
            self.ambiguous.add(sup_pid)
            return
        self.by_pid[sup_pid] = key
        self.s[key] = {"frame": None, "status": None, "invalid": None}

    def feed_frame(self, peer_pid, data, eof):
        key = self.by_pid.get(peer_pid)
        if key is None:
            self.rejected.append(("ambiguous_frame" if peer_pid in self.ambiguous else "unbound_frame", peer_pid))
            return
        s = self.s[key]
        if s["frame"] is not None:
            s["invalid"] = "duplicate_frame"
            return
        s["frame"] = "good" if (eof and data == self.B.SUPERVISOR_FRAME) else "bad"

    def feed_status(self, sup_pid, wstatus):
        key = self.by_pid.get(sup_pid)
        if key is None:
            self.rejected.append(("ambiguous_status" if sup_pid in self.ambiguous else "unbound_status", sup_pid))
            return
        s = self.s[key]
        if s["status"] is not None:
            s["invalid"] = "duplicate_status"
            return
        ok = os.WIFEXITED(wstatus) and os.WEXITSTATUS(wstatus) in self.codes
        s["status"] = os.WEXITSTATUS(wstatus) if ok else "bad"

    def receipt(self, key):
        s = self.s.get(key)
        if s is None or s["invalid"] or s["frame"] != "good" or s["status"] not in self.codes:
            return None
        return {"cleanup": "complete", "worker": self.codes[s["status"]]}


def _worker_255_with_held_descendant(conn):
    """Benign worker: starts ONE descendant that blocks on `conn` (alarm lifetime backstop), then exits 255 (the direct worker failure)."""
    conn.settimeout(None)
    g = os.fork()
    if g == 0:
        try:
            signal.alarm(GRAND_LIFETIME)
            conn.sendall((json.dumps({"gpid": os.getpid()}) + "\n").encode())
            conn.recv(16)
            os._exit(0)
        finally:
            os._exit(98)
    return 255


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and SO_PEERCRED are Linux primitives")
class DualResultReceiptPrototype(LibrarySupervisorHandoff):
    """FIXTURE-ONLY evaluation of a future dual-result protocol. The REAL isolated supervisor (make_supervisor_spawn, real subreaper, real
    exact waits, real terminal collection) supervises a worker that exits 255 while a held descendant is adopted. Because the current
    broker may discard the report (a poisoned reservation's channel is swept), a SECOND copy of the supervisor's frame is sent over an
    independent AF_UNIX fixture channel (the test replaces only the `write` callable handed to the real _collect_and_report, after the real
    frame was written). The test-side observer never touches the broker table: the real broker keeps its held/poison semantics, never
    releases, and no successful supervisor exit is synthesized. Benign processes only; every wait is bounded; teardown is registered first.

    Assumptions: the supervisor is the only writer of the extra channel (identified by SO_PEERCRED pid, kernel-supplied); the frame content
    is only the clean-cleanup claim; a normal supervisor exit code 10 means 'worker exited non-zero' (the direct status 255 itself is NOT in
    the frame or the supervisor exit code, so the prototype retains the worker failure as a class only). REMAINING PROTOCOL GAP: production
    would need (a) one broker-owned report stream that survives a poisoning exit status (today the sweep may drop it), (b) a status-aware
    credit rule that frees a slot ONLY for 'cleanup complete' while explicitly never for worker failure unless policy says so, and (c) an
    exact worker status field in the frame if 255 attribution is ever required. None of that is implemented or proposed as accepted here."""

    def setUp(self):
        import tempfile
        import shutil
        self.d = tempfile.mkdtemp(prefix="hossdr-")
        self.addCleanup(shutil.rmtree, self.d, True)
        super().setUp()
        self.path = os.path.join(self.d, "obs")
        self.obs_ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.obs_ls.bind(self.path)
        self.obs_ls.listen(8)
        self.obs_ls.setblocking(False)
        self.addCleanup(self.obs_ls.close)
        self.obs = DualReceiptObserver(self.B)

    def patched_writer(self, mode):
        """Context for the forked supervisor: real frame first (unchanged), then an independent copy per `mode` to the fixture channel."""
        orig, B, path = self.B._collect_and_report, self.B, self.path

        def both(fd):
            B._write_report_frame(fd)
            try:
                if mode == "none":
                    return
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c.connect(path)
                data = {"exact": B.SUPERVISOR_FRAME, "duplicate": B.SUPERVISOR_FRAME * 2, "truncated": B.SUPERVISOR_FRAME[:-5],
                        "wrong": b'{"terminal": true, "clean": true, "remaining_children": 1}\n'}[mode]
                c.sendall(data)
                c.close()
            except OSError:
                pass                                   # a failed extra copy is simply missing evidence; the real frame is unaffected

        def wrapper(w, rfd, end, **kw):
            kw["write"] = both
            return orig(w, rfd, end, **kw)
        return mock.patch.object(self.B, "_collect_and_report", wrapper)

    def drain(self, timeout=STEP):
        """Accept every pending fixture connection and read each through EOF (bounded). Returns [(kernel peer pid, bytes, saw_eof)]."""
        import struct
        out = []
        end = time.monotonic() + timeout
        while True:
            try:
                c, _ = self.obs_ls.accept()
            except (BlockingIOError, InterruptedError):
                return out
            pid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
            c.settimeout(0.5)
            buf, eof = b"", False
            while time.monotonic() < end and len(buf) < 4096:
                try:
                    d = c.recv(1024)
                except (socket.timeout, OSError):
                    break
                if not d:
                    eof = True
                    break
                buf += d
            c.close()
            out.append((pid, buf, eof))

    def start(self, mode):
        with self.patched_writer(mode):
            res, why, ln, p = self.hand(_worker_255_with_held_descendant)
        self.assertIsNone(why)
        sup = res.supervisor.pid
        self.obs.register(res, sup)
        ev = self.watch()
        g = ln.get(STEP)["gpid"]
        self.assertTrue(self.pump(lambda: self.ppid(g) == sup), "descendant was not adopted by the supervisor")
        return res, sup, g, p, ev

    def finish_collection(self, p, ev, g):
        p.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0), "supervisor was never collected")
        self.assertIsNone(self.ppid(g))                              # the adopted descendant was really collected
        st = [e[3] for e in ev if e[0] == "exit"]
        self.assertEqual(len(st), 1, ev)
        return st[0]

    def assert_broker_unchanged(self, res):
        self.assertEqual(self.table.held(), 1)                       # the real broker NEVER released (worker failed)
        self.pump(lambda: res.poisoned is not None, 2.0)
        self.assertIsNotNone(res.poisoned)
        a, p = socket.socketpair()
        self.peers.append(p)
        self.assertEqual(self.b.handoff_connection(a, lambda *x: self.fail("started while held")), (None, "full"))

    def run_order(self, order):
        res, sup, g, p, ev = self.start("exact")
        # live adopted descendant: no status and no frame exist; nothing is complete, whatever the observer is asked
        self.pump(lambda: False, 0.5)
        self.assertEqual(self.b.collector.pending(), 1)
        self.assertEqual(self.drain(1.0), [])
        self.assertEqual([e for e in ev if e[0] == "exit"], [])
        self.assertIsNone(self.obs.receipt(res))
        st = self.finish_collection(p, ev, g)
        self.assertTrue(os.WIFEXITED(st) and os.WEXITSTATUS(st) == self.B.SUP_WORKER_FAILED, st)   # real exact-pid wait status (never 0)
        frames = self.drain()
        self.assertEqual(len(frames), 1, frames)
        fpid, data, eof = frames[0]
        self.assertEqual((fpid, data, eof), (sup, self.B.SUPERVISOR_FRAME, True))
        feeds = {"frame": lambda: self.obs.feed_frame(fpid, data, eof), "status": lambda: self.obs.feed_status(sup, st)}
        first, second = (("frame", "status") if order == "frame_first" else ("status", "frame"))
        feeds[first]()
        self.assertIsNone(self.obs.receipt(res), "one piece of evidence alone completed the receipt")
        feeds[second]()
        self.assertEqual(self.obs.receipt(res), {"cleanup": "complete", "worker": "failed"})   # complete AND failed, kept separate
        self.assert_broker_unchanged(res)
        # a replayed copy of either piece revokes the receipt for good
        self.obs.feed_status(sup, st)
        self.assertIsNone(self.obs.receipt(res))

    def test_frame_then_status(self):
        self.run_order("frame_first")

    def test_status_then_frame(self):
        self.run_order("status_first")

    def test_bad_real_frames_never_complete(self):
        for mode in ("truncated", "duplicate", "wrong"):
            with self.subTest(mode):
                self.setUp_again()
                res, sup, g, p, ev = self.start(mode)
                st = self.finish_collection(p, ev, g)
                frames = self.drain()
                self.assertEqual(len(frames), 1, frames)
                self.obs.feed_status(sup, st)
                self.obs.feed_frame(*frames[0])
                self.assertIsNone(self.obs.receipt(res), mode)
                self.assert_broker_unchanged(res)

    def test_missing_frame_never_completes(self):
        res, sup, g, p, ev = self.start("none")
        st = self.finish_collection(p, ev, g)
        self.assertEqual(self.drain(), [])
        self.obs.feed_status(sup, st)
        self.assertIsNone(self.obs.receipt(res))
        self.assert_broker_unchanged(res)

    def test_lost_supervisor_status_never_completes(self):
        # the owned supervisor is killed while the descendant lives: abnormal status, and no frame was ever written
        res, sup, g, p, ev = self.start("exact")

        # Stable lifetime handle: the descendant is held (cannot exit before "release"), so a pidfd opened now, and verified to still be the
        # supervisor's adopted child, refers to exactly that process for its whole life. No numeric PID is used to signal or observe it.
        pfd = os.pidfd_open(g)
        self.addCleanup(os.close, pfd)                               # registered first => runs last (after force_stop)
        self.assertEqual(self.ppid(g), sup, "pidfd does not refer to the owned adopted descendant")

        def gone():                                                  # pidfd turns readable when the process terminates (even if unreaped)
            return bool(select.select([pfd], [], [], 0)[0])

        def force_stop():                                            # failure-path cleanup of ONLY the owned fixture descendant, via the handle
            if not gone():
                try:
                    signal.pidfd_send_signal(pfd, signal.SIGKILL)
                except OSError:
                    pass
        self.addCleanup(force_stop)
        os.kill(sup, signal.SIGKILL)                                 # only the supervisor this broker's collector owns
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0), "killed supervisor was not collected")
        st = [e[3] for e in ev if e[0] == "exit"]
        self.assertEqual(len(st), 1)
        self.assertTrue(os.WIFSIGNALED(st[0]), st)
        self.assertEqual(self.drain(), [])
        self.obs.feed_status(sup, st[0])
        self.assertIsNone(self.obs.receipt(res))
        self.assertEqual(self.table.held(), 1)
        p.sendall(b"release\n")                                      # the orphaned descendant exits (alarm lifetime is the backstop)
        end = time.monotonic() + STEP
        while not gone() and time.monotonic() < end:
            self.b.poll(0.02)
        self.assertTrue(gone(), "owned descendant survived release after supervisor loss")

    def test_duplicate_pid_registration_never_credits_a_later_reservation(self):
        # synthetic events only: no real PID churn. A's delayed exact frame (peer pid 7) must never complete B (also pid 7).
        B, mk = self.B, (lambda c: c << 8)
        a, b = object(), object()
        o = DualReceiptObserver(B)
        o.register(a, 7)
        o.feed_status(7, mk(B.SUP_WORKER_FAILED))
        o.register(b, 7)                                             # recycled/ambiguous pid
        o.feed_frame(7, B.SUPERVISOR_FRAME, True)                    # A's delayed frame
        o.feed_status(7, mk(B.SUP_WORKER_FAILED))                    # B's status
        self.assertIsNone(o.receipt(b))
        self.assertIsNone(o.receipt(a))                              # ambiguous for the whole window
        self.assertTrue(all(r[0] == "ambiguous_frame" or r[0] == "ambiguous_status" for r in o.rejected), o.rejected)
        # reverse control: A's delayed status after B registered, then frames
        o = DualReceiptObserver(B)
        o.register(a, 7)
        o.feed_frame(7, B.SUPERVISOR_FRAME, True)
        o.register(b, 7)
        o.feed_status(7, mk(B.SUP_WORKER_FAILED))                    # A's delayed status
        o.feed_frame(7, B.SUPERVISOR_FRAME, True)                    # B's frame
        self.assertIsNone(o.receipt(a))
        self.assertIsNone(o.receipt(b))
        # a third registration of the same pid stays ambiguous
        o.register(object(), 7)
        o.feed_status(7, mk(B.SUP_OK))
        o.feed_frame(7, B.SUPERVISOR_FRAME, True)
        self.assertIsNone(o.receipt(a)); self.assertIsNone(o.receipt(b))
        # duplicate KEY with a different pid also invalidates, and does not disturb an unrelated reservation
        o = DualReceiptObserver(B)
        c = object()
        o.register(a, 7); o.register(a, 8); o.register(c, 9)
        for pid in (7, 8, 9):
            o.feed_frame(pid, B.SUPERVISOR_FRAME, True); o.feed_status(pid, mk(B.SUP_WORKER_FAILED))
        self.assertIsNone(o.receipt(a))
        self.assertEqual(o.receipt(c), {"cleanup": "complete", "worker": "failed"})   # legitimate distinct reservation unaffected
        # legitimate single registrations still work in both orders (also covered by test_frame_then_status/test_status_then_frame)
        for first in ("frame", "status"):
            o = DualReceiptObserver(B); o.register(a, 7)
            fs = {"frame": lambda: o.feed_frame(7, B.SUPERVISOR_FRAME, True), "status": lambda: o.feed_status(7, mk(B.SUP_WORKER_FAILED))}
            fs[first](); fs["status" if first == "frame" else "frame"]()
            self.assertEqual(o.receipt(a), {"cleanup": "complete", "worker": "failed"})

    def test_mismatched_writer_or_reservation_never_binds(self):
        res, sup, g, p, ev = self.start("exact")
        st = self.finish_collection(p, ev, g)
        frames = self.drain()
        # a foreign writer (this test process) sends the exact frame on the fixture channel: its kernel pid is not an owned supervisor
        self.obs.feed_frame(os.getpid(), self.B.SUPERVISOR_FRAME, True)
        self.obs.feed_status(sup, st)
        self.assertIsNone(self.obs.receipt(res))
        self.assertEqual(self.obs.rejected, [("unbound_frame", os.getpid())])
        # the frame/status of ANOTHER reservation never completes this one
        other = object()
        self.obs.register(other, sup + 100000)
        self.obs.feed_frame(sup + 100000, self.B.SUPERVISOR_FRAME, True)
        self.assertIsNone(self.obs.receipt(other))
        self.assertIsNone(self.obs.receipt(res))
        self.obs.feed_frame(*frames[0])
        self.assertEqual(self.obs.receipt(res), {"cleanup": "complete", "worker": "failed"})
        self.assertIsNone(self.obs.receipt(other))

    def setUp_again(self):
        """Fresh observer, listener and broker for a subTest (the previous broker is drained by the registered cleanups)."""
        self.obs_ls.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass
        self.obs_ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.obs_ls.bind(self.path)
        self.obs_ls.listen(8)
        self.obs_ls.setblocking(False)
        self.addCleanup(self.obs_ls.close)
        self.obs = DualReceiptObserver(self.B)
        self.new_broker(1)

    def test_observer_rules_without_processes(self):
        B = self.B
        mk = lambda code: code << 8
        sig = signal.SIGKILL
        key = object()
        # (frame, eof, status) -> receipt only for the exact frame through EOF and a normal exit 0 or 10
        for code, worker in ((B.SUP_OK, "ok"), (B.SUP_WORKER_FAILED, "failed")):
            o = DualReceiptObserver(B); o.register(key, 7)
            o.feed_status(7, mk(code)); o.feed_frame(7, B.SUPERVISOR_FRAME, True)
            self.assertEqual(o.receipt(key), {"cleanup": "complete", "worker": worker})
        for code in (B.SUP_WORKER_SIGNALED, B.SUP_SETUP, B.SUP_REPORT, B.SUP_DEADLINE, B.SUP_EVIDENCE, 255, 1):
            o = DualReceiptObserver(B); o.register(key, 7)
            o.feed_frame(7, B.SUPERVISOR_FRAME, True); o.feed_status(7, mk(code))
            self.assertIsNone(o.receipt(key), code)                  # 255 is never whitelisted
        o = DualReceiptObserver(B); o.register(key, 7)
        o.feed_frame(7, B.SUPERVISOR_FRAME, True); o.feed_status(7, sig)
        self.assertIsNone(o.receipt(key))
        for data, eof in ((B.SUPERVISOR_FRAME, False), (B.SUPERVISOR_FRAME[:-1], True), (B.SUPERVISOR_FRAME * 2, True), (b"", True),
                          (B.SUPERVISOR_FRAME + b"x", True)):
            o = DualReceiptObserver(B); o.register(key, 7)
            o.feed_status(7, mk(B.SUP_OK)); o.feed_frame(7, data, eof)
            self.assertIsNone(o.receipt(key), (data, eof))
        o = DualReceiptObserver(B); o.register(key, 7)
        o.feed_frame(7, B.SUPERVISOR_FRAME, True); o.feed_frame(7, B.SUPERVISOR_FRAME, True); o.feed_status(7, mk(B.SUP_OK))
        self.assertIsNone(o.receipt(key))                            # duplicate frame, even identical
        o = DualReceiptObserver(B); o.register(key, 7)
        o.feed_frame(7, B.SUPERVISOR_FRAME, True); o.feed_status(7, mk(B.SUP_OK)); o.feed_status(7, mk(B.SUP_OK))
        self.assertIsNone(o.receipt(key))                            # duplicate status


for _n in dir(LibrarySupervisorHandoff):                              # inherit only the fixture plumbing, not the base tests
    if _n.startswith("test") and _n not in DualResultReceiptPrototype.__dict__:
        setattr(DualResultReceiptPrototype, _n, None)


def _pipe_fds(ident):
    """Every descriptor of THIS process that refers to the pipe identified by ident (independent of descriptor-number reuse)."""
    import stat
    out = []
    for n in os.listdir("/proc/self/fd"):
        try:
            st = os.fstat(int(n))
        except OSError:
            continue
        if stat.S_ISFIFO(st.st_mode) and (st.st_dev, st.st_ino) == ident:
            out.append(int(n))
    return out


def _is_zombie(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] == "Z"
    except (OSError, IndexError):
        return False


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc/self/fd are Linux primitives")
class FailedWorkerObservation(LibrarySupervisorHandoff):
    """The ACTUAL broker path (Broker.handoff_connection, its own selector reader of the original report pipe, the exact-pid collector,
    the real table and the real _report_sweep; no substituted reader, no extra writer, no peer-pid matching) records, for a worker that
    failed, the cleanup result (the one exact clean frame judged THROUGH EOF) separately from the worker outcome (the supervisor's real
    collected status SUP_WORKER_FAILED), in either order. The reservation stays poisoned and held throughout: nothing is ever freed,
    credited or un-poisoned. Benign children only; every wait is bounded.
    Order control: a supervisor that has written its frame and exited is a ZOMBIE (its pipe end is closed, so EOF is already readable) until
    the collector waits for it, and the collector only waits inside the broker's reap step. frame_first = one real poll() (selector read
    first, then the reap); status_first = the real reap step and sweep run BEFORE the selector gets to read (the tail of a poll)."""

    def frame_writer(self, data):
        import contextlib
        if data is None:
            return contextlib.nullcontext()
        orig = self.B._collect_and_report

        def w(fd):
            if data:
                os.write(fd, data)

        def wrapper(wp, rfd, end, **kw):
            kw["write"] = w
            return orig(wp, rfd, end, **kw)
        return mock.patch.object(self.B, "_collect_and_report", wrapper)

    def held(self, res):
        self.assertEqual(self.table.held(), 1)
        self.assertTrue(self.table.is_live(res))

    def run_real(self, order, data=None):
        with self.frame_writer(data):
            res, why, ln, p = self.hand(_worker_255_with_held_descendant)
        self.assertIsNone(why)
        sup = res.supervisor.pid
        ch = self.b._rmap()[res]
        st = os.fstat(ch.rfd)
        ident = (st.st_dev, st.st_ino)
        ev = self.watch()
        # watch() does not record channel_eof, which is how an EMPTY stream is judged: instrument the real method locally, delegating
        # exactly once and recording its result and the held count right after it (same event list, same shape as the others).
        o_eof, eof_calls = self.table.channel_eof, []

        def eof(*a):
            eof_calls.append(a)
            r = o_eof(*a)
            ev.append(("eof", r, self.table.held(), None))
            return r
        self.table.channel_eof = eof
        self.addCleanup(setattr, self.table, "channel_eof", o_eof)
        judged = "eof" if data == b"" else "report"         # the event that judges the original stream: EOF alone, or the frame
        g = ln.get(STEP)["gpid"]
        self.assertTrue(self.pump(lambda: self.ppid(g) == sup), "descendant was not adopted by the supervisor")
        self.assertEqual((res.outcome, res.cleanup, ev), (None, None, []))
        self.held(res)
        p.sendall(b"release\n")
        end = time.monotonic() + STEP
        while not _is_zombie(sup) and time.monotonic() < end:
            time.sleep(0.01)
        self.assertTrue(_is_zombie(sup), "supervisor did not finish")        # frame written + EOF ready, status NOT collected yet
        self.assertEqual((res.outcome, res.poisoned, self.b.collector.pending()), (None, None, 1))
        if order == "frame_first":
            self.b.poll(0)
            self.assertEqual([e[0] for e in ev], [judged, "exit"], ev)
        else:
            self.b._reap()
            self.b._report_sweep()                                           # the exact tail of a poll that collected the status
            self.assertEqual([e[0] for e in ev], ["exit"], ev)
            self.assertEqual((res.outcome, res.cleanup), ("worker_failed", None))
            self.assertIsNotNone(res.poisoned)
            self.assertIn(res, self.b._rmap())                               # the ORIGINAL channel is still owned and registered
            self.assertGreaterEqual(ch.rfd, 0)
            self.assertFalse(self.table.failed_worker_cleanup_observed(res))
            self.held(res)
            self.b.poll(0)
            self.assertEqual([e[0] for e in ev], ["exit", judged], ev)
        self.assertEqual(len(eof_calls), 1 if judged == "eof" else 0)     # delegated exactly once for an empty stream, never otherwise
        self.assertTrue(all(c[0] is res and c[1] is res.supervisor for c in eof_calls))
        self.assertTrue(self.pump(lambda: res not in self.b._rmap()), "channel was never disposed")
        self.assertIsNone(self.ppid(g))
        # held for good, never credited, whatever was observed
        self.assertIsNotNone(res.poisoned)
        self.assertTrue([e for e in ev if e[0] == "exit"][0][3] == self.B.SUP_WORKER_FAILED << 8, ev)
        self.assertEqual([e[1] for e in ev], [False] * len(ev), ev)          # no event ever completed (freed) the reservation
        self.held(res)
        self.assertEqual((ch.rfd, self.b._rmap()), (-1, {}))
        self.assertEqual(_pipe_fds(ident), [])                               # every descriptor of the pipe is closed
        a, p2 = socket.socketpair()
        self.peers.append(p2)
        self.assertEqual(self.b.handoff_connection(a, lambda *x: self.fail("started while held")), (None, "full"))
        return res

    def test_exact_frame_and_failed_status_either_order_observed_and_still_held(self):
        for order in ("frame_first", "status_first"):
            with self.subTest(order):
                self.new_broker(1)
                res = self.run_real(order)
                self.assertEqual((res.outcome, res.cleanup), ("worker_failed", "clean"))
                self.assertTrue(self.table.failed_worker_cleanup_observed(res))
                self.assertIsNone(res.exit_ok)                               # the worker never succeeded: no success is manufactured

    def test_malformed_missing_or_oversized_frames_are_never_observed_as_complete(self):
        F = self.B.SUPERVISOR_FRAME
        cases = {"truncated": F[:-5], "duplicate": F * 2, "wrong": b'{"terminal": true, "clean": true, "remaining_children": 1}\n',
                 "oversize": b" " * (self.B.REPORT_MAX + 40) + b"\n", "nothing": b""}
        for name, data in cases.items():
            for order in ("frame_first", "status_first"):
                with self.subTest(name=name, order=order):
                    self.new_broker(1)
                    res = self.run_real(order, data)
                    self.assertFalse(self.table.failed_worker_cleanup_observed(res))
                    self.assertNotEqual(res.cleanup, "clean")
                    if order == "status_first":
                        self.assertIn(res.cleanup, ("invalid", "missing"))

    def new_synthetic(self):
        """A live reservation bound to a real ReportChannel through the broker's own binding (no process): the real selector reader,
        the real table and the real sweep; the writer end stays open until the test closes it."""
        h = self.B.SupervisorHandle(4242)
        res, why = self.table.reserve(lambda r: h)
        self.assertIsNone(why)
        ch = self.B.ReportChannel()
        self.addCleanup(ch.close)
        os.set_blocking(ch.writer.fd, False)
        self.b._bind_report(res, ch)
        return res, h, ch

    def test_status_matching_is_exactly_the_supervisor_worker_failed_exit(self):
        B = self.B
        for code in (B.SUP_WORKER_SIGNALED, B.SUP_SETUP, B.SUP_REPORT, B.SUP_DEADLINE, B.SUP_EVIDENCE, 255, 1):
            for first in ("frame", "status"):
                with self.subTest(code=code, first=first):
                    self.new_broker(1)
                    res, h, ch = self.new_synthetic()
                    if first == "status":
                        self.table.supervisor_exit(res, h, code << 8)
                    os.write(ch.writer.fd, B.SUPERVISOR_FRAME)
                    ch.writer.close()
                    self.b.poll(0)
                    if first == "frame":
                        self.table.supervisor_exit(res, h, code << 8)
                    self.assertEqual((res.outcome, res.poisoned is not None), (None, True))
                    self.assertFalse(self.table.failed_worker_cleanup_observed(res))
                    self.held(res)
        self.new_broker(1)
        res, h, ch = self.new_synthetic()
        self.table.supervisor_exit(res, h, int(signal.SIGKILL))                 # signalled supervisor: not a SUP_WORKER_FAILED exit
        self.assertEqual(res.outcome, None)
        self.new_broker(1)
        res, h, ch = self.new_synthetic()
        with self.assertRaises(ValueError):
            self.table.terminal_report(res, B.SupervisorHandle(4242), {"terminal": True, "clean": True, "remaining_children": 0})
        self.table.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8)           # a foreign source recorded nothing
        self.assertEqual((res.outcome, res.cleanup), ("worker_failed", None))

    def test_synthetic_orders_and_clean_success_unchanged(self):
        B = self.B
        for first in ("frame", "status"):
            with self.subTest(first=first):
                self.new_broker(1)
                res, h, ch = self.new_synthetic()
                if first == "status":
                    self.table.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8)
                    self.b._report_sweep()
                    self.assertIn(res, self.b._rmap())
                os.write(ch.writer.fd, B.SUPERVISOR_FRAME)
                ch.writer.close()
                self.b.poll(0)
                if first == "frame":
                    self.table.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8)
                self.assertTrue(self.table.failed_worker_cleanup_observed(res))
                self.assertEqual((self.b._rmap(), ch.rfd), ({}, -1))
                self.held(res)
        # a clean worker is unchanged: frame + exit 0 frees the slot, nothing is observed as a failure
        self.new_broker(1)
        res, h, ch = self.new_synthetic()
        os.write(ch.writer.fd, B.SUPERVISOR_FRAME)
        ch.writer.close()
        self.b.poll(0)
        self.assertTrue(self.table.supervisor_exit(res, h, 0))
        self.assertEqual((self.table.held(), res.outcome, self.b._rmap()), (0, None, {}))

    def test_no_eof_overflow_expiry_and_shutdown_dispose_every_descriptor(self):
        B = self.B
        # (1) exact frame but the writer stays open: no EOF => never complete; stays registered only inside the bounded window
        self.new_broker(1)
        res, h, ch = self.new_synthetic()
        self.table.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8)
        os.write(ch.writer.fd, B.SUPERVISOR_FRAME)
        self.b.poll(0)
        self.assertEqual((res.cleanup, self.table.failed_worker_cleanup_observed(res), res in self.b._rmap()), (None, False, True))
        self.held(res)
        ch.obs_end = time.monotonic() - 1                                       # the bounded window expires without EOF
        self.b.poll(0)
        self.assertEqual((res.cleanup, self.b._rmap(), ch.rfd, ch.writer.fd), (None, {}, -1, -1))
        self.assertFalse(self.table.failed_worker_cleanup_observed(res))
        self.held(res)
        # (2) endless data: cut at the bound, judged invalid, descriptors closed
        self.new_broker(1)
        res, h, ch = self.new_synthetic()
        self.table.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8)
        try:
            os.write(ch.writer.fd, b"x" * 4096)
        except BlockingIOError:
            pass
        self.b.poll(0)
        self.assertEqual((res.cleanup, self.b._rmap(), ch.rfd), ("invalid", {}, -1))
        self.assertFalse(self.table.failed_worker_cleanup_observed(res))
        self.held(res)
        # (3) shutdown while still observing: every report descriptor is closed and unregistered, nothing is credited
        self.new_broker(1)
        res, h, ch = self.new_synthetic()
        self.table.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8)
        self.assertIn(res, self.b._rmap())
        fd = ch.rfd
        self.b.shutdown(deadline=0.3)
        self.assertEqual((self.b._rmap(), ch.rfd, ch.writer.fd), ({}, -1, -1))
        self.assertNotIn(fd, self.b.sel.get_map() or {})
        self.assertFalse(self.table.failed_worker_cleanup_observed(res))
        self.held(res)


for _n in dir(LibrarySupervisorHandoff):
    if _n.startswith("test") and _n not in FailedWorkerObservation.__dict__:
        setattr(FailedWorkerObservation, _n, None)                      # inherited scenarios are not re-run here


class _ScriptedAccept(socket.socket):
    """Scoped test listener: accept() first raises the scripted errors (one per call), then behaves normally."""

    script = ()

    def accept(self):
        if self.script:
            e, self.script = self.script[0], self.script[1:]
            raise e
        return super().accept()


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc/self/fd are Linux primitives")
class StreamIntakeThroughPoll(unittest.TestCase):
    """OPTIONAL stream intake (disabled library feature, no production caller): an explicitly injected, already-listening private AF_UNIX
    socket + trusted starter wired into the REAL Broker.poll(). The test (never the library) binds/listens private sockets in a temporary
    directory. Benign workers only; capacity is an explicit small test value; every wait is bounded. FIXTURE proof, not runtime acceptance."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp(prefix="hossst-")
        self.socks, self.peers, self.brokers, self.calls = [], [], [], []
        self.addCleanup(self.cleanup)

    def cleanup(self):
        import shutil
        for b in self.brokers:
            b._stream_detach()                      # close stream intake BEFORE draining: nothing new may start during teardown
        for p in self.peers:
            p.close()                               # EOF releases every grandchild; their alarm lifetime is the backstop
        left = 0
        for b in self.brokers:
            end = time.monotonic() + STEP
            while b.collector.pending() and time.monotonic() < end:
                b.poll(0.02)
            for pid in b.collector.pids():
                try:
                    os.kill(pid, signal.SIGKILL)    # only supervisors this broker's collector still owns
                except ProcessLookupError:
                    pass
            end = time.monotonic() + STEP
            while b.collector.pending() and time.monotonic() < end:
                b.poll(0.02)
            left += b.collector.pending()
            b._report_close_all()
        for s in self.socks:
            s.close()
        for b in self.brokers:
            b.sel.close()
        shutil.rmtree(self.dir, ignore_errors=True)
        self.assertEqual(left, 0, "a supervisor was not collected")

    def lsock(self, name, cls=socket.socket):
        s = cls(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(s)
        s.bind(os.path.join(self.dir, name))
        s.listen(8)
        return s

    def starter(self, mode="ok"):
        inner = self.B.make_supervisor_spawn(_lib_worker(mode))

        def spawn(res, conn, report):
            self.calls.append(self.table.held())    # held count AT starter time: the reservation must already exist
            return inner(res, conn, report)
        return spawn

    def mk(self, cap, mode="ok", stream=None, **kw):
        self.table = self.B.ConnectionReservations(cap)
        self.relay = self.lsock("relay")
        self.stream = stream if stream is not None else self.lsock("stream")
        self.b = self.B.Broker("unused", None, None, listener=self.relay, collector=self.B.SupervisorCollector(self.table),
                               stream_listener=self.stream, stream_starter=self.starter(mode), **kw)
        self.brokers.append(self.b)
        return self.b

    def connect(self, name="stream"):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(os.path.join(self.dir, name))
        self.peers.append(c)
        return c

    def pump(self, cond, timeout=2 * STEP):
        end = time.monotonic() + timeout
        while not cond():
            if time.monotonic() >= end:
                return False
            self.b.poll(0.02)
        return True

    # -- construction -----------------------------------------------------------------------------------------------------------------
    def test_invalid_arguments_are_refused_and_leave_caller_sockets_untouched(self):
        t = self.B.ConnectionReservations(1)
        relay, stream = self.lsock("relay"), self.lsock("stream")
        col = self.B.SupervisorCollector(t)
        st = lambda *a: None
        plain = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(plain)
        dup = socket.socket(fileno=os.dup(relay.fileno()))
        self.socks.append(dup)
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socks.append(tcp)
        cases = [
            (dict(collector=None, stream_listener=stream, stream_starter=st), ValueError),        # collector is required
            (dict(collector=col, stream_listener=stream, stream_starter=None), TypeError),
            (dict(collector=col, stream_listener=stream, stream_starter="x"), TypeError),
            (dict(collector=col, stream_listener=None, stream_starter=st), TypeError),
            (dict(collector=col, stream_listener=plain, stream_starter=st), ValueError),          # not listening: the library never listens
            (dict(collector=col, stream_listener=tcp, stream_starter=st), TypeError),
            (dict(collector=col, stream_listener=relay, stream_starter=st), ValueError),          # same object as the relay listener
            (dict(collector=col, stream_listener=dup, stream_starter=st), ValueError),            # duplicate descriptor of the relay listener
        ]
        for kw, exc in cases:
            with self.subTest(kw=sorted(k for k, v in kw.items() if v is not None)):
                before = relay.fileno()
                with self.assertRaises(exc):
                    self.B.Broker("unused", None, None, listener=relay, **kw)
                self.assertEqual(relay.fileno(), before)         # caller ownership: never closed
                self.assertNotEqual(stream.fileno(), -1)
        self.assertIsNone(plain.getsockname() or None)           # never bound by the library

    def test_registration_failure_leaves_no_registration_and_keeps_caller_sockets_open(self):
        import selectors
        t = self.B.ConnectionReservations(1)
        relay, stream = self.lsock("relay"), self.lsock("stream")
        stream.settimeout(3.0)
        orig, n = selectors.DefaultSelector.register, [0]

        def second_fails(self_, fileobj, *a, **k):
            n[0] += 1
            if n[0] == 2:
                raise OSError(errno.ENOMEM, "register")
            return orig(self_, fileobj, *a, **k)
        closed = []
        orig_close = selectors.DefaultSelector.close

        def spy_close(self_):
            closed.append(1)
            return orig_close(self_)
        with mock.patch.object(selectors.DefaultSelector, "register", second_fails), \
                mock.patch.object(selectors.DefaultSelector, "close", spy_close):
            with self.assertRaises(OSError):
                self.B.Broker("unused", None, None, listener=relay, collector=self.B.SupervisorCollector(t),
                              stream_listener=stream, stream_starter=lambda *a: None)
        self.assertEqual(closed, [1])                            # the half-built selector is gone: no stale events
        self.assertNotEqual(stream.fileno(), -1)
        self.assertNotEqual(relay.fileno(), -1)
        self.assertEqual(stream.gettimeout(), 3.0)               # caller's blocking mode restored

    # -- admission, capacity, progress ------------------------------------------------------------------------------------------------
    def test_admission_before_starter_refusal_without_starter_and_reuse_after_full_evidence(self):
        self.mk(1)
        c1 = self.connect()
        ln1 = Lines(c1.fileno())
        self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
        self.assertEqual(self.calls, [1])                        # the reservation was already held when the starter ran
        m1, m2 = ln1.get(STEP), ln1.get(STEP)
        self.assertIsInstance(m1, dict, m1)
        self.assertIsInstance(m2, dict, m2)
        sup, g = self.b.collector.pids()[0], m2["gpid"]
        # at capacity while the descendant lives: refused WITHOUT starting anything; peer sees EOF
        c2 = self.connect()
        self.assertTrue(self.pump(lambda: Lines(c2.fileno()).get(0.05) == "eof", 2 * STEP))
        self.assertEqual(self.calls, [1])
        # relay activity continues through the same poll() while the stream slot is held
        rc = self.connect("relay")
        rc.sendall(b"x")
        rc.shutdown(socket.SHUT_WR)
        self.assertTrue(self.pump(lambda: len(self.b.pending) == 1), "relay connection was not accepted during stream processing")
        self.assertTrue(self.pump(lambda: len(self.b.pending) == 0), "relay request was not resolved")
        self.assertEqual(self.calls, [1])
        self.assertEqual(self.table.held(), 1)
        self.assertEqual(self.b.collector.pending(), 1)          # the supervisor is still running: live descendant
        # reuse only after the complete evidence (clean frame + exact reap) once the descendant ends
        c1.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: self.table.held() == 0), "slot never freed")
        self.assertEqual(self.b.collector.pending(), 0)
        c3 = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 2), "reuse after evidence failed")
        self.assertEqual(self.calls, [1, 1])

    def test_failed_worker_stays_held_beside_live_and_reused_slots_through_poll(self):
        """Two slots, three real benign starts (ok, fail, ok) through the real Broker.poll() stream path. One monotonic deadline below
        GRAND_LIFETIME bounds the whole test, so no grandchild alarm can be what releases a slot."""
        deadline = time.monotonic() + GRAND_LIFETIME - 8
        left = lambda: max(0.05, deadline - time.monotonic())
        starts, modes = [], iter(["ok", "fail", "ok"])
        table = self.table = self.B.ConnectionReservations(2)
        self.relay, self.stream = self.lsock("relay"), self.lsock("stream")

        def trusted_starter(res, conn, report):
            inner = self.B.make_supervisor_spawn(_lib_worker(next(modes)))
            starts.append((res, table.held()))          # actual reservation identity + held count AT entry
            return inner(res, conn, report)
        self.b = self.B.Broker("unused", None, None, listener=self.relay, collector=self.B.SupervisorCollector(table),
                               stream_listener=self.stream, stream_starter=trusted_starter)
        self.brokers.append(self.b)

        def eof(c):
            ln = Lines(c.fileno())
            return self.pump(lambda: ln.get(0.05) == "eof", left())
        # A: live adopted descendant (wait for its handshake: worker frame, then grandchild frame)
        ca = self.connect()
        lna = Lines(ca.fileno())
        self.assertTrue(self.pump(lambda: len(starts) == 1, left()), "A not started")
        self.assertIsInstance(lna.get(left()), dict)
        self.assertIn("gpid", lna.get(left()))
        # B: worker exits 3
        cb = self.connect()
        self.assertTrue(self.pump(lambda: len(starts) == 2, left()), "B not started")
        resA, resB = starts[0][0], starts[1][0]
        self.assertIsNot(resA, resB)
        self.assertTrue(self.pump(lambda: table.failed_worker_cleanup_observed(resB) and self.b.collector.pending() == 1, left()),
                        "B was not collected with its clean frame judged while A is still pending")
        self.assertTrue(self.pump(lambda: len(self.b._rmap()) == 1 and table.is_live(resA), left()), "B report channel not drained")
        self.assertTrue(table.is_live(resA) and table.is_live(resB))
        self.assertEqual(table.held(), 2)
        # a further peer: refused with EOF, no starter call
        cc = self.connect()
        self.assertTrue(eof(cc))
        self.assertEqual(len(starts), 2)
        self.assertEqual(table.held(), 2)
        # release A only: exact clean retirement, B stays held
        ca.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: not table.is_live(resA), left()), "A never retired")
        self.assertTrue(table.is_live(resB))
        self.assertEqual(table.held(), 1)
        self.assertEqual(self.b.collector.pending(), 0)
        self.assertIsNone(resA.poisoned)
        self.assertEqual(resA.terminal, "clean")
        self.assertIs(resA.exit_ok, True)
        # C takes the one free slot with a fresh identity
        cd = self.connect()
        lnd = Lines(cd.fileno())
        self.assertTrue(self.pump(lambda: len(starts) == 3, left()), "C not started")
        resC = starts[2][0]
        self.assertIsNot(resC, resA)
        self.assertIsNot(resC, resB)
        self.assertTrue(table.is_live(resC) and table.is_live(resB))
        self.assertIsInstance(lnd.get(left()), dict)
        self.assertIn("gpid", lnd.get(left()))
        # another refusal while C lives
        ce = self.connect()
        self.assertTrue(eof(ce))
        self.assertEqual(len(starts), 3)
        self.assertEqual(table.held(), 2)
        # finish C cleanly
        cd.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: not table.is_live(resC), left()), "C never retired")
        self.assertIsNone(resC.poisoned)
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0 and len(self.b._rmap()) == 0, left()))
        self.assertEqual([h for _, h in starts], [1, 2, 2])
        self.assertTrue(table.is_live(resB))
        self.assertIsNotNone(resB.poisoned)
        self.assertEqual(table.held(), 1)                       # only B retained
        self.assertEqual(self.b.collector.pids(), [])
        self.assertLess(time.monotonic(), deadline)

    def test_failed_worker_with_live_setsid_descendant_is_cleaned_only_after_its_release(self):
        """Design 2.3 process-tree evidence: the failed worker (ordinary exit 3) leaves ONE live child in its own session. The child itself
        affirms the new session and that its parent is now the exact supervisor (getppid compared with the collector's bound pid) before it
        waits for the cooperative release. Real Broker.poll, SupervisorCollector, cap one, owned private Unix fixture; no mocks, no process
        scan. One monotonic deadline below GRAND_LIFETIME; the grandchild alarm is only a backstop."""
        deadline = time.monotonic() + GRAND_LIFETIME - 8
        left = lambda: max(0.05, deadline - time.monotonic())
        starts, wpids = [], []
        table = self.table = self.B.ConnectionReservations(1)
        self.relay, self.stream = self.lsock("relay"), self.lsock("stream")

        def worker(conn):
            conn.settimeout(None)
            wpid = os.getpid()
            conn.sendall((json.dumps({"worker": wpid}) + "\n").encode())
            g = os.fork()
            if g == 0:
                try:
                    signal.alarm(GRAND_LIFETIME)                 # backstop only
                    os.setsid()
                    end = time.monotonic() + STEP
                    while os.getppid() == wpid and time.monotonic() < end:
                        time.sleep(0.01)                         # adoption happens when the worker has exited
                    conn.sendall((json.dumps({"newsession": os.getsid(0) == os.getpid(), "ppid": os.getppid(), "wpid": wpid}) + "\n").encode())
                    conn.recv(16)                                # cooperative release (data or EOF)
                    os._exit(0)
                finally:
                    os._exit(98)
            return 3
        inner = self.B.make_supervisor_spawn(worker)

        def trusted_starter(res, conn, report):
            starts.append((res, table.held()))
            return inner(res, conn, report)
        self.b = self.B.Broker("unused", None, None, listener=self.relay, collector=self.B.SupervisorCollector(table),
                               stream_listener=self.stream, stream_starter=trusted_starter)
        self.brokers.append(self.b)

        c1 = self.connect()
        ln = Lines(c1.fileno())
        self.assertTrue(self.pump(lambda: len(starts) == 1, left()), "no start")
        res = starts[0][0]
        m1 = ln.get(left())
        self.assertIsInstance(m1, dict, m1)
        self.assertIn("worker", m1)
        m2 = ln.get(left())
        self.assertIsInstance(m2, dict, m2)
        self.assertIs(m2.get("newsession"), True, m2)
        sups = self.b.collector.pids()
        self.assertEqual(len(sups), 1)
        self.assertEqual(m2["ppid"], sups[0], "descendant not adopted by the exact bound supervisor")
        self.assertNotEqual(m2["ppid"], m1["worker"])
        # before release: nothing may be judged complete, nothing freed, nothing restarted
        self.pump(lambda: False, 0.3)                            # bounded window in which premature evidence would appear
        self.assertTrue(table.is_live(res))
        self.assertEqual(table.held(), 1)
        self.assertEqual(self.b.collector.pending(), 1)
        self.assertFalse(table.failed_worker_cleanup_observed(res))
        cx = self.connect()
        lx = Lines(cx.fileno())
        self.assertTrue(self.pump(lambda: lx.get(0.05) == "eof", left()), "second peer not refused")
        self.assertEqual(len(starts), 1)
        self.assertEqual(table.held(), 1)
        self.assertFalse(table.failed_worker_cleanup_observed(res))
        # cooperative release: terminal collection, EOF-judged frame, drained report channel
        c1.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0 and len(self.b._rmap()) == 0, left()),
                        "supervisor not collected / report channel not drained")
        self.assertEqual(self.b.collector.pids(), [])
        self.assertTrue(table.failed_worker_cleanup_observed(res))
        self.assertTrue(table.is_live(res))
        self.assertIsNotNone(res.poisoned)                       # original worker failure retained
        self.assertEqual(table.held(), 1)                        # slot still held
        self.assertEqual(len(starts), 1)                         # no replacement
        self.assertLess(time.monotonic(), deadline)

    def test_disabled_inet_candidate_attach_through_real_poll_and_supervisor(self):
        """The unmodified DISABLED _candidate_stream_attach_inet on an ephemeral 127.0.0.1 listener, behind the real Broker.poll(), real
        SupervisorCollector and the benign real worker, cap one. One monotonic deadline below GRAND_LIFETIME bounds the whole test.
        FIXTURE proof only: no SSH, no external connection, no production wiring."""
        deadline = time.monotonic() + GRAND_LIFETIME - 8
        left = lambda: max(0.05, deadline - time.monotonic())
        table = self.table = self.B.ConnectionReservations(1)
        self.relay = self.lsock("relay")
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socks.append(tcp)                                   # registered for owned cleanup before any fallible step
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(4)
        tcp.settimeout(2.5)
        self.b = self.B.Broker("unused", None, None, listener=self.relay, collector=self.B.SupervisorCollector(table))
        self.brokers.append(self.b)
        self.b._candidate_stream_attach_inet(tcp, self.starter("ok"))
        self.assertIs(self.b._stream, tcp)
        addr = tcp.getsockname()
        self.assertEqual(addr[0], "127.0.0.1")

        def inet_peer():
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.peers.append(c)
            c.settimeout(min(STEP, left()))                      # bounded connect
            c.connect(addr)
            return c
        # first peer: held at starter entry, live descendant handshake
        c1 = inet_peer()
        ln1 = Lines(c1.fileno())
        self.assertTrue(self.pump(lambda: len(self.calls) == 1, left()), "no handoff")
        self.assertEqual(self.calls, [1])
        m1, m2 = ln1.get(left()), ln1.get(left())
        self.assertIsInstance(m1, dict, m1)
        self.assertIsInstance(m2, dict, m2)
        self.assertIn("gpid", m2)
        self.assertEqual(table.held(), 1)
        # second peer while held: closed (EOF) without a second start
        c2 = inet_peer()
        ln2 = Lines(c2.fileno())
        self.assertTrue(self.pump(lambda: ln2.get(0.05) == "eof", left()), "second peer not closed")
        self.assertEqual(self.calls, [1])
        self.assertEqual(table.held(), 1)
        self.assertEqual(self.b.collector.pending(), 1)
        # release via the existing protocol: clean collection, drained report channel, slot freed
        c1.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: table.held() == 0, left()), "slot never freed")
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0 and len(self.b._rmap()) == 0, left()),
                        "supervisor not collected / report not drained")
        # another successful handoff and clean release
        c3 = inet_peer()
        ln3 = Lines(c3.fileno())
        self.assertTrue(self.pump(lambda: len(self.calls) == 2, left()), "reuse after evidence failed")
        self.assertEqual(self.calls, [1, 1])
        self.assertIsInstance(ln3.get(left()), dict)
        self.assertIn("gpid", ln3.get(left()))
        c3.sendall(b"release\n")
        self.assertTrue(self.pump(lambda: table.held() == 0, left()), "second slot never freed")
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0 and len(self.b._rmap()) == 0, left()))
        self.assertEqual(self.b.collector.pids(), [])
        # stop: nothing further starts; the caller-owned listener stays open with its original timeout restored
        c4 = inet_peer()
        self.b.stop()
        self.assertTrue(self.pump(lambda: self.b._stream is None, left()), "intake not detached after stop")
        self.assertEqual(self.calls, [1, 1])
        self.assertNotEqual(tcp.fileno(), -1)
        self.assertEqual(tcp.gettimeout(), 2.5)
        self.assertEqual(table.held(), 0)
        self.assertLess(time.monotonic(), deadline)

    def test_at_most_one_accept_per_poll(self):
        self.mk(2)
        self.connect(), self.connect()
        time.sleep(0)                                            # connections are queued synchronously by connect(); no wait needed
        self.b.poll(STEP)
        self.assertEqual(len(self.calls), 1)
        self.b.poll(STEP)
        self.assertEqual(len(self.calls), 2)

    def test_transient_accept_errors_keep_the_intake_attached(self):
        s = self.lsock("stream", _ScriptedAccept)
        s.script = (BlockingIOError(), InterruptedError(), ConnectionAbortedError())
        self.mk(1, stream=s)
        self.connect()
        for _ in range(3):
            self.b.poll(STEP)
            self.assertIs(self.b._stream, s)
            self.assertEqual(self.calls, [])
        self.assertTrue(self.pump(lambda: len(self.calls) == 1))

    def test_fatal_accept_error_detaches_only_the_stream_and_relay_continues(self):
        s = self.lsock("stream", _ScriptedAccept)
        s.script = (OSError(errno.EBADF, "accept"),)
        self.mk(1, stream=s)
        self.connect()
        self.b.poll(STEP)
        self.assertIsNone(self.b._stream)
        self.assertNotIn(s, [k.fileobj for k in self.b.sel.get_map().values()])    # no stale registration: no busy loop
        self.assertNotEqual(s.fileno(), -1)                      # caller-owned: not closed
        t0 = time.monotonic()
        self.b.poll(0.05)
        self.assertEqual(self.calls, [])
        rc = self.connect("relay")
        rc.sendall(b"x")
        rc.shutdown(socket.SHUT_WR)
        self.assertTrue(self.pump(lambda: len(self.b.pending) == 1))
        self.assertTrue(self.pump(lambda: len(self.b.pending) == 0))

    # -- stop / shutdown --------------------------------------------------------------------------------------------------------------
    def test_stop_with_idle_listener_is_observed_before_any_accept(self):
        self.mk(1)
        self.b.stop()
        self.b.poll(0)
        self.assertIsNone(self.b._stream)
        self.connect()
        self.b.poll(0.05)
        self.assertEqual(self.calls, [])                         # no worker is ever started after stop
        self.assertNotEqual(self.stream.fileno(), -1)

    def test_stop_set_while_connection_is_ready_starts_nothing(self):
        self.mk(1)
        self.connect()
        self.b.stop()                                            # flag only; the ready stream event must not start a worker
        self.b.poll(STEP)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.table.held(), 0)

    def test_shutdown_detaches_without_closing_and_starts_nothing(self):
        self.mk(1)
        self.b.shutdown(deadline=0.5)
        self.assertIsNone(self.b._stream)
        self.assertNotEqual(self.stream.fileno(), -1)            # relay listener is closed by shutdown, the caller's stream socket is not
        self.connect()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.table.held(), 0)

    def test_default_broker_is_unchanged(self):
        t = self.B.ConnectionReservations(1)
        relay = self.lsock("relay")
        b = self.B.Broker("unused", None, None, listener=relay, collector=self.B.SupervisorCollector(t))
        self.brokers.append(b)
        self.assertIsNone(b._stream)
        self.assertEqual([k.data[0] for k in b.sel.get_map().values()], ["accept"])
        b.poll(0)


# Fixed, benign, TEST-ONLY child for the stdio adapter. It reports its descriptors, writes one marker to stderr, echoes one line
# upper-cased on stdout and exits with argv[1]. Nothing client-controlled reaches it.
_STDIO_CHILD = r'''
import json, os, resource, signal, stat, sys
signal.alarm(30)                                   # bounds the benign child's lifetime even if its peer never writes or closes
live = []
for n in os.listdir("/proc/self/fd"):
    try:
        os.fstat(int(n)); live.append(int(n))
    except OSError:
        pass
a, b = os.fstat(0), os.fstat(1)
sys.stderr.write("ERR-MARK\n"); sys.stderr.flush()
rep = {"fds": sorted(live), "sock": stat.S_ISSOCK(a.st_mode) and stat.S_ISSOCK(b.st_mode),
       "same": (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino), "blocking": os.get_blocking(0) and os.get_blocking(1),
       "rl": [list(resource.getrlimit(r)) for r in (resource.RLIMIT_NPROC, resource.RLIMIT_NOFILE, resource.RLIMIT_CORE)]}
os.write(1, (json.dumps(rep) + "\n").encode())
line = sys.stdin.buffer.readline()
os.write(1, b"ECHO:" + line.upper())
sys.exit(int(sys.argv[1]))
'''


class _FakeConn:
    def __init__(self, fd):
        self.fd, self.closed = fd, False

    def fileno(self):
        return self.fd

    def settimeout(self, t):
        raise AssertionError("must be rejected before touching the stream")

    def close(self):
        self.closed = True


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc/self/fd are Linux primitives")
class StdioAdapterThroughPoll(StreamIntakeThroughPoll):
    """DISABLED worker-side socket->stdio adapter (make_stdio_worker/exec_fixed) behind the REAL Broker.poll(), the real stream intake, the
    real supervisor and collector, with a fixed benign test-only child. Fixture proof, not runtime acceptance; no SSH, no external socket."""

    def setUp(self):
        super().setUp()
        self.err = os.path.join(self.dir, "stderr.log")
        self.marker = os.path.join(self.dir, "callback.called")
        self.entered = os.path.join(self.dir, "callback.entered")
        self._inner = None

    def starter(self, mode="ok"):
        inner = self._inner

        def spawn(res, conn, report):
            self.calls.append(self.table.held())
            return inner(res, conn, report)
        return spawn

    def arm(self, cap=1, code=0, target=None, record_raise=False, **kw):
        """Build the broker whose trusted starter = make_supervisor_spawn(make_stdio_worker(run)); run is invoked only in the worker.
        record_raise=True installs a failure-case callback that records ATTEMPTED entry first and then raises, so entry is observable
        even though no pre-exec check is run (a check exception can never be mistaken for 'never entered')."""
        errpath, marker, entered = self.err, self.marker, self.entered
        ex = self.B.exec_fixed(target or (sys.executable, "-I", "-c", _STDIO_CHILD, str(code)))

        held = [None]                                       # the original stream fd, recorded in the worker BEFORE the adapter runs

        def run_record_raise():
            open(entered, "a").close()                      # attempted entry, recorded BEFORE anything that could raise
            raise RuntimeError("failure-case callback entered")

        def run():
            open(entered, "a").close()                      # attempted entry (worker only), before any check
            # Trusted callback (worker only). Verify the adapter's work BEFORE opening anything or exec'ing, so CLOEXEC cannot mask a failure.
            st, ref = os.fstat(2), os.stat(errpath)
            if (st.st_dev, st.st_ino) != (ref.st_dev, ref.st_ino):
                raise RuntimeError("fd 2 is not the worker-private stderr file")
            try:
                os.fstat(held[0])
            except OSError as e:
                if e.errno != errno.EBADF:
                    raise
            else:
                raise RuntimeError("original stream fd is still open")
            open(marker, "a").close()                       # proves the callback ran AND the checks above passed (worker process only)
            ex()
        adapter = self.B.make_stdio_worker(run_record_raise if record_raise else run, **kw)

        def worker(conn):
            held[0] = conn.fileno()
            fd = os.open(errpath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.dup2(fd, 2)                                  # worker-private stderr arranged BEFORE the adapter runs
            if fd != 2:
                os.close(fd)
            return adapter(conn)
        self._inner = self.B.make_supervisor_spawn(worker)
        return self.mk(cap)

    def readline(self, peer):
        peer.settimeout(STEP)
        buf = b""
        end = time.monotonic() + STEP
        while not buf.endswith(b"\n") and time.monotonic() < end:
            self.b.poll(0.02)
            try:
                c = peer.recv(1)
            except (BlockingIOError, socket.timeout):
                continue
            if not c:
                break
            buf += c
        return buf

    def settle(self):
        """Supervisor collected + cleanup of fixture-owned resources; returns the table's held count afterwards."""
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0), "supervisor was not collected")
        self.b._stream_detach()
        self.b._report_close_all()
        for _ in range(5):
            self.b.poll(0.02)
        return self.table.held()

    def test_real_round_trip_through_exec_separate_stderr_closed_descriptor_and_release(self):
        self.arm(1)
        peer = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
        self.assertEqual(self.calls, [1])                           # reservation already held when the starter ran
        peer.settimeout(STEP)
        rep = json.loads(self.readline(peer).decode())
        self.assertEqual(rep["fds"], [0, 1, 2], rep)                # original stream fd closed; no report/broker/listener descriptor
        self.assertTrue(rep["sock"] and rep["same"] and rep["blocking"], rep)
        self.assertEqual(self.table.held(), 1)                      # still held while the worker runs
        peer.sendall(b"hello\n")
        self.assertEqual(self.readline(peer), b"ECHO:HELLO\n")      # real bidirectional exchange via the exec'd child's stdin/stdout
        self.assertTrue(self.pump(lambda: self.table.held() == 0), "slot not released after clean terminal report + reap")
        self.assertEqual(self.b.collector.pending(), 0)
        peer.settimeout(STEP)
        self.assertEqual(peer.recv(64), b"")                        # EOF and nothing else: stderr never travelled on the stream
        self.assertEqual(open(self.err).read(), "ERR-MARK\n")        # stderr stayed separate
        self.assertTrue(os.path.exists(self.marker))

    def test_limits_survive_exec_in_worker_only_and_broker_is_unchanged(self):
        import resource
        kinds = (resource.RLIMIT_NPROC, resource.RLIMIT_NOFILE, resource.RLIMIT_CORE)
        before = [resource.getrlimit(r) for r in kinds]
        self.arm(1)
        peer = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
        rep = json.loads(self.readline(peer).decode())
        n, f = self.B.OP_NPROC, self.B.OP_NOFILE
        self.assertEqual(rep["rl"], [[n, n], [f, f], [0, 0]], rep)   # soft AND hard, observed after exec, from the same existing helper
        peer.sendall(b"x\n")
        self.assertEqual(self.readline(peer), b"ECHO:X\n")
        self.assertTrue(self.pump(lambda: self.table.held() == 0), "slot not released after clean exit")
        self.assertEqual([resource.getrlimit(r) for r in kinds], before)   # broker process limits untouched
        self.assertTrue(os.path.exists(self.marker))                 # entry control: the callback really ran after the limits

    def test_worker_limit_setup_failure_never_enters_callback_and_slot_stays_held(self):
        reached = os.path.join(self.dir, "limits.hook.reached")

        def boom():
            open(reached, "a").close()                               # observable proof the injected hook itself was reached (worker only)
            raise OSError(errno.EPERM, "synthetic limit failure")
        self.arm(1, record_raise=True, _limits=boom)                 # entry control: the same callback is entered in test_positive_control_*
        peer = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
        self.assertEqual(self.settle(), 1)                           # failed worker: capacity held after reap and cleanup
        self.assertTrue(os.path.exists(reached), "limits hook never reached: an earlier setup step failed, so this is not limit coverage")
        self.assertFalse(os.path.exists(self.entered), "callback entered despite a limit failure")
        self.assertFalse(os.path.exists(self.marker))
        peer.settimeout(STEP)
        self.assertEqual(peer.recv(64), b"")

    def test_default_limits_partial_setup_failure_at_nofile_never_enters_callback(self):
        """Default limits_pre path. In the disposable worker ONLY, the real NPROC pair is applied, then the NOFILE call is intercepted:
        the observed NPROC pair and the requested NOFILE pair go to a fixture-owned receipt and a synthetic exception is raised."""
        import resource
        kinds = (resource.RLIMIT_NPROC, resource.RLIMIT_NOFILE, resource.RLIMIT_CORE)
        before = [resource.getrlimit(r) for r in kinds]
        receipt = os.path.join(self.dir, "limits.receipt.json")
        real_set = resource.setrlimit
        nofile = resource.RLIMIT_NOFILE
        nproc = resource.RLIMIT_NPROC

        def intercept(kind, pair):
            if kind == nofile:
                with open(receipt, "w") as f:                      # worker process only: observed NPROC (applied for real) + requested NOFILE
                    json.dump({"nproc": list(resource.getrlimit(nproc)), "nofile_requested": list(pair)}, f)
                raise OSError(errno.EPERM, "synthetic NOFILE setup failure")
            return real_set(kind, pair)

        entered = self.entered

        def run_record_raise():                                     # same failure-case callback shape as arm(record_raise=True)
            open(entered, "a").close()
            raise RuntimeError("failure-case callback entered")
        adapter_worker = self.B.make_stdio_worker(run_record_raise)  # default _limits: exactly limits_pre(OP_NPROC, OP_NOFILE)

        def worker(conn):
            resource.setrlimit = intercept                          # runs only in the forked worker: parent's attribute is never touched
            return adapter_worker(conn)
        self._inner = self.B.make_supervisor_spawn(worker)
        self.mk(1)
        peer = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
        self.assertEqual(self.settle(), 1)                           # reaped + cleaned up, slot still held after the failed worker
        self.assertIs(resource.setrlimit, real_set)                  # injection never leaked into the parent
        self.assertTrue(os.path.exists(receipt), "NOFILE step never reached")
        with open(receipt) as f:
            got = json.load(f)
        n, fl = self.B.OP_NPROC, self.B.OP_NOFILE
        self.assertEqual(got, {"nproc": [n, n], "nofile_requested": [fl, fl]})
        self.assertFalse(os.path.exists(self.entered), "callback entered despite a NOFILE setup failure")
        self.assertFalse(os.path.exists(self.marker))
        peer.settimeout(STEP)
        self.assertEqual(peer.recv(64), b"")                         # EOF, no stream data
        self.assertEqual([resource.getrlimit(r) for r in kinds], before)   # parent limit pairs unchanged

    def dup2_failing_at(self, n):
        """Injected _dup2: logs each target, uses the real dup2 until call number n, which raises."""
        logp = os.path.join(self.dir, "dup2.log")

        def inj(src, dst):
            with open(logp, "a") as f:
                f.write("%d\n" % dst)
            with open(logp) as f:
                count = len(f.read().split())
            if count == n:
                raise OSError(errno.EBADF, "injected setup failure")
            return os.dup2(src, dst)
        return inj, logp

    def _setup_failure(self, n, expect_targets):
        inj, logp = self.dup2_failing_at(n)
        self.arm(1, record_raise=True, _dup2=inj)
        peer = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
        self.assertEqual(self.settle(), 1)                          # slot retained through supervisor collection and cleanup
        with open(logp) as f:
            self.assertEqual(f.read().split(), expect_targets)
        self.assertFalse(os.path.exists(self.entered), "callback entered despite a setup failure")
        self.assertFalse(os.path.exists(self.marker), "callback ran despite a setup failure")
        self.assertEqual(os.path.getsize(self.err), 0)              # stderr was precreated before the adapter; nothing wrote to it
        peer.settimeout(STEP)
        self.assertEqual(peer.recv(64), b"")                        # worker gone, nothing exec'd, no stream data

    def test_positive_control_failure_callback_entry_survives_its_exception(self):
        self.arm(1, record_raise=True)                              # no dup failure: the adapter really invokes the raising callback
        peer = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
        self.assertEqual(self.settle(), 1)                          # failed worker: slot stays held after reap and cleanup
        self.assertTrue(os.path.exists(self.entered), "entry record did not survive the callback exception")
        self.assertFalse(os.path.exists(self.marker))               # failure-case callback never writes the success marker
        peer.settimeout(STEP)
        self.assertEqual(peer.recv(64), b"")

    def test_first_dup2_failure_never_invokes_callback_and_slot_stays_held(self):
        self._setup_failure(1, ["0"])

    def test_second_dup2_failure_after_stdin_dup_never_invokes_callback_and_slot_stays_held(self):
        self._setup_failure(2, ["0", "1"])                          # stdin duplication succeeded; failure is at stdout setup

    def test_nonzero_worker_exit_keeps_slot_held_after_reap_and_cleanup(self):
        self.arm(1, code=3)
        peer = self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1))
        self.readline(peer)
        peer.sendall(b"x\n")
        self.assertEqual(self.readline(peer), b"ECHO:X\n")
        self.assertEqual(self.settle(), 1)                          # clean cleanup + successful reap, but the worker failed
        self.assertTrue(os.path.exists(self.marker))

    def test_exec_failure_returns_nonzero_and_keeps_slot_held(self):
        self.arm(1, target=("/nonexistent/hoss-test-target",))
        self.connect()
        self.assertTrue(self.pump(lambda: len(self.calls) == 1))
        self.assertEqual(self.settle(), 1)
        self.assertTrue(os.path.exists(self.entered))               # callback was entered
        self.assertTrue(os.path.exists(self.marker))                # pre-exec checks passed (marker only after them); exec failed, worker did not claim success

    def test_standard_descriptor_collisions_and_bad_streams_rejected_before_any_action(self):
        called = []
        dup_calls = []
        w = self.B.make_stdio_worker(lambda: called.append(1), _dup2=lambda *a: dup_calls.append(a))
        for fd in (0, 1, 2, -1, None):
            with self.subTest(fd=fd):
                c = _FakeConn(fd)
                self.assertEqual(w(c), self.B.WORKER_STDIO_SETUP)
                self.assertFalse(c.closed)                          # nothing was closed or duplicated
        self.assertEqual((called, dup_calls), ([], []))

    def test_trusted_injection_is_validated_and_exec_target_is_fixed(self):
        with self.assertRaises(TypeError):
            self.B.make_stdio_worker("not callable")
        for bad in ((), [], "ls", ("ls",), ("/bin/ls", 1), ("/bin/ls\0x",), None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.B.exec_fixed(bad)
        self.assertEqual(self.B.make_stdio_worker.__code__.co_varnames[:1], ("run",))   # the only caller-visible knob is the trusted callback

    def test_adapter_is_disabled_by_default_and_not_wired(self):
        import ast
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jumpbox", "image", "hoss_broker.py")
        with open(path) as f:
            src = f.read()
        main = src[src.index("def main_front("):]
        self.assertNotIn("make_stdio_worker", main)
        self.assertNotIn("exec_fixed", main)
        self.assertNotIn("_candidate_inetd_starter", main)
        calls = {}                                                   # function name -> set of names of the functions that call it
        for fn in [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef)]:
            for c in [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]:
                calls.setdefault(c.func.id, set()).add(fn.name)
        self.assertEqual(calls.get("make_stdio_worker", set()), {"_candidate_inetd_starter"})
        self.assertEqual(calls.get("exec_fixed", set()), {"_candidate_inetd_starter"})
        self.assertNotIn("_candidate_inetd_starter", calls)          # nothing calls the factory
        refs = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Name) and n.id == "_candidate_inetd_starter"]
        self.assertEqual(len(refs), 0)                               # and nothing even references it (defined only)


class CandidateInetdStarter(unittest.TestCase):
    """Composition of the disabled candidate starter. No sshd is ever executed: os.execve is replaced by a recorder that never execs."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()

    def capture(self):
        B, seen = self.B, {}
        real_w, real_s = B.make_stdio_worker, B.make_supervisor_spawn

        def w(run, *a, **k):
            seen["run"], seen["wargs"] = run, (a, k)
            return real_w(run, *a, **k)

        def s(worker, *a, **k):
            seen["worker"], seen["sargs"] = worker, (a, k)
            return real_s(worker, *a, **k)
        return seen, w, s

    def test_construction_has_no_side_effects_and_composes_the_three_pieces(self):
        B = self.B
        seen, w, s = self.capture()
        with mock.patch.object(B, "make_stdio_worker", w), mock.patch.object(B, "make_supervisor_spawn", s), \
                mock.patch.object(B.os, "fork", side_effect=AssertionError("fork")), \
                mock.patch.object(B.os, "execve", side_effect=AssertionError("exec")):
            spawn = B._candidate_inetd_starter()
        self.assertTrue(callable(spawn))
        self.assertEqual(seen["wargs"], ((), {}))                    # default limits, default dup2
        self.assertEqual(seen["sargs"], ((), {}))                    # no deadline override
        self.assertEqual(seen["worker"].__name__, "worker")

    def test_exec_intent_is_fixed_argv_and_minimal_env_despite_ambient_variables(self):
        B = self.B
        seen, w, s = self.capture()
        with mock.patch.object(B, "make_stdio_worker", w), mock.patch.object(B, "make_supervisor_spawn", s):
            B._candidate_inetd_starter()
        calls = []
        ambient = {"LD_PRELOAD": "/tmp/x", "SSH_AUTH_SOCK": "/tmp/a", "PATH": "/tmp/evil", "HOSS_X": "1"}
        with mock.patch.dict(os.environ, ambient), mock.patch.object(B.os, "execve", lambda *a: calls.append(a)):
            seen["run"]()
        self.assertEqual(len(calls), 1)
        path, argv, env = calls[0]
        self.assertEqual(path, "/usr/sbin/sshd")
        self.assertEqual(argv, ["/usr/sbin/sshd", "-i", "-e", "-f", B.FRONT_SSHD_CONFIG])
        self.assertEqual(env, {"PATH": "/usr/bin:/bin", "LANG": "C"})
        self.assertEqual(B.FRONT_SSHD[:2], ["/usr/sbin/sshd", "-D"])  # the mutable auxiliary list is untouched

    def test_exec_failure_is_fail_closed(self):
        B = self.B
        seen, w, s = self.capture()
        with mock.patch.object(B, "make_stdio_worker", w), mock.patch.object(B, "make_supervisor_spawn", s):
            B._candidate_inetd_starter()
        for exc in (OSError(errno.ENOENT, "no such file"), RuntimeError("boom")):
            with mock.patch.object(B.os, "execve", side_effect=exc):
                # same trusted worker body with only the fd plumbing neutralised (no dup2 onto this process's stdio, no limits)
                run = seen["run"]
                worker = B.make_stdio_worker(run, _dup2=lambda *x: None, _limits=lambda: None)
                c, d = socket.socketpair()
                try:
                    self.assertEqual(worker(c), B.WORKER_STDIO_RETURNED)   # returns non-zero: the supervisor keeps the slot held
                finally:
                    c.close()
                    d.close()


for _n in dir(StreamIntakeThroughPoll):                              # only this class's own tests: do not re-run the inherited intake suite
    if _n.startswith("test") and _n not in StdioAdapterThroughPoll.__dict__:
        setattr(StdioAdapterThroughPoll, _n, None)


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc/self/fd are Linux primitives")
class CandidateInetdStarterThroughPoll(StreamIntakeThroughPoll):
    """The ACTUAL object returned by B._candidate_inetd_starter() (default limits, fixed sshd argv/env) behind the real Broker.poll(),
    stream intake, reservation, supervisor, worker setup, report channel and collector. No sshd is ever executed: a fail-closed test-only
    os.execve recorder is installed BEFORE the factory is constructed and never delegates to any real exec. FIXTURE proof only: no
    inetd compatibility, idle policy, UID or 8x4<=224 claim."""

    def install_recorder(self, mode):
        """Patch os.execve (before factory construction) with a recorder. In the forked worker it writes an atomic receipt of what the
        worker is about to exec plus its CURRENT NPROC/NOFILE/CORE pairs, then either _exit(0) ('ok') or raises ENOENT ('enoent').
        In the parent it must never run; any call there fails closed."""
        import resource
        B, receipt, parent = self.B, os.path.join(self.dir, "exec.receipt.json"), os.getpid()
        self.receipt = receipt
        kinds = (resource.RLIMIT_NPROC, resource.RLIMIT_NOFILE, resource.RLIMIT_CORE)

        def recorder(path, argv, env):
            if os.getpid() == parent:
                raise AssertionError("execve recorder reached in the parent process")
            body = {"path": path, "argv": list(argv), "env": dict(env), "rl": [list(resource.getrlimit(k)) for k in kinds]}
            tmp = receipt + ".tmp"
            with open(tmp, "w") as f:
                json.dump(body, f)
            os.replace(tmp, receipt)                         # atomic: the parent never sees a partial receipt
            if mode == "ok":
                os._exit(0)                                  # simulated success: never a real exec
            raise OSError(errno.ENOENT, "synthetic exec failure")
        self.real_execve = os.execve
        self.recorder = recorder
        patcher = mock.patch.object(B.os, "execve", recorder)
        patcher.start()                                      # the caller's try/finally restores it (stopped exactly once)
        return patcher

    def run_candidate(self, mode):
        B = self.B
        patcher = self.install_recorder(mode)
        try:
            self.assertIs(B.os.execve, self.recorder)        # guard is in place before the factory is built and before any start
            self._inner = B._candidate_inetd_starter()       # the actual returned object, not a hand-built worker
            self.mk(1)
            peer = self.connect()
            self.assertTrue(self.pump(lambda: len(self.calls) == 1), "no handoff")
            self.assertEqual(self.calls, [1])                # reservation already held when the starter ran
            self.assertTrue(self.pump(lambda: os.path.exists(self.receipt)), "worker never reached the exec recorder")
        finally:
            patcher.stop()
        self.assertIs(os.execve, self.real_execve)           # restored in the parent
        with open(self.receipt) as f:
            got = json.load(f)
        B = self.B
        self.assertEqual(got["path"], "/usr/sbin/sshd")
        self.assertEqual(got["argv"], ["/usr/sbin/sshd", "-i", "-e", "-f", B.FRONT_SSHD_CONFIG])
        self.assertEqual(got["env"], {"PATH": "/usr/bin:/bin", "LANG": "C"})
        n, f_ = B.OP_NPROC, B.OP_NOFILE
        self.assertEqual(got["rl"], [[n, n], [f_, f_], [0, 0]])   # default pairs, observed in the disposable worker only
        return peer

    def settle(self):
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0), "supervisor was not collected")
        self.b._stream_detach()
        self.b._report_close_all()
        for _ in range(5):
            self.b.poll(0.02)
        return self.table.held()

    def starter(self, mode="ok"):
        inner = self._inner

        def spawn(res, conn, report):
            self.calls.append(self.table.held())
            return inner(res, conn, report)
        return spawn

    def test_actual_candidate_success_releases_only_after_clean_terminal_report_and_reap(self):
        import resource
        kinds = (resource.RLIMIT_NPROC, resource.RLIMIT_NOFILE, resource.RLIMIT_CORE)
        before = [resource.getrlimit(r) for r in kinds]
        peer = self.run_candidate("ok")
        self.assertTrue(self.pump(lambda: self.table.held() == 0), "slot not released after clean terminal report + reap")
        self.assertEqual(self.b.collector.pending(), 0)      # released only once the supervisor was collected
        peer.settimeout(STEP)
        self.assertEqual(peer.recv(64), b"")                 # worker exited: EOF, nothing else on the stream
        self.assertEqual([resource.getrlimit(r) for r in kinds], before)   # parent limit pairs untouched

    def test_actual_candidate_exec_enoent_keeps_slot_held_after_collection_and_cleanup(self):
        peer = self.run_candidate("enoent")                  # receipt proves the worker really reached exec before failing
        self.assertEqual(self.settle(), 1)                   # reaped and cleaned up, failed worker: capacity stays held
        peer.settimeout(STEP)
        self.assertEqual(peer.recv(64), b"")


for _n in dir(StreamIntakeThroughPoll):                              # only this class's own tests: do not re-run the inherited intake suite
    if _n.startswith("test") and _n not in CandidateInetdStarterThroughPoll.__dict__:
        setattr(CandidateInetdStarterThroughPoll, _n, None)


class SupervisorDeadlineIsolated(unittest.TestCase):
    """Pure-double tests of the supervisor's deadline logic: no real children, signals, descriptors or subreaper are touched."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()

    class Clock:
        def __init__(self):
            self.t, self.sleeps = 100.0, []

        def now(self):
            return self.t

        def sleep(self, d):
            self.sleeps.append(d)
            self.t += d

    def run_collect(self, script, budget=1.0, tick=0.0):
        """script entries: ('st', pid, status) | ('none',) | ('echild',) | ('oserr',), one per waitpid call."""
        c = self.Clock()
        it = iter(script)
        wrote, closed = [], []

        def waitpid(p, f):
            c.t += tick
            e = next(it, None)
            if e is None:
                raise AssertionError("waitpid called after the script ended")
            if e[0] == "st":
                return e[1], e[2]
            if e[0] == "none":
                return 0, 0
            if e[0] == "echild":
                raise ChildProcessError()
            raise OSError("x")
        code = self.B._collect_and_report(7, 55, c.t + budget, waitpid=waitpid, now=c.now, sleep=c.sleep,
                                          write=wrote.append, close=closed.append)
        return code, wrote, closed, c

    def test_timely_success_publishes_one_frame(self):
        code, wrote, closed, c = self.run_collect([("none",), ("st", 8, 0), ("st", 7, 0), ("echild",)])
        self.assertEqual((code, wrote, closed), (self.B.SUP_OK, [55], [55]))
        self.assertEqual(c.sleeps, [0.02])

    def test_worker_failure_still_reports_completeness(self):
        code, wrote, _, _ = self.run_collect([("st", 7, 256), ("echild",)])
        self.assertEqual((code, wrote), (self.B.SUP_WORKER_FAILED, [55]))

    def test_continuous_statuses_cannot_postpone_the_deadline(self):
        code, wrote, _, c = self.run_collect([("st", 100 + i, 0) for i in range(1000)], budget=0.5, tick=0.01)
        self.assertEqual((code, wrote), (self.B.SUP_DEADLINE, []))
        self.assertLessEqual(c.t, 100.0 + 0.5 + 0.011)

    def test_late_echild_after_deadline_publishes_nothing(self):
        code, wrote, closed, _ = self.run_collect([("st", 7, 0), ("echild",)], budget=0.05, tick=0.03)
        self.assertEqual((code, wrote, closed), (self.B.SUP_DEADLINE, [], []))

    def test_sleep_is_capped_by_remaining_budget_10ms(self):
        code, wrote, _, c = self.run_collect([("none",)] * 5, budget=0.01)
        self.assertEqual((code, wrote), (self.B.SUP_DEADLINE, []))
        self.assertTrue(c.sleeps and max(c.sleeps) <= 0.01 + 1e-9, c.sleeps)   # capped by the remaining budget, never the 20 ms poll
        self.assertLessEqual(sum(c.sleeps), 0.01 + 1e-9)
        self.assertLessEqual(c.t, 100.01 + 1e-9)

    def test_expired_before_first_wait_never_waits(self):
        c = self.Clock()
        calls = []
        r = self.B._collect_and_report(7, 55, c.t, waitpid=lambda *a: calls.append(a), now=c.now, sleep=c.sleep, write=calls.append)
        self.assertEqual((r, calls), (self.B.SUP_DEADLINE, []))

    def test_missing_worker_status_and_wait_error_give_no_frame(self):
        code, wrote, _, _ = self.run_collect([("st", 9, 0), ("echild",)])
        self.assertEqual((code, wrote), (self.B.SUP_EVIDENCE, []))
        code, wrote, _, _ = self.run_collect([("oserr",)])
        self.assertEqual((code, wrote), (self.B.SUP_EVIDENCE, []))

    def test_invalid_nonfinite_and_unrepresentable_budgets_rejected(self):
        for bad in (0, -1, -0.0, "x", True, False, [1], float("nan"), float("inf"), -float("inf"), 10 ** 400):
            self.assertIsNone(self.B._budget_end(bad), repr(bad))
        self.assertIsNone(self.B._budget_end(1e-300, now=lambda: 1000.0))   # expiry would equal now
        self.assertIsNone(self.B._budget_end(1, now=lambda: float("inf")))
        self.assertIsNotNone(self.B._budget_end(0.5))
        self.assertIsNotNone(self.B._budget_end(3))
        self.assertIs(self.B._budget_end(None, now=lambda: 1 / 0), self.B.NO_EXPIRY)   # deliberate None: sentinel, clock never read
        self.assertIsNot(self.B._budget_end(5), self.B.NO_EXPIRY)
        self.assertFalse(hasattr(self.B, "SUP_DEFAULT_BUDGET"))

    def test_none_budget_has_no_expiry_blocking_wait_no_sleep(self):
        c = self.Clock()
        flags, wrote, closed = [], [], []
        script = iter([(8, 0), (7, 0)])

        def waitpid(p, f):
            flags.append((p, f))
            c.t += 4000.0                      # simulated long-lived successful worker, far beyond any finite default
            e = next(script, None)
            if e is None:
                raise ChildProcessError()
            return e
        code = self.B._collect_and_report(7, 55, self.B._budget_end(None), waitpid=waitpid, now=c.now, sleep=c.sleep,
                                          write=wrote.append, close=closed.append)
        self.assertEqual((code, wrote, closed), (self.B.SUP_OK, [55], [55]))
        self.assertEqual(flags, [(-1, 0)] * 3)             # blocking flag zero on every wait
        self.assertEqual(c.sleeps, [])
        self.assertGreater(c.t, 100.0 + 8000)

    def test_none_budget_without_status_or_with_wait_error_gives_no_frame(self):
        wrote = []

        def echild(p, f):
            raise ChildProcessError()

        def oserr(p, f):
            raise OSError("x")
        n = self.B.NO_EXPIRY
        self.assertEqual(self.B._collect_and_report(7, 55, n, waitpid=echild, write=wrote.append), self.B.SUP_EVIDENCE)
        self.assertEqual(self.B._collect_and_report(7, 55, n, waitpid=oserr, write=wrote.append), self.B.SUP_EVIDENCE)
        self.assertEqual(wrote, [])

    def test_invalid_budget_rejected_before_setup_but_none_is_not(self):
        for bad in (0, -1, float("nan"), float("inf"), True, "x"):
            self.assertIsNone(self.B._budget_end(bad), repr(bad))          # invalid numeric: rejected (setup error)
        self.assertIs(self.B._budget_end(None), self.B.NO_EXPIRY)          # None is deliberate, never confused with invalid
        import inspect
        src = inspect.getsource(self.B._supervise)
        self.assertEqual(src.count("_budget_end("), 1)                     # expiry computed once, before any side effect
        self.assertLess(src.index("_budget_end("), src.index("_set_subreaper()"))


# ---------------------------------------------------------------------------------------------------------------------------------
# TEST-ONLY exec-vs-setup-failure distinction for make_stdio_worker, independent of the exit code. Releases nothing, changes nothing.
#
# Evidence model (two private, per-child pipes created by the fixture; nothing global, no PID polling, no logs):
#   ERR  (O_CLOEXEC, written ONLY by the fixture wrapper in the forked child): "ENTER\n" immediately before the trusted callback is
#        entered (so before any exec attempt); "RET:<n>\n" after make_stdio_worker's worker returned (n is the value it returned).
#        Being close-on-exec it is closed by a SUCCESSFUL exec and therefore never carries a "RET" for an exec'd image.
#   AFF  (inheritable, so it survives a successful exec): written ONLY by the exec'd benign image: "EXEC:<its pid>\n". Exec keeps the pid.
# Classification (exact byte match; anything else is rejected, never guessed):
#   EXEC_OK    ERR == "ENTER\n"            AFF == "EXEC:<child pid>\n"  child exited normally (any code, 0..255 incl. 95/96/255)
#   EXEC_FAIL  ERR == "ENTER\nRET:96\n"    AFF == ""                    child exited normally with 96 (callback entered, returned/raised)
#   SETUP_FAIL ERR == "RET:95\n"           AFF == ""                    child exited normally with 95 (callback never entered)
# An EOF with nothing, a signal death, a RET that disagrees with the exact wait status, a missing/extra/duplicated/malformed line, or a
# collection deadline is NEVER classified: EOF alone proves nothing. The worker's outcome (exact waitpid status) and the collection
# evidence (what was read, whether the bounded collection completed) are kept as separate fields.
# Assumptions / LIMITS (explicit): the evidence exists only because the fixture wrapper and the fixed benign image cooperate; the
# production supervisor has no such channel and this proves NOTHING about it beyond "the distinction is achievable only with an
# affirmative per-child channel, never from exit codes". ENTER precedes execve, so the exec claim rests on the image's own AFF report.
# A forged/compromised image or wrapper is out of scope (both are fixed, trusted test code). Linux fork/exec semantics only.
# ---------------------------------------------------------------------------------------------------------------------------------
EXEC_OK, EXEC_FAIL, SETUP_FAIL = "EXEC_OK", "EXEC_FAIL", "SETUP_FAIL"
_AFF_CHILD = r'''
import os, signal, sys
signal.alarm(30)
os.write(int(sys.argv[1]), ("EXEC:%d\n" % os.getpid()).encode())
os.close(int(sys.argv[1]))
mode = sys.argv[3]
if mode == "sleep":
    signal.pause()
if mode == "kill":
    os.kill(os.getpid(), signal.SIGKILL)
sys.exit(int(sys.argv[2]))
'''


class Unclassified(Exception):
    pass


def classify_exec_evidence(err, aff, status, pid, complete):
    """(kind, exit_code) or raises Unclassified. err/aff are bytes read to EOF; status is the exact waitpid status or None."""
    if not complete or status is None:
        raise Unclassified("collection incomplete or no exact wait status")
    if not os.WIFEXITED(status):
        raise Unclassified("worker did not exit normally (signal/other)")
    code = os.WEXITSTATUS(status)
    if err == b"ENTER\n":
        if aff == b"EXEC:%d\n" % pid:
            return EXEC_OK, code
        raise Unclassified("callback entered but no matching exec report")
    if err == b"ENTER\nRET:96\n":
        if aff == b"" and code == 96:
            return EXEC_FAIL, code
        raise Unclassified("exec-failure report contradicts exit status or exec report")
    if err == b"RET:95\n":
        if aff == b"" and code == 95:
            return SETUP_FAIL, code
        raise Unclassified("setup-failure report contradicts exit status or exec report")
    raise Unclassified("missing, ambiguous or malformed evidence")


def _read_to_eof(fd, end, buf_max=256):
    """Bounded read of one pipe to EOF before the absolute monotonic deadline `end`. (bytes, completed)."""
    data = b""
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return data, False
        r, _, _ = select.select([fd], [], [], min(left, 0.2))
        if not r:
            continue
        chunk = os.read(fd, 64)
        if not chunk:
            return data, True
        data += chunk
        if len(data) > buf_max:
            return data, False


class _Ops:
    """Seams for every OS call the fixture makes, so tests can inject failures deterministically. Production use is plain os/socket."""

    def socketpair(self):
        return socket.socketpair()

    def pipe2(self, flags):
        return os.pipe2(flags)

    def pipe(self):
        return os.pipe()

    def fork(self):
        return os.fork()

    def waitpid(self, pid, flags):
        return os.waitpid(pid, flags)

    def kill(self, pid, sig):
        os.kill(pid, sig)

    def close(self, fd):
        os.close(fd)


def run_worker_case(B, inner, kw=None, conn_closed=False, silent=False, deadline=10.0, child_args=None, ops=None):
    """Fork ONE owned child that runs the real make_stdio_worker over one end of a private socketpair, then collect. Returns a dict with
    SEPARATE worker outcome ('status') and collection evidence ('err','aff','complete').
    Exception-safe: every endpoint acquired is closed exactly once even if acquisition, fork or collection fails; a live owned child is
    killed and reaped (bounded) on any exceptional exit; nothing is signalled after the child was reaped, after ECHILD, or once ownership
    is lost; the original error stays visible (cleanup problems are raised chained FROM it) and incomplete cleanup fails closed."""
    ops = ops or _Ops()
    a = b = None
    fds = {}                                             # name -> fd still owned (popped when closed: never closed twice)
    st = {"pid": None, "owned": False}

    def reap(flags):
        try:
            got, status_ = ops.waitpid(st["pid"], flags)
        except ChildProcessError:
            st["owned"] = False                          # ECHILD: ownership lost; never signal this pid again
            raise
        if got == st["pid"]:
            st["owned"] = False
        return got, status_

    def cleanup():
        problems = []
        for n in list(fds):
            fd = fds.pop(n)
            try:
                ops.close(fd)
            except OSError as e:
                problems.append("close %s: %s" % (n, e))
        for sock in (a, b):
            if sock is not None:
                try:
                    sock.close()
                except OSError as e:
                    problems.append("socket close: %s" % e)
        if st["owned"]:
            try:
                reap(os.WNOHANG)                         # may already be a zombie: reap first, never signal a finished child
            except OSError:
                pass                                     # ECHILD clears ownership inside reap()
            if st["owned"]:
                try:
                    ops.kill(st["pid"], signal.SIGKILL)  # unreaped (alive or zombie): the pid cannot have been reused
                except ProcessLookupError:
                    pass
                except OSError as e:
                    problems.append("kill: %s" % e)
                stop = time.monotonic() + 5.0
                while st["owned"] and time.monotonic() < stop:
                    try:
                        reap(os.WNOHANG)
                    except OSError:
                        pass
                    if st["owned"]:
                        time.sleep(0.01)
            if st["owned"]:
                problems.append("owned child %s not reaped" % st["pid"])
        return problems

    try:
        a, b = ops.socketpair()
        fds["err_r"], fds["err_w"] = ops.pipe2(os.O_CLOEXEC)
        fds["aff_r"], fds["aff_w"] = ops.pipe()
        os.set_inheritable(fds["aff_w"], True)
        os.set_inheritable(fds["aff_r"], False)
        err_r, err_w, aff_r, aff_w = fds["err_r"], fds["err_w"], fds["aff_r"], fds["aff_w"]
        pid = ops.fork()
        if pid == 0:                                     # ---- child: never returns into unittest
            rc = 70
            try:
                os.close(err_r); os.close(aff_r); a.close()
                if silent:
                    os._exit(95)                         # exits with a worker-looking code but reports NOTHING
                if conn_closed:
                    b.close()

                def run():
                    os.write(err_w, b"ENTER\n")
                    inner(aff_w)
                worker = B.make_stdio_worker(run, **(kw or {}))
                try:
                    rc = worker(b)
                except BaseException:
                    rc = 97
                os.write(err_w, b"RET:%d\n" % rc)
            finally:
                os._exit(rc)
        st["pid"], st["owned"] = pid, True
        # ---- parent
        for n in ("err_w", "aff_w"):
            ops.close(fds.pop(n))
        b.close()
        end = time.monotonic() + deadline
        status, killed, err, aff, complete = None, False, b"", b"", False
        while status is None:
            got, stt = reap(os.WNOHANG)
            if got == pid:
                status = stt
            elif time.monotonic() >= end:
                killed = True
                ops.kill(pid, signal.SIGKILL)
                stop = time.monotonic() + 5.0            # bounded reap: never block forever on a child that cannot be collected
                while status is None:
                    got, stt = reap(os.WNOHANG)
                    if got == pid:
                        status = stt                     # owned cleanup; the status is recorded but the evidence is flagged incomplete
                    elif time.monotonic() >= stop:
                        raise OSError(errno.ETIMEDOUT, "killed child not reaped within bound")
                    else:
                        time.sleep(0.01)
            else:
                time.sleep(0.01)
        # every writer was the (now reaped) child; remaining reads are bounded as well
        end2 = time.monotonic() + 5.0
        err, c1 = _read_to_eof(err_r, end2)
        aff, c2 = _read_to_eof(aff_r, end2)
        complete = c1 and c2 and not killed
    except BaseException as exc:
        problems = cleanup()
        if problems:
            raise RuntimeError("fixture cleanup incomplete: " + "; ".join(problems)) from exc
        raise
    problems = cleanup()
    if problems:
        raise RuntimeError("fixture cleanup incomplete: " + "; ".join(problems))
    return {"pid": pid, "status": status, "err": err, "aff": aff, "complete": complete, "killed": killed}


class _RecOps(_Ops):
    """Recording ops: remembers every endpoint handed out and every signal requested; named calls can be made to fail once."""

    def __init__(self, fail=None, sleeper=False):
        self.fail, self.fds, self.pids, self.kills, self.closed = dict(fail or {}), [], [], [], []
        self.sleeper = sleeper                           # fork seam: the child is a bounded sleeper that never enters worker code

    def _maybe(self, name):
        exc = self.fail.pop(name, None)
        if exc is not None:
            raise exc

    def socketpair(self):
        self._maybe("socketpair")
        x, y = socket.socketpair()
        self.fds += [x.fileno(), y.fileno()]
        return x, y

    def pipe2(self, flags):
        self._maybe("pipe2")
        r, w = os.pipe2(flags)
        self.fds += [r, w]
        return r, w

    def pipe(self):
        self._maybe("pipe")
        r, w = os.pipe()
        self.fds += [r, w]
        return r, w

    def fork(self):
        self._maybe("fork")
        pid = os.fork()
        if pid == 0 and self.sleeper:
            # deterministic owned child, independent of the fixture pipes (no EPIPE/ENTER race): sleep a bounded time, then _exit
            try:
                time.sleep(30)
            finally:
                os._exit(0)
        if pid:
            self.pids.append(pid)
        return pid

    def waitpid(self, pid, flags):
        self._maybe("waitpid")
        return os.waitpid(pid, flags)

    def kill(self, pid, sig):
        self.kills.append((pid, sig))
        self._maybe("kill")
        os.kill(pid, sig)

    def close(self, fd):
        self.closed.append(fd)
        os.close(fd)


@unittest.skipUnless(LINUX, "Linux-only fork/exec evidence")
class WorkerFixtureTeardown(unittest.TestCase):
    """TEST-ONLY: run_worker_case releases everything and never leaks or mis-signals a child, whatever fails and wherever."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()

    @staticmethod
    def open_fd(fd):
        try:
            os.fstat(fd)
            return True
        except OSError:
            return False

    def assert_all_closed(self, ops):
        self.assertTrue(ops.fds)
        self.assertEqual([fd for fd in ops.fds if self.open_fd(fd)], [], "descriptor leaked")

    def backstop(self, ops):
        """Independent safety net: kill/reap anything the fixture failed to (only pids this test forked)."""
        def go():
            for pid in ops.pids:
                try:
                    if os.waitpid(pid, os.WNOHANG)[0] == 0:
                        os.kill(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)
                except (ChildProcessError, ProcessLookupError):
                    pass
        self.addCleanup(go)

    def assert_reaped(self, pid):
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)

    @staticmethod
    def sleeper(aff_w):
        time.sleep(60)

    def test_successful_run_closes_everything_and_signals_nothing(self):
        # A genuinely successful run needs a real exec of the cooperative fixed child (exit 0). A returning callback is NOT success:
        # it is WORKER_STDIO_RETURNED (96), covered separately below.
        ops = _RecOps()
        self.backstop(ops)
        argv = (sys.executable, "-I", "-c", _AFF_CHILD)

        def inner(aff_w):
            self.B.exec_fixed(argv + (str(aff_w), "0", "exit"))()
        r = run_worker_case(self.B, inner, ops=ops)
        self.assertTrue(r["complete"])
        self.assertFalse(r["killed"])
        self.assertEqual(classify_exec_evidence(r["err"], r["aff"], r["status"], r["pid"], r["complete"]), (EXEC_OK, 0))
        self.assertEqual(ops.kills, [])
        self.assert_all_closed(ops)
        self.assertEqual(len(ops.closed), len(set(ops.closed)))
        self.assert_reaped(r["pid"])

    def test_callback_return_is_worker_stdio_returned_not_success(self):
        ops = _RecOps()
        self.backstop(ops)
        r = run_worker_case(self.B, lambda w: None, ops=ops)
        self.assertTrue(r["complete"])
        self.assertEqual(os.WEXITSTATUS(r["status"]), self.B.WORKER_STDIO_RETURNED)
        self.assertEqual(classify_exec_evidence(r["err"], r["aff"], r["status"], r["pid"], r["complete"]), (EXEC_FAIL, 96))
        self.assertEqual(ops.kills, [])
        self.assert_all_closed(ops)
        self.assertEqual(len(ops.closed), len(set(ops.closed)))
        self.assert_reaped(r["pid"])

    def test_acquisition_failures_close_what_was_acquired(self):
        for stage in ("pipe2", "pipe"):
            with self.subTest(stage):
                ops = _RecOps({stage: OSError(errno.EMFILE, "injected " + stage)})
                self.backstop(ops)
                with self.assertRaises(OSError) as cm:
                    run_worker_case(self.B, lambda w: None, ops=ops)
                self.assertEqual(cm.exception.errno, errno.EMFILE)
                self.assertEqual(ops.pids, [])
                self.assert_all_closed(ops)

    def test_fork_failure_closes_all_four_pipe_fds_and_the_socketpair(self):
        ops = _RecOps({"fork": OSError(errno.EAGAIN, "injected fork")})
        self.backstop(ops)
        with self.assertRaises(OSError) as cm:
            run_worker_case(self.B, lambda w: None, ops=ops)
        self.assertEqual(cm.exception.errno, errno.EAGAIN)
        self.assertEqual(len(ops.fds), 6)                 # 2 socket ends + 4 pipe ends were acquired
        self.assert_all_closed(ops)
        self.assertEqual(len(ops.closed), len(set(ops.closed)))   # no pipe endpoint closed twice

    def test_first_collection_error_kills_and_reaps_the_owned_live_child(self):
        ops = _RecOps({"waitpid": OSError(errno.EINTR, "injected wait")}, sleeper=True)
        self.backstop(ops)
        with self.assertRaises(OSError) as cm:
            run_worker_case(self.B, self.sleeper, ops=ops)
        self.assertEqual(cm.exception.errno, errno.EINTR)   # the original error stays the visible one
        self.assertEqual(len(ops.pids), 1)
        self.assert_reaped(ops.pids[0])
        self.assertEqual(ops.kills, [(ops.pids[0], signal.SIGKILL)])
        self.assert_all_closed(ops)
        self.assertEqual(len(ops.closed), len(set(ops.closed)))

    def test_lost_ownership_is_never_signalled(self):
        ops = _RecOps({"waitpid": ChildProcessError(errno.ECHILD, "injected: not our child")}, sleeper=True)
        self.backstop(ops)                                  # the real child is still alive here; only the backstop may touch it
        with self.assertRaises(ChildProcessError):
            run_worker_case(self.B, self.sleeper, ops=ops)
        self.assertEqual(ops.kills, [])
        self.assert_all_closed(ops)
        self.assertEqual(os.waitpid(ops.pids[0], os.WNOHANG), (0, 0))   # untouched by the fixture

    def test_incomplete_cleanup_fails_closed_with_original_error_chained(self):
        # first collection raises EINTR (the cause); every later WNOHANG reports the child still live; the cleanup kill fails (EPERM)
        ops = _RecOps({"kill": OSError(errno.EPERM, "injected kill")}, sleeper=True)
        self.backstop(ops)
        calls = []

        def wait(pid, flags):
            calls.append(flags)
            if len(calls) == 1:
                raise OSError(errno.EINTR, "injected wait")
            return (0, 0)
        ops.waitpid = wait
        ticks = iter(range(1000, 10 ** 6))
        with mock.patch.object(time, "monotonic", side_effect=lambda: float(next(ticks))):
            with self.assertRaises(RuntimeError) as cm:
                run_worker_case(self.B, self.sleeper, ops=ops)
        self.assertIn("kill: ", str(cm.exception))
        self.assertIn("not reaped", str(cm.exception))
        cause = cm.exception.__cause__
        self.assertIsInstance(cause, OSError)
        self.assertEqual(cause.errno, errno.EINTR)                  # the first collection error, not the kill failure
        self.assertEqual(len(ops.pids), 1)
        self.assertEqual(ops.kills, [(ops.pids[0], signal.SIGKILL)])  # exactly one signal, at the owned pid, attempted once
        self.assertGreater(len(calls), 2)                           # cleanup polled WNOHANG repeatedly, bounded by the fake clock
        self.assert_all_closed(ops)

    def test_timeout_reap_is_bounded(self):
        # deadline passes -> fixture kills the owned child; the child can never be observed as exited -> bounded, fails closed
        ops = _RecOps(sleeper=True)
        self.backstop(ops)
        ops.waitpid = lambda pid, flags: (0, 0)
        ticks = iter(range(1000, 10 ** 6))
        with mock.patch.object(time, "monotonic", side_effect=lambda: float(next(ticks))):
            with self.assertRaises(RuntimeError) as cm:
                run_worker_case(self.B, self.sleeper, deadline=1.0, ops=ops)
        self.assertIn("not reaped", str(cm.exception))
        self.assertEqual(cm.exception.__cause__.errno, errno.ETIMEDOUT)
        self.assertTrue(all(p == ops.pids[0] and s == signal.SIGKILL for p, s in ops.kills))
        self.assertGreaterEqual(len(ops.kills), 1)
        self.assert_all_closed(ops)

    def test_timeout_with_real_reap_marks_evidence_incomplete(self):
        ops = _RecOps(sleeper=True)
        self.backstop(ops)
        r = run_worker_case(self.B, self.sleeper, deadline=0.2, ops=ops)
        self.assertTrue(r["killed"])
        self.assertFalse(r["complete"])
        self.assertEqual(ops.kills, [(ops.pids[0], signal.SIGKILL)])
        self.assert_reaped(ops.pids[0])
        self.assert_all_closed(ops)


@unittest.skipUnless(LINUX, "Linux-only fork/exec evidence")
class StdioWorkerExecEvidence(unittest.TestCase):
    """TEST-ONLY: actual exec of a fixed benign worker vs pre-exec/setup failure, distinguished independently of the numeric exit code."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()
        assert os.path.isabs(sys.executable)

    def exec_inner(self, code, mode="exit"):
        argv = (sys.executable, "-I", "-c", _AFF_CHILD)

        def inner(aff_w):
            self.B.exec_fixed(argv + (str(aff_w), str(code), mode))()
        return inner

    def case(self, *a, **kw):
        r = run_worker_case(self.B, *a, **kw)
        with self.assertRaises(ChildProcessError):       # the child was reaped exactly once by the fixture
            os.waitpid(r["pid"], os.WNOHANG)
        return r

    def classify(self, r):
        return classify_exec_evidence(r["err"], r["aff"], r["status"], r["pid"], r["complete"])

    def test_successful_exec_then_any_exit_code_is_exec_ok(self):
        for code in (0, 7, 95, 96, 255):                 # 95/96 collide with the worker's own failure codes; 255 gets no special case
            with self.subTest(code=code):
                r = self.case(self.exec_inner(code))
                self.assertTrue(r["complete"])
                self.assertEqual(self.classify(r), (EXEC_OK, code))

    def test_setup_failures_are_setup_fail_with_95_and_never_entered(self):
        def boom(*_):
            raise OSError("injected")
        cases = {"closed_conn": dict(conn_closed=True), "dup2_error": dict(kw={"_dup2": boom}), "limits_error": dict(kw={"_limits": boom})}
        for name, extra in cases.items():
            with self.subTest(name):
                r = self.case(self.exec_inner(0), **extra)
                self.assertEqual(r["err"], b"RET:95\n")  # affirmative setup report; the callback was never entered
                self.assertEqual(r["aff"], b"")
                self.assertEqual(self.classify(r), (SETUP_FAIL, 95))

    def test_unsuccessful_exec_and_callback_return_are_exec_fail_with_96(self):
        def returns(aff_w):
            return None

        def raises(aff_w):
            raise RuntimeError("callback raised")

        def missing(aff_w):
            self.B.exec_fixed(("/nonexistent/hoss-no-such-worker",))()
        for name, inner in (("callback_returns", returns), ("callback_raises", raises), ("exec_fails", missing)):
            with self.subTest(name):
                r = self.case(inner)
                self.assertEqual(r["err"], b"ENTER\nRET:96\n")
                self.assertEqual(r["aff"], b"")
                self.assertEqual(self.classify(r), (EXEC_FAIL, 96))

    def test_same_numeric_result_different_kinds(self):
        ok95, ok96 = self.case(self.exec_inner(95)), self.case(self.exec_inner(96))
        setup = self.case(self.exec_inner(0), conn_closed=True)
        failed = self.case(lambda aff_w: None)
        for r, n in ((ok95, 95), (setup, 95), (ok96, 96), (failed, 96)):
            self.assertEqual(os.WEXITSTATUS(r["status"]), n)           # identical worker outcome ...
        self.assertEqual([self.classify(r)[0] for r in (ok95, setup, ok96, failed)], [EXEC_OK, SETUP_FAIL, EXEC_OK, EXEC_FAIL])  # ... distinct kinds

    def test_missing_ambiguous_signal_and_deadline_evidence_is_rejected(self):
        silent = self.case(self.exec_inner(0), silent=True)            # exit 95 with NO report: EOF alone is not proof
        self.assertEqual((os.WEXITSTATUS(silent["status"]), silent["err"], silent["aff"]), (95, b"", b""))
        with self.assertRaises(Unclassified):
            self.classify(silent)
        sig = self.case(self.exec_inner(0, mode="kill"))                # exec happened (AFF) but the worker died by signal
        self.assertEqual(sig["aff"], b"EXEC:%d\n" % sig["pid"])
        self.assertTrue(os.WIFSIGNALED(sig["status"]))
        with self.assertRaises(Unclassified):
            self.classify(sig)
        slow = self.case(self.exec_inner(0, mode="sleep"), deadline=1.0)  # collection deadline: killed, reaped, evidence flagged incomplete
        self.assertTrue(slow["killed"] and not slow["complete"])
        with self.assertRaises(Unclassified):
            self.classify(slow)

    def test_classifier_rejects_malformed_contradictory_and_forged_combinations(self):
        ok = lambda c: c << 8
        p = 4242
        good_aff = b"EXEC:4242\n"
        bad = [
            (b"", b"", ok(95), p, True), (b"", b"", ok(96), p, True), (b"", b"", ok(0), p, True),        # EOF alone
            (b"ENTER\n", b"", ok(0), p, True),                                                           # entered, no exec report
            (b"ENTER\n", b"EXEC:1\n", ok(0), p, True),                                                   # wrong pid
            (b"ENTER\nRET:96\n", good_aff, ok(96), p, True),                                             # exec reported AND returned
            (b"ENTER\nRET:95\n", b"", ok(95), p, True),                                                  # 95 after entry is contradictory
            (b"RET:96\n", b"", ok(96), p, True),                                                         # 96 without entry
            (b"RET:95\n", b"", ok(96), p, True), (b"RET:95\n", good_aff, ok(95), p, True),               # report vs status mismatch
            (b"ENTER\nENTER\n", good_aff, ok(0), p, True), (b"ENTER", good_aff, ok(0), p, True),        # duplicated / unterminated
            (b"RET:abc\n", b"", ok(95), p, True), (b"ENTER\n", b"EXEC:4242", ok(0), p, True),            # malformed
            (b"ENTER\n", good_aff, 9, p, True),                                                          # signal status (SIGKILL)
            (b"ENTER\n", good_aff, ok(0), p, False), (b"ENTER\n", good_aff, None, p, True),              # incomplete / no status
        ]
        for args in bad:
            with self.subTest(args=args):
                with self.assertRaises(Unclassified):
                    classify_exec_evidence(*args)
        self.assertEqual(classify_exec_evidence(b"ENTER\n", good_aff, ok(255), p, True), (EXEC_OK, 255))
        self.assertEqual(classify_exec_evidence(b"ENTER\nRET:96\n", b"", ok(96), p, True), (EXEC_FAIL, 96))
        self.assertEqual(classify_exec_evidence(b"RET:95\n", b"", ok(95), p, True), (SETUP_FAIL, 95))

    def test_fixture_leaves_no_descriptors_behind(self):
        def count():
            return len(os.listdir("/proc/self/fd"))
        before = count()
        for _ in range(3):
            self.case(self.exec_inner(0))
            self.case(lambda aff_w: None)
        self.assertEqual(count(), before)


# ---------------------------------------------------------------------------------------------------------------------------------
# TEST-ONLY experiment: what can a supervisor OBSERVE when it launches a fixed benign UNMODIFIED child directly with subprocess.Popen
# (no wrapper process, no cooperation marker from the executable)? Run in a forked, single-threaded, owned "supervisor" context.
# Three separately recorded layers: (1) constructor outcome, (2) the exact waitpid status of the one owned child, (3) cleanup.
# Findings the tests pin down:
#   * Popen raising OSError (exec failed, errno relayed by the child over CPython's CLOEXEC error pipe) and SubprocessError (a Python
#     exception in preexec_fn) are AFFIRMATIVE pre-exec failures.
#   * Popen RETURNING proves nothing about exec: CPython treats EOF on the error pipe as success, and EOF also happens when the child
#     dies (signal or os._exit) between fork and exec. Such a death is observation-identical to a program that exits/gets killed itself.
#     A reliable exec-vs-pre-exec-death distinction is therefore IMPOSSIBLE from Popen + exit status alone; the verdict never claims it.
# LIMITS: Linux/CPython fork+exec semantics only; the pre-exec death is injected through preexec_fn (stand-in for any pre-exec death);
# no session, release rule or exit-code exception (255 etc.) is defined or implied here. Everything ambiguous or incomplete is "held".
# ---------------------------------------------------------------------------------------------------------------------------------
import subprocess as _sp  # noqa: E402


def _direct_supervisor(B, argv, fault, deadline, wfd):
    """Runs ONLY in a freshly forked process; reports one JSON line on wfd and _exits. Never returns into unittest."""
    rc = 70
    try:
        if not B._set_subreaper():
            os._exit(70)
        sa, sb = socket.socketpair()
        limits = B.limits_pre(B.OP_NPROC, B.OP_NOFILE)

        def boom(*_):
            raise OSError("injected limit failure")

        def pre():
            if fault == "setup_raise":
                boom()
            if fault == "die_kill":
                os.kill(os.getpid(), signal.SIGKILL)       # dies BEFORE exec, after fork
            if fault == "die_exit0":
                os._exit(0)
            if fault == "die_exit7":
                os._exit(7)
            limits()                                       # the existing worker-only limits, applied pre-exec in the child only
        rep = {"ctor": None, "errno": None, "pid": None, "status": None, "timed_out": False, "remaining": None, "cleanup_error": None}
        proc = None
        try:
            proc = _sp.Popen(list(argv), stdin=sb, stdout=sb, stderr=None, close_fds=True, env={"PATH": "/usr/bin:/bin", "LANG": "C"},
                             preexec_fn=pre, shell=False)
            rep["ctor"], rep["pid"] = "returned", proc.pid
        except _sp.SubprocessError:
            rep["ctor"] = "preexec_error"
        except OSError as e:
            rep["ctor"], rep["errno"] = "oserror", e.errno
        sa.close(); sb.close()
        if proc is not None:
            end = time.monotonic() + deadline
            while rep["status"] is None:
                got, st = os.waitpid(proc.pid, os.WNOHANG)
                if got == proc.pid:
                    rep["status"] = st
                    proc.returncode = os.waitstatus_to_exitcode(st)   # Popen must never wait for this pid itself
                elif time.monotonic() >= end:
                    rep["timed_out"] = True
                    os.kill(proc.pid, signal.SIGKILL)
                    stop = time.monotonic() + 5.0
                    while rep["status"] is None and time.monotonic() < stop:
                        got, st = os.waitpid(proc.pid, os.WNOHANG)
                        if got == proc.pid:
                            rep["status"] = st
                        else:
                            time.sleep(0.01)
                    break
                else:
                    time.sleep(0.01)
        extra = 0
        while True:                                        # subreaper: anything else adopted would be an extra live/leaked worker
            try:
                got, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if got == 0:
                rep["cleanup_error"] = "unreaped child remains"
                break
            extra += 1
        rep["remaining"] = extra
        os.write(wfd, (json.dumps(rep) + "\n").encode())
        rc = 0
    finally:
        os._exit(rc)


def _reap_owned(pid, wait_s=10.0, kill_s=5.0, waitpid=os.waitpid, kill=os.kill, now=time.monotonic, sleep=time.sleep):
    """Bounded exact collection of ONE owned child. Only WNOHANG waits (never a blocking wait). Returns (state, status):
    ("reaped", st) | ("lost", None) ownership lost (ECHILD: nothing is signalled afterwards) | ("unreaped", None) deadline exhausted.
    SIGKILL is sent at most once, only while the child is still ours (last exact WNOHANG returned 0), then collection is bounded again."""
    def poll(end):
        while True:
            try:
                got, st = waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                return "lost", None
            if got == pid:
                return "reaped", st
            if now() >= end:
                return "unreaped", None
            sleep(0.01)
    state, st = poll(now() + wait_s)
    if state != "unreaped":
        return state, st
    try:
        kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return poll(now() + kill_s)


def observe_direct(B, argv, fault=None, deadline=5.0):
    """Fork one owned supervisor, collect its one-line report (bounded), reap it exactly once (bounded). Returns the report dict."""
    r, w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            _direct_supervisor(B, argv, fault, deadline, w)
        finally:
            os._exit(70)
    os.close(w)
    data, complete, err = b"", False, None
    try:
        data, complete = _read_to_eof(r, time.monotonic() + deadline + 15, buf_max=4096)
    except BaseException as e:                          # the original error is re-raised after the bounded reap, never replaced
        err = e
    finally:
        os.close(r)
    state, sst = _reap_owned(pid)
    if err is not None:
        raise err
    if state == "unreaped":
        raise RuntimeError("supervisor was not reaped within its bound (killed once; never waited on without a deadline)")
    if state == "lost":
        raise RuntimeError("supervisor ownership lost (ECHILD): no status and no signal sent")
    if not complete or sst != 0:
        raise RuntimeError("supervisor report incomplete or supervisor failed (status %r)" % (sst,))
    return json.loads(data.decode())


class ReapOwnedBounded(unittest.TestCase):
    """Deterministic: injected waitpid/kill/clock, no real process and no live signal."""

    def run_reap(self, results, **kw):
        t, calls, kills, it = [0.0], [], [], iter(results)

        def wp(pid, flags):
            calls.append((pid, flags))
            v = next(it)
            if isinstance(v, BaseException):
                raise v
            return v

        def sleep(d):
            t[0] += 0.5
        out = _reap_owned(77, waitpid=wp, kill=lambda p, s: kills.append((p, s)), now=lambda: t[0], sleep=sleep, **kw)
        return out, calls, kills

    @staticmethod
    def never():
        while True:
            yield (0, 0)

    def test_delayed_reap_collected_without_signal(self):
        out, calls, kills = self.run_reap([(0, 0), (0, 0), (77, 0)])
        self.assertEqual(out, ("reaped", 0))
        self.assertEqual(kills, [])
        self.assertTrue(all(f == os.WNOHANG for _, f in calls))

    def test_deadline_exhaustion_kills_once_and_fails_explicitly_without_blocking_wait(self):
        out, calls, kills = self.run_reap(self.never())
        self.assertEqual(out, ("unreaped", None))
        self.assertEqual(kills, [(77, signal.SIGKILL)])
        self.assertTrue(all(p == 77 and f == os.WNOHANG for p, f in calls))      # never waitpid(pid, 0)

    def test_reap_after_the_single_kill_is_collected(self):
        out, calls, kills = self.run_reap([(0, 0)] * 22 + [(77, 9)])               # 10s bound at 0.5s steps, then the kill, then reaped
        self.assertEqual(out, ("reaped", 9))
        self.assertEqual(len(kills), 1)

    def test_ownership_lost_sends_no_signal(self):
        out, _, kills = self.run_reap([(0, 0), ChildProcessError()])
        self.assertEqual((out, kills), (("lost", None), []))
        out, _, kills = self.run_reap([(0, 0)] * 22 + [ChildProcessError()])      # lost after the one kill: nothing further is sent
        self.assertEqual(out, ("lost", None))
        self.assertEqual(len(kills), 1)

    def test_original_error_is_not_replaced_and_reap_still_runs(self):
        orig = ValueError("read failed")
        seen = []
        mod = sys.modules[__name__]
        rr, ww = os.open(os.devnull, os.O_RDONLY), os.open(os.devnull, os.O_WRONLY)
        with mock.patch.object(mod, "_read_to_eof", side_effect=orig), \
                mock.patch.object(mod, "_reap_owned", side_effect=lambda pid: seen.append(pid) or ("unreaped", None)), \
                mock.patch("os.fork", return_value=4242), mock.patch("os.pipe2", return_value=(rr, ww), create=True):
            with self.assertRaises(ValueError) as cm:
                observe_direct(None, ("x",))
        self.assertIs(cm.exception, orig)
        self.assertEqual(seen, [4242])


def direct_observation(rep):
    """What a supervisor may CONCLUDE. Tuple (layer-1 ctor, layer-2 exact status class). Never an exec claim for a returned Popen."""
    st = rep["status"]
    if st is None:
        cls = None
    elif os.WIFEXITED(st):
        cls = ("exit", os.WEXITSTATUS(st))
    elif os.WIFSIGNALED(st):
        cls = ("signal", os.WTERMSIG(st))
    else:
        cls = ("other", st)
    return (rep["ctor"], rep["errno"], cls, rep["timed_out"])


def direct_verdict(rep):
    """(kind, exec_proven). exec_proven is True for NO outcome: affirmative failures prove exec did NOT happen; a returned Popen is
    only 'spawned_unproven'. Everything except an affirmative pre-exec failure stays held (no session success is ever inferred)."""
    if rep["ctor"] == "oserror":
        return ("exec_failed_affirmative", False)
    if rep["ctor"] == "preexec_error":
        return ("preexec_setup_failed_affirmative", False)
    if rep["timed_out"] or rep["status"] is None:
        return ("held_incomplete", False)
    return ("spawned_unproven", False)


@unittest.skipUnless(LINUX, "Linux-only fork/exec/subreaper evidence")
class DirectPopenObservability(unittest.TestCase):
    """TEST-ONLY: observation limits of a direct Popen of a fixed benign child with no cooperation from the executable."""

    @classmethod
    def setUpClass(cls):
        cls.B = _load_broker()
        assert os.path.isabs(sys.executable)
        cls.PY = sys.executable

    def py(self, code):
        return (self.PY, "-I", "-c", code)

    def run_case(self, argv, fault=None, deadline=5.0):
        rep = observe_direct(self.B, argv, fault, deadline)
        self.assertEqual(rep["remaining"], 0)                      # layer 3: nothing extra adopted/left, owned child reaped exactly once
        self.assertIsNone(rep["cleanup_error"])
        if rep["pid"] is not None:
            with self.assertRaises(ChildProcessError):             # the supervisor-side reap is done; not ours any more in any case
                os.waitpid(rep["pid"], os.WNOHANG)
        return rep

    def test_normal_exit_zero_and_nonzero_are_exact_but_unproven(self):
        ok = self.run_case(self.py("raise SystemExit(0)"))
        bad = self.run_case(self.py("raise SystemExit(7)"))
        self.assertEqual(direct_observation(ok), ("returned", None, ("exit", 0), False))
        self.assertEqual(direct_observation(bad), ("returned", None, ("exit", 7), False))
        for r in (ok, bad):
            self.assertEqual(direct_verdict(r), ("spawned_unproven", False))

    def test_missing_executable_is_an_affirmative_exec_failure(self):
        r = self.run_case(("/nonexistent/hoss-no-such-worker",))
        self.assertEqual((r["ctor"], r["errno"], r["pid"], r["status"]), ("oserror", errno.ENOENT, None, None))
        self.assertEqual(direct_verdict(r), ("exec_failed_affirmative", False))

    def test_injected_preexec_setup_failure_is_affirmative(self):
        r = self.run_case(self.py("raise SystemExit(0)"), fault="setup_raise")
        self.assertEqual((r["ctor"], r["pid"], r["status"]), ("preexec_error", None, None))   # CPython reaped that child itself
        self.assertEqual(direct_verdict(r), ("preexec_setup_failed_affirmative", False))

    def test_signal_death_after_exec_is_exact_but_unproven(self):
        r = self.run_case(self.py("import os, signal; os.kill(os.getpid(), signal.SIGKILL)"))
        self.assertEqual(direct_observation(r), ("returned", None, ("signal", signal.SIGKILL), False))
        self.assertEqual(direct_verdict(r), ("spawned_unproven", False))

    def test_timeout_is_held_incomplete_and_reaped(self):
        r = self.run_case(self.py("import time; time.sleep(60)"), deadline=0.5)
        self.assertTrue(r["timed_out"])
        self.assertEqual(direct_observation(r)[2], ("signal", signal.SIGKILL))   # cleanup kill; says nothing about the child's own outcome
        self.assertEqual(direct_verdict(r), ("held_incomplete", False))

    def test_pre_exec_death_is_indistinguishable_from_program_outcomes(self):
        # THE LIMIT, shown executably: a child that died before exec makes Popen RETURN, and the exact wait result equals that of a
        # real program that exited / killed itself. No field of the observation differs, so no rule can tell them apart.
        pairs = (("die_exit0", self.py("raise SystemExit(0)")), ("die_exit7", self.py("raise SystemExit(7)")),
                 ("die_kill", self.py("import os, signal; os.kill(os.getpid(), signal.SIGKILL)")))
        for fault, real_argv in pairs:
            with self.subTest(fault):
                pre_death = self.run_case(self.py("raise SystemExit(99)"), fault=fault)   # the program would have exited 99 had it run
                real = self.run_case(real_argv)
                self.assertEqual(pre_death["ctor"], "returned")                              # constructor "succeeded" despite no exec
                self.assertEqual(direct_observation(pre_death), direct_observation(real))
                self.assertEqual(direct_verdict(pre_death), direct_verdict(real))
                self.assertEqual(direct_verdict(pre_death), ("spawned_unproven", False))

    def test_no_outcome_ever_claims_proven_exec(self):
        cases = [(self.py("raise SystemExit(0)"), None), (("/nonexistent/x",), None), (self.py("pass"), "setup_raise"),
                 (self.py("pass"), "die_kill")]
        for argv, fault in cases:
            self.assertFalse(direct_verdict(self.run_case(argv, fault))[1])


_REAL_FORK = os.fork                          # captured at import, before any test patches it


class _Attempt:
    """One bound task-lifetime attempt of the fixture tracker. It holds ONLY raw evidence and the occupied/released lifetime state: there
    is deliberately no 'success', 'ok' or worker-outcome label (the raw collected status is kept as an integer, never translated)."""

    def __init__(self, seq, table, res, sup, owned):
        self.start_seq, self.release_seq = seq, None
        self.table, self.res, self.sup, self.owned = table, res, sup, owned
        # the exact ORIGINAL objects, retained independently of the (mutable) working fields above; every identity decision uses these
        self.orig_table, self.orig_res, self.orig_sup = table, res, sup
        self.events = []                     # accepted-binding callbacks in the order they occurred: "report" / "exit"
        self.frame, self.frames = None, 0    # None | "good" | "bad"
        self.status, self.statuses = None, 0     # None | int (canonical only) | "bad"
        self.worker_status = None            # the raw canonical wait status, exactly as collected
        self.invalid = None                  # sticky reason: the attempt can then never turn over
        self.state = "occupied"              # claimed (outer budget taken, not yet bound) | occupied | released | abandoned
        self.owned_at_release = None


class TaskLifetimeTracker:
    """TEST-ONLY fixture tracker of the OCCUPIED TASK BUDGET of supervisor trees, separate from any worker outcome. It is NOT production code,
    never touches a ConnectionReservations table (it is only ever FED by wrappers around the real table callbacks, which delegate first
    and stay unchanged), and can never free, credit, un-poison or modify anything: the inner failed reservation stays poisoned, held and
    queryable. At most MAX_STARTS attempts ever, at most one occupied at a time.
    An attempt is bound at start to the exact (table, reservation, supervisor handle) objects (identity, never numbers). It turns over only
    when ALL of the following were captured, as the callbacks occurred:
      (1) exactly ONE terminal report callback for it, equal to the exact clean frame (it only reaches the table after the broker's own
          selector reader judged the stream through EOF);
      (2) exactly ONE exit callback whose raw wait status is EXACTLY SUP_WORKER_FAILED << 8 (type int, no other bit);
      (3) no invalidating event (duplicate, malformed, lost, noncanonical);
      (4) the inner reservation is still live and poisoned (the tracker never sees it freed or succeeded);
      (5) an independent probe of the owned work (collector entry, registered report channel, adopted descendants, supervisor process)
          reports exactly zero.
    Anything incoherent leaves the budget occupied for good (conservative)."""
    MAX_STARTS = 2
    MAX_REJECTS = 64

    def __init__(self, broker_module):
        self.B = broker_module
        self.canon_report = broker_module.parse_report(broker_module.SUPERVISOR_FRAME)[0]
        self.canon_status = broker_module.SUP_WORKER_FAILED << 8
        self.attempts, self.rejected = [], []
        self.occupied, self.released_total = 0, 0
        self._seq = 0

    def _reject(self, kind, detail=None):
        if len(self.rejected) < self.MAX_REJECTS:
            self.rejected.append((kind, detail))
        return None

    def _binding_problem(self, table, res, sup, owned):
        B = self.B
        if type(table) is not B.ConnectionReservations or not callable(owned):
            return "bad_binding"
        if type(sup) is not B.SupervisorHandle or not table.is_live(res) or res.supervisor is not sup:
            return "not_bound"
        # duplicate detection uses the RETAINED originals of every earlier attempt, never their mutable working fields
        if any((a.orig_table is table and a.orig_res is res) or a.orig_sup is sup for a in self.attempts):
            return "already_bound"
        return None

    def claim(self):
        """Take the ONE bounded outer task claim BEFORE any supervisor is started. The budget is occupied from this call on; the claim is
        later bound (without a gap or a second count) to the exact tree the handoff returned. None when refused (limit/overlap)."""
        if len(self.attempts) >= self.MAX_STARTS:
            return self._reject("limit")
        if self.occupied:
            return self._reject("overlap")
        self._seq += 1
        att = _Attempt(self._seq, None, None, None, None)
        att.state = "claimed"
        att.handoff = None                   # (table, res, why) exactly as the real handoff returned them, once recorded
        self.attempts.append(att)
        self.occupied += 1
        return att

    def record_handoff(self, att, table, res, why):
        """Retain the ACTUAL handoff table/result/verdict on the claim, once. Later bind/abandon decisions use only these retained objects."""
        if not self._owns(att) or att.state != "claimed" or att.handoff is not None or att.orig_table is not None:
            self._reject("bad_handoff_record")
            return False
        att.handoff = (table, res, why)
        return True

    def bind(self, att, table, res, sup, owned):
        """Bind a claim to the exact returned table/reservation/handle. occupied is NOT touched (no gap, no double count). A failed binding
        leaves the claim occupied for good and sticky-invalid: it can never be settled or abandoned afterwards."""
        if not self._owns(att) or att.state != "claimed" or att.orig_table is not None or att.invalid:
            return self._reject("bad_claim")           # includes retries after an invalid binding
        h = att.handoff
        if h is not None and (table is not h[0] or res is not h[1]):
            att.invalid = att.invalid or "bind_failed"
            return self._reject("bind_handoff_mismatch")
        why = self._binding_problem(table, res, sup, owned)
        if why is not None:
            att.invalid = att.invalid or "bind_failed"
            return self._reject("bind_" + why)
        att.orig_table, att.orig_res, att.orig_sup = table, res, sup
        att.table, att.res, att.sup, att.owned = table, res, sup, owned
        att.state = "occupied"
        return att

    def abandon(self, att, why, table):
        """Return the claim ONLY for a definite no-child start failure (the handoff said no_child and its table holds nothing). Ambiguity,
        any other outcome, a bound or already-invalid claim never returns credit."""
        if not self._owns(att) or att.state != "claimed" or att.invalid or att.orig_table is not None:
            self._reject("abandon_refused", "state")
            return False
        h = att.handoff
        # only the RETAINED handoff counts: its own table, its own verdict; a caller-supplied table/verdict can never substitute
        if (h is None or h[2] != "no_child" or h[1] is not None or why != h[2] or table is not h[0]
                or type(h[0]) is not self.B.ConnectionReservations or h[0].held() != 0):
            self._reject("abandon_refused", why)
            return False
        att.state = "abandoned"
        self.occupied -= 1
        return True

    def start(self, table, res, sup, owned):
        """claim + bind in one step for an already started tree (no children are involved); refusals leave nothing claimed."""
        if len(self.attempts) >= self.MAX_STARTS:
            return self._reject("limit")
        if self.occupied:
            return self._reject("overlap")
        why = self._binding_problem(table, res, sup, owned)
        if why is not None:
            return self._reject(why)
        att = self.claim()
        return self.bind(att, table, res, sup, owned)

    def _find(self, table, res, sup, kind):
        for a in self.attempts:
            if a.orig_table is table and a.orig_res is res and a.orig_sup is sup and a.orig_table is not None:
                if a.state != "occupied":
                    return self._reject("stale_" + kind)
                return a
        return self._reject("unbound_" + kind)

    def on_report(self, table, res, sup, report):
        a = self._find(table, res, sup, "report")
        if a is None:
            return
        a.events.append("report")
        a.frames += 1
        if a.frames > 1:
            a.invalid = a.invalid or "duplicate_frame"
            return
        r, c = report, self.canon_report
        good = (type(r) is dict and set(r) == set(c) and r.get("terminal") is True and r.get("clean") is True
                and type(r.get("remaining_children")) is int and r["remaining_children"] == 0)
        a.frame = "good" if good else "bad"
        if not good:
            a.invalid = a.invalid or "bad_frame"

    def on_exit(self, table, res, sup, status):
        a = self._find(table, res, sup, "exit")
        if a is None:
            return
        a.events.append("exit")
        a.statuses += 1
        if a.statuses > 1:
            a.invalid = a.invalid or "duplicate_status"
            return
        if type(status) is int and status == self.canon_status:
            a.status, a.worker_status = status, status
        else:
            a.status = "bad"
            a.invalid = a.invalid or "bad_status"

    def on_lost(self, table, res, sup):
        a = self._find(table, res, sup, "lost")
        if a is not None:
            a.invalid = a.invalid or "lost"

    def on_eof(self, table, res, sup):
        """An EMPTY report-channel EOF (the real table's channel_eof is only ever called for that): sticky invalidation."""
        a = self._find(table, res, sup, "eof")
        if a is not None:
            a.invalid = a.invalid or "eof_empty"

    _settling = False

    def _owns(self, att):
        """Identity of THIS tracker's own attempt object (never a number, never another tracker's attempt with the same sequence)."""
        return type(att) is _Attempt and any(a is att for a in self.attempts)

    def _evidence_ok(self, att):
        return not (att.invalid or att.frame != "good" or type(att.status) is not int or att.status != self.canon_status)

    def _coherent(self, att):
        """Exact binding to a live, poisoned, not-freed reservation of its own table, and the table's own matching observation."""
        return (att.orig_table.is_live(att.orig_res) and att.orig_res.supervisor is att.orig_sup and att.orig_res.poisoned is not None
                and att.orig_res.exit_ok is None and self.occupied >= 1)

    @staticmethod
    def _same(att):
        """The working fields are still the exact retained originals (all three, by identity)."""
        return (att.orig_table is not None and att.table is att.orig_table and att.res is att.orig_res and att.sup is att.orig_sup)

    def settle(self, att):
        """Turn the budget over iff every condition above holds NOW. Returns True exactly once per attempt, never again. The attempt must be
        this tracker's own currently occupied one; every condition is re-checked after the probe callback before any state transition."""
        if att is None:
            return False
        if not self._owns(att):
            self._reject("foreign_attempt")                       # invalid/foreign: never dereferenced, its probe never called
            return False
        if att.state != "occupied":
            return False
        if self._settling:
            self._reject("reentrant_settle")
            return False
        self._settling = True
        try:
            if not self._same(att):                               # checked BEFORE the probe: a mismatch never calls it
                att.invalid = att.invalid or "identity_mismatch"
                self._reject("identity_mismatch")
                return False
            if not self._evidence_ok(att):
                return False
            if not self._coherent(att):
                self._reject("incoherent")
                return False
            if not att.orig_table.failed_worker_cleanup_observed(att.orig_res):
                self._reject("cleanup_not_observed")
                return False
            snap = (att.frames, att.statuses, tuple(att.events), att.invalid)
            try:
                n = att.owned()
            except Exception as e:
                self._reject("owned_probe_failed", type(e).__name__)
                return False
            if type(n) is not int or n != 0:
                return False
            # recheck everything after the callback: it may have duplicated/lost evidence or changed ownership/binding
            if not self._same(att):                               # and again after it returns
                att.invalid = att.invalid or "identity_mismatch"
                self._reject("identity_mismatch")
                return False
            if not (self._owns(att) and att.state == "occupied"
                    and snap == (att.frames, att.statuses, tuple(att.events), att.invalid)
                    and self._evidence_ok(att) and self._coherent(att)
                    and att.orig_table.failed_worker_cleanup_observed(att.orig_res)):
                self._reject("changed_during_probe")
                return False
            self._seq += 1
            att.state, att.owned_at_release, att.release_seq = "released", n, self._seq
            self.occupied -= 1                                    # never clamped: _coherent() guaranteed occupied >= 1
            self.released_total += 1
            return True
        finally:
            self._settling = False


def _worker_3_with_held_descendant(conn):
    """Benign worker: starts ONE descendant that blocks on `conn` (alarm lifetime backstop), then exits 3 (ordinary worker failure).
    No completion receipt of any kind is written by the worker."""
    conn.settimeout(None)
    g = os.fork()
    if g == 0:
        try:
            signal.alarm(GRAND_LIFETIME)
            conn.sendall((json.dumps({"gpid": os.getpid()}) + "\n").encode())
            conn.recv(16)
            os._exit(0)
        finally:
            os._exit(98)
    return 3


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc are Linux primitives")
class FailedWorkerTaskLifetime(LibrarySupervisorHandoff):
    """Task-lifetime accounting of a FAILED worker's supervisor tree, separated from the worker outcome. The REAL Broker.poll, the real
    isolated supervisor (subreaper, exact waits, one clean frame) and the real table run unchanged; the tracker is fed only by wrappers
    that delegate to the real table callbacks first. The inner reservation stays poisoned and held in every case. Benign children only,
    every wait bounded, cleanup is the inherited bounded owned cleanup. Measures task lifetime only: not exec proof, release
    authorization, idle, UID or session ownership. FIXTURE evidence, not runtime acceptance."""

    def setUp(self):
        super().setUp()
        self.canon = self.B.SUP_WORKER_FAILED << 8
        self.rep = self.B.parse_report(self.B.SUPERVISOR_FRAME)[0]

    def attach(self, tracker, table):
        o_t, o_e = table.terminal_report, table.supervisor_exit

        def t(res, source, report):
            try:
                return o_t(res, source, report)
            finally:
                tracker.on_report(table, res, source, report)

        def e(res, supervisor, status):
            try:
                return o_e(res, supervisor, status)
            finally:
                tracker.on_exit(table, res, supervisor, status)
        table.terminal_report, table.supervisor_exit = t, e
        o_l, o_f = table.supervisor_lost, table.channel_eof

        def l(res, supervisor):
            try:
                return o_l(res, supervisor)
            finally:
                tracker.on_lost(table, res, supervisor)

        def f(res, source):
            try:
                return o_f(res, source)
            finally:
                tracker.on_eof(table, res, source)
        table.supervisor_lost, table.channel_eof = l, f

    def gate(self, tracker, broker, spawn):
        """The outer gate: the bounded claim is taken BEFORE the broker is asked to start anything. A refused claim closes the socket and
        never reaches the broker (no starter, no fork, no inner allocation). Returns (claim, res, why, peer)."""
        a, p = socket.socketpair()
        self.peers.append(p)
        claim = tracker.claim()
        if claim is None:
            a.close()
            return None, None, "gate_refused", p
        res, why = broker.handoff_connection(a, spawn)
        tracker.record_handoff(claim, broker.collector.table, res, why)   # retained on the claim itself, before returning
        return claim, res, why, p

    def refuse_second(self, tracker):
        """A second INDEPENDENT broker (own table/collector) asks the same gate while the first claim is occupied: refused with no starter
        call, no fork, a closed socket and no inner allocation."""
        ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(ls)
        t2 = self.B.ConnectionReservations(1)
        b2 = self.B.Broker("unused", None, None, listener=ls, collector=self.B.SupervisorCollector(t2))
        self.brokers.append(b2)
        starts, forks = [], []

        def spy_fork():
            forks.append(1)
            return _REAL_FORK()

        def spawn2(*a):
            starts.append(a)
            raise AssertionError("starter invoked for a refused claim")
        occ, n = tracker.occupied, len(tracker.attempts)
        self.assertGreaterEqual(occ, 1)
        with mock.patch.object(os, "fork", spy_fork):
            claim, res, why, p = self.gate(tracker, b2, spawn2)
        self.assertEqual((claim, res, why, starts, forks), (None, None, "gate_refused", [], []))
        # the hard start limit is checked first by claim(): the exact refusal reason follows from the attempt count
        self.assertEqual(tracker.rejected[-1][0], "limit" if n >= tracker.MAX_STARTS else "overlap")
        self.assertEqual((tracker.occupied, len(tracker.attempts)), (occ, n))
        self.assertEqual((t2.held(), b2.collector.pending(), b2.collector.pids()), (0, 0, []))
        self.assertEqual(Lines(p.fileno()).get(STEP), "eof")             # its socket was closed, never handed over

    def adopt_tree(self, tracker):
        entry, forks, box = [], [], {"g": None}
        spawn0 = self.B.make_supervisor_spawn(_worker_3_with_held_descendant, None)

        def spawn(res, conn, report):
            # real starter entry: the inner reservation AND the outer claim are already both taken
            entry.append((self.table.held(), tracker.occupied, self.table.is_live(res)))
            self.refuse_second(tracker)
            return spawn0(res, conn, report)

        def fork_spy():
            forks.append((self.table.held(), tracker.occupied))
            return _REAL_FORK()
        with mock.patch.object(os, "fork", fork_spy):
            claim, res, why, p = self.gate(tracker, self.b, spawn)
        self.assertIsNotNone(claim, tracker.rejected)
        self.assertIsNone(why)
        self.assertEqual(entry, [(1, 1, True)])
        self.assertTrue(forks and all(f == (1, 1) for f in forks), forks)   # every parent fork happened with inner held=1, outer=1
        b, sup = self.b, res.supervisor
        self.assertEqual(tracker.occupied, 1)

        def owned():
            g = box["g"]
            return (int(sup.pid in b.collector.pids()) + int(res in b._rmap()) + int(g is not None and self.ppid(g) is not None)
                    + int(os.path.exists(f"/proc/{sup.pid}")))
        att = tracker.bind(claim, self.table, res, sup, owned)            # same claim, no gap, no second count
        self.assertIs(att, claim)
        self.assertEqual((tracker.occupied, len(tracker.attempts[-1:])), (1, 1))
        self.attach(tracker, self.table)
        g = Lines(p.fileno()).get(STEP)["gpid"]
        box["g"] = g
        self.assertTrue(self.pump(lambda: self.ppid(g) == sup.pid), "descendant was not adopted by the supervisor")
        return att, res, p, g, owned

    def synthetic_tree(self):
        """A process-free tree object (own table/reservation/handle), used only to ask the tracker for an additional start."""
        t2 = self.B.ConnectionReservations(1)
        h2 = self.B.SupervisorHandle(4243)
        r2, why = t2.reserve(lambda r: h2)
        self.assertIsNone(why)
        return t2, r2, h2

    def drive(self, tracker, order, during=None):
        att, res, p, g, owned = self.adopt_tree(tracker)
        table, b, sup = self.table, self.b, res.supervisor
        self.assertEqual((tracker.occupied, table.held(), att.events), (1, 1, []))
        self.assertGreater(owned(), 0)
        self.pump(lambda: False, 0.5)                              # the child is held: nothing may turn over
        self.assertFalse(tracker.settle(att))
        self.assertEqual((tracker.occupied, self.ppid(g)), (1, sup.pid))
        self.refuse_second(tracker)                                # incomplete collection: child still held
        if during is not None:
            during()
        p.sendall(b"release\n")
        end = time.monotonic() + STEP
        while not _is_zombie(sup.pid) and time.monotonic() < end:
            time.sleep(0.01)
        self.assertTrue(_is_zombie(sup.pid), "supervisor did not finish")   # frame written + EOF ready, status NOT collected yet
        self.assertEqual((tracker.settle(att), tracker.occupied, att.events), (False, 1, []))
        self.refuse_second(tracker)                                # supervisor finished but nothing collected yet
        if order == "frame_first":
            b.poll(0)
            self.assertEqual(att.events, ["report", "exit"])
        else:
            b._reap()
            b._report_sweep()
            self.assertEqual(att.events, ["exit"])
            self.assertEqual((tracker.settle(att), tracker.occupied), (False, 1))   # status alone never turns the budget over
            self.assertGreater(owned(), 0)                                           # original report channel still registered
            self.refuse_second(tracker)                                              # status collected, frame not yet judged
            b.poll(0)
            self.assertEqual(att.events, ["exit", "report"])
        self.assertTrue(self.pump(lambda: owned() == 0), "owned work never drained")
        self.assertIsNone(self.ppid(g))
        self.assertEqual(b.collector.pending(), 0)
        self.refuse_second(tracker)                               # fully collected, zero owned work, but not yet settled
        self.assertTrue(tracker.settle(att))                      # only now, after full collection
        self.assertEqual((att.state, att.owned_at_release, tracker.occupied, att.worker_status), ("released", 0, 0, self.canon))
        # the inner failure is untouched: still live, poisoned, held, never credited, never labelled successful
        self.assertEqual((table.held(), table.is_live(res)), (1, True))
        self.assertIsNotNone(res.poisoned)
        self.assertEqual((res.outcome, res.cleanup, res.exit_ok), ("worker_failed", "clean", None))
        self.assertTrue(table.failed_worker_cleanup_observed(res))
        a2, p2 = socket.socketpair()
        self.peers.append(p2)
        self.assertEqual(b.handoff_connection(a2, lambda *x: self.fail("started while held")), (None, "full"))
        # never drops twice, and late/replayed evidence is stale
        before = len(tracker.rejected)
        self.assertFalse(tracker.settle(att))
        tracker.on_exit(table, res, sup, self.canon)
        tracker.on_report(table, res, sup, self.rep)
        self.assertEqual([k for k, _ in tracker.rejected[before:]], ["stale_exit", "stale_report"])
        self.assertEqual(tracker.occupied, 0)
        return att

    def test_budget_stays_occupied_while_child_held_and_turns_over_once_after_full_collection_either_order(self):
        for order in ("frame_first", "status_first"):
            with self.subTest(order):
                self.new_broker(1)
                tracker = TaskLifetimeTracker(self.B)
                att = self.drive(tracker, order)
                self.assertEqual((tracker.released_total, len(tracker.attempts)), (1, 1))
                self.assertFalse([k for k in vars(att) if "succ" in k or k == "ok"])

    def test_second_independent_tree_is_accounted_only_after_the_first_turned_over(self):
        B = self.B
        tracker = TaskLifetimeTracker(B)
        self.new_broker(1)

        def overlap():
            t2, r2, h2 = self.synthetic_tree()
            self.assertIsNone(tracker.start(t2, r2, h2, lambda: 0))
            self.assertEqual((tracker.rejected[-1][0], len(tracker.attempts), tracker.occupied), ("overlap", 1, 1))
        a1 = self.drive(tracker, "frame_first", during=overlap)
        self.new_broker(1)                                         # an independent benign tree: new broker, table, supervisor
        # the first poisoned reservation is still held and live when the second benign tree is allowed to start
        self.assertEqual((a1.table.held(), a1.table.is_live(a1.res), a1.res.poisoned is not None, tracker.occupied), (1, True, True, 0))
        a2 = self.drive(tracker, "status_first")
        self.assertEqual((a1.table.held(), a1.table.is_live(a1.res)), (1, True))
        self.assertIsNot(a1.sup, a2.sup)
        self.assertIsNot(a1.table, a2.table)
        self.assertGreater(a2.start_seq, a1.release_seq)           # accounted intervals are disjoint
        self.assertEqual((tracker.released_total, len(tracker.attempts), tracker.occupied), (2, 2, 0))
        t3, r3, h3 = self.synthetic_tree()
        self.assertIsNone(tracker.start(t3, r3, h3, lambda: 0))   # hard limit of two starts, even when nothing is occupied
        self.assertEqual((tracker.rejected[-1][0], len(tracker.attempts), tracker.occupied), ("limit", 2, 0))
        self.assertIsNone(tracker.claim())                         # the outer gate refuses a third claim too
        self.assertEqual((tracker.rejected[-1][0], len(tracker.attempts), tracker.occupied), ("limit", 2, 0))

    def pair(self, probe_a=lambda: 0):
        """Two fully evidenced, valid, bare attempts on two different trackers/tables (the REAL table callbacks delivered their evidence)."""
        tA = TaskLifetimeTracker(self.B)
        attA, resA, hA = self.ready(tA, probe_a)
        tB = TaskLifetimeTracker(self.B)
        attB, resB, hB = self.ready(tB, lambda: 0)
        self.assertIsNot(attA.orig_table, attB.orig_table)
        return tA, attA, resA, hA, tB, attB, resB, hB

    def test_identity_swap_before_entry_never_calls_the_probe_or_releases(self):
        calls = []
        tA, attA, resA, hA, tB, attB, resB, hB = self.pair(lambda: calls.append("A") or 0)
        tableA = attA.orig_table
        attA.table, attA.res, attA.sup = attB.orig_table, resB, hB      # all three swapped to another valid, evidenced tuple
        self.assertTrue(attB.orig_table.failed_worker_cleanup_observed(resB))   # the substitute is itself fully valid
        self.assertFalse(tA.settle(attA))
        self.assertEqual((calls, tA.occupied, tA.released_total, attA.state, attA.release_seq), ([], 1, 0, "occupied", None))
        self.assertEqual(tA.rejected[-1][0], "identity_mismatch")
        self.assertEqual((tableA.held(), tableA.is_live(resA), resA.poisoned is not None), (1, True, True))
        self.assertEqual((tB.occupied, attB.state), (1, "occupied"))   # the other tree is untouched
        attA.table, attA.res, attA.sup = tableA, resA, hA              # restoring it cannot repair a sticky mismatch
        self.assertFalse(tA.settle(attA))
        self.assertEqual((calls, tA.occupied, tA.released_total), ([], 1, 0))

    def test_identity_swap_inside_the_probe_never_releases(self):
        box, calls = [], []

        def probe():
            calls.append("A")
            a, t, r, h = box
            a.table, a.res, a.sup = t, r, h                             # swap to another fully evidenced valid tuple mid-callback
            return 0
        tA = TaskLifetimeTracker(self.B)
        attA, resA, hA = self.ready(tA, probe)
        tB = TaskLifetimeTracker(self.B)
        attB, resB, hB = self.ready(tB, lambda: 0)
        tableA = attA.orig_table
        box += [attA, attB.orig_table, resB, hB]
        self.assertFalse(tA.settle(attA))
        self.assertEqual((calls, tA.occupied, tA.released_total, attA.state), (["A"], 1, 0, "occupied"))
        self.assertEqual(tA.rejected[-1][0], "identity_mismatch")
        self.assertEqual((attA.invalid, tA._settling), ("identity_mismatch", False))
        self.assertEqual((tableA.held(), resA.poisoned is not None, tB.occupied), (1, True, 1))
        attA.table, attA.res, attA.sup = tableA, resA, hA
        self.assertFalse(tA.settle(attA))                              # sticky
        self.assertEqual((calls, tA.occupied, tA.released_total), (["A"], 1, 0))

    def test_identity_swap_after_a_valid_settlement_cannot_start_again(self):
        tA = TaskLifetimeTracker(self.B)
        attA, resA, hA = self.ready(tA, lambda: 0)
        tableA = attA.orig_table
        orig = (tableA, resA, hA)                                      # A's original tuple, saved
        self.assertTrue(tA.settle(attA))
        tB = TaskLifetimeTracker(self.B)
        attB, resB, hB = self.ready(tB, lambda: 0)
        attA.table, attA.res, attA.sup = attB.orig_table, resB, hB     # replace A's working fields with B's tuple
        n = len(tA.attempts)
        self.assertIsNone(tA.start(*orig, lambda: 0))                  # restart with A's ORIGINAL tuple: refused via the retained originals
        self.assertEqual((tA.rejected[-1][0], len(tA.attempts), tA.occupied, tA.released_total), ("already_bound", n, 0, 1))
        self.assertEqual((tableA.held(), tableA.is_live(resA)), (1, True))
        before = len(tA.rejected)
        tA.on_exit(tableA, resA, hA, self.canon)                       # late evidence for the original tuple is stale, not rebound
        self.assertEqual(tA.rejected[before][0], "stale_exit")
        self.assertEqual((tA.occupied, tA.released_total), (0, 1))

    def test_definite_no_child_returns_the_claim_but_ambiguity_and_failed_binding_never_do(self):
        B = self.B
        # definite no-child: fork fails, nothing was created
        tracker = TaskLifetimeTracker(B)
        self.new_broker(1)
        with mock.patch.object(os, "fork", side_effect=OSError(errno.EAGAIN, "fork")):
            claim, res, why, p = self.gate(tracker, self.b, B.make_supervisor_spawn(_lib_worker("nochild")))
        self.assertEqual((res, why, self.table.held(), tracker.occupied, claim.state), (None, "no_child", 0, 1, "claimed"))
        self.assertFalse(tracker.abandon(claim, "ambiguous", self.table))   # wrong verdict
        self.assertEqual((tracker.occupied, claim.state), (1, "claimed"))
        self.assertTrue(tracker.abandon(claim, why, self.table))
        self.assertEqual((tracker.occupied, claim.state, len(tracker.attempts)), (0, "abandoned", 1))
        self.assertFalse(tracker.abandon(claim, why, self.table))            # never twice
        self.assertEqual(tracker.occupied, 0)
        # ambiguous starts (no child created): the starter raises, or returns no supervisor
        for how in ("raises", "none"):
            with self.subTest(how):
                tr = TaskLifetimeTracker(B)
                self.new_broker(1)

                def spawn(r, c, w):
                    if how == "raises":
                        raise RuntimeError("ambiguous")
                    return None
                claim, res, why, p = self.gate(tr, self.b, spawn)
                self.assertEqual((why, self.table.held(), tr.occupied), ("ambiguous", 1, 1))
                self.assertFalse(tr.abandon(claim, why, self.table))
                self.assertFalse(tr.abandon(claim, "no_child", self.table))  # a lying verdict is refused: the table still holds it
                self.assertIsNone(tr.bind(claim, self.table, res, None, lambda: 0))   # failed binding: no supervisor
                self.assertEqual((tr.occupied, claim.state, claim.invalid, tr.released_total), (1, "claimed", "bind_failed", 0))
                self.assertFalse(tr.abandon(claim, "no_child", self.table))
                self.assertFalse(tr.settle(claim))
                self.assertEqual((tr.occupied, tr.released_total, self.table.held()), (1, 0, 1))
        # a binding to the wrong tree after a REAL-shaped handoff also keeps the claim occupied for good
        tr = TaskLifetimeTracker(B)
        claim = tr.claim()
        t2, r2, h2 = self.synthetic_tree()
        self.assertIsNotNone(tr.bind(claim, t2, r2, h2, lambda: 0))
        self.assertEqual((tr.bind(claim, t2, r2, h2, lambda: 0), tr.occupied), (None, 1))   # a bound claim can never be rebound

    def test_retained_handoff_identity_governs_bind_and_abandon_and_invalid_binding_never_retries(self):
        B = self.B
        # (a) ambiguous handoff (table holds the reservation): never abandoned via a different EMPTY table + caller-supplied no_child
        tr = TaskLifetimeTracker(B)
        self.new_broker(1)

        def amb(r, c, w):
            raise RuntimeError("ambiguous")
        claim, res, why, p = self.gate(tr, self.b, amb)
        self.assertEqual((why, self.table.held()), ("ambiguous", 1))
        empty = B.ConnectionReservations(1)
        self.assertFalse(tr.abandon(claim, "no_child", empty))
        self.assertFalse(tr.abandon(claim, "no_child", self.table))
        self.assertEqual((tr.occupied, claim.state, tr.released_total), (1, "claimed", 0))
        # (b) the handoff is retained exactly once, on the claim, and cannot be replaced by a later "no_child" story
        self.assertFalse(tr.record_handoff(claim, empty, None, "no_child"))
        self.assertIs(claim.handoff[0], self.table)
        self.assertEqual((claim.handoff[1], claim.handoff[2]), (res, "ambiguous"))
        # (c) binding must be the exact handoff table/reservation; a different (valid-looking) tree is refused and poisons the claim
        t2, r2, h2 = self.synthetic_tree()
        self.assertIsNone(tr.bind(claim, t2, r2, h2, lambda: 0))
        self.assertEqual((tr.rejected[-1][0], claim.invalid, claim.state, tr.occupied), ("bind_handoff_mismatch", "bind_failed", "claimed", 1))
        # (d) a retry of the binding (even with the right objects) is rejected after an invalid binding
        h = B.SupervisorHandle(4244)
        self.assertIsNone(tr.bind(claim, self.table, res, h, lambda: 0))
        self.assertEqual(tr.rejected[-1][0], "bad_claim")
        self.assertEqual((tr.occupied, claim.state), (1, "claimed"))
        # (e) definite no-child: only the retained empty table with the retained verdict returns the claim
        tr2 = TaskLifetimeTracker(B)
        self.new_broker(1)
        with mock.patch.object(os, "fork", side_effect=OSError(errno.EAGAIN, "fork")):
            c2, r_, w_, p2 = self.gate(tr2, self.b, B.make_supervisor_spawn(_lib_worker("nochild")))
        self.assertEqual((r_, w_), (None, "no_child"))
        self.assertFalse(tr2.abandon(c2, "no_child", B.ConnectionReservations(1)))   # a different empty table is not the handoff's table
        self.assertEqual((tr2.occupied, c2.state), (1, "claimed"))
        self.assertTrue(tr2.abandon(c2, "no_child", self.table))
        self.assertEqual((tr2.occupied, c2.state), (0, "abandoned"))
        # (f) a claim with no recorded handoff can never be abandoned
        tr3 = TaskLifetimeTracker(B)
        c3 = tr3.claim()
        self.assertFalse(tr3.abandon(c3, "no_child", B.ConnectionReservations(1)))
        self.assertEqual((tr3.occupied, c3.state), (1, "claimed"))

    def bare(self, tracker, owned=lambda: 0):
        self.new_broker(1)
        h = self.B.SupervisorHandle(4242)
        res, why = self.table.reserve(lambda r: h)
        self.assertIsNone(why)
        att = tracker.start(self.table, res, h, owned)
        self.assertIsNotNone(att, tracker.rejected)
        return att, res, h

    def synthetic(self, tracker):
        """Real ReportChannel bound through the broker's own binding, read by the real selector reader on Broker.poll (judged through EOF)."""
        self.new_broker(1)
        b = self.b
        h = self.B.SupervisorHandle(4242)
        res, why = self.table.reserve(lambda r: h)
        self.assertIsNone(why)
        ch = self.B.ReportChannel()
        self.addCleanup(ch.close)
        os.set_blocking(ch.writer.fd, False)
        b._bind_report(res, ch)
        att = tracker.start(self.table, res, h, lambda: int(res in b._rmap()))
        self.assertIsNotNone(att, tracker.rejected)
        self.attach(tracker, self.table)
        return att, res, h, ch

    def test_frame_counts_only_when_judged_through_eof_and_both_orders_are_deterministic(self):
        B = self.B
        for first in ("status", "frame"):
            with self.subTest(first):
                tracker = TaskLifetimeTracker(B)
                att, res, h, ch = self.synthetic(tracker)
                if first == "status":
                    self.table.supervisor_exit(res, h, self.canon)
                    os.write(ch.writer.fd, B.SUPERVISOR_FRAME)     # exact frame, but the writer stays open: no EOF, nothing judged
                    self.b.poll(0)
                    self.assertEqual((att.events, att.frame, tracker.settle(att), tracker.occupied), (["exit"], None, False, 1))
                    ch.writer.close()
                    self.b.poll(0)
                    self.assertEqual(att.events, ["exit", "report"])
                else:
                    os.write(ch.writer.fd, B.SUPERVISOR_FRAME)
                    ch.writer.close()
                    self.b.poll(0)
                    self.assertEqual((att.events, tracker.settle(att), tracker.occupied), (["report"], False, 1))
                    self.table.supervisor_exit(res, h, self.canon)
                    self.assertEqual(att.events, ["report", "exit"])
                self.assertEqual(self.b._rmap(), {})
                self.assertTrue(tracker.settle(att))
                self.assertFalse(tracker.settle(att))
                self.assertEqual((tracker.occupied, tracker.released_total, self.table.held()), (0, 1, 1))
                self.assertIsNotNone(res.poisoned)
                self.assertTrue(self.table.failed_worker_cleanup_observed(res))

    def test_malformed_noncanonical_duplicate_and_lost_evidence_never_turn_over(self):
        B = self.B
        good_rep, good_st = self.rep, self.canon
        bad_reports = [{"invalid": "too_large"}, {"invalid": "io"}, dict(good_rep, extra=1), dict(good_rep, remaining_children=1),
                       dict(good_rep, remaining_children=True), dict(good_rep, remaining_children="0"), dict(good_rep, terminal=1),
                       dict(good_rep, clean=False), {}, None, [], B.SUPERVISOR_FRAME, "x"]
        bad_statuses = [B.SUP_OK << 8, B.SUP_WORKER_SIGNALED << 8, B.SUP_SETUP << 8, B.SUP_REPORT << 8, B.SUP_DEADLINE << 8,
                        B.SUP_EVIDENCE << 8, 255 << 8, 255, B.SUP_WORKER_FAILED, (B.SUP_WORKER_FAILED << 8) | 0x80,
                        (B.SUP_WORKER_FAILED << 8) | 0x10000, -(B.SUP_WORKER_FAILED << 8), int(signal.SIGKILL), True,
                        float(self.canon), str(self.canon), None, b"x"]
        cases = [("report", r) for r in bad_reports] + [("status", s) for s in bad_statuses]
        for kind, bad in cases:
            for first in ("bad", "good"):
                with self.subTest(kind=kind, bad=repr(bad)[:40], first=first):
                    tracker = TaskLifetimeTracker(B)
                    att, res, h = self.bare(tracker)
                    if kind == "report":
                        feeds = {"bad": lambda: tracker.on_report(self.table, res, h, bad),
                                 "good": lambda: tracker.on_exit(self.table, res, h, good_st)}
                    else:
                        feeds = {"bad": lambda: tracker.on_exit(self.table, res, h, bad),
                                 "good": lambda: tracker.on_report(self.table, res, h, good_rep)}
                    feeds[first]()
                    feeds["good" if first == "bad" else "bad"]()
                    self.assertIsNotNone(att.invalid)
                    self.assertFalse(tracker.settle(att))
                    tracker.on_report(self.table, res, h, good_rep)      # a later good copy can never repair it
                    tracker.on_exit(self.table, res, h, good_st)
                    self.assertFalse(tracker.settle(att))
                    self.assertEqual((tracker.occupied, tracker.released_total), (1, 0))
        # duplicates, even byte-identical
        for dup in ("report", "exit"):
            tracker = TaskLifetimeTracker(B)
            att, res, h = self.bare(tracker)
            for _ in range(2 if dup == "report" else 1):
                tracker.on_report(self.table, res, h, good_rep)
            for _ in range(2 if dup == "exit" else 1):
                tracker.on_exit(self.table, res, h, good_st)
            self.assertEqual((att.invalid is not None, tracker.settle(att), tracker.occupied), (True, False, 1))
        # lost evidence: only one piece, or a lost-supervisor event
        tracker = TaskLifetimeTracker(B)
        att, res, h = self.bare(tracker)
        tracker.on_report(self.table, res, h, good_rep)
        self.assertEqual((tracker.settle(att), tracker.occupied), (False, 1))
        tracker = TaskLifetimeTracker(B)
        att, res, h = self.bare(tracker)
        tracker.on_exit(self.table, res, h, good_st)
        self.assertEqual((tracker.settle(att), tracker.occupied), (False, 1))
        tracker = TaskLifetimeTracker(B)
        att, res, h = self.bare(tracker)
        tracker.on_lost(self.table, res, h)
        tracker.on_report(self.table, res, h, good_rep)
        tracker.on_exit(self.table, res, h, good_st)
        self.assertEqual((att.invalid, tracker.settle(att), tracker.occupied), ("lost", False, 1))
        # evidence fed straight to the tracker while the real table never poisoned the reservation is incoherent
        tracker = TaskLifetimeTracker(B)
        att, res, h = self.bare(tracker)
        tracker.on_report(self.table, res, h, good_rep)
        tracker.on_exit(self.table, res, h, good_st)
        self.assertFalse(tracker.settle(att))
        self.assertEqual(tracker.rejected[-1][0], "incoherent")

    def test_wrong_source_foreign_and_stale_evidence_is_refused_and_changes_nothing(self):
        B = self.B
        tracker = TaskLifetimeTracker(B)
        att, res, h = self.bare(tracker)
        self.attach(tracker, self.table)
        h2 = B.SupervisorHandle(h.pid)                                  # same number, different object: not the owner
        other = B.ConnectionReservations(1)
        res2, _ = other.reserve(lambda r: h)                            # foreign table/reservation (even sharing the handle object)
        tracker.on_report(self.table, res, h2, self.rep)
        tracker.on_exit(self.table, res, h2, self.canon)
        tracker.on_report(other, res2, h, self.rep)
        tracker.on_exit(other, res2, h, self.canon)
        tracker.on_exit(self.table, res2, h, self.canon)
        tracker.on_report(None, None, None, self.rep)
        tracker.on_exit(object(), object(), object(), self.canon)
        self.assertEqual([k for k, _ in tracker.rejected], ["unbound_report", "unbound_exit", "unbound_report", "unbound_exit",
                                                            "unbound_exit", "unbound_report", "unbound_exit"])
        self.assertEqual((att.events, att.invalid, tracker.settle(att), tracker.occupied), ([], None, False, 1))
        with self.assertRaises(ValueError):
            self.table.supervisor_exit(res, h2, self.canon)             # the real table refuses it too, and records nothing
        self.assertEqual((res.outcome, res.poisoned), (None, None))
        self.assertEqual(att.events, [])
        # the legitimate pair is unaffected by the refused foreign events
        self.table.supervisor_exit(res, h, self.canon)
        self.table.terminal_report(res, h, self.rep)
        self.assertEqual(att.events, ["exit", "report"])
        self.assertTrue(tracker.settle(att))
        self.assertEqual((tracker.occupied, tracker.released_total, self.table.held()), (0, 1, 1))
        n = len(tracker.rejected)
        self.assertFalse(tracker.settle(att))
        self.table.terminal_report(res, h, self.rep)                    # replayed after turnover: stale, nothing moves
        self.assertEqual((tracker.rejected[n][0], tracker.occupied, tracker.released_total), ("stale_report", 0, 1))

    def test_start_binding_refusals_and_hard_limit(self):
        B = self.B
        tracker = TaskLifetimeTracker(B)
        t = B.ConnectionReservations(1)
        h = B.SupervisorHandle(4242)
        r, _ = t.reserve(lambda x: h)
        for args, kind in (((object(), r, h, lambda: 0), "bad_binding"), ((t, r, h, None), "bad_binding"),
                           ((t, r, B.SupervisorHandle(4242), lambda: 0), "not_bound"), ((t, object(), h, lambda: 0), "not_bound"),
                           ((t, r, object(), lambda: 0), "not_bound")):
            self.assertIsNone(tracker.start(*args))
            self.assertEqual(tracker.rejected[-1][0], kind)
        amb = B.ConnectionReservations(1)
        ra, why = amb.reserve(lambda x: None)                            # ambiguous start: no bound supervisor
        self.assertEqual(why, "ambiguous")
        self.assertIsNone(tracker.start(amb, ra, h, lambda: 0))
        self.assertEqual(tracker.rejected[-1][0], "not_bound")
        freed = B.ConnectionReservations(1)
        hf = B.SupervisorHandle(4244)
        rf, _ = freed.reserve(lambda x: hf)
        freed.terminal_report(rf, hf, self.rep)
        self.assertTrue(freed.supervisor_exit(rf, hf, 0))               # legitimately freed: nothing left to account
        self.assertIsNone(tracker.start(freed, rf, hf, lambda: 0))
        self.assertEqual(tracker.rejected[-1][0], "not_bound")
        self.assertEqual((len(tracker.attempts), tracker.occupied), (0, 0))
        # a bound attempt, turned over, can never be re-bound; two starts maximum
        att = tracker.start(t, r, h, lambda: 0)
        self.assertIsNotNone(att)
        self.attach(tracker, t)
        t.supervisor_exit(r, h, self.canon)
        t.terminal_report(r, h, self.rep)
        self.assertTrue(tracker.settle(att))
        self.assertIsNone(tracker.start(t, r, h, lambda: 0))
        self.assertEqual(tracker.rejected[-1][0], "already_bound")
        t2, r2, h2 = self.synthetic_tree()
        att2 = tracker.start(t2, r2, h2, lambda: 0)
        self.assertIsNotNone(att2)
        self.assertEqual(len(tracker.attempts), 2)
        t3 = B.ConnectionReservations(1)
        h3 = B.SupervisorHandle(4245)
        r3, _ = t3.reserve(lambda x: h3)
        self.assertIsNone(tracker.start(t3, r3, h3, lambda: 0))
        self.assertEqual((tracker.rejected[-1][0], len(tracker.attempts)), ("limit", 2))
        self.attach(tracker, t2)
        t2.supervisor_exit(r2, h2, self.canon)
        t2.terminal_report(r2, h2, self.rep)
        self.assertTrue(tracker.settle(att2))
        self.assertIsNone(tracker.start(t3, r3, h3, lambda: 0))
        self.assertEqual((tracker.rejected[-1][0], len(tracker.attempts), tracker.occupied, tracker.released_total), ("limit", 2, 0, 2))

    def test_turnover_requires_independent_zero_owned_work_and_never_repeats(self):
        for probe in (1, 2, True, "0", None, 0.0, -1):
            with self.subTest(probe=repr(probe)):
                box = [probe]
                tracker = TaskLifetimeTracker(self.B)
                att, res, h = self.bare(tracker, owned=lambda: box[0])
                self.attach(tracker, self.table)
                self.table.supervisor_exit(res, h, self.canon)
                self.table.terminal_report(res, h, self.rep)
                self.assertEqual((tracker.settle(att), tracker.occupied), (False, 1))
                self.assertTrue(att.frame == "good" and att.status == self.canon and att.invalid is None)   # evidence alone is not enough
                box[0] = 0
                self.assertEqual((tracker.settle(att), tracker.occupied), (True, 0))
                box[0] = 1
                self.assertEqual((tracker.settle(att), tracker.occupied, tracker.released_total), (False, 0, 1))

        def boom():
            raise RuntimeError("probe failed")
        tracker = TaskLifetimeTracker(self.B)
        att, res, h = self.bare(tracker, owned=boom)
        self.attach(tracker, self.table)
        self.table.supervisor_exit(res, h, self.canon)
        self.table.terminal_report(res, h, self.rep)
        self.assertEqual((tracker.settle(att), tracker.occupied, tracker.rejected[-1][0]), (False, 1, "owned_probe_failed"))

    def ready(self, tracker, owned):
        """A bare, attached, fully evidenced attempt: the REAL table callbacks delivered the exit then the clean frame."""
        att, res, h = self.bare(tracker, owned=owned)
        self.attach(tracker, self.table)
        self.table.supervisor_exit(res, h, self.canon)
        self.table.terminal_report(res, h, self.rep)
        self.assertTrue(self.table.failed_worker_cleanup_observed(res))
        return att, res, h

    def test_settle_requires_this_trackers_own_occupied_attempt(self):
        B = self.B
        calls = []
        tA = TaskLifetimeTracker(B)
        attA, resA, hA = self.ready(tA, lambda: calls.append("A") or 0)
        # a second tracker with an attempt carrying the SAME sequence number, bound to its own real tree
        tB = TaskLifetimeTracker(B)
        t2, r2, h2 = self.synthetic_tree()
        attB = tB.start(t2, r2, h2, lambda: calls.append("B") or 0)
        self.assertIsNotNone(attB)
        self.assertEqual(attA.start_seq, attB.start_seq)
        empty = TaskLifetimeTracker(B)
        forged = _Attempt(1, self.table, resA, hA, lambda: calls.append("forged") or 0)
        forged.frame, forged.status = "good", self.canon
        for t, a in ((tB, attA), (tA, attB), (empty, attA), (empty, attB), (tA, forged), (tB, forged), (empty, forged),
                     (tA, object()), (tA, "x"), (tA, 1), (tA, {})):
            before = (t.occupied, t.released_total, getattr(a, "state", None))
            self.assertFalse(t.settle(a))
            self.assertEqual((t.occupied, t.released_total, getattr(a, "state", None)), before)
            self.assertEqual(t.rejected[-1][0], "foreign_attempt")
        self.assertEqual(calls, [])                                  # no foreign/invalid probe was ever invoked
        self.assertEqual((tA.occupied, attA.state, tB.occupied, attB.state), (1, "occupied", 1, "occupied"))
        # the valid owner settles exactly once; counters never go below zero
        self.assertTrue(tA.settle(attA))
        self.assertEqual(calls, ["A"])
        self.assertFalse(tA.settle(attA))
        self.assertEqual((tA.occupied, tA.released_total, tB.occupied, tB.released_total, calls), (0, 1, 1, 0, ["A"]))
        # an attempt released by its owner is never settled by a foreign tracker either
        self.assertFalse(tB.settle(attA))
        self.assertEqual((tB.occupied, tB.released_total), (1, 0))

    def test_settle_never_underflows_counters(self):
        tracker = TaskLifetimeTracker(self.B)
        att, res, h = self.ready(tracker, lambda: 0)
        tracker.occupied = 0                                          # corrupted accounting must be refused, not clamped or decremented
        self.assertFalse(tracker.settle(att))
        self.assertEqual((tracker.occupied, tracker.released_total, att.state, tracker.rejected[-1][0]), (0, 0, "occupied", "incoherent"))
        tracker.occupied = 1
        self.assertTrue(tracker.settle(att))
        self.assertEqual((tracker.occupied, tracker.released_total), (0, 1))
        self.assertFalse(tracker.settle(att))
        self.assertEqual((tracker.occupied, tracker.released_total), (0, 1))

    def test_reentrant_settlement_is_refused_and_outer_settles_once(self):
        tracker = TaskLifetimeTracker(self.B)
        box, inner = [], []

        def probe():
            inner.append(tracker.settle(box[0]))
            return 0
        att, res, h = self.ready(tracker, probe)
        box.append(att)
        self.assertTrue(tracker.settle(att))
        self.assertEqual((inner, tracker.occupied, tracker.released_total, att.state), ([False], 0, 1, "released"))
        self.assertIn("reentrant_settle", [k for k, _ in tracker.rejected])
        self.assertFalse(tracker._settling)

    def test_probe_that_changes_evidence_or_binding_keeps_the_budget_occupied(self):
        B = self.B
        for label in ("duplicate_report", "duplicate_exit", "lost", "eof"):
            with self.subTest(label):
                tracker = TaskLifetimeTracker(B)
                box = []

                def probe():
                    a, r, h = box[0]
                    if label == "duplicate_report":
                        self.table.terminal_report(r, h, self.rep)
                    elif label == "duplicate_exit":
                        self.table.supervisor_exit(r, h, self.canon)
                    elif label == "lost":
                        self.table.supervisor_lost(r, h)
                    else:
                        self.table.channel_eof(r, h)
                    return 0
                att, res, h = self.ready(tracker, probe)
                box.append((att, res, h))
                self.assertFalse(tracker.settle(att))
                self.assertEqual((tracker.occupied, tracker.released_total, att.state, att.release_seq), (1, 0, "occupied", None))
                self.assertIsNotNone(att.invalid)
                self.assertEqual(tracker.rejected[-1][0], "changed_during_probe")
                self.assertFalse(tracker._settling)
                self.assertFalse(tracker.settle(att))                 # sticky: never settles later either
                self.assertEqual((tracker.occupied, tracker.released_total), (1, 0))
                self.assertIsNotNone(res.poisoned)                    # inner failure untouched and still held
                self.assertEqual(self.table.held(), 1)
        # a loss of the exact binding during the probe (reservation no longer live) also keeps it occupied
        tracker = TaskLifetimeTracker(B)
        box = []

        def probe2():
            box[0].res.supervisor = B.SupervisorHandle(1)            # the binding changes under the settle
            return 0
        att, res, h = self.ready(tracker, probe2)
        box.append(att)
        orig = res.supervisor
        self.assertFalse(tracker.settle(att))
        self.assertEqual((tracker.occupied, tracker.released_total, att.state), (1, 0, "occupied"))
        res.supervisor = orig

    def test_guard_is_cleared_after_probe_exception_and_base_exception(self):
        class Stop(BaseException):
            pass
        for exc, base in ((RuntimeError("x"), False), (Stop(), True)):
            with self.subTest(type(exc).__name__):
                tracker = TaskLifetimeTracker(self.B)
                box = [exc]

                def probe():
                    if box:
                        raise box.pop()
                    return 0
                att, res, h = self.ready(tracker, probe)
                if base:
                    with self.assertRaises(Stop):
                        tracker.settle(att)
                else:
                    self.assertFalse(tracker.settle(att))
                self.assertFalse(tracker._settling)
                self.assertEqual((tracker.occupied, tracker.released_total, att.state), (1, 0, "occupied"))
                self.assertTrue(tracker.settle(att))                 # not stuck behind a stale guard: valid owner settles exactly once
                self.assertEqual((tracker.occupied, tracker.released_total), (0, 1))
                self.assertFalse(tracker.settle(att))

    def test_lost_or_empty_eof_before_the_good_pair_never_turns_over(self):
        for first in ("lost", "eof"):
            for attached_first in (True, False):
                with self.subTest(first=first, observed_by_tracker=attached_first):
                    tracker = TaskLifetimeTracker(self.B)
                    att, res, h = self.bare(tracker)
                    if attached_first:
                        self.attach(tracker, self.table)
                    getattr(self.table, "supervisor_lost" if first == "lost" else "channel_eof")(res, h)
                    if not attached_first:
                        self.attach(tracker, self.table)             # the lost/EOF callback was NOT seen by the tracker
                    self.table.supervisor_exit(res, h, self.canon)
                    self.table.terminal_report(res, h, self.rep)
                    # the real table never observed a failed-worker cleanup for this reservation
                    self.assertFalse(self.table.failed_worker_cleanup_observed(res))
                    if attached_first:
                        self.assertEqual(att.invalid, "lost" if first == "lost" else "eof_empty")   # sticky invalidation
                    else:
                        self.assertIsNone(att.invalid)               # evidence looks strictly good ...
                        self.assertEqual((att.frame, att.status), ("good", self.canon))
                    n = len(tracker.rejected)
                    self.assertFalse(tracker.settle(att))            # ... but the matching table observation is required too
                    self.assertEqual((tracker.occupied, tracker.released_total, att.state), (1, 0, "occupied"))
                    if not attached_first:
                        self.assertEqual(tracker.rejected[n][0], "cleanup_not_observed")
                    self.assertIsNotNone(res.poisoned)               # inner reservation stays poisoned and held
                    self.assertEqual(self.table.held(), 1)

    def test_tracker_is_fixture_only_and_never_names_success(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "jumpbox", "image", "hoss_broker.py")) as f:
            src = f.read()
        self.assertNotIn("TaskLifetimeTracker", src)
        self.assertFalse([n for n in dir(TaskLifetimeTracker) + dir(_Attempt) if "success" in n.lower()])
        self.assertEqual(TaskLifetimeTracker.MAX_STARTS, 2)


for _n in dir(LibrarySupervisorHandoff):
    if _n.startswith("test") and _n not in FailedWorkerTaskLifetime.__dict__:
        setattr(FailedWorkerTaskLifetime, _n, None)                     # inherited scenarios are not re-run here


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc are Linux primitives")
class SharedAdmissionThroughHandoff(LibrarySupervisorHandoff):
    """The DISABLED library component hoss_broker.SharedAdmission around the real Broker.handoff_connection, the real isolated supervisor,
    the real table and the real Broker.poll(). Benign children only; every wait is bounded; cleanup is the inherited bounded owned cleanup.
    The fixture TaskLifetimeTracker is not used here. FIXTURE evidence, not runtime acceptance: it measures the outer task budget only
    (not per-UID NPROC, idle sessions, sshd workers, 8 identities x 4 sessions within 224 tasks, or any installed/listening path)."""

    def mk(self, inner=1):
        """An independent broker with its own table/collector (appended to the inherited cleanup list)."""
        self.new_broker(inner)
        return self.b, self.table

    def go(self, adm, b, spawn):
        a, p = socket.socketpair()
        self.peers.append(p)
        res, why = adm.admit(b, a, spawn)
        return res, why, p

    def pumpb(self, brokers, cond, timeout=2 * STEP):
        end = time.monotonic() + timeout
        while not cond():
            if time.monotonic() >= end:
                return False
            for b in brokers:
                b.poll(0.01)
        return True

    def wait_zombie(self, sup):
        end = time.monotonic() + STEP
        while not _is_zombie(sup.pid) and time.monotonic() < end:
            time.sleep(0.01)
        self.assertTrue(_is_zombie(sup.pid), "supervisor did not finish")

    def refused_without_effects(self, adm, b, table, why="capacity"):
        starts, forks = [], []

        def spawn(*a):
            starts.append(a)
            raise AssertionError("starter invoked for a refused admission")

        def spy_fork():
            forks.append(1)
            return _REAL_FORK()
        used = adm.used()
        with mock.patch.object(os, "fork", spy_fork):
            res, w, p = self.go(adm, b, spawn)
        self.assertEqual((res, w, starts, forks), (None, why, [], []))
        self.assertEqual((table.held(), b.collector.pending(), b.collector.pids(), b._rmap(), adm.used()), (0, 0, [], {}, used))
        self.assertEqual(Lines(p.fileno()).get(STEP), "eof")           # the accepted socket was closed, never handed over

    def test_construction_is_validated_and_the_component_is_not_wired(self):
        for bad in (0, -1, True, 1.0, None, "1"):
            with self.assertRaises(ValueError):
                self.B.SharedAdmission(bad)
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "jumpbox", "image", "hoss_broker.py")) as f:
            src = f.read()
        # structural (AST) check, not source spelling: the ONLY construction of SharedAdmission is the exact one inside the disabled
        # LifetimeSet.__init__; LifetimeSet is never constructed; no entrypoint or module-level code references either component.
        import ast
        tree = ast.parse(src)
        guarded = {"SharedAdmission", "LifetimeSet"}

        def callee(n):
            f = n.func
            return f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
        parents = {}
        for node in ast.walk(tree):
            for ch in ast.iter_child_nodes(node):
                parents[ch] = node

        def owner(n):
            names = []
            while n in parents:
                n = parents[n]
                if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
                    names.append(n.name)
            return tuple(reversed(names))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and callee(n) in guarded]
        self.assertEqual([(callee(c), owner(c)) for c in calls], [("SharedAdmission", ("LifetimeSet", "__init__"))])
        arg = calls[0].args
        self.assertEqual(len(arg), 1)
        self.assertEqual(ast.dump(arg[0]), ast.dump(ast.parse("len(brokers)", mode="eval").body))
        self.assertEqual(calls[0].keywords, [])
        for node in tree.body:           # module-level statements and every main* entrypoint
            if isinstance(node, ast.ClassDef) or (isinstance(node, ast.FunctionDef) and not node.name.startswith("main")):
                continue
            for sub in ast.walk(node):
                self.assertFalse(isinstance(sub, ast.Name) and sub.id in guarded, (getattr(node, "name", "module level"), getattr(sub, "id", None)))
                self.assertFalse(isinstance(sub, ast.Attribute) and sub.attr in guarded, (getattr(node, "name", "module level"), getattr(sub, "attr", None)))
        self.assertNotIn("TaskLifetimeTracker", src)
        adm = self.B.SharedAdmission(2)
        self.assertEqual(set(vars(adm)), {"capacity", "_tasks", "_busy"})
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 2, "pending": 0, "active": 0, "cleanup": 0, "held": 0})

    def test_full_budget_is_shared_across_brokers_and_refusal_has_no_effects(self):
        B = self.B
        adm = B.SharedAdmission(1)
        b1, t1 = self.mk(1)
        b2, t2 = self.mk(1)
        res, why, p1 = self.go(adm, b1, B.make_supervisor_spawn(_lib_worker("ok")))     # holds an adopted descendant
        self.assertEqual(why, None)
        self.assertEqual(adm.snapshot()["active"], 1)
        # read BOTH worker messages (fds report, then the grandchild pid) before anything can close the peer, so no sendall can break
        ln = Lines(p1.fileno())
        m1, m2 = ln.get(STEP), ln.get(STEP)
        self.assertIsInstance(m1, dict, m1)
        self.assertIsInstance(m2, dict, m2)
        g = m2["gpid"]
        self.assertTrue(self.pumpb([b1], lambda: self.ppid(g) == res.supervisor.pid), "descendant was not adopted")
        self.refused_without_effects(adm, b2, t2)                                        # overlap refused while the tree is held
        self.assertEqual(adm.collect(), 0)                                               # tree still held: nothing is returned
        p1.sendall(b"release\n")                                                         # explicit release; the peer stays open
        self.assertTrue(self.pumpb([b1, b2], lambda: adm.collect() == 1), "complete collection never observed")
        self.assertEqual((adm.used(), t1.held()), (0, 0))
        res2, why2, p2 = self.go(adm, b2, B.make_supervisor_spawn(_lib_worker("nochild")))
        self.assertEqual(why2, None)
        self.assertTrue(self.pumpb([b1, b2], lambda: adm.collect() == 1))
        self.assertEqual((adm.used(), t2.held()), (0, 0))

    def test_no_collector_and_bad_arguments_take_no_capacity_and_close_the_socket(self):
        B = self.B
        adm = B.SharedAdmission(1)
        ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(ls)
        bare = B.Broker("unused", None, None, listener=ls)
        # collectorless: NOT in self.brokers (the inherited cleanup assumes a collector); own bounded cleanup of selector and listener
        self.addCleanup(bare.sel.close)
        self.addCleanup(ls.close)
        res, why, p = self.go(adm, bare, lambda *a: self.fail("started"))
        self.assertEqual((res, why, adm.used()), (None, "no_collector", 0))
        self.assertEqual(Lines(p.fileno()).get(STEP), "eof")
        a, p2 = socket.socketpair()
        self.peers.append(p2)
        with self.assertRaises(TypeError):
            adm.admit(object(), a, lambda *x: None)
        self.assertEqual((adm.used(), Lines(p2.fileno()).get(STEP)), (0, "eof"))
        a, p3 = socket.socketpair()
        self.peers.append(p3)
        b, _ = self.mk(1)
        with self.assertRaises(TypeError):
            adm.admit(b, a, "not callable")
        self.assertEqual((adm.used(), Lines(p3.fileno()).get(STEP)), (0, "eof"))

    def test_definite_no_start_returns_capacity_once_and_ambiguity_stays_held(self):
        B = self.B
        adm = B.SharedAdmission(2)
        b, t = self.mk(3)
        # definite no-child: the starter proves nothing was created
        def nochild(*a):
            raise B.StartFailedNoChild("x")
        res, why, _ = self.go(adm, b, nochild)
        self.assertEqual((res, why, adm.used(), t.held()), (None, "no_child", 0, 0))
        with mock.patch.object(os, "fork", side_effect=OSError(errno.EAGAIN, "fork")):
            res, why, _ = self.go(adm, b, B.make_supervisor_spawn(_lib_worker("nochild")))
        self.assertEqual((res, why, adm.used(), t.held()), (None, "no_child", 0, 0))
        # stopped broker: starter never entered
        b._stop = True
        res, why, _ = self.go(adm, b, lambda *a: self.fail("started"))
        self.assertEqual((res, why, adm.used()), (None, "stopped", 0))
        b._stop = False
        # ambiguous: the starter raised / returned nothing -> held for good, whatever happens afterwards
        def boom(*a):
            raise RuntimeError("unknown")
        res, why, _ = self.go(adm, b, boom)
        self.assertEqual((why, adm.used(), adm.snapshot()["held"]), ("ambiguous", 1, 1))
        res, why, _ = self.go(adm, b, lambda *a: None)
        self.assertEqual((why, adm.used(), adm.snapshot()["held"]), ("ambiguous", 2, 2))
        self.assertEqual(adm.collect(), 0)
        self.refused_without_effects_held(adm, b, t)
        for _ in range(3):
            b.poll(0.01)
            self.assertEqual((adm.collect(), adm.used()), (0, 2))                        # no timeout, no release, bounded

    def refused_without_effects_held(self, adm, b, t):
        held = t.held()
        res, why, p = self.go(adm, b, lambda *a: self.fail("started beyond the budget"))
        self.assertEqual((res, why, adm.used(), t.held()), (None, "capacity", 2, held))
        self.assertEqual(Lines(p.fileno()).get(STEP), "eof")

    def test_interrupt_after_possible_start_stays_held(self):
        adm = self.B.SharedAdmission(1)
        b, t = self.mk(1)
        a, p = socket.socketpair()
        self.peers.append(p)

        def intr(*x):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            adm.admit(b, a, intr)
        self.assertEqual((adm.used(), adm.snapshot()["held"], Lines(p.fileno()).get(STEP)), (1, 1, "eof"))
        self.assertEqual(adm.collect(), 0)

    def test_inner_full_without_starter_entry_is_a_definite_no_start(self):
        B = self.B
        adm = B.SharedAdmission(3)
        b, t = self.mk(1)
        res, why, _ = self.go(adm, b, lambda *a: None)                                   # ambiguous: inner slot and one outer slot held
        self.assertEqual((why, adm.used(), t.held()), ("ambiguous", 1, 1))
        res, why, _ = self.go(adm, b, lambda *a: self.fail("started"))
        self.assertEqual((res, why, adm.used(), t.held()), (None, "full", 1, 1))        # inner refusal returns ITS outer slot once

    def test_unprovable_binding_stays_held_even_after_the_tree_completes(self):
        B = self.B
        adm = B.SharedAdmission(1)
        b, t = self.mk(1)
        spawn0 = B.make_supervisor_spawn(_lib_worker("nochild"))
        empty = B.ConnectionReservations(1)

        def spawn(res, conn, report):
            pid = spawn0(res, conn, report)
            b.collector.table = empty                       # provenance substituted behind the handoff
            return pid
        res, why, p = self.go(adm, b, spawn)
        b.collector.table = t                               # restore so the inherited cleanup can collect the child
        self.assertEqual(adm.snapshot()["held"], 1)
        self.assertTrue(self.pumpb([b], lambda: b.collector.pending() == 0))
        self.assertEqual((adm.collect(), adm.used(), empty.held()), (0, 1, 0))           # an empty substituted table proves nothing

    def test_poisoned_or_unjudged_evidence_never_releases_even_when_pid_and_report_map_vanish(self):
        B = self.B
        adm = B.SharedAdmission(1)
        b, t = self.mk(1)
        kids = []

        def spawn(res, conn, report):
            kids.append(_sp.Popen(["sleep", "30"]))
            return kids[0].pid                              # a real direct child that never writes a report
        res, why, p = self.go(adm, b, spawn)
        self.assertEqual((why, adm.snapshot()["active"]), (None, 1))
        self.assertEqual(adm.collect(), 0)
        kids[0].kill()
        self.assertTrue(self.pumpb([b], lambda: b.collector.pending() == 0))
        kids[0].returncode = -9                              # reaped by the collector, not by Popen
        self.assertEqual((b._rmap(), b.collector.pids(), res.poisoned is not None, t.is_live(res)), ({}, [], True, True))
        self.assertEqual((adm.collect(), adm.used()), (0, 1))

    def test_clean_path_reuse_over_more_cycles_than_capacity_in_both_orders_and_no_duplicate_release(self):
        B = self.B
        adm = B.SharedAdmission(2)
        bs = [self.mk(1) for _ in range(2)]
        for cycle in range(7):                               # more cycles than capacity, state bounded throughout
            b, t = bs[cycle % 2]
            res, why, p = self.go(adm, b, B.make_supervisor_spawn(_lib_worker("nochild")))
            self.assertEqual(why, None)
            sup = res.supervisor
            self.assertLessEqual(len(adm._tasks), adm.capacity)
            self.wait_zombie(sup)
            self.assertEqual(adm.collect(), 0)               # finished but nothing collected yet
            if cycle % 2 == 0:                               # frame first: judged through EOF, status not yet collected
                b._report_drain()
                self.assertEqual((res in b._rmap(), t.is_live(res), res.terminal, res.exit_ok), (False, True, "clean", None))
                self.assertEqual((adm.collect(), adm.used()), (0, 1))                    # an empty report map alone is not evidence
                b._reap()
            else:                                            # status first: exit collected, frame not yet judged
                b._reap()
                self.assertEqual((res in b._rmap(), t.is_live(res), res.terminal, res.exit_ok), (True, True, None, True))
                self.assertEqual((adm.collect(), adm.used()), (0, 1))
                b.poll(0)
            self.assertEqual((adm.collect(), adm.used(), t.held()), (1, 0, 0))
            self.assertEqual((adm.collect(), adm.used()), (0, 0))                        # never twice
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 2, "pending": 0, "active": 0, "cleanup": 0, "held": 0})
        self.assertEqual(set(vars(adm)), {"capacity", "_tasks", "_busy"})

    def test_failed_tree_is_returned_only_after_complete_collection_in_both_orders_and_inner_stays_poisoned(self):
        B = self.B
        for order in ("frame_first", "status_first"):
            with self.subTest(order):
                adm = B.SharedAdmission(1)
                b, t = self.mk(1)
                b2, t2 = self.mk(1)
                res, why, p = self.go(adm, b, B.make_supervisor_spawn(_worker_3_with_held_descendant, None))
                self.assertIsNone(why)
                sup = res.supervisor
                g = Lines(p.fileno()).get(STEP)["gpid"]
                self.assertTrue(self.pumpb([b], lambda: self.ppid(g) == sup.pid), "descendant was not adopted")
                self.assertEqual(adm.collect(), 0)
                self.refused_without_effects(adm, b2, t2)                               # shared budget: held tree occupies the slot
                p.sendall(b"release\n")
                self.wait_zombie(sup)
                self.assertEqual(adm.collect(), 0)
                if order == "frame_first":
                    b._report_drain()
                    self.assertEqual((res in b._rmap(), t.is_live(res), res.poisoned), (False, True, None))
                    self.assertEqual((adm.collect(), adm.used()), (0, 1))               # empty report map alone proves nothing
                    b._reap()
                else:
                    b._reap()
                    b._report_sweep()
                    self.assertEqual((res in b._rmap(), res.outcome, res.cleanup), (True, "worker_failed", None))
                    self.assertEqual((adm.collect(), adm.used()), (0, 1))               # status alone proves nothing
                    self.assertFalse(t.failed_worker_cleanup_observed(res))
                    b.poll(0)
                self.assertTrue(self.pumpb([b], lambda: self.ppid(g) is None and res not in b._rmap()))
                self.assertEqual(b.collector.pending(), 0)
                self.assertEqual((adm.collect(), adm.used()), (1, 0))
                self.assertEqual((adm.collect(), adm.used()), (0, 0))
                # the INNER failure is untouched: live, poisoned, held, never credited, never labelled successful
                self.assertEqual((t.held(), t.is_live(res), res.poisoned is not None), (1, True, True))
                self.assertEqual((res.outcome, res.cleanup, res.exit_ok), ("worker_failed", "clean", None))
                self.assertTrue(t.failed_worker_cleanup_observed(res))
                # inner capacity is still consumed: the same broker refuses at ITS table (starter never entered), outer slot back
                res3, why3, _ = self.go(adm, b, lambda *a: self.fail("started while the inner slot is held"))
                self.assertEqual((res3, why3, adm.used(), t.held()), (None, "full", 0, 1))
                # while an independent broker (own inner table) can use the freed outer slot
                res4, why4, _ = self.go(adm, b2, B.make_supervisor_spawn(_lib_worker("nochild")))
                self.assertIsNone(why4)
                self.assertTrue(self.pumpb([b, b2], lambda: adm.collect() == 1))
                self.assertEqual((adm.used(), t2.held(), t.held()), (0, 0, 1))

    def test_reentrant_overlap_across_brokers_and_reentrant_collect(self):
        B = self.B
        adm = B.SharedAdmission(2)
        b1, t1 = self.mk(1)
        b2, t2 = self.mk(1)
        spawn0 = B.make_supervisor_spawn(_lib_worker("nochild"))
        seen = {}

        def spawn(res, conn, report):
            # the starter of task 1 runs with its outer slot (and inner reservation) already taken
            seen["entry"] = (adm.used(), adm.snapshot()["pending"], t1.held())
            seen["collect_inside"] = adm.collect()
            a, p = socket.socketpair()
            self.peers.append(p)
            seen["nested"] = adm.admit(b2, a, B.make_supervisor_spawn(_lib_worker("nochild")))
            a3, p3 = socket.socketpair()
            self.peers.append(p3)
            seen["third"] = adm.admit(b1, a3, lambda *x: self.fail("a third task started"))
            seen["third_eof"] = Lines(p3.fileno()).get(STEP)
            return spawn0(res, conn, report)
        res, why, p = self.go(adm, b1, spawn)
        self.assertIsNone(why)
        self.assertEqual(seen["entry"], (1, 1, 1))
        self.assertEqual(seen["collect_inside"], 0)
        self.assertIsNone(seen["nested"][1])
        self.assertEqual((seen["third"], seen["third_eof"]), ((None, "capacity"), "eof"))
        self.assertEqual(adm.used(), 2)
        orig, inner_seen = adm._complete, []

        def reentrant(t):
            inner_seen.append(adm.collect())                 # reentrant collect from inside an evaluation: guarded, returns 0
            return orig(t)
        with mock.patch.object(adm, "_complete", reentrant):
            self.assertTrue(self.pumpb([b1, b2], lambda: adm.used() == 0 or (adm.collect() and adm.used() == 0), 2 * STEP))
        self.assertTrue(all(n == 0 for n in inner_seen))
        self.assertEqual((adm.used(), t1.held(), t2.held()), (0, 0, 0))

    # --- definite no-start proven by the broker's outcome for THIS attempt (report-channel failure, nested admit, aggregate occupancy) ----
    def emfile(self):
        return mock.patch.object(self.B, "ReportChannel", side_effect=OSError(errno.EMFILE, "too many open files"))

    def no_start_cases(self, adm, b, t, held, used, n=1):
        """n definite no-start admissions via a report-channel failure: starter never entered, EOF, counts unchanged, no duplicate release."""
        for _ in range(n):
            entered = []
            with self.emfile():
                res, why, p = self.go(adm, b, lambda *a: entered.append(a))
            self.assertEqual((res, why, entered), (None, "no_child", []))
            self.assertEqual((adm.used(), t.held(), adm.snapshot()["held"]), (used, held, held))
            self.assertEqual((b.collector.pending(), b._rmap()), (0, {}))
            self.assertEqual(Lines(p.fileno()).get(STEP), "eof")
            self.assertEqual((adm.collect(), adm.used()), (0, used))           # nothing to release twice

    def test_report_channel_failure_is_a_definite_no_start_without_starter_entry(self):
        B = self.B
        # case 1: nothing else held anywhere -> zero tasks remain
        adm = B.SharedAdmission(2)
        b, t = self.mk(2)
        self.no_start_cases(adm, b, t, held=0, used=0, n=3)
        # case 2: an unrelated ambiguous task holds one outer and one inner slot -> exactly that one stays held (aggregate occupancy
        # differs from nothing, yet the individual no-start is still proven by the broker's own outcome)
        adm = B.SharedAdmission(3)
        b, t = self.mk(3)
        res, why, _ = self.go(adm, b, lambda *a: None)
        self.assertEqual((why, adm.used(), t.held()), ("ambiguous", 1, 1))
        self.no_start_cases(adm, b, t, held=1, used=1, n=4)
        # capacity is reusable afterwards by a real start
        res2, why2, p2 = self.go(adm, b, B.make_supervisor_spawn(_lib_worker("nochild")))
        self.assertIsNone(why2)
        self.assertTrue(self.pumpb([b], lambda: adm.collect() == 1))
        self.assertEqual((adm.used(), t.held(), adm.snapshot()["held"]), (1, 1, 1))

    def test_nested_admit_report_channel_failure_inside_an_ambiguous_outer_start(self):
        B = self.B
        adm = B.SharedAdmission(2)
        b, t = self.mk(2)
        seen = {}

        def outer(res, conn, report):
            seen["outer_entered"] = True
            a, p = socket.socketpair()
            self.peers.append(p)
            inner_entered = []
            with self.emfile():
                seen["nested"] = adm.admit(b, a, lambda *x: inner_entered.append(x))
            seen["inner_entered"] = inner_entered
            seen["nested_eof"] = Lines(p.fileno()).get(STEP)
            seen["mid"] = (adm.used(), t.held())
            return None                                   # the outer start is then ambiguous
        res, why, p = self.go(adm, b, outer)
        self.assertEqual(seen["nested"], (None, "no_child"))
        self.assertEqual((seen["inner_entered"], seen["nested_eof"]), ([], "eof"))
        self.assertEqual(seen["mid"], (1, 1))             # nested returned its OWN outer and inner slots; only the outer task remains
        self.assertEqual((why, Lines(p.fileno()).get(STEP)), ("ambiguous", "eof"))
        self.assertEqual((adm.used(), t.held(), adm.snapshot()["held"]), (1, 1, 1))
        for _ in range(3):
            b.poll(0.01)
            self.assertEqual((adm.collect(), adm.used(), t.held()), (0, 1, 1))
        self.no_start_cases(adm, b, t, held=1, used=1, n=4)

    def test_no_child_is_not_proven_when_the_binding_changed_or_the_starter_lied(self):
        B = self.B
        adm = B.SharedAdmission(2)
        b, t = self.mk(2)
        empty = B.ConnectionReservations(2)

        def swap_then_nochild(*a):
            b.collector.table = empty                      # provenance substituted behind the handoff
            raise B.StartFailedNoChild("x")
        res, why, _ = self.go(adm, b, swap_then_nochild)
        b.collector.table = t
        self.assertEqual((res, why, adm.used(), adm.snapshot()["held"]), (None, "no_child", 1, 1))
        # a reservation that is still live in the table after a claimed no-child (not freed) is never returned either
        orig = t.reserve

        def keep(starter):
            r = orig(lambda res: (_ for _ in ()).throw(RuntimeError("x")))   # ambiguous: stays live
            return None, "no_child"                         # a forged verdict with no broker outcome
        with mock.patch.object(t, "reserve", keep):
            res, why, _ = self.go(adm, b, lambda *a: None)
        self.assertEqual((res, why, adm.used(), adm.snapshot()["held"]), (None, "no_child", 2, 2))

    def test_attempt_argument_is_type_checked_and_closes_the_socket(self):
        b, t = self.mk(1)
        a, p = socket.socketpair()
        self.peers.append(p)
        with self.assertRaises(TypeError):
            b.handoff_connection(a, lambda *x: self.fail("started"), object())
        self.assertEqual((t.held(), Lines(p.fileno()).get(STEP)), (0, "eof"))


for _n in dir(LibrarySupervisorHandoff):
    if _n.startswith("test") and _n not in SharedAdmissionThroughHandoff.__dict__:
        setattr(SharedAdmissionThroughHandoff, _n, None)                # inherited scenarios are not re-run here


@unittest.skipUnless(LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and /proc/self/fd are Linux primitives")
class SharedAdmissionOnStreamIntake(StreamIntakeThroughPoll):
    """The DISABLED shared outer budget on the optional stream intake: real Broker.poll(), real private AF_UNIX and disabled-candidate
    loopback AF_INET listeners, real clients, real supervisor and benign workers. The test NEVER calls admit()/collect() to advance the
    intake (it only reads counters); admission happens in the broker's accept path and collection from the broker's own reap/report
    progress. FIXTURE evidence for the outer task budget only: not production wiring, not per-UID NPROC, not idle sessions, not
    8 identities x 4 sessions within 224 tasks, not an installed/listening frontend."""

    def setUp(self):
        super().setUp()
        self.modes, self.entries, self.admits, self.reserves = {}, [], [], {}

    def counted(self, adm):
        """Count every admit() call made by the broker (the real method still runs)."""
        orig = adm.admit

        def counting(broker, conn, spawn):
            self.admits.append(broker)
            return orig(broker, conn, spawn)
        p = mock.patch.object(adm, "admit", counting)
        p.start()
        self.addCleanup(p.stop)

    def starter_for(self, name, adm):
        ok = {m: self.B.make_supervisor_spawn(_lib_worker(m)) for m in ("ok", "nochild")}
        ok["fail3"] = self.B.make_supervisor_spawn(_worker_3_with_held_descendant, None)   # exits 3 with one held adopted descendant

        def spawn(res, conn, report):
            self.entries.append((name, adm.used(), self.tables[name].held()))     # BOTH reservations exist before the starter runs
            mode = self.modes.get(name, "ok")
            if mode == "ambig":
                return None                                                       # a start that cannot be proven: stays held
            return ok[mode](res, conn, report)
        return spawn

    def mkb(self, name, cap, adm, inet=False, timeout=None):
        if not hasattr(self, "tables"):
            self.tables, self.addr, self.stream_of = {}, {}, {}
        table = self.tables[name] = self.B.ConnectionReservations(cap)
        relay = self.lsock(name + "-relay")
        orig = table.reserve

        def rec(starter, _o=orig, _n=name):
            self.reserves.setdefault(_n, []).append(1)
            return _o(starter)
        table.reserve = rec
        col = self.B.SupervisorCollector(table)
        if inet:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socks.append(s)
            s.bind(("127.0.0.1", 0))
            s.listen(8)
            self.addr[name] = s.getsockname()
            b = self.B.Broker("unused", None, None, listener=relay, collector=col)
            self.brokers.append(b)
            if timeout is not None:
                s.settimeout(timeout)
            b._candidate_stream_attach_inet(s, self.starter_for(name, adm), adm)
        else:
            s = self.lsock(name + "-stream")
            self.addr[name] = os.path.join(self.dir, name + "-stream")
            if timeout is not None:
                s.settimeout(timeout)
            b = self.B.Broker("unused", None, None, listener=relay, collector=col, stream_listener=s,
                              stream_starter=self.starter_for(name, adm), stream_admission=adm)
            self.brokers.append(b)
        self.stream_of[name] = s
        self.b = b
        return b

    def cli(self, name):
        a = self.addr[name]
        c = socket.socket(socket.AF_INET if isinstance(a, tuple) else socket.AF_UNIX, socket.SOCK_STREAM)
        self.peers.append(c)
        c.settimeout(STEP)
        c.connect(a)
        return c

    def pumpb(self, brokers, cond, timeout=2 * STEP):
        end = time.monotonic() + timeout
        while not cond():
            if time.monotonic() >= end:
                return False
            for b in brokers:
                b.poll(0.01)
        return True

    @staticmethod
    def ppid(pid):
        try:
            return int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            return None

    def spy_fork(self):
        forks = []

        def f():
            forks.append(1)
            return _REAL_FORK()
        p = mock.patch.object(os, "fork", f)
        p.start()
        self.addCleanup(p.stop)
        return forks

    # -- construction / registration ----------------------------------------------------------------------------------------------
    def test_default_callers_unchanged_and_bad_admission_is_refused_before_registration(self):
        B = self.B
        t = B.ConnectionReservations(1)
        relay, stream = self.lsock("relay"), self.lsock("stream")
        stream.settimeout(3.0)
        col = B.SupervisorCollector(t)
        st = lambda *a: None
        for bad in (object(), 1, "x", B.SharedAdmission):               # not an instance of the shared budget
            with self.subTest(bad=repr(bad)[:20]):
                with self.assertRaises(TypeError):
                    B.Broker("unused", None, None, listener=relay, collector=col, stream_listener=stream, stream_starter=st,
                             stream_admission=bad)
                self.assertEqual((relay.fileno() != -1, stream.fileno() != -1, stream.gettimeout()), (True, True, 3.0))
        with self.assertRaises(TypeError):                              # a budget without a listener/starter never registers anything
            B.Broker("unused", None, None, listener=relay, collector=col, stream_admission=B.SharedAdmission(1))
        self.assertEqual(stream.gettimeout(), 3.0)
        b = B.Broker("unused", None, None, listener=relay, collector=col, stream_listener=stream, stream_starter=st)
        self.brokers.append(b)
        self.assertIsNone(b._stream_adm)                                # default: direct handoff, no budget

    def test_detach_keeps_budget_and_a_different_or_missing_budget_cannot_replace_it(self):
        B = self.B
        adm, other = B.SharedAdmission(1), B.SharedAdmission(1)
        b = self.mkb("A", 1, adm)
        stream = self.stream_of["A"]
        st = lambda *a: None
        b._stream_detach()
        self.assertEqual((b._stream, b._stream_adm is adm, stream.fileno() != -1), (None, True, True))
        for bad in (None, other):
            with self.assertRaises(ValueError):
                b._stream_attach(stream, st, bad)
            self.assertIsNone(b._stream)                                # nothing registered, nothing opened by the library
        b._stream_attach(stream, st, adm)                               # the same budget may be re-attached
        self.assertIs(b._stream, stream)
        with self.assertRaises(ValueError):
            b._stream_attach(stream, st, adm)                           # replacement of a live intake stays refused

    def test_registration_failure_with_a_budget_leaves_nothing_behind(self):
        import selectors
        B = self.B
        adm = B.SharedAdmission(1)
        t = B.ConnectionReservations(1)
        relay, stream = self.lsock("relay"), self.lsock("stream")
        stream.settimeout(3.0)
        orig, n = selectors.DefaultSelector.register, [0]

        def second_fails(self_, fileobj, *a, **k):
            n[0] += 1
            if n[0] == 2:
                raise OSError(errno.ENOMEM, "register")
            return orig(self_, fileobj, *a, **k)
        with mock.patch.object(selectors.DefaultSelector, "register", second_fails):
            with self.assertRaises(OSError):
                B.Broker("unused", None, None, listener=relay, collector=B.SupervisorCollector(t), stream_listener=stream,
                         stream_starter=lambda *a: self.fail("started"), stream_admission=adm)
        self.assertEqual((stream.fileno() != -1, relay.fileno() != -1, stream.gettimeout(), adm.used()), (True, True, 3.0, 0))
        # the post-construction attach path: same failure leaves the broker without an intake AND without a budget
        b = B.Broker("unused", None, None, listener=relay, collector=B.SupervisorCollector(t))
        self.brokers.append(b)
        with mock.patch.object(selectors.DefaultSelector, "register", side_effect=OSError(errno.ENOMEM, "register")):
            with self.assertRaises(OSError):
                b._stream_attach(stream, lambda *a: None, adm)
        self.assertEqual((b._stream, b._stream_adm, stream.gettimeout(), adm.used()), (None, None, 3.0, 0))

    # -- shared capacity across brokers, real poll, real sockets --------------------------------------------------------------------
    def check_ambiguity_then_definite_no_start(self, inet):
        B = self.B
        adm = B.SharedAdmission(1)
        self.counted(adm)
        A = self.mkb("A", 1, adm, inet)
        Bk = self.mkb("B", 1, adm, inet)
        self.assertIsNot(A, Bk)
        forks = self.spy_fork()
        # 1. repeated DEFINITE no-start on B (report channel cannot be created): the starter is never entered, the outer slot comes back
        for i in range(3):
            c = self.cli("B")
            ln = Lines(c.fileno())
            with mock.patch.object(B, "ReportChannel", side_effect=OSError(errno.EMFILE, "too many open files")):
                self.assertTrue(self.pumpb([A, Bk], lambda: ln.get(0.05) == "eof"), "definite no-start was not refused")
            self.assertEqual((adm.used(), self.tables["B"].held(), self.entries, forks), (0, 0, [], []))
        self.assertEqual(len(self.admits), 3)                           # exactly one admit per accepted socket
        # 2. ONE ambiguous start on A: both reservations exist before the starter, and it is held for good
        self.modes["A"] = "ambig"
        cA = self.cli("A")
        self.assertTrue(self.pumpb([A, Bk], lambda: len(self.entries) == 1), "A never reached the starter")
        self.assertEqual(self.entries, [("A", 1, 1)])
        self.assertEqual((adm.used(), adm.snapshot()["held"], self.tables["A"].held()), (1, 1, 1))
        self.assertEqual(len(self.admits), 4)
        # 3. B now closes without starter, fork or inner allocation, and the held slot is NOT released by time or polling
        before = len(self.reserves.get("B", []))
        cB = self.cli("B")
        ln = Lines(cB.fileno())
        self.assertTrue(self.pumpb([A, Bk], lambda: ln.get(0.05) == "eof"), "B was not refused at the shared capacity")
        for _ in range(5):
            A.poll(0.01)
            Bk.poll(0.01)
        self.assertEqual(len(self.admits), 5)
        self.assertEqual(self.entries, [("A", 1, 1)])                   # no second starter entry
        self.assertEqual((forks, len(self.reserves.get("B", [])) - before), ([], 0))   # no fork, no inner allocation on B
        self.assertEqual((adm.used(), adm.snapshot()["held"], self.tables["A"].held(), self.tables["B"].held()), (1, 1, 1, 0))
        self.assertEqual((Bk.collector.pending(), Bk._rmap(), A._rmap()), (0, {}, {}))

    def test_two_unix_brokers_repeat_no_start_hold_ambiguity_then_refuse_without_effects(self):
        self.check_ambiguity_then_definite_no_start(inet=False)

    def test_two_inet_candidate_brokers_repeat_no_start_hold_ambiguity_then_refuse_without_effects(self):
        self.check_ambiguity_then_definite_no_start(inet=True)

    def check_overlap_and_reuse(self, inet):
        B = self.B
        adm = B.SharedAdmission(1)
        self.counted(adm)
        A = self.mkb("A", 1, adm, inet)
        Bk = self.mkb("B", 1, adm, inet)
        self.modes["B"] = "nochild"
        both = [A, Bk]
        cA = self.cli("A")
        lnA = Lines(cA.fileno())
        self.assertTrue(self.pumpb(both, lambda: len(self.entries) == 1), "A never reached the starter")
        self.assertEqual(self.entries, [("A", 1, 1)])
        m1, m2 = lnA.get(STEP), lnA.get(STEP)                            # explicit peer synchronisation: the worker is live and has a descendant
        self.assertIsInstance(m1, dict, m1)
        self.assertIsInstance(m2, dict, m2)
        sup, g = A.collector.pids()[0], m2["gpid"]
        self.assertTrue(self.pumpb(both, lambda: self.ppid(g) == sup), "descendant was not adopted by the supervisor")
        self.assertEqual(adm.snapshot()["active"], 1)
        # overlap on the OTHER broker is refused while the tree is held (no starter, no inner allocation)
        cB = self.cli("B")
        lnB = Lines(cB.fileno())
        self.assertTrue(self.pumpb(both, lambda: lnB.get(0.05) == "eof"), "overlap was not refused")
        self.assertEqual((self.entries, self.reserves.get("B"), self.tables["B"].held()), ([("A", 1, 1)], None, 0))
        # no premature credit: held for as long as the descendant lives, however much both brokers poll
        self.pumpb(both, lambda: False, 0.5)
        self.assertEqual((adm.used(), self.tables["A"].held(), A.collector.pending()), (1, 1, 1))
        self.assertEqual(self.ppid(g), sup)
        # release: the broker's own reap + report processing returns the slot, once
        cA.sendall(b"release\n")
        self.assertTrue(self.pumpb(both, lambda: adm.used() == 0), "complete collection was never observed by the broker")
        self.assertEqual((self.tables["A"].held(), A.collector.pending(), A._rmap(), self.ppid(g)), (0, 0, {}, None))
        # eventual clean reuse on the other broker
        cB2 = self.cli("B")
        lnB2 = Lines(cB2.fileno())
        self.assertTrue(self.pumpb(both, lambda: len(self.entries) == 2), "reuse on the other broker failed")
        self.assertEqual(self.entries[1], ("B", 1, 1))
        self.assertIsInstance(lnB2.get(STEP), dict)
        self.assertTrue(self.pumpb(both, lambda: adm.used() == 0 and Bk.collector.pending() == 0), "reused task was not collected")
        for _ in range(5):
            A.poll(0.01)
            Bk.poll(0.01)
            self.assertEqual((adm.used(), self.tables["A"].held(), self.tables["B"].held()), (0, 0, 0))   # never twice, never negative
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 1, "pending": 0, "active": 0, "cleanup": 0, "held": 0})
        self.assertEqual(len(self.admits), 3)                            # one admit per accepted socket

    def test_unix_overlap_refusal_and_clean_reuse_on_the_other_broker(self):
        self.check_overlap_and_reuse(inet=False)

    def test_inet_candidate_overlap_refusal_and_clean_reuse_on_the_other_broker(self):
        self.check_overlap_and_reuse(inet=True)

    def test_relay_progress_and_one_accept_per_poll_are_preserved_with_a_budget(self):
        adm = self.B.SharedAdmission(1)
        self.counted(adm)
        A = self.mkb("A", 1, adm)
        self.modes["A"] = "ambig"
        cs = [self.cli("A") for _ in range(3)]
        lns = [Lines(c.fileno()) for c in cs]
        A.poll(0.2)
        self.assertEqual(len(self.admits), 1)                            # one accept (one admit) per poll
        A.poll(0.2)
        self.assertEqual(len(self.admits), 2)
        rc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.peers.append(rc)
        rc.connect(os.path.join(self.dir, "A-relay"))
        rc.sendall(b"x")
        rc.shutdown(socket.SHUT_WR)
        self.assertTrue(self.pumpb([A], lambda: len(A.pending) == 1), "relay connection was not accepted next to a held budget")
        self.assertTrue(self.pumpb([A], lambda: len(A.pending) == 0), "relay request was not resolved")
        self.assertEqual((adm.used(), self.entries), (1, [("A", 1, 1)]))

    # -- detach / stop / shutdown ---------------------------------------------------------------------------------------------------
    def test_detach_while_work_remains_keeps_the_budget_and_collection_continues(self):
        adm = self.B.SharedAdmission(1)
        A = self.mkb("A", 1, adm, timeout=3.0)
        stream = self.stream_of["A"]
        c = self.cli("A")
        ln = Lines(c.fileno())
        self.assertTrue(self.pumpb([A], lambda: len(self.entries) == 1))
        m1, m2 = ln.get(STEP), ln.get(STEP)
        g = m2["gpid"]
        sup = A.collector.pids()[0]
        self.assertTrue(self.pumpb([A], lambda: self.ppid(g) == sup))
        A.stop()
        A.poll(0.05)                                                     # observed before any blocking select: the intake is unregistered
        self.assertEqual((A._stream, A._stream_adm is adm, stream.fileno() != -1, stream.gettimeout()), (None, True, True, 3.0))
        late = self.cli("A")                                             # nobody accepts any more; the caller still owns the listener
        self.pumpb([A], lambda: False, 0.3)
        self.assertEqual((Lines(late.fileno()).get(0.05), adm.used(), len(self.entries)), ("timeout", 1, 1))
        c.sendall(b"release\n")
        self.assertTrue(self.pumpb([A], lambda: adm.used() == 0), "collection stopped when the intake was detached")
        self.assertEqual((self.tables["A"].held(), A.collector.pending()), (0, 0))

    def test_shutdown_collects_a_released_task_within_its_bound_and_keeps_ambiguity_held(self):
        adm = self.B.SharedAdmission(2)
        A = self.mkb("A", 1, adm)
        Bk = self.mkb("B", 1, adm)
        stream = self.stream_of["A"]
        c = self.cli("A")
        ln = Lines(c.fileno())
        self.assertTrue(self.pumpb([A, Bk], lambda: len(self.entries) == 1))
        self.assertIsInstance(ln.get(STEP), dict)
        m2 = ln.get(STEP)
        self.assertTrue(self.pumpb([A, Bk], lambda: self.ppid(m2["gpid"]) == A.collector.pids()[0]))
        self.modes["B"] = "ambig"
        self.cli("B")
        self.assertTrue(self.pumpb([A, Bk], lambda: len(self.entries) == 2))
        self.assertEqual(adm.used(), 2)
        c.sendall(b"release\n")
        t0 = time.monotonic()
        A.shutdown(deadline=STEP)                                        # bounded: collects the supervisor, judges the report, credits once
        self.assertLess(time.monotonic() - t0, STEP + 5)
        self.assertEqual((adm.used(), A.collector.pending(), A._rmap(), self.tables["A"].held()), (1, 0, {}, 0))
        self.assertEqual((A._stream, A._stream_adm is adm, stream.fileno() != -1), (None, True, True))
        t0 = time.monotonic()
        Bk.shutdown(deadline=1.0)                                        # a held-only slot is not work: no spin, no release, no timeout
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual((adm.used(), adm.snapshot()["held"], self.tables["B"].held()), (1, 1, 1))

    def test_a_failing_budget_never_falls_back_to_an_unbudgeted_start(self):
        adm = self.B.SharedAdmission(1)
        A = self.mkb("A", 1, adm)
        direct = []
        orig = A.handoff_connection
        p = mock.patch.object(A, "handoff_connection", lambda *a, **k: direct.append(a) or orig(*a, **k))
        p.start()
        self.addCleanup(p.stop)
        c = self.cli("A")
        with mock.patch.object(adm, "admit", side_effect=RuntimeError("budget failed")) as m:
            with self.assertRaises(RuntimeError) as cm:             # `cm` retains the traceback (and its frames) for the checks below
                self.pumpb([A], lambda: False, STEP)
        self.assertEqual(str(cm.exception), "budget failed")        # the ORIGINAL exception propagates
        conn = m.call_args[0][1]                                     # the accepted socket the broker handed to the failing budget
        self.assertEqual(conn.fileno(), -1)                          # closed deterministically, not by garbage collection
        self.assertEqual(Lines(c.fileno()).get(STEP), "eof")         # the peer sees EOF within the bound
        self.assertEqual(m.call_count, 1)                            # no retry
        self.assertEqual((direct, self.entries, self.tables["A"].held(), adm.used()), ([], [], 0, 0))
        self.assertNotEqual(self.stream_of["A"].fileno(), -1)        # the caller-owned listener stays open

    def test_admit_closes_the_accepted_socket_when_task_creation_or_registration_fails(self):
        B = self.B
        adm = B.SharedAdmission(1)
        A = self.mkb("A", 1, adm)
        forks = self.spy_fork()

        def pair():
            a, b = socket.socketpair()
            b.settimeout(STEP)
            self.peers.extend([a, b])
            return a, b

        class Boom(dict):
            def __setitem__(self, k, v):
                raise MemoryError("sentinel")
        # exception injection only (no resource pressure): task construction, then task registration
        for label, patch in (("construct", mock.patch.object(B, "_AdmTask", side_effect=MemoryError("sentinel"))),
                             ("register", mock.patch.object(adm, "_tasks", Boom()))):
            with self.subTest(label):
                a, b = pair()
                with patch:
                    with self.assertRaises(MemoryError) as cm:       # traceback retained: no reliance on garbage collection
                        adm.admit(A, a, self.starter_for("A", adm))
                self.assertEqual(str(cm.exception), "sentinel")
                self.assertEqual(a.fileno(), -1)
                self.assertEqual(b.recv(1), b"")                     # bounded EOF at the peer
                self.assertEqual((adm.used(), self.tables["A"].held(), self.entries, forks, self.reserves.get("A")), (0, 0, [], [], None))
                self.assertEqual((A.collector.pending(), A._rmap()), (0, {}))
        self.assertNotEqual(self.stream_of["A"].fileno(), -1)
        # an interrupted starter is still an uncertain start: the slot stays held and the socket is closed
        a, b = pair()

        def interrupted(res, conn, report):
            raise KeyboardInterrupt()
        try:
            adm.admit(A, a, interrupted)
        except KeyboardInterrupt:
            pass
        self.assertEqual(a.fileno(), -1)
        self.assertEqual((adm.used(), adm.snapshot()["held"]), (1, 1))
        for _ in range(5):
            A.poll(0.01)
            self.assertEqual((adm.used(), adm.snapshot()["held"]), (1, 1))     # never released by polling

    def check_failed_cleanup_is_independent_of_the_inner_table(self, inet):
        B = self.B
        adm = B.SharedAdmission(1)
        A = self.mkb("A", 1, adm, inet)
        Bk = self.mkb("B", 1, adm, inet)
        both = [A, Bk]
        self.modes["A"] = "fail3"
        cA = self.cli("A")
        lnA = Lines(cA.fileno())
        self.assertTrue(self.pumpb(both, lambda: len(self.entries) == 1), "A never reached the starter")
        self.assertEqual(self.entries, [("A", 1, 1)])
        m = lnA.get(STEP)                                            # explicit peer synchronisation: the descendant is live
        self.assertIsInstance(m, dict, m)
        g = m["gpid"]
        self.assertTrue(self.pumpb(both, lambda: self.ppid(g) == A.collector.pids()[0]), "descendant was not adopted by the supervisor")
        task = next(iter(adm._tasks))
        res = task.res
        # overlap on B is refused before its starter and without an inner allocation
        cB = self.cli("B")
        lnB = Lines(cB.fileno())
        self.assertTrue(self.pumpb(both, lambda: lnB.get(0.05) == "eof"), "overlap was not refused")
        self.assertEqual((self.entries, self.reserves.get("B"), self.tables["B"].held(), adm.used()), ([("A", 1, 1)], None, 0, 1))
        # exact complete collection after the descendant is released
        cA.sendall(b"release\n")
        self.assertTrue(self.pumpb(both, lambda: adm.used() == 0), "complete collection was never observed")
        self.assertEqual((A.collector.pending(), A._rmap(), self.ppid(g)), (0, {}, None))
        # A stays poisoned, live and held: no inner success, no revival
        t = self.tables["A"]
        self.assertTrue(t.is_live(res))
        self.assertIsNotNone(res.poisoned)
        self.assertEqual(t.held(), 1)
        # new starts on A are refused (inner full) with nothing entered
        cA2 = self.cli("A")
        lnA2 = Lines(cA2.fileno())
        self.assertTrue(self.pumpb(both, lambda: lnA2.get(0.05) == "eof"), "poisoned broker accepted a new start")
        self.assertEqual((self.entries, adm.used(), t.held(), t.is_live(res)), ([("A", 1, 1)], 0, 1, True))
        # only the shared task capacity became free: B starts one clean benign worker
        self.modes["B"] = "nochild"
        cB2 = self.cli("B")
        self.assertTrue(self.pumpb(both, lambda: len(self.entries) == 2), "B could not use the freed shared capacity")
        self.assertEqual(self.entries[1], ("B", 1, 1))
        self.assertTrue(self.pumpb(both, lambda: adm.used() == 0 and Bk.collector.pending() == 0), "B's task was not collected")
        for _ in range(5):
            A.poll(0.01)
            Bk.poll(0.01)
            self.assertEqual((adm.used(), t.held(), self.tables["B"].held()), (0, 1, 0))   # no duplicate release, A never credited
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 1, "pending": 0, "active": 0, "cleanup": 0, "held": 0})
        self.assertEqual((A.collector.pending(), Bk.collector.pending(), A._rmap(), Bk._rmap()), (0, 0, {}, {}))
        self.assertTrue(t.is_live(res))

    def test_unix_failed_worker_collection_frees_only_shared_capacity_while_inner_stays_poisoned(self):
        self.check_failed_cleanup_is_independent_of_the_inner_table(inet=False)

    def test_inet_candidate_failed_worker_collection_frees_only_shared_capacity_while_inner_stays_poisoned(self):
        self.check_failed_cleanup_is_independent_of_the_inner_table(inet=True)

    # -- one stable caller-owned endpoint handed from a poisoned broker to a clean one (same listener, same budget) ----------------------
    def mk_second(self, name, cap, adm):
        """A second broker with its OWN relay, inner table and collector and NO stream intake (it is attached later)."""
        table = self.tables[name] = self.B.ConnectionReservations(cap)
        b = self.B.Broker("unused", None, None, listener=self.lsock(name + "-relay"), collector=self.B.SupervisorCollector(table))
        self.brokers.append(b)
        return b

    @staticmethod
    def read_proc_stat(pid):
        with open(f"/proc/{pid}/stat") as f:
            return f.read()

    @staticmethod
    def parse_stat(text):
        """(ppid, starttime) or None for anything malformed. Never guesses."""
        try:
            f = text.rsplit(")", 1)[1].split()
            ppid, start = int(f[1]), int(f[19])
        except (IndexError, ValueError, AttributeError):
            return None
        return (ppid, start) if ppid >= 0 and start >= 0 else None

    def lookup(self, pid, reader=None):
        """Tri-state lookup: ("live", ppid, start) | ("gone",) | ("unknown",). ONLY a definite ENOENT is "gone"; PermissionError, any other
        OSError, an unusable pid or malformed data is "unknown" and never counts as disappearance."""
        if type(pid) is not int or pid <= 0:
            return ("unknown",)
        try:
            text = (reader or self.read_proc_stat)(pid)
        except FileNotFoundError:
            return ("gone",)
        except (OSError, ValueError, TypeError):
            return ("unknown",)
        ps = self.parse_stat(text)
        return ("unknown",) if ps is None else ("live",) + ps

    class Evidence:
        """What was OBSERVED about A's actual failed task: the exact objects (identity) and the descendant seen adopted by the handle."""
        __slots__ = ("adm", "src", "task", "collector", "table", "res", "handle", "sup_pid", "pid", "start")

        def copy(self, **kw):
            c = type(self).__new__(type(self))
            for k in self.__slots__:
                setattr(c, k, kw.get(k, getattr(self, k)))
            return c

    # Independently retained, immutable capture record (fixture-local; NOT derived from any Evidence a caller later passes in).
    Rec = collections.namedtuple("Rec", "adm src task collector table res handle sup_pid pid start stream")

    def capture(self, adm, src, pid):
        """Bind the ACTUAL active task to its source broker/collector/table/reservation/handle/budget/listener while the descendant is
        observed adopted by that handle's pid, and retain ONE immutable record. None (no evidence) if anything is missing or inconsistent,
        or if a record was already retained (a second capture can never replace the first)."""
        if getattr(self, "_rec", None) is not None:
            return None
        tasks = list(adm._tasks)
        if len(tasks) != 1:
            return None
        task, table = tasks[0], self.tables["A"]
        if not (task.broker is src and task.collector is src.collector and task.table is table and task.res is not None
                and isinstance(task.sup, self.B.SupervisorHandle) and table.is_live(task.res)):
            return None
        if src.collector.pids() != [task.sup.pid] or adm.used() != 1 or src._stream is None:
            return None
        if type(pid) is not int or pid <= 0 or type(task.sup.pid) is not int or task.sup.pid <= 0:
            return None
        lk = self.lookup(pid)
        if lk[0] != "live" or lk[1] != task.sup.pid:                     # adoption by exactly this handle's pid
            return None
        self._rec = self.Rec(adm, src, task, src.collector, table, task.res, task.sup, task.sup.pid, pid, lk[2], src._stream)
        self._moved = False
        ev = self.Evidence()
        ev.adm, ev.src, ev.task, ev.collector, ev.table = adm, src, task, src.collector, table
        ev.res, ev.handle, ev.sup_pid, ev.pid, ev.start = task.res, task.sup, task.sup.pid, pid, lk[2]
        return ev

    @staticmethod
    def _posint(v, allow_zero=False):
        return type(v) is int and (v >= 0 if allow_zero else v > 0)

    def handover_ready(self, adm, src, ev, reader=None):
        """Positive evidence only. Every field of `ev` must equal the independently retained capture record (identity for objects, strict
        ints for pid/start) BEFORE any lookup. No record, no evidence, a wrong binding, held/pending state or an ambiguous lookup is NOT ready."""
        rec = getattr(self, "_rec", None)
        if rec is None or getattr(self, "_moved", True) or not isinstance(ev, self.Evidence):
            return False
        if not (self._posint(ev.pid) and self._posint(ev.sup_pid) and self._posint(ev.start, True)):
            return False
        if not (ev.adm is rec.adm and adm is rec.adm and ev.src is rec.src and src is rec.src and ev.task is rec.task
                and ev.collector is rec.collector and ev.table is rec.table and ev.res is rec.res and ev.handle is rec.handle
                and ev.sup_pid == rec.sup_pid and ev.pid == rec.pid and ev.start == rec.start):
            return False
        t = rec.task
        if not isinstance(t, self.B._AdmTask) or not isinstance(rec.handle, self.B.SupervisorHandle) or rec.handle.pid != rec.sup_pid:
            return False
        if not (t.broker is src and t.collector is rec.collector and rec.collector is src.collector and t.table is rec.table
                and t.res is rec.res and t.sup is rec.handle and src._stream is rec.stream):
            return False
        if t in adm._tasks or len(adm._tasks) != 0:                      # the actual task was released
            return False
        if adm.snapshot() != {"used": 0, "capacity": 1, "pending": 0, "active": 0, "cleanup": 0, "held": 0}:
            return False
        if src.collector.pending() != 0 or src.collector.pids() != [] or src._rmap() != {}:
            return False
        tb, res = rec.table, rec.res
        if not (tb.held() == 1 and tb.is_live(res) and res.poisoned is not None and tb.failed_worker_cleanup_observed(res)):
            return False                                                 # that exact live poisoned reservation, not poison alone
        return self.lookup(rec.pid, reader) == ("gone",)                 # only the retained descendant pid is ever queried

    def handover(self, adm, src, dst, stream, starter, ev, reader=None):
        if not self.handover_ready(adm, src, ev, reader) or stream is not self._rec.stream or dst is src:
            return False
        self._moved = True                                               # permitted once, of the original attached listener only
        src._stream_detach()
        dst._stream_attach(stream, starter, adm)
        return True

    def assert_not_moved(self, A, Bk, stream, fd, sockname):
        self.assertEqual((A._stream is stream, Bk._stream, stream.fileno(), stream.getsockname()), (True, None, fd, sockname))

    def test_unix_one_stable_endpoint_moves_from_the_poisoned_broker_to_a_clean_one_only_after_exact_cleanup(self):
        B = self.B
        adm = B.SharedAdmission(1)
        self.counted(adm)
        A = self.mkb("A", 1, adm, timeout=3.0)
        Bk = self.mk_second("B", 1, adm)
        both = [A, Bk]
        stream, addr = self.stream_of["A"], self.addr["A"]
        fd, sockname = stream.fileno(), stream.getsockname()
        self.modes["A"], self.modes["B"] = "fail3", "nochild"
        # 1. first independent client: worker exits 3 with a held adopted descendant
        c1 = self.cli("A")
        ln1 = Lines(c1.fileno())
        self.assertTrue(self.pumpb(both, lambda: len(self.entries) == 1), "A never reached the starter")
        self.assertEqual(self.entries, [("A", 1, 1)])
        m = ln1.get(STEP)
        self.assertIsInstance(m, dict, m)
        g = m["gpid"]
        sup = A.collector.pids()[0]
        self.assertTrue(self.pumpb(both, lambda: self.ppid(g) == sup), "descendant was not adopted by the supervisor")
        task = next(iter(adm._tasks))
        res = task.res
        ev = self.capture(adm, A, g)
        self.assertIsNotNone(ev, "evidence could not be bound to A's actual task")
        self.assertEqual((ev.task is task, ev.res is res, ev.handle is task.sup, ev.handle.pid == sup, ev.pid), (True, True, True, True, g))
        # 2. while pending and held: no second worker, overlap refused, handover prohibited and nothing attached to B
        c2 = self.cli("A")
        ln2 = Lines(c2.fileno())
        self.assertTrue(self.pumpb(both, lambda: ln2.get(0.05) == "eof"), "overlapping client was not refused")
        self.pumpb(both, lambda: False, 0.3)
        self.assertEqual((self.entries, adm.used(), A.collector.pending() >= 1, self.ppid(g)), ([("A", 1, 1)], 1, True, sup))
        self.assertFalse(self.handover_ready(adm, A, ev))
        self.assertFalse(self.handover(adm, A, Bk, stream, self.starter_for("B", adm), ev))
        self.assert_not_moved(A, Bk, stream, fd, sockname)
        # 3. exact cleanup: release the descendant; the broker's own reap/report progress returns ONLY the outer budget
        c1.sendall(b"release\n")
        self.assertTrue(self.pumpb(both, lambda: self.handover_ready(adm, A, ev)), "exact cleanup was never observed")
        t = self.tables["A"]
        self.assertEqual((t.held(), t.is_live(res), res.poisoned is not None), (1, True, True))   # original reservation still held
        # 3a. changed positive pid / starttime with a synthetic ENOENT reader for ANY pid: still not ready, no listener movement,
        #     and no pid is queried at all (strict match happens before lookup)
        queried = []
        def gone_any(pid): queried.append(pid); raise FileNotFoundError(2, "no such process")
        for label, e in (("pid", ev.copy(pid=g + 1)), ("start", ev.copy(start=ev.start + 1))):
            with self.subTest(changed=label):
                self.assertFalse(self.handover_ready(adm, A, e, gone_any))
                self.assertFalse(self.handover(adm, A, Bk, stream, self.starter_for("B", adm), e, gone_any))
                self.assert_not_moved(A, Bk, stream, fd, sockname)
        self.assertEqual(queried, [])
        self.assertTrue(self.handover_ready(adm, A, ev, gone_any))       # unchanged evidence is ready under the same reader
        self.assertEqual(queried, [g])                                   # only the retained descendant was queried
        # 3b. otherwise-ready evidence with an ambiguous lookup, or a wrong binding, still prohibits the transfer (nothing detached/attached)
        def eperm(pid): raise PermissionError(13, "denied")
        def eio(pid): raise OSError(5, "io")
        def enotdir(pid): raise NotADirectoryError(20, "not a dir")      # not a definite ENOENT
        for label, reader in (("permission", eperm), ("oserror", eio), ("notdir", enotdir),
                              ("empty", lambda pid: ""), ("garbage", lambda pid: "1 (x) S"), ("nonint", lambda pid: "1 (x) S a b " + "0 " * 30),
                              ("short", lambda pid: "1 (x) S 1 1")):
            with self.subTest(lookup=label):
                self.assertFalse(self.handover_ready(adm, A, ev, reader))
                self.assertFalse(self.handover(adm, A, Bk, stream, self.starter_for("B", adm), ev, reader))
                self.assert_not_moved(A, Bk, stream, fd, sockname)
        other = B.SharedAdmission(1)
        for label, e in (("no-evidence", None), ("handle-by-number", ev.copy(handle=sup)), ("fresh-handle", ev.copy(handle=B.SupervisorHandle(sup))),
                         ("wrong-res", ev.copy(res=object())), ("wrong-table", ev.copy(table=self.tables["B"])),
                         ("wrong-collector", ev.copy(collector=Bk.collector)), ("wrong-src", ev.copy(src=Bk)),
                         ("wrong-budget", ev.copy(adm=other)), ("wrong-task", ev.copy(task=object())),
                         ("no-pid", ev.copy(pid=None)), ("bad-pid", ev.copy(pid=-1)), ("bool-sup", ev.copy(sup_pid=True)),
                         ("other-pid", ev.copy(pid=g + 1)), ("other-start", ev.copy(start=ev.start + 1)),
                         ("bool-pid", ev.copy(pid=True)), ("float-start", ev.copy(start=float(ev.start))),
                         ("other-sup-pid", ev.copy(sup_pid=sup + 1))):
            with self.subTest(binding=label):
                self.assertFalse(self.handover_ready(adm, A, e))
                self.assertFalse(self.handover(adm, A, Bk, stream, self.starter_for("B", adm), e))
                self.assert_not_moved(A, Bk, stream, fd, sockname)
        # 4. move the SAME listener: detach A, then attach it to B with the same budget; no rebind, no listener restart
        self.assertTrue(self.handover(adm, A, Bk, stream, self.starter_for("B", adm), ev))
        self.assertEqual((A._stream, Bk._stream is stream, stream.fileno(), stream.getsockname(), os.path.exists(addr)), (None, True, fd, sockname, True))
        self.assertFalse(self.handover(adm, Bk, A, stream, self.starter_for("A", adm), ev))   # once only: no second move
        self.assertEqual((A._stream, Bk._stream is stream), (None, True))
        self.assertEqual(stream.gettimeout(), 0.0)                      # B's intake owns the non-blocking mode now
        # 5. the next independent client reaches B through the same endpoint; A can never accept it
        c3 = self.cli("A")
        ln3 = Lines(c3.fileno())
        self.assertTrue(self.pumpb(both, lambda: len(self.entries) == 2), "the same endpoint did not reach B")
        self.assertEqual(self.entries[1], ("B", 1, 1))
        self.assertEqual(len(self.reserves.get("A", [])), 1)             # A never started or reserved again
        self.assertIsInstance(ln3.get(STEP), dict)                       # clean benign worker answered
        self.assertTrue(self.pumpb(both, lambda: adm.used() == 0 and Bk.collector.pending() == 0), "B's task was not collected")
        for _ in range(5):
            A.poll(0.01)
            Bk.poll(0.01)
            self.assertEqual((adm.used(), t.held(), self.tables["B"].held(), t.is_live(res)), (0, 1, 0, True))   # no duplicate release
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 1, "pending": 0, "active": 0, "cleanup": 0, "held": 0})
        self.assertEqual((A.collector.pending(), Bk.collector.pending(), A._rmap(), Bk._rmap()), (0, 0, {}, {}))
        self.assertEqual((len(self.entries), len(self.admits)), (2, 3))  # at most two starts; one admit per accepted socket
        # 6. stop: the caller keeps the listener, its timeout is restored, nothing is accepted any more
        Bk.stop()
        Bk.poll(0.05)
        self.assertEqual((Bk._stream, stream.fileno(), stream.gettimeout(), stream.getsockname()), (None, fd, 3.0, sockname))
        late = self.cli("A")
        self.pumpb(both, lambda: False, 0.3)
        self.assertEqual((Lines(late.fileno()).get(0.05), len(self.entries), adm.used(), t.held()), ("timeout", 2, 0, 1))

    def test_unix_ambiguous_evidence_prohibits_the_endpoint_handover(self):
        adm = self.B.SharedAdmission(1)
        A = self.mkb("A", 1, adm, timeout=3.0)
        Bk = self.mk_second("B", 1, adm)
        both = [A, Bk]
        stream = self.stream_of["A"]
        self.modes["A"] = "ambig"                                        # a start that cannot be proven: the slot stays held
        c1 = self.cli("A")
        self.assertTrue(self.pumpb(both, lambda: len(self.entries) == 1))
        for _ in range(5):
            A.poll(0.01)
            Bk.poll(0.01)
        self.assertEqual((adm.used(), adm.snapshot()["held"]), (1, 1))
        for ev in (None, os.getpid(), 0):                                # missing evidence, or numbers instead of bound evidence
            self.assertFalse(self.handover(adm, A, Bk, stream, self.starter_for("B", adm), ev))
        self.assertEqual((A._stream is stream, Bk._stream, stream.gettimeout()), (True, None, 0.0))
        c2 = self.cli("A")
        ln2 = Lines(c2.fileno())
        self.assertTrue(self.pumpb(both, lambda: ln2.get(0.05) == "eof"), "A did not keep refusing")
        self.assertEqual((self.entries, adm.used(), adm.snapshot()["held"]), ([("A", 1, 1)], 1, 1))

    def test_unix_no_prior_work_is_never_evidence_for_a_handover(self):
        """Zero starts, zero reservations, empty baseline: every lookup outcome (incl. a definite ENOENT) must still refuse the move."""
        B = self.B
        adm = B.SharedAdmission(1)
        A = self.mkb("A", 1, adm, timeout=3.0)
        Bk = self.mk_second("B", 1, adm)
        stream, fd, sockname = self.stream_of["A"], self.stream_of["A"].fileno(), self.stream_of["A"].getsockname()
        for _ in range(3):
            A.poll(0.01)
            Bk.poll(0.01)
        self.assertEqual((self.entries, self.reserves.get("A", []), adm.used(), A.collector.pids(), A._rmap()), ([], [], 0, [], {}))
        self.assertIsNone(self.capture(adm, A, 123456))                    # nothing to bind: no task, no handle, no reservation
        def gone(pid): raise FileNotFoundError(2, "no such process")
        def eperm(pid): raise PermissionError(13, "denied")
        forged = self.Evidence()
        forged.adm, forged.src, forged.task, forged.collector, forged.table = adm, A, object(), A.collector, self.tables["A"]
        forged.res, forged.handle, forged.sup_pid, forged.pid, forged.start = object(), B.SupervisorHandle(1), 1, None, 0
        for label, e in (("none", None), ("forged", forged), ("forged-pid", forged.copy(pid=99999999))):
            for reader in (None, gone, eperm, lambda p: "", lambda p: "garbage"):
                with self.subTest(evidence=label, reader=getattr(reader, "__name__", repr(reader))):
                    self.assertFalse(self.handover_ready(adm, A, e, reader))
                    self.assertFalse(self.handover(adm, A, Bk, stream, self.starter_for("B", adm), e, reader))
                    self.assert_not_moved(A, Bk, stream, fd, sockname)
        self.assertEqual((self.entries, adm.used(), self.tables["B"].held()), ([], 0, 0))


for _n in dir(StreamIntakeThroughPoll):
    if _n.startswith("test") and _n not in SharedAdmissionOnStreamIntake.__dict__:
        setattr(SharedAdmissionOnStreamIntake, _n, None)                # inherited scenarios are not re-run here


class SingleBrokerCollectorLifetimes(SharedAdmissionOnStreamIntake):
    """Bridge of the verified TWO-broker endpoint handover to the actual private inetd topology: ONE real Broker, ONE relay listener, ONE
    caller-owned loopback AF_INET candidate stream listener (existing inet=True fixture path, `_candidate_stream_attach_inet`) and ONE
    SharedAdmission(1) stay exactly as they are. Only the broker's collector (a distinct one-shot collector/table LIFETIME) is replaced,
    once, by the TEST between two completed poll passes, after the first lifetime's failed worker was observed fully cleaned up.
    TEST-ONLY design check for the private diagnostic: no production edit, no SSH, no installed compatibility claim, no activation.
    Benign workers only; every wait is bounded; the transition is a fixture function, never called by the library."""

    def setUp(self):
        super().setUp()
        self._in_poll = 0
        self.probes = []
        self._ev = None

    # -- fixture-only predicates (the same broker-quiescence facts the private diagnostic's _qz judges) ---------------------------------
    @staticmethod
    def qz(b):
        return (b.collector.pending() == 0 and len(b._rmap()) == 0 and len(b.children) == 0 and len(b.pending) == 0
                and len(b._pst) == 0 and len(b.adm.live) == 0 and b._stop is False and getattr(b, "_shut", False) is False)

    def lifetime_ready(self, adm, b, ev, reader=None):
        """Positive evidence only: the ORIGINAL collection rules (handover_ready: independently captured adoption, original handle, exact
        broker-driven reap, clean failed_worker_cleanup_observed on the original live poisoned reservation, slot returned, no reports /
        child / pending work, definite ENOENT of the retained descendant) AND broker-wide quiescence, with everything still attached."""
        if not self.handover_ready(adm, b, ev, reader):
            return False
        rec = self._rec
        return (self.qz(b) and b.collector is rec.collector and b._stream is rec.stream and b._stream_adm is adm
                and b._stream_starter is getattr(self, "_starter", None) and b._stream_starter is not None)

    def transition(self, adm, b, ev, new_col, reader=None):
        """Fixture-only, once-only replacement of the broker's collector by a FRESH one-shot lifetime. Never inside poll."""
        if self._in_poll or getattr(self, "_moved", True) or getattr(self, "_rec", None) is None:
            return False
        rec = self._rec
        if type(new_col) is not self.B.SupervisorCollector or new_col is rec.collector:
            return False
        nt = new_col.table
        if type(nt) is not self.B.ConnectionReservations or nt is rec.table:
            return False
        if nt.held() != 0 or new_col.pending() != 0 or new_col.pids() != []:
            return False
        if not self.lifetime_ready(adm, b, ev, reader):
            return False
        self._moved = True                                               # permitted once
        b.collector = new_col
        return True

    def fresh_lifetime(self, tag):
        t = self.B.ConnectionReservations(1)
        orig = t.reserve

        def rec(starter, _o=orig):
            self.reserves.setdefault(tag, []).append(1)
            return _o(starter)
        t.reserve = rec
        return t, self.B.SupervisorCollector(t)

    def test_inet_one_broker_serves_two_independent_clients_through_two_one_shot_collector_lifetimes(self):
        B = self.B
        adm = B.SharedAdmission(1)
        self.counted(adm)
        b = self.mkb("A", 1, adm, inet=True, timeout=3.0)               # existing inet=True path: _stream_adm/starter/registration attached
        stream, addr, relay = self.stream_of["A"], self.addr["A"], b.listener
        self._starter = b._stream_starter
        t1, col1 = self.tables["A"], b.collector
        t2, col2 = self.fresh_lifetime("A2")
        t3, col3 = self.fresh_lifetime("A3")
        fd, sockname = stream.fileno(), stream.getsockname()
        self.assertIsInstance(addr, tuple)                              # loopback AF_INET, not AF_UNIX
        snap = lambda: (b.sel, b.listener, b.listener.fileno(), b.adm, b._stream, b._stream.fileno(), b._stream.getsockname(),
                        b._stream_adm, b._stream_starter, adm.capacity)
        before = snap()
        PERSIST = ("accept", "stream")

        def regs():                                                      # every selector registration: (fileobj, fd, events, tag, data)
            return [(k.fileobj, k.fd, k.events, k.data[0], k.data[1]) for k in b.sel.get_map().values()]

        def persistent():                                                # the persistent entries, exact (order-insensitive)
            return sorted((r for r in regs() if r[3] in PERSIST), key=lambda r: r[1])

        def extras():                                                    # everything that is NOT a persistent registration
            return [r for r in regs() if r[3] not in PERSIST]
        base = persistent()
        # exact idle baseline: the relay listener (accept) and the caller-owned stream listener (stream), nothing else, read-only masks
        self.assertEqual(len(regs()), 2)
        self.assertEqual(base, sorted([(b.listener, b.listener.fileno(), selectors.EVENT_READ, "accept", None),
                                       (stream, fd, selectors.EVENT_READ, "stream", None)], key=lambda r: r[1]))
        self.assertEqual(extras(), [])
        self.assertEqual((b._stream is stream, b._stream_adm is adm, stream.gettimeout()), (True, True, 0.0))

        def attached(col, want=()):                                      # collector attached, persistent entries exact; transient exactly `want`
            self.assertIs(b.collector, col)
            self.assertEqual(snap(), before)
            self.assertEqual(persistent(), base)
            self.assertEqual(extras(), list(want))

        # in-poll probes: a transition attempted from INSIDE a completed-pass tail on otherwise-ready state must be refused
        orig_poll, orig_collect = b.poll, b._stream_collect

        def polling(*a, **k):
            self._in_poll += 1
            try:
                return orig_poll(*a, **k)
            finally:
                self._in_poll -= 1

        def probing():
            orig_collect()
            if self.lifetime_ready(adm, b, self._ev):
                self.probes.append(self.transition(adm, b, self._ev, col2))
        for p in (mock.patch.object(b, "poll", polling), mock.patch.object(b, "_stream_collect", probing)):
            p.start()
            self.addCleanup(p.stop)

        # 1. first independent client: worker exits 3 with a held adopted descendant (explicit peer synchronisation)
        self.modes["A"] = "fail3"
        c1 = self.cli("A")
        ln1 = Lines(c1.fileno())
        self.assertTrue(self.pumpb([b], lambda: len(self.entries) == 1), "the broker never reached the starter")
        self.assertEqual(self.entries, [("A", 1, 1)])
        m = ln1.get(STEP)
        self.assertIsInstance(m, dict, m)
        g = m["gpid"]
        sup = b.collector.pids()[0]
        self.assertTrue(self.pumpb([b], lambda: self.ppid(g) == sup), "descendant was not adopted by the supervisor")
        task = next(iter(adm._tasks))
        res = task.res
        ev = self._ev = self.capture(adm, b, g)
        self.assertIsNotNone(ev, "evidence could not be bound to the actual task")
        self.assertEqual((ev.task is task, ev.res is res, ev.handle is task.sup, ev.handle.pid == sup, ev.pid, ev.collector is col1,
                          ev.table is t1), (True, True, True, True, g, True, True))
        # 2. while pending/held: overlap refused, no second start, transition refused, the original collector remains attached
        c2 = self.cli("A")
        ln2 = Lines(c2.fileno())
        self.assertTrue(self.pumpb([b], lambda: ln2.get(0.05) == "eof"), "overlapping client was not refused")
        self.pumpb([b], lambda: False, 0.3)
        self.assertEqual((self.entries, adm.used(), b.collector.pending() >= 1, self.ppid(g)), ([("A", 1, 1)], 1, True, sup))
        self.assertFalse(self.lifetime_ready(adm, b, ev))
        self.assertFalse(self.transition(adm, b, ev, col2))
        # exactly this reservation's report channel is registered in addition to the baseline (read mask, "report" tag, this res)
        self.assertEqual(list(b._rmap()), [res])
        ch = b._rmap()[res]
        attached(col1, [(ch.rfd, ch.rfd, selectors.EVENT_READ, "report", res)])
        self.assertEqual(self.probes, [])                                # never ready yet: nothing probed
        # 3. exact cleanup by the broker's own reap/report progress; ONLY the outer budget returns
        c1.sendall(b"release\n")
        self.assertTrue(self.pumpb([b], lambda: self.lifetime_ready(adm, b, ev)), "exact cleanup was never observed")
        attached(col1)
        self.assertEqual((t1.held(), t1.is_live(res), res.poisoned is not None, res.outcome, res.cleanup), (1, True, True, "worker_failed", "clean"))
        self.assertTrue(t1.failed_worker_cleanup_observed(res))
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 1, "pending": 0, "active": 0, "cleanup": 0, "held": 0})
        self.assertTrue(self.probes, "no in-poll probe ran on otherwise-ready state")
        self.assertFalse(any(self.probes))                               # every in-poll attempt was refused
        attached(col1)
        # 4a. pending relay work (real relay connection, no data yet): not quiescent, refused, original collector attached
        rc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.peers.append(rc)
        rc.connect(os.path.join(self.dir, "A-relay"))
        self.assertTrue(self.pumpb([b], lambda: len(b.pending) == 1 and len(b._pst) == 1), "relay work was not accepted as pending")
        self.assertFalse(self.qz(b))
        self.assertFalse(self.lifetime_ready(adm, b, ev))
        self.assertFalse(self.transition(adm, b, ev, col2))
        # exactly the pending relay registration of the actual pending socket, nothing else beyond the baseline
        (pconn,) = list(b.pending)
        attached(col1, [(pconn, pconn.fileno(), selectors.EVENT_READ, "pending", None)])
        rc.close()
        self.assertTrue(self.pumpb([b], lambda: len(b.pending) == 0 and len(b._pst) == 0 and self.lifetime_ready(adm, b, ev)),
                        "pending relay work was not resolved")
        attached(col1)
        # 4b. each other piece of outstanding broker state (injected, restored immediately; no poll in between): refused
        k = object()
        cases = (("children", lambda: b.children.__setitem__(-1, object()), lambda: b.children.pop(-1, None)),
                 ("pst", lambda: b._pst.__setitem__(k, object()), lambda: b._pst.pop(k, None)),
                 ("pending", lambda: b.pending.__setitem__(k, 0.0), lambda: b.pending.pop(k, None)),
                 ("adm-live", lambda: b.adm.live.__setitem__(99999, {object()}), lambda: b.adm.live.pop(99999, None)),
                 ("stop", lambda: setattr(b, "_stop", True), lambda: setattr(b, "_stop", False)),
                 ("shut", lambda: setattr(b, "_shut", True), lambda: delattr(b, "_shut")))
        for label, apply, undo in cases:
            with self.subTest(outstanding=label):
                apply()
                try:
                    self.assertFalse(self.lifetime_ready(adm, b, ev))
                    self.assertFalse(self.transition(adm, b, ev, col2))
                    self.assertIs(b.collector, col1)
                finally:
                    undo()
                self.assertTrue(self.lifetime_ready(adm, b, ev))
        # 4c. ambiguous / unknown evidence or a wrong binding on otherwise-ready state: refused, nothing changes
        def eperm(pid): raise PermissionError(13, "denied")
        def eio(pid): raise OSError(5, "io")
        for label, reader in (("permission", eperm), ("oserror", eio), ("empty", lambda pid: ""), ("garbage", lambda pid: "1 (x) S"),
                              ("short", lambda pid: "1 (x) S 1 1")):
            with self.subTest(lookup=label):
                self.assertFalse(self.lifetime_ready(adm, b, ev, reader))
                self.assertFalse(self.transition(adm, b, ev, col2, reader))
                attached(col1)
        queried = []
        def gone_any(pid): queried.append(pid); raise FileNotFoundError(2, "no such process")
        for label, e in (("pid", ev.copy(pid=g + 1)), ("start", ev.copy(start=ev.start + 1))):
            with self.subTest(changed=label):
                self.assertFalse(self.transition(adm, b, e, col2, gone_any))
                attached(col1)
        self.assertEqual(queried, [])                                    # strict match first: no pid was ever queried
        other = B.SharedAdmission(1)
        for label, e in (("no-evidence", None), ("handle-by-number", ev.copy(handle=sup)), ("fresh-handle", ev.copy(handle=B.SupervisorHandle(sup))),
                         ("wrong-res", ev.copy(res=object())), ("wrong-table", ev.copy(table=t2)), ("wrong-collector", ev.copy(collector=col2)),
                         ("wrong-src", ev.copy(src=object())), ("wrong-budget", ev.copy(adm=other)), ("wrong-task", ev.copy(task=object())),
                         ("bool-pid", ev.copy(pid=True)), ("float-start", ev.copy(start=float(ev.start)))):
            with self.subTest(binding=label):
                self.assertFalse(self.transition(adm, b, e, col2))
                attached(col1)
        # 4d. unusable replacement lifetimes: the old/failed collector or table, non-collectors, a lifetime that is not fresh
        reused = B.SupervisorCollector(t1)
        for label, nc in (("none", None), ("object", object()), ("same-collector", col1), ("old-table", reused)):
            with self.subTest(replacement=label):
                self.assertFalse(self.transition(adm, b, ev, nc))
                attached(col1)
        self.assertTrue(self.lifetime_ready(adm, b, ev))                 # still ready: only the replacement (or state) was refused
        # 5. the ONE transition, outside poll, between completed passes: only the collector changes
        self.assertEqual(self._in_poll, 0)
        self.assertTrue(self.transition(adm, b, ev, col2))
        self.tables["A"] = t2                                            # the attached starter reads the CURRENT lifetime's table
        attached(col2)
        self.assertEqual((t1.held(), t1.is_live(res), res.poisoned is not None, t1.failed_worker_cleanup_observed(res)), (1, True, True, True))
        self.assertEqual((col1.pending(), col1.pids(), t2.held(), col2.pending(), col2.pids()), (0, [], 0, 0, []))
        self.assertEqual((b.pending, b._pst, b.children, b._rmap(), adm.used()), ({}, {}, {}, {}, 0))
        # repeated transition, in any form, is refused and nothing is mutated
        for nc in (col3, col2, col1):
            self.assertFalse(self.transition(adm, b, ev, nc))
            attached(col2)
        self.assertFalse(self.lifetime_ready(adm, b, ev))                # the capture is consumed: no second move is ever ready
        # 6. an independent second benign worker through the SAME endpoint, served and collected by normal broker poll
        self.modes["A"] = "nochild"
        c3 = self.cli("A")
        ln3 = Lines(c3.fileno())
        self.assertTrue(self.pumpb([b], lambda: len(self.entries) == 2), "the same endpoint did not start the second worker")
        self.assertEqual(self.entries[1], ("A", 1, 1))                   # outer slot 1, FRESH table holds exactly this reservation
        self.assertEqual((len(self.reserves.get("A", [])), len(self.reserves.get("A2", [])), self.reserves.get("A3")), (1, 1, None))
        m3 = ln3.get(STEP)                                               # explicit peer synchronisation
        self.assertIsInstance(m3, dict, m3)
        self.assertTrue(self.pumpb([b], lambda: adm.used() == 0 and col2.pending() == 0), "the second task was not collected")
        for _ in range(5):
            b.poll(0.01)
            self.assertEqual((adm.used(), t1.held(), t2.held(), t1.is_live(res)), (0, 1, 0, True))   # no duplicate release, old never credited
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 1, "pending": 0, "active": 0, "cleanup": 0, "held": 0})
        self.assertEqual((col1.pending(), col2.pending(), b._rmap(), len(b.children), len(b.pending), len(b._pst)), (0, 0, {}, 0, 0, 0))
        self.assertEqual((len(self.entries), len(self.admits)), (2, 3))  # exactly two starts; one admit per accepted stream socket
        attached(col2)
        self.assertFalse(any(self.probes))
        # 7. stop: the caller keeps the listener (timeout restored), nothing is accepted, and a further transition is refused
        b.stop()
        b.poll(0.05)
        self.assertEqual((b._stream, stream.fileno(), stream.gettimeout(), stream.getsockname(), b._stream_adm is adm), (None, fd, 3.0, sockname, True))
        self.assertFalse(self.transition(adm, b, ev, col3))
        self.assertIs(b.collector, col2)
        late = self.cli("A")
        self.pumpb([b], lambda: False, 0.3)
        self.assertEqual((Lines(late.fileno()).get(0.05), len(self.entries), adm.used(), t1.held(), t2.held()), ("timeout", 2, 0, 1, 0))


for _n in dir(SharedAdmissionOnStreamIntake):
    if _n.startswith("test") and _n not in SingleBrokerCollectorLifetimes.__dict__:
        setattr(SingleBrokerCollectorLifetimes, _n, None)               # inherited scenarios are not re-run here


class OverlappingClientsOneBrokerOneCollector(SharedAdmissionOnStreamIntake):
    """CHARACTERISATION of the CURRENT rules (not a fix, not SSH, not installed proof): two overlapping clients on ONE real Broker with ONE
    unchanged collector/table (ConnectionReservations(2)), ONE loopback AF_INET candidate listener and ONE SharedAdmission(2). Unlike the
    two-broker overlaps and the sequential one-shot-lifetime fixture, nothing is ever swapped or replaced: after a failed worker the inner
    reservation stays live/poisoned/held for the life of the collector, so concurrency is permanently one lower. Real benign gated
    supervisor workers; every wait is bounded; teardown is the inherited bounded owned cleanup (also runs when an assertion fails)."""

    def test_inet_failed_worker_permanently_costs_one_inner_slot_while_overlapping_client_stays_active(self):
        B = self.B
        adm = B.SharedAdmission(2)
        self.counted(adm)
        b = self.mkb("A", 2, adm, inet=True, timeout=3.0)
        tbl, col = self.tables["A"], b.collector
        persistent = (b.sel, b.listener, b._stream, b._stream_adm, b._stream_starter, b.collector)
        base_fds = _open_fds()
        clients = []

        def same():                                                      # nothing swapped or replaced, ever
            self.assertTrue(all(x is y for x, y in zip(persistent, (b.sel, b.listener, b._stream, b._stream_adm, b._stream_starter, b.collector))))
            self.assertIs(self.tables["A"], tbl)

        def connect():
            c = self.cli("A")
            clients.append(c)
            return c, Lines(c.fileno())

        def eof(ln, why):
            self.assertTrue(self.pumpb([b], lambda: ln.get(0.05) == "eof"), why)

        def new_task(known):
            fresh = [t for t in adm._tasks if t not in known]
            self.assertEqual(len(fresh), 1)
            return fresh[0]

        def live_worker(n_entries, mode, expect_entry, known, hello):
            """Start one client whose worker leaves an adopted descendant held; returns (client, descendant pid, task)."""
            self.modes["A"] = mode
            c, ln = connect()
            self.assertTrue(self.pumpb([b], lambda: len(self.entries) == n_entries), "the broker never reached the starter")
            self.assertEqual(self.entries[-1], expect_entry)
            if hello:                                                    # "ok" workers first report their descriptors
                m0 = ln.get(STEP)
                self.assertIsInstance(m0, dict, m0)
                self.assertIn("fds", m0)
            m = ln.get(STEP)
            self.assertIsInstance(m, dict, m)
            g = m["gpid"]
            task = new_task(known)
            self.assertTrue(self.pumpb([b], lambda: self.ppid(g) == task.sup.pid), "descendant was not adopted by its supervisor")
            return c, g, task

        # 1. A: active throughout (worker exited 0, descendant held, task live)
        cA, gA, taskA = live_worker(1, "ok", ("A", 1, 1), [], True)
        resA, supA = taskA.res, taskA.sup.pid
        self.assertEqual((col.pids(), adm.used(), tbl.held(), tbl.is_live(resA), getattr(resA, "poisoned", None)), ([supA], 1, 1, True, None))
        # 2. B alongside A: both outer and both inner slots in use
        cB, gB, taskB = live_worker(2, "fail3", ("A", 2, 2), [taskA], False)
        resB, supB = taskB.res, taskB.sup.pid
        self.assertNotEqual(supA, supB)
        self.assertIsNot(resA, resB)
        self.assertEqual((sorted(col.pids()), adm.used(), tbl.held()), (sorted([supA, supB]), 2, 2))
        # 3. a third client while full: refused BEFORE the starter and before any inner reservation
        self.modes["A"] = "nochild"
        cT, lnT = connect()
        eof(lnT, "third client was not refused while full")
        self.assertEqual((len(self.entries), len(self.reserves["A"]), len(self.admits), adm.used(), tbl.held()), (2, 2, 3, 2, 2))
        self.assertEqual((len(adm._tasks), taskA in adm._tasks, taskB in adm._tasks), (2, True, True))
        same()
        # 4. B completes: exact failed-worker status, clean cleanup. Only B's OUTER task returns; its inner slot stays live/poisoned/held
        cB.sendall(b"release\n")
        self.assertTrue(self.pumpb([b], lambda: taskB not in adm._tasks and tbl.failed_worker_cleanup_observed(resB)),
                        "B's complete collection was never observed")
        self.assertEqual((resB.outcome, resB.cleanup), ("worker_failed", "clean"))
        self.assertEqual((adm.used(), list(adm._tasks), self.ppid(gB)), (1, [taskA], None))
        self.assertEqual((tbl.held(), tbl.is_live(resB), resB.poisoned is not None), (2, True, True))
        # A is unchanged and still active
        self.assertEqual((self.ppid(gA), col.pids(), col.pending(), list(b._rmap()), tbl.is_live(resA), getattr(resA, "poisoned", None)),
                         (supA, [supA], 1, [resA], True, None))
        same()
        # 5. a replacement client: outer slot is free but the inner table is full -> definite refusal, no starter, no outer leak
        cD, lnD = connect()
        eof(lnD, "replacement client was not refused inner-full")
        self.assertEqual((len(self.entries), len(self.reserves["A"]), len(self.admits), adm.used(), list(adm._tasks)), (2, 3, 4, 1, [taskA]))
        self.assertEqual((tbl.held(), tbl.is_live(resA), tbl.is_live(resB), self.ppid(gA), col.pids()), (2, True, True, supA, [supA]))
        same()
        # 6. A completes cleanly: only A's inner slot is credited; B stays failed-held
        cA.sendall(b"release\n")
        self.assertTrue(self.pumpb([b], lambda: adm.used() == 0 and col.pending() == 0), "A's task was not collected")
        self.assertEqual((tbl.held(), tbl.is_live(resA), tbl.is_live(resB), resB.poisoned is not None), (1, False, True, True))
        self.assertEqual((self.ppid(gA), col.pids(), b._rmap(), list(adm._tasks)), (None, [], {}, []))
        same()
        # 7. exactly ONE slot is now usable on the same broker: a fresh C starts and holds it; a further client is refused inner-full
        cC, gC, taskC = live_worker(3, "ok", ("A", 1, 2), [], True)
        resC = taskC.res
        self.assertEqual((tbl.held(), tbl.is_live(resC), tbl.is_live(resB), adm.used()), (2, True, True, 1))
        self.modes["A"] = "nochild"
        cE, lnE = connect()
        eof(lnE, "a second client fit although only one slot was usable")
        self.assertEqual((len(self.entries), len(self.reserves["A"]), len(self.admits), adm.used(), tbl.held()), (3, 5, 6, 1, 2))
        cC.sendall(b"release\n")
        self.assertTrue(self.pumpb([b], lambda: adm.used() == 0 and col.pending() == 0), "C's task was not collected")
        self.assertEqual((tbl.held(), tbl.is_live(resC), tbl.is_live(resB), self.ppid(gC), col.pids(), b._rmap()), (1, False, True, None, [], {}))
        # 8. settled: no duplicate release, B never credited, nothing lingering, no descriptor leak
        for _ in range(5):
            b.poll(0.01)
            self.assertEqual((adm.used(), tbl.held(), tbl.is_live(resB)), (0, 1, True))
        self.assertEqual(adm.snapshot(), {"used": 0, "capacity": 2, "pending": 0, "active": 0, "cleanup": 0, "held": 0})
        self.assertEqual((col.pending(), len(b.children), len(b.pending), len(b._pst), len(self.entries)), (0, 0, 0, 0, 3))
        self.assertTrue(tbl.failed_worker_cleanup_observed(resB))
        same()
        for c in clients:
            c.close()
        self.assertTrue(self.pumpb([b], lambda: _open_fds() == base_fds), "descriptors leaked: %s vs %s" % (_open_fds(), base_fds))


for _n in dir(SharedAdmissionOnStreamIntake):
    if _n.startswith("test") and _n not in OverlappingClientsOneBrokerOneCollector.__dict__:
        setattr(OverlappingClientsOneBrokerOneCollector, _n, None)      # inherited scenarios are not re-run here


if __name__ == "__main__":
    unittest.main()
