"""#83 TEST-ONLY model: two sequential benign workers over ONE slot, with a hard budget of two starts. UNRUN by the implementer (Python was
denied in the agent job): unverified until Linux CI / the lead run it.

What this is: a bounded PRIVATE fixture MODEL of the independent-resource-lifetime hypothesis. It is NOT stock SSH, NOT proof that production
may reuse a failed-worker reservation, and changes no production rule: ConnectionReservations is used exactly as shipped, so a failed worker's
reservation stays poisoned and held for the table's lifetime and is never edited, unpoisoned, deleted or credited. The only thing freed is a
fixture-local OUTER one-slot admission guard that sits over two DISTINCT one-shot inner lifetimes (each its own Broker + table + collector +
report channel + supervisor/subreaper + benign worker). The guard enforces the full bound (one live lifetime, at most two starts) BEFORE each
real starter, and retires a failed lifetime only when ALL of the following hold for the exact reservation of that lifetime's own table:
  1. the broker's exact failed_worker_cleanup_observed(res) (SUP_WORKER_FAILED status + the one clean frame judged through EOF),
  2. the exact supervisor reap (its collector no longer owns it, the pid is gone),
  3. an INDEPENDENT positive completion receipt from a fixed benign Python image reached through the REAL make_stdio_worker(exec_fixed(...))
     path (production descriptor setup + default limits; only the owned connection crosses exec as fds 0/1) on a separate private per-lifetime
     AF_UNIX channel (opened AFTER exec and after the descendant was forked, so the descendant never holds it; bound to the exact attempt
     token + lifetime id; duplicates and mismatches reject), neither an exit code, nor an observation log, nor a client claim. The setup and
     exec failure controls are real (limits raise before run / execve of a nonexistent fixed path), not synthetic exit codes.
  Reaping is judged only from exact owned evidence (reservation identity, collector ownership, broker map, terminal report/EOF); no numeric
  pid is ever probed after a reap (a pid may be reused). The descendant adoption proof is taken only while the descendant is held.
  4. the reservation identity itself (object identity, never the generation number: both tables hand out generation 1).
A clean report alone, waiting alone, or the receipt alone is never enough. Benign children only; bounded waits; only owned pids.
"""
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest

import test_jumpbox_connection_lifetime as L

BUDGET = 2
RECEIPT_KEYS = {"v", "attempt", "lifetime", "done"}


class Receipts:
    """Private per-lifetime AF_UNIX endpoint owned by the test. One valid receipt for the exact (attempt, lifetime) is required."""

    def __init__(self, tmp, lid, token):
        self.lid, self.token = lid, token
        self.path = os.path.join(tmp, lid + ".sock")        # unique per lifetime: never a reused relay/stream name
        self.ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.ls.bind(self.path)
        self.ls.listen(4)
        self.valid, self.bad = [], []

    def close(self):
        self.ls.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass

    MAX_FRAME = 512

    def judge(self, uid, data):
        """One complete stream (EOF seen, within bounds): exactly ONE newline-terminated JSON record and nothing else."""
        if len(data) > self.MAX_FRAME or data.count(b"\n") != 1 or not data.endswith(b"\n"):
            return None, False
        try:
            m = json.loads(data[:-1].decode())
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None, False
        good = (uid == os.getuid() and isinstance(m, dict) and set(m) == RECEIPT_KEYS and m["v"] == 1 and m["done"] is True
                and m["attempt"] == self.token and m["lifetime"] == self.lid)
        return m, good

    def drain(self, window=0.4):
        """ONE absolute monotonic deadline covers accepts, every read and the teardown. Each connection must deliver exactly one
        bounded newline-terminated record followed by EOF; anything else (trailing bytes, a second record in any read, an incomplete
        frame, an open writer at the deadline, oversize) is invalid evidence. Fragmented delivery is fine. Connections are served
        concurrently so one stalled writer cannot starve another."""
        import selectors
        end = time.monotonic() + window
        sel = selectors.DefaultSelector()
        conns = {}                                   # socket -> [uid, bytearray]
        sel.register(self.ls, selectors.EVENT_READ, "accept")
        try:
            while True:
                left = end - time.monotonic()
                if left <= 0:
                    break
                for key, _ in sel.select(min(left, 0.05)):
                    if key.data == "accept":
                        try:
                            c, _a = self.ls.accept()
                            c.setblocking(False)
                            uid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
                        except OSError:
                            self.bad.append(None)
                            continue
                        conns[c] = [uid, bytearray()]
                        sel.register(c, selectors.EVENT_READ, "conn")
                        continue
                    c = key.fileobj
                    uid, buf = conns[c]
                    try:
                        d = c.recv(256)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        d = None
                    if d is None:
                        self.bad.append(None)
                    elif d:
                        buf += d
                        if len(buf) > self.MAX_FRAME:
                            self.bad.append(None)
                        else:
                            continue
                    else:                              # EOF
                        m, good = self.judge(uid, bytes(buf))
                        (self.valid if good else self.bad).append(m)
                    sel.unregister(c)
                    del conns[c]
                    c.close()
        finally:
            for c in list(conns):                      # deadline reached: incomplete / open-writer streams are invalid evidence
                self.bad.append(None)
                try:
                    sel.unregister(c)
                except (KeyError, ValueError):
                    pass
                c.close()
            sel.close()

    def ok(self):
        return (len(self.valid) == 1 and not self.bad
                and all(m["attempt"] == self.token and m["lifetime"] == self.lid for m in self.valid))


# Fixed benign Python image, exec'd for real. No shell, no PATH search, nothing client-controlled: the fixed argv is
# (sys.executable, -I, -c, IMAGE, mode, receipt-path, attempt-token, lifetime-id). The ONLY descriptors it inherits are 0/1/2 (the owned
# fixture connection dup2'd by make_stdio_worker onto 0 and 1, plus the worker's stderr). The receipt channel is opened AFTER exec, and only
# AFTER the optional descendant was forked, so a descendant can never hold it (sockets are also non-inheritable).
IMAGE = r'''
import json, os, signal, socket, sys
mode, path, token, lid = sys.argv[1:5]
if mode != "ok":
    if os.fork() == 0:
        try:
            signal.alarm(%d)
            os.write(1, (json.dumps({"gpid": os.getpid()}) + "\n").encode())
            os.read(0, 16)
        finally:
            os._exit(0)
if mode == "none":
    sys.exit(3)
att = "0" * 16 if mode == "wrong_token" else token
lt = "other" if mode == "wrong_lifetime" else lid
msg = (json.dumps({"v": 1, "attempt": att, "lifetime": lt, "done": True}) + "\n").encode()
try:
    for _ in range(2 if mode == "dup" else 1):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(path)
        s.sendall(msg)
        s.close()
except OSError:
    sys.exit(99)
sys.exit(0 if mode == "ok" else 3)
''' % L.GRAND_LIFETIME

NO_DESCENDANT = ("ok", "setup_fail", "exec_fail")

# Fixed benign relay child for the real-relay case: announces itself on its stdout pipe, blocks on its stdin pipe until EOF (the
# cooperative release), says goodbye and exits 0. A hard alarm is only the deadline backstop.
RELAY_IMAGE = r'''
import os, signal, sys
signal.alarm(%d)
os.write(1, b'{"up": true}\n')
while os.read(0, 64):
    pass
os.write(1, b'{"bye": true}\n')
sys.exit(0)
''' % (2 * L.GRAND_LIFETIME)


def _boom():
    raise OSError("fixture limit failure")


def make_worker(B, path, token, lid, mode):
    """Real production worker body make_stdio_worker(exec_fixed(...)) with production descriptor setup and default limits. Modes:
    ok (no descendant, receipt, exit 0) | fail (descendant, receipt, exit 3) | none (descendant, no receipt, exit 3) | wrong_token |
    wrong_lifetime | dup (two receipts) | setup_fail (the REAL setup path fails: limits raise, run never called, worker returns 95) |
    exec_fail (the REAL execve of a nonexistent fixed path fails, worker returns 96). The last two have no descendant and no receipt."""
    if mode == "exec_fail":
        return B.make_stdio_worker(B.exec_fixed(("/nonexistent/hoss-fixture-image",)))
    argv = (os.path.realpath(sys.executable), "-I", "-c", IMAGE, mode, path, token, lid)
    run = B.exec_fixed(argv)
    if mode == "setup_fail":
        return B.make_stdio_worker(run, _limits=_boom)
    return B.make_stdio_worker(run)


class Lifetime:
    """One distinct one-shot inner lifetime: its own broker/table/collector plus its private receipt channel."""

    def __init__(self, lid, mode, broker, table, tmp):
        self.lid, self.mode, self.b, self.table = lid, mode, broker, table
        self.token = os.urandom(8).hex()
        self.receipts = Receipts(tmp, lid, self.token)
        self.res = self.peer = self.lines = None
        self.sup_pid = None
        self.t_start = self.t_end = None


class OuterGuard:
    """Fixture-local ONE-slot admission over distinct inner lifetimes, hard budget of BUDGET real starts. Never touches a table."""

    def __init__(self, lifetimes_seen):
        self.starts, self.held, self.events, self.seen = 0, None, [], lifetimes_seen

    def start(self, lt, real):
        """The full bound is enforced here, BEFORE `real` (the real starter) is invoked. -> (result, None) | (None, 'held'|'budget')."""
        if self.held is not None:
            return None, "held"
        if self.starts >= BUDGET:
            return None, "budget"
        self.starts += 1
        self.held = lt
        self.events.append(("start", lt.lid))
        lt.t_start = time.monotonic()
        try:
            return real(), None
        except BaseException:
            raise                           # stays held: an ambiguous start is never released by the guard

    @staticmethod
    def quiescence(lt):
        """Why `lt`'s OWN broker is not quiescent (empty == quiescent). Missing/inconsistent evidence fails closed. Quiescence alone proves
        neither ownership nor release; it only rules out a broker that is still (or partly) doing relay work."""
        b = getattr(lt, "b", None)
        if b is None:
            return ["lifetime has no broker"]
        r = []
        c = getattr(b, "collector", None)
        if c is None or getattr(c, "table", None) is not lt.table:
            r.append("collector table is not this lifetime's own table")
        try:
            if len(b.children) != 0:
                r.append("broker still tracks relay children")
            if len(b.pending) != 0 or len(b._pst) != 0:
                r.append("broker has pending or partial requests")
            if len(b.adm.live) != 0:
                r.append("broker has live relay admissions")
            if b._stop is not False:
                r.append("broker stop requested")
        except (AttributeError, TypeError):
            r.append("broker state unreadable")
        return r

    def reasons(self, lt, res, kind):
        """Everything that is still missing/wrong before `lt` may be retired. Empty list == retire allowed."""
        q = self.quiescence(lt)
        if q:
            return q                        # fail closed first: a broker still doing relay work is never retired (failed or clean)
        r = []
        if self.held is not lt:
            r.append("not the held lifetime")
        if lt.res is None or res is not lt.res:
            r.append("reservation is not this lifetime's own")
        if not lt.table.is_live(res) and kind == "failed":
            r.append("failed reservation not (still) live in its own table")
        for o in self.seen:
            if o is not lt and o.table.is_live(res):
                r.append("reservation is live in another lifetime's table")
        if res is not None and res.supervisor is not None:
            # exact owned-handle evidence only (no probing of a possibly reused numeric pid): the collector, which alone waits on the
            # exact child it spawned, no longer indexes this handle and has nothing pending; the broker no longer maps the reservation
            if lt.b.collector.owns(res.supervisor.pid) or lt.b.collector.pending() or res in lt.b._rmap():
                r.append("supervisor not exactly reaped")
        if kind == "failed":
            if not lt.table.failed_worker_cleanup_observed(res):
                r.append("no exact failed_worker_cleanup_observed evidence")
            if res.exit_ok is not None or res.outcome != "worker_failed" or res.poisoned is None:
                r.append("failed status not preserved")
        else:
            if lt.table.held() != 0 or lt.table.is_live(res) or res.exit_ok is not True or res.terminal != "clean":
                r.append("no clean completion")
        if not lt.receipts.ok():
            r.append("no exact independent positive worker receipt")
        return r

    @staticmethod
    def teardown(lt):
        """Model the actual end of a private lifetime: bounded REAL Broker.shutdown of its own quiescent broker, then close its receipt
        listener and owned peer. Returns why it is not fully torn down (empty == torn down). Never edits the table or the evidence."""
        res = lt.res
        before = (lt.table.held(), res.poisoned, res.outcome, res.exit_ok, lt.receipts.ok(), lt.table.failed_worker_cleanup_observed(res))
        lt.b.shutdown(deadline=L.STEP)
        lt.receipts.close()
        if lt.peer is not None:
            lt.peer.close()
        r = []
        if lt.b.listener.fileno() != -1:
            r.append("broker listener still open")
        if lt.receipts.ls.fileno() != -1 or os.path.exists(lt.receipts.path):
            r.append("receipt listener still open")
        if lt.peer is not None and lt.peer.fileno() != -1:
            r.append("owned peer still open")
        if lt.b.children or lt.b.pending or lt.b._pst or lt.b.adm.live or lt.b._rmap() or lt.b.collector.pending():
            r.append("broker still has work or report/collector entries")
        after = (lt.table.held(), res.poisoned, res.outcome, res.exit_ok, lt.receipts.ok(), lt.table.failed_worker_cleanup_observed(res))
        if after != before:
            r.append("teardown changed reservation or receipt evidence")
        return r

    def retire(self, lt, res, kind="failed", teardown=False):
        why = self.reasons(lt, res, kind)
        if why:
            return False, why
        if teardown:                        # only after every evidence check passed, while still held
            why = self.teardown(lt)
            if why:
                return False, why
        self.held = None
        lt.t_end = time.monotonic()
        self.events.append(("retire", lt.lid))
        return True, []


@unittest.skipUnless(L.LINUX, "Linux-only: PR_SET_CHILD_SUBREAPER and SO_PEERCRED are Linux primitives")
class TwoSequentialWorkersOneSlot(L.LibrarySupervisorHandoff):
    """MODEL ONLY (see module docstring). Real Broker.poll / exact collector / supervisor+subreaper / socketpairs / AF_UNIX receipts."""

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp(prefix="hw2")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.lts = []
        self.guard = OuterGuard(self.lts)

    def lifetime(self, lid, mode):
        self.new_broker(1)
        lt = Lifetime(lid, mode, self.b, self.table, self.tmp)
        self.addCleanup(lt.receipts.close)
        self.lts.append(lt)
        return lt

    def launch(self, lt):
        """Start through the outer guard and the real broker handoff. Returns the guard's (result, why)."""
        invoked = []

        def real():
            invoked.append(1)
            a, p = socket.socketpair()
            self.peers.append(p)
            res, why = lt.b.handoff_connection(a, self.B.make_supervisor_spawn(make_worker(self.B, lt.receipts.path, lt.token, lt.lid, lt.mode)))
            lt.res, lt.peer, lt.lines = res, p, L.Lines(p.fileno())
            if res is not None and res.supervisor is not None:
                lt.sup_pid = res.supervisor.pid
            return res, why
        out, why = self.guard.start(lt, real)
        self.assertEqual(bool(invoked), why is None, "the real starter must run iff the guard admitted")
        return out, why

    def pump(self, lt, cond, timeout=2 * L.STEP):
        end = time.monotonic() + timeout
        while not cond():
            if time.monotonic() >= end:
                return False
            lt.b.poll(0.02)
        return True

    def collected(self, lt):
        r = lt.res
        return r.outcome == "worker_failed" and r.cleanup is not None and r not in lt.b._rmap()

    def run_failed(self, lid, mode, lt=None):
        """Start a failing worker (descendant held), prove it is held, then release + collect fully. Returns lt (evidence delivered)."""
        lt = lt or self.lifetime(lid, mode)
        out, why = self.launch(lt)
        self.assertIsNone(why)
        res, w2 = out
        self.assertIsNone(w2)
        lt.gpid = None
        if lt.mode not in NO_DESCENDANT:
            g = lt.lines.get(L.STEP)["gpid"]
            lt.gpid = g
            # adoption proof while the descendant is HELD (live, so the pid cannot be reused yet)
            self.assertTrue(self.pump(lt, lambda: self.ppid(g) == lt.sup_pid), "descendant was not adopted by the supervisor")
        return lt

    def release_and_collect(self, lt):
        if lt.gpid is not None:
            lt.peer.sendall(b"release\n")
        self.assertTrue(self.pump(lt, lambda: self.collected(lt)), "evidence never arrived")
        self.assertTrue(self.pump(lt, lambda: lt.b.collector.pending() == 0), "supervisor not reaped")
        # no numeric-pid probing after the reap: the exact collector no longer owns the handle and the broker's terminal evidence
        # (supervisor terminal report with zero remaining children, judged through EOF) is the proof that the descendant is gone
        self.assertFalse(lt.b.collector.owns(lt.sup_pid))
        self.assertEqual(lt.res.cleanup, "clean")
        lt.receipts.drain()

    # ---- the main two-worker model --------------------------------------------------------------------------------------------------
    def test_second_worker_only_after_first_is_fully_retired_and_no_third(self):
        lt1 = self.run_failed("lt1", "fail")
        res1 = lt1.res
        # while the first worker's descendant is held: no collection, no evidence -> nothing retires, admission refuses everywhere
        lt1.receipts.drain()
        self.assertTrue(lt1.receipts.ok())                       # the positive receipt may already be here ...
        ok, why = self.guard.retire(lt1, res1)
        self.assertFalse(ok)                                     # ... but a receipt/waiting alone never retires
        self.assertIn("no exact failed_worker_cleanup_observed evidence", why)
        lt2 = self.lifetime("lt2", "ok")
        invoked = []
        out, why2 = self.guard.start(lt2, lambda: invoked.append(1))
        self.assertEqual((out, why2, invoked, self.guard.starts), (None, "held", [], 1))
        a, p = socket.socketpair()
        self.peers.append(p)
        self.assertEqual(lt1.b.handoff_connection(a, lambda *x: self.fail("started while held")), (None, "full"))
        self.assertEqual(lt1.table.held(), 1)
        # full collection + exact evidence now arrive
        self.release_and_collect(lt1)
        self.assertEqual((res1.outcome, res1.cleanup), ("worker_failed", "clean"))
        self.assertTrue(lt1.table.failed_worker_cleanup_observed(res1))
        self.assertIsNotNone(res1.poisoned)
        self.assertIsNone(res1.exit_ok)
        self.assertEqual(lt1.table.held(), 1)                    # production reservation still poisoned and held, untouched
        ok, why = self.guard.retire(lt1, res1)
        self.assertEqual((ok, why), (True, []))
        self.assertEqual(lt1.table.held(), 1)                    # retiring the OUTER guard never frees/edits the table
        self.assertIsNotNone(res1.poisoned)
        # the second real benign worker, started only now; a distinct lifetime with its own table (also generation 1: identity is by object)
        out, why2 = self.launch(lt2)
        self.assertIsNone(why2)
        res2, w2 = out
        self.assertIsNone(w2)
        self.assertEqual((res1.generation, res2.generation), (1, 1))
        self.assertIsNot(res1, res2)
        self.assertTrue(self.pump(lt2, lambda: lt2.table.held() == 0))
        self.assertTrue(self.pump(lt2, lambda: lt2.b.collector.pending() == 0))
        lt2.receipts.drain()
        self.assertEqual((res2.exit_ok, res2.terminal, res2.poisoned), (True, "clean", None))
        # cross-table identity: the first table's evidence can never retire the second and vice versa
        ok, why = self.guard.retire(lt2, res1, "clean")
        self.assertFalse(ok)
        self.assertIn("reservation is not this lifetime's own", why)
        ok, why = self.guard.retire(lt2, res2, "clean")
        self.assertEqual((ok, why), (True, []))
        # strict sequence, no overlap, no third start even though everything is free again
        self.assertEqual(self.guard.events, [("start", "lt1"), ("retire", "lt1"), ("start", "lt2"), ("retire", "lt2")])
        self.assertLess(lt1.t_end, lt2.t_start)
        lt3= self.lifetime("lt3", "ok")
        invoked = []
        out, why3 = self.guard.start(lt3, lambda: invoked.append(1))
        self.assertEqual((out, why3, invoked, self.guard.starts), (None, "budget", [], BUDGET))

    # ---- a REAL outstanding relay on the lifetime's own Broker blocks outer retirement (fixture association only) -------------------------
    def relay_lifetime(self, lid, mode):
        """Like lifetime(), but the lifetime's OWN Broker owns a real private AF_UNIX listener, so a real relay can be admitted on it."""
        self.table = self.B.ConnectionReservations(1)
        path = os.path.join(self.tmp, lid + ".relay.sock")
        ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(ls)                                  # closed by the base cleanup
        ls.bind(path)
        ls.listen(4)
        me = os.getuid()
        self.b = self.B.Broker(path, lambda uid, cmd, tty: [os.path.realpath(sys.executable), "-I", "-c", RELAY_IMAGE],
                               lambda uid: uid == me, min_uid=0, listener=ls, collector=self.B.SupervisorCollector(self.table))
        self.brokers.append(self.b)
        lt = Lifetime(lid, mode, self.b, self.table, self.tmp)
        lt.relay_path = path
        self.addCleanup(lt.receipts.close)
        self.lts.append(lt)
        return lt

    def test_real_outstanding_relay_blocks_retirement_after_failed_worker_cleanup_until_cooperative_release(self):
        import select
        import signal
        owned = set()

        def closefd(fd):
            if fd in owned:
                owned.discard(fd)
                try:
                    os.close(fd)
                except OSError:
                    pass
        lt1 = self.relay_lifetime("lt1", "fail")
        client = []

        def relay_cleanup():                                    # runs even when an assertion fails; only this broker's owned child
            for s in client:
                s.close()
            for fd in list(owned):
                closefd(fd)                                     # EOF on the child's stdin releases it cooperatively
            end = time.monotonic() + L.STEP
            while lt1.b.children and time.monotonic() < end:
                lt1.b.poll(0.02)
            for rec in list(lt1.b.children.values()):
                lt1.b._killpg(rec, signal.SIGKILL)
            end = time.monotonic() + L.STEP
            while lt1.b.children and time.monotonic() < end:
                lt1.b.poll(0.02)
        self.addCleanup(relay_cleanup)

        # (1) the first lifetime's failing worker is started through the guard, its descendant held and adopted
        self.run_failed("lt1", "fail", lt=lt1)
        res1 = lt1.res
        # (2) a REAL relay is admitted on lifetime one's own Broker BEFORE the worker completes (three real pipe ends, real framing)
        pairs = [os.pipe(), os.pipe(), os.pipe()]
        for pr in pairs:
            owned.update(pr)
        child_ends = [pairs[0][0], pairs[1][1], pairs[2][1]]
        mine = [pairs[0][1], pairs[1][0], pairs[2][0]]          # stdin write end, stdout read end, stderr read end
        cs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.append(cs)
        cs.settimeout(L.STEP)
        cs.connect(lt1.relay_path)
        try:
            self.B.send_request(cs, json.dumps({"v": 1, "cmd": None, "tty": False}).encode(), child_ends)
        finally:
            for fd in child_ends:
                closefd(fd)
        self.assertTrue(self.pump(lt1, lambda: len(lt1.b.children) == 1), "the relay was never admitted by the real broker")
        reader = self.B.ReplyReader(cs)
        self.assertEqual(reader.read(L.STEP), {"ok": True})
        up = L.Lines(mine[1]).get(L.STEP)
        self.assertEqual(up, {"up": True})                       # the benign child really runs
        # (3) child tracked and its admission token live
        rec = next(iter(lt1.b.children.values()))
        me = os.getuid()
        self.assertEqual(rec.uid, me)
        self.assertEqual(lt1.b.adm.live, {me: {rec.token}})
        self.assertEqual(lt1.b.adm.count(me), 1)
        # (4) complete failed-worker evidence + receipt, delivered while the relay stays outstanding
        self.release_and_collect(lt1)
        self.assertEqual((res1.outcome, res1.cleanup), ("worker_failed", "clean"))
        self.assertTrue(lt1.table.failed_worker_cleanup_observed(res1))
        self.assertTrue(lt1.receipts.ok())
        self.assertFalse(lt1.b.collector.owns(lt1.sup_pid))
        self.assertEqual(lt1.b.collector.pending(), 0)
        self.assertNotIn(res1, lt1.b._rmap())
        self.assertIsNone(res1.exit_ok)
        self.assertIsNotNone(res1.poisoned)
        self.assertEqual(lt1.table.held(), 1)
        # the relay survived all of that: still tracked, token still live, no completion reply
        self.assertEqual(list(lt1.b.children.values()), [rec])
        self.assertEqual(lt1.b.adm.live, {me: {rec.token}})
        # (5) outer retirement is refused SPECIFICALLY because of the relay work; nothing else changes
        lt2 = self.lifetime("lt2", "ok")
        before = (self.guard.held, self.guard.starts, list(self.guard.events))
        ok, why = self.guard.retire(lt1, res1)
        self.assertFalse(ok)
        self.assertEqual(sorted(why), ["broker has live relay admissions", "broker still tracks relay children"])
        self.assertEqual((self.guard.held, self.guard.starts, list(self.guard.events)), before)
        self.assertIs(self.guard.held, lt1)
        self.assertEqual(before[1:], (1, [("start", "lt1")]))
        invoked = []
        self.assertEqual(self.guard.start(lt2, lambda: invoked.append(1)), (None, "held"))
        self.assertEqual((invoked, self.guard.starts, lt2.res), ([], 1, None))
        self.assertEqual(lt1.table.held(), 1)
        self.assertIsNotNone(res1.poisoned)
        self.assertEqual(list(lt1.b.children.values()), [rec])   # still alive and tracked after the refusal
        self.assertEqual(reader.buf, b"")
        self.assertEqual(select.select([cs], [], [], 0)[0], [])  # control socket open, no completion reply yet
        # (6) cooperative release: EOF on the child's stdin; the broker itself completes the relay
        closefd(mine[0])
        self.assertTrue(self.pump(lt1, lambda: not lt1.b.children and not lt1.b.adm.live), "broker did not complete the relay")
        self.assertEqual(reader.read(L.STEP), {"exit": 0})
        self.assertEqual(L.Lines(mine[1]).get(L.STEP), {"bye": True})
        self.assertIsNone(reader.read(L.STEP))                   # broker closed the control connection after the exact completion
        self.assertEqual((len(lt1.b.children), len(lt1.b.pending), len(lt1.b._pst), len(lt1.b.adm.live)), (0, 0, 0, 0))
        self.assertEqual(OuterGuard.quiescence(lt1), [])
        # (7) only now may the first lifetime retire, by finishing its teardown first; its reservation stays poisoned and held
        self.assertNotEqual(lt1.b.listener.fileno(), -1)         # idle but still open until teardown
        self.assertNotEqual(lt1.receipts.ls.fileno(), -1)
        ok, why = self.guard.retire(lt1, res1, teardown=True)
        self.assertEqual((ok, why), (True, []))
        self.assertEqual((lt1.b.listener.fileno(), lt1.receipts.ls.fileno()), (-1, -1))   # both closed BEFORE the successor starts
        self.assertEqual(self.guard.events, [("start", "lt1"), ("retire", "lt1")])
        self.assertEqual(lt1.table.held(), 1)
        self.assertIsNotNone(res1.poisoned)
        # (8) the second, clean lifetime under the unchanged two-start bound
        out, why2 = self.launch(lt2)
        self.assertIsNone(why2)
        res2, w2 = out
        self.assertIsNone(w2)
        self.assertIsNot(res1, res2)
        self.assertTrue(self.pump(lt2, lambda: lt2.table.held() == 0))
        self.assertTrue(self.pump(lt2, lambda: lt2.b.collector.pending() == 0))
        lt2.receipts.drain()
        self.assertEqual((res2.exit_ok, res2.terminal, res2.poisoned), (True, "clean", None))
        ok, why = self.guard.retire(lt2, res2, "clean")
        self.assertEqual((ok, why), (True, []))
        self.assertEqual(self.guard.events, [("start", "lt1"), ("retire", "lt1"), ("start", "lt2"), ("retire", "lt2")])
        self.assertEqual(self.guard.starts, BUDGET)
        self.assertEqual(lt1.table.held(), 1)                    # first reservation still poisoned and held
        invoked = []
        self.assertEqual(self.guard.start(self.lifetime("lt3", "ok"), lambda: invoked.append(1)), (None, "budget"))
        self.assertEqual(invoked, [])

    def admit_relay(self, lt):
        """Admit ONE real benign pipe-controlled relay on `lt`'s own Broker (three real pipe ends, real framing) and return its handles.
        Registers bounded owned cleanup (only this broker's child) that runs even when an assertion fails."""
        import signal
        from types import SimpleNamespace
        owned, client = set(), []

        def closefd(fd):
            if fd in owned:
                owned.discard(fd)
                try:
                    os.close(fd)
                except OSError:
                    pass

        def cleanup():
            for s in client:
                s.close()
            for fd in list(owned):
                closefd(fd)
            end = time.monotonic() + L.STEP
            while lt.b.children and time.monotonic() < end:
                lt.b.poll(0.02)
            for rec in list(lt.b.children.values()):
                lt.b._killpg(rec, signal.SIGKILL)
            end = time.monotonic() + L.STEP
            while lt.b.children and time.monotonic() < end:
                lt.b.poll(0.02)
        self.addCleanup(cleanup)
        pairs = [os.pipe(), os.pipe(), os.pipe()]
        for pr in pairs:
            owned.update(pr)
        child_ends = [pairs[0][0], pairs[1][1], pairs[2][1]]
        mine = [pairs[0][1], pairs[1][0], pairs[2][0]]          # stdin write end, stdout read end, stderr read end
        cs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.append(cs)
        cs.settimeout(L.STEP)
        cs.connect(lt.relay_path)
        try:
            self.B.send_request(cs, json.dumps({"v": 1, "cmd": None, "tty": False}).encode(), child_ends)
        finally:
            for fd in child_ends:
                closefd(fd)
        self.assertTrue(self.pump(lt, lambda: len(lt.b.children) == 1), "the relay was never admitted by the real broker")
        reader = self.B.ReplyReader(cs)
        self.assertEqual(reader.read(L.STEP), {"ok": True})
        self.assertEqual(L.Lines(mine[1]).get(L.STEP), {"up": True})
        rec = next(iter(lt.b.children.values()))
        me = os.getuid()
        self.assertEqual(lt.b.adm.live, {me: {rec.token}})
        return SimpleNamespace(rec=rec, me=me, reader=reader, cs=cs, mine=mine, closefd=closefd)

    def test_relay_finishes_cooperatively_before_worker_collection_then_two_failed_lifetimes_retire_in_sequence(self):
        """Complementary ordering to the case above: the relay completes FIRST (exit 0, token and child gone) while the failed worker's
        adopted descendant is still held; early retirement is refused for the missing failed-worker evidence; only after release+collect
        and the lifetime's own receipt/quiescence/teardown does the outer guard retire. Twice, in one OuterGuard (two-start cap)."""
        done = []
        for lid in ("lt1", "lt2"):
            if done:                                              # successor is built only after the predecessor was fully retired
                prev = done[-1]
                self.assertEqual((prev.b.listener.fileno(), prev.receipts.ls.fileno()), (-1, -1))
            lt = self.relay_lifetime(lid, "fail")
            self.run_failed(lid, "fail", lt=lt)                   # failing worker started through the guard, descendant held + adopted
            res = lt.res
            relay = self.admit_relay(lt)
            rec, me = relay.rec, relay.me
            # (1) cooperative relay completion by the broker while the descendant is STILL held (no probing of reaped pids)
            relay.closefd(relay.mine[0])
            self.assertTrue(self.pump(lt, lambda: not lt.b.children and not lt.b.adm.live), "broker did not complete the relay")
            self.assertEqual(relay.reader.read(L.STEP), {"exit": 0})
            self.assertEqual(L.Lines(relay.mine[1]).get(L.STEP), {"bye": True})
            self.assertIsNone(relay.reader.read(L.STEP))
            self.assertNotIn(rec.pid, lt.b.children)
            self.assertNotIn(rec.token, lt.b.adm.live.get(me, set()))
            self.assertEqual(lt.b.adm.live, {})
            self.assertEqual((len(lt.b.children), len(lt.b.pending), len(lt.b._pst)), (0, 0, 0))
            self.assertEqual(self.ppid(lt.gpid), lt.sup_pid)     # descendant still held and adopted (live, so not reusable)
            self.assertEqual(lt.table.held(), 1)
            self.assertFalse(self.collected(lt))
            # (2) early retirement refused for the missing failed-worker evidence; guard unchanged
            before = (self.guard.held, self.guard.starts, list(self.guard.events))
            ok, why = self.guard.retire(lt, res, teardown=True)
            self.assertFalse(ok)
            self.assertIn("no exact failed_worker_cleanup_observed evidence", why)
            self.assertEqual((self.guard.held, self.guard.starts, list(self.guard.events)), before)
            self.assertIs(self.guard.held, lt)
            self.assertNotEqual((lt.b.listener.fileno(), lt.receipts.ls.fileno()), (-1, -1))   # refusal tore nothing down
            # (3) release + collect, then the lifetime's own independent receipt, exact failed cleanup and quiescence
            self.release_and_collect(lt)
            self.assertTrue(lt.receipts.ok())
            self.assertTrue(lt.table.failed_worker_cleanup_observed(res))
            self.assertEqual((res.outcome, res.cleanup), ("worker_failed", "clean"))
            self.assertIsNone(res.exit_ok)
            self.assertIsNotNone(res.poisoned)
            self.assertEqual(OuterGuard.quiescence(lt), [])
            self.assertEqual(lt.table.held(), 1)
            ok, why = self.guard.retire(lt, res, teardown=True)
            self.assertEqual((ok, why), (True, []))
            self.assertEqual((lt.b.listener.fileno(), lt.receipts.ls.fileno()), (-1, -1))
            self.assertEqual(lt.table.held(), 1)                  # production reservation still poisoned and held
            self.assertIsNotNone(res.poisoned)
            done.append(lt)
        lt1, lt2 = done
        self.assertEqual(self.guard.events, [("start", "lt1"), ("retire", "lt1"), ("start", "lt2"), ("retire", "lt2")])
        self.assertEqual(self.guard.starts, BUDGET)
        self.assertLess(lt1.t_end, lt2.t_start)
        # distinct tables, reservations and receipt channels; both original reservations remain poisoned and held
        self.assertIsNot(lt1.table, lt2.table)
        self.assertIsNot(lt1.res, lt2.res)
        self.assertIsNot(lt1.receipts, lt2.receipts)
        self.assertNotEqual((lt1.receipts.path, lt1.token), (lt2.receipts.path, lt2.token))
        for lt in (lt1, lt2):
            self.assertEqual(lt.table.held(), 1)
            self.assertIsNotNone(lt.res.poisoned)
            self.assertIsNone(lt.res.exit_ok)
        # no third starter
        invoked = []
        self.assertEqual(self.guard.start(self.lifetime("lt3", "ok"), lambda: invoked.append(1)), (None, "budget"))
        self.assertEqual((invoked, self.guard.starts), ([], BUDGET))

    def test_two_failed_lifetimes_turn_over_one_caller_owned_inet_listener(self):
        """MODEL ONLY. Two distinct benign FAILED lifetimes, sequentially, over ONE caller-owned ephemeral 127.0.0.1 listener (same open
        socket and address throughout), one OuterGuard, budget two. Each fresh broker attaches the listener through the unmodified DISABLED
        _candidate_stream_attach_inet, and Guard.start gates every attachment before the real starter can exist. The real poll accepts,
        the real supervisor runs make_worker(fail). Retirement needs the lifetime's own exact receipt + failed_worker_cleanup_observed +
        collection + quiescence; the real Broker.shutdown inside retire(teardown=True) must detach the intake, restore the caller's timeout
        and leave the caller socket open and listening before the successor attaches. No exit code, relay observation or log authorizes
        anything; no numeric pid is probed after a reap. Fixture only: no SSH, no external endpoint, no production wiring."""
        deadline = time.monotonic() + L.GRAND_LIFETIME - 8
        left = lambda: max(0.05, deadline - time.monotonic())
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socks.append(tcp)                                   # owned cleanup registered before any fallible step
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(4)
        tcp.settimeout(2.5)
        addr, fd0 = tcp.getsockname(), tcp.fileno()
        self.assertEqual(addr[0], "127.0.0.1")
        entries, attaches = [], []

        def caller_socket_intact():
            self.assertEqual((tcp.fileno(), tcp.getsockname()), (fd0, addr))
            self.assertEqual(tcp.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)

        def connect():
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.peers.append(c)                                 # registered before connect
            c.settimeout(min(L.STEP, left()))
            c.connect(addr)
            return c

        def attach(lt):
            def real():
                attaches.append(lt.lid)
                inner = self.B.make_supervisor_spawn(make_worker(self.B, lt.receipts.path, lt.token, lt.lid, lt.mode))

                def starter(res, conn, report):
                    lt.res = res
                    entries.append({"lid": lt.lid, "held": lt.table.held(), "guard_held": self.guard.held is lt,
                                    "events": list(self.guard.events), "starts": self.guard.starts,
                                    "others_down": all(o.b._stream is None and o.b.listener.fileno() == -1
                                                       for o in self.lts if o is not lt and o.res is not None)})
                    return inner(res, conn, report)
                lt.b._candidate_stream_attach_inet(tcp, starter)
            return self.guard.start(lt, real)

        lt1, lt2, lt3 = (self.lifetime(n, "fail") for n in ("lt1", "lt2", "lt3"))
        for lt, nxt in ((lt1, lt2), (lt2, lt3)):
            n0 = len(entries)
            self.assertIsNone(lt.b._stream)
            self.assertEqual(tcp.gettimeout(), 2.5)              # original timeout intact before (re)attachment
            caller_socket_intact()
            out, why = attach(lt)
            self.assertEqual((why, attaches[-1]), (None, lt.lid))
            self.assertIs(lt.b._stream, tcp)
            self.assertEqual(len(entries), n0)                   # attaching alone starts nothing
            self.assertEqual(lt.table.held(), 0)
            c = connect()
            lt.peer, lt.lines = c, L.Lines(c.fileno())
            self.assertTrue(self.pump(lt, lambda: len(entries) == n0 + 1, left()), "no real start through the real poll")
            e = entries[-1]
            self.assertEqual((e["lid"], e["held"], e["guard_held"], e["starts"], e["others_down"]), (lt.lid, 1, True, n0 + 1, True))
            self.assertEqual(e["events"][-1], ("start", lt.lid))  # the guard had already admitted this lifetime BEFORE the starter ran
            self.assertTrue(self.pump(lt, lambda: lt.res.supervisor is not None, left()))
            res = lt.res
            lt.sup_pid = res.supervisor.pid
            g = lt.lines.get(L.STEP)["gpid"]
            lt.gpid = g
            self.assertTrue(self.pump(lt, lambda: self.ppid(g) == lt.sup_pid), "descendant not adopted by the supervisor")   # held, so live
            # a second peer while held: closed without a second start
            ln2 = L.Lines(connect().fileno())
            self.assertTrue(self.pump(lt, lambda: ln2.get(0.05) == "eof", left()), "second peer not closed")
            self.assertEqual((len(entries), lt.table.held()), (n0 + 1, 1))
            # early retirement (teardown requested) and the successor are refused while the descendant is held; nothing torn down
            before = (self.guard.held, self.guard.starts, list(self.guard.events))
            ok, why = self.guard.retire(lt, res, teardown=True)
            self.assertFalse(ok)
            self.assertIn("no exact failed_worker_cleanup_observed evidence", why)
            self.assertEqual((self.guard.held, self.guard.starts, list(self.guard.events)), before)
            self.assertIs(lt.b._stream, tcp)
            self.assertNotEqual((lt.b.listener.fileno(), lt.receipts.ls.fileno()), (-1, -1))
            caller_socket_intact()
            invoked = []
            self.assertEqual(self.guard.start(nxt, lambda: invoked.append(1)), (None, "held"))
            self.assertEqual((invoked, self.guard.starts, nxt.res, nxt.b._stream), ([], n0 + 1, None, None))
            self.assertEqual(len(entries), n0 + 1)
            # cooperative descendant release, then this lifetime's OWN exact evidence
            self.release_and_collect(lt)
            self.assertEqual([x["lid"] for x in entries].count(lt.lid), 1)   # exactly one real start for this lifetime
            self.assertTrue(lt.receipts.ok())
            self.assertTrue(lt.table.failed_worker_cleanup_observed(res))
            self.assertEqual((res.outcome, res.cleanup), ("worker_failed", "clean"))
            self.assertIsNone(res.exit_ok)
            self.assertIsNotNone(res.poisoned)
            self.assertEqual(OuterGuard.quiescence(lt), [])
            self.assertEqual(lt.table.held(), 1)                 # production reservation still poisoned and held
            self.assertIs(lt.b._stream, tcp)                     # intake still attached until the real shutdown
            ok, why = self.guard.retire(lt, res, teardown=True)
            self.assertEqual((ok, why), (True, []))
            # the REAL shutdown detached the intake, restored the original timeout and left the caller socket open before reattachment
            self.assertIsNone(lt.b._stream)
            self.assertEqual(tcp.gettimeout(), 2.5)
            caller_socket_intact()
            self.assertEqual((lt.b.listener.fileno(), lt.receipts.ls.fileno()), (-1, -1))
            self.assertEqual(lt.table.held(), 1)
            self.assertIsNotNone(res.poisoned)
        # strict sequence, one start each, same listener throughout, both original reservations poisoned and held
        self.assertEqual(self.guard.events, [("start", "lt1"), ("retire", "lt1"), ("start", "lt2"), ("retire", "lt2")])
        self.assertEqual((self.guard.starts, attaches, [x["lid"] for x in entries]), (BUDGET, ["lt1", "lt2"], ["lt1", "lt2"]))
        self.assertLess(lt1.t_end, lt2.t_start)
        self.assertIsNot(lt1.table, lt2.table)
        self.assertIsNot(lt1.res, lt2.res)
        self.assertNotEqual((lt1.receipts.path, lt1.token), (lt2.receipts.path, lt2.token))
        for lt in (lt1, lt2):
            self.assertEqual(lt.table.held(), 1)
            self.assertTrue(lt.table.is_live(lt.res))
            self.assertIsNotNone(lt.res.poisoned)
            self.assertIsNone(lt.res.exit_ok)
        # third guard start refuses (budget) without invoking the attachment
        invoked = []
        self.assertEqual(self.guard.start(lt3, lambda: invoked.append(1)), (None, "budget"))
        self.assertEqual((invoked, self.guard.starts, lt3.res, lt3.b._stream, len(entries)), ([], BUDGET, None, None, 2))
        caller_socket_intact()
        self.assertLess(time.monotonic(), deadline)

    def test_two_failed_lifetimes_each_serve_a_real_relay_on_one_stable_unix_path_and_one_inet_listener(self):
        """MODEL ONLY. Two successive benign FAILED lifetimes through ONE caller-owned 127.0.0.1 listener, each ALSO serving a real
        cooperative relay on the SAME private Unix pathname inside the fixture's tmp dir. Each lifetime's Broker (and so its Unix listener,
        created by the real Broker._listen) is built on demand INSIDE the guard-admitted starter; the successor's broker/endpoint never
        exists while the predecessor is held. While a relay is still active after worker collection, retirement and the successor refuse and
        the original endpoint stays intact. Only after relay completion + the lifetime's own exact receipt, failed_worker_cleanup_observed,
        collected supervisor and quiescence does the real shutdown tear down and the successor build. No SSH, no production wiring; no exit
        code, relay observation or log authorizes anything; no numeric pid is probed after a reap."""
        deadline = time.monotonic() + L.GRAND_LIFETIME - 8
        left = lambda: max(0.05, deadline - time.monotonic())
        me = os.getuid()
        path = os.path.join(self.tmp, "stable.relay.sock")
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socks.append(tcp)                                   # owned cleanup registered before any fallible step
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(4)
        tcp.settimeout(2.5)
        addr, fd0 = tcp.getsockname(), tcp.fileno()
        entries, attaches, built = [], [], []

        def caller_socket_intact():
            self.assertEqual((tcp.fileno(), tcp.getsockname()), (fd0, addr))
            self.assertEqual(tcp.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)

        def connect_tcp():
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.peers.append(c)                                 # registered before connect
            c.settimeout(min(L.STEP, left()))
            c.connect(addr)
            return c

        def new_lifetime(lid):
            lt = Lifetime(lid, "fail", None, None, self.tmp)     # no broker, table or relay endpoint exists yet
            self.addCleanup(lt.receipts.close)
            return lt

        def attach(lt):
            def real():
                table = self.B.ConnectionReservations(1)
                b = self.B.Broker(path, lambda uid, cmd, tty: [os.path.realpath(sys.executable), "-I", "-c", RELAY_IMAGE],
                                  lambda uid: uid == me, min_uid=0, collector=self.B.SupervisorCollector(table))   # real _listen on `path`
                self.socks.append(b.listener)                    # owned cleanup registered immediately after creation
                self.brokers.append(b)
                lt.b, lt.table, lt.relay_path = b, table, path
                self.lts.append(lt)
                built.append(lt.lid)
                inner = self.B.make_supervisor_spawn(make_worker(self.B, lt.receipts.path, lt.token, lt.lid, lt.mode))

                def starter(res, conn, report):
                    lt.res = res
                    entries.append({"lid": lt.lid, "held": lt.table.held(), "guard_held": self.guard.held is lt,
                                    "events": list(self.guard.events), "starts": self.guard.starts})
                    return inner(res, conn, report)
                attaches.append(lt.lid)
                b._candidate_stream_attach_inet(tcp, starter)
            return self.guard.start(lt, real)

        lt1, lt2, lt3 = (new_lifetime(n) for n in ("lt1", "lt2", "lt3"))
        self.assertFalse(os.path.lexists(path))                  # the stable endpoint is not precreated
        for lt, nxt in ((lt1, lt2), (lt2, lt3)):
            n0 = len(entries)
            self.assertIsNone(lt.b)
            self.assertEqual(tcp.gettimeout(), 2.5)
            caller_socket_intact()
            out, why = attach(lt)
            self.assertEqual((why, attaches[-1], built[-1]), (None, lt.lid, lt.lid))
            self.assertIs(lt.b._stream, tcp)
            st = os.stat(path)
            ident = (st.st_dev, st.st_ino)
            self.assertTrue(__import__("stat").S_ISSOCK(st.st_mode))
            self.assertEqual(len(entries), n0)
            self.assertEqual(lt.table.held(), 0)
            c = connect_tcp()
            lt.peer, lt.lines = c, L.Lines(c.fileno())
            self.assertTrue(self.pump(lt, lambda: len(entries) == n0 + 1, left()), "no real start through the real poll")
            e = entries[-1]
            self.assertEqual((e["lid"], e["held"], e["guard_held"], e["starts"]), (lt.lid, 1, True, n0 + 1))
            self.assertEqual(e["events"][-1], ("start", lt.lid))
            self.assertTrue(self.pump(lt, lambda: lt.res.supervisor is not None, left()))
            res = lt.res
            lt.sup_pid = res.supervisor.pid
            g = lt.lines.get(L.STEP)["gpid"]
            lt.gpid = g
            self.assertTrue(self.pump(lt, lambda: self.ppid(g) == lt.sup_pid), "descendant not adopted by the supervisor")
            # a fresh real relay is admitted on THIS lifetime's broker via the stable pathname
            relay = self.admit_relay(lt)
            rec = relay.rec
            # worker collection + exact evidence arrive while the relay stays active
            self.release_and_collect(lt)
            self.assertTrue(lt.receipts.ok())
            self.assertTrue(lt.table.failed_worker_cleanup_observed(res))
            self.assertEqual((res.outcome, res.cleanup), ("worker_failed", "clean"))
            self.assertIsNone(res.exit_ok)
            self.assertIsNotNone(res.poisoned)
            self.assertEqual(list(lt.b.children.values()), [rec])
            self.assertEqual(lt.b.adm.live, {me: {rec.token}})
            # retirement and the successor refuse; the original endpoint and attachment stay intact
            before = (self.guard.held, self.guard.starts, list(self.guard.events))
            ok, why = self.guard.retire(lt, res, teardown=True)
            self.assertFalse(ok)
            self.assertEqual(sorted(why), ["broker has live relay admissions", "broker still tracks relay children"])
            self.assertEqual((self.guard.held, self.guard.starts, list(self.guard.events)), before)
            invoked = []
            self.assertEqual(self.guard.start(nxt, lambda: invoked.append(1)), (None, "held"))
            self.assertEqual((invoked, nxt.b, nxt.res, len(built)), ([], None, None, n0 + 1))
            st = os.stat(path)
            self.assertEqual((st.st_dev, st.st_ino), ident)
            self.assertNotEqual(lt.b.listener.fileno(), -1)
            self.assertIs(lt.b._stream, tcp)
            self.assertNotEqual(lt.receipts.ls.fileno(), -1)
            caller_socket_intact()
            # cooperative relay completion by the broker itself
            relay.closefd(relay.mine[0])
            self.assertTrue(self.pump(lt, lambda: not lt.b.children and not lt.b.adm.live), "broker did not complete the relay")
            self.assertEqual(relay.reader.read(L.STEP), {"exit": 0})
            self.assertEqual(L.Lines(relay.mine[1]).get(L.STEP), {"bye": True})
            self.assertIsNone(relay.reader.read(L.STEP))
            self.assertEqual(OuterGuard.quiescence(lt), [])
            self.assertEqual(lt.table.held(), 1)
            ok, why = self.guard.retire(lt, res, teardown=True)
            self.assertEqual((ok, why), (True, []))
            # real shutdown: relay listener and receipt listener closed, intake detached, caller socket and timeout restored
            self.assertEqual((lt.b.listener.fileno(), lt.receipts.ls.fileno()), (-1, -1))
            self.assertIsNone(lt.b._stream)
            self.assertEqual(tcp.gettimeout(), 2.5)
            caller_socket_intact()
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.peers.append(probe)
            probe.settimeout(min(L.STEP, left()))
            with self.assertRaises(OSError):                     # the old endpoint no longer serves anything
                probe.connect(path)
            self.assertEqual(lt.table.held(), 1)
            self.assertIsNotNone(res.poisoned)
        lt1_, lt2_ = lt1, lt2
        self.assertEqual(self.guard.events, [("start", "lt1"), ("retire", "lt1"), ("start", "lt2"), ("retire", "lt2")])
        self.assertEqual((self.guard.starts, attaches, built, [x["lid"] for x in entries]), (BUDGET, ["lt1", "lt2"], ["lt1", "lt2"], ["lt1", "lt2"]))
        self.assertLess(lt1_.t_end, lt2_.t_start)
        self.assertIsNot(lt1_.b, lt2_.b)
        self.assertIsNot(lt1_.b.listener, lt2_.b.listener)
        self.assertIsNot(lt1_.table, lt2_.table)
        self.assertIsNot(lt1_.res, lt2_.res)
        for lt in (lt1_, lt2_):
            self.assertEqual(lt.table.held(), 1)
            self.assertTrue(lt.table.is_live(lt.res))
            self.assertIsNotNone(lt.res.poisoned)
            self.assertIsNone(lt.res.exit_ok)
        invoked = []
        self.assertEqual(self.guard.start(lt3, lambda: invoked.append(1)), (None, "budget"))
        self.assertEqual((invoked, self.guard.starts, lt3.b, lt3.res, len(entries)), ([], BUDGET, None, None, 2))
        caller_socket_intact()
        self.assertLess(time.monotonic(), deadline)

    def test_teardown_failure_keeps_guard_held_and_blocks_second_starter(self):
        lt1 = self.run_failed("lt1", "fail")
        self.release_and_collect(lt1)
        res1 = lt1.res
        lt1.b.shutdown = lambda deadline=None: None             # injected failure: the listeners stay open
        lt2 = self.lifetime("lt2", "ok")
        ok, why = self.guard.retire(lt1, res1, teardown=True)
        self.assertFalse(ok)
        self.assertIn("broker listener still open", why)
        self.assertIs(self.guard.held, lt1)
        self.assertEqual(self.guard.events, [("start", "lt1")])  # no retirement event
        invoked = []
        self.assertEqual(self.guard.start(lt2, lambda: invoked.append(1)), (None, "held"))
        self.assertEqual((invoked, self.guard.starts), ([], 1))  # no second starter, bound unchanged
        self.assertEqual(lt1.table.held(), 1)                    # first slot still held
        self.assertIsNotNone(res1.poisoned)

    # ---- negative controls: every one stays held ------------------------------------------------------------------------------------
    def neg(self, mode, expect):
        lt = self.run_failed("n_" + mode, mode)
        self.release_and_collect(lt)
        # the broker evidence IS complete (except for setup/exec cases it is identical): only the independent receipt differs
        self.assertTrue(lt.table.failed_worker_cleanup_observed(lt.res))
        ok, why = self.guard.retire(lt, lt.res)
        self.assertFalse(ok, mode)
        self.assertIn(expect, why)
        self.assertIs(self.guard.held, lt)
        self.assertEqual(lt.table.held(), 1)
        invoked = []
        nxt = self.lifetime("after_" + mode, "ok")
        self.assertEqual(self.guard.start(nxt, lambda: invoked.append(1)), (None, "held"))
        self.assertEqual((invoked, self.guard.starts), ([], 1))

    def test_absent_receipt_stays_held(self):
        self.neg("none", "no exact independent positive worker receipt")

    def test_mismatched_attempt_token_stays_held(self):
        self.neg("wrong_token", "no exact independent positive worker receipt")

    def test_mismatched_lifetime_stays_held(self):
        self.neg("wrong_lifetime", "no exact independent positive worker receipt")

    def test_duplicate_receipt_stays_held(self):
        self.neg("dup", "no exact independent positive worker receipt")

    # ---- single-stream exact-one receipt contract (private fixture streams, benign) ---------------------------------------------------
    def stream(self, lt, chunks, gap=0.0, close=True):
        """Connect to lt's private receipt endpoint (same uid) and send the chunks, optionally leaving the writer open."""
        import threading
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(s.close)
        s.connect(lt.receipts.path)

        def run():
            try:
                for i, c in enumerate(chunks):
                    if i and gap:
                        time.sleep(gap)
                    s.sendall(c)
                if close:
                    s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        return s

    def rec(self, lt, **over):
        m = {"v": 1, "attempt": lt.token, "lifetime": lt.lid, "done": True}
        m.update(over)
        return (json.dumps(m) + "\n").encode()

    def probe(self, chunks, gap=0.0, close=True, window=0.6):
        lt = self.lifetime("p%d" % len(self.lts), "ok")
        self.stream(lt, chunks(lt), gap, close)
        t0 = time.monotonic()
        lt.receipts.drain(window)
        return lt, time.monotonic() - t0

    def test_single_stream_exactly_one_record_then_eof_is_accepted_even_fragmented(self):
        lt, _ = self.probe(lambda lt: [self.rec(lt)])
        self.assertTrue(lt.receipts.ok())
        lt, _ = self.probe(lambda lt: [self.rec(lt)[:7], self.rec(lt)[7:30], self.rec(lt)[30:]], gap=0.05)
        self.assertTrue(lt.receipts.ok(), (lt.receipts.valid, lt.receipts.bad))

    def test_single_stream_second_record_or_trailing_bytes_is_invalid(self):
        for label, mk, gap in (("two records one write", lambda lt: [self.rec(lt) + self.rec(lt)], 0.0),
                               ("second record in a later read", lambda lt: [self.rec(lt), self.rec(lt)], 0.1),
                               ("trailing garbage", lambda lt: [self.rec(lt) + b"x"], 0.0),
                               ("trailing garbage later", lambda lt: [self.rec(lt), b"x"], 0.1),
                               ("blank line after", lambda lt: [self.rec(lt) + b"\n"], 0.0),
                               ("leading bytes", lambda lt: [b"\n" + self.rec(lt)], 0.0)):
            with self.subTest(label):
                lt, _ = self.probe(mk, gap)
                self.assertFalse(lt.receipts.ok(), label)
                self.assertEqual(lt.receipts.valid, [], label)       # the whole stream is rejected, not just its tail
                self.assertTrue(lt.receipts.bad, label)

    def test_single_stream_incomplete_oversize_and_open_writer_are_invalid_and_bounded(self):
        for label, mk, close in (("incomplete then EOF", lambda lt: [self.rec(lt)[:-1]], True),
                                 ("empty stream", lambda lt: [b""], True),
                                 ("oversize", lambda lt: [b"a" * 4096 + b"\n"], True),
                                 ("valid record but writer left open", lambda lt: [self.rec(lt)], False),
                                 ("incomplete and writer left open", lambda lt: [self.rec(lt)[:10]], False),
                                 ("no newline, open", lambda lt: [b"a" * 300], False)):
            with self.subTest(label):
                lt, dt = self.probe(mk, close=close, window=0.5)
                self.assertFalse(lt.receipts.ok(), label)
                self.assertEqual(lt.receipts.valid, [], label)
                self.assertTrue(lt.receipts.bad, label)
                self.assertLess(dt, 0.9, "drain must end at its absolute deadline, reads and teardown included: " + label)

    def test_stalled_writer_does_not_starve_a_valid_stream_and_deadline_holds(self):
        lt = self.lifetime("starve", "ok")
        self.stream(lt, [b"{"], close=False)                       # accepted first, never completes
        self.stream(lt, [self.rec(lt)])
        t0 = time.monotonic()
        lt.receipts.drain(0.5)
        self.assertLess(time.monotonic() - t0, 0.9)
        self.assertEqual(len(lt.receipts.valid), 1)
        self.assertEqual(len(lt.receipts.bad), 1)
        self.assertFalse(lt.receipts.ok())                         # the invalid stream still poisons the evidence

    def test_invalid_single_stream_evidence_keeps_guard_held_despite_completed_cleanup(self):
        for label, mk, close in (("trailing record", lambda lt: [self.rec(lt) + self.rec(lt)], True),
                                 ("open writer", lambda lt: [self.rec(lt)], False)):
            with self.subTest(label):
                self.guard = OuterGuard(self.lts)
                tag = label.replace(" ", "_")
                lt = self.run_failed("g_" + tag, "none")           # no genuine receipt: only the rogue stream exists
                self.stream(lt, mk(lt), close=close)
                self.release_and_collect(lt)
                self.assertTrue(lt.table.failed_worker_cleanup_observed(lt.res))   # cleanup fully evidenced
                self.assertEqual(lt.res.cleanup, "clean")
                ok, why = self.guard.retire(lt, lt.res)
                self.assertFalse(ok, label)
                self.assertIn("no exact independent positive worker receipt", why)
                self.assertIs(self.guard.held, lt)
                invoked = []
                nxt = self.lifetime("after_g_" + tag, "ok")
                self.assertEqual(self.guard.start(nxt, lambda: invoked.append(1)), (None, "held"))
                self.assertEqual(invoked, [])

    def test_setup_and_exec_failure_stay_held(self):
        self.neg("setup_fail", "no exact independent positive worker receipt")
        self.new_broker(1)
        self.guard = OuterGuard(self.lts)
        self.neg("exec_fail", "no exact independent positive worker receipt")

    def test_receipt_without_collection_stays_held(self):
        lt = self.run_failed("n_nocollect", "fail")
        lt.receipts.drain()
        self.assertTrue(lt.receipts.ok())
        for _ in range(20):
            lt.b.poll(0.02)
        ok, why = self.guard.retire(lt, lt.res)
        self.assertFalse(ok)
        self.assertIn("no exact failed_worker_cleanup_observed evidence", why)
        self.assertIs(self.guard.held, lt)

    def test_evidence_without_receipt_reproduced_by_wait_alone_stays_held(self):
        lt = self.run_failed("n_wait", "none")
        self.release_and_collect(lt)
        time.sleep(0.3)                                  # waiting changes nothing
        lt.receipts.drain(0.2)
        ok, why = self.guard.retire(lt, lt.res)
        self.assertFalse(ok)
        self.assertIs(self.guard.held, lt)

    def test_stale_and_foreign_events_touch_nothing(self):
        lt1 = self.run_failed("s1", "fail")
        self.release_and_collect(lt1)
        ok, _ = self.guard.retire(lt1, lt1.res)
        self.assertTrue(ok)
        lt2 = self.run_failed("s2", "fail")
        # events for lt1's reservation replayed into lt2's table, and lt2's into lt1's: ValueError, no state change
        with self.assertRaises(ValueError):
            lt2.table.supervisor_exit(lt1.res, lt1.res.supervisor, self.B.SUP_WORKER_FAILED << 8)
        with self.assertRaises(ValueError):
            lt2.table.terminal_report(lt1.res, lt1.res.supervisor, {"terminal": True, "clean": True, "remaining_children": 0})
        with self.assertRaises(ValueError):
            lt1.table.channel_eof(lt2.res, lt2.res.supervisor)
        self.assertEqual((lt2.res.outcome, lt2.res.cleanup, lt2.res.poisoned), (None, None, None))
        # lt1's (stale, already retired) receipt does not satisfy lt2: different token + lifetime
        lt2.receipts.valid = list(lt1.receipts.valid)
        ok, why = self.guard.retire(lt2, lt2.res)
        self.assertFalse(ok)
        self.assertIn("no exact independent positive worker receipt", why)
        self.assertIs(self.guard.held, lt2)
        self.assertEqual(self.guard.starts, 2)
        # lt2's own exact receipt (still in the channel backlog) arrives with its own evidence
        lt2.receipts.valid = []
        self.release_and_collect(lt2)
        self.assertTrue(lt2.receipts.ok())
        ok, why = self.guard.retire(lt2, lt2.res)
        self.assertEqual((ok, why), (True, []))


class QuiescenceModel(unittest.TestCase):
    """Deterministic, no-fork unit cases of OuterGuard's broker-quiescence condition with minimal fake broker state (not Linux-gated)."""

    class Fake:
        pass

    def mk(self, **over):
        table = self.Fake()
        b = self.Fake()
        b.collector = self.Fake(); b.collector.table = table
        b.children, b.pending, b._pst = {}, {}, {}
        b.adm = self.Fake(); b.adm.live = {}
        b._stop = False
        for k, v in over.items():
            setattr(b, k, v)
        lt = self.Fake(); lt.b, lt.table, lt.lid = b, table, "q"
        return lt

    def test_quiescent_positive(self):
        self.assertEqual(OuterGuard.quiescence(self.mk()), [])

    def test_each_condition_in_isolation_and_composite(self):
        adm = self.Fake(); adm.live = {20001: {object()}}
        cases = {"children": ({"children": {1: object()}}, "relay children"), "pending": ({"pending": {object(): 1.0}}, "pending or partial"),
                 "pst": ({"_pst": {object(): object()}}, "pending or partial"), "adm": ({"adm": adm}, "live relay admissions"),
                 "stop": ({"_stop": True}, "stop requested")}
        for label, (over, text) in cases.items():
            with self.subTest(label):
                why = OuterGuard.quiescence(self.mk(**over))
                self.assertEqual(len(why), 1, why)
                self.assertIn(text, why[0])
        lost = self.mk(adm=adm, _stop=True)             # _lose_relay: child removed, admission retained, broker stopped
        self.assertEqual(len(OuterGuard.quiescence(lost)), 2)

    def test_missing_or_foreign_evidence_fails_closed(self):
        lt = self.mk(); lt.b = None
        self.assertTrue(OuterGuard.quiescence(lt))
        lt = self.mk(); lt.b.collector = None
        self.assertTrue(OuterGuard.quiescence(lt))
        lt = self.mk(); lt.b.collector.table = self.Fake()          # foreign table
        self.assertIn("collector table is not this lifetime's own table", OuterGuard.quiescence(lt))
        lt = self.mk(); del lt.b.adm
        self.assertIn("broker state unreadable", OuterGuard.quiescence(lt))

    def test_refusal_for_failed_and_clean_leaves_guard_held_and_blocks_next(self):
        for kind in ("failed", "clean"):
            for over in ({"children": {1: 1}}, {"_stop": True}):
                with self.subTest(kind=kind, over=tuple(over)):
                    g = OuterGuard([]); lt = self.mk(**over)
                    self.assertEqual(g.start(lt, lambda: "r"), ("r", None))
                    before = (g.starts, list(g.events))
                    ok, why = g.retire(lt, object(), kind)
                    self.assertFalse(ok)
                    self.assertTrue(why and all("broker" in w for w in why), why)
                    self.assertIs(g.held, lt)
                    self.assertEqual((g.starts, g.events), before)
                    called = []
                    self.assertEqual(g.start(self.mk(), lambda: called.append(1)), (None, "held"))
                    self.assertEqual(called, [])

    def test_quiescent_lifetime_is_not_retired_by_quiescence_alone(self):
        # positive quiescence only removes this one refusal; ownership/release still need the full evidence (real Linux cases)
        for kind in ("failed", "clean"):
            g = OuterGuard([]); lt = self.mk(); lt.res = None
            g.start(lt, lambda: "r")
            self.assertEqual(OuterGuard.quiescence(lt), [])
            self.assertIs(g.held, lt)


for _n in dir(L.LibrarySupervisorHandoff):
    if _n.startswith("test") and _n not in TwoSequentialWorkersOneSlot.__dict__:
        setattr(TwoSequentialWorkersOneSlot, _n, None)           # inherited scenarios are not re-run here


if __name__ == "__main__":
    unittest.main()
