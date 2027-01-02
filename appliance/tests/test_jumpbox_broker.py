"""#83 step 2: the (uninstalled) front admission broker `jumpbox/image/hoss_broker.py`.

Benign library-level tests: real Unix sockets with real SO_PEERCRED, real descriptors, real owned children (sleep/cat/sh only).
NOT proved here (needs lead's pinned-image/root test): root/UID separation between caller, broker and transport uid; PID-1 private
namespace teardown on broker death; PR_SET_PDEATHSIG ordering after setuid; real OpenSSH transport. Same-uid fixtures cannot prove those.
"""
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from helpers import ROOT

JB = os.path.join(ROOT, "jumpbox")
SRC = os.path.join(JB, "image", "hoss_broker.py")
_spec = importlib.util.spec_from_file_location("hoss_broker", SRC)
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        return "Z" not in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False


class AdmissionTable(unittest.TestCase):
    def test_per_peer_and_identity_caps(self):
        a = B.Admission(4, 8)
        toks = [object() for _ in range(5)]
        self.assertEqual([a.try_admit(1, t) for t in toks[:4]], [None] * 4)
        self.assertEqual(a.try_admit(1, toks[4]), "busy")
        a.release(1, toks[0])
        self.assertIsNone(a.try_admit(1, toks[4]))
        for u in range(2, 9):
            self.assertIsNone(a.try_admit(u, object()))
        self.assertEqual(len(a.live), 8)
        self.assertEqual(a.try_admit(99, object()), "identities")
        self.assertNotIn(99, a.live)

    def test_production_defaults_eight_peers_by_four_tokens_bookkeeping(self):
        """Bookkeeping only (real Admission table, in memory): not a claim about enforced connection limits or runtime headroom."""
        a = B.Admission()
        self.assertEqual((a.per_peer, a.identities, B.MAX_PER_PEER, B.MAX_IDENTITIES), (4, 8, 4, 8))
        uids = [20001 + i for i in range(8)]
        toks = {u: [] for u in uids}

        def snapshot():
            return {u: set(s) for u, s in a.live.items()}

        def check():
            self.assertEqual(set(a.live), {u for u in uids if toks[u]})
            for u in uids:
                self.assertEqual(a.live.get(u, set()), set(toks[u]), u)
                self.assertEqual(a.count(u), len(toks[u]), u)

        for _round in range(4):                       # round-robin: every peer gets its n-th token before any gets its (n+1)-th
            for u in uids:
                t = object()
                self.assertIsNone(a.try_admit(u, t))
                toks[u].append(t)
                check()
        self.assertTrue(all(len(toks[u]) == 4 for u in uids))
        self.assertEqual(sum(len(s) for s in a.live.values()), 32)
        full = snapshot()
        for u in uids:                                # every fifth is busy and changes nothing
            self.assertEqual(a.try_admit(u, object()), "busy")
            self.assertEqual(snapshot(), full)
        self.assertEqual(a.try_admit(30001, object()), "identities")   # a ninth identity is refused without mutation
        self.assertNotIn(30001, a.live)
        self.assertEqual(snapshot(), full)
        check()

        # release and replace one token of one peer
        u0, u1 = uids[0], uids[1]
        old = toks[u0].pop(0)
        a.release(u0, old)
        check()
        self.assertEqual(a.count(u0), 3)
        self.assertEqual(a.count(u1), 4)
        new = object()
        self.assertIsNone(a.try_admit(u0, new))
        toks[u0].append(new)
        check()
        self.assertEqual(a.try_admit(u0, object()), "busy")
        before = snapshot()
        a.release(u0, old)                            # stale duplicate release of an already-released token
        self.assertEqual(snapshot(), before)
        self.assertIn(new, a.live[u0])
        a.release(u1, new)                            # wrong-peer release of a token that belongs to another peer
        a.release(u0, toks[u1][0])
        self.assertEqual(snapshot(), before)
        a.release(99999, new)                         # unknown peer
        self.assertEqual(snapshot(), before)
        self.assertEqual(a.try_admit(u0, object()), "busy")
        self.assertEqual(a.try_admit(30001, object()), "identities")
        check()

        # drain one entire peer, then its identity slot is reusable by a new identity; the old peer cannot rejoin while 8 are live
        for t in list(toks[u1]):
            a.release(u1, t)
            toks[u1].remove(t)
            check()
        self.assertNotIn(u1, a.live)
        self.assertEqual(len(a.live), 7)
        self.assertEqual(a.count(u1), 0)
        newcomer = 30001
        nt = []
        for _ in range(4):
            t = object()
            self.assertIsNone(a.try_admit(newcomer, t))
            nt.append(t)
        self.assertEqual(a.live[newcomer], set(nt))
        self.assertEqual(len(a.live), 8)
        self.assertEqual(a.try_admit(newcomer, object()), "busy")
        self.assertEqual(a.try_admit(u1, object()), "identities")      # the drained peer must wait for a free slot
        self.assertNotIn(u1, a.live)
        for u in uids[2:] + [u0]:                                      # other peers untouched by the swap
            self.assertEqual(a.live[u], set(toks[u]), u)

        # drain everything to empty
        toks[newcomer] = nt
        for u in [u for u in toks if toks[u]]:
            for t in list(toks[u]):
                a.release(u, t)
                toks[u].remove(t)
        self.assertEqual(a.live, {})
        self.assertEqual([a.count(u) for u in uids + [newcomer]], [0] * 9)
        self.assertIsNone(a.try_admit(u1, object()))                    # table is fully reusable afterwards


class Schema(unittest.TestCase):
    def test_valid_and_forged_messages(self):
        ok = lambda m: B.validate_message(json.dumps(m).encode())
        self.assertEqual(ok({"v": 1, "cmd": None, "tty": False}), (None, False, None))
        self.assertEqual(ok({"v": 1, "cmd": "id", "tty": True}), ("id", True, None))
        for bad in ({"v": 1, "cmd": None, "tty": False, "uid": 20001}, {"v": 1, "cmd": None, "tty": False, "target": "x"},
                    {"v": 1, "cmd": None}, {"v": 2, "cmd": None, "tty": False}, {"v": True, "cmd": None, "tty": False},
                    {"v": 1, "cmd": 5, "tty": False}, {"v": 1, "cmd": None, "tty": 1}, {"v": 1, "cmd": "a\0b", "tty": False},
                    {"v": 1, "cmd": "x" * (B.MAX_CMD + 1), "tty": False}, [], "x", None):
            self.assertIsNotNone(ok(bad)[2], bad)
        self.assertEqual(B.validate_message(b"x" * (B.MAX_REQUEST + 1))[2], "too_large")
        self.assertEqual(B.validate_message(b"{not json")[2], "bad_message")
        self.assertEqual(B.validate_message(b"[" * 100000)[2] in ("bad_message", "too_large"), True)


class PeerCredentials(unittest.TestCase):
    def test_unsigned_kernel_uid_round_trips_the_full_admitted_range(self):
        import struct
        # This is a wire-format fixture, not a kernel credential claim. Supply
        # the Linux option number on non-Linux test hosts; Live covers real sockets.
        with mock.patch.object(B.socket, "SO_PEERCRED", getattr(socket, "SO_PEERCRED", 17), create=True):
            for uid in (20001, 2147483647, 2147483648, 3000000000, 3999999999):
                with self.subTest(uid=uid):
                    conn = mock.Mock()
                    conn.getsockopt.return_value = struct.pack("iII", 1234, uid, uid)
                    self.assertEqual(B.peer_uid(conn), uid)
                    conn.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)


class Live(unittest.TestCase):
    """A broker running in a thread on a socket under a private temp dir; transport = controlled sleep/cat/sh executables."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-broker-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.sock = os.path.join(self.t, "b.sock")
        self.me = os.getuid()
        self.script = ["/bin/sleep", "60"]
        self.broker = None
        self.th = None
        self.socks = []
        self.addCleanup(self.teardown)
        self.seen = []

    def start(self, allowed=None, **kw):
        def argv_for(uid, cmd, tty):
            self.seen.append((uid, cmd, tty))
            return list(self.script)
        kw.setdefault("grace", 1.0)
        self.broker = B.Broker(self.sock, argv_for, allowed or (lambda u: u == self.me), min_uid=0, **kw)
        self.th = threading.Thread(target=self.broker.run, daemon=True)
        self.th.start()

    def teardown(self):
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass
        if self.broker:
            self.broker.stop()
            self.th.join(timeout=20)

    def fds3(self):
        pairs = [os.pipe(), os.pipe(), os.pipe()]
        # transport side: stdin read end, stdout/stderr write ends; test keeps the other ends
        child = [pairs[0][0], pairs[1][1], pairs[2][1]]
        mine = [pairs[0][1], pairs[1][0], pairs[2][0]]
        return child, mine

    def open_session(self, cmd=None, tty=False):
        child, mine = self.fds3()
        try:
            s, rep = B.request(self.sock, cmd, tty, child)
        finally:
            for fd in child:
                os.close(fd)
        self.socks.append(s)
        return s, rep, mine

    def wait_for(self, pred, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if pred():
                return True
            time.sleep(0.05)
        return False

    def pids(self):
        return sorted(self.broker.children)

    # -- identity / schema over the real socket -------------------------------------------------------------------------------
    def test_peer_identity_comes_from_so_peercred_and_unlisted_uid_is_denied(self):
        self.start(allowed=lambda u: u == self.me + 12345)
        s, rep, mine = self.open_session()
        self.assertEqual(rep, {"error": "denied"})
        self.assertEqual(self.seen, [])
        self.assertEqual(self.broker.children, {})
        os.close  # descriptors we kept are plain pipe ends; close them
        for fd in mine:
            os.close(fd)

    def test_forged_fields_and_bad_shapes_are_rejected_without_spawning(self):
        self.start()
        for raw in (json.dumps({"v": 1, "cmd": None, "tty": False, "uid": 0}).encode(),
                    json.dumps({"v": 1, "cmd": None, "tty": False, "pid": 1, "target": "evil"}).encode(),
                    b"{broken", b"x" * (B.MAX_REQUEST + 1)):
            child, mine = self.fds3()
            try:
                s, rep = B.request(self.sock, None, False, child, raw=raw)
            finally:
                for fd in child + mine:
                    os.close(fd)
            s.close()
            self.assertIn("error", rep, raw[:20])
        self.assertEqual(self.seen, [])
        self.assertEqual(self.broker.children, {})

    def test_wrong_descriptor_counts_are_rejected_and_closed(self):
        self.start()
        for n in (0, 1, 2, 4, 5):
            ps = [os.pipe() for _ in range(max(n, 1))]
            fds = [p[0] for p in ps][:n]
            before = len(os.listdir("/proc/self/fd"))
            try:
                if n == 0:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.connect(self.sock)
                    s.send(json.dumps({"v": 1, "cmd": None, "tty": False}).encode())
                    rep = B.read_reply(s)
                else:
                    s, rep = B.request(self.sock, None, False, fds)
            finally:
                s.close()
            self.assertIn("error", rep, n)
            for p in ps:
                for fd in p:
                    os.close(fd)
            # the broker must not have leaked the received descriptors into its own table
            self.assertTrue(self.wait_for(lambda: len(os.listdir("/proc/self/fd")) <= before + 2), n)
        self.assertEqual(self.seen, [])

    def test_pending_connections_are_bounded_and_time_out(self):
        self.start()
        idle = []
        for _ in range(B.MAX_PENDING + 6):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(self.sock)
            idle.append(s)
            self.socks.append(s)
        self.assertTrue(self.wait_for(lambda: len(self.broker.pending) <= B.MAX_PENDING))
        old = B.PENDING_TIMEOUT
        self.assertTrue(self.wait_for(lambda: len(self.broker.pending) == 0, timeout=B.PENDING_TIMEOUT + 10), "pending conns never expired")
        self.assertEqual(old, B.PENDING_TIMEOUT)

    # -- transport I/O, exit status -------------------------------------------------------------------------------------------
    def test_descriptors_reach_the_owned_child_and_exit_status_is_returned(self):
        self.script = ["/bin/sh", "-c", "cat; echo err >&2; exit 7"]
        self.start()
        s, rep, mine = self.open_session(cmd="whatever with spaces; $(id)", tty=False)
        self.assertEqual(rep, {"ok": True})
        self.assertEqual(self.seen, [(self.me, "whatever with spaces; $(id)", False)])
        os.write(mine[0], b"hello\n")
        os.close(mine[0])
        self.assertEqual(os.read(mine[1], 100), b"hello\n")
        end = B.read_reply(s)
        self.assertEqual(end, {"exit": 7})
        self.assertEqual(os.read(mine[2], 100), b"err\n")
        self.assertTrue(self.wait_for(lambda: self.broker.adm.count(self.me) == 0))
        for fd in mine[1:]:
            os.close(fd)

    # -- admission lifetime -----------------------------------------------------------------------------------------------------
    def test_four_held_fifth_refused_then_slot_returns_only_after_child_is_gone(self):
        self.start()
        held = [self.open_session() for _ in range(4)]
        for _, rep, _m in held:
            self.assertEqual(rep, {"ok": True})
        pids = self.pids()
        self.assertEqual(len(pids), 4)
        s5, rep5, m5 = self.open_session()
        self.assertEqual(rep5, {"error": "busy"})
        self.assertEqual(self.broker.adm.count(self.me), 4)
        for p in pids:
            self.assertTrue(alive(p))
        # a client "release"-looking message is ignored: still 4, all alive
        held[0][0].send(b'{"release": true}\n')
        time.sleep(0.5)
        self.assertEqual(self.broker.adm.count(self.me), 4)
        # client EOF cancels exactly that transport; the slot returns only after the child is reaped
        victim = pids[0]
        held[1][0].close()
        gone = [p for p in pids if not self.wait_for(lambda p=p: alive(p), 0.01)]
        self.assertTrue(self.wait_for(lambda: self.broker.adm.count(self.me) == 3))
        dead = [p for p in pids if not alive(p)]
        self.assertEqual(len(dead), 1, (pids, dead))
        for p in set(pids) - set(dead):
            self.assertTrue(alive(p), "unrelated transport was terminated")
        s6, rep6, m6 = self.open_session()
        self.assertEqual(rep6, {"ok": True})
        for m in [m5, m6] + [h[2] for h in held]:
            for fd in m:
                try:
                    os.close(fd)
                except OSError:
                    pass
        del victim, gone

    def test_disconnect_does_not_release_until_a_term_ignoring_transport_is_gone(self):
        self.script = ["/bin/sh", "-c", "trap '' TERM; while :; do sleep 0.2; done"]
        self.start(grace=1.5)
        s, rep, mine = self.open_session()
        self.assertEqual(rep, {"ok": True})
        (pid,) = self.pids()
        time.sleep(0.5)
        s.close()
        time.sleep(0.5)
        self.assertTrue(alive(pid), "transport must outlive the disconnect until escalation")
        self.assertEqual(self.broker.adm.count(self.me), 1, "slot released before the owned child exited")
        self.assertTrue(self.wait_for(lambda: not alive(pid), 15))
        self.assertTrue(self.wait_for(lambda: self.broker.adm.count(self.me) == 0))
        for fd in mine:
            os.close(fd)

    def test_shutdown_terminates_only_owned_children(self):
        self.start()
        unrelated = subprocess.Popen(["/bin/sleep", "60"])
        self.addCleanup(lambda: (unrelated.kill(), unrelated.wait()))
        a, ra, ma = self.open_session()
        b, rb, mb = self.open_session()
        pids = self.pids()
        self.assertEqual(len(pids), 2)
        self.broker.stop()
        self.th.join(timeout=20)
        self.assertFalse(self.th.is_alive())
        for p in pids:
            self.assertTrue(self.wait_for(lambda p=p: not alive(p), 5))
        self.assertEqual(self.broker.children, {})
        self.assertIsNone(unrelated.poll(), "an unrelated process was terminated")
        for m in (ma, mb):
            for fd in m:
                os.close(fd)

    def test_group_leftovers_are_removed_when_the_leader_exits(self):
        marker = os.path.join(self.t, "grandchild.pid")
        self.script = ["/bin/sh", "-c", f"sleep 61 & echo $! > {marker}; exit 0"]
        self.start()
        s, rep, mine = self.open_session()
        self.assertEqual(B.read_reply(s), {"exit": 0})
        gc = int(open(marker).read())
        self.assertTrue(self.wait_for(lambda: not alive(gc), 5), "group member survived the transport leader")
        for fd in mine:
            os.close(fd)


class _FailFirstSpawn(B.Broker):
    """Fixture broker: the FIRST _spawn raises one synchronous OSError before any child exists; later spawns are the real ones."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.spawn_calls = 0
        self.held_at_failure = None

    def _spawn(self, uid, cmd, tty, fds):
        self.spawn_calls += 1
        if self.spawn_calls == 1:
            self.held_at_failure = (self.adm.count(uid), len(self.children))
            raise OSError("injected spawn failure")
        return super()._spawn(uid, cmd, tty, fds)


class SpawnFailedRollback(unittest.TestCase):
    """Post-admit, pre-child spawn_failed rollback through the real request path (own fixture; Live's tests are not inherited).

    Component-level only: it does not prove headroom, resource limits or close any admission finding."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-spawnfail-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.sock = os.path.join(self.t, "b.sock")
        self.me = os.getuid()
        self.socks, self.fds = [], []
        self.broker = self.th = None
        self.addCleanup(self.teardown)

    def teardown(self):
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass
        if self.broker:
            self.broker.stop()
            self.th.join(timeout=20)

    def wait_for(self, pred, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if pred():
                return True
            time.sleep(0.05)
        return False

    def request(self):
        """One ordinary owned request; returns (socket, reply, our ends of the three pipes, the child-side ends already closed by us)."""
        pairs = [os.pipe(), os.pipe(), os.pipe()]
        child = [pairs[0][0], pairs[1][1], pairs[2][1]]
        mine = [pairs[0][1], pairs[1][0], pairs[2][0]]
        self.fds.extend(mine)
        try:
            s, rep = B.request(self.sock, None, False, child)
        finally:
            for fd in child:
                os.close(fd)
        self.socks.append(s)
        return s, rep, mine

    def test_spawn_failure_rolls_back_token_pending_child_and_descriptors(self):
        self.broker = _FailFirstSpawn(self.sock, lambda uid, cmd, tty: ["/bin/sleep", "60"], lambda u: u == self.me,
                                      min_uid=0, grace=1.0, per_peer=1)
        self.th = threading.Thread(target=self.broker.run, daemon=True)
        self.th.start()

        s1, rep1, mine1 = self.request()
        self.assertEqual(rep1, {"error": "spawn_failed"})
        # the injection point really ran after admission and before any child: one token held, no child
        self.assertEqual(self.broker.spawn_calls, 1)
        self.assertEqual(self.broker.held_at_failure, (1, 0))
        # nothing stale remains
        self.assertTrue(self.wait_for(lambda: self.broker.adm.count(self.me) == 0 and not self.broker.adm.live), "token not released")
        self.assertEqual(self.broker.children, {})
        self.assertTrue(self.wait_for(lambda: not self.broker.pending), "pending connection left behind")
        # owned pipe ends released: with the child-side ends closed by us and the broker's copies closed, the stdout/stderr read
        # ends see EOF and writing to stdin hits a broken pipe (bounded polling, nonblocking)
        for fd in mine1:
            os.set_blocking(fd, False)

        def released():
            for fd in (mine1[1], mine1[2]):
                try:
                    if os.read(fd, 1) != b"":
                        return False
                except BlockingIOError:
                    return False
            try:
                os.write(mine1[0], b"x")
            except BrokenPipeError:
                return True
            except BlockingIOError:
                return False
            return False
        self.assertTrue(self.wait_for(released, 10), "broker kept a received descriptor after spawn_failed")

        # capacity (per_peer=1) is reusable by the next ordinary request, which spawns for real
        s2, rep2, mine2 = self.request()
        self.assertEqual(rep2, {"ok": True})
        self.assertEqual(self.broker.spawn_calls, 2)
        self.assertEqual(self.broker.adm.count(self.me), 1)
        self.assertEqual(len(self.broker.children), 1)
        pid = next(iter(self.broker.children))
        s2.close()      # client EOF cancels the owned transport; it must be reaped and the slot freed
        self.assertTrue(self.wait_for(lambda: not alive(pid), 10), "owned transport survived client EOF")
        self.assertTrue(self.wait_for(lambda: self.broker.adm.count(self.me) == 0 and self.broker.children == {}), "slot not released")


class MainEntry(unittest.TestCase):
    def test_main_takes_no_arguments_and_refuses_outside_pid1(self):
        r = subprocess.run([sys.executable, "-I", SRC, "--socket", "/tmp/x"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 64, r.stderr)
        env = dict(os.environ, SOCK_PATH="/tmp/x", RELAY_DIR="/tmp", TRANSPORT_UID="0")
        r = subprocess.run([sys.executable, "-I", SRC], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 78, r.stderr)        # this test process is not PID 1 of a private namespace
        self.assertIn("PID 1", r.stderr)

    DISABLED = "_candidate_stream_attach_inet"

    @classmethod
    def inet_violations(cls, src):
        """Strict AST check (list of violations, empty = ok): exactly ONE socket.AF_INET use in the module, as the third argument of
        self._stream_register(s, starter, socket.AF_INET) inside Broker.<DISABLED>; no in-module call/reference to that method; the
        default Broker._stream_attach registers AF_UNIX; every socket.socket(...) constructor is AF_UNIX."""
        import ast
        tree = ast.parse(src)
        bad = []

        def is_sock(n, attr):
            return isinstance(n, ast.Attribute) and n.attr == attr and isinstance(n.value, ast.Name) and n.value.id == "socket"
        broker = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Broker"]
        if len(broker) != 1:
            return ["Broker class not found exactly once"]
        meths = {n.name: n for n in broker[0].body if isinstance(n, ast.FunctionDef)}
        disabled = meths.get(cls.DISABLED)
        if disabled is None:
            return ["disabled method missing"]
        inets = [n for n in ast.walk(tree) if is_sock(n, "AF_INET") or (isinstance(n, ast.Name) and n.id == "AF_INET")]
        if len(inets) != 1:
            bad.append("expected exactly one AF_INET use, found %d" % len(inets))
        ok_calls = [c for c in ast.walk(disabled) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                    and c.func.attr == "_stream_register" and isinstance(c.func.value, ast.Name) and c.func.value.id == "self"
                    and len(c.args) == 4 and not c.keywords and is_sock(c.args[2], "AF_INET")
                    and all(isinstance(a, ast.Name) for a in (c.args[0], c.args[1], c.args[3]))
                    and [c.args[0].id, c.args[1].id, c.args[3].id] == ["s", "starter", "admission"]]
        if len(ok_calls) != 1 or not (inets and any(inets[0] is c.args[2] for c in ok_calls)):
            bad.append("the single AF_INET use is not the third argument of self._stream_register(s, starter, socket.AF_INET, admission) "
                       "in the disabled method")
        # no in-module call/reference (attribute, name, getattr/string constant) outside the definition itself
        inside = {id(n) for n in ast.walk(disabled)}
        for n in ast.walk(tree):
            if id(n) in inside:
                continue
            if (isinstance(n, ast.Attribute) and n.attr == cls.DISABLED) or (isinstance(n, ast.Name) and n.id == cls.DISABLED) \
                    or (isinstance(n, ast.Constant) and isinstance(n.value, str) and cls.DISABLED in n.value):
                bad.append("disabled method is referenced outside its definition (line %d)" % getattr(n, "lineno", 0))
        att = meths.get("_stream_attach")
        regs = [c for c in ast.walk(att) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                and c.func.attr == "_stream_register"] if att else []
        if (len(regs) != 1 or len(regs[0].args) != 4 or regs[0].keywords or not is_sock(regs[0].args[2], "AF_UNIX")
                or not all(isinstance(a, ast.Name) for a in (regs[0].args[0], regs[0].args[1], regs[0].args[3]))
                or [regs[0].args[0].id, regs[0].args[1].id, regs[0].args[3].id] != ["s", "starter", "admission"]):
            bad.append("_stream_attach must register exactly (s, starter, socket.AF_UNIX, admission) only")
        for c in ast.walk(tree):
            if isinstance(c, ast.Call) and is_sock(c.func, "socket"):
                if not c.args or not is_sock(c.args[0], "AF_UNIX"):
                    bad.append("socket constructor not AF_UNIX (line %d)" % c.lineno)
        return bad

    def test_inet_regression_negative_controls(self):
        s = open(SRC).read()
        self.assertEqual(self.inet_violations(s), [])
        extra = s + "\n_X = socket.AF_INET\n"
        self.assertTrue(self.inet_violations(extra))
        startup = s.replace("                self._stream_attach(stream_listener, stream_starter, stream_admission)",
                            "                self._candidate_stream_attach_inet(stream_listener, stream_starter, stream_admission)", 1)
        self.assertNotEqual(startup, s)
        self.assertTrue(self.inet_violations(startup))
        inet_ctor = s.replace("s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)", "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)", 1)
        self.assertNotEqual(inet_ctor, s)
        self.assertTrue(self.inet_violations(inet_ctor))
        unix_call = "self._stream_register(s, starter, socket.AF_UNIX, admission)"
        inet_call = "self._stream_register(s, starter, socket.AF_INET, admission)"
        wrong = s.replace(unix_call, inet_call, 1)
        self.assertNotEqual(wrong, s)
        self.assertTrue(self.inet_violations(wrong))
        # lost / replaced admission forwarding at either call site
        for old, new in ((unix_call, "self._stream_register(s, starter, socket.AF_UNIX, None)"),
                         (unix_call, "self._stream_register(s, starter, socket.AF_UNIX)"),
                         (unix_call, "self._stream_register(s, starter, socket.AF_UNIX, admission=admission)"),
                         (inet_call, "self._stream_register(s, starter, socket.AF_INET, None)"),
                         (inet_call, "self._stream_register(s, starter, socket.AF_INET)"),
                         (inet_call, "self._stream_register(s, starter, socket.AF_INET, admission=admission)")):
            mut = s.replace(old, new, 1)
            self.assertNotEqual(mut, s, new)
            self.assertTrue(self.inet_violations(mut), new)

    def test_fixed_constants_no_overrides_and_not_installed(self):
        s = open(SRC).read()
        for c in ('CONTROL_ROOT = "/run/hoss/front"', 'SOCK_PATH = SOCK_DIR + "/broker.sock"', 'SSH_BIN = "/usr/bin/ssh"'):
            self.assertIn(c, s)
        main = s[s.index("def main("):]
        self.assertNotIn("os.environ", main)
        self.assertEqual(self.inet_violations(s), [])
        for f in ("Containerfile", "sshd_config", "entrypoint.sh"):   # build-image.sh now packages the front image (separate Containerfile.front)
            self.assertNotIn("hoss_broker", open(os.path.join(JB, "image", f)).read(), f)
        self.assertNotIn("hoss_broker", open(os.path.join(JB, "host", "manifests.yaml")).read())

    def test_argv_for_is_fixed_and_command_is_one_argument(self):
        argv = B.make_argv_for("/r", "/usr/bin/ssh")(20001, "-oProxyCommand=x; $(id)", False)
        self.assertEqual(argv[-3:], ["--", "backend", "-oProxyCommand=x; $(id)"])
        self.assertEqual(argv[1:3], ["-F", "/r/20001.conf"])
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertEqual(B.make_argv_for("/r", "/usr/bin/ssh")(20001, None, True)[-2:], ["--", "backend"])

    def test_route_table_requires_control_owned_complete_triples(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            for u in ("20001", "20002"):
                for e in ("conf", "key", "kh"):
                    if u == "20002" and e == "kh":
                        continue
                    p = os.path.join(d, f"{u}.{e}")
                    open(p, "w").write("x\n")
                    os.chmod(p, 0o640)
            me = os.getuid()
            self.assertEqual(B.load_routes(d, owner=me, boundary=d), {20001})
            os.chmod(os.path.join(d, "20001.key"), 0o644)
            self.assertEqual(B.load_routes(d, owner=me, boundary=d), set())
            self.assertRaises(OSError, B.load_routes, d, me + 1, B.MIN_UID, d)

    def tree(self, root, *names):
        """root/a/b/... all 0755 and really owned by the current user; returns the deepest path."""
        p = root
        for n in names:
            p = os.path.join(p, n)
            os.mkdir(p)
            os.chmod(p, 0o755)
        return p

    def test_ancestor_chain_accepts_legitimate_fixed_layout(self):
        with tempfile.TemporaryDirectory() as t:
            t = os.path.realpath(t)
            os.chmod(t, 0o755)
            deep = self.tree(t, "front", "relay")
            me = os.getuid()
            self.assertTrue(B.check_chain(deep, t, me))
            self.assertTrue(B.check_chain(t, t, me))
            sock = os.path.join(t, "front", "broker")
            os.mkdir(sock)
            os.chmod(sock, 0o711)
            self.assertTrue(B.check_chain(sock, t, me))
            for e in ("conf", "key", "kh"):
                p = os.path.join(deep, f"20001.{e}")
                open(p, "w").write("x\n")
                os.chmod(p, 0o640)
            self.assertEqual(B.load_routes(deep, owner=me, boundary=t), {20001})

    def test_ancestor_chain_rejects_group_or_other_writable_ancestor(self):
        with tempfile.TemporaryDirectory() as t:
            t = os.path.realpath(t)
            os.chmod(t, 0o755)
            deep = self.tree(t, "front", "relay")
            me = os.getuid()
            for ancestor in (os.path.join(t, "front"), t):
                for bad in (0o775, 0o757):
                    os.chmod(ancestor, bad)
                    self.assertFalse(B.check_chain(deep, t, me), (ancestor, oct(bad)))
                    self.assertRaises(OSError, B.load_routes, deep, me, B.MIN_UID, t)
                os.chmod(ancestor, 0o755)
            self.assertTrue(B.check_chain(deep, t, me))

    def test_ancestor_chain_rejects_wrong_owner(self):
        with tempfile.TemporaryDirectory() as t:
            t = os.path.realpath(t)
            os.chmod(t, 0o755)
            deep = self.tree(t, "front", "relay")
            self.assertFalse(B.check_chain(deep, t, os.getuid() + 1))

    def test_ancestor_chain_rejects_symlinked_ancestor_and_leaf(self):
        with tempfile.TemporaryDirectory() as t:
            t = os.path.realpath(t)
            os.chmod(t, 0o755)
            real = self.tree(t, "real", "relay")
            me = os.getuid()
            os.symlink(os.path.join(t, "real"), os.path.join(t, "front"))      # ancestor component is a symlink
            via = os.path.join(t, "front", "relay")
            self.assertFalse(B.check_chain(via, t, me))
            self.assertRaises(OSError, B.load_routes, via, me, B.MIN_UID, t)
            os.symlink(real, os.path.join(t, "leaflink"))                      # the directory itself is a symlink
            self.assertFalse(B.check_chain(os.path.join(t, "leaflink"), t, me))
            self.assertTrue(B.check_chain(real, t, me))

    def test_ancestor_chain_rejects_out_of_root_and_non_canonical_paths(self):
        with tempfile.TemporaryDirectory() as t, tempfile.TemporaryDirectory() as other:
            t, other = os.path.realpath(t), os.path.realpath(other)
            for x in (t, other):
                os.chmod(x, 0o755)
            deep = self.tree(t, "front", "relay")
            outside = self.tree(other, "relay")
            me = os.getuid()
            self.assertFalse(B.check_chain(outside, t, me))                        # not under the boundary
            self.assertFalse(B.check_chain(t + "-evil", t, me))                    # prefix lookalike
            self.assertFalse(B.check_chain(deep + "/../relay", t, me))             # non-normalised
            self.assertFalse(B.check_chain(deep + "/", t, me))
            self.assertFalse(B.check_chain("relative/relay", t, me))
            self.assertFalse(B.check_chain(os.path.join(t, "missing"), t, me))
            self.assertFalse(B.check_chain(deep, "relative", me))
            self.assertFalse(B.check_chain(os.path.dirname(t), t, me))             # parent of the boundary is outside it
            self.assertRaises(OSError, B.load_routes, outside, me, B.MIN_UID, t)

    def test_main_checks_the_whole_fixed_chain_and_boundary_is_fixed(self):
        s = open(SRC).read()
        self.assertIn('BOUNDARY = "/run/hoss"', s)
        main = s[s.index("def main("):]
        for needle in ("check_chain(CONTROL_ROOT, BOUNDARY, 0)", "check_chain(SOCK_DIR, BOUNDARY, 0)"):
            self.assertIn(needle, main)
        self.assertIn("load_routes(RELAY_DIR)", main)
        self.assertIn("boundary=BOUNDARY", s[s.index("def load_routes("):s.index("def make_argv_for(")])


class ReplyFraming(unittest.TestCase):
    def test_two_replies_in_one_segment_are_read_one_at_a_time(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close); self.addCleanup(b.close)
        a.sendall(b'{"ok": true}\n{"exit": 3}\n')
        self.assertEqual(B.read_reply(b, 5), {"ok": True})
        self.assertEqual(B.read_reply(b, 5), {"exit": 3})
        a.sendall(b'{"exi')
        a.sendall(b't": 0}\n')
        self.assertEqual(B.read_reply(b, 5), {"exit": 0})
        a.close()
        self.assertIsNone(B.read_reply(b, 5))

    def test_strict_size_and_eof_with_real_socketpair(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close); self.addCleanup(b.close)
        self.assertFalse(hasattr(b, "_hoss_buf"))                      # no attributes are ever set on the builtin socket
        a.sendall(b"x" * (B.MAX_MSG + 10))
        self.assertRaises(ValueError, B.read_reply, b, 5)              # no newline within the bound
        c, d = socket.socketpair()
        self.addCleanup(c.close); self.addCleanup(d.close)
        c.sendall(b'{"ok": tr'); c.close()
        self.assertRaises(ValueError, B.read_reply, d, 5)              # EOF inside a line
        e, f = socket.socketpair()
        self.addCleanup(e.close); self.addCleanup(f.close)
        e.sendall(b"not json\n")
        self.assertRaises(ValueError, B.read_reply, f, 5)
        rd = B.ReplyReader(f)                                          # explicit reader works too
        e.sendall(b'{"exit": 1}\n')
        self.assertEqual(B.read_reply(rd, 5), {"exit": 1})


_cspec = importlib.util.spec_from_file_location("hoss_front_client", os.path.join(JB, "image", "hoss_front_client.py"))
C = importlib.util.module_from_spec(_cspec)
_cspec.loader.exec_module(C)


class FrontClient(unittest.TestCase):
    """The (uninstalled) ForceCommand client against an in-process broker: real Unix socket, real SCM_RIGHTS descriptors, benign children.
    Same-uid fixture: proves framing/exit semantics only; root/UID separation is proved by test_jumpbox_broker_runtime (opt-in)."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-fc-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.sock = os.path.join(self.t, "b.sock")
        self.stop = False

    def broker(self, script, **kw):
        b = B.Broker(self.sock, lambda uid, cmd, tty: ["sh", "-c", script], lambda u: True, min_uid=0, grace=1, **kw)
        def loop():
            while not self.stop:
                b.poll(0.05)
        th = threading.Thread(target=loop)
        th.start()
        def done():
            self.stop = True
            th.join(10)
            b.shutdown(5)
        self.addCleanup(done)
        return b

    def call(self, stdin=b"", **kw):
        saved = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT)}
        self.addCleanup(lambda: [signal.signal(n, h) for n, h in saved.items()])
        ri, wi = os.pipe(); ro, wo = os.pipe(); re_, we = os.pipe()
        os.write(wi, stdin); os.close(wi)
        rc = C.run(sock_path=self.sock, cmd="x", tty=False, fds=(ri, wo, we), connect_timeout=5, reply_timeout=10, **kw)
        for fd in (ri, wo, we):
            os.close(fd)
        out, err = os.read(ro, 4096), os.read(re_, 4096)
        os.close(ro); os.close(re_)
        return rc, out, err

    def test_stdio_and_exit_status_pass_through_even_when_replies_coalesce(self):
        self.broker('cat; echo oops >&2; exit 7')
        rc, out, err = self.call(b"hello\n")
        self.assertEqual((rc, out, err), (7, b"hello\n", b"oops\n"))

    def test_busy_and_unavailable_exit_codes(self):
        self.assertEqual(self.call()[0], 78)             # no broker listening
        self.broker('sleep 30', per_peer=1)
        # the first session is held with a raw request (run() installs signal handlers, main thread only)
        s, rep = B.request(self.sock, "x", False, [0, 1, 2])
        self.addCleanup(s.close)
        self.assertEqual(rep, {"ok": True})
        self.assertEqual(self.call()[0], 75)

    def test_line_reader_real_socketpair_coalesced_fragmented_and_strict(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close); self.addCleanup(b.close)
        r = C.LineReader(b)
        a.sendall(b'{"ok": true}\n{"exit": 3}\n')
        self.assertEqual(r.read(5), {"ok": True})
        self.assertEqual(r.read(5), {"exit": 3})
        a.sendall(b'{"exi'); a.sendall(b't": 0}\n')
        self.assertEqual(r.read(5), {"exit": 0})
        a.sendall(b"garbage\n")
        self.assertIsNone(r.read(5))                                   # malformed
        a.sendall(b"[1]\n")
        self.assertIsNone(r.read(5))                                   # not an object
        a.sendall(b"y" * (C.MAX_REPLY + 5))
        self.assertIsNone(r.read(5))                                   # oversized, no newline
        self.assertFalse(hasattr(b, "_hoss_buf"))
        a.close()
        self.assertIsNone(C.LineReader(b).read(5))                     # EOF

    def test_client_takes_no_arguments_and_sends_no_identity(self):
        self.assertEqual(C.main(["hoss-front", "-F", "x"]), 64)
        s = open(os.path.join(JB, "image", "hoss_front_client.py")).read()
        self.assertIn('{"v": 1, "cmd": cmd, "tty": bool(tty)}', s)
        for bad in ("getuid", "geteuid", "argv[1", "environ[\"", "getpass"):
            self.assertNotIn(bad, s)
        self.assertEqual(C.SOCK_PATH, B.SOCK_PATH)


SUPP = "\U0001F600"      # supplementary: json.dumps (ensure_ascii) escapes it as a 12-byte surrogate pair
TEXTS = {"ascii": "a" * 2048, "escaped": '"\\' * 1024, "control": "\x01" * 2048, "cjk": "中" * 2048, "supplementary": SUPP * 2048}


class RequestBound(unittest.TestCase):
    """The request-only bound (MAX_REQUEST) covers the whole existing 2048-character command domain; replies keep their 4096 bound.
    Real client serialization -> real broker over a real Unix socket with real descriptors; benign children only."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-rb-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.sock = os.path.join(self.t, "b.sock")
        self.seen, self.stop, self.socks = [], False, []
        self.addCleanup(lambda: [s.close() for s in self.socks])

    def broker(self, **kw):
        def argv_for(uid, cmd, tty):
            self.seen.append((cmd, tty))
            return ["sh", "-c", "exit 0"]
        b = B.Broker(self.sock, argv_for, lambda u: True, min_uid=0, grace=1, **kw)
        def loop():
            while not self.stop:
                b.poll(0.05)
        th = threading.Thread(target=loop)
        th.start()

        def done():
            self.stop = True
            th.join(10)
            b.shutdown(5)
        self.addCleanup(done)
        return b

    def pipes(self):
        ps = [os.pipe(), os.pipe(), os.pipe()]
        child, mine = [ps[0][0], ps[1][1], ps[2][1]], [ps[0][1], ps[1][0], ps[2][0]]
        self.addCleanup(lambda: [self._close(fd) for fd in child + mine])
        return child

    @staticmethod
    def _close(fd):
        try:
            os.close(fd)
        except OSError:
            pass

    def raw(self, first, rest=(), fds=None, gap=0.0, eof=False):
        """Connect, send `first` WITH descriptors (once), then each of `rest` as plain fragments."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.sock)
        self.socks.append(s)
        import array
        fds = self.pipes() if fds is None else fds
        s.sendmsg([first], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))])
        for frag in rest:
            time.sleep(gap)
            s.send(frag)
        if eof:
            s.shutdown(socket.SHUT_WR)
        return s

    def nfds(self):
        return len(os.listdir("/proc/self/fd"))

    # --- bound arithmetic ---------------------------------------------------------------------------------------------------
    def test_bound_covers_worst_case_and_replies_are_unchanged(self):
        worst = json.dumps({"v": 1, "cmd": SUPP * B.MAX_CMD, "tty": False}).encode()
        self.assertEqual(len(worst), 24609)
        self.assertGreater(len(worst), B.MAX_MSG)
        self.assertLessEqual(len(worst), B.MAX_REQUEST)
        self.assertEqual(B.MAX_REQUEST, C.MAX_REQUEST)
        for k, v in TEXTS.items():
            for tty in (False, True):
                self.assertLessEqual(len(json.dumps({"v": 1, "cmd": v, "tty": tty}).encode()), B.MAX_REQUEST, k)
        self.assertEqual((B.MAX_MSG, C.MAX_REPLY, B.MAX_CMD, C.MAX_CMD), (4096, 4096, 2048, 2048))
        a, b = socket.socketpair()
        self.addCleanup(a.close); self.addCleanup(b.close)
        self.assertEqual((B.ReplyReader(b).limit, C.LineReader(b).limit), (4096, 4096))
        a.sendall(b"x" * 4096)
        self.assertRaises(ValueError, B.read_reply, b, 5)                # replies: still bounded at 4096
        self.assertEqual(B.validate_message(b"x" * (B.MAX_REQUEST + 1))[2], "too_large")

    def test_classifier_every_proper_prefix_is_incomplete_and_full_message_is_final(self):
        for cmd in (None, "id", "a\"b\\c\x01", "中" * 20, SUPP * 25, "tru"):
            for tty in (False, True):
                for ascii_only in (True, False):
                    msg = json.dumps({"v": 1, "cmd": cmd, "tty": tty}, ensure_ascii=ascii_only).encode()
                    for i in range(1, len(msg)):
                        self.assertEqual(B.classify_request(msg[:i]), "incomplete", (cmd, tty, ascii_only, i, msg[:i]))
                    self.assertEqual(B.classify_request(msg), "final")
                    self.assertEqual(B.validate_message(msg), (cmd, tty, None))
        for bad in (b"{broken", b"x" * 50, b'{"v": 1, "cmd": null, "tty": false} x', b'{"v": 1, "cmd": nul!'):
            self.assertEqual(B.classify_request(bad), "final", bad)

    # --- real client serialization -> real broker round trip -----------------------------------------------------------------
    def test_real_client_round_trip_preserves_every_text_and_tty_flag(self):
        self.broker()
        saved = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT)}
        self.addCleanup(lambda: [signal.signal(n, h) for n, h in saved.items()])
        cases = [(k, v) for k, v in TEXTS.items()] + [("null", None)]
        for label, cmd in cases:
            for tty in (False, True):
                with self.subTest(label=label, tty=tty):
                    ri, wi = os.pipe(); ro, wo = os.pipe(); re_, we = os.pipe()
                    os.close(wi)
                    rc = C.run(sock_path=self.sock, cmd=cmd, tty=tty, fds=(ri, wo, we), connect_timeout=5, reply_timeout=10)
                    for fd in (ri, wo, we, ro, re_):
                        os.close(fd)
                    self.assertEqual(rc, 0)
                    self.assertEqual(self.seen[-1], (cmd, tty))          # byte-exact, including escapes and supplementary characters
        self.assertEqual(len(self.seen), len(cases) * 2)

    def test_over_limit_command_is_still_rejected_by_client_and_broker(self):
        self.broker()
        self.assertEqual(C.run(sock_path=self.sock, cmd="a" * 2049, tty=False), 64)
        self.assertEqual(C.run(sock_path=self.sock, cmd="a\0b", tty=False), 64)
        for cmd in ("a" * 2049, SUPP * 2049, "x\0y"):                    # bypass the client: the broker's own validation
            raw = json.dumps({"v": 1, "cmd": cmd, "tty": False}).encode()
            s = self.raw(raw)
            self.assertEqual(B.read_reply(s, 10), {"error": "bad_cmd"})
        head = b'{"v": 1, "cmd": "'                                       # still an unterminated string: only the size bound can stop it
        s = self.raw(head + b"a" * (B.MAX_REQUEST + 1 - len(head)))
        self.assertEqual(B.read_reply(s, 10), {"error": "too_large"})
        self.assertEqual(self.seen, [])

    # --- fragments / short writes / EOF / timeout / descriptor cleanup ------------------------------------------------------------
    def test_split_valid_request_first_read_shorter_than_the_json_prefix(self):
        self.broker()
        msg = json.dumps({"v": 1, "cmd": SUPP * 300, "tty": True}).encode()
        cuts = [3, 4, 5, 30, 31, 32, 33, 34, 700, 701, 2000]
        frags, prev = [], 3
        for c in cuts[1:] + [len(msg)]:
            frags.append(msg[prev:c]); prev = c
        s = self.raw(msg[:3], frags, gap=0.02)                            # first fragment (with the descriptors) is 3 bytes
        self.assertEqual(B.read_reply(s, 10), {"ok": True})
        self.assertEqual(B.read_reply(s, 10), {"exit": 0})
        self.assertEqual(self.seen, [(SUPP * 300, True)])

    def test_short_write_sends_descriptors_once_and_the_rest_without_them(self):
        data = json.dumps({"v": 1, "cmd": SUPP * 2048, "tty": False}).encode()
        sock = mock.Mock()
        sock.sendmsg.return_value = 10                                    # kernel accepted only 10 bytes
        B.send_request(sock, data, [7, 8, 9])
        self.assertEqual(sock.sendmsg.call_count, 1)
        self.assertEqual(len(sock.sendmsg.call_args[0][1]), 1)            # exactly one SCM_RIGHTS item, sent once
        (rest,), _ = sock.sendall.call_args
        self.assertEqual(bytes(rest), data[10:])
        sock.reset_mock(); sock.sendmsg.return_value = len(data)
        B.send_request(sock, data, [7, 8, 9])
        sock.sendall.assert_not_called()

    def test_real_socketpair_stream_of_the_maximum_request_with_one_descriptor_set(self):
        data = json.dumps({"v": 1, "cmd": SUPP * 2048, "tty": False}).encode()
        a, b = socket.socketpair()
        self.addCleanup(a.close); self.addCleanup(b.close)
        b.settimeout(5)
        t = threading.Thread(target=lambda: B.send_request(a, data, self.pipes()))
        t.start()
        st, verdict = B.PendingRequest(), None
        while verdict is None:
            verdict = st.feed(b)
        t.join(10)
        self.assertEqual(verdict, "")
        self.assertEqual(st.buf, data)
        fds = st.take()
        self.assertEqual(len(fds), 3)
        B._close_all(fds)

    def test_eof_mid_request_is_rejected_and_descriptors_are_closed(self):
        self.broker()
        child = self.pipes()
        before = self.nfds()
        s = self.raw(b'{"v": 1, "cmd": "abc', fds=child, eof=True)
        self.assertEqual(B.read_reply(s, 10)["error"], "bad_message")
        self.assertTrue(self.wait(lambda: self.nfds() <= before + 1), "received descriptors leaked")
        self.assertEqual(self.seen, [])

    def wait(self, pred, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            if pred():
                return True
            time.sleep(0.05)
        return False

    def test_fragments_never_extend_the_original_pending_deadline(self):
        import select
        self.broker()
        with mock.patch.object(B, "PENDING_TIMEOUT", 1.0):
            child = self.pipes()
            before = self.nfds()
            msg = json.dumps({"v": 1, "cmd": "a" * 400, "tty": False}).encode()
            s = self.raw(msg[:5], fds=child)
            t0, i = time.monotonic(), 5
            while i < len(msg) and not select.select([s], [], [], 0.15)[0]:     # dribble one byte per 0.15 s until the broker answers
                s.send(msg[i:i + 1]); i += 1
            self.assertEqual(B.read_reply(s, 10), {"error": "timeout"})
            self.assertLess(time.monotonic() - t0, 3.0)
            self.assertLess(i, len(msg))
        self.assertTrue(self.wait(lambda: self.nfds() <= before + 1), "received descriptors leaked after timeout")
        self.assertEqual(self.seen, [])

    def test_too_many_descriptors_in_fragments_are_closed(self):
        b = self.broker()
        import array
        child = self.pipes()
        extra = self.pipes()
        before = self.nfds()   # baseline BEFORE raw: no asynchronously received copies are counted
        s = self.raw(b'{"v": 1,', fds=child)
        s.sendmsg([b' "cmd"'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", extra[:1]))])   # a 4th descriptor in a later fragment
        self.assertEqual(B.read_reply(s, 10), {"error": "too_many_fds"})
        self.assertTrue(self.wait(lambda: self.nfds() <= before + 1))
        self.assertEqual(self.seen, [])

    def test_pending_bound_unchanged_with_descriptor_holding_fragments(self):
        b = self.broker()
        conns = [self.raw(b'{"v": 1,', fds=self.pipes()) for _ in range(B.MAX_PENDING)]
        self.assertTrue(self.wait(lambda: len(b.pending) == B.MAX_PENDING and len(b._pst) == B.MAX_PENDING))
        self.assertLessEqual(sum(len(p.fds) for p in b._pst.values()), B.MAX_PENDING * B.NFDS)
        extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); extra.connect(self.sock); self.socks.append(extra)
        self.assertTrue(self.wait(lambda: len(b.pending) <= B.MAX_PENDING))
        self.assertEqual(len(b.pending), len(b._pst))


class RuntimeHarnessHelpers(unittest.TestCase):
    """Docker-free checks of the opt-in runtime harness' own bookkeeping (the harness itself is skipped unless HOSS_BROKER_RUNTIME=1)."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("bro_rt", os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_jumpbox_broker_runtime.py"))
        self.R = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.R)

    def test_failed_docker_query_is_not_absence(self):
        self.assertEqual(self.R.qc("true"), [])
        self.assertRaises(self.R.QueryFailed, self.R.qc, "false")
        self.assertRaises(OSError, self.R.qc, "/nonexistent/docker-binary")

    def test_source_identity_mismatch_is_flagged(self):
        with mock.patch.object(self.R, "git_head", return_value="a" * 40), mock.patch.dict(os.environ, {"GITHUB_SHA": "b" * 40}):
            self.assertEqual(self.R.source_identity(), ("b" * 40, "MISMATCH"))
        with mock.patch.object(self.R, "git_head", return_value="a" * 40), mock.patch.dict(os.environ, {"GITHUB_SHA": "a" * 40}):
            self.assertEqual(self.R.source_identity(), ("a" * 40, "matched"))

    def test_cap_names_strip_only_optional_prefix(self):
        c = self.R.cap_names
        want = sorted(self.R.CAPS)
        self.assertEqual(c(["CAP_CHOWN", "CAP_KILL", "CAP_SETGID", "CAP_SETUID"]), want)    # observed Docker inspect form
        self.assertEqual(c(["CHOWN", "KILL", "SETGID", "SETUID"]), want)                   # CLI form
        self.assertEqual(c(["CAP_KILL", "SETUID", "CHOWN", "CAP_SETGID"]), want)           # mixed, any order
        self.assertEqual(c(["ALL"]), ["ALL"])
        self.assertEqual(c(["CAP_ALL"]), ["ALL"])
        for bad in (["CAP_CHOWN", "CAP_KILL", "CAP_SETGID"],                                 # missing
                    ["CAP_CHOWN", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_NET_RAW"],   # extra
                    ["CAP_CHOWN", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETUID"],    # duplicate
                    ["CAP_CHOWN", "CAP_KILL", "CAP_SETGID", "CAP_SYS_ADMIN"],               # substitution
                    ["cap_chown", "cap_kill", "cap_setgid", "cap_setuid"]):                  # no case folding
            self.assertNotEqual(c(bad), want, bad)
        self.assertNotEqual(c([]), ["ALL"])
        self.assertNotEqual(c(["CAP_CHOWN", "ALL"]), ["ALL"])
        for junk in (None, "ALL", [None], [1]):
            self.assertRaises(AssertionError, c, junk)

    def test_cap_assertions_use_helper(self):
        s = open(self.R.__file__).read()
        self.assertIn('cap_names(insp["CapAdd"])', s)
        self.assertIn('cap_names(insp["CapDrop"])', s)
        self.assertNotIn('sorted(insp["CapAdd"])', s)

    def test_harness_posture(self):
        s = open(self.R.__file__).read()
        self.assertNotIn("BEHOST", s)                       # no global fixed backend name
        self.assertIn("ownership collision", s)
        for needle in ('"outcome"', '"installed": False', '"source"', "POPULATE_CAPS", '"--network", "none"'):
            self.assertIn(needle, s)
        self.assertNotIn("sh(*a, timeout=60).stdout.decode().split()", s)   # old unchecked query helper


class AuxSupervision(Live):
    """#83 step 4: the broker supervises a trusted child (the frontend authentication sshd). Benign sleeps only; real processes."""

    def test_aux_exit_stops_the_broker_and_is_reaped(self):
        self.start()
        self.broker.start_aux(["/bin/sleep", "60"])
        pid = self.broker.aux.pid
        os.kill(pid, signal.SIGKILL)
        self.th.join(timeout=15)
        self.assertFalse(self.th.is_alive(), "broker kept running after its authentication sshd died")
        self.assertIsNotNone(self.broker.aux.returncode)
        self.assertFalse(alive(pid))

    def test_shutdown_terminates_aux_first_and_escalates_a_term_ignoring_aux(self):
        self.start()
        self.broker.start_aux(["/bin/sh", "-c", 'trap "" TERM; while :; do sleep 0.2; done'])
        pid = self.broker.aux.pid
        time.sleep(0.5)
        t0 = time.monotonic()
        self.broker.stop()
        self.th.join(timeout=20)
        self.assertFalse(self.th.is_alive())
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(self.broker.aux.returncode, -signal.SIGKILL)
        self.assertFalse(alive(pid))

    def test_aux_is_reaped_by_wildcard_orphan_reaping_too(self):
        self.start(reap_orphans=True)
        self.broker.start_aux(["/bin/sleep", "60"])
        pid = self.broker.aux.pid
        os.kill(pid, signal.SIGKILL)
        self.th.join(timeout=15)
        self.assertFalse(self.th.is_alive())
        self.assertFalse(alive(pid))


class OrphanReapOrdering(unittest.TestCase):
    """Mocked OS return ordering for the PID-1 orphan loop: an owned leader is only PEEKED (WNOWAIT), its own group is cleaned while it is
    still unreaped, it is then reaped by exact pid, and only then is admission released. Unowned/aux orphans are reaped by exact pid."""

    class R:
        def __init__(self, pid): self.si_pid = pid

    def make(self, owned, aux_pid=None):
        b = object.__new__(B.Broker)
        b.children, b.aux, b._stop, b.reap_orphans, b.collector = {}, None, False, True, None
        self.events = []
        b._finish = lambda rec, st: (self.events.append(("finish", rec.pid, st)), b.children.pop(rec.pid, None))
        b._killpg = lambda rec, sig: self.events.append(("killpg", rec.pid, sig))
        b._aux_check = lambda: None
        for pid in owned:
            b.children[pid] = mock.Mock(pid=pid)
        if aux_pid:
            b.aux = mock.Mock(pid=aux_pid, returncode=None)
        return b

    def run_reap(self, b, queue):
        q = list(queue)

        def waitid(idtype, _id, opts):
            self.events.append(("waitid", idtype, bool(opts & os.WNOWAIT)))
            if idtype == os.P_PID:
                return None            # owned-leader pass: nothing exited yet
            return self.R(q[0]) if q else None

        def waitpid(pid, opts):
            self.events.append(("waitpid", pid))
            self.assertEqual(pid, q.pop(0), "only the peeked pid may be reaped (never wildcard)")
            return pid, 0
        with mock.patch.object(B.os, "waitid", waitid), mock.patch.object(B.os, "waitpid", waitpid):
            b._reap()

    def test_owned_leader_group_cleaned_before_reap_and_release_after(self):
        b = self.make([501])
        self.run_reap(b, [501])
        ev = [e for e in self.events if e[0] in ("killpg", "waitpid", "finish")]
        self.assertEqual([e[0] for e in ev], ["killpg", "waitpid", "finish"])
        self.assertEqual(ev[0][1:], (501, B.signal.SIGKILL))
        self.assertNotIn(501, b.children)
        self.assertTrue(all(e[2] for e in self.events if e[0] == "waitid" and e[1] == os.P_ALL))   # peeks never reap

    def test_unowned_and_aux_orphans_reaped_by_exact_pid_without_signals_or_release(self):
        b = self.make([501], aux_pid=700)
        self.run_reap(b, [999, 700])
        self.assertEqual([e for e in self.events if e[0] in ("killpg", "finish")], [])
        self.assertEqual([e[1] for e in self.events if e[0] == "waitpid"], [999, 700])
        self.assertTrue(b._stop)
        self.assertEqual(b.aux.returncode, 0)
        self.assertIn(501, b.children)       # unrelated owned child untouched

    def test_mixed_order_owned_then_unowned(self):
        b = self.make([501])
        self.run_reap(b, [999, 501])
        kinds = [e[0] for e in self.events if e[0] in ("killpg", "waitpid", "finish")]
        self.assertEqual(kinds, ["waitpid", "killpg", "waitpid", "finish"])


class RelayStatusLoss(unittest.TestCase):
    """Loss of the exact relay wait status (ChildProcessError) fails closed. Mocked os.waitid/os.waitpid/os.killpg only: no real signals,
    children or PID churn. Exact success / nonzero statuses are controls."""

    class R:
        def __init__(self, pid): self.si_pid = pid

    def make(self, pids=(501,), others=()):
        b = object.__new__(B.Broker)
        b.children, b.aux, b._stop, b.reap_orphans, b.collector = {}, None, False, True, None
        b.sel, b.adm, b.grace = mock.Mock(), mock.Mock(), 3.0
        b._aux_check = lambda: None
        b._reply = mock.Mock()
        self.recs = {}
        for pid in list(pids) + list(others):
            rec = mock.Mock(pid=pid, uid=20001, term_at=None, killed=False)
            self.recs[pid] = rec
            b.children[pid] = rec
        return b

    def run_reap(self, b, peek_exact=None, peek_all=None, wp_err=(), wid_err=(), st=None):
        """peek_exact: pids whose P_PID peek reports exit; wid_err: pids whose P_PID peek raises; wp_err: pids whose waitpid raises."""
        self.waits, self.sigs = [], []
        collected, polls = set(), [0]      # strict bound: a mocked generic peek can never spin forever

        def waitid(idtype, _id, opts):
            if idtype == os.P_PID:
                self.waits.append(("waitid", _id))
                if _id in wid_err:
                    raise ChildProcessError
                return self.R(_id) if _id in (peek_exact or ()) else None
            self.waits.append(("waitid_all",))
            polls[0] += 1
            if polls[0] > 5:
                raise AssertionError("generic peek polled more than 5 times in one pass (unbounded loop)")
            # a successfully collected pid is no longer reported; a lost (never collected) pid repeats if polled again
            return self.R(peek_all) if peek_all and peek_all not in collected else None

        def waitpid(pid, opts):
            self.waits.append(("waitpid", pid))
            if pid in wp_err:
                raise ChildProcessError
            collected.add(pid)
            return pid, (st if st is not None else 0)
        with mock.patch.object(B.os, "waitid", waitid, create=True), mock.patch.object(B.os, "waitpid", waitpid, create=True), \
                mock.patch.object(B.os, "killpg", lambda pid, sig: self.sigs.append((pid, sig))):
            b._reap()

    def assert_lost(self, b, pid):
        rec = self.recs[pid]
        self.assertNotIn(pid, b.children)
        b.adm.release.assert_not_called()
        for c in b._reply.call_args_list:
            self.assertNotIn("exit", c[0][1])          # never claims an exit status (no success)
        rec.conn.close.assert_called()
        self.assertNotEqual(rec.proc.returncode, None)  # Popen can never wait on a reused pid
        self.assertTrue(b._stop)

    def test_peek_loss_fails_closed(self):
        b = self.make()
        self.run_reap(b, wid_err={501})
        self.assert_lost(b, 501)
        self.assertEqual([w for w in self.waits if w[0] == "waitpid"], [])
        self.assertEqual(self.sigs, [])

    def test_wait_loss_after_valid_peek_fails_closed_group_cleanup_expected(self):
        b = self.make()
        self.run_reap(b, peek_exact={501}, wp_err={501})
        self.assert_lost(b, 501)
        self.assertEqual(self.sigs, [(501, B.signal.SIGKILL)])      # group cleanup before the exact wait is expected after a valid peek
        self.assertEqual([w for w in self.waits if w[0] == "waitpid"], [("waitpid", 501)])   # exactly one wait, none afterwards

    def test_no_generic_wait_in_same_pass_after_peek_loss(self):
        b = self.make()
        self.run_reap(b, wid_err={501}, peek_all=501)
        self.assert_lost(b, 501)
        self.assertEqual([w for w in self.waits if w[0] == "waitpid"], [])
        self.assertEqual(self.sigs, [])

    def test_no_generic_wait_in_same_pass_after_wait_loss_via_all_peek(self):
        b = self.make()
        self.run_reap(b, peek_all=501, wp_err={501})
        self.assert_lost(b, 501)
        self.assertEqual([w for w in self.waits if w[0] == "waitpid"], [("waitpid", 501)])
        self.assertEqual(self.sigs, [(501, B.signal.SIGKILL)])

    def test_other_children_still_collected_exactly(self):
        b = self.make(pids=(501,), others=(502,))
        b._finish = mock.Mock()
        self.run_reap(b, peek_exact={502}, wid_err={501}, st=7 << 8)
        self.assert_lost(b, 501)
        b._finish.assert_called_once_with(self.recs[502], 7 << 8)
        self.assertNotIn(("waitpid", 501), self.waits)

    def test_no_permanent_blacklist_next_pass_is_fresh(self):
        b = self.make()
        self.run_reap(b, wid_err={501})
        self.assertNotIn(501, b.children)
        self.run_reap(b, peek_all=501)                 # a later pass's fresh peek of the number is unowned orphan evidence
        self.assertEqual([w for w in self.waits if w[0] == "waitpid"], [("waitpid", 501)])   # reaped exactly once
        self.assertEqual(len([w for w in self.waits if w[0] == "waitid_all"]), 2)            # one hit, then none: finite

    def test_shutdown_after_loss_makes_no_wait_or_signal_for_lost_identity(self):
        b = self.make()
        self.run_reap(b, wid_err={501})
        self.assert_lost(b, 501)
        b.listener, b.pending, b.grace = mock.Mock(), {}, 0.0
        b._stop_aux = lambda: None
        b._stream_detach = lambda: None
        b._conflicts = lambda: set()
        self.waits.clear(); self.sigs.clear()
        with mock.patch.object(B.os, "waitid", create=True, side_effect=AssertionError("no wait")), \
                mock.patch.object(B.os, "waitpid", side_effect=AssertionError("no wait")), \
                mock.patch.object(B.os, "killpg", side_effect=AssertionError("no signal")):
            b.shutdown(deadline=0.05)
        b.adm.release.assert_not_called()

    def test_controls_exact_success_and_nonzero_release_and_reply(self):
        for status, code in ((0, 0), (7 << 8, 7)):
            b = self.make()
            self.run_reap(b, peek_exact={501}, st=status)
            b.adm.release.assert_called_once_with(20001, self.recs[501].token)
            b._reply.assert_called_once_with(self.recs[501].conn, {"exit": code})
            self.assertFalse(b._stop)


class FrontHarnessBookkeeping(unittest.TestCase):
    """Docker-free checks of the frontend runtime harness' cleanup ownership rules (CODE 5016783185) and ssh argv."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("front_rt", os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_jumpbox_front_runtime.py"))
        self.F = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.F)

    def test_failed_enumeration_removes_nothing(self):
        removed = []
        n = self.F.remove_owned_containers(lambda: None, removed.append)     # enumeration failure (reported by the caller)
        self.assertEqual((n, removed), (0, []))

    def test_only_listed_owned_ids_are_removed_foreign_name_untouched(self):
        removed = []
        # the label-filtered listing contains only this run's container; a foreign container with a generated name is absent from it
        n = self.F.remove_owned_containers(lambda: ["own1", "own2"], removed.append)
        self.assertEqual((n, removed), (2, ["own1", "own2"]))
        self.assertNotIn("hossjb-front-foreign", removed)
        self.assertEqual(self.F.remove_owned_containers(lambda: [], removed.append), 0)

    # ---- installed package evidence (D9), Docker-free
    IMGID = "sha256:" + "a" * 64

    @staticmethod
    def apkdb(**over):
        recs = {"openssh-server": ("10.0_p1-r9", "x86_64"), "openssh-client-default": ("10.0_p1-r9", "x86_64"),
                "python3": ("3.12.11-r0", "x86_64"), "busybox": ("1.37.0-r9", "x86_64")}
        recs.update(over)
        return "\n".join(f"C:Q1xx\nP:{n}\nV:{v}\nA:{a}\nS:1\n" for n, (v, a) in recs.items() if v is not None).encode()

    def run_factory(self, db, image=None, calls=None, exc=None, rc=0):
        class R:
            def __init__(s, out, rc=0): s.stdout, s.returncode = out, rc
        def run(argv, timeout):
            if calls is not None:
                calls.append((argv, timeout))
            if exc:
                raise exc
            if argv[1] == "inspect":
                return R((image or self.IMGID).encode() + b"\n", rc)
            return R(db, rc)
        return run

    def cap(self, db, **kw):
        return self.F.capture_package_evidence(self.run_factory(db, **kw), "front-c", self.IMGID, "base@sha256:" + "b" * 64, "c" * 40)

    def test_package_evidence_success_binds_ids_and_emits_only_allowlisted(self):
        calls = []
        ev = self.cap(self.apkdb(), calls=calls)
        self.assertEqual(sorted(ev["packages"]), ["openssh-client-default", "openssh-server", "python3"])   # busybox never emitted
        self.assertEqual(ev["packages"]["python3"], {"version": "3.12.11-r0", "arch": "x86_64"})
        self.assertEqual((ev["front_image_id"], ev["source_sha"]), (self.IMGID, "c" * 40))
        self.assertTrue(ev["base_ref"].startswith("base@"))
        self.assertNotIn("busybox", repr(ev))
        # bounded local reads in the existing container only; every call has a timeout
        self.assertTrue(all(a[0] == "docker" for a, _ in calls))
        self.assertTrue(all(t == self.F.PKG_TIMEOUT for _, t in calls))
        self.assertEqual([a[1] for a, _ in calls], ["inspect", "exec"])
        self.assertNotIn("run", [a[1] for a, _ in calls])
        self.assertIn(str(self.F.PKG_DB_CAP + 1), calls[1][0])

    def expect_err(self, **kw):
        db = kw.pop("db", self.apkdb())
        with self.assertRaises(self.F.PackageEvidenceError) as c:
            self.cap(db, **kw)
        self.assertNotIn("SECRET", str(c.exception))
        return str(c.exception)

    def test_package_evidence_fails_on_missing_ambiguous_malformed_oversized_timeout(self):
        self.expect_err(db=self.apkdb(python3=(None, None)))                                   # required missing
        self.assertIn("ambiguous", self.expect_err(db=self.apkdb() + b"\nP:python3\nV:3.12.1-r0\nA:x86_64\n"))
        self.assertIn("ambiguous", self.expect_err(db=b"P:python3\nP:openssh-server\nV:1\nA:x86_64\n\n" + self.apkdb()))
        for bad in ("", "x y", "1;rm", "1" * 80):
            self.assertIn("malformed", self.expect_err(db=self.apkdb(python3=(bad, "x86_64")) if bad else b"P:python3\nA:x86_64\n\n" + self.apkdb(python3=(None, None))), bad)
        self.assertIn("malformed", self.expect_err(db=self.apkdb(python3=("3.12-r0", "X86 64"))))
        self.assertIn("malformed", self.expect_err(db=self.apkdb() + b"\nP:openssh-keygen\nV:1\nV:2\nA:x86_64\n"))
        self.assertIn("oversized", self.expect_err(db=b"x" * (self.F.PKG_DB_CAP + 1)))
        self.assertIn("empty", self.expect_err(db=b"  \n"))
        self.assertIn("control", self.expect_err(db=self.apkdb() + b"\nP:x\x00\n"))
        self.assertIn("timed out", self.expect_err(exc=subprocess.TimeoutExpired("docker", 20)))
        self.assertIn("failed", self.expect_err(exc=OSError("SECRET path")))
        self.assertIn("failed", self.expect_err(rc=1))

    def test_package_evidence_crlf_normalized_but_other_controls_rejected(self):
        crlf = self.apkdb().replace(b"\n", b"\r\n")
        ev = self.cap(crlf)                                                  # exact CRLF pairs are accepted
        self.assertEqual(ev["packages"]["python3"], {"version": "3.12.11-r0", "arch": "x86_64"})
        for label, db in (("embedded CR", self.apkdb() + b"\nP:x\rV:1\n"),
                          ("VT", self.apkdb() + b"\nP:x\x0bV:1\n"),
                          ("FF", self.apkdb() + b"\nP:x\x0cV:1\n"),
                          ("DEL", self.apkdb() + b"\nP:x\x7f\n"),
                          ("trailing CR", self.apkdb() + b"\r"),
                          ("CR in allowlisted version", self.apkdb().replace(b"V:3.12.11-r0\n", b"V:3.12.11\r-r0\n"))):
            msg = self.expect_err(db=db)
            self.assertIn("control", msg, label)
            self.assertNotIn("3.12", msg, label)                              # sanitized: no record content echoed
            self.assertNotIn("P:x", msg, label)

    def test_package_evidence_accepts_utf8_descriptive_metadata_on_any_record(self):
        desc = "D:Serveur léger – façade für Übung\nm:José Müller <jose@example.org>\n".encode()
        db = (b"C:Q1xx\nP:busybox\nV:1.37.0-r9\nA:x86_64\n" + desc + b"\n"
              + b"C:Q1yy\nP:python3\nV:3.12.11-r0\nA:x86_64\n" + desc + b"\n"
              + b"P:openssh-server\nV:10.0_p1-r9\nA:x86_64\n" + desc + b"\n"
              + b"P:openssh-client-default\nV:10.0_p1-r9\nA:x86_64\nD:caf\xc3\xa9\n\n"
              + "P:unrelated-é\nV:1\nA:x86_64\n\n".encode())
        ev = self.cap(db)
        self.assertEqual(sorted(ev["packages"]), ["openssh-client-default", "openssh-server", "python3"])
        self.assertEqual(ev["packages"]["python3"], {"version": "3.12.11-r0", "arch": "x86_64"})
        self.assertNotIn("é", repr(ev))
        self.assertNotIn("Müller", repr(ev))
        self.cap(db.replace(b"\n", b"\r\n"))                                  # accented text with exact CRLF

    def test_package_evidence_rejects_bad_encoding_nonascii_selected_fields_and_separators(self):
        msg = self.expect_err(db=self.apkdb() + b"\nP:x\nD:caf\xc3\n")
        self.assertIn("UTF-8", msg)
        for label, extra in (("lone continuation", b"\xa9"), ("overlong", b"\xc0\xaf"), ("surrogate", b"\xed\xa0\x80"), ("latin1", b"\xe9")):
            self.assertIn("UTF-8", self.expect_err(db=self.apkdb() + b"\nP:x\nD:" + extra + b"\n"), label)
        for label, ch in (("C1 0x80", "\u0080"), ("NEL", "\u0085"), ("C1 0x9f", "\u009f"), ("LS", " "), ("PS", " ")):
            msg = self.expect_err(db=self.apkdb() + ("\nP:x\nD:a" + ch + "b\n").encode())
            self.assertIn("control", msg, label)
            self.assertNotIn("P:x", msg, label)
        # selected package fields stay strictly ASCII
        self.assertIn("malformed", self.expect_err(db=self.apkdb(python3=("3.12é-r0", "x86_64"))))
        self.assertIn("malformed", self.expect_err(db=self.apkdb(python3=("3.12-r0", "x86_６４"))))
        self.assertIn("missing", self.expect_err(db=self.apkdb(python3=(None, None)).replace(b"P:busybox", "P:pythön3".encode())))
        self.assertIn("malformed", self.expect_err(db=self.apkdb(python3=("３.12-r0", "x86_64"))))     # fullwidth digit

    def test_package_evidence_exact_image_binding(self):
        self.assertIn("recorded front image", self.expect_err(image="sha256:" + "d" * 64))
        self.assertIn("malformed", self.expect_err(image="not-an-id SECRET"))
        for bad in (None, "", "sha256:short"):
            with self.assertRaises(self.F.PackageEvidenceError):
                self.F.capture_package_evidence(self.run_factory(self.apkdb()), "c", bad, "b", "s")

    def test_package_evidence_wiring_runs_after_ready_once_and_keeps_cleanup_and_limits(self):
        with open(self.F.__file__) as fh:
            s = fh.read()
        sf = s[s.index("    def start_front("):s.index("    def _await_ready(")]
        self.assertLess(sf.index("self._await_ready()"), sf.index("self._ensure_packages()"))
        ep = s[s.index("    def _ensure_packages("):s.index("    def _await_ready(")]
        self.assertIn('if "packages" in cls.ev', ep)
        self.assertIn('cls.ev.get("front_image_id")', ep)
        self.assertIn("cls.ev[\"source\"][\"sha\"]", ep)
        self.assertNotIn('"run"', ep)                                   # no extra containers
        self.assertIn("remove_owned_containers(", s)                    # retained label-scoped cleanup
        self.assertIn('["80", "80"]', s)                                # private limits assertion untouched

    def test_cleanup_has_no_generated_name_fallback_and_front_removal_requires_ownership(self):
        with open(self.F.__file__) as fh:
            s = fh.read()
        c = s[s.index("def _cleanup("):s.index("# ----", s.index("def _cleanup("))]
        self.assertNotIn("[cls.front, cls.be, cls.cl]", c)
        self.assertIn('if ("container", cls.front) in cls.created', s)

    def test_ssh_argv_terminates_options_before_destination(self):
        F = self.F
        fake_cls = type("FR", (), {"cl": "cl", "front": "fr"})
        inst = fake_cls()
        argv = F.FrontRuntime.sshargv(inst, 1, "-oProxyCommand=x; id")
        i = argv.index("--")
        self.assertEqual(argv[i + 1:], ["p1@fr", "-oProxyCommand=x; id"])


class PtyResize(Live):
    """Real PTY: a terminal size change must reach the broker-owned transport (which runs in its OWN session, so the tty's SIGWINCH
    goes only to the front client). Benign shell/sleep only. Behavioural proof of the client->broker->transport resize path."""

    def test_window_size_change_reaches_the_owned_transport(self):
        import fcntl
        import pty
        import struct
        import termios
        out, ready = os.path.join(self.t, "size"), os.path.join(self.t, "ready")
        self.script = ["/bin/sh", "-c", f'trap \'stty size > "{out}.tmp" && mv "{out}.tmp" "{out}"\' WINCH; echo up > "{ready}"; while :; do sleep 0.1; done']
        self.start()
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))

        def ctty():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)       # the pty is the client's controlling tty: its SIGWINCH goes to the client only
        code = ("import importlib.util,sys\n"
                f"s=importlib.util.spec_from_file_location('c',{os.path.join(JB, 'image', 'hoss_front_client.py')!r})\n"
                "m=importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                f"sys.exit(m.run(sock_path={self.sock!r}, cmd=None))\n")
        p = subprocess.Popen([sys.executable, "-c", code], stdin=slave, stdout=slave, stderr=slave, preexec_fn=ctty, close_fds=True)
        os.close(slave)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait()))
        self.assertTrue(self.wait_for(lambda: os.path.exists(ready), 20), "transport did not start")
        time.sleep(0.5)                                  # client installs its SIGWINCH handler right after the admission reply
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 132, 0, 0))
        got = self.wait_for(lambda: os.path.exists(out) and open(out).read().split() == ["40", "132"], 15)
        self.assertTrue(got, open(out).read() if os.path.exists(out) else "transport never observed a resize")
        # and the signal went to THIS connection's transport group only: a second resize is observed again
        os.unlink(out)
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 100, 0, 0))
        self.assertTrue(self.wait_for(lambda: os.path.exists(out) and open(out).read().split() == ["50", "100"], 15))


class FrontImagePlumbing(unittest.TestCase):
    """#83 step 4 source plumbing for the frontend image (ordinary collection; no docker). The real-image proof is opt-in
    (test_jumpbox_front_runtime.py)."""

    IMG = os.path.join(JB, "image")

    def rd(self, n):
        return open(os.path.join(self.IMG, n)).read()

    def test_containerfile_is_distinct_minimal_and_unprivileged_entry(self):
        cf = self.rd("Containerfile.front")
        self.assertIn("python3 openssh-server openssh-client", cf)
        body = "\n".join(l for l in cf.splitlines() if not l.startswith("#"))
        for banned in ("kubectl", "hhfctl", "git ", "jq "):
            self.assertNotIn(banned, body, banned)
        self.assertIn('ENTRYPOINT ["/usr/bin/python3", "-E", "-s", "/opt/hoss/hoss_front_entry.py"]', cf)
        self.assertNotIn("ENV ", cf)
        self.assertIn("COPY hoss_front_client.py /usr/local/bin/hoss-front", cf)
        self.assertIn("COPY sshd_config.front /etc/hoss/sshd_config.front", cf)
        self.assertIn("ln -s /run/hoss/front/etc/passwd /etc/passwd", cf)      # accounts are staged by control, never baked in
        # the operator image is untouched by the frontend
        for f in ("Containerfile", "entrypoint.sh", "sshd_config"):   # the operator Containerfile itself never ships front code
            self.assertNotIn("hoss_front", self.rd(f), f)

    def test_resize_forwarding_wiring_is_fixed_target_only(self):
        # source-level wiring check only (NOT a PTY behavioural proof): client forwards one byte on SIGWINCH; broker signals only rec's group
        b, c = self.rd("hoss_broker.py"), self.rd("hoss_front_client.py")
        self.assertIn("signal.SIGWINCH, on_winch", c)
        self.assertIn("self._killpg(rec, signal.SIGWINCH)", b)
        self.assertIn("start_new_session=True", b)

    def test_front_sshd_config_authenticates_only(self):
        c = self.rd("sshd_config.front")
        for line in ("PasswordAuthentication no", "PermitRootLogin no", "AuthenticationMethods publickey", "UsePAM no", "StrictModes yes",
                     "PermitUserEnvironment no", "PermitUserRC no", "AllowTcpForwarding no", "AllowAgentForwarding no",
                     "X11Forwarding no", "PermitTunnel no", "AllowGroups hoss-operators", "ForceCommand /usr/local/bin/hoss-front",
                     "AuthorizedKeysFile /run/hoss/front/keys/%u", "HostKey /run/hoss/front/sshd/ssh_host_ed25519_key", "Port 2200",
                     "MaxStartups 4:30:8", "MaxSessions 4"):
            self.assertIn(line, c)
        self.assertNotIn("Subsystem", c)
        # no AcceptEnv directive at all (argumentless AcceptEnv is a fatal sshd parse error; default accepts no env)
        self.assertFalse([l for l in c.splitlines() if l.split("#")[0].strip().startswith("AcceptEnv")])
        self.assertNotIn("/data/", c)                     # no operator home/state paths
        self.assertNotIn("AuthorizedKeysCommand", c)

    def test_front_sshd_config_unused_connection_timeout_is_exactly_60_once(self):
        c = self.rd("sshd_config.front")
        lines = [l.split("#")[0].split() for l in c.splitlines() if l.split("#")[0].strip()]
        self.assertEqual([l for l in lines if l[0].lower() == "unusedconnectiontimeout"], [["UnusedConnectionTimeout", "60"]])
        self.assertEqual([l for l in lines if l[0].lower() == "match"], [])        # global: no Match block can override it
        for other in ("sshd_config", "sshd_config.backend"):
            self.assertNotIn("UnusedConnectionTimeout", self.rd(other))              # front only

    def test_main_front_fixed_paths_validation_before_listener_and_sshd(self):
        s = open(SRC).read()
        mf = s[s.index("def main_front("):s.index("def main(")]
        self.assertNotIn("os.environ", mf)
        self.assertIn("len(argv) != 1", mf)
        self.assertLess(mf.index("os.getpid() != 1"), mf.index("check_chain(CONTROL_ROOT"))
        for needle in ("FRONT_KEYS_DIR", "FRONT_ETC", "FRONT_HOSTKEY", "FRONT_SSHD_CONFIG"):
            self.assertIn(needle, mf)
        # staging is validated first, then routes/listener, then (and only then) the authentication sshd is started
        self.assertLess(mf.index("check_chain(CONTROL_ROOT"), mf.index("load_routes(RELAY_DIR)"))
        self.assertLess(mf.index("Broker(SOCK_PATH"), mf.index("start_aux(FRONT_SSHD"))
        self.assertIn("transport_limits = True", mf)
        self.assertEqual(B.FRONT_SSHD, ["/usr/sbin/sshd", "-D", "-e", "-f", "/etc/hoss/sshd_config.front"])
        self.assertEqual(B.FRONT_SSHD_CONFIG, "/etc/hoss/sshd_config.front")
        self.assertNotIn("sshd", s[s.index("def main("):])   # the component entry point is unchanged (no sshd)

    def test_entry_takes_no_arguments_and_refuses_outside_pid1(self):
        r = subprocess.run([sys.executable, "-E", "-s", os.path.join(JB, "image", "hoss_front_entry.py"), "x"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 64, r.stderr)
        r = subprocess.run([sys.executable, "-E", "-s", os.path.join(JB, "image", "hoss_front_entry.py")], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 78, r.stderr)
        self.assertIn("PID 1", r.stderr)

    def test_pid_budget_fits_under_256(self):
        # 8 identities x OP_NPROC (operators) + transports (uid 19001) + root control (broker, sshd listener, <=8 pre-auth, <= 32 [priv])
        # + the sshd privsep uid (<= 8 pre-auth children)
        # Front pod tasks per identity are STRUCTURALLY <= FRONT_TASKS_PER_IDENTITY (the uid limit OP_NPROC is shared with the backend
        # and is not a pod budget); the pod pids limit bounds the sum.
        # This is the budget of ADMITTED relays only (a steady-state model, NOT an enforced bound): see the worst-case tests below.
        total = (B.MAX_IDENTITIES * B.FRONT_TASKS_PER_IDENTITY + B.TRANSPORT_NPROC
                 + (1 + 1 + 8 + B.MAX_IDENTITIES * B.MAX_PER_PEER) + 8)
        self.assertEqual(total, 186)
        self.assertEqual((B.BACKEND_NPROC, B.FRONT_TASKS_PER_IDENTITY, B.OP_NPROC), (64, 12, 80))
        self.assertGreaterEqual(B.TRANSPORT_NPROC, B.MAX_IDENTITIES * B.MAX_PER_PEER)       # 32 live transports fit
        self.assertLessEqual(total, B.FRONT_POD_PIDS - B.FRONT_PIDS_HEADROOM, total)         # steady state only

    def test_per_uid_limits_alone_do_not_establish_pod_headroom(self):
        # Enforcement points: kernel RLIMIT_NPROC per uid (OP_NPROC - backend tasks) and the pod pids cgroup. sshd MaxSessions is per
        # connection and MaxStartups is pre-auth only, so neither bounds authenticated-but-not-admitted connections of one uid.
        cfg = open(os.path.join(JB, "image", "sshd_config.front")).read()
        self.assertIn("MaxSessions 4", cfg)
        self.assertIn("MaxStartups 4:30:8", cfg)
        for idle in (0, 16, 52, 64):
            self.assertEqual(B.front_tasks_bound_per_uid(idle), 80 - idle)
        self.assertEqual(B.front_tasks_bound_per_uid(200), 0)
        worst, per_uid = B.front_pod_worst_case()            # backends idle: each uid may hold up to 80 front tasks
        self.assertEqual(per_uid, [80] * 8)
        # Documented CONFLICT (reported to lead, not asserted away): per-uid limits alone allow far more than pod pids - headroom.
        # A 256 cgroup cap does NOT reserve 32 spare pids: the cap bounds the total only, so a flood could consume the headroom too.
        # The >= 32 spare requirement therefore remains an OPEN admission finding, not something the cap provides.
        self.assertGreater(worst, B.FRONT_POD_PIDS - B.FRONT_PIDS_HEADROOM)
        # with every backend at its own full limit the per-uid front ceiling shrinks to the 16 slack tasks
        worst_busy, per_uid_busy = B.front_pod_worst_case({i: 64 for i in range(8)})
        self.assertEqual(per_uid_busy, [16] * 8)
        self.assertLess(worst_busy, worst)

    def test_worst_case_model_exact_arithmetic_idle_odd_and_busy(self):
        # Analysis-only conservative model: one monitor per single operator task (no halving). NOT an enforced bound.
        const = B.TRANSPORT_NPROC + 2 + 16            # 58
        limit = B.FRONT_POD_PIDS - B.FRONT_PIDS_HEADROOM
        self.assertEqual((const, limit), (58, 224))
        # idle backends: 8 x 80 operator tasks + 8 x 80 monitors + constants
        total, per_uid = B.front_pod_worst_case()
        self.assertEqual(per_uid, [80] * 8)
        self.assertEqual(total, 640 + 640 + const)
        self.assertEqual(total, 1338)
        self.assertGreater(total, limit)
        # mixed with odd residuals: backends 64, 63, 51, 13, idle x4 -> 16, 17, 29, 67, 80 x4
        total, per_uid = B.front_pod_worst_case({0: 64, 1: 63, 2: 51, 3: 13})
        self.assertEqual(per_uid, [16, 17, 29, 67, 80, 80, 80, 80])
        self.assertEqual(sum(per_uid), 449)
        self.assertEqual(total, 449 + 449 + const)     # odd counts (17, 29, 67) are not rounded down
        self.assertEqual(total, 956)
        self.assertGreater(total, limit)
        # fully busy backends: 8 x 16 operator tasks + 8 x 16 monitors + constants
        total, per_uid = B.front_pod_worst_case({i: 64 for i in range(8)})
        self.assertEqual(per_uid, [16] * 8)
        self.assertEqual(total, 128 + 128 + const)
        self.assertEqual(total, 314)
        self.assertGreater(total, limit)               # even fully busy backends exceed 224 in this conservative model

    def test_pending_connections_are_part_of_the_model(self):
        # four admitted relays + one pending connection: the kernel cap still admits it at an idle backend, but a backend at 64 cannot
        ok_idle, _ = B.nproc_accounting(0, 4, pending=1)
        self.assertFalse(ok_idle)   # broker cap (4 relays) refuses a fifth regardless of the counter
        for pending in range(0, 6):
            ok, headroom = B.nproc_accounting(0, 3, pending=pending)
            self.assertEqual(headroom, 64 - 3 * (3 + pending), pending)
        # boundary transitions of the shared counter for one admitted relay set: 64 backend + 12 front = 76 <= 80, one more relay's
        # tasks (3) would make 79 -> allowed only while the broker cap allows it
        self.assertTrue(B.nproc_accounting(64, 3)[0])        # 64 + 9 + 3 = 76 <= 80
        self.assertFalse(B.nproc_accounting(64, 3, pending=2)[0])   # 64 + 15 + 3 = 82 > 80: kernel would refuse the fork

    def test_backend_limit_constant_matches_backend_entry(self):
        s = open(os.path.join(JB, "image", "hoss-backend-entry")).read()
        self.assertIn('${HOSS_OP_NPROC:-%d}' % B.BACKEND_NPROC, s)

    def test_shared_uid_counter_accounting_both_directions_all_identities(self):
        # failing-before (synthetic): the old front limit 16 vs a modest legitimate backend workload
        for tasks in (16, 20, 40, 52):
            old_ok, _ = B.nproc_accounting(tasks, 0, front_limit=16)
            new_ok, _ = B.nproc_accounting(tasks, 0)
            self.assertFalse(old_ok, tasks)            # old limit refused the first session (shared counter already >= 16)
            self.assertTrue(new_ok, tasks)             # new limit admits it
        # four sessions admitted with a backend workload, fifth refused by the contract (broker cap), at every legitimate backend size
        for tasks in (0, 16, 40, 52):
            n = 0
            while B.nproc_accounting(tasks, n)[0]:
                n += 1
            self.assertEqual(n, 4, tasks)
        # backend direction: 4 sessions leave 64 - 12 = 52 backend tasks; backend never exceeds its own limit
        self.assertEqual(B.nproc_accounting(0, 4)[1], 52)
        # even a backend at its full limit can still open the first session (64 + 3 <= 80)
        self.assertTrue(B.nproc_accounting(64, 0)[0])
        # all eight identities: each uid has its own counter, so identity A's load never changes identity B's result
        loads = {20001 + i: 40 + i for i in range(8)}
        for uid, t in loads.items():
            self.assertTrue(B.nproc_accounting(t, 0)[0], uid)
        # separate counters: the result for one uid depends only on THAT uid's own tasks, not on the others' load
        import inspect
        self.assertEqual(list(inspect.signature(B.nproc_accounting).parameters)[:2], ["backend_tasks", "front_sessions"])   # one uid's counter only
        self.assertEqual(B.Admission(per_peer=4, identities=8).try_admit(20001, object()), None)
        adm = B.Admission(per_peer=4, identities=8)
        for _ in range(4):
            self.assertIsNone(adm.try_admit(20001, object()))
        self.assertEqual(adm.try_admit(20001, object()), "busy")           # identity A at its cap...
        self.assertIsNone(adm.try_admit(20002, object()))                  # ...never affects identity B's admission
        tok = object(); adm.release(20002, tok)                              # releasing an unknown token changes nothing
        self.assertEqual(adm.count(20001), 4)
        self.assertNotEqual(B.nproc_accounting(0, 0), B.nproc_accounting(64, 0))      # a uid's own load does change its own result
        # boundary: exactly at the front limit the next relay is refused, one task below it is admitted
        self.assertTrue(B.nproc_accounting(B.OP_NPROC - 3, 0)[0])
        self.assertFalse(B.nproc_accounting(B.OP_NPROC - 2, 0)[0])
        # parameters tie to the real settings: operator limits applied to sshd/backend, relay cap from the broker
        self.assertEqual(B.FRONT_TASKS_PER_RELAY, 3)
        self.assertEqual(B.OP_NPROC, 80)
        # the nominal limit is not simply "raised": each part is justified and the front pod budget is unchanged in kind
        self.assertEqual(B.OP_NPROC, B.BACKEND_NPROC + B.FRONT_TASKS_PER_IDENTITY + B.FRONT_NPROC_SLACK)

    def test_limits_pre_sets_hard_and_soft_together(self):
        import resource
        code = ("import resource,sys,importlib.util as u\n"
                f"s=u.spec_from_file_location('b','{SRC}');m=u.module_from_spec(s);s.loader.exec_module(m)\n"
                "m.limits_pre(33,77)()\n"
                "print(resource.getrlimit(resource.RLIMIT_NPROC), resource.getrlimit(resource.RLIMIT_NOFILE), resource.getrlimit(resource.RLIMIT_CORE))")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "(33, 33) (77, 77) (0, 0)")
        self.assertTrue(hasattr(resource, "RLIMIT_NPROC"))

    def test_opt_in_runtime_fixture_is_present_and_never_skips_when_opted_in(self):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_jumpbox_front_runtime.py")
        s = open(p).read()
        for needle in ("HOSS_FRONT_RUNTIME", "Containerfile.front", '"outcome"', "tmpdir_exists", "import BASE, INSPECT", "no skip when opted in"):
            self.assertIn(needle, s)
        self.assertNotIn("skipTest", s)


CLEAN = {"terminal": True, "clean": True, "remaining_children": 0}


class ConnectionReservationTests(unittest.TestCase):
    """The ACTUAL B.ConnectionReservations code (disabled library component). Supervisors here are sentinel objects; the real owned
    supervisor outcomes are connected in test_jumpbox_connection_lifetime. Nothing is spawned."""

    def mk(self, cap=2):
        self.calls = []
        return B.ConnectionReservations(cap)

    def start(self, rs, sup=None):
        sup = sup if sup is not None else object()

        def starter(res):
            self.calls.append(res)
            return sup
        res, why = rs.reserve(starter)
        return res, why, sup

    def test_capacity_is_explicit_positive_int_without_default(self):
        for bad in (0, -1, 1.0, True, None, "2"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                B.ConnectionReservations(bad)
        with self.assertRaises(TypeError):
            B.ConnectionReservations()

    def test_full_refuses_before_invoking_the_starter(self):
        rs = self.mk(1)
        _, why, _ = self.start(rs)
        self.assertIsNone(why)
        n = len(self.calls)
        r2, why2, _ = self.start(rs)
        self.assertEqual((r2, why2), (None, "full"))
        self.assertEqual(len(self.calls), n)
        self.assertEqual(rs.held(), 1)

    def test_reserved_before_start_and_fresh_identity_bound_to_supervisor(self):
        rs = self.mk(2)
        seen = []
        sup = object()

        def starter(res):
            seen.append(rs.held())
            return sup
        res, _ = rs.reserve(starter)
        self.assertEqual(seen, [1])
        self.assertIs(res.supervisor, sup)
        res2, _, _ = self.start(rs)
        self.assertIsNot(res, res2)
        self.assertNotEqual(res.generation, res2.generation)

    def test_definite_no_child_failure_frees_but_ambiguous_does_not(self):
        rs = self.mk(1)

        def nochild(res):
            raise B.StartFailedNoChild()
        self.assertEqual(rs.reserve(nochild), (None, "no_child"))
        self.assertEqual(rs.held(), 0)
        for exc in (OSError("spawn"), RuntimeError("x")):
            rs = self.mk(1)

            def amb(res, exc=exc):
                raise exc
            res, why = rs.reserve(amb)
            self.assertEqual(why, "ambiguous")
            self.assertEqual(rs.held(), 1)
            self.assertEqual(rs.reserve(lambda r: object()), (None, "full"))
            with self.assertRaises(ValueError):          # no supervisor bound: no event can ever match it
                rs.supervisor_exit(res, object(), 0)
            with self.assertRaises(ValueError):
                rs.terminal_report(res, object(), CLEAN)
            with self.assertRaises(ValueError):
                rs.channel_eof(res, object())
            self.assertEqual(rs.held(), 1)
        rs = self.mk(1)
        _, why = rs.reserve(lambda r: None)              # starter returned no owned supervisor
        self.assertEqual(why, "ambiguous")
        self.assertEqual(rs.held(), 1)
        rs = self.mk(1)

        def interrupted(res):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            rs.reserve(interrupted)
        self.assertEqual(rs.held(), 1)                   # an interrupt mid-start never frees the slot

    def test_both_event_orders_free_only_when_both_arrive(self):
        for order in ("terminal_first", "exit_first"):
            with self.subTest(order):
                rs = self.mk(1)
                res, _, sup = self.start(rs)
                term = lambda: rs.terminal_report(res, sup, CLEAN)
                ext = lambda: rs.supervisor_exit(res, sup, 0)
                first, second = (term, ext) if order == "terminal_first" else (ext, term)
                self.assertFalse(first())
                self.assertEqual(rs.held(), 1)
                self.assertEqual(rs.reserve(lambda r: object()), (None, "full"))
                self.assertTrue(second())
                self.assertEqual(rs.held(), 0)
                self.assertEqual(len(rs._live), 0)       # no retired history

    def test_no_token_only_release(self):
        rs = self.mk(1)
        public = sorted(n for n in dir(rs) if not n.startswith("_"))
        self.assertEqual(public, ["capacity", "channel_eof", "failed_worker_cleanup_observed", "held", "is_live", "reserve",
                                  "supervisor_exit", "supervisor_lost", "terminal_report"])
        # neither extra public method can release a slot, including with invalid ownership
        res, _, sup = self.start(rs)
        self.assertTrue(rs.is_live(res))
        # the pure observer: False for invalid inputs and for a live incomplete reservation, and it changes nothing
        before = (res.terminal, res.exit_ok, res.poisoned, res.outcome, res.cleanup, rs.held(), len(rs._live))
        for bad in (None, [], {}, object(), "x", 1, True):
            self.assertIs(rs.failed_worker_cleanup_observed(bad), False, repr(bad))
        self.assertIs(rs.failed_worker_cleanup_observed(res), False)
        self.assertEqual((res.terminal, res.exit_ok, res.poisoned, res.outcome, res.cleanup, rs.held(), len(rs._live)), before)
        self.assertEqual(rs.held(), 1)
        self.assertTrue(rs.is_live(res))
        for bad in (None, [], {}, object(), "x", 1):
            self.assertFalse(rs.is_live(bad), repr(bad))
            with self.assertRaises(ValueError, msg=repr(bad)):
                rs.supervisor_lost(bad, sup)
        with self.assertRaises(ValueError):
            rs.supervisor_lost(res, object())                    # wrong owner
        self.assertEqual((res.terminal, res.exit_ok, res.poisoned), (None, None, None))
        self.assertEqual(rs.held(), 1)
        self.assertIs(rs.supervisor_lost(res, sup), False)       # a valid loss never frees: it poisons
        self.assertIsNotNone(res.poisoned)
        self.assertEqual(rs.held(), 1)
        self.assertFalse(rs.terminal_report(res, sup, dict(CLEAN)))   # later clean evidence cannot undo it
        self.assertFalse(rs.supervisor_exit(res, sup, 0))
        self.assertEqual(rs.held(), 1)
        self.assertTrue(rs.is_live(res))

    def test_incomplete_failed_and_malformed_evidence_stays_held(self):
        bad_reports = [None, {}, {"terminal": True}, dict(CLEAN, clean=False), dict(CLEAN, remaining_children=1),
                       dict(CLEAN, remaining_children=True), dict(CLEAN, remaining_children=False), dict(CLEAN, extra=1),
                       dict(CLEAN, terminal=1), "clean", [CLEAN]]
        for rep in bad_reports:
            with self.subTest(report=rep):
                rs = self.mk(1)
                res, _, sup = self.start(rs)
                self.assertFalse(rs.terminal_report(res, sup, rep))
                self.assertFalse(rs.supervisor_exit(res, sup, 0))
                self.assertFalse(rs.terminal_report(res, sup, CLEAN))      # a later good report cannot undo the failure
                self.assertEqual(rs.held(), 1)
        for st in (3 << 8, 9, 1, True, None, "0", 0.0, -1):
            with self.subTest(status=st):
                rs = self.mk(1)
                res, _, sup = self.start(rs)
                self.assertFalse(rs.supervisor_exit(res, sup, st))
                self.assertFalse(rs.terminal_report(res, sup, CLEAN))
                self.assertFalse(rs.supervisor_exit(res, sup, 0))
                self.assertEqual(rs.held(), 1)

    def test_eof_without_report_never_frees(self):
        rs = self.mk(1)
        res, _, sup = self.start(rs)
        self.assertFalse(rs.channel_eof(res, sup))
        self.assertFalse(rs.supervisor_exit(res, sup, 0))
        self.assertFalse(rs.terminal_report(res, sup, CLEAN))
        self.assertEqual(rs.held(), 1)
        rs = self.mk(1)                                  # EOF after a clean report is harmless
        res, _, sup = self.start(rs)
        rs.terminal_report(res, sup, CLEAN)
        rs.channel_eof(res, sup)
        self.assertTrue(rs.supervisor_exit(res, sup, 0))

    def test_cleanup_observer_is_table_scoped_in_both_callback_orders(self):
        wf = 10 << 8                                     # SUP_WORKER_FAILED normal-exit wait status
        for order in ("report_first", "status_first"):
            with self.subTest(order=order):
                a, b = self.mk(1), self.mk(1)
                ra, _, sa = self.start(a)
                rb, _, sb = self.start(b)
                self.assertFalse(b.is_live(ra))
                self.assertFalse(a.is_live(rb))
                # incomplete: neither table reports anything yet
                for t in (a, b):
                    self.assertIs(t.failed_worker_cleanup_observed(ra), False)
                if order == "report_first":
                    self.assertFalse(a.terminal_report(ra, sa, dict(CLEAN)))
                    self.assertIs(a.failed_worker_cleanup_observed(ra), False)   # still needs the failed status
                    self.assertFalse(a.supervisor_exit(ra, sa, wf))
                else:
                    self.assertFalse(a.supervisor_exit(ra, sa, wf))
                    self.assertIs(a.failed_worker_cleanup_observed(ra), False)   # still needs the clean frame
                    self.assertFalse(a.terminal_report(ra, sa, dict(CLEAN)))
                self.assertIs(a.failed_worker_cleanup_observed(ra), True)        # owner: complete
                self.assertIs(b.failed_worker_cleanup_observed(ra), False)       # other table: never
                self.assertIs(a.failed_worker_cleanup_observed(rb), False)       # and not the reverse
                self.assertIs(b.failed_worker_cleanup_observed(rb), False)
                # both slots stay held and neither table admits a replacement
                self.assertEqual((a.held(), b.held()), (1, 1))
                self.assertEqual(a.reserve(lambda r: object()), (None, "full"))
                self.assertEqual(b.reserve(lambda r: object()), (None, "full"))
                self.assertTrue(a.is_live(ra) and b.is_live(rb))

    def test_conflicting_evidence_poisons(self):
        rs = self.mk(1)
        res, _, sup = self.start(rs)
        self.assertFalse(rs.supervisor_exit(res, sup, 0))
        self.assertFalse(rs.supervisor_exit(res, sup, 9))        # conflicting second status
        self.assertFalse(rs.terminal_report(res, sup, CLEAN))
        self.assertEqual(rs.held(), 1)
        rs = self.mk(1)
        res, _, sup = self.start(rs)
        rs.terminal_report(res, sup, CLEAN)
        self.assertFalse(rs.terminal_report(res, sup, dict(CLEAN, clean=False)))   # conflicting second report
        self.assertFalse(rs.supervisor_exit(res, sup, 0))
        self.assertEqual(rs.held(), 1)

    def test_wrong_owner_and_interleaved_reservations_have_no_cross_credit(self):
        rs = self.mk(2)
        a, _, sa = self.start(rs)
        b, _, sb = self.start(rs)
        with self.assertRaises(ValueError):
            rs.supervisor_exit(a, sb, 0)                         # b's supervisor reporting for a
        with self.assertRaises(ValueError):
            rs.supervisor_exit(a, object(), 0)
        with self.assertRaises(ValueError):
            rs.terminal_report(object(), sa, CLEAN)              # unknown reservation
        self.assertEqual((a.terminal, a.exit_ok, a.poisoned, b.terminal, b.exit_ok, b.poisoned), (None,) * 6)
        self.assertFalse(rs.terminal_report(a, sa, CLEAN))
        self.assertFalse(rs.supervisor_exit(b, sb, 0))
        self.assertEqual(rs.held(), 2)                           # a has only a report, b only an exit: neither is complete
        self.assertTrue(rs.terminal_report(b, sb, CLEAN))
        self.assertEqual(rs.held(), 1)
        self.assertIs(rs._live.get(a), a)
        self.assertTrue(rs.supervisor_exit(a, sa, 0))
        self.assertEqual(rs.held(), 0)

    def test_duplicate_live_owner_is_ambiguous_and_leaves_the_original_alone(self):
        rs = self.mk(3)
        a, _, sa = self.start(rs)
        dup, why = rs.reserve(lambda r: sa)                      # starter hands back the already-bound handle
        self.assertEqual(why, "ambiguous")
        self.assertIsNot(dup, a)
        self.assertIsNone(dup.supervisor)
        self.assertEqual((a.supervisor, a.state, a.poisoned, a.terminal, a.exit_ok), (sa, "running", None, None, None))
        self.assertEqual(rs.held(), 2)
        for call in (lambda: rs.terminal_report(dup, sa, CLEAN), lambda: rs.supervisor_exit(dup, sa, 0), lambda: rs.channel_eof(dup, sa)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual((dup.terminal, dup.exit_ok), (None, None))
        rs.terminal_report(a, sa, CLEAN)
        self.assertTrue(rs.supervisor_exit(a, sa, 0))            # the original still completes normally
        self.assertEqual(rs.held(), 1)                           # the ambiguous one stays held
        self.assertIs(rs._live.get(dup), dup)

    def test_wrong_source_report_and_eof_change_nothing(self):
        rs = self.mk(2)
        a, _, sa = self.start(rs)
        b, _, sb = self.start(rs)
        for call in (lambda: rs.terminal_report(a, sb, CLEAN), lambda: rs.terminal_report(a, object(), CLEAN),
                     lambda: rs.terminal_report(a, None, CLEAN), lambda: rs.channel_eof(a, sb), lambda: rs.channel_eof(a, object()),
                     lambda: rs.terminal_report(a, sb, dict(CLEAN, clean=False)), lambda: rs.supervisor_exit(a, sb, 9)):
            with self.assertRaises(ValueError):
                call()
        for r in (a, b):
            self.assertEqual((r.terminal, r.exit_ok, r.poisoned), (None, None, None))
        self.assertEqual(rs.held(), 2)
        rs.terminal_report(a, sa, CLEAN)
        rs.terminal_report(b, sb, CLEAN)
        self.assertTrue(rs.supervisor_exit(a, sa, 0))
        self.assertTrue(rs.supervisor_exit(b, sb, 0))
        self.assertEqual(rs.held(), 0)

    def test_valid_separate_owners_complete_independently(self):
        rs = self.mk(3)
        items = [self.start(rs) for _ in range(3)]
        self.assertEqual(len({id(s) for _, _, s in items}), 3)
        for r, _, s in reversed(items):
            rs.terminal_report(r, s, CLEAN)
        self.assertEqual(rs.held(), 3)
        for i, (r, _, s) in enumerate(items):
            self.assertTrue(rs.supervisor_exit(r, s, 0))
            self.assertEqual(rs.held(), 2 - i)

    def test_stale_events_after_slot_reuse_do_not_touch_the_new_reservation(self):
        rs = self.mk(1)
        old, _, so = self.start(rs)
        rs.terminal_report(old, so, CLEAN)
        self.assertTrue(rs.supervisor_exit(old, so, 0))
        new, why, sn = self.start(rs)
        self.assertIsNone(why)
        for call in (lambda: rs.terminal_report(old, so, CLEAN), lambda: rs.supervisor_exit(old, so, 0), lambda: rs.channel_eof(old, so),
                     lambda: rs.terminal_report(old, sn, CLEAN), lambda: rs.channel_eof(old, sn), lambda: rs.terminal_report(new, so, CLEAN),
                     lambda: rs.channel_eof(new, so),
                     lambda: rs.supervisor_exit(old, sn, 0), lambda: rs.supervisor_exit(new, so, 0)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual((new.terminal, new.exit_ok, new.poisoned), (None, None, None))
        self.assertEqual(rs.held(), 1)

    def test_independent_of_relay_admission_and_not_wired_or_spawning(self):
        rs = self.mk(1)
        adm = B.Admission(per_peer=1, identities=1)
        self.start(rs)
        self.assertIsNone(adm.try_admit(20001, object()))        # a held connection reservation does not consume relay admission
        with open(SRC) as fh:
            src = fh.read()
        seg = src[src.index("class ConnectionReservations"):src.index("def validate_message")]
        for forbidden in ("fork", "subprocess", "Popen", "setsid", "waitpid", "socket", "Admission", "try_admit"):
            self.assertNotIn(forbidden, seg, forbidden)
        self.assertNotIn("ConnectionReservations", src[src.index("class Broker"):])

    def test_event_apis_reject_missing_foreign_and_unhashable_reservations(self):
        rs = self.mk(2)
        res, _, sup = self.start(rs)
        other = self.mk(2)
        foreign, _, fsup = self.start(other)
        before = (res.state, res.terminal, res.exit_ok, res.poisoned, rs.held(), res.supervisor)
        for bad in (None, [], {}, object(), foreign, "x", 1):
            for call in (lambda b=bad: rs.channel_eof(b, sup), lambda b=bad: rs.terminal_report(b, sup, dict(CLEAN)),
                         lambda b=bad: rs.supervisor_exit(b, sup, 0)):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    call()
        self.assertEqual((res.state, res.terminal, res.exit_ok, res.poisoned, rs.held(), res.supervisor), before)
        self.assertEqual((foreign.terminal, foreign.exit_ok, foreign.poisoned), (None, None, None))
        self.assertTrue(rs.terminal_report(res, sup, dict(CLEAN)) is False)
        self.assertTrue(rs.supervisor_exit(res, sup, 0))       # the valid reservation still works untouched

    def test_ownerless_reservation_still_raises_valueerror(self):
        rs = self.mk(1)

        def starter(res):
            return None
        res, why = rs.reserve(starter)
        self.assertEqual(why, "ambiguous")
        with self.assertRaises(ValueError):
            rs.supervisor_exit(res, object(), 0)
        self.assertEqual(rs.held(), 1)


def _child_on_pipe(inherited=()):
    """Benign direct child: blocks reading a control pipe, then exits with the byte-selected code (c=clean, f=exit 3). Returns (pid, wfd).
    `inherited` = control-writer fds of earlier children: the child closes its copies so EOF on an earlier pipe really reaches that child."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            for fd in inherited:
                try:
                    os.close(fd)
                except OSError:
                    pass
            os.close(w)
            b = os.read(r, 1)
            os._exit(0 if b == b"c" else 3)
        finally:
            os._exit(9)
    os.close(r)
    return pid, w


def drain_owned_children(pids, waitpid, kill, clock, sleep, deadline=5.0, grace=5.0):
    """Fixture cleanup for children THIS test forked. Exact-pid WNOHANG only (no wildcard, no blocking wait). A pid is retired the moment it is
    collected or reports ECHILD and is never touched again. SIGKILL goes only to a pid whose OWN nonblocking wait in this very pass just
    returned (0, 0) (still our running child), only after `deadline`, at most once. An interrupted/unknown/wrong-pid wait never leads to a
    signal. Bounded by deadline+grace. Returns the sorted pids that could not be reaped."""
    pending, killed = set(pids), set()
    start = clock()
    while pending and clock() < start + deadline + grace:
        for pid in sorted(pending):
            try:
                rpid, _ = waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pending.discard(pid)                    # not (or no longer) our child: retire, never signal
                continue
            except OSError:
                continue                                # interrupted/unknown: retry later, no signal on uncertain state
            if rpid == pid:
                pending.discard(pid)
            elif rpid != 0:
                pending.discard(pid)                    # wrong pid reported: uncertain, retire without any signal
            elif clock() >= start + deadline and pid not in killed:
                killed.add(pid)
                try:
                    kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        if pending:
            sleep(0.01)
    return sorted(pending)


class DrainOwnedChildrenDoubles(unittest.TestCase):
    """Deterministic coverage of the fixture cleanup with a fake clock/wait/kill: no real process and no real signal."""

    def run_drain(self, script, pids=(10,), deadline=5.0, grace=5.0):
        """script: pid -> list of waitpid outcomes (exception instance or (rpid, status)); the last outcome repeats."""
        t = [0.0]
        waits, kills = [], []

        def waitpid(pid, flags):
            self.assertEqual(flags, os.WNOHANG)
            self.assertGreater(pid, 0)
            waits.append(pid)
            seq = script[pid]
            o = seq.pop(0) if len(seq) > 1 else seq[0]
            if isinstance(o, BaseException):
                raise o
            return o

        def kill(pid, sig):
            self.assertEqual(sig, signal.SIGKILL)
            kills.append(pid)

        def sleep(s):
            t[0] += max(s, 1.0)                        # coarse fake time: every idle pass advances a full second

        left = drain_owned_children(pids, waitpid, kill, lambda: t[0], sleep, deadline, grace)
        return left, waits, kills

    def test_collected_and_echild_are_retired_without_any_signal(self):
        left, waits, kills = self.run_drain({10: [(10, 0)], 11: [ChildProcessError()]}, pids=(10, 11))
        self.assertEqual((left, kills), ([], []))
        self.assertEqual(sorted(waits), [10, 11])          # each waited exactly once, then retired

    def test_interrupted_and_unknown_errors_retry_without_signal(self):
        left, waits, kills = self.run_drain({10: [InterruptedError(), OSError(5, "x"), (10, 0)]})
        self.assertEqual((left, kills), ([], []))
        self.assertEqual(waits, [10, 10, 10])

    def test_exit_before_deadline_is_never_signalled(self):
        left, _, kills = self.run_drain({10: [(0, 0), (0, 0), (10, 0)]})
        self.assertEqual((left, kills), ([], []))

    def test_still_running_child_is_killed_once_after_deadline_then_reaped(self):
        left, waits, kills = self.run_drain({10: [(0, 0)] * 8 + [(10, 9)]})
        self.assertEqual((left, kills), ([], [10]))
        self.assertGreater(len(waits), 5)

    def test_child_that_never_dies_is_signalled_once_bounded_and_reported(self):
        left, waits, kills = self.run_drain({10: [(0, 0)]})
        self.assertEqual((left, kills), ([10], [10]))
        self.assertLess(len(waits), 50)                    # bounded: deadline + grace only

    def test_uncertain_waits_never_lead_to_a_signal(self):
        left, _, kills = self.run_drain({10: [OSError(5, "x")]})
        self.assertEqual((left, kills), ([10], []))        # still unreaped: reported, but never signalled
        left, _, kills = self.run_drain({10: [(999, 0)]})
        self.assertEqual((left, kills), ([], []))          # wrong pid reported: retired, no signal

    def test_pids_are_independent(self):
        left, _, kills = self.run_drain({10: [(10, 0)], 11: [(0, 0)] * 8 + [(11, 9)]}, pids=(10, 11))
        self.assertEqual((left, kills), ([], [11]))


class SupervisorCollectorTests(unittest.TestCase):
    """Real benign forked children controlled through pipes; exact-pid collection only. Cleanup closes every control writer, then reaps
    only by exact-pid WNOHANG (see drain_owned_children); a collected pid is retired and never signalled."""

    def setUp(self):
        self.kids, self.fds = set(), []
        self.addCleanup(self.cleanup)
        self.t = B.ConnectionReservations(2)
        self.c = B.SupervisorCollector(self.t)

    def cleanup(self):
        for fd in self.fds:                              # EOF on every control pipe first: children exit on their own
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []
        left = drain_owned_children(self.kids, os.waitpid, os.kill, time.monotonic, time.sleep)
        self.kids = set()
        self.assertEqual(left, [], "fixture children could not be reaped")

    def spawn(self):
        pid, w = _child_on_pipe(self.fds)                # earlier writers are closed in the new child so EOF reaches the earlier ones
        self.kids.add(pid)
        self.fds.append(w)
        return pid, w

    def reap(self, pid, deadline=10):
        """Bounded exact-pid WNOHANG poll of a fixture child; returns (rpid, status)."""
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            rpid, st = os.waitpid(pid, os.WNOHANG)
            if rpid:
                return rpid, st
            time.sleep(0.005)
        self.fail("fixture child did not exit within the bound")

    def start(self):
        info = {}

        def sp(res):
            info["pid"], info["w"] = self.spawn()
            return info["pid"]
        res, why = self.c.reserve(sp)
        return res, why, info

    def collect(self, n=1, deadline=10):
        end = time.monotonic() + deadline
        got = 0
        while got < n and time.monotonic() < end:
            got += self.c.poll()
            if got < n:
                time.sleep(0.005)
        return got

    def test_still_running_then_clean_exit_both_event_orders(self):
        for order in ("report_first", "exit_first"):
            with self.subTest(order):
                res, why, info = self.start()
                self.assertIsNone(why)
                self.assertEqual(self.c.poll(), 0)                    # still running: nothing collected or inferred
                self.assertEqual((res.exit_ok, self.c.pending()), (None, 1))
                if order == "report_first":
                    self.assertFalse(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
                os.write(info["w"], b"c")
                self.assertEqual(self.collect(), 1)
                self.assertEqual(self.c.pending(), 0)
                if order == "exit_first":
                    self.assertEqual(self.t.held(), 1)
                    self.assertTrue(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
                self.assertEqual(self.t.held(), 0)

    def test_nonzero_exit_holds_slot_but_is_collected(self):
        res, _, info = self.start()
        os.write(info["w"], b"f")
        self.assertEqual(self.collect(), 1)
        self.assertEqual(self.c.pending(), 0)
        self.assertIsNotNone(res.poisoned)
        self.assertFalse(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
        self.assertEqual(self.t.held(), 1)

    def test_failed_evidence_does_not_prevent_collection_and_no_second_wait(self):
        res, _, info = self.start()
        self.t.channel_eof(res, res.supervisor)                       # poisoned before the child exits
        os.write(info["w"], b"c")
        self.assertEqual(self.collect(), 1)
        self.assertEqual(self.t.held(), 1)
        with self.assertRaises(ChildProcessError):                    # already collected exactly once; nobody else may wait it
            os.waitpid(info["pid"], os.WNOHANG)

    def test_unrelated_child_is_left_for_its_own_parent_wait(self):
        res, _, info = self.start()
        upid, uw = self.spawn()
        os.write(info["w"], b"c")
        os.write(uw, b"c")
        self.assertEqual(self.collect(), 1)
        p, st = self.reap(upid)                                       # still collectable by its own parent wait (bounded WNOHANG)
        self.assertEqual((p, os.WEXITSTATUS(st)), (upid, 0))

    def test_refusal_at_capacity_creates_no_child(self):
        self.start(); self.start()
        calls = []
        res, why = self.c.reserve(lambda r: calls.append(1))
        self.assertEqual((res, why, calls), (None, "full", []))
        self.assertEqual(self.c.pending(), 2)

    def test_lost_status_echild_poisons_and_retires(self):
        res, _, info = self.start()
        os.write(info["w"], b"c")
        self.reap(info["pid"])                                        # someone else reaped it: our exact wait gets ECHILD
        self.assertEqual(self.c.poll(), 0)
        self.assertEqual(self.c.pending(), 0)
        self.assertIsNotNone(res.poisoned)
        self.assertEqual(self.t.held(), 1)
        self.assertIsNone(res.exit_ok)                                # no inferred zero status

    def test_duplicate_live_pid_is_ambiguous_and_original_untouched(self):
        res, _, info = self.start()
        r2, why = self.c.reserve(lambda r: info["pid"])
        self.assertEqual(why, "ambiguous")
        self.assertIsNone(r2.supervisor)
        self.assertEqual(self.c.pending(), 1)
        self.assertIsNone(res.poisoned)
        os.write(info["w"], b"c")
        self.assertEqual(self.collect(), 1)
        self.assertTrue(self.t.is_live(r2))                           # held, never freed by events

    def test_bad_pids_are_ambiguous_and_never_indexed(self):
        for bad in (None, 0, -5, True, "7", 1.0):
            with self.subTest(pid=repr(bad)):
                t = B.ConnectionReservations(2)                       # fresh table + collector per case: held slots never leak across cases
                c = B.SupervisorCollector(t)
                with mock.patch.object(B.os, "waitpid", side_effect=AssertionError("no wait may be attempted")) as w:
                    r, why = c.reserve(lambda x, b=bad: b)
                    self.assertEqual(why, "ambiguous")
                    self.assertEqual((t.held(), c.pending()), (1, 0))
                    self.assertTrue(t.is_live(r))                     # held, never freed
                    self.assertIsNone(r.supervisor)
                    self.assertEqual(c.poll(), 0)                     # nothing indexed, so nothing is waited on
                    w.assert_not_called()

    def test_capacity_is_separate_from_bad_pid_cases(self):
        for _ in range(2):
            r, why = self.c.reserve(lambda x: -5)
            self.assertEqual(why, "ambiguous")
        calls = []
        r, why = self.c.reserve(lambda x: calls.append(1))
        self.assertEqual((r, why, calls), (None, "full", []))         # both ambiguous reservations correctly remain held
        self.assertEqual((self.t.held(), self.c.pending()), (2, 0))

    def test_interrupted_poll_keeps_the_entry_and_collects_once(self):
        calls = []
        outcomes = [InterruptedError(), (0, 0), (4242, 0)]

        def fake(pid, flags):
            calls.append((pid, flags))
            o = outcomes.pop(0)
            if isinstance(o, BaseException):
                raise o
            return o
        res, why = self.c.reserve(lambda r: 4242)                     # fake pid: no real process is ever probed
        self.assertIsNone(why)
        with mock.patch.object(B.os, "waitpid", side_effect=fake):
            self.assertEqual(self.c.poll(), 0)                        # interrupted
            self.assertEqual((self.c.pending(), res.poisoned, res.exit_ok), (1, None, None))
            self.assertEqual(self.c.poll(), 0)                        # still running
            self.assertEqual(self.c.pending(), 1)
            self.assertEqual(self.c.poll(), 1)                        # collected exactly once
            self.assertEqual(self.c.poll(), 0)
        self.assertEqual(calls, [(4242, os.WNOHANG)] * 3)
        self.assertEqual((self.c.pending(), res.exit_ok), (0, True))
        self.assertTrue(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
        self.assertEqual(self.t.held(), 0)

    def test_wrong_pid_from_wait_is_lost_evidence_and_retired(self):
        calls = []

        def fake(pid, flags):
            calls.append((pid, flags))
            return (4243, 0)
        res, why = self.c.reserve(lambda r: 4242)
        self.assertIsNone(why)
        with mock.patch.object(B.os, "waitpid", side_effect=fake):
            self.assertEqual(self.c.poll(), 0)
            self.assertEqual(self.c.poll(), 0)
        self.assertEqual(calls, [(4242, os.WNOHANG)])                 # retired immediately, never waited again
        self.assertEqual(self.c.pending(), 0)
        self.assertIsNotNone(res.poisoned)
        self.assertIsNone(res.exit_ok)                                # no exit status inferred
        self.assertFalse(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
        self.assertEqual(self.t.held(), 1)

    def test_numeric_pid_reuse_with_stale_generation(self):
        res, _, info = self.start()
        stale_handle = res.supervisor
        os.write(info["w"], b"f")
        self.assertEqual(self.collect(), 1)
        # the same numeric pid is handed to a new generation by a (simulated) starter; it is just a fresh handle
        res2, why = self.c.reserve(lambda r: info["pid"])
        self.assertIsNone(why)
        self.assertIsNot(res2.supervisor, stale_handle)
        with self.assertRaises(ValueError):                           # the stale generation's handle cannot speak for the new one
            self.t.supervisor_exit(res2, stale_handle, 0)
        self.assertIsNone(res2.exit_ok)

    def test_entry_dropped_when_ownership_lost_without_waiting(self):
        res, _, info = self.start()
        self.t._live.clear()                                          # simulate loss of ownership
        self.assertEqual(self.c.poll(), 0)
        self.assertEqual(self.c.pending(), 0)
        os.write(info["w"], b"c")
        pid, st = self.reap(info["pid"])                              # the collector never reaped it (bounded exact WNOHANG)
        self.assertEqual((pid, os.WEXITSTATUS(st)), (info["pid"], 0))

    def test_no_wildcard_wait_or_signals_in_collector_source(self):
        with open(SRC) as fh:
            src = fh.read()
        import ast
        classes = [n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == "SupervisorCollector"]
        self.assertEqual(len(classes), 1)
        seg = ast.get_source_segment(src, classes[0])
        for forbidden in ("waitpid(-1", "os.wait(", "waitid", "os.kill", "killpg", "sleep", "WEXITSTATUS", "returncode"):
            self.assertNotIn(forbidden, seg, forbidden)
        self.assertIn("os.waitpid(pid, os.WNOHANG)", seg)
        # the Broker only accepts an optional collector; nothing in the production entrypoints constructs one
        self.assertNotIn("SupervisorCollector(", src[src.index("class Broker"):])


class BrokerCollectorIntegration(unittest.TestCase):
    """Optional SupervisorCollector inside Broker._reap, driven ONLY by mocked os.waitid/os.waitpid (no real wildcard wait, no real
    children, no signals). The mock records every wait so exactness is asserted directly."""

    S, OLD = 4242, 4243

    class R:
        def __init__(self, pid): self.si_pid = pid

    def make(self, reap_orphans=True, collector=True, relay=(), aux=None):
        b = object.__new__(B.Broker)
        self.t = B.ConnectionReservations(3)
        b.collector = B.SupervisorCollector(self.t) if collector else None
        b.children, b.aux, b._stop, b.reap_orphans = {}, None, False, reap_orphans
        self.events = []
        b._finish = lambda rec, st: (self.events.append(("finish", rec.pid)), b.children.pop(rec.pid, None))
        b._killpg = lambda rec, sig: self.events.append(("killpg", rec.pid, sig))
        b._aux_check = lambda: None
        for pid in relay:
            b.children[pid] = mock.Mock(pid=pid)
        if aux:
            b.aux = mock.Mock(pid=aux, returncode=None)
        return b

    def sup(self, b, pid=None):
        res, why = b.reserve_supervisor(lambda r: pid or self.S)
        self.assertEqual(why, None)
        return res

    def run_reap(self, b, peek, waitpid):
        """peek: list of pids the P_ALL peek shows in order (each shown until waitpid consumed it); waitpid(pid, opts) scripted."""
        shown = list(peek)

        def guard():
            if len(self.events) > 50:      # hard event limit: a spinning regression fails fast instead of looping forever
                raise AssertionError("runaway wait loop in _reap")

        def waitid(idtype, _id, opts):
            self.events.append(("waitid", idtype, bool(opts & os.WNOWAIT)))
            guard()
            if idtype == os.P_PID:
                return None
            return self.R(shown[0]) if shown else None

        def wp(pid, opts):
            self.events.append(("waitpid", pid, opts))
            guard()
            out = waitpid(pid, opts)
            if out[0] and shown and shown[0] == pid:
                shown.pop(0)
            return out
        with mock.patch.object(B.os, "waitid", waitid), mock.patch.object(B.os, "waitpid", wp):
            b._reap()

    def waits(self):
        return [e for e in self.events if e[0] == "waitpid"]

    def test_supervisor_exiting_after_poll_is_collected_exactly_not_as_orphan_both_orders(self):
        for order in ("report_first", "exit_first"):
            with self.subTest(order):
                b = self.make()
                res = self.sup(b)
                if order == "report_first":
                    self.assertFalse(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
                calls = {"n": 0}

                def wp(pid, opts):
                    calls["n"] += 1
                    return (0, 0) if calls["n"] == 1 else (pid, 0)     # running at the poll, exited before the peek
                self.run_reap(b, [self.S], wp)
                self.assertEqual([w[1:] for w in self.waits()], [(self.S, os.WNOHANG)] * 2)   # poll, then exact nonblocking
                self.assertEqual(b.collector.pending(), 0)
                self.assertFalse(b._stop)
                if order == "exit_first":
                    self.assertEqual(self.t.held(), 1)
                    self.assertTrue(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
                self.assertEqual(self.t.held(), 0)
                self.assertTrue(all(e[2] for e in self.events if e[0] == "waitid" and e[1] == os.P_ALL))
                self.assertEqual([e for e in self.events if e[0] in ("killpg", "finish")], [])

    def test_collector_polled_when_orphan_cleanup_disabled(self):
        b = self.make(reap_orphans=False)
        res = self.sup(b)
        self.run_reap(b, [], lambda pid, opts: (pid, 0))
        self.assertEqual(self.t.held(), 1)                      # exit credited, report still missing
        self.assertTrue(res.exit_ok)
        self.assertEqual(b.collector.pending(), 0)
        self.assertEqual([e for e in self.events if e[0] == "waitid" and e[1] == os.P_ALL], [])   # no wildcard peek at all

    def test_interruption_and_no_progress_yield_then_recover(self):
        b = self.make()
        res = self.sup(b)
        state = {"n": 0, "mode": "intr"}

        def wp(pid, opts):
            state["n"] += 1
            if state["n"] == 1:
                return (0, 0)                                   # poll: still running
            if state["mode"] == "intr":
                raise InterruptedError
            if state["mode"] == "none":
                return (0, 0)
            return (pid, 0)
        for mode in ("intr", "none"):
            state.update(n=0, mode=mode)
            self.run_reap(b, [self.S], wp)
            self.assertEqual(state["n"], 2, "exactly one exact attempt, then yield (no spin, no generic fall-through)")
            self.assertEqual(b.collector.pending(), 1)
            self.assertIsNone(res.exit_ok)
            self.assertEqual([w[1] for w in self.waits()], [self.S, self.S])
            self.events.clear()
        state.update(n=0, mode="ok")                            # recovery on a later pass (exact collection, not the poll)
        self.run_reap(b, [self.S], wp)
        self.assertEqual(b.collector.pending(), 0)
        self.assertTrue(res.exit_ok)

    def test_lost_status_is_never_a_clean_exit(self):
        b = self.make()
        res = self.sup(b)
        n = {"n": 0}

        def wp(pid, opts):
            n["n"] += 1
            if n["n"] == 1:
                return (0, 0)
            raise ChildProcessError
        self.run_reap(b, [self.S], wp)
        self.assertEqual(b.collector.pending(), 0)
        self.assertIsNone(res.exit_ok)
        self.assertIsNotNone(res.poisoned)
        self.assertFalse(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))
        self.assertEqual(self.t.held(), 1)                      # held for good
        self.assertEqual([w[1:] for w in self.waits()], [(self.S, os.WNOHANG)] * 2)   # poll + one exact attempt; no generic wait
        self.assertEqual([w for w in self.waits() if w[2] == 0], [])
        # a later pass is independent: a fresh peek of that number is an unrelated waitable child (no cross-pass blacklist),
        # reaped by exact nonblocking wait WITHOUT crediting the old reservation
        self.events.clear()
        self.run_reap(b, [self.S], lambda pid, opts: (pid, 0))
        self.assertEqual([w[1:] for w in self.waits()], [(self.S, os.WNOHANG)])
        self.assertIsNone(res.exit_ok)
        self.assertIsNotNone(res.poisoned)
        self.assertEqual(self.t.held(), 1)
        # a missing generic child (unowned peek) yields once instead of spinning
        self.events.clear()
        def gone(pid, opts):
            raise ChildProcessError
        self.run_reap(b, [999], gone)
        self.assertEqual([w[1:] for w in self.waits()], [(999, os.WNOHANG)])

    def lose(self, b, res_pid, phase):
        """Reserve a supervisor and lose its status in `phase`: 'poll' (collector.poll, before any peek) or 'exact' (after the first peek)."""
        res = self.sup(b, pid=res_pid)
        n = {"n": 0}

        def wp(pid, opts):
            n["n"] += 1
            if pid == res_pid and (phase == "poll" or n["n"] > 1):
                raise ChildProcessError
            return (0, 0) if pid == res_pid else (pid, 0)
        return res, wp

    def test_loss_in_both_phases_never_falls_through_to_generic_wait_in_same_pass(self):
        for phase in ("poll", "exact"):
            with self.subTest(phase):
                b = self.make()
                res, wp = self.lose(b, 600, phase)
                self.run_reap(b, [600, 601], wp)
                self.assertEqual([w[1] for w in self.waits()], [600] if phase == "poll" else [600, 600])
                self.assertEqual(b.collector.pending(), 0)
                self.assertIsNone(res.exit_ok)
                self.assertIsNotNone(res.poisoned)
                self.assertEqual(self.t.held(), 1)
                self.assertFalse(b._stop)
                self.assertLess(len(self.events), 10)            # yielded, no spin

    def test_later_pass_pid_reuse_is_unrelated_orphan_then_next_child(self):
        for phase in ("poll", "exact"):
            with self.subTest(phase):
                b = self.make()
                res, wp = self.lose(b, 600, phase)
                self.run_reap(b, [600, 601], wp)
                for _ in range(3):                               # independent later passes, fresh kernel peeks
                    self.events.clear()
                    self.run_reap(b, [600, 601], lambda pid, opts: (pid, 0))
                    self.assertEqual([w[1:] for w in self.waits()], [(600, os.WNOHANG), (601, os.WNOHANG)])
                self.assertIsNone(res.exit_ok)                   # old reservation never credited
                self.assertIsNotNone(res.poisoned)
                self.assertEqual(self.t.held(), 1)               # and still held
                self.assertEqual(b.collector.pending(), 0)

    def test_later_pass_pid_reuse_as_new_supervisor_is_a_new_generation(self):
        b = self.make()
        old, wp = self.lose(b, 600, "poll")
        self.run_reap(b, [], wp)
        new = self.sup(b, pid=600)
        self.assertIsNot(new, old)
        self.events.clear()
        self.run_reap(b, [600], lambda pid, opts: (pid, 0))      # exact collection for the NEW reservation only
        self.assertTrue(new.exit_ok)
        self.assertIsNone(old.exit_ok)
        self.assertIsNotNone(old.poisoned)
        self.assertEqual([w[1:] for w in self.waits()], [(600, os.WNOHANG)])   # collected by the poll; nothing left to peek

    def test_generic_wait_requires_returned_pid_equal_requested_orphan_and_aux(self):
        for target in ("orphan", "aux"):
            for collector in (True, False):
                with self.subTest(target=target, collector=collector):
                    pid = 999 if target == "orphan" else 700
                    b = self.make(collector=collector, aux=700 if target == "aux" else None)
                    # no progress: (0, 0) consumes nothing, never stops, never updates the aux, yields (no spin)
                    self.run_reap(b, [pid], lambda p, o: (0, 0))
                    self.assertEqual(len(self.waits()), 1)
                    self.assertFalse(b._stop)
                    if target == "aux":
                        self.assertIsNone(b.aux.returncode)
                    # a different pid than requested is no progress either
                    self.events.clear()
                    self.run_reap(b, [pid], lambda p, o: (p + 1, 0))
                    self.assertFalse(b._stop)
                    # interrupted yields
                    self.events.clear()
                    def intr(p, o):
                        raise InterruptedError
                    self.run_reap(b, [pid], intr)
                    self.assertEqual(len(self.waits()), 1)
                    # success consumes exactly once
                    self.events.clear()
                    self.run_reap(b, [pid], lambda p, o: (p, 0))
                    self.assertEqual([w[1] for w in self.waits()], [pid])
                    self.assertEqual(self.waits()[0][2], os.WNOHANG if collector else 0)
                    if target == "aux":
                        self.assertTrue(b._stop)
                        self.assertEqual(b.aux.returncode, 0)
                    else:
                        self.assertFalse(b._stop)

    def test_old_pid_generation_is_an_orphan_not_a_supervisor(self):
        b = self.make()
        res = self.sup(b)
        self.run_reap(b, [], lambda pid, opts: (pid, 0))        # first generation collected and retired
        self.assertEqual(b.collector.pending(), 0)
        self.events.clear()
        before = (res.exit_ok, self.t.held())
        self.run_reap(b, [self.S], lambda pid, opts: (pid, 0))  # an unrelated child now reuses the number
        self.assertEqual([w[1:] for w in self.waits()], [(self.S, os.WNOHANG)])   # generic exact nonblocking reap, not a collector wait
        self.assertEqual((res.exit_ok, self.t.held()), before)
        res2 = self.sup(b)                                      # a new reservation for the same number is a new generation
        self.assertIsNot(res2, res)
        self.assertIsNone(res2.exit_ok)

    def test_ownership_lost_entry_retired_without_wait_then_orphan_path(self):
        b = self.make()
        res = self.sup(b)
        self.t._live.clear()
        self.run_reap(b, [self.S], lambda pid, opts: (pid, 0))
        self.assertEqual(b.collector.pending(), 0)
        self.assertEqual([w[1:] for w in self.waits()], [(self.S, os.WNOHANG)])
        self.assertIsNone(res.exit_ok)

    def test_other_child_categories_unchanged_with_collector(self):
        b = self.make(relay=[501], aux=700)
        res = self.sup(b)
        peeks = [999, 501, 700]
        self.run_reap(b, peeks, lambda pid, opts: (0, 0) if pid == self.S else (pid, 0))
        ev = [e for e in self.events if e[0] in ("killpg", "waitpid", "finish") and e[1:2] != (self.S,)]
        self.assertEqual([e[0] for e in ev], ["waitpid", "killpg", "waitpid", "finish", "waitpid"])
        self.assertEqual([e[1] for e in ev if e[0] == "waitpid"], [999, 501, 700])
        self.assertTrue(b._stop)
        self.assertEqual(b.collector.pending(), 1)              # supervisor still running: untouched
        self.assertIsNone(res.exit_ok)

    def test_default_without_collector_is_unchanged(self):
        b = self.make(collector=False)
        self.assertIsNone(b.collector)
        self.run_reap(b, [999], lambda pid, opts: (pid, 0))
        self.assertEqual([w[1:] for w in self.waits()], [(999, 0)])
        with self.assertRaises(RuntimeError):
            b.reserve_supervisor(lambda r: 1)
        with self.assertRaises(TypeError):
            B.Broker.__init__(object.__new__(B.Broker), "x", None, None, collector=object())

    def test_overlapping_ownership_rejected_at_reserve_and_at_dispatch(self):
        b = self.make(relay=[501], aux=700)
        for pid in (501, 700):
            res, why = b.reserve_supervisor(lambda r, p=pid: p)
            self.assertEqual(why, "ambiguous")
            self.assertFalse(b.collector.owns(pid))
        self.assertEqual(b.collector.pending(), 0)
        # forced claim by two owners: nobody consumes the status
        b2 = self.make()
        self.sup(b2, pid=600)
        b2.children[600] = mock.Mock(pid=600)                   # (impossible for live children) a second claimant appears afterwards
        self.run_reap(b2, [600], lambda pid, opts: (0, 0))
        self.assertEqual(self.waits(), [])                      # conflict detected before any handler: not even the collector's poll
        self.assertIn(600, b2.children)
        self.assertEqual(b2.collector.pending(), 1)
        self.assertEqual([e for e in self.events if e[0] in ("killpg", "finish")], [])

    def test_conflicting_claim_checked_before_any_handler_both_directions(self):
        for reap_orphans in (True, False):
            for claim in ("relay", "aux"):
                with self.subTest(reap_orphans=reap_orphans, claim=claim):
                    b = self.make(reap_orphans=reap_orphans)
                    res = self.sup(b, pid=600)
                    self.assertFalse(self.t.terminal_report(res, res.supervisor, dict(CLEAN)))   # valid CLEAN already delivered
                    held = self.t.held()
                    polled = []
                    if claim == "relay":
                        b.children[600] = mock.Mock(pid=600)
                    else:
                        b.aux = mock.Mock(pid=600, returncode=None)
                        b.aux.poll = lambda: polled.append(1) or 0
                        b._aux_check = lambda: B.Broker._aux_check(b)      # real aux poll must be skipped on conflict
                    self.events.clear()
                    self.run_reap(b, [600], lambda pid, opts: (pid, 0))
                    self.assertEqual(self.waits(), [])
                    self.assertEqual([e for e in self.events if e[0] in ("killpg", "finish")], [])
                    self.assertEqual(polled, [])
                    self.assertEqual(self.t.held(), held)                  # nothing released or credited
                    self.assertIsNone(res.exit_ok)
                    self.assertEqual(b.collector.pending(), 1)
                    self.assertFalse(b._stop)
                    self.assertEqual([e for e in self.events if e[0] == "waitid" and e[1] == os.P_PID], [])

    def test_pid_validation_and_bounded_index(self):
        for bad in (0, -1, True, 2 ** 31, "7", None, 1.0):
            b = self.make()
            res, why = b.collector.reserve(lambda r, p=bad: p)
            self.assertEqual(why, "ambiguous", bad)
            self.assertEqual(b.collector.pending(), 0)
            self.assertEqual(self.t.held(), 1)                  # held for good, never indexed
        b = self.make()
        self.assertIsNone(b.collector.reserve(lambda r: 2 ** 31 - 1)[1])   # the largest representable pid is accepted
        b3 = self.make()
        for i in range(3):
            self.sup(b3, pid=1000 + i)
        self.assertEqual(b3.collector.reserve(lambda r: 5000), (None, "full"))
        self.assertLessEqual(b3.collector.pending(), 3)

    def test_reap_source_has_no_wildcard_wait_or_signal_to_supervisors(self):
        import inspect
        seg = inspect.getsource(B.Broker._reap)   # the actual method, independent of its signature
        for forbidden in ("waitpid(-1", "os.wait(", "os.kill(", "collector.kill", "sup.kill"):
            self.assertNotIn(forbidden, seg, forbidden)
        self.assertIn("collector.collect_exact(pid)", seg)


FRAME = b'{"terminal": true, "clean": true, "remaining_children": 0}\n'
# single frames whose JSON object repeats a field name; json.loads would silently keep the LAST value
DUP_FRAMES = {
    b"D": b'{"terminal": true, "clean": false, "clean": true, "remaining_children": 0}\n',
    b"E": b'{"terminal": true, "clean": true, "remaining_children": 1, "remaining_children": 0}\n',
    b"F": b'{"terminal": true, "clean": true, "\\u0063lean": true, "remaining_children": 0}\n',      # decoded-equivalent identical repeat
    b"G": b'{"terminal": true, "terminal": true, "clean": true, "remaining_children": 0}\n',         # literal identical repeat
}


# Control byte for "exit exactly SUP_WORKER_FAILED (10)". It must never collide with a DUP_FRAMES letter (those write a frame and keep running).
SUP_FAILED_CMD = b"W"


def _handoff_child(conn, report, close_fds=(), close_socks=(), close_readers=()):
    """Benign fixture child for Broker.handoff_connection. It inherits `conn` (its copy is the only usable one) and the ReportWriter, closes the
    broker's read end of its own report pipe, its unused socket peers, other children's control writers and other reservations' report read ends,
    then obeys one-byte commands from a private control pipe (parent side: the returned fd; EOF there = exit 0):
        x  exchange on the inherited socket: recv up to 16 bytes, reply b"pong:" + data     c  exit 0      f  exit 3
        R  write ONE clean frame, close the report end    r  write one clean frame only      q  close the report end
        h  truncated frame (no newline)    d  the clean frame twice    e  clean frame + extra byte    b  frame with clean=false
    The child's own reports are FIXTURE self-reports: they are not proof about a production supervisor tree. Returns (pid, control_wfd)."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            for fd in list(close_fds) + list(close_readers):
                try:
                    os.close(fd)
                except OSError:
                    pass
            os.close(w)
            for s in close_socks:
                if s is not conn:
                    try:
                        s.close()
                    except OSError:
                        pass
            if report.parent_read_fd >= 0:
                try:
                    os.close(report.parent_read_fd)
                except OSError:
                    pass
            wfd = report.fileno()
            while True:
                c = os.read(r, 1)
                if not c or c == b"c":
                    os._exit(0)
                if c == b"f":
                    os._exit(3)
                if c == SUP_FAILED_CMD:        # exactly SUP_WORKER_FAILED (10): the supervisor's own worker-failed status
                    os._exit(10)
                if c == b"x":
                    conn.settimeout(5)
                    d = conn.recv(16)
                    conn.sendall(b"pong:" + d)
                elif c == b"R":
                    os.write(wfd, FRAME)
                    os.close(wfd)
                elif c == b"r":
                    os.write(wfd, FRAME)
                elif c == b"q":
                    os.close(wfd)
                elif c == b"h":
                    os.write(wfd, FRAME[:20])
                elif c == b"d":
                    os.write(wfd, FRAME + FRAME)
                elif c == b"e":
                    os.write(wfd, FRAME + b"x")
                elif c == b"b":
                    os.write(wfd, b'{"terminal": true, "clean": false, "remaining_children": 0}\n')
                elif c == b"P":      # tolerant write: the broker may already have closed its read end (fail-closed registration test)
                    try:
                        os.write(wfd, FRAME)
                    except OSError:
                        pass
                elif c in DUP_FRAMES:
                    os.write(wfd, DUP_FRAMES[c])
        finally:
            os._exit(9)
    os.close(r)
    return pid, w


class ReportWireParser(unittest.TestCase):
    """parse_report: exactly one bounded newline-terminated JSON-object frame; the in-memory table API alone tolerates identical duplicates."""

    def test_exactly_one_frame_accepted(self):
        rep, why = B.parse_report(FRAME)
        self.assertIsNone(why)
        self.assertEqual(rep, CLEAN)

    def test_everything_else_rejected(self):
        bad = {"empty": b"", "truncated": FRAME[:-1], "partial": FRAME[:20], "duplicate_identical": FRAME + FRAME,
               "extra_byte": FRAME + b"x", "leading_newline": b"\n" + FRAME, "not_json": b"nope\n", "list": b"[1]\n",
               "too_large": b'{"a": "' + b"x" * B.REPORT_MAX + b'"}\n', "bad_utf8": b"\xff\xfe\n"}
        for label, data in bad.items():
            with self.subTest(label):
                rep, why = B.parse_report(data)
                self.assertIsNone(rep)
                self.assertTrue(why)

    def test_duplicate_field_names_rejected_even_when_identical_or_escaped(self):
        for label, data in (("clean_false_then_true", DUP_FRAMES[b"D"]), ("remaining_1_then_0", DUP_FRAMES[b"E"]),
                            ("escaped_equivalent", DUP_FRAMES[b"F"]), ("identical_literal", DUP_FRAMES[b"G"])):
            with self.subTest(label):
                self.assertEqual(B.parse_report(data), (None, "duplicate_field"))
        # nested duplicates are rejected too (every object goes through the hook)
        self.assertEqual(B.parse_report(b'{"a": {"x": 1, "x": 1}}\n'), (None, "duplicate_field"))
        self.assertEqual(B.parse_report(FRAME)[1], None)                      # the unique-field frame still parses

    def test_in_memory_table_tolerates_identical_duplicate_but_wire_does_not(self):
        rs = B.ConnectionReservations(1)
        sup = object()
        res, _ = rs.reserve(lambda r: sup)
        rs.terminal_report(res, sup, dict(CLEAN))
        self.assertFalse(rs.terminal_report(res, sup, dict(CLEAN)))       # idempotent in memory
        self.assertEqual(rs.held(), 1)
        self.assertEqual(B.parse_report(FRAME + FRAME)[1], "multiple_frames")   # but two frames on the wire are rejected


class BrokerConnectionHandoff(unittest.TestCase):
    """Broker.handoff_connection (DISABLED hook) on private socketpairs with benign fixture-owned direct children only, driven through the
    REAL Broker.poll() (selector for report channels, exact-pid collector for exits). Child exits are real and collected by the exact-pid
    collector; report frames are written by the FIXTURE CHILD into the real private pipe (a test self-report, not proof about a production
    supervisor tree). Not SSH runtime, not idle enforcement, not UID attribution, not an overall resource budget. UNRUN by the agent."""

    def setUp(self):
        self.pids, self.writers, self.socks, self.brokers, self.sels = [], [], [], [], []
        self.addCleanup(self.cleanup)
        self.new_broker(2)

    def new_broker(self, cap):
        self.t = B.ConnectionReservations(cap)
        ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(ls)
        b = B.Broker("unused", None, None, listener=ls, collector=B.SupervisorCollector(self.t))
        self.brokers.append(b)
        self.sels.append(b.sel)
        self.b = b

    def cleanup(self):
        for w in self.writers:
            try:
                os.close(w)
            except OSError:
                pass
        left = drain_owned_children(self.pids, os.waitpid, os.kill, time.monotonic, time.sleep, deadline=3.0, grace=3.0)
        for b in self.brokers:
            b._report_close_all()
        for s in self.socks:
            s.close()
        for sel in self.sels:
            sel.close()
        self.assertEqual(left, [], "fixture children not reaped")

    def pair(self):
        a, p = socket.socketpair()
        self.socks += [a, p]
        p.settimeout(5)
        return a, p

    def eof(self, peer):
        try:
            return peer.recv(1) == b""
        except socket.timeout:
            return False

    def starter(self, log, sink=None):
        def spawn(res, conn, report):
            log.append("spawn")
            if sink is not None:
                sink.append(report)
            pid, w = _handoff_child(conn, report, close_fds=self.writers, close_socks=self.socks,
                                    close_readers=[c.rfd for c in self.b._rmap().values()])
            self.pids.append(pid)
            self.writers.append(w)
            return pid
        return spawn

    def boom(self, log, exc, sink=None):
        def spawn(res, conn, report):
            log.append("spawn")
            if sink is not None:
                sink.append(report)
            raise exc
        return spawn

    def hand(self, sink=None):
        a, p = self.pair()
        res, why = self.b.handoff_connection(a, self.starter([], sink))
        self.assertIsNone(why)
        return res, p, len(self.writers) - 1

    def cmd(self, i, data):
        os.write(self.writers[i], data)

    def exchange(self, i, p, data=b"ping"):
        p.settimeout(5)
        p.sendall(data)
        self.cmd(i, b"x")
        self.assertEqual(p.recv(32), b"pong:" + data)

    def pump(self, cond, timeout=5.0):
        """Drive the broker's own event loop (report channels AND exact-pid collection) until cond() or the hard deadline."""
        end = time.monotonic() + timeout
        while not cond():
            if time.monotonic() >= end:
                return False
            self.b.poll(0.02)
        return True

    def wait_pending_zero(self):
        """Exit event source only (collector); fails at the deadline instead of silently continuing."""
        end = time.monotonic() + 5
        while self.b.collector.pending() and time.monotonic() < end:
            self.b.collector.poll()
            time.sleep(0.01)
        self.assertEqual(self.b.collector.pending(), 0, "supervisor not collected before the deadline")

    def wait_exited_unreaped(self, i):
        """Bounded handshake: the fixture child has really exited (kernel peek, nothing reaped or consumed)."""
        end = time.monotonic() + 5
        while time.monotonic() < end:
            if os.waitid(os.P_PID, self.pids[i], os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return
            time.sleep(0.01)
        self.fail("fixture child did not exit before the deadline")

    # -- refusals / failures ---------------------------------------------------------------------------------------------------------
    def test_refusals_close_conn_without_starter_and_survive(self):
        log, sink = [], []
        a, p = self.pair()
        self.assertIsNone(self.b.handoff_connection(a, self.starter(log, sink))[1])
        self.assertEqual(a.fileno(), -1)
        a2, p2 = self.pair()
        self.assertIsNone(self.b.handoff_connection(a2, self.starter(log, sink))[1])      # capacity 2: second fits
        a3, p3 = self.pair()
        self.assertEqual(self.b.handoff_connection(a3, self.starter(log, sink)), (None, "full"))
        self.assertEqual(log, ["spawn", "spawn"])                                          # never invoked at capacity
        self.assertEqual(len(sink), 2)                                                     # and no report channel was created for the refusal
        self.assertEqual(a3.fileno(), -1)
        self.assertTrue(self.eof(p3))
        self.assertEqual(self.t.held(), 2)
        self.assertEqual(self.b.collector.pending(), 2)
        self.assertEqual(len(self.b._rmap()), 2)                                           # state bounded by capacity
        self.b._stop = True
        a4, p4 = self.pair()
        self.assertEqual(self.b.handoff_connection(a4, self.starter(log, sink)), (None, "stopped"))
        self.assertEqual(a4.fileno(), -1)
        self.assertTrue(self.eof(p4))
        self.b._stop = False
        self.b._shut = True                                                                # shut down
        a5, p5 = self.pair()
        self.assertEqual(self.b.handoff_connection(a5, self.starter(log, sink)), (None, "stopped"))
        self.assertTrue(self.eof(p5))
        self.assertEqual(log, ["spawn", "spawn"])
        self.assertEqual((self.t.held(), len(sink), len(self.b._rmap())), (2, 2, 2))

    def test_missing_collector_closes_and_raises(self):
        self.b.collector = None
        a, p = self.pair()
        log = []
        with self.assertRaises(RuntimeError):
            self.b.handoff_connection(a, self.starter(log))
        self.assertEqual(log, [])
        self.assertEqual(a.fileno(), -1)
        self.assertTrue(self.eof(p))

    def assert_report_closed(self, report):
        self.assertEqual(report.fd, -1)
        with self.assertRaises(OSError):
            os.fstat(report.parent_read_fd)          # the broker's read end is gone too (checked immediately: no fd reuse in between)
        self.assertEqual(self.b._rmap(), {})

    def test_definite_failure_frees_slot_closes_and_leaves_no_report_descriptors(self):
        a, p = self.pair()
        log, sink = [], []
        self.assertEqual(self.b.handoff_connection(a, self.boom(log, B.StartFailedNoChild(), sink)), (None, "no_child"))
        self.assertEqual(a.fileno(), -1)
        self.assertTrue(self.eof(p))
        self.assertEqual(self.t.held(), 0)
        self.assert_report_closed(sink[0])

    def test_ambiguous_failures_hold_without_retry_and_close_everything(self):
        for exc in (RuntimeError("x"), OSError("y")):
            a, p = self.pair()
            log, sink = [], []
            res, why = self.b.handoff_connection(a, self.boom(log, exc, sink))
            self.assertEqual(why, "ambiguous")
            self.assertEqual(log, ["spawn"])                                               # exactly one attempt: no retry
            self.assertEqual(a.fileno(), -1)
            self.assertTrue(self.eof(p))
            self.assertEqual(self.b.collector.pending(), 0)                                # nothing indexed: nothing could ever free it
            self.assert_report_closed(sink[0])
        self.assertEqual(self.t.held(), 2)
        a, p = self.pair()
        self.assertEqual(self.b.handoff_connection(a, self.starter([])), (None, "full"))   # held slots keep counting
        self.assertTrue(self.eof(p))

    def test_propagated_interrupt_closes_socket_and_report_and_holds_ambiguous(self):
        a, p = self.pair()
        log, sink = [], []
        with self.assertRaises(KeyboardInterrupt):
            self.b.handoff_connection(a, self.boom(log, KeyboardInterrupt(), sink))
        self.assertEqual(a.fileno(), -1)
        self.assertTrue(self.eof(p))
        self.assertEqual(self.t.held(), 1)
        self.assertEqual(self.b.collector.pending(), 0)
        self.assertEqual(log, ["spawn"])
        self.assert_report_closed(sink[0])

    def test_report_channel_creation_failure_is_a_definite_no_child(self):
        a, p = self.pair()
        log = []
        with mock.patch.object(B.os, "pipe", side_effect=OSError("emfile")):
            self.assertEqual(self.b.handoff_connection(a, self.starter(log)), (None, "no_child"))
        self.assertEqual((log, self.t.held(), a.fileno()), ([], 0, -1))

    # -- success: real data on the inherited socket, real report + real exact wait ------------------------------------------------------
    def test_success_real_exchange_report_and_exit_release_only_together_then_reuse(self):
        a, p = self.pair()
        log, sink = [], []
        res, why = self.b.handoff_connection(a, self.starter(log, sink))
        self.assertIsNone(why)
        self.assertEqual(a.fileno(), -1)                                                   # the broker's socket copy is gone
        self.assertEqual(sink[0].fd, -1)                                                   # and so is its report write end
        self.assertEqual(list(self.b._rmap()), [res])                                      # receiving end bound to this reservation
        self.assertEqual(self.t.held(), 1)
        self.exchange(0, p)                                                                # bidirectional data on the inherited accepted socket
        self.exchange(0, p, b"again")
        p.shutdown(socket.SHUT_RDWR)                                                       # peer EOF alone never releases or poisons
        self.assertFalse(self.pump(lambda: False, 0.3))
        self.assertEqual((self.t.held(), res.terminal, res.exit_ok, res.poisoned), (1, None, None, None))
        self.cmd(0, b"R")                                                                  # real report frame + end of report stream
        self.assertTrue(self.pump(lambda: res.terminal == "clean"))
        self.assertEqual((self.t.held(), res.exit_ok), (1, None))                          # report alone never releases
        self.assertEqual(self.b._rmap(), {})                                               # stream complete: descriptor closed
        self.cmd(0, b"c")                                                                  # real exit, collected by the exact-pid wait
        self.assertTrue(self.pump(lambda: self.t.held() == 0))
        self.assertEqual(self.b.collector.pending(), 0)
        self.assertEqual(self.b._report_event(res), None)                                  # stale handle: ignored, no error, no change
        a2, p2 = self.pair()
        self.assertIsNone(self.b.handoff_connection(a2, self.starter(log))[1])             # slot reusable
        self.assertEqual(log, ["spawn", "spawn"])

    def test_report_and_exit_in_both_orders(self):
        for order in ("report_first", "exit_first"):
            with self.subTest(order):
                self.new_broker(1)
                res, p, i = self.hand()
                if order == "report_first":
                    self.cmd(i, b"R")
                    self.assertTrue(self.pump(lambda: res.terminal == "clean"))
                    self.assertEqual(self.t.held(), 1)
                    self.cmd(i, b"c")
                else:
                    self.cmd(i, b"R")
                    self.cmd(i, b"c")
                    self.wait_pending_zero()                                               # exact wait only: the report is still unread
                    self.assertEqual((res.terminal, res.exit_ok, self.t.held()), (None, True, 1))
                self.assertTrue(self.pump(lambda: self.t.held() == 0))
                self.assertEqual((self.b.collector.pending(), self.b._rmap()), (0, {}))

    def test_report_without_exit_and_exit_without_report_never_release(self):
        self.new_broker(2)
        res0, p0, i0 = self.hand()
        res1, p1, i1 = self.hand()
        self.cmd(i0, b"R")                                                                 # clean report, child keeps running
        self.assertFalse(self.pump(lambda: self.t.held() == 0, 0.4))
        self.assertEqual((res0.terminal, res0.exit_ok, self.t.held()), ("clean", None, 2))
        self.cmd(i1, b"c")                                                                 # clean real exit, no report at all
        self.assertTrue(self.pump(lambda: res1.poisoned is not None))
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 1))
        self.assertEqual(self.t.held(), 2)
        self.assertEqual(res1.poisoned, "EOF without a terminal report")

    def test_report_defects_and_abnormal_exit_hold_forever(self):
        for label, cmds, check_terminal in (("truncated", b"hc", True), ("duplicate_identical", b"dc", True), ("extra_byte", b"ec", True),
                                            ("not_clean", b"bc", True), ("missing", b"c", True), ("valid_but_abnormal_exit", b"Rf", False)):
            with self.subTest(label):
                self.new_broker(1)
                res, p, i = self.hand()
                for c in cmds:
                    self.cmd(i, bytes([c]))
                self.assertTrue(self.pump(lambda: res.poisoned is not None and self.b.collector.pending() == 0))
                self.assertEqual(self.t.held(), 1)
                if check_terminal:
                    self.assertIsNone(res.terminal)
                self.assertEqual(self.b._rmap(), {})                                       # descriptor closed on this failure path too
                a, p2 = self.pair()
                self.assertEqual(self.b.handoff_connection(a, self.starter([])), (None, "full"))   # the slot is never freed by anything
                self.assertFalse(self.pump(lambda: self.t.held() == 0, 0.2))

    def test_supervisor_failed_command_cannot_overlap_duplicate_frame_commands(self):
        self.assertEqual(len(SUP_FAILED_CMD), 1)
        self.assertNotIn(SUP_FAILED_CMD, DUP_FRAMES)
        # no other single-letter fixture command may be shadowed either: every DUP_FRAMES letter must still reach its own frame writer
        self.assertTrue(all(len(k) == 1 and k != SUP_FAILED_CMD for k in DUP_FRAMES))

    def test_duplicate_field_frames_over_real_pipe_never_free_even_after_exact_reap(self):
        # Two deterministic orders (no timing dependence). The invariant in both: the slot stays held, no terminal credit, no reader left.
        #   frame_first: the invalid frame is processed BEFORE the exit is permitted, so exit_ok can never be set (stays None).
        #   exit_first : the exit is collected (collector only) while the frame is still unread, so exit_ok is legitimately True.
        for letter in sorted(DUP_FRAMES):
            for order in ("frame_first", "exit_first"):
                with self.subTest(letter=letter, order=order):
                    self.new_broker(1)
                    res, p, i = self.hand()
                    self.cmd(i, letter)
                    if order == "frame_first":
                        self.cmd(i, b"q")
                        self.assertTrue(self.pump(lambda: res.poisoned is not None))      # frame consumed and rejected first
                        self.assertEqual(res.exit_ok, None)
                        self.cmd(i, b"c")                                                  # zero exit: exact reap would normally credit
                        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 0))
                        expect_exit = None
                    else:
                        self.cmd(i, b"c")
                        self.wait_pending_zero()                                           # exact wait only: the frame is still unread
                        self.assertEqual((res.terminal, res.exit_ok, self.t.held()), (None, True, 1))
                        self.assertTrue(self.pump(lambda: res.poisoned is not None))
                        expect_exit = True
                    self.assertEqual((self.t.held(), res.terminal, res.exit_ok), (1, None, expect_exit))
                    self.assertEqual(self.b._rmap(), {})
                    self.assertFalse(self.pump(lambda: self.t.held() == 0, 0.2))
                    a, p2 = self.pair()
                    self.assertEqual(self.b.handoff_connection(a, self.starter([])), (None, "full"))

    def test_pipe_nonblocking_failure_closes_both_ends_once_and_is_a_definite_no_child(self):
        a, p = self.pair()
        log, fds = [], []
        real_pipe = os.pipe

        def pipe():
            r, w = real_pipe()
            fds.extend((r, w))
            return r, w
        with mock.patch.object(B.os, "pipe", side_effect=pipe), mock.patch.object(B.os, "set_blocking", side_effect=OSError("boom")):
            self.assertEqual(self.b.handoff_connection(a, self.starter(log)), (None, "no_child"))
            for fd in fds:                                                                 # checked immediately: no reuse in between
                with self.assertRaises(OSError):
                    os.fstat(fd)
        self.assertEqual(len(fds), 2)
        self.assertEqual((log, self.t.held(), a.fileno(), self.b._rmap()), ([], 0, -1, {}))
        self.assertTrue(self.eof(p))
        res, _, _ = self.hand()                                                            # capacity restored
        self.assertEqual(self.t.held(), 1)
        with mock.patch.object(B.os, "set_blocking", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                B.ReportChannel()                                                          # direct construction propagates, nothing left open

    def test_selector_registration_failure_fails_closed_holds_and_keeps_exact_child_collectable(self):
        self.new_broker(3)
        res0, p0, i0 = self.hand()                                                         # independent reservation with a live registration
        reg_before = self.b.sel.get_map().keys()
        log, sink = [], []
        a, p = self.pair()
        with mock.patch.object(self.b.sel, "register", side_effect=OSError("enomem")):
            res1, why = self.b.handoff_connection(a, self.starter(log, sink))
        i1 = len(self.writers) - 1
        self.assertEqual(why, "ambiguous")                                                 # no retry, never reported as cleanly started
        self.assertEqual(log, ["spawn"])
        self.assertEqual(a.fileno(), -1)
        self.assertEqual(list(self.b._rmap()), [res0])                                     # no stale entry for the failed one
        self.assertEqual(sink[0].fd, -1)
        with self.assertRaises(OSError):
            os.fstat(sink[0].parent_read_fd)                                               # owned read end closed (checked immediately)
        self.assertEqual(set(self.b.sel.get_map().keys()), set(reg_before))               # nothing unregistered, nothing extra registered
        self.assertIsNotNone(res1.poisoned)
        self.assertEqual(self.t.held(), 2)
        self.cmd(i1, b"P")                                                                 # clean report attempt, then a real zero exit
        self.cmd(i1, b"c")
        self.assertTrue(self.pump(lambda: self.b.collector.pending() == 1))               # exact child collected; res0 still pending
        for _ in range(5):
            self.b.poll(0.02)
        self.assertEqual((self.t.held(), res1.terminal), (2, None))                        # neither freed nor completed
        self.assertEqual(list(self.b._rmap()), [res0])
        a3, p3 = self.pair()
        self.assertIsNone(self.b.handoff_connection(a3, self.starter(log))[1])             # one slot of 3 still free: no false release
        self.assertEqual(log, ["spawn", "spawn"])
        a4, p4 = self.pair()
        self.assertEqual(self.b.handoff_connection(a4, self.starter(log)), (None, "full"))
        self.cmd(i0, b"R")                                                                 # the unrelated reservation still works end to end
        self.cmd(i0, b"c")
        self.assertTrue(self.pump(lambda: self.t.held() == 2 and res0 not in self.b._rmap() and self.b.collector.pending() == 1))

    def test_oversized_report_is_rejected_without_unbounded_buffering(self):
        self.new_broker(1)
        res, p, i = self.hand()
        ch = self.b._rmap()[res]
        ch.buf = b"x" * B.REPORT_MAX                                                       # already at the bound...
        self.cmd(i, b"r")                                                                  # ...one more byte can only be rejected
        self.assertTrue(self.pump(lambda: res.poisoned is not None))
        self.assertEqual((self.t.held(), self.b._rmap()), (1, {}))

    def test_peer_eof_alone_never_releases(self):
        res, p, i = self.hand()
        p.shutdown(socket.SHUT_RDWR)
        self.assertFalse(self.pump(lambda: self.t.held() == 0, 0.4))
        self.assertEqual((self.t.held(), res.poisoned), (1, None))

    def test_independent_concurrent_reservations_capacity_and_cleanup(self):
        res0, p0, i0 = self.hand()
        res1, p1, i1 = self.hand()
        self.assertEqual(len(self.b._rmap()), 2)
        a3, p3 = self.pair()
        self.assertEqual(self.b.handoff_connection(a3, self.starter([])), (None, "full"))
        self.assertEqual((len(self.b._rmap()), self.t.held()), (2, 2))
        self.exchange(i0, p0, b"aa")
        self.exchange(i1, p1, b"bb")                                                       # separate accepted sockets, separate data
        self.cmd(i1, b"h")                                                                 # child 1: truncated frame, then exits
        self.cmd(i1, b"c")
        self.cmd(i0, b"R")                                                                 # child 0: complete clean pair
        self.cmd(i0, b"c")
        self.assertTrue(self.pump(lambda: self.t.held() == 1 and res1.poisoned is not None and self.b.collector.pending() == 0))
        self.assertFalse(self.t.is_live(res0))
        self.assertTrue(self.t.is_live(res1))                                              # child 1's failure did not free or disturb child 0
        self.assertEqual(self.b._rmap(), {})
        a4, p4 = self.pair()
        res4, why = self.b.handoff_connection(a4, self.starter([]))                        # the one freed slot is reusable
        self.assertIsNone(why)
        self.assertEqual((len(self.b._rmap()), self.t.held()), (1, 2))
        a5, p5 = self.pair()
        self.assertEqual(self.b.handoff_connection(a5, self.starter([])), (None, "full"))  # the held slot still counts

    def test_wire_binding_ignores_numbers_and_message_content(self):
        import inspect
        src = inspect.getsource(B.Broker._report_event)
        for needle in ("pid", "uid", "getpeer", "recvmsg"):
            self.assertNotIn(needle, src, needle)
        res, p, i = self.hand()
        self.assertTrue(all(type(k) is B.ConnectionReservation for k in self.b._rmap()))
        # a frame that claims other identities is just an unknown shape: poisoned, never credited, never re-bound
        rep, why = B.parse_report(b'{"terminal": true, "clean": true, "remaining_children": 0, "reservation": 99}\n')
        self.assertIsNone(why)
        self.assertFalse(self.t.terminal_report(res, res.supervisor, rep))
        self.assertIsNotNone(res.poisoned)
        self.assertEqual(self.t.held(), 1)

    # -- bounded shutdown collection of supervisors (disabled path) ---------------------------------------------------------------------
    def shut_ready(self, reap_orphans=False):
        b = self.b
        b.reap_orphans, b.grace = reap_orphans, 0.1
        return b

    def test_shutdown_credits_a_complete_clean_pair_one_exits_before_and_one_is_held(self):
        b = self.shut_ready()
        res0, p0, i0 = self.hand()
        res1, p1, i1 = self.hand()
        self.cmd(i0, b"R")
        self.cmd(i0, b"c")                                                                 # child 0: complete clean pair, gone before shutdown
        self.wait_exited_unreaped(i0)
        self.cmd(i1, b"R")                                                                 # child 1: clean report, but held running (bounded handshake)
        ch1 = b._rmap()[res1]
        t0 = time.monotonic()
        b.shutdown(deadline=0.5)
        self.assertLess(time.monotonic() - t0, 2.5)                                        # one budget, no fresh deadline
        self.assertFalse(self.t.is_live(res0))                                             # complete pair credited during shutdown
        self.assertEqual((b.collector.pending(), self.t.held(), res1.terminal), (1, 1, "clean"))
        self.assertEqual((b._rmap(), ch1.rfd, ch1.writer.fd), ({}, -1, -1))                # every report descriptor closed on return
        os.kill(self.pids[i1], 0)                                                          # never signalled
        self.cmd(i1, b"c")
        self.wait_pending_zero()
        self.assertEqual(self.t.held(), 0)                                                 # the earlier real report + this exact wait

    def test_shutdown_without_reports_both_slots_stay_held_even_after_exact_waits(self):
        b = self.shut_ready()
        res0, p0, i0 = self.hand()
        res1, p1, i1 = self.hand()
        self.cmd(i0, b"c")                                                                 # exits before shutdown, never reported
        self.wait_exited_unreaped(i0)
        chans = list(b._rmap().values())
        t0 = time.monotonic()
        b.shutdown(deadline=0.4)                                                           # child 1 is held by the handshake through the deadline
        self.assertLess(time.monotonic() - t0, 2.5)
        self.assertEqual((b.collector.pending(), self.t.held()), (1, 2))
        self.assertIsNotNone(res0.poisoned)                                                # EOF without a report: held for good
        self.assertIsNone(res0.terminal)                                                   # nothing was synthesised from EOF/exit
        self.assertEqual((b._rmap(), [c.rfd for c in chans]), ({}, [-1, -1]))
        self.cmd(i1, b"c")
        self.wait_pending_zero()
        self.assertEqual((self.t.held(), res1.exit_ok, res1.terminal), (2, True, None))    # both stay held after their exact waits

    def test_shutdown_drains_real_exit_with_real_report_without_relays(self):
        b = self.shut_ready()
        res, p, i = self.hand()
        p.shutdown(socket.SHUT_RDWR)                                       # peer EOF: no credit
        self.cmd(i, b"R")
        self.cmd(i, b"c")                                                  # REAL clean exit of the fixture child
        t0 = time.monotonic()
        b.shutdown(deadline=0.5)
        self.assertLess(time.monotonic() - t0, 2.5)
        self.assertEqual((self.b.collector.pending(), self.t.held(), self.b._rmap()), (0, 0, {}))

    def test_shutdown_real_exit_without_report_stays_held_and_nothing_synthesised(self):
        b = self.shut_ready()
        res, p, i = self.hand()
        p.shutdown(socket.SHUT_RDWR)                                       # EOF alone is never evidence
        self.cmd(i, b"c")
        b.shutdown(deadline=0.5)
        self.assertEqual((b.collector.pending(), self.t.held()), (0, 1))   # collected, but no report: held
        self.assertIsNone(res.terminal)

    def test_shutdown_does_not_spin_on_held_only_slots(self):
        b = self.shut_ready()
        a, p = self.pair()
        self.assertEqual(b.handoff_connection(a, self.boom([], RuntimeError("x")))[1], "ambiguous")
        t0 = time.monotonic()
        with mock.patch.object(B.time, "sleep", side_effect=AssertionError("loop entered for a held-only slot")):
            b.shutdown(deadline=5)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(self.t.held(), 1)

    def test_shutdown_default_without_collector_unchanged(self):
        b = self.shut_ready()
        b.collector = None
        with mock.patch.object(B.os, "waitpid", side_effect=AssertionError), mock.patch.object(B.os, "waitid", side_effect=AssertionError):
            b.shutdown(deadline=0.2)

    def test_relay_finishing_first_then_supervisor_only_drain_skips_orphans(self):
        b = self.shut_ready(reap_orphans=True)
        res, p, i = self.hand()
        self.cmd(i, b"R")                                                  # real report (EOF only once the child really exits)
        relay = 999991
        b.children[relay] = mock.Mock(pid=relay, term_at=None, killed=True)
        b.cancel = mock.Mock()
        b._reap_owned = lambda pid, rec: b.children.pop(pid, None)
        passes, peeks = [], []
        orig = b._reap
        b._reap = lambda orphans=True: (passes.append(orphans), orig(orphans=orphans))[1]

        def waitid(idtype, _id, opts):
            if idtype == os.P_ALL:
                peeks.append(len(passes))
                return None
            if _id == relay:
                os.write(self.writers[0], b"c")                           # supervisor really exits after the relay finished
                return mock.Mock(si_pid=relay)
            raise AssertionError("unexpected waitid")
        with mock.patch.object(B.os, "waitid", waitid), mock.patch.object(B.os, "killpg", side_effect=AssertionError("signal")):
            b.shutdown(deadline=2)
        self.assertEqual(passes[0], True)
        self.assertTrue(all(x is False for x in passes[1:]))
        self.assertEqual(peeks, [1])                                       # orphan peek only in the relay pass
        self.assertEqual((b.children, b.collector.pending(), self.t.held()), ({}, 0, 0))

    def test_ownership_conflicts_block_every_wait_poll_signal_and_credit(self):
        b = self.shut_ready()
        res, why = b.reserve_supervisor(lambda r: 5555)                    # supervisor claim on 5555 (no real child: fixture is mocked)
        self.assertIsNone(why)
        b.children[5555] = mock.Mock(pid=5555, term_at=None, killed=False)   # overlapping relay claim
        b.aux = mock.Mock(pid=5555, returncode=None)                       # and an aux claim
        b.cancel = mock.Mock()
        b._killpg = mock.Mock()
        boom = AssertionError("touched a conflicting pid")
        with mock.patch.object(B.os, "waitpid", side_effect=boom), mock.patch.object(B.os, "waitid", side_effect=boom), \
                mock.patch.object(B.os, "killpg", side_effect=boom), mock.patch.object(B.os, "kill", side_effect=boom), \
                mock.patch.object(B.sys, "stderr"):
            b.shutdown(deadline=0.3)
        b.cancel.assert_not_called()
        b._killpg.assert_not_called()
        b.aux.poll.assert_not_called()
        self.assertEqual((b.collector.pending(), self.t.held()), (1, 1))   # untouched, uncredited

    def test_shutdown_never_signals_supervisors_in_source(self):
        with open(SRC) as fh:
            src = fh.read()
        seg = src[src.index("    def shutdown(self, deadline=None):"):src.index("# -- client helper")]
        for forbidden in ("os.kill(", "collector.kill", "sup.kill", "waitpid(-1", "os.wait("):
            self.assertNotIn(forbidden, seg, forbidden)

    def test_source_has_no_wildcard_wait_or_signal_in_handoff(self):
        with open(SRC) as fh:
            src = fh.read()
        seg = src[src.index("    def handoff_connection("):src.index("    def _aux_check(self):")]
        for forbidden in ("waitpid(", "os.wait", "os.kill", "killpg", ".listen(", ".accept("):
            self.assertNotIn(forbidden, seg, forbidden)


# ---------------------------------------------------------------------------------------------------------------------------------
# Guarded internal PID1 pilot (hoss_front_entry._guarded_inet_pilot / _pilot_run + the one main_front hook). Library-level: real Broker,
# real SharedAdmission/collector/table, a real loopback TCP listener on an ephemeral port, benign fixture children only. UNRUN by the agent.
def _load_entry():
    path = os.path.join(JB, "image", "hoss_front_entry.py")
    spec = importlib.util.spec_from_file_location("hoss_front_entry_under_test", path)
    m = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"hoss_broker": B}):
        spec.loader.exec_module(m)
    return m


E = _load_entry()


class GuardedPilotEntry(unittest.TestCase):
    """Orders and verdicts of the guarded pilot. The default entry is unchanged; the pilot is reachable only by an explicit call."""

    def setUp(self):
        self.pids, self.writers, self.socks, self.clients = [], [], [], []
        self.spawned = []
        self.err = None
        self.done = False
        self.addCleanup(self.cleanup)

    def cleanup(self):
        for c in self.clients:
            try:
                c.close()
            except OSError:
                pass
        for w in self.writers:
            try:
                os.close(w)
            except OSError:
                pass
        left = drain_owned_children(self.pids, os.waitpid, os.kill, time.monotonic, time.sleep, deadline=3.0, grace=3.0)
        for s in self.socks:
            s.close()
        self.assertEqual(left, [], "fixture children not reaped")

    # ---- default entry unchanged / pilot not reachable ----------------------------------------------------------------------------
    def entry_src(self):
        with open(os.path.join(JB, "image", "hoss_front_entry.py")) as fh:
            return fh.read()

    def test_default_invocation_is_unchanged_and_the_pilot_has_no_caller_or_switch(self):
        import ast
        s = self.entry_src()
        main_block = s[s.index('if __name__ == "__main__":'):]
        self.assertEqual(main_block.strip(), 'if __name__ == "__main__":\n    sys.exit(hoss_broker.main_front(sys.argv))')
        self.assertNotIn("os.environ", s)
        self.assertNotIn("getenv", s)
        self.assertNotIn("argparse", s)
        tree = ast.parse(s)
        callers = {}
        for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            for c in [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]:
                callers.setdefault(c.func.id, set()).add(fn.name)
        self.assertNotIn("_guarded_inet_pilot", callers)          # nothing in the module calls it
        self.assertNotIn("_pilot_run", callers)
        # the stock image and the broker never mention the pilot
        for rel in ("Containerfile.front", "hoss_broker.py", "hoss_front_stage.py", "sshd_config.front", "entrypoint.sh"):
            with open(os.path.join(JB, "image", rel)) as fh:
                t = fh.read()
            self.assertNotIn("_guarded_inet_pilot", t, rel)
            self.assertNotIn("_pilot_run", t, rel)
        self.assertIn('ENTRYPOINT ["/usr/bin/python3", "-E", "-s", "/opt/hoss/hoss_front_entry.py"]',
                      open(os.path.join(JB, "image", "Containerfile.front")).read())

    def test_hook_is_after_all_setup_and_before_the_authentication_sshd(self):
        with open(SRC) as fh:
            s = fh.read()
        mf = s[s.index("def main_front("):s.index("def main(argv=None)")]
        self.assertTrue(mf.startswith("def main_front(argv=None, _pilot=None):"))
        self.assertEqual(mf.count("_pilot("), 1)
        i = mf.index("return _pilot(b)")
        for earlier in ("len(argv) != 1", "os.getpid() != 1", "stage_from_bundle()", "check_chain(CONTROL_ROOT", "load_routes(RELAY_DIR)",
                        "Broker(SOCK_PATH", "transport_limits = True", "signal.signal(s"):
            self.assertLess(mf.index(earlier), i, earlier)
        self.assertLess(i, mf.index("start_aux(FRONT_SSHD"))
        self.assertNotIn("SharedAdmission", mf)
        self.assertNotIn("_candidate", mf)
        self.assertNotIn("os.environ", mf)

    def test_pilot_is_refused_without_arguments_rules_and_outside_pid1_before_it_is_called(self):
        called = []
        self.assertEqual(B.main_front(["x", "y"], _pilot=lambda b: called.append(b)), 64)
        self.assertEqual(B.main_front(["x"], _pilot=lambda b: called.append(b)), 78)       # this test process is not PID 1
        self.assertEqual(called, [])
        r = subprocess.run([sys.executable, "-E", "-s", "-c", "import sys; sys.path.insert(0, %r); import hoss_front_entry; "
                            "sys.exit(hoss_front_entry._guarded_inet_pilot())" % os.path.join(JB, "image")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 78, r.stderr)
        self.assertIn("PID 1", r.stderr)

    def test_pilot_body_order_and_ownership_in_source(self):
        s = self.entry_src()
        body = s[s.index("def _pilot_run("):s.index("def _guarded_inet_pilot(")]
        order = [body.index(x) for x in ("lsn.bind(", "lsn.listen(1)", "hoss_broker.SharedAdmission(PILOT_OUTER)",
                                         "_candidate_inetd_starter()", "b._candidate_stream_attach_inet(lsn, starter, outer)",
                                         "PILOT_MARKER", "b.poll()", "b.shutdown()", "lsn.close()")]
        self.assertEqual(order, sorted(order))
        for forbidden in ("start_aux", "FRONT_SSHD", "subprocess", "Popen", "os.fork", "os.exec", "limits_pre", "make_stdio_worker"):
            self.assertNotIn(forbidden, s, forbidden)                 # no standalone sshd, no second staging/limits/exec path, no fallback
        self.assertNotIn("stage_from_bundle", s)
        self.assertIn("finally:", body)
        self.assertEqual((E.PILOT_OUTER, E.PILOT_INNER, E.PILOT_PORT), (1, 1, 2200))

    # ---- scenario driver: the real _pilot_run, stepped between real poll() calls ---------------------------------------------------
    def new_broker(self):
        import shutil
        import tempfile
        # a REAL bound + listening relay socket in a private temp dir (an unbound AF_UNIX socket makes poll() spin on Linux)
        d = tempfile.mkdtemp(prefix="hossjb-gp-")
        self.addCleanup(shutil.rmtree, d, True)
        ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(ls)
        ls.bind(os.path.join(d, "r.sock"))
        ls.listen(1)
        self.b = B.Broker("unused", None, None, listener=ls)

    def free_port(self):
        s = socket.socket()
        s.bind(("0.0.0.0", 0))             # same bind scope as the pilot listener, so a free port here is free for it
        p = s.getsockname()[1]
        s.close()
        return p

    def starter_factory(self):
        def factory():
            def spawn(res, conn, report):
                self.spawned.append("spawn")
                pid, w = _handoff_child(conn, report, close_fds=self.writers, close_socks=self.socks + self.clients,
                                        close_readers=[c.rfd for c in self.b._rmap().values()])
                self.pids.append(pid)
                self.writers.append(w)
                return pid
            return spawn
        return factory

    def connect(self):
        c = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.clients.append(c)
        return c

    def until(self, cond, limit=400):
        for _ in range(limit):
            if cond():
                return
            yield
        raise AssertionError("condition not reached within the bounded number of polls")

    def refused(self, c):
        try:
            c.settimeout(0.02)
            return c.recv(1) == b""
        except socket.timeout:
            return False
        except OSError:
            return True

    def finish_children(self):
        for w in self.writers:
            try:
                os.write(w, b"c")
            except OSError:
                pass
        yield from self.until(lambda: self.b.collector.pending() == 0, 600)

    def drive(self, scenario):
        import io
        self.new_broker()
        self.port = self.free_port()
        gen = scenario()
        orig = self.b.poll

        def step(timeout=0.1):
            orig(0.02)
            if self.done:
                return
            try:
                next(gen)
            except StopIteration:
                self.done = True
                self.b.stop()
            except BaseException as e:
                self.err = e
                self.done = True
                self.b.stop()
        self.b.poll = step
        err = io.StringIO()
        with mock.patch.object(E, "PILOT_PORT", self.port), mock.patch.object(B, "_candidate_inetd_starter", self.starter_factory()), \
                mock.patch.object(sys, "stderr", err):
            rc = E._pilot_run(self.b)
        self.assertIsNone(self.err, repr(self.err))
        if not self.done:    # the ORIGINAL fixed failure category only: exit code and exception class name, never raw output
            cat = ""
            for ln in err.getvalue().splitlines():
                if "guarded inet pilot failed" in ln:
                    cat = ln.split("guarded inet pilot failed", 1)[1].strip(" :")[:40]
                    break
            self.fail("scenario did not complete: rc=%r pilot_failure_category=%r" % (rc, cat or None))
        self.assertEqual(rc, 70)
        self.assertNotIn("guarded inet pilot failed", err.getvalue())
        self.assertEqual(err.getvalue().count(E.PILOT_MARKER), 1)
        # the pilot-owned listener is closed on exit and the stream intake detached
        self.assertIsNone(self.b._stream)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), timeout=2).close()
        return err.getvalue()

    def outer(self):
        return self.b._stream_adm

    def test_saturation_is_refused_before_any_worker_and_clean_completion_recovers_without_renewal(self):
        def scenario():
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 1)
            self.assertEqual(self.outer().snapshot()["used"], 1)
            c2 = self.connect()
            yield from self.until(lambda: self.refused(c2))
            self.assertEqual(self.spawned, ["spawn"])                 # the second connection never spawned anything
            self.assertEqual(self.b.collector.table.held(), 1)
            os.write(self.writers[0], b"R")
            os.write(self.writers[0], b"c")
            first = self.b.collector
            yield from self.until(lambda: self.outer().used() == 0)
            self.assertIs(self.b.collector, first)                    # a clean path frees its own slot: no replacement at all
            self.assertEqual(first.table.held(), 0)
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            yield from self.finish_children()
        out = self.drive(scenario)
        self.assertNotIn(E.PILOT_RENEW_MARKER, out)

    def test_pilot_counters_positively_evidence_refusal_before_any_start_and_the_release(self):
        def scenario():
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 1)
            self.assertIs(type(self.outer()), B.SharedAdmission)       # the instrumented budget is still exactly the real class
            c2 = self.connect()
            yield from self.until(lambda: self.refused(c2))
            self.assertEqual(self.spawned, ["spawn"])
            os.write(self.writers[0], b"R")
            os.write(self.writers[0], b"c")
            yield from self.until(lambda: self.outer().used() == 0)
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            yield from self.finish_children()
        out = self.drive(scenario)
        lines = out.splitlines()
        adm = [l for l in lines if "admission admitted" in l]
        self.assertEqual(adm, [E.PILOT_ADMITTED % (1, 1), E.PILOT_ADMITTED % (2, 2)])
        self.assertEqual([l for l in lines if "refused capacity" in l], [E.PILOT_REFUSED % (1, 1)])    # at full budget, no start
        self.assertNotIn("refusal started a worker", out)
        rel = [i for i, l in enumerate(lines) if l == E.PILOT_RELEASED % 1]
        self.assertEqual(len(rel), 1)
        self.assertLess(lines.index(E.PILOT_REFUSED % (1, 1)), rel[0])
        self.assertLess(rel[0], lines.index(E.PILOT_ADMITTED % (2, 2)))        # the release precedes the next admission
        for l in lines:                                                         # counts and fixed words only
            if "pilot admission" in l or "budget released" in l:
                self.assertRegex(l, r"^hoss-broker: guarded inet pilot [a-z ]+(\(\d+\))?[a-z _=0-9()]*$")

    def test_pilot_counter_helpers_do_not_alter_results_or_leak(self):
        c = E._Counters()
        calls = []

        def starter(res, conn, report):
            calls.append((res, conn, report))
            return 42
        self.assertEqual(E._count_starts(starter, c)("r", "c", "p"), 42)
        self.assertEqual((c.starts, calls), (1, [("r", "c", "p")]))

        def boom(res, conn, report):
            raise OSError("x")
        with self.assertRaises(OSError):
            E._count_starts(boom, c)("r", "c", "p")
        self.assertEqual(c.starts, 2)                                           # counted, exception untouched

        class Adm:
            def __init__(self, r):
                self.r = r

            def admit(self, broker, conn, spawn):
                return self.r

            def used(self):
                return 1
        a = Adm((None, "capacity"))
        E._observe_admission(a, c)
        self.assertEqual(a.admit(None, None, None), (None, "capacity"))
        self.assertEqual((c.refused, c.admitted), (1, 0))
        a2 = Adm(("res", None))
        E._observe_admission(a2, c)
        self.assertEqual(a2.admit(None, None, None), ("res", None))
        self.assertEqual(c.admitted, 0)                                         # no starter entered during this call: not an admission

    def test_pilot_event_logging_is_capped_but_counters_continue(self):
        import io
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            for n in range(1, E.PILOT_EVENT_CAP + 5):
                E._emit(E.PILOT_RELEASED, n)
        self.assertEqual(len(err.getvalue().splitlines()), E.PILOT_EVENT_CAP)

    def test_verified_failed_drain_renews_the_inner_lifetime_and_never_frees_the_poisoned_slot(self):
        def scenario():
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 1)
            old = self.b.collector
            old_table = old.table
            res = list(old_table._live)[0]
            os.write(self.writers[0], b"R")
            os.write(self.writers[0], SUP_FAILED_CMD)                 # clean frame judged through EOF + exactly SUP_WORKER_FAILED
            yield from self.until(lambda: self.b.collector is not old)
            self.assertEqual(self.outer().used(), 0)
            # the old poisoned reservation was dropped with its table: still live, still poisoned, never freed or credited
            self.assertTrue(old_table.is_live(res))
            self.assertIsNotNone(res.poisoned)
            self.assertEqual(old_table.held(), 1)
            self.assertEqual((self.b.collector.table.held(), self.b.collector.table.capacity), (0, 1))
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            yield from self.finish_children()
        out = self.drive(scenario)
        self.assertEqual(out.count(E.PILOT_RENEW_MARKER), 1)

    def test_failed_or_ambiguous_collection_stays_held_with_no_renewal_and_no_spawn(self):
        cases = {
            "abnormal_exit_not_worker_failed": (b"R", b"f"),     # clean frame but exit 3: poisoned for another reason
            "worker_failed_without_frame": (SUP_FAILED_CMD,),             # exit 10 but EOF without a terminal frame: cleanup never observed
        }
        for name, cmds in cases.items():
            with self.subTest(name):
                self.reset()

                def scenario(cmds=cmds):
                    self.connect()
                    yield from self.until(lambda: len(self.spawned) == 1)
                    first = self.b.collector
                    for c in cmds:
                        os.write(self.writers[0], c)
                    yield from self.until(lambda: first.pending() == 0)
                    for _ in range(30):                              # keep polling well past completion: nothing may change
                        yield
                    self.assertIs(self.b.collector, first)
                    self.assertEqual(first.table.held(), 1)
                    self.assertEqual(self.outer().used(), 1)         # the outer task is still held
                    c2 = self.connect()
                    yield from self.until(lambda: self.refused(c2))
                    self.assertEqual(self.spawned, ["spawn"])        # nothing was ever started for the later connection
                out = self.drive(scenario)
                self.assertNotIn(E.PILOT_RENEW_MARKER, out)

    def reset(self):
        """Fresh per-case state inside one test method (children reaped, descriptors closed)."""
        for w in self.writers:
            try:
                os.close(w)
            except OSError:
                pass
        left = drain_owned_children(self.pids, os.waitpid, os.kill, time.monotonic, time.sleep, deadline=3.0, grace=3.0)
        self.assertEqual(left, [], "fixture children not reaped")
        for c in self.clients:
            c.close()
        for s in self.socks:
            s.close()
        self.writers, self.pids, self.clients, self.socks = [], [], [], []
        self.spawned, self.err, self.done = [], None, False

    def test_renewal_is_refused_while_anything_is_outstanding(self):
        def scenario():
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 1)
            self.assertFalse(E._drained_failed_inner(self.b, self.outer()))           # a live, uncollected worker: never
            yield from self.finish_children()
        self.drive(scenario)

    def test_renewal_budget_is_a_bounded_rolling_window(self):
        s = self.entry_src()
        self.assertEqual((E.PILOT_MAX_RENEWALS, E.PILOT_RENEW_WINDOW), (16, 60.0))
        self.assertIn("window.eligible()", s)
        self.assertNotIn("renewals < PILOT_MAX_RENEWALS", s)          # the permanent lifetime ceiling is gone
        w = E._RenewWindow(now=lambda: 0.0)
        self.assertEqual(w._stamps.maxlen, E.PILOT_MAX_RENEWALS)      # storage is bounded independently of the (capped) diagnostics

    def test_rolling_window_unit_exact_limit_expiry_and_doubt(self):
        t = [100.0]
        w = E._RenewWindow(now=lambda: t[0])
        for i in range(16):
            self.assertTrue(w.eligible(), i)
            w.record()
            t[0] += 1.0                                               # stamps at 100..115
        self.assertFalse(w.eligible())                                # 16 within 60s: closed
        self.assertEqual(len(w), 16)                                  # eligibility checks never add or credit anything
        t[0] = 159.999                                                # oldest stamp (100) is 59.999s old: still no renewal
        self.assertFalse(w.eligible())
        t[0] = 160.0                                                  # exactly 60s: exactly one slot is free again
        self.assertTrue(w.eligible())
        w.record()
        self.assertFalse(w.eligible())                                # stamp 101 is only 59s old at 160: window full again
        t[0] = 161.0
        self.assertTrue(w.eligible())
        self.assertLessEqual(len(w), 16)
        t[0] = 50.0                                                   # a clock that went backwards is a doubt: closed
        self.assertFalse(w.eligible())

    def test_ceiling_is_gone_exact_limit_defers_then_rolls_over_with_deterministic_time(self):
        clock = [1000.0]

        def scenario():
            n = E.PILOT_MAX_RENEWALS
            for i in range(n):                                        # 16 verified-drain renewals at t=1000..1015
                self.connect()
                yield from self.until(lambda i=i: len(self.spawned) == i + 1)
                old = self.b.collector
                os.write(self.writers[i], b"R")
                os.write(self.writers[i], SUP_FAILED_CMD)
                yield from self.until(lambda old=old: self.b.collector is not old)
                clock[0] += 1.0
            # the 17th lifetime fails as well; the window is full (16 renewals in the last 60s), so it is NOT replaced
            self.connect()
            yield from self.until(lambda: len(self.spawned) == n + 1)
            held = self.b.collector
            os.write(self.writers[n], b"R")
            os.write(self.writers[n], SUP_FAILED_CMD)
            yield from self.until(lambda: held.pending() == 0)
            self.assertTrue(E._drained_failed_inner(self.b, self.outer()))      # verified drain, yet closed: only the window defers it
            for _ in range(40):
                yield
            self.assertIs(self.b.collector, held)
            self.connect()                                            # new starts stay closed while deferred
            for _ in range(40):
                yield
            self.assertEqual(len(self.spawned), n + 1)
            clock[0] = 1059.9                                         # oldest renewal (t=1000) is 59.9s old: no premature renewal
            for _ in range(40):
                yield
            self.assertIs(self.b.collector, held)
            clock[0] = 1060.0                                         # exactly 60s: one slot, drain predicates re-checked, rotation
            yield from self.until(lambda: self.b.collector is not held)
            self.assertEqual((self.b.collector.table.held(), self.b.collector.table.capacity), (0, 1))
            self.assertTrue(held.table.is_live(list(held.table._live)[0]))      # the old poisoned slot is still never freed or credited
            self.connect()
            yield from self.until(lambda: len(self.spawned) == n + 2)           # usable again beyond the old 16-renewal ceiling
            yield from self.finish_children()
        with mock.patch.object(E, "_clock", lambda: clock[0]):
            out = self.drive(scenario)
        self.assertEqual(out.count(E.PILOT_RENEW_MARKER), 17)
        self.assertIn(E.PILOT_RENEW_MARKER + " (17)", out)
        self.assertEqual(out.count(E.PILOT_RENEW_DEFERRED % 1), 1)                # one deferral note per episode, none repeated
        self.assertNotIn(E.PILOT_RENEW_DEFERRED % 2, out)

    def test_ambiguous_poison_is_never_revived_by_the_window_and_shutdown_while_closed_is_prompt(self):
        clock = [1000.0]

        def scenario():
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 1)
            first = self.b.collector
            os.write(self.writers[0], b"R")
            os.write(self.writers[0], b"f")                           # clean frame, exit 3: poisoned for another reason
            yield from self.until(lambda: first.pending() == 0)
            clock[0] += 100000.0                                      # an empty, long-expired window must not revive ambiguity
            for _ in range(40):
                yield
            self.assertIs(self.b.collector, first)
            self.assertEqual(first.table.held(), 1)
            self.assertFalse(E._drained_failed_inner(self.b, self.outer()))
        with mock.patch.object(E, "_clock", lambda: clock[0]):
            out = self.drive(scenario)
        self.assertNotIn(E.PILOT_RENEW_MARKER, out)
        self.assertNotIn(E.PILOT_RENEW_DEFERRED % 1, out)

    def test_shutdown_while_window_is_closed_still_exits_cleanly(self):
        clock = [1000.0]

        def scenario():
            for i in range(E.PILOT_MAX_RENEWALS):
                self.connect()
                yield from self.until(lambda i=i: len(self.spawned) == i + 1)
                old = self.b.collector
                os.write(self.writers[i], b"R")
                os.write(self.writers[i], SUP_FAILED_CMD)
                yield from self.until(lambda old=old: self.b.collector is not old)
            n = E.PILOT_MAX_RENEWALS
            self.connect()
            yield from self.until(lambda: len(self.spawned) == n + 1)
            held = self.b.collector
            os.write(self.writers[n], b"R")
            os.write(self.writers[n], SUP_FAILED_CMD)
            yield from self.until(lambda: held.pending() == 0)
            for _ in range(10):
                yield
            self.assertIs(self.b.collector, held)                     # closed; the scenario now ends -> stop() while closed
        with mock.patch.object(E, "_clock", lambda: clock[0]):
            out = self.drive(scenario)                                # drive() asserts rc 70, no pilot failure, listener closed
        self.assertEqual(out.count(E.PILOT_RENEW_MARKER), 16)


# ---------------------------------------------------------------------------------------------------------------------------------
# LifetimeSet: independent one-slot lifetimes, per-lifetime verified-drain replacement, shared finite budgets. DISABLED library component.
# Real Brokers polled for real, real SharedAdmission/collectors/tables, private AF_UNIX listeners, benign fixture children. UNRUN by the agent.
class RollingBudgetUnit(unittest.TestCase):
    def test_exact_limit_expiry_doubt_and_bounded_storage(self):
        t = [100.0]
        w = B.RollingBudget(3, 60.0, now=lambda: t[0])
        self.assertEqual(w._stamps.maxlen, 3)
        for _ in range(3):
            self.assertTrue(w.eligible())
            w.record()
            t[0] += 1.0                                              # stamps 100, 101, 102
        self.assertFalse(w.eligible())
        self.assertEqual(len(w), 3)                                  # checks never add or credit
        t[0] = 159.999
        self.assertFalse(w.eligible())
        t[0] = 160.0                                                 # exactly 60s: exactly one stamp expires
        self.assertTrue(w.eligible())
        w.record()
        self.assertFalse(w.eligible())
        t[0] = 50.0                                                  # clock went backwards: a doubt, closed
        self.assertFalse(w.eligible())
        for bad in ((0, 60.0), (1, 0), (1, -1), ("x", 60.0)):
            with self.assertRaises(ValueError):
                B.RollingBudget(*bad)


class LifetimeSetRecovery(unittest.TestCase):
    N = 2

    def setUp(self):
        self.pids, self.writers, self.socks, self.clients = [], [], [], []
        self.spawned, self.w_of = [], {}
        self.clock = [1000.0]
        self.ls = None
        self.lsn = None
        self.addCleanup(self.cleanup)

    def cleanup(self):
        for c in self.clients:
            try:
                c.close()
            except OSError:
                pass
        for w in self.writers:
            try:
                os.close(w)
            except OSError:
                pass
        left = drain_owned_children(self.pids, os.waitpid, os.kill, time.monotonic, time.sleep, deadline=3.0, grace=3.0)
        for s in self.socks:
            s.close()
        self.assertEqual(left, [], "fixture children not reaped")

    # ---- fixtures ------------------------------------------------------------------------------------------------------------------
    def mk_listener(self, backlog=8):
        d = tempfile.mkdtemp(prefix="hossjb-ls-")
        self.addCleanup(shutil.rmtree, d, True)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socks.append(s)
        s.bind(os.path.join(d, "s.sock"))
        s.listen(backlog)
        return s, os.path.join(d, "s.sock")

    def mk_broker(self, capacity=1):
        rl, _ = self.mk_listener(1)             # a REAL bound relay listener (an unbound AF_UNIX socket makes poll() spin)
        return B.Broker("unused", None, None, listener=rl,
                        collector=B.SupervisorCollector(B.ConnectionReservations(capacity)))

    def make(self, **kw):
        self.lsn, self.path = self.mk_listener()
        self.ls = B.LifetimeSet([self.mk_broker() for _ in range(self.N)], self.spawn, self.lsn,
                                now=lambda: self.clock[0], **kw)

    def spawn(self, res, conn, report):
        idx = [i for i, lt in enumerate(self.ls.lifetimes()) if res in lt.table._live]
        self.assertEqual(len(idx), 1)           # the reservation belongs to exactly one lifetime
        readers = [c.rfd for lt in self.ls.lifetimes() for c in lt.broker._rmap().values()]
        pid, w = _handoff_child(conn, report, close_fds=self.writers, close_socks=self.socks + self.clients, close_readers=readers)
        self.pids.append(pid)
        self.writers.append(w)
        self.w_of[idx[0]] = w
        self.spawned.append(idx[0])
        return pid

    def connect(self):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(5)
        c.connect(self.path)
        self.clients.append(c)
        return c

    def cmd(self, i, *cs):
        for c in cs:
            try:
                os.write(self.w_of[i], c)
            except OSError:
                pass

    def exchange(self, i, c, data):
        self.cmd(i, b"x")
        c.settimeout(5)
        c.sendall(data)
        return c.recv(32)

    def refused(self, c):
        try:
            c.settimeout(0.02)
            return c.recv(1) == b""
        except socket.timeout:
            return False
        except OSError:
            return True

    def until(self, cond, limit=400):
        for _ in range(limit):
            if cond():
                return
            yield
        raise AssertionError("condition not reached within the bounded number of polls")

    def finish(self, i):
        lt = self.ls.lifetimes()[i]
        self.cmd(i, b"R", b"c")
        yield from self.until(lambda: lt.table.held() == 0 and self.ls.outer.outstanding_for(lt.broker) == 0, 600)

    def idle(self, n=40):
        for _ in range(n):
            yield

    def drive(self, scenario, shutdown_deadline=3.0, **kw):
        self.make(**kw)
        gen = scenario()
        try:
            for _ in range(6000):
                self.ls.poll(0.01)
                try:
                    next(gen)
                except StopIteration:
                    break
            else:
                self.fail("scenario did not complete")
        finally:
            if shutdown_deadline is not None:
                self.ls.shutdown(deadline=shutdown_deadline)

    # ---- two simultaneous connections, saturation before any start -----------------------------------------------------------------
    def test_two_simultaneous_connections_saturate_before_any_start_and_both_pass_data(self):
        def scenario():
            c1, c2 = self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            self.assertEqual(self.spawned, [0, 1])                   # one connection per independent lifetime
            s = self.ls.snapshot()
            self.assertEqual((s["used"], s["held"], s["starts"], s["lifetimes"]), (2, 2, 2, 2))
            c3 = self.connect()
            yield from self.until(lambda: self.refused(c3))
            self.assertEqual(self.spawned, [0, 1])                   # nothing was started for the refused connection
            s = self.ls.snapshot()
            self.assertEqual((s["starts"], s["refused"], s["used"], s["held"]), (2, 1, 2, 2))
            self.assertEqual(self.exchange(0, c1, b"ab"), b"pong:ab")
            self.assertEqual(self.exchange(1, c2, b"cd"), b"pong:cd")
            yield from self.finish(0)
            yield from self.finish(1)
            self.assertEqual(self.ls.snapshot()["used"], 0)
            self.assertEqual(self.ls.snapshot()["renewals"], 0)      # clean completion frees its own slot: no replacement at all
        self.drive(scenario)

    # ---- one verified failed drain is replaced while the other lifetime stays active -----------------------------------------------
    def test_verified_failed_drain_replaces_only_that_lifetime_while_the_other_stays_active(self):
        def scenario():
            c1, c2 = self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, lt1 = self.ls.lifetimes()
            old_col0, old_table0, col1 = lt0.collector, lt0.table, lt1.collector
            res0, res1 = list(old_table0._live)[0], list(lt1.table._live)[0]
            self.cmd(0, b"R", SUP_FAILED_CMD)                        # exact SUP_WORKER_FAILED + clean frame through EOF
            yield from self.until(lambda: lt0.generation == 1)
            self.assertIsNot(lt0.collector, old_col0)
            self.assertIs(lt0.broker.collector, lt0.collector)
            # the poisoned reservation was dropped with its table: still live, still poisoned, never freed or credited
            self.assertTrue(old_table0.is_live(res0))
            self.assertIsNotNone(res0.poisoned)
            self.assertEqual(old_table0.held(), 1)
            self.assertEqual((lt0.table.held(), lt0.table.capacity), (0, 1))
            # the OTHER lifetime was never touched and was never credited
            self.assertEqual((lt1.generation, lt1.collector is col1, lt1.table.held(), res1.poisoned), (0, True, 1, None))
            self.assertEqual((self.ls.outer.used(), self.ls.snapshot()["renewals"]), (1, 1))
            self.assertEqual(self.exchange(1, c2, b"zz"), b"pong:zz")      # still active, still passing data
            c3 = self.connect()
            yield from self.until(lambda: len(self.spawned) == 3)
            self.assertEqual(self.spawned[-1], 0)                    # the replaced lifetime serves the next connection
            c4 = self.connect()
            yield from self.until(lambda: self.refused(c4))          # both lifetimes busy again: refused before any start
            self.assertEqual(len(self.spawned), 3)
            self.assertEqual(self.exchange(0, c3, b"yy"), b"pong:yy")
            self.assertEqual(self.exchange(1, c2, b"ww"), b"pong:ww")
            yield from self.finish(0)
            yield from self.finish(1)
            self.assertEqual((self.ls.snapshot()["used"], self.ls.snapshot()["held"]), (0, 0))
        self.drive(scenario)

    # ---- ambiguity stays held ------------------------------------------------------------------------------------------------------
    def _held_case(self, cmds):
        def scenario():
            c1, c2 = self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, lt1 = self.ls.lifetimes()
            col0 = lt0.collector
            self.cmd(0, *cmds)
            yield from self.until(lambda: col0.pending() == 0)
            yield from self.idle(30)
            self.clock[0] += 100000.0                                # time alone must never revive ambiguity
            yield from self.idle(30)
            self.assertEqual((lt0.generation, lt0.collector is col0, lt0.table.held()), (0, True, 1))
            self.assertEqual(self.ls.snapshot()["renewals"], 0)
            self.assertEqual(self.ls.outer.outstanding_for(lt0.broker), 1)       # its outer task is still held
            self.assertFalse(self.ls._drained_failed(lt0))
            self.assertEqual(self.exchange(1, c2, b"zz"), b"pong:zz")             # the other lifetime is unaffected
            c3 = self.connect()
            yield from self.until(lambda: self.refused(c3))
            self.assertEqual(self.spawned, [0, 1])
            yield from self.finish(1)
            c4 = self.connect()                                       # a clean lifetime is reused; the held one never is
            yield from self.until(lambda: len(self.spawned) == 3)
            self.assertEqual(self.spawned[-1], 1)
            yield from self.finish(1)
        self.drive(scenario)

    def test_other_poison_stays_held_and_is_never_replaced(self):
        self._held_case((b"R", b"f"))                                # clean frame but exit 3: poisoned for another reason

    def test_worker_failed_without_a_frame_stays_held_and_is_never_replaced(self):
        self._held_case((SUP_FAILED_CMD,))                           # exit 10 but EOF without a frame: cleanup never observed

    def test_provenance_conflict_freezes_both_lifetimes_forever(self):
        def scenario():
            c1, c2 = self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, lt1 = self.ls.lifetimes()
            ent = ("r", "h")
            lt0.collector._wait[4242] = ent                          # one pid claimed by two lifetimes
            lt1.collector._wait[4242] = ent
            self.ls._overlap()
            lt0.collector._wait.pop(4242), lt1.collector._wait.pop(4242)
            self.assertTrue(lt0.suspect and lt1.suspect)
            self.assertIsNone(self.ls._free())
            self.assertFalse(self.ls._drained_failed(lt0) or self.ls._drained_failed(lt1))
            yield from self.idle(5)
            yield from self.finish(0)                                # frozen lifetimes still collect their own clean evidence
            yield from self.finish(1)
        self.drive(scenario)

    # ---- clean recovery needs no replacement and credits nobody else ---------------------------------------------------------------
    def test_clean_completion_reuses_its_own_slot_without_renewal_or_cross_credit(self):
        def scenario():
            c1, c2 = self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, lt1 = self.ls.lifetimes()
            col0, res1 = lt0.collector, list(lt1.table._live)[0]
            yield from self.finish(0)
            self.assertEqual((lt0.generation, lt0.collector is col0, lt0.table.held()), (0, True, 0))
            self.assertEqual((lt1.table.held(), res1.terminal, res1.exit_ok, res1.poisoned), (1, None, None, None))   # untouched
            self.assertEqual(self.ls.outer.used(), 1)
            c3 = self.connect()
            yield from self.until(lambda: len(self.spawned) == 3)
            self.assertEqual(self.spawned[-1], 0)
            self.assertEqual(self.exchange(1, c2, b"ok"), b"pong:ok")
            yield from self.finish(0)
            yield from self.finish(1)
            self.assertEqual(self.ls.snapshot()["renewals"], 0)
        self.drive(scenario)

    # ---- shared rolling renewal budget: bounded, deterministic rollover ---------------------------------------------------------------
    def test_shared_rolling_budget_defers_exact_limit_then_rolls_over_deterministically(self):
        def scenario():
            # round 1 (t=1000): both lifetimes fail and are replaced -> 2 stamps
            self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, lt1 = self.ls.lifetimes()
            self.cmd(0, b"R", SUP_FAILED_CMD)
            self.cmd(1, b"R", SUP_FAILED_CMD)
            yield from self.until(lambda: lt0.generation == 1 and lt1.generation == 1)
            self.clock[0] = 1001.0
            # round 2 (t=1001): both fail again; the shared budget has ONE slot left: lifetime 0 renews, lifetime 1 is deferred
            self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 4)
            self.assertEqual(self.spawned, [0, 1, 0, 1])
            held1 = lt1.collector
            res1 = list(lt1.table._live)[0]
            self.cmd(0, b"R", SUP_FAILED_CMD)                        # sequenced: which drain reaches the budget first is not a race
            yield from self.until(lambda: lt0.generation == 2)
            self.cmd(1, b"R", SUP_FAILED_CMD)
            yield from self.until(lambda: self.ls.snapshot()["deferred"] == 1)
            yield from self.idle(40)
            self.assertEqual((lt1.generation, lt1.collector is held1), (1, True))
            self.assertTrue(self.ls._drained_failed(lt1))            # verified drain, yet closed: only the budget defers it
            s = self.ls.snapshot()
            self.assertEqual((s["renewals"], s["deferred"], s["window"]), (3, 1, 3))      # one note per episode, bounded storage
            # the replaced lifetime keeps serving while the other waits for the window
            c5 = self.connect()
            yield from self.until(lambda: len(self.spawned) == 5)
            self.assertEqual(self.spawned[-1], 0)
            c6 = self.connect()
            yield from self.until(lambda: self.refused(c6))
            self.assertEqual(len(self.spawned), 5)
            self.assertEqual(self.exchange(0, c5, b"ab"), b"pong:ab")
            self.clock[0] = 1059.9                                   # oldest stamp is 59.9s old: no premature renewal
            yield from self.idle(40)
            self.assertIs(lt1.collector, held1)
            self.clock[0] = 1060.0                                   # exactly 60s: the two t=1000 stamps expire, predicates re-checked
            yield from self.until(lambda: lt1.generation == 2)
            self.assertTrue(lt1.table is not held1.table and held1.table.is_live(res1) and res1.poisoned is not None)   # never revived
            s = self.ls.snapshot()
            self.assertEqual((s["renewals"], s["deferred"]), (4, 1))
            self.assertLessEqual(s["window"], 3)
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 6)
            self.assertEqual(self.spawned[-1], 1)
            yield from self.finish(0)
            yield from self.finish(1)
        self.drive(scenario, renew_limit=3, renew_window=60.0)

    # ---- shutdown ------------------------------------------------------------------------------------------------------------------
    def test_shutdown_is_bounded_stops_intake_never_credits_and_leaves_the_listener_to_its_owner(self):
        def scenario():
            self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
        self.drive(scenario, shutdown_deadline=None)
        t0 = time.monotonic()
        self.ls.shutdown(deadline=1.0)                               # both fixture supervisors are still running
        self.assertLess(time.monotonic() - t0, 5.0)
        s = self.ls.snapshot()
        self.assertEqual((s["used"], s["held"]), (2, 2))             # a shutdown alone never frees or credits anything
        self.assertNotEqual(self.lsn.fileno(), -1)                   # the caller-owned listener is not closed here
        self.connect()
        self.ls.poll(0.01)
        self.assertEqual(self.ls.snapshot()["starts"], 2)            # no intake after shutdown

    # ---- construction refuses anything shared or unsafe ----------------------------------------------------------------------------
    def test_construction_refuses_shared_or_unsafe_lifetimes(self):
        lsn, _ = self.mk_listener()
        a, b = self.mk_broker(), self.mk_broker()
        with self.assertRaises(ValueError):
            B.LifetimeSet([a, a], self.spawn, lsn)
        shared = self.mk_broker()
        shared.collector = a.collector
        with self.assertRaises(ValueError):
            B.LifetimeSet([a, shared], self.spawn, lsn)
        orph = self.mk_broker()
        orph.reap_orphans = True
        with self.assertRaises(ValueError):
            B.LifetimeSet([orph], self.spawn, lsn)
        with self.assertRaises(ValueError):
            B.LifetimeSet([self.mk_broker(capacity=2)], self.spawn, lsn)
        with self.assertRaises(ValueError):
            B.LifetimeSet([], self.spawn, lsn)
        with self.assertRaises(TypeError):
            B.LifetimeSet([object()], self.spawn, lsn)
        with self.assertRaises(TypeError):
            B.LifetimeSet([b], None, lsn)
        with self.assertRaises(ValueError):
            B.LifetimeSet([b], self.spawn, b.listener)               # the relay listener is never the intake
        self.assertIsNone(lsn.gettimeout())                          # refused constructions leave the listener untouched

    # ---- the pilot, the default entry and every deployment surface are unchanged -------------------------------------------------------
    def test_disabled_component_and_pilot_are_untouched(self):
        with open(SRC) as fh:
            src = fh.read()
        import ast
        cls = [n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == "LifetimeSet"]
        self.assertEqual(len(cls), 1)
        seg = ast.get_source_segment(src, cls[0])
        for forbidden in ("AF_INET", "socket.socket(", "os.fork", "os.kill", "killpg", "os.environ"):
            self.assertNotIn(forbidden, seg, forbidden)
        # Popen ownership is forbidden as an actual name/attribute; prose in docstrings/comments is irrelevant (AST only, never executed)
        self.assertEqual(self.popen_refs(seg), [])
        # wait/collection surface: precise AST audit (docstrings and comments are irrelevant), source is parsed only, never executed
        self.assertEqual(self.wait_audit(src), [])
        self.assertNotIn("LifetimeSet(", src)                        # nothing in the module constructs it
        # The only frontend reference must be a direct construction inside the disabled two-connection pilot.
        with open(os.path.join(JB, "image", "hoss_front_entry.py")) as fh:
            entry = ast.parse(fh.read())
        pilots = [n for n in entry.body if isinstance(n, ast.FunctionDef) and n.name == "_pilot_run_multi"]
        self.assertEqual(len(pilots), 1)
        refs = [n for n in ast.walk(entry) if "LifetimeSet" in
                (getattr(n, "id", None), getattr(n, "attr", None), getattr(n, "name", None), getattr(n, "value", None))]
        self.assertEqual(len(refs), 1)
        self.assertIsInstance(refs[0], ast.Attribute)
        self.assertIsInstance(refs[0].value, ast.Name)
        self.assertEqual(refs[0].value.id, "hoss_broker")
        self.assertTrue(any(isinstance(n, ast.Call) and n.func is refs[0]
                            for stmt in pilots[0].body for n in ast.walk(stmt)))
        for rel in ("Containerfile.front", "entrypoint.sh", "hoss_front_stage.py", "sshd_config.front"):
            with open(os.path.join(JB, "image", rel)) as fh:
                self.assertNotIn("LifetimeSet", fh.read(), rel)
        self.assertEqual((E.PILOT_OUTER, E.PILOT_INNER, E.PILOT_PORT, E.PILOT_MAX_RENEWALS, E.PILOT_RENEW_WINDOW), (1, 1, 2200, 16, 60.0))
        mf = src[src.index("def main_front("):src.index("def main(argv=None)")]
        self.assertNotIn("LifetimeSet", mf)

    @staticmethod
    def popen_refs(code):
        """Lines of every ast.Name id 'Popen' or ast.Attribute attr 'Popen' in `code` (parsed only, never executed)."""
        import ast
        import textwrap
        return [n.lineno for n in ast.walk(ast.parse(textwrap.dedent(code)))
                if (isinstance(n, ast.Name) and n.id == "Popen") or (isinstance(n, ast.Attribute) and n.attr == "Popen")]

    def test_popen_audit_rejects_names_and_ignores_prose(self):
        self.assertEqual(len(self.popen_refs("def f():\n    return Popen(['x'])\n")), 1)
        self.assertEqual(len(self.popen_refs("def f():\n    return subprocess.Popen(['x'])\n")), 1)
        self.assertEqual(len(self.popen_refs("def f():\n    return a.b.Popen\n")), 1)
        self.assertEqual(self.popen_refs('class C:\n    """never uses Popen"""\n    # Popen in a comment\n    x = "Popen"\n'), [])

    @staticmethod
    def wait_audit(src):
        """Findings (empty = compliant) for the wait surface of LifetimeSet, from the AST of `src` only."""
        import ast
        tree = ast.parse(src)
        cls = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "LifetimeSet"]
        if len(cls) != 1:
            return ["LifetimeSet class not found exactly once"]
        out = []
        dump = lambda s: ast.dump(ast.parse(s, mode="eval").body)
        peek_args = [dump("os.P_ALL"), dump("0"), dump("os.WEXITED | os.WNOHANG | os.WNOWAIT")]
        is_os_wait = lambda n: (isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "os"
                                and n.attr.startswith("wait"))
        counts = {"_waitid": 0, "_waitpid": 0}
        for fn in [n for n in cls[0].body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for n in ast.walk(fn):
                if is_os_wait(n):
                    # only the reviewed injected bindings in __init__ may even mention an os wait function
                    if fn.name != "__init__":
                        out.append(f"{fn.name}: os.{n.attr} referenced outside __init__")
                if isinstance(n, ast.Call):
                    if is_os_wait(n.func):
                        out.append(f"{fn.name}: direct os.{n.func.attr} call")
                    f = n.func
                    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "self" and f.attr in counts:
                        counts[f.attr] += 1
                        if fn.name != "_collect_orphans":
                            out.append(f"{fn.name}: self.{f.attr} called outside _collect_orphans")
                        elif f.attr == "_waitid":
                            if n.keywords or [ast.dump(a) for a in n.args] != peek_args:
                                out.append("_collect_orphans: waitid is not the non-consuming nonblocking peek")
                        else:
                            ok = (not n.keywords and len(n.args) == 2 and isinstance(n.args[0], ast.Name) and n.args[0].id == "pid"
                                  and ast.dump(n.args[1]) == dump("os.WNOHANG"))
                            if not ok:
                                out.append("_collect_orphans: waitpid is not exact peeked pid with WNOHANG")
        if counts != {"_waitid": 1, "_waitpid": 1}:
            out.append(f"expected exactly one peek and one consume, found {counts}")
        init = [n for n in cls[0].body if isinstance(n, ast.FunctionDef) and n.name == "__init__"]
        if len(init) != 1:
            return out + ["__init__ not found exactly once"]
        mentions = [n for n in ast.walk(init[0]) if is_os_wait(n)]
        want = [dump("os.waitid"), dump("os.waitpid")]
        if sorted(ast.dump(n) for n in mentions) != sorted(want):
            out.append("__init__ os wait references differ from the reviewed injected bindings")
        binds = [n for n in ast.walk(init[0]) if isinstance(n, ast.Assign) and any(is_os_wait(m) for m in ast.walk(n.value))]
        exp = ast.dump(ast.parse("self._waitid, self._waitpid, self._reaper = os.waitid, os.waitpid, _is_child_reaper").body[0].value)
        if len(binds) != 1 or ast.dump(binds[0].value) != exp:
            out.append("__init__ binding of the injected wait functions changed")
        a = init[0].args
        names = [x.arg for x in a.args]
        if "collect_orphans" not in names or ast.dump(a.defaults[names.index("collect_orphans") - (len(names) - len(a.defaults))]) != dump("False"):
            out.append("collect_orphans is not off by default")
        return out

    def test_wait_audit_rejects_mutations_without_executing_them(self):
        with open(SRC) as fh:
            src = fh.read()
        peek = "self._waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)"
        cons = "self._waitpid(pid, os.WNOHANG)"
        self.assertIn(peek, src)
        self.assertIn(cons, src)
        self.assertEqual(self.wait_audit(src), [])
        # the default anchor must be unique and independent of whatever parameter follows it in the signature
        dflt = "collect_orphans=False"
        self.assertEqual(src.count(dflt), 1)
        mutations = {
            "wildcard consume": src.replace(cons, "self._waitpid(-1, os.WNOHANG)", 1),
            "wildcard consume via non-pid name": src.replace(cons, "self._waitpid(rpid, os.WNOHANG)", 1),
            "blocking consume": src.replace(cons, "self._waitpid(pid, 0)", 1),
            "consuming peek": src.replace(peek, "self._waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG)", 1),
            "blocking peek": src.replace(peek, "self._waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT)", 1),
            "keyword consume": src.replace(cons, "self._waitpid(pid, options=os.WNOHANG)", 1),
            "direct os wait in collector": src.replace(cons, "os.waitpid(pid, os.WNOHANG)", 1),
            "collection on by default": src.replace(dflt, "collect_orphans=True", 1),
            "extra injected binding": src.replace("os.waitid, os.waitpid, _is_child_reaper", "os.waitid, os.wait, _is_child_reaper", 1),
        }
        for label, mutated in mutations.items():
            with self.subTest(label):
                self.assertNotEqual(mutated, src)
                self.assertTrue(self.wait_audit(mutated), label)
        # a wait introduced in another LifetimeSet method (inserted before shutdown's collector call) is flagged
        anchor = "            self._collect_orphans(end=end)"
        self.assertIn(anchor, src)
        for label, extra in (("os wait elsewhere", "os.waitpid(-1, 0)"), ("peek elsewhere", "self._waitid(os.P_ALL, 0, os.WEXITED)"),
                             ("consume elsewhere", "self._waitpid(-1, 0)")):
            with self.subTest(label):
                m = src.replace(anchor, "            " + extra + "\n" + anchor, 1)
                self.assertTrue(self.wait_audit(m), label)

    # ---- non-idle construction and no renewal after stop ----------------------------------------------------------------------------
    def test_construction_refuses_non_idle_brokers(self):
        lsn, _ = self.mk_listener()
        for label, mutate in (("relay child", lambda b: b.children.__setitem__(7, object())),
                              ("pending request", lambda b: b.pending.__setitem__(object(), 1.0)),
                              ("report channel", lambda b: b._rmap().__setitem__(object(), object())),
                              ("wait entry", lambda b: b.collector._wait.__setitem__(7, (object(), object())))):
            with self.subTest(label):
                b = self.mk_broker()
                mutate(b)
                with self.assertRaises(ValueError):
                    B.LifetimeSet([b], self.spawn, lsn)
        self.assertIsNone(lsn.gettimeout())

    def test_no_renewal_after_stop(self):
        def scenario():
            self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, _ = self.ls.lifetimes()
            self.ls.stop()
            self.cmd(0, b"R", SUP_FAILED_CMD)
            yield from self.until(lambda: self.ls._drained_failed(lt0))     # verified drain, yet stopping
            yield from self.idle(40)
            self.assertEqual((lt0.generation, self.ls.snapshot()["renewals"], lt0.table.held()), (0, 0, 1))
        self.drive(scenario)


class LifetimeSetOwnershipOrdering(LifetimeSetRecovery):
    """Ambiguous ownership across lifetimes is detected BEFORE any affected wait, signal, release, admission or renewal, through the
    public poll()/shutdown(). Fixture-only instrumentation records every wait/signal the library makes; only fixture-owned pids are used."""
    N = 3

    def instrument(self):
        import contextlib
        self.calls = []
        real = {"waitpid": os.waitpid, "waitid": os.waitid, "kill": os.kill, "killpg": os.killpg}

        def wrap(name):
            def f(*a, **kw):
                pid = a[1] if name == "waitid" else a[0]
                self.calls.append((name, pid))
                return real[name](*a, **kw)
            return f
        stack = contextlib.ExitStack()
        for n in real:
            stack.enter_context(mock.patch.object(os, n, wrap(n)))
        return stack

    def touched(self, pid):
        return [c for c in self.calls if c[1] == pid]

    def three_running(self):
        for _ in range(3):
            self.connect()
        return self.until(lambda: len(self.spawned) == 3)

    def test_cross_broker_claim_blocks_wait_signal_release_while_unrelated_owner_proceeds(self):
        def scenario():
            c = [self.connect() for _ in range(3)]
            yield from self.until(lambda: len(self.spawned) == 3)
            lt0, lt1, lt2 = self.ls.lifetimes()
            pid0, pid1, pid2 = lt0.collector.pids()[0], lt1.collector.pids()[0], lt2.collector.pids()[0]
            lt1.broker.children[pid0] = types.SimpleNamespace(pid=pid0)      # a RELAY claim on lifetime 0's supervisor pid
            try:
                used = self.ls.outer.used()
                self.cmd(0, b"R", b"c")                                     # lifetime 0's supervisor exits: its status is waitable
                self.cmd(2, b"R", b"c")
                with self.instrument():
                    yield from self.until(lambda: lt2.table.held() == 0 and self.ls.outer.outstanding_for(lt2.broker) == 0, 600)
                    yield from self.idle(30)
                self.assertEqual((self.touched(pid0), self.touched(pid1)), ([], []))   # no wait/signal on ANY affected pid
                self.assertTrue(self.touched(pid2))                                      # the unrelated healthy owner proceeded
                self.assertTrue(lt0.suspect and lt1.suspect and not lt2.suspect)
                self.assertEqual(lt0.collector.pids(), [pid0])                           # the exit status was not consumed
                self.assertEqual((lt0.table.held(), self.ls.outer.outstanding_for(lt0.broker)), (1, 1))   # nothing released/credited
                self.assertEqual((self.ls.outer.used(), self.ls.snapshot()["renewals"]), (used - 1, 0))
                c4 = self.connect()                                         # new admission goes only to the healthy lifetime
                yield from self.until(lambda: len(self.spawned) == 4)
                self.assertEqual(self.spawned[-1], 2)
                yield from self.finish(2)
            finally:
                lt1.broker.children.pop(pid0, None)
        self.drive(scenario)

    def test_claim_created_by_the_starter_is_seen_before_the_same_poll_waits(self):
        self.make()
        lt0, lt1, lt2 = self.ls.lifetimes()
        inner = self.ls._starter
        made = []

        def claiming(res, conn, report):
            pid = self.spawn(res, conn, report)
            if len(self.spawned) == 2:                                       # the second start also claims lifetime 0's relay map
                lt0.broker.children[pid] = types.SimpleNamespace(pid=pid)
                made.append(pid)
            return pid
        self.ls._starter = claiming
        try:
            with self.instrument():
                self.connect()
                for _ in range(300):
                    self.ls.poll(0.01)
                    if self.spawned:
                        break
                first = lt0.collector.pids()[0]
                self.connect()
                for _ in range(60):
                    self.ls.poll(0.01)
            self.assertEqual(len(made), 1)
            self.assertEqual(self.touched(made[0]), [])                      # never waited on, from the very poll that created the claim
            self.assertTrue(lt0.suspect and lt1.suspect)
        finally:
            lt0.broker.children.pop(made[0], None) if made else None
            self.ls.shutdown(deadline=3.0)

    def test_shutdown_does_not_signal_or_wait_on_ambiguous_owners(self):
        def scenario():
            [self.connect() for _ in range(3)]
            yield from self.until(lambda: len(self.spawned) == 3)
            lt0, lt1, lt2 = self.ls.lifetimes()
            pid0, pid1, pid2 = lt0.collector.pids()[0], lt1.collector.pids()[0], lt2.collector.pids()[0]
            lt1.broker.children[pid0] = types.SimpleNamespace(pid=pid0)
            self.cmd(0, b"R", b"c")                                         # waitable, ambiguous
            self.cmd(2, b"R", b"c")
            yield from self.idle(5)
            try:
                with self.instrument():
                    t0 = time.monotonic()
                    self.ls.shutdown(deadline=1.0)
                    self.assertLess(time.monotonic() - t0, 5.0)              # bounded
                self.assertEqual((self.touched(pid0), self.touched(pid1)), ([], []))
                self.assertEqual((lt0.table.held(), self.ls.outer.outstanding_for(lt0.broker)), (1, 1))
                self.assertEqual(lt0.collector.pids(), [pid0])
                self.assertTrue(lt0.broker._shut and lt1.broker._shut)       # new starts are stopped for the quarantined ones too
                self.assertEqual(self.ls.snapshot()["renewals"], 0)
            finally:
                lt1.broker.children.pop(pid0, None)
        self.drive(scenario, shutdown_deadline=None)


for _n in dir(LifetimeSetRecovery):
    if _n.startswith("test"):
        setattr(LifetimeSetOwnershipOrdering, _n, None)       # inherit the fixtures only; the recovery tests run once in their own class


class FakeKernel:
    """In-memory stand-in for the two kernel calls the set-level orphan path makes (peek and exact nonblocking consume). The REAL
    waitid/waitpid are never reachable from these tests: the runner's own children can never be consumed."""

    def __init__(self, zombies=()):
        self.z, self.calls, self.no_progress = list(zombies), [], False
        self.real = set()      # pids that are REAL fixture children: waitable only while the real process is a zombie

    @staticmethod
    def _zombie(pid):
        try:
            return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] == "Z"
        except OSError:
            return False

    def waitid(self, idtype, ident, opts):
        self.calls.append(("waitid", idtype, ident, opts))
        for pid in self.z:
            if pid not in self.real or self._zombie(pid):
                return types.SimpleNamespace(si_pid=pid)
        return None

    def waitpid(self, pid, opts):
        self.calls.append(("waitpid", pid, opts))
        if self.no_progress:
            return 0, 0
        if pid in self.z:
            self.z.remove(pid)
            return pid, 0
        raise ChildProcessError

    def waited(self):
        return [c[1] for c in self.calls if c[0] == "waitpid"]


class LifetimeSetOrphans(LifetimeSetRecovery):
    """Opt-in set-level orphan collection through the public LifetimeSet lifecycle. Kernel calls are faked (FakeKernel), claims and
    owner collection are the real ones. The real-kernel proof is OrphanSubprocessFixture below (separate, isolated process)."""

    def make(self, **kw):
        kw.setdefault("collect_orphans", True)
        super().make(**kw)
        self.k = FakeKernel()
        self.arm(self.ls)

    def arm(self, ls, reaper=True):
        ls._waitid, ls._waitpid, ls._reaper = self.k.waitid, self.k.waitpid, (lambda: reaper)

    def start_one(self):
        c = self.connect()
        yield from self.until(lambda: len(self.spawned) == 1)
        self.assertEqual(self.exchange(0, c, b"ab"), b"pong:ab")
        return self.ls.lifetimes()[0].collector.pids()[0]

    def test_default_is_off_and_never_peeks(self):
        def scenario():
            self.k.z = [90001]
            yield from self.idle(10)
            self.assertEqual(self.k.calls, [])
            self.assertEqual((self.ls.orphans_collected, self.ls.orphans_blocked), (0, 0))
        self.drive(scenario, collect_orphans=False)
        self.assertEqual(self.k.calls, [])               # not even in shutdown

    def test_exact_unclaimed_orphan_consumed_nonblocking_without_signal_or_credit(self):
        def scenario():
            before = self.ls.snapshot()
            self.k.z = [90001]
            with mock.patch.object(os, "kill") as kill, mock.patch.object(os, "killpg") as killpg:
                yield from self.until(lambda: self.ls.orphans_collected == 1)
                yield from self.idle(3)
            self.assertEqual((kill.call_count, killpg.call_count), (0, 0))
            self.assertEqual(self.k.waited(), [90001])
            wi = [c for c in self.k.calls if c[0] == "waitid"][0]
            self.assertEqual(wi[1:], (os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT))      # peek only
            self.assertEqual([c for c in self.k.calls if c[0] == "waitpid"][0][2], os.WNOHANG)
            self.assertEqual(self.ls.snapshot(), before)                       # no admission credit, no renewal, no release
        self.drive(scenario)

    def test_owned_supervisor_status_is_never_consumed_and_head_of_line_yields_until_the_owner_collected_it(self):
        def scenario():
            pid = yield from self.start_one()
            col = self.ls.lifetimes()[0].collector
            self.k.z, self.k.real = [pid, 90002], {pid}   # the owned supervisor is a REAL zombie at the head; an unclaimed orphan waits behind
            with mock.patch.object(col, "poll", return_value=0):      # the owner is late: its exit stays uncollected for a while
                self.cmd(0, b"R", b"c")
                yield from self.until(lambda: FakeKernel._zombie(pid))
                yield from self.idle(6)
                self.assertEqual((self.k.waited(), self.ls.orphans_collected), ([], 0))   # claimed head: nothing consumed, bounded yield
                self.assertTrue(FakeKernel._zombie(pid))               # and its status is still there for its owner
            yield from self.until(lambda: self.ls.orphans_collected == 1)   # the REAL collector collected it, then the orphan is consumed
            self.assertFalse(os.path.exists(f"/proc/{pid}"))
            self.assertEqual(self.k.waited(), [90002])
            self.assertNotIn(pid, self.k.waited())
        self.drive(scenario)

    def test_status_lost_in_this_pass_is_not_consumed_but_a_later_fresh_peek_is(self):
        def scenario():
            pid = yield from self.start_one()
            lt = self.ls.lifetimes()[0]
            with mock.patch.object(lt.collector, "poll", return_value=0):
                self.cmd(0, b"R", b"c")
                yield from self.until(lambda: FakeKernel._zombie(pid))
                os.waitpid(pid, 0)                     # the fixture's own child is collected behind the collector's back: status lost
                self.pids.remove(pid)
            self.k.z = [pid]                           # (not marked real: the fake kernel shows a waitable child with that number)
            yield                                      # exactly the poll in which the collector observes the loss
            self.assertEqual((self.k.waited(), self.ls.orphans_collected), ([], 0))
            self.assertTrue(lt.table.held() == 1 and list(lt.table._live)[0].poisoned == "supervisor status lost")
            yield from self.until(lambda: self.ls.orphans_collected == 1)   # a later pass is new evidence of a waitable child
        self.drive(scenario)

    def test_incomplete_visibility_consumes_nothing(self):
        def scenario():
            lt0, lt1 = self.ls.lifetimes()
            self.k.z = [90003]
            amb = B.ConnectionReservation(99)          # an ambiguous start: a possibly live child that nobody indexed
            lt0.table._live[amb] = amb
            base = len(self.k.calls)       # drive polls before the scenario starts: baseline only AFTER the precondition is installed
            yield from self.idle(5)
            self.assertEqual((self.k.calls[base:], self.ls.orphans_collected), ([], 0))
            self.assertGreater(self.ls.orphans_blocked, 0)
            del lt0.table._live[amb]
            yield from self.until(lambda: self.ls.orphans_collected == 1)
            lt1.suspect = True                         # provenance lost for good: collection stays blocked
            self.k.z = [90004]
            before = len(self.k.calls)
            yield from self.idle(5)
            self.assertEqual((len(self.k.calls), self.ls.orphans_collected), (before, 1))
            self.k.z = []
        self.drive(scenario)

    def test_not_a_child_reaper_consumes_nothing(self):
        def scenario():
            self.arm(self.ls, reaper=False)
            self.k.z = [90005]
            base = len(self.k.calls)       # pre-scenario poll may already have peeked while armed as a reaper: baseline after arming
            yield from self.idle(8)
            self.assertEqual((self.k.calls[base:], self.ls.orphans_collected), ([], 0))
        self.drive(scenario)

    def test_no_progress_wait_consumes_nothing_and_stays_bounded(self):
        def scenario():
            self.k.z, self.k.no_progress = [90006], True
            yield from self.idle(10)
            self.assertEqual(self.ls.orphans_collected, 0)
            self.assertTrue(1 <= len(self.k.waited()) <= 11)       # at most one wait attempt per poll, never a spin
            self.assertEqual(self.k.z, [90006])
        self.drive(scenario)

    def test_work_per_poll_is_bounded(self):
        def scenario():
            self.k.z = list(range(91000, 91020))
            yield
            self.assertEqual(self.ls.orphans_collected, B.ORPHAN_BATCH)
            yield
            self.assertEqual(self.ls.orphans_collected, 2 * B.ORPHAN_BATCH)
            yield
            self.assertEqual((self.ls.orphans_collected, self.k.z), (20, []))
        self.drive(scenario)

    def test_shutdown_collects_within_the_shared_deadline_then_releases_ownership_and_never_renews(self):
        self.make()
        self.k.z = [92001, 92002]
        self.ls.shutdown(deadline=3.0)
        self.assertEqual((self.ls.orphans_collected, self.k.z, self.ls.snapshot()["renewals"]), (2, [], 0))
        self.k.z = [92003]
        self.assertEqual(self.ls._collect_orphans(), 0)    # stopped as a collector: nothing more is consumed
        self.assertEqual(self.k.z, [92003])
        lsn2, _ = self.mk_listener()
        ls2 = B.LifetimeSet([self.mk_broker()], self.spawn, lsn2, collect_orphans=True)   # ownership is free again
        ls2._waitid, ls2._waitpid, ls2._reaper = self.k.waitid, self.k.waitpid, lambda: True
        ls2.shutdown(deadline=3.0)
        self.assertEqual(self.k.z, [])

    def test_expired_shutdown_deadline_consumes_nothing(self):
        self.make()
        self.k.z = [92004]
        self.ls.shutdown(deadline=0.0)
        self.assertEqual((self.k.waited(), self.ls.orphans_collected), ([], 0))

    def test_constructor_guards(self):
        with self.assertRaises(TypeError):
            self.make(collect_orphans=1)
        self.make()
        lsn2, _ = self.mk_listener()
        with self.assertRaises(ValueError):                 # a second collector in one process
            B.LifetimeSet([self.mk_broker()], self.spawn, lsn2, collect_orphans=True)
        lsn3, _ = self.mk_listener()
        B.LifetimeSet([self.mk_broker()], self.spawn, lsn3)   # a non-collecting set is unaffected
        self.ls.shutdown(deadline=1.0)
        b = self.mk_broker()
        b.pid += 1                                           # not this process's broker: no single-owner context
        lsn4, _ = self.mk_listener()
        with self.assertRaises(ValueError):
            B.LifetimeSet([b], self.spawn, lsn4, collect_orphans=True)
        b2 = self.mk_broker()
        b2.reap_orphans = True                               # the per-lifetime wildcard ban is unchanged
        lsn5, _ = self.mk_listener()
        with self.assertRaises(ValueError):
            B.LifetimeSet([b2], self.spawn, lsn5, collect_orphans=True)


for _n in dir(LifetimeSetRecovery):
    if _n.startswith("test") and _n not in LifetimeSetOrphans.__dict__:
        setattr(LifetimeSetOrphans, _n, None)                 # inherit the fixtures only; the recovery tests run once in their own class


def fixture_teardown(pids, waitpid=os.waitpid, kill=os.kill, clock=time.monotonic, sleep=time.sleep, deadline=2.0, grace=3.0):
    """Teardown for the isolated orphan fixture: ONLY the explicitly handed-off child pids, via the bounded drain_owned_children
    (exact-pid WNOHANG; collected/ECHILD pids are retired and never signalled; uncertain status never signalled)."""
    return drain_owned_children(sorted(set(pids)), waitpid, kill, clock, sleep, deadline, grace)


def _orphan_prelude():
    import inspect
    return "import os, signal, time\n" + inspect.getsource(drain_owned_children) + "\n\n" + inspect.getsource(fixture_teardown) + "\n"


_ORPHAN_FIXTURE = _orphan_prelude() + r'''
import ctypes, json, os, signal, socket, sys
sys.path.insert(0, sys.argv[1])
import hoss_broker as B
signal.alarm(25)
out, kids, adopted = {}, [], []
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(36, 1, 0, 0, 0) == 0                      # PR_SET_CHILD_SUBREAPER: orphans are adopted by THIS isolated process
out["reaper"] = bool(B._is_child_reaper())


def state(pid):
    try:
        return open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return None


def child(code):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w)
        os.read(r, 1)
        os._exit(code)
    os.close(r)
    kids.append(pid)
    return pid, w


def listener(i):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(os.path.join(sys.argv[2], "s%d.sock" % i))
    s.listen(1)
    return s


try:
    # fixture-owned supervisors, one per lifetime, indexed by the REAL collectors
    brokers = [B.Broker("unused", None, None, listener=listener(i),
                        collector=B.SupervisorCollector(B.ConnectionReservations(1))) for i in range(2)]
    ls = B.LifetimeSet(brokers, lambda *a: None, listener(9), collect_orphans=True)
    sup, wr, res = [], [], []
    for lt, code in zip(ls.lifetimes(), (0, 3)):
        box = []
        def spawn(r, code=code, box=box):
            pid, w = child(code)
            box.append(w)
            return pid
        r, why = lt.collector.reserve(spawn)
        assert why is None
        res.append(r), wr.append(box[0]), sup.append(lt.collector.pids()[0])
    # a fixture-owned unrelated data service: it must keep serving and must never be consumed
    svc_sock, svc_peer = socket.socketpair()
    spid = os.fork()
    if spid == 0:
        svc_sock.close()
        while True:
            d = svc_peer.recv(64)
            if not d:
                os._exit(0)
            svc_peer.sendall(b"echo:" + d)
    svc_peer.close()
    kids.append(spid)
    # this process's OWN adopted child: M forks G and exits; G is re-parented to us (subreaper) and is not in any claim
    gr, gw = os.pipe()
    pr, pw = os.pipe()
    m = os.fork()
    if m == 0:
        g = os.fork()
        if g == 0:
            os.close(gw)
            os.close(pr)
            os.close(pw)
            os.read(gr, 1)
            os._exit(7)
        os.write(pw, b"%d" % g)                                # explicit pid handoff: no /proc scan
        os._exit(0)
    os.close(pw)
    kids.append(m)
    os.waitpid(m, 0)                                           # the intermediate is the script's own exact child
    kids.remove(m)
    gpid = int(os.read(pr, 32))
    os.close(pr)
    adopted.append(gpid)                                       # adopted by us (subreaper); teardown retires it on ECHILD
    out["g_before"] = state(gpid)
    for _ in range(5):
        ls.poll(0.01)
    out["idle_collected"] = ls.orphans_collected
    # simultaneous exits: both supervisors and the orphan become waitable together
    for w in wr:
        os.write(w, b"x")
    os.write(gw, b"x")
    for _ in range(600):
        ls.poll(0.01)
        if ls.orphans_collected >= 1 and not ls.lifetimes()[0].collector.pids() and not ls.lifetimes()[1].collector.pids():
            break
    out["collected"] = ls.orphans_collected
    out["g_gone"] = not os.path.exists("/proc/%d" % gpid)
    out["owner_status"] = [r.exit_ok for r in res]
    out["owner_poison"] = [r.poisoned for r in res]
    out["sup_gone"] = [not os.path.exists("/proc/%d" % p) for p in sup]
    svc_sock.sendall(b"hi")
    out["svc"] = svc_sock.recv(64).decode()
    out["svc_state"] = state(spid)
    out["renewals"] = ls.snapshot()["renewals"]
    ls.shutdown(deadline=3.0)
    out["after_shutdown"] = ls.orphans_collected
    svc_sock.close()
    os.waitpid(spid, 0)
    kids.remove(spid)
    try:
        os.waitpid(-1, os.WNOHANG)
        out["leak"] = True
    except ChildProcessError:
        out["leak"] = False
        kids.clear()                                           # ECHILD proved every child collected: nothing left to signal
        adopted.clear()
finally:
    left = fixture_teardown(kids + adopted)                    # bounded, exact-pid, no wildcard wait, never signals a retired/uncertain pid
    if left:
        sys.stderr.write("fixture teardown could not reap: %r\n" % (left,))
print(json.dumps(out))
'''


@unittest.skipUnless(sys.platform.startswith("linux") and os.path.isdir("/proc"), "needs Linux /proc and PR_SET_CHILD_SUBREAPER")
class OrphanSubprocessFixture(unittest.TestCase):
    """REAL kernel semantics in an ISOLATED python process that makes itself a child subreaper: it owns an adopted orphan, two supervisors
    indexed by real collectors, and an unrelated data service. The wait calls happen only inside that process, never in the test runner."""

    def test_only_the_unclaimed_orphan_is_consumed_by_the_set(self):
        d = tempfile.mkdtemp(prefix="hossjb-orph-")
        self.addCleanup(shutil.rmtree, d, True)
        r = subprocess.run([sys.executable, "-I", "-c", _ORPHAN_FIXTURE, os.path.dirname(SRC), d], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        o = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(o["reaper"])
        self.assertIn(o["g_before"], ("R", "S"))                   # the adopted child was still running while nothing was waitable
        self.assertEqual(o["idle_collected"], 0)
        self.assertEqual(o["collected"], 1)                        # exactly the orphan, nothing else
        self.assertTrue(o["g_gone"])
        self.assertEqual(o["owner_status"], [True, None])          # owners collected their own exact statuses (0 and 3)
        self.assertEqual(o["owner_poison"][0], None)
        self.assertEqual(o["owner_poison"][1], "abnormal or unproven supervisor exit")
        self.assertEqual(o["sup_gone"], [True, True])
        self.assertEqual(o["svc"], "echo:hi")
        self.assertIn(o["svc_state"], ("R", "S"))                        # unrelated service untouched and still serving
        self.assertEqual((o["renewals"], o["after_shutdown"], o["leak"]), (0, 1, False))


class OrphanFixtureTeardownDoubles(unittest.TestCase):
    """Doubles only (no real process, no real signal): the orphan fixture's teardown never signals a retired or uncertain pid."""

    def run_td(self, pids, script):
        t, waits, kills = [0.0], [], []

        def waitpid(pid, flags):
            self.assertEqual(flags, os.WNOHANG)
            waits.append(pid)
            seq = script[pid]
            o = seq.pop(0) if len(seq) > 1 else seq[0]
            if isinstance(o, BaseException):
                raise o
            return o

        def sleep(s):
            t[0] += max(s, 1.0)

        left = fixture_teardown(pids, waitpid, lambda p, s: kills.append((p, s)), lambda: t[0], sleep)
        return left, waits, kills

    def test_already_reaped_supervisors_and_adopted_child_get_zero_signals(self):
        # the lead's scenario: stale 101 and 102 (collectors reaped them) plus the adopted child: all ECHILD
        left, waits, kills = self.run_td([101, 102, 103, 101], {101: [ChildProcessError()], 102: [ChildProcessError()], 103: [ChildProcessError()]})
        self.assertEqual((left, kills), ([], []))
        self.assertEqual(sorted(waits), [101, 102, 103])           # duplicates collapsed; each waited once and retired

    def test_collected_in_this_pass_gets_zero_signals(self):
        left, _, kills = self.run_td([101, 102], {101: [(101, 0)], 102: [(102, 9)]})
        self.assertEqual((left, kills), ([], []))

    def test_uncertain_status_gets_zero_signals(self):
        left, _, kills = self.run_td([101, 102], {101: [OSError(5, "x")], 102: [(999, 0)]})
        self.assertEqual((left, kills), ([101], []))

    def test_only_a_positively_running_child_is_killed_once_and_bounded(self):
        left, waits, kills = self.run_td([101, 102], {101: [ChildProcessError()], 102: [(0, 0)] * 3 + [(102, 9)]})
        self.assertEqual((left, kills), ([], [(102, signal.SIGKILL)]))
        self.assertLess(len(waits), 50)

    def test_fixture_embeds_the_bounded_teardown_and_never_signals_directly(self):
        self.assertIn("def drain_owned_children", _ORPHAN_FIXTURE)
        self.assertIn("fixture_teardown(kids + adopted)", _ORPHAN_FIXTURE)
        body = _ORPHAN_FIXTURE.split("finally:", 1)[1]
        self.assertNotIn("os.kill(", body)
        self.assertNotIn("waitpid(-1", body)
        self.assertNotIn('os.listdir("/proc")', _ORPHAN_FIXTURE)   # explicit pid handoff, no /proc scan


class LifetimeSetSharedRelay(LifetimeSetRecovery):
    """ONE shared relay authority (a real Broker on ONE private AF_UNIX socket) beside N connection-only worker lifetimes, all polled by the
    LifetimeSet through its real poll/handoff paths. Isolated fixture-owned children only (sleep + the handoff fixture child); one
    private socket in a temp dir; no sizing, no real SSH, nothing installed. Peer uids are injected ONLY through the Broker's existing
    `getpeer` dependency (the same-uid fixture cannot present two kernel identities); the caller never supplies a uid or a lifetime."""

    def setUp(self):
        super().setUp()
        self.me = os.getuid()
        self.peer_uid = self.me
        self.rq, self.relay = [], None

    def make(self, **kw):
        self.lsn, self.path = self.mk_listener()
        rl, self.relay_path = self.mk_listener(16)
        self.relay = B.Broker("unused", lambda uid, cmd, tty: ["/bin/sleep", "60"], lambda u: u in (self.me, self.me + 1),
                              getpeer=lambda conn: self.peer_uid, min_uid=0, grace=1.0, listener=rl)
        self.ls = B.LifetimeSet([self.mk_broker() for _ in range(self.N)], self.spawn, self.lsn,
                                now=lambda: self.clock[0], relay=self.relay, **kw)

    def relay_open(self, uid=None):
        """Start one relay request in a helper thread (the single-threaded poll loop must keep running); returns its result dict."""
        self.peer_uid = self.me if uid is None else uid
        pairs = [os.pipe(), os.pipe(), os.pipe()]
        child = [pairs[0][0], pairs[1][1], pairs[2][1]]
        for p in pairs:
            self.addCleanup(lambda p=p: [self._close(fd) for fd in p])
        out = {}

        def run():
            try:
                out["s"], out["rep"] = B.request(self.relay_path, None, False, child)
                self.clients.append(out["s"])
            except BaseException as e:      # surfaced by the scenario
                out["err"] = e
        t = threading.Thread(target=run, daemon=True)
        t.start()
        out["t"] = t
        return out

    @staticmethod
    def _close(fd):
        try:
            os.close(fd)
        except OSError:
            pass

    def opened(self, out):
        yield from self.until(lambda: "rep" in out or "err" in out, 800)
        out["t"].join(5)
        self.assertNotIn("err", out)
        self.pids.extend(p for p in self.relay.children if p not in self.pids)   # fixture cleanup also reaps relay children
        return out["rep"]

    # ---- one endpoint, one global per-UID limit, a different identity still served -----------------------------------------------
    def test_one_relay_endpoint_global_four_relay_limit_across_workers(self):
        def scenario():
            c1, c2 = self.connect(), self.connect()                      # two independent worker lifetimes are live
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, lt1 = self.ls.lifetimes()
            # connection-only: neither lifetime broker watches any relay socket; there is exactly one relay owner
            for lt in (lt0, lt1):
                self.assertNotIn(lt.broker.listener, [k.fileobj for k in lt.broker.sel.get_map().values()])
            self.assertIs(self.ls._relay, self.relay)
            outs = []
            for _ in range(4):
                o = self.relay_open()
                self.assertEqual((yield from self.opened(o)), {"ok": True})
                outs.append(o)
            self.assertEqual((self.relay.adm.count(self.me), len(self.relay.children)), (4, 4))
            five = self.relay_open()
            self.assertEqual((yield from self.opened(five)), {"error": "busy"})      # one budget for BOTH workers' clients
            self.assertEqual(len(self.relay.children), 4)
            other = self.relay_open(uid=self.me + 1)                                  # a different identity is still served
            self.assertEqual((yield from self.opened(other)), {"ok": True})
            self.assertEqual((self.relay.adm.count(self.me), self.relay.adm.count(self.me + 1)), (4, 1))
            # no early reuse: closing a client cancels its transport, but the slot returns only AFTER the owned child was reaped
            victim = next(iter(self.relay.children))
            outs[0]["s"].close()
            for _ in range(600):
                self.ls.poll(0.01)
                n = self.relay.adm.count(self.me)
                if n == 3:
                    self.assertNotIn(victim, self.relay.children)
                    self.assertFalse(alive(victim))
                    break
                self.assertEqual(n, 4)
                yield
            else:
                self.fail("slot never returned")
            again = self.relay_open()
            self.assertEqual((yield from self.opened(again)), {"ok": True})
            self.assertEqual(self.relay.adm.count(self.me), 4)
            # the worker lifetimes were never credited or charged by relay traffic
            s = self.ls.snapshot()
            self.assertEqual((s["used"], s["held"], s["starts"], s["renewals"]), (2, 2, 2, 0))
            self.assertEqual(self.exchange(0, c1, b"ab"), b"pong:ab")
            self.assertEqual(self.exchange(1, c2, b"cd"), b"pong:cd")
            yield from self.finish(0)
            yield from self.finish(1)
            self.assertEqual(self.relay.adm.count(self.me), 4)           # worker completion never credits the relay budget
        self.drive(scenario)

    def test_eight_mixed_connections_only_verified_failure_recovers_after_relay_quiet(self):
        # Model the socket states visible to admission, not SSH authentication or its timers.
        # 0-3 send nothing, 4-5 go idle after traffic, 6-7 keep exchanging data.
        self.N = 8

        def refused_before_start(starts, refusals):
            extra = self.connect()
            yield from self.until(lambda: self.refused(extra))
            self.assertEqual((self.ls.starts, len(self.spawned), self.ls.refused), (starts, starts, refusals))

        def scenario():
            clients = [self.connect() for _ in range(self.N)]
            yield from self.until(lambda: len(self.spawned) == 8)
            self.assertEqual(self.spawned, list(range(8)))
            for i in range(4, 8):
                self.assertEqual(self.exchange(i, clients[i], b"hi"), b"pong:hi")
            relay = self.relay_open()
            self.assertEqual((yield from self.opened(relay)), {"ok": True})
            self.assertEqual((self.ls.outer.capacity, self.ls.outer.used()), (8, 8))
            yield from refused_before_start(8, 1)

            # Both exit with the same status. Only slot 0 supplied the terminal frame.
            verified, ambiguous = self.ls.lifetimes()[:2]
            self.cmd(0, b"R", SUP_FAILED_CMD)
            self.cmd(1, SUP_FAILED_CMD)
            yield from self.until(lambda: self.ls.relay_deferred == 1 and ambiguous.collector.pending() == 0)
            # An outer credit alone cannot start a worker while every inner slot is held.
            self.assertEqual((self.ls.outer.used(), self.ls.snapshot()["held"]), (7, 8))
            yield from refused_before_start(8, 2)
            self.assertEqual(self.exchange(6, clients[6], b"ok"), b"pong:ok")
            self.assertEqual((self.ls.renewals, len(self.relay.children)), (0, 1))

            relay["s"].close()
            yield from self.until(lambda: verified.generation == 1, 800)
            self.assertTrue(self.ls._relay_quiet())
            fresh = self.connect()
            yield from self.until(lambda: len(self.spawned) == 9)
            self.assertEqual(self.spawned[-1], 0)
            self.assertEqual(self.exchange(0, fresh, b"ok"), b"pong:ok")
            yield from refused_before_start(9, 3)
            self.assertEqual(self.exchange(7, clients[7], b"ok"), b"pong:ok")
            for i in (0, 2, 3, 4, 5, 6, 7):
                yield from self.finish(i)
            self.assertEqual((self.ls.renewals, ambiguous.generation), (1, 0))
            self.assertEqual((self.ls.outer.used(), self.ls.outer.outstanding_for(ambiguous.broker)), (1, 1))
        self.drive(scenario)

    # ---- recovery is held while a relay child may be alive, then bounded ----------------------------------------------------------
    def test_failed_worker_recovery_waits_for_relay_quiet_then_renews(self):
        def scenario():
            c1, c2 = self.connect(), self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            lt0, lt1 = self.ls.lifetimes()
            o = self.relay_open()
            self.assertEqual((yield from self.opened(o)), {"ok": True})
            col0 = lt0.collector
            self.cmd(0, b"R", SUP_FAILED_CMD)
            yield from self.until(lambda: self.ls.snapshot()["relay_deferred"] == 1)
            for _ in range(60):                                           # a relay child cannot be attributed: never assumed gone
                self.ls.poll(0.01)
                yield
            self.assertEqual((lt0.generation, lt0.collector is col0, self.ls.snapshot()["renewals"]), (0, True, 0))
            self.assertEqual(self.ls.snapshot()["relay_deferred"], 1)     # one note per episode
            self.assertEqual(self.exchange(1, c2, b"zz"), b"pong:zz")     # the other worker keeps serving meanwhile
            o["s"].close()                                                # relay quiet: bounded recovery for THAT lifetime only
            yield from self.until(lambda: lt0.generation == 1, 800)
            self.assertEqual((lt1.generation, self.ls.snapshot()["renewals"], self.relay.children), (0, 1, {}))
            yield from self.finish(1)
        self.drive(scenario)

    # ---- every relay child is visible to the single orphan owner ---------------------------------------------------------------------
    def test_orphan_scan_claims_relay_children_and_refuses_on_shared_ownership(self):
        def scenario():
            o = self.relay_open()
            self.assertEqual((yield from self.opened(o)), {"ok": True})
            self.ls._reaper = lambda: True                                # stand-in for PID 1 / subreaper (injectable fixture hook)
            self.ls._collect = True
            claims, lost = self.ls._orphan_scan()
            self.assertEqual(claims, set(self.relay.children))            # relay children are claims: never consumed as orphans
            pid = next(iter(self.relay.children))
            lt = self.ls.lifetimes()[0]
            lt.broker.children[pid] = object()                            # same pid claimed by a lifetime AND the relay owner
            self.ls.poll(0.01)
            self.assertTrue(self.ls._relay_suspect and lt.suspect)
            self.assertIsNone(self.ls._orphan_scan())                     # nothing consumed, nothing waited on or signalled
            self.assertFalse(self.ls._relay_quiet())
            del lt.broker.children[pid]
            self.ls._collect = False
        self.drive(scenario)

    # ---- bounded shutdown, no cross-owner credit ------------------------------------------------------------------------------------
    def test_shutdown_is_bounded_and_ends_all_relay_children(self):
        def scenario():
            outs = []
            for u in (self.me, self.me, self.me + 1):
                o = self.relay_open(uid=u)
                self.assertEqual((yield from self.opened(o)), {"ok": True})
                outs.append(o)
        self.drive(scenario, shutdown_deadline=None)
        kids = list(self.pids)
        t0 = time.monotonic()
        self.ls.shutdown(deadline=3.0)
        self.assertLess(time.monotonic() - t0, 6.0)
        self.assertEqual((self.relay.children, self.relay.adm.live), ({}, {}))
        for p in kids:
            self.assertFalse(alive(p))
        self.assertEqual((self.ls.snapshot()["used"], self.ls.snapshot()["held"]), (0, 0))

    # ---- construction guards -----------------------------------------------------------------------------------------------------------
    def test_relay_argument_guards(self):
        lsn, _ = self.mk_listener()
        rl, _ = self.mk_listener()
        busy = B.Broker("unused", lambda *a: ["/bin/true"], lambda u: True, listener=rl)
        life = self.mk_broker()
        with self.assertRaises(TypeError):
            B.LifetimeSet([life], self.spawn, lsn, relay=object())
        with self.assertRaises(ValueError):
            B.LifetimeSet([life], self.spawn, lsn, relay=life)                    # a lifetime cannot be the relay owner
        with self.assertRaises(ValueError):
            B.LifetimeSet([self.mk_broker()], self.spawn, rl, relay=busy)         # intake must differ from the relay socket
        busy.children[4242] = object()
        with self.assertRaises(ValueError):
            B.LifetimeSet([self.mk_broker()], self.spawn, self.mk_listener()[0], relay=busy)   # relay must start idle
        busy.children.clear()
        self.assertIsNone(B.LifetimeSet([self.mk_broker()], self.spawn, self.mk_listener()[0])._relay)   # default unchanged


for _n in dir(LifetimeSetRecovery):
    if _n.startswith("test") and _n not in LifetimeSetSharedRelay.__dict__:
        setattr(LifetimeSetSharedRelay, _n, None)           # only this class's own tests; the inherited suites run once, unchanged


class GuardedTwoConnectionPilot(GuardedPilotEntry):
    """hoss_front_entry._pilot_run_two (internal, disabled, explicit test override only): the REAL LifetimeSet (two one-slot lifetimes, one
    shared outer budget of 2, one relay authority = the Broker main_front builds, one listener, one set-level orphan owner) driven through
    the pilot. Real loopback TCP listener on an ephemeral port, benign fixture children only. UNRUN by the agent."""

    def setUp(self):
        super().setUp()
        self.ls = None
        self.sets = []
        self.stepper = None

    def new_set_class(self, fail=False):
        outer_self = self

        class Stepped(B.LifetimeSet):
            def __init__(s, *a, **kw):
                outer_self.ctor_kw = kw
                if fail:
                    raise ValueError("fixture construction failure")
                super().__init__(*a, **kw)
                outer_self.ls = s
                outer_self.sets.append(s)

            def poll(s, timeout=0.1):
                super().poll(0.02)
                if outer_self.stepper is not None:
                    outer_self.stepper()
        return Stepped

    def starter_factory2(self):
        def factory():
            def spawn(res, conn, report):
                self.spawned.append("spawn")
                readers = [c.rfd for lt in self.ls.lifetimes() for c in lt.broker._rmap().values()] + \
                          [c.rfd for c in self.b._rmap().values()]
                pid, w = _handoff_child(conn, report, close_fds=self.writers, close_socks=self.socks + self.clients, close_readers=readers)
                self.pids.append(pid)
                self.writers.append(w)
                return pid
            return spawn
        return factory

    def drive2(self, scenario, fail=False, expect_done=True):
        import io
        self.new_broker()
        self.b.reap_orphans = True                  # as main_front builds it
        self.port = self.free_port()
        gen = scenario() if scenario else None

        def step():
            if self.done or gen is None:
                return
            try:
                next(gen)
            except StopIteration:
                self.done = True
                self.b.stop()                       # the signal-handler path: main_front's handler calls b.stop()
            except BaseException as e:
                self.err = e
                self.done = True
                self.b.stop()
        self.stepper = step
        err = io.StringIO()
        with mock.patch.object(E, "PILOT_PORT", self.port), mock.patch.object(B, "_candidate_inetd_starter", self.starter_factory2()), \
                mock.patch.object(B, "LifetimeSet", self.new_set_class(fail)), mock.patch.object(sys, "stderr", err):
            rc = self.run_fn()(self.b)
        self.assertIsNone(self.err, repr(self.err))
        self.assertEqual(rc, 70)
        if expect_done:
            self.assertTrue(self.done)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), timeout=2).close()      # pilot-owned listener closed on every exit
        return err.getvalue()

    def until2(self, cond, limit=400):
        yield from self.until(cond, limit)

    def run_fn(self):
        return E._pilot_run_two

    # ---- source / wiring -----------------------------------------------------------------------------------------------------------
    def test_two_pilot_has_no_caller_no_switch_and_default_and_single_pilot_unchanged(self):
        import ast
        s = self.entry_src()
        self.assertEqual(s[s.index('if __name__ == "__main__":'):].strip(), 'if __name__ == "__main__":\n    sys.exit(hoss_broker.main_front(sys.argv))')
        tree = ast.parse(s)
        called = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
                called.add(n.func.id)
        for name in ("_pilot_run_two", "_guarded_inet_two_pilot", "_guarded_inet_pilot", "_pilot_run",
                     "_pilot_run_eight", "_guarded_inet_eight_pilot"):
            self.assertNotIn(name, called, name)
        # the shared body is called only by the two exact disabled wrappers, each exactly once
        callers = {}
        for fn in [n for n in tree.body if isinstance(n, ast.FunctionDef)]:
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "_pilot_run_multi":
                    callers.setdefault(fn.name, []).append(n)
        self.assertEqual(sorted(callers), ["_pilot_run_eight", "_pilot_run_two"])
        self.assertTrue(all(len(v) == 1 for v in callers.values()))
        self.assertEqual(s.count("_pilot=_pilot_run_two"), 1)
        for rel in ("Containerfile.front", "hoss_broker.py", "hoss_front_stage.py", "sshd_config.front", "entrypoint.sh"):
            with open(os.path.join(JB, "image", rel)) as fh:
                t = fh.read()
            self.assertNotIn("_pilot_run_two", t, rel)
            self.assertNotIn("_guarded_inet_two_pilot", t, rel)
        self.assertEqual((E.PILOT2_LIFETIMES, E.PILOT_OUTER, E.PILOT_INNER), (2, 1, 1))     # single pilot constants untouched

    def test_two_pilot_body_order_and_single_ownership_in_source(self):
        s = self.entry_src()
        body = s[s.index("def _pilot_run_multi("):s.index("def _pilot_run_two(")]
        order = [body.index(x) for x in ("lsn.bind(", "lsn.listen(", "socket.socketpair()", "_candidate_inetd_starter()",
                                         "b.reap_orphans = False", "hoss_broker.LifetimeSet(", "shape.marker", "ls.poll()",
                                         "_pilot2_shutdown(b, ls, lifetimes)", "s.close()")]
        self.assertEqual(order, sorted(order))
        self.assertIn("collect_orphans=True", body)
        self.assertIn("relay=b", body)
        self.assertEqual(body.count("_pilot2_shutdown("), 1)             # one shutdown path, never two reapers
        self.assertEqual(body.count("SharedAdmission"), 0)               # the set owns the one shared outer budget
        sd = s[s.index("def _pilot2_shutdown("):s.index("class _PilotShape")]
        self.assertIn("ls.shutdown()\n        return", sd)               # with a set: the set alone shuts everything
        self.assertNotIn("AF_UNIX", s[s.index("def _pilot_run_multi("):])   # no public relay socket; peers are unbound socketpairs

    def test_two_pilot_refused_outside_pid1_and_with_arguments_before_it_is_called(self):
        called = []
        self.assertEqual(B.main_front(["x", "y"], _pilot=lambda b: called.append(b)), 64)
        self.assertEqual(B.main_front(["x"], _pilot=lambda b: called.append(b)), 78)
        self.assertEqual(called, [])
        r = subprocess.run([sys.executable, "-E", "-s", "-c", "import sys; sys.path.insert(0, %r); import hoss_front_entry; "
                            "sys.exit(hoss_front_entry._guarded_inet_two_pilot())" % os.path.join(JB, "image")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 78, r.stderr)
        self.assertIn("PID 1", r.stderr)

    # ---- behaviour through the pilot ------------------------------------------------------------------------------------------------
    def test_two_admitted_third_refused_before_any_start_then_release_stop_and_cleanup(self):
        def scenario():
            self.connect()
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            ls = self.ls
            self.assertEqual(ls.outer.capacity, 2)
            self.assertEqual(ls.snapshot()["used"], 2)
            self.assertEqual([lt.table.capacity for lt in ls.lifetimes()], [1, 1])
            c3 = self.connect()
            yield from self.until(lambda: self.refused(c3))
            self.assertEqual(self.spawned, ["spawn", "spawn"])           # the third connection never started anything
            self.assertEqual((ls.starts, ls.refused), (2, 1))
            self.assertEqual(ls.snapshot()["used"], 2)
            for w in self.writers[:1]:
                os.write(w, b"R")
                os.write(w, b"c")
            yield from self.until(lambda: ls.snapshot()["used"] == 1)
            self.connect()                                               # the released slot admits again
            yield from self.until(lambda: len(self.spawned) == 3)
            for w in self.writers:
                for ch in (b"R", b"c"):
                    try:
                        os.write(w, ch)
                    except OSError:
                        pass
            yield from self.until(lambda: ls.snapshot()["used"] == 0, 800)
        out = self.drive2(scenario)
        self.assertEqual(out.count(E.PILOT2_MARKER), 1)
        self.assertIn(E.PILOT2_REFUSED % 1, out)
        self.assertNotIn("two-connection pilot failed", out)
        kw = self.ctor_kw
        self.assertIs(kw["collect_orphans"], True)
        self.assertIs(kw["relay"], self.b)
        self.assertFalse(self.b.reap_orphans)                            # one orphan owner: the set
        self.assertEqual(len(self.ls.lifetimes()), 2)
        self.assertIsNone(self.b._stream)
        self.assertTrue(self.ls._shut)
        self.assertTrue(self.ls._orphan_owner is None or self.ls._orphan_owner() is not self.ls)   # ownership released on shutdown

    def test_signal_stop_while_workers_are_live_shuts_down_once_and_bounded(self):
        t0 = time.monotonic()

        def scenario():
            self.connect()
            self.connect()
            yield from self.until(lambda: len(self.spawned) == 2)
            self.assertEqual(self.ls.snapshot()["used"], 2)
            # Returning requests stop with both children still waiting for commands.

        calls = []
        real = E._pilot2_shutdown

        def finish(b, ls, lifetimes):
            calls.append((b, ls, lifetimes))
            try:
                self.assertTrue(b._stop)
                self.assertEqual(ls.snapshot()["used"], 2)
                for w in self.writers:
                    os.write(w, b"Rc")
            finally:
                real(b, ls, lifetimes)

        with mock.patch.object(E, "_pilot2_shutdown", finish):
            self.drive2(scenario)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][1], self.ls)
        self.assertLess(time.monotonic() - t0, 30)
        self.assertEqual(self.ls.snapshot()["used"], 0)

    def test_set_construction_failure_cleans_partial_setup_without_a_set_and_closes_everything(self):
        calls = []
        real = E._pilot2_shutdown
        with mock.patch.object(E, "_pilot2_shutdown", lambda *a: (calls.append(a), real(*a))[1]):
            out = self.drive2(None, fail=True, expect_done=False)
        self.assertIn(E.PILOT2_FAILED % "ValueError", out)
        self.assertNotIn(E.PILOT2_MARKER, out)
        self.assertEqual(len(calls), 1)
        self.assertIsNone(calls[0][1])                                    # no set: each built lifetime broker and the relay owner shut once
        self.assertEqual(len(calls[0][2]), 2)
        self.assertEqual(self.spawned, [])
        for lb in calls[0][2]:
            self.assertTrue(lb._shut)
        self.assertTrue(self.b._shut)

    def test_stop_during_listener_wait_prevents_new_start(self):
        def scenario():
            self.connect()
            select = self.ls._sel.select

            def stop_on_ready(timeout):
                events = select(timeout)
                if events:
                    self.b.stop()
                return events

            with mock.patch.object(self.ls._sel, "select", stop_on_ready):
                yield from self.until(lambda: self.b._stop)
            self.assertTrue(self.ls._stop)
            self.assertEqual(self.spawned, [])
            self.assertEqual((self.ls.starts, self.ls.refused), (0, 0))

        self.drive2(scenario)

    def test_starter_setup_failure_shuts_the_relay_owner(self):
        calls = []
        real = E._pilot2_shutdown
        with mock.patch.object(E, "_pilot2_shutdown", lambda *a: (calls.append(a), real(*a))[1]), \
                mock.patch.object(B, "_candidate_inetd_starter", side_effect=OSError("fixture")):
            import io
            self.new_broker()
            self.port = self.free_port()
            err = io.StringIO()
            with mock.patch.object(E, "PILOT_PORT", self.port), mock.patch.object(sys, "stderr", err):
                rc = E._pilot_run_two(self.b)
        self.assertEqual(rc, 70)
        self.assertIn(E.PILOT2_FAILED % "OSError", err.getvalue())
        self.assertEqual(len(calls), 1)
        self.assertTrue(self.b._shut)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), timeout=2).close()

    def test_bind_failure_closes_the_listener_and_shuts_the_relay_owner(self):
        import io
        self.new_broker()
        blocker = socket.socket()
        self.socks.append(blocker)
        blocker.bind(("0.0.0.0", 0))
        blocker.listen(1)
        err = io.StringIO()
        with mock.patch.object(E, "PILOT_PORT", blocker.getsockname()[1]), mock.patch.object(sys, "stderr", err):
            rc = E._pilot_run_two(self.b)
        self.assertEqual(rc, 70)
        self.assertIn(E.PILOT2_FAILED % "OSError", err.getvalue())
        self.assertTrue(self.b._shut)


for _n in dir(GuardedPilotEntry):
    if _n.startswith("test") and _n not in GuardedTwoConnectionPilot.__dict__:
        setattr(GuardedTwoConnectionPilot, _n, None)        # only this class's own tests; the single-pilot suite runs once, unchanged


TWO_PILOT_LITERALS = (
    "hoss-broker: guarded inet two-connection pilot active (single listener 2200; lifetimes=2 outer=2 inner=1 each; no authentication sshd)",
    "hoss-broker: guarded inet two-connection pilot admission refused capacity (%d) starts_unchanged",
    "hoss-broker: guarded inet two-connection pilot admission admitted starts=%d",
    "hoss-broker: guarded inet two-connection pilot failed: %s",
)


class GuardedEightConnectionPilot(GuardedTwoConnectionPilot):
    """hoss_front_entry._pilot_run_eight (internal, disabled, explicit test override only): the SAME shared body as the two pilot
    (_pilot_run_multi, sole LifetimeSet construction) with eight one-slot lifetimes under one shared outer budget of 8, one relay
    authority, one set-level orphan owner. Real loopback TCP, benign fixture children only; no raised limits, no sizing claim. UNRUN by the agent."""

    N = 8

    def run_fn(self):
        return E._pilot_run_eight

    # ---- source / wiring -----------------------------------------------------------------------------------------------------------
    def test_eight_pilot_has_only_exact_disabled_callers_and_defaults_unchanged(self):
        import ast
        s = self.entry_src()
        self.assertEqual(s[s.index('if __name__ == "__main__":'):].strip(), 'if __name__ == "__main__":\n    sys.exit(hoss_broker.main_front(sys.argv))')
        tree = ast.parse(s)
        called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        for name in ("_pilot_run_eight", "_guarded_inet_eight_pilot", "_pilot_run_two", "_guarded_inet_two_pilot"):
            self.assertNotIn(name, called, name)
        self.assertEqual(s.count("_pilot=_pilot_run_eight"), 1)
        self.assertEqual(s.count("hoss_broker.LifetimeSet("), 1)               # sole shared constructor
        self.assertEqual(s.count("_PILOT8_SHAPE"), 2)                          # definition + the one exact disabled caller
        for rel in ("Containerfile.front", "hoss_broker.py", "hoss_front_stage.py", "sshd_config.front", "entrypoint.sh"):
            with open(os.path.join(JB, "image", rel)) as fh:
                t = fh.read()
            for name in ("_pilot_run_eight", "_guarded_inet_eight_pilot", "PILOT8"):
                self.assertNotIn(name, t, (rel, name))
        for forbidden in ("os.environ", "getenv", "argparse", "getopt"):
            self.assertNotIn(forbidden, s, forbidden)                          # no CLI/env/config switch
        self.assertEqual((E.PILOT8_LIFETIMES, E.PILOT2_LIFETIMES, E.PILOT_OUTER, E.PILOT_INNER), (8, 2, 1, 1))
        # no raised process/operator limits
        self.assertEqual((B.OP_NPROC, B.OP_NOFILE, B.TRANSPORT_NPROC, B.MAX_PER_PEER), (80, 64, 40, 4))

    def test_two_pilot_markers_exact_and_eight_markers_distinct(self):
        two = (E.PILOT2_MARKER, E.PILOT2_REFUSED, E.PILOT2_ADMITTED, E.PILOT2_FAILED)
        self.assertEqual(two, TWO_PILOT_LITERALS)
        eight = (E.PILOT8_MARKER, E.PILOT8_REFUSED, E.PILOT8_ADMITTED, E.PILOT8_FAILED)
        self.assertEqual(len(set(two + eight)), 8)
        for m in eight:
            self.assertIn("eight-connection", m)
        self.assertIn("lifetimes=8 outer=8 inner=1", E.PILOT8_MARKER)

    def test_default_entry_never_reaches_the_eight_or_two_pilot(self):
        called = []
        with mock.patch.object(E, "_pilot_run_eight", lambda b: called.append("eight")), \
                mock.patch.object(E, "_pilot_run_two", lambda b: called.append("two")), \
                mock.patch.object(E, "_pilot_run_multi", lambda b, s: called.append("multi")):
            self.assertEqual(B.main_front(["x"]), 78)                          # default: refused outside PID 1, no pilot
            self.assertEqual(B.main_front(["x", "y"]), 64)
        self.assertEqual(called, [])

    def test_eight_pilot_refused_outside_pid1_and_with_arguments_before_it_is_called(self):
        called = []
        self.assertEqual(B.main_front(["x", "y"], _pilot=lambda b: called.append(b)), 64)
        self.assertEqual(B.main_front(["x"], _pilot=lambda b: called.append(b)), 78)
        self.assertEqual(called, [])
        r = subprocess.run([sys.executable, "-E", "-s", "-c", "import sys; sys.path.insert(0, %r); import hoss_front_entry; "
                            "sys.exit(hoss_front_entry._guarded_inet_eight_pilot())" % os.path.join(JB, "image")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 78, r.stderr)
        self.assertIn("PID 1", r.stderr)

    # ---- behaviour through the pilot ------------------------------------------------------------------------------------------------
    def test_eight_held_ninth_refused_before_start_then_drain_recovery_stop_and_cleanup(self):
        def scenario():
            for _ in range(8):
                self.connect()
            yield from self.until(lambda: len(self.spawned) == 8, 1500)
            ls = self.ls
            self.assertEqual(ls.outer.capacity, 8)
            self.assertEqual(ls.snapshot()["used"], 8)
            self.assertEqual([lt.table.capacity for lt in ls.lifetimes()], [1] * 8)
            c9 = self.connect()
            yield from self.until(lambda: self.refused(c9), 1500)
            self.assertEqual(self.spawned, ["spawn"] * 8)                # the ninth connection never started anything
            self.assertEqual((ls.starts, ls.refused), (8, 1))
            self.assertEqual(ls.snapshot()["used"], 8)
            for ch in (b"R", b"c"):                                       # drain exactly one held worker
                os.write(self.writers[0], ch)
            yield from self.until(lambda: ls.snapshot()["used"] == 7, 1500)
            self.connect()                                                # recovery: the freed slot admits again
            yield from self.until(lambda: len(self.spawned) == 9, 1500)
            self.assertEqual((ls.starts, ls.refused), (9, 1))
            for w in self.writers:
                for ch in (b"R", b"c"):
                    try:
                        os.write(w, ch)
                    except OSError:
                        pass
            yield from self.until(lambda: ls.snapshot()["used"] == 0, 2000)
        out = self.drive2(scenario)
        self.assertEqual(out.count(E.PILOT8_MARKER), 1)
        self.assertIn(E.PILOT8_REFUSED % 1, out)
        self.assertEqual(out.count(E.PILOT8_ADMITTED % 8), 1)
        self.assertNotIn("two-connection", out)                           # never the two pilot's markers
        self.assertNotIn("eight-connection pilot failed", out)
        kw = self.ctor_kw
        self.assertIs(kw["collect_orphans"], True)
        self.assertIs(kw["relay"], self.b)
        self.assertFalse(self.b.reap_orphans)
        self.assertEqual(len(self.sets), 1)                               # exactly one LifetimeSet construction
        self.assertEqual(len(self.ls.lifetimes()), 8)
        self.assertIsNone(self.b._stream)
        self.assertTrue(self.ls._shut)

    def test_signal_stop_with_eight_live_workers_shuts_down_once_bounded_and_releases_everything(self):
        t0 = time.monotonic()

        def scenario():
            for _ in range(8):
                self.connect()
            yield from self.until(lambda: len(self.spawned) == 8, 1500)
            self.assertEqual(self.ls.snapshot()["used"], 8)
            # Returning requests stop with all eight children still waiting for commands.

        calls = []
        real = E._pilot2_shutdown

        def finish(b, ls, lifetimes):
            calls.append((b, ls, lifetimes))
            try:
                self.assertTrue(b._stop)
                self.assertEqual(ls.snapshot()["used"], 8)
                for w in self.writers:
                    os.write(w, b"Rc")
            finally:
                real(b, ls, lifetimes)

        with mock.patch.object(E, "_pilot2_shutdown", finish):
            self.drive2(scenario)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][1], self.ls)
        self.assertLess(time.monotonic() - t0, 60)
        self.assertEqual(self.ls.snapshot()["used"], 0)
        self.assertTrue(self.ls._shut)

    def test_eight_set_construction_failure_cleans_partial_setup_and_uses_eight_failure_marker(self):
        calls = []
        real = E._pilot2_shutdown
        with mock.patch.object(E, "_pilot2_shutdown", lambda *a: (calls.append(a), real(*a))[1]):
            out = self.drive2(None, fail=True, expect_done=False)
        self.assertIn(E.PILOT8_FAILED % "ValueError", out)
        self.assertNotIn(E.PILOT8_MARKER, out)
        self.assertEqual(len(calls), 1)
        self.assertIsNone(calls[0][1])
        self.assertEqual(len(calls[0][2]), 8)
        self.assertEqual(self.spawned, [])
        for lb in calls[0][2]:
            self.assertTrue(lb._shut)
        self.assertTrue(self.b._shut)


for _n in dir(GuardedTwoConnectionPilot):
    if _n.startswith("test") and _n not in GuardedEightConnectionPilot.__dict__:
        setattr(GuardedEightConnectionPilot, _n, None)      # only this class's own tests; two-pilot and single-pilot suites run once, unchanged


if __name__ == "__main__":
    unittest.main()
