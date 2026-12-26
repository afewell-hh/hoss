"""#83 TEST-ONLY diagnostic (UNRUN by the implementer: no docker/python in the agent job; the lead runs it).

    cd appliance/tests && HOSS_MUX_RUNTIME=1 [HOSS_MUX_EVIDENCE=/path/ev.json] [HOSS_MUX_RUN_ID=<unique 8-32 chars [a-z0-9-]>] \
        [GITHUB_SHA=<sha>] python3 -m unittest -v test_jumpbox_mux_runtime.MuxRuntime       # needs docker + ssh-keygen

Question answered (and ONLY this): does the STOCK, unmodified private front image account OpenSSH *channels* multiplexed over ONE
authenticated connection separately from *connections*? Four simultaneous benign op1 session channels go through ONE fixture-owned OpenSSH
master (a single authentication), one channel is closed and replaced over that SAME master while the other three stay up.
It proves nothing about worker release, any UID bound, pre-fork admission or production behaviour and earns NO production credit.

Reuses the owned LimitsRuntime preflight/unique-run-id cleanup arming and the FrontRuntime fixture; the front image context is the stock
production one (the limits instrumentation is NOT applied) and every inherited case is disabled in this class. Everything is an ephemeral
`--internal` fixture owned by this run: no host exposure, no host port, no process probes. The control socket lives in a private, unique
directory inside the fixture's client container and is removed (master asked to exit, then verified gone) in a finally-style cleanup.
Evidence: counts, booleans, session ids and fixed reason codes only; never keys or raw ssh output.
"""
import json
import os
import re
import select
import shutil
import subprocess
import tempfile
import time
import unittest

import test_jumpbox_front_runtime as F
import test_jumpbox_limits_runtime as L

ON = os.environ.get("HOSS_MUX_RUNTIME") == "1"
RUN_ID_ENV = "HOSS_MUX_RUN_ID"
SCOPE = "stock front image; channel-vs-connection accounting only; no worker release, no UID bound, no production credit; not installed"
MAX_DEBUG = 65536
CTL_RE = re.compile(r"^/tmp/hossmux-[a-z0-9][a-z0-9-]{7,31}/c$")
MASTER_RE = re.compile(r"Master running \(pid=([0-9]{1,10})\)")
SID_RE = re.compile(r"master session id: ([0-9]{1,6})")
DIRECT_MARKERS = ("Connecting to ", "Authenticated to ", "Server host key", "kex: algorithm")
CHANNELS = ("a", "b", "c", "d")
REPLACEMENT = "e"
OPEN_TIMEOUT = 40
REPLACE_ATTEMPT_TIMEOUT = 15
TEARDOWN_POLLS = 10
MISSING_SOCKET = b"No such file or directory"
EXPECT_CHANNEL_COUNT = 5


class MuxError(Exception):
    """Message is always a fixed reason code: never raw ssh output."""


# ------------------------------------------------------------------------------------------------- pure logic (unit tested)
def ctl_path(run_id):
    p = "/tmp/hossmux-%s/c" % run_id
    if not CTL_RE.fullmatch(p) or len(p) > 80:
        raise MuxError("bad_control_path")
    return p


def parse_master_pid(text):
    m = MASTER_RE.findall(text)
    if len(m) != 1:
        raise MuxError("master_check_unparsable")
    return int(m[0])


def parse_channel_debug(blob):
    """Positive same-master evidence for one channel: exactly one 'master session id: N' and NO sign of a direct connection."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_DEBUG:
        raise MuxError("debug_output_invalid")
    t = bytes(blob).decode("utf-8", "replace")
    if any(k in t for k in DIRECT_MARKERS):
        raise MuxError("direct_connection_fallback")
    ids = SID_RE.findall(t)
    if len(ids) != 1:
        raise MuxError("no_unique_master_session_id")
    return int(ids[0])


def peak_concurrency(intervals):
    ev = []
    for s, e in intervals:
        if e < s:
            raise MuxError("bad_interval")
        ev += [(s, 1), (e, -1)]
    cur = peak = 0
    for _, d in sorted(ev):               # ends sort before starts at equal timestamps
        cur += d
        peak = max(peak, cur)
    return peak


def expected_out(tag):
    return ("UP-%s\nop1\nDONE-%s\n" % (tag, tag)).encode()


def judge(master_pids, channels, three_alive):
    """channels: five dicts (tag, sid, ready_at, close_at, done_at, out, rc) in order a,b,c,d (initial) then e (replacement).
    Returns a sanitized summary or raises MuxError(fixed code). Anything missing, changed, duplicated or ambiguous fails closed."""
    if len(master_pids) < 4 or len(set(master_pids)) != 1:
        raise MuxError("master_missing_or_changed")
    if len(channels) != EXPECT_CHANNEL_COUNT or [c.get("tag") for c in channels] != list(CHANNELS) + [REPLACEMENT]:
        raise MuxError("unexpected_channel_set")
    sids = [c.get("sid") for c in channels]
    if any(type(s) is not int for s in sids) or len(set(sids)) != len(sids):
        raise MuxError("session_ids_missing_or_not_distinct")
    for c in channels:
        if c.get("rc") != 0 or c.get("out") != expected_out(c["tag"]):
            raise MuxError("channel_identity_or_completion_inexact")
        for k in ("ready_at", "close_at", "done_at"):
            if not isinstance(c.get(k), (int, float)):
                raise MuxError("channel_timing_missing")
    a, b, c3, d, e = channels
    if max(x["ready_at"] for x in channels[:4]) >= a["close_at"]:
        raise MuxError("initial_overlap_incomplete")
    if not (e["ready_at"] > a["done_at"]):
        raise MuxError("replacement_not_after_close")
    if not all(e["ready_at"] < x["close_at"] for x in (b, c3, d)):
        raise MuxError("replacement_did_not_overlap_survivors")
    if three_alive is not True:
        raise MuxError("survivors_not_alive_after_replacement")
    peak = peak_concurrency([(x["ready_at"], x["done_at"]) for x in channels])
    if peak != 4:
        raise MuxError("peak_concurrency_not_four")
    return {"ok": True, "master_checks": len(master_pids), "master_stable": True, "channels": len(channels), "initial": 4,
            "replacements": 1, "peak_concurrent": peak, "distinct_session_ids": len(set(sids)), "session_ids": sids,
            "survivors_alive_after_replacement": True, "identity": "op1", "exact_completion": True}


def verify_teardown(check_rc, check_err, dir_rc, gone_out):
    """Master gone = `-O check` fails with ssh's own 255 AND names the specific missing control socket (a generic 255, or a refused
    connection to a still-present socket, is NOT proof), and the owned directory removal/check succeeded and printed GONE."""
    if check_rc != 255 or not isinstance(check_err, (bytes, bytearray)) or MISSING_SOCKET not in check_err:
        raise MuxError("teardown_master_not_verified_gone")
    if dir_rc != 0 or gone_out != b"GONE\n":
        raise MuxError("teardown_path_not_verified_gone")
    return {"master_gone": True, "path_gone": True}


def teardown_sequence(run, sleep=time.sleep, polls=TEARDOWN_POLLS):
    """run(kind) -> (rc, out, err) for kind in exit|check|rmdir. Asks the master to exit (result ignored: it may already be gone), then
    polls `check` (bounded) until the control socket is specifically missing, then removes and verifies the owned directory."""
    run("exit")
    rc = err = None
    for i in range(polls):
        rc, _, err = run("check")
        if rc == 255 and MISSING_SOCKET in err:
            break
        if i + 1 < polls:
            sleep(0.5)
    drc, dout, _ = run("rmdir")
    return verify_teardown(rc, err, drc, dout)


def reap(p):
    """Bounded, idempotent: kill, wait, close every pipe handle. Never raises."""
    try:
        if p.poll() is None:
            p.kill()
        p.wait(5)
    except (OSError, subprocess.SubprocessError):
        pass
    for h in (p.stdin, p.stdout):
        try:
            if h is not None:
                h.close()
        except OSError:
            pass


def open_channel(argv, errp, tag, timeout, registry):
    """Start one channel process, wait for its two ready lines and take same-master evidence. ANY failure after the spawn (timeout,
    wrong identity, unparsable/direct-fallback debug output, anything else) reaps the process and closes its handles before re-raising
    the ORIGINAL error."""
    with open(errp, "wb") as ef:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=ef)
    registry.append(p)
    try:
        ch = {"tag": tag, "proc": p, "errp": errp, "lines": Lines(p.stdout.fileno()), "head": b""}
        l1, l2 = ch["lines"].line(timeout), ch["lines"].line(timeout)
        ch["head"] = l1 + l2
        if ch["head"] != ("UP-%s\nop1\n" % tag).encode():
            raise MuxError("channel_not_ready_as_op1")
        ch["ready_at"] = time.monotonic()
        ch["sid"] = parse_channel_debug(read_capped(errp))     # positive same-master evidence, taken while the channel is live
        return ch
    except BaseException:
        reap(p)
        raise


def finish_channel(ch):
    p = ch["proc"]
    ch["close_at"] = time.monotonic()
    try:
        p.stdin.close()
        ch["rc"] = p.wait(30)
    except subprocess.TimeoutExpired:
        reap(p)
        raise MuxError("channel_close_timeout")
    ch["done_at"] = time.monotonic()
    ch["out"] = ch["head"] + ch["lines"].rest()
    p.stdout.close()


def require_exact(ch):
    if ch.get("rc") != 0 or ch.get("out") != expected_out(ch["tag"]):
        raise MuxError("closed_channel_not_exact")


def orchestrate(io, state):
    """The actual diagnostic sequence over an io object (real fixture or deterministic fake). The replacement 'e' is attempted exactly
    ONCE and only after 'a' completed exactly; no retry: a failed attempt propagates its original MuxError untouched."""
    chans, pids = [], []
    state["chans"], state["attempts"] = chans, 0
    io.start_master()
    pids.append(io.check_master())
    for t in CHANNELS:                                   # four simultaneous channels, ONE authentication
        chans.append(io.open_channel(t, OPEN_TIMEOUT))
    pids.append(io.check_master())
    a = chans[0]
    io.finish_channel(a)
    require_exact(a)                                     # exact completion of 'a' BEFORE the replacement is attempted
    state["attempts"] = 1
    chans.append(io.open_channel(REPLACEMENT, REPLACE_ATTEMPT_TIMEOUT))
    alive = all(io.is_alive(c) for c in chans[1:4])
    pids.append(io.check_master())
    for c in chans[1:]:
        io.finish_channel(c)
    pids.append(io.check_master())
    summary = judge(pids, chans, alive)
    summary["replacement_attempts"] = 1
    return summary


def master_argv(client, ctl, front, user, key):
    return ["docker", "exec", client, "ssh", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/keys/known_hosts", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR", "-p", "2200", "-M", "-N", "-f", "-S", ctl, "-T", "--", "%s@%s" % (user, front)]


def control_argv(client, ctl, front, user, op):
    return ["docker", "exec", client, "ssh", "-S", ctl, "-O", op, "--", "%s@%s" % (user, front)]


def channel_argv(client, ctl, front, user, cmd):
    """A mux CLIENT: no identity, no pins, ControlMaster=no. If the master were unusable a direct attempt could not authenticate."""
    return ["docker", "exec", "-i", client, "ssh", "-S", ctl, "-o", "ControlMaster=no", "-v", "-T", "-p", "2200", "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8", "--", "%s@%s" % (user, front), cmd]


def channel_cmd(tag):
    return "echo UP-%s; id -un; read x; echo DONE-%s" % (tag, tag)


class Lines:
    """Buffered line reader on a pipe: never discards bytes read beyond the first newline."""

    def __init__(self, fd):
        self.fd, self.buf = fd, b""

    def line(self, timeout):
        end = time.monotonic() + timeout
        while b"\n" not in self.buf and time.monotonic() < end:
            if select.select([self.fd], [], [], 0.2)[0]:
                c = os.read(self.fd, 4096)
                if not c:
                    break
                self.buf += c
        if b"\n" not in self.buf:
            raise MuxError("line_timeout")
        l, _, self.buf = self.buf.partition(b"\n")
        return l + b"\n"

    def rest(self):
        out, self.buf = self.buf, b""
        while True:
            try:
                c = os.read(self.fd, 4096)
            except OSError:
                break
            if not c:
                break
            out += c
        return out


def read_capped(path):
    with open(path, "rb") as fh:
        return fh.read(MAX_DEBUG + 1)


# ------------------------------------------------------------------------------------------------- real fixture (opt-in)
@unittest.skipUnless(ON, "set HOSS_MUX_RUNTIME=1 (needs docker, ssh-keygen)")
class MuxRuntime(L.LimitsRuntime):
    __unittest_skip__ = False            # parents' opt-in flags must not leak into this separately opted-in class
    RUN_PREFIX = "mux-"
    EVIDENCE_ENV = "HOSS_MUX_EVIDENCE"
    STRICT_EVIDENCE = True
    SCOPE = SCOPE
    CLEANUP_ARMED = False                # armed only by the inherited preflight succeeding

    @classmethod
    def _new_run_id(cls):
        v = os.environ.get(RUN_ID_ENV)
        cls.run_id_source = "env" if v else "generated"
        return v if v else "mux-%d-%d" % (os.getpid(), int(time.time()))

    @classmethod
    def _preflight(cls):
        super()._preflight()
        cls.ev["diagnostic"]["mux_runtime_sha256"] = F.sha(os.path.abspath(__file__))

    @classmethod
    def _patch_context(cls, ctx):
        cls.ev["context"] = {"stock": True, "instrumented": False}      # the production build context, byte for byte

    def _await_ready(self):
        F.FrontRuntime._await_ready(self)                              # the default positive readiness, unchanged

    # -- helpers
    def _dest(self):
        return "p1", type(self).front

    def _sh(self, argv, timeout=30):
        return F.sh(*argv, timeout=timeout)

    def _check_master(self):
        cls, ctl = type(self), self.ctl
        user, front = self._dest()
        try:
            r = self._sh(control_argv(cls.cl, ctl, front, user, "check"))
        except subprocess.TimeoutExpired:
            raise MuxError("master_check_timeout")
        if r.returncode != 0:
            raise MuxError("master_missing_or_changed")
        return parse_master_pid((r.stdout + r.stderr).decode("utf-8", "replace"))

    def _start_master(self):
        cls, ctl = type(self), self.ctl
        user, front = self._dest()
        d = os.path.dirname(ctl)
        r = self._sh(["docker", "exec", cls.cl, "sh", "-c", "umask 077 && mkdir -- '%s'" % d])
        if r.returncode != 0:
            raise MuxError("control_dir_not_created")           # exists/ambiguous: fail closed, never reuse
        self.ctl_made = True
        try:
            r = self._sh(master_argv(cls.cl, ctl, front, user, "/keys/c20001"), timeout=OPEN_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise MuxError("master_start_timeout")
        if r.returncode != 0:
            raise MuxError("master_start_failed")

    # io interface used by orchestrate()
    def open_channel(self, tag, timeout=OPEN_TIMEOUT):
        cls = type(self)
        user, front = self._dest()
        errp = os.path.join(cls.tmp, "mux-%s.err" % tag)
        return open_channel(channel_argv(cls.cl, self.ctl, front, user, channel_cmd(tag)), errp, tag, timeout, self.mux_procs)

    def finish_channel(self, ch):
        finish_channel(ch)

    def is_alive(self, ch):
        return ch["proc"].poll() is None

    def start_master(self):
        self._start_master()

    def check_master(self):
        return self._check_master()

    def _teardown(self):
        cls = type(self)
        if not getattr(self, "ctl_made", False):
            return
        user, front = self._dest()
        for p in list(self.mux_procs):
            reap(p)
        d = os.path.dirname(self.ctl)

        def run(kind):
            if kind == "rmdir":
                argv = ["docker", "exec", cls.cl, "sh", "-c", "rm -rf -- '%s'; test ! -e '%s' && echo GONE" % (d, d)]
            else:
                argv = control_argv(cls.cl, self.ctl, front, user, kind)
            r = self._sh(argv)
            return r.returncode, r.stdout, r.stderr
        try:
            res = teardown_sequence(run)
        except (MuxError, subprocess.SubprocessError, OSError) as e:
            cls.ev["mux_teardown"] = {"ok": False, "reason": str(e) if isinstance(e, MuxError) else "teardown_command_failed"}
            self.fail("ambiguous master/control-path cleanup")
        cls.ev["mux_teardown"] = dict(res, ok=True)

    def test_mux_four_channels_one_master_then_replace(self):
        cls = type(self)
        self.ctl = ctl_path(cls.run_id)
        self.ctl_made = False
        self.mux_procs = []
        self.addCleanup(self._teardown)
        state = {}
        try:
            cls.ev["mux"] = orchestrate(self, state)
        except MuxError as e:                                    # the ORIGINAL failure is what is recorded and reported
            cls.ev["mux"] = {"ok": False, "reason": str(e), "channels_opened": len(state.get("chans", [])),
                             "replacement_attempts": state.get("attempts", 0)}
            self.fail("mux diagnostic failed: %s" % e)


# Inherited cases are not part of this diagnostic: disable them in THIS class only (parents untouched).
for _n in dir(L.LimitsRuntime):
    if _n.startswith("test_") and _n not in MuxRuntime.__dict__:
        setattr(MuxRuntime, _n, None)


# ------------------------------------------------------------------------------------------------- always-on unit coverage
class MuxLogic(unittest.TestCase):
    GOOD_DBG = b"debug1: auto-mux: Trying existing master at '/x'\ndebug1: mux_client_request_session: master session id: 2\n"

    def chan(self, tag, sid, ready, close, done, **kw):
        d = {"tag": tag, "sid": sid, "ready_at": ready, "close_at": close, "done_at": done, "out": expected_out(tag), "rc": 0}
        d.update(kw)
        return d

    def good(self):
        # a,b,c,d ready 1..4; a closes at 5 (done 5.5); e ready 6; b,c,d close 10..12 (done +0.5), e closes 13
        return [self.chan("a", 2, 1, 5, 5.5), self.chan("b", 3, 2, 10, 10.5), self.chan("c", 4, 3, 11, 11.5),
                self.chan("d", 5, 4, 12, 12.5), self.chan("e", 6, 6, 13, 13.5)]

    def j(self, ch=None, pids=(7, 7, 7, 7), alive=True):
        return judge(list(pids), self.good() if ch is None else ch, alive)

    def refuses(self, code, **kw):
        with self.assertRaises(MuxError) as cm:
            self.j(**kw)
        self.assertEqual(str(cm.exception), code)

    def test_good_run_is_accepted_and_summary_is_sanitized(self):
        s = self.j()
        self.assertEqual((s["peak_concurrent"], s["channels"], s["distinct_session_ids"], s["master_stable"]), (4, 5, 5, True))
        blob = json.dumps(s)
        for bad in ("PRIVATE", "ssh-ed25519", "UP-", "debug1"):
            self.assertNotIn(bad, blob)

    def test_master_missing_changed_or_unchecked(self):
        self.refuses("master_missing_or_changed", pids=(7, 7, 8, 7))
        self.refuses("master_missing_or_changed", pids=(7, 7, 7))          # too few checks: master never verified at every step
        self.refuses("master_missing_or_changed", pids=())

    def test_incomplete_overlap_is_refused(self):
        ch = self.good()
        ch[3]["ready_at"] = 5.2                                           # d only became ready after a had already closed
        self.refuses("initial_overlap_incomplete", ch=ch)

    def test_replacement_must_follow_the_close_and_overlap_the_three_survivors(self):
        ch = self.good()
        ch[4]["ready_at"] = 5.2                                           # before a's channel actually finished
        self.refuses("replacement_not_after_close", ch=ch)
        ch = self.good()
        ch[4]["ready_at"] = 10.2                                          # b already closed: not overlapping all three survivors
        self.refuses("replacement_did_not_overlap_survivors", ch=ch)
        self.refuses("survivors_not_alive_after_replacement", alive=False)
        self.refuses("survivors_not_alive_after_replacement", alive=None)

    def test_session_ids_must_be_distinct_integers(self):
        ch = self.good()
        ch[4]["sid"] = 2
        self.refuses("session_ids_missing_or_not_distinct", ch=ch)
        ch = self.good()
        ch[1]["sid"] = None
        self.refuses("session_ids_missing_or_not_distinct", ch=ch)

    def test_exact_identity_and_completion(self):
        for k, v in (("out", b"UP-a\nop2\nDONE-a\n"), ("out", b"UP-a\nop1\n"), ("out", expected_out("a") + b"x"), ("rc", 1), ("rc", None)):
            ch = self.good()
            ch[0][k] = v
            self.refuses("channel_identity_or_completion_inexact", ch=ch)

    def test_wrong_channel_set_and_missing_timing(self):
        self.refuses("unexpected_channel_set", ch=self.good()[:4])
        ch = self.good()
        ch.append(self.chan("f", 9, 7, 8, 9))                                # a fifth simultaneous/extra channel is never accepted
        self.refuses("unexpected_channel_set", ch=ch)
        ch = self.good()
        ch[2]["done_at"] = None
        self.refuses("channel_timing_missing", ch=ch)

    def test_peak_concurrency_must_be_exactly_four(self):
        self.assertEqual(peak_concurrency([(1, 5), (2, 6), (3, 7), (4, 8), (5, 9)]), 4)    # end-before-start at equal time
        self.assertEqual(peak_concurrency([(1, 5), (2, 6), (3, 7), (4, 8), (4.5, 9)]), 5)
        ch = self.good()
        ch[0]["done_at"] = 6.5                                            # a still running when e starts: five at once
        self.refuses("replacement_not_after_close", ch=ch)                # (also caught earlier by the ordering rule)
        with self.assertRaises(MuxError):
            peak_concurrency([(2, 1)])

    def test_channel_debug_requires_positive_same_master_and_refuses_direct_fallback(self):
        self.assertEqual(parse_channel_debug(self.GOOD_DBG), 2)
        for blob, code in ((b"", "no_unique_master_session_id"), (b"debug1: nothing\n", "no_unique_master_session_id"),
                           (self.GOOD_DBG + self.GOOD_DBG, "no_unique_master_session_id"),
                           (b"debug1: Connecting to front [1.2.3.4] port 2200.\n" + self.GOOD_DBG, "direct_connection_fallback"),
                           (b"debug1: Authenticated to front ([1.2.3.4]:2200) using publickey.\n", "direct_connection_fallback"),
                           (b"x" * (MAX_DEBUG + 1), "debug_output_invalid"), ("str", "debug_output_invalid")):
            with self.assertRaises(MuxError) as cm:
                parse_channel_debug(blob)
            self.assertEqual(str(cm.exception), code, blob[:30])

    def test_master_pid_parsing_is_strict(self):
        self.assertEqual(parse_master_pid("Master running (pid=4242)\r\n"), 4242)
        for t in ("", "Master running (pid=x)", "Master running (pid=1)Master running (pid=2)", "Control socket connect: No such file"):
            with self.assertRaises(MuxError):
                parse_master_pid(t)

    MISSING = b"Control socket connect(/tmp/hossmux-x/c): No such file or directory\r\n"

    def test_ambiguous_cleanup_fails_closed(self):
        self.assertEqual(verify_teardown(255, self.MISSING, 0, b"GONE\n"), {"master_gone": True, "path_gone": True})
        for args in ((0, self.MISSING, 0, b"GONE\n"), (None, self.MISSING, 0, b"GONE\n"), (125, self.MISSING, 0, b"GONE\n"),
                     (255, b"", 0, b"GONE\n"),                                              # generic 255 is not proof
                     (255, b"Control socket connect(/x): Connection refused\n", 0, b"GONE\n"),
                     (255, None, 0, b"GONE\n"), (255, self.MISSING, 1, b"GONE\n"), (255, self.MISSING, None, b"GONE\n"),
                     (255, self.MISSING, 0, b""), (255, self.MISSING, 0, b"GONE"), (255, self.MISSING, 0, b"GONE\nGONE\n")):
            with self.assertRaises(MuxError):
                verify_teardown(*args)

    def test_teardown_sequence_orders_waits_and_is_bounded(self):
        calls, sleeps = [], []
        checks = iter([(0, b"Master running (pid=1)\n", b""), (255, b"", b"Control socket connect(/x): Connection refused\n"),
                       (255, b"", self.MISSING)])

        def run(kind):
            calls.append(kind)
            if kind == "check":
                return next(checks)
            return (0, b"GONE\n", b"") if kind == "rmdir" else (0, b"", b"")
        self.assertEqual(teardown_sequence(run, sleep=sleeps.append), {"master_gone": True, "path_gone": True})
        self.assertEqual(calls, ["exit", "check", "check", "check", "rmdir"])
        self.assertEqual(len(sleeps), 2)
        calls.clear()

        def stuck(kind):
            calls.append(kind)
            return (0, b"Master running (pid=1)\n", b"") if kind == "check" else (0, b"GONE\n", b"")
        with self.assertRaises(MuxError) as cm:
            teardown_sequence(stuck, sleep=lambda s: None, polls=3)
        self.assertEqual(str(cm.exception), "teardown_master_not_verified_gone")
        self.assertEqual(calls.count("check"), 3)

        def baddir(kind):
            return (255, b"", self.MISSING) if kind == "check" else ((1, b"", b"") if kind == "rmdir" else (0, b"", b""))
        with self.assertRaises(MuxError) as cm:
            teardown_sequence(baddir, sleep=lambda s: None)
        self.assertEqual(str(cm.exception), "teardown_path_not_verified_gone")

    # ---- real child processes (sh) through the real open/finish/reap helpers: deterministic, no docker
    def _errp(self):
        d = tempfile.mkdtemp(prefix="muxunit-")
        self.addCleanup(shutil.rmtree, d, True)
        return os.path.join(d, "e")

    def _chan_script(self, tag, stderr_text, ident="op1"):
        return ["sh", "-c", "printf '%%s' '%s' >&2; echo UP-%s; echo %s; read x; echo DONE-%s" % (stderr_text, tag, ident, tag)]

    def _assert_reaped(self, reg):
        self.assertEqual(len(reg), 1)
        p = reg[0]
        self.assertIsNotNone(p.poll())
        self.assertTrue(p.stdin.closed and p.stdout.closed)

    def test_open_channel_success_then_finish_closes_handles(self):
        reg = []
        ch = open_channel(self._chan_script("a", "master session id: 2\n"), self._errp(), "a", 5, reg)
        self.assertEqual((ch["sid"], ch["head"]), (2, b"UP-a\nop1\n"))
        finish_channel(ch)
        require_exact(ch)
        self.assertTrue(reg[0].stdout.closed and reg[0].stdin.closed)
        ch["out"] = b"UP-a\nop2\nDONE-a\n"
        with self.assertRaises(MuxError) as cm:
            require_exact(ch)
        self.assertEqual(str(cm.exception), "closed_channel_not_exact")

    def test_failed_opens_reap_and_preserve_the_original_error(self):
        cases = (("unparsable_debug", self._chan_script("a", "nothing here\n"), "no_unique_master_session_id"),
                 ("direct_fallback", self._chan_script("a", "Authenticated to x\nmaster session id: 2\n"), "direct_connection_fallback"),
                 ("wrong_identity", self._chan_script("a", "master session id: 2\n", ident="op2"), "channel_not_ready_as_op1"),
                 ("timeout", ["sh", "-c", "sleep 30"], "line_timeout"))
        for name, argv, code in cases:
            with self.subTest(name):
                reg = []
                with self.assertRaises(MuxError) as cm:
                    open_channel(argv, self._errp(), "a", 1 if name == "timeout" else 5, reg)
                self.assertEqual(str(cm.exception), code)
                self._assert_reaped(reg)

    def test_reap_is_idempotent_and_kills_running_child(self):
        p = subprocess.Popen(["sh", "-c", "sleep 30"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        reap(p)
        reap(p)
        self.assertIsNotNone(p.poll())
        self.assertTrue(p.stdin.closed and p.stdout.closed)

    # ---- actual orchestration over a deterministic fake io
    class FakeIO:
        def __init__(self, fail_open=None, bad_a=False):
            self.log, self.t, self.fail_open, self.bad_a, self.sid = [], 0.0, fail_open, bad_a, 1

        def tick(self):
            self.t += 1.0
            return self.t

        def start_master(self):
            self.log.append("master")

        def check_master(self):
            self.log.append("check")
            return 7

        def open_channel(self, tag, timeout):
            self.log.append("open-" + tag)
            if tag == self.fail_open:
                raise MuxError("line_timeout")
            self.sid += 1
            return {"tag": tag, "sid": self.sid, "ready_at": self.tick(), "rc": None, "out": None}

        def finish_channel(self, ch):
            self.log.append("finish-" + ch["tag"])
            ch["close_at"] = self.tick()
            ch["done_at"] = self.tick()
            ch["rc"] = 1 if (self.bad_a and ch["tag"] == "a") else 0
            ch["out"] = expected_out(ch["tag"])

        def is_alive(self, ch):
            return True

    def test_orchestrate_happy_path_order_and_single_attempt(self):
        io, st = self.FakeIO(), {}
        s = orchestrate(io, st)
        self.assertEqual(s["replacement_attempts"], 1)
        self.assertEqual(io.log.index("finish-a") + 1, io.log.index("open-e"))
        self.assertEqual(io.log.count("open-e"), 1)
        self.assertEqual(io.log[0], "master")
        self.assertEqual(s["distinct_session_ids"], 5)

    def test_replacement_is_not_attempted_until_a_completed_exactly(self):
        io, st = self.FakeIO(bad_a=True), {}
        with self.assertRaises(MuxError) as cm:
            orchestrate(io, st)
        self.assertEqual(str(cm.exception), "closed_channel_not_exact")
        self.assertNotIn("open-e", io.log)
        self.assertEqual(st["attempts"], 0)

    def test_failed_replacement_is_not_retried_and_keeps_original_failure(self):
        io, st = self.FakeIO(fail_open="e"), {}
        with self.assertRaises(MuxError) as cm:
            orchestrate(io, st)
        self.assertEqual(str(cm.exception), "line_timeout")
        self.assertEqual(io.log.count("open-e"), 1)
        self.assertEqual((st["attempts"], len(st["chans"])), (1, 4))

    def test_failed_initial_open_stops_before_any_close(self):
        io, st = self.FakeIO(fail_open="c"), {}
        with self.assertRaises(MuxError):
            orchestrate(io, st)
        self.assertEqual([x for x in io.log if x.startswith(("finish", "open-d", "open-e"))], [])
        self.assertEqual(len(st["chans"]), 2)

    def test_control_path_is_private_unique_and_bounded(self):
        self.assertEqual(ctl_path("mux-123-456789"), "/tmp/hossmux-mux-123-456789/c")
        self.assertNotEqual(ctl_path("mux-1-100000"), ctl_path("mux-2-100000"))
        for bad in ("short", "UPPERCASE-RUN", "x" * 40, "mux-1/../../etc", "mux 123456"):
            with self.assertRaises(MuxError):
                ctl_path(bad)

    def test_argv_shapes(self):
        ctl = ctl_path("mux-123-456789")
        m = master_argv("cl", ctl, "front", "p1", "/keys/c20001")
        for tok in ("-M", "-N", "-f", "StrictHostKeyChecking=yes", "UserKnownHostsFile=/keys/known_hosts", "IdentitiesOnly=yes"):
            self.assertIn(tok, m)
        self.assertEqual(m[m.index("-S") + 1], ctl)
        self.assertEqual(m[-2:], ["--", "p1@front"])
        c = channel_argv("cl", ctl, "front", "p1", channel_cmd("a"))
        self.assertIn("ControlMaster=no", c)
        sshpart = c[c.index("ssh"):]
        self.assertNotIn("-i", sshpart)                                    # a mux client carries no identity: direct fallback cannot succeed
        self.assertNotIn("IdentitiesOnly=yes", sshpart)
        self.assertNotIn("-M", c)
        self.assertEqual(c[c.index("-S") + 1], ctl)
        self.assertEqual(c[-3:-1], ["--", "p1@front"])
        self.assertEqual(c[-1], "echo UP-a; id -un; read x; echo DONE-a")
        self.assertEqual(control_argv("cl", ctl, "front", "p1", "check")[-4:], ["-O", "check", "--", "p1@front"])

    def test_line_reader_keeps_bytes_after_the_first_newline(self):
        r, w = os.pipe()
        try:
            os.write(w, b"UP-a\nop1\nDONE")
            ln = Lines(r)
            self.assertEqual((ln.line(2), ln.line(2)), (b"UP-a\n", b"op1\n"))
            os.write(w, b"-a\n")
            os.close(w)
            w = None
            self.assertEqual(ln.rest(), b"DONE-a\n")
            with self.assertRaises(MuxError):
                Lines(os.pipe()[0]).line(0.3)
        finally:
            os.close(r)
            if w is not None:
                os.close(w)

    def test_fixture_is_separately_opted_in_stock_and_has_no_inherited_cases(self):
        own = [n for n in dir(MuxRuntime) if n.startswith("test_") and callable(getattr(MuxRuntime, n))]
        self.assertEqual(own, ["test_mux_four_channels_one_master_then_replace"])
        self.assertEqual(MuxRuntime.RUN_PREFIX, "mux-")
        self.assertIs(MuxRuntime.CLEANUP_ARMED, False)
        with open(os.path.abspath(__file__)) as fh:
            src = fh.read()
        self.assertNotIn("patch_context_dir(", src.split("class MuxRuntime")[1].split("# Inherited cases")[0])
        self.assertNotIn("/proc", src.split("class MuxRuntime")[1].split("# Inherited cases")[0])     # no process probes


if __name__ == "__main__":
    unittest.main()
