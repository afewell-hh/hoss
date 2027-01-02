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
SCOPE = ("stock front image bytes, guarded internal PID1 pilot entry via explicit entrypoint override (ONE-slot pilot: outer=1 inner=1, "
         "NOT a production sizing decision); channel-vs-connection accounting only; no 8x4 capacity, no UID bound, no operator acceptance, "
         "no production credit; not installed")
# The guarded pilot is reached ONLY by this explicit override of the stock image's entrypoint (no environment/CLI/config switch, no
# rewritten source). The code string is a literal; nothing from the environment selects it.
GUARDED_ENTRYPOINT = "/usr/bin/python3"
GUARDED_CODE = "import sys; sys.path.insert(0, '/opt/hoss'); import hoss_front_entry; sys.exit(hoss_front_entry._guarded_inet_pilot())"
GUARDED_ARGS = ("-E", "-s", "-c", GUARDED_CODE)
GUARDED_MARKER = b"hoss-broker: guarded inet pilot active (single listener 2200; outer=1 inner=1; no authentication sshd)"
GUARDED_FAILED = b"hoss-broker: guarded inet pilot failed"
GUARDED_RENEW_RE = re.compile(rb"guarded inet pilot inner lifetime renewed after verified drain \(([0-9]{1,3})\)")
GUARDED_SEP = "@@"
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
    # Integer ids, distinct within EACH live group (a,b,c,d) and (b,c,d,e). The only permitted reuse is e == a: a's session id is retired
    # (verified exact completion and e after a's done_at are enforced below), so the master may legitimately recycle it for e.
    if any(type(s) is not int for s in sids) or len(set(sids[:4])) != 4 or len(set(sids[1:])) != 4:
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
            "retired_session_id_reused": e["sid"] == a["sid"],
            "survivors_alive_after_replacement": True, "identity": "op1", "exact_completion": True}


def _lines(blob):
    if not isinstance(blob, (bytes, bytearray)):
        return []
    return bytes(blob).replace(b"\r\n", b"\n").split(b"\n")


def exit_acknowledged(exit_rc, exit_text):
    """The master acknowledged the exit request: ssh -O exit returned 0 AND printed its own exact 'Exit request sent.' line."""
    return exit_rc == 0 and b"Exit request sent." in _lines(exit_text)


def socket_missing(ctl, check_err):
    """ssh's own diagnostic for THIS run's control socket (exact path), CRLF tolerated. Another path/file or errno does not count."""
    return (b"Control socket connect(%s): No such file or directory" % ctl.encode()) in _lines(check_err)


def verify_teardown(ctl, exit_rc, exit_text, check_rc, check_err, dir_rc, gone_out):
    """Clean = the master acknowledged exit (rc 0 + 'Exit request sent.'), `-O check` fails with ssh's 255 AND names THIS run's control
    socket as missing (generic 255, refused connection, or another path is NOT proof), and the owned directory removal/check succeeded
    (rc 0) and printed exactly GONE. Fixed reason codes only."""
    if not exit_acknowledged(exit_rc, exit_text):
        raise MuxError("teardown_exit_not_acknowledged")
    if check_rc != 255 or not socket_missing(ctl, check_err):
        raise MuxError("teardown_master_not_verified_gone")
    if dir_rc != 0 or gone_out != b"GONE\n":
        raise MuxError("teardown_path_not_verified_gone")
    return {"exit_acknowledged": True, "master_gone": True, "path_gone": True}


def teardown_sequence(run, ctl, sleep=time.sleep, polls=TEARDOWN_POLLS, out=None):
    """run(kind) -> (rc, out, err) for kind in exit|check|rmdir. Best effort is ALWAYS completed (exit request, bounded poll, directory
    removal) even if the acknowledgement was bad, then everything is verified. `out` (dict) receives the boolean exit_acknowledged."""
    erc, eout, eerr = run("exit")
    if out is not None:
        out["exit_acknowledged"] = exit_acknowledged(erc, (eout or b"") + (eerr or b""))
    rc = err = None
    for i in range(polls):
        rc, _, err = run("check")
        if rc == 255 and socket_missing(ctl, err):
            break
        if i + 1 < polls:
            sleep(0.5)
    drc, dout, _ = run("rmdir")
    return verify_teardown(ctl, erc, (eout or b"") + (eerr or b""), rc, err, drc, dout)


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


def remove_control_dir_argv(directory):
    # A successful master shutdown leaves an empty, run-owned directory.
    return ["sh", "-c", 'rmdir "$1" && test ! -e "$1" && echo GONE', "mux-cleanup", directory]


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
FRONT_SSHD_CONFIG_PATH = "/etc/hoss/sshd_config.front"
EXPECTED_UNUSED_TIMEOUT = 60


def parse_unused_timeout(text):
    """Effective `sshd -T` output -> the single UnusedConnectionTimeout value. Missing, repeated, non-integer or != 60 fails closed."""
    # sshd -T prints the keyword in its own spelling (e.g. UnusedConnectionTimeout on 10.6): match the COMPLETE ASCII name case-insensitively,
    # before the uniqueness check, so mixed-case duplicates are counted too. Lookalikes (prefix/suffix/non-ASCII) never match.
    vals = [t for t in (l.split() for l in text.splitlines()) if t and t[0].isascii() and t[0].lower() == "unusedconnectiontimeout"]
    if len(vals) != 1 or len(vals[0]) != 2:
        raise MuxError("unused_timeout_missing_or_ambiguous")
    raw = vals[0][1]
    if not (raw.isascii() and raw.isdigit()):
        raise MuxError("unused_timeout_not_finite")
    v = int(raw)
    if v != EXPECTED_UNUSED_TIMEOUT:
        raise MuxError("unused_timeout_unexpected")
    return v


# ---- measured idle expiry (D8). OpenSSH 10.6p2 serverloop.c: after UnusedConnectionTimeout seconds with no open channel the server
# logs `logit("terminating inactive connection from %s", ...)` and exits. Evidence = survival through 55 s, expiry by 80 s measured on a
# monotonic clock, master gone WITHOUT any client-requested shutdown, control path absent, and exactly ONE new matching server log line.
IDLE_MARKER = b"terminating inactive connection from "
IDLE_SURVIVE_MIN = 55
IDLE_EXPIRE_MAX = 80
IDLE_POLL = 2.0
IDLE_LOG_POLLS = 5
MAX_LOG = 8 * 1024 * 1024
IDLE_CTL_RE = re.compile(r"^/tmp/hossmuxi-[a-z0-9][a-z0-9-]{7,31}/c$")


def idle_ctl_path(run_id):
    p = "/tmp/hossmuxi-%s/c" % run_id
    if not IDLE_CTL_RE.fullmatch(p) or len(p) > 80:
        raise MuxError("bad_idle_control_path")
    return p


def count_inactive(blob):
    """Number of server log lines carrying the exact inactive-termination marker. Oversized/non-bytes input fails closed."""
    if not isinstance(blob, (bytes, bytearray)):
        raise MuxError("log_evidence_invalid")
    if len(blob) > MAX_LOG:
        raise MuxError("log_evidence_too_large")
    return sum(1 for l in _lines(blob) if IDLE_MARKER in l)


def master_pid_from(out, err):
    """PID from raw ssh -O check bytes (decoded exactly as _check_master does). socket_missing keeps the raw bytes."""
    if not isinstance(out, (bytes, bytearray)) or not isinstance(err, (bytes, bytearray)):
        raise MuxError("master_check_unparsable")
    return parse_master_pid((bytes(out) + bytes(err)).decode("utf-8", "replace"))


LOG_TAIL = 20000          # finite line cap passed to `docker logs --tail`


def bounded_log_count(blob, tail=LOG_TAIL):
    """Count inactive-termination lines from a tail-limited log. Reaching the tail cap means older lines may be cut off: fail closed.
    The byte cap in count_inactive still applies."""
    n = count_inactive(blob)
    if len(_lines(blob)) - (1 if blob.endswith(b"\n") else 0) >= tail:
        raise MuxError("log_evidence_truncated")
    return n


def guarded_run_argv(base, image):
    """The stock `docker run` argv with ONLY the entrypoint overridden: `--entrypoint` before the image, the literal args after it.
    Fails closed if the base argv does not end with the image (nothing is guessed)."""
    base = list(base)
    if not base or base[-1] != image or "--entrypoint" in base:
        raise MuxError("front_argv_unexpected")
    return base[:-1] + ["--entrypoint", GUARDED_ENTRYPOINT, image] + list(GUARDED_ARGS)


def judge_guarded(inspect_text, log_blob):
    """Positive evidence that THIS front runs the guarded pilot and not the default entry. inspect_text is
    `<Config.Entrypoint json>@@<Config.Cmd json>` of the owned container, log_blob its (bounded) startup log. Exact match only."""
    if type(inspect_text) is not str or inspect_text.count(GUARDED_SEP) != 1:
        raise MuxError("guarded_inspect_malformed")
    ep, cmd = inspect_text.strip().split(GUARDED_SEP)
    try:
        ep, cmd = json.loads(ep), json.loads(cmd)
    except ValueError:
        raise MuxError("guarded_inspect_malformed")
    if ep != [GUARDED_ENTRYPOINT] or cmd != list(GUARDED_ARGS):
        raise MuxError("guarded_entrypoint_not_overridden")
    if len(log_blob) > MAX_LOG:
        raise MuxError("guarded_log_too_large")
    lines = _lines(log_blob)
    if GUARDED_FAILED in log_blob:
        raise MuxError("guarded_pilot_failed")
    if lines.count(GUARDED_MARKER) != 1:
        raise MuxError("guarded_marker_missing_or_repeated")
    return {"ok": True, "mode": "guarded_inet_pilot", "entrypoint_overridden": True, "default_entry_fallback": False,
            "marker_count": 1, "outer_budget": 1, "inner_budget": 1, "scope": "one-slot pilot; not a production sizing decision"}


def count_renewals(log_blob):
    """Lower bound of inner lifetime renewals visible in a bounded log tail (never an exact count claim)."""
    if len(log_blob) > MAX_LOG:
        raise MuxError("guarded_log_too_large")
    return len(GUARDED_RENEW_RE.findall(log_blob))


ADM_RE = re.compile(rb"hoss-broker: guarded inet pilot admission admitted \(([0-9]{1,3})\) starts=([0-9]{1,3})")
REF_RE = re.compile(rb"hoss-broker: guarded inet pilot admission refused capacity \(([0-9]{1,3})\) starts_unchanged used=([0-9]{1,3})")
REFS_RE = re.compile(rb"hoss-broker: guarded inet pilot admission refusal started a worker \(([0-9]{1,3})\)")
REL_RE = re.compile(rb"hoss-broker: guarded inet pilot outer budget released \(([0-9]{1,3})\)")
EVENT_CAP = 32            # must equal hoss_front_entry.PILOT_EVENT_CAP
SAT_PROBE_TIMEOUT = 12    # whole second transport, finite
SAT_DRAIN_POLLS = 20      # x1s: wait for the pilot's own "released" evidence, never a sleep-and-hope
SAT_IDLE_BUDGET = 40      # the incumbent master must not reach its unused-connection timeout during the phase (55s survived measured)


def admission_counts(blob):
    """Exact cumulative admission evidence from the bounded pilot log. Each kind's lines must be exactly 1..n in order with no gap or
    repeat (and n <= EVENT_CAP): anything else (a lost line, a duplicate, a capped log) fails closed. A line saying a refusal started a
    worker is returned as a count so judges can refuse it."""
    if not isinstance(blob, (bytes, bytearray)):
        raise MuxError("admission_evidence_invalid")
    if len(blob) > MAX_LOG:
        raise MuxError("admission_evidence_too_large")
    seq = {"admitted": [], "refused": [], "released": [], "refusal_started": []}
    starts, used = [], []
    for l in _lines(blob):
        m = ADM_RE.fullmatch(l)
        if m:
            seq["admitted"].append(int(m.group(1)))
            starts.append(int(m.group(2)))
            continue
        m = REF_RE.fullmatch(l)
        if m:
            seq["refused"].append(int(m.group(1)))
            used.append(int(m.group(2)))
            continue
        m = REFS_RE.fullmatch(l)
        if m:
            seq["refusal_started"].append(int(m.group(1)))
            continue
        m = REL_RE.fullmatch(l)
        if m:
            seq["released"].append(int(m.group(1)))
    for k in ("admitted", "refused", "released"):
        if seq[k] != list(range(1, len(seq[k]) + 1)) or len(seq[k]) >= EVENT_CAP:
            raise MuxError("admission_evidence_gap_or_capped")
    if starts != sorted(starts) or len(set(starts)) != len(starts):
        raise MuxError("admission_evidence_inconsistent")
    return {"admitted": len(seq["admitted"]), "refused": len(seq["refused"]), "released": len(seq["released"]),
            "refusal_started_worker": len(seq["refusal_started"]), "last_refused_used": used[-1] if used else None,
            "last_start_count": starts[-1] if starts else 0}


def second_transport_argv(client, front, user, key):
    """ONE plain, bounded, non-mux connection attempt on the same listener: no ControlPath, no master, no persist, no command."""
    return ["docker", "exec", client, "timeout", "-k", "2", str(SAT_PROBE_TIMEOUT), "ssh", "-i", key, "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=/keys/known_hosts", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8",
            "-o", "LogLevel=ERROR", "-p", "2200", "-T", "--", "%s@%s" % (user, front), "true"]


def judge_saturation(c0, c1, c2, c3, probe_rc, pid_before, pid_after, incumbent_ok, fresh_ok):
    """c0 counts after the existing mux sequence with the first master still up; c1 after the second transport; c2 after the verified
    drain of the incumbent; c3 after the fresh authenticated connection. A client failure, timeout or sampled PID count is NOT
    evidence: only the pilot's own positive counters decide. Every deviation raises a fixed code."""
    if probe_rc == 0:
        raise MuxError("second_transport_unexpectedly_succeeded")
    if c1["refusal_started_worker"] or c2["refusal_started_worker"] or c3["refusal_started_worker"]:
        raise MuxError("refusal_started_a_worker")
    if c1["refused"] != c0["refused"] + 1 or c1["last_refused_used"] != 1:
        raise MuxError("refusal_not_positively_evidenced")
    if c1["admitted"] != c0["admitted"] or c1["last_start_count"] != c0["last_start_count"]:
        raise MuxError("unexpected_worker_start_during_refusal")
    if c1["released"] != c0["released"]:
        raise MuxError("incumbent_budget_released_during_refusal")
    if pid_before != pid_after or incumbent_ok is not True:
        raise MuxError("incumbent_lost_or_changed")
    if c2["released"] < c1["released"] + 1 or c2["admitted"] != c1["admitted"] or c2["refused"] != c1["refused"]:
        raise MuxError("drain_not_positively_evidenced")
    if fresh_ok is not True:
        raise MuxError("fresh_connection_failed_after_drain")
    if c3["admitted"] != c2["admitted"] + 1 or c3["last_start_count"] != c2["last_start_count"] + 1 or c3["refused"] != c2["refused"]:
        raise MuxError("fresh_connection_not_positively_admitted")
    return {"ok": True, "outer_budget": 1, "second_transport_refused_at_outer_budget": True, "refusals_observed": 1,
            "workers_started_by_refusal": 0, "starts_unchanged_across_refusal": True, "incumbent_master_unchanged": True,
            "incumbent_functional_across_refusal": True, "drain_released_observed": c2["released"] - c1["released"],
            "fresh_authenticated_after_drain": True, "fresh_admitted_once": True,
            "scope": "one-slot pilot; no activation, no capacity increase, no 8x4 claim"}


DEFER_RE = re.compile(rb"hoss-broker: guarded inet pilot inner renewal deferred rolling window full \(([0-9]{1,3})\)")
WORKLOAD_MAX = 22              # sequential sessions at most; with the earlier admissions this stays below EVENT_CAP (32) admission lines
WORKLOAD_TARGET_RENEWALS = 17  # the old permanent ceiling was 16 renewals: a session admitted after the 17th proves it is gone
WORKLOAD_WAIT_MAX = 75         # one window-deferral episode (window is 60s) plus margin; at most once per deferral line
WORKLOAD_POLL = 5.0
WORKLOAD_DEADLINE = 330        # whole phase, finite and inside the 20-minute job limit with the earlier phases
WORKLOAD_SETTLE_POLLS = 20     # x0.5s: previous session's release must be positively logged before the next one starts


def count_deferrals(log_blob):
    """Number of 'rolling window full' deferral notes in a bounded log tail (exact cumulative numbering is checked as a lower bound)."""
    if len(log_blob) > MAX_LOG:
        raise MuxError("guarded_log_too_large")
    nums = [int(m) for m in DEFER_RE.findall(log_blob)]
    return max(nums) if nums else 0


def workload_session_argv(client, front, user, key, i):
    """ONE plain, bounded, authenticated, non-mux session with an exact, checkable output (no shell loops, no persistence)."""
    return ["docker", "exec", client, "timeout", "-k", "2", str(SAT_PROBE_TIMEOUT), "ssh", "-i", key, "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=/keys/known_hosts", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8",
            "-o", "LogLevel=ERROR", "-p", "2200", "-T", "--", "%s@%s" % (user, front), "echo WL-%d; id -un" % i]


def workload_expected(i):
    return ("WL-%d\nop1\n" % i).encode()


def run_workload(io, now=time.monotonic, sleep=time.sleep):
    """Bounded sequential workload beyond the old 16-renewal ceiling. io.settle() waits (bounded) for the previous session's positively
    logged release; io.session(i) -> exact-success bool; io.renewals()/io.deferrals() read the pilot's own log. A failure is retried ONLY
    (a) once after a short pause when no deferral evidence exists, or (b) within one bounded wait when the pilot positively logged a NEW
    window deferral. Every other deviation raises a fixed code. Success needs a session that was admitted after >= 17 renewals."""
    start = now()
    done = waits = quick_retries = 0
    seen_defer = io.deferrals()
    proven = False
    for i in range(1, WORKLOAD_MAX + 1):
        if now() - start > WORKLOAD_DEADLINE:
            raise MuxError("workload_deadline_exceeded")
        io.settle()
        before = io.renewals()
        ok = io.session(i)
        if not ok:
            d = io.deferrals()
            if d > seen_defer:                                    # the pilot itself says the rolling window is what is closed
                seen_defer = d
                end = now() + WORKLOAD_WAIT_MAX
                while not ok and now() < end:
                    sleep(WORKLOAD_POLL)
                    ok = io.session(i)
                if not ok:
                    raise MuxError("workload_window_wait_timeout")
                waits += 1
            else:
                sleep(2.0)
                quick_retries += 1
                if quick_retries > 2 or not io.session(i):
                    raise MuxError("workload_session_failed_without_deferral_evidence")
        done += 1
        if before >= WORKLOAD_TARGET_RENEWALS:
            proven = True
            break
    if not proven:
        raise MuxError("old_ceiling_not_exceeded")
    return {"ok": True, "sessions_completed": done, "window_waits": waits, "quick_retries": quick_retries,
            "renewals_before_last_session_at_least": before, "old_ceiling_renewals": 16, "renewals_target": WORKLOAD_TARGET_RENEWALS,
            "max_sessions": WORKLOAD_MAX, "window": "at most 16 renewals per 60 monotonic seconds",
            "scope": "one-slot pilot; no activation, no capacity increase, no 8x4 claim"}


def measure_idle_expiry(ctl, start, check, log_count, now=time.monotonic, sleep=time.sleep, poll=IDLE_POLL, log_polls=IDLE_LOG_POLLS):
    """start() launches the idle master; check() -> (rc, out, err) is `ssh -O check`; log_count() -> int server-side matches so far.
    The client NEVER requests shutdown here. Fixed reason codes only; every ambiguity fails closed."""
    base = log_count()
    t_pre = now()
    start()
    rc, out, err = check()
    if rc != 0:
        raise MuxError("idle_master_not_authenticated")
    pid0 = master_pid_from(out, err)                  # positive master evidence (authenticated startup)
    t_post = last_ok = now()
    gone_at = None
    while gone_at is None:
        sleep(poll)
        t_issue = now()                               # survival is only credited up to the moment the check was ISSUED
        rc, out, err = check()
        t = now()                                     # expiry/upper bounds use completion, never extra time
        if rc == 0:
            if master_pid_from(out, err) != pid0:
                raise MuxError("idle_master_replaced")
            last_ok = t_issue
            if t - t_pre > IDLE_EXPIRE_MAX:
                raise MuxError("idle_not_expired_by_80s")
        elif rc == 255 and socket_missing(ctl, err):      # ssh's own diagnostic naming THIS run's exact control socket
            gone_at = t
        else:
            raise MuxError("idle_check_ambiguous")
    if last_ok - t_post < IDLE_SURVIVE_MIN:
        raise MuxError("idle_expired_early")
    if gone_at - t_pre > IDLE_EXPIRE_MAX:
        raise MuxError("idle_expired_late")
    c = base
    for i in range(log_polls):
        c = log_count()
        if c > base + 1:
            raise MuxError("inactive_termination_ambiguous")
        if c < base:
            raise MuxError("log_evidence_inconsistent")
        if c == base + 1:
            break
        if i + 1 < log_polls:
            sleep(1.0)
    if c != base + 1:
        raise MuxError("inactive_termination_not_logged")
    return {"ok": True, "authenticated_startup": True, "survived_min_seconds": IDLE_SURVIVE_MIN, "expired_max_seconds": IDLE_EXPIRE_MAX,
            "survived_seconds": round(last_ok - t_post, 1), "expired_after_seconds": round(gone_at - t_pre, 1),
            "client_requested_shutdown": False, "master_gone": True, "control_path_absent": True,
            "inactive_termination_lines": 1, "configured_seconds": EXPECTED_UNUSED_TIMEOUT}


def idle_cleanup(run, ctl, sleep=time.sleep, polls=TEARDOWN_POLLS):
    """Cleanup-only (not part of the measurement): if the idle master is somehow still up ask it to exit, then require it verified gone
    (this run's exact socket path) and the owned directory removed (rc 0 + exactly GONE)."""
    rc, _, err = run("check")
    if rc == 0:
        run("exit")
        for i in range(polls):
            rc, _, err = run("check")
            if rc == 255 and socket_missing(ctl, err):
                break
            if i + 1 < polls:
                sleep(0.5)
    if not (rc == 255 and socket_missing(ctl, err)):
        raise MuxError("idle_cleanup_master_not_gone")
    drc, dout, _ = run("rmdir")
    if drc != 0 or dout != b"GONE\n":
        raise MuxError("idle_cleanup_path_not_gone")
    return {"master_gone": True, "path_gone": True}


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
        # exact two-key schema required by the workflow (.context == {"stock":true,"instrumented":false}); the pilot override is
        # reported separately (never concealed) and positively evidenced under ev["guarded"].
        cls.ev["context"] = {"stock": True, "instrumented": False}
        cls.ev["pilot"] = {"entry": "guarded_inet_pilot_via_explicit_entrypoint_override", "pilot_scope": "outer=1 inner=1"}

    @classmethod
    def _front_run_argv(cls):
        """Stock argv (read-only rootfs, caps, limits, mounts, no published port) with ONLY the entrypoint overridden to the guarded pilot."""
        return guarded_run_argv(super()._front_run_argv(), cls.image)

    def _await_ready(self):
        F.FrontRuntime._await_ready(self)                              # the default positive readiness, unchanged

    def _guarded_logs(self, tail=LOG_TAIL):
        """Always tail-bounded at the source; reaching the cap means older lines may be cut off: fail closed."""
        cls = type(self)
        argv = ["docker", "logs", "--tail", str(tail), cls.front]
        try:
            r = self._sh(argv, timeout=60)
        except subprocess.TimeoutExpired:
            raise MuxError("guarded_log_timeout")
        if r.returncode != 0:
            raise MuxError("guarded_log_failed")
        blob = r.stdout + r.stderr
        if len(_lines(blob)) - (1 if blob.endswith(b"\n") else 0) >= tail:
            raise MuxError("guarded_log_truncated")
        return blob

    def _check_guarded_entry(self):
        """Fail closed unless the owned front positively runs the guarded pilot (entrypoint override + runtime marker, no default fallback)."""
        cls = type(self)
        try:
            r = self._sh(["docker", "inspect", "--format", "{{json .Config.Entrypoint}}%s{{json .Config.Cmd}}" % GUARDED_SEP, cls.front], timeout=30)
        except subprocess.TimeoutExpired:
            raise MuxError("guarded_inspect_timeout")
        if r.returncode != 0:
            raise MuxError("guarded_inspect_failed")
        cls.ev["guarded"] = judge_guarded(r.stdout.decode("utf-8", "replace"), self._guarded_logs())

    def _record_guarded_renewals(self):
        cls = type(self)
        try:
            n = count_renewals(self._guarded_logs(LOG_TAIL))
        except MuxError as e:
            cls.ev.setdefault("guarded", {})["renewals_observed_error"] = str(e)
            return
        cls.ev.setdefault("guarded", {})["inner_renewals_observed_at_least"] = n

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
                argv = ["docker", "exec", cls.cl, *remove_control_dir_argv(d)]
            else:
                argv = control_argv(cls.cl, self.ctl, front, user, kind)
            r = self._sh(argv)
            return r.returncode, r.stdout, r.stderr
        partial = {}
        try:
            res = teardown_sequence(run, self.ctl, out=partial)
        except (MuxError, subprocess.SubprocessError, OSError) as e:
            cls.ev["mux_teardown"] = dict(partial, ok=False, reason=str(e) if isinstance(e, MuxError) else "teardown_command_failed")
            self.fail("ambiguous master/control-path cleanup")
        cls.ev["mux_teardown"] = dict(res, ok=True)

    def _admission_counts(self):
        return admission_counts(self._guarded_logs())

    def _settled_counts(self, ready, polls=5):
        """Bounded re-read of the pilot's own counters until `ready(counts)`; the last reading is returned either way and judged by the caller."""
        c = self._admission_counts()
        for _ in range(polls):
            if ready(c):
                break
            time.sleep(1.0)
            c = self._admission_counts()
        return c

    def _saturation_phase(self):
        """Runs after the unchanged mux sequence, with its first authenticated master still up (outer budget = 1, held by it). All steps are
        bounded; any failure raises a fixed code and cleanup (inherited teardown) still verifies the master and control path gone."""
        cls = type(self)
        user, front = self._dest()
        t0 = time.monotonic()
        c0 = self._admission_counts()
        pid_before = self._check_master()
        try:
            probe_rc = self._sh(second_transport_argv(cls.cl, front, user, "/keys/c20001"), timeout=SAT_PROBE_TIMEOUT + 15).returncode
        except subprocess.TimeoutExpired:
            probe_rc = 124                     # a timeout is never evidence of refusal: only the pilot's counters are
        c1 = self._settled_counts(lambda c: c["refused"] >= c0["refused"] + 1)
        ch = self.open_channel("f", OPEN_TIMEOUT)          # same master, same channel sequence: the incumbent still works
        self.finish_channel(ch)
        require_exact(ch)
        pid_after = self._check_master()
        if time.monotonic() - t0 > SAT_IDLE_BUDGET:
            raise MuxError("saturation_phase_exceeded_idle_budget")
        self._teardown()                                   # verified drain of the incumbent (master exited, control path removed)
        self.ctl_made = False
        c2 = self._settled_counts(lambda c: c["released"] >= c1["released"] + 1, SAT_DRAIN_POLLS)
        fresh_ok = False
        self._start_master()                               # fresh authentication on the SAME isolated listener
        self._check_master()
        ch = self.open_channel("g", OPEN_TIMEOUT)
        self.finish_channel(ch)
        require_exact(ch)
        fresh_ok = True
        c3 = self._settled_counts(lambda c: c["admitted"] >= c2["admitted"] + 1)
        res = judge_saturation(c0, c1, c2, c3, probe_rc, pid_before, pid_after, True, fresh_ok)
        res["counts"] = {"before": c0, "after_refusal": c1, "after_drain": c2, "after_fresh": c3}
        return res

    # io interface used by run_workload()
    def settle(self):
        for i in range(WORKLOAD_SETTLE_POLLS):
            c = self._admission_counts()
            if c["released"] >= c["admitted"]:
                return
            time.sleep(0.5)
        raise MuxError("workload_settle_timeout")

    def session(self, i):
        cls = type(self)
        user, front = self._dest()
        try:
            r = self._sh(workload_session_argv(cls.cl, front, user, "/keys/c20001", i), timeout=SAT_PROBE_TIMEOUT + 15)
        except subprocess.TimeoutExpired:
            return False
        return r.returncode == 0 and r.stdout == workload_expected(i)

    def renewals(self):
        return count_renewals(self._guarded_logs())

    def deferrals(self):
        return count_deferrals(self._guarded_logs())

    def _workload_phase(self):
        """After the saturation phase: verified drain of its last master, then a bounded sequential workload of fresh authenticated sessions
        that must continue past the old 16-renewal ceiling. Separate structured result; earlier evidence is never altered."""
        if getattr(self, "ctl_made", False):
            self._teardown()                               # verified drain of the previous master (exit acknowledged, path removed)
            self.ctl_made = False
        res = run_workload(self)
        res["admission_counts"] = self._admission_counts()
        return res

    def _check_effective_idle_policy(self):
        """Packaged sshd -T on the staged front, exact config path, bounded. Configured value only, NOT measured expiration."""
        cls = type(self)
        try:
            r = self._sh(["docker", "exec", cls.front, "/usr/sbin/sshd", "-T", "-f", FRONT_SSHD_CONFIG_PATH], timeout=30)
        except subprocess.TimeoutExpired:
            raise MuxError("sshd_T_timeout")
        if r.returncode != 0:
            raise MuxError("sshd_T_failed")
        v = parse_unused_timeout(r.stdout.decode("utf-8", "replace"))
        cls.ev["effective_idle_policy"] = {"unusedconnectiontimeout_seconds": v, "config_path": FRONT_SSHD_CONFIG_PATH,
                                           "source": "sshd -T (configured value; expiration not measured)"}

    # -- measured idle expiry (separate ordinary client + private control dir; the master is never asked to exit by the measurement)
    def _idle_start(self):
        cls, ctl = type(self), self.idle_ctl
        user, front = self._dest()
        r = self._sh(["docker", "exec", cls.cl, "sh", "-c", "umask 077 && mkdir -- '%s'" % os.path.dirname(ctl)])
        if r.returncode != 0:
            raise MuxError("idle_control_dir_not_created")
        self.idle_made = True
        try:
            r = self._sh(master_argv(cls.cl, ctl, front, user, "/keys/c20001"), timeout=OPEN_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise MuxError("idle_master_start_timeout")
        if r.returncode != 0:
            raise MuxError("idle_master_start_failed")

    def _idle_run(self, kind):
        cls = type(self)
        user, front = self._dest()
        if kind == "rmdir":
            argv = ["docker", "exec", cls.cl, *remove_control_dir_argv(os.path.dirname(self.idle_ctl))]
        else:
            argv = control_argv(cls.cl, self.idle_ctl, front, user, kind)
        r = self._sh(argv)
        return r.returncode, r.stdout, r.stderr

    def _idle_check(self):
        try:
            return self._idle_run("check")
        except subprocess.TimeoutExpired:
            raise MuxError("idle_check_timeout")

    def _front_inactive_count(self):
        """Bounded server-side evidence from THIS run's owned front container (never printed)."""
        try:
            r = self._sh(["docker", "logs", "--tail", str(LOG_TAIL), type(self).front], timeout=60)
        except subprocess.TimeoutExpired:
            raise MuxError("front_log_timeout")
        if r.returncode != 0:
            raise MuxError("front_log_failed")
        return bounded_log_count(r.stdout + r.stderr)

    def _idle_cleanup(self):
        if not getattr(self, "idle_made", False):
            return
        try:
            res = idle_cleanup(self._idle_run, self.idle_ctl)
        except (MuxError, subprocess.SubprocessError, OSError) as e:
            type(self).ev["idle_cleanup"] = {"ok": False, "reason": str(e) if isinstance(e, MuxError) else "idle_cleanup_command_failed"}
            self.fail("ambiguous idle master/control-path cleanup")
        type(self).ev["idle_cleanup"] = dict(res, ok=True)

    def test_mux_four_channels_one_master_then_replace(self):
        cls = type(self)
        self.ctl = ctl_path(cls.run_id)
        self.ctl_made = False
        self.idle_ctl = idle_ctl_path(cls.run_id)
        self.idle_made = False
        self.mux_procs = []
        self.addCleanup(self._record_guarded_renewals)             # registered first: runs last, while the owned front still exists
        self.addCleanup(self._teardown)
        self.addCleanup(self._idle_cleanup)
        state = {}
        try:
            self._check_guarded_entry()
        except MuxError as e:
            cls.ev["guarded"] = {"ok": False, "reason": str(e)}
            self.fail("guarded entry not positively evidenced: %s" % e)
        try:
            self._check_effective_idle_policy()
        except MuxError as e:
            cls.ev["mux"] = {"ok": False, "reason": str(e), "channels_opened": 0, "replacement_attempts": 0}
            self.fail("mux diagnostic failed: %s" % e)
        try:
            cls.ev["idle_expiry"] = measure_idle_expiry(self.idle_ctl, self._idle_start, self._idle_check, self._front_inactive_count)
        except MuxError as e:
            cls.ev["idle_expiry"] = {"ok": False, "reason": str(e)}
            self.fail("idle expiry measurement failed: %s" % e)
        try:
            cls.ev["mux"] = orchestrate(self, state)
        except MuxError as e:                                    # the ORIGINAL failure is what is recorded and reported
            cls.ev["mux"] = {"ok": False, "reason": str(e), "channels_opened": len(state.get("chans", [])),
                             "replacement_attempts": state.get("attempts", 0)}
            self.fail("mux diagnostic failed: %s" % e)
        try:                                                      # separate structured evidence; prior evidence above is never altered
            cls.ev["saturation"] = self._saturation_phase()
        except MuxError as e:
            cls.ev["saturation"] = {"ok": False, "reason": str(e)}
            self.fail("saturation/recovery check failed: %s" % e)
        try:                                                      # separate structured result: sessions beyond the old lifetime ceiling
            cls.ev["workload"] = self._workload_phase()
        except MuxError as e:
            cls.ev["workload"] = {"ok": False, "reason": str(e)}
            self.fail("beyond-old-ceiling workload failed: %s" % e)
        g = cls.ev.get("guarded")                                # a completed run must carry the positive guarded evidence
        self.assertTrue(isinstance(g, dict) and g.get("ok") is True and g.get("mode") == "guarded_inet_pilot", "guarded evidence missing")


# Inherited cases are not part of this diagnostic: disable them in THIS class only (parents untouched).
for _n in dir(L.LimitsRuntime):
    if _n.startswith("test_") and _n not in MuxRuntime.__dict__:
        setattr(MuxRuntime, _n, None)


# ------------------------------------------------------------------------------------------------- always-on unit coverage
class MuxLogic(unittest.TestCase):
    def test_unused_timeout_parse_fails_closed(self):
        self.assertEqual(parse_unused_timeout("port 2200\nunusedconnectiontimeout 60\n"), 60)
        for bad in ("", "unusedconnectiontimeout 0\n", "unusedconnectiontimeout 61\n", "unusedconnectiontimeout none\n",
                    "unusedconnectiontimeout 60\nunusedconnectiontimeout 60\n", "unusedconnectiontimeout\n"):
            with self.assertRaises(MuxError):
                parse_unused_timeout(bad)

    def test_unused_timeout_directive_name_case_and_lookalikes(self):
        for good in ("UnusedConnectionTimeout 60\n", "unusedconnectiontimeout 60\n", "UNUSEDCONNECTIONTIMEOUT 60\n",
                     "port 2200\nUnusedConnectionTimeout 60\nloglevel INFO\n"):
            self.assertEqual(parse_unused_timeout(good), 60, good)
        for bad in ("UnusedConnectionTimeout 60\nunusedconnectiontimeout 30\n",        # mixed-case duplicate, differing
                    "UnusedConnectionTimeout 60\nunusedconnectiontimeout 60\n",        # mixed-case duplicate, identical
                    "UnusedConnectionTimeout 60 30\n", "UnusedConnectionTimeout 60 x\n", "UnusedConnectionTimeout\n",
                    "UnusedConnectionTimeout 30\n", "UnusedConnectionTimeout 061\n", "UnusedConnectionTimeout 600\n",
                    "UnusedConnectionTimeout -60\n", "UnusedConnectionTimeout none\n", "UnusedConnectionTimeout inf\n",
                    "UnusedConnectionTimeout ٦٠\n",                         # non-ASCII digits
                    "UnusedConnectionTimeoutX 60\n", "XUnusedConnectionTimeout 60\n", "Unused_ConnectionTimeout 60\n",
                    "UnusedConnectionTimeou 60\n", "ınusedconnectiontimeout 60\n", "ClientAliveInterval 60\n", ""):
            with self.assertRaises(MuxError, msg=repr(bad)):
                parse_unused_timeout(bad)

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

    def test_session_ids_distinct_within_live_groups_and_retired_reuse_allowed(self):
        ch = self.good()
        ch[4]["sid"] = 2                                                  # e reuses a's RETIRED id: allowed, counted truthfully
        s = self.j(ch=ch)
        self.assertEqual((s["distinct_session_ids"], s["retired_session_id_reused"], s["session_ids"]), (4, True, [2, 3, 4, 5, 2]))
        self.assertFalse(self.j()["retired_session_id_reused"])
        for i, k in ((1, 0), (2, 0), (3, 1), (4, 1), (4, 2), (4, 3)):     # any duplicate inside abcd or bcde
            ch = self.good()
            ch[i]["sid"] = ch[k]["sid"]
            self.refuses("session_ids_missing_or_not_distinct", ch=ch)
        for bad in (None, "3", 3.0, True):
            ch = self.good()
            ch[1]["sid"] = bad
            self.refuses("session_ids_missing_or_not_distinct", ch=ch)
        ch = self.good()                                                  # reuse is still subject to the timing rules
        ch[4]["sid"] = 2
        ch[4]["ready_at"] = 5.2
        self.refuses("replacement_not_after_close", ch=ch)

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

    CTL = "/tmp/hossmux-abcd1234/c"
    MISSING = b"Control socket connect(/tmp/hossmux-abcd1234/c): No such file or directory\r\n"
    ACK = b"Exit request sent.\r\n"
    OK = {"exit_acknowledged": True, "master_gone": True, "path_gone": True}

    def vt(self, exit_rc=0, ack=None, check_rc=255, err=None, dir_rc=0, gone=b"GONE\n"):
        return verify_teardown(self.CTL, exit_rc, self.ACK if ack is None else ack, check_rc, self.MISSING if err is None else err,
                               dir_rc, gone)

    def test_directory_removal_must_succeed_before_absence_counts(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "control dir")
            os.mkdir(path)
            cmd = remove_control_dir_argv(path)
            first = subprocess.run(cmd, capture_output=True, timeout=5)
            self.assertEqual((first.returncode, first.stdout), (0, b"GONE\n"))
            self.assertFalse(os.path.exists(path))
            missing = subprocess.run(cmd, capture_output=True, timeout=5)
            self.assertNotEqual(missing.returncode, 0)
            self.assertEqual(missing.stdout, b"")

    def test_ambiguous_cleanup_fails_closed(self):
        self.assertEqual(self.vt(), self.OK)
        self.assertEqual(self.vt(ack=b"Exit request sent.\n"), self.OK)
        cases = (
            ({"exit_rc": 125}, "teardown_exit_not_acknowledged"),                # the lead's probe: exit failed, everything else looked clean
            ({"exit_rc": None}, "teardown_exit_not_acknowledged"), ({"exit_rc": 255}, "teardown_exit_not_acknowledged"),
            ({"ack": b""}, "teardown_exit_not_acknowledged"), ({"ack": b"Exit request sent. extra\n"}, "teardown_exit_not_acknowledged"),
            ({"ack": b"Master running (pid=1)\n"},"teardown_exit_not_acknowledged"),
            ({"check_rc": 0}, "teardown_master_not_verified_gone"), ({"check_rc": None}, "teardown_master_not_verified_gone"),
            ({"check_rc": 125}, "teardown_master_not_verified_gone"),
            ({"err": b""}, "teardown_master_not_verified_gone"),                  # generic 255 is not proof
            ({"err": b"Control socket connect(/tmp/hossmux-abcd1234/c): Connection refused\n"}, "teardown_master_not_verified_gone"),
            ({"err": b"Control socket connect(/tmp/hossmux-other000/c): No such file or directory\n"}, "teardown_master_not_verified_gone"),
            ({"err": b"other file: No such file or directory\n"}, "teardown_master_not_verified_gone"),   # unrelated ENOENT
            ({"err": b"x Control socket connect(/tmp/hossmux-abcd1234/c): No such file or directory\n"}, "teardown_master_not_verified_gone"),
            ({"err": "str"}, "teardown_master_not_verified_gone"),
            ({"dir_rc": 1}, "teardown_path_not_verified_gone"), ({"dir_rc": None}, "teardown_path_not_verified_gone"),
            ({"gone": b""}, "teardown_path_not_verified_gone"), ({"gone": b"GONE"}, "teardown_path_not_verified_gone"),
            ({"gone": b"GONE\nGONE\n"}, "teardown_path_not_verified_gone"),
        )
        for kw, code in cases:
            with self.subTest(kw=kw):
                with self.assertRaises(MuxError) as cm:
                    self.vt(**kw)
                self.assertEqual(str(cm.exception), code)

    def run_fake(self, exit_res=(0, b"", b"Exit request sent.\r\n"), checks=None, rmdir=(0, b"GONE\n", b""), polls=10):
        calls, sleeps = [], []
        it = iter(checks if checks is not None else [(255, b"", self.MISSING)])

        def run(kind):
            calls.append(kind)
            if kind == "exit":
                return exit_res
            if kind == "check":
                return next(it, (0, b"Master running (pid=1)\n", b""))
            return rmdir
        part = {}
        try:
            res = teardown_sequence(run, self.CTL, sleep=sleeps.append, polls=polls, out=part)
        except MuxError as e:
            res = str(e)
        return res, part, calls, sleeps

    def test_teardown_sequence_orders_waits_and_is_bounded(self):
        refused = (0, b"Master running (pid=1)\n", b"")
        res, part, calls, sleeps = self.run_fake(checks=[refused, (255, b"", b"Control socket connect(/x): Connection refused\n"),
                                                         (255, b"", self.MISSING)])
        self.assertEqual((res, part), (self.OK, {"exit_acknowledged": True}))
        self.assertEqual(calls, ["exit", "check", "check", "check", "rmdir"])
        self.assertEqual(len(sleeps), 2)

        res, part, calls, _ = self.run_fake(checks=[refused] * 5, polls=3)         # never gone: bounded, directory still removed
        self.assertEqual(res, "teardown_master_not_verified_gone")
        self.assertEqual((calls.count("check"), calls[-1]), (3, "rmdir"))

        res, *_ = self.run_fake(rmdir=(1, b"", b""))                                # failed removal
        self.assertEqual(res, "teardown_path_not_verified_gone")
        res, *_ = self.run_fake(rmdir=(0, b"", b""))                                # removal rc 0 but absence not confirmed
        self.assertEqual(res, "teardown_path_not_verified_gone")

    def test_bad_exit_ack_still_completes_bounded_cleanup_and_reports_boolean(self):
        # the lead's probe: exit rc 125, then check 255 with the expected missing socket, directory 0/GONE
        res, part, calls, _ = self.run_fake(exit_res=(125, b"", b""))
        self.assertEqual(res, "teardown_exit_not_acknowledged")
        self.assertEqual(part, {"exit_acknowledged": False})
        self.assertEqual(calls, ["exit", "check", "rmdir"])                          # best effort fully performed
        res, part, _, _ = self.run_fake(exit_res=(0, b"", b""))                      # rc 0 without the acknowledgement line
        self.assertEqual((res, part), ("teardown_exit_not_acknowledged", {"exit_acknowledged": False}))
        res, part, _, _ = self.run_fake(exit_res=(0, b"Exit request sent.\n", b""))  # acknowledgement on stdout also accepted
        self.assertEqual((res, part), (self.OK, {"exit_acknowledged": True}))

    def test_wrong_socket_path_never_counts_as_gone(self):
        other = b"Control socket connect(/tmp/hossmux-other000/c): No such file or directory\r\n"
        res, _, calls, _ = self.run_fake(checks=[(255, b"", other)] * 3, polls=3)
        self.assertEqual(res, "teardown_master_not_verified_gone")
        self.assertEqual(calls.count("check"), 3)
        res, *_ = self.run_fake(checks=[(255, b"", b"other file: No such file or directory\n")])
        self.assertEqual(res, "teardown_master_not_verified_gone")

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
        def __init__(self, fail_open=None, bad_a=False, e_sid_of=None):
            self.log, self.t, self.fail_open, self.bad_a, self.sid = [], 0.0, fail_open, bad_a, 1
            self.e_sid_of, self.sids = e_sid_of, {}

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
            sid = self.sids[self.e_sid_of] if (tag == "e" and self.e_sid_of) else self.sid
            self.sids[tag] = sid
            return {"tag": tag, "sid": sid, "ready_at": self.tick(), "rc": None, "out": None}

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

    def test_orchestrate_accepts_retired_id_reuse_after_a_completed(self):
        io, st = self.FakeIO(e_sid_of="a"), {}
        s = orchestrate(io, st)
        self.assertEqual((s["distinct_session_ids"], s["retired_session_id_reused"], s["replacement_attempts"]), (4, True, 1))
        self.assertEqual(io.log.index("finish-a") + 1, io.log.index("open-e"))        # reuse only after a completed exactly

    def test_orchestrate_rejects_simultaneous_duplicate_ids(self):
        for dup in ("b", "c", "d"):                                                    # e duplicates a STILL-LIVE survivor
            io, st = self.FakeIO(e_sid_of=dup), {}
            with self.assertRaises(MuxError) as cm:
                orchestrate(io, st)
            self.assertEqual(str(cm.exception), "session_ids_missing_or_not_distinct", dup)
            self.assertEqual(io.log.count("open-e"), 1)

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
            with self.assertRaises(MuxError):
                Lines(r).line(0.3)
            os.write(w, b"UP-a\nop1\nDONE")
            ln = Lines(r)
            self.assertEqual((ln.line(2), ln.line(2)), (b"UP-a\n", b"op1\n"))
            os.write(w, b"-a\n")
            os.close(w)
            w = None
            self.assertEqual(ln.rest(), b"DONE-a\n")
        finally:
            os.close(r)
            if w is not None:
                os.close(w)

    # ---- measured idle expiry: fake clock, no real sleeps
    IDLE_CTL = "/tmp/hossmuxi-unit-run-1/c"

    def idle_run(self, expire_at, logs=(0, 1), startup_rc=0, ambiguous_at=None, pre_gone=False, startup=3.0):
        """expire_at: seconds after the fake t=0 at which the master disappears (None = never). logs: successive log_count() values."""
        clk = {"t": 0.0}
        seq = list(logs)
        calls = {"exit": 0, "started": 0}
        missing = b"Control socket connect(%s): No such file or directory\r\n" % self.IDLE_CTL.encode()

        def start():
            calls["started"] += 1
            clk["t"] += startup

        def check():
            t = clk["t"]
            if calls["started"] and calls["started"] == 1 and startup_rc and t < startup + 1:
                return startup_rc, b"", b""
            if ambiguous_at is not None and t >= ambiguous_at:
                return 255, b"", b"Control socket connect(x): Connection refused\r\n"
            if expire_at is not None and t >= expire_at:
                return 255, b"", missing
            return 0, b"", b"Master running (pid=4242)\r\n"

        def log_count():
            return seq.pop(0) if len(seq) > 1 else seq[0]

        def sleep(s):
            clk["t"] += s
        r = measure_idle_expiry(self.IDLE_CTL, start, check, log_count, now=lambda: clk["t"], sleep=sleep)
        return r, calls

    def test_idle_expiry_success_summary_is_finite_and_sanitized(self):
        r, calls = self.idle_run(60.0)
        self.assertTrue(r["ok"])
        self.assertTrue(55 <= r["survived_seconds"] < 60 and 58 <= r["expired_after_seconds"] <= 80)
        self.assertEqual((r["inactive_termination_lines"], r["client_requested_shutdown"], r["control_path_absent"]), (1, False, True))
        self.assertEqual(calls["exit"], 0)
        self.assertEqual(set(r) & {"out", "err", "log", "key"}, set())
        json.dumps(r)

    def refused_idle(self, code, *a, **kw):
        with self.assertRaises(MuxError) as cm:
            self.idle_run(*a, **kw)
        self.assertEqual(str(cm.exception), code)

    def test_idle_expiry_early_late_never(self):
        self.refused_idle("idle_expired_early", 40.0)
        self.refused_idle("idle_expired_early", 56.0)           # last successful check is < 55 s after authenticated startup
        self.refused_idle("idle_not_expired_by_80s", None)
        self.refused_idle("idle_not_expired_by_80s", 200.0)

    def test_idle_expiry_late_by_measured_clock(self):
        # first missing observation at 80.5 s, counted from BEFORE the start command (startup time counts against the bound)
        self.refused_idle("idle_expired_late", 79.0, startup=2.5)

    def test_idle_expiry_log_evidence_missing_stale_or_ambiguous(self):
        self.refused_idle("inactive_termination_not_logged", 60.0, logs=(3, 3))      # nothing new (stale line from earlier does not count)
        self.refused_idle("inactive_termination_ambiguous", 60.0, logs=(0, 2))       # more than one new
        self.refused_idle("log_evidence_inconsistent", 60.0, logs=(2, 1))
        r, _ = self.idle_run(60.0, logs=(5, 5, 6))                                    # late-arriving line within the bounded poll
        self.assertTrue(r["ok"])

    def test_idle_expiry_failed_startup_or_ambiguous_check_refused(self):
        self.refused_idle("idle_master_not_authenticated", 60.0, startup_rc=1)
        self.refused_idle("idle_check_ambiguous", 60.0, ambiguous_at=30.0)

    def test_idle_expiry_requires_exact_missing_socket_path(self):
        clk = {"t": 0.0}
        other = b"Control socket connect(/tmp/other/c): No such file or directory\r\n"

        def check():
            if clk["t"] >= 60:
                return 255, b"", other
            return 0, b"", b"Master running (pid=9)\r\n"
        with self.assertRaises(MuxError) as cm:
            measure_idle_expiry(self.IDLE_CTL, lambda: None, check, lambda: 0, now=lambda: clk["t"], sleep=lambda s: clk.__setitem__("t", clk["t"] + s))
        self.assertEqual(str(cm.exception), "idle_check_ambiguous")

    def _fake_clock_run(self, check_fn, start=lambda: None):
        clk = {"t": 0.0}
        r = measure_idle_expiry(self.IDLE_CTL, start, lambda: check_fn(clk), lambda: 0 if clk.get("g") is None else 1,
                                now=lambda: clk["t"], sleep=lambda s: clk.__setitem__("t", clk["t"] + s))
        return r

    def test_idle_expiry_refuses_master_pid_change(self):
        missing = b"Control socket connect(%s): No such file or directory\r\n" % self.IDLE_CTL.encode()

        def check(clk):
            if clk["t"] >= 60:
                return 255, b"", missing
            pid = 4242 if clk["t"] < 30 else 4343          # a replacement master appears mid-way
            return 0, b"", b"Master running (pid=%d)\r\n" % pid
        with self.assertRaises(MuxError) as cm:
            self._fake_clock_run(check)
        self.assertEqual(str(cm.exception), "idle_master_replaced")

    def test_idle_expiry_survival_credited_before_slow_check_not_after(self):
        missing = b"Control socket connect(%s): No such file or directory\r\n" % self.IDLE_CTL.encode()
        state = {"n": 0}

        def check(clk):
            state["n"] += 1
            t_call = clk["t"]
            if state["n"] > 1:
                clk["t"] += 10.0                              # slow response: completes 10 s after it was issued
            if t_call >= 61:
                return 255, b"", missing
            return 0, b"", b"Master running (pid=4242)\r\n"
        # last live check was issued at t=50 (answered at 60): only 50 s of survival is proven, never 60
        with self.assertRaises(MuxError) as cm:
            self._fake_clock_run(check)
        self.assertEqual(str(cm.exception), "idle_expired_early")

    def test_idle_expiry_bytes_inputs_decode_and_socket_missing_stays_raw(self):
        self.assertEqual(master_pid_from(b"", b"Master running (pid=77)\r\n"), 77)
        for bad in ("Master running (pid=1)", None):
            with self.assertRaises(MuxError):
                master_pid_from(b"", bad)
        with self.assertRaises(MuxError):
            master_pid_from(b"", b"nothing")

    def test_bounded_log_count_fails_closed_on_tail_cap(self):
        line = b"x\nterminating inactive connection from user p1\n"
        self.assertEqual(bounded_log_count(line, tail=10), 1)
        full = b"a\n" * 10
        with self.assertRaises(MuxError) as cm:
            bounded_log_count(full, tail=10)
        self.assertEqual(str(cm.exception), "log_evidence_truncated")
        self.assertEqual(bounded_log_count(b"a\n" * 9, tail=10), 0)
        with self.assertRaises(MuxError):
            bounded_log_count(b"x" * (MAX_LOG + 1))
        self.assertIn('"--tail", str(LOG_TAIL)', open(os.path.abspath(__file__)).read())

    def test_count_inactive_is_exact_and_bounded(self):
        line = b"sshd-session[9]: Connection from x\nsshd-session[9]: terminating inactive connection from user p1 10.0.0.2 port 5\r\n"
        self.assertEqual(count_inactive(line), 1)
        self.assertEqual(count_inactive(line + line), 2)
        self.assertEqual(count_inactive(b"terminating inactive connection\n"), 0)
        self.assertEqual(count_inactive(b""), 0)
        for bad in ("text", None):
            with self.assertRaises(MuxError):
                count_inactive(bad)
        with self.assertRaises(MuxError) as cm:
            count_inactive(b"x" * (MAX_LOG + 1))
        self.assertEqual(str(cm.exception), "log_evidence_too_large")

    def test_idle_control_path_is_private_unique_and_bounded(self):
        self.assertEqual(idle_ctl_path("mux-12-34"), "/tmp/hossmuxi-mux-12-34/c")
        for bad in ("", "short", "UPPERCASE1", "../../etc-xx", "a" * 33, "bad/slash1"):
            with self.assertRaises(MuxError):
                idle_ctl_path(bad)
        self.assertNotEqual(idle_ctl_path("mux-12-34"), ctl_path("mux-12-34"))

    def test_idle_cleanup_paths(self):
        ctl = self.IDLE_CTL
        missing = b"Control socket connect(%s): No such file or directory\r\n" % ctl.encode()

        def mk(states, rmdir=(0, b"GONE\n", b"")):
            seq, log = list(states), []

            def run(kind):
                log.append(kind)
                if kind == "rmdir":
                    return rmdir
                if kind == "exit":
                    return 0, b"", b"Exit request sent.\r\n"
                return seq.pop(0) if len(seq) > 1 else seq[0]
            return run, log
        run, log = mk([(255, b"", missing)])                                  # already expired: no exit request ever sent
        self.assertEqual(idle_cleanup(run, ctl, sleep=lambda s: None), {"master_gone": True, "path_gone": True})
        self.assertNotIn("exit", log)
        run, log = mk([(0, b"", b"Master running (pid=1)\r\n"), (255, b"", missing)])   # still up (failure path): exit, verify gone
        idle_cleanup(run, ctl, sleep=lambda s: None)
        self.assertIn("exit", log)
        run, _ = mk([(0, b"", b"Master running (pid=1)\r\n")])
        with self.assertRaises(MuxError) as cm:
            idle_cleanup(run, ctl, sleep=lambda s: None, polls=3)
        self.assertEqual(str(cm.exception), "idle_cleanup_master_not_gone")
        run, _ = mk([(255, b"", missing)], rmdir=(1, b"", b""))
        with self.assertRaises(MuxError) as cm:
            idle_cleanup(run, ctl, sleep=lambda s: None)
        self.assertEqual(str(cm.exception), "idle_cleanup_path_not_gone")

    def test_idle_probe_runs_after_policy_check_before_normal_mux_with_no_sleeps_in_unit_tests(self):
        import inspect
        body = inspect.getsource(MuxRuntime.test_mux_four_channels_one_master_then_replace)
        self.assertLess(body.index("_check_effective_idle_policy"), body.index("measure_idle_expiry"))
        self.assertLess(body.index("measure_idle_expiry"), body.index("orchestrate(self, state)"))
        self.assertIn("_idle_cleanup", body)

    # ---- guarded pilot entry (explicit entrypoint override on the stock image) ----------------------------------------------------------
    def good_inspect(self):
        return json.dumps([GUARDED_ENTRYPOINT]) + GUARDED_SEP + json.dumps(list(GUARDED_ARGS))

    def test_guarded_run_argv_changes_only_the_entrypoint_and_fails_closed(self):
        base = ["docker", "run", "-d", "--name", "n", "--read-only", "IMG"]
        got = guarded_run_argv(base, "IMG")
        self.assertEqual(got[:-7], base[:-1])
        self.assertEqual(got[-7:], ["--entrypoint", GUARDED_ENTRYPOINT, "IMG", "-E", "-s", "-c", GUARDED_CODE])
        self.assertEqual(got.count("IMG"), 1)
        self.assertNotIn("-p", got)                                   # no published host port is added
        for bad in ([], ["docker", "run", "OTHER"], ["docker", "run", "--entrypoint", "x", "IMG"]):
            with self.assertRaises(MuxError) as cm:
                guarded_run_argv(bad, "IMG")
            self.assertEqual(str(cm.exception), "front_argv_unexpected")
        self.assertEqual(base, ["docker", "run", "-d", "--name", "n", "--read-only", "IMG"])       # input untouched

    def test_guarded_code_is_literal_and_reaches_only_the_internal_pilot(self):
        self.assertEqual(GUARDED_CODE.count("_guarded_inet_pilot"), 1)
        for forbidden in ("environ", "getenv", "argv"):
            self.assertNotIn(forbidden, GUARDED_CODE)
        self.assertEqual(GUARDED_ARGS[:3], ("-E", "-s", "-c"))

    def test_guarded_evidence_is_positive_exact_and_fails_closed(self):
        log = b"startup\n" + GUARDED_MARKER + b"\nmore\n"
        r = judge_guarded(self.good_inspect(), log)
        self.assertEqual((r["ok"], r["mode"], r["entrypoint_overridden"], r["default_entry_fallback"]), (True, "guarded_inet_pilot", True, False))
        self.assertEqual((r["outer_budget"], r["inner_budget"]), (1, 1))
        for ins, lg, code in (
                (json.dumps(["/usr/bin/python3", "-E", "-s", "/opt/hoss/hoss_front_entry.py"]) + GUARDED_SEP + "null", log, "guarded_entrypoint_not_overridden"),
                (json.dumps([GUARDED_ENTRYPOINT]) + GUARDED_SEP + "null", log, "guarded_entrypoint_not_overridden"),
                ("garbage", log, "guarded_inspect_malformed"),
                (GUARDED_SEP + GUARDED_SEP, log, "guarded_inspect_malformed"),
                ("{" + GUARDED_SEP + "[", log, "guarded_inspect_malformed"),
                (self.good_inspect(), b"no marker\n", "guarded_marker_missing_or_repeated"),
                (self.good_inspect(), log + GUARDED_MARKER + b"\n", "guarded_marker_missing_or_repeated"),
                (self.good_inspect(), log + GUARDED_FAILED + b": OSError\n", "guarded_pilot_failed"),
                (self.good_inspect(), b"x" * (MAX_LOG + 1), "guarded_log_too_large"),
                (None, log, "guarded_inspect_malformed")):
            with self.assertRaises(MuxError) as cm:
                judge_guarded(ins, lg)
            self.assertEqual(str(cm.exception), code)
        # a marker embedded in another line is not the marker
        with self.assertRaises(MuxError):
            judge_guarded(self.good_inspect(), b"x" + GUARDED_MARKER + b"\n")

    def test_count_renewals_is_a_bounded_lower_bound(self):
        self.assertEqual(count_renewals(b""), 0)
        blob = b"hoss-broker: guarded inet pilot inner lifetime renewed after verified drain (1)\nnoise\n" \
               b"hoss-broker: guarded inet pilot inner lifetime renewed after verified drain (2)\n"
        self.assertEqual(count_renewals(blob), 2)
        with self.assertRaises(MuxError):
            count_renewals(b"x" * (MAX_LOG + 1))

    def test_guarded_entry_is_checked_before_any_measurement_and_stays_stock(self):
        import inspect
        body = inspect.getsource(MuxRuntime.test_mux_four_channels_one_master_then_replace)
        self.assertLess(body.index("_check_guarded_entry"), body.index("_check_effective_idle_policy"))
        self.assertLess(body.index("_record_guarded_renewals"), body.index("_teardown"))
        self.assertIn("guarded", SCOPE)
        self.assertIn("outer=1 inner=1", SCOPE)
        for claim in ("no 8x4 capacity", "no UID bound", "no operator acceptance"):
            self.assertIn(claim, SCOPE)
        cls_src = inspect.getsource(MuxRuntime)
        self.assertIn('cls.ev["context"] = {"stock": True, "instrumented": False}', cls_src)   # exact workflow schema, two keys only
        self.assertIn('cls.ev["pilot"]', cls_src)                                               # override reported separately
        self.assertIn("guarded_log_truncated", cls_src)
        self.assertIn('"--tail", str(tail)', cls_src)

    # ---- saturation / recovery (pure judgement; the runtime phase only collects these inputs) ----
    @staticmethod
    def adm(n, starts):
        return b"hoss-broker: guarded inet pilot admission admitted (%d) starts=%d\n" % (n, starts)

    @staticmethod
    def ref(n, used=1):
        return b"hoss-broker: guarded inet pilot admission refused capacity (%d) starts_unchanged used=%d\n" % (n, used)

    @staticmethod
    def rel(n):
        return b"hoss-broker: guarded inet pilot outer budget released (%d)\n" % n

    def counts(self, a=2, r=0, rl=1, started=0, used=1):
        blob = b"".join(self.adm(i, i) for i in range(1, a + 1)) + b"".join(self.ref(i, used) for i in range(1, r + 1))
        blob += b"".join(self.rel(i) for i in range(1, rl + 1))
        blob += b"".join(b"hoss-broker: guarded inet pilot admission refusal started a worker (%d)\n" % i for i in range(1, started + 1))
        return admission_counts(blob)

    def good_sat(self, **over):
        c0, c1 = self.counts(2, 0, 1), self.counts(2, 1, 1)
        c2, c3 = self.counts(2, 1, 2), self.counts(3, 1, 2)
        a = dict(c0=c0, c1=c1, c2=c2, c3=c3, probe_rc=255, pid_before=7, pid_after=7, incumbent_ok=True, fresh_ok=True)
        a.update(over)
        return a

    def test_saturation_good_run_is_positive_and_sanitized(self):
        r = judge_saturation(**self.good_sat())
        self.assertEqual((r["ok"], r["workers_started_by_refusal"], r["refusals_observed"], r["outer_budget"]), (True, 0, 1, 1))
        self.assertIn("no 8x4", r["scope"])
        self.assertNotIn("pid", json.dumps(r).lower())

    def test_saturation_refuses_missing_or_unproven_refusal_even_when_the_client_failed(self):
        # client failure/timeout alone (no pilot counter) is not evidence
        for rc in (255, 124, 1):
            with self.assertRaises(MuxError) as cm:
                judge_saturation(**self.good_sat(c1=self.counts(2, 0, 1), probe_rc=rc))
            self.assertEqual(str(cm.exception), "refusal_not_positively_evidenced")
        with self.assertRaises(MuxError) as cm:                  # refused, but not at a full outer budget
            judge_saturation(**self.good_sat(c1=self.counts(2, 1, 1, used=0)))
        self.assertEqual(str(cm.exception), "refusal_not_positively_evidenced")
        with self.assertRaises(MuxError) as cm:                  # refusal counted twice / an extra refusal
            judge_saturation(**self.good_sat(c1=self.counts(2, 2, 1)))
        self.assertEqual(str(cm.exception), "refusal_not_positively_evidenced")
        with self.assertRaises(MuxError) as cm:
            judge_saturation(**self.good_sat(probe_rc=0))
        self.assertEqual(str(cm.exception), "second_transport_unexpectedly_succeeded")

    def test_saturation_refuses_unexpected_starts_and_lost_or_changed_incumbent(self):
        with self.assertRaises(MuxError) as cm:
            judge_saturation(**self.good_sat(c1=self.counts(2, 1, 1, started=1)))
        self.assertEqual(str(cm.exception), "refusal_started_a_worker")
        with self.assertRaises(MuxError) as cm:
            judge_saturation(**self.good_sat(c1=self.counts(3, 1, 1)))
        self.assertEqual(str(cm.exception), "unexpected_worker_start_during_refusal")
        with self.assertRaises(MuxError) as cm:
            judge_saturation(**self.good_sat(c1=self.counts(2, 1, 2)))
        self.assertEqual(str(cm.exception), "incumbent_budget_released_during_refusal")
        for over in (dict(pid_after=8), dict(incumbent_ok=False), dict(incumbent_ok=None)):
            with self.assertRaises(MuxError) as cm:
                judge_saturation(**self.good_sat(**over))
            self.assertEqual(str(cm.exception), "incumbent_lost_or_changed")

    def test_saturation_refuses_unproven_drain_and_unproven_fresh_admission(self):
        with self.assertRaises(MuxError) as cm:
            judge_saturation(**self.good_sat(c2=self.counts(2, 1, 1)))              # no release observed
        self.assertEqual(str(cm.exception), "drain_not_positively_evidenced")
        with self.assertRaises(MuxError) as cm:
            judge_saturation(**self.good_sat(fresh_ok=False))
        self.assertEqual(str(cm.exception), "fresh_connection_failed_after_drain")
        with self.assertRaises(MuxError) as cm:                                      # fresh succeeded at the client but no admission counted
            judge_saturation(**self.good_sat(c3=self.counts(2, 1, 2)))
        self.assertEqual(str(cm.exception), "fresh_connection_not_positively_admitted")
        with self.assertRaises(MuxError) as cm:                                      # fresh attempt was itself refused
            judge_saturation(**self.good_sat(c3=self.counts(3, 2, 2)))
        self.assertEqual(str(cm.exception), "fresh_connection_not_positively_admitted")

    def test_admission_counts_fail_closed_on_gaps_duplicates_cap_and_garbage(self):
        self.assertEqual(admission_counts(b"")["admitted"], 0)
        for bad in (self.adm(2, 2),                                # gap (starts at 2)
                    self.adm(1, 1) + self.adm(1, 2),               # duplicate number
                    self.adm(1, 2) + self.adm(2, 1),               # starts going backwards
                    b"".join(self.adm(i, i) for i in range(1, EVENT_CAP + 1)),   # capped log: evidence may be cut off
                    self.rel(2)):
            with self.assertRaises(MuxError):
                admission_counts(bad)
        with self.assertRaises(MuxError):
            admission_counts("not bytes")
        with self.assertRaises(MuxError):
            admission_counts(b"x" * (MAX_LOG + 1))
        # embedded or lookalike lines are not evidence
        blob = b"x" + self.adm(1, 1) + b"hoss-broker: guarded inet pilot admission admitted (1) starts=1 extra\n"
        self.assertEqual(admission_counts(blob)["admitted"], 0)

    def test_second_transport_is_one_bounded_plain_connection_without_command_or_mux(self):
        a = second_transport_argv("CL", "front", "p1", "/keys/k")
        self.assertEqual(a[:4], ["docker", "exec", "CL", "timeout"])
        self.assertIn("ControlPath=none", a)
        self.assertIn("ControlMaster=no", a)
        self.assertNotIn("-M", a)
        self.assertNotIn("-S", a)
        self.assertNotIn("-f", a)
        self.assertEqual(a[-3:], ["--", "p1@front", "true"])
        self.assertIn(str(SAT_PROBE_TIMEOUT), a)
        self.assertLess(SAT_PROBE_TIMEOUT + 8, SAT_IDLE_BUDGET)

    def test_saturation_phase_follows_the_unchanged_mux_sequence_and_reuses_the_master(self):
        import inspect
        t = inspect.getsource(MuxRuntime.test_mux_four_channels_one_master_then_replace)
        self.assertLess(t.index("orchestrate(self, state)"), t.index("_saturation_phase"))
        self.assertLess(t.index("measure_idle_expiry"), t.index("orchestrate(self, state)"))   # idle measurement stays unperturbed
        self.assertLess(t.index("_saturation_phase"), t.index('cls.ev.get("guarded")'))
        self.assertIn('cls.ev["saturation"]', t)
        p = inspect.getsource(MuxRuntime._saturation_phase)
        order = [p.index(x) for x in ("c0 = self._admission_counts()", "second_transport_argv", 'open_channel("f"', "self._teardown()",
                                      "self._start_master()", 'open_channel("g"', "judge_saturation(")]
        self.assertEqual(order, sorted(order))

    # ---- beyond-the-old-ceiling workload (pure judgement over a fake io and fake time; no sleeps, no docker) ----
    class WIo:
        def __init__(self, ren=None, defer=None, fails=()):
            self.n = 0
            self.ren = ren or (lambda n: n)          # renewals visible before the n-th settle
            self.defer = defer or (lambda calls: 0)
            self.fails = list(fails)                 # results consumed per session() call (True/False); default True
            self.calls = 0
            self.settles = 0

        def settle(self):
            self.settles += 1

        def renewals(self):
            return self.ren(self.settles)

        def deferrals(self):
            return self.defer(self.calls)

        def session(self, i):
            self.calls += 1
            return self.fails.pop(0) if self.fails else True

    @staticmethod
    def clock():
        t = [0.0]

        def now():
            return t[0]

        def sleep(s):
            t[0] += s
        return now, sleep

    def test_workload_proves_a_session_after_the_17th_renewal_and_is_bounded(self):
        now, sleep = self.clock()
        io = self.WIo(ren=lambda s: s - 1)           # renewals before session s == s-1: session 18 is the first after 17
        r = run_workload(io, now, sleep)
        self.assertEqual((r["ok"], r["sessions_completed"], r["window_waits"]), (True, 18, 0))
        self.assertLessEqual(r["sessions_completed"], WORKLOAD_MAX)
        self.assertLess(WORKLOAD_MAX + 4, EVENT_CAP)                       # admission lines stay below the evidence cap

    def test_workload_fails_closed_when_the_ceiling_is_not_exceeded(self):
        now, sleep = self.clock()
        with self.assertRaises(MuxError) as cm:
            run_workload(self.WIo(ren=lambda s: min(s - 1, 16)), now, sleep)    # renewals stall at the old ceiling
        self.assertEqual(str(cm.exception), "old_ceiling_not_exceeded")

    def test_workload_waits_once_per_new_window_deferral_boundedly(self):
        now, sleep = self.clock()
        # session 17 is refused (False) and the pilot logged deferral #1: bounded wait, then the retry succeeds
        io = self.WIo(ren=lambda s: s - 1, defer=lambda calls: 1 if calls >= 17 else 0, fails=[True] * 16 + [False, False, True])
        r = run_workload(io, now, sleep)
        self.assertEqual((r["ok"], r["window_waits"]), (True, 1))
        self.assertLessEqual(now(), WORKLOAD_WAIT_MAX + 5 * WORKLOAD_POLL)

    def test_workload_never_waits_without_positive_deferral_evidence_and_retries_are_bounded(self):
        now, sleep = self.clock()
        with self.assertRaises(MuxError) as cm:                          # a failure with no deferral line: one short retry only
            run_workload(self.WIo(fails=[False, False]), now, sleep)
        self.assertEqual(str(cm.exception), "workload_session_failed_without_deferral_evidence")
        self.assertLessEqual(now(), 2.0)
        # a deferral that never clears: the wait is bounded and fails closed
        io = self.WIo(defer=lambda calls: 1 if calls >= 1 else 0, fails=[False] * 100)
        with self.assertRaises(MuxError) as cm:
            run_workload(io, now, sleep)
        self.assertEqual(str(cm.exception), "workload_window_wait_timeout")
        self.assertLessEqual(io.calls, 2 + WORKLOAD_WAIT_MAX // WORKLOAD_POLL + 1)

    def test_workload_overall_deadline(self):
        now, sleep = self.clock()
        io = self.WIo(ren=lambda s: 0)
        orig = io.session

        def slow(i):
            sleep(WORKLOAD_DEADLINE / 2 + 1)
            return orig(i)
        io.session = slow
        with self.assertRaises(MuxError) as cm:
            run_workload(io, now, sleep)
        self.assertEqual(str(cm.exception), "workload_deadline_exceeded")

    def test_deferral_count_and_session_argv_are_bounded_and_exact(self):
        self.assertEqual(count_deferrals(b""), 0)
        blob = b"hoss-broker: guarded inet pilot inner renewal deferred rolling window full (1)\nnoise\n" \
               b"hoss-broker: guarded inet pilot inner renewal deferred rolling window full (2)\n"
        self.assertEqual(count_deferrals(blob), 2)
        with self.assertRaises(MuxError):
            count_deferrals(b"x" * (MAX_LOG + 1))
        a = workload_session_argv("CL", "front", "p1", "/keys/k", 7)
        self.assertIn("ControlPath=none", a)
        self.assertNotIn("-M", a)
        self.assertEqual(a[-3:], ["--", "p1@front", "echo WL-7; id -un"])
        self.assertEqual(workload_expected(7), b"WL-7\nop1\n")

    def test_workload_phase_follows_saturation_with_verified_drain_and_separate_evidence(self):
        import inspect
        t = inspect.getsource(MuxRuntime.test_mux_four_channels_one_master_then_replace)
        self.assertLess(t.index("_saturation_phase"), t.index("_workload_phase"))
        self.assertLess(t.index("_workload_phase"), t.index('cls.ev.get("guarded")'))
        self.assertIn('cls.ev["workload"]', t)
        p = inspect.getsource(MuxRuntime._workload_phase)
        self.assertLess(p.index("self._teardown()"), p.index("run_workload(self)"))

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
