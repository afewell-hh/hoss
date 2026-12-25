"""#83 candidate-inetd-starter COMPATIBILITY diagnostic (INSTRUMENTED-IMAGE, component-only, separately opt-in, UNRUN by the implementer:
no docker in the agent job; the lead runs it).

    cd appliance/tests && HOSS_INETD_RUNTIME=1 [HOSS_INETD_RUN_ID=<unique id>] [HOSS_INETD_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] \
        python3 -m unittest -v test_jumpbox_inetd_runtime.InetdRuntime.test_inetd_compatibility

Question answered (positively only, nothing negative is probed): does the ACTUAL Broker._candidate_inetd_starter() worker (supervisor +
stdio worker + limits + fixed execve of the stock pinned `sshd -i -e -f <front config>`), driven by the real Broker.poll() stream intake,
a real SupervisorCollector and ONE reservation slot, serve a real benign `id -un` as op2 and, on a NEW connection to the same front without
a restart, a real benign `id -un` as op1; and does each connection hold the reservation while the starter runs and release it cleanly
(clean terminal report + exact reap) afterwards?

Scope. Everything reuses the existing owned FrontRuntime fixture through LimitsRuntime's ownership preflight (unique run id, exact names and
label, cleanup armed only after the full preflight, strict evidence, bounded cleanup and absence verification). The front image is built
from an INSTRUMENTED COPY of the build context in which ONLY the copied hoss_broker.py differs (three exact-once guarded edits); the
repository files and the default fixtures are never modified:
  1. the AF_UNIX-only check of Broker._stream_attach also accepts an AF_INET stream socket (so a TCP listener can feed the real intake);
  2. in main_front the authentication-sshd start is REPLACED by a fixture-only TCP listener on 0.0.0.0:2200 inside the INTERNAL Docker
     network (no host mapping, no published port), an explicit SupervisorCollector(ConnectionReservations(1)), the actual
     _candidate_inetd_starter() wrapped only to record evidence, and a poll() wrapper that records the release; the reservation, report and
     reap semantics are the library's own and are not touched;
  3. the fixture listener is closed when the broker's run loop ends.
Staging, the control/path checks, PID 1, the transport limits, the sshd config, the image pins, confinement and the relay are unchanged.
Evidence recorded by the broker (root-only 0600 file on the control volume), plain integers and enumerated names only (v=1):
  {"v":1,"event":"starter"|"released","n":<connection number>,"held":<reservations held>,"pending":<supervisors not yet collected>}.
A starter record must show held==1 (the reservation was taken BEFORE the starter) and pending==0; the matching released record must show held==0
and pending==0 (clean terminal report + reap done). Raw output, logs, keys, peer data and arbitrary commands never enter evidence or errors.
Not claimed: capacity, recovery, UID/idle policy, negative behaviour, an unchanged (production-bytes) image, installed behaviour, Flatcar/k3s.
"""
import hashlib
import json
import os
import re
import subprocess
import time
import unittest

from helpers import ROOT
import test_jumpbox_front_runtime as F
import test_jumpbox_limits_runtime as L

JB = os.path.join(ROOT, "jumpbox", "image")
ON = os.environ.get("HOSS_INETD_RUNTIME") == "1"
RUN_ID_ENV = "HOSS_INETD_RUN_ID"
EVIDENCE_ENV = "HOSS_INETD_EVIDENCE"
EVIDENCE_PATH = "/run/hoss/inetd-evidence"
VERSION = 1
KEYS = {"v", "event", "n", "held", "pending"}
EVENTS = ("starter", "released")
MAX_RECORD = 128
MAX_RECORDS = 400
MAX_BLOB = MAX_RECORD * MAX_RECORDS
SCOPE = "instrumented-image component-only (candidate inetd starter compatibility); not production bytes; not installed"
INTENDED_CHANGED = ("hoss_broker.py",)
SETTLE = 20           # seconds to wait for a release record after a completed benign session
SECOND_TIMEOUT = 40   # one benign op1 session

ANCHOR_STREAM = "s.family != socket.AF_UNIX or s.type != socket.SOCK_STREAM"
ANCHOR_AUX = "b.start_aux(FRONT_SSHD, pre=limits_pre(OP_NPROC, OP_NOFILE))"
ANCHOR_RUN = "    b.run()\n    return 70\n"

STREAM_REPLACEMENT = "s.family not in (socket.AF_UNIX, socket.AF_INET) or s.type != socket.SOCK_STREAM"
_AUX_LINES = (
    "_ev_fd = os.open(%r, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)   # DIAGNOSTIC (root, fixture only)" % EVIDENCE_PATH,
    "_lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # DIAGNOSTIC: fixture-only internal listener, replaces the authentication sshd",
    "_lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
    "_lsn.bind(('0.0.0.0', 2200))",
    "_lsn.listen(1)",
    "b.collector = SupervisorCollector(ConnectionReservations(1))",
    "_inner = _candidate_inetd_starter()",
    "_st = {'n': 0, 'open': False}",
    "def _ev(event):",
    "    os.write(_ev_fd, (json.dumps({'v': 1, 'event': event, 'n': _st['n'], 'held': b.collector.table.held(), "
    "'pending': b.collector.pending()}) + '\\n').encode())",
    "def _starter(res, conn, report):",
    "    _st['n'] += 1",
    "    _st['open'] = True",
    "    _ev('starter')",
    "    return _inner(res, conn, report)",
    "_poll0 = b.poll",
    "def _poll(timeout=0.1):",
    "    _poll0(timeout)",
    "    if _st['open'] and b.collector.table.held() == 0:",
    "        _st['open'] = False",
    "        _ev('released')",
    "b.poll = _poll",
    "b._stream_attach(_lsn, _starter)",
)
AUX_REPLACEMENT = ("\n" + " " * 8).join(_AUX_LINES)
RUN_REPLACEMENT = "    try:\n        b.run()\n    finally:\n        _lsn.close()   # DIAGNOSTIC: the fixture listener never outlives the run loop\n    return 70\n"


class PatchError(Exception):
    pass


class EvidenceError(Exception):
    """Fixed reason code only; never raw data."""


def instrument(text, edits):
    """edits: [(anchor, replacement)]. Every anchor must occur EXACTLY once in the ORIGINAL text, and an edit may not introduce another
    edit's anchor; otherwise the patch is refused."""
    for anchor, _ in edits:
        if text.count(anchor) != 1:
            raise PatchError("anchor_not_unique")
    out = text
    for anchor, new in edits:
        out = out.replace(anchor, new, 1)
    for anchor, _ in edits:
        if out.count(anchor) > 1:
            raise PatchError("anchor_reintroduced")
    return out


def broker_edits():
    return [(ANCHOR_STREAM, STREAM_REPLACEMENT), (ANCHOR_AUX, AUX_REPLACEMENT), (ANCHOR_RUN, RUN_REPLACEMENT)]


def instrumented_broker_text():
    with open(os.path.join(JB, "hoss_broker.py"), encoding="utf-8") as fh:
        return instrument(fh.read(), broker_edits())


def patch_context_dir(ctx, edits_map=None):
    """Instrument the COPIED build context. Refuses unless the context is exactly the six production copies beforehand and exactly
    hoss_broker.py differs afterwards (and the result compiles). Returns the full per-file original/instrumented hashes."""
    edits_map = edits_map or {"hoss_broker.py": broker_edits()}
    prod = {L.ctx_name(f): F.sha(os.path.join(JB, f)) for f in F.SRC_FILES}
    before = L.ctx_hashes(ctx)
    if sorted(before) != sorted(prod):
        raise PatchError("context_file_set")
    if before != prod:
        raise PatchError("context_not_production_copy")
    for fn, edits in edits_map.items():
        if fn not in before:
            raise PatchError("unknown_context_file")
        p = os.path.join(ctx, fn)
        with open(p, encoding="utf-8") as fh:
            orig = fh.read()
        new = instrument(orig, edits)
        try:
            compile(new, fn, "exec")
        except SyntaxError:
            raise PatchError("instrumented_source_does_not_compile") from None
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(new)
    after = L.ctx_hashes(ctx)
    changed = sorted(n for n in after if after[n] != before[n])
    if changed != sorted(INTENDED_CHANGED):
        raise PatchError("unintended_context_change")
    return {"ok": True, "original": before, "instrumented": after, "changed": changed,
            "original_context_sha256": L.ctx_digest(before), "instrumented_context_sha256": L.ctx_digest(after)}


# ---------------------------------------------------------------------------------------------------- strict broker-side evidence
def _no_dups(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d


def parse_record(line):
    if len(line) > MAX_RECORD:
        raise EvidenceError("record_too_large")
    r, bad = None, False
    try:
        r = json.loads(line, object_pairs_hook=_no_dups)
    except (ValueError, UnicodeDecodeError, RecursionError):
        bad = True
    if bad:
        raise EvidenceError("record_malformed")
    if not isinstance(r, dict) or set(r) != KEYS or r["event"] not in EVENTS \
            or any(type(r[k]) is not int or not 0 <= r[k] <= 1000 for k in ("n", "held", "pending")):
        raise EvidenceError("record_schema")
    if type(r["v"]) is not int or r["v"] != VERSION:
        raise EvidenceError("record_version")
    return r


def parse_events(blob):
    """Whole evidence file -> list of strict records (possibly empty). Anything unexpected is refused with a fixed code."""
    if not isinstance(blob, bytes):
        raise EvidenceError("evidence_missing")
    if len(blob) > MAX_BLOB:
        raise EvidenceError("evidence_too_large")
    if not blob:
        return []
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise EvidenceError("evidence_malformed")
    if not text.endswith("\n"):
        raise EvidenceError("evidence_truncated")
    lines = text.split("\n")[:-1]
    if len(lines) > MAX_RECORDS:
        raise EvidenceError("evidence_too_many_records")
    return [parse_record(l) for l in lines]


def analyze(recs):
    """Strict alternation for ONE slot: starter(n, held==1, pending==0) then released(n, held==0, pending==0); n = 1,2,3...
    Returns (complete_cycles, open_connection_bool). A violated rule raises EvidenceError(code)."""
    complete, openn = 0, None
    for r in recs:
        if r["event"] == "starter":
            if openn is not None:
                raise EvidenceError("starter_while_slot_unreleased")
            if r["n"] != complete + 1:
                raise EvidenceError("sequence_gap")
            if r["held"] != 1:
                raise EvidenceError("starter_without_reservation_held")
            if r["pending"] != 0:
                raise EvidenceError("starter_pending_not_zero")
            openn = r["n"]
        else:
            if openn is None or r["n"] != openn:
                raise EvidenceError("release_without_starter")
            if r["held"] != 0 or r["pending"] != 0:
                raise EvidenceError("release_not_clean")
            complete, openn = complete + 1, None
    return complete, openn is not None


def classify_second(rc, out, err):
    """One completed op1 attempt -> fixed code. Raw bytes are never returned."""
    if rc == 0:
        return "ok" if out.strip() == b"op1" else "unexpected_output"
    return L.classify_attempt(rc, out, err)[0]


@unittest.skipUnless(ON, "set HOSS_INETD_RUNTIME=1 (needs docker, ssh-keygen)")
class InetdRuntime(L.LimitsRuntime):
    """Reuses the owned limits/front fixture (ownership preflight, strict evidence, bounded cleanup). Only the compatibility test runs."""
    __unittest_skip__ = False            # parent opt-ins must not leak into this separately opted-in class
    RUN_PREFIX = "inetd-"
    EVIDENCE_ENV = EVIDENCE_ENV
    SCOPE = SCOPE

    @classmethod
    def _new_run_id(cls):
        v = os.environ.get(RUN_ID_ENV)
        cls.run_id_source = "env" if v else "generated"
        return v if v else "inetd-%d-%d" % (os.getpid(), int(time.time()))

    @classmethod
    def _preflight(cls):
        super()._preflight()             # ownership preflight; arms cleanup ONLY after every check succeeded
        cls.ev["diagnostic"]["inetd_runtime_sha256"] = F.sha(os.path.abspath(__file__))

    @classmethod
    def _patch_context(cls, ctx):
        try:
            cls.ev["context"] = patch_context_dir(ctx)
        except PatchError as e:
            cls.ev["context"] = {"ok": False, "reason": str(e)}      # fixed codes only
            raise
        c = cls.ev["context"]
        cls.ev["broker"] = {"original_sha256": c["original"]["hoss_broker.py"], "instrumented_sha256": c["instrumented"]["hoss_broker.py"]}
        cls.ev["claims"] = "candidate inetd starter positive compatibility; instrumented image; component-only; not installed; no capacity/recovery/UID/idle claim"

    # ------------------------------------------------------------------------------------------------------------------------------
    def _await_ready(self):
        """Real benign `id -un` as op2 through the real front, same bounds as the limits fixture; sanitized summary only."""
        cls = type(self)
        front, be = cls.front, cls.be

        def probe():
            r = self.ssh(2, "id -un", timeout=L.READY_ATTEMPT_TIMEOUT)
            return r.returncode, r.stdout, r.stderr

        def status(name):
            r = F.sh("docker", "inspect", "--format", "{{.State.Status}}", name, timeout=30)
            return r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else None

        def exit_info():
            r = F.sh("docker", "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", front, timeout=30)
            return r.stdout if r.returncode == 0 else None

        def startup_log():
            r = F.sh("docker", "logs", "--tail", "40", front, timeout=30)
            return (r.stderr + r.stdout)[:L.MAX_LOG] if r.returncode == 0 else None

        res = L.run_readiness(probe, lambda: status(front), lambda: status(be), lambda: None, now=time.monotonic, sleep=time.sleep,
                              budget=L.READY_BUDGET, step=L.READY_STEP, front_info=exit_info, front_log=startup_log)
        cls.ev["readiness"] = res
        self.assertTrue(res["outcome"] == "success", "front/backend did not become ready (sanitized readiness summary in evidence)")

    def _started_at(self):
        r = F.sh("docker", "inspect", "--format", "{{.State.Status}} {{.State.StartedAt}}", type(self).front, timeout=30)
        v = r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else ""
        return v if re.fullmatch(r"running [0-9TZ:.+-]{10,40}", v) else None

    def _events(self):
        r = F.sh("docker", "exec", type(self).front, "cat", EVIDENCE_PATH, timeout=30)
        if r.returncode != 0:
            return None
        return parse_events(r.stdout)

    def _wait_cycles(self, want, budget):
        """Poll the broker-side evidence until `want` complete cycles with no open connection (strict analysis every time)."""
        end = time.monotonic() + budget
        while True:
            recs = self._events()
            if recs is not None:
                done, openc = analyze(recs)
                if done >= want and not openc:
                    return done
            if time.monotonic() >= end:
                return None
            time.sleep(0.5)

    def _fail(self, reason, msg):
        type(self).ev["inetd"] = {"ok": False, "reason": reason}
        self.fail(msg)                                              # fixed text only

    def test_inetd_compatibility(self):
        cls = type(self)
        cls.ev["inetd"] = {"ok": False, "reason": "not_completed"}
        cls.ev["source_files"] = {f: F.sha(os.path.join(JB, f)) for f in F.SRC_FILES}
        started = self._started_at()
        if started is None:
            self._fail("front_not_running", "front is not running after readiness")
        # readiness (setUp) was a real op2 session through the candidate starter: its cycle must complete cleanly first
        try:
            first = self._wait_cycles(1, SETTLE)
        except EvidenceError as e:
            self._fail(str(e), "broker evidence refused: %s" % e)
        if first is None:
            self._fail("no_release_after_readiness", "no clean release recorded after the op2 readiness session")
        # a NEW connection to the same front, no restart: real benign `id -un` as op1
        try:
            r = self.ssh(1, "id -un", timeout=SECOND_TIMEOUT)
            code = classify_second(r.returncode, r.stdout, r.stderr)
        except subprocess.TimeoutExpired:
            code = "timeout"
        except (OSError, subprocess.SubprocessError):
            code = "exec_error"
        if code != "ok":
            self._fail("second_" + code, "the op1 session failed (category %s)" % code)
        try:
            total = self._wait_cycles(first + 1, SETTLE)
            recs = self._events()
            done, openc = analyze(recs) if recs is not None else (0, True)
        except EvidenceError as e:
            self._fail(str(e), "broker evidence refused: %s" % e)
        if total is None or openc or done < first + 1:
            self._fail("no_release_after_second", "no clean release recorded after the op1 session")
        if self._started_at() != started:
            self._fail("front_restarted", "the front restarted during the run")
        cls.ev["inetd"] = {"ok": True, "sessions": {"readiness": "op2", "second": "op1"}, "cycles": done,
                           "reservation_held_at_starter": True, "clean_release_and_collection": True, "restart": False}


# Only the compatibility test belongs to this class: disable every inherited case here (parents are untouched).
for _n in dir(L.LimitsRuntime):
    if _n.startswith("test_") and callable(getattr(L.LimitsRuntime, _n)):
        setattr(InetdRuntime, _n, None)


if __name__ == "__main__":
    unittest.main()
