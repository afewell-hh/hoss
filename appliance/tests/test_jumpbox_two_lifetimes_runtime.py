"""#83 TWO-LIFETIME private runtime experiment (INSTRUMENTED-IMAGE, component-only, separately opt-in, UNRUN by the implementer: no docker in the
agent job; the lead runs it on a disposable Linux runner).

    cd appliance/tests && HOSS_LIFETIMES_RUNTIME=1 [HOSS_LIFETIMES_RUN_ID=<unique id>] [HOSS_LIFETIMES_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] \
        python3 -m unittest -v test_jumpbox_two_lifetimes_runtime.TwoLifetimesRuntime.test_two_lifetimes

Default path is inert (skipped unless HOSS_LIFETIMES_RUNTIME=1). The original compatibility diagnostic (test_jumpbox_inetd_runtime) is NOT changed
and keeps its own release condition; its failed result (the poisoned reservation of the first worker stays live and held) is preserved here as a
SEPARATE fact ("original_compat") even when the second, independent client succeeds through a fresh lifetime.

Question: with ONE front instance, ONE broker, ONE fixture listener (internal Docker network only; no host port), ONE selector, ONE relay
admission and ONE SharedAdmission(1) -- all unchanged between the two clients -- can the broker serve a first client (op2) and, after exactly ONE
fixture-only transition of ONLY its collector/table to a fresh one-slot lifetime, a second independent client (op1)?
Transition rule (evaluated by the instrumented broker BETWEEN polls, never inside one; never an exit code as permission; no inner release is
faked or emitted; the original table stays held/failed): the first client's success is verified HOST-SIDE (exact `id -un` output op2, rc 0, exactly
one start) and only then signalled through a private root-only fixture file inside the front container (never a network command), tied to the run
id. The broker transitions once, only if ALL of: that signal is valid; the captured first task's exact trusted collection (failed_worker_cleanup_observed
on the original live poisoned reservation, worker_failed/clean, eof); the relay done and admission attribution (ro/ra) positive; the outer
SharedAdmission returned to zero; all broker work drained; the stable endpoint identities unchanged. Diagnostic callbacks are rebound to the new
table. Anything incomplete or uncertain: no transition (fail closed; the host reports a fixed reason). No retries after an admitted operation; at
most two starts; no restart. Not claimed: capacity, UID/idle policy, production bytes, installed behaviour, Flatcar/k3s. Benign `id -un` only.
"""
import json
import os
import subprocess
import time
import unittest

import test_jumpbox_inetd_runtime as I
import test_jumpbox_front_runtime as F
import test_jumpbox_limits_runtime as L

ON = os.environ.get("HOSS_LIFETIMES_RUNTIME") == "1"
RUN_ID_ENV = "HOSS_LIFETIMES_RUN_ID"
EVIDENCE_ENV = "HOSS_LIFETIMES_EVIDENCE"
LT_PATH = "/run/hoss/lifetimes-evidence"
SIG_PATH = "/run/hoss/lifetimes-go"
MAX_STARTS = 2
MAX_LT_RECORD = 512
MAX_LT_RECORDS = 8
FIRST_TIMEOUT = 40
SETTLE = 20
SCOPE = "instrumented-image component-only (two collector lifetimes on one broker); not production bytes; not installed"
T1_KEYS = ("held", "live", "fc", "poisoned", "wf", "cl")
T1_OK = {"held": 1, "live": 1, "fc": 1, "poisoned": 1, "wf": 1, "cl": 1}
T2_OK = {"held": 0, "pending": 0, "pids": 0}


def signal_bytes(run_id):
    return b"ok op2 1 " + run_id.encode() + b"\n"


# ----------------------------------------------------------------------------------------------------------- instrumented broker edit
def tx_lines(run_id, lt_path=LT_PATH, sig_path=SIG_PATH, owner_uid=0):
    """Fixture-only lines appended (before the attach call) to the existing instrumented AUX replacement. They only add a once-only collector/table
    transition performed between polls; every other behaviour of the inetd diagnostic instrumentation is untouched."""
    return (
        # the stream is attached BEFORE this block (see lifetimes_edits), so _ident() never sees an unattached stream
        "_LT_PATH, _SIG_PATH, _SIG_EXP, _SIG_UID = %r, %r, %r, %d" % (lt_path, sig_path, signal_bytes(run_id), owner_uid),
        "_lt_fd = os.open(_LT_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)   # DIAGNOSTIC (root, fixture only)",
        "_tx = {'done': False, 'bad': os.path.lexists(_SIG_PATH)}   # a signal that exists before the first start is never honoured",
        "def _lt(rec):",
        "    try:",
        "        os.write(_lt_fd, (json.dumps(rec, separators=(',', ':')) + '\\n').encode())",
        "    except Exception:",
        "        pass",
        "def _ident():",
        "    return (b.sel, b.listener, b.listener.fileno(), b.adm, b._stream, b._stream.fileno(), b._stream.getsockname(), b._stream_adm, b._stream_starter)",
        "_id0 = _ident()",
        "def _sig_ok():",
        "    try:",
        "        _fd = os.open(_SIG_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)",
        "    except OSError:",
        "        return False",
        "    try:",
        "        _s = os.fstat(_fd)",
        "        if not (stat.S_ISREG(_s.st_mode) and _s.st_uid == _SIG_UID and (_s.st_mode & 0o077) == 0 and _s.st_size == len(_SIG_EXP)):",
        "            return False",
        "        return os.read(_fd, 128) == _SIG_EXP",
        "    except OSError:",
        "        return False",
        "    finally:",
        "        os.close(_fd)",
        "def _t1f(_t, _r):",
        "    return {'held': _t.held(), 'live': 1 if _t.is_live(_r) is True else 0, 'fc': 1 if _t.failed_worker_cleanup_observed(_r) is True else 0, "
        "'poisoned': 1 if _r.poisoned is not None else 0, 'wf': 1 if _r.outcome == 'worker_failed' else 0, 'cl': 1 if _r.cleanup == 'clean' else 0}",
        "def _tx_try():",
        "    nonlocal _tb, _tr0, _eof0, _ex0, _lost0",
        "    if _tx['done'] or _tx['bad']:",
        "        return",
        "    try:",
        "        if _st.get('n') != 1 or _st.get('open') is not True or not _sig_ok():",
        "            return",
        "        _o = _cyc.get('o')",
        "        _t, _r = _o[1], _o[2]",
        "        _z = _ob.snapshot()",
        "        _ready = (_cyc_ok(_o) and _t is b.collector.table and _r is _st.get('res') and _t.held() == 1 and _t.is_live(_r) is True "
        "and _t.failed_worker_cleanup_observed(_r) is True and _r.poisoned is not None and _r.outcome == 'worker_failed' and _r.cleanup == 'clean' "
        "and _cn.get('fc') == 1 and _cn.get('tr') == 1 and _cn.get('trc') == 1 and _cn.get('eof') == 0 and _cn.get('lost') == 0 "
        "and _cn.get('ro') == 1 and _cn.get('ra') == 1 and _cn.get('oc') == 1 and _cn.get('oz') == 1 "
        "and _cn.get('sx') == 'worker_failed' and _cn.get('ex') == 'nonzero' and _cn.get('pz') == 'abnormal_exit' and _adm['cnt'] == 1 and _adm['amb'] is False and _qz() == 1 and _ob.used() == 0 and _sk(_z) "
        "and _z['used'] == 0 and _z['pending'] == 0 and _z['active'] == 0 and _z['cleanup'] == 0 and _z['held'] == 0 "
        "and b.collector.pending() == 0 and b.collector.pids() == [] and _ident() == _id0)",
        "        if _ready is not True:",
        "            return",
        "        _nt = ConnectionReservations(1)",
        "        _nc = SupervisorCollector(_nt)",
        "        if not (_nt is not _t and _nc is not b.collector and _nt.held() == 0 and _nc.pending() == 0 and _nc.pids() == []):",
        "            _tx['bad'] = True",
        "            return",
        "        _pre = _t1f(_t, _r)",
        "        _tx['done'] = True   # once only, whatever happens next",
        "        _st['open'] = False   # the original cycle is CLOSED without any release record: its reservation stays held and failed",
        "        _tb = _nt",
        "        _tr0, _eof0, _ex0, _lost0 = _nt.terminal_report, _nt.channel_eof, _nt.supervisor_exit, _nt.supervisor_lost",
        "        _nt.terminal_report, _nt.channel_eof, _nt.supervisor_exit, _nt.supervisor_lost = _tr, _eof, _ex, _lost   # rebound to the NEW table",
        "        b.collector = _nc   # the ONLY transition: broker, listener, selector, relay admission and SharedAdmission are unchanged",
        "        _lt({'v': 1, 'event': 'transition', 'n': 1, 'count': 1, 't1': _pre, 't1b': _t1f(_t, _r), "
        "'t2': {'held': _nt.held(), 'pending': _nc.pending(), 'pids': len(_nc.pids())}, 'outer_used': _ob.used(), "
        "'stable': 1 if _ident() == _id0 else 0})",
        "    except Exception:",
        "        _tx['bad'] = True",
        "_poll1 = b.poll",
        "def _poll2(timeout=0.1):",
        "    _poll1(timeout)",
        "    _tx_try()   # between completed polls only",
        "b.poll = _poll2",
        "_lt({'v': 1, 'event': 'ready', 'n': 0})",
    )


def lifetimes_edits(run_id, **kw):
    lines = list(I._AUX_LINES)
    attach = lines.pop()
    assert attach.startswith("b._candidate_stream_attach_inet(")
    # attach exactly once, FIRST: tx_lines captures the endpoint identity (b._stream.fileno()) and so needs the attached stream
    rep = ("\n" + " " * 8).join(lines + [attach] + list(tx_lines(run_id, **kw)))
    return [(I.ANCHOR_AUX, rep), (I.ANCHOR_WS, I.WS_REPLACEMENT), (I.ANCHOR_RUN, I.RUN_REPLACEMENT)]


def instrumented_text(run_id, **kw):
    with open(os.path.join(I.JB, "hoss_broker.py"), encoding="utf-8") as fh:
        return I.instrument(fh.read(), lifetimes_edits(run_id, **kw))


# ----------------------------------------------------------------------------------------------------------- strict host-side evidence
def _int(v, lo=0, hi=1000):
    return type(v) is int and lo <= v <= hi


def parse_lt_record(line):
    if len(line) > MAX_LT_RECORD:
        raise I.EvidenceError("lt_record_too_large")
    r, bad = None, False
    try:
        r = json.loads(line, object_pairs_hook=I._no_dups)
    except (ValueError, UnicodeDecodeError, RecursionError):
        bad = True
    if bad or not isinstance(r, dict) or type(r.get("v")) is not int or r["v"] != 1:
        raise I.EvidenceError("lt_record_malformed")
    ev = r.get("event")
    if ev == "ready":
        if set(r) != {"v", "event", "n"} or type(r["n"]) is not int or r["n"] != 0:
            raise I.EvidenceError("lt_record_schema")
    elif ev == "transition":
        if set(r) != {"v", "event", "n", "count", "t1", "t1b", "t2", "outer_used", "stable"}:
            raise I.EvidenceError("lt_record_schema")
        for k in ("n", "count", "outer_used", "stable"):
            if not _int(r[k]):
                raise I.EvidenceError("lt_record_schema")
        for k in ("t1", "t1b"):
            if not (isinstance(r[k], dict) and set(r[k]) == set(T1_KEYS) and all(_int(r[k][x]) for x in T1_KEYS)):
                raise I.EvidenceError("lt_record_schema")
        if not (isinstance(r["t2"], dict) and set(r["t2"]) == set(T2_OK) and all(_int(r["t2"][x]) for x in T2_OK)):
            raise I.EvidenceError("lt_record_schema")
    else:
        raise I.EvidenceError("lt_record_schema")
    return r


def parse_lt(blob):
    if not isinstance(blob, bytes):
        raise I.EvidenceError("lifetime_evidence_missing")
    if len(blob) > MAX_LT_RECORD * MAX_LT_RECORDS:
        raise I.EvidenceError("lifetime_evidence_too_large")
    if not blob:
        return []
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        raise I.EvidenceError("lifetime_evidence_malformed") from None
    if not text.endswith("\n"):
        raise I.EvidenceError("lifetime_evidence_truncated")
    lines = text.split("\n")[:-1]
    if len(lines) > MAX_LT_RECORDS:
        raise I.EvidenceError("lifetime_evidence_too_many_records")
    return [parse_lt_record(l) for l in lines]


def check_transition(t):
    if t["n"] != 1 or t["count"] != 1:
        raise I.EvidenceError("transition_not_once")
    if t["t1"] != T1_OK:
        raise I.EvidenceError("transition_original_not_exact_failed_cleanup")
    if t["t1b"] != T1_OK:
        raise I.EvidenceError("transition_original_changed")
    if t["t2"] != T2_OK:
        raise I.EvidenceError("transition_new_lifetime_not_fresh")
    if t["outer_used"] != 0:
        raise I.EvidenceError("transition_outer_budget_not_zero")
    if t["stable"] != 1:
        raise I.EvidenceError("transition_endpoint_not_stable")


def analyze_lifetimes(recs, lt):
    """recs: strict starter/released records of the broker evidence file; lt: strict lifetime records (or None = unreadable).
    Returns a bounded summary or raises EvidenceError(code). Cap: two starts; at most one transition, only after an UNRELEASED first lifetime."""
    if lt is None:
        raise I.EvidenceError("lifetime_evidence_missing")
    if recs is None:
        raise I.EvidenceError("evidence_missing")
    readys = [r for r in lt if r["event"] == "ready"]
    trans = [r for r in lt if r["event"] == "transition"]
    if len(readys) != 1 or lt[0]["event"] != "ready":
        raise I.EvidenceError("lifetime_ready_missing_or_repeated")
    if len(trans) > 1:
        raise I.EvidenceError("transition_repeated")
    starts, released, openn = {}, set(), None
    for r in recs:
        if r["event"] == "starter":
            n = r["n"]
            if n > MAX_STARTS:
                raise I.EvidenceError("extra_start")
            if n != len(starts) + 1:
                raise I.EvidenceError("sequence_gap")
            if r["held"] != 1:
                raise I.EvidenceError("starter_without_reservation_held")
            if r["pending"] != 0:
                raise I.EvidenceError("starter_pending_not_zero")
            if openn is not None and not (n == 2 and openn == 1 and trans):
                raise I.EvidenceError("starter_while_slot_unreleased")
            starts[n], openn = r, n
        else:
            if openn is None or r["n"] != openn:
                raise I.EvidenceError("release_without_starter")
            if r["held"] != 0 or r["pending"] != 0:
                raise I.EvidenceError("release_not_clean")
            released.add(openn)
            openn = None
    if trans:
        if 1 not in starts or 1 in released:
            raise I.EvidenceError("transition_without_unreleased_first_start")
        check_transition(trans[0])
    if 2 in starts and 1 not in released and not trans:
        raise I.EvidenceError("second_start_without_transition")
    compat = "clean_release" if 1 in released else ("failed_held" if trans else ("unresolved" if 1 in starts else "no_start"))
    return {"starts": len(starts), "transitions": len(trans), "released": sorted(released), "open": openn, "original_compat": compat}


def classify_client(rc, out, err, expect):
    """One completed client attempt -> fixed code; exact operator output required. Raw bytes are never returned."""
    if rc == 0:
        return "ok" if out.strip() == expect else "unexpected_output"
    return L.classify_attempt(rc, out, err)[0]


def lifetime_view(diag, n):
    """Per-lifetime outer/inner state of connection n from the sanitized diag summary (booleans/fixed names only), or None."""
    if not isinstance(diag, dict) or diag.get("status") != "ok":
        return None
    for c in diag.get("connections", []):
        if c.get("n") == n:
            return {k: c.get(k) for k in ("held", "pending", "ex", "sx", "pz", "worker", "fc", "ro", "ra", "oc", "oz", "qz", "tr", "trc", "eof")}
    return None


def collected(v):
    """Exact collection of a lifetime from its sanitized view (the diagnostic's own observations; nothing inferred)."""
    if v is None:
        return False
    if v["held"] == 0:
        return v["pending"] == 0 and v["ex"] == "zero" and v["trc"] is True and v["pz"] == "none"
    # production shape: a complete terminal report (tr, trc) is delivered at EOF; channel_eof fires ONLY for a MISSING frame, so eof must be False
    return (v["held"] == 1 and v["pending"] == 0 and v["fc"] is True and v["tr"] is True and v["trc"] is True and v["eof"] is False
            and v["ro"] is True and v["ra"] is True and v["oc"] is True and v["oz"] is True and v["sx"] == "worker_failed"
            and v["ex"] == "nonzero" and v["pz"] == "abnormal_exit")


# ----------------------------------------------------------------------------------------------------------- the experiment
@unittest.skipUnless(ON, "set HOSS_LIFETIMES_RUNTIME=1 (needs docker, ssh-keygen)")
class TwoLifetimesRuntime(I.InetdRuntime):
    """Reuses the owned inetd/limits/front fixture (ownership preflight, strict evidence, bounded cleanup, pinned images, internal network)."""
    __unittest_skip__ = False
    RUN_PREFIX = "lifetimes-"
    EVIDENCE_ENV = EVIDENCE_ENV
    SCOPE = SCOPE

    @classmethod
    def _new_run_id(cls):
        v = os.environ.get(RUN_ID_ENV)
        cls.run_id_source = "env" if v else "generated"
        return v if v else "lifetimes-%d-%d" % (os.getpid(), int(time.time()))

    @classmethod
    def _preflight(cls):
        L.LimitsRuntime._preflight.__func__(cls)
        cls.ev["diagnostic"]["inetd_runtime_sha256"] = F.sha(I.__file__)
        cls.ev["diagnostic"]["lifetimes_runtime_sha256"] = F.sha(os.path.abspath(__file__))

    @classmethod
    def _patch_context(cls, ctx):
        try:
            cls.ev["context"] = I.patch_context_dir(ctx, {"hoss_broker.py": lifetimes_edits(cls.run_id)})
        except I.PatchError as e:
            cls.ev["context"] = {"ok": False, "reason": str(e)}
            raise
        c = cls.ev["context"]
        cls.ev["broker"] = {"original_sha256": c["original"]["hoss_broker.py"], "instrumented_sha256": c["instrumented"]["hoss_broker.py"]}
        cls.ev["claims"] = "two collector lifetimes on one broker; instrumented image; component-only; not installed; no capacity/UID/idle claim"

    # no front session is admitted by readiness: only container/marker/backend-sshd facts (a session would consume one of the two starts)
    def _await_ready(self):
        cls = type(self)
        end, res = time.monotonic() + L.READY_BUDGET, {"outcome": "timeout", "attempts": 0}
        while True:
            res["attempts"] += 1
            try:
                st = F.sh("docker", "inspect", "--format", "{{.State.Status}}", cls.front, timeout=30)
                running = st.returncode == 0 and st.stdout.strip() == b"running"
                lt = self._lt() if running else None
                ready = bool(lt) and any(r["event"] == "ready" for r in lt)
                ks = F.sh("docker", "exec", cls.cl, "ssh-keyscan", "-T", "3", "-p", "2200", "-t", "ed25519", cls.be, timeout=20)
                backend = ks.returncode == 0 and b"ssh-ed25519" in ks.stdout
                if running and ready and backend:
                    res["outcome"] = "success"
                    break
            except (OSError, subprocess.SubprocessError, I.EvidenceError):
                pass
            if time.monotonic() >= end:
                break
            time.sleep(1)
        cls.ev["readiness"] = res
        self.assertEqual(res["outcome"], "success", "front listener marker / backend sshd not ready (no client session was used)")

    def _lt(self):
        r = F.sh("docker", "exec", type(self).front, "cat", LT_PATH, timeout=30)
        return parse_lt(r.stdout) if r.returncode == 0 else None

    def _signal(self):
        r = subprocess.run(["docker", "exec", "-i", type(self).front, "sh", "-c", "set -C; umask 077; cat > '%s'" % SIG_PATH],
                           input=signal_bytes(type(self).run_id), capture_output=True, timeout=30)
        return r.returncode == 0

    def _client(self, n, operator):
        try:
            r = self.ssh(n, "id -un", timeout=FIRST_TIMEOUT)
            return classify_client(r.returncode, r.stdout, r.stderr, operator)
        except subprocess.TimeoutExpired:
            return "timeout"
        except (OSError, subprocess.SubprocessError):
            return "exec_error"

    def _fail(self, reason, msg):
        e = type(self).ev.get("lifetimes")
        base = e if isinstance(e, dict) else {}
        base.update({"ok": False, "reason": reason, "diag": self._diag()})
        type(self).ev["lifetimes"] = base
        self._record_log()
        self.fail(msg)

    def test_two_lifetimes(self):
        try:
            self._case()
        except Exception:
            e = type(self).ev.get("lifetimes")
            if isinstance(e, dict) and "diag" not in e:
                e["diag"] = self._diag()
            if "front_log" not in type(self).ev:
                self._record_log()
            raise

    def _wait(self, pred, budget):
        end = time.monotonic() + budget
        while True:
            v = pred()
            if v:
                return v
            if time.monotonic() >= end:
                return None
            time.sleep(0.5)

    def _state(self):
        recs, lt = self._events(), self._lt()
        return analyze_lifetimes(recs, lt), lt

    def _case(self):
        cls = type(self)
        ev = cls.ev["lifetimes"] = {"ok": False, "reason": "not_completed", "starts_cap": MAX_STARTS}
        cls.ev["source_files"] = {f: F.sha(os.path.join(I.JB, f)) for f in F.SRC_FILES}
        started = self._started_at()
        if started is None:
            self._fail("front_not_running", "front is not running after readiness")
        # 1. first independent client: a real benign `id -un` as op2; exactly ONE attempt, never retried
        code = self._client(2, b"op2")
        ev["clients"] = {"first": {"operator": "op2", "outcome": code}}
        if code != "ok":
            self._fail("first_" + code, "the op2 session failed (category %s); nothing was retried" % code)
        try:
            summ, _ = self._state()
        except I.EvidenceError as e:
            self._fail(str(e), "broker evidence refused: %s" % e)
        if summ["starts"] != 1:
            self._fail("start_count_not_one", "exactly one start was expected after the first client")
        # 2. host-side verified success -> private fixture-only signal tied to this run (no network command)
        if not self._signal():
            self._fail("signal_not_written", "the fixture-only signal could not be written")

        # 3. wait for the broker's own exact-collection-gated transition (or a clean release, which needs none)
        def settled():
            s, lt = self._state()
            return (s, lt) if (s["transitions"] == 1 or 1 in s["released"]) else None
        try:
            got = self._wait(settled, SETTLE)
        except I.EvidenceError as e:
            self._fail(str(e), "broker evidence refused: %s" % e)
        if got is None:
            self._fail("no_transition_after_success", "no collection-gated transition or clean release was recorded")
        summ, lt = got
        ev["original_compat"] = {"result": summ["original_compat"], "first_released": 1 in summ["released"]}
        # 4. second independent client through the SAME front/endpoint: a real benign `id -un` as op1; no retry
        code = self._client(1, b"op1")
        ev["clients"]["second"] = {"operator": "op1", "outcome": code}
        if code != "ok":
            self._fail("second_" + code, "the op1 session failed (category %s); nothing was retried" % code)

        def second_done():
            s, _ = self._state()
            if s["starts"] != 2:
                return None
            v = lifetime_view(self._diag(), 2)
            return (s, v) if (2 in s["released"] or collected(v)) else None
        try:
            fin = self._wait(second_done, SETTLE)
            summ, lt = self._state()
        except I.EvidenceError as e:
            self._fail(str(e), "broker evidence refused: %s" % e)
        if fin is None:
            self._fail("second_not_collected", "the second lifetime's exact collection was not observed")
        _, v2 = fin
        diag = self._diag()
        v1 = lifetime_view(diag, 1)
        if summ["starts"] != 2 or summ["transitions"] > 1:
            self._fail("start_or_transition_count", "unexpected start/transition count")
        if self._started_at() != started:
            self._fail("front_restarted", "the front restarted during the run")
        ev.update({"ok": True, "starts": summ["starts"], "transitions": summ["transitions"], "restart": False, "stable_endpoint": True,
                   "lifetimes": [{"n": 1, "table": "original", "view": v1, "released": 1 in summ["released"]},
                                 {"n": 2, "table": "fresh" if summ["transitions"] else "original", "view": v2, "released": 2 in summ["released"]}],
                   "operator_attribution": {"1": "op2", "2": "op1"}, "diag": diag, "reason": "ok"})
        self._record_log()


for _n in dir(I.InetdRuntime):
    if _n.startswith("test_") and _n != "test_two_lifetimes" and callable(getattr(I.InetdRuntime, _n)):
        setattr(TwoLifetimesRuntime, _n, None)

if __name__ == "__main__":
    unittest.main()
