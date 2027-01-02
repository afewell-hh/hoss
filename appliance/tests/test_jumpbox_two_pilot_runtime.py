"""#83 TEST-ONLY diagnostic for the disabled two-connection pilot (UNRUN by the implementer: no docker in the agent job; the lead runs it).

    cd appliance/tests && HOSS_TWOPILOT_RUNTIME=1 [HOSS_TWOPILOT_EVIDENCE=/path/ev.json] [HOSS_TWOPILOT_RUN_ID=<unique 8-32 chars [a-z0-9-]>] \
        [GITHUB_SHA=<sha>] python3 -m unittest -v test_jumpbox_two_pilot_runtime.TwoPilotRuntime      # needs docker + ssh-keygen

ONE bounded case on the STOCK front image, reached only through the explicit entrypoint override of hoss_front_entry._guarded_inet_two_pilot
(no environment/CLI/config switch, no rewritten source). Two independent authenticated fixture connections are held open with benign sessions;
the pilot's own log must show its marker once and EXACTLY two admissions; a third, separate transport must be refused by the pilot ("starts
unchanged") while both originals stay usable; after both are drained a fresh session must succeed (exactly one more admission).
Front cgroup task counts (root monitors included) are read at baseline / load / refusal / recovery from `docker stats --no-stream` of the
OWNED container (read-only metadata: pids.current). They are SAMPLES, never true peaks, and are labelled so; if they cannot be read or are
implausible the run fails closed.

Not claimed: capacity, placement, UID/idle/watchdog policy, production bytes, installed behaviour, Flatcar/k3s. Everything is an ephemeral
`--internal` fixture owned by this run (inherited LimitsRuntime preflight/unique-run-id cleanup arming): no host port, no external network,
no new privileges, no real credentials, no retries. Evidence: counts, booleans and fixed reason codes only; never keys or raw ssh output.
"""
import inspect
import json
import os
import re
import subprocess
import time
import unittest

import test_jumpbox_front_runtime as F
import test_jumpbox_limits_runtime as L
import test_jumpbox_mux_runtime as M

ON = os.environ.get("HOSS_TWOPILOT_RUNTIME") == "1"
RUN_ID_ENV = "HOSS_TWOPILOT_RUN_ID"
SCOPE = ("stock front image bytes, guarded internal PID1 two-connection pilot via explicit entrypoint override (outer=2, inner=1 each; "
         "NOT a production sizing decision); admission/refusal/recovery + sampled cgroup task counts only; no placement/capacity claim, "
         "no UID/idle/watchdog claim, no production credit; not installed")
GUARDED_ENTRYPOINT = "/usr/bin/python3"
GUARDED_CODE = "import sys; sys.path.insert(0, '/opt/hoss'); import hoss_front_entry; sys.exit(hoss_front_entry._guarded_inet_two_pilot())"
GUARDED_ARGS = ("-E", "-s", "-c", GUARDED_CODE)
GUARDED_SEP = "@@"
MARKER = b"hoss-broker: guarded inet two-connection pilot active (single listener 2200; lifetimes=2 outer=2 inner=1 each; no authentication sshd)"
FAILED_PREFIX = b"hoss-broker: guarded inet two-connection pilot failed"
ADM_RE = re.compile(rb"hoss-broker: guarded inet two-connection pilot admission admitted starts=([0-9]{1,3})")
REF_RE = re.compile(rb"hoss-broker: guarded inet two-connection pilot admission refused capacity \(([0-9]{1,3})\) starts_unchanged")
EVENT_CAP = 32                 # must equal hoss_front_entry.PILOT_EVENT_CAP: reaching it means older lines may be missing
LOG_TAIL = 20000
MAX_LOG = 8 * 1024 * 1024
PIDS_LIMIT = 256               # the front's --pids-limit in the stock fixture argv
SAMPLES = 3
SAMPLE_GAP = 0.5
DRAIN_POLLS = 30               # x0.5 s, must exceed STABLE_READS
STABLE_READS = 5               # consecutive readings, each at or below the idle baseline's sampled max, before a drain counts as verified
READY_POLLS = 60               # x1 s passive readiness budget (log/inspect reads only: no SSH request, no admission)
COUNT_POLLS = 5                # x1 s
SAMPLING_LIMITS = ("discrete docker-stats readings about 0.5 s apart; a burst shorter than the gap can be missed, a reading can lag the cgroup, "
                   "so 'stable' means STABLE_READS consecutive sampled readings at or below the baseline sampled max, never continuous proof")
THIRD_TIMEOUT = 12
HOLD_TIMEOUT = 40
USER_A, USER_B, USER_THIRD, USER_FRESH = 1, 2, 1, 1
PHASES = ("baseline", "load", "refusal", "recovery")


class TwoPilotError(Exception):
    """Message is always a fixed reason code: never raw ssh/docker output."""


# ------------------------------------------------------------------------------------------------------------ pure logic (unit tested)
def _lines(blob):
    if not isinstance(blob, (bytes, bytearray)):
        return []
    return bytes(blob).replace(b"\r\n", b"\n").split(b"\n")


def two_pilot_run_argv(base, image):
    """The stock `docker run` argv with ONLY the entrypoint overridden. Fails closed if the base does not end with the image."""
    base = list(base)
    if not base or base[-1] != image or "--entrypoint" in base:
        raise TwoPilotError("front_argv_unexpected")
    return base[:-1] + ["--entrypoint", GUARDED_ENTRYPOINT, image] + list(GUARDED_ARGS)


def judge_entry(inspect_text, log_blob):
    """Positive evidence that THIS front runs the two-connection pilot (exact override + marker exactly once, no failure line)."""
    if type(inspect_text) is not str or inspect_text.count(GUARDED_SEP) != 1:
        raise TwoPilotError("entry_inspect_malformed")
    ep, cmd = inspect_text.strip().split(GUARDED_SEP)
    try:
        ep, cmd = json.loads(ep), json.loads(cmd)
    except ValueError:
        raise TwoPilotError("entry_inspect_malformed")
    if ep != [GUARDED_ENTRYPOINT] or cmd != list(GUARDED_ARGS):
        raise TwoPilotError("two_pilot_entrypoint_not_overridden")
    if not isinstance(log_blob, (bytes, bytearray)) or len(log_blob) > MAX_LOG:
        raise TwoPilotError("entry_log_invalid")
    if FAILED_PREFIX in log_blob:
        raise TwoPilotError("two_pilot_failed")
    if _lines(log_blob).count(MARKER) != 1:
        raise TwoPilotError("two_pilot_marker_missing_or_repeated")
    return {"ok": True, "mode": "guarded_inet_two_pilot", "entrypoint_overridden": True, "default_entry_fallback": False,
            "marker_count": 1, "lifetimes": 2, "outer_budget": 2, "inner_budget_each": 1}


def admission_counts(blob):
    """Cumulative pilot evidence. admitted lines must carry starts=1..n and refused lines (k)=1..n, in order, no gap/repeat/cap."""
    if not isinstance(blob, (bytes, bytearray)):
        raise TwoPilotError("admission_evidence_invalid")
    if len(blob) > MAX_LOG:
        raise TwoPilotError("admission_evidence_too_large")
    adm, ref = [], []
    for l in _lines(blob):
        m = ADM_RE.fullmatch(l)
        if m:
            adm.append(int(m.group(1)))
            continue
        m = REF_RE.fullmatch(l)
        if m:
            ref.append(int(m.group(1)))
    for seq in (adm, ref):
        if seq != list(range(1, len(seq) + 1)) or len(seq) >= EVENT_CAP:
            raise TwoPilotError("admission_evidence_gap_or_capped")
    return {"admitted": len(adm), "refused": len(ref), "last_start_count": adm[-1] if adm else 0}


def parse_pids(text):
    """`docker stats --format {{.PIDs}}`: exactly one decimal integer. 0 / '--' / anything else is 'evidence unavailable' (fail closed)."""
    if type(text) is not str:
        raise TwoPilotError("task_evidence_unavailable")
    t = text.strip()
    if not re.fullmatch(r"[0-9]{1,5}", t):
        raise TwoPilotError("task_evidence_unavailable")
    n = int(t)
    if n < 1:                                  # the PID-1 broker alone is one task: zero means the cgroup counter was not read
        raise TwoPilotError("task_evidence_unavailable")
    if n > PIDS_LIMIT:
        raise TwoPilotError("task_count_implausible")
    return n


def judge_owner(inspect_text, run_id, known_id=None):
    """Owned, running, same container as before. inspect_text = `<id>@@<label value>@@<running>`."""
    if type(inspect_text) is not str or inspect_text.strip().count(GUARDED_SEP) != 2:
        raise TwoPilotError("owner_inspect_malformed")
    cid, label, running = inspect_text.strip().split(GUARDED_SEP)
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise TwoPilotError("owner_inspect_malformed")
    if label != run_id:
        raise TwoPilotError("front_not_owned_by_this_run")
    if running != "true":
        raise TwoPilotError("front_not_running")
    if known_id is not None and cid != known_id:
        raise TwoPilotError("front_container_changed")
    return cid


def sample_phase(read, n=SAMPLES, sleep=time.sleep, gap=SAMPLE_GAP):
    """n discrete readings. These are SAMPLES: sampled_max is the largest value observed, never claimed to be the true peak."""
    vals = []
    for i in range(n):
        vals.append(read())
        if i + 1 < n:
            sleep(gap)
    return {"samples": vals, "sampled_min": min(vals), "sampled_max": max(vals), "last": vals[-1], "kind": "samples_not_true_peaks"}


def judge_tasks(t):
    """t: phase -> sample_phase dict. Presence of every phase, sane values, then the relationships. No capacity threshold is invented."""
    for p in PHASES:
        s = t.get(p)
        if not isinstance(s, dict) or not isinstance(s.get("samples"), list) or len(s["samples"]) != SAMPLES:
            raise TwoPilotError("task_evidence_incomplete")
        if any(type(v) is not int or v < 1 or v > PIDS_LIMIT for v in s["samples"]):
            raise TwoPilotError("task_count_implausible")
    b, l, r, c = (t[p] for p in PHASES)
    if not l["sampled_min"] > b["sampled_max"]:
        raise TwoPilotError("load_tasks_not_above_baseline")
    if r["sampled_max"] > l["sampled_max"]:
        raise TwoPilotError("refusal_grew_tasks")
    if not c["last"] < l["sampled_min"]:
        raise TwoPilotError("recovery_tasks_not_below_load")
    if c["sampled_max"] > b["sampled_max"]:                                # every recovery reading back at the idle baseline, not merely below load
        raise TwoPilotError("recovery_tasks_not_at_baseline")
    return {"ok": True, "kind": "samples_not_true_peaks", "includes_root_monitors": True, "source": "docker stats pids.current of the owned front",
            "baseline_max": b["sampled_max"], "load_min": l["sampled_min"], "load_max": l["sampled_max"], "refusal_max": r["sampled_max"],
            "recovery_last": c["last"], "recovery_max": c["sampled_max"], "recovery_minus_baseline": c["last"] - b["last"],
            "pids_limit": PIDS_LIMIT, "limits": SAMPLING_LIMITS}


def expected_hold(tag, user):
    return ("UP-%s\nop%d\nDONE-%s\n" % (tag, user, tag)).encode()


def expected_fresh():
    return b"FRESH\nop1\n"


def judge_case(c_hold, c_refused, c_drained, c_fresh, third_rc, alive_after_refusal, holds, fresh):
    """c_hold: counts with both holds up; c_refused: after the third transport; c_drained: after both completed; c_fresh: after the fresh
    session. holds: [(rc, out)] for a,b. fresh: (rc, out). A client failure/timeout is NEVER evidence of refusal: only the pilot's counters."""
    if c_hold["admitted"] != 2 or c_hold["last_start_count"] != 2 or c_hold["refused"] != 0:
        raise TwoPilotError("exactly_two_admissions_not_evidenced")
    if third_rc == 0:
        raise TwoPilotError("third_transport_unexpectedly_succeeded")
    if c_refused["refused"] != c_hold["refused"] + 1:
        raise TwoPilotError("refusal_not_positively_evidenced")
    if c_refused["admitted"] != c_hold["admitted"] or c_refused["last_start_count"] != c_hold["last_start_count"]:
        raise TwoPilotError("start_during_refusal")
    if alive_after_refusal != [True, True]:
        raise TwoPilotError("original_lost_during_refusal")
    exp = [expected_hold("a", USER_A), expected_hold("b", USER_B)]
    if len(holds) != 2 or any(h[0] != 0 or h[1] != e for h, e in zip(holds, exp)):
        raise TwoPilotError("original_not_usable_or_inexact")
    if c_drained["admitted"] != c_refused["admitted"] or c_drained["refused"] != c_refused["refused"]:
        raise TwoPilotError("count_changed_during_drain")
    if fresh[0] != 0 or fresh[1] != expected_fresh():
        raise TwoPilotError("fresh_session_failed_after_drain")
    if c_fresh["admitted"] != c_drained["admitted"] + 1 or c_fresh["last_start_count"] != c_drained["last_start_count"] + 1 \
            or c_fresh["refused"] != c_drained["refused"]:
        raise TwoPilotError("fresh_session_not_positively_admitted")
    return {"ok": True, "outer_budget": 2, "admissions_under_load": 2, "third_transport_refused": True, "refusals_observed": 1,
            "starts_unchanged_across_refusal": True, "originals_alive_and_exact": True, "fresh_after_drain": True,
            "fresh_admitted_once": True, "total_starts": c_fresh["last_start_count"],
            "scope": "two-connection pilot; no activation, no capacity/placement claim"}


def settled(io, ready, polls=COUNT_POLLS):
    """Bounded re-read of the pilot's own counters until ready(c); the last reading is returned either way and judged by the caller."""
    c = io.counts()
    for _ in range(polls):
        if ready(c):
            break
        io.sleep(1.0)
        c = io.counts()
    return c


def await_pilot_ready(io, polls=READY_POLLS):
    """PASSIVE readiness of the owned pilot: owned+running container (every poll), the exact override, the pilot marker exactly once and ZERO
    prior admissions/refusals, all from read-only inspect/log reads. No SSH/relayed request is ever made, so readiness cannot add an admission
    and no counter is rebased. Only a not-yet-printed marker is retried (bounded); every other problem fails at once with a fixed code."""
    for _ in range(polls):
        io.owner()
        blob = io.logs()
        if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_LOG:
            raise TwoPilotError("entry_log_invalid")
        if FAILED_PREFIX in blob:
            raise TwoPilotError("two_pilot_failed")
        n = _lines(blob).count(MARKER)
        if n > 1:
            raise TwoPilotError("two_pilot_marker_missing_or_repeated")
        if n == 1:
            entry = judge_entry(io.entry_inspect(), blob)
            c = admission_counts(blob)
            if c["admitted"] or c["refused"]:
                raise TwoPilotError("prior_admissions_or_refusals_present")
            return {"ok": True, "kind": "passive_owned_pilot_marker", "ssh_probe": False, "marker_count": entry["marker_count"],
                    "prior_admitted": 0, "prior_refused": 0}
        io.sleep(1.0)
    raise TwoPilotError("two_pilot_ready_timeout")


def wait_stable_idle(io, ceiling, rec, polls=DRAIN_POLLS, need=STABLE_READS):
    """Return to the idle baseline must be STABLE: `need` consecutive readings each <= ceiling (the baseline sampled max). Any reading above the
    ceiling resets the streak, so a persistent residual or a transient dip that does not hold never passes. rec is filled in place (partial
    readings survive a failure). Sampling limits apply: see SAMPLING_LIMITS."""
    readings = []
    rec.update({"ceiling": ceiling, "need": need, "readings": readings, "stable": False, "streak": 0, "kind": "samples_not_continuous"})
    streak = 0
    for _ in range(polls):
        v = io.pids()
        readings.append(v)
        streak = streak + 1 if v <= ceiling else 0
        rec["streak"] = streak
        if streak >= need:
            rec["stable"] = True
            return rec
        io.sleep(0.5)
    raise TwoPilotError("drain_not_verified")


def run_case(io, state):
    """The whole case over an io object (real fixture or deterministic fake). Every client action happens ONCE (no retry). The caller owns
    cleanup of anything registered in state["holds"] (it is registered the moment it is opened)."""
    t = state.setdefault("tasks", {})
    state["holds"] = []
    drain = state.setdefault("drain", {})
    c0 = io.counts()                                                           # nothing may have been admitted/refused before the case starts
    if c0["admitted"] or c0["refused"] or c0["last_start_count"]:
        raise TwoPilotError("prior_admissions_or_refusals_present")
    t["baseline"] = sample_phase(io.pids, sleep=io.sleep)
    a = io.open_hold(USER_A, "a")
    state["holds"].append(a)
    b = io.open_hold(USER_B, "b")
    state["holds"].append(b)
    c_hold = settled(io, lambda c: c["admitted"] >= 2)
    state["counts_hold"] = c_hold
    t["load"] = sample_phase(io.pids, sleep=io.sleep)
    if not t["load"]["sampled_min"] > t["baseline"]["sampled_max"]:        # fail fast: workers must be visible in the owned cgroup
        raise TwoPilotError("load_tasks_not_above_baseline")
    third_rc = io.third_transport()
    c_ref = settled(io, lambda c: c["refused"] >= c_hold["refused"] + 1)
    t["refusal"] = sample_phase(io.pids, sleep=io.sleep)
    alive = [io.alive(a), io.alive(b)]
    holds = [io.finish_hold(a), io.finish_hold(b)]
    base_max = t["baseline"]["sampled_max"]
    wait_stable_idle(io, base_max, drain.setdefault("before_fresh", {}))
    c_dr = io.counts()
    fresh = io.fresh(USER_FRESH)
    wait_stable_idle(io, base_max, drain.setdefault("after_fresh", {}))
    t["recovery"] = sample_phase(io.pids, sleep=io.sleep)
    c_fresh = settled(io, lambda c: c["admitted"] >= c_dr["admitted"] + 1)
    res = judge_case(c_hold, c_ref, c_dr, c_fresh, third_rc, alive, holds, fresh)
    res["tasks"] = judge_tasks(t)
    res["tasks"]["samples"] = {p: list(t[p]["samples"]) for p in PHASES}      # the four actual sanitized sample arrays
    res["drain"] = drain
    res["counts"] = {"hold": c_hold, "after_refusal": c_ref, "after_drain": c_dr, "after_fresh": c_fresh}
    return res


# ------------------------------------------------------------------------------------------------------------------------ live fixture
@unittest.skipUnless(ON, "set HOSS_TWOPILOT_RUNTIME=1 (needs docker, ssh-keygen)")
class TwoPilotRuntime(L.LimitsRuntime):
    __unittest_skip__ = False            # parents' opt-in flags must not leak into this separately opted-in class
    RUN_PREFIX = "twopilot-"
    EVIDENCE_ENV = "HOSS_TWOPILOT_EVIDENCE"
    STRICT_EVIDENCE = True
    SCOPE = SCOPE
    CLEANUP_ARMED = False                # armed only by the inherited preflight succeeding
    sleep = staticmethod(time.sleep)

    @classmethod
    def _new_run_id(cls):
        v = os.environ.get(RUN_ID_ENV)
        cls.run_id_source = "env" if v else "generated"
        return v if v else "twopilot-%d-%d" % (os.getpid(), int(time.time()))

    @classmethod
    def _preflight(cls):
        super()._preflight()
        cls.ev["diagnostic"]["two_pilot_runtime_sha256"] = F.sha(os.path.abspath(__file__))

    @classmethod
    def _patch_context(cls, ctx):
        cls.ev["context"] = {"stock": True, "instrumented": False}
        cls.ev["pilot"] = {"entry": "guarded_inet_two_pilot_via_explicit_entrypoint_override", "pilot_scope": "outer=2 inner=1 each"}

    @classmethod
    def _front_run_argv(cls):
        return two_pilot_run_argv(super()._front_run_argv(), cls.image)

    def _await_ready(self):
        """PASSIVE: read-only owned-container inspect + log reads only. The default readiness (a real relayed `id` as p2) would itself be an
        admission and would corrupt the exactly-two evidence, so it is deliberately NOT used."""
        cls = type(self)
        try:
            cls.ev["pilot_ready"] = await_pilot_ready(self)
        except TwoPilotError as e:
            cls.ev["pilot_ready"] = {"ok": False, "reason": str(e), "kind": "passive_owned_pilot_marker", "ssh_probe": False}
            self.fail("two-connection pilot not passively ready: %s" % e)

    # io interface of await_pilot_ready()
    def owner(self):
        return self._owner()

    def logs(self):
        return self._logs()

    def entry_inspect(self):
        cls = type(self)
        try:
            r = self._sh(["docker", "inspect", "--format", "{{json .Config.Entrypoint}}%s{{json .Config.Cmd}}" % GUARDED_SEP, cls.front])
        except subprocess.TimeoutExpired:
            raise TwoPilotError("entry_inspect_timeout")
        if r.returncode != 0:
            raise TwoPilotError("entry_inspect_failed")
        return r.stdout.decode("utf-8", "replace")

    # -- read-only owned-container metadata
    def _sh(self, argv, timeout=30):
        return F.sh(*argv, timeout=timeout)

    def _logs(self):
        r = self._sh(["docker", "logs", "--tail", str(LOG_TAIL), type(self).front], timeout=60)
        if r.returncode != 0:
            raise TwoPilotError("log_read_failed")
        blob = r.stdout + r.stderr
        if len(_lines(blob)) - (1 if blob.endswith(b"\n") else 0) >= LOG_TAIL:
            raise TwoPilotError("log_truncated")
        return blob

    def _owner(self):
        cls = type(self)
        fmt = "{{.Id}}%s{{index .Config.Labels \"hossjb-front\"}}%s{{.State.Running}}" % (GUARDED_SEP, GUARDED_SEP)
        try:
            r = self._sh(["docker", "inspect", "--format", fmt, cls.front])
        except subprocess.TimeoutExpired:
            raise TwoPilotError("owner_inspect_timeout")
        if r.returncode != 0:
            raise TwoPilotError("owner_inspect_failed")
        cid = judge_owner(r.stdout.decode("utf-8", "replace"), cls.run_id, getattr(self, "front_id", None))
        self.front_id = cid
        return cid

    def _check_entry(self):
        cls = type(self)
        cls.ev["guarded"] = judge_entry(self.entry_inspect(), self._logs())

    # -- io interface of run_case()
    def pids(self):
        cid = self._owner()                                   # owned, running and the same container on EVERY reading
        try:
            r = self._sh(["docker", "stats", "--no-stream", "--format", "{{.PIDs}}", cid], timeout=45)
        except subprocess.TimeoutExpired:
            raise TwoPilotError("task_evidence_unavailable")
        if r.returncode != 0:
            raise TwoPilotError("task_evidence_unavailable")
        return parse_pids(r.stdout.decode("utf-8", "replace"))

    def counts(self):
        return admission_counts(self._logs())

    def open_hold(self, user, tag):
        p = subprocess.Popen(self.sshargv(user, "echo UP-%s; id -un; read x; echo DONE-%s" % (tag, tag), interactive=True),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.holds_open.append(p)                             # registered immediately: cleanup reaps it on every path
        ln = M.Lines(p.stdout.fileno())
        try:
            head = ln.line(HOLD_TIMEOUT) + ln.line(HOLD_TIMEOUT)
        except Exception:
            raise TwoPilotError("hold_not_ready")
        if head != ("UP-%s\nop%d\n" % (tag, user)).encode():
            raise TwoPilotError("hold_not_ready_as_expected_identity")
        return {"proc": p, "lines": ln, "head": head, "tag": tag}

    def alive(self, h):
        return h["proc"].poll() is None

    def finish_hold(self, h):
        p = h["proc"]
        try:
            p.stdin.write(b"go\n")
            p.stdin.close()
            rc = p.wait(30)
        except (OSError, subprocess.TimeoutExpired):
            M.reap(p)
            raise TwoPilotError("hold_close_failed")
        return rc, h["head"] + h["lines"].rest()

    def third_transport(self):
        cls = type(self)
        argv = M.second_transport_argv(cls.cl, cls.front, "p%d" % USER_THIRD, "/keys/c%d" % (20000 + USER_THIRD))
        try:
            return self._sh(argv, timeout=THIRD_TIMEOUT + 15).returncode
        except subprocess.TimeoutExpired:
            return 124                                        # never evidence of refusal: only the pilot's counters are

    def fresh(self, user):
        try:
            r = self._sh(self.sshargv(user, "echo FRESH; id -un"), timeout=40)
        except subprocess.TimeoutExpired:
            return 124, b""
        return r.returncode, r.stdout

    def _reap_holds(self):
        for p in list(getattr(self, "holds_open", [])):
            try:
                if p.stdin is not None and not p.stdin.closed:
                    p.stdin.close()                           # graceful first: lets the session finish and the slot drain
            except OSError:
                pass
            M.reap(p)

    def test_two_pilot_admission_refusal_recovery_and_tasks(self):
        cls = type(self)
        self.holds_open = []
        self.front_id = getattr(self, "front_id", None)       # keep the identity pinned by passive readiness: same container throughout
        self.addCleanup(self._reap_holds)
        state = {}
        try:
            self._owner()
            self._check_entry()
        except TwoPilotError as e:
            cls.ev["guarded"] = {"ok": False, "reason": str(e)}
            self.fail("two-connection pilot entry not positively evidenced: %s" % e)
        try:
            cls.ev["two_pilot"] = run_case(self, state)
        except TwoPilotError as e:                            # the ORIGINAL failure is recorded; partial sampled tasks are kept honestly
            cls.ev["two_pilot"] = {"ok": False, "reason": str(e), "tasks_sampled_so_far": state.get("tasks", {}),
                                   "counts_hold": state.get("counts_hold"), "drain_partial": state.get("drain", {}),
                                   "limits": SAMPLING_LIMITS}
            self.fail("two-connection pilot case failed: %s" % e)
        g = cls.ev.get("guarded")
        self.assertTrue(isinstance(g, dict) and g.get("ok") is True and g.get("mode") == "guarded_inet_two_pilot", "guarded evidence missing")


# Inherited cases are not part of this diagnostic: disable them in THIS class only (parents untouched).
for _n in dir(L.LimitsRuntime):
    if _n.startswith("test_") and _n not in TwoPilotRuntime.__dict__:
        setattr(TwoPilotRuntime, _n, None)


# ------------------------------------------------------------------------------------------------------------- always-on unit coverage
BASE_ARGV = ["docker", "run", "-d", "--name", "f", "--read-only", "img"]
RID = "twopilot-1-2"
CID = "a" * 64


def _log(admitted=0, refused=0, marker=True):
    lines = [MARKER] if marker else []
    lines += [b"hoss-broker: guarded inet two-connection pilot admission admitted starts=%d" % i for i in range(1, admitted + 1)]
    lines += [b"hoss-broker: guarded inet two-connection pilot admission refused capacity (%d) starts_unchanged" % i for i in range(1, refused + 1)]
    return b"\n".join(lines) + b"\n"


def _tasks(base=(10, 10, 10), load=(14, 14, 14), ref=(14, 14, 14), rec=(10, 10, 10)):
    return {p: sample_phase(iter(v).__next__, sleep=lambda *_: None) for p, v in zip(PHASES, (base, load, ref, rec))}


class FakeIO:
    """Deterministic stand-in following the pilot's rules. Knobs inject partial failures; everything is recorded."""

    def __init__(self, **kw):
        self.k, self.log, self.admitted, self.refused, self.third_calls, self.fresh_calls = kw, [], 0, 0, 0, 0
        self.open, self.finished, self.phase_tasks = [], [], {"idle": 10, "load": 14}
        self.state = "idle"
        self.admitted = kw.get("prior_admitted", 0)          # an admission made BEFORE the case (e.g. by a readiness probe)
        self.refused = kw.get("prior_refused", 0)
        self.after_finish_reads = 0
        self.pid_reads = 0

    def sleep(self, _):
        pass

    def pids(self):
        self.pid_reads += 1
        if self.k.get("pids_fail"):
            raise TwoPilotError("task_evidence_unavailable")
        if self.k.get("pids_flat"):
            return 10
        if self.state == "drained_stuck":
            return 14
        if len(self.open) >= 2 and not self.finished:
            return 14
        if self.finished:
            self.after_finish_reads += 1
            n = self.after_finish_reads
            if self.k.get("residual"):                       # persistent partial drain: never returns to the idle baseline
                return self.k["residual"]
            if self.k.get("dip_then_high") and n >= 2:        # one low reading, then the workers are back: not a stable drain
                return 14
            if self.k.get("flap"):                            # never 5 consecutive baseline readings
                return 10 if n % 3 else 14
            if self.k.get("late_rise") and self.fresh_calls and n > 1:
                return self.k["late_rise"]
        return self.phase_tasks["idle"]

    def counts(self):
        return {"admitted": self.admitted, "refused": self.refused, "last_start_count": self.admitted}

    def open_hold(self, user, tag):
        if self.k.get("fail_open") == tag:
            raise TwoPilotError("hold_not_ready")
        self.admitted += 1
        h = {"tag": tag, "user": user}
        self.open.append(h)
        return h

    def alive(self, h):
        return not self.k.get("lose_original")

    def finish_hold(self, h):
        self.finished.append(h["tag"])
        out = expected_hold(h["tag"], h["user"])
        return (0, b"x" if self.k.get("inexact") else out)

    def third_transport(self):
        self.third_calls += 1
        if self.k.get("third_ok"):
            return 0
        if not self.k.get("silent_refusal"):
            self.refused += 1
        if self.k.get("start_on_refusal"):
            self.admitted += 1
        return 255

    def fresh(self, user):
        self.fresh_calls += 1
        if self.k.get("fresh_fail"):
            return 255, b""
        self.admitted += 0 if self.k.get("fresh_unadmitted") else 1
        return 0, expected_fresh()


class TwoPilotLogic(unittest.TestCase):
    def refuses(self, code, fn, *a, **kw):
        with self.assertRaises(TwoPilotError) as cm:
            fn(*a, **kw)
        self.assertEqual(str(cm.exception), code)

    # ---- entry
    def inspect_ok(self):
        return "%s%s%s" % (json.dumps([GUARDED_ENTRYPOINT]), GUARDED_SEP, json.dumps(list(GUARDED_ARGS)))

    def test_entry_success_and_false_positives(self):
        self.assertTrue(judge_entry(self.inspect_ok(), _log())["ok"])
        self.refuses("two_pilot_entrypoint_not_overridden", judge_entry, "[]%s[]" % GUARDED_SEP, _log())
        self.refuses("two_pilot_entrypoint_not_overridden", judge_entry,
                     "%s%s%s" % (json.dumps([GUARDED_ENTRYPOINT]), GUARDED_SEP, json.dumps(list(GUARDED_ARGS[:-1]) + ["sys.exit(1)"])), _log())
        self.refuses("two_pilot_marker_missing_or_repeated", judge_entry, self.inspect_ok(), _log(marker=False))
        self.refuses("two_pilot_marker_missing_or_repeated", judge_entry, self.inspect_ok(), _log() + MARKER + b"\n")
        self.refuses("two_pilot_failed", judge_entry, self.inspect_ok(), _log() + FAILED_PREFIX + b": OSError\n")
        self.refuses("entry_inspect_malformed", judge_entry, "nonsense", _log())
        self.refuses("entry_inspect_malformed", judge_entry, "x%sy" % GUARDED_SEP, _log())

    def test_single_pilot_marker_is_not_the_two_pilot_marker(self):
        single = b"hoss-broker: guarded inet pilot active (single listener 2200; outer=1 inner=1; no authentication sshd)\n"
        self.refuses("two_pilot_marker_missing_or_repeated", judge_entry, self.inspect_ok(), single)

    def test_run_argv_changes_only_the_entrypoint(self):
        a = two_pilot_run_argv(BASE_ARGV, "img")
        self.assertEqual(a[:len(BASE_ARGV) - 1], BASE_ARGV[:-1])
        self.assertEqual(a[len(BASE_ARGV) - 1:], ["--entrypoint", GUARDED_ENTRYPOINT, "img"] + list(GUARDED_ARGS))
        self.refuses("front_argv_unexpected", two_pilot_run_argv, BASE_ARGV, "other")
        self.refuses("front_argv_unexpected", two_pilot_run_argv, BASE_ARGV[:-1] + ["--entrypoint", "x", "img"], "img")
        self.refuses("front_argv_unexpected", two_pilot_run_argv, [], "img")

    # ---- counts
    def test_counts_exact_sequences_only(self):
        self.assertEqual(admission_counts(_log(2, 1)), {"admitted": 2, "refused": 1, "last_start_count": 2})
        bad = _log(2) .replace(b"starts=2", b"starts=3")
        self.refuses("admission_evidence_gap_or_capped", admission_counts, bad)
        self.refuses("admission_evidence_gap_or_capped", admission_counts,
                     _log(2) + b"hoss-broker: guarded inet two-connection pilot admission admitted starts=2\n")
        self.refuses("admission_evidence_gap_or_capped", admission_counts, _log(EVENT_CAP))
        self.refuses("admission_evidence_invalid", admission_counts, "text")
        self.refuses("admission_evidence_too_large", admission_counts, b"x" * (MAX_LOG + 1))
        self.assertEqual(admission_counts(b"noise\n")["admitted"], 0)

    # ---- tasks
    def test_pids_parse_is_strict(self):
        self.assertEqual(parse_pids("12\n"), 12)
        for bad in ("", "--", "0", "-3", "1e3", "12 13", "12\n13", "abc", "300", "999999", None):
            with self.subTest(bad=bad):
                with self.assertRaises(TwoPilotError):
                    parse_pids(bad)

    def test_samples_are_labelled_as_samples_not_peaks(self):
        s = sample_phase(iter([5, 9, 7]).__next__, sleep=lambda *_: None)
        self.assertEqual((s["sampled_min"], s["sampled_max"], s["last"], s["kind"]), (5, 9, 7, "samples_not_true_peaks"))
        self.assertNotIn("peak", set(s))
        r = judge_tasks(_tasks())
        self.assertEqual(r["kind"], "samples_not_true_peaks")
        self.assertIs(r["includes_root_monitors"], True)
        self.assertNotIn("peak", set(r))

    def test_task_judgement_false_positives(self):
        self.assertTrue(judge_tasks(_tasks())["ok"])
        self.refuses("load_tasks_not_above_baseline", judge_tasks, _tasks(load=(10, 14, 14)))
        self.refuses("refusal_grew_tasks", judge_tasks, _tasks(ref=(14, 14, 15)))
        self.refuses("recovery_tasks_not_below_load", judge_tasks, _tasks(rec=(14, 14, 14)))
        self.refuses("recovery_tasks_not_at_baseline", judge_tasks, _tasks(rec=(13, 13, 13)))     # below load but a residual above idle
        self.refuses("recovery_tasks_not_at_baseline", judge_tasks, _tasks(rec=(10, 10, 11)))
        self.refuses("task_count_implausible", judge_tasks, _tasks(load=(14, 14, PIDS_LIMIT + 1)))
        t = _tasks()
        del t["recovery"]
        self.refuses("task_evidence_incomplete", judge_tasks, t)
        t = _tasks()
        t["load"]["samples"] = [14, 14]
        self.refuses("task_evidence_incomplete", judge_tasks, t)
        t = _tasks()
        t["load"]["samples"] = [14, True, 14]
        self.refuses("task_count_implausible", judge_tasks, t)

    # ---- ownership
    def test_owner_judgement(self):
        ok = "%s%s%s%strue" % (CID, GUARDED_SEP, RID, GUARDED_SEP)
        self.assertEqual(judge_owner(ok, RID), CID)
        self.assertEqual(judge_owner(ok, RID, CID), CID)
        self.refuses("front_container_changed", judge_owner, ok, RID, "b" * 64)
        self.refuses("front_not_owned_by_this_run", judge_owner, ok.replace(RID, "other"), RID)
        self.refuses("front_not_owned_by_this_run", judge_owner, "%s%s%s%strue" % (CID, GUARDED_SEP, "", GUARDED_SEP), RID)
        self.refuses("front_not_running", judge_owner, ok.replace("true", "false"), RID)
        self.refuses("owner_inspect_malformed", judge_owner, "short%s%s%strue" % (GUARDED_SEP, RID, GUARDED_SEP), RID)
        self.refuses("owner_inspect_malformed", judge_owner, None, RID)

    # ---- the whole case, over the fake
    def run_fake(self, **kw):
        io, state = FakeIO(**kw), {}
        try:
            return io, state, run_case(io, state), None
        except TwoPilotError as e:
            return io, state, None, str(e)

    def test_success_one_attempt_each(self):
        io, state, res, err = self.run_fake()
        self.assertIsNone(err)
        self.assertEqual((io.third_calls, io.fresh_calls), (1, 1))
        self.assertEqual(res["admissions_under_load"], 2)
        self.assertEqual(res["counts"]["after_fresh"], {"admitted": 3, "refused": 1, "last_start_count": 3})
        self.assertEqual(res["tasks"]["kind"], "samples_not_true_peaks")
        self.assertEqual(io.finished, ["a", "b"])

    def test_false_positives_are_refused(self):
        for knob, code in (({"third_ok": True}, "third_transport_unexpectedly_succeeded"),
                           ({"silent_refusal": True}, "refusal_not_positively_evidenced"),
                           ({"start_on_refusal": True}, "start_during_refusal"),
                           ({"lose_original": True}, "original_lost_during_refusal"),
                           ({"inexact": True}, "original_not_usable_or_inexact"),
                           ({"fresh_fail": True}, "fresh_session_failed_after_drain"),
                           ({"fresh_unadmitted": True}, "fresh_session_not_positively_admitted"),
                           ({"pids_flat": True}, "load_tasks_not_above_baseline"),
                           ({"pids_fail": True}, "task_evidence_unavailable")):
            with self.subTest(knob=knob):
                io, state, res, err = self.run_fake(**knob)
                self.assertIsNone(res)
                self.assertEqual(err, code)
                self.assertLessEqual(io.third_calls, 1)
                self.assertLessEqual(io.fresh_calls, 1)

    def test_partial_failure_leaves_holds_registered_for_cleanup_and_does_not_retry(self):
        io, state, res, err = self.run_fake(fail_open="b")
        self.assertEqual(err, "hold_not_ready")
        self.assertEqual(len(state["holds"]), 1)                     # a is registered; b failed before being registered
        self.assertEqual((io.third_calls, io.fresh_calls), (0, 0))   # nothing proceeds after a failure; nothing retried
        self.assertIn("baseline", state["tasks"])                    # partial sampled evidence is kept

    def test_wrong_admission_count_under_load(self):
        class Two(FakeIO):
            def open_hold(self, user, tag):
                h = super().open_hold(user, tag)
                self.admitted += 1 if tag == "b" else 0              # a third start sneaks in
                return h
        io, state = Two(), {}
        with self.assertRaises(TwoPilotError) as cm:
            run_case(io, state)
        self.assertEqual(str(cm.exception), "exactly_two_admissions_not_evidenced")

    # ---- prior admissions / drain stability
    def test_prior_admission_or_refusal_fails_before_anything_is_opened(self):
        for knob in ({"prior_admitted": 1}, {"prior_refused": 1}):
            with self.subTest(knob=knob):
                io, state, res, err = self.run_fake(**knob)
                self.assertEqual(err, "prior_admissions_or_refusals_present")
                self.assertEqual((io.third_calls, io.fresh_calls, len(io.open), state["holds"]), (0, 0, 0, []))
                self.assertEqual(io.pid_reads, 0)                # fails before any sampling; no counter was rebased

    def test_persistent_residual_after_drain_is_rejected_before_fresh(self):
        io, state, res, err = self.run_fake(residual=13)          # baseline 10, load 14, 13 after both finished
        self.assertIsNone(res)
        self.assertEqual(err, "drain_not_verified")
        self.assertEqual(io.fresh_calls, 0)                       # the one fresh attempt is never made on a partial drain
        d = state["drain"]["before_fresh"]
        self.assertFalse(d["stable"])
        self.assertEqual(set(d["readings"]), {13})                # partial evidence kept
        self.assertEqual(len(d["readings"]), DRAIN_POLLS)
        self.assertIn("baseline", state["tasks"]); self.assertIn("refusal", state["tasks"])

    def test_transient_dip_is_not_a_stable_drain(self):
        for knob in ({"dip_then_high": True}, {"flap": True}):
            with self.subTest(knob=knob):
                io, state, res, err = self.run_fake(**knob)
                self.assertEqual(err, "drain_not_verified")
                self.assertEqual(io.fresh_calls, 0)
                self.assertFalse(state["drain"]["before_fresh"]["stable"])
                self.assertLess(state["drain"]["before_fresh"]["streak"], STABLE_READS)

    def test_residual_after_the_fresh_attempt_is_rejected_and_fresh_is_not_repeated(self):
        io, state, res, err = self.run_fake(late_rise=12)
        self.assertEqual(err, "drain_not_verified")
        self.assertEqual(io.fresh_calls, 1)                       # exactly one attempt, no retry
        self.assertTrue(state["drain"]["before_fresh"]["stable"])
        self.assertFalse(state["drain"]["after_fresh"]["stable"])
        self.assertNotIn("recovery", state["tasks"])

    def test_stable_idle_requires_consecutive_readings_at_or_below_ceiling(self):
        class Seq:
            def __init__(self, v): self.v = iter(v)
            def pids(self): return next(self.v)
            def sleep(self, _): pass
        rec = {}
        self.assertTrue(wait_stable_idle(Seq([10, 9, 10, 10, 10]), 10, rec)["stable"])
        self.assertEqual(rec["readings"], [10, 9, 10, 10, 10])
        rec = {}
        self.refuses("drain_not_verified", wait_stable_idle, Seq([10, 10, 10, 10, 11] * 6), 10, rec, polls=30)
        self.assertEqual(len(rec["readings"]), 30)
        rec = {}
        self.assertTrue(wait_stable_idle(Seq([14, 10, 14, 10, 10, 10, 10, 10]), 10, rec)["stable"])   # settles after the bump: only then counts
        self.assertEqual(rec["streak"], STABLE_READS)

    def test_success_keeps_four_sample_arrays_and_both_drain_records(self):
        io, state, res, err = self.run_fake()
        self.assertIsNone(err)
        self.assertEqual(res["tasks"]["samples"], {"baseline": [10] * 3, "load": [14] * 3, "refusal": [14] * 3, "recovery": [10] * 3})
        self.assertTrue(res["drain"]["before_fresh"]["stable"] and res["drain"]["after_fresh"]["stable"])
        self.assertEqual(len(res["drain"]["before_fresh"]["readings"]), STABLE_READS)
        self.assertIn("never continuous", res["tasks"]["limits"])
        self.assertEqual(json.loads(json.dumps(res))["drain"], res["drain"])
        self.assertEqual((io.third_calls, io.fresh_calls), (1, 1))

    # ---- passive readiness (real dispatch over a recording io)
    class ReadyIO:
        def __init__(self, logs, **kw):
            self.logs_seq, self.k, self.calls = list(logs), kw, []
        def owner(self):
            self.calls.append("owner")
            if self.k.get("owner_fail"):
                raise TwoPilotError(self.k["owner_fail"])
        def logs(self):
            self.calls.append("logs")
            return self.logs_seq.pop(0) if len(self.logs_seq) > 1 else self.logs_seq[0]
        def entry_inspect(self):
            self.calls.append("entry_inspect")
            return "%s%s%s" % (json.dumps([GUARDED_ENTRYPOINT]), GUARDED_SEP, json.dumps(list(GUARDED_ARGS)))
        def sleep(self, _):
            self.calls.append("sleep")
        # any request-making method would be a readiness SSH probe or admission: absent by construction
        def __getattr__(self, name):
            raise AssertionError("readiness must not call io.%s" % name)

    def test_passive_readiness_dispatches_only_owner_logs_and_inspect(self):
        io = self.ReadyIO([_log(marker=False), _log()])
        r = await_pilot_ready(io)
        self.assertEqual((r["ok"], r["ssh_probe"], r["prior_admitted"], r["prior_refused"]), (True, False, 0, 0))
        self.assertEqual(set(io.calls), {"owner", "logs", "entry_inspect", "sleep"})
        self.assertEqual(io.calls.count("entry_inspect"), 1)

    def test_passive_readiness_failures_are_fixed_codes_and_only_missing_marker_is_retried(self):
        self.refuses("prior_admissions_or_refusals_present", await_pilot_ready, self.ReadyIO([_log(admitted=1)]))
        self.refuses("prior_admissions_or_refusals_present", await_pilot_ready, self.ReadyIO([_log(refused=1)]))
        self.refuses("two_pilot_failed", await_pilot_ready, self.ReadyIO([_log() + FAILED_PREFIX + b"\n"]))
        io = self.ReadyIO([_log() + MARKER + b"\n"])
        self.refuses("two_pilot_marker_missing_or_repeated", await_pilot_ready, io)
        self.assertNotIn("sleep", io.calls)                       # not retried
        self.refuses("front_not_owned_by_this_run", await_pilot_ready, self.ReadyIO([_log()], owner_fail="front_not_owned_by_this_run"))
        io = self.ReadyIO([_log(marker=False)])
        self.refuses("two_pilot_ready_timeout", await_pilot_ready, io, polls=3)
        self.assertEqual(io.calls.count("logs"), 3)               # bounded
        self.refuses("entry_log_invalid", await_pilot_ready, self.ReadyIO([b"x" * (MAX_LOG + 1)]))

    def test_fixture_readiness_is_passive_and_the_default_probe_is_not_inherited(self):
        s = self.src(TwoPilotRuntime._await_ready)
        self.assertIn("await_pilot_ready(self)", s)
        for forbidden in ("F.FrontRuntime._await_ready", "self.ssh(", "sshargv", ".ssh("):
            self.assertNotIn(forbidden, s, forbidden)
        self.assertIsNot(TwoPilotRuntime._await_ready, F.FrontRuntime._await_ready)
        a = self.src(await_pilot_ready)
        for forbidden in ("ssh", "third_transport", "fresh(", "open_hold"):
            self.assertNotIn(forbidden.replace("ssh", "ssh("), a, forbidden)

    # ---- source posture
    def src(self, obj):
        return inspect.getsource(obj)

    def test_fixture_is_separately_opted_in_stock_and_has_no_inherited_cases(self):
        own = [n for n in dir(TwoPilotRuntime) if n.startswith("test_") and callable(getattr(TwoPilotRuntime, n))]
        self.assertEqual(own, ["test_two_pilot_admission_refusal_recovery_and_tasks"])
        self.assertEqual(TwoPilotRuntime.RUN_PREFIX, "twopilot-")
        self.assertIs(TwoPilotRuntime.CLEANUP_ARMED, False)
        self.assertTrue(TwoPilotRuntime.STRICT_EVIDENCE)
        self.assertEqual(TwoPilotRuntime.EVIDENCE_ENV, "HOSS_TWOPILOT_EVIDENCE")
        self.assertNotEqual(TwoPilotRuntime.EVIDENCE_ENV, M.MuxRuntime.EVIDENCE_ENV)
        self.assertEqual(RUN_ID_ENV, "HOSS_TWOPILOT_RUN_ID")

    def test_only_the_two_pilot_entry_is_selected_by_a_literal_override(self):
        self.assertIn("_guarded_inet_two_pilot()", GUARDED_CODE)
        self.assertNotIn("_guarded_inet_pilot", GUARDED_CODE)
        self.assertNotEqual(GUARDED_CODE, M.GUARDED_CODE)
        s = self.src(TwoPilotRuntime)
        for forbidden in ("--privileged", "--cap-add", "-p ", "--publish", "--network host", "/proc", "/sys/fs"):
            self.assertNotIn(forbidden, s, forbidden)
        self.assertNotIn("retry", s.lower())

    def test_cgroup_evidence_is_read_only_owned_metadata_with_ownership_check_every_reading(self):
        s = self.src(TwoPilotRuntime.pids)
        self.assertLess(s.index("self._owner()"), s.index("docker"))
        self.assertIn('"stats", "--no-stream"', s)
        self.assertNotIn("exec", s)
        self.assertIn("parse_pids(", s)

    def test_case_order_and_all_four_phases(self):
        s = self.src(run_case)
        order = [s.index(x) for x in ("io.counts()", 't["baseline"]', "open_hold(USER_A", "open_hold(USER_B", 't["load"]', "third_transport()",
                                      't["refusal"]', "finish_hold(a)", "wait_stable_idle(", "io.fresh(", "wait_stable_idle(io, base_max, drain.setdefault(\"after",
                                      't["recovery"]', "judge_case(")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(s.count("wait_stable_idle("), 2)
        self.assertEqual(s.count("third_transport()"), 1)
        self.assertEqual(s.count("io.fresh("), 1)

    def test_cleanup_is_registered_before_anything_is_opened_and_reaps_gracefully(self):
        s = self.src(TwoPilotRuntime.test_two_pilot_admission_refusal_recovery_and_tasks)
        self.assertLess(s.index("addCleanup(self._reap_holds)"), s.index("run_case("))
        self.assertLess(s.index("addCleanup(self._reap_holds)"), s.index("_check_entry"))
        r = self.src(TwoPilotRuntime._reap_holds)
        self.assertLess(r.index("stdin.close()"), r.index("M.reap(p)"))
        o = self.src(TwoPilotRuntime.open_hold)
        self.assertLess(o.index("holds_open.append(p)"), o.index("M.Lines("))

    def test_evidence_has_fixed_keys_and_no_raw_output(self):
        r = judge_case({"admitted": 2, "last_start_count": 2, "refused": 0}, {"admitted": 2, "last_start_count": 2, "refused": 1},
                       {"admitted": 2, "last_start_count": 2, "refused": 1}, {"admitted": 3, "last_start_count": 3, "refused": 1},
                       255, [True, True], [(0, expected_hold("a", 1)), (0, expected_hold("b", 2))], (0, expected_fresh()))
        blob = json.dumps(r)
        self.assertNotIn("UP-", blob)
        self.assertNotIn("FRESH", blob)
        s = self.src(TwoPilotRuntime)
        self.assertNotIn("stdout.decode", s.split("def counts")[1])   # no raw client/ssh text is ever stored in evidence


if __name__ == "__main__":
    unittest.main()
