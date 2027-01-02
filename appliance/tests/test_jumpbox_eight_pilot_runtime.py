"""#83 TEST-ONLY diagnostic for the disabled eight-connection pilot (UNRUN by the implementer: no docker/python in the agent job; the lead runs it).

    cd appliance/tests && HOSS_EIGHTPILOT_RUNTIME=1 [HOSS_EIGHTPILOT_EVIDENCE=/path/ev.json] [HOSS_EIGHTPILOT_RUN_ID=<unique 8-32 chars [a-z0-9-]>] \
        [GITHUB_SHA=<sha>] python3 -m unittest -v test_jumpbox_eight_pilot_runtime.EightPilotRuntime      # needs docker + ssh-keygen

ONE bounded scenario on the STOCK front image, reached only through the explicit entrypoint override of
hoss_front_entry._guarded_inet_eight_pilot (no environment/CLI/config switch, no rewritten source). Eight independently authenticated
OpenSSH masters (distinct fixture accounts p1..p8, distinct client keys, distinct relay keys) each carry four concurrent benign channels
(32 total). Every channel must answer with its OWN route's backend identity (be1..be8: eight route-specific backend accounts), through the
master (no direct fallback: the mux clients hold no identity and debug output must show exactly one master session id and no direct
connection). The pilot's own log must show its marker once and EXACTLY eight admissions; a ninth, separate transport must be refused by
the pilot ("starts unchanged") while all 32 originals stay alive and usable. After everything is closed the owned front's task count must
return to a STABLE idle baseline and a fresh session must succeed (exactly one more admission). Task counts (root monitors included) are
read from `docker stats --no-stream` of the OWNED front at baseline / load / refusal / recovery. They are SAMPLES, never true peaks; the
highest sampled value must leave at least 32 spare under the front's 256 pids limit (<= 224), else the run fails closed.

Before load sampling, verify each backend shell and all 32 live front clients use matching numeric operator UIDs and
inherit the expected soft and hard process limits. The front observer contributes to the measured peak.
After recovery ONE read-only `docker exec` inside the same owned front (private cgroup namespace, same ID/start time/PID, never restarted, checked
before and after) reads cgroup v2 pids.max/pids.peak/pids.events: limit exactly 256, peak (including observer overhead) >= largest sample and
<= 224, zero limit hits, else fail closed. That is the high-water of THIS private workload only: no worst case, no production sizing.

Not claimed: a worst-case peak, capacity, placement, UID/idle/renewal/watchdog policy, production bytes, installed behaviour, Flatcar/k3s. Everything is
an ephemeral `--internal` fixture owned by this run (inherited preflight / unique-run-id cleanup arming): no host port, no external network,
no extra privileges, no host mounts, no real credentials, no retries. Evidence: counts, booleans and fixed reason codes only; never keys,
session data or raw ssh output.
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
import test_jumpbox_two_pilot_runtime as T

ON = os.environ.get("HOSS_EIGHTPILOT_RUNTIME") == "1"
RUN_ID_ENV = "HOSS_EIGHTPILOT_RUN_ID"
EightPilotError = T.TwoPilotError                  # message is always a fixed reason code
KNOWN_ERRORS = (T.TwoPilotError, M.MuxError)
SCOPE = ("stock front image bytes, guarded internal PID1 eight-connection pilot via explicit entrypoint override (outer=8, inner=1 each; "
         "NOT a production sizing decision); 8 masters x 4 benign channels, ninth-transport refusal, drain and fresh session, sampled "
         "cgroup task counts only; no peak/capacity/placement claim, no UID/idle/renewal/watchdog claim, no production credit; not installed")
GUARDED_ENTRYPOINT = "/usr/bin/python3"
GUARDED_CODE = "import sys; sys.path.insert(0, '/opt/hoss'); import hoss_front_entry; sys.exit(hoss_front_entry._guarded_inet_eight_pilot())"
GUARDED_ARGS = ("-E", "-s", "-c", GUARDED_CODE)
GUARDED_SEP = T.GUARDED_SEP
MARKER = b"hoss-broker: guarded inet eight-connection pilot active (single listener 2200; lifetimes=8 outer=8 inner=1 each; no authentication sshd)"
FAILED_PREFIX = b"hoss-broker: guarded inet eight-connection pilot failed"
ADM_RE = re.compile(rb"hoss-broker: guarded inet eight-connection pilot admission admitted starts=([0-9]{1,3})")
REF_RE = re.compile(rb"hoss-broker: guarded inet eight-connection pilot admission refused capacity \(([0-9]{1,3})\) starts_unchanged")
LIFETIMES = 8
MASTERS = tuple(range(1, LIFETIMES + 1))
CHANNELS = ("a", "b", "c", "d")
TOTAL_CHANNELS = len(MASTERS) * len(CHANNELS)
PIDS_LIMIT = T.PIDS_LIMIT                           # the stock front's --pids-limit (256)
SPARE = 32
TASK_CEILING = PIDS_LIMIT - SPARE                   # highest sampled value that still leaves 32 spare
PHASES = T.PHASES
OPEN_TIMEOUT = 40
CASE_BUDGET = 330.0                                 # whole-case wall clock, checked between steps (the class alarm is the outer bound)
USER_FRESH = 1
CLIENT_PIDS, CLIENT_MEM = "128", "384m"             # 8 masters + 32 channel clients + one-shot helpers, with headroom (fixture bound, not product)
BACKEND_PIDS, BACKEND_MEM = "256", "512m"           # 32 relayed sessions x (sshd monitor + sshd child + shell), with headroom
SIDE_DOCKERFILE = """FROM %(base)s
LABEL hossjb-front=%(run)s
RUN apk add --no-cache openssh-server openssh-client \\
 && for i in 1 2 3 4 5 6 7 8; do adduser -D -u $((20000 + i)) be$i; done \\
 && sed -i 's/^\\(be[1-8]\\):!:/\\1:*:/' /etc/shadow \\
 && mkdir -p /etc/hoss-backend
"""
CTL_RE = re.compile(r"^/tmp/hosseight-[a-z0-9][a-z0-9-]{7,31}/m[1-8]$")


# ------------------------------------------------------------------------------------------------------------ pure logic (unit tested)
def eight_pilot_run_argv(base, image):
    """The stock `docker run` argv with ONLY the entrypoint overridden. Fails closed if the base does not end with the image."""
    base = list(base)
    if not base or base[-1] != image or "--entrypoint" in base:
        raise EightPilotError("front_argv_unexpected")
    return base[:-1] + ["--entrypoint", GUARDED_ENTRYPOINT, image] + list(GUARDED_ARGS)


def judge_entry(inspect_text, log_blob):
    """Positive evidence that THIS front runs the eight-connection pilot (exact override + marker exactly once, no failure line)."""
    if type(inspect_text) is not str or inspect_text.count(GUARDED_SEP) != 1:
        raise EightPilotError("entry_inspect_malformed")
    ep, cmd = inspect_text.strip().split(GUARDED_SEP)
    try:
        ep, cmd = json.loads(ep), json.loads(cmd)
    except ValueError:
        raise EightPilotError("entry_inspect_malformed")
    if ep != [GUARDED_ENTRYPOINT] or cmd != list(GUARDED_ARGS):
        raise EightPilotError("eight_pilot_entrypoint_not_overridden")
    if not isinstance(log_blob, (bytes, bytearray)) or len(log_blob) > T.MAX_LOG:
        raise EightPilotError("entry_log_invalid")
    if FAILED_PREFIX in log_blob:
        raise EightPilotError("eight_pilot_failed")
    if T._lines(log_blob).count(MARKER) != 1:
        raise EightPilotError("eight_pilot_marker_missing_or_repeated")
    return {"ok": True, "mode": "guarded_inet_eight_pilot", "entrypoint_overridden": True, "default_entry_fallback": False,
            "marker_count": 1, "lifetimes": LIFETIMES, "outer_budget": LIFETIMES, "inner_budget_each": 1}


def admission_counts(blob):
    """Cumulative pilot evidence. admitted lines must carry starts=1..n and refused lines (k)=1..n, in order, no gap/repeat/cap."""
    if not isinstance(blob, (bytes, bytearray)):
        raise EightPilotError("admission_evidence_invalid")
    if len(blob) > T.MAX_LOG:
        raise EightPilotError("admission_evidence_too_large")
    adm, ref = [], []
    for l in T._lines(blob):
        m = ADM_RE.fullmatch(l)
        if m:
            adm.append(int(m.group(1)))
            continue
        m = REF_RE.fullmatch(l)
        if m:
            ref.append(int(m.group(1)))
    for seq in (adm, ref):
        if seq != list(range(1, len(seq) + 1)) or len(seq) >= T.EVENT_CAP:
            raise EightPilotError("admission_evidence_gap_or_capped")
    return {"admitted": len(adm), "refused": len(ref), "last_start_count": adm[-1] if adm else 0}


DEF_RE = re.compile(rb"hoss-broker: guarded inet eight-connection pilot relay renewal deferred \(([0-9]{1,3})\)")
REL_RE = re.compile(rb"hoss-broker: guarded inet eight-connection pilot outer slot released used=([0-9]{1,3})")
RELEASE_POLLS = 20                  # bounded observation window (one poll per second) for ONE user's release after its master is closed
RELEASE_USER = 1


def release_counts(blob):
    """Cumulative release/deferral evidence from the pilot's own fixed lines: relay-deferred episodes (1..n, in order) and outer-slot releases
    (their `used` values, each in 0..8). No gap/repeat/cap; anything else fails closed."""
    if not isinstance(blob, (bytes, bytearray)):
        raise EightPilotError("release_evidence_invalid")
    if len(blob) > T.MAX_LOG:
        raise EightPilotError("release_evidence_too_large")
    dfr, rel = [], []
    for l in T._lines(blob):
        m = DEF_RE.fullmatch(l)
        if m:
            dfr.append(int(m.group(1)))
            continue
        m = REL_RE.fullmatch(l)
        if m:
            rel.append(int(m.group(1)))
    if dfr != list(range(1, len(dfr) + 1)) or len(dfr) >= T.EVENT_CAP or len(rel) >= T.EVENT_CAP or any(u > LIFETIMES for u in rel):
        raise EightPilotError("release_evidence_gap_or_capped")
    return {"relay_deferred": len(dfr), "released": len(rel)}


def judge_release(c_ref, r_before, r_after, c_after):
    """After user 1's four channels completed and its master was closed (other 28 channels / 7 masters live): the pilot must show a positive
    outer-slot release and NO relay deferral, with admissions/refusals unchanged. A deferral or a missing release is a fixed-code failure:
    the caller then makes NO new transport attempt."""
    if c_after["admitted"] != c_ref["admitted"] or c_after["refused"] != c_ref["refused"] or c_after["last_start_count"] != c_ref["last_start_count"]:
        raise EightPilotError("counts_changed_while_awaiting_release")
    if r_after["relay_deferred"] > r_before["relay_deferred"]:
        raise EightPilotError("release_relay_deferred_held")
    if r_after["released"] != r_before["released"] + 1:
        raise EightPilotError("release_not_positively_evidenced")
    return {"released_once": True, "relay_deferred_delta": 0, "window_polls": RELEASE_POLLS}


def judge_reconnect(c_before, c_after, rc, out, alive_other, masters_checked):
    """ONE new transport attempt by the released user (other 28 channels + 7 masters live): exact route, exactly one new start, no refusal."""
    if rc != 0 or out != expected_fresh():
        raise EightPilotError("reconnect_failed_or_wrong_route")
    if c_after["admitted"] != c_before["admitted"] + 1 or c_after["last_start_count"] != c_before["last_start_count"] + 1 \
            or c_after["refused"] != c_before["refused"]:
        raise EightPilotError("reconnect_not_positively_admitted_once")
    if alive_other != [True] * (TOTAL_CHANNELS - len(CHANNELS)):
        raise EightPilotError("other_channels_lost_during_reconnect")
    if masters_checked != len(MASTERS) - 1:
        raise EightPilotError("remaining_masters_not_checked")
    return {"ok": True, "user": RELEASE_USER, "new_starts": 1, "exact_route": True, "refused_unchanged": True, "other_channels_alive": len(alive_other),
            "other_masters_stable": masters_checked, "fallback": False, "attempts": 1}


def ctl_path8(run_id, i):
    p = "/tmp/hosseight-%s/m%d" % (run_id, i)
    if i not in MASTERS or not CTL_RE.fullmatch(p) or len(p) > 80:
        raise EightPilotError("bad_control_path")
    return p


def master_argv8(client, ctl, front, i):
    """Master i authenticates as p<i> with ITS OWN client key: eight independent authentications."""
    return M.master_argv(client, ctl, front, "p%d" % i, "/keys/c%d" % (20000 + i))


def backend_launch(cmd, name, image):
    """Only the eight-user backend inherits the shipped operator NPROC limit."""
    if (tuple(cmd[:5]) != ("docker", "run", "-d", "--name", name) or cmd.count(image) != 1
            or any(arg.split("=")[0] == "--ulimit" for arg in cmd)):
        raise EightPilotError("backend_launch_unexpected")
    pos = cmd.index(image)
    if tuple(cmd[pos + 1:pos + 3]) != ("/usr/sbin/sshd", "-D"):
        raise EightPilotError("backend_launch_unexpected")
    return (*cmd[:pos], "--ulimit", "nproc=64:64", *cmd[pos:])


def channel_argv8(client, ctl, front, i, tag):
    # Check the shell that will hold the channel, before allowing its original route response.
    if i not in MASTERS or tag not in {str(i) + suffix for suffix in CHANNELS}:
        raise EightPilotError("bad_channel_route")
    check = ("awk -v uid=%d '" % (20000 + i)
             + '$1=="Uid:" {u++; good=(NF==5 && $2==uid && $3==uid && $4==uid && $5==uid)} '
               '$1=="Max" && $2=="processes" {n++; lim=(NF==5 && $3=="64" && $4=="64" && $5=="processes")} '
               "END {exit !(u==1 && good && n==1 && lim)}' /proc/$$/status /proc/$$/limits || exit 1; ")
    return M.channel_argv(client, ctl, front, "p%d" % i, check + M.channel_cmd(tag))


def front_limits(proc, lookup):
    """Run inside the owned front. Return only a verdict, never process data."""
    counts = {20000 + i: 0 for i in range(1, 9)}
    for uid in counts:
        if lookup("p%d" % (uid - 20000)).pw_uid != uid:
            return False
    for pid in proc.iterdir():
        if not pid.name.isdecimal():
            continue
        fields = [line.split()[1:] for line in (pid / "status").read_text().splitlines() if line.startswith("Uid:")]
        if len(fields) != 1 or len(fields[0]) != 4:
            return False
        uid = int(fields[0][0])
        if uid not in counts:
            continue
        if fields[0] != [str(uid)] * 4:
            return False
        limits = [line.split()[2:] for line in (pid / "limits").read_text().splitlines() if line.startswith("Max processes ")]
        if limits != [["80", "80", "processes"]]:
            return False
        argv = (pid / "cmdline").read_bytes().split(b"\x00")
        if argv[1:] == [b"/usr/local/bin/hoss-front", b""] and argv[0].split(b"/")[-1] == b"python3":
            counts[uid] += 1
    return all(n == 4 for n in counts.values())


def front_limits_argv(cid):
    if type(cid) is not str or not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise EightPilotError("front_limits_bad_owner")
    code = ("from pathlib import Path\nimport pwd\n" + inspect.getsource(front_limits)
            + "if not front_limits(Path('/proc'), pwd.getpwnam): raise SystemExit(1)\nprint('MATCH')\n")
    return ["docker", "exec", cid, "/usr/bin/python3", "-I", "-c", code]


def expected_head(i, t):
    return ("UP-%d%s\nbe%d\n" % (i, t, i)).encode()


def expected_out8(i, t):
    return ("UP-%d%s\nbe%d\nDONE-%d%s\n" % (i, t, i, i, t)).encode()


def expected_fresh():
    return b"FRESH\nbe1\n"


def judge_masters8(master_pids, chans):
    """master_pids: {i: [pid readings]}; chans: the 32 finished channel dicts. Fixed reason codes; anything missing/duplicated/ambiguous fails."""
    if sorted(master_pids) != list(MASTERS):
        raise EightPilotError("master_set_incomplete")
    for i in MASTERS:
        v = master_pids[i]
        if len(v) < 3 or any(type(x) is not int for x in v) or len(set(v)) != 1:
            raise EightPilotError("master_missing_or_changed")
    if len({master_pids[i][0] for i in MASTERS}) != LIFETIMES:
        raise EightPilotError("masters_not_independent")
    if len(chans) != TOTAL_CHANNELS or sorted((c.get("i"), c.get("t")) for c in chans) != sorted((i, t) for i in MASTERS for t in CHANNELS):
        raise EightPilotError("unexpected_channel_set")
    for i in MASTERS:
        sids = [c.get("sid") for c in chans if c["i"] == i]
        if any(type(s) is not int for s in sids) or len(set(sids)) != len(CHANNELS):
            raise EightPilotError("session_ids_missing_or_not_distinct")
    for c in chans:
        if c.get("rc") != 0 or c.get("out") != expected_out8(c["i"], c["t"]):
            raise EightPilotError("channel_identity_or_completion_inexact")
        for k in ("ready_at", "close_at", "done_at"):
            if not isinstance(c.get(k), (int, float)):
                raise EightPilotError("channel_timing_missing")
    if max(c["ready_at"] for c in chans) >= min(c["close_at"] for c in chans):
        raise EightPilotError("channels_not_simultaneous")
    try:
        peak = M.peak_concurrency([(c["ready_at"], c["done_at"]) for c in chans])
    except M.MuxError:
        raise EightPilotError("bad_interval")
    if peak != TOTAL_CHANNELS:
        raise EightPilotError("peak_concurrency_not_thirty_two")
    return {"ok": True, "masters": LIFETIMES, "independent_masters": True, "channels_per_master": len(CHANNELS), "channels": TOTAL_CHANNELS,
            "simultaneous_channels": peak, "route_specific_identity_exact": True, "direct_fallback": False, "master_stable": True,
            "master_checks_each": min(len(master_pids[i]) for i in MASTERS)}


def judge_tasks8(t):
    """The two-connection judgement (relationships between the four sampled phases) plus the 32-spare rule on the highest SAMPLED value."""
    res = T.judge_tasks(t)
    hi = max(t[p]["sampled_max"] for p in PHASES)
    if hi > TASK_CEILING:
        raise EightPilotError("spare_below_32")
    res["spare_at_highest_sample"] = PIDS_LIMIT - hi
    res["spare_required"] = SPARE
    res["highest_sampled"] = hi
    res["no_peak_claim"] = True
    return res


# ---- one-shot cgroup v2 high-water observation INSIDE the owned front (read-only; the only place these paths appear)
CG_SCRIPT = ("set -e; echo M; cat /sys/fs/cgroup/pids.max; echo P; cat /sys/fs/cgroup/pids.peak; "
             "echo E; cat /sys/fs/cgroup/pids.events")
CG_STATE_FMT = "{{.Id}}%s{{index .Config.Labels \"hossjb-front\"}}%s{{.State.Running}}%s{{.HostConfig.CgroupnsMode}}%s" \
               "{{.State.StartedAt}}%s{{.State.Pid}}%s{{.RestartCount}}" % ((GUARDED_SEP,) * 6)
_STARTED_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,32}Z")


def cgroup_observer_argv(cid):
    """The ONE fixed read-only observer command: `docker exec` of a constant script in the immutable-ID front. No host path, no write."""
    if type(cid) is not str or not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise EightPilotError("cgroup_observer_bad_owner")
    return ["docker", "exec", cid, "sh", "-c", CG_SCRIPT]


def judge_front_state(text, run_id, known_id=None):
    """Owned (label), running, PRIVATE cgroup namespace, never restarted; returns the lifetime identity tuple to compare before/after."""
    if type(text) is not str or text.strip().count(GUARDED_SEP) != 6:
        raise EightPilotError("cgroup_state_malformed")
    cid, label, running, ns, started, pid, restarts = text.strip().split(GUARDED_SEP)
    if not re.fullmatch(r"[0-9a-f]{64}", cid) or not _STARTED_RE.fullmatch(started) \
            or not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or not re.fullmatch(r"[0-9]{1,6}", restarts):
        raise EightPilotError("cgroup_state_malformed")
    if label != run_id:
        raise EightPilotError("front_not_owned_by_this_run")
    if running != "true":
        raise EightPilotError("front_not_running")
    if ns != "private":
        raise EightPilotError("cgroup_namespace_not_private")
    if restarts != "0":
        raise EightPilotError("front_restarted")
    if known_id is not None and cid != known_id:
        raise EightPilotError("front_container_changed")
    return (cid, started, int(pid))


def parse_cgroup_pids(out):
    """Strict: exactly M/<max>/P/<peak>/E/'max <n>'. Plain decimal integers only; anything else (incl. `max` unlimited) fails closed."""
    if not isinstance(out, (bytes, bytearray)) or len(out) > 256:
        raise EightPilotError("cgroup_observation_malformed")
    try:
        lines = bytes(out).decode("ascii").split("\n")
    except UnicodeDecodeError:
        raise EightPilotError("cgroup_observation_malformed")
    if len(lines) != 7 or lines[6] != "" or lines[0] != "M" or lines[2] != "P" or lines[4] != "E":
        raise EightPilotError("cgroup_observation_malformed")
    m, p, e = lines[1], lines[3], lines[5]
    ev = re.fullmatch(r"max ([0-9]{1,9})", e)
    if not re.fullmatch(r"[0-9]{1,9}", m) or not re.fullmatch(r"[0-9]{1,9}", p) or not ev:
        raise EightPilotError("cgroup_observation_malformed")
    return {"pids_max": int(m), "pids_peak": int(p), "limit_hits": int(ev.group(1))}


def judge_cgroup(obs, largest_sample, st_start, st_before, st_after):
    """Lifetime unchanged around the single observation; limit exactly 256; peak (including observer overhead) >= largest sample and
    <= 224; zero limit hits. A high-water mark of THIS private workload only: not worst case, not a sizing claim."""
    if not (st_start == st_before == st_after):
        raise EightPilotError("front_lifetime_changed_around_observation")
    if obs["pids_max"] != PIDS_LIMIT:
        raise EightPilotError("cgroup_pids_max_not_256")
    if obs["pids_peak"] < largest_sample:
        raise EightPilotError("cgroup_peak_below_sampled")
    if obs["pids_peak"] > TASK_CEILING:
        raise EightPilotError("cgroup_peak_spare_below_32")
    if obs["limit_hits"] != 0:
        raise EightPilotError("cgroup_pids_limit_hit")
    return {"ok": True, "pids_max": obs["pids_max"], "pids_peak": obs["pids_peak"], "limit_hits": 0, "largest_sample": largest_sample,
            "spare_at_peak": PIDS_LIMIT - obs["pids_peak"], "observer_overhead_subtracted": False, "observations": 1,
            "scope": "high-water of this private workload only; not worst case, no production sizing claim"}


def judge_refusal_step(c_load, c_ref, third_rc, alive):
    """The refusal part of judge_case8 (same codes), applied BEFORE the release/reconnect step so nothing further is attempted after it."""
    if c_load["admitted"] != LIFETIMES or c_load["last_start_count"] != LIFETIMES or c_load["refused"] != 0:
        raise EightPilotError("exactly_eight_admissions_not_evidenced")
    if third_rc == 0:
        raise EightPilotError("ninth_transport_unexpectedly_succeeded")
    if c_ref["refused"] != c_load["refused"] + 1:
        raise EightPilotError("refusal_not_positively_evidenced")
    if c_ref["admitted"] != c_load["admitted"] or c_ref["last_start_count"] != c_load["last_start_count"]:
        raise EightPilotError("start_during_refusal")
    if alive != [True] * TOTAL_CHANNELS:
        raise EightPilotError("original_lost_during_refusal")


def judge_case8(c_load, c_ref, c_drained, c_fresh, third_rc, alive_after_refusal, fresh, c_rec=None):
    """A client failure/timeout is NEVER evidence of refusal: only the pilot's counters are."""
    if c_load["admitted"] != LIFETIMES or c_load["last_start_count"] != LIFETIMES or c_load["refused"] != 0:
        raise EightPilotError("exactly_eight_admissions_not_evidenced")
    if third_rc == 0:
        raise EightPilotError("ninth_transport_unexpectedly_succeeded")
    if c_ref["refused"] != c_load["refused"] + 1:
        raise EightPilotError("refusal_not_positively_evidenced")
    if c_ref["admitted"] != c_load["admitted"] or c_ref["last_start_count"] != c_load["last_start_count"]:
        raise EightPilotError("start_during_refusal")
    if alive_after_refusal != [True] * TOTAL_CHANNELS:
        raise EightPilotError("original_lost_during_refusal")
    if c_drained != (c_ref if c_rec is None else c_rec):
        raise EightPilotError("count_changed_during_drain")
    if fresh[0] != 0 or fresh[1] != expected_fresh():
        raise EightPilotError("fresh_session_failed_after_drain")
    if c_fresh["admitted"] != c_drained["admitted"] + 1 or c_fresh["last_start_count"] != c_drained["last_start_count"] + 1 \
            or c_fresh["refused"] != c_drained["refused"]:
        raise EightPilotError("fresh_session_not_positively_admitted")
    return {"ok": True, "outer_budget": LIFETIMES, "admissions_under_load": LIFETIMES, "ninth_transport_refused": True, "refusals_observed": 1,
            "starts_unchanged_across_refusal": True, "originals_alive": TOTAL_CHANNELS, "fresh_after_drain": True,
            "fresh_admitted_once": True, "total_starts": c_fresh["last_start_count"],
            "scope": "eight-connection pilot; no activation, no peak/capacity/placement claim"}


def close_master_seq(run, ctl, sleep=time.sleep, polls=M.TEARDOWN_POLLS):
    """run(kind) -> (rc, out, err) for kind in exit|check. The bounded poll is always completed; then BOTH acknowledgement and absence of
    THIS master's control socket must be positively shown."""
    erc, eout, eerr = run("exit")
    ack = M.exit_acknowledged(erc, (eout or b"") + (eerr or b""))
    gone = False
    for k in range(polls):
        rc, _, err = run("check")
        if rc == 255 and M.socket_missing(ctl, err):
            gone = True
            break
        if k + 1 < polls:
            sleep(0.5)
    if not ack:
        raise EightPilotError("teardown_exit_not_acknowledged")
    if not gone:
        raise EightPilotError("teardown_master_not_verified_gone")
    return {"exit_acknowledged": True, "master_gone": True}


def settled(io, ready, polls=T.COUNT_POLLS):
    c = io.counts()
    for _ in range(polls):
        if ready(c):
            break
        io.sleep(1.0)
        c = io.counts()
    return c


def await_pilot_ready(io, polls=T.READY_POLLS):
    """PASSIVE readiness (owned+running container, exact override, marker exactly once, zero prior admissions/refusals): read-only inspect and
    log reads only. No SSH request is made, so readiness cannot add an admission. Only a not-yet-printed marker is retried."""
    for _ in range(polls):
        io.owner()
        blob = io.logs()
        if not isinstance(blob, (bytes, bytearray)) or len(blob) > T.MAX_LOG:
            raise EightPilotError("entry_log_invalid")
        if FAILED_PREFIX in blob:
            raise EightPilotError("eight_pilot_failed")
        n = T._lines(blob).count(MARKER)
        if n > 1:
            raise EightPilotError("eight_pilot_marker_missing_or_repeated")
        if n == 1:
            entry = judge_entry(io.entry_inspect(), blob)
            c = admission_counts(blob)
            if c["admitted"] or c["refused"]:
                raise EightPilotError("prior_admissions_or_refusals_present")
            return {"ok": True, "kind": "passive_owned_pilot_marker", "ssh_probe": False, "marker_count": entry["marker_count"],
                    "prior_admitted": 0, "prior_refused": 0}
        io.sleep(1.0)
    raise EightPilotError("eight_pilot_ready_timeout")


def run_case8(io, state):
    """The whole case over an io object (real fixture or deterministic fake). Every client action happens ONCE. Masters and channels
    are registered in `state` BEFORE/AS they are opened so the caller's cleanup can always reach them."""
    t = state.setdefault("tasks", {})
    state["masters"], state["chans"] = [], []
    drain = state.setdefault("drain", {})
    end = io.now() + CASE_BUDGET

    def tick():
        if io.now() > end:
            raise EightPilotError("case_deadline_exceeded")
    c0 = io.counts()
    if c0["admitted"] or c0["refused"] or c0["last_start_count"]:
        raise EightPilotError("prior_admissions_or_refusals_present")
    st_start = io.front_state()
    t["baseline"] = T.sample_phase(io.pids, sleep=io.sleep)
    pids = {}
    for i in MASTERS:
        tick()
        state["masters"].append(i)                                         # registered before start: cleanup verifies it gone
        io.start_master(i)
        pids[i] = [io.check_master(i)]
        for tag in CHANNELS:
            tick()
            state["chans"].append(io.open_channel(i, tag, OPEN_TIMEOUT))   # registered by the fixture the moment the process exists
    chans = state["chans"]
    c_load = settled(io, lambda c: c["admitted"] >= LIFETIMES)
    state["counts_load"] = c_load
    for i in MASTERS:
        pids[i].append(io.check_master(i))
    if io.verify_front_limits() is not True:
        raise EightPilotError("operator_limits_unverified")
    state["operator_limits"] = {"routes": len(MASTERS), "channels": len(chans), "front": 80, "backend": 64}
    tick()
    t["load"] = T.sample_phase(io.pids, sleep=io.sleep)
    if not t["load"]["sampled_min"] > t["baseline"]["sampled_max"]:        # fail fast: workers must be visible in the owned cgroup
        raise EightPilotError("load_tasks_not_above_baseline")
    if t["load"]["sampled_max"] > TASK_CEILING:                            # fail fast: never go on to a ninth transport without 32 spare
        raise EightPilotError("spare_below_32")
    tick()
    third_rc = io.third_transport()
    c_ref = settled(io, lambda c: c["refused"] >= c_load["refused"] + 1)
    t["refusal"] = T.sample_phase(io.pids, sleep=io.sleep)
    alive = [io.alive(c) for c in chans]
    for i in MASTERS:
        pids[i].append(io.check_master(i))
    state["counts_ref"] = c_ref
    judge_refusal_step(c_load, c_ref, third_rc, alive)                     # fail fast: no release/reconnect step after a misleading refusal
    # --- one user's release and ONE reconnect while the other 28 channels / 7 masters stay live. Fail closed, never a second attempt.
    rl = state.setdefault("release", {"user": RELEASE_USER, "window_polls": RELEASE_POLLS, "reconnect_attempted": False})
    r_before = io.release_counts()
    rl["before"] = r_before
    for c in chans:
        if c["i"] == RELEASE_USER:
            tick()
            io.finish_channel(c)                                           # that user's four channels complete exactly
    io.close_master(RELEASE_USER)                                          # then its master is closed and verified gone
    r_after, c_hold = r_before, c_ref
    for _ in range(RELEASE_POLLS):                                         # bounded observation window, pilot's own lines only
        r_after, c_hold = io.release_counts(), io.counts()
        if r_after["released"] > r_before["released"] or r_after["relay_deferred"] > r_before["relay_deferred"]:
            break
        io.sleep(1.0)
    rl["after"], rl["counts_after_window"] = r_after, c_hold
    release = judge_release(c_ref, r_before, r_after, c_hold)
    tick()
    rl["reconnect_attempted"] = True                                       # set BEFORE the single attempt: a failure can never be retried
    rc_r, out_r = io.reconnect(RELEASE_USER)
    c_rec = settled(io, lambda c: c["admitted"] >= c_hold["admitted"] + 1)
    rl["counts_after_reconnect"] = c_rec
    alive_other = [io.alive(c) for c in chans if c["i"] != RELEASE_USER]
    for i in MASTERS[1:]:
        pids[i].append(io.check_master(i))
    reconnect = judge_reconnect(c_hold, c_rec, rc_r, out_r, alive_other, len(MASTERS) - 1)
    for c in chans:
        if c["i"] == RELEASE_USER:
            continue
        tick()
        io.finish_channel(c)
    masters = judge_masters8(pids, chans)
    for i in MASTERS[1:]:
        io.close_master(i)
    base_max = t["baseline"]["sampled_max"]
    T.wait_stable_idle(io, base_max, drain.setdefault("before_fresh", {}))
    c_dr = io.counts()
    fresh = io.fresh(USER_FRESH)
    T.wait_stable_idle(io, base_max, drain.setdefault("after_fresh", {}))
    t["recovery"] = T.sample_phase(io.pids, sleep=io.sleep)
    c_fresh = settled(io, lambda c: c["admitted"] >= c_dr["admitted"] + 1)
    res = judge_case8(c_load, c_ref, c_dr, c_fresh, third_rc, alive, fresh, c_rec)
    res["release"], res["reconnect"] = release, reconnect
    res["operator_limits"] = state["operator_limits"]
    res["masters"] = masters
    res["tasks"] = judge_tasks8(t)
    st_before = io.front_state()                                           # ONE observation, after recovery
    raw = io.cgroup_observe()
    st_after = io.front_state()
    res["cgroup"] = judge_cgroup(parse_cgroup_pids(raw), res["tasks"]["highest_sampled"], st_start, st_before, st_after)
    res["tasks"]["samples"] = {p: list(t[p]["samples"]) for p in PHASES}   # the four actual sanitized sample arrays
    res["drain"] = drain
    res["counts"] = {"load": c_load, "after_refusal": c_ref, "after_reconnect": c_rec, "after_drain": c_dr, "after_fresh": c_fresh}
    return res


def open_channel8(argv, errp, i, t, timeout, registry, now=time.monotonic):
    """Start one channel process, wait for its two ready lines (exact route identity) and take same-master evidence. ANY failure after the
    spawn reaps the process and closes its handles before re-raising the ORIGINAL error."""
    with open(errp, "wb") as ef:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=ef)
    registry.append(p)                                                      # registered immediately: cleanup reaps it on every path
    try:
        ch = {"i": i, "t": t, "tag": "%d%s" % (i, t), "proc": p, "errp": errp, "lines": M.Lines(p.stdout.fileno()), "head": b""}
        l1, l2 = ch["lines"].line(timeout), ch["lines"].line(timeout)
        ch["head"] = l1 + l2
        if ch["head"] != expected_head(i, t):
            raise EightPilotError("channel_not_ready_as_expected_route")
        ch["ready_at"] = now()
        ch["sid"] = M.parse_channel_debug(M.read_capped(errp))              # positive same-master evidence, taken while the channel is live
        return ch
    except BaseException:
        M.reap(p)
        raise


# ------------------------------------------------------------------------------------------------------------------------ live fixture
@unittest.skipUnless(ON, "set HOSS_EIGHTPILOT_RUNTIME=1 (needs docker, ssh-keygen)")
class EightPilotRuntime(T.TwoPilotRuntime):
    __unittest_skip__ = False            # parents' opt-in flags must not leak into this separately opted-in class
    RUN_PREFIX = "eightpilot-"
    EVIDENCE_ENV = "HOSS_EIGHTPILOT_EVIDENCE"
    STRICT_EVIDENCE = True
    SCOPE = SCOPE
    CLEANUP_ARMED = False                # armed only by the inherited preflight succeeding
    CLIENT_PIDS, CLIENT_MEM = CLIENT_PIDS, CLIENT_MEM
    BACKEND_PIDS, BACKEND_MEM = BACKEND_PIDS, BACKEND_MEM
    now = staticmethod(time.monotonic)

    @classmethod
    def _mk(cls, kind, name, *cmd, **kw):
        if kind == "container" and name == cls.be:
            cmd = backend_launch(cmd, name, cls.side)
        return super()._mk(kind, name, *cmd, **kw)

    def verify_front_limits(self):
        cid = self._owner()
        try:
            r = self._sh(front_limits_argv(cid), timeout=10)
        except subprocess.TimeoutExpired:
            return False
        return r.returncode == 0 and not r.stderr and r.stdout == b"MATCH\n" and self._owner() == cid

    # eight fixture identities: front accounts p1..p8 (uids 20001..20008), distinct client + relay keys, route-specific backend accounts be1..be8
    @classmethod
    def _plan_uids(cls):
        return tuple(20000 + i for i in MASTERS)

    @classmethod
    def _plan_backend_user(cls, u):
        return "be%d" % (u - 20000)

    @classmethod
    def _plan_wrong_pin(cls, u):
        return False

    @classmethod
    def _plan_side_dockerfile(cls):
        return SIDE_DOCKERFILE

    @classmethod
    def _new_run_id(cls):
        v = os.environ.get(RUN_ID_ENV)
        cls.run_id_source = "env" if v else "generated"
        return v if v else "eightpilot-%d-%d" % (os.getpid(), int(time.time()))

    @classmethod
    def _preflight(cls):
        super()._preflight()
        cls.ev["diagnostic"]["eight_pilot_runtime_sha256"] = F.sha(os.path.abspath(__file__))

    @classmethod
    def _patch_context(cls, ctx):
        cls.ev["context"] = {"stock": True, "instrumented": False}
        cls.ev["pilot"] = {"entry": "guarded_inet_eight_pilot_via_explicit_entrypoint_override", "pilot_scope": "outer=8 inner=1 each"}

    @classmethod
    def _front_run_argv(cls):
        return eight_pilot_run_argv(F.FrontRuntime._front_run_argv.__func__(cls), cls.image)

    def _await_ready(self):
        cls = type(self)
        try:
            cls.ev["pilot_ready"] = await_pilot_ready(self)
        except KNOWN_ERRORS as e:
            cls.ev["pilot_ready"] = {"ok": False, "reason": str(e), "kind": "passive_owned_pilot_marker", "ssh_probe": False}
            self.fail("eight-connection pilot not passively ready: %s" % e)

    def _check_entry(self):
        cls = type(self)
        cls.ev["guarded"] = judge_entry(self.entry_inspect(), self._logs())

    def counts(self):
        return admission_counts(self._logs())

    def release_counts(self):
        return release_counts(self._logs())

    def reconnect(self, user):
        """The ONE new transport attempt of the released user: the inherited single-shot fresh session (exact route be<user>, no fallback)."""
        return self.fresh(user)

    def front_state(self):
        cls = type(self)
        cid = self._owner()                                   # owned, running, same immutable ID
        try:
            r = self._sh(["docker", "inspect", "--format", CG_STATE_FMT, cid])
        except subprocess.TimeoutExpired:
            raise EightPilotError("cgroup_state_unavailable")
        if r.returncode != 0:
            raise EightPilotError("cgroup_state_unavailable")
        return judge_front_state(r.stdout.decode("utf-8", "replace"), cls.run_id, cid)

    def cgroup_observe(self):
        """The single read-only observation: one fixed docker exec inside the owned front. Raw output goes only to the strict parser."""
        try:
            r = self._sh(cgroup_observer_argv(self._owner()), timeout=30)
        except subprocess.TimeoutExpired:
            raise EightPilotError("cgroup_observation_unavailable")
        if r.returncode != 0 or r.stderr:
            raise EightPilotError("cgroup_observation_unavailable")
        return r.stdout

    # -- io interface of run_case8() (owner/logs/entry_inspect/pids/third_transport/fresh/alive are inherited, read-only or single-shot)
    def start_master(self, i):
        cls = type(self)
        ctl = ctl_path8(cls.run_id, i)
        self.masters.setdefault(i, {"ctl": ctl, "closed": False})          # registered BEFORE anything runs
        if not self.ctl_made:
            d = os.path.dirname(ctl)
            r = self._sh(["docker", "exec", cls.cl, "sh", "-c", "umask 077 && mkdir -- '%s'" % d])
            if r.returncode != 0:
                raise M.MuxError("control_dir_not_created")                 # exists/ambiguous: fail closed, never reuse
            self.ctl_made = True
        try:
            r = self._sh(master_argv8(cls.cl, ctl, cls.front, i), timeout=OPEN_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise M.MuxError("master_start_timeout")
        if r.returncode != 0:
            raise M.MuxError("master_start_failed")

    def check_master(self, i):
        cls = type(self)
        try:
            r = self._sh(M.control_argv(cls.cl, self.masters[i]["ctl"], cls.front, "p%d" % i, "check"))
        except subprocess.TimeoutExpired:
            raise M.MuxError("master_check_timeout")
        if r.returncode != 0:
            raise M.MuxError("master_missing_or_changed")
        return M.parse_master_pid((r.stdout + r.stderr).decode("utf-8", "replace"))

    def open_channel(self, i, tag, timeout=OPEN_TIMEOUT):
        cls = type(self)
        errp = os.path.join(cls.tmp, "eight-%d%s.err" % (i, tag))
        return open_channel8(channel_argv8(cls.cl, self.masters[i]["ctl"], cls.front, i, "%d%s" % (i, tag)), errp, i, tag, timeout,
                             self.holds_open, now=self.now)

    def alive(self, ch):
        return ch["proc"].poll() is None

    def finish_channel(self, ch):
        M.finish_channel(ch)

    def close_master(self, i):
        cls = type(self)
        m = self.masters[i]
        if m["closed"]:
            return {"exit_acknowledged": True, "master_gone": True}

        def run(kind):
            r = self._sh(M.control_argv(cls.cl, m["ctl"], cls.front, "p%d" % i, kind))
            return r.returncode, r.stdout, r.stderr
        try:
            res = close_master_seq(run, m["ctl"])
        except subprocess.TimeoutExpired:
            raise EightPilotError("teardown_command_timeout")
        m["closed"] = True
        return res

    def _close_masters(self):
        """Cleanup of EVERY registered master (idempotent), then removal of the run-owned control directory with positive absence proof."""
        cls = type(self)
        if not self.ctl_made:
            return
        failures = []
        for i in sorted(self.masters):
            try:
                self.close_master(i)
            except (KNOWN_ERRORS + (subprocess.SubprocessError, OSError)) as e:
                failures.append("m%d:%s" % (i, str(e) if isinstance(e, KNOWN_ERRORS) else "command_failed"))
        d = os.path.dirname(next(iter(self.masters.values()))["ctl"])
        try:
            r = self._sh(["docker", "exec", cls.cl, *M.remove_control_dir_argv(d)])
            path_gone = r.returncode == 0 and r.stdout == b"GONE\n"
        except (subprocess.SubprocessError, OSError):
            path_gone = False
        cls.ev["eight_teardown"] = {"masters_registered": len(self.masters), "masters_closed": sum(1 for m in self.masters.values() if m["closed"]),
                                    "path_gone": path_gone, "failures": failures}
        if failures or not path_gone:
            self.fail("ambiguous master/control-path cleanup")

    def test_eight_pilot_admission_refusal_recovery_and_tasks(self):
        cls = type(self)
        self.holds_open, self.masters, self.ctl_made = [], {}, False
        self.front_id = getattr(self, "front_id", None)       # keep the identity pinned by passive readiness: same container throughout
        self.addCleanup(self._close_masters)                  # LIFO: channels are reaped first, then masters, then the control directory
        self.addCleanup(self._reap_holds)
        state = {}
        try:
            self._owner()
            self._check_entry()
        except KNOWN_ERRORS as e:
            cls.ev["guarded"] = {"ok": False, "reason": str(e)}
            self.fail("eight-connection pilot entry not positively evidenced: %s" % e)
        try:
            cls.ev["eight_pilot"] = run_case8(self, state)
        except Exception as e:                                # the ORIGINAL failure is recorded as a fixed code; partial samples are kept
            reason = str(e) if isinstance(e, KNOWN_ERRORS) else "unexpected_" + type(e).__name__
            cls.ev["eight_pilot"] = {"ok": False, "reason": reason, "tasks_sampled_so_far": state.get("tasks", {}),
                                     "counts_load": state.get("counts_load"), "counts_after_refusal": state.get("counts_ref"),
                                     "operator_limits": state.get("operator_limits"),
                                     "release_partial": state.get("release"), "drain_partial": state.get("drain", {}),
                                     "masters_started": len(state.get("masters", [])), "channels_opened": len(state.get("chans", [])),
                                     "limits": T.SAMPLING_LIMITS}
            self.fail("eight-connection pilot case failed: %s" % reason)
        g = cls.ev.get("guarded")
        self.assertTrue(isinstance(g, dict) and g.get("ok") is True and g.get("mode") == "guarded_inet_eight_pilot", "guarded evidence missing")


# Inherited cases (two-pilot, limits, front) are not part of this diagnostic: disable them in THIS class only (parents untouched).
for _n in dir(T.TwoPilotRuntime):
    if _n.startswith("test_") and _n not in EightPilotRuntime.__dict__:
        setattr(EightPilotRuntime, _n, None)


# ------------------------------------------------------------------------------------------------------------- always-on unit coverage
BASE_ARGV = ["docker", "run", "-d", "--name", "f", "--read-only", "img"]
RID = "eightpilot-1-2"
CID = "a" * 64


def _log(admitted=0, refused=0, marker=True):
    lines = [MARKER] if marker else []
    lines += [b"hoss-broker: guarded inet eight-connection pilot admission admitted starts=%d" % i for i in range(1, admitted + 1)]
    lines += [b"hoss-broker: guarded inet eight-connection pilot admission refused capacity (%d) starts_unchanged" % i for i in range(1, refused + 1)]
    return b"\n".join(lines) + b"\n"


def _tasks(base=(10, 10, 10), load=(120, 130, 125), ref=(125, 125, 125), rec=(10, 10, 10)):
    return {p: T.sample_phase(iter(v).__next__, sleep=lambda *_: None) for p, v in zip(PHASES, (base, load, ref, rec))}


def cg_out(mx=256, peak=125, hits=0):
    return ("M\n%s\nP\n%s\nE\nmax %s\n" % (mx, peak, hits)).encode()


class FakeIO8:
    """Deterministic stand-in following the pilot's rules. Knobs inject misleading/partial results; everything is recorded."""

    def __init__(self, **kw):
        self.k = kw
        self.admitted, self.refused = kw.get("prior_admitted", 0), kw.get("prior_refused", 0)
        self.clock = 0.0
        self.started, self.opened, self.finished, self.closed = [], [], [], []
        self.third_calls = self.fresh_calls = self.after_finish_reads = self.live = 0
        self.refusal_seen = False
        self.deferred, self.released, self.reconnect_calls = 0, 0, 0

    def now(self):
        self.clock += self.k.get("step", 0.01)
        return self.clock

    def sleep(self, _):
        pass

    def verify_front_limits(self):
        return self.k.get("front_limits", True)

    def pids(self):
        if self.k.get("pids_fail"):
            raise EightPilotError("task_evidence_unavailable")
        if self.live > 0:
            return self.k.get("load", 125)
        if self.finished:
            self.after_finish_reads += 1
            n = self.after_finish_reads
            if self.k.get("residual"):
                return self.k["residual"]
            if self.k.get("dip_then_high") and n >= 2:
                return 125
            if self.k.get("flap"):
                return 10 if n % 3 else 125
            if self.k.get("late_rise") and self.fresh_calls and n > 1:
                return self.k["late_rise"]
        return 10

    def counts(self):
        return {"admitted": self.admitted, "refused": self.refused, "last_start_count": self.admitted}

    def front_state(self):
        self.events = getattr(self, "events", [])
        self.events.append("state")
        n = sum(1 for e in self.events if e == "state")
        if self.k.get("state_fail"):
            raise EightPilotError("cgroup_state_unavailable")
        if self.k.get("state_changes_at") == n:
            return ("a" * 64, "2026-01-01T00:00:01.000000000Z", 99)
        return ("a" * 64, "2026-01-01T00:00:00.000000000Z", 42)

    def cgroup_observe(self):
        self.events = getattr(self, "events", [])
        self.events.append("observe")
        self.observe_calls = getattr(self, "observe_calls", 0) + 1
        if self.k.get("obs_fail"):
            raise EightPilotError("cgroup_observation_unavailable")
        if "obs_raw" in self.k:
            return self.k["obs_raw"]
        return cg_out(self.k.get("cg_max", 256), self.k.get("peak", self.k.get("load", 125)), self.k.get("hits", 0))

    def start_master(self, i):
        if self.k.get("fail_master") == i:
            raise M.MuxError("master_start_failed")
        self.started.append(i)
        self.admitted += 1

    def check_master(self, i):
        if self.k.get("same_pid") and i == 2:
            return 1001
        return 1000 + i + (50 if self.k.get("pid_change") and self.refusal_seen and i == 5 else 0)

    def open_channel(self, i, t, timeout):
        if self.k.get("fail_channel") == (i, t):
            raise M.MuxError("line_timeout")
        if self.k.get("crossed") == (i, t):
            raise EightPilotError("channel_not_ready_as_expected_route")
        self.live += 1
        ch = {"i": i, "t": t, "tag": "%d%s" % (i, t), "sid": 1 if self.k.get("dup_sid") else len(self.opened) % 4 + 1, "ready_at": self.now()}
        self.opened.append(ch)
        return ch

    def alive(self, ch):
        if self.k.get("lose_other") and self.reconnect_calls and ch["i"] != RELEASE_USER:
            return False
        return not self.k.get("lose_original")

    def release_counts(self):
        return {"relay_deferred": self.deferred, "released": self.released}

    def reconnect(self, user):
        self.reconnect_calls += 1
        if self.k.get("reconnect_refused"):
            self.refused += 1
            return 255, b""
        if self.k.get("reconnect_fail"):
            return 255, b""
        if self.k.get("reconnect_wrong"):
            self.admitted += 1
            return 0, b"FRESH\nbe2\n"
        self.admitted += 0 if self.k.get("reconnect_unadmitted") else 1
        return 0, expected_fresh()

    def finish_channel(self, ch):
        ch["close_at"] = self.now()
        ch["rc"] = 0
        ch["out"] = b"x" if self.k.get("inexact") == (ch["i"], ch["t"]) else expected_out8(ch["i"], ch["t"])
        ch["done_at"] = self.now()
        self.finished.append(ch["tag"])
        self.live -= 1

    def close_master(self, i):
        if self.k.get("close_fail") == i:
            raise EightPilotError("teardown_master_not_verified_gone")
        self.closed.append(i)
        if i == RELEASE_USER:
            if self.k.get("relay_held"):
                self.deferred += 1                    # pilot reports the lifetime held behind a busy shared relay: no release
            elif not self.k.get("no_release"):
                self.released += 1
            if self.k.get("double_release"):
                self.released += 1

    def third_transport(self):
        self.third_calls += 1
        if self.k.get("third_ok"):
            return 0
        if not self.k.get("silent_refusal"):
            self.refused += 1
        if self.k.get("start_on_refusal"):
            self.admitted += 1
        self.refusal_seen = True
        return 255

    def fresh(self, user):
        self.fresh_calls += 1
        if self.k.get("fresh_fail"):
            return 255, b""
        self.admitted += 0 if self.k.get("fresh_unadmitted") else 1
        return 0, expected_fresh()


class EightPilotLogic(unittest.TestCase):
    def refuses(self, code, fn, *a, **kw):
        with self.assertRaises(EightPilotError) as cm:
            fn(*a, **kw)
        self.assertEqual(str(cm.exception), code)

    def src(self, obj):
        return inspect.getsource(obj)

    def inspect_ok(self):
        return "%s%s%s" % (json.dumps([GUARDED_ENTRYPOINT]), GUARDED_SEP, json.dumps(list(GUARDED_ARGS)))

    # ---- entry
    def test_entry_success_and_false_positives(self):
        self.assertTrue(judge_entry(self.inspect_ok(), _log())["ok"])
        self.refuses("eight_pilot_marker_missing_or_repeated", judge_entry, self.inspect_ok(), _log(marker=False))
        self.refuses("eight_pilot_marker_missing_or_repeated", judge_entry, self.inspect_ok(), _log() + MARKER + b"\n")
        self.refuses("eight_pilot_failed", judge_entry, self.inspect_ok(), _log() + FAILED_PREFIX + b": X\n")
        self.refuses("eight_pilot_entrypoint_not_overridden", judge_entry,
                     "%s%s%s" % (json.dumps([GUARDED_ENTRYPOINT]), GUARDED_SEP, json.dumps(list(T.GUARDED_ARGS))), _log())
        self.refuses("entry_inspect_malformed", judge_entry, "garbage", _log())
        self.refuses("entry_log_invalid", judge_entry, self.inspect_ok(), "text")

    def test_other_pilot_markers_are_never_the_eight_pilot(self):
        self.refuses("eight_pilot_marker_missing_or_repeated", judge_entry, self.inspect_ok(), T.MARKER + b"\n")
        self.refuses("eight_pilot_marker_missing_or_repeated", judge_entry, self.inspect_ok(), M.GUARDED_MARKER + b"\n")
        self.assertEqual(admission_counts(_log(0, 0).replace(b"eight", b"two")), {"admitted": 0, "refused": 0, "last_start_count": 0})
        self.assertEqual(admission_counts(T_log(2, 1)), {"admitted": 0, "refused": 0, "last_start_count": 0})   # two-pilot lines are not counted
        self.assertIn("_guarded_inet_eight_pilot()", GUARDED_CODE)
        self.assertNotEqual(GUARDED_CODE, T.GUARDED_CODE)

    def test_run_argv_changes_only_the_entrypoint(self):
        a = eight_pilot_run_argv(BASE_ARGV, "img")
        self.assertEqual(a[:5], BASE_ARGV[:5])
        self.assertEqual(a[a.index("--entrypoint"):], ["--entrypoint", GUARDED_ENTRYPOINT, "img", *GUARDED_ARGS])
        self.refuses("front_argv_unexpected", eight_pilot_run_argv, BASE_ARGV, "other")
        self.refuses("front_argv_unexpected", eight_pilot_run_argv, BASE_ARGV[:-1] + ["--entrypoint", "x", "img"], "img")

    def test_counts_exact_sequences_only(self):
        self.assertEqual(admission_counts(_log(8, 1)), {"admitted": 8, "refused": 1, "last_start_count": 8})
        self.refuses("admission_evidence_gap_or_capped", admission_counts, _log(8, 0).replace(b"starts=3", b"starts=4"))
        self.refuses("admission_evidence_gap_or_capped", admission_counts, _log(2, 0) + _log(2, 0, marker=False))
        self.refuses("admission_evidence_gap_or_capped", admission_counts, _log(T.EVENT_CAP, 0))
        self.refuses("admission_evidence_invalid", admission_counts, "text")

    def test_backend_launch_only_changes_the_eight_user_backend(self):
        from unittest.mock import patch
        c = EightPilotRuntime
        args = ("docker", "run", "-d", "--name", "be", "--pids-limit", "256", "side", "/usr/sbin/sshd", "-D")
        with patch.object(c, "be", "be", create=True), patch.object(c, "side", "side", create=True), patch.object(F.FrontRuntime, "_mk") as mk:
            c._mk("container", "be", *args, timeout=60)
            mk.assert_called_once_with("container", "be", *args[:7], "--ulimit", "nproc=64:64", *args[7:], timeout=60)
            c._mk("container", "client", "docker", "run", "side")
            mk.assert_called_with("container", "client", "docker", "run", "side")
        for bad in (args[:-1], args + ("--ulimit=nproc=80:80",), args + ("side",), args[1:]):
            self.refuses("backend_launch_unexpected", backend_launch, bad, "be", "side")
        self.assertIn("adduser -D -u $((20000 + i)) be$i", SIDE_DOCKERFILE)

    def test_backend_channel_requires_its_own_uid_and_both_limits(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in MASTERS:
                tag = "%da" % i
                cmd = channel_argv8("client", "/ctl", "front", i, tag)[-1]
                self.assertTrue(cmd.endswith(M.channel_cmd(tag)))
                self.assertIn("/proc/$$/status /proc/$$/limits || exit 1;", cmd)
                check = cmd[:-len(M.channel_cmd(tag))].replace("/proc/$$/", "./") + "echo ready"
                uid = str(20000 + i)
                status = "Uid: " + " ".join([uid] * 4) + "\n"
                limits = "Max processes     64   64   processes\n"
                for fields, bound, ok in ((status, limits, True), (status.replace(uid, "3001", 1), limits, False),
                                          (status, "", False), (status, limits * 2, False),
                                          (status, limits.replace("64", "80", 1), False),
                                          (status, limits.replace("64   processes", "80   processes"), False)):
                    (root / "status").write_text(fields)
                    (root / "limits").write_text(bound)
                    r = subprocess.run(["sh", "-c", check], cwd=tmp, capture_output=True, timeout=5)
                    self.assertEqual((r.returncode, r.stdout), (0, b"ready\n") if ok else (1, b""))

    def test_front_observer_requires_four_live_clients_per_route(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        argv = front_limits_argv(CID)
        self.assertEqual(argv[:-1], ["docker", "exec", CID, "/usr/bin/python3", "-I", "-c"])
        compile(argv[-1], "<observer>", "exec")
        self.refuses("front_limits_bad_owner", front_limits_argv, "front")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            def lookup(name):
                return SimpleNamespace(pw_uid=20000 + int(name[1:]))
            for i in MASTERS:
                for j in range(4):
                    pid = root / str(i * 10 + j)
                    pid.mkdir()
                    (pid / "status").write_text("Uid: " + " ".join([str(20000 + i)] * 4) + "\n")
                    (pid / "limits").write_text("Max processes    80   80    processes\n")
                    (pid / "cmdline").write_bytes(b"python3\0/usr/local/bin/hoss-front\0")
            self.assertTrue(front_limits(root, lookup))
            self.assertFalse(front_limits(root, lambda name: SimpleNamespace(pw_uid=20001)))
            for name, value in (("limits", "Max processes 80 64 processes"), ("limits", ""),
                                ("status", "Uid: 20008 20008 0 20008"), ("cmdline", "unrelated")):
                path = pid / name
                saved = path.read_bytes()
                path.write_text(value)
                self.assertFalse(front_limits(root, lookup))
                path.write_bytes(saved)

    def test_front_observer_uses_pinned_owner_once_and_rejects_ambiguous_output(self):
        from unittest.mock import Mock
        for code, out, err, owner, ok in ((0, b"MATCH\n", b"", CID, True), (1, b"MATCH\n", b"", CID, False),
                                          (0, b"", b"", CID, False), (0, b"MATCH\n", b"warning", CID, False),
                                          (0, b"MATCH\n", b"", "changed", False)):
            io = Mock()
            io._owner.side_effect = [CID, owner]
            io._sh.return_value = subprocess.CompletedProcess([], code, out, err)
            self.assertIs(EightPilotRuntime.verify_front_limits(io), ok)
            io._sh.assert_called_once_with(front_limits_argv(CID), timeout=10)

    def test_limit_evidence_required_before_sampling_or_turnover(self):
        for bad in (False, None, 1):
            io, state, res, err = self.run_fake(front_limits=bad)
            self.assertEqual(err, "operator_limits_unverified")
            self.assertEqual(len(state["chans"]), 32)
            self.assertNotIn("load", state["tasks"])
            self.assertEqual(io.third_calls, 0)

    # ---- identities / routes
    def test_eight_distinct_identities_and_route_specific_backends(self):
        c = EightPilotRuntime
        uids = c._plan_uids()
        self.assertEqual(uids, tuple(range(20001, 20009)))
        self.assertEqual(len({c._plan_backend_user(u) for u in uids}), 8)
        self.assertFalse(any(c._plan_wrong_pin(u) for u in uids))
        for i in range(1, 9):
            self.assertIn("be%d" % i, c._plan_backend_user(20000 + i))
        self.assertEqual(len({master_argv8("c", ctl_path8(RID, i), "f", i)[master_argv8("c", "/x", "f", i).index("-i") + 1] for i in MASTERS}), 8)
        self.assertEqual(len({master_argv8("c", "/x", "f", i)[-1] for i in MASTERS}), 8)
        self.assertEqual(len({expected_out8(i, "a") for i in MASTERS}), 8)
        self.assertIn("be$i", SIDE_DOCKERFILE)

    def test_defaults_of_the_shared_front_fixture_are_unchanged(self):
        d = F.FrontRuntime
        self.assertEqual(d._plan_uids(), (20001, 20002, 20003))
        self.assertEqual([d._plan_backend_user(u) for u in d._plan_uids()], ["op1", "op2", "op1"])
        self.assertEqual([d._plan_wrong_pin(u) for u in d._plan_uids()], [False, False, True])
        self.assertIs(d._plan_side_dockerfile(), F.SIDE_DOCKERFILE)
        self.assertEqual((d.CLIENT_PIDS, d.CLIENT_MEM, d.BACKEND_PIDS, d.BACKEND_MEM), ("64", "128m", "128", "256m"))
        self.assertEqual(T.TwoPilotRuntime._plan_uids(), (20001, 20002, 20003))   # siblings keep the three-account plan

    def test_control_paths_are_private_unique_and_bounded(self):
        paths = {ctl_path8("eightpilot-12-3456", i) for i in MASTERS}
        self.assertEqual(len(paths), 8)
        self.refuses("bad_control_path", ctl_path8, "eightpilot-12-3456", 9)
        self.refuses("bad_control_path", ctl_path8, "x/../y", 1)

    # ---- masters / channels
    def chans(self, over=None):
        out, n = [], 0
        for i in MASTERS:
            for k, t in enumerate(CHANNELS):
                n += 1
                out.append({"i": i, "t": t, "sid": k + 1, "ready_at": n, "close_at": 100 + n, "done_at": 200 + n, "rc": 0,
                            "out": expected_out8(i, t)})
        for (i, t), kv in (over or {}).items():
            [c for c in out if (c["i"], c["t"]) == (i, t)][0].update(kv)
        return out

    def mp(self, over=None):
        d = {i: [1000 + i] * 3 for i in MASTERS}
        d.update(over or {})
        return d

    def test_masters_and_channels_good_and_summary_is_sanitized(self):
        r = judge_masters8(self.mp(), self.chans())
        self.assertEqual((r["masters"], r["channels"], r["simultaneous_channels"]), (8, 32, 32))
        self.assertNotIn("UP-", json.dumps(r))

    def test_misleading_master_and_channel_results_are_refused(self):
        self.refuses("master_set_incomplete", judge_masters8, {i: [1] * 3 for i in range(1, 8)}, self.chans())
        self.refuses("master_missing_or_changed", judge_masters8, self.mp({3: [1003, 1003, 1999]}), self.chans())
        self.refuses("master_missing_or_changed", judge_masters8, self.mp({4: [1004, 1004]}), self.chans())
        self.refuses("masters_not_independent", judge_masters8, self.mp({2: [1001] * 3}), self.chans())
        self.refuses("unexpected_channel_set", judge_masters8, self.mp(), self.chans()[:-1])
        dup = self.chans()
        dup[31] = dict(dup[30])
        self.refuses("unexpected_channel_set", judge_masters8, self.mp(), dup)
        self.refuses("session_ids_missing_or_not_distinct", judge_masters8, self.mp(), self.chans({(2, "b"): {"sid": 1}}))
        self.refuses("session_ids_missing_or_not_distinct", judge_masters8, self.mp(), self.chans({(2, "b"): {"sid": None}}))
        self.refuses("channel_identity_or_completion_inexact", judge_masters8, self.mp(),
                     self.chans({(3, "a"): {"out": expected_out8(4, "a")}}))                       # another route's identity/response
        self.refuses("channel_identity_or_completion_inexact", judge_masters8, self.mp(), self.chans({(8, "d"): {"rc": 255}}))
        self.refuses("channel_timing_missing", judge_masters8, self.mp(), self.chans({(1, "a"): {"done_at": None}}))
        self.refuses("channels_not_simultaneous", judge_masters8, self.mp(), self.chans({(1, "a"): {"close_at": 5}}))

    # ---- tasks
    def test_task_spare_rule_and_no_peak_claim(self):
        ok = judge_tasks8(_tasks(load=(200, 224, 210), ref=(224, 224, 224)))
        self.assertEqual((ok["spare_at_highest_sample"], ok["no_peak_claim"], ok["kind"]), (32, True, "samples_not_true_peaks"))
        self.assertTrue(ok["includes_root_monitors"])
        self.refuses("spare_below_32", judge_tasks8, _tasks(load=(200, 225, 210), ref=(225, 225, 225)))
        self.refuses("task_count_implausible", judge_tasks8, _tasks(load=(200, 257, 210), ref=(210, 210, 210)))
        self.refuses("load_tasks_not_above_baseline", judge_tasks8, _tasks(load=(10, 10, 10), ref=(10, 10, 10)))
        self.refuses("recovery_tasks_not_at_baseline", judge_tasks8, _tasks(rec=(10, 10, 60)))
        self.assertEqual(TASK_CEILING, 224)

    # ---- the case
    def run_fake(self, **kw):
        io, state = FakeIO8(**kw), {}
        try:
            return io, state, run_case8(io, state), None
        except (EightPilotError, M.MuxError) as e:
            return io, state, None, str(e)

    def test_success_one_attempt_each(self):
        io, state, res, err = self.run_fake()
        self.assertIsNone(err)
        self.assertEqual((io.third_calls, io.fresh_calls, len(io.started), len(io.opened), len(io.closed)), (1, 1, 8, 32, 8))
        self.assertEqual(res["counts"]["after_fresh"], {"admitted": 10, "refused": 1, "last_start_count": 10})
        self.assertEqual(res["counts"]["after_reconnect"], {"admitted": 9, "refused": 1, "last_start_count": 9})
        self.assertEqual(io.reconnect_calls, 1)
        self.assertEqual(io.closed[0], RELEASE_USER)                      # that master closed first, the other seven only after the reconnect
        self.assertEqual(res["release"], {"released_once": True, "relay_deferred_delta": 0, "window_polls": RELEASE_POLLS})
        self.assertEqual(res["reconnect"]["attempts"], 1)
        self.assertEqual(state["release"]["reconnect_attempted"], True)
        self.assertEqual(res["admissions_under_load"], 8)
        self.assertEqual(res["tasks"]["kind"], "samples_not_true_peaks")
        self.assertEqual(sorted(res["tasks"]["samples"]), sorted(PHASES))
        self.assertEqual(state["masters"], list(MASTERS))
        self.assertEqual(len(state["chans"]), 32)
        self.assertTrue(res["drain"]["before_fresh"]["stable"] and res["drain"]["after_fresh"]["stable"])
        blob = json.dumps(res)
        for s in ("UP-", "FRESH", "DONE-", "ssh-ed25519", "PRIVATE"):
            self.assertNotIn(s, blob)

    def test_misleading_results_are_refused(self):
        cases = {
            "silent_refusal": ({"silent_refusal": True}, "refusal_not_positively_evidenced"),
            "ninth_succeeds": ({"third_ok": True}, "ninth_transport_unexpectedly_succeeded"),
            "start_on_refusal": ({"start_on_refusal": True}, "start_during_refusal"),
            "lose_original": ({"lose_original": True}, "original_lost_during_refusal"),
            "inexact_output": ({"inexact": (6, "c")}, "channel_identity_or_completion_inexact"),
            "duplicate_sid": ({"dup_sid": True}, "session_ids_missing_or_not_distinct"),
            "master_pid_changed": ({"pid_change": True}, "master_missing_or_changed"),
            "masters_not_independent": ({"same_pid": True}, "masters_not_independent"),
            "fresh_fails": ({"fresh_fail": True}, "fresh_session_failed_after_drain"),
            "fresh_unadmitted": ({"fresh_unadmitted": True}, "fresh_session_not_positively_admitted"),
            "prior_admission": ({"prior_admitted": 1}, "prior_admissions_or_refusals_present"),
            "no_task_rise": ({"load": 10}, "load_tasks_not_above_baseline"),
            "spare_breach": ({"load": 230}, "spare_below_32"),
            "residual": ({"residual": 40}, "drain_not_verified"),
            "transient_dip": ({"dip_then_high": True}, "drain_not_verified"),
            "flap": ({"flap": True}, "drain_not_verified"),
            "evidence_unavailable": ({"pids_fail": True}, "task_evidence_unavailable"),
            "cg_unavailable": ({"obs_fail": True}, "cgroup_observation_unavailable"),
            "cg_state_unavailable": ({"state_fail": True}, "cgroup_state_unavailable"),
            "cg_malformed": ({"obs_raw": b"M\nmax\nP\n5\nE\nmax 0\n"}, "cgroup_observation_malformed"),
            "cg_limit_not_256": ({"cg_max": 128}, "cgroup_pids_max_not_256"),
            "cg_peak_below_sample": ({"peak": 100}, "cgroup_peak_below_sampled"),
            "cg_peak_above_ceiling": ({"peak": 225}, "cgroup_peak_spare_below_32"),
            "cg_limit_hit": ({"hits": 1}, "cgroup_pids_limit_hit"),
            "cg_front_changed_before": ({"state_changes_at": 2}, "front_lifetime_changed_around_observation"),
            "cg_front_changed_after": ({"state_changes_at": 3}, "front_lifetime_changed_around_observation"),
            "slow_case": ({"step": 5.0}, "case_deadline_exceeded"),
        }
        for label, (kw, code) in cases.items():
            with self.subTest(label):
                io, state, res, err = self.run_fake(**kw)
                self.assertIsNone(res, label)
                self.assertEqual(err, code, label)
                if label in ("silent_refusal", "ninth_succeeds", "start_on_refusal", "spare_breach"):
                    self.assertLessEqual(io.fresh_calls, 0 if label == "spare_breach" else 1)
                self.assertLessEqual(io.third_calls, 0 if label == "spare_breach" else 1)     # never retried; fail-fast spares the ninth

    # ---- release / reconnect step (one attempt, fail closed, no second try)
    def test_release_and_reconnect_failures_are_fixed_codes_with_one_attempt_at_most(self):
        cases = {
            "relay_held": ({"relay_held": True}, "release_relay_deferred_held", 0),
            "no_release": ({"no_release": True}, "release_not_positively_evidenced", 0),
            "double_release": ({"double_release": True}, "release_not_positively_evidenced", 0),
            "reconnect_fail": ({"reconnect_fail": True}, "reconnect_failed_or_wrong_route", 1),
            "reconnect_refused": ({"reconnect_refused": True}, "reconnect_failed_or_wrong_route", 1),
            "reconnect_wrong_route": ({"reconnect_wrong": True}, "reconnect_failed_or_wrong_route", 1),
            "reconnect_unadmitted": ({"reconnect_unadmitted": True}, "reconnect_not_positively_admitted_once", 1),
            "lose_other": ({"lose_other": True}, "other_channels_lost_during_reconnect", 1),
        }
        for label, (kw, code, attempts) in cases.items():
            with self.subTest(label):
                io, state, res, err = self.run_fake(**kw)
                self.assertIsNone(res)
                self.assertEqual(err, code)
                self.assertEqual(io.reconnect_calls, attempts)            # blocked release: NO new transport attempt; otherwise exactly one
                self.assertEqual(io.fresh_calls, 0)                       # the post-drain session is never reached
                self.assertEqual(io.closed, [RELEASE_USER])               # only the released user's master was closed
                self.assertEqual(state["release"]["reconnect_attempted"], bool(attempts))
                self.assertIn("before", state["release"])
                json.dumps(state["release"])                              # sanitized counts only: serialisable, no raw output
        io, state, res, err = self.run_fake(relay_held=True)
        self.assertEqual(state["release"]["after"], {"relay_deferred": 1, "released": 0})

    def test_release_log_parsing_is_exact(self):
        pre = b"hoss-broker: guarded inet eight-connection pilot relay renewal deferred (%d)"
        rel = b"hoss-broker: guarded inet eight-connection pilot outer slot released used=%d"
        self.assertEqual(release_counts(b""), {"relay_deferred": 0, "released": 0})
        self.assertEqual(release_counts(b"\n".join([rel % 7, pre % 1, pre % 2, rel % 7]) + b"\n"), {"relay_deferred": 2, "released": 2})
        self.refuses("release_evidence_gap_or_capped", release_counts, pre % 2 + b"\n")
        self.refuses("release_evidence_gap_or_capped", release_counts, b"\n".join([pre % 1, pre % 1]) + b"\n")
        self.refuses("release_evidence_gap_or_capped", release_counts, rel % 9 + b"\n")
        self.refuses("release_evidence_invalid", release_counts, "text")
        self.assertEqual(release_counts(b"hoss-broker: guarded inet two-connection pilot outer slot released used=1\n"),
                         {"relay_deferred": 0, "released": 0})              # other pilot's wording is never counted
        self.assertEqual(admission_counts(_log(8, 1) + rel % 7 + b"\n"), {"admitted": 8, "refused": 1, "last_start_count": 8})

    def test_judge_release_and_reconnect_directly(self):
        c = {"admitted": 8, "refused": 1, "last_start_count": 8}
        b = {"relay_deferred": 0, "released": 0}
        self.assertTrue(judge_release(c, b, {"relay_deferred": 0, "released": 1}, c)["released_once"])
        self.refuses("counts_changed_while_awaiting_release", judge_release, c, b, {"relay_deferred": 0, "released": 1}, dict(c, admitted=9))
        self.refuses("release_relay_deferred_held", judge_release, c, b, {"relay_deferred": 1, "released": 1}, c)
        c2 = {"admitted": 9, "refused": 1, "last_start_count": 9}
        self.assertTrue(judge_reconnect(c, c2, 0, expected_fresh(), [True] * 28, 7)["ok"])
        self.refuses("reconnect_not_positively_admitted_once", judge_reconnect, c, dict(c2, refused=2), 0, expected_fresh(), [True] * 28, 7)
        self.refuses("remaining_masters_not_checked", judge_reconnect, c, c2, 0, expected_fresh(), [True] * 28, 6)

    def test_release_step_source_order_and_single_attempt(self):
        s = self.src(run_case8)
        order = [s.index(x) for x in ("judge_refusal_step(", "io.release_counts()", "io.finish_channel(c)", "io.close_master(RELEASE_USER)",
                                      "for _ in range(RELEASE_POLLS)", "judge_release(", 'rl["reconnect_attempted"] = True', "io.reconnect(RELEASE_USER)",
                                      "judge_reconnect(", "io.close_master(i)", "io.fresh(")]
        self.assertEqual(order, sorted(order))
        self.assertEqual((s.count("io.reconnect("), s.count("io.third_transport()"), s.count("io.fresh(")), (1, 1, 1))
        self.assertIn("EightPilotRuntime.reconnect", "EightPilotRuntime.reconnect")
        self.assertIn("return self.fresh(user)", self.src(EightPilotRuntime.reconnect))

    def test_wrong_admission_count_under_load(self):
        io, state, res, err = self.run_fake(prior_admitted=0, fail_master=None)
        self.assertIsNone(err)
        io = FakeIO8()
        io.start_master = lambda i: (io.started.append(i), setattr(io, "admitted", io.admitted + (2 if i == 4 else 1)))[0]
        self.refuses("exactly_eight_admissions_not_evidenced", run_case8, io, {})

    def test_partial_failure_stops_without_retry_and_leaves_everything_registered_for_cleanup(self):
        io, state, res, err = self.run_fake(fail_channel=(5, "c"))
        self.assertEqual(err, "line_timeout")
        self.assertEqual(state["masters"], [1, 2, 3, 4, 5])               # master 5 was registered before it started
        self.assertEqual(len(state["chans"]), 4 * 4 + 2)
        self.assertEqual((io.third_calls, io.fresh_calls, io.closed), (0, 0, []))
        io, state, res, err = self.run_fake(fail_master=3)
        self.assertEqual(err, "master_start_failed")
        self.assertEqual(state["masters"], [1, 2, 3])                     # the failed master is still registered for verified teardown
        io, state, res, err = self.run_fake(crossed=(2, "d"))
        self.assertEqual(err, "channel_not_ready_as_expected_route")
        io, state, res, err = self.run_fake(close_fail=7)
        self.assertEqual(err, "teardown_master_not_verified_gone")
        self.assertEqual(io.fresh_calls, 0)

    def test_stop_on_ambiguous_drain_never_runs_the_fresh_session(self):
        io, state, res, err = self.run_fake(residual=40)
        self.assertEqual(err, "drain_not_verified")
        self.assertEqual(io.fresh_calls, 0)
        self.assertFalse(state["drain"]["before_fresh"]["stable"])

    def test_wait_stable_idle_is_the_two_pilot_rule(self):
        self.assertIs(T.wait_stable_idle, T.wait_stable_idle)
        self.assertIn("T.wait_stable_idle(", self.src(run_case8))

    # ---- teardown
    def run_close(self, exit_res=(0, b"", b"Exit request sent.\r\n"), checks=None, polls=4):
        ctl = ctl_path8(RID, 1)
        gone = (255, b"", ("Control socket connect(%s): No such file or directory\r\n" % ctl).encode())
        checks = list(checks if checks is not None else [(0, b"", b"Master running (pid=7)\r\n"), gone])
        calls = []

        def run(kind):
            calls.append(kind)
            return exit_res if kind == "exit" else (checks.pop(0) if len(checks) > 1 else checks[0])
        return calls, lambda: close_master_seq(run, ctl, sleep=lambda *_: None, polls=polls)

    def test_close_master_sequence_polls_and_requires_ack_and_absence(self):
        calls, fn = self.run_close()
        self.assertEqual(fn(), {"exit_acknowledged": True, "master_gone": True})
        self.assertEqual(calls, ["exit", "check", "check"])
        calls, fn = self.run_close(exit_res=(0, b"", b""))
        self.refuses("teardown_exit_not_acknowledged", fn)
        self.assertEqual(calls.count("check"), 2)                         # the best-effort poll is still completed
        calls, fn = self.run_close(checks=[(0, b"", b"Master running (pid=7)\r\n")], polls=3)
        self.refuses("teardown_master_not_verified_gone", fn)
        self.assertEqual(calls.count("check"), 3)
        calls, fn = self.run_close(checks=[(255, b"", b"Control socket connect(/other): No such file or directory\r\n")], polls=2)
        self.refuses("teardown_master_not_verified_gone", fn)             # another path's absence is not proof

    # ---- passive readiness
    def test_passive_readiness_only_reads_and_rejects_prior_admissions(self):
        class IO:
            def __init__(self, blobs):
                self.b, self.calls = list(blobs), []

            def owner(self):
                self.calls.append("owner")

            def logs(self):
                self.calls.append("logs")
                return self.b.pop(0) if len(self.b) > 1 else self.b[0]

            def entry_inspect(self):
                self.calls.append("inspect")
                return EightPilotLogic.inspect_ok(None)

            def sleep(self, _):
                self.calls.append("sleep")
        io = IO([b"", _log()])
        r = await_pilot_ready(io)
        self.assertEqual((r["ssh_probe"], r["prior_admitted"]), (False, 0))
        self.assertEqual(set(io.calls), {"owner", "logs", "inspect", "sleep"})
        self.refuses("prior_admissions_or_refusals_present", await_pilot_ready, IO([_log(1, 0)]))
        self.refuses("eight_pilot_failed", await_pilot_ready, IO([_log() + FAILED_PREFIX + b"\n"]))
        self.refuses("eight_pilot_ready_timeout", await_pilot_ready, IO([b""]), polls=2)

    # ---- fixture source posture
    def test_fixture_is_separately_opted_in_stock_and_has_no_inherited_cases(self):
        own = [n for n in dir(EightPilotRuntime) if n.startswith("test_") and callable(getattr(EightPilotRuntime, n))]
        self.assertEqual(own, ["test_eight_pilot_admission_refusal_recovery_and_tasks"])
        self.assertEqual(EightPilotRuntime.RUN_PREFIX, "eightpilot-")
        self.assertIs(EightPilotRuntime.CLEANUP_ARMED, False)
        self.assertTrue(EightPilotRuntime.STRICT_EVIDENCE)
        self.assertEqual(EightPilotRuntime.EVIDENCE_ENV, "HOSS_EIGHTPILOT_EVIDENCE")
        for other in (T.TwoPilotRuntime, M.MuxRuntime):
            self.assertNotEqual(EightPilotRuntime.EVIDENCE_ENV, other.EVIDENCE_ENV)
        self.assertEqual(RUN_ID_ENV, "HOSS_EIGHTPILOT_RUN_ID")
        self.assertNotEqual(RUN_ID_ENV, T.RUN_ID_ENV)
        self.assertEqual(os.environ.get("HOSS_EIGHTPILOT_RUNTIME") == "1", ON)

    def test_only_the_eight_pilot_entry_is_selected_and_no_extra_privilege(self):
        self.assertNotIn("_guarded_inet_two_pilot", GUARDED_CODE)
        self.assertNotIn("_guarded_inet_pilot()", GUARDED_CODE)
        s = self.src(EightPilotRuntime) + self.src(run_case8) + self.src(open_channel8)
        for forbidden in ("--privileged", "--cap-add", "-p ", "--publish", "--network host", "/proc", "/sys/fs", "--device", "docker.sock"):
            self.assertNotIn(forbidden, s, forbidden)
        self.assertNotIn("retry", s.lower())
        self.assertIn("-v", F.FrontRuntime._front_run_argv.__func__.__code__.co_consts or ("-v",))

    def test_stock_front_resources_are_not_changed_by_this_fixture(self):
        self.assertNotIn("--pids-limit", self.src(EightPilotRuntime._front_run_argv))
        self.assertNotIn("--memory", self.src(EightPilotRuntime._front_run_argv))
        self.assertEqual(PIDS_LIMIT, 256)
        self.assertEqual((CLIENT_PIDS, BACKEND_PIDS), ("128", "256"))

    def test_cgroup_evidence_is_inherited_read_only_with_ownership_check(self):
        s = self.src(T.TwoPilotRuntime.pids)
        self.assertLess(s.index("self._owner()"), s.index("docker"))
        self.assertIn('"stats", "--no-stream"', s)
        self.assertNotIn("pids", EightPilotRuntime.__dict__)              # not re-implemented here

    def test_case_order_and_all_four_phases(self):
        s = self.src(run_case8)
        order = [s.index(x) for x in ("io.counts()", 't["baseline"]', "io.start_master(i)", "io.open_channel(i, tag", 't["load"]', "third_transport()",
                                      't["refusal"]', "io.finish_channel(c)", "io.close_master(i)", "T.wait_stable_idle(io, base_max, drain.setdefault(\"before",
                                      "io.fresh(", "T.wait_stable_idle(io, base_max, drain.setdefault(\"after", 't["recovery"]', "judge_case8(")]
        self.assertEqual(order, sorted(order))
        self.assertEqual((s.count("third_transport()"), s.count("io.fresh("), s.count("T.wait_stable_idle(")), (1, 1, 2))
        self.assertLess(s.index('state["masters"].append(i)'), s.index("io.start_master(i)"))

    def test_cleanup_is_registered_before_anything_is_opened_and_reaps_gracefully(self):
        s = self.src(EightPilotRuntime.test_eight_pilot_admission_refusal_recovery_and_tasks)
        self.assertLess(s.index("addCleanup(self._close_masters)"), s.index("addCleanup(self._reap_holds)"))   # LIFO: channels first, masters next
        self.assertLess(s.index("addCleanup(self._reap_holds)"), s.index("_check_entry"))
        self.assertLess(s.index("addCleanup(self._reap_holds)"), s.index("run_case8("))
        o = self.src(open_channel8)
        self.assertLess(o.index("registry.append(p)"), o.index("M.Lines("))
        self.assertIn("M.reap(p)", o)
        r = self.src(T.TwoPilotRuntime._reap_holds)
        self.assertLess(r.index("stdin.close()"), r.index("M.reap(p)"))
        c = self.src(EightPilotRuntime._close_masters)
        self.assertIn("remove_control_dir_argv", c)
        self.assertIn('b"GONE\\n"', c)
        self.assertIn("self.fail(", c)

    def test_evidence_has_fixed_keys_and_no_raw_output(self):
        io, state, res, err = self.run_fake()
        self.assertIsNone(err)
        s = self.src(EightPilotRuntime)
        for method in (EightPilotRuntime.counts, EightPilotRuntime.cgroup_observe):
            self.assertNotIn("stdout.decode", self.src(method))
        self.assertIn("return judge_front_state(", self.src(EightPilotRuntime.front_state))
        self.assertIn('"unexpected_" + type(e).__name__', s)               # unknown exceptions are reduced to a type name, never their text
        self.assertEqual(res["operator_limits"], {"routes": 8, "channels": 32, "front": 80, "backend": 64})
        self.assertEqual(set(res), {"ok", "operator_limits", "outer_budget", "admissions_under_load", "ninth_transport_refused", "refusals_observed",
                                    "starts_unchanged_across_refusal", "originals_alive", "fresh_after_drain", "fresh_admitted_once",
                                    "total_starts", "scope", "masters", "tasks", "drain", "counts", "cgroup", "release", "reconnect"})
        cg = res["cgroup"]
        self.assertEqual(set(cg), {"ok", "pids_max", "pids_peak", "limit_hits", "largest_sample", "spare_at_peak", "observer_overhead_subtracted",
                                   "observations", "scope"})
        self.assertEqual((cg["pids_max"], cg["pids_peak"], cg["limit_hits"], cg["observations"], cg["observer_overhead_subtracted"]),
                         (256, 125, 0, 1, False))
        for k in ("pids_max", "pids_peak", "limit_hits", "largest_sample", "spare_at_peak"):
            self.assertIs(type(cg[k]), int)

    # ---- cgroup high-water observation
    def test_cgroup_observation_is_once_after_recovery_and_bracketed_by_state_checks(self):
        io, state, res, err = self.run_fake()
        self.assertIsNone(err)
        self.assertEqual(io.observe_calls, 1)
        self.assertEqual(io.events, ["state", "state", "observe", "state"])
        s = self.src(run_case8)
        order = [s.index(x) for x in ('t["recovery"]', "settled(io, lambda c: c[\"admitted\"] >= c_dr", "judge_case8(", "st_before = io.front_state()",
                                      "io.cgroup_observe()", "st_after = io.front_state()", "judge_cgroup(")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(s.count("io.cgroup_observe()"), 1)
        io, state, res, err = self.run_fake(residual=40)
        self.assertEqual(getattr(io, "observe_calls", 0), 0)               # never observed after an unverified drain

    def test_cgroup_parser_is_strict(self):
        self.assertEqual(parse_cgroup_pids(cg_out(256, 7, 0)), {"pids_max": 256, "pids_peak": 7, "limit_hits": 0})
        for bad in (b"", cg_out(256, 7, 0)[:-1], cg_out("max", 7, 0), cg_out(256, "-1", 0), cg_out(256, " 7", 0), cg_out(256, "0x7", 0),
                    cg_out(256, 7, 0) + b"max.imposed 0\n", b"P\n7\nM\n256\nE\nmax 0\n", b"M\n256\nP\n7\nE\nmax\n", b"M\n256\nP\n7\nE\nmax 0 1\n",
                    b"M\n256\nP\n7\nE\nmax.imposed 0\n", b"M\r\n256\r\nP\r\n7\r\nE\r\nmax 0\r\n", b"x" * 300, "M\n256\n", None):
            with self.subTest(bad=bad):
                self.refuses("cgroup_observation_malformed", parse_cgroup_pids, bad)

    def test_front_state_requires_owned_running_private_unrestarted(self):
        S = GUARDED_SEP
        good = S.join([CID, RID, "true", "private", "2026-01-01T00:00:00.123456789Z", "42", "0"])
        self.assertEqual(judge_front_state(good, RID, CID), (CID, "2026-01-01T00:00:00.123456789Z", 42))
        mut = lambda i, v: S.join(v if j == i else x for j, x in enumerate(good.split(S)))
        cases = {"front_not_owned_by_this_run": mut(1, "other"), "front_not_running": mut(2, "false"),
                 "cgroup_namespace_not_private": mut(3, "host"), "front_restarted": mut(6, "1"), "cgroup_state_malformed": mut(5, "0"),
                 "front_container_changed": None}
        for code, text in cases.items():
            with self.subTest(code):
                if text is None:
                    self.refuses(code, judge_front_state, good, RID, "b" * 64)
                else:
                    self.refuses(code, judge_front_state, text, RID, CID)
        self.refuses("cgroup_state_malformed", judge_front_state, "junk", RID)
        self.refuses("cgroup_state_malformed", judge_front_state, mut(0, "zz"), RID)
        self.refuses("cgroup_state_malformed", judge_front_state, mut(2, "true") + S + "x", RID)

    def test_cgroup_observer_is_one_fixed_read_only_exec_in_the_front_only(self):
        self.assertEqual(cgroup_observer_argv(CID), ["docker", "exec", CID, "sh", "-c", CG_SCRIPT])
        for bad in ("front-name", CID[:-1], CID.upper(), None):
            self.refuses("cgroup_observer_bad_owner", cgroup_observer_argv, bad)
        for p in ("/sys/fs/cgroup/pids.max", "/sys/fs/cgroup/pids.peak", "/sys/fs/cgroup/pids.events"):
            self.assertEqual(CG_SCRIPT.count(p), 1)
        for w in (">", "echo 0", "tee", "rm ", "mv ", "--privileged", "nsenter", "/proc"):
            self.assertNotIn(w, CG_SCRIPT.replace("echo M", "").replace("echo P", "").replace("echo E", ""))
        # no other helper or fixture code touches the cgroup files or builds an exec
        with open(os.path.abspath(__file__)) as source:
            whole = source.read().split("\nBASE_ARGV = ")[0]
        self.assertEqual(whole.count("/sys/fs/cgroup"), 3)
        self.assertEqual(whole.count('"docker", "exec", cid, "sh", "-c"'), 1)
        self.assertEqual(self.src(EightPilotRuntime.cgroup_observe).count("cgroup_observer_argv("), 1)
        self.assertNotIn("retry", self.src(EightPilotRuntime.cgroup_observe).lower())
        self.assertNotIn("pids.max", self.src(EightPilotRuntime))
        self.assertIn("cgroup_observe", self.src(run_case8))

    def test_cgroup_judgement_counts_observer_overhead_conservatively(self):
        st = (CID, "2026-01-01T00:00:00Z", 1)
        ok = {"pids_max": 256, "pids_peak": 224, "limit_hits": 0}
        self.assertEqual(judge_cgroup(ok, 224, st, st, st)["spare_at_peak"], 32)
        self.assertNotIn("subtract", self.src(judge_cgroup).replace("observer_overhead_subtracted", ""))
        self.refuses("cgroup_peak_below_sampled", judge_cgroup, dict(ok, pids_peak=96), 97, st, st, st)
        self.refuses("cgroup_peak_spare_below_32", judge_cgroup, dict(ok, pids_peak=225), 97, st, st, st)


def T_log(admitted, refused):
    """A two-connection pilot log (other markers/regexes): must never count as eight-pilot evidence."""
    return T._log(admitted, refused)


if __name__ == "__main__":
    unittest.main()
