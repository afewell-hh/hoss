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
from an INSTRUMENTED COPY of the build context in which ONLY the copied hoss_broker.py differs (three exact-once guarded edits; the broker's socket
family check is NOT rewritten: the copy calls the unmodified broker's internal, disabled Broker._candidate_stream_attach_inet); the
repository files and the default fixtures are never modified:
  1. (no source edit: the former family-check substitution was removed in favour of the explicit candidate attach method);
  2. in main_front the authentication-sshd start is REPLACED by a fixture-only TCP listener on 0.0.0.0:2200 inside the INTERNAL Docker
     network (no host mapping, no published port), an explicit SupervisorCollector(ConnectionReservations(1)), the actual
     _candidate_inetd_starter() wrapped only to record evidence, and a poll() wrapper that records the release; the reservation, report and
     reap semantics are the library's own and are not touched;
  (the AUX edit's replacement now attaches the listener through that method); 3. the fixture listener is closed when the broker's run loop ends.
Staging, the control/path checks, PID 1, the transport limits, the sshd config, the image pins, confinement and the relay are unchanged.
Evidence recorded by the broker (root-only 0600 file on the control volume), plain integers and enumerated names only (v=1):
  {"v":1,"event":"starter"|"released","n":<connection number>,"held":<reservations held>,"pending":<supervisors not yet collected>}.
A starter record must show held==1 (the reservation was taken BEFORE the starter) and pending==0; the matching released record must show held==0
and pending==0 (clean terminal report + reap done). Raw output, logs, keys, peer data and arbitrary commands never enter evidence or errors.
Diagnostic observation (does not change any wait/reap/release/success rule): the same instrumented copy also wraps, call-through only, the
broker's _report_event and the table's terminal_report / channel_eof / supervisor_exit / supervisor_lost and writes a SECOND root-only file
(/run/hoss/inetd-diag): per-connection booleans (poll ran, report channel read, channel dropped after EOF, terminal report seen/clean, EOF
seen, supervisor status lost), a fixed exit kind (none|zero|nonzero|signaled|other), a fixed poison name, held/pending/open-channel counts.
The test summarizes it into inetd.json ("diag", on success AND failure) as ONE fixed category per connection: clean_release, event_reads_missing,
collection_outstanding, report_stream_open, report_missing, report_failed, abnormal_exit, start_ambiguous, held_no_supervisor_evidence,
released_without_full_evidence. Absent/empty/malformed observation becomes a fixed status; raw data, identifiers and logs never enter it.
A THIRD root-only file (/run/hoss/inetd-wstatus) is written by the supervisor from the third guarded edit placed just before the
`if wstatus is None:` check of _collect_and_report: one record per connection (keyed by the test's connection sequence) with the already
collected direct-worker wait status binned to zero|one|exit255|other_nonzero|sig_pipe|sig_term|sig_other|missing|invalid. The supervisor exit
meaning is binned in the diag record ("sx": ok|worker_failed|worker_signaled|report|other). No cause is inferred from either.
Not claimed: capacity, recovery, UID/idle policy, negative behaviour, an unchanged (production-bytes) image, installed behaviour, Flatcar/k3s.
"""
import hashlib
import json
import os
import re
import select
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
DIAG_PATH = "/run/hoss/inetd-diag"
WS_PATH = "/run/hoss/inetd-wstatus"
VERSION = 1
DIAG_KEYS = {"v", "event", "n", "held", "pending", "rmap", "tag", "pl", "rd", "drop", "tr", "trc", "eof", "ex", "lost", "pz", "sx", "fc", "ro", "qz", "ra", "oc", "oz"}
WS_KEYS = {"v", "event", "n", "bin"}
# fixed supervisor exit meaning (SUP_OK / SUP_WORKER_FAILED / SUP_WORKER_SIGNALED / SUP_REPORT / anything else)
DIAG_SX = ("none", "ok", "worker_failed", "worker_signaled", "report", "other")
# fixed bins of the direct candidate worker's already-collected wait status (observed in the supervisor; never the raw number)
WS_BINS = ("zero", "one", "exit255", "other_nonzero", "sig_pipe", "sig_term", "sig_other", "missing", "invalid")
MAX_WS_RECORD = 96
MAX_WS_RECORDS = 64
MAX_WS_BLOB = MAX_WS_RECORD * MAX_WS_RECORDS
# "fc": 1 iff the BROKER's own failed_worker_cleanup_observed(res) was True for THIS connection's exact reservation after the real callback
# "ro": 1 iff the broker's ORIGINAL _finish returned normally for the exact tracked child with an exact zero normal exit, the child was
# removed and the same live reservation released, exactly once this cycle (temporal association in this fixture only; see _fin)
# "qz": recomputed on EVERY completed poll of the open cycle (reset to 0 before the original poll runs; never latched): 1 iff, for the same open
# cycle, table and live reservation, held()==1, the table's own failed_worker_cleanup_observed(res) is True now, fc and ro are 1, and all tracked
# broker work is drained (collector pending 0, report map empty, no children, no pending requests/_pst, no live admission, no stop/shutdown).
# Observation only; unavailable or inconsistent state is 0. It infers nothing (no 255 exception, retirement, ancestry or reuse).
# "ra": 1 iff the original Broker._request registered EXACTLY ONE new tracked child on that connection, inside this exact open cycle/table/
# reservation, with no relay tracked before it, a live admission token, and the front uid expected for this cycle's fixture operator
# (cycle 1 -> 20002, cycle 2 -> 20001; peer-derived by the broker, no new peer query), AND the SAME record/pid/uid/token/cycle then went through
# the original _finish exactly once with ro true and its removal/release confirmed against the SAVED pid/uid/token. Any missing, stale, ambiguous
# or repeated admission/finish, wrong identity or changed state is 0. Relay evidence only: never SSH ancestry, worker completion, retirement
# or reuse authority. Never emits a raw pid/uid/token.
# "oc" / "oz": outer SharedAdmission(1) task-accounting observation on the private candidate stream attach (budget bound to THIS broker, cycle,
# table and reservation; read only through the budget's public snapshot(), never collected or changed by the observer):
#   oc = 1 iff, at starter entry, the cycle's exact reservation is live and the only inner reservation (held() == 1) and the attached budget
#        shows exactly one task, in the pending phase (used 1/1, pending 1, active/cleanup/held 0);
#   oz = 1 iff that oc was observed this cycle AND, on a completed poll of the same open cycle (the broker's own poll ran the collection),
#        the same budget is back at zero. Recomputed every poll, reset before the original poll runs (an interrupted poll records 0).
# Unknown, substituted, stale or malformed observations are 0. Independent of qz/ra/ro/fc and of the inner release condition.
DIAG_BOOLS = ("pl", "rd", "drop", "tr", "trc", "eof", "lost", "fc", "ro", "qz", "ra", "oc", "oz")
DIAG_TAGS = ("started", "poll", "report_event", "terminal_report", "channel_eof", "exit", "lost", "relay_done")
DIAG_EX = ("none", "zero", "nonzero", "signaled", "other")
DIAG_PZ = ("none", "ambiguous_start", "bad_report", "abnormal_exit", "status_lost", "eof_no_report", "other")
MAX_DIAG_RECORD = 256
MAX_DIAG_RECORDS = 300
MAX_DIAG_BLOB = MAX_DIAG_RECORD * MAX_DIAG_RECORDS
MAX_DIAG_CONNECTIONS = 8
DIAG_CATEGORIES = ("clean_release", "start_ambiguous", "report_failed", "abnormal_exit", "released_without_full_evidence",
                   "collection_outstanding", "event_reads_missing", "report_stream_open", "report_missing", "held_no_supervisor_evidence")
KEYS = {"v", "event", "n", "held", "pending"}
EVENTS = ("starter", "released")
MAX_RECORD = 128
MAX_RECORDS = 400
MAX_BLOB = MAX_RECORD * MAX_RECORDS
SCOPE = "instrumented-image component-only (candidate inetd starter compatibility); not production bytes; not installed"
INTENDED_CHANGED = ("hoss_broker.py",)
SETTLE = 20           # seconds to wait for a release record after a completed benign session
SECOND_TIMEOUT = 40   # one benign op1 session

ANCHOR_AUX = "b.start_aux(FRONT_SSHD, pre=limits_pre(OP_NPROC, OP_NOFILE))"
ANCHOR_RUN = "    b.run()\n    return 70\n"
ANCHOR_WS = "    if wstatus is None:\n        return SUP_EVIDENCE\n"

_AUX_LINES = (
    "_ev_fd = os.open(%r, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)   # DIAGNOSTIC (root, fixture only)" % EVIDENCE_PATH,
    "_lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # DIAGNOSTIC: fixture-only internal listener, replaces the authentication sshd",
    "_lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
    "_lsn.bind(('0.0.0.0', 2200))",
    "_lsn.listen(1)",
    "b.collector = SupervisorCollector(ConnectionReservations(1))",
    "_ob = SharedAdmission(1)   # DIAGNOSTIC: the optional outer task budget for this private candidate attach (the broker's own collection returns its slot)",
    "_inner = _candidate_inetd_starter()",
    "_st = {'n': 0, 'open': False}",
    "def _ev(event):",
    "    os.write(_ev_fd, (json.dumps({'v': 1, 'event': event, 'n': _st['n'], 'held': b.collector.table.held(), "
    "'pending': b.collector.pending()}) + '\\n').encode())",
    # DIAGNOSTIC observation of the real path (second root-only file; the starter/released evidence above is unchanged). Wrappers only
    # record booleans / fixed names and then call the ORIGINAL method with the same arguments, result and exceptions.
    "_dg_fd = os.open(%r, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)" % DIAG_PATH,
    "_dg = {'w': 0, 'last': None}",
    "_cn = {}",
    "_PZ = {'ambiguous start': 'ambiguous_start', 'starter returned no supervisor': 'ambiguous_start', "
    "'starter returned an already-bound supervisor': 'ambiguous_start', 'failed or malformed terminal report': 'bad_report', "
    "'abnormal or unproven supervisor exit': 'abnormal_exit', 'supervisor status lost': 'status_lost', "
    "'EOF without a terminal report': 'eof_no_report'}",
    "def _pz(res):",
    "    p = getattr(res, 'poisoned', None)",
    "    return 'none' if p is None else _PZ.get(p, 'other')",
    "def _snap(tag):",
    "    try:",
    "        if _dg['w'] >= 300:",
    "            return",
    "        _t = b.collector.table",
    "        rec = {'v': 1, 'event': 'diag', 'n': _st['n'], 'held': _t.held(), 'pending': b.collector.pending(), 'rmap': len(b._rmap())}",
    "        rec.update(_cn)",
    "        key = json.dumps(rec, sort_keys=True)",
    "        if key == _dg['last']:",
    "            return",
    "        _dg['last'] = key",
    "        rec['tag'] = tag",
    "        os.write(_dg_fd, (json.dumps(rec, separators=(',', ':')) + '\\n').encode())   # compact: keeps every line within MAX_DIAG_RECORD",
    "        _dg['w'] += 1",
    "    except Exception:",
    "        pass",
    "_rq = {'seen': 0}   # per-cycle count of observed Broker._finish entries (not emitted)",
    "_adm = {'cnt': 0, 'amb': False, 'rec': None, 'sv': None}   # per-cycle relay-admission observation (never emitted raw)",
    "_EXP = {1: 20002, 2: 20001}   # expected front uid per cycle: cycle 1 operator op2, cycle 2 operator op1 (fixture constants)",
    "_obs = {'one': False, 'bud': None, 'br': None, 'o': None}   # per-cycle: the single pending outer claim was observed at starter entry (never emitted raw)",
    "def _dg_reset():",
    "    _cn.clear()",
    "    _rq['seen'] = 0",
    "    _obs.update({'one': False, 'bud': None, 'br': None, 'o': None})   # starter-time identities are retained per cycle only",
    "    _adm.update({'cnt': 0, 'amb': False, 'rec': None, 'sv': None})",
    "    _cn.update({'pl': 0, 'rd': 0, 'drop': 0, 'tr': 0, 'trc': 0, 'eof': 0, 'ex': 'none', 'lost': 0, 'pz': 'none', 'sx': 'none', 'fc': 0, 'ro': 0, 'qz': 0, 'ra': 0, 'oc': 0, 'oz': 0})",
    "_dg_reset()",
    "_re0 = b._report_event",
    "def _re(res):",
    "    had = res in b._rmap()",
    "    if had:",
    "        _cn['rd'] = 1",
    "    try:",
    "        return _re0(res)",
    "    finally:",
    "        if had and res not in b._rmap():",
    "            _cn['drop'] = 1",
    "        _snap('report_event')",
    "b._report_event = _re",
    "_tb = b.collector.table",
    "_tr0, _eof0, _ex0, _lost0 = _tb.terminal_report, _tb.channel_eof, _tb.supervisor_exit, _tb.supervisor_lost",
    # fc: the broker's own pure observation on the EXACT reservation of the current connection (identity-checked), refreshed after
    # each real callback; a callback for any other/stale reservation never touches the current connection's field.
    "def _fc(res):",
    "    try:",
    "        if res is _st.get('res'):",
    "            _cn['fc'] = 1 if _tb.failed_worker_cleanup_observed(res) is True else 0",
    "    except Exception:",
    "        pass",
    "def _tr(res, source, report):",
    "    _cn['tr'] = 1",
    "    _cn['trc'] = 1 if (isinstance(report, dict) and set(report) == {'terminal', 'clean', 'remaining_children'} and report['terminal'] is True "
    "and report['clean'] is True and type(report['remaining_children']) is int and report['remaining_children'] == 0) else 0",
    "    try:",
    "        return _tr0(res, source, report)",
    "    finally:",
    "        _cn['pz'] = _pz(res)",
    "        _fc(res)",
    "        _snap('terminal_report')",
    "def _eof(res, source):",
    "    _cn['eof'] = 1",
    "    try:",
    "        return _eof0(res, source)",
    "    finally:",
    "        _cn['pz'] = _pz(res)",
    "        _fc(res)",
    "        _snap('channel_eof')",
    "def _ex(res, supervisor, status):",
    "    if type(status) is int and os.WIFEXITED(status):",
    "        _cn['ex'] = 'zero' if os.WEXITSTATUS(status) == 0 else 'nonzero'",
    "        _c = os.WEXITSTATUS(status)",
    "        _cn['sx'] = 'ok' if _c == SUP_OK else 'worker_failed' if _c == SUP_WORKER_FAILED else 'worker_signaled' "
    "if _c == SUP_WORKER_SIGNALED else 'report' if _c == SUP_REPORT else 'other'",
    "    elif type(status) is int and os.WIFSIGNALED(status):",
    "        _cn['ex'] = 'signaled'",
    "        _cn['sx'] = 'other'",
    "    else:",
    "        _cn['ex'] = 'other'",
    "        _cn['sx'] = 'other'",
    "    try:",
    "        return _ex0(res, supervisor, status)",
    "    finally:",
    "        _cn['pz'] = _pz(res)",
    "        _fc(res)",
    "        _snap('exit')",
    "def _lost(res, supervisor):",
    "    _cn['lost'] = 1",
    "    try:",
    "        return _lost0(res, supervisor)",
    "    finally:",
    "        _cn['pz'] = _pz(res)",
    "        _fc(res)",
    "        _snap('lost')",
    "_tb.terminal_report, _tb.channel_eof, _tb.supervisor_exit, _tb.supervisor_lost = _tr, _eof, _ex, _lost",
    "_cyc = {'o': None}",
    "def _starter(res, conn, report):",
    "    _st['n'] += 1",
    "    globals()['_DG_N'] = _st['n']   # inherited by the forked supervisor: the per-connection key of its worker-status record",
    "    _st['open'] = True",
    "    _st['res'] = res   # the exact reservation of THIS connection (fc is attributed only to it)",
    "    _cyc['o'] = (_st['n'], b.collector.table, res)   # independent capture of (cycle number, table, reservation); written only here",
    "    _dg_reset()",
    "    try:",
    "        _cn['oc'] = _oc()   # outer pending claim at starter entry; a missing helper or any failure is 0",
    "    except Exception:",
    "        _cn['oc'] = 0",
    "    _ev('starter')",
    "    try:",
    "        return _inner(res, conn, report)",
    "    finally:",
    "        _snap('started')",
    "_poll0 = b.poll",
    "def _poll(timeout=0.1):",
    "    _cn['qz'] = 0   # never a stale positive: callbacks inside the original poll, and a raising poll, record 0",
    "    _cn['oz'] = 0   # likewise for the outer-budget return observation",
    "    _poll0(timeout)",
    "    if _st['open']:",
    "        _cn['pl'] = 1",
    "        _cn['qz'] = _qz()   # completed poll of the open cycle only",
    "        _cn['oz'] = _oz()   # same budget observed back at zero by the broker's own poll progress (read only)",
    "        _snap('poll')",
    "    if _st['open'] and b.collector.table.held() == 0:",
    "        _st['open'] = False",
    "        _ev('released')",
    "b.poll = _poll",
    # ro: observation of the broker-owned relay completion (Broker._finish) in THIS isolated one-slot fixture. Temporal association only:
    # not SSH ancestry, not authorization, not permission to retire a slot. Positive only after the ORIGINAL returned normally with an exact
    # zero normal exit, the exact tracked child removed and the same live reservation released, exactly once this cycle.
    # An absent exact wait status goes through _lose_relay (never _finish), so absence stays 0. Exceptions propagate unchanged.
    "_fin0 = b._finish",
    # the open cycle must be the one captured at _starter: same number, same exact table, same exact reservation, still live in that table
    "def _cyc_ok(_o):",
    "    try:",
    "        return bool(_o is not None and _st.get('open') is True and type(_st.get('n')) is int and _st['n'] == _o[0] "
    "and b.collector.table is _o[1] and _st.get('res') is _o[2] and _o[1].is_live(_o[2]) is True)",
    "    except Exception:",
    "        return False",
    "_BK = ('used', 'capacity', 'pending', 'active', 'cleanup', 'held')",
    "def _sk(_s):",
    "    return type(_s) is dict and set(_s) == set(_BK) and all(type(_s[_k]) is int for _k in _BK)",
    "def _oc():",
    "    try:",
    "        _o = _cyc.get('o')",
    "        _bd, _br = _ob, b",
    "        if not (_cyc_ok(_o) and b._stream_adm is _bd and b.collector.table is _o[1]):",
    "            return 0",
    "        _s = _bd.snapshot()",
    "        if not (_cyc_ok(_o) and _ob is _bd and b is _br and b._stream_adm is _bd and b.collector.table is _o[1]):",
    "            return 0",
    "        _ok = (_sk(_s) and _s['used'] == 1 and _s['capacity'] == 1 "
    "and _s['pending'] == 1 and _s['active'] == 0 and _s['cleanup'] == 0 and _s['held'] == 0 and _o[1].held() == 1)",
    "        if _ok is True:",
    "            _obs.update({'one': True, 'bud': _bd, 'br': _br, 'o': _o})   # exact starter-time identities, never emitted",
    "        else:",
    "            _obs['one'] = False",
    "        return 1 if _ok is True else 0",
    "    except Exception:",
    "        return 0",
    "def _oid(_o):",
    "    return bool(_o is not None and _obs['one'] is True and _obs['o'] is _o and _obs['bud'] is not None and _ob is _obs['bud'] "
    "and b is _obs['br'] and b._stream_adm is _obs['bud'] and b.collector.table is _o[1] and _st.get('open') is True "
    "and _st.get('n') == _o[0] and _st.get('res') is _o[2])",
    "def _oz():",
    "    try:",
    "        _o = _cyc.get('o')",
    "        if not _oid(_o):",
    "            return 0",
    "        _s = _obs['bud'].snapshot()",
    "        if not _oid(_o):",
    "            return 0",
    "        return 1 if (_sk(_s) and _s['used'] == 0 and _s['capacity'] == 1 "
    "and _s['pending'] == 0 and _s['active'] == 0 and _s['cleanup'] == 0 and _s['held'] == 0) else 0",
    "    except Exception:",
    "        return 0",
    "def _qz():",
    "    try:",
    "        _o = _cyc.get('o')",
    "        if not _cyc_ok(_o):",
    "            return 0",
    "        _t, _r = _o[1], _o[2]",
    "        return 1 if (_t.held() == 1 and _t.failed_worker_cleanup_observed(_r) is True and _cn.get('fc') == 1 and _cn.get('ro') == 1 "
    "and b.collector.pending() == 0 and len(b._rmap()) == 0 and len(b.children) == 0 and len(b.pending) == 0 and len(b._pst) == 0 "
    "and len(b.adm.live) == 0 and b._stop is False and getattr(b, '_shut', False) is False) else 0",
    "    except Exception:",
    "        return 0",
    "def _fin(rec, status):",
    "    _rq['seen'] += 1",
    "    _cur = _rq['seen']",
    "    _o = _cyc.get('o')",
    "    try:",
    "        _tok = rec.token",
    "        _ent = (b.children.get(rec.pid) is rec and _tok in b.adm.live.get(rec.uid, ()) and type(status) is int "
    "and status == 0 and _cyc_ok(_o))",
    "    except Exception:",
    "        _tok, _ent = None, False",
    # ra: the SAME exact record/pid/uid/token/cycle that Broker._request registered (saved immutable copies), exactly one admission, no ambiguity
    "    _sv = None",
    "    try:",
    "        _sv = _adm['sv']",
    "        _ra_ent = (_adm['cnt'] == 1 and _adm['amb'] is False and _adm['rec'] is rec and _sv is not None and _o is not None "
    "and _sv[0] == rec.pid and _sv[1] == rec.uid and _sv[2] is rec.token and _sv[3] == _o[0] and _EXP.get(_o[0]) == rec.uid)",
    "    except Exception:",
    "        _ra_ent = False",
    "    if _cur > 1:",
    "        _cn['ro'] = 0   # repeated observation is ambiguous: an earlier positive is not retained",
    "        _cn['ra'] = 0",
    "    try:",
    "        _res = _fin0(rec, status)",
    "    except BaseException:",
    "        _cn['ro'] = 0",
    "        _cn['ra'] = 0",
    "        _snap('relay_done')",
    "        raise",
    "    try:",
    "        _cn['ro'] = 1 if (_cur == 1 and _ent is True and _tok is not None and rec.token is _tok "
    "and b.children.get(rec.pid) is None and _tok not in b.adm.live.get(rec.uid, ()) and _cyc_ok(_o)) else 0",
    "    except Exception:",
    "        _cn['ro'] = 0",
    "    try:",
    "        _cn['ra'] = 1 if (_cur == 1 and _cn.get('ro') == 1 and _ra_ent is True and b.children.get(_sv[0]) is None "
    "and _sv[2] not in b.adm.live.get(_sv[1], ()) and _cyc_ok(_o)) else 0",
    "    except Exception:",
    "        _cn['ra'] = 0",
    "    _snap('relay_done')",
    "    return _res",
    "b._finish = _fin",
    # ra admission side: observe ONLY the outcome of the ORIGINAL Broker._request (also across fragmented requests: calls that register
    # nothing change nothing). Same argument, result and exceptions; no peer query, no new state read beyond the tracked tables.
    "_rq0 = b._request",
    "def _req(conn):",
    "    _o = _cyc.get('o')",
    "    try:",
    "        _pre = dict(b.children)",
    "        _pre_ok = _cyc_ok(_o)",
    "    except Exception:",
    "        _pre, _pre_ok = None, False",
    "    _okr = False",
    "    try:",
    "        _rv = _rq0(conn)",
    "        _okr = True   # credit only after the ORIGINAL _request returned normally",
    "        return _rv",
    "    finally:",
    "        try:",
    "            if _pre is None:",
    "                _adm['amb'] = True",
    "            else:",
    "                _new = [r for p, r in b.children.items() if _pre.get(p) is not r]",
    "                if _new and not _okr:",
    "                    _adm['amb'] = True   # registered but the request did not complete: never a credit",
    "                elif _new:",
    "                    _adm['cnt'] += 1",
    "                    _r = _new[0]",
    "                    _good = (_pre_ok is True and len(_pre) == 0 and len(_new) == 1 and _adm['cnt'] == 1 and _cyc_ok(_o) "
    "and getattr(_r, 'conn', None) is conn and type(_r.pid) is int and _o[0] in _EXP and _r.uid == _EXP[_o[0]] "
    "and _r.token in b.adm.live.get(_r.uid, ()) and len(b.adm.live) == 1 and len(b.adm.live.get(_r.uid, ())) == 1 "
    "and conn not in getattr(b, '_pst', {}) and conn not in getattr(b, 'pending', {}))",
    "                    if _good:",
    "                        _adm['rec'] = _r",
    "                        _adm['sv'] = (_r.pid, _r.uid, _r.token, _o[0])",
    "                    else:",
    "                        _adm['amb'] = True",
    "        except Exception:",
    "            _adm['amb'] = True",
    "        if _adm['amb'] is not False or _adm['cnt'] > 1:",
    "            _cn['ra'] = 0   # ambiguity invalidates any earlier positive immediately",
    "b._request = _req",
    "b._candidate_stream_attach_inet(_lsn, _starter, _ob)",
)
AUX_REPLACEMENT = ("\n" + " " * 8).join(_AUX_LINES)
# Observation only, inserted BEFORE the original `if wstatus is None:` check of _collect_and_report (the anchor text is kept verbatim after it):
# bins the already-collected direct wstatus into a fixed name and appends one record to a second root-only file. No wait, no reap, no change to
# any value or return; any failure of the observation itself is swallowed (the record is then simply missing).
_WS_LINES = (
    "    try:   # DIAGNOSTIC observation only",
    "        _b = 'missing' if wstatus is None else ('invalid' if type(wstatus) is not int else None)",
    "        if _b is None:",
    "            if os.WIFEXITED(wstatus):",
    "                _c = os.WEXITSTATUS(wstatus)",
    "                _b = 'zero' if _c == 0 else 'one' if _c == 1 else 'exit255' if _c == 255 else 'other_nonzero'",
    "            elif os.WIFSIGNALED(wstatus):",
    "                _g = os.WTERMSIG(wstatus)",
    "                _b = 'sig_pipe' if _g == signal.SIGPIPE else 'sig_term' if _g == signal.SIGTERM else 'sig_other'",
    "            else:",
    "                _b = 'invalid'",
    "        _f = os.open(%r, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)" % WS_PATH,
    "        try:",
    "            os.write(_f, (json.dumps({'v': 1, 'event': 'ws', 'n': globals().get('_DG_N', 0), 'bin': _b}) + '\\n').encode())",
    "        finally:",
    "            os.close(_f)",
    "    except Exception:",
    "        pass",
)
WS_REPLACEMENT = "\n".join(_WS_LINES) + "\n" + ANCHOR_WS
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
    return [(ANCHOR_AUX, AUX_REPLACEMENT), (ANCHOR_WS, WS_REPLACEMENT), (ANCHOR_RUN, RUN_REPLACEMENT)]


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


# ---------------------------------------------------------------------------------------------------- diagnostic observation evidence
def parse_diag_record(line):
    if len(line) > MAX_DIAG_RECORD:
        raise EvidenceError("diag_record_too_large")
    r, bad = None, False
    try:
        r = json.loads(line, object_pairs_hook=_no_dups)
    except (ValueError, UnicodeDecodeError, RecursionError):
        bad = True
    if bad:
        raise EvidenceError("diag_record_malformed")
    if not isinstance(r, dict) or set(r) != DIAG_KEYS or r["event"] != "diag" or r["tag"] not in DIAG_TAGS \
            or r["ex"] not in DIAG_EX or r["pz"] not in DIAG_PZ or r["sx"] not in DIAG_SX \
            or any(type(r[k]) is not int or not 0 <= r[k] <= 1000 for k in ("n", "held", "pending", "rmap")) \
            or any(type(r[k]) is not int or r[k] not in (0, 1) for k in DIAG_BOOLS):
        raise EvidenceError("diag_record_schema")
    if type(r["v"]) is not int or r["v"] != VERSION:
        raise EvidenceError("diag_record_version")
    return r


def parse_diag(blob):
    """Whole diagnostic file -> list of strict records (possibly empty). Fixed refusal codes only."""
    if not isinstance(blob, bytes):
        raise EvidenceError("diag_missing")
    if len(blob) > MAX_DIAG_BLOB:
        raise EvidenceError("diag_too_large")
    if not blob:
        return []
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise EvidenceError("diag_malformed")
    if not text.endswith("\n"):
        raise EvidenceError("diag_truncated")
    lines = text.split("\n")[:-1]
    if len(lines) > MAX_DIAG_RECORDS:
        raise EvidenceError("diag_too_many_records")
    return [parse_diag_record(l) for l in lines]


def parse_ws_record(line):
    if len(line) > MAX_WS_RECORD:
        raise EvidenceError("ws_record_too_large")
    r, bad = None, False
    try:
        r = json.loads(line, object_pairs_hook=_no_dups)
    except (ValueError, UnicodeDecodeError, RecursionError):
        bad = True
    if bad:
        raise EvidenceError("ws_record_malformed")
    if not isinstance(r, dict) or set(r) != WS_KEYS or r["event"] != "ws" or r["bin"] not in WS_BINS \
            or type(r["n"]) is not int or not 0 <= r["n"] <= 1000:
        raise EvidenceError("ws_record_schema")
    if type(r["v"]) is not int or r["v"] != VERSION:
        raise EvidenceError("ws_record_version")
    return r


def parse_ws(blob):
    """Whole worker-status file -> {connection n: bin}. At most ONE record per connection (a duplicate is refused). Fixed codes only."""
    if not isinstance(blob, bytes):
        raise EvidenceError("ws_missing")
    if len(blob) > MAX_WS_BLOB:
        raise EvidenceError("ws_too_large")
    if not blob:
        return {}
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise EvidenceError("ws_malformed")
    if not text.endswith("\n"):
        raise EvidenceError("ws_truncated")
    lines = text.split("\n")[:-1]
    if len(lines) > MAX_WS_RECORDS:
        raise EvidenceError("ws_too_many_records")
    out = {}
    for l in lines:
        r = parse_ws_record(l)
        if r["n"] in out:
            raise EvidenceError("ws_duplicate_connection")
        out[r["n"]] = r["bin"]
    return out


def ws_summary(blob):
    """(status dict, {n: bin}). Never raises; absent/empty/malformed is a fixed status with no per-connection bins."""
    try:
        return {"status": "ok"}, parse_ws(blob)
    except EvidenceError as e:
        if str(e) == "ws_missing":
            return {"status": "absent"}, {}
        return {"status": "refused", "reason": str(e)}, {}


# ---- sanitized front-log lifecycle observation (aggregate only; fixed OpenSSH INFO markers; no attribution, no cause) -----------------------
LOG_TAIL_LINES = 200
LOG_MAX_BYTES = 65536
LOG_COUNT_CAP = 9
# (key, fixed marker). Only the matching of these fixed phrases is used; no captured text from the log is ever kept.
LOG_MARKERS = (
    ("auth_accepted", re.compile(r"\bAccepted (publickey|key|password) for ")),
    ("auth_failed", re.compile(r"\b(Failed (publickey|password|none)|Connection closed by authenticating user|Invalid user |"
                               r"Timeout before authentication)\b")),
    ("session_start", re.compile(r"\b(Starting session|session opened for user)\b")),
    ("session_close", re.compile(r"\b(session closed for user|Close session)\b")),
    ("disconnect", re.compile(r"\b(Received disconnect from|Disconnected from|Connection closed by|Connection reset by)\b")),
    ("error_seen", re.compile(r"(^|[\s:])error:")),
    ("fatal_seen", re.compile(r"(^|[\s:])fatal:")),
)
LOG_KEYS = tuple(k for k, _ in LOG_MARKERS)
LOG_DEADLINE = 30.0
LOG_CHUNK = 4096


def bounded_log_tail(argv, deadline=LOG_DEADLINE, keep=LOG_MAX_BYTES):
    """Newest keep+1 bytes of argv's merged stdout/stderr (the extra byte is the truncation sentinel: len > keep means cut), or None.
    One monotonic total deadline covers silence, busy output and the wait after EOF. The child is killed if needed, the pipe closed and
    the child reaped on every path. Never raises, never keeps or returns anything but the bounded bytes, never writes a file."""
    p = None
    try:
        end = time.monotonic() + deadline
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        fd = p.stdout.fileno()
        buf = bytearray()
        eof = False
        while not eof:
            left = end - time.monotonic()
            if left <= 0:
                return None
            ready, _, _ = select.select([fd], [], [], min(left, 1.0))
            if not ready:
                continue
            chunk = os.read(fd, LOG_CHUNK)
            if not chunk:
                eof = True
                break
            buf += chunk
            if len(buf) > keep + 1:
                del buf[:len(buf) - (keep + 1)]
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return None
            try:
                rc = p.wait(timeout=min(left, 1.0))
                break
            except subprocess.TimeoutExpired:
                continue
        return bytes(buf) if rc == 0 else None
    except Exception:
        return None
    finally:
        if p is not None:
            try:
                if p.poll() is None:
                    p.kill()
            except Exception:
                pass
            try:
                p.stdout.close()
            except Exception:
                pass
            try:
                p.wait(timeout=5)
            except Exception:
                pass


def log_summary(blob):
    """Sanitized aggregate of the front's recent log. Pure; never raises; never returns any text taken from the input.
    status: ok | unavailable (blob None) | empty | unrecognized (non-empty but no fixed marker) | collect_error (unusable input).
    Counts are capped small integers; `truncated` is True when the bounded read may have cut the log; `noise` is a bucket of lines that
    matched no marker. A missing marker means NOT OBSERVED (e.g. session start is not logged at the default level), never 'did not happen'."""
    if blob is None:
        return {"status": "unavailable"}
    try:
        if not isinstance(blob, (bytes, bytearray)):
            return {"status": "collect_error"}
        truncated = len(blob) > LOG_MAX_BYTES
        data = bytes(blob[-LOG_MAX_BYTES:]) if truncated else bytes(blob)
        text = data.decode("utf-8", "replace")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if not lines:
            return {"status": "empty", "truncated": truncated}
        if len(lines) >= LOG_TAIL_LINES:
            truncated = True
        counts = {k: 0 for k in LOG_KEYS}
        unmatched = 0
        for ln in lines:
            hit = False
            for k, rx in LOG_MARKERS:
                if rx.search(ln):
                    counts[k] += 1
                    hit = True
            if not hit:
                unmatched += 1
        out = {"status": "ok" if any(counts.values()) else "unrecognized", "truncated": truncated}
        for k in LOG_KEYS:
            out[k] = min(counts[k], LOG_COUNT_CAP)
        out["noise"] = "none" if unmatched == 0 else "some" if unmatched <= 20 else "many"
        return out
    except Exception:
        return {"status": "collect_error"}


# ---- sanitized ORDER of fixed lifecycle markers from the SAME bounded log read (temporal evidence only) --------------------------------------
ORDER_MAX = 12
ORDER_PRE_CAP = 9
# Priority-ordered, one fixed token per line (first match wins). Tokens are constants; no captured text is ever kept.
ORDER_TOKENS = (
    ("fatal", re.compile(r"(^|[\s:])fatal:")),
    ("error", re.compile(r"(^|[\s:])error:")),
    ("authfail", re.compile(r"\b(Failed (publickey|password|none)|Connection closed by (authenticating|invalid) user|Invalid user |"
                            r"Timeout before authentication)")),
    ("accepted", re.compile(r"\bAccepted (publickey|key|password) for ")),
    ("sstart", re.compile(r"\b(Starting session|session opened for user)\b")),
    ("sclose", re.compile(r"\b(session closed for user|Close session)\b")),
    ("recv", re.compile(r"\bReceived disconnect from\b")),
    ("disc", re.compile(r"\bDisconnected from\b")),
    ("closed", re.compile(r"\bConnection closed by\b")),
    ("reset", re.compile(r"\bConnection reset by\b")),
)
ORDER_KINDS = tuple(k for k, _ in ORDER_TOKENS)
DISC_KINDS = ("recv", "disc", "closed", "reset")
PREAUTH_RX = re.compile(r"\[preauth\]")
ORDER_PATTERNS = ("none", "recv_disc_pair", "single_recv", "single_disc", "single_closed", "single_reset", "reset_involved", "other")


def order_tokens(blob):
    """(tokens, truncated) from the bounded blob or None when unusable. Tokens are fixed strings only; preauth disconnects get a `_pre` suffix."""
    if not isinstance(blob, (bytes, bytearray)):
        return None
    truncated = len(blob) > LOG_MAX_BYTES
    data = bytes(blob[-LOG_MAX_BYTES:]) if truncated else bytes(blob)
    lines = [ln for ln in data.decode("utf-8", "replace").splitlines() if ln.strip()]
    if len(lines) >= LOG_TAIL_LINES:
        truncated = True
    toks = []
    for ln in lines:
        for k, rx in ORDER_TOKENS:
            if rx.search(ln):
                toks.append(k + "_pre" if k in DISC_KINDS and PREAUTH_RX.search(ln) else k)
                break
    return toks, truncated


def log_order(blob):
    """Sanitized temporal order of fixed markers around a single accepted auth. Pure; never raises; keeps no text from the input.
    Not attribution and not a cause: it only reports what was observed in order. Missing markers mean NOT OBSERVED."""
    if blob is None:
        return {"status": "unavailable"}
    try:
        r = order_tokens(blob)
        if r is None:
            return {"status": "collect_error"}
        toks, truncated = r
        if not toks:
            return {"status": "no_markers", "truncated": truncated}
        acc = [i for i, t in enumerate(toks) if t == "accepted"]
        sstart, sclose = toks.count("sstart"), toks.count("sclose")
        fault = ("both" if "fatal" in toks and "error" in toks else "fatal" if "fatal" in toks else "error" if "error" in toks else "none")
        if len(acc) == 1 and sstart <= 1 and sclose <= 1:
            sessions = "single"
        elif not acc:
            sessions = "none"
        else:
            sessions = "multiple"
        out = {"status": "ok", "truncated": truncated, "sessions": sessions, "fault": fault}
        start = acc[0] if len(acc) == 1 else max(0, len(toks) - ORDER_MAX)
        before = min(start, ORDER_PRE_CAP) if len(acc) == 1 else 0
        seq = toks[start:]
        out["before_auth"] = before
        # actual clipping: judged on the full candidate sequence BEFORE the tail is taken (non-single cases take the newest ORDER_MAX)
        out["seq_truncated"] = (len(toks) - start if len(acc) == 1 else len(toks)) > ORDER_MAX
        out["seq"] = seq[:ORDER_MAX]
        pattern, close_first = "none", "not_observed"
        if sessions == "single":
            post = toks[acc[0] + 1:]
            disc = [t for t in post if t in DISC_KINDS]
            first_d = next((i for i, t in enumerate(post) if t in DISC_KINDS), None)
            if "sclose" in post and first_d is not None:   # both sides must be observed; otherwise not_observed
                close_first = "yes" if post.index("sclose") < first_d else "no"
            if len(disc) == 2 and disc == ["recv", "disc"]:
                pattern = "recv_disc_pair"
            elif "reset" in disc:
                pattern = "reset_involved" if len(disc) > 1 else "single_reset"
            elif len(disc) == 1:
                pattern = "single_" + disc[0]
            elif disc:
                pattern = "other"
        elif sessions == "multiple":
            pattern = "other"
        out["pattern"], out["close_first"] = pattern, close_first
        out["preauth_disconnects"] = min(sum(1 for t in toks if t.endswith("_pre")), LOG_COUNT_CAP)
        return out
    except Exception:
        return {"status": "collect_error"}


def categorize(r):
    """One strict diagnostic record (the last state of one connection) -> ONE fixed category. Pure; priority is top to bottom."""
    pz = r["pz"]
    if r["held"] == 0:
        if r["pending"] == 0 and r["ex"] == "zero" and r["trc"] == 1 and pz == "none":
            return "clean_release"
        return "released_without_full_evidence"
    if pz == "ambiguous_start":
        return "start_ambiguous"
    if pz in ("bad_report", "eof_no_report"):
        return "report_failed"
    if pz in ("abnormal_exit", "status_lost") or r["lost"] or r["ex"] in ("nonzero", "signaled", "other"):
        return "abnormal_exit"
    if r["ex"] == "none":
        return "collection_outstanding" if r["pending"] > 0 else "held_no_supervisor_evidence"
    # a zero exit was collected but the slot is still held
    if r["tr"] == 0 and r["eof"] == 0:
        if r["rmap"] and not r["rd"]:
            return "event_reads_missing"
        if r["rmap"] and not r["drop"]:
            return "report_stream_open"
        return "report_missing"
    return "report_failed" if (pz != "none" or r["tr"] == 1) else "report_missing"


def diag_summary(blob, wblob=None):
    """Bounded, sanitized summary (fixed names, small integers and booleans only). Never raises; absent/malformed evidence is a fixed status."""
    try:
        recs = parse_diag(blob)
    except EvidenceError as e:
        return {"status": "absent"} if str(e) == "diag_missing" else {"status": "refused", "reason": str(e)}
    if not recs:
        return {"status": "empty"}
    last, order = {}, []
    for r in recs:
        if r["n"] not in last:
            order.append(r["n"])
        last[r["n"]] = r
    wst, wmap = ws_summary(wblob)
    conns = []
    for n in order[:MAX_DIAG_CONNECTIONS]:
        r = last[n]
        c = {"n": n, "category": categorize(r), "held": r["held"], "pending": r["pending"], "rmap": r["rmap"], "ex": r["ex"], "pz": r["pz"],
             "sx": r["sx"], "worker": wmap.get(n, "no_record")}
        c.update({k: bool(r[k]) for k in DIAG_BOOLS})
        conns.append(c)
    return {"status": "ok", "connections": conns, "truncated": len(order) > MAX_DIAG_CONNECTIONS, "worker_status": wst}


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

    def _diag_blob(self):
        """Raw bytes of the broker-side observation file, or None when it cannot be read. Parsed only by diag_summary (strict)."""
        r = F.sh("docker", "exec", type(self).front, "cat", DIAG_PATH, timeout=30)
        return r.stdout if r.returncode == 0 else None

    def _ws_blob(self):
        """Raw bytes of the worker-status observation file, or None when it cannot be read. Parsed only by ws_summary (strict)."""
        r = F.sh("docker", "exec", type(self).front, "cat", WS_PATH, timeout=30)
        return r.stdout if r.returncode == 0 else None

    def _diag(self):
        """Sanitized observation summary for inetd.json; never raises, never contains raw data."""
        try:
            return diag_summary(self._diag_blob(), self._ws_blob())
        except Exception:
            return {"status": "collect_error"}

    def _log_blob(self):
        """Bounded tail of the front's docker log (the worker inherits stderr; sshd -e). Raw bytes stay in memory: only log_summary output is kept."""
        return bounded_log_tail(["docker", "logs", "--tail", str(LOG_TAIL_LINES), type(self).front])

    def _log(self):
        """Sanitized lifecycle summary for the receipt; never raises, never contains raw log text."""
        try:
            return log_summary(self._log_blob())
        except Exception:
            return {"status": "collect_error"}

    def _log_both(self):
        """ONE bounded log read -> (existing aggregate summary, ordered summary). Never raises; no raw text kept."""
        try:
            blob = self._log_blob()
        except Exception:
            return {"status": "collect_error"}, {"status": "collect_error"}
        try:
            a = log_summary(blob)
        except Exception:
            a = {"status": "collect_error"}
        try:
            o = log_order(blob)
        except Exception:
            o = {"status": "collect_error"}
        return a, o

    def _record_log(self):
        a, o = self._log_both()
        type(self).ev["front_log"] = a
        type(self).ev["front_log_order"] = o

    def _fail(self, reason, msg):
        type(self).ev["inetd"] = {"ok": False, "reason": reason, "diag": self._diag()}
        self._record_log()                                          # sibling keys: existing inetd evidence shape is unchanged
        self.fail(msg)                                              # fixed text only

    def test_inetd_compatibility(self):
        try:
            self._case()
        except Exception:
            e = type(self).ev.get("inetd")
            if isinstance(e, dict) and "diag" not in e:             # failure that did not go through _fail: still keep the observation
                e["diag"] = self._diag()
            if "front_log" not in type(self).ev:
                self._record_log()
            raise

    def _case(self):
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
                           "reservation_held_at_starter": True, "clean_release_and_collection": True, "restart": False,
                           "diag": self._diag()}
        self._record_log()


# Only the compatibility test belongs to this class: disable every inherited case here (parents are untouched).
for _n in dir(L.LimitsRuntime):
    if _n.startswith("test_") and callable(getattr(L.LimitsRuntime, _n)):
        setattr(InetdRuntime, _n, None)


if __name__ == "__main__":
    unittest.main()
