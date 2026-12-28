#!/usr/bin/env python3
"""Frontend image ENTRYPOINT (#83 step 4). Run as `python3 -E -s /opt/hoss/hoss_front_entry.py` with NO arguments; the broker is PID 1.

The default invocation (`__main__`) is unchanged: hoss_broker.main_front(sys.argv) with the authentication sshd. This module also holds ONE
INTERNAL, guarded pilot function, `_guarded_inet_pilot`, that the Containerfile, the default entrypoint, the environment, the command line
and every config never reach. Only an explicit `--entrypoint` override naming it (the isolated stock-image diagnostic) calls it. It is
NOT activated, NOT installed, and makes no production sizing, UID-isolation or operator-acceptance claim."""
import socket
import sys

import hoss_broker

# Pilot budget (NOT a production sizing decision): ONE outer task, ONE inner reservation; one accepted connection may carry up to four
# multiplexed channels, so a single connection is one worker.
PILOT_OUTER = 1
PILOT_INNER = 1
PILOT_PORT = 2200
PILOT_MAX_RENEWALS = 16         # hard bound on inner lifetimes after the first; no history is kept beyond this counter
PILOT_MARKER = "hoss-broker: guarded inet pilot active (single listener 2200; outer=1 inner=1; no authentication sshd)"
PILOT_RENEW_MARKER = "hoss-broker: guarded inet pilot inner lifetime renewed after verified drain"
# Pilot-only admission evidence (counts and fixed words only; never addresses, keys, commands or output). Each kind is logged at most
# PILOT_EVENT_CAP times; the cumulative number in every line is exact, so a missing line is detectable as a gap.
PILOT_EVENT_CAP = 32
PILOT_ADMITTED = "hoss-broker: guarded inet pilot admission admitted (%d) starts=%d"
PILOT_REFUSED = "hoss-broker: guarded inet pilot admission refused capacity (%d) starts_unchanged used=%d"
PILOT_REFUSED_STARTED = "hoss-broker: guarded inet pilot admission refusal started a worker (%d)"
PILOT_RELEASED = "hoss-broker: guarded inet pilot outer budget released (%d)"


def _drained_failed_inner(b, outer):
    """True ONLY when the inner table holds exactly ONE live reservation and that reservation is a fully collected failed worker, with
    NOTHING else outstanding anywhere. Pure observation: nothing is freed, credited, signalled or reclassified here. Every doubt is False.
    * the outer budget is empty: every task was released by SharedAdmission's own rules (definite no-start, or a complete collection
      that includes the exact failed_worker_cleanup_observed judgement); a held/pending/active task keeps it non-empty;
    * the collector has no wait entry and the broker has no report channel, relay, pending request or request state;
    * the single live reservation is poisoned for exactly the worker-failed reason and the table's own failed_worker_cleanup_observed
      (clean frame judged through EOF + exact SUP_WORKER_FAILED wait status) is true. A merely-unfinished, ambiguous or otherwise
      poisoned reservation is NOT renewed (it stays held for good: no timeout, no inference from exit codes, pids or time)."""
    col = b.collector
    if col is None or type(col) is not hoss_broker.SupervisorCollector:
        return False
    table = col.table
    if type(table) is not hoss_broker.ConnectionReservations:
        return False
    if outer.used() != 0 or col.pending() != 0 or col.pids():
        return False
    if b._rmap() or b.children or b.pending or getattr(b, "_pst", None):
        return False
    live = list(table._live)
    if len(live) != 1 or table.held() != 1:
        return False
    res = live[0]
    if type(res) is not hoss_broker.ConnectionReservation or res.poisoned is None:
        return False
    sup = res.supervisor
    if type(sup) is not hoss_broker.SupervisorHandle or col.is_waiting(sup) or col.is_bound(res, sup):
        return False
    return bool(res.outcome == "worker_failed" and res.cleanup == "clean" and table.failed_worker_cleanup_observed(res))


def _renew_inner(b, outer):
    """Between poll() calls only. Replaces the (fully drained, failed) one-slot table+collector with a FRESH one-slot pair. The old pair
    is simply dropped: its poisoned slot is never freed, credited or reclassified. Returns True iff replaced."""
    if not _drained_failed_inner(b, outer):
        return False
    b.collector = hoss_broker.SupervisorCollector(hoss_broker.ConnectionReservations(PILOT_INNER))
    return True


class _Counters:
    """Pilot-only observation. Pure counting: it never changes an admission decision, a starter result or any broker state."""
    __slots__ = ("admitted", "refused", "starts", "released")

    def __init__(self):
        self.admitted = self.refused = self.starts = self.released = 0


def _emit(fmt, n, *rest):
    if n <= PILOT_EVENT_CAP:
        sys.stderr.write((fmt % ((n,) + rest)) + "\n")
        sys.stderr.flush()


def _count_starts(starter, c):
    """Wraps the trusted starter: counts entries, then calls it with exactly the same arguments and returns/raises exactly as it does."""
    def counted(res, conn, report):
        c.starts += 1
        return starter(res, conn, report)
    return counted


def _observe_admission(outer, c):
    """Instance-level wrapper of outer.admit (the type stays exactly SharedAdmission). The real admit runs first and unchanged; its
    result is returned untouched. A refusal at capacity is positively recorded together with proof that no starter was entered."""
    real = outer.admit

    def observed(broker, conn, spawn):
        before = c.starts
        r = real(broker, conn, spawn)
        why = r[1] if isinstance(r, tuple) and len(r) == 2 else None
        if why == "capacity":
            c.refused += 1
            if c.starts == before:
                _emit(PILOT_REFUSED, c.refused, outer.used())
            else:
                _emit(PILOT_REFUSED_STARTED, c.refused)
        elif c.starts > before:
            c.admitted += 1
            _emit(PILOT_ADMITTED, c.admitted, c.starts)
        return r
    outer.admit = observed


def _pilot_run(b):
    """The pilot body, handed to main_front after staging, validation, routes, confinement, transport limits and signal handlers have run
    exactly as in the default path. Takes over INSTEAD of the authentication sshd and never starts or falls back to it."""
    lsn = None
    rc = 70
    try:
        lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsn.bind(("0.0.0.0", PILOT_PORT))
        lsn.listen(1)
        outer = hoss_broker.SharedAdmission(PILOT_OUTER)
        starter = hoss_broker._candidate_inetd_starter()
        counters = _Counters()
        starter = _count_starts(starter, counters)
        _observe_admission(outer, counters)
        b.collector = hoss_broker.SupervisorCollector(hoss_broker.ConnectionReservations(PILOT_INNER))
        b._candidate_stream_attach_inet(lsn, starter, outer)       # SharedAdmission decides BEFORE any worker is started
        sys.stderr.write(PILOT_MARKER + "\n")
        sys.stderr.flush()
        renewals = 0
        last_used = 0
        while not b._stop:
            b.poll()
            used = outer.used()
            if used == 0 and last_used > 0:
                counters.released += 1
                _emit(PILOT_RELEASED, counters.released)
            last_used = used
            if renewals < PILOT_MAX_RENEWALS and not b._stop and _renew_inner(b, outer):
                renewals += 1
                sys.stderr.write("%s (%d)\n" % (PILOT_RENEW_MARKER, renewals))
                sys.stderr.flush()
    except Exception as e:
        sys.stderr.write("hoss-broker: guarded inet pilot failed: %s\n" % type(e).__name__)
    finally:
        try:
            b.shutdown()
        finally:
            if lsn is not None:
                try:
                    lsn.close()                                     # the pilot owns this listener: closed on EVERY exit
                except OSError:
                    pass
    return rc


def _guarded_inet_pilot():
    """INTERNAL. Same fixed PID-1/argument rules and the same staging/validation/relay lifecycle as the default entry (it IS main_front),
    with only the post-setup step replaced by _pilot_run. Called by nothing except an explicit entrypoint override."""
    return hoss_broker.main_front(sys.argv, _pilot=_pilot_run)


if __name__ == "__main__":
    sys.exit(hoss_broker.main_front(sys.argv))
