#!/usr/bin/env python3
"""Frontend image ENTRYPOINT (#83 step 4). Run as `python3 -E -s /opt/hoss/hoss_front_entry.py` with NO arguments; the broker is PID 1.

The default invocation (`__main__`) is unchanged: hoss_broker.main_front(sys.argv) with the authentication sshd. This module also holds ONE
INTERNAL, guarded pilot function, `_guarded_inet_pilot`, that the Containerfile, the default entrypoint, the environment, the command line
and every config never reach. Only an explicit `--entrypoint` override naming it (the isolated stock-image diagnostic) calls it. It is
NOT activated, NOT installed, and makes no production sizing, UID-isolation or operator-acceptance claim."""
import collections
import socket
import sys
import time

import hoss_broker

# Pilot budget (NOT a production sizing decision): ONE outer task, ONE inner reservation; one accepted connection may carry up to four
# multiplexed channels, so a single connection is one worker.
PILOT_OUTER = 1
PILOT_INNER = 1
PILOT_PORT = 2200
PILOT_MAX_RENEWALS = 16         # at most this many inner-lifetime renewals within any PILOT_RENEW_WINDOW seconds (rolling)
PILOT_RENEW_WINDOW = 60.0       # monotonic seconds; storage is a deque of at most PILOT_MAX_RENEWALS timestamps (no other history)
PILOT_MARKER = "hoss-broker: guarded inet pilot active (single listener 2200; outer=1 inner=1; no authentication sshd)"
PILOT_RENEW_MARKER = "hoss-broker: guarded inet pilot inner lifetime renewed after verified drain"
PILOT_RENEW_DEFERRED = "hoss-broker: guarded inet pilot inner renewal deferred rolling window full (%d)"
_clock = time.monotonic         # indirection so tests can drive deterministic time; production never rebinds it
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


class _RenewWindow:
    """Rolling renewal limiter: at most `limit` renewals in any `window` monotonic seconds. Holds ONLY a bounded deque of timestamps of
    renewals that actually happened (a refused, failed or ambiguous attempt is never recorded, so it never earns or costs credit). It
    makes NO drain judgement: it can only further restrict a renewal that _renew_inner already verified."""
    __slots__ = ("_stamps", "_limit", "_window", "_now")

    def __init__(self, now=None, limit=PILOT_MAX_RENEWALS, window=PILOT_RENEW_WINDOW):
        self._stamps = collections.deque(maxlen=limit)
        self._limit, self._window = limit, window
        self._now = now if now is not None else (lambda: _clock())

    def eligible(self):
        t = self._now()
        st = self._stamps
        if st and t < st[-1]:                       # a clock that went backwards is a doubt: closed
            return False
        while st and t - st[0] >= self._window:     # a stamp expires exactly `window` seconds after it was taken, never earlier
            st.popleft()
        return len(st) < self._limit

    def record(self):
        self._stamps.append(self._now())

    def __len__(self):
        return len(self._stamps)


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
        deferred = 0
        noted = False                                                # one deferral line per exhaustion episode
        window = _RenewWindow()
        last_used = 0
        while not b._stop:
            b.poll()                                                 # always polled: stop and the stream stay responsive while closed
            used = outer.used()
            if used == 0 and last_used > 0:
                counters.released += 1
                _emit(PILOT_RELEASED, counters.released)
            last_used = used
            if b._stop:
                break
            if not window.eligible():
                # New starts stay closed (the poisoned slot is simply not replaced). Only note, once per episode, that a verified drain
                # is waiting for the window; every drain predicate is re-checked at the moment of any later rotation.
                if not noted and _drained_failed_inner(b, outer):
                    noted = True
                    deferred += 1
                    _emit(PILOT_RENEW_DEFERRED, deferred)
                continue
            if _renew_inner(b, outer):                               # re-verifies every drain predicate at rotation time
                window.record()
                noted = False
                renewals += 1
                _emit(PILOT_RENEW_MARKER + " (%d)", renewals)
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


# ---- INTERNAL two-connection pilot (disabled; explicit test entrypoint override only) -----------------------------------------------------
# Exactly TWO independent one-slot lifetimes (hoss_broker.LifetimeSet) under ONE shared outer budget (capacity 2, taken before any worker),
# ONE real relay authority (the Broker main_front built: unchanged routes, per-UID rules, confinement, transport limits, signals), ONE
# connection listener and ONE set-level orphan owner. No public relay socket is added (lifetime brokers get a private socketpair end that
# the set unregisters), no authentication sshd, no config/environment switch. NOT activated, NOT installed, no sizing claim.
PILOT2_LIFETIMES = 2
PILOT2_BACKLOG = 2
PILOT2_MARKER = "hoss-broker: guarded inet two-connection pilot active (single listener 2200; lifetimes=2 outer=2 inner=1 each; no authentication sshd)"
PILOT2_REFUSED = "hoss-broker: guarded inet two-connection pilot admission refused capacity (%d) starts_unchanged"
PILOT2_ADMITTED = "hoss-broker: guarded inet two-connection pilot admission admitted starts=%d"
PILOT2_FAILED = "hoss-broker: guarded inet two-connection pilot failed: %s"


def _pilot2_shutdown(b, ls, lifetimes):
    """ONE bounded shutdown path, called at most once. With a constructed set the SET shuts everything (relay owner, every lifetime, one
    shared deadline, its own orphan collection); without one (partial setup) each already-built broker is shut exactly once. Never both,
    so two reapers can never overlap."""
    if ls is not None:
        ls.shutdown()
        return
    for lb in lifetimes:
        try:
            lb.shutdown(deadline=1)
        except Exception:
            pass
    b.shutdown(deadline=1)


class _PilotShape:
    """Fixed, module-internal shape of one multi-connection pilot (lifetime count, backlog, exact log lines). Only the two constants
    below exist; nothing is read from argv, environment or configuration."""
    __slots__ = ("lifetimes", "backlog", "marker", "refused", "admitted", "failed", "deferred", "released")

    def __init__(self, lifetimes, backlog, marker, refused, admitted, failed, deferred=None, released=None):
        self.lifetimes, self.backlog, self.marker = lifetimes, backlog, marker
        self.refused, self.admitted, self.failed = refused, admitted, failed
        # optional fixed lines (two pilot: None, behaviour and log unchanged): shared-relay renewal deferral counter; outer slot release
        self.deferred, self.released = deferred, released


# The ORIGINAL two-connection pilot: markers and behaviour exactly as before.
_PILOT2_SHAPE = _PilotShape(PILOT2_LIFETIMES, PILOT2_BACKLOG, PILOT2_MARKER, PILOT2_REFUSED, PILOT2_ADMITTED, PILOT2_FAILED)

# INTERNAL eight-connection test shape (disabled; explicit test entrypoint override only): eight one-slot lifetimes, one shared outer
# budget of 8, the same single relay authority and set-level orphan owner. A ninth connection is refused before any start. No raised
# process or operator limits, no sizing claim. Distinct markers/counts so logs can never be mistaken for the two pilot.
PILOT8_LIFETIMES = 8
PILOT8_BACKLOG = 8
PILOT8_MARKER = "hoss-broker: guarded inet eight-connection pilot active (single listener 2200; lifetimes=8 outer=8 inner=1 each; no authentication sshd)"
PILOT8_REFUSED = "hoss-broker: guarded inet eight-connection pilot admission refused capacity (%d) starts_unchanged"
PILOT8_ADMITTED = "hoss-broker: guarded inet eight-connection pilot admission admitted starts=%d"
PILOT8_FAILED = "hoss-broker: guarded inet eight-connection pilot failed: %s"
PILOT8_DEFERRED = "hoss-broker: guarded inet eight-connection pilot relay renewal deferred (%d)"
PILOT8_RELEASED = "hoss-broker: guarded inet eight-connection pilot outer slot released used=%d"
_PILOT8_SHAPE = _PilotShape(PILOT8_LIFETIMES, PILOT8_BACKLOG, PILOT8_MARKER, PILOT8_REFUSED, PILOT8_ADMITTED, PILOT8_FAILED,
                            PILOT8_DEFERRED, PILOT8_RELEASED)


def _pilot_run_multi(b, shape):
    """The ONE shared pilot body (and the sole place a LifetimeSet is constructed) for main_front(_pilot=...): same position and guarantees
    as _pilot_run, with shape.lifetimes connection lifetimes. `b` stays the sole relay authority; its own orphan reaping is handed to the
    set (a wildcard wait in two places could consume each other's status)."""
    lsn, ls = None, None
    lifetimes, peers = [], []
    rc = 70
    try:
        lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsn.bind(("0.0.0.0", PILOT_PORT))
        lsn.listen(shape.backlog)
        for _ in range(shape.lifetimes):
            mine, theirs = socket.socketpair()          # private, never bound: not a relay socket (the set unregisters it)
            peers.append(theirs)
            try:
                lb = hoss_broker.Broker("unused", None, None, listener=mine,
                                        collector=hoss_broker.SupervisorCollector(hoss_broker.ConnectionReservations(1)))
            except BaseException:
                mine.close()
                raise
            lifetimes.append(lb)
        starter = hoss_broker._candidate_inetd_starter()
        b.reap_orphans = False                          # ownership moves to the set; the set verifies it is a child reaper or consumes nothing
        ls = hoss_broker.LifetimeSet(lifetimes, starter, lsn, collect_orphans=True, relay=b)
        sys.stderr.write(shape.marker + "\n")
        sys.stderr.flush()
        seen_refused = seen_starts = seen_deferred = last_used = 0
        while not b._stop and not ls._stop:
            ls.poll()
            if shape.released is not None:
                used = ls.outer.used()
                if used < last_used:
                    _emit(shape.released, used)        # positive release evidence: the shared outer budget really dropped
                last_used = used
            if shape.deferred is not None and ls.relay_deferred > seen_deferred:
                seen_deferred = ls.relay_deferred      # bounded: at most one line per lifetime per episode (the set counts episodes)
                _emit(shape.deferred, seen_deferred)
            if ls.starts > seen_starts:
                seen_starts = ls.starts
                _emit(shape.admitted, seen_starts)
            if ls.refused > seen_refused:
                seen_refused = ls.refused
                _emit(shape.refused, seen_refused)
    except Exception as e:
        sys.stderr.write(shape.failed % type(e).__name__ + "\n")
    finally:
        try:
            _pilot2_shutdown(b, ls, lifetimes)
        finally:
            for s in peers + ([lsn] if lsn is not None else []):
                try:
                    s.close()                           # the pilot owns the listener and the private peer ends: closed on EVERY exit
                except OSError:
                    pass
    return rc


def _pilot_run_two(b):
    """Original two-connection pilot body: the shared implementation with the two-connection shape (markers unchanged)."""
    return _pilot_run_multi(b, _PILOT2_SHAPE)


def _pilot_run_eight(b):
    """Internal eight-connection test body: the shared implementation with the eight-connection shape. Disabled."""
    return _pilot_run_multi(b, _PILOT8_SHAPE)


def _guarded_inet_two_pilot():
    """INTERNAL. main_front staging/validation/relay lifecycle unchanged; only the post-setup step is _pilot_run_two. Called by nothing
    except an explicit entrypoint override."""
    return hoss_broker.main_front(sys.argv, _pilot=_pilot_run_two)


def _guarded_inet_eight_pilot():
    """INTERNAL. Same fixed PID-1/argument rules and lifecycle as the default entry; only the post-setup step is _pilot_run_eight.
    Called by nothing except an explicit entrypoint override. No default change, no CLI/env/config switch."""
    return hoss_broker.main_front(sys.argv, _pilot=_pilot_run_eight)


if __name__ == "__main__":
    sys.exit(hoss_broker.main_front(sys.argv))
