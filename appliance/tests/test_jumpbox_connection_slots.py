"""#83 UID-admission proposal sections 2 and 8: SYNTHETIC connection-slot lifecycle specification.

A small pure in-memory reference model with a symbolic capacity. No processes, sockets, probes or production code are touched; nothing
here is runtime proof, a D3/D5 decision, activation, or closure of any review thread. The deployment numbers (8 identities x 4 relays = 32
relay slots, 256 task ceiling, >= 32 spare) are asserted as ARITHMETIC CONSTANTS only; the model's capacity is a free parameter.
"""
import unittest

IDENTITIES, PER_IDENTITY, CEILING, MIN_SPARE, FRONTEND_TASKS = 8, 4, 256, 32, 224


class Slots:
    """Connection-slot table (proposal 2.2). A token is (index, generation); the generation bumps on every reuse."""

    FREE, RESERVED, PREAUTH, ADMITTED, TEARDOWN = "FREE", "RESERVED", "PREAUTH", "ADMITTED", "TEARDOWN"

    def __init__(self, capacity, premature_release=False):
        self.cap = capacity
        self.state = [self.FREE] * capacity
        self.gen = [0] * capacity
        self.tasks = [set() for _ in range(capacity)]   # known live tasks of that connection (the simulated world)
        self.unknown = [0] * capacity                   # descendants whose exit is not accounted
        self.channels = [0] * capacity
        self.workers_created = 0
        self.events = []
        self.premature = premature_release              # NEGATIVE CONTROL ONLY: releases without the completeness check

    def accept(self, fork_ok=True):
        """Reserve BEFORE creating the worker. Token, or None (fork failure rolled back / at capacity: no worker created)."""
        for i in range(self.cap):
            if self.state[i] == self.FREE:
                self.state[i] = self.RESERVED
                self.events.append(("reserve", i))
                if not fork_ok:
                    self.state[i] = self.FREE
                    self.gen[i] += 1
                    self.events.append(("rollback", i))
                    return None
                self.workers_created += 1
                self.state[i] = self.PREAUTH
                self.tasks[i].add(f"sshd-{i}-{self.gen[i]}")
                self.events.append(("worker", i))
                return (i, self.gen[i])
        self.events.append(("refused_capacity", None))
        return None

    def sshd(self, tok):
        return f"sshd-{tok[0]}-{tok[1]}"

    def authenticate(self, tok):
        i, g = tok
        assert self.gen[i] == g and self.state[i] == self.PREAUTH
        self.state[i] = self.ADMITTED

    def open_channel(self, tok, spawn=None):
        i, g = tok
        assert self.gen[i] == g and self.state[i] == self.ADMITTED
        self.channels[i] += 1
        if spawn:
            self.tasks[i].add(spawn)

    def close_channel(self, tok):
        i, g = tok
        if self.gen[i] == g and self.channels[i] > 0:   # stale token: no effect; closing never frees the connection slot
            self.channels[i] -= 1

    def descendant(self, tok, name=None):
        i, g = tok
        if self.gen[i] != g or self.state[i] == self.FREE:   # stale token: a descendant of a dead connection is not recorded on the new one
            return
        if name:
            self.tasks[i].add(name)
        else:
            self.unknown[i] += 1

    def cancel(self, tok):
        i, g = tok
        if self.gen[i] == g and self.state[i] in (self.PREAUTH, self.ADMITTED):
            self.state[i] = self.TEARDOWN

    def reap(self, tok, name):
        i, g = tok
        if self.gen[i] == g:
            self.tasks[i].discard(name)

    def account_unknown(self, tok, n=1):
        i, g = tok
        if self.gen[i] == g:
            self.unknown[i] = max(0, self.unknown[i] - n)

    def release(self, tok):
        """True only if the slot was freed. Stale / double / early releases are rejected with no effect."""
        i, g = tok
        if self.gen[i] != g or self.state[i] != self.TEARDOWN:
            return False
        if not self.premature and (self.tasks[i] or self.unknown[i]):
            return False
        self.state[i] = self.FREE
        self.gen[i] += 1
        if not self.premature:                          # a correct release only happens when these are already empty
            self.tasks[i], self.unknown[i] = set(), 0
        self.channels[i] = 0
        self.events.append(("release", i))
        return True

    def occupied(self):
        return sum(1 for s in self.state if s != self.FREE)

    def live_tasks(self):
        return sum(len(t) + u for t, u in zip(self.tasks, self.unknown))

    def violations(self):
        """Invariant: a FREE slot owns no live task (live tasks are never uncounted); occupancy never exceeds capacity."""
        v = [i for i in range(self.cap) if self.state[i] == self.FREE and (self.tasks[i] or self.unknown[i])]
        if self.occupied() > self.cap:
            v.append("over-capacity")
        return v


class Lifecycle(unittest.TestCase):
    CAP = 3     # symbolic/test capacity; the model never depends on the deployment numbers

    def drained(self, s, t):
        s.cancel(t)
        for n in sorted(s.tasks[t[0]]):
            s.reap(t, n)
        s.account_unknown(t, s.unknown[t[0]])
        return s.release(t)

    def test_reservation_precedes_worker_creation(self):
        s = Slots(self.CAP)
        s.accept()
        self.assertEqual([e[0] for e in s.events[:2]], ["reserve", "worker"])
        self.assertEqual(s.workers_created, 1)

    def test_no_worker_created_at_capacity(self):
        s = Slots(self.CAP)
        self.assertTrue(all(s.accept() for _ in range(self.CAP)))
        before = s.workers_created
        self.assertIsNone(s.accept())
        self.assertEqual(s.workers_created, before)
        self.assertEqual(s.events[-1][0], "refused_capacity")
        self.assertEqual(s.occupied(), self.CAP)

    def test_fork_failure_rolls_back_exactly_once(self):
        s = Slots(self.CAP)
        self.assertIsNone(s.accept(fork_ok=False))
        self.assertEqual([e[0] for e in s.events], ["reserve", "rollback"])
        self.assertEqual((s.occupied(), s.workers_created, s.live_tasks()), (0, 0, 0))
        for _ in range(self.CAP):                       # full capacity still usable: nothing leaked, nothing freed twice
            self.assertIsNotNone(s.accept())
        self.assertIsNone(s.accept())
        self.assertEqual(s.violations(), [])

    def test_repeated_fork_failures_never_leak_capacity(self):
        s = Slots(self.CAP)
        for _ in range(10 * self.CAP):
            self.assertIsNone(s.accept(fork_ok=False))
        self.assertEqual(s.occupied(), 0)
        self.assertEqual(sum(1 for e in s.events if e[0] == "rollback"), 10 * self.CAP)

    def test_authenticated_idle_connection_still_occupies_one_slot(self):
        s = Slots(self.CAP)
        t = s.accept(); s.authenticate(t)               # authenticated, no session channel
        self.assertEqual((s.occupied(), s.channels[t[0]]), (1, 0))
        self.assertFalse(s.release(t))                  # not in teardown: idleness never releases
        self.assertEqual(s.occupied(), 1)

    def test_multiplexed_channels_share_one_connection_slot(self):
        s = Slots(self.CAP)
        t = s.accept(); s.authenticate(t)
        for n in range(5):
            s.open_channel(t, spawn=f"sh-{n}")
        self.assertEqual((s.occupied(), s.channels[t[0]], s.workers_created), (1, 5, 1))
        for _ in range(5):
            s.close_channel(t)
        self.assertEqual((s.occupied(), s.channels[t[0]]), (1, 0))   # all channels closed: the connection still holds its slot

    def test_cancel_and_direct_child_reap_with_outstanding_descendants_retain_capacity(self):
        s = Slots(self.CAP)
        t = s.accept(); s.authenticate(t)
        s.open_channel(t, spawn="sh-0"); s.descendant(t, "hoss-front-0")
        s.cancel(t)
        s.reap(t, s.sshd(t))                            # direct child reaped; named descendants remain
        self.assertFalse(s.release(t))
        self.assertEqual((s.occupied(), s.live_tasks()), (1, 2))
        self.assertEqual(s.violations(), [])

    def test_unknown_descendants_retain_capacity_until_accounted(self):
        s = Slots(self.CAP)
        t = s.accept(); s.authenticate(t)
        s.descendant(t)                                 # cannot be attributed
        s.cancel(t); s.reap(t, s.sshd(t))
        self.assertEqual(s.tasks[t[0]], set())          # every KNOWN task is gone ...
        self.assertFalse(s.release(t))                  # ... yet the slot stays: unknown is not none
        self.assertEqual(s.occupied(), 1)
        s.account_unknown(t)
        self.assertTrue(s.release(t))
        self.assertEqual(s.occupied(), 0)

    def test_release_only_after_complete_accounting(self):
        s = Slots(self.CAP)
        t = s.accept(); s.authenticate(t)
        s.open_channel(t, spawn="sh-0"); s.descendant(t, "hoss-front-0"); s.descendant(t)
        self.assertFalse(s.release(t))                  # not cancelled
        s.cancel(t)
        for name in ("sh-0", "hoss-front-0", s.sshd(t)):
            self.assertFalse(s.release(t))
            s.reap(t, name)
        self.assertFalse(s.release(t))                  # one unknown descendant remains
        s.account_unknown(t)
        self.assertTrue(s.release(t))
        self.assertEqual(s.violations(), [])

    def test_full_table_frees_only_through_complete_release(self):
        s = Slots(self.CAP)
        toks = [s.accept() for _ in range(self.CAP)]
        self.assertIsNone(s.accept())
        s.cancel(toks[0])
        self.assertIsNone(s.accept())                   # cancelled but not reaped: still full
        s.reap(toks[0], s.sshd(toks[0]))
        self.assertTrue(s.release(toks[0]))
        self.assertIsNotNone(s.accept())

    def test_stale_and_double_release_after_slot_reuse(self):
        s = Slots(self.CAP)
        old = s.accept()
        self.assertTrue(self.drained(s, old))
        self.assertFalse(s.release(old))                # double release: no effect
        new = s.accept()
        self.assertEqual(new[0], old[0])
        self.assertNotEqual(new[1], old[1])             # same index, new generation
        s.authenticate(new); s.open_channel(new, spawn="sh-new"); s.cancel(new)
        snap = (list(s.state), [set(x) for x in s.tasks], list(s.unknown), s.occupied())
        self.assertFalse(s.release(old))                # a stale token must not free the reused slot
        s.reap(old, "sh-new"); s.account_unknown(old, 5); s.cancel(old)   # nor may a stale reap/account/cancel touch it
        self.assertEqual((s.state, s.tasks, s.unknown, s.occupied()), snap)
        self.assertEqual(s.violations(), [])

    def snap(self, s):
        return (list(s.state), list(s.gen), [set(x) for x in s.tasks], list(s.unknown), list(s.channels), s.occupied())

    def reused(self):
        """(slots, old, new): old connection fully drained and released, same index reused by `new` with a distinct generation."""
        s = Slots(1)
        old = s.accept(); s.authenticate(old)
        self.assertTrue(self.drained(s, old))
        new = s.accept()
        self.assertEqual(new[0], old[0])
        self.assertNotEqual(new[1], old[1])
        return s, old, new

    def test_stale_cancel_while_new_is_admitted_has_no_effect(self):
        s, old, new = self.reused()
        s.authenticate(new); s.open_channel(new, spawn="sh-new")
        before = self.snap(s)
        s.cancel(old)
        self.assertEqual(self.snap(s), before)
        self.assertEqual(s.state[new[0]], s.ADMITTED)
        s.cancel(new)                                   # the legitimate cancel still works
        self.assertEqual(s.state[new[0]], s.TEARDOWN)

    def test_stale_account_with_nonzero_unknown_count_has_no_effect(self):
        s, old, new = self.reused()
        s.authenticate(new); s.descendant(new); s.descendant(new)
        self.assertEqual(s.unknown[new[0]], 2)
        s.account_unknown(old, 2)
        self.assertEqual(s.unknown[new[0]], 2)
        s.cancel(new); s.reap(new, s.sshd(new))
        self.assertFalse(s.release(new))                # still unaccounted
        s.account_unknown(new, 2)                       # legitimate accounting works
        self.assertTrue(s.release(new))

    def test_stale_release_after_new_in_teardown_fully_drained_has_no_effect_before_legitimate_release(self):
        s, old, new = self.reused()
        s.authenticate(new); s.cancel(new)
        s.reap(new, s.sshd(new))                        # new is TEARDOWN and fully drained: only its own release may free it
        self.assertEqual((s.state[new[0]], s.tasks[new[0]], s.unknown[new[0]]), (s.TEARDOWN, set(), 0))
        before = self.snap(s)
        self.assertFalse(s.release(old))
        self.assertEqual(self.snap(s), before)
        self.assertEqual(s.occupied(), 1)
        self.assertTrue(s.release(new))                 # legitimate release still works afterwards
        self.assertEqual(s.occupied(), 0)
        self.assertFalse(s.release(new))                # and is single-shot

    def test_stale_close_channel_and_descendant_have_no_effect_after_reuse(self):
        s, old, new = self.reused()
        s.authenticate(new); s.open_channel(new, spawn="sh-new")
        before = self.snap(s)
        s.close_channel(old)
        s.descendant(old, "ghost"); s.descendant(old)
        self.assertEqual(self.snap(s), before)
        self.assertEqual(s.channels[new[0]], 1)
        s.close_channel(new)                            # legitimate close works
        self.assertEqual(s.channels[new[0]], 0)
        s.descendant(new, "real")                       # legitimate descendant recorded
        self.assertIn("real", s.tasks[new[0]])
        self.assertEqual(s.violations(), [])

    def test_independent_event_count_matches_occupancy(self):
        """Second accounting, from the event trace alone: reserves - (rollbacks + releases) == occupancy after every step."""
        s = Slots(self.CAP)
        weights = {"reserve": 1, "rollback": -1, "release": -1}
        trace = lambda: sum(weights.get(e[0], 0) for e in s.events)
        live = []
        for fork_ok in (True, False, True, True, True):
            t = s.accept(fork_ok)
            live.append(t) if t else None
            self.assertEqual(trace(), s.occupied())
        for t in live[:2]:
            self.assertTrue(self.drained(s, t))
            self.assertEqual(trace(), s.occupied())

    def test_negative_control_premature_release_violates_the_invariant(self):
        bad = Slots(self.CAP, premature_release=True)
        t = bad.accept(); bad.authenticate(t)
        bad.open_channel(t, spawn="sh-0"); bad.descendant(t)
        bad.cancel(t)
        self.assertTrue(bad.release(t))                 # frees while tasks are still alive in the simulated world
        self.assertEqual(bad.violations(), [t[0]])      # invariant broken: a FREE slot owns live tasks
        good = Slots(self.CAP)
        g = good.accept(); good.authenticate(g)
        good.open_channel(g, spawn="sh-0"); good.descendant(g); good.cancel(g)
        self.assertFalse(good.release(g))
        self.assertEqual(good.violations(), [])

    def test_premature_release_lets_live_tasks_exceed_the_budget(self):
        bad = Slots(1, premature_release=True)
        t = bad.accept(); bad.authenticate(t); bad.open_channel(t, spawn="sh-0"); bad.cancel(t)
        bad.release(t)
        self.assertIsNotNone(bad.accept())              # admitted although the first connection's tasks live: 1 slot, >1 connection's tasks
        self.assertEqual(bad.occupied(), 1)
        self.assertGreater(bad.live_tasks(), 1)


class DeploymentConstants(unittest.TestCase):
    def test_preserved_numbers_are_unchanged_arithmetic(self):
        self.assertEqual(IDENTITIES * PER_IDENTITY, 32)
        self.assertEqual(CEILING, 256)
        self.assertGreaterEqual(CEILING - FRONTEND_TASKS, MIN_SPARE)
        self.assertEqual(CEILING - FRONTEND_TASKS, 32)


# ---------------------------------------------------------------------------------------------------------------------------------
# Proposal 4.2 conditional task equation, executable. PURE ARITHMETIC over EXPLICIT HYPOTHETICAL inputs; not a measurement, not a cap,
# not a UID/idle decision, not enforcement. A cost of None (or missing) means UNKNOWN: it is never defaulted to zero, and any scenario
# with at least one live unit of an unknown role is reported UNPROVEN (never "fits"). Every live task is counted in exactly ONE bucket.
# ---------------------------------------------------------------------------------------------------------------------------------
from collections import namedtuple

BUDGET = FRONTEND_TASKS          # 224: the existing constant; this model adds no new cap
ROLE_COSTS = ("ctl", "supervisor", "monitor", "preauth_child", "session", "chan_sh", "chan_front", "transport", "refusing_extra")
COUNT_KEYS = ("pending", "admitted", "channels", "relays", "refusing", "held_admitted", "held_channels", "held_relays")
Result = namedtuple("Result", "known_lower_bound total unproven verdict")


def role_units(c):
    """Units per role (task counts, NOT connection/channel states; a state maps to the roles it holds).
    pending = connection before auth (supervisor + monitor + pre-auth child); admitted = authenticated connection
    (supervisor + monitor + session), with or without channels; channels = every sh + hoss-front pair INCLUDING refused/unadmitted ones;
    relays = admitted ssh transports (uid 19001); refusing = channels (already counted in `channels`) holding one EXTRA task while refused.
    held_* = the same trees after disconnect/cancel but NOT yet reaped: they stay in capacity until reaped."""
    for k in c:
        if k not in COUNT_KEYS:
            raise KeyError(k)
    g = lambda k: c.get(k, 0)
    live_conn = g("admitted") + g("held_admitted")
    return {"ctl": 1, "supervisor": g("pending") + live_conn, "monitor": g("pending") + live_conn, "preauth_child": g("pending"),
            "session": live_conn, "chan_sh": g("channels") + g("held_channels"), "chan_front": g("channels") + g("held_channels"),
            "transport": g("relays") + g("held_relays"), "refusing_extra": g("refusing")}


def task_total(costs, counts, budget=BUDGET):
    for k in costs:
        if k not in ROLE_COSTS:
            raise KeyError(k)
    known, unproven = 0, []
    for role, n in role_units(counts).items():
        if n == 0:
            continue                    # zero live units contribute nothing, whatever the (possibly unknown) cost
        cost = costs.get(role)          # missing OR None == unknown; never 0
        if cost is None:
            unproven.append(role)
        else:
            known += n * cost
    if unproven:
        return Result(known, None, tuple(sorted(unproven)), "unproven")
    return Result(known, known, (), "fits" if known <= budget else "exceeds")


def disconnect(counts):
    """Disconnect alone MOVES one admitted connection to held_admitted; the caller moves its channels/relays. Totals are unchanged."""
    c = dict(counts)
    if c.get("admitted", 0) < 1:
        raise ValueError("no admitted connection to disconnect")
    c["admitted"] -= 1
    c["held_admitted"] = c.get("held_admitted", 0) + 1
    return c


def reap(counts):
    c = dict(counts)
    c["held_admitted"] = c["held_channels"] = c["held_relays"] = 0
    return c


def headroom(costs, counts, role, budget=BUDGET):
    """Largest integer per-unit cost of ONE role that still fits, other roles as given. None when unproven or the role has no live units."""
    others = dict(costs)
    others[role] = 0
    r = task_total(others, counts, budget)
    n = role_units(counts)[role]
    if r.verdict == "unproven" or n == 0:
        return None
    return (budget - r.total) // n if r.total <= budget else -1


# HAND-CHOSEN, UNMEASURED hypothetical inputs: 1 supervisor, 1 monitor, 1 pre-auth child, 1 session, sh + hoss-front, 1 transport, 4 control
HYP = dict(ctl=4, supervisor=1, monitor=1, preauth_child=1, session=1, chan_sh=1, chan_front=1, transport=1, refusing_extra=1)
SEPARATE = dict(admitted=32, channels=32, relays=32)            # 8 identities x 4 admitted relays, one per connection
MULTIPLEXED = dict(admitted=8, channels=32, relays=32)          # the same 32 relays over one connection per identity


class TaskAccounting(unittest.TestCase):
    def test_hand_checked_separate_vs_multiplexed(self):
        # separate: ctl 4 + 32*(sup+mon+session = 3) 96 + 32*(sh+front = 2) 64 + 32 transports = 196
        self.assertEqual(task_total(HYP, SEPARATE).total, 4 + 96 + 64 + 32)
        self.assertEqual(task_total(HYP, SEPARATE).total, 196)
        # multiplexed: 4 + 8*3 + 64 + 32 = 124: the same 32 relays, different task count (relay state != task count)
        self.assertEqual(task_total(HYP, MULTIPLEXED).total, 124)
        self.assertEqual(SEPARATE["relays"], MULTIPLEXED["relays"])
        self.assertEqual(task_total(HYP, SEPARATE).verdict, "fits")

    def test_idle_no_channel_connections_still_cost_tasks(self):
        self.assertEqual(task_total(HYP, dict(admitted=32)).total, 4 + 32 * 3)    # 100: zero channels/relays is not zero tasks

    def test_pending_refused_and_overlap(self):
        # 4 pending connections (sup + mon + pre-auth = 3 each) on top of 32 separate: 196 + 12 = 208
        self.assertEqual(task_total(HYP, dict(SEPARATE, pending=4)).total, 208)
        # k refused: authenticated (3) + a channel (2) + refusing extra (1) = 6 each, no transport. 196 + 24 = 220; with 5: 226
        ref = lambda k: dict(admitted=32 + k, channels=32 + k, relays=32, refusing=k)
        self.assertEqual((task_total(HYP, ref(4)).total, task_total(HYP, ref(4)).verdict), (220, "fits"))
        self.assertEqual((task_total(HYP, ref(5)).total, task_total(HYP, ref(5)).verdict), (226, "exceeds"))
        # still-retiring overlap: 8 held trees (3 + 2 + 1 = 6 each) alongside 32 new ones: 196 + 48 = 244
        held = dict(SEPARATE, held_admitted=8, held_channels=8, held_relays=8)
        self.assertEqual((task_total(HYP, held).total, task_total(HYP, held).verdict), (244, "exceeds"))

    def test_disconnect_alone_never_subtracts_only_reap_does(self):
        before = task_total(HYP, SEPARATE).total
        c = disconnect(SEPARATE)
        c["channels"] -= 1; c["held_channels"] = 1; c["relays"] -= 1; c["held_relays"] = 1   # the whole tree is held, not gone
        self.assertEqual(task_total(HYP, c).total, before)
        self.assertEqual(task_total(HYP, reap(c)).total, before - 6)

    def test_boundary_224_vs_225(self):
        # per separate session 3 + 2 + 1 = 6; 32 * 6 = 192; ctl 32 -> exactly 224 (fits); ctl 33 -> 225 (exceeds)
        at, over = task_total(dict(HYP, ctl=32), SEPARATE), task_total(dict(HYP, ctl=33), SEPARATE)
        self.assertEqual((at.total, at.verdict), (224, "fits"))
        self.assertEqual((over.total, over.verdict), (225, "exceeds"))
        self.assertEqual(CEILING - over.total, 31)
        self.assertLess(CEILING - over.total, MIN_SPARE)

    def test_remaining_per_role_allowance_for_32_separate_sessions(self):
        # ctl 4: varying one 32-unit role, the rest total 164; 224 - 164 = 60; 60 // 32 = 1 task per unit of that role
        for role in ("supervisor", "monitor", "session", "chan_sh", "chan_front", "transport"):
            self.assertEqual(headroom(HYP, SEPARATE, role), 1, role)
        # ctl 32: rest = 192, 32 left, 32 // 32 = 1 (no slack for any role to cost 2)
        tight = dict(HYP, ctl=32)
        self.assertEqual(headroom(tight, SEPARATE, "transport"), 1)
        self.assertEqual(task_total(dict(tight, transport=2), SEPARATE).total, 256)
        self.assertEqual(task_total(dict(tight, transport=2), SEPARATE).verdict, "exceeds")

    def test_unknown_costs_are_unproven_never_zero(self):
        for role in ("supervisor", "session", "chan_front", "transport", "ctl"):
            r = task_total(dict(HYP, **{role: None}), SEPARATE)
            self.assertEqual((r.verdict, r.total), ("unproven", None), role)
            self.assertIn(role, r.unproven)
        missing = {k: v for k, v in HYP.items() if k != "chan_sh"}
        self.assertEqual(task_total(missing, SEPARATE).verdict, "unproven")
        # an unknown role with ZERO live units does not affect a scenario; it is decisive once a unit exists
        self.assertEqual(task_total(dict(HYP, preauth_child=None, refusing_extra=None), SEPARATE).verdict, "fits")
        self.assertEqual(task_total(dict(HYP, preauth_child=None), dict(SEPARATE, pending=1)).unproven, ("preauth_child",))
        self.assertIsNone(headroom(dict(HYP, session=None), SEPARATE, "transport"))

    def test_inputs_are_validated(self):
        with self.assertRaises(KeyError):
            task_total(dict(HYP, bogus=1), SEPARATE)
        with self.assertRaises(KeyError):
            task_total(HYP, dict(SEPARATE, bogus=1))

    def test_feasibility_assumptions(self):
        # Hand-checked flips for the separate-32 case: control tasks (4 -> 32 is the limit), one extra task per connection or per channel
        # (+32 each -> 228), and overlap from held/refused/pending trees. None of these is measured; all stay UNPROVEN until section 7.
        self.assertEqual(task_total(dict(HYP, ctl=32), SEPARATE).verdict, "fits")
        for role in ("supervisor", "chan_front", "transport"):
            r = task_total(dict(HYP, **{role: 2}), SEPARATE)
            self.assertEqual((r.total, r.verdict), (228, "exceeds"), role)


if __name__ == "__main__":
    unittest.main()
