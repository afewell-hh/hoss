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


# ---------------------------------------------------------------------------------------------------------------------------------
# Per-token bundle ledger over the generation-aware Slots model: INDEPENDENT (partial) reap. Pure in-memory, TEST ONLY. The aggregate
# reap(counts) above clears EVERY held tree and so only models a complete drain; here each token owns its own reserved bundle of role
# units and only COMPLETE evidence for THAT token releases it. All numbers (HYP costs, 232 -> 226 -> 220 -> 196) are CONDITIONAL
# arithmetic over hand-chosen, unmeasured inputs: never a production cap, never a UID/idle decision, never runtime proof.
# ---------------------------------------------------------------------------------------------------------------------------------
from collections import Counter


OUTSIDE = "outside_bundle_descendant"     # marker reason: a live descendant the bundle accounting does not cover


def units_total(costs, units, budget=BUDGET, outside=0):
    """Task total over explicit per-role UNITS (ctl is added once). Unknown/missing cost with >=1 unit is UNPROVEN, never zero.
    outside > 0 = live descendants (unknown or late unregistered named) with no role/cost in the bundles: the total is UNPROVEN
    (None); known_lower_bound keeps only the accounted subtotal and is NOT a bound on the whole fleet."""
    u = Counter(units)
    u["ctl"] = 1
    known, unproven = 0, []
    for role, n in u.items():
        if n == 0:
            continue
        if role not in ROLE_COSTS:
            raise KeyError(role)
        cost = costs.get(role)
        if cost is None:
            unproven.append(role)
        else:
            known += n * cost
    if outside > 0:
        unproven.append(OUTSIDE)
    if unproven:
        return Result(known, None, tuple(sorted(unproven)), "unproven")
    return Result(known, known, (), "fits" if known <= budget else "exceeds")


class BundleLedger:
    """Each admitted token owns ONE bundle: named live tasks (each with a role) plus a RESERVED upper bound of role units.
    Reservation >= live at all times. Disconnect only cancels; exits lower LIVE counts; the reservation is dropped only by a successful
    Slots.release(token), i.e. complete accounting for exactly that (index, generation)."""

    def __init__(self, slots):
        self.s = slots
        self.b = {}     # token -> {"names": {task name: role}, "reserved": Counter}

    def admit(self, channels=0, relays=0, extra=None):
        t = self.s.accept()
        if t is None:
            return None
        self.s.authenticate(t)
        names = {self.s.sshd(t): "session"}
        k = [0]

        def add(role):
            k[0] += 1
            n = f"{role}-{t[0]}-{t[1]}-{k[0]}"
            names[n] = role
            self.s.descendant(t, n)
        add("supervisor"); add("monitor")
        for _ in range(channels):
            self.s.open_channel(t)
            add("chan_sh"); add("chan_front")
        for _ in range(relays):
            add("transport")
        reserved = Counter(names.values())
        reserved.update(extra or {})                    # reserved UPPER BOUND may exceed what is actually live
        self.b[t] = {"names": names, "reserved": reserved}
        return t

    def disconnect(self, tok):
        if tok in self.b:
            self.s.cancel(tok)                          # keeps the reservation

    def exit(self, tok, name):
        if tok in self.b and name in self.b[tok]["names"]:
            self.s.reap(tok, name)

    def complete(self, tok):
        """True only if this token's bundle was released. Unknown/stale/duplicate tokens and incomplete evidence: no effect."""
        if tok not in self.b:
            return False
        if not self.s.release(tok):
            return False
        del self.b[tok]
        return True

    def live_names(self, tok):
        i = tok[0]
        return sorted(n for n in self.b[tok]["names"] if n in self.s.tasks[i])

    def drain(self, tok):
        """Complete evidence for one token: disconnect, every named task exits, unknown descendants accounted, then complete."""
        self.disconnect(tok)
        for n in self.live_names(tok):
            self.exit(tok, n)
        self.s.account_unknown(tok, self.s.unknown[tok[0]])
        return self.complete(tok)

    def reserved_units(self):
        c = Counter()
        for v in self.b.values():
            c.update(v["reserved"])
        return c

    def live_units(self):
        c = Counter()
        for t, v in self.b.items():
            c.update(role for n, role in v["names"].items() if n in self.s.tasks[t[0]])
        return c

    def outside_count(self, tok=None):
        """Live descendants of ledger tokens that no bundle accounts for: unnamed unknowns plus named tasks absent from the bundle
        (late unregistered). The Slots table tracks them (release refuses), so the ledger must not call the fleet proven."""
        n = 0
        for t, v in self.b.items():
            if tok is not None and t != tok:
                continue
            i = t[0]
            n += self.s.unknown[i] + sum(1 for x in self.s.tasks[i] if x not in v["names"])
        return n

    def reserved_total(self, costs):
        return units_total(costs, self.reserved_units(), outside=self.outside_count())

    def live_total(self, costs):
        return units_total(costs, self.live_units(), outside=self.outside_count())


class IndependentReap(unittest.TestCase):
    def fleet(self, held=6):
        """32 separate single-channel/relay sessions + `held` disconnected-but-unreaped single-channel relay trees (HYP: 6 tasks each)."""
        s = Slots(64)
        L = BundleLedger(s)
        sep = [L.admit(channels=1, relays=1) for _ in range(32)]
        hel = [L.admit(channels=1, relays=1) for _ in range(held)]
        for t in hel:
            L.disconnect(t)
        self.assertNotIn(None, sep + hel)
        return s, L, sep, hel

    def test_ledger_matches_aggregate_accounting_before_any_reap(self):
        s, L, sep, hel = self.fleet()
        agg = dict(SEPARATE, held_admitted=6, held_channels=6, held_relays=6)
        self.assertEqual(task_total(HYP, agg).total, 232)
        self.assertEqual(L.reserved_total(HYP).total, 232)
        self.assertEqual(L.live_total(HYP).total, 232)          # nothing has exited yet: live == reserved
        self.assertEqual(L.reserved_total(HYP).verdict, "exceeds")
        self.assertEqual(task_total(HYP, reap(agg)).total, 196)  # aggregate model: ONLY the complete-drain end state

    def test_boundary_232_226_220_then_196_is_conditional_arithmetic(self):
        s, L, sep, hel = self.fleet()
        seen = []
        for t in hel:
            self.assertTrue(L.drain(t))
            r = L.reserved_total(HYP)
            seen.append((r.total, r.verdict))
        self.assertEqual(seen, [(226, "exceeds"), (220, "fits"), (214, "fits"), (208, "fits"), (202, "fits"), (196, "fits")])
        self.assertEqual(L.reserved_total(HYP).total, task_total(HYP, reap(dict(SEPARATE, held_admitted=6, held_channels=6, held_relays=6))).total)
        self.assertEqual(s.violations(), [])
        # NOT a cap: with other hypothetical costs the same sequence moves the boundary
        self.assertEqual(L.reserved_total(dict(HYP, ctl=32)).verdict, "fits")      # 224
        self.assertEqual(L.reserved_total(dict(HYP, ctl=33)).verdict, "exceeds")   # 225: the boundary follows the inputs

    def test_disconnect_keeps_the_reservation(self):
        s, L, sep, hel = self.fleet()
        before = (L.reserved_total(HYP).total, s.occupied())
        L.disconnect(sep[0])
        self.assertEqual((L.reserved_total(HYP).total, s.occupied()), before)
        self.assertFalse(L.complete(sep[0]))                    # disconnected but live tasks remain: still held
        self.assertEqual((L.reserved_total(HYP).total, s.occupied()), before)

    def test_partial_and_unknown_descendant_exit_do_not_release(self):
        s, L, sep, hel = self.fleet()
        t = hel[0]
        before = L.reserved_total(HYP).total
        names = L.live_names(t)
        for n in names[:-1]:                                    # all but one named task exits
            L.exit(t, n)
            self.assertFalse(L.complete(t))
        self.assertEqual(L.reserved_total(HYP).total, before)   # reservation untouched
        self.assertLess(L.live_total(HYP).total, before)        # actual live count did fall: reserved != live
        L.exit(t, names[-1])
        s.descendant(t)                                         # an unattributable descendant appears
        self.assertFalse(L.complete(t))
        r = L.reserved_total(HYP)                               # held reservation stays as a lower bound, but the fleet is unproven
        self.assertEqual((r.verdict, r.total, r.known_lower_bound), ("unproven", None, before))
        self.assertIn(OUTSIDE, r.unproven)
        s.account_unknown(t)
        self.assertEqual(L.reserved_total(HYP).total, before)
        self.assertTrue(L.complete(t))
        self.assertEqual(L.reserved_total(HYP).total, before - 6)

    def test_out_of_order_completion_each_releases_only_its_own_bundle(self):
        s, L, sep, hel = self.fleet()
        order = [3, 0, 5, 1, 4, 2]
        done = 0
        for k in order:
            sibling = [(t, list(L.b[t]["names"])) for t in hel if t in L.b and t != hel[k]]
            self.assertTrue(L.drain(hel[k]))
            done += 1
            self.assertEqual(L.reserved_total(HYP).total, 196 + 6 * (6 - done))
            for t, names in sibling:                            # no sibling bundle was touched
                self.assertIn(t, L.b)
                self.assertEqual(list(L.b[t]["names"]), names)
                self.assertEqual(len(L.live_names(t)), 6)
        self.assertEqual(s.violations(), [])

    def test_duplicate_completion_cannot_release_another_bundle(self):
        s, L, sep, hel = self.fleet()
        self.assertTrue(L.drain(hel[0]))
        total = L.reserved_total(HYP).total
        occ = s.occupied()
        for _ in range(3):
            self.assertFalse(L.complete(hel[0]))
        self.assertEqual((L.reserved_total(HYP).total, s.occupied()), (total, occ))
        self.assertEqual(total, 226)

    def test_stale_completion_after_slot_reuse_has_no_effect(self):
        s = Slots(1)
        L = BundleLedger(s)
        old = L.admit(channels=1, relays=1)
        old_names = list(L.b[old]["names"])
        self.assertTrue(L.drain(old))
        new = L.admit(channels=1, relays=1)
        self.assertEqual(new[0], old[0])
        self.assertNotEqual(new[1], old[1])
        L.disconnect(new)
        for n in L.live_names(new):                             # new is fully drained but NOT yet completed
            L.exit(new, n)
        snap = (L.reserved_total(HYP).total, L.live_total(HYP).total, list(s.state), [set(x) for x in s.tasks], s.occupied())
        self.assertFalse(L.complete(old))                       # stale complete must not release the reused slot
        L.exit(old, old_names[0]); L.disconnect(old)
        for n in old_names:
            L.exit(old, n)
        self.assertEqual((L.reserved_total(HYP).total, L.live_total(HYP).total, list(s.state), [set(x) for x in s.tasks], s.occupied()), snap)
        self.assertIn(new, L.b)
        self.assertTrue(L.complete(new))                        # only the legitimate token releases it, once
        self.assertFalse(L.complete(new))
        self.assertEqual((s.occupied(), L.reserved_total(HYP).total), (0, 4))

    def test_distinct_bundles_prevent_fixed_per_tree_subtraction(self):
        s = Slots(8)
        L = BundleLedger(s)
        idle = L.admit()                                        # supervisor + monitor + session = 3
        mux = L.admit(channels=4, relays=4)                     # 3 + 4*2 + 4 = 15
        sep = L.admit(channels=1, relays=1)                     # 3 + 2 + 1 = 6
        base = 4 + 3 + 15 + 6
        self.assertEqual(L.reserved_total(HYP).total, base)
        self.assertEqual(task_total(HYP, dict(admitted=1)).total, 4 + 3)    # cross-check with the aggregate model
        self.assertEqual(task_total(HYP, dict(admitted=1, channels=4, relays=4)).total, 4 + 15)
        self.assertTrue(L.drain(mux))
        self.assertEqual(L.reserved_total(HYP).total, base - 15)            # a fixed 6-per-tree subtraction would say base - 6
        self.assertNotEqual(L.reserved_total(HYP).total, base - 6)
        self.assertTrue(L.drain(idle))
        self.assertEqual(L.reserved_total(HYP).total, base - 15 - 3)
        self.assertTrue(L.drain(sep))
        self.assertEqual(L.reserved_total(HYP).total, 4)

    def test_reserved_upper_bound_is_distinct_from_live_count(self):
        s = Slots(4)
        L = BundleLedger(s)
        a = L.admit(channels=1, relays=1, extra={"transport": 1})   # reserves 2 transports, only 1 is live
        b = L.admit(channels=1, relays=1)
        self.assertEqual((L.reserved_total(HYP).total, L.live_total(HYP).total), (4 + 7 + 6, 4 + 6 + 6))
        self.assertEqual(L.reserved_units()["transport"], 3)
        self.assertEqual(L.live_units()["transport"], 2)
        L.disconnect(a)
        for n in L.live_names(a):
            L.exit(a, n)
        self.assertEqual(L.live_total(HYP).total, 4 + 6)                # a's live tasks are all gone ...
        self.assertEqual(L.reserved_total(HYP).total, 4 + 7 + 6)        # ... but its reservation stays until completion
        self.assertTrue(L.complete(a))
        self.assertEqual(L.reserved_total(HYP).total, 4 + 6)            # release subtracts a's RESERVED 7, not its live count
        self.assertIn(b, L.b)
        for r, n in L.live_units().items():
            self.assertLessEqual(n, L.reserved_units()[r])

    def test_unknown_costs_stay_unproven_through_partial_reap(self):
        s, L, sep, hel = self.fleet()
        unknown = (dict(HYP, transport=None), {k: v for k, v in HYP.items() if k != "chan_front"})
        for costs in unknown:
            r = L.reserved_total(costs)
            self.assertEqual((r.verdict, r.total), ("unproven", None))
        for t in hel:
            self.assertTrue(L.drain(t))
            for costs in unknown:                               # reaping trees never turns an unknown cost into "fits"
                self.assertEqual(L.reserved_total(costs).verdict, "unproven")
                self.assertEqual(L.live_total(costs).verdict, "unproven")
        self.assertEqual(L.reserved_total(HYP).verdict, "fits")   # the known-cost scenario is conditional on HYP only


class OutsideBundleDescendants(unittest.TestCase):
    """A live descendant that Slots tracks but the bundle does not count makes whole-fleet sufficiency UNPROVEN (never fits)."""

    def test_lead_repro_unknown_descendant_is_unproven_not_fits(self):
        s = Slots(1)
        L = BundleLedger(s)
        t = L.admit()
        costs = dict(HYP, ctl=221)                              # 221 + 3 = 224 would "fit" if the fourth task were ignored
        self.assertEqual(L.live_total(costs).verdict, "fits")
        s.descendant(t)                                         # fourth live task: unknown, outside the bundle
        self.assertEqual(s.live_tasks(), 4)
        for r in (L.live_total(costs), L.reserved_total(costs)):
            self.assertEqual((r.verdict, r.total, r.known_lower_bound), ("unproven", None, 224))
            self.assertIn(OUTSIDE, r.unproven)
        L.disconnect(t)
        for n in L.live_names(t):
            L.exit(t, n)
        r = L.live_total(costs)                                 # all named tasks gone, the unknown one still is not
        self.assertEqual((r.verdict, r.total, r.known_lower_bound), ("unproven", None, 221))
        self.assertFalse(L.complete(t))
        self.assertEqual(L.reserved_total(costs).verdict, "unproven")   # reservation still held
        s.account_unknown(t)
        self.assertEqual(L.live_total(costs).total, 221)
        self.assertEqual(L.reserved_total(costs).total, 224)
        self.assertTrue(L.complete(t))
        self.assertEqual(L.reserved_total(costs).total, 221)

    def test_late_unregistered_named_descendant_is_unproven(self):
        s = Slots(1)
        L = BundleLedger(s)
        t = L.admit()
        s.descendant(t, "late-named")                           # named in Slots, absent from the ledger bundle
        self.assertEqual(L.outside_count(), 1)
        for r in (L.live_total(HYP), L.reserved_total(HYP)):
            self.assertEqual((r.verdict, r.total), ("unproven", None))
            self.assertIn(OUTSIDE, r.unproven)
        L.disconnect(t)
        for n in L.live_names(t):
            L.exit(t, n)
        self.assertFalse(L.complete(t))                         # the late task still holds the slot
        self.assertEqual(L.live_total(HYP).verdict, "unproven")
        s.reap(t, "late-named")                                 # recovery only after it is accounted
        self.assertEqual(L.outside_count(), 0)
        self.assertEqual(L.live_total(HYP).total, 4)
        self.assertTrue(L.complete(t))

    def test_missing_costs_and_outside_reasons_both_reported(self):
        s = Slots(1)
        L = BundleLedger(s)
        t = L.admit()
        s.descendant(t)
        r = L.live_total(dict(HYP, supervisor=None))
        self.assertEqual((r.verdict, r.total), ("unproven", None))
        self.assertIn("supervisor", r.unproven)
        self.assertIn(OUTSIDE, r.unproven)
        s.account_unknown(t)
        r = L.live_total(dict(HYP, supervisor=None))
        self.assertEqual(r.unproven, ("supervisor",))

    def test_independent_sibling_drains_while_other_is_unproven(self):
        s = Slots(2)
        L = BundleLedger(s)
        a, b = L.admit(channels=1, relays=1), L.admit(channels=1, relays=1)
        s.descendant(a)                                         # only a has an outstanding unknown
        self.assertEqual((L.outside_count(a), L.outside_count(b)), (1, 0))
        self.assertTrue(L.drain(b) is True)                     # b drains fully and releases its own bundle
        self.assertIn(a, L.b)
        self.assertEqual(L.reserved_total(HYP).verdict, "unproven")
        self.assertEqual(L.reserved_total(HYP).known_lower_bound, 4 + 6)
        L.disconnect(a)
        for n in L.live_names(a):
            L.exit(a, n)
        self.assertFalse(L.complete(a))
        s.account_unknown(a)
        self.assertEqual(L.reserved_total(HYP).total, 4 + 6)    # proven again only once accounted
        self.assertTrue(L.complete(a))
        self.assertEqual(L.reserved_total(HYP).total, 4)

    def test_stale_token_descendant_is_not_counted_on_the_new_bundle(self):
        s = Slots(1)
        L = BundleLedger(s)
        old = L.admit()
        self.assertTrue(L.drain(old))
        new = L.admit()
        s.descendant(old)                                       # stale token: ignored by Slots, so nothing outside the new bundle
        s.descendant(old, "ghost")
        self.assertEqual(L.outside_count(), 0)
        self.assertEqual(L.live_total(HYP).total, 4 + 3)
        self.assertIn(new, L.b)


# ---------------------------------------------------------------------------------------------------------------------------------
# Proposal 4.2 multiplexing gap: EXTRA channels on EXISTING connections, before relay admission. Pure in-memory, TEST ONLY.
# With sshd_config.front MaxSessions 4 a connection may hold up to MAX_CHANNELS channels in this HYPOTHETICAL snapshot; a channel that is
# not (yet) an admitted relay still holds its sh + hoss-front pair, and (via refusing_extra) possibly one more task, but adds NO connection.
# TaskAccounting.ref(k) models refusals as k additional CONNECTIONS, so it cannot express this. All numbers are CONDITIONAL arithmetic over
# hand-chosen, unmeasured costs: no adopted cap, no reachability claim, no measurement, no enforcement.
# A snapshot vector is {identity: [(relays, channels), ...]}, one tuple per connection of that identity.
# ---------------------------------------------------------------------------------------------------------------------------------
MAX_CHANNELS = 4        # sshd_config.front MaxSessions, per connection, in this hypothetical snapshot


def snapshot_counts(vec):
    """Validate an occupancy vector; return (counts for task_total, summary). Rejects every inconsistent vector with ValueError.
    channels INCLUDES the channel of each admitted relay; extra = channels - relays = unadmitted channels, counted separately."""
    if not isinstance(vec, dict) or len(vec) != IDENTITIES:
        raise ValueError("expected exactly %d identities" % IDENTITIES)
    conns = relays = channels = 0
    for ident, cl in vec.items():
        if not isinstance(cl, (list, tuple)) or not 1 <= len(cl) <= PER_IDENTITY:
            raise ValueError("%s: 1..%d connections required" % (ident, PER_IDENTITY))
        ident_relays = 0
        for t in cl:
            if not (isinstance(t, tuple) and len(t) == 2 and all(type(x) is int for x in t)):
                raise ValueError("%s: connection must be an (int relays, int channels) tuple" % ident)
            r, c = t
            if r < 1:
                raise ValueError("%s: every connection keeps at least one admitted relay" % ident)
            if c < r:
                raise ValueError("%s: fewer channels than admitted relays" % ident)
            if c > MAX_CHANNELS:
                raise ValueError("%s: more than %d channels on one connection" % (ident, MAX_CHANNELS))
            ident_relays += r
            relays += r
            channels += c
            conns += 1
        if ident_relays != PER_IDENTITY:
            raise ValueError("%s: must keep exactly %d admitted relays, has %d" % (ident, PER_IDENTITY, ident_relays))
    extra = channels - relays
    return (dict(admitted=conns, channels=channels, relays=relays, refusing=extra),
            dict(connections=conns, relays=relays, channels=channels, extra=extra))


def cost_of(vec, costs=HYP, with_refusing_extra=False):
    counts, _ = snapshot_counts(vec)
    if not with_refusing_extra:
        counts = dict(counts, refusing=0)           # extras still hold their sh + hoss-front pair through `channels`
    return task_total(costs, counts)


def separate_vec(extras):
    """8 identities x 4 connections x 1 admitted relay (32 connections); extras[i] unadmitted channels on connection i (0..3)."""
    assert len(extras) == 32
    return {"id%d" % i: [(1, 1 + extras[4 * i + j]) for j in range(4)] for i in range(IDENTITIES)}


FULL = {"id%d" % i: [(4, 4)] for i in range(IDENTITIES)}                       # 1 connection per identity, 4 relays, 4 channels: no extras
MIXED = {"id0": [(4, 4)], "id1": [(1, 4), (3, 4)], "id2": [(2, 3), (2, 2)], "id3": [(1, 1), (1, 2), (2, 4)],
         "id4": [(1, 4), (1, 1), (1, 3), (1, 2)], "id5": [(2, 4), (2, 4)], "id6": [(3, 3), (1, 4)], "id7": [(1, 1), (1, 1), (1, 1), (1, 1)]}


class ExtraChannelOccupancy(unittest.TestCase):
    def test_full_occupancy_hand_total(self):
        _, s = snapshot_counts(FULL)
        self.assertEqual(s, dict(connections=8, relays=32, channels=32, extra=0))
        # 4 ctl + 8*3 connections + 32*2 channel pairs + 32 transports = 124; no extras, so refusing_extra is irrelevant
        self.assertEqual(cost_of(FULL).total, 4 + 24 + 64 + 32)
        self.assertEqual(cost_of(FULL, with_refusing_extra=True).total, 124)
        self.assertEqual(cost_of(FULL).total, task_total(HYP, MULTIPLEXED).total)     # consistent with the earlier aggregate model

    def test_mixed_distribution_hand_totals(self):
        _, s = snapshot_counts(MIXED)
        # connections 1+2+2+3+4+2+2+4 = 20; relays 32; channels 4+8+5+7+10+8+7+4 = 53; extra 21
        self.assertEqual(s, dict(connections=20, relays=32, channels=53, extra=21))
        # no refusing_extra: 4 + 20*3 + 53*2 + 32 = 202; one extra task per unadmitted channel: 202 + 21 = 223
        self.assertEqual(cost_of(MIXED).total, 4 + 60 + 106 + 32)
        self.assertEqual(cost_of(MIXED).total, 202)
        self.assertEqual(cost_of(MIXED, with_refusing_extra=True).total, 223)
        self.assertEqual(cost_of(MIXED, with_refusing_extra=True).verdict, "fits")

    def test_every_connection_count_per_identity_is_representable(self):
        for n in range(1, PER_IDENTITY + 1):
            base, rem = divmod(PER_IDENTITY, n)
            cl = [(base + (1 if j < rem else 0), MAX_CHANNELS) for j in range(n)]
            vec = {"id%d" % i: list(cl) for i in range(IDENTITIES)}
            _, s = snapshot_counts(vec)
            self.assertEqual((s["connections"], s["relays"], s["channels"]), (IDENTITIES * n, 32, 32 * n))
            self.assertEqual(s["extra"], 32 * n - 32)
            self.assertEqual(cost_of(vec).total, 4 + 3 * 8 * n + 2 * 32 * n + 32)      # hand: 4 + 3*connections + 2*channels + 32

    def test_extra_channels_are_counted_separately_from_relays_and_connections(self):
        a = separate_vec([0] * 32)
        b = separate_vec([1] + [0] * 31)
        (_, sa), (_, sb) = snapshot_counts(a), snapshot_counts(b)
        self.assertEqual((sb["connections"], sb["relays"]), (sa["connections"], sa["relays"]))   # one extra channel adds neither
        self.assertEqual(sb["channels"] - sa["channels"], 1)
        self.assertEqual((sa["extra"], sb["extra"]), (0, 1))
        self.assertEqual(cost_of(b).total - cost_of(a).total, 2)                                 # +1 channel = sh + hoss-front
        self.assertEqual(cost_of(b, with_refusing_extra=True).total - cost_of(a, with_refusing_extra=True).total, 3)
        # contrast: TaskAccounting.ref(k) adds a CONNECTION per refusal: 3 + 2 + 1 = 6 each
        r1 = task_total(HYP, dict(SEPARATE, admitted=33, channels=33, refusing=1)).total - task_total(HYP, SEPARATE).total
        self.assertEqual(r1, 6)

    def test_46_47_without_refusing_extra(self):
        v46 = separate_vec([1] * 14 + [0] * 18)
        v47 = separate_vec([1] * 15 + [0] * 17)
        for v, ch in ((v46, 46), (v47, 47)):
            _, s = snapshot_counts(v)
            self.assertEqual((s["connections"], s["relays"], s["channels"]), (32, 32, ch))
        # 4 + 96 + 2*channels + 32 = 132 + 2*channels
        self.assertEqual((cost_of(v46).total, cost_of(v46).verdict), (224, "fits"))
        self.assertEqual((cost_of(v47).total, cost_of(v47).verdict), (226, "exceeds"))
        self.assertEqual((132 + 2 * 46, 132 + 2 * 47), (224, 226))

    def test_41_42_with_one_extra_task_per_unadmitted_channel(self):
        v41 = separate_vec([1] * 9 + [0] * 23)
        v42 = separate_vec([1] * 10 + [0] * 22)
        for v, ch, ex in ((v41, 41, 9), (v42, 42, 10)):
            _, s = snapshot_counts(v)
            self.assertEqual((s["connections"], s["relays"], s["channels"], s["extra"]), (32, 32, ch, ex))
        r41, r42 = cost_of(v41, with_refusing_extra=True), cost_of(v42, with_refusing_extra=True)
        self.assertEqual((r41.total, r41.verdict), (223, "fits"))
        self.assertEqual((r42.total, r42.verdict), (226, "exceeds"))
        self.assertEqual((132 + 2 * 41 + 9, 132 + 2 * 42 + 10), (223, 226))

    def test_connection_and_relay_bounds_alone_do_not_prove_the_budget(self):
        # Every vector satisfies the SAME bounds (32 connections, 32 relays, <= 4 channels per connection) yet the verdict differs.
        vs = [separate_vec([0] * 32), separate_vec([1] * 14 + [0] * 18), separate_vec([1] * 15 + [0] * 17), separate_vec([3] * 32)]
        for v in vs:
            _, s = snapshot_counts(v)
            self.assertEqual((s["connections"], s["relays"]), (32, 32))
        self.assertEqual([cost_of(v).total for v in vs], [196, 224, 226, 388])
        self.assertEqual({cost_of(v).verdict for v in vs}, {"fits", "exceeds"})
        self.assertEqual(cost_of(vs[3], with_refusing_extra=True).total, 388 + 96)
        # a channel bound would also be needed, and even then only CONDITIONALLY: no cap is adopted and no reachability is asserted here

    def test_unknown_active_costs_remain_unproven(self):
        v = separate_vec([1] * 14 + [0] * 18)
        for role in ("supervisor", "monitor", "session", "chan_sh", "chan_front", "transport", "ctl"):
            r = cost_of(v, dict(HYP, **{role: None}))
            self.assertEqual((r.verdict, r.total), ("unproven", None), role)
        # refusing_extra unknown: decisive only when unadmitted channels exist
        self.assertEqual(cost_of(v, dict(HYP, refusing_extra=None), with_refusing_extra=True).verdict, "unproven")
        self.assertEqual(cost_of(FULL, dict(HYP, refusing_extra=None), with_refusing_extra=True).verdict, "fits")
        missing = {k: x for k, x in HYP.items() if k != "chan_front"}
        self.assertEqual(cost_of(MIXED, missing).verdict, "unproven")

    def test_inconsistent_vectors_are_rejected(self):
        ok = lambda: {k: list(x) for k, x in FULL.items()}
        bad = {}
        d = ok(); d.pop("id7"); bad["seven identities"] = d
        d = ok(); d["extra"] = [(4, 4)]; bad["nine identities"] = d
        d = ok(); d["id0"] = [(3, 3)]; bad["three relays"] = d
        d = ok(); d["id0"] = [(4, 4), (1, 1)]; bad["five relays"] = d
        d = ok(); d["id0"] = [(1, 1)] * 5; bad["five connections"] = d
        d = ok(); d["id0"] = []; bad["no connection"] = d
        d = ok(); d["id0"] = [(0, 1), (4, 4)]; bad["relay-less connection"] = d
        d = ok(); d["id0"] = [(4, 3)]; bad["channels below relays"] = d
        d = ok(); d["id0"] = [(2, 5), (2, 4)]; bad["five channels"] = d
        d = ok(); d["id0"] = [(2, -1), (2, 2)]; bad["negative"] = d
        d = ok(); d["id0"] = [(True, 4), (3, 3)]; bad["bool"] = d
        d = ok(); d["id0"] = [(2.0, 4), (2, 2)]; bad["float"] = d
        d = ok(); d["id0"] = [(4,)]; bad["short tuple"] = d
        d = ok(); d["id0"] = (4, 4); bad["not a list of tuples"] = d
        for label, v in bad.items():
            with self.assertRaises(ValueError, msg=label):
                snapshot_counts(v)
        with self.assertRaises(ValueError):
            snapshot_counts([])

    def test_no_cap_or_claim_is_introduced(self):
        self.assertEqual((BUDGET, CEILING, IDENTITIES * PER_IDENTITY, CEILING - FRONTEND_TASKS), (224, 256, 32, 32))
        self.assertEqual(MAX_CHANNELS, 4)       # a hypothetical snapshot bound, not an adopted production cap


if __name__ == "__main__":
    unittest.main()
