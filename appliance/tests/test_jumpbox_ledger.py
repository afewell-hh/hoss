"""#83 slice 1A: durable ledger, monotonic UID allocation, pending-add journal and recovery in host/hoss-topology (still UNINSTALLED).

Runs the REAL helper (sourced, or the real script for the concurrency case) against the fake kubectl of test_jumpbox_topology extended with
ownership labels and a few fault hooks. Crash points are injected by overriding exactly one helper function or `sync` in the sourced shell.
Fixture-level only: not k3s, not Flatcar, not installed. The fake models Secret existence and exact `hoss.dev/ledger=..,hoss.dev/op=..`
selector matching for get/list/delete (foreign, unlabelled and other-identity Secrets are retained; absent => no output, existing but
unlabelled => "/"); real server behaviour is for the lead's own-cluster diagnostic. Written unrun by the agent (no interpreter permission)."""
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

from helpers import ROOT
import test_jumpbox_topology as TT

HOST = os.path.join(ROOT, "jumpbox", "host")
TOPO = os.path.join(HOST, "hoss-topology")


def _patch(fake):
    reps = [
        ('> "$S/secrets/$ns/$nm"; exit 0;; esac',
         '> "$S/secrets/$ns/$nm"; '
         'printf \'%s/%s\\n\' "$(grep -o \'hoss.dev/ledger=[0-9a-f]*\' "$f" | head -n1 | cut -d= -f2)" "$(grep -o \'hoss.dev/op=[0-9a-f]*\' "$f" | head -n1 | cut -d= -f2)" > "$S/labels.$nm"; '
         '[ -e "$S/ack_fail_cred" ] && case "$nm" in hjb-cred-*) rm -f "$S/ack_fail_cred"; exit 1;; esac; exit 0;; esac'),
        ('      pod) case "$jp" in *metadata.uid*)',
         # models real kubectl: absent => no output; existing but unlabelled => "/" (empty ledger/op); labelled => "ledger/op"
         '      secret) [ -e "$S/fail_get_secret" ] && exit 1; if [ -e "$S/secrets/$ns/$name" ]; then '
         'if [ -e "$S/labels.$name" ]; then cat "$S/labels.$name"; else echo "/"; fi; fi; exit 0;;\n      pod) case "$jp" in *metadata.uid*)'),
        # selector delete: ONLY Secrets whose recorded ledger/op labels match exactly; foreign, unlabelled and other identities are retained
        ('then rm -f "$S/secrets/$ns"/*; else',
         'then case "$sel" in hoss.dev/ledger=*,hoss.dev/op=*) '
         'want=$(echo "$sel" | sed -n \'s#^hoss.dev/ledger=\\([0-9a-f]*\\),hoss.dev/op=\\([0-9a-f]*\\)$#\\1/\\2#p\'); '
         'for p in "$S/secrets/$ns"/*; do [ -e "$p" ] || continue; b=$(basename "$p"); '
         '[ -n "$want" ] && [ -e "$S/labels.$b" ] && [ "$(cat "$S/labels.$b")" = "$want" ] && rm -f "$p" "$S/labels.$b"; done;; '
         '*) rm -f "$S/secrets/$ns"/*;; esac; else'),
        ('      secrets) case "$jp"', '      secrets) [ -e "$S/fail_get_secrets" ] && [ "$ns" = hoss-backend ] && exit 1; case "$jp"'),
        # selector list: exact ledger/op match only
        ('for p in "$S/secrets/$ns"/*; do [ -e "$p" ] && echo "secret/$(basename "$p")"; done; exit 0;;',
         'for p in "$S/secrets/$ns"/*; do [ -e "$p" ] || continue; b=$(basename "$p"); '
         'case "$sel" in hoss.dev/ledger=*,hoss.dev/op=*) '
         'want=$(echo "$sel" | sed -n \'s#^hoss.dev/ledger=\\([0-9a-f]*\\),hoss.dev/op=\\([0-9a-f]*\\)$#\\1/\\2#p\'); '
         '[ -n "$want" ] && [ -e "$S/labels.$b" ] && [ "$(cat "$S/labels.$b")" = "$want" ] || continue;; esac; echo "secret/$b"; done; exit 0;;'),
    ]
    # upstream TT.FAKE already handles --ignore-not-found in both delete and get arg loops (no injection needed)
    assert fake.count("--ignore-not-found) ;;") >= 2, "TT.FAKE must already handle --ignore-not-found"
    for old, new in reps:
        assert old in fake, old
        fake = fake.replace(old, new)
    return fake


FAKE = _patch(TT.FAKE)
OVERRIDE_PHASE_A6 = 'eval "orig_$(declare -f pend_write)"\npend_write() { [ "$7" = A6 ] && return 1; orig_pend_write "$@"; }\n'


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen"), "bash and ssh-keygen required")
class Ledger(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-ledger-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fake, self.state = os.path.join(self.t, "fake"), os.path.join(self.t, "state")
        os.makedirs(self.fake)
        self.k = os.path.join(self.t, "kubectl")
        open(self.k, "w").write(FAKE)
        os.chmod(self.k, 0o755)
        for n in ("token", "ca", "ak"):
            open(os.path.join(self.t, n), "w").write(TT.AK if n == "ak" else n + "\n")

    # -- harness ------------------------------------------------------------------------------------------------------------------
    def run_topo(self, body, pre="", **env):
        e = dict(os.environ, FAKE=self.fake, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=HOST, HOSS_TOPO_SOURCE_ONLY="1",
                 HOSS_TOPO_WAIT="2", HOSS_TOPO_READY_WAIT="2")
        e.update(env)
        script = f'kc() {{ "{self.k}" "$@"; }}\nsource "{TOPO}"\n{pre}{body}'
        return subprocess.run(["bash", "-c", script], env=e, capture_output=True, text=True, timeout=120)

    def add(self, n, uid="auto"):
        return f'topo_add {n} {uid} {self.t}/token {self.t}/ca {self.t}/ak\n'

    def flag(self, name):
        open(os.path.join(self.fake, name), "w").close()

    def unflag(self, name):
        os.unlink(os.path.join(self.fake, name))

    def sp(self, *p):
        return os.path.join(self.state, *p)

    def rd(self, *p):
        return open(self.sp(*p)).read().strip()

    def pend(self, n):
        return dict(l.split("=", 1) for l in open(self.sp("pending", n + ".add")).read().split())

    def pods(self):
        return TT.Lifecycle.pods(self)   # shared reader: ignores the fake's .meta/.objuid/.phase/.deleting bookkeeping, not real Pods

    def cred_secrets(self):
        d = os.path.join(self.fake, "secrets", "hoss-backend")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def routes(self):
        d = os.path.join(self.fake, "secrets", "hoss-front")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def reconcile(self, **kw):
        return self.run_topo("topo_apply_all\n", **kw)

    # -- ledger + allocation ------------------------------------------------------------------------------------------------------
    def test_fresh_add_creates_versioned_ledger_and_markers(self):
        r = self.run_topo(self.add("alice", 20001))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rd("ledger.version"), "per-identity/v1")
        led = self.rd("ledger.id")
        self.assertRegex(led, r"^[0-9a-f]{32}$")
        self.assertEqual(self.rd("ident", "alice", "ledger"), led)
        self.assertRegex(self.rd("ident", "alice", "op"), r"^[0-9a-f]{24}$")
        self.assertEqual(self.rd("next-uid"), "20002")
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))     # A8: retired after verified publication
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_auto_allocation_is_monotonic_and_never_reuses_burned_uids(self):
        self.assertEqual(self.run_topo(self.add("alice") + self.add("bob")).returncode, 0)
        self.assertEqual((self.rd("ident", "alice", "uid"), self.rd("ident", "bob", "uid")), ("20001", "20002"))
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)          # re-add: NEW uid/gen/operation
        self.assertEqual(self.rd("ident", "alice", "uid"), "20003")

    def test_counter_high_water_corrupt_and_lagging_repair(self):
        self.assertEqual(self.run_topo(self.add("alice") + self.add("bob")).returncode, 0)
        open(self.sp("next-uid"), "w").write("20050\n")
        r = self.run_topo("topo_next_uid\n")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "20050"), r.stderr)           # a valid high-water mark is never lowered
        open(self.sp("next-uid"), "w").write("20001\n")
        r = self.run_topo("topo_next_uid\n")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "20003"), r.stderr)           # lagging counter: highest reservation + 1
        open(self.sp("next-uid"), "w").write("garbage\n")
        r = self.run_topo("topo_next_uid\n")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "20003"), r.stderr)           # corrupt: repaired from the readable ledger
        os.unlink(self.sp("next-uid"))
        self.assertEqual(self.run_topo("topo_next_uid\n").stdout.strip(), "20003")           # missing: same

    def test_unreadable_duplicate_unversioned_or_unknown_state_is_refused(self):
        self.assertEqual(self.run_topo(self.add("alice") + self.add("bob")).returncode, 0)
        open(self.sp("ident", "bob", "uid"), "w").write("20001\n")                           # duplicate uid across records
        r = self.run_topo("topo_next_uid\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("duplicate", r.stderr)
        open(self.sp("ident", "bob", "uid"), "w").write("20002\n")
        open(self.sp("ledger.version"), "w").write("per-identity/v9\n")                       # unknown version
        self.assertNotEqual(self.run_topo(self.add("carol")).returncode, 0)
        open(self.sp("ledger.version"), "w").write("per-identity/v1\n")
        open(self.sp("pending", "x.add"), "w").write("garbage\n")                            # unreadable pending record
        r = self.run_topo(self.add("carol"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.cred_secrets(), ["hjb-cred-20001", "hjb-cred-20002"])          # nothing new created

    def test_unversioned_legacy_state_is_never_adopted(self):
        os.makedirs(self.sp("ident", "alice"))
        open(self.sp("ident", "alice", "uid"), "w").write("20001\n")
        r = self.run_topo(self.add("bob"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("legacy", r.stderr)
        self.assertFalse(os.path.exists(self.sp("ledger.version")))
        self.assertEqual(self.cred_secrets(), [])

    # -- intent before side effects; precommit recovery ---------------------------------------------------------------------------
    def test_intent_reserved_before_first_cluster_side_effect_then_rolled_back(self):
        # crash at the first side effect: the Secret create never happens
        r = self.run_topo(self.add("alice"), pre="secret_apply() { return 1; }\n")
        self.assertNotEqual(r.returncode, 0)
        p = self.pend("alice")
        self.assertEqual((p["uid"], p["phase"]), ("20001", "A0"))
        self.assertEqual(self.cred_secrets(), [])
        self.assertEqual(self.rd("next-uid"), "20002")
        r = self.run_topo(self.add("bob", 20001))                                            # reserved by the pending record itself
        self.assertNotEqual(r.returncode, 0)
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))
        self.assertEqual([d for d in os.listdir(self.sp("ident")) if d.startswith(".new-")], [])
        self.assertNotEqual(self.run_topo(self.add("bob", 20001)).returncode, 0)             # aborted uid stays burned
        self.assertEqual(self.run_topo(self.add("bob")).returncode, 0)
        self.assertEqual(self.rd("ident", "bob", "uid"), "20002")

    def test_create_success_before_ack_is_cleaned_by_ownership_label(self):
        self.flag("ack_fail_cred")                                                           # server created it, client saw a failure
        r = self.run_topo(self.add("alice"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.cred_secrets(), ["hjb-cred-20001"])
        self.assertTrue(os.path.exists(self.sp("pending", "alice.add")))
        self.assertFalse(os.path.exists(self.sp("ident", "alice")))
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cred_secrets(), [])
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))
        calls = open(os.path.join(self.fake, "calls")).read()
        self.assertRegex(calls, r"delete secret -n hoss-backend -l hoss\.dev/ledger=[0-9a-f]{32},hoss\.dev/op=[0-9a-f]{24}")

    def test_cleanup_failure_or_unknown_outcome_keeps_the_intent(self):
        self.flag("ack_fail_cred")
        self.assertNotEqual(self.run_topo(self.add("alice")).returncode, 0)
        for hook in ("fail_delete_secret", "fail_get_secrets"):
            self.flag(hook)
            r = self.reconcile()
            self.assertNotEqual(r.returncode, 0, hook)
            self.assertTrue(os.path.exists(self.sp("pending", "alice.add")), hook)
            self.assertFalse(os.path.exists(self.sp("aborted", "20001")), hook)           # unverified effects are never discarded
            self.assertEqual(self.routes(), [], hook)
            self.unflag(hook)
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))

    def test_foreign_or_unknown_existing_secret_is_never_touched(self):
        os.makedirs(os.path.join(self.fake, "secrets", "hoss-backend"))
        open(os.path.join(self.fake, "secrets", "hoss-backend", "hjb-cred-20001"), "w").close()
        open(os.path.join(self.fake, "labels.hjb-cred-20001"), "w").write("other/other\n")
        r = self.run_topo(self.add("alice", 20001))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("other ownership", r.stderr)
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))                    # refused before any intent/side effect
        self.assertTrue(os.path.exists(os.path.join(self.fake, "secrets", "hoss-backend", "hjb-cred-20001")))   # foreign Secret retained
        os.unlink(os.path.join(self.fake, "labels.hjb-cred-20001"))                          # existing but UNLABELLED: still foreign, not "absent"
        r = self.run_topo(self.add("alice", 20001))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("other ownership", r.stderr)
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))
        os.unlink(os.path.join(self.fake, "secrets", "hoss-backend", "hjb-cred-20001"))
        self.flag("fail_get_secret")
        r = self.run_topo(self.add("alice", 20001))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unknown", r.stderr)
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))

    # -- commit visibility ----------------------------------------------------------------------------------------------------------
    def test_rename_before_phase_ack_completes_forward(self):
        r = self.run_topo(self.add("alice"), pre=OVERRIDE_PHASE_A6)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(self.sp("ident", "alice")))                            # the commit IS visible
        self.assertEqual(self.pend("alice")["phase"], "A5")                                  # ...but the journal still says A5
        self.assertEqual(self.routes(), [])
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(self.pods(), ["hjb-alice-20001"])
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))
        self.assertFalse(os.path.exists(self.sp("aborted", "20001")))                        # a visible commit is never rolled back

    def test_conflicting_identity_is_never_rollback_deleted(self):
        r = self.run_topo(self.add("alice"), pre=OVERRIDE_PHASE_A6)
        self.assertNotEqual(r.returncode, 0)
        open(self.sp("ident", "alice", "op"), "w").write("0" * 24 + "\n")                  # a different operation owns the name now
        r = self.reconcile()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("conflicts", r.stderr)
        self.assertTrue(os.path.isdir(self.sp("ident", "alice")))
        self.assertTrue(os.path.exists(self.sp("pending", "alice.add")))

    def test_failed_commit_barrier_must_be_retried_before_admission(self):
        sync_fail = 'sync() { [ -e "$HOSS_TOPO_STATE/ident/alice" ] && return 1; command sync; }\n'
        r = self.run_topo(self.add("alice"), pre=sync_fail)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(self.sp("ident", "alice")))
        self.assertEqual(self.routes(), [])
        for _ in range(2):                                                                   # persistent failure: never admitted/published
            r = self.run_topo("topo_apply_all\n", pre=sync_fail)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual((self.routes(), self.pods()), ([], []))
            self.assertTrue(os.path.exists(self.sp("pending", "alice.add")))
        r = self.reconcile()                                                                 # barrier works again: only now admitted
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))

    # -- removal wins over a pending add ----------------------------------------------------------------------------------------------
    def test_remove_after_commit_before_add_completion_absorbs_the_intent(self):
        self.assertNotEqual(self.run_topo(self.add("alice"), pre=OVERRIDE_PHASE_A6).returncode, 0)
        op = self.rd("ident", "alice", "op")
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))
        tomb = [d for d in os.listdir(self.sp("ident")) if d.startswith(".removed-alice.")]
        self.assertEqual(len(tomb), 1)
        self.assertTrue(os.path.exists(self.sp("ident", tomb[0], "absorbed-add")))
        self.assertTrue(os.path.exists(self.sp("ident", tomb[0], "cleaned")))
        self.assertEqual((self.routes(), self.pods()), ([], []))                             # never completed forward
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)                     # explicit re-add: new uid/gen/operation
        self.assertEqual(self.rd("ident", "alice", "uid"), "20002")
        self.assertNotEqual(self.rd("ident", "alice", "op"), op)

    def test_removal_wins_even_if_the_absorb_step_crashes(self):
        self.assertNotEqual(self.run_topo(self.add("alice"), pre=OVERRIDE_PHASE_A6).returncode, 0)
        r = self.run_topo("topo_remove alice\n", pre="topo_absorb_add() { return 1; }\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(self.sp("pending", "alice.add")))                     # crashed before absorbing
        r = self.reconcile()                                                                 # recovery matches the tombstone's operation
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))
        self.assertEqual((self.routes(), self.pods()), ([], []))
        self.assertFalse(os.path.exists(self.sp("aborted", "20001")))

    # -- full-ledger validation barrier -----------------------------------------------------------------------------------------------
    def calls_len(self):
        p = os.path.join(self.fake, "calls")
        return len(open(p).read().splitlines()) if os.path.exists(p) else 0

    def assert_refused_everywhere(self, label, expect="", victim="alice", others=("carol",)):
        """reconcile, add and remove all refuse BEFORE any cluster call or destructive local mutation; nothing is repaired."""
        before = (self.calls_len(), sorted(os.listdir(self.sp("ident"))), self.cred_secrets(), self.routes())
        for body in ("topo_apply_all\n", self.add(others[0]), f"topo_remove {victim}\n"):
            r = self.run_topo(body)
            self.assertNotEqual(r.returncode, 0, (label, body))
            if expect:
                self.assertIn(expect, r.stderr, (label, body))
        after = (self.calls_len(), sorted(os.listdir(self.sp("ident"))), self.cred_secrets(), self.routes())
        self.assertEqual(before, after, label)

    def two_identities(self):
        self.assertEqual(self.run_topo(self.add("alice") + self.add("bob")).returncode, 0)

    def test_corrupt_active_reservation_is_refused_on_reconcile_add_and_remove(self):
        self.two_identities()
        for label, mutate in (("duplicate-uid", lambda: open(self.sp("ident", "bob", "uid"), "w").write("20001\n")),
                              ("no-op-marker", lambda: os.unlink(self.sp("ident", "bob", "op"))),
                              ("foreign-ledger", lambda: open(self.sp("ident", "bob", "ledger"), "w").write("f" * 32 + "\n")),
                              ("bad-uid", lambda: open(self.sp("ident", "bob", "uid"), "w").write("garbage\n"))):
            good = {f: open(self.sp("ident", "bob", f)).read() for f in os.listdir(self.sp("ident", "bob"))}
            mutate()
            self.assert_refused_everywhere(label)
            for f in os.listdir(self.sp("ident", "bob")):
                os.unlink(self.sp("ident", "bob", f))
            for f, c in good.items():
                open(self.sp("ident", "bob", f), "w").write(c)
        self.assertEqual(self.reconcile().returncode, 0)                                     # untouched ledger works again

    def test_corrupt_or_mismatched_aborted_records_are_refused(self):
        self.two_identities()
        led = self.rd("ledger.id")
        op = "1" * 24
        ab = self.sp("aborted", "20099")
        for label, body in (("garbage-body", "garbage\n"),
                            ("foreign-ledger", f"ledger={'e' * 32}\nop={op}\nname=carol\n"),
                            ("bad-op", f"ledger={led}\nop=zz\nname=carol\n"),
                            ("bad-name", f"ledger={led}\nop={op}\nname=Bad;name\n"),
                            ("empty", "")):
            open(ab, "w").write(body)
            self.assert_refused_everywhere(label)
        open(ab, "w").write(f"ledger={led}\nop={op}\nname=carol\n")                        # a valid aborted record is accepted and burns its uid
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertEqual(self.run_topo("topo_next_uid\n").stdout.strip(), "20100")
        # an aborted marker may never share a uid with a committed identity (it was never rolled back)
        open(self.sp("aborted", "20001"), "w").write(f"ledger={led}\nop={op}\nname=carol\n")
        self.assert_refused_everywhere("aborted-vs-active", "duplicate")

    def seed_pending(self, name, uid, op, phase="A0", led=None):
        led = led or self.rd("ledger.id")
        return (f'pend_write {name} {led} {op} {uid} {"c" * 24} {"d" * 64} {phase}\n')

    def test_two_distinct_pending_operations_reserving_one_uid_are_refused(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        self.assertEqual(self.run_topo(self.seed_pending("carol", 20050, "1" * 24) + self.seed_pending("dave", 20050, "2" * 24)).returncode, 0)
        self.assert_refused_everywhere("two-pending", "duplicate", others=("erin",))
        self.assertTrue(os.path.exists(self.sp("pending", "carol.add")) and os.path.exists(self.sp("pending", "dave.add")))   # intents preserved
        self.assertFalse(os.path.exists(self.sp("aborted", "20050")))
        r = self.run_topo("topo_next_uid\n")
        self.assertNotEqual(r.returncode, 0)                                                 # counter repair needs the entire valid set
        # same op but a different name is still a different logical operation
        os.unlink(self.sp("pending", "dave.add"))
        self.assertEqual(self.run_topo(self.seed_pending("dave", 20050, "1" * 24)).returncode, 0)
        self.assert_refused_everywhere("same-op-different-name", "duplicate", others=("erin",))

    def test_pending_with_foreign_ledger_or_committed_marker_mismatch_is_refused(self):
        self.assertEqual(self.run_topo(self.add("alice"), pre=OVERRIDE_PHASE_A6).returncode != 0, True)
        self.assertTrue(os.path.isdir(self.sp("ident", "alice")))                           # committed, journal says A5
        good = self.rd("ident", "alice", "ledger")
        open(self.sp("ident", "alice", "ledger"), "w").write("f" * 32 + "\n")              # committed identity marker from another ledger
        self.assert_refused_everywhere("committed-ledger-marker")
        self.assertTrue(os.path.exists(self.sp("pending", "alice.add")))
        open(self.sp("ident", "alice", "ledger"), "w").write(good + "\n")
        p = open(self.sp("pending", "alice.add")).read().replace(good, "e" * 32)
        open(self.sp("pending", "alice.add"), "w").write(p)                                 # pending record from another ledger
        self.assert_refused_everywhere("pending-ledger")

    def test_same_operation_crash_overlaps_recover_idempotently(self):
        # aborted marker persisted, then the intent disposal fails: pending + aborted of ONE operation coexist
        r = self.run_topo(self.add("alice"), pre="secret_apply() { return 1; }\n")
        self.assertNotEqual(r.returncode, 0)
        rm_fail = 'rm() { case "$*" in *pending/alice.add*) return 1;; esac; command rm "$@"; }\n'
        r = self.run_topo("topo_apply_all\n", pre=rm_fail)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")) and os.path.exists(self.sp("pending", "alice.add")))
        r = self.run_topo("topo_next_uid\n")                                                 # read-only: the legitimate overlap validates, uid burned
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "20002"), r.stderr)
        self.assertTrue(os.path.exists(self.sp("pending", "alice.add")))
        r = self.reconcile()                                                                 # idempotent recovery, never "corruption"
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))
        self.assertEqual(self.run_topo(self.add("bob")).returncode, 0)
        self.assertEqual(self.rd("ident", "bob", "uid"), "20002")                            # burned uid never reused

    # -- fake fidelity: exact ownership selector semantics -----------------------------------------------------------------------------
    def test_rollback_deletes_only_matching_ownership_and_keeps_other_secrets(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        d = os.path.join(self.fake, "secrets", "hoss-backend")
        open(os.path.join(d, "hjb-cred-30000"), "w").close()                                 # foreign, labelled with another ledger/op
        open(os.path.join(self.fake, "labels.hjb-cred-30000"), "w").write("other/other\n")
        open(os.path.join(d, "hjb-cred-30001"), "w").close()                                 # existing but unlabelled
        self.flag("ack_fail_cred")                                                           # bob's Secret is created, the client sees a failure
        self.assertNotEqual(self.run_topo(self.add("bob")).returncode, 0)
        self.assertEqual(self.cred_secrets(), ["hjb-cred-20001", "hjb-cred-20002", "hjb-cred-30000", "hjb-cred-30001"])
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cred_secrets(), ["hjb-cred-20001", "hjb-cred-30000", "hjb-cred-30001"])   # ONLY bob's operation was cleaned
        self.assertTrue(os.path.exists(self.sp("aborted", "20002")))
        self.assertEqual(self.pods(), ["hjb-alice-20001"])

    def test_fake_distinguishes_absent_from_existing_unlabelled(self):
        out = lambda n: self.run_topo(f'kc get secret {n} -n hoss-backend --ignore-not-found -o x\n').stdout.strip()
        self.assertEqual(out("hjb-cred-40000"), "")                                          # absent: no output
        d = os.path.join(self.fake, "secrets", "hoss-backend")
        os.makedirs(d)
        open(os.path.join(d, "hjb-cred-40000"), "w").close()
        self.assertEqual(out("hjb-cred-40000"), "/")                                         # present, no labels
        open(os.path.join(self.fake, "labels.hjb-cred-40000"), "w").write("aa/bb\n")
        self.assertEqual(out("hjb-cred-40000"), "aa/bb")

    # -- global guard -------------------------------------------------------------------------------------------------------------------
    def test_rotation_intent_makes_every_entry_fail_closed(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        open(self.sp("pending", "alice.rot"), "w").write("x\n")
        for body in (self.add("bob"), "topo_apply_all\n"):
            r = self.run_topo(body)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("rotation", r.stderr)
        self.assertEqual(self.cred_secrets(), ["hjb-cred-20001"])

    # -- removal first: withdrawal precedes unrelated add recovery / rotation admission gates ------------------------------------------
    def tombs(self, name):
        return [d for d in os.listdir(self.sp("ident")) if d.startswith(f".removed-{name}.")]

    def test_removal_withdraws_route_even_when_unrelated_add_recovery_fails(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        self.assertEqual((self.routes(), self.pods()), (["front-bundle"], ["hjb-alice-20001"]))
        self.flag("ack_fail_cred")                                                           # bob: precommit pending add with a live owned Secret
        self.assertNotEqual(self.run_topo(self.add("bob")).returncode, 0)
        self.assertTrue(os.path.exists(self.sp("pending", "bob.add")))
        self.flag("fail_get_secrets")                                                        # bob's rollback can no longer be verified
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.routes(), self.pods()), ([], []))                             # alice's route/backend withdrawn FIRST
        t = self.tombs("alice")
        self.assertEqual(len(t), 1)
        self.assertTrue(os.path.exists(self.sp("ident", t[0], "cleaned")))
        self.assertTrue(os.path.exists(self.sp("pending", "bob.add")))                       # unverified intent retained, not discarded
        self.assertFalse(os.path.exists(self.sp("aborted", "20002")))
        for _ in range(2):                                                                   # repeated reconcile: still no republish
            self.assertNotEqual(self.reconcile().returncode, 0)
            self.assertEqual((self.routes(), self.pods()), ([], []))
        self.unflag("fail_get_secrets")
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertTrue(os.path.exists(self.sp("aborted", "20002")))
        self.assertEqual((self.routes(), self.pods()), ([], []))

    def test_removal_withdraws_route_with_rotation_intent_and_keeps_the_intent(self):
        self.assertEqual(self.run_topo(self.add("alice") + self.add("bob")).returncode, 0)
        open(self.sp("pending", "alice.rot"), "w").write("x\n")
        os.makedirs(self.sp("pending-private", "opx"))
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.routes(), self.pods()), ([], []))                             # SSH route withdrawn, nothing republished
        t = self.tombs("alice")
        self.assertEqual(len(t), 1)
        self.assertFalse(os.path.exists(self.sp("ident", t[0], "cleaned")))                  # honest: revocation/cleanup NOT complete
        self.assertEqual(self.cred_secrets(), ["hjb-cred-20001", "hjb-cred-20002"])          # owned objects kept until recovery exists
        self.assertTrue(os.path.exists(self.sp("pending", "alice.rot")) and os.path.isdir(self.sp("pending-private", "opx")))
        for _ in range(2):
            r = self.reconcile()
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual((self.routes(), self.pods()), ([], []))
            self.assertTrue(os.path.exists(self.sp("pending", "alice.rot")))

    def test_ledger_invalid_still_refuses_removal_before_any_mutation(self):
        self.two_identities()
        open(self.sp("ident", "bob", "uid"), "w").write("20001\n")
        self.assert_refused_everywhere("dup-before-removal")

    # -- allocator skips inadmissible reserved numeric ids ---------------------------------------------------------------------------
    def test_auto_allocation_skips_reserved_65534_and_never_wraps(self):
        self.assertEqual(self.run_topo(self.add("alice", 65533)).returncode, 0)
        self.assertEqual(self.rd("next-uid"), "65535")
        self.assertEqual(self.run_topo("topo_next_uid\n").stdout.strip(), "65535")
        open(self.sp("next-uid"), "w").write("65534\n")
        self.assertEqual(self.run_topo("topo_next_uid\n").stdout.strip(), "65535")
        self.assertEqual(self.run_topo(self.add("bob") + self.add("carol")).returncode, 0)
        self.assertEqual((self.rd("ident", "bob", "uid"), self.rd("ident", "carol", "uid")), ("65535", "65536"))
        r = self.run_topo(self.add("dave", 65534))                                           # explicit reserved id stays refused
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("invalid identity", r.stderr)
        open(self.sp("next-uid"), "w").write("4000000000\n")                                 # beyond the admissible range: exhausted
        r = self.run_topo("topo_next_uid\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exhausted", r.stderr)

    # -- interrupted atomic-write temporaries ----------------------------------------------------------------------------------------
    def test_interrupted_aborted_marker_write_recovers(self):
        self.assertNotEqual(self.run_topo(self.add("alice"), pre="secret_apply() { return 1; }\n").returncode, 0)
        crash = ('eval "orig_$(declare -f durable_write)"\n'
                 'durable_write() { case "$1" in */aborted/*) cat > "$1.tmp.4242"; return 1;; esac; orig_durable_write "$@"; }\n')
        self.assertNotEqual(self.reconcile(pre=crash).returncode, 0)
        self.assertTrue(os.path.exists(self.sp("aborted", "20001.tmp.4242")))
        self.assertTrue(os.path.exists(self.sp("pending", "alice.add")))                    # intent never dropped on an uncertain write
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.sp("aborted", "20001.tmp.4242")))
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))
        self.assertEqual(self.run_topo(self.add("bob")).returncode, 0)
        self.assertEqual(self.rd("ident", "bob", "uid"), "20002")

    def test_only_known_generated_temporaries_are_removed(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        led = self.rd("ledger.id")
        good = [self.sp("aborted", "20050.tmp.1"), self.sp("pending", "carol.add.tmp.77"), self.sp("next-uid.tmp.9")]
        for p in good:
            open(p, "w").write("partial\n")
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([os.path.exists(p) for p in good], [False, False, False])
        self.assertEqual(self.rd("next-uid"), "20002")
        for bad in ("20051.tmp.abc", "unknown", "20052.tmp"):                               # unknown names are never purged: they are refused
            p = self.sp("aborted", bad)
            open(p, "w").write(f"ledger={led}\n")
            r = self.reconcile()
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertTrue(os.path.exists(p), bad)
            os.unlink(p)
        link = self.sp("aborted", "20053.tmp.5")
        os.symlink("/nonexistent", link)
        self.assertNotEqual(self.reconcile().returncode, 0)                                  # a symlinked temp is refused, not followed/removed
        self.assertTrue(os.path.islink(link))
        os.unlink(link)
        self.assertEqual(self.reconcile().returncode, 0)


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen") and shutil.which("flock") and shutil.which("timeout"),
                     "bash, ssh-keygen, flock and timeout required")
class ConcurrentAllocation(unittest.TestCase):
    def test_parallel_auto_adds_get_distinct_durable_uids(self):
        t = tempfile.mkdtemp(prefix="hossjb-ledgerlock-")
        self.addCleanup(shutil.rmtree, t, True)
        fake, state = os.path.join(t, "fake"), os.path.join(t, "state")
        os.makedirs(fake)
        k = os.path.join(t, "kubectl")
        open(k, "w").write(FAKE)
        os.chmod(k, 0o755)
        k3s = os.path.join(t, "k3s")
        open(k3s, "w").write(f'#!/bin/bash\nshift\nexec "{k}" "$@"\n')
        os.chmod(k3s, 0o755)
        for n in ("token", "ca", "ak"):
            open(os.path.join(t, n), "w").write(TT.AK if n == "ak" else n + "\n")
        env = dict(os.environ, FAKE=fake, HOSS_TOPO_STATE=state, HOSS_JUMPBOX_ASSETS=HOST, HOSS_K3S=k3s, HOSS_TOPO_WAIT="2",
                   HOSS_TOPO_READY_WAIT="2", HOSS_TOPO_LOCK_WAIT="60", HOSS_TOPO_FIXTURE_SEAM="1")
        ps = [subprocess.Popen(["bash", TOPO, "add", n, "auto", f"{t}/token", f"{t}/ca", f"{t}/ak"], env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True) for n in ("alice", "bob", "carol")]
        try:
            for p in ps:
                _, err = p.communicate(timeout=240)
                self.assertEqual(p.returncode, 0, err)
        finally:
            for p in ps:
                if p.poll() is None:
                    p.kill()
                    p.wait()
        uids = sorted(open(os.path.join(state, "ident", n, "uid")).read().strip() for n in ("alice", "bob", "carol"))
        self.assertEqual(uids, ["20001", "20002", "20003"])
        self.assertEqual(open(os.path.join(state, "next-uid")).read().strip(), "20004")
        self.assertEqual(os.listdir(os.path.join(state, "pending")), [])


# Wrapper kubectl for the slice-1B producer: models ServiceAccount/ClusterRoleBinding objects (server UID, ownership labels, create-only
# semantics, selector get/delete), TokenRequest responses (grant/malformation knobs), API readiness/nodes/CA; everything else is delegated to
# the ledger fake. Token value carries the marker SECRETTOKENVALUE so tests can prove it never reaches argv/env/logs.
PWRAP = r'''#!/bin/bash
[ "$1" = kubectl ] && shift
S=$FAKE; echo "$*" >> "$S/calls"; env >> "$S/env.log"
# kubectl accepts the kind in any case (a manifest says `kind: ServiceAccount`, the CLI says `serviceaccount`): normalise like it does
dirof() { case "${1,,}" in serviceaccount) echo "$S/sa";; clusterrolebinding) echo "$S/crb";; esac; }
key() { case "${1,,}" in serviceaccount) echo sa;; clusterrolebinding) echo crb;; esac; }
parse() { name=""; ns=""; sel=""; out=""
  while [ $# -gt 0 ]; do case "$1" in -n) ns=$2; shift;; -l) sel=$2; shift;; -o) out=$2; shift;; -*) ;; *) [ -n "$name" ] || name=$1;; esac; shift; done; }
match() { local pair k v got; for pair in ${sel//,/ }; do k=${pair%%=*}; v=${pair#*=}; k=${k#hoss.dev/}
    got=$(sed -n "s/^$k=//p" "$1/labels" 2>/dev/null); [ "$got" = "$v" ] || return 1; done; return 0; }
case "$1 $2 $3" in   # delivered-credential model: the controller's own Secret writes are captured, `get secret -o json` reads them back
  "create secret generic")
    case "$4" in hjb-cred-*) for a in "$@"; do case "$a" in
      --from-file=token=*) cp "${a#--from-file=token=}" "$S/credtoken.${4#hjb-cred-}";;
      --from-file=ca.crt=*) cp "${a#--from-file=ca.crt=}" "$S/credca.${4#hjb-cred-}";; esac; done;; esac;;
esac
case "$1 $2" in
  "get --raw") [ -e "$S/fail_ready" ] && exit 1; exit 0;;
  "get nodes") [ -e "$S/no_node" ] || echo "node1   Ready   control-plane   1d   v1.37"; exit 0;;
  "get configmap") [ -e "$S/no_ca" ] || printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'; exit 0;;
  "create -f")
    f=$3; kind=$(sed -n 's/^kind: //p' "$f" | head -n1); k=$(key "$kind"); [ -n "$k" ] || exit 1
    name=$(awk '/^  name:/{print $2; exit}' "$f"); d=$(dirof "$kind")/$name
    [ -e "$S/fail_create_$k" ] && exit 1
    [ -d "$d" ] && { echo "AlreadyExists" >&2; exit 1; }
    mkdir -p "$d"; cat /proc/sys/kernel/random/uuid > "$d/uid"
    { for l in ledger op uid epoch; do v=$(sed -n "s#^    hoss.dev/$l: \"\(.*\)\"#\1#p" "$f"); echo "$l=$v"; done; } > "$d/labels"
    [ -e "$S/crash_create_$k" ] && exit 1    # object exists server-side but the caller never learns the outcome
    exit 0;;
  "create token")
    [ -e "$S/fail_token" ] && exit 1
    [ -d "$S/sa/$3" ] || { echo "serviceaccounts \"$3\" not found" >&2; exit 1; }
    mode=$(cat "$S/resp_mode" 2>/dev/null || echo ok); grant=$(cat "$S/grant" 2>/dev/null || echo 3600)
    tok="eyJhbGciOiJSUzI1NiJ9.SECRETTOKENVALUE0123456789.$3"; mkdir -p "$S/tokens"; echo "$tok" > "$S/tokens/$3"
    exp=$(date -u -d "@$(( $(date +%s) + grant ))" +%Y-%m-%dT%H:%M:%SZ)
    case "$mode" in
      ok) printf '{"kind":"TokenRequest","status":{"token":"%s","expirationTimestamp":"%s"}}\n' "$tok" "$exp";;
      notjson) echo "this is not json";;
      notoken) printf '{"status":{"expirationTimestamp":"%s"}}\n' "$exp";;
      badexp) printf '{"status":{"token":"%s","expirationTimestamp":"tomorrow"}}\n' "$tok";;
      shorttoken) printf '{"status":{"token":"abc","expirationTimestamp":"%s"}}\n' "$exp";;
    esac; exit 0;;
  get\ serviceaccount|get\ clusterrolebinding)
    kind=$2; k=$(key "$kind"); base=$(dirof "$kind"); shift 2; parse "$@"
    if [ -n "$sel" ]; then
      for d in "$base"/*; do [ -d "$d" ] && match "$d" || continue
        case "$out" in *range*) echo "$(basename "$d") $(cat "$d/uid")";; *) echo "$kind/$(basename "$d")";; esac; done; exit 0
    fi
    d=$base/$name; [ -d "$d" ] || exit 0
    case "$out" in
      *metadata.uid*) [ -e "$S/fail_uid_receipt_$k" ] && exit 1; cat "$d/uid";;
      *ledger*) echo "$(sed -n 's/^ledger=//p' "$d/labels" 2>/dev/null)/$(sed -n 's/^op=//p' "$d/labels" 2>/dev/null)";;
      name) echo "$kind/$name";;
    esac; exit 0;;
  "get secrets")
    parse "${@:3}"
    # only the owned-Secret "<name> <metadata.uid>" listing is intercepted; every other query (e.g. the frontend
    # "<name>=<bundle label>" listing) is delegated faithfully to the base fake
    case "$out" in *range*metadata.name*metadata.uid*)
      names=$("$BASE_K" get secrets -n "$ns" -l "$sel" -o name) || exit 1
      for l in $names; do b=${l#secret/}; [ -e "$S/secuid.$b" ] || cat /proc/sys/kernel/random/uuid > "$S/secuid.$b"; echo "$b $(cat "$S/secuid.$b")"; done
      exit 0;; esac;;
  "get secret")
    parse "${@:3}"
    case "$out" in json)
      [ -e "$S/fail_get_deliver" ] && exit 1
      [ -e "$S/secrets/$ns/$name" ] || { echo NotFound >&2; exit 1; }
      lab=$(cat "$S/labels.$name" 2>/dev/null); u=${name#hjb-cred-}
      [ -e "$S/deliver_no_label" ] && lab="/"
      tk=$(base64 -w0 "$S/credtoken.$u" 2>/dev/null); ca=$(base64 -w0 "$S/credca.$u" 2>/dev/null)
      [ -e "$S/deliver_bad_ca" ] && ca=$(printf 'OTHER' | base64 -w0)
      [ -e "$S/deliver_no_token" ] && tk=
      jq -n --arg l "${lab%%/*}" --arg o "${lab#*/}" --arg t "$tk" --arg c "$ca" \
        '{kind:"Secret",metadata:{labels:{"hoss.dev/ledger":$l,"hoss.dev/op":$o}},data:({"ca.crt":$c} + (if $t == "" then {} else {token:$t} end))}'; exit 0;; esac
    case "$out" in *metadata.uid*)
      [ -e "$S/fail_get_secret" ] && exit 1
      [ -e "$S/secrets/$ns/$name" ] || exit 0
      [ -e "$S/secuid.$name" ] || cat /proc/sys/kernel/random/uuid > "$S/secuid.$name"; cat "$S/secuid.$name"; exit 0;; esac;;
  "delete --raw")
    # API-enforced UID precondition: kubectl delete --raw URI -f DeleteOptions.json ; 409 Conflict on a UID mismatch, 404 when absent
    uri=$3; [ "$4" = -f ] || exit 1; want=$(jq -r '.preconditions.uid // empty' "$5") || exit 1; [ -n "$want" ] || exit 1
    case "$uri" in /api/v1/namespaces/*/secrets/*)
      sns=${uri#/api/v1/namespaces/}; sns=${sns%%/*}; snm=${uri##*/}
      [ -e "$S/fail_delete_secret" ] && exit 1
      [ -e "$S/secrets/$sns/$snm" ] || { echo "NotFound" >&2; exit 1; }
      [ -e "$S/secuid.$snm" ] || cat /proc/sys/kernel/random/uuid > "$S/secuid.$snm"
      [ -e "$S/swap_before_delete" ] && echo "99999999-aaaa-bbbb-cccc-000000000002" > "$S/secuid.$snm"
      [ "$(cat "$S/secuid.$snm")" = "$want" ] || { echo "Conflict: Precondition failed: UID in precondition: $want" >&2; exit 1; }
      echo "$uri" >> "$S/raw_deletes"; rm -f "$S/secrets/$sns/$snm" "$S/labels.$snm" "$S/secuid.$snm"; exit 0;; esac
    case "$uri" in
      /api/v1/namespaces/*/serviceaccounts/*) base=$S/sa;;
      /apis/rbac.authorization.k8s.io/v1/clusterrolebindings/*) base=$S/crb;;
      *) exit 1;;
    esac
    [ -e "$S/fail_delete_${base##*/}" ] && exit 1
    d=$base/${uri##*/}; [ -d "$d" ] || { echo "NotFound" >&2; exit 1; }
    # replacement boundary: the object is swapped for a different one AFTER the caller's UID check and BEFORE the delete is processed
    [ -e "$S/swap_before_delete" ] && echo "99999999-aaaa-bbbb-cccc-000000000001" > "$d/uid"
    [ "$(cat "$d/uid")" = "$want" ] || { echo "Conflict: Precondition failed: UID in precondition: $want" >&2; exit 1; }
    echo "$uri" >> "$S/raw_deletes"; rm -rf "$d"; exit 0;;
  delete\ serviceaccount|delete\ clusterrolebinding)
    kind=$2; k=$(key "$kind"); base=$(dirof "$kind"); shift 2; parse "$@"
    [ -e "$S/fail_delete_$k" ] && exit 1
    if [ -n "$sel" ]; then for d in "$base"/*; do [ -d "$d" ] && match "$d" && rm -rf "$d"; done; exit 0; fi
    rm -rf "$base/$name"; exit 0;;
esac
exec "$BASE_K" "$@"
'''
PRE = r'''
# Test double for the A2 home step (privileged effects: loop mounts, /opt/bin script, chmod of a mount root). Never touches live state: it only
# records what was visible at the call (matching pending A0 record, advanced counter, no staging, no API writes) and obeys $FAKE/home_fail.
# The real helper is covered by the dedicated HomePrepare tests.
topo_home_prepare() {
  local f=$TOPO_STATE/pending/$1.add st w
  st=$(ls -A "$TOPO_STATE/ident" 2>/dev/null | grep -c '^\.new-' || true)
  w=$(grep -cE '(^| )(create|apply|delete) ' "$FAKE/calls" 2>/dev/null || true)
  echo "n=$1 uid=$2 op=$3 gen=$4 phase=$(pend_get "$f" phase) rop=$(pend_get "$f" op) rgen=$(pend_get "$f" gen) ruid=$(pend_get "$f" uid) rmode=$(pend_get "$f" mode) ctr=$(cat "$TOPO_STATE/next-uid" 2>/dev/null) staged=${st:-0} writes=${w:-0}" >> "$FAKE/home_calls"
  [ ! -e "$FAKE/home_fail" ] || return 1
}
topo_now() { echo $(( $(date +%s) + $(cat "$FAKE/clock_off" 2>/dev/null || echo 0) )); }
uc() { local tf tok f sa=""
  tf=$(awk '/tokenFile:/{print $2}' "$UKC"); tok=$(cat "$tf") || return 1; echo "uc $*" >> "$FAKE/uc_calls"
  for f in "$FAKE"/tokens/*; do [ -e "$f" ] && [ "$(cat "$f")" = "$tok" ] && sa=$(basename "$f"); done
  [ -n "$sa" ] || { echo Unauthorized >&2; return 1; }
  case "$1 $2" in
    "auth whoami") if [ -e "$FAKE/whoami_override" ]; then cat "$FAKE/whoami_override"; else echo "system:serviceaccount:hoss-backend:$sa"; fi;;
    "get nodes") [ -e "$FAKE/no_node_perm" ] && { echo Forbidden >&2; return 1; }
                 [ -d "$FAKE/crb/hoss-$sa" ] || { echo Forbidden >&2; return 1; }; echo "node1   Ready   control-plane   1d   v1";;
  esac; }
'''
TOKEN_MARK = "SECRETTOKENVALUE"


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen") and shutil.which("jq"), "bash, ssh-keygen and jq required")
class Producer(unittest.TestCase):
    """#83 slice 1B: production `add NAME AUTHORIZED_KEYS` (topo_add_prod) against the wrapper fake above. Component evidence only: not a real
    API server, not k3s, not installed. Crash points are real SIGKILLs of the controller shell at one boundary."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-prod-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fake, self.state = os.path.join(self.t, "fake"), os.path.join(self.t, "state")
        os.makedirs(self.fake)
        self.base = os.path.join(self.t, "kubectl.base")
        open(self.base, "w").write(FAKE)
        self.k = os.path.join(self.t, "kubectl")
        open(self.k, "w").write(PWRAP)
        for p in (self.base, self.k):
            os.chmod(p, 0o755)
        open(os.path.join(self.t, "ak"), "w").write(TT.AK)

    def run_topo(self, body, pre="", **env):
        # Ordinary invocations use a bounded 5 s validation budget: a margin for successful publication under runner load, without
        # paying 30 s on every intentional negative path (Producer and the Rotation suite that inherits this helper). DeliveredGate keeps
        # its own 30 s default. Any explicit HOSS_TOPO_VALIDATE_WAIT (short, invalid "0", deadline probes) overrides via e.update(env).
        e = dict(os.environ, FAKE=self.fake, BASE_K=self.base, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=HOST, HOSS_TOPO_SOURCE_ONLY="1",
                 HOSS_TOPO_WAIT="2", HOSS_TOPO_READY_WAIT="2", HOSS_TOPO_VALIDATE_WAIT="5", HOSS_TOPO_API_SERVER="https://example.invalid:6443")
        e.update(env)
        script = f'kc() {{ "{self.k}" "$@"; }}\nsource "{TOPO}"\n{PRE}{pre}{body}'
        return subprocess.run(["bash", "-c", script], env=e, capture_output=True, text=True, timeout=180)

    def add(self, n):
        return f'topo_add_prod {n} {self.t}/ak\n'

    def flag(self, name, content=""):
        open(os.path.join(self.fake, name), "w").write(content)

    def unflag(self, name):
        os.unlink(os.path.join(self.fake, name))

    def sp(self, *p):
        return os.path.join(self.state, *p)

    def rd(self, *p):
        return open(self.sp(*p)).read().strip()

    def ls(self, *p):
        d = os.path.join(*p)
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def objs(self):
        return self.ls(self.fake, "sa"), self.ls(self.fake, "crb")

    def cred(self):
        return self.ls(self.fake, "secrets", "hoss-backend")

    def routes(self):
        return self.ls(self.fake, "secrets", "hoss-front")

    def calls(self):
        p = os.path.join(self.fake, "calls")
        return open(p).read() if os.path.exists(p) else ""

    def assert_nothing_published(self):
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.cred(), [])
        self.assertEqual(self.objs(), ([], []))
        self.assertEqual([d for d in self.ls(self.state, "ident") if not d.startswith(".removed")], [])
        self.assertEqual(self.ls(self.state, "pending"), [])
        self.assertEqual([d for d in self.ls(self.state) if d.startswith(".tmp-")], [])

    # -- success ---------------------------------------------------------------------------------------------------------------------
    def test_successful_epoch1_identity(self):
        r = self.run_topo(self.add("alice"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rd("ident", "alice", "uid"), "20001")            # allocator-chosen, never caller-supplied
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "1")
        self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))
        for kind, nm, f in (("sa", "op-20001-e1", "sa.uid"), ("crb", "hoss-op-20001-e1", "crb.uid")):   # recorded server UIDs == live UIDs
            self.assertEqual(self.rd("ident", "alice", f), open(os.path.join(self.fake, kind, nm, "uid")).read().strip())
            labels = open(os.path.join(self.fake, kind, nm, "labels")).read()
            self.assertIn("ledger=" + self.rd("ledger.id"), labels)
            self.assertIn("op=" + self.rd("ident", "alice", "op"), labels)
            self.assertIn("epoch=1", labels)
        st = dict(l.split("=") for l in open(self.sp("ident", "alice", "cred.state")).read().split())
        granted = int(st["server_expiry_wall"]) - int(st["issued_wall"])
        self.assertEqual(granted, int(st["granted_seconds"]))
        self.assertTrue(1860 <= granted <= 3720, granted)
        self.assertEqual(self.cred(), ["hjb-cred-20001"])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(self.ls(self.state, "pending"), [])
        c = self.calls()
        # ordering: create SA/binding -> mint -> (own-identity gate via uc) -> Secret; the gate ran with the real delivered credential
        self.assertLess(c.index("create -f"), c.index("create token"))
        self.assertLess(c.index("create token"), c.index("create secret generic hjb-cred-20001"))
        uc = open(os.path.join(self.fake, "uc_calls")).read()
        self.assertIn("auth whoami", uc)
        self.assertIn("get nodes", uc)

    # -- A2 home preparation wiring (test double; the real helper has its own HomePrepare tests) -----------------------------------
    def home_calls(self):
        p = os.path.join(self.fake, "home_calls")
        return [dict(kv.split("=", 1) for kv in l.split()) for l in open(p).read().splitlines()] if os.path.exists(p) else []

    def test_home_prepare_has_one_strict_call_site_and_ordering(self):
        s = open(TOPO).read()
        self.assertEqual(s.count("topo_home_prepare"), 2)                       # the definition and exactly one call
        body = s[s.index("topo_add_prod_run() {"):s.index("topo_add() {   #")]
        self.assertEqual(body.count("topo_home_prepare "), 1)
        order = [body.index(x) for x in ('topo_counter_advance "$uid"', "topo_home_budget pre", 'topo_home_prepare "$n" "$uid" "$op" "$gen"',
                                         "topo_home_budget post", 'mktemp -d "$TOPO_STATE/ident/.new-', "ssh-keygen", 'kc create -f "$SCR/sa.yaml"',
                                         'pend_write "$n" "$led" "$op" "$uid" "$gen" "$ksha" A3')]
        self.assertEqual(order, sorted(order))
        self.assertIn("|| { tlog", body[body.index('topo_home_prepare "$n"'):body.index("topo_home_budget post")])   # failure returns, never continues
        self.assertNotIn("topo_home", s[s.index('case "${1:-}" in'):])             # no CLI path

    def test_producer_calls_home_once_with_matching_pending_and_advanced_counter(self):
        r = self.run_topo(self.add("alice"))
        self.assertEqual(r.returncode, 0, r.stderr)
        hc = self.home_calls()
        self.assertEqual(len(hc), 1, hc)
        h = hc[0]
        self.assertEqual((h["n"], h["uid"], h["phase"], h["rmode"], h["ruid"]), ("alice", "20001", "A0", "prod", "20001"))
        self.assertEqual((h["op"], h["gen"]), (h["rop"], h["rgen"]))             # exactly the pending operation's op/gen
        self.assertEqual(h["ctr"], "20002")                                       # the counter had advanced past the uid at A2
        self.assertEqual((h["staged"], h["writes"]), ("0", "0"))                  # no key staging, no API write before A2
        self.assertEqual(self.rd("ident", "alice", "op"), h["op"])
        self.assertEqual(self.rd("ident", "alice", "gen"), h["gen"])

    def test_failed_home_leaves_no_staging_or_api_writes_and_retains_intent(self):
        self.flag("home_fail")
        r = self.run_topo(self.add("alice"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len(self.home_calls()), 1)                               # no retry
        self.assertEqual(self.ls(self.state, "ident"), [])                         # no staging dir, no identity
        c = self.calls()
        for w in ("create -f", "create token", "create secret", "apply -f"):
            self.assertNotIn(w, c, w)
        self.assertEqual(self.objs(), ([], []))
        self.assertEqual(self.cred(), [])
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.ls(self.state, "pending"), ["alice.add"])           # intent retained for the existing recovery
        self.assertIn("phase=A0", open(self.sp("pending", "alice.add")).read())
        self.assertEqual(self.rd("next-uid"), "20002")

    def test_a0_or_a1_failure_never_reaches_home(self):
        r = self.run_topo(self.add("alice"), pre="pend_write() { return 1; }\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.home_calls(), [])
        r = self.run_topo(self.add("bob"), pre="topo_counter_advance() { return 1; }\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.home_calls(), [])

    def test_exhausted_budget_refuses_before_and_after_home(self):
        # governed (G_DIR set): usable window smaller than the home script's bound => refused BEFORE the home step is invoked
        pre = 'gdl_begin\nG_END=$(( $(vnow_ms) + 20000 ))\n'
        r = self.run_topo(self.add("alice"), pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.home_calls(), [])
        self.assertEqual(self.ls(self.state, "ident"), [])
        self.assertEqual(self.ls(self.state, "pending"), ["alice.add"])
        # budget consumed BY the home step => refused AFTER it, before any staging
        self.setUp()
        pre = ('gdl_begin\nG_END=$(( $(vnow_ms) + 400000 ))\n'
               'eval "orig_$(declare -f topo_home_prepare)"\ntopo_home_prepare() { orig_topo_home_prepare "$@"; G_END=$(( $(vnow_ms) + 1000 )); }\n')
        r = self.run_topo(self.add("alice"), pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len(self.home_calls()), 1)
        self.assertEqual(self.ls(self.state, "ident"), [])
        self.assertNotIn("create -f", self.calls())

    def test_no_caller_supplied_token_ca_or_uid_in_production_entry(self):
        s = open(TOPO).read()
        body = s[s.index("topo_add_prod_run() {"):s.index("topo_add() {   #")]
        self.assertNotIn("$tok", body)
        self.assertNotIn("--from-file=token=\"$tok\"", body)
        cli = s[s.index("\ncase \"${1:-}\" in"):]
        self.assertIn("HOSS_TOPO_FIXTURE_SEAM", cli)
        self.assertLess(cli.index("topo_add_prod"), cli.index("HOSS_TOPO_FIXTURE_SEAM"))

    def test_cli_refuses_seam_arguments_without_the_fixture_switch(self):
        env = dict(os.environ, HOSS_TOPO_STATE=self.state, HOSS_K3S=self.k, FAKE=self.fake, BASE_K=self.base)
        env.pop("HOSS_TOPO_FIXTURE_SEAM", None)
        r = subprocess.run(["bash", TOPO, "add", "alice", "20001", f"{self.t}/ak", f"{self.t}/ak", f"{self.t}/ak"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 64)
        self.assertIn("FIXTURE-ONLY", r.stderr)
        self.assertFalse(os.path.exists(self.state))
        for args in (["add"], ["add", "alice"] + ["x"] * 2, ["add", "a", "b", "c", "d", "e", "f"]):
            r = subprocess.run(["bash", TOPO, *args], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 64, args)

    def test_ttl_constants_are_derived_not_assumed(self):
        r = self.run_topo('echo "$TTL_REQUEST $TTL_MIN $SKEW"\n')
        self.assertEqual(r.stdout.split(), ["3600", "1860", "120"])

    # -- gate failures -----------------------------------------------------------------------------------------------------------------
    def test_wrong_own_service_account_blocks_publication(self):
        self.flag("whoami_override", "system:serviceaccount:hoss-backend:op-99999-e1\n")
        r = self.run_topo(self.add("alice"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("wrong identity", r.stderr)
        self.assert_nothing_published()
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))            # uid stays reserved

    def test_missing_node_permission_blocks_publication(self):
        self.flag("no_node_perm")
        r = self.run_topo(self.add("alice"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("validation failed", r.stderr)
        self.assert_nothing_published()

    def test_missing_binding_blocks_publication(self):
        # a valid-looking token whose binding vanished: the node read is Forbidden
        r = self.run_topo(self.add("alice"), pre='eval "orig_$(declare -f topo_mint)"\ntopo_mint() { orig_topo_mint "$@" && rm -rf "$FAKE/crb"; }\n')
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_published()

    def test_api_not_ready_or_no_ready_node_blocks_publication(self):
        for flag in ("fail_ready", "no_node"):
            with self.subTest(flag):
                self.flag(flag)
                self.assertNotEqual(self.run_topo(self.add("alice")).returncode, 0)
                self.assert_nothing_published()
                self.unflag(flag)
                shutil.rmtree(self.state)

    def test_malformed_token_responses_are_refused(self):
        for mode in ("notjson", "notoken", "badexp", "shorttoken"):
            with self.subTest(mode):
                self.flag("resp_mode", mode)
                r = self.run_topo(self.add("alice"))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("malformed", r.stderr)
                self.assert_nothing_published()
                shutil.rmtree(self.state)
                shutil.rmtree(os.path.join(self.fake, "sa"), True)
                shutil.rmtree(os.path.join(self.fake, "crb"), True)

    def test_overlong_short_and_expired_grants_are_rejected_and_revoked(self):
        for grant in ("3800", "900", "-60"):
            with self.subTest(grant):
                self.flag("grant", grant)
                r = self.run_topo(self.add("alice"))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("rejected", r.stderr)
                self.assert_nothing_published()
                shutil.rmtree(self.state)
        self.unflag("grant")
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)

    def test_expiry_recheck_immediately_before_admission(self):
        # the gate passes, then the clock moves so the remaining validity falls below the minimum: nothing may be admitted/published
        pre = 'eval "orig_$(declare -f topo_secret_provenance)"\n' \
              'eval "orig_$(declare -f secret_apply)"\nsecret_apply() { orig_secret_apply "$@" && echo 3300 > "$FAKE/clock_off"; }\n'
        r = self.run_topo(self.add("alice"), pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("insufficient", r.stderr)
        self.assert_nothing_published()
        self.assertFalse(os.path.exists(self.sp("ident", "alice")))

    def test_expired_credential_blocks_later_publication_fail_safe(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        self.flag("clock_off", "4000")
        r = self.run_topo("topo_apply_all\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("expired", r.stderr)
        self.assertIn("rotate alice", r.stderr)                                      # the operator is pointed at the explicit rotation command

    # -- secrecy -----------------------------------------------------------------------------------------------------------------------
    def test_token_never_in_argv_env_logs_or_state(self):
        r = self.run_topo(self.add("alice"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(TOKEN_MARK, r.stdout + r.stderr)
        self.assertNotIn(TOKEN_MARK, self.calls())                                               # recorded argv of every kubectl call
        self.assertNotIn(TOKEN_MARK, open(os.path.join(self.fake, "env.log")).read())              # recorded environment of every kubectl call
        self.assertNotIn(TOKEN_MARK, open(os.path.join(self.fake, "uc_calls")).read())
        for root, _, files in os.walk(self.state):
            for f in files:
                self.assertNotIn(TOKEN_MARK.encode(), open(os.path.join(root, f), "rb").read(), os.path.join(root, f))
        self.assertEqual([d for d in self.ls(self.state) if d.startswith(".tmp-")], [])        # root-private scratch is gone

    def test_scratch_credential_files_are_private(self):
        pre = 'eval "orig_$(declare -f topo_gate)"\ntopo_gate() { stat -c %a "$SCR/token" "$SCR/user.kubeconfig" "$SCR" > "$FAKE/modes"; orig_topo_gate "$@"; }\n' \
              'eval "orig_$(declare -f topo_mint)"\ntopo_mint() { orig_topo_mint "$@"; }\n'
        self.assertEqual(self.run_topo(self.add("alice"), pre=pre).returncode, 0)
        # the kubeconfig is written inside gate; the token before it. Files 0600, scratch dir 0700.
        modes = open(os.path.join(self.fake, "modes")).read().split()
        self.assertEqual(modes[0], "600")
        self.assertEqual(modes[-1], "700")

    # -- foreign objects ---------------------------------------------------------------------------------------------------------------
    def foreign(self, kind, name, labels="ledger=\nop=\nuid=\nepoch=\n"):
        d = os.path.join(self.fake, kind, name)
        os.makedirs(d)
        open(os.path.join(d, "uid"), "w").write("11111111-2222-3333-4444-555555555555\n")
        open(os.path.join(d, "labels"), "w").write(labels)
        return d

    def test_foreign_serviceaccount_or_binding_is_refused_and_untouched(self):
        for kind, nm in (("sa", "op-20001-e1"), ("crb", "hoss-op-20001-e1")):
            for labels in ("ledger=\nop=\nuid=\nepoch=\n", "ledger=" + "a" * 32 + "\nop=" + "b" * 24 + "\nuid=20001\nepoch=1\n"):
                with self.subTest(kind=kind, labels=labels[:12]):
                    shutil.rmtree(self.fake, True); os.makedirs(self.fake)
                    shutil.rmtree(self.state, True)
                    d = self.foreign(kind, nm, labels)
                    r = self.run_topo(self.add("alice"))
                    self.assertNotEqual(r.returncode, 0)
                    self.assertTrue(os.path.isdir(d))                                              # not deleted, not adopted
                    self.assertEqual(open(os.path.join(d, "labels")).read(), labels)
                    self.assertNotIn("create token", self.calls())
                    self.assertEqual(self.cred(), [])
                    self.assertEqual(self.ls(self.state, "pending"), [])

    def test_foreign_secret_is_refused(self):
        os.makedirs(os.path.join(self.fake, "secrets", "hoss-backend"))
        open(os.path.join(self.fake, "secrets", "hoss-backend", "hjb-cred-20001"), "w").write("x")
        r = self.run_topo(self.add("alice"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.objs(), ([], []))
        self.assertNotIn("create token", self.calls())

    # -- crash boundaries ------------------------------------------------------------------------------------------------------------
    def crash_then_reconcile(self, pre, expect_forward=False):
        r = self.run_topo(self.add("alice"), pre=pre)
        self.assertEqual(r.returncode, -9, r.stderr)                                              # a real SIGKILL at that boundary
        r2 = self.run_topo("topo_apply_all\n")
        return r2

    def kill_before_phase(self, phase):
        return f'eval "orig_$(declare -f pend_write)"\npend_write() {{ [ "$7" = {phase} ] && kill -KILL $$; orig_pend_write "$@"; }}\n'

    def test_crash_before_each_precommit_phase_rolls_back_verified(self):
        for phase in ("A3", "A4", "A5"):
            with self.subTest(phase):
                shutil.rmtree(self.fake, True); os.makedirs(self.fake)
                shutil.rmtree(self.state, True)
                r2 = self.crash_then_reconcile(self.kill_before_phase(phase))
                self.assertEqual(r2.returncode, 0, r2.stderr)
                self.assert_nothing_published()
                self.assertTrue(os.path.exists(self.sp("aborted", "20001")))

    def test_crash_after_mint_before_gate_leaves_only_scratch_which_recovery_removes(self):
        pre = 'eval "orig_$(declare -f topo_mint)"\ntopo_mint() { orig_topo_mint "$@"; kill -KILL $$; }\n'
        r = self.run_topo(self.add("alice"), pre=pre)
        self.assertEqual(r.returncode, -9)
        self.assertTrue([d for d in self.ls(self.state) if d.startswith(".tmp-")])               # token only in root-private scratch
        r2 = self.run_topo("topo_apply_all\n")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assert_nothing_published()

    def test_crash_after_api_create_before_uid_receipt_recovers_by_ownership(self):
        for flag, label in (("crash_create_sa", "unknown create outcome"), ("fail_uid_receipt_sa", "uid receipt failed")):
            with self.subTest(label):
                shutil.rmtree(self.fake, True); os.makedirs(self.fake)
                shutil.rmtree(self.state, True)
                self.flag(flag)
                r = self.run_topo(self.add("alice"))
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.objs()[0], ["op-20001-e1"])                                   # server object exists, UID never recorded
                self.assertEqual(len(self.ls(self.state, "pending")), 1)
                self.assertNotIn("sa_uid", open(self.sp("pending", "alice.add")).read())
                self.unflag(flag)
                r2 = self.run_topo("topo_apply_all\n")
                self.assertEqual(r2.returncode, 0, r2.stderr)
                self.assert_nothing_published()

    def test_crash_before_binding_uid_receipt_recovers_both_objects(self):
        self.flag("fail_uid_receipt_crb")
        self.assertNotEqual(self.run_topo(self.add("alice")).returncode, 0)
        self.unflag("fail_uid_receipt_crb")
        self.assertEqual(self.run_topo("topo_apply_all\n").returncode, 0)
        self.assert_nothing_published()

    def test_recorded_uid_mismatch_refuses_rollback_deletion(self):
        # intent retained after a failed rollback (delete fails), then the SA is replaced by a different object: it is never deleted
        self.flag("crash_create_crb")
        self.assertNotEqual(self.run_topo(self.add("alice")).returncode, 0)
        open(os.path.join(self.fake, "sa", "op-20001-e1", "uid"), "w").write("99999999-2222-3333-4444-555555555555\n")
        self.unflag("crash_create_crb")
        r = self.run_topo("topo_apply_all\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("different UID", r.stderr)
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "sa", "op-20001-e1")))
        self.assertEqual(self.routes(), [])

    def test_replacement_between_uid_check_and_delete_is_not_deleted(self):
        # the server-enforced UID precondition (not the earlier get/compare) protects an object swapped in at the delete boundary
        self.flag("crash_create_crb")
        self.assertNotEqual(self.run_topo(self.add("alice")).returncode, 0)
        self.unflag("crash_create_crb")
        self.flag("swap_before_delete")
        r = self.run_topo("topo_apply_all\n")
        self.assertNotEqual(r.returncode, 0)
        sa = os.path.join(self.fake, "sa", "op-20001-e1")
        self.assertTrue(os.path.isdir(sa))
        self.assertEqual(open(os.path.join(sa, "uid")).read().strip(), "99999999-aaaa-bbbb-cccc-000000000001")
        self.assertEqual(self.routes(), [])
        self.assertFalse(os.path.exists(os.path.join(self.fake, "raw_deletes")) and "serviceaccounts" in open(os.path.join(self.fake, "raw_deletes")).read())
        self.assertEqual(len(self.ls(self.state, "pending")), 1)             # intent retained, nothing abandoned

    def test_credential_secret_rollback_uses_uid_precondition(self):
        self.flag("ack_fail_cred")                                            # server created the Secret, the client saw a failure
        self.assertNotEqual(self.run_topo(self.add("alice")).returncode, 0)
        raw = open(os.path.join(self.fake, "raw_deletes")).read()
        self.assertIn("/api/v1/namespaces/hoss-backend/secrets/hjb-cred-20001", raw)
        self.assertEqual(self.cred(), [])
        self.assertNotIn("delete secret -n hoss-backend -l", self.calls())    # no unconditional selector delete of credential Secrets

    def test_replaced_credential_secret_is_not_deleted_and_intent_is_retained(self):
        self.flag("ack_fail_cred")
        self.flag("swap_before_delete")                                       # a different object appears at the delete boundary
        r = self.run_topo(self.add("alice"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.cred(), ["hjb-cred-20001"])                     # replacement untouched
        rd = os.path.join(self.fake, "raw_deletes")
        self.assertFalse(os.path.exists(rd) and "/secrets/" in open(rd).read())
        self.assertEqual(self.routes(), [])
        self.assertGreaterEqual(len(self.ls(self.state, "pending")), 1)      # intent retained, nothing abandoned

    def test_credential_valid_token_control_publishes(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_clock_advance_during_readiness_blocks_publication_then_recovers(self):
        pre = 'eval "orig_$(declare -f backend_ready)"\nbackend_ready() { orig_backend_ready "$@" && echo 3300 > "$FAKE/clock_off"; }\n'
        r = self.run_topo(self.add("alice"), pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("insufficient", r.stderr)
        self.assertEqual(self.routes(), [])                                   # nothing published, no stale Ready
        self.flag("clock_off", "0")
        r2 = self.run_topo("topo_apply_all\n")                                # committed-add recovery with sufficient validity
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])

    # Committed-add RECOVERY (topo_apply_all after a crash past the commit point): the clock moves DURING backend_ready, i.e. after the
    # initial validity check and before the first bundle publication. Publication and front restoration are observed by recording hooks.
    HOOKS = ('eval "orig_$(declare -f topo_publish_bundle)"\n'
             'topo_publish_bundle() { echo publish >> "$FAKE/hook_log"; orig_topo_publish_bundle "$@"; }\n'
             'eval "orig_$(declare -f topo_front_restore)"\n'
             'topo_front_restore() { echo restore >> "$FAKE/hook_log"; orig_topo_front_restore "$@"; }\n')

    def hook_log(self):
        p = os.path.join(self.fake, "hook_log")
        return open(p).read().split() if os.path.exists(p) else []

    def committed_add_pending(self):
        r = self.run_topo(self.add("alice"), pre=self.kill_before_phase("A6"))
        self.assertEqual(r.returncode, -9, r.stderr)                          # real SIGKILL after commit, before publication
        self.assertTrue(os.path.isdir(self.sp("ident", "alice")))
        self.assertEqual(self.routes(), [])

    def test_recovery_clock_advance_during_readiness_blocks_first_publication(self):
        self.committed_add_pending()
        advance = 'eval "orig_$(declare -f backend_ready)"\nbackend_ready() { orig_backend_ready "$@" && echo 3300 > "$FAKE/clock_off"; }\n'
        r = self.run_topo("topo_apply_all\n", pre=self.HOOKS + advance)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("validity insufficient after readiness", r.stderr)
        self.assertEqual(self.hook_log(), [])                                 # neither bundle publication nor front restoration attempted
        self.assertEqual(self.routes(), [])
        self.assertEqual(len(self.ls(self.state, "pending")), 1)              # committed-add retry intent retained
        self.assertTrue(os.path.isdir(self.sp("ident", "alice")))

    def test_recovery_sufficient_lifetime_control_publishes_and_restores(self):
        self.committed_add_pending()
        r = self.run_topo("topo_apply_all\n", pre=self.HOOKS)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.hook_log(), ["publish", "restore"])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(self.ls(self.state, "pending"), [])

    def test_clock_regression_during_readiness_blocks_publication(self):
        pre = 'eval "orig_$(declare -f backend_ready)"\nbackend_ready() { orig_backend_ready "$@" && echo -500 > "$FAKE/clock_off"; }\n'
        r = self.run_topo(self.add("alice"), pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("clock regressed", r.stderr)
        self.assertEqual(self.routes(), [])

    def test_owned_deletes_use_uid_preconditions(self):
        self.flag("crash_create_sa")
        self.assertNotEqual(self.run_topo(self.add("alice")).returncode, 0)
        self.unflag("crash_create_sa")
        self.assertEqual(self.run_topo("topo_apply_all\n").returncode, 0)    # unknown-create ownership recovery by labels, still UID-guarded
        raw = open(os.path.join(self.fake, "raw_deletes")).read()
        self.assertIn("/api/v1/namespaces/hoss-backend/serviceaccounts/op-20001-e1", raw)
        self.assertEqual(self.objs(), ([], []))

    def test_commit_crash_before_ack_completes_forward(self):
        r2 = self.crash_then_reconcile(self.kill_before_phase("A6"))
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertTrue(os.path.isdir(self.sp("ident", "alice")))
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(self.ls(self.state, "pending"), [])
        self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))

    def test_failed_rollback_delete_keeps_intent_and_publishes_nothing(self):
        self.flag("wrong_dummy") if False else None
        self.flag("whoami_override", "system:serviceaccount:hoss-backend:op-1-e1\n")
        self.flag("fail_delete_sa")
        r = self.run_topo(self.add("alice"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len(self.ls(self.state, "pending")), 1)                                   # intent retained: rollback unverified
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.cred(), [])
        self.unflag("fail_delete_sa")
        self.assertEqual(self.run_topo("topo_apply_all\n").returncode, 0)
        self.assert_nothing_published()

    # -- removal -----------------------------------------------------------------------------------------------------------------------
    # Plain removal tests live in class Rotation below ("Plain removal"): removal of a production identity requires the old-credential
    # proof, which this fixture (no delivered-credential Secret readback, no own-identity rejection model) deliberately cannot provide.

    # -- global guard across separate invocations ----------------------------------------------------------------------------------------
    def test_rotation_intent_blocks_a_later_separate_add_and_reconcile(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        open(self.sp("pending", "alice.rot"), "w").close()
        before = self.calls()
        r = self.run_topo(self.add("bob"))                                                         # separate invocation
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("rotation/revocation intent", r.stderr)
        self.assertEqual(self.calls(), before)                                                     # no mint, no object create, nothing published
        self.assertFalse(os.path.exists(self.sp("ident", "bob")))
        self.assertNotEqual(self.run_topo("topo_apply_all\n").returncode, 0)
        os.makedirs(self.sp("pending-private", "op1"))
        os.unlink(self.sp("pending", "alice.rot"))
        self.assertNotEqual(self.run_topo(self.add("bob")).returncode, 0)

    def test_removal_still_withdraws_with_rotation_intent_and_keeps_objects_pending(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        open(self.sp("pending", "alice.rot"), "w").close()
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))                     # no revocation claimed or attempted
        self.assertTrue(os.path.exists(self.sp("pending", "alice.rot")))


# ---------------------------------------------------------------------------------------------------------------------------------------
# #83 slice 1C: credential-epoch rotation (`rotate NAME`) and its durable recovery, against the PWRAP fake plus ROTWRAP (stores/returns the
# delivered credential Secret token, models TokenReview) and ROT_PRE (an own-identity `uc` whose old token turns 401/403/timeout/accepted
# once its ServiceAccount is gone). Component evidence only: not a real API server, not k3s, not installed. Benign own-identity fixtures.
ROTWRAP = r'''#!/bin/bash
[ "$1" = kubectl ] && shift
S=$FAKE
case "$1 $2 $3" in
  "create secret generic")
    case "$4" in hjb-cred-*) for a in "$@"; do case "$a" in --from-file=token=*) cp "${a#--from-file=token=}" "$S/credtoken.${4#hjb-cred-}";; esac; done;; esac;;
  "get secret hjb-cred-"*)
    case "$*" in *data.token*)
      [ -e "$S/fail_get_credtoken" ] && exit 1
      [ -e "$S/secrets/hoss-backend/$3" ] || { echo NotFound >&2; exit 1; }
      base64 -w0 "$S/credtoken.${3#hjb-cred-}"; exit 0;; esac;;
esac
case "$1 $2" in
  "create -f")
    if grep -q TokenReview "$3" 2>/dev/null; then
      echo tr >> "$S/tr_calls"
      case "$(cat "$S/tr_mode" 2>/dev/null)" in
        rejected) echo '{"kind":"TokenReview","status":{}}';;
        error) echo '{"kind":"TokenReview","status":{"error":"boom"}}';;
        accepted) echo '{"kind":"TokenReview","status":{"authenticated":true}}';;
        *) exit 1;;
      esac; exit 0
    fi;;
esac
exec "$PW_K" "$@"
'''
ROT_PRE = PRE + r'''
uc() { local tf tok f sa="" mode
  tf=$(awk '/tokenFile:/{print $2}' "$UKC"); tok=$(cat "$tf") || return 1; echo "uc $*" >> "$FAKE/uc_calls"
  for f in "$FAKE"/tokens/*; do [ -e "$f" ] && [ "$(cat "$f")" = "$tok" ] && sa=$(basename "$f"); done
  [ -n "$sa" ] || { echo "error: You must be logged in to the server (Unauthorized)" >&2; return 1; }
  if [ ! -d "$FAKE/sa/$sa" ]; then      # the token's ServiceAccount is gone: what the API answers is a test knob
    mode=$(cat "$FAKE/old_mode" 2>/dev/null || true)
    case "$mode" in
      forbidden) echo 'Error from server (Forbidden): nodes is forbidden: User cannot list resource' >&2; return 1;;
      timeout) echo 'Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)' >&2; return 124;;
      accept) echo "node1   Ready   control-plane   1d   v1"; return 0;;
      *) echo "error: You must be logged in to the server (Unauthorized)" >&2; return 1;;
    esac
  fi
  case "$1 $2" in
    "auth whoami") if [ -e "$FAKE/whoami_override" ]; then cat "$FAKE/whoami_override"; else echo "system:serviceaccount:hoss-backend:$sa"; fi;;
    "get nodes") [ -e "$FAKE/no_node_perm" ] && { echo Forbidden >&2; return 1; }
                 [ -d "$FAKE/crb/hoss-$sa" ] || { echo Forbidden >&2; return 1; }; echo "node1   Ready   control-plane   1d   v1";;
  esac; }
'''


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen") and shutil.which("jq") and shutil.which("base64"), "bash, ssh-keygen, jq and base64 required")
class Rotation(unittest.TestCase):
    """#83 slice 1C: `rotate NAME` + the resumable durable epoch transaction (host/hoss-topology). Crash points are real SIGKILLs of the
    controller shell immediately before a given durable record write. The old-token rejection answers (401/403/timeout/still-accepted,
    TokenReview) are fixture knobs: they exercise the controller's decision logic, they do NOT prove real API revocation."""

    OLD = "eyJhbGciOiJSUzI1NiJ9.SECRETTOKENVALUE0123456789.op-20001-e1"

    def setUp(self):
        Producer.setUp(self)
        self.pw = self.k
        self.k = os.path.join(self.t, "kubectl.rot")
        open(self.k, "w").write(ROTWRAP)
        os.chmod(self.k, 0o755)

    def run_topo(self, body, pre="", **env):
        env.setdefault("PW_K", self.pw)
        return Producer.run_topo(self, body, pre=ROT_PRE + pre, **env)

    add = Producer.add
    flag = Producer.flag
    unflag = Producer.unflag
    sp = Producer.sp
    rd = Producer.rd
    ls = Producer.ls
    objs = Producer.objs
    cred = Producer.cred
    routes = Producer.routes
    calls = Producer.calls

    def pods(self):
        return TT.Lifecycle.pods(self)   # shared reader (see Ledger.pods)

    def kill_at(self, phase):
        return f'eval "orig_$(declare -f rot_put)"\nrot_put() {{ [ "$R_phase" = {phase} ] && kill -KILL $$; orig_rot_put "$@"; }}\n'

    def start(self, *names):
        r = self.run_topo("".join(self.add(n) for n in (names or ("alice",))))
        self.assertEqual(r.returncode, 0, r.stderr)

    def crash(self, phase, name="alice"):
        r = self.run_topo(f"topo_rotate {name}\n", pre=self.kill_at(phase))
        self.assertEqual(r.returncode, -9, r.stderr)

    def reconcile(self, **kw):
        return self.run_topo("topo_apply_all\n", **kw)

    def rot(self, name="alice"):
        return self.sp("pending", name + ".rot")

    def privdirs(self):
        return self.ls(self.state, "pending-private")

    def phase(self, name="alice"):
        return dict(l.strip().split("=", 1) for l in open(self.rot(name))).get("phase")

    def live_uid(self, kind, nm):
        return open(os.path.join(self.fake, kind, nm, "uid")).read().strip()

    def assert_rotated(self, epoch, others=()):
        n = f"op-20001-e{epoch}"
        self.assertEqual(self.objs(), ([n] + [f"op-{u}-e1" for u in others], [f"hoss-{n}"] + [f"hoss-op-{u}-e1" for u in others]))
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), str(epoch))
        self.assertEqual(self.rd("ident", "alice", "sa.uid"), self.live_uid("sa", n))
        self.assertEqual(self.rd("ident", "alice", "crb.uid"), self.live_uid("crb", f"hoss-{n}"))
        st = dict(l.split("=") for l in open(self.sp("ident", "alice", "cred.state")).read().split())
        self.assertEqual(st["epoch"], str(epoch))
        self.assertTrue(1860 <= int(st["granted_seconds"]) <= 3720)
        self.assertFalse(os.path.exists(self.rot()))
        self.assertEqual(self.privdirs(), [])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertIn("hjb-alice-20001", self.pods())

    # -- success -----------------------------------------------------------------------------------------------------------------------
    def test_successful_rotation_keeps_the_logical_identity_and_never_reuses_an_epoch(self):
        self.start("alice", "bob")
        keep = {f: open(self.sp("ident", "alice", f), "rb").read() for f in ("uid", "gen", "op", "ledger", "authorized_keys", "relay", "relay.pub", "hostkey", "hostkey.pub")}
        bob = open(self.sp("ident", "bob", "cred.state")).read()
        old = open(os.path.join(self.fake, "tokens", "op-20001-e1")).read().strip()
        self.assertEqual(old, self.OLD)
        pre = 'eval "orig_$(declare -f topo_mint)"\n' \
              'topo_mint() { cp "$TOPO_STATE"/pending-private/*/revoked.ckpt "$FAKE/ckpt.seen" && [ ! -e "$TOPO_STATE"/pending-private/*/old-epoch.token ] && orig_topo_mint "$@"; }\n'
        r = self.run_topo("topo_rotate alice\n", pre=pre)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(2, others=("20002",))
        for f, v in keep.items():
            self.assertEqual(open(self.sp("ident", "alice", f), "rb").read(), v, f)                 # uid/home/gen/SSH keys never change
        self.assertEqual(open(self.sp("ident", "bob", "cred.state")).read(), bob)
        lab = open(os.path.join(self.fake, "sa", "op-20001-e2", "labels")).read()
        self.assertIn("op=" + self.rd("ident", "alice", "op"), lab)
        self.assertIn("epoch=2", lab)
        ck = dict(l.strip().split("=", 1) for l in open(os.path.join(self.fake, "ckpt.seen")))       # checkpoint existed BEFORE the mint
        self.assertEqual((ck["name"], ck["uid"], ck["from_epoch"], ck["ledger"]), ("alice", "20001", "1", self.rd("ledger.id")))
        self.assertRegex(ck["operation"], r"^[0-9a-f]{24}$")
        self.assertNotIn(TOKEN_MARK, " ".join(ck.values()))
        c = self.calls()                                                                              # order: withdraw -> delete old -> mint new
        self.assertLess(c.rindex("delete pod -n hoss-backend"), c.index("delete --raw /apis/rbac.authorization.k8s.io/v1/clusterrolebindings/hoss-op-20001-e1"))
        self.assertLess(c.index("clusterrolebindings/hoss-op-20001-e1"), c.index("serviceaccounts/op-20001-e1"))
        self.assertLess(c.index("serviceaccounts/op-20001-e1"), c.index("create token op-20001-e2"))
        self.assertLess(c.index("create token op-20001-e2"), c.rindex("create secret generic hjb-cred-20001"))
        new = open(os.path.join(self.fake, "tokens", "op-20001-e2")).read().strip()
        self.assertNotEqual(new, old)
        self.assertEqual(open(os.path.join(self.fake, "credtoken.20001")).read().strip(), new)         # the delivered credential is the NEW one
        r = self.run_topo("topo_rotate alice\n")                                                       # a second rotation is e3: e2 is never reused
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(3, others=("20002",))

    def test_no_token_in_argv_env_logs_or_state_after_rotation(self):
        self.start()
        r = self.run_topo("topo_rotate alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(TOKEN_MARK, r.stdout + r.stderr + self.calls() + open(os.path.join(self.fake, "env.log")).read())
        self.assertNotIn(TOKEN_MARK, open(os.path.join(self.fake, "uc_calls")).read())
        for root, _, files in os.walk(self.state):
            for f in files:
                self.assertNotIn(TOKEN_MARK.encode(), open(os.path.join(root, f), "rb").read(), os.path.join(root, f))
        self.assertEqual([d for d in self.ls(self.state) if d.startswith(".tmp-")], [])

    def test_proof_is_root_private_and_captured_before_any_mutation(self):
        self.start()
        self.crash("R2")                                                                               # killed after capture + withdrawal, before R2 is recorded
        self.assertEqual(self.phase(), "R1")
        pd = self.sp("pending-private", self.privdirs()[0])
        self.assertEqual(oct(os.stat(pd).st_mode & 0o777), "0o700")
        self.assertEqual(oct(os.stat(os.path.join(pd, "old-epoch.token")).st_mode & 0o777), "0o600")
        self.assertEqual(open(os.path.join(pd, "old-epoch.token")).read().strip(), self.OLD)
        self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))                         # nothing revoked yet
        # a capture failure refuses before ANY mutation: no withdrawal, no deletes
        shutil.rmtree(self.fake, True); os.makedirs(self.fake); shutil.rmtree(self.state, True)
        self.start()
        self.flag("fail_get_credtoken")
        before = self.calls()
        r = self.run_topo("topo_rotate alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.phase(), "R0")
        added = self.calls()[len(before):]
        self.assertNotIn("delete", added)
        self.assertNotIn("create token", added)
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))

    # -- every durable phase: crash then reconcile ----------------------------------------------------------------------------------
    def test_crash_before_each_durable_phase_record_then_reconcile_completes(self):
        for phase in ("R1", "R2", "R3", "R4", "R6"):
            with self.subTest(phase):
                shutil.rmtree(self.fake, True); os.makedirs(self.fake); shutil.rmtree(self.state, True)
                self.start()
                self.crash(phase)
                self.assertTrue(os.path.exists(self.rot()))                                            # intent retained across the crash
                r = self.reconcile()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assert_rotated(2)
                self.assertEqual(self.reconcile().returncode, 0)                                       # idempotent afterwards

    def test_crash_before_the_intent_record_changes_nothing(self):
        self.start()
        r = self.run_topo("topo_rotate alice\n", pre='eval "orig_$(declare -f rot_put)"\nrot_put() { kill -KILL $$; }\n')
        self.assertEqual(r.returncode, -9)
        self.assertFalse(os.path.exists(self.rot()))
        self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "1")

    def test_crash_after_commit_before_publication_recovers_without_reminting(self):
        self.start()
        pre = 'eval "orig_$(declare -f topo_publish_bundle)"\ntopo_publish_bundle() { kill -KILL $$; }\n'
        r = self.run_topo("topo_rotate alice\n", pre=pre)
        self.assertEqual(r.returncode, -9, r.stderr)
        self.assertEqual(self.phase(), "R6")
        self.assertEqual(self.routes(), [])                                                            # whole bundle published LAST: not yet
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "2")
        n_tokens = self.calls().count("create token")
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls().count("create token"), n_tokens)                                 # no second mint
        self.assert_rotated(2)

    def test_crash_after_mint_before_commit_deletes_leftovers_by_uid_and_bumps_the_epoch(self):
        self.start()
        pre = 'eval "orig_$(declare -f topo_mint)"\ntopo_mint() { orig_topo_mint "$@"; kill -KILL $$; }\n'
        r = self.run_topo("topo_rotate alice\n", pre=pre)
        self.assertEqual(r.returncode, -9, r.stderr)
        self.assertEqual(self.objs(), (["op-20001-e2"], ["hoss-op-20001-e2"]))
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "1")                                 # uncommitted
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(3)                                                                         # e2 swept by UID, never reused
        self.assertEqual(self.reconcile().returncode, 0)

    # -- missing proof / checkpoint mismatch -------------------------------------------------------------------------------------------
    def test_old_proof_missing_without_a_matching_checkpoint_blocks_before_any_revocation(self):
        self.start()
        self.crash("R2")
        os.unlink(self.sp("pending-private", self.privdirs()[0], "old-epoch.token"))
        before = self.calls()
        r = self.reconcile()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BLOCKED", r.stderr)
        self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))                         # never revoked, never claimed
        self.assertNotIn("delete --raw", self.calls()[len(before):])
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.phase(), "R1")

    def test_checkpoint_mismatch_or_absence_blocks_minting(self):
        for mode in ("uid", "operation", "from_epoch", "ledger", "gone"):
            with self.subTest(mode):
                shutil.rmtree(self.fake, True); os.makedirs(self.fake); shutil.rmtree(self.state, True)
                self.start()
                self.crash("R4")                                                                       # rejection verified + checkpoint durable + proof unlinked
                ck = self.sp("pending-private", self.privdirs()[0], "revoked.ckpt")
                self.assertTrue(os.path.exists(ck))
                self.assertFalse(os.path.exists(os.path.join(os.path.dirname(ck), "old-epoch.token")))
                if mode == "gone":
                    os.unlink(ck)
                else:
                    txt = open(ck).read().replace(mode + "=", mode + "=0", 1)
                    open(ck, "w").write(txt)
                r = self.reconcile()
                self.assertNotEqual(r.returncode, 0)
                self.assertRegex(r.stderr, "BLOCKED")
                self.assertNotIn("create token op-20001-e2", self.calls())                             # mint forbidden
                self.assertEqual(self.routes(), [])
                self.assertTrue(os.path.exists(self.rot()))

    def test_mint_is_forbidden_before_the_rejection_checkpoint_even_if_called_directly(self):
        self.start()
        self.crash("R2")
        r = self.run_topo('topo_rot_load alice && SCR=$(mktemp -d "$TOPO_STATE/.tmp-XXXXXX") && topo_rot_issue\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("mint forbidden", r.stderr)
        self.assertNotIn("create token op-20001-e2", self.calls())
        self.assertNotIn("create -f", self.calls().split("delete pod")[-1])

    # -- explicit rejection only: 403 / timeout / still-accepted never count -----------------------------------------------------------------
    def test_forbidden_timeout_or_accepted_old_token_never_claims_revocation(self):
        for mode in ("forbidden", "timeout", "accept"):
            with self.subTest(mode):
                shutil.rmtree(self.fake, True); os.makedirs(self.fake); shutil.rmtree(self.state, True)
                self.start()
                self.flag("old_mode", mode)
                r = self.run_topo("topo_rotate alice\n")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("NOT confirmed", r.stderr)
                self.assertEqual(self.objs(), ([], []))                                                # old identity objects deleted; nothing minted
                self.assertNotIn("create token op-20001-e2", self.calls())
                self.assertEqual(self.routes(), [])
                self.assertEqual(self.phase(), "R3")
                pd = self.sp("pending-private", self.privdirs()[0])
                self.assertTrue(os.path.exists(os.path.join(pd, "old-epoch.token")))                   # proof kept: nothing was proven
                self.assertFalse(os.path.exists(os.path.join(pd, "revoked.ckpt")))
                self.assertNotEqual(self.reconcile().returncode, 0)                                    # retry while still unproven: still refused
                self.assertNotIn("create token op-20001-e2", self.calls())
                self.unflag("old_mode")                                                                # the API now answers 401
                r = self.reconcile()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assert_rotated(2)

    def test_tokenreview_not_authenticated_is_an_independent_rejection_signal_but_errors_are_not(self):
        self.start()
        self.flag("old_mode", "forbidden")
        self.flag("tr_mode", "error")                                                                  # review answered with an error: inconclusive
        self.assertNotEqual(self.run_topo("topo_rotate alice\n").returncode, 0)
        self.assertNotIn("create token op-20001-e2", self.calls())
        self.flag("tr_mode", "accepted")                                                               # review says authenticated: still valid
        self.assertNotEqual(self.reconcile().returncode, 0)
        self.assertNotIn("create token op-20001-e2", self.calls())
        self.flag("tr_mode", "rejected")                                                               # successful review, not authenticated, no error
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(2)

    # -- ownership / UID precondition, ambiguous API outcomes ------------------------------------------------------------------------------
    def test_wrong_uid_old_objects_are_refused_and_nothing_is_minted(self):
        self.start()
        open(os.path.join(self.fake, "sa", "op-20001-e1", "uid"), "w").write("99999999-2222-3333-4444-555555555555\n")
        r = self.run_topo("topo_rotate alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "sa", "op-20001-e1")))                   # not ours any more: untouched
        self.assertNotIn("create token op-20001-e2", self.calls())
        self.assertEqual(self.routes(), [])
        self.assertFalse(os.path.exists(os.path.join(self.sp("pending-private", self.privdirs()[0]), "revoked.ckpt")))
        self.assertTrue(os.path.exists(self.rot()))

    def test_ambiguous_delete_keeps_the_intent_then_retry_completes(self):
        self.start()
        self.flag("fail_delete_sa")
        r = self.run_topo("topo_rotate alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.phase(), "R2")
        self.assertNotIn("create token op-20001-e2", self.calls())
        self.assertEqual(self.routes(), [])
        self.unflag("fail_delete_sa")
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(2)

    def test_ambiguous_create_leaves_a_uid_swept_leftover_and_the_retry_uses_a_new_epoch(self):
        self.start()
        self.flag("crash_create_sa")                                                                   # the object exists server-side, the caller never learns
        r = self.run_topo("topo_rotate alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.phase(), "R4")
        self.assertEqual(self.objs()[0], ["op-20001-e2"])
        self.unflag("crash_create_sa")
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(3)

    def test_foreign_object_at_the_next_epoch_name_is_refused_and_untouched(self):
        self.start()
        d = os.path.join(self.fake, "sa", "op-20001-e2")
        os.makedirs(d)
        open(os.path.join(d, "uid"), "w").write("11111111-2222-3333-4444-555555555555\n")
        open(os.path.join(d, "labels"), "w").write("ledger=\nop=\nuid=\nepoch=\n")
        r = self.run_topo("topo_rotate alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(d))
        self.assertNotIn("create token op-20001-e2", self.calls())

    # -- lifetime / readiness -------------------------------------------------------------------------------------------------------------
    def test_post_readiness_expiry_blocks_publication_and_a_second_rotate_repairs_it(self):
        self.start()
        adv = 'eval "orig_$(declare -f backend_ready)"\nbackend_ready() { orig_backend_ready "$@" && echo 3300 > "$FAKE/clock_off"; }\n'
        r = self.run_topo("topo_rotate alice\n", pre=adv)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("validity insufficient after readiness", r.stderr)
        self.assertEqual(self.routes(), [])                                                            # nothing published
        self.assertEqual(self.phase(), "R6")                                                           # committed, publication pending: intent retained
        self.flag("clock_off", "0")
        r = self.run_topo(self.add("bob"))                                                             # barrier: committed-but-unpublished blocks an unrelated add
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("rotation/revocation intent", r.stderr)
        self.assertFalse(os.path.exists(self.sp("ident", "bob")))
        self.flag("clock_off", "3300")
        self.assertNotEqual(self.reconcile().returncode, 0)                                            # still insufficient: still not published
        self.assertEqual(self.routes(), [])
        self.flag("clock_off", "0")
        r = self.run_topo("topo_rotate alice\n")                                                       # a committed rotation is superseded by a fresh epoch
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(3)

    def test_grant_outside_bounds_for_the_new_epoch_is_refused_and_intent_retained(self):
        self.start()
        self.flag("grant", "600")
        r = self.run_topo("topo_rotate alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.phase(), "R4")
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "1")
        self.unflag("grant")
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assert_rotated(3)

    def test_wrong_identity_or_no_node_read_on_the_new_epoch_blocks_publication(self):
        for knob, cmd in (("whoami_override", 'echo system:serviceaccount:hoss-backend:op-99999-e1 > "$FAKE/whoami_override"'),
                          ("no_node_perm", ': > "$FAKE/no_node_perm"')):
            with self.subTest(knob):
                shutil.rmtree(self.fake, True); os.makedirs(self.fake); shutil.rmtree(self.state, True)
                self.start()
                # the knob is switched on only when the NEW credential is gated (the old proof's own sanity check must still pass)
                pre = f'eval "orig_$(declare -f topo_gate)"\ntopo_gate() {{ {cmd}; orig_topo_gate "$@"; }}\n'
                r = self.run_topo("topo_rotate alice\n", pre=pre)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.routes(), [])
                self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "1")                         # never committed
                self.assertTrue(os.path.exists(self.rot()))

    # -- the global barrier ---------------------------------------------------------------------------------------------------------------
    def test_unrelated_add_and_reconcile_are_blocked_while_a_rotation_is_pending(self):
        self.start("alice")
        self.flag("old_mode", "forbidden")
        self.assertNotEqual(self.run_topo("topo_rotate alice\n").returncode, 0)
        before = self.calls()
        r = self.run_topo(self.add("bob"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("rotation/revocation intent", r.stderr)
        self.assertFalse(os.path.exists(self.sp("ident", "bob")))
        self.assertNotIn("create token op-20002", self.calls()[len(before):])
        self.assertNotEqual(self.reconcile().returncode, 0)
        self.assertEqual(self.routes(), [])
        r = self.run_topo("topo_rotate alice\n")                                                       # a second rotate does not start a second transaction
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.ls(self.state, "pending"), ["alice.rot"])                                # still exactly one transaction
        self.assertEqual(len(self.privdirs()), 1)
        self.unflag("old_mode")
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertEqual(self.run_topo(self.add("bob")).returncode, 0)                                 # barrier lifted after the verified publication

    def test_one_rotation_at_a_time(self):
        self.start("alice", "bob")
        self.flag("old_mode", "forbidden")
        self.assertNotEqual(self.run_topo("topo_rotate alice\n").returncode, 0)
        r = self.run_topo("topo_rotate bob\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.sp("pending", "bob.rot")))

    def test_corrupt_or_foreign_rotation_state_still_fails_closed_untouched(self):
        self.start()
        self.crash("R2")
        good = open(self.rot()).read()
        for bad in (good.replace("ledger=", "ledger=0", 1), good.replace("phase=R1", "phase=R9"), good + "phase=R1\n", "x\n", good.replace("name=alice", "name=bob")):
            with self.subTest(bad[:30]):
                open(self.rot(), "w").write(bad)
                r = self.reconcile()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("rotation", r.stderr)
                self.assertEqual(open(self.rot()).read(), bad)                                         # never interpreted or rewritten
                self.assertEqual(self.objs(), (["op-20001-e1"], ["hoss-op-20001-e1"]))
        open(self.rot(), "w").write(good)
        os.makedirs(self.sp("pending-private", "0" * 24))
        self.assertNotEqual(self.reconcile().returncode, 0)                                            # orphan private dir
        shutil.rmtree(self.sp("pending-private", "0" * 24))
        self.assertEqual(self.reconcile().returncode, 0)

    def test_rotate_refuses_unknown_identity_and_bad_usage(self):
        self.start()
        r = self.run_topo("topo_rotate nobody\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no such identity", r.stderr)
        env = dict(os.environ, HOSS_TOPO_STATE=self.state, HOSS_K3S=self.k, FAKE=self.fake, BASE_K=self.base, PW_K=self.pw)
        for args in (["rotate"], ["rotate", "a", "b"]):
            r = subprocess.run(["bash", TOPO, *args], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 64, args)

    # -- removal supersedes rotation ------------------------------------------------------------------------------------------------------
    def tombs(self):
        return [d for d in os.listdir(self.sp("ident")) if d.startswith(".removed-alice.")]

    def test_removal_first_completes_revocation_for_a_pending_rotation(self):
        self.start("alice", "bob")
        self.flag("old_mode", "forbidden")
        self.assertNotEqual(self.run_topo("topo_rotate alice\n").returncode, 0)                        # old objects gone, rejection unproven
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)                                                           # withdrawal done, revocation NOT claimed
        t = self.tombs()
        self.assertEqual(len(t), 1)
        self.assertFalse(os.path.exists(self.sp("ident", t[0], "cleaned")))
        self.assertTrue(os.path.exists(self.rot()))
        self.assertEqual(self.privdirs() != [], True)                                                  # proof retained for completion
        self.assertEqual(self.routes(), [])
        self.unflag("old_mode")
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.sp("ident", t[0], "cleaned")))
        self.assertFalse(os.path.exists(self.rot()))
        self.assertEqual(self.privdirs(), [])
        self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))
        self.assertEqual(self.cred(), ["hjb-cred-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertNotIn("create token op-20001-e2", self.calls())                                     # removal never mints

    def test_removal_with_a_committed_but_unpublished_rotation_deletes_every_epoch(self):
        self.start("alice", "bob")
        pre = 'eval "orig_$(declare -f topo_publish_bundle)"\ntopo_publish_bundle() { kill -KILL $$; }\n'
        self.assertEqual(self.run_topo("topo_rotate alice\n", pre=pre).returncode, -9)
        self.assertEqual(self.phase(), "R6")
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))
        self.assertFalse(os.path.exists(self.rot()))
        self.assertEqual(self.privdirs(), [])
        self.assertTrue(os.path.exists(self.sp("ident", self.tombs()[0], "cleaned")))

    def test_removal_after_capture_before_the_phase_record_still_proves_rejection(self):
        self.start("alice", "bob")
        self.crash("R1")                                                                               # record still R0, proof already captured
        self.assertEqual(self.phase(), "R0")
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.rot()))
        self.assertEqual(self.privdirs(), [])
        self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))
        self.assertIn("get nodes", open(os.path.join(self.fake, "uc_calls")).read())

    def test_removal_blocks_when_the_proof_is_missing_without_a_checkpoint(self):
        self.start("alice", "bob")
        self.crash("R2")
        os.unlink(self.sp("pending-private", self.privdirs()[0], "old-epoch.token"))
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BLOCKED", r.stderr)
        self.assertFalse(os.path.exists(self.sp("ident", self.tombs()[0], "cleaned")))
        self.assertTrue(os.path.exists(self.rot()))
        self.assertEqual(self.routes(), [])

    # -- CODE 5034427853 / 5034427862 / 5034427874 (written unrun by the agent; fixture-level, not real-API evidence) ---------------------------
    def test_two_expired_identities_are_repaired_sequentially_despite_a_committed_unpublished_rotation(self):
        self.start("alice", "bob")
        adv = 'eval "orig_$(declare -f backend_ready)"\nbackend_ready() { orig_backend_ready "$@" && echo 3300 > "$FAKE/clock_off"; }\n'
        r = self.run_topo("topo_rotate alice\n", pre=adv)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.phase(), "R6")                                                            # alice committed, publication blocked
        self.flag("clock_off", "0")
        cs = self.sp("ident", "bob", "cred.state")                                                      # bob's delivered credential is expired too
        with open(cs) as fh:                                                                            # read BEFORE truncating
            orig = fh.read()
        mod = re.sub(r"server_expiry_wall=\d+", "server_expiry_wall=1", orig)
        self.assertNotEqual(mod, orig)
        self.assertEqual(re.sub(r"server_expiry_wall=\d+", "", mod), re.sub(r"server_expiry_wall=\d+", "", orig))   # only expiry changed
        with open(cs + ".tmp", "w") as fh:
            fh.write(mod)
        os.replace(cs + ".tmp", cs)
        self.assertNotEqual(self.reconcile().returncode, 0)                                             # bob blocks the whole bundle
        self.assertEqual(self.routes(), [])
        r = self.run_topo(self.add("carol"))                                                            # admission stays fail-closed
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.sp("ident", "carol")))
        r = self.run_topo("topo_rotate bob\n")                                                          # explicit repair is not deadlocked by alice's R6
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "2")
        self.assertEqual(self.rd("ident", "bob", "cred.epoch"), "2")
        self.assertFalse(os.path.exists(self.rot("alice")) or os.path.exists(self.rot("bob")))
        self.assertEqual(self.privdirs(), [])
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_a_non_committed_rotation_of_another_identity_still_blocks_a_new_rotation(self):
        self.start("alice", "bob")
        self.flag("old_mode", "forbidden")
        self.assertNotEqual(self.run_topo("topo_rotate alice\n").returncode, 0)
        r = self.run_topo("topo_rotate bob\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.ls(self.state, "pending"), ["alice.rot"])

    def test_removal_terminal_state_is_durable_before_evidence_disposal(self):
        self.start("alice", "bob")
        self.crash("R2")
        pre = ('eval "orig_$(declare -f rot_put)"\n'
               'rot_put() { orig_rot_put "$@" || return $?; if [ "$R_phase" = R7 ]; then kill -KILL $$; fi; return 0; }\n')
        r = self.run_topo("topo_remove alice\n", pre=pre)                                               # killed right after R7 is durable
        self.assertEqual(r.returncode, -9, r.stderr)
        self.assertEqual(self.phase(), "R7")
        self.assertTrue(self.privdirs() != [])                                                          # evidence not yet disposed
        # the exact boundary: evidence directory gone, record still present
        shutil.rmtree(self.sp("pending-private", self.privdirs()[0]))
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("BLOCKED", r.stderr)
        self.assertTrue(os.path.exists(self.sp("ident", self.tombs()[0], "cleaned")))
        self.assertFalse(os.path.exists(self.rot()))
        self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))

    def test_removal_without_terminal_state_and_without_evidence_still_blocks(self):
        self.start("alice", "bob")
        self.crash("R2")
        shutil.rmtree(self.sp("pending-private", self.privdirs()[0]))                                   # evidence lost, no R7 recorded
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BLOCKED", r.stderr)
        self.assertFalse(os.path.exists(self.sp("ident", self.tombs()[0], "cleaned")))

    # explicit status handling: a failed write is propagated, a successful one returns 0 unless we are at the intended kill point
    KILL_AFTER_TCRB = ('eval "orig_$(declare -f rot_put)"\n'
                       'rot_put() { orig_rot_put "$@" || return $?; if [ "$R_phase" = R4 ] && [ "$R_tcrb" != - ]; then kill -KILL $$; fi; return 0; }\n')

    def interrupted_r4(self):
        self.start("alice", "bob")
        r = self.run_topo("topo_rotate alice\n", pre=self.KILL_AFTER_TCRB)
        self.assertEqual(r.returncode, -9, r.stderr)
        self.assertEqual(self.phase(), "R4")
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "sa", "op-20001-e2")))
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "crb", "hoss-op-20001-e2")))

    def test_interrupted_r4_cleanup_honors_receipts_then_completes(self):
        self.interrupted_r4()
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        raw = open(os.path.join(self.fake, "raw_deletes")).read()
        self.assertIn("serviceaccounts/op-20001-e2", raw)
        self.assertIn("clusterrolebindings/hoss-op-20001-e2", raw)
        self.assert_rotated(3, others=("20002",))                                                       # epoch 2 is never reused; Bob retained

    def test_interrupted_r4_cleanup_refuses_a_replaced_receipted_serviceaccount(self):
        self.interrupted_r4()
        open(os.path.join(self.fake, "sa", "op-20001-e2", "uid"), "w").write("99999999-2222-3333-4444-555555555555\n")
        r = self.reconcile()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("different UID", r.stderr)
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "sa", "op-20001-e2")))                   # replacement preserved
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.phase(), "R4")

    def test_interrupted_r4_cleanup_refuses_a_replaced_receipted_binding(self):
        self.interrupted_r4()
        open(os.path.join(self.fake, "crb", "hoss-op-20001-e2", "uid"), "w").write("99999999-2222-3333-4444-555555555555\n")
        r = self.reconcile()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("different UID", r.stderr)
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "crb", "hoss-op-20001-e2")))
        self.assertEqual(self.routes(), [])

    def test_removal_with_interrupted_r4_refuses_a_replaced_receipted_object(self):
        self.interrupted_r4()
        open(os.path.join(self.fake, "sa", "op-20001-e2", "uid"), "w").write("99999999-2222-3333-4444-555555555555\n")
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "sa", "op-20001-e2")))
        self.assertFalse(os.path.exists(self.sp("ident", self.tombs()[0], "cleaned")))

    # -- Plain removal (no rotation pending): old-credential proof, durable terminal receipt, interruption recovery. Synthetic own-identity
    #    fixtures only (the fake delivered-credential Secret and the fake API's 401/403/timeout/accept knobs); not a real API server. ----
    kill_before_phase = Producer.kill_before_phase
    crash_then_reconcile = Producer.crash_then_reconcile

    def tomb(self):
        t = self.tombs()
        self.assertEqual(len(t), 1, t)
        return self.sp("ident", t[0])

    def mints(self):
        return self.calls().count("create token")

    def test_plain_removal_succeeds_with_proof_and_leaves_other_identity_untouched(self):
        self.start("alice", "bob")
        self.assertEqual(self.objs(), (["op-20001-e1", "op-20002-e1"], ["hoss-op-20001-e1", "hoss-op-20002-e1"]))
        mints = self.mints()
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))                     # only alice's objects, bob untouched
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(self.ls(self.state, "pending"), [])
        self.assertEqual(self.privdirs(), [])                                                       # private proof disposed
        t = self.tomb()
        for f in ("rm.receipt", "revoked", "cleaned"):
            self.assertTrue(os.path.exists(os.path.join(t, f)), f)
        self.assertEqual(self.mints(), mints)                                                       # removal never mints/recreates
        self.assertTrue(os.path.isfile(self.sp("ident", self.tombs()[0], "uid")))                   # uid reservation retained

    def test_removal_supersedes_committed_pending_add_and_deletes_epoch_objects_by_uid(self):
        self.assertNotEqual(self.crash_then_reconcile(self.kill_before_phase("A6")).returncode, 99)
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ls(self.state, "pending"), [])
        self.assertEqual(self.privdirs(), [])
        self.assertEqual(self.objs(), ([], []))
        self.assertEqual(self.cred(), [])
        self.assertEqual(self.routes(), [])
        self.assertTrue(os.path.exists(os.path.join(self.tomb(), "cleaned")))

    def test_removal_refuses_to_delete_an_object_with_another_uid(self):
        self.start("alice")
        open(os.path.join(self.fake, "crb", "hoss-op-20001-e1", "uid"), "w").write("99999999-2222-3333-4444-555555555555\n")
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(os.path.join(self.fake, "crb", "hoss-op-20001-e1")))        # not ours any more: retained
        self.assertEqual(self.routes(), [])                                                       # SSH withdrawal still done first
        t = self.tomb()
        self.assertFalse(os.path.exists(os.path.join(t, "cleaned")))
        self.assertFalse(os.path.exists(os.path.join(t, "rm.receipt")))                           # no terminal claim without deletion+rejection

    def test_unavailable_old_credential_proof_keeps_withdrawn_and_pending_without_minting(self):
        self.start("alice", "bob")
        self.flag("fail_get_credtoken")
        mints = self.mints()
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.routes(), [])                                                         # SSH withdrawn first, stays withdrawn
        self.assertEqual(self.objs(), (["op-20001-e1", "op-20002-e1"], ["hoss-op-20001-e1", "hoss-op-20002-e1"]))   # nothing deleted
        t = self.tomb()
        for f in ("cleaned", "revoked", "rm.receipt"):
            self.assertFalse(os.path.exists(os.path.join(t, f)), f)
        self.assertEqual(self.mints(), mints)
        self.unflag("fail_get_credtoken")                                                           # proof available again: recovery completes
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))
        self.assertTrue(os.path.exists(os.path.join(self.tomb(), "cleaned")))
        self.assertEqual(self.mints(), mints)

    def test_failed_api_verification_keeps_record_and_proof_until_rejection_is_confirmed(self):
        self.start("alice")
        for mode in ("forbidden", "timeout", "accept"):
            with self.subTest(mode):
                self.flag("old_mode", mode)
                r = self.reconcile() if self.tombs() else self.run_topo("topo_remove alice\n")
                self.assertNotEqual(r.returncode, 0, r.stderr)
                t = self.tomb()
                for f in ("cleaned", "revoked", "rm.receipt"):
                    self.assertFalse(os.path.exists(os.path.join(t, f)), f)
                self.assertTrue(os.path.exists(self.rot()))                                         # resumable record retained
                self.assertEqual(len(self.privdirs()), 1)                                           # proof retained
                self.assertEqual(self.routes(), [])
        self.unflag("old_mode")                                                                     # explicit 401 again
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.rot()))
        self.assertEqual(self.privdirs(), [])
        for f in ("rm.receipt", "revoked", "cleaned"):
            self.assertTrue(os.path.exists(os.path.join(self.tomb(), f)), f)

    def test_interruption_after_record_disposal_before_revoked_recovers_from_receipt(self):
        self.start("alice", "bob")
        pre = 'eval "orig_$(declare -f topo_rot_finish_removed)"\ntopo_rot_finish_removed() { orig_topo_rot_finish_removed "$@" && kill -KILL $$; }\n'
        r = self.run_topo("topo_remove alice\n", pre=pre)
        self.assertEqual(r.returncode, -9, r.stderr)                                                # real SIGKILL at exactly this boundary
        t = self.tomb()
        self.assertTrue(os.path.exists(os.path.join(t, "rm.receipt")))                              # durable terminal receipt survived
        self.assertFalse(os.path.exists(os.path.join(t, "revoked")))
        self.assertFalse(os.path.exists(os.path.join(t, "cleaned")))
        self.assertFalse(os.path.exists(self.rot()))                                                # no record,
        self.assertEqual(self.privdirs(), [])                                                       # no proof,
        self.assertEqual(self.cred(), ["hjb-cred-20002"])                                           # and alice's Secret is gone
        mints = self.mints()
        self.flag("fail_get_credtoken")                                                             # a fresh capture could never succeed now
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        for f in ("rm.receipt", "revoked", "cleaned"):
            self.assertTrue(os.path.exists(os.path.join(self.tomb(), f)), f)
        self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))
        self.assertEqual(self.mints(), mints)
        self.assertEqual(self.privdirs(), [])

    def test_interruption_after_revoked_before_cleaned_recovers(self):
        self.start("alice")
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        t = self.tomb()
        os.unlink(os.path.join(t, "cleaned"))                                                       # state of an interruption between the two writes
        self.flag("fail_get_credtoken")
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(os.path.join(t, "cleaned")))

    def test_receipt_bound_to_another_operation_is_not_honored(self):
        self.start("alice")
        self.flag("fail_get_credtoken")
        self.assertNotEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        t = self.tomb()
        open(os.path.join(t, "rm.receipt"), "w").write(
            f"ledger={self.rd('ledger.id')}\nop={'0' * 24}\nname=alice\nuid=20001\nrop={'1' * 24}\nfrom_epoch=1\n")
        self.assertNotEqual(self.reconcile().returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(t, "cleaned")))
        os.unlink(os.path.join(t, "rm.receipt"))
        open(os.path.join(t, "rm.receipt"), "w").write("garbage\n")
        self.assertNotEqual(self.reconcile().returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(t, "cleaned")))

    # -- CODE 5037965047 / 5037965055: removal proves the CURRENT committed credential; disposal persists dir removal before the record
    #    (written unrun by the agent; synthetic own-identity fixtures, not a real API server) -----------------------------------------------
    PUBLISH_KILL = 'eval "orig_$(declare -f topo_publish_bundle)"\ntopo_publish_bundle() { kill -KILL $$; }\n'
    LOST_ACK = ('eval "orig_$(declare -f rot_put)"\n'
                'rot_put() { if [ "$R_phase" = R6 ]; then kill -KILL $$; fi; orig_rot_put "$@"; }\n')   # killed after the commit, before the R6 ack

    def receipt(self, t):
        return dict(l.split("=", 1) for l in open(os.path.join(t, "rm.receipt")).read().split())

    def committed_epoch2(self, lost_ack=False):
        self.start("alice", "bob")
        r = self.run_topo("topo_rotate alice\n", pre=self.LOST_ACK if lost_ack else self.PUBLISH_KILL)
        self.assertEqual(r.returncode, -9, r.stderr)
        self.assertEqual(self.phase(), "R4" if lost_ack else "R6")
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "2")

    def test_removal_proves_the_committed_epoch2_credential_not_the_epoch1_checkpoint(self):
        for lost_ack in (False, True):
            with self.subTest(lost_ack=lost_ack):
                self.setUp()
                self.committed_epoch2(lost_ack)
                self.flag("old_mode", "forbidden")                                                      # epoch-2 rejection NOT proven
                mints = self.mints()
                r = self.run_topo("topo_remove alice\n")
                self.assertNotEqual(r.returncode, 0)
                t = self.tomb()
                for f in ("cleaned", "revoked", "rm.receipt"):
                    self.assertFalse(os.path.exists(os.path.join(t, f)), f)                              # epoch-1 ckpt is no proof for epoch 2
                self.assertTrue(os.path.exists(self.rot()))
                self.assertEqual(self.routes(), [])                                                      # SSH withdrawal still done first
                self.unflag("old_mode")                                                                  # recovered: explicit 401 for the epoch-2 token
                r = self.reconcile()
                self.assertEqual(r.returncode, 0, r.stderr)
                t = self.tomb()
                self.assertEqual(self.receipt(t)["verified_epoch"], "2")
                self.assertEqual(self.receipt(t)["from_epoch"], "1")
                self.assertTrue(os.path.exists(os.path.join(t, "cleaned")))
                self.assertEqual(self.privdirs(), [])
                self.assertEqual(self.objs(), (["op-20002-e1"], ["hoss-op-20002-e1"]))
                self.assertEqual(self.mints(), mints)

    def test_current_credential_unavailable_keeps_removal_pending_with_all_objects(self):
        self.committed_epoch2()
        self.flag("fail_get_credtoken")
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        t = self.tomb()
        for f in ("cleaned", "revoked", "rm.receipt"):
            self.assertFalse(os.path.exists(os.path.join(t, f)), f)
        self.assertEqual(self.cred(), ["hjb-cred-20001", "hjb-cred-20002"])                             # Secret retained: nothing deleted
        self.assertEqual(self.routes(), [])
        self.unflag("fail_get_credtoken")
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertEqual(self.receipt(self.tomb())["verified_epoch"], "2")

    def test_receipt_for_a_stale_epoch_is_not_honored(self):
        self.committed_epoch2()
        self.flag("old_mode", "forbidden")
        self.assertNotEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        t = self.tomb()
        rop = os.path.basename(self.privdirs()[0])
        for ve in ("1", "9", ""):
            with self.subTest(verified_epoch=ve):
                lines = (f"ledger={self.rd('ledger.id')}\nop={open(os.path.join(t, 'op')).read().strip()}\nname=alice\nuid=20001\nrop={rop}\n"
                         f"from_epoch=1\n" + (f"verified_epoch={ve}\n" if ve else ""))
                open(os.path.join(t, "rm.receipt"), "w").write(lines)
                self.assertNotEqual(self.reconcile().returncode, 0)
                self.assertFalse(os.path.exists(os.path.join(t, "cleaned")))
                self.assertFalse(os.path.exists(os.path.join(t, "revoked")))

    def test_private_dir_removal_is_persisted_before_the_record_is_unlinked(self):
        self.start("alice", "bob")
        open(os.path.join(self.fake, "syncfail_dir"), "w").close()
        # Fault ONLY the sync that follows the private-directory removal: the matching terminal R7 record and a tombstone receipt exist, the
        # private directory was observed present at an earlier sync (marker `seen`) and is now gone. The boundary is recorded in `fired`.
        pre = ('sync() {\n'
               '  if [ -e "$FAKE/syncfail_dir" ] && grep -qx "phase=R7" "$TOPO_STATE/pending/alice.rot" 2>/dev/null \\\n'
               '     && ls "$TOPO_STATE"/ident/.removed-*/rm.receipt >/dev/null 2>&1; then\n'
               '    if [ -n "$(ls -A "$TOPO_STATE/pending-private" 2>/dev/null)" ]; then : > "$FAKE/dir_seen"\n'
               '    elif [ -e "$FAKE/dir_seen" ]; then : > "$FAKE/dir_fired"; return 1; fi\n'
               '  fi\n'
               '  command sync; }\n')
        r = self.run_topo("topo_remove alice\n", pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(os.path.join(self.fake, "dir_seen")), "private directory never observed before disposal")
        self.assertTrue(os.path.exists(os.path.join(self.fake, "dir_fired")), "fault did not fire at the post-directory-removal sync")
        t = self.tomb()
        self.assertTrue(os.path.exists(self.rot()))                                                      # last resumable record retained
        self.assertTrue(os.path.exists(os.path.join(t, "rm.receipt")))                                   # receipt durable before the record is lost
        self.assertEqual(self.privdirs(), [])
        for f in ("revoked", "cleaned"):
            self.assertFalse(os.path.exists(os.path.join(t, f)), f)
        mints = self.mints()
        self.flag("fail_get_credtoken")                                                                  # recovery needs no fresh capture
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.rot()))
        for f in ("rm.receipt", "revoked", "cleaned"):
            self.assertTrue(os.path.exists(os.path.join(self.tomb(), f)), f)
        self.assertEqual(self.mints(), mints)


AK2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIotherotherotherother bob@x\n"
AK3 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIthirdthirdthirdthird carol@x\n"
SEED_KILL_CONSUME = 'topo_seed_consume() { kill -KILL $$; }\n'
SEED_KILL_RETIRE = 'eval "orig_$(declare -f topo_seed_retire)"\ntopo_seed_retire() { kill -KILL $$; }\n'
# Counts ACTUAL front withdrawals (topo_teardown_all) and ACTUAL bundle publications (topo_publish_bundle) separately; "seedpass" logs the
# number of cleaned tombstones at the moment the seed pass starts.
SEED_EV = ('eval "orig_$(declare -f topo_teardown_all)"\ntopo_teardown_all() { echo wd >> "$FAKE/ev"; orig_topo_teardown_all "$@"; }\n'
           'eval "orig_$(declare -f topo_publish_bundle)"\ntopo_publish_bundle() { echo pub >> "$FAKE/ev"; orig_topo_publish_bundle "$@"; }\n'
           'eval "orig_$(declare -f topo_seed_pass)"\n'
           'topo_seed_pass() { echo "seedpass cleaned=$(ls "$TOPO_STATE"/ident/.removed-*/cleaned 2>/dev/null | wc -l)" >> "$FAKE/ev"; orig_topo_seed_pass; }\n')


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen") and shutil.which("jq"), "bash, ssh-keygen and jq required")
class SeedOnboarding(unittest.TestCase):
    """First-boot seed onboarding + durable consumption inside `reconcile` (topo_reconcile). Real helper against the wrapper fake of the
    Producer tests; crash points are real SIGKILLs. Synthetic own-identity fixtures only. Component evidence: not k3s, not installed, no
    installer staging or scheduling exists yet. Written unrun by the agent (no interpreter permission); Linux CI is authoritative."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-seed-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fake, self.state = os.path.join(self.t, "fake"), os.path.join(self.t, "state")
        os.makedirs(self.fake)
        self.base = os.path.join(self.t, "kubectl.base")
        open(self.base, "w").write(FAKE)
        # chain: ROTWRAP (returns the delivered credential for the removal proof) -> PWRAP (tagged log "calls.pw") -> BASE_K
        self.pw = os.path.join(self.t, "kubectl.pw")
        open(self.pw, "w").write(PWRAP.replace('echo "$*" >> "$S/calls";', 'echo "$*" >> "$S/calls.pw";', 1))
        self.k = os.path.join(self.t, "kubectl")
        open(self.k, "w").write(ROTWRAP)
        for p in (self.base, self.pw, self.k):
            os.chmod(p, 0o755)

    def run_topo(self, body, pre="", **env):
        e = dict(os.environ, FAKE=self.fake, BASE_K=self.base, PW_K=self.pw, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=HOST, HOSS_TOPO_SOURCE_ONLY="1",
                 HOSS_TOPO_WAIT="2", HOSS_TOPO_READY_WAIT="2", HOSS_TOPO_VALIDATE_WAIT="2", HOSS_TOPO_API_SERVER="https://example.invalid:6443")
        e.update(env)
        script = f'kc() {{ "{self.k}" "$@"; }}\nsource "{TOPO}"\n{ROT_PRE}{pre}{body}'
        return subprocess.run(["bash", "-c", script], env=e, capture_output=True, text=True, timeout=240)

    def sp(self, *p):
        return os.path.join(self.state, *p)

    def rd(self, *p):
        return open(self.sp(*p)).read().strip()

    def ls(self, *p):
        d = os.path.join(*p)
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def flag(self, name):
        open(os.path.join(self.fake, name), "w").close()

    def unflag(self, name):
        os.unlink(os.path.join(self.fake, name))

    def pw_calls(self):   # ONE layer (the PWRAP log): one line per real kubectl operation
        p = os.path.join(self.fake, "calls.pw")
        return open(p).read() if os.path.exists(p) else ""

    def seed(self, n, keys=TT.AK):
        os.makedirs(self.sp("seed", n), exist_ok=True)
        open(self.sp("seed", n, "authorized_keys"), "w").write(keys)

    def stage_valid_ak(self, keys=TT.AK):
        p = os.path.join(self.t, "ak")
        open(p, "w").write(keys)
        return p

    def rec(self):
        return self.run_topo("topo_reconcile\n")

    def marker(self, n):
        return dict(l.split("=", 1) for l in open(self.sp("seed.consumed", n)).read().split())

    def seeds(self):
        return self.ls(self.state, "seed")

    def idents(self):
        return [d for d in self.ls(self.state, "ident") if not d.startswith(".")]

    def calls(self):   # the PWRAP layer sees every command once (delegated ones are also logged by BASE_K, which is NOT read here)
        return self.pw_calls()

    def recycles(self):   # single layer: PWRAP delegates delete to BASE_K, which logs too; count only the PWRAP line per real operation
        return self.pw_calls().count("delete pod -n hoss-front -l app=hoss-front")

    def pend_files(self):
        return self.ls(self.state, "pending")

    def privdirs(self):
        return self.ls(self.state, "pending-private")

    def ev(self):
        p = os.path.join(self.fake, "ev")
        return open(p).read().split("\n") if os.path.exists(p) else []

    def ev_clear(self):
        p = os.path.join(self.fake, "ev")
        if os.path.exists(p):
            os.unlink(p)

    # -- success, journal, repeat ----------------------------------------------------------------------------------------------------
    def test_seed_onboards_consumes_and_repeat_is_a_noop(self):
        self.seed("alice")
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.rd("ident", "alice", "uid"), "20001")
        m = self.marker("alice")
        self.assertEqual((m["uid"], m["gen"], m["op"], m["source"]), ("20001", self.rd("ident", "alice", "gen"), self.rd("ident", "alice", "op"), "commit"))
        self.assertEqual(m["ledger"], self.rd("ledger.id"))
        self.assertEqual(m["key_sha256"], __import__("hashlib").sha256(TT.AK.encode()).hexdigest())
        self.assertEqual(self.seeds(), [])
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), ["front-bundle"])
        self.assertEqual(self.pend_files(), [])
        calls, rc = self.calls(), self.recycles()
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls().count("create token"), calls.count("create token"))    # no second mint
        self.assertEqual(self.recycles(), rc)                                                 # unchanged => no teardown

    def home_calls(self):
        p = os.path.join(self.fake, "home_calls")
        return [dict(kv.split("=", 1) for kv in l.split()) for l in open(p).read().splitlines()] if os.path.exists(p) else []

    def test_seed_pass_reaches_home_once_per_identity_with_matching_pending(self):
        self.seed("alice")
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        hc = self.home_calls()
        self.assertEqual(len(hc), 1, hc)
        h = hc[0]
        self.assertEqual((h["n"], h["uid"], h["phase"], h["rmode"]), ("alice", "20001", "A0", "prod"))
        self.assertEqual((h["op"], h["gen"]), (h["rop"], h["rgen"]))
        self.assertEqual((h["ctr"], h["staged"], h["writes"]), ("20002", "0", "0"))
        self.assertEqual(self.idents(), ["alice"])                                  # success reaches the existing next phase
        self.assertEqual(self.seeds(), [])

    def test_seed_home_refusal_keeps_seed_and_intent_and_publishes_nothing(self):
        self.seed("alice")
        self.flag("home_fail")
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len(self.home_calls()), 1)                                 # no retry within the pass
        self.assertEqual(self.seeds(), ["alice"])                                   # seed NOT consumed
        self.assertFalse(os.path.exists(self.sp("seed.consumed", "alice")))
        self.assertEqual(self.idents(), [])
        self.assertEqual([d for d in self.ls(self.state, "ident") if d.startswith(".new-")], [])   # no key staging
        self.assertIn("alice.add", self.pend_files())                               # intent retained for recovery
        c = self.calls()
        for w in ("create -f", "create token", "create secret", "apply -f"):
            self.assertNotIn(w, c, w)
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), [])

    def test_seed_provenance_is_in_the_a0_journal_and_survives_phase_rewrites(self):
        self.seed("alice")
        pre = ('eval "orig_$(declare -f pend_write)"\npend_write() { orig_pend_write "$@" || return $?; '
               'echo "$7 $(grep -c "^seed_src=alice$" "$TOPO_STATE/pending/$1.add")" >> "$FAKE/prov"; }\n')
        self.assertEqual(self.run_topo("topo_reconcile\n", pre=pre).returncode, 0)
        seen = dict(l.split() for l in open(os.path.join(self.fake, "prov")).read().splitlines())
        for ph in ("A0", "A3", "A4", "A5", "A6"):
            self.assertEqual(seen.get(ph), "1", (ph, seen))                                   # present from the first write, kept through every rewrite

    def test_ordinary_add_has_no_seed_provenance(self):
        r = self.run_topo(f'topo_add_prod alice {self.stage_valid_ak()}\n', pre='eval "orig_$(declare -f topo_retire_adds)"\ntopo_retire_adds() { cp "$TOPO_STATE"/pending/alice.add "$FAKE/p"; orig_topo_retire_adds; }\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("seed_src", open(os.path.join(self.fake, "p")).read())
        self.assertFalse(os.path.exists(self.sp("seed.consumed")))

    def test_two_seeds_one_coherent_publication(self):
        self.seed("alice"); self.seed("bob", AK2)
        r = self.run_topo("topo_reconcile\n", pre=SEED_EV)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.idents(), ["alice", "bob"])
        self.assertEqual({self.rd("ident", n, "uid") for n in ("alice", "bob")}, {"20001", "20002"})
        self.assertEqual(self.ls(self.state, "seed.consumed"), ["alice", "bob"])
        self.assertEqual(self.recycles(), 1)                                                  # not once per seed
        self.assertEqual(self.seeds(), [])
        ev = self.ev()
        self.assertEqual((ev.count("pub"), ev.count("wd")), (1, 1), ev)                       # one publication AND one withdrawal for both seeds
        os.unlink(os.path.join(self.fake, "ev"))
        self.assertEqual(self.run_topo("topo_reconcile\n", pre=SEED_EV).returncode, 0)
        ev = self.ev()
        self.assertEqual((ev.count("pub"), ev.count("wd")), (0, 0), ev)                       # unchanged retry: neither effect

    # -- refusals before effects -----------------------------------------------------------------------------------------------------
    def assert_no_effects(self):
        self.assertEqual(self.idents(), [])
        self.assertEqual(self.ls(self.state, "pending"), [])
        self.assertEqual(self.ls(self.state, "aborted"), [])
        self.assertFalse(os.path.exists(self.sp("seed.consumed")))
        self.assertNotIn("create", self.calls())
        self.assertFalse(os.path.exists(self.sp("next-uid")))

    def test_invalid_keys_and_shapes_refused_before_any_effect(self):
        cases = {"option-key": lambda: self.seed("alice", 'command="x" ' + TT.AK),
                 "empty": lambda: self.seed("alice", "\n"),
                 "bad-name": lambda: self.seed("Alice"),
                 "reserved": lambda: self.seed("root"),
                 "hyphen": lambda: self.seed("alice-"),
                 "extra-file": lambda: (self.seed("alice"), open(self.sp("seed", "alice", "other"), "w").write("x")),
                 "stray-file": lambda: (self.seed("alice"), open(self.sp("seed", "stray"), "w").write("x")),
                 "dot-entry": lambda: (self.seed("alice"), os.makedirs(self.sp("seed", ".hidden"))),
                 "symlink-entry": lambda: (os.makedirs(self.sp("seed")), os.makedirs(os.path.join(self.t, "elsewhere")),
                                           os.symlink(os.path.join(self.t, "elsewhere"), self.sp("seed", "alice"))),
                 "symlink-keys": lambda: (os.makedirs(self.sp("seed", "alice")), open(os.path.join(self.t, "k"), "w").write(TT.AK),
                                          os.symlink(os.path.join(self.t, "k"), self.sp("seed", "alice", "authorized_keys")))}
        for label, mk in cases.items():
            with self.subTest(label):
                shutil.rmtree(self.state, True); shutil.rmtree(self.fake, True); os.makedirs(self.fake)
                mk()
                r = self.rec()
                self.assertNotEqual(r.returncode, 0, label)
                self.assert_no_effects()

    def test_seed_dir_symlink_refused(self):
        os.makedirs(self.state); os.makedirs(os.path.join(self.t, "elsewhere"))
        os.symlink(os.path.join(self.t, "elsewhere"), self.sp("seed"))
        self.assertNotEqual(self.rec().returncode, 0)
        self.assertEqual(self.idents(), [])

    def test_capacity_refused_before_any_effect(self):
        for i in range(3):
            self.seed(f"s{i}")
        r = self.run_topo("topo_reconcile\n", HOSS_TOPO_MAX_IDENTITIES="2")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.idents(), [])
        self.assertFalse(os.path.exists(self.sp("seed.consumed")))
        self.assertEqual(self.ls(self.state, "pending"), [])
        self.assertEqual(len(self.seeds()), 3)                                                 # all retained

    def test_capacity_counts_existing_identities_and_consumed_seeds_are_free(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        self.seed("alice"); self.seed("bob", AK2); self.seed("carol", AK3)                      # alice already consumed: only 2 new
        r = self.run_topo("topo_reconcile\n", HOSS_TOPO_MAX_IDENTITIES="2")
        self.assertNotEqual(r.returncode, 0)                                                   # 1 identity + 2 new > 2
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.seeds(), ["alice", "bob", "carol"])
        self.assertEqual(self.ls(self.state, "seed.consumed"), ["alice"])

    def test_legacy_or_unversioned_state_is_never_adopted(self):
        self.seed("alice")
        os.makedirs(self.sp("ident", "legacy"))
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.seeds(), ["alice"])
        self.assertFalse(os.path.exists(self.sp("seed.consumed")))
        self.assertNotIn("create", self.calls())

    def test_unknown_or_foreign_consumption_marker_refused(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        good = open(self.sp("seed.consumed", "alice")).read()
        self.seed("bob", AK2)
        for label, text in (("foreign-ledger", good.replace(self.rd("ledger.id"), "0" * 32)), ("garbage", "nope\n"),
                            ("bad-source", good.replace("source=commit", "source=magic"))):
            with self.subTest(label):
                open(self.sp("seed.consumed", "alice"), "w").write(text)
                r = self.rec()
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.idents(), ["alice"])
                self.assertEqual(self.seeds(), ["bob"])                                        # nothing onboarded behind a corrupt marker
        open(self.sp("seed.consumed", "alice"), "w").write(good)

    # -- crash windows ---------------------------------------------------------------------------------------------------------------
    def test_crash_after_a6_before_marker_reconstructs_marker_without_replay(self):
        self.seed("alice")
        r = self.run_topo("topo_reconcile\n", pre=SEED_KILL_CONSUME)
        self.assertEqual(r.returncode, -9, r.stderr)                                           # real SIGKILL after the A6 commit
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.pend_files(), ["alice.add"])
        self.assertEqual(dict(l.split("=", 1) for l in open(self.sp("pending", "alice.add")).read().split())["seed_src"], "alice")
        self.assertFalse(os.path.exists(self.sp("seed.consumed", "alice")))
        self.assertEqual(self.seeds(), ["alice"])
        uid = self.rd("ident", "alice", "uid")
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rd("ident", "alice", "uid"), uid)                                # same identity, no second add
        self.assertEqual(self.marker("alice")["source"], "commit")
        self.assertEqual(self.seeds(), [])
        self.assertEqual(self.pend_files(), [])
        self.assertEqual(self.rd("next-uid"), str(int(uid) + 1))

    def test_marker_written_then_crash_before_seed_unlink(self):
        self.seed("alice")
        r = self.run_topo("topo_reconcile\n", pre=SEED_KILL_RETIRE)
        self.assertEqual(r.returncode, -9, r.stderr)
        self.assertTrue(os.path.exists(self.sp("seed.consumed", "alice")))
        self.assertEqual(self.seeds(), ["alice"])
        uid = self.rd("ident", "alice", "uid")
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.seeds(), [])
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.rd("ident", "alice", "uid"), uid)

    def test_marker_write_failure_keeps_seed_and_retries(self):
        self.seed("alice")
        pre = 'eval "orig_$(declare -f durable_write)"\ndurable_write() { case "$1" in */seed.consumed/*) cat >/dev/null; return 1;; esac; orig_durable_write "$@"; }\n'
        r = self.run_topo("topo_reconcile\n", pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.seeds(), ["alice"])
        self.assertEqual(self.idents(), ["alice"])                                             # committed, journaled
        self.assertEqual(self.ls(self.state, "seed.consumed"), [])
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.seeds(), self.ls(self.state, "seed.consumed")), ([], ["alice"]))

    def test_interrupted_marker_temp_is_cleaned_not_trusted(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        os.makedirs(self.sp("seed.consumed"), exist_ok=True)
        open(self.sp("seed.consumed", "bob.tmp.4242"), "w").write("partial")
        self.seed("bob", AK2)
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.ls(self.state, "seed.consumed"), ["alice", "bob"])

    # -- replay protection -----------------------------------------------------------------------------------------------------------
    def test_restaged_consumed_seed_even_with_changed_keys_never_readds(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        keys_before = self.rd("ident", "alice", "authorized_keys")
        self.seed("alice", AK2)
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.seeds(), [])
        self.assertEqual(self.rd("ident", "alice", "authorized_keys"), keys_before)            # key set unchanged
        self.assertEqual(self.rd("ident", "alice", "uid"), "20001")

    def test_admin_remove_then_stale_seed_replay_never_resurrects(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        self.assertEqual(self.idents(), [])
        self.assertTrue(os.path.exists(self.sp("seed.consumed", "alice")))                      # removal never deletes the marker
        self.seed("alice", AK2)
        mints = self.calls().count("create token")
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.idents(), [])
        self.assertEqual(self.seeds(), [])
        self.assertEqual(self.calls().count("create token"), mints)
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-backend"), [])
        # explicit administrative re-add is still supported and uses a NEW uid
        self.assertEqual(self.run_topo(f'topo_add_prod alice {self.stage_valid_ak(AK2)}\n').returncode, 0)
        self.assertEqual(self.rd("ident", "alice", "uid"), "20002")

    def test_missing_marker_reconstructed_from_removal_history(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        os.unlink(self.sp("seed.consumed", "alice"))                                            # marker lost (e.g. crash window or media loss)
        self.seed("alice", AK2)
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.marker("alice")["source"], "tombstone")
        self.assertEqual(self.marker("alice")["uid"], "20001")
        self.assertEqual((self.idents(), self.seeds()), ([], []))

    def test_missing_marker_reconstructed_from_admin_identity_history(self):
        self.assertEqual(self.run_topo(f'topo_add_prod alice {self.stage_valid_ak()}\n').returncode, 0)
        self.seed("alice", AK2)
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.marker("alice")["source"], "history")
        self.assertEqual(self.rd("ident", "alice", "uid"), "20001")
        self.assertEqual(self.seeds(), [])

    def test_corrupt_history_blocks_seed_progress(self):
        self.assertEqual(self.run_topo(f'topo_add_prod alice {self.stage_valid_ak()}\n').returncode, 0)
        self.seed("alice", AK2); self.seed("bob", AK3)
        os.unlink(self.sp("ident", "alice", "gen"))
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.seeds(), ["alice", "bob"])
        self.assertEqual(self.idents(), ["alice"])
        self.assertFalse(os.path.exists(self.sp("seed.consumed")))

    # -- precommit failure: aborted is not consumption ------------------------------------------------------------------------------
    def test_precommit_failure_verified_rollback_then_fresh_uid_retry(self):
        self.seed("alice")
        self.flag("whoami_override"); open(os.path.join(self.fake, "whoami_override"), "w").write("system:serviceaccount:hoss-backend:op-99999-e1\n")
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.idents(), [])
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))                            # burned forever
        self.assertEqual(self.seeds(), ["alice"])                                               # retained
        self.assertFalse(os.path.exists(self.sp("seed.consumed", "alice")))                     # aborted is never consumption
        self.assertEqual(self.pend_files(), [])
        self.unflag("whoami_override")
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rd("ident", "alice", "uid"), "20002")                             # FRESH uid; 20001 never reused
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))
        self.assertEqual(self.marker("alice")["uid"], "20002")
        self.assertEqual(self.seeds(), [])

    def test_crash_before_commit_rolls_back_and_retries_with_fresh_uid(self):
        self.seed("alice")
        pre = 'eval "orig_$(declare -f pend_write)"\npend_write() { [ "$7" = A5 ] && kill -KILL $$; orig_pend_write "$@"; }\n'
        r = self.run_topo("topo_reconcile\n", pre=pre)
        self.assertEqual(r.returncode, -9, r.stderr)
        self.assertEqual(self.seeds(), ["alice"])
        r = self.rec()                                                                          # guard rolls back verified, seed retries
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.sp("aborted", "20001")))
        self.assertEqual(self.rd("ident", "alice", "uid"), "20002")
        self.assertEqual(self.seeds(), [])

    def test_unverified_rollback_blocks_seed_and_keeps_intent(self):
        self.seed("alice")
        pre = 'eval "orig_$(declare -f pend_write)"\npend_write() { [ "$7" = A5 ] && kill -KILL $$; orig_pend_write "$@"; }\n'
        self.assertEqual(self.run_topo("topo_reconcile\n", pre=pre).returncode, -9)
        self.flag("fail_get_secrets")                                                           # rollback cannot be verified
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.pend_files(), ["alice.add"])                                      # pending ownership never discarded
        self.assertEqual(self.seeds(), ["alice"])
        self.assertEqual(self.idents(), [])

    # -- availability / persistence failure ----------------------------------------------------------------------------------------
    def test_unavailable_api_preserves_seed_and_creates_no_intent(self):
        self.seed("alice")
        self.flag("fail_get")
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.seeds(), ["alice"])
        self.assertEqual(self.idents(), [])
        self.assertEqual(self.pend_files(), [])
        self.assertFalse(os.path.exists(self.sp("seed.consumed")))
        self.unflag("fail_get")
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.rd("ident", "alice", "uid"), "20001")

    def test_intent_persistence_failure_preserves_seed_and_creates_nothing(self):
        self.seed("alice")
        pre = 'eval "orig_$(declare -f pend_write)"\npend_write() { [ "$7" = A0 ] && return 1; orig_pend_write "$@"; }\n'
        r = self.run_topo("topo_reconcile\n", pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.seeds(), ["alice"])
        self.assertEqual(self.idents(), [])
        self.assertNotIn("create -f", self.calls())

    def test_partial_pass_failure_keeps_earlier_commit_and_publishes_nothing_until_restart(self):
        self.seed("alice"); self.seed("bob", AK2)
        # the second onboarding fails its own-identity gate; the first (alice) is already committed, journaled and consumed
        pre = ('eval "orig_$(declare -f topo_gate)"\n'
               'topo_gate() { if [ "$1" = 20002 ]; then tlog "injected gate failure"; return 1; fi; orig_topo_gate "$@"; }\n')
        r = self.run_topo("topo_reconcile\n", pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.ls(self.state, "seed.consumed"), ["alice"])
        self.assertEqual(self.seeds(), ["bob"])
        self.assertEqual(self.pend_files(), ["alice.add"])                                      # committed A6, not yet published
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), [])                       # nothing published by the failed pass
        r = self.rec()                                                                          # next pass: bob retries with a fresh uid, one publication
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.idents(), ["alice", "bob"])
        self.assertEqual(self.rd("ident", "bob", "uid"), "20003")
        self.assertTrue(os.path.exists(self.sp("aborted", "20002")))
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), ["front-bundle"])

    # -- rotation admission, removal-first, no recursion, serialization --------------------------------------------------------------
    def test_seed_onboarding_deferred_while_committed_rotation_unpublished(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        self.seed("bob", AK2)
        r = self.run_topo("ROT_PENDING=1\ntopo_seed_pass\necho rc=$?\n")
        self.assertIn("rc=0", r.stdout)
        self.assertEqual(self.seeds(), ["bob"])
        self.assertEqual(self.idents(), ["alice"])
        self.assertIn("deferred", r.stderr)

    def test_pending_removal_is_finished_before_any_seed_is_processed(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        self.seed("bob", AK2)
        pre = 'eval "orig_$(declare -f topo_seed_pass)"\ntopo_seed_pass() { echo "$(ls "$TOPO_STATE"/ident/.removed-*/cleaned 2>/dev/null | wc -l)" > "$FAKE/cleaned_at_seed"; orig_topo_seed_pass; }\n'
        r = self.run_topo("topo_remove alice\n" + "topo_reconcile\n", pre=pre)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(os.path.join(self.fake, "cleaned_at_seed")).read().strip(), "1")
        self.assertEqual(self.idents(), ["bob"])

    def test_no_nested_lock_and_single_entry(self):
        s = open(TOPO).read()
        body = s[s.index("topo_seed_scan() {"):s.index("# ONE host-wide bounded lock")]
        self.assertNotIn("flock", body)
        self.assertNotIn("topo_locked", body)
        self.assertNotIn("topo_apply_all", body.split("# public `reconcile`")[0])          # the seed pass itself never publishes
        self.assertIn("topo_locked topo_reconcile", s)
        # the onboarding primitive stops after the commit when driven by the seed pass
        self.assertIn('[ "$NOAPPLY" != 1 ] || return 0', s)

    def test_concurrent_reconciles_are_serialized_and_idempotent(self):
        self.seed("alice"); self.seed("bob", AK2)
        # separate processes under the REAL lock (topo_locked, the exact public reconcile entry); the sourced fixture supplies the fake kubectl
        # and the own-identity/node-read behaviour (ROT_PRE) that the production gate calls, so the gate itself is unchanged
        env = dict(os.environ, FAKE=self.fake, BASE_K=self.base, PW_K=self.pw, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=HOST,
                   HOSS_TOPO_SOURCE_ONLY="1", HOSS_TOPO_WAIT="2", HOSS_TOPO_READY_WAIT="2", HOSS_TOPO_VALIDATE_WAIT="2",
                   HOSS_TOPO_LOCK_WAIT="60", HOSS_TOPO_API_SERVER="https://example.invalid:6443")
        script = f'kc() {{ "{self.k}" "$@"; }}\nsource "{TOPO}"\n{ROT_PRE}topo_locked topo_reconcile\n'
        ps = [subprocess.Popen(["bash", "-c", script], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(3)]
        outs = [p.communicate(timeout=240) for p in ps]
        for p, (o, e) in zip(ps, outs):
            self.assertEqual(p.returncode, 0, e)
        self.assertEqual(self.idents(), ["alice", "bob"])
        self.assertEqual(sorted(self.rd("ident", n, "uid") for n in ("alice", "bob")), ["20001", "20002"])
        self.assertEqual((self.seeds(), self.pend_files()), ([], []))
        self.assertEqual(self.ls(self.state, "seed.consumed"), ["alice", "bob"])
        self.assertEqual(self.recycles(), 1)             # single commit/publication across all three callers (one layer observed)

    def test_marker_digest_comes_from_committed_keys_not_restaged_keys(self):
        import hashlib
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        committed = open(self.sp("ident", "alice", "authorized_keys")).read()
        want = hashlib.sha256(committed.encode()).hexdigest()
        os.unlink(self.sp("seed.consumed", "alice"))
        self.seed("alice", AK2)                                   # different re-staged key
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.marker("alice")["key_sha256"], want)
        self.assertEqual(self.seeds(), [])

    def test_missing_committed_keys_in_history_refuses_without_consuming(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        os.unlink(self.sp("seed.consumed", "alice"))
        os.unlink(self.sp("ident", "alice", "authorized_keys"))
        self.seed("alice", AK2)
        self.assertNotEqual(self.rec().returncode, 0)
        self.assertEqual(self.seeds(), ["alice"])
        self.assertFalse(os.path.exists(self.sp("seed.consumed", "alice")))

    def test_interrupted_retirement_empty_entry_with_marker_is_recovered(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        os.makedirs(self.sp("seed", "alice"))                    # crash after authorized_keys deleted, before the directory
        r = self.rec()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.seeds(), [])

    def test_whitespace_and_newline_entry_names_are_counted_and_refused_before_any_effect(self):
        # benign own-temp-directory names; each is mixed with a VALID seed that must NOT be admitted while the malformed entry exists
        for bad in ("\n", " ", "a\nb", "bob\n", "\t", "x y"):
            with self.subTest(repr(bad)):
                self.seed("alice")
                os.makedirs(self.sp("seed", bad))
                open(self.sp("seed", bad, "authorized_keys"), "w").write(TT.AK)
                before = self.seeds()
                r = self.rec()
                self.assertNotEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.seeds(), before)                                          # all input preserved, nothing filtered/sanitized
                self.assertTrue(os.path.exists(self.sp("seed", "alice", "authorized_keys")))
                self.assert_no_effects()                                                        # no marker, UID, journal or cluster mutation
                shutil.rmtree(self.sp("seed", bad))                                             # leave only the valid seed for the next case

    # -- explicit credential repair of a committed-but-unpublished seed add (controlled fixture expiry; TTL/authenticity gates untouched) ----
    def expire(self, name):
        cs = self.sp("ident", name, "cred.state")
        orig = open(cs).read()
        mod = re.sub(r"server_expiry_wall=\d+", "server_expiry_wall=1", orig)
        self.assertNotEqual(mod, orig)
        open(cs + ".tmp", "w").write(mod)
        os.replace(cs + ".tmp", cs)

    def _crash_after_commit(self, phase=None):
        self.seed("alice")
        self.assertEqual(self.run_topo("topo_reconcile\n", pre=SEED_KILL_CONSUME).returncode, -9)    # A6 committed, not consumed/published
        self.assertEqual(self.pend_files(), ["alice.add"])
        if phase:   # lost phase acknowledgement: the rename commit is visible, the journal still says an earlier phase
            pf = self.sp("pending", "alice.add")
            with open(pf) as f:          # read and CLOSE first: open(pf, "w") truncates before an inner read would run
                orig = f.read()
            self.assertEqual(len(re.findall(r"(?m)^phase=.*$", orig)), 1, orig)
            self.assertEqual(len(re.findall(r"(?m)^phase=A6$", orig)), 1, orig)
            self.assertEqual({k: self.rd("ident", "alice", k) for k in ("uid", "gen", "op")},
                             {k: re.search(r"(?m)^%s=(.*)$" % k, orig).group(1) for k in ("uid", "gen", "op")})
            mod = re.sub(r"(?m)^phase=A6$", "phase=" + phase, orig)
            self.assertEqual([a for a, b in zip(orig.split("\n"), mod.split("\n")) if a != b], ["phase=A6"])
            self.assertEqual(len(orig.split("\n")), len(mod.split("\n")))
            open(pf + ".tmp", "w").write(mod)
            os.replace(pf + ".tmp", pf)
            with open(pf) as f:
                self.assertEqual(f.read(), mod)
        return {k: self.rd("ident", "alice", k) for k in ("uid", "gen", "op", "authorized_keys")}

    def _repair_flow(self, phase):
        ident = self._crash_after_commit(phase)
        self.expire("alice")
        self.ev_clear()
        r = self.run_topo("topo_reconcile\n", pre=SEED_EV)
        self.assertNotEqual(r.returncode, 0)                                                    # expired: never republished
        self.assertIn("expired", r.stderr)
        self.assertNotIn("pub", self.ev())
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), [])
        self.assertEqual(self.pend_files(), ["alice.add"])
        # failed repair proof/API: the add journal AND the rotation intent are retained, nothing is published, identity unchanged
        mints = self.calls().count("create token")
        r = self.run_topo("topo_rotate alice\n", pre=SEED_EV + "topo_rot_capture() { return 1; }\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.pend_files(), ["alice.add", "alice.rot"])
        self.assertNotIn("pub", self.ev())
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual({k: self.rd("ident", "alice", k) for k in ident}, ident)
        # successful continuation: same logical identity, correct next epoch, journal retired only by the verified publication
        self.ev_clear()
        r = self.run_topo("topo_locked topo_reconcile\n", pre=SEED_EV)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual({k: self.rd("ident", "alice", k) for k in ident}, ident)
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "2")
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual((self.pend_files(), self.privdirs(), self.seeds()), ([], [], []))
        self.assertEqual(self.ev().count("pub"), 1)
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), ["front-bundle"])
        m = self.marker("alice")
        self.assertEqual((m["uid"], m["gen"], m["op"], m["source"]), (ident["uid"], ident["gen"], ident["op"], "commit"))
        self.assertEqual(self.calls().count("create token"), mints + 1)                           # exactly one rotation mint, no re-add

    def test_committed_unpublished_seed_add_with_expired_credential_is_repairable(self):
        self._repair_flow(None)

    def test_repair_after_rename_before_phase_acknowledgement(self):
        self._repair_flow("A5")

    def test_explicit_rotate_after_commit_then_rotate_command_is_accepted(self):
        self._crash_after_commit()
        self.expire("alice")
        r = self.run_topo("topo_rotate alice\n")                                                  # the explicit command itself, end to end
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rd("ident", "alice", "cred.epoch"), "2")
        self.assertEqual(self.pend_files(), [])

    def test_conflicting_or_foreign_add_journal_is_never_repairable(self):
        self._crash_after_commit()
        pf = self.sp("pending", "alice.add")
        good = open(pf).read()
        for label, field in (("gen", "gen"), ("op", "op"), ("uid", "uid")):
            with self.subTest(label):
                cur = [l for l in good.split("\n") if l.startswith(field + "=")][0]
                other = {"gen": "gen=" + "a" * 24, "op": "op=" + "b" * 24, "uid": "uid=29999"}[label]
                open(pf, "w").write(good.replace(cur, other))
                r = self.run_topo("topo_rotate alice\n")
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(os.path.exists(self.sp("pending", "alice.rot")))
                self.assertEqual(open(pf).read(), good.replace(cur, other))                       # never rewritten or retired
        open(pf, "w").write(good)

    def test_blank_entry_cannot_hide_a_capacity_overflow(self):
        self.seed("alice"); self.seed("bob", AK2)
        os.makedirs(self.sp("seed", "\n"))
        r = self.run_topo("topo_reconcile\n", HOSS_TOPO_MAX_IDENTITIES="2")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.seeds(), ["\n", "alice", "bob"])
        self.assert_no_effects()

    def test_empty_seed_entry_without_marker_stays_refused(self):
        os.makedirs(self.sp("seed", "carol"))
        self.assertNotEqual(self.rec().returncode, 0)
        self.assertEqual(self.seeds(), ["carol"])

    # -- (1) recovery of a genuinely pending removal, in separate locked reconciles ------------------------------------------------------
    def test_pending_removal_recovery_across_separate_reconciles(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.run_topo(f'topo_add_prod carol {self.stage_valid_ak(AK3)}\n').returncode, 0)    # survivor
        # interrupted AFTER the tombstone is recorded (real SIGKILL at the removal's publication step)
        r = self.run_topo("topo_remove alice\n", pre="topo_apply_all() { kill -KILL $$; }\n")
        self.assertEqual(r.returncode, -9, r.stderr)
        tomb = [d for d in self.ls(self.state, "ident") if d.startswith(".removed-alice.")]
        self.assertEqual(len(tomb), 1)
        self.assertFalse(os.path.exists(self.sp("ident", tomb[0], "cleaned")))
        self.assertEqual(self.idents(), ["carol"])
        self.seed("bob", AK2)
        mints = self.calls().count("create token")
        # separate locked reconcile with an injected identity-object cleanup failure: still pending, nothing admitted, nothing published
        # Production credential cleanup is topo_sweep_secrets -> topo_del_by_uid, i.e. `kc delete --raw /api/v1/namespaces/hoss-backend/
        # secrets/hjb-cred-<uid> -f DeleteOptions.json`. Fault exactly that request for the tombstoned identity's uid (never the frontend
        # bundle, never carol's credential) and record a non-secret hit marker so the boundary cannot silently stop being exercised.
        uid = self.rd("ident", tomb[0], "uid")
        self.assertRegex(uid, r"^[1-9][0-9]{4,9}$")
        cred = f"hjb-cred-{uid}"
        self.assertTrue(os.path.exists(os.path.join(self.fake, "secrets", "hoss-backend", cred)),
                        "prerequisite: the tombstoned identity's credential Secret must still exist before the faulted reconcile")
        self.assertNotEqual(uid, self.rd("ident", "carol", "uid"))
        hit = os.path.join(self.fake, "credhook")
        if os.path.exists(hit):
            os.unlink(hit)
        fail = ('eval "orig_$(declare -f kc)"\n'
                'kc() { case "$*" in "delete --raw /api/v1/namespaces/hoss-backend/secrets/' + cred + ' "*) '
                'echo "hit" >> "$FAKE/credhook"; return 1;; esac; orig_kc "$@"; }\n')
        self.ev_clear()
        r = self.run_topo("topo_locked topo_reconcile\n", pre=SEED_EV + fail)
        self.assertTrue(os.path.exists(hit), "injected credential-delete fault was never hit (hook does not match the production request)\n" + r.stderr)
        self.assertTrue(set(open(hit).read().split()) == {"hit"}, "only the faulted credential-delete request may be recorded")
        self.assertTrue(os.path.exists(os.path.join(self.fake, "secrets", "hoss-backend", cred)), "faulted delete must leave the Secret in place")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.sp("ident", tomb[0], "cleaned")))
        self.assertEqual(self.idents(), ["carol"])                                              # no new admission
        self.assertEqual(self.seeds(), ["bob"])
        self.assertFalse(os.path.exists(self.sp("seed.consumed", "bob")))
        # topo_rm_prove durably created the removal/revocation journal BEFORE any deletion; after the faulted cleanup it MUST survive,
        # bound to the tombstoned identity (ledger, name, uid, gen, op). No onboarding journal (.add) exists for bob.
        self.assertEqual(self.pend_files(), ["alice.rot"])
        self.assertFalse(os.path.exists(self.sp("pending", "bob.add")))
        rj = {l.split("=", 1)[0]: l.rstrip("\n").split("=", 1)[1] for l in open(self.sp("pending", "alice.rot")) if "=" in l}
        self.assertEqual((rj["name"], rj["uid"], rj["gen"], rj["op"]),
                         ("alice", uid, self.rd("ident", tomb[0], "gen"), self.rd("ident", tomb[0], "op")))
        self.assertEqual(rj["ledger"], self.rd("ident", tomb[0], "ledger"))
        self.assertEqual(self.privdirs(), [rj["rop"]])                                          # its private evidence dir is retained too
        self.assertEqual(self.calls().count("create token"), mints)
        self.assertNotIn("pub", self.ev())                                                       # no bundle publication
        self.assertNotIn("seedpass", " ".join(self.ev()))                                        # the seed pass was never reached
        # fresh successful retry: cleanup BEFORE onboarding, exactly one withdrawal, one coherent publication
        self.ev_clear()
        r = self.run_topo("topo_locked topo_reconcile\n", pre=SEED_EV)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.sp("ident", tomb[0], "cleaned")))
        ev = self.ev()
        self.assertIn("seedpass cleaned=1", ev)
        self.assertEqual((ev.count("wd"), ev.count("pub")), (1, 1), ev)
        self.assertLess(ev.index("wd"), ev.index("seedpass cleaned=1"))
        self.assertEqual(self.idents(), ["bob", "carol"])
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), ["front-bundle"])
        self.assertEqual(self.seeds(), [])
        self.assertEqual((self.pend_files(), self.privdirs()), ([], []))                         # journal disposed only after verified cleanup
        # unchanged retry: neither effect
        self.ev_clear()
        self.assertEqual(self.run_topo("topo_locked topo_reconcile\n", pre=SEED_EV).returncode, 0)
        ev = self.ev()
        self.assertEqual((ev.count("wd"), ev.count("pub")), (0, 0), ev)

    # -- (2) final barrier after the marker rename, enumeration errors, interrupted empty entries -------------------------------------
    SYNC_SHIM = ('sync() { if [ -e "$TOPO_STATE/seed.consumed/alice" ]; then s=absent; [ -d "$TOPO_STATE/seed/alice" ] && s=present; '
                 'if [ -e "$FAKE/syncfail" ]; then echo "fail $s" >> "$FAKE/synclog"; return 1; fi; echo "ok $s" >> "$FAKE/synclog"; fi; command sync; }\n')

    def test_final_sync_failure_after_marker_rename_keeps_seed_until_a_durable_barrier(self):
        self.seed("alice")
        self.flag("syncfail")
        r = self.run_topo("topo_reconcile\n", pre=self.SYNC_SHIM + SEED_EV)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(self.sp("seed.consumed", "alice")))                      # renamed...
        self.assertEqual(self.seeds(), ["alice"])                                               # ...but the seed survives the failed barrier
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.pend_files(), ["alice.add"])
        self.assertNotIn("pub", self.ev())                                                       # no publication
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), [])
        self.assertNotIn("ok", open(os.path.join(self.fake, "synclog")).read())
        uid, mints = self.rd("ident", "alice", "uid"), self.calls().count("create token")
        self.unflag("syncfail")
        os.unlink(os.path.join(self.fake, "synclog"))
        self.ev_clear()
        r = self.run_topo("topo_reconcile\n", pre=self.SYNC_SHIM + SEED_EV)
        self.assertEqual(r.returncode, 0, r.stderr)
        log = open(os.path.join(self.fake, "synclog")).read().split("\n")
        self.assertLess(log.index("ok present"), log.index("ok absent"))                        # a successful barrier preceded the deletion
        self.assertEqual(self.seeds(), [])
        self.assertEqual(self.rd("ident", "alice", "uid"), uid)                                 # same identity
        self.assertEqual(self.calls().count("create token"), mints)                             # no second add
        self.assertEqual(self.ev().count("pub"), 1)                                             # publication recovered
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), ["front-bundle"])
        self.assertEqual(self.pend_files(), [])

    def test_enumeration_errors_fail_the_pass(self):
        self.seed("alice")
        for label, pat in (("directory", '"$TOPO_STATE/seed"'), ("entry", '"$TOPO_STATE/seed/alice"')):
            with self.subTest(label):
                pre = 'find() { if [ "$1" = ' + pat + ' ]; then return 1; fi; command find "$@"; }\n'
                r = self.run_topo("topo_reconcile\n", pre=pre)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.seeds(), ["alice"])
                self.assert_no_effects()

    def test_interrupted_empty_entries_count_against_the_limit_and_input_is_untouched_on_refusal(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        os.makedirs(self.sp("seed", "alice"))                    # marker-bound interrupted entry
        self.seed("bob", AK2); self.seed("carol", AK3)
        r = self.run_topo("topo_reconcile\n", HOSS_TOPO_MAX_IDENTITIES="2")
        self.assertNotEqual(r.returncode, 0)                     # 2 staged + 1 empty > 2
        self.assertEqual(self.seeds(), ["alice", "bob", "carol"])
        self.assertEqual(self.ls(self.sp("seed", "alice")), [])  # the empty entry was not retired
        self.assertEqual(self.idents(), ["alice"])
        self.assertEqual(self.ls(self.state, "seed.consumed"), ["alice"])
        self.assertEqual(self.pend_files(), [])

    def test_empty_entry_retirement_is_deferred_until_history_and_capacity_pass(self):
        self.seed("alice")
        self.assertEqual(self.rec().returncode, 0)
        os.makedirs(self.sp("seed", "alice"))
        self.assertEqual(self.run_topo(f'topo_add_prod dave {self.stage_valid_ak(AK3)}\n').returncode, 0)
        self.seed("dave", AK2)
        os.unlink(self.sp("ident", "dave", "gen"))               # corrupt history of ANOTHER staged seed
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(self.sp("seed", "alice")))  # not retired before the checks passed
        self.assertEqual(self.seeds(), ["alice", "dave"])

    # -- (3) committed-history consistency ----------------------------------------------------------------------------------------------
    def test_inconsistent_pending_journal_refuses_without_consuming_or_publishing(self):
        import hashlib
        self.seed("alice")
        r = self.run_topo("topo_reconcile\n", pre=SEED_KILL_CONSUME)
        self.assertEqual(r.returncode, -9, r.stderr)
        pf = self.sp("pending", "alice.add")
        bad = hashlib.sha256(b"something else").hexdigest()
        txt = open(pf).read()
        good = [l for l in txt.split("\n") if l.startswith("keysha=")][0]
        open(pf, "w").write(txt.replace(good, "keysha=" + bad))
        before = open(pf).read()
        self.ev_clear()
        r = self.run_topo("topo_reconcile\n", pre=SEED_EV)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("disagrees", r.stderr)
        self.assertEqual(self.seeds(), ["alice"])
        self.assertFalse(os.path.exists(self.sp("seed.consumed", "alice")))
        self.assertEqual(open(pf).read(), before)                                               # recovery state preserved
        self.assertNotIn("pub", self.ev())
        self.assertEqual(self.ls(self.fake, "secrets", "hoss-front"), [])
        # restoring the consistent journal lets the same seed finish with the same identity
        open(pf, "w").write(txt)
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.marker("alice")["source"], "commit")

    def test_inconsistent_absorbed_journal_refuses_without_consuming(self):
        import hashlib
        self.seed("alice")
        self.assertEqual(self.run_topo("topo_reconcile\n", pre=SEED_KILL_CONSUME).returncode, -9)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)                    # absorbs the pending add into the tombstone
        tomb = [d for d in self.ls(self.state, "ident") if d.startswith(".removed-alice.")][0]
        af = self.sp("ident", tomb, "absorbed-add")
        txt = open(af).read()
        good = [l for l in txt.split("\n") if l.startswith("keysha=")][0]
        open(af, "w").write(txt.replace(good, "keysha=" + hashlib.sha256(b"x").hexdigest()))
        r = self.rec()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.seeds(), ["alice"])
        self.assertFalse(os.path.exists(self.sp("seed.consumed", "alice")))
        self.assertTrue(os.path.exists(af))
        self.assertEqual(self.idents(), [])

    def test_interrupted_a6_marker_uses_original_committed_digest_with_restaged_other_key(self):
        import hashlib
        self.seed("alice")
        self.assertEqual(self.run_topo("topo_reconcile\n", pre=SEED_KILL_CONSUME).returncode, -9)
        self.seed("alice", AK2)                                  # a DIFFERENT key is staged before the recovery pass
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.marker("alice")["key_sha256"], hashlib.sha256(TT.AK.encode()).hexdigest())
        self.assertEqual(self.marker("alice")["source"], "commit")
        self.assertIn(TT.AK.strip(), open(self.sp("ident", "alice", "authorized_keys")).read())
        self.assertEqual(self.seeds(), [])

    def test_tombstone_reconstruction_uses_original_digest_and_suppression_survives_readd(self):
        import hashlib
        self.seed("alice")
        self.assertEqual(self.run_topo("topo_reconcile\n", pre=SEED_KILL_CONSUME).returncode, -9)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)                    # tombstone with the absorbed journal
        self.seed("alice", AK2)
        self.assertEqual(self.rec().returncode, 0)
        m = self.marker("alice")
        self.assertEqual((m["source"], m["key_sha256"]), ("tombstone", hashlib.sha256(TT.AK.encode()).hexdigest()))
        self.assertEqual((self.idents(), self.seeds()), ([], []))
        # permanent suppression survives an explicit administrative re-add: a later stale seed never replays
        self.assertEqual(self.run_topo(f'topo_add_prod alice {self.stage_valid_ak(AK3)}\n').returncode, 0)
        self.seed("alice", AK2)
        mints = self.calls().count("create token")
        self.assertEqual(self.rec().returncode, 0)
        self.assertEqual(self.seeds(), [])
        self.assertEqual(self.calls().count("create token"), mints)
        self.assertEqual(self.marker("alice")["source"], "tombstone")


# ---------------------------------------------------------------------------------------------------------------------------------------
# #83 plan §3.0/§4.5: delivered-credential gate in the SHARED publication path (topo_deliver_gate), after backend readiness and before the
# final all-identity validity check. Synthetic fixtures (PWRAP/ROTWRAP/ROT_PRE): component evidence only, no real API/k3s, not installed.
@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen") and shutil.which("jq") and shutil.which("base64"), "bash, ssh-keygen, jq and base64 required")
class DeliveredGate(unittest.TestCase):
    JSON = "get secret hjb-cred-{u} -n hoss-backend -o json"

    def setUp(self):
        Rotation.setUp(self)

    # Ordinary (unslowed) setup, publication and recovery invocations get a wider validation budget than the 5 s Producer default, which
    # reduces timing sensitivity under runner load (it is not a guarantee). Production timeouts are untouched. Any explicit
    # HOSS_TOPO_VALIDATE_WAIT is passed through verbatim by setdefault: this includes the invalid "0" (a single attempt), the one-second
    # probes and W=8.
    ORDINARY_VALIDATE_WAIT = "30"

    def run_topo(self, body, pre="", **env):
        env.setdefault("HOSS_TOPO_VALIDATE_WAIT", self.ORDINARY_VALIDATE_WAIT)
        return Rotation.run_topo(self, body, pre=pre, **env)

    add = Producer.add
    flag = Producer.flag
    unflag = Producer.unflag
    sp = Producer.sp
    ls = Producer.ls
    routes = Producer.routes
    calls = Producer.calls
    start = Rotation.start
    reconcile = Rotation.reconcile

    def fresh(self):
        for p in (self.state, self.fake):
            shutil.rmtree(p, True)
        os.makedirs(self.fake)

    def reads(self, uid):
        return self.calls().count(self.JSON.format(u=uid))

    def force_publish(self):
        os.makedirs(self.sp("front"), exist_ok=True)
        open(self.sp("front", "dirty"), "w").close()              # durable retry intent: the next reconcile withdraws, recycles and republishes

    def no_scratch(self):
        self.assertEqual([d for d in self.ls(self.state) + self.ls(self.state, "front") if d.startswith(".tmp-")], [])

    def test_gate_runs_after_readiness_before_publication_and_never_leaks_the_token(self):
        self.start("alice")
        c = self.calls().splitlines()
        gate = next(i for i, l in enumerate(c) if l == self.JSON.format(u=20001))
        pub = next(i for i, l in enumerate(c) if l.startswith("create secret generic front-bundle"))
        self.assertLess(gate, pub)
        self.assertEqual(self.routes(), ["front-bundle"])
        uc = open(os.path.join(self.fake, "uc_calls")).read()
        self.assertIn("auth whoami", uc)
        self.assertIn("get nodes", uc)
        for f in ("calls", "env.log", "uc_calls"):
            self.assertNotIn(TOKEN_MARK, open(os.path.join(self.fake, f)).read(), f)
        self.no_scratch()

    def test_failure_modes_block_the_whole_bundle_report_phase_then_recover_in_a_fresh_process(self):
        cases = (("deliver_no_label", None, "phase=secret"), ("fail_get_deliver", None, "phase=secret"), ("deliver_no_token", None, "phase=token"),
                 ("deliver_bad_ca", None, "phase=ca"), ("whoami_override", "system:serviceaccount:hoss-backend:op-99999-e1\n", "wrong identity"),
                 ("no_node_perm", None, "phase=identity/node-read"))
        for knob, content, want in cases:
            with self.subTest(knob):
                self.fresh()
                self.start("alice", "bob")
                self.assertEqual(self.routes(), ["front-bundle"])
                self.force_publish()
                self.flag(knob, content or "")
                r = self.reconcile()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(want, r.stderr)
                self.assertIn("nothing published", r.stderr)
                self.assertEqual(self.routes(), [])                                   # whole bundle withheld, front stays withdrawn
                self.assertTrue(os.path.exists(self.sp("front", "dirty")))            # retry intent retained
                self.assertTrue(os.path.isdir(self.sp("ident", "alice")) and os.path.isdir(self.sp("ident", "bob")))
                self.assertNotIn(TOKEN_MARK, r.stderr + r.stdout)
                self.no_scratch()
                self.unflag(knob)
                r = self.reconcile()                                                  # a later, separate invocation completes the retry
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.routes(), ["front-bundle"])
                self.assertFalse(os.path.exists(self.sp("front", "dirty")))

    def test_one_bad_identity_blocks_the_other_and_names_only_the_bad_one(self):
        self.start("alice", "bob")
        open(os.path.join(self.fake, "credca.20002"), "w").write("OTHER\n")           # bob's delivered CA is inconsistent
        self.force_publish()
        r = self.reconcile()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("delivered credential of bob", r.stderr)
        self.assertNotIn("delivered credential of alice", r.stderr)
        self.assertEqual(self.routes(), [])

    def test_absent_delivered_secret_is_refused(self):
        self.start("alice", "bob")
        os.unlink(os.path.join(self.fake, "secrets", "hoss-backend", "hjb-cred-20002"))
        self.force_publish()
        r = self.reconcile()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("delivered credential of bob", r.stderr)
        self.assertEqual(self.routes(), [])

    def test_time_budget_consumed_by_the_gate_is_caught_by_the_final_validity_check(self):
        self.start("alice")
        self.force_publish()
        pre = 'eval "orig_$(declare -f topo_deliver_gate)"\ntopo_deliver_gate() { orig_topo_deliver_gate "$@" || return 1; echo 100000 > "$FAKE/clock_off"; }\n'
        r = self.run_topo("topo_apply_all\n", pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("credential validity insufficient after readiness", r.stderr)
        self.assertEqual(self.routes(), [])
        os.unlink(os.path.join(self.fake, "clock_off"))
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_unchanged_reconcile_does_not_gate_or_churn(self):
        self.start("alice")
        reads, uc = self.reads(20001), open(os.path.join(self.fake, "uc_calls")).read()
        self.assertEqual(self.reconcile().returncode, 0)
        self.assertEqual(self.reads(20001), reads)
        self.assertEqual(open(os.path.join(self.fake, "uc_calls")).read(), uc)

    def test_republication_after_an_unrelated_change_gates_every_existing_identity(self):
        self.start("alice")
        self.assertEqual(self.run_topo(self.add("bob")).returncode, 0)
        self.assertEqual((self.reads(20001), self.reads(20002)), (2, 1))
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_rotation_publication_gates_the_new_epoch(self):
        self.start("alice")
        r = self.run_topo("topo_rotate alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertGreaterEqual(self.reads(20001), 2)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_missing_production_state_never_implies_a_fixture(self):
        self.start("alice")
        os.unlink(self.sp("ident", "alice", "cred.state"))
        r = self.reconcile()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("neither production credential state nor an explicit fixture marker", r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])                              # refused before any withdrawal

    def test_identity_kind_classification(self):
        body = ('d=$TOPO_STATE/x; mkdir -p $d/a $d/b $d/c $d/e; : > $d/a/cred.state; : > $d/b/fixture; : > $d/c/cred.state; : > $d/c/fixture\n'
                'for k in a b c e; do echo "$k=$(topo_ident_mode $d/$k || echo bad)"; done\n')
        r = self.run_topo(body)
        self.assertEqual(r.stdout.split(), ["a=prod", "b=fixture", "c=bad", "e=bad"])

    # --- final check re-classifies the identity kind (no silent skip of lost production state) ---------------------------------------
    def test_state_lost_after_delivery_before_final_check_fails_whole_bundle_then_recovers(self):
        self.start("alice")
        self.force_publish()
        pre = ('eval "orig_$(declare -f topo_deliver_gate)"\n'
               'topo_deliver_gate() { orig_topo_deliver_gate "$@" || return 1; cp "$TOPO_STATE/ident/alice/cred.state" "$FAKE/cs.bak" '
               '&& rm -f "$TOPO_STATE/ident/alice/cred.state"; }\n'
               'eval "orig_$(declare -f topo_front_restore)"\n'
               'topo_front_restore() { echo called >> "$FAKE/restore_called"; orig_topo_front_restore "$@"; }\n')
        r = self.run_topo("topo_apply_all\n", pre=pre)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("final check", r.stderr)
        self.assertEqual(self.routes(), [])                                              # nothing published
        self.assertFalse(os.path.exists(os.path.join(self.fake, "restore_called")))      # front not restored
        self.assertTrue(os.path.exists(self.sp("front", "dirty")))                       # retry intent retained
        self.no_scratch()
        shutil.copy(os.path.join(self.fake, "cs.bak"), self.sp("ident", "alice", "cred.state"))   # repair
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertFalse(os.path.exists(self.sp("front", "dirty")))

    def test_confirmed_fixture_is_still_skipped_by_the_final_check(self):
        body = ('d=$TOPO_STATE/ident/fx; mkdir -p $d; : > $d/fixture; topo_creds_publishable fx; echo "fixture_rc=$?"\n'
                'rm -f $d/fixture; topo_creds_publishable fx; echo "none_rc=$?"\n')
        r = self.run_topo(body)
        self.assertIn("fixture_rc=0", r.stdout)
        self.assertIn("none_rc=1", r.stdout)

    # --- elapsed validation cap (synthetic slow calls; a real 3.137 s sleep never outlives the gate) ----------------------------------
    # fixture kc/uc honour HOSS_KC_TIMEOUT exactly like production (`timeout` owns the slow child); the real production path is
    # exercised separately in ValidationCapProduction below.
    # The slow child's natural lifetime (SLOW_LIFE) is far beyond every elapsed bound asserted below, so a child that merely finishes on
    # its own can never be mistaken for one terminated by the cap. Each stub records "pid starttime" (its own identity: a reused pid is
    # never judged or signalled); evidence is per fixture, never a global process search.
    SLOW_LIFE = 30
    SLOW_CMD = ('bash -c \'read -r -a s < /proc/$$/stat; echo "$$ ${s[21]}" >> "$FAKE/slow.pids"; exec sleep %d\'' % SLOW_LIFE)
    SLOW_WHOAMI = ('eval "orig_$(declare -f uc)"\n'
                   'uc() { case "$*" in "auth whoami"*) timeout -k 1 "${HOSS_KC_TIMEOUT:-60}" ' + SLOW_CMD + ' || return $?;; esac; orig_uc "$@"; }\n')
    SLOW_CA = ('eval "orig_$(declare -f kc)"\n'
               'kc() { case "$*" in "get configmap kube-root-ca.crt"*) timeout -k 1 "${HOSS_KC_TIMEOUT:-60}" ' + SLOW_CMD + ' || return $?;; esac; orig_kc "$@"; }\n')
    SLOW_SECRET = ('eval "orig_$(declare -f kc)"\n'
                   'kc() { case "$*" in "get secret hjb-cred-"*) timeout -k 1 "${HOSS_KC_TIMEOUT:-60}" ' + SLOW_CMD + ' || return $?;; esac; orig_kc "$@"; }\n')

    @staticmethod
    def proc_state(pid, start):
        """'live' | 'zombie' | 'absent' for exactly the recorded identity (pid + starttime). A reused pid counts as absent."""
        try:
            f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        except OSError:
            return "absent"
        if f[19] != str(start):
            return "absent"
        return "zombie" if f[0] == "Z" else "live"

    @classmethod
    def snapshot(cls, path):
        """Boundary observation of the recorded slow children; None if the intended slow path never wrote evidence."""
        if not os.path.exists(path):
            return None
        recs = [tuple(l.split()) for l in open(path).read().splitlines() if l.strip()]
        return [(int(p), st, cls.proc_state(int(p), st)) for p, st in recs if p.isdigit() and st.isdigit()]

    @staticmethod
    def judge(snap, bystander_alive=True):
        """Problems in a boundary snapshot ([] = clean). 'zombie' means not executing; it is NOT claimed as reaped."""
        if snap is None:
            return ["the intended slow path never ran (no evidence file)"]
        if not snap:
            return ["the intended slow path recorded no child (empty evidence)"]
        out = [f"owned slow process {p} still live at the helper-return boundary" for p, _, st in snap if st == "live"]
        if not bystander_alive:
            out.append("unrelated process was affected")
        return out

    @classmethod
    def kill_recorded(cls, path):
        for pid, st, state in (cls.snapshot(path) or []):
            if state == "live" and cls.proc_state(pid, st) == "live":
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

    def timed(self, body, pre, wait="1"):
        p = os.path.join(self.fake, "slow.pids")
        if os.path.exists(p):
            os.unlink(p)
        self.bystander = subprocess.Popen(["sleep", "300"])
        self.addCleanup(lambda b=self.bystander: (b.kill(), b.wait()))
        self.addCleanup(self.kill_recorded, p)            # bounded teardown even on failure: recorded identities only
        t0 = time.monotonic()
        r = self.run_topo(body, pre=pre, HOSS_TOPO_VALIDATE_WAIT=wait)
        dt = time.monotonic() - t0
        self.end_boot = time.clock_gettime(time.CLOCK_BOOTTIME)   # same monotonic clock family as /proc/uptime (used by GATE_MARK)
        self.boundary = self.snapshot(p)                  # captured immediately after the helper returns, before any later step
        self.boundary_bystander = self.bystander.poll() is None
        return r, dt

    def no_slow_left(self):
        # No polling grace: the boundary observation must already show every owned slow child non-live (the helper returned within a few
        # seconds, the child's natural lifetime is SLOW_LIFE, so it was terminated rather than outlived).
        self.assertEqual(self.judge(self.boundary, self.boundary_bystander), [])

    def test_judge_rejects_live_owned_child_promptly_accepts_cleanup_and_flags_missing_evidence(self):
        d = tempfile.mkdtemp(prefix="hossjb-judge-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "slow.pids")
        by = subprocess.Popen(["sleep", "300"])
        self.addCleanup(lambda: (by.kill(), by.wait()))
        self.assertEqual(self.judge(self.snapshot(path)), ["the intended slow path never ran (no evidence file)"])
        open(path, "w").close()
        self.assertIn("empty evidence", self.judge(self.snapshot(path))[0])
        c = subprocess.Popen(["sleep", "60"])             # deliberately live, fixture-owned
        self.addCleanup(lambda: (c.kill(), c.wait()))
        start = open(f"/proc/{c.pid}/stat").read().rsplit(")", 1)[1].split()[19]
        open(path, "w").write(f"{c.pid} {start}\n")
        t0 = time.monotonic()
        bad = self.judge(self.snapshot(path), by.poll() is None)
        self.assertLess(time.monotonic() - t0, 1.0)       # rejected promptly, far before the child's natural exit
        self.assertEqual(len(bad), 1)
        self.assertIn("still live", bad[0])
        self.assertIsNone(c.poll())                        # the judge never touches the child
        open(path, "w").write(f"{c.pid} {int(start) + 1}\n")   # starttime mismatch = a different (reused) pid, not ours
        self.assertEqual(self.snapshot(path)[0][2], "absent")
        open(path, "w").write(f"{c.pid} {start}\n")
        c.kill()                                            # killed, not yet waited: non-executing (zombie), not claimed reaped
        for _ in range(50):
            if self.proc_state(c.pid, start) != "live":
                break
            time.sleep(0.1)
        self.assertEqual(self.snapshot(path)[0][2], "zombie")
        self.assertEqual(self.judge(self.snapshot(path)), [])
        c.wait()                                            # reaped: absent, also clean
        self.assertEqual(self.snapshot(path)[0][2], "absent")
        self.assertEqual(self.judge(self.snapshot(path)), [])
        self.assertIn("unrelated process was affected", self.judge(self.snapshot(path), False))
        self.assertIsNone(by.poll())                        # bystander demonstrably alive throughout

    # Real monotonic (boottime, /proc/uptime) timestamp at ENTRY of the production gate function; the gate is otherwise untouched.
    # The whole-invocation time also contains un-slowed, gate-independent work (bash start, sourcing the helper, two ssh-keygen runs,
    # intent/staging writes) that varies with runner load; the elapsed cap under test is the gate's own shared window, so the strict bound
    # is measured from gate entry (its readiness reads + the whole 1 s window + failure rollback) to helper return.
    GATE_MARK = ('eval "orig_$(declare -f topo_gate)"\n'
                 'topo_gate() { read -r __u _ < /proc/uptime; echo "$__u" > "$FAKE/gate.start"; orig_topo_gate "$@"; }\n')

    def test_mint_gate_enforces_elapsed_cap_and_rejects_late_success(self):
        gs = os.path.join(self.fake, "gate.start")
        if os.path.exists(gs):
            os.unlink(gs)
        r, total = self.timed(self.add("alice"), self.GATE_MARK + self.SLOW_WHOAMI)   # whoami would succeed, but only after 30 s > 1 s cap
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("validation failed within 1s", r.stderr)
        self.assertTrue(os.path.exists(gs), "the production gate was never entered: not cap coverage\n" + r.stderr)
        dt = self.end_boot - float(open(gs).read().strip())
        self.assertGreaterEqual(dt, 1.0, r.stderr)                            # the full shared one-second window really elapsed
        self.assertLess(dt, 2.8, f"gate-entry-to-return {dt:.3f}s (whole invocation {total:.3f}s)\n" + r.stderr)
        self.assertEqual(self.routes(), [])
        self.assertNotIn(TOKEN_MARK, r.stderr + r.stdout)
        self.no_slow_left()
        self.no_scratch()
        r = self.run_topo(self.add("alice"))                                # a later, unslowed invocation recovers
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_mint_ca_fetch_is_capped(self):
        r, dt = self.timed(self.add("alice"), self.SLOW_CA)
        self.assertNotEqual(r.returncode, 0)
        self.assertLess(dt, 2.8, r.stderr)
        self.assertEqual(self.routes(), [])
        self.no_slow_left()
        self.no_scratch()

    def no_live_if_entered(self):
        # The one-second shared window may expire before whoami is entered on a slow runner (Secret read + local preparation count against
        # it). Whether the probe was entered is NOT asserted here (see the dedicated exercise and the expiry-before-entry test); any child
        # that WAS recorded must still be non-live at the helper-return boundary, and the bystander must be untouched.
        if self.boundary is not None:
            self.assertEqual(self.judge(self.boundary, self.boundary_bystander), [])
        else:
            self.assertTrue(self.boundary_bystander)

    def test_delivered_identity_gate_one_second_window_refuses_fail_closed_and_retries_cleanly(self):
        self.start("alice")
        self.force_publish()
        r, dt = self.timed("topo_apply_all\n", self.SLOW_WHOAMI)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nothing published", r.stderr)                          # refused whether the window expired before or inside whoami
        self.assertIn("1s", r.stderr)
        self.assertLess(dt, 3.5, r.stderr)                                    # one clamped window, not iterations of full-length calls
        self.assertEqual(self.routes(), [])
        self.assertTrue(os.path.exists(self.sp("front", "dirty")))
        self.assertNotIn(TOKEN_MARK, r.stderr + r.stdout)
        self.no_live_if_entered()
        self.no_scratch()
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_delivered_whoami_slow_path_is_always_exercised_and_terminated_within_its_window(self):
        # Dedicated invocation: the window leaves ample setup margin (secret read + preparation) so the real slow whoami is ALWAYS entered.
        # Missing evidence is a failure here (judge reports it); nothing about the evidence requirement is relaxed.
        W = 8
        self.start("alice")
        self.force_publish()
        r, dt = self.timed("topo_apply_all\n", self.SLOW_WHOAMI, wait=str(W))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"not confirmed within {W}s", r.stderr)
        self.assertIn("nothing published", r.stderr)
        self.assertLess(dt, W + 2.5, r.stderr)                                # tight vs window; the child's natural life (30 s) is far beyond it
        self.assertGreaterEqual(dt, 1.0, r.stderr)                            # it genuinely waited on the slow call, not an instant refusal
        self.assertEqual(self.routes(), [])
        self.assertTrue(os.path.exists(self.sp("front", "dirty")))
        self.assertNotIn(TOKEN_MARK, r.stderr + r.stdout)
        self.no_slow_left()                                                   # requires recorded evidence AND a non-live owned child
        self.assertGreaterEqual(len(self.boundary), 1)
        self.no_scratch()
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_delivered_gate_window_expiring_before_whoami_entry_fails_closed_without_entering_probe(self):
        # Pre-call delay inside the shared window (delivered Secret read) longer than the one-second window: whoami must never be entered.
        delay = ('eval "orig_$(declare -f kc)"\n'
                 'kc() { case "$*" in "get secret hjb-cred-"*) sleep 1.6;; esac; orig_kc "$@"; }\n')
        self.start("alice")
        self.force_publish()
        r, dt = self.timed("topo_apply_all\n", delay + self.SLOW_WHOAMI)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nothing published", r.stderr)
        self.assertLess(dt, 4.5, r.stderr)
        self.assertEqual(self.routes(), [])
        self.assertTrue(os.path.exists(self.sp("front", "dirty")))
        self.assertNotIn(TOKEN_MARK, r.stderr + r.stdout)
        self.assertIsNone(self.boundary, "whoami was entered although the shared window had already expired")
        self.assertTrue(self.boundary_bystander)
        self.no_scratch()
        r = self.reconcile()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_delivered_secret_read_and_trusted_ca_fetch_are_capped(self):
        self.start("alice")
        for pre, want in ((self.SLOW_SECRET, "phase=secret"), (self.SLOW_CA, "trusted cluster CA unavailable")):
            with self.subTest(want):
                self.force_publish()
                r, dt = self.timed("topo_apply_all\n", pre)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(want, r.stderr)
                self.assertLess(dt, 3.5, r.stderr)
                self.assertEqual(self.routes(), [])
                self.assertNotIn(TOKEN_MARK, r.stderr + r.stdout)
                self.no_slow_left()
                self.no_scratch()
                self.assertEqual(self.reconcile().returncode, 0)

    def test_zero_wait_keeps_single_attempt_fixture_semantics(self):
        r = self.run_topo(self.add("alice"), HOSS_TOPO_VALIDATE_WAIT="0")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])


@unittest.skipUnless(shutil.which("bash") and shutil.which("timeout"), "bash and timeout required")
class ValidationCapProduction(unittest.TestCase):
    """The REAL production kc/uc (their own `timeout`) driven through vcap_call with an owned synthetic K3S executable. No kc/uc override,
    no PID walking. Evidence is per-fixture (pid files written by the stub), never a global pgrep. Fixture-level, not Flatcar."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-vcap-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fake, self.scr, self.bin = (os.path.join(self.t, n) for n in ("fake", "scr", "bin"))
        for d in (self.fake, self.scr, self.bin):
            os.makedirs(d)
        self.k3s = os.path.join(self.t, "k3s")
        open(self.k3s, "w").write('#!/bin/bash\necho $$ >> "$FAKE/stub.pids"\n'
                                  'case "${STUB_MODE:-ok}" in\n'
                                  '  ok) echo "OUT";;\n'
                                  '  slow) sleep 300 & echo $! >> "$FAKE/child.pids"; wait;;\n'
                                  'esac\n')
        os.chmod(self.k3s, 0o755)
        shim = os.path.join(self.bin, "timeout")
        open(shim, "w").write(f'#!/bin/bash\necho "$*" >> "$FAKE/timeout.log"\nexec {shutil.which("timeout")} "$@"\n')
        os.chmod(shim, 0o755)
        self.bystander = subprocess.Popen(["sleep", "300"])
        self.addCleanup(lambda: (self.bystander.kill(), self.bystander.wait()))

    def run_v(self, body, wait="1", k=None, mode="ok", timeout=60):
        env = dict(os.environ, FAKE=self.fake, STUB_MODE=mode, HOSS_K3S=self.k3s, HOSS_TOPO_STATE=os.path.join(self.t, "state"),
                   HOSS_JUMPBOX_ASSETS=HOST, HOSS_TOPO_SOURCE_ONLY="1", HOSS_TOPO_VALIDATE_WAIT=wait,
                   PATH=self.bin + os.pathsep + os.environ["PATH"])
        if k is not None:
            env["HOSS_KC_TIMEOUT"] = str(k)
        script = f'source "{TOPO}"\nUKC={self.t}/ukc\nvcap_begin "{self.scr}"\n' + body
        t0 = time.monotonic()
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=timeout)
        return r, time.monotonic() - t0

    def tlog(self):
        p = os.path.join(self.fake, "timeout.log")
        return [l.split() for l in open(p).read().splitlines()] if os.path.exists(p) else []

    def pids(self, name):
        p = os.path.join(self.fake, name)
        return [int(x) for x in open(p).read().split()] if os.path.exists(p) else []

    @staticmethod
    def alive(pid):
        try:
            return "Z" not in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
        except OSError:
            return False

    def gone(self, pid):
        end = time.time() + 5
        while time.time() < end:
            if not self.alive(pid):
                return True
            time.sleep(0.1)
        return False

    def left(self):
        """Scratch contents other than the monotonic state file (.clkstate is removed with the scratch dir by every production path)."""
        return [f for f in os.listdir(self.scr) if f != ".clkstate"]

    CLOCK = ('eval "$(declare -f vnow_ms | sed "1s/^vnow_ms/real_vnow_ms/")"\n'
             'vnow_ms() { if [ -e "$FAKE/down" ]; then echo "$VCLK_BAD"; else real_vnow_ms; fi; }\n')

    # Private uptime fixture: vup_read prints the next line of $FAKE/uptime (one reading per call; the last one repeats). No system time
    # is touched. Because vcap_now runs in command substitutions, the position is kept in a file.
    UP = ('vup_read() { local i=0 n; [ -e "$FAKE/up.pos" ] && i=$(<"$FAKE/up.pos"); n=$(wc -l < "$FAKE/uptime");\n'
          '  [ "$i" -lt "$n" ] || i=$((n-1)); echo $((i+1)) > "$FAKE/up.pos"; sed -n "$((i+1))p" "$FAKE/uptime"; }\n')

    def uptime(self, *lines):
        os.makedirs(self.fake, exist_ok=True)
        open(os.path.join(self.fake, "uptime"), "w").write("\n".join(lines) + "\n")
        if os.path.exists(os.path.join(self.fake, "up.pos")):
            os.unlink(os.path.join(self.fake, "up.pos"))

    def test_monotonic_clock_parsing_rejects_malformed_oversized_and_accepts_10ms(self):
        for line, want in (("100.00 50.00", "100000"), ("12345.67 8.90", "12345670"), ("0.01 0.00", "10")):
            self.uptime(line)
            r, _ = self.run_v(self.UP + 'vnow_ms; echo\n', wait="5")
            self.assertEqual(r.stdout.split()[0], want, (line, r.stdout, r.stderr))
        for bad in ("", "garbage", "100 50.00", "100.5 50.00", "-1.00 5.00", "1e3.00 5.00", "1234567890123.00 5.00",
                    "100.00", "100.00 5.00 extra", "9" * 80 + ".00 1.00"):
            self.uptime(bad)
            r, _ = self.run_v(self.UP + 'vnow_ms; echo\n', wait="5")
            self.assertEqual(r.stdout.split()[0], "9000000000000000", (bad, r.stdout))

    def test_backward_reading_after_begin_latches_and_recovery_cannot_revive_it(self):
        # begin at 100.00, wait=2; 101.50 accepted; then 100.50 (a regression) must refuse and STAY refused when readings recover
        self.uptime("100.00 1.00", "101.50 1.00", "100.50 1.00", "103.00 1.00")
        body = (self.UP + 'vcap_begin "' + self.scr + '"\n'
                'vcap_more; echo "m1=$?"\n'            # 101.50 < 102.00
                'vcap_more; echo "m2=$?"\n'            # 100.50: regression
                'vcap_more; echo "m3=$?"\n'            # 103.00: monotonic again, but latched
                'vcap_sleep; echo "s=$?"\n'
                'o=$(vcap_call kc get x); echo "call=$?"\n')
        r, dt = self.run_v(body, wait="2")
        self.assertEqual(r.returncode, 0, r.stderr)
        for want in ("m1=0", "m2=1", "m3=1", "call=124"):
            self.assertIn(want, r.stdout, r.stdout)
        self.assertEqual(self.pids("stub.pids"), [])

    def test_missing_state_after_begin_fails_closed_unlike_the_unstated_draft(self):
        # begin 100.00 wait=2 -> 101.50 accepted -> state vanishes -> 100.50 must NOT allow another attempt
        self.uptime("100.00 1.00", "101.50 1.00", "100.50 1.00")
        body = (self.UP + 'vcap_begin "' + self.scr + '"\n'
                'vcap_more; echo "m1=$?"\n'
                'rm -f "' + self.scr + '/.clkstate"\n'
                'vcap_more; echo "m2=$?"\n'
                'o=$(vcap_call kc get x); echo "call=$?"\n')
        r, _ = self.run_v(body, wait="2")
        self.assertIn("m1=0", r.stdout); self.assertIn("m2=1", r.stdout); self.assertIn("call=124", r.stdout)
        self.assertEqual(self.pids("stub.pids"), [])

    def test_corrupt_state_and_unwritable_state_fail_closed(self):
        self.uptime("100.00 1.00", "100.10 1.00")
        body = (self.UP + 'vcap_begin "' + self.scr + '"\nprintf "junk\\n" > "' + self.scr + '/.clkstate"\n'
                'vcap_more; echo "m=$?"\n')
        r, _ = self.run_v(body, wait="5")
        self.assertIn("m=1", r.stdout)

    def test_failure_persists_through_command_substitution_and_state_initialised_only_at_begin(self):
        self.uptime("100.00 1.00", "50.00 1.00", "100.20 1.00")
        body = (self.UP + 'vcap_begin "' + self.scr + '"\n'
                'o=$(vcap_now); echo "in=$?"\n'       # regression read inside $( ): variables are lost, the file latch is not
                'vcap_more; echo "m=$?"\n')
        r, _ = self.run_v(body, wait="5")
        self.assertIn("m=1", r.stdout)
        # state is initialised only by vcap_begin: without it vcap_now refuses instead of creating a baseline
        for f in os.listdir(self.scr):
            os.unlink(os.path.join(self.scr, f))
        self.uptime("100.00 1.00")
        r, _ = self.run_v(self.UP + 'rm -f "' + self.scr + '/.clkstate"; vcap_now >/dev/null; echo "now=$?"; ls -A "' + self.scr + '"\n', wait="5")
        self.assertIn("now=1", r.stdout)
        self.assertNotIn(".clkstate", r.stdout.replace(".clkstate.new", ""))

    def test_transient_clock_loss_latches_expiry_and_cannot_permit_a_retry(self):
        # local fixture only: the clock function is made unreadable via a flag file; system time is never touched
        body = (self.CLOCK +
                'vcap_more; echo "more0=$?"\n'
                'touch "$FAKE/down"; vcap_more; echo "more_down=$?"\n'
                'rm -f "$FAKE/down"\n'                                   # clock recovers: the window must stay expired
                'vcap_more; echo "more_after=$?"\n'
                'vcap_sleep; echo "sleep_rc=$?"\n'
                'o=$(vcap_call kc get x); echo "call_rc=$?"\n')
        r, dt = self.run_v(body, wait="30")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("more0=0", r.stdout)
        self.assertIn("more_down=1", r.stdout)
        self.assertIn("more_after=1", r.stdout)                         # recovery did not revive the deadline
        self.assertIn("call_rc=124", r.stdout)
        self.assertLess(dt, 5)                                          # no sleep through the original 30 s window
        self.assertEqual(self.pids("stub.pids"), [])                    # no attempt reached the production client after the loss
        # loss inside a command substitution (vcap_call) must also latch: variables would be lost there, the file latch is not
        for f in os.listdir(self.scr):
            os.unlink(os.path.join(self.scr, f))
        body = (self.CLOCK +
                'o=$(touch "$FAKE/down"; vcap_call kc get x; echo "in_rc=$?")\n'
                'rm -f "$FAKE/down"\n'
                'vcap_more; echo "more_after=$?"\n'
                'o=$(vcap_call kc get x); echo "call_after=$?"\n')
        r, dt = self.run_v(body, wait="30")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("more_after=1", r.stdout)
        self.assertIn("call_after=124", r.stdout)
        self.assertEqual(self.pids("stub.pids"), [])

    def test_clock_unreadable_at_begin_is_an_expired_window(self):
        os.makedirs(os.path.join(self.fake), exist_ok=True)
        open(os.path.join(self.fake, "down"), "w").close()
        body = (self.CLOCK + 'vcap_begin "' + self.scr + '"; vcap_more; echo "more=$?"\n'
                'rm -f "$FAKE/down"; vcap_more; echo "more_after=$?"\n')
        r, dt = self.run_v(body, wait="30")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("more=1", r.stdout)
        self.assertIn("more_after=1", r.stdout)

    def test_slow_call_is_bounded_owned_work_gone_bystander_untouched_no_leftovers(self):
        for fn in ("kc get x", "uc get nodes"):
            with self.subTest(fn):
                for f in os.listdir(self.fake):
                    os.unlink(os.path.join(self.fake, f))
                r, dt = self.run_v(f'out=$(vcap_call {fn}); echo "rc=$?"; echo "out=[$out]"\n', wait="1", mode="slow")
                self.assertIn("rc=124", r.stdout, r.stderr)
                self.assertIn("out=[]", r.stdout)
                self.assertLess(dt, 5, r.stderr)
                stub, child = self.pids("stub.pids"), self.pids("child.pids")
                self.assertEqual((len(stub), len(child)), (1, 1))
                for p in stub + child:
                    self.assertTrue(self.gone(p), f"owned process {p} survived")
                self.assertTrue(self.alive(self.bystander.pid), "unrelated process was affected")
                self.assertEqual(self.left(), [])

    def test_early_exit_returns_immediately_with_output_and_clean_scratch(self):
        r, dt = self.run_v('out=$(vcap_call kc get x); echo "rc=$? out=[$out]"\n', wait="30")
        self.assertIn("rc=0 out=[OUT]", r.stdout, r.stderr)
        self.assertLess(dt, 5)                                      # no mandatory polling delay, no waiting for the window
        self.assertEqual(self.left(), [])

    def test_per_call_limit_is_the_smaller_of_K_and_remaining_window_never_enlarged(self):
        # K=1 < window=6: both kc and uc through vcap_call must pass 1 (the regression passed 6)
        self.run_v('vcap_call kc get x >/dev/null; vcap_call uc get x >/dev/null\n', wait="6", k=1)
        self.assertEqual([float(c[c.index("-k") + 2]) for c in self.tlog()], [1.0, 1.0], self.tlog())
        # K=10 > window=4: first call gets 4; after a 2 s sleep the remaining window (about 2 s) is what the next call gets
        os.unlink(os.path.join(self.fake, "timeout.log"))
        self.run_v('vcap_call kc get x >/dev/null; sleep 2; vcap_call kc get x >/dev/null\n', wait="4", k=10)
        got = [float(c[c.index("-k") + 2]) for c in self.tlog()]
        self.assertTrue(3.8 <= got[0] <= 4.0, got)
        self.assertTrue(1.0 <= got[1] <= 2.1, got)
        self.assertTrue(all(g <= 10 for g in got))

    def test_fractional_K_is_preserved_for_both_wrappers_and_never_enlarged(self):
        for k, want in (("0.5", 0.5), ("0.1", 0.1), ("2.5", 2.5), ("1.", 1.0)):
            with self.subTest(k):
                if os.path.exists(os.path.join(self.fake, "timeout.log")):
                    os.unlink(os.path.join(self.fake, "timeout.log"))
                self.run_v('vcap_call kc get x >/dev/null; vcap_call uc get x >/dev/null\n', wait="6", k=k)
                self.assertEqual([float(c[c.index("-k") + 2]) for c in self.tlog()], [want, want], self.tlog())

    def test_remaining_window_below_K_is_what_the_call_gets_fractionally(self):
        self.run_v('sleep 0.6; vcap_call kc get x >/dev/null; vcap_call uc get x >/dev/null\n', wait="1", k=30)
        got = [float(c[c.index("-k") + 2]) for c in self.tlog()]
        self.assertEqual(len(got), 2)
        self.assertTrue(all(0 < g <= 0.4 for g in got), got)

    def test_invalid_K_is_rejected_before_the_call_runs_never_replaced(self):
        for k in ("bogus", "0", "-3", "1e2", "0.0", "."):
            with self.subTest(k):
                for f in os.listdir(self.fake):
                    os.unlink(os.path.join(self.fake, f))
                r, _ = self.run_v('out=$(vcap_call kc get x); echo "rc=$? out=[$out]"; out=$(vcap_call uc get x); echo "rc=$? out=[$out]"\n',
                                  wait="6", k=k)
                self.assertEqual(r.stdout.count("rc=1 out=[]"), 2, (r.stdout, r.stderr))
                self.assertIn("HOSS_KC_TIMEOUT", r.stderr)
                self.assertEqual(self.tlog(), [])                       # no call was made, nothing silently defaulted
                self.assertEqual(self.pids("stub.pids"), [])
                self.assertEqual(self.left(), [])

    def test_empty_K_means_the_documented_default_60_but_window_still_clamps(self):
        self.run_v('vcap_call kc get x >/dev/null\n', wait="6", k="")
        g = [float(c[c.index("-k") + 2]) for c in self.tlog()]
        self.assertTrue(len(g) == 1 and 5.8 <= g[0] <= 6.0, g)

    def test_retry_sleeps_and_total_elapsed_stay_inside_the_window(self):
        body = 'n=0; while vcap_more; do n=$((n+1)); vcap_sleep; done; echo "attempts=$n"\n'
        r, dt = self.run_v(body, wait="2")
        self.assertLess(dt, 4, r.stderr)
        self.assertGreaterEqual(dt, 1.5)

    def test_late_success_from_an_unbounded_call_is_rejected(self):
        # a call that ignores its limit entirely and succeeds after the deadline must still be rejected, with its output discarded
        r, dt = self.run_v('kc() { sleep 1.4; echo LATE; }\nout=$(vcap_call kc); echo "rc=$? out=[$out]"\n', wait="1")
        self.assertIn("rc=124 out=[]", r.stdout, r.stderr)
        self.assertEqual(self.left(), [])

    def test_zero_wait_is_a_single_unclamped_attempt(self):
        r, dt = self.run_v('out=$(vcap_call kc get x); echo "rc=$? out=[$out]"; vcap_more; echo "more=$?"\n', wait="0")
        self.assertIn("rc=0 out=[OUT]", r.stdout, r.stderr)
        self.assertIn("more=1", r.stdout)
        self.assertEqual(self.tlog()[0][self.tlog()[0].index("-k") + 2], "60")     # configured K untouched

    # --- one 10 ms tick reserved (uptime has 10 ms resolution): V_END = begin + wait - 10 ms; completion check stays inclusive ----------
    def _clear_fake(self):
        for f in os.listdir(self.fake):
            if f not in ("uptime", "up.pos"):
                os.unlink(os.path.join(self.fake, f))

    def test_boundary_finishes_100_99_accepted_101_00_and_101_01_rejected_with_limit_0990(self):
        for fin, rc, out in (("100.99", "0", "OUT"), ("101.00", "124", ""), ("101.01", "124", "")):
            with self.subTest(fin):
                self._clear_fake()
                for f in os.listdir(self.scr):
                    os.unlink(os.path.join(self.scr, f))
                # begin 100.00, pre-call 100.00, finish <fin>; synchronous stub; VALIDATE_WAIT=1
                self.uptime("100.00 1.00", "100.00 1.00", fin + " 1.00")
                r, _ = self.run_v(self.UP + 'vcap_begin "' + self.scr + '"\nout=$(vcap_call kc get x); echo "rc=$? out=[$out]"\n', wait="1")
                self.assertIn(f"rc={rc} out=[{out}]", r.stdout, (fin, r.stdout, r.stderr))
                lim = [c[c.index("-k") + 2] for c in self.tlog()]
                self.assertEqual(lim, ["0.990"], lim)                    # maximum initial limit is wait - one tick, never 1.000
                self.assertEqual(self.left(), [])                         # scratch removed on accept and on reject

    def test_last_tick_refuses_retry_and_sleep_and_call_while_one_tick_left_is_still_bounded(self):
        # begin 100.00; more@100.98 ok (10 ms left); sleep@100.98 (<=10 ms); call pre/finish @100.98 -> limit 0.010, in time;
        # more@100.99 refused; sleep@100.99 does not sleep; call@100.99 is refused before the production client runs
        self.uptime("100.00 1.00", "100.98 1.00", "100.98 1.00", "100.98 1.00", "100.98 1.00", "100.99 1.00", "100.99 1.00", "100.99 1.00")
        # Deterministic recorder scoped to this fixture shell: every `sleep` invocation is logged with its phase and exact argv, then
        # forwarded unchanged (args and status) to the real `command sleep`. No wall-clock (SECONDS) inference.
        rec = 'sleep() { echo "$PH $*" >> "$FAKE/sleep.log"; command sleep "$@"; }\n'
        body = (self.UP + rec + 'vcap_begin "' + self.scr + '"\n'
                'PH=one_tick_left\n'
                'vcap_more; echo "m1=$?"\n'
                'vcap_sleep; echo "s1=$?"\n'
                'out=$(vcap_call kc get x); echo "c1=$? out=[$out]"\n'
                'vcap_more; echo "m2=$?"\n'
                'PH=deadline\n'
                'vcap_sleep; echo "s2=$?"\n'
                'out=$(vcap_call kc get x); echo "c2=$? out=[$out]"\n')
        r, dt = self.run_v(body, wait="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        for want in ("m1=0", "s1=0", "c1=0 out=[OUT]", "m2=1", "s2=0", "c2=124 out=[]"):
            self.assertIn(want, r.stdout, (want, r.stdout))
        slp = os.path.join(self.fake, "sleep.log")
        calls = open(slp).read().splitlines() if os.path.exists(slp) else []
        self.assertEqual(calls, ["one_tick_left 0.010"], calls)           # exactly one 0.010 request; none at the deadline
        self.assertEqual([c[c.index("-k") + 2] for c in self.tlog()], ["0.010"])
        self.assertEqual(len(self.pids("stub.pids")), 1)                  # the refused call never started the client
        self.assertLess(dt, 5)

    def test_zero_wait_window_is_empty_not_negative_and_refuses_retry(self):
        self.uptime("100.00 1.00", "100.00 1.00", "100.00 1.00")
        r, _ = self.run_v(self.UP + 'vcap_begin "' + self.scr + '"\necho "end=$V_END cap=$V_CAP"\nvcap_more; echo "more=$?"\nvcap_sleep; echo "s=$?"\n', wait="0")
        self.assertIn("end=0 cap=0", r.stdout, r.stderr)
        self.assertIn("more=1", r.stdout)
        self.assertIn("s=0", r.stdout)

    # --- shared post-lock budget governs the validation retry loop (vcap_more / vcap_sleep), all five loops share these two helpers ---
    SREC = 'sleep() { echo "$*" >> "$FAKE/sleep.log"; command sleep "$@"; }\n'

    def sleeps(self):
        p = os.path.join(self.fake, "sleep.log")
        return open(p).read().splitlines() if os.path.exists(p) else []

    def shared(self, body, *up, wait="10"):
        self.uptime(*up)
        return self.run_v(self.UP + self.SREC + 'gdl_begin || exit 9\n' + 'vcap_begin "' + self.scr + '"\n' + body + 'rm -rf "$G_DIR"\n', wait=wait)

    def test_shared_trip_stops_retry_and_sleep_even_with_local_window_left(self):
        # probe shape: shared start 1000 s, local window starts 1864 s with 10 s; the shared usable end is 1870 s. A call that tripped the
        # shared budget (production kc/uc: refused/late) must end the loop: no sleep, no second attempt.
        r, _ = self.shared('vcap_more; echo "m0=$?"\ngdl_trip\nvcap_more; echo "m1=$?"\nvcap_sleep; echo "s=$?"\n'
                           'n=0; while vcap_more; do n=$((n+1)); vcap_sleep; done; echo "attempts=$n"\n',
                           "1000.00 1.00", "1864.00 1.00")
        self.assertEqual(r.returncode, 0, r.stderr)
        for want in ("m0=0", "m1=1", "s=0", "attempts=0"):
            self.assertIn(want, r.stdout, r.stdout)
        self.assertEqual(self.sleeps(), [])
        self.assertEqual(self.pids("stub.pids"), [])

    def test_trip_inside_a_subshell_is_seen_by_the_loop(self):
        r, _ = self.shared('n=0; while vcap_more; do n=$((n+1)); ( gdl_trip ); vcap_sleep; done; echo "attempts=$n"\n',
                           "1000.00 1.00", "1000.00 1.00")
        self.assertIn("attempts=1", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.sleeps(), [])

    def test_sleep_is_refused_when_no_call_could_follow_within_the_shared_usable_end(self):
        # local window has 10 s; shared usable end (ceiling - reserve - kill grace) is 1865 s, now 1864 s: a 1 s sleep leaves no call
        r, _ = self.shared('vcap_more; echo "m0=$?"\nvcap_sleep; echo "s=$?"\nvcap_more; echo "m1=$?"\n'
                           'out=$(vcap_call kc get x); echo "c=$? out=[$out]"\n', "1000.00 1.00", "1864.00 1.00")
        self.assertIn("m0=0", r.stdout, r.stderr)
        self.assertIn("m1=1", r.stdout)
        self.assertEqual(self.sleeps(), [])

    def test_in_budget_transient_recovery_still_sleeps_and_retries(self):
        r, _ = self.shared('vcap_more; echo "m0=$?"\nvcap_sleep; vcap_more; echo "m1=$?"\n', "1000.00 1.00", "1000.00 1.00")
        self.assertIn("m0=0", r.stdout, r.stderr)
        self.assertIn("m1=0", r.stdout)
        self.assertEqual(self.sleeps(), ["1.000"])

    def test_shared_clock_failure_stops_the_loop_without_resetting_budgets(self):
        r, _ = self.shared('touch "$G_DIR/.bad"\nvcap_more; echo "m=$?"\nvcap_sleep; echo "s=$?"\n', "1000.00 1.00", "1000.00 1.00")
        self.assertIn("m=1", r.stdout, r.stderr)
        self.assertEqual(self.sleeps(), [])

    def test_standalone_without_shared_budget_is_unchanged(self):
        self.uptime("100.00 1.00")
        r, _ = self.run_v(self.UP + self.SREC + 'vcap_begin "' + self.scr + '"\nvcap_more; echo "m=$?"\nvcap_sleep\n', wait="5")
        self.assertIn("m=0", r.stdout, r.stderr)
        self.assertEqual(self.sleeps(), ["1.000"])

    def test_window_end_is_begin_plus_wait_minus_one_tick(self):
        self.uptime("100.00 1.00")
        r, _ = self.run_v(self.UP + 'vcap_begin "' + self.scr + '"\necho "end=$V_END"\n', wait="1")
        self.assertIn("end=100990", r.stdout, r.stderr)
        self.uptime("12345.67 1.00")
        r, _ = self.run_v(self.UP + 'vcap_begin "' + self.scr + '"\necho "end=$V_END"\n', wait="60")
        self.assertIn("end=12405660", r.stdout, r.stderr)

    def test_no_pid_walking_or_numeric_signals_in_the_cap_helpers(self):
        s = open(TOPO).read()
        blk = s[s.index("declare -F vup_read"):s.index("# 0 = absent or exactly ours")]
        self.assertNotIn("EPOCHREALTIME", blk); self.assertNotIn("date +%s", blk)      # elapsed cap never reads wall time
        self.assertEqual(blk.count("/proc/"), 1); self.assertIn("/proc/uptime", blk)
        for bad in ("v_descendants", "kill -", "kill \"", "pgrep", "pkill", "sleep 0.05"):
            self.assertNotIn(bad, blk, bad)


@unittest.skipUnless(shutil.which("bash") and shutil.which("timeout") and shutil.which("flock"), "bash, timeout and flock required")
class PostLockDeadline(unittest.TestCase):
    """§6.1 shared post-lock ceiling, REAL production kc/uc wrappers (own `timeout`) against an owned synthetic K3S and a controlled
    monotonic clock: vup_read prints $FAKE/clock, and the stub advances it (one line of $FAKE/advq per call). No sleeping, no PID walking.
    Fixture-level evidence only (not Flatcar). Ceiling 900 s, reserve 30 s, kill grace 5 s => usable end = begin + 870 s."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-gdl-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fake, self.scr, self.bin = (os.path.join(self.t, n) for n in ("fake", "scr", "bin"))
        for d in (self.fake, self.scr, self.bin):
            os.makedirs(d)
        self.k3s = os.path.join(self.t, "k3s")
        open(self.k3s, "w").write('#!/bin/bash\necho $$ >> "$FAKE/stub.pids"\n'
                                  'if [ -s "$FAKE/advq" ]; then a=$(head -n1 "$FAKE/advq"); sed -i 1d "$FAKE/advq"; echo "$a 1.00" > "$FAKE/clock"; fi\n'
                                  'echo OUT\n[ -z "${STUB_RC:-}" ] || exit "$STUB_RC"\n')
        os.chmod(self.k3s, 0o755)
        shim = os.path.join(self.bin, "timeout")
        open(shim, "w").write(f'#!/bin/bash\necho "$*" >> "$FAKE/timeout.log"\nexec {shutil.which("timeout")} "$@"\n')
        os.chmod(shim, 0o755)
        self.clock("1000.00")

    def clock(self, v):
        open(os.path.join(self.fake, "clock"), "w").write(v + " 1.00\n")

    def adv(self, *vals):
        open(os.path.join(self.fake, "advq"), "w").write("\n".join(vals) + "\n")

    def run_g(self, body, k=None, rc=None):
        env = dict(os.environ, FAKE=self.fake, HOSS_K3S=self.k3s, HOSS_TOPO_STATE=os.path.join(self.t, "state"), HOSS_JUMPBOX_ASSETS=HOST,
                   HOSS_TOPO_SOURCE_ONLY="1", PATH=self.bin + os.pathsep + os.environ["PATH"])
        if k is not None:
            env["HOSS_KC_TIMEOUT"] = str(k)
        if rc is not None:
            env["STUB_RC"] = str(rc)
        script = ('source "%s"\nUKC=%s/ukc\nvup_read() { cat "$FAKE/clock"; }\n' % (TOPO, self.t)) + body
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)

    def calls(self):
        p = os.path.join(self.fake, "stub.pids")
        return len(open(p).read().split()) if os.path.exists(p) else 0

    def tlog(self):
        p = os.path.join(self.fake, "timeout.log")
        return [l.split() for l in open(p).read().splitlines()] if os.path.exists(p) else []

    def test_successive_kc_uc_share_one_ceiling_and_vcap_begin_does_not_renew_it(self):
        # begin 1000.00 -> usable end 1870.00. kc call advances to 1500, uc call to 1860; a fresh vcap window (60 s) must NOT renew it
        self.adv("1500.00", "1860.00", "1865.00")
        r = self.run_g('gdl_begin || exit 9\n'
                       'o=$(kc get a); echo "c1=$? $o"\n'
                       'o=$(uc get b); echo "c2=$? $o"\n'
                       'vcap_begin "%s"\n'
                       'o=$(vcap_call kc get c); echo "c3=$? $o"\n'
                       'o=$(kc get d); echo "c4=$? $o"\n' % self.scr)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("c1=0 OUT", r.stdout); self.assertIn("c2=0 OUT", r.stdout); self.assertIn("c3=0 OUT", r.stdout)
        self.assertIn("c4=124", r.stdout)                      # clock 1865: 1870 - 1865 - 5 s kill grace = 0 usable, refused
        self.assertEqual(self.calls(), 3)                      # the refused call never ran
        t = [x[2] for x in self.tlog()]
        self.assertEqual(t[0], "60.000")                       # plenty left: configured cap
        self.assertEqual(t[2], "5.000")                        # vcap window offers 60 s, the shared ceiling leaves 1870-1860-5 = 5 s

    # --- topo_locked reports success only inside the shared budget (real topo_locked, fake uptime, controlled local callback, no API call) ---
    def locked(self, reading, cb_rc=0, bad_state=False):
        scratch = os.path.join(self.t, "tmpd")
        os.makedirs(scratch, exist_ok=True)
        cb = 'cb() { %s echo "%s" > "$FAKE/clock"; return %d; }\n' % (
            'rm -f "$G_DIR/.gclk";' if bad_state else "", ("%s 1.00" % reading) if reading != "MALFORMED" else "garbage", cb_rc)
        body = ('export TMPDIR="%s"\nLOCK_WAIT=0\n' % scratch + cb +
                'topo_locked cb; echo "rc=$?"\n'
                'ok() { :; }\ntopo_locked ok; echo "second=$?"\n')    # lock must be released: a second entry (clock still late) gets the lock
        r = self.run_g(body)
        return r, scratch

    def test_locked_success_only_inside_the_shared_budget(self):
        r, scratch = self.locked("1001.00")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("rc=0", r.stdout)
        self.assertEqual(os.listdir(scratch), [])                    # G_DIR scratch removed
        self.assertEqual(self.calls(), 0)                            # no API call was needed to hit the check
        for late in ("1900.00", "1901.00", "999.00", "MALFORMED"):
            with self.subTest(late):
                self.clock("1000.00")
                r, scratch = self.locked(late)
                self.assertIn("rc=1", r.stdout, (late, r.stdout, r.stderr))
                self.assertNotIn("rc=0", r.stdout)
                self.assertIn("failing closed", r.stderr)
                self.assertEqual(os.listdir(scratch), [])
                self.assertIn("second=", r.stdout)                   # lock released (second entry acquired it; its own result is not the point)
                self.assertNotIn("could not acquire", r.stderr)

    def test_locked_lost_clock_state_and_prior_failure(self):
        self.clock("1000.00")
        r, scratch = self.locked("1001.00", bad_state=True)           # shared clock state lost at completion: refuse
        self.assertIn("rc=1", r.stdout, (r.stdout, r.stderr))
        self.assertEqual(os.listdir(scratch), [])
        for rc in (7, 1):                                             # a failing callback keeps its own status, even when also late
            for reading in ("1001.00", "1901.00"):
                self.clock("1000.00")
                r, scratch = self.locked(reading, cb_rc=rc)
                self.assertIn("rc=%d" % rc, r.stdout, (rc, reading, r.stdout, r.stderr))
                self.assertEqual(os.listdir(scratch), [])

    # --- polling loops share the same budget: no sleep/poll once it cannot cover another call (controlled clock, recording sleep shim) ---
    def sleeps(self):
        p = os.path.join(self.fake, "sleep.log")
        return len(open(p).read().split()) if os.path.exists(p) else 0

    def poll_run(self, body, clock_after_begin=None, wait="5"):
        sl = os.path.join(self.bin, "sleep")
        open(sl, "w").write('#!/bin/bash\necho "$*" >> "$FAKE/sleep.log"\n')
        os.chmod(sl, 0o755)
        pre = 'gdl_begin || exit 9\nWAIT=%s; READY_WAIT=%s\nident_field() { echo 20001; }\n' % (wait, wait)
        if clock_after_begin:
            pre += 'echo "%s 1.00" > "$FAKE/clock"\n' % clock_after_begin
        return self.run_g(pre + body)

    def test_late_readiness_across_two_identities_does_not_sleep_or_poll_again(self):
        # usable sleep end = 1870-30-5 = 1865.00; at 1864.50 a call still fits but a 1 s sleep does not
        r = self.poll_run('backend_ready a; echo "a=$?"\nbackend_ready b; echo "b=$?"\n[ -e "$G_DIR/.tripped" ] && echo tripped\n', "1864.50")
        self.assertIn("a=1", r.stdout, r.stderr); self.assertIn("b=1", r.stdout); self.assertIn("tripped", r.stdout)
        self.assertEqual(self.sleeps(), 0)
        self.assertEqual(self.calls(), 1)                      # only the first in-budget poll ran; the second identity polled nothing

    def test_exhausted_wait_gone_does_not_sleep(self):
        r = self.poll_run('wait_gone ns sel; echo "w=$?"\n', "1864.50")
        self.assertIn("w=1", r.stdout, r.stderr)
        self.assertEqual(self.sleeps(), 0)
        self.assertEqual(self.calls(), 1)

    def test_old_credential_rejection_loop_stops_at_budget(self):
        r = self.poll_run('VALIDATE_WAIT=5\nSCR=%s; UKC=%s/ukc\ntopo_write_kubeconfig() { : > "$1"; }\ntopo_tokenreview_rejected() { return 1; }\n'
                          'topo_old_rejected proof; echo "o=$?"\n' % (self.scr, self.t), "1864.50")
        self.assertIn("o=1", r.stdout, r.stderr)               # revocation not claimed
        self.assertEqual(self.sleeps(), 0)

    def test_unreadable_clock_stops_polling_without_sleeping(self):
        r = self.poll_run('rm -f "$FAKE/clock"\nbackend_ready a; echo "a=$?"\nwait_gone ns sel; echo "w=$?"\n')
        self.assertIn("a=1", r.stdout, r.stderr); self.assertIn("w=1", r.stdout)
        self.assertEqual(self.sleeps(), 0)

    def test_in_budget_transient_polling_still_retries(self):
        r = self.poll_run('backend_ready a; echo "a=$?"\n[ -e "$G_DIR/.tripped" ] && echo tripped || echo ok\n', wait="3")
        self.assertIn("a=1", r.stdout, r.stderr); self.assertIn("ok", r.stdout)
        self.assertEqual(self.sleeps(), 3)                     # ordinary retries are unchanged while the budget lasts
        self.assertEqual(self.calls(), 3)

    # --- validation retry loops (REAL topo_fetch_ca / topo_gate): a pause that itself trips the shared budget must stop the loop ----------
    CERT = "-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----"

    def val_stub(self):
        """k3s stub: counts calls per kind in $FAKE/n.<kind>; the first configmap / whoami call FAILS, later ones succeed."""
        open(self.k3s, "w").write(
            '#!/bin/bash\n'
            'a="$*"\n'
            'cnt() { echo x >> "$FAKE/n.$1"; wc -l < "$FAKE/n.$1"; }\n'
            'case "$a" in\n'
            '  *--raw*) exit 0;;\n'
            '  *configmap*) [ "$(cnt cm)" -gt 1 ] || exit 1; printf \'%b\\n\' "' + self.CERT + '"; exit 0;;\n'
            '  *whoami*) [ "$(cnt who)" -gt 1 ] || exit 1; echo "system:serviceaccount:hoss-backend:op-20001-e1"; exit 0;;\n'
            '  *nodes*) cnt nodes >/dev/null; echo "n1   Ready   <none>   1d   v1"; exit 0;;\n'
            'esac\nexit 0\n')
        os.chmod(self.k3s, 0o755)

    def ncalls(self, kind):
        p = os.path.join(self.fake, "n." + kind)
        return len(open(p).read().split()) if os.path.exists(p) else 0

    def val_run(self, fn, clock):
        self.val_stub()
        pre = 'VALIDATE_WAIT=10\nSCR=%s; UKC=%s/ukc; API_SERVER=https://x\n' % (self.scr, self.t)
        call = {"ca": 'topo_fetch_ca; echo "rc=$?"\n', "gate": 'topo_gate 20001 1; echo "rc=$?"\n'}[fn]
        return self.poll_run(pre + call + '[ -e "$G_DIR/.tripped" ] && echo tripped\n', clock)

    def test_validation_pause_that_trips_the_budget_stops_before_another_call(self):
        # usable sleep end 1865.00: at 1864.00 the first (failed) call fits but a 1 s pause does not
        for fn, kind in (("ca", "cm"), ("gate", "who")):
            with self.subTest(fn):
                shutil.rmtree(self.fake); os.makedirs(self.fake); self.clock("1000.00")
                r = self.val_run(fn, "1864.00")
                self.assertIn("rc=1", r.stdout, r.stdout + r.stderr)
                self.assertIn("tripped", r.stdout)
                self.assertEqual(self.ncalls(kind), 1)           # no post-trip validation call, no late success
                self.assertEqual(self.sleeps(), 0)

    def test_validation_in_budget_pause_still_retries_and_succeeds(self):
        for fn, kind in (("ca", "cm"), ("gate", "who")):
            with self.subTest(fn):
                shutil.rmtree(self.fake); os.makedirs(self.fake); self.clock("1000.00")
                r = self.val_run(fn, "1001.00")
                self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
                self.assertNotIn("tripped", r.stdout)
                self.assertEqual(self.ncalls(kind), 2)           # failed once, one pause, then the correct identity / Ready / CA
                self.assertEqual(self.sleeps(), 1)

    def test_tighter_phase_cap_is_preserved(self):
        r = self.run_g('gdl_begin || exit 9\no=$(kc get a); echo "c=$? $o"\n', k="3")
        self.assertIn("c=0 OUT", r.stdout, r.stderr)
        self.assertEqual(self.tlog()[0][2], "3.000")

    def test_late_success_is_rejected_and_output_discarded(self):
        self.adv("1875.00")                                    # the call "finishes" after the usable end
        r = self.run_g('gdl_begin || exit 9\no=$(kc get a); echo "c=$? [$o]"\nkc get b; echo "d=$?"\n')
        self.assertIn("c=124 []", r.stdout, r.stdout + r.stderr)
        self.assertIn("d=124", r.stdout)
        self.assertEqual(self.calls(), 1)

    def test_clock_regression_latches_even_if_the_clock_recovers(self):
        self.adv("900.00")                                     # goes backwards during the call
        r = self.run_g('gdl_begin || exit 9\no=$(kc get a); echo "c=$? [$o]"\n'
                       'echo "1100.00 1.00" > "$FAKE/clock"\nkc get b; echo "d=$?"\n')
        self.assertIn("c=124 []", r.stdout, r.stdout + r.stderr)
        self.assertIn("d=124", r.stdout)
        self.assertEqual(self.calls(), 1)

    def test_clock_loss_refuses_calls_and_unusable_clock_at_begin_refuses_to_start(self):
        r = self.run_g('gdl_begin || exit 9\nrm -f "$FAKE/clock"\nkc get a; echo "c=$?"\n')
        self.assertIn("c=124", r.stdout, r.stderr)
        self.assertEqual(self.calls(), 0)
        r = self.run_g('rm -f "$FAKE/clock"\ngdl_begin; echo "b=$?"\n')
        self.assertIn("b=1", r.stdout)

    def test_exhaustion_passes_through_pass_exit_keeps_intent_and_cleans_up(self):
        self.adv("1500.00", "1866.00")
        intent = os.path.join(self.t, "intent")
        # a pass that swallows kc failures and would otherwise return 0 must still exit non-zero; local intent is untouched
        body = ('f() { echo "$G_DIR" > "%s.dir"; kc get a >/dev/null; echo journaled > "%s"; kc get b >/dev/null; kc get c >/dev/null; return 0; }\n'
                'topo_locked f; echo "rc=$?"\n') % (intent, intent)
        r = self.run_g(body)
        self.assertIn("rc=1", r.stdout, r.stdout + r.stderr)
        self.assertEqual(open(intent).read().strip(), "journaled")
        self.assertEqual(self.calls(), 2)                      # third call refused: 1866 + 5 s grace is past the usable end
        self.assertFalse(os.path.exists(open(intent + ".dir").read().strip()), "deadline scratch dir leaked")

    def test_in_time_pass_keeps_status_and_stdout(self):
        r = self.run_g('f() { kc get a; return $?; }\ntopo_locked f; echo "rc=$?"\n', rc=3)
        self.assertIn("OUT", r.stdout)
        self.assertIn("rc=3", r.stdout)
        r = self.run_g('f() { kc get a; return 0; }\ntopo_locked f; echo "rc=$?"\n')
        self.assertIn("rc=0", r.stdout, r.stderr)

    def test_invalid_phase_cap_is_refused_not_defaulted(self):
        r = self.run_g('gdl_begin || exit 9\nkc get a; echo "c=$?"\n', k="abc")
        self.assertIn("c=1", r.stdout, r.stderr)
        self.assertEqual(self.calls(), 0)


class OwnedDrain(unittest.TestCase):
    """§6.1 dormant ownership primitive `topo_owned_op` under the REAL bounded lock (real flock contention between separate processes).
    Only the worker/verify callbacks are controlled fixtures (marker files); no manager, cluster, PID tracking. Written unrun by the agent."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-own-")
        self.procs = []
        self.addCleanup(self.cleanup)
        self.f = os.path.join(self.t, "f")
        self.state = os.path.join(self.t, "state")
        os.makedirs(self.f)

    def cleanup(self):
        # No group/PID signalling: release every controlled marker so each finite fixture loop ends, then wait/reap only the
        # subprocesses this test started. A still-unreaped direct child is killed via its own Popen handle only after a bounded wait.
        for n in os.listdir(self.f):
            if n.startswith(("hold-", "vhold-")):
                try:
                    os.unlink(os.path.join(self.f, n))
                except OSError:
                    pass
        for p in self.procs:
            if p.poll() is None:
                try:
                    p.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        shutil.rmtree(self.t, True)

    def script(self, tag, rc=0):
        """Callbacks: worker records start + fd-9 state, waits for $f/hold-<tag> to vanish, returns rc. verify records fd-9 state, waits
        for $f/vhold-<tag> to vanish, then proves empty only if $f/empty exists."""
        f = self.f
        return (
            'w() { echo started > "%(f)s/w-%(tag)s"; { : >&9; } 2>/dev/null && echo open > "%(f)s/wfd-%(tag)s" || echo closed > "%(f)s/wfd-%(tag)s";\n'
            '  for i in $(seq 1 200); do [ -e "%(f)s/hold-%(tag)s" ] || break; sleep 0.1; done; echo done > "%(f)s/wdone-%(tag)s"; return %(rc)d; }\n'
            'v() { { : >&9; } 2>/dev/null && echo open > "%(f)s/vfd-%(tag)s" || echo closed > "%(f)s/vfd-%(tag)s";\n'
            '  for i in $(seq 1 200); do [ -e "%(f)s/vhold-%(tag)s" ] || break; sleep 0.1; done; [ -e "%(f)s/empty" ]; }\n'
        ) % {"f": f, "tag": tag, "rc": rc}

    def env(self):
        return dict(os.environ, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=HOST, HOSS_TOPO_SOURCE_ONLY="1", TMPDIR=self.t)

    def body(self, tag, rc=0, wait=0, callbacks="w v"):
        return ('source "%s"\nLOCK_WAIT=%d\n' % (TOPO, wait) + self.script(tag, rc)
                + 'topo_locked topo_owned_op %s; echo "rc=$?"\n' % callbacks)

    def start(self, tag, **kw):
        p = subprocess.Popen(["bash", "-c", self.body(tag, **kw)], env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
        self.procs.append(p)
        return p

    def run_one(self, tag, **kw):
        return subprocess.run(["bash", "-c", self.body(tag, **kw)], env=self.env(), capture_output=True, text=True, timeout=60)

    def exists(self, n):
        return os.path.exists(os.path.join(self.f, n))

    def wait_for(self, n, to=20):
        end = time.time() + to
        while time.time() < end:
            if self.exists(n):
                return True
            time.sleep(0.1)
        return False

    def barrier(self):
        return os.path.exists(os.path.join(self.state, ".drain-pending"))

    def test_second_admission_refused_during_drain_after_worker_exit_then_clean_release(self):
        os.makedirs(self.state, exist_ok=True)
        intent = os.path.join(self.state, "intent-marker")
        open(intent, "w").write("keep\n")
        open(os.path.join(self.f, "vhold-A"), "w").close()      # verification of A is still draining after its worker exited
        a = self.start("A", rc=3)
        self.assertTrue(self.wait_for("wdone-A"))
        self.assertTrue(self.wait_for("vfd-A"))                 # owner is in the verify phase: worker already exited
        self.assertEqual(open(os.path.join(self.f, "wfd-A")).read().strip(), "closed")
        self.assertEqual(open(os.path.join(self.f, "vfd-A")).read().strip(), "closed")
        self.assertTrue(self.barrier())
        r = self.run_one("B")                                    # real lock contention, no waiting
        self.assertIn("rc=1", r.stdout, r.stdout + r.stderr)
        self.assertIn("could not acquire", r.stderr)
        self.assertFalse(self.exists("w-B"), "second admission ran while the first was still draining")
        open(os.path.join(self.f, "empty"), "w").close()
        os.unlink(os.path.join(self.f, "vhold-A"))
        out, err = a.communicate(timeout=30)
        self.assertIn("rc=3", out, out + err)                    # worker status preserved after positive proof
        self.assertFalse(self.barrier())
        r = self.run_one("C", rc=0)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertTrue(self.exists("w-C"))
        self.assertEqual(open(intent).read(), "keep\n")

    def test_missing_proof_keeps_barrier_and_refuses_later_admission(self):
        a = self.run_one("A")                                    # verify fails: no `empty` marker
        self.assertIn("rc=75", a.stdout, a.stdout + a.stderr)
        self.assertTrue(self.barrier())
        b = self.run_one("B")                                    # lock is free, barrier still refuses; worker never starts
        self.assertIn("rc=75", b.stdout, b.stdout + b.stderr)
        self.assertFalse(self.exists("w-B"))
        self.assertTrue(self.barrier())
        open(os.path.join(self.f, "empty"), "w").close()
        c = self.run_one("C")                                    # proof arrives: barrier cleared under lock, then C runs and is proven
        self.assertIn("rc=0", c.stdout, c.stdout + c.stderr)
        self.assertTrue(self.exists("w-C"))
        self.assertFalse(self.barrier())

    def run_raw(self, body, pre=""):
        script = ('source "%s"\nLOCK_WAIT=0\nvup_read() { cat "%s/clock"; }\n' % (TOPO, self.f)) + pre + body
        return subprocess.run(["bash", "-c", script], env=self.env(), capture_output=True, text=True, timeout=60)

    def count(self, n):
        p = os.path.join(self.f, n)
        return len(open(p).read().split()) if os.path.exists(p) else 0

    def test_interrupted_owner_with_live_helper_is_still_exclusive_via_barrier(self):
        # separately owned, finite helper: heartbeats into hb until hold-H is removed (<= 10 s)
        open(os.path.join(self.f, "hold-H"), "w").close()
        helper = subprocess.Popen(["bash", "-c", 'for i in $(seq 1 100); do [ -e "%s/hold-H" ] || break; echo $i >> "%s/hb"; sleep 0.1; done'
                                  % (self.f, self.f)])
        self.procs.append(helper)
        self.assertTrue(self.wait_for("hb"))
        self.clock("1000.00 1.00")
        # controlled verifier ends the lock subshell without any cleanup, after the worker returned
        r = self.run_raw(self.script("A") + 'v() { exit 70; }\ntopo_locked topo_owned_op w v; echo "rc=$?"\n')
        self.assertIn("rc=70", r.stdout, r.stdout + r.stderr)
        self.assertTrue(self.barrier())
        n1 = self.count("hb")
        end = time.time() + 10
        while self.count("hb") <= n1 and time.time() < end:
            time.sleep(0.1)
        self.assertGreater(self.count("hb"), n1, "helper not actually still active")
        self.assertIsNone(helper.poll())
        # lock is reacquirable (no 'could not acquire') yet admission is refused while the helper is live and unproven
        r = self.run_raw(self.script("B") + 'topo_locked topo_owned_op w v; echo "rc=$?"\n')
        self.assertNotIn("could not acquire", r.stderr)
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertFalse(self.exists("w-B"))
        self.assertTrue(self.barrier())
        # resolve: helper finishes (owned, reaped), proof becomes available, recovery is clean
        os.unlink(os.path.join(self.f, "hold-H"))
        helper.wait(timeout=30)
        n2 = self.count("hb")
        time.sleep(0.5)
        self.assertEqual(self.count("hb"), n2, "helper still active after release")
        open(os.path.join(self.f, "empty"), "w").close()
        r = self.run_raw(self.script("C") + 'topo_locked topo_owned_op w v; echo "rc=$?"\n')
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertTrue(self.exists("w-C"))
        self.assertFalse(self.barrier())

    # --- proofs only count inside the existing shared budget (fake uptime: begin 1000.00 => G_END 1900.00; boundary and later refuse) ---
    def clock(self, v):
        open(os.path.join(self.f, "clock"), "w").write(v + "\n")

    def verdict(self, mode):
        """verifier: records its run, perturbs the clock/budget per mode, then claims proof."""
        eff = {"late": 'echo "1901.00 1.00" > "{f}/clock"', "boundary": 'echo "1900.00 1.00" > "{f}/clock"',
               "ok": 'echo "1899.99 1.00" > "{f}/clock"', "malformed": 'echo garbage > "{f}/clock"',
               "regress": 'echo "999.00 1.00" > "{f}/clock"', "trip": ': > "$G_DIR/.tripped"'}[mode].format(f=self.f)
        return 'v() { echo ran >> "%s/vruns"; %s; return 0; }\n' % (self.f, eff)

    MODES = ("late", "boundary", "malformed", "regress", "trip")
    RUN = 'topo_locked topo_owned_op w v; echo "rc=$?"\n'

    def test_prior_proof_must_be_inside_budget_before_and_after(self):
        os.makedirs(self.state, exist_ok=True)
        for mode in self.MODES:
            with self.subTest(mode):
                self.clock("1000.00 1.00")
                for n in ("w-A", "vruns"):
                    if self.exists(n):
                        os.unlink(os.path.join(self.f, n))
                open(os.path.join(self.state, ".drain-pending"), "w").write("pending\n")
                r = self.run_raw(self.script("A") + self.verdict(mode) + self.RUN)
                self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
                self.assertTrue(self.barrier(), "barrier dropped on late/uncertain prior proof")
                self.assertFalse(self.exists("w-A"), "worker ran without a valid prior proof")
        # a budget-valid prior proof clears the barrier and the worker runs (final proof also valid)
        self.clock("1000.00 1.00")
        for n in ("w-A", "vruns"):
            if self.exists(n):
                os.unlink(os.path.join(self.f, n))
        open(os.path.join(self.state, ".drain-pending"), "w").write("pending\n")
        r = self.run_raw(self.script("A") + self.verdict("ok") + self.RUN)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertTrue(self.exists("w-A"))
        self.assertFalse(self.barrier())

    def test_final_proof_must_be_inside_budget_before_barrier_clears(self):
        for mode in self.MODES:
            with self.subTest(mode):
                self.clock("1000.00 1.00")
                shutil.rmtree(self.state, True)
                r = self.run_raw(self.script("A") + self.verdict(mode) + self.RUN)
                self.assertTrue(self.exists("w-A"))
                self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
                self.assertTrue(self.barrier(), "barrier cleared on late/uncertain final proof")
                os.unlink(os.path.join(self.f, "w-A"))

    def test_budget_invalid_after_persistence_prevents_dispatch_and_keeps_barrier(self):
        self.clock("1000.00 1.00")
        pre = 'sync() { echo "1901.00 1.00" > "%s/clock"; command sync; }\n' % self.f
        r = self.run_raw(self.script("A") + 'v() { echo ran >> "%s/vruns"; return 0; }\n' % self.f + self.RUN, pre=pre)
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertFalse(self.exists("w-A"), "worker dispatched with an exhausted budget")
        self.assertTrue(self.barrier())

    def test_failed_worker_with_proof_keeps_status_and_releases(self):
        open(os.path.join(self.f, "empty"), "w").close()
        r = self.run_one("A", rc=7)
        self.assertIn("rc=7", r.stdout, r.stdout + r.stderr)
        self.assertFalse(self.barrier())

    def test_callbacks_must_be_defined_functions_and_run_under_the_lock(self):
        for cbs in ("id v", "w id", "w nosuchfn", "'w;id' v", "w"):
            r = self.run_one("X", callbacks=cbs)
            self.assertNotIn("rc=0", r.stdout, cbs)
            self.assertFalse(self.exists("w-X"), cbs)
        # called directly, without topo_locked: no lock held, no budget => refused, worker never runs
        r = subprocess.run(["bash", "-c", 'source "%s"\nmkdir -p "$HOSS_TOPO_STATE"\n%s topo_owned_op w v; echo "rc=$?"\n' % (TOPO, self.script("Y"))],
                           env=self.env(), capture_output=True, text=True, timeout=60)
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertFalse(self.exists("w-Y"))

    def test_symlinked_barrier_refused(self):
        os.makedirs(self.state, exist_ok=True)
        os.symlink(os.path.join(self.t, "elsewhere"), os.path.join(self.state, ".drain-pending"))
        r = self.run_one("A")
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertFalse(self.exists("w-A"))

    def test_not_wired_into_any_entry_point(self):
        s = open(TOPO).read()
        tail = s[s.index('case "${1:-}" in'):]
        self.assertNotIn("topo_owned_op", tail)


MGR_FAKE = r'''
topo_mgr() {
  local F=@F@ unit mode
  case $1 in
    run)
      unit=$2; shift 4
      echo "$unit" >> "$F/requests"
      case "$(cat "$F/runmode" 2>/dev/null)" in
        delay) printf '%s\0' "$@" > "$F/queued.argv"; return 124;;
        live) printf '%s\0' "$@" > "$F/queued.argv"; echo "$unit" > "$F/live"; return 124;;
        *) "$@"; return $?;;
      esac;;
    show)
      unit=$2; mode=$(cat "$F/showmode" 2>/dev/null); id=${unit#hoss-topo-op-}; id=${id%.service}
      echo "$unit" >> "$F/shows"
      case $mode in
        timeout) return 124;;
        garbage) echo nonsense; return 0;;
        dup) printf 'Id=%s\nId=%s\nLoadState=not-found\nActiveState=inactive\n' "$unit" "$unit"; return 0;;
        wrongop) printf 'Id=%s\nLoadState=loaded\nActiveState=inactive\nDescription=hoss-topo-op 000000000000000000000000\n' "$unit"; return 0;;
        wrongid) printf 'Id=hoss-topo-op-000000000000000000000000.service\nLoadState=not-found\nActiveState=inactive\nDescription=x\n'; return 0;;
        active) printf 'Id=%s\nLoadState=loaded\nActiveState=active\nDescription=hoss-topo-op %s\n' "$unit" "$id"; return 0;;
        late) echo "1901.00 1.00" > "$F/clock";;
      esac
      if [ -e "$F/live" ] && [ "$(cat "$F/live")" = "$unit" ]; then
        printf 'Id=%s\nLoadState=loaded\nActiveState=active\nDescription=hoss-topo-op %s\n' "$unit" "$id"; return 0
      fi
      printf 'Id=%s\nLoadState=not-found\nActiveState=inactive\nDescription=%s\n' "$unit" "$unit";;
    *) return 64;;
  esac
}
'''


class MgrAdapter(unittest.TestCase):
    """§6.1b dormant systemd-manager adapter over topo_owned_op, with an ISOLATED FAKE manager (shell function; files under $f). No real
    systemctl/systemd-run, no CLI wiring. Written unrun by the agent."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-mgr-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.f, self.state = os.path.join(self.t, "f"), os.path.join(self.t, "state")
        os.makedirs(self.f)
        self.clock("1000.00 1.00")

    def clock(self, v):
        open(os.path.join(self.f, "clock"), "w").write(v + "\n")

    def mode(self, name, v):
        open(os.path.join(self.f, name), "w").write(v + "\n")

    def env(self):
        return dict(os.environ, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=getattr(self, "assets", HOST), HOSS_TOPO_SOURCE_ONLY="1", TMPDIR=self.t)

    def go(self, tail="topo_locked topo_mgr_op", pre=""):
        script = ('source "%s"\nLOCK_WAIT=0\nvup_read() { cat "%s/clock"; }\n' % (TOPO, self.f)) + MGR_FAKE.replace("@F@", self.f) + pre \
                 + tail + '; echo "rc=$?"\n'
        return subprocess.run(["bash", "-c", script], env=self.env(), capture_output=True, text=True, timeout=120)

    def die_after_worker(self):
        """Owner loss: the real worker runs, then the owner ends without any cleanup or proof (as in OwnedDrain)."""
        return self.go("topo_locked topo_owned_op topo_mgr_worker vdie topo_mgr_prepare", pre="vdie() { exit 70; }\n")

    def p(self, *a):
        return os.path.join(self.state, *a)

    def rec(self):
        return open(self.p(".mgr-op")).read().split() if os.path.exists(self.p(".mgr-op")) else None

    def barrier(self):
        return os.path.exists(self.p(".drain-pending"))

    def n(self, name):
        p = os.path.join(self.f, name)
        return len(open(p).read().split()) if os.path.exists(p) else 0

    def payload(self):
        return open(self.p(".mgr-payload-log")).read().split() if os.path.exists(self.p(".mgr-payload-log")) else []

    def deliver(self):
        """The delayed request finally reaches the manager and starts the fixed workload (real script, real sourcing)."""
        argv = open(os.path.join(self.f, "queued.argv"), "rb").read().split(b"\0")[:-1]
        r = subprocess.run([a.decode() for a in argv], env=self.env(), capture_output=True, text=True, timeout=60)
        return r

    def delayed_owner_loss(self):
        self.mode("runmode", "delay")
        r = self.die_after_worker()
        self.assertIn("rc=70", r.stdout, r.stdout + r.stderr)
        rec = self.rec()
        self.assertEqual(rec[2], "submitting")
        self.assertTrue(self.barrier())
        self.mode("runmode", "direct")
        return rec[1]

    def test_normal_operation_runs_once_and_releases_after_positive_proof(self):
        r = self.go()
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(len(self.payload()), 1)
        self.assertEqual(self.n("requests"), 1)
        self.assertIsNone(self.rec())
        self.assertFalse(self.barrier())
        self.assertEqual([x for x in os.listdir(self.state) if x.startswith(".mgr-settled")], [])

    # --- staged public seed validation inside the fixed workload (real topo_seed_scan; no consumption, no onboarding) ---------------------
    SKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPLzMl6GF7GSW1ixJqOSpo/bqE+Y6/kTfNQyZ293OvI hoss-adapter-test"
    SKEY2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFlFklQpXTPR4oxorRDZ3CIPrO+af545dLgC5tJGpu0X hoss-second-test"   # distinct valid second entry

    def stage(self, name="adaptertest", content=None, mode=0o600):
        os.makedirs(self.state, mode=0o700, exist_ok=True)
        d = self.p("seed", name)
        os.makedirs(d, mode=0o700)
        if content is not None:
            with open(os.path.join(d, "authorized_keys"), "w") as fh:
                fh.write(content)
            os.chmod(os.path.join(d, "authorized_keys"), mode)
        return d

    def tree(self):
        out = []
        for root, dirs, files in os.walk(self.p("seed")):
            out += [os.path.relpath(os.path.join(root, x), self.p("seed")) for x in dirs + files]
        return sorted(out)

    def snapshot(self):
        return {r: open(self.p("seed", r), "rb").read() for r in self.tree() if os.path.isfile(self.p("seed", r))}

    def assert_refused_clean(self, before):
        r = self.go()
        self.assertRegex(r.stdout, r"rc=[1-9]", r.stdout + r.stderr)   # refused payload => the operation never reports success
        self.assertEqual(self.payload(), [], "success logged despite a refused seed")
        self.assertEqual(self.snapshot(), before, "refused input was modified or consumed")
        self.assertEqual([x for x in os.listdir(self.state) if x.startswith(".tmp")], [], "scan scratch left behind")
        self.assertNotIn(self.SKEY.split()[1], r.stdout + r.stderr, "key material logged")

    def test_seed_absent_is_unchanged_control(self):
        r = self.go()
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(len(self.payload()), 1)
        self.assertFalse(os.path.exists(self.p("seed")))

    # --- local candidate uid selection in an isolated scratch ledger (candidate, never a reservation) ---------------------------------------
    def fn(self, body):
        script = 'source "%s"\n' % TOPO + MGR_FAKE.replace("@F@", self.f) + body
        return subprocess.run(["bash", "-c", script], env=self.env(), capture_output=True, text=True, timeout=120)

    def scratch(self, nextuid=None, raw=None):
        d = os.path.join(self.t, "scr")
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d, mode=0o700)
        if nextuid is not None or raw is not None:
            r = self.fn('TOPO_STATE="%s"; topo_ledger_init' % d)
            self.assertEqual(r.returncode, 0, r.stderr)
            open(os.path.join(d, "next-uid"), "w").write(raw if raw is not None else "%s\n" % nextuid)
        return d

    def select(self, d, name="adaptertest"):
        return self.fn('topo_mgr_uid_select "%s" %s; echo "rc=$?"' % (d, name))

    def test_selection_fresh_ledger_gives_first_candidate_without_reserving(self):
        d = self.scratch()
        r = self.select(d)
        self.assertEqual(r.stdout.split(), ["20001", "rc=0"], r.stdout + r.stderr)
        self.assertEqual(os.listdir(os.path.join(d, "ident")), [])        # candidate only: no identity, pending or aborted record
        self.assertEqual(os.listdir(os.path.join(d, "pending")) + os.listdir(os.path.join(d, "aborted")), [])

    def test_valid_higher_next_uid_drives_pod_identity_and_home_claim(self):
        d = self.scratch(nextuid=20457)
        r = self.select(d)
        self.assertEqual(r.stdout.split(), ["20457", "rc=0"], r.stdout + r.stderr)
        g = "0123456789abcdef01234567"
        r = self.fn('topo_mgr_render_check adaptertest 20457 %s; echo "rc=$?"' % g)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        r = self.fn('topo_render_doc Pod adaptertest 20457 %s' % g)
        self.assertIn("name: hjb-adaptertest-20457", r.stdout)
        self.assertIn("claimName: hjb-home-20457", r.stdout)
        self.assertNotIn("20001", r.stdout)
        # a render that does not carry the selected identity is refused
        r = self.fn('topo_render_doc() { echo "kind: Pod"; }; topo_mgr_render_check adaptertest 20457 %s; echo "rc=$?"' % g)
        self.assertIn("rc=1", r.stdout)

    def test_malformed_or_ambiguous_or_reserved_selection_refuses(self):
        d = self.scratch()
        open(os.path.join(d, "ledger.version"), "w").write("bogus\n")
        self.assertIn("rc=1", self.select(d).stdout)
        d = self.scratch(raw="not-a-number\n")             # corrupt counter is repaired upward from the ledger, never trusted
        r = self.select(d)
        self.assertEqual(r.stdout.split(), ["20001", "rc=0"], r.stdout + r.stderr)
        d = self.scratch(nextuid=65534)                      # reserved uid is never a candidate
        r = self.select(d)
        self.assertNotIn("65534", r.stdout)
        d = self.scratch(nextuid=20003)
        os.makedirs(os.path.join(d, "ident", "stale"))       # unmarked record in the ledger => unusable ledger
        open(os.path.join(d, "ident", "stale", "uid"), "w").write("20003\n")
        self.assertIn("rc=1", self.select(d).stdout)
        d = self.scratch(nextuid=20003)
        r = self.fn('topo_next_uid() { printf "20003\\n20004\\n"; }; topo_mgr_uid_select "%s" adaptertest; echo "rc=$?"' % d)   # ambiguous answer
        self.assertIn("rc=1", r.stdout)
        r = self.fn('topo_uid_reserved() { return 1; }; topo_mgr_uid_select "%s" adaptertest; echo "rc=$?"' % self.scratch())   # reserved
        self.assertIn("rc=1", r.stdout)
        r = self.fn('topo_uid_reserved() { return 2; }; topo_mgr_uid_select "%s" adaptertest; echo "rc=$?"' % self.scratch())   # unusable
        self.assertIn("rc=1", r.stdout)
        r = self.select(self.scratch(), name="root")        # invalid/reserved identity name
        self.assertIn("rc=1", r.stdout)
        self.assertIn("rc=1", self.select(os.path.join(self.t, "absent")).stdout)

    # --- A0 pending-add exclusion proof in the scratch ledger (real pend_write + reopen/compare; nothing leaves the scratch) ---------------
    GEN = "0123456789abcdef01234567"

    def keyfile(self):
        p = os.path.join(self.t, "seedkeys")
        open(p, "w").write(self.SKEY + "\n")
        return p

    def exclude(self, d, pre="", uid="20001", name="adaptertest"):
        return self.fn('%s\ntopo_mgr_pend_exclude "%s" %s "%s" %s %s; echo "rc=$?"' % (pre, d, name, self.keyfile(), uid, self.GEN))

    def test_pend_exclude_positive_proves_record_and_leaves_counter_untouched(self):
        d = self.scratch()
        r = self.exclude(d)
        self.assertEqual(r.stdout.split(), ["rc=0"], r.stdout + r.stderr)
        self.assertFalse(os.path.exists(os.path.join(d, "next-uid")))
        rec = open(os.path.join(d, "pending", "adaptertest.add")).read()
        self.assertIn("uid=20001\n", rec); self.assertIn("seed_src=adaptertest\n", rec); self.assertIn("phase=A0\n", rec)
        self.assertNotIn(self.SKEY.split()[1], r.stdout + r.stderr)

    def test_pend_exclude_refuses_write_failure_mismatch_ambiguity_reuse(self):
        cases = {
            "write-failure": 'pend_write() { return 1; }',
            "mismatched-record": 'pend_write() { printf "ledger=x\\nop=y\\nname=n\\nuid=20002\\ngen=g\\nkeysha=k\\nphase=A0\\n" > "$TOPO_STATE/pending/$1.add"; }',
            "wrong-phase": 'pend_write() { PEND_EXTRA=$PEND_EXTRA command pend_write "$1" "$2" "$3" "$4" "$5" "$6" A5; }',
            "not-occupied": 'topo_uid_reserved() { return 0; }',
            "ambiguous-status": 'topo_uid_reserved() { return 2; }',
            "next-not-higher": 'topo_next_uid() { echo 20001; }',
            "next-ambiguous": 'topo_next_uid() { printf "20002\\n20003\\n"; }',
            "counter-touched": 'topo_next_uid() { echo 20002 > "$TOPO_STATE/next-uid"; echo 20002; }',
        }
        for label, pre in cases.items():
            with self.subTest(label):
                if label == "wrong-phase":
                    pre = 'eval "$(declare -f pend_write | sed "1s/pend_write/real_pend_write/")"\n' + pre.replace("command pend_write", "real_pend_write")
                r = self.exclude(self.scratch(), pre)
                self.assertIn("rc=1", r.stdout, (label, r.stdout, r.stderr))
        r = self.fn('topo_mgr_pend_exclude "%s" adaptertest "%s" 20001 %s; echo "rc=$?"' % (self.scratch(nextuid=20005), self.keyfile(), self.GEN))
        self.assertIn("rc=1", r.stdout)     # a counter that already exists is never accepted as "untouched"

    def test_payload_refuses_and_never_renders_or_succeeds_on_exclusion_failure(self):
        for label, pre in (("write", "pend_write() { return 1; }"), ("status", "topo_uid_reserved() { return 2; }"),
                           ("mismatch", "topo_mgr_pend_exclude() { return 1; }")):
            with self.subTest(label):
                shutil.rmtree(self.state, ignore_errors=True)
                self.stage(content=self.SKEY + "\n")
                before = self.snapshot()
                script = ('source "%s"\n' % TOPO + MGR_FAKE.replace("@F@", self.f) + pre +
                          '\ntopo_mgr_render_check() { echo RENDERED; return 0; }\ntopo_mgr_payload 0123456789abcdef01234567; echo "rc=$?"')
                r = subprocess.run(["bash", "-c", script], env=self.env(), capture_output=True, text=True, timeout=120)
                self.assertIn("rc=1", r.stdout, r.stdout + r.stderr)
                self.assertNotIn("RENDERED", r.stdout)
                self.assertEqual(self.payload(), [])
                self.assertEqual(self.snapshot(), before)
                self.assertEqual([x for x in os.listdir(self.state) if x.startswith(".tmp")], [])

    def test_payload_cleanup_refusal_blocks_render_and_success(self):
        self.stage(content=self.SKEY + "\n")
        script = ('source "%s"\n' % TOPO + MGR_FAKE.replace("@F@", self.f) +
                  '\nrm() { return 0; }\ntopo_mgr_render_check() { echo RENDERED; return 0; }\ntopo_mgr_payload 0123456789abcdef01234567; echo "rc=$?"')
        r = subprocess.run(["bash", "-c", script], env=self.env(), capture_output=True, text=True, timeout=120)
        self.assertIn("rc=1", r.stdout, r.stdout + r.stderr)
        self.assertNotIn("RENDERED", r.stdout)
        self.assertEqual(self.payload(), [])
        shutil.rmtree(self.state, ignore_errors=True)

    def test_selection_has_no_override_and_never_touches_default_state(self):
        self.stage(content=self.SKEY + "\n")
        before = self.snapshot()
        env = dict(self.env(), HOSS_TOPO_UID="29999", HOSS_UID="29999", HOSS_TOPO_NEXT_UID="29999")
        script = 'source "%s"\n' % TOPO + MGR_FAKE.replace("@F@", self.f) + 'LOCK_WAIT=0\nvup_read() { cat "%s/clock"; }\ntopo_locked topo_mgr_op; echo "rc=$?"' % self.f
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=120)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(sorted(os.listdir(self.state)), [".lock", ".mgr-payload-log", "seed"])   # no ledger in the default state; scratch gone
        for n in ("ident", "pending", "aborted", "next-uid", "ledger.id", "ledger.version"):
            self.assertFalse(os.path.exists(self.p(n)), n)

    def test_one_valid_seed_runs_once_unchanged_without_consumption_or_residue(self):
        self.stage(content=self.SKEY + "\n")
        before = self.snapshot()
        r = self.go()
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(len(self.payload()), 1)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.tree(), ["adaptertest", "adaptertest/authorized_keys"])
        self.assertEqual(sorted(os.listdir(self.state)), [".lock", ".mgr-payload-log", "seed"])      # nothing consumed, issued or left over
        self.assertNotIn(self.SKEY.split()[1], r.stdout + r.stderr)
        self.assertFalse(os.path.exists(self.p("seed.consumed")))
        self.assertFalse(os.path.exists(self.p("ident")))

    # --- render-only canonical backend Pod check driven by the scanned identity (real installed-shape template; nothing applied) ---------
    def test_real_template_pod_render_for_scanned_and_alternate_names_leaves_no_residue(self):
        for name in ("adaptertest", "other-name"):
            with self.subTest(name):
                shutil.rmtree(self.state, ignore_errors=True)
                self.stage(name=name, content=self.SKEY + "\n")
                before = self.snapshot()
                r = self.go()
                self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
                self.assertEqual(len(self.payload()), 1)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(sorted(os.listdir(self.state)), [".lock", ".mgr-payload-log", "seed"])
                out = r.stdout + r.stderr
                for leak in ("kind: Pod", "claimName", "HOSS_GEN", self.SKEY.split()[1]):
                    self.assertNotIn(leak, out)

    def broken_assets(self, mutate):
        a = os.path.join(self.t, "assets")
        shutil.rmtree(a, ignore_errors=True)
        os.makedirs(a)
        if mutate is not None:
            txt = open(os.path.join(HOST, "backend.yaml.tmpl")).read()
            open(os.path.join(a, "backend.yaml.tmpl"), "w").write(mutate(txt))
        self.assets = a

    def test_missing_or_mismatched_template_refuses_before_success_log(self):
        cases = {
            "missing": None,
            "empty": lambda t: "",
            "wrong-claim": lambda t: t.replace("claimName: hjb-home-@UID@", "claimName: hjb-home-99999"),
            "no-generation-label": lambda t: t.replace('    hoss.dev/generation: "@GEN@"\n', ""),
            "wrong-env-uid": lambda t: t.replace('{name: HOSS_UID, value: "@UID@"}', '{name: HOSS_UID, value: "20002"}'),
            "no-pod": lambda t: t.replace("kind: Pod", "kind: Other"),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                shutil.rmtree(self.state, ignore_errors=True)
                self.stage(content=self.SKEY + "\n")
                before = self.snapshot()
                self.broken_assets(mutate)
                self.assert_refused_clean(before)
        del self.assets

    def test_malformed_empty_symlink_and_ambiguous_seeds_refuse_without_success_log(self):
        cases = {}
        def mk(label, fn):
            cases[label] = fn
        mk("bad-key", lambda: self.stage(content='command="x" ' + self.SKEY + "\n"))
        mk("empty-file", lambda: self.stage(content=""))
        mk("garbage", lambda: self.stage(content="not a key\n"))
        mk("empty-dir", lambda: self.stage())
        mk("bad-name", lambda: self.stage(name="Bad_Name", content=self.SKEY + "\n"))
        mk("reserved-name", lambda: self.stage(name="root", content=self.SKEY + "\n"))
        def two():
            self.stage(content=self.SKEY + "\n"); self.stage(name="second", content=self.SKEY2 + "\n")
        mk("two-entries", two)
        def extra():
            d = self.stage(content=self.SKEY + "\n"); open(os.path.join(d, "extra"), "w").write("x")
        mk("extra-file", extra)
        def linkfile():
            d = self.stage(); real = os.path.join(self.t, "real"); open(real, "w").write(self.SKEY + "\n")
            os.symlink(real, os.path.join(d, "authorized_keys"))
        mk("symlinked-keyfile", linkfile)
        def linkdir():
            os.makedirs(self.state, mode=0o700, exist_ok=True); tgt = os.path.join(self.t, "elsewhere"); os.makedirs(tgt)
            os.symlink(tgt, self.p("seed", ))
        mk("symlinked-seed-dir", linkdir)
        def nonempty_junk():
            os.makedirs(self.state, mode=0o700, exist_ok=True); os.makedirs(self.p("seed")); open(self.p("seed", "stray"), "w").write("x")
        mk("stray-file", nonempty_junk)
        for label, fn in cases.items():
            with self.subTest(label):
                shutil.rmtree(self.state, ignore_errors=True)
                shutil.rmtree(os.path.join(self.t, "elsewhere"), ignore_errors=True)
                fn()
                before = self.snapshot() if os.path.isdir(self.p("seed")) and not os.path.islink(self.p("seed")) else {}
                self.assert_refused_clean(before)

    def test_seed_directory_present_but_empty_refuses(self):
        os.makedirs(self.p("seed"), mode=0o700)
        self.assert_refused_clean({})

    def test_interrupted_entry_with_marker_is_not_accepted_by_the_payload(self):
        # an interrupted retirement (empty entry + consumption marker) is tolerated by the scan itself, but the fixed payload requires none
        d = self.stage(content=self.SKEY + "\n")
        os.unlink(os.path.join(d, "authorized_keys"))
        os.makedirs(self.p("seed.consumed"))
        open(self.p("seed.consumed", "adaptertest"), "w").write("x\n")
        self.assert_refused_clean({})

    def test_interrupted_owner_and_delayed_submission_stay_closed_until_settled_then_inert(self):
        old = self.delayed_owner_loss()
        for _ in range(2):                                   # unit absent, delayed request outstanding: absence is NOT proof
            r = self.go()
            self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
            self.assertEqual(self.n("requests"), 1, "a second operation was submitted while the first was unsettled")
            self.assertEqual(self.payload(), [])
            self.assertEqual(self.rec(), ["v1", old, "revoked"])      # intent retained, fenced
            self.assertTrue(self.barrier())
        d = self.deliver()                                    # late dispatch lands after the fence
        self.assertEqual(d.returncode, 0, d.stderr)
        self.assertEqual(self.payload(), [], "late dispatch did work after the fence")
        self.assertEqual(open(self.p(".mgr-settled-" + old)).read().split(), ["v1", old, "inert"])
        r = self.go()                                         # confirmed recovery, then the new operation runs
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 2)
        self.assertEqual(len(self.payload()), 1)
        self.assertNotIn(old, self.payload())
        self.assertIsNone(self.rec())
        self.assertFalse(self.barrier())
        self.deliver()                                        # replay of the old request after clearance: record is gone/other => inert
        self.assertEqual(len(self.payload()), 1)

    def test_settlement_precedes_the_terminal_manager_observation(self):
        old = self.delayed_owner_loss()
        # unsettled: the manager must not even be read (a read taken now could be stale by the time the request lands)
        r = self.go()
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("shows"), 0, "manager observed before settlement")
        self.assertEqual(self.rec(), ["v1", old, "revoked"])
        self.assertTrue(self.barrier())
        self.assertEqual(self.deliver().returncode, 0)
        # settled: every show must find this operation's marker already present when it STARTS
        pre = ('eval "mgr_inner() $(declare -f topo_mgr | tail -n +2)"\n'
               'topo_mgr() { if [ "$1" = show ]; then ls "$TOPO_STATE"/.mgr-settled-* >/dev/null 2>&1 && echo y >> "%s/settled_at_show" '
               '|| echo n >> "%s/settled_at_show"; fi; mgr_inner "$@"; }\n') % (self.f, self.f)
        r = self.go(pre=pre)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        seen = open(os.path.join(self.f, "settled_at_show")).read().split()
        self.assertTrue(seen and set(seen) == {"y"}, seen)

    def test_stale_not_found_read_cannot_release_a_unit_that_started_before_settlement(self):
        old = self.delayed_owner_loss()
        # the unit starts (modelled live) while the old request is delivered; settlement is written when it finishes, but the manager
        # still reports it live: settled-but-live must refuse, retain record+barrier, and submit nothing further
        r = self.go()                                         # revocation first: the old payload must not run before the fence
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.rec(), ["v1", old, "revoked"])
        self.assertEqual(self.deliver().returncode, 0)
        open(os.path.join(self.f, "live"), "w").write("hoss-topo-op-%s.service\n" % old)
        for _ in range(2):
            r = self.go()
            self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
            self.assertEqual(self.n("requests"), 1, "second operation requested while the old unit was still live")
            self.assertEqual(self.rec(), ["v1", old, "revoked"])
            self.assertTrue(self.barrier())
            self.assertEqual(self.payload(), [])
        os.unlink(os.path.join(self.f, "live"))            # terminal proof now, after settlement, inside a fresh budget
        self.clock("1000.00 1.00")
        r = self.go()
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 2)
        self.assertIsNone(self.rec())
        self.assertFalse(self.barrier())
        self.assertEqual(len(self.payload()), 1)
        self.assertNotIn(old, self.payload())

    def test_wrong_operation_evidence_is_refused(self):
        old = self.delayed_owner_loss()
        # settlement marker for a DIFFERENT operation only
        open(self.p(".mgr-settled-" + "0" * 24), "w").write("v1 %s ran\n" % ("0" * 24))
        r = self.go()
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.rec(), ["v1", old, "revoked"])
        self.assertEqual(self.deliver().returncode, 0)
        for m in ("wrongop", "wrongid"):                      # settled, but the manager reply is about another operation/unit
            self.mode("showmode", m)
            r = self.go()
            self.assertIn("rc=75", r.stdout, (m, r.stdout, r.stderr))
            self.assertEqual(self.rec(), ["v1", old, "revoked"])
            self.assertEqual(self.n("requests"), 1)
        self.mode("showmode", "normal")
        self.assertIn("rc=0", self.go().stdout)

    def test_live_helper_blocks_admission_until_it_ends(self):
        self.mode("runmode", "live")
        r = self.die_after_worker()
        self.assertIn("rc=70", r.stdout, r.stdout + r.stderr)
        old = self.rec()[1]
        self.mode("runmode", "direct")
        r = self.go()                                         # manager reports this unit active
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 1)
        os.unlink(os.path.join(self.f, "live"))               # helper ends; request has not settled yet => still closed
        self.assertIn("rc=75", self.go().stdout)
        self.assertEqual(self.deliver().returncode, 0)
        self.assertEqual(self.payload(), [])
        self.assertIn("rc=0", self.go().stdout)
        self.assertNotIn(old, self.payload())

    def test_uncertain_and_late_reads_keep_everything_closed(self):
        for m in ("timeout", "garbage", "dup", "active", "late"):
            with self.subTest(m):
                shutil.rmtree(self.state, True)
                for x in os.listdir(self.f):
                    os.unlink(os.path.join(self.f, x))
                self.clock("1000.00 1.00")
                old = self.delayed_owner_loss()
                self.assertEqual(self.deliver().returncode, 0)      # settled, so only the read can refuse
                self.mode("showmode", m)
                r = self.go()
                self.assertIn("rc=75", r.stdout, (m, r.stdout, r.stderr))
                self.assertEqual(self.rec(), ["v1", old, "revoked"])
                self.assertTrue(self.barrier())
                self.assertEqual(self.n("requests"), 1)
                self.assertTrue(os.path.exists(self.p(".mgr-settled-" + old)))
                self.mode("showmode", "normal")
                self.clock("1000.00 1.00")
                self.assertIn("rc=0", self.go().stdout)

    def test_owner_lost_before_any_submission_is_provably_empty(self):
        r = self.go("topo_locked topo_owned_op w0 topo_mgr_verify", pre="w0() { exit 70; }\n")
        self.assertIn("rc=70", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 0)
        self.assertFalse(self.barrier())

    def test_intent_is_durable_under_the_lock_before_the_worker_exists(self):
        pre = 'pw() { cp "$TOPO_STATE/.mgr-op" "%s/rec_at_worker"; [ -e "$TOPO_STATE/.drain-pending" ] && echo b > "%s/barrier_at_worker"; topo_mgr_worker; }\n' % (self.f, self.f)
        r = self.go("topo_locked topo_owned_op pw topo_mgr_verify topo_mgr_prepare", pre=pre)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        seen = open(os.path.join(self.f, "rec_at_worker")).read().split()
        self.assertEqual((seen[0], seen[2]), ("v1", "submitting"))
        self.assertEqual(self.payload(), seen[1:2])
        self.assertTrue(os.path.exists(os.path.join(self.f, "barrier_at_worker")))

    def test_owner_lost_before_intent_means_no_worker_ever_existed(self):
        # the lock holder ends inside prepare, after the barrier but before any record: finite, no process signals
        pre = 'pw() { echo ran >> "%s/worker_ran"; topo_mgr_worker; }\nbadprep() { exit 70; }\n' % self.f
        r = self.go("topo_locked topo_owned_op pw topo_mgr_verify badprep", pre=pre)
        self.assertIn("rc=70", r.stdout, r.stdout + r.stderr)
        self.assertTrue(self.barrier())
        self.assertIsNone(self.rec())
        self.assertFalse(os.path.exists(os.path.join(self.f, "worker_ran")))
        self.assertEqual(self.n("requests"), 0)
        r = self.go()                                         # provably nothing outstanding: recovery then a normal operation
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(len(self.payload()), 1)
        self.assertEqual(self.n("requests"), 1)

    def test_surviving_stalled_submitter_cannot_create_or_replace_intent_or_dispatch(self):
        # a submitter survives the owner (detached, held by a file gate). Intent already exists, so recovery refuses while uncertain.
        pre = ('sw() { ( for i in $(seq 1 200); do [ -e "%s/w_go" ] && break; sleep 0.05; done; topo_mgr_worker; echo "late rc=$?" >> "%s/late" ) '
               '</dev/null >/dev/null 2>&1 & }\n') % (self.f, self.f)
        r = self.go("topo_locked topo_owned_op sw topo_mgr_verify topo_mgr_prepare", pre=pre)
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        old = self.rec()
        self.assertEqual((old[0], old[2]), ("v1", "revoked"))     # fenced by recovery, same operation id retained
        self.assertTrue(self.barrier())
        self.assertIn("rc=75", self.go().stdout)                  # still uncertain: nothing new admitted
        self.assertEqual(self.rec(), old)
        open(os.path.join(self.f, "w_go"), "w").close()           # the stale submitter is released only now
        for _ in range(200):
            if os.path.exists(os.path.join(self.f, "late")):
                break
            time.sleep(0.05)
        self.assertIn("late rc=75", open(os.path.join(self.f, "late")).read())
        self.assertEqual(self.n("requests"), 0, "stale submitter dispatched after release/fence")
        self.assertEqual(self.payload(), [])
        self.assertEqual(self.rec(), old, "stale submitter created or replaced intent")
        self.assertTrue(self.barrier())
        self.assertIn("rc=75", self.go().stdout)                  # never submitted => never settled => stays closed (reported limit)

    def test_worker_without_prepared_intent_refuses_and_never_writes_it(self):
        r = self.go("topo_locked topo_owned_op topo_mgr_worker topo_mgr_verify")
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 0)
        self.assertIsNone(self.rec())
        s = open(TOPO).read()
        body = s[s.index("topo_mgr_worker() {"):s.index("topo_mgr_verify() {")]
        for forbidden in ("topo_mgr_put", "topo_mgr_newid", ".mgr-op\""):
            self.assertNotIn(forbidden, body)

    def test_cli_dispatch_is_the_only_first_selector(self):
        s = open(TOPO).read()
        self.assertEqual(s.count('case "${1:-}" in'), 1)
        self.assertNotIn("topo_mgr", s[s.index('case "${1:-}" in'):])

    def test_unpersistable_intent_submits_nothing(self):
        pre = 'sync() { [ -e "$TOPO_STATE/.mgr-op.new" ] && return 1; command sync; }\n'
        r = self.go(pre=pre)
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 0)
        self.assertIsNone(self.rec())

    def test_symlinked_or_corrupt_record_is_refused(self):
        os.makedirs(self.state, exist_ok=True)
        os.symlink(os.path.join(self.t, "elsewhere"), self.p(".mgr-op"))
        r = self.go()
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 0)
        os.unlink(self.p(".mgr-op"))
        open(self.p(".mgr-op"), "w").write("garbage\n")
        r = self.go()
        self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.n("requests"), 0)
        self.assertEqual(open(self.p(".mgr-op")).read(), "garbage\n")

    def real_run_argv(self, mgr_to):
        """Real topo_mgr with a stub systemd-run on PATH recording its exact argv (no real service)."""
        b = os.path.join(self.t, "stubbin")
        os.makedirs(b, exist_ok=True)
        out = os.path.join(self.f, "sdrun.argv")
        open(os.path.join(b, "systemd-run"), "w").write('#!/bin/bash\nprintf "%%s\\0" "$@" > "%s"\nexit 0\n' % out)
        os.chmod(os.path.join(b, "systemd-run"), 0o755)
        e = dict(self.env(), PATH=b + os.pathsep + os.environ["PATH"], HOSS_TOPO_MGR_TIMEOUT=str(mgr_to))
        r = subprocess.run(["bash", "-c", 'source "%s"\ntopo_mgr run hoss-topo-op-aa.service "hoss-topo-op aa" -- echo hi; echo "rc=$?"\n' % TOPO],
                           env=e, capture_output=True, text=True, timeout=60)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        return [a.decode() for a in open(out, "rb").read().split(b"\0")[:-1]]

    def test_unit_is_bounded_by_the_manager_independently_of_the_client(self):
        a = self.real_run_argv(30)
        for want in ("--unit=hoss-topo-op-aa.service", "--description=hoss-topo-op aa", "--collect", "--wait", "--quiet",
                     "--service-type=oneshot", "--property=TimeoutStartSec=22", "--property=TimeoutStopSec=3",
                     "--property=Restart=no", "--property=KillMode=control-group"):
            self.assertIn(want, a)
        self.assertEqual(a[a.index("--") + 1:], ["echo", "hi"])
        self.assertLess(22 + 3, 30)                              # unit start+stop limit fits inside the client timeout
        self.assertIn("--property=TimeoutStartSec=1", self.real_run_argv(5))
        s = open(TOPO).read()
        self.assertIn('timeout -k 5 "$MGR_TO" systemd-run', s)
        self.assertIn("9>&-", s[s.index("topo_mgr()"):s.index("topo_mgr_newid")])

    def test_client_loss_or_unit_timeout_without_settlement_keeps_barrier_and_intent(self):
        for m in ("delay", "live"):
            with self.subTest(m):
                shutil.rmtree(self.state, True)
                for x in os.listdir(self.f):
                    os.unlink(os.path.join(self.f, x))
                self.clock("1000.00 1.00")
                self.mode("runmode", m)
                r = self.go()                                    # client returns 124 (timed out/lost): no inference of drain
                self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
                rec = self.rec()
                self.assertEqual(rec[2], "revoked")
                self.assertTrue(self.barrier())
                self.assertEqual(self.n("requests"), 1)
                self.mode("runmode", "direct")
                r = self.go()                                    # still unsettled: closed, nothing new submitted
                self.assertIn("rc=75", r.stdout, r.stdout + r.stderr)
                self.assertEqual(self.n("requests"), 1)
                self.assertEqual(self.rec(), rec)
                self.assertTrue(self.barrier())
                if m == "live":
                    os.unlink(os.path.join(self.f, "live"))
                self.assertEqual(self.deliver().returncode, 0)    # same-operation settlement
                r = self.go()                                    # recovery needs settlement + fresh terminal proof
                self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
                self.assertIsNone(self.rec())
                self.assertFalse(self.barrier())

    def test_dormant_unwired_and_no_process_signals(self):
        s = open(TOPO).read()
        tail = s[s.index('case "${1:-}" in'):]
        for needle in ("topo_mgr", "topo_owned_op"):
            self.assertNotIn(needle, tail)
        region = s[s.index("DORMANT systemd manager adapter"):s.index('if [ "${HOSS_TOPO_SOURCE_ONLY:-}" = 1 ]')]
        self.assertNotRegex(region, r"\b(kill|pkill|killall)\b")
        r = subprocess.run(["bash", "-c", 'source "%s"\ntopo_mgr bogus; echo "rc=$?"\n' % TOPO], env=self.env(), capture_output=True, text=True, timeout=30)
        self.assertIn("rc=64", r.stdout, r.stdout + r.stderr)


HOME_PRE = r'''
source "@TOPO@"
F=@F@
HOME_BASE=@T@/jh; HOME_STATE_ROOT=@T@; HOME_SCRIPT=@T@/home.sh; HOME_TIMEOUT=5
ev() { echo "$*" >> "$F/ev"; }
topo_home_run() {
  ev "run $1 $2"
  case "$(cat "$F/runmode" 2>/dev/null)" in
    fail) return 1;;
    nobacking) mkdir -p "$HOME_BASE/mnt/$1.$2"; return 0;;
    nomountdir) mkdir -p "$HOME_BASE/slots"; head -c 4096 /dev/zero > "$HOME_BASE/slots/$1.$2.img"; echo 4096 > "$HOME_BASE/slots/$1.$2.size"; return 0;;
    badsize) mkdir -p "$HOME_BASE/slots" "$HOME_BASE/mnt/$1.$2"; head -c 4096 /dev/zero > "$HOME_BASE/slots/$1.$2.img"; echo 8192 > "$HOME_BASE/slots/$1.$2.size"; return 0;;
  esac
  mkdir -p "$HOME_BASE/slots" "$HOME_BASE/mnt/$1.$2"
  head -c 4096 /dev/zero > "$HOME_BASE/slots/$1.$2.img"; echo 4096 > "$HOME_BASE/slots/$1.$2.size"
}
topo_home_owner() { ev "owner $(basename "$1")"; if [ -e "$F/owner_$(basename "$1")" ]; then cat "$F/owner_$(basename "$1")"; else echo 0; fi; }
topo_home_mode() { cat "$F/curmode" 2>/dev/null || echo 755; }
topo_home_chmod() { ev "chmod $(basename "$1")"; [ ! -e "$F/chmodfail" ] || return 1; [ -e "$F/chmodnoop" ] || echo 700 > "$F/curmode"; }
topo_home_ismount() { [ ! -e "$F/nomount" ]; }
topo_home_mountsrc() { if [ -e "$F/mountsrc" ]; then cat "$F/mountsrc"; else echo "$HOME_BASE/slots/$(basename "$1").img"; fi; }
topo_home_dev() { case "$1" in */mnt/*) [ -e "$F/samedev" ] && echo 1 || echo 2;; *) echo 1;; esac; }
mkident() {   # name uid : REAL ledger init + REAL A0 journal write + REAL counter advance
  topo_ledger_init || return 1
  led=$(topo_ledger_id)
  PEND_EXTRA=$(printf 'mode=prod\nepoch=1\nsa=op-%s-e1\ncrb=hoss-op-%s-e1' "$2" "$2") pend_write "$1" "$led" @OP@ "$2" @GEN@ "$(printf %064d 0 | tr 0 a)" "${PHASE:-A0}" || return 1
  [ -n "${NOCOUNTER:-}" ] || topo_counter_advance "$2"
}
'''
OPID = "0123456789abcdef01234567"
GENID = "76543210fedcba9876543210"


class HomePrepare(unittest.TestCase):
    """§3.1 A2 private home preparation. REAL ledger/journal/counter functions; only the privileged effects (home script, owner/mode/chmod,
    mount probes) are doubled: no real mounts, slots or chmod. Dormant function, no CLI path. Written unrun by the agent."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-home-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.f, self.state = os.path.join(self.t, "f"), os.path.join(self.t, "state")
        os.makedirs(self.f)
        open(os.path.join(self.t, "home.sh"), "w").write("#!/bin/bash\nexit 0\n")
        os.chmod(os.path.join(self.t, "home.sh"), 0o755)

    def flag(self, name, v="1"):
        open(os.path.join(self.f, name), "w").write(v + "\n")

    def pre(self):
        return HOME_PRE.replace("@TOPO@", TOPO).replace("@F@", self.f).replace("@T@", self.t).replace("@OP@", OPID).replace("@GEN@", GENID)

    def run_h(self, pre="", name="alice", uid="20001", ident="alice 20001", op=OPID, gen=GENID, env=None):
        script = self.pre()
        if ident:
            script += "mkident %s || { echo SETUPFAIL; exit 9; }\n" % ident
        script += pre + 'topo_home_prepare %s %s "%s" "%s"; echo "rc=$?"\n' % (name, uid, op, gen)
        e = dict(os.environ, HOSS_TOPO_STATE=self.state, HOSS_TOPO_SOURCE_ONLY="1", TMPDIR=self.t)
        e.update(env or {})
        r = subprocess.run(["bash", "-c", script], env=e, capture_output=True, text=True, timeout=120)
        self.assertNotIn("SETUPFAIL", r.stdout, r.stdout + r.stderr)
        return r

    def reset(self):
        shutil.rmtree(self.state, ignore_errors=True)
        shutil.rmtree(os.path.join(self.t, "jh"), ignore_errors=True)
        shutil.rmtree(os.path.join(self.t, "real"), ignore_errors=True)
        for x in os.listdir(self.f):
            os.unlink(os.path.join(self.f, x))

    def ev(self):
        p = os.path.join(self.f, "ev")
        return open(p).read().splitlines() if os.path.exists(p) else []

    def jh(self, *a):
        return os.path.join(self.t, "jh", *a)

    def effects(self):
        return [e for e in self.ev() if e.startswith(("run", "chmod"))]

    def assertRefusedNoEffect(self, r):
        self.assertRegex(r.stdout, r"rc=[1-9]", r.stdout + r.stderr)
        self.assertEqual(self.effects(), [], self.ev())

    def test_success_is_ordered_and_only_chmods_after_verification(self):
        r = self.run_h()
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        ev = self.ev()
        self.assertEqual(self.effects(), ["run alice 20001", "chmod alice.20001"])
        self.assertTrue(any(e == "owner alice.20001" for e in ev[ev.index("run alice 20001"):ev.index("chmod alice.20001")]),
                        "mount root ownership must be verified before chmod")
        self.assertEqual(open(os.path.join(self.f, "curmode")).read().strip(), "700")
        # no credentials, objects, A3 or commit: the A0 record is untouched and nothing was committed
        self.assertEqual(open(os.path.join(self.state, "pending", "alice.add")).read().count("phase=A0"), 1)
        self.assertEqual(os.listdir(os.path.join(self.state, "ident")), [])
        s = open(TOPO).read()
        fn = s[s.index("topo_home_prepare() {"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertNotIn("chown", fn)

    def test_wrong_pending_record_refused_before_any_effect(self):
        self.assertRefusedNoEffect(self.run_h(ident=None))                           # no ledger / record at all
        self.reset()
        self.assertRefusedNoEffect(self.run_h(env={"PHASE": "A3"}))                  # not the A1 boundary
        self.reset()
        self.assertRefusedNoEffect(self.run_h(name="bob"))                           # other name
        self.reset()
        self.assertRefusedNoEffect(self.run_h(uid="20002"))                          # other uid
        for op, gen in (("f" * 24, GENID), (OPID, "f" * 24), ("zz", GENID), (OPID, "")):
            with self.subTest(op=op, gen=gen):
                self.reset()
                self.assertRefusedNoEffect(self.run_h(op=op, gen=gen))

    def test_counter_not_advanced_or_corrupt_refused(self):
        for label, kw in (("nocounter", dict(env={"NOCOUNTER": "1"})),
                          ("equal", dict(pre='printf "20001\\n" > "$TOPO_STATE/next-uid"\n')),
                          ("garbage", dict(pre='printf "garbage\\n" > "$TOPO_STATE/next-uid"\n')),
                          ("removed", dict(pre='rm -f "$TOPO_STATE/next-uid"\n')),
                          ("symlink", dict(pre='rm -f "$TOPO_STATE/next-uid"; ln -s /dev/null "$TOPO_STATE/next-uid"\n'))):
            with self.subTest(label):
                self.reset()
                self.assertRefusedNoEffect(self.run_h(**kw))

    def test_committed_identity_or_foreign_ledger_refused(self):
        self.assertRefusedNoEffect(self.run_h(pre='mkdir -p "$TOPO_STATE/ident/alice"\n'))
        self.reset()
        self.assertRefusedNoEffect(self.run_h(pre='printf "%032d\\n" 0 > "$TOPO_STATE/ledger.id"\n'))

    def test_foreign_preexisting_artifacts_refused_without_adoption_or_purge(self):
        cases = {
            "img": ('mkdir -p "$HOME_BASE/slots"; echo x > "$HOME_BASE/slots/alice.20001.img"\n', "slots/alice.20001.img"),
            "imgnew": ('mkdir -p "$HOME_BASE/slots"; echo x > "$HOME_BASE/slots/alice.20001.img.new"\n', "slots/alice.20001.img.new"),
            "size": ('mkdir -p "$HOME_BASE/slots"; echo 1 > "$HOME_BASE/slots/alice.20001.size"\n', "slots/alice.20001.size"),
            "mountdir": ('mkdir -p "$HOME_BASE/mnt/alice.20001"\n', "mnt/alice.20001"),
            "dangling-mount": ('mkdir -p "$HOME_BASE/mnt"; ln -s /nonexistent/xx "$HOME_BASE/mnt/alice.20001"\n', "mnt/alice.20001"),
            "dangling-img": ('mkdir -p "$HOME_BASE/slots"; ln -s /nonexistent/xx "$HOME_BASE/slots/alice.20001.img"\n', "slots/alice.20001.img"),
            "slots-symlink": ('mkdir -p "$HOME_BASE" "%s/real"; ln -s "%s/real" "$HOME_BASE/slots"\n' % (self.t, self.t), "slots"),
        }
        for label, (pre, rel) in cases.items():
            with self.subTest(label):
                self.reset()
                self.assertRefusedNoEffect(self.run_h(pre=pre))
                self.assertTrue(os.path.lexists(self.jh(*rel.split("/"))), "pre-existing artifact must be left untouched (no purge)")

    def test_command_failure_retains_intent_and_does_not_chmod_or_clean(self):
        self.flag("runmode", "fail")
        r = self.run_h()
        self.assertRegex(r.stdout, r"rc=[1-9]")
        self.assertEqual(self.effects(), ["run alice 20001"])                        # exactly one attempt, no retry, no chmod
        self.assertTrue(os.path.exists(os.path.join(self.state, "pending", "alice.add")))
        self.assertEqual(os.listdir(os.path.join(self.state, "aborted")), [])        # no rollback here

    def test_wrong_backing_ownership_mount_or_binding_never_chmods(self):
        cases = (("nobacking", ("runmode", "nobacking")), ("nomountdir", ("runmode", "nomountdir")), ("badsize", ("runmode", "badsize")),
                 ("nomount", ("nomount", "1")), ("wrongbinding", ("mountsrc", "/elsewhere/other.img")), ("samedev", ("samedev", "1")),
                 ("img-not-root", ("owner_alice.20001.img", "1000")), ("mount-not-root", ("owner_alice.20001", "20001")))
        for label, (k, v) in cases:
            with self.subTest(label):
                self.reset()
                self.flag(k, v)
                r = self.run_h()
                self.assertRegex(r.stdout, r"rc=[1-9]", r.stdout + r.stderr)
                self.assertEqual(self.effects(), ["run alice 20001"], label)         # ran once, never chmod'ed an unverified target
                self.assertTrue(os.path.exists(os.path.join(self.state, "pending", "alice.add")), label)

    def test_mode_failure_returns_failure_and_keeps_intent(self):
        for fl in ("chmodfail", "chmodnoop"):
            with self.subTest(fl):
                self.reset()
                self.flag(fl)
                r = self.run_h()
                self.assertRegex(r.stdout, r"rc=[1-9]", r.stdout + r.stderr)
                self.assertEqual(self.effects(), ["run alice 20001", "chmod alice.20001"])   # one attempt each, no retry
                self.assertTrue(os.path.exists(os.path.join(self.state, "pending", "alice.add")))

    def test_script_must_be_executable_and_root_owned(self):
        self.assertRefusedNoEffect(self.run_h(pre='chmod 0644 "$HOME_SCRIPT"\n'))
        self.reset()
        self.flag("owner_home.sh", "1000")
        self.assertRefusedNoEffect(self.run_h())

    def test_no_user_or_environment_bypass(self):
        s = open(TOPO).read()
        body = s[s.index("HOME_SCRIPT=/opt/bin/hoss-jumpbox-home.sh"):s.index("# #83 slice 1C")]
        self.assertIn("HOME_BASE=/var/lib/hoss/jumpbox-home", body)
        self.assertNotRegex(body, r"\$\{HOSS_[A-Z_]*:-")                              # no environment-derived default
        self.assertIn("env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin timeout -k 5", body)  # cleared environment, bounded
        r = subprocess.run(["bash", "-c", 'source "%s"\necho "$HOME_SCRIPT $HOME_BASE"\n' % TOPO], capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, HOSS_TOPO_STATE=self.state, HOSS_TOPO_SOURCE_ONLY="1", HOME_SCRIPT="/tmp/evil", HOME_BASE="/tmp/evil"))
        self.assertEqual(r.stdout.split(), ["/opt/bin/hoss-jumpbox-home.sh", "/var/lib/hoss/jumpbox-home"], r.stderr)

    def test_function_is_private_with_exactly_one_producer_call_site(self):
        s = open(TOPO).read()
        self.assertEqual(s.count("topo_home_prepare"), 2)                            # definition + the single call in topo_add_prod_run
        self.assertEqual(s[s.index("topo_add_prod_run() {"):].split("\n}\n")[0].count("topo_home_prepare"), 1)
        self.assertNotIn("topo_home", s[s.index('case "${1:-}" in'):])
        for name in ("topo_seed_pass", "topo_mgr_worker", "topo_mgr_payload", "topo_locked"):
            fn = s[s.index(name + "() {"):]
            self.assertNotIn("topo_home", fn[:fn.index("\n}\n")], name)


if __name__ == "__main__":
    unittest.main()
