"""#83 slice 1A: durable ledger, monotonic UID allocation, pending-add journal and recovery in host/hoss-topology (still UNINSTALLED).

Runs the REAL helper (sourced, or the real script for the concurrency case) against the fake kubectl of test_jumpbox_topology extended with
ownership labels and a few fault hooks. Crash points are injected by overriding exactly one helper function or `sync` in the sourced shell.
Fixture-level only: not k3s, not Flatcar, not installed. The selector semantics of the fake are an approximation (it deletes every Secret in
the namespace); real server behaviour is for the lead's own-cluster diagnostic. Written unrun by the agent (no interpreter permission)."""
import os
import shutil
import subprocess
import tempfile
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
        ('-o) jp=$2; shift;; *) name=$1;;', '-o) jp=$2; shift;; --ignore-not-found) ;; *) name=$1;;'),
        ('      pod) [ -e "$S/pods/$ns/$name" ]',
         '      secret) [ -e "$S/fail_get_secret" ] && exit 1; [ -e "$S/labels.$name" ] && cat "$S/labels.$name"; exit 0;;\n      pod) [ -e "$S/pods/$ns/$name" ]'),
        ('then rm -f "$S/secrets/$ns"/*; else', 'then rm -f "$S/secrets/$ns"/* "$S"/labels.hjb-cred-*; else'),
        ('      secrets) case "$jp"', '      secrets) [ -e "$S/fail_get_secrets" ] && [ "$ns" = hoss-backend ] && exit 1; case "$jp"'),
    ]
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
        d = os.path.join(self.fake, "pods", "hoss-backend")
        return sorted(f for f in os.listdir(d) if not f.endswith(".meta")) if os.path.isdir(d) else []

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
        open(os.path.join(self.fake, "labels.hjb-cred-20001"), "w").write("other/other\n")
        r = self.run_topo(self.add("alice", 20001))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("other ownership", r.stderr)
        self.assertFalse(os.path.exists(self.sp("pending", "alice.add")))                    # refused before any intent/side effect
        os.unlink(os.path.join(self.fake, "labels.hjb-cred-20001"))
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

    # -- global guard -------------------------------------------------------------------------------------------------------------------
    def test_rotation_intent_makes_every_entry_fail_closed(self):
        self.assertEqual(self.run_topo(self.add("alice")).returncode, 0)
        open(self.sp("pending", "alice.rot"), "w").write("x\n")
        for body in (self.add("bob"), "topo_apply_all\n"):
            r = self.run_topo(body)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("rotation", r.stderr)
        self.assertEqual(self.cred_secrets(), ["hjb-cred-20001"])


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
                   HOSS_TOPO_READY_WAIT="2", HOSS_TOPO_LOCK_WAIT="90")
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


if __name__ == "__main__":
    unittest.main()
