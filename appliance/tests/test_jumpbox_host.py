"""#83 host agent `hoss-jumpbox`: behavioural tests with a fake k3s (state kept in files). Not Flatcar/real-cluster evidence."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from helpers import ROOT

# Fixture identity used when the runner itself is root. The production agent refuses add/remove/reconcile at uid 0, so the behavioural
# fixtures must genuinely run unprivileged: each child is spawned with setuid/setgid to this numeric identity (no passwd entry needed).
# Supported: Linux, runner root (drop via subprocess user=/group=) or an ordinary user (no drop). Root with no ability to switch uid
# (e.g. no CAP_SETUID) FAILS setUp with a clear message; it never skips and never fakes an euid.
CHILD_UID = CHILD_GID = 65534

AGENT = os.path.join(ROOT, "jumpbox", "host", "hoss-jumpbox")
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample alice@laptop"

# Fake `k3s kubectl`: cluster state = $FAKE/secrets/<name> files. `create secret` emits "SECRET <name>", `apply` materialises it.
# FAIL_TOKEN=<name> makes `create token op-<name>` fail (a refresh failure).
FAKE = r'''#!/bin/bash
[ "$1" = kubectl ] && shift
S=$FAKE/secrets; mkdir -p "$S"
id -u >> "$FAKE/euids"
case "$1 $2" in
  "get --raw") [ -n "${FAIL_READYZ:-}" ] && exit 1; exit 0;;
  "get endpointslices") [ -n "${NO_IP:-}" ] && exit 0; [ -n "${SLICE_EMPTY:-}" ] && exit 0
    if [ -n "${IP_AFTER:-}" ]; then c=$(cat "$FAKE/ipcount" 2>/dev/null || echo 0); echo $((c+1)) > "$FAKE/ipcount"; [ "$c" -lt "$IP_AFTER" ] && exit 0; fi
    echo 10.0.0.5; exit 0;;
  "get endpoints") [ -n "${NO_IP:-}" ] && exit 0; [ -n "${SLICE_EMPTY:-}" ] && echo 10.0.0.5; exit 0;;
  "get configmap") [ -n "${NO_CA:-}" ] && exit 0; echo CAPEM; exit 0;;
  "get secrets") [ -n "${HANG:-}" ] && exec sleep 300; [ -n "${FAIL_LIST_SECRETS:-}" ] && exit 1; ls "$S"; exit 0;;
  "get serviceaccount") [ -n "${FAIL_LIST_SA:-}" ] && exit 1; [ -f "$FAKE/sas" ] && cat "$FAKE/sas"; exit 0;;
  "create token") [ "op-${FAIL_TOKEN:-}" = "$3" ] && exit 1; echo TOK; exit 0;;
  "create secret") echo "SECRET ${4#op-}"; [ "op-${FAIL_SECRET:-}" = "$4" ] && exit 1; exit 0;;
  "create serviceaccount"|"create clusterrolebinding") echo NOOP; exit 0;;
  "label --local") cat "$4"; exit 0;;
  "apply -f") l=$(cat "$3"); case "$l" in "SECRET "*) echo x > "$S/${l#SECRET }";; esac; exit 0;;
  "delete secret") echo "$3" >> "$FAKE/attempted"; [ "op-${FAIL_DELETE_SECRET:-}" = "$3" ] && exit 1; rm -f "$S/${3#op-}"; echo "$3" >> "$FAKE/deleted"; exit 0;;
  "delete serviceaccount") echo "$3" >> "$FAKE/attempted_sa"; [ "op-${FAIL_DELETE_SA:-}" = "$3" ] && exit 1; exit 0;;
  "delete clusterrolebinding") exit 0;;
esac
exit 0
'''


# Fake `hoss-jumpbox-home.sh`: slots are files in $FAKE/slots; admission refuses a NEW slot once FAKE_MAX_HOMES exist
# (retired homes keep theirs); FAKE_HOME_FAIL=<name> makes `ensure` fail for that operator; `purge` deletes the slot file.
HOMETOOL = r'''#!/bin/bash
S=$FAKE/slots; mkdir -p "$S"
echo "$*" >> "$FAKE/hometool"
case "$1" in
  ensure)
    [ "${FAKE_HOME_FAIL:-}" = "$2" ] && exit 1
    [ -e "$S/$2.$3" ] && exit 0
    [ -n "${FAKE_MAX_HOMES:-}" ] && [ "$(ls "$S" | wc -l)" -ge "$FAKE_MAX_HOMES" ] && { echo "capacity exhausted" >&2; exit 1; }
    : > "$S/$2.$3"; exit 0;;
  purge) rm -f "$S/$2"; exit 0;;
esac
exit 2
'''


class HostAgent(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-host-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.state = os.path.join(self.t, "state")
        self.assets = os.path.join(self.t, "assets")
        self.fake = os.path.join(self.t, "fake")
        os.makedirs(self.assets)
        os.makedirs(self.fake)
        open(os.path.join(self.assets, "manifests.yaml"), "w").write("kind: x\n")
        self.k3s = os.path.join(self.t, "k3s")
        open(self.k3s, "w").write(FAKE)
        os.chmod(self.k3s, 0o755)
        self.keyf = os.path.join(self.t, "key.pub")
        open(self.keyf, "w").write(KEY + "\n")
        self.hometool = os.path.join(self.t, "home-tool")
        open(self.hometool, "w").write(HOMETOOL)
        os.chmod(self.hometool, 0o755)
        self.agent = AGENT
        self.spawn = {}
        if os.geteuid() == 0:
            # root runner: stage the helper in the task-private dir and hand ONLY that dir to the unprivileged child identity
            self.agent = os.path.join(self.t, "hoss-jumpbox")
            shutil.copyfile(AGENT, self.agent)
            os.chmod(self.agent, 0o755)
            self.spawn = dict(user=CHILD_UID, group=CHILD_GID, extra_groups=[])
            self.chown_scratch()
            try:
                r = subprocess.run(["id", "-u"], capture_output=True, text=True, timeout=30, **self.spawn)
            except OSError as e:
                self.fail("root-run fixture setup unavailable: cannot switch to uid %d (%s); run as an ordinary user or with CAP_SETUID" % (CHILD_UID, e))
            self.assertEqual(r.stdout.strip(), str(CHILD_UID), "fixture child did not drop privileges")

    def chown_scratch(self):
        """Give the unprivileged child ownership of this test's private temp dir only (never outside it; symlinks are not followed)."""
        if os.geteuid() != 0:
            return
        os.lchown(self.t, CHILD_UID, CHILD_GID)
        for d, dirs, files in os.walk(self.t):
            for n in dirs + files:
                os.lchown(os.path.join(d, n), CHILD_UID, CHILD_GID)

    def env(self, **kw):
        e = dict(os.environ, HOSS_JUMPBOX_STATE=self.state, HOSS_JUMPBOX_ASSETS=self.assets, HOSS_K3S=self.k3s,
                 HOSS_JUMPBOX_HOME_TOOL=self.hometool,
                 FAKE=self.fake, HOSS_JUMPBOX_TEST_NONROOT="1", HOSS_API_WAIT="2", HOSS_LOCK_WAIT="60", HOSS_ENDPOINT_WAIT="2")
        e.update(kw)
        return e

    def run_agent(self, *args, **kw):
        self.chown_scratch()
        return subprocess.run(["bash", self.agent, *args], env=self.env(**kw), capture_output=True, text=True, timeout=120, **self.spawn)

    def popen(self, *args):
        self.chown_scratch()
        return subprocess.Popen(["bash", self.agent, *args], env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                **self.spawn)

    def test_fixture_children_are_unprivileged(self):
        r = self.run_agent("add", "alice", self.keyf)
        self.assertEqual(r.returncode, 0, r.stderr)
        euids = open(os.path.join(self.fake, "euids")).read().split()
        self.assertTrue(euids)
        self.assertNotIn("0", euids)
        if os.geteuid() == 0:
            self.assertEqual(set(euids), {str(CHILD_UID)})

    @unittest.skipUnless(os.geteuid() == 0, "needs a root runner: proves the production guard at real uid 0")
    def test_real_root_invocation_refuses_before_lock_cluster_or_state(self):
        env = self.env()
        env.pop("HOSS_JUMPBOX_TEST_NONROOT")          # no seam: genuine uid 0, repository agent unmodified
        for args in (("add", "alice", self.keyf), ("remove", "alice"), ("reconcile",)):
            r = subprocess.run(["bash", AGENT, *args], env=env, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn("unavailable", r.stderr)
            self.assertFalse(os.path.exists(self.state), "state/lock created before the guard: %s" % (args,))
            self.assertFalse(os.path.exists(os.path.join(self.fake, "euids")), "cluster tool reached before the guard")
            self.assertFalse(os.path.exists(os.path.join(self.fake, "secrets")))

    def secrets(self):
        d = os.path.join(self.fake, "secrets")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def uid(self, n):
        return open(os.path.join(self.state, "operators", n, "uid")).read().strip()

    def test_refresh_failure_cannot_skip_revocation(self):
        for n in ("alice", "bob"):
            r = self.run_agent("add", n, self.keyf)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.secrets(), ["alice", "bob"])
        # bob's refresh will now fail; removing alice must still revoke her (failure is reported, not swallowed)
        r = self.run_agent("remove", "alice", FAIL_TOKEN="bob")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refresh failed for bob", r.stderr)
        self.assertEqual(self.secrets(), ["bob"])
        self.assertIn("op-alice", open(os.path.join(self.fake, "deleted")).read())

    def _three(self):
        for n in ("alice", "bob", "carol"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        shutil.rmtree(os.path.join(self.state, "operators", "bob"))   # bob is also pending revocation

    def test_secret_delete_failure_is_not_reported_revoked_and_others_proceed(self):
        self._three()
        r = self.run_agent("remove", "alice", FAIL_DELETE_SECRET="alice")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("revoked alice", r.stdout)
        self.assertIn("FAILED to revoke alice", r.stderr)
        self.assertIn("revoked bob", r.stdout)                       # the other pending revocation was still attempted
        self.assertEqual(self.secrets(), ["alice", "carol"])
        # alice stays withdrawn from desired state, so a later reconcile completes the revocation
        r = self.run_agent("reconcile")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.secrets(), ["carol"])

    def test_secret_listing_failure_fails_removal(self):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        r = self.run_agent("remove", "alice", FAIL_LIST_SECRETS="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot enumerate operator Secrets", r.stderr)
        self.assertNotIn("revoked alice", r.stdout)
        self.assertEqual(self.secrets(), ["alice", "bob"])           # still published: removal was not complete
        self.assertEqual(self.run_agent("reconcile").returncode, 0)
        self.assertEqual(self.secrets(), ["bob"])

    def test_serviceaccount_sweep_failures_fail_removal_and_continue(self):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        r = self.run_agent("remove", "alice", FAIL_LIST_SA="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot enumerate operator ServiceAccounts", r.stderr)
        self.assertEqual(self.secrets(), ["bob"])                    # Secret revocation was still attempted and applied
        # orphaned SAs: one deletion fails, the other orphan is still attempted
        open(os.path.join(self.fake, "sas"), "w").write("serviceaccount/op-ghost1\nserviceaccount/op-ghost2\n")
        r = self.run_agent("reconcile", FAIL_DELETE_SA="ghost1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAILED to revoke orphaned identity ghost1", r.stderr)
        attempted = open(os.path.join(self.fake, "attempted_sa")).read()
        self.assertIn("op-ghost2", attempted)

    def _revoke_with_setup_failure(self, **fault):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        shutil.rmtree(os.path.join(self.state, "operators", "alice"))   # pending revocation
        r = self.run_agent("reconcile", HOSS_CA_WAIT="2", **fault)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("revocations were already applied", r.stderr)
        self.assertEqual(self.secrets(), ["bob"])
        self.assertIn("op-alice", open(os.path.join(self.fake, "deleted")).read())

    def test_readyz_failure_cannot_preserve_removed_access(self):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        # /readyz fails while the Secret API still works: removal must still delete alice's Secret and report the failure
        r = self.run_agent("remove", "alice", FAIL_READYZ="1", HOSS_API_WAIT="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not ready", r.stderr)
        self.assertEqual(self.secrets(), ["bob"])
        self.assertIn("op-alice", open(os.path.join(self.fake, "deleted")).read())
        self.assertNotIn("FAILED to revoke", r.stderr)

    def test_readyz_failure_with_failing_delete_reports_incomplete(self):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        r = self.run_agent("remove", "alice", FAIL_READYZ="1", HOSS_API_WAIT="1", FAIL_DELETE_SECRET="alice")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAILED to revoke alice", r.stderr)
        self.assertIn("op-alice", open(os.path.join(self.fake, "attempted")).read())
        self.assertIn("alice", self.secrets())

    def test_missing_ca_cannot_skip_revocation(self):
        self._revoke_with_setup_failure(NO_CA="1")

    def test_unresolvable_api_ip_cannot_skip_revocation(self):
        self._revoke_with_setup_failure(NO_IP="1")

    def test_endpoint_not_yet_published_is_retried(self):
        r = self.run_agent("add", "alice", self.keyf, IP_AFTER="2", HOSS_ENDPOINT_WAIT="10")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.secrets(), ["alice"])
        self.assertGreaterEqual(int(open(os.path.join(self.fake, "ipcount")).read()), 3)

    def test_endpoints_object_fallback_when_slice_missing(self):
        r = self.run_agent("add", "alice", self.keyf, SLICE_EMPTY="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.secrets(), ["alice"])

    def test_permanently_missing_endpoint_is_bounded_with_diagnostic(self):
        t0 = time.time()
        r = self.run_agent("add", "alice", self.keyf, NO_IP="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertLess(time.time() - t0, 60)
        self.assertIn("cannot determine API endpoint IP after", r.stderr)
        self.assertIn("diagnostic: endpointslices", r.stderr)
        self.assertEqual(self.secrets(), [])

    def test_wedged_kubectl_is_bounded_and_releases_the_lock(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        t0 = time.time()
        r = self.run_agent("reconcile", HANG="1", HOSS_KC_TIMEOUT="2")
        self.assertNotEqual(r.returncode, 0)
        self.assertLess(time.time() - t0, 60)
        # lock must be free again: a normal command completes promptly
        r = self.run_agent("reconcile", HOSS_LOCK_WAIT="10")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_whole_operation_deadline_aborts_and_frees_lock(self):
        # per-call timeout large, whole-operation deadline small: the watchdog must end the command
        t0 = time.time()
        r = self.run_agent("reconcile", HANG="1", HOSS_KC_TIMEOUT="200", HOSS_OP_TIMEOUT="3")
        self.assertNotEqual(r.returncode, 0)
        self.assertLess(time.time() - t0, 60)
        r = self.run_agent("reconcile", HOSS_LOCK_WAIT="10")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_deadline_message_and_prompt_termination(self):
        t0 = time.time()
        r = self.run_agent("reconcile", HANG="1", HOSS_KC_TIMEOUT="200", HOSS_OP_TIMEOUT="2")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("operation deadline exceeded", r.stderr)   # watchdog survived long enough to report and to TERM the command
        self.assertLess(time.time() - t0, 30)

    def test_storage_failure_in_retirement_does_not_block_revocation(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        self.assertEqual(self.run_agent("add", "bob", self.keyf).returncode, 0)
        old = self.uid("alice")
        # a regular file where the retirement directory must be: mkdir/cp fail like a storage-write failure would
        open(os.path.join(self.state, "retired"), "w").write("x")
        r = self.run_agent("remove", "alice")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("retirement", r.stderr)
        self.assertEqual(self.secrets(), ["bob"])                       # access withdrawn anyway
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "alice")))
        # uid stays reserved (never reused) even though the retirement record could not be written
        held = [d for d in os.listdir(os.path.join(self.state, "operators")) if d.startswith(".removed-alice")]
        self.assertEqual(len(held), 1)
        os.unlink(os.path.join(self.state, "retired"))
        self.assertEqual(self.run_agent("add", "carol", self.keyf).returncode, 0)
        self.assertGreater(int(self.uid("carol")), int(old))

    def test_normal_exit_returns_promptly_with_captured_output(self):
        # default (1200 s) deadline: if the watchdog's sleep inherited the capture pipes, communicate() would block ~20 min
        t0 = time.time()
        r = self.run_agent("add", "alice", self.keyf)   # run_agent captures stdout/stderr through pipes
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("reconciled", r.stdout)
        self.assertLess(time.time() - t0, 60)

    def test_one_refresh_failure_does_not_stop_other_operators(self):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        os.unlink(os.path.join(self.fake, "secrets", "alice"))
        r = self.run_agent("reconcile", FAIL_TOKEN="bob")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.secrets(), ["alice", "bob"])   # alice republished although bob failed

    def test_simultaneous_adds_get_distinct_durable_uids(self):
        names = ["op%d" % i for i in range(6)]
        ps = [self.popen("add", n, self.keyf) for n in names]
        for p in ps:
            out, err = p.communicate(timeout=180)
            self.assertEqual(p.returncode, 0, err)
        uids = [self.uid(n) for n in names]
        self.assertEqual(len(set(uids)), len(names), uids)
        self.assertEqual(sorted(int(u) for u in uids), list(range(20001, 20001 + len(names))))
        self.assertEqual(open(os.path.join(self.state, "next-uid")).read().strip(), str(20001 + len(names)))
        self.assertEqual(self.secrets(), sorted(names))
        self.assertFalse(os.path.exists(os.path.join(self.state, "next-uid.new")))
        left = [e for e in os.listdir(os.path.join(self.state, "operators")) if e.startswith(".new-")]
        self.assertEqual(left, [])

    def test_concurrent_add_remove_reconcile_is_coherent(self):
        self.assertEqual(self.run_agent("add", "keep", self.keyf).returncode, 0)
        self.assertEqual(self.run_agent("add", "gone", self.keyf).returncode, 0)
        ps = [self.popen("add", "new1", self.keyf), self.popen("remove", "gone"), self.popen("reconcile"),
              self.popen("add", "new2", self.keyf)]
        for p in ps:
            p.communicate(timeout=180)
            self.assertEqual(p.returncode, 0)
        self.assertEqual(self.run_agent("reconcile").returncode, 0)
        self.assertEqual(self.secrets(), ["keep", "new1", "new2"])
        self.assertEqual(len({self.uid(n) for n in ("keep", "new1", "new2")}), 3)

    def test_readd_gets_fresh_uid(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        first = self.uid("alice")
        self.assertEqual(self.run_agent("remove", "alice").returncode, 0)
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        self.assertNotEqual(first, self.uid("alice"))

    def test_corrupt_next_uid_refused(self):
        os.makedirs(self.state)
        open(os.path.join(self.state, "next-uid"), "w").write("garbage\n")
        r = self.run_agent("add", "alice", self.keyf)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "alice")))

    def test_failed_secret_stage_publishes_nothing(self):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        os.unlink(os.path.join(self.fake, "secrets", "bob"))
        # `create secret` emits partial output and then fails: it must never reach `apply`
        r = self.run_agent("reconcile", FAIL_SECRET="bob")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refresh failed for bob", r.stderr)
        self.assertEqual(self.secrets(), ["alice"])

    # --- durable uid reservation -------------------------------------------------------------------------------------
    def fake_sync(self):
        """PATH shim for `sync`: records the state at each barrier; fails when $FAKE/syncfail exists."""
        b = os.path.join(self.t, "bin")
        os.makedirs(b, exist_ok=True)
        p = os.path.join(b, "sync")
        open(p, "w").write(
            '#!/bin/bash\n'
            'S=%s\n'
            'echo "new=$([ -e $S/next-uid.new ] && echo 1 || echo 0) counter=$(cat $S/next-uid 2>/dev/null) '
            'ops=$(ls $S/operators 2>/dev/null | grep -v "^\\." | tr "\\n" ,)" >> "$FAKE/synctrace"\n'
            '[ -e "$FAKE/syncfail" ] && exit 1\nexit 0\n' % self.state)
        os.chmod(p, 0o755)
        return dict(PATH=b + os.pathsep + os.environ["PATH"])

    def trace(self):
        f = os.path.join(self.fake, "synctrace")
        return open(f).read().splitlines() if os.path.exists(f) else []

    def test_reservation_flushed_before_operator_published(self):
        r = self.run_agent("add", "alice", self.keyf, **self.fake_sync())
        self.assertEqual(r.returncode, 0, r.stderr)
        tr = self.trace()
        # barrier 1: data flushed, rename not yet done; barrier 2: counter renamed; operator still unpublished at both
        self.assertEqual(tr[0], "new=1 counter= ops=")
        self.assertEqual(tr[1], "new=0 counter=20002 ops=")
        self.assertEqual(self.uid("alice"), "20001")

    def test_persistent_barrier_failure_onboards_nothing(self):
        open(os.path.join(self.fake, "syncfail"), "w").close()
        r = self.run_agent("add", "alice", self.keyf, **self.fake_sync())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("uid reservation failed", r.stderr)   # failed at the barrier, not for a usage/fixture reason
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "alice")))
        self.assertEqual(self.secrets(), [])
        self.assertFalse(os.path.exists(os.path.join(self.state, "next-uid.new")))
        left = [e for e in os.listdir(os.path.join(self.state, "operators")) if e.startswith(".new-")]
        self.assertEqual(left, [])

    def test_missing_counter_with_existing_operators_fails_closed(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        os.unlink(os.path.join(self.state, "next-uid"))
        r = self.run_agent("add", "bob", self.keyf)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to reset", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "bob")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "next-uid")))   # never silently re-initialised to 20001

    def test_missing_counter_with_only_retired_identities_fails_closed(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        self.assertEqual(self.run_agent("remove", "alice").returncode, 0)
        os.unlink(os.path.join(self.state, "next-uid"))
        r = self.run_agent("add", "bob", self.keyf)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "bob")))

    def test_unreadable_counter_fails_closed(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        c = os.path.join(self.state, "next-uid")
        os.unlink(c)
        os.mkdir(c)   # not a regular file: cannot be read as a counter
        r = self.run_agent("add", "bob", self.keyf)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "bob")))

    def test_counter_not_above_allocated_uids_refused(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        open(os.path.join(self.state, "next-uid"), "w").write("20001\n")   # stale counter would reuse alice's uid
        r = self.run_agent("add", "bob", self.keyf)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "bob")))

    # --- per-operator home slots: bounded admission, retained retired homes, revocation unaffected --------------------------------
    def homes(self):
        d = os.path.join(self.fake, "slots")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def test_each_identity_gets_its_own_home_slot_before_publication(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        self.assertEqual(self.run_agent("add", "bob", self.keyf).returncode, 0)
        self.assertEqual(self.homes(), ["alice.20001", "bob.20002"])
        self.assertEqual(self.secrets(), ["alice", "bob"])

    def test_admission_refused_at_capacity_and_nothing_published(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf, FAKE_MAX_HOMES="1").returncode, 0)
        r = self.run_agent("add", "bob", self.keyf, FAKE_MAX_HOMES="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("admission refused", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.state, "operators", "bob")))
        self.assertEqual(self.secrets(), ["alice"])
        self.assertEqual([e for e in os.listdir(os.path.join(self.state, "operators")) if e.startswith(".new-")], [])

    def test_retired_home_keeps_its_slot_and_counts_until_purged(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf, FAKE_MAX_HOMES="1").returncode, 0)
        self.assertEqual(self.run_agent("remove", "alice", FAKE_MAX_HOMES="1").returncode, 0)   # removal never needs home storage
        self.assertEqual(self.secrets(), [])
        self.assertEqual(self.homes(), ["alice.20001"])                                          # retired home retained
        self.assertNotEqual(self.run_agent("add", "alice", self.keyf, FAKE_MAX_HOMES="1").returncode, 0)   # no free slot
        # the refused admission reserved uid 20002 before the capacity check; that id stays burned (never recycled)
        self.assertEqual(open(os.path.join(self.state, "next-uid")).read().strip(), "20003")
        r = self.run_agent("purge-home", "alice.20001", FAKE_MAX_HOMES="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.run_agent("add", "alice", self.keyf, FAKE_MAX_HOMES="1").returncode, 0)
        self.assertEqual(self.uid("alice"), "20003")                                             # fresh uid (20002 burned), fresh slot

    def test_purge_refuses_an_active_operators_home(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        r = self.run_agent("purge-home", "alice.20001")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.homes(), ["alice.20001"])

    def test_home_failure_blocks_credentials_but_not_revocation(self):
        for n in ("alice", "bob"):
            self.assertEqual(self.run_agent("add", n, self.keyf).returncode, 0)
        r = self.run_agent("remove", "alice", FAKE_HOME_FAIL="bob")
        self.assertNotEqual(r.returncode, 0)                      # bob's home is unavailable: reported
        self.assertIn("home storage unavailable for bob", r.stderr)
        self.assertNotIn("alice", self.secrets())                 # ...but alice was still revoked first

    def test_fresh_state_initialises_counter_once(self):
        self.assertEqual(self.run_agent("add", "alice", self.keyf).returncode, 0)
        self.assertEqual(self.uid("alice"), "20001")
        self.assertEqual(open(os.path.join(self.state, "next-uid")).read().strip(), "20002")


if __name__ == "__main__":
    unittest.main()
