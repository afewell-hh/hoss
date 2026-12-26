# Topology runtime fixture (#83, checkpoint 1) — opt-in, UNINSTALLED

`appliance/tests/test_jumpbox_topology_runtime.py` drives the public `host/hoss-topology` CLI (`add`, `reconcile`) against one fresh,
owned, real pinned `rancher/k3s` container, with the production `Containerfile` / `Containerfile.front` images and the shipped
`topology.yaml` / `backend.yaml.tmpl`. It is a diagnostic, not acceptance.

```
cd appliance/tests
HOSS_TOPO_RUNTIME=1 HOSS_TOPO_HHFCTL=/path/to/verified/hhfctl [HOSS_TOPO_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] \
  timeout --kill-after=20s 1800s python3 -m unittest -f -v test_jumpbox_topology_runtime
```

Tools: docker >= 26, bash, jq, flock, ssh, ssh-keygen, kubectl v1.37.3 on PATH (sha256 pinned in `test_jumpbox_backend_runtime.KUBECTL_SHA256`),
hhfctl v0.148.2 binary (sha256 `36fb8aa8…afc3f`, checked). Opted in, a missing tool/image/cluster FAILS.
Expected: runtime tests 01-06 (+ the 99 summary) plus the Docker-free wiring tests, 0 skipped (`evidence.tests` lists each runtime test). CI should assert that count.

Covered: two identities added through the real CLI; real kubelet readiness (shipped TCP probes); one whole `front-bundle`; reconcile is a
no-op when unchanged; shipped front at replicas 0 until the fixture scales it to 1; real SSH through the front to each backend (distinct uid,
`hoss` context, Ready node, read-only RBAC); configured and actual isolation values read (no load generation).

Not covered / limits: bootstrap needs registry egress (pinned images + k3s system images) so this is NOT offline acceptance; credentials are
minted externally (no revocation/refresh, audit attribution, host-agent/installer wiring, reboot, Flatcar, 8-identity or capacity claims).
Privilege is confined to the owned k3s container; pods keep the shipped caps/resources/network policy/private PID.

Ownership: every object carries `hossjb-topo=<run>`; cleanup enumerates by that label only, re-verifies absence independently, and a failed
query is never absence. `evidence.json` (+ `.cleanup.json`) holds hashes, IDs and outcomes only — no keys, tokens, kubeconfigs or bundle.
`HOSS_TOPO_RUN_ID` (optional, exactly 10 lowercase hex) lets CI pre-record the ownership label; it is validated before any docker call, and an
invalid id or pre-existing objects with that label refuse without deleting anything. Evidence is written on setup failure and on cleanup
failure too (error class only, whitelisted keys); the original error is never masked and absence is never claimed for unowned/unverified state.
Rollback: delete the test file and this doc.

## Removal/replacement lifecycle (test_06)

After test_01-05 the fixture (a) writes a bounded own-home marker for the remaining identity (alice) over the real front, (b) opens one
benign, self-expiring (`sleep`, <= 90 s) SSH session per identity, (c) removes bob through the public `hoss-topology remove`, then checks:
both sessions end within 120 s (the front is recycled, so every session drops: the documented contract); every old front/backend Pod uid and
container ID is gone and the replacements are exactly alice's backend plus one new front (bob's backend absent); the bundle names only
alice; alice reconnects through the replacement front with her marker intact; bob is refused; and `hoss-topology add carol 20002 ...` (the
retired UID) is refused as "reserved" without changing identity state or Pods. Evidence key `lifecycle` holds booleans, seconds, Pod uids,
12-hex container IDs and bundle hashes only. Sessions are killed in cleanup on success and failure. Not covered: invalid-credential case,
credential revocation/refresh/audit, installer/offline/reboot, eight-user capacity. Unrun until the lead executes it.

## PID-namespace proof (test_05)

The runtime fixture reads each context's OWN `/proc/self/ns/pid` (frontend pod, both backend pods, the owned k3s container; plus a benign SSH `readlink` per operator) and requires all namespaces pairwise distinct and each operator to see its assigned backend's namespace. Evidence key `pid_namespaces` holds only inode ids. No cross-process /proc scanning. Unrun until the lead executes the topology runtime job; not installed isolation.

## Producer add + explicit rotation (test_06b)

`test_06b` runs the production `add NAME KEYS` (real TokenRequest, server UID receipts) and then, before its precondition-delete and removal
steps, the production `rotate NAME` for ONLY that disposable fixture identity (`dave`). Required: uid/gen/op/ledger/relay.pub unchanged;
epoch 1->2 with new SA/binding server UIDs matching the live objects and exact ownership labels; epoch-1 objects absent; granted lifetime within
the helper's bounds; rotation record and `pending-private` empty after rotate returns; the new credential identifies `op-<uid>-e2`, reads node
metadata through the real front, preserves the marker/home and the strictly pinned host key; alice's uid/gen are unchanged and she still logs in.
Old-token rejection is shown ONLY through the production controller: a 0.1 s poller records non-secret booleans (existence of the private proof
file — never opened — the nonsecret `revoked.ckpt` fields, `cred.state` epoch, record/private-dir presence) and `judge_rotation_observations`
requires: proof disappears only once the matching checkpoint exists, the new epoch commits only after the checkpoint with the proof gone, and
the intent is retired only after the checkpoint was observed. A run that never observes the checkpoint is inconclusive and fails. Evidence
key `producer` holds booleans only. Not claimed: plain-removal revocation, scheduled/batch rotation, all-identity validation, installed/offline
operation. Unrun by the implementer (no interpreter in the agent job); lead runs the diagnostic.

## Invalid-credential rejection (test_07)

After tests 01-06 the fixture adds ONE fresh identity (`carol`, UID 20003, never the retired 20002) through the public `hoss-topology add`
with its own bounded tmpfs slot and a fixture-only credential file that is non-empty (the producer's only check) but contains spaces, so the
real backend entry rejects it (`token malformed`, exit 65) before sshd starts. The helper runs with `HOSS_TOPO_READY_WAIT=90` and a 480 s
command deadline. Required results (each from an actual, fail-closed query; a failed query is never "absent"/"not ready"): `add` exits
non-zero with its "not ready" message; the real Pod `hjb-carol-20003` exists, its container and Ready condition are never Ready and every
visible instance (current + last) terminated with exit 65; no `front-bundle` Secret exists, the front Deployment is at replicas 0 with no
front Pod; and SSH as carol fails (no admission). Evidence key `invalid_credential` holds only: identity, helper return code, a fixed category,
seconds, Pod uid, 12-hex container id, booleans, exit codes, restart count and the SSH failure category — no tokens, keys, bundle, stderr or logs.

Honest limits: (1) this proves *entry credential-validation rejection*, not API authentication failure. A well-formed token with a bad
signature would be accepted at startup: the entry never calls the API and the shipped readiness probe is a TCP check on sshd, so such a
case would become Ready. Forcing it to fail readiness needs a product change (e.g. an API check in the entry/probe) and is not done here.
(2) Whole-bundle design: the failed `add` withdraws the bundle for everyone, so alice is also not admitted until a later successful
`reconcile` (the intended front replica count is persisted for that). (3) Only the two most recent container instances are visible in
Pod status. Not covered: revocation/refresh/audit, installer/offline/reboot, eight-user capacity. Unrun until the lead executes it.

## Seed lifecycle and replay (test_06c; UNRUN by the author)

Runs after `test_06b` and before `test_07`, with ONE fresh fixture identity (`erin`), distinct from alice, retired bob, dave and carol/20010. Public
commands only (`reconcile`, `remove`); no fixture-seam `add`, no credential read. The test stages the identity's generated PUBLIC key in the
root-private `state/seed/erin/authorized_keys` (what the future installer will do), mounts its bounded home slot (fixture-only; installed home
provisioning is unproven) and runs `reconcile`; the controller allocates the next UID and creates the owned SA/binding/credential/backend.
Required, each from an observation (a missing/ambiguous one fails): the permanent `seed.consumed/erin` marker (judge_seed_marker) binds
ledger/name/uid/gen/op and a key digest equal to the digest of the committed keys, with source `commit`; the A0 provenance journal, if still
observable, names exactly this identity/op/digest (otherwise it is recorded as `not_observable`, never as a pass); the seed entry is retired;
SA/binding server UIDs equal the recorded receipts and carry the exact ownership labels; backend Pod Ready; front bundle names alice+erin; SSH
login, the intended `op-<uid>-e1` username and node read through the delivered `hoss` context. An unchanged `reconcile` is judged from measured
front/backend Pod uids and container IDs, bundle hash, identity state files, next-uid, marker and live SA/binding server UIDs (exit status is not
evidence). `remove erin` is judged by the production bound current-epoch (1) receipt, revoked/cleaned markers, operation/proof disposal and retained
UID reservation, owned-object absence, refused SSH, and alice's uid/gen/home marker/login. Replay re-stages the consumed seed with a DIFFERENT valid
key and reconciles: judge_seed_replay requires unchanged marker, next-uid, identity dirs, owned SA/binding/credential Secret sets, bundle names and
pending set, the replayed entry retired, no route/identity for the name, both keys refused, and alice's service intact. Evidence key `seed` holds
booleans, fixed labels and judge outputs only.

Limits: component level on a disposable cluster. No independent post-removal API authentication probe (the production receipt is the evidence).
Audit attribution (plan §4.6, unrun by the author): the pinned disposable k3s server starts with the ACTUAL shipped `audit-policy.yaml` bound
read-only (its sha256 is in `hashes`) and a private, size/age-bounded audit log in the container's tmpfs. In `test_06c`, after the public reconcile
and Pod readiness and before any SSH command for the seeded identity, the fixture performs the identity's own `kubectl --context hoss get nodes`
inside its backend Pod (not via SSH, no impersonation) and requires exactly one fresh `ResponseComplete`, Metadata-level, HTTP 200, non-impersonated
`list` of core `nodes` by exactly `system:serviceaccount:hoss-backend:op-<uid>-e1` (admin, other users, stale, failed, ambiguous or body-carrying events
fail; unavailable/inconclusive data fails after a bounded window). Raw log lines are consumed in memory only; the evidence `seed.audit_attribution`
holds counts only. The controller never reads the audit file.
Not claimed: installer staging, systemd, scheduled/batch rotation, audit beyond that fixture attribution, operation watchdog, offline/reboot, or full appliance acceptance. Corrected wording: the producer case's
`limits` no longer says "no plain-removal revocation proof" (the accepted 9240a4d result proves the production receipt and disposal).
