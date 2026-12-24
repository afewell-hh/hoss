# HOSS jumpbox: installed controller / credential / installer contract plan (#83, epic #78)

Status: **PLAN ONLY (docs checkpoint, revision 3).** No script, manifest, config, builder, payload, installer, workflow or Makefile change accompanies it.
Nothing described as "planned" here is installed, wired or accepted. Revision 1 was written at base `96f3e84de7bff4f0c06abef7368935e69109463d`; revision 2
corrects it after review (findings and the lead's refresh decision are mapped in §10). Revision 3 adds lead decisions and source-verified CLI/API details. No runtime/test suite was run for these docs; the implementer reported interpreter denials without bypass.
Constants below (budgets, TTL, margins) are **initial provisional values** to be confirmed by the slice-1 tests; the *rules* that derive them are the contract.

## 0. What is accepted vs. what is still uninstalled

Accepted (fixture/component/packaging evidence, all from the PR98 branch):

| Milestone | Evidence (as reported by the lead; not re-run here) |
|---|---|
| Real frontend + per-identity backend topology in a Kubernetes fixture, lifecycle, invalid-fixture-credential rejection | tested source `c94455b3`, run 51279687004, artifact 17641031016, 52/52 tests, eight runtime checks. **Fixture only; bootstrap egress was allowed; not installed/offline/revocation proof.** |
| Legacy host fixture correction (root-runner guards) | `7e249849`, run 51284111822 |
| ONE pinned image archive containing both images | build 51289503816 / artifact 17643972743; 65,118,208 bytes; SHA256 `23bc23db884925a2ec50c6bb769e9e2dd63fae8a7f53cbd7a89fdd6e1504499d`; tags `localhost/hoss-jumpbox:appliance` and `localhost/hoss-front:appliance`; reviews CODE 7985974241 / SECURITY 7986076215 clean |

Still **uninstalled** (verified by reading the source at the base SHA):

* `appliance/hossfab/config.py:217-222` rejects `jumpbox.mode: container`; `appliance/hossfab/build.py:91-94` raises before staging;
  `appliance/hossfab/payload.py:47-49,58,68` refuses `params.jumpbox`; `appliance/installer/hoss-install.sh:44` refuses a trust anchor with
  `jumpbox == true`. So no ISO can currently activate any jumpbox.
* The installer code after line 44 (lines ~45-46, 81, 95-96, 146-160, 245-345, 377-410) is the **legacy single-pod** layout: it stages
  `hoss-jumpbox`, `manifests.yaml`, `audit-policy.yaml` only (`payload.py:17-19`), and its units call `/opt/bin/hoss-jumpbox reconcile`
  (`hoss-install.sh:340`, `TimeoutStartSec=900`). `hoss-topology`, `topology.yaml`, `backend.yaml.tmpl` are not in `JUMPBOX_ASSETS`
  (asserted by `test_jumpbox_topology.Posture.test_old_single_pod_manifests_untouched`).
* `appliance/jumpbox/host/topology.yaml:50` keeps the front at `replicas: 0`.
* `hoss-topology` supports only `add NAME UID TOKEN CA AK`, `remove NAME`, `reconcile` (`hoss-topology:391-394`). It **has no refresh, no mint and
  no seed command**: token and CA are input files, `add` refuses an existing name (`:336`), and the UID is chosen by the caller (`:339-340`,
  only checked against durable reservations). The legacy agent `hoss-jumpbox:96` is the only code that mints tokens, and it serves the blocked
  shared-container design.
* `hoss-topology` defaults today: `WAIT=90`, `READY_WAIT=120` (`:21`), `LOCK_WAIT=600` (`:24`), per-call `HOSS_KC_TIMEOUT` default 60 (`:26`).
  `backend_ready` waits `READY_WAIT` **per identity** (`:92-99`), so the unit-time worst case is not bounded by any single constant (§6).
* `hoss-install.sh:357`: the k3s unit sets no kubelet pid limit (no `pod-max-pids`/`podPidsLimit` anywhere in `appliance/`), although
  the architecture checkpoint §3 B2 assumes one. See §6.
* `appliance/jumpbox/host/audit-policy.yaml` attributes only `system:serviceaccounts:hoss-jumpbox` at Metadata for reads; the new layout's service
  accounts would live in `hoss-backend` and are **not covered** (§4.6).
* `hoss-backend-entry` re-reads the projected token every 10 s and keeps the previous copy if the new one is invalid (`:162-164`). That is **observed
  source behaviour, not the chosen installed refresh contract** (§4.4).

## 1. Selection: layout discriminator (no accidental legacy activation)

* **Config.** Keep `jumpbox.mode: none` default and valid. Keep `container` rejected exactly as today (it names the legacy shared pod).
  Add a *new* mode value `per-identity` (name distinct from `container`) that, once the activation slice lands, requires the single
  `jumpbox-image` artifact (already supported as the one-archive input) and is the only way to request a jumpbox.
* **Trust anchor.** Replace the boolean `params.jumpbox` by a **string** `params.jumpbox_layout: "per-identity/v1"`, written only by the builder in that mode. The
  installer accepts exactly that string. A trust anchor with the legacy boolean `jumpbox: true`, any other value, or both keys, is refused (today's
  `hoss-install.sh:40,44` refusal stays and is extended, never relaxed). `jq` already used at `:39` is enough.
* **Payload.** `JUMPBOX_ASSETS` is replaced (not extended) for that layout by the per-identity asset set in §6; the legacy asset tuple remains
  only behind the blocked boolean path and is deleted in the activation slice once nothing references it.
* **No override.** No environment variable, flag or seed key can select a layout. The existing `HOSS_JUMPBOX_ASSETS` path override in
  `hoss-install.sh:41` is a test seam for the asset *directory* only and must not influence the discriminator.
* **Scope.** New installs only. No in-place conversion of existing appliances, no change to released tags, no change to legacy CLI/app packs, no destructive migration.
  An existing legacy single-pod state (`state/jumpbox/*`, `retired-uids`, homes) is refused by the new controller with a diagnostic (§3.5), never silently adopted.

## 2. One authoritative durable ledger

**Authority: `$TOPO_STATE` (default `/var/lib/hoss/topology`, `hoss-topology:12`), root 0700, on the state partition, written only by
`hoss-topology` under its single host-wide lock** (`topo_locked`, `:378-385`). It already records per identity
`ident/<name>/{uid,gen,authorized_keys,relay,relay.pub,hostkey,hostkey.pub}`, `.removed-<name>.*` tombstones (never reused UIDs,
`topo_uid_reserved` `:316-328`), `front/hostkey`, `front/dirty` retry intent.
The following are **not** authorities and must not allocate or retire anything in the new layout: the legacy host agent's
`jumpbox/next-uid` and `jumpbox/retired/`, the legacy pod's `/data/identities` and `/data/retired-uids`, and `hoss-jumpbox-home.sh`'s
slot images (these are *consequences* of ledger state).

Every durable write uses a same-directory temporary file, persistence barrier, atomic rename and final barrier. Failure aborts the step but does **not** imply the rename was undone: recovery inspects the actual old/new state against the durable intent. A visible commit is never rolled back merely because the following phase/barrier acknowledgement was lost.

Planned ledger contents (all under `$TOPO_STATE`, one lock):

| Item | Definition |
|---|---|
| `ledger.version` | `per-identity/v1`, durable before reservations. Counter repair is permitted only within a valid versioned ledger whose complete reservation set can be read; unversioned/legacy state or unknown existing owned-prefix resources are refused, not adopted. |
| `next-uid` | monotonic counter, `>= 20001`. **Reserved-UID set = every UID in `ident/*`, `.removed-*`, `aborted/*` and `pending/*` records**; the counter is only a hint and is recomputed above the maximum of that set at every start. A burned counter value is therefore never "recovery": recovery is the pending record. Corrupt/missing counter with any existing record => recompute from the set; unreadable record => refuse. The UID is **allocated by the controller**; the caller-supplied `UID` of today's `add` stays only behind the test seam. |
| `ident/<name>/{uid,gen}` | `uid` immutable for the life of the identity; `gen` = **identity generation**, new only on a new onboarding (add after remove), never on rotation. |
| `ident/<name>/cred.epoch` | **credential epoch** `E >= 1` of the logical identity (same uid/home/host key/relay key/generation). Changes only through a completed rotation (§4.4). Distinct from `gen`. |
| `ident/<name>/cred.state` | nonsecret scheduling metadata for the *current* epoch: `{epoch, issued_wall, server_expiry_wall, refresh_at_wall, granted_seconds}` (§4.3). No token/secret. |
| `pending/<name>.add` | recoverable pending-add record (§3.1). |
| `pending-private/<operation>/old-epoch.token` | Runtime-only0600 proof credential under a 0700 root-only directory, captured durably before old SA/Secret deletion and retained across restart until revocation is confirmed; then durably unlinked. Never an image/ISO, metadata/evidence field or Pod mount. |
| `pending/<name>.rot` | durable rotation intent (§4.4). At most one per identity. |
| `aborted/<uid>` | tombstone of a rolled-back add: keeps the UID reserved forever; written only after its cluster objects are verified absent. |
| `.removed-<name>.<unique>` | tombstone from `remove`: unique suffix (not PID) with no-clobber rename; keeps UID reserved; `cleaned` marker only after SA(s), binding(s), Secret/Service/PVC/PV are deleted **and verified absent**. |
| `seed.consumed/<name>` | permanent seed-consumption marker (§3.5); never deleted, not even after `remove`. |
| home | `mnt/<name>.<uid>` slot (`hoss-jumpbox-home.sh ensure NAME UID`, `purge NAME.UID`, `hoss-install.sh:253-325`); created by `add`, **retained** (never reused, never adopted) on remove; rotation never touches it. |

**State-machine invariants (all commands):** (1) a durable intent that names every resource the step may create is written *before* the first side effect;
(2) every step is checked, a failure returns non-zero and leaves the intent pending; (3) nothing is published after a failed teardown or a failed validation;
(4) re-running is idempotent and resumes from the recorded phase; (5) UIDs are never reused or reassigned; (6) credentials never appear in argv, logs or evidence;
(7) **staging/intent is discarded only after every effect it could have produced is either committed or verified absent**;
(8) `add`, `remove`, `reconcile` (including seed and rotation) run under **one** `flock` taken **once** in the public entry point; internal phases are functions called
under that lock and never re-acquire it, so there is no nesting and no second ledger writer (§6 for the bound).

## 3. Root-admin command surface and state machines

Single entry: `/opt/bin/hoss-topology` (root, host; replaces `/opt/bin/hoss-jumpbox` in the new layout), reached over host SSH `2222`
(`hoss-install.sh:339`). Operators on port 22 can never reach it.

| Command | Contract | Existing? |
|---|---|---|
| `add NAME AUTHORIZED_KEYS_FILE` | §3.1 pending-add state machine. | Partly: mint, UID allocation, home ensure, SA/binding, validation gate, pending record are **new**. |
| `remove NAME` | rename to unique tombstone (UID stays reserved) -> pending removal finished by `apply_all`: front scaled to 0 and verified, bundle deleted, all backends deleted and verified gone, then identity Secret/Service/PVC/PV, **and (new)** every SA + binding of every epoch of this identity deleted and verified absent -> `cleaned`. Also cancels any `pending/<name>.rot` (the removal supersedes it; objects of the half-finished epoch are in the owned list and deleted). | Yes, except SA/binding deletion and epoch enumeration are new. |
| `reconcile` | one locked pass, in this order: (a) finish pending removals, (b) finish pending adds (complete or roll back, §3.1), (c) process **seed** (§3.5), (d) finish pending rotations and start rotations for identities due (§4.4; all due identities are batched into one coordinated recycle), (e) `apply_all` (backends Ready, bundle last). Unchanged state => no teardown, no republish. | Partly: (a),(e) exist; (b),(c),(d) new. |
| `rotate [NAME]` | admin-initiated epoch rotation now (same state machine as the scheduled one); no new credential concept. | New. |
| `list` | read-only, no lock, prints names, generation, epoch, pending phases. | New. |

There is **no separate `seed` or `refresh` command that takes the lock on its own** (the previous revision's `seed` and `refresh` are internal phases of `reconcile`).

### 3.0 Global admission/publication guard (every entry, every invocation)

Every code path that can admit an identity or publish the bundle (`add`, seed processing, `reconcile`, `apply_all`, and any call from a separate later invocation) first runs one guard, under the one lock, **before** its own work:
1. finish pending removals (§3 `remove`);
2. resolve every `pending/*.add` (§3.1; a removal tombstone wins);
3. **any `pending/*.rot` or unresolved `pending-private/*` operation => the guard fails closed: nothing is admitted or published**, including a new `add` of another identity, until rotation recovery completes (R-phases through R3c checkpoint and §4.5 validation of the credential **actually delivered for every identity whose credential state is not proven current**, not only the ones issued in this run). No old, unchecked credential can reappear through an unrelated add/reconcile.
Slice 1A implements the guard hook with steps 1-2 and, for step 3, refuses (exit non-zero, message) when it finds any rotation intent; the rotation producer itself is a later slice and no dummy rotation exists.

**Publication retry cap:** `K` is the per-call API timeout (`HOSS_KC_TIMEOUT`, 60 s); the publication/verification step is retried at most `PUBLISH_CAP = 3` times within one pass, after which the pass fails with the dirty intent retained for the next reconcile.

### 3.1 `add`: pending-add record and recovery

Phases, each durable before the next begins (record `pending/<name>.add` is rewritten by atomic rename at each phase change):

| Phase | Action (before moving on: checked + durable) | Effects that may now exist |
|---|---|---|
| A0 | **Write the pending record first**, containing: `name`, reserved `uid` (= max(reserved set)+1, validated), identity `gen`, `epoch=1`, key digest, optional `seed_src`, and the **exact owned resource identifiers**: SA `op-<uid>-e1`, ClusterRoleBinding `hoss-op-<uid>-e1`, Secret `hjb-cred-<uid>`, Service `hjb-<name>-<uid>`, PVC/PV `hjb-home-<uid>`, route entry `front-<uid>`/bundle membership, home slot id `<name>.<uid>`; phase `A0`. The UID is now reserved by the record itself. | none |
| A1 | advance `next-uid` above `uid` (durable). A crash between A0 and A1 is harmless: the set-based recompute sees the record. | counter |
| A2 | `home ensure NAME UID` (idempotent; slot mode 0700 root-first rule unchanged). | home slot |
| A3 | create SA + binding (names above). | SA, binding |
| A4 | mint + capture expiry (§4.3), then **API identity validation gate** (§4.5). Failure => stay at A4, retry next reconcile; nothing published. | token in root scratch only |
| A5 | write `hjb-cred-<uid>` Secret (token, CA, relay pub, host key) after all A4 checks passed. | Secret |
| A6 | **commit point:** staging directory (keys, relay key, host key, `uid`, `gen`, operation/ledger markers, `cred.epoch`, `cred.state`) atomically renamed to `ident/<name>`; phase `A6`. | identity directory |
| A7 | `apply_all` (backends Ready, bundle last). | pods, Service, PVC/PV, bundle |
| A8 | delete `pending/<name>.add` (durable) after A7 verified. | — |

**Restart rule.** On the next `reconcile` (boot oneshot or timer) every `pending/*.add` is resolved before anything publishes:
* **No matching committed identity exists**, and the recorded phase is **< A6**: **roll back by default** — delete every owned resource named in the record (SA, binding, Secret, Service, PVC/PV, route), **verify absent**, write `aborted/<uid>` (UID stays reserved), then delete the record and its staging. The home slot is retained (never reused: the UID is burned). If a delete fails the record stays and the command reports the exact resource; nothing is published meanwhile. An admin may instead re-run `add` only after the rollback finished (the name is free again; it will receive a new UID).
* **A matching committed identity exists, regardless of phase acknowledgement**, or phase **>= A6** with a validated commit: **complete forward** (A7, A8) idempotently by generation.
Recovery first inspects `ident/<name>`: an exact UID/gen/operation match is a committed identity and completes forward **even if the pending phase still says A5** (crash after rename before phase acknowledgement). A conflicting identity is a hard refusal; it is never deleted as rollback. Only when no matching commit exists may precommit rollback run. Staging and intent are never discarded while effects are unverified. A burned counter alone is not recovery.

**Removal wins over every pending add (including A6-committed with incomplete publication).** If `remove NAME` (or its tombstone) matches a `pending/<name>.add` (same name/UID/operation), removal durably *absorbs* the intent first: the pending record is moved into the tombstone (`.removed-*/absorbed-add`, preserving ownership markers, reserved UID and `seed_src`/seed history) by atomic rename before the record is discarded. Recovery then never completes that add forward; the tombstone's owned-resource list is the union of the add intent and the identity. A later explicit admin `add` is a new UID/gen/operation.

Each intent also carries a stable operation identifier and ledger/installation identity. Before create, an existing resource is accepted only if its ownership markers match that intent; otherwise refuse. Persist server-returned object UIDs and use UID-aware deletion/preconditions. A crash before saving the returned UID recovers by exact operation/ledger ownership markers, never by a predictable name alone. Existing unknown home slots are not adopted or purged.

### 3.5 Fresh seed / onboarding and durable consumption

The installer does **not** allocate UIDs or write operator directories in the new layout (today it does: `hoss-install.sh:383-387`, legacy shape, replaced in the activation slice).
It stages only the validated public keys of the seed as `$TOPO_STATE/seed/<name>/authorized_keys` (0700 tree, public keys only; existing seed validation
`:146-160` incl. reserved-name and trailing-hyphen rules retained). Seed is processed **inside `reconcile` step (c)**, under the one lock, by this ordered rule per `seed/<name>`:

1. Resolve any pending add/removal first. A consumed marker, matching committed identity, or completed-onboarding/removal history means the seed is consumed: persist a missing marker from that committed history and delete the seed entry. A pending or **aborted-before-commit** add is not proof of consumption: retain the seed until recovery finishes; after verified precommit rollback it may retry with a fresh reserved UID. Never mark such an unsuccessful onboarding consumed. Administrative removal/committed history always prevents replay.
2. Otherwise run `add` with `seed_src=<name>` recorded in the pending record (A0).
3. When the add reaches A6 (commit), write `seed.consumed/<name>` = `{name, key_sha256, uid, gen, consumed_at}` (durable) **before** deleting `seed/<name>`; if the marker write fails the seed entry is kept and the step retried.
4. Delete `seed/<name>` (durable). A crash anywhere after A6 is recovered by rule 1 (identity present => marker written, entry deleted, no add).

`seed.consumed/<name>` is permanent: **a later `remove` does not delete it**, and the tombstone retains removal history and reserves the UID, so replaying a seed (re-staged, copied back, or left by a crash) can never resurrect removed keys with a fresh UID. A seed entry for an already-present name is ignored (never re-adds, never changes keys); key changes are admin `remove` + `add` (new identity). More than 8 seed entries are refused by the installer and again by the controller. If a pre-ledger/legacy layout is found (`state/jumpbox/*`, or `$TOPO_STATE` with identities but no recoverable reserved set) the controller refuses with a diagnostic and does nothing.

**Implementation checkpoint (uninstalled `hoss-topology`, authored unrun; Linux CI authoritative).** `reconcile` = `topo_reconcile`: guard (ledger, pending removals, rotation barrier, pending-add recovery) → `topo_seed_pass` → `topo_apply_all` (one coherent publication). Installer staging, builder/payload wiring and scheduling are NOT implemented. Seed shape: `seed/<name>/authorized_keys` only (symlinks, extra files, dot/unknown entries, bad names/keys, >8 entries refuse the whole pass). Capacity (existing identities + not-yet-consumed seeds) is checked read-only before any marker, UID reservation or cluster call. Consumption marker `seed.consumed/<name>` (`ledger name key_sha256 uid gen op source consumed_at`; `source` = `commit` | `history` | `tombstone`) is written durably from validated committed/tombstone history, never overwritten or deleted, and a foreign-ledger or malformed marker refuses. Onboarding is `topo_add_prod` with `seed_src=<name>` journaled in the A0 pending record (carried through every phase rewrite and validated against the record's name) and `NOAPPLY=1` (stops after the A6 commit; the pass does not publish per seed). Order after commit: marker → seed deleted → (later, once) publication. Aborted-before-commit attempts leave only `aborted/<uid>`; the seed is retained and retried with a fresh UID. Partial pass: seeds commit one at a time in name order; the first failure stops the pass non-zero before any publication; earlier commits stay journaled (pending A6) + consumed and publish with the next reconcile; no all-or-nothing claim. A committed-but-unpublished rotation defers seed onboarding (marker/history bookkeeping still runs). Tests: `SeedOnboarding` in `appliance/tests/test_jumpbox_ledger.py` (already collected by `test-jumpbox`; no new module). Findings 5030231500 (consumption/removal) and 5030448799 map to the rules above and those tests.

**Recovery checkpoint (uninstalled, authored unrun; no installed claim).** The seed pass now: (a) fails on any directory-enumeration error (never reads an error as "empty"); (b) counts interrupted empty entries against the §3.5 limit together with staged ones; (c) performs every read-only check (marker validation, history classification **including committed-history consistency**, capacity) before it retires interrupted empty entries, markers-only entries or consumes anything, so a refusal leaves the staged input untouched; (d) for the matching pending add or the add absorbed into a removal tombstone requires the journaled `keysha` to equal the digest recomputed from the committed keys, else refuses without consuming, publishing or touching recovery state (marker digest is always the original committed one, even with a different re-staged key); (e) keeps the seed until a successful durability barrier after the marker rename (a failed final sync keeps the seed, publishes nothing; the retry deletes only after a successful barrier, same UID, no second add). Evidence: `SeedOnboarding` tests for pending-removal recovery across separate locked reconciles (withdrawal and bundle publication counted separately), final-sync failure, enumeration errors, mixed over-limit input, inconsistent pending/absorbed journals, interrupted-A6 and tombstone digest. Rollback: revert these uninstalled commits.

## 4. Credential producer, authority, expiry, rotation, revocation, audit

### 4.1 Authority

The only holder of cluster-admin is root on the host: the k3s admin kubeconfig `/etc/rancher/k3s/k3s.yaml` (`hoss-topology:23`). It is never mounted into any pod, image, ISO,
Ignition payload or artifact. The front reads only `front-bundle` in ns `hoss-front` (Role `topology.yaml:27-42`, `get,list` Secrets in that namespace).

### 4.2 Per-identity API identity (epoch-qualified names)

One ServiceAccount **per identity per credential epoch** in `hoss-backend` (not readable by the front): `op-<uid>-e<epoch>`, and a ClusterRoleBinding `hoss-op-<uid>-e<epoch>` to the existing
least-privilege `hoss-operator` ClusterRole (`nodes get/list/watch`; `topology.yaml:156`). Names are tied to the **UID** (never reused) and the **epoch**, so a re-added operator name or a
rotated epoch can never match an old binding, and audit usernames are unambiguous (`system:serviceaccount:hoss-backend:op-<uid>-e<epoch>`; the controller maps uid -> operator name from the ledger, since the name is not in the username).
Labels `hoss.dev/uid`, `hoss.dev/epoch` on every owned object let removal enumerate all epochs.

### 4.3 Mint, authoritative expiry, TTL

* Capture the TokenRequest response using `kubectl create token <sa> --duration=<TTL> -o json` into a root-only response file, then extract `status.token` to a 0600 credential file and `status.expirationTimestamp` to nonsecret scheduling metadata. The token never enters argv/env/logs. JSON output is documented by the [kubectl reference](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/); the response fields and the fact requested duration may differ from the grant are defined in the [pinned v0.37.3 API types](https://github.com/kubernetes/api/blob/v0.37.3/authentication/v1/types.go#L166-L220) (lead inspected 2026-12-23). These references establish the interface; the actual pinned-k3s/client invocation remains to be demonstrated in the implementation fixture. No local token decoding is authentication evidence.
* `TTL_REQUEST` is **not authoritative**: the API server may grant a shorter or longer lifetime. Persist only nonsecret `cred.state`: `issued_wall` (controller wall clock at response), `server_expiry_wall` (from the response), `granted_seconds = server_expiry - issued`.
* **Hard maximum.** `TTL_MAX = TTL_REQUEST + SKEW` (`SKEW=120 s`). A grant longer than `TTL_MAX` is **rejected**: the new SA + binding are deleted and verified absent, nothing is published, exit non-zero (phase stays in the intent). A grant too short for the configured reconciliation cadence, bounded remaining rotation/validation/publication work and clock margin is rejected the same way. `TTL_MIN` must be derived and tested with those constants, not assumed to be 600 seconds. Recheck remaining server-issued validity immediately before admission; an expired/insufficient candidate cannot publish. Scheduling uses actual expiry, never requested duration.
* **Schedule.** `refresh_at_wall = issued_wall + granted_seconds/2` (a rotation takes bounded minutes, §6, and is retried each reconcile). Rotation is due if `now >= refresh_at_wall`, **or `now < issued_wall` (clock regression/unset RTC), or `cred.state` is missing/unparseable** (treated as due, never as valid). The controller never relies on the guest clock for *safety*, only for *when to rotate*; expiry itself is enforced by the API server. Schedule early enough to cover the service cadence and bounded work plus `2*SKEW`; reject grants that cannot support that schedule. This is not a promise of uninterrupted API availability during failures: exhausted budget/API failure leaves a pending, unpublished rotation and reports actual expiry. No expired credential is admitted as Ready.
* **Lead default: `TTL_REQUEST = 3600 s`**, retaining the existing one-hour request rather than silently extending exposure to 24 hours. Rotation is batched and deliberately ends SSH sessions; document that operational consequence. A later TTL change requires an explicit design/evidence decision. Actual granted expiry and the above admission/scheduling bounds remain authoritative.

### 4.4 Rotation (replaces same-SA mint-and-hot-copy)

Same-SA re-mint leaves earlier tokens valid until their own expiry and contradicts revoke-before-refresh, so it is **not** used. Rotation moves the same logical identity (uid, home, generation, relay key, backend host key, front host key) from epoch `E` to `E+1`:

| Phase | Action | If it fails |
|---|---|---|
| R0 | write `pending/<name>.rot` = `{name, uid, gen, from=E, to=E+1, owned: SA/binding names of both epochs, phase}` and capture the old-token proof file durably **before any old-epoch deletion or replacement**. Missing proof blocks progression. Batch: all due identities are listed in one coordinated recycle. | nothing changed |
| R1 | withdraw: delete bundle Secret, scale front to 0, **verify gone** (existing `topo_teardown_all` front part). | stays R1; old bundle may still be live until verified => reported "front not yet withdrawn" |
| R2 | delete **all** backend pods (the old sessions/processes end with the pods) and **verify gone**. | stays R2 |
| R3 | revoke old epoch: delete `hoss-op-<uid>-e<E>` binding then SA `op-<uid>-e<E>`, verify absent; then **verify the old credential is rejected** by presenting the old token (copied durably from the old `hjb-cred-<uid>` into a 0600 proof file under a 0700 operation-private directory **before** deleting/replacing the Secret) through a fresh minimal kubeconfig using `user.tokenFile` and requiring an explicit authentication rejection (HTTP401, or a successful TokenReview with `authenticated:false` and no review error). HTTP403 alone is not proof the credential is revoked; network/query errors are not rejection. | **no mint, no republish.** Stays R3; the report states exactly: "SSH withdrawal must be verified; old credential rejection is unconfirmed; recorded expiry is `server_expiry_wall`" with the phase. Missing proof is `blocked`: do not mint or publish a replacement, and do not treat unavailable verification as success. Keep the private proof file across restart until rejection is confirmed; then durably write the matching R3c revocation checkpoint (ledger/operation/UID/epoch) BEFORE unlinking the proof (no checkpoint, no unlink; same for `remove`, §4.7 (5b)). The rotation/checkpoint producer is deferred and NOT installed. The proof is never metadata, evidence or a Pod mount. |
| R3c | **revocation checkpoint (before the proof is unlinked):** after rejection is confirmed, durably write nonsecret `pending-private/<operation>/revoked.ckpt` = `{ledger_id, operation, name, uid, from_epoch, verified_at}` (atomic rename + barriers; **no credential**), and only then unlink `old-epoch.token` durably. Recovery rule: proof present => re-verify or accept checkpoint; **proof absent AND a checkpoint matching exactly ledger/operation/UID/epoch => accepted (revocation already verified)**; proof absent without such a checkpoint, or a checkpoint that does not match => `blocked`, never success. Same ordering for `remove` (§4.7). | stays R3c; the proof is NOT unlinked until the checkpoint is durable |
| R4 | create SA/binding `e<E+1>`; mint + capture expiry; enforce TTL bounds (§4.3). | stays R4 |
| R5 | **API identity validation gate** (§4.5) on the new credential. | stays R5; nothing published |
| R6 | write the new `hjb-cred-<uid>` Secret contents, update `cred.epoch` + `cred.state` (durable). | stays R6 |
| R7 | `apply_all`: recreate backends, wait Ready, publish the bundle **last**; then delete `pending/<name>.rot`. | stays R7 (recoverable; nothing published until Ready) |

Properties: the logical UID/home/host keys are untouched; replacements are admitted last; any phase failure keeps the intent and returns non-zero; "rotated" is claimed only after R7. **API unavailable:** before R1 is verified, the old frontend/sessions may still exist and must be reported as not withdrawn. After verified R1, SSH remains withdrawn while R3 is pending; the old API credential may remain valid until its actual server expiry. Never claim either withdrawal or revocation before its verification. Operators lose SSH for the duration. `hoss-backend-entry`'s 10 s re-read loop still exists in the image; in this contract the Secret content changes only inside a rotation while no backend pod exists, so the loop never observes a hot swap.

### 4.5 API identity validation gate (production, before any publication)

Before the first Secret/bundle publication (add A4/A5, rotation R5/R6) and again before `apply_all` publishes the bundle for any identity whose credential was (re)issued in this run:

1. API readiness: `/readyz` OK and `get nodes` shows the node Ready (admin credential, bounded retry `API_READY_CAP`).
2. For the **credential that will actually be delivered** (read back from the Secret/scratch, not the in-memory copy), root uses a fresh minimal root-private kubeconfig containing only the intended API server/CA and a `user.tokenFile` reference: `auth whoami` must return exactly `system:serviceaccount:hoss-backend:op-<uid>-e<epoch>`, and an actual `get nodes` must succeed; an authorization-only probe does not replace the intended read. Bounded retry for RBAC/SA propagation (`VALIDATE_CAP`, 60 s, per-call timeout `K`). Wrong username, 401, 403 or timeout => **fail**.
3. On failure: the intent (A4/R5) is retained, **nothing is published**, an exit status and message name the identity and phase; after `VALIDATE_ATTEMPTS=3` reconcile cycles the intent is marked `blocked` (visible in `list`) and still unpublished. A valid-looking token with a missing/wrong SA or missing binding therefore never reaches an operator. One failing identity blocks the whole bundle (existing whole-bundle fail-closed semantics; whether to publish the others is an open lead option).

Local cap implementation (`vcap_call`): each gate call is synchronous and bounded only by the production `kc`/`uc` `timeout`, which owns its child and signals that child's process group; the helper never walks `/proc` or signals guessed PIDs (§6.1 ownership rule). The per-call limit passed down is `min(K, remaining window)` in decimal seconds at 1 ms resolution (fractional `K`, e.g. `0.5`, is preserved), so a configured `K` is never enlarged. `K` unset or empty means 60; any other value that is not a positive decimal number (non-numeric, `0`, negative, exponent form) is rejected before the call runs (`vcap_call` returns 1 with a message) and is never replaced by a default. A result that arrives after the window is discarded (fail closed); `timeout`'s own kill grace may add a few seconds beyond the window, which the late-result check covers. There is no polling delay, so fast calls cost nothing extra. `VALIDATE_WAIT=0` is a single unclamped attempt. This is not the whole-pass watchdog (separate slice).

No nonexistent `--token-file` CLI flag is used. The minimal kubeconfig contains no admin certificate/token, inherited context, credential plugin or impersonation; a successful admin request is not operator readiness. The existing backend tokenFile configuration is the source-compatible mechanism.

Entry validation (`hoss-backend-entry` syntax/ed25519 checks) and TCP Ready of the pod remain defence in depth but are **not** evidence that the credential works.

### 4.6 Audit attribution (new namespace coverage)

The new layout ships its own `audit-policy.yaml` revision with rule 1 as `userGroups: ["system:serviceaccounts:hoss-backend"]` Metadata (the `hoss-jumpbox` group stays only for the blocked legacy path; the mutation rule stays). `omitStages: RequestReceived` stays, bodies never logged. **Status: policy and fixture check implemented at this checkpoint (uninstalled, unrun by the author).** The shipped policy now has the ordered rules backend group (Metadata), legacy group (Metadata), mutations (Metadata), final None; `test_jumpbox.ManifestPosture.test_audit_policy_attributes_operators` pins the exact list. The evidence slice is `test_06c` in the topology runtime fixture (details below). Checks:
* unit test: the shipped policy's first rule matches `system:serviceaccounts:hoss-backend`;
* evidence slice (own disposable cluster, benign): the validation gate's `get nodes` is a Metadata audit event whose `user.username` equals the expected `system:serviceaccount:hoss-backend:op-<uid>-e<epoch>`, verb `list` (`kubectl get nodes` reads the collection), resource `nodes`; the lead's run reads the audit file on the host. Production does **not** gate publication on the audit file (rotation/async lag); a missing event is logged as a warning only. **Distinct from the controller gate:** the accepted audit read ran in the runtime fixture *after* reconcile and *before* SSH; it is evidence that the identity is attributed, not the controller's pre-publication gate (§8d, `topo_deliver_gate`), which reads no audit data. Existing audit wiring alone (K3S_EXTRA `hoss-install.sh:326`) is not treated as proof of attribution.

### 4.7 Revocation: what is and is not guaranteed (`remove`)

Order: (1) tombstone and durable root-private old-token proof capture before any credential Secret deletion; (2) bundle deleted, front scaled to 0 and **verified** gone; (3) all backend pods deleted and **verified** gone; (4) identity Secret/Service/PVC/PV deleted; (5) every epoch's SA and binding deleted and verified absent, then the captured old token is required to be rejected (as R3; unavailable proof blocks completion, and is never a success fallback; Kubernetes validates the SA UID of a bound token, so deleting the SA is expected to invalidate it — **to be demonstrated by the §8 check, not assumed**); (5b) as R3c: durably write the nonsecret revocation checkpoint (ledger/operation/UID/epoch) **before** unlinking the proof token; a recovery that finds no proof accepts only a matching checkpoint; (6) `cleaned`. Failure at any step: non-zero, tombstone pending, retried first by every later `reconcile`. "Revoked" is claimed only after (6); if (5) fails the statement is "SSH access removed; API token valid until `server_expiry_wall`".

### 4.8 Failure / recovery matrix

| Failure | Behaviour required | Claim allowed |
|---|---|---|
| API unreachable at `add`/rotation start | refuse before any effect; pending record only if already past A0/R0 | nothing published |
| List/query failure during teardown verification | not "gone" (`wait_gone` treats API error as not verified) | teardown incomplete, nothing republished |
| Delete failure (bundle, pods, Secret, SA, binding) | non-zero, tombstone/intent stays pending, next reconcile retries first | **not** revoked; state exact step |
| Storage/persistence failure (ENOSPC, `sync` fail) on ledger/UID/pending write | refuse before side effects; barrier failure on commit => identity not admitted | nothing admitted |
| Crash mid-add | recovery rule §3.1: < A6 roll back (verified), >= A6 complete forward; never discard staging with unverified effects | no duplicate identity, no leaked SA/binding/home reuse |
| Crash after publication, before seed entry deletion | §3.5 rule 1: marker written, entry deleted, no add | no resurrection |
| Seed replayed after `remove` | marker/tombstone => ignored | removed keys never return |
| Crash mid-remove | tombstone pending => finished before any publish | access withdrawn at (2) at the latest after next reconcile; **window = time until the next reconcile or an admin `remove`/`reconcile` run** |
| Crash/failure mid-rotation | intent resumes at recorded phase; front stays withdrawn until R7 | old API token valid until revoked at R3 or `server_expiry_wall` |
| Revocation of old epoch fails | no mint, no republish | "old credential not confirmed revoked" + phase |
| Valid-looking token, missing/wrong SA or binding | blocked at §4.5, retained intent | nothing published |
| Server grants shorter/longer TTL than requested | §4.3 bounds: out-of-range rejected + new SA revoked | no claim beyond granted expiry |
| Partial restart (front up, one backend down) | publication requires Ready backends | route absent => login refused |
| Budget exhausted / process killed mid-operation | stop at a safe boundary or be killed; intent persisted; next reconcile resumes (§6) | pending phase reported |
| Lock busy | bounded wait, refuse with "operation in progress since T" | no state change |
| Expired token | API calls return Unauthorized; SSH unaffected unless rotation is stuck | n/a |

## 5. Scope of the accepted invalid-credential evidence

The fixture test proves the **backend entry validation** rejects a malformed credential (exit 65, not Ready, nothing published; helper returned 1 after 106.2 s). It does **not** prove a
syntactically valid but revoked, expired or wrong-role token is refused by the API; §4.5 makes that a production gate and §8 plans the API-level checks with the operator's own credential
on an own cluster. No cryptanalysis, token disclosure/forgery or cross-user process probing is planned or permitted.

## 6. Payload, mounts, units, resources, and the operation budget

**Assets to ship (new layout), host side of the Ignition payload (`payload.py:70-75`, files land via `hoss-install.sh:327-345`):**
`hoss-topology` (-> `/opt/bin/hoss-topology`), `topology.yaml`, `backend.yaml.tmpl`, the new-namespace `audit-policy.yaml` (§4.6, -> `/etc/hoss/jumpbox/`), `hoss-jumpbox-home.sh` (generated by the
installer heredoc `:253-325`). `hoss-jumpbox` (legacy agent) and `manifests.yaml` stop shipping. **Image:** the archive is copied from `$STAGE/jumpbox-image` to
`state/k3s/agent/images/hoss-jumpbox-image.tar` (`:380`); k3s imports **both** tagged images from it (pull policy `Never`); the installer must verify offline that both tags are in the archive manifest (`tar`/`jq`).

**Host tools relied on (to be confirmed present on the pinned Flatcar image by the lead, not assumed):** `bash`, `jq`, `ssh-keygen`, `flock`, `timeout`, `sha256sum`, `sync`, `mktemp`, `mv -T`, `date`,
`awk`/`sed`/`od`, `find`, `fallocate`, `mkfs.ext4`, `mount`, `stat`. No host Python, no new packages. `flock`, `timeout`, `ssh-keygen` are first-runtime-check items.

**Units (source-derived ordering):** `hoss-state.service` -> `hoss-jumpbox-home.service` (`Before=hoss-k3s.service`, `:338`) -> `hoss-k3s.service` (`10-jumpbox-home.conf` `:333`) -> new
`hoss-topology-reconcile.service` (oneshot, `After=hoss-k3s.service`, `Wants=hoss-k3s.service`) + `.timer` (boot + 10 min as `:341`); `ExecStart=/opt/bin/hoss-topology reconcile` (seed runs inside it, §3.5).
Host admin `sshd.socket` stays 2222 (`:339`), operators on 22 via the front `hostPort`. Hedgehog/Fabricator systemd recipes were **not inspected**; no external citation (unverified).

### 6.1 One enforced whole-operation budget (replaces "TimeoutStartSec >= WAIT+READY_WAIT*8 = 900")

The previous900-second "complete all sequential waits" claim was wrong, and revision2's phase sum was also incorrect. Use a bounded, **resumable pass**, not a promise that eight degraded identities complete in one invocation:

* `LOCK_WAIT=60`, `OP_BUDGET=900`, `WATCHDOG_GRACE=30`, `STOP_GRACE=30` are the initial lead limits. The operation clock starts after acquiring the lock; lock wait is separately bounded. Before every external call/wait use the smaller of its phase cap and the remaining pass budget, reserving enough time for shutdown/intent persistence. When work cannot fit, retain the current durable phase, return pending/nonzero and resume next pass. Do not restart already completed side effects or publish an incomplete batch.
* An independent watchdog enforces the pass deadline plus watchdog grace. All owned helper work must be stopped/reaped before releasing ownership/returning; no guessed PID-tree walk or signaling after ownership release. Installed service shutdown uses its own systemd cgroup (`KillMode=control-group`), with tested behavior for actual timeout-wrapped helper descendants. Interactive execution needs an equally bounded ownership-aware path; this is an implementation/evidence obligation, not a claim the current helper already meets it.
* Derive `TimeoutStartSec >= LOCK_WAIT + OP_BUDGET + WATCHDOG_GRACE + STOP_GRACE = 1020 s`. A test recomputes it from shared controller/unit constants. Phase caps and multi-pass progress are tested under slow/failing APIs; no full eight-identity worst-case sum is asserted to fit 900 seconds. The old sequential readiness strategy may be changed to a shared bounded readiness phase, with each query still bounded by remaining budget.
* The timer and actual granted token lifetime must be considered together. Initial/rotated credentials need enough remaining lifetime for bounded validation/publication and the next safe reconciliation schedule. Failure, deadline exhaustion or clock uncertainty never permits expired/unchecked publication; report the pending phase and actual expiry. Do not claim availability during an API outage.
* SIGTERM/stop or budget exhaustion leaves the already durable intent recoverable. An admin command waits at most the lock bound, then reports operation-in-progress; a failed/delayed removal is not reported as completed revocation.

**Resource budget on 4 CPU / 8 GiB (existing constants, unchanged):** backends `requests 100m/128Mi, limits 250m/384Mi` x 8: 2 CPU / 3 GiB limits, 0.8 CPU / 1 GiB requests; front `requests 100m/128Mi, limits 500m/256Mi`
(pod PID budget 256). Aggregate limits 2.5 CPU / 3.25 GiB, leaving 1.5 CPU / ~4.7 GiB for k3s, Flatcar, control. **Open:** `hoss-install.sh:357` sets no kubelet per-pod PID limit, so the checkpoint's backend PID ceiling (§3, B2) does not exist in code; whether
`--kubelet-arg=pod-max-pids=<n>` (usual form; **unverified against the pinned k3s**) is added is a lead decision in slice 3, with a runtime check that cgroup `pids.max` is exposed on the Flatcar guest.

## 7. Ordered implementation sequence (each slice: owner, prerequisite, checks, evidence, rollback)

Owners: jumpbox/** + shared config/build/payload/installer = #83 implementer; `.github/**`, `Makefile` = lead; `apps/**` = #84 (handoff gated); #85-87 dependency-gated.

| # | Slice | Files | Prereq | Positive / negative checks | Evidence | Rollback |
|---|---|---|---|---|---|---|
| 1 | **Trusted credential/controller path** in `hoss-topology`: set-based UID reservation, pending-add record + recovery (§3.1), seed consumption markers (§3.5), epoch-qualified SA/binding, TokenRequest-response mint with server expiry + TTL bounds (§4.3), production validation gate (§4.5), rotation intent state machine (§4.4), full-epoch teardown, unique no-clobber tombstones, one-lock single-entry structure and deadline/watchdog budget (§6.1). `add` arg compatibility only behind the test seam. | `appliance/jumpbox/host/hoss-topology`, `topology.yaml` (SA namespace/RBAC), new-namespace `audit-policy.yaml`, `appliance/tests/test_jumpbox_topology.py` | this plan accepted | `+` add/rotate end with identity validated and Secret only then; rotation keeps uid/gen/home/host keys. `-` per-phase crash injection for add (< A6 rolls back verified, >= A6 completes), for seed (crash after publish before entry delete; replay after remove adds nothing), for rotation (each phase); old-epoch revocation failure => no mint/republish; wrong-SA/missing-binding token blocked at gate; overlong/short grant rejected and revoked; token never in argv/log (recording fake kubectl); corrupt/missing counter recomputed from set / refusal on unreadable record; budget: a fake slow API makes the run exit at a safe boundary and resume; unit-vs-constants timeout test. | ordinary CI + current-head CODE and SECURITY; one bounded real-k3s check on the existing opt-in topology runtime fixture (§8) | revert commit; nothing installed |
| 2 | **Builder/payload/config discriminator** (still no activation): `jumpbox.mode: per-identity`, `params.jumpbox_layout`, new asset tuple, trust-anchor rejection of legacy boolean/mixed values. | `hossfab/{config,build,payload}.py`, `tests/test_config.py`, `test_jumpbox.py` | 1 | `+` node-only build bytes unchanged (`PayloadPlumbing.test_node_only_ignition_unchanged`). `-` legacy boolean, unknown layout string, both keys, container mode, env override all refused in builder AND installer. | ordinary CI + reviews | revert |
| 3 | **Installer wiring behind the gate**: state/home ordering (existing), archive placement + two-tag presence check, reconcile oneshot/timer with derived `TimeoutStartSec` (§6.1), seed staging as public keys only, 2222/22, kubelet pid-flag decision, no legacy ledger writes. Activation stays refused until slice 4 passes. | `installer/hoss-install.sh`, `tests/test_jumpbox.py` (`InstallerJumpbox`) | 2 | fake-tool installer: units/files exact, unit timeout >= derived budget, no secrets in Ignition, legacy layout files absent, seed with 9 operators refused, missing tag refused, home slot failure fails the install | ordinary CI + reviews; Linux root-run installer fixture | revert |
| 4 | **Activation + exact-source offline proof (lead-run):** enable `per-identity`, front replicas via the controller after backends Ready, QEMU harness mode `--tests jumpbox` updated. | `topology.yaml`, harness | 3 | `+` operator SSH 22, host admin 2222, `hoss` context, Ready, reboot persistence (including a reboot mid-rotation fixture), two instances with unique keys/identities, 8-operator budget. `-` removal drops sessions then refuses key; invalid credential; API-level revoked/expired token Unauthorized; unauthorized verbs Forbidden; audit event per §4.6. | lead KVM run, just-in-time VM with explicit 8 h STOP and verified scheduling, proactive stop/delete of **all** owned VM/disks/IP/firewall/subnet/VPC with absence evidence | revert activation commit; no destructive migration |
| 5 | Rollback/migration notes, docs close-out | docs | 4 | doc review | — | revert |

Every new head: standalone `@codex review` for CODE and SECURITY, finding dispositions, existing required CI, then lead acceptance before matching-head normal merge; only then Done. #84 shared-file handoff happens after slice 3 and is a separate lead decision.

## 8. Runtime checks planned (own disposable cluster only, benign)

* Credential API checks with the operator's own SA token: `auth whoami` equals `system:serviceaccount:hoss-backend:op-<uid>-e<epoch>`; `get nodes` OK; `get secrets -A`, `get pods -A`, mutations (server-side dry run) Forbidden.
* Lifecycle: after rotation the **epoch-E token is rejected** (R3 check) and the E+1 token works; after `remove` the same token is rejected once the SA is gone; a short test TTL expires and is rejected; a token for a *different* SA without the binding is Forbidden; a granted lifetime outside `[TTL_MIN, TTL_MAX]` is rejected and revoked (use a fixture API/flag that grants out-of-range, if the pinned API server supports it — **unverified**; otherwise cover this branch at unit level with a recorded response).
* Audit: the validation `get nodes` appears with the expected username (§4.6). The accepted audit read happened after reconcile and before SSH; it is separate from, and does not replace, the controller's delivered-credential gate (§8d).
* These are authn/authz behaviour checks on our own fixtures, not disclosure tests. No cryptanalytic reproduction, token forging/disclosure attempt, or probing of other users' processes.

## 8a. Slice 1A implementation status (hoss-topology, still UNINSTALLED)

Implemented in `appliance/jumpbox/host/hoss-topology` (tests: `appliance/tests/test_jumpbox_ledger.py`, wired by the lead): versioned ledger + installation id (`ledger.version`/`ledger.id`, fresh state only; unversioned/legacy/unknown state refused), reserved-UID set over active/pending/aborted/removed with `max(valid counter, highest reservation+1)` and set-based counter repair, pending-add journal A0/A5/A6 written before the first cluster side effect, ownership labels `hoss.dev/ledger`+`hoss.dev/op` on the credential Secret, provenance check before touching an existing Secret, recovery (removal wins/absorb, committed match completes forward after a *successful* barrier, conflict refused, precommit rollback by label selector -> `aborted/<uid>` -> dispose), retirement of committed intents only after verified publication, global guard hook that fails closed on any rotation intent.
**Proven by fixture only / not proven:** deletion uses `kubectl delete -l <ledger+op>` (no UID-precondition flag exists; server object UIDs are not yet persisted); fake kubectl approximates selector semantics. **Compatibility seam:** `add NAME UID|auto TOKEN CA AK` still takes caller token/CA files; numeric UID is a test seam, `auto` uses the allocator. **Deferred:** TokenRequest/SA epoch producer, rotation + checkpoints (§4.4 R3c), seed producer, API credential gate, global pass watchdog, payload/config/installer activation, public `add NAME AK`.

## 8b. Slice 1B implementation status (initial credential producer, still UNINSTALLED)

**Status of this section: written without being able to execute anything.** The authoring session's shell policy denied every interpreter, so `bash -n`, shellcheck, the unit tests and `make review-kit` were NOT run for this slice. Nothing here is verified by execution; treat it as unreviewed source until the lead's CI run.

Implemented in `appliance/jumpbox/host/hoss-topology` (`topo_add_prod`; tests: class `Producer` in `appliance/tests/test_jumpbox_ledger.py`, wrapper-fake evidence only, not a real API server):
* Production entry `add NAME AUTHORIZED_KEYS`: allocator-chosen UID, epoch-1 `op-<uid>-e1` ServiceAccount and `hoss-op-<uid>-e1` ClusterRoleBinding created with `kubectl create -f` (never apply), labelled `hoss.dev/ledger`+`hoss.dev/op`+uid+epoch; pre-existing objects of those names are refused and never touched. Server UIDs are recorded in the journal; a crash between API create and UID receipt is recovered by exact ledger+op selector.
* Token via `kubectl create token ... -o json` into root-private scratch (0700 dir, 0600 files); never argv/env/log. Grant must be within `TTL_MIN`(1860)..`TTL_REQUEST+SKEW`(3720) from the server `expirationTimestamp`; malformed responses refused.
* Gate before the credential Secret: minimal kubeconfig with `tokenFile`, `auth whoami` must equal `system:serviceaccount:hoss-backend:op-<uid>-e1`, and `get nodes` must show a Ready node. Remaining validity is rechecked after the gate, after the Secret and at the commit point.
* Removal supersedes a pending add and deletes the epoch SA/binding with a get-UID/compare/delete/verify step; a UID mismatch is refused and keeps the tombstone pending. Reconcile refuses an expired credential (fail safe).
* Caller-supplied token/CA/numeric UID (`add` with 5 args) is refused unless `HOSS_TOPO_FIXTURE_SEAM=1`.

**Not implemented (remains open; rotation and R3c checkpoints are now in §8c, batch rotation and plain-removal proof are still deferred):** seed producer, A2 home ensure, `hoss-backend` audit policy, global pass watchdog, systemd/installer activation, installed acceptance, #84/#85-87. No refresh or revocation is performed or claimed: credentials simply expire and publication then stops. Deletion is UID-checked by the controller (kubectl has no UID precondition), so a small check-to-delete race remains.

## 8c. Slice 1C implementation status (credential-epoch rotation/recovery, still UNINSTALLED)

**Status: written without being able to execute anything.** The authoring session's shell policy denied every interpreter (python, bash, make, docker), so the new `Rotation` tests, the regression suites and `make review-kit` were NOT run by the author; only `shellcheck -S warning` on `hoss-topology` was run (clean). Actual Linux CI evidence on the pushed head is required before this is treated as verified. All behaviour below is **fixture evidence** (wrapper fake kubectl and a fake own-identity client): it does **not** establish real API-server revocation, real TokenReview/401 behaviour, k3s behaviour, or installed/offline acceptance (§8, slice 4).

Implemented in `appliance/jumpbox/host/hoss-topology` (tests: class `Rotation` in `appliance/tests/test_jumpbox_ledger.py`):
* **`rotate NAME`** (root-admin, one lock) writes the durable record `pending/<name>.rot` (`ledger op rop name uid gen from to phase from_sa_uid from_crb_uid to_started to_sa_uid to_crb_uid`, atomic rewrites, strictly validated on every load: ledger, name, identity uid/gen/operation binding, phase set, UID shapes) and drives it. **`reconcile`/`add`/`remove` resume it** from the guard (`topo_guard_admit` -> `topo_rot_recover`), under the same single lock; there is no second recovery entry. uid, home, `gen` and the SSH keys are never touched; only `cred.state`/`cred.epoch`/`sa.uid`/`crb.uid` change, and an epoch number is never reused (a retry after a possibly-created epoch deletes leftovers by UID and bumps to a new number).
* **Phases** as §4.4: R0 intent; the old credential is copied from `hjb-cred-<uid>` into `pending-private/<rop>/old-epoch.token` (0600 in a 0700 dir) before ANY mutation (a capture failure refuses with nothing withdrawn or deleted; a token that authenticates as a different identity is refused); R1->R2 the whole front bundle/front and all backends are withdrawn and verified gone (`front/dirty` set); old binding then ServiceAccount deleted by the recorded server UID through the API-enforced `DeleteOptions.preconditions.uid` (a foreign/replaced object refuses, intent kept), plus an epoch-labelled sweep, absence verified; R3 explicit rejection: the proof token through a fresh minimal `tokenFile` kubeconfig must produce HTTP 401 (`Unauthorized`/"must be logged in" and not `Forbidden`), or a successful `TokenReview` with no `authenticated:true` and no review error; 403, timeouts, network failures and a still-accepted token are NOT rejection and keep the proof and phase; R3c durable nonsecret `revoked.ckpt` (`ledger operation name uid from_epoch verified_at`), THEN the proof is unlinked; R4 create E+1 SA/binding (create-only, exact ownership labels, UIDs recorded), TokenRequest capture, the existing grant/lifetime bounds, the actual delivered identity + node-read gate, Secret rewrite, remaining-validity recheck, then the commit = one atomic write of `cred.state` (epoch, SA/binding UIDs, issued/expiry) with the other files derived idempotently from it; R6 committed; the bundle is published last by the ordinary `topo_apply_core` (including its post-readiness `topo_creds_publishable` recheck); the record and private directory are retired only after a verified publication.
* **Missing proof without a MATCHING checkpoint blocks** (never success), as does a checkpoint that does not match ledger/operation/name/uid/from_epoch. `topo_rot_issue` additionally refuses to mint unless the matching checkpoint exists and the proof is gone, independent of the driver.
* **Removal supersedes rotation**: `remove` withdraws first (existing order), deletes every epoch's objects (selector sweep by ledger+uid with UID preconditions; the recorded objects use the committed epoch), then still requires the old-token rejection proof/checkpoint before the rotation record is disposed and `cleaned` is written. **Correction of an earlier note:** an R6 (committed) record is NOT disposed directly, and a lost R4 acknowledgement is not treated as "nothing captured": plain removal captures the delivered current credential as a private proof before deleting objects and requires its rejection (bound to the committed epoch). A bound nonsecret terminal receipt (`rm.receipt`: ledger, op, name, uid, rop, from_epoch, verified_epoch) is persisted in the tombstone BEFORE the record/private proof directory is disposed, so an interruption before `revoked` resumes from the receipt instead of a fresh capture. A blocked/unconfirmed removal keeps the tombstone and the record. Evidence status: Linux fixture tests cover these paths; producer case 06b of the real-k3s diagnostic now asserts the production receipt after one plain `remove` (from_epoch and verified_epoch both 2, revoked/cleaned markers, retained UID, no operation record or proof directory, unrelated identity served) but has NOT yet been run on this head, so real removal evidence is pending and nothing here is an acceptance claim.
* **Global barrier (finding CODE 5030511089, as actually implemented):** an unparseable or foreign rotation record, or any `pending-private/*` directory with no matching record, still makes every entry fail closed with the unchanged message ("rotation/revocation intent present ...") and removal still withdraws but keeps its tombstone and touches nothing. A valid record is driven by the guard; while it is incomplete the guard fails and nothing is admitted or published; while it is committed but unpublished (R6) `add` and `rotate` refuse (`ROT_PENDING`) and `reconcile` publishes and retires it. Only one rotation can be pending. Other §3.0 items (delivered-credential validation of every identity whose state is not proven current, `K`/`PUBLISH_CAP`) are NOT implemented here, so this does not blanket-resolve that finding; it resolves only the "rotation intent fails closed / is recovered under the guard" part.
* A committed-but-unpublished rotation whose new credential has since lost its margin is repaired by running `rotate NAME` again (the R6 record is superseded by a fresh epoch; its revocation was already checkpointed).

**Exact limitations / deferred:** batch and scheduled rotation (`refresh_at_wall`, due-detection, coordinated multi-identity recycle) are deferred: rotation is explicit, one identity at a time, and a credential expiry still only blocks publication with a pointer to `rotate NAME`. Plain-removal revocation (§4.7 steps 5/5b): a production tombstone with no rotation record now gets a removal record (R0->R1) and a root-private proof of the delivered token captured read-only BEFORE any object/Secret deletion; unavailable proof keeps objects and the tombstone pending; rejection must be proven (checkpoint, proof unlinked, record disposed) and a durable `revoked` marker is written before `cleaned` (restart-safe). Tombstones pending from before this slice whose Secret is already gone stay blocked (fail closed). UNRUN: the implementer executed no tests (tool denials); no new regression tests were added; synthetic fixtures only, not real-API evidence. Only the OLD epoch's token is proven rejected; the E+1 token that was minted but never delivered is never captured. A fixture-level wrong-UID guard exists; the small check-to-delete race is closed by the API precondition only to the extent the real API honours `DeleteOptions.preconditions.uid` on `kubectl delete --raw` (unverified against the pinned k3s). The real 401/TokenReview responses of the pinned API server, `omitempty` TokenReview status handling, and propagation delay after SA deletion (a bounded `VALIDATE_WAIT` retry exists) are unverified. Nothing is installed or activated; the front stays at replicas 0 in the shipped manifests. Rollback: revert the slice-1C commit(s); no installed artifact exists.

## 8d. Delivered-credential gate in the shared publication path (still UNINSTALLED)

**Status: written without being able to execute anything** (python, bash and make denied to the author; only `shellcheck -S warning` on `hoss-topology` was run). Fixture evidence only.

`topo_apply_core` now runs `topo_deliver_gate` for EVERY identity of the snapshot after backend readiness and before the final all-identity `topo_creds_publishable` check, whenever the front is about to be published or restored. All callers share it: add, seed, rotation, recovery in a fresh invocation, and republication after an unrelated change. Unchanged reconciliation does not publish and therefore does not gate (no churn). The mint-time `topo_gate` and the post-readiness validity recheck are unchanged.
* Per production identity: one `get secret hjb-cred-<uid> -o json` of the Secret as delivered: exact `hoss.dev/ledger`+`hoss.dev/op` ownership, token well-formed, delivered `ca.crt` byte-equal to the trusted `kube-root-ca.crt`; then a private `tokenFile` kubeconfig (root-private scratch, no credential on argv/logs) and bounded (`VALIDATE_WAIT`) `auth whoami` equal to `system:serviceaccount:hoss-backend:op-<uid>-e<epoch>` plus a successful own `get nodes` showing Ready. Wrong identity, 401/403, timeout, absent/unlabelled/unreadable Secret, missing token/CA or CA mismatch => refuse. Messages name the identity and phase (`secret`, `token`, `ca`, `identity`).
* One failing identity withholds the whole bundle; the front stays withdrawn, `front/dirty` retry intent and all identity state are retained, scratch is removed on every path.
* **Production vs fixture is explicit** (`topo_ident_mode`): production = regular `cred.state`, no marker; fixture = a `fixture` marker written only by the `HOSS_TOPO_FIXTURE_SEAM` `topo_add`. Neither (e.g. a missing `cred.state`) is refused before any withdrawal.
* Tests: class `DeliveredGate` (ordering before publication, token never in logs, each failure mode and phase, one bad identity blocks all, absent Secret, time consumed by the gate caught by the final validity check, no churn when unchanged, republication gates existing identities, rotation, fresh-process recovery, identity-kind classification). The `PWRAP` fixture now stores/returns the delivered Secret.
* Not here: blocked-attempt accounting (`VALIDATE_ATTEMPTS`), scheduled/batch rotation, global pass watchdog, installer, installed proof. Rollback: revert the commit.

## 9. Rollback

This documentation checkpoint: revert the commit. No runtime behaviour, build output or installer change exists to roll back.

## 10. Finding map and lead clarifications

| Item | Resolution in this document |
|---|---|
| CODE 5030231488 / 5030245408 (pending-add record, burned counter not recovery) | §2 reserved-UID set, §3.1 A0-A8, restart rule, invariant (7), one lock invariant (8) |
| CODE 5030231500 (seed consumption/removal) | §3.5 rules 1-4, permanent `seed.consumed/<name>`, tombstones, §4.8 rows |
| CODE 5030231508 (900 s vs 1050 s) | §6.1 deadline/watchdog, phase caps, derived1020s/resumable pass, unit-vs-constants test |
| CODE 5030245422 (audit namespace) | §4.2 names, §4.6 policy + benign event check |
| CODE 5030245434 (production readiness gate) | §4.5, A4/R5, blocked state, nothing published on failure |
| CODE 5030245449 (authoritative expiry) | §4.3 response-based capture, nonsecret `cred.state`, short/long grant rules, margins; pinned API fields/CLI JSON references verified by lead; actual target invocation still unrun |
| CODE 5030511078 (checkpoint before proof unlink) | §4.4 R3c, §4.7 (5b): nonsecret revocation checkpoint durable before unlink; matching checkpoint accepted, absent proof without it blocks; removal and rotation |
| CODE 5030511089 (global guard) | §3.0: guard on every entry/invocation, rotation intent fail-closed, delivered-credential validation of every non-proven identity; `K`/`PUBLISH_CAP` defined. Slice 1C (§8c) implements only the rotation part: the guard validates and drives `pending/*.rot`, unusable records/orphan private state fail closed, a pending rotation blocks unrelated add/rotate; the all-identity delivered-credential validation remains open |
| SECURITY 5030543005 (removal vs A6 pending add) | §3.1 "Removal wins": absorb intent into tombstone before discard, never complete forward, re-add is new UID/gen/operation |
| Lead decision (replace hot-copy refresh) | §4.4 credential epoch rotation, R0-R7, epoch-qualified names, honest API-unavailable limit, §3 command table (no standalone refresh), architecture doc corrected |
