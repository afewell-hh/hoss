# HOSS jumpbox: installed controller / credential / installer contract plan (#83, epic #78)

Status: **PLAN ONLY (docs checkpoint).** No script, manifest, config, builder, payload, installer, workflow or Makefile change accompanies it.
Nothing described as "planned" here is installed, wired or accepted. Written at base `96f3e84de7bff4f0c06abef7368935e69109463d`
without running any test (the agent job has no permission to execute interpreters; nothing was bypassed).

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
  (`hoss-install.sh:340`). `hoss-topology`, `topology.yaml`, `backend.yaml.tmpl` are not in `JUMPBOX_ASSETS`
  (asserted by `test_jumpbox_topology.Posture.test_old_single_pod_manifests_untouched`).
* `appliance/jumpbox/host/topology.yaml:50` keeps the front at `replicas: 0`.
* `hoss-topology` supports only `add NAME UID TOKEN CA AK`, `remove NAME`, `reconcile` (`hoss-topology:391-394`). It **has no refresh and no
  mint command**: the token and CA are supplied as input files by whoever calls it, `add` refuses an existing name (`:336`), and the
  UID is chosen by the caller (`:339-340`, only checked against durable reservations). The legacy agent `hoss-jumpbox:96` is the only
  code that currently mints tokens (`kubectl create token`), and it serves the blocked shared-container design.
* `hoss-install.sh:357`: the k3s unit sets no kubelet pid limit (no `pod-max-pids`/`podPidsLimit` anywhere in `appliance/`), although
  the architecture checkpoint §3 B2 assumes one. See §7.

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
`hoss-topology` under its single host-wide lock** (`topo_locked`, `:378-385`; one bounded `flock` per public entry, no nested locks).
It already records per identity `ident/<name>/{uid,gen,authorized_keys,relay,relay.pub,hostkey,hostkey.pub}`, `.removed-<name>.*` tombstones
(never reused UIDs, `topo_uid_reserved` `:316-328`), `front/hostkey`, `front/dirty` retry intent.
The following are **not** authorities and must not allocate or retire anything in the new layout: the legacy host agent's
`jumpbox/next-uid` and `jumpbox/retired/`, the legacy pod's `/data/identities` and `/data/retired-uids`, and `hoss-jumpbox-home.sh`'s
slot images (these are *consequences* of ledger state, see below).

Planned additions to the one ledger (all under `$TOPO_STATE`, same lock, same durable-barrier pattern as the legacy `persist_replace`):

| Item | Definition |
|---|---|
| `next-uid` | monotonic counter, `>= 20001`, always above every UID in active + tombstoned identities; durable (`sync`, rename, `sync`) **before** the identity directory is published; corrupt/missing-with-existing-identities => refuse (the logic the legacy agent already has in `hoss-jumpbox` `reserve_uid`, ported, not duplicated at runtime). The UID is **allocated by the controller**; the `UID` argument of today's `add` becomes controller-internal (an explicit-UID form may stay only behind the test seam). |
| `ident/<name>/{uid,gen}` | `uid` immutable for the life of the identity; `gen` = identity generation, changes only on a **new onboarding** (add after remove), never on refresh. |
| `ident/<name>/cred.state` (new) | `{expires_epoch, minted_epoch}` only (no secret) so refresh scheduling survives reboot; the token itself lives only in the Kubernetes Secret and a root-only scratch file. |
| tombstone `.removed-*` | unchanged: keeps the UID reserved forever; `cleaned` marker only after cluster objects are deleted and verified. |
| home | `mnt/<name>.<uid>`-keyed slot (`hoss-jumpbox-home.sh ensure NAME UID`, `purge NAME.UID`, `hoss-install.sh:253-325`); home is created at `add` and **retained** (never reused, never adopted) on remove; refresh never touches it. |

**State-machine invariants (all four commands):** (1) the durable intent is written *before* the first cluster side effect; (2) every step is
checked, a failure returns non-zero and leaves the intent pending; (3) nothing is published after a failed teardown; (4) re-running the same
command is idempotent; (5) UIDs are never reused or reassigned; (6) credentials never appear in argv, logs or evidence.

## 3. Root-admin command surface and state machines

Single entry: `/opt/bin/hoss-topology` (root, host; replaces `/opt/bin/hoss-jumpbox` in the new layout). Admin reaches it over host SSH `2222`
(`hoss-install.sh:339`). Operators on port 22 can never reach it (the front has no shell; backends have no host access).

| Command | State machine | Existing? |
|---|---|---|
| `add NAME AUTHORIZED_KEYS_FILE` | validate name/keys (existing `valid_ident`, `topo_norm_keys`) -> refuse if present -> finish pending removals -> capacity (8) -> reserve UID (durable) -> `home ensure` -> create SA + minimal binding + mint token + CA (§4) -> write `ident/<name>` (durable, atomic rename) -> `apply_all` (coordinated recycle, publish bundle last). | Partly. Today's `add` takes TOKEN/CA files and a caller UID. Mint + UID allocation + home ensure are **new**. |
| `remove NAME` | rename to unique tombstone (UID stays reserved) -> `apply_all` finishes pending: scale front to 0 and verify, delete bundle Secret, recycle all backends and verify gone, delete this identity's Secret/Service/PVC/PV, **and (new)** its SA + binding -> write `cleaned`. | Yes, except SA/binding deletion is new. |
| `refresh [NAME]` | **New; does not exist today.** For each active identity (or one): mint a fresh token for the *same* SA, write only `hjb-cred-<uid>` Secret (`token` key); no change to `uid`, `gen`, relay key, host key, bundle, home or pods. The running backend re-reads the projected Secret (`hoss-backend-entry:162-164`, 10 s poll; non-`subPath` Secret volume, `backend.yaml.tmpl:113-115`) and keeps the previous copy if the new one is invalid. Failure for one identity does not skip others; aggregate exit non-zero. |
| `reconcile` | finish pending removals, then `apply_all` (existing); **plus** `refresh` for identities within the refresh window and re-assert SA/binding. Idempotent: unchanged state => no teardown, no republish (`hoss-topology` unchanged-reconcile behaviour). |
| `list` | read-only, no lock, prints names and states. New (trivial). |

Crash recovery: because intent precedes side effects, a crash/power loss at any point is recovered by the next `reconcile` (boot oneshot and timer, §6). A half-created identity is the `.new-*` staging
directory (ignored by `apply_all`, reaped by a bounded cleanup) or an identity directory whose cluster objects are re-applied idempotently by generation. A pending
tombstone is finished before anything publishes. **A crash between "UID reserved" and "identity published" burns that UID (never reused) — accepted cost.**

### 3.5 Fresh seed / onboarding

The installer does **not** allocate UIDs or write operator directories in the new layout (today it does: `hoss-install.sh:383-387` writes `state/jumpbox/operators/*/uid` and `next-uid`
— legacy shape, replaced in the activation slice). It stages only the validated public keys of the seed as `$TOPO_STATE/seed/<name>/authorized_keys` (0700 tree, public keys only,
existing seed validation `:146-160` incl. reserved-name and trailing-hyphen rules retained). First boot runs `hoss-topology seed`, a new
subcommand that, under the lock, calls `add` for each seed entry that has no ledger identity and then removes the `seed/<name>` entry **only after** the identity is durably published. A seed
for an already-present name is ignored (never re-adds, never changes keys); later key changes are admin `remove`+`add` (new identity), which is the safe, documented semantic.
If a pre-ledger/legacy layout is found (`state/jumpbox/*`, or `$TOPO_STATE` without `next-uid` but with identities) the controller refuses with a diagnostic and does nothing.

## 4. Credential producer, authority, expiry, revocation, audit

* **Authority.** The only holder of cluster-admin is root on the host: the k3s admin kubeconfig `/etc/rancher/k3s/k3s.yaml` (`hoss-topology:23`
  exports it at `:23`; mode set by k3s). It is never mounted into any pod, image, ISO, Ignition payload or artifact. No Secret read by the front can contain
  it: the front reads only `front-bundle` in ns `hoss-front` (Role `topology.yaml:27-42`, `get,list` Secrets in that namespace).
* **Per-identity identity.** One ServiceAccount `op-<name>` per identity in a dedicated namespace (proposed: reuse `hoss-backend`; not a namespace the front can read), a ClusterRoleBinding to the
  existing least-privilege `hoss-operator` ClusterRole (`nodes get/list/watch`; `topology.yaml:156`), name tied to the UID so a re-added name cannot inherit an old
  binding: `hoss-op-<uid>`. Audit attribution is the SA user `system:serviceaccount:<ns>:op-<name>` through the existing API-server audit policy
  (`appliance/jumpbox/host/audit-policy.yaml`, wired by `K3S_EXTRA` `hoss-install.sh:326`).
* **Mint.** Root controller runs `kubectl create token op-<name> --duration=<TTL>` (default 1 h, the legacy value `hoss-jumpbox:17`; unchanged constant) with stdout redirected
  to a file in a root-only 0700 scratch dir (`mktemp -d` under `$TOPO_STATE`, removed by trap), never in argv/env/log, then `kubectl create secret ... --from-file`. The CA
  comes from `kube-root-ca.crt` in the SA's namespace (the legacy agent already waits for it per-namespace). Empty token/CA aborts that identity before any Secret write.
* **Expiry/refresh.** Token lifetime is the only validity bound, because a bound token is not revoked by deleting a Secret. Refresh runs from the reconcile timer well before expiry (cadence
  fraction of TTL, existing legacy cadence is 10 min). If refresh keeps failing, the operator's API calls start failing after expiry and the SSH path is **unaffected** (SSH access is the bundle, not the token).
* **Revocation (what is and is not guaranteed).** Order for `remove`: (1) tombstone (desired state withdrawn); (2) bundle Secret deleted and front scaled to 0 and **verified** gone (no new
  SSH admission anywhere, all front relays die with the PID namespace); (3) all backend pods deleted and **verified** gone (old sessions/processes of the old generation end with their pod);
  (4) identity's Secret/Service/PVC/PV deleted; (5) **SA and binding deleted** (new): after this, the old token authenticates until it expires *unless* the SA UID no longer matches: Kubernetes
  validates bound-token SA UID, so deleting the SA makes tokens for it fail authentication (a documented property of bound ServiceAccount tokens; **to be demonstrated by the §8 runtime check, not assumed**); (6) `cleaned`. If any step fails the command returns non-zero and states which step; "revoked" is claimed only
  after step 6. If SA deletion fails, the honest statement is "SSH access removed; API token valid until expiry (<= TTL)".
* **Whole-bundle publication ordering (existing, accepted at fixture level).** bundle published last, after all backends are Ready and verified; any desired-state change recycles front + all backends first
  (`hoss-topology` `apply_all`; docs `JUMPBOX-ARCHITECTURE-CHECKPOINT.md` Step 5). Unchanged here.
* **Never:** admin kubeconfig/token in operator Pods, images, ISO or artifacts; credentials in logs or argv; relay key or token in evidence.

### Failure / recovery matrix

| Failure | Behaviour required | Claim allowed |
|---|---|---|
| API unreachable at `add` | refuse before any ledger write (existing: query failure refuses `:341-343`) | nothing published |
| List/query failure during teardown verification | not "gone" (existing `wait_gone` treats API error as not verified) | teardown incomplete, nothing republished |
| Delete failure (bundle, pods, Secret, SA, binding) | non-zero, tombstone stays pending, next reconcile retries first | **not** revoked; state exact step |
| Storage/persistence failure (ENOSPC, `sync` fail) on ledger/UID write | refuse before side effects; barrier failure on publish => identity not admitted | nothing admitted |
| Crash mid-add | `.new-*` ignored; UID burned; reconcile re-applies by generation | no duplicate identity |
| Crash mid-remove | tombstone pending => finished before any publish | access withdrawn at step 2 at the latest after next reconcile; until then front may still run the old bundle (**window = time until reconcile runs; closed by running `remove` again or the timer**) |
| Partial restart (front up, one backend down) | publication requires Ready backends; otherwise nothing published | route absent => login refused |
| Refresh failure | previous token continues until expiry; non-zero exit | no claim about token liveness past expiry |
| Expired token | API calls return Unauthorized; SSH unaffected | n/a |
| Valid-syntax but revoked/wrong-role token | rejected by the API server (authn/authz), not by entry validation | **only** claimed after §8 check |

## 5. Scope of the accepted invalid-credential evidence

The fixture test proves the **backend entry validation** rejects a malformed credential (exit 65, not Ready, nothing published; helper returned 1 after 106.2 s). It does **not** prove a
syntactically valid but revoked, expired or wrong-role token is refused by the API. §8 plans API-level checks with the operator's own credential on an own cluster. No cryptanalysis, token
disclosure/forgery or cross-user process probing is planned or permitted.

## 6. Payload, mounts, units, resources (actual source mapping)

**Assets to ship (new layout), host side of the Ignition payload (`payload.py:70-75` mechanism, files land via `hoss-install.sh:327-345`):**
`hoss-topology` (-> `/opt/bin/hoss-topology`), `topology.yaml`, `backend.yaml.tmpl`, `audit-policy.yaml` (-> `/etc/hoss/jumpbox/`), `hoss-jumpbox-home.sh` (already generated by the
installer heredoc `:253-325`). `hoss-jumpbox` (legacy agent) and `manifests.yaml` stop shipping in the new layout. **Image:** the archive is copied from `$STAGE/jumpbox-image` to
`state/k3s/agent/images/hoss-jumpbox-image.tar` (`:380`); k3s imports **both** tagged images from one archive, which is why the pull policy stays `Never`; the installer must additionally
verify, offline, that both tags are present in the archive manifest (`tar`/`jq`; no `docker`, no network).

**Host tools actually relied on by `hoss-topology` and the installer (to be confirmed present on the pinned Flatcar image by the lead, not assumed):** `bash`, `jq` (used throughout; already required at `hoss-install.sh:37-39`), `ssh-keygen` (`hoss-topology:350`),
`flock`, `timeout`, `sha256sum`, `sync`, `mktemp`, `mv -T`, `date`, `awk`/`sed`/`od`, `find`, `fallocate`, `mkfs.ext4`, `mount`, `stat`. **No host Python and no new packages** are planned; Python exists only inside the images.
`flock`, `timeout` and `ssh-keygen` on the Flatcar host are called out as items to verify in the first runtime check (legacy notes already flag `flock`).

**Ordering (systemd), source-derived:** `hoss-state.service` -> `hoss-jumpbox-home.service` (`Before=hoss-k3s.service`, `hoss-install.sh:338`) -> `hoss-k3s.service`
(`Requires` the home unit via the `10-jumpbox-home.conf` drop-in `:333`) -> new `hoss-topology-reconcile.service` (oneshot, `After=hoss-k3s.service`, `Wants=hoss-k3s.service`, `TimeoutStartSec` >= `WAIT+READY_WAIT*8` budget, i.e. 900 s as today) + `.timer`
(boot + 10 min, as `:341`), whose `ExecStart` is `/opt/bin/hoss-topology reconcile`. First boot also triggers `seed`. Host admin `sshd.socket` stays 2222 (`:339`), operators 22 via the front `hostPort`.
I did **not** inspect Hedgehog/Fabricator systemd recipes; no external citation is made. Verify and cite in a later slice if used (mark unverified until then).

**Resource budget on 4 CPU / 8 GiB (from existing constants, unchanged here):** backends `requests 100m/128Mi, limits 250m/384Mi` x 8 (`backend.yaml.tmpl`; checked by `test_backend_pod_isolation`): 2 CPU / 3 GiB limits, 0.8 CPU / 1 GiB requests;
front `requests 100m/128Mi, limits 500m/256Mi` (`topology.yaml`; pod PID budget 256, `JUMPBOX-ARCHITECTURE-CHECKPOINT.md` Step 4). Aggregate limits 2.5 CPU / 3.25 GiB, leaving 1.5 CPU / ~4.7 GiB for k3s, Flatcar and control. These were derived from the files; **no constant is changed by this plan.** **Open:** the k3s unit at `hoss-install.sh:357`
sets no kubelet per-pod PID limit; the checkpoint's backend PID ceiling (§3, B2) therefore does not exist in code. Whether it is added (`--kubelet-arg=pod-max-pids=<n>` is the usual k3s flag form; **unverified against the pinned k3s**) is a lead decision in slice 3, with a runtime check that cgroup `pids.max` is actually exposed on the Flatcar guest.

## 7. Ordered implementation sequence (each slice: owner, prerequisite, checks, evidence, rollback)

Owners: jumpbox/** + shared config/build/payload/installer = #83 implementer; `.github/**`, `Makefile` = lead; `apps/**` = #84 (handoff gated); #85-87 dependency-gated.

| # | Slice | Files | Prereq | Positive / negative checks | Evidence | Rollback |
|---|---|---|---|---|---|---|
| 1 | **Trusted credential/controller path** (not a fixture-only tweak): in `hoss-topology` add controller-allocated UID (`next-uid` barrier), SA + `hoss-op-<uid>` binding creation, mint-to-Secret, `refresh`, `seed`, SA/binding deletion in teardown; keep `add` arg compatibility behind the test seam. | `appliance/jumpbox/host/hoss-topology`, `topology.yaml` (namespace/RBAC for SAs only), `appliance/tests/test_jumpbox_topology.py` | this plan accepted | `+` add mints SA/token into the Secret only; refresh keeps uid/gen/home/pods; reconcile idempotent. `-` crash after UID reserve burns it; token never in argv/log (checked with a recording fake kubectl); corrupt/missing `next-uid` refuses; refresh failure of one identity does not skip others; remove failure at each step stays pending and does not claim revoked. | ordinary CI + current-head CODE and SECURITY; one bounded real-k3s check using the existing opt-in topology runtime fixture extended with: token authenticates (`auth whoami`, nodes get OK), is Forbidden for secrets/pods, **and after `remove` the old token is Unauthorized** (own cluster, benign) | revert commit; nothing installed |
| 2 | **Builder/payload/config discriminator** (still no activation): `jumpbox.mode: per-identity`, `params.jumpbox_layout`, new asset tuple, trust-anchor rejection of legacy boolean/mixed values. | `hossfab/{config,build,payload}.py`, `tests/test_config.py`, `test_jumpbox.py` | 1 | `+` node-only build bytes unchanged (`PayloadPlumbing.test_node_only_ignition_unchanged` stays green). `-` legacy boolean, unknown layout string, both keys, container mode, env override all refused in builder AND installer. | ordinary CI + reviews | revert |
| 3 | **Installer wiring behind the gate**: state/home mount ordering (existing), image archive placement + two-tag presence check, new units (reconcile oneshot/timer, seed), seed staging as public keys only, 2222/22, decision on kubelet pid flag, no legacy ledger writes. Activation stays refused until slice 4 passes. | `installer/hoss-install.sh`, `tests/test_jumpbox.py` (`InstallerJumpbox`) | 2 | fake-tool installer: units/files exact, no secrets in Ignition, legacy layout files absent, seed with 9 operators refused, missing tag in archive refused, home slot failure fails the install | ordinary CI + reviews; Linux root-run installer fixture | revert |
| 4 | **Activation + exact-source offline proof (lead-run):** enable `per-identity`, front replicas via the controller after backends Ready, QEMU harness mode `--tests jumpbox` updated to the new asset set. | `topology.yaml` (replica enablement by controller), harness | 3 | `+` operator SSH to 22, host admin 2222, `hoss` context, Ready, reboot persistence, two instances with unique keys/identities, 8-operator budget. `-` removal drops sessions then refuses key; invalid credential; API-level revoked/expired token Unauthorized; unauthorized API verbs Forbidden. | lead KVM run, just-in-time VM with explicit 8 h STOP and verified scheduling, proactive stop/delete of **all** owned VM/disks/IP/firewall/subnet/VPC with absence evidence | revert activation commit; no destructive migration |
| 5 | Rollback/migration notes, docs close-out | docs | 4 | doc review | — | revert |

Every new head: standalone `@codex review` for CODE and SECURITY, finding dispositions, existing required CI, then lead acceptance before matching-head normal merge; only then Done. #84 shared-file handoff happens after slice 3 and is a separate lead decision.

## 8. Runtime checks planned (own cluster only, benign)

* Operator credential **API checks**: `kubectl auth whoami` shows the SA; `get nodes` OK; `get secrets -A`, `get pods -A`, mutations (server-side dry run) Forbidden.
* Lifecycle: after `remove`, the same token is rejected (Unauthorized/Forbidden) once the SA is gone; after TTL expiry (use a short test TTL) rejected; a token for a *different* SA without the binding is Forbidden. These are authn/authz behaviour checks, not disclosure tests.
* No cryptanalytic reproduction, no token forgery/disclosure attempt, no probing of other users' processes.

## 9. Rollback

This documentation checkpoint: revert the commit. No runtime behaviour, build output or installer change exists to roll back.
