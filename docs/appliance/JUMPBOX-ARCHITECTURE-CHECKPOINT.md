# HOSS jumpbox: per-identity backend pod architecture checkpoint (#83, option (a))

Status (updated; the original "design only, nothing implemented" claim of §1-§9 is **obsolete**): the frontend/per-identity-backend
topology, broker, front/backend images, host controller `hoss-topology`, whole-bundle publication and the single two-image archive
(`localhost/hoss-jumpbox:appliance` + `localhost/hoss-front:appliance`; SHA256 `23bc23db...504499d`, build 51289503816) are implemented and
accepted at **fixture / component / packaging** level only (see Steps 2-5 below and `JUMPBOX-INSTALLATION-PLAN.md` §0). The appliance
path remains **UNINSTALLED**: the builder, trust anchor and installer still refuse any jumpbox (`config.py`, `build.py`, `payload.py`,
`hoss-install.sh:44`), the front stays at `replicas: 0`, and the installed controller/credential contract is a plan, not code
(`JUMPBOX-INSTALLATION-PLAN.md`). No offline Flatcar/two-instance, reboot or eight-operator acceptance exists yet.

**Superseded in this document:** §2 per-UID `front-<uid>` route Secrets and a front sync loop reading them (replaced by the single
`front-bundle` Secret, Step 5); §2 "front pod PID limit 128" (Step 4 uses 256); §5/§6 `kubectl exec` host-key pinning and
unaffected-backend non-recycling (the host pre-generates the backend host key into the credential Secret, B3's recommendation, and
`hoss-topology` recycles the front and ALL backends on any desired-state change); §5 "host agent timer re-mints and rewrites"
credentials (**and the hot-copy "refresh in place, no restart" in §5 and the Step "API access of operator" row; the backend entry's 10 s
re-read loop is observed source behaviour, NOT the installed refresh contract**: refresh is a durable credential-epoch rotation that withdraws
the front, ends and verifies old backend sessions, revokes and verifies the old API identity, then provisions/validates the new one and
admits replacements last, so it deliberately drops every operator SSH session; `JUMPBOX-INSTALLATION-PLAN.md` §4) and "Host agent
`next-uid` unchanged" (`hoss-topology` has no refresh and no UID allocator today; both are slice 1 of the installation plan); B1/B3/B5/B6/B7 are partly resolved by the steps below, B2 (kubelet pid limit) and B5 (node-size admission) are still open.

Lead decision: option (a). Retained from the prior run: soft-before-hard `ulimit` ordering, fail-closed handling of an inaccessible
surviving home slot before lost-ledger initialisation.

## 1. Topology

```
operator --ssh:22--> [front pod: sshd "front"]  --ssh (relay key, pinned host key)--> [backend pod hjb-<name>-<uid>: sshd "back"] --> operator shell/workload
                       hostPort 22, no shell                                           ClusterIP Service, one per identity
host agent (root, Flatcar host) --kubectl--> creates/reconciles backend pods, Services, Secrets   (host admin sshd stays on 2222)
```

* Operator workloads run only in backend pods (never on the Flatcar host). Front pod runs no operator code.
* Standard OpenSSH only (ssh client in `ProxyCommand`-free form: `ForceCommand` runs `ssh -W`-less plain `ssh` to the backend). No custom
  protocol or crypto.

## 2. Front pod

| Item | Decision |
|---|---|
| Authentication | sshd publickey only. `AuthorizedKeysFile` = `/run/hoss/front/keys/%u` (root-owned, 0644, rebuilt by the front sync loop from the operator Secrets, as today). `AllowGroups hoss-operators`. |
| Account model | One front uid per identity (same never-reused uid ledger). Shell `/usr/sbin/hoss-relay`, home `/nonexistent`, no writable home. |
| What the front forbids | `ForceCommand /usr/sbin/hoss-relay`, `PermitTTY yes` (relayed), `AllowTcpForwarding no`, `X11Forwarding no`, `AllowAgentForwarding no`, `PermitTunnel no`, `PermitUserRC no`, `PermitUserEnvironment no`, `AcceptEnv` none, `restrict` on every key, `Subsystem` none (sftp/scp over the relay command only if the backend allows it). |
| Relay | `hoss-relay` (fixed script, argv-free) does `exec ssh -F /run/hoss/front/relay/%u.conf -tt|-T backend -- "$SSH_ORIGINAL_COMMAND"`. Target host, user, port, key and known_hosts come ONLY from the control-owned per-uid file; nothing from env, argv or the command selects them. `SSH_ORIGINAL_COMMAND` is data passed to the backend sshd, executed only inside that user's backend. |
| Relay config (per uid) | `HostName=<Service DNS/ClusterIP of that backend>`, `User=op`, `IdentityFile=/run/hoss/front/relay/<uid>.key`, `IdentitiesOnly yes`, `StrictHostKeyChecking yes`, `UserKnownHostsFile=/run/hoss/front/relay/<uid>.kh`, `GlobalKnownHostsFile=/dev/null`, `ForwardAgent no`, `ForwardX11 no`, `BatchMode yes`, `ConnectTimeout 10`, `ServerAliveInterval 5/Count 3`. |
| TTY / commands | `ssh -tt` when the client requested a PTY, `-T` otherwise; interactive shell when no command; exit status propagated. |
| Front sshd host key | Generated at first start on the front control PVC (`/data-front/hostkeys`), 0700 root, never in image/ISO; persisted across restarts (clients' known_hosts stay valid). |
| File permissions | `/run/hoss/front/{keys,relay}` root:root 0755 / files 0640 root:`<uid>` group (per-uid gid) so only that identity's relay process reads its key/config/known_hosts; no operator-writable path; `/tmp` for the front is root-only 0700 emptyDir 8Mi (no shared operator temp). Rootfs read-only. |
| Process/limit controls | Per-uid RLIMIT_NPROC hard = 8 and NOFILE hard = 64 for relay processes (set before `exec sshd`, soft-then-hard). Max active identities **N=8**, max sessions per identity **S=4** (sshd `MaxSessions 4`, `MaxStartups 16:30:32`). Worst case front processes: 8 ids x (4 sessions x ~2 procs(sshd child + relay ssh) ) = 64 plus ~10 control (PID 1, sync loop, sshd listener) -> **front pod PID limit 128** (74 expected max, 54 headroom reserved for control). |
| Front pod resources | requests cpu 100m / mem 128Mi, limits cpu 500m / mem 256Mi. Separate from backends; control capacity reserved by pod-level cgroup, not by sharing. |
| Capabilities | `CHOWN SETUID SETGID SYS_CHROOT` only (no KILL: teardown is the PID-1 restart as today). |
| Reads | Front SA `hoss-front`: `get,list` on Secrets **named by label `hoss.dev/front=true` only in ns `hoss-jumpbox`** (routes+keys). No `pods/*`, no `create/delete/exec`, no cluster-wide verbs. |

## 3. Backend pod (one per identity, Deployment replicas=1, Recreate, name `hjb-<name>-<uid>`)

| Item | Decision |
|---|---|
| Created by | Host control agent (root, host) only. Front and backend SAs cannot create pods. |
| Image | Same pinned jumpbox image, entrypoint mode `backend`: sshd on 2200 as non-login-privileged `op` uid, AllowUsers `op`, key-only, authorized key = the relay public key (only), no forwarding. Operator shell runs as the identity's own uid (setuid by sshd; caps SETUID/SETGID/SYS_CHROOT/CHOWN as today) — or fully unprivileged if feasible (open item B1). |
| Backend host key | Generated at first backend start on its own slot volume control dir (not operator-writable, 0700 root); public key written to the control channel (pod annotation/`kubectl exec` is NOT used; see §5) so the host agent pins it into the front's `<uid>.kh`. |
| Mounts | (1) own home slot only (`/data/home`, fixed-size, inode-limited ext4 slot of this uid), (2) own temp slot `emptyDir sizeLimit 64Mi` mounted `/tmp` (per-pod, so no shared operator temp), (3) projected credentials Secret `hjb-cred-<uid>` (this identity's token+CA+relay pubkey) read-only, root-owned. No `/data` control state, no other-user Secret, no `jumpbox-api` token (backend has no API credentials of its own; `automountServiceAccountToken false`, no RBAC). |
| Resources | requests cpu 100m / mem 128Mi; limits cpu **500m**, memory **384Mi**, ephemeral-storage 128Mi. **PID limit 128 per pod** via kubelet `podPidsLimit` (installer-set, allowed) — separate cgroup per backend so one identity's fork/memory/CPU exhaustion cannot touch another backend or the front. In-pod RLIMIT_NPROC per op uid is retained as defense in depth. |
| Admission numbers | Max identities **8** (matches front N). Aggregate backend limits 8 x 500m = 4 CPU, 8 x 384Mi = 3 GiB: node must offer these; the installer refuses jumpbox mode when allocatable cpu < 5 or mem < 5 GiB (reserve: front 0.5 CPU/256Mi, k3s/system rest). Ninth identity refused at `add` with a clear error. |
| Network | NetworkPolicy: backend ingress TCP 2200 only from front pod label; egress only to API ClusterIP 443 + kube-dns (as today); front egress only to backends:2200 + API + DNS. Backends cannot reach each other or the front. |
| API access of operator | Per-identity ServiceAccount token (`hoss-operator` ClusterRole, nodes read) delivered as the credential Secret; renewed only by the credential-epoch rotation of `JUMPBOX-INSTALLATION-PLAN.md` §4 (not refreshed in place; the "same generation => no restart" refresh in §5 is superseded). |

## 4. RBAC and secrets (exact)

* Host agent (host root, kubeconfig on host): creates `Deployment/Service/Secret/NetworkPolicy/PVC-or-PV` for backends, ServiceAccounts, bindings. Never exposed to pods.
* `hoss-front` SA: Role in `hoss-jumpbox`: `secrets get,list` restricted by `resourceNames` is impractical for list; instead front Secrets live in a **separate namespace `hoss-front`** (routes: `front-<uid>` with relay key, known_hosts, authorized_keys, generation). RBAC: `secrets get,list` in `hoss-front` only. Operator-credential Secrets are in `hoss-jumpbox`, which `hoss-front` cannot read.
* Backend pods: no SA permissions (`automountServiceAccountToken: false`); they read mounted Secret volumes (kubelet-projected, refreshed by kubelet, read-only).
* Operator ClusterRole `hoss-operator`: unchanged (get/list/watch nodes).
* Relay private key lives only in `hoss-front/front-<uid>` Secret and in front tmpfs; relay **public** key lives in the backend credential Secret. Keys are runtime generated per (identity, generation) by the host agent (`ssh-keygen -t ed25519` on host), never in the ISO or logs, never the caller's key.

## 5. Control flow, readiness, persistence

* **First boot:** host agent applies base manifests, then for each seeded operator: reserves uid (durable counter), generates relay key + generation id, creates credential Secret, front route Secret, backend Deployment+Service. Backend publishes its host public key through a one-shot **init container is not used**; instead the backend writes it to a ConfigMap-less channel: the host agent reads it with `kubectl exec` **from the host** (host admin credentials, allowed; the front never can) and writes `<uid>.kh` into the front route Secret. Front route is published (and sshd for that uid enabled) only after the pin exists. Front sshd starts listening only after the first successful sync (port 22 closed until then, as today).
* **Readiness:** Front readiness = sync done + >=0 routes; per-identity availability = backend Deployment ready AND pin published; otherwise that identity's login gets an immediate `Permission denied` (route absent).
* **Restart persistence:** Front control PVC (host key, identity/uid ledger, retired-uid ledger with durable-barrier semantics from today's entrypoint). Backend slot PVs persist homes. Retired homes preserved, never reused (uid never reused; slot dir `<name>.<uid>`). Host agent `next-uid`/retired logic unchanged.
* **Credential refresh:** host agent timer (10 min) re-mints 1 h token and rewrites the credential Secret; kubelet projects it into the backend; same generation => **no restart**. Relay key rotates only on new generation.
* **Outage/expiry:** Front keeps its existing wall-clock API-outage deadline (120 s since last successful list); on expiry front withdraws all keys/routes and exits PID 1 (all sessions drop), restart gated on first successful sync. Backend tokens expire at 1 h regardless. Backends with no credential Secret update keep working only for token lifetime; front refusing new logins is the access gate.

## 6. Revocation / replacement ordering (all-sessions-drop contract preserved)

On remove or generation replacement for identity X (host agent, in this order, each step checked, failure => abort without publishing replacement):
1. Delete X's front route Secret and relay key (front sync sees it within <=5 s poll) -> front withdraws X's authorized key + route, then **exits PID 1** (existing coordinated all-sessions drop of the front). 
2. Delete X's backend Deployment (and scale-0 wait) and **wait until its pods are gone** (`kubectl wait --for=delete`, bounded 60 s). Affected session pods = X's only; **other identities' backends are also recycled** to keep the contract of "all affected sessions drop": since all operator sessions traverse the front, the front restart drops every active session; other backends' shells survive only if their relay ssh dies — the front PID-namespace teardown kills every relay ssh, so their sessions end too. Backend pods of unaffected identities need not restart (their processes were reached only via killed relays; sshd on the backend terminates children when the relay connection drops). *Decision: do not additionally recycle unaffected backends; the observable contract (every session drops, reconnect only if still authorized) holds.* If review wants unaffected backend pods recycled for process-level cleanliness, that is a one-line option (rolling restart) listed under blockers.
3. Only after steps 1-2 are verified: reserve new uid, generate new relay key/generation, create new backend and route.
4. Retired uid recorded in the front ledger **before** step 3; failed API operations at any step leave X unpublished (fail closed); retry is idempotent by generation id.
Old processes of the old generation are terminated (pod deleted and waited) before replacement admission, with uid never reused and old slot retained.

## 7. Failure accounting

| Failed op | Outcome |
|---|---|
| Secret delete fails | step 1 retried, removal returns non-zero, desired state already withdrawn locally (as today); nothing published |
| Backend delete wait times out | replacement not created; operator stays absent; error reported |
| Pin read fails | route not published; identity unreachable (fail closed) |
| Ledger write fails | admission refused (as today) |
| API outage | §5 front deadline |

## 8. Test plan (no exhaustion repros)

Inspect configured values (`podPidsLimit`, pod `resources`, cgroup `pids.max`, `memory.max`, `cpu.max` read from the node), bounded benign fixtures (login through the front, `id`, `echo`, TTY, command pass-through, forbidden forward/X11/rc attempts must fail, wrong host key must fail the relay, front has no pods/create RBAC via `kubectl auth can-i`), real SSH lifecycle (add/remove/replace ordering, all sessions drop, reconnect), reboot persistence, two VMs. Lead runs offline/Flatcar acceptance.

## 9. Concrete remaining blockers / open items (not claimed solved)

* **B1.** Whether the backend can run sshd + operator shells with no extra caps (fully unprivileged) is unproven; current plan keeps SETUID/SETGID/CHOWN/SYS_CHROOT like today.
* **B2.** `kubelet podPidsLimit` must be set in the installer's k3s unit (`--kubelet-arg=pod-max-pids=128`); needs verification that the pinned k3s honors it and that cgroup v2 `pids.max` is exposed on the Flatcar guest.
* **B3.** Host-agent `kubectl exec` host-key pin read requires the backend to be Running; ordering with pod start needs a bounded retry loop and fixture tests. An alternative (backend host key pre-generated by the host agent and delivered in the credential Secret) is simpler and avoids exec; I recommend it unless lead objects: then the Secret holds a private host key, readable only by that backend pod.
* **B4.** Per-identity dynamic Deployments + Services increase host-agent complexity (reconcile diffing, orphan GC) and the single-pod `hostPort 22` front remains the only public port.
* **B5.** CPU/memory aggregate numbers (8 x 500m/384Mi) need node-size admission in the installer (`allocatable` check), not yet designed in code.
* **B6.** Interaction with existing per-slot loop-mounted home filesystems: each backend must mount exactly its slot; k3s `local` PVs per slot (or hostPath-free static PVs) needed — not yet written.
* **B7.** Existing entrypoint, manifests, tests (`SyncPath`, runtime, k3s, QEMU harness) assume the single pod; all need rework. None of that is done here.
* **B8.** No tests were run for this checkpoint (docs only).

## 10. Rollback (original checkpoint; each later step reverts by its own commit)

Revert this document's commit; no runtime behavior changes.

## 11. Relay admission ownership (proposal; relay stays UNINSTALLED)

**Open defect (CODE 5014839414):** `hoss-relay` holds the admission `flock` in a same-UID bash supervisor. SIGKILL of that supervisor (the operator can kill any process of its own uid) releases the lock while the ssh child may survive, so a fifth relay can be admitted. Catchable-signal traps cannot fix this; **no strict four-live-relay guarantee is claimed** and the helper must not be installed until one of the options below is built and tested.

**Option A (preferred, small): trusted front broker owns admission.** A root-owned (or dedicated front-uid) process, not killable by operator uids, runs `ForceCommand` as a tiny client that connects to a UNIX socket `/run/hoss/front/broker.sock` (mode 0666 dir-traversable, peer identity taken from `SO_PEERCRED`, never from the request). The broker counts live sessions per peer uid, and itself forks/execs the ssh client under a fixed uid *different from every operator uid* (e.g. `hoss-relay` uid 19000) with `PR_SET_PDEATHSIG=SIGKILL` set before exec and `setsid`. Lifetime: the slot is released only on `waitpid` of that ssh child, which the operator cannot signal (different uid, no CAP_KILL). The client relays stdio/tty fds via SCM_RIGHTS, so the ssh process is a broker child, not an operator child. Races: (1) parent-death: if the broker dies, PDEATHSIG kills all ssh children and the kernel drops the sockets; the broker restarts with count 0 and no survivors, so counts cannot under-report. (2) PDEATHSIG fork/exec race: the child checks `getppid()` after `prctl` and exits if reparented before exec. (3) client death mid-admission: broker sees EOF on the socket and kills the child's process group before releasing the slot.

> **Correction (step 4): the PDEATHSIG-only lifecycle argument above is superseded.** `PR_SET_PDEATHSIG` is defence in depth only (it
> fires on the death of the *thread* that forked, is cleared by some credential changes, and is not relied on for accounting). The
> binding lifecycle is: the broker is **PID 1 of the container's private PID namespace**; if it exits or is killed the kernel destroys
> the namespace and every transport, authentication sshd and operator process in it atomically, and the kubelet only then starts a new
> container. A restart therefore can never admit while old transports are alive (opt-in fixture `test_05`).

**Option B: kernel accounting.** Run ssh with the same process through `exec` (no supervisor) under per-uid `RLIMIT_NPROC`, with relay-ssh processes owned by a uid disjoint from the backend/operator shells so the counts do not mix. Weaker (limits processes, not admitted sessions) and needs distinct frontend/backend uid accounting; use only if A is rejected.

**What real pinned-SSH tests must prove:** with the pinned OpenSSH client and sshd on a private socket: (a) five concurrent sessions for one uid: fifth refused promptly; (b) `kill -9` of the client-side `hoss-relay` process and of every operator-uid process does not free a slot while the ssh child lives; (c) slot is freed within a bounded time after the ssh child exits; (d) broker SIGKILL leaves no surviving ssh child; (e) tty and command pass-through unchanged. Benign sleeps only, no exhaustion.

## 12. Relay path trust (done in this step)

`relay_run` now takes the fixed control root (`/run/hoss` in production) and refuses any route/lock directory whose canonical path differs from the given path (symlink anywhere), lies outside the root, or whose directory or any ancestor up to the root is not owned by the control owner or is group/other-writable. Fixtures cover symlinked and writable ancestors and outside-root paths. Rollback: revert the commit.

## Step 2: admission broker component (installed=false; resource architecture INCOMPLETE)

`appliance/jumpbox/image/hoss_broker.py` (Python 3 stdlib only, lead-approved for this component) is NOT wired into the Containerfile,
entrypoint or manifests. It owns the real OpenSSH transport child per session; per-peer admission (4 per uid, 8 identities) is released
only after `waitpid` confirmed that owned child exited. Peer identity is SO_PEERCRED only; messages are one bounded JSON object with the
exact keys `v,cmd,tty` plus exactly 3 SCM_RIGHTS descriptors; anything else is rejected and descriptors closed. Client EOF/"release"
text is never proof: EOF cancels (SIGTERM to the owned process group, SIGKILL after a grace period), the slot returns after reaping.
Production `main()` takes no arguments, refuses (78) unless PID 1, and uses fixed paths under `/run/hoss/front`.

Tests (`test_jumpbox_broker.py`, imported by `test_jumpbox.py`) are same-uid library fixtures. NOT proved: root/UID separation
(caller vs broker vs transport uid 19001), PID-1 namespace teardown on broker death, PDEATHSIG ordering after setuid, real OpenSSH.
Finding 5014839414 stays OPEN until the lead's integrated enforced-owner/lifecycle test passes.

## Step 3: ForceCommand client and opt-in pinned-container broker proof (UNINSTALLED, installed=false)

* `appliance/jumpbox/image/hoss_front_client.py`: stdlib client, no arguments, fixed broker socket, sends only `{"v":1,"cmd","tty"}` plus
  its own stdin/stdout/stderr as SCM_RIGHTS; identity is the broker's SO_PEERCRED. Exit status = transport status; 75 busy; 78 refused/unavailable.
* Framing fix found while writing the client: `read_reply` could swallow two coalesced replies (`ok` + `exit`) from a fast transport; both
  the broker helper and the client now read exactly one newline-delimited reply and keep the remainder. The orphan-reap path now also
  removes process-group leftovers before releasing an owned child's admission. Ordinary regressions: `ReplyFraming`, `FrontClient`.
  Correction: the first implementation stashed the buffer as an attribute on the builtin socket, which raises `AttributeError`. Now an
  explicit `ReplyReader` (broker helper; per-socket registry for raw sockets) and `LineReader` (client) hold the buffer; sizes, EOF
  inside a line and malformed JSON are strict. Tests use REAL `socket.socketpair()` (`ReplyFraming`, `FrontClient`).
* Runtime harness hardening: docker enumeration must succeed (a failed query is never "absent"); the backend has a unique per-run name,
  an ownership preflight refuses pre-existing same-named objects, and only objects this run created/labelled are removed. Volume-population
  containers run with `--cap-drop ALL --cap-add CHOWN --network none --read-only`. Sanitized evidence (v2) carries the exact source SHA
  (GITHUB_SHA vs local git), `claims` (component_only, installed=false, no Flatcar, no full topology, resource isolation not accepted),
  the capability sets, per-test results and a final `outcome`; partial evidence is written on setup failure.
* `appliance/tests/test_jumpbox_broker_runtime.py` (`HOSS_BROKER_RUNTIME=1`, never part of `make test`): local private image FROM
  `alpine:3.25.1@sha256:deacde40...cf9dc2e` (distro python3/openssh not individually pinned), broker as PID 1 (root, read-only rootfs,
  caps exactly CHOWN SETUID SETGID KILL, mask 0xe1), real OpenSSH transport as uid 19001, separate backend sshd on an `--internal` network.
  Limits: the client processes share the broker's container (same PID namespace), the release interleaving is shown by state sampling
  plus the invariant "release only in `Broker._finish` after waitpid", control volumes are not size-capped, evidence is component-level only.

## Step 4: production frontend image / lifecycle vertical slice (UNINSTALLED, installed=false)

Scope: the **frontend image and its entry boundary only**. NOT done here (explicitly pending): host-generated per-generation relay keys,
backend Secrets and route publication into `/run/hoss/front`; narrow `hoss-front` RBAC/namespace; per-identity backend pods, cgroups,
hard per-identity storage/tmp and the coordinated revoke-all-pods-before-replacement sequence; manifests/ISO wiring; Flatcar/offline
acceptance. No claim of full topology, resource-isolation acceptance or story completion. The current single-pod jumpbox is unchanged.

Files: `image/Containerfile.front` (distinct image; python3 + OpenSSH client/server only; no kubectl/hhfctl/git/bash/jq; operator accounts
and every key are staged at runtime, `/etc/passwd|group|shadow` are symlinks into `/run/hoss/front/etc`), `image/sshd_config.front`,
`image/hoss_front_entry.py` (entrypoint `python3 -E -s`, no args, no env), `hoss_broker.main_front`, ForceCommand client
`hoss_front_client.py` installed as `/usr/local/bin/hoss-front`. The operator image (`Containerfile`, `entrypoint.sh`, `sshd_config`) is untouched.

* **Lifecycle.** The broker is PID 1 and *supervises* the fixed authentication sshd (`/usr/sbin/sshd -D -e -f /etc/hoss/sshd_config.front`)
  as a trusted child in its own session. Order in `main_front`: PID-1 check, then validation of the staged control material (control
  root chain root-owned/not group-other-writable, sshd config 0644, host key 0600, accounts, keys dir), then immutable route load and listener bind,
  and only then `start_aux`. Nothing can authenticate, so nothing can request admission, before the broker is ready. Any failure refuses to
  start (78). If sshd dies the broker shuts down; on SIGTERM/INT/HUP shutdown is bounded: sshd group TERM (grace 3 s) then KILL, listener
  closed, every owned transport group cancelled/escalated/reaped, then PID 1 exits 70 and the namespace is torn down. Every restart is a
  new container and a new PID namespace, so it cannot admit with old transports alive.
* **Identity and routing.** sshd authenticates a numeric uid; the ForceCommand client sends only `{"v":1,"cmd","tty"}` plus its three
  descriptors; the broker takes the uid from SO_PEERCRED and selects the route from an immutable table loaded once from root-owned
  `/run/hoss/front/relay/<uid>.{conf,key,kh}` (strict pin per generation; key group-readable only by transport gid 19001). Transports run as
  uid 19001 and are the only process with relay key access; operator uids cannot read it.
* **Front sshd.** Key-only, `UsePAM no`, `AcceptEnv` empty, `PermitUserEnvironment/RC no`, no forwarding/agent/X11/tunnel, no Subsystem,
  `ForceCommand /usr/local/bin/hoss-front` run by the account's normal read-only `/bin/sh -c` (no rc files for a non-login `-c`),
  home `/var/empty`, authorized keys under root-owned `/run/hoss/front/keys/%u`. The front mounts no operator home, token Secret or API credential.
* **Capabilities (exact).** Container: CHOWN SETUID SETGID SYS_CHROOT KILL (mask `0x400e1`): CHOWN pty ownership, SETUID/SETGID privsep and
  the transport drop, SYS_CHROOT sshd privsep, KILL so the root broker can signal uid-19001 transports. Operator-uid and transport processes
  have CapEff/CapPrm = 0 (so no operator CAP_KILL; the bounding set is irrelevant without file caps/ambient and `no-new-privileges`).
  Read-only rootfs, `/tmp` root-only 0700 8 MiB tmpfs, private PID namespace, no privileged/hostPID/hostNetwork.
* **PID budget (pod `pidsLimit` 256, hard per-uid RLIMIT_NPROC).** RLIMIT_NPROC counts a real uid across the whole node, and the frontend operator uid equals that identity's backend uid, so the front limit is **80** = backend 64 + front tasks 12 (4 relays x [sshd session + sh + client]) + 4 slack; four sessions leave the backend 52 tasks. Front pod tasks stay structurally <= 12 per identity (MaxSessions 4, fixed ForceCommand, broker cap);
  8 identities x 12 = 96. Transports (uid 19001, 32 max live) NPROC 40. Root control (exempt from RLIMIT_NPROC in the init user ns; budgeted by
  the pod limit): broker 1 + sshd listener 1 + <=8 pre-auth (`MaxStartups 4:30:8`) + <=32 `[priv]` monitors = 42; sshd privsep uid <=8.
  Worst case 96 + 40 + 42 + 8 = **186 <= 256, 70 reserved headroom (>= 32 required)** (checked arithmetically in `test_pid_budget_fits_under_256`). The
  NPROC values are set as combined soft+hard limits before exec (`limits_pre`), inherited by sshd and from it by operator sessions, which have
  no CAP_SYS_RESOURCE to raise them. Under user-namespace remapping root would not be exempt; that configuration is not used. Memory/CPU
  per identity still require the pending per-identity pods.
* **Evidence status.** Ordinary regressions: `AuxSupervision`, `FrontImagePlumbing` (in `test_jumpbox_broker.py`). Opt-in real-image fixture
  `appliance/tests/test_jumpbox_front_runtime.py` (UNRUN by the implementer: no docker permission in the agent job). It proves, for the lead to run:
  production `Containerfile.front` image from the pinned alpine digest; front/backend/client as three containers on an internal network;
  actual uid/CapEff/NPROC values; authenticated-uid route selection with forged env/argv/key/user; command, exit status, stdin/stdout, TTY,
  wrong-pin refusal; 4 live relays and a refused fifth (rc 75); graceful `docker stop` (exit 70, bounded) and `kill -9` of PID 1 leave no
  transports before a new front; ownership-scoped cleanup with absence JSON. Limits: Docker on a shared kernel, not Flatcar/k3s; the backend
  is a plain sshd container; pre-existing component fixture is intact and independent.

## Step 5: frontend trusted-material staging (UNINSTALLED, installed=false; topology replicas stay 0)

The frontend no longer relies on pre-staged control files. `image/hoss_front_stage.py` (called by `hoss_broker.main_front` after the PID-1 and
root checks and BEFORE the broker binds or sshd starts) reads ONE bundle `/run/hoss/bundle/bundle.json` (read-only mount, root-owned,
not group/other-writable, <= 256 KiB, read once = one snapshot; a Secret-style symlink is accepted only if it resolves inside the same
directory), validates it fully in memory, then wipes and re-creates `/run/hoss/front` (a restarted container never trusts old files):
`etc/{passwd,group,shadow}`, `keys/<name>`, `relay/<uid>.{conf,key,kh}` (root:19001 0640; keys are checked with `ssh-keygen -y` at 0600 first),
`sshd/ssh_host_ed25519_key` (0600, taken from the bundle, never generated), `broker/` (0711). No fallback to pre-staged files: any
failure exits 78 and serves nothing. No env/argv paths, no tokens, no API access; errors never include key material.

Bundle schema `hoss.front-bundle/v1` (JSON; duplicate/unknown keys, NaN and wrong types rejected):
`{"schema", "host_key": <OpenSSH ed25519 PEM>, "identities": [1..8 x {"name" ^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$, "uid" int 20001..3999999999,
"gen" [A-Za-z0-9-]{8,64}, "authorized_keys": [1..16 unique plain ssh-ed25519/ssh-rsa keys, no options], "relay_key": <PEM>,
"backend_host": DNS name, "backend_pin": "ssh-ed25519 AAAA...", "backend_user": optional, default "op"}]}`. Names/uids unique; names colliding with
base-image accounts/groups and uids of base accounts, 19001 (transport) or 20000 are rejected. Backend port is fixed 2200.

**Producer (implemented, UNINSTALLED; `host/hoss-topology`).** The per-UID `front-<uid>` route Secrets described in the earlier design
notes above are SUPERSEDED: the host publishes ONE whole-snapshot Secret `front-bundle` (key `bundle.json`, labels `hoss.dev/front=true`
and `hoss.dev/bundle=<first 48 hex of sha256>`) in ns `hoss-front`, mounted read-only at `/run/hoss/bundle` (static mount in
`host/topology.yaml`; replicas stay 0). It is built with `jq` from durable root-only state only: per active identity (ordered by uid)
name/uid/gen, the normalised authorized keys, the relay PRIVATE key, `backend_host = hjb-<name>-<uid>.hoss-backend.svc` and the strict
`backend_pin` (backend host public key); plus the stable per-install front host key `$TOPO_STATE/front/hostkey` (generated once with
`ssh-keygen`, root 0600 in a 0700 dir, reused across reconcile/restart, never regenerated if unusable, never in image/ISO/logs). No
backend operator token/CA and no cluster credential is ever in the bundle. The producer validates the whole bundle (schema, 1..8
identities, bounds, regexes mirroring `hoss_front_stage.parse`) before publication; the consumer stays the authority.
Coordinated change: the front loads the bundle once (no live reload), so if the desired snapshot differs from the published sum (or
`front/dirty` retry intent exists, or removals are pending) the host first writes `front/dirty`, withdraws the Secret, recycles the front
and ALL backends and verifies them gone, re-creates backends, waits ready and only then publishes and verifies the new Secret and clears
`dirty`. Any failed step returns non-zero with the intent durable; every add/remove/reconcile finishes pending removals before any
republish. Unchanged reconcile: no teardown, no republish. Zero identities: the Secret is withdrawn and nothing is published (no empty
bundle); later onboarding works. State lock, never-reused uids and unique removal tombstones are unchanged. Tests: `test_jumpbox_topology.py`
(real producer output fed to the real `hoss_front_stage`, fake kubectl; unit-level, NOT runtime acceptance). Still not done: installer/host
agent wiring, enabling replicas/hostPort, real-cluster/Flatcar acceptance. Rollback: revert the commit.
Consumer tests: `test_jumpbox_front_stage.py` (unit, needs ssh-keygen); `test_jumpbox_front_runtime.py` (opt-in; fixture supplies only the bundle).

### Listener readiness (UNINSTALLED)

Both frontend and backend containers now have TCP readiness probes on their named `ssh` port (2200). Their entries finish identity
and credential preparation before starting sshd, so container startup alone no longer makes a backend eligible for bundle publication.
Probes run every 2 seconds with a 1-second timeout; three failed probes remove readiness. This does not restart the container or replace
the backend entry's initialization deadline. The host's default 120-second readiness wait leaves time for initialization and probe
detection. Front replicas remain zero. Manifest contract checks cover the named port, bounded timing and absence of a liveness restart
policy; actual kubelet readiness and coordinated publication still require the pending real-cluster integration proof.

## Front process budget: what is enforced (corrects the earlier "structurally <= 12" claim)

Status: UNINSTALLED development checkpoint; authored without execution (agent job denies python/bash/make/docker). Lead CI runs everything.

Enforcement points, and what each does NOT bound:

| Point | Bounds | Does not bound |
|---|---|---|
| Kernel `RLIMIT_NPROC` (per REAL uid, system-wide) | total tasks of an operator uid: front fork needs total <= 80 (`OP_NPROC`); backend fork needs total < 64 (`BACKEND_NPROC`) | which pod the tasks live in |
| Broker admission (`MAX_PER_PEER` = 4) | live ADMITTED relays per uid (3 tasks each = 12) | connections that are authenticated but not yet admitted, being refused, or being reaped (admission happens after sshd forked the session tasks) |
| sshd `MaxSessions 4` | channels per network connection | connections per uid |
| sshd `MaxStartups 4:30:8` | UNAUTHENTICATED connections | authenticated connections |
| Pod pids cgroup (256) | the whole front pod | any single identity |

Consequences (honest bounds):
* Per identity, front tasks <= `OP_NPROC - backend tasks` (kernel), i.e. up to 80 with an idle backend, 16 with a backend at its 64 limit. The figure 12 holds for admitted relays only.
* Front pod: per-uid limits alone allow `8 x 80 + transports + control`, far above `256 - 32`. The >= 32 spare pids are therefore guaranteed only by the pod cgroup limit itself (a connection flood makes the front fail closed; it cannot exceed 256), NOT by the per-uid limits. The earlier 186/256 (70 spare) figure is a steady-state model of admitted relays only.
* Backend direction: front tasks of a uid shrink what its backend may fork (64 - front tasks); a flood by an operator can only starve that operator's own backend (own uid), never another identity.
* The front pod's headroom for control tasks (broker spawning transports) is not reserved under a flood. Unresolved with the narrow same-UID contract.

Smallest concrete alternatives for lead review (none implemented; each changes a stated contract):
1. Distinct frontend account uid per identity (e.g. front uid = backend uid + fixed offset, route-bound): restores a small per-uid front cap (16) and a real `8 x 16` pod bound. Changes the admitted UID range / route binding.
2. Accept the pod cgroup as the only front-pod bound and document fail-closed flood behaviour (no source change; headroom not guaranteed).
3. Raise the front pod pids limit to cover `8 x 80 + ~60` (~700): breaks the 256-pid constraint.
4. Per-user connection cap in the authentication layer (needs PAM `pam_limits`/`maxlogins` or a patched sshd; PAM is disabled in the front and not assumed available).

Measurement (fixture, not product): `test_05b` reads, for descendants of the front's PID 1 only, the uid and the two limit lines per task while admitted sessions are held, and the backend shell's own `ulimit -S/-H`. `test_05c` holds one 20-task backend workload, opens further sessions, checks the four-session contract, a prompt fifth refusal, slot reuse after reap and an unaffected second identity.
