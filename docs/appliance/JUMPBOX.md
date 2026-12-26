# HOSS appliance SSH jumpbox (#83)

Status: **implementation + local tests.** Source-level, real-container and real-k3s (Docker) tests pass; the offline
QEMU/Flatcar install, real reboot and two-VM acceptance runs are pending (lead-run). See "Tests" and "Evidence status" below.

## CONTAINMENT: the shared-operator container mode is UNAVAILABLE

The deployment described below puts every operator in ONE pod and PID namespace. UID separation does not isolate process views
or resources between operators (open CODE 5027105634 / SECURITY 5026932377), so this mode is fail-closed until a real
per-identity execution boundary is installed and accepted. This is containment only; it is not completed jumpbox functionality and
does not establish kernel isolation. Behaviour now:

* `hossfab validate/build`: `jumpbox.mode: container` is rejected (exit 3); `build` also refuses, before staging or writing anything.
  `payload.trust_bytes/live_ignition` refuse a `jumpbox` parameter, so no such ISO can be assembled.
* Installer: a trust anchor carrying `params.jumpbox: true` (e.g. a historical ISO) is refused immediately after the trust anchor is read,
  before media/seed handling and before any disk write. There is no environment override.
* Host agent (`hoss-jumpbox reconcile|add|remove`): refuses when run as root (the only way to reach the cluster), with no override,
  so nothing is published through the legacy deployment. Existing identity/home/retirement state is not deleted or migrated;
  `purge-home` and `list` still work. The unprivileged fixture seam cannot reach k3s.
* `jumpbox.mode: none` (node-only) is unchanged.

Remaining requirement to re-enable: install the front/per-identity-backend topology (currently uninstalled source: `hoss-topology`,
front, broker, backend) and pass distinct-operator process-view and topology runtime proof plus full appliance acceptance. The
opt-in component/topology diagnostics are retained for that. The legacy real-k3s diagnostic (`test_jumpbox_k3s`) drives the root host
agent and will now observe the refusal when opted in; it is historical until the topology replaces it.

The text below describes the legacy design and is historical while the mode is unavailable.

## What the operator gets

```
ssh <operator>@<appliance-host>                 # port 22 = the jumpbox container (NOT the Flatcar host)
kubectl config get-contexts                     # shows: hoss
kubectl --context hoss get nodes                # the single appliance node, Ready
kubectl --context hoss get secrets -A           # Forbidden (least privilege)
```

`<operator>` is a name from the seed's `operators:` block (below). The host admin SSH moved to **port 2222**
(`ssh -p 2222 core@<appliance-host>`); the jumpbox pod owns host port 22 through a `hostPort`. Until the jumpbox pod is
running nothing listens on 22 (closed, not open-to-the-host).

## Build

`hossfab.yaml`:

```yaml
jumpbox:
  mode: container
artifacts:
  # ... the four existing artifacts, plus:
  - name: jumpbox-image
    source: file:///path/hoss-jumpbox-image.tar     # or https://
    sha256: "<64-hex of that tar>"
```

`jumpbox.mode: none` (default) is a node-only build, unchanged from #82. `container` without a sha256-pinned `jumpbox-image`
fails validation (exit 3); the image is carried in the ISO, imported by k3s from `agent/images/`, never pulled
(`imagePullPolicy: Never`).

Image (maintainer machine, nothing is pushed anywhere):

```
appliance/jumpbox/image/build-image.sh PINS_FILE out/hoss-jumpbox-image.tar
```

`kubectl` and `hhfctl` must be static linux/amd64 binaries (or the base image must provide their libc). `PINS_FILE` holds `BASE_IMAGE=name@sha256:...`, and file + sha256 for `kubectl` and the Hedgehog CLI (`hhfctl`). The script
refuses unpinned or mismatching inputs. The tar's own sha256 is the pin in `hossfab.yaml`. Distro packages (openssh, git, jq)
come from the base distro's repo at image-build time and are NOT individually pinned: the tar digest is the pin.
**The artifact is ONE docker archive holding TWO images**, each built from its own production Containerfile with the same
digest-pinned `BASE_IMAGE`: `localhost/hoss-jumpbox:appliance` (`Containerfile`, backend/legacy pod; needs the pinned kubectl/hhfctl)
and `localhost/hoss-front:appliance` (`Containerfile.front`, frontend broker + auth sshd; no external tools, needs
`sshd_config.front`, `hoss_broker.py`, `hoss_front_stage.py`, `hoss_front_entry.py`, `hoss_front_client.py`). Both builds must succeed
before `docker save` writes both tags together to a temp file that is renamed into place, so a partial archive never appears at the output
path. Tool bytes are verified before any build. Contexts contain only repository sources and the two tools: no keys, tokens or admin config.
Limits: this is packaging only. It does not change container-mode containment, installer, systemd or manifests; frontend replicas stay 0;
the unit tests use a shimmed `docker` and are not build or runtime proof; a built archive is not installed/offline/reboot acceptance.
**This repository does not publish an image and contains no pins; the lead supplies them.**

## Seed: operators (public keys only)

```yaml
admin: {...unchanged...}
operators:
  - name: alice                       # ^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$ (no trailing hyphen)
    ssh_authorized_keys:
      - "ssh-ed25519 AAAA... alice@laptop"
```

A jumpbox build requires at least one operator; a node-only build refuses an `operators:` block. The installer writes the
public keys and a uid per operator to the state partition (`/var/lib/hoss/jumpbox/operators/<name>/`). No token, kubeconfig or
private key exists at install time.

## How it works

* **Host agent** `/opt/bin/hoss-jumpbox` (root, on the host; systemd timer every 10 min + 20 s after boot) applies the
  secret-free manifests, and for each operator creates ServiceAccount `op-<name>` + a ClusterRoleBinding to `hoss-operator`
  (`get,list,watch` on `nodes` only), mints a **1 h** token (TokenRequest) and stores token, cluster CA, public keys and uid in
  Secret `op-<name>` in namespace `hoss-jumpbox`.
* **Jumpbox pod** (`hostPort 22 -> 2200`): sshd (key-only, no forwarding, no password, no root) + a sync loop (every 5 s) that
  reads those Secrets with its own namespaced read-only identity, creates per-operator Linux accounts (distinct uid, home on a
  PVC), per-operator `authorized_keys`, and a kubeconfig with context `hoss` whose credential is a `tokenFile` readable only by that operator.
  Other contexts in the operator's kubeconfig are preserved (`fabric-<name>` is added by the registration story, not here).
* **Attribution**: the API server audit policy (`/etc/hoss/audit-policy.yaml`, log `/var/lib/hoss/audit/audit.log`) records
  every operator request as `system:serviceaccount:hoss-jumpbox:op-<name>`; mutations from anyone are logged. Metadata level only.
* **Host keys**: the jumpbox SSH host key is generated on first start of each instance on its own PVC. Tokens and the SA signing
  key are per cluster. Nothing shared is in the image.

## Storage isolation (homes vs. control state)

Operators can write to their home, so homes must not share a filesystem with anything the host or jumpbox needs to keep working.

* **Control state** (identity ledger `/data/identities`, `retired-uids`, SSH host keys, the host agent's `/var/lib/hoss/jumpbox`) stays on
  the protected state storage (`jumpbox-data` PVC / state partition). Operators have no write access to it.
* **Homes** (`/data/home`) are a **separate ext4 filesystem** that lives in a fully preallocated, root-only (0600) backing file
  `/var/lib/hoss/jumpbox-home/home.img` on the existing state partition (no extra disk or partition). The installer creates it
  (`fallocate` + `mkfs.ext4 -m 0 -N <inodes>`): default **1 GiB and 16384 inodes** (`HOSS_JUMPBOX_HOME_MIB`, `HOSS_JUMPBOX_HOME_INODES`
  are installer-time overrides). Both block and inode limits are enforced by the filesystem itself; the file never grows.
* `hoss-jumpbox-home.service` loop-mounts it (`nosuid,nodev`) at `/var/lib/hoss/jumpbox-home/mnt` before k3s; `hoss-k3s.service` requires it
  and has an `ExecStartPre=mountpoint -q` guard. It is exposed to the pod as a static **local PV/PVC** (`jumpbox-home`, no hostPath, no
  external provisioner) mounted at `/data/home`. The pod stays unprivileged.
* **Fail closed, no fallback:** if the loop mount, `fallocate`/`mkfs`, the size record or the allocation check fails, k3s does not start; if
  `/data/home` is missing or on the same device as `/data`, the jumpbox entrypoint refuses to start (exit 1). Homes are never silently
  placed on shared state. (`HOSS_ALLOW_SHARED_HOME=1` is a test-fixture-only escape and is never set by the manifests.)
* **Per-operator quotas (block AND inode).** Every identity (`<name>.<uid>`) gets its **own** fixed-size, fully allocated, inode-limited
  ext4 loop filesystem: backing file `/var/lib/hoss/jumpbox-home/slots/<name>.<uid>.img` (root-only 0600, on the state partition, outside
  everything operators can write), mounted by the host (`nosuid,nodev`) at `.../mnt/<name>.<uid>` and seen by the pod through the home
  volume with `mountPropagation: HostToContainer` (no extra capability, pod stays unprivileged). Defaults **128 MiB / 4096 inodes per
  operator, at most 8 slots** (`HOSS_JUMPBOX_OPHOME_MIB`, `HOSS_JUMPBOX_OPHOME_INODES`, `HOSS_JUMPBOX_MAX_HOMES`, installer-time; recorded in
  `jumpbox-home/limits`). Plain ext4 + loop is used instead of ext4 project quotas because it needs no quota tooling/kernel options on
  Flatcar. One operator filling their own blocks/inodes yields `ENOSPC` only in their own home; peers, new onboarding and revocation are unaffected.
* **Bounded admission.** `hoss-jumpbox add` (and `reconcile`) call `hoss-jumpbox-home.sh ensure NAME UID` *before* publishing the operator
  or its credentials. It creates + mounts the slot idempotently and **refuses** when `slots/` already holds MAX_HOMES images
  (**retired homes keep their slot** until purged) or the state partition cannot hold the new image (`fallocate` fails): nothing is
  published and the uid stays burned. `hoss-jumpbox remove` needs no storage and is never blocked by it. Free a slot with
  `sudo hoss-jumpbox purge-home NAME.UID` (refuses an active operator's home; deletes the retired home's data).
* **Fail closed in the pod.** The entrypoint publishes nothing for an operator unless `/data/home/<name>.<uid>` exists and is a different
  device than both the home parent and the control state; it never creates homes on shared storage. At boot `hoss-jumpbox-home.service`
  verifies size and full allocation of the parent and every slot and mounts them before k3s; any failure keeps k3s from starting.
* Persistence: slot images and size records live on the state partition and are remounted every boot; homes survive reboot/power-off.
* When homes reach their limit, operators get `ENOSPC` in their home only; ledger/retirement writes and `hoss-jumpbox remove` keep working.
* Limits: installs from before this change (shared parent only, no `slots/`) are not migrated; reinstall. `purge-home` deletes data irreversibly.
* Resize/migration: the size is fixed at install. An install from before this change has homes on the shared state PVC and is **not**
  migrated; reinstall (homes were never a data of record) or copy files out manually.

## Onboard / revoke (host admin, `ssh -p 2222 core@host`)

```
sudo /opt/bin/hoss-jumpbox add bob ./bob.pub     # public key(s) only; no rebuild
sudo /opt/bin/hoss-jumpbox remove alice          # revoke
sudo /opt/bin/hoss-jumpbox list
```

**Identity lifecycle.** Each onboarding (including re-adding a removed name) is a new identity with a new, never-reused unix uid
and an empty home `/data/home/<name>.<uid>`. The previous generation's home stays on the PVC, owned by its retired uid; it is never
read, migrated or trusted by the new identity (copy files out manually as admin if wanted, and delete `/data/home/<name>.<olduid>`
to purge). The retired uid is recorded in a ledger on the data volume and is never published again.

**Durable identity state (fail closed).** `/data/identities` (root-owned, outside operator homes) records `<name> <uid> <Secret
generation>` for every published identity and is written *before* credentials or a home are created. At every container start and
before every first publication the jumpbox validates it against the cluster: the same name/uid/generation after a restart is
republished; a Secret recreated while the jumpbox was down is a new generation, so a same-uid replacement is refused (it would
inherit the old home) and a new-uid replacement retires the old uid first. Missing, corrupt, unreadable or unwritable state
(including a failed ledger or retirement write) means nothing is published for the affected identity (a corrupt ledger keeps the
whole jumpbox from serving). **Migration:** a volume that has homes or `retired-uids` but no `identities` ledger (pre-ledger state)
cannot be associated with a generation and is refused with a diagnostic; to proceed, copy out anything needed, then delete
`/data/home/*` and `/data/retired-uids` and restart the pod. Operator names must end in a letter or digit (no trailing hyphen).

**Lifecycle boundary (restart impact).** The jumpbox entrypoint is PID 1 of the container's private PID namespace (the pod sets
`hostPID: false`, `shareProcessNamespace: false`; the entrypoint refuses to start, exit 78, if it is not PID 1). On a removal, an
identity-generation replacement (different Secret uid or unix uid, e.g. remove + re-add between polls) or an API outage of
`HOSS_FAILCLOSED_AFTER` (120 s), the jumpbox first withdraws keys, credentials and the account entry, then exits PID 1 (exit 70)
**without publishing anything for the new snapshot**. The kernel destroys the whole PID namespace atomically, so no old process or
session survives; the kubelet restarts the container, which wipes any stale keys/credentials left in the `/run` emptyDir and only then
publishes the current Secret snapshot (sshd stays closed until the API answered once). **Impact (deliberate): every active SSH session,
of every operator, is dropped on such an event; operators reconnect once the container is back (seconds) and only if still authorized.**
Removal still blocks new sessions; uninterrupted sessions for other operators are not promised. Ordinary token/CA refreshes of an
unchanged identity never restart the container. No cgroup access or extra capability is used. Revocation: the SA, binding and Secret
are deleted at once (token -> `Forbidden`, then `Unauthorized`); the jumpbox notices within ~5 s (poll interval). Tokens expire after
1 h even if the host agent stops.

## Security posture and honest deviations from installer-contract §8a

* Non-privileged, `allowPrivilegeEscalation: false`, seccomp RuntimeDefault, read-only root filesystem, no hostPath / host
  network / PID, no runtime socket, no host `k3s.yaml`, no admin credential. NetworkPolicy: ingress TCP 2200 only; egress to
  the API endpoint, ClusterIP 10.43.0.1:443 and kube-dns only.
* **Deviation 1:** the container runs sshd as uid 0 with capabilities `CHOWN SETUID SETGID SYS_CHROOT KILL` (all others
  dropped) so each operator gets a separate uid. A fully capability-free sshd cannot isolate operators from one another.
* **Deviation 2:** `hostPort` is used for port 22 (so Pod Security "baseline" cannot be enforced on this namespace).
* The pod holds one namespaced credential (read Secrets in `hoss-jumpbox`), root-only (mode 0400, uid 0).
* Pending runtime confirmation: whether kube-router NetworkPolicy enforcement matches the egress list on a real Flatcar VM.

## Tests

```
cd appliance/tests
python3 -m unittest test_jumpbox                       # config gate, payload, installer seed/Ignition, manifest posture, real ISO build
HOSSFAB_EXTRACT_ROOT=<tmpfs> python3 -m unittest test_build test_installer   # existing suites (build tests need the bounded tmpfs)
HOSS_JUMPBOX_RUNTIME=1 python3 -m unittest test_jumpbox_runtime   # real image + sshd in a container with the pod securityContext (docker)
HOSS_JUMPBOX_K3S=1 python3 -m unittest test_jumpbox_k3s           # real k3s in Docker: host agent, RBAC, tokens, audit, hostPort 22, netpol, revoke
```

The last two are opt-in (Docker, ~20 s and ~60 s). They use an unpinned `alpine:3.20` base and a host `kubectl`
(+`gcompat`), i.e. test fixtures, not the release image.

## Diagnostics

| Symptom | Check |
|---|---|
| `Connection refused` on 22 | `ssh -p 2222 core@host; sudo /var/lib/hoss/bin/k3s kubectl -n hoss-jumpbox get pods` ; pod must be `Running` (port opens only after the first successful sync) |
| `Permission denied (publickey)` | key in seed/`add`? `sudo hoss-jumpbox list`; `kubectl -n hoss-jumpbox logs deploy/jumpbox` |
| `Unauthorized` from kubectl | token expired/revoked: `sudo systemctl start hoss-jumpbox-reconcile.service`, then retry |
| `Forbidden` | expected for anything except reading nodes |
| host key warning on a new appliance | each instance has its own key; clear the old `known_hosts` entry |

## Evidence status

See the PR description for the acceptance-to-evidence map. Not run: offline QEMU install, a real reboot, `hostPort: 22` on a
real Flatcar VM (the Docker k3s test proves the hostPort DNAT on k3s's CNI only), two real instances (the container test proves
distinct host keys for two volumes), and the egress policy on the real appliance kernel.

## Offline QEMU/Flatcar acceptance mode (opt-in, lead-run)

`appliance/scripts/qemu_offline_boot_test.py --tests jumpbox --iso <jumpbox-mode ISO> --out <dir> --jumpbox-image-tar <tar> --jumpbox-image-sha256 <sha>`
runs two real guests (A, B) offline. It aborts (no skip, no fallback) unless the tar matches the given sha256 **and** the ISO carries a
byte-identical `hoss/artifacts/hoss-jumpbox-image.tar`; the guest's installed copy is hashed again. Default modes are unchanged.

* Network: user-mode `restrict=on` (guest egress stays blocked) plus `hostfwd` bound to `127.0.0.1` only: jumpbox port 22 and host admin port 2222.
* SSH: real client, key-only, bounded, `StrictHostKeyChecking=yes` against host keys read independently over the serial console (pod key from the data volume, node key from `/etc/ssh`). A host-key failure is an instrumentation fault, never counted as a refusal.
* Proves per instance: operator vs host-admin ports, shipped kubectl/hhfctl versions, `hoss` context + `get nodes` Ready, Forbidden unauthorized operations (server-side dry-run for mutations), per-operator identity/uid/credential/home separation, host-admin remove / re-add / back-to-back replacement (fresh uid, clean home, old session ended before the replacement key is accepted, old key refused), marker/context/host-key/identity persistence across `reboot` and hard power-off; across instances: distinct host keys and cluster identities.
* Evidence (`evidence.json`): ISO/image/source-tree/harness hashes, step results, redacted identity digests. Private keys live only in the 0700 lab temp dir; keys, passwords, hashes and JWT-shaped tokens are redacted; all guests and ssh helper processes are killed and reaped on success, failure and signal; outer watchdog `--max-seconds`.
* T8 secret-leak scan runs inside this mode against each guest's own installed state (after boot and after power-off). Not covered: real hardware, more than two instances. Whether `hhfctl --version`/`version` prints `0.148.2` is assumed, not yet observed; a mismatch fails with that exact step.

## Per-identity resource limits and slot-root permissions (#83 fixes 5013907832 / 5013997469)

* **Slot root mode.** The container has `CHOWN` but not `FOWNER`. The entrypoint therefore forces each home slot root to `0700` while it is still root-owned, verifies it, admits the identity, and only then transfers ownership, all before any key or credential is published. A slot that is already operator-owned with another mode (or owned by someone we cannot chmod) is refused: nothing is published for that identity.
* **Processes.** sshd is started with a hard `RLIMIT_NPROC` (`HOSS_OP_NPROC`, default 256), `RLIMIT_NOFILE` (default 1024) and no core dumps. The kernel counts `RLIMIT_NPROC` per real UID, so each operator is bounded separately and uid 0 (sshd, sync loop) has its own budget no operator process can consume; operators cannot raise a hard limit (no `CAP_SYS_RESOURCE`). `MaxStartups`/`MaxSessions` bound pre-auth root children.
* **Known gap (not claimed closed).** Aggregate per-identity **memory and CPU** are not enforceable without cgroup delegation or per-identity pods, and this design deliberately grants neither. Memory/CPU remain bounded only by the pod-wide limits. Closing that needs an architecture change (per-identity pod/cgroup) for the lead to decide.

### Temporary storage and the CPU/memory design (open)

* **/tmp.** The shared `/tmp` emptyDir was an operator-writable path outside every per-identity filesystem. It is now `0700` root-only (entrypoint refuses to start if that fails) and sshd forces `hoss-session`, which sets `TMPDIR=$HOME/.tmp` on the operator's own bounded home filesystem. Tools that hard-code `/tmp` fail (fail closed) instead of consuming shared space. Consequence: `sftp`/`scp` subsystems are bypassed by `ForceCommand` (not a supported feature).
* **CPU/memory (finding 5013997469) remains OPEN.** `ulimit` bounds processes and files per uid only; it does not bound aggregate memory or CPU. Design proposed, not yet implemented: one pod per operator (own `resources.limits` cpu/memory, own PID namespace and `pids` bound via kubelet `podPidsLimit`), each running sshd on an internal port behind a small root-less front that routes by key/user, plus the existing control pod keeping the ledger and sync loop with reserved capacity. Blockers to decide: (1) the single `hostPort 22` can only belong to one pod, so a router/proxy pod (or per-operator ports) is needed; (2) the ledger/restart-boundary semantics must be re-derived per pod (a removal then restarts only that operator's pod, which would relax the current all-sessions-drop contract); (3) k3s `podPidsLimit` is a kubelet setting in the installer. No privileged cgroup workaround is used.

### Front relay/admission helper (step 1 component) - NOT INSTALLED

`appliance/jumpbox/image/hoss-relay` is the first component of the per-identity backend architecture
(`JUMPBOX-ARCHITECTURE-CHECKPOINT.md`). **installed = false**: no Containerfile, `sshd_config`, manifest, installer or entrypoint references
it, so current runtime behaviour is unchanged and **the CPU/memory/process resource finding (5013997469) remains OPEN**.

* Production entry takes no arguments and has no environment/flag hooks: the authenticated `$UID` selects fixed control-owned files
  (`/run/hoss/front/relay/<uid>.{conf,key,kh}`, `/run/hoss/front/admission/<uid>/slot1..4`). Owner (root), mode (<=0640 files, <=0755 dirs),
  type, single hard link and no-symlink are validated; anything else is refused (exit 78). Tests call `relay_run` with explicit parameters.
* `SSH_ORIGINAL_COMMAND` is a single data argument after `-- backend`; it never selects the target. Interactive sessions pass no command;
  `-tt` only when stdin is a tty, otherwise `-T`. The ssh client runs with a cleared environment (validated `TERM` only), `-F` the route config,
  forwarding/agent/ProxyCommand/SendEnv disabled. Exit status is propagated (128+n for a signal death).
* Admission: 4 concurrent relays per uid via non-blocking `flock` on slot files; the parent keeps the descriptor and supervises the child, so
  the slot is released only when the ssh child has exited (TERM forwarded, KILL after 3 s). A fifth relay exits 75 immediately.
* **Backend image component (this checkpoint, topology still UNINSTALLED, front still `replicas: 0`).** `image/hoss-backend-entry`
  (PID 1; exit 78 otherwise) + `image/sshd_config.backend` are shipped in the SAME pinned image/tar (no new pin, no publication). One pod
  = one identity/generation (`HOSS_UID`, `HOSS_GEN` env rendered by `hoss-topology`). It validates everything BEFORE starting sshd and
  exits non-zero otherwise (64 identity env, 65 credential Secret, 66 slot, 74 setup): token/CA shape, exactly one ed25519 `relay.pub`,
  a usable unencrypted ed25519 `hostkey`, the slot being its own filesystem with `/tmp` (= `.tmp` subPath) on the SAME device. Slot
  and `/tmp` are forced to 0700 while root-owned, then handed to the fixed account `op` (uid = `HOSS_UID`); sshd accepts ONLY the
  front's relay key (`restrict,pty`) - the operator keys carried in the Secret are never read. Token/CA are copied to a `root:<uid>`
  0440 dir on a new pod-private in-memory `etc` emptyDir (4Mi, root-owned, never operator-writable, never shared; template updated) and the
  `hoss` kubeconfig context is written as the operator. Caps unchanged (`CHOWN SETUID SETGID SYS_CHROOT`, no KILL); hard NPROC/NOFILE
  limits are applied to sshd before it starts. Token refresh inside a running backend is NOT done yet (the credential Secret is staged at
  add time; a later checkpoint re-stages it). Evidence: `test_jumpbox_backend.py` (unit, sourced real script) and opt-in
  `test_jumpbox_backend_runtime.py` (real sshd in Docker; kubectl is a recording stub; pids/NPROC only, no cgroups; not k3s/Flatcar).
* Remaining wiring (later steps): Containerfile install + `ssh`/`flock` availability check on the pinned base, front sshd config, host agent
  creating route/lock files and keys, backend pods, NetworkPolicy/RBAC, installer/podPidsLimit, QEMU acceptance.
* Tests: `RelayHelper` in `appliance/tests/test_jumpbox.py` (stub ssh transport only; fixture files really owned by the test user).
