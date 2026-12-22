# HOSS appliance SSH jumpbox (#83)

Status: **implementation checkpoint.** Source-level and local container/k3s tests only; the offline QEMU/Flatcar install, reboot
and two-instance acceptance runs are pending (lead-run). See "Evidence status" at the bottom.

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

`PINS_FILE` holds `BASE_IMAGE=name@sha256:...`, and file + sha256 for `kubectl` and the Hedgehog CLI (`hhfctl`). The script
refuses unpinned or mismatching inputs. The tar's own sha256 is the pin in `hossfab.yaml`. Distro packages (openssh, git, jq)
come from the base distro's repo at image-build time and are NOT individually pinned: the tar digest is the pin.
**This repository does not publish an image and contains no pins; the lead supplies them.**

## Seed: operators (public keys only)

```yaml
admin: {...unchanged...}
operators:
  - name: alice                       # ^[a-z][a-z0-9-]{0,30}$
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

## Onboard / revoke (host admin, `ssh -p 2222 core@host`)

```
sudo /opt/bin/hoss-jumpbox add bob ./bob.pub     # public key(s) only; no rebuild
sudo /opt/bin/hoss-jumpbox remove alice          # revoke
sudo /opt/bin/hoss-jumpbox list
```

Revocation: the SA, binding and Secret are deleted at once (token -> `Forbidden`, then `Unauthorized`); the jumpbox sync
loop removes the key and kills that operator's live sessions within ~5 s (poll interval); other operators are unaffected. If the
jumpbox cannot reach the API for 120 s it removes all operator keys (fail closed). Tokens expire after 1 h even if the host agent stops.

## Security posture and honest deviations from installer-contract §8a

* Non-privileged, `allowPrivilegeEscalation: false`, seccomp RuntimeDefault, read-only root filesystem, no hostPath / host
  network / PID, no runtime socket, no host `k3s.yaml`, no admin credential. NetworkPolicy: ingress TCP 2200 only; egress to
  the API endpoint, ClusterIP 10.43.0.1:443 and kube-dns only.
* **Deviation 1:** the container runs sshd as uid 0 with capabilities `CHOWN SETUID SETGID SYS_CHROOT KILL` (all others
  dropped) so each operator gets a separate uid. A fully capability-free sshd cannot isolate operators from one another.
* **Deviation 2:** `hostPort` is used for port 22 (so Pod Security "baseline" cannot be enforced on this namespace).
* The pod holds one namespaced credential (read Secrets in `hoss-jumpbox`), root-only (mode 0400, uid 0).
* Pending runtime confirmation: whether kube-router NetworkPolicy enforcement matches the egress list on a real Flatcar VM.

## Diagnostics

| Symptom | Check |
|---|---|
| `Connection refused` on 22 | `ssh -p 2222 core@host; sudo /var/lib/hoss/bin/k3s kubectl -n hoss-jumpbox get pods` ; pod must be `Running` (port opens only after the first successful sync) |
| `Permission denied (publickey)` | key in seed/`add`? `sudo hoss-jumpbox list`; `kubectl -n hoss-jumpbox logs deploy/jumpbox` |
| `Unauthorized` from kubectl | token expired/revoked: `sudo systemctl start hoss-jumpbox-reconcile.service`, then retry |
| `Forbidden` | expected for anything except reading nodes |
| host key warning on a new appliance | each instance has its own key; clear the old `known_hosts` entry |

## Evidence status

See the PR description for the acceptance-to-evidence map. Not yet run: offline QEMU install, reboot persistence,
`hostPort: 22` on a real Flatcar VM, two real instances.
