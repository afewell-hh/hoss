# Offline operational suite (#84): Gitea, Argo CD, Grafana, Prometheus, Loki

Story #84, parent epic #78. Depends on #82 (offline boot slice, accepted at `a88476a`) and #79 (artifact contract).
All sources: `appliance/apps/` (inventory, values, tooling, node scripts, tests). **Status: packaging, rendering and
node scripts are built and unit-tested; the actual egress-disabled appliance run is NOT done yet** (see §9 and §10).

## 1. Separation of duties (Fabricator pattern, pinned reference `aa61846`)

| Layer | Owner | Where |
|---|---|---|
| Host bootstrap, k3s runtime, state mount | systemd (`hoss-state`, `hoss-k3s`, from #82) | `installer/hoss-install.sh` |
| Image import, per-install Secrets, manifest apply, readiness | systemd oneshot `hoss-apps.service` (after `hoss-k3s.service`) running a bounded script | `apps/scripts/hoss-apps-install.sh` |
| The five workloads, their restart/persistence | Kubernetes (Deployments/StatefulSet + local-path PVCs on the state partition) | rendered manifests |

Divergences from Fabricator (deliberate): Fabricator installs charts with Helm at runtime and reconciles them with a
controller. HOSS pre-renders the **hash-pinned charts at build time** (`helm template --include-crds`) and applies plain
manifests with `kubectl apply --server-side` once per bundle, because Flatcar has no Helm and no controller is in scope
(#84 is single-node, no HA). Upgrades are therefore "new bundle -> new apply" (§7). Argo CD is a delivered service here,
not the owner of the platform workloads (the platform is not self-managed by Argo in this story). No Fabricator source
is copied, so no Apache-2.0 notice is carried.

## 2. Pinned inventory (`appliance/apps/inventory.yaml`)

Resolved 2026-12-21. Chart sha256 is the `.tgz` served by the chart repo (verified on every fetch, cached copy
re-verified and deleted when it mismatches). Image digest is the registry manifest-list digest (`skopeo inspect`);
images are fetched `ref@digest` for linux/amd64 only.

| Service | Chart (repo) | Chart sha256 | App version | Images (tag -> index digest) |
|---|---|---|---|---|
| Gitea | gitea 12.7.0 (`https://dl.gitea.com/charts/`) | `5881ef9c...0167` | 1.27.0 | `docker.gitea.com/gitea:1.27.0-rootless` `sha256:414ba5b2...b852` |
| Argo CD | argo-cd 10.20.12 (`https://argoproj.github.io/argo-helm`) | `f97db3ac...2d22` | v3.6.6 | `quay.io/argoproj/argocd:v3.6.6` `sha256:f9e5538c...57dc`; `ecr-public.aws.com/docker/library/redis:8.6.4-alpine` `sha256:2cc044fc...0763` |
| Grafana | grafana 10.5.15 (`https://grafana.github.io/helm-charts`) | `c08c8796...5d79` | 12.3.1 | `docker.io/grafana/grafana:12.3.1` `sha256:2175aaa9...a31f`; `docker.io/library/busybox:1.37.0` `sha256:5b0da975...1028` (init-chown) |
| Prometheus | prometheus 31.3.1 (`https://prometheus-community.github.io/helm-charts`) | `4de944ff...d8ec` | v3.17.0 | `quay.io/prometheus/prometheus:v3.17.0` `sha256:6f3b8b7e...1438`; `quay.io/prometheus-operator/prometheus-config-reloader:v0.96.0` `sha256:02d6d5a3...5a2d` |
| Loki | loki 7.7.0 (`https://grafana.github.io/helm-charts`) | `174c8035...bc43` | 3.6.11 (the image tag the chart deploys; chart appVersion label says 3.6.20) | `docker.io/grafana/loki:3.6.11` `sha256:44148ad2...0945` |

Full digests are in `inventory.yaml` (single source of truth; the `hossapps` tests refuse unpinned/mutable entries and any
chart whose rendered images differ from the inventory in either direction). k3s's own images (local-path-provisioner,
busybox helper, pause, coredns) come from the #82 `k3s-airgap-images` artifact, not from this bundle.
Sources: chart repo indexes and `helm pull` (helm v4.3.3), `skopeo inspect` (skopeo 1.21.0-dev), accessed 2026-12-21.

Scope trims (values in `appliance/apps/values/`): Gitea = SQLite, in-memory cache/session, `queue=level` (no
PostgreSQL-HA/Valkey); Argo CD = dex and notifications off; Prometheus = server only (no Alertmanager, Pushgateway,
node-exporter, kube-state-metrics); Loki = single binary, filesystem storage, no gateway/caches/minio/canary.
No NetBox, Tempo/Mimir, Fabric mutation or HA.

## 3. Endpoints, access and readiness (named checks, run on the node via `bin/hoss-apps-health.sh`)

**All five services are ClusterIP-only. There is no NodePort, LoadBalancer, Ingress, `hostPort` or `hostNetwork`, so no raw
backend and no plaintext login endpoint is on the node network.** (Earlier revisions exposed Gitea/Argo CD/Grafana/Prometheus as
plaintext HTTP NodePorts and Loki on 31000; those were security findings and are removed, not documented away.)

| Service | In-cluster Service | Readiness check name | Probe (through the kube-apiserver service proxy) |
|---|---|---|---|
| Gitea | `gitea-http.gitea:3000` | `gitea-api-healthz` | `GET /api/healthz` contains `"status":"pass"` |
| Argo CD | `argocd-server.argocd:80` | `argocd-server-healthz` | `GET /healthz` = `ok` |
| Grafana | `grafana.monitoring:3000` | `grafana-api-health` | `GET /api/health` contains `"database":"ok"` |
| Prometheus | `prometheus-server.monitoring:80` | `prometheus-ready` | `GET /-/ready` |
| Loki | `loki.monitoring:3100` | `loki-ready` | `GET /ready` |

Output is `READY <service> <check> chart=<v> app=<v>`; any `NOT-READY` makes the exit code non-zero.
Grafana datasource uids `prometheus` and `loki` (contract T2).

### Actual access and credential flow (enforced)

- **In-cluster:** Grafana reads Prometheus and Loki by Service DNS; Argo CD reads Gitea at `gitea-http.gitea.svc.cluster.local:3000`.
  Pods in the cluster can reach every Service (no NetworkPolicy in #84): the cluster network is the trust boundary.
- **From the node (operator, root):** only through the kube-apiserver, which is TLS and requires the node's root-only kubeconfig
  credential (`/etc/rancher/k3s/k3s.yaml`). Service proxy, e.g. `k3s kubectl get --raw /api/v1/namespaces/monitoring/services/prometheus-server:80/proxy/api/v1/query?query=up`,
  `.../services/loki:3100/proxy/loki/api/v1/query_range?...`, and `k3s kubectl create --raw .../loki:3100/proxy/loki/api/v1/push -f body.json`.
  For a login UI/API (Gitea, Grafana, Argo CD) use `k3s kubectl -n <ns> port-forward --address 127.0.0.1 svc/<name> <port>`
  (loopback only, kubeconfig-authenticated, then the application's own per-install login, section 4).
  `hoss-apps-health.sh` (inventory url `kube:/api/v1/...`) and `hoss-apps-proof.sh` use exactly these; there is no Loki or Prometheus credential to store or print.
- **Anonymous / untrusted network clients** have nothing to connect to: no listener exists on the node network for these services.
  Prometheus keeps `--web.enable-remote-write-receiver` (needed for the write path) but it is only reachable inside the cluster;
  `--web.enable-lifecycle` (reload/quit) and the admin API are **not** enabled.
- **Enforcement (three layers):**
  1. Source: `inventory.validate` requires `internal_only: true` and a `kube:` probe for every service (loopback/NodePort probes refused);
     `render.check_internal_only` refuses, at build time, any rendered NodePort/LoadBalancer Service, `nodePort`/`externalIPs`,
     Ingress/HTTPRoute, `hostPort`, `hostNetwork`; `render.check_no_mutation_endpoints` refuses `web.enable-lifecycle`/`web.enable-admin-api`.
  2. Install, every boot: `hoss-apps-install.sh` deletes the legacy `monitoring/loki-nodeport` Service (`kubectl apply` never prunes it),
     idempotently and outside the once-per-bundle apply marker, so repeat/retry boots also remove it.
  3. Install, every boot: after applying, it lists Services in `gitea`, `argocd`, `monitoring` and **fails closed** (no health `READY`)
     if any is not `ClusterIP`. This also catches a stale Prometheus/Grafana/Gitea/Argo CD NodePort from an earlier bundle.
- Tests: `tests/test_render.py` (`InternalOnlyTests`, `RealRenderTests.test_every_service_is_cluster_internal_and_has_no_management_endpoint`,
  `test_probe_services_exist_with_the_inventoried_ports`), `tests/test_inventory.py`, `tests/test_node_scripts.py`
  (legacy removal on upgrade and on repeat/retry; NodePort/LoadBalancer in any app namespace refused; ClusterIP-only passes;
  no source mentions a node port).
- **External access (#81 C2/C3, T2/T3):** delivered application-side by the authenticated TLS front in section 12; it is **unproven at
  runtime** and its listen address/ports still have to be supplied by #83's installer integration (config file contract in section 12).
  Until that config exists, nothing listens and external access is closed. The backends stay ClusterIP-only either way.

No course names or credentials are baked in. The Grafana dashboard-loading sidecar (T1) is **not**
enabled in #84 (no dashboards are in scope; enabling it adds an image and is a follow-up).

## 4. Per-install credentials (nondisclosure)

- ISO/Git/CI contain none. Renders are checked: any chart-rendered `Secret` outside the allowlist, any Secret with
  `data`, or credential-looking literals fail the build (`hossapps/render.py`).
- Gitea and Grafana admin credentials: `hoss-apps-install.sh` creates Secrets `gitea/gitea-admin` and
  `monitoring/grafana-admin` once (32 random alphanumerics from `/dev/urandom`, handed to `kubectl` through file
  descriptors, never argv/stdout/log), and never rotates or overwrites them on later boots.
- Argo CD: the chart's own `argocd-initial-admin-secret` (random per install, generated in-cluster).
- Retrieval (authorized operator, root on the node):
  `K="/var/lib/hoss/bin/k3s kubectl"` (with `KUBECONFIG=/etc/rancher/k3s/k3s.yaml`);
  `$K -n gitea get secret gitea-admin -o jsonpath='{.data.password}' | base64 -d`,
  `$K -n monitoring get secret grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d`,
  `$K -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d`.
  Usernames: Gitea/Grafana `hoss-admin`, Argo CD `admin`. The labapp `admin/admin`, `student01/hedgehog123` values are
  course data and are never defaults here.
- Boundary: the secrets live in the k3s datastore on the state partition (plaintext at rest, like any k3s Secret).

## 5. Failure behavior (service-specific)

`hoss-apps-install.sh` verifies before touching the cluster, and reports *every* problem it finds:

- `REFUSED: [grafana] required image docker.io/grafana/grafana:12.3.1 is absent from the bundle`
- `REFUSED: [loki] required chart charts/loki-7.7.0.tgz is absent from the bundle`
- `bundle integrity check failed (SHA256SUMS)`; `[svc] image ... digest after import does not match the bundle pin`.

The builder (`hossapps bundle`) likewise refuses per service: chart hash mismatch, offline + cold cache
(`[argocd] chart argo-cd-10.20.12 absent from cache and offline mode forbids fetching it`), an image not in the
inventory, or an inventoried image the chart no longer renders. A failed build leaves no partial bundle.

**Integrity boundaries (review threads 5009508667, 5009508676, 5009555139, 5009696769).**
- *Chart cache is untrusted and not re-read.* `render.load_verified_chart` reads the cached chart once and hashes those
  in-memory bytes against the inventory pin; `helm template` renders a private 0600 snapshot of exactly those bytes in a fresh
  0700 temp dir (re-hashed, deleted afterwards), and `bundle` ships the same bytes, not a second read of the cache path. A cache
  swap after verification cannot change what is rendered or shipped, and a swap between the hash check and the read is refused.
  Tests: `tests/test_render.py::ChartSnapshotTests` (deterministic: swap during helm, swap before the read).
- *Image cache is untrusted.* The only trust root is the inventory's index digest. Next to each cached archive the builder
  keeps the raw index (`<hex>.index.json`, from `skopeo inspect --raw`); on every use it re-hashes that index against the
  pin, derives the linux/amd64 platform digest from it, and requires the archive's single manifest to be exactly that
  digest, with the manifest blob and every config/layer blob present and hashing to the digests the manifest names. The
  `platform_manifest_digest` written to the bundle comes from the pin-verified index, never from the archive, and the
  archive is re-verified after it is copied into the bundle. Poisoned, truncated, index-less or sidecar-forged entries are
  refused offline (`[svc] image archive ... does not match pin ...`) and discarded and refetched online.
- *Installer applies only verified paths.* After `sha256sum --check`, the bundle tree must equal `SHA256SUMS` exactly
  (unlisted files and symlinks are refused before the cluster is touched; only `.applied-*` markers are exempt). Manifests
  are applied from explicit paths in the verified `inventory.json` (`static_manifests` + each service's `manifest`), each
  matched against `^manifests/[A-Za-z0-9._-]+\.yaml$` and required to be listed in `SHA256SUMS`; no directory glob.
  Residual: `SHA256SUMS` itself is trusted by the node only once #83 pins its hash in `trust.json` (§8.3).
`hoss-apps.service` retries every 30 s (`Restart=on-failure`), so a late-starting k3s is tolerated.

## 6. Storage and restore inputs

State lives on the `HOSS-STATE` partition (`/var/lib/hoss`, min 40 GiB from #82) via k3s `local-path` at
`/var/lib/hoss/k3s/storage` and the k3s datastore at `/var/lib/hoss/k3s/server/db`.

| Item | Provisioned (PVC size/limit, sparse) |
|---|---|
| Gitea (repos + SQLite) | 10 Gi |
| Grafana | 1 Gi |
| Prometheus | 8 Gi, retention 7d / 6GB |
| Loki | 10 Gi, retention 168h |
| Argo CD | none (Kubernetes objects in the datastore) |
| Total claimed | 29 Gi on a >=40 GiB state partition |

Measured: the offline apps bundle is 684 MB (images ~712 MB as OCI tars; charts 1 MB). Actual runtime CPU/RAM
and used-storage numbers are **not yet measured**; `hoss-apps-proof.sh verify` prints `df`/`du` for the lead's runtime
evidence. Restore inputs (what a restore needs): the `HOSS-STATE` partition or a filesystem copy of
`/var/lib/hoss/k3s/storage/*` and `/var/lib/hoss/k3s/server/db` taken with k3s stopped (`systemctl stop hoss-k3s`);
the matching bundle version (`/var/lib/hoss/apps/SHA256SUMS`); and the Secrets (they are in the datastore, so restoring the
datastore restores credentials; restoring only PVCs onto a fresh install requires re-creating `gitea-admin` /
`grafana-admin` with the same values, and Gitea uses `initialOnlyNoReset`). No backup tooling is added in #84.

## 7. Upgrade and rollback

Upgrade = build a new bundle from an edited `inventory.yaml` (new chart version+sha256, new image digests) and install it
as a new bundle directory; `hoss-apps-install.sh` re-imports changed images and re-applies once (the apply marker is
keyed to the bundle's `SHA256SUMS`). Rollback = reinstall the previous bundle the same way (its manifests/images are
self-contained and pinned); data is expected to be untouched because the PVCs are not deleted by `kubectl apply` (not yet runtime-verified).
Constraints: a Grafana/Prometheus/Loki/Gitea **data** schema migration is one-way, so snapshot the state (§6) before
upgrading across a major version. Do not delete the namespaces; `kubectl apply` never prunes. Pinned sources for each
bump must be re-resolved and recorded (never a tag without a digest). The Grafana chart repo marks the `grafana` chart
deprecated upstream (helm warning, 2026-12-21); a migration to the replacement chart is a follow-up and would be a
values + inventory change only.

## 8. Shared-file integration proposal for #83 (not applied; owned by #83)

No edit was made to `hossfab/config.py`, `build.py`, `payload.py` or `installer/hoss-install.sh`. Proposed small interface:

1. **config**: `services.gitops.mode` and `services.telemetry.mode` stay for compatibility; add `services.apps:
   {mode: none|bundle, inventory: apps/inventory.yaml}`. `mode: none` keeps today's ISO byte-for-byte.
2. **build**: when `bundle`, call `hossapps.bundle.build(inv, <workdir>/apps, cache, offline)` (or `python3 -m hossapps
   --offline bundle <dir>`) before assembly, and place the directory **as plain files** at `/hoss/apps/` in the ISO
   (not nested in an archive).
3. **trust**: add `sha256(SHA256SUMS)` of the bundle to `trust.json` (`params.apps_sums`); the installer verifies it,
   then `sha256sum --check` the tree, before copying (same pattern as the k3s digest).
4. **installer**: copy `/hoss/apps` to `$WORK/state/apps` (state partition) with the other state files, and add to the
   per-node Ignition a unit `hoss-apps.service` whose text is `apps/systemd/hoss-apps.service` (it needs `Requires=
   hoss-k3s.service`, already present). Enable it. Add `/var/lib/hoss/apps/bin` to the profile PATH if desired.
5. **scanner**: scan `apps/images/*.tar` canary-only (`_scan_file(..., pat=False)`, the existing upstream-artifact
   mode) and the rest of the bundle with the normal rules. **Measured finding:** with patterns on, unmodified upstream
   layers are rejected (`gitea`, `grafana`, `redis`: `lib/ld-musl-x86_64.so.1` rule `crypt-hash`; `argocd`:
   `usr/bin/ssh` rule `private-key`); with `pat=False` all eight archives pass in ~13 s total at depth 1 (nested depth
   iso->tar->blob->layer is within `MAX_DEPTH=6`). The images are digest-pinned public content, which is why canary-only
   is the same policy already used for upstream artifacts; the lead should confirm that policy.
6. **cache/disk**: extra ISO size ~0.7 GB; `state_min_gib: 40` is sufficient for the PVC budget in §6.

## 9. Test commands (for lead-owned `appliance/Makefile` / CI wiring)

```
cd appliance/apps && python3 -m unittest discover -s tests -p 'test_*.py'      # 37 tests before #84 fix round; image-cache and unlisted-manifest regressions added after; needs python3+PyYAML, helm, jq, curl
python3 -m hossapps validate                                                    # inventory only, no network
python3 -m hossapps --cache .hossapps-cache render                              # real hash-pinned chart render (network or warm cache)
python3 -m hossapps --cache .hossapps-cache bundle /tmp/apps-bundle             # full offline bundle (needs skopeo + registry access)
shellcheck -S warning appliance/apps/scripts/*.sh
```
Tests that need helm/jq/network skip with an explicit reason when the tool or network is absent; a green run on a bare
runner therefore proves less (the PR states which ran).

## 10. Acceptance-to-evidence (status)

| Acceptance | Evidence now | Still required (lead runtime) |
|---|---|---|
| One VM, egress off, five healthy services with named checks and pinned versions | Pins in `inventory.yaml`; named checks + READY output format tested against loopback servers | Run installed appliance egress-disabled: `bin/hoss-apps-health.sh` shows five `READY` lines. **Needs #83 integration first** |
| Repo + Argo Application + metric + log survive reboot; record storage + restore inputs | `hoss-apps-proof.sh seed|verify` (shellcheck only), §6 | `seed`, reboot, `verify` on the real appliance |
| No credentials/live data in ISO, Git, CI; useful service-specific error when image/chart absent | Render-time Secret/literal checks; install-time generation; stub-k3s tests for absent chart/image, tamper, digest mismatch, secrets once/unique/not printed; builder offline-cold-cache refusal | ISO scan after integration; real run |
| Exact inventory + upgrade/rollback notes | §2, §7 | none |

## 11. Review-correction notes (head after `36cd35a`)

- **Digest-only repin rolls workloads.** `render.stamp_image_pins` adds `hoss.io/image-pins` (sha256 of the service's sorted
  `ref=digest` pins) to every Deployment/StatefulSet/DaemonSet pod template, so a repin with an unchanged tag changes the
  template and Kubernetes replaces the pods. Jobs are skipped (immutable templates).
- **Prometheus reload without lifecycle.** `--config.auto-reload` (Prometheus v3.17.0 flag, checked against the pinned source)
  replaces the reloader sidecar's HTTP reload; `web.enable-lifecycle` and the admin API stay off. The sidecar's own reload
  call now fails harmlessly (it needs the disabled endpoint); Prometheus polls its config every 30s instead.
- **Live `externalIPs`.** The every-boot refusal predicate now also rejects any Service in `gitea`/`argocd`/`monitoring` with
  non-empty `spec.externalIPs`, whatever its type.
- **Image-index staging.** Online fetches (skopeo and index) write only into a builder-private 0700 `mkdtemp` directory
  OUTSIDE the cache tree (refused if `TMPDIR` is inside the cache). After verification the bytes are published through
  `safefs.publish`: an `O_EXCL` random-name file relative to a pinned directory fd, then `rename` into place.
- **Cache ancestors (finding 5010352710).** `safefs.open_trusted_dir` does not use `realpath` (finding 5010587470). It walks
  every component from `/` with `lstat` relative to the parent fd. A symlink is followed only if root or the builder owns it
  (system links such as `/var`); a symlink owned by anyone else, such as a cache root pre-created in sticky `/tmp`, is refused,
  as is any symlink whose target contains `..`. The final `images/`/`charts/` component is never followed. A component owned by a uid other than
  root/the builder, or group/world-writable (unless sticky and root-owned, e.g. `/tmp`), is REFUSED, because its writer could
  rename it and redirect later writes. Guarantee: the builder never writes into, nor reads from, a cache path that an
  unprivileged user can replace. Consequence: a deliberately shared 0777 cache is rejected; use a builder-owned cache directory.
  A writer inside a builder-owned `images/` is still handled by the pins (they can only supply bytes that verify).
- **Chart publication (5010390992).** Online `helm pull` goes to a private `hossapps-pull-*` dir, the hash is checked there,
  and only pinned bytes are published with `safefs.publish` (no `shutil.move`, so no cross-filesystem copy that follows a
  symlink planted at the destination).
- **Image copy from a private snapshot (5010402740).** Cache hits are read once through the pinned fd with `O_NOFOLLOW` into a
  0600 file in a builder-private directory, and that snapshot is what is verified and then copied (0600 until the bundle is
  sealed) into the bundle. The cache path is not reopened, so a symlink swapped in afterwards cannot disclose a builder-only
  file or change the shipped bytes; a symlink cache entry is refused and never read.
  Tests: `tests/test_images.py::CacheBoundaryTests`, `tests/test_render.py::ChartPublicationTests`.
- **Proof port-forward.** The background process is `exec`'d so `$!` is the real `kubectl port-forward`; cleanup kills and reaps it.
- **Health probes.** Every probe (kubectl and curl) is bounded by `min(5s, time left to the deadline)` (>=1s) with
  `--request-timeout` and `timeout -k`.
- **NOT delivered: authenticated, transport-protected external access (accepted #81 C2/C3/T2/T3).** It needs a new pinned
  reverse-proxy image (digest to be resolved and recorded), install-time TLS and credential Secrets, and the configurable
  profile port from #83-owned `config.py`/`payload.py`/installer. Interface in section 3 is unchanged; this remains pending.

## 12. External authenticated TLS front (#81 C2/C3/T2/T3)

**What it is.** One Caddy Deployment (`monitoring/hoss-front`, image `docker.io/library/caddy:2.10.2-alpine`, index digest
`sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d`, resolved 2026-12-22 from registry-1.docker.io; the sha256 of
the returned index bytes was recomputed and matches, and it has a linux/amd64 entry). It is pinned and verified like every other image
(same index/blob verification, imported and digest-checked by `hoss-apps-install.sh`). Nothing was published. The Deployment uses
`hostNetwork` so it can bind the configured node address; it creates **no Service**, so the "no node-reachable Service in the app
namespaces" boot check and the ClusterIP-only backends are unchanged. It runs non-root (uid 65532), read-only root filesystem, all
capabilities dropped except one, no service-account token, `Recreate` strategy (the old pod must free the host ports).

**Runtime permission exception (CI job 157290657815).** `exec /usr/bin/caddy: operation not permitted` under uid 65532 + read-only +
`no-new-privileges` + `cap-drop ALL`. Observed experiment (lead, CI run 50953869568, job 157299679164): with the same pinned image,
uid/gid 65532, read-only rootfs, `cap-drop ALL` + **only** `NET_BIND_SERVICE` added, and `no-new-privileges` **retained**, `caddy
validate` of the generated Caddyfile and certificates passes. The root cause is not claimed from image internals (not inspected).
Manifest posture therefore: `capabilities: {drop: [ALL], add: [NET_BIND_SERVICE]}` and `allowPrivilegeEscalation: false`; non-root,
not privileged, read-only rootfs. The CI flags already match. This is configuration validation only: it does not prove HTTP routing,
backend reachability or real k3s behaviour, and no such proof is claimed. The front still has no readiness check in
`hoss-apps-health.sh` (open limitation).

**Deny until inputs exist.** `hoss-apps-install.sh` (every boot) reads the node config `front.config_path` (default
`/etc/hoss/apps-front.json`; `HOSS_FRONT_CONFIG` overrides). Absent: the Deployment is deleted and nothing listens. Present but invalid
(not a regular file, not owned by the installer user or group/world-writable, bad address, missing/duplicate/privileged/non-integer
port, openssl missing, manifest not covered by `SHA256SUMS`): the Deployment is deleted and the install **fails** (`REFUSED: front: ...`).
The pod also cannot start without the Secrets `hoss-front-tls` and `hoss-front-config`.

**Config schema (written by the #83 installer from the profile; never in Git/ISO):**

```json
{"schema": 1, "bind_address": "192.0.2.10",
 "ports": {"gitea": 9443, "argocd": 9444, "grafana": 9445, "prometheus": 9446, "loki": 9447}}
```

`bind_address` is one IPv4 address (use the profile's node address; `0.0.0.0` is accepted only if the profile says so). Ports are distinct
integers in 1024-65535, exactly these five keys.

**Transport and trust.** Per install the script creates a CA (`monitoring/hoss-front-ca`, key only in that Secret) and a leaf certificate
(`hoss-front-tls`, SAN = the bind address and `hoss-front.local`, 825 days) and reissues the leaf when the address changes or it is within
30 days of expiry. The public CA certificate is written to `/var/lib/hoss/apps-front/ca.crt` (0644; `HOSS_FRONT_PUBLIC_DIR`) for
distribution to clients; the private keys never leave the cluster. Clients must trust that CA (for example `curl --cacert ca.crt`).

**Authentication.**
- Gitea, Argo CD, Grafana: the application's own per-install login (section 4), now over TLS. The front forwards everything.
- Prometheus and Loki have no login, so the front requires `Authorization: Bearer <token>`; the 32-character tokens are generated once
  per install into `monitoring/hoss-front-auth` (`prometheus-token`, `loki-token`), differ per service and per install, are never printed,
  and appear in no command line (jq receives them through the environment). They are read with the root kubeconfig, for example
  `kubectl -n monitoring get secret hoss-front-auth -o jsonpath='{.data.loki-token}' | base64 -d`. The bearer comparison is Caddy's
  header matcher, not a constant-time compare. The token is not forwarded to the backend. No token: `401`; token but path not on the
  allowlist: `403`.

**Allowlist (deny by default; from `inventory.yaml` `front.endpoints`).** Prometheus: `/api/v1/write`, `/api/v1/query`, `/api/v1/query_range`,
`/api/v1/series`, `/api/v1/labels`, `/api/v1/label/*`. Loki: `/loki/api/v1/push`, `query`, `query_range`, `labels`, `label/*`, `series`, `/ready`.
`/-/reload`, `/-/quit`, the Prometheus admin API and Loki delete/ring/flush endpoints are not forwarded, and `inventory.validate` refuses
an inventory that lists them. Backend mutation flags stay disabled.

**Integration interface for the lead / #83 (not applied here).** Only this: (1) write the JSON above to `front.config_path` with
mode 0600 root-owned during install, taking `bind_address` and the five ports from the profile; (2) ship `/var/lib/hoss/apps-front/ca.crt`
to clients that need to trust the front; (3) open the five ports on the host firewall only if the profile intends them reachable.
No change to `config.py`/`build.py`/`payload.py` beyond emitting that file is required; the bundle already contains the manifest, image and
node `inventory.json` `front` block.

**Limits.** Not run against real k3s, Caddy or containerd (stub-k3s tests plus real `openssl` only). hostNetwork port binding, Caddyfile
acceptance by Caddy 2.10.2 and header-matcher behaviour are unverified at runtime. The Caddyfile Secret contains the tokens (it is a Secret,
root-readable through the API). Gitea/Grafana root URLs are set at install time (`set env`) from the validated profile; whether Gitea picks up `GITEA__server__ROOT_URL` is unverified at runtime. Previously the placeholder could mismatch the
external address. IPv4 only. In-cluster pods can still reach every backend (no NetworkPolicy). Tokens are not rotated automatically.

### 13. Cookie, HSTS and root-URL hardening (security thread 5010903884)

- Gitea `session.COOKIE_SECURE=true` and Grafana `security.cookie_secure=true` are set in the values, so login cookies carry `Secure`.
  Over the front's HTTPS they are accepted; a plaintext hit on a listener never gets a session cookie that a browser will send back over HTTP.
- Every front listener sends `Strict-Transport-Security: max-age=31536000`.
- `hoss-apps-install.sh` sets `GITEA__server__ROOT_URL` and `GF_SERVER_ROOT_URL` to `https://<bind_address>:<port>/` from the validated
  front config on every boot (idempotent; unchanged values do not roll the pods).
- Tests: `test_login_session_cookies_are_secure` (real render), the Caddyfile HSTS-count test and
  `test_advertised_urls_come_from_the_validated_profile_and_are_https`. Not run here (python denied); unverified: real browser cookie behaviour.
- Operators using the loopback `port-forward` over plain HTTP: browsers treat localhost as a secure context for `Secure` cookies; curl-based proofs use Basic auth and are unaffected.
- 5010717328 (leaf not reissued when CA changes): the leaf is now also reissued when `openssl verify -CAfile <current CA>` fails. No dedicated regression added (unrun).
- Still open, not fixed here: 5010689778 (front readiness check) and 5010717324 (chart-cache cleanup skips the ancestor check).

### 12.1 Front readiness, CA/leaf and chart-cache cleanup (follow-up)

- **Readiness.** `hoss-apps-health.sh` now also checks the front when the node profile config exists: for each configured port it makes a TLS request verified against the published CA (`ca.crt`). Prometheus and Loki must refuse an anonymous request (401), refuse a management path with a valid token (403) and answer the authorized route with 2xx. Gitea, Argo CD and Grafana must answer over verified TLS with a status below 500. Any failure prints `NOT-READY front <name> <reason>`, so overall READY is never reported from the backends alone. Every probe is bounded by the remaining deadline, and tokens go to curl on stdin, not argv. With no profile config the front is intentionally closed: nothing is probed or waited for. Tests: `FrontReadinessTests` (loopback TLS servers, not real Caddy).
- **CA/leaf (5010717328).** Fixed in 3500e82 (the leaf is reissued when it does not verify against the current CA). Regression added: `test_leaf_is_reissued_when_only_the_ca_secret_was_lost`.
- **Chart cache cleanup (5010717324).** `render.fetch_chart` now hashes and removes cached charts only through `safefs` (ancestor-checked directory fd). Tests: `ChartCacheCleanupTests`.
- Not proven: real Caddy routing, real k3s, offline appliance run.

### 12.2 Front PKI extensions (strict-client interoperability)

The per-install CA is issued with critical `basicConstraints=CA:TRUE`, critical `keyUsage=keyCertSign,cRLSign` and a
`subjectKeyIdentifier`, from a minimal config written by the installer (independent of the host `openssl.cnf`). The leaf has
`CA:FALSE`, `keyUsage=digitalSignature,keyEncipherment`, `extendedKeyUsage=serverAuth`, the bind-address SAN, and subject/authority
key identifiers. The leaf is reissued whenever it fails `openssl verify -x509_strict -purpose sslserver` against the current CA.
Trigger: real-proxy CI failed with `CA cert does not include key usage extension`. An existing CA Secret from the earlier
prototype (no CA extensions) fails closed with `REFUSED: front: ... old prototype CA`. Explicit test-appliance replacement:
`kubectl -n monitoring delete secret hoss-front-ca hoss-front-tls`, rerun the installer, redistribute the new
`/var/lib/hoss/apps-front/ca.crt`. Unexecuted here; the CI real-proxy smoke is authoritative.

### 12.3 Image download transport (real-image bundle failure)

CI run 50962233874 (real skopeo 1.21.0-dev) failed `[argocd] image archive image.tar does not match pin ...: archive manifest
is not the pinned linux/amd64 manifest`. Likely cause (inferred from skopeo/containers-image behaviour, NOT confirmed from the
archive bytes, which were not available): `skopeo copy ... oci-archive:` only accepts OCI manifests, so a Docker-v2 platform
manifest is converted and its digest changes, which can never equal the pinned platform digest.

Fix: `fetch_image` now copies with the byte-preserving `dir:` transport plus `--preserve-digests` (conversion becomes an error),
then `bundle.assemble_oci_archive` builds the oci-archive itself: the manifest bytes must hash to the platform digest from the
pinned index (else `digest changed during copy`), blobs are copied unmodified, and the index descriptor keeps the registry's
media type. `verify_archive` is unchanged and still re-hashes the manifest, config and every layer against the pin. No pin was
changed and nothing is trusted from the download. Unproven: that `ctr images import` accepts a Docker-v2 descriptor inside an
OCI layout and reports the platform manifest digest (the installer's post-import check will fail closed if not), and the exact
`dir:` file naming of skopeo 1.21 (both `<hex>` and `sha256:<hex>` names are accepted). The lead's real-bundle run is authoritative.

### 12.4 Opt-in real k3s module-runtime harness (`hossapps.runtime`)

`cd appliance/apps && python3 -m hossapps.runtime BUNDLE_DIR --evidence OUT.json` (Linux; Docker, host `kubectl`, `jq`, `curl`, GNU
`timeout`, `openssl`; bundle from `hossapps bundle`). It is **not** part of `unittest discover`; the lead wires and runs it. Missing tool,
incomplete bundle or an unavailable probe **fails** (exit 1); nothing is skipped.

What it does: verifies the source bundle (`SHA256SUMS`, nine images, five services) and records its tree/`SHA256SUMS`/`BUNDLE.json` hashes;
copies it to a private 0700 directory; starts a fresh `hossapps-rt-<id>` privileged container from
`rancher/k3s@sha256:80bfd663…b2956` (API published on `127.0.0.1` only; the front is reached on the container's private bridge address);
runs the SHIPPED `hoss-apps-install.sh`, `hoss-apps-health.sh` and `hoss-apps-proof.sh` with `HOSS_K3S` pointing at a tiny wrapper (`k3s kubectl`
→ host kubectl, `k3s ctr` → `docker exec`) and a fixture front profile through `HOSS_FRONT_CONFIG` / `HOSS_FRONT_PUBLIC_DIR`. Real
Gitea/Argo CD/Grafana/Prometheus/Loki/Caddy run; nothing is mocked.

Probes (strict TLS against the per-install CA only; an unrelated trust store must reject the certificate): all five services and five front
endpoints READY; Prometheus/Loki anonymous, wrong-token and cross-token = 401; management paths with a valid token = 403; authorized
Prometheus remote-write then query and Loki push then query of a unique marker; Gitea authenticated repo create/read; Grafana health, auth
and dashboard save/read; Argo CD health, login and authenticated version/applications; shipped proof `seed`. Then an idempotent re-install
(no Secret created, image imported or certificate reissued; Secret hashes equal), a **container restart** (`docker stop/start`; not a Flatcar
reboot; if the bridge address changed the fixture profile is rewritten and the installer rerun, recorded in the evidence), health again,
marker/repo/dashboard persistence and shipped proof `verify`.

Bounds and cleanup: per-step and outer deadlines clamp every command (children run in their own process group and are killed on timeout or
any exception); SIGTERM/SIGINT/SIGHUP/SIGALRM abort and `finish()` always removes the container, its anonymous volumes and the private directory,
confirms absence, and re-hashes the source bundle (modified or leaked resources turn a pass into a fail). Credentials are read in memory only;
evidence holds hashes, public chart/app versions and probe outcomes, is redacted, and is withheld if it would contain any credential.

Limitations (also in the evidence `claims`/`limitations`): egress is **not** denied (the test k3s may fetch its own system images), so offline runtime
is not proven; the restart is not a reboot; the front profile is a fixture, not #83 integration; CPU/RAM/storage are unmeasured. The harness itself
is covered by `tests/test_runtime_harness.py` (stub `docker`/`kubectl`: encoding, wrapper routing, bounds, cleanup, redaction, strict TLS), which is
plumbing evidence only. As of this change neither the harness nor those tests have been executed by the author (python is denied in the agent session).

### Review corrections after e1bd9e5 (unexecuted by the author; python is denied in the agent session)

- **Digest-qualified images (SEC 5011643852).** When a bundle includes images, `bundle.build` rewrites every inventoried `image:` in the rendered chart
  manifests and the front Deployment to `repo@sha256:<platform manifest digest>`. The digest is derived from the verified pinned index (`fetch_image`),
  never from the archive or the cache. The imported containerd image's target digest is that same platform digest (the installer already checks it after
  import), so the runtime can only use verified bytes and cannot re-pull a mutable tag after image GC. `inventory.json` still carries the tag `ref` for
  import; `qualify_image_refs` fails closed if an inventoried reference is not found. Bundles built without images keep tag refs. **Compatibility with
  real containerd/CRI (that `repo@digest` resolves to the imported tagged image) is unproven** until the manual runtime run; the bundle must be rebuilt.
- **Proof storage (5011615235).** `hoss-apps-proof.sh verify` prints `df` for `$HOSS_STORAGE_PATH`, default `/var/lib/hoss`; the harness sets it to its
  private directory. On a real appliance a missing `/var/lib/hoss` is still an error.
- **Cleanup (5011615240).** `volumes_absent` requires `docker volume ls` to exit 0 and list no tracked volume.
- **Restart (5011615254).** A failed `docker stop`, a container not verified `Running=false`, or a start whose `StartedAt` did not change aborts the run;
  `restart_verified` is recorded in evidence only after the transition is observed.
- **Lead-owned (5011615249):** in `.github/workflows/appliance-ci.yml` change the `sudo -n env PATH="$PATH" ...` runtime invocation to also pass
  `GITHUB_SHA="$GITHUB_SHA"` (e.g. `sudo -n env PATH="$PATH" GITHUB_SHA="$GITHUB_SHA" PYTHONPATH=... TMPDIR=...`).

### 12.3 Review correction at cc5d4bc (installer deadlines, rollback, cache size bounds)

- **Bounded API probes.** `hoss-apps-install.sh` runs the initial `/readyz` and node-Ready probes through `kt()`: `timeout -k 2` plus
  `--request-timeout`, each limited to min(10s, time left to `HOSS_API_WAIT_SECONDS`), 1s floor. A stalled API fails with the
  existing "not ready after Ns" message instead of blocking past the deadline.
- **Rollback A->B->A.** What is deployed is recorded in the cluster (annotation `hoss.io/applied-bundle` on Secret
  `monitoring/hoss-apps-state`, which holds no credential), written only after all manifests applied. The installer applies whenever
  the current bundle id differs from that annotation, so a surviving per-bundle file can no longer skip a rollback. Old
  `.applied-*` files are ignored.
- **Cache size bounds.** `safefs.snapshot` checks `st_size` before copying and caps the copy while streaming (the file may grow);
  oversized or growing entries are refused and the partial private snapshot removed. Limits: image archive = verified descriptor bound (section 12.5), chart 64 MiB,
  index 1 MiB; `load_verified_chart` caps its read too.
- Tests added are unexecuted here (python is denied by auto mode); run `make -C appliance test-apps` on Linux.

### 12.4 Review correction at c14d492 (archive metadata and format bounds, thread 5012252535)

- **Format.** `verify_archive` opens the cached image only as a plain uncompressed tar (`r:`), so it cannot expand past the snapshot
  ceiling. It scans headers with a member cap (4096) and refuses any non-regular, non-directory member (symlinks, hardlinks, devices),
  GNU sparse members and duplicate member names, all before any JSON parse or hashing.
- **Metadata reads.** `index.json` is capped at 1 MiB and the platform manifest at 4 MiB. The header size is checked first, and the
  read itself is bounded to limit+1 bytes in case the header lied. A manifest with more than 512 layers is refused.
- **Unchanged.** The exact pinned index, platform digest and full config/layer blob hashing; the private cache boundaries; all pins.
- **Tests.** `ArchiveFormatLimitTests` (`tests/test_images.py`) uses tiny fixtures and lowers the limits with `mock.patch`.
  Cases: oversized index, oversized manifest, lying header, gzip, symlink, device, sparse, duplicate, too many members, too many
  layers, missing index, and a refused archive leaving no private snapshot in `TMPDIR`.
- Unexecuted by the author (python denied in the agent session); run `make -C appliance test-apps` on Linux.

### 12.5 Verified per-image size bound and cumulative snapshot budget (thread 5012315188)

- **Per image.** Before an image archive is copied into a private snapshot, `bundle.archive_size_bound` derives the largest size an
  honest archive can have. The pinned index (which hashes to the inventory pin) supplies the trusted platform manifest digest and
  size. The manifest bytes are found by walking at most 4096 raw tar headers through the **same** pinned, non-blocking, regular-file
  descriptor the copy will use, read with a bound of the descriptor size (4 MiB cap), and accepted only if they hash to that
  trusted digest. The verified manifest's config/layer `size` fields give the payload; the fixed overhead (tar headers/padding,
  the 1 MiB index member, up to 4096 header blocks, trailer and 10 KiB record padding) is a constant. Sizes asserted by the
  unverified archive are never used. An entry whose `st_size` exceeds the bound is refused before any byte is allocated; the copy is
  also capped at the size it was admitted at, so concurrent growth is refused and the partial file removed.
- **No index, no bound.** A cached archive without a pin-verified index beside it is only probed for presence (`snapshot(dest=None)`);
  nothing is copied. Offline: refused. Online: discarded and refetched, as before.
- **Cumulative.** `build()` creates one `safefs.Budget` (default 16 GiB, override `HOSSAPPS_SNAPSHOT_BUDGET_BYTES`) shared by every
  snapshot it holds until the bundle is sealed. Each admitted size (cache hit) or downloaded archive size (online fetch) is
  charged before allocation; discarding a bad online entry releases it. Exceeding it raises `... private snapshot budget ...
  refused`. On any failure the private directory is removed (`rmtree`).
- **Downloads and transient stage.** After `skopeo copy ... dir:` the platform `manifest.json` is hash-checked against the pinned
  index and gives a descriptor-derived bound. The downloaded tree is refused if it exceeds that bound. The budget is then charged
  with one transient stage (download tree + assembled archive) BEFORE `assemble_oci_archive` allocates anything; the retained
  snapshot is charged next, and the transient charge is released in `finally` (also on error). One image is staged at a time.
  **Residual boundary:** skopeo's own download cannot be capped through its supported CLI, so that write is checked against the bound
  only after it lands (in the builder-private `mkdtemp` directory, removed on every path); it is not pre-reserved. Concrete
  constrained design if a hard cap is needed: run the download on a size-limited tmpfs/quota (`TMPDIR`). Not implemented here.
  `assemble_oci_archive` also refuses any blob larger than the size the verified manifest states.
- **Host estimate.** The nine pinned images total a few GiB; the builder additionally needs the output bundle (same size again) and the
  transient download stage, so plan about 3x the image total (the existing 25 GiB build-host estimate still applies). The 16 GiB
  budget covers the retained snapshots only.
- **Special files.** Cache entries are opened `O_NONBLOCK|O_NOFOLLOW` and must be regular files, so a FIFO with no writer is refused at once.
- Tests: `tests/test_snapshot_bounds.py` (tiny fixtures; limits lowered with `mock.patch`). Unexecuted by the author: python is
  denied in the agent session. Run `make -C appliance test-apps` on Linux.

## 13. Runtime-harness failure diagnostics (bounded, public fields only)

On a failed or interrupted run, `Runtime.diagnostics` records two evidence keys, both built by allowlist from `kubectl get ... -o json`:

- `pods` (max 60 pods, 8 containers, 8 conditions each): namespace, name, phase, pod reason, condition type/status/reason, and per container `ready`, restart count, current and last state with waiting/terminated `reason` and terminated `exitCode`.
- `events` (max 40 entries): events aggregated by namespace/kind/object/reason/type with a summed `count`.

Never retained: env, Secrets, config, annotations, labels, command/args, manifests, status/condition/event free-text messages, or workload logs. Values must be short token-like strings (otherwise dropped), pass through the harness redaction, and the final evidence secret scan still applies. Tests (`DiagnosticsTests`) use synthetic secret-bearing input. These are diagnostics only: no timeout, skip or mock-service change.
