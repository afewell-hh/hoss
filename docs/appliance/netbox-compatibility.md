# NetBox + Hedgehog plugin: compatibility and object authority (research for #80)

Status: **research / proposal, pending review**. Parent epic: #78. Guardrails: source review only; no live fabric changes, no NetBox in the first boot ISO slice, no downstream implementation (#86).

Labels used below: **[V]** verified by reading pinned source (path + revision cited); **[P]** proposal; **[U]** unknown / not verified.

## 1. Pinned sources (all read-only research)

| Short name | Repo @ exact revision | Note |
|---|---|---|
| plugin | https://github.com/afewell-hh/hh-netbox-plugin @ `88690f76df4898fe2a91d820b62c2019a85924c5` (main, 2026-12-20; `git describe`: `release-2026-08-30-diet-rack-placement-234-g88690f7`) | Also tag `v0.2.0` = `f76c7cb3243484c81096ddc1ba0f6ac855c0b960` (not analysed in depth) |
| netbox-docker | https://github.com/netbox-community/netbox-docker @ `7d6f00662c90c9294911182935d41a6e66f8896b` (tag `3.4.2`) | The plugin CI pins this same SHA |
| netbox | https://github.com/netbox-community/netbox @ `970f2bd4edc9a49c774d7792c01ae3598466d24f` (tag `v4.4.8`) | |
| fabricator | https://github.com/githedgehog/fabricator @ `aa61846da7f2ff87d9b0010792bef6de0dfda349` (HEAD at research time) | Pins Fabric `v0.148.2` |
| fabric | https://github.com/githedgehog/fabric @ tag `v0.148.2` = `10e0eef0a7ae1ad85f1b05f2bd923268be3e349d` | API types read via fabricator `vendor/go.githedgehog.com/fabric/api/` |
| helm chart (candidate) | https://github.com/bootc/netbox-chart @ `505d008de1c2228c624898be4f23b8e5dbfa794c` | `charts/netbox/Chart.yaml`: chart `8.5.0`, appVersion `v4.7.7` |

**Access dates (Codex thread PRRT_kwDOP5PR1M7G9eCR; AGENTS.md rule 2: URL + access date).** The dates of the original research reads were not recorded, and they are not reconstructed or guessed here. The "2026-12-20" in the plugin row is the commit date of that revision, not an access date. Pinned revisions are immutable, so the content cited is exact either way; only the access date differs. Re-inspected on **2026-12-21** by fetching the raw file at the pinned SHA (this is the only access date claimed):

| Source (at pinned SHA) | Re-inspected 2026-12-21 | Result |
|---|---|---|
| netbox-docker `docker-compose.yml` | yes | `netbox` service mounts `./configuration`→`/etc/netbox/config` (ro, **L16**), `netbox-media-files` (L17), `netbox-reports-files` (L18), `netbox-scripts-files` (L19). **Correction:** an earlier pass of this document cited L17-L20 for these mounts; the file shows L16-L19 (re-read with line numbers 2026-12-21). `./configuration` is L16 |
| plugin `.github/workflows/ci-diet-tests.yml` | yes | pins netbox-docker `7d6f006…`, `VERSION=v4.4-3.4.2`; writes `configuration/plugins.py` (`PLUGINS`, `PLUGINS_CONFIG`, `DATA_UPLOAD_MAX_MEMORY_SIZE`) and `docker-compose.override.yml` (plugin bind mount) |
| netbox `netbox/release.yaml` | yes | version `4.4.8`. Note: `pyproject.toml` at the same SHA says `4.4.7`; treated as metadata drift, `release.yaml` and the tag are used |
| fabricator `pkg/fab/versions.go` | yes | `FabricVersion = "v0.148.2"` |
| bootc chart `charts/netbox/Chart.yaml` | yes | chart `8.5.0`, appVersion `v4.7.7` |
| fabric `v0.148.2` `api/vpc/v1beta1/vpc_types.go` (https://raw.githubusercontent.com/githedgehog/fabric/v0.148.2/api/vpc/v1beta1/vpc_types.go) | yes | `Subnets map[string]*VPCSubnet` `json:"subnets,omitempty"` (L57); `VPCSubnet.Subnet` `json:"subnet,omitempty"` (L104), `Gateway` (L106); no `spec.subnet`. Validation errors present: prefix "must be <= 30" (L522), "gateway … is not in the subnet" (L590). Overlap/namespace/VLAN rules were read via a page summary, not line-checked, so only the two quoted checks are claimed at line level |
| fabricator `vendor/go.githedgehog.com/fabric/api/<group>/<ver>/groupversion_info.go` and `pkg/fab/versions.go` | yes | `FabricVersion = meta.Version("v0.148.2")` (`versions.go` L23). GroupVersions: vpc, wiring, dhcp, agent = `v1beta1`; gateway = `v1alpha1` |
| netbox `requirements.txt`, `pyproject.toml`, `docs/installation/index.md` | yes | `Django==5.2.9`; `requires-python >=3.10`, classifiers 3.10/3.11/3.12 (L7-20 region); PostgreSQL 14+, Redis 4.0+ (L31-32) |
| netbox-docker `build.sh`, `docker-compose.yml` | yes | `DOCKER_FROM` default `docker.io/ubuntu:24.04` (L219-221); images postgres:17-alpine (L37), valkey 8.1-alpine (L50, L65); netbox image default tag in this file is `${VERSION-v4.4-3.4.1}` (L3), overridden to `v4.4-3.4.2` by the plugin CI `.env` |
| plugin `netbox_hedgehog/utils/kubernetes.py` (https://raw.githubusercontent.com/afewell-hh/hh-netbox-plugin/88690f76df4898fe2a91d820b62c2019a85924c5/netbox_hedgehog/utils/kubernetes.py) | yes | `test_connection` L74 (`get_code` L85, `list_namespace(limit=1)` L88); `apply_crd` L106 (404→create L143-ish, other `ApiException` re-raised, outer `except Exception` sets ERROR/`sync_error`, saves, returns `{'success': False, 'error', 'message'}`, L174-182); `delete_crd` L254; `crd_types` L351-363 (12 kinds: 7 vpc + 5 wiring, all `v1beta1`); `sync_all_crds` L368; `list_namespaced_custom_object` L633 |
| plugin `urls.py`, `simple_sync.py`, `models/fabric.py`, `utils/reconciliation.py`, `views/vpc_views.py`, `checks.py`, `__init__.py`, `setup.py`, `Dockerfile.custom`, `scripts/prove_reaper_lane.py`, `.github/workflows/{ci-diet-tests,browser-ux-tests}.yml`, `docs/USER_GUIDE.md` | yes | `urls.py`: `SimpleFabricSyncView` imported L8, routed L140; `crd_views` import commented L45, routes under "CRD URLs - temporarily disabled" L144-147. `simple_sync.py`: sync refused unless `connection_status == 'connected'`. `models/fabric.py`: `kubernetes_token` TextField L51, `CHANGELOG_EXCLUDED_FIELDS` L231, `get_kubernetes_config` L239-260. `reconciliation.py`: patch L252, create L265, sync-time annotation L235, mock `schedule_reconciliation` L375. `vpc_views.py` L374 `success, message = k8s_client.apply_crd(manifest)`. `checks.py`: `netbox_hedgehog.E001` when `DATA_UPLOAD_MAX_MEMORY_SIZE` < configured interchange limit (default 10 MiB in `__init__.py`). `__init__.py`: `version = '0.2.0'`, no `min_version`/`max_version`, defaults `sync_interval` 300, `enable_webhooks` True. `setup.py`: `0.1.0`, `python_requires>=3.8`, classifiers 3.8-3.11. `Dockerfile.custom` L2 `v4.3-3.3.0`, L14 `kubernetes==24.2.0`. `prove_reaper_lane.py` L26 digest. CI: pin L31-32, `VERSION` L42, override L43-48, `plugins.py` L50-62, hhfab installs L63-67 and L237-243, container copy L99-105. `browser-ux-tests.yml` L37 python 3.10. `USER_GUIDE.md` L845 "4.0+" |

**Scope limits of the 2026-12-21 re-inspection.** Fetched with `curl`/page fetches of raw files at the pinned SHAs; line numbers come from `grep -n`/`sed -n` on the downloaded raw files unless marked "ish" or "summary". Not re-inspected: `services/hhfab.py` behaviour beyond its docstring (it mentions `hhfab init --dev` and `hhfab validate`; the exact subprocess calls were not line-checked), the plugin `docs/INSTALLATION.md` "4.3+" statement, `models/` files other than `fabric.py`, `dev-setup/docker-compose.override.yml`, `utils/reconciliation.py` L28-41 (visually matched, not re-numbered), and the NetBox/Fabric repos beyond the files listed. Claims resting on those stay as originally written and are not upgraded. Corrections from this pass: compose mount line numbers (L16-19, see above) and the TLS wording in §3.

## 2. Compatibility matrix

| Component | Version | Status | Evidence |
|---|---|---|---|
| NetBox | **4.4.8** (image `netboxcommunity/netbox:v4.4-3.4.2`, netbox-docker 3.4.2) | **Supported (only pair the plugin's CI exercises)** [V] | plugin `.github/workflows/ci-diet-tests.yml` L27-37 ("Pin HNP's NetBox 4.4.8 / netbox-docker 3.4.2 baseline", `VERSION=v4.4-3.4.2`); `scripts/prove_reaper_lane.py` L26 pins `v4.4-3.4.2@sha256:14c2de3f...` |
| NetBox | 4.3.x (`v4.3-3.3.0`) | **Untested by current CI** [V] | Only referenced in `Dockerfile.custom` L2 and older docs (`INSTALLATION.md`: "4.3+") |
| NetBox | 4.0-4.2, 4.5+ (incl. 4.7.7) | **Untested / unsupported** [V]; plugin declares no `min_version`/`max_version` in `netbox_hedgehog/__init__.py` (`HedgehogPluginConfig`), so NetBox will not refuse a wrong pair; docs say "4.0+" without evidence | `docs/USER_GUIDE.md` L845 |
| Plugin | `netbox-hedgehog` — `setup.py` says `0.1.0`, `PluginConfig.version` says `0.2.0` | Version metadata inconsistent [V] | `setup.py`; `netbox_hedgehog/__init__.py` |
| Plugin packaging | No published wheel/PyPI/OCI artifact found; CI and compose **bind-mount the source dir** `netbox_hedgehog/` read-only into `/opt/netbox/netbox/netbox_hedgehog` and set `PLUGINS=['netbox_hedgehog']` | Appliance needs a pinned, built artifact — **gap** [V]/[P] | CI L40-60; `dev-setup/docker-compose.override.yml`; `Dockerfile.custom` (older: pip-installs `kubernetes==24.2.0` into NetBox venv; `setup.py` requires `kubernetes>=24.0.0`, `pyyaml>=6`, `jsonschema>=4`) |
| Python | NetBox 4.4.8: `requires-python >=3.10`, classifiers 3.10/3.11/3.12; Django 5.2.9 | [V] | netbox `pyproject.toml` L7-20, `requirements.txt`; docs `installation/index.md` L30-32 (PostgreSQL 14+, Redis 4.0+) |
| Python | Plugin: `python_requires>=3.8`, classifiers 3.8-3.11 (CI browser job uses 3.10) | Declared range is wider than, and partly outside, NetBox 4.4.8's; effective range = intersection **3.10-3.11 declared**; 3.12 untested by plugin metadata [V] | `setup.py`; `.github/workflows/browser-ux-tests.yml` L37 |
| Python (image) | netbox-docker 3.4.2 builds on `docker.io/ubuntu:24.04` (default `DOCKER_FROM`) | Exact in-image Python **[U]** (24.04 normally ships 3.12; not verified by running the image) | netbox-docker `build.sh` L220 |
| PostgreSQL | `postgres:17-alpine` | [V] (netbox-docker compose); NetBox requires 14+ | netbox-docker `docker-compose.yml` L37 |
| Redis-compatible | `valkey/valkey:8.1-alpine` x2 (queue + cache) | [V]; NetBox requires Redis 4.0+ | same file L50, L65 |
| Fabric API groups the plugin reads/writes | `vpc.githedgehog.com/v1beta1`, `wiring.githedgehog.com/v1beta1` | [V] | plugin `utils/kubernetes.py` L351-363 (`crd_types`), `utils/reconciliation.py` L28-41 |
| Fabric release | Plugin pins **no** Fabric release; nearest signal: CI installs latest `hhfab` via `curl https://i.hhdev.io/hhfab` (unpinned) | **[U] — plugin-vs-Fabric version pair unproven** | CI L63-67, L237-243 |
| Fabric (appliance target) | Fabricator pins Fabric `v0.148.2` (`FabricVersion`) | [V] for fabricator; **plugin compatibility with v0.148.2 untested** | fabricator `pkg/fab/versions.go` L23 |
| Fabric API groups in v0.148.2 | `vpc`, `wiring`, `dhcp`, `agent` = `v1beta1`; `gateway` = `v1alpha1` | [V]; plugin has **no coverage** of `gateway`/`agent`/`dhcp` | fabricator `vendor/go.githedgehog.com/fabric/api/*/*/groupversion_info.go` |
| Helm chart | bootc/netbox-chart `8.5.0` defaults to NetBox `v4.7.7` | **Blocker for the chart route** unless the image is overridden to 4.4.8 (itself **untested** with the plugin) [V] | chart `charts/netbox/Chart.yaml` |
| hhfab in NetBox container | Plugin's `services/hhfab.py` shells out to `hhfab init --dev` / `hhfab validate`; CI copies host binary into the container | Not in stock NetBox image; appliance must pin/ship it or disable that feature [V] | `services/hhfab.py`; CI L99-105 |

**Blockers (not silently substituted):**
- **B1** Any NetBox other than 4.4.8 (including chart default 4.7.7) with this plugin revision is unsupported until the plugin's CI passes on it.
- **B2** No plugin-vs-Fabric `v0.148.2` run exists. A pair test (read-only list of the vpc/wiring CRDs on a disposable fabric) is required before #86.
- **B3** No built, versioned plugin artifact; bind-mounted source is not an offline-installable unit.
- **B4** Plugin version metadata disagrees (`0.1.0` vs `0.2.0`) and no `min_version`/`max_version` guard exists.

**TLS evidence requirement for B1-B4 and #86 (Codex security thread PRRT_kwDOP5PR1M7HE-jv, comment 5003891728) [P].** The pair/compatibility evidence that clears B1-B4 and the #86 acceptance must include **negative TLS evidence**, not only a successful sync: (a) sync against a server with a certificate signed by an untrusted CA, (b) a hostname-mismatch/expired certificate, and (c) a MITM stand-in (proxy presenting its own certificate) must each fail Test Connection and Sync with no token sent and no NetBox mirror rows written. A pair test that only passes over an unverified channel does not clear B1-B4. These tests are **UNRUN**; see §3 and §4 for the deployment rule they verify.

## 3. Actual sync / write paths in the plugin [V]

Reading `netbox_hedgehog/urls.py` (imports at L1-45) at the pinned SHA:

- **Routed sync** is `simple_sync.SimpleFabricSyncView` → `utils/kubernetes.py: KubernetesSync.sync_all_crds` (L368): **K8s → NetBox**, `list_namespaced_custom_object` for the 12 vpc/wiring kinds in one namespace (default `default`) and import into NetBox models. Read-only against the fabric. Triggered by a user POST; the plugin's `sync_interval`/`enable_webhooks` settings and model field exist but I found no scheduler/webhook wiring consuming them (**[U]**: not exhaustively confirmed; `reconciliation.schedule_reconciliation` only returns a dict, L375-387).
- **Write-capable code that exists:** `KubernetesClient.apply_crd` (L106: get → `patch_namespaced_custom_object` else `create_namespaced_custom_object`) and `delete_crd` (L254); `ReconciliationManager` (`utils/reconciliation.py` L252/265: patch/create, stamps annotation `netbox.githedgehog.com/sync-time`). Callers: `views/vpc_views.py`, `views/wiring_views.py`, `views/fabric_views.py`, `views/sync_views.py`.
- **These write callers are not imported by `urls.py`** (the `crd_views` routes are commented out at L45/L145-148), so they appear unreachable from the UI at this SHA. **[U]**: other entry points (management commands, API) were not found but not proven absent. They also look defective: `vpc_views.py` L374 does `success, message = k8s_client.apply_crd(manifest)` while `apply_crd` takes a model instance and returns a dict. Treat direct write as **unproven**.
- **Credentials:** the fabric token is stored in a NetBox DB `TextField` (`models/fabric.py` L51), excluded from the changelog (L231) but present in DB backups; `get_kubernetes_config` (L239-260) sets `verify_ssl = bool(kubernetes_ca_cert) and not is_docker_proxy`, so TLS verification is **off whenever no CA certificate is configured**, and always off for `172.18.0.1` servers (corrected 2026-12-21; earlier text mentioned only the `172.18.0.1` case). Backups of NetBox's DB are therefore secret-bearing. **Deployment prohibition [P]:** these two source behaviours are unacceptable for a bearer-token channel whose responses are persisted as mirror data (a network-positioned attacker could steal the token and forge mirror rows; read-only RBAC does not prevent either). See "TLS requirement" in §4.
- **Other writers in NetBox:** topology planning generates devices/cables; `services/yaml_generator.py`, `export_wiring_yaml` and `interchange.py` emit wiring YAML (vpc/wiring/Fabric documents); `hhfab validate` is run in a temp dir. Export is file generation, not cluster apply.

## 4. Proposed object authority [P]

**Decision for the initial release: Git is the sole writer of Fabric CRs; NetBox is read-mostly inventory/design; the plugin's cluster write paths stay disabled.**

| Data | Authoritative writer | Others |
|---|---|---|
| Fabric CRs (vpc/wiring/…) desired state | **Git (Gitea) via PR, applied by ArgoCD** | NetBox, operators: read-only on the cluster |
| Fabric runtime/status | Fabric controller (cluster) | NetBox/Grafana read |
| Physical inventory, racks, cabling plan, device metadata | **NetBox** | Git never edits it; Fabric never reads it |
| Rendered wiring YAML | Generated from NetBox (plugin export) → **proposed as a PR** to Git by a human or a bot | Not applied by NetBox |

Mechanics:

- **ArgoCD must self-heal (Codex thread r4996277170).** The Application requires `spec.syncPolicy.automated.selfHeal: true` (plus `prune: true`). Automated sync alone does not react to live-cluster changes once the Git revision has synced; only `selfHeal` reverts out-of-band edits ([ArgoCD auto-sync docs, "Automatic Self-Healing"](https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/#automatic-self-healing)). Required fragment [P]:
  ```yaml
  spec:
    syncPolicy:
      automated:
        prune: true
        selfHeal: true
  ```
  Conflict test A below fails by design if this is absent.
- **Read-only RBAC incl. namespace discovery (Codex thread r4996277183).** The NetBox service account on the fabric is a **read-only** ClusterRole, so a stray `apply_crd` is rejected by RBAC rather than relying on code paths being off. Source check [V]: at plugin `88690f7`, `utils/kubernetes.py` `KubernetesClient.test_connection` calls `VersionApi.get_code()` and then `CoreV1Api.list_namespace(limit=1)`, and `simple_sync.SimpleFabricSyncView.post` refuses to sync unless the fabric was marked connected by that probe. A role limited to vpc/wiring would therefore fail the probe and block sync. The role must include (all verbs `get`,`list`,`watch` only; no write verbs anywhere) [P]:
  ```yaml
  rules:
  - apiGroups: [""]
    resources: ["namespaces"]          # required by test_connection list_namespace(limit=1)
    verbs: ["get", "list", "watch"]
  - apiGroups: ["vpc.githedgehog.com", "wiring.githedgehog.com"]
    resources: ["*"]
    verbs: ["get", "list", "watch"]
  ```
  `/version` is served by the default `system:public-info-viewer` binding to authenticated users; **[U]** not verified on a Fabric cluster. Alternative: change the probe to a namespaced CR list (plugin change, out of scope for #80; would be a prerequisite item in the #86 plan). Namespace listing exposes namespace names only; accepted for this design.
- **TLS requirement (Codex security thread PRRT_kwDOP5PR1M7HE-jv).** All fabric synchronization must use verified HTTPS against a trusted CA: every configured fabric must have `kubernetes_ca_cert` set to the Fabric API CA, and the server URL must use a name that the certificate covers. A fabric configuration with **no CA certificate** (which makes the pinned plugin set `verify_ssl=False`) or with the **`172.18.0.1` docker-proxy host** (which the pinned plugin always treats as unverified) is **rejected before deployment** unless corrected so that TLS is verified (for the proxy case: point at a name/address with a certificate that chains to the configured CA, or remove the proxy hop). The plugin as pinned cannot enforce this itself, so enforcement is a #86 deliverable: a pre-deployment check that fails when any fabric lacks a CA or uses the proxy bypass, and/or a plugin change (out of scope for #80, no implementation in this PR). The CA is distributed through the install trust channel, not discovered at runtime. Evidence required before #86 is accepted (all **UNRUN**, specified for a disposable fabric): positive control (CA set, sync succeeds); negative controls: no-CA config is refused by the check; `172.18.0.1` config is refused; untrusted-CA, hostname-mismatch/expired and MITM-proxy certificates each make Test Connection/Sync fail with no mirror rows written and no token presented to the attacker endpoint (verify with a listener that records the request).
- The Git-PR generator is a future story, not part of #80.

**Conditions to later allow direct NetBox writes (all required):** (1) B1-B4 resolved with a passing pair test; (2) a single declared owner per object kind, with ArgoCD `ignoreDifferences`/exclusion or field-manager separation for that kind; (3) the conflict test below passes repeatedly; (4) `apply_crd`/`delete_crd` caller signatures fixed and covered by tests; (5) per-fabric opt-in and audit logging; (6) admin review. Until then no write RBAC is granted.

## 5. Worked object flow and conflict test [P]

Example: operator adds `VPC demo-a` (`vpc.githedgehog.com/v1beta1`, ns `default`).

1. NetBox (writer: operator) holds rack/server inventory for the servers that will attach. No Fabric write.
2. Operator (or generator bot) opens a Git PR adding `vpcs/demo-a.yaml`. **Writer of Git:** human/bot via PR; merge by reviewer.
3. ArgoCD detects the new commit and **writes the VPC CR** to the Fabric Kubernetes API (`create`).
4. Fabric controller reconciles and writes `status`.
5. Plugin sync (user-triggered, read-only) lists VPCs from the API and **writes the NetBox mirror rows** (`KubernetesSync`, L368). NetBox does not write back to Git or the API.

**Conflict test (to be executed later on a disposable fabric, not now):**
- Setup: step 1-5 complete; ArgoCD app `Synced/Healthy` with `automated.selfHeal: true` (§4). Git `vpcs/demo-a.yaml` has (illustrative; adjust to the disposable fabric's IPv4Namespace/VLANNamespace [U]):
  ```yaml
  apiVersion: vpc.githedgehog.com/v1beta1
  kind: VPC
  metadata: {name: demo-a, namespace: default}
  spec:
    ipv4Namespace: default
    vlanNamespace: default
    subnets:
      default:
        subnet: 10.50.1.0/24
        gateway: 10.50.1.1
        vlan: 1050
  ```
  The field path is `spec.subnets.<name>.subnet` (here `spec.subnets.default.subnet`); there is no `spec.subnet` (Codex thread r4996277177). Source check [V]: fabric `v0.148.2` `api/vpc/v1beta1/vpc_types.go`: `VPCSpec.Subnets map[string]*VPCSubnet` (`json:"subnets"`), `VPCSubnet.Subnet` (`json:"subnet"`). Validation [V]: prefix ≤ /30, gateway must lie inside the subnet, must be inside the IPv4Namespace, no overlap with other VPCs, so the replacement must keep gateway consistent.
- A (drift revert; **not run**): out-of-band edit of a valid field to a valid value, simulating a NetBox write with `kubectl` (requires an admin kubeconfig on the disposable fabric, not the read-only NetBox account):
  ```
  kubectl -n default patch vpc demo-a --type merge \
    -p '{"spec":{"subnets":{"default":{"subnet":"10.50.2.0/24","gateway":"10.50.2.1"}}}}'
  kubectl -n argocd get app fabric -o jsonpath='{.status.sync.status}{"\n"}'   # expect OutOfSync briefly
  # wait ≤ ~3 min (default reconcile) then:
  kubectl -n default get vpc demo-a -o jsonpath='{.spec.subnets.default.subnet}{"\n"}'  # expect 10.50.1.0/24
  kubectl -n argocd get app fabric -o jsonpath='{.status.sync.status}{"\n"}'   # expect Synced
  ```
  Expected: ArgoCD reverts to the Git value (only with selfHeal); after a user-triggered plugin sync the NetBox mirror row shows `10.50.1.0/24`. Negative control: with `selfHeal` unset the value stays `10.50.2.0/24` while the app may remain `Synced`/not revert, confirming why §4 requires it.
- B (RBAC, **not run**): `kubectl auth can-i create vpcs.vpc.githedgehog.com -n default --as=system:serviceaccount:<ns>:<netbox-sa>` → `no`; `... list namespaces --as=...` → `yes`; `... list vpcs.vpc.githedgehog.com -n default --as=...` → `yes`. Then, via the plugin, run Test Connection and Sync (expect success).
  Then attempt a write from `nbshell` and assert on the **returned failure dict**, not a propagated exception. Source check [V] (plugin `88690f7`, `netbox_hedgehog/utils/kubernetes.py`, `KubernetesClient.apply_crd`): the inner `except ApiException` re-raises any status other than 404, and the outer `except Exception as e` logs, sets `crd_instance.kubernetes_status = ERROR` and `crd_instance.sync_error = str(e)`, calls `crd_instance.save()`, and returns `{'success': False, 'error': str(e), 'message': 'Failed to apply CRD: ...'}`. A 403 from the read-only account therefore never reaches the caller as an `ApiException` ([pinned source](https://github.com/afewell-hh/hh-netbox-plugin/blob/88690f76df4898fe2a91d820b62c2019a85924c5/netbox_hedgehog/utils/kubernetes.py)). Steps (**not run**; `<VPCModel>` and `<fabric>` are placeholders for the plugin's mirrored VPC model instance and its fabric, to be looked up on the disposable NetBox):
  ```
  # in nbshell, as the plugin would call it, using the fabric configured with the read-only SA
  client = KubernetesClient(<fabric>)          # constructor/signature to be confirmed on the disposable NetBox [U]
  obj = <VPCModel>.objects.get(name='demo-a')
  result = client.apply_crd(obj)
  obj.refresh_from_db()
  ```
  Assertions (expected results, unrun):
  1. `result['success'] is False` and no exception propagated to the caller.
  2. `'403' in result['error']` and `'Forbidden' in result['error']` (the `ApiException` string form includes the status and reason; exact text depends on the kubernetes client version [U]).
  3. Persisted error state: `obj.kubernetes_status` equals the plugin's ERROR choice and `obj.sync_error` equals `result['error']` (non-empty, mentions 403/Forbidden).
  4. Cluster unchanged: `kubectl -n default get vpc demo-a -o jsonpath='{.metadata.resourceVersion}{"\n"}'` is identical before and after the call, and `.spec` equals the Git value (compare with `kubectl get vpc demo-a -o json | jq .spec` before and after).
  5. Repeat with `delete_crd`; do not assert its return shape without reading it (**[U]**, not read for this correction). The object must still exist afterwards.

  Caveat: if `crd_instance.save()` itself fails inside the handler it would propagate; not expected here. These are test specifications only; nothing was executed, and no compatibility or runtime proof is implied (B1-B4 stand).
- C: change in Git and simultaneously in NetBox: Git wins; NetBox row is overwritten by sync; no ArgoCD flapping (≥3 sync cycles, zero extra revisions).
- Evidence status: everything in §2-§4 marked [V] is a source reading; **no command in this section has been run**. Tests A-C are specified for a later disposable fabric.
- Pass = no writes other than ArgoCD succeed; no `OutOfSync` loop; resourceVersion churn bounded.

## 6. Install / upgrade / backup sketch [P unless marked]

**Images/artifacts needed offline (all by digest in the implementation story):**
- `docker.io/netboxcommunity/netbox:v4.4-3.4.2` (the plugin CI also pins `@sha256:14c2de3f179d8ed5b5722a76b6d7389c8c95bb8be46c600f3d7fe1f7698b4574` in `scripts/prove_reaper_lane.py` L26) [V]
- `docker.io/postgres:17-alpine`, `docker.io/valkey/valkey:8.1-alpine` [V]
- A derived image adding: the plugin built from a pinned revision, `kubernetes`, `pyyaml`, `jsonschema` wheels (pinned versions chosen at build time), and optionally an `hhfab` binary matching Fabric v0.148.2 [P]
- Deployment form: netbox-docker compose is the only path verified against this plugin. For k3s, the bootc chart `8.5.0` (deps: bitnami `postgresql`, `valkey`, `common` OCI charts, `charts/netbox/Chart.yaml`) needs an image override to 4.4.8 and is **untested (B1)**; Bitnami chart image availability is **[U]**.
- NetBox config: `PLUGINS=['netbox_hedgehog']`, `DATA_UPLOAD_MAX_MEMORY_SIZE >= 10 MiB` (`checks.py` raises `netbox_hedgehog.E001` otherwise) [V].

**Persistent data:** PostgreSQL (all NetBox + plugin models, including the stored fabric token); NetBox volumes `netbox-media-files`, `netbox-reports-files`, `netbox-scripts-files`, and `netbox-postgres-data` (netbox-docker `docker-compose.yml` L17-19, L46, L76-82) [V]; Valkey volumes `netbox-redis-data`/`netbox-redis-cache-data` are queue/cache, rebuildable, not backed up (media, reports and scripts volumes ARE backed up; see Backup set); secrets (SECRET_KEY, DB/redis passwords) must be backed up separately.

**Backup set (all items taken together, NetBox quiesced) [P]:**
1. `pg_dump` (custom format) of the NetBox database.
2. Archive of the three writable file volumes, each separately: `netbox-media-files`, `netbox-reports-files`, `netbox-scripts-files`. The pinned compose file mounts them as distinct writable volumes (netbox-docker@`7d6f00662c90c9294911182935d41a6e66f8896b` `docker-compose.yml` L17-19), so neither the DB dump nor the media archive contains custom script or report code (Codex thread r4999390879). Restoring the same image does not recover them.
3. Secret store export (SECRET_KEY, DB/Redis passwords).
4. A manifest recording the NetBox image digest, plugin revision, and a `sha256sum` list of every file in the scripts and reports volumes, taken at backup time, plus a detached signature over it (see Backup authentication below).
5. **Deployment configuration (Codex thread PRRT_kwDOP5PR1M7G9eCX).** The files that make the restored data usable, archived as one `deploy-config` archive and listed in the signed manifest like every other artifact: the Compose project (`docker-compose.yml`, the `docker-compose.override.yml`/plugin mount or derived-image reference), `.env` (image `VERSION`), and the NetBox `configuration/` directory, which the pinned compose file bind-mounts read-only at `/etc/netbox/config` (netbox-docker@`7d6f006…` `docker-compose.yml` L16 [V], re-read 2026-12-21). The plugin CI writes `configuration/plugins.py` with `PLUGINS=['netbox_hedgehog']`, `PLUGINS_CONFIG['netbox_hedgehog']` (`kubernetes_config_file`, `sync_interval`, `enable_webhooks`, `max_concurrent_syncs`) and `DATA_UPLOAD_MAX_MEMORY_SIZE` of 10 MB, plus the override file with the plugin bind mount (plugin@`88690f7` `.github/workflows/ci-diet-tests.yml`, ~L40-62 [V], re-read 2026-12-21). Without these, the data restores but the plugin is not loaded. Secret handling: `configuration/` may hold `SECRET_KEY`/DB/Redis credentials (in netbox-docker these are usually supplied via `env/*.env` files, [U] not re-read). Secret-bearing files go only into the encrypted secrets export (item 3), not into `deploy-config`, which holds no secrets; the manifest records the file list and hashes only.

Alternative to item 5 (reproducible provisioning): keep the deployment configuration in a Git repository with no secrets, record its exact commit SHA and the plugin source/artifact revision in the signed manifest, and restore by checking out that SHA from a trusted mirror. The same authentication and restore checks apply; a floating branch or tag is not accepted.

Alternative to item 2 for scripts/reports only: require them to be reproducibly provisioned from another backed-up source (e.g. a pinned Git revision baked into the derived image or synced at start), and record that revision in the manifest. Either way the restore must be verified as below; an unverified path does not count.

Encrypt the dump (it contains the fabric token) and the secret export. Do not put secrets in the manifest.

**Backup authentication (Codex security thread PRRT_kwDOP5PR1M7G8iqm) [P]:** the scripts and reports volumes are executable Python that NetBox imports, so a checksum list stored next to the archives proves nothing: whoever can write backup storage can replace a file and recompute it. Authenticity therefore comes from a signature made with a key that backup-storage writers do not hold.
- **Signed object.** Extend the manifest (item 4) to list the SHA-256 of *every* backup artifact as stored (encrypted dump, media/scripts/reports archives, encrypted secrets export; encrypt first, then hash and sign), plus image digest, plugin revision, a backup timestamp and a monotonically increasing backup sequence number. The detached signature `manifest.sig` covers the manifest, so it transitively covers the whole set, including the per-file scripts/reports lists.
- **Producer provenance before signing (Codex security comment 5001991075).** Signing hashes of artifacts "as stored" only protects against tampering after the signer reads them; if a backup-storage writer can alter bytes before the signer hashes them, the legitimate signer would sign the substituted bytes. The signer therefore must never hash bytes read from writable backup storage. Requirements [P]; choose one of two designs (which one is **[U]**):
  - **(A) Sign before upload.** The backup producer (a process on the quiesced NetBox host, started by the operator) writes every artifact to a local staging area that backup-storage writers cannot reach, computes the SHA-256 of each artifact there, and builds the manifest from those hashes. The manifest is signed (by the off-host signer, per the next bullet) from that staging-area manifest *before* any artifact or manifest is copied to backup storage. Upload happens only after `manifest.sig` exists; the uploaded bytes are the staged bytes.
  - **(B) Authenticated producer-to-signer handoff.** If the signer is off-host and receives the artifacts or their hashes, the transfer uses a mutually authenticated, integrity-protected channel (for example mutually authenticated TLS or SSH with pinned keys, installed through the install trust channel) directly from the producer to the signer, not through backup storage. The signer hashes the bytes it received over that channel, or receives hashes that the producer authenticated with a producer key (distinct from the signing key and from backup-storage credentials, namespace `hoss-netbox-producer`) and re-checks them against the received bytes.
  - **Provenance checks and refusal.** The signer signs only if: (1) the input arrived over the authenticated channel or from the local staging area, with the producer identity matching the allowlisted producer key; (2) every artifact hash equals the hash computed from the received bytes; (3) the artifact list is exactly the expected set (dump, media, scripts, reports, secrets export, `deploy-config`), with no missing or extra item; and (4) the producer-signed statement names the intended sequence number. Input that is unauthenticated, read back from backup storage, has a producer identity not on the allowlist, or has any hash mismatch is refused: no signature and no high-water statement are issued, and the attempt is logged off-host. There is no override.
  - **Restore-side use.** The restore host cannot see how the signer got its bytes, so the signed manifest records the producer identity (key fingerprint) and the producer-statement hash; restore verifies that the recorded producer fingerprint is on the allowlist from the trust anchor, in the same pre-use step as the signature check.
  - Limit: this does not defend against a compromised producer host at backup time (already out of scope below); it closes the window where a storage writer swaps bytes between production and signing.
- **Keys and trust channel.** The signing private key lives off the NetBox host and off backup storage (operator workstation, HSM or offline token); the NetBox host and the backup target never hold it. The matching public key (or `allowed_signers` file) with its fingerprint is distributed through the install trust channel: baked into the appliance image/installer media and recorded in the release evidence, never fetched from backup storage. Rotation is a new image or a signed update of that trust anchor; a key found only in the backup set is not trusted.
- **Verify before any use.** Restore starts with signature verification of the manifest, then hash verification of every artifact against that manifest, all **before** unpacking any archive, running `pg_restore`, mounting volumes into a container, or starting services. Any failure aborts the restore (fail closed); no `--force`/skip option is offered. Example tooling (OpenSSH signatures, one option among several such as minisign; **not run**):
  ```
  # on the restore host, trust anchor from the install media (path illustrative)
  ssh-keygen -Y verify -f /etc/hoss/backup_allowed_signers -I backup-signer \
    -n hoss-netbox-backup -s manifest.sig < manifest.txt      # must print "Good" and exit 0
  sha256sum -c artifacts.sha256                                # taken from the verified manifest; expect all OK
  ```
- **Freshness (Codex security thread PRRT_kwDOP5PR1M7G-aQc).** A host-local "last accepted sequence" is lost on a replaced or reimaged host, so a backup-storage writer could present an older, correctly signed, complete set and it would pass every check above. Freshness therefore must not depend on state held by the restore host or by backup storage. Requirements [P]:
  - **Authenticated high-water mark outside the restore host and backup storage.** At each backup the signer also issues a small signed `highwater` statement (`{sequence, manifest_sha256, issued_at}`, same signing key, distinct namespace such as `hoss-netbox-highwater`). The current statement is published to a freshness anchor writable only by the signer/operator and not by backup-storage writers: an operator-held record (offline token or ticketed change record) or a separate append-only store with its own credentials. Choice is **[U]**; the anchor is part of the trust anchor set.
  - **Trust distribution.** The verifying public key and the freshness anchor's location/identity come from the install trust channel (installer media or image, recorded in release evidence), as for the manifest key. The restore host reads the anchor read-only. The anchor is never discovered from backup storage.
  - **Check, before any unpack or use.** After the signature and hash checks, restore reads the latest `highwater` from the anchor, verifies its signature, and requires `manifest.sequence >= highwater.sequence`, and if equal, `manifest_sha256` must match. This holds on a blank host because no local state is involved.
  - **Fail closed.** Anchor missing, unreachable, unsigned, badly signed, malformed, or showing a higher sequence than the manifest: abort with nothing unpacked, restored or started. No silent fallback to local state or to "no freshness check".
  - **Independent authorization for deliberate rollback or anchor loss.** Restoring an older set (intentional rollback) or recovering when the anchor is unavailable requires a separate signed authorization, issued by a key held by a different person or role than routine backup operators (separation of duties; with one shared GitHub account in this project, this is a product-design requirement, not a repo gate). Naming only the manifest hash and sequence is not enough, because such a token could be replayed on any later blank-host restore (Codex security comment 5001523031). Each authorization is **single-use and bound to one restore**. Fields (signed, namespace `hoss-netbox-rollback`): `manifest_sha256` and `sequence` of the older set; `target_id` (stable identity of the restore host, e.g. a hash of its install-time public key, which the restore host proves by signing the challenge below); `nonce` (random, issued by the consumption anchor for this restore attempt, not chosen by the requester); `highwater_sequence` and `highwater_sha256` (the current external high-water state at issuance, so the approval is void if a newer backup has since been published); `issued_at` and `expires_at` (short validity, e.g. hours; value **[U]**). Flow [P]: (1) the restore host asks the consumption anchor for a nonce, which the anchor records as `pending` for that `target_id`; (2) the authorizer signs the authorization for that nonce; (3) the restore host verifies, before any unpack or use, the signature against the trust anchor, `target_id` equals itself, the nonce matches its pending nonce, `now < expires_at` (time from the anchor, not the host clock alone), the bound hash and sequence equal the presented manifest, and the bound high-water equals the anchor's current high-water; (4) it then performs an **atomic compare-and-set** on the anchor, `pending -> consumed` for that nonce, and proceeds only if that call reports success. The consumed record lives on the external anchor (same trust class as the high-water anchor: not writable by backup-storage writers or the restore host's local state) and is never cleared. The restore logs the consumption off-host. No `--force` option exists.
  - **Fail closed on consumption state.** Anchor unreachable, response unsigned or malformed, nonce unknown or already `consumed`, a lost compare-and-set race (another restore consumed it first), or an indeterminate result (timeout after the request was sent): abort with nothing unpacked, restored or started, and treat an indeterminate result as consumed (a new authorization with a new nonce is required). No retry with the same nonce, no local-state fallback.
  - Consumption happens before use, so a restore that fails after consuming also needs a fresh authorization; this is intended.
  - **Local record.** The host may cache the last accepted sequence as a convenience, but it is advisory only and never overrides or substitutes for the anchor.
  - Residual risk: an attacker who can both write the anchor and backup storage, or who holds the signing key, defeats this; out of scope (see Limit).
- **Negative controls (all must fail closed, with no volume or database modified and no service started; **not run**):** (a) `manifest.sig` missing; (b) `manifest.sig` from a different key; (c) manifest edited after signing; (d) a scripts or reports archive modified (for example one `.py` added or changed) with the adjacent plain `sha256sum` list recomputed to match, which a checksum-only design would pass; (e) an archive missing or an extra unlisted archive; (e2) `deploy-config` tampered (for example `plugins.py` edited to load another module, or the override file pointing at a different image) with adjacent hashes recomputed, and `deploy-config` omitted entirely: both must fail before anything is unpacked or started; (f) public key taken from backup storage instead of the trust anchor must be rejected as a configuration error; (g) **blank-host replay:** on a freshly provisioned host with no local state, present an older, complete, correctly signed backup set (valid signature, all hashes match, sequence N-1 while the anchor's high-water is N) and expect refusal on freshness alone; the same set must also pass checks (a)-(f)'s verification steps, proving freshness is the only thing that rejects it; (h) freshness anchor unreachable, `highwater` missing, or its signature invalid, with the newest valid set presented: refuse (fail closed); (i) the same older set with a valid independent rollback authorization (correct hash, sequence, `target_id`, live nonce, unexpired, matching high-water) is accepted exactly once, and an authorization for a different hash or issued by the routine backup key is refused; (j) **reuse:** replay the same authorization after a successful restore, on the same host and on a second blank host: refused both times (nonce already `consumed`); (k) **wrong target/nonce:** an authorization whose `target_id` names another host, or whose nonce was not issued to this restore attempt or is for an earlier attempt: refused; (l) **expired:** a correctly signed authorization with `expires_at` in the past (clock source from the anchor): refused; (m) **stale high-water binding:** an authorization bound to high-water N when the anchor now shows N+1: refused; (n) **consumption state unavailable or competing:** anchor unreachable, malformed response or timeout mid-consume: refused, and the nonce is treated as consumed; two restores presenting the same authorization concurrently: exactly one compare-and-set succeeds and the other refuses with nothing unpacked. For (j)-(n) also confirm the volumes/DB are byte-identical afterwards. **Provenance controls (signing side; not run):** (p1) **positive:** artifacts produced in the staging area (or received over the authenticated channel) with an allowlisted producer identity and matching hashes are signed, and the resulting set passes restore checks (a)-(n) as the accepted case; (p2) **substitution before signing:** replace a scripts, reports or `deploy-config` archive in backup storage after upload but before the signer reads it, then run the signer in a mode that reads from storage: the signer must refuse, and the signed manifest must never cover the substituted bytes; (p3) **hash mismatch:** the producer's statement lists hash H but the received bytes hash differently: refused, no signature; (p4) **unauthenticated or non-allowlisted producer:** input over an unauthenticated channel, or from a producer key not on the allowlist: refused; (p5) **artifact set mismatch:** a missing or extra artifact in the producer input: refused; (p6) **restore side:** a manifest signed by the correct key but recording a producer fingerprint not on the trust-anchor allowlist: restore refuses before unpacking. Expected for p2-p6: no `manifest.sig` or `highwater` is produced (signing side) or the restore verification exits non-zero with volumes/DB unchanged (p6). Expected: verification step exits non-zero in every case, and the volumes/DB are byte-identical to before the attempt.
- **Limit.** Signing authenticates origin and integrity of the set; it does not make a malicious but correctly signed script safe. Compromise of the signing key or of the host before backup time is out of scope here.

**Restore and verification (later, on a disposable host; **not run**) [P]:** first run the authentication step above and continue only if it succeeds. Then restore into the same pinned image digest: `pg_restore` the dump, unpack the three volume archives into empty volumes, unpack `deploy-config` (or check out the recorded config SHA), restore secrets, start. Then verify the plugin is actually enabled and configured (expected, unrun): `docker compose exec -T netbox sh -c 'cd /opt/netbox/netbox && python manage.py check'` exits 0 (no `netbox_hedgehog.E001`), the plugin appears under Admin > Plugins, and `docker compose config` matches the hashed `deploy-config` files. Negative control: restore without `deploy-config` and confirm the plugin is absent, proving the check detects the gap. Then verify custom content explicitly (this checks restore completeness against the now-authenticated manifest; it is not the authentication step):
```
# files present and byte-identical to the backup-time manifest
docker compose exec -T netbox sh -c 'cd /opt/netbox/netbox/scripts && sha256sum -c -' < scripts.sha256   # expect all OK
docker compose exec -T netbox sh -c 'cd /opt/netbox/netbox/reports && sha256sum -c -' < reports.sha256   # expect all OK
# NetBox discovers them: open Customization > Scripts / Reports in the UI (or nbshell)
# and confirm a known custom script and report name from the manifest are listed
```
In-container paths and the discovery check are **[U]** until verified on the disposable host. Negative control: restore with the scripts/reports archives omitted and confirm the checksum step fails, proving the check detects the gap.

**Upgrade:** pin both NetBox and plugin; upgrade only to a pair the plugin CI has passed; run `pg_dump` first; migrations run on start (plugin also runs `load_diet_reference_data` on every `post_migrate`, `__init__.py`); rollback = authenticate the backup set (signed manifest, before unpacking anything) and check freshness against the external anchor, or present a single-use independent rollback authorization bound to this restore (target, nonce, high-water, expiry) and consume it atomically on the external anchor before use, restore the full backup set above (dump **and** media, scripts and reports volumes, deployment configuration, secrets) + previous image digest, then run the same restore verification (NetBox migrations are not reversible in place). Take the backup set immediately before upgrade and keep its manifest.

## 7. Acceptance mapping

| Acceptance criterion | Evidence |
|---|---|
| Matrix names exact NetBox/plugin/Fabric/Python with supported/untested labels and source links | §1-§2 |
| Worked object-flow showing writers of Git, ArgoCD, NetBox, Fabric API; conflict test specified | §4-§5 |
| Install/upgrade + backup sketch listing images, charts, persistent data; unsupported pair is a blocker | §6, blockers B1-B4 in §2 |
| Recommendation reviewed before the NetBox implementation story | **Open**: needs review on this PR before #86 starts |

**Review-thread reconciliation against this text (all proposals/source readings; nothing run):**

| Thread | Resolution in final text |
|---|---|
| r4996277170 selfHeal | §4 "ArgoCD must self-heal"; §5 test A negative control |
| r4996277177 valid VPC field | §5 `spec.subnets.default.subnet` example and patch |
| r4996277183 namespace RBAC | §4 RBAC rules incl. `namespaces`; §5 test B |
| r4996492396 apply_crd result | §5 test B assertions on returned failure dict |
| r4999390879 scripts/reports | §6 Backup set item 2, restore verification |
| Compose `-T` | §6 restore verification (three `exec -T`) |
| PRRT_kwDOP5PR1M7G8iqm signing | §6 Backup authentication (signed manifest before unpack) |
| PRRT_kwDOP5PR1M7G9eCR / 9eCX | §1 access dates; §6 item 5 deploy-config |
| PRRT_kwDOP5PR1M7G-aQc replay | §6 Freshness (external high-water mark, control g-h) |
| 5001523031 one-use rollback | §6 Freshness rollback authorization, controls j-n |
| 5001991075 producer provenance | §6 producer provenance, controls p1-p6 |
| 5000662048 access dates | §1 re-inspection tables and scope limits |
| 5003891728 / PRRT_kwDOP5PR1M7HE-jv TLS | §2 TLS evidence requirement; §3 prohibition; §4 TLS requirement |

## 8. Explicit unknowns (not asserted)
Original access dates of the first research reads (not recorded; see §1); where credentials live in the netbox-docker `configuration/` and `env/` files; whether the derived image bakes in the plugin config; `manage.py check` and plugin-listing behaviour on the pinned image; Plugin-vs-Fabric v0.148.2 behaviour; in-container script/report paths for the restore check; choice between sign-before-upload and an authenticated producer-to-signer handoff, the producer key and its custody, the producer allowlist distribution; signing tool choice, key custody and the choice and custody of the freshness anchor and of the separate rollback-authorization key; the consumption anchor's technology (it must offer atomic compare-and-set and a trusted time source), the authorization validity window, and how a restore host proves its `target_id` on first install; in-image Python version; whether any scheduler/webhook uses `sync_interval`; whether other entry points reach `apply_crd`; Bitnami chart image availability offline; full Valkey/volume layout beyond the compose lines cited; `v0.2.0` tag vs main differences; whether the plugin's Kubernetes client honours `kubernetes_ca_cert` with hostname verification as expected (source read only, not run).
