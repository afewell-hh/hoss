# labapp management behavior → future HOSS consumer contract

Story: #81 (parent epic #78). Read-only research. No labapp source, image, cloud
or course change was made. Everything below is a **mapping**, not an
implementation.

**Direction (decided in #78, not reopened by #79 or this document):** HOSS is
**one appliance VM running Flatcar with k3s**. labapp's current k3d, three-node
management cluster is recorded here only as *historical source fact*. It is not
a HOSS requirement, and nothing in this document makes k3d, a node count, a
storage layout, a kubeconfig path or a course credential a HOSS acceptance test.
Acceptance tests target the **user-visible behavior** (endpoints, aliases, data,
restart) that a one-node appliance must preserve.

## 0. Source and labels

- Upstream: `afewell-hh/labapp`, branch `main`, commit
  `1e9dc1915d41ad066706cb3dee40497512909c56` ("fix(image): refresh apt indexes
  before unattended upgrade (#606)", 2026-12-18). All paths below are relative to
  that commit and were read from a clean clone.
- Label key:
  - **V** = observed source fact: stated by the cited file at the pinned commit.
    Historical; describes labapp's current implementation, not a HOSS requirement.
  - **P** = proposed future appliance contract for HOSS; not decided, needs
    #79/#80/#85 acceptance.
  - **A** = current labapp behavior that depends on the old implementation and
    needs a **later adapter** (owned by labapp or a follow-up story). HOSS does
    not inherit the implementation.
  - **U** = unknown / not established by this story.
- Verified means "stated by source". It does **not** mean the behavior was run.
  No labapp playbook, VM or test was executed for this story.
- Release inputs come from `build/releases/r0.yaml`; `r1.yaml` differs (diffed)
  only in course revision (`a072adcf…`), builder zone, Fabric `0.96.4`,
  hhfab `0.43.2` (+ its hashes) and the `labapp_release` label. `r2.yaml` was
  **not** compared (U).

## 1. How labapp assembles the management cluster today (V, historical)

`build/ansible/image.yml` runs, in order: `base`, `host`, `vendor_tools`,
`course_assets`, `course_repository`, `management_stack`, `vlab`, `vlab`
(`finalize`), `gitops_bootstrap`, `student_access`, `management_stack`
(`verify`), `seal`. The roles in scope for eventual replacement are
`management_stack`, `course_assets`, `course_repository`, `gitops_bootstrap`,
the management-facing half of `student_access`, and
`management_stack/tasks/verify.yml`. `vlab`, `host`, `base`, `vendor_tools`,
`seal` stay labapp's (VLAB is a different consumer boundary; see §5).

## 2. Mapping: historical mechanism → one-node appliance equivalent

Columns: **Observed (V)** is what labapp does now; **Appliance equivalent (P)**
is the proposed HOSS behavior on one Flatcar/k3s VM; **Owner (P)**; **Test (P)**
checks only the preserved user-visible behavior. Tests never assert k3d, node
count, storage directory layout or kubeconfig path.

### 2.1 Cluster, endpoints, persistence, restart

| # | Observed (V) | Source | Appliance equivalent (P) | Owner (P) | Test (P) |
|---|---|---|---|---|---|
| C1 | k3d cluster `k3d-observability` (context `k3d-k3d-observability`), 1 server + 2 agents, `rancher/k3s:v1.30.4-k3s1`, k3d 5.7.4, traefik disabled | `roles/management_stack/tasks/main.yml` asserts; `templates/k3d.yaml.j2`; `r0.yaml` | A single k3s node on the appliance VM, Kubernetes API usable by in-appliance components, no bundled ingress that would claim the course ports. k3d, node count and these versions are **not** carried over; k3s version is a HOSS/#79 decision | HOSS | Node Ready; the required workloads (C4) are Running; course endpoints (C2) respond. No assertion on k3d or node count |
| C2 | Host ports → NodePorts: 3000→30300 Grafana, 3001→30001 Gitea, 8080→30080 ArgoCD, 9090→30090 Prometheus, 3100→31000 Loki; API 127.0.0.1:6550; bind 0.0.0.0 in R0 | `k3d.yaml.j2`; `kube-prometheus-stack-runtime.yaml.j2`; `gitea.yaml.j2`; `argo-cd.yaml.j2`; `loki-telemetry.yaml.j2`; `r0.yaml` | The appliance exposes each service on a configurable host port bound to a configurable address. HOSS defines the mechanism (profile input); the course-visible numbers stay labapp's profile values. NodePort numbers and the k3d loadbalancer are internal (not required) | HOSS mechanism; **labapp owns port numbers** | From the host (not in-cluster): TCP + HTTP 200 on each profile-specified port |
| C3 | Loki reachable on 31000 only via extra Service `loki-telemetry` because the chart cannot pin nodePort | `templates/loki-telemetry.yaml.j2`, README | Loki push/query reachable on the profile port. The extra-Service workaround is an implementation detail; HOSS may use any mechanism | HOSS | `GET :3100/loki/api/v1/label/hostname/values` (profile port) succeeds; push accepted |
| C4 | Charts and releases: kube-prometheus-stack 65.2.0 + loki 6.49.0 (`monitoring`), gitea 10.4.1 (`gitea`), argo-cd 7.6.12 (`argocd`, release `argocd`); sha256-pinned; `helm upgrade --install --wait --history-max 3` | `tasks/main.yml`, `tasks/chart.yml`, `r0.yaml` | HOSS installs the equivalent services with integrity-pinned inputs. Chart versions are profile inputs chosen with #79/#80, not fixed to these. Namespaces/release names matter only where student-visible (see D3, D4 URLs) | HOSS; labapp pins via profile | Services present and healthy; student-visible service names/URLs (D4) resolve |
| C5 | Persistence: host dirs `/var/lib/labapp/management-storage/{server-0,agent-0,agent-1}` mounted at `/var/lib/rancher/k3s/storage`; local-path PVCs (Grafana 1Gi, Prometheus 8Gi/7d/6GB, Loki 10Gi, Gitea 20Gi SQLite) | `k3d.yaml.j2`, `kube-prometheus-stack-runtime.yaml.j2`, `loki.yaml.j2`, `gitea.yaml.j2` | Service state lives on the appliance VM's persistent data disk/partition and survives reboot. Directory names, per-node split and the local-path layout are **not** required. Retention/size values (Prometheus 7d/6GB etc.) are profile inputs | HOSS (layout internal); labapp supplies retention/size values | Write a marker (Git commit, Grafana object, a metric/log sample); one normal stop/start; marker still present with the same identity. No path assertions |
| C6 | `labapp-management.service` oneshot (`k3d cluster start … --wait`, stop on shutdown; `Requires/After=docker.service`; enabled); role never deletes cluster/storage; refuses config change via `/etc/labapp/management-cluster.sha256` | `files/labapp-management.service`, `tasks/main.yml` | Appliance services start on boot and stop cleanly on shutdown without data loss; reconfiguration never silently destroys state. HOSS exposes a readiness signal that means "services healthy", not just "unit active" (README warns unit-active ≠ healthy). The unit name, docker dependency and hash file are not carried over | HOSS | Normal stop/start; endpoints respond and data intact. Readiness signal is true only when C2 endpoints answer |
| C7 | Root-only kubeconfig `/etc/labapp/management-kubeconfig.yaml` (0600), consumed by labapp roles | `tasks/main.yml` | HOSS provides a documented, access-controlled way for an authorized operator to administer the appliance's k3s (location and mechanism decided by HOSS/#79). The labapp path is **not** a HOSS requirement or test. Any labapp role that reads this exact path is **A**: labapp adapts to the HOSS mechanism (or writes the legacy path itself) | HOSS provides access; **labapp owns the compatibility shim** | Authorized operator can run `kubectl get nodes` via the documented mechanism; unprivileged users cannot. No path/mode assertion on the legacy file |

### 2.2 Telemetry

| # | Observed (V) | Source | Appliance equivalent (P) | Owner (P) | Test (P) |
|---|---|---|---|---|---|
| T1 | Grafana admin/admin (public course login), image tag 11.2.1; sidecar loads ConfigMaps labelled `grafana_dashboard: "1"` from `monitoring` | `roles/course_assets/templates/kube-prometheus-stack-values.yaml.j2`; `r0.yaml` | Grafana with a dashboard-loading hook and a configurable admin credential. The admin/admin value is a **course choice**: it is a labapp input, never a HOSS default. The sidecar label is one acceptable hook, not mandated | Mechanism HOSS; credential values labapp | With the profile-supplied credential, login works and loaded dashboards are listed. HOSS's own default must not be admin/admin |
| T2 | Datasources: Prometheus uid `prometheus` (default), Alertmanager uid `alertmanager`, Loki uid `loki` at `http://loki.monitoring.svc.cluster.local:3100`; Prometheus `enableRemoteWriteReceiver: true` | same | Datasources provisioned with stable uids supplied by profile; remote-write receiver enabled. The uids are course-visible (dashboards reference them), so HOSS must let the profile set them | HOSS mechanism; uids labapp | Datasource API returns the uids; remote-write accepted |
| T3 | VLAB switches push to Prometheus remote-write `http://172.30.0.2:9090/api/v1/write` and Loki `http://172.30.0.2:3100/loki/api/v1/push`; `172.30.0.2/21` is assigned to bridge `hhbr` by the **vlab** role, not by management | `r0.yaml` `observability_targets`; `roles/vlab/templates/labapp-vlab-bridge.j2`, `observability-patch.json.j2` | HOSS listens on a configurable address and ports and accepts push on the paths above. The `172.30.0.x` addressing and bridge stay labapp's. **A**: how the appliance VM is reachable at `172.30.0.2` (address on the VM vs bridge) is a later adapter | Receivers HOSS; addressing labapp | Fabric agent series > 0 in Prometheus; Loki `hostname` label non-empty, from a switch pushing to the profile address |
| T3a | Pre-seal smoke: `count({__name__=~"fabric_agent_.*"})>0`, Loki hostname labels>0 (required); Argo `Synced` (advisory). Writes `/var/lib/labapp/build-checks/*.json` | `roles/management_stack/tasks/verify.yml` | The two queries are reusable as the HOSS-clone smoke; the result file path is labapp's | labapp (build gate); queries reusable | Same queries |

### 2.3 Course-only seed, history, dashboards (not generic)

These are labapp course data. They are **inputs** HOSS must be able to accept;
none becomes a HOSS default or HOSS acceptance fixture.

| # | Observed (V) | Source | Appliance equivalent (P) | Owner (P) | Test (P) |
|---|---|---|---|---|---|
| D1 | Six dashboards, exact uid → title: `ab831ceb-cf5c-474a-b7e9-83dcd075c218` Hedgehog Fabric; `f8a648b9-5510-49ca-9273-952ba6169b7v` Hedgehog Fabric Platform Stats; `a5e5b12d-b340-4753-8f83-af8d54304822` Hedgehog Switch Interface Counters; `c42a51e5-86a8-42a0-b1c9-d1304ae655bv` Hedgehog Fabric Logs; `fb08315c-cabb-4da7-9db9-2e17278f1781` Hedgehog Switch Critical Resources; `rYdddlPWv` Hedgehog mod of Node Exporter Full. Each file sha256-pinned in the release. Rendered as ConfigMaps `labapp-dashboard-<uid lower>` in `monitoring`, field manager `labapp-course` | `build/releases/r0.yaml` `course.dashboards`; `roles/course_assets/{tasks,templates}`; `files/dashboards/README.md` (adaptations: Syslog Errors hostname filter, `maxDataPoints: 100` BGP panels) | HOSS provides only the generic dashboard-loading hook (T1). Dashboard content and ConfigMap naming stay labapp | **labapp** | In the course-regression clone only: Grafana API shows each uid+title; file sha256 equals release record. Not a HOSS-standalone test |
| D2 | Teaching repo seed: bare bundle `hedgehog-config-sanitized.bundle` (sha256 `e5e735e2…79c2`), 11 commits, tip `1deb7a2030e02c12b536605430f11422358ed12b`, branch `main`, original commit metadata kept (credentials redacted as `<redacted>`) | `roles/course_repository/{tasks,files}`, `commit-map.tsv` | HOSS can publish a supplied Git history into the appliance Git service without rewriting commits | **labapp** (history); HOSS publish mechanism | In the course-regression clone: `git log` shows 11 commits with the same tip/hashes, authors/dates preserved. HOSS standalone test uses a neutral fixture repo |
| D3 | Gitea identity: org `student` (public), repo `hedgehog-config` (public, default `main`), admin/user `student01` password `hedgehog123` email `student01@labapp.local`; seed pushed without force; an existing different `main` is **refused, never overwritten** | `roles/gitops_bootstrap/tasks/main.yml`, `templates/gitea.yaml.j2`, `r0.yaml` | Generic: seed-without-force and refuse-to-overwrite a diverged branch (P). Org/repo/user names and the `student01`/`hedgehog123` credentials are **course data, never HOSS defaults or HOSS tests**; a HOSS-generated initial admin secret is the HOSS default | Seeding and no-overwrite rule HOSS; names/credentials **labapp** | Neutral fixture: re-running bootstrap against a modified repo leaves it untouched. Course names/credentials checked only in the course-regression clone |
| D4 | ArgoCD `Application` `hedgehog-config`, ns `argocd`, repo `http://gitea-http.gitea.svc.cluster.local:3000/student/hedgehog-config.git`, rev `main`, path `active`, recurse, automated prune+selfHeal (true in R0), retry 5; destination `https://172.30.0.1:6443` ns `default` | `templates/application.yaml.j2`, `r0.yaml` `course.gitops` | HOSS can render an Application from profile inputs (repo URL, path, sync policy, destination). This specific Application is labapp's. **A**: the in-cluster Gitea service DNS name in the repo URL is student-visible; HOSS must keep it resolvable or labapp adapts the URL | Mechanism HOSS; Application **labapp** | Neutral fixture Application syncs and prunes; the course Application is checked in the regression clone (§4) |
| D5 | Cluster Secret `cluster-hedgehog-vlab` (name `hedgehog-vlab`, server `https://172.30.0.1:6443`, TLS verified, needs CA + token or cert/key; no exec plugins); VLAB kubeconfig read from `/home/ubuntu/hhfab/vlab/kubeconfig` | `templates/cluster-secret.yaml.j2`, `tasks/argocd.yml`, `image.yml` var | HOSS accepts an external-cluster connection as input (endpoint, CA, credential) and registers it with Argo CD. The `/home/ubuntu/...` path and `172.30.0.1` are labapp's. **A**: reachability of the VIP from the appliance (U2) is a later adapter | HOSS mechanism; VLAB side labapp | Secret labelled `argocd.argoproj.io/secret-type: cluster`; Argo reaches the supplied target (fixture, then VLAB in clone) |
| D6 | Student ArgoCD CLI: `argocd` 2.12.6 logged in as `ubuntu` to `localhost:8080 --plaintext` using the deployed `argocd-initial-admin-secret`; config `/home/ubuntu/.config/argocd/config` 0600; session duration 2160h; refreshed each boot by `labapp-student-session.service` (After `labapp-management.service`) | `tasks/student-session.yml`; `roles/student_access/files/*`; `argo-cd.yaml.j2` | HOSS generates a **unique initial Argo CD admin secret per appliance** and documents how an authorized operator retrieves it; no shared/default password. The `ubuntu` login, `localhost:8080 --plaintext`, session length and boot-refresh unit are course behavior owned by labapp. **A**: that unit reads `argocd-initial-admin-secret` and orders after `labapp-management.service` by name; labapp adapts to HOSS's secret retrieval and readiness signal (C6) rather than HOSS reproducing either | HOSS: secret + readiness; **labapp**: student login/unit | HOSS: initial secret exists, is unique per appliance, and authenticates. Course regression: `argocd app list` as `ubuntu` after reboot with no manual login |
| D7 | Student kubeconfig `/home/ubuntu/.kube/config` 0600 with contexts **`vlab`** (current) and **`emc`** (= `k3d-k3d-observability`) | `roles/student_access/tasks/main.yml` | HOSS provides a way to obtain management-cluster access (C7). The `emc`/`vlab` aliases and the `ubuntu` file are labapp's: **A**, labapp builds the `emc` context from whatever HOSS provides | **labapp** | Course regression: `kubectl config get-contexts`; `kubectl --context emc get nodes` |

## 3. Generic vs course-only split (P, from §2)

- **Generic HOSS** (any HOSS appliance needs it), as behaviors independent of
  k3d/three nodes: services reachable on profile-configured ports/addresses
  (C2, C3); persistent service state surviving restart (C5); clean start/stop
  with a true readiness signal (C6); documented operator access to the
  appliance's k3s (C7); Prometheus remote-write and Loki push receivers (T2/T3);
  dashboard-loading hook and configurable datasource uids (T1/T2); integrity-
  pinned inputs for services (C4); refuse silent destructive reconfiguration
  (C6); Git service seeding without overwrite (D3); Argo Application and
  external-cluster registration rendered from inputs (D4/D5); per-appliance
  unique initial admin secrets (D6).
- **Never generic or required by HOSS:** k3d, a three-node topology, the
  `management-storage/{server-0,agent-0,agent-1}` layout, the k3s image/version
  above, `/etc/labapp/management-kubeconfig.yaml`, `labapp-management.service`,
  the `management-cluster.sha256` file, NodePort numbers.
- **Course-only, stays labapp** (input data to HOSS, never baked into HOSS):
  dashboards D1, teaching history D2, `student/hedgehog-config` and
  `student01`/`hedgehog123`, Grafana `admin/admin`, Application
  name/path/prune/selfHeal choices, `ubuntu` student session and kubeconfig
  `vlab`/`emc` aliases, port numbers, `172.30.0.x` VLAB addressing, hhfab/VLAB.
- **Adapters for later (A), not inherited implementation:** (1) labapp roles that
  read the legacy kubeconfig path (C7); (2) `labapp-student-session.service`
  ordering and secret retrieval (D6); (3) `emc` context construction (D7);
  (4) `172.30.0.2`/`172.30.0.1` reachability (T3, D5, U2); (5) the `seal`
  quiesce step (§5); (6) the in-cluster Gitea DNS name in the course Application
  (D4). Each adapter is labapp-owned or a separate story; none is created here.

## 4. Restart and persistence tests (P)

Two layers, deliberately separate:

- **HOSS standalone (generic):** on a one-node appliance with a neutral fixture,
  write markers (a Git commit, a Grafana object, a pushed metric/log sample),
  perform one normal stop/start, then check: every profile endpoint responds,
  the readiness signal turns true, markers keep identity, an authorized operator
  can reach k3s. No k3d, node-count, storage-path, kubeconfig-path or course
  credential assertions.
- **Course regression (labapp-owned, in the HOSS-backed clone):** derived from
  the approved R0 gate rules in labapp #588 comment 6821190922 and owner
  approval 6821462316 (V that these comments exist and say this; the live
  harness/course copy is held outside this repo, see U3):
  1. Run the student exercises once; perform **one** normal stop/start.
  2. After restart: all course ports respond; `argocd app` and `kubectl` work as
     `ubuntu` with no re-login; fresh telemetry arrives (T3); persisted objects
     (Git commits incl. the student's own, Argo Application, Grafana state)
     keep identity and spec.
  3. Course Git-revert rollback exercise: create a VPC via Git, observe sync,
     `git revert`, push, observe pruning (requires D4 prune=true).

## 5. Cross-role coupling labapp must keep or re-express (V, then A/P)

- `172.30.0.2` (T3) is set by the `vlab` helper on `hhbr` (V); HOSS must already
  be listening when switches start pushing (P). Mapping the appliance VM to that
  address is **A**.
- Argo destination `172.30.0.1:6443` (D4/D5) is the VLAB VIP; "Root's network
  integration must make it reachable from k3d" (`gitops_bootstrap/README.md`,
  V). How that reachability is created is **U**; for a one-node appliance it is
  **A**.
- `labapp-student-session.service` hard-depends on `labapp-management.service`
  by name (V, D6). **A**: labapp adapts to the HOSS readiness signal; HOSS is not
  required to publish a unit with that name (optionally a stable alias, P).
- `seal` stops `labapp-management.service` before capture (V). HOSS should
  offer a documented quiesce operation (P); calling it from `seal` is **A**.

## 6. Opt-in integration trial (P) — leaves the public R1 course image unchanged

1. Disposable VLAB only: a new, separately named, unpublished candidate image
   or throwaway VM/builder. Do not retag, re-family, publish or modify R0/R1 or
   their build records, and do not run against production fabrics.
2. Opt-in switch is explicit and off by default (P): a new release file
   (e.g. `r-hoss-trial.yaml`) or a labapp variable selecting "HOSS management
   provider" in a **branch/clone** of labapp. The current `management_stack`
   path remains the default and is untouched.
3. HOSS supplies the one-node management layer from a profile built from §2;
   labapp continues to supply VLAB, `student_access`, course data (D1/D2 as
   inputs), and the §3 adapters it needs for the trial.
4. Evidence = HOSS standalone tests + course regression (§4) on one clone.
   Record exact HOSS and labapp commits, image/disk IDs, disposal of all trial
   resources.
5. Cloud/builds require separate owner authorization; this story authorizes none.

## 7. Gate and rollback (P)

- **Gate:** no `management_stack`, `course_assets`, `course_repository`,
  `gitops_bootstrap` deletion (or replacement of their callers) in labapp until
  a HOSS-backed clone passes the course regression defined by the then-current
  approved labapp course gate (§4 is the reading at the pinned commit), with
  Codex-reviewed evidence on the latest head, and the owner accepts it.
- **Rollback:** the existing roles stay intact and default until the gate
  passes, then are removed in a **separate** labapp PR so `git revert` restores
  them. Images: R0 is the documented public rollback and R1 is selected by
  explicit name (`AGENTS.md` at the pinned commit); the trial never changes
  either, so rollback of the trial = delete the disposable resources and the
  opt-in branch.

## 8. Acceptance criteria → evidence

| Criterion | Evidence |
|---|---|
| Compact parity table: every contract, owner, test; observed facts separated from future contract | §2 (C1–C7, T1–T3a, D1–D7) with Observed (V) vs Appliance equivalent (P) columns; split §3 |
| HOSS direction respected (one VM, Flatcar/k3s; no k3d/3-node/credential requirements) | Direction note, §2 C1/C5/C7/D3/D6, §3 "Never generic" list, §4 |
| Opt-in trial on disposable VLAB, public R1 unchanged | §6 |
| Gate: no role deletion before HOSS clone passes; rollback recorded | §7 |
| Independent review of omissions vs labapp source and course gate | Codex review of this PR; reviewer should diff §2 against the cited files at the pinned commit and against labapp #588. Lead acceptance is separate |
| Read-only, no labapp change | Only `docs/appliance/labapp-consumer-contract.md` changed; labapp read via clone at the pinned commit |

## 9. Unknowns

- U1: `build/releases/r2.yaml` differences; R2 expectations of management.
- U2: How `172.30.0.1:6443` is made reachable from k3d (README says root's
  network integration; no task located in the five roles read). Equivalent for
  a one-node appliance is an **A** item.
- U3: No executable course-regression harness was found in tracked labapp
  source by filename search; the gate is recorded in labapp issue #588 comments
  and an out-of-repo acceptance copy. Whether student-visible checks beyond
  §4 exist is unknown.
- U4: Whether labapp's CI runs anything beyond `ansible-playbook --syntax-check`
  against these roles (`.github/workflows/ci.yml` read to line 60 only).
- U5: Chart-level behavior (e.g. Gitea 10.4.1 values were noted by labapp's own
  README as unvalidated against the genuine archive) is unverified here.
- U6: Which service versions, ports and profile-input schema the one-node
  Flatcar/k3s appliance will use is for #79/#80; the §2 equivalents and owners
  are proposals within the #78 boundary, which this document does not reopen.
