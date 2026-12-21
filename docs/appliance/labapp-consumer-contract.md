# labapp management behavior → future HOSS consumer contract

Story: #81 (parent epic #78). Read-only research. No labapp source, image, cloud
or course change was made. Everything below is a **mapping**, not an
implementation.

## 0. Source and labels

- Upstream: `afewell-hh/labapp`, branch `main`, commit
  `1e9dc1915d41ad066706cb3dee40497512909c56` ("fix(image): refresh apt indexes
  before unattended upgrade (#606)", 2026-12-18). All paths below are relative to
  that commit and were read from a clean clone.
- Label key used in every table:
  - **V** = verified by reading the cited file at the pinned commit.
  - **P** = proposal for HOSS; not decided, needs #79/#80/#85 acceptance.
  - **U** = unknown / not established by this story.
- Verified means "stated by source". It does **not** mean the behavior was run.
  No labapp playbook, VM or test was executed for this story.
- Release inputs come from `build/releases/r0.yaml`; `r1.yaml` differs (diffed)
  only in course revision (`a072adcf…`), builder zone, Fabric `0.96.4`,
  hhfab `0.43.2` (+ its hashes) and the `labapp_release` label. `r2.yaml` was
  **not** compared (U).

## 1. How labapp assembles the management cluster (V)

`build/ansible/image.yml` runs, in order: `base`, `host`, `vendor_tools`,
`course_assets`, `course_repository`, `management_stack`, `vlab`, `vlab`
(`finalize`), `gitops_bootstrap`, `student_access`, `management_stack`
(`verify`), `seal`. The roles in scope for removal are `management_stack`,
`course_assets`, `course_repository`, `gitops_bootstrap`, the management-facing
half of `student_access`, and `management_stack/tasks/verify.yml`. `vlab`,
`host`, `base`, `vendor_tools`, `seal` stay labapp's (VLAB is a different
consumer boundary; see §5 coupling).

## 2. Parity table

Owner column is a **proposal (P)** except where noted. "Test" names how the
contract would be checked in the HOSS-backed clone; the "today" note says what
labapp checks now (V).

### 2.1 Cluster, ports, persistence, restart

| # | Contract (V) | Source | Owner (P) | Test (P) / labapp today (V) |
|---|---|---|---|---|
| C1 | k3d cluster `k3d-observability`, kube context `k3d-k3d-observability`; 1 server + 2 agents; image `rancher/k3s:v1.30.4-k3s1`; k3d 5.7.4; traefik disabled | `roles/management_stack/tasks/main.yml` asserts; `templates/k3d.yaml.j2`; `r0.yaml` | HOSS (generic) with these as appliance profile inputs | `k3d cluster list`/`kubectl get nodes` = 3 Ready. Today: `kubectl wait node --all` |
| C2 | Host ports → NodePorts: 3000→30300 Grafana, 3001→30001 Gitea, 8080→30080 ArgoCD, 9090→30090 Prometheus, 3100→31000 Loki; API 127.0.0.1:6550; bind 0.0.0.0 in R0 | `k3d.yaml.j2`; `kube-prometheus-stack-runtime.yaml.j2`; `gitea.yaml.j2`; `argo-cd.yaml.j2`; `loki-telemetry.yaml.j2`; `r0.yaml` | HOSS defines mechanism; **labapp owns the port numbers** (course-visible) | Port probe from host + HTTP 200 per service |
| C3 | Loki reachable on 31000 only via extra Service `loki-telemetry` (chart cannot pin nodePort) | `templates/loki-telemetry.yaml.j2`, README | HOSS | `kubectl get svc -n monitoring loki-telemetry`; `GET :3100/loki/api/v1/label/hostname/values` |
| C4 | Charts, namespaces, release names: kube-prometheus-stack 65.2.0 + loki 6.49.0 (`monitoring`), gitea 10.4.1 (`gitea`), argo-cd 7.6.12 (`argocd`, release `argocd`); sha256-pinned; `helm upgrade --install --wait --history-max 3` | `tasks/main.yml`, `tasks/chart.yml`, `r0.yaml` | HOSS owns mechanism; labapp pins versions via profile (P) | `helm list -A` names/versions/namespaces match |
| C5 | Persistence: host dirs `/var/lib/labapp/management-storage/{server-0,agent-0,agent-1}` mounted at `/var/lib/rancher/k3s/storage`; local-path PVCs (Grafana 1Gi, Prometheus 8Gi/7d/6GB, Loki 10Gi, Gitea 20Gi SQLite) | `k3d.yaml.j2`, `kube-prometheus-stack-runtime.yaml.j2`, `loki.yaml.j2`, `gitea.yaml.j2` | HOSS (storage root path is a profile input) | Write marker object, stop/start VM, re-read (see R-tests §4) |
| C6 | Restart: `labapp-management.service` oneshot (`k3d cluster start … --wait`, stop on shutdown; `Requires/After=docker.service`; enabled); role never deletes cluster/storage; refuses config change via `/etc/labapp/management-cluster.sha256` | `files/labapp-management.service`, `tasks/main.yml` | HOSS (unit name is U: other labapp units order after it) | Normal stop/start; nodes Ready; data intact. Unit-active ≠ healthy (README says so) |
| C7 | Root-only kubeconfig `/etc/labapp/management-kubeconfig.yaml` (0600) | `tasks/main.yml` | HOSS provides; path is consumed by labapp roles | Path/mode check |

### 2.2 Telemetry

| # | Contract (V) | Source | Owner (P) | Test |
|---|---|---|---|---|
| T1 | Grafana admin/admin (public course login), image tag 11.2.1; sidecar loads ConfigMaps labelled `grafana_dashboard: "1"` from `monitoring` | `roles/course_assets/templates/kube-prometheus-stack-values.yaml.j2`; `r0.yaml` | Mechanism HOSS; credential values labapp | Login with admin/admin; dashboards listed |
| T2 | Datasources: Prometheus uid `prometheus` (default), Alertmanager uid `alertmanager`, Loki uid `loki` at `http://loki.monitoring.svc.cluster.local:3100`; Prometheus `enableRemoteWriteReceiver: true` | same | HOSS (uids are course-visible: dashboards reference them) | Datasource API uid check; remote-write accepted |
| T3 | Telemetry ingress for VLAB switches: Prometheus remote-write `http://172.30.0.2:9090/api/v1/write`, Loki push `http://172.30.0.2:3100/loki/api/v1/push`; `172.30.0.2/21` is assigned to bridge `hhbr` by the **vlab** role, not by management | `r0.yaml` `observability_targets`; `roles/vlab/templates/labapp-vlab-bridge.j2`, `observability-patch.json.j2` | Address assignment labapp (stays); HOSS must listen on the bind address (0.0.0.0) | Fabric agent series > 0 in Prometheus; Loki `hostname` label non-empty |
| T3a | Pre-seal smoke: `count({__name__=~"fabric_agent_.*"})>0`, Loki hostname labels>0 (required); Argo `Synced` (advisory). Writes `/var/lib/labapp/build-checks/*.json` | `roles/management_stack/tasks/verify.yml` | Stays labapp (build-time gate) but is reusable as the HOSS smoke (P) | Same queries |

### 2.3 Course-only seed, history, dashboards (not generic)

| # | Contract (V) | Source | Owner (P) | Test |
|---|---|---|---|---|
| D1 | Six dashboards, exact uid → title: `ab831ceb-cf5c-474a-b7e9-83dcd075c218` Hedgehog Fabric; `f8a648b9-5510-49ca-9273-952ba6169b7v` Hedgehog Fabric Platform Stats; `a5e5b12d-b340-4753-8f83-af8d54304822` Hedgehog Switch Interface Counters; `c42a51e5-86a8-42a0-b1c9-d1304ae655bv` Hedgehog Fabric Logs; `fb08315c-cabb-4da7-9db9-2e17278f1781` Hedgehog Switch Critical Resources; `rYdddlPWv` Hedgehog mod of Node Exporter Full. Each file sha256-pinned in the release. Rendered as ConfigMaps `labapp-dashboard-<uid lower>` in `monitoring`, field manager `labapp-course` | `build/releases/r0.yaml` `course.dashboards`; `roles/course_assets/{tasks,templates}`; `files/dashboards/README.md` (adaptations: Syslog Errors hostname filter, `maxDataPoints: 100` BGP panels) | **labapp** (course content). HOSS only provides the dashboard-loading hook (generic sidecar label) | Grafana API: uid+title present; file sha256 equals release record |
| D2 | Teaching repo seed: bare bundle `hedgehog-config-sanitized.bundle` (sha256 `e5e735e2…79c2`), 11 commits, tip `1deb7a2030e02c12b536605430f11422358ed12b`, branch `main`, original commit metadata kept (credentials redacted as `<redacted>`) | `roles/course_repository/{tasks,files}`, `commit-map.tsv` | **labapp** (course history). HOSS must publish it without rewriting commits (P) | `git log` in Gitea repo: 11 commits, same tip/hashes; authors/dates preserved |
| D3 | Gitea identity: org `student` (public), repo `hedgehog-config` (public, default `main`), admin/user `student01` password `hedgehog123` email `student01@labapp.local`; seed pushed without force; existing different `main` is **refused, never overwritten** | `roles/gitops_bootstrap/tasks/main.yml`, `templates/gitea.yaml.j2`, `r0.yaml` | Seeding mechanism & no-overwrite rule: HOSS (generic); names/credentials: labapp | API checks + re-run bootstrap on student-modified repo leaves it untouched |
| D4 | ArgoCD `Application` `hedgehog-config`, ns `argocd`, repo `http://gitea-http.gitea.svc.cluster.local:3000/student/hedgehog-config.git`, rev `main`, path `active`, recurse, automated prune+selfHeal (true in R0), retry 5; destination `https://172.30.0.1:6443` ns `default` | `templates/application.yaml.j2`, `r0.yaml` `course.gitops` | Mechanism HOSS; this specific Application labapp | `kubectl get application hedgehog-config`; sync status; prune after a Git revert (course rule) |
| D5 | Cluster Secret `cluster-hedgehog-vlab` (name `hedgehog-vlab`, server `https://172.30.0.1:6443`, TLS verified, needs CA + token or cert/key; no exec plugins); VLAB kubeconfig read from `/home/ubuntu/hhfab/vlab/kubeconfig` | `templates/cluster-secret.yaml.j2`, `tasks/argocd.yml`, `image.yml` var | HOSS consumes a VLAB-connection input (P); the VLAB kubeconfig is produced by labapp `vlab` | Secret labels `argocd.argoproj.io/secret-type: cluster`; Argo reaches VLAB |
| D6 | Student ArgoCD CLI: `argocd` 2.12.6 logged in as `ubuntu` to `localhost:8080 --plaintext` using the deployed `argocd-initial-admin-secret`; config `/home/ubuntu/.config/argocd/config` 0600; session duration 2160h; refreshed each boot by `labapp-student-session.service` (After `labapp-management.service`) | `tasks/student-session.yml`; `roles/student_access/files/*`; `argo-cd.yaml.j2` | Split: HOSS must keep initial-admin-secret contract and `argocd-server` rollout; the `ubuntu` login/unit is labapp (student-visible, user-specific) | `argocd app list` as `ubuntu` after reboot, no manual login |
| D7 | Student kubeconfig `/home/ubuntu/.kube/config` 0600 with contexts **`vlab`** (current) and **`emc`** (= `k3d-k3d-observability`) | `roles/student_access/tasks/main.yml` | labapp (merges a HOSS-provided management context, P) | `kubectl config get-contexts`; `kubectl --context emc get nodes` |

## 3. Generic vs course-only split (P, from §2)

- **Generic HOSS** (any HOSS appliance needs it): C1–C7 mechanism, T2/T3 receivers,
  Loki extra Service, chart pinning/checksum verification, config-hash
  "refuse silent reconfiguration", Gitea bootstrap + non-overwrite seeding,
  Argo Application/cluster-Secret rendering from inputs, restart ordering.
- **Course-only, stays labapp** (input data to HOSS, never baked into HOSS):
  dashboards D1, teaching history D2, `student/hedgehog-config` and
  `student01`/`admin` credentials, Application name/path/prune/selfHeal choices,
  `ubuntu` student session and kubeconfig `vlab`/`emc` aliases, `172.30.0.x` VLAB
  addressing, hhfab/VLAB itself.

## 4. Restart and persistence tests the HOSS-backed clone must pass (P)

Derived from the approved R0 gate rules in labapp #588 comment 6821190922 and
owner approval 6821462316 (V that these comments exist and say this; the live
harness/course copy is held outside this repo, see U3):

1. Run the student exercises once; perform **one** normal stop/start.
2. After restart: all §2.1 ports respond; `argocd app` and `kubectl` work as
   `ubuntu` with no re-login; fresh telemetry arrives (T3); persisted objects
   (Git commits incl. the student's own, Argo Application, Grafana state) keep
   identity and spec.
3. Course Git-revert rollback exercise: create a VPC via Git, observe sync,
   `git revert`, push, observe pruning (requires D4 prune=true).

## 5. Cross-role coupling labapp must keep or re-express (V)

- `172.30.0.2` (T3) is set by `vlab` helper on `hhbr`; HOSS bind/receive must
  already be up when switches start pushing.
- Argo destination `172.30.0.1:6443` (D4/D5) is the VLAB VIP; "Root's network
  integration must make it reachable from k3d" (`gitops_bootstrap/README.md`) —
  how that reachability is created is **U**.
- `labapp-student-session.service` hard-depends on `labapp-management.service`
  by name (D6). A HOSS unit with a different name breaks ordering unless labapp
  changes (P: HOSS exposes a stable alias or target).
- `seal` stops `labapp-management.service` before capture; HOSS must offer an
  equivalent quiesce hook (P).

## 6. Opt-in integration trial (P) — leaves the public R1 course image unchanged

1. Disposable VLAB only: a new, separately named, unpublished candidate image
   or throwaway VM/builder. Do not retag, re-family, publish or modify R0/R1 or
   their build records, and do not run against production fabrics.
2. Opt-in switch is explicit and off by default (P): a new release file
   (e.g. `r-hoss-trial.yaml`) or a labapp variable selecting "HOSS management
   provider" in a **branch/clone** of labapp. The current `management_stack`
   path remains the default and is untouched.
3. HOSS supplies the management layer from a profile built from §2; labapp
   continues to supply VLAB, `student_access`, course data (D1/D2 as inputs).
4. Evidence = §2 tests + §4 regression on one clone. Record exact HOSS and
   labapp commits, image/disk IDs, disposal of all trial resources.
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
| Compact parity table: every contract, owner, test | §2 (C1–C7, T1–T3a, D1–D7), owner/test columns; split §3 |
| Opt-in trial on disposable VLAB, public R1 unchanged | §6 |
| Gate: no role deletion before HOSS clone passes; rollback recorded | §7 |
| Independent review of omissions vs labapp source and course gate | **Pending**: to be done by Codex review of this PR; reviewer should diff §2 against the cited files at the pinned commit and against labapp #588 |
| Read-only, no labapp change | Only `docs/appliance/labapp-consumer-contract.md` added; labapp read via clone at the pinned commit |

## 9. Unknowns

- U1: `build/releases/r2.yaml` differences; R2 expectations of management.
- U2: How `172.30.0.1:6443` is made reachable from k3d (README says root's
  network integration; no task located in the five roles read).
- U3: No executable course-regression harness was found in tracked labapp
  source by filename search; the gate is recorded in labapp issue #588 comments
  and an out-of-repo acceptance copy. Whether student-visible checks beyond
  §4 exist is unknown.
- U4: Whether labapp's CI runs anything beyond `ansible-playbook --syntax-check`
  against these roles (`.github/workflows/ci.yml` read to line 60 only).
- U5: Chart-level behavior (e.g. Gitea 10.4.1 values were noted by labapp's own
  README as unvalidated against the genuine archive) is unverified here.
- U6: Whether #79/#80 will accept HOSS owning a k3d-based management cluster at
  all; owner assignments in §2 are proposals pending that.
