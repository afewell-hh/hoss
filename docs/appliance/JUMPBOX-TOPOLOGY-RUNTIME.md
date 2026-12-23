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
