# ADR: HOSS appliance installer contract and first-release boundaries

- Status: **Proposed** (research story #79, parent epic #78). Not accepted until reviewed and merged.
- Scope: documentation only. No runtime code, no change to the released Demon app pack, `hossctl`, or any existing behavior.
- Companion file: [`installer-contract.example.yaml`](installer-contract.example.yaml) (redacted example config).

Labels used throughout: **[V]** verified by reading source at a cited revision; **[P]** proposal/decision made by this ADR; **[U]** unknown, must be resolved by a named later story.

## 1. Sources and revisions

All external repositories were read only; nothing was built, run, or downloaded beyond source files.

| Repo | Revision | License | Note |
|---|---|---|---|
| `githedgehog/fabricator` | `aa61846da7f2ff87d9b0010792bef6de0dfda349` (default branch `master` at research time; latest release tag `v0.52.3`) | Apache-2.0 (`LICENSE`; sampled source files carry `SPDX-License-Identifier: Apache-2.0`) [V] | Paths below are relative to that commit. Line numbers are from that commit. |
| `afewell-hh/labapp` | `1e9dc1915d41ad066706cb3dee40497512909c56` (`main`) | GitHub reports `NOASSERTION` ("Other") [V]; actual terms **[U]** | Same owner as HOSS, so reuse is an owner decision, not a third-party license question. |

## 2. Decision summary

1. **Name:** the appliance builder CLI is **`hossfab`** [P]. `hossctl` remains exclusively the Demon app-pack CLI [V: `hossctl/` exists at repo root]. The appliance, the ISO and the config kind use the `hoss-appliance` / `hossfab` names; nothing is added to `hossctl`.
2. **Do not call `hhfab build`.** It cannot produce a HOSS appliance and would violate the no-secrets-in-ISO rule (§4). HOSS owns its own small builder and re-uses *ideas* and a few Apache-2.0 patterns (§5).
3. **Commands:** `hossfab init`, `hossfab validate`, `hossfab build` (+ `--version`) only [P]. Everything else is out of scope for the first slice.
4. **One ISO, no secrets.** The ISO is a public, reproducible artifact. All identity (admin password hash, SSH keys, join/registry tokens, any external-service credentials) is supplied at install time through a separate **seed** volume (§7) or generated on the node at first boot. [P]
5. **First vertical slice (#78) = two stories, complete only after BOTH:** [P]
   - **#82** proves the offline Flatcar/k3s appliance node installs, reaches `Ready` and survives reboot. Its proof uses a **root-only local console** (serial/VGA). That console is explicitly **not** jumpbox acceptance.
   - **#83** then provides the **isolated, nonprivileged, containerized jumpbox** on the same appliance VM, with onboarding, revocation, per-operator identity and the `hoss` kubectl context (§8a).
   - There is **no interim jumpbox in #82**: no host-account jumpbox, no shared static token, nothing to replace later.
   - Single disk; GitOps/telemetry services `none` (hooks reserved, §9).
6. **Legacy Demon app pack / runtime is deferred entirely.** The first builder supports **no Demon runtime**. `app_pack.mode` accepts only `none`; `bundled` (or anything else) is rejected by `validate` with exit 3 ("not supported in this release"). The builder never copies an `AppPack` CR or app-pack images into k3s. A separately scoped legacy-integration story owns that. The released v0.2.0 app pack and `hossctl` keep working through their existing path, untouched by this ADR. [P]

## 3. Verified facts about upstream Fabricator (`hhfab build`)

All [V] at `aa61846`.

- `hhfab build` → `pkg/hhfab/cmdbuild.go:32` `Build()` → `load(...)` of a hydrated Fabricator workdir, then for each `Controls` entry a `recipe.ControlInstallBuilder{...}.Build()` (`cmdbuild.go:171-190`; `BuildControls` gate at :171). Modes are `manual|usb|iso` (`pkg/fab/recipe/build.go:67-73`); hardware control nodes default to ISO (`cmdbuild.go:43`).
- The build input is a Fabric API config: `Fabricator`, `ControlNode`, `FabNode` objects plus wiring "include" objects (`control_build.go:179-196`, `apiutil.PrintFab`, `PrintInclude`). A control node must have a `Dummy.IP` that is a /31, or the build errors (`control_build.go:250-256`). Non-gateway `FabNode` roles are rejected (`cmdbuild.go:107-110`).
- Fixed payload, not configurable per appliance: k3s, toolbox, k9s, zot, flatcar-update, cert-manager, bash-completion, `hhfctl`, `hhfabctl` (`control_build.go:89-216`), and in airgap mode the OCI set `flatcar, certmanager, zot, reloader, fabric, ntp, controlproxy, f8r, alloy` (+ `gateway`) (`control_build.go:53-64`, `build.go:41-56`). That is Hedgehog Fabric control-node behavior, which HOSS must not inherit.
- ISO assembly uses `go-diskfs` (`build.go:16-21`), root image pulled from OCI ref `fabricator/control-usb-root` at pinned version `v4757.2.6-hh1` (`build.go:45,85`; `versions.go:75`), volume label `HH-MEDIA` (`build.go:312,331,413`), El Torito EFI boot only (`build.go:411-425` (EFI entry at :418-420)). The installer embeds a prebuilt `hhfab-recipe` binary (`build.go:163`).
- Install path on the live ISO: Butane `flatcar-install.service` runs `hhfab-flatcar-install` (`pkg/fab/recipe/flatcar/os_install_butane.yaml`); `os_install.go:151-205` runs `flatcar-install -i <ignition> -d <disk> -f <image>` (after **patching `/usr/bin/flatcar-install` by removing a line**, `os_install.go:163-177`, flagged `TODO` upstream), then `sgdisk` deletes partition 9 and recreates it as the largest partition (`os_install.go:193-199`) for state.
- k3s is installed offline: `INSTALL_K3S_SKIP_DOWNLOAD=true`, `--disable=servicelb,traefik` (`control_install.go:207-218`), with the airgap image tarball and charts copied into k3s dirs (`control_install.go:140-170`).
- **Secrets are baked in at build time** (the decisive fact for §4):
  - Ignition/Butane gets `password_hash` and `ssh_authorized_keys` from the build config (`control_build.go:273-274`, `control_butane.tmpl.yaml:7-10`).
  - The whole `fab.yaml` is written into the installer payload and ISO (`control_build.go:179-196`), and k3s is started with `K3S_TOKEN=<Config.Control.JoinToken>` read from that config (`control_install.go:218`). `pkg/fab/initconfig.go` can save a join token into the config (`initconfig.go:49-50,78-97`) and has a dev default password hash and SSH key baked into source (`pkg/fab/initconfig.go:27-28,69-74`).
  - Registry/zot credentials are generated at install (`control_install.go:98-99`, `RegUsers`), i.e. at runtime, which is the pattern HOSS should copy.
- Upstream version pins at this revision (`pkg/fab/versions.go`): `Release = "26.06.0"` (:20), Flatcar `v4757.2.6` (:76), k3s `v1.37.3-k3s1` (:53), zot `v2.1.21`, cert-manager `v1.21.3`.

### Is direct use of `hhfab build` possible?

**No, not for this product.** Evidence:

| Blocker | Source |
|---|---|
| Requires a Fabric control-node model (/31 dummy IP, mgmt/external interfaces, wiring includes); a single VM with none of that fails validation. | `control_build.go:250-256`, `control_butane.tmpl.yaml`, `cmdbuild.go:107-110` |
| Payload is the Fabric control plane (fabric, ntp, control-proxy, f8r, zot, alloy, gateway); no hook found to substitute the HOSS app pack [inferred from source; `hhfab` was not executed]. | `control_build.go:53-64,89-216` (plus `build.go:41-56`) |
| Bakes password hash, SSH keys and join token into ISO. Violates the no-secrets requirement. | `control_build.go:273-274`, `control_install.go:218`, `pkg/fab/initconfig.go:49-97` |
| Root image is a Hedgehog-published OCI artifact; version/availability are upstream-controlled. | `build.go:45,255`, `versions.go:75` |
| Result is a Fabric control node, which the issue says HOSS must not inherit. | issue #79 body |

`hhfab` may still be invoked *separately* where it already is (VLAB/Demon flows in this repo: `Dockerfile.tools.hhfab`, `hhfab-env`). That is unchanged and out of scope. **[U]** I did not execute `hhfab`; the conclusion rests on source reading only.

## 4. What HOSS can reuse vs. must own

```
                  ┌────────────────────────── HOSS-owned ──────────────────────────┐
 hossfab.yaml ──► │ hossfab (init/validate/build)  ──►  hoss-appliance-<v>.iso      │
 (no secrets)     │   • schema + secret lint             + hoss-appliance-<v>.manifest.json
                  │   • artifact fetch/verify (digest)   │
                  │   • ISO assembly                     ▼
                  │                         ISO payload (all public):
                  │                          Flatcar live+image, base Ignition (no identity),
                  │                          hoss-install (installer), k3s + airgap imgs,
                  │                          [#83] jumpbox container image (digest-pinned; no secrets)
                  │                          (no Demon runtime / app pack in this release)
                  └───────────────────────────────┬────────────────────────────────┘
        install time (QEMU VM)                    ▼
   seed volume (HOSS-SEED FAT vol) ──► hoss-install ──► per-node Ignition ──► Flatcar on disk
   (admin hash/keys; operator-held)            generates k3s token on node; state on HOSS-STATE partition
   #82 proof: root-only local console ──► node Ready, survives reboot   (NOT jumpbox acceptance)
   #83: operator ──ssh (per-operator key)──► jumpbox CONTAINER (nonroot, isolated) ──kubectl --context hoss
        (per-operator identity)               ──► k3s API (same VM, per-operator SA, read-only RBAC)

 Reused under Apache-2.0 (attribution + NOTICE, modifications marked):   Reuse as ideas only (clean-room):
   • go-diskfs ISO9660/El Torito assembly pattern  (build.go)             • live-ISO → flatcar-install → state partition flow
   • offline k3s install flags (control_install.go)                       • content-hash for reproducible rebuild skip
   • Butane→Ignition translate approach (butaneutil)                      • OCI/ORAS artifact download + cache (artificer)
 Must NOT reuse:  Fabric API types, control_butane template (nftables, dummy/mgmt/VIP), recipe payload list,
                  fab.yaml/JoinToken/PasswordHash plumbing, dev default hash/key, `hhfab-recipe`, USB-root OCI image.
 Possibly from labapp (owner decision, license [U]):  chart-pin/verify patterns, "refuse silent reconfiguration" checks.
```

Apache-2.0 obligations if any file is copied [V from LICENSE]: keep license text and per-file notices, state changes, carry a `NOTICE` entry. Importing `go.githedgehog.com/fabricator` as a Go module is **not** recommended: it drags in Fabric API types and upstream version coupling [P].

### Labapp comparison (read at `1e9dc19`)

| labapp piece | What it does [V] | HOSS stance [P] |
|---|---|---|
| `build/ansible/roles/management_stack` | k3d cluster `k3d-observability` on Ubuntu 24.04; verifies pinned charts `argo-cd, gitea, kube-prometheus-stack, loki`; refuses to adopt/reconfigure an existing cluster | Not in first slice. Reuse the verify-pins and refuse-reconfigure *ideas*. Different base (Flatcar+k3s vs Ubuntu+k3d). |
| `roles/gitops_bootstrap` | Seeds Gitea org/repo; **takes `release.services.gitops.password` as an input** and pushes with a temporary askpass | Not in first slice. Shows why credentials must be runtime inputs, never build inputs. |
| `roles/student_access` | per-boot Argo session refresh, kubeconfig merge | Out of scope. |

## 5. CLI and config contract

Single input file `hossfab.yaml` ([example](installer-contract.example.yaml)); schema `apiVersion: hossfab.hoss.dev/v1alpha1`, `kind: ApplianceBuild` [P].

| Command | Behavior | Exit codes |
|---|---|---|
| `hossfab init [--dir D]` | Writes a redacted skeleton `hossfab.yaml` with placeholders and refuses to overwrite an existing file. Makes no network calls. | 0 ok; 2 would overwrite / bad args |
| `hossfab validate -f hossfab.yaml` | Pure local check: schema, exact version pins (no floating tags), digest present for every artifact, secret lint (§6), `services.*.mode` ∈ supported set, `app_pack.mode == none` (`bundled` → exit 3), `jumpbox.mode == none` until #83 lands (`container` → exit 3 before then; see §8a), cache completeness when `offline: true`. Never fetches. | 0 valid; 3 invalid (all errors listed, one per line, `path: message`); 4 secret detected |
| `hossfab build -f hossfab.yaml` | Runs `validate`, resolves artifacts from cache (fetches only if `offline: false`), verifies sha256, assembles ISO, writes manifest, runs post-build ISO scan (§6). Atomic: writes to a temp dir and renames; partial output is never left under the final name. | 0 ok; 3 invalid config; 5 artifact missing/digest mismatch; 6 ISO scan found a secret (output deleted); 7 assembly failure |

Error behavior [P]: fail closed, no partial ISO, errors name the config path and the offending artifact, no secret value is ever echoed (only the key path and a rule id).

### Artifact manifest (`hoss-appliance-<v>.manifest.json`) [P]

Fields: `schema`, `appliance_version`, `built_from.config_sha256`, `built_from.hossfab_version`, `built_from.source_commit`, `built_from.build_host`, `built_from.built_at`, `versions{flatcar,k3s}`, `artifacts[{name,source,sha256,size,path_in_iso}]`, `iso{sha256,size,volume_label}`, `scan{rules_version,result}`, `secrets_in_iso: false` (asserted by the scan, not by trust). Published next to the ISO; also embedded at `/hoss/manifest.json` inside it (the embedded copy omits `iso.sha256`, which cannot be self-referential).

### Authenticity of the ISO (signing and verification before boot) [P]

Source-artifact digests and the manifest's `iso.sha256` do not authenticate the ISO when the manifest is published beside it: both can be replaced together. The installer runs privileged code that consumes the seed and writes the disk, so the ISO must be authenticated **before it is booted**.

- **Public release artifacts** (ISO and manifest) are signed with established **Cosign** (`cosign sign-blob --bundle`), keyless via GitHub Actions OIDC, consistent with current repo practice: `.github/workflows/app-pack-build.yml` signs with `cosign sign-blob --yes ... --bundle` and verifies with `cosign verify-blob --bundle --certificate-identity-regexp ... --certificate-oidc-issuer=https://token.actions.githubusercontent.com`; keyless signing also appears in `digest-rotate.yml`. Each of ISO and manifest gets a `.bundle`.
- **Verification before boot** (operator, trusted machine): `cosign verify-blob <iso> --bundle <iso>.bundle --certificate-identity <trusted HOSS release workflow identity> --certificate-oidc-issuer https://token.actions.githubusercontent.com`; same for the manifest; then `sha256sum <iso>` must equal the verified manifest's `iso.sha256`. Boot only on success. The trusted identity is an **explicit exact value** published in HOSS docs and pinned by the operator. The existing `^https://github.com/afewell-hh/.+@` regexp is broader than needed (any workflow in any repo of the owner); #87 should narrow it to the release workflow path and ref **[P]**. Bad signature, wrong identity, digest mismatch or missing bundle → do not boot.
- **No custom cryptography; no key material in Git or the ISO.** Keyless signing has no long-lived key. If #87 picks a key-based Cosign key instead, only the public key is distributed and the private key stays in the CI secret store, never in Git, the ISO, the seed or `hossfab.yaml`. The ISO cannot be its own trust root.
- **Ownership:** release CI signing, bundle publication and distribution proof belong to **#87**. `hossfab` does not sign or verify in v1 (still `init`/`validate`/`build` only); it records provenance in the manifest.
- **#82 unpublished test artifacts** (local or controlled-host build) are **not signed releases** and must not be described as such. They carry recorded trusted build provenance (build host, source commit SHA, `hossfab` version, `config_sha256`, ISO sha256, build time) in the evidence and manifest `built_from` fields, and the ISO sha256 is re-checked on the boot host before use (T11a). Secure Boot signing remains out of scope (§11).

## 6. No secrets in the ISO (requirement and enforcement) [P]

**Rule:** nothing that grants access (password or hash, private key, token, registry or external-service credential, kubeconfig, join token) may be present in the build config, the build cache output, or the ISO. Public SSH keys are deliberately not baked either (a public key is not a secret, but excluding it keeps one shareable ISO for every operator and keeps the lint simple: `ssh-*` values are rejected in `hossfab.yaml`).

Enforcement, defense in depth:
1. **Schema:** no field exists for secret values. Unknown keys are errors.
2. **Config lint:** reject keys matching `(?i)(password|passwd|secret|token|private_?key|credential)` unless the key name ends in `_ref`/`_seed_key` and the value is a seed key name, **or** the full path is one of the fixed policy fields `identity.secrets_in_iso` (value must be exactly `forbidden`; any other value is exit 3) and, in the manifest, `secrets_in_iso` (value must be boolean `false`). These are exact-path allow-list entries, not a pattern, so a `secrets_in_iso` key anywhere else is still rejected, and the value rules still apply to them; reject values matching `\$[156y]\$`, `-----BEGIN .*PRIVATE KEY`, `ssh-(rsa|ed25519) ` , high-entropy strings ≥ 32 chars outside `sha256` fields. **Digest-qualified OCI references are exempt from the entropy rule in config lint too** (same as the post-build scan): only the exact grammar `<registry>/<repo>[:<tag>]@sha256:<64 lowercase hex>` in an artifact `source`, where the suffix matches `@sha256:[0-9a-f]{64}$`. The exemption covers only that digest suffix; the rest of the value is still linted. A `sha256:` string of any other length or alphabet (63 or 65 hex, uppercase, mid-string, a second `@sha256:`) is not exempt and falls to the entropy rule (exit 4), and a key matching the secret-key regex is never rescued by a digest-shaped value.
3. **Post-build scan:** unpack the finished ISO **recursively** (ISO, squashfs/Flatcar image, tarballs, OCI layers, embedded Ignition); anything that cannot be unpacked is a failure, not a pass. Digest strings (`sha256` fields, `@sha256:` refs) are allow-listed from the entropy rule. Apply the same patterns (with the same two exact-path policy-field exemptions, so the embedded `/hoss/manifest.json` and config copy pass) plus known upstream dev values (`pkg/fab/initconfig.go:27-28`). Any hit → exit 6 and delete output. **Limitation:** pattern scans catch common forms only; artifacts from third parties (k3s airgap tarball, #83 jumpbox image) are digest-pinned but not content-audited.
4. **Two distinct test families** (they answer different questions and must not be merged):
   - **Exclusion tests (expected: build succeeds, canary absent).** Plant canaries in the host environment (env vars, `~/.ssh`, shell history) and in files outside the declared inputs. A correct builder never reads them, so the build must exit **0**, the scan must report `clean`, and a search of the unpacked ISO for each canary must find nothing. Failure = the builder leaked ambient data.
   - **Scanner negative controls (expected: exit 6).** Build from deliberately contaminated **payload fixtures** whose canary is inside content that does reach the ISO (a fixture payload file, a tarball layer, a nested archive, an embedded Ignition snippet), with each fixture's real sha256 recorded in `hossfab.yaml` so validation and the digest check (exit 5) pass and the scanner is the only gate that can fire. Expected exit **6**, output deleted, canary not printed. A fixture whose digest does *not* match is the separate T9 case (exit 5) and is not scanner evidence. Include one fixture the scanner cannot unpack (expected: exit 6, fail-closed).
   - A "different seeds → identical ISO" test is *not* used: the build never reads the seed, so it cannot fail. Determinism is claimed only as *content-identical manifest* until timestamps/UUIDs are pinned (`SOURCE_DATE_EPOCH`, fixed volume ids) **[U]**.

## 7. First-boot identity flow [P]

Resolves the "first-boot identity" decision. No secret exists before step 2.

1. Operator creates the **seed** (a tiny FAT volume labelled `HOSS-SEED` holding exactly one file `seed.yaml`, max 64 KiB; the **only** v1 channel, for QEMU attached as a second `-drive`). Required: `admin.password_hash` (`$6$` crypt) and ≥1 `admin.ssh_authorized_keys`. Optional: `hostname`, static `network`, future `gitops/telemetry` credentials. The seed stays with the operator; it is never uploaded or committed.
   **Seed authentication (first manual-console slice) [P]:** after writing `seed.yaml`, the operator computes `sha256sum seed.yaml` on the **trusted preparation machine** and retains that digest there, independent of the seed volume. Label, filename, size cap and SSH key fingerprints are **not** authentication: a swapped volume can keep the same SSH keys and change `admin.password_hash` or `network`.
2. Boot the ISO. `hoss-install` (Flatcar live, systemd unit analogous to upstream `flatcar-install.service`) locates the seed by label, requires exactly that filename and size limit, reads the **entire raw `seed.yaml` bytes** once into memory/tmpfs, computes SHA-256 over them, and prompts on the **trusted installer console** for the expected digest, which the operator types or pastes from the preparation machine. It proceeds only on exact match; the verified bytes (not a re-read of the volume) are then parsed, so there is no check/use gap. It also prints SSH key fingerprints as information only. **Before verification nothing is written to any disk and nothing is turned into Ignition.** Mismatch, empty or missing input → refuse, print the reason (never seed contents), exit non-zero. The expected digest is **never** read from the seed volume or any medium the same party can replace (no `seed.yaml.sha256` on the seed), and there is no custom crypto: only SHA-256 compared over a channel the operator already trusts. Unattended installs (digest delivered out-of-band, or a signed seed) are out of scope for v1 **[U]**. **No seed → install refuses, prints the exact reason on the console and exits non-zero; it never installs with a default or empty credential.**
3. `hoss-install` validates the seed, generates a per-node Ignition (base secret-free Ignition + user, keys, hostname, network), runs `flatcar-install -i`, creates the state partition, and lets k3s auto-generate its own server token on the node (a single server needs no operator token; k3s stores it under its data dir, mode 0600). Upstream instead takes the token from the build config (`control_install.go:218`).
4. Reboot into disk; remove the seed medium. Credentials live only on the node's disk in root-protected locations (`/usr/share/oem/config.ign` written mode 0600; the password hash also in `/etc/shadow`, which Ignition's user creation writes; k3s data), which is runtime state and not part of the ISO. `hoss-install` never logs seed contents and removes temp copies; seed-derived data must not appear in journal/serial evidence attached to #82.

Password hash format: upstream rejects anything not `$5$` (`pkg/fab/initconfig.go:88-90`); v1 requires `$6$` and #82 confirms it works on the pinned Flatcar.

Residual risks [U]: the installed Ignition on disk contains the password hash (acceptable: same trust boundary as `/etc/shadow`); seed media must be physically handled by the operator; the digest check is only as trustworthy as the operator's preparation machine and the console it is typed on; interactive console entry as a fallback is deliberately **not** in v1 to keep the contract small.

## 8. Platform decisions [P]

| Item | Decision | Basis |
|---|---|---|
| Base OS | Flatcar Container Linux, **candidate** stable `v4757.2.6` | Upstream pin `versions.go:76`. **Unverified candidate**: no artifact has been fetched or checked. #82 verifies existence, signature and digest before any pin is final; if absent, #82 reports blocked and does not invent or substitute an artifact. |
| Kubernetes | k3s, **candidate** `v1.37.3-k3s1`, single server, `--disable=servicelb,traefik` | Upstream pin `versions.go:53`, flags `control_install.go:213`. **Unverified candidate**; tag existence/format not verified (see §13 #5). Same rule as above. Pins live only in `hossfab.yaml`. |
| Storage | Single disk. Flatcar root as shipped; partition 9 recreated as largest, label `HOSS-STATE`, ext4, mounted at `/var/lib/hoss` with k3s data dir and local-path provisioner on it. Min 40 GiB state. | Mirrors `os_install.go:193-199`. Multi-disk/Longhorn/ZFS out of scope. |
| Airgap | ISO carries k3s binary and k3s airgap images tarball (plus, from #83, the digest-pinned jumpbox image), all digest-listed in the manifest; node needs no network to reach Ready. Auto-import via k3s `agent/images/`. | `control_install.go:140-170` pattern |
| App pack / Demon runtime | **Deferred.** Not bundled, not installed. `app_pack.mode` accepts only `none`; `bundled` is rejected (exit 3) rather than copying an `AppPack` CR into k3s (`app-pack/app-pack.yaml` is a `demon.io/v1` `AppPack`, not Kubernetes workloads, and needs a Demon instance). The released v0.2.0 pack and `hossctl` keep their existing path unchanged. A separately scoped legacy-integration story owns any bundling. | Lead decision on #79; Codex finding on `3bc112d` |
| Network | DHCP default; static via seed. No Fabric mgmt/dummy/VIP networking. | §3 |
| Arch / boot | x86_64, UEFI only (matches El Torito EFI-only upstream, `build.go:411-425` (EFI entry at :418-420)). | |

## 8a. Jumpbox, identity and `hoss` context contract (owned by #83) [P]

Architecture-level only; details remain subject to #80 synthesis and are finalized in #83. **Boundaries (lead decision):** #82 proves node boot/Ready/reboot using a **root-only local console**, which is explicitly *not* jumpbox acceptance. **#83** delivers the jumpbox. There is **no temporary host-account or shared-static-token jumpbox** in #82, so nothing is replaced later and no approval question about one remains. The first vertical slice is complete only after both #82 and #83.

#83 contract (what #83 must satisfy; mechanism choices stay with #83):

- **Container, on the appliance VM:** the jumpbox is a container on the one appliance VM (not a separate host/VM, no external-machine `scp`). Runtime (k3s-managed pod vs Flatcar-native container) is decided in #83 **[U]**. Requirements: non-root UID, no privileged mode, no added capabilities, read-only root filesystem, no `hostPath`/host network/host PID, no container-runtime socket, no access to the host's `/etc/rancher/k3s/k3s.yaml` or admin credentials, image digest-pinned and carried in the ISO (no secrets in it).
- **Network isolation:** operators reach only the jumpbox's own SSH endpoint (a port distinct from the host admin sshd). The container's egress is limited to the local k3s API server; no other egress, no access to other pods or the node's other services (enforced, e.g., by network policy or equivalent; mechanism #83 **[U]**).
- **Per-operator identity:** each operator has their own SSH public key and their own Kubernetes identity (e.g. per-operator ServiceAccount or short-lived credential) bound by RBAC to least privilege (initially `get,list,watch` on `nodes`). No shared account or shared token. Public keys and tokens are supplied or generated at runtime by onboarding; none is in the ISO, `hossfab.yaml` or the build output. Credentials are never logged.
- **`hoss` context:** inside the jumpbox each operator's kubeconfig has context `hoss` pointing at the in-VM API server, mode 0600, owned by that operator's jumpbox user.
- **Onboarding / revocation:** onboarding adds an operator (key + identity) without rebuilding the ISO; revocation removes the key and invalidates the Kubernetes credential and terminates that operator's live sessions, without affecting other operators. Bound for effect **[U]**, set by #83.
- **Host admin path:** the seed's `admin.*` identity is for the root-only console/maintenance and is not reachable from, or shared with, the jumpbox.

Acceptance tests for #83 (architecture level; **not executed**, exact commands written in #83; `J` = jumpbox):

| # | Check | Expected |
|---|---|---|
| J1 | `ssh -p <jumpbox-port> -i <opA-key> opA@<node> 'id -u; kubectl --context hoss get nodes'` (operator host is only the SSH client) | UID ≠ 0; one node `Ready` |
| J2 | Same as J1 for operator B with B's key; compare identities (`kubectl auth whoami`) | different identities; neither can use the other's key or credential |
| J3 | Negatives: unknown key; password login; `kubectl --context hoss --token=wrong get nodes`; `get secrets -A`; `sudo -n true`; read `k3s.yaml`; reach container runtime socket | rejected / `Unauthorized` / `Forbidden` / permission denied / absent |
| J4 | From inside the jumpbox: connect to an external address and to a non-API node/pod service | fails (egress limited to the API server) |
| J5 | Revoke operator A (remove key + credential); A retries J1 with and without a still-open session; B repeats J1 | A refused and A's session ended; A's old token → `Unauthorized`; B unaffected |
| J6 | Reboot, then hard power-off/start; repeat J1, J3 and J5 outcomes | same results; revoked operator stays revoked; onboarded operator remains |
| J7 | Scan ISO and manifest for operator keys/tokens | none present (§6) |

The #83 acceptance remains blocked if #82 has not shown a Ready, reboot-surviving node.

## 9. Selecting existing GitOps/telemetry services later [P]

`services.gitops.mode` and `services.telemetry.mode` ∈ `none | external`. v1 accepts only `none`; `validate` rejects other values with a clear "not supported in this release" error, so the schema is stable when they are enabled. `external` carries a non-secret endpoint in `hossfab.yaml` and a `credential_seed_key` naming a key in the seed; credentials arrive only via the seed (§7). A bundled mode (labapp-style Gitea/Argo/Prometheus) is deliberately not designed here.

## 10. Offline QEMU boot/reboot test plan (to be executed in #82; nothing run in #79)

Host: Linux x86_64 with KVM, `qemu-system-x86_64`, OVMF, `mtools`. **No live fabric, course images or production systems.** Execution may use the owner-authorized disposable GCP Linux/KVM test host prepared by the lead (8-hour automatic stop); this supersedes only the earlier no-cloud-test-host limitation, and VMs are not created from Actions or by this PR. #82 tests (T1-T9) prove the **node** only and use a **root-only local console** (serial `-serial` / VGA) as the access path; **console login is not jumpbox acceptance and no SSH/jumpbox claim is made in #82**. Two network variants: (a) **no-egress** `-netdev user,restrict=on` (guest egress blocked; used to show the node reaches Ready with no network), and (b) **`-nic none`** isolated boot (T5b, OS-boot-only, no k3s Ready claim; restricted-network T5 is the Kubernetes readiness proof). Egress must be demonstrably absent in (a) (guest `curl` to an external address fails). Jumpbox tests are J1-J7 in §8a and belong to #83.

Nothing in this section has been executed. Known blockers for #82: local VM capacity (KVM host with the resources below) is not confirmed to exist, and Flatcar/k3s version availability is unverified [U]; #82 must report either as blocked rather than substitute silently.

| # | Step | Pass criteria |
|---|---|---|
| T1 | `hossfab validate` on example config with placeholders filled from a local cache | exit 0 (fixed `identity.secrets_in_iso: forbidden` accepted); planted `password: x` and `token_ref: x` cases → exit 4, value not printed; `identity.secrets_in_iso: allowed` → exit 3; a `secrets_in_iso` key at any other path → exit 4; `sha256` field digest strings not flagged |
| T1b | Digest-qualified OCI `source` in config lint. Positive: `registry.example/repo/img:tag@sha256:<64 lowercase hex>` and `registry.example/repo/img@sha256:<64 hex>`. Negative: 63-hex digest; 65-hex; uppercase hex; `@sha256:` followed by non-hex; `sha256:<64 hex>` without `@` in a `source`; valid digest plus a trailing 32+ char high-entropy suffix; a secret-shaped value (`$6$...` or a 40-char random token) in the repo/tag part of an otherwise valid ref; key `token: registry.example/img@sha256:<64 hex>` | positive: exit 0 (not flagged by entropy rule); every negative: exit 3 (malformed ref) or 4 (secret rule), value never printed |
| T2a | **Exclusion:** `hossfab build` clean, then again with canaries in host env, `~/.ssh`, shell history and unrelated files | both exit 0; scan `clean`; manifest lists every artifact with matching digests and `secrets_in_iso: false`; search of the unpacked ISO finds no canary |
| T2b | **Scanner negative controls:** build from contaminated payload fixtures (canary in a payload file, tarball layer, nested archive, embedded Ignition snippet) with correct sha256 recorded; plus one un-unpackable fixture | each exits **6**, output deleted, canary not printed; never exit 5 (digests match) |
| T3 | Boot ISO with **no seed**, and with a wrongly named/oversized seed file | install refuses with explicit message; target disk unmodified (hash before/after) |
| T3b | **Seed authentication.** (i) Correct digest entered. (ii) Wrong/typo digest; empty input. (iii) Seed altered after digest capture with the **same SSH keys but a different `admin.password_hash`**. (iv) Same keys, altered `network`/`hostname`. (v) One trailing byte/newline added. (vi) A `seed.yaml.sha256` file planted on the seed volume holding the altered seed's digest | (i) installer completes; (ii)-(vi) refuse before any write: non-zero exit, target disk hash unchanged, no Ignition generated, console shows the reason but never the hash or seed contents; (vi) planted file ignored. No seed or log is uploaded as evidence (record computed digests and pass/fail only) |
| T4 | Boot ISO + seed (`-drive` FAT labelled `HOSS-SEED`) onto blank 60 GiB qcow2 | installer completes; VM reboots from disk |
| T5 | First boot on variant (a) (no egress). On the root-only local console as the seed's admin/root: `systemctl is-active k3s; k3s kubectl get nodes; k3s kubectl get pods -A`; guest `curl` to an external address | k3s active; 1 node `Ready` ≤ 10 min; all system pods Running from images imported from the ISO (no outside pulls); guest curl fails. **Console proof only: not jumpbox acceptance.** |
| T5b | Isolated boot, `-nic none` (separate variant); root-only console: `systemctl is-system-running` / `systemctl --failed`, `ip -br link` | OS boots from disk and the console login works. **OS-boot-only: no k3s Ready claim, no SSH, no jumpbox claim.** k3s needs a node IP and default route (QEMU `-nic none` provides no NIC; k3s air-gap docs expect a default route or dummy interface), and this ADR deliberately adds no dummy-network machinery. Kubernetes readiness is proven only by T5. |
| T6 | After T5: write a marker file in `/var/lib/hoss` and a k3s object; `reboot`, then hard `poweroff`/start. After **each**, repeat T5's console commands | marker and object survive; node `Ready` ≤ 5 min; same node identity |
| T7 | Boot installed disk **without** seed attached | still boots and the console login works (seed is not needed after install) |
| T8 | `strings`/scan the ISO and the installed disk's non-state partitions for the seed's hash and token | hash absent from the ISO, manifest, build output, console/serial/journal logs and seed-copy temp files; on the installed disk it may appear only in the expected root-protected locations: on-disk Ignition (`/usr/share/oem/config.ign`, mode 0600, root-owned) and `/etc/shadow` (root-only). Any other copy (world-readable file, k3s data, state partition, logs) fails; token absent everywhere except k3s data (0600) |
| T9 | Corrupt one artifact in cache | `build` exits 5 |
| T11a | **#82 unpublished artifact provenance:** record ISO sha256 and manifest provenance at build; re-compute `sha256sum` on the boot host before first boot; also flip one byte of a copy | recorded and re-computed digests match; modified copy mismatches and is not booted. **No claim of a signed release.** |
| T11b | **Release verification (belongs to #87, not #82):** `cosign verify-blob` of ISO and manifest with the pinned exact identity and issuer; negatives: modified ISO, bundle from a different blob, wrong identity, wrong issuer, missing bundle, ISO and manifest both replaced with an unsigned pair | valid pair verifies; every negative fails and the ISO is not booted. Evidenced in #87 CI/distribution proof only |
| T10 | `hossfab validate`/`build` with `app_pack.mode: bundled` | exit 3 "not supported in this release"; no ISO produced; no `AppPack` CR or app-pack image appears in any output. (Legacy runtime tests are deferred to a separately scoped story; none are defined here.) |

Evidence to attach in #82 (seed contents and logs containing seed data are not attached): commands, QEMU command lines, serial logs, ISO sha256, manifest, timings.

**Resource estimate** (estimates, not measurements **[U]**): build host 4 vCPU / 8 GiB RAM / 25 GiB free disk (ISO likely 2-4 GiB: Flatcar image ~0.5 GiB, k3s airgap ~0.2 GiB, jumpbox image size unmeasured, plus temp copies); test VM 4 vCPU / 8 GiB RAM / 60 GiB disk (40 GiB state minimum); expected wall time build ≤ 10 min warm cache, install ≤ 10 min, first boot to Ready ≤ 10 min. #82 replaces these with measurements.

## 11. Complexity challenges and what was cut [P]

Kept: 3 commands, 1 config file, 1 seed file, 1 manifest. Cut from v1: USB/manual modes (upstream has 3 build modes), bundled GitOps/telemetry, multi-node, multi-disk, interactive console identity, `hossfab seed` helper (seed is created with documented `mkfs.vfat`+`mcopy`), upgrade path, secure boot signing, SBOM generation (field reserved).

## 12. Acceptance criteria → evidence

| Acceptance criterion | Evidence |
|---|---|
| Short ADR + one redacted example config specifying `init/validate/build`, ISO contents, runtime secret injection, persistent state, version pins, error behavior | This file §5 (commands, exit codes, errors), §4 diagram + §8 (ISO contents, state, airgap, pins), §7 (secret injection), §8a (#83 containerized jumpbox, identity, `hoss` context contract and tests J1-J7); [example](installer-contract.example.yaml) |
| Dependency diagram names reusable Fabricator ideas/code vs HOSS-owned; explicit answer on direct `hhfab build` with source evidence | §4 diagram and Apache-2.0 notes; §3 "Is direct use of `hhfab build` possible?" table with `file:line` at `aa61846` |
| Offline QEMU boot/reboot test plan and resource estimate concrete; no cloud build/live fabric launched | §10 (T1-T10 incl. T2a/T2b plus estimate; T4-T6 console tests are the #82 gate; jumpbox tests J1-J7 in §8a are the #83 gate; slice complete only after both). Nothing was executed or launched in this story. Blockers kept explicit: version availability and local VM capacity |
| Independent source review challenges complexity and no-secrets-in-ISO | §13 |
| Seed and ISO authenticity; digest-qualified refs (Codex findings on `f6ffdf0`) | §7 steps 1-2 and T3b (seed digest verified before any write); §5 "Authenticity of the ISO", T11a (#82 provenance), T11b (#87 Cosign verification); §6.2 and T1b |

## 13. Independent source review log

A separate reviewer agent (given only this document and upstream, not the author's reasoning) spot-checked ~40 citations (all matched except path/range ambiguities, now fixed) and challenged the design. Findings and dispositions:

| # | Sev | Finding | Disposition |
|---|---|---|---|
| 11 | high | "Different seeds → identical ISO" test cannot fail | Replaced by canary negative control (§6.4, T2) |
| 12 | high | Regex scan blind to compressed layers | Scan is recursive; un-unpackable = fail (§6.3) |
| 13 | med | Any volume labelled HOSS-SEED trusted | Exact filename, size cap, fingerprint confirmation (§7); T3 extended |
| 14 | med | Seed leakage into logs/evidence | No-log rule, 0600 config, scrub (§7) |
| 15 | med | k3s token storage unspecified | Explicit token dropped; k3s auto-generates (§7) |
| 4 | med | Upstream requires `$5$` hash | Noted; v1 requires `$6$`, verified in #82 (§7) |
| 8 | med | Too many seed channels | fw_cfg removed; one FAT-volume channel |
| 9 | med | Cut `init`, manifest extras, exit codes, `services` block | **Partly declined:** `init/validate/build` are mandated by the issue; reserved `services` block kept because the issue asks how external services are selected later (v1 accepts `none` only). Exit codes can be collapsed in #82 if unneeded. |
| 5 | med | k3s release tags use `+` (`v1.37.3+k3s1`) and exist | Reviewer-reported, **not independently verified by me**; the `-` form is upstream's OCI tag. Pin stays [U] until #82; build must map OCI tag vs release name. |
| 17 | low | "Reproducible" unsupported | Downgraded (§6.4) |
| 1-3,6,7,10,16,18 | low | Path ambiguity, citation ranges, [V] over-claims, entropy false positives, public-key lint, T1 cases | Fixed in text/tests |

Lead source review of `3bc112d` found two gaps, addressed in this revision: (1) legacy app pack was a first-slice prerequisite and the jumpbox/`hoss` context was undefined → §2.5-6, §8, §8a, T10; (2) T5 claimed SSH via console with `-nic none` → T5/T5b/T6 split with real SSH and authenticated kubectl, repeated after reboot. Current-head Codex review is requested separately and is not claimed here.

Follow-up on `acc5b84` (lead + Codex), addressed in this revision: (3) jumpbox was a separate host/VM and the SSH proof used `scp` to an external machine, contradicting #78/#83 → §2.5, §4 diagram, §8a, T5/T6 now SSH to the `jumpbox` account on the appliance VM, with #82 minimal bootstrap vs #83 containerized onboarding/revocation; (4) Codex P2: `secrets_in_iso` policy field tripped the secret lint → exact-path exemptions (§6.2-6.3, T1); (5) Codex P2: env canary cannot trigger the scanner and a digest-mismatched fixture trips exit 5 → split into exclusion tests (T2a) and contaminated-fixture scanner controls with matching digests (T2b, §6.4). Legacy app-pack runtime stays deferred. Nothing was executed.

Lead architecture decision on `d8698eb`, addressed in this revision: (6) retain #82/#83 boundaries: #82 proves offline node Ready + reboot via a root-only local console (not jumpbox acceptance); #83 provides the isolated containerized nonprivileged jumpbox with onboarding, revocation, per-operator identity and `hoss` context; slice complete only after both. The interim host-account/shared-static-token jumpbox and its open approval question are removed → §2.5, §4 diagram, §8a (#83 contract, tests J1-J7), T5/T5b/T6; (7) `app_pack.mode: bundled` and the T10 runtime are deferred: `bundled` is rejected (exit 3), no AppPack CR copied into k3s, v0.2.0/`hossctl` path unchanged → §2.6, §5, §8, T10; (8) Flatcar/k3s pins are unverified candidates, no artifacts invented → §8. A standalone current-head Codex review is requested after this push and is not claimed here. Nothing was executed.

## 14. Open unknowns

1. Existence/signature of Flatcar `v4757.2.6` and k3s `v1.37.3-k3s1` release artifacts (resolve in #82).
2. Real ISO size (#82) and jumpbox image contents (#83).
3. Whether an unpatched `flatcar-install` hangs in a non-Hedgehog live image; upstream patches it (`os_install.go:163-177`) (#82).
4. labapp license terms (owner decision) before copying any labapp code.
5. Whether `$y$` (yescrypt) hashes are accepted by the pinned Flatcar's Ignition/shadow stack; `$6$` is the safe default (#82).
6. #83 mechanism choices: container runtime (k3s pod vs Flatcar-native), egress-isolation mechanism, per-operator Kubernetes credential type, revocation time bound, and whether `kubectl` ships in the jumpbox image (§8a). Reconciled with #80 identity.
7. Local KVM/VM capacity for #82 is unconfirmed; if absent, #82 is blocked, not substituted.
8. Reconciliation with identity (#80) and course (#81) contracts: seed schema keys `admin.*`, `gitops.*`, `telemetry.*` are proposals pending the epic synthesis.

### Revision after Codex findings on `f6ffdf0` (digest refs, seed authentication, ISO signing)

(1) Config lint exempts exact `@sha256:<64 lowercase hex>` OCI reference suffixes like the post-build scan, with T1b positive and malformed/secret negatives (§6.2). (2) The whole raw seed is authenticated against an operator-held SHA-256 entered on the trusted installer console before any disk write; label/size/SSH fingerprints are informational only; the digest is never stored on the seed volume; no custom crypto (§7, T3b incl. same-SSH-key altered-hash case). (3) Public releases are Cosign-signed and verified against an explicit trusted identity before boot; release signing and distribution proof belong to #87 (T11b); #82's unpublished artifact carries recorded provenance and digest only, not a signed release (T11a). New unknowns: unattended-install seed authentication; exact signing identity (#87). Nothing was executed; source edits only.

### Revision after Codex P2 findings on `d8483b0` (T8, T5b, test host)

T8 now allows the installed hash in root-protected Ignition and `/etc/shadow` and forbids it in the ISO, logs and other files. T5b is OS-boot-only with no k3s Ready claim; T5 stays the no-egress Kubernetes readiness test. §10 notes the owner-authorized disposable GCP KVM test host (only supersedes the no-cloud limitation). Nothing has been executed; these are source edits only. Current-head Codex review is requested separately.
