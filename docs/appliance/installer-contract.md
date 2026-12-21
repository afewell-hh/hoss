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
5. **First slice (#78 smallest slice):** one QEMU appliance VM, one ISO; **the appliance VM itself provides the nonprivileged jumpbox** (#78 requirement; no external jumpbox host); single disk; GitOps/telemetry services `none` (hooks reserved, §9). The slice's proof is an **authenticated `kubectl --context hoss get nodes` run inside the appliance's jumpbox as a non-root user, reached over real SSH** (§8a). [P]
6. **Legacy Demon app pack is optional, not a prerequisite.** Legacy behavior is preserved (the released pack is consumed unchanged and read-only) but bundling it is controlled by `app_pack.mode: none | bundled`; the first-slice acceptance (T4-T6) passes with `none`. A `bundled` build adds its own checks (T10) that do not gate the first slice. [P]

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
                  │                          jumpbox units (nonprivileged user, kubectl, hoss ctx; #82 minimal, #83 containerized),
                  │                          [optional] HOSS app-pack images/manifests (v0.2.0 unchanged, app_pack.mode=bundled)
                  └───────────────────────────────┬────────────────────────────────┘
        install time (QEMU VM)                    ▼
   seed volume (HOSS-SEED FAT vol) ──► hoss-install ──► per-node Ignition ──► Flatcar on disk
   (hash, keys, tokens; operator-held)         generates k3s token on node; state on HOSS-STATE partition
                                               first boot: creates SA hoss-jumpbox + runtime token, writes
                                               kubeconfig (ctx hoss) into the jumpbox user's home (0600)
   operator ──ssh (seed key)──► jumpbox user ON the appliance VM ──kubectl --context hoss──► k3s API (same VM)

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
| `hossfab validate -f hossfab.yaml` | Pure local check: schema, exact version pins (no floating tags), digest present for every artifact, secret lint (§6), `services.*.mode` ∈ supported set, cache completeness when `offline: true`. Never fetches. | 0 valid; 3 invalid (all errors listed, one per line, `path: message`); 4 secret detected |
| `hossfab build -f hossfab.yaml` | Runs `validate`, resolves artifacts from cache (fetches only if `offline: false`), verifies sha256, assembles ISO, writes manifest, runs post-build ISO scan (§6). Atomic: writes to a temp dir and renames; partial output is never left under the final name. | 0 ok; 3 invalid config; 5 artifact missing/digest mismatch; 6 ISO scan found a secret (output deleted); 7 assembly failure |

Error behavior [P]: fail closed, no partial ISO, errors name the config path and the offending artifact, no secret value is ever echoed (only the key path and a rule id).

### Artifact manifest (`hoss-appliance-<v>.manifest.json`) [P]

Fields: `schema`, `appliance_version`, `built_from.config_sha256`, `built_from.hossfab_version`, `versions{flatcar,k3s,hoss_app_pack}`, `artifacts[{name,source,sha256,size,path_in_iso}]`, `iso{sha256,size,volume_label}`, `scan{rules_version,result}`, `secrets_in_iso: false` (asserted by the scan, not by trust). Published next to the ISO; also embedded at `/hoss/manifest.json` inside it (the embedded copy omits `iso.sha256`, which cannot be self-referential).

## 6. No secrets in the ISO (requirement and enforcement) [P]

**Rule:** nothing that grants access (password or hash, private key, token, registry or external-service credential, kubeconfig, join token) may be present in the build config, the build cache output, or the ISO. Public SSH keys are deliberately not baked either (a public key is not a secret, but excluding it keeps one shareable ISO for every operator and keeps the lint simple: `ssh-*` values are rejected in `hossfab.yaml`).

Enforcement, defense in depth:
1. **Schema:** no field exists for secret values. Unknown keys are errors.
2. **Config lint:** reject keys matching `(?i)(password|passwd|secret|token|private_?key|credential)` unless the key name ends in `_ref`/`_seed_key` and the value is a seed key name, **or** the full path is one of the fixed policy fields `identity.secrets_in_iso` (value must be exactly `forbidden`; any other value is exit 3) and, in the manifest, `secrets_in_iso` (value must be boolean `false`). These are exact-path allow-list entries, not a pattern, so a `secrets_in_iso` key anywhere else is still rejected, and the value rules still apply to them; reject values matching `\$[156y]\$`, `-----BEGIN .*PRIVATE KEY`, `ssh-(rsa|ed25519) ` , high-entropy strings ≥ 32 chars outside `sha256` fields.
3. **Post-build scan:** unpack the finished ISO **recursively** (ISO, squashfs/Flatcar image, tarballs, OCI layers, embedded Ignition); anything that cannot be unpacked is a failure, not a pass. Digest strings (`sha256` fields, `@sha256:` refs) are allow-listed from the entropy rule. Apply the same patterns (with the same two exact-path policy-field exemptions, so the embedded `/hoss/manifest.json` and config copy pass) plus known upstream dev values (`pkg/fab/initconfig.go:27-28`). Any hit → exit 6 and delete output. **Limitation:** pattern scans catch common forms only; artifacts from third parties (k3s airgap tarball, app-pack images) are digest-pinned but not content-audited. **[U]** whether app-pack images contain credentials, to be checked in #82.
4. **Two distinct test families** (they answer different questions and must not be merged):
   - **Exclusion tests (expected: build succeeds, canary absent).** Plant canaries in the host environment (env vars, `~/.ssh`, shell history) and in files outside the declared inputs. A correct builder never reads them, so the build must exit **0**, the scan must report `clean`, and a search of the unpacked ISO for each canary must find nothing. Failure = the builder leaked ambient data.
   - **Scanner negative controls (expected: exit 6).** Build from deliberately contaminated **payload fixtures** whose canary is inside content that does reach the ISO (a fixture payload file, a tarball layer, a nested archive, an embedded Ignition snippet), with each fixture's real sha256 recorded in `hossfab.yaml` so validation and the digest check (exit 5) pass and the scanner is the only gate that can fire. Expected exit **6**, output deleted, canary not printed. A fixture whose digest does *not* match is the separate T9 case (exit 5) and is not scanner evidence. Include one fixture the scanner cannot unpack (expected: exit 6, fail-closed).
   - A "different seeds → identical ISO" test is *not* used: the build never reads the seed, so it cannot fail. Determinism is claimed only as *content-identical manifest* until timestamps/UUIDs are pinned (`SOURCE_DATE_EPOCH`, fixed volume ids) **[U]**.

## 7. First-boot identity flow [P]

Resolves the "first-boot identity" decision. No secret exists before step 2.

1. Operator creates the **seed** (a tiny FAT volume labelled `HOSS-SEED` holding exactly one file `seed.yaml`, max 64 KiB; the **only** v1 channel, for QEMU attached as a second `-drive`). Required: `admin.password_hash` (`$6$` crypt) and ≥1 `admin.ssh_authorized_keys`. Optional: `hostname`, static `network`, future `gitops/telemetry` credentials. The seed stays with the operator; it is never uploaded or committed.
2. Boot the ISO. `hoss-install` (Flatcar live, systemd unit analogous to upstream `flatcar-install.service`) locates the seed by label, requires exactly that filename and size limit, and prints the SSH key fingerprints for console confirmation before writing anything (a rogue volume with the same label is otherwise trusted). **No seed → install refuses, prints the exact reason on the console and exits non-zero; it never installs with a default or empty credential.**
3. `hoss-install` validates the seed, generates a per-node Ignition (base secret-free Ignition + user, keys, hostname, network), runs `flatcar-install -i`, creates the state partition, and lets k3s auto-generate its own server token on the node (a single server needs no operator token; k3s stores it under its data dir, mode 0600). Upstream instead takes the token from the build config (`control_install.go:218`).
4. Reboot into disk; remove the seed medium. Credentials live only on the node's disk (`/usr/share/oem/config.ign` written mode 0600, k3s data), which is runtime state and not part of the ISO. `hoss-install` never logs seed contents and removes temp copies; seed-derived data must not appear in journal/serial evidence attached to #82.

Password hash format: upstream rejects anything not `$5$` (`pkg/fab/initconfig.go:88-90`); v1 requires `$6$` and #82 confirms it works on the pinned Flatcar.

Residual risks [U]: the installed Ignition on disk contains the password hash (acceptable: same trust boundary as `/etc/shadow`); seed media must be physically handled by the operator; interactive console entry as a fallback is deliberately **not** in v1 to keep the contract small.

## 8. Platform decisions [P]

| Item | Decision | Basis |
|---|---|---|
| Base OS | Flatcar Container Linux **stable `v4757.2.6`** | Upstream pin `versions.go:76`; **[U]** existence/signature of the release artifact is confirmed at build time in #82 |
| Kubernetes | k3s **`v1.37.3-k3s1`**, single server, `--disable=servicelb,traefik` | Upstream pin `versions.go:53`, flags `control_install.go:213`. **[U]** I could not verify this tag exists; #82 must confirm or lower the pin. Pins live only in `hossfab.yaml`. |
| Storage | Single disk. Flatcar root as shipped; partition 9 recreated as largest, label `HOSS-STATE`, ext4, mounted at `/var/lib/hoss` with k3s data dir and local-path provisioner on it. Min 40 GiB state. | Mirrors `os_install.go:193-199`. Multi-disk/Longhorn/ZFS out of scope. |
| Airgap | ISO carries k3s binary, k3s airgap images tarball and, only when `app_pack.mode: bundled`, HOSS app-pack images + manifests, all digest-listed in the manifest; node needs no network to reach Ready. Auto-import via k3s `agent/images/` and static manifests dir. | `control_install.go:140-170` pattern |
| App pack | Optional (`app_pack.mode: none` default for the first slice, `bundled` to preserve legacy behavior). When bundled, the released Demon app pack (`app-pack/`, v0.2.0) is consumed unchanged, read-only. Never a prerequisite for node Ready, jumpbox access or `kubectl get nodes`. | Guardrail; #78 smallest slice |
| Network | DHCP default; static via seed. No Fabric mgmt/dummy/VIP networking. | §3 |
| Arch / boot | x86_64, UEFI only (matches El Torito EFI-only upstream, `build.go:411-425` (EFI entry at :418-420)). | |

## 8a. Minimal jumpbox, identity and `hoss` context contract [P]

Defines only what the first slice needs; identity details remain subject to #80 synthesis. **Boundary correction:** epic #78 requires the *appliance itself* to start the nonprivileged jumpbox, and #83 specifies an isolated containerized jumpbox. The jumpbox is therefore part of the one appliance VM, not a separate host or VM, and acceptance may not be met by SSH plus `scp` to an external machine.

- **Jumpbox (on the appliance):** a nonprivileged local account `jumpbox` created by the first-boot unit: no sudo, no privileged groups, no access to the root-only `/etc/rancher/k3s/k3s.yaml`, with `kubectl` available to it (shipped in the ISO payload, digest-pinned like other artifacts). Login is SSH with the operator's seed key (`jumpbox.ssh_authorized_keys` in the seed, defaulting to `admin.ssh_authorized_keys`); password login is disabled.
- **Appliance-side identity:** the same unit, once k3s is Ready, creates ServiceAccount `hoss-jumpbox` in `kube-system`, a ClusterRole granting only `get,list,watch` on `nodes`, the binding, and a token Secret. It writes `~jumpbox/.kube/config` (cluster `hoss`, user `hoss-jumpbox`, context `hoss`, server `https://127.0.0.1:6443`, CA embedded), owner `jumpbox`, mode 0600. The token is generated at runtime on the node and never appears in the ISO, the seed or `hossfab.yaml`. The k3s admin kubeconfig is never given to the jumpbox account.
- **TLS:** the in-VM address `127.0.0.1` is already in the k3s serving cert, so the first slice needs no `--tls-san` input; external API access is not part of this acceptance. **[U]** confirm in #82.
- **Proof shape:** the operator reaches the jumpbox over **real SSH to the appliance VM** (QEMU `hostfwd` or host-only network, §10) as user `jumpbox`, then runs `kubectl --context hoss get nodes` there. Expected: one node `Ready`; wrong token → `Unauthorized`; `get secrets -A` → `Forbidden`; `id -u` non-zero and `sudo -n true` fails.
- **Ownership and phasing:** #79 (this ADR) defines the contract. **#82** proves the *minimal bootstrap*: nonprivileged account, one static ServiceAccount token, one context, SSH + `get nodes`, boot and reboot. **#83** owns full onboarding/revocation automation: the isolated containerized jumpbox (replacing the plain account without changing the `ssh jumpbox@node` + `kubectl --context hoss` operator interface), per-user onboarding, token rotation and revocation, and identity-provider integration. #80 may replace the static token with its identity model.
- **Bootstrap proof required in #82 (first-slice gate):** T4, T5, T5b, T6 with `app_pack.mode: none`. Legacy app-pack checks (T10) are a separate, non-gating follow-up; the legacy runtime stays deferred and is not expanded here.

## 9. Selecting existing GitOps/telemetry services later [P]

`services.gitops.mode` and `services.telemetry.mode` ∈ `none | external`. v1 accepts only `none`; `validate` rejects other values with a clear "not supported in this release" error, so the schema is stable when they are enabled. `external` carries a non-secret endpoint in `hossfab.yaml` and a `credential_seed_key` naming a key in the seed; credentials arrive only via the seed (§7). A bundled mode (labapp-style Gitea/Argo/Prometheus) is deliberately not designed here.

## 10. Offline QEMU boot/reboot test plan (to be executed in #82; nothing run in #79)

Host: Linux x86_64 with KVM, `qemu-system-x86_64`, OVMF, `mtools`. **No cloud, no live fabric.** Two network variants: (a) **no-egress reachable network** for T5/T6: a single appliance VM with `-netdev user,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22` (restrict=on blocks guest egress; only the forwarded SSH port is reachable) or a tap on a bridge with no uplink and no NAT/route. The jumpbox is *inside* the appliance, so no second VM is needed; the operator's host is only the SSH client. Egress must be demonstrably absent (guest `curl` to an external address fails). (b) **`-nic none`** isolated boot, a separate check (T5b) that proves boot only.

Nothing in this section has been executed. Known blockers for #82: local VM capacity (KVM host with the resources below) is not confirmed to exist, and Flatcar/k3s version availability is unverified [U]; #82 must report either as blocked rather than substitute silently.

| # | Step | Pass criteria |
|---|---|---|
| T1 | `hossfab validate` on example config with placeholders filled from a local cache | exit 0 (fixed `identity.secrets_in_iso: forbidden` accepted); planted `password: x` and `token_ref: x` cases → exit 4, value not printed; `identity.secrets_in_iso: allowed` → exit 3; a `secrets_in_iso` key at any other path → exit 4; digest strings not flagged |
| T2a | **Exclusion:** `hossfab build` clean, then again with canaries in host env, `~/.ssh`, shell history and unrelated files | both exit 0; scan `clean`; manifest lists every artifact with matching digests and `secrets_in_iso: false`; search of the unpacked ISO finds no canary |
| T2b | **Scanner negative controls:** build from contaminated payload fixtures (canary in a payload file, tarball layer, nested archive, embedded Ignition snippet) with correct sha256 recorded; plus one un-unpackable fixture | each exits **6**, output deleted, canary not printed; never exit 5 (digests match) |
| T3 | Boot ISO with **no seed**, and with a wrongly named/oversized seed file | install refuses with explicit message; target disk unmodified (hash before/after) |
| T4 | Boot ISO + seed (`-drive` FAT labelled `HOSS-SEED`) onto blank 60 GiB qcow2 | installer completes; VM reboots from disk |
| T5 | First boot on variant (a), `app_pack.mode: none`. From the operator host (SSH client only): `ssh -p 2222 -i <seed-key> -o IdentitiesOnly=yes jumpbox@127.0.0.1 'id -u; sudo -n true; systemctl is-active k3s; kubectl --context hoss get nodes'`. Negatives, same ssh prefix: `'kubectl --context hoss --token=wrong get nodes'`; `'kubectl --context hoss get secrets -A'`; `'cat /etc/rancher/k3s/k3s.yaml'`; ssh with an unknown key; ssh password login. Also guest `curl` to an external address | SSH succeeds with the seed key (console login does not count); `id -u` ≠ 0; `sudo -n` fails; `get nodes` shows 1 node `Ready` ≤ 10 min; wrong token → `Unauthorized`; secrets → `Forbidden`; k3s.yaml → permission denied; unknown key and password login rejected; guest curl fails (no egress); no outside image pulls. No `scp`/kubeconfig copy to an external machine is part of, or substitutes for, this test |
| T5b | Isolated boot, `-nic none` (separate variant) | Boots from disk, serial console login with the seed's credentials works, k3s reaches Ready (`k3s kubectl get nodes` locally on the console). **Proves boot only: it makes no SSH or jumpbox claim.** |
| T6 | After T5: write a marker file in `/var/lib/hoss` and a k3s object; `reboot`, then hard `poweroff`/start. After **each**, repeat T5's SSH-to-`jumpbox` and `kubectl --context hoss get nodes` commands, positive and negative | marker and object survive; SSH and authenticated `get nodes` work again with the same kubeconfig/token; node Ready ≤ 5 min |
| T7 | Boot installed disk **without** seed attached | still boots and logs in (seed is not needed after install) |
| T8 | `strings`/scan the ISO and the installed disk's non-state partitions for the seed's hash and token | hash absent from ISO; present only in on-disk Ignition |
| T9 | Corrupt one artifact in cache | `build` exits 5 |
| T10 | **Non-gating, legacy.** Build with `app_pack.mode: bundled`, repeat T4-T5 | app-pack pods Running from imported images, zero image pulls; first slice is unaffected if this fails |

Evidence to attach in #82: commands, QEMU command lines, serial logs, ISO sha256, manifest, timings.

**Resource estimate** (estimates, not measurements **[U]**): build host 4 vCPU / 8 GiB RAM / 25 GiB free disk (ISO likely 2-4 GiB: Flatcar image ~0.5 GiB, k3s airgap ~0.2 GiB, app-pack images size unmeasured, plus temp copies); test VM 4 vCPU / 8 GiB RAM / 60 GiB disk (40 GiB state minimum); expected wall time build ≤ 10 min warm cache, install ≤ 10 min, first boot to Ready ≤ 10 min. #82 replaces these with measurements.

## 11. Complexity challenges and what was cut [P]

Kept: 3 commands, 1 config file, 1 seed file, 1 manifest. Cut from v1: USB/manual modes (upstream has 3 build modes), bundled GitOps/telemetry, multi-node, multi-disk, interactive console identity, `hossfab seed` helper (seed is created with documented `mkfs.vfat`+`mcopy`), upgrade path, secure boot signing, SBOM generation (field reserved).

## 12. Acceptance criteria → evidence

| Acceptance criterion | Evidence |
|---|---|
| Short ADR + one redacted example config specifying `init/validate/build`, ISO contents, runtime secret injection, persistent state, version pins, error behavior | This file §5 (commands, exit codes, errors), §4 diagram + §8 (ISO contents, state, airgap, pins), §7 (secret injection), §8a (appliance-hosted jumpbox/`hoss` context, #82 minimal vs #83 full); [example](installer-contract.example.yaml) |
| Dependency diagram names reusable Fabricator ideas/code vs HOSS-owned; explicit answer on direct `hhfab build` with source evidence | §4 diagram and Apache-2.0 notes; §3 "Is direct use of `hhfab build` possible?" table with `file:line` at `aa61846` |
| Offline QEMU boot/reboot test plan and resource estimate concrete; no cloud build/live fabric launched | §10 (T1-T10 incl. T2a/T2b plus estimate; T5/T5b/T6 gate the first slice). Nothing was executed or launched in this story. Blockers kept explicit: version availability and local VM capacity |
| Independent source review challenges complexity and no-secrets-in-ISO | §13 |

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

## 14. Open unknowns

1. Existence/signature of Flatcar `v4757.2.6` and k3s `v1.37.3-k3s1` release artifacts (resolve in #82).
2. Real ISO size and app-pack image contents (credentials audit) (#82).
3. Whether an unpatched `flatcar-install` hangs in a non-Hedgehog live image; upstream patches it (`os_install.go:163-177`) (#82).
4. labapp license terms (owner decision) before copying any labapp code.
5. Whether `$y$` (yescrypt) hashes are accepted by the pinned Flatcar's Ignition/shadow stack; `$6$` is the safe default (#82).
6. Whether a static ServiceAccount token and a plain nonprivileged account are acceptable to #80 for the #82 bootstrap, and that `kubectl` can ship in the payload (§8a); containerized jumpbox, onboarding and revocation are #83.
7. Local KVM/VM capacity for #82 is unconfirmed; if absent, #82 is blocked, not substituted.
8. Reconciliation with identity (#80) and course (#81) contracts: seed schema keys `admin.*`, `gitops.*`, `telemetry.*` are proposals pending the epic synthesis.
