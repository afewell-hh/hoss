# HOSS appliance: build and offline-boot runbook (story #82)

Scope: node-only Flatcar + k3s appliance (`hossfab init | validate | build`), the `hoss-install` installer and the
offline QEMU gate. Contract: [`installer-contract.md`](installer-contract.md) (PR #93, commit `2ed4569`; #79 is
source-accepted but not yet merged to `main`, so these ADR files may not be on `main` when you read this).
Jumpbox: see docs/appliance/JUMPBOX.md (#83). Not in scope: app pack / Demon runtime, services, NetBox, fabric registration, HA, signing/release (#87).
Nothing here touches `hossctl`, `app-pack/`, release assets or the legacy scripts; everything lives in `appliance/`.

## Layout

| Path | Purpose |
|---|---|
| `appliance/hossfab/` | the builder (Python 3, stdlib + PyYAML): `config` (schema, secret lint), `artifacts` (cache, fetch, sha256, GPG), `payload` (live Ignition, initrd overlay, GRUB/syslinux, EFI image), `scan` (post-build scan), `build` (assembly, manifest, atomic publish) |
| `appliance/installer/hoss-install.sh` | public, secret-free installer that runs on the live ISO |
| `appliance/examples/hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml` | reviewed pinned config |
| `appliance/keys/flatcar-image-signing.asc` | Flatcar image signing *public* key (fingerprint pinned in config) |
| `appliance/tests/` | `test_config.py` (T1/T1b/T10), `test_build.py` (T2a/T2b/T9, publish failure), `test_installer.py` (media trust) |
| `appliance/scripts/qemu_offline_boot_test.py` | offline QEMU install/Ready/reboot/identity gate (T3/T3b/T4-T7) |

## Pins and source verification (checked 2026-12-21)

| Input | Pin | sha256 | Verified how |
|---|---|---|---|
| Flatcar live ISO | stable `4757.2.6` | `d0c5ffd8b9da070db593478d04bf7a02d89f81e3ef493a493f708d589de4ecf4` | sha512 equals upstream `.DIGESTS`; detached `.sig` verifies against Flatcar key `F88C FEDE FF29 A5B4 D952 3864 E25D 9AED 0593 B34A` |
| Flatcar image `flatcar_production_image.bin.bz2` | `4757.2.6` | `e4006c3b3e44a371c214110a0a250519aef04505ae3d3d5417d8dab30293ee25` | same (`.DIGESTS` sha512 + `.sig`) |
| k3s binary | `v1.37.3+k3s1` | `08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c` | equals upstream `sha256sum-amd64.txt` and the GitHub release asset digest |
| k3s airgap images | `v1.37.3+k3s1` `k3s-airgap-images-amd64.tar.zst` | `0dc2fb9892e27f19c72ef640310afa20ee418b653a0049b44dce21bafbd8a308` | equals the GitHub release asset digest (`sha256sum-amd64.txt` lists the `.tar`, `.tar.gz`, `.tar.zst` variants; the `.tar.zst` line matches) |

Flatcar access diagnosis: from the runner used for this PR, `https://stable.release.flatcar-linux.net/amd64-usr/4757.2.6/<file>` answers
`302` to `flatcar.cdn.cncf.io` and then `200` for `version.txt`, the ISO, image, `.DIGESTS` and `.sig` (HEAD and GET). I could not reproduce the
`403`. The 4757.2.6 release **exists**. A `404` is what you get from `update.release.flatcar-linux.net/.../version.txt`, which is not an asset
location. If your environment still gets `403` on `stable.release...`, follow the redirect (`curl -L`) and compare the `Location` host: a proxy blocking
`flatcar.cdn.cncf.io` would explain it. The builder follows redirects.
Only sha512/GPG (not sha256) is published by Flatcar, so the sha256 pins above were computed from the verified downloads.

## Host requirements (build)

Linux x86_64, Python >= 3.10 with PyYAML, `xorriso`, `grub-mkstandalone` (grub-efi-amd64-bin), `mtools` + `dosfstools` (`mkfs.vfat`, `mmd`, `mcopy`), `gpg`, `zstd`.
About 8 GiB free disk (the build unpacks the ISO once for scanning) and ~1.5 minutes with a warm cache. Missing tools fail with exit 7 before any work.

```
sudo apt-get install -y python3-yaml xorriso grub-efi-amd64-bin mtools dosfstools gnupg zstd
```

Scan-time tools (needed only when the payload contains that filesystem; the pinned Flatcar image needs all of them): `e2fsprogs` (`debugfs`, ext4 OEM/ROOT), `btrfs-progs` (`btrfs restore`, USR-A), `squashfs-tools` (`unsquashfs`), `p7zip-full`/`7zip` (`7z`, vfat ESP) and `erofs-utils` (`fsck.erofs`, the erofs sysext images under `/usr/share/flatcar/sysext`). A missing one fails the scan with exit 7 (no ISO published), never a silent skip.

## Build

```
mkdir work && cd work
cp ../appliance/examples/hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml hossfab.yaml
export PYTHONPATH=../appliance
python3 -m hossfab validate -f hossfab.yaml      # local only, never fetches
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) python3 -m hossfab build -f hossfab.yaml
# -> out/hoss-appliance-0.1.0-dev.iso  out/hoss-appliance-0.1.0-dev.manifest.json
```
`offline: false` lets the build fetch missing artifacts into `.hossfab-cache/sha256/<digest>` (every file is re-verified on every build).
Set `offline: true` after warming the cache for a build that must not touch the network.
Exit codes: 0 ok, 2 usage/would-overwrite, 3 invalid config, 4 secret in config, 5 artifact missing/digest/signature failure, 6 post-build scan hit or un-unpackable content, 7 assembly failure/missing tool.
Any failure leaves **no** ISO or manifest under the final names (build happens in a temp dir inside `out/`; publish is two atomic renames, ISO then manifest, after the scan; see *Publish guarantee* below).

### Manifest

`out/hoss-appliance-<v>.manifest.json`: appliance and `hossfab` version, `built_from.{config_sha256,source_commit,source_dirty,installer_sha256,build_host,built_at}`,
versions, per-artifact `{source, sha256, size, path_in_iso, signature_verified}`, the base ISO digest, sha256 of every HOSS-authored file, scan result, `secrets_in_iso: false`,
and `iso.{sha256,size,volume_label,boot}`. The same document without the `iso.*` self-reference is embedded at `/hoss/manifest.json`, for provenance only. **The installer does not trust it**: payload digests and install parameters come from `/opt/hoss/trust.json`, written into the booted initrd by the live Ignition (`hoss/oem.cpio.gz`), and every payload file on the media is checked against that before the seed is read or any disk is written.
An unpublished #82 test ISO is **not a signed release**; signing/verification is #87 (T11b). Re-compute `sha256sum` on the boot host and compare with `iso.sha256` (T11a).

## Make the seed (operator machine; never commit it)

```
printf 'admin:\n  password_hash: "%s"\n  ssh_authorized_keys:\n    - "%s"\n' "$(openssl passwd -6)" "$(cat ~/.ssh/id_ed25519.pub)" > seed.yaml
sha256sum seed.yaml                       # keep this digest on the preparation machine
truncate -s 4M seed.img && mkfs.vfat -n HOSS-SEED seed.img && mcopy -i seed.img seed.yaml ::seed.yaml
```
Supported seed keys: `admin.password_hash` (`$6$`), `admin.ssh_authorized_keys` (>=1), optional `hostname`. `network` is rejected ("not supported in this release"); the node uses DHCP.

## Install

Boot the ISO (UEFI El Torito; BIOS isolinux is retained from the Flatcar ISO) with a blank disk and the seed attached.
The installer verifies the payload, reads `seed.yaml` once, asks on the console for the expected sha256 (typed from the preparation machine),
refuses on any mismatch **before touching a disk**, then writes Flatcar plus a per-node Ignition, creates the `HOSS-STATE` partition and powers off.
Remove the ISO and seed and boot from disk. Console choice: the first GRUB entry takes the digest on serial `ttyS0`; the second on VGA `tty1`.
Identity generated at install: `instance-id` (UUID, `/var/lib/hoss/instance-id`), default hostname `hoss-appliance-<id8>`; Flatcar generates `machine-id`; k3s generates its CA/token on the node.
Login: root with the seed password on the local console. `core` gets the seed's SSH keys. No SSH/jumpbox claim is made in #82.

## Offline QEMU gate

```
sudo apt-get install -y qemu-system-x86 qemu-utils ovmf mtools dosfstools openssh-client openssl
python3 appliance/scripts/qemu_offline_boot_test.py --iso out/hoss-appliance-0.1.0-dev.iso --out evidence/   # needs /dev/kvm
```
`--tests negatives` runs only the refusal tests (T3/T3b); `--tests positive` runs only the two-VM install/Ready/reboot/hard-poweroff/persistence/identity sequence (no negatives); `full` (default) runs negatives then positives; `quick-install` stops after Ready. Acceptance requires BOTH a `positive` run and a `negatives` run (use separate `--out` dirs). Refusal captures wait for a complete `HOSS-INSTALL: REFUSED: <reason>` line, so a fragmented serial stream cannot truncate the diagnostic. Guest network is `-netdev user,restrict=on` (the guest has a NIC, DHCP and a default route but no egress); the gate asserts a guest `curl` fails.
VM sizing in the script: 4 vCPU, 8 GiB, 60 GiB disk. The logs are saved sanitized (password and hash redacted) as `*.serial.sanitized.log` plus `evidence.json`.
The runner always tears down on success, error, timeout or SIGINT/SIGTERM: every guest is killed and waited, sanitized serial logs and `evidence.json` are written (including `guests_started` and `guests_surviving_cleanup`, which must be `[]`), then private disks/seeds/temp files are removed. `--max-seconds` (default 7200) is an outer watchdog.
Real offline proof can run on any bounded, disposable host or runner that provides `/dev/kvm` (a nested-virtualization runner or VM is fine; GCP is not required). Without KVM, `--no-kvm` (software emulation) is far too slow to reach Kubernetes Ready and is smoke-only. Do not create cloud resources from this repo or from Actions; the lead owns any disposable host: give it an explicit maximum runtime/STOP policy, stop proactively and delete task-created VM/disks/network/IP resources afterwards, keeping only sanitized evidence.

## CI

`cd appliance && make test` runs config validation, QEMU-harness fault-injection tests (no QEMU needed), secret-lint, build-gate and installer-syntax and shellcheck checks (an installed shellcheck that reports a warning fails the target; only a missing shellcheck prints a NOTE) (needs the build tools above; `test_build` skips without them).
I cannot modify `.github/workflows/` with this app's permissions, so no workflow is added in this PR. Suggested job (for a maintainer to add): checkout, `apt-get install` the tools above, `make -C appliance test`.
The runtime gate is the single real offline boot, not CI.

## Known limits and deviations from the ADR (source review vs runtime)

1. Flatcar's live ISO is BIOS-only (isolinux). The builder keeps that entry and adds a UEFI El Torito entry (standalone GRUB). UEFI boot works from a (virtual) optical drive; a USB-stick hybrid is BIOS only. [source+build verified; UEFI boot is runtime-verified only in the QEMU gate]
2. State partition: a **new partition 10** (label `HOSS-STATE`, ext4, rest of disk) instead of recreating partition 9 (Flatcar ROOT), to avoid touching Flatcar's root-growth logic. k3s data dir, the k3s binary and the airgap tarball live there.
3. Third-party payload (`hoss/artifacts/*`) is digest-pinned (and GPG-verified for Flatcar), unpacked recursively and searched for explicit canaries, but **not pattern-audited**: the Flatcar image legitimately contains strings such as `PRIVATE KEY`, so pattern rules cannot be applied (first attempt failed closed on exactly this). HOSS-authored files get the full pattern rules. Upstream Flatcar boot files are verified byte-identical to the pinned base ISO.
4. The installer **powers off** when done (rather than rebooting into the install media again). Static `network` in the seed is rejected; DHCP only.
5. Reproducibility is claimed only as content-identical manifest sections (`artifacts`, `hoss_files`, `base_iso`, `versions`) for equal inputs and `SOURCE_DATE_EPOCH`; byte-identical ISOs are not claimed.
6. `hossfab` does not sign. Digest/provenance in the manifest is not release authenticity (#87).

## Trusted-boot boundary (installer media trust)

- The trust anchor is `/opt/hoss/trust.json` inside the live initrd (RAM). It holds only build-input digests (flatcar image, k3s binary, airgap images) and install parameters, so it has no circular dependency on the manifest, the ISO or the initrd. `hoss-install.sh` verifies each media file against it with `sha256sum` (no custom crypto).
- The installer refuses to run if more than one volume is labelled `HOSS-ISO`, and a replacement manifest plus replacement payload on another volume fails the digest check. Both fail before the seed volume is probed and before any disk write (`tests/test_installer.py`).
- **UEFI boot files (GRUB pgp enforcement):** each build makes an ephemeral RSA-3072 GPG key, signs `/flatcar/vmlinuz`, `/flatcar/cpio.gz` and `/hoss/oem.cpio.gz` (the trust anchor) with detached `.sig` files, embeds only the public key in the GRUB EFI binary (`grub-mkstandalone --pubkey`) and sets `check_signatures=enforce` before `search`/`linux`/`initrd`. The private key is deleted before assembly. If `search --label HOSS-ISO` selects another volume (duplicate or attacker media), its unsigned or differently signed files are refused and boot fails closed, before any kernel or trust anchor executes. This is GRUB's built-in mechanism, not new cryptography, and it is **not** Secure Boot or release signing (#87); the key is per-build and `boot_auth` in the manifest records its fingerprint and the signed files' digests. The `.sig` files and public key are on the ISO (`/hoss/boot-pubkey.gpg`), so verify the ISO sha256 from your build host.
- **GRUB console lock:** `grub.cfg` sets `superusers` with a `password_pbkdf2` hash of a random per-build secret that is discarded, and both installer entries are `menuentry --unrestricted`. Unattended boot and the serial/VGA choices still work, but the GRUB command line, entry editing and `set check_signatures=no` need a password nobody holds. This is GRUB's documented access control. Whether OVMF/GRUB actually enforce it at runtime has not been exercised on a guest yet (needs the KVM run, including a check that the genuine ISO still boots unattended). Physical access to firmware setup or the boot medium itself is out of scope (#87).
- **Not protected:** the BIOS/syslinux path is NOT authenticated (manifest `boot_auth.bios_syslinux_authenticated: false`); there the installer's duplicate-media and trust-anchor checks are the only guard. An attacker who controls the boot medium itself (a complete replacement EFI image/ISO) controls everything it boots. Firmware Secure Boot and release signing are #87.
- **Installed-node state (bound to the OS disk):** the installer generates a random partition GUID per install and writes it to the GPT (`sgdisk -u`, verified with `blkid`). On every boot of the installed node `hoss-state.service` runs `/opt/bin/hoss-state-mount.sh <GUID>`, which (1) takes the root mount source from `findmnt`, resolving `/dev/disk/*` links and refusing device-mapper/overlay/odd names, (2) requires it to be a plain partition labelled `ROOT`, (3) takes that partition's parent disk, (4) requires partition 10 of that same disk to have the expected GUID and mounts exactly that device. It never uses the public `HOSS-STATE` label or a global `by-partuuid` lookup and refuses on missing, ambiguous or unexpected topology. An attached separate disk carrying the same GUID, an authentic k3s binary and an attacker manifest is never mounted (`StateMountTopology` fixtures). `hoss-k3s.service` also requires the mountpoint and re-checks the k3s digest (`/etc/hoss/k3s.sha256`) before each start. State stays writable.
- **State boundary:** attaching separate media cannot substitute state. Rewriting the installed OS disk or the genuine state partition itself is outside this control (the OS root is unencrypted and unsigned; #87). The helper was exercised against fake block topology only; the Flatcar root mount source and `PARTLABEL=ROOT` assumptions still need the real KVM run (a mismatch would fail closed and show up as a missing state mount, not a silent fallback).


## Seed authentication boundary (trusted-console contract)

Codex security finding (`discussion_r4997353294`): the installer asks on the install console for the expected seed sha256, so someone who can both attach their own `HOSS-SEED` and type on that console can enter the digest of their own seed.

- **What the contract provides.** Per the #79 design the digest is typed by the operator from the trusted preparation machine. It authenticates the *seed media* against the operator's out-of-band copy: a swapped or altered seed with the genuine digest is refused before any disk write (`StateBinding.test_substituted_seed_with_genuine_digest_refused_before_any_write`). Empty or malformed typed digests are also refused.
- **What it does not provide.** It does not authenticate the *console user*. The console is the operator channel in this release, so an attacker with console access is treated as the operator. `test_console_typed_digest_is_the_trust_input_documented_boundary` pins this behavior so it cannot change silently. Physical or provisioning access to the console during install is therefore outside the protected boundary. The mitigation is operational: install in a controlled location and do not leave a console reachable.
- **Retained, not changed.** Per #79 §7 this is the manual trusted-console contract: it authenticates operator-prepared seed bytes, not the person at the console, and a person controlling the trusted install console can provision the node. No claim of console authentication is made. Closing the gap needs a trust input that is not typed on the console and not on the attacker-attachable media: e.g. an operator-held public key (set in `hossfab.yaml` at build time and carried in the signed boot anchor) with the seed shipped as a detached signature (`ssh-keygen -Y verify` or gpg). That changes the #79 seed contract (new config field, new seed artifact, preparation-machine signing step) and cannot be runtime-verified here, so it is left for a lead decision. A baked credential, a per-ISO default password or public-ISO key would not help and is not proposed.

## Publish guarantee

`build` renames the ISO and then the manifest into `out/`. POSIX has no two-file atomic transaction, so:
- If a rename fails, new output is removed and the prior pair is restored; the build exits 7 with a structured message.
- After a crash or power loss between the two renames, `out/` may hold a new ISO with an old (or no) manifest. Detect it by checking the ISO sha256 against `iso.sha256` in the manifest; treat any mismatch as an unpublished build and rebuild.

## Runtime probe integrity

The QEMU runner fails (never passes) when a probe itself is faulty: pod queries must exit 0 with parseable rows including `kube-system` (bounded 300s wait for pods to settle), `curl` must exist and exit 7 or 28 for the egress-blocked claim, and `crictl images` must succeed. Covered by `tests/test_qemu_harness.py::ProbeIntegrityTests` with scripted fake serial answers; these are not boot evidence.

## Post-build scanner: disk-image coverage

A raw disk image (the decompressed Flatcar `.bin.bz2`) or a bare filesystem is **inspected, not treated as opaque bytes**. `hossfab/diskscan.py` parses the GPT (checksums verified), carves each partition sparsely from the stream, extracts the filesystem in user space (no mounts, loop devices or root) and runs every regular file back through the recursive scanner, so a gzip/zstd/bzip2/xz or tar layer inside a file in the image is unpacked and searched. Nested images (the btrfs `/usr` holds erofs sysext images with their own GPT) recurse to `MAX_DEPTH`.

- **Supported:** GPT with 512-byte sectors; ext2/3/4, btrfs, squashfs, vfat, erofs. Raw-scanned only (no filesystem to unpack): BIOS-boot and dm-verity hash/signature partitions, and all-zero partitions. A supported compressed/archive container at the very START of such a partition is inspected recursively; when sector alignment adds trailing zero padding, gzip/xz allow that padding, while bzip2 with trailing padding is refused (fail closed, exit 6). A bzip2 stream that consumes the entire partition without trailing bytes is inspected normally. The same bounded rule as a standalone file applies to a zero-led partition: an empty-tar prefix (at least 1024 zero bytes, any length, streamed) followed by a recognised tar/gzip/bzip2/xz/zstd/cpio header is inspected (or fails closed); disk/filesystem classification always comes first. Zero-led bytes whose first non-zero block is not such a header, and containers not at the start, are searched as raw bytes only.
- **Fails closed (exit 6):** MBR or 4Kn tables, bad GPT checksums, overlapping/out-of-range/truncated partitions, a non-empty partition with an unrecognised filesystem, an unsupported filesystem magic (xfs, ntfs, iso9660, f2fs), an extractor error or timeout. A missing extractor tool exits 7.
- **Bounds:** 32 GiB image, 16 GiB per partition, 4 GiB per extracted file (`RLIMIT_FSIZE`), 16 GiB / 1,000,000 files extracted per filesystem, 1800 s per extractor. Extractors run in their own process group and are killed on timeout or error; extraction trees and carved partitions are deleted after each partition (permissions are normalised first). There are no mounts to clean up.
- **Limit:** bytes outside a filesystem (partition slack, verity trees, deleted blocks, gaps) are searched only as raw bytes, so a plain-text canary there is found but a compressed one is not.

Regression fixtures (`make test-scan-disk`, Linux, no root): a bzip2-wrapped GPT+ext4 image with a gzip canary file (found), a clean control, btrfs/squashfs/erofs variants, slack/boot-partition canaries, and fail-closed cases (unknown filesystem, MBR, bad checksums, truncation, missing tool, timeout with process-group kill, size/file-count bounds). `HOSSFAB_REAL_FLATCAR_IMAGE=/path/flatcar_production_image.bin.bz2 python3 -m unittest tests.test_scan_disk` scans a real image (4757.2.6: clean, about 55 s).

## T8 secret-leak scan and first-boot scrub

T8 requires the seed hash and console password to exist only in `/etc/shadow` and `/usr/share/oem/config.ign`.

- **Enumeration:** `find -xdev` prunes `nsfs`, `proc` and `sysfs` mounts (for example `/run/netns/cni-*`, which fail on read with EINVAL), then `grep -lF -f` runs on regular files. Grep exit 2, a find error or an unreadable file prints `T8GREPERR` and fails the gate, so errors are never suppressed. Only the two absolute paths above are exempt.
- **Secrets stay out of argv:** the patterns are written to a file under `/dev/shm` by the shell builtin `printf`. No external process carries them, so audit/execve logging cannot copy them into the journal. Probe shell history is disabled.
- **Observed copies:** Ignition leaves `/etc/shadow-` (shadow-utils backup) and `/run/ignition.json`. `hoss-scrub.service` (one-shot, `/opt/bin/hoss-scrub.sh`, ordered before `hoss-k3s.service`) removes them, flushes, rotates and vacuums the journal, then writes `/etc/hoss/scrubbed`.
- **Journal match:** the journal is dumped with `journalctl --output=export`, which carries every decoded field (including `_CMDLINE`, `_COMM`, `_EXE`; the default and `-a` short formats omit them), and searched with `grep -aF`. On a match the gate prints only the field name (`T8SRC`, or `binary-field`), never values. Negative controls cover a credential in a text and in a length-prefixed `_CMDLINE`.

Limitations: none of this has been run on real Flatcar. The true journal source was not observed (hypothesis: Ignition or process-argument logging), and the effect of `journalctl --vacuum-size=1` is unverified. The lead's cloud replay must confirm both.

**Tar trailer policy.** Bytes after a tar's end-of-archive marker are never ignored. All-zero blocks are padding. The first non-zero block must begin a recognised archive or compressed header (tar, gzip, bzip2, zstd, xz), which is then inspected recursively; any other trailer (an unknown prefix such as one stray byte, plaintext, opaque bytes) is rejected with exit 6 (`unrecognised non-padding data after the tar end-of-archive marker`). The scanner does not search for magic past an unknown prefix. "Clean" therefore means the whole payload was inspected or is supported padding.

## Scanner extraction root (kernel-enforced byte and inode bound)

The post-build scan unpacks filesystems (ext, btrfs, squashfs, vfat, erofs) with user-space tools. Their output and their
stderr spool go ONLY to an admin-provisioned Linux tmpfs, so the kernel bounds aggregate bytes and inodes (the extractor
gets ENOSPC). Polling, per-file `RLIMIT_FSIZE` and the timeout remain as defense in depth. The builder is unprivileged: it
never mounts, never uses sudo and has no default or fallback location.

```
sudo mkdir -p /srv/hossfab-extract
sudo mount -t tmpfs -o size=16g,nr_inodes=1000000,nodev,nosuid,noexec,mode=1777 tmpfs /srv/hossfab-extract
export HOSSFAB_EXTRACT_ROOT=/srv/hossfab-extract        # unmount after the build
```

Contract (`diskscan.verify_extract_root`, checked before every extractor launch; any failure is exit 6 with a sanitized message):

| Requirement | Value |
|---|---|
| Env var | `HOSSFAB_EXTRACT_ROOT`, absolute, normalised, no symlink components |
| Path | exactly a mount point (last matching `/proc/self/mountinfo` entry), a directory writable by the scanner user |
| Filesystem | `tmpfs` |
| Mount options | `nosuid`, `nodev`, `noexec`; superblock options include explicit `size=` and `nr_inodes=` |
| Bytes | `statvfs` capacity 1 .. 16 GiB (`ROOT_MAX_BYTES`) |
| Inodes | `statvfs` inode total 1 .. 1,000,000 (`ROOT_MAX_INODES`); an unlimited tmpfs reports more and is refused |

Each extraction uses a private generated `0700` directory under the root, removed afterwards. If the destination ends
fully used (bytes or inodes) the extraction is treated as possibly truncated and fails closed. Carved partition files and
nested spools stay under the scanner's normal temp dir (not extractor output). Unextracted formats (tar, cpio, compressed
streams) do not need the root.

Tests: `tests/test_extract_quota.py` mounts real small tmpfs instances inside `unshare -Urm` (no root) and proves
hard-link-expansion and inode exhaustion are refused with nothing left behind; it SKIPS if the host forbids unprivileged
user namespaces (e.g. Ubuntu 24.04 AppArmor default). Extraction-dependent tests in `test_scan_disk`/`test_scan_formats`
SKIP unless a verified `HOSSFAB_EXTRACT_ROOT` is exported, so a CI job must mount the tmpfs first. Mocked `statvfs` is not
used to claim kernel enforcement.

The strict newc/crc cpio walk also searches every validated 110-byte header (all numeric fields, trailer included) with the
canary and pattern policy, not just member names and data.

### Scanner storage contract (carves and inherited paths)

- Partition/filesystem carves (`part.img`, `fs.img`) are created in a private 0700 directory ON the verified `HOSSFAB_EXTRACT_ROOT` tmpfs, next to extractor output, and are removed immediately after each partition. A disk image or bare filesystem is refused (exit 6) before any byte is read when the root is not verified; there is no fallback to ordinary temp storage.
- Every non-zero block is charged to the shared scratch budget (`SPOOL_MAX_BYTES`/`SPOOL_MAX_FILE`) BEFORE it is written. All-zero blocks become holes, which tmpfs does not charge; their logical size is bounded separately by the per-partition bound (16 GiB) checked before any write/truncate. Because carve and extraction share the tmpfs, a 16 GiB root bounds them together; exhaustion fails closed.
- `scan_iso` searches every inherited file, directory and symlink path (and symlink target) as metadata before contents, under the same policy as the content (patterns only for HOSS-authored trees, canary-only for inherited upstream members). A hit reports only the generic location `<ISO path metadata>`, never the name. Symlinks are not followed.
