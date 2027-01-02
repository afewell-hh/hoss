"""`hossfab build`: validate -> resolve artifacts -> assemble ISO -> scan -> manifest -> atomic publish."""
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import __version__, artifacts, config, payload, scan
from .errors import HossfabError, ASSEMBLY, SCAN, ARTIFACT

ART_PATH = {"flatcar-image": "hoss/artifacts/flatcar_production_image.bin.bz2",
            "k3s-binary": "hoss/artifacts/k3s",
            "k3s-airgap-images": "hoss/artifacts/k3s-airgap-images-amd64.tar.zst"}
JUMPBOX_ART_PATH = {"jumpbox-image": "hoss/artifacts/hoss-jumpbox-image.tar"}
BASE_REQUIRED = ("/flatcar/vmlinuz", "/flatcar/cpio.gz")
TOOLS = ("xorriso", "grub-mkstandalone", "mkfs.vfat", "mmd", "mcopy", "gpg", "zstd")


def _git_source(repo):
    def g(*a):
        r = subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    commit = g("rev-parse", "HEAD")
    if not commit:
        return {"source_commit": "unknown", "source_dirty": None}
    return {"source_commit": commit, "source_dirty": bool(g("status", "--porcelain", "--", "appliance"))}


def _epoch():
    if os.environ.get("SOURCE_DATE_EPOCH", "").isdigit():
        return int(os.environ["SOURCE_DATE_EPOCH"])
    return int(datetime.datetime.now(datetime.timezone.utc).timestamp())


def _canaries():
    """Optional literal canary strings (one per line) for exclusion/negative tests. Never printed."""
    p = os.environ.get("HOSSFAB_SCAN_CANARY_FILE")
    if not p:
        return []
    with open(p, "rb") as f:
        return [l.strip() for l in f.read().splitlines() if l.strip()]


def _replace(src, dst):   # seam for fault injection
    os.replace(src, dst)


def _publish(pairs, tmp):
    """Publish ISO then manifest. Not a two-file atomic transaction (POSIX has none).

    Guarantees: each rename is atomic; if any rename raises, new outputs are removed and the prior
    pair (if any) is restored, so a failed build never leaves a mixed new/old pair. A crash or power
    loss BETWEEN the renames can leave the new ISO beside the old manifest (or none): consumers must
    check iso.sha256 in the manifest against the ISO, which detects that mix.
    """
    saved, placed = [], []
    try:
        for _, dst in pairs:
            if os.path.exists(dst):
                bak = os.path.join(tmp, "prev-" + os.path.basename(dst))
                _replace(dst, bak)
                saved.append((bak, dst))
        for src, dst in pairs:
            _replace(src, dst)
            placed.append(dst)
    except OSError as e:
        for dst in placed:
            try:
                os.unlink(dst)
            except OSError:
                pass
        restore_failed = []
        for bak, dst in saved:
            try:
                os.replace(bak, dst)
            except OSError:
                restore_failed.append(os.path.basename(dst))
        note = f"; could NOT restore prior output: {', '.join(restore_failed)}" if restore_failed else "; prior output (if any) restored"
        raise HossfabError(ASSEMBLY, f"publishing output failed ({e.strerror or type(e).__name__}); new output removed{note}")


def assemble_payload(doc, resolved, epoch, layout=None):
    """The ONE assembly path for artifact paths, trust params, trust anchor and the OEM initrd overlay (used by build()).

    layout=None is the only value the public build uses (node-only). layout=payload.JUMPBOX_LAYOUT is reachable only through this
    internal boundary (not config, CLI or env): it binds the single jumpbox-image archive entry and carries the per-identity controller
    assets in live Ignition. Nothing here publishes or activates anything. Returns (art_path, params, trust, oem_cpio_gz).
    """
    art_path = dict(ART_PATH)
    params = {"state_min_gib": doc["node"]["disk"]["state_min_gib"],
              "state_partition_label": doc["node"]["disk"]["state_partition_label"],
              "hostname_default": doc["node"]["hostname_default"]}
    if layout is not None:
        if layout != payload.JUMPBOX_LAYOUT:
            raise HossfabError(ASSEMBLY, "unsupported jumpbox layout; refusing to assemble")
        entry = resolved.get("jumpbox-image")
        if not entry or not isinstance(entry.get("sha256"), str) or len(entry["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in entry["sha256"]):
            raise HossfabError(ASSEMBLY, "per-identity layout requires exactly one sha256-pinned jumpbox-image archive")
        art_path.update(JUMPBOX_ART_PATH)
        params["jumpbox_layout"] = layout
    missing = [n for n in art_path if n not in resolved]
    if missing:
        raise HossfabError(ASSEMBLY, f"missing resolved artifact(s): {', '.join(missing)}")
    try:
        trust = payload.trust_bytes([(n, art_path[n], resolved[n]["sha256"]) for n in art_path], params)
        oem = payload.oem_cpio_gz(epoch, trust)
    except (ValueError, OSError) as e:
        raise HossfabError(ASSEMBLY, f"payload assembly refused: {e}")
    return art_path, params, trust, oem


def artifact_rows(resolved, art_path):
    """Manifest records for payload artifacts, excluding host paths."""
    return [{"name": n, "source": resolved[n]["source"], "sha256": resolved[n]["sha256"],
             "size": resolved[n]["size"], "path_in_iso": art_path[n],
             "signature_verified": resolved[n]["signature_verified"]} for n in art_path]


def build(cfg_path, out, repo_root):
    doc, raw, base = config.check(cfg_path, out)
    payload.require_tools(*TOOLS)
    epoch = _epoch()
    resolved = artifacts.resolve(doc, base)
    ver = doc["versions"]["hoss_appliance"]
    jumpbox = doc["jumpbox"]["mode"] == "container"
    if jumpbox:   # defence in depth: config.check already rejects it; nothing is staged or written for this mode
        raise HossfabError(ASSEMBLY, "jumpbox.mode: container is unavailable (no per-identity execution boundary); refusing to build")
    out_dir = os.path.join(base, doc["build"]["output_dir"])
    os.makedirs(out_dir, exist_ok=True)
    final_iso = os.path.join(out_dir, f"hoss-appliance-{ver}.iso")
    final_man = os.path.join(out_dir, f"hoss-appliance-{ver}.manifest.json")

    with tempfile.TemporaryDirectory(prefix=".hossfab-build-", dir=out_dir) as tmp:
        # --- stage HOSS-authored payload ---
        stage = os.path.join(tmp, "stage")
        os.makedirs(os.path.join(stage, "hoss", "install"))
        os.makedirs(os.path.join(stage, "boot"))
        os.makedirs(os.path.join(stage, "syslinux"))
        script = payload.installer_bytes()
        art_path, params, trust, oem = assemble_payload(doc, resolved, epoch)   # no jumpbox_layout key: node-only trust anchor unchanged
        files = {
            "hoss/hossfab.yaml": config.canonical_config_bytes(doc),
            "hoss/install/hoss-install.sh": script,
            "hoss/oem.cpio.gz": oem,
            "syslinux/syslinux.cfg": payload.syslinux_cfg(),
        }
        files["hoss/install-params.json"] = (json.dumps(params, indent=1, sort_keys=True) + "\n").encode()
        for rel, data in files.items():
            with open(os.path.join(stage, rel), "wb") as f:
                f.write(data)
        # --- base ISO (pinned upstream live ISO): extract boot files, sign every file GRUB executes ---
        base_iso = resolved["flatcar-live-iso"]["path"]
        base_sha, to_sign = {}, {}
        os.makedirs(os.path.join(tmp, "bootsrc"))
        for p in BASE_REQUIRED:
            t = os.path.join(tmp, "bootsrc", p.strip("/").replace("/", "_"))
            r = subprocess.run(["xorriso", "-osirrox", "on", "-indev", base_iso, "-extract", p, t], capture_output=True, text=True)
            if r.returncode != 0:
                raise HossfabError(ASSEMBLY, f"base ISO lacks {p}")
            base_sha[p] = artifacts.sha256_file(t)
            to_sign[p] = t
        to_sign["/hoss/oem.cpio.gz"] = os.path.join(stage, "hoss", "oem.cpio.gz")
        pubkey, boot_fpr, boot_sigs = payload.boot_signing(tmp, to_sign)
        pub_path = os.path.join(tmp, "boot-pubkey.gpg")
        with open(pub_path, "wb") as f:
            f.write(pubkey)
        shutil.copyfile(pub_path, os.path.join(stage, "hoss", "boot-pubkey.gpg"))
        shutil.copyfile(payload.efi_image(tmp, epoch, pub_path), os.path.join(stage, "boot", "efiboot.img"))

        manifest = {
            "schema": "hossfab.hoss.dev/manifest/v1alpha1",
            "appliance_version": ver,
            "built_from": {"source_config_sha256": hashlib.sha256(raw).hexdigest(),
                           "config_sha256": hashlib.sha256(files["hoss/hossfab.yaml"]).hexdigest(), "hossfab_version": __version__,
                           **_git_source(repo_root),
                           "installer_sha256": hashlib.sha256(script).hexdigest(),
                           "trust_anchor_sha256": hashlib.sha256(trust).hexdigest(),
                           "build_host": os.uname().nodename,
                           "built_at": datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
            "versions": {"flatcar": doc["versions"]["flatcar"], "k3s": doc["versions"]["k3s"]},
            "artifacts": artifact_rows(resolved, art_path),
            "base_iso": {"name": "flatcar-live-iso", "source": resolved["flatcar-live-iso"]["source"],
                         "sha256": resolved["flatcar-live-iso"]["sha256"],
                         "signature_verified": resolved["flatcar-live-iso"]["signature_verified"]},
            "boot_auth": {"scheme": "grub-pgp-ephemeral-rsa3072", "key_fingerprint": boot_fpr, "enforced_in": "uefi-grub",
                          "signed": {k: base_sha.get(k) or hashlib.sha256(files["hoss/oem.cpio.gz"]).hexdigest() for k in sorted(boot_sigs)},
                          "bios_syslinux_authenticated": False},
            "hoss_files": {rel: hashlib.sha256(d).hexdigest() for rel, d in sorted(files.items())},
            "scan": {"rules_version": "1", "result": "pending"},
            "secrets_in_iso": False,
        }
        embedded = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
        with open(os.path.join(stage, "hoss", "manifest.json"), "wb") as f:
            f.write(embedded)

        # --- assemble ---
        tmp_iso = os.path.join(tmp, "out.iso")
        cmd = ["xorriso", "-indev", base_iso, "-outdev", tmp_iso, "-volid", "HOSS-ISO",
               "-boot_image", "any", "replay",
               "-map", os.path.join(stage, "hoss", "oem.cpio.gz"), "/hoss/oem.cpio.gz",
               "-map", os.path.join(stage, "hoss", "manifest.json"), "/hoss/manifest.json",
               "-map", os.path.join(stage, "hoss", "install-params.json"), "/hoss/install-params.json",
               "-map", os.path.join(stage, "hoss", "hossfab.yaml"), "/hoss/hossfab.yaml",
               "-map", os.path.join(stage, "hoss", "install", "hoss-install.sh"), "/hoss/install/hoss-install.sh",
               "-map", os.path.join(stage, "hoss", "boot-pubkey.gpg"), "/hoss/boot-pubkey.gpg",
               "-map", os.path.join(stage, "syslinux", "syslinux.cfg"), "/syslinux/syslinux.cfg",
               "-map", os.path.join(stage, "boot", "efiboot.img"), "/boot/efiboot.img"]
        for ip, sg in boot_sigs.items():
            cmd += ["-map", sg, ip + ".sig"]
        for n, p in art_path.items():
            cmd += ["-map", resolved[n]["path"], "/" + p]
        cmd += ["-boot_image", "any", "next", "-boot_image", "any", "efi_path=/boot/efiboot.img",
                "-boot_image", "any", "platform_id=0xef", "-boot_image", "any", "emul_type=no_emulation", "-commit"]
        env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0 or not os.path.isfile(tmp_iso):
            raise HossfabError(ASSEMBLY, "xorriso failed: " + (r.stderr.strip()[-400:] or r.stdout.strip()[-400:]))

        # --- post-build scan: any hit deletes output (tmp dir) ---
        try:
            scan.scan_iso(tmp_iso, base_sha, _canaries())
        except scan.Finding as f:
            raise HossfabError(SCAN, f"post-build scan hit in {f.where} (rule {f.rule}); output deleted; value not shown")
        manifest["scan"]["result"] = "clean"

        iso_sha = artifacts.sha256_file(tmp_iso)
        final = dict(manifest)
        final["iso"] = {"sha256": iso_sha, "size": os.path.getsize(tmp_iso), "volume_label": "HOSS-ISO", "boot": ["bios-isolinux", "uefi-el-torito-grub"]}
        final["embedded_manifest_note"] = "ISO /hoss/manifest.json is this document minus iso.* and scan.result (not self-referential)"
        man_tmp = os.path.join(tmp, "manifest.json")
        with open(man_tmp, "w") as f:
            json.dump(final, f, indent=1, sort_keys=True)
            f.write("\n")
        _publish([(tmp_iso, final_iso), (man_tmp, final_man)], tmp)
    print(f"built {final_iso}\n  sha256 {iso_sha}\nmanifest {final_man}", file=out)
    return final_iso, final_man
