"""HOSS-authored boot payload: live Ignition, initrd overlay (newc cpio), GRUB/syslinux configs, EFI image."""
import gzip
import io
import json
import os
import shutil
import subprocess
import tempfile
from urllib.parse import quote

from .errors import HossfabError, ASSEMBLY

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(HERE, "installer", "hoss-install.sh")
JUMPBOX_HOST = os.path.join(HERE, "jumpbox", "host")
# (file in appliance/jumpbox/host, path in the live/installer environment, mode)
JUMPBOX_ASSETS = (("hoss-jumpbox", "/opt/hoss/jumpbox/hoss-jumpbox", 0o755),
                  ("manifests.yaml", "/opt/hoss/jumpbox/manifests.yaml", 0o444),
                  ("audit-policy.yaml", "/opt/hoss/jumpbox/audit-policy.yaml", 0o444))
# Per-identity layout (#83, NOT activated): the only layout string the assembly boundary accepts. The public config/build never selects it.
JUMPBOX_LAYOUT = "per-identity/v1"
PER_IDENTITY_ASSETS = (("hoss-topology", "/opt/hoss/jumpbox/hoss-topology", 0o755),
                       ("topology.yaml", "/opt/hoss/jumpbox/topology.yaml", 0o444),
                       ("backend.yaml.tmpl", "/opt/hoss/jumpbox/backend.yaml.tmpl", 0o444),
                       ("audit-policy.yaml", "/opt/hoss/jumpbox/audit-policy.yaml", 0o444))
KERNEL_ARGS ="flatcar.first_boot=1 console=tty0 console=ttyS0,115200n8"

UNIT = """[Unit]
Description=HOSS appliance installer
After=systemd-udev-settle.service local-fs.target
Wants=systemd-udev-settle.service
[Service]
Type=oneshot
ExecStart=/bin/bash /opt/hoss/hoss-install.sh
StandardInput=null
TimeoutStartSec=infinity
[Install]
WantedBy=multi-user.target
"""


def require_tools(*tools):
    missing = [t for t in tools if shutil.which(t) is None]
    if missing:
        raise HossfabError(ASSEMBLY, f"missing required host tool(s): {', '.join(missing)}")


def installer_bytes():
    with open(INSTALLER, "rb") as f:
        return f.read()


def _refuse_jumpbox(params):
    if params.get("jumpbox") or "jumpbox" in params and "jumpbox_layout" in params:
        raise ValueError("the shared-operator jumpbox payload is unavailable (no per-identity execution boundary); refusing to assemble it")
    if "jumpbox_layout" in params and not (isinstance(params["jumpbox_layout"], str) and params["jumpbox_layout"] == JUMPBOX_LAYOUT):
        raise ValueError("unsupported jumpbox layout; refusing to assemble it")


def trust_bytes(artifacts, params):
    """Trust anchor carried INSIDE the booted initrd (live Ignition), not on the media volume.

    Holds only digests/paths/parameters that are build inputs (known before assembly), so there is no
    circular dependency on the ISO, the manifest or the initrd itself. artifacts: [(name, path_in_iso, sha256)].
    """
    _refuse_jumpbox(params)
    doc = {"schema": "hossfab.hoss.dev/trust/v1",
           "artifacts": [{"name": n, "path_in_iso": p, "sha256": d} for n, p, d in artifacts],
           "params": params}
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()


def live_ignition(trust):
    script = installer_bytes().decode()
    extra = []
    _refuse_jumpbox(json.loads(trust).get("params", {}))
    if json.loads(trust).get("params", {}).get("jumpbox_layout") == JUMPBOX_LAYOUT:
        for name, dest, mode in PER_IDENTITY_ASSETS:
            with open(os.path.join(JUMPBOX_HOST, name), "rb") as f:
                extra.append({"path": dest, "mode": mode, "overwrite": True, "contents": {"source": "data:," + quote(f.read().decode(), safe="")}})
    elif json.loads(trust).get("params", {}).get("jumpbox") is True:
        # Host-side jumpbox assets travel in the booted initrd (same trust path as the installer), never from the media volume.
        for name, dest, mode in JUMPBOX_ASSETS:
            with open(os.path.join(JUMPBOX_HOST, name), "rb") as f:
                extra.append({"path": dest, "mode": mode, "overwrite": True, "contents": {"source": "data:," + quote(f.read().decode(), safe="")}})
    ign = {
        "ignition": {"version": "3.3.0"},
        "storage": {"files": [{"path": "/opt/hoss/hoss-install.sh", "mode": 0o755, "overwrite": True,
                               "contents": {"source": "data:," + quote(script, safe="")}},
                              {"path": "/opt/hoss/trust.json", "mode": 0o444, "overwrite": True,
                               "contents": {"source": "data:," + quote(trust.decode(), safe="")}}] + extra},
        "systemd": {"units": [{"name": "hoss-install.service", "enabled": True, "contents": UNIT}]},
    }
    return (json.dumps(ign, indent=1, sort_keys=True) + "\n").encode()


def _newc(entries, mtime):
    """Deterministic newc cpio. entries: [(name, mode, data)] (data None for dirs)."""
    buf = io.BytesIO()
    ino = 1
    for name, mode, data in entries:
        data = data or b""
        nm = name.encode() + b"\0"
        hdr = "070701" + "".join("%08X" % v for v in (
            ino, mode, 0, 0, 1, mtime, len(data), 0, 0, 0, 0, len(nm), 0))
        buf.write(hdr.encode() + nm)
        buf.write(b"\0" * ((4 - (110 + len(nm)) % 4) % 4))
        buf.write(data)
        buf.write(b"\0" * ((4 - len(data) % 4) % 4))
        ino += 1
    nm = b"TRAILER!!!\0"
    buf.write(("070701" + "".join("%08X" % v for v in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(nm), 0))).encode() + nm)
    buf.write(b"\0" * ((4 - (110 + len(nm)) % 4) % 4))
    return buf.getvalue()


def oem_cpio_gz(epoch, trust):
    ign = live_ignition(trust)
    raw = _newc([("usr", 0o040755, None), ("usr/share", 0o040755, None), ("usr/share/oem", 0o040755, None),
                 ("usr/share/oem/config.ign", 0o100644, ign)], epoch)
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=9) as g:
        g.write(raw)
    return out.getvalue()


def syslinux_cfg():
    return f"""default hoss
prompt 1
timeout 30

label hoss
  menu default
  kernel /flatcar/vmlinuz
  append initrd=/flatcar/cpio.gz,/hoss/oem.cpio.gz {KERNEL_ARGS} hoss.console=ttyS0

label hoss-vga
  kernel /flatcar/vmlinuz
  append initrd=/flatcar/cpio.gz,/hoss/oem.cpio.gz {KERNEL_ARGS} hoss.console=tty1
""".encode()


def boot_signing(workdir, files):
    """Ephemeral per-build GPG key (GRUB's established pgp/verify mechanism, no custom crypto).

    Signs each file in `files` {iso_path: local_path} with a detached binary signature (<local>.sig) and returns
    (pubkey_bytes, fingerprint, {iso_path: sig_local_path}). The private key lives only in a temp GNUPGHOME that
    is deleted before returning, so nothing outside this build can produce a valid signature for the embedded key.
    """
    require_tools("gpg")
    home = tempfile.mkdtemp(prefix=".bootkey-", dir=workdir)
    os.chmod(home, 0o700)
    env = {**os.environ, "GNUPGHOME": home}

    def g(*a):
        r = subprocess.run(["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "", *a],
                           env=env, capture_output=True)
        if r.returncode != 0:
            raise HossfabError(ASSEMBLY, "boot signing failed at: gpg " + a[0])
        return r.stdout
    try:
        g("--quick-generate-key", "hoss-boot-ephemeral", "rsa3072", "sign", "never")
        fpr = [l.split(":")[9] for l in g("--with-colons", "--list-keys").decode().splitlines() if l.startswith("fpr:")][0]
        pub = g("--export")
        sigs = {}
        for iso_path, local in files.items():
            sig = local + ".sig"
            g("--digest-algo", "SHA256", "--detach-sign", "-o", sig, local)
            sigs[iso_path] = sig
        return pub, fpr, sigs
    finally:
        shutil.rmtree(home, ignore_errors=True)


def grub_pbkdf2_hash(secret=None, iterations=100000):
    """GRUB `password_pbkdf2` hash (grub.pbkdf2.sha512.<iter>.<salt>.<hash>) via stdlib PBKDF2-HMAC-SHA512.

    The secret is random and discarded: nobody holds the password, so the GRUB console, menu editing and
    `set check_signatures=no` are unreachable. Entries are `--unrestricted`, so unattended boot is preserved.
    """
    import hashlib
    secret = secret if secret is not None else os.urandom(32).hex().encode()
    salt = os.urandom(64)
    dk = hashlib.pbkdf2_hmac("sha512", secret, salt, iterations, 64)
    return f"grub.pbkdf2.sha512.{iterations}.{salt.hex().upper()}.{dk.hex().upper()}"


def grub_cfg(pw_hash=None):
    pw_hash = pw_hash or grub_pbkdf2_hash()
    base = "search --no-floppy --label HOSS-ISO --set=root\n    linux /flatcar/vmlinuz {args} hoss.console={con}\n    initrd /flatcar/cpio.gz /hoss/oem.cpio.gz\n"
    return f"""# Fail closed: every file read by linux/initrd must carry a valid detached signature (<file>.sig) from the
# key embedded in this EFI binary. Unsigned or modified boot files (e.g. on a second HOSS-ISO volume) are refused.
set check_signatures=enforce
export check_signatures
# Lock the GRUB CLI and menu editing (GRUB manual, "Authentication and authorisation"): a superuser exists whose
# password nobody knows, so only the two --unrestricted entries below can run. Without this an unauthenticated
# console user could `set check_signatures=no`.
set superusers="hossboot"
password_pbkdf2 hossboot {pw_hash}
set timeout=3
set default=0
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
menuentry --unrestricted "HOSS appliance installer (digest entry on serial console ttyS0)" {{
    {base.format(args=KERNEL_ARGS, con="ttyS0")}}}
menuentry --unrestricted "HOSS appliance installer (digest entry on VGA console tty1)" {{
    {base.format(args=KERNEL_ARGS, con="tty1")}}}
""".encode()


def efi_image(workdir, epoch, pubkey):
    """FAT ESP image holding a standalone GRUB EFI binary (embedded config). Returns path."""
    require_tools("grub-mkstandalone", "mkfs.vfat", "mmd", "mcopy")
    cfg = os.path.join(workdir, "grub.cfg")
    with open(cfg, "wb") as f:
        f.write(grub_cfg())
    efi = os.path.join(workdir, "BOOTX64.EFI")
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    r = subprocess.run(["grub-mkstandalone", "-O", "x86_64-efi", "--compress=xz",
                        "--modules=part_gpt part_msdos iso9660 search search_label linux serial terminal normal configfile echo pgp gcry_rsa gcry_sha256 gcry_sha512 pbkdf2 password_pbkdf2",
                        "--pubkey=" + pubkey,
                        "-o", efi, f"boot/grub/grub.cfg={cfg}"], env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise HossfabError(ASSEMBLY, "grub-mkstandalone failed: " + r.stderr.strip()[-300:])
    img = os.path.join(workdir, "efiboot.img")
    with open(img, "wb") as f:
        f.truncate(8 * 1024 * 1024)
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch), "MTOOLS_SKIP_CHECK": "1"}
    for cmd in (["mkfs.vfat", "-F", "12", "-i", "484F5353", "-n", "HOSSEFI", "--invariant", img],
                ["mmd", "-i", img, "::EFI", "::EFI/BOOT"],
                ["mcopy", "-i", img, efi, "::EFI/BOOT/BOOTX64.EFI"]):
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise HossfabError(ASSEMBLY, f"{cmd[0]} failed: {r.stderr.strip()[-300:]}")
    return img
