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
KERNEL_ARGS = "flatcar.first_boot=1 console=tty0 console=ttyS0,115200n8"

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


def trust_bytes(artifacts, params):
    """Trust anchor carried INSIDE the booted initrd (live Ignition), not on the media volume.

    Holds only digests/paths/parameters that are build inputs (known before assembly), so there is no
    circular dependency on the ISO, the manifest or the initrd itself. artifacts: [(name, path_in_iso, sha256)].
    """
    doc = {"schema": "hossfab.hoss.dev/trust/v1",
           "artifacts": [{"name": n, "path_in_iso": p, "sha256": d} for n, p, d in artifacts],
           "params": params}
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()


def live_ignition(trust):
    script = installer_bytes().decode()
    ign = {
        "ignition": {"version": "3.3.0"},
        "storage": {"files": [{"path": "/opt/hoss/hoss-install.sh", "mode": 0o755, "overwrite": True,
                               "contents": {"source": "data:," + quote(script, safe="")}},
                              {"path": "/opt/hoss/trust.json", "mode": 0o444, "overwrite": True,
                               "contents": {"source": "data:," + quote(trust.decode(), safe="")}}]},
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


def grub_cfg():
    base = "search --no-floppy --label HOSS-ISO --set=root\n    linux /flatcar/vmlinuz {args} hoss.console={con}\n    initrd /flatcar/cpio.gz /hoss/oem.cpio.gz\n"
    return f"""set timeout=3
set default=0
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
menuentry "HOSS appliance installer (digest entry on serial console ttyS0)" {{
    {base.format(args=KERNEL_ARGS, con="ttyS0")}}}
menuentry "HOSS appliance installer (digest entry on VGA console tty1)" {{
    {base.format(args=KERNEL_ARGS, con="tty1")}}}
""".encode()


def efi_image(workdir, epoch):
    """FAT ESP image holding a standalone GRUB EFI binary (embedded config). Returns path."""
    require_tools("grub-mkstandalone", "mkfs.vfat", "mmd", "mcopy")
    cfg = os.path.join(workdir, "grub.cfg")
    with open(cfg, "wb") as f:
        f.write(grub_cfg())
    efi = os.path.join(workdir, "BOOTX64.EFI")
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    r = subprocess.run(["grub-mkstandalone", "-O", "x86_64-efi", "--compress=xz",
                        "--modules=part_gpt part_msdos iso9660 search search_label linux serial terminal normal configfile echo",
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
