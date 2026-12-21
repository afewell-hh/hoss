import bz2
import contextlib
import copy
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from hossfab import cli  # noqa: E402

EXAMPLE = os.path.join(ROOT, "examples", "hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml")
BUILD_TOOLS = ("xorriso", "grub-mkstandalone", "mkfs.vfat", "mmd", "mcopy", "gpg", "zstd")


def have_build_tools():
    return all(shutil.which(t) for t in BUILD_TOOLS)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def example_doc():
    with open(EXAMPLE) as f:
        return yaml.safe_load(f)


def write_cfg(directory, doc, name="hossfab.yaml"):
    p = os.path.join(directory, name)
    with open(p, "w") as f:
        yaml.safe_dump(doc, f, sort_keys=False)
    return p


class Fixture:
    """A tiny, fully local build input set (file:// sources, fixture base ISO). Not a boot fixture."""

    def __init__(self, tmp, extra_k3s=b"", extra_airgap_tar_member=None, offline=True, base_extra=None):
        self.tmp = tmp
        self.dl = os.path.join(tmp, "dl")
        os.makedirs(self.dl)
        base_tree = os.path.join(tmp, "basetree")
        os.makedirs(os.path.join(base_tree, "flatcar"))
        os.makedirs(os.path.join(base_tree, "syslinux"))
        open(os.path.join(base_tree, "flatcar", "vmlinuz"), "wb").write(b"fixture-kernel")
        open(os.path.join(base_tree, "flatcar", "cpio.gz"), "wb").write(b"fixture-initrd")
        open(os.path.join(base_tree, "syslinux", "syslinux.cfg"), "wb").write(b"default flatcar\n")
        for rel, data in (base_extra or {}).items():   # inherited base-ISO members outside /hoss,/boot,/syslinux
            os.makedirs(os.path.dirname(os.path.join(base_tree, rel)), exist_ok=True)
            open(os.path.join(base_tree, rel), "wb").write(data)
        subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-V", "CDROM", "-o", os.path.join(self.dl, "base.iso"), base_tree],
                       check=True, capture_output=True)
        open(os.path.join(self.dl, "image.bin.bz2"), "wb").write(bz2.compress(b"fixture-flatcar-image" * 100))
        open(os.path.join(self.dl, "k3s"), "wb").write(b"#!/bin/sh\necho fixture k3s\n" + extra_k3s)
        tarp = os.path.join(self.dl, "air.tar")
        with tarfile.open(tarp, "w") as t:
            data = b"image layer\n" + (extra_airgap_tar_member or b"")
            ti = tarfile.TarInfo("images/layer.txt")
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        subprocess.run(["zstd", "-q", "-f", tarp, "-o", tarp + ".zst"], check=True)
        os.unlink(tarp)
        self.files = {"flatcar-live-iso": "base.iso", "flatcar-image": "image.bin.bz2", "k3s-binary": "k3s", "k3s-airgap-images": "air.tar.zst"}
        self.doc = example_doc()
        self.doc["build"].update({"output_dir": "./out", "cache_dir": "./cache", "offline": offline})
        for a in self.doc["artifacts"]:
            f = os.path.join(self.dl, self.files[a["name"]])
            a["source"] = a["source"] if False else "file://" + f
            a["sha256"] = sha(open(f, "rb").read())
            a.pop("signature", None)
        # fixture URLs no longer carry the version string; validation only checks https:// sources for that
        self.cfg_dir = os.path.join(tmp, "work")
        os.makedirs(self.cfg_dir)
        self.warm_cache()

    def warm_cache(self):
        c = os.path.join(self.cfg_dir, "cache", "sha256")
        os.makedirs(c, exist_ok=True)
        for a in self.doc["artifacts"]:
            shutil.copyfile(os.path.join(self.dl, self.files[a["name"]]), os.path.join(c, a["sha256"]))

    def cfg(self, doc=None):
        return write_cfg(self.cfg_dir, doc or self.doc)

    def out_dir(self):
        return os.path.join(self.cfg_dir, "out")


def need_extract_root(tc):
    """Filesystem-extracting scanner tests need the admin-provisioned bounded tmpfs (HOSSFAB_EXTRACT_ROOT).
    Without a VERIFIED one they are SKIPPED (never faked by a mock): the scanner itself refuses to extract."""
    from hossfab import diskscan
    from hossfab.errors import HossfabError
    try:
        diskscan.verify_extract_root()
    except HossfabError as e:
        tc.skipTest("no verified kernel-bounded extraction root: " + e.message[:120])
