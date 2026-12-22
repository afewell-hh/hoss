"""Assemble the offline apps bundle: charts, rendered manifests, image archives, node scripts, manifest + checksums.

Layout (relative to the bundle root, shipped to /var/lib/hoss/apps on the node by the installer integration):
  BUNDLE.json  SHA256SUMS  inventory.json  charts/*.tgz  manifests/*.yaml  images/<name>.tar  bin/*  systemd/hoss-apps.service
"""
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile

from .errors import AppsError
from . import render as rnd
from .inventory import DIGEST_RE, image_by_name

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_MANIFESTS = ("00-namespaces.yaml",)  # no Loki NodePort: Loki is ClusterIP-only (see docs/appliance/APPS.md section 3)
NODE_FILES = {"scripts/hoss-apps-install.sh": "bin/hoss-apps-install.sh", "scripts/hoss-apps-health.sh": "bin/hoss-apps-health.sh", "scripts/hoss-apps-proof.sh": "bin/hoss-apps-proof.sh",
              "scripts/hoss-apps.service": "systemd/hoss-apps.service"}


def _sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def trusted_platform_digest(index_raw, pin, svc="bundle"):
    """linux/amd64 manifest digest, derived ONLY from raw index bytes whose sha256 equals the inventory pin."""
    if _sha(index_raw) != pin:
        raise AppsError(svc, f"index content does not hash to the pinned digest {pin[:19]}...")
    try:
        doc = json.loads(index_raw)
    except ValueError:
        raise AppsError(svc, "pinned index is not valid JSON")
    if "manifests" not in doc:      # the pin is itself a single-platform image manifest
        return pin
    cand = [m for m in doc["manifests"] if (m.get("platform") or {}).get("os") == "linux"
            and (m.get("platform") or {}).get("architecture") == "amd64"]
    if len(cand) != 1 or not DIGEST_RE.match(cand[0].get("digest", "")):
        raise AppsError(svc, "pinned index has no unique linux/amd64 manifest")
    return cand[0]["digest"]


def verify_archive(archive, index_raw, pin, svc="bundle"):
    """Verify an oci-archive against the pinned index digest: its single manifest must be the pin's linux/amd64 entry and
    every blob (manifest, config, layers) must exist in the archive and hash to the digest named by that manifest.
    Nothing is trusted from the archive itself. Returns the platform manifest digest."""
    plat = trusted_platform_digest(index_raw, pin, svc)

    def bad(why):
        return AppsError(svc, f"image archive {os.path.basename(archive)} does not match pin {pin[:19]}...: {why}")
    try:
        with tarfile.open(archive) as t:
            def blob(d):
                try:
                    return t.extractfile("blobs/sha256/" + d.split(":", 1)[1])
                except KeyError:
                    return None
            ms = json.load(t.extractfile("index.json")).get("manifests") or []
            if len(ms) != 1 or ms[0].get("digest") != plat:
                raise bad("archive manifest is not the pinned linux/amd64 manifest")
            f = blob(plat)
            if f is None:
                raise bad("manifest blob missing")
            mraw = f.read()
            if _sha(mraw) != plat:
                raise bad("manifest blob content hash mismatch")
            m = json.loads(mraw)
            if not m.get("config") or not m.get("layers"):
                raise bad("manifest lacks config or layers")
            for d in [m["config"]] + list(m["layers"]):
                dg = d.get("digest", "")
                if not DIGEST_RE.match(dg):
                    raise bad("malformed blob digest")
                f = blob(dg)
                if f is None:
                    raise bad(f"blob {dg[:19]}... missing")
                h = hashlib.sha256()
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
                if "sha256:" + h.hexdigest() != dg:
                    raise bad(f"blob {dg[:19]}... content hash mismatch")
    except AppsError:
        raise
    except (tarfile.TarError, OSError, ValueError, KeyError, AttributeError, TypeError):
        raise bad("not a readable OCI archive")
    return plat


def _fetch_index(im, svc, path, stage):
    """Download + verify the pinned index. `stage` is a private (0700, random-name) directory made by the caller: nothing is
    written to a predictable cache path, so a cache-controlled symlink is never followed/truncated. `os.replace` publishes
    atomically and replaces (never follows) whatever is at `path`."""
    repo = im["ref"].rsplit(":", 1)[0]
    r = subprocess.run(["skopeo", "inspect", "--raw", f"docker://{repo}@{im['digest']}"], capture_output=True)
    if r.returncode != 0 or _sha(r.stdout) != im["digest"]:
        raise AppsError(svc, f"cannot fetch a verified index for image {im['ref']}@{im['digest'][:19]}...")
    part = os.path.join(stage, "index.json")
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(r.stdout)
    os.replace(part, path)
    return r.stdout


def _read_cached_index(im, idx_path):
    try:
        with open(idx_path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    return raw if _sha(raw) == im["digest"] else None


def fetch_image(im, svc_names, cache_dir, offline):
    """Return (archive_path, platform_digest, verified_index_bytes). The cache is untrusted: every use re-verifies the archive against the
    inventory pin via the raw index stored beside it (re-hashed against the pin), never against the archive's own claims."""
    svc = svc_names[0]
    hexd = im["digest"].split(":")[1]
    path = os.path.join(cache_dir, "images", hexd + ".tar")
    idx_path = os.path.join(cache_dir, "images", hexd + ".index.json")
    raw = _read_cached_index(im, idx_path)
    if os.path.exists(path):
        if raw is not None:
            try:
                return path, verify_archive(path, raw, im["digest"], svc), raw
            except AppsError:
                if offline:
                    raise
        elif offline:
            raise AppsError(svc, f"cached image {im['ref']} has no verifiable pinned index beside it; offline mode forbids refetching")
        os.unlink(path)     # online: discard the unverifiable cache entry and refetch from the pinned digest
    if offline:
        raise AppsError(svc, f"image {im['ref']} absent from cache and offline mode forbids fetching it")
    rnd.require_tool("skopeo", svc)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # All staging happens in a fresh random-name 0700 directory (mkdtemp creates it exclusively), so no predictable,
    # cache-controlled path (e.g. a planted `<digest>.tar.part` symlink) is ever opened for writing by us or by skopeo.
    stage = tempfile.mkdtemp(prefix=".stage-", dir=os.path.dirname(path))
    try:
        raw = _fetch_index(im, svc, idx_path, stage)
        tmp = os.path.join(stage, "image.tar")
        repo = im["ref"].rsplit(":", 1)[0]
        r = subprocess.run(["skopeo", "copy", "--quiet", "--override-os", "linux", "--override-arch", "amd64",
                            f"docker://{repo}@{im['digest']}", f"oci-archive:{tmp}:{im['ref']}"], capture_output=True, text=True)
        if r.returncode != 0:
            raise AppsError(svc, f"cannot fetch image {im['ref']}@{im['digest'][:19]}...")
        plat = verify_archive(tmp, raw, im["digest"], svc)
        os.replace(tmp, path)   # atomic; replaces (does not follow) anything the cache holds at `path`
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return path, plat, raw


def build(inv, out_dir, cache_dir, offline=False, with_images=True):
    """Write the bundle under out_dir (must not exist). Returns the BUNDLE.json dict."""
    if os.path.exists(out_dir):
        raise AppsError("bundle", f"{out_dir} already exists; refusing to overwrite")
    byname = image_by_name(inv)
    svc_of = {}
    for s in inv["services"]:
        for i in s["images"]:
            svc_of.setdefault(i, []).append(s["name"])
    rendered = {}
    # Do all fallible, network-touching work before creating the output tree.
    for n, s in enumerate(inv["services"]):
        rendered[s["name"]] = rnd.render(s, inv, cache_dir, offline)
    archives = {}
    if with_images:
        for name, im in byname.items():
            archives[name] = fetch_image(im, svc_of[name], cache_dir, offline)
    os.makedirs(out_dir)
    try:
        for sub in ("charts", "manifests", "images", "bin", "systemd"):
            os.makedirs(os.path.join(out_dir, sub))
        for m in STATIC_MANIFESTS:
            shutil.copy(os.path.join(inv["_dir"], "manifests", m), os.path.join(out_dir, "manifests", m))
        manifests = {}
        for n, s in enumerate(inv["services"]):
            text, chart_bytes = rendered[s["name"]]
            fn = f"{20 + n * 10}-{s['name']}.yaml"
            with open(os.path.join(out_dir, "manifests", fn), "w") as f:
                f.write(text)
            # Ship the exact verified bytes that were rendered, not a second read of the shared cache.
            with open(os.path.join(out_dir, "charts", f"{s['chart']['name']}-{s['chart']['version']}.tgz"), "wb") as f:
                f.write(chart_bytes)
            manifests[s["name"]] = fn
        images = {}
        for name, (path, _, raw) in archives.items():
            dst = os.path.join(out_dir, "images", name + ".tar")
            shutil.copy(path, dst)
            # Re-verify the bytes actually shipped (closes the check/copy gap); the recorded platform digest is derived
            # from the index that hashes to the inventory pin, never from the archive.
            images[name] = {"archive": f"images/{name}.tar",
                            "platform_manifest_digest": verify_archive(dst, raw, byname[name]["digest"], svc_of[name][0])}
        for src, dst in NODE_FILES.items():
            shutil.copy(os.path.join(inv["_dir"], src), os.path.join(out_dir, dst))
            os.chmod(os.path.join(out_dir, dst), 0o755 if dst.startswith("bin/") else 0o644)
        # Node-side inventory: flat, parseable with jq (no YAML on the node). Contains only pins and public URLs.
        node_inv = {"schema": 1, "static_manifests": [f"manifests/{m}" for m in STATIC_MANIFESTS], "services": [
            {"name": s["name"], "namespace": s["namespace"], "chart": f"charts/{s['chart']['name']}-{s['chart']['version']}.tgz",
             "chart_version": s["chart"]["version"], "chart_sha256": s["chart"]["sha256"], "app_version": s["app_version"],
             "manifest": f"manifests/{manifests[s['name']]}", "images": s["images"], "readiness": s["readiness"],
             "required_secrets": s["required_secrets"]} for s in inv["services"]],
            "images": {n: {"ref": byname[n]["ref"], "digest": byname[n]["digest"], **({"platform_manifest_digest": images[n]["platform_manifest_digest"], "archive": images[n]["archive"]} if n in images else {})} for n in byname}}
        with open(os.path.join(out_dir, "inventory.json"), "w") as f:
            json.dump(node_inv, f, indent=1, sort_keys=True)
            f.write("\n")
        meta = {"schema": "hossapps.hoss.dev/bundle/v1", "helm": rnd.tool_version("helm", "version", "--short"),
                "skopeo": rnd.tool_version("skopeo", "--version") if with_images else None, "images_included": with_images}
        with open(os.path.join(out_dir, "BUNDLE.json"), "w") as f:
            json.dump(meta, f, indent=1, sort_keys=True)
            f.write("\n")
        files = sorted(os.path.relpath(os.path.join(d, fn), out_dir) for d, _, fs in os.walk(out_dir) for fn in fs)
        with open(os.path.join(out_dir, "SHA256SUMS"), "w") as f:
            for rel in files:
                f.write(f"{rnd.sha256_file(os.path.join(out_dir, rel))}  {rel}\n")
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise
    return meta
