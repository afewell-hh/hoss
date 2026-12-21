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

from .errors import AppsError
from . import render as rnd
from .inventory import image_by_name

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_MANIFESTS = ("00-namespaces.yaml", "10-loki-nodeport.yaml")
NODE_FILES = {"scripts/hoss-apps-install.sh": "bin/hoss-apps-install.sh", "scripts/hoss-apps-health.sh": "bin/hoss-apps-health.sh", "scripts/hoss-apps-proof.sh": "bin/hoss-apps-proof.sh",
              "scripts/hoss-apps.service": "systemd/hoss-apps.service"}


def platform_manifest_digest(archive):
    """Digest of the single manifest inside an oci-archive (skopeo flattens the index to linux/amd64)."""
    with tarfile.open(archive) as t:
        idx = json.load(t.extractfile("index.json"))
    ms = idx.get("manifests") or []
    if len(ms) != 1:
        raise ValueError("expected one manifest")
    return ms[0]["digest"]


def fetch_image(im, svc_names, cache_dir, offline):
    hexd = im["digest"].split(":")[1]
    path = os.path.join(cache_dir, "images", hexd + ".tar")
    if not os.path.exists(path):
        svc = svc_names[0]
        if offline:
            raise AppsError(svc, f"image {im['ref']} absent from cache and offline mode forbids fetching it")
        rnd.require_tool("skopeo", svc)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        repo = im["ref"].rsplit(":", 1)[0]
        tmp = path + ".part"
        if os.path.exists(tmp):
            os.unlink(tmp)
        r = subprocess.run(["skopeo", "copy", "--quiet", "--override-os", "linux", "--override-arch", "amd64",
                            f"docker://{repo}@{im['digest']}", f"oci-archive:{tmp}:{im['ref']}"], capture_output=True, text=True)
        if r.returncode != 0:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise AppsError(svc, f"cannot fetch image {im['ref']}@{im['digest'][:19]}...")
        os.replace(tmp, path)
    return path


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
            text, chart = rendered[s["name"]]
            fn = f"{20 + n * 10}-{s['name']}.yaml"
            with open(os.path.join(out_dir, "manifests", fn), "w") as f:
                f.write(text)
            shutil.copy(chart, os.path.join(out_dir, "charts", os.path.basename(chart)))
            manifests[s["name"]] = fn
        images = {}
        for name, path in archives.items():
            shutil.copy(path, os.path.join(out_dir, "images", name + ".tar"))
            images[name] = {"archive": f"images/{name}.tar", "platform_manifest_digest": platform_manifest_digest(path)}
        for src, dst in NODE_FILES.items():
            shutil.copy(os.path.join(inv["_dir"], src), os.path.join(out_dir, dst))
            os.chmod(os.path.join(out_dir, dst), 0o755 if dst.startswith("bin/") else 0o644)
        # Node-side inventory: flat, parseable with jq (no YAML on the node). Contains only pins and public URLs.
        node_inv = {"schema": 1, "services": [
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
