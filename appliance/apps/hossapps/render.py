"""Fetch (hash-verified) charts and render them offline with `helm template`; check the result against the inventory."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile

import yaml

from .errors import AppsError
from .inventory import image_by_name

# Secrets the charts legitimately render. They may carry configuration/scripts but never credential material:
# the admin credentials come from install-time Secrets (gitea-admin, grafana-admin) or are generated in-cluster.
ALLOWED_SECRETS = {"gitea", "gitea-inline-config", "gitea-init", "argocd-secret"}
LITERAL_CRED_RE = re.compile(r"(?i)(pass(word|wd)?|token|secret(_?key)?)\s*[=:]\s*[\"']?[A-Za-z0-9+/_.!-]{8,}")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def require_tool(name, service="build"):
    if shutil.which(name) is None:
        raise AppsError(service, f"required host tool {name!r} not found")


def tool_version(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return (r.stdout or r.stderr).strip().splitlines()[0] if r.returncode == 0 else "unknown"


def chart_path(svc, cache_dir):
    ch = svc["chart"]
    return os.path.join(cache_dir, "charts", f"{ch['name']}-{ch['version']}.tgz")


def fetch_chart(svc, cache_dir, offline):
    """Return the verified chart path. Absent + offline -> service-specific error; wrong hash -> refused (and removed)."""
    ch, name = svc["chart"], svc["name"]
    path = chart_path(svc, cache_dir)
    if not os.path.exists(path):
        if offline:
            raise AppsError(name, f"chart {ch['name']}-{ch['version']} absent from cache and offline mode forbids fetching it")
        require_tool("helm", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(["helm", "pull", ch["name"], "--repo", ch["repo"], "--version", ch["version"], "--destination", td],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise AppsError(name, f"cannot fetch chart {ch['name']}-{ch['version']} from {ch['repo']}")
            shutil.move(os.path.join(td, f"{ch['name']}-{ch['version']}.tgz"), path)
    got = sha256_file(path)
    if got != ch["sha256"]:
        os.unlink(path)
        raise AppsError(name, f"chart {ch['name']}-{ch['version']} sha256 mismatch (got {got[:12]}..., pinned {ch['sha256'][:12]}...); refused")
    return path


def find_images(node, out):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "image" and isinstance(v, str):
                out.add(v)
            else:
                find_images(v, out)
    elif isinstance(node, list):
        for v in node:
            find_images(v, out)


def check_rendered(svc, docs, inv):
    """Raise AppsError unless the rendered objects use exactly the inventoried images and carry no credential material."""
    name = svc["name"]
    byname = image_by_name(inv)
    want = {byname[i]["ref"] for i in svc["images"]}
    got = set()
    for d in docs:
        if not isinstance(d, dict):
            continue
        find_images(d, got)
        if d.get("kind") == "Secret":
            sn = (d.get("metadata") or {}).get("name")
            if sn not in ALLOWED_SECRETS:
                raise AppsError(name, f"chart renders Secret {sn!r}, which is not an allowed config secret (credentials must be install-time)")
            if d.get("data"):
                raise AppsError(name, f"rendered Secret {sn!r} carries data (would be identical on every install)")
            for k, v in (d.get("stringData") or {}).items():
                if LITERAL_CRED_RE.search(str(v)):
                    raise AppsError(name, f"rendered Secret {sn!r} key {k!r} contains a literal credential-like value")
    extra, missing = got - want, want - got
    if extra:
        raise AppsError(name, f"chart renders image(s) not in the pinned inventory: {sorted(extra)}")
    if missing:
        raise AppsError(name, f"inventory lists image(s) the chart no longer renders: {sorted(missing)}")


def render(svc, inv, cache_dir, offline=False):
    """Return (rendered_yaml_text, chart_path)."""
    name = svc["name"]
    require_tool("helm", name)
    chart = fetch_chart(svc, cache_dir, offline)
    values = os.path.join(inv["_dir"], svc["values"])
    if not os.path.exists(values):
        raise AppsError(name, f"values file {svc['values']} is missing")
    r = subprocess.run(["helm", "template", svc["release"], chart, "-n", svc["namespace"], "-f", values, "--include-crds"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise AppsError(name, "helm template failed: " + r.stderr.strip().splitlines()[-1][:200] if r.stderr.strip() else "helm template failed")
    try:
        docs = [d for d in yaml.safe_load_all(r.stdout) if d]
    except yaml.YAMLError:
        raise AppsError(name, "helm produced invalid YAML")
    check_rendered(svc, docs, inv)
    return r.stdout, chart
