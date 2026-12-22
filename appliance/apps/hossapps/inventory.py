"""Load and validate apps/inventory.yaml (pure, offline)."""
import os
import re

import yaml

from .errors import AppsError

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_INVENTORY = os.path.join(HERE, "inventory.yaml")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$")
SERVICES = ("gitea", "argocd", "grafana", "prometheus", "loki")
IMAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
# Mutable or unpinned references are refused outright.
BAD_TAGS = ("latest", "stable", "main", "master", "")


def load(path=DEFAULT_INVENTORY):
    try:
        with open(path, "rb") as f:
            doc = yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        raise AppsError("inventory", f"{path}: cannot load: {type(e).__name__}")
    validate(doc)
    doc["_dir"] = os.path.dirname(os.path.abspath(path))
    return doc


def split_ref(ref):
    if "@" in ref:
        raise AppsError("inventory", f"image ref {ref!r}: put the digest in `digest`, not in `ref`")
    last = ref.rsplit("/", 1)[-1]
    if ":" not in last:
        raise AppsError("inventory", f"image ref {ref!r}: tag required")
    repo, tag = ref.rsplit(":", 1)
    return repo, tag


def validate(doc):
    if not isinstance(doc, dict) or doc.get("kind") != "ApplianceApps" or doc.get("schema") != 1:
        raise AppsError("inventory", "not an ApplianceApps schema 1 document")
    names = tuple(s.get("name") for s in doc.get("services") or [])
    if names != SERVICES:
        raise AppsError("inventory", f"services must be exactly {list(SERVICES)} in order, got {list(names)}")
    images = {}
    for im in doc.get("images") or []:
        n = im.get("name", "")
        if not IMAGE_NAME_RE.match(n) or n in images:
            raise AppsError("inventory", f"image name {n!r} invalid or duplicated")
        _, tag = split_ref(im.get("ref", ""))
        if tag in BAD_TAGS:
            raise AppsError("inventory", f"image {n}: mutable tag {tag!r} is not allowed")
        if not DIGEST_RE.match(im.get("digest", "")):
            raise AppsError("inventory", f"image {n}: digest must be sha256:<64 hex>")
        images[n] = im
    for s in doc["services"]:
        n = s["name"]
        ch = s.get("chart") or {}
        if not SEMVER_RE.match(str(ch.get("version", ""))):
            raise AppsError(n, "chart.version must be an exact version")
        if not SHA256_RE.match(str(ch.get("sha256", ""))):
            raise AppsError(n, "chart.sha256 must be 64 lowercase hex")
        if not str(ch.get("repo", "")).startswith("https://"):
            raise AppsError(n, "chart.repo must be https://")
        for k in ("namespace", "release", "values", "app_version", "readiness"):
            if not s.get(k):
                raise AppsError(n, f"missing {k}")
        rd = s["readiness"]
        url = str(rd.get("url", ""))
        # Every service is ClusterIP-only: no node port, no plaintext login endpoint on the node network. The only probe path
        # is "kube:/api/v1/namespaces/<ns>/services/<svc>:<port>/proxy/<path>", an authenticated, TLS kube-apiserver request.
        if s.get("internal_only") is not True:
            raise AppsError(n, "internal_only must be true: services must not be reachable from the node network until an authenticated, transport-protected front is integrated")
        if not (rd.get("name") and ".." not in url and re.match(r"^kube:/api/v1/namespaces/[a-z0-9-]+/services/[a-z0-9-]+:\d+/proxy/[A-Za-z0-9/_.-]*$", url) and rd.get("expect")):
            raise AppsError(n, "readiness needs name, a kube:/api/v1/... service-proxy url and expect")
        for i in s.get("images") or []:
            if i not in images:
                raise AppsError(n, f"references image {i!r} that is not in the image inventory")
        if not s.get("images"):
            raise AppsError(n, "must list at least one image")
    used = {i for s in doc["services"] for i in s["images"]}
    unused = set(images) - used
    if unused:
        raise AppsError("inventory", f"images not used by any service: {sorted(unused)}")


def image_by_name(doc):
    return {i["name"]: i for i in doc["images"]}
