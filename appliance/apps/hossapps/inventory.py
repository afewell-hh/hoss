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
    front = doc.get("front") or {}
    validate_front(front, images)
    used = {i for s in doc["services"] for i in s["images"]} | {front["image"]}
    unused = set(images) - used
    if unused:
        raise AppsError("inventory", f"images not used by any service: {sorted(unused)}")


def image_by_name(doc):
    return {i["name"]: i for i in doc["images"]}


FRONT_ENDPOINTS = SERVICES   # one external endpoint per service
UPSTREAM_RE = re.compile(r"^[a-z0-9-]+\.[a-z0-9-]+\.svc\.cluster\.local:\d{1,5}$")
FRONT_PATH_RE = re.compile(r"^/[A-Za-z0-9/_.*-]*$")
# Paths that mutate or administer a backend must never be forwarded by the front.
FRONT_FORBIDDEN_PATHS = ("/-/", "/api/v1/admin", "/loki/api/v1/delete", "/config", "/flush", "/ingester", "/compactor", "/api/v1/status")


def validate_front(front, images):
    """The external front: pinned image, cluster-internal upstreams, per-endpoint auth mode, explicit read/write path allowlists."""
    if front.get("image") not in images:
        raise AppsError("front", "front.image must name an image in the inventory")
    if not re.match(r"^manifests/[A-Za-z0-9._-]+\.yaml$", str(front.get("manifest_template", ""))):
        raise AppsError("front", "front.manifest_template must be a manifests/*.yaml path")
    if not str(front.get("config_path", "")).startswith("/etc/"):
        raise AppsError("front", "front.config_path must be an absolute node path under /etc/")
    eps = front.get("endpoints") or {}
    if tuple(eps) != FRONT_ENDPOINTS:
        raise AppsError("front", f"front.endpoints must be exactly {list(FRONT_ENDPOINTS)} in order")
    for n, e in eps.items():
        if not UPSTREAM_RE.match(str(e.get("upstream", ""))):
            raise AppsError("front", f"{n}: upstream must be a cluster-internal <svc>.<ns>.svc.cluster.local:<port>")
        if e.get("auth") not in ("backend", "bearer"):
            raise AppsError("front", f"{n}: auth must be backend or bearer")
        paths = e.get("paths") or []
        if e["auth"] == "bearer" and not paths:
            raise AppsError("front", f"{n}: a bearer endpoint needs an explicit path allowlist (deny by default)")
        for p in paths:
            if not FRONT_PATH_RE.match(p) or ".." in p or any(p.startswith(f) for f in FRONT_FORBIDDEN_PATHS):
                raise AppsError("front", f"{n}: path {p!r} is not allowed to be forwarded")
