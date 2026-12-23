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
from . import safefs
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


MAX_CHART_BYTES = 64 << 20   # an untrusted cache entry larger than this is refused before/while it is copied


def fetch_chart(svc, cache_dir, offline):
    """Return the verified chart path. Absent + offline -> service-specific error; wrong hash -> refused (and removed).
    Every cache access (hash, publish, removal) goes through an ancestor-checked directory fd; a redirected or replaceable
    ancestor is refused before anything is read or deleted."""
    ch, name = svc["chart"], svc["name"]
    path = chart_path(svc, cache_dir)
    cdir, base = os.path.dirname(path), os.path.basename(path)
    with tempfile.TemporaryDirectory(prefix="hossapps-chk-") as chk:
        present = os.path.isdir(cdir) and safefs.snapshot(cdir, base, os.path.join(chk, "chart.tgz"), name, max_bytes=MAX_CHART_BYTES)
        if present:
            got = sha256_file(os.path.join(chk, "chart.tgz"))
            if got != ch["sha256"]:
                safefs.unlink(cdir, base, name)
                raise AppsError(name, f"chart {ch['name']}-{ch['version']} sha256 mismatch (got {got[:12]}..., pinned {ch['sha256'][:12]}...); refused")
    if not present:
        if offline:
            raise AppsError(name, f"chart {ch['name']}-{ch['version']} absent from cache and offline mode forbids fetching it")
        require_tool("helm", name)
        os.makedirs(cdir, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="hossapps-pull-") as td:
            r = subprocess.run(["helm", "pull", ch["name"], "--repo", ch["repo"], "--version", ch["version"], "--destination", td],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise AppsError(name, f"cannot fetch chart {ch['name']}-{ch['version']} from {ch['repo']}")
            pulled = os.path.join(td, f"{ch['name']}-{ch['version']}.tgz")
            pgot = sha256_file(pulled)   # verify in the private dir; only pinned bytes ever reach the cache
            if pgot != ch["sha256"]:
                raise AppsError(name, f"chart {ch['name']}-{ch['version']} sha256 mismatch (got {pgot[:12]}..., pinned {ch['sha256'][:12]}...); refused")
            safefs.publish(pulled, cdir, base, name)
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


def check_internal_only(name, docs):
    """Every appliance service must not be reachable from outside the cluster."""
    def walk(n):
        if isinstance(n, dict):
            yield n
            for v in n.values():
                yield from walk(v)
        elif isinstance(n, list):
            for v in n:
                yield from walk(v)
    for d in docs:
        kind = d.get("kind")
        if kind == "Ingress" or kind == "HTTPRoute":
            raise AppsError(name, f"chart renders {kind}; appliance services must stay cluster-internal until an authenticated, transport-protected front is integrated")
        if kind == "Service":
            sp = d.get("spec") or {}
            if sp.get("type", "ClusterIP") not in ("ClusterIP",) or sp.get("externalIPs") or any("nodePort" in p for p in sp.get("ports") or []):
                raise AppsError(name, f"chart renders externally reachable Service {(d.get('metadata') or {}).get('name')!r}; appliance services must stay cluster-internal until an authenticated, transport-protected front is integrated")
        for n in walk(d):
            if n.get("hostNetwork") or n.get("hostPort"):
                raise AppsError(name, "chart exposes the service on the host network/port; appliance services must stay cluster-internal until an authenticated, transport-protected front is integrated")


FORBIDDEN_FLAGS = ("web.enable-lifecycle", "web.enable-admin-api")


def check_no_mutation_endpoints(name, docs):
    """Unauthenticated management endpoints (Prometheus reload/quit, TSDB admin API) must not be rendered for any service."""
    def strings(n):
        if isinstance(n, str):
            yield n
        elif isinstance(n, dict):
            for v in n.values():
                yield from strings(v)
        elif isinstance(n, list):
            for v in n:
                yield from strings(v)
    for d in docs:
        for s in strings(d):
            for f in FORBIDDEN_FLAGS:
                if f in s:
                    raise AppsError(name, f"chart renders --{f}: an unauthenticated management endpoint is not allowed")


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
    check_no_mutation_endpoints(name, docs)
    if svc.get("internal_only"):
        check_internal_only(name, docs)
    extra, missing = got - want, want - got
    if extra:
        raise AppsError(name, f"chart renders image(s) not in the pinned inventory: {sorted(extra)}")
    if missing:
        raise AppsError(name, f"inventory lists image(s) the chart no longer renders: {sorted(missing)}")


PIN_ANNOTATION = "hoss.io/image-pins"
ROLLOUT_KINDS = ("Deployment", "StatefulSet", "DaemonSet")


def image_pin(svc, inv):
    """Stable fingerprint of the (ref, digest) pins of every image the service uses."""
    byname = image_by_name(inv)
    lines = sorted(f"{byname[i]['ref']}={byname[i]['digest']}" for i in svc["images"])
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def stamp_image_pins(svc, docs, inv):
    """Return YAML text in which every rollout-managed pod template carries the image-pin fingerprint.

    A digest-only repin leaves the chart, values and image refs (tags) unchanged, so the rendered manifest would be identical and
    Kubernetes would not roll the workload ("a rollout happens iff the pod template changes"). The annotation makes a repin
    change the template. Jobs are skipped: their pod template is immutable."""
    pin = image_pin(svc, inv)
    for d in docs:
        if isinstance(d, dict) and d.get("kind") in ROLLOUT_KINDS:
            tmpl = d.setdefault("spec", {}).setdefault("template", {})
            tmpl.setdefault("metadata", {}).setdefault("annotations", {})[PIN_ANNOTATION] = pin
    return yaml.safe_dump_all(docs, sort_keys=False)


def _qualify(node, mapping, seen):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "image" and isinstance(v, str) and v in mapping:
                node[k] = mapping[v]
                seen.add(v)
            else:
                _qualify(v, mapping, seen)
    elif isinstance(node, list):
        for v in node:
            _qualify(v, mapping, seen)


def qualify_image_refs(text, mapping, name="bundle"):
    """Rewrite every inventoried `image: <tag ref>` in rendered YAML to `repo@<verified platform manifest digest>`.

    A tag-only reference lets kubelet/containerd re-pull whatever the tag currently names when the imported image is missing
    (e.g. after image GC) on a node with egress, bypassing the archive and post-import digest checks. With a digest reference the
    runtime can only use bytes that hash to the verified digest. `mapping` is {inventory ref: digest}, where the digest comes from
    the verified index (never from the cache). Refs not in the mapping are left alone (check_rendered already rejects extras)."""
    docs = [d for d in yaml.safe_load_all(text) if d]
    seen = set()
    for d in docs:
        _qualify(d, mapping, seen)
    if seen != set(mapping):
        raise AppsError(name, f"image reference(s) not found to qualify: {sorted(set(mapping) - seen)}")
    return yaml.safe_dump_all(docs, sort_keys=False)


def digest_ref(ref, digest):
    """`registry/repo:tag` + digest -> `registry/repo@digest`."""
    return ref.rsplit(":", 1)[0] + "@" + digest


def load_verified_chart(svc, cache_dir, offline):
    """Return the chart BYTES, read once and hashed in memory against the inventory pin.

    The cache is shared/untrusted: a path that was hashed can be swapped before it is opened again. Everything after this
    call (rendering, shipping) uses these bytes, never the cache path.
    """
    ch, name = svc["chart"], svc["name"]
    path = fetch_chart(svc, cache_dir, offline)  # fetches when allowed; early hash check gives the cache-removal behaviour
    cdir, base = os.path.dirname(path), os.path.basename(path)
    # Final read goes through the same anchored, O_NOFOLLOW|O_NONBLOCK, fstat-regular-file-checked, size-bounded snapshot as
    # fetch_chart: the mutable cache pathname is never opened with a plain blocking open().
    with tempfile.TemporaryDirectory(prefix="hossapps-final-") as td:
        dest = os.path.join(td, "chart.tgz")
        try:
            present = safefs.snapshot(cdir, base, dest, name, max_bytes=MAX_CHART_BYTES)
        except safefs.SnapshotRefused:
            raise AppsError(name, f"chart {ch['name']}-{ch['version']} changed in the cache after verification (over {MAX_CHART_BYTES} bytes); refused")
        if not present:
            raise AppsError(name, f"chart {ch['name']}-{ch['version']} changed in the cache after verification (entry vanished); refused")
        with open(dest, "rb") as f:
            data = f.read(MAX_CHART_BYTES + 1)
    got = hashlib.sha256(data).hexdigest()
    if got != ch["sha256"]:
        raise AppsError(name, f"chart {ch['name']}-{ch['version']} changed in the cache after verification (sha256 {got[:12]}..., pinned {ch['sha256'][:12]}...); refused")
    return data


def render(svc, inv, cache_dir, offline=False):
    """Return (rendered_yaml_text, verified_chart_bytes). Helm renders a private 0600 snapshot of the verified bytes."""
    name = svc["name"]
    require_tool("helm", name)
    data = load_verified_chart(svc, cache_dir, offline)
    values = os.path.join(inv["_dir"], svc["values"])
    if not os.path.exists(values):
        raise AppsError(name, f"values file {svc['values']} is missing")
    with tempfile.TemporaryDirectory(prefix="hossapps-chart-") as td:  # mkdtemp: private 0700, not shared with the cache
        snap = os.path.join(td, f"{svc['chart']['name']}-{svc['chart']['version']}.tgz")
        fd = os.open(snap, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        if sha256_file(snap) != svc["chart"]["sha256"]:  # the bytes helm will open are the pinned bytes
            raise AppsError(name, "chart snapshot does not match the pin; refused")
        r = subprocess.run(["helm", "template", svc["release"], snap, "-n", svc["namespace"], "-f", values, "--include-crds"],
                           capture_output=True, text=True)
    if r.returncode != 0:
        raise AppsError(name, "helm template failed: " + r.stderr.strip().splitlines()[-1][:200] if r.stderr.strip() else "helm template failed")
    try:
        docs = [d for d in yaml.safe_load_all(r.stdout) if d]
    except yaml.YAMLError:
        raise AppsError(name, "helm produced invalid YAML")
    check_rendered(svc, docs, inv)
    return stamp_image_pins(svc, docs, inv), data
