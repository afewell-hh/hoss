"""hossfab.yaml schema, validation and the `init` skeleton (ADR §5)."""
import os
import re
from urllib.parse import quote, urlsplit

import yaml

from . import lint
from .errors import HossfabError, INVALID, SECRET, USAGE

API_VERSION = "hossfab.hoss.dev/v1alpha1"
KIND = "ApplianceBuild"
REQUIRED_ARTIFACTS = ("flatcar-live-iso", "flatcar-image", "k3s-binary", "k3s-airgap-images")
JUMPBOX_ARTIFACT = "jumpbox-image"      # required iff jumpbox.mode == container, forbidden otherwise
KNOWN_ARTIFACTS = REQUIRED_ARTIFACTS + (JUMPBOX_ARTIFACT,)
JUMPBOX_MODES = ("none", "container")

SKELETON = """\
# hossfab.yaml: redacted skeleton. Replace every <...> placeholder; see docs/appliance/BUILD-AND-TEST.md.
# This file is build input and is embedded in the ISO: it MUST NOT contain secrets.
apiVersion: hossfab.hoss.dev/v1alpha1
kind: ApplianceBuild
metadata:
  name: hoss-appliance
build:
  output_dir: ./out
  cache_dir: ./.hossfab-cache
  offline: false                    # true: fail instead of fetching anything not already cached
versions:
  hoss_appliance: "0.1.0-dev"
  flatcar: "v4757.2.6"
  k3s: "v1.37.3+k3s1"
app_pack:
  mode: none                        # only "none" is supported
artifacts:
  - name: flatcar-live-iso
    source: "<https-url-of-flatcar_production_iso_image.iso>"
    sha256: "<64-hex>"
    signature: {source: "<https-url-of-.sig>", key_fingerprint: "F88CFEDEFF29A5B4D9523864E25D9AED0593B34A"}
  - name: flatcar-image
    source: "<https-url-of-flatcar_production_image.bin.bz2>"
    sha256: "<64-hex>"
    signature: {source: "<https-url-of-.sig>", key_fingerprint: "F88CFEDEFF29A5B4D9523864E25D9AED0593B34A"}
  - name: k3s-binary
    source: "<https-url-of-k3s-release-binary>"
    sha256: "<64-hex>"
  - name: k3s-airgap-images
    source: "<https-url-of-k3s-airgap-images-amd64.tar.zst>"
    sha256: "<64-hex>"
node:
  hostname_default: hoss-appliance
  disk: {target: auto, state_partition_label: HOSS-STATE, state_min_gib: 40}
  network: {mode: dhcp}
identity:
  seed:
    label: HOSS-SEED
    required_keys: [admin.password_hash, admin.ssh_authorized_keys]
    optional_keys: [hostname]
  secrets_in_iso: forbidden
jumpbox:
  mode: none                        # none | container (container needs a sha256-pinned jumpbox-image artifact; docs/appliance/JUMPBOX.md)
services:
  gitops: {mode: none}
  telemetry: {mode: none}
"""

PLACEHOLDER_RE = re.compile(r"<[^>]*>")
FLATCAR_RE = re.compile(r"^v\d+\.\d+\.\d+$")
K3S_RE = re.compile(r"^v\d+\.\d+\.\d+[+-]k3s\d+$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$")
FPR_RE = re.compile(r"^[0-9A-F]{40}$")
LABEL_RE = re.compile(r"^[A-Z0-9_-]{1,11}$")

# allowed keys per mapping path ("" = root). Unknown keys are errors (ADR §6.2.1).
SCHEMA = {
    "": {"apiVersion", "kind", "metadata", "build", "versions", "app_pack", "artifacts", "node", "identity", "jumpbox", "services"},
    "metadata": {"name"},
    "build": {"output_dir", "cache_dir", "offline"},
    "versions": {"hoss_appliance", "flatcar", "k3s"},
    "app_pack": {"mode"},
    "node": {"hostname_default", "disk", "network"},
    "node.disk": {"target", "state_partition_label", "state_min_gib"},
    "node.network": {"mode"},
    "identity": {"seed", "secrets_in_iso"},
    "identity.seed": {"label", "required_keys", "optional_keys"},
    "jumpbox": {"mode"},
    "services": {"gitops", "telemetry"},
    "services.gitops": {"mode"},
    "services.telemetry": {"mode"},
}
ARTIFACT_KEYS = {"name", "source", "sha256", "signature"}
SIG_KEYS = {"source", "key_fingerprint"}


def init_skeleton(directory):
    target = os.path.join(directory, "hossfab.yaml")
    if os.path.exists(target):
        raise HossfabError(USAGE, f"{target}: refusing to overwrite existing file")
    os.makedirs(directory, exist_ok=True)
    with open(target, "x") as f:
        f.write(SKELETON)
    return target


def load(path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise HossfabError(INVALID, f"{path}: cannot read: {e.strerror}")
    try:
        doc = yaml.safe_load(raw)
    except yaml.YAMLError:
        raise HossfabError(INVALID, f"{path}: not valid YAML")
    if not isinstance(doc, dict):
        raise HossfabError(INVALID, f"{path}: top level must be a mapping")
    return doc, raw


def _unknown(node, path, errors):
    allowed = SCHEMA.get(path)
    if allowed is None or not isinstance(node, dict):
        return
    for k in node:
        if k not in allowed:
            errors.append((f"{path + '.' if path else ''}{k}", "unknown key"))
    for k, v in node.items():
        if k in allowed and isinstance(v, dict):
            _unknown(v, f"{path + '.' if path else ''}{k}", errors)


def _get(d, dotted, default=None):
    for part in dotted.split("."):
        if not isinstance(d, dict) or part not in d:
            return default
        d = d[part]
    return d


def url_credential_problem(url):
    """Reason string if the URL could carry credentials (userinfo, query, fragment); never echoes the value."""
    try:
        u = urlsplit(url)
        _ = u.port
    except ValueError:
        return "malformed URL"
    if "@" in u.netloc or u.username is not None or u.password is not None:
        return "URL must not contain userinfo (credentials)"
    if u.query or u.fragment:
        return "URL must not contain a query or fragment (possible credential material)"
    return None


def artifact_cache_path(cache_dir, sha256):
    return os.path.join(cache_dir, "sha256", sha256)


def sig_cache_path(cache_dir, name, sha256):
    """Keyed by artifact digest as well as name so two pinned versions coexist in one cache."""
    return os.path.join(cache_dir, "sig", f"{name}.{sha256}.sig")


def _shape(doc):
    """Structural type check run BEFORE any nested dereference. Messages never include values."""
    errors = []
    for path in sorted(SCHEMA, key=lambda p: p.count(".")):
        if not path:
            continue
        parent, _, leaf = path.rpartition(".")
        par = _get(doc, parent) if parent else doc
        if isinstance(par, dict) and leaf in par and not isinstance(par[leaf], dict):
            errors.append((path, "must be a mapping"))
    for path in ("metadata.name", "node.hostname_default", "node.disk.target", "node.disk.state_partition_label",
                 "node.network.mode", "identity.seed.label", "identity.secrets_in_iso", "build.output_dir", "build.cache_dir",
                 "versions.hoss_appliance", "versions.flatcar", "versions.k3s"):
        val = _get(doc, path)
        if val is not None and not isinstance(val, str):
            errors.append((path, "must be a string"))
    for path in ("identity.seed.required_keys", "identity.seed.optional_keys"):
        val = _get(doc, path)
        if val is not None and not (isinstance(val, list) and all(isinstance(x, str) for x in val)):
            errors.append((path, "must be a list of strings"))
    if "artifacts" in doc and not isinstance(doc["artifacts"], list):
        errors.append(("artifacts", "must be a list"))
    return errors


def canonical_config_bytes(doc):
    """Deterministic serialization of the VALIDATED document. Comments / raw text are never embedded."""
    return yaml.safe_dump(doc, sort_keys=True, default_flow_style=False, allow_unicode=True).encode()


def validate(doc, base_dir="."):
    """Returns (invalid_errors, secret_findings). Never fetches. Pure local check."""
    errors, secrets = [], []
    secrets.extend(lint.lint_config(doc))
    secret_paths = {p for p, _ in secrets}
    shape = _shape(doc)
    if shape:
        return shape, secrets

    if doc.get("apiVersion") != API_VERSION:
        errors.append(("apiVersion", f"must be {API_VERSION}"))
    if doc.get("kind") != KIND:
        errors.append(("kind", f"must be {KIND}"))
    _unknown(doc, "", errors)

    v = doc.get("versions") or {}
    if not VERSION_RE.match(str(v.get("hoss_appliance", ""))):
        errors.append(("versions.hoss_appliance", "must be an exact semver (no floating tags)"))
    if not FLATCAR_RE.match(str(v.get("flatcar", ""))):
        errors.append(("versions.flatcar", "must be an exact version like v4757.2.6"))
    if not K3S_RE.match(str(v.get("k3s", ""))):
        errors.append(("versions.k3s", "must be an exact version like v1.37.3+k3s1 (or -k3s1)"))

    # unsupported modes (ADR §2.6, §8a, §9)
    jb = _get(doc, "jumpbox.mode")
    if jb not in JUMPBOX_MODES:
        errors.append(("jumpbox.mode", "must be 'none' or 'container'" if jb is not None else "required: 'none' or 'container'"))
    if jb == "container":
        errors.append(("jumpbox.mode", "'container' is unavailable: the shared-operator jumpbox has no per-identity execution boundary yet "
                       "(docs/appliance/JUMPBOX.md); use 'none'"))
    for path in ("app_pack.mode", "services.gitops.mode", "services.telemetry.mode"):
        val = _get(doc, path)
        if val != "none":
            errors.append((path, "only 'none' is supported" if val is None else "not supported in this release (only 'none')"))
    if _get(doc, "identity.secrets_in_iso") != "forbidden":
        errors.append(("identity.secrets_in_iso", "must be exactly 'forbidden'"))
    if _get(doc, "node.network.mode") != "dhcp":
        errors.append(("node.network.mode", "only 'dhcp' is supported (static addressing is not supported in this release)"))
    if _get(doc, "node.disk.target") != "auto":
        errors.append(("node.disk.target", "only 'auto' is supported"))
    if not LABEL_RE.match(str(_get(doc, "node.disk.state_partition_label", ""))) and not re.match(r"^[A-Za-z0-9_-]{1,16}$", str(_get(doc, "node.disk.state_partition_label", ""))):
        errors.append(("node.disk.state_partition_label", "invalid label"))
    mg = _get(doc, "node.disk.state_min_gib")
    if not isinstance(mg, int) or isinstance(mg, bool) or not (1 <= mg <= 4096):
        errors.append(("node.disk.state_min_gib", "must be an integer 1..4096"))
    if _get(doc, "identity.seed.label") != "HOSS-SEED":
        errors.append(("identity.seed.label", "must be HOSS-SEED (installer contract)"))
    if not re.match(r"^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$", str(_get(doc, "node.hostname_default", ""))):
        errors.append(("node.hostname_default", "must be a lowercase RFC1123 label (max 42 chars)"))

    b = doc.get("build") or {}
    for k in ("output_dir", "cache_dir"):
        if not isinstance(b.get(k), str) or not b.get(k):
            errors.append((f"build.{k}", "required string path"))
    if not isinstance(b.get("offline"), bool):
        errors.append(("build.offline", "must be true or false"))

    arts = doc.get("artifacts")
    names = []
    if not isinstance(arts, list) or not arts:
        errors.append(("artifacts", "required non-empty list"))
        arts = []
    for i, a in enumerate(arts):
        p = f"artifacts[{i}]"
        if not isinstance(a, dict):
            errors.append((p, "must be a mapping"))
            continue
        for k in a:
            if k not in ARTIFACT_KEYS:
                errors.append((f"{p}.{k}", "unknown key"))
        n = a.get("name")
        if n not in KNOWN_ARTIFACTS:
            errors.append((f"{p}.name", f"must be one of {', '.join(KNOWN_ARTIFACTS)}"))
        elif n in names:
            errors.append((f"{p}.name", "duplicate artifact"))
        names.append(n)
        src = a.get("source")
        if not isinstance(src, str) or not src or PLACEHOLDER_RE.search(src):
            errors.append((f"{p}.source", "unresolved placeholder or missing"))
        elif not (src.startswith("https://") or src.startswith("file://")):
            errors.append((f"{p}.source", "must be an https:// or file:// URL"))
        elif url_credential_problem(src):
            secrets.append((f"{p}.source", url_credential_problem(src)))
        sha = a.get("sha256")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            if f"{p}.sha256" not in secret_paths:
                errors.append((f"{p}.sha256", "must be 64 lowercase hex (every artifact needs a digest)"))
        sig = a.get("signature")
        if sig is not None:
            if not isinstance(sig, dict) or set(sig) - SIG_KEYS or not {"source", "key_fingerprint"} <= set(sig):
                errors.append((f"{p}.signature", "must be {source, key_fingerprint}"))
            else:
                ss = sig["source"]
                if not isinstance(ss, str) or PLACEHOLDER_RE.search(ss):
                    errors.append((f"{p}.signature.source", "unresolved placeholder"))
                elif not (ss.startswith("https://") or ss.startswith("file://")):
                    errors.append((f"{p}.signature.source", "must be an https:// or file:// URL"))
                elif url_credential_problem(ss):
                    secrets.append((f"{p}.signature.source", url_credential_problem(ss)))
                if not FPR_RE.match(str(sig["key_fingerprint"])):
                    errors.append((f"{p}.signature.key_fingerprint", "must be 40 uppercase hex chars"))
    for n in REQUIRED_ARTIFACTS:
        if n not in names:
            errors.append(("artifacts", f"missing required artifact {n}"))
    if jb == "container" and JUMPBOX_ARTIFACT not in names:
        errors.append(("artifacts", f"jumpbox.mode is container: missing required artifact {JUMPBOX_ARTIFACT} (sha256-pinned image tar)"))
    if jb == "none" and JUMPBOX_ARTIFACT in names:
        errors.append(("artifacts", f"{JUMPBOX_ARTIFACT} is only allowed with jumpbox.mode: container"))

    # pin <-> source consistency (fail closed on a pin that points at a different version)
    byname = {a.get("name"): a for a in arts if isinstance(a, dict) and isinstance(a.get("name"), str)}
    fl = str(v.get("flatcar", ""))
    k3 = str(v.get("k3s", ""))
    for n in ("flatcar-live-iso", "flatcar-image"):
        s = str((byname.get(n) or {}).get("source", ""))
        if s.startswith("https://") and fl and fl.lstrip("v") not in s:
            errors.append((f"artifacts.{n}.source", f"does not contain pinned flatcar version {fl}"))
    for n in ("k3s-binary", "k3s-airgap-images"):
        s = str((byname.get(n) or {}).get("source", ""))
        if s.startswith("https://") and k3 and quote(k3, safe="") not in s and k3 not in s:
            errors.append((f"artifacts.{n}.source", f"does not contain pinned k3s version {k3}"))
    if isinstance(byname.get("k3s-airgap-images"), dict):
        if not str(byname["k3s-airgap-images"].get("source", "")).endswith(".tar.zst"):
            errors.append(("artifacts.k3s-airgap-images.source", "must be the amd64 .tar.zst asset"))

    # cache completeness when offline (existence only; build verifies digests)
    if b.get("offline") is True and isinstance(b.get("cache_dir"), str):
        cache = os.path.join(base_dir, b["cache_dir"])
        for i, a in enumerate(arts):
            if isinstance(a, dict) and isinstance(a.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", a["sha256"]):
                # Diagnostic paths are structural (index) so caller-supplied invalid names are never echoed.
                if not os.path.isfile(artifact_cache_path(cache, a["sha256"])):
                    errors.append((f"artifacts[{i}]", "offline: true but artifact is not in cache_dir"))
                # Signature cache is keyed by name; only a known-valid name can be looked up.
                if (isinstance(a.get("signature"), dict) and a.get("name") in KNOWN_ARTIFACTS
                        and not os.path.isfile(sig_cache_path(cache, a["name"], a["sha256"]))):
                    errors.append((f"artifacts[{i}].signature", "offline: true but signature is not in cache_dir"))
    return errors, secrets


def report(errors, secrets, out):
    for p, rule in secrets:
        print(f"{p}: secret detected (rule {rule}); value not shown", file=out)
    for p, msg in errors:
        print(f"{p}: {msg}", file=out)


def check(path, out):
    """Load+validate. Raises HossfabError with exit code 3/4. Returns (doc, raw, base_dir)."""
    doc, raw = load(path)
    base = os.path.dirname(os.path.abspath(path))
    errors, secrets = validate(doc, base)
    if secrets:
        report([], secrets, out)
        raise HossfabError(SECRET, f"{path}: {len(secrets)} secret finding(s)")
    if errors:
        report(errors, [], out)
        raise HossfabError(INVALID, f"{path}: {len(errors)} validation error(s)")
    return doc, raw, base
