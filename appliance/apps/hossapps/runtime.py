"""Opt-in, bounded REAL runtime harness for the operational suite (#84): pinned k3s in Docker + the shipped node scripts.

    cd appliance/apps && python3 -m hossapps.runtime BUNDLE_DIR --evidence OUT.json

It is never part of `unittest discover`. It consumes an already-built complete bundle (`hossapps bundle`), copies it to a private
directory, starts a fresh task-named privileged container from the pinned k3s test image, and executes the SHIPPED
`hoss-apps-install.sh`, `hoss-apps-health.sh` and `hoss-apps-proof.sh` against it. The application servers and readiness
endpoints are the real ones; nothing is mocked. The only plumbing is a tiny `HOSS_K3S` wrapper that sends `k3s kubectl` to the host
kubectl (pointed at the test cluster) and `k3s ctr` into the container, and a fixture front profile staged through the documented
HOSS_FRONT_CONFIG / HOSS_FRONT_PUBLIC_DIR overrides.

This is a module-runtime test, NOT shared appliance/profile integration acceptance, NOT a Flatcar reboot (the "restart" is a
`docker stop/start` of the test container) and NOT an offline proof (egress is not denied). The evidence says so explicitly.
Credentials are read in memory only; evidence keeps hashes, public versions and probe outcomes, and is scanned for every secret.
"""
import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
import re
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid

K3S_IMAGE = "rancher/k3s@sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956"
NAME_RE = re.compile(r"^hossapps-rt-[0-9a-f]{12}$")
FRONT_PORTS = {"gitea": 18441, "argocd": 18442, "grafana": 18443, "prometheus": 18444, "loki": 18445}
REQUIRED_TOOLS = ("docker", "kubectl", "jq", "curl", "timeout", "base64", "sha256sum", "openssl", "find", "stat")
LIMITATIONS = [
    "egress is NOT denied: the test k3s may fetch its own system images; offline runtime is not proven",
    "the restart is a docker stop/start of the test container, not a Flatcar reboot",
    "front profile is a fixture staged by this harness; shared config/payload/installer integration (#83) is not exercised",
    "CPU/RAM/used-storage are not measured",
]


# Argo CD v3.6.6 server/version/version.proto: VersionService.Version is GET /api/version (NOT /api/v1/version, which is 404)
ARGO_VERSION_PATH = "/api/version"


MAX_DIAG_PODS, MAX_DIAG_CONTAINERS, MAX_DIAG_CONDITIONS, MAX_DIAG_EVENTS = 60, 8, 8, 40


def _pub(redact, v, n=48):
    """Public scalar only: short, whitespace-free token (reasons/names/types); anything else is dropped."""
    if isinstance(v, bool) or isinstance(v, int):
        return v
    if not isinstance(v, str):
        return None
    return redact(v)[:n] if re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", v) else None


def _cstate(redact, st):
    for k in ("waiting", "terminated"):
        s = (st or {}).get(k)
        if isinstance(s, dict):
            out = {"state": k, "reason": _pub(redact, s.get("reason"))}
            if k == "terminated":
                out["exitCode"] = _pub(redact, s.get("exitCode"))
            return out
    return {"state": "running"} if (st or {}).get("running") is not None else {}


def summarize_pods(doc, redact=lambda s: s):
    """Allowlist of public pod status fields from `kubectl get pods -o json`. Never copies env, args, command, annotations, labels,
    volumes, spec, condition/status messages or logs; cardinality is capped."""
    out = []
    for p in (doc.get("items") or [])[:MAX_DIAG_PODS]:
        md, st = p.get("metadata") or {}, p.get("status") or {}
        rec = {"ns": _pub(redact, md.get("namespace")), "name": _pub(redact, md.get("name"), 63), "phase": _pub(redact, st.get("phase")),
               "reason": _pub(redact, st.get("reason")),
               "conditions": [{"type": _pub(redact, c.get("type")), "status": _pub(redact, c.get("status")), "reason": _pub(redact, c.get("reason"))}
                              for c in (st.get("conditions") or [])[:MAX_DIAG_CONDITIONS] if isinstance(c, dict)],
               "containers": []}
        for kind in ("initContainerStatuses", "containerStatuses"):
            for c in (st.get(kind) or [])[:MAX_DIAG_CONTAINERS]:
                if not isinstance(c, dict):
                    continue
                cur, last = _cstate(redact, c.get("state")), _cstate(redact, (c.get("lastState") or {}))
                rec["containers"].append({"name": _pub(redact, c.get("name"), 63), "init": kind.startswith("init"), "ready": c.get("ready") is True,
                                          "restarts": _pub(redact, c.get("restartCount")), "state": cur, "last": last})
        out.append(rec)
    return out


def summarize_events(doc, redact=lambda s: s):
    """Aggregate events by (namespace, object kind/name, reason, type) with a count. The free-text message is never retained."""
    agg = {}
    for e in (doc.get("items") or [])[:2000]:
        o = e.get("involvedObject") or {}
        key = tuple(_pub(redact, v, 63) for v in (o.get("namespace"), o.get("kind"), o.get("name"), e.get("reason"), e.get("type")))
        n = e.get("count") if isinstance(e.get("count"), int) and not isinstance(e.get("count"), bool) else 1
        agg[key] = agg.get(key, 0) + max(n, 0)
    top = sorted(agg.items(), key=lambda kv: (-kv[1], str(kv[0])))[:MAX_DIAG_EVENTS]
    return [{"ns": k[0], "kind": k[1], "object": k[2], "reason": k[3], "type": k[4], "count": n} for k, n in top]


class HarnessError(Exception):
    pass


class Aborted(HarnessError):
    pass


# ---------------------------------------------------------------- pure helpers (unit-tested without Docker)
def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _ld(field, data):
    return _varint(field << 3 | 2) + _varint(len(data)) + data


def remote_write_body(name, labels, value, ts_ms):
    """Prometheus remote-write v1 WriteRequest with one series/sample, protobuf-encoded by hand."""
    pairs = sorted([("__name__", name)] + list(labels.items()))
    series = b"".join(_ld(1, _ld(1, k.encode()) + _ld(2, v.encode())) for k, v in pairs)
    series += _ld(2, b"\x09" + struct.pack("<d", float(value)) + b"\x10" + _varint(int(ts_ms)))
    return _ld(1, series)


def snappy_block(data):
    """Snappy block format using literal elements only (valid, uncompressed)."""
    out = bytearray(_varint(len(data)))
    i = 0
    while i < len(data):
        chunk = data[i:i + 65536]
        n = len(chunk) - 1
        if n < 60:
            out.append(n << 2)
        elif n < 256:
            out += bytes([60 << 2, n])
        else:
            out += bytes([61 << 2]) + struct.pack("<H", n)
        out += chunk
        i += len(chunk)
    return bytes(out)


def must(cond, msg):
    if not cond:
        raise HarnessError(msg)


def tree_digest(root):
    """sha256 over sorted (relative path, file sha256); refuses symlinks. Proves the source bundle was not modified."""
    h = hashlib.sha256()
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for n in sorted(dns + fns):
            if os.path.islink(os.path.join(dp, n)):
                raise HarnessError(f"bundle contains a symlink: {os.path.relpath(os.path.join(dp, n), root)}")
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            fh = hashlib.sha256()
            with open(p, "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""):
                    fh.update(b)
            h.update(os.path.relpath(p, root).encode() + b"\0" + fh.hexdigest().encode() + b"\n")
    return h.hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def strict_context(cafile):
    """Verified TLS: required certificate, hostname/IP check on. Never disabled anywhere in this module."""
    ctx = ssl.create_default_context(cafile=cafile)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    return ctx


def https(url, ctx, method="GET", headers=None, body=None, timeout=15):
    u = urllib.parse.urlsplit(url)
    c = http.client.HTTPSConnection(u.hostname, u.port, context=ctx, timeout=timeout)
    try:
        c.request(method, u.path + ("?" + u.query if u.query else ""), body=body, headers=headers or {})
        r = c.getresponse()
        return r.status, r.read(1 << 20)
    finally:
        c.close()


def wrapper_script(name):
    if not NAME_RE.match(name):
        raise HarnessError("unsafe container name")
    return ("#!/bin/sh\n# test plumbing only: `k3s kubectl` -> host kubectl (KUBECONFIG of the test cluster); `k3s ctr` -> inside the test container\n"
            'case "$1" in\n  kubectl) shift; exec kubectl "$@" ;;\n'
            f'  ctr) shift; exec docker exec -i {shlex.quote(name)} ctr --address /run/k3s/containerd/containerd.sock "$@" ;;\n'
            '  *) echo "unsupported k3s subcommand: $1" >&2; exit 2 ;;\nesac\n')


# ---------------------------------------------------------------- the runtime
class Runtime:
    def __init__(self, bundle, evidence_path=None, outer=3300, ready_wait=900):
        self.bundle = os.path.realpath(bundle)
        self.evidence_path = evidence_path
        self.outer = outer
        self.ready_wait = ready_wait
        self.name = "hossapps-rt-" + uuid.uuid4().hex[:12]
        self.work = None
        self.secrets = set()
        self.failures = []
        self.volumes = []
        self.t0 = time.monotonic()
        self.outer_deadline = self.t0 + outer
        self.step_deadline = self.outer_deadline
        self.ev = {"schema": 1, "kind": "hoss-apps-k3s-module-runtime", "k3s_image": K3S_IMAGE, "container": self.name,
                   "steps": [], "probes": {}, "limitations": LIMITATIONS,
                   "claims": {"egress_denied": False, "offline_runtime_proven": False, "flatcar_reboot": False,
                              "container_restart_only": True, "shared_integration_acceptance": False, "full_appliance_acceptance": False}}

    # -- bounded execution
    def left(self):
        return min(self.outer_deadline, self.step_deadline) - time.monotonic()

    def sh(self, argv, timeout=60, env=None, stdin=None):
        """Run argv in its own process group, bounded by min(timeout, remaining step/outer budget); killed on any exception."""
        t = min(timeout, self.left())
        if t <= 0:
            raise Aborted("time budget exhausted")
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=env, start_new_session=True)
        try:
            out, _ = p.communicate(stdin, timeout=t)
        except BaseException:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            raise
        return p.returncode, out.decode("utf-8", "replace")

    def redact(self, text):
        for s in sorted(self.secrets, key=len, reverse=True):
            if len(s) >= 6:
                text = text.replace(s, "<redacted>")
        return text

    @contextlib.contextmanager
    def step(self, name, timeout):
        self.step_deadline = min(self.outer_deadline, time.monotonic() + timeout)
        start = time.monotonic()
        rec = {"name": name, "outcome": "running"}
        self.ev["steps"].append(rec)
        try:
            yield
            rec["outcome"] = "pass" if not self.failures else "fail"
        except BaseException as e:
            rec["outcome"] = "error: " + self.redact(f"{type(e).__name__}: {e}")[:300]
            raise
        finally:
            rec["seconds"] = round(time.monotonic() - start, 1)
            self.step_deadline = self.outer_deadline

    def check(self, name, fn):
        try:
            fn()
            self.ev["probes"][name] = "PASS"
        except Exception as e:
            self.ev["probes"][name] = "FAIL: " + self.redact(f"{type(e).__name__}: {e}")[:300]
            self.failures.append(name)

    def eventually(self, fn, timeout, what, interval=3):
        end = time.monotonic() + min(timeout, max(self.left(), 0))
        last = None
        while True:
            try:
                r = fn()
                if r:
                    return r
                last = "not yet"
            except HarnessError as e:
                if isinstance(e, Aborted):
                    raise
                last = str(e)
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError, KeyError, TypeError, IndexError) as e:
                last = type(e).__name__
            if time.monotonic() >= end:
                raise HarnessError(f"{what}: not satisfied in time ({last})")
            time.sleep(interval)

    # -- docker / kube plumbing
    def docker(self, *args, timeout=60):
        return self.sh(["docker", *args], timeout)

    def kube(self, *args, timeout=30, stdin=None):
        env = dict(os.environ, KUBECONFIG=self.kc)
        rc, out = self.sh(["kubectl", "--request-timeout=%ds" % min(timeout, 25), *args], timeout, env, stdin)
        if rc != 0:
            raise HarnessError(f"kubectl {args[0]} failed")
        return out

    def secret(self, ns, name, key):
        v = base64.b64decode(self.kube("-n", ns, "get", "secret", name, "-o", "jsonpath={.data.%s}" % key.replace(".", r"\.") ).strip()).decode()
        if len(v) < 6:
            raise HarnessError(f"secret {ns}/{name} is malformed")
        self.secrets.add(v)
        return v

    def secret_hash(self, ns, name):
        return hashlib.sha256(self.kube("-n", ns, "get", "secret", name, "-o", "jsonpath={.data}").encode()).hexdigest()[:16]

    def script_env(self):
        return dict(os.environ, HOSS_APPS_DIR=self.apps, HOSS_K3S=self.wrapper, KUBECONFIG=self.kc, HOSS_FRONT_CONFIG=self.front_cfg,
                    HOSS_FRONT_PUBLIC_DIR=self.front_pub, HOSS_API_WAIT_SECONDS="300", HOSS_READY_WAIT_SECONDS=str(self.ready_wait),
                    HOSS_PROOF_STATE=self.proof_state, HOSS_STORAGE_PATH=self.work)

    def run_script(self, rel, *args, timeout):
        rc, out = self.sh([os.path.join(self.apps, rel), *args], timeout, self.script_env())
        keep = [ln for ln in out.splitlines() if re.match(r"^(hoss-apps|hoss-apps-health|READY|NOT-READY|PASS|FAIL|seeded|usage|proof-stage-failed)", ln)]
        if rc != 0:
            # bounded, redacted tail of unprefixed output (stderr is merged) so the next failure is actionable; no dumps
            # redact COMPLETE lines first, then truncate, so a credential straddling the cut cannot leave a partial prefix
            tail = [self.redact(ln)[:200] for ln in out.splitlines() if ln.strip() and ln not in keep][-8:]
            keep += ["diag: " + ln for ln in tail]
        return rc, self.redact("\n".join(keep))

    # -- steps
    def preflight(self):
        for t in REQUIRED_TOOLS:
            if shutil.which(t) is None:
                raise HarnessError(f"required tool {t!r} is not available (this harness never skips)")
        for need in ("inventory.json", "SHA256SUMS", "BUNDLE.json"):
            if not os.path.isfile(os.path.join(self.bundle, need)):
                raise HarnessError(f"{need} missing: BUNDLE_DIR is not a complete bundle")
        inv = json.load(open(os.path.join(self.bundle, "inventory.json")))
        if len(inv.get("images", {})) != 9 or any("archive" not in i for i in inv["images"].values()):
            raise HarnessError("bundle must carry all nine pinned application/front images")
        if {s["name"] for s in inv["services"]} != {"gitea", "argocd", "grafana", "prometheus", "loki"}:
            raise HarnessError("bundle does not contain the five services")
        self._verify_sums()
        self.src_tree = tree_digest(self.bundle)
        self.ev["source_bundle"] = {"SHA256SUMS_sha256": sha256_file(os.path.join(self.bundle, "SHA256SUMS")),
                                    "BUNDLE_json_sha256": sha256_file(os.path.join(self.bundle, "BUNDLE.json")),
                                    "tree_sha256": self.src_tree, "all_checksums_verified": True, "images": len(inv["images"])}
        self.ev["harness_sha256"] = sha256_file(os.path.abspath(__file__))
        self.ev["tools"] = {"python": sys.version.split()[0]}
        for t, cmd in (("docker", ["docker", "--version"]), ("kubectl", ["kubectl", "version", "--client"]), ("jq", ["jq", "--version"])):
            rc, out = self.sh(cmd, 20)
            self.ev["tools"][t] = (out.strip().splitlines() or ["unknown"])[0][:120]
        rc, _ = self.docker("info", timeout=30)
        if rc != 0:
            raise HarnessError("docker daemon unavailable")
        self.ev["git_sha"] = os.environ.get("GITHUB_SHA", "unknown")
        self.inv = inv

    def _verify_sums(self):
        p = subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=self.bundle, capture_output=True, timeout=max(self.left(), 1))
        if p.returncode != 0:
            raise HarnessError("source bundle fails SHA256SUMS verification")
        return 0, ""

    def prepare_dirs(self):
        self.work = os.path.realpath(tempfile.mkdtemp(prefix="hossapps-rt-"))
        os.chmod(self.work, 0o700)
        self.apps = os.path.join(self.work, "apps")
        shutil.copytree(self.bundle, self.apps, symlinks=True)
        if tree_digest(self.apps) != self.src_tree:
            raise HarnessError("private bundle copy differs from the source bundle")
        os.makedirs(os.path.join(self.work, "bin"))
        self.wrapper = os.path.join(self.work, "bin", "hoss-k3s")
        with open(self.wrapper, "w") as f:
            f.write(wrapper_script(self.name))
        os.chmod(self.wrapper, 0o700)
        self.kc = os.path.join(self.work, "kubeconfig")
        self.front_cfg = os.path.join(self.work, "apps-front.json")
        self.front_pub = os.path.join(self.work, "front-pub")
        self.proof_state = os.path.join(self.work, "apps-proof.json")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.api_port = s.getsockname()[1]
        s.close()

    def start_k3s(self):
        rc, out = self.docker("pull", K3S_IMAGE, timeout=300)
        if rc != 0:
            raise HarnessError("pinned k3s test image pull failed")
        rc, out = self.docker("run", "-d", "--privileged", "--name", self.name, "--label", "hossapps-rt=" + self.name,
                              "-p", f"127.0.0.1:{self.api_port}:6443", "--mount", f"type=bind,src={self.apps},dst={self.apps},readonly",
                              K3S_IMAGE, "server", "--disable", "traefik", "--disable", "servicelb", "--disable", "metrics-server", timeout=120)
        if rc != 0:
            raise HarnessError("test k3s container did not start")
        rc, out = self.docker("inspect", "-f", '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}', self.name, timeout=20)
        self.volumes = out.split() if rc == 0 else []

        def kubeconfig():
            rc, out = self.docker("exec", self.name, "cat", "/etc/rancher/k3s/k3s.yaml", timeout=15)
            if rc != 0 or "server:" not in out:
                return False
            out = re.sub(r"server: https://[^\s]+", f"server: https://127.0.0.1:{self.api_port}", out)
            fd = os.open(self.kc, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(out)
            return True
        self.eventually(kubeconfig, 120, "k3s kubeconfig")
        self.eventually(lambda: "ok" in self.kube("get", "--raw", "/readyz", timeout=10), 180, "k3s API readiness")

    def container_ip(self):
        rc, out = self.docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", self.name, timeout=15)
        ips = [x for x in out.split() if re.match(r"^\d+\.\d+\.\d+\.\d+$", x)]
        if rc != 0 or not ips:
            raise HarnessError("cannot determine the test container address")
        return ips[0]

    def write_front_profile(self, ip):
        fd = os.open(self.front_cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"schema": 1, "bind_address": ip, "ports": FRONT_PORTS}, f)
        self.bind = ip

    def install(self, label, timeout=1500):
        rc, out = self.run_script("bin/hoss-apps-install.sh", timeout=timeout)
        self.ev.setdefault("install_output", {})[label] = out.splitlines()[-40:]
        return rc, out

    def health(self, wait):
        rc, out = self.run_script("bin/hoss-apps-health.sh", "--wait", str(wait), timeout=wait + 120)
        lines = out.splitlines()
        ok_svc = {ln.split()[1] for ln in lines if ln.startswith("READY ") and not ln.startswith("READY front")}
        ok_front = {ln.split()[2] for ln in lines if ln.startswith("READY front")}
        if rc != 0 or ok_svc != set(FRONT_PORTS) or ok_front != set(FRONT_PORTS):
            raise HarnessError("health not READY for all five services and five front endpoints: " + "; ".join(l for l in lines if l.startswith("NOT-READY"))[:400])
        return lines

    # -- front access
    def ctx(self):
        return strict_context(os.path.join(self.front_pub, "ca.crt"))

    def url(self, name, path):
        return f"https://{self.bind}:{FRONT_PORTS[name]}{path}"

    def req(self, name, path, method="GET", token=None, basic=None, body=None, ctype=None, extra=None, ctx=None):
        h = dict(extra or {})
        if token:
            h["Authorization"] = "Bearer " + token
        elif basic:
            h["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        if ctype:
            h["Content-Type"] = ctype
        if isinstance(body, (dict, list)):
            body, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        return https(self.url(name, path), ctx or self.ctx(), method, h, body)

    def want(self, got, codes, what):
        if got[0] not in codes:
            raise HarnessError(f"{what}: HTTP {got[0]}, want {codes}")
        return got[1]

    def load_credentials(self):
        self.gitea = (self.secret("gitea", "gitea-admin", "username"), self.secret("gitea", "gitea-admin", "password"))
        self.grafana = (self.secret("monitoring", "grafana-admin", "admin-user"), self.secret("monitoring", "grafana-admin", "admin-password"))
        self.argo_pw = self.secret("argocd", "argocd-initial-admin-secret", "password")
        self.ptok = self.secret("monitoring", "hoss-front-auth", "prometheus-token")
        self.ltok = self.secret("monitoring", "hoss-front-auth", "loki-token")

    def secret_fingerprints(self):
        fp = {f"{ns}/{n}": self.secret_hash(ns, n) for ns, n in (("gitea", "gitea-admin"), ("monitoring", "grafana-admin"),
                                                               ("monitoring", "hoss-front-auth"), ("monitoring", "hoss-front-ca"),
                                                               ("monitoring", "hoss-front-tls"))}
        fp["argocd/argocd-initial-admin-secret"] = self.secret_hash("argocd", "argocd-initial-admin-secret")
        return fp

    def stable_fp(self):
        """Fingerprints that must survive a restart even if the front leaf is reissued for a new container address."""
        return {k: v for k, v in self.secret_fingerprints().items() if "front-tls" not in k}

    def prom_samples(self):
        q = urllib.parse.quote('hoss_rt_marker{marker="%s"}[2h]' % self.marker)
        d = json.loads(self.want(self.req("prometheus", "/api/v1/query?query=" + q, token=self.ptok), (200,), "prometheus query"))
        return [s for r in d["data"]["result"] for s in r["values"] if s[1] == "1"]

    def loki_lines(self):
        ns = int(self.loki_ts)
        q = urllib.parse.urlencode({"query": '{job="hoss-rt"}', "start": ns - 60 * 10 ** 9, "end": ns + 3600 * 10 ** 9, "limit": 50})
        d = json.loads(self.want(self.req("loki", "/loki/api/v1/query_range?" + q, token=self.ltok), (200,), "loki query"))
        return [v for r in d["data"]["result"] for v in r["values"] if self.marker in v[1]]

    def front_security_probes(self):
        ctx_bad = ssl.create_default_context()  # system trust only: the per-install CA must NOT be accepted by it
        def tls_strict():
            try:
                https(self.url("grafana", "/api/health"), ctx_bad)
            except ssl.SSLCertVerificationError:
                return
            raise HarnessError("front certificate was accepted without the per-install CA")
        self.check("tls: unrelated trust store rejects the front certificate", tls_strict)
        for name, tok, other, ok_path, bad_paths in (
                ("prometheus", self.ptok, self.ltok, "/api/v1/labels", [("GET", "/-/reload"), ("POST", "/-/quit"), ("POST", "/api/v1/admin/tsdb/delete_series"), ("GET", "/api/v1/status/config")]),
                ("loki", self.ltok, self.ptok, "/ready", [("GET", "/config"), ("POST", "/loki/api/v1/delete"), ("GET", "/metrics")])):
            self.check(f"{name}: anonymous request is 401", lambda n=name, p=ok_path: self.want(self.req(n, p), (401,), "anonymous"))
            self.check(f"{name}: wrong token is 401", lambda n=name, p=ok_path: self.want(self.req(n, p, token="x" * 32), (401,), "wrong token"))
            self.check(f"{name}: the other service's token is 401", lambda n=name, p=ok_path, o=other: self.want(self.req(n, p, token=o), (401,), "cross token"))
            for m, bp in bad_paths:
                self.check(f"{name}: {m} {bp} with a valid token is 403", lambda n=name, t=tok, m=m, bp=bp: self.want(self.req(n, bp, m, token=t), (403,), "management path"))
            self.check(f"{name}: authorized allowlisted route is 2xx", lambda n=name, t=tok, p=ok_path: self.want(self.req(n, p, token=t), (200,), "authorized"))

    def telemetry_probes(self):
        self.marker = uuid.uuid4().hex[:16]
        def prom_write():
            body = snappy_block(remote_write_body("hoss_rt_marker", {"job": "hoss-rt", "marker": self.marker}, 1, time.time() * 1000))
            self.want(self.req("prometheus", "/api/v1/write", "POST", token=self.ptok, body=body,
                               extra={"Content-Encoding": "snappy", "Content-Type": "application/x-protobuf", "X-Prometheus-Remote-Write-Version": "0.1.0"}), (200, 204), "remote write")
            self.eventually(self.prom_samples, 60, "prometheus sample query")
        self.check("prometheus: authorized remote-write then query returns the unique marker", prom_write)
        def loki_push():
            self.loki_ts = str(time.time_ns())
            body = {"streams": [{"stream": {"job": "hoss-rt"}, "values": [[self.loki_ts, "hoss-rt " + self.marker]]}]}
            self.want(self.req("loki", "/loki/api/v1/push", "POST", token=self.ltok, body=body), (200, 204), "loki push")
            self.eventually(self.loki_lines, 60, "loki query")
        self.check("loki: authorized push then query returns the unique marker", loki_push)

    def ui_probes(self, create):
        def gitea():
            gu, gp = self.gitea
            self.want(self.req("gitea", "/api/v1/user"), (401,), "gitea anonymous")
            who = json.loads(self.want(self.req("gitea", "/api/v1/user", basic=self.gitea), (200,), "gitea auth"))
            if who.get("login") != gu:
                raise HarnessError("gitea authenticated as an unexpected user")
            if create:
                self.repo = "hoss-rt-" + self.marker
                self.want(self.req("gitea", "/api/v1/user/repos", "POST", basic=self.gitea, body={"name": self.repo, "auto_init": True, "default_branch": "main"}), (201,), "gitea repo create")
            r = json.loads(self.want(self.req("gitea", f"/api/v1/repos/{gu}/{self.repo}", basic=self.gitea), (200,), "gitea repo read"))
            if r.get("name") != self.repo:
                raise HarnessError("gitea repo read mismatch")
        self.check("gitea: authenticated repo " + ("create+read" if create else "read after restart") + " through the TLS front", gitea)
        def grafana():
            if json.loads(self.want(self.req("grafana", "/api/health"), (200,), "grafana health")).get("database") != "ok":
                raise HarnessError("grafana health lacks database ok")
            self.want(self.req("grafana", "/api/user"), (401,), "grafana anonymous")
            self.want(self.req("grafana", "/api/user", basic=self.grafana), (200,), "grafana auth")
            uid = "hossrt" + self.marker
            if create:
                self.want(self.req("grafana", "/api/dashboards/db", "POST", basic=self.grafana,
                                   body={"dashboard": {"uid": uid, "title": "hoss-rt-" + self.marker, "panels": [], "schemaVersion": 39}, "overwrite": True}), (200,), "grafana dashboard save")
            d = json.loads(self.want(self.req("grafana", "/api/dashboards/uid/" + uid, basic=self.grafana), (200,), "grafana dashboard read"))
            if d["dashboard"]["title"] != "hoss-rt-" + self.marker:
                raise HarnessError("grafana dashboard mismatch")
        self.check("grafana: authenticated health + dashboard " + ("save+read" if create else "persisted across restart"), grafana)
        def argo():
            self.want(self.req("argocd", "/healthz"), (200,), "argocd health")
            self.want(self.req("argocd", "/api/v1/applications"), (401, 403), "argocd anonymous")
            tok = json.loads(self.want(self.req("argocd", "/api/v1/session", "POST", body={"username": "admin", "password": self.argo_pw}), (200,), "argocd login"))["token"]
            self.secrets.add(tok)
            if not json.loads(self.want(self.req("argocd", ARGO_VERSION_PATH, token=tok), (200,), "argocd version")).get("Version"):
                raise HarnessError("argocd version empty")
            self.want(self.req("argocd", "/api/v1/applications", token=tok), (200,), "argocd applications")
        self.check("argocd: authenticated API + health through the TLS front", argo)

    def proof(self, mode, retries=1):
        def once():
            rc, out = self.run_script("bin/hoss-apps-proof.sh", mode, timeout=300)
            # PASS/FAIL/seeded plus the public stage label and the bounded, redacted `diag:` tail run_script keeps on failure
            self.ev.setdefault("proof_output", {})[mode] = [l[:240] for l in out.splitlines()
                                                           if l.startswith(("PASS", "FAIL", "seeded", "proof-stage-failed", "diag:"))][:20]
            if rc != 0:
                stage = next((l for l in out.splitlines() if l.startswith("proof-stage-failed")), "no stage label")
                raise HarnessError(f"hoss-apps-proof.sh {mode} failed: {stage[:160]}")
            return True
        last = None
        for i in range(retries):
            try:
                return once()
            except HarnessError as e:
                last = e
                if i + 1 < retries:
                    time.sleep(20)
        raise last

    def diagnostics(self):
        """Failure evidence: allowlisted public pod status and event reasons only (see summarize_pods/summarize_events)."""
        with contextlib.suppress(Exception):
            self.ev["pods"] = summarize_pods(json.loads(self.kube("get", "pods", "-A", "-o", "json", timeout=20)), self.redact)
        with contextlib.suppress(Exception):
            self.ev["events"] = summarize_events(json.loads(self.kube("get", "events", "-A", "-o", "json", timeout=20)), self.redact)

    # -- orchestration
    def run(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, self._interrupt)
        signal.signal(signal.SIGALRM, self._interrupt)
        signal.alarm(self.outer + 30)  # hard backstop behind the cooperative deadline
        status = "error"
        try:
            with self.step("preflight: tools, bundle checksums, pins", 600):
                self.preflight()
            with self.step("private dirs", 120):
                self.prepare_dirs()
            with self.step("start pinned k3s", 600):
                self.start_k3s()
                self.write_front_profile(self.container_ip())
            with self.step("install (shipped hoss-apps-install.sh)", 1700):
                rc, out = self.install("first")
                if rc != 0:
                    raise HarnessError("installer exited non-zero: " + " | ".join(out.splitlines()[-3:])[:300])
            with self.step("health (shipped hoss-apps-health.sh)", self.ready_wait + 300):
                lines = self.health(60)
                self.ev["services"] = [l for l in lines if l.startswith("READY ") and not l.startswith("READY front")]
                self.load_credentials()
                self.fp1 = self.secret_fingerprints()
            with self.step("front security + telemetry + UI probes", 600):
                self.front_security_probes()
                self.telemetry_probes()
                self.ui_probes(True)
                self.check("shipped proof seed (repo, Argo Application, Loki line)", lambda: self.proof("seed"))
            with self.step("idempotent re-install", 1700):
                rc, out = self.install("repeat")
                bad = [m for m in ("created per-install Secret", "importing image", "issued front certificate") if m in out]
                self.check("re-install exits 0 and creates/imports/reissues nothing", lambda: must(rc == 0 and not bad, f"rc={rc} repeated actions={bad}"))
                self.check("secrets unchanged by re-install (hashes equal)", lambda: must(self.secret_fingerprints() == self.fp1, "a Secret changed"))
            with self.step("container restart (NOT a Flatcar reboot)", 1700):
                rc, _ = self.docker("stop", "-t", "90", self.name, timeout=150)
                if rc != 0:
                    raise HarnessError("docker stop failed: the container was not interrupted, no restart is claimed")
                rc, out = self.docker("inspect", "-f", "{{.State.Running}} {{.State.StartedAt}}", self.name, timeout=20)
                if rc != 0 or not out.strip().startswith("false"):
                    raise HarnessError("container is not verified stopped after docker stop")
                stopped_started_at = out.strip().split(" ", 1)[1] if " " in out.strip() else ""
                rc, _ = self.docker("start", self.name, timeout=60)
                if rc != 0:
                    raise HarnessError("test container did not restart")
                rc, out = self.docker("inspect", "-f", "{{.State.Running}} {{.State.StartedAt}}", self.name, timeout=20)
                parts = out.strip().split(" ", 1)
                if rc != 0 or parts[0] != "true" or len(parts) < 2 or parts[1] == stopped_started_at:
                    raise HarnessError("container restart transition not verified (not running, or start time unchanged)")
                self.ev["restart_verified"] = True
                self.eventually(lambda: "ok" in self.kube("get", "--raw", "/readyz", timeout=10), 300, "k3s API after restart")
                ip = self.container_ip()
                self.ev["container_ip_changed_after_restart"] = ip != self.bind
                if ip != self.bind:  # docker bridge address is not stable; a real appliance has a static address
                    self.write_front_profile(ip)
                    rc, _ = self.install("after-restart-new-address")
                    if rc != 0:
                        raise HarnessError("installer failed after restart with a new address")
                self.health(self.ready_wait)
            with self.step("data survives restart", 900):
                self.check("prometheus: marker sample survived restart", lambda: self.eventually(self.prom_samples, 120, "prometheus sample after restart"))
                self.check("loki: marker line survived restart", lambda: self.eventually(self.loki_lines, 120, "loki line after restart"))
                self.ui_probes(False)
                self.check("shipped proof verify after restart", lambda: self.proof("verify", retries=8))
                self.check("front CA and credentials unchanged by restart (hashes equal)",
                           lambda: must(self.stable_fp() == {k: v for k, v in self.fp1.items() if "front-tls" not in k}, "a Secret changed"))
            status = "fail" if self.failures else "pass"
        except BaseException as e:
            self.ev["error"] = self.redact(f"{type(e).__name__}: {e}")[:400]
            self.diagnostics()
            raise
        finally:
            signal.alarm(0)
            self.finish(status)
        # the verdict is the FINAL post-cleanup result computed by finish(), never the pre-cleanup local status
        return self.exit_code()

    def _interrupt(self, signum, frame):
        if getattr(self, "_closing", False):
            return  # cleanup already running: a second signal must not abort it
        raise Aborted(f"interrupted by signal {signum} (watchdog or operator)")

    def cleanup(self):
        """Unconditional: remove the container and its anonymous volumes, then the private directory. Idempotent."""
        res = self.ev.setdefault("cleanup", {})
        try:
            subprocess.run(["docker", "rm", "-f", "-v", self.name], capture_output=True, timeout=90)
            for v in self.volumes:
                subprocess.run(["docker", "volume", "rm", "-f", v], capture_output=True, timeout=30)
            left = subprocess.run(["docker", "ps", "-a", "--filter", f"name=^{self.name}$", "-q"], capture_output=True, text=True, timeout=30)
            lsv = subprocess.run(["docker", "volume", "ls", "-q"], capture_output=True, text=True, timeout=30)
            vols = lsv.stdout.split()
            res["container_absent"] = left.returncode == 0 and not left.stdout.strip()
            # a failed enumeration proves nothing: require rc 0 AND no tracked volume listed
            res["volumes_absent"] = lsv.returncode == 0 and not any(v in vols for v in self.volumes)
        except Exception as e:
            res["container_absent"] = False
            res["error"] = type(e).__name__
        if self.work:
            shutil.rmtree(self.work, ignore_errors=True)
            res["private_dir_removed"] = not os.path.exists(self.work)

    def finish(self, status):
        self._closing = True
        try:
            self.cleanup()
        finally:
            try:
                after = tree_digest(self.bundle)
                self.ev["source_bundle_unmodified"] = after == getattr(self, "src_tree", None)
            except Exception:
                self.ev["source_bundle_unmodified"] = False
            cl = self.ev.get("cleanup", {})
            # every required cleanup outcome must be explicitly True; a missing key (e.g. cleanup raised) is a failure.
            # The private dir only counts as required when one was created.
            required = [cl.get("container_absent") is True, cl.get("volumes_absent") is True, self.ev["source_bundle_unmodified"] is True]
            if self.work:
                required.append(cl.get("private_dir_removed") is True)
            if status == "pass" and not all(required):
                status = "fail"
            self.ev["result"] = status
            self.ev["failed_probes"] = self.failures
            text = json.dumps(self.ev, indent=1, sort_keys=True)
            leaked = [s for s in self.secrets if len(s) >= 6 and s in text]
            if leaked:  # never write evidence that carries a credential
                text = json.dumps({"result": "fail", "error": "evidence contained credential material and was withheld"})
            if self.evidence_path:
                with open(self.evidence_path, "w") as f:
                    f.write(text + "\n")
            else:
                print(text)
            self.final_status = "fail" if leaked else status

    def exit_code(self):
        return 0 if getattr(self, "final_status", "error") == "pass" else 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="python3 -m hossapps.runtime", description="Opt-in real k3s module-runtime harness (not appliance acceptance)")
    p.add_argument("bundle")
    p.add_argument("--evidence")
    p.add_argument("--outer-timeout", type=int, default=3300)
    p.add_argument("--ready-wait", type=int, default=900)
    a = p.parse_args(argv)
    rt = Runtime(a.bundle, a.evidence, a.outer_timeout, a.ready_wait)
    try:
        return rt.run()
    except BaseException as e:
        print(f"hossapps.runtime: FAILED: {rt.redact(type(e).__name__ + ': ' + str(e))[:300]}", file=sys.stderr)
    return rt.exit_code()


if __name__ == "__main__":
    sys.exit(main())
