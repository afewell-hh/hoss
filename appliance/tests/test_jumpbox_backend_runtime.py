"""#83 backend component: opt-in REAL-module diagnostic of image/hoss-backend-entry + sshd_config.backend against a REAL local k3s.
NOT RUN by the implementer (the agent job has no docker/python); the lead runs it as a disposable diagnostic. Not acceptance.

    cd appliance/tests && HOSS_BACKEND_RUNTIME=1 [HOSS_BACKEND_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] \
        [HOSS_BACKEND_HHFCTL=/path/hhfctl] timeout --kill-after=15s 900s python3 -m unittest -f -v test_jumpbox_backend_runtime
    deps: docker (>=26 for volume-subpath), ssh-keygen, and the digest-verified static kubectl v1.37.3 on PATH (same download/sha256 as the
    jumpbox-runtime workflow job: https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl, sha256 KUBECTL_SHA256 below). Registry access for
    the pinned alpine 3.25.1 and rancher/k3s v1.37.3 digests (a registry 403/pull failure is a BLOCKER: the run fails, no fallback).
    `-f` (failfast) makes the always-on BackendFixtureWiring regressions (sorted first) stop the run before any container is created.
    When opted in a missing tool FAILS (never skips). Ordinary `make test` never imports a daemon.

What is real: the PRODUCTION Containerfile (+ sshd_config.backend, hoss-backend-entry, hoss-session) built from the pinned alpine digest with
the digest-verified real kubectl (local image, never pushed); the entry as PID 1 of a private PID namespace under the pod template's
securityContext (read-only rootfs, caps exactly CHOWN SETUID SETGID SYS_CHROOT, pids/memory limits); real OpenSSH sshd; a REAL pinned
rancher/k3s server with a per-identity ServiceAccount, a least-privilege ClusterRole (nodes get/list/watch) + binding, a real TokenRequest
token and the real server CA; the backend reaches the API as https://kubernetes.default.svc:443 through a plain TCP forwarder (socat, TLS is
end-to-end so the real certificate SAN is verified). A SEPARATE client container with its own relay key uses strict host-key pinning; the
slot is a real size/inode-limited tmpfs volume with /tmp as its `.tmp` subpath (same device).
Fixture limits (NOT proven here): hhfctl is not exercised (HOSS_BACKEND_HHFCTL if supplied, otherwise a labelled placeholder that is recorded in
the evidence); no Flatcar/kubelet Secret or PV semantics; no cgroup-level CPU/memory isolation beyond Docker limits; no NetworkPolicy; the
front is not involved; apk packages are not individually pinned. Evidence never contains keys or tokens. Fixture objects are labelled hossjb-backend-*.
"""
import io
import json
import os
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest

from helpers import ROOT
from test_jumpbox_broker_runtime import BASE, sh, sha

IMG = os.path.join(ROOT, "jumpbox", "image")
ON = os.environ.get("HOSS_BACKEND_RUNTIME") == "1"
CAPS = ("CHOWN", "SETUID", "SETGID", "SYS_CHROOT")
UID = 20001
DEADLINE = 840
KUBECTL_SHA256 = "9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c"
K3S_IMAGE = os.environ.get("HOSS_K3S_IMAGE", "docker.io/rancher/k3s:v1.37.3-k3s1@sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956")
SRC = ("Containerfile", "sshd_config", "entrypoint.sh", "hoss-session", "sshd_config.backend", "hoss-backend-entry")
SIDE_DOCKERFILE = """ARG BASE_IMAGE
FROM ${BASE_IMAGE}
LABEL hossjb-backend=%(run)s
RUN apk add --no-cache openssh-client socat
"""


class _Deadline(Exception):
    pass


_LABEL_FMT = {"container": "{{index .Config.Labels \"hossjb-backend\"}}", "image": "{{index .Config.Labels \"hossjb-backend\"}}",
              "volume": "{{index .Labels \"hossjb-backend\"}}", "network": "{{index .Labels \"hossjb-backend\"}}"}
_INSPECT = {"container": ("container", "inspect"), "image": ("image", "inspect"), "volume": ("volume", "inspect"), "network": ("network", "inspect")}


SELF_LIMITS = {"nproc": (64, 64), "nofile": (256, 256)}   # soft/hard the backend entry applies to the operator session
_SELF_KEYS = ("uid", "nps", "nph", "nfs", "nfh")
SELF_CMD = 'echo "SELF uid=$(id -u) nps=$(ulimit -Su) nph=$(ulimit -Hu) nfs=$(ulimit -Sn) nfh=$(ulimit -Hn)"'


def parse_self_report(data, uid=UID, limits=SELF_LIMITS):
    """Strictly parse the single `SELF ...` line the operator session shell printed about ITSELF (bytes or str).
    Lines are separated by LF ONLY (str.splitlines would also split on VT/FF/FS/GS/RS/NEL/U+2028/U+2029, hiding trailing junk).
    Returns a dict of bounded integers. Any invalid UTF-8, missing/duplicate/malformed/extra/mismatched field raises ValueError whose
    message is fixed text and never contains raw session output."""
    if isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("self-report: session output is not valid UTF-8") from None
    lines = [l for l in data.split("\n") if l.startswith("SELF")]      # malformed/duplicate SELF-ish lines count too
    if len(lines) != 1:
        raise ValueError(f"self-report: expected exactly one SELF line, found {len(lines)}")
    parts = lines[0].split(" ")                                         # single ASCII spaces only; anything else breaks the fields
    if parts[0] != "SELF" or len(parts) != 1 + len(_SELF_KEYS):
        raise ValueError("self-report: wrong field count or separators")
    got = {}
    for p, key in zip(parts[1:], _SELF_KEYS):
        k, sep, v = p.partition("=")
        if k != key or sep != "=" or not (1 <= len(v) <= 7) or not v.isascii() or not v.isdigit() or (len(v) > 1 and v[0] == "0"):
            raise ValueError(f"self-report: field '{key}' missing, malformed or out of order")
        got[key] = int(v)
    want = {"uid": uid, "nps": limits["nproc"][0], "nph": limits["nproc"][1], "nfs": limits["nofile"][0], "nfh": limits["nofile"][1]}
    bad = [k for k in _SELF_KEYS if got[k] != want[k]]
    if bad:
        raise ValueError("self-report: mismatched field(s): " + ",".join(bad))
    return {"uid": got["uid"], "nproc": [got["nps"], got["nph"]], "nofile": [got["nfs"], got["nfh"]]}


def owned(kind, name, run_id, runner=sh):
    """True only if the named object exists AND carries this run's ownership label. Missing/foreign/unqueryable => False (never delete)."""
    r = runner("docker", *_INSPECT[kind], "--format", _LABEL_FMT[kind], name, timeout=60)
    return r.returncode == 0 and r.stdout.decode().strip() == run_id


class BackendFixtureWiring(unittest.TestCase):
    """Always runs (no docker); sorted before BackendRuntime. Guards that the diagnostic really uses the real module and real tools."""

    def src(self):
        return open(os.path.abspath(__file__)).read()

    def test_no_kubectl_stub_and_pins_match_the_workflow(self):
        import sys
        self.assertFalse(hasattr(sys.modules[__name__], "KUBECTL"), "a recording kubectl stand-in must not exist in this fixture")
        wf = open(os.path.join(ROOT, "..", ".github", "workflows", "appliance-ci.yml")).read()
        self.assertIn(KUBECTL_SHA256, wf)
        self.assertIn("v1.37.3/bin/linux/amd64/kubectl", wf)
        self.assertIn("sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956", K3S_IMAGE)
        self.assertRegex(BASE, r"@sha256:[0-9a-f]{64}$")

    def test_production_containerfile_and_entry_are_what_is_built(self):
        self.assertEqual(SRC[0], "Containerfile")
        for f in SRC:
            self.assertTrue(os.path.isfile(os.path.join(IMG, f)), f)
        s = self.src()
        self.assertIn('"-f", os.path.join(ctx, "Containerfile")', s)
        self.assertIn("/usr/local/bin/hoss-backend-entry", s)

    def test_owned_deletes_only_labelled_objects(self):
        class R:
            def __init__(self, rc, out): self.returncode, self.stdout = rc, out
        calls = []
        def mk(rc, out):
            def run(*a, **kw): calls.append(a); return R(rc, out)
            return run
        for kind in ("container", "volume", "network", "image"):
            self.assertTrue(owned(kind, "x", "run1", runner=mk(0, b"run1\n")), kind)
            self.assertFalse(owned(kind, "x", "run1", runner=mk(0, b"other\n")), kind)     # foreign object with the same name
            self.assertFalse(owned(kind, "x", "run1", runner=mk(0, b"\n")), kind)          # unlabelled foreign object
            self.assertFalse(owned(kind, "x", "run1", runner=mk(1, b"")), kind)            # absent / query failed
        self.assertTrue(all(c[0] == "docker" and "inspect" in c for c in calls))

    def test_cleanup_skips_foreign_same_name_objects(self):
        import inspect
        deleted = []
        class R:
            def __init__(self, rc, out): self.returncode, self.stdout = rc, out
        def fake(*a, **kw):
            if "inspect" in a:
                return R(0, b"someone-else\n" if a[-1].endswith("foreign") else b"mine\n")
            if a[1:3] in (("rm", "-f"), ("volume", "rm"), ("network", "rm"), ("rmi", "-f")) or a[1] in ("rm", "rmi"):
                deleted.append(a[-1])
            return R(0, b"")
        cls = type("C", (), {"created": [("container", "c-foreign"), ("container", "c-mine"), ("volume", "v-foreign")], "run_id": "mine", "ev": {}})
        src = "\n".join(l for l in inspect.getsource(BackendRuntime._cleanup).splitlines() if l.strip() != "@classmethod")
        ns = {"owned": lambda k, n, r: owned(k, n, r, runner=fake), "sh": fake, "shutil": shutil}
        exec(compile(__import__("textwrap").dedent(src), "cleanup", "exec"), ns)
        ns["_cleanup"](cls)
        self.assertEqual(deleted, ["c-mine"])
        self.assertEqual(cls.ev["cleanup"]["skipped_not_owned"], ["container", "volume"])

    def test_self_report_parser_accepts_exact_report_only(self):
        ok = "noise\nSELF uid=20001 nps=64 nph=64 nfs=256 nfh=256\n"
        want = {"uid": 20001, "nproc": [64, 64], "nofile": [256, 256]}
        self.assertEqual(parse_self_report(ok), want)
        self.assertEqual(parse_self_report(ok.encode()), want)
        line = "SELF uid=20001 nps=64 nph=64 nfs=256 nfh=256"
        bad = {
            "missing-line": "noise\n",
            "missing-field": "SELF uid=20001 nps=64 nph=64 nfs=256\n",
            "extra-field": line + " x=1\n",
            "duplicate-line": ok + ok,
            "malformed-duplicate": ok + "SELF garbage\n",
            "out-of-order": "SELF uid=20001 nph=64 nps=64 nfs=256 nfh=256\n",
            "empty-value": "SELF uid=20001 nps= nph=64 nfs=256 nfh=256\n",
            "unlimited": "SELF uid=20001 nps=unlimited nph=64 nfs=256 nfh=256\n",
            "signed": "SELF uid=20001 nps=+64 nph=64 nfs=256 nfh=256\n",
            "leading-zero": "SELF uid=20001 nps=064 nph=64 nfs=256 nfh=256\n",
            "oversized": "SELF uid=20001 nps=99999999 nph=64 nfs=256 nfh=256\n",
            "unicode-digit": "SELF uid=20001 nps=٤٤ nph=64 nfs=256 nfh=256\n",
            "soft-mismatch": "SELF uid=20001 nps=63 nph=64 nfs=256 nfh=256\n",
            "hard-mismatch": "SELF uid=20001 nps=64 nph=65 nfs=256 nfh=256\n",
            "nofile-mismatch": "SELF uid=20001 nps=64 nph=64 nfs=256 nfh=1024\n",
            "uid-mismatch": "SELF uid=0 nps=64 nph=64 nfs=256 nfh=256\n",
            "double-space": "SELF  uid=20001 nps=64 nph=64 nfs=256 nfh=256\n",
            "tab-separator": "SELF\tuid=20001 nps=64 nph=64 nfs=256 nfh=256\n",
            "trailing-cr": line + "\r\n",
        }
        # separators str.splitlines() would treat as line breaks must NOT hide trailing content (no LF follows them)
        for name, sep in (("vt", "\x0b"), ("ff", "\x0c"), ("fs", "\x1c"), ("gs", "\x1d"), ("rs", "\x1e"), ("nel", "\x85"),
                          ("ls", " "), ("ps", " ")):
            bad["junk-after-" + name] = line + sep + " extra=1\n"
            bad["junk-after-" + name + "-nospace"] = line + sep + "extra=1\n"
        for label, text in bad.items():
            with self.subTest(label):
                with self.assertRaises(ValueError) as c:
                    parse_self_report(text)
                self.assertNotIn("SELF uid", str(c.exception))       # sanitized: no raw session output
                self.assertNotIn("20001", str(c.exception))
                self.assertNotIn("extra", str(c.exception))

    def test_self_report_invalid_utf8_has_fixed_sanitized_failure(self):
        for raw in (b"SELF uid=20001 nps=64 nph=64 nfs=256 nfh=256\n\xff\xfe\n", b"\x80SELF uid=20001\n", b"SELF uid=2000\xc3\x28\n"):
            with self.assertRaises(ValueError) as c:
                parse_self_report(raw)
            self.assertEqual(str(c.exception), "self-report: session output is not valid UTF-8")

    def test_self_report_is_in_the_existing_session_and_evidence_is_bounded(self):
        import inspect
        body = inspect.getsource(BackendRuntime.test_valid_identity_real_api_ssh_isolation_and_limits)
        first = body[:body.index("# REAL hoss context")]
        self.assertIn("SELF_CMD", first)
        self.assertIn('ev["checks"]["backend_self_report"] = parse_self_report(r.stdout)', first)
        self.assertIn("ulimit -u; ", first)                           # existing check preserved
        self.assertNotIn('["backend_self_report"] = r.', first)       # never the raw session output
        self.assertIn('split("\\n")', first)                          # filtering is LF-only as well
        self.assertNotIn("splitlines", first)

    def test_token_validation_accepts_real_length_jwt_without_regex_bounds(self):
        # musl regcomp caps {n,m} at 255: the production token check must not depend on a bounded repetition (real TokenRequest JWT >255 chars)
        s = open(os.path.join(IMG, "hoss-backend-entry")).read()
        line = [l for l in s.splitlines() if l.lstrip().startswith("[[ $tok =~")][0]
        self.assertNotRegex(line, r"\{\d+,\d*\}")
        self.assertIn('"${#tok}" -ge 20', line); self.assertIn('"${#tok}" -le 8192', line)

    def test_cleanup_is_label_scoped_and_verifies_absence(self):
        s = self.src()
        self.assertIn("label={cls.lbl}", s)
        self.assertLess(s.index('"container": ("rm", "-f", "-v")'), s.index("remaining_labelled_objects"))

    def test_slot_holder_tracked_before_start_and_outlives_backend_startup(self):
        import inspect
        body = inspect.getsource(BackendRuntime.start)
        self.assertLess(body.index('cls._track("container", hold)'), body.index('"-v", f"{slot}:/s"'))
        self.assertLess(body.index('"docker", "exec", hold, "mkdir"'), body.index('"--mount", f"type=volume,src={slot},dst=/home/op"'))

    def test_real_api_wiring_present(self):
        s = self.src()
        for needle in ("\"create\", \"token\"", "kubernetes.default.svc", "server-ca.crt", "ClusterRoleBinding", "\"docker\", \"pull\""):
            self.assertIn(needle, s, needle)

    def test_evidence_has_no_secret_material_fields(self):
        s = self.src()
        for k in ("token", "ca", "key"):
            self.assertNotIn("ev[" + chr(34) + k + chr(34) + "]", s)


@unittest.skipUnless(ON, "set HOSS_BACKEND_RUNTIME=1 (needs docker, ssh-keygen, verified kubectl)")
class BackendRuntime(unittest.TestCase):
    ev = {}

    @classmethod
    def setUpClass(cls):
        for tool in ("docker", "ssh-keygen", "kubectl"):
            if not shutil.which(tool):
                raise AssertionError(f"HOSS_BACKEND_RUNTIME=1 requires {tool} (no skip when opted in)")
        cls.kubectl_src = shutil.which("kubectl")
        if sha(cls.kubectl_src) != KUBECTL_SHA256:
            raise AssertionError("kubectl on PATH does not match the pinned sha256; refusing to run with an unverified tool")
        cls.pid = os.getpid()
        cls.run_id = f"{cls.pid}-{int(time.time())}"
        cls.lbl = f"hossjb-backend={cls.run_id}"
        cls.image, cls.side = f"localhost/hossjb-backend-img:{cls.pid}", f"localhost/hossjb-backend-side:{cls.pid}"
        cls.net = f"hossjb-backend-net-{cls.pid}"
        cls.k3s, cls.fwd, cls.client = (f"hossjb-backend-k3s-{cls.pid}", f"hossjb-backend-fwd-{cls.pid}", f"hossjb-backend-cl-{cls.pid}")
        cls.sa = f"hossjb-op-{cls.pid}"
        cls.tmp = tempfile.mkdtemp(prefix="hossjb-backend-")
        cls.created, cls.n = [], 0
        cls.ev = {"schema": "hoss.backend-runtime-evidence/v2", "installed": False, "base": BASE, "k3s_image": K3S_IMAGE, "hashes": {},
                  "checks": {}, "cleanup": {}, "kubectl_sha256": KUBECTL_SHA256, "source": {"sha": os.environ.get("GITHUB_SHA", "unknown")}}
        cls._old = signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(_Deadline("outer deadline")))
        signal.alarm(DEADLINE)
        try:
            cls._build()
        except BaseException:
            cls._cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        signal.alarm(0)
        cls._cleanup()
        signal.signal(signal.SIGALRM, cls._old)
        p = os.environ.get("HOSS_BACKEND_EVIDENCE")
        if p:
            json.dump(cls.ev, open(p, "w"), indent=1, sort_keys=True)

    # ---- fixture ---------------------------------------------------------------------------------------------------------------------
    @classmethod
    def _track(cls, kind, name):
        cls.created.append((kind, name))

    @classmethod
    def _tar(cls, items):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, data, mode in items:
                ti = tarfile.TarInfo(name)
                ti.mode, ti.uid, ti.gid = mode, 0, 0
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    @classmethod
    def _volume(cls, name, items):
        r = sh("docker", "volume", "create", "--label", cls.lbl, name)
        assert r.returncode == 0, "volume create failed"
        cls._track("volume", name)
        r = sh("docker", "run", "--rm", "-i", "--label", cls.lbl, "--network", "none", "--entrypoint", "tar", "-v", f"{name}:/v", cls.image,
               "-x", "-p", "-f", "-", "-C", "/v", input=cls._tar(items), timeout=60)
        assert r.returncode == 0, "populating a fixture volume failed"

    @classmethod
    def _keys(cls, *names):
        d = os.path.join(cls.tmp, "keys")
        os.makedirs(d, mode=0o700, exist_ok=True)
        for n in names:
            sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-backend", "-f", os.path.join(d, n), check=True)
        return d

    @classmethod
    def kc(cls, *a, stdin=None, timeout=60):
        """Admin kubectl INSIDE the real k3s container (cluster-admin never leaves it)."""
        return sh("docker", "exec", "-i", cls.k3s, "kubectl", *a, input=stdin, timeout=timeout)

    @classmethod
    def _build(cls):
        ctx = os.path.join(cls.tmp, "ctx")
        os.makedirs(os.path.join(ctx, "tools"))
        for f in SRC:
            shutil.copy(os.path.join(IMG, f), ctx)
        shutil.copy(cls.kubectl_src, os.path.join(ctx, "tools", "kubectl"))
        hh = os.environ.get("HOSS_BACKEND_HHFCTL")
        if hh:
            shutil.copy(hh, os.path.join(ctx, "tools", "hhfctl"))
            cls.ev["hhfctl"] = {"sha256": sha(hh), "placeholder": False}
        else:
            open(os.path.join(ctx, "tools", "hhfctl"), "w").write("#!/bin/sh\necho hhfctl-placeholder-not-under-test\n")
            cls.ev["hhfctl"] = {"placeholder": True}
        sctx = os.path.join(cls.tmp, "sctx")
        os.makedirs(sctx)
        open(os.path.join(sctx, "Dockerfile"), "w").write(SIDE_DOCKERFILE % {"run": cls.run_id})
        cls.ev["hashes"] = {f: sha(os.path.join(IMG, f)) for f in SRC}
        cls.ev["hashes"]["test_sha256"] = sha(os.path.abspath(__file__))
        # registry access first: a pull failure (e.g. 403) is a blocker, not something to paper over
        for ref in (BASE, K3S_IMAGE):
            r = sh("docker", "pull", "-q", ref, timeout=300)
            assert r.returncode == 0, f"BLOCKER: cannot pull pinned image {ref.split('@')[0]} (registry unavailable/denied)"
        cls.ev["k3s_image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", K3S_IMAGE, check=True).stdout.decode().strip()
        r = sh("docker", "network", "create", "--internal", "--label", cls.lbl, cls.net)
        assert r.returncode == 0, "network create failed"
        cls._track("network", cls.net)
        r = sh("docker", "build", "-q", "--label", cls.lbl, "--build-arg", f"BASE_IMAGE={BASE}", "-f", os.path.join(ctx, "Containerfile"),
               "-t", cls.image, ctx, timeout=400)
        assert r.returncode == 0, "production image build failed"
        cls._track("image", cls.image)
        r = sh("docker", "build", "-q", "--label", cls.lbl, "--build-arg", f"BASE_IMAGE={BASE}", "-t", cls.side, sctx, timeout=300)
        assert r.returncode == 0, "side image build failed"
        cls._track("image", cls.side)
        cls.ev["image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", cls.image, check=True).stdout.decode().strip()
        cls.ev["side_image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", cls.side, check=True).stdout.decode().strip()
        # real k3s: default bridge (needs a default route) + attached to the internal network under an alias
        cls._track("container", cls.k3s)
        r = sh("docker", "run", "-d", "--name", cls.k3s, "--label", cls.lbl, "--privileged", "--tmpfs", "/run", "--tmpfs", "/var/run",
               "--pids-limit", "4096", "--memory", "2g", K3S_IMAGE, "server", "--disable=servicelb", "--disable=traefik",
               "--disable=metrics-server", "--disable=coredns", "--disable=local-storage", timeout=120)
        assert r.returncode == 0, "k3s start failed"
        r = sh("docker", "network", "connect", "--alias", "k3s", cls.net, cls.k3s)
        assert r.returncode == 0, "connecting k3s to the internal network failed"
        end = time.time() + 300
        while time.time() < end:
            try:
                if b" Ready" in cls.kc("get", "nodes", "--no-headers").stdout:
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(3)
        else:
            raise AssertionError("k3s node did not become Ready within 300s")
        # per-identity ServiceAccount + least-privilege role (nodes get/list/watch only) + binding
        cr, crb = f"hossjb-operator-{cls.pid}", f"hossjb-op-bind-{cls.pid}"
        manifest = f"""apiVersion: v1
kind: ServiceAccount
metadata: {{name: {cls.sa}, namespace: default, labels: {{hossjb-backend: "{cls.run_id}"}}}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {{name: {cr}}}
rules:
  - {{apiGroups: [""], resources: [nodes], verbs: [get, list, watch]}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{name: {crb}}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: {cr}}}
subjects: [{{kind: ServiceAccount, name: {cls.sa}, namespace: default}}]
"""
        assert cls.kc("apply", "-f", "-", stdin=manifest.encode()).returncode == 0, "applying the per-identity RBAC failed"
        t = cls.kc("create", "token", cls.sa, "-n", "default", "--duration=1h")
        assert t.returncode == 0 and t.stdout.strip(), "TokenRequest failed"
        cls.token = t.stdout.strip() + b"\n"
        ca = sh("docker", "exec", cls.k3s, "cat", "/var/lib/rancher/k3s/server/tls/server-ca.crt")
        assert ca.returncode == 0 and b"BEGIN CERTIFICATE" in ca.stdout, "reading the real server CA failed"
        cls.ca = ca.stdout
        # plain TCP forwarder so the backend reaches the API at kubernetes.default.svc:443 (TLS stays end-to-end)
        cls._track("container", cls.fwd)
        r = sh("docker", "run", "-d", "--name", cls.fwd, "--label", cls.lbl, "--network", cls.net, "--network-alias", "kubernetes.default.svc",
               "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges", "--pids-limit", "64",
               "--memory", "64m", "--entrypoint", "socat", cls.side, "TCP-LISTEN:443,fork,reuseaddr", "TCP:k3s:6443")
        assert r.returncode == 0, "forwarder start failed"
        k = cls._keys("relay", "wrong", "hostkey")
        cls.keydir = k
        cls.relay_pub = open(os.path.join(k, "relay.pub")).read().strip()
        cls.host_pub = " ".join(open(os.path.join(k, "hostkey.pub")).read().split()[:2])
        cls._volume(f"{cls.client}-keys", [("relay", open(os.path.join(k, "relay"), "rb").read(), 0o600),
                                           ("wrong", open(os.path.join(k, "wrong"), "rb").read(), 0o600)])
        cls._track("container", cls.client)
        r = sh("docker", "run", "-d", "--name", cls.client, "--label", cls.lbl, "--network", cls.net, "--read-only", "--tmpfs", "/tmp:size=4m",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64", "-v", f"{cls.client}-keys:/keys:ro",
               "--entrypoint", "sleep", cls.side, "3600")
        assert r.returncode == 0, "client start failed"

    def _secret_items(self, **over):
        files = {"token": self.token, "ca.crt": self.ca, "relay.pub": (self.relay_pub + "\n").encode(),
                 "hostkey": open(os.path.join(self.keydir, "hostkey"), "rb").read(),
                 "authorized_keys": b"ssh-ed25519 AAAAOPERATORKEYMUSTNEVERBEACCEPTEDBYTHEBACKEND alice@laptop\n"}
        files.update(over)
        return [(k, v, 0o400) for k, v in files.items() if v is not None]

    def start(self, tag, env=None, secret=None, wait=False, prep=None):
        """Start one backend container shaped like the pod template. wait=True: it is expected to exit (bounded) and returns (name, rc, logs)."""
        cls = type(self)
        cls.n += 1
        nm = f"hossjb-backend-{cls.pid}-{tag}{cls.n}"
        slot, cred = nm + "-slot", nm + "-cred"
        self._volume(cred, secret if secret is not None else self._secret_items())
        r = sh("docker", "volume", "create", "--label", cls.lbl, "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
               "--opt", "o=size=16m,nr_inodes=2048,mode=0755", slot)
        assert r.returncode == 0
        cls._track("volume", slot)
        # A local-driver tmpfs volume is unmounted (contents destroyed) when its LAST consumer exits. A tracked, bounded holder container
        # keeps it mounted across initialisation AND backend startup (the backend mounts the `.tmp` subpath, which must still exist).
        hold = nm + "-hold"
        cls._track("container", hold)
        r = sh("docker", "run", "-d", "--name", hold, "--label", cls.lbl, "--network", "none", "--read-only", "--cap-drop", "ALL",
               *(["--cap-add", "CHOWN"] if prep else []),   # holder is fixture-only; the tested container's caps are unchanged
               "--security-opt", "no-new-privileges", "--pids-limit", "16", "--memory", "32m", "-v", f"{slot}:/s",
               "--entrypoint", "sleep", cls.image, "600")
        assert r.returncode == 0, "slot holder start failed"
        r = sh("docker", "exec", hold, "mkdir", "-p", "/s/.tmp")
        assert r.returncode == 0, "creating the slot .tmp failed"
        if prep:   # retained operator-owned state placed in the slot BEFORE the backend starts (narrow, per-test)
            r = sh("docker", "exec", hold, "sh", "-ec", prep)
            assert r.returncode == 0, "preparing the retained slot state failed"
        e = {"HOSS_UID": str(UID), "HOSS_GEN": "gen0123456789"}
        e.update(env or {})
        cls._track("container", nm)
        args = ["docker", "run", "-d", "--name", nm, "--label", cls.lbl, "--network", cls.net, "--read-only", "--cap-drop", "ALL",
                *[x for c in CAPS for x in ("--cap-add", c)], "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "256m",
                "--mount", f"type=volume,src={slot},dst=/home/op", "--mount", f"type=volume,src={slot},dst=/tmp,volume-subpath=.tmp",
                "--mount", f"type=volume,src={cred},dst=/run/hoss/cred,readonly", "--tmpfs", "/run/hoss/etc:size=4m,mode=0755",
                *[x for k, v in e.items() for x in ("-e", f"{k}={v}")], "--entrypoint", "/usr/local/bin/hoss-backend-entry", cls.image]
        r = sh(*args, timeout=60)
        assert r.returncode == 0, "backend start failed"
        if wait:
            w = sh("timeout", "60", "docker", "wait", nm, timeout=90)
            rc = int(w.stdout.decode().strip() or -1) if w.returncode == 0 else -1
            lg = sh("docker", "logs", nm)
            return nm, rc, lg.stdout.decode() + lg.stderr.decode()
        return nm

    def ssh(self, nm, key, cmd, pin=None, timeout=40):
        cls = type(self)
        kh = f"[{nm}]:2200 {pin or cls.host_pub}\n"
        script = (f"printf '%s' '{kh}' > /tmp/kh.{nm} && exec ssh -p 2200 -i /keys/{key} -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 "
                  f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/kh.{nm} -o GlobalKnownHostsFile=/dev/null -o LogLevel=ERROR op@{nm} \"$1\"")
        return sh("docker", "exec", cls.client, "sh", "-c", script, "x", cmd, timeout=timeout)

    def ready(self, nm, deadline=60):
        end = time.time() + deadline
        while time.time() < end:
            if self.ssh(nm, "relay", "true").returncode == 0:
                return True
            if sh("docker", "inspect", "--format", "{{.State.Running}}", nm).stdout.strip() != b"true":
                return False
            time.sleep(2)
        return False

    # ---- startup failures: fail closed, nothing served -------------------------------------------------------------------------------
    def test_startup_failures_exit_before_sshd(self):
        cases = {
            "badenv": (dict(env={"HOSS_UID": "19999"}), 64),
            "nogen": (dict(env={"HOSS_GEN": "x"}), 64),
            "notoken": (dict(secret=self._secret_items(token=None)), 65),
            "badtoken": (dict(secret=self._secret_items(token=b"not a token\n")), 65),
            "badca": (dict(secret=self._secret_items(**{"ca.crt": b"garbage\n"})), 65),
            "badrelay": (dict(secret=self._secret_items(**{"relay.pub": b"ssh-rsa AAAA x\n"})), 65),
            "badhost": (dict(secret=self._secret_items(hostkey=b"garbage\n")), 65),
        }
        for tag, (kw, want) in cases.items():
            with self.subTest(tag):
                nm, rc, logs = self.start(tag, wait=True, **kw)
                self.assertEqual(rc, want, logs[-400:])
                self.assertNotIn("starting sshd", logs)
                self.assertNotIn("eyJ", logs)
                self.ev["checks"][f"fail_closed_{tag}"] = rc

    # ---- a valid identity against the real API ---------------------------------------------------------------------------------------
    def test_valid_identity_real_api_ssh_isolation_and_limits(self):
        nm = self.start("ok")
        self.assertTrue(self.ready(nm), sh("docker", "logs", nm).stdout.decode()[-400:])
        r = self.ssh(nm, "relay", "id -u; echo $HOME; echo $TMPDIR; stat -c %a /home/op /tmp; ulimit -u; "
                                  "[ \"$(stat -c %d /home/op)\" = \"$(stat -c %d /tmp)\" ] && echo samedev; "
                                  "[ \"$(stat -c %d /home/op)\" != \"$(stat -c %d /)\" ] && echo ownfs; df -k /home/op | tail -n 1; " + SELF_CMD)
        self.assertEqual(r.returncode, 0, r.stderr)
        try:
            self.ev["checks"]["backend_self_report"] = parse_self_report(r.stdout)   # bounded ints only, never raw output
        except ValueError as e:
            self.fail(str(e))
        out = " ".join(l for l in r.stdout.decode("utf-8", "replace").split("\n") if not l.startswith("SELF")).split()
        self.assertEqual(out[:3], [str(UID), "/home/op", "/home/op/.tmp"])
        self.assertEqual(out[3:5], ["700", "700"])
        self.assertEqual(out[5], "64")
        self.assertIn("samedev", out); self.assertIn("ownfs", out)
        self.assertIn("16384", out)                                     # the bounded 16 MiB slot, not a shared filesystem
        # REAL hoss context + real API: Ready node, correct identity
        r = self.ssh(nm, "relay", "kubectl config current-context; kubectl --context hoss get nodes --no-headers 2>&1")
        self.assertEqual(r.returncode, 0, r.stdout[-300:])
        self.assertTrue(r.stdout.decode().startswith("hoss\n"), r.stdout[:100])
        self.assertIn(" Ready", r.stdout.decode())
        r = self.ssh(nm, "relay", "kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}' 2>&1")
        self.assertEqual(r.stdout.decode().strip(), f"system:serviceaccount:default:{self.sa}")
        # least privilege: reads of secrets/pods and mutations are Forbidden (mutations are server-side dry runs)
        for cmd in ("get secrets -A", "get pods -A", "create namespace hossjb-forbidden --dry-run=server",
                    "delete node hossjb-nonexistent --dry-run=server", "create clusterrolebinding hossjb-x --clusterrole=cluster-admin --user=x --dry-run=server"):
            r = self.ssh(nm, "relay", f"kubectl --context hoss {cmd} 2>&1")
            self.assertNotEqual(r.returncode, 0, cmd)
            self.assertIn("orbidden", r.stdout.decode(), cmd)
        # isolation: no root/control/key material reachable; the operator's own credential copy is readable
        for cmd in ("cat /run/hoss/cred/token", "cat /run/hoss/cred/hostkey", "cat /run/hoss/etc/shadow", "touch /run/hoss/etc/x",
                    "touch /usr/local/bin/x", "cat /run/hoss/cred/authorized_keys"):
            r = self.ssh(nm, "relay", cmd + " >/dev/null 2>&1")
            self.assertNotEqual(r.returncode, 0, cmd)
        self.assertEqual(self.ssh(nm, "relay", "test -r /run/hoss/etc/cred/token").returncode, 0)
        # the bounded slot: filling it fails at its bound, the identity stays usable
        r = self.ssh(nm, "relay", "dd if=/dev/zero of=/tmp/fill bs=1M count=64 2>/dev/null; echo rc=$?; rm -f /tmp/fill")
        self.assertNotIn("rc=0", r.stdout.decode())
        self.assertEqual(self.ssh(nm, "relay", "true").returncode, 0)
        # the backend accepts only the relay key; wrong keys and a wrong host pin are refused
        self.assertNotEqual(self.ssh(nm, "wrong", "true").returncode, 0)
        wrongpin = "ssh-ed25519 " + open(os.path.join(self.keydir, "wrong.pub")).read().split()[1]
        self.assertNotEqual(self.ssh(nm, "relay", "true", pin=wrongpin).returncode, 0)
        # capability set: exactly the template's four, no CAP_KILL (bits 0,6,7,18 -> 0x4000c1)
        st = sh("docker", "exec", nm, "sh", "-c", "grep -E '^Cap(Eff|Bnd)' /proc/1/status").stdout.decode()
        self.assertEqual(st.count("00000000000400c1"), 2, st)
        self.ev["checks"]["valid_identity_real_api"] = "pass"

    # ---- kubeconfig deadline across the REAL operator UID transition (production entry/image/caps; only the blocked object is injected) --
    PROBE = ("for d in /proc/[0-9]*; do u=$(awk '/^Uid:/{print $2\":\"$3}' $d/status 2>/dev/null); "
             "c=$(tr '\\0' ' ' < $d/cmdline 2>/dev/null); case \"$c\" in "
             "*kubectl*config*) echo \"K $(basename $d) $u $(awk '/^CapEff/{print $2}' $d/status)\";; *sshd*) echo SSHD;; esac; done")

    def test_blocked_kubeconfig_is_bounded_across_uid_transition(self):
        # a retained operator-owned ~/.kube/config that is a FIFO with no writer: the real `kubectl config` open() blocks forever
        prep = f"mkdir /s/.kube && mkfifo /s/.kube/config && chmod 0700 /s/.kube && chmod 0600 /s/.kube/config && chown {UID}:{UID} /s/.kube/config /s/.kube"
        t0 = time.time()
        nm = self.start("blk", env={"HOSS_KUBECONFIG_TIMEOUT": "50"}, prep=prep)     # per-call limit 10s
        entered, op_caps, sshd_seen = None, None, False
        while time.time() - t0 < 45:
            out = sh("docker", "exec", nm, "sh", "-c", self.PROBE).stdout.decode()
            sshd_seen = sshd_seen or "SSHD" in out
            for ln in out.splitlines():
                f = ln.split()
                if len(f) == 4 and f[0] == "K" and f[2] == f"{UID}:{UID}":
                    entered, op_caps = f[1], f[3]
            if entered or sh("docker", "inspect", "--format", "{{.State.Running}}", nm).stdout.strip() != b"true":
                break
            time.sleep(0.3)
        self.assertIsNotNone(entered, "the dropped-UID kubectl was never observed: not timeout coverage\n" + sh("docker", "logs", nm).stdout.decode()[-300:])
        self.assertEqual(op_caps, "0000000000000000", "operator-UID command must hold no capabilities")
        st = sh("docker", "exec", nm, "sh", "-c", "grep -E '^Cap(Eff|Bnd)' /proc/1/status").stdout.decode()
        self.assertEqual(st.count("00000000000400c1"), 2, st)                         # exactly CHOWN SETUID SETGID SYS_CHROOT, no CAP_KILL
        self.assertFalse(sshd_seen, "sshd must not exist while kubeconfig initialisation is blocked")
        self.assertNotEqual(self.ssh(nm, "relay", "true", timeout=15).returncode, 0)    # nothing admitted while blocked
        w = sh("timeout", "60", "docker", "wait", nm, timeout=90)
        rc = int(w.stdout.decode().strip() or -1) if w.returncode == 0 else -1
        dt = time.time() - t0
        lg = sh("docker", "logs", nm)
        logs = lg.stdout.decode() + lg.stderr.decode()
        self.assertEqual(rc, 74, logs[-400:])                                          # bounded refusal: not a hang, not a pass
        self.assertLess(dt, 50 + 15, "deadline not enforced within the configured bound")
        self.assertNotIn("starting sshd", logs)
        self.assertIn("cannot write the hoss kubeconfig", logs)
        # su returned only after `timeout` killed the blocked kubectl in the operator context; PID 1 then exited, so the
        # PID namespace (and any remaining subtree) is gone
        self.assertEqual(sh("docker", "inspect", "--format", "{{.State.Running}}", nm).stdout.strip(), b"false")
        self.ev["checks"]["blocked_kubeconfig_uid_transition"] = {"rc": rc, "seconds": round(dt, 1), "operator_capeff": op_caps}

    # ---- cleanup -----------------------------------------------------------------------------------------------------------------------
    @classmethod
    def _cleanup(cls):
        c = cls.ev.setdefault("cleanup", {})
        skipped = []
        for kind, name in reversed(getattr(cls, "created", [])):       # recorded names, deleted ONLY if the object carries THIS run's label
            args = {"container": ("rm", "-f", "-v"), "volume": ("volume", "rm", "-f"), "network": ("network", "rm"), "image": ("rmi", "-f")}[kind]
            if owned(kind, name, cls.run_id):
                sh("docker", *args, name, timeout=60)
            else:
                skipped.append(kind)        # absent (never created) or foreign (name collision): never deleted
        c["skipped_not_owned"] = sorted(skipped)
        if hasattr(cls, "lbl"):
            left = []
            for what, cmd in (("containers", ("docker", "ps", "-aq")), ("volumes", ("docker", "volume", "ls", "-q")),
                              ("networks", ("docker", "network", "ls", "-q")), ("images", ("docker", "images", "-q"))):
                r = sh(*cmd, "--filter", f"label={cls.lbl}")
                left.append((what, r.stdout.decode().split() if r.returncode == 0 else ["QUERY-FAILED"]))
            c["remaining_labelled_objects"] = {k: v for k, v in left}
        shutil.rmtree(getattr(cls, "tmp", ""), ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
