"""#83 step 4: opt-in REAL frontend-image proof (UNRUN by the implementer: no docker in the agent job; lead runs it).

    HOSS_FRONT_RUNTIME=1 [HOSS_FRONT_EVIDENCE=/path/evidence.json] [GITHUB_SHA=<sha>] \
        python3 -m unittest -v test_jumpbox_front_runtime          # cwd appliance/tests; needs docker + ssh-keygen; ~2-4 min

When opted in a missing tool FAILS (no skip when opted in). NOT imported by `make test`; the existing component fixture
(test_jumpbox_broker_runtime.py) is untouched and independent.

What runs for real: the PRODUCTION frontend `Containerfile.front` built FROM the pinned alpine 3.25.1 digest (python3 + OpenSSH from the
distro repo; local image, never pushed); the broker as PID 1 of the container's private PID namespace, supervising the fixed
authentication sshd; the production ForceCommand client; a SEPARATE backend container (sshd) and a SEPARATE external client container
(OpenSSH client with its own keys) on an `--internal` Docker network. The front gets exactly CHOWN SETUID SETGID SYS_CHROOT KILL, read-only
rootfs, root-only 8 MiB /tmp, pids-limit 256, no privileged/hostPID/cgroup delegation, no network egress (internal network).
Staging (accounts, authorized keys, relay credentials, pins, sshd host key) is written by trusted fixture tar into the control volume
BEFORE the front starts, as the host/init side will do later. Small benign processes only: no saturation, no fork storms.
Limits of the evidence: Docker on a shared kernel, not Flatcar/k3s; the backend is a plain sshd container, not the per-identity pod; the
client container stands in for the external operator machine; microscopic waitpid/release interleavings are shown by state sampling.
"""
import hashlib
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest

from helpers import ROOT
from test_jumpbox_broker_runtime import BASE, INSPECT, QueryFailed, cap_names, qc, sh, sha, source_identity

JB = os.path.join(ROOT, "jumpbox", "image")
ON = os.environ.get("HOSS_FRONT_RUNTIME") == "1"
FRONT_CAPS = ("CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "KILL")
CAPS_MASK = "00000000000400e1"             # bits 0 CHOWN, 5 KILL, 6 SETGID, 7 SETUID, 18 SYS_CHROOT
ZERO = "0" * 16
POPULATE_CAPS = ("CHOWN",)
DEADLINE = 570
SRC_FILES = ("Containerfile.front", "sshd_config.front", "hoss_broker.py", "hoss_front_stage.py", "hoss_front_entry.py", "hoss_front_client.py")
SIDE_DOCKERFILE = """FROM %(base)s
LABEL hossjb-front=%(run)s
RUN apk add --no-cache openssh-server openssh-client \\
 && adduser -D -u 3001 op1 && adduser -D -u 3002 op2 \\
 && sed -i 's/^\\(op[12]\\):!:/\\1:*:/' /etc/shadow \\
 && mkdir -p /etc/hoss-backend
"""


def alive(pid):
    try:
        return "Z" not in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False


class _Deadline(Exception):
    pass


PKG_DB = "/lib/apk/db/installed"
PKG_DB_CAP = 2 * 1024 * 1024          # bytes read at most (+1 to detect oversize)
PKG_TIMEOUT = 20
PKG_REQUIRED = ("openssh-server", "openssh-client-default", "python3")
PKG_ALLOW = frozenset(PKG_REQUIRED + ("openssh-client-common", "openssh-keygen", "openssh-server-common", "openssh-sftp-server"))
_PKG_VER = re.compile(r"[0-9][0-9A-Za-z._+~-]{0,63}")
_PKG_ARCH = re.compile(r"[a-z0-9_]{1,16}")
_IMG_ID = re.compile(r"sha256:[0-9a-f]{64}")


class PackageEvidenceError(Exception):
    """Sanitized: the message is a fixed phrase, never raw package-db or docker output."""


def parse_apk_installed(data):
    """Strictly parse an apk `installed` database (bytes). Returns {name: {"version", "arch"}} for allowlisted packages ONLY; every other
    record is ignored and never emitted. Descriptive fields may be valid UTF-8; the P/V/A fields of allowlisted records must be strictly
    ASCII (enforced by the anchored ASCII patterns). Raises PackageEvidenceError on oversize/invalid UTF-8/control characters, a
    malformed or duplicated allowlisted record (ambiguous), or a missing required package."""
    if len(data) > PKG_DB_CAP:
        raise PackageEvidenceError("package database oversized")
    if not data.strip():
        raise PackageEvidenceError("package database empty")
    try:
        text = data.decode("utf-8")                        # strict: malformed/overlong/surrogate sequences are rejected
    except UnicodeDecodeError:
        raise PackageEvidenceError("package database not valid UTF-8")
    text = text.replace("\r\n", "\n")                      # exact CRLF pairs only; any other CR survives and is rejected below
    # Descriptive metadata (e.g. accented D:/m: text) may be valid UTF-8, but controls are never accepted anywhere: C0 (except LF/TAB),
    # DEL, C1 (U+0080-U+009F, incl. NEL) and the Unicode line/paragraph separators.
    if any((ord(c) < 32 and c not in "\n\t") or 127 <= ord(c) <= 159 or c in "\u2028\u2029" for c in text):
        raise PackageEvidenceError("package database contains control bytes")
    out = {}
    for rec in text.split("\n\n"):
        f, names = {}, []
        for line in rec.split("\n"):
            if len(line) >= 2 and line[1] == ":" and line[0] in "PVA":
                if line[0] == "P":
                    names.append(line[2:])
                elif line[0] in f:
                    f[line[0]] = None                      # duplicated field: poison, rejected below if the record is allowlisted
                else:
                    f[line[0]] = line[2:]
        if not any(n in PKG_ALLOW for n in names):
            continue
        if len(names) != 1:
            raise PackageEvidenceError("ambiguous package record")
        n = names[0]
        v, a = f.get("V"), f.get("A")
        if not (isinstance(v, str) and _PKG_VER.fullmatch(v) and isinstance(a, str) and _PKG_ARCH.fullmatch(a)):
            raise PackageEvidenceError("malformed package record")
        if n in out:
            raise PackageEvidenceError("ambiguous package record")
        out[n] = {"version": v, "arch": a}
    if any(r not in out for r in PKG_REQUIRED):
        raise PackageEvidenceError("required package missing")
    return out


def capture_package_evidence(run, container, image_id, base_ref, source_sha):
    """run(argv, timeout) -> CompletedProcess-like (returncode, stdout bytes). Bounded local reads inside the ALREADY RUNNING owned front
    container only (no extra container, no network). The receipt is bound to the exact image id the container was started from.
    Emits allowlisted names/versions/arch plus the binding ids; raises PackageEvidenceError (sanitized) otherwise."""
    if not _IMG_ID.fullmatch(image_id or ""):
        raise PackageEvidenceError("front image id unavailable or malformed")

    def go(argv):
        try:
            r = run(argv, PKG_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise PackageEvidenceError("package evidence read timed out")
        except (OSError, subprocess.SubprocessError):
            raise PackageEvidenceError("package evidence read failed")
        if r.returncode != 0:
            raise PackageEvidenceError("package evidence read failed")
        return r.stdout
    got = go(["docker", "inspect", "--format", "{{.Image}}", container]).decode("ascii", "replace").strip()
    if not _IMG_ID.fullmatch(got):
        raise PackageEvidenceError("container image id malformed")
    if got != image_id:
        raise PackageEvidenceError("container is not running the recorded front image")
    pk = parse_apk_installed(go(["docker", "exec", container, "head", "-c", str(PKG_DB_CAP + 1), PKG_DB]))
    return {"front_image_id": image_id, "base_ref": base_ref, "source_sha": source_sha, "packages": {k: pk[k] for k in sorted(pk)}}


def remove_owned_containers(list_owned, rm):
    """list_owned() -> ids of containers carrying THIS run's label, or None when the enumeration failed (already recorded by the
    caller). Removes exactly the listed ids; returns the number removed. With no verified list nothing is removed."""
    ids = list_owned()
    if ids is None:
        return 0
    for cid in ids:
        rm(cid)
    return len(ids)


@unittest.skipUnless(ON, "set HOSS_FRONT_RUNTIME=1 (needs docker, ssh-keygen)")
class FrontRuntime(unittest.TestCase):
    ev = {}
    # Fixture hooks for derived opt-in diagnostics (test_jumpbox_limits_runtime). Defaults keep this class' behaviour unchanged.
    RUN_PREFIX = ""                      # prefix of the unique ownership label value
    EVIDENCE_ENV = "HOSS_FRONT_EVIDENCE"
    STRICT_EVIDENCE = False              # True: a failed evidence write fails the run
    SCOPE = ""                           # non-empty: stamped into every evidence file (success and failure)
    CLEANUP_ARMED = True                 # derived classes set False until their preflight proved every generated name/label free

    @classmethod
    def _new_run_id(cls):
        return f"{cls.RUN_PREFIX}{os.getpid()}-{int(time.time())}"

    @classmethod
    def _name_tag(cls):
        return str(os.getpid())

    # Identity-plan hooks for derived diagnostics. The defaults reproduce the original three-account fixture exactly.
    @classmethod
    def _plan_uids(cls):
        return (20001, 20002, 20003)

    @classmethod
    def _plan_backend_user(cls, u):
        return "op2" if u == 20002 else "op1"

    @classmethod
    def _plan_wrong_pin(cls, u):
        return u == 20003

    @classmethod
    def _plan_side_dockerfile(cls):
        return SIDE_DOCKERFILE

    CLIENT_PIDS, CLIENT_MEM = "64", "128m"       # resource bounds of the client / backend fixture containers
    BACKEND_PIDS, BACKEND_MEM = "128", "256m"

    @classmethod
    def _set_names(cls):
        t = cls._name_tag()
        cls.lbl = f"hossjb-front={cls.run_id}"
        cls.front, cls.be, cls.cl = (f"hossjb-front-{t}", f"hossjb-front-be-{t}", f"hossjb-front-cl-{t}")
        cls.image, cls.side = f"localhost/hossjb-front-img:{t}", f"localhost/hossjb-front-side:{t}"
        cls.net = f"hossjb-front-net-{t}"
        cls.vol_ctl, cls.vol_be, cls.vol_cl = (f"hossjb-front-ctl-{t}", f"hossjb-front-be-{t}", f"hossjb-front-cl-{t}")
        cls.vol_bnd = cls.vol_ctl + "-bundle"

    @classmethod
    def _write_evidence(cls):
        """Returns True when the write failed. Ids/hashes/booleans only: no keys, env or log text."""
        if cls.SCOPE:
            cls.ev["scope"] = cls.SCOPE
        out = os.environ.get(cls.EVIDENCE_ENV) or os.path.join(tempfile.gettempdir(), f"hossjb-front-evidence-{os.getpid()}.json")
        try:
            with open(out, "w") as fh:
                json.dump(cls.ev, fh, indent=1, sort_keys=True)
        except (OSError, TypeError, ValueError):
            return True
        return False

    @classmethod
    def _refused_cleanup(cls):
        """Unarmed: setup was refused before this run owned anything. NO Docker call of any kind; sanitized failure evidence only."""
        signal.alarm(0)
        shutil.rmtree(cls.tmp, ignore_errors=True)       # this run's own mkdtemp
        cls.ev["cleanup"] = {"armed": False, "docker_calls": 0}
        cls.ev["outcome"] = "fail"
        cls.ev["elapsed_s"] = round(time.monotonic() - cls.t0, 1)
        cls._write_evidence()

    @classmethod
    def _preflight(cls):
        """Hook: runs inside setUpClass' guarded block BEFORE any object is created; raise to refuse (cleanup then removes nothing owned
        by anyone else: only objects this run recorded or labelled are ever touched)."""

    @classmethod
    def _patch_context(cls, ctx):
        """Hook: may modify the front image build context (a COPY of the sources) after the production files were copied into it."""

    # ---------------------------------------------------------------- fixture lifecycle
    def run(self, result=None):
        before = (len(result.failures) + len(result.errors) + len(result.skipped)) if result is not None else 0
        out = super().run(result)
        if result is not None:
            after = len(result.failures) + len(result.errors) + len(result.skipped)
            type(self).ev.setdefault("tests", {})[self._testMethodName] = "pass" if after == before else "fail"
        return out

    @classmethod
    def setUpClass(cls):
        for tool in ("docker", "ssh-keygen"):
            if not shutil.which(tool):
                raise AssertionError(f"HOSS_FRONT_RUNTIME=1 requires {tool} (no skip when opted in)")
        cls.run_id = cls._new_run_id()
        cls._set_names()
        cls.created, cls.procs = set(), []
        cls.tmp = tempfile.mkdtemp(prefix="hossjb-front-")
        cls.t0 = time.monotonic()
        sha_, chk = source_identity()
        cls.ev = {"schema": "hoss.front-runtime-evidence/v1", "installed": False, "base": BASE, "checks": {}, "hashes": {}, "cleanup": {},
                  "tests": {}, "source": {"sha": sha_, "sha_check": chk}}
        cls._old = (signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(_Deadline("outer deadline"))),
                    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt())))
        signal.alarm(DEADLINE)
        try:
            cls._preflight()
            cls._build()
            cls.ev["setup_complete"] = True
        except BaseException:
            cls._cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        signal.alarm(0)
        cls._cleanup()
        signal.signal(signal.SIGALRM, cls._old[0])
        signal.signal(signal.SIGTERM, cls._old[1])

    @classmethod
    def _mk(cls, kind, name, *cmd, **kw):
        r = sh(*cmd, **kw)
        assert r.returncode == 0, f"creating {kind} failed"
        cls.created.add((kind, name))
        return r

    @classmethod
    def _tar(cls, items):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, data, mode, gid, isdir in items:
                ti = tarfile.TarInfo(name)
                ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = mode, 0, gid, "", ""
                if isdir:
                    ti.type = tarfile.DIRTYPE
                    tf.addfile(ti)
                else:
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    @classmethod
    def _populate(cls, vol, mnt, items):
        cls._mk("volume", vol, "docker", "volume", "create", "--label", cls.lbl, vol)
        r = sh("docker", "run", "--rm", "-i", "--label", cls.lbl, "--network", "none", "--read-only", "--cap-drop", "ALL",
               *[x for c in POPULATE_CAPS for x in ("--cap-add", c)], "--security-opt", "no-new-privileges", "--pids-limit", "32",
               "--memory", "128m", "--entrypoint", "tar", "-v", f"{vol}:{mnt}", cls.side, "-x", "-p", "-f", "-", "-C", mnt,
               input=cls._tar(items), timeout=60)
        assert r.returncode == 0, "populating a fixture volume failed"

    @classmethod
    def _build(cls):
        ctx = os.path.join(cls.tmp, "ctx")
        os.makedirs(ctx)
        for f in SRC_FILES:
            shutil.copy(os.path.join(JB, f), os.path.join(ctx, "Dockerfile" if f == "Containerfile.front" else f))
        cls._patch_context(ctx)
        sctx = os.path.join(cls.tmp, "sctx")
        os.makedirs(sctx)
        open(os.path.join(sctx, "Dockerfile"), "w").write(cls._plan_side_dockerfile() % {"base": BASE, "run": cls.run_id})
        h = cls.ev["hashes"]
        h.update({f: sha(os.path.join(JB, f)) for f in SRC_FILES})
        h.update(test_sha256=sha(os.path.abspath(__file__)), base_ref=BASE)
        cls._mk("network", cls.net, "docker", "network", "create", "--internal", "--label", cls.lbl, cls.net, timeout=60)
        r = sh("docker", "build", "-q", "--label", cls.lbl, "--build-arg", f"BASE_IMAGE={BASE}", "-t", cls.image, ctx, timeout=300)
        assert r.returncode == 0, "front image build failed"
        cls.created.add(("image", cls.image))
        r = sh("docker", "build", "-q", "--label", cls.lbl, "-t", cls.side, sctx, timeout=300)
        assert r.returncode == 0, "side image build failed"
        cls.created.add(("image", cls.side))
        cls.ev["front_image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", cls.image, check=True).stdout.decode().strip()
        cls.ev["side_image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", cls.side, check=True).stdout.decode().strip()
        # generated credentials: client keys (operator machine -> front), relay keys (front transport -> backend), host keys, a WRONG pin
        keys = os.path.join(cls.tmp, "keys")
        os.makedirs(keys, mode=0o700)
        uids = cls._plan_uids()
        names = [f"c{u}" for u in uids] + [f"r{u}" for u in uids] + ["fronthost", "backhost", "wrongkey"]
        for n in names:
            sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-front", "-f", os.path.join(keys, n), check=True)
        rd = lambda n: open(os.path.join(keys, n), "rb").read()
        pub = lambda n: open(os.path.join(keys, n + ".pub")).read().split()[:2]
        users = {u: "p%d" % (u - 20000) for u in uids}
        # The front stages EVERYTHING itself from ONE read-only bundle (hoss_front_stage); the fixture no longer pre-stages control files.
        bundle = {"schema": "hoss.front-bundle/v1", "host_key": rd("fronthost").decode(), "identities": [
            {"name": n, "uid": u, "gen": f"gen-{n}-0001", "authorized_keys": [" ".join(pub(f"c{u}"))], "relay_key": rd(f"r{u}").decode(),
             "backend_host": cls.be, "backend_pin": " ".join(pub("wrongkey") if cls._plan_wrong_pin(u) else pub("backhost")),
             "backend_user": cls._plan_backend_user(u)} for u, n in users.items()]}
        ctl = [("inspect.py", INSPECT.encode(), 0o644, 0, False)]
        bnd = [("bundle.json", json.dumps(bundle).encode(), 0o644, 0, False)]
        be = [("ssh_host_ed25519_key", rd("backhost"), 0o600, 0, False),
              *[("ak_" + bu, "".join("%s %s\n" % tuple(pub("r%d" % u)) for u in uids if cls._plan_backend_user(u) == bu).encode(), 0o644, 0, False)
                for bu in dict.fromkeys(cls._plan_backend_user(u) for u in uids)]]
        fh = pub("fronthost")
        cl = [(f"c{u}", rd(f"c{u}"), 0o600, 0, False) for u in users] + \
             [("known_hosts", f"[{cls.front}]:2200 {fh[0]} {fh[1]}\n".encode(), 0o644, 0, False)]
        cls._populate(cls.vol_ctl, "/run/hoss", ctl)
        cls.vol_bnd = cls.vol_ctl + "-bundle"
        cls._populate(cls.vol_bnd, "/run/hoss/bundle", bnd)
        cls._populate(cls.vol_be, "/etc/hoss-backend", be)
        cls._populate(cls.vol_cl, "/keys", cl)
        cls._mk("container", cls.be, "docker", "run", "-d", "--name", cls.be, "--label", cls.lbl, "--network", cls.net, "--read-only",
                "--tmpfs", "/run:size=4m", "--tmpfs", "/tmp:size=4m", "--cap-drop", "ALL", *[x for c in FRONT_CAPS for x in ("--cap-add", c)],
                "--security-opt", "no-new-privileges", "--pids-limit", cls.BACKEND_PIDS, "--memory", cls.BACKEND_MEM, "-v", f"{cls.vol_be}:/etc/hoss-backend:ro",
                cls.side, "/usr/sbin/sshd", "-D", "-e", "-p", "2200", "-h", "/etc/hoss-backend/ssh_host_ed25519_key",
                "-o", "AuthorizedKeysFile=/etc/hoss-backend/ak_%u", "-o", "PasswordAuthentication=no", "-o", "PermitRootLogin=no",
                "-o", "UsePAM=no", "-o", "AllowUsers=" + " ".join(dict.fromkeys(cls._plan_backend_user(u) for u in uids)), "-o", "AllowTcpForwarding=no", timeout=60)
        cls._mk("container", cls.cl, "docker", "run", "-d", "--name", cls.cl, "--label", cls.lbl, "--network", cls.net, "--read-only",
                "--tmpfs", "/tmp:size=4m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", cls.CLIENT_PIDS,
                "--memory", cls.CLIENT_MEM, "-v", f"{cls.vol_cl}:/keys:ro", cls.side, "sleep", "3600", timeout=60)

    @classmethod
    def _cleanup(cls):
        if not cls.CLEANUP_ARMED:
            cls._refused_cleanup()
            return
        c = cls.ev.setdefault("cleanup", {})
        for p in cls.procs:
            if p.poll() is None:
                p.kill()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                pass
        failed = []

        def q(label, *a):
            try:
                return qc(*a)
            except (QueryFailed, OSError, subprocess.SubprocessError):
                failed.append(label)
                return None
        # only containers the label-filtered enumeration returns (ownership verified by Docker) are removed; a failed enumeration is
        # REPORTED and never falls back to deleting generated names that might belong to a stale/foreign run.
        remove_owned_containers(lambda: q("list_containers", "docker", "ps", "-aq", "--filter", f"label={cls.lbl}"),
                                lambda cid: sh("docker", "rm", "-f", "-v", cid, timeout=60))
        for kind, nm in sorted(cls.created):
            if kind == "volume":
                sh("docker", "volume", "rm", "-f", nm, timeout=60)
            elif kind == "network":
                sh("docker", "network", "rm", nm, timeout=60)
            elif kind == "image":
                sh("docker", "rmi", "-f", nm, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)
        left = lambda label, *a: (lambda r: r if r is not None else ["QUERY-FAILED"])(q(label, *a))
        c.update(containers_left=left("containers", "docker", "ps", "-aq", "--filter", f"label={cls.lbl}"),
                 volumes_left=left("volumes", "docker", "volume", "ls", "-q", "--filter", f"label={cls.lbl}"),
                 networks_left=left("networks", "docker", "network", "ls", "-q", "--filter", f"label={cls.lbl}"),
                 images_left=left("images", "docker", "images", "-q", "--filter", f"label={cls.lbl}"),
                 tmpdir_exists=os.path.exists(cls.tmp))
        c["query_failures"] = failed
        cls.ev["elapsed_s"] = round(time.monotonic() - cls.t0, 1)
        dirty = [k for k, v in c.items() if v]
        names = [n for n in dir(cls) if n.startswith("test_") and callable(getattr(cls, n))]
        tests = cls.ev.get("tests", {})
        ok = (not dirty and cls.ev.get("setup_complete") is True and bool(names) and all(tests.get(n) == "pass" for n in names)
              and cls.ev["source"]["sha_check"] != "MISMATCH")
        cls.ev["outcome"] = "pass" if ok else "fail"
        write_failed = cls._write_evidence()
        assert not (write_failed and cls.STRICT_EVIDENCE), "evidence could not be written"
        assert not dirty, f"fixture objects survived cleanup or could not be verified absent: {dirty}"
        assert cls.ev["source"]["sha_check"] != "MISMATCH", "GITHUB_SHA does not match the local checkout"

    # ---------------------------------------------------------------- per-test front (fresh PID 1 each test)
    def setUp(self):
        self.start_front()
        self.addCleanup(self.kill_procs)

    def kill_procs(self):
        for p in type(self).procs:
            if p.poll() is None:
                p.kill()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                pass
        type(self).procs.clear()

    @classmethod
    def _front_run_argv(cls):
        """`docker run` argv of the front, shaped like the pod. In the pod /run is an emptyDir that kubelet creates 0777, and main_front's
        staging chmods /run to 0755 (sshd StrictModes). The read-only rootfs of a bare container has no writable /run, so the chmod fails
        (EROFS), staging fails and the front exits 78: /run must be a writable 0777 tmpfs here exactly as in the pod. The control volume
        and the read-only bundle mount nest beneath it."""
        return ["docker", "run", "-d", "--name", cls.front, "--label", cls.lbl, "--network", cls.net, "--read-only",
                "--tmpfs", "/run:size=4m,mode=0777", "--tmpfs", "/tmp:size=8m,mode=0700", "--cap-drop", "ALL",
                *[x for c in FRONT_CAPS for x in ("--cap-add", c)],
                "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "256m", "-v", f"{cls.vol_ctl}:/run/hoss",
                "-v", f"{cls.vol_bnd}:/run/hoss/bundle:ro", cls.image]

    def start_front(self):
        cls = type(self)
        if ("container", cls.front) in cls.created:     # only a front THIS run created; a foreign same-named container is never removed
            sh("docker", "rm", "-f", "-v", cls.front, timeout=60)
            cls.created.discard(("container", cls.front))
        r = sh(*cls._front_run_argv(), timeout=60)
        self.assertEqual(r.returncode, 0, "front container failed to start (name collision or docker error); nothing foreign was removed")
        cls.created.add(("container", cls.front))
        self._await_ready()
        self._ensure_packages()

    def _ensure_packages(self):
        """Once per run: installed package evidence from the owned front container, bound to its exact image id, base and source."""
        cls = type(self)
        if "packages" in cls.ev:
            return
        try:
            cls.ev["packages"] = capture_package_evidence(lambda a, t: sh(*a, timeout=t), cls.front, cls.ev.get("front_image_id"),
                                                          BASE, cls.ev["source"]["sha"])
        except PackageEvidenceError as e:
            cls.ev["packages_error"] = str(e)
            self.fail(f"package evidence: {e}")

    def _await_ready(self):
        """Hook (derived diagnostics may replace it). Default: unchanged original behaviour."""
        end = time.monotonic() + 60
        while time.monotonic() < end:          # ready = authentication sshd listening AND a real relayed request succeeds
            if self.ssh(2, "id -un", timeout=20).stdout.strip() == b"op2":
                return
            time.sleep(1)
        self.fail("front/backend did not become ready")

    # ---------------------------------------------------------------- helpers
    def sshargv(self, n, cmd=None, extra=(), tty=False, interactive=False, key=None, user=None):
        cls = type(self)
        uid = 20000 + n
        a = ["docker", "exec"] + (["-it"] if tty else (["-i"] if interactive else [])) + [cls.cl, "ssh", "-i", f"/keys/c{key or uid}",
             "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/keys/known_hosts",
             "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR", "-p", "2200", *extra,
             # `--` ends option parsing: the OpenSSH client otherwise re-parses "-o..." words that follow the destination as ITS OWN
             # options (a leading-dash remote command would configure the test client, e.g. as a local ProxyCommand, and send nothing).
             "-tt" if tty else "-T", "--", f"{user or 'p%d' % n}@{cls.front}"]
        return a + ([cmd] if cmd is not None else [])

    def ssh(self, n, cmd=None, stdin=None, timeout=40, **kw):
        return subprocess.run(self.sshargv(n, cmd, interactive=stdin is not None, **kw), input=stdin,
                              stdin=None if stdin is not None else subprocess.DEVNULL, capture_output=True, timeout=timeout)

    def hold(self, n=1, tag="a"):
        p = subprocess.Popen(self.sshargv(n, f"echo UP-{tag}; read x; echo DONE-{tag}", interactive=True),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        type(self).procs.append(p)
        self.assertEqual(self.read_line(p, 40), f"UP-{tag}")
        return p

    @staticmethod
    def read_line(p, timeout):
        end, buf = time.monotonic() + timeout, b""
        while b"\n" not in buf and time.monotonic() < end:
            if select.select([p.stdout], [], [], 0.5)[0]:
                c = os.read(p.stdout.fileno(), 256)
                if not c:
                    break
                buf += c
        return buf.split(b"\n")[0].decode(errors="replace")

    def procs_in(self):
        r = sh("docker", "exec", type(self).front, "python3", "/run/hoss/inspect.py", timeout=30, check=True)
        return json.loads(r.stdout)

    def transports(self):
        return [p for p in self.procs_in() if p["argv0"] == "/usr/bin/ssh"]

    def limits(self, pid):
        r = sh("docker", "exec", type(self).front, "cat", f"/proc/{pid}/limits", timeout=30, check=True).stdout.decode()
        return {l[:25].strip(): l[25:].split()[:2] for l in r.splitlines()[1:]}

    def host_ssh_pids(self):
        out = sh("docker", "top", type(self).front, "-o", "pid,comm", timeout=30).stdout.decode().splitlines()[1:]
        return [int(l.split()[0]) for l in out if l.split()[1:] == ["ssh"]]

    def wait_for(self, fn, timeout=20, step=0.2):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if fn():
                return True
            time.sleep(step)
        return False

    def rec(self, name, **v):
        type(self).ev["checks"][name] = dict(v, ok=True)

    # ---------------------------------------------------------------- tests
    def test_01_actual_uids_capabilities_limits_and_posture(self):
        s = self.hold(1, "a")
        ps = self.procs_in()
        b = [p for p in ps if p["pid"] == 1][0]
        self.assertEqual((b["uid"], b["argv0"], b["argv1"], b["capeff"], b["cap_prm"]), ("0", "/usr/bin/python3", "-E", CAPS_MASK, CAPS_MASK), b)
        lst = [p for p in ps if p["ppid"] == 1 and p["argv0"].startswith("sshd") and p["uid"] == "0"]
        self.assertEqual(len(lst), 1, lst)                                    # the single supervised authentication sshd listener
        self.assertEqual(lst[0]["capeff"], CAPS_MASK)
        self.assertEqual(self.limits(lst[0]["pid"])["Max processes"], ["80", "80"])
        op = [p for p in ps if p["uid"] == "20001"]
        self.assertGreaterEqual(len(op), 2, op)                               # operator-uid session helper(s) + the ForceCommand client
        for p in op:
            self.assertEqual((p["capeff"], p["cap_prm"]), (ZERO, ZERO), p)    # no operator capability at all (in particular no CAP_KILL)
        self.assertTrue(any(p["argv1"] == "/usr/local/bin/hoss-front" for p in op))
        self.assertLessEqual(len(op), 12)   # structural front bound (FRONT_TASKS_PER_IDENTITY); the 80 limit is shared with the backend
        t = self.transports()
        self.assertEqual(len(t), 1)
        self.assertEqual((t[0]["uid"], t[0]["capeff"], t[0]["cap_prm"], t[0]["ppid"], t[0]["pgid"] == t[0]["pid"]), ("19001", ZERO, ZERO, 1, True))
        self.assertEqual(self.limits(t[0]["pid"])["Max processes"], ["40", "40"])
        insp = json.loads(sh("docker", "inspect", type(self).front, timeout=30).stdout)[0]["HostConfig"]
        self.assertFalse(insp["Privileged"])
        self.assertIn(insp["PidMode"], ("", "private"))
        self.assertTrue(insp["ReadonlyRootfs"])
        self.assertEqual(cap_names(insp["CapAdd"]), sorted(FRONT_CAPS))
        self.assertEqual(cap_names(insp["CapDrop"]), ["ALL"])
        self.assertEqual(insp["PidsLimit"], 256)
        self.assertIn("mode=0700", insp["Tmpfs"]["/tmp"])
        self.assertTrue(any("no-new-privileges" in o for o in insp["SecurityOpt"]))
        # the front never shows operator state: no kubectl, no operator homes, no API credentials in the image or mounts
        r = sh("docker", "exec", type(self).front, "sh", "-c", "ls /usr/local/bin; ls /data /var/run/secrets 2>&1 | head -n 3", timeout=30)
        self.assertNotIn(b"kubectl", r.stdout)
        self.rec("actual_uid_caps_limits", broker_capeff=b["capeff"], listener_capeff=lst[0]["capeff"], operator_capeff=op[0]["capeff"],
                 operator_nproc="80/80", transport_uid=t[0]["uid"], transport_capeff=t[0]["capeff"], transport_nproc="40/40",
                 pids_limit=insp["PidsLimit"], cap_add=sorted(FRONT_CAPS))
        s.stdin.close()

    def test_02_authenticated_uid_selection_forged_inputs_and_no_front_shell(self):
        self.assertEqual(self.ssh(1, "id -un").stdout.strip(), b"op1")          # route chosen by the authenticated numeric uid only
        self.assertEqual(self.ssh(2, "id -un").stdout.strip(), b"op2")
        r = self.ssh(1, 'echo "[$RELAY_DIR][$HOSS_UID][$SSH_ORIGINAL_COMMAND]"; id -un',
                     extra=("-o", "SetEnv=RELAY_DIR=/x HOSS_UID=20002 SSH_ORIGINAL_COMMAND=evil"))
        self.assertEqual(r.stdout.split(), [b"[][][]", b"op1"], r)
        # (a) a command that BEGINS with a dash. Observed real behaviour of the Alpine/busybox backend shell: sshd runs `sh -c <cmd>` and
        # ash option-parses a dash-leading word that follows -c, so it prints "sh: illegal option -P" and exits 2 WITHOUT executing
        # anything. That is backend-shell semantics for the operator's own shell, not an injection point: the contract proved here is that
        # the word reaches only the backend (nothing runs, nothing is configured on the client or the front), see the /tmp checks below.
        r = self.ssh(1, "-oProxyCommand=touch /tmp/PWN; uid=20002 echo FORGED; id -un")
        diag = (r.returncode, r.stdout[-200:], r.stderr[-200:])
        self.assertEqual(r.returncode, 2, diag)
        self.assertIn(b"illegal option", r.stderr, diag)
        self.assertNotIn(b"FORGED", r.stdout, diag)
        self.assertNotIn(b"op", r.stdout, diag)
        # (b) the SAME payload behind one harmless leading space is an ordinary command line for the backend shell: the whole string
        # arrived as ONE argument (not split or re-parsed as ssh options), the leading word fails as an unknown command, the following
        # statements run, and the authenticated identity is still op1 (the `uid=20002` in the payload is only an assignment).
        r = self.ssh(1, " -oProxyCommand=touch /tmp/PWN; uid=20002 echo FORGED; id -un")
        diag = (r.returncode, r.stdout[-200:], r.stderr[-200:])
        self.assertEqual(r.stdout.split(), [b"FORGED", b"op1"], diag)
        self.assertEqual(r.returncode, 0, diag)
        # (c) authenticated uid selection independently proven by a valid command after the adversarial ones
        self.assertEqual(self.ssh(1, "id -un").stdout.strip(), b"op1")
        self.assertEqual(sh("docker", "exec", type(self).front, "ls", "/tmp", timeout=30).stdout.strip(), b"")
        self.assertEqual(sh("docker", "exec", type(self).cl, "ls", "/tmp", timeout=30).stdout.strip(), b"", "client-side option injection")
        # a different authenticated identity's key does not authenticate as p1; unknown/root users are refused before any relay
        for kw in (dict(key=20002), dict(user="root"), dict(user="nobody"), dict(user="op1")):
            r = self.ssh(1, "id -un", **kw)
            self.assertEqual(r.returncode, 255, kw)
            self.assertIn(b"Permission denied", r.stderr)
            self.assertNotIn(b"op", r.stdout)
        # the front runs no forwarding, agent, tunnel or X11 for operators
        r = self.ssh(1, "echo FWD", extra=("-o", "ExitOnForwardFailure=yes", "-R", "127.0.0.1:19998:127.0.0.1:22"))
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(b"FWD", r.stdout)
        self.assertEqual(self.transports(), [])
        self.rec("uid_selection_and_forged", p1="op1", p2="op2", env_forged="not_carried", argv_forged="data_only",
                 foreign_key_refused=True, root_refused=True, forwarding_refused=True)

    def test_03_real_pinned_ssh_stdio_status_tty_and_wrong_pin(self):
        r = self.ssh(1, "cat; echo ERRMARK >&2; exit 7", stdin=b"hello\n")
        self.assertEqual((r.returncode, r.stdout, r.stderr.strip()), (7, b"hello\n", b"ERRMARK"))
        r = self.ssh(3, "echo PINBYPASS")                                      # 20003's route pins a WRONG backend host key
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(b"PINBYPASS", r.stdout)
        self.assertIn(b"Host key verification failed", r.stderr)
        m, s = pty.openpty()
        try:
            p = subprocess.Popen(self.sshargv(1, "tty; echo TTYEND", tty=True), stdin=s, stdout=s, stderr=s, close_fds=True)
            type(self).procs.append(p)
            os.close(s)
            buf, end = b"", time.monotonic() + 40
            while b"TTYEND" not in buf and time.monotonic() < end:
                if select.select([m], [], [], 0.5)[0]:
                    try:
                        buf += os.read(m, 1024)
                    except OSError:
                        break
            p.wait(20)
        finally:
            os.close(m)
        self.assertIn(b"/dev/pts/", buf)
        self.assertNotIn(b"not a tty", buf)
        self.rec("real_ssh", exit_status=7, stdio=True, wrong_pin="failed_closed", tty=True)

    def test_04_four_live_relays_fifth_refused_and_reconnect_after_exit(self):
        held = [self.hold(1, str(i)) for i in range(4)]
        t = self.transports()
        self.assertEqual(len(t), 4)
        self.assertTrue(all(x["uid"] == "19001" and x["ppid"] == 1 for x in t))
        t0 = time.monotonic()
        r = self.ssh(1, "id -un")
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(self.ssh(2, "id -un").stdout.strip(), b"op2")          # per-identity cap, not global
        self.assertLessEqual(len([p for p in self.procs_in() if p["uid"] == "20001"]), 12)
        held[0].stdin.close()
        self.assertEqual(held[0].wait(30), 0)
        self.assertTrue(self.wait_for(lambda: len(self.transports()) == 3, 20))
        r = self.ssh(1, "id -un")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, b"op1"))
        for h in held[1:]:
            h.stdin.close()
            h.wait(30)
        self.rec("admission", held=4, fifth_rc=75, other_identity_ok=True, reconnect_after_exit=True)

    def test_05_graceful_stop_and_hard_kill_leave_no_transports_before_restart(self):
        cls = type(self)
        self.hold(1, "a")
        self.hold(2, "b")
        pids = self.host_ssh_pids()
        self.assertEqual(len(pids), 2, pids)
        t0 = time.monotonic()
        self.assertEqual(sh("docker", "stop", "-t", "25", cls.front, timeout=60).returncode, 0)
        self.assertLess(time.monotonic() - t0, 24, "bounded shutdown exceeded the grace period (SIGKILL escalation by docker)")
        self.assertEqual(sh("docker", "inspect", "--format", "{{.State.ExitCode}}", cls.front, timeout=30).stdout.strip(), b"70")
        self.assertTrue(self.wait_for(lambda: not any(alive(p) for p in pids), 15), "transports outlived the front shutdown")
        self.assertNotEqual(self.ssh(1, "id -un", timeout=40).returncode, 0)         # nothing answers while the front is down
        self.kill_procs()
        self.start_front()
        self.assertEqual(self.transports(), [])
        self.assertEqual(self.ssh(1, "id -un").stdout.strip(), b"op1")
        # ungraceful: SIGKILL of PID 1 (kernel tears down the private PID namespace)
        self.hold(1, "c")
        self.hold(2, "d")
        pids2 = self.host_ssh_pids()
        self.assertEqual(len(pids2), 2, pids2)
        self.assertEqual(sh("docker", "kill", "-s", "KILL", cls.front, timeout=30).returncode, 0)
        self.assertEqual(sh("docker", "wait", cls.front, timeout=60).returncode, 0)
        self.assertTrue(self.wait_for(lambda: not any(alive(p) for p in pids2), 15), "transports survived the death of PID 1")
        self.assertEqual(sh("docker", "ps", "-q", "--filter", f"name=^/{cls.front}$").stdout.strip(), b"")
        self.kill_procs()
        self.start_front()                                                         # a NEW front admits only after the old namespace is gone
        self.assertEqual(self.transports(), [])
        self.assertEqual(self.ssh(2, "id -un").stdout.strip(), b"op2")
        self.rec("teardown", graceful_exit_code=70, graceful_survivors=0, kill_survivors=0, restart_clean=True)

    def test_99_cleanup_names_and_labels(self):
        cls = type(self)
        labels = json.loads(sh("docker", "inspect", cls.front, timeout=30).stdout)[0]["Config"]["Labels"]
        self.assertEqual(labels.get("hossjb-front"), cls.run_id)
        self.assertTrue(cls.front.startswith("hossjb-front-"))


if __name__ == "__main__":
    unittest.main()
