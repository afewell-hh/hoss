"""#83 step 3: opt-in REAL-container proof of the (uninstalled) front admission broker + ForceCommand client.

HOSS_BROKER_RUNTIME=1 (needs docker and ssh-keygen; when opted in a missing tool FAILS, it never skips). NOT imported by `make test`.

What runs for real: a private local image built FROM the pinned alpine 3.25.1 digest (python3 + OpenSSH from the distro repo, not pinned
individually; the image is never pushed); the production broker file as PID 1 of a private Docker PID namespace, root, read-only rootfs,
production fixed paths and main() (no bypass, no extra API); OpenSSH client as the dedicated transport uid 19001; a separate backend
container running OpenSSH sshd on an `--internal` Docker network (no external target). Peers are real non-root uids (20001/20002/20003)
reached with `docker exec -u`. Capability set of the broker container: exactly CHOWN SETUID SETGID KILL (see CAPS below), no privileged,
no hostPID, no shared PID, no cgroup delegation; the backend sshd gets the OpenSSH privsep set (CHOWN SETUID SETGID SYS_CHROOT KILL).
Evidence limits: the "frontend" (client processes) shares the broker container; a microscopic waitpid/release interleaving cannot be
sampled directly, so admission release is shown by state sampling (transport stopped, helper SIGKILLed, probe refused while the transport
still exists) plus the code invariant that release happens only in Broker._finish after waitpid. This is a COMPONENT proof: not Flatcar,
not the full topology, not resource-isolation acceptance.
All fixture objects are named/labelled hossjb-broker-*; cleanup is followed by independent absence assertions. Outer deadline 570 s.
"""
import hashlib
import io
import json
import os
import pty
import select
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest

from helpers import ROOT

JB = os.path.join(ROOT, "jumpbox", "image")
ON = os.environ.get("HOSS_BROKER_RUNTIME") == "1"
BASE = "docker.io/library/alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
CAPS = ("CHOWN", "SETUID", "SETGID", "KILL")          # broker container: nothing else; CapEff must be exactly 0xe1
CAPS_MASK = "00000000000000e1"
BACKEND_CAPS = ("CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "KILL")
DEADLINE = 570
CLIENT = "/usr/local/bin/hoss-front"
POPULATE_CAPS = ("CHOWN",)       # transient volume-population containers (trusted fixture tar only): nothing else, no network


def cap_names(raw):
    """Docker's HostConfig.CapAdd/CapDrop echoes the names as given to the CLI, and some versions prefix them with CAP_.
    Strip only that one optional prefix; no case folding, dedup or other tolerance, so extra/missing/duplicate entries still differ."""
    if not isinstance(raw, (list, tuple)) or not all(isinstance(c, str) for c in raw):
        raise AssertionError("capability list is not a list of strings: %r" % (raw,))
    return sorted(c[4:] if c.startswith("CAP_") else c for c in raw)

DOCKERFILE = """FROM %(base)s
LABEL hossjb-broker=%(run)s
RUN apk add --no-cache python3 openssh-client openssh-server \\
 && addgroup -g 19001 hbtrans && adduser -D -H -u 19001 -G hbtrans -s /sbin/nologin hbtrans \\
 && adduser -D -u 20001 p1 && adduser -D -u 20002 p2 \\
 && adduser -D -u 3001 op1 && adduser -D -u 3002 op2 \\
 && sed -i 's/^\\(op[12]\\):!:/\\1:*:/' /etc/shadow \\
 && mkdir -p /run/hoss /etc/hoss-backend /opt/hoss && chmod 0755 /run/hoss /etc/hoss-backend /opt/hoss
COPY hoss_broker.py inspect.py /opt/hoss/
COPY hoss_front_client.py /usr/local/bin/hoss-front
RUN chmod 0755 /opt/hoss/hoss_broker.py /opt/hoss/inspect.py /usr/local/bin/hoss-front
"""

INSPECT = r'''import json, os
out = []
for d in os.listdir("/proc"):
    if not d.isdigit():
        continue
    try:
        f = dict(l.split(":\t", 1) for l in open(f"/proc/{d}/status").read().splitlines() if ":\t" in l)
        r = open(f"/proc/{d}/stat").read().rsplit(")", 1)[1].split()
        c = open(f"/proc/{d}/cmdline", "rb").read().split(b"\0")
    except OSError:
        continue
    out.append({"pid": int(d), "state": r[0], "ppid": int(r[1]), "pgid": int(r[2]), "uid": f["Uid"].split()[0], "capeff": f["CapEff"].strip(),
                "cap_prm": f["CapPrm"].strip(), "cap_bnd": f["CapBnd"].strip(), "cap_inh": f["CapInh"].strip(),
                "argv0": c[0].decode(errors="replace"), "argv1": c[1].decode(errors="replace") if len(c) > 1 else ""})
print(json.dumps(out))
'''


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def sh(*a, timeout=60, check=False, **kw):
    r = subprocess.run(a, capture_output=True, timeout=timeout, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"command failed rc={r.returncode}: {a[:3]}")        # no output echoed: it may contain generated material
    return r


class _Deadline(Exception):
    pass


class QueryFailed(Exception):
    pass


def qc(*a):
    """Docker enumeration that MUST succeed: a failed query is never read as 'nothing there'."""
    r = subprocess.run(a, capture_output=True, timeout=60)
    if r.returncode != 0:
        raise QueryFailed(" ".join(a[:3]))
    return r.stdout.decode().split()


def git_head():
    try:
        r = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    out = r.stdout.decode().strip()
    return out if r.returncode == 0 and len(out) == 40 else None


def source_identity():
    """(sha, check): GITHUB_SHA compared with the local checkout when git is available; a mismatch is a failed check."""
    env, loc = os.environ.get("GITHUB_SHA", "").strip(), git_head()
    if env and loc:
        return env, ("matched" if env == loc else "MISMATCH")
    if env or loc:
        return env or loc, "unverified_single_source"
    return None, "unavailable"


@unittest.skipUnless(ON, "set HOSS_BROKER_RUNTIME=1 (needs docker, ssh-keygen)")
class BrokerRuntime(unittest.TestCase):
    ev = {}

    # ---------------------------------------------------------------- fixture lifecycle
    @classmethod
    def setUpClass(cls):
        for tool in ("docker", "ssh-keygen"):
            if not shutil.which(tool):
                raise AssertionError(f"HOSS_BROKER_RUNTIME=1 requires {tool} (no skip when opted in)")
        cls.run_id = f"{os.getpid()}-{int(time.time())}"
        cls.lbl = f"hossjb-broker={cls.run_id}"
        cls.name = f"hossjb-broker-{os.getpid()}"
        cls.behost = f"hossjb-broker-be-{os.getpid()}"          # per-run backend name (also its network alias)
        cls.image, cls.net = f"localhost/hossjb-broker-img:{os.getpid()}", f"hossjb-broker-net-{os.getpid()}"
        cls.vol_ctl, cls.vol_be = f"hossjb-broker-ctl-{os.getpid()}", f"hossjb-broker-vbe-{os.getpid()}"
        cls.tmp = tempfile.mkdtemp(prefix="hossjb-broker-")
        cls.procs = []
        cls.created = set()          # objects THIS run created (only these are ever removed or asserted absent by name)
        cls.t0 = time.monotonic()
        sha_, chk = source_identity()
        cls.ev = {"schema": "hoss.broker-runtime-evidence/v2", "base": BASE, "checks": {}, "hashes": {}, "cleanup": {}, "tests": {},
                  "source": {"sha": sha_, "sha_check": chk},
                  "claims": {"component_only": True, "installed": False, "flatcar": False, "full_topology": False,
                             "resource_isolation_accepted": False},
                  "capabilities": {"broker": list(CAPS), "backend": list(BACKEND_CAPS), "volume_populate": list(POPULATE_CAPS)},
                  "setup_complete": False}
        cls._old_alrm = signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(_Deadline("outer deadline")))
        cls._old_term = signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        signal.alarm(DEADLINE)
        try:
            cls._build()
            cls.ev["setup_complete"] = True
        except BaseException:
            try:
                cls._cleanup()              # still writes sanitized partial evidence; the original failure is what propagates
            except AssertionError:
                pass
            raise

    def run(self, result=None):
        result = result if result is not None else self.defaultTestResult()
        before = len(result.failures) + len(result.errors)
        skipped = len(result.skipped)
        super().run(result)
        if ON:
            bad = len(result.failures) + len(result.errors) > before
            type(self).ev.setdefault("tests", {})[self._testMethodName] = (
                "fail" if bad else "skipped" if len(result.skipped) > skipped else "pass")
        return result

    @classmethod
    def tearDownClass(cls):
        signal.alarm(0)
        cls._cleanup()
        signal.signal(signal.SIGALRM, cls._old_alrm)
        signal.signal(signal.SIGTERM, cls._old_term)

    @classmethod
    def _build(cls):
        ctx = os.path.join(cls.tmp, "ctx")
        os.makedirs(ctx)
        for f in ("hoss_broker.py", "hoss_front_client.py"):
            shutil.copy(os.path.join(JB, f), ctx)
        open(os.path.join(ctx, "inspect.py"), "w").write(INSPECT)
        open(os.path.join(ctx, "Dockerfile"), "w").write(DOCKERFILE % {"base": BASE, "run": cls.run_id})
        # ownership preflight: refuse (touching nothing) if any object we are about to create already exists
        for what, cmd in (("container", ("docker", "ps", "-aq", "--filter", f"name=^/{cls.name}$")),
                          ("container", ("docker", "ps", "-aq", "--filter", f"name=^/{cls.behost}$")),
                          ("volume", ("docker", "volume", "ls", "-q", "--filter", f"name=^{cls.vol_ctl}$")),
                          ("volume", ("docker", "volume", "ls", "-q", "--filter", f"name=^{cls.vol_be}$")),
                          ("network", ("docker", "network", "ls", "-q", "--filter", f"name=^{cls.net}$")),
                          ("image", ("docker", "images", "-q", cls.image))):
            if qc(*cmd):
                raise AssertionError(f"ownership collision: a pre-existing {what} has this run's name; refusing to touch it")
        h = cls.ev["hashes"]
        h.update(broker_sha256=sha(os.path.join(JB, "hoss_broker.py")), client_sha256=sha(os.path.join(JB, "hoss_front_client.py")),
                 dockerfile_sha256=sha(os.path.join(ctx, "Dockerfile")), test_sha256=sha(os.path.abspath(__file__)),
                 base_ref=BASE)
        sh("docker", "network", "create", "--internal", "--label", cls.lbl, cls.net, timeout=60, check=True)
        cls.created.add(("network", cls.net))
        cls.created.add(("image", cls.image))
        r = sh("docker", "build", "-q", "--label", cls.lbl, "-t", cls.image, ctx, timeout=300)
        assert r.returncode == 0, "fixture image build failed"
        cls.ev["image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", cls.image, check=True).stdout.decode().strip()
        # generated credentials: relay keys per peer uid, backend host key, a WRONG pin for uid 20003. Never printed or published.
        keys = os.path.join(cls.tmp, "keys")
        os.makedirs(keys, mode=0o700)
        for n in ("r20001", "r20002", "r20003", "hostkey", "wrongkey"):
            sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-broker", "-f", os.path.join(keys, n), check=True)
        pub = lambda n: open(os.path.join(keys, n + ".pub")).read().split()[:2]
        rd = lambda n: open(os.path.join(keys, n), "rb").read()
        ctl, be = [], []
        def add(lst, name, data, mode, uid=0, gid=0, d=False):
            ti = tarfile.TarInfo(name)
            ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = mode, uid, gid, "", ""
            if d:
                ti.type = tarfile.DIRTYPE
                lst.append((ti, None))
            else:
                ti.size = len(data)
                lst.append((ti, data))
        for d, m in (("front", 0o755), ("front/broker", 0o711), ("front/relay", 0o755)):
            add(ctl, d, None, m, d=True)
        users = {20001: "op1", 20002: "op2", 20003: "op1"}
        for uid, user in users.items():
            kh_key = pub("wrongkey") if uid == 20003 else pub("hostkey")
            conf = (f"Host backend\n  HostName {cls.behost}\n  Port 2200\n  User {user}\n  IdentityFile /run/hoss/front/relay/{uid}.key\n"
                    f"  UserKnownHostsFile /run/hoss/front/relay/{uid}.kh\n  GlobalKnownHostsFile /dev/null\n  ConnectTimeout 8\n").encode()
            add(ctl, f"front/relay/{uid}.conf", conf, 0o640, 0, 19001)
            add(ctl, f"front/relay/{uid}.key", rd(f"r{uid}"), 0o640, 0, 19001)
            add(ctl, f"front/relay/{uid}.kh", f"[{cls.behost}]:2200 {kh_key[0]} {kh_key[1]}\n".encode(), 0o640, 0, 19001)
        add(be, "ssh_host_ed25519_key", rd("hostkey"), 0o600)
        add(be, "ak_op1", ("".join(f"{p[0]} {p[1]}\n" for p in (pub("r20001"), pub("r20003")))).encode(), 0o644)
        add(be, "ak_op2", f"{pub('r20002')[0]} {pub('r20002')[1]}\n".encode(), 0o644)
        for vol, mnt, items in ((cls.vol_ctl, "/run/hoss", ctl), (cls.vol_be, "/etc/hoss-backend", be)):
            sh("docker", "volume", "create", "--label", cls.lbl, vol, check=True)
            cls.created.add(("volume", vol))
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                for ti, data in items:
                    tf.addfile(ti, io.BytesIO(data) if data is not None else None)
            # explicit minimal capabilities (CHOWN only, for the trusted fixture tar), no network, read-only rootfs
            r = sh("docker", "run", "--rm", "-i", "--label", cls.lbl, "--network", "none", "--read-only", "--cap-drop", "ALL",
                   *[x for c in POPULATE_CAPS for x in ("--cap-add", c)], "--security-opt", "no-new-privileges", "--pids-limit", "32",
                   "--memory", "128m", "-v", f"{vol}:{mnt}", cls.image, "tar", "-x", "-p", "-f", "-", "-C", mnt,
                   input=buf.getvalue(), timeout=60)
            assert r.returncode == 0, "populating control volume failed"
        r = sh("docker", "run", "-d", "--name", cls.behost, "--label", cls.lbl, "--network", cls.net, "--read-only", "--tmpfs", "/run:size=4m",
               "--tmpfs", "/tmp:size=4m", "--cap-drop", "ALL", *[x for c in BACKEND_CAPS for x in ("--cap-add", c)],
               "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "256m", "-v", f"{cls.vol_be}:/etc/hoss-backend:ro",
               cls.image, "/usr/sbin/sshd", "-D", "-e", "-p", "2200", "-h", "/etc/hoss-backend/ssh_host_ed25519_key",
               "-o", "AuthorizedKeysFile=/etc/hoss-backend/ak_%u", "-o", "PasswordAuthentication=no", "-o", "PermitRootLogin=no",
               "-o", "UsePAM=no", "-o", "AllowUsers=op1 op2", "-o", "AllowTcpForwarding=no", timeout=60)
        assert r.returncode == 0, "backend container failed to start"

    @classmethod
    def _cleanup(cls):
        c = cls.ev.setdefault("cleanup", {})
        for p in getattr(cls, "procs", []):
            if p.poll() is None:
                p.kill()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                pass
        failed = []

        def q(label, *a):
            """Successful enumeration or a recorded failure: an empty result is only believed when docker itself succeeded."""
            try:
                return qc(*a)
            except (QueryFailed, OSError, subprocess.SubprocessError):
                failed.append(label)
                return None
        # remove only objects this run owns: labelled ones, plus (if the label query failed) the names this run created
        ids = q("list_containers", "docker", "ps", "-aq", "--filter", f"label={cls.lbl}")
        for cid in (ids if ids is not None else [cls.name, cls.behost]):
            sh("docker", "rm", "-f", "-v", cid, timeout=60)
        for kind, nm in sorted(getattr(cls, "created", ())):
            if kind == "volume":
                sh("docker", "volume", "rm", "-f", nm, timeout=60)
            elif kind == "network":
                sh("docker", "network", "rm", nm, timeout=60)
            elif kind == "image":
                sh("docker", "rmi", "-f", nm, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)
        made = getattr(cls, "created", set())
        left = lambda label, *a: (lambda r: r if r is not None else ["QUERY-FAILED"])(q(label, *a))
        c.update(containers_left=left("containers", "docker", "ps", "-aq", "--filter", f"label={cls.lbl}"),
                 volumes_left=left("volumes", "docker", "volume", "ls", "-q", "--filter", f"label={cls.lbl}"),
                 networks_left=left("networks", "docker", "network", "ls", "-q", "--filter", f"label={cls.lbl}"),
                 tmpdir_exists=os.path.exists(cls.tmp))
        if ("image", cls.image) in made:
            c["images_left"] = left("images", "docker", "images", "-q", cls.image)
        if made:       # exact-name absence for objects this run created (never for a foreign object we refused to touch)
            c["named_left"] = left("named", "docker", "ps", "-aq", "--filter", f"name=^/{cls.name}$") + \
                left("named_be", "docker", "ps", "-aq", "--filter", f"name=^/{cls.behost}$")
            c["volumes_named_left"] = [v for kind, v in made if kind == "volume" and
                                       (left("vol_named", "docker", "volume", "ls", "-q", "--filter", f"name=^{v}$"))]
        c["query_failures"] = failed
        cls.ev["elapsed_s"] = round(time.monotonic() - cls.t0, 1)
        dirty = [k for k, v in c.items() if v]
        names = [n for n in dir(cls) if n.startswith("test_")]
        tests = cls.ev.get("tests", {})
        ok = (not dirty and cls.ev.get("setup_complete") is True and bool(names)
              and all(tests.get(n) == "pass" for n in names)
              and cls.ev["source"]["sha_check"] != "MISMATCH")
        cls.ev["outcome"] = "pass" if ok else "fail"
        out = os.environ.get("HOSS_BROKER_EVIDENCE") or os.path.join(tempfile.gettempdir(), f"hossjb-broker-evidence-{os.getpid()}.json")
        try:
            json.dump(cls.ev, open(out, "w"), indent=1, sort_keys=True)     # sanitized: ids/hashes/booleans only, no keys/env/log text
        except OSError:
            pass
        assert not dirty, f"fixture objects survived cleanup or could not be verified absent: {dirty}"
        assert cls.ev["source"]["sha_check"] != "MISMATCH", "GITHUB_SHA does not match the local checkout"

    # ---------------------------------------------------------------- per-test broker (fresh PID 1 each test)
    def setUp(self):
        cls = type(self)
        sh("docker", "rm", "-f", "-v", cls.name, timeout=60)
        self.start_broker()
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

    def start_broker(self):
        cls = type(self)
        sh("docker", "rm", "-f", "-v", cls.name, timeout=60)
        r = sh("docker", "run", "-d", "--name", cls.name, "--label", cls.lbl, "--network", cls.net, "--read-only",
               "--cap-drop", "ALL", *[x for c in CAPS for x in ("--cap-add", c)], "--security-opt", "no-new-privileges",
               "--pids-limit", "128", "--memory", "256m", "-v", f"{cls.vol_ctl}:/run/hoss", cls.image,
               "python3", "/opt/hoss/hoss_broker.py", timeout=60)
        self.assertEqual(r.returncode, 0, "broker container failed to start")
        end = time.monotonic() + 40
        while time.monotonic() < end:           # ready = backend banner reachable AND broker admits a real request
            if self.attempt(20002, "id -un", timeout=20).stdout.strip() == b"op2":
                return
            time.sleep(1)
        self.fail("broker/backend did not become ready")

    # ---------------------------------------------------------------- helpers
    def dx(self, uid, cmd=None, interactive=False, tty=False):
        a = ["docker", "exec"] + (["-it"] if tty else (["-i"] if interactive else [])) + ["-u", str(uid)]
        if cmd is not None:
            a += ["-e", "SSH_ORIGINAL_COMMAND=" + cmd]
        return a + [type(self).name, "python3", CLIENT]

    def attempt(self, uid, cmd, stdin=None, timeout=30):
        return subprocess.run(self.dx(uid, cmd, interactive=stdin is not None), input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
                              capture_output=True, timeout=timeout)

    def hold(self, uid=20001, tag="a"):
        p = subprocess.Popen(self.dx(uid, f"echo UP-{tag}; read x; echo DONE-{tag}", interactive=True),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        type(self).procs.append(p)
        self.assertEqual(self.read_line(p, 30), f"UP-{tag}")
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
        r = sh("docker", "exec", type(self).name, "python3", "/opt/hoss/inspect.py", timeout=30, check=True)
        return json.loads(r.stdout)

    def transports(self):
        return [p for p in self.procs_in() if p["argv0"] == "/usr/bin/ssh"]

    def clients(self, uid="20001"):
        return [p for p in self.procs_in() if p["argv1"] == CLIENT and p["uid"] == uid]

    def host_ssh_pids(self):
        out = sh("docker", "top", type(self).name, "-o", "pid,comm", timeout=30).stdout.decode().splitlines()[1:]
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
    def test_01_actual_uids_and_capabilities(self):
        ps = {p["pid"]: p for p in self.procs_in()}
        b = ps[1]
        self.assertEqual(b["argv1"], "/opt/hoss/hoss_broker.py")
        self.assertEqual((b["uid"], b["capeff"], b["cap_prm"], b["cap_bnd"]), ("0", CAPS_MASK, CAPS_MASK, CAPS_MASK), b)
        insp = json.loads(sh("docker", "inspect", type(self).name, timeout=30).stdout)[0]["HostConfig"]
        self.assertFalse(insp["Privileged"])
        self.assertIn(insp["PidMode"], ("", "private"))
        self.assertTrue(insp["ReadonlyRootfs"])
        self.assertEqual(cap_names(insp["CapAdd"]), sorted(CAPS), insp["CapAdd"])
        self.assertEqual(cap_names(insp["CapDrop"]), ["ALL"], insp["CapDrop"])
        s = self.hold(20001, "a")
        t = self.transports()
        self.assertEqual(len(t), 1)
        self.assertEqual((t[0]["uid"], t[0]["capeff"], t[0]["cap_prm"], t[0]["ppid"], t[0]["pgid"] == t[0]["pid"]), ("19001", "0" * 16, "0" * 16, 1, True), t)
        cl = self.clients()
        self.assertEqual((len(cl), cl[0]["capeff"]), (1, "0" * 16))
        self.rec("actual_uid_caps", broker_capeff=b["capeff"], broker_uid=b["uid"], broker_cap_inh=b["cap_inh"], transport_uid=t[0]["uid"],
                 transport_capeff=t[0]["capeff"], caller_uid="20001", caller_capeff=cl[0]["capeff"], cap_add=sorted(CAPS))
        s.stdin.close()

    def test_02_peercred_identity_and_forged_fields(self):
        self.assertEqual(self.attempt(20001, "id -un").stdout.strip(), b"op1")     # route chosen by the kernel-reported uid only
        self.assertEqual(self.attempt(20002, "id -un").stdout.strip(), b"op2")
        r = self.attempt(0, "id -un")
        self.assertEqual(r.returncode, 78)
        self.assertNotIn(b"op", r.stdout)
        snippet = ("import sys,json;sys.path.insert(0,'/opt/hoss');import hoss_broker as B;out=[]\n"
                   "for raw in (b'{\"v\":1,\"cmd\":null,\"tty\":false,\"uid\":20002}', b'{\"v\":1,\"cmd\":null,\"tty\":false,\"route\":\"x\"}',"
                   " b'{\"v\":1,\"cmd\":null,\"tty\":\"yes\"}', b'[]', b'{\"v\":2,\"cmd\":null,\"tty\":false}'):\n"
                   "    s,rep=B.request('/run/hoss/front/broker/broker.sock',None,False,[0,1,2],raw=raw,timeout=10);out.append(rep);s.close()\n"
                   "print(json.dumps(out))")
        r = sh("docker", "exec", "-u", "20001", type(self).name, "python3", "-c", snippet, timeout=60)
        self.assertEqual(json.loads(r.stdout), [{"error": "bad_schema"}] * 5)
        self.assertEqual(self.transports(), [])                                     # nothing was spawned by forged requests
        self.rec("peercred_and_forged", op1_for_20001=True, op2_for_20002=True, uid0="denied", forged_variants=5)

    def test_03_real_strict_pinned_ssh_stdio_status_tty_and_wrong_pin(self):
        r = self.attempt(20001, "cat; echo ERRMARK >&2; exit 7", stdin=b"hello\n")
        self.assertEqual((r.returncode, r.stdout, r.stderr.strip()), (7, b"hello\n", b"ERRMARK"))
        r = self.attempt(20003, "echo PINBYPASS")                                     # uid 20003 route pins a WRONG host key
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(b"PINBYPASS", r.stdout)
        self.assertIn(b"Host key verification failed", r.stderr)
        m, s = pty.openpty()
        try:
            p = subprocess.Popen(self.dx(20001, "tty; echo TTYEND", tty=True), stdin=s, stdout=s, stderr=s, close_fds=True)
            type(self).procs.append(p)
            os.close(s)
            buf, end = b"", time.monotonic() + 40
            while b"TTYEND" not in buf and time.monotonic() < end:
                if select.select([m], [], [], 0.5)[0]:
                    try:
                        c = os.read(m, 1024)
                    except OSError:
                        break
                    buf += c
            p.wait(20)
        finally:
            os.close(m)
        self.assertIn(b"/dev/pts/", buf)
        self.assertNotIn(b"not a tty", buf)
        self.rec("real_ssh", exit_status=7, stdio=True, wrong_pin="failed_closed", tty=True)

    def test_04_four_held_fifth_refused_and_reconnect_after_actual_child_exit(self):
        held = [self.hold(20001, str(i)) for i in range(4)]
        t = self.transports()
        self.assertEqual(len(t), 4)
        self.assertTrue(all(x["uid"] == "19001" and x["ppid"] == 1 for x in t))
        t0 = time.monotonic()
        r = self.attempt(20001, "id -un")
        self.assertEqual(r.returncode, 75)
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(self.attempt(20002, "id -un").stdout.strip(), b"op2")       # per-peer cap, not global
        held[0].stdin.close()
        self.assertEqual(held[0].wait(30), 0)
        before = len(self.transports())
        self.assertEqual(before, 3)
        r = self.attempt(20001, "id -un")                                             # client returned => child reaped => slot free
        self.assertEqual((r.returncode, r.stdout.strip()), (0, b"op1"))
        for h in held[1:]:
            h.stdin.close()
            h.wait(30)
        self.rec("admission", held=4, fifth_rc=75, other_peer_ok=True, reconnect_after_exit=True)

    def test_05_peer_cannot_signal_and_helper_kill_does_not_free_admission_early(self):
        name = type(self).name
        held = [self.hold(20001, str(i)) for i in range(4)]
        tr = self.transports()
        r = sh("docker", "exec", "-u", "20001", name, "sh", "-c", f"kill -9 1; echo rc=$?; kill -9 {tr[0]['pid']}; echo rc=$?", timeout=30)
        self.assertNotIn(b"rc=0", r.stdout)
        self.assertTrue(sh("docker", "ps", "-q", "--filter", f"name={name}").stdout.strip())     # broker still alive
        self.assertEqual(len(self.transports()), 4)                                              # transports unharmed
        # SIGSTOP every transport (root exec, exact pids), SIGKILL one client helper: broker must keep the slot until the transport is gone
        for x in tr:
            sh("docker", "exec", name, "kill", "-STOP", str(x["pid"]), timeout=30, check=True)
        sh("docker", "exec", name, "kill", "-KILL", str(self.clients()[0]["pid"]), timeout=30, check=True)
        time.sleep(0.7)
        mid = self.transports()
        self.assertEqual(len(mid), 4, "transport vanished immediately (grace not observed)")
        r = self.attempt(20001, "id -un")
        self.assertEqual(r.returncode, 75, "admission freed while the owned transport still existed")
        self.assertTrue(self.wait_for(lambda: len(self.transports()) == 3, 20), "owned transport was not cancelled and reaped")
        r = self.attempt(20001, "id -un")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, b"op1"))
        self.rec("signal_and_helper_kill", peer_kill_broker="refused", peer_kill_transport="refused", refused_while_transport_alive=True,
                 transports_before=4, transports_after=3)

    def test_06_broker_kill_removes_transports_before_new_frontend(self):
        name = type(self).name
        self.hold(20001, "a")
        self.hold(20002, "b")
        pids = self.host_ssh_pids()
        self.assertEqual(len(pids), 2, pids)
        self.assertEqual(sh("docker", "kill", "-s", "KILL", name, timeout=30).returncode, 0)
        self.assertEqual(sh("docker", "wait", name, timeout=60).returncode, 0)
        def alive(p):
            try:
                return "Z" not in open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[0]
            except OSError:
                return False
        self.assertTrue(self.wait_for(lambda: not any(alive(p) for p in pids), 15), "transports survived the death of broker PID 1")
        self.assertEqual(sh("docker", "ps", "-q", "--filter", f"name={name}").stdout.strip(), b"")
        self.start_broker()                                                         # NEW frontend accepts only after the old ns is gone
        self.assertEqual(len(self.transports()), 0)
        self.assertEqual(self.attempt(20001, "id -un").stdout.strip(), b"op1")
        self.rec("broker_kill", transports_killed=len(pids), survivors=0, new_broker_clean=True)

    def test_99_cleanup_names_and_labels(self):
        cls = type(self)
        labels = json.loads(sh("docker", "inspect", cls.name, timeout=30).stdout)[0]["Config"]["Labels"]
        self.assertEqual(labels.get("hossjb-broker"), cls.run_id)
        self.assertTrue(cls.name.startswith("hossjb-broker-"))


if __name__ == "__main__":
    unittest.main()
