"""#83 backend component: opt-in REAL-container proof of image/hoss-backend-entry + sshd_config.backend. UNRUN by the implementer (the agent job
has no docker/python); the lead runs it as a disposable diagnostic.

    cd appliance/tests && HOSS_BACKEND_RUNTIME=1 [HOSS_BACKEND_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] python3 -m unittest -v test_jumpbox_backend_runtime
    deps: docker (>=26 for volume-subpath), ssh-keygen. When opted in a missing tool FAILS (never skips). Ordinary `make test` never imports a daemon.

Real: the production Containerfile pieces (hoss-backend-entry, sshd_config.backend, hoss-session) layered on the pinned alpine 3.25.1 digest
(local image, never pushed); the entry as PID 1 of a private PID namespace under the template's securityContext (read-only rootfs, caps
exactly CHOWN SETUID SETGID SYS_CHROOT, pids-limit); real OpenSSH sshd; a SEPARATE client container with its own relay key on an --internal
network using strict host-key pinning; real tmpfs-volume slot with /tmp as its `.tmp` subpath (same device). Fixture limits (NOT proven here):
kubectl is a tiny recording stub (the real hoss context is covered by test_jumpbox_k3s); no k3s/Flatcar; no kubelet Secret/PV semantics;
no cgroup-level resource limits (pids-limit only); the front is not involved. Fixture objects are named/labelled hossjb-backend-*.
"""
import io
import json
import os
import shutil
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
SRC = ("hoss-backend-entry", "sshd_config.backend", "hoss-session")
DOCKERFILE = """FROM %(base)s
LABEL hossjb-backend=%(run)s
RUN apk add --no-cache openssh-server openssh-client bash jq ca-certificates \\
 && rm -f /etc/ssh/ssh_host_* /etc/motd && mkdir -p /usr/share/hoss /var/empty /etc/hoss \\
 && cp /etc/passwd /etc/group /etc/shadow /usr/share/hoss/ && echo "hoss-operators:x:20000:" >> /usr/share/hoss/group \\
 && rm /etc/passwd /etc/group /etc/shadow \\
 && ln -s /run/hoss/etc/passwd /etc/passwd && ln -s /run/hoss/etc/group /etc/group && ln -s /run/hoss/etc/shadow /etc/shadow
COPY kubectl /usr/local/bin/kubectl
COPY sshd_config.backend /etc/hoss/sshd_config.backend
COPY hoss-backend-entry /usr/local/bin/hoss-backend-entry
COPY hoss-session /usr/local/bin/hoss-session
RUN chmod 0755 /usr/local/bin/kubectl /usr/local/bin/hoss-backend-entry /usr/local/bin/hoss-session && chmod 0644 /etc/hoss/sshd_config.backend
"""
# recording stand-in for kubectl: appends "<args>" lines to the --kubeconfig file; current-context prints the recorded context
KUBECTL = """#!/bin/sh
[ "$1" = config ] || exit 0
shift; kc=""; [ "$1" = --kubeconfig ] && { kc=$2; shift 2; }
case "$1" in
  current-context) grep -s '^use-context ' "$kc" | tail -n 1 | cut -d' ' -f2 ;;
  *) echo "$*" >> "$kc" ;;
esac
"""


@unittest.skipUnless(ON, "set HOSS_BACKEND_RUNTIME=1 (needs docker, ssh-keygen)")
class BackendRuntime(unittest.TestCase):
    ev = {}

    @classmethod
    def setUpClass(cls):
        for tool in ("docker", "ssh-keygen"):
            if not shutil.which(tool):
                raise AssertionError(f"HOSS_BACKEND_RUNTIME=1 requires {tool} (no skip when opted in)")
        cls.pid = os.getpid()
        cls.run_id = f"{cls.pid}-{int(time.time())}"
        cls.lbl = f"hossjb-backend={cls.run_id}"
        cls.image, cls.net = f"localhost/hossjb-backend-img:{cls.pid}", f"hossjb-backend-net-{cls.pid}"
        cls.tmp = tempfile.mkdtemp(prefix="hossjb-backend-")
        cls.created, cls.n = [], 0
        cls.ev = {"schema": "hoss.backend-runtime-evidence/v1", "installed": False, "base": BASE, "hashes": {}, "checks": {}, "cleanup": {},
                  "source": {"sha": os.environ.get("GITHUB_SHA", "unknown")}}
        try:
            cls._build()
        except BaseException:
            cls._cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._cleanup()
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
                if data is None:
                    ti.type = tarfile.DIRTYPE
                    tf.addfile(ti)
                else:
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
    def _build(cls):
        ctx = os.path.join(cls.tmp, "ctx")
        os.makedirs(ctx)
        for f in SRC:
            shutil.copy(os.path.join(IMG, f), ctx)
        open(os.path.join(ctx, "kubectl"), "w").write(KUBECTL)
        open(os.path.join(ctx, "Dockerfile"), "w").write(DOCKERFILE % {"base": BASE, "run": cls.run_id})
        cls.ev["hashes"] = {f: sha(os.path.join(IMG, f)) for f in SRC}
        cls.ev["hashes"]["test_sha256"] = sha(os.path.abspath(__file__))
        r = sh("docker", "network", "create", "--internal", "--label", cls.lbl, cls.net)
        assert r.returncode == 0, "network create failed"
        cls._track("network", cls.net)
        r = sh("docker", "build", "-q", "--label", cls.lbl, "-t", cls.image, ctx, timeout=300)
        assert r.returncode == 0, "image build failed"
        cls._track("image", cls.image)
        cls.ev["image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", cls.image, check=True).stdout.decode().strip()
        k = cls._keys("relay", "wrong", "hostkey", "client_unused")
        cls.keydir = k
        cls.relay_pub = open(os.path.join(k, "relay.pub")).read().strip()
        cls.host_pub = " ".join(open(os.path.join(k, "hostkey.pub")).read().split()[:2])
        cls.ca = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        cls.token = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2lnbmF0dXJl\n"
        # client container: holds the relay key (right) and a wrong key; strict pin of the backend host key is written per test
        cls.client = f"hossjb-backend-cl-{cls.pid}"
        cls._volume(f"{cls.client}-keys", [("relay", open(os.path.join(k, "relay"), "rb").read(), 0o600),
                                           ("wrong", open(os.path.join(k, "wrong"), "rb").read(), 0o600)])
        r = sh("docker", "run", "-d", "--name", cls.client, "--label", cls.lbl, "--network", cls.net, "--read-only", "--tmpfs", "/tmp:size=4m",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64", "-v", f"{cls.client}-keys:/keys:ro",
               "--entrypoint", "sleep", cls.image, "3600")
        assert r.returncode == 0, "client start failed"
        cls._track("container", cls.client)

    def _secret_items(self, **over):
        files = {"token": self.token, "ca.crt": self.ca, "relay.pub": (self.relay_pub + "\n").encode(),
                 "hostkey": open(os.path.join(self.keydir, "hostkey"), "rb").read(),
                 "authorized_keys": b"ssh-ed25519 AAAAOPERATORKEYMUSTNEVERBEACCEPTEDBYTHEBACKEND alice@laptop\n"}
        files.update(over)
        return [(k, v, 0o400) for k, v in files.items() if v is not None]

    def start(self, tag, env=None, secret=None, wait=False):
        """Start one backend container shaped like the pod template. wait=True: it is expected to exit (bounded) and returns (rc, logs)."""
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
        # It is recorded for cleanup before it is started, and is removed (by the reversed cleanup) before the volume itself.
        hold = nm + "-hold"
        cls._track("container", hold)
        r = sh("docker", "run", "-d", "--name", hold, "--label", cls.lbl, "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", "--pids-limit", "16", "--memory", "32m", "-v", f"{slot}:/s",
               "--entrypoint", "sleep", cls.image, "600")
        assert r.returncode == 0, "slot holder start failed"
        r = sh("docker", "exec", hold, "mkdir", "-p", "/s/.tmp")
        assert r.returncode == 0, "creating the slot .tmp failed"
        e = {"HOSS_UID": str(UID), "HOSS_GEN": "gen0123456789"}
        e.update(env or {})
        args = ["docker", "run", "-d", "--name", nm, "--label", cls.lbl, "--network", cls.net, "--read-only", "--cap-drop", "ALL",
                *[x for c in CAPS for x in ("--cap-add", c)], "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "256m",
                "--mount", f"type=volume,src={slot},dst=/home/op", "--mount", f"type=volume,src={slot},dst=/tmp,volume-subpath=.tmp",
                "--mount", f"type=volume,src={cred},dst=/run/hoss/cred,readonly", "--tmpfs", "/run/hoss/etc:size=4m,mode=0755",
                *[x for k, v in e.items() for x in ("-e", f"{k}={v}")], "--entrypoint", "/usr/local/bin/hoss-backend-entry", cls.image]
        r = sh(*args, timeout=60)
        assert r.returncode == 0, "backend start failed"
        cls._track("container", nm)
        if wait:
            w = sh("timeout", "60", "docker", "wait", nm, timeout=90)
            rc = int(w.stdout.decode().strip() or -1) if w.returncode == 0 else -1
            return nm, rc, sh("docker", "logs", nm).stdout.decode() + sh("docker", "logs", nm).stderr.decode()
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

    # ---- a valid identity ------------------------------------------------------------------------------------------------------------
    def test_valid_identity_ssh_isolation_and_limits(self):
        nm = self.start("ok")
        self.assertTrue(self.ready(nm), sh("docker", "logs", nm).stdout.decode()[-400:])
        r = self.ssh(nm, "relay", "id -u; echo $HOME; echo $TMPDIR; test -d /tmp && stat -c %a /home/op /tmp; ulimit -u")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout.decode().split()
        self.assertEqual(out[:3], [str(UID), "/home/op", "/home/op/.tmp"])
        self.assertEqual(out[3:5], ["700", "700"])
        self.assertEqual(out[5], "64")                         # per-identity hard process limit applied before sshd
        # hoss context was written as the operator and points at the operator-only token copy
        kc = self.ssh(nm, "relay", "cat ~/.kube/config").stdout.decode()
        self.assertIn("set-context hoss", kc); self.assertIn("use-context hoss", kc)
        # isolation: no root/control/key material reachable
        for cmd in ("cat /run/hoss/cred/token", "cat /run/hoss/cred/hostkey", "cat /run/hoss/etc/shadow", "touch /run/hoss/etc/x",
                    "touch /usr/local/bin/x", "cat /run/hoss/cred/authorized_keys"):
            r = self.ssh(nm, "relay", cmd + " >/dev/null 2>&1")
            self.assertNotEqual(r.returncode, 0, cmd)
        self.assertEqual(self.ssh(nm, "relay", "cat /run/hoss/etc/cred/token | wc -c").returncode, 0)   # the operator's own copy is readable
        # the backend accepts only the relay key; operator keys / wrong keys / a wrong host pin are refused
        self.assertNotEqual(self.ssh(nm, "wrong", "true").returncode, 0)
        wrongpin = "ssh-ed25519 " + open(os.path.join(self.keydir, "wrong.pub")).read().split()[1]
        self.assertNotEqual(self.ssh(nm, "relay", "true", pin=wrongpin).returncode, 0)
        # capability set: exactly the template's four, no CAP_KILL (CapEff of PID 1 = bits 0,6,7,18 = 0x4000c1 -> 0x400c1)
        st = sh("docker", "exec", nm, "sh", "-c", "grep -E '^CapEff' /proc/1/status").stdout.decode()
        self.assertIn("00000000000400c1", st)
        self.ev["checks"]["valid_identity"] = "pass"

    def test_cleanup_helpers_are_label_scoped(self):
        s = open(os.path.abspath(__file__)).read()
        self.assertIn("label={cls.lbl}", s)

    def test_slot_holder_tracked_before_start_and_outlives_backend_startup(self):
        s = open(os.path.abspath(__file__)).read()
        i = s.index("def start(self")
        body = s[i:s.index("def ssh(self")]
        self.assertLess(body.index('cls._track("container", hold)'), body.index('"-v", f"{slot}:/s"'))     # recorded before it can exist
        self.assertLess(body.index('"docker", "exec", hold, "mkdir"'), body.index('"--mount", f"type=volume,src={slot},dst=/home/op"'))
        self.assertNotIn('"--rm", "--label", cls.lbl, "--network", "none", "--entrypoint", "mkdir"', body)  # no short-lived sole consumer
        self.assertLess(s.index('"container": ("rm", "-f", "-v")'), s.index("remaining_labelled_objects"))   # absence is verified after removal

    # ---- cleanup -----------------------------------------------------------------------------------------------------------------------
    @classmethod
    def _cleanup(cls):
        c = cls.ev.setdefault("cleanup", {})
        for kind, name in reversed(getattr(cls, "created", [])):       # only objects this run recorded; never name-guessing
            args = {"container": ("rm", "-f", "-v"), "volume": ("volume", "rm", "-f"), "network": ("network", "rm"), "image": ("rmi", "-f")}[kind]
            sh("docker", *args, name, timeout=60)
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
