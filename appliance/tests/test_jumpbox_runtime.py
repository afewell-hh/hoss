"""#83 jumpbox container runtime test: the REAL image (entrypoint + sshd) run with the pod's securityContext.

Opt-in (HOSS_JUMPBOX_RUNTIME=1; needs docker, ssh, ssh-keygen, a pullable alpine, and the host kubectl). It runs a real sshd
in a real container, with the Kubernetes API replaced by a stub that serves the operator Secrets from a fixture file. It
does NOT prove the k3s/RBAC/NetworkPolicy behaviour (see test_jumpbox_k3s.py) nor anything on a Flatcar VM.
Everything it creates is named hossjb-test-<pid>-* and removed on exit. Base image is NOT digest pinned (test only).
"""
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
IMGDIR = os.path.join(os.path.dirname(HERE), "jumpbox", "image")
ON = os.environ.get("HOSS_JUMPBOX_RUNTIME") == "1" and all(shutil.which(t) for t in ("docker", "ssh", "ssh-keygen", "kubectl"))
BASE = os.environ.get("HOSS_JUMPBOX_TEST_BASE", "alpine:3.20")
CAPS = ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "KILL"]


def sh(*a, timeout=120, **kw):
    return subprocess.run(a, capture_output=True, text=True, timeout=timeout, **kw)


def b64(s):
    return base64.b64encode(s.encode()).decode()


@unittest.skipUnless(ON, "set HOSS_JUMPBOX_RUNTIME=1 (needs docker/ssh/kubectl)")
class Runtime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = f"hossjb-test-{os.getpid()}"
        cls.tmp = tempfile.mkdtemp(prefix="hossjb-")
        ctx = os.path.join(cls.tmp, "ctx")
        os.makedirs(os.path.join(ctx, "tools"))
        for f in ("Containerfile", "sshd_config", "entrypoint.sh", "hoss-session", "sshd_config.backend", "hoss-backend-entry"):
            shutil.copy(os.path.join(IMGDIR, f), ctx)
        stub = "#!/bin/sh\ncase \"$1\" in get) cat /fixture/secrets.json || exit 1;; *) exec /usr/local/bin/kubectl-real \"$@\";; esac\n"
        open(os.path.join(ctx, "tools", "kubectl"), "w").write(stub)
        open(os.path.join(ctx, "tools", "hhfctl"), "w").write("#!/bin/sh\necho hhfctl-stub\n")
        shutil.copy(shutil.which("kubectl"), os.path.join(ctx, "tools", "kubectl-real"))
        cf = open(os.path.join(ctx, "Containerfile")).read() + "RUN apk add --no-cache gcompat libstdc++ && true\nCOPY tools/kubectl-real /usr/local/bin/kubectl-real\nRUN chmod 0755 /usr/local/bin/kubectl-real\n"
        open(os.path.join(ctx, "Containerfile"), "w").write(cf)
        cls.image = cls.id + ":img"
        r = sh("docker", "build", "-q", "--build-arg", f"BASE_IMAGE={BASE}", "-f", os.path.join(ctx, "Containerfile"), "-t", cls.image, ctx, timeout=400)
        assert r.returncode == 0, r.stderr[-800:]
        cls.keys = {}
        for n in ("alice", "bob", "mallory"):
            p = os.path.join(cls.tmp, n)
            sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", n, "-f", p)
            cls.keys[n] = (p, open(p + ".pub").read().strip())
        cls.fx = os.path.join(cls.tmp, "fx"); cls.api = os.path.join(cls.tmp, "api")
        os.makedirs(cls.fx); os.makedirs(cls.api)
        cls.volumes, cls.containers = [], []
        # stands in for the projected pod token: root-owned, mode 0400 (a bind mount would keep the runner's ownership)
        cls.apivol = cls.id + "-api"; cls.volumes.append(cls.apivol)
        sh("docker", "run", "--rm", "-v", cls.apivol + ":/x", BASE, "sh", "-c", "echo sync-token > /x/token; echo CA > /x/ca.crt; chmod 0400 /x/*")

    @classmethod
    def tearDownClass(cls):
        for c in cls.containers:
            sh("docker", "rm", "-f", c)
        for v in cls.volumes:
            sh("docker", "volume", "rm", "-f", v)
        sh("docker", "rmi", "-f", cls.image)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def write_secrets(self, ops):
        items = [{"metadata": {"uid": f"gen-{n}-{uid}-0001", "labels": {"hoss.dev/operator": "true", "hoss.dev/operator-name": n}},
                  "data": {"uid": b64(str(uid) + "\n"), "token": b64(f"tok-{n}"), "ca.crt": b64("CA"), "authorized_keys": b64(self.keys[n][1] + "\n")}}
                 for n, uid in ops.items()]
        tmp = os.path.join(self.fx, ".s"); open(tmp, "w").write(json.dumps({"items": items})); os.replace(tmp, os.path.join(self.fx, "secrets.json"))

    def start(self, vol, name, extra_env=()):
        self.volumes.append(vol); self.containers.append(name)
        sh("docker", "volume", "create", vol)
        self.volumes.append(vol + "-home"); sh("docker", "volume", "create", vol + "-home")
        # /data (control state) and /data/home are separate mounts, as in the pod. Docker volumes share one host filesystem, so this
        # fixture needs the test-only escape for the device-number check; the check itself is covered by test_jumpbox.SyncPath
        # and by the QEMU acceptance mode, which uses the real loop-mounted home filesystem.
        args = ["docker", "run", "-d", "--name", name, "--read-only", "--tmpfs", "/run:size=16m", "--tmpfs", "/tmp:size=64m",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-v", f"{vol}:/data", "-v", f"{vol}-home:/data/home",
                "-v", f"{self.fx}:/fixture:ro", "-e", "HOSS_ALLOW_SHARED_HOME=1",
                "-v", f"{self.apivol}:/var/run/jumpbox-api:ro", "-e", "HOSS_POLL=1", "--restart", "on-failure", "-p", "127.0.0.1::2200"]
        for c in CAPS:
            args += ["--cap-add", c]
        for e in extra_env:
            args += ["-e", e]
        r = sh(*args, self.image)
        self.assertEqual(r.returncode, 0, r.stderr)
        port = sh("docker", "port", name, "2200/tcp").stdout.split(":")[-1].strip()
        return int(port)

    def wait_port(self, port, timeout=40):
        """Ready = sshd answers with a host key (the docker proxy accepts TCP before the container listens)."""
        end = time.time() + timeout
        while time.time() < end:
            if sh("ssh-keyscan", "-T", "2", "-p", str(port), "-t", "ed25519", "127.0.0.1").stdout.strip():
                return True
            time.sleep(0.5)
        return False

    def ssh(self, port, user, key, *cmd, timeout=30):
        return sh("ssh", "-p", str(port), "-i", self.keys[key][0], "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
                  "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8",
                  f"{user}@127.0.0.1", *cmd, timeout=timeout)

    @staticmethod
    def parse_hostkey(out):
        """Last field of the first `host ssh-ed25519 KEY` line, or None (ssh-keyscan prints nothing when sshd drops/refuses)."""
        for line in out.splitlines():
            f = line.split()
            if len(f) >= 3 and f[1] == "ssh-ed25519" and not line.startswith("#"):
                return f[2]
        return None

    def diag(self, name):
        """Bounded, non-secret server diagnostics: only sshd's own log lines (no tokens/keys are ever logged by the entrypoint)."""
        r = sh("docker", "logs", "--tail", "200", name, timeout=20)
        lines = [l for l in (r.stdout + r.stderr).splitlines() if re.search(r"sshd|penalt|drop|refus|MaxStartups|hoss-jumpbox:", l)]
        return "\n".join(lines[-15:])[-1500:]

    def hostkey(self, port, name=None, timeout=90):
        """Wait boundedly for an actual SSH host key. Several intended negative logins from one source may trip OpenSSH's
        per-source penalties (hypothesis, not proven here), after which connections are briefly dropped; production
        authentication settings are NOT changed, the helper just retries until the penalty expires or the deadline passes."""
        end = time.time() + timeout
        last = ""
        while time.time() < end:
            r = sh("ssh-keyscan", "-T", "3", "-p", str(port), "-t", "ed25519", "127.0.0.1", timeout=15)
            k = self.parse_hostkey(r.stdout)
            if k:
                return k
            last = f"rc={r.returncode} stdout_len={len(r.stdout)} stderr={r.stderr.strip()[-200:]!r}"
            time.sleep(1)
        self.fail(f"no SSH host key from port {port} within {timeout}s ({last})\nsshd/entrypoint log lines:\n{self.diag(name) if name else '(no container name)'}")

    def wait_until(self, fn, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            if fn():
                return True
            time.sleep(0.5)
        return False

    def test_runtime(self):
        self.write_secrets({"alice": 20001, "bob": 20002})
        p1 = self.start(self.id + "-v1", self.id + "-c1")
        self.assertTrue(self.wait_port(p1), sh("docker", "logs", self.id + "-c1").stdout[-800:] + sh("docker", "logs", self.id + "-c1").stderr[-800:])
        # login, uid separation, context
        r = self.ssh(p1, "alice", "alice", "id -u; kubectl config get-contexts -o name; kubectl config current-context; stat -c '%a %U' ~/.kube/config")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split("\n")[:4], ["20001", "hoss", "hoss", "600 alice"])
        rb = self.ssh(p1, "bob", "bob", "id -u")
        self.assertEqual(rb.stdout.strip(), "20002")
        # per-operator isolation: bob cannot read alice's token or home; nobody reads the pod's sync token
        r = self.ssh(p1, "bob", "bob", "cat /run/hoss/creds/alice/token; ls /data/home/alice.*; cat /var/run/jumpbox-api/token; cat /run/hoss/sync.kubeconfig; touch /etc/x 2>&1")
        self.assertNotIn("tok-alice", r.stdout); self.assertNotIn("sync-token", r.stdout)
        self.assertGreaterEqual(r.stderr.count("Permission denied") + r.stdout.count("Read-only"), 4, r.stdout + r.stderr)
        r = self.ssh(p1, "alice", "alice", "cat /run/hoss/creds/alice/token")
        self.assertEqual(r.stdout.strip(), "tok-alice")
        # negatives: wrong key, other operator's key, unknown user, root, password
        self.assertNotEqual(self.ssh(p1, "alice", "mallory", "id").returncode, 0)
        self.assertNotEqual(self.ssh(p1, "alice", "bob", "id").returncode, 0)
        self.assertNotEqual(self.ssh(p1, "root", "alice", "id").returncode, 0)
        self.assertNotEqual(self.ssh(p1, "mallory", "mallory", "id").returncode, 0)
        pw = sh("ssh", "-p", str(p1), "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "alice@127.0.0.1", "id")
        self.assertNotEqual(pw.returncode, 0)
        # persistence of home + host key across a container restart on the same volume
        # Preparation must demonstrably succeed BEFORE the restart (bounded retry: the preceding negative logins may leave sshd
        # briefly dropping connections from this source; that is a hypothesis, protections are untouched). Verify by reading back.
        prep = "echo kept > ~/marker && kubectl config set-context fabric-x --cluster=hoss --user=hoss >/dev/null"
        check = "cat ~/marker; kubectl config get-contexts -o name | sort | tr '\\n' ' '"
        end, last = time.time() + 60, None
        while time.time() < end:
            w = self.ssh(p1, "alice", "alice", prep)
            v = self.ssh(p1, "alice", "alice", check) if w.returncode == 0 else w
            last = f"prep rc={w.returncode} stderr={w.stderr.strip()[-200:]!r} verify_stdout={v.stdout.strip()[-100:]!r}"
            if w.returncode == 0 and v.returncode == 0 and v.stdout.split("\n")[0] == "kept" and "fabric-x" in v.stdout:
                break
            time.sleep(2)
        else:
            self.fail(f"pre-restart marker/context preparation did not succeed in 60s ({last})\n{self.diag(self.id + '-c1')}")
        hk1 = self.hostkey(p1, self.id + "-c1")
        sh("docker", "restart", "-t", "2", self.id + "-c1")
        p1 = int(sh("docker", "port", self.id + "-c1", "2200/tcp").stdout.split(":")[-1])
        self.assertTrue(self.wait_port(p1))
        self.assertEqual(self.hostkey(p1, self.id + "-c1"), hk1, "host key must persist on the volume")
        r = self.ssh(p1, "alice", "alice", "cat ~/marker; kubectl config get-contexts -o name | sort | tr '\\n' ' '")
        self.assertEqual(r.stdout.split("\n")[0], "kept"); self.assertEqual(r.stdout.split("\n")[1].strip(), "fabric-x hoss", "other contexts must survive")
        # a second instance (fresh volume) has a different host key
        p2 = self.start(self.id + "-v2", self.id + "-c2")
        self.assertTrue(self.wait_port(p2))
        self.assertNotEqual(self.hostkey(p2, self.id + "-c2"), hk1)
        sh("docker", "rm", "-f", self.id + "-c2")
        # revocation: live alice session is killed, new alice login refused, bob unaffected
        live = subprocess.Popen(["ssh", "-p", str(p1), "-i", self.keys["alice"][0], "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
                                 "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "alice@127.0.0.1", "sleep 300"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
        self.assertIsNone(live.poll(), "live session should be open")
        c1 = self.id + "-c1"
        restarts = lambda: int(sh("docker", "inspect", "-f", "{{.RestartCount}}", c1).stdout.strip())
        # a benign leftover process of alice (a plain sleep) must not survive the lifecycle boundary
        self.ssh(p1, "alice", "alice", "nohup sleep 301 >/dev/null 2>&1 &")
        self.assertEqual(sh("docker", "exec", c1, "pgrep", "-f", "sleep 301").returncode, 0)
        # same generation / unchanged snapshot never restarts the container
        n0 = restarts(); self.write_secrets({"alice": 20001, "bob": 20002}); time.sleep(4)
        self.assertEqual(restarts(), n0, "an unchanged snapshot must not restart the container")
        self.assertIsNone(live.poll(), "live session must survive a same-generation resync")
        self.write_secrets({"bob": 20002}); t0 = time.time()
        # declared contract: a removal terminates PID 1, which drops EVERY session (bob's too); the kubelet restarts the container
        self.assertTrue(self.wait_until(lambda: live.poll() is not None, 30), "live session of revoked operator not terminated")
        self.assertLess(time.time() - t0, 30)
        self.assertTrue(self.wait_until(lambda: restarts() > n0, 30), "container must be restarted by the lifecycle boundary")
        p1 = int(sh("docker", "port", c1, "2200/tcp").stdout.split(":")[-1])
        self.assertTrue(self.wait_port(p1, 60), "authorized operators must be able to reconnect after the restart")
        self.assertNotEqual(sh("docker", "exec", c1, "pgrep", "-f", "sleep 301").returncode, 0, "old PID namespace process survived")
        self.assertNotEqual(self.ssh(p1, "alice", "alice", "id").returncode, 0)
        self.assertEqual(self.ssh(p1, "bob", "bob", "id -u").stdout.strip(), "20002")
        # re-onboarding the same name with a new generation and a NEW uid: allowed, with an empty per-uid home and no old state
        self.write_secrets({"alice": 20003, "bob": 20002})
        self.assertTrue(self.wait_until(lambda: self.ssh(p1, "alice", "alice", "id -u").stdout.strip() == "20003", 60), "re-onboarded alice")
        self.assertEqual(self.ssh(p1, "alice", "alice", "ls -A ~ | grep -c marker; true").stdout.strip(), "0", "old home must not be reused")
        # fail closed when the API stays unreachable
        os.unlink(os.path.join(self.fx, "secrets.json"))
        sh("docker", "rm", "-f", self.id + "-c1"); self.containers.remove(self.id + "-c1")
        self.write_secrets({"bob": 20002})
        p3 = self.start(self.id + "-v3", self.id + "-c3", ["HOSS_FAILCLOSED_AFTER=6"])
        self.assertTrue(self.wait_port(p3))
        self.assertEqual(self.ssh(p3, "bob", "bob", "id -u").stdout.strip(), "20002")
        os.unlink(os.path.join(self.fx, "secrets.json"))
        self.assertTrue(self.wait_until(lambda: self.ssh(p3, "bob", "bob", "id").returncode != 0, 30), "must fail closed")

    def test_image_has_no_secrets_or_host_keys(self):
        r = sh("docker", "run", "--rm", "--entrypoint", "sh", self.image, "-c",
               "ls /etc/ssh/ssh_host_* 2>/dev/null; find / -xdev \\( -name 'kubeconfig' -o -name 'k3s.yaml' -o -name 'id_*' \\) 2>/dev/null; ls /usr/local/bin")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("ssh_host", r.stdout); self.assertNotIn("k3s.yaml", r.stdout); self.assertNotIn("id_", r.stdout)
        for t in ("kubectl", "hhfctl"):
            self.assertIn(t, r.stdout)


class HostKeyHelper(unittest.TestCase):
    """Docker-free coverage of the host-key parsing/wait helper (runs in the default suite)."""

    def test_parse_hostkey(self):
        p = Runtime.parse_hostkey
        self.assertEqual(p("# 127.0.0.1:22 SSH-2.0-OpenSSH\n[127.0.0.1]:2200 ssh-ed25519 AAAAKEY\n"), "AAAAKEY")
        for empty in ("", "\n", "# only a comment\n", "host ssh-rsa AAAA\n", "short line\n"):
            self.assertIsNone(p(empty), empty)

    def test_hostkey_times_out_with_sanitized_error_instead_of_indexing(self):
        from unittest import mock
        t = Runtime("test_runtime")
        empty = subprocess.CompletedProcess([], 1, stdout="", stderr="")
        with mock.patch(__name__ + ".sh", return_value=empty), mock.patch(__name__ + ".time.sleep"):
            with mock.patch.object(Runtime, "diag", return_value="sshd: drop"):
                with self.assertRaises(AssertionError) as cm:
                    t.hostkey(2200, "c", timeout=0.05)
        self.assertIn("no SSH host key", str(cm.exception))
        self.assertIn("sshd: drop", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
