"""#83 jumpbox against a REAL k3s (rancher/k3s in a privileged Docker container; local/CI-less opt-in).

HOSS_JUMPBOX_K3S=1 (needs docker, sudo -n, ssh, kubectl). Runs the real host agent (`hoss-jumpbox`, via a wrapper that
execs `k3s kubectl` inside the container), the real jumpbox image with the real manifests, hostPort 22, RBAC, TokenRequest
tokens, the audit policy and NetworkPolicy. A `docker restart` of the k3s container stands in for a reboot.
Harness note: /tmp is bind-mounted so kubectl (run inside the container) sees the agent's temp files.
Harness note: in the rancher/k3s v1.37.3 image `k3s kubectl ...` fails ("unknown command kubectl"), while the `kubectl` symlink
works, so the wrapper that stands in for `/var/lib/hoss/bin/k3s kubectl` calls the symlink. The appliance's release binary
is exercised with `k3s kubectl` by the #82 QEMU evidence.
It is NOT the Flatcar/QEMU acceptance: no installer, no Ignition, no real reboot, no offline boot. Resources: one
privileged container + one image, all named hossjb-k3s-<pid>*, removed on exit. Test-only base image is not digest pinned.
"""
import os
import shutil
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
JB = os.path.join(os.path.dirname(HERE), "jumpbox")
ON = os.environ.get("HOSS_JUMPBOX_K3S") == "1" and all(shutil.which(t) for t in ("docker", "ssh", "ssh-keygen", "kubectl", "sudo"))
K3S_IMAGE = os.environ.get("HOSS_K3S_IMAGE", "rancher/k3s:v1.37.3-k3s1")
BASE = os.environ.get("HOSS_JUMPBOX_TEST_BASE", "alpine:3.20")


def sh(*a, timeout=120, **kw):
    return subprocess.run(a, capture_output=True, text=True, timeout=timeout, **kw)


@unittest.skipUnless(ON, "set HOSS_JUMPBOX_K3S=1 (needs docker, sudo -n, ssh, kubectl)")
class K3s(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = f"hossjb-k3s-{os.getpid()}"
        cls.keeper = cls.id + "-keeper"     # all fixture names keep the hossjb-* prefix the workflow cleanup sweeps
        cls.home_vol = cls.id + "-home"
        cls.tmp = tempfile.mkdtemp(prefix="hossjb-k3s-")
        ctx = os.path.join(cls.tmp, "ctx"); os.makedirs(os.path.join(ctx, "tools"))
        for f in ("Containerfile", "sshd_config", "entrypoint.sh", "hoss-session", "sshd_config.backend", "hoss-backend-entry"):
            shutil.copy(os.path.join(JB, "image", f), ctx)
        shutil.copy(shutil.which("kubectl"), os.path.join(ctx, "tools", "kubectl"))   # glibc build: test layer adds gcompat
        open(os.path.join(ctx, "tools", "hhfctl"), "w").write("#!/bin/sh\necho hhfctl-stub\n")
        cf = open(os.path.join(ctx, "Containerfile")).read().replace("ENTRYPOINT", "RUN apk add --no-cache gcompat libstdc++ netcat-openbsd\nENTRYPOINT")
        open(os.path.join(ctx, "Containerfile"), "w").write(cf)
        r = sh("docker", "build", "-q", "--build-arg", f"BASE_IMAGE={BASE}", "-f", os.path.join(ctx, "Containerfile"), "-t", "localhost/hoss-jumpbox:appliance", ctx, timeout=400)
        assert r.returncode == 0, r.stderr[-600:]
        cls.tar = os.path.join(cls.tmp, "jb.tar")
        assert sh("docker", "save", "localhost/hoss-jumpbox:appliance", "-o", cls.tar, timeout=200).returncode == 0
        cls.keys = {}
        for n in ("alice", "bob"):
            p = os.path.join(cls.tmp, n); sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", n, "-f", p)
            cls.keys[n] = p
        cls.state = os.path.join(cls.tmp, "state"); os.makedirs(cls.state)
        wrap = os.path.join(cls.tmp, "k3s-wrap")
        open(wrap, "w").write(f"#!/bin/sh\nshift; exec docker exec -i {cls.id} kubectl \"$@\"\n"); os.chmod(wrap, 0o755)
        cls.wrap = wrap
        # Stand-in for /opt/bin/hoss-jumpbox-home.sh `ensure`/`purge` (the real loop-image tool is covered by the installer and
        # QEMU acceptance): runs inside the k3s container, binds a bounded tmpfs at mnt/<name>.<uid> (or a fresh bounded tmpfs).
        ht = os.path.join(cls.tmp, "home-tool")
        d = "/var/lib/hoss/jumpbox-home"
        open(ht, "w").write(
            '#!/bin/sh\n[ "$1" = ensure ] || exit 0\nid="$2.$3"\n'
            f'exec docker exec -i {cls.id} sh -c "mkdir -p {d}/mnt/$id && (mountpoint -q {d}/mnt/$id || '
            f'if [ -d {d}/store/$id ]; then mount --bind {d}/store/$id {d}/mnt/$id; '
            f'else mount -t tmpfs -o size=8m,nr_inodes=512,mode=0755 tmpfs {d}/mnt/$id; fi)"\n')
        os.chmod(ht, 0o755)
        cls.hometool = ht
        cls.containers = []

    @classmethod
    def tearDownClass(cls):
        if os.environ.get("HOSS_K3S_KEEP") == "1":   # debugging only: leaves the container for inspection
            return
        sh("docker", "rm", "-f", "-v", cls.id)
        sh("docker", "rm", "-f", "-v", cls.keeper)
        sh("docker", "volume", "rm", "-f", cls.home_vol, cls.id + "-slot-alice", cls.id + "-slot-bob")
        sh("docker", "rmi", "-f", "localhost/hoss-jumpbox:appliance")
        sh("sudo", "-n", "rm", "-rf", cls.tmp)

    def agent(self, *a, timeout=300):
        env = dict(HOSS_JUMPBOX_HOME_TOOL=self.hometool, HOSS_K3S=self.wrap,HOSS_JUMPBOX_STATE=os.path.join(self.state, "jumpbox"), HOSS_JUMPBOX_ASSETS=os.path.join(JB, "host"),
                   KUBECONFIG="/unused", HOSS_API_WAIT="240")
        return sh("sudo", "-n", "env", *[f"{k}={v}" for k, v in env.items()], "bash", os.path.join(JB, "host", "hoss-jumpbox"), *a, timeout=timeout)

    def kc(self, *a, timeout=60):
        return sh("docker", "exec", self.id, "kubectl", *a, timeout=timeout)

    def ssh(self, ip, user, *cmd, timeout=40):
        return sh("ssh", "-i", self.keys.get(user, self.keys["alice"]), "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                  "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8", f"{user}@{ip}", *cmd, timeout=timeout)

    def wait(self, fn, timeout, step=3):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if fn():
                    return True
            except subprocess.TimeoutExpired:
                pass
            time.sleep(step)
        return False

    def ip(self):
        return sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", self.id).stdout.strip()

    def ready_pod(self):
        return "true" in self.kc("get", "pod", "-n", "hoss-jumpbox", "-l", "app=jumpbox", "-o", "jsonpath={.items[*].status.containerStatuses[*].ready}").stdout

    def test_k3s(self):
        # install-time state exactly as the installer lays it out: public keys + uids only
        ops = os.path.join(self.state, "jumpbox", "operators")
        for i, n in enumerate(("alice", "bob")):
            os.makedirs(os.path.join(ops, n))
            open(os.path.join(ops, n, "authorized_keys"), "w").write(open(self.keys[n] + ".pub").read())
            open(os.path.join(ops, n, "uid"), "w").write(str(20001 + i) + "\n")
        open(os.path.join(self.state, "jumpbox", "next-uid"), "w").write("20003\n")
        audit = os.path.join(JB, "host", "audit-policy.yaml")
        # Stands in for the host's loop-mounted fixed-size home filesystem (block + inode limited, distinct device). It must
        # SURVIVE the k3s stop/start below, which a per-container --tmpfs does not: so it is a task-owned size/inode-limited tmpfs
        # volume held by a minimal keeper container (already-pinned K3S_IMAGE) that exists only for this test.
        r = sh("docker", "volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
               "--opt", "o=size=64m,nr_inodes=4096,mode=0755", self.home_vol)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Per-operator slot stand-ins: one tiny size/inode-limited tmpfs volume per identity (distinct superblock = distinct device),
        # also held by the keeper so it survives the restart; the host-tool stand-in below bind-mounts it at mnt/<name>.<uid>.
        slot_mounts, keeper_slot_mounts = [], []
        for sid in ("alice.20001", "bob.20002"):
            vol = f"{self.id}-slot-{sid.split('.')[0]}"
            r = sh("docker", "volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
                   "--opt", "o=size=8m,nr_inodes=512,mode=0755", vol)
            self.assertEqual(r.returncode, 0, r.stderr)
            slot_mounts += ["-v", f"{vol}:/var/lib/hoss/jumpbox-home/store/{sid}"]
            keeper_slot_mounts += ["-v", f"{vol}:/keep-{sid}"]
        r = sh("docker", "run", "-d", "--name", self.keeper, "--entrypoint", "/bin/sleep", "-v", f"{self.home_vol}:/keep", *keeper_slot_mounts, K3S_IMAGE, "3600")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = sh("docker", "run", "-d", "--name", self.id, "--privileged", "--tmpfs", "/run", "--tmpfs", "/var/run",
               "-v", f"{self.home_vol}:/var/lib/hoss/jumpbox-home/mnt", *slot_mounts, "-v", "/tmp:/tmp",
               "-v", f"{self.tar}:/var/lib/rancher/k3s/agent/images/jb.tar:ro", "-v", f"{audit}:/etc/hoss/audit-policy.yaml:ro",
               K3S_IMAGE, "server", "--disable=servicelb", "--disable=traefik", "--disable=metrics-server",
               "--kube-apiserver-arg=audit-policy-file=/etc/hoss/audit-policy.yaml", "--kube-apiserver-arg=audit-log-path=/var/log/hoss-audit.log")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.wait(lambda: "Ready" in self.kc("get", "nodes").stdout, 240), sh("docker", "logs", "--tail", "30", self.id).stderr[-1500:])
        # mounts the host makes under the home volume must reach the pod (the manifest uses mountPropagation: HostToContainer)
        r = sh("docker", "exec", self.id, "mount", "--make-rshared", "/var/lib/hoss/jumpbox-home/mnt")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.agent("reconcile")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.wait(self.ready_pod, 240), self.kc("describe", "pod", "-n", "hoss-jumpbox").stdout[-2000:])
        ip = self.ip()
        self.assertTrue(self.wait(lambda: self.ssh(ip, "alice", "true").returncode == 0, 90), "ssh to hostPort 22 did not come up")
        # J1: login, contexts, hoss get nodes
        r = self.ssh(ip, "alice", "id -u; kubectl config get-contexts -o name; kubectl --context hoss get nodes --no-headers")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split("\n")[:2], ["20001", "hoss"]); self.assertIn("Ready", r.stdout)
        # J1b: homes are on a different, size/inode-bounded filesystem than the control state (/data)
        r = self.ssh(ip, "alice", "echo $(stat -c %d /data/home) $(stat -c %d /data); df -k /data/home | tail -n 1")
        self.assertEqual(r.returncode, 0, r.stderr)
        d_home, d_data = r.stdout.split("\n")[0].split()
        self.assertNotEqual(d_home, d_data, "home shares a filesystem with the control state")
        self.assertIn("65536", r.stdout, "home filesystem must show the configured (bounded) size")
        # J1c: per-operator quota isolation: each home is its OWN bounded filesystem (distinct device, 8 MiB / 512 inodes here)
        r = self.ssh(ip, "alice", "echo $(stat -c %d /data/home) $(stat -c %d /data/home/alice.20001) $(stat -c %d /data/home/bob.20002); "
                                  "df -k /data/home/alice.20001 | tail -n 1; df -i /data/home/alice.20001 | tail -n 1")
        self.assertEqual(r.returncode, 0, r.stderr)
        d_par, d_a, d_b = r.stdout.split("\n")[0].split()
        self.assertEqual(len({d_par, d_a, d_b}), 3, "per-operator homes must be distinct filesystems")
        self.assertIn("8192", r.stdout, "alice's home must show her own bounded size")
        self.assertIn("512", r.stdout, "alice's home must show her own inode limit")
        r = self.ssh(ip, "alice", "touch /data/home/bob.20002/x 2>&1; echo rc=$?")   # cannot even write into bob's home
        self.assertNotIn("rc=0", r.stdout)
        r = self.ssh(ip, "alice", "cat /data/identities /data/hostkeys/ssh_host_ed25519_key >/dev/null 2>&1; echo rc=$?")   # control state unreadable
        self.assertNotIn("rc=0", r.stdout)
        # J2: distinct identities; RBAC denies everything but nodes; J3 negatives
        wa = self.ssh(ip, "alice", "kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}'").stdout.strip()
        wb = self.ssh(ip, "bob", "kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}'").stdout.strip()
        self.assertEqual((wa, wb), ("system:serviceaccount:hoss-jumpbox:op-alice", "system:serviceaccount:hoss-jumpbox:op-bob"))
        for denied in ("get secrets -A", "get pods -A", "create namespace evil", "delete node --all", "get clusterrolebindings",
                       "get secret -n hoss-jumpbox"):
            r = self.ssh(ip, "alice", f"kubectl --context hoss {denied}")
            self.assertNotEqual(r.returncode, 0, denied); self.assertIn("Forbidden", r.stderr, denied)
        r = self.ssh(ip, "alice", "kubectl --kubeconfig /dev/null --server https://kubernetes.default.svc --certificate-authority /run/hoss/creds/alice/ca.crt --token=wrong get nodes")
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue("Unauthorized" in r.stderr or "must be logged in" in r.stderr, r.stderr[-300:])
        r = self.ssh(ip, "bob", "cat /run/hoss/creds/alice/token; cat /data/home/alice.*/.kube/config; cat /var/run/jumpbox-api/token; ls /var/run/secrets 2>&1")
        self.assertNotIn("eyJ", r.stdout)
        # J4: egress limited (external address and the node's kubelet port are unreachable)
        r = self.ssh(ip, "alice", "nc -z -w 4 1.1.1.1 443; echo ext=$?; nc -z -w 4 %s 10250; echo kubelet=$?" % ip)
        self.assertIn("ext=1", r.stdout); self.assertIn("kubelet=1", r.stdout)
        # audit attribution
        a = self.kc("exec", "x") if False else sh("docker", "exec", self.id, "sh", "-c", "grep -c 'system:serviceaccount:hoss-jumpbox:op-alice' /var/log/hoss-audit.log")
        self.assertGreater(int(a.stdout.strip() or 0), 0, "operator requests must appear in the audit log with their identity")
        denied_logged = sh("docker", "exec", self.id, "sh", "-c", "grep 'op-alice' /var/log/hoss-audit.log | grep -c '\"code\":403'")
        self.assertGreater(int(denied_logged.stdout.strip() or 0), 0)
        # state before 'reboot'
        self.ssh(ip, "alice", "echo kept > ~/marker")
        hk = sh("ssh-keyscan", "-t", "ed25519", ip).stdout.split()[-1]
        tok_alice = self.ssh(ip, "alice", "cat /run/hoss/creds/alice/token").stdout.strip()
        self.assertTrue(tok_alice)
        # 'reboot' (container restart: same k3s data, new pod sandbox processes)
        sh("docker", "restart", "-t", "10", self.id, timeout=120)
        self.assertTrue(self.wait(lambda: "Ready" in self.kc("get", "nodes").stdout, 240))
        self.assertTrue(self.wait(self.ready_pod, 240))
        ip = self.ip()
        self.assertTrue(self.wait(lambda: self.ssh(ip, "alice", "true").returncode == 0, 120))
        r = self.ssh(ip, "alice", "cat ~/marker; kubectl --context hoss get nodes --no-headers")
        self.assertEqual(r.stdout.split("\n")[0], "kept"); self.assertIn("Ready", r.stdout)
        self.assertEqual(sh("ssh-keyscan", "-t", "ed25519", ip).stdout.split()[-1], hk, "host key must survive reboot")
        # J5: revoke alice (the jumpbox cannot reach the old token; the API refuses it)
        live = subprocess.Popen(["ssh", "-i", self.keys["alice"], "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                                 "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", f"alice@{ip}", "sleep 300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2); self.assertIsNone(live.poll())
        r = self.agent("remove", "alice"); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.wait(lambda: live.poll() is not None, 30, 1), "live session not killed")
        self.assertNotEqual(self.ssh(ip, "alice", "true").returncode, 0)
        old = sh("docker", "exec", self.id, "kubectl", "--kubeconfig", "/dev/null", "--server", "https://127.0.0.1:6443",
                 "--insecure-skip-tls-verify", "--token", tok_alice, "get", "nodes")
        self.assertTrue("Forbidden" in old.stderr or "Unauthorized" in old.stderr, old.stderr)
        self.assertTrue(self.wait(lambda: (lambda e: "Unauthorized" in e or "must be logged in" in e)(sh("docker", "exec", self.id, "kubectl", "--kubeconfig", "/dev/null", "--server", "https://127.0.0.1:6443",
                                                              "--insecure-skip-tls-verify", "--token", tok_alice, "get", "nodes").stderr), 60, 2), "revoked token must become Unauthorized")
        # contract: the removal restarts the jumpbox container (all sessions drop); bob reconnects once it is back and still authorized
        self.assertTrue(self.wait(lambda: self.ssh(ip, "bob", "true").returncode == 0, 90, 2), "authorized operator must reconnect after the restart")
        r = self.ssh(ip, "bob", "kubectl --context hoss get nodes --no-headers")
        self.assertIn("Ready", r.stdout)
        # onboarding without rebuild
        open(os.path.join(self.tmp, "alice2.pub"), "w").write(open(self.keys["alice"] + ".pub").read())
        r = self.agent("add", "alice", os.path.join(self.tmp, "alice2.pub")); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.wait(lambda: self.ssh(ip, "alice", "kubectl --context hoss get nodes --no-headers").returncode == 0, 40, 2), "re-onboarded operator")


if __name__ == "__main__":
    unittest.main()


class HomeFixtureWiring(unittest.TestCase):
    """Always runs (no docker): the home-filesystem fixture must outlive a k3s restart and be fully cleaned up."""

    @staticmethod
    def fixture_src(*fns):
        # Only the fixture code itself: the whole module also contains these assertions' own string literals,
        # which would make assertNotIn match itself (and assertIn pass vacuously).
        import inspect
        return "\n".join(inspect.getsource(f) for f in fns)

    def test_home_is_bounded_volume_held_by_keeper_not_container_tmpfs(self):
        s = self.fixture_src(K3s.test_k3s)
        self.assertNotIn('"--tmpfs", "/var/lib/hoss/jumpbox-home', s)
        for frag in ("type=tmpfs", "size=64m,nr_inodes=4096", "self.keeper", "K3S_IMAGE, \"3600\"",
                     "{self.home_vol}:/var/lib/hoss/jumpbox-home/mnt"):
            self.assertIn(frag, s)
        self.assertLess(s.index('"volume", "create"'), s.index('"--name", self.keeper'))
        self.assertLess(s.index('"--name", self.keeper'), s.index('"--name", self.id'))

    def test_cleanup_removes_keeper_and_volume_with_hossjb_names(self):
        s = self.fixture_src(K3s.setUpClass, K3s.tearDownClass)
        self.assertIn('cls.id + "-keeper"', s)
        self.assertIn('cls.id + "-home"', s)
        self.assertIn('"rm", "-f", "-v", cls.keeper', s)
        self.assertIn('"volume", "rm", "-f", cls.home_vol', s)
