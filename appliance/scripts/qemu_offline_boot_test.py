#!/usr/bin/env python3
"""Offline QEMU boot/install/reboot gate for the HOSS appliance ISO (#82; ADR §10 T3-T8).

Drives QEMU over a serial socket. Guest egress is blocked (`-netdev user,restrict=on`).
Writes sanitized logs + a JSON evidence summary to --out. No secret is written to disk
outside a private temp dir: the console password is random per run and redacted from logs.

Usage: qemu_offline_boot_test.py --iso hoss.iso --out evidence/ [--tests full|install-negatives|two-vm]
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

OVMF_CODE = next((p for p in ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_CODE.fd") if os.path.exists(p)), None)
OVMF_VARS = next((p for p in ("/usr/share/OVMF/OVMF_VARS_4M.fd", "/usr/share/OVMF/OVMF_VARS.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd") if os.path.exists(p)), None)
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\r")


def sh(*a, **k):
    return subprocess.run(a, check=True, capture_output=True, text=True, **k).stdout


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


class VM:
    def __init__(self, name, workdir, disk, iso=None, seed=None, mem=8192, cpus=4, vars_fd=None, kvm=True):
        self.name, self.dir = name, workdir
        self.sock_path = os.path.join(workdir, f"{name}.sock")
        self.logfile = os.path.join(workdir, f"{name}.serial.log")
        self.buf = b""
        self.args = ["qemu-system-x86_64", "-machine", "q35" + (",accel=kvm" if kvm else ""), "-cpu", "host" if kvm else "max",
                     "-smp", str(cpus), "-m", str(mem), "-display", "none", "-no-reboot",
                     "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
                     "-drive", f"if=pflash,format=raw,file={vars_fd}",
                     "-drive", f"file={disk},if=virtio,format=qcow2",
                     "-netdev", "user,id=n0,restrict=on", "-device", "virtio-net-pci,netdev=n0",
                     "-chardev", f"socket,id=ser,path={self.sock_path},server=on,wait=off,logfile={self.logfile}",
                     "-serial", "chardev:ser"]
        if iso:
            self.args += ["-drive", f"file={iso},media=cdrom,readonly=on,if=none,id=cd0", "-device", "ide-cd,drive=cd0,bootindex=0"]
        if seed:
            self.args += ["-device", "qemu-xhci", "-drive", f"file={seed},format=raw,if=none,id=seed", "-device", "usb-storage,drive=seed"]
        self.proc = None
        self.peak_rss_kib = 0

    def start(self):
        self.proc = subprocess.Popen(self.args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            if os.path.exists(self.sock_path):
                break
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.name}: qemu failed to start: " + self.proc.stderr.read().decode(errors="replace")[-400:])
            time.sleep(0.1)
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(self.sock_path)
        self.s.setblocking(False)
        self.t0 = time.time()

    def _pump(self, timeout):
        import select
        r, _, _ = select.select([self.s], [], [], timeout)
        if r:
            d = self.s.recv(65536)
            if d:
                self.buf += ANSI.sub(b"", d)
        self._rss()

    def _rss(self):
        try:
            with open(f"/proc/{self.proc.pid}/status") as f:
                for l in f:
                    if l.startswith("VmHWM"):
                        self.peak_rss_kib = max(self.peak_rss_kib, int(l.split()[1]))
        except OSError:
            pass

    def expect(self, pattern, timeout, desc=""):
        rx = re.compile(pattern.encode() if isinstance(pattern, str) else pattern)
        end = time.time() + timeout
        while time.time() < end:
            m = rx.search(self.buf)
            if m:
                out = self.buf[:m.end()]
                self.buf = self.buf[m.end():]
                return out.decode(errors="replace")
            if self.proc.poll() is not None:
                self._pump(0.2)
                m = rx.search(self.buf)
                if m:
                    out = self.buf[:m.end()]; self.buf = self.buf[m.end():]
                    return out.decode(errors="replace")
                raise RuntimeError(f"{self.name}: qemu exited while waiting for {desc or pattern!r}")
            self._pump(0.5)
        raise TimeoutError(f"{self.name}: timeout {timeout}s waiting for {desc or pattern!r}")

    def send(self, line):
        self.s.setblocking(True)
        self.s.sendall(line.encode() + b"\n")
        self.s.setblocking(False)

    def run(self, cmd, timeout=60):
        """Run a shell command at the root prompt; returns its output (without echo/prompt)."""
        tag = secrets.token_hex(4)
        self.send(f"{cmd}; echo __END{tag}__$?")
        out = self.expect(rf"__END{tag}__\d+\s", timeout, f"command {cmd[:40]!r}")
        m = re.search(rf"__END{tag}__(\d+)", out)
        body = out.split(f"echo __END{tag}__$?", 1)[-1]
        body = re.sub(rf"__END{tag}__\d+\s*$", "", body).strip()
        return int(m.group(1)), body

    def wait_exit(self, timeout):
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"{self.name}: qemu did not exit within {timeout}s")
        self._rss()

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()


class Lab:
    def __init__(self, iso, out, kvm=True, disk_gib=60, mem=8192):
        self.iso, self.out, self.kvm, self.disk_gib, self.mem = iso, out, kvm, disk_gib, mem
        self.tmp = tempfile.mkdtemp(prefix="hoss-qemu-")
        os.chmod(self.tmp, 0o700)
        self.secrets_ = []   # strings to redact from logs
        self.ev = {"steps": []}
        os.makedirs(out, exist_ok=True)

    def step(self, name, ok, **kw):
        rec = {"step": name, "ok": bool(ok), **kw}
        self.ev["steps"].append(rec)
        print(("PASS " if ok else "FAIL ") + name + (" " + json.dumps(kw) if kw else ""), flush=True)
        if not ok:
            raise AssertionError(name)

    def make_seed(self, name, hostname=None, password=None, tamper=None):
        pw = password or secrets.token_urlsafe(18)
        self.secrets_.append(pw)
        h = sh("openssl", "passwd", "-6", pw).strip()
        self.secrets_.append(h)
        key = os.path.join(self.tmp, f"{name}.key")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key, "-C", f"test-{name}")
        pub = open(key + ".pub").read().strip()
        body = f"admin:\n  password_hash: \"{h}\"\n  ssh_authorized_keys:\n    - \"{pub}\"\n"
        if hostname:
            body += f"hostname: {hostname}\n"
        p = os.path.join(self.tmp, f"{name}.seed.yaml")
        open(p, "w").write(body)
        digest = sha256(p)
        if tamper in ("hash", "plant"):          # same keys, different password hash (ADR T3b iii)
            h2 = sh("openssl", "passwd", "-6", "other-" + pw).strip()
            self.secrets_.append(h2)
            open(p, "w").write(body.replace(h, h2))
        elif tamper == "newline":     # one trailing byte (T3b v)
            open(p, "a").write("\n")
        img = os.path.join(self.tmp, f"{name}.seed.img")
        with open(img, "wb") as f:
            f.truncate(4 * 1024 * 1024)
        sh("mkfs.vfat", "-n", "HOSS-SEED", img)
        sh("mcopy", "-i", img, p, "::seed.yaml")
        if tamper == "plant":   # T3b vi: altered seed + planted seed.yaml.sha256 holding the altered digest
            q = os.path.join(self.tmp, "seed.yaml.sha256")
            open(q, "w").write(sha256(p) + "\n")
            sh("mcopy", "-i", img, q, "::seed.yaml.sha256")
        os.unlink(p)
        return {"img": img, "digest": digest, "password": pw}

    def new_disk(self, name):
        d = os.path.join(self.tmp, f"{name}.qcow2")
        sh("qemu-img", "create", "-q", "-f", "qcow2", d, f"{self.disk_gib}G")
        v = os.path.join(self.tmp, f"{name}.vars.fd")
        shutil.copyfile(OVMF_VARS, v)
        return d, v

    def vm(self, name, disk, vars_fd, **kw):
        return VM(name, self.tmp, disk, vars_fd=vars_fd, kvm=self.kvm, mem=self.mem, **kw)

    def disk_hash(self, disk):
        # logical content hash of a qcow2 (convert to raw stream)
        p = subprocess.Popen(["qemu-img", "convert", "-O", "raw", disk, "/dev/stdout"], stdout=subprocess.PIPE)
        h = hashlib.sha256()
        for c in iter(lambda: p.stdout.read(1 << 22), b""):
            h.update(c)
        p.wait()
        return h.hexdigest()

    def save_log(self, vm):
        data = open(vm.logfile, "rb").read()
        data = ANSI.sub(b"", data)
        for s in self.secrets_:
            data = data.replace(s.encode(), b"<REDACTED>")
        data = re.sub(rb"\$6\$[A-Za-z0-9./$]+", b"<REDACTED-HASH>", data)
        dst = os.path.join(self.out, f"{vm.name}.serial.sanitized.log")
        open(dst, "wb").write(data)
        return dst

    def finish(self):
        self.ev["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        json.dump(self.ev, open(os.path.join(self.out, "evidence.json"), "w"), indent=1)
        shutil.rmtree(self.tmp, ignore_errors=True)


def install(lab, name, seed, disk, vars_fd, digest=None, expect="COMPLETE", timeout=900):
    vm = lab.vm(name, disk, vars_fd, iso=lab.iso, seed=seed["img"] if seed else None)
    vm.start()
    t0 = time.time()
    try:
        if seed is None:
            out = vm.expect(r"HOSS-INSTALL: REFUSED: [^\n]*", 600, "refusal")
            return vm, out, time.time() - t0
        vm.expect(r"EXPECTED-SEED-SHA256> ", 600, "digest prompt")
        vm.send(digest if digest is not None else seed["digest"])
        if expect == "COMPLETE":
            vm.expect(r"HOSS-INSTALL: COMPLETE", timeout, "install complete")
            vm.wait_exit(600)
            return vm, "", time.time() - t0
        out = vm.expect(r"HOSS-INSTALL: REFUSED: [^\n]*", 300, "refusal")
        return vm, out, time.time() - t0
    except Exception:
        lab.save_log(vm)
        vm.kill()
        raise


def boot_installed(lab, name, disk, vars_fd, password):
    vm = lab.vm(name, disk, vars_fd)
    vm.start()
    t0 = time.time()
    vm.expect(r"login: ", 600, "login prompt")
    t_login = time.time() - t0
    vm.send("root")
    vm.expect(r"[Pp]assword: ", 30)
    vm.send(password)
    vm.expect(r"[#\$] ", 60, "root shell")
    return vm, t_login


def wait_ready(vm, timeout=600):
    t0 = time.time()
    while time.time() - t0 < timeout:
        rc, out = vm.run("/var/lib/hoss/bin/k3s kubectl get nodes --no-headers 2>&1", 60)
        if rc == 0 and re.search(r"\sReady\s", out):
            return time.time() - t0, out
        time.sleep(10)
    raise TimeoutError("node did not become Ready")


def identity(vm):
    _, mid = vm.run("cat /etc/machine-id")
    _, iid = vm.run("cat /var/lib/hoss/instance-id")
    _, uid = vm.run("/var/lib/hoss/bin/k3s kubectl get nodes -o jsonpath='{.items[0].metadata.uid}'")
    _, ca = vm.run("sha256sum /var/lib/hoss/k3s/server/tls/server-ca.crt | cut -d' ' -f1")
    _, host = vm.run("hostname")
    return {"machine_id": mid.split()[-1], "instance_id": iid.split()[-1], "node_uid": uid.split()[-1], "cluster_ca_sha256": ca.split()[-1], "hostname": host.split()[-1]}


def verify_node(lab, vm, tag):
    t, out = wait_ready(vm)
    lab.step(f"{tag}: node Ready", True, seconds=round(t, 1))
    rc, active = vm.run("systemctl is-active hoss-k3s")
    lab.step(f"{tag}: hoss-k3s active", active.split()[-1] == "active")
    rc, pods = vm.run("/var/lib/hoss/bin/k3s kubectl get pods -A --no-headers", 60)
    bad = [l for l in pods.splitlines() if l.split() and l.split()[3] not in ("Running", "Completed") if len(l.split()) > 3]
    lab.step(f"{tag}: system pods Running/Completed", not bad, pods=len(pods.splitlines()), not_ready=len(bad))
    rc, _ = vm.run("curl -sS -m 8 -o /dev/null https://1.1.1.1/ ; test $? -ne 0")
    lab.step(f"{tag}: guest egress blocked", rc == 0)
    rc, _ = vm.run("/var/lib/hoss/bin/k3s crictl images 2>/dev/null | grep -q rancher")  # images came from the ISO payload
    lab.step(f"{tag}: images imported from airgap tarball", rc == 0)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--no-kvm", action="store_true", help="TCG; only for smoke, far too slow for k3s Ready")
    ap.add_argument("--tests", default="full", choices=["full", "negatives", "quick-install"])
    ap.add_argument("--disk-gib", type=int, default=60)
    ap.add_argument("--mem", type=int, default=8192)
    a = ap.parse_args()
    if not OVMF_CODE:
        sys.exit("OVMF not found")
    lab = Lab(a.iso, a.out, kvm=not a.no_kvm, disk_gib=a.disk_gib, mem=a.mem)
    lab.ev.update({"iso": os.path.basename(a.iso), "iso_sha256": sha256(a.iso), "qemu": sh("qemu-system-x86_64", "--version").splitlines()[0],
                   "host_kernel": os.uname().release, "netdev": "user,restrict=on (guest egress blocked)", "mem_mib": a.mem, "disk_gib": a.disk_gib})
    try:
        if a.tests in ("full", "negatives"):
            # T3: no seed -> refuse, disk untouched
            disk, v = lab.new_disk("neg-noseed")
            before = lab.disk_hash(disk)
            vm, out, t = install(lab, "neg-noseed", None, disk, v)
            vm.kill(); lab.save_log(vm)
            lab.step("T3 no seed: installer refuses", "no seed volume" in out, reason=out.strip()[:120])
            lab.step("T3 no seed: target disk unmodified", lab.disk_hash(disk) == before)
            # T3b: wrong digest, altered password hash (same keys), trailing byte, planted .sha256
            for label, kw, dig in (("wrong-digest", {}, "0" * 64), ("altered-hash", {"tamper": "hash"}, None),
                                   ("trailing-newline", {"tamper": "newline"}, None), ("planted-digest-file", {"tamper": "plant"}, None)):
                disk, v = lab.new_disk(f"neg-{label}")
                before = lab.disk_hash(disk)
                seed = lab.make_seed(label, **kw)
                vm, out, t = install(lab, f"neg-{label}", seed, disk, v, digest=dig, expect="REFUSED")
                vm.kill(); lab.save_log(vm)
                lab.step(f"T3b {label}: refused before any write", "digest mismatch" in out, reason=out.strip()[:100])
                lab.step(f"T3b {label}: target disk unmodified", lab.disk_hash(disk) == before)
        if a.tests == "negatives":
            return finish_ok(lab)
        # T4 install + T5..T7 for VM A and an independent VM B
        ids = {}
        for name in ("vmA", "vmB"):
            disk, v = lab.new_disk(name)
            seed = lab.make_seed(name)
            vm, _, t_inst = install(lab, f"{name}-install", seed, disk, v)
            lab.save_log(vm)
            lab.step(f"T4 {name}: installer completed and powered off", True, seconds=round(t_inst, 1), peak_qemu_rss_mib=vm.peak_rss_kib // 1024)
            # boot from disk, WITHOUT iso and WITHOUT seed (T7)
            vm, t_login = boot_installed(lab, f"{name}-boot1", disk, v, seed["password"])
            lab.step(f"T7 {name}: boots without seed/ISO, root console login", True, seconds_to_login=round(t_login, 1))
            verify_node(lab, vm, f"T5 {name}")
            ids[name] = identity(vm)
            vm.run("echo marker-$RANDOM > /var/lib/hoss/marker; cat /var/lib/hoss/marker > /var/lib/hoss/marker.ref; /var/lib/hoss/bin/k3s kubectl create configmap hoss-marker --from-literal=a=b")
            vm.run("grep -rl '" + seed["password"] + "' /var/lib/hoss/instance-id /etc/hostname 2>/dev/null | wc -l")
            if a.tests == "quick-install":
                vm.kill(); lab.save_log(vm); continue
            # T6: soft reboot, then hard power-off
            vm.send("reboot")
            vm.proc.wait(timeout=120)  # -no-reboot makes qemu exit on guest reboot
            lab.save_log(vm)
            vm, t_login = boot_installed(lab, f"{name}-boot2", disk, v, seed["password"])
            t, _ = wait_ready(vm)
            lab.step(f"T6 {name}: Ready after reboot", True, seconds=round(t, 1))
            lab.step(f"T6 {name}: state + object survived", vm.run("cmp /var/lib/hoss/marker /var/lib/hoss/marker.ref && /var/lib/hoss/bin/k3s kubectl get configmap hoss-marker")[0] == 0)
            lab.step(f"T6 {name}: same identity after reboot", identity(vm) == ids[name])
            vm.kill(); lab.save_log(vm)
            vm, t_login = boot_installed(lab, f"{name}-boot3", disk, v, seed["password"])  # hard power-off == kill above
            t, _ = wait_ready(vm)
            lab.step(f"T6 {name}: Ready after hard power-off", True, seconds=round(t, 1))
            lab.step(f"T6 {name}: same identity after power-off", identity(vm) == ids[name])
            rc, _ = vm.run("systemctl --failed --no-legend | grep -q . ; test $? -ne 0")
            lab.step(f"T6 {name}: no failed units", rc == 0)
            vm.kill(); lab.save_log(vm)
        a_, b_ = ids["vmA"], ids["vmB"]
        for k in a_:
            lab.step(f"identity differs between VMs: {k}", a_[k] != b_[k] or k == "cluster_ca_sha256" and False)
        lab.ev["identities_redacted"] = {n: {k: hashlib.sha256(v.encode()).hexdigest()[:12] for k, v in d.items()} for n, d in ids.items()}
        finish_ok(lab)
    except Exception as e:
        lab.ev["failure"] = f"{type(e).__name__}: {e}"
        print("FAILED:", lab.ev["failure"], file=sys.stderr)
        lab.finish()
        sys.exit(1)


def finish_ok(lab):
    lab.ev["result"] = "PASS"
    lab.finish()
    print("ALL PASS")


if __name__ == "__main__":
    main()
