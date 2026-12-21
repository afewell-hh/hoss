#!/usr/bin/env python3
"""Offline QEMU boot/install/reboot gate for the HOSS appliance ISO (#82; ADR §10 T3-T8).

Drives QEMU over a serial socket. Guest egress is blocked (`-netdev user,restrict=on`).
Writes sanitized logs + a JSON evidence summary to --out. No secret is written to disk
outside a private temp dir: the console password is random per run and redacted from logs.

Usage: qemu_offline_boot_test.py --iso hoss.iso --out evidence/ [--tests full|negatives|positive|quick-install]
  full: negatives then positives; negatives: T3/T3b only; positive: two-VM install/Ready/reboot/poweroff/persistence/identity, no negatives.
  Acceptance requires BOTH a positive run and a negatives run (separate --out dirs).
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time

OVMF_CODE = next((p for p in ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_CODE.fd") if os.path.exists(p)), None)
OVMF_VARS = next((p for p in ("/usr/share/OVMF/OVMF_VARS_4M.fd", "/usr/share/OVMF/OVMF_VARS.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd") if os.path.exists(p)), None)
# Terminal control syntax: CSI, charset selects, OSC (terminated by BEL or ESC-backslash; Flatcar's systemd emits
# OSC 3008 shell-integration tags between an echoed command and its output) and CR. Plain text is never touched.
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\r")
# A control sequence cut off at the end of a read; held back until the rest arrives (never longer than PENDING_MAX).
ANSI_PARTIAL = re.compile(rb"\x1b(?:\][^\x07\x1b]*\x1b?|\[[0-9;?]*|[()]?)$")
PENDING_MAX = 4096


def sh(*a, **k):
    return subprocess.run(a, check=True, capture_output=True, text=True, **k).stdout


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


class VM:
    def __init__(self, name, workdir, disk, iso=None, seed=None, mem=8192, cpus=4, vars_fd=None, kvm=True, cmd_override=None):
        self.name, self.dir = name, workdir
        self.sock_path = os.path.join(workdir, f"{name}.sock")
        self.logfile = os.path.join(workdir, f"{name}.serial.log")
        self.buf = b""
        self.args = ["qemu-system-x86_64", "-machine", "q35" + (",accel=kvm" if kvm else ""), "-cpu", "host" if kvm else "max",
                     "-smp", str(cpus), "-m", str(mem), "-display", "none", "-no-reboot",
                     "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
                     "-drive", f"if=pflash,format=raw,file={vars_fd}",
                     # Explicit device wiring so firmware boot order is deterministic (via fw_cfg bootorder):
                     # installing: ISO (bootindex 0) then OS disk (1); disk-only: OS disk is bootindex 0.
                     "-drive", f"file={disk},if=none,id=osdisk,format=qcow2",
                     "-device", f"virtio-blk-pci,drive=osdisk,bootindex={1 if iso else 0}",
                     "-netdev", "user,id=n0,restrict=on", "-device", "virtio-net-pci,netdev=n0",
                     "-chardev", f"socket,id=ser,path={self.sock_path},server=on,wait=off,logfile={self.logfile}",
                     "-serial", "chardev:ser"]
        if iso:
            self.args += ["-drive", f"file={iso},media=cdrom,readonly=on,if=none,id=cd0", "-device", "ide-cd,drive=cd0,bootindex=0"]
        if seed:
            self.args += ["-device", "qemu-xhci", "-drive", f"file={seed},format=raw,if=none,id=seed", "-device", "usb-storage,drive=seed"]
        if cmd_override:   # test seam only: replaces the qemu command line (fault injection)
            self.args = list(cmd_override)
        self.proc = None
        self.s = None
        self.start_wait = 10.0
        self.peak_rss_kib = 0

    def start(self):
        self.proc = subprocess.Popen(self.args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(int(self.start_wait * 10)):
            if os.path.exists(self.sock_path):
                break
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.name}: qemu failed to start: " + self.proc.stderr.read().decode(errors="replace")[-400:])
            time.sleep(0.1)
        s = socket.socket(socket.AF_UNIX)
        self.s = s
        s.connect(self.sock_path)
        s.setblocking(False)
        self.t0 = time.time()

    def ingest(self, d):
        """Normalize terminal controls AFTER reassembling reads, so a sequence split across socket reads is
        removed whole. An unterminated trailing sequence is held until completed (bounded)."""
        data = getattr(self, "_pending", b"") + d
        self._pending = b""
        clean = ANSI.sub(b"", data)
        m = ANSI_PARTIAL.search(clean)
        if m and len(clean) - m.start() <= PENDING_MAX:
            self._pending = clean[m.start():]
            clean = clean[:m.start()]
        self.buf += clean

    def _pump(self, timeout):
        import select
        r, _, _ = select.select([self.s], [], [], timeout)
        if r:
            d = self.s.recv(65536)
            if d:
                self.ingest(d)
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

    @staticmethod
    def frame(out, tag):
        """Split a captured response into (rc, body). The tty may echo the command line more than once
        (prompt repaint), so drop everything up to and including the LAST echo; output is otherwise untouched."""
        m = re.search(rf"__END{tag}__(\d+)", out)
        body = out.rsplit(f"echo __END{tag}__$?", 1)[-1]
        body = re.sub(rf"__END{tag}__\d+\s*$", "", body).strip()
        return int(m.group(1)), body

    def run(self, cmd, timeout=60):
        """Run a shell command at the root prompt; returns its output (without echo/prompt)."""
        tag = secrets.token_hex(4)
        self.send(f"{cmd}; echo __END{tag}__$?")
        out = self.expect(rf"__END{tag}__\d+\s", timeout, f"command {cmd.split()[0] if cmd.split() else ''} (arguments omitted)")
        return VM.frame(out, tag)

    def _drain(self, timeout):
        """Read serial output if available; tolerate EOF (peer closed) without spinning."""
        import select
        if self.s is None:
            time.sleep(min(timeout, 0.2))
            return
        r, _, _ = select.select([self.s], [], [], timeout)
        if not r:
            return
        try:
            d = self.s.recv(65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            d = b""
        if d:
            self.ingest(d)
        else:  # EOF: stop selecting on the socket; the exit check below still bounds the wait
            self.s.close()
            self.s = None

    def wait_exit(self, timeout):
        """Wait for qemu to exit while KEEPING the serial socket drained: a guest that blocks writing
        console output (full socket buffer) can never finish shutting down if nobody reads it."""
        end = time.time() + timeout
        while True:
            if self.proc.poll() is not None:
                break
            if time.time() >= end:
                raise TimeoutError(f"{self.name}: qemu did not exit within {timeout}s")
            self._drain(min(0.5, max(0.0, end - time.time())))
        for _ in range(20):   # collect whatever output remained buffered at exit
            before = len(self.buf)
            self._drain(0.05)
            if len(self.buf) == before:
                break
        self._rss()

    def kill(self):
        """Idempotent: safe before start, after exit, and when start() failed part-way."""
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
        if self.proc is not None and self.proc.stderr:
            try:
                self.proc.stderr.close()
            except OSError:
                pass
        if self.s is not None:
            try:
                self.s.close()
            except OSError:
                pass
            self.s = None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None


class Lab:
    def __init__(self, iso, out, kvm=True, disk_gib=60, mem=8192):
        self.iso, self.out, self.kvm, self.disk_gib, self.mem = iso, out, kvm, disk_gib, mem
        self.tmp = tempfile.mkdtemp(prefix="hoss-qemu-")
        os.chmod(self.tmp, 0o700)
        self.vms = []        # EVERY guest ever created, registered before start()
        self.cmd_override = None
        self.qemu_img = "qemu-img"
        self.secrets_ = []   # strings to redact from logs
        self.ev = {"steps": []}
        os.makedirs(out, exist_ok=True)

    def step(self, name, ok, **kw):
        rec = {"step": name, "ok": bool(ok), **kw}
        self.ev["steps"].append(rec)
        print(self.redact(("PASS " if ok else "FAIL ") + name + (" " + json.dumps(kw) if kw else "")), flush=True)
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
        return {"img": img, "digest": digest, "password": pw, "hash": h}

    def new_disk(self, name):
        d = os.path.join(self.tmp, f"{name}.qcow2")
        sh("qemu-img", "create", "-q", "-f", "qcow2", d, f"{self.disk_gib}G")
        v = os.path.join(self.tmp, f"{name}.vars.fd")
        shutil.copyfile(OVMF_VARS, v)
        return d, v

    def vm(self, name, disk, vars_fd, **kw):
        vm = VM(name, self.tmp, disk, vars_fd=vars_fd, kvm=self.kvm, mem=self.mem, cmd_override=self.cmd_override, **kw)
        self.vms.append(vm)
        return vm

    def disk_hash(self, disk):
        """sha256 of the guest-visible (logical) disk content.
        qemu-img cannot write raw output to a pipe (/dev/stdout is not seekable), so convert into a
        seekable temp file inside the private lab dir. A failed or empty conversion never yields a digest:
        it would compare equal to another failure and fake "unchanged disk" evidence."""
        fd, raw = tempfile.mkstemp(prefix="diskhash-", suffix=".raw", dir=self.tmp)
        os.close(fd)
        try:
            r = subprocess.run([self.qemu_img, "convert", "-O", "raw", disk, raw], stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=1800)
            if r.returncode != 0:
                raise RuntimeError(f"disk_hash: qemu-img convert failed (exit {r.returncode}): "
                                   + r.stderr.decode(errors="replace")[-200:].strip())
            if os.path.getsize(raw) == 0:
                raise RuntimeError("disk_hash: qemu-img convert produced empty output")
            return sha256(raw)
        finally:
            try:
                os.unlink(raw)
            except OSError:
                pass

    def save_log(self, vm):
        try:
            with open(vm.logfile, "rb") as f:
                data = f.read()
        except OSError:
            return None   # guest never produced a serial log
        data = ANSI.sub(b"", data)
        for s in self.secrets_:
            data = data.replace(s.encode(), b"<REDACTED>")
        data = re.sub(rb"\$6\$[A-Za-z0-9./$]+", b"<REDACTED-HASH>", data)
        dst = os.path.join(self.out, f"{vm.name}.serial.sanitized.log")
        with open(dst, "wb") as f:
            f.write(data)
        return dst

    def redact(self, text):
        """Remove every registered secret (and its JSON-escaped form) and crypt hashes from any outgoing text."""
        text = str(text)
        for s in sorted(self.secrets_, key=len, reverse=True):
            if s:
                text = text.replace(s, "<REDACTED>").replace(json.dumps(s)[1:-1], "<REDACTED>")
        return re.sub(r"\$6\$[A-Za-z0-9./$]+", "<REDACTED-HASH>", text)

    def finish(self):
        """Unconditional teardown: kill+wait every guest, save sanitized logs, write evidence, THEN delete temp files.
        Never raises (an original failure must not be masked); cleanup problems are recorded in evidence."""
        errs = []
        for vm in self.vms:
            try:
                vm.kill()
            except Exception as e:
                errs.append(f"kill {vm.name}: {type(e).__name__}")
        survivors = [vm.name for vm in self.vms if vm.alive()]
        for vm in self.vms:
            try:
                self.save_log(vm)
            except Exception as e:
                errs.append(f"save_log {vm.name}: {type(e).__name__}")
        self.ev["guests_started"] = [vm.name for vm in self.vms]
        self.ev["guests_surviving_cleanup"] = survivors
        if errs:
            self.ev["cleanup_errors"] = errs
        clean = not errs and not survivors
        if not clean:
            # Teardown problems fail the run, persisted in evidence; an earlier failure stays the primary one.
            self.ev["result"] = "FAIL"
            self.ev.setdefault("failure", "teardown: " + (f"errors={errs} " if errs else "") + (f"surviving_guests={survivors}" if survivors else ""))
            self.ev["teardown_failed"] = True
        self.ev["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            with open(os.path.join(self.out, "evidence.json"), "w") as f:
                f.write(self.redact(json.dumps(self.ev, indent=1)))
        except OSError as e:
            # Missing evidence is a failed gate: report sanitized error class only; earlier failure stays primary.
            clean = False
            self.ev.setdefault("failure", "evidence write failed")
            print("FAILED: evidence.json could not be written (" + type(e).__name__ + ")", file=sys.stderr)
        shutil.rmtree(self.tmp, ignore_errors=True)
        return clean


class Interrupted(BaseException):
    pass


def guarded(lab, body):
    """Run body(); on ANY outcome (success, error, timeout, SIGINT/SIGTERM/watchdog) tear everything down.
    Returns the process exit code; the first failure is recorded verbatim in evidence."""
    try:
        body()
        lab.ev["result"] = "PASS"
        rc = 0
    except BaseException as e:
        lab.ev["result"] = "FAIL"
        lab.ev["failure"] = lab.redact(f"{type(e).__name__}: {e}")
        print("FAILED:", lab.ev["failure"], file=sys.stderr)
        rc = 130 if isinstance(e, (Interrupted, KeyboardInterrupt)) else 1
    finally:
        clean = lab.finish()
    if rc == 0 and clean is False:
        print("FAILED:", lab.redact(lab.ev.get("failure", "teardown failed")), file=sys.stderr)
        rc = 1
    if rc == 0:
        print("ALL PASS")
    return rc


def _raise_interrupt(signum, _frame):
    raise Interrupted(f"signal {signum} (outer watchdog)" if signum == signal.SIGALRM else f"signal {signum}")


REFUSAL_RE = rb"HOSS-INSTALL: REFUSED: ([^\n]+)\n"


def expect_refusal(vm, timeout):
    """Wait for a COMPLETE refusal line (prefix, nonempty reason, newline) and return only the diagnostic.
    Matching the bare prefix races the serial stream: the reason may not have arrived yet."""
    out = vm.expect(REFUSAL_RE, timeout, "refusal")
    m = re.search(REFUSAL_RE, out.encode())
    return m.group(1).decode(errors="replace").strip() if m else ""


def install(lab, name, seed, disk, vars_fd, digest=None, expect="COMPLETE", timeout=900):
    vm = lab.vm(name, disk, vars_fd, iso=lab.iso, seed=seed["img"] if seed else None)
    vm.start()
    t0 = time.time()
    try:
        if seed is None:
            out = expect_refusal(vm, 600)
            return vm, out, time.time() - t0
        vm.expect(r"EXPECTED-SEED-SHA256> ", 600, "digest prompt")
        vm.send(digest if digest is not None else seed["digest"])
        if expect == "COMPLETE":
            vm.expect(r"HOSS-INSTALL: COMPLETE", timeout, "install complete")
            vm.wait_exit(600)
            return vm, "", time.time() - t0
        out = expect_refusal(vm, 300)
        return vm, out, time.time() - t0
    except BaseException:
        vm.kill()
        lab.save_log(vm)
        raise


def boot_installed(lab, name, disk, vars_fd, password, login_timeout=600):
    vm = lab.vm(name, disk, vars_fd)
    vm.start()
    t0 = time.time()
    got = vm.expect(r"login: |Shell> ", login_timeout, "login prompt (or UEFI shell)")
    if got.endswith("Shell> "):   # firmware found no bootable entry: fail fast instead of waiting out the timeout
        raise RuntimeError(f"{name}: firmware dropped to the UEFI shell; installed OS disk was not booted")
    t_login = time.time() - t0
    vm.send("root")
    vm.expect(r"[Pp]assword: ", 30)
    vm.send(password)
    vm.expect(r"[#\$] ", 60, "root shell")
    disable_history(vm)   # BEFORE any probe that carries a credential (T8 sends the seed hash/password in a command)
    quiet_console(vm)
    return vm, t_login


# Ephemeral TEST-CONSOLE setup only: lower the kernel's console printk level so unsolicited informational kernel
# messages (e.g. "cni0: port 4 ... entered blocking state") cannot interleave inside a command's stdout on the
# shared serial console. It changes neither product units nor the journal/dmesg ring buffer (messages are still
# collected, just not printed to the console) and is gone on the next boot. Level 1 = alerts only.
# Limitation: messages already in flight, or a console-level alert/panic, can still interleave; any such corruption
# fails the exact-value probes closed rather than being filtered out.
QUIET_CMD = "dmesg -n 1"


# Shell history would persist credential-bearing probe commands into ~/.bash_history and fail T8 on the harness's own
# traffic. Disable it in EVERY console session (each boot logs in afresh); T8 does not exempt history files.
# Existing history is NEVER deleted or truncated (it is evidence T8 must see): HISTFILE is unset first so the
# HISTFILESIZE=0 assignment has no file to truncate, and nothing is written at exit.
HISTORY_OFF_CMD = "set +o history; unset HISTFILE; HISTSIZE=0; HISTFILESIZE=0"


def disable_history(vm):
    rc, _ = vm.run(HISTORY_OFF_CMD, 30)
    if rc != 0:
        raise InstrumentationError(f"could not disable shell history (exit {rc}); credential probes would be recorded")


def quiet_console(vm):
    rc, out = vm.run(QUIET_CMD, 30)
    if rc != 0:
        raise InstrumentationError(f"test-console setup failed (exit {rc}); command responses cannot be trusted")


class StateStartupError(RuntimeError):
    """hoss-state (state mount) failed or the k3s binary is absent: terminal, not worth waiting for Ready."""


DIAG_MAX = 2000   # bytes kept per diagnostic command
DIAG_CMDS = (
    ("systemd_state_k3s", "systemctl show hoss-state.service hoss-k3s.service -p Id -p ActiveState -p SubState -p Result -p ExecMainStatus --no-pager"),
    ("journal_hoss_state", "journalctl -u hoss-state.service -n 40 --no-pager -o cat"),   # helper only; no credentials
    # Two independent --target lookups: positional paths are a source/target filter, not two lookups.
    ("findmnt_root", "findmnt -n -o TARGET,SOURCE,MAJ:MIN --target /"),
    ("findmnt_state", "findmnt -n -o TARGET,SOURCE,MAJ:MIN --target /var/lib/hoss"),
    ("lsblk", "lsblk -o NAME,TYPE,PKNAME,MAJ:MIN,PARTLABEL,PARTUUID,MOUNTPOINTS"),
)


def collect_state_diagnostics(lab, vm, tag):
    """Fixed, read-only, bounded commands. Never raises and never changes the verdict: failures are recorded as data.
    Deliberately excludes kubeconfigs, shadow, seed, k3s tokens and the k3s journal. Output is redacted."""
    diag = {}
    for key, cmd in DIAG_CMDS:
        try:
            rc, out = vm.run(cmd, 30)
            diag[key] = {"rc": rc, "output": lab.redact(out)[-DIAG_MAX:]}
        except Exception as e:  # noqa: BLE001 - diagnostics must not mask the primary failure
            diag[key] = {"error": lab.redact(type(e).__name__)}
    lab.ev.setdefault("diagnostics", {})[tag] = diag
    print(lab.redact(f"STATE-DIAGNOSTICS {tag}: " + json.dumps(diag, sort_keys=True)), file=sys.stderr, flush=True)
    return diag


def check_state_mount(lab, vm, tag, wait=90, interval=5):
    """Before the long Ready wait: hoss-state must be active/success, /var/lib/hoss mounted, k3s binary present.
    Terminal failure or a bounded timeout collects diagnostics (guest still logged in) and raises."""
    deadline = time.time() + wait
    why = "state unit did not become active"
    while True:
        rc, out = vm.run("systemctl show hoss-state.service -p ActiveState -p Result --no-pager", 30)
        props = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
        if rc != 0 or "ActiveState" not in props:
            why = "state unit query failed or malformed"
        elif props["ActiveState"] == "failed":
            why = "hoss-state.service failed"
            break
        elif props["ActiveState"] == "active" and props.get("Result") != "success":
            why = ("state unit active but Result property missing" if "Result" not in props
                   else "state unit active but Result is not success")
            break
        elif props["ActiveState"] == "active":
            rc1, _ = vm.run("mountpoint -q /var/lib/hoss", 30)
            rc2, _ = vm.run("test -x /var/lib/hoss/bin/k3s", 30)
            if rc1 == 0 and rc2 == 0:
                lab.step(f"{tag}: state mounted and k3s binary present", True)
                return
            why = "state unit active but " + ("/var/lib/hoss is not mounted" if rc1 != 0 else "k3s binary missing")
            break
        else:
            why = f"state unit ActiveState={props['ActiveState']}"
        if time.time() > deadline:
            break
        time.sleep(interval)
    collect_state_diagnostics(lab, vm, tag)
    raise StateStartupError(f"{tag}: {why}")


RESTART_READY_DEADLINE = 300   # installer-contract T6: Ready within five minutes of the restart


def wait_ready_after_restart(vm, deadline=RESTART_READY_DEADLINE):
    """Ready deadline measured from VM startup (vm.t0), so firmware/boot/login/state-mount time counts.
    Only the remaining time is given to the probe; a late success is still a failure."""
    remaining = deadline - (time.time() - vm.t0)
    if remaining <= 0:
        raise TimeoutError(f"{vm.name}: {deadline}s from VM start elapsed before the Ready probe could begin")
    try:
        t, out = wait_ready(vm, remaining)
    except TimeoutError:
        raise TimeoutError(f"{vm.name}: node not Ready within {deadline}s of VM start")
    if time.time() - vm.t0 > deadline:
        raise TimeoutError(f"{vm.name}: node Ready only after the {deadline}s deadline from VM start")
    return time.time() - vm.t0, out


def wait_ready(vm, timeout=600):
    t0 = time.time()
    while time.time() - t0 < timeout:
        rc, out = vm.run("/var/lib/hoss/bin/k3s kubectl get nodes --no-headers 2>&1", 60)
        if rc == 0 and re.search(r"\sReady\s", out):
            return time.time() - t0, out
        time.sleep(10)
    raise TimeoutError("node did not become Ready")


HEX32 = re.compile(r"[0-9a-f]{32}")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
HOST_RE = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
CA_PATH = "/var/lib/hoss/k3s/server/tls/server-ca.crt"
CA_LINE = re.compile(r"([0-9a-f]{64})  " + re.escape(CA_PATH))


def _probe(vm, field, cmd, rx):
    """Run one identity probe. Requires exit 0 and output that is EXACTLY one well-formed value
    (no error text, prompts, extra tokens or extra lines). Never reads 'the last token' of arbitrary output."""
    rc, out = vm.run(cmd)
    if rc != 0:
        raise InstrumentationError(f"identity probe {field} failed (exit {rc})")
    val = out.strip()
    if not val or "\n" in val or not rx.fullmatch(val):
        raise InstrumentationError(f"identity probe {field} returned empty or malformed output")
    return val


def identity(vm):
    ident = {"machine_id": _probe(vm, "machine_id", "cat /etc/machine-id", HEX32),
             "instance_id": _probe(vm, "instance_id", "cat /var/lib/hoss/instance-id", UUID_RE),
             "node_uid": _probe(vm, "node_uid", "/var/lib/hoss/bin/k3s kubectl get nodes -o jsonpath='{.items[0].metadata.uid}'", UUID_RE)}
    # No `| cut`: a pipeline would report cut's exit 0 even if sha256sum failed. Parse sha256sum's own line here.
    ca_line = _probe(vm, "cluster_ca_sha256", f"sha256sum {CA_PATH}", CA_LINE)
    ident["cluster_ca_sha256"] = CA_LINE.fullmatch(ca_line).group(1)
    ident["hostname"] = _probe(vm, "hostname", "hostname", HOST_RE)
    return ident


def check_distinct(lab, a, b):
    """Every identity field must differ between two independent installs. Fields must be present and well-formed."""
    for k in ("machine_id", "instance_id", "node_uid", "cluster_ca_sha256", "hostname"):
        if not a.get(k) or not b.get(k):
            raise InstrumentationError(f"identity field {k} missing; cannot compare")
        lab.step(f"identity differs between VMs: {k}", a[k] != b[k])


class InstrumentationError(RuntimeError):
    """A probe itself failed (bad exit, empty/garbled output). Never evidence of health or isolation."""


def check_pods(rc, text):
    """Parse `kubectl get pods -A --no-headers`. Returns (total, bad). Raises on any instrumentation fault."""
    if rc != 0:
        raise InstrumentationError(f"pod query failed (exit {rc})")
    rows = [l.split() for l in text.splitlines() if l.strip()]
    if not rows:
        raise InstrumentationError("pod query returned no rows")
    for r in rows:
        if len(r) < 5:
            raise InstrumentationError(f"unparseable pod row ({len(r)} fields)")
    if not any(r[0] == "kube-system" for r in rows):
        raise InstrumentationError("no kube-system pods listed")
    bad = [r for r in rows if r[3] not in ("Running", "Completed")]
    return len(rows), len(bad)


# k3s runs with --data-dir=/var/lib/hoss/k3s. The `k3s crictl` wrapper locates its extracted crictl.yaml under the data
# dir taken from K3S_DATA_DIR (default /var/lib/rancher/k3s, which does not exist here: observed failure
# "stat /var/lib/rancher/k3s/data/<hash>/bin/crictl.yaml"). stderr is NOT merged so JSON stays parseable.
CRICTL_ERR = "/run/hoss-crictl.err"
CRICTL_CMD = f"K3S_DATA_DIR=/var/lib/hoss/k3s /var/lib/hoss/bin/k3s crictl images -o json 2>{CRICTL_ERR}"
CRICTL_ERR_CMD = f"head -c 400 {CRICTL_ERR}"   # bounded client stderr, fetched only after a failure, never mixed into the JSON
# Exact identities from the pinned release's k3s-images.txt (v1.37.3+k3s1), registry-normalized: crictl reports the
# fully qualified name (docker.io/rancher/...), so only a leading "docker.io/" is stripped before an exact compare.
REQUIRED_IMAGES = ("rancher/mirrored-pause:3.10.2", "rancher/mirrored-coredns-coredns:1.15.0")


def _norm_image(tag):
    return tag[len("docker.io/"):] if tag.startswith("docker.io/") else tag


def check_images(rc, text):
    """Validate `crictl images -o json` from the HOSS containerd. Returns image count; raises on any fault.
    Proves: query succeeded against the HOSS runtime and the exact pinned pause/coredns images are present (offline,
    so they were imported from the airgap tarball). Does not prove every tarball image was imported."""
    if rc != 0:
        raise InstrumentationError(f"crictl query failed (exit {rc})")
    try:
        doc = json.loads(text)
    except ValueError:
        raise InstrumentationError("crictl output is not valid JSON")
    images = doc.get("images") if isinstance(doc, dict) else None
    if not isinstance(images, list) or not images:
        raise InstrumentationError("crictl image inventory is missing or empty")
    tags = []
    for i in images:
        if not isinstance(i, dict):
            raise InstrumentationError("crictl image entry is not an object")
        rt = i.get("repoTags", [])
        if not isinstance(rt, list) or not all(isinstance(t, str) for t in rt):
            raise InstrumentationError("crictl repoTags is not a list of strings")
        tags.extend(_norm_image(t) for t in rt)
    if not tags:
        raise InstrumentationError("crictl image inventory has no tagged images")
    for need in REQUIRED_IMAGES:
        if need not in tags:
            raise InstrumentationError(f"expected core image missing: {need}")
    return len(images)


EGRESS_BLOCKED_CURL_RC = (7, 28)   # couldn't connect / timed out; anything else is not isolation evidence


def wait_system_pods(lab, vm, tag, timeout=300, interval=10):
    """Bounded wait for system pods Running/Completed. Empty, failed or malformed queries are never accepted as health."""
    deadline = time.time() + timeout
    while True:
        rc, pods = vm.run("/var/lib/hoss/bin/k3s kubectl get pods -A --no-headers", 60)
        try:
            total, bad = check_pods(rc, pods)
            if bad == 0:
                break
            err = None
        except InstrumentationError as e:
            total, bad, err = 0, 0, str(e)
        if time.time() > deadline:
            lab.step(f"{tag}: system pods Running/Completed", False, pods=total, not_ready=bad, error=err)
        time.sleep(interval)
    lab.step(f"{tag}: system pods Running/Completed", True, pods=total, not_ready=bad)


def verify_node(lab, vm, tag):
    t, out = wait_ready(vm)
    lab.step(f"{tag}: node Ready", True, seconds=round(t, 1))
    rc, active = vm.run("systemctl is-active hoss-k3s")
    words = active.split()
    lab.step(f"{tag}: hoss-k3s active", rc == 0 and bool(words) and words[-1] == "active")
    wait_system_pods(lab, vm, tag)
    rc, _ = vm.run("command -v curl >/dev/null")
    lab.step(f"{tag}: curl present (egress probe is valid)", rc == 0)
    rc, body = vm.run("curl -sS -m 8 -o /dev/null https://1.1.1.1/ >/dev/null 2>&1; echo CURLRC=$?")
    m = re.search(r"CURLRC=(\d+)", body)
    lab.step(f"{tag}: guest egress blocked", bool(m) and int(m.group(1)) in EGRESS_BLOCKED_CURL_RC, curl_rc=m.group(1) if m else None)
    rc, imgs = vm.run(CRICTL_CMD)  # HOSS k3s containerd inventory; images can only have come from the ISO payload (no egress)
    try:
        n_img = check_images(rc, imgs)
        ok, err = True, None
    except InstrumentationError as e:
        n_img, ok, err = 0, False, str(e)
        erc, etxt = vm.run(CRICTL_ERR_CMD)
        err += " | client stderr: " + (lab.redact(etxt)[:400] if erc == 0 and etxt else "(none)")
    lab.step(f"{tag}: images imported from airgap tarball", ok, images=n_img, error=err)
    return out


PERSIST_CMD = ("cmp /var/lib/hoss/marker /var/lib/hoss/marker.ref && test -s /var/lib/hoss/marker && "
               "/var/lib/hoss/bin/k3s kubectl get configmap hoss-marker -o jsonpath='{.data.a}'")


def check_persistence(lab, vm, tag):
    """State + object persistence probe, used after BOTH the soft reboot and the hard power-off.
    The marker file must exist, be nonempty and equal its reference copy; the hoss-marker ConfigMap must
    exist with data a=b. Ready/identity alone never count as persistence."""
    rc, out = vm.run(PERSIST_CMD)
    lab.step(f"{tag}: state + object survived", rc == 0 and out.strip() == "b")


def check_no_failed_units(lab, vm, tag):
    """The listing itself must succeed (rc 0) before empty output counts as health; any listed unit fails."""
    rc, out = vm.run("systemctl --failed --no-legend --plain --no-pager")
    if rc != 0:
        raise InstrumentationError(f"failed-unit query failed (exit {rc})")
    units = [l for l in out.splitlines() if l.strip()]
    lab.step(f"{tag}: no failed units", not units, failed=len(units))


# T8 (installer-contract §10): the seed's password hash (and the console password) may appear on the installed node only in
# root-protected /usr/share/oem/config.ign (0600 root) and /etc/shadow. Anywhere else (state, k3s data, logs, journal,
# temp, home, other /etc files) is a leak. Excluded by file NAME only for those two permitted files; their modes are
# verified separately. The seed carries no token in this release (keys: admin.password_hash, ssh keys, hostname).
# -xdev below stops at nested mounts, so credential-bearing journal locations are ALSO listed as their own roots:
# a separately mounted /var/log/journal or tmpfs /run/log/journal is still scanned (each root is its own device).
T8_DIRS = "/etc /var/lib/hoss /var/log /var/log/journal /root /home /tmp /run /run/log/journal /usr/share/oem"
# Harness scratch lives in /dev/shm, which is NOT a scanned directory, so the pattern file (which holds the secrets) and
# the journal dump can never match themselves. Created 0600 under umask 077 and removed at the end.
T8_PATFILE = "/dev/shm/.hoss-t8.pat"
T8_LOGTMP = "/dev/shm/.hoss-t8.log"
T8_LISTTMP = "/dev/shm/.hoss-t8.list"
# Permitted credential files: exact ABSOLUTE paths only (same basename elsewhere is a leak).
T8_PERMITTED = ("/etc/shadow", "/usr/share/oem/config.ign")
T8_SECRET_RE = re.compile(r"[A-Za-z0-9./$_-]{8,300}")
T8_MODE_RE = re.compile(r"([0-7]{3,4}) root")
# Regular files only; special objects (namespace bind mounts such as /run/netns/cni-*, proc, sysfs) are pruned: reading
# them fails with EINVAL and they hold no data. -xdev also keeps the scan out of container overlay mounts. A grep exit of
# 2 (real unreadable/IO error) or any find error is NOT ignored: it prints T8GREPERR and the verdict fails closed.
T8_GREP_SH = 'grep -lF -f "$0" "$@"; [ $? -le 1 ]'


def t8_scan_cmd(hsh, pw):
    for v in (hsh, pw):
        if not T8_SECRET_RE.fullmatch(v):
            raise InstrumentationError("T8 pattern has unexpected characters; refusing to build the scan command")
    perm = " ".join(f"-e {p}" for p in T8_PERMITTED)
    # The secrets appear ONLY in this shell-builtin printf (no execve, so no process audit record), never in the argv of
    # find/grep/journalctl. Shell history is disabled by boot_installed() before this runs.
    return (f"umask 077; rm -f {T8_PATFILE} {T8_LISTTMP}; printf '%s\\n%s\\n' '{hsh}' '{pw}' >{T8_PATFILE}; "
            f"for d in {T8_DIRS}; do [ -d $d ] || continue; "
            f"find $d -xdev \\( -fstype nsfs -o -fstype proc -o -fstype sysfs \\) -prune -o -type f "
            f"-exec sh -c '{T8_GREP_SH}' {T8_PATFILE} {{}} + >>{T8_LISTTMP}; "
            f"r=$?; [ $r -eq 0 ] || echo T8GREPERR; done; "
            f"grep -vxF {perm} {T8_LISTTMP}; "
            f"journalctl --no-pager -a --output=export >{T8_LOGTMP} 2>&1; jr=$?; dmesg >>{T8_LOGTMP} 2>&1; dr=$?; "
            f"grep -aqF -f {T8_PATFILE} {T8_LOGTMP}; g=$?; "
            f"[ $g -ne 0 ] || grep -aF -f {T8_PATFILE} {T8_LOGTMP} | awk '{{print \"T8SRC \" (match($0, /^[A-Z_0-9]+=/) ? substr($0, 1, RLENGTH-1) : \"binary-field\")}}' | sort -u | head -n 5; "
            f"rm -f {T8_PATFILE} {T8_LOGTMP} {T8_LISTTMP}; echo T8LOG jr=$jr dr=$dr g=$g; echo T8SCAN-DONE")


def evaluate_leak_scan(rc, out):
    """Returns the list of leaking locations (paths, plus 'journal/dmesg'). Raises InstrumentationError when the probe
    itself did not run to completion: a failed or partial scan is never evidence of absence."""
    if rc != 0:
        raise InstrumentationError(f"T8 scan failed (exit {rc})")
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    if not lines or lines[-1] != "T8SCAN-DONE":
        raise InstrumentationError("T8 scan did not run to completion")
    if "T8GREPERR" in lines:
        raise InstrumentationError("T8 scan: grep reported an error on a scanned directory")
    logl = [l for l in lines if l.startswith("T8LOG ")]
    m = re.fullmatch(r"T8LOG jr=(\d+) dr=(\d+) g=(\d+)", logl[0]) if len(logl) == 1 else None
    if not m or m.group(1) != "0" or m.group(2) != "0" or m.group(3) not in ("0", "1"):
        raise InstrumentationError("T8 scan: journal/dmesg collection or search failed")
    srcs = [l for l in lines if l.startswith("T8SRC ")]
    leaks = [l for l in lines if not l.startswith("T8LOG ") and l != "T8SCAN-DONE" and not l.startswith("T8SRC ")]
    for l in leaks:
        if not l.startswith("/"):
            raise InstrumentationError("T8 scan: unexpected output line")
    if m.group(3) == "0":
        # attribute the journal match to the logging identifier(s) (the export-format field name, e.g. _CMDLINE), never the value
        leaks.append("journal/dmesg" + (" via " + ",".join(sorted({l.split(None, 1)[1][:40] for l in srcs if len(l.split(None, 1)) > 1})) if srcs else ""))
    return leaks


def check_mode(rc, out, must_exist, mask):
    """Permitted credential file must be root-owned and not accessible beyond `mask`. Absent is allowed only if not must_exist."""
    if rc != 0:
        raise InstrumentationError(f"T8 mode probe failed (exit {rc})")
    out = out.strip()
    if not out:
        if must_exist:
            raise InstrumentationError("T8 mode probe: required file missing")
        return True
    m = T8_MODE_RE.fullmatch(out)
    if not m:
        raise InstrumentationError("T8 mode probe: malformed output")
    return int(m.group(1), 8) & mask == 0


def check_no_secret_leaks(lab, vm, tag, seed):
    """T8 verdict: fails on a leak or on any probe failure. Evidence records counts/paths only, never the secrets."""
    rc, out = vm.run(t8_scan_cmd(seed["hash"], seed["password"]), 900)
    leaks = evaluate_leak_scan(rc, out)
    lab.step(f"{tag}: seed hash/password absent outside permitted root-protected files", not leaks,
             leaks=[lab.redact(l)[:200] for l in leaks][:20])
    rc, out = vm.run("stat -c '%a %U' /etc/shadow")
    ok_shadow = check_mode(rc, out, True, 0o027)
    rc, out = vm.run("[ ! -e /usr/share/oem/config.ign ] || stat -c '%a %U' /usr/share/oem/config.ign")
    ok_ign = check_mode(rc, out, False, 0o077)
    lab.step(f"{tag}: permitted credential files are root-only (shadow no other access, config.ign 0600)", ok_shadow and ok_ign)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--no-kvm", action="store_true", help="TCG; only for smoke, far too slow for k3s Ready")
    ap.add_argument("--tests", default="full", choices=["full", "negatives", "positive", "quick-install"])
    ap.add_argument("--disk-gib", type=int, default=60)
    ap.add_argument("--mem", type=int, default=8192)
    ap.add_argument("--max-seconds", type=int, default=7200, help="outer watchdog: tear down all guests and fail after this long")
    a = ap.parse_args()
    if not OVMF_CODE:
        sys.exit("OVMF not found")
    lab = Lab(a.iso, a.out, kvm=not a.no_kvm, disk_gib=a.disk_gib, mem=a.mem)
    lab.ev.update({"iso": os.path.basename(a.iso), "iso_sha256": sha256(a.iso), "qemu": sh("qemu-system-x86_64", "--version").splitlines()[0],
                   "host_kernel": os.uname().release, "netdev": "user,restrict=on (guest egress blocked)", "mem_mib": a.mem, "disk_gib": a.disk_gib})
    def body():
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
            return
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
            check_state_mount(lab, vm, f"T5 {name}")
            verify_node(lab, vm, f"T5 {name}")
            ids[name] = identity(vm)
            vm.run("echo marker-$RANDOM > /var/lib/hoss/marker; cat /var/lib/hoss/marker > /var/lib/hoss/marker.ref; /var/lib/hoss/bin/k3s kubectl create configmap hoss-marker --from-literal=a=b")
            check_no_secret_leaks(lab, vm, f"T8 {name} boot1", seed)
            if a.tests == "quick-install":
                vm.kill(); lab.save_log(vm); continue
            # T6: soft reboot, then hard power-off
            vm.send("reboot")
            vm.wait_exit(120)  # -no-reboot makes qemu exit on guest reboot
            lab.save_log(vm)
            vm, t_login = boot_installed(lab, f"{name}-boot2", disk, v, seed["password"])
            check_state_mount(lab, vm, f"T6 {name} reboot")
            t, _ = wait_ready_after_restart(vm)
            lab.step(f"T6 {name}: Ready after reboot", True, seconds=round(t, 1))
            wait_system_pods(lab, vm, f"T6 {name} after reboot")
            check_persistence(lab, vm, f"T6 {name} after reboot")
            lab.step(f"T6 {name}: same identity after reboot", identity(vm) == ids[name])
            vm.kill(); lab.save_log(vm)
            vm, t_login = boot_installed(lab, f"{name}-boot3", disk, v, seed["password"])  # hard power-off == kill above
            check_state_mount(lab, vm, f"T6 {name} power-off")
            t, _ = wait_ready_after_restart(vm)
            lab.step(f"T6 {name}: Ready after hard power-off", True, seconds=round(t, 1))
            wait_system_pods(lab, vm, f"T6 {name} after hard power-off")
            check_persistence(lab, vm, f"T6 {name} after hard power-off")
            lab.step(f"T6 {name}: same identity after power-off", identity(vm) == ids[name])
            check_no_secret_leaks(lab, vm, f"T8 {name} after power-off", seed)
            check_no_failed_units(lab, vm, f"T6 {name}")
            vm.kill(); lab.save_log(vm)
        check_distinct(lab, ids["vmA"], ids["vmB"])
        lab.ev["identities_redacted"] = {n: {k: hashlib.sha256(v.encode()).hexdigest()[:12] for k, v in d.items()} for n, d in ids.items()}

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, _raise_interrupt)
    signal.alarm(a.max_seconds)   # outer watchdog; per-step timeouts still apply
    sys.exit(guarded(lab, body))


if __name__ == "__main__":
    main()
