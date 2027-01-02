#!/usr/bin/env python3
"""Offline QEMU boot/install/reboot gate for the HOSS appliance ISO (#82; ADR §10 T3-T8).

Drives QEMU over a serial socket. Guest egress is blocked (`-netdev user,restrict=on`).
Writes sanitized logs + a JSON evidence summary to --out. No secret is written to disk
outside a private temp dir: the console password is random per run and redacted from logs.

Usage: qemu_offline_boot_test.py --iso hoss.iso --out evidence/ [--tests full|negatives|positive|quick-install]
  full: negatives then positives; negatives: T3/T3b only; positive: two-VM install/Ready/reboot/poweroff/persistence/identity, no negatives.
  Acceptance requires BOTH a positive run and a negatives run (separate --out dirs).
  jumpbox (#83, opt-in): needs a jumpbox-mode ISO plus --jumpbox-image-tar/--jumpbox-image-sha256; no fallback, no skip. Two real guests,
  loopback-only SSH forwards (guest egress stays blocked). Default modes are unchanged.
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
ANSI = re.compile(rb"\x1b\[[0-9;:?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\r")
# A control sequence cut off at the end of a read; held back until the rest arrives (never longer than PENDING_MAX).
ANSI_PARTIAL = re.compile(rb"\x1b(?:\][^\x07\x1b]*\x1b?|\[[0-9;:?]*|[()]?)$")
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
    def __init__(self, name, workdir, disk, iso=None, seed=None, mem=8192, cpus=4, vars_fd=None, kvm=True, cmd_override=None, fwd=None):
        self.name, self.dir = name, workdir
        # fwd: [(host_loopback_port, guest_port)] user-mode hostfwd, bound to 127.0.0.1 ONLY (jumpbox mode). Guest egress stays blocked.
        self.fwd = list(fwd or [])
        netdev = "user,id=n0,restrict=on" + "".join(f",hostfwd=tcp:127.0.0.1:{h}-:{g}" for h, g in self.fwd)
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
                     "-netdev", netdev, "-device", "virtio-net-pci,netdev=n0",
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
        # ONE monotonic deadline covers path creation AND the actual connect. QEMU binds the socket before it listens, so
        # ENOENT/ECONNREFUSED are transient while the child lives. No relaunch; any other error fails immediately.
        end = time.monotonic() + self.start_wait
        delay = 0.02
        while True:
            rc = self.proc.poll()
            if rc is not None:     # even if the socket path still exists
                raise RuntimeError(f"{self.name}: qemu failed to start: exited before the serial socket accepted a connection (status {rc}): "
                                   + self._stderr_tail())
            s = socket.socket(socket.AF_UNIX)
            try:
                s.connect(self.sock_path)
            except (FileNotFoundError, ConnectionRefusedError) as e:
                s.close()
                if time.monotonic() >= end:
                    raise type(e)(f"{self.name}: serial socket not accepting connections within {self.start_wait}s")
                time.sleep(min(delay, max(0.0, end - time.monotonic())))
                delay = min(delay * 2, 0.2)
                continue
            except BaseException:
                s.close()
                raise
            s.setblocking(False)
            self.s = s
            self.t0 = time.time()
            return

    def _stderr_tail(self, limit=400):
        """Bounded, non-blocking tail of the exited child's stderr (never waits on a pipe a grandchild might hold)."""
        import select
        try:
            fd = self.proc.stderr.fileno()
            r, _, _ = select.select([fd], [], [], 0.2)
            data = os.read(fd, 4096) if r else b""
        except (OSError, ValueError):
            return ""
        return data.decode(errors="replace")[-limit:]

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


def passwd_hash(pw):
    """SHA-512 crypt hash ($6$) of pw. The password goes over stdin, never argv: a leading '-' would be parsed as an option,
    and argv (and CalledProcessError text) would expose it."""
    return sh("openssl", "passwd", "-6", "-stdin", input=pw + "\n").strip()


class Lab:
    def __init__(self, iso, out, kvm=True, disk_gib=60, mem=8192):
        self.iso, self.out, self.kvm, self.disk_gib, self.mem = iso, out, kvm, disk_gib, mem
        self.tmp = tempfile.mkdtemp(prefix="hoss-qemu-")
        os.chmod(self.tmp, 0o700)
        self.vms = []        # EVERY guest ever created, registered before start()
        self.cmd_override = None
        self.qemu_img = "qemu-img"
        self.secrets_ = []   # strings to redact from logs
        self.procs = []      # host-side helper processes (ssh sessions); killed+reaped unconditionally in finish()
        self.ev = {"steps": []}
        os.makedirs(out, exist_ok=True)

    def step(self, name, ok, **kw):
        rec = {"step": name, "ok": bool(ok), **kw}
        self.ev["steps"].append(rec)
        print(self.redact(("PASS " if ok else "FAIL ") + name + (" " + json.dumps(kw) if kw else "")), flush=True)
        if not ok:
            raise AssertionError(name)

    def new_keypair(self, name):
        """Fresh ed25519 pair in the private lab dir. The private key text is registered for redaction. Returns (private_path, public_line)."""
        key = os.path.join(self.tmp, f"{name}.key")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key, "-C", f"test-{name}")
        priv = open(key).read()
        self.secrets_.append(priv)
        self.secrets_.extend(l for l in priv.splitlines() if len(l) >= 20 and not l.startswith("-----"))
        return key, open(key + ".pub").read().strip()

    def make_seed(self, name, hostname=None, password=None, tamper=None, operators=()):
        pw = password or secrets.token_urlsafe(18)
        self.secrets_.append(pw)
        h = passwd_hash(pw)
        self.secrets_.append(h)
        key, pub = self.new_keypair(name)
        op_keys = {}
        body = f"admin:\n  password_hash: \"{h}\"\n  ssh_authorized_keys:\n    - \"{pub}\"\n"
        if hostname:
            body += f"hostname: {hostname}\n"
        if operators:   # jumpbox mode: only PUBLIC keys enter the seed; private keys stay in the lab temp dir
            body += "operators:\n"
            for op in operators:
                k, pk = self.new_keypair(f"{name}-op-{op}")
                op_keys[op] = k
                body += f"  - name: {op}\n    ssh_authorized_keys:\n      - \"{pk}\"\n"
        p = os.path.join(self.tmp, f"{name}.seed.yaml")
        open(p, "w").write(body)
        digest = sha256(p)
        if tamper in ("hash", "plant"):          # same keys, different password hash (ADR T3b iii)
            h2 = passwd_hash("other-" + pw)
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
        return {"img": img, "digest": digest, "password": pw, "hash": h, "admin_key": key, "op_keys": op_keys}

    def new_disk(self, name):
        d = os.path.join(self.tmp, f"{name}.qcow2")
        sh("qemu-img", "create", "-q", "-f", "qcow2", d, f"{self.disk_gib}G")
        v = os.path.join(self.tmp, f"{name}.vars.fd")
        shutil.copyfile(OVMF_VARS, v)
        return d, v

    def popen(self, args, **kw):
        """Host helper process registered for unconditional teardown."""
        p = subprocess.Popen(args, **kw)
        self.procs.append(p)
        return p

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
        text = re.sub(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", "<REDACTED-TOKEN>", text)
        return re.sub(r"\$6\$[A-Za-z0-9./$]+", "<REDACTED-HASH>", text)

    def finish(self):
        """Unconditional teardown: kill+wait every guest, save sanitized logs, write evidence, THEN delete temp files.
        Never raises (an original failure must not be masked); cleanup problems are recorded in evidence."""
        errs = []
        group_survivors = []
        for pr in self.procs:
            if getattr(pr, "_hoss_group", None) is not None:
                # Owned process group (own session): a reaped leader proves nothing about its members, so it is never treated as an
                # ordinary helper. Leader still pinned -> ownership-safe teardown (signals the group). Leader already reaped -> never
                # signal (the pgid may be stale); only an absence check can confirm. Unconfirmed => survivor, scratch retained.
                tear, gone = pr._hoss_group
                ok = getattr(pr, "_hoss_drained", False) is True and pr.returncode is not None
                try:
                    if not ok and pr.returncode is None:
                        ok = bool(tear(pr))
                    if not ok and pr.returncode is not None:
                        ok = bool(gone(pr.pid))
                        if ok:
                            pr._hoss_drained = True
                except Exception as e:
                    errs.append(f"drain owned group: {type(e).__name__}")
                    ok = False
                if not ok:
                    group_survivors.append("owned-process-group")
                for f in (getattr(pr, "stdout", None), getattr(pr, "stderr", None)):
                    try:
                        if f:
                            f.close()
                    except Exception:
                        pass
                continue
            try:
                if pr.poll() is None:
                    pr.kill()
                pr.wait(timeout=30)
                for f in (pr.stdout, pr.stderr):
                    if f:
                        f.close()
            except Exception as e:
                errs.append(f"kill helper: {type(e).__name__}")
        for vm in self.vms:
            try:
                vm.kill()
            except Exception as e:
                errs.append(f"kill {vm.name}: {type(e).__name__}")
        survivors = [vm.name for vm in self.vms if vm.alive()] + ["helper-process" for pr in self.procs
                                                                if getattr(pr, "_hoss_group", None) is None and pr.poll() is None] + group_survivors
        for vm in self.vms:
            try:
                self.save_log(vm)
            except Exception as e:
                errs.append(f"save_log {vm.name}: {type(e).__name__}")
        self.ev["guests_started"] = [vm.name for vm in self.vms]
        self.ev["guests_surviving_cleanup"] = survivors
        if group_survivors:
            self.ev["scratch_retained"] = "owned process group not confirmed drained"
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
        if not group_survivors:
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


def boot_installed(lab, name, disk, vars_fd, password, login_timeout=600, fwd=None):
    vm = lab.vm(name, disk, vars_fd, fwd=fwd)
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


NODES_CMD = "/var/lib/hoss/bin/k3s kubectl get nodes --no-headers 2>&1"
ACTIVE_CMD = "systemctl is-active hoss-k3s"
NODE_READY_RE = re.compile(r"\sReady\s")


def wait_node_converged(vm, timeout=600, interval=10, clock=None, sleep=None):
    """ONE monotonic budget (commands and sleeps included; no fresh budget, no late success) for: node Ready, then hoss-k3s exactly
    `active` (rc 0), then node Ready again in the SAME iteration. Type=notify makes `activating` (exact rc 3) a legitimate transient
    right after Ready; it alone is retried. Returns ("ok", seconds, nodes_output) or ("bad", state) for any other unit state
    (failed, inactive, malformed, rc/state mismatch, empty): never retried. Raises TimeoutError when the budget is exhausted."""
    clock = clock or time.monotonic
    sleep = sleep or time.sleep
    t0 = clock()

    def left():
        return timeout - (clock() - t0)

    def nap():
        r = left()
        if r <= 0:
            raise TimeoutError("node did not converge (Ready + hoss-k3s active) within the readiness budget")
        sleep(min(interval, r))

    def probe(cmd):
        # remaining time is checked before EACH probe; the probe timeout is the remaining budget (never extended to a minimum)
        r = left()
        if r <= 0:
            raise TimeoutError("node did not converge (Ready + hoss-k3s active) within the readiness budget")
        return vm.run(cmd, min(60, r))

    while True:
        rc, out = probe(NODES_CMD)
        if not (rc == 0 and NODE_READY_RE.search(out)):
            nap()
            continue
        rc, active = probe(ACTIVE_CMD)
        state = active.strip()      # the COMPLETE stripped response must be one state word: no last-token acceptance
        if rc == 3 and state == "activating":
            nap()
            continue
        if not (rc == 0 and state == "active"):
            return ("bad", state if re.fullmatch(r"[a-z-]{1,20}", state) else "unrecognised")
        rc, out = probe(NODES_CMD)   # Ready must still hold after the transition
        if left() <= 0:
            raise TimeoutError("node converged only after the readiness budget")
        if rc == 0 and NODE_READY_RE.search(out):
            return ("ok", clock() - t0, out)
        nap()


def verify_node(lab, vm, tag):
    res = wait_node_converged(vm)
    if res[0] == "bad":
        lab.step(f"{tag}: hoss-k3s active", False, state=res[1])
    t, out = res[1], res[2]
    lab.step(f"{tag}: node Ready", True, seconds=round(t, 1))
    lab.step(f"{tag}: hoss-k3s active", True)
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


# ---------------------------------------------------------------------------------------------------------------------
# Jumpbox acceptance (#83), OPT-IN: --tests jumpbox. Needs an ISO built with `jumpbox.mode: container` and the exact image
# tar (+ its sha256) that was pinned into it. There is no fallback and no skip: a missing/mismatching input aborts the run.
# Real guests only: operator SSH goes through user-mode hostfwd bound to 127.0.0.1 (guest egress stays blocked, restrict=on) to
# the guest's jumpbox port 22 and host-admin port 2222; every SSH call is bounded, key-only, and strictly host-key-checked
# against keys read independently over the serial console (never trust-on-first-use). Host admin operations (onboarding,
# revocation) run as root on the serial console exactly as an admin would. No token or private key is ever printed.
# ---------------------------------------------------------------------------------------------------------------------
JB_IMAGE_IN_ISO = "/hoss/artifacts/hoss-jumpbox-image.tar"
JB_IMAGE_IN_GUEST = "/var/lib/hoss/k3s/agent/images/hoss-jumpbox-image.tar"
EXPECT_KUBECTL = "v1.37.3"
EXPECT_HHFCTL = "0.148.2"
SSH_STEP_TIMEOUT = 30        # one bounded SSH call
JB_READY_DEADLINE = 300      # pod up + first successful sync + sshd listening
JB_REVOKE_DEADLINE = 120     # old session gone / old key refused after a host-admin removal
JB_RESTART_DEADLINE = 300    # container restart after a removal/replacement, then operators reconnect
PUBKEY_RE = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}")
PUBLINE_RE = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2} test-[A-Za-z0-9_-]+")
HOSTKEY_FAIL_RE = re.compile(r"Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|No ED25519 host key is known")
FORBIDDEN_CMDS = (   # server-side dry-run for mutations: an (unexpected) allow could not change the cluster
    "kubectl --context hoss get secrets -A",
    "kubectl --context hoss get secrets -n hoss-jumpbox",
    "kubectl --context hoss get pods -A",
    "kubectl --context hoss create namespace accept-forbidden --dry-run=server",
    "kubectl --context hoss delete node accept-nonexistent --dry-run=server",
    "kubectl --context hoss create clusterrolebinding accept-x --clusterrole=cluster-admin --user=accept-x --dry-run=server",
)


def validate_jumpbox_args(tests, tar, sha):
    """None when fine; otherwise the reason to abort before any guest is created. Applies ONLY to --tests jumpbox."""
    if tests != "jumpbox":
        return "--jumpbox-image-tar/--jumpbox-image-sha256 are only valid with --tests jumpbox" if (tar or sha) else None
    if not tar or not sha:
        return "--tests jumpbox requires --jumpbox-image-tar and --jumpbox-image-sha256 (no fallback)"
    if not SHA256_RE.fullmatch(sha):
        return "--jumpbox-image-sha256 must be 64 lowercase hex characters"
    if not os.path.isfile(tar):
        return "--jumpbox-image-tar is not a file"
    return None


def verify_iso_image(lab, iso, tar, expect_sha):
    """The supplied image tar must match the pinned sha AND be byte-identical to the copy carried by the ISO. Raises; never skips."""
    got = sha256(tar)
    if got != expect_sha:
        raise InstrumentationError("jumpbox image tar sha256 does not match --jumpbox-image-sha256")
    dst = os.path.join(lab.tmp, "iso-jumpbox-image.tar")
    try:
        r = subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", JB_IMAGE_IN_ISO, dst],
                           capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired):
        raise InstrumentationError("xorriso unavailable or timed out; cannot verify the ISO's jumpbox image")
    if r.returncode != 0 or not os.path.isfile(dst):
        raise InstrumentationError("ISO does not carry a jumpbox image (not a jumpbox-mode build?) or xorriso failed")
    iso_sha = sha256(dst)
    os.unlink(dst)
    if iso_sha != expect_sha:
        raise InstrumentationError("jumpbox image inside the ISO differs from the supplied tar")
    return iso_sha


def tree_sha256(root, rels):
    """Digest over the named files (path + content hash), so evidence ties the run to exact source bytes. Missing file raises."""
    h = hashlib.sha256()
    for rel in sorted(rels):
        h.update(rel.encode() + b"\0" + sha256(os.path.join(root, rel)).encode() + b"\n")
    return h.hexdigest()


def free_loopback_port(avoid=()):
    while True:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        if p not in avoid:
            return p


def parse_pubkey_line(text):
    """Exactly one well-formed 'ssh-ed25519 KEY [comment]' line (serial noise or extra lines are instrumentation faults)."""
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) != 1:
        raise InstrumentationError("host key probe did not return exactly one line")
    f = lines[0].split()
    if len(f) < 2 or not PUBKEY_RE.fullmatch(f[0] + " " + f[1]):
        raise InstrumentationError("host key probe returned a malformed key")
    return f[0] + " " + f[1]


def write_known_hosts(path, port, key):
    with open(path, "w") as f:
        f.write(f"[127.0.0.1]:{port} {key}\n")


def ssh_argv(key_path, known_hosts, port, user, remote_cmd):
    """Key-only, strict host-key check against ONLY the independently obtained key, no agent, bounded connect."""
    return ["ssh", "-p", str(port), "-i", key_path, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "IdentityAgent=none",
            "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR",
            f"{user}@127.0.0.1", remote_cmd]


def ssh_run(lab, argv, timeout=SSH_STEP_TIMEOUT):
    """(rc, stdout, stderr), redacted. A host-key failure is an instrumentation fault, never a 'refusal'. Timeout -> rc 124."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", "ssh timed out"
    out, err = lab.redact(r.stdout or "").strip(), lab.redact(r.stderr or "").strip()
    if HOSTKEY_FAIL_RE.search(err):
        raise InstrumentationError("strict SSH host-key verification failed; result is not usable as evidence")
    return r.returncode, out, err


def auth_denied(rc, err):
    return rc == 255 and "Permission denied" in err


def forbidden_ok(rc, text):
    """An unauthorized API operation must fail AND say Forbidden (not a transport/instrumentation error)."""
    return rc != 0 and re.search(r"forbidden", text, re.I) is not None


def wait_until(desc, fn, deadline, interval=3):
    """Poll fn() (truthy = done) until the deadline; raises TimeoutError naming only the step."""
    end = time.time() + deadline
    while True:
        v = fn()
        if v:
            return v
        if time.time() >= end:
            raise TimeoutError(f"timeout {deadline}s: {desc}")
        time.sleep(interval)


class Jb:
    """Per-instance SSH access: loopback hostfwd ports, known_hosts files, keys. Nothing here is secret except key files in lab.tmp."""

    def __init__(self, lab, name, seed):
        self.lab, self.name, self.seed = lab, name, seed
        self.jb_port = free_loopback_port()
        self.adm_port = free_loopback_port(avoid=(self.jb_port,))
        self.kh_jb = os.path.join(lab.tmp, f"{name}.known_hosts.jumpbox")
        self.kh_adm = os.path.join(lab.tmp, f"{name}.known_hosts.admin")
        self.keys = dict(seed["op_keys"])
        self.jb_hostkey = self.adm_hostkey = None

    @property
    def fwd(self):
        return [(self.jb_port, 22), (self.adm_port, 2222)]

    def op_argv(self, user, cmd):
        return ssh_argv(self.keys[user], self.kh_jb, self.jb_port, user, cmd)

    def op(self, user, cmd, timeout=SSH_STEP_TIMEOUT):
        return ssh_run(self.lab, self.op_argv(user, cmd), timeout)

    def admin(self, cmd, user="core", timeout=SSH_STEP_TIMEOUT):
        return ssh_run(self.lab, ssh_argv(self.seed["admin_key"], self.kh_adm, self.adm_port, user, cmd), timeout)

    def read_hostkeys(self, vm):
        """Independent channel: the serial console. Pod key lives on the jumpbox data volume; host key is the node's sshd key."""
        rc, out = vm.run("/var/lib/hoss/bin/k3s kubectl -n hoss-jumpbox exec deploy/jumpbox -- cat /data/hostkeys/ssh_host_ed25519_key.pub 2>/dev/null", 60)
        if rc != 0:
            raise InstrumentationError("could not read the jumpbox pod host key over the console")
        jb = parse_pubkey_line(out)
        rc, out = vm.run("cat /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null", 30)
        if rc != 0:
            raise InstrumentationError("could not read the host sshd key over the console")
        adm = parse_pubkey_line(out)
        write_known_hosts(self.kh_jb, self.jb_port, jb)
        write_known_hosts(self.kh_adm, self.adm_port, adm)
        self.jb_hostkey, self.adm_hostkey = jb, adm
        return jb, adm


def jb_pod_ready(vm):
    rc, out = vm.run("/var/lib/hoss/bin/k3s kubectl -n hoss-jumpbox get deploy jumpbox -o jsonpath='{.status.readyReplicas}' 2>/dev/null", 60)
    return rc == 0 and out.strip() == "1"


def start_session(lab, jb, user):
    """A live, authenticated operator session (benign `sleep`) held open by a registered helper process."""
    p = lab.popen(jb.op_argv(user, "echo SESSION-UP; exec sleep 3000"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    import select
    r, _, _ = select.select([p.stdout], [], [], SSH_STEP_TIMEOUT)
    line = p.stdout.readline().strip() if r else ""
    if line != "SESSION-UP":
        raise InstrumentationError(f"could not establish a live {user} session")
    return p


def host_admin_add(lab, vm, jb, name, tag):
    """Real host-admin onboarding on the console: a fresh keypair, public key only is written into the guest."""
    key, pub = lab.new_keypair(f"{jb.name}-{name}-{tag}")
    if not PUBLINE_RE.fullmatch(pub):
        raise InstrumentationError("generated public key has an unexpected format")
    path = f"/run/accept-{name}-{tag}.pub"
    rc, _ = vm.run(f"printf '%s\\n' '{pub}' > {path}", 30)
    if rc != 0:
        raise InstrumentationError("could not stage the public key on the guest")
    return key, path


def wait_replacement(lab, jb, vm, user, key, live):
    """Poll until the replacement key works. If it is accepted while the OLD session is still alive, publication preceded teardown."""
    jb.keys[user] = key

    def ok():
        rc, out, err = jb.op(user, "id -u")
        if rc == 0 and re.fullmatch(r"\d+", out):
            if live.poll() is None:
                raise InstrumentationError("replacement credentials were accepted while the old session was still alive")
            return int(out)
        return None
    return wait_until(f"replacement {user} login", ok, JB_RESTART_DEADLINE)


def jumpbox_checks(lab, vm, jb, tag):
    """Steady-state functional checks for one instance; every result is a recorded step."""
    rc, out, err = jb.op("alice", "id -un")
    lab.step(f"{tag}: operator SSH to jumpbox port (strict host key)", rc == 0 and out == "alice")
    rc, out, err = jb.admin("id -un")
    lab.step(f"{tag}: host admin SSH on port 2222 is the host, not the jumpbox", rc == 0 and out == "core")
    # alice's key against the host admin sshd must be refused (only the admin key is authorized there)
    rc2, out2, err2 = ssh_run(lab, ssh_argv(jb.keys["alice"], jb.kh_adm, jb.adm_port, "alice", "id -un"))
    lab.step(f"{tag}: operator is refused on host admin port", auth_denied(rc2, err2))
    rc3, out3, err3 = ssh_run(lab, ssh_argv(jb.seed["admin_key"], jb.kh_jb, jb.jb_port, "core", "id -un"))
    lab.step(f"{tag}: host admin user is refused on jumpbox port", auth_denied(rc3, err3))
    lab.step(f"{tag}: jumpbox and host sshd have distinct host keys", jb.jb_hostkey != jb.adm_hostkey)

    rc, out, err = jb.op("alice", "kubectl version --client 2>&1")
    lab.step(f"{tag}: shipped kubectl version", rc == 0 and EXPECT_KUBECTL in out, expected=EXPECT_KUBECTL)
    rc, out, err = jb.op("alice", "hhfctl --version 2>&1 || hhfctl version 2>&1")
    lab.step(f"{tag}: shipped hhfctl version", rc == 0 and EXPECT_HHFCTL in out, expected=EXPECT_HHFCTL)

    rc, out, err = jb.op("alice", "kubectl config get-contexts -o name")
    lab.step(f"{tag}: kubeconfig has the hoss context", rc == 0 and out.split() == ["hoss"], contexts=out.split())
    rc, out, err = jb.op("alice", "kubectl --context hoss get nodes --no-headers")
    lab.step(f"{tag}: --context hoss get nodes shows Ready", rc == 0 and re.search(r"\sReady\s", out) is not None)
    rc, out, err = jb.op("alice", "kubectl get nodes --no-headers")
    lab.step(f"{tag}: default context get nodes shows Ready", rc == 0 and re.search(r"\sReady\s", out) is not None)
    for cmd in FORBIDDEN_CMDS:
        rc, out, err = jb.op("alice", cmd + " 2>&1")
        lab.step(f"{tag}: unauthorized API operation denied ({cmd.split()[2]} {cmd.split()[3]})", forbidden_ok(rc, out + err))

    sa = {}
    uid = {}
    for u in ("alice", "bob"):
        rc, out, err = jb.op(u, "kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}'")
        sa[u] = out if rc == 0 else None
        rc, out, err = jb.op(u, "id -u")
        uid[u] = out if rc == 0 and re.fullmatch(r"\d+", out) else None
    lab.step(f"{tag}: per-operator Kubernetes identities", sa["alice"] == "system:serviceaccount:hoss-jumpbox:op-alice"
             and sa["bob"] == "system:serviceaccount:hoss-jumpbox:op-bob")
    lab.step(f"{tag}: per-operator unix uids differ", bool(uid["alice"] and uid["bob"]) and uid["alice"] != uid["bob"])
    # Storage isolation (real loop-mounted home filesystem): distinct device from the control state, bounded block + inode capacity.
    rc, out, err = jb.op("alice", "echo $(stat -c %d /data/home) $(stat -c %d /data); stat -f -c '%b %S %c' /data/home")
    ok_iso = False
    if rc == 0:
        ls = out.splitlines()
        try:
            dh, dd = ls[0].split()
            blocks, bsize, inodes = (int(x) for x in ls[1].split())
            ok_iso = dh != dd and blocks * bsize <= 1024 * 1048576 and inodes <= 16384
        except (ValueError, IndexError):
            ok_iso = False
    lab.step(f"{tag}: operator home is a separate filesystem with bounded blocks and inodes", ok_iso)
    rc, out = vm.run("findmnt -n -o SOURCE,FSTYPE,OPTIONS /var/lib/hoss/jumpbox-home/mnt; stat -c '%s %a %U' /var/lib/hoss/jumpbox-home/home.img", 60)
    lab.step(f"{tag}: host home mount is a root-only loop-mounted ext4 backing file (nosuid,nodev)",
             rc == 0 and "ext4" in out and "nosuid" in out and "nodev" in out and re.search(r"^1073741824 600 root$", out, re.M) is not None)
    # Per-operator quota isolation: each identity's home is its OWN fixed-size, inode-limited loop filesystem (no exhaustion demo:
    # the guarantee is read from the real mounts' statfs). Defaults: 128 MiB / 4096 inodes each, at most 8 slots incl. retired homes.
    slot_ok = True
    devs = {}
    for me in ("alice", "bob"):
        rc, out, err = jb.op(me, f"echo $(stat -c %d /data/home) $(stat -c %d /data) $(stat -c %d /data/home/{me}.{uid[me]}) "
                                 f"$(stat -c %u /data/home/{me}.{uid[me]}); stat -f -c '%b %S %c' /data/home/{me}.{uid[me]}")
        try:
            ls = out.splitlines()
            dpar, ddata, dme, owner = ls[0].split()
            blocks, bsize, inodes = (int(x) for x in ls[1].split())
            devs[me] = dme
            slot_ok = slot_ok and rc == 0 and len({dpar, ddata, dme}) == 3 and owner == uid[me] \
                and 0 < blocks * bsize <= 128 * 1048576 and 0 < inodes <= 4096
        except (ValueError, IndexError):
            slot_ok = False
    slot_ok = slot_ok and len(devs) == 2 and devs["alice"] != devs["bob"]
    lab.step(f"{tag}: each operator home is its own bounded filesystem (distinct device, <=128MiB, <=4096 inodes)", slot_ok)
    rc, out, err = jb.op("alice", f"touch /data/home/bob.{uid['bob']}/x 2>&1; echo rc=$?")
    lab.step(f"{tag}: an operator cannot write into another operator's home filesystem", "rc=0" not in out)
    rc, out = vm.run("findmnt -n -o TARGET,SOURCE,FSTYPE,OPTIONS -R /var/lib/hoss/jumpbox-home/mnt; "
                     "stat -c '%n %s %a %U' /var/lib/hoss/jumpbox-home/slots/*.img; ls /var/lib/hoss/jumpbox-home/slots/*.img | wc -l", 60)
    lab.step(f"{tag}: slot backing files are root-only 128MiB images, loop-mounted nosuid,nodev, one per identity",
             rc == 0 and len(re.findall(r"slots/\S+\.img 134217728 600 root", out)) >= 2 and out.count("nosuid") >= 3)
    rc, out, err = jb.op("alice", "cat /data/identities >/dev/null 2>&1; echo rc=$?")
    lab.step(f"{tag}: operators cannot read the control ledger", "rc=0" not in out)
    for me, other in (("alice", "bob"), ("bob", "alice")):
        rc, out, err = jb.op(me, "test -r /run/hoss/creds/%s/token && test -r /run/hoss/creds/%s/ca.crt" % (me, me))
        lab.step(f"{tag}: {me} can read own credential files", rc == 0)
        rc, out, err = jb.op(me, f"cat /run/hoss/creds/{other}/token >/dev/null")   # never printed; stdout discarded in the guest
        lab.step(f"{tag}: {me} cannot read {other}'s token", rc != 0 and "Permission denied" in err + out)
        rc, out, err = jb.op(me, f"ls -A /data/home/{other}.{uid[other]}/ 2>&1")
        lab.step(f"{tag}: {me} cannot enter {other}'s home", rc != 0 and "Permission denied" in out + err)


def jumpbox_acceptance(lab, tar, expect_sha, source_root):
    """Two independent guests, full lifecycle. Raises on the first failed requirement."""
    iso_sha = verify_iso_image(lab, lab.iso, tar, expect_sha)
    jb_src = os.path.join(source_root, "jumpbox")
    rels = sorted(os.path.relpath(os.path.join(d, f), source_root) for d, _, fs in os.walk(jb_src) for f in fs)
    lab.ev["jumpbox"] = {"image_tar_sha256": expect_sha, "image_in_iso_sha256": iso_sha,
                         "jumpbox_source_tree_sha256": tree_sha256(source_root, rels), "jumpbox_source_files": len(rels),
                         "harness_sha256": sha256(os.path.abspath(__file__)),
                         "expected_kubectl": EXPECT_KUBECTL, "expected_hhfctl": EXPECT_HHFCTL,
                         "ssh_forwarding": "127.0.0.1 only; guest egress blocked (restrict=on)"}
    lab.step("ISO carries the supplied jumpbox image (byte-identical)", True, sha256=expect_sha)
    ids, hostkeys = {}, {}
    for name in ("vmA", "vmB"):
        disk, v = lab.new_disk(name)
        seed = lab.make_seed(name, operators=("alice", "bob"))
        jb = Jb(lab, name, seed)
        vm, _, t_inst = install(lab, f"{name}-install", seed, disk, v)
        lab.save_log(vm)
        lab.step(f"T4 {name}: installer completed and powered off", True, seconds=round(t_inst, 1))
        vm, t_login = boot_installed(lab, f"{name}-boot1", disk, v, seed["password"], fwd=jb.fwd)
        lab.step(f"T7 {name}: boots without seed/ISO, console login", True, seconds_to_login=round(t_login, 1))
        check_state_mount(lab, vm, f"J {name}")
        wait_ready(vm)
        rc, out = vm.run(f"sha256sum {JB_IMAGE_IN_GUEST}", 120)
        m = re.fullmatch(r"([0-9a-f]{64})  " + re.escape(JB_IMAGE_IN_GUEST), out.strip()) if rc == 0 else None
        lab.step(f"J {name}: installed image on the state partition matches the pinned sha", bool(m) and m.group(1) == expect_sha)
        # real host-admin operation: converge the jumpbox now instead of waiting for the timer
        # the agent's own exit status is captured (a pipeline into tail would mask it); its output holds no credentials
        rc, out = vm.run("/opt/bin/hoss-jumpbox reconcile >/run/jb-reconcile.log 2>&1; echo HOSS_RC=$?; tail -n 12 /run/jb-reconcile.log", 400)
        lab.step(f"J {name}: host agent reconcile", rc == 0 and "HOSS_RC=0" in out and "reconciled" in out,
                 detail=lab.redact(out)[-800:])
        wait_until(f"{name} jumpbox deployment ready", lambda: jb_pod_ready(vm), JB_READY_DEADLINE, 5)
        verify_node(lab, vm, f"J {name}")
        ids[name] = identity(vm)
        hostkeys[name] = jb.read_hostkeys(vm)
        wait_until(f"{name} operator SSH", lambda: jb.op("alice", "true")[0] == 0, JB_READY_DEADLINE, 5)
        jumpbox_checks(lab, vm, jb, f"J {name}")
        # T8 against this jumpbox ISO's own installed state (operators/ledger/homes/audit log included in the scanned dirs)
        check_no_secret_leaks(lab, vm, f"T8 J {name} boot1", seed)

        # persistent state for bob (alice is the lifecycle subject below)
        rc, out, err = jb.op("bob", "printf 'm-%s\\n' $RANDOM$RANDOM > ~/.accept-marker && kubectl config set-context fabric-x --cluster=hoss --user=hoss >/dev/null && cat ~/.accept-marker")
        marker = out.strip()
        lab.step(f"J {name}: bob marker + extra context written", rc == 0 and re.fullmatch(r"m-\d+", marker) is not None)

        # add / remove / re-add with a fresh identity: sequential, then back-to-back (remove+add between two polls)
        rc, uid0 = jb.op("alice", "id -u")[:2]
        live = start_session(lab, jb, "alice")
        rc, _ = vm.run("/opt/bin/hoss-jumpbox remove alice", 300)
        lab.step(f"J {name}: host admin removal", rc == 0)
        wait_until("old alice session ended after removal", lambda: live.poll() is not None, JB_REVOKE_DEADLINE, 2)
        lab.step(f"J {name}: removed operator's live session ended", True)
        wait_until("bob reconnects after the restart boundary", lambda: jb.op("bob", "true")[0] == 0, JB_RESTART_DEADLINE, 5)
        rc, out, err = jb.op("alice", "true")
        lab.step(f"J {name}: removed operator's key is refused for a new session", auth_denied(rc, err))
        k1, p1 = host_admin_add(lab, vm, jb, "alice", "1")
        rc, _ = vm.run(f"/opt/bin/hoss-jumpbox add alice {p1}", 300)
        lab.step(f"J {name}: host admin re-add with a fresh key", rc == 0)
        jb.keys["alice"] = k1
        uid1 = wait_until("re-added alice login", lambda: (lambda r: int(r[1]) if r[0] == 0 and r[1].isdigit() else None)(jb.op("alice", "id -u")), JB_RESTART_DEADLINE, 5)
        lab.step(f"J {name}: re-added operator has a fresh uid", str(uid1) != uid0)
        rc, out, err = jb.op("alice", "test ! -e ~/.accept-marker && kubectl config get-contexts -o name")
        lab.step(f"J {name}: re-added operator starts with a clean home/context", rc == 0 and out.split() == ["hoss"])

        live2 = start_session(lab, jb, "alice")
        k2, p2 = host_admin_add(lab, vm, jb, "alice", "2")
        rc, _ = vm.run(f"/opt/bin/hoss-jumpbox remove alice && /opt/bin/hoss-jumpbox add alice {p2}", 600)
        lab.step(f"J {name}: back-to-back remove+re-add", rc == 0)
        uid2 = wait_replacement(lab, jb, vm, "alice", k2, live2)
        lab.step(f"J {name}: old session ended before replacement credentials were accepted", live2.poll() is not None)
        lab.step(f"J {name}: replacement identity is fresh", str(uid2) not in (uid0, str(uid1)))
        rc, out, err = ssh_run(lab, ssh_argv(k1, jb.kh_jb, jb.jb_port, "alice", "true"))
        lab.step(f"J {name}: previous key is refused after replacement", auth_denied(rc, err))

        # real reboot, then hard power-off: marker/context, host key, identity and operator access persist
        for kind in ("reboot", "power-off"):
            if kind == "reboot":
                vm.send("reboot")
                vm.wait_exit(120)
            else:
                vm.kill()
            lab.save_log(vm)
            vm, _ = boot_installed(lab, f"{name}-{kind}", disk, v, seed["password"], fwd=jb.fwd)
            check_state_mount(lab, vm, f"J {name} {kind}")
            t, _ = wait_ready_after_restart(vm)
            lab.step(f"J {name}: Ready after {kind}", True, seconds=round(t, 1))
            wait_until(f"{name} jumpbox ready after {kind}", lambda: jb_pod_ready(vm), JB_READY_DEADLINE, 5)
            wait_until(f"{name} operator SSH after {kind}", lambda: jb.op("bob", "true")[0] == 0, JB_READY_DEADLINE, 5)
            lab.step(f"J {name}: operator SSH after {kind} passes the pre-boot strict host key (stable per instance)", True)
            lab.step(f"J {name}: same jumpbox host key after {kind}", jb.read_hostkeys(vm) == hostkeys[name])
            rc, out, err = jb.op("bob", "cat ~/.accept-marker; kubectl config get-contexts -o name; kubectl config current-context")
            lines = out.split()
            lab.step(f"J {name}: bob marker/contexts survived {kind}", rc == 0 and lines[:1] == [marker] and set(lines[1:3]) == {"hoss", "fabric-x"} and lines[-1] == "hoss")
            rc, out, err = jb.op("bob", "kubectl --context hoss get nodes --no-headers")
            lab.step(f"J {name}: get nodes Ready after {kind}", rc == 0 and re.search(r"\sReady\s", out) is not None)
            lab.step(f"J {name}: re-added alice still logs in after {kind}", jb.op("alice", "id -u")[1] == str(uid2))
            lab.step(f"J {name}: same node identity after {kind}", identity(vm) == ids[name])
            if kind == "power-off":
                check_no_secret_leaks(lab, vm, f"T8 J {name} after power-off", seed)
            check_no_failed_units(lab, vm, f"J {name} {kind}")
        vm.kill()
        lab.save_log(vm)
    check_distinct(lab, ids["vmA"], ids["vmB"])
    lab.step("jumpbox SSH host keys differ between instances", hostkeys["vmA"][0] != hostkeys["vmB"][0])
    lab.step("host sshd keys differ between instances", hostkeys["vmA"][1] != hostkeys["vmB"][1])
    lab.ev["identities_redacted"] = {n: {k: hashlib.sha256(x.encode()).hexdigest()[:12] for k, x in d.items()} for n, d in ids.items()}
    lab.ev["jumpbox"]["host_key_fingerprints"] = {n: [hashlib.sha256(k.encode()).hexdigest()[:16] for k in ks] for n, ks in hostkeys.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--no-kvm", action="store_true", help="TCG; only for smoke, far too slow for k3s Ready")
    ap.add_argument("--tests", default="full", choices=["full", "negatives", "positive", "quick-install", "jumpbox"])
    ap.add_argument("--jumpbox-image-tar", help="--tests jumpbox only: the exact image tar pinned into the ISO")
    ap.add_argument("--jumpbox-image-sha256", help="--tests jumpbox only: its sha256 (must match the tar and the copy inside the ISO)")
    ap.add_argument("--disk-gib", type=int, default=60)
    ap.add_argument("--mem", type=int, default=8192)
    ap.add_argument("--max-seconds", type=int, default=7200, help="outer watchdog: tear down all guests and fail after this long")
    a = ap.parse_args()
    bad = validate_jumpbox_args(a.tests, a.jumpbox_image_tar, a.jumpbox_image_sha256)
    if bad:
        sys.exit(bad)
    if not OVMF_CODE:
        sys.exit("OVMF not found")
    lab = Lab(a.iso, a.out, kvm=not a.no_kvm, disk_gib=a.disk_gib, mem=a.mem)
    lab.ev.update({"iso": os.path.basename(a.iso), "iso_sha256": sha256(a.iso), "qemu": sh("qemu-system-x86_64", "--version").splitlines()[0],
                   "host_kernel": os.uname().release, "netdev": "user,restrict=on (guest egress blocked)", "mem_mib": a.mem, "disk_gib": a.disk_gib})
    def body():
        if a.tests == "jumpbox":
            jumpbox_acceptance(lab, a.jumpbox_image_tar, a.jumpbox_image_sha256, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            return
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
