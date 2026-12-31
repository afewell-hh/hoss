"""Fault-injection tests for the QEMU runner's teardown and evidence integrity. No real QEMU/KVM is used:
guests are replaced by tiny fake processes through the Lab.cmd_override seam. This does NOT test a boot."""
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("qemu_gate", os.path.join(os.path.dirname(HERE), "scripts", "qemu_offline_boot_test.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

# Fake guest: opens the serial socket given as argv[1], prints a banner (never a login prompt), then idles.
FAKE = r"""
import socket, sys, time
srv = socket.socket(socket.AF_UNIX); srv.bind(sys.argv[1]); srv.listen(1)
c, _ = srv.accept(); c.sendall(b"booting\n"); time.sleep(600)
"""


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # zombies count as gone
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


class Base(unittest.TestCase):
    def setUp(self):
        self._o = tempfile.TemporaryDirectory()
        self.out = os.path.join(self._o.name, "evidence")
        self.lab = gate.Lab("unused.iso", self.out, kvm=False)
        self.addCleanup(self._o.cleanup)
        self.addCleanup(lambda: [gate.VM.kill(vm) for vm in self.lab.vms])

    def fake_guest(self, name="g"):
        vm = self.lab.vm(name, "d.qcow2", "v.fd")
        sock = vm.sock_path
        vm.args = [sys.executable, "-c", FAKE, sock]
        return vm

    def evidence(self):
        with open(os.path.join(self.out, "evidence.json")) as f:
            return json.load(f)


class TeardownTests(Base):
    def run_failing(self, body):
        return gate.guarded(self.lab, body)

    def test_login_timeout_kills_guest_keeps_original_error_and_removes_tmp(self):
        pids = []

        def body():
            self.lab.cmd_override = None
            vm = self.fake_guest("login")
            vm.start()
            pids.append(vm.proc.pid)
            vm.expect(r"login: ", 1, "login prompt")   # never appears

        tmp = self.lab.tmp
        rc = self.run_failing(body)
        self.assertEqual(rc, 1)
        ev = self.evidence()
        self.assertIn("TimeoutError", ev["failure"])
        self.assertIn("login prompt", ev["failure"])
        self.assertEqual(ev["guests_surviving_cleanup"], [])
        self.assertFalse(pid_alive(pids[0]))
        self.assertFalse(os.path.exists(tmp))

    def test_assertion_failure_after_start_kills_guest(self):
        pids = []

        def body():
            vm = self.fake_guest("assert")
            vm.start()
            pids.append(vm.proc.pid)
            self.lab.step("deliberate failure", False)

        self.assertEqual(self.run_failing(body), 1)
        self.assertEqual(self.evidence()["failure"], "AssertionError: deliberate failure")
        self.assertFalse(pid_alive(pids[0]))

    def test_start_failure_before_socket_connection_kills_guest(self):
        pids = []

        def body():
            vm = self.lab.vm("nosock", "d", "v")
            vm.args = [sys.executable, "-c", "import time; time.sleep(600)"]   # never creates the socket
            vm.start_wait = 0.5
            try:
                vm.start()
            finally:
                pids.append(vm.proc.pid)

        self.assertEqual(self.run_failing(body), 1)
        self.assertIn("FileNotFoundError", self.evidence()["failure"])
        self.assertEqual(self.evidence()["guests_started"], ["nosock"])
        self.assertFalse(pid_alive(pids[0]))

    def _start_vm(self, code, wait=5.0):
        vm = self.lab.vm("s", "d", "v")
        vm.args = [sys.executable, "-c", code, vm.sock_path]
        vm.start_wait = wait
        return vm

    def test_delayed_listen_connects_without_relaunch(self):
        vm = self._start_vm("import socket,sys,time\ns=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);time.sleep(0.5);s.listen(1);time.sleep(30)")
        t0 = time.monotonic()
        vm.start()
        self.assertGreaterEqual(time.monotonic() - t0, 0.4)
        self.assertIsNotNone(vm.s)
        self.assertIsNone(vm.proc.poll())
        self.assertEqual(self.lab.vms.count(vm), 1)

    def test_immediate_listen_connects(self):
        vm = self._start_vm("import socket,sys,time\ns=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen(1);time.sleep(30)")
        vm.start()
        self.assertIsNotNone(vm.s)

    def test_never_listening_times_out_closed_and_bounded(self):
        vm = self._start_vm("import socket,sys,time\ns=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);time.sleep(30)", wait=0.6)
        t0 = time.monotonic()
        with self.assertRaises(ConnectionRefusedError):
            vm.start()
        self.assertLess(time.monotonic() - t0, 3)
        self.assertIsNone(vm.s)
        self.assertIsNone(vm.proc.poll())     # no relaunch; teardown is the caller's
        gate.VM.kill(vm)

    def test_early_exit_leaving_socket_reports_status_promptly(self):
        vm = self._start_vm("import socket,sys\ns=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);sys.stderr.write('boom');sys.exit(7)", wait=10)
        t0 = time.monotonic()
        with self.assertRaises(RuntimeError) as cm:
            vm.start()
        self.assertLess(time.monotonic() - t0, 5)
        self.assertIn("status 7", str(cm.exception))
        self.assertIn("boom", str(cm.exception))
        self.assertIsNone(vm.s)

    def test_other_connect_error_fails_immediately(self):
        vm = self._start_vm("import time;time.sleep(30)", wait=10)
        vm.sock_path = "/" + "x" * 300          # ENAMETOOLONG/OSError: not transient
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            vm.start()
        self.assertLess(time.monotonic() - t0, 2)
        self.assertIsNone(vm.s)
        gate.VM.kill(vm)

    def test_qemu_exiting_at_start_reports_start_error(self):
        def body():
            vm = self.lab.vm("dies", "d", "v")
            vm.args = [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"]
            vm.start()

        self.assertEqual(self.run_failing(body), 1)
        self.assertIn("qemu failed to start", self.evidence()["failure"])

    def test_interrupt_and_watchdog_signals_tear_down(self):
        pids = []

        def body():
            vm = self.fake_guest("sig")
            vm.start()
            pids.append(vm.proc.pid)
            raise gate.Interrupted("signal 15")

        self.assertEqual(self.run_failing(body), 130)
        self.assertFalse(pid_alive(pids[0]))
        with self.assertRaises(gate.Interrupted):
            gate._raise_interrupt(14, None)

    def test_success_path_also_tears_down_and_logs_sanitized(self):
        pids = []

        def body():
            vm = self.fake_guest("ok")
            vm.start()
            pids.append(vm.proc.pid)
            self.lab.secrets_.append("s3cr3t-pw")
            vm.expect(r"booting", 5)
            with open(vm.logfile, "wb") as f:   # stand-in for qemu's chardev logfile
                f.write(b"login ok s3cr3t-pw $6$abc$" + b"A" * 30 + b"\n")

        self.assertEqual(self.run_failing(body), 0)
        self.assertEqual(self.evidence()["result"], "PASS")
        self.assertFalse(pid_alive(pids[0]))
        with open(os.path.join(self.out, "ok.serial.sanitized.log"), "rb") as f:
            data = f.read()
        self.assertNotIn(b"s3cr3t-pw", data)
        self.assertNotIn(b"$6$abc", data)

    def test_cleanup_error_does_not_mask_failure(self):
        class Bad(gate.VM):
            def kill(self):
                raise OSError("kill failed")

        def body():
            self.lab.vms.append(Bad("bad", self.lab.tmp, "d", vars_fd="v", kvm=False))
            raise ValueError("original")

        self.assertEqual(self.run_failing(body), 1)
        ev = self.evidence()
        self.assertEqual(ev["failure"], "ValueError: original")
        self.assertTrue(ev["cleanup_errors"])


class TeardownVerdictTests(Base):
    def run_failing(self, body):
        return gate.guarded(self.lab, body)

    def _bad_guest(self, kill_raises, alive):
        class Bad(gate.VM):
            def kill(s):
                if kill_raises:
                    raise OSError("kill failed")
            def alive(s):
                return alive
        self.lab.vms.append(Bad("bad", self.lab.tmp, "d", vars_fd="v", kvm=False))

    def test_success_with_teardown_error_or_survivor_fails_and_persists(self):
        for kill_raises, alive in ((True, False), (False, True)):
            self.setUp()
            self._bad_guest(kill_raises, alive)
            rc = self.run_failing(lambda: None)
            self.assertEqual(rc, 1)
            ev = self.evidence()
            self.assertEqual(ev["result"], "FAIL")
            self.assertTrue(ev["teardown_failed"])
            self.assertIn("teardown", ev["failure"])

    def test_original_failure_preserved_when_teardown_also_fails(self):
        self._bad_guest(True, True)
        def body():
            raise ValueError("original")
        self.assertEqual(self.run_failing(body), 1)
        ev = self.evidence()
        self.assertEqual(ev["failure"], "ValueError: original")
        self.assertTrue(ev["teardown_failed"])

    def test_evidence_write_failure_fails_run_and_cleans_up(self):
        os.makedirs(os.path.join(self.lab.out, "evidence.json"))   # directory at the evidence path
        tmp = self.lab.tmp
        self._bad_guest(False, False)
        self.assertEqual(self.run_failing(lambda: None), 1)
        self.assertFalse(os.path.exists(tmp))

    def test_evidence_write_failure_keeps_primary_failure(self):
        os.makedirs(os.path.join(self.lab.out, "evidence.json"))
        def body():
            raise ValueError("original")
        self.assertEqual(self.run_failing(body), 1)
        self.assertEqual(self.lab.ev["failure"], "ValueError: original")

    def test_clean_success_still_passes(self):
        self.assertEqual(self.run_failing(lambda: None), 0)
        self.assertEqual(self.evidence()["result"], "PASS")


class PreexistingHistoryTests(unittest.TestCase):
    def test_history_off_keeps_existing_file_visible_to_t8_style_search(self):
        import subprocess, tempfile, shutil
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        hist = os.path.join(d, ".bash_history")
        secret = "PRE-EXISTING-SEED-HASH-LEAK-1234"
        with open(hist, "w") as f:
            f.write("echo " + secret + "\n")
        pat = os.path.join(d, "pat")
        with open(pat, "w") as f:
            f.write(secret + "\n")
        env = {"HOME": d, "HISTFILE": hist, "PATH": os.environ["PATH"]}
        r = subprocess.run(["bash", "-c", gate.HISTORY_OFF_CMD + "; true"], env=env, capture_output=True)
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("rm ", gate.HISTORY_OFF_CMD)
        with open(hist) as f:
            self.assertIn(secret, f.read())   # not deleted, not truncated
        g = subprocess.run(["grep", "-lF", "-f", pat, hist], capture_output=True, text=True)
        self.assertEqual(g.returncode, 0)     # the T8 search primitive still finds the leak


FRAG = r"""
import json, socket, sys, time
srv = socket.socket(socket.AF_UNIX); srv.bind(sys.argv[1]); srv.listen(1)
c, _ = srv.accept()
for chunk in json.loads(sys.argv[2]):
    time.sleep(0.8); c.sendall(chunk.encode())
time.sleep(600)
"""


FLOOD = r"""
import socket, sys, time
srv = socket.socket(socket.AF_UNIX); srv.bind(sys.argv[1]); srv.listen(1)
c, _ = srv.accept()
c.sendall(b"HOSS-INSTALL: COMPLETE\n")
c.sendall(b"x" * int(sys.argv[2]) + b"\nFINAL-LINE\n")   # blocks until the peer reads
"""


class WaitExitDrainTests(Base):
    def guest(self, script, *extra, name="flood"):
        vm = self.lab.vm(name, "d.qcow2", "v.fd")
        vm.args = [sys.executable, "-c", script, vm.sock_path, *extra]
        vm.start()
        return vm

    def test_wait_exit_drains_output_larger_than_socket_buffer(self):
        vm = self.guest(FLOOD, str(8 * 1024 * 1024))   # far above any unix socket buffer
        vm.expect(r"HOSS-INSTALL: COMPLETE", 20)
        vm.wait_exit(60)
        self.assertFalse(vm.alive())
        self.assertIn(b"FINAL-LINE", vm.buf)   # final output preserved

    def test_wait_exit_times_out_when_guest_never_exits_and_cleanup_kills(self):
        vm = self.guest(FRAG, "[]", name="idle")
        with self.assertRaises(TimeoutError):
            vm.wait_exit(2)
        pid = vm.proc.pid
        vm.kill()
        self.assertFalse(pid_alive(pid))

    def test_wait_exit_handles_eof_before_exit(self):
        eof = "import socket,sys,time\nsrv=socket.socket(socket.AF_UNIX);srv.bind(sys.argv[1]);srv.listen(1)\nc,_=srv.accept();c.close();time.sleep(1.5)\n"
        vm = self.guest(eof, name="eof")
        t0 = time.time()
        vm.wait_exit(30)
        self.assertFalse(vm.alive())
        self.assertLess(time.time() - t0, 10)


class RefusalFragmentationTests(Base):
    """The refusal line can arrive split anywhere; only a complete nonempty line is a diagnostic."""
    def guest(self, chunks, name="frag"):
        vm = self.lab.vm(name, "d.qcow2", "v.fd")
        vm.args = [sys.executable, "-c", FRAG, vm.sock_path, json.dumps(chunks)]
        vm.start()
        return vm

    def test_split_at_prefix_reason_and_newline_returns_full_reason(self):
        vm = self.guest(["boot noise\nHOSS-INSTALL: REFUSED: ", "no seed volume (lab", "el HOSS-SEED) attached", "\nlater\n"])
        self.assertEqual(gate.expect_refusal(vm, 20), "no seed volume (label HOSS-SEED) attached")

    def test_prefix_only_is_not_a_refusal(self):
        vm = self.guest(["HOSS-INSTALL: REFUSED: "])
        with self.assertRaises(TimeoutError):
            gate.expect_refusal(vm, 3)

    def test_reason_without_newline_is_not_complete(self):
        vm = self.guest(["HOSS-INSTALL: REFUSED: seed digest mis"])
        with self.assertRaises(TimeoutError):
            gate.expect_refusal(vm, 3)

    def test_boot_prefix_is_not_in_returned_diagnostic(self):
        vm = self.guest(["[  1.0] kernel noise\r\nHOSS-INSTALL: REFUSED: seed digest mismatch (x)\r\n"])
        self.assertEqual(gate.expect_refusal(vm, 10), "seed digest mismatch (x)")

    def test_positive_mode_is_selectable(self):
        src = open(os.path.join(os.path.dirname(HERE), "scripts", "qemu_offline_boot_test.py")).read()
        self.assertIn('"positive"', src)
        self.assertIn('if a.tests in ("full", "negatives"):', src)   # negatives never run for positive


class DiskHashTests(Base):
    def fake_img(self, script):
        p = os.path.join(self._o.name, "fake-qemu-img")
        with open(p, "w") as f:
            f.write("#!/bin/sh\n" + script + "\n")
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
        self.lab.qemu_img = p

    def test_success_control_returns_digest_of_stream(self):
        self.fake_img('for a; do o=$a; done; printf abc > "$o"')
        self.assertEqual(self.lab.disk_hash("x"), gate.hashlib.sha256(b"abc").hexdigest())
        self.assertEqual([f for f in os.listdir(self.lab.tmp) if f.startswith("diskhash-")], [])

    def test_empty_failed_conversion_raises(self):
        self.fake_img("echo 'qemu-img: could not open' >&2; exit 1")
        with self.assertRaisesRegex(RuntimeError, "convert failed"):
            self.lab.disk_hash("x")

    def test_partial_then_failed_conversion_raises(self):
        self.fake_img('for a; do o=$a; done; printf partial > "$o"; exit 1')
        with self.assertRaisesRegex(RuntimeError, "exit 1"):
            self.lab.disk_hash("x")

    def test_empty_successful_output_raises_and_cleans_up(self):
        self.fake_img("exit 0")
        with self.assertRaisesRegex(RuntimeError, "empty"):
            self.lab.disk_hash("x")
        self.assertEqual([f for f in os.listdir(self.lab.tmp) if f.startswith("diskhash-")], [])

    def test_two_failures_never_compare_equal_as_unchanged(self):
        self.fake_img("exit 2")
        with self.assertRaises(RuntimeError):
            self.lab.disk_hash("x") == self.lab.disk_hash("x")


@unittest.skipUnless(shutil.which("qemu-img"), "qemu-img (qemu-utils) not installed")
class RealQemuImgTests(Base):
    """Real qemu-img, tiny disk, no VM/KVM. Catches interoperability the fakes cannot (e.g. non-seekable output)."""
    def mk(self, name, content=None):
        d = os.path.join(self.lab.tmp, name)
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", d, "1M"], check=True)
        if content:
            subprocess.run(["qemu-io", "-c", f"write -P {content} 0 4096", "-f", "qcow2", d], check=True, capture_output=True)
        return d

    def test_real_control_is_stable_and_detects_change(self):
        d = self.mk("a.qcow2")
        h1 = self.lab.disk_hash(d)
        self.assertRegex(h1, r"^[0-9a-f]{64}$")
        self.assertEqual(h1, self.lab.disk_hash(d))
        self.assertNotEqual(h1, self.lab.disk_hash(self.mk("b.qcow2", "0x5a")))
        self.assertEqual([f for f in os.listdir(self.lab.tmp) if f.startswith("diskhash-")], [])

    def test_real_missing_and_garbage_disk_raise(self):
        with self.assertRaises(RuntimeError):
            self.lab.disk_hash(os.path.join(self.lab.tmp, "missing.qcow2"))
        g = os.path.join(self.lab.tmp, "garbage.qcow2")
        with open(g, "wb") as f:
            f.write(b"\0" * 100)
        # raw-probed garbage converts fine as raw; a truncated qcow2 header must not
        good = self.mk("t.qcow2")
        with open(good, "r+b") as f:
            f.truncate(20)
        with self.assertRaises(RuntimeError):
            self.lab.disk_hash(good)
        self.assertEqual([f for f in os.listdir(self.lab.tmp) if f.startswith("diskhash-")], [])


class FakeVM:
    """Scripted serial answers: [(substring, (rc, output))]; first match wins."""
    def __init__(self, answers):
        self.answers = answers

    def run(self, cmd, timeout=60):
        for key, ans in self.answers:
            if key in cmd:
                return ans
        return (0, "")


GOOD_PODS = "kube-system  coredns-1  1/1  Running  0  5m\nkube-system  helper-x  0/1  Completed  0  5m"
READY = ("get nodes", (0, "hoss-1   Ready   control-plane   2m"))


GOOD_IMGS = json.dumps({"images": [{"id": "sha256:a", "repoTags": ["docker.io/rancher/mirrored-pause:3.10.2"]},
                                   {"id": "sha256:b", "repoTags": ["docker.io/rancher/mirrored-coredns-coredns:1.15.0"]}]})


def probe(answers, tag="t"):
    lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
    try:
        gate.verify_node(lab, FakeVM(answers), tag)
        return lab, None
    except AssertionError as e:
        return lab, str(e)
    finally:
        lab.finish()


class FailedUnitTests(Base):
    def run_check(self, ans):
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            gate.check_no_failed_units(lab, FakeVM([("systemctl --failed", ans)]), "t")
            return lab
        finally:
            lab.finish()

    def test_empty_listing_with_rc0_passes(self):
        self.run_check((0, ""))

    def test_nonzero_rc_is_instrumentation_error_even_with_empty_output(self):
        with self.assertRaises(gate.InstrumentationError):
            self.run_check((1, ""))
        with self.assertRaises(gate.InstrumentationError):
            self.run_check((1, "Failed to connect to bus"))

    def test_listed_unit_fails(self):
        with self.assertRaises(AssertionError):
            self.run_check((0, "hoss-state.service loaded failed failed HOSS state"))

    def test_command_has_no_pipe_masking_rc(self):
        cmd = [c for _, c in [(0, "systemctl --failed --no-legend --plain --no-pager")]][0]
        import inspect
        src = inspect.getsource(gate.check_no_failed_units)
        self.assertNotIn("grep", src)
        self.assertNotIn("| ", cmd)


class ProbeIntegrityTests(Base):
    def test_check_pods_control_healthy(self):
        self.assertEqual(gate.check_pods(0, GOOD_PODS), (2, 0))

    def test_check_pods_counts_bad_rows(self):
        self.assertEqual(gate.check_pods(0, GOOD_PODS + "\nkube-system  x  0/1  CrashLoopBackOff  3  1m"), (3, 1))

    def test_check_pods_rejects_failed_empty_short_and_foreign_output(self):
        for rc, text in ((1, GOOD_PODS), (0, ""), (0, "   \n"), (0, "kube-system a 1/1"), (0, "error: connection refused"),
                         (0, "default  p  1/1  Running  0  1m")):
            with self.assertRaises(gate.InstrumentationError, msg=repr((rc, text))):
                gate.check_pods(rc, text)

    def test_verify_node_control_passes(self):
        lab, err = probe([READY, ("is-active", (0, "active")), ("get pods", (0, GOOD_PODS)), ("command -v curl", (0, "")),
                          ("CURLRC", (0, "CURLRC=28")), ("crictl", (0, GOOD_IMGS))])
        self.assertIsNone(err)

    def _fails_at(self, **over):
        base = dict([READY, ("is-active", (0, "active")), ("get pods", (0, GOOD_PODS)), ("command -v curl", (0, "")),
                     ("CURLRC", (0, "CURLRC=28")), ("crictl", (0, GOOD_IMGS))])
        base.update(over)
        answers = [(k, v) for k, v in base.items()]
        orig, gate.time.sleep = gate.time.sleep, lambda s: None
        try:
            return probe(answers)[1]
        finally:
            gate.time.sleep = orig

    def test_empty_is_active_output_is_a_failed_step_not_indexerror(self):
        self.assertEqual(self._fails_at(**{"is-active": (0, "")}), "t: hoss-k3s active")

    def test_missing_curl_is_not_counted_as_no_egress(self):
        self.assertEqual(self._fails_at(**{"command -v curl": (1, "")}), "t: curl present (egress probe is valid)")

    def test_wrong_curl_exit_is_not_isolation_evidence(self):
        self.assertEqual(self._fails_at(**{"CURLRC": (0, "CURLRC=127")}), "t: guest egress blocked")
        self.assertEqual(self._fails_at(**{"CURLRC": (0, "")}), "t: guest egress blocked")
        self.assertEqual(self._fails_at(**{"CURLRC": (0, "CURLRC=0")}), "t: guest egress blocked")

    def test_failed_crictl_is_not_image_evidence(self):
        self.assertEqual(self._fails_at(crictl=(1, "rancher not found: rancher")), "t: images imported from airgap tarball")

    def test_bad_image_inventories_fail(self):
        for rc, out in ((0, ""), (0, "rancher"), (0, "{}"), (0, '{"images": []}'), (0, '{"images": [{"repoTags": []}]}'),
                        (0, '{"images": [{"repoTags": ["docker.io/rancher/mirrored-pause:3.10.2"]}]}'), (0, "[1]"), (1, GOOD_IMGS)):
            with self.assertRaises(gate.InstrumentationError, msg=repr((rc, out))):
                gate.check_images(rc, out)
        self.assertEqual(gate.check_images(0, GOOD_IMGS), 2)

    def test_crictl_uses_hoss_data_dir_not_default(self):
        self.assertIn("K3S_DATA_DIR=/var/lib/hoss/k3s", gate.CRICTL_CMD)
        self.assertNotIn("/var/lib/rancher", gate.CRICTL_CMD)
        self.assertIn("-o json", gate.CRICTL_CMD)
        self.assertNotIn("2>&1", gate.CRICTL_CMD)   # stderr must not contaminate the JSON
        self.assertIn("2>/run/hoss-crictl.err", gate.CRICTL_CMD)

    def test_malformed_shapes_and_lookalikes_rejected(self):
        def inv(tags):
            return json.dumps({"images": [{"repoTags": tags}]})
        P, C = "docker.io/rancher/mirrored-pause:3.10.2", "docker.io/rancher/mirrored-coredns-coredns:1.15.0"
        bad = [inv([["mirrored-pause"], ["mirrored-coredns"]]), inv([1, 2]), inv("mirrored-pause"),
               json.dumps({"images": ["x"]}), json.dumps({"images": {}}), json.dumps([]), json.dumps({"images": [{"repoTags": None}]}),
               inv([P]), inv([C]),
               inv([P, "docker.io/rancher/mirrored-coredns-coredns:1.14.0"]),
               inv(["docker.io/rancher/mirrored-pause:3.10.20", C]),
               inv(["evil.io/rancher/mirrored-pause:3.10.2", C]),
               inv(["docker.io/evil/rancher/mirrored-pause:3.10.2", C]),
               inv(["x-mirrored-pause-mirrored-coredns", P + "x", C + "x"])]
        for out in bad:
            with self.assertRaises(gate.InstrumentationError, msg=out):
                gate.check_images(0, out)
        self.assertEqual(gate.check_images(0, inv([P, C])), 1)
        self.assertEqual(gate.check_images(0, inv(["rancher/mirrored-pause:3.10.2", C])), 1)

    def test_failure_includes_bounded_redacted_client_stderr(self):
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        lab.secrets_.append("s3cretpw")
        answers = [READY, ("is-active", (0, "active")), ("get pods", (0, GOOD_PODS)), ("command -v curl", (0, "")),
                   ("CURLRC", (0, "CURLRC=28")), ("images -o json", (1, "")), ("head -c", (0, "stat x: no such file s3cretpw"))]
        try:
            with self.assertRaises(AssertionError):
                gate.verify_node(lab, FakeVM(answers), "t")
            err = lab.ev["steps"][-1]["error"]
        finally:
            lab.finish()
        self.assertIn("no such file", err)
        self.assertNotIn("s3cretpw", err)

    def test_persistent_bad_pod_query_fails_after_bounded_wait(self):
        clock = [1000.0]
        orig = gate.time.time, gate.time.sleep
        gate.time.time = lambda: clock[0]
        gate.time.sleep = lambda s: clock.__setitem__(0, clock[0] + 100)
        try:
            lab, err = probe([READY, ("is-active", (0, "active")), ("get pods", (1, "")), ("command -v curl", (0, ""))])
        finally:
            gate.time.time, gate.time.sleep = orig
        self.assertEqual(err, "t: system pods Running/Completed")

    def test_transient_pending_pod_retries_then_passes(self):
        class Seq(FakeVM):
            n = 0
            def run(self, cmd, timeout=60):
                if "get pods" in cmd:
                    Seq.n += 1
                    return (0, GOOD_PODS + "\nkube-system  svc-x  0/1  ContainerCreating  0  1s") if Seq.n < 3 else (0, GOOD_PODS)
                return super().run(cmd, timeout)
        answers = [READY, ("is-active", (0, "active")), ("command -v curl", (0, "")), ("CURLRC", (0, "CURLRC=28")), ("crictl", (0, GOOD_IMGS))]
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        orig, gate.time.sleep = gate.time.sleep, lambda s: None
        try:
            gate.verify_node(lab, Seq(answers), "t")
        finally:
            gate.time.sleep = orig
            lab.finish()
        self.assertGreaterEqual(Seq.n, 3)

    def test_persistent_pending_pod_fails_after_bounded_wait(self):
        clock = [1000.0]
        orig = gate.time.time, gate.time.sleep
        gate.time.time = lambda: clock[0]
        gate.time.sleep = lambda s: clock.__setitem__(0, clock[0] + 100)
        try:
            lab, err = probe([READY, ("is-active", (0, "active")),
                              ("get pods", (0, GOOD_PODS + "\nkube-system  svc-x  0/1  Pending  0  1s"))])
        finally:
            gate.time.time, gate.time.sleep = orig
        self.assertEqual(err, "t: system pods Running/Completed")


class RestartPodHealthTests(Base):
    def run_pods(self, answer, fast=True):
        clock = [1000.0]
        orig = gate.time.time, gate.time.sleep
        gate.time.time = lambda: clock[0]
        gate.time.sleep = lambda s: clock.__setitem__(0, clock[0] + 100)
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            gate.wait_system_pods(lab, FakeVM([("get pods", answer)]), "T6 vmA after reboot")
            return None
        except AssertionError as e:
            return str(e)
        finally:
            gate.time.time, gate.time.sleep = orig
            lab.finish()

    def test_healthy_recovery_passes(self):
        self.assertIsNone(self.run_pods((0, GOOD_PODS)))

    def test_unhealthy_empty_or_failed_pods_fail(self):
        self.assertIsNotNone(self.run_pods((0, GOOD_PODS + "\nkube-system  coredns-x  0/1  CrashLoopBackOff  5  1m")))
        self.assertIsNotNone(self.run_pods((0, "")))
        self.assertIsNotNone(self.run_pods((1, "")))

    def test_both_restart_paths_and_both_vms_check_pods(self):
        src = open(gate.__file__).read()
        self.assertIn('wait_system_pods(lab, vm, f"T6 {name} after reboot")', src)
        self.assertIn('wait_system_pods(lab, vm, f"T6 {name} after hard power-off")', src)
        self.assertEqual(src.count("wait_system_pods(lab, vm,"), 4)  # definition + verify_node + 2 restart sites (in the vmA/vmB loop)


class SecretLeakTests(Base):
    H = "$6$saltsalt$" + "A" * 86
    PW = "pw-Zq9Xk2Lm4Np6Rs8Tv0"
    DONE = "T8LOG jr=0 dr=0 g=1\nT8SCAN-DONE"

    def seed(self):
        return {"hash": self.H, "password": self.PW}

    def run_check(self, scan, shadow=(0, "640 root"), ign=(0, "600 root")):
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        lab.secrets_.extend([self.H, self.PW])
        vm = FakeVM([("T8SCAN-DONE", scan), ("stat -c '%a %U' /etc/shadow", shadow), ("config.ign", ign)])
        try:
            gate.check_no_secret_leaks(lab, vm, "t", self.seed())
            return lab, None
        except (AssertionError, gate.InstrumentationError) as e:
            return lab, type(e).__name__
        finally:
            lab.finish()

    def test_clean_control_passes(self):
        self.assertIsNone(self.run_check((0, self.DONE))[1])

    def test_leak_in_any_location_fails(self):
        for out in ("/var/lib/hoss/k3s/x\n" + self.DONE, "/var/log/y\n" + self.DONE, "/etc/world-readable\n" + self.DONE,
                    "T8LOG jr=0 dr=0 g=0\nT8SCAN-DONE"):
            self.assertEqual(self.run_check((0, out))[1], "AssertionError", out)

    def test_probe_failures_fail_closed(self):
        for scan in ((1, self.DONE), (0, ""), (0, "T8GREPERR\n" + self.DONE), (0, "T8LOG jr=1 dr=0 g=1\nT8SCAN-DONE"),
                     (0, "T8LOG jr=0 dr=0 g=2\nT8SCAN-DONE"), (0, "T8LOG jr=0 dr=0 g=1"), (0, "garbage\n" + self.DONE),
                     (0, "T8SCAN-DONE")):
            self.assertEqual(self.run_check(scan)[1], "InstrumentationError", scan)

    def test_permitted_file_modes(self):
        self.assertEqual(self.run_check((0, self.DONE), shadow=(0, "644 root"))[1], "AssertionError")
        self.assertEqual(self.run_check((0, self.DONE), ign=(0, "644 root"))[1], "AssertionError")
        self.assertIsNone(self.run_check((0, self.DONE), shadow=(0, "600 root"), ign=(0, ""))[1])
        self.assertEqual(self.run_check((0, self.DONE), shadow=(0, ""))[1], "InstrumentationError")
        self.assertEqual(self.run_check((0, self.DONE), shadow=(1, "x"))[1], "InstrumentationError")
        self.assertEqual(self.run_check((0, self.DONE), ign=(0, "600 core"))[1], "InstrumentationError")

    def test_evidence_and_output_never_contain_secrets(self):
        lab, _ = self.run_check((0, "/etc/" + self.PW + "\n" + self.DONE))
        ev = open(os.path.join(lab.out, "evidence.json")).read()
        self.assertNotIn(self.PW, ev)
        self.assertNotIn(self.H, ev)

    def test_command_scans_contract_locations_and_excludes_only_permitted_files(self):
        cmd = gate.t8_scan_cmd(self.H, self.PW)
        for d in ("/var/lib/hoss", "/var/log", "/etc", "/run", "/usr/share/oem", "journalctl", "dmesg"):
            self.assertIn(d, cmd)
        self.assertNotIn("--exclude", cmd)
        self.assertIn("-e /etc/shadow -e /usr/share/oem/config.ign", cmd)
        with self.assertRaises(gate.InstrumentationError):
            gate.t8_scan_cmd("x'; rm -rf /; '", self.PW)

    def test_secrets_only_in_builtin_printf_never_in_other_argv(self):
        cmd = gate.t8_scan_cmd(self.H, self.PW)
        self.assertEqual(cmd.count(self.PW), 1)
        self.assertEqual(cmd.count(self.H), 1)
        self.assertIn("printf", cmd.split(self.H)[0].split(";")[-1])
        # scratch (pattern file, journal dump) is outside every scanned directory
        for f in (gate.T8_PATFILE, gate.T8_LOGTMP, gate.T8_LISTTMP):
            for d in gate.T8_DIRS.split():
                self.assertFalse(f.startswith(d + "/"), (f, d))

    def test_nested_journal_roots_are_scanned_despite_xdev(self):
        dirs = gate.T8_DIRS.split()
        for d in ("/var/log/journal", "/run/log/journal", "/var/lib/hoss", "/etc", "/root", "/home", "/tmp"):
            self.assertIn(d, dirs)

    def _real(self, files, extra=None, journal=None):
        import subprocess
        root = tempfile.mkdtemp()
        for d in ("etc", "var/lib/hoss", "var/log", "root", "home", "tmp", "run", "usr/share/oem", "scratch"):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        for rel, data in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "w") as fh:
                fh.write(data)
        if extra:
            extra(root)
        cmd = gate.t8_scan_cmd(self.H, self.PW)
        for a in ("/etc/shadow", "/usr/share/oem/config.ign"):
            cmd = cmd.replace(" " + a, " " + root + a)
        for d in gate.T8_DIRS.split():
            cmd = cmd.replace(" " + d + ";", " " + root + d + ";").replace(" " + d + " ", " " + root + d + " ")
        for c in (gate.T8_PATFILE, gate.T8_LOGTMP, gate.T8_LISTTMP):
            cmd = cmd.replace(c, root + "/scratch/" + os.path.basename(c))
        jsrc = "true"
        if journal is not None:
            jf = os.path.join(root, "scratch", "journal.export")
            with open(jf, "wb") as fh:
                fh.write(journal)
            jsrc = "cat " + jf
        cmd = cmd.replace("journalctl --no-pager -a --output=export >", jsrc + " >").replace("dmesg >>", "true >>")
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
        return root, r.stdout.split(), r.stdout

    def test_same_basename_files_elsewhere_are_scanned_on_a_real_tree(self):
        root, out, _ = self._real({"etc/shadow": self.PW, "var/lib/hoss/config.ign": self.PW,
                                   "var/lib/hoss/shadow": self.PW, "tmp/shadow": self.PW})
        self.assertNotIn(root + "/etc/shadow", out)
        for rel in ("var/lib/hoss/config.ign", "var/lib/hoss/shadow", "tmp/shadow"):
            self.assertIn(os.path.join(root, rel), out)

    def test_unexpected_credential_copies_are_found(self):
        # the three observed locations: shadow backup, Ignition runtime copy, a log (journal files are binary logs)
        root, out, text = self._real({"etc/shadow": self.H, "etc/shadow-": self.H, "run/ignition.json": self.H,
                                      "var/log/journal/x/system.journal": "xx" + self.PW})
        for rel in ("etc/shadow-", "run/ignition.json", "var/log/journal/x/system.journal"):
            self.assertIn(os.path.join(root, rel), out)
        self.assertNotIn("T8GREPERR", text)
        self.assertNotIn(root + "/etc/shadow", out)

    def test_clean_tree_with_special_run_entries_has_no_error(self):
        import socket
        def extra(root):
            os.mkfifo(root + "/run/some.fifo")
            sk = socket.socket(socket.AF_UNIX); sk.bind(root + "/run/some.sock"); self._sk = sk
            os.symlink("/nonexistent/target", root + "/run/dangling")
            os.makedirs(root + "/run/netns")   # directory that on a node holds nsfs bind mounts
        root, out, text = self._real({"etc/shadow": self.H}, extra)
        self._sk.close()
        self.assertEqual([o for o in out if o.startswith("/")], [])
        self.assertNotIn("T8GREPERR", text)
        self.assertIn("T8SCAN-DONE", text)

    def test_unreadable_regular_file_fails_closed(self):
        if os.geteuid() == 0:
            self.skipTest("root can read mode-000 files")
        def extra(root):
            os.chmod(root + "/var/lib/hoss/locked", 0)
        root, out, text = self._real({"var/lib/hoss/locked": "data"}, extra)
        self.assertIn("T8GREPERR", text)
        with self.assertRaises(gate.InstrumentationError):
            gate.evaluate_leak_scan(0, text)

    def _export_entry(self, cmdline):
        # journalctl --output=export: text fields as NAME=value, binary/multiline fields as NAME\n<le64 len>data\n
        import struct
        data = cmdline.encode()
        return (b"__CURSOR=s=abc\nSYSLOG_IDENTIFIER=sudo\nMESSAGE=ok\n_CMDLINE\n" + struct.pack("<Q", len(data)) + data + b"\n\n")

    def test_credential_in_decoded_cmdline_field_is_found(self):
        # the short/-a output omits _CMDLINE; the export format carries every decoded field
        entry = self._export_entry("useradd -p " + self.H + " x")
        root, out, text = self._real({"etc/shadow": self.H}, journal=entry)
        self.assertIn("T8LOG jr=0 dr=0 g=0", text)
        self.assertNotIn(self.H, text)
        leaks = gate.evaluate_leak_scan(0, text)
        self.assertTrue(any(l.startswith("journal/dmesg") for l in leaks))

    def test_text_cmdline_field_is_attributed_by_name_only(self):
        entry = b"_CMDLINE=login " + self.PW.encode() + b"\nMESSAGE=x\n\n"
        root, out, text = self._real({"etc/shadow": self.H}, journal=entry)
        self.assertIn("T8SRC _CMDLINE", text)
        self.assertNotIn(self.PW, text)

    def test_clean_export_journal_passes(self):
        root, out, text = self._real({"etc/shadow": self.H}, journal=self._export_entry("ls -l /etc"))
        self.assertIn("T8LOG jr=0 dr=0 g=1", text)
        self.assertEqual(gate.evaluate_leak_scan(0, text), [])

    def test_journal_match_is_attributed_to_identifier_not_value(self):
        out = "T8SRC SYSLOG_IDENTIFIER\nT8LOG jr=0 dr=0 g=0\nT8SCAN-DONE"
        leaks = gate.evaluate_leak_scan(0, out)
        self.assertEqual(len(leaks), 1)
        self.assertTrue(leaks[0].startswith("journal/dmesg via SYSLOG_IDENTIFIER"))

    def test_wired_into_positive_path(self):
        import inspect
        # Per-path wiring (no global count): positive path (main) and jumpbox path each scan after boot1 AND after power-off.
        pos = inspect.getsource(gate.main)
        self.assertIn('check_no_secret_leaks(lab, vm, f"T8 {name} boot1", seed)', pos)
        self.assertIn('check_no_secret_leaks(lab, vm, f"T8 {name} after power-off", seed)', pos)
        self.assertEqual(pos.count("check_no_secret_leaks(lab, vm,"), 2)
        jb = inspect.getsource(gate.jumpbox_acceptance)
        self.assertIn('check_no_secret_leaks(lab, vm, f"T8 J {name} boot1", seed)', jb)
        self.assertIn('check_no_secret_leaks(lab, vm, f"T8 J {name} after power-off", seed)', jb)
        self.assertEqual(jb.count("check_no_secret_leaks(lab, vm,"), 2)
        # the definition exists exactly once and these four calls are the only call sites in the module
        src = open(gate.__file__).read()
        self.assertEqual(src.count("def check_no_secret_leaks(lab, vm, tag, seed)"), 1)
        self.assertEqual(src.count("check_no_secret_leaks(lab, vm,"), 5)


class PersistenceTests(Base):
    def lab_run(self, rc, out):
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        try:
            gate.check_persistence(lab, FakeVM([("cmp ", (rc, out))]), "t")
            return None
        except AssertionError as e:
            return str(e)
        finally:
            lab.finish()

    def test_control_passes(self):
        self.assertIsNone(self.lab_run(0, "b"))

    def test_changed_or_missing_marker_fails(self):
        self.assertIsNotNone(self.lab_run(1, "cmp: /var/lib/hoss/marker: No such file or directory"))
        self.assertIsNotNone(self.lab_run(1, "/var/lib/hoss/marker /var/lib/hoss/marker.ref differ: byte 8"))

    def test_missing_configmap_fails(self):
        self.assertIsNotNone(self.lab_run(1, 'Error from server (NotFound): configmaps "hoss-marker" not found'))

    def test_wrong_configmap_value_fails(self):
        self.assertIsNotNone(self.lab_run(0, "x"))
        self.assertIsNotNone(self.lab_run(0, "wrongb"))
        self.assertIsNotNone(self.lab_run(0, "bb"))

    def test_extra_output_fails(self):
        self.assertIsNotNone(self.lab_run(0, "b\nError from server"))
        self.assertIsNotNone(self.lab_run(0, "warning: x\nb"))
        self.assertIsNotNone(self.lab_run(0, ""))

    def test_probe_runs_for_both_restart_paths(self):
        src = open(gate.__file__).read()
        self.assertIn('check_persistence(lab, vm, f"T6 {name} after reboot")', src)
        self.assertIn('check_persistence(lab, vm, f"T6 {name} after hard power-off")', src)
        self.assertEqual(src.count("check_persistence(lab, vm,"), 3)  # definition + 2 call sites

    def test_command_checks_file_contents_and_object(self):
        self.assertIn("cmp /var/lib/hoss/marker /var/lib/hoss/marker.ref", gate.PERSIST_CMD)
        self.assertIn("configmap hoss-marker", gate.PERSIST_CMD)


class RedactionTests(Base):
    def test_timed_out_command_with_secret_never_reaches_stderr_or_evidence(self):
        import contextlib, io
        pw = "Syn7hetic-Passw0rd_canary"
        self.lab.secrets_.append(pw)

        def body():
            vm = self.fake_guest("cmd")
            vm.start()
            vm.send = lambda line: None
            vm.run(f"grep -r {pw} /var/lib", timeout=1)
            self.lab.step(f"leaky step {pw}", False, detail=pw)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = gate.guarded(self.lab, body)
        self.assertEqual(rc, 1)
        ev_text = open(os.path.join(self.out, "evidence.json")).read()
        self.assertNotIn(pw, err.getvalue())
        self.assertNotIn(pw, ev_text)
        self.assertIn("TimeoutError", ev_text)

    def test_every_evidence_field_is_sanitized(self):
        pw = "Syn7hetic-Passw0rd_canary"
        self.lab.secrets_.append(pw)
        self.lab.ev["note"] = f"x {pw} y"
        self.lab.ev["steps"].append({"step": pw, "ok": True})
        self.lab.finish()
        self.assertNotIn(pw, open(os.path.join(self.out, "evidence.json")).read())




def ident_answers(n="a", **over):
    mid = ("%032x" % (0xa if n == "a" else 0xb))
    uu = lambda k: "%08x-0000-4000-8000-%012x" % (k, k)
    ca = ("%064x" % (0xca if n == "a" else 0xcb))
    base = {"machine-id": (0, mid), "instance-id": (0, uu(1 if n == "a" else 2)), "kubectl": (0, uu(3 if n == "a" else 4)),
            "sha256sum": (0, f"{ca}  {gate.CA_PATH}"), "hostname": (0, "hoss-" + n)}
    base.update(over)
    return list(base.items())


class IdentityProbeTests(Base):
    def test_valid_control(self):
        d = gate.identity(FakeVM(ident_answers("a")))
        self.assertEqual(set(d), {"machine_id", "instance_id", "node_uid", "cluster_ca_sha256", "hostname"})
        self.assertEqual(d["hostname"], "hoss-a")
        self.assertEqual(len(d["cluster_ca_sha256"]), 64)

    def test_each_field_rejects_nonzero_empty_malformed_and_extra(self):
        good = dict(ident_answers("a"))
        for key in good:
            bad = [(1, good[key][1]), (0, ""), (0, "   "), (0, "garbage!"), (0, good[key][1] + " extra"),
                   (0, "cat: x: No such file or directory"), (0, good[key][1] + "\nsecond")]
            for ans in bad:
                with self.assertRaises(gate.InstrumentationError, msg=f"{key} {ans!r}"):
                    gate.identity(FakeVM(ident_answers("a", **{key: ans})))

    def test_ca_hash_failure_text_with_exit0_is_rejected(self):
        with self.assertRaises(gate.InstrumentationError):
            gate.identity(FakeVM(ident_answers("a", sha256sum=(0, "sha256sum: " + gate.CA_PATH + ": No such file or directory"))))
        with self.assertRaises(gate.InstrumentationError):  # right hash, wrong file
            gate.identity(FakeVM(ident_answers("a", sha256sum=(0, "%064x  /etc/passwd" % 1))))

    def test_command_has_no_pipeline_that_masks_hash_failure(self):
        seen = []
        class Rec(FakeVM):
            def run(self, cmd, timeout=60):
                seen.append(cmd)
                return super().run(cmd, timeout)
        gate.identity(Rec(ident_answers("a")))
        self.assertFalse([c for c in seen if "sha256sum" in c and "|" in c])

    def test_distinct_vms_pass(self):
        gate.check_distinct(gate.Lab("u.iso", tempfile.mkdtemp(), kvm=False), gate.identity(FakeVM(ident_answers("a"))), gate.identity(FakeVM(ident_answers("b"))))

    def test_identical_identity_fails_uniqueness(self):
        a = gate.identity(FakeVM(ident_answers("a")))
        with self.assertRaises(AssertionError):
            gate.check_distinct(gate.Lab("u.iso", tempfile.mkdtemp(), kvm=False), a, dict(a))

    def test_distinct_failure_messages_never_pass_uniqueness(self):
        # every probe fails with a VM-specific message: identity() must raise, so no pair is ever compared
        for n in ("a", "b"):
            fail = {k: (1, f"probe failed on vm{n.upper()}") for k, _ in ident_answers(n)}
            with self.assertRaises(gate.InstrumentationError):
                gate.identity(FakeVM(list(fail.items())))
        lab = gate.Lab("u.iso", tempfile.mkdtemp(), kvm=False)
        with self.assertRaises(gate.InstrumentationError):
            gate.check_distinct(lab, {"machine_id": "", "instance_id": "x"}, {"machine_id": "", "instance_id": "y"})


def _pairs(args, flag):
    return [args[i + 1] for i, a in enumerate(args) if a == flag and i + 1 < len(args)]


class BootOrderTests(Base):
    """QEMU argument controls: deterministic firmware boot order. Source-level only; real firmware needs the KVM run."""

    def _check(self, args):
        drives = [d for d in _pairs(args, "-drive") if "id=osdisk" in d]
        self.assertEqual(len(drives), 1)
        self.assertIn("if=none", drives[0])
        # no implicit second attachment of the same image
        self.assertEqual(sum(1 for d in _pairs(args, "-drive") if "d.qcow2" in d), 1)
        devs = [d for d in _pairs(args, "-device") if "drive=osdisk" in d]
        self.assertEqual(len(devs), 1)
        return devs[0]

    def test_install_boots_iso_first_then_disk(self):
        vm = self.lab.vm("i", "d.qcow2", "v.fd", iso="x.iso", seed="s.img")
        disk = self._check(vm.args)
        cd = [d for d in _pairs(vm.args, "-device") if "drive=cd0" in d][0]
        self.assertIn("bootindex=0", cd)
        self.assertIn("bootindex=1", disk)
        self.assertFalse([d for d in _pairs(vm.args, "-device") if "drive=seed" in d and "bootindex" in d])

    def test_disk_only_boot_has_priority_zero_and_no_media(self):
        vm = self.lab.vm("b", "d.qcow2", "v.fd")
        disk = self._check(vm.args)
        self.assertIn("bootindex=0", disk)
        self.assertFalse([a for a in vm.args if "media=cdrom" in a])
        self.assertIn("user,id=n0,restrict=on", vm.args)

    def test_uefi_shell_fails_fast(self):
        vm = self.lab.vm("s", "d.qcow2", "v.fd")
        vm.args = [sys.executable, "-c",
                   "import socket,sys,time\n"
                   "s=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen(1);c,_=s.accept()\n"
                   "c.sendall(b'starting Boot0002\\nShell> ');time.sleep(30)", vm.sock_path]
        orig = self.lab.vm
        self.lab.vm = lambda *a, **k: vm
        t0 = time.time()
        with self.assertRaises(RuntimeError) as cm:
            gate.boot_installed(self.lab, "s", "d.qcow2", "v.fd", "pw", login_timeout=20)
        self.assertLess(time.time() - t0, 15)
        self.assertIn("UEFI shell", str(cm.exception))
        self.lab.vm = orig


class StateStartupTests(Base):
    PW = "S3cretPw-canary"

    def run_check(self, answers, wait=90, ticks=100):
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        lab.secrets_.append(self.PW)
        clock = [1000.0]
        orig = gate.time.time, gate.time.sleep
        gate.time.time = lambda: clock[0]
        gate.time.sleep = lambda s: clock.__setitem__(0, clock[0] + ticks)
        try:
            gate.check_state_mount(lab, FakeVM(answers), "t", wait=wait)
            return lab, None
        except gate.StateStartupError as e:
            return lab, str(e)
        finally:
            gate.time.time, gate.time.sleep = orig

    OK = [("ActiveState", (0, "ActiveState=active\nResult=success")), ("mountpoint", (0, "")), ("test -x", (0, ""))]

    def test_valid_startup_passes_without_diagnostics(self):
        lab, err = self.run_check(self.OK)
        self.assertIsNone(err)
        self.assertNotIn("diagnostics", lab.ev)

    def test_failed_unit_collects_diagnostics_and_raises(self):
        lab, err = self.run_check([("ActiveState", (0, "ActiveState=failed\nResult=exit-code")),
                                   ("journalctl", (0, "refusing: partition mismatch")), ("lsblk", (0, "vda disk"))])
        self.assertEqual(err, "t: hoss-state.service failed")
        d = lab.ev["diagnostics"]["t"]
        self.assertIn("partition mismatch", d["journal_hoss_state"]["output"])
        self.assertEqual(set(d), {k for k, _ in gate.DIAG_CMDS})

    def test_missing_binary_with_active_unit_fails(self):
        lab, err = self.run_check([("ActiveState", (0, "ActiveState=active\nResult=success")), ("mountpoint", (0, "")), ("test -x", (1, ""))])
        self.assertEqual(err, "t: state unit active but k3s binary missing")
        self.assertIn("t", lab.ev["diagnostics"])

    def test_active_missing_or_bad_result_never_passes(self):
        for out, msg in (("ActiveState=active", "Result property missing"),
                         ("ActiveState=active\nResult=", "Result is not success"),
                         ("ActiveState=active\nResult=exit-code", "Result is not success"),
                         ("ActiveState=active\nResult=Success", "Result is not success")):
            lab, err = self.run_check([("ActiveState", (0, out)), ("mountpoint", (0, "")), ("test -x", (0, ""))])
            self.assertIsNotNone(err, out)
            self.assertIn(msg, err)
            self.assertIn("t", lab.ev["diagnostics"])

    def test_findmnt_commands_are_independent_target_lookups(self):
        cmds = dict(gate.DIAG_CMDS)
        self.assertNotIn("findmnt_root_state", cmds)
        self.assertEqual(cmds["findmnt_root"], "findmnt -n -o TARGET,SOURCE,MAJ:MIN --target /")
        self.assertEqual(cmds["findmnt_state"], "findmnt -n -o TARGET,SOURCE,MAJ:MIN --target /var/lib/hoss")

    @unittest.skipUnless(shutil.which("findmnt"), "findmnt not installed")
    def test_findmnt_forms_run_on_real_linux(self):
        # Benign: real findmnt, syntax/selection check. A path that is not itself a mountpoint resolves to its
        # containing filesystem, so /var/lib/hoss (absent on a CI host) still yields that backing fs, not an error.
        for key in ("findmnt_root", "findmnt_state"):
            cmd = dict(gate.DIAG_CMDS)[key].replace("/var/lib/hoss", "/tmp")
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(len(r.stdout.strip().splitlines()), 1, r.stdout)
            self.assertRegex(r.stdout.split()[-1], r"^\d+:\d+$")

    def test_unmounted_fails(self):
        _, err = self.run_check([("ActiveState", (0, "ActiveState=active\nResult=success")), ("mountpoint", (1, ""))])
        self.assertIn("not mounted", err)

    def test_malformed_query_is_bounded_failure_not_pass(self):
        _, err = self.run_check([("ActiveState", (1, "")), ])
        self.assertEqual(err, "t: state unit query failed or malformed")

    def test_activating_then_active_passes(self):
        class Seq(FakeVM):
            n = 0
            def run(self, cmd, timeout=60):
                if "-p ActiveState" in cmd:
                    Seq.n += 1
                    return (0, "ActiveState=activating") if Seq.n < 3 else (0, "ActiveState=active\nResult=success")
                return super().run(cmd, timeout)
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        orig = gate.time.sleep
        gate.time.sleep = lambda s: None
        try:
            gate.check_state_mount(lab, Seq([]), "t")
        finally:
            gate.time.sleep = orig
        self.assertGreaterEqual(Seq.n, 3)

    def test_diagnostics_redacted_bounded_and_failures_do_not_mask(self):
        class Boom(FakeVM):
            def run(self, cmd, timeout=60):
                if "lsblk" in cmd:
                    raise TimeoutError("x")
                if "journalctl" in cmd:
                    return (0, "pw=" + StateStartupTests.PW + " " + "A" * 10000)
                return super().run(cmd, timeout)
        lab = gate.Lab("unused.iso", tempfile.mkdtemp(), kvm=False)
        lab.secrets_.append(self.PW)
        d = gate.collect_state_diagnostics(lab, Boom([]), "t")
        self.assertNotIn(self.PW, json.dumps(lab.ev))
        self.assertLessEqual(len(d["journal_hoss_state"]["output"]), gate.DIAG_MAX)
        self.assertIn("error", d["lsblk"])

    def test_commands_are_fixed_and_exclude_secrets(self):
        joined = " ".join(c for _, c in gate.DIAG_CMDS)
        for bad in ("kubeconfig", "shadow", "token", "seed", "k3s.service", "-u hoss-k3s"):
            self.assertNotIn(bad, joined.replace("hoss-k3s.service -p", ""))


class TerminalControlTests(Base):
    """Captured Flatcar OSC 3008 tags must not contaminate command output; plain text and rc are preserved."""
    OSC = b"\x1b]3008;boot_id=abc;user=root;comm=systemctl;type=command\x1b\\"
    OSC_END = b"\x1b]3008;boot_id=abc;type=command;exit=0\x07"

    def vm(self):
        return gate.VM("t", "/tmp", "d", vars_fd="v", kvm=False)

    def feed(self, chunks):
        vm = self.vm()
        for c in chunks:
            vm.ingest(c)
        return vm

    def run_framed(self, chunks, tag="abcd"):
        vm = self.feed(chunks)
        out = vm.expect(rf"__END{tag}__\d+\s", 1, "x")
        return gate.VM.frame(out, tag)

    def test_repainted_prompt_and_command_echo_removed(self):
        for n in (1, 2, 3):
            echo = b"root@hoss ~ # systemctl show; echo __ENDabcd__$?\n"
            raw = echo * n + self.OSC + b"ActiveState=active\nResult=success\n__ENDabcd__0\n"
            rc, body = self.run_framed([raw])
            self.assertEqual((rc, self.props(body)), (0, {"ActiveState": "active", "Result": "success"}), n)
            self.assertNotIn("root@hoss", body)
            for cut in range(0, len(raw), 7):
                self.assertEqual(self.run_framed([raw[:cut], raw[cut:]]), (rc, body))

    def test_repaint_keeps_warnings_nonzero_rc_and_wrongb(self):
        echo = b"root@hoss ~ # c; echo __ENDabcd__$?\n"
        rc, body = self.run_framed([echo * 2 + b"warning: x\nb\n__ENDabcd__3\n"])
        self.assertEqual((rc, body), (3, "warning: x\nb"))
        _, body = self.run_framed([echo * 2 + b"wrongb\n__ENDabcd__0\n"])
        self.assertNotEqual(body, "b")

    def props(self, body):
        return dict(l.split("=", 1) for l in body.splitlines() if "=" in l)

    def test_osc_between_echo_and_output_is_removed(self):
        raw = b"systemctl show; echo __ENDabcd__$?\n" + self.OSC + b"ActiveState=active\nResult=success\n__ENDabcd__0\n"
        rc, body = self.run_framed([raw])
        self.assertEqual(rc, 0)
        self.assertEqual(self.props(body), {"ActiveState": "active", "Result": "success"})
        self.assertNotIn("\x1b", body)

    def test_bel_and_st_terminators_and_csi(self):
        raw = b"\x1b[0m" + self.OSC_END + self.OSC + b"ok\r\n" + self.OSC_END
        self.assertEqual(self.feed([raw]).buf, b"ok\n")

    def test_sequence_split_across_reads(self):
        raw = b"echo __ENDabcd__$?\n" + self.OSC + b"ActiveState=active\n__ENDabcd__0\n"
        for cut in range(len(raw)):
            rc, body = self.run_framed([raw[:cut], raw[cut:]])
            self.assertEqual((rc, body), (0, "ActiveState=active"), cut)

    def test_byte_at_a_time(self):
        raw = b"echo __ENDabcd__$?\n" + self.OSC + b"b\n" + self.OSC_END + b"__ENDabcd__0\n"
        self.assertEqual(self.run_framed([raw[i:i + 1] for i in range(len(raw))]), (0, "b"))

    def test_valid_identity_and_persistence_values_after_cleanup(self):
        u = b"123e4567-e89b-12d3-a456-426614174000"
        _, body = self.run_framed([b"echo __ENDabcd__$?\n" + self.OSC + u + b"\n__ENDabcd__0\n"])
        self.assertTrue(gate.UUID_RE.fullmatch(body))
        _, body = self.run_framed([b"echo __ENDabcd__$?\n" + self.OSC + b"b\n__ENDabcd__0\n"])
        self.assertEqual(body, "b")

    def test_warnings_and_wrong_values_are_preserved(self):
        _, body = self.run_framed([b"echo __ENDabcd__$?\n" + self.OSC + b"warning: x\nb\n__ENDabcd__0\n"])
        self.assertEqual(body, "warning: x\nb")
        _, body = self.run_framed([b"echo __ENDabcd__$?\n" + self.OSC + b"wrongb\n__ENDabcd__0\n"])
        self.assertNotEqual(body, "b")
        _, body = self.run_framed([b"echo __ENDabcd__$?\n" + self.OSC + b"ActiveState\nResult=\n__ENDabcd__0\n"])
        self.assertNotIn("ActiveState", self.props(body))
        rc, _ = self.run_framed([b"echo __ENDabcd__$?\n" + self.OSC + b"err\n__ENDabcd__3\n"])
        self.assertEqual(rc, 3)

    # Captured interleaving: kernel printk inside stdout of `systemctl is-active` (rc 0, service active).
    PRINTK = (b"echo __ENDabcd__$?\n[   34.605130] cni0: port 4(veth) entered blocking state\n"
              b"active[   34.613641] veth: entered promiscuous mode\n\n__ENDabcd__0\n")

    def test_captured_printk_interleave_is_not_silently_accepted(self):
        # Without console quieting the body is corrupted; exact checks must NOT treat it as 'active'.
        rc, body = self.run_framed([self.PRINTK])
        self.assertEqual(rc, 0)
        self.assertNotEqual(body.split()[-1], "active")
        self.assertNotEqual(body, "active")

    def test_quiet_console_command_and_clean_frame(self):
        self.assertEqual(gate.QUIET_CMD, "dmesg -n 1")
        rc, body = self.run_framed([b"echo __ENDabcd__$?\nactive\n__ENDabcd__0\n"])
        self.assertEqual((rc, body), (0, "active"))

    def test_quiet_console_setup_failure_is_fatal(self):
        class V(FakeVM):
            def __init__(s, rc):
                super().__init__([]); s.rc = rc; s.cmds = []
            def run(s, cmd, timeout=60):
                s.cmds.append(cmd); return (s.rc, "")
        v = V(0); gate.quiet_console(v); self.assertEqual(v.cmds, [gate.QUIET_CMD])
        with self.assertRaises(gate.InstrumentationError):
            gate.quiet_console(V(1))

    def test_inactive_and_nonzero_rc_still_fail(self):
        _, body = self.run_framed([b"echo __ENDabcd__$?\ninactive\n__ENDabcd__3\n"])
        self.assertNotEqual(body, "active")
        rc, _ = self.run_framed([b"echo __ENDabcd__$?\ninactive\n__ENDabcd__3\n"])
        self.assertEqual(rc, 3)

    def test_unterminated_sequence_is_bounded(self):
        vm = self.feed([b"\x1b]3008;" + b"x" * (gate.PENDING_MAX + 10), b"visible\n"])
        self.assertIn(b"visible", vm.buf)


class HistoryAndDeadlineTests(Base):
    def test_history_disabled_command_and_failure_fatal(self):
        for frag in ("set +o history", "unset HISTFILE", "HISTSIZE=0"):
            self.assertIn(frag, gate.HISTORY_OFF_CMD)
        class V(FakeVM):
            def __init__(s, rc):
                super().__init__([]); s.rc = rc; s.cmds = []
            def run(s, cmd, timeout=60):
                s.cmds.append(cmd); return (s.rc, "")
        v = V(0); gate.disable_history(v); self.assertEqual(v.cmds, [gate.HISTORY_OFF_CMD])
        with self.assertRaises(gate.InstrumentationError):
            gate.disable_history(V(1))

    def test_history_disabled_before_quiet_and_every_probe_in_boot_installed(self):
        import inspect
        src = inspect.getsource(gate.boot_installed)
        self.assertLess(src.index("disable_history(vm)"), src.index("quiet_console(vm)"))
        self.assertNotIn("bash_history", gate.t8_scan_cmd("$6$abcdefgh$" + "A" * 20, "pwpwpwpwpw") .replace("rm -f", ""))

    class V:
        name = "vm"
        def __init__(s, age): s.t0 = time.time() - age

    def test_restart_deadline_counts_time_since_vm_start(self):
        calls = []
        orig = gate.wait_ready
        gate.wait_ready = lambda vm, timeout=600: (calls.append(timeout), (1.0, "Ready"))[1]
        try:
            t, _ = gate.wait_ready_after_restart(self.V(100))
            self.assertLessEqual(calls[0], 201); self.assertGreater(calls[0], 195)  # not the 600s default
            with self.assertRaises(TimeoutError):
                gate.wait_ready_after_restart(self.V(301))   # login/mount already consumed the budget
            self.assertEqual(len(calls), 1)
        finally:
            gate.wait_ready = orig

    def test_late_success_and_probe_timeout_both_fail(self):
        orig = gate.wait_ready
        try:
            gate.wait_ready = lambda vm, timeout=600: (_ for _ in ()).throw(TimeoutError("x"))
            with self.assertRaises(TimeoutError):
                gate.wait_ready_after_restart(self.V(10))
            def late(vm, timeout=600):
                vm.t0 -= 1000; return (1.0, "Ready")
            gate.wait_ready = late
            with self.assertRaises(TimeoutError):
                gate.wait_ready_after_restart(self.V(10))
        finally:
            gate.wait_ready = orig


class NodeConvergenceTests(Base):
    """verify_node: ONE monotonic budget for Ready + hoss-k3s active (Type=notify `activating` rc3 is the only tolerated transient)."""

    READY_OUT = (0, "hoss-1   Ready   control-plane   2m")
    NOT_READY = (0, "hoss-1   NotReady   control-plane   2m")

    class VM:
        def __init__(self, nodes, active, clock):
            self.nodes, self.active, self.clock, self.calls = list(nodes), list(active), clock, []

        def run(self, cmd, timeout=60):
            self.calls.append((cmd, timeout))
            self.clock[0] += 1.0                      # every command costs time against the same budget
            seq = self.nodes if "get nodes" in cmd else self.active
            return seq.pop(0) if len(seq) > 1 else seq[0]

    def drive(self, nodes, active, timeout=600):
        clock = [0.0]
        vm = self.VM(nodes, active, clock)
        sleeps = []
        def sleep(s):
            sleeps.append(s); clock[0] += s
        try:
            return gate.wait_node_converged(vm, timeout, clock=lambda: clock[0], sleep=sleep), vm, sleeps
        except TimeoutError as e:
            return e, vm, sleeps

    def test_transient_activating_then_active_converges_with_ready_rechecked(self):
        r, vm, sleeps = self.drive([self.READY_OUT], [(3, "activating"), (0, "active")])
        self.assertEqual(r[0], "ok"); self.assertEqual(len(sleeps), 1)
        cmds = [c for c, _t in vm.calls]
        self.assertEqual(cmds[-3:], [gate.NODES_CMD, gate.ACTIVE_CMD, gate.NODES_CMD])   # Ready re-checked after the transition

    def test_stale_ready_is_not_enough(self):
        r, vm, _ = self.drive([self.READY_OUT, self.NOT_READY, self.READY_OUT, self.READY_OUT], [(0, "active")])
        self.assertEqual(r[0], "ok")
        self.assertGreaterEqual(sum(1 for c, _ in vm.calls if c == gate.NODES_CMD), 4)       # Ready lost after active: retried, not accepted

    def test_non_transient_states_fail_promptly_without_retry(self):
        for ans in ((3, "failed"), (3, "inactive"), (0, "activating"), (3, "active"), (0, ""), (3, ""), (1, "activating"), (0, "garbage!!"),
                    (4, "unknown"), (3, "deactivating")):
            with self.subTest(ans=ans):
                r, vm, sleeps = self.drive([self.READY_OUT], [ans])
                self.assertEqual(r[0], "bad"); self.assertEqual(sleeps, [])
                self.assertEqual(sum(1 for c, _ in vm.calls if c == gate.ACTIVE_CMD), 1)

    def test_multiline_or_multiword_state_is_never_accepted_by_last_token(self):
        for ans in ((0, "failed\nactive"), (0, "failed active"), (3, "failed\nactivating"), (0, "active\nfailed"), (0, "inactive\nactive\n")):
            with self.subTest(ans=ans):
                r, vm, sleeps = self.drive([self.READY_OUT], [ans])
                self.assertEqual(r, ("bad", "unrecognised")); self.assertEqual(sleeps, [])
        r, _vm, _s = self.drive([self.READY_OUT, self.READY_OUT], [(0, "active\n")])      # surrounding whitespace alone is fine
        self.assertEqual(r[0], "ok")

    def test_no_probe_starts_after_the_deadline_and_none_is_extended(self):
        for step in (0.4, 0.99, 1.0):
            with self.subTest(step=step):
                clock = [0.0]
                class V:
                    calls = []
                    def run(s, cmd, timeout=60):
                        s.calls.append((cmd, timeout, clock[0]))
                        clock[0] += step
                        return (0, "hoss-1 Ready x") if "get nodes" in cmd else (0, "active")
                vm = V()
                try:
                    gate.wait_node_converged(vm, 1.0, clock=lambda: clock[0], sleep=lambda s: None)
                except TimeoutError:
                    pass
                for _c, t, started in vm.calls:
                    self.assertLess(started, 1.0)                      # never started at/after the deadline
                    self.assertLessEqual(t, 1.0 - started + 1e-9)      # never extended to a 1s minimum

    def test_deadline_is_one_budget_including_commands_and_sleeps(self):
        r, vm, sleeps = self.drive([self.READY_OUT], [(3, "activating")], timeout=60)
        self.assertIsInstance(r, TimeoutError)
        self.assertLessEqual(sum(sleeps) + len(vm.calls), 61)
        for _c, t in vm.calls:
            self.assertLessEqual(t, 60)

    def test_never_ready_times_out_and_late_success_is_refused(self):
        r, _vm, _s = self.drive([self.NOT_READY], [(0, "active")], timeout=30)
        self.assertIsInstance(r, TimeoutError)
        clock = [0.0]
        class Slow(self.VM):
            def run(s, cmd, timeout=60):
                res = super().run(cmd, timeout)
                if cmd == gate.NODES_CMD and len([c for c in s.calls if c[0] == gate.NODES_CMD]) == 2:
                    clock[0] += 1000                  # the final Ready recheck itself overruns the budget
                return res
        vm = Slow([self.READY_OUT], [(0, "active")], clock)
        vm.clock = clock
        with self.assertRaises(TimeoutError):
            gate.wait_node_converged(vm, 100, clock=lambda: clock[0], sleep=lambda s: None)

    def test_malformed_ready_output_is_not_ready(self):
        r, _vm, _s = self.drive([(0, "garbage"), (1, "Ready"), (0, "x Ready y")][:2], [(0, "active")], timeout=20)
        self.assertIsInstance(r, TimeoutError)

    def test_verify_node_uses_convergence_and_keeps_step_names(self):
        import inspect
        src = inspect.getsource(gate.verify_node)
        self.assertIn("wait_node_converged(vm)", src)
        self.assertIn("node Ready", src); self.assertIn("hoss-k3s active", src)
        self.assertEqual(inspect.signature(gate.wait_node_converged).parameters["timeout"].default, 600)
        self.assertIn("time.monotonic", inspect.getsource(gate.wait_node_converged))


class JumpboxModeWiringTests(Base):
    """#83 opt-in jumpbox mode: wiring, evidence and cleanup boundaries. Fixture-level only; NOT QEMU/Flatcar evidence."""

    def test_jumpbox_mode_runs_node_egress_and_inventory_probes(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "qemu_offline_boot_test.py")).read()
        body = src[src.index("def jumpbox_acceptance("):]
        self.assertIn('verify_node(lab, vm, f"J {name}")', body)
        vn = src[src.index("def verify_node("):src.index("PERSIST_CMD")]
        self.assertIn("guest egress blocked", vn)
        self.assertIn("images imported from airgap tarball", vn)

    def test_jumpbox_checks_verify_per_operator_home_filesystems(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "qemu_offline_boot_test.py")).read()
        body = src[src.index("def jumpbox_checks("):src.index("def jumpbox_acceptance(")]
        for frag in ("each operator home is its own bounded filesystem", "cannot write into another operator's home filesystem",
                     "slot backing files are root-only 128MiB images", "len({dpar, ddata, dme}) == 3", "<= 4096"):
            self.assertIn(frag, body)
        self.assertNotIn("dd if=", body)   # no resource-exhaustion demonstration

    def test_jumpbox_mode_runs_t8_leak_scan_on_its_own_install(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "qemu_offline_boot_test.py")).read()
        body = src[src.index("def jumpbox_acceptance("):src.index("def main(")]
        self.assertIn('check_no_secret_leaks(lab, vm, f"T8 J {name} boot1", seed)', body)
        self.assertIn('check_no_secret_leaks(lab, vm, f"T8 J {name} after power-off", seed)', body)
        # the seed passed is the operator-carrying jumpbox seed of this very install
        self.assertIn('seed = lab.make_seed(name, operators=("alice", "bob"))', body)

    def test_default_netdev_has_no_forward_and_stays_restricted(self):
        vm = self.lab.vm("d", "d.qcow2", "v.fd")
        nd = _pairs(vm.args, "-netdev")
        self.assertEqual(nd, ["user,id=n0,restrict=on"])

    def test_forwards_are_loopback_only_and_keep_egress_blocked(self):
        vm = self.lab.vm("j", "d.qcow2", "v.fd", fwd=[(2201, 22), (2202, 2222)])
        (nd,) = _pairs(vm.args, "-netdev")
        self.assertIn("restrict=on", nd)
        self.assertEqual(nd.count("hostfwd="), 2)
        for part in nd.split(",")[3:]:
            self.assertTrue(part.startswith("hostfwd=tcp:127.0.0.1:"), part)
        self.assertNotIn("0.0.0.0", nd)

    def test_argument_gate(self):
        v = gate.validate_jumpbox_args
        self.assertIsNone(v("full", None, None))
        self.assertIn("only valid", v("full", "x.tar", None))
        self.assertIn("requires", v("jumpbox", None, None))
        self.assertIn("requires", v("jumpbox", "x.tar", None))
        self.assertIn("64", v("jumpbox", "x.tar", "abc"))
        self.assertIn("not a file", v("jumpbox", "/nonexistent.tar", "a" * 64))
        with tempfile.NamedTemporaryFile() as t:
            self.assertIsNone(v("jumpbox", t.name, "a" * 64))

    def test_image_must_match_pin_and_iso_no_skip(self):
        with tempfile.TemporaryDirectory() as d:
            tar = os.path.join(d, "i.tar")
            open(tar, "wb").write(b"image")
            with self.assertRaises(gate.InstrumentationError):
                gate.verify_iso_image(self.lab, "unused.iso", tar, "0" * 64)   # pin mismatch
            with self.assertRaises(gate.InstrumentationError):                  # ISO unreadable / no jumpbox artifact
                gate.verify_iso_image(self.lab, os.path.join(d, "missing.iso"), tar, gate.sha256(tar))

    def test_ssh_argv_is_strict_key_only_and_bounded(self):
        a = gate.ssh_argv("/k", "/kh", 2201, "alice", "true")
        j = " ".join(a)
        for need in ("StrictHostKeyChecking=yes", "UserKnownHostsFile=/kh", "GlobalKnownHostsFile=/dev/null", "BatchMode=yes",
                     "PasswordAuthentication=no", "IdentitiesOnly=yes", "IdentityAgent=none", "ConnectTimeout=10"):
            self.assertIn(need, j)
        self.assertNotIn("StrictHostKeyChecking=no", j)
        self.assertEqual(a[-2:], ["alice@127.0.0.1", "true"])

    def test_known_hosts_and_hostkey_parsing_are_strict(self):
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc"
        self.assertEqual(gate.parse_pubkey_line(key + " root@x\n"), key)
        for bad in ("", "\n", key + "\n" + key, "ssh-rsa AAAA x", "garbage", "ssh-ed25519"):
            with self.assertRaises(gate.InstrumentationError, msg=bad):
                gate.parse_pubkey_line(bad)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "kh")
            gate.write_known_hosts(p, 2201, key)
            self.assertEqual(open(p).read(), f"[127.0.0.1]:2201 {key}\n")

    def test_host_key_failure_is_instrumentation_fault_not_a_refusal(self):
        fake = [sys.executable, "-c", "import sys; sys.stderr.write('Host key verification failed.\\n'); sys.exit(255)"]
        with self.assertRaises(gate.InstrumentationError):
            gate.ssh_run(self.lab, fake)
        deny = [sys.executable, "-c", "import sys; sys.stderr.write('alice@127.0.0.1: Permission denied (publickey).\\n'); sys.exit(255)"]
        rc, out, err = gate.ssh_run(self.lab, deny)
        self.assertTrue(gate.auth_denied(rc, err))
        self.assertFalse(gate.auth_denied(1, "Permission denied"))
        self.assertFalse(gate.auth_denied(255, "Connection refused"))

    def test_ssh_timeout_is_bounded(self):
        t0 = time.time()
        rc, _, err = gate.ssh_run(self.lab, [sys.executable, "-c", "import time; time.sleep(60)"], timeout=1)
        self.assertEqual(rc, 124)
        self.assertLess(time.time() - t0, 15)

    def test_forbidden_verdict_requires_forbidden_text_and_failure(self):
        self.assertTrue(gate.forbidden_ok(1, 'Error from server (Forbidden): secrets is forbidden'))
        self.assertFalse(gate.forbidden_ok(0, "forbidden"))
        self.assertFalse(gate.forbidden_ok(255, "ssh: connect to host: Connection refused"))
        self.assertFalse(gate.forbidden_ok(1, "Error: not found"))

    def test_tokens_and_private_keys_are_redacted(self):
        jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4eHh4eHgifQ.c2lnbmF0dXJl"
        self.assertNotIn("eyJ", self.lab.redact("tok " + jwt))
        priv = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQ\n-----END OPENSSH PRIVATE KEY-----\n"
        self.lab.secrets_.append(priv)
        self.lab.secrets_.append(priv.splitlines()[1])
        out = self.lab.redact("x " + priv + " y")
        self.assertNotIn("b3BlbnNzaC1r", out)

    def test_helper_processes_are_killed_and_reaped_on_failure(self):
        procs = []

        def body():
            p = self.lab.popen([sys.executable, "-c", "import time; time.sleep(600)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            procs.append(p)
            raise RuntimeError("boom")
        rc = gate.guarded(self.lab, body)
        self.assertEqual(rc, 1)
        self.assertIsNotNone(procs[0].poll())
        self.assertFalse(pid_alive(procs[0].pid))
        self.assertNotIn("teardown_failed", self.evidence())

    def test_helper_processes_killed_on_signal_interrupt(self):
        procs = []

        def body():
            procs.append(self.lab.popen([sys.executable, "-c", "import time; time.sleep(600)"]))
            raise gate.Interrupted("signal 15")
        self.assertEqual(gate.guarded(self.lab, body), 130)
        self.assertFalse(pid_alive(procs[0].pid))

    def test_seed_carries_operator_public_keys_only(self):
        if not shutil.which("ssh-keygen") or not shutil.which("mkfs.vfat") or not shutil.which("mcopy") or not shutil.which("openssl"):
            self.skipTest("seed tools not installed")
        seed = self.lab.make_seed("s", operators=("alice", "bob"))
        self.assertEqual(sorted(seed["op_keys"]), ["alice", "bob"])
        for p in seed["op_keys"].values():
            self.assertTrue(os.path.dirname(p).startswith(self.lab.tmp))
            self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
        plain = self.lab.make_seed("t")
        self.assertEqual(plain["op_keys"], {})

    def test_password_hash_uses_stdin_not_argv(self):
        from unittest import mock
        real = subprocess.run
        seen = []

        def spy(cmd, *a, **kw):
            seen.append((list(cmd), kw.get("input")))
            return real(cmd, *a, **kw)
        for pw in ("-leading-hyphen", "--stdin", "-6", "ordinary-Pass_123"):
            seen.clear()
            with mock.patch.object(gate.subprocess, "run", spy):
                if not shutil.which("openssl"):
                    self.skipTest("openssl not installed")
                h = gate.passwd_hash(pw)
            self.assertRegex(h, r"^\$6\$[^$]+\$[./0-9A-Za-z]{86}$")
            for argv, inp in seen:
                # Exact public command structure: only the fixed algorithm flag and -stdin; no extra operand. The password
                # '-6' equals the legitimate algorithm flag, so detect a plaintext operand by structure, not by membership.
                self.assertEqual(argv, ["openssl", "passwd", "-6", "-stdin"])
                self.assertEqual(len(argv), 4)
                self.assertEqual(argv.count("-stdin"), 1)
                self.assertEqual(inp, pw + "\n")
                if pw != "-6":   # for every other password the plaintext must appear nowhere in argv
                    self.assertNotIn(pw, argv)
            # same salt + same password reproduces the hash (the password really was hashed, not an option)
            salt = h.split("$")[2]
            again = real(["openssl", "passwd", "-6", "-salt", salt, "-stdin"], input=pw + "\n", capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(h, again)

    def test_make_seed_with_option_looking_password(self):
        if not all(shutil.which(t) for t in ("ssh-keygen", "mkfs.vfat", "mcopy", "openssl")):
            self.skipTest("seed tools not installed")
        for i, pw in enumerate(("-starts-with-hyphen", "ordinary-pw")):
            # distinct fixture namespace per case: make_seed refuses to overwrite an existing <name>.key (kept as is)
            seed = self.lab.make_seed(f"pw{i}", password=pw, operators=("alice",))
            self.assertEqual(seed["password"], pw)
            self.assertTrue(seed["hash"].startswith("$6$"))
            self.assertEqual(sorted(seed["op_keys"]), ["alice"])

    def test_make_seed_failure_does_not_leak_password_in_error(self):
        from unittest import mock
        pw = "-synthetic-secret-pw"

        def boom(*a, **kw):
            raise subprocess.CalledProcessError(1, list(a))
        with mock.patch.object(gate, "sh", boom):
            with self.assertRaises(subprocess.CalledProcessError) as cm:
                gate.passwd_hash(pw)
        self.assertNotIn(pw, str(cm.exception))
        self.assertNotIn(pw, repr(cm.exception.cmd))

    def test_source_tree_hash_changes_with_content(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a"), "w").write("1")
            h1 = gate.tree_sha256(d, ["a"])
            open(os.path.join(d, "a"), "w").write("2")
            self.assertNotEqual(h1, gate.tree_sha256(d, ["a"]))
            with self.assertRaises(OSError):
                gate.tree_sha256(d, ["missing"])

    def test_loopback_ports_are_distinct(self):
        p = gate.free_loopback_port()
        self.assertNotEqual(p, gate.free_loopback_port(avoid=(p,)))
        j = gate.Jb(self.lab, "x", {"op_keys": {}, "admin_key": "k"})
        self.assertNotEqual(j.jb_port, j.adm_port)
        self.assertEqual(j.fwd, [(j.jb_port, 22), (j.adm_port, 2222)])


_rs = importlib.util.spec_from_file_location("qemu_state_rehearsal", os.path.join(os.path.dirname(HERE), "scripts", "qemu_state_rehearsal.py"))
rehearsal = importlib.util.module_from_spec(_rs)
_rs.loader.exec_module(rehearsal)
RH_SCRIPT = os.path.join(os.path.dirname(HERE), "scripts", "qemu_state_rehearsal.py")


class StateRehearsalTests(unittest.TestCase):
    """#83 standalone mounted-state rehearsal diagnostic. Boundaries only: NO guest is booted here (written unrun by its author)."""

    NONCE = "ab12cd34ef567890"

    def args(self, **kw):
        d = dict(iso="/nonexistent", archive="/nonexistent", sha256="0" * 64, out=None)
        d.update(kw)
        return type("A", (), d)()

    def good(self, d, **kw):
        iso, arc = os.path.join(d, "i.iso"), os.path.join(d, "a.tar")
        open(iso, "wb").write(b"not-flatcar")
        open(arc, "wb").write(b"archive")
        return self.args(iso=iso, archive=arc, sha256=__import__("hashlib").sha256(b"archive").hexdigest(), **kw)

    def lines(self, steps=None, extra=()):
        pre = f"HOSS-RH[{self.NONCE}]: "
        return "\n".join(["kernel boot noise"] + [pre + x for x in (steps or rehearsal.EXPECTED)] + list(extra)) + "\n"

    # --- pinned ISO / inputs / dependencies: nothing created or extracted on refusal ---
    def test_pinned_sha_matches_the_reviewed_example_config(self):
        cfg = open(os.path.join(os.path.dirname(HERE), "examples", "hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml")).read()
        self.assertIn(f'sha256: "{rehearsal.ISO_SHA256}"', cfg)
        self.assertEqual(rehearsal.FLATCAR_VERSION, "4757.2.6")

    def test_wrong_iso_refused_before_any_extraction(self):
        calls = []
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as sc:
            with self.assertRaises(ValueError) as cm:
                rehearsal.stage(self.good(d), sc, runner=lambda *a, **k: calls.append(a))
            self.assertIn("pinned", str(cm.exception))
        self.assertEqual(calls, [])

    def test_archive_digest_mismatch_refused(self):
        class R:
            returncode = 0
        def fake(argv, **k):
            open(argv[-1], "wb").write(b"x")
            return R()
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as sc:
            a = self.good(d)
            a.sha256 = "1" * 64                       # not the archive's digest
            real = rehearsal.ISO_SHA256
            rehearsal.ISO_SHA256 = __import__("hashlib").sha256(b"not-flatcar").hexdigest()   # let the fixture ISO pass the pin
            try:
                with self.assertRaises(ValueError) as cm:
                    rehearsal.stage(a, sc, runner=fake)
                self.assertIn("--sha256", str(cm.exception))
            finally:
                rehearsal.ISO_SHA256 = real

    def test_symlink_and_missing_inputs_refused(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.good(d)
            os.symlink(a.iso, os.path.join(d, "link.iso"))
            ok = lambda: True
            w = lambda t: "/bin/" + t
            self.assertEqual(rehearsal.preflight(a, which=w, kvm_ok=ok), [])
            errs = rehearsal.preflight(self.args(iso=os.path.join(d, "link.iso"), archive=a.archive, sha256=a.sha256), which=w, kvm_ok=ok)
            self.assertTrue(any("--iso" in e for e in errs))
            self.assertTrue(any("sha256" in e for e in rehearsal.preflight(self.args(iso=a.iso, archive=a.archive, sha256="XYZ"), which=w, kvm_ok=ok)))

    def test_missing_tools_kvm_and_existing_out_refused_before_creating_anything(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.good(d, )
            errs = rehearsal.preflight(a, which=lambda t: None, kvm_ok=lambda: False)
            self.assertTrue(any("xorriso" in e for e in errs) and any("qemu-system-x86_64" in e for e in errs) and any("kvm" in e.lower() for e in errs))
            self.assertTrue(any("--out" in e for e in rehearsal.preflight(self.args(iso=a.iso, archive=a.archive, sha256=a.sha256, out=d),
                                                                           which=lambda t: "/bin/" + t, kvm_ok=lambda: True)))
            before = set(os.listdir(tempfile.gettempdir()))
            rc = rehearsal.main(["--iso", a.iso, "--archive", a.archive, "--sha256", a.sha256, "--out", d])
            self.assertEqual(rc, 2)
            self.assertEqual({x for x in os.listdir(tempfile.gettempdir()) if x.startswith("hoss-state-rehearsal-")},
                             {x for x in before if x.startswith("hoss-state-rehearsal-")})

    # --- guest isolation / command line ---
    def test_qemu_has_no_network_share_or_extra_writable_disk(self):
        argv = rehearsal.qemu_argv("/k", "/i", "/d.raw", "/a.raw", "/l", "HOSSRHDaaaaaaaaaaaaa", "HOSSRHAbbbbbbbbbbbbb")
        s = " ".join(argv)
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        for bad in ("hostfwd", "netdev", "virtfs", "9p", "-fsdev", "usb", "-cdrom", "-net user", "tcp:"):
            self.assertNotIn(bad, s)
        drives = [x for x in argv if x.startswith("file=")]
        self.assertEqual(len(drives), 2)
        self.assertEqual(sum("readonly=on" in x for x in drives), 1)
        self.assertIn("serial=HOSSRHDaaaaaaaaaaaaa", s)
        self.assertIn("serial=HOSSRHAbbbbbbbbbbbbb", s)
        self.assertEqual(len("HOSSRHD" + "a" * 13), 20)         # virtio-blk serial limit

    def test_serials_nonces_and_guids_are_unique_per_run_and_valid(self):
        s1 = rehearsal.guest_script("n1", "HOSSRHDaaaaaaaaaaaaa", "HOSSRHAbbbbbbbbbbbbb", 7, "a" * 64, "0123abcd-0000-4000-8000-000000000001",
                                    "0123abcd-0000-4000-8000-000000000002")
        self.assertIn("N=n1", s1)
        self.assertNotRegex(s1, r"@[A-Z_]+@")
        with self.assertRaises(ValueError):
            rehearsal.guest_script("n;rm", "a", "b", 1, "a" * 64, "g", "w")

    # --- guest script structure (executed only by the lead) ---
    def guest(self):
        return rehearsal.guest_script(self.NONCE, "HOSSRHDaaaaaaaaaaaaa", "HOSSRHAbbbbbbbbbbbbb", 7, "a" * 64,
                                      "0123abcd-0000-4000-8000-000000000001", "0123abcd-0000-4000-8000-000000000002")

    NET_RE = __import__("re").compile(r"(?<![A-Za-z0-9_./-])(curl|wget|ssh|dhclient|nc|ncat|netcat|telnet)(?![A-Za-z0-9_-])|ip\s+link")

    def net_tokens(self, text):
        """Network command tokens as whole words (so `sync ` never matches `nc `)."""
        return [m.group(0) for m in self.NET_RE.finditer(text)]

    def test_network_token_check_has_positive_and_negative_controls(self):
        self.assertEqual(self.net_tokens("for t in sgdisk sync lsblk; do :; done"), [])        # `sync ` contains `nc `
        self.assertEqual(self.net_tokens("x | nc host 1"), ["nc"])
        self.assertEqual(self.net_tokens("curl http://x"), ["curl"])
        self.assertEqual(self.net_tokens("a; ssh -p1 h"), ["ssh"])
        self.assertEqual(self.net_tokens("ip link set up"), ["ip link"])
        self.assertEqual(self.net_tokens("/usr/bin/nc -l 1"), [])                              # path form: caught by the tool-list test below
        self.assertIn("sync", self.guest())                                                    # the real tool list does contain sync

    def test_lock_released_before_udev_and_probes_are_required(self):
        g = self.guest()
        a = g.index("flock -n -x 9")
        close = g.index('9<"$DISK" ||')
        self.assertLess(a, g.index('sgdisk -o'))
        self.assertLess(g.index("sgdisk -n 1:0:0"), close)
        for later in ('partprobe "$DISK"', "udevadm settle", "/dev/disk/by-partuuid"):
            self.assertLess(close, g.index(later), later)          # lock fd 9 only exists inside the partitioning subshell
        self.assertNotRegex(g, r"exec \{\w+\}<")                    # no long-lived lock descriptor in the main shell
        self.assertRegex(g, r'partprobe "\$DISK" \|\| die')
        self.assertRegex(g, r"udevadm settle --timeout=30 \|\| die")
        self.assertEqual(g.count("flock -n"), 1)                   # single writer, taken once
        self.assertLess(g.index("DISK_OWNED"), a)
        # identity checks precede mkfs
        for chk in ('lsblk -no PKNAME "$PART"', "PARTUUID mismatch"):
            self.assertLess(g.index(chk), g.index("mkfs.ext4 -q"))
        self.assertLess(g.index("by-id/virtio-"), a)

    def test_wipefs_probe_failure_stops_even_with_empty_output(self):
        g = self.guest()
        self.assertIn('WF=$(wipefs -n "$DISK" 2>/dev/null) || die "wipefs probe', g)
        if shutil.which("bash"):
            # behavioural control: the exact guarded pattern with a failing empty-output probe stops; a clean empty probe continues
            snippet = 'die() { echo "DIE $*"; exit 1; }\nwipefs() { return 1; }\nWF=$(wipefs -n x 2>/dev/null) || die "wipefs probe"\n[ -z "$WF" ] || die sig\necho CONTINUED\n'
            r = subprocess.run(["bash", "-c", "set -e\n" + snippet], capture_output=True, text=True, timeout=20)
            self.assertIn("DIE wipefs probe", r.stdout); self.assertNotIn("CONTINUED", r.stdout)
            r = subprocess.run(["bash", "-c", "set -e\n" + snippet.replace("return 1", "return 0")], capture_output=True, text=True, timeout=20)
            self.assertIn("CONTINUED", r.stdout)

    def test_wrong_guid_must_fail_on_the_binding_mismatch_specifically(self):
        g = self.guest()
        self.assertIn("does not match the expected state partition binding", g)
        self.assertIn("different reason than the binding mismatch", g)
        self.assertLess(g.index("different reason"), g.index("WRONG_GUID_REFUSED"))
        self.assertIn("does not match the expected state partition binding", open(rehearsal.INSTALLER).read())   # message exists in production
        if shutil.which("bash"):
            case = ('case "$W" in *"does not match the expected state partition binding"*) echo SPECIFIC;; *) echo OTHER;; esac')
            for w, want in (("REFUSED: mounted device does not match the expected state partition binding", "SPECIFIC"),
                            ("REFUSED: mount path is not absolute", "OTHER"), ("", "OTHER")):
                r = subprocess.run(["bash", "-c", f"W={w!r}\n{case}"], capture_output=True, text=True, timeout=20)
                self.assertEqual(r.stdout.strip(), want, w)

    def test_guest_syntax_and_ordering(self):
        g = self.guest()
        self.assertNotRegex(g, r"@[A-Z_]+@")
        if shutil.which("bash"):
            r = subprocess.run(["bash", "-n"], input=g, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        order = ["wipefs -n", "cmp -s -n 1048576", "ARCHIVE_VERIFIED", "flock -n -x", "sgdisk -o", "mkfs.ext4 -q", 'mount -o nosuid,nodev "$PART"',
                 '"$WRONG"', "WRONG_GUID_REFUSED", '"$GUID" "$MIB"', "PREPARED", "UNMOUNTED", "REMOUNTED", "FINAL_UNMOUNT", "RESULT PASS"]
        idx = [g.index(x) for x in order]
        self.assertEqual(idx, sorted(idx))
        for sgd in ("sgdisk -o", "mkfs.ext4 -q"):                # nothing writes the disk before ownership is proven
            self.assertLess(g.index("DISK_OWNED"), g.index(sgd))
        self.assertFalse(self.net_tokens(g), self.net_tokens(g))
        self.assertIn("/dev/ttyS0", g)
        self.assertEqual([m for m in __import__("re").findall(r"^ok ([A-Z_]+)$", g, __import__("re").M)], list(rehearsal.STEPS))

    def test_production_block_is_sliced_identically_and_unmodified(self):
        import test_installer_mounted_state as tm
        text = open(rehearsal.INSTALLER).read()
        self.assertEqual(rehearsal.production_slice(text), tm.slice_fn(text))
        ign = json.loads(rehearsal.build_ignition(self.guest(), rehearsal.production_slice(text)))
        files = {f["path"]: f for f in ign["storage"]["files"]}
        from urllib.parse import unquote
        self.assertEqual(unquote(files["/opt/hoss/pps-fn.sh"]["contents"]["source"][len("data:,"):]), rehearsal.production_slice(text))
        self.assertEqual(set(files), {"/opt/hoss/state-rehearsal.sh", "/opt/hoss/pps-fn.sh"})
        self.assertNotIn("hoss-install.sh", json.dumps(ign))      # the installer itself is never shipped or run

    # --- verdict: serial PASS alone is not enough ---
    def test_final_verdict_requires_qemu_exit_zero_deadline_and_verified_teardown(self):
        s = self.lines()
        self.assertEqual(rehearsal.final_verdict(s, self.NONCE, False, 0, True), (True, "ok"))
        self.assertFalse(rehearsal.final_verdict(s, self.NONCE, False, 1, True)[0])
        self.assertFalse(rehearsal.final_verdict(s, self.NONCE, False, -9, True)[0])
        self.assertFalse(rehearsal.final_verdict(s, self.NONCE, False, None, True)[0])
        self.assertFalse(rehearsal.final_verdict(s, self.NONCE, True, 0, True)[0])
        self.assertFalse(rehearsal.final_verdict(s, self.NONCE, False, 0, False)[0])
        self.assertFalse(rehearsal.final_verdict("", self.NONCE, False, 0, True)[0])       # exit 0 without PASS markers

    def test_watchdog_must_be_positive_and_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.good(d)
            w, k = (lambda t: "/bin/" + t), (lambda: True)
            for bad in (0, -1, rehearsal.TOTAL_SECONDS + 1, True, "5", None):
                a.max_seconds = bad
                self.assertTrue(any("max-seconds" in e for e in rehearsal.preflight(a, which=w, kvm_ok=k)), bad)
            for good in (1, rehearsal.TOTAL_SECONDS):
                a.max_seconds = good
                self.assertEqual(rehearsal.preflight(a, which=w, kvm_ok=k), [])

    def test_teardown_verified_gone_after_run_and_not_for_live_process(self):
        with tempfile.TemporaryDirectory() as d:
            timed_out, proc = rehearsal.run_vm([sys.executable, "-c", "import time; time.sleep(600)"], os.path.join(d, "log"), self.NONCE, 2)
            self.assertTrue(timed_out)
            self.assertTrue(rehearsal.verified_gone(proc))
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(rehearsal.run_vm([sys.executable, "-c", "pass"], os.path.join(d, "log2"), self.NONCE, 30)[1].returncode, 0)
        live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
        try:
            self.assertFalse(rehearsal.verified_gone(live))
        finally:
            os.killpg(live.pid, __import__("signal").SIGKILL); live.wait()
        self.assertFalse(rehearsal.verified_gone(None))

    # --- serial verdict ---
    def test_serial_pass_and_fail_modes(self):
        self.assertEqual(rehearsal.evaluate_serial(self.lines(), self.NONCE), (True, "ok"))
        e = rehearsal.EXPECTED
        cases = {"missing": e[:5] + e[6:], "reordered": e[1:2] + e[:1] + e[2:], "dup": e[:3] + e[2:3] + e[3:], "truncated": e[:-2],
                 "bad_end": e[:-1] + ["END rc=1"], "extra": e[:4] + ["STEP EXTRA OK"] + e[4:]}
        for k, steps in cases.items():
            with self.subTest(k):
                self.assertFalse(rehearsal.evaluate_serial(self.lines(steps), self.NONCE)[0])
        self.assertFalse(rehearsal.evaluate_serial(self.lines(e[:6] + ["FAIL boom"]), self.NONCE)[0])
        self.assertFalse(rehearsal.evaluate_serial(self.lines(extra=["HOSS-RH[deadbeefdeadbeef]: STEP TOOLS OK"]), self.NONCE)[0])   # foreign nonce
        self.assertFalse(rehearsal.evaluate_serial(self.lines(extra=["x HOSS-RH[%s]: RESULT PASS" % self.NONCE]), self.NONCE)[0])      # mid-line spoof
        self.assertFalse(rehearsal.evaluate_serial("", self.NONCE)[0])

    # --- bounded, owned teardown, exercised with a fake guest through the popen seam ---
    def test_timeout_kills_owned_process_group_and_bounds_runtime(self):
        with tempfile.TemporaryDirectory() as d:
            pidf = os.path.join(d, "pid")
            child = f"import os,time\nopen({pidf!r},'w').write(str(os.getpid()))\ntime.sleep(600)\n"
            sub = f"import subprocess,sys,time\nsubprocess.Popen([sys.executable,'-c',{child!r}])\ntime.sleep(600)\n"
            t0 = time.monotonic()
            timed_out, proc = rehearsal.run_vm([sys.executable, "-c", sub], os.path.join(d, "log"), self.NONCE, 3)
            self.assertTrue(timed_out)
            self.assertLess(time.monotonic() - t0, 30)
            self.assertIsNotNone(proc.poll())
            for _ in range(50):
                if os.path.exists(pidf):
                    break
                time.sleep(0.1)
            if os.path.exists(pidf):
                self.assertFalse(pid_alive(int(open(pidf).read())))    # the grandchild in the owned group is gone too

    # --- group ownership beyond leader exit (CODE P2): TERM-ignoring descendant, interruption, stale pgid, unrelated session ---
    @staticmethod
    def _stubborn(pidf, leader_lives):
        child = ("import os,signal,time\nsignal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
                 f"open({pidf!r}+'.tmp','w').write(str(os.getpid()))\nos.rename({pidf!r}+'.tmp',{pidf!r})\ntime.sleep(600)\n")
        tail = "time.sleep(600)" if leader_lives else f"[time.sleep(0.1) for _ in range(100) if not os.path.exists({pidf!r})]"
        return (f"import os,subprocess,sys,time\nsubprocess.Popen([sys.executable,'-c',{child!r}])\n"
                f"{tail}\n")

    def _bystander(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"], start_new_session=True)
        self.addCleanup(lambda: (p.poll() is None and os.killpg(p.pid, __import__("signal").SIGKILL), p.wait()))
        return p

    def test_term_ignoring_descendant_is_killed_after_leader_exit(self):
        old = (rehearsal.TERM_WAIT, rehearsal.KILL_WAIT)
        rehearsal.TERM_WAIT, rehearsal.KILL_WAIT = 1.0, 5.0
        self.addCleanup(lambda: setattr(rehearsal, "TERM_WAIT", old[0]) or setattr(rehearsal, "KILL_WAIT", old[1]))
        by = self._bystander()
        with tempfile.TemporaryDirectory() as d:
            pidf = os.path.join(d, "pid")
            t0 = time.monotonic()
            timed_out, proc = rehearsal.run_vm([sys.executable, "-c", self._stubborn(pidf, False)], os.path.join(d, "log"), self.NONCE, 30)
            self.assertLess(time.monotonic() - t0, 25)
            self.assertFalse(timed_out)                       # the leader exited by itself; the descendant is what remained
            self.assertTrue(os.path.exists(pidf))
            self.assertFalse(pid_alive(int(open(pidf).read())))
            self.assertTrue(rehearsal.verified_gone(proc))
            self.assertTrue(rehearsal.group_gone(proc.pid))
        self.assertIsNone(by.poll())                         # unrelated session untouched

    def test_owned_leader_receives_term_and_retains_its_exit_status(self):
        with tempfile.TemporaryDirectory() as d:
            leader = ("import signal,sys,time; "
                      "signal.signal(signal.SIGTERM, lambda *_: sys.exit(42)); time.sleep(60)")
            timed_out, proc = rehearsal.run_vm([sys.executable, "-c", leader], os.path.join(d, "log"), self.NONCE, 2)
            self.assertTrue(timed_out)
            self.assertEqual(proc.returncode, 42)
            self.assertTrue(rehearsal.verified_gone(proc))

    def test_interruption_keeps_ownership_and_drains_group(self):
        sg = __import__("signal")
        old = (rehearsal.TERM_WAIT, rehearsal.KILL_WAIT)
        rehearsal.TERM_WAIT, rehearsal.KILL_WAIT = 1.0, 5.0
        prev = sg.signal(sg.SIGALRM, rehearsal._raise_interrupt)

        def restore():
            sg.setitimer(sg.ITIMER_REAL, 0)
            sg.signal(sg.SIGALRM, prev)
            rehearsal.TERM_WAIT, rehearsal.KILL_WAIT = old
        self.addCleanup(restore)
        by = self._bystander()
        owner = []
        with tempfile.TemporaryDirectory() as d:
            pidf = os.path.join(d, "pid")
            sg.setitimer(sg.ITIMER_REAL, 2.5)
            with self.assertRaises(rehearsal.Interrupted):
                rehearsal.run_vm([sys.executable, "-c", self._stubborn(pidf, True)], os.path.join(d, "log"), self.NONCE, 60, owner=owner)
            sg.setitimer(sg.ITIMER_REAL, 0)
            self.assertEqual(len(owner), 1)                   # the caller holds the handle although run_vm never returned
            self.assertTrue(os.path.exists(pidf))
            self.assertFalse(pid_alive(int(open(pidf).read())))
            self.assertTrue(rehearsal.verified_gone(owner[0]))
            self.assertTrue(rehearsal.teardown(owner[0]))     # idempotent
        self.assertIsNone(by.poll())

    def test_reaped_handle_is_never_signalled_and_not_verified(self):
        by = self._bystander()
        p = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
        p.wait()                                              # reaped elsewhere: its pgid is now stale
        calls = []
        real = os.killpg
        os.killpg = lambda *a: calls.append(a)
        try:
            self.assertFalse(rehearsal.teardown(p))
        finally:
            os.killpg = real
        self.assertEqual(calls, [])
        self.assertFalse(rehearsal.verified_gone(p))
        self.assertIsNone(by.poll())

    def test_scratch_retained_when_group_unverified_and_removed_otherwise(self):
        class H:
            pass
        with tempfile.TemporaryDirectory() as d:
            keep, gone = os.path.join(d, "keep"), os.path.join(d, "gone")
            os.mkdir(keep); os.mkdir(gone)
            orig = rehearsal.teardown
            try:
                rehearsal.teardown = lambda h: False
                ok, note = rehearsal.release_scratch([H()], keep)
                self.assertFalse(ok)
                self.assertIn("retained", note)
                self.assertTrue(os.path.isdir(keep))
                def boom(h):
                    raise RuntimeError("x")
                rehearsal.teardown = boom
                ok, note = rehearsal.release_scratch([H()], keep)
                self.assertFalse(ok); self.assertIn("RuntimeError", note); self.assertTrue(os.path.isdir(keep))
            finally:
                rehearsal.teardown = orig
            ok, note = rehearsal.release_scratch([], gone)    # never spawned: scratch is cleaned
            self.assertTrue(ok)
            self.assertFalse(os.path.exists(gone))

    def test_early_exit_is_not_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            timed_out, proc = rehearsal.run_vm([sys.executable, "-c", "pass"], os.path.join(d, "log"), self.NONCE, 30)
            self.assertFalse(timed_out)
            self.assertEqual(proc.returncode, 0)

    def test_scratch_removed_on_validation_failure_and_on_signal(self):
        with tempfile.TemporaryDirectory() as d:
            a = self.good(d, )
            made = []
            real_mkdtemp = tempfile.mkdtemp
            def spy(**k):
                p = real_mkdtemp(**k)
                made.append(p)
                return p
            orig = (rehearsal.preflight, tempfile.mkdtemp)
            rehearsal.preflight = lambda *x, **k: []
            tempfile.mkdtemp = spy
            try:
                rc = rehearsal.main(["--iso", a.iso, "--archive", a.archive, "--sha256", a.sha256])   # wrong pinned ISO: refused in stage()
                self.assertEqual(rc, 1)
                real_stage = rehearsal.stage
                def interrupt(*x, **k):
                    raise rehearsal.Interrupted("signal 15")
                rehearsal.stage = interrupt
                try:
                    self.assertEqual(rehearsal.main(["--iso", a.iso, "--archive", a.archive, "--sha256", a.sha256]), 1)
                finally:
                    rehearsal.stage = real_stage
            finally:
                rehearsal.preflight, tempfile.mkdtemp = orig
            self.assertEqual(len(made), 2)
            for p in made:
                self.assertFalse(os.path.exists(p))

    # --- standalone: not reachable from the product ---
    def test_only_manual_dispatch_references_each_diagnostic(self):
        import yaml
        from pathlib import Path

        root = os.path.dirname(os.path.dirname(HERE))
        workflow = Path(root, ".github/workflows/appliance-ci.yml")
        text = workflow.read_text()
        diagnostics = {"state": "qemu_state_rehearsal", "installed": "qemu_installed_runner"}
        doc = yaml.safe_load(text)
        # PyYAML also recognizes the unquoted Actions key "on" as a boolean.
        inputs = doc.get("on", doc.get(True))["workflow_dispatch"]["inputs"]
        choice = inputs["build_jumpbox_image"]
        self.assertEqual(choice["default"], "false")
        self.assertEqual(choice["options"], ["false", "true", *diagnostics])
        job = doc["jobs"]["jumpbox-image"]
        self.assertEqual(job["needs"], "appliance-tests")
        self.assertEqual(job["if"], "github.event_name == 'workflow_dispatch' && "
                         "(inputs.build_jumpbox_image == 'true' || inputs.build_jumpbox_image == 'state' || "
                         "inputs.build_jumpbox_image == 'installed')")
        for mode, script in diagnostics.items():
            with self.subTest(mode=mode):
                self.assertEqual(text.count(script), 1)
                calls = [step for step in job["steps"] if f"appliance/scripts/{script}.py" in step.get("run", "")]
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0]["if"], f"inputs.build_jumpbox_image == '{mode}'")
        for rel in ("appliance/Makefile", "appliance/installer/hoss-install.sh", "appliance/hossfab", "appliance/jumpbox", ".github"):
            p = os.path.join(root, rel)
            files = [p] if os.path.isfile(p) else [os.path.join(b, f) for b, _, fs in os.walk(p) for f in fs]
            for f in files:
                if Path(f) != workflow:
                    source = Path(f).read_text(errors="ignore")
                    for script in diagnostics.values():
                        self.assertNotIn(script, source, f)


if __name__ == "__main__":
    unittest.main()
