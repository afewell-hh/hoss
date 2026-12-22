"""Fault/wiring tests for the opt-in real-runtime harness (hossapps.runtime). No Docker or k3s is used here: `docker` and `kubectl`
are stub executables, so these prove the harness' own plumbing, bounds, cleanup and redaction, NOT the real runtime."""
import json
import os
import shutil
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import helpers as h  # noqa: F401  (puts appliance/apps on sys.path)
from hossapps import runtime as rt


def snappy_decode(b):
    """Independent minimal decoder for literal-only snappy blocks."""
    n = shift = i = 0
    while True:
        c = b[i]
        i += 1
        n |= (c & 0x7F) << shift
        shift += 7
        if not c & 0x80:
            break
    out = bytearray()
    while i < len(b):
        tag = b[i]
        i += 1
        assert tag & 3 == 0, "only literals expected"
        ln = tag >> 2
        if ln < 60:
            ln += 1
        elif ln == 60:
            ln = b[i] + 1
            i += 1
        elif ln == 61:
            ln = struct.unpack("<H", b[i:i + 2])[0] + 1
            i += 2
        else:
            raise AssertionError("unexpected literal length form")
        out += b[i:i + ln]
        i += ln
    assert len(out) == n
    return bytes(out)


class StubTools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rt-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.tmp, "calls.log")
        for tool in ("docker", "kubectl"):
            p = os.path.join(self.bin, tool)
            with open(p, "w") as f:
                f.write(f'#!/bin/sh\necho "{tool} $*" >> "$STUB_LOG"\nexit 0\n')
            os.chmod(p, 0o755)
        env = mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"], "STUB_LOG": self.log})
        env.start()
        self.addCleanup(env.stop)
        self.bundle = os.path.join(self.tmp, "bundle")
        os.makedirs(self.bundle)
        with open(os.path.join(self.bundle, "f"), "w") as f:
            f.write("x")

    def calls(self):
        return open(self.log).read() if os.path.exists(self.log) else ""


class EncodingTests(unittest.TestCase):
    def test_snappy_literal_roundtrip_all_length_forms(self):
        for n in (0, 1, 59, 60, 61, 255, 256, 257, 65535, 65536, 70000):
            data = os.urandom(n)
            self.assertEqual(snappy_decode(rt.snappy_block(data)), data, n)

    def test_remote_write_body_carries_sorted_labels_and_sample(self):
        raw = rt.remote_write_body("hoss_rt_marker", {"marker": "abc123", "job": "hoss-rt"}, 1, 1700000000123)

        def varint(b, i):
            n = shift = 0
            while True:
                c = b[i]
                i += 1
                n |= (c & 0x7F) << shift
                shift += 7
                if not c & 0x80:
                    return n, i

        def fields(b):  # -> [(field_number, wire_type, value)]; value is bytes for LEN, int for varint, bytes for 64-bit
            out, i = [], 0
            while i < len(b):
                tag, i = varint(b, i)
                f, wt = tag >> 3, tag & 7
                if wt == 2:
                    n, i = varint(b, i)
                    out.append((f, wt, b[i:i + n]))
                    i += n
                elif wt == 0:
                    v, i = varint(b, i)
                    out.append((f, wt, v))
                elif wt == 1:
                    out.append((f, wt, b[i:i + 8]))
                    i += 8
                else:
                    self.fail(f"unexpected wire type {wt}")
            return out

        top = fields(raw)
        self.assertEqual([(f, wt) for f, wt, _ in top], [(1, 2)])  # WriteRequest.timeseries, length-delimited
        series = fields(top[0][2])
        labels = []
        for f, wt, v in series:
            if f == 1:  # TimeSeries.labels
                kv = {ff: vv for ff, _, vv in fields(v)}
                labels.append((kv[1].decode(), kv[2].decode()))
        self.assertEqual(labels, [("__name__", "hoss_rt_marker"), ("job", "hoss-rt"), ("marker", "abc123")])
        samples = [v for f, _, v in series if f == 2]
        self.assertEqual(len(samples), 1)
        sample = fields(samples[0])
        self.assertEqual(sample[0], (1, 1, struct.pack("<d", 1.0)))  # Sample.value
        self.assertEqual(sample[1], (2, 0, 1700000000123))           # Sample.timestamp (ms)


class WrapperTests(StubTools):
    def test_wrapper_routes_kubectl_to_host_and_ctr_into_the_container(self):
        name = "hossapps-rt-0123456789ab"
        w = os.path.join(self.tmp, "k3s")
        with open(w, "w") as f:
            f.write(rt.wrapper_script(name))
        os.chmod(w, 0o700)
        subprocess.run([w, "kubectl", "-n", "x", "get", "pods"], check=True)
        subprocess.run([w, "ctr", "-n", "k8s.io", "images", "ls"], check=True)
        calls = self.calls().splitlines()
        self.assertIn("kubectl -n x get pods", calls)
        # same argv as .github/scripts/import-app-images.py (bare `ctr`, which passed against the pinned image); the `k3s ctr`
        # form is NOT used. Routing only, not proof against the real image.
        self.assertIn(f"docker exec -i {name} ctr --address /run/k3s/containerd/containerd.sock -n k8s.io images ls", calls)
        self.assertEqual(subprocess.run([w, "server"], capture_output=True).returncode, 2)

    def test_unsafe_container_name_is_refused(self):
        for bad in ("x; rm -rf /", "hossapps-rt-ZZZ", "hossapps-rt-0123456789ab$(id)"):
            with self.assertRaises(rt.HarnessError):
                rt.wrapper_script(bad)


SECRET = "s3cr3t-token-VALUE"


def synthetic_pods(n=1):
    items = []
    for i in range(n):
        items.append({
            "metadata": {"namespace": "monitoring", "name": f"grafana-{i}", "annotations": {"a": SECRET}, "labels": {"l": SECRET}},
            "spec": {"containers": [{"name": "g", "env": [{"name": "PW", "value": SECRET}], "args": ["--pw=" + SECRET], "command": ["x"]}]},
            "status": {"phase": "Running", "reason": "Evicted", "message": "msg " + SECRET,
                       "conditions": [{"type": "Ready", "status": "False", "reason": "ContainersNotReady", "message": "m " + SECRET}],
                       "containerStatuses": [{"name": "g", "ready": False, "restartCount": 4, "image": "img",
                                              "state": {"waiting": {"reason": "CrashLoopBackOff", "message": SECRET}},
                                              "lastState": {"terminated": {"reason": "Error", "exitCode": 1, "message": SECRET}}}]}})
    return {"items": items}


class DiagnosticsTests(StubTools):
    def test_public_reasons_kept_and_secret_fields_excluded(self):
        pods = rt.summarize_pods(synthetic_pods(), lambda s: s)
        flat = json.dumps(pods)
        for kept in ("CrashLoopBackOff", "ContainersNotReady", "Evicted", "Error", "monitoring", "grafana-0"):
            self.assertIn(kept, flat)
        self.assertEqual(pods[0]["containers"][0]["last"]["exitCode"], 1)
        self.assertFalse(pods[0]["containers"][0]["ready"])
        for dropped in (SECRET, "--pw", "annotations", "env", "command", "message"):
            self.assertNotIn(dropped, flat)

    def test_events_keep_reason_and_count_not_message(self):
        ev = {"items": [{"involvedObject": {"namespace": "apps", "kind": "Pod", "name": "gitea-0"}, "reason": "FailedMount", "type": "Warning",
                         "count": 3, "message": "mount " + SECRET},
                        {"involvedObject": {"namespace": "apps", "kind": "Pod", "name": "gitea-0"}, "reason": "FailedMount", "type": "Warning",
                         "message": SECRET}]}
        out = rt.summarize_events(ev)
        self.assertEqual(out, [{"ns": "apps", "kind": "Pod", "object": "gitea-0", "reason": "FailedMount", "type": "Warning", "count": 4}])
        self.assertNotIn(SECRET, json.dumps(out))

    def test_cardinality_is_bounded(self):
        self.assertEqual(len(rt.summarize_pods(synthetic_pods(500))), rt.MAX_DIAG_PODS)
        ev = {"items": [{"involvedObject": {"name": f"p{i}"}, "reason": "R"} for i in range(500)]}
        self.assertEqual(len(rt.summarize_events(ev)), rt.MAX_DIAG_EVENTS)

    def test_non_token_values_are_dropped_and_registered_secrets_redacted(self):
        r = rt.Runtime(self.bundle)
        r.secrets.add(SECRET)
        doc = {"items": [{"metadata": {"namespace": "ns", "name": "n"}, "status": {"phase": "free text with spaces " + SECRET,
                                                                                      "reason": "pw-" + SECRET}}]}
        out = json.dumps(rt.summarize_pods(doc, r.redact))
        self.assertNotIn(SECRET, out)
        self.assertNotIn("free text", out)

    def test_diagnostics_stores_summaries_and_survives_kubectl_failure(self):
        r = rt.Runtime(self.bundle)
        docs = {"pods": json.dumps(synthetic_pods()), "events": json.dumps({"items": []})}
        with mock.patch.object(rt.Runtime, "kube", autospec=True, side_effect=lambda s, *a, **k: docs[a[1]]):
            r.diagnostics()
        self.assertEqual(r.ev["pods"][0]["containers"][0]["state"]["reason"], "CrashLoopBackOff")
        self.assertEqual(r.ev["events"], [])
        self.assertNotIn(SECRET, json.dumps(r.ev))
        r2 = rt.Runtime(self.bundle)
        with mock.patch.object(rt.Runtime, "kube", autospec=True, side_effect=rt.HarnessError("x")):
            r2.diagnostics()  # must not raise


class BoundsAndCleanupTests(StubTools):
    def test_missing_required_tool_fails_instead_of_skipping(self):
        r = rt.Runtime(self.bundle)
        with mock.patch.dict(os.environ, {"PATH": self.bin}):
            os.remove(os.path.join(self.bin, "kubectl"))
            with self.assertRaisesRegex(rt.HarnessError, "required tool"):
                r.preflight()

    def test_incomplete_bundle_is_refused(self):
        r = rt.Runtime(self.bundle)
        for t in rt.REQUIRED_TOOLS:
            p = os.path.join(self.bin, t)
            if not os.path.exists(p):
                with open(p, "w") as f:
                    f.write("#!/bin/sh\nexit 0\n")
                os.chmod(p, 0o755)
        with self.assertRaisesRegex(rt.HarnessError, "complete bundle"):
            r.preflight()

    def test_hung_child_is_killed_with_its_process_group_at_the_step_bound(self):
        r = rt.Runtime(self.bundle, outer=60)
        pidfile = os.path.join(self.tmp, "pid")
        t0 = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            with r.step("hang", 1):
                r.sh(["sh", "-c", f"sleep 120 & echo $! > {pidfile}; wait"], timeout=60)
        self.assertLess(time.monotonic() - t0, 10)
        pid = int(open(pidfile).read())
        for _ in range(40):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail("grandchild survived the timeout")
        self.assertTrue(r.ev["steps"][0]["outcome"].startswith("error"))

    def test_outer_budget_bounds_every_command(self):
        r = rt.Runtime(self.bundle, outer=1)
        t0 = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            r.sh(["sleep", "60"], timeout=600)
        self.assertLess(time.monotonic() - t0, 10)
        time.sleep(1.2)
        with self.assertRaises(rt.Aborted):
            r.sh(["true"], timeout=5)

    def test_signal_handler_raises_but_not_while_closing(self):
        r = rt.Runtime(self.bundle)
        with self.assertRaises(rt.Aborted):
            r._interrupt(15, None)
        r._closing = True
        r._interrupt(15, None)  # must not abort an in-progress cleanup

    def test_finish_always_removes_container_volumes_and_private_dir_and_writes_evidence(self):
        out = os.path.join(self.tmp, "ev.json")
        r = rt.Runtime(self.bundle, out)
        r.work = tempfile.mkdtemp(prefix="hossapps-rt-")
        r.volumes = ["vol1"]
        r.src_tree = rt.tree_digest(self.bundle)
        r.finish("error")
        calls = self.calls()
        self.assertIn(f"docker rm -f -v {r.name}", calls)
        self.assertIn("docker volume rm -f vol1", calls)
        self.assertFalse(os.path.exists(r.work))
        ev = json.load(open(out))
        self.assertEqual(ev["result"], "error")
        self.assertTrue(ev["cleanup"]["container_absent"] and ev["cleanup"]["private_dir_removed"])
        self.assertTrue(ev["source_bundle_unmodified"])
        self.assertFalse(ev["claims"]["egress_denied"] or ev["claims"]["offline_runtime_proven"] or ev["claims"]["flatcar_reboot"]
                         or ev["claims"]["full_appliance_acceptance"])

    def test_cleanup_failure_is_reported_not_hidden(self):
        with open(os.path.join(self.bin, "docker"), "w") as f:  # docker ps still lists the container
            f.write('#!/bin/sh\ncase "$1" in ps) echo abc123;; esac\nexit 0\n')
        out = os.path.join(self.tmp, "ev.json")
        r = rt.Runtime(self.bundle, out)
        r.src_tree = rt.tree_digest(self.bundle)
        r.finish("pass")
        ev = json.load(open(out))
        self.assertFalse(ev["cleanup"]["container_absent"])
        self.assertEqual(ev["result"], "fail")  # a pass with leaked resources is not a pass
        self.assertEqual(r.exit_code(), 1)

    def test_modified_source_bundle_turns_a_pass_into_a_fail(self):
        r = rt.Runtime(self.bundle, os.path.join(self.tmp, "ev.json"))
        r.src_tree = rt.tree_digest(self.bundle)
        with open(os.path.join(self.bundle, "f"), "w") as f:
            f.write("changed")
        r.finish("pass")
        self.assertEqual(r.exit_code(), 1)

    # ---- run()/main() level: the process verdict must be the FINAL post-cleanup result
    @staticmethod
    def _docker_fake(stop_rc=0, stops_really=True):
        """Stateful stand-in for Runtime.docker: `stop` may fail; `inspect` reports the running state and start time."""
        st = {"running": True, "n": 0}

        def fake(self_, *args, **kw):
            if args[0] == "stop":
                if stop_rc == 0 and stops_really:
                    st["running"] = False
                return stop_rc, ""
            if args[0] == "start":
                if not st["running"]:
                    st["running"], st["n"] = True, st["n"] + 1
                return 0, ""
            if args[0] == "inspect" and "State.Running" in " ".join(args):
                return 0, f"{'true' if st['running'] else 'false'} 2026-01-01T00:00:0{st['n']}Z"
            return 0, ""
        return fake

    def _main(self, env=None, mutate=None, rmtree_noop=False, fail_probe=False, docker_fake=None):
        """Drive the real Runtime.run() through rt.main() with every step stubbed; only cleanup/finish/exit code are real."""
        dockerp = os.path.join(self.bin, "docker")
        with open(dockerp, "w") as f:
            f.write('#!/bin/sh\ncase "$1" in ps) echo "$STUB_PS";; volume) if [ "$2" = ls ]; then echo "$STUB_VOLS"; exit "${STUB_VLS_RC:-0}"; fi; [ "$2" = rm ] && exit "${STUB_VRM_RC:-0}";; esac\nexit 0\n')
        ev = os.path.join(self.tmp, "ev.json")
        for s in (rt.signal.SIGTERM, rt.signal.SIGINT, rt.signal.SIGHUP, rt.signal.SIGALRM):
            self.addCleanup(rt.signal.signal, s, rt.signal.getsignal(s))
        works = []

        def prep(self_):
            self_.work = tempfile.mkdtemp(prefix="hossapps-rt-")
            works.append(self_.work)
            self_.src_tree = rt.tree_digest(self_.bundle)
            self_.volumes = ["vol1"]

        def install(self_, *a):
            if mutate:
                mutate()
            return 0, ""

        def check(self_, name, fn):
            if fail_probe and name.startswith("shipped proof seed"):
                self_.failures.append(name)
        stubs = {"preflight": None, "start_k3s": None, "write_front_profile": None, "load_credentials": None,
                 "front_security_probes": None, "telemetry_probes": None, "ui_probes": None, "eventually": None, "proof": None}
        with mock.patch.dict(os.environ, {"STUB_PS": "", "STUB_VOLS": "", **(env or {})}), \
                mock.patch.object(rt.Runtime, "prepare_dirs", autospec=True, side_effect=prep), \
                mock.patch.object(rt.Runtime, "install", autospec=True, side_effect=install), \
                mock.patch.object(rt.Runtime, "check", autospec=True, side_effect=check), \
                mock.patch.object(rt.Runtime, "container_ip", return_value="10.0.0.9"), \
                mock.patch.object(rt.Runtime, "health", return_value=[]), \
                mock.patch.object(rt.Runtime, "secret_fingerprints", return_value={}), \
                mock.patch.object(rt.Runtime, "stable_fp", return_value={}), \
                mock.patch.object(rt.Runtime, "docker", autospec=True, side_effect=docker_fake or self._docker_fake()), \
                mock.patch.object(rt.Runtime, "kube", return_value="ok"), \
                mock.patch.multiple(rt.Runtime, **{k: mock.DEFAULT for k in stubs}):
            with mock.patch.object(rt.Runtime, "bind", "10.0.0.9", create=True):
                if rmtree_noop:
                    with mock.patch.object(rt.shutil, "rmtree"):
                        code = rt.main([self.bundle, "--evidence", ev])
                else:
                    code = rt.main([self.bundle, "--evidence", ev])
        for w in works:
            shutil.rmtree(w, ignore_errors=True)
        return code, json.load(open(ev))

    def test_main_clean_run_passes(self):
        code, ev = self._main()
        self.assertEqual((code, ev["result"]), (0, "pass"))

    def test_main_failed_container_removal_exits_nonzero(self):
        code, ev = self._main(env={"STUB_PS": "abc123"})
        self.assertEqual(code, 1)
        self.assertEqual(ev["result"], "fail")
        self.assertFalse(ev["cleanup"]["container_absent"])

    def test_main_surviving_anonymous_volume_exits_nonzero(self):
        code, ev = self._main(env={"STUB_VOLS": "vol1"})
        self.assertEqual(code, 1)
        self.assertEqual(ev["result"], "fail")
        self.assertFalse(ev["cleanup"]["volumes_absent"])

    def test_main_failed_volume_removal_and_failed_listing_is_not_proof_of_absence(self):
        code, ev = self._main(env={"STUB_VOLS": "", "STUB_VLS_RC": "1", "STUB_VRM_RC": "1"})
        self.assertEqual(code, 1)
        self.assertEqual(ev["result"], "fail")
        self.assertFalse(ev["cleanup"]["volumes_absent"])

    def test_main_failed_docker_stop_cannot_claim_a_restart(self):
        code, ev = self._main(docker_fake=self._docker_fake(stop_rc=1))
        self.assertEqual(code, 1)
        self.assertNotEqual(ev["result"], "pass")
        self.assertNotIn("restart_verified", ev)
        self.assertIn("docker stop failed", ev["error"])

    def test_main_stop_that_leaves_the_container_running_is_refused(self):
        code, ev = self._main(docker_fake=self._docker_fake(stop_rc=0, stops_really=False))
        self.assertEqual(code, 1)
        self.assertIn("not verified stopped", ev["error"])

    def test_main_verified_stop_start_transition_is_recorded(self):
        code, ev = self._main()
        self.assertEqual(code, 0)
        self.assertTrue(ev["restart_verified"])

    def test_main_failed_private_dir_removal_exits_nonzero(self):
        code, ev = self._main(rmtree_noop=True)
        self.assertEqual(code, 1)
        self.assertEqual(ev["result"], "fail")
        self.assertFalse(ev["cleanup"]["private_dir_removed"])

    def test_main_changed_source_bundle_exits_nonzero(self):
        def mutate():
            with open(os.path.join(self.bundle, "f"), "w") as f:
                f.write("changed")
        code, ev = self._main(mutate=mutate)
        self.assertEqual(code, 1)
        self.assertEqual(ev["result"], "fail")
        self.assertFalse(ev["source_bundle_unmodified"])

    def test_main_cleanup_failure_keeps_original_probe_failure_evidence(self):
        code, ev = self._main(env={"STUB_PS": "abc123"}, fail_probe=True)
        self.assertEqual(code, 1)
        self.assertEqual(ev["result"], "fail")
        self.assertEqual(ev["failed_probes"], ["shipped proof seed (repo, Argo Application, Loki line)"])
        self.assertFalse(ev["cleanup"]["container_absent"])

    def test_evidence_with_a_credential_is_withheld(self):
        out = os.path.join(self.tmp, "ev.json")
        r = rt.Runtime(self.bundle, out)
        r.src_tree = rt.tree_digest(self.bundle)
        r.secrets.add("S3cretPassw0rdValue")
        r.ev["leak"] = "oops S3cretPassw0rdValue"
        r.finish("pass")
        text = open(out).read()
        self.assertNotIn("S3cretPassw0rdValue", text)
        self.assertIn("withheld", text)
        self.assertEqual(r.exit_code(), 1)

    def test_redact_and_probe_failure_never_keep_secrets(self):
        r = rt.Runtime(self.bundle)
        r.secrets.update({"tok-ABCDEF123456", "pw-ZZZZZZ999999"})

        def boom():
            raise rt.HarnessError("got tok-ABCDEF123456 and pw-ZZZZZZ999999")
        r.check("probe", boom)
        self.assertTrue(r.ev["probes"]["probe"].startswith("FAIL"))
        self.assertNotIn("tok-ABCDEF123456", r.ev["probes"]["probe"])
        self.assertNotIn("pw-ZZZZZZ999999", r.ev["probes"]["probe"])
        self.assertEqual(r.failures, ["probe"])

    def test_eventually_is_bounded_and_reports_the_reason(self):
        r = rt.Runtime(self.bundle, outer=30)
        t0 = time.monotonic()
        with self.assertRaisesRegex(rt.HarnessError, "never ready"):
            r.eventually(lambda: False, 1, "never ready", interval=0.2)
        self.assertLess(time.monotonic() - t0, 5)

    def test_tree_digest_detects_change_and_refuses_symlinks(self):
        a = rt.tree_digest(self.bundle)
        self.assertEqual(a, rt.tree_digest(self.bundle))
        with open(os.path.join(self.bundle, "g"), "w") as f:
            f.write("y")
        self.assertNotEqual(a, rt.tree_digest(self.bundle))
        os.symlink("f", os.path.join(self.bundle, "l"))
        with self.assertRaisesRegex(rt.HarnessError, "symlink"):
            rt.tree_digest(self.bundle)


class StrictTlsTests(unittest.TestCase):
    def mkcert(self, d, name):
        key, crt = os.path.join(d, name + ".key"), os.path.join(d, name + ".crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1", "-subj", f"/CN={name}",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE",
                        "-addext", "keyUsage=critical,digitalSignature,keyCertSign"], check=True, capture_output=True)
        return key, crt

    def test_verified_tls_accepts_the_right_ca_and_rejects_another(self):
        d = tempfile.mkdtemp(prefix="rt-tls-")
        self.addCleanup(shutil.rmtree, d, True)
        key, crt = self.mkcert(d, "server")
        _, other = self.mkcert(d, "other")

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        class S(HTTPServer):
            def handle_error(self, *a):
                pass
        srv = S(("127.0.0.1", 0), H)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(crt, key)
        srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"https://127.0.0.1:{srv.server_address[1]}/"
        self.assertEqual(rt.https(url, rt.strict_context(crt)), (200, b"ok"))
        with self.assertRaises(ssl.SSLCertVerificationError):
            rt.https(url, rt.strict_context(other))
        with self.assertRaises(ssl.SSLCertVerificationError):
            rt.https(url, ssl.create_default_context())


class ArgoRouteTests(unittest.TestCase):
    def test_version_route_matches_argocd_v3_6_6_contract(self):
        # server/version/version.proto (v3.6.6): VersionService.Version = GET /api/version; /api/v1/version is 404
        self.assertEqual(rt.ARGO_VERSION_PATH, "/api/version")
        src = open(rt.__file__).read()
        self.assertNotIn('"/api/v1/version"', src)


class ProofStageDiagnosticTests(unittest.TestCase):
    def test_failure_names_public_stage_and_never_leaks_credentials(self):
        tmp = tempfile.mkdtemp(prefix="proof-stage-")
        self.addCleanup(shutil.rmtree, tmp, True)
        stub = os.path.join(tmp, "k3s")
        with open(stub, "w") as f:  # port-forward "succeeds"; every other kubectl call fails (secret read) with a secret-looking message
            f.write('#!/bin/sh\ncase "$*" in *port-forward*) echo "Forwarding from 127.0.0.1:1 -> 3000"; sleep 30;;'
                    ' *) echo "boom hunter2-secret" >&2; exit 1;; esac\n')
        os.chmod(stub, 0o755)
        env = dict(os.environ, HOSS_K3S=stub, KUBECONFIG=os.path.join(tmp, "kc"), HOSS_PROOF_STATE=os.path.join(tmp, "state.json"))
        p = subprocess.run([os.path.join(h.APPS, "scripts", "hoss-apps-proof.sh"), "seed"], env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("proof-stage-failed: seed: read gitea admin username", p.stderr)
        self.assertFalse(os.path.exists(env["HOSS_PROOF_STATE"]))

    def test_runtime_keeps_stage_line_and_bounded_diag_tail(self):
        rtm = rt.Runtime.__new__(rt.Runtime)
        rtm.secrets = {"hunter2-secret"}
        rtm.apps = rtm.wrapper = rtm.kc = rtm.front_cfg = rtm.front_pub = rtm.proof_state = rtm.work = "/x"
        rtm.ready_wait = 1
        out = "noise hunter2-secret\nproof-stage-failed: seed: loki push via apiserver proxy (exit 1)\n"
        rtm.sh = lambda *a, **k: (1, out)
        rc, text = rtm.run_script("bin/hoss-apps-proof.sh", "seed", timeout=5)
        self.assertEqual(rc, 1)
        self.assertIn("proof-stage-failed: seed: loki push", text)
        self.assertNotIn("hunter2-secret", text)
        self.assertIn("diag: noise <redacted>", text)

    def test_credential_straddling_the_truncation_boundary_leaves_no_prefix(self):
        rtm = rt.Runtime.__new__(rt.Runtime)
        secret = "S3cretPrefixValue0123456789abcdef"
        rtm.secrets = {secret}
        rtm.apps = rtm.wrapper = rtm.kc = rtm.front_cfg = rtm.front_pub = rtm.proof_state = rtm.work = "/x"
        rtm.ready_wait = 1
        rtm.sh = lambda *a, **k: (1, "x" * 185 + secret + " tail\n")
        rc, text = rtm.run_script("bin/hoss-apps-proof.sh", "seed", timeout=5)
        self.assertNotIn(secret[:8], text)


if __name__ == "__main__":
    unittest.main()
