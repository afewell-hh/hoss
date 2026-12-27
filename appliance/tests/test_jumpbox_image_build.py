"""#83 packaging: build-image.sh builds BOTH production images into ONE archive. Deterministic command/context/tag/archive selection with a
PATH-shimmed `docker` that records its arguments and the build-context file lists. This is NOT build or runtime proof (no real Docker)."""
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT

SCRIPT = os.path.join(ROOT, "jumpbox", "image", "build-image.sh")
DIGEST = "alpine@sha256:" + "a" * 64
FAKE = r'''#!/bin/bash
echo "$*" >> "$LOG"
case "$1" in
  build)
    shift; f=""; ctx=""
    while [ $# -gt 0 ]; do case "$1" in -f) f=$2; shift;; -t|--build-arg) shift;; *) ctx=$1;; esac; shift; done
    echo "CTX $f $(cd "$ctx" && find . -type f | sort | tr '\n' ' ')" >> "$LOG"
    [ "${FAIL_BUILD:-}" = "$(basename "$f")" ] && exit 1
    exit 0;;
  save)
    [ -z "${FAIL_SAVE:-}" ] || { printf partial > "${@: -1}"; exit 1; }
    echo ARCHIVE > "${@: -1}"; exit 0;;
esac
exit 0
'''


@unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "bash/sha256sum required")
class ImageBuild(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-imgbuild-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.tmpd = os.path.join(self.t, "tmpd"); os.makedirs(self.tmpd)
        self.bin = os.path.join(self.t, "bin"); os.makedirs(self.bin)
        p = os.path.join(self.bin, "docker")
        open(p, "w").write(FAKE); os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        self.log = os.path.join(self.t, "log")
        self.kc, self.hh = os.path.join(self.t, "kubectl"), os.path.join(self.t, "hhfctl")
        open(self.kc, "wb").write(b"kubectl-bytes"); open(self.hh, "wb").write(b"hhfctl-bytes")
        self.outdir = os.path.join(self.t, "out"); os.makedirs(self.outdir)
        self.out = os.path.join(self.outdir, "img.tar")

    def pins(self, **over):
        d = dict(BASE_IMAGE=DIGEST, KUBECTL_FILE=self.kc, KUBECTL_SHA256=hashlib.sha256(b"kubectl-bytes").hexdigest(),
                 HHFCTL_FILE=self.hh, HHFCTL_SHA256=hashlib.sha256(b"hhfctl-bytes").hexdigest())
        d.update(over)
        p = os.path.join(self.t, "pins")
        open(p, "w").write("".join(f"{k}={v}\n" for k, v in d.items() if v is not None))
        return p

    def run_build(self, pins=None, script=SCRIPT, **env):
        e = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], LOG=self.log, TMPDIR=self.tmpd)
        e.update(env)
        open(self.log, "a").close()
        return subprocess.run(["bash", script, pins or self.pins(), self.out], env=e, capture_output=True, text=True, timeout=60)

    def lines(self):
        return open(self.log).read().splitlines()

    def leftovers(self):
        return os.listdir(self.tmpd) + [f for f in os.listdir(self.outdir) if f != "img.tar"]

    def test_both_images_built_then_saved_together(self):
        r = self.run_build()
        self.assertEqual(r.returncode, 0, r.stderr)
        L = self.lines()
        builds = [l for l in L if l.startswith("build ")]
        self.assertEqual(len(builds), 2)
        self.assertIn("-t localhost/hoss-jumpbox:appliance", builds[0])
        self.assertIn("-t localhost/hoss-front:appliance", builds[1])
        for b in builds:
            self.assertIn("--build-arg BASE_IMAGE=" + DIGEST, b)
        save = [l for l in L if l.startswith("save ")]
        self.assertEqual(len(save), 1)
        self.assertTrue(save[0].startswith("save localhost/hoss-jumpbox:appliance localhost/hoss-front:appliance -o "))
        self.assertGreater(L.index(save[0]), max(L.index(b) for b in builds))
        self.assertEqual(open(self.out).read(), "ARCHIVE\n")
        self.assertIn(hashlib.sha256(b"ARCHIVE\n").hexdigest(), r.stdout)
        self.assertEqual(self.leftovers(), [])

    def test_contexts_contain_exactly_the_required_sources(self):
        self.run_build()
        ctx = {l.split()[1].rsplit("/", 1)[1]: set(l.split()[2:]) for l in self.lines() if l.startswith("CTX ")}
        self.assertEqual(ctx["Containerfile"], {"./Containerfile", "./sshd_config", "./entrypoint.sh", "./hoss-session", "./sshd_config.backend",
                                                "./hoss-backend-entry", "./tools/kubectl", "./tools/hhfctl"})
        self.assertEqual(ctx["Containerfile.front"], {"./Containerfile.front", "./sshd_config.front", "./hoss_broker.py", "./hoss_front_stage.py",
                                                      "./hoss_front_entry.py", "./hoss_front_client.py"})

    def test_every_containerfile_copy_source_is_in_its_context(self):
        # what the production Containerfiles COPY must be present in the context the script assembles (no drift)
        jb = os.path.join(ROOT, "jumpbox", "image")
        self.run_build()
        ctx = {l.split()[1].rsplit("/", 1)[1]: {p[2:] for p in l.split()[2:]} for l in self.lines() if l.startswith("CTX ")}
        for cf in ("Containerfile", "Containerfile.front"):
            for l in open(os.path.join(jb, cf)).read().splitlines():
                if l.startswith("COPY "):
                    for src in l.split()[1:-1]:
                        self.assertIn(src, ctx[cf], (cf, src))

    def test_tool_digest_mismatch_refuses_before_any_docker_call(self):
        r = self.run_build(self.pins(KUBECTL_SHA256="0" * 64))
        self.assertEqual(r.returncode, 3)
        self.assertEqual(self.lines(), [])
        self.assertFalse(os.path.exists(self.out))

    def test_missing_or_unpinned_inputs_refused(self):
        for over in (dict(BASE_IMAGE="alpine:3.25"), dict(HHFCTL_SHA256=None), dict(BASE_IMAGE=None)):
            with self.subTest(over):
                r = self.run_build(self.pins(**over))
                self.assertEqual(r.returncode, 2)
                self.assertEqual(self.lines(), [])

    def test_missing_front_source_refused_before_any_build(self):
        d = os.path.join(self.t, "copy")
        shutil.copytree(os.path.dirname(SCRIPT), d)
        os.unlink(os.path.join(d, "hoss_broker.py"))
        r = self.run_build(script=os.path.join(d, "build-image.sh"))
        self.assertEqual(r.returncode, 4)
        self.assertIn("hoss_broker.py", r.stderr)
        self.assertEqual(self.lines(), [])

    def test_either_build_failure_leaves_no_archive_and_no_save(self):
        for failing in ("Containerfile", "Containerfile.front"):
            with self.subTest(failing):
                open(self.log, "w").close()
                r = self.run_build(FAIL_BUILD=failing)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse([l for l in self.lines() if l.startswith("save ")])
                self.assertFalse(os.path.exists(self.out))
                self.assertEqual(self.leftovers(), [])

    def test_save_failure_leaves_no_partial_archive_and_keeps_previous(self):
        open(self.out, "w").write("previous")
        r = self.run_build(FAIL_SAVE="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(open(self.out).read(), "previous")
        self.assertEqual(self.leftovers(), [])




class InetdFixtureLogic(unittest.TestCase):
    """Docker-free guards of the opt-in inetd compatibility fixture (test_jumpbox_inetd_runtime). The runtime module is imported LOCALLY so
    its opt-in class is never collected from this module. Fixture-level only: no Docker, no SSH, no sshd, nothing executed from the image."""

    @staticmethod
    def rt():
        import test_jumpbox_inetd_runtime as I
        return I

    def ctx(self, I):
        d = tempfile.mkdtemp(prefix="hossjb-inetd-ctx-")
        self.addCleanup(shutil.rmtree, d, True)
        for f in I.F.SRC_FILES:
            shutil.copy(os.path.join(I.JB, f), os.path.join(d, I.L.ctx_name(f)))
        return d

    @staticmethod
    def rec(event, n, held, pending=0, **kw):
        import json
        d = {"v": 1, "event": event, "n": n, "held": held, "pending": pending}
        d.update(kw)
        return json.dumps(d)

    # ---- anchors / copy isolation ----------------------------------------------------------------------------------------------------
    def test_anchors_occur_exactly_once_and_drift_is_refused(self):
        I = self.rt()
        with open(os.path.join(I.JB, "hoss_broker.py"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertFalse(hasattr(I, "ANCHOR_STREAM") or hasattr(I, "STREAM_REPLACEMENT"))   # no family-check rewrite any more
        self.assertEqual(len(I.broker_edits()), 3)
        for a in (I.ANCHOR_AUX, I.ANCHOR_RUN, I.ANCHOR_WS):
            self.assertEqual(text.count(a), 1, a)
        for a in (I.ANCHOR_AUX, I.ANCHOR_RUN, I.ANCHOR_WS):
            with self.assertRaises(I.PatchError) as cm:
                I.instrument(text.replace(a, "# drifted"), I.broker_edits())
            self.assertEqual(str(cm.exception), "anchor_not_unique")
            with self.assertRaises(I.PatchError):
                I.instrument(text + "\n" + a, I.broker_edits())              # duplicated anchor

    def test_only_the_copied_broker_changes_and_the_repository_is_untouched(self):
        I = self.rt()
        prod = {f: I.F.sha(os.path.join(I.JB, f)) for f in I.F.SRC_FILES}
        d = self.ctx(I)
        r = I.patch_context_dir(d)
        self.assertEqual(r["changed"], ["hoss_broker.py"])
        self.assertEqual({f: I.F.sha(os.path.join(I.JB, f)) for f in I.F.SRC_FILES}, prod)
        for n, h in r["original"].items():
            if n != "hoss_broker.py":
                self.assertEqual(r["instrumented"][n], h, n)
        self.assertNotEqual(r["instrumented"]["hoss_broker.py"], r["original"]["hoss_broker.py"])
        with open(os.path.join(d, "Dockerfile"), "a") as fh:
            fh.write("# drift\n")
        d2 = self.ctx(I)
        with open(os.path.join(d2, "Dockerfile"), "a") as fh:
            fh.write("# drift\n")
        with self.assertRaises(I.PatchError) as cm:
            I.patch_context_dir(d2)
        self.assertEqual(str(cm.exception), "context_not_production_copy")
        d3 = self.ctx(I)
        os.unlink(os.path.join(d3, "sshd_config.front"))
        with self.assertRaises(I.PatchError) as cm:
            I.patch_context_dir(d3)
        self.assertEqual(str(cm.exception), "context_file_set")

    def test_instrumented_copy_differs_only_by_the_three_guarded_edits(self):
        I = self.rt()
        with open(os.path.join(I.JB, "hoss_broker.py"), encoding="utf-8") as fh:
            orig = fh.read()
        new = I.instrumented_broker_text()
        compile(new, "hoss_broker.py", "exec")
        back = new.replace(I.RUN_REPLACEMENT, I.ANCHOR_RUN).replace(I.WS_REPLACEMENT, I.ANCHOR_WS).replace(I.AUX_REPLACEMENT, I.ANCHOR_AUX)
        self.assertEqual(back, orig)                                         # nothing else changed: staging, checks, limits, config, relay
        self.assertEqual(new.count("b.start_aux("), 0)                       # the authentication sshd is not started in the copy
        self.assertEqual(orig.count("b.start_aux("), 1)
        for needle in ("_candidate_inetd_starter()", "ConnectionReservations(1)", "SupervisorCollector(", "('0.0.0.0', 2200)",
                       "b._candidate_stream_attach_inet(_lsn, _starter, _ob)", "_ob = SharedAdmission(1)", "_lsn.close()"):
            self.assertEqual(new.count(needle), orig.count(needle) + 1, needle)      # added exactly once by the instrumentation
        self.assertEqual(new.count("os.O_NOFOLLOW"), orig.count("os.O_NOFOLLOW") + 3)    # the two root-only evidence files
        self.assertNotIn("FRONT_SSHD, pre=", new)

    def _adapt_env(self):
        """Load both the original and instrumented broker, with a fresh short relay
        socket path for EVERY build() call. Ephemeral loopback only."""
        import importlib.util
        import socket
        I = self.rt()
        d = tempfile.mkdtemp(prefix="hossjb-inetd-mod-")
        self.addCleanup(shutil.rmtree, d, True)

        def load(name, path):
            spec = importlib.util.spec_from_file_location(name, path)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m
        p = os.path.join(d, "inst_broker.py")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(I.instrumented_broker_text())
        inst = load("inetd_inst_broker", p)
        prod = load("inetd_prod_broker", os.path.join(I.JB, "hoss_broker.py"))
        count = [0]

        def sk(*a):
            s = socket.socket(*a)
            self.addCleanup(s.close)
            return s

        def build(m, stream):
            count[0] += 1
            lst = sk(socket.AF_UNIX, socket.SOCK_STREAM)
            lst.bind(os.path.join(d, "r%d.sock" % count[0]))                  # unique per invocation: no shared bind path
            lst.listen(1)
            b = m.Broker(None, lambda *a: [], lambda u: True, listener=lst, collector=m.SupervisorCollector(m.ConnectionReservations(1)),
                         stream_listener=stream,
                         stream_starter=(lambda *a: None) if stream is not None else None)
            self.addCleanup(b.sel.close)
            return b
        return socket, d, inst, prod, sk, build

    @unittest.skipUnless(sys.platform.startswith("linux"), "real listening-socket attach (SO_ACCEPTCONN) is a Linux case")
    def test_candidate_inet_attach_registers_polls_and_restores_on_the_unmodified_broker(self):
        # UNMODIFIED production module, ephemeral loopback only, benign no-child starter (raises StartFailedNoChild: slot freed, no process)
        socket, d, inst, prod, sk, build = self._adapt_env()
        b = build(prod, None)
        tcp = sk(socket.AF_INET, socket.SOCK_STREAM)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(1)
        tcp.settimeout(2.5)
        seen = []

        def starter(res, conn, report):
            seen.append(b.collector.table.held())       # capacity must already be taken when the starter runs
            raise prod.StartFailedNoChild("benign")
        b._candidate_stream_attach_inet(tcp, starter)
        self.assertIs(b._stream, tcp)
        self.assertEqual(tcp.gettimeout(), 0.0)
        cli = sk(socket.AF_INET, socket.SOCK_STREAM)
        cli.connect(tcp.getsockname())
        for _ in range(20):
            b.poll(0.1)
            if seen:
                break
        self.assertEqual(seen, [1])
        self.assertEqual(b.collector.table.held(), 0)                          # definite no-child failure freed the slot
        # stop, then one more ready connection and poll: detach restores the ORIGINAL timeout; the socket stays open and caller-owned
        cli2 = sk(socket.AF_INET, socket.SOCK_STREAM)
        cli2.connect(tcp.getsockname())
        b.stop()
        for _ in range(20):
            b.poll(0.1)
            if b._stream is None:
                break
        self.assertIsNone(b._stream)
        self.assertEqual(tcp.gettimeout(), 2.5)
        self.assertGreaterEqual(tcp.fileno(), 0)
        self.assertEqual(seen, [1])                                            # no starter after stop

    @unittest.skipUnless(sys.platform.startswith("linux"), "real listening-socket attach (SO_ACCEPTCONN) is a Linux case")
    def test_candidate_inet_no_starter_when_capacity_is_held(self):
        socket, d, inst, prod, sk, build = self._adapt_env()
        b = build(prod, None)
        tcp = sk(socket.AF_INET, socket.SOCK_STREAM)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(1)
        calls = []

        def starter(res, conn, report):
            calls.append(1)
            raise RuntimeError("ambiguous benign failure")                     # not StartFailedNoChild: the slot stays held
        b._candidate_stream_attach_inet(tcp, starter)
        for _ in range(2):
            c = sk(socket.AF_INET, socket.SOCK_STREAM)
            c.connect(tcp.getsockname())
            for _ in range(10):
                b.poll(0.1)
        self.assertEqual(calls, [1])                                           # second connection: full, starter never invoked
        self.assertEqual(b.collector.table.held(), 1)

    def test_default_constructor_and_stream_attach_still_refuse_tcp_and_bad_candidates(self):
        socket, d, inst, prod, sk, build = self._adapt_env()
        tcp = sk(socket.AF_INET, socket.SOCK_STREAM)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(1)
        with self.assertRaises(TypeError):
            build(prod, tcp)                                                   # ordinary constructor: AF_UNIX only
        with self.assertRaises(TypeError):
            build(inst, tcp)                                                   # same for the instrumented module
        b = build(prod, None)
        with self.assertRaises(TypeError):
            b._stream_attach(tcp, lambda *a: None)                             # private AF_UNIX path unchanged
        udp = sk(socket.AF_INET, socket.SOCK_DGRAM)
        unix_l = sk(socket.AF_UNIX, socket.SOCK_STREAM)
        for bad in (udp, unix_l, object()):
            with self.assertRaises(TypeError):
                b._candidate_stream_attach_inet(bad, lambda *a: None)
        with self.assertRaises(TypeError):
            b._candidate_stream_attach_inet(tcp, None)                         # starter must be callable
        unbound = sk(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform.startswith("linux"):
            with self.assertRaises(ValueError):
                b._candidate_stream_attach_inet(unbound, lambda *a: None)      # not listening: the library never listens
        self.assertIsNone(b._stream)
        self.assertEqual(tcp.gettimeout(), None)                               # nothing touched
        # explicit collector required
        lst = sk(socket.AF_UNIX, socket.SOCK_STREAM)
        lst.bind(os.path.join(d, "nocol.sock"))
        lst.listen(1)
        nc = prod.Broker(None, lambda *a: [], lambda u: True, listener=lst)
        self.addCleanup(nc.sel.close)
        with self.assertRaises(ValueError):
            nc._candidate_stream_attach_inet(tcp, lambda *a: None)

    @unittest.skipUnless(sys.platform.startswith("linux"), "real listening-socket attach (SO_ACCEPTCONN) is a Linux case")
    def test_candidate_inet_repeated_or_stopped_attach_refused_without_disturbing_the_first(self):
        socket, d, inst, prod, sk, build = self._adapt_env()
        b = build(prod, None)
        first = sk(socket.AF_INET, socket.SOCK_STREAM)
        first.bind(("127.0.0.1", 0))
        first.listen(1)
        first.settimeout(3.0)
        second = sk(socket.AF_INET, socket.SOCK_STREAM)
        second.bind(("127.0.0.1", 0))
        second.listen(1)
        second.settimeout(4.0)
        st = lambda *a: None
        b._candidate_stream_attach_inet(first, st)
        with self.assertRaises(ValueError):
            b._candidate_stream_attach_inet(second, st)                        # replacement refused
        with self.assertRaises(ValueError):
            b._candidate_stream_attach_inet(first, st)                         # repeated attach of the same socket refused
        self.assertIs(b._stream, first)
        self.assertEqual(first.gettimeout(), 0.0)                              # first registration intact
        self.assertEqual(second.gettimeout(), 4.0)                             # refused socket untouched, not registered
        self.assertEqual(len([k for k in b.sel.get_map().values() if k.data[0] == "stream"]), 1)
        # stopped broker: refused, listener untouched
        b2 = build(prod, None)
        b2.stop()
        with self.assertRaises(ValueError):
            b2._candidate_stream_attach_inet(second, st)
        self.assertIsNone(b2._stream)
        self.assertEqual(second.gettimeout(), 4.0)
        b3 = build(prod, None)
        b3._shut = True
        with self.assertRaises(ValueError):
            b3._candidate_stream_attach_inet(second, st)
        self.assertEqual(second.gettimeout(), 4.0)
        # stop followed by poll restores the FIRST socket's original timeout
        cli = sk(socket.AF_INET, socket.SOCK_STREAM)
        cli.connect(first.getsockname())
        b.stop()
        for _ in range(20):
            b.poll(0.1)
            if b._stream is None:
                break
        self.assertIsNone(b._stream)
        self.assertEqual(first.gettimeout(), 3.0)

    # ---- strict broker-side evidence -------------------------------------------------------------------------------------------------
    def test_evidence_parser_is_strict(self):
        I = self.rt()
        ok = (self.rec("starter", 1, 1) + "\n" + self.rec("released", 1, 0) + "\n").encode()
        self.assertEqual([r["event"] for r in I.parse_events(ok)], ["starter", "released"])
        self.assertEqual(I.parse_events(b""), [])
        bad = {
            "evidence_missing": None,
            "evidence_truncated": self.rec("starter", 1, 1).encode(),
            "evidence_malformed": b"\xff\xfe\n",
            "record_malformed": b"not json\n",
            "record_schema": (self.rec("starter", 1, 1, extra=1) + "\n").encode(),
            "record_version": (self.rec("starter", 1, 1).replace('"v": 1', '"v": 2') + "\n").encode(),
            "record_too_large": (self.rec("starter", 1, 1) + " " * 200 + "\n").encode(),
            "evidence_too_large": b"x" * (I.MAX_BLOB + 1),
        }
        for code, blob in bad.items():
            with self.subTest(code):
                with self.assertRaises(I.EvidenceError) as cm:
                    I.parse_events(blob)
                self.assertEqual(str(cm.exception), code)
        for line in ('{"v": 1, "event": "starter", "n": 1, "held": 1, "pending": 0, "n": 2}',   # duplicate key
                     '{"v": 1, "event": "other", "n": 1, "held": 1, "pending": 0}',
                     '{"v": 1, "event": "starter", "n": true, "held": 1, "pending": 0}',          # bool is not an int here
                     '{"v": 1, "event": "starter", "n": 1, "held": -1, "pending": 0}',
                     '{"v": 1, "event": "starter", "n": 1, "held": "1", "pending": 0}',
                     '[1, 2]'):
            with self.subTest(line):
                with self.assertRaises(I.EvidenceError):
                    I.parse_events((line + "\n").encode())

    def test_cycle_analysis_requires_reservation_held_and_clean_release(self):
        I = self.rt()
        R = lambda *a, **k: I.parse_record(self.rec(*a, **k))
        good = [R("starter", 1, 1), R("released", 1, 0), R("starter", 2, 1), R("released", 2, 0)]
        self.assertEqual(I.analyze(good), (2, False))
        self.assertEqual(I.analyze(good[:3]), (1, True))
        self.assertEqual(I.analyze([]), (0, False))
        cases = {
            "starter_without_reservation_held": [R("starter", 1, 0)],
            "starter_pending_not_zero": [R("starter", 1, 1, 1)],
            "release_without_starter": [R("released", 1, 0)],
            "release_not_clean": [R("starter", 1, 1), R("released", 1, 1)],
            "release_not_clean ": [R("starter", 1, 1), R("released", 1, 0, 1)],
            "starter_while_slot_unreleased": [R("starter", 1, 1), R("starter", 2, 1)],
            "sequence_gap": [R("starter", 2, 1)],
            "release_without_starter ": [R("starter", 1, 1), R("released", 2, 0)],
        }
        for code, recs in cases.items():
            with self.subTest(code):
                with self.assertRaises(I.EvidenceError) as cm:
                    I.analyze(recs)
                self.assertEqual(str(cm.exception), code.strip())

    def test_second_session_classification_is_fixed_codes_only(self):
        I = self.rt()
        self.assertEqual(I.classify_second(0, b"op1\n", b""), "ok")
        self.assertEqual(I.classify_second(0, b"op2\n", b""), "unexpected_output")
        self.assertEqual(I.classify_second(255, b"", b"hoss-front: refused (busy)\n"), "refused_busy")
        self.assertEqual(I.classify_second(255, b"", b"secret-looking text"), "ssh_error_unclassified")
        self.assertEqual(I.classify_second(3, b"", b"x"), "nonzero_exit")

    # ---- class wiring / opt-in / ownership --------------------------------------------------------------------------------------------
    def test_wiring_opt_in_and_only_the_compatibility_case(self):
        I = self.rt()
        C = I.InetdRuntime
        self.assertEqual(sorted(n for n in dir(C) if n.startswith("test_") and callable(getattr(C, n))), ["test_inetd_compatibility"])
        self.assertEqual((C.RUN_PREFIX, C.EVIDENCE_ENV, C.STRICT_EVIDENCE, C.SCOPE), ("inetd-", "HOSS_INETD_EVIDENCE", True, I.SCOPE))
        self.assertEqual((I.RUN_ID_ENV, I.EVIDENCE_ENV), ("HOSS_INETD_RUN_ID", "HOSS_INETD_EVIDENCE"))
        self.assertIs(C.CLEANUP_ARMED, False)
        self.assertEqual(bool(C.__unittest_skip__), not I.ON)                  # opt-in only; parents' opt-ins do not leak
        self.assertEqual(I.ON, os.environ.get("HOSS_INETD_RUNTIME") == "1")
        self.assertIs(I.L.LimitsRuntime.CLEANUP_ARMED, False)
        self.assertEqual(I.F.FrontRuntime.RUN_PREFIX, "")                      # parents untouched
        self.assertEqual(sorted(n for n in dir(I.L.LimitsRuntime) if n.startswith("test_") and callable(getattr(I.L.LimitsRuntime, n))),
                         ["test_limits_measurement"])

    def test_no_published_port_and_internal_network_only(self):
        I = self.rt()
        D = type("D", (I.InetdRuntime,), {})
        D.run_id = "inetd-abcdef12"
        D._set_names()
        argv = D._front_run_argv()
        for bad in ("-p", "-P", "--publish", "--publish-all", "--net=host"):
            self.assertNotIn(bad, argv)
        self.assertFalse([a for a in argv if a.startswith("--publish") or a.startswith("--network=host")])
        self.assertEqual(argv[argv.index("--network") + 1], D.net)
        self.assertIn("inetd-abcdef12", D.front)
        self.assertIn("inetd-abcdef12", D.net)
        self.assertTrue(D.lbl.endswith("=inetd-abcdef12"))

    def test_run_id_source(self):
        from unittest import mock
        I = self.rt()
        D = type("D", (I.InetdRuntime,), {})
        with mock.patch.dict(os.environ, {"HOSS_INETD_RUN_ID": "inetd-fromenv-1"}):
            self.assertEqual(D._new_run_id(), "inetd-fromenv-1")
            self.assertEqual(D.run_id_source, "env")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HOSS_INETD_RUN_ID", None)
            rid = D._new_run_id()
            self.assertEqual(D.run_id_source, "generated")
            self.assertTrue(I.L.RUN_ID_RE.fullmatch(rid), rid)

    def mkcls(self, I, run_id):
        T = type("T", (I.InetdRuntime,), {})
        T.run_id, T.run_id_source = run_id, "env"
        T._set_names()
        T.ev = {"source": {"sha": "x", "sha_check": "unchecked"}}
        T.created, T.procs = set(), []
        T.tmp = tempfile.mkdtemp(prefix="inetd-fake-")
        import time
        T.t0 = time.monotonic()
        self.addCleanup(shutil.rmtree, T.tmp, True)
        return T

    def drive_setup(self, I, T, fake_qc):
        import json
        from unittest import mock
        shc, qcc = [], []
        evp = tempfile.mktemp(prefix="inetd-ev-")
        self.addCleanup(lambda: os.path.exists(evp) and os.unlink(evp))
        with mock.patch.object(I.L, "qc", fake_qc), mock.patch.object(I.F, "sh", lambda *a, **k: shc.append(a)), \
                mock.patch.object(I.F, "qc", lambda *a, **k: qcc.append(a) or []), mock.patch.dict(os.environ, {"HOSS_INETD_EVIDENCE": evp}):
            try:
                T._preflight()
                refused = False
            except AssertionError:
                refused = True
            T._cleanup()
        ev = None
        if os.path.exists(evp):
            with open(evp) as fh:
                ev = json.load(fh)
        return refused, shc, qcc, ev

    def test_refused_preflight_runs_no_docker_command_and_arms_nothing(self):
        I = self.rt()
        for label, fq, reason in (("name", lambda *a: ["FOREIGNID123456"] if "name=^/" in " ".join(a) else [], "name_collision"),
                                  ("label", lambda *a: ["FOREIGNID123456"] if a[1] == "volume" and "label=" in " ".join(a) else [], "label_collision"),
                                  ("query", lambda *a: (_ for _ in ()).throw(I.L.QueryFailed("x")), "query_failed")):
            with self.subTest(label):
                T = self.mkcls(I, "inetd-%s-abcdef12" % label)
                refused, shc, qcc, ev = self.drive_setup(I, T, fq)
                self.assertTrue(refused)
                self.assertIs(T.CLEANUP_ARMED, False)
                self.assertEqual((shc, qcc), ([], []))
                self.assertEqual(ev["preflight"]["reason"], reason)
                self.assertEqual(ev["cleanup"], {"armed": False, "docker_calls": 0})
                self.assertEqual((ev["outcome"], ev["scope"]), ("fail", I.SCOPE))
                self.assertNotIn("FOREIGNID", __import__("json").dumps(ev))
        T = self.mkcls(I, "BAD id")
        calls = []
        refused, shc, qcc, ev = self.drive_setup(I, T, lambda *a: calls.append(a) or [])
        self.assertTrue(refused)
        self.assertEqual((calls, shc, qcc), ([], [], []))
        self.assertEqual(ev["preflight"]["reason"], "invalid_run_id")

    def test_clear_preflight_arms_this_class_only_and_records_diagnostic_hash(self):
        I = self.rt()
        T = self.mkcls(I, "inetd-clear-abcdef12")
        refused, shc, qcc, ev = self.drive_setup(I, T, lambda *a: [])
        self.assertFalse(refused)
        self.assertIs(T.CLEANUP_ARMED, True)
        self.assertIs(I.InetdRuntime.CLEANUP_ARMED, False)
        self.assertIs(I.L.LimitsRuntime.CLEANUP_ARMED, False)
        self.assertEqual(ev["preflight"]["ok"], True)
        self.assertEqual(ev["diagnostic"]["inetd_runtime_sha256"], I.F.sha(I.__file__))
        self.assertEqual(ev["containers_left"] if "containers_left" in ev else ev["cleanup"]["containers_left"], [])
        self.assertEqual(ev["scope"], I.SCOPE)

    def test_patch_hook_records_hashes_and_refuses_drift(self):
        I = self.rt()
        T = self.mkcls(I, "inetd-hook-abcdef12")
        d = self.ctx(I)
        T._patch_context(d)
        self.assertTrue(T.ev["context"]["ok"])
        self.assertEqual(set(T.ev["broker"]), {"original_sha256", "instrumented_sha256"})
        self.assertNotEqual(T.ev["broker"]["original_sha256"], T.ev["broker"]["instrumented_sha256"])
        self.assertEqual(T.ev["broker"]["original_sha256"], I.F.sha(os.path.join(I.JB, "hoss_broker.py")))
        T2 = self.mkcls(I, "inetd-hook-abcdef13")
        d2 = self.ctx(I)
        os.unlink(os.path.join(d2, "hoss_front_client.py"))
        with self.assertRaises(I.PatchError):
            T2._patch_context(d2)
        self.assertEqual(T2.ev["context"], {"ok": False, "reason": "context_file_set"})

    # ---- the compatibility case itself, driven with fakes (no Docker/SSH) -----------------------------------------------------------------
    def drive_case(self, I, recs, second, started=("running A", "running A"), settle=0, diag=None, ws=None):
        import subprocess as sp
        from unittest import mock
        T = type("T", (I.InetdRuntime,), {})
        T.ev = {}
        inst = T("test_inetd_compatibility")
        inst._diag_blob = lambda: diag                    # never Docker: the observation file is supplied (None = absent)
        inst._ws_blob = lambda: ws                        # likewise the worker-status observation (None = absent)
        state = list(recs)
        starts = list(started)
        inst._started_at = lambda: starts.pop(0) if len(starts) > 1 else starts[0]
        inst._events = lambda: I.parse_events(("\n".join(state) + "\n").encode() if state else b"")

        def ssh(n, cmd=None, **kw):
            self.assertEqual((n, cmd), (1, "id -un"))
            rc, out, err, add = second
            state.extend(add)
            return sp.CompletedProcess([], rc, out, err)
        inst.ssh = ssh
        with mock.patch.object(I, "SETTLE", settle), mock.patch.object(I.time, "sleep", lambda *_: None):
            try:
                inst.test_inetd_compatibility()
                return T, None
            except AssertionError as e:
                return T, str(e)

    def test_case_success_and_sanitized_failure_categories(self):
        I = self.rt()
        s1, r1 = self.rec("starter", 1, 1), self.rec("released", 1, 0)
        s2, r2 = self.rec("starter", 2, 1), self.rec("released", 2, 0)
        T, err = self.drive_case(I, [s1, r1], (0, b"op1\n", b"", [s2, r2]))
        self.assertIsNone(err)
        self.assertEqual(T.ev["inetd"], {"ok": True, "sessions": {"readiness": "op2", "second": "op1"}, "cycles": 2,
                                         "reservation_held_at_starter": True, "clean_release_and_collection": True, "restart": False,
                                         "diag": {"status": "absent"}})
        fails = {
            "no_release_after_readiness": ([s1], (0, b"op1\n", b"", [s2, r2]), ("running A", "running A")),
            "second_refused_busy": ([s1, r1], (255, b"", b"hoss-front: refused (busy)\n", []), ("running A", "running A")),
            "second_unexpected_output": ([s1, r1], (0, b"root\n", b"", [s2, r2]), ("running A", "running A")),
            "no_release_after_second": ([s1, r1], (0, b"op1\n", b"", [s2]), ("running A", "running A")),
            "front_restarted": ([s1, r1], (0, b"op1\n", b"", [s2, r2]), ("running A", "running B")),
            "front_not_running": ([s1, r1], (0, b"op1\n", b"", [s2, r2]), (None,)),
            "starter_without_reservation_held": ([self.rec("starter", 1, 0), r1], (0, b"op1\n", b"", [s2, r2]), ("running A",)),
            "release_not_clean": ([s1, self.rec("released", 1, 1)], (0, b"op1\n", b"", [s2, r2]), ("running A",)),
        }
        for code, (recs, second, started) in fails.items():
            with self.subTest(code):
                T, err = self.drive_case(I, recs, second, started=started)
                self.assertIsNotNone(err)
                self.assertEqual(T.ev["inetd"], {"ok": False, "reason": code, "diag": {"status": "absent"}})
                self.assertNotIn("secret", err)

    # ---- diagnostic observation of the instrumented copy -----------------------------------------------------------------------------------
    @staticmethod
    def drec(n=1, tag="poll", held=1, pending=0, rmap=1, **kw):
        import json
        d = {"v": 1, "event": "diag", "n": n, "tag": tag, "held": held, "pending": pending, "rmap": rmap,
             "pl": 1, "rd": 0, "drop": 0, "tr": 0, "trc": 0, "eof": 0, "ex": "none", "lost": 0, "pz": "none", "sx": "none", "fc": 0, "ro": 0, "qz": 0, "ra": 0, "oc": 0, "oz": 0}
        d.update(kw)
        return json.dumps(d, separators=(",", ":"))   # the emitter's COMPACT wire encoding (default spaces would add ~45 bytes per record)

    @staticmethod
    def mut(line, old, new):
        """Whitespace-sensitive mutation of a compact wire line that is guaranteed to change it (never a silent no-op)."""
        assert old in line, old
        out = line.replace(old, new)
        assert out != line
        return out

    def dblob(self, *lines):
        return ("".join(l + "\n" for l in lines)).encode()

    LIVE_CALL = "_o[1].is_live(_o[2])"

    def assertNoPrivateLive(self, s):
        """The one required public call occurs exactly once; with exactly that expression removed no '_live' may remain."""
        self.assertEqual(s.count(self.LIVE_CALL), 1, "the public is_live call must occur exactly once")
        self.assertNotIn("_live", s.replace(self.LIVE_CALL, ""), "private _live access or other use")

    def test_live_check_allows_only_the_single_public_call(self):
        ok = "x = 1\nif " + self.LIVE_CALL + ":\n    pass\n"
        self.assertNoPrivateLive(ok)
        for label, bad in (("private access", ok + "y = table._live\n"),
                           ("duplicate call", ok + "z = " + self.LIVE_CALL + "\n"),
                           ("missing call", "x = 1\n"),
                           ("private on same line", ok + "w = _o[1]._live(_o[2])\n")):
            with self.subTest(label):
                with self.assertRaises(AssertionError):
                    self.assertNoPrivateLive(bad)

    def test_diag_wrappers_observe_only_and_call_the_originals(self):
        I = self.rt()
        s = I.AUX_REPLACEMENT
        for orig_call in ("_re0(res)", "_tr0(res, source, report)", "_eof0(res, source)", "_ex0(res, supervisor, status)",
                          "_lost0(res, supervisor)", "_inner(res, conn, report)", "_poll0(timeout)"):
            self.assertIn("return " + orig_call if not orig_call.startswith("_poll0") else orig_call, s, orig_call)
        # nothing in the observation may signal, wait, reap, release, retry or sleep
        for forbidden in ("waitpid", "os.kill", "killpg", "_reap(", "_report_drop", "_try_free", "time.sleep", "settimeout", "setblocking",
                          "table.reserve(", "poisoned ="):
            self.assertNotIn(forbidden, s, forbidden)
        self.assertNoPrivateLive(s)
        # the release/reap code of the production broker is the same bytes in the instrumented copy (only the three guarded edits differ)
        new = I.instrumented_broker_text()
        self.assertEqual(new.count("def _try_free"), 1)
        self.assertEqual(new.count("def _reap_owned"), 1)
        compile(new, "hoss_broker.py", "exec")

    def test_every_category_is_reachable_from_a_fixed_record(self):
        I = self.rt()
        P = lambda **k: I.parse_diag_record(self.drec(**k))
        cases = {
            "clean_release": P(held=0, ex="zero", tr=1, trc=1, drop=1, rd=1, rmap=0),
            "released_without_full_evidence": P(held=0, ex="zero", rmap=0),
            "start_ambiguous": P(pz="ambiguous_start"),
            "report_failed": P(ex="zero", tr=1, trc=0, pz="bad_report", rd=1, drop=1),
            "abnormal_exit": P(ex="nonzero", rd=1),
            "collection_outstanding": P(pending=1),
            "held_no_supervisor_evidence": P(pending=0),
            "event_reads_missing": P(ex="zero", rd=0, rmap=1),
            "report_stream_open": P(ex="zero", rd=1, drop=0, rmap=1),
            "report_missing": P(ex="zero", rd=1, drop=1, rmap=0),
        }
        self.assertEqual(sorted(cases), sorted(I.DIAG_CATEGORIES))
        for want, rec in cases.items():
            with self.subTest(want):
                self.assertEqual(I.categorize(rec), want)
        self.assertEqual(I.categorize(P(ex="signaled")), "abnormal_exit")
        self.assertEqual(I.categorize(P(ex="zero", lost=1, rd=1)), "abnormal_exit")
        self.assertEqual(I.categorize(P(pz="status_lost")), "abnormal_exit")
        self.assertEqual(I.categorize(P(pz="eof_no_report", eof=1)), "report_failed")

    def test_summary_is_bounded_sanitized_and_per_connection(self):
        I = self.rt()
        blob = self.dblob(self.drec(1, "started"), self.drec(1, "exit", ex="zero", rd=1), self.drec(1, "terminal_report", held=0, ex="zero",
                          tr=1, trc=1, drop=1, rd=1, rmap=0), self.drec(2, "started"), self.drec(2, "exit", ex="zero", rd=0))
        s = I.diag_summary(blob)
        self.assertEqual(s["status"], "ok")
        self.assertEqual([(c["n"], c["category"]) for c in s["connections"]], [(1, "clean_release"), (2, "event_reads_missing")])
        for c in s["connections"]:
            self.assertEqual(set(c), {"n", "category", "held", "pending", "rmap", "ex", "pz", "pl", "rd", "drop", "tr", "trc", "eof", "lost", "sx", "fc", "ro", "qz", "ra", "oc", "oz", "worker"})
            self.assertTrue(all(type(c[k]) is bool for k in I.DIAG_BOOLS))
        many = self.dblob(*[self.drec(n, "started") for n in range(1, 13)])
        s = I.diag_summary(many)
        self.assertEqual((len(s["connections"]), s["truncated"]), (I.MAX_DIAG_CONNECTIONS, True))
        self.assertLess(len(repr(s)), 4000)

    def test_absent_empty_and_malformed_diag_are_fixed_statuses(self):
        I = self.rt()
        self.assertEqual(I.diag_summary(None), {"status": "absent"})
        self.assertEqual(I.diag_summary(b""), {"status": "empty"})
        good = self.drec(1, "started")
        bad = {
            "diag_truncated": good.encode(),
            "diag_malformed": b"\xff\xfe\n",
            "diag_record_malformed": b"not json\n",
            "diag_record_schema": (self.mut(good, '"pz":"none"', '"pz":"secret-looking"') + "\n").encode(),
            "diag_record_version": (self.mut(good, '"v":1', '"v":2') + "\n").encode(),
            "diag_record_too_large": (good + " " * 300 + "\n").encode(),
            "diag_too_large": b"x" * (I.MAX_DIAG_BLOB + 1),
            "diag_too_many_records": (good + "\n").encode() * (I.MAX_DIAG_RECORDS + 1),
        }
        for code, blob in bad.items():
            with self.subTest(code):
                s = I.diag_summary(blob)
                self.assertEqual(s, {"status": "refused", "reason": code})
        for line in ('{"v":1,"event":"diag"}', '[1]', self.mut(good, '"pl":1', '"pl":true'), self.mut(good, '"pl":1', '"pl":2'),
                     self.mut(good, '"tag":"started"', '"tag":"other"'), self.mut(good, '"n":1', '"n":-1'), good[:-1] + ',"extra":1}',
                     self.mut(good, '"n":1', '"n":1,"n":2')):
            with self.subTest(line):
                self.assertEqual(I.diag_summary((line + "\n").encode())["status"], "refused")

    def test_failed_case_keeps_the_sanitized_observation_in_evidence(self):
        I = self.rt()
        s1 = self.rec("starter", 1, 1)
        blob = self.dblob(self.drec(1, "started"), self.drec(1, "exit", ex="zero", rd=1, drop=1, rmap=0))
        T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", []), diag=blob)
        self.assertIsNotNone(err)
        ev = T.ev["inetd"]
        self.assertEqual((ev["ok"], ev["reason"]), (False, "no_release_after_readiness"))
        self.assertEqual(ev["diag"]["status"], "ok")
        self.assertEqual(ev["diag"]["connections"][0]["category"], "report_missing")
        import json
        self.assertNotIn("secret", json.dumps(ev))
        # malformed observation: fixed refusal, the failure itself is unchanged
        T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", []), diag=b"garbage\n")
        self.assertEqual(T.ev["inetd"], {"ok": False, "reason": "no_release_after_readiness",
                                          "diag": {"status": "refused", "reason": "diag_record_malformed"}})

    def test_clean_control_records_clean_release_and_succeeds(self):
        I = self.rt()
        s1, r1 = self.rec("starter", 1, 1), self.rec("released", 1, 0)
        s2, r2 = self.rec("starter", 2, 1), self.rec("released", 2, 0)
        clean = dict(held=0, ex="zero", tr=1, trc=1, drop=1, rd=1, rmap=0)
        blob = self.dblob(self.drec(1, "terminal_report", **clean), self.drec(2, "terminal_report", **clean))
        T, err = self.drive_case(I, [s1, r1], (0, b"op1\n", b"", [s2, r2]), diag=blob)
        self.assertIsNone(err)
        self.assertIs(T.ev["inetd"]["ok"], True)
        self.assertEqual([c["category"] for c in T.ev["inetd"]["diag"]["connections"]], ["clean_release", "clean_release"])

    def test_unexpected_exception_still_attaches_the_observation(self):
        I = self.rt()
        T = type("T", (I.InetdRuntime,), {})
        T.ev = {}
        inst = T("test_inetd_compatibility")
        inst._diag_blob = lambda: self.dblob(self.drec(1, "started"))
        inst._ws_blob = lambda: None
        inst._started_at = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
        with self.assertRaises(RuntimeError):
            inst.test_inetd_compatibility()
        self.assertEqual(T.ev["inetd"]["reason"], "not_completed")
        self.assertEqual(T.ev["inetd"]["diag"]["connections"][0]["category"], "held_no_supervisor_evidence")
        inst._diag_blob = lambda: (_ for _ in ()).throw(OSError("x"))
        self.assertEqual(inst._diag(), {"status": "collect_error"})

    # ---- sanitized front-log lifecycle summary (Docker-free; synthetic inputs only) ---------------------------------------------------------
    SECRETISH = ("SECRETKEY", "10.9.8.7", "op2", "ssh-ed25519 AAAAKEY", "id -un", "SHA256:abcdef")

    def assertSanitized(self, s):
        import json
        blob = json.dumps(s)
        for x in self.SECRETISH:
            self.assertNotIn(x, blob)
        for k, v in s.items():
            self.assertIsInstance(v, (str, int, bool))
            if isinstance(v, str):
                self.assertIn(v, ("ok", "unavailable", "empty", "unrecognized", "collect_error", "none", "some", "many"))

    def test_log_summary_normal_session(self):
        I = self.rt()
        log = (b"Accepted publickey for op2 from 10.9.8.7 port 4242 ssh2: ED25519 SHA256:abcdef\n"
               b"Received disconnect from 10.9.8.7 port 4242:11: disconnected by user\n"
               b"Disconnected from user op2 10.9.8.7 port 4242\n")
        s = I.log_summary(log)
        self.assertEqual((s["status"], s["auth_accepted"], s["disconnect"], s["error_seen"], s["fatal_seen"], s["session_start"]),
                         ("ok", 1, 2, 0, 0, 0))
        self.assertIs(s["truncated"], False)
        self.assertEqual(s["noise"], "none")
        self.assertSanitized(s)

    def test_log_summary_error_and_fatal_and_noise(self):
        I = self.rt()
        log = (b"random SECRETKEY noise line\nsshd: error: kex_exchange_identification: read: Connection reset\n"
               b"fatal: no matching host key SECRETKEY\nsession closed for user op2\n")
        s = I.log_summary(log)
        self.assertEqual((s["error_seen"], s["fatal_seen"], s["session_close"], s["noise"]), (1, 1, 1, "some"))
        self.assertSanitized(s)

    def test_log_summary_unavailable_empty_unrecognized_malformed(self):
        I = self.rt()
        self.assertEqual(I.log_summary(None), {"status": "unavailable"})
        self.assertEqual(I.log_summary(b"\n  \n"), {"status": "empty", "truncated": False})
        u = I.log_summary(b"totally SECRETKEY unknown 10.9.8.7\n" * 3)
        self.assertEqual((u["status"], u["noise"], u["auth_accepted"]), ("unrecognized", "some", 0))
        self.assertSanitized(u)
        for bad in ("text-not-bytes", 42, ["x"]):
            self.assertEqual(I.log_summary(bad), {"status": "collect_error"})
        b = I.log_summary(b"\xff\xfe\x00Accepted publickey for \xff\n")      # invalid utf-8 still parses; nothing echoed
        self.assertEqual(b["auth_accepted"], 1)
        self.assertSanitized(b)

    def test_log_summary_truncation_and_caps(self):
        I = self.rt()
        big = b"Accepted publickey for x from y\n" * (I.LOG_TAIL_LINES + 5)
        s = I.log_summary(big)
        self.assertIs(s["truncated"], True)
        self.assertEqual(s["auth_accepted"], I.LOG_COUNT_CAP)
        huge = b"x" * (I.LOG_MAX_BYTES + 100) + b"\nfatal: z\n"
        h = I.log_summary(huge)
        self.assertIs(h["truncated"], True)
        self.assertEqual(h["fatal_seen"], 1)                                 # the newest bytes are the ones kept
        many = I.log_summary(b"noise\n" * 50 + b"Accepted key for a\n")
        self.assertEqual(many["noise"], "many")

    def test_front_log_collection_error_is_fixed_and_never_changes_outcome(self):
        I = self.rt()
        T = type("T", (I.InetdRuntime,), {})
        T.ev = {}
        inst = T("test_inetd_compatibility")
        inst._log_blob = lambda: (_ for _ in ()).throw(OSError("SECRETKEY /var/run/x"))
        self.assertEqual(inst._log(), {"status": "collect_error"})
        inst._log_blob = lambda: b"Accepted publickey for op2 from 10.9.8.7\n"
        self.assertEqual(inst._log()["auth_accepted"], 1)
        # failing path: receipt keeps the existing inetd shape, adds the sibling summary, and still fails with the same fixed text
        inst._diag_blob = lambda: None
        inst._ws_blob = lambda: None
        inst._started_at = lambda: None
        with self.assertRaises(AssertionError):
            inst.test_inetd_compatibility()
        self.assertEqual(T.ev["inetd"], {"ok": False, "reason": "front_not_running", "diag": {"status": "absent"}})
        self.assertEqual(T.ev["front_log"]["status"], "ok")
        self.assertSanitized(T.ev["front_log"])

    def test_front_log_collected_even_after_successful_readiness_failure(self):
        I = self.rt()
        T = type("T", (I.InetdRuntime,), {})
        T.ev = {}
        inst = T("test_inetd_compatibility")
        inst._log_blob = lambda: b"Disconnected from user op2 10.9.8.7 port 1\n"
        inst._diag_blob = lambda: None
        inst._ws_blob = lambda: None
        inst._started_at = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
        with self.assertRaises(RuntimeError):
            inst.test_inetd_compatibility()
        self.assertEqual(T.ev["front_log"]["disconnect"], 1)

    # ---- ordered front-log summary (same blob, temporal evidence only; synthetic inputs) ------------------------------------------------------
    ACC = b"Accepted publickey for op2 from 10.9.8.7 port 4242 ssh2: ED25519 SHA256:abcdef\n"
    RECV = b"Received disconnect from 10.9.8.7 port 4242:11: disconnected by user\n"
    DISC = b"Disconnected from user op2 10.9.8.7 port 4242\n"
    CLOSED = b"Connection closed by 10.9.8.7 port 4242\n"
    RESET = b"Connection reset by 10.9.8.7 port 4242\n"
    SCLOSE = b"pam_unix(sshd:session): session closed for user op2\n"
    SSTART = b"Starting session: shell on pts/0 for op2 from 10.9.8.7 port 4242\n"

    def assertOrderSanitized(self, o):
        import json
        blob = json.dumps(o)
        for x in self.SECRETISH + ("4242", "disconnected by user", "ED25519"):
            self.assertNotIn(x, blob)
        allowed = set(self.rt().ORDER_KINDS) | {k + "_pre" for k in self.rt().DISC_KINDS}
        for t in o.get("seq", []):
            self.assertIn(t, allowed)

    def test_order_recv_disc_pair_after_close(self):
        I = self.rt()
        o = I.log_order(b"noise earlier SECRETKEY\n" + self.ACC + self.SSTART + self.SCLOSE + self.RECV + self.DISC)
        self.assertEqual((o["status"], o["sessions"], o["pattern"], o["close_first"], o["fault"]), ("ok", "single", "recv_disc_pair", "yes", "none"))
        self.assertEqual(o["seq"], ["accepted", "sstart", "sclose", "recv", "disc"])
        self.assertEqual(o["before_auth"], 0)                       # unmatched noise is not a token
        self.assertOrderSanitized(o)

    def test_order_pair_without_observed_close_and_earlier_events_bucketed(self):
        I = self.rt()
        o = I.log_order(self.RESET + self.DISC + self.ACC + self.RECV + self.DISC)
        self.assertEqual((o["pattern"], o["close_first"], o["before_auth"], o["seq"]), ("recv_disc_pair", "not_observed", 2, ["accepted", "recv", "disc"]))
        self.assertOrderSanitized(o)

    def test_order_reset_and_early_disconnect_and_close_ordering(self):
        I = self.rt()
        o = I.log_order(self.ACC + self.RESET)
        self.assertEqual((o["pattern"], o["seq"]), ("single_reset", ["accepted", "reset"]))
        o = I.log_order(self.ACC + self.SSTART + self.RECV + self.SCLOSE + self.DISC)
        self.assertEqual((o["pattern"], o["close_first"]), ("recv_disc_pair", "no"))
        o = I.log_order(self.ACC + self.CLOSED)
        self.assertEqual(o["pattern"], "single_closed")
        o = I.log_order(self.ACC + self.RECV + self.RESET)
        self.assertEqual(o["pattern"], "reset_involved")
        o = I.log_order(self.ACC + self.DISC + self.RECV)
        self.assertEqual(o["pattern"], "other")
        o = I.log_order(self.ACC)
        self.assertEqual(o["pattern"], "none")

    def test_order_preauth_and_authenticating_close_are_distinct(self):
        I = self.rt()
        o = I.log_order(b"Disconnected from authenticating user op2 10.9.8.7 port 1 [preauth]\n"
                        b"Connection closed by authenticating user op2 10.9.8.7 port 2 [preauth]\n" + self.ACC + self.RECV)
        self.assertEqual(o["preauth_disconnects"], 1)
        self.assertEqual(o["before_auth"], 2)
        self.assertEqual(o["pattern"], "single_recv")

    def test_order_ambiguous_multiple_sessions_missing_truncated_error(self):
        I = self.rt()
        m = I.log_order(self.ACC + self.RECV + self.DISC + self.ACC + self.RECV + self.DISC)
        self.assertEqual((m["sessions"], m["pattern"], m["before_auth"]), ("multiple", "other", 0))
        self.assertEqual(I.log_order(self.RECV + self.DISC)["sessions"], "none")
        self.assertEqual(I.log_order(self.ACC + self.SSTART + self.SSTART)["sessions"], "multiple")
        self.assertEqual(I.log_order(None), {"status": "unavailable"})
        self.assertEqual(I.log_order("text"), {"status": "collect_error"})
        self.assertEqual(I.log_order(b"\n \n"), {"status": "no_markers", "truncated": False})
        self.assertEqual(I.log_order(b"unknown SECRETKEY\n")["status"], "no_markers")
        big = b"Accepted publickey for x from y\n" + b"Disconnected from a\n" * (I.LOG_TAIL_LINES + 5)
        t = I.log_order(big)
        self.assertIs(t["truncated"], True)
        self.assertLessEqual(len(t["seq"]), I.ORDER_MAX)
        self.assertEqual(I.log_order(self.ACC + b"sshd: error: kex x\n" + self.RECV)["fault"], "error")
        self.assertEqual(I.log_order(self.ACC + b"fatal: y\nerror: z\n")["fault"], "both")
        self.assertEqual(I.log_order(self.ACC + b"fatal: y\n")["fault"], "fatal")
        n = I.log_order(b"\xff\xfe\x00" + self.ACC + self.RECV)
        self.assertEqual(n["pattern"], "single_recv")
        self.assertOrderSanitized(n)

    def test_order_seq_is_bounded(self):
        I = self.rt()
        o = I.log_order(self.ACC + self.DISC * 30)
        self.assertEqual(len(o["seq"]), I.ORDER_MAX)
        self.assertIs(o["seq_truncated"], True)
        o = I.log_order(self.RESET * 40)
        self.assertLessEqual(len(o["seq"]), I.ORDER_MAX)

    def test_order_seq_truncation_flag_without_single_auth(self):
        I = self.rt()
        n = I.ORDER_MAX
        o = I.log_order(self.RESET * (n + 1))                       # 13 resets alone: newest 12 kept, clipping flagged
        self.assertEqual((len(o["seq"]), o["seq_truncated"], o["before_auth"]), (n, True, 0))
        o = I.log_order(self.ACC * 2 + self.RESET * n)              # two accepted + 12 resets = 14 tokens
        self.assertEqual((o["sessions"], len(o["seq"]), o["seq_truncated"], o["before_auth"]), ("multiple", n, True, 0))
        o = I.log_order(self.RESET * n)                             # exact boundary: nothing clipped
        self.assertEqual((len(o["seq"]), o["seq_truncated"]), (n, False))
        o = I.log_order(self.ACC + self.RESET * (n - 1))            # single auth, exactly ORDER_MAX tokens from accepted
        self.assertEqual((len(o["seq"]), o["seq_truncated"]), (n, False))
        o = I.log_order(self.ACC + self.RESET * n)                  # one over
        self.assertEqual((len(o["seq"]), o["seq_truncated"]), (n, True))

    def test_order_close_first_needs_both_markers(self):
        I = self.rt()
        o = I.log_order(self.ACC + self.SSTART + self.SCLOSE)       # close but no disconnect marker after it
        self.assertEqual((o["pattern"], o["close_first"]), ("none", "not_observed"))
        o = I.log_order(self.ACC + self.SSTART + self.RECV + self.DISC)   # disconnect but no close marker
        self.assertEqual(o["close_first"], "not_observed")
        o = I.log_order(self.SCLOSE + self.ACC + self.RECV + self.DISC)   # close only BEFORE auth does not count
        self.assertEqual(o["close_first"], "not_observed")
        o = I.log_order(self.ACC + self.RECV + self.DISC + self.SCLOSE)   # both observed, disconnect first
        self.assertEqual(o["close_first"], "no")
        o = I.log_order(self.ACC + self.SCLOSE + self.RECV + self.DISC)
        self.assertEqual(o["close_first"], "yes")

    def test_failure_receipt_wiring_uses_one_read_and_keeps_existing_evidence(self):
        from unittest import mock
        I = self.rt()
        reads = []
        blob = self.ACC + self.RECV + self.DISC
        s1, s2 = self.rec("starter", 1, 1), self.rec("starter", 2, 1)
        with mock.patch.object(I.InetdRuntime, "_log_blob", lambda self_: reads.append(1) or blob):
            T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", [s2]), started=("running A", "running A"))
        self.assertIsNotNone(err)
        self.assertEqual(T.ev["inetd"]["reason"], "no_release_after_readiness")
        self.assertEqual(len(reads), 1)                                              # the SAME single bounded read feeds both summaries
        self.assertEqual((T.ev["front_log"]["auth_accepted"], T.ev["front_log"]["disconnect"]), (1, 2))
        self.assertEqual(T.ev["front_log_order"]["pattern"], "recv_disc_pair")
        self.assertOrderSanitized(T.ev["front_log_order"])
        self.assertNotIn("10.9.8.7", repr(T.ev))

    def test_order_collection_errors_and_unavailable_do_not_change_outcome(self):
        I = self.rt()
        T = type("T", (I.InetdRuntime,), {})
        T.ev = {}
        inst = T("test_inetd_compatibility")
        inst._log_blob = lambda: (_ for _ in ()).throw(OSError("SECRETKEY"))
        self.assertEqual(inst._log_both(), ({"status": "collect_error"}, {"status": "collect_error"}))
        inst._log_blob = lambda: None
        self.assertEqual(inst._log_both(), ({"status": "unavailable"}, {"status": "unavailable"}))
        inst._diag_blob = lambda: None
        inst._ws_blob = lambda: None
        inst._started_at = lambda: None
        with self.assertRaises(AssertionError):
            inst.test_inetd_compatibility()
        self.assertEqual(T.ev["front_log_order"], {"status": "unavailable"})
        self.assertEqual(T.ev["inetd"]["reason"], "front_not_running")

    # ---- bounded_log_tail: offline synthetic children only (no docker, no live probe) ----------------------------------------------------
    def child(self, code):
        import sys
        return [sys.executable, "-I", "-c", code]

    def test_bounded_tail_oversized_single_line_keeps_newest_with_sentinel(self):
        I = self.rt()
        b = I.bounded_log_tail(self.child("import sys; sys.stdout.write('x' * 300000 + 'NEWEST\\n')"))
        self.assertEqual(len(b), I.LOG_MAX_BYTES + 1)                        # newest 65536 + 1 sentinel byte
        self.assertTrue(b.endswith(b"NEWEST\n"))
        self.assertIs(I.log_summary(b)["truncated"], True)

    def test_bounded_tail_merges_both_streams_and_small_output_is_whole(self):
        I = self.rt()
        b = I.bounded_log_tail(self.child("import sys; print('out'); sys.stdout.flush(); print('err', file=sys.stderr)"))
        self.assertEqual(sorted(b.split()), [b"err", b"out"])
        self.assertLessEqual(len(b), I.LOG_MAX_BYTES)
        self.assertEqual(I.bounded_log_tail(self.child("pass")), b"")

    def test_bounded_tail_failures_are_none(self):
        I = self.rt()
        self.assertIsNone(I.bounded_log_tail(self.child("print('x'); raise SystemExit(3)")))
        self.assertIsNone(I.bounded_log_tail(["/nonexistent/hoss-no-such-binary"]))

    def test_bounded_tail_silent_busy_and_post_eof_hang_hit_the_total_deadline(self):
        import time as _t
        I = self.rt()
        cases = ("import time; time.sleep(60)",
                 "import sys\nwhile True: sys.stdout.write('y' * 4096); sys.stdout.flush()",
                 "import os, time; os.close(1); os.close(2); time.sleep(60)")   # EOF reached, process never exits
        for code in cases:
            with self.subTest(code=code[:30]):
                t0 = _t.monotonic()
                self.assertIsNone(I.bounded_log_tail(self.child(code), deadline=2.0))
                self.assertLess(_t.monotonic() - t0, 12)

    def test_bounded_tail_kills_and_reaps_and_survives_stream_failure(self):
        import types
        from unittest import mock
        I = self.rt()
        made = []
        real = I.subprocess.Popen

        def spy(*a, **k):
            p = real(*a, **k)
            made.append(p)
            return p
        bad = mock.Mock(side_effect=OSError("SECRETKEY /var/run/x"))
        with mock.patch.object(I.subprocess, "Popen", spy):
            self.assertIsNone(I.bounded_log_tail(self.child("import time; time.sleep(60)"), deadline=1.0))
            # Patch only the module's `os` name with a namespace whose read() fails, and only around the second call, so
            # subprocess's own startup (which uses the real os) is untouched. The child emits output so the collector read really fires.
            with mock.patch.object(I, "os", types.SimpleNamespace(read=bad)):
                self.assertIsNone(I.bounded_log_tail(self.child("import time; print(1, flush=True); time.sleep(10)"), deadline=5.0))
        bad.assert_called_once()
        self.assertEqual(len(made), 2)
        for p in made:
            self.assertIsNotNone(p.returncode)                               # reaped, not left running
            self.assertTrue(p.stdout.closed)

    def test_log_blob_uses_bounded_tail_and_outcome_and_redaction_unchanged(self):
        from unittest import mock
        I = self.rt()
        T = type("T", (I.InetdRuntime,), {})
        T.ev, T.front = {}, "front-x"
        inst = T("test_inetd_compatibility")
        seen = []
        with mock.patch.object(I, "bounded_log_tail", lambda argv: seen.append(argv) or None):
            self.assertIsNone(inst._log_blob())
            self.assertEqual(inst._log(), {"status": "unavailable"})
        self.assertEqual(seen[0], ["docker", "logs", "--tail", str(I.LOG_TAIL_LINES), "front-x"])
        inst._diag_blob = lambda: None
        inst._ws_blob = lambda: None
        inst._started_at = lambda: None
        with mock.patch.object(I, "bounded_log_tail", lambda argv: None):
            with self.assertRaises(AssertionError):
                inst.test_inetd_compatibility()
        self.assertEqual(T.ev["inetd"]["reason"], "front_not_running")
        self.assertEqual(T.ev["front_log"], {"status": "unavailable"})
        self.assertNotIn("front-x", repr(T.ev))

    # ---- direct-worker wait-status observation (fourth guarded edit; Docker-free, no real child) -----------------------------------------------
    @staticmethod
    def wrec(n=1, bin="one", **kw):
        import json
        d = {"v": 1, "event": "ws", "n": n, "bin": bin}
        d.update(kw)
        return json.dumps(d)

    def test_ws_anchor_is_exact_single_and_the_block_is_observation_only(self):
        I = self.rt()
        with open(os.path.join(I.JB, "hoss_broker.py"), encoding="utf-8") as fh:
            orig = fh.read()
        self.assertEqual(orig.count(I.ANCHOR_WS), 1)
        new = I.instrumented_broker_text()
        self.assertEqual(new.count(I.ANCHOR_WS), 1)                           # the original check is kept verbatim, exactly once
        self.assertEqual(new.count(I.WS_REPLACEMENT), 1)
        i = new.index(I.WS_REPLACEMENT)
        self.assertTrue(new.index("def _collect_and_report") < i < new.index("def _supervise"))
        self.assertTrue(new[i + len(I.WS_REPLACEMENT) - len(I.ANCHOR_WS):].startswith(I.ANCHOR_WS))
        block = I.WS_REPLACEMENT[:-len(I.ANCHOR_WS)]
        for forbidden in ("waitpid", "os.kill", "killpg", "sleep", "return", "raise", "wstatus =", "end =", "write(rfd)", "close(rfd)", "global "):
            self.assertNotIn(forbidden, block, forbidden)
        self.assertEqual(block.count("os.open("), 1)
        self.assertIn("O_NOFOLLOW", block)
        self.assertIn("0o600", block)
        self.assertIn("except Exception:", block)
        # the supervisor-exit meaning uses the production constants, and the connection key is set by the wrapped starter only
        for name in ("SUP_OK", "SUP_WORKER_FAILED", "SUP_WORKER_SIGNALED", "SUP_REPORT"):
            self.assertIn(name, I.AUX_REPLACEMENT)
            self.assertIn("\n" + name + " = ", new)
        self.assertEqual(I.AUX_REPLACEMENT.count("_DG_N"), 1)

    def _ws_env(self, path_override=None):
        """Instrumented copy (evidence path re-pointed to a temp file, test copy only) and the production module, both loaded."""
        import importlib.util
        I = self.rt()
        d = tempfile.mkdtemp(prefix="hossjb-inetd-ws-")
        self.addCleanup(shutil.rmtree, d, True)
        wsf = path_override or os.path.join(d, "ws")
        text = I.instrumented_broker_text()
        self.assertEqual(text.count(repr(I.WS_PATH)), 1)
        text = text.replace(repr(I.WS_PATH), repr(wsf))
        p = os.path.join(d, "inst_ws.py")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)

        def load(name, path):
            spec = importlib.util.spec_from_file_location(name, path)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m
        return I, wsf, load("inetd_ws_inst", p), load("inetd_ws_prod", os.path.join(I.JB, "hoss_broker.py"))

    @staticmethod
    def collect(m, status, end=100.0, skip=False):
        seq = [] if skip else [(77, status)]

        def wp(pid, flags):
            if seq:
                return seq.pop(0)
            raise ChildProcessError
        return m._collect_and_report(77, 5, end, waitpid=wp, now=lambda: 0.0, sleep=lambda s: None, write=lambda fd: None, close=lambda fd: None)

    def test_ws_bins_every_status_and_never_changes_the_outcome(self):
        import signal
        I, wsf, inst, prod = self._ws_env()
        inst._DG_N = 3
        cases = [("zero", 0), ("one", 1 << 8), ("exit255", 255 << 8), ("other_nonzero", 7 << 8), ("sig_pipe", int(signal.SIGPIPE)),
                 ("sig_term", int(signal.SIGTERM)), ("sig_other", int(signal.SIGKILL)), ("sig_pipe", signal.SIGPIPE | 0x80),   # core-dump flag set
                 ("invalid", 0x137f)]                                                                                  # stopped, neither exited nor signaled
        self.assertEqual(sorted({b for b, _ in cases}), sorted(set(I.WS_BINS) - {"missing"}))
        for want, st in cases:
            with self.subTest(want=want, st=st):
                if os.path.exists(wsf):
                    os.unlink(wsf)
                got, ref = self.collect(inst, st), self.collect(prod, st)
                self.assertEqual(got, ref)                                    # identical return value to production
                if want == "zero":
                    self.assertEqual(got, prod.SUP_OK)
                else:
                    self.assertNotEqual(got, prod.SUP_OK)                    # a nonzero/signaled worker is never success
                with open(wsf, "rb") as fh:
                    blob = fh.read()
                self.assertEqual(I.parse_ws(blob), {3: want})
                self.assertEqual(len(blob.splitlines()), 1)
                self.assertNotIn(str(st).encode(), blob.replace(b'"n": 3', b""))   # the raw status number never appears
                self.assertEqual(oct(os.stat(wsf).st_mode & 0o777), "0o600")

    def test_ws_missing_invalid_and_early_returns(self):
        I, wsf, inst, prod = self._ws_env()
        # no direct status ever collected (terminal ECHILD only): production reports incomplete evidence; the record says "missing"
        self.assertEqual(self.collect(inst, None, skip=True), self.collect(prod, None, skip=True))
        self.assertEqual(I.parse_ws(open(wsf, "rb").read()), {0: "missing"})      # no starter ran: the default key is 0
        os.unlink(wsf)
        # a non-integer status: both raise the same way afterwards, the record says "invalid"
        with self.assertRaises(TypeError):
            self.collect(prod, "x")
        with self.assertRaises(TypeError):
            self.collect(inst, "x")
        self.assertEqual(I.parse_ws(open(wsf, "rb").read()), {0: "invalid"})
        os.unlink(wsf)
        # a deadline that has already passed returns BEFORE the observation point: no record at all
        self.assertEqual(self.collect(inst, 0, end=0.0), self.collect(prod, 0, end=0.0))
        self.assertFalse(os.path.exists(wsf))

    def test_ws_observation_failure_is_swallowed_and_changes_nothing(self):
        d = tempfile.mkdtemp(prefix="hossjb-inetd-wsdir-")
        self.addCleanup(shutil.rmtree, d, True)
        I, wsf, inst, prod = self._ws_env(path_override=d)                       # the evidence "file" is a directory: os.open fails
        for st in (0, 1 << 8, 13):
            self.assertEqual(self.collect(inst, st), self.collect(prod, st))
        self.assertEqual(os.listdir(d), [])

    def test_ws_parser_is_strict_and_summary_joins_by_connection(self):
        I = self.rt()
        self.assertEqual(I.parse_ws(b""), {})
        self.assertEqual(I.parse_ws((self.wrec(1, "one") + "\n" + self.wrec(2, "sig_pipe") + "\n").encode()), {1: "one", 2: "sig_pipe"})
        for b in I.WS_BINS:
            self.assertEqual(I.parse_ws((self.wrec(1, b) + "\n").encode()), {1: b})
        good = self.wrec(1, "one")
        bad = {
            "ws_truncated": good.encode(),
            "ws_malformed": b"\xff\xfe\n",
            "ws_record_malformed": b"not json\n",
            "ws_record_schema": (self.wrec(1, "256") + "\n").encode(),
            "ws_record_version": (good.replace('"v": 1', '"v": 2') + "\n").encode(),
            "ws_record_too_large": (good + " " * 200 + "\n").encode(),
            "ws_too_large": b"x" * (I.MAX_WS_BLOB + 1),
            "ws_too_many_records": "".join(self.wrec(i % 5 + 1) + "\n" for i in range(I.MAX_WS_RECORDS + 1)).encode(),
            "ws_duplicate_connection": (good + "\n" + self.wrec(1, "zero") + "\n").encode(),
        }
        for code, blob in bad.items():
            with self.subTest(code):
                with self.assertRaises(I.EvidenceError) as cm:
                    I.parse_ws(blob)
                self.assertEqual(str(cm.exception), code)
                self.assertEqual(I.ws_summary(blob), ({"status": "refused", "reason": code}, {}))
        for line in ('{"v": 1, "event": "ws", "n": 1}', '[1]', good[:-1] + ', "status": 256}', good.replace('"n": 1', '"n": true'),
                     good.replace('"n": 1', '"n": -1'), good.replace('"event": "ws"', '"event": "diag"'), good.replace('"n": 1', '"n": 1, "n": 2')):
            with self.subTest(line):
                self.assertEqual(I.ws_summary((line + "\n").encode())[0]["status"], "refused")
        with self.assertRaises(I.EvidenceError):
            I.parse_ws(None)
        self.assertEqual(I.ws_summary(None), ({"status": "absent"}, {}))
        self.assertEqual(I.ws_summary(b""), ({"status": "ok"}, {}))

    def test_summary_reports_worker_bin_and_supervisor_exit_without_inferring_a_cause(self):
        I = self.rt()
        held = dict(held=1, ex="nonzero", pz="abnormal_exit", sx="worker_failed", rd=1, tr=0, drop=1, rmap=0)
        blob = self.dblob(self.drec(1, "exit", **held))
        s = I.diag_summary(blob, (self.wrec(1, "one") + "\n").encode())
        c = s["connections"][0]
        self.assertEqual((c["category"], c["sx"], c["worker"], c["ex"], c["pz"]), ("abnormal_exit", "worker_failed", "one", "nonzero", "abnormal_exit"))
        self.assertEqual(s["worker_status"], {"status": "ok"})
        # a different bin on the same observed supervisor exit is reported as-is; the category does not depend on it
        for b in ("exit255", "other_nonzero", "sig_pipe", "sig_term", "sig_other"):
            s2 = I.diag_summary(blob, (self.wrec(1, b) + "\n").encode())
            self.assertEqual((s2["connections"][0]["worker"], s2["connections"][0]["category"]), (b, "abnormal_exit"))
        for sx in I.DIAG_SX:
            self.assertEqual(I.parse_diag_record(self.drec(1, "exit", sx=sx))["sx"], sx)
        with self.assertRaises(I.EvidenceError):
            I.parse_diag_record(self.drec(1, "exit", sx="10"))
        # record for another connection, absent, empty and refused observation -> fixed "no_record"/status, diag itself unaffected
        self.assertEqual(I.diag_summary(blob, (self.wrec(2, "zero") + "\n").encode())["connections"][0]["worker"], "no_record")
        for w, st in ((None, {"status": "absent"}), (b"", {"status": "ok"}), (b"garbage\n", {"status": "refused", "reason": "ws_record_malformed"})):
            s3 = I.diag_summary(blob, w)
            self.assertEqual((s3["connections"][0]["worker"], s3["worker_status"], s3["connections"][0]["category"]), ("no_record", st, "abnormal_exit"))
        self.assertEqual(I.diag_summary(blob)["worker_status"], {"status": "absent"})
        self.assertEqual(I.diag_summary(None, b"x"), {"status": "absent"})

    def test_failed_case_keeps_the_worker_bin_in_evidence_and_clean_control_stays_clean(self):
        I = self.rt()
        import json
        s1 = self.rec("starter", 1, 1)
        blob = self.dblob(self.drec(1, "exit", held=1, ex="nonzero", pz="abnormal_exit", sx="worker_failed", rd=1, drop=1, rmap=0))
        T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", []), diag=blob, ws=(self.wrec(1, "sig_pipe") + "\n").encode())
        self.assertIsNotNone(err)
        ev = T.ev["inetd"]
        self.assertEqual((ev["ok"], ev["reason"]), (False, "no_release_after_readiness"))
        c = ev["diag"]["connections"][0]
        self.assertEqual((c["category"], c["worker"], c["sx"]), ("abnormal_exit", "sig_pipe", "worker_failed"))
        self.assertNotIn("256", json.dumps(ev["diag"]))
        # malformed observation does not hide the failure or the rest of the diagnostics
        T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", []), diag=blob, ws=b"{bad\n")
        self.assertEqual(T.ev["inetd"]["diag"]["worker_status"], {"status": "refused", "reason": "ws_record_malformed"})
        self.assertEqual(T.ev["inetd"]["diag"]["connections"][0]["worker"], "no_record")
        # clean control: zero worker, ok supervisor, clean release -> success unchanged
        r1, s2, r2 = self.rec("released", 1, 0), self.rec("starter", 2, 1), self.rec("released", 2, 0)
        clean = dict(held=0, ex="zero", tr=1, trc=1, drop=1, rd=1, rmap=0, sx="ok")
        cb = self.dblob(self.drec(1, "terminal_report", **clean), self.drec(2, "terminal_report", **clean))
        T, err = self.drive_case(I, [s1, r1], (0, b"op1\n", b"", [s2, r2]), diag=cb, ws=(self.wrec(1, "zero") + "\n" + self.wrec(2, "zero") + "\n").encode())
        self.assertIsNone(err)
        self.assertIs(T.ev["inetd"]["ok"], True)
        self.assertEqual([(c["category"], c["worker"], c["sx"]) for c in T.ev["inetd"]["diag"]["connections"]],
                         [("clean_release", "zero", "ok")] * 2)

    # ---- fc: the broker's own failed_worker_cleanup_observed(res), recorded after the REAL callbacks (offline, no process, no Docker) -------
    FRAME = {"terminal": True, "clean": True, "remaining_children": 0}

    def _fc_env(self):
        """The instrumented callback block (executed verbatim from AUX_REPLACEMENT's lines) wrapped around the REAL production table."""
        import importlib.util
        import json
        import types
        I = self.rt()
        d = tempfile.mkdtemp(prefix="hossjb-inetd-fc-")
        self.addCleanup(shutil.rmtree, d, True)
        spec = importlib.util.spec_from_file_location("inetd_fc_prod", os.path.join(I.JB, "hoss_broker.py"))
        B = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(B)
        lines = list(I._AUX_LINES)
        i = next(k for k, l in enumerate(lines) if l.startswith("_dg_fd = ")) + 1
        j = next(k for k, l in enumerate(lines) if l.startswith("_poll0 = "))
        path = os.path.join(d, "diag")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.addCleanup(os.close, fd)
        table = B.ConnectionReservations(2)
        b = types.SimpleNamespace(collector=types.SimpleNamespace(table=table, pending=lambda: 0), _rmap=lambda: {}, _report_event=lambda res: None)
        ns = {"os": os, "json": json, "b": b, "_st": {"n": 0, "open": False}, "_dg_fd": fd, "_ev": lambda e: None,
              "_inner": lambda res, conn, report: None}
        for name in ("SUP_OK", "SUP_WORKER_FAILED", "SUP_WORKER_SIGNALED", "SUP_REPORT"):
            ns[name] = getattr(B, name)
        exec(compile("\n".join(lines[i:j]) + "\n", "aux_callbacks", "exec"), ns)
        return I, B, table, ns, path

    def _conn(self, B, table, ns, pid):
        h = B.SupervisorHandle(pid)
        res, why = table.reserve(lambda r: h)
        self.assertIsNone(why)
        ns["_starter"](res, None, None)
        return res, h

    @staticmethod
    def _last(I, path):
        last = {}
        for r in I.parse_diag(pathlib.Path(path).read_bytes()):
            last[r["n"]] = r
        return last

    def test_fc_is_set_from_the_broker_observation_in_either_order(self):
        for order in ("frame_first", "status_first"):
            with self.subTest(order):
                I, B, t, ns, path = self._fc_env()
                res, h = self._conn(B, t, ns, 4242)
                self.assertEqual(self._last(I, path)[1]["fc"], 0)                       # fresh reservation: nothing observed yet
                if order == "frame_first":
                    self.assertFalse(t.terminal_report(res, h, self.FRAME))
                    self.assertFalse(t.channel_eof(res, h))
                    self.assertEqual(self._last(I, path)[1]["fc"], 0)                   # no failed status yet
                    self.assertFalse(t.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8))
                else:
                    self.assertFalse(t.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8))
                    self.assertEqual(self._last(I, path)[1]["fc"], 0)                   # failed status but no frame yet
                    self.assertFalse(t.terminal_report(res, h, self.FRAME))
                r = self._last(I, path)[1]
                self.assertEqual((r["fc"], r["held"], r["sx"], r["ex"], r["pz"]), (1, 1, "worker_failed", "nonzero", "abnormal_exit"))
                self.assertIs(t.failed_worker_cleanup_observed(res), True)              # the same exact observation, sourced from the broker
                self.assertEqual(I.categorize(r), "abnormal_exit")                      # category unchanged by the new field
                self.assertEqual(t.held(), 1)                                            # still held, nothing credited or freed

    def test_fc_stays_zero_for_incomplete_or_non_matching_evidence(self):
        cases = {
            "frame_only": lambda B, t, res, h: t.terminal_report(res, h, self.FRAME),
            "status_only": lambda B, t, res, h: t.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8),
            "status_then_eof_without_frame": lambda B, t, res, h: (t.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8), t.channel_eof(res, h)),
            "status_then_bad_frame": lambda B, t, res, h: (t.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8),
                                                            t.terminal_report(res, h, {"terminal": True, "clean": True, "remaining_children": 1})),
            "frame_then_other_exit_code": lambda B, t, res, h: (t.terminal_report(res, h, self.FRAME), t.supervisor_exit(res, h, B.SUP_REPORT << 8)),
            "frame_then_signalled_exit": lambda B, t, res, h: (t.terminal_report(res, h, self.FRAME), t.supervisor_exit(res, h, 9)),
            "supervisor_lost": lambda B, t, res, h: (t.terminal_report(res, h, self.FRAME), t.supervisor_lost(res, h)),
        }
        for name, drive in cases.items():
            with self.subTest(name):
                I, B, t, ns, path = self._fc_env()
                res, h = self._conn(B, t, ns, 4242)
                drive(B, t, res, h)
                self.assertEqual(self._last(I, path)[1]["fc"], 0)
                self.assertFalse(t.failed_worker_cleanup_observed(res))

    def test_fc_is_not_attributed_across_reservations_and_resets_between_them(self):
        I, B, t, ns, path = self._fc_env()
        res1, h1 = self._conn(B, t, ns, 4242)
        t.supervisor_exit(res1, h1, B.SUP_WORKER_FAILED << 8)
        t.terminal_report(res1, h1, self.FRAME)
        self.assertEqual(self._last(I, path)[1]["fc"], 1)
        res2, h2 = self._conn(B, t, ns, 4343)                                           # new connection: the field is reset
        self.assertEqual(self._last(I, path)[2]["fc"], 0)
        # late events for the OLD (still held, poisoned) reservation, and a foreign-source event, must never touch the current record
        for ev in (lambda: t.channel_eof(res1, h1), lambda: t.terminal_report(res1, h1, self.FRAME), lambda: t.supervisor_lost(res1, h1)):
            ev()
            self.assertEqual(self._last(I, path)[2]["fc"], 0)
        with self.assertRaises(ValueError):
            t.terminal_report(res2, h1, self.FRAME)
        self.assertEqual(self._last(I, path)[2]["fc"], 0)
        self.assertTrue(t.failed_worker_cleanup_observed(res1))                         # the old one is observed, the new one is not
        self.assertFalse(t.failed_worker_cleanup_observed(res2))
        t.terminal_report(res2, h2, self.FRAME)
        t.supervisor_exit(res2, h2, B.SUP_WORKER_FAILED << 8)
        last = self._last(I, path)
        self.assertEqual((last[1]["fc"], last[2]["fc"]), (1, 1))
        # an old reservation completing AFTER the next connection started is attributed to neither
        I, B, t, ns, path = self._fc_env()
        res1, h1 = self._conn(B, t, ns, 4242)
        res2, h2 = self._conn(B, t, ns, 4343)
        t.terminal_report(res1, h1, self.FRAME)
        t.supervisor_exit(res1, h1, B.SUP_WORKER_FAILED << 8)
        self.assertTrue(t.failed_worker_cleanup_observed(res1))
        self.assertEqual(self._last(I, path)[2]["fc"], 0)
        self.assertEqual([r for r in I.parse_diag(pathlib.Path(path).read_bytes()) if r["fc"] == 1], [])

    def test_fc_observation_defects_are_swallowed_and_never_truthy_by_accident(self):
        I, B, t, ns, path = self._fc_env()
        res, h = self._conn(B, t, ns, 4242)
        for bad in (1, "yes", object(), None):
            t.failed_worker_cleanup_observed = lambda r, v=bad: v
            t.channel_eof(res, h)
            self.assertEqual(self._last(I, path)[1]["fc"], 0, repr(bad))                # only the exact value True counts

        def boom(r):
            raise RuntimeError("secret-looking detail")
        t.failed_worker_cleanup_observed = boom
        t.supervisor_lost(res, h)                                                       # the real callback still ran and returned normally
        self.assertEqual(self._last(I, path)[1]["fc"], 0)
        self.assertNotIn(b"secret", pathlib.Path(path).read_bytes())

    def test_clean_success_path_is_unchanged_and_fc_zero(self):
        I, B, t, ns, path = self._fc_env()
        res, h = self._conn(B, t, ns, 4242)
        self.assertFalse(t.terminal_report(res, h, self.FRAME))
        self.assertTrue(t.supervisor_exit(res, h, 0))                                   # same return value as production: slot freed
        self.assertEqual((t.held(), res.outcome, res.cleanup), (0, None, None))
        r = self._last(I, path)[1]
        self.assertEqual((r["fc"], r["ex"], r["sx"], r["held"], r["trc"]), (0, "zero", "ok", 0, 1))
        self.assertEqual(I.categorize(r), "clean_release")

    # ---- ro: observation of the broker-owned relay completion (wrapper around the ORIGINAL Broker._finish; offline, no process, no Docker) ----
    def _ro_env(self, orig=None, children=True):
        import types
        I, B, t, ns, path = self._fc_env()
        b = ns["b"]
        b.children, b.adm, b.calls = {}, B.Admission(1, 1), []

        def real_like(rec, status):                       # same effects as the production _finish on the broker state it touches
            b.calls.append((rec, status))
            b.children.pop(rec.pid, None)
            b.adm.release(rec.uid, rec.token)
            return "orig-result"
        b._finish = orig or real_like
        lines = list(I._AUX_LINES)
        i = next(k for k, l in enumerate(lines) if l.startswith("_fin0 = "))
        j = next(k for k, l in enumerate(lines) if l == "b._finish = _fin")
        self.assertLess(j, next(k for k, l in enumerate(lines) if l.startswith("b._candidate_stream_attach_inet")))
        exec(compile("\n".join(lines[i:j + 1]) + "\n", "aux_fin", "exec"), ns)
        res, h = self._conn(B, t, ns, 4242)               # starter: per-cycle fields reset
        self._qres, self._qh = res, h
        token = object()
        self.assertIsNone(b.adm.try_admit(20001, token))
        rec = types.SimpleNamespace(pid=555, uid=20001, token=token)
        if children:
            b.children[555] = rec
        return I, B, b, ns, path, rec

    def _ro(self, I, path, n=1):
        return self._last(I, path)[n]["ro"]

    def test_ro_positive_only_after_exact_normal_zero_exit_removal_and_release(self):
        I, B, b, ns, path, rec = self._ro_env()
        self.assertEqual(self._ro(I, path), 0)                                      # nothing observed yet
        self.assertEqual(b._finish(rec, 0), "orig-result")                          # result preserved
        self.assertEqual(len(b.calls), 1)                                           # original called exactly once, same arguments
        self.assertEqual(b.calls[0], (rec, 0))
        self.assertEqual((self._ro(I, path), 555 in b.children, b.adm.count(20001)), (1, False, 0))
        self.assertEqual(self._last(I, path)[1]["tag"], "relay_done")
        # a new connection (starter) resets the per-cycle observation
        I2, B2, b2, ns2, path2, rec2 = self._ro_env()
        b2._finish(rec2, 0)
        self.assertEqual(self._ro(I2, path2), 1)
        ns2["_starter"](None, None, None)
        self.assertEqual(self._last(I2, path2)[2]["ro"], 0)

    # ---- qz: broker quiescence observed on a COMPLETED poll of the same open cycle (actual injected _poll/_qz, offline, no process) ----------
    def _qz_env(self, poll0=None, finish=True, fail=True):
        """_ro_env (actual injected _fin/_cyc_ok/_qz on the REAL production table) plus the actual injected _poll wrapper."""
        I, B, b, ns, path, rec = self._ro_env()
        t, res, h = ns["_tb"], self._qres, self._qh
        b.pending, b._pst, b._stop, b.polls = {}, {}, False, 0

        def real_poll(timeout=0.1):
            b.polls += 1
        b.poll = poll0 or real_poll
        lines = list(I._AUX_LINES)
        i = next(k for k, l in enumerate(lines) if l.startswith("_poll0 = "))
        j = next(k for k, l in enumerate(lines) if l == "b.poll = _poll")
        exec(compile("\n".join(lines[i:j + 1]) + "\n", "aux_poll", "exec"), ns)
        if fail:
            self.assertFalse(t.terminal_report(res, h, self.FRAME))
            self.assertFalse(t.channel_eof(res, h))
            self.assertFalse(t.supervisor_exit(res, h, B.SUP_WORKER_FAILED << 8))
        if finish:
            b._finish(rec, 0)
        return I, B, b, ns, path, rec, t, res

    def test_qz_positive_only_when_all_tracked_work_is_drained_and_it_is_recomputed_each_poll(self):
        I, B, b, ns, path, rec, t, res = self._qz_env()
        b.poll()
        r = self._last(I, path)[1]
        self.assertEqual((r["tag"], r["qz"], r["fc"], r["ro"], r["held"], r["pending"], r["rmap"], r["pl"]), ("poll", 1, 1, 1, 1, 0, 0, 1))
        self.assertEqual(b.polls, 1)                                        # the original poll ran exactly once, first
        raw = pathlib.Path(path).read_bytes().splitlines()
        self.assertTrue(all(len(l) <= I.MAX_DIAG_RECORD for l in raw))
        self.assertEqual(I.parse_diag(pathlib.Path(path).read_bytes())[-1]["qz"], 1)
        # outstanding work appears -> back to false on the next poll (never latched); drained again -> true again
        b.children[9] = object()
        b.poll()
        self.assertEqual(self._last(I, path)[1]["qz"], 0)
        del b.children[9]
        b.poll()
        self.assertEqual(self._last(I, path)[1]["qz"], 1)
        self.assertTrue(t.is_live(res))                                     # observation only: nothing was freed

    def test_qz_negatives_each_outstanding_item_or_stale_state(self):
        def adm(b, B):
            self.assertIsNone(b.adm.try_admit(20002, object()))

        cases = {
            "children": lambda b, ns, B: b.children.update({9: object()}),
            "pending_request": lambda b, ns, B: b.pending.update({object(): 1}),
            "pst": lambda b, ns, B: b._pst.update({object(): 1}),
            "collector_pending": lambda b, ns, B: setattr(b.collector, "pending", lambda: 1),
            "report_map": lambda b, ns, B: setattr(b, "_rmap", lambda: {1: 1}),
            "live_admission": lambda b, ns, B: adm(b, B),
            "stop": lambda b, ns, B: setattr(b, "_stop", True),
            "shutdown": lambda b, ns, B: setattr(b, "_shut", True),
            "stale_reservation": lambda b, ns, B: ns["_cyc"].update({"o": (1, ns["_tb"], object())}),
            "stale_cycle_number": lambda b, ns, B: ns["_cyc"].update({"o": (7, ns["_tb"], ns["_st"]["res"])}),
            "stale_table": lambda b, ns, B: ns["_cyc"].update({"o": (1, object(), ns["_st"]["res"])}),
            "unavailable_state": lambda b, ns, B: setattr(b, "adm", None),
            "inconsistent_state": lambda b, ns, B: setattr(b, "children", None),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                I, B, b, ns, path, rec, t, res = self._qz_env()
                mutate(b, ns, B)
                b.poll()
                self.assertEqual(self._last(I, path)[1]["qz"], 0)
        # not open / released: nothing positive is recorded
        I, B, b, ns, path, rec, t, res = self._qz_env()
        ns["_st"]["open"] = False
        b.poll()
        self.assertEqual(self._last(I, path)[1]["qz"], 0)

    def test_qz_requires_fc_ro_and_the_tables_own_failed_cleanup(self):
        for label, kw in (("no_failed_worker", dict(fail=False)), ("no_relay_completion", dict(finish=False))):
            with self.subTest(label):
                I, B, b, ns, path, rec, t, res = self._qz_env(**kw)
                b.poll()
                self.assertEqual(self._last(I, path)[1]["qz"], 0)
        I, B, b, ns, path, rec, t, res = self._qz_env()
        t.failed_worker_cleanup_observed = lambda r: False                  # the table's current answer, not the cached fc, decides
        b.poll()
        self.assertEqual(self._last(I, path)[1]["qz"], 0)

    def test_qz_is_zero_for_a_raising_poll_and_never_stale(self):
        I, B, b, ns, path, rec, t, res = self._qz_env()
        b.poll()
        self.assertEqual(self._last(I, path)[1]["qz"], 1)

        def boom(timeout=0.1):
            raise RuntimeError("x")
        ns["_poll0"] = boom
        with self.assertRaises(RuntimeError):
            b.poll()
        self.assertEqual(ns["_cn"]["qz"], 0)                                # reset before the original poll; not retained
        ns["_starter"](None, None, None)                                    # a new connection starts at 0
        self.assertEqual(self._last(I, path)[2]["qz"], 0)

    def test_qz_edit_is_observation_only(self):
        I = self.rt()
        s = "\n".join(I._AUX_LINES)
        q = s[s.index("def _qz():"):s.index("def _fin(rec, status):")]
        for forbidden in ("waitpid", "os.kill", "killpg", "sleep", "settimeout", "setblocking", "_lose_relay", "release(", "pop(", "children[",
                          "live[", "close(", "poison", "_finish", "retire"):
            self.assertNotIn(forbidden, q, forbidden)
        p = s[s.index("def _poll(timeout=0.1):"):s.index("b.poll = _poll")]
        self.assertEqual(p.count("_poll0(timeout)"), 1)
        self.assertLess(p.index("_cn['qz'] = 0"), p.index("_poll0(timeout)"))
        self.assertLess(p.index("_poll0(timeout)"), p.index("_cn['qz'] = _qz()"))
        self.assertIn("qz", I.DIAG_KEYS)
        self.assertEqual(I.instrumented_broker_text().count("def _poll("), 1)

    def test_qz_parser_is_strict_and_boundary_fits(self):
        I = self.rt()
        for v in (0, 1):
            self.assertEqual(I.parse_diag_record(self.drec(1, "poll", qz=v))["qz"], v)
        for bad in ('2', '-1', 'true', '"1"', 'null', '1.0', '[1]'):
            with self.subTest(bad):
                line = self.mut(self.drec(1, "poll"), '"qz":0', '"qz":' + bad)
                self.assertEqual(I.diag_summary((line + "\n").encode()), {"status": "refused", "reason": "diag_record_schema"})
        import json
        d = json.loads(self.drec(1, "poll"))
        del d["qz"]
        self.assertEqual(I.diag_summary((json.dumps(d) + "\n").encode())["reason"], "diag_record_schema")
        self.assertEqual(I.diag_summary((self.drec(1, "poll")[:-1] + ',"qz":1}\n').encode())["status"], "refused")   # duplicate key
        c = I.diag_summary(self.dblob(self.drec(1, "poll", qz=1)))["connections"][0]
        self.assertIs(c["qz"], True)
        worst = dict(json.loads(self.drec(1000, "terminal_report")), held=1000, pending=1000, rmap=1000, pl=1, rd=1, drop=1, tr=1, trc=1,
                     eof=1, lost=1, ex="signaled", pz="ambiguous_start", sx="worker_signaled", fc=1, ro=1, qz=1, ra=1, oc=1, oz=1)
        self.assertLessEqual(len(json.dumps(worst, separators=(",", ":"))), I.MAX_DIAG_RECORD)   # 232 bytes by hand count; 256 kept

    def test_ro_stays_zero_for_nonzero_signaled_or_malformed_status(self):
        import signal
        for label, st in (("exit1", 1 << 8), ("exit255", 255 << 8), ("sigterm", int(signal.SIGTERM)), ("sigkill", int(signal.SIGKILL)),
                          ("stopped", 0x137f), ("none", None), ("str", "0"), ("bool_false", False)):
            with self.subTest(label):
                I, B, b, ns, path, rec = self._ro_env()
                try:
                    b._finish(rec, st)
                except Exception:
                    pass
                self.assertEqual(self._ro(I, path), 0)

    def test_ro_requires_matching_tracked_child_and_live_reservation_at_entry(self):
        import types
        I, B, b, ns, path, rec = self._ro_env(children=False)                       # child is not tracked at entry
        b._finish(rec, 0)
        self.assertEqual((self._ro(I, path), len(b.calls)), (0, 1))                 # the original still ran once
        I, B, b, ns, path, rec = self._ro_env()
        b.children[555] = types.SimpleNamespace(pid=555, uid=20001, token=rec.token)   # a DIFFERENT object under the same pid
        b._finish(rec, 0)
        self.assertEqual(self._ro(I, path), 0)
        I, B, b, ns, path, rec = self._ro_env()
        b.adm.release(20001, rec.token)                                             # no live reservation for this child at entry
        b._finish(rec, 0)
        self.assertEqual(self._ro(I, path), 0)
        I, B, b, ns, path, rec = self._ro_env()
        b.adm.live[20001] = {object()}                                              # a live reservation, but not this child's token
        b._finish(rec, 0)
        self.assertEqual(self._ro(I, path), 0)

    def _ro_zero_with(self, mutate, orig=None):
        """Mutate the fixture cycle state before _finish; the original must still be called exactly once and ro must stay 0."""
        I, B, b, ns, path, rec = self._ro_env(orig=orig)
        mutate(I, B, b, ns, rec)
        self.assertEqual(b._finish(rec, 0), "orig-result")
        self.assertEqual(len(b.calls), 1)
        self.assertEqual(self._ro(I, path), 0)

    def test_ro_requires_the_open_cycle_and_its_exact_live_connection_reservation(self):
        def closed(I, B, b, ns, rec): ns["_st"]["open"] = False
        def no_res(I, B, b, ns, rec): del ns["_st"]["res"]
        def junk_res(I, B, b, ns, rec): ns["_st"]["res"] = object()
        def none_res(I, B, b, ns, rec): ns["_st"]["res"] = None
        def bumped(I, B, b, ns, rec): ns["_st"]["n"] += 1                      # cycle number moved without a starter
        def other_live(I, B, b, ns, rec):                                      # a different LIVE reservation of the same table
            r2, why = b.collector.table.reserve(lambda r: B.SupervisorHandle(777))
            self.assertIsNone(why)
            ns["_st"]["res"] = r2
        def swapped_pair(I, B, b, ns, rec):                                    # table AND reservation replaced together with a valid pair
            t2 = B.ConnectionReservations(2)
            r2, why = t2.reserve(lambda r: B.SupervisorHandle(778))
            self.assertIsNone(why)
            b.collector.table = t2
            ns["_st"]["res"] = r2
        def retired(I, B, b, ns, rec):                                         # the captured reservation is no longer live in its table
            b.collector.table._live.clear()
        for fn in (closed, no_res, junk_res, none_res, bumped, other_live, swapped_pair, retired):
            with self.subTest(fn.__name__):
                self._ro_zero_with(fn)

    def test_ro_cycle_change_during_the_callback_is_never_positive(self):
        for label, change in (("bump", lambda ns, b, B: ns["_st"].__setitem__("n", ns["_st"]["n"] + 1)),
                              ("close", lambda ns, b, B: ns["_st"].__setitem__("open", False)),
                              ("fresh_starter", lambda ns, b, B: ns["_starter"](b.collector.table.reserve(lambda r: B.SupervisorHandle(901))[0], None, None))):
            with self.subTest(label):
                holder = {}

                def orig(rec, status, change=change):
                    b, ns, B = holder["b"], holder["ns"], holder["B"]
                    b.calls.append((rec, status))
                    b.children.pop(rec.pid, None)
                    b.adm.release(rec.uid, rec.token)
                    change(ns, b, B)
                    return "orig-result"
                I, B, b, ns, path, rec = self._ro_env(orig=orig)
                holder.update(b=b, ns=ns, B=B)
                self.assertEqual(b._finish(rec, 0), "orig-result")
                self.assertEqual(len(b.calls), 1)
                last = self._last(I, path)
                self.assertEqual(last[max(last)]["ro"], 0)

    def test_ro_rejects_noncanonical_status_even_with_a_live_cycle(self):
        for st in (65536, 1 << 20, True, 0.0):                                  # high bits are ignored by the wait macros; bool/float are not int
            with self.subTest(repr(st)):
                I, B, b, ns, path, rec = self._ro_env()
                b._finish(rec, st)
                self.assertEqual((self._ro(I, path), len(b.calls)), (0, 1))

    def test_ro_fresh_starter_resets_the_captured_cycle_legitimately(self):
        I, B, b, ns, path, rec = self._ro_env()
        # a legitimate second connection: new reservation, starter captures a new (n, table, res); the previous cycle's capture is replaced
        res2, h2 = self._conn(B, b.collector.table, ns, 4343)
        import types
        token2 = object()
        b.children.pop(555)
        b.adm.release(20001, rec.token)                                         # first connection's relay is gone
        self.assertIsNone(b.adm.try_admit(20001, token2))
        rec2 = types.SimpleNamespace(pid=556, uid=20001, token=token2)
        b.children[556] = rec2
        self.assertEqual(ns["_cyc"]["o"], (2, b.collector.table, res2))
        self.assertEqual(b._finish(rec2, 0), "orig-result")
        self.assertEqual(self._ro(I, path, n=2), 1)

    def test_ro_requires_removal_and_release_by_the_original(self):
        for label, effect in (("child_kept", lambda b, rec: b.adm.release(rec.uid, rec.token)),
                              ("not_released", lambda b, rec: b.children.pop(rec.pid, None)),
                              ("neither", lambda b, rec: None)):
            with self.subTest(label):
                def lazy(rec, status, label=label, effect=effect):
                    b.calls.append((rec, status))
                    effect(b, rec)
                    return "orig-result"
                I, B, b, ns, path, rec = self._ro_env(orig=lazy)
                self.assertEqual(b._finish(rec, 0), "orig-result")
                self.assertEqual(self._ro(I, path), 0)

    def test_ro_repeated_or_ambiguous_observation_never_retains_a_positive(self):
        I, B, b, ns, path, rec = self._ro_env()
        b._finish(rec, 0)
        self.assertEqual(self._ro(I, path), 1)
        b._finish(rec, 0)                                                           # second _finish in the same cycle
        self.assertEqual((self._ro(I, path), len(b.calls)), (0, 2))
        b._finish(rec, 0)                                                           # and it stays zero
        self.assertEqual(self._ro(I, path), 0)

    def test_ro_exception_from_the_original_propagates_unchanged_and_is_never_positive(self):
        class Boom(Exception):
            pass
        err = Boom("x")

        def raising(rec, status):
            b.calls.append((rec, status))
            raise err
        I, B, b, ns, path, rec = self._ro_env(orig=raising)
        with self.assertRaises(Boom) as cm:
            b._finish(rec, 0)
        self.assertIs(cm.exception, err)
        self.assertEqual((self._ro(I, path), len(b.calls)), (0, 1))
        # an exception after a recorded positive in the same cycle cannot leave the positive standing
        I, B, b, ns, path, rec = self._ro_env()
        b._finish(rec, 0)
        b.calls.clear()
        ns["_fin0"] = raising
        with self.assertRaises(Boom):
            b._finish(rec, 0)
        self.assertEqual(self._ro(I, path), 0)
        # BaseException (interrupt) also propagates
        def interrupted(rec, status):
            raise KeyboardInterrupt
        I, B, b, ns, path, rec = self._ro_env(orig=interrupted)
        with self.assertRaises(KeyboardInterrupt):
            b._finish(rec, 0)
        self.assertEqual(self._ro(I, path), 0)

    def test_ro_observation_failure_is_swallowed_and_changes_nothing(self):
        import types
        I, B, b, ns, path, rec = self._ro_env()
        bad = types.SimpleNamespace(pid=555, uid=20001)                              # no .token: the observation itself fails
        b.children[555] = bad
        calls = []
        ns["_fin0"] = lambda r, s: (calls.append((r, s)), "orig-result")[1]
        self.assertEqual(b._finish(bad, 0), "orig-result")
        self.assertEqual((len(calls), self._ro(I, path)), (1, 0))
        # a broken evidence descriptor (snapshot fails) does not change the result either
        ns["_dg_fd"] = -1
        self.assertEqual(b._finish(rec, 0), "orig-result")

    def test_ro_lost_relay_without_finish_is_never_positive(self):
        I, B, b, ns, path, rec = self._ro_env()
        # _reap_owned -> _lose_relay (ChildProcessError) never calls _finish: only the starter record exists, ro is 0
        self.assertEqual(self._ro(I, path), 0)
        self.assertEqual(b.calls, [])
        self.assertEqual(b.adm.count(20001), 1)                                     # slot stays held

    def test_ro_wrapper_is_observation_only_and_failure_summary_carries_it(self):
        I = self.rt()
        s = I.AUX_REPLACEMENT
        w = s[s.index("_fin0 = b._finish"):s.index("b._finish = _fin")]
        self.assertEqual(w.count("_fin0(rec, status)"), 1)                          # original called exactly once
        self.assertIn("return _res", w)
        for forbidden in ("waitpid", "os.kill", "killpg", "sleep", "settimeout", "setblocking", "_lose_relay", "release(", "pop(", "children[",
                          "live[", "close("):
            self.assertNotIn(forbidden, w, forbidden)
        self.assertEqual(I.instrumented_broker_text().count("def _finish("), 1)     # the production _finish bytes are not edited
        self.assertIn("ro", I.DIAG_KEYS)
        # failed worker with a completed owned relay: category/reason unchanged, the fixed observation is in the failure summary
        held = dict(held=1, ex="nonzero", pz="abnormal_exit", sx="worker_failed", rd=1, drop=1, rmap=0)
        for ro in (0, 1):
            s1 = self.rec("starter", 1, 1)
            blob = self.dblob(self.drec(1, "exit", ro=ro, **held))
            T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", []), diag=blob)
            self.assertIsNotNone(err)
            ev = T.ev["inetd"]
            self.assertEqual((ev["ok"], ev["reason"]), (False, "no_release_after_readiness"))
            c = ev["diag"]["connections"][0]
            self.assertEqual((c["category"], c["ro"]), ("abnormal_exit", bool(ro)))

    def test_ro_parser_is_strict_and_the_serialized_boundary_and_blob_fit(self):
        I = self.rt()
        import json
        for v in (0, 1):
            self.assertEqual(I.parse_diag_record(self.drec(1, "exit", ro=v))["ro"], v)
        for bad in ('2', '-1', 'true', '"1"', 'null', '1.0', '[1]'):
            with self.subTest(bad):
                line = self.mut(self.drec(1, "exit"), '"ro":0', '"ro":' + bad)
                self.assertEqual(I.diag_summary((line + "\n").encode()), {"status": "refused", "reason": "diag_record_schema"})
        d = json.loads(self.drec(1, "exit"))
        del d["ro"]
        self.assertEqual(I.diag_summary((json.dumps(d) + "\n").encode())["reason"], "diag_record_schema")     # missing: strict refusal
        self.assertEqual(I.diag_summary((self.drec(1, "exit")[:-1] + ',"ro":1}\n').encode())["status"], "refused")   # duplicate key
        self.assertEqual(I.diag_summary((self.mut(self.drec(1, "exit", ro=1), '"event":"diag"', '"event":"diag","x":1') + "\n").encode())["status"], "refused")
        # longest schema combination, serialized exactly as the emitter does (compact), with newline accounting
        worst = dict(json.loads(self.drec(1000, "relay_done")), held=1000, pending=1000, rmap=1000, pl=1, rd=1, drop=1, tr=1, trc=1, eof=1,
                     lost=1, ex="nonzero", pz="ambiguous_start", sx="worker_signaled", fc=1, ro=1, qz=1, ra=1, oc=1, oz=1)
        for pz in I.DIAG_PZ:
            for tag in I.DIAG_TAGS:
                for ex in I.DIAG_EX:
                    for sx in I.DIAG_SX:
                        w = dict(worst, pz=pz, tag=tag, ex=ex, sx=sx)
                        self.assertLessEqual(len(json.dumps(w, separators=(",", ":"))), I.MAX_DIAG_RECORD)
        line = json.dumps(dict(worst, pz="abnormal_exit", tag="terminal_report"), separators=(",", ":"))
        self.assertLessEqual(len(line), I.MAX_DIAG_RECORD)
        blob = ((line + "\n") * I.MAX_DIAG_RECORDS).encode()
        self.assertEqual(len(blob), (len(line) + 1) * I.MAX_DIAG_RECORDS)
        self.assertLessEqual(len(blob), I.MAX_DIAG_BLOB)
        self.assertEqual(len(I.parse_diag(blob)), I.MAX_DIAG_RECORDS)
        self.assertEqual((I.MAX_DIAG_RECORD, I.MAX_DIAG_RECORDS, I.MAX_DIAG_BLOB), (256, 300, 76800))
        with self.assertRaises(I.EvidenceError):
            I.parse_diag(blob + b"x" * (I.MAX_DIAG_BLOB - len(blob) + 1))

    def test_fc_parser_summary_and_failure_reporting(self):
        I = self.rt()
        for v in (0, 1):
            self.assertEqual(I.parse_diag_record(self.drec(1, "exit", fc=v))["fc"], v)
        for bad in ('2', '-1', 'true', '"1"', 'null', '1.0', '[1]'):
            with self.subTest(bad):
                line = self.mut(self.drec(1, "exit"), '"fc":0', '"fc":' + bad)
                self.assertEqual(I.diag_summary((line + "\n").encode()), {"status": "refused", "reason": "diag_record_schema"})
        import json
        d = json.loads(self.drec(1, "exit"))
        del d["fc"]
        self.assertEqual(I.diag_summary((json.dumps(d) + "\n").encode())["reason"], "diag_record_schema")      # missing field: strict refusal
        self.assertEqual(I.diag_summary((self.drec(1, "exit")[:-1] + ',"fc":1}\n').encode())["status"], "refused")   # duplicate key
        # the worst-case record stays within the bound
        # the emitter writes COMPACT separators; measure the actual serialized boundary (with ro) rather than the spaced test helper
        worst = self.drec(1000, "terminal_report", held=1000, pending=1000, rmap=1000, pl=1, rd=1, drop=1, tr=1, trc=1, eof=1, lost=1,
                          ex="nonzero", pz="abnormal_exit", sx="worker_signaled", fc=1, ro=1, qz=1, ra=1, oc=1, oz=1)
        compact = json.dumps(json.loads(worst), separators=(",", ":"))
        self.assertLessEqual(len(compact), I.MAX_DIAG_RECORD)
        self.assertEqual(I.parse_diag_record(compact)["fc"], 1)
        self.assertEqual(I.parse_diag_record(compact)["ro"], 1)
        # reported as a plain bool in the sanitized summary; the failure reason and category are unchanged by it
        blob = self.dblob(self.drec(1, "exit", held=1, ex="nonzero", pz="abnormal_exit", sx="worker_failed", rd=1, drop=1, rmap=0, fc=1))
        s1 = self.rec("starter", 1, 1)
        T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", []), diag=blob)
        self.assertIsNotNone(err)
        ev = T.ev["inetd"]
        self.assertEqual((ev["ok"], ev["reason"]), (False, "no_release_after_readiness"))
        c = ev["diag"]["connections"][0]
        self.assertIs(c["fc"], True)
        self.assertEqual((c["category"], c["sx"]), ("abnormal_exit", "worker_failed"))
        blob0 = self.dblob(self.drec(1, "exit", held=1, ex="nonzero", pz="abnormal_exit", sx="worker_failed", rd=1, drop=1, rmap=0))
        T, err = self.drive_case(I, [s1], (0, b"op1\n", b"", []), diag=blob0)
        self.assertIs(T.ev["inetd"]["diag"]["connections"][0]["fc"], False)
        self.assertEqual(T.ev["inetd"]["reason"], "no_release_after_readiness")

    @staticmethod
    def observed_sites(tree):
        """Every occurrence of failed_worker_cleanup_observed as (enclosing function, receiver, arg names, keyword count).
        A mention that is not the func of a `<name>.failed_worker_cleanup_observed(...)` call is reported as a "?" entry so it cannot hide."""
        import ast
        N = "failed_worker_cleanup_observed"
        sites, ok = [], set()

        def walk(node, fn):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                fn = getattr(node, "name", "<lambda>")
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == N
                    and isinstance(node.func.value, ast.Name)):
                sites.append((fn, node.func.value.id, [a.id if isinstance(a, ast.Name) else None for a in node.args], len(node.keywords)))
                ok.add(id(node.func))
            for c in ast.iter_child_nodes(node):
                walk(c, fn)
        walk(tree, None)
        stray = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Attribute) and n.attr == N and id(n) not in ok:
                stray.append(("?", "attr", [], 0))
            elif isinstance(n, ast.Name) and n.id == N:
                stray.append(("?", "name", [], 0))
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and N in n.value:
                stray.append(("?", "str", [], 0))
        return sorted(sites + stray)

    def test_observed_sites_checker_negatives(self):
        import ast
        good = "def _fc(res):\n    _tb.failed_worker_cleanup_observed(res)\ndef _qz():\n    _t.failed_worker_cleanup_observed(_r)\n"
        want = [("_fc", "_tb", ["res"], 0), ("_qz", "_t", ["_r"], 0)]
        self.assertEqual(self.observed_sites(ast.parse(good)), want)
        for label, src in (
                ("missing", "def _fc(res):\n    _tb.failed_worker_cleanup_observed(res)\ndef _qz():\n    pass\n"),
                ("duplicate", good + "def _qz2():\n    _t.failed_worker_cleanup_observed(_r)\n"),
                ("displaced", good.replace("def _qz():", "def _other():")),
                ("keyword", good.replace(".failed_worker_cleanup_observed(res)", ".failed_worker_cleanup_observed(res, x=1)", 1)),
                ("extra arg", good.replace("(_r)", "(_r, 1)")),
                ("wrong receiver", good.replace("_tb.", "_x.")),
                ("alias", good + "_f = _t.failed_worker_cleanup_observed\n"),
                ("string", good + "_g = 'failed_worker_cleanup_observed'\n")):
            with self.subTest(label):
                self.assertNotEqual(self.observed_sites(ast.parse(src)), want)

    # ---- ra: broker-owned relay ADMISSION (observed on the original Broker._request) bound to the same record through the original _finish ----
    # Offline generated-wrapper tests (the actual injected _req/_fin/_cyc_ok on the REAL production table); relay evidence only.
    def _ra_env(self, per=1, ids=1, orig_finish=None):
        import types
        I, B, b, ns, path, _rec0 = self._ro_env(orig=orig_finish, children=False)
        b.adm = B.Admission(per, ids)                     # fresh admission table: the ro fixture's own pre-admission is discarded
        b.children, b.pending, b._pst, b.rcalls, b.plan = {}, {}, {}, [], []

        def orig_request(conn):
            b.rcalls.append(conn)
            if b.plan:
                step = b.plan.pop(0)
                if callable(step):
                    return step(conn)
                self._ra_register(b, conn, step)
            return "orig-req"
        b._request = orig_request
        lines = list(I._AUX_LINES)
        i = next(k for k, l in enumerate(lines) if l.startswith("_rq0 = "))
        j = next(k for k, l in enumerate(lines) if l == "b._request = _req")
        self.assertLess(next(k for k, l in enumerate(lines) if l == "b._finish = _fin"), i)
        self.assertLess(j, next(k for k, l in enumerate(lines) if l.startswith("b._candidate_stream_attach_inet")))
        exec(compile("\n".join(lines[i:j + 1]) + "\n", "aux_req", "exec"), ns)
        return I, B, b, ns, path

    @staticmethod
    def _ra_register(b, conn, step):
        import types
        for uid, pid in step:
            tok = object()
            assert b.adm.try_admit(uid, tok) is None
            b.children[pid] = types.SimpleNamespace(pid=pid, uid=uid, token=tok, conn=conn)

    def _ra_last(self, I, path, n=1):
        return self._last(I, path)[n]["ra"]

    def test_ra_positive_only_for_the_exact_admitted_relay_finished_once_with_ro(self):
        I, B, b, ns, path = self._ra_env()
        conn = object()
        b.plan.append(lambda c: "nothing")                                          # fragmented request: this call registers nothing
        self.assertEqual(b._request(conn), "nothing")
        self.assertEqual((ns["_adm"]["cnt"], ns["_adm"]["amb"], ns["_cn"]["ra"]), (0, False, 0))
        b.plan.append([(20002, 700)])
        self.assertEqual(b._request(conn), "orig-req")                              # result preserved; original called once per call
        self.assertEqual(len(b.rcalls), 2)
        self.assertEqual((ns["_adm"]["cnt"], ns["_adm"]["amb"], ns["_cn"]["ra"]), (1, False, 0))   # admission alone is never a positive
        rec = b.children[700]
        self.assertEqual(b._finish(rec, 0), "orig-result")
        r = self._last(I, path)[1]
        self.assertEqual((r["ra"], r["ro"], r["tag"]), (1, 1, "relay_done"))
        self.assertEqual(set(r), I.DIAG_KEYS)
        self.assertLessEqual(len(pathlib.Path(path).read_bytes().splitlines()[-1]), I.MAX_DIAG_RECORD)
        # repeated finish: neither ro nor ra is retained
        b._finish(rec, 0)
        self.assertEqual((self._last(I, path)[1]["ra"], self._last(I, path)[1]["ro"]), (0, 0))

    def test_ra_cycle_two_expects_the_other_operator_uid(self):
        I, B, b, ns, path = self._ra_env()
        res2, h2 = self._conn(B, ns["_tb"], ns, 4343)                               # cycle 2: expected front uid 20001
        b.plan.append([(20001, 701)])
        b._request(object())
        b._finish(b.children[701], 0)
        self.assertEqual(self._ra_last(I, path, 2), 1)
        I, B, b, ns, path = self._ra_env()
        self._conn(B, ns["_tb"], ns, 4343)
        b.plan.append([(20002, 701)])                                               # cycle 1's uid in cycle 2 is wrong
        b._request(object())
        b._finish(b.children[701], 0)
        self.assertEqual(self._ra_last(I, path, 2), 0)

    def test_ra_negative_controls(self):
        import types

        def admit(b, ns, B, uid=20002, pid=700):
            b.plan.append([(uid, pid)])
            b._request(object())
            return b.children[pid]

        def wrong_uid(b, ns, B):
            return admit(b, ns, B, uid=20001)

        def preexisting(b, ns, B):
            tok = object()
            b.adm.try_admit(20002, tok)
            b.children[800] = types.SimpleNamespace(pid=800, uid=20002, token=tok, conn=None)
            return admit(b, ns, B)

        def foreign_cycle_during_request(b, ns, B):
            def step(c):
                self._ra_register(b, c, [(20002, 700)])
                ns["_starter"](None, None, None)                                     # another cycle opens inside the request
                return "x"
            b.plan.append(step)
            b._request(object())
            return b.children[700]

        def finish_in_foreign_cycle(b, ns, B):
            rec = admit(b, ns, B)
            ns["_starter"](None, None, None)
            return rec

        def uid_change(b, ns, B):
            rec = admit(b, ns, B)
            rec.uid = 20009
            return rec

        def token_swap(b, ns, B):
            rec = admit(b, ns, B)
            rec.token = object()
            return rec

        def pid_change(b, ns, B):
            rec = admit(b, ns, B)
            rec.pid = 701
            return rec

        def repeated_admission(b, ns, B):
            rec = admit(b, ns, B)
            admit(b, ns, B, pid=701)
            return rec

        def two_children_one_call(b, ns, B):
            b.plan.append([(20002, 700), (20002, 701)])
            b._request(object())
            return b.children[700]

        def untracked_at_finish(b, ns, B):
            rec = admit(b, ns, B)
            b.children.pop(700)
            return rec

        def pending_conn(b, ns, B):
            def step(c):
                self._ra_register(b, c, [(20002, 700)])
                b._pst[c] = object()                                                  # request state still present
                return "x"
            b.plan.append(step)
            b._request(object())
            return b.children[700]

        def never_requested(b, ns, B):                                               # tracked by someone else, never seen by _request
            tok = object()
            b.adm.try_admit(20002, tok)
            r = types.SimpleNamespace(pid=700, uid=20002, token=tok, conn=None)
            b.children[700] = r
            return r

        def other_record_same_pid(b, ns, B):
            admit(b, ns, B)
            tok = object()
            r = types.SimpleNamespace(pid=700, uid=20002, token=tok, conn=None)
            return r

        cases = {"wrong_uid": (wrong_uid, 1, 1), "preexisting_relay": (preexisting, 2, 1), "foreign_cycle_during_request": (foreign_cycle_during_request, 1, 1),
                 "finish_in_foreign_cycle": (finish_in_foreign_cycle, 1, 1), "uid_change": (uid_change, 1, 1), "token_swap": (token_swap, 1, 1),
                 "pid_change": (pid_change, 1, 1), "repeated_admission": (repeated_admission, 2, 1),
                 "two_children_one_call": (two_children_one_call, 2, 1), "untracked_at_finish": (untracked_at_finish, 1, 1),
                 "pending_request_state": (pending_conn, 1, 1), "never_requested": (never_requested, 1, 1),
                 "other_record_same_pid": (other_record_same_pid, 1, 1)}
        for name, (fn, per, ids) in cases.items():
            with self.subTest(name):
                I, B, b, ns, path = self._ra_env(per, ids)
                rec = fn(b, ns, B)
                try:
                    b._finish(rec, 0)
                except Exception:
                    pass
                last = self._last(I, path)
                self.assertEqual(max(r["ra"] for r in last.values()), 0, name)

    def test_ra_requires_ro_nonzero_status_and_confirmed_release(self):
        I, B, b, ns, path = self._ra_env()
        b.plan.append([(20002, 700)])
        b._request(object())
        b._finish(b.children[700], 1 << 8)                                          # non-zero exit: ro 0, so ra 0
        self.assertEqual((self._ra_last(I, path), self._last(I, path)[1]["ro"]), (0, 0))

        def keeps_everything(rec, status):                                          # original that neither removes nor releases
            return "orig-result"
        I, B, b, ns, path = self._ra_env(orig_finish=keeps_everything)
        b.plan.append([(20002, 700)])
        b._request(object())
        self.assertEqual(b._finish(b.children[700], 0), "orig-result")
        self.assertEqual((self._ra_last(I, path), self._last(I, path)[1]["ro"]), (0, 0))

    def test_ra_exceptions_propagate_unchanged_and_are_never_positive(self):
        class Boom(Exception):
            pass
        err = Boom("x")
        I, B, b, ns, path = self._ra_env()

        def raising(c):
            raise err
        b.plan.append(raising)
        with self.assertRaises(Boom) as cm:
            b._request(object())
        self.assertIs(cm.exception, err)
        self.assertEqual((ns["_adm"]["cnt"], ns["_adm"]["amb"]), (0, False))         # nothing registered, nothing invented
        # an exception from the original _finish after a valid admission leaves ra 0
        def fin_raises(rec, status):
            raise err
        I, B, b, ns, path = self._ra_env(orig_finish=fin_raises)
        b.plan.append([(20002, 700)])
        b._request(object())
        with self.assertRaises(Boom):
            b._finish(b.children[700], 0)
        self.assertEqual(self._ra_last(I, path), 0)

    def test_ra_request_raising_after_registration_is_never_credited(self):
        class Boom(ValueError):
            pass
        err = Boom("after registration")
        I, B, b, ns, path = self._ra_env()

        def reg_then_raise(c):
            self._ra_register(b, c, [(20002, 700)])
            raise err
        b.plan.append(reg_then_raise)
        with self.assertRaises(Boom) as cm:
            b._request(object())
        self.assertIs(cm.exception, err)
        self.assertEqual(ns["_adm"]["cnt"], 0)
        b._finish(b.children[700], 0)
        self.assertEqual(self._ra_last(I, path), 0)
        self.assertEqual(self._last(I, path)[1]["tag"], "relay_done")

    def test_ra_second_admission_in_cycle_invalidates_earlier_positive_immediately(self):
        I, B, b, ns, path = self._ra_env(per=2, ids=1)
        b.plan.append([(20002, 700)])
        b._request(object())
        b._finish(b.children[700], 0)
        self.assertEqual(self._ra_last(I, path), 1)
        b.plan.append([(20002, 701)])
        b._request(object())
        self.assertEqual((ns["_adm"]["cnt"], ns["_adm"]["amb"]), (2, True))
        ns["_snap"]("poll")
        self.assertEqual(self._ra_last(I, path), 0)
        b._finish(b.children[701], 0)
        self.assertEqual(self._ra_last(I, path), 0)

    def test_ra_observation_error_invalidates_earlier_positive_immediately(self):
        I, B, b, ns, path = self._ra_env()
        b.plan.append([(20002, 700)])
        b._request(object())
        b._finish(b.children[700], 0)
        self.assertEqual(self._ra_last(I, path), 1)
        b.children = None
        self.assertEqual(b._request(object()), "orig-req")
        self.assertTrue(ns["_adm"]["amb"])
        ns["_snap"]("poll")
        self.assertEqual(self._ra_last(I, path), 0)

    def test_ra_observation_defect_is_swallowed_and_marks_ambiguous(self):
        I, B, b, ns, path = self._ra_env()
        b.children = None                                                            # observation itself cannot read the table
        self.assertEqual(b._request(object()), "orig-req")                          # original still ran and its result is preserved
        self.assertTrue(ns["_adm"]["amb"])

    def test_ra_edit_is_observation_only_and_strictly_parsed(self):
        import json
        I = self.rt()
        s = I.AUX_REPLACEMENT
        w = s[s.index("_rq0 = b._request"):s.index("b._request = _req")]
        self.assertEqual(w.count("_rq0(conn)"), 1)
        for forbidden in ("waitpid", "os.kill", "killpg", "sleep", "settimeout", "setblocking", "getpeer", "getsockopt", "PEERCRED", "release(", "pop(",
                          "children[", "live[", "close(", "_lose_relay", "try_admit", "write("):
            self.assertNotIn(forbidden, w, forbidden)
        self.assertEqual(I.instrumented_broker_text().count("def _request("), 1)     # the production _request bytes are not edited
        self.assertIn("_EXP = {1: 20002, 2: 20001}", s)
        self.assertIn("ra", I.DIAG_KEYS)
        self.assertIn("ra", I.DIAG_BOOLS)
        for bad in ('2', '-1', 'true', '"1"', 'null', '1.0', '[1]'):
            with self.subTest(bad):
                line = self.mut(self.drec(1, "poll"), '"ra":0', '"ra":' + bad)
                self.assertEqual(I.diag_summary((line + "\n").encode()), {"status": "refused", "reason": "diag_record_schema"})
        d = json.loads(self.drec(1, "poll"))
        del d["ra"]
        self.assertEqual(I.diag_summary((json.dumps(d) + "\n").encode())["reason"], "diag_record_schema")
        self.assertEqual(I.diag_summary((self.drec(1, "poll")[:-1] + ',"ra":1}\n').encode())["status"], "refused")   # duplicate key
        self.assertIs(I.diag_summary(self.dblob(self.drec(1, "poll", ra=1)))["connections"][0]["ra"], True)
        # status categories are unchanged by the new field
        for ro in (0, 1):
            a = json.loads(self.drec(1, "exit", ro=ro, ex="nonzero", pz="abnormal_exit", sx="worker_failed"))
            self.assertEqual(I.categorize(dict(a, ra=0)), I.categorize(dict(a, ra=1)))
        worst = dict(json.loads(self.drec(1000, "terminal_report")), held=1000, pending=1000, rmap=1000, pl=1, rd=1, drop=1, tr=1, trc=1,
                     eof=1, lost=1, ex="signaled", pz="ambiguous_start", sx="worker_signaled", fc=1, ro=1, qz=1, ra=1, oc=1, oz=1)
        self.assertLessEqual(len(json.dumps(worst, separators=(",", ":"))), I.MAX_DIAG_RECORD)

    def test_fc_edit_is_observation_only(self):
        I = self.rt()
        s = I.AUX_REPLACEMENT
        import ast
        tree = ast.parse("\n".join(I._AUX_LINES))
        # exhaustive: every mention of the observation in the emitted code is an attribute call; exactly one in _fc (on _tb, arg res) and
        # one in _qz (on _t, arg _r), no keywords, no other site (no bare reference, alias or string mention)
        self.assertEqual(self.observed_sites(tree), [("_fc", "_tb", ["res"], 0), ("_qz", "_t", ["_r"], 0)])
        calls = []                                                                       # (enclosing function, argument names) of every _fc(...) call
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef):
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "_fc":
                        calls.append((fn.name, [a.id if isinstance(a, ast.Name) else None for a in n.args], len(n.keywords)))
        # the helper's own `def _fc` is a definition, not a call; exactly one call in each of the four wrapped callbacks, never _re
        self.assertEqual(sorted(calls), [("_eof", ["res"], 0), ("_ex", ["res"], 0), ("_lost", ["res"], 0), ("_tr", ["res"], 0)])
        self.assertIn("_st['res'] = res", s)
        compile(I.instrumented_broker_text(), "hoss_broker.py", "exec")

    # ---- oc / oz: outer SharedAdmission(1) task accounting on the private candidate attach (offline; real production table, stub budget) --------
    def _oa_env(self, budget_state=None):
        """_ro_env (real table, actual injected _starter/_cyc_ok/_oc/_oz) + the actual injected _poll wrapper + a budget whose ONLY surface is
        the public snapshot(). The cycle is then (re)started on the same single reservation."""
        import types
        I, B, b, ns, path, rec = self._ro_env()
        b.pending, b._pst, b._stop = {}, {}, False
        state = {"polls": 0, "raise": False}

        def real_poll(timeout=0.1):
            state["polls"] += 1
            if state["raise"]:
                raise RuntimeError("x")
        b.poll = real_poll
        lines = list(I._AUX_LINES)
        i = next(k for k, l in enumerate(lines) if l.startswith("_poll0 = "))
        j = next(k for k, l in enumerate(lines) if l == "b.poll = _poll")
        exec(compile("\n".join(lines[i:j + 1]) + "\n", "aux_poll", "exec"), ns)
        budget = types.SimpleNamespace(s=dict(used=1, capacity=1, pending=1, active=0, cleanup=0, held=0), calls=[])
        budget.s.update(budget_state or {})

        def snapshot():
            budget.calls.append("snapshot")
            return budget.s if not isinstance(budget.s, dict) else dict(budget.s)
        budget.snapshot = snapshot
        ns["_ob"] = budget
        b._stream_adm = budget
        return I, B, b, ns, path, budget, state

    def _oa_start(self, ns):
        ns["_starter"](self._qres, None, None)             # a new cycle on the one live inner reservation (held() == 1)
        return ns["_cn"]["oc"]

    def test_oc_oz_positive_only_for_one_pending_claim_then_zero_after_the_brokers_own_poll(self):
        I, B, b, ns, path, budget, state = self._oa_env()
        self.assertEqual(self._oa_start(ns), 1)
        r = self._last(I, path)[2]
        self.assertEqual((r["tag"], r["oc"], r["oz"]), ("started", 1, 0))
        b.poll()
        self.assertEqual(state["polls"], 1)                                     # the ORIGINAL poll ran once
        r = self._last(I, path)[2]
        self.assertEqual((r["tag"], r["oc"], r["oz"], r["qz"]), ("poll", 1, 0, 0))   # budget still at one: no oz
        budget.s.update(used=0, pending=0)                                      # the broker's own collection returned the slot (not the observer)
        b.poll()
        r = self._last(I, path)[2]
        self.assertEqual((r["oc"], r["oz"], r["held"]), (1, 1, 1))              # inner failed reservation stays held; oz independent of it
        self.assertEqual(set(budget.calls), {"snapshot"})                       # the observer only ever read the public snapshot
        self.assertEqual(set(r), I.DIAG_KEYS)
        # recomputed every poll, never latched
        budget.s.update(used=1, pending=1)
        b.poll()
        self.assertEqual(self._last(I, path)[2]["oz"], 0)

    def test_oc_oz_independent_of_qz_ra_ro_fc(self):
        I, B, b, ns, path, budget, state = self._oa_env()
        self.assertEqual(self._oa_start(ns), 1)
        budget.s.update(used=0, pending=0)
        b.poll()
        r = self._last(I, path)[2]
        self.assertEqual((r["oc"], r["oz"], r["qz"], r["ra"], r["ro"], r["fc"]), (1, 1, 0, 0, 0, 0))

    def test_oc_refuses_every_other_budget_shape_and_substitution(self):
        shapes = {"used2": dict(used=2), "pending0": dict(pending=0, active=1), "active": dict(pending=0, active=1), "cleanup": dict(cleanup=1),
                  "held": dict(held=1), "cap2": dict(capacity=2), "bool_used": dict(used=True), "str_pending": dict(pending="1"),
                  "none": dict(used=None), "float": dict(used=1.0), "missing": None, "not_a_dict": "x"}
        for label, over in shapes.items():
            with self.subTest(label):
                I, B, b, ns, path, budget, state = self._oa_env()
                if label == "missing":
                    del budget.s["capacity"]
                elif label == "not_a_dict":
                    budget.s = "x"
                else:
                    budget.s.update(over)
                self.assertEqual(self._oa_start(ns), 0)
                budget.s = dict(used=0, capacity=1, pending=0, active=0, cleanup=0, held=0)
                b.poll()
                self.assertEqual(self._last(I, path)[2]["oz"], 0)               # no oc this cycle: a zero budget alone proves nothing
        # a different budget object attached to the broker, a raising snapshot, or a second inner reservation
        for label in ("substituted", "no_attr", "raising", "second_reservation"):
            with self.subTest(label):
                I, B, b, ns, path, budget, state = self._oa_env()
                if label == "substituted":
                    b._stream_adm = object()
                elif label == "no_attr":
                    del b._stream_adm
                elif label == "raising":
                    budget.snapshot = lambda: (_ for _ in ()).throw(RuntimeError("x"))
                else:
                    ns["_tb"].reserve(lambda r: B.SupervisorHandle(9191))
                self.assertEqual(self._oa_start(ns), 0)
                self.assertEqual(self._last(I, path)[2]["oc"], 0)

    def test_oz_refuses_stale_substituted_interrupted_and_malformed_observations(self):
        def setup(mutate=None):
            I, B, b, ns, path, budget, state = self._oa_env()
            self.assertEqual(self._oa_start(ns), 1)
            budget.s.update(used=0, pending=0)
            if mutate:
                mutate(b, ns, budget, state)
            return I, B, b, ns, path, budget, state
        cases = {
            "substituted_budget": lambda b, ns, bud, st: setattr(b, "_stream_adm", object()),
            "stale_reservation": lambda b, ns, bud, st: ns["_cyc"].update({"o": (ns["_st"]["n"], ns["_tb"], object())}),
            "stale_cycle": lambda b, ns, bud, st: ns["_cyc"].update({"o": (99, ns["_tb"], ns["_st"]["res"])}),
            "stale_table": lambda b, ns, bud, st: ns["_cyc"].update({"o": (ns["_st"]["n"], object(), ns["_st"]["res"])}),
            "cycle_closed": lambda b, ns, bud, st: ns["_st"].update({"open": False}),
            "oc_never_observed": lambda b, ns, bud, st: ns["_obs"].update({"one": False}),
            "malformed_bool": lambda b, ns, bud, st: bud.s.update(used=False),
            "malformed_nonzero": lambda b, ns, bud, st: bud.s.update(active=1),
            "malformed_capacity": lambda b, ns, bud, st: bud.s.update(capacity=2),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                I, B, b, ns, path, budget, state = setup(mutate)
                b.poll()
                self.assertEqual(ns["_cn"]["oz"], 0)
                if label != "cycle_closed":
                    self.assertEqual(self._last(I, path)[2]["oz"], 0)
        # interrupted poll: reset before the original poll, never retained
        I, B, b, ns, path, budget, state = setup()
        b.poll()
        self.assertEqual(self._last(I, path)[2]["oz"], 1)
        state["raise"] = True
        with self.assertRaises(RuntimeError):
            b.poll()
        self.assertEqual(ns["_cn"]["oz"], 0)
        ns["_starter"](self._qres, None, None)                                  # a new cycle resets both
        self.assertEqual(ns["_cn"]["oz"], 0)
        # a previous cycle's oc never carries over to the next
        budget.s.update(used=2)
        self.assertEqual(ns["_oc"](), 0)

    @staticmethod
    def _collect_refs(code):
        """AST scan: every Name/Attribute/string/keyword mentioning a manual collection (collect, _stream_collect, ...). `collector` is fine."""
        import ast
        bad = []
        for n in ast.walk(ast.parse(code)):
            ident = n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else n.value if isinstance(n, ast.Constant) \
                and isinstance(n.value, str) else n.name if isinstance(n, (ast.FunctionDef, ast.alias)) else None
            if isinstance(ident, str) and (ident in ("collect", "_stream_collect") or ident.endswith("_collect") or ident.startswith("collect_")):
                bad.append(ident)
        return bad

    def test_collect_scan_allows_the_collector_read_and_rejects_manual_collection(self):
        I = self.rt()
        s = "\n".join(I._AUX_LINES)
        p = s[s.index("def _poll(timeout=0.1):"):s.index("b.poll = _poll")]
        self.assertEqual(self._collect_refs(p), [])
        self.assertIn("b.collector.table.held()", p)
        for label, ins in (("method", "    b.collector.collect()\n"), ("stream", "    _stream_collect(b)\n"), ("attr", "    b._stream_collect()\n"),
                           ("alias", "    _c = b.collect\n"), ("getattr", "    getattr(b, 'collect')()\n"), ("table", "    b.collector.table.collect(1)\n")):
            with self.subTest(label):
                mutated = p.replace("    _poll0(timeout)\n", "    _poll0(timeout)\n" + ins, 1)
                self.assertNotEqual(mutated, p)
                self.assertNotEqual(self._collect_refs(mutated), [])
        w = s[s.index("_BK = ("):s.index("def _qz():")]
        self.assertEqual(self._collect_refs(w), [])
        self.assertNotEqual(self._collect_refs(w + "def _x():\n    b.collector.collect()\n"), [])

    def test_oz_requires_exact_starter_time_identities_and_public_snapshot_shape(self):
        import types
        zero = dict(used=0, capacity=1, pending=0, active=0, cleanup=0, held=0)

        def started():
            I, B, b, ns, path, budget, state = self._oa_env()
            self.assertEqual(self._oa_start(ns), 1)
            budget.s.update(used=0, pending=0)
            return I, B, b, ns, path, budget, state
        # sanity: the clean case still emits oz=1
        I, B, b, ns, path, budget, state = started()
        b.poll()
        self.assertEqual(self._last(I, path)[2]["oz"], 1)
        # the SAME unrelated budget substituted into both the observer global and the broker
        I, B, b, ns, path, budget, state = started()
        other = types.SimpleNamespace(calls=[], snapshot=lambda: dict(zero))
        ns["_ob"] = other
        b._stream_adm = other
        b.poll()
        self.assertEqual(self._last(I, path)[2]["oz"], 0)
        # snapshot() detaches the broker's budget while returning zero
        I, B, b, ns, path, budget, state = started()

        def snap_detach():
            b._stream_adm = None
            return dict(zero)
        budget.snapshot = snap_detach
        b.poll()
        self.assertEqual(self._last(I, path)[2]["oz"], 0)
        # snapshot() swaps the observer global to an unrelated object while returning zero
        I, B, b, ns, path, budget, state = started()

        def snap_swap():
            ns["_ob"] = types.SimpleNamespace(snapshot=lambda: dict(zero))
            return dict(zero)
        budget.snapshot = snap_swap
        b.poll()
        self.assertEqual(self._last(I, path)[2]["oz"], 0)
        # unexpected extra key, missing key, subclass dict and bool value are all refused
        for label, snap in (("extra", dict(zero, x=0)), ("missing", {k: v for k, v in zero.items() if k != "held"}),
                            ("bool", dict(zero, used=False)), ("subclass", type("D", (dict,), {})(zero))):
            with self.subTest(label):
                I, B, b, ns, path, budget, state = started()
                budget.snapshot = lambda snap=snap: snap
                b.poll()
                self.assertEqual(self._last(I, path)[2]["oz"], 0)
        # the same applies to oc at starter time: extra key or an identity swap during snapshot yields oc=0
        I, B, b, ns, path, budget, state = self._oa_env()
        real = budget.snapshot
        budget.snapshot = lambda: dict(real(), x=1)
        self.assertEqual(self._oa_start(ns), 0)
        I, B, b, ns, path, budget, state = self._oa_env()

        def swap():
            b._stream_adm = object()
            return dict(budget.s)
        budget.snapshot = swap
        self.assertEqual(self._oa_start(ns), 0)
        I, B, b, ns, path, budget, state = self._oa_env()

        def swap_ob():
            ns["_ob"] = types.SimpleNamespace(snapshot=lambda: dict(budget.s))
            return dict(budget.s)
        budget.snapshot = swap_ob
        self.assertEqual(self._oa_start(ns), 0)

    def test_retained_identities_reset_on_new_cycle_and_never_emitted(self):
        I, B, b, ns, path, budget, state = self._oa_env()
        self.assertEqual(self._oa_start(ns), 1)
        self.assertIs(ns["_obs"]["bud"], budget)
        self.assertIs(ns["_obs"]["br"], b)
        self.assertIs(ns["_obs"]["o"], ns["_cyc"]["o"])
        budget.s.update(used=2)                                                  # next cycle's oc fails: nothing may be retained from the last
        self.assertEqual(self._oa_start(ns), 0)
        self.assertEqual((ns["_obs"]["one"], ns["_obs"]["bud"], ns["_obs"]["br"], ns["_obs"]["o"]), (False, None, None, None))
        self.assertEqual(set(self._last(I, path)[2]), I.DIAG_KEYS)               # retained objects never appear in the record
        self.assertNotIn("bud", I.DIAG_KEYS)

    def test_oc_oz_observer_never_collects_or_changes_state(self):
        I = self.rt()
        s = "\n".join(I._AUX_LINES)
        w = s[s.index("_BK = ("):s.index("def _qz():")]
        self.assertEqual(w.count(".snapshot()"), 2)                              # one read at start, one at the poll; nothing else is called on the budget
        self.assertEqual(self._collect_refs(w), [])                              # AST: no collect/_stream_collect call, alias or string mention
        self.assertEqual(w.count("b.collector.table.held()"), 0)                 # (the observer reads the captured table, not the collector)
        for forbidden in (".collect(", ".admit(", ".used(", "_tasks", "_busy", "state =", ".state", "waitpid", "os.kill", "killpg", "sleep",
                          "close(", "release(", "pop(", "del ", "setattr", "_complete", "_stream_collect", "children[", "poison", "retire"):
            self.assertNotIn(forbidden, w, forbidden)
        p = s[s.index("def _poll(timeout=0.1):"):s.index("b.poll = _poll")]
        self.assertEqual(p.count("_poll0(timeout)"), 1)
        self.assertLess(p.index("_cn['oz'] = 0"), p.index("_poll0(timeout)"))
        self.assertLess(p.index("_poll0(timeout)"), p.index("_cn['oz'] = _oz()"))
        self.assertEqual(self._collect_refs(p), [])                              # the wrapper may READ b.collector.table.held() but never collect
        self.assertIn("b.collector.table.held()", p)
        self.assertEqual(s.count("SharedAdmission(1)"), 1)
        self.assertEqual(s.count("b._candidate_stream_attach_inet(_lsn, _starter, _ob)"), 1)
        self.assertEqual(s.count("b._candidate_stream_attach_inet("), 1)        # one attach, no second start path or retry
        self.assertEqual(s.count("_inner(res, conn, report)"), 1)
        # the exact inner release condition is unchanged
        self.assertIn("if _st['open'] and b.collector.table.held() == 0:", s)
        for k in ("oc", "oz"):
            self.assertIn(k, I.DIAG_KEYS)
            self.assertIn(k, I.DIAG_BOOLS)

    def test_oc_oz_parser_is_strict_reset_and_worst_case_fits_compact_encoding(self):
        I = self.rt()
        import json
        for k in ("oc", "oz"):
            for v in (0, 1):
                self.assertEqual(I.parse_diag_record(self.drec(1, "poll", **{k: v}))[k], v)
            for bad in ('2', '-1', 'true', '"1"', 'null', '1.0', '[1]'):
                with self.subTest(k=k, bad=bad):
                    line = self.mut(self.drec(1, "poll"), '"%s":0' % k, '"%s":%s' % (k, bad))
                    self.assertEqual(I.diag_summary((line + "\n").encode()), {"status": "refused", "reason": "diag_record_schema"})
            d = json.loads(self.drec(1, "poll"))
            del d[k]
            self.assertEqual(I.diag_summary((json.dumps(d) + "\n").encode())["reason"], "diag_record_schema")
            self.assertEqual(I.diag_summary((self.drec(1, "poll")[:-1] + ',"%s":1}\n' % k).encode())["status"], "refused")   # duplicate key
            self.assertIs(I.diag_summary(self.dblob(self.drec(1, "poll", **{k: 1})))["connections"][0][k], True)
        extra = json.loads(self.drec(1, "poll"))
        extra["x"] = 1
        self.assertEqual(I.diag_summary((json.dumps(extra, separators=(",", ":")) + "\n").encode())["reason"], "diag_record_schema")
        # worst case, serialized exactly as the emitter does (compact), over every enum combination, and with the lead's anchors
        worst = dict(json.loads(self.drec(1000, "terminal_report")), held=1000, pending=1000, rmap=1000, pl=1, rd=1, drop=1, tr=1, trc=1,
                     eof=1, lost=1, ex="nonzero", pz="ambiguous_start", sx="worker_signaled", fc=1, ro=1, qz=1, ra=1, oc=1, oz=1)
        best = 0
        for pz in I.DIAG_PZ:
            for tag in I.DIAG_TAGS:
                for ex in I.DIAG_EX:
                    for sx in I.DIAG_SX:
                        best = max(best, len(json.dumps(dict(worst, pz=pz, tag=tag, ex=ex, sx=sx), separators=(",", ":"))))
        self.assertLessEqual(best, I.MAX_DIAG_RECORD)
        self.assertEqual(I.MAX_DIAG_RECORD, 256)
        # the abnormal_exit fixture used elsewhere: compact wire form fits; the spaced form would not have been a valid wire record
        fx = self.drec(1, "exit", held=1, ex="nonzero", pz="abnormal_exit", sx="worker_failed", rd=1, drop=1, rmap=0)
        self.assertLessEqual(len(fx), I.MAX_DIAG_RECORD)
        self.assertGreater(len(json.dumps(json.loads(fx))), len(fx))
        # reset: both outcomes are reported independently as plain booleans; a new starter resets both to zero
        c = I.diag_summary(self.dblob(self.drec(1, "poll", oc=1, oz=1)))["connections"][0]
        self.assertEqual((c["oc"], c["oz"]), (True, True))
        c = I.diag_summary(self.dblob(self.drec(1, "poll", oc=1, oz=0)))["connections"][0]
        self.assertEqual((c["oc"], c["oz"]), (True, False))
        I2, B, b, ns, path, budget, state = self._oa_env()
        self.assertEqual(self._oa_start(ns), 1)
        budget.s.update(used=0, pending=0)
        b.poll()
        self.assertEqual(ns["_cn"]["oz"], 1)
        budget.s.update(used=2)
        ns["_starter"](self._qres, None, None)
        self.assertEqual((ns["_cn"]["oc"], ns["_cn"]["oz"]), (0, 0))


class TwoLifetimesFixtureLogic(unittest.TestCase):
    """Docker-free guards of the opt-in two-lifetime experiment (test_jumpbox_two_lifetimes_runtime). The runtime module is imported LOCALLY so its
    opt-in class is never collected here. Fixture-level only: no Docker, no SSH, no sshd. The transition lines are executed against fakes of
    the broker/table state; this is NOT runtime evidence."""

    @staticmethod
    def rt():
        import test_jumpbox_two_lifetimes_runtime as T
        return T

    @staticmethod
    def starter(n, held=1, pending=0):
        return {"v": 1, "event": "starter", "n": n, "held": held, "pending": pending}

    @staticmethod
    def released(n, held=0, pending=0):
        return {"v": 1, "event": "released", "n": n, "held": held, "pending": pending}

    READY = {"v": 1, "event": "ready", "n": 0}

    def trans(self, **kw):
        t = {"v": 1, "event": "transition", "n": 1, "count": 1,
             "t1": {"held": 1, "live": 1, "fc": 1, "poisoned": 1, "wf": 1, "cl": 1},
             "t1b": {"held": 1, "live": 1, "fc": 1, "poisoned": 1, "wf": 1, "cl": 1},
             "t2": {"held": 0, "pending": 0, "pids": 0}, "outer_used": 0, "stable": 1}
        t.update(kw)
        return t

    # ---- default-off / wiring ----------------------------------------------------------------------------------------------------------
    def test_default_off_and_original_diagnostic_untouched(self):
        T = self.rt()
        C = T.TwoLifetimesRuntime
        self.assertEqual(bool(C.__unittest_skip__), not T.ON)
        self.assertEqual(T.ON, os.environ.get("HOSS_LIFETIMES_RUNTIME") == "1")
        self.assertEqual((T.RUN_ID_ENV, T.EVIDENCE_ENV, C.RUN_PREFIX, C.EVIDENCE_ENV), ("HOSS_LIFETIMES_RUN_ID", "HOSS_LIFETIMES_EVIDENCE",
                                                                                         "lifetimes-", "HOSS_LIFETIMES_EVIDENCE"))
        self.assertEqual(sorted(n for n in dir(C) if n.startswith("test_") and callable(getattr(C, n))), ["test_two_lifetimes"])
        I = T.I
        self.assertEqual(sorted(n for n in dir(I.InetdRuntime) if n.startswith("test_") and callable(getattr(I.InetdRuntime, n))),
                         ["test_inetd_compatibility"])
        self.assertEqual(I.EVIDENCE_ENV, "HOSS_INETD_EVIDENCE")
        self.assertEqual(I.broker_edits()[0][0], I.ANCHOR_AUX)       # the original edit set is unchanged and independent
        self.assertIs(C.CLEANUP_ARMED, False)

    def test_no_published_port_and_distinct_run_id(self):
        from unittest import mock
        T = self.rt()
        D = type("D", (T.TwoLifetimesRuntime,), {})
        with mock.patch.dict(os.environ, {"HOSS_LIFETIMES_RUN_ID": "lifetimes-fromenv"}):
            self.assertEqual(D._new_run_id(), "lifetimes-fromenv")
        os.environ.pop("HOSS_LIFETIMES_RUN_ID", None)
        rid = D._new_run_id()
        self.assertRegex(rid, T.L.RUN_ID_RE.pattern)
        D.run_id = "lifetimes-abcdef12"
        D._set_names()
        argv = D._front_run_argv()
        self.assertFalse([a for a in argv if a.startswith("--publish") or a in ("-p", "-P") or a.startswith("--network=host")])
        self.assertEqual(argv[argv.index("--network") + 1], D.net)

    # ---- instrumentation: compiles, exact-once edits, only the broker copy differs ------------------------------------------------------
    def test_instrumented_copy_compiles_and_only_the_broker_differs(self):
        T = self.rt()
        I = T.I
        d = tempfile.mkdtemp(prefix="hossjb-lt-ctx-")
        self.addCleanup(shutil.rmtree, d, True)
        for f in I.F.SRC_FILES:
            shutil.copy(os.path.join(I.JB, f), os.path.join(d, I.L.ctx_name(f)))
        r = I.patch_context_dir(d, {"hoss_broker.py": T.lifetimes_edits("lifetimes-abcdef12")})
        self.assertEqual(r["changed"], ["hoss_broker.py"])
        text = open(os.path.join(d, "hoss_broker.py"), encoding="utf-8").read()
        self.assertEqual(text.count("def _tx_try():"), 1)
        self.assertEqual(text.count("b.collector = _nc"), 1)
        self.assertNotEqual(r["original"]["hoss_broker.py"], r["instrumented"]["hoss_broker.py"])
        # the original single-lifetime instrumentation is not affected by this experiment's edits
        self.assertNotIn("_tx_try", I.instrumented_broker_text())

    def test_transition_never_emits_an_inner_release_or_uses_exit_code_permission(self):
        T = self.rt()
        src = "\n".join(T.tx_lines("lifetimes-abcdef12"))
        self.assertNotIn("_ev(", src)
        self.assertNotIn("'released'", src)
        self.assertNotIn("socket", src.replace("getsockname", ""))      # no network command, no new listener
        self.assertEqual(src.count("b.collector = _nc"), 1)
        self.assertEqual(src.count("b.poll = _poll2"), 1)

    # ---- execution of the transition lines against fakes ---------------------------------------------------------------------------------
    def tx_env(self, T, **over):
        import importlib.util
        import socket as sk
        spec = importlib.util.spec_from_file_location("hoss_broker_lt", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "jumpbox",
                                                                                   "image", "hoss_broker.py"))
        B = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(B)
        tmp = tempfile.mkdtemp(prefix="hossjb-lt-")
        self.addCleanup(shutil.rmtree, tmp, True)
        sig, ltp = os.path.join(tmp, "go"), os.path.join(tmp, "lt")

        class Res:
            poisoned, outcome, cleanup = "failed", "worker_failed", "clean"

        class Tab:
            terminal_report = channel_eof = supervisor_exit = supervisor_lost = None
            h = 1
            def held(self): return self.h
            def is_live(self, r): return True
            def failed_worker_cleanup_observed(self, r): return True

        class Col:
            def __init__(self, t): self.table = t
            def pending(self): return 0
            def pids(self): return []

        class Adm:
            def used(self): return 0
            def snapshot(self): return {"used": 0, "capacity": 1, "pending": 0, "active": 0, "cleanup": 0, "held": 0}

        class Bk:
            pass
        res, tab = Res(), Tab()
        b = Bk()
        b.sel, b.listener, b.adm, b._stream, b._stream_adm, b._stream_starter = object(), sk.socket(), object(), sk.socket(), Adm(), object()
        for s in (b.listener, b._stream):
            self.addCleanup(s.close)
        b.collector = Col(tab)
        b.poll = lambda timeout=0.1: None
        # production-shaped: terminal_report delivered a complete clean frame at EOF; channel_eof (eof=1) means the frame was MISSING
        cn = {"fc": 1, "ro": 1, "ra": 1, "oc": 1, "oz": 1, "tr": 1, "trc": 1, "eof": 0, "lost": 0, "ex": "nonzero", "pz": "abnormal_exit",
              "sx": "worker_failed", "qz": 1}
        st = {"n": 1, "open": True, "res": res}
        cyc = {"o": (1, tab, res)}
        adm = {"cnt": 1, "amb": False}
        cbs = [lambda *a: None for _ in range(4)]
        ns = dict(over)
        pre = over.get("pre_signal")
        if pre:
            open(sig, "wb").write(b"x")
        src = ("def main(b, _st, _cyc, _cn, _adm, _ob, _qz, _sk, _cyc_ok, _tr, _eof, _ex, _lost):\n    _tb = None\n"
               "    _tr0 = _eof0 = _ex0 = _lost0 = None\n    "
               + "\n    ".join(T.tx_lines("lifetimes-abcdef12", lt_path=ltp, sig_path=sig, owner_uid=os.getuid()))
               + "\n    return {'tb': lambda: _tb, 'ob': _ob, 'lt_fd': _lt_fd}\n")
        g = {"os": os, "json": json, "stat": __import__("stat"), "ConnectionReservations": B.ConnectionReservations,
             "SupervisorCollector": B.SupervisorCollector}
        exec(compile(src, "tx", "exec"), g)
        out = g["main"](b, st, cyc, cn, adm, b._stream_adm, over.get("qz", lambda: 1), lambda s: True, over.get("cyc_ok", lambda o: True), *cbs)

        def _close_lt(fd=out["lt_fd"]):          # the injected diagnostic descriptor must not leak out of the test
            try:
                os.close(fd)
            except OSError:
                pass
        self.addCleanup(_close_lt)
        return dict(b=b, st=st, cn=cn, tab=tab, res=res, cbs=cbs, sig=sig, lt=ltp, B=B, out=out, T=T)

    def sock(self):
        import socket as sk
        s = sk.socket()
        self.addCleanup(s.close)
        return s

    def test_generated_edit_attaches_before_identity_capture(self):
        """The generated AUX replacement must attach the stream ONCE, before the transition block captures _ident()/ready; run the real
        generated ordering against an initially unattached stream (b._stream None until the attach line runs)."""
        T = self.rt()
        lines = T.lifetimes_edits("lifetimes-abcdef12")[0][1].split("\n")
        idx = [i for i, l in enumerate(lines) if "b._candidate_stream_attach_inet(" in l]
        self.assertEqual(len(idx), 1)
        self.assertLess(idx[0], next(i for i, l in enumerate(lines) if l.strip() == "_id0 = _ident()"))
        self.assertLess(idx[0], next(i for i, l in enumerate(lines) if "'event': 'ready'" in l))
        # execute: attach line + tx block, with a fake b whose _stream is None until attach is called
        import socket as sk
        tmp = tempfile.mkdtemp(prefix="hossjb-lt-ord-")
        self.addCleanup(shutil.rmtree, tmp, True)

        class Adm:
            def used(self): return 0
            def snapshot(self): return {}

        class Bk:
            _stream = None
            sel = listener = adm = _stream_adm = _stream_starter = object()
            def poll(self, timeout=0.1): pass
            def _candidate_stream_attach_inet(self, lsn, starter, ob):
                self._stream = lsn
        b = Bk()
        b.listener = sk.socket()
        self.addCleanup(b.listener.close)
        lsn = sk.socket()
        lsn.bind(("127.0.0.1", 0))
        self.addCleanup(lsn.close)
        txl = [l for l in lines if l.strip()]
        src = ("def main(b, _lsn, _starter, _ob, _st, _cyc, _cn, _adm, _qz, _sk, _cyc_ok, _tr, _eof, _ex, _lost):\n    _tb = None\n"
               "    _tr0 = _eof0 = _ex0 = _lost0 = None\n    " + "\n    ".join(txl[txl.index(lines[idx[0]]):]) + "\n    return _lt_fd\n")
        # the attach line precedes the tx lines in the generated text, so the extracted tail starts with the attach
        g = {"os": os, "json": json, "stat": stat, "ConnectionReservations": object, "SupervisorCollector": object}
        T_lt = os.path.join(tmp, "lt")
        src = src.replace("'/run/hoss/lifetimes-evidence'", repr(T_lt)).replace('"/run/hoss/lifetimes-evidence"', repr(T_lt))
        exec(compile(src, "ord", "exec"), g)
        fd = g["main"](b, lsn, object(), Adm(), {}, {}, {}, {}, lambda: 1, lambda s: True, lambda o: True, None, None, None, None)
        self.addCleanup(os.close, fd)
        self.assertIs(b._stream, lsn)                        # attached before _ident() dereferenced b._stream.fileno()

    def sig_write(self, e, data=None, mode=0o600):
        T = e["T"]
        with open(e["sig"], "wb") as fh:
            fh.write(T.signal_bytes("lifetimes-abcdef12") if data is None else data)
        os.chmod(e["sig"], mode)

    def lt_of(self, e):
        return e["T"].parse_lt(open(e["lt"], "rb").read())

    def test_transition_requires_the_valid_signal(self):
        T = self.rt()
        e = self.tx_env(T)
        old = e["b"].collector
        e["b"].poll(0.1)
        self.assertIs(e["b"].collector, old)                              # no signal: nothing happens
        for label, kw in (("wrong-content", dict(data=b"ok op2 1 other-run\n")), ("group-readable", dict(mode=0o640)), ("empty", dict(data=b""))):
            with self.subTest(label):
                self.sig_write(e, **kw)
                e["b"].poll(0.1)
                self.assertIs(e["b"].collector, old)
                os.unlink(e["sig"])
        os.symlink("/etc/hostname", e["sig"])
        e["b"].poll(0.1)
        self.assertIs(e["b"].collector, old)
        self.assertEqual([r["event"] for r in self.lt_of(e)], ["ready"])

    def test_signal_present_before_any_start_is_never_honoured(self):
        T = self.rt()
        e = self.tx_env(T, pre_signal=True)
        self.sig_write(e)
        old = e["b"].collector
        for _ in range(3):
            e["b"].poll(0.1)
        self.assertIs(e["b"].collector, old)

    def test_positive_single_transition_preserves_original_and_rebinds(self):
        T = self.rt()
        e = self.tx_env(T)
        old, ob = e["b"].collector, e["b"]
        before = (ob.sel, ob.listener, ob.adm, ob._stream, ob._stream_adm, ob._stream_starter)
        self.sig_write(e)
        e["b"].poll(0.1)
        new = e["b"].collector
        self.assertIsNot(new, old)
        self.assertIsInstance(new, e["B"].SupervisorCollector)
        self.assertEqual((new.table.held(), new.pending(), new.pids()), (0, 0, []))
        self.assertEqual((ob.sel, ob.listener, ob.adm, ob._stream, ob._stream_adm, ob._stream_starter), before)   # endpoint/selector/admissions unchanged
        self.assertEqual((e["tab"].held(), e["st"]["open"]), (1, False))   # original stays held; no release is emitted
        self.assertEqual([getattr(new.table, a) for a in ("terminal_report", "channel_eof", "supervisor_exit", "supervisor_lost")], e["cbs"])
        self.assertEqual(old.table.terminal_report, None)                  # the original table is not rebound or touched
        lt = self.lt_of(e)
        s = T.analyze_lifetimes([self.starter(1)], lt)
        self.assertEqual((s["transitions"], s["original_compat"]), (1, "failed_held"))
        # once only: any further poll, with the signal still valid, changes nothing
        for _ in range(3):
            e["b"].poll(0.1)
        self.assertIs(e["b"].collector, new)
        self.assertEqual(len([r for r in self.lt_of(e) if r["event"] == "transition"]), 1)

    def test_not_ready_evidence_blocks_the_transition(self):
        T = self.rt()
        for label, mut in (("fc", lambda e: e["cn"].update(fc=0)), ("ro", lambda e: e["cn"].update(ro=0)), ("ra", lambda e: e["cn"].update(ra=0)),
                           ("oz", lambda e: e["cn"].update(oz=0)), ("eof-missing-frame", lambda e: e["cn"].update(eof=1)),
                           ("no-report", lambda e: e["cn"].update(tr=0)), ("invalid-report", lambda e: e["cn"].update(trc=0)),
                           ("lost", lambda e: e["cn"].update(lost=1)), ("ex-zero", lambda e: e["cn"].update(ex="zero")),
                           ("ex-signaled", lambda e: e["cn"].update(ex="signaled")), ("pz-none", lambda e: e["cn"].update(pz="none")),
                           ("pz-bad-report", lambda e: e["cn"].update(pz="bad_report")),
                           ("sx", lambda e: e["cn"].update(sx="ok")), ("sx-signaled", lambda e: e["cn"].update(sx="worker_signaled")), ("not-failed", lambda e: setattr(e["res"], "outcome", "clean")),
                           ("not-poisoned", lambda e: setattr(e["res"], "poisoned", None)), ("held0", lambda e: setattr(e["tab"], "h", 0)),
                           ("open", lambda e: e["st"].update(open=False)), ("second-cycle", lambda e: e["st"].update(n=2)),
                           ("endpoint", lambda e: setattr(e["b"], "_stream", self.sock()))):
            with self.subTest(label):
                e = self.tx_env(T)
                old = e["b"].collector
                self.sig_write(e)
                mut(e)
                e["b"].poll(0.1)
                self.assertIs(e["b"].collector, old)
                self.assertEqual([r["event"] for r in self.lt_of(e)], ["ready"])
        e = self.tx_env(T, qz=lambda: 0)                                    # broker work not drained
        old = e["b"].collector
        self.sig_write(e)
        e["b"].poll(0.1)
        self.assertIs(e["b"].collector, old)
        e = self.tx_env(T, cyc_ok=lambda o: False)                          # cycle binding not proven
        old = e["b"].collector
        self.sig_write(e)
        e["b"].poll(0.1)
        self.assertIs(e["b"].collector, old)
        e = self.tx_env(T)                                                  # ready state later: still exactly one transition afterwards
        old = e["b"].collector
        self.sig_write(e)
        e["cn"].update(fc=0)
        e["b"].poll(0.1)
        self.assertIs(e["b"].collector, old)
        e["cn"].update(fc=1)
        e["b"].poll(0.1)
        self.assertIsNot(e["b"].collector, old)

    # ---- strict evidence: missing / inconsistent / refusal / once-only / positive ---------------------------------------------------------
    def test_lifetime_evidence_is_strict(self):
        import json as j
        T = self.rt()
        I = T.I
        ok = j.dumps(self.READY) + "\n"
        self.assertEqual(T.parse_lt(ok.encode()), [self.READY])
        for label, blob, code in (("none", None, "lifetime_evidence_missing"), ("truncated", ok.encode()[:-1], "lifetime_evidence_truncated"),
                                  ("garbage", b"x\n", "lt_record_malformed"), ("dup-key", b'{"v":1,"v":1,"event":"ready","n":0}\n', "lt_record_malformed"),
                                  ("extra-field", b'{"v":1,"event":"ready","n":0,"x":1}\n', "lt_record_schema"),
                                  ("bool-int", b'{"v":1,"event":"ready","n":false}\n', "lt_record_schema"),
                                  ("bad-event", b'{"v":1,"event":"released","n":0}\n', "lt_record_schema"),
                                  ("version", b'{"v":2,"event":"ready","n":0}\n', "lt_record_malformed"),
                                  ("too-many", (ok * 9).encode(), "lifetime_evidence_too_many_records")):
            with self.subTest(label):
                with self.assertRaises(I.EvidenceError) as c:
                    T.parse_lt(blob if isinstance(blob, bytes) or blob is None else blob.encode())
                self.assertEqual(str(c.exception), code)
        t = self.trans()
        t["t1"] = dict(t["t1"], extra=1)
        with self.assertRaises(I.EvidenceError):
            T.parse_lt((j.dumps(t) + "\n").encode())

    def test_analysis_positive_refusals_and_once_only(self):
        T = self.rt()
        I = T.I
        R, S1, S2, X = self.READY, self.starter(1), self.starter(2), self.trans()
        good = T.analyze_lifetimes([S1, S2, self.released(2)], [R, X])
        self.assertEqual(good, {"starts": 2, "transitions": 1, "released": [2], "open": None, "original_compat": "failed_held"})
        self.assertEqual(T.analyze_lifetimes([S1, S2], [R, X])["open"], 2)       # second still open: reported, not a failure
        clean = T.analyze_lifetimes([S1, self.released(1), S2, self.released(2)], [R])
        self.assertEqual((clean["transitions"], clean["original_compat"]), (0, "clean_release"))   # no transition needed
        bad = (("missing-lt", [S1], None, "lifetime_evidence_missing"), ("missing-events", None, [R], "evidence_missing"),
               ("no-ready", [S1], [X], "lifetime_ready_missing_or_repeated"), ("two-ready", [S1], [R, R], "lifetime_ready_missing_or_repeated"),
               ("repeat", [S1, S2], [R, X, X], "transition_repeated"),
               ("second-no-transition", [S1, S2], [R], "starter_while_slot_unreleased"),
               ("starter-while-open", [S1, S1], [R], "sequence_gap"),
               ("extra-start", [S1, S2, self.starter(3)], [R, X], "extra_start"),
               ("gap", [S2], [R], "sequence_gap"),
               ("transition-after-clean", [S1, self.released(1)], [R, X], "transition_without_unreleased_first_start"),
               ("transition-no-start", [], [R, X], "transition_without_unreleased_first_start"),
               ("not-held", [self.starter(1, held=0)], [R], "starter_without_reservation_held"),
               ("pending", [self.starter(1, pending=1)], [R], "starter_pending_not_zero"),
               ("orphan-release", [self.released(1)], [R], "release_without_starter"),
               ("dirty-release", [S1, self.released(1, held=1)], [R], "release_not_clean"),
               ("orig-not-failed", [S1, S2], [R, self.trans(t1=dict(X["t1"], wf=0))], "transition_original_not_exact_failed_cleanup"),
               ("orig-no-fc", [S1, S2], [R, self.trans(t1=dict(X["t1"], fc=0))], "transition_original_not_exact_failed_cleanup"),
               ("orig-changed", [S1, S2], [R, self.trans(t1b=dict(X["t1b"], held=0))], "transition_original_changed"),
               ("new-not-fresh", [S1, S2], [R, self.trans(t2={"held": 1, "pending": 0, "pids": 0})], "transition_new_lifetime_not_fresh"),
               ("outer-busy", [S1, S2], [R, self.trans(outer_used=1)], "transition_outer_budget_not_zero"),
               ("endpoint-moved", [S1, S2], [R, self.trans(stable=0)], "transition_endpoint_not_stable"),
               ("count-2", [S1, S2], [R, self.trans(count=2)], "transition_not_once"))
        for label, recs, lt, code in bad:
            with self.subTest(label):
                with self.assertRaises(I.EvidenceError) as c:
                    T.analyze_lifetimes(recs, lt)
                self.assertEqual(str(c.exception), code)

    def test_client_classification_and_lifetime_collection(self):
        T = self.rt()
        self.assertEqual(T.classify_client(0, b"op2\n", b"", b"op2"), "ok")
        self.assertEqual(T.classify_client(0, b"op1\n", b"", b"op2"), "unexpected_output")      # exact operator attribution
        self.assertEqual(T.classify_client(0, b"op2 extra\n", b"", b"op2"), "unexpected_output")
        self.assertNotEqual(T.classify_client(255, b"", b"x", b"op2"), "ok")
        base = {"held": 1, "pending": 0, "ex": "nonzero", "sx": "worker_failed", "pz": "abnormal_exit", "worker": "exit255", "fc": True, "ro": True,
                "ra": True, "oc": True, "oz": True, "qz": True, "tr": True, "trc": True, "eof": False}
        self.assertTrue(T.collected(base))
        for k, v in (("fc", False), ("oz", False), ("ra", False), ("eof", True), ("tr", False), ("trc", False), ("sx", "ok"),
                     ("sx", "worker_signaled"), ("ex", "zero"), ("ex", "signaled"), ("pz", "none"), ("pz", "bad_report"), ("pending", 1)):
            with self.subTest(k=k):
                self.assertFalse(T.collected(dict(base, **{k: v})))
        self.assertFalse(T.collected(None))
        self.assertTrue(T.collected(dict(base, held=0, ex="zero", pz="none")))
        self.assertFalse(T.collected(dict(base, held=0, ex="zero", pz="none", trc=False)))
        self.assertIsNone(T.lifetime_view({"status": "absent"}, 1))
        self.assertIsNone(T.lifetime_view({"status": "ok", "connections": [{"n": 2}]}, 1))

    def test_readiness_uses_no_client_session_and_signal_is_file_only(self):
        import inspect
        T = self.rt()
        C = T.TwoLifetimesRuntime
        rd = inspect.getsource(C._await_ready)
        self.assertNotIn("self.ssh(", rd)                                    # a readiness session would consume one of the two starts
        sg = inspect.getsource(C._signal)
        self.assertIn("docker", sg)
        self.assertNotIn("curl", sg)
        self.assertEqual(T.signal_bytes("lifetimes-abcdef12"), b"ok op2 1 lifetimes-abcdef12\n")
        case = inspect.getsource(C._case)
        self.assertEqual(case.count("self._client("), 2)                     # two clients, no loop and no retry
        self.assertLess(case.index("self._client(2"), case.index("self._signal()"))
        self.assertLess(case.index("self._signal()"), case.index("self._client(1"))


if __name__ == "__main__":
    unittest.main()
