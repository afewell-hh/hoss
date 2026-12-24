"""#83 front process-budget MEASUREMENT diagnostic (INSTRUMENTED-IMAGE, component-only, separately opt-in, UNRUN by the implementer: no docker in the agent job).

    cd appliance/tests && HOSS_LIMITS_RUNTIME=1 [HOSS_LIMITS_RUN_ID=<unique id>] [HOSS_LIMITS_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] \
        python3 -m unittest -v test_jumpbox_limits_runtime.LimitsRuntime

Scope. ONE benign owned SSH measurement against the real frontend image fixture (test_jumpbox_front_runtime.FrontRuntime hooks). The image
is built from an INSTRUMENTED COPY of the build context; the production files in the repository are never modified and the default
fixture behaves exactly as before. The instrumentation records, as plain integers only (private, strictly versioned record, v=1):
  * the ADMITTED CLIENT (hoss-front ForceCommand run by sshd as the operator): its own real uid and soft/hard RLIMIT_NPROC / RLIMIT_NOFILE,
    written to the client's stderr (which sshd relays to the external ssh client) ONLY after the broker admitted the session;
  * the CONFINED TRANSPORT inside Broker._spawn's preexec function, as its LAST step (after the uid drop and the parent guard, immediately
    before exec): self uid, soft/hard NPROC/NOFILE, written to a root-owned 0600 file under the control volume through a descriptor opened
    BEFORE the uid drop. The broker spawns the transport BEFORE it sends the positive reply.
Claims: the values of the preexec of a real admitted session. NOT claimed: post-exec limits, an unchanged (production-bytes) image,
installed behaviour, all-state PID budgets, Flatcar/k3s. Evidence is strict: exactly one record of each role, exact key set, integer types,
bounded values, wrong version refused; anything else is refused with a fixed reason code and raw data never enters an exception or a log.
Run identity / cleanup interface: the lead workflow supplies a unique HOSS_LIMITS_RUN_ID ([a-z0-9-], 8-32 chars) BEFORE setup (generated
and recorded as such when absent). Every container/volume/network/image name AND the ownership label derive from it. A preflight checks
the exact names and the exact label; only when ALL checks succeed is cleanup armed. On refusal/query failure no Docker command of any kind
runs (sanitized failure evidence only). Once armed, cleanup removes only recorded objects and label-listed containers, with bounded
timeouts, then verifies absence by label.
Not done here: process/host inspection, cross-user probes, signals, saturation, the old FrontRuntime cases (disabled in this class).
Evidence carries the exact source SHA, per-file original and instrumented context hashes, the diagnostic source hashes and the image id; never keys.
"""
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import time
import unittest

from helpers import ROOT
import test_jumpbox_front_runtime as F
from test_jumpbox_broker_runtime import QueryFailed, qc

JB = os.path.join(ROOT, "jumpbox", "image")
ON = os.environ.get("HOSS_LIMITS_RUNTIME") == "1"
PREFIX = "HOSS-LIMITS-CLIENT "
EVIDENCE_PATH = "/run/hoss/limits-evidence"
MAX_RECORD = 512
VERSION = 1
LIMIT_MAX = 1 << 32           # RLIM_INFINITY reads as -1 / 2**64-1 in Python: both are outside [0, LIMIT_MAX] and refused
KEYS = {"v", "role", "uid", "nproc", "nofile"}
RUN_ID_ENV = "HOSS_LIMITS_RUN_ID"
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{7,31}$")
SCOPE = "instrumented-image component-only (preexec limits); not production bytes; not installed"
INTENDED_CHANGED = ("hoss_broker.py", "hoss_front_client.py")

BROKER_ANCHOR_OPEN = "            os.setgroups([])\n"
BROKER_ANCHOR_RECORD = "                os._exit(127)\n"          # last statement of Broker._spawn's pre(): the parent guard
CLIENT_ANCHOR = "    # admitted: forward terminal resizes"       # first line after the positive admission branch, before resize handling

BROKER_OPEN = (
    "            _ev_fd = os.open(%r, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)   # DIAGNOSTIC (root, before the uid drop)\n"
    % EVIDENCE_PATH)
BROKER_RECORD = (
    "            os.write(_ev_fd, (json.dumps({'v': 1, 'role': 'transport', 'uid': os.getuid(), "
    "'nproc': list(resource.getrlimit(resource.RLIMIT_NPROC)), 'nofile': list(resource.getrlimit(resource.RLIMIT_NOFILE))}) + '\\n').encode())   # DIAGNOSTIC\n"
    "            os.close(_ev_fd)\n")
CLIENT_RECORD = (
    "    sys.stderr.write(%r + json.dumps({'v': 1, 'role': 'client', 'uid': os.getuid(), "
    "'nproc': list(__import__('resource').getrlimit(__import__('resource').RLIMIT_NPROC)), "
    "'nofile': list(__import__('resource').getrlimit(__import__('resource').RLIMIT_NOFILE))}) + '\\n')   # DIAGNOSTIC\n" % PREFIX)


class PatchError(Exception):
    pass


class EvidenceError(Exception):
    """Carries a fixed reason code only; never raw data."""


def instrument(text, edits):
    """edits: [(anchor, replacement_text, 'after'|'before')]. Every anchor must occur EXACTLY once or the patch is refused."""
    for anchor, add, where in edits:
        if text.count(anchor) != 1:
            raise PatchError("anchor_not_unique")
        text = text.replace(anchor, anchor + add if where == "after" else add + anchor)
    return text


def broker_edits():
    return [(BROKER_ANCHOR_OPEN, BROKER_OPEN, "before"), (BROKER_ANCHOR_RECORD, BROKER_RECORD, "after")]


def client_edits():
    return [(CLIENT_ANCHOR, CLIENT_RECORD, "before")]


def sha_text(t):
    return hashlib.sha256(t.encode()).hexdigest()


def ctx_name(src):
    return "Dockerfile" if src == "Containerfile.front" else src


def ctx_hashes(d):
    return {n: F.sha(os.path.join(d, n)) for n in sorted(os.listdir(d))}


def ctx_digest(h):
    x = hashlib.sha256()
    for n in sorted(h):
        x.update(n.encode() + b"\0" + h[n].encode() + b"\n")
    return x.hexdigest()


def patch_context_dir(ctx, edits_map=None):
    """Instrument the COPIED build context. Refuses unless the context is exactly the six production copies beforehand and exactly the
    two intended files differ afterwards. Returns the full per-file original/instrumented hashes."""
    edits_map = edits_map or {"hoss_broker.py": broker_edits(), "hoss_front_client.py": client_edits()}
    prod = {ctx_name(f): F.sha(os.path.join(JB, f)) for f in F.SRC_FILES}
    before = ctx_hashes(ctx)
    if sorted(before) != sorted(prod):
        raise PatchError("context_file_set")
    if before != prod:
        raise PatchError("context_not_production_copy")
    for fn, edits in edits_map.items():
        if fn not in before:
            raise PatchError("unknown_context_file")
        p = os.path.join(ctx, fn)
        with open(p, encoding="utf-8") as fh:
            orig = fh.read()
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(instrument(orig, edits))          # PatchError => setup fails, nothing is built
    after = ctx_hashes(ctx)
    changed = sorted(n for n in after if after[n] != before[n])
    if changed != sorted(INTENDED_CHANGED):
        raise PatchError("unintended_context_change")
    return {"ok": True, "original": before, "instrumented": after, "changed": changed,
            "original_context_sha256": ctx_digest(before), "instrumented_context_sha256": ctx_digest(after)}


def _limit(v):
    return isinstance(v, list) and len(v) == 2 and all(type(x) is int and 0 <= x <= LIMIT_MAX for x in v)


def _no_dups(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d


def _decode(b):
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_record(line, role):
    """One JSON record line -> dict, or EvidenceError(code). Failures are raised OUTSIDE any except block: no chained raw data."""
    if len(line) > MAX_RECORD:
        raise EvidenceError("record_too_large")
    r, bad = None, False
    try:
        r = json.loads(line, object_pairs_hook=_no_dups)
    except (ValueError, UnicodeDecodeError, RecursionError):
        bad = True
    if bad:
        raise EvidenceError("record_malformed")
    if not isinstance(r, dict) or set(r) != KEYS or r["role"] != role or type(r["uid"]) is not int \
            or not _limit(r["nproc"]) or not _limit(r["nofile"]):
        raise EvidenceError("record_schema")
    if type(r["v"]) is not int or r["v"] != VERSION:
        raise EvidenceError("record_version")
    return r


def parse_client(stderr):
    """The client's stderr must be EXACTLY one prefixed record line (nothing else, not even blank lines)."""
    if len(stderr) > MAX_RECORD + len(PREFIX) + 2:
        raise EvidenceError("client_output_too_large")
    text = _decode(stderr)
    if text is None:
        raise EvidenceError("client_output_malformed")
    lines = text.split("\n")
    if len(lines) != 2 or lines[1] != "" or not lines[0].startswith(PREFIX):
        raise EvidenceError("client_record_count")
    return parse_record(lines[0][len(PREFIX):], "client")


def parse_transport(blob):
    if len(blob) > MAX_RECORD + 1:
        raise EvidenceError("transport_file_too_large")
    text = _decode(blob)
    if text is None:
        raise EvidenceError("transport_file_malformed")
    lines = text.split("\n")
    if len(lines) != 2 or lines[1] != "":
        raise EvidenceError("transport_record_count")
    return parse_record(lines[0], "transport")


def check_limits(rec, uid, nproc, nofile):
    if rec["uid"] != uid:
        raise EvidenceError("%s_wrong_uid" % rec["role"])
    if rec["nproc"] != [nproc, nproc] or rec["nofile"] != [nofile, nofile]:
        raise EvidenceError("%s_wrong_limits" % rec["role"])
    return {"uid": rec["uid"], "nproc": rec["nproc"], "nofile": rec["nofile"]}


READY_BUDGET = 60             # unchanged from the default fixture
READY_STEP = 1
READY_ATTEMPT_TIMEOUT = 20
CONTAINER_STATES = ("running", "exited", "created", "paused", "restarting", "dead", "removing")
REFUSALS = ("busy", "identities", "denied", "spawn_failed")
REFUSAL_RE = re.compile(rb"hoss-front: refused \(([a-z_]{1,39})\)")


def classify_attempt(rc, out, err):
    """One completed readiness attempt -> (fixed code, admitted-client-marker-seen). Success needs rc 0 AND exactly the op2 identity.
    rc 255 / other nonzero codes are NOT interpreted as authentication or relay results. Raw bytes are never returned."""
    marker = any(l.startswith(PREFIX.encode()) for l in err.split(b"\n"))
    if rc == 0:
        return ("ok" if out.strip() == b"op2" else "unexpected_output"), marker
    m = REFUSAL_RE.search(err)
    if m:
        why = m.group(1).decode()
        return ("refused_" + why if why in REFUSALS else "refused_other"), marker
    if b"hoss-front: broker unavailable" in err:
        return "broker_unavailable", marker
    if rc == 255:
        return "ssh_error_unclassified", marker
    return "nonzero_exit", marker


EXIT_RE = re.compile(rb"([0-9]{1,3}) (true|false)\n?")
MAX_LOG = 16384
# Fixed allowlist of the broker's own startup messages (hoss_broker.main_front). Only the CATEGORY is ever recorded; the variable
# tail of a line (exception text, paths) is never kept. A line must match in full, from its start.
STARTUP_PATTERNS = (
    ("bad_arguments", re.compile(rb"hoss-broker: takes no arguments")),
    ("not_pid1", re.compile(rb"hoss-broker: refusing to run: not PID 1 of a private PID namespace")),
    ("not_root", re.compile(rb"hoss-broker: must run as root; refusing to start")),
    ("staging_failed", re.compile(rb"hoss-broker: trusted-material staging failed: .*; refusing to start")),
    ("staged_material_unsafe", re.compile(rb"hoss-broker: staged control material missing/unsafe; refusing to start")),
    ("refused_to_start", re.compile(rb"hoss-broker: refusing to start: .*")),
    ("sshd_start_failed", re.compile(rb"hoss-broker: cannot start the authentication sshd: .*")),
    ("sshd_exited", re.compile(rb"hoss-broker: authentication sshd exited; shutting down.*")),
)


def parse_exit(blob):
    """'<code> <oom>' from the fixed inspect format -> (int 0..255 | "unknown", "yes"|"no"|"unknown"). Anything else is unknown."""
    if not isinstance(blob, bytes) or len(blob) > 16:
        return "unknown", "unknown"
    m = EXIT_RE.fullmatch(blob)
    if not m or int(m.group(1)) > 255:
        return "unknown", "unknown"
    return int(m.group(1)), ("yes" if m.group(2) == b"true" else "no")


def classify_startup(blob):
    """Raw bounded log bytes -> one fixed category (first matching line) or "unknown". The raw text is never returned."""
    if not isinstance(blob, bytes):
        return "unknown"
    for line in blob[:MAX_LOG].split(b"\n"):
        line = line.rstrip(b"\r")
        for cat, rx in STARTUP_PATTERNS:
            if rx.fullmatch(line):
                return cat
    return "unknown"


def run_readiness(probe, front_status, backend_status, transport_seen, now, sleep, budget, step, front_info=None, front_log=None):
    """Bounded readiness poll. probe() -> (rc, stdout_bytes, stderr_bytes); the status/transport callables return a state, None, or raise.
    Returns a sanitized summary: fixed codes, integers and enumerated states only (never raw output or exception text)."""
    ev = {"v": 1, "stage": "poll", "attempts": 0, "outcomes": {}, "last": None, "client_marker": "unknown", "front": "unknown",
          "backend": "unknown", "transport_record": "unknown", "outcome": "unknown", "reason": "not_run"}
    end, completed, marker = now() + budget, 0, False
    while True:
        ev["attempts"] += 1
        code = None
        try:
            res = probe()
        except subprocess.TimeoutExpired:           # must precede SubprocessError
            code = "timeout"
        except (OSError, subprocess.SubprocessError, ValueError):
            code = "exec_error"
        if code is None:
            if not (isinstance(res, tuple) and len(res) == 3 and type(res[0]) is int and isinstance(res[1], bytes) and isinstance(res[2], bytes)):
                code = "exec_error"
            else:
                completed += 1
                code, m = classify_attempt(*res)
                marker = marker or m
        ev["outcomes"][code] = ev["outcomes"].get(code, 0) + 1
        ev["last"] = code
        if code == "ok" or now() >= end:
            break
        sleep(step)
    ev["stage"] = "diagnose"

    def state(fn):
        try:
            v = fn()
        except (OSError, subprocess.SubprocessError, ValueError):
            return "unknown"
        return v if v in CONTAINER_STATES else "unknown"
    ev["front"], ev["backend"] = state(front_status), state(backend_status)
    ev["client_marker"] = "yes" if marker else ("no" if completed else "unknown")
    if ev["front"] == "running":                    # never query an exec on a container that is not known to be running
        try:
            t = transport_seen()
        except (OSError, subprocess.SubprocessError, ValueError):
            t = None
        ev["transport_record"] = "yes" if t is True else ("no" if t is False else "unknown")
    if ev["front"] == "exited":                     # only the owned, exited front: bounded exit status, OOM flag, fixed startup category
        def grab(fn):
            if fn is None:
                return None
            try:
                return fn()
            except (OSError, subprocess.SubprocessError, ValueError):
                return None
        ev["front_exit"], ev["front_oom"] = parse_exit(grab(front_info))
        ev["front_startup"] = classify_startup(grab(front_log))
    last = ev["last"]
    if last == "ok":
        ev["outcome"], ev["reason"] = "success", "ok"
    elif last.startswith("refused_") or last == "broker_unavailable":
        ev["outcome"], ev["reason"] = "refusal", last
    elif last == "timeout":
        ev["outcome"], ev["reason"] = "timeout", last
    else:
        ev["outcome"], ev["reason"] = "unknown", last
    ev["stage"] = "done"
    return ev


def broker_constants():
    spec = importlib.util.spec_from_file_location("limits_broker_consts", os.path.join(JB, "hoss_broker.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@unittest.skipUnless(ON, "set HOSS_LIMITS_RUNTIME=1 (needs docker, ssh-keygen)")
class LimitsRuntime(F.FrontRuntime):
    """Reuses the real frontend fixture; only the measurement test runs. Inherited cases are disabled (see below)."""
    __unittest_skip__ = False            # the parent's skip flag (front opt-in) must not leak into this separately opted-in class
    RUN_PREFIX = "limits-"
    EVIDENCE_ENV = "HOSS_LIMITS_EVIDENCE"
    STRICT_EVIDENCE = True
    SCOPE = SCOPE
    CLEANUP_ARMED = False                # armed ONLY by a fully successful preflight

    @classmethod
    def _new_run_id(cls):
        v = os.environ.get(RUN_ID_ENV)
        cls.run_id_source = "env" if v else "generated"
        return v if v else "limits-%d-%d" % (os.getpid(), int(time.time()))

    @classmethod
    def _name_tag(cls):
        return cls.run_id                # every generated name carries the unique run id: no shared-prefix or pid-only names

    @classmethod
    def _preflight_queries(cls):
        names = {"container": [cls.front, cls.be, cls.cl], "volume": [cls.vol_ctl, cls.vol_be, cls.vol_cl, cls.vol_bnd],
                 "network": [cls.net], "image": [cls.image, cls.side]}
        q = []
        for nm in names["container"]:
            q.append(("name_collision", ("docker", "ps", "-aq", "--filter", "name=^/%s$" % nm)))
        for nm in names["volume"]:
            q.append(("name_collision", ("docker", "volume", "ls", "-q", "--filter", "name=^%s$" % nm)))
        for nm in names["network"]:
            q.append(("name_collision", ("docker", "network", "ls", "-q", "--filter", "name=^%s$" % nm)))
        for nm in names["image"]:
            q.append(("name_collision", ("docker", "image", "ls", "-q", nm)))
        q += [("label_collision", ("docker", "ps", "-aq", "--filter", "label=%s" % cls.lbl)),
              ("label_collision", ("docker", "volume", "ls", "-q", "--filter", "label=%s" % cls.lbl)),
              ("label_collision", ("docker", "network", "ls", "-q", "--filter", "label=%s" % cls.lbl)),
              ("label_collision", ("docker", "images", "-q", "--filter", "label=%s" % cls.lbl))]
        return q

    @classmethod
    def _preflight(cls):
        """Refuse (sanitized evidence, NO Docker removal of anything) when the run id is invalid, or ANY generated name or the exact
        label already exists, or cannot be queried. Cleanup is armed only after every check succeeded."""
        cls.ev["diagnostic"] = {"limits_runtime_sha256": F.sha(os.path.abspath(__file__)), "front_runtime_sha256": F.sha(F.__file__)}
        cls.ev["run_id_source"] = getattr(cls, "run_id_source", "unknown")
        pf = cls.ev.setdefault("preflight", {"ok": False, "reason": "not_run"})
        if not RUN_ID_RE.fullmatch(cls.run_id):
            pf["reason"] = "invalid_run_id"
            raise AssertionError("run id is not a valid unique identifier; refusing to start (nothing queried, nothing removed)")
        cls.ev["run_id"] = cls.run_id
        queries = cls._preflight_queries()
        for reason, cmd in queries:
            try:
                found = qc(*cmd)
            except (QueryFailed, OSError, subprocess.SubprocessError):
                pf["reason"] = "query_failed"
                raise AssertionError("preflight query failed; refusing to start (nothing removed)")
            if found:
                pf["reason"] = reason
                raise AssertionError("a generated fixture name or the run label already exists; refusing to start (nothing removed)")
        pf.update(ok=True, reason="clear", checked=len(queries))
        cls.CLEANUP_ARMED = True

    @classmethod
    def _patch_context(cls, ctx):
        try:
            cls.ev["context"] = patch_context_dir(ctx)
        except PatchError as e:
            cls.ev["context"] = {"ok": False, "reason": str(e)}      # fixed codes only
            raise
        cls.ev["claims"] = "preexec-only; instrumented image; component-only; not installed; no post-exec or all-state claim"

    def _await_ready(self):
        """Same positive readiness condition and same 60 s / 20 s-per-attempt bounds as the default, plus a sanitized summary."""
        cls = type(self)
        front, be = cls.front, cls.be

        def probe():
            r = self.ssh(2, "id -un", timeout=READY_ATTEMPT_TIMEOUT)
            return r.returncode, r.stdout, r.stderr

        def status(name):
            r = F.sh("docker", "inspect", "--format", "{{.State.Status}}", name, timeout=30)
            return r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else None

        def transport():
            r = F.sh("docker", "exec", front, "sh", "-c", "test -s %s && echo Y || echo N" % EVIDENCE_PATH, timeout=30)
            return {b"Y": True, b"N": False}.get(r.stdout.strip()) if r.returncode == 0 else None

        def exit_info():        # fixed format on the owned front only
            r = F.sh("docker", "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", front, timeout=30)
            return r.stdout if r.returncode == 0 else None

        def startup_log():      # bounded tail of the owned front; only ever classified, never stored
            r = F.sh("docker", "logs", "--tail", "40", front, timeout=30)
            return (r.stderr + r.stdout)[:MAX_LOG] if r.returncode == 0 else None

        res = run_readiness(probe, lambda: status(front), lambda: status(be), transport,
                            now=time.monotonic, sleep=time.sleep, budget=READY_BUDGET, step=READY_STEP,
                            front_info=exit_info, front_log=startup_log)
        cls.ev["readiness"] = res
        self.assertTrue(res["outcome"] == "success", "front/backend did not become ready (sanitized readiness summary in evidence)")

    def test_limits_measurement(self):
        cls = type(self)
        front = cls.front
        # readiness (done by setUp) created transport records of its own: drop them so exactly ONE measurement remains
        r = F.sh("docker", "exec", front, "rm", "-f", EVIDENCE_PATH, timeout=30)
        self.assertEqual(r.returncode, 0, "could not reset the evidence file")
        out = self.ssh(1, "id -un")                                   # the one benign owned measurement (p1 = uid 20001)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(out.stdout.strip(), b"op1")
        blob = F.sh("docker", "exec", front, "cat", EVIDENCE_PATH, timeout=30)
        self.assertEqual(blob.returncode, 0, "no transport record was written")
        m = broker_constants()
        try:
            t = check_limits(parse_transport(blob.stdout), m.TRANSPORT_UID, m.TRANSPORT_NPROC, m.TRANSPORT_NOFILE)
            c = check_limits(parse_client(out.stderr), 20001, m.OP_NPROC, m.OP_NOFILE)
        except EvidenceError as e:
            cls.ev["limits"] = {"ok": False, "reason": str(e)}
            self.fail("evidence refused: %s" % e)                      # fixed reason code only
        cls.ev["limits"] = {"ok": True, "client": c, "transport_preexec": t}
        cls.ev["source_files"] = {f: F.sha(os.path.join(JB, f)) for f in F.SRC_FILES}


# The parent's cases are not part of this diagnostic: disable them in THIS class only (the parent class is untouched).
for _n in dir(F.FrontRuntime):
    if _n.startswith("test_") and callable(getattr(F.FrontRuntime, _n)):
        setattr(LimitsRuntime, _n, None)


class LimitsLogic(unittest.TestCase):
    """Always runs, Docker-free: patcher anchors, strict evidence parsing, client admission anchoring, context proof, preflight/cleanup arming."""

    def read(self, f):
        return open(os.path.join(JB, f)).read()

    # ---- patcher ---------------------------------------------------------------------------------------------------------------
    def test_patch_applies_once_and_changes_bytes(self):
        b, c = self.read("hoss_broker.py"), self.read("hoss_front_client.py")
        pb, pc = instrument(b, broker_edits()), instrument(c, client_edits())
        self.assertNotEqual(sha_text(b), sha_text(pb))
        self.assertNotEqual(sha_text(c), sha_text(pc))
        self.assertLess(pb.index("_ev_fd = os.open"), pb.index("os.setgid(confine[1])"))      # opened as root, before any identity change
        self.assertLess(pb.index("os.setuid(confine[0])"), pb.index("os._exit(127)"))
        self.assertLess(pb.index("os._exit(127)"), pb.index("'role': 'transport'"))             # recorded AFTER the parent guard
        tail = pb[pb.index("'role': 'transport'"):]
        self.assertEqual([l.strip() for l in tail.split("\n")[1:3]], ["os.close(_ev_fd)", "return subprocess.Popen(argv, stdin=fds[0], stdout=fds[1], stderr=fds[2], env=env, close_fds=True, start_new_session=True,"])
        compile(pb, "broker", "exec")
        compile(pc, "client", "exec")
        # the client record sits after the refusal/unavailability returns and before the resize handler
        self.assertLess(pc.index("return 75 if why"), pc.index("'role': 'client'"))
        self.assertLess(pc.index("'role': 'client'"), pc.index("def on_winch"))

    def test_anchor_refusals(self):
        for text in ("", "x\n", BROKER_ANCHOR_OPEN * 2):
            with self.assertRaises(PatchError):
                instrument(text, [(BROKER_ANCHOR_OPEN, "y\n", "before")])
        with self.assertRaises(PatchError):
            instrument(self.read("hoss_broker.py"), [("no such anchor line\n", "y", "after")])
        with self.assertRaises(PatchError):                      # one good anchor does not excuse a duplicated one
            instrument(CLIENT_ANCHOR + CLIENT_ANCHOR, client_edits())

    def test_production_files_are_not_modified_by_instrumenting(self):
        before = (self.read("hoss_broker.py"), self.read("hoss_front_client.py"))
        instrument(before[0], broker_edits())
        instrument(before[1], client_edits())
        self.assertEqual(before, (self.read("hoss_broker.py"), self.read("hoss_front_client.py")))
        for f in F.SRC_FILES:
            self.assertNotIn("DIAGNOSTIC", self.read(f))

    # ---- client report is anchored after admission (real instrumented client, fake broker, no Docker) ---------------------------------
    def run_client(self, mode):
        import array
        import socket
        import sys
        import tempfile
        import threading
        import shutil
        d = tempfile.mkdtemp(prefix="limits-cl-")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "hoss_front_client.py"), "w") as fh:
            fh.write(instrument(self.read("hoss_front_client.py"), client_edits()))
        sock = os.path.join(d, "b.sock")
        m = broker_constants()
        if mode != "unavailable":
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(srv.close)
            srv.bind(sock)
            srv.listen(1)
            srv.settimeout(20)

            def serve():
                try:
                    conn, _ = srv.accept()
                    conn.settimeout(10)
                    _data, anc, _fl, _ad = conn.recvmsg(4096, socket.CMSG_SPACE(16))
                    for lvl, typ, raw in anc:                      # close the received descriptors
                        if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                            a = array.array("i")
                            a.frombytes(raw[:len(raw) - (len(raw) % a.itemsize)])
                            for fd in a:
                                os.close(fd)
                    if mode == "admit":
                        conn.sendall(b'{"ok": true}\n{"exit": 0}\n')
                    elif mode == "refuse":
                        conn.sendall(b'{"error": "busy"}\n')
                    conn.close()                                  # mode "noreply": close without any reply
                except OSError:
                    pass
            t = threading.Thread(target=serve, daemon=True)
            t.start()
        code = ("import resource, sys; resource.setrlimit(resource.RLIMIT_NPROC, (%d, %d)); resource.setrlimit(resource.RLIMIT_NOFILE, (%d, %d)); "
                "sys.path.insert(0, %r); import hoss_front_client as c; sys.exit(c.run(sock_path=%r, cmd=None, tty=False, fds=(0, 1, 2)))"
                % (m.OP_NPROC, m.OP_NPROC, m.OP_NOFILE, m.OP_NOFILE, d, sock))
        r = subprocess.run([sys.executable, "-I", "-c", code], stdin=subprocess.DEVNULL, capture_output=True, timeout=40)
        return r, m

    def test_client_reports_only_after_admission(self):
        for mode, rc in (("unavailable", 78), ("noreply", 78), ("refuse", 75)):
            with self.subTest(mode):
                r, _m = self.run_client(mode)
                self.assertEqual(r.returncode, rc, r.stderr[-200:])
                self.assertNotIn(PREFIX.encode(), r.stderr)
        r, m = self.run_client("admit")
        self.assertEqual(r.returncode, 0, r.stderr[-200:])
        rec = parse_client(r.stderr)                                      # exactly one record, nothing else on stderr
        self.assertEqual(check_limits(rec, os.getuid(), m.OP_NPROC, m.OP_NOFILE)["uid"], os.getuid())

    # ---- strict evidence ---------------------------------------------------------------------------------------------------------
    def good_t(self, **kw):
        m = broker_constants()
        r = {"v": 1, "role": "transport", "uid": m.TRANSPORT_UID, "nproc": [m.TRANSPORT_NPROC] * 2, "nofile": [m.TRANSPORT_NOFILE] * 2}
        r.update(kw)
        return (json.dumps(r) + "\n").encode()

    def good_c(self, **kw):
        m = broker_constants()
        r = {"v": 1, "role": "client", "uid": 20001, "nproc": [m.OP_NPROC] * 2, "nofile": [m.OP_NOFILE] * 2}
        r.update(kw)
        return (PREFIX + json.dumps(r) + "\n").encode()

    def test_good_records_match_the_actual_production_constants(self):
        m = broker_constants()
        self.assertEqual((m.OP_NPROC, m.OP_NOFILE), (80, 64))             # pinned so a silent production change is noticed here
        t = check_limits(parse_transport(self.good_t()), m.TRANSPORT_UID, m.TRANSPORT_NPROC, m.TRANSPORT_NOFILE)
        c = check_limits(parse_client(self.good_c()), 20001, m.OP_NPROC, m.OP_NOFILE)
        self.assertEqual((t["uid"], c["uid"]), (m.TRANSPORT_UID, 20001))

    def test_wrong_values_are_each_refused_independently(self):
        m = broker_constants()
        bad = {"stale_16": [16, 16], "negative": [-1, -1], "neg_soft": [-1, m.OP_NPROC], "unbounded": [(1 << 64) - 1] * 2,
               "huge": [1 << 40, 1 << 40], "bool": [True, True], "mismatch_hard": [m.OP_NPROC, m.OP_NPROC + 1],
               "mismatch_soft": [m.OP_NPROC - 1, m.OP_NPROC], "float": [80.0, 80.0], "short": [80], "str": ["80", "80"]}
        for label, v in bad.items():
            with self.subTest("nproc_" + label), self.assertRaises(EvidenceError):
                check_limits(parse_client(self.good_c(nproc=v)), 20001, m.OP_NPROC, m.OP_NOFILE)
            with self.subTest("nofile_" + label), self.assertRaises(EvidenceError):
                check_limits(parse_client(self.good_c(nofile=v)), 20001, m.OP_NPROC, m.OP_NOFILE)
        for label, v in {"stale": [16, 16], "mismatch": [m.TRANSPORT_NPROC, m.TRANSPORT_NPROC + 1], "negative": [-1, -1]}.items():
            with self.subTest("transport_" + label), self.assertRaises(EvidenceError):
                check_limits(parse_transport(self.good_t(nproc=v)), m.TRANSPORT_UID, m.TRANSPORT_NPROC, m.TRANSPORT_NOFILE)
        for uid in (0, 20002, True, "20001"):
            with self.subTest("uid_%r" % (uid,)), self.assertRaises(EvidenceError):
                check_limits(parse_client(self.good_c(uid=uid)), 20001, m.OP_NPROC, m.OP_NOFILE)

    def test_wrong_or_missing_version_is_refused(self):
        for v in (0, 2, True, "1", None, 1.0):
            with self.subTest("c%r" % (v,)), self.assertRaises(EvidenceError):
                parse_client(self.good_c(v=v))
            with self.subTest("t%r" % (v,)), self.assertRaises(EvidenceError):
                parse_transport(self.good_t(v=v))
        r = {"role": "transport", "uid": 19001, "nproc": [40, 40], "nofile": [64, 64]}      # no "v" at all
        with self.assertRaises(EvidenceError):
            parse_transport((json.dumps(r) + "\n").encode())

    def test_strict_negatives(self):
        bad_t = {
            "empty": b"", "blank": b"\n", "two": self.good_t() + self.good_t(), "no_newline": self.good_t()[:-1],
            "extra_key": self.good_t(x=1), "role": self.good_t(role="client"), "garbage": b"not json\n",
            "dup_key_text": b'{"v":1,"role":"transport","role":"transport","uid":19001,"nproc":[40,40],"nofile":[64,64]}\n',
            "missing_key": (json.dumps({"v": 1, "role": "transport", "uid": 19001, "nproc": [40, 40]}) + "\n").encode(),
            "non_object": b"[1,2]\n", "oversize": b"{" + b" " * 2000 + b"}\n", "bad_utf8": b"\xff\xfe\n",
        }
        for label, blob in bad_t.items():
            with self.subTest(label), self.assertRaises(EvidenceError):
                parse_transport(blob)
        bad_c = {
            "empty": b"", "no_prefix": self.good_c()[len(PREFIX):], "two": self.good_c() * 2, "noise_before": b"warning\n" + self.good_c(),
            "noise_after": self.good_c() + b"x\n", "blank_after": self.good_c() + b"\n", "role": self.good_c(role="transport"),
            "extra": self.good_c(x=1), "no_newline": self.good_c()[:-1], "bad_utf8": PREFIX.encode() + b"\xff\n",
        }
        for label, blob in bad_c.items():
            with self.subTest(label), self.assertRaises(EvidenceError):
                parse_client(blob)

    def test_rejected_raw_bytes_never_reach_the_exception_or_its_chain(self):
        import traceback
        marker = "RAWSECRETMARKER9"
        raws = [("t", parse_transport, ('{"v": 1, "role": "%s' % marker).encode() + b"\n"),
                ("t_schema", parse_transport, (json.dumps({"v": 1, "role": marker, "uid": 1, "nproc": [1, 1], "nofile": [1, 1]}) + "\n").encode()),
                ("c", parse_client, PREFIX.encode() + ('{"v": 1, "role": "%s' % marker).encode() + b"\n"),
                ("c_dup", parse_client, PREFIX.encode() + ('{"v":1,"role":"%s","role":"%s"}' % (marker, marker)).encode() + b"\n"),
                ("c_utf8", parse_client, PREFIX.encode() + marker.encode() + b"\xff\n")]
        for label, fn, blob in raws:
            with self.subTest(label):
                with self.assertRaises(EvidenceError) as cm:
                    fn(blob)
                e = cm.exception
                self.assertIsNone(e.__context__)
                self.assertIsNone(e.__cause__)
                self.assertNotIn(marker, str(e))
                self.assertNotIn(marker, "".join(traceback.format_exception(type(e), e, e.__traceback__)))
                self.assertNotRegex(str(e), r"\d{3,}")

    # ---- context proof -------------------------------------------------------------------------------------------------------------
    def fresh_ctx(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp(prefix="limits-ctx-")
        self.addCleanup(shutil.rmtree, d, True)
        for f in F.SRC_FILES:
            shutil.copy(os.path.join(JB, f), os.path.join(d, ctx_name(f)))
        return d

    def test_context_digests_cover_all_six_inputs_and_only_two_change(self):
        d = self.fresh_ctx()
        prod = {ctx_name(f): F.sha(os.path.join(JB, f)) for f in F.SRC_FILES}
        res = patch_context_dir(d)
        self.assertEqual(sorted(res["original"]), sorted(prod))
        self.assertEqual(len(res["original"]), 6)
        self.assertEqual(res["original"], prod)
        self.assertEqual(res["changed"], sorted(INTENDED_CHANGED))
        for n in prod:
            if n in INTENDED_CHANGED:
                self.assertNotEqual(res["instrumented"][n], prod[n], n)
            else:
                self.assertEqual(res["instrumented"][n], prod[n], n)         # incl. the Dockerfile
        self.assertEqual(res["original"]["Dockerfile"], F.sha(os.path.join(JB, "Containerfile.front")))
        self.assertEqual(res["instrumented"], ctx_hashes(d))
        self.assertEqual(res["original_context_sha256"], ctx_digest(prod))
        self.assertNotEqual(res["original_context_sha256"], res["instrumented_context_sha256"])
        for f in F.SRC_FILES:                                                # production sources untouched
            self.assertNotIn("DIAGNOSTIC", self.read(f))

    def test_context_proof_refuses_unintended_states(self):
        import shutil
        d = self.fresh_ctx()
        with self.assertRaises(PatchError) as cm:                           # a third file would change
            patch_context_dir(d, {"hoss_broker.py": broker_edits(), "hoss_front_client.py": client_edits(),
                                  "hoss_front_stage.py": [("import os\n", "x = 1\n", "after")]})
        self.assertEqual(str(cm.exception), "unintended_context_change")
        d = self.fresh_ctx()
        open(os.path.join(d, "extra.txt"), "w").write("x")
        with self.assertRaises(PatchError) as cm:
            patch_context_dir(d)
        self.assertEqual(str(cm.exception), "context_file_set")
        d = self.fresh_ctx()
        with open(os.path.join(d, "Dockerfile"), "a") as fh:
            fh.write("# drift\n")
        with self.assertRaises(PatchError) as cm:
            patch_context_dir(d)
        self.assertEqual(str(cm.exception), "context_not_production_copy")
        d = self.fresh_ctx()
        with self.assertRaises(PatchError):                                  # only one of the two intended files changes
            patch_context_dir(d, {"hoss_broker.py": broker_edits()})
        shutil.rmtree(d, ignore_errors=True)

    # ---- hooks / defaults ----------------------------------------------------------------------------------------------------------
    def test_hooks_are_inert_in_the_default_fixture_and_old_cases_are_disabled_here(self):
        FR = F.FrontRuntime
        self.assertEqual((FR.RUN_PREFIX, FR.EVIDENCE_ENV, FR.STRICT_EVIDENCE, FR.SCOPE, FR.CLEANUP_ARMED),
                         ("", "HOSS_FRONT_EVIDENCE", False, "", True))
        self.assertIsNone(FR._preflight.__func__(FR))
        self.assertIsNone(FR._patch_context.__func__(FR, "/nonexistent"))
        D = type("D", (FR,), {})
        D.run_id = "whatever"
        D._set_names()
        pid = str(os.getpid())
        self.assertEqual((D.front, D.be, D.cl, D.vol_ctl, D.vol_bnd, D.net, D.image, D.side),
                         ("hossjb-front-" + pid, "hossjb-front-be-" + pid, "hossjb-front-cl-" + pid, "hossjb-front-ctl-" + pid,
                          "hossjb-front-ctl-" + pid + "-bundle", "hossjb-front-net-" + pid, "localhost/hossjb-front-img:" + pid,
                          "localhost/hossjb-front-side:" + pid))
        self.assertEqual(sorted(n for n in dir(LimitsRuntime) if n.startswith("test_") and callable(getattr(LimitsRuntime, n))),
                         ["test_limits_measurement"])
        self.assertTrue(LimitsRuntime.STRICT_EVIDENCE)
        self.assertEqual(LimitsRuntime.EVIDENCE_ENV, "HOSS_LIMITS_EVIDENCE")
        self.assertIs(LimitsRuntime.CLEANUP_ARMED, False)

    # ---- preflight / cleanup arming (Docker calls are replaced by recorders; nothing executes) ----------------------------------------
    def mkcls(self, run_id):
        import tempfile
        T = type("T", (LimitsRuntime,), {})
        T.run_id, T.run_id_source = run_id, "env"
        T._set_names()
        T.ev = {"source": {"sha": "x", "sha_check": "unchecked"}}
        T.created, T.procs = set(), []
        T.tmp = tempfile.mkdtemp(prefix="limits-fake-")
        T.t0 = time.monotonic()
        self.addCleanup(__import__("shutil").rmtree, T.tmp, True)
        return T

    def run_setup_refusal(self, T, fake_qc):
        """Drives preflight then the cleanup that setUpClass' except-path runs. Returns (calls to F.sh, calls to F.qc, evidence dict)."""
        import sys
        from unittest import mock
        import tempfile
        mod = sys.modules[__name__]
        shc, qcc = [], []
        evp = tempfile.mktemp(prefix="limits-ev-")
        self.addCleanup(lambda: os.path.exists(evp) and os.unlink(evp))
        with mock.patch.object(mod, "qc", fake_qc), mock.patch.object(F, "sh", lambda *a, **k: shc.append(a)), \
                mock.patch.object(F, "qc", lambda *a, **k: qcc.append(a) or []), mock.patch.dict(os.environ, {"HOSS_LIMITS_EVIDENCE": evp}):
            try:
                T._preflight()
                refused = False
            except AssertionError:
                refused = True
            T._cleanup()
        return refused, shc, qcc, (json.load(open(evp)) if os.path.exists(evp) else None)

    def test_refused_preflight_makes_no_docker_call_and_writes_sanitized_evidence(self):
        for label, fq, reason in (("name", lambda *a: ["FOREIGNID123456"] if "name=^/" in " ".join(a) else [], "name_collision"),
                                  ("label", lambda *a: ["FOREIGNID123456"] if a[1] == "volume" and "label=" in " ".join(a) else [], "label_collision"),
                                  ("query", lambda *a: (_ for _ in ()).throw(QueryFailed("x")), "query_failed")):
            with self.subTest(label):
                T = self.mkcls("run-%s-abcdef12" % label)
                refused, shc, qcc, ev = self.run_setup_refusal(T, fq)
                self.assertTrue(refused)
                self.assertIs(T.CLEANUP_ARMED, False)
                self.assertEqual((shc, qcc), ([], []))                      # not a single removal or follow-up query
                self.assertEqual(ev["preflight"]["reason"], reason)
                self.assertEqual(ev["cleanup"], {"armed": False, "docker_calls": 0})
                self.assertEqual(ev["outcome"], "fail")
                self.assertEqual(ev["scope"], SCOPE)
                self.assertNotIn("FOREIGNID", json.dumps(ev))               # raw Docker output never lands in evidence
                self.assertFalse(os.path.exists(T.tmp))

    def test_invalid_run_id_is_refused_before_any_query(self):
        for rid in ("", "SHORT", "has space 1234", "../etc/passwd12", "x" * 33, "bad;id-1234567", "-leading-dash1"):
            with self.subTest(rid):
                T = self.mkcls(rid)
                calls = []
                refused, shc, qcc, ev = self.run_setup_refusal(T, lambda *a: calls.append(a) or [])
                self.assertTrue(refused)
                self.assertEqual((calls, shc, qcc), ([], [], []))
                self.assertEqual(ev["preflight"]["reason"], "invalid_run_id")
                self.assertNotIn("run_id", ev)

    def test_clear_preflight_arms_cleanup_for_this_run_only_including_the_bundle_volume(self):
        T = self.mkcls("run-clear-abcdef12")
        seen = []
        refused, shc, qcc, ev = self.run_setup_refusal(T, lambda *a: seen.append(a) or [])
        self.assertFalse(refused)
        self.assertIs(T.CLEANUP_ARMED, True)
        self.assertIs(LimitsRuntime.CLEANUP_ARMED, False)                   # arming is per run/class, never global
        flat = [" ".join(a) for a in seen]
        self.assertTrue(any(T.vol_bnd in f for f in flat), "bundle volume is not preflighted")
        for nm in (T.front, T.be, T.cl, T.vol_ctl, T.vol_be, T.vol_cl, T.net, T.image, T.side):
            self.assertTrue(any(nm in f for f in flat), nm)
        self.assertTrue(any("label=" + T.lbl in f for f in flat))
        self.assertEqual(ev["preflight"]["ok"], True)
        # armed cleanup: bounded timeouts, only recorded objects + label-listed containers, then absence verification by label
        T.created = {("volume", T.vol_bnd), ("network", T.net)}
        shc2 = []
        from unittest import mock
        import sys
        import tempfile
        evp = tempfile.mktemp(prefix="limits-ev-")
        self.addCleanup(lambda: os.path.exists(evp) and os.unlink(evp))
        with mock.patch.object(F, "sh", lambda *a, **k: shc2.append((a, k.get("timeout")))), mock.patch.object(F, "qc", lambda *a, **k: []), \
                mock.patch.dict(os.environ, {"HOSS_LIMITS_EVIDENCE": evp}):
            T._cleanup()
        self.assertEqual([a for a, _t in shc2], [("docker", "network", "rm", T.net), ("docker", "volume", "rm", "-f", T.vol_bnd)])
        self.assertTrue(all(t == 60 for _a, t in shc2))
        out = json.load(open(evp))
        self.assertEqual(out["cleanup"]["containers_left"], [])
        self.assertEqual(out["scope"], SCOPE)

    # ---- readiness summary (Docker-free: probes are fakes, the clock is a counter) --------------------------------------------------------
    def ready(self, results, front="running", backend="running", transport=True, budget=3):
        """results: list of probe outcomes (tuple, or an exception instance to raise); the last one repeats."""
        clock, seq, calls = [0], list(results), []

        def probe():
            calls.append(1)
            v = seq.pop(0) if len(seq) > 1 else seq[0]
            if isinstance(v, BaseException):
                raise v
            return v

        def st(v):
            def f():
                if isinstance(v, BaseException):
                    raise v
                return v
            return f
        ev = run_readiness(probe, st(front), st(backend), st(transport), now=lambda: clock[0],
                           sleep=lambda s: clock.__setitem__(0, clock[0] + s), budget=budget, step=1)
        return ev, len(calls)

    def test_readiness_success_needs_rc_zero_and_exact_op2(self):
        ev, n = self.ready([(0, b"op2\n", PREFIX.encode() + b"{}\n")])
        self.assertEqual((n, ev["outcome"], ev["reason"], ev["stage"], ev["client_marker"], ev["transport_record"]),
                         (1, "success", "ok", "done", "yes", "yes"))
        self.assertEqual((ev["front"], ev["backend"]), ("running", "running"))
        for res, code in (((1, b"op2\n", b""), "nonzero_exit"), ((255, b"op2\n", b""), "ssh_error_unclassified"),
                          ((0, b"op1\n", b""), "unexpected_output"), ((0, b"", b""), "unexpected_output")):
            with self.subTest(code):
                ev, n = self.ready([res])
                self.assertEqual(ev["outcome"], "unknown")
                self.assertEqual(ev["last"], code)
                self.assertEqual(n, 4)                                  # budget 3, step 1: bounded, then stop (never an endless poll)

    def test_readiness_known_refusals_timeouts_and_unclassified_rc_are_distinct(self):
        for err, code, outcome in ((b"hoss-front: refused (busy)\n", "refused_busy", "refusal"),
                                   (b"hoss-front: refused (spawn_failed)\n", "refused_spawn_failed", "refusal"),
                                   (b"hoss-front: refused (weird_x)\n", "refused_other", "refusal"),
                                   (b"hoss-front: broker unavailable\n", "broker_unavailable", "refusal"),
                                   (b"Permission denied (publickey).\n", "ssh_error_unclassified", "unknown")):
            with self.subTest(code):
                ev, _n = self.ready([(75 if "busy" in code else 255 if outcome == "unknown" else 78, b"", err)])
                self.assertEqual((ev["outcome"], ev["last"]), (outcome, code))
        ev, _n = self.ready([subprocess.TimeoutExpired("x", 20)])
        self.assertEqual((ev["outcome"], ev["reason"], ev["client_marker"]), ("timeout", "timeout", "unknown"))   # nothing completed: marker unknown
        ev, _n = self.ready([OSError("RAWSECRETMARKER9")])
        self.assertEqual((ev["outcome"], ev["reason"]), ("unknown", "exec_error"))
        self.assertNotIn("RAWSECRETMARKER9", json.dumps(ev))

    def test_readiness_unexpected_probe_shapes_are_fixed_failures(self):
        for bad in (None, "op2", (0, "op2", b""), (0, b"op2", None), (True, b"op2\n", b""), (0, b"op2"), [0, b"op2\n", b""]):
            with self.subTest(repr(bad)):
                ev, _n = self.ready([bad])
                self.assertEqual((ev["outcome"], ev["last"]), ("unknown", "exec_error"))

    def test_readiness_recovers_and_counts_every_attempt(self):
        ev, n = self.ready([(255, b"", b""), subprocess.TimeoutExpired("x", 20), (0, b"op2\n", b"")], budget=10)
        self.assertEqual((n, ev["outcome"], ev["attempts"]), (3, "success", 3))
        self.assertEqual(ev["outcomes"], {"ssh_error_unclassified": 1, "timeout": 1, "ok": 1})

    def test_readiness_unknown_state_is_never_guessed(self):
        ev, _n = self.ready([(0, b"op2\n", b"")], front=OSError("x"), backend="bogus-state", transport=True)
        self.assertEqual((ev["front"], ev["backend"], ev["transport_record"]), ("unknown", "unknown", "unknown"))   # no exec on unknown front
        ev, _n = self.ready([(0, b"op2\n", b"")], front="exited", transport=True)
        self.assertEqual((ev["front"], ev["transport_record"]), ("exited", "unknown"))
        for t, want in ((None, "unknown"), (False, "no"), (OSError("x"), "unknown"), ("yes", "unknown")):
            with self.subTest(repr(t)):
                ev, _n = self.ready([(0, b"op2\n", b"")], transport=t)
                self.assertEqual(ev["transport_record"], want)
        ev, _n = self.ready([(0, b"op2\n", b"")])
        self.assertEqual(ev["client_marker"], "no")                      # completed attempts but no admitted-client marker seen

    # ---- exited-front diagnostic (fixed categories only) ----------------------------------------------------------------------------------
    def exited(self, info, log, **kw):
        clock = [0]
        return run_readiness(lambda: (255, b"", b""), lambda: "exited", lambda: "running", lambda: True, now=lambda: clock[0],
                             sleep=lambda s: clock.__setitem__(0, clock[0] + s), budget=1, step=1, front_info=info, front_log=log)

    def test_exited_front_records_exit_oom_and_known_startup_category(self):
        for line, cat in ((b"hoss-broker: trusted-material staging failed: staging failed: Read-only file system; refusing to start", "staging_failed"),
                          (b"hoss-broker: staged control material missing/unsafe; refusing to start", "staged_material_unsafe"),
                          (b"hoss-broker: refusing to start: relay directory or an ancestor missing or unsafe", "refused_to_start"),
                          (b"hoss-broker: cannot start the authentication sshd: boom", "sshd_start_failed"),
                          (b"hoss-broker: authentication sshd exited; shutting down (PID 1 exit tears the namespace down)", "sshd_exited"),
                          (b"hoss-broker: must run as root; refusing to start", "not_root"),
                          (b"hoss-broker: refusing to run: not PID 1 of a private PID namespace", "not_pid1")):
            with self.subTest(cat):
                ev = self.exited(lambda: b"78 false\n", lambda: b"noise\n" + line + b"\n")
                self.assertEqual((ev["front_exit"], ev["front_oom"], ev["front_startup"]), (78, "no", cat))
                self.assertEqual((ev["outcome"], ev["transport_record"]), ("unknown", "unknown"))   # still a failure; no exec on a dead front
        ev = self.exited(lambda: b"137 true\n", lambda: b"")
        self.assertEqual((ev["front_exit"], ev["front_oom"], ev["front_startup"]), (137, "yes", "unknown"))

    def test_exited_front_unknown_malformed_timeout_and_sensitive_input_stay_unknown_and_failed(self):
        sensitive = b"PRIVATEKEYMARKER9 -----BEGIN OPENSSH PRIVATE KEY----- token=abc"
        bad_logs = (b"", b"hoss-broker: something else entirely\n", b"x hoss-broker: takes no arguments\n", b"hoss-broker: takes no arguments extra\n",
                    b"\xff\xfe" + sensitive, sensitive + b"\n", b"hoss-broker: " + sensitive, "str-not-bytes", None, 5)
        for lg in bad_logs:
            with self.subTest(repr(lg)[:30]):
                ev = self.exited(lambda: b"78 false\n", lambda lg=lg: lg)
                self.assertEqual(ev["front_startup"], "unknown")
                self.assertEqual(ev["outcome"], "unknown")
                self.assertNotIn("PRIVATEKEYMARKER9", json.dumps(ev))
        for info in (b"", b"abc", b"300 false\n", b"78 maybe\n", b"78 false\nextra", b"-1 false", b"78 false" + b" " * 40, "78 false", None, 7):
            with self.subTest(repr(info)[:30]):
                ev = self.exited(lambda info=info: info, lambda: b"")
                self.assertEqual((ev["front_exit"], ev["front_oom"]), ("unknown", "unknown"))
        for exc in (subprocess.TimeoutExpired("docker", 30), OSError("RAWSECRETMARKER9"), ValueError("RAWSECRETMARKER9")):
            with self.subTest(type(exc).__name__):
                def boom(exc=exc):
                    raise exc
                ev = self.exited(boom, boom)
                self.assertEqual((ev["front_exit"], ev["front_oom"], ev["front_startup"], ev["outcome"]), ("unknown", "unknown", "unknown", "unknown"))
                self.assertNotIn("RAWSECRETMARKER9", json.dumps(ev))
        ev = self.exited(None, None)
        self.assertEqual((ev["front_exit"], ev["front_startup"]), ("unknown", "unknown"))

    def test_exited_front_diagnostic_is_only_for_an_exited_front_and_never_a_success(self):
        called = []
        for state in ("running", "created", "unknown"):
            clock = [0]
            ev = run_readiness(lambda: (255, b"", b""), lambda s=state: s, lambda: "running", lambda: None, now=lambda: clock[0],
                               sleep=lambda s: clock.__setitem__(0, clock[0] + s), budget=1, step=1,
                               front_info=lambda: called.append(1) or b"1 false\n", front_log=lambda: called.append(1) or b"")
            self.assertNotIn("front_exit", ev)
        self.assertEqual(called, [])
        ev = self.exited(lambda: b"0 false\n", lambda: b"")
        self.assertNotEqual(ev["outcome"], "success")

    def test_front_fixture_gives_the_front_a_writable_run_like_the_pod(self):
        # failing before: the front ran with a read-only rootfs and no /run tmpfs, so main_front's chmod of /run (staging) failed with EROFS
        T = self.mkcls("run-argv-abcdef12")
        argv = T._front_run_argv()
        self.assertIn("--read-only", argv)
        i = argv.index("/run:size=4m,mode=0777")
        self.assertEqual(argv[i - 1], "--tmpfs")
        self.assertEqual(sum(1 for a in argv if a.startswith("/run:")), 1)
        self.assertIn(f"{T.vol_ctl}:/run/hoss", argv)
        self.assertEqual(argv[-1], T.image)
        self.assertIn(T.front, argv)

    def test_readiness_summary_is_sanitized_and_enumerated(self):
        marker = b"RAWSECRETMARKER9"
        ev, _n = self.ready([(1, marker, PREFIX.encode() + marker + b"\nhoss-front: refused (" + marker + b")\n")])
        blob = json.dumps(ev)
        self.assertNotIn(marker.decode(), blob)
        self.assertEqual(set(ev), {"v", "stage", "attempts", "outcomes", "last", "client_marker", "front", "backend",
                                   "transport_record", "outcome", "reason"})
        self.assertTrue(all(type(v) is int for v in ev["outcomes"].values()))
        self.assertIn(ev["outcome"], ("success", "refusal", "timeout", "unknown"))

    def test_limits_await_ready_records_evidence_and_fails_with_a_fixed_message(self):
        import sys
        from unittest import mock
        mod = sys.modules[__name__]
        T = self.mkcls("run-ready-abcdef12")
        inst = T("test_limits_measurement")
        calls = []

        def fsh(*a, **k):
            calls.append(a)
            r = subprocess.CompletedProcess(a, 0)
            r.stdout = b"running\n" if a[1] == "inspect" else b"Y\n"
            return r
        ok = subprocess.CompletedProcess([], 0, b"op2\n", b"")
        with mock.patch.object(F, "sh", fsh), mock.patch.object(T, "ssh", lambda self, *a, **k: ok), mock.patch.object(time, "sleep", lambda s: None):
            inst._await_ready()
        self.assertEqual((T.ev["readiness"]["outcome"], T.ev["readiness"]["transport_record"]), ("success", "yes"))
        bad = subprocess.CompletedProcess([], 0, b"op1 RAWSECRETMARKER9\n", b"")
        with mock.patch.object(F, "sh", fsh), mock.patch.object(T, "ssh", lambda self, *a, **k: bad), mock.patch.object(time, "sleep", lambda s: None), \
                mock.patch.object(mod, "READY_BUDGET", 0):
            with self.assertRaises(AssertionError) as cm:
                inst._await_ready()
        self.assertNotIn("RAWSECRETMARKER9", str(cm.exception) + json.dumps(T.ev["readiness"]))
        self.assertEqual((T.ev["readiness"]["attempts"], T.ev["readiness"]["last"], T.ev["readiness"]["outcome"]), (1, "unexpected_output", "unknown"))
        self.assertTrue(all(a[0] == "docker" and a[1] in ("inspect", "exec") for a in calls))        # owned-fixture queries only

    def test_default_fixture_readiness_is_unchanged_and_bounds_are_not_enlarged(self):
        import inspect
        src = inspect.getsource(F.FrontRuntime._await_ready)
        for needle in ('+ 60', 'self.ssh(2, "id -un", timeout=20).stdout.strip() == b"op2"', "time.sleep(1)"):
            self.assertIn(needle, src)
        self.assertIsNot(LimitsRuntime._await_ready, F.FrontRuntime._await_ready)
        self.assertEqual((READY_BUDGET, READY_STEP, READY_ATTEMPT_TIMEOUT), (60, 1, 20))

    def test_failed_setup_after_arming_keeps_readiness_evidence_and_cleans_only_owned_objects(self):
        import tempfile
        from unittest import mock
        T = self.mkcls("run-armed-abcdef12")
        T.CLEANUP_ARMED = True
        T.created = {("container", T.front), ("network", T.net)}
        T.ev["readiness"] = {"v": 1, "outcome": "unknown", "reason": "unexpected_output"}
        shc = []
        evp = tempfile.mktemp(prefix="limits-ev-")
        self.addCleanup(lambda: os.path.exists(evp) and os.unlink(evp))
        with mock.patch.object(F, "sh", lambda *a, **k: shc.append(a)), mock.patch.object(F, "qc", lambda *a, **k: []), \
                mock.patch.dict(os.environ, {"HOSS_LIMITS_EVIDENCE": evp}):
            T._cleanup()
        out = json.load(open(evp))
        self.assertEqual(out["readiness"]["reason"], "unexpected_output")
        self.assertEqual(out["outcome"], "fail")                          # setup never completed
        self.assertEqual(shc, [("docker", "network", "rm", T.net)])       # only recorded non-container objects; containers come from the label list
        self.assertEqual(out["cleanup"]["containers_left"], [])

    def test_names_derive_from_the_run_id_with_no_shared_prefix(self):
        A, B = self.mkcls("run-aaaa-abcdef12"), self.mkcls("run-bbbb-abcdef12")
        na = [A.front, A.be, A.cl, A.vol_ctl, A.vol_be, A.vol_cl, A.vol_bnd, A.net, A.image, A.side]
        nb = [B.front, B.be, B.cl, B.vol_ctl, B.vol_be, B.vol_cl, B.vol_bnd, B.net, B.image, B.side]
        self.assertFalse(set(na) & set(nb))
        self.assertTrue(all("run-aaaa-abcdef12" in n for n in na))
        self.assertEqual(A.lbl, "hossjb-front=run-aaaa-abcdef12")
        from unittest import mock
        with mock.patch.dict(os.environ):            # restores the caller's environment (incl. a preexisting run id) on every path
            os.environ.pop(RUN_ID_ENV, None)
            gen = LimitsRuntime._new_run_id.__func__(type("G", (LimitsRuntime,), {}))
        self.assertRegex(gen, RUN_ID_RE.pattern)

    def test_caller_run_id_environment_is_restored_whether_preexisting_or_absent_and_on_exceptions(self):
        from unittest import mock
        before = os.environ.get(RUN_ID_ENV)
        try:
            os.environ[RUN_ID_ENV] = "caller-run-id-abcdef12"          # preexisting id must survive the generated-id check
            self.test_names_derive_from_the_run_id_with_no_shared_prefix()
            self.assertEqual(os.environ.get(RUN_ID_ENV), "caller-run-id-abcdef12")
            os.environ.pop(RUN_ID_ENV, None)                          # absent id must stay absent (nothing leaked in)
            self.test_names_derive_from_the_run_id_with_no_shared_prefix()
            self.assertNotIn(RUN_ID_ENV, os.environ)
            os.environ[RUN_ID_ENV] = "caller-run-id-abcdef12"          # restoration also holds when the body raises
            with self.assertRaises(RuntimeError):
                with mock.patch.dict(os.environ):
                    os.environ.pop(RUN_ID_ENV, None)
                    raise RuntimeError("boom")
            self.assertEqual(os.environ.get(RUN_ID_ENV), "caller-run-id-abcdef12")
        finally:
            if before is None:
                os.environ.pop(RUN_ID_ENV, None)
            else:
                os.environ[RUN_ID_ENV] = before


if __name__ == "__main__":
    unittest.main()
