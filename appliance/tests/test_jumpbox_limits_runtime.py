"""#83 front process-budget MEASUREMENT diagnostic (component-only, separately opt-in, UNRUN by the implementer: no docker in the agent job).

    cd appliance/tests && HOSS_LIMITS_RUNTIME=1 [HOSS_LIMITS_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] \
        python3 -m unittest -v test_jumpbox_limits_runtime.LimitsRuntime

Scope. ONE benign owned SSH measurement against the real frontend image fixture (test_jumpbox_front_runtime.FrontRuntime hooks). The image
is built from an INSTRUMENTED COPY of the build context; the production files in the repository are never modified and the default
fixture behaves exactly as before. The instrumentation records, as plain integers only:
  * the ADMITTED CLIENT (hoss-front ForceCommand run by sshd as the operator): its own real uid and soft/hard RLIMIT_NPROC / RLIMIT_NOFILE,
    written to the client's stderr (which sshd relays to the external ssh client);
  * the CONFINED TRANSPORT inside Broker._spawn's preexec function (self uid AFTER setuid, soft/hard NPROC/NOFILE), written to a
    root-owned 0600 file under the control volume through a descriptor opened BEFORE the uid drop. The broker spawns the transport BEFORE
    it sends the positive reply, so the record exists before the client can be admitted.
Claims: the values of the preexec of a real admitted session. NOT claimed: post-exec limits, an unchanged (production-bytes) image,
installed behaviour, all-state PID budgets, Flatcar/k3s. Evidence is strict: exactly one record of each role, exact key set, integer types,
bounded sizes; anything else is refused with a fixed reason code and raw data is never logged.
Not done here: process/host inspection, cross-user probes, signals, saturation, the old FrontRuntime cases (their test methods are
disabled in this class). Evidence carries the exact source SHA, original and instrumented context hashes and the image id, never keys.
"""
import hashlib
import importlib.util
import json
import os
import subprocess
import unittest

from helpers import ROOT
import test_jumpbox_front_runtime as F
from test_jumpbox_broker_runtime import QueryFailed, qc

JB = os.path.join(ROOT, "jumpbox", "image")
ON = os.environ.get("HOSS_LIMITS_RUNTIME") == "1"
PREFIX = "HOSS-LIMITS-CLIENT "
EVIDENCE_PATH = "/run/hoss/limits-evidence"
MAX_RECORD = 512
KEYS = {"role", "uid", "nproc", "nofile"}

BROKER_ANCHOR_OPEN = "            os.setgroups([])\n"
BROKER_ANCHOR_RECORD = "            os.setuid(confine[0])\n"
CLIENT_ANCHOR = '    state = {"sig": None}\n'

BROKER_OPEN = (
    "            _ev_fd = os.open(%r, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)   # DIAGNOSTIC (root, before the uid drop)\n"
    % EVIDENCE_PATH)
BROKER_RECORD = (
    "            os.write(_ev_fd, (json.dumps({'role': 'transport', 'uid': os.getuid(), "
    "'nproc': list(resource.getrlimit(resource.RLIMIT_NPROC)), 'nofile': list(resource.getrlimit(resource.RLIMIT_NOFILE))}) + '\\n').encode())\n"
    "            os.close(_ev_fd)\n")
CLIENT_RECORD = (
    "    sys.stderr.write(%r + json.dumps({'role': 'client', 'uid': os.getuid(), "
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
    return [(CLIENT_ANCHOR, CLIENT_RECORD, "after")]


def sha_text(t):
    return hashlib.sha256(t.encode()).hexdigest()


def _limit(v):
    return isinstance(v, list) and len(v) == 2 and all(type(x) is int for x in v)


def _no_dups(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d


def parse_record(line, role):
    """One JSON record line -> dict, or EvidenceError(code)."""
    if len(line) > MAX_RECORD:
        raise EvidenceError("record_too_large")
    try:
        r = json.loads(line, object_pairs_hook=_no_dups)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise EvidenceError("record_malformed")
    if not isinstance(r, dict) or set(r) != KEYS or r["role"] != role or type(r["uid"]) is not int \
            or not _limit(r["nproc"]) or not _limit(r["nofile"]):
        raise EvidenceError("record_schema")
    return r


def parse_client(stderr):
    """The client's stderr must be EXACTLY one prefixed record line (nothing else, not even blank lines)."""
    if len(stderr) > MAX_RECORD + len(PREFIX) + 2:
        raise EvidenceError("client_output_too_large")
    try:
        lines = stderr.decode("utf-8").split("\n")
    except UnicodeDecodeError:
        raise EvidenceError("client_output_malformed")
    if len(lines) != 2 or lines[1] != "" or not lines[0].startswith(PREFIX):
        raise EvidenceError("client_record_count")
    return parse_record(lines[0][len(PREFIX):], "client")


def parse_transport(blob):
    if len(blob) > MAX_RECORD + 1:
        raise EvidenceError("transport_file_too_large")
    try:
        lines = blob.decode("utf-8").split("\n")
    except UnicodeDecodeError:
        raise EvidenceError("transport_file_malformed")
    if len(lines) != 2 or lines[1] != "":
        raise EvidenceError("transport_record_count")
    return parse_record(lines[0], "transport")


def check_limits(rec, uid, nproc, nofile):
    if rec["uid"] != uid:
        raise EvidenceError("%s_wrong_uid" % rec["role"])
    if rec["nproc"] != [nproc, nproc] or rec["nofile"] != [nofile, nofile]:
        raise EvidenceError("%s_wrong_limits" % rec["role"])
    return {"uid": rec["uid"], "nproc": rec["nproc"], "nofile": rec["nofile"]}


def broker_constants():
    spec = importlib.util.spec_from_file_location("limits_broker_consts", os.path.join(JB, "hoss_broker.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class LimitsLogic(unittest.TestCase):
    """Always runs, Docker-free: patcher anchors, strict evidence parsing, hash separation, hook isolation."""

    def read(self, f):
        return open(os.path.join(JB, f)).read()

    def test_patch_applies_once_and_changes_bytes(self):
        b, c = self.read("hoss_broker.py"), self.read("hoss_front_client.py")
        pb, pc = instrument(b, broker_edits()), instrument(c, client_edits())
        self.assertNotEqual(sha_text(b), sha_text(pb))
        self.assertNotEqual(sha_text(c), sha_text(pc))
        self.assertLess(pb.index("_ev_fd = os.open"), pb.index("os.setgid(confine[1])"))     # opened as root, before any identity change
        self.assertLess(pb.index("os.setuid(confine[0])"), pb.index("'role': 'transport'"))  # measured after the uid drop
        self.assertLess(pb.index("'role': 'transport'"), pb.index("libc.prctl(PR_SET_PDEATHSIG"))
        compile(pb, "broker", "exec")
        compile(pc, "client", "exec")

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
        for f in ("hoss_broker.py", "hoss_front_client.py", "Containerfile.front", "sshd_config.front", "hoss_front_entry.py"):
            self.assertNotIn("DIAGNOSTIC", self.read(f))

    def good_t(self, **kw):
        r = {"role": "transport", "uid": 19001, "nproc": [40, 40], "nofile": [64, 64]}
        r.update(kw)
        return (json.dumps(r) + "\n").encode()

    def good_c(self, **kw):
        r = {"role": "client", "uid": 20001, "nproc": [16, 16], "nofile": [64, 64]}
        r.update(kw)
        return (PREFIX + json.dumps(r) + "\n").encode()

    def test_expected_values_match_the_production_constants(self):
        m = broker_constants()
        t = check_limits(parse_transport(self.good_t()), m.TRANSPORT_UID, m.TRANSPORT_NPROC, m.TRANSPORT_NOFILE)
        c = check_limits(parse_client(self.good_c()), 20001, m.OP_NPROC, m.OP_NOFILE)
        self.assertEqual((t["uid"], c["uid"]), (19001, 20001))

    def test_strict_negatives(self):
        bad_t = {
            "empty": b"", "blank": b"\n", "two": self.good_t() + self.good_t(), "no_newline": self.good_t()[:-1],
            "extra_key": (json.dumps({"role": "transport", "uid": 19001, "nproc": [40, 40], "nofile": [64, 64], "x": 1}) + "\n").encode(),
            "missing_key": (json.dumps({"role": "transport", "uid": 19001, "nproc": [40, 40]}) + "\n").encode(),
            "dup_key_text": b'{"role":"transport","role":"transport","uid":19001,"nproc":[40,40],"nofile":[64,64]}\n',
            "str_uid": self.good_t(uid="19001"), "bool_uid": self.good_t(uid=True), "float_limit": self.good_t(nproc=[40.0, 40]),
            "short_limit": self.good_t(nofile=[64]), "role": self.good_t(role="client"), "garbage": b"not json\n",
            "non_object": b"[1,2]\n", "oversize": b"{" + b" " * 2000 + b"}\n", "bad_utf8": b"\xff\xfe\n",
        }
        for label, blob in bad_t.items():
            with self.subTest(label), self.assertRaises(EvidenceError):
                parse_transport(blob)
        bad_c = {
            "empty": b"", "no_prefix": self.good_c()[len(PREFIX):], "two": self.good_c() * 2, "noise_before": b"warning\n" + self.good_c(),
            "noise_after": self.good_c() + b"x\n", "blank_after": self.good_c() + b"\n", "role": self.good_c(role="transport"),
            "extra": self.good_c().replace(b'"role"', b'"x": 1, "role"'), "no_newline": self.good_c()[:-1], "bad_utf8": PREFIX.encode() + b"\xff\n",
        }
        for label, blob in bad_c.items():
            with self.subTest(label), self.assertRaises(EvidenceError):
                parse_client(blob)

    def test_wrong_identity_or_limits_refused_without_raw_data(self):
        for kw in (dict(uid=0), dict(uid=20001), dict(nproc=[40, 256]), dict(nproc=[39, 40]), dict(nofile=[64, 1024]), dict(nofile=[1, 64])):
            with self.subTest(kw), self.assertRaises(EvidenceError) as cm:
                check_limits(parse_transport(self.good_t(**kw)), 19001, 40, 64)
            self.assertNotRegex(str(cm.exception), r"\d{3,}")                                  # fixed codes only
        with self.assertRaises(EvidenceError):
            check_limits(parse_client(self.good_c(uid=20002)), 20001, 16, 64)
        with self.assertRaises(EvidenceError):
            check_limits(parse_client(self.good_c(nproc=[16, 17])), 20001, 16, 64)

    def test_hooks_are_inert_in_the_default_fixture_and_old_cases_are_disabled_here(self):
        self.assertEqual((F.FrontRuntime.RUN_PREFIX, F.FrontRuntime.EVIDENCE_ENV, F.FrontRuntime.STRICT_EVIDENCE),
                         ("", "HOSS_FRONT_EVIDENCE", False))
        self.assertIsNone(F.FrontRuntime._preflight.__func__(F.FrontRuntime))
        self.assertIsNone(F.FrontRuntime._patch_context.__func__(F.FrontRuntime, "/nonexistent"))
        self.assertEqual(sorted(n for n in dir(LimitsRuntime) if n.startswith("test_") and callable(getattr(LimitsRuntime, n))),
                         ["test_limits_measurement"])
        self.assertTrue(LimitsRuntime.STRICT_EVIDENCE)
        self.assertEqual(LimitsRuntime.EVIDENCE_ENV, "HOSS_LIMITS_EVIDENCE")
        self.assertNotEqual(LimitsRuntime.RUN_PREFIX, "")

    def test_opt_in_is_separate_from_the_front_runtime(self):
        s = open(os.path.abspath(__file__)).read()
        self.assertIn('os.environ.get("HOSS_LIMITS_RUNTIME")', s)
        self.assertNotIn("skipTest", s)


@unittest.skipUnless(ON, "set HOSS_LIMITS_RUNTIME=1 (needs docker, ssh-keygen)")
class LimitsRuntime(F.FrontRuntime):
    """Reuses the real frontend fixture; only the measurement test runs. Inherited cases are disabled (see below)."""
    __unittest_skip__ = False            # the parent's skip flag (front opt-in) must not leak into this separately opted-in class
    RUN_PREFIX = "limits-"
    EVIDENCE_ENV = "HOSS_LIMITS_EVIDENCE"
    STRICT_EVIDENCE = True

    @classmethod
    def _preflight(cls):
        """Refuse (with sanitized evidence, via the cleanup path) when ANY generated name already exists or cannot be queried.
        Nothing is removed on refusal: cleanup only touches what this run recorded or labelled, and nothing is created yet."""
        pf = cls.ev.setdefault("preflight", {"ok": False, "reason": "not_run"})
        checks = [("container", ("docker", "ps", "-aq", "--filter", "name=^/%s$")), ("volume", ("docker", "volume", "ls", "-q", "--filter", "name=^%s$")),
                  ("network", ("docker", "network", "ls", "-q", "--filter", "name=^%s$")), ("image", ("docker", "image", "ls", "-q"))]
        names = {"container": [cls.front, cls.be, cls.cl], "volume": [cls.vol_ctl, cls.vol_be, cls.vol_cl, cls.vol_bnd],
                 "network": [cls.net], "image": [cls.image, cls.side]}
        for kind, base in checks:
            for nm in names[kind]:
                cmd = base + (nm,) if kind == "image" else base[:-1] + (base[-1] % nm,)
                try:
                    found = qc(*cmd)
                except (QueryFailed, OSError, subprocess.SubprocessError):
                    pf["reason"] = "query_failed"
                    raise AssertionError("preflight query failed; refusing to start (nothing removed)")
                if found:
                    pf["reason"] = "name_collision"
                    raise AssertionError("a generated fixture name already exists; refusing to start (nothing removed)")
        pf.update(ok=True, reason="clear", checked=sum(len(v) for v in names.values()))

    @classmethod
    def _patch_context(cls, ctx):
        res = {}
        for fn, edits in (("hoss_broker.py", broker_edits()), ("hoss_front_client.py", client_edits())):
            p = os.path.join(ctx, fn)
            orig = open(p).read()
            patched = instrument(orig, edits)          # PatchError => setup fails, nothing is built
            if patched == orig:
                raise PatchError("no_change")
            open(p, "w").write(patched)
            res[fn] = {"original_sha256": sha_text(orig), "instrumented_sha256": sha_text(patched)}
        h = hashlib.sha256()
        for fn in sorted(res):
            h.update(fn.encode() + b"\0" + res[fn]["instrumented_sha256"].encode() + b"\n")
        cls.ev["instrumented"] = res
        cls.ev["instrumented_context_sha256"] = h.hexdigest()
        o = hashlib.sha256()
        for fn in sorted(res):
            o.update(fn.encode() + b"\0" + res[fn]["original_sha256"].encode() + b"\n")
        cls.ev["original_context_sha256"] = o.hexdigest()
        cls.ev["claims"] = "preexec-only; instrumented image; component-only; not installed; no post-exec or all-state claim"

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


if __name__ == "__main__":
    unittest.main()
