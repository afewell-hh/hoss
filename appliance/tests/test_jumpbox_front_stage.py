"""#83 frontend trusted-material staging (image/hoss_front_stage.py): bounded unit cases. UNRUN by the implementer (no python in the agent job).
Unprivileged fixture: every path is a tmpdir argument and ownership is the current user. NOT runtime evidence (see test_jumpbox_front_runtime)."""
import copy
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT

JB = os.path.join(ROOT, "jumpbox", "image")
sys.path.insert(0, JB)
import hoss_front_stage as S  # noqa: E402

HAVE = shutil.which("ssh-keygen") is not None


def keygen(d, n):
    p = os.path.join(d, n)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "t", "-f", p], check=True)
    return open(p).read(), " ".join(open(p + ".pub").read().split()[:2])


@unittest.skipUnless(HAVE, "ssh-keygen required")
class Stage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kd = tempfile.mkdtemp(prefix="hossjb-fs-keys-")
        cls.host, _ = keygen(cls.kd, "host")
        cls.r1, _ = keygen(cls.kd, "r1")
        cls.r2, _ = keygen(cls.kd, "r2")
        _, cls.pub1 = keygen(cls.kd, "c1")
        _, cls.pub2 = keygen(cls.kd, "c2")
        _, cls.pin = keygen(cls.kd, "pin")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.kd, True)

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-fs-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.base = os.path.join(self.t, "base")
        os.makedirs(self.base)
        for n, c in (("passwd", "root:x:0:0:r:/root:/bin/sh\nhbtrans:x:19001:19001:t:/var/empty:/sbin/nologin\n"),
                     ("group", "root:x:0:\nhoss-operators:x:20000:\nhbtrans:x:19001:\n"), ("shadow", "root:*:19000:0:99999:7:::\n")):
            open(os.path.join(self.base, n), "w").write(c)
        self.bdir = os.path.join(self.t, "bundle")
        os.makedirs(self.bdir)
        os.makedirs(os.path.join(self.t, "run"))          # the fixture's trusted parent of the boundary (stage creates only the boundary itself)
        self.root = os.path.join(self.t, "run", "hoss", "front")
        self.boundary = os.path.join(self.t, "run", "hoss")

    def ident(self, n="alice", u=20001, **kw):
        d = {"name": n, "uid": u, "gen": "gen-" + n + "-0001", "authorized_keys": [self.pub1 + " alice@x"], "relay_key": self.r1,
             "backend_host": f"hjb-{n}-{u}.hoss-backend.svc", "backend_pin": self.pin}
        d.update(kw)
        return d

    def bundle(self, *ids, **kw):
        b = {"schema": S.SCHEMA, "host_key": self.host, "identities": list(ids) or [self.ident()]}
        b.update(kw)
        return b

    def put(self, b, mode=0o644):
        p = os.path.join(self.bdir, "bundle.json")
        if os.path.lexists(p):
            os.unlink(p)
        open(p, "w").write(b if isinstance(b, str) else json.dumps(b))
        os.chmod(p, mode)

    def stage(self, b):
        self.put(b)
        return S.stage_from_bundle(self.bdir, root=self.root, base_dir=self.base, boundary=self.boundary, owner_uid=os.getuid(),
                                   transport_gid=os.getgid(), ops_gid=20000)

    def refused(self, b, label=""):
        with self.assertRaises(S.StageError, msg=label):
            self.stage(b)

    def test_world_writable_run_parent_is_tightened_for_sshd_strictmodes(self):
        # In the pod /run is an emptyDir (kubelet creates it 0777); sshd StrictModes refuses authorized_keys beneath any
        # group/other-writable ancestor, which presents as "Permission denied (publickey)".
        parent = tempfile.mkdtemp(prefix="hossjb-runparent-")
        self.addCleanup(shutil.rmtree, parent, True)
        os.chmod(parent, 0o777)
        self.put(self.bundle())
        S.stage_from_bundle(self.bdir, root=self.root, base_dir=self.base, boundary=self.boundary, owner_uid=os.getuid(),
                            transport_gid=os.getgid(), ops_gid=20000, parent=parent)
        self.assertEqual(os.stat(parent).st_mode & 0o777, 0o755)

    def test_default_fixture_stage_never_touches_a_real_run_dir(self):
        before = os.stat("/run").st_mode if os.path.isdir("/run") else None
        self.stage(self.bundle())
        self.assertEqual(os.stat("/run").st_mode if before is not None else None, before)
        self.assertEqual(S.RUN_PARENT, "/run")

    # --- schema / limits ---------------------------------------------------------------------------------------------------------
    def test_valid_two_identities_staged_with_modes(self):
        self.stage(self.bundle(self.ident(), self.ident("bob", 20002, relay_key=self.r2, authorized_keys=[self.pub2], backend_user="op2")))
        m = lambda p: oct(stat.S_IMODE(os.stat(os.path.join(self.root, p)).st_mode))
        self.assertEqual(m("etc/shadow"), "0o600"); self.assertEqual(m("etc/passwd"), "0o644")
        self.assertEqual(m("sshd/ssh_host_ed25519_key"), "0o600"); self.assertEqual(m("sshd"), "0o700"); self.assertEqual(m("broker"), "0o711")
        for e in ("conf", "key", "kh"):
            self.assertEqual(m(f"relay/20001.{e}"), "0o640")
        self.assertEqual(m("keys/alice"), "0o644")
        pw = open(os.path.join(self.root, "etc/passwd")).read()
        self.assertIn("alice:x:20001:20000:operator:/var/empty:/bin/sh", pw); self.assertIn("hbtrans:x:19001", pw)
        self.assertIn("hoss-operators:x:20000:alice,bob", open(os.path.join(self.root, "etc/group")).read())
        conf = open(os.path.join(self.root, "relay/20002.conf")).read()
        self.assertIn("User op2", conf); self.assertIn("Port 2200", conf)
        self.assertIn(f"[hjb-bob-20002.hoss-backend.svc]:2200 {self.pin}", open(os.path.join(self.root, "relay/20002.kh")).read())
        # the staged host key is exactly the bundle's (never regenerated)
        self.assertEqual(open(os.path.join(self.root, "sshd/ssh_host_ed25519_key")).read(), self.host)

    def test_bundle_limits_and_shape_refused(self):
        ids9 = [self.ident(f"u{i}", 20001 + i) for i in range(9)]
        cases = {
            "nine": self.bundle(*ids9), "empty": self.bundle(**{"identities": []}), "schema": self.bundle(schema="v2"),
            "extra-top": self.bundle(extra=1), "not-json": "{nope", "list": "[]", "dup-json-key": '{"schema":"%s","schema":"%s"}' % (S.SCHEMA, S.SCHEMA),
            "nan": '{"schema":"%s","host_key":NaN,"identities":[]}' % S.SCHEMA,
            "dup-name": self.bundle(self.ident(), self.ident("alice", 20002)), "dup-uid": self.bundle(self.ident(), self.ident("bob", 20001)),
            "uid-low": self.bundle(self.ident(u=20000)), "uid-str": self.bundle(self.ident(u="20001")), "uid-bool": self.bundle(self.ident(u=True)),
            "transport-uid": self.bundle(self.ident(u=19001)), "reserved-name": self.bundle(self.ident("root", 20001)),
            "reserved-group": self.bundle(self.ident("hbtrans", 20001)), "bad-name": self.bundle(self.ident("Alice")),
            "trailing-hyphen": self.bundle(self.ident("alice-")), "traversal": self.bundle(self.ident("../x")),
            "bad-gen": self.bundle(self.ident(gen="x")), "no-keys": self.bundle(self.ident(authorized_keys=[])),
            "option-key": self.bundle(self.ident(authorized_keys=['command="x" ' + self.pub1])),
            "newline-key": self.bundle(self.ident(authorized_keys=[self.pub1 + "\nssh-ed25519 AAAA"])),
            "dup-keys": self.bundle(self.ident(authorized_keys=[self.pub1, self.pub1])),
            "too-many-keys": self.bundle(self.ident(authorized_keys=[self.pub1 + f" k{i}" for i in range(17)])),
            "bad-pin": self.bundle(self.ident(backend_pin="ssh-rsa AAAA")), "bad-host": self.bundle(self.ident(backend_host="a b")),
            "host-newline": self.bundle(self.ident(backend_host="a\nb")), "bad-user": self.bundle(self.ident(backend_user="o p")),
            "unknown-identity-key": self.bundle(self.ident(token="x")), "missing-identity-key": self.bundle({k: v for k, v in self.ident().items() if k != "gen"}),
            "bad-relay": self.bundle(self.ident(relay_key="not a key")), "bad-hostkey": self.bundle(host_key="garbage"),
        }
        for label, b in cases.items():
            with self.subTest(label):
                self.refused(b, label)
                self.assertFalse(os.path.exists(self.root), "validation failures must happen before anything is staged: " + label)

    def test_oversized_and_unsafe_bundle_file_refused(self):
        self.refused("x" * (S.MAX_BUNDLE + 1), "oversize")
        self.put(self.bundle(), 0o666)
        with self.assertRaises(S.StageError):
            S.read_bundle(self.bdir, owner=os.getuid())
        os.unlink(os.path.join(self.bdir, "bundle.json"))
        with self.assertRaises(S.StageError):
            S.read_bundle(self.bdir, owner=os.getuid())          # missing
        self.put(self.bundle())
        self.assertTrue(S.read_bundle(self.bdir, owner=os.getuid()))
        with self.assertRaises(S.StageError):
            S.read_bundle(self.bdir, owner=os.getuid() + 1)       # not owned by the expected control owner

    def test_symlink_escape_refused_but_in_dir_secret_style_link_ok(self):
        out = os.path.join(self.t, "outside.json")
        open(out, "w").write(json.dumps(self.bundle())); os.chmod(out, 0o644)
        os.symlink(out, os.path.join(self.bdir, "bundle.json"))
        with self.assertRaises(S.StageError):
            S.read_bundle(self.bdir, owner=os.getuid())
        os.unlink(os.path.join(self.bdir, "bundle.json"))
        os.makedirs(os.path.join(self.bdir, "..data"))
        real = os.path.join(self.bdir, "..data", "bundle.json")
        open(real, "w").write(json.dumps(self.bundle())); os.chmod(real, 0o644)
        os.symlink("..data/bundle.json", os.path.join(self.bdir, "bundle.json"))      # kubelet Secret layout
        self.assertTrue(S.read_bundle(self.bdir, owner=os.getuid()))

    # --- atomic snapshot / fail-closed -------------------------------------------------------------------------------------------
    def test_snapshot_is_one_read_and_restage_wipes_stale_state(self):
        self.stage(self.bundle(self.ident(), self.ident("bob", 20002, relay_key=self.r2)))
        self.assertTrue(os.path.exists(os.path.join(self.root, "relay/20002.conf")))
        open(os.path.join(self.root, "keys", "evil"), "w").write("stale")
        self.stage(self.bundle())                                   # restart with a different (smaller) bundle
        self.assertFalse(os.path.exists(os.path.join(self.root, "relay/20002.conf")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "keys/bob")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "keys/evil")))

    def test_invalid_replacement_bundle_never_touches_previous_staging_decision(self):
        self.stage(self.bundle())
        with self.assertRaises(S.StageError):
            self.stage(self.bundle(self.ident(), self.ident("bob", 20001)))
        # validation precedes any wipe, so a rejected bundle leaves the previous tree untouched (the entry exits 78 regardless)
        self.assertTrue(os.path.exists(os.path.join(self.root, "relay/20001.conf")))

    def test_unusable_private_key_fails_staging(self):
        with self.assertRaises(S.StageError):
            self.stage(self.bundle(self.ident(relay_key="-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")))

    def test_no_private_material_in_errors(self):
        try:
            self.stage(self.bundle(self.ident(relay_key="-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETSECRET\n-----END OPENSSH PRIVATE KEY-----\n")))
        except S.StageError as e:
            self.assertNotIn("SECRETSECRET", str(e))

    # --- entry wiring ------------------------------------------------------------------------------------------------------------
    def test_entry_stages_before_listener_and_sshd_with_no_prestaged_fallback(self):
        s = open(os.path.join(JB, "hoss_broker.py")).read()
        mf = s[s.index("def main_front("):s.index("def main(")]
        self.assertLess(mf.index("os.getpid() != 1"), mf.index("stage_from_bundle()"))
        self.assertLess(mf.index("stage_from_bundle()"), mf.index("check_chain(CONTROL_ROOT"))
        self.assertLess(mf.index("stage_from_bundle()"), mf.index("load_routes(RELAY_DIR)"))
        self.assertLess(mf.index("stage_from_bundle()"), mf.index("Broker(SOCK_PATH"))
        self.assertLess(mf.index("Broker(SOCK_PATH"), mf.index("start_aux(FRONT_SSHD"))
        self.assertIn("return 78", mf[mf.index("stage_from_bundle()"):mf.index("check_chain(CONTROL_ROOT")])
        self.assertNotIn("os.environ", mf)
        cf = open(os.path.join(JB, "Containerfile.front")).read()
        self.assertIn("hoss_front_stage.py", cf)
        self.assertEqual(S.BUNDLE_DIR, "/run/hoss/bundle")
        self.assertEqual(S.FRONT_ROOT, "/run/hoss/front")

    def test_no_key_generation_or_api_access_in_stage_module(self):
        import ast
        tree = ast.parse(open(os.path.join(JB, "hoss_front_stage.py")).read())
        # structural check: documentation (docstrings) and comments are not code
        doc_ids = set()
        for n in ast.walk(tree):
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr) \
                    and isinstance(n.body[0].value, ast.Constant) and isinstance(n.body[0].value.value, str):
                doc_ids.add(id(n.body[0].value))
        mods, attrs, strs, keygen_t = set(), set(), [], False
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                mods.add((n.module or "").split(".")[0])
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                attrs.add(f"{n.value.id}.{n.attr}")
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in doc_ids:
                strs.append(n.value)
            elif isinstance(n, ast.List):
                el = [e.value for e in n.elts if isinstance(e, ast.Constant)]
                if el[:1] == ["ssh-keygen"] and "-t" in el:
                    keygen_t = True
        self.assertFalse(mods & {"socket", "urllib", "http", "ssl", "requests"}, mods)
        self.assertFalse(attrs & {"os.environ", "sys.argv", "os.getenv"}, attrs)
        self.assertFalse([x for x in strs if "kubectl" in x or "kubernetes" in x], "API access")
        self.assertFalse(keygen_t, "key generation")


if __name__ == "__main__":
    unittest.main()
