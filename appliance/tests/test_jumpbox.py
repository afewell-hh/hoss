"""#83 jumpbox: config gate, payload/trust plumbing, installer seed+Ignition, static manifest posture.

Source-level and fake-tool installer tests only. They are NOT runtime evidence (no real sshd/k3s/VM here); the
container and k3s runtime tests are in test_jumpbox_runtime.py and the VM acceptance is run by the lead.
"""
import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import yaml

import test_installer as TI
from helpers import Fixture, example_doc, have_build_tools, run_cli, write_cfg, ROOT
from hossfab import payload

JB = os.path.join(ROOT, "jumpbox")
IMG = {"name": "jumpbox-image", "source": "https://example.invalid/hoss-jumpbox-image.tar", "sha256": "ab" * 32}
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample alice@laptop"
KEY2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIother bob@laptop"
OPSEED = ('admin:\n  password_hash: "$6$salt$' + "a" * 86 + '"\n  ssh_authorized_keys:\n    - "ssh-ed25519 AAAAC3Nza admin"\n'
          'operators:\n  - name: alice\n    ssh_authorized_keys:\n      - "' + KEY + '"\n'
          '  - name: bob\n    ssh_authorized_keys:\n      - "' + KEY2 + '"\n')


def check(doc):
    with tempfile.TemporaryDirectory() as d:
        return run_cli("validate", "-f", write_cfg(d, doc))


class ConfigGate(unittest.TestCase):
    def container(self):
        d = copy.deepcopy(example_doc())
        d["jumpbox"]["mode"] = "container"
        d["artifacts"].append(copy.deepcopy(IMG))
        return d

    def test_container_mode_unavailable_even_with_pinned_image(self):
        code, out, _ = check(self.container())
        self.assertEqual(code, 3, out)
        self.assertIn("unavailable", out)

    def test_container_build_refused_before_any_output(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, err = run_cli("build", "-f", write_cfg(d, self.container()))
            self.assertNotEqual(code, 0, out + err)
            self.assertEqual([f for f in os.listdir(d) if f.endswith(".iso")], [])

    def test_container_without_image_rejected(self):
        d = self.container(); d["artifacts"].pop()
        code, out, _ = check(d)
        self.assertEqual((code, "jumpbox-image" in out), (3, True), out)

    def test_image_without_container_mode_rejected(self):
        d = self.container(); d["jumpbox"]["mode"] = "none"
        self.assertEqual(check(d)[0], 3)

    def test_unpinned_image_rejected(self):
        d = self.container(); d["artifacts"][-1].pop("sha256")
        self.assertEqual(check(d)[0], 3)

    def test_other_modes_rejected(self):
        for m in ("local_user", "host", "", None, ["container"]):
            d = self.container(); d["jumpbox"]["mode"] = m
            self.assertEqual(check(d)[0], 3, m)

    def test_default_example_stays_node_only(self):
        self.assertEqual(example_doc()["jumpbox"]["mode"], "none")


class PayloadPlumbing(unittest.TestCase):
    def ign(self, params):
        trust = payload.trust_bytes([("k3s-binary", "hoss/artifacts/k3s", "0" * 64)], params)
        return json.loads(payload.live_ignition(trust))

    def test_node_only_ignition_unchanged(self):
        paths = [f["path"] for f in self.ign({"state_min_gib": 40})["storage"]["files"]]
        self.assertEqual(paths, ["/opt/hoss/hoss-install.sh", "/opt/hoss/trust.json"])

    def test_jumpbox_payload_assembly_refused(self):
        with self.assertRaises(ValueError):
            payload.trust_bytes([("k3s-binary", "hoss/artifacts/k3s", "0" * 64)], {"state_min_gib": 40, "jumpbox": True})
        forged = json.dumps({"params": {"jumpbox": True}}).encode()
        with self.assertRaises(ValueError):
            payload.live_ignition(forged)


def _newc_files(raw):
    """Parse a newc cpio into {name: (mode, data)}."""
    out, i = {}, 0
    while True:
        assert raw[i:i + 6] == b"070701"
        f = [int(raw[i + 6 + 8 * k:i + 14 + 8 * k], 16) for k in range(13)]
        mode, size, nlen = f[1], f[6], f[11]
        name = raw[i + 110:i + 110 + nlen - 1].decode()
        i += 110 + nlen
        i += (4 - i % 4) % 4
        if name == "TRAILER!!!":
            return out
        out[name] = (mode, raw[i:i + size])
        i += size + (4 - size % 4) % 4


class PerIdentityAssembly(unittest.TestCase):
    """Non-activating #83 slice: the SAME assembly code build() uses, exercised with layout=per-identity/v1 on pinned local inputs.
    Not an ISO, not an install, not runtime evidence."""
    SHAS = {"flatcar-image": "11" * 32, "k3s-binary": "22" * 32, "k3s-airgap-images": "33" * 32, "jumpbox-image": "44" * 32}

    def resolved(self, **over):
        r = {n: {"sha256": s, "path": "/x/" + n} for n, s in self.SHAS.items()}
        r.update(over)
        return r

    def asm(self, layout=payload.JUMPBOX_LAYOUT, resolved=None):
        from urllib.parse import unquote
        from hossfab import build as B
        import gzip
        art, params, trust, oem = B.assemble_payload(example_doc(), resolved or self.resolved(), 1700000000, layout)
        files = _newc_files(gzip.decompress(oem))
        ign = json.loads(files["usr/share/oem/config.ign"][1])
        by = {f["path"]: f for f in ign["storage"]["files"]}
        return art, params, trust, ign, by, unquote

    def test_layout_assembly_carries_exact_assets_and_archive_binding(self):
        art, params, trust, ign, by, unquote = self.asm()
        self.assertEqual(params["jumpbox_layout"], "per-identity/v1")
        self.assertNotIn("jumpbox", params)
        self.assertEqual(art["jumpbox-image"], "hoss/artifacts/hoss-jumpbox-image.tar")
        self.assertEqual(list(art), ["flatcar-image", "k3s-binary", "k3s-airgap-images", "jumpbox-image"])
        t = json.loads(trust)
        self.assertEqual([a["name"] for a in t["artifacts"]].count("jumpbox-image"), 1)
        self.assertEqual([a["sha256"] for a in t["artifacts"] if a["name"] == "jumpbox-image"], ["44" * 32])
        # the embedded trust anchor is exactly the one assembled
        self.assertEqual(unquote(by["/opt/hoss/trust.json"]["contents"]["source"][len("data:,"):]).encode(), trust)
        want = {"hoss-topology": 0o755, "topology.yaml": 0o444, "backend.yaml.tmpl": 0o444, "audit-policy.yaml": 0o444}
        self.assertEqual({p for p in by} - {"/opt/hoss/hoss-install.sh", "/opt/hoss/trust.json"}, {"/opt/hoss/jumpbox/" + n for n in want})
        for n, mode in want.items():
            f = by["/opt/hoss/jumpbox/" + n]
            self.assertEqual(f["mode"], mode, n)
            self.assertEqual(unquote(f["contents"]["source"][len("data:,"):]).encode(), open(os.path.join(JB, "host", n), "rb").read(), n)
        for legacy in ("hoss-jumpbox", "manifests.yaml"):
            self.assertNotIn("/opt/hoss/jumpbox/" + legacy, by)
        blob = json.dumps(ign)
        self.assertNotIn("PRIVATE KEY", blob)
        self.assertEqual(ign["systemd"]["units"][0]["name"], "hoss-install.service")

    def test_default_none_assembly_has_no_layout_and_unchanged_shape(self):
        art, params, trust, ign, by, _ = self.asm(layout=None, resolved={k: v for k, v in self.resolved().items() if k != "jumpbox-image"})
        self.assertEqual(list(art), ["flatcar-image", "k3s-binary", "k3s-airgap-images"])
        self.assertEqual(set(params), {"state_min_gib", "state_partition_label", "hostname_default"})
        self.assertEqual(sorted(by), ["/opt/hoss/hoss-install.sh", "/opt/hoss/trust.json"])

    def test_missing_or_inconsistent_inputs_refused(self):
        from hossfab import build as B
        from hossfab.errors import HossfabError
        r = self.resolved(); del r["jumpbox-image"]
        for label, res, layout in (("missing archive", r, payload.JUMPBOX_LAYOUT),
                                   ("bad digest", self.resolved(**{"jumpbox-image": {"sha256": "XY" * 32}}), payload.JUMPBOX_LAYOUT),
                                   ("short digest", self.resolved(**{"jumpbox-image": {"sha256": "ab"}}), payload.JUMPBOX_LAYOUT),
                                   ("missing base artifact", {k: v for k, v in self.resolved().items() if k != "k3s-binary"}, payload.JUMPBOX_LAYOUT),
                                   ("unknown layout", self.resolved(), "per-identity/v2"),
                                   ("legacy-ish layout", self.resolved(), "container")):
            with self.subTest(label), self.assertRaises(HossfabError):
                B.assemble_payload(example_doc(), res, 1700000000, layout)

    def test_trust_layout_values_mixed_or_legacy_refused(self):
        base = {"state_min_gib": 40}
        for label, extra in (("boolean", {"jumpbox": True}), ("both keys", {"jumpbox": True, "jumpbox_layout": payload.JUMPBOX_LAYOUT}),
                             ("both keys false", {"jumpbox": False, "jumpbox_layout": payload.JUMPBOX_LAYOUT}),
                             ("unknown", {"jumpbox_layout": "x"}), ("empty", {"jumpbox_layout": ""}), ("null", {"jumpbox_layout": None}),
                             ("true", {"jumpbox_layout": True}), ("list", {"jumpbox_layout": [payload.JUMPBOX_LAYOUT]})):
            with self.subTest(label), self.assertRaises(ValueError):
                payload.trust_bytes([("k3s-binary", "hoss/artifacts/k3s", "0" * 64)], {**base, **extra})
        with self.assertRaises(ValueError):
            payload.live_ignition(json.dumps({"params": {"jumpbox_layout": "x"}}).encode())

    def test_public_config_and_build_still_refuse_per_identity(self):
        d = copy.deepcopy(example_doc())
        d["jumpbox"]["mode"] = "per-identity"
        d["artifacts"].append(copy.deepcopy(IMG))
        self.assertEqual(check(d)[0], 3)
        d["jumpbox"]["mode"] = "container"
        self.assertEqual(check(d)[0], 3)
        src = open(os.path.join(ROOT, "hossfab", "build.py")).read()
        self.assertEqual(src.count("assemble_payload(doc, resolved, epoch)"), 1)   # public build never passes a layout


class InstallerJumpbox(TI.StateBinding):
    """Real hoss-install.sh with fake disk tools, jumpbox build."""
    PATHS4 = dict(TI.PATHS, **{"jumpbox-image": "hoss/artifacts/hoss-jumpbox-image.tar"})

    def setUp(self):
        super().setUp()
        self.home_mib = "2"
        self.ophome_mib = "1"
        self.max_homes = "8"
        self.assets = os.path.join(self.t, "jbassets")
        os.makedirs(self.assets)
        for n in ("hoss-jumpbox", "manifests.yaml", "audit-policy.yaml"):
            shutil.copyfile(os.path.join(JB, "host", n), os.path.join(self.assets, n))
        self.payload = {n: (n + "-bytes").encode() for n in self.PATHS4}
        self.write_media(self.payload)
        self.write_trust(self.payload)
        real = TI.subprocess.run

        def run(cmd, *a, **kw):   # full_run() builds a clean env; inject the asset dir override into it
            if kw.get("env") is not None:
                kw["env"] = dict(kw["env"], HOSS_JUMPBOX_ASSETS=self.assets, HOSS_JUMPBOX_HOME_MIB=self.home_mib, HOSS_JUMPBOX_HOME_INODES="256",
                                  HOSS_JUMPBOX_OPHOME_MIB=self.ophome_mib, HOSS_JUMPBOX_OPHOME_INODES="128",
                                  HOSS_JUMPBOX_MAX_HOMES=self.max_homes)
            return real(cmd, *a, **kw)
        patcher = mock.patch.object(TI.subprocess, "run", run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_media(self, payload):
        shutil.rmtree(self.media, ignore_errors=True)
        for n, p in self.PATHS4.items():
            if n in payload:
                os.makedirs(os.path.dirname(os.path.join(self.media, p)), exist_ok=True)
                open(os.path.join(self.media, p), "wb").write(payload[n])

    def write_trust(self, payload, jumpbox=True):
        params = {"state_min_gib": 40, "state_partition_label": "HOSS-STATE", "hostname_default": "hoss-appliance"}
        if jumpbox:
            params["jumpbox"] = True
        doc = {"schema": "hossfab.hoss.dev/trust/v1", "params": params,
               "artifacts": [{"name": n, "path_in_iso": self.PATHS4[n], "sha256": TI.sha(payload[n])} for n in payload]}
        json.dump(doc, open(self.trust, "w"))

    def run_seed(self, seed):
        return self.full_run(seed_text=seed, typed=hashlib.sha256(seed.encode()).hexdigest())

    def state(self, *p):
        return os.path.join(self.run_dir, "hoss-install", "state", *p)

    def units(self, ign):
        return {u["name"]: u for u in ign["systemd"]["units"]}

    # CONTAINMENT: the shared-operator container deployment is unavailable; the installer refuses before ANY disk write.
    def test_jumpbox_build_refused_before_any_disk_write(self):
        for label, seed in (("with operators", OPSEED), ("without operators", TI.SEED)):
            with self.subTest(label):
                rc, log, guid, ign = self.run_seed(seed)
                self.assertNotEqual(rc, 0, log)
                self.assertIn("unavailable", log)
                self.assertIsNone(ign, "no Ignition/flatcar-install may happen")
                self.assertIsNone(guid, "no sgdisk/partition write may happen")
                self.assertFalse(os.path.exists(self.state("jumpbox")))
                self.assertNotIn("COMPLETE", log)

    def test_any_jumpbox_layout_key_refused_before_media_or_disk(self):
        cases = {"valid layout": {"jumpbox_layout": "per-identity/v1"}, "unknown": {"jumpbox_layout": "x"}, "empty": {"jumpbox_layout": ""},
                 "null": {"jumpbox_layout": None}, "non-string": {"jumpbox_layout": 1}, "object": {"jumpbox_layout": {}},
                 "mixed true": {"jumpbox": True, "jumpbox_layout": "per-identity/v1"}, "mixed false": {"jumpbox": False, "jumpbox_layout": "per-identity/v1"}}
        for label, extra in cases.items():
            with self.subTest(label):
                self.write_trust({n: self.payload[n] for n in TI.PATHS}, jumpbox=False)
                doc = json.load(open(self.trust))
                doc["params"].update(extra)
                json.dump(doc, open(self.trust, "w"))
                rc, log, guid, ign = self.full_run()
                self.assertNotEqual(rc, 0, log)
                self.assertIn("unsupported layout", log)
                self.assertIsNone(ign); self.assertIsNone(guid)
                self.assertNotIn("COMPLETE", log)
                self.assertNotIn("verifying payload digests", log)     # refused before the media was read
        self.write_trust({n: self.payload[n] for n in TI.PATHS}, jumpbox=False)
        doc = json.load(open(self.trust)); doc["params"] = "oops"; json.dump(doc, open(self.trust, "w"))
        self.assertNotEqual(self.full_run()[0], 0)

    def test_layout_refusal_precedes_media_and_has_no_override(self):
        s = open(os.path.join(ROOT, "installer", "hoss-install.sh")).read()
        r = s.index('[ "$JBL" = false ] || fail')
        for later in ("blkid -t LABEL=HOSS-ISO", "mount -o ro", "flatcar-install", "sgdisk", "IFS= read -r expect"):   # actual seed read
            self.assertLess(r, s.index(later), later)
        self.assertNotRegex(s[r - 500:r + 300], r"HOSS_(ALLOW|UNSAFE|JUMPBOX_ENABLE|LAYOUT)")

    def test_refusal_precedes_media_and_seed_handling(self):
        s = open(os.path.join(ROOT, "installer", "hoss-install.sh")).read()
        refuse = s.index('[ "$JUMPBOX" != true ] || fail')
        for later in ("blkid -t LABEL=HOSS-ISO", "flatcar-install", "sgdisk", "mkfs.ext4", "IFS= read -r expect"):   # actual seed read
            self.assertLess(refuse, s.index(later), later)
        self.assertNotRegex(s[refuse - 400:refuse + 400], r"HOSS_(ALLOW|UNSAFE|JUMPBOX_ENABLE)")   # no override

    def test_node_only_install_still_works(self):
        self.write_trust({n: self.payload[n] for n in TI.PATHS}, jumpbox=False)
        rc, log, guid, ign = self.full_run()
        self.assertEqual(rc, 0, log)
        self.assertIsNotNone(ign)
        self.assertNotIn("hoss-jumpbox", json.dumps(ign))


class LegacyHostActivationRefused(unittest.TestCase):
    """The host agent must not publish operator access through the shared deployment when run as root (the only way to reach the cluster)."""

    AGENT = os.path.join(JB, "host", "hoss-jumpbox")

    @unittest.skipUnless(os.geteuid() == 0, "needs root to exercise the production (root) path")
    def test_root_reconcile_add_remove_refuse_without_touching_state(self):
        with tempfile.TemporaryDirectory() as d:
            kc = os.path.join(d, "k3s"); open(kc, "w").write("#!/bin/sh\ntouch %s/kubectl-called\n" % d); os.chmod(kc, 0o755)
            env = dict(os.environ, HOSS_JUMPBOX_STATE=os.path.join(d, "state"), HOSS_K3S=kc, HOSS_JUMPBOX_TEST_NONROOT="1")
            for args in (["reconcile"], ["add", "alice", "/nonexistent"], ["remove", "alice"]):
                r = subprocess.run(["bash", self.AGENT, *args], env=env, capture_output=True, text=True, timeout=30)
                self.assertNotEqual(r.returncode, 0, args)
                self.assertIn("unavailable", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(d, "kubectl-called")))
            self.assertFalse(os.path.exists(os.path.join(d, "state")))

    def test_source_guard_precedes_lock_and_has_no_override(self):
        s = open(self.AGENT).read()
        g = s.index("the shared-operator jumpbox deployment is unavailable")
        self.assertLess(g, s.index('exec 9>"$STATE/.lock"'))
        self.assertIn('[ "$(id -u)" -eq 0 ]', s[g - 300:g])
        self.assertNotRegex(s[g - 600:g + 300], r"HOSS_JUMPBOX_(ENABLE|ALLOW|UNSAFE)")


# Only this class's own tests: do not re-run the inherited StateBinding/InstallerTrust suites here.
for _n in dir(TI.StateBinding):
    if _n.startswith("test") and _n not in InstallerJumpbox.__dict__:
        setattr(InstallerJumpbox, _n, None)


def docs():
    return [d for d in yaml.safe_load_all(open(os.path.join(JB, "host", "manifests.yaml")).read().replace("__API_IP__", "10.0.0.5"))]


@unittest.skipUnless(have_build_tools(), "build tools not installed")
class BuildWithJumpbox(unittest.TestCase):
    """Real xorriso/grub ISO build (tiny fixtures): jumpbox mode carries the pinned image + host assets, node-only is unchanged."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hossfab-jb-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    @staticmethod
    def ignition(raw):
        i = raw.index(b'{\n "ignition"')
        return json.JSONDecoder().raw_decode(raw[i:].decode())[0]

    def oem(self, fx, ver="0.1.0-dev"):
        import gzip
        iso = os.path.join(fx.out_dir(), f"hoss-appliance-{ver}.iso")
        got = os.path.join(self.tmp, "oem.cpio.gz")
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/hoss/oem.cpio.gz", got], check=True, capture_output=True)
        return gzip.decompress(open(got, "rb").read()), iso

    def test_jumpbox_build_and_node_only_build(self):
        fx = Fixture(self.tmp)
        code, out, err = run_cli("build", "-f", fx.cfg())
        self.assertEqual(code, 0, out + err)
        raw0, _ = self.oem(fx)
        self.assertEqual([f["path"] for f in self.ignition(raw0)["storage"]["files"]], ["/opt/hoss/hoss-install.sh", "/opt/hoss/trust.json"])
        man0 = json.load(open(os.path.join(fx.out_dir(), "hoss-appliance-0.1.0-dev.manifest.json")))
        self.assertEqual(len(man0["artifacts"]), 3)
        # jumpbox build from the same fixtures plus a pinned image tar
        tar = os.path.join(fx.dl, "jb.tar")
        open(tar, "wb").write(b"fixture jumpbox image tar")
        doc = copy.deepcopy(fx.doc)
        doc["jumpbox"]["mode"] = "container"
        doc["versions"]["hoss_appliance"] = "0.1.1-dev"
        doc["artifacts"].append({"name": "jumpbox-image", "source": "file://" + tar, "sha256": hashlib.sha256(open(tar, "rb").read()).hexdigest()})
        fx.doc = doc
        fx.files["jumpbox-image"] = "jb.tar"
        fx.warm_cache()
        code, out, err = run_cli("build", "-f", fx.cfg(doc))
        self.assertNotEqual(code, 0, out + err)   # containment: container mode is refused; no ISO is produced
        self.assertFalse(os.path.exists(os.path.join(fx.out_dir(), "hoss-appliance-0.1.1-dev.iso")))


class ManifestPosture(unittest.TestCase):
    def kind(self, k):
        return [d for d in docs() if d["kind"] == k]

    def pod(self):
        return self.kind("Deployment")[0]["spec"]["template"]["spec"]

    def test_container_is_not_privileged_and_minimal(self):
        c = self.pod()["containers"][0]
        sc = c["securityContext"]
        self.assertIs(sc["privileged"], False)
        self.assertIs(sc["allowPrivilegeEscalation"], False)
        self.assertIs(sc["readOnlyRootFilesystem"], True)
        self.assertEqual(sc["capabilities"]["drop"], ["ALL"])
        self.assertEqual(set(sc["capabilities"]["add"]), {"CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "KILL"})
        self.assertEqual(self.pod()["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        self.assertEqual(c["imagePullPolicy"], "Never")

    def test_no_host_namespaces_or_hostpath(self):
        p = self.pod()
        for k in ("hostNetwork", "hostPID", "hostIPC"):
            self.assertFalse(p.get(k))
        self.assertFalse([v for v in p["volumes"] if "hostPath" in v])
        self.assertIs(p["automountServiceAccountToken"], False)
        self.assertEqual(p["containers"][0]["ports"][0]["hostPort"], 22)

    def test_pod_token_is_projected_root_only(self):
        api = [v for v in self.pod()["volumes"] if v["name"] == "api"][0]["projected"]
        self.assertEqual(api["defaultMode"], 0o400)

    def test_operator_role_is_read_nodes_only(self):
        r = [d for d in self.kind("ClusterRole") if d["metadata"]["name"] == "hoss-operator"][0]["rules"]
        self.assertEqual(r, [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list", "watch"]}])

    def test_sync_role_namespaced_secret_read_only(self):
        r = self.kind("Role")[0]
        self.assertEqual(r["metadata"]["namespace"], "hoss-jumpbox")
        self.assertEqual(r["rules"], [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}])

    def test_no_cluster_admin_anywhere(self):
        self.assertNotIn("cluster-admin", yaml.safe_dump(docs()))

    def test_network_policy_limits_egress_to_api_and_dns(self):
        np = self.kind("NetworkPolicy")[0]["spec"]
        self.assertEqual(sorted(np["policyTypes"]), ["Egress", "Ingress"])
        cidrs = [t["ipBlock"]["cidr"] for e in np["egress"] for t in e["to"] if "ipBlock" in t]
        self.assertEqual(cidrs, ["10.0.0.5/32", "10.43.0.1/32"])
        self.assertEqual(np["ingress"], [{"ports": [{"protocol": "TCP", "port": 2200}]}])

    def test_image_and_manifests_carry_no_secret_material(self):
        for rel in ("image/Containerfile", "image/entrypoint.sh", "image/sshd_config", "host/manifests.yaml"):
            t = open(os.path.join(JB, rel)).read()
            self.assertNotIn("PRIVATE KEY", t)
            self.assertNotIn("k3s.yaml", t)
        self.assertIn("rm -f /etc/ssh/ssh_host_*", open(os.path.join(JB, "image/Containerfile")).read())

    def test_sshd_is_key_only_without_forwarding(self):
        t = open(os.path.join(JB, "image/sshd_config")).read()
        for line in ("PasswordAuthentication no", "PermitRootLogin no", "AuthenticationMethods publickey",
                     "AllowTcpForwarding no", "PermitUserEnvironment no", "AllowGroups hoss-operators"):
            self.assertIn(line, t)

    def test_audit_policy_attributes_operators(self):
        p = yaml.safe_load(open(os.path.join(JB, "host", "audit-policy.yaml")))
        rules = p["rules"]
        self.assertEqual(p["omitStages"], ["RequestReceived"])
        # exact ordered rule list: backend group first, legacy group second, mutations, final None (first match wins)
        self.assertEqual(rules, [
            {"level": "Metadata", "userGroups": ["system:serviceaccounts:hoss-backend"]},
            {"level": "Metadata", "userGroups": ["system:serviceaccounts:hoss-jumpbox"]},
            {"level": "Metadata", "verbs": ["create", "update", "patch", "delete", "deletecollection"]},
            {"level": "None"}])
        # no body logging anywhere, and only Metadata/None levels
        self.assertEqual({r["level"] for r in rules}, {"Metadata", "None"})
        self.assertNotIn("Request", json.dumps(p).replace("RequestReceived", ""))
        self.assertNotIn("RequestResponse", json.dumps(p))


class BoundedReconcile(unittest.TestCase):
    """Deterministic, fixture-level (not Flatcar) checks of the entrypoint's bounded per-operator subprocess."""

    SRC = os.path.join(JB, "image", "entrypoint.sh")

    def _run_bounded(self, secs, body):
        text = open(self.SRC).read()
        start = text.index("run_bounded() {")
        end = text.index("\n}\n", start) + 3
        script = text[start:end] + f'\nrun_bounded {secs} {body}\necho "rc=$?"\n'
        t0 = __import__("time").monotonic()
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
        return r, __import__("time").monotonic() - t0

    def test_blocked_child_is_killed_with_its_group(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = os.path.join(d, "kubeconfig")
            os.mkfifo(fifo)
            # a reader on an operator-controlled FIFO blocks forever; the grandchild must also die
            r, dt = self._run_bounded(1, f"bash -c 'sleep 300 & cat {fifo}; wait'")
            self.assertIn("rc=124", r.stdout)
            self.assertLess(dt, 5)
            ps = subprocess.run(["pgrep", "-f", "sleep 300"], capture_output=True, text=True)
            self.assertEqual(ps.stdout.strip(), "", "grandchild process leaked after timeout")

    def test_fixture_path_is_cwd_independent(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(tempfile.gettempdir())
        self.assertTrue(os.path.isfile(self.SRC), self.SRC)

    def test_pass_budget_bounds_many_blocked_operators(self):
        # 13 operators whose step blocks: total time is bounded by the global pass budget, not by operator count.
        text = open(self.SRC).read()
        rb = text[text.index("run_bounded() {"):]
        rb = rb[:rb.index("\n}\n") + 3]
        script = ("KCTIMEOUT=10; PASSBUDGET=2; SECONDS=0\n" + rb +
                  'PASS_END=$((SECONDS + PASSBUDGET)); n=0\n'
                  'for i in $(seq 1 13); do\n'
                  '  left=$((PASS_END - SECONDS)); lim=$KCTIMEOUT; [ "$left" -lt "$lim" ] && lim=$left\n'
                  '  if [ "$lim" -ge 1 ]; then run_bounded "$lim" sleep 300; n=$((n+1)); fi\n'
                  'done\necho "attempted=$n"\n')
        t0 = __import__("time").monotonic()
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
        self.assertLess(__import__("time").monotonic() - t0, 8, r.stdout + r.stderr)
        self.assertLess(int(r.stdout.split("attempted=")[1]), 13)
        self.assertEqual(subprocess.run(["pgrep", "-f", "sleep 300"], capture_output=True, text=True).stdout.strip(), "")

    def test_reserved_names_rejected_in_all_three_paths(self):
        self.assertIn("reserved_name", open(self.SRC).read())
        self.assertIn("RESERVED_RE", open(os.path.join(JB, "host", "hoss-jumpbox")).read())
        self.assertIn("is reserved", open(os.path.join(ROOT, "installer", "hoss-install.sh")).read())

    def test_fast_child_returns_its_status(self):
        r, dt = self._run_bounded(5, "bash -c 'exit 3'")
        self.assertIn("rc=3", r.stdout)
        self.assertLess(dt, 2)

    def test_source_posture(self):
        s = open(self.SRC).read()
        self.assertIn('run_bounded "$lim" su', s)
        self.assertIn("PASS_END", s)
        self.assertIn("--request-timeout", s)
        self.assertIn("SECONDS - LAST_OK", s)
        # outage clock is stamped at the API read, before revocation/provisioning
        self.assertLess(s.index("LAST_OK=$SECONDS   #"), s.index('withdraw "$n" "${UIDS[$n]}"'))
        # withdrawal + teardown request come before any provisioning in the sync pass
        self.assertLess(s.index('withdraw "$n" "${UIDS[$n]}"'), s.index('provision "$n" "$uid" "$item"'))


@unittest.skipUnless(shutil.which("jq") and shutil.which("setsid") and shutil.which("bash"), "jq/setsid/bash required")
class SyncPath(unittest.TestCase):
    """Runs the REAL entrypoint.sh sync_once/provision/revoke (sourced with HOSS_SOURCE_ONLY) against a fake kubectl/su/chown/pkill.

    Unprivileged fixture (paths overridden into a tmpdir); not Flatcar or real-sshd evidence."""

    SRC = os.path.join(JB, "image", "entrypoint.sh")

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-sync-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.bin = os.path.join(self.t, "bin"); os.makedirs(self.bin)
        self.log = os.path.join(self.t, "log"); open(self.log, "w").close()
        self.block = os.path.join(self.t, "block"); open(self.block, "w").close()
        self.base = os.path.join(self.t, "base"); os.makedirs(self.base)
        open(os.path.join(self.base, "passwd"), "w").write("root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:d:/:/sbin/nologin\n")
        open(os.path.join(self.base, "group"), "w").write("root:x:0:\ndaemon:x:1:\n")
        open(os.path.join(self.base, "shadow"), "w").write("root:*:19000:0:99999:7:::\n")
        for d in ("run/etc", "run/keys", "run/creds", "data/home"):
            os.makedirs(os.path.join(self.t, d))
        self.run_dir, self.data = os.path.join(self.t, "run"), os.path.join(self.t, "data")

        def tool(name, body):
            p = os.path.join(self.bin, name)
            open(p, "w").write("#!/bin/bash\n" + body)
            os.chmod(p, 0o755)
        tool("kubectl", 'cat "$FAKE_JSON"\n')
        tool("chown", "exit 0\n")
        # touch syncfail => every barrier fails; touch syncfail_post => only barriers AFTER the rename (no .new pending) fail.
        # Each call records whether a replacement file was still pending, so tests can assert the barrier ordering.
        tool("sync", f'n={self.data}/identities.new; if [ -e "$n" ]; then echo pre >> "{self.t}/synctrace"; else echo post >> "{self.t}/synctrace"; fi\n'
                     f'[ -e "{self.t}/syncfail" ] && exit 1\n[ -e "{self.t}/syncfail_post" ] && [ ! -e "$n" ] && exit 1\nexit 0\n')
        # records what the operator's key file looked like at the moment sessions are killed
        tool("pkill", f'echo "kill $* keys_alice=$([ -e "{self.run_dir}/keys/alice" ] && echo present || echo absent)" >> "{self.log}"\n')
        tool("su", f'n=$3\nif grep -qx "$n" "{self.block}"; then exec sleep 299; fi\ntouch "{self.log}.kc.$n"\nexit 0\n')

    @staticmethod
    def secret(name, uid, gen, key, token):
        b = lambda s: base64.b64encode(s.encode()).decode()
        return {"metadata": {"uid": gen, "labels": {"hoss.dev/operator": "true", "hoss.dev/operator-name": name}},
                "data": {"uid": b(f"{uid}\n"), "token": b(token), "ca.crt": b("CA"), "authorized_keys": b(key + "\n")}}

    def snapshot(self, name, items):
        p = os.path.join(self.t, name)
        json.dump({"items": items}, open(p, "w"))
        return p

    def drive(self, body, timeout=60, fake_restart=True, **env):
        e = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], HOSS_SOURCE_ONLY="1", HOSS_RUN=self.run_dir,
                 HOSS_DATA=self.data, HOSS_BASE=self.base, HOSS_ALLOW_SHARED_SLOTS="1")
        e.update(env)
        # Each drive() is one "container lifetime" (fresh shell state). restart_boundary is replaced by a recorder that RETURNS, so the
        # tests also prove sync_once itself stops (rc 70, nothing published) instead of relying on the real exit.
        fake = (f'restart_boundary() {{ echo "RESTART keys_alice=$([ -e "{self.run_dir}/keys/alice" ] && echo present || echo absent)'
                f' tok_alice=$([ -e "{self.run_dir}/creds/alice/token" ] && echo present || echo absent)" >> "{self.log}"; }}\n') if fake_restart else ""
        script = f'source "{self.SRC}"\nrebuild_accounts\n' + fake + body + "\ntrue\n"
        t0 = time.monotonic()
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=timeout, env=e)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return time.monotonic() - t0

    # --- storage isolation: homes on their own bounded filesystem, never the control-state filesystem -------------------------------
    def test_home_on_shared_state_filesystem_is_refused(self):
        self.drive(f'home_isolated; echo "rc=$?" >> "{self.log}"\n')
        self.assertIn("rc=1", open(self.log).read())          # real stat: home and data are on the same fs in this tmpdir

    def test_home_on_distinct_filesystem_is_accepted(self):
        # fixture `stat` reporting different device numbers for the state dir and the home dir (no privilege to mount in CI)
        p = os.path.join(self.bin, "stat")
        open(p, "w").write('#!/bin/bash\ncase "$3" in */home) echo 2;; *) echo 1;; esac\n')
        os.chmod(p, 0o755)
        self.drive(f'home_isolated; echo "rc=$?" >> "{self.log}"\n')
        self.assertIn("rc=0", open(self.log).read())

    def test_missing_home_mount_is_refused_not_created_on_shared_state(self):
        shutil.rmtree(os.path.join(self.data, "home"))
        self.drive(f'home_isolated; echo "rc=$?" >> "{self.log}"\n')
        self.assertIn("rc=1", open(self.log).read())
        self.assertFalse(os.path.exists(os.path.join(self.data, "home")), "must not fall back to creating homes on shared state")

    def test_shared_home_escape_is_fixture_only(self):
        self.drive(f'home_isolated; echo "rc=$?" >> "{self.log}"\n', HOSS_ALLOW_SHARED_HOME="1")
        self.assertIn("rc=0", open(self.log).read())
        self.assertNotIn("HOSS_ALLOW_SHARED_HOME", open(os.path.join(JB, "host", "manifests.yaml")).read())

    def test_fresh_home_filesystem_lost_and_found_is_not_legacy_state(self):
        os.makedirs(os.path.join(self.data, "home", "lost+found"))
        self.drive(f'ledger_init; echo "rc=$?" >> "{self.log}"\n')
        self.assertIn("rc=0", open(self.log).read())

    @unittest.skipIf(os.geteuid() == 0, "root bypasses the 0000 mode used to model an inaccessible slot")
    def test_inaccessible_surviving_slot_blocks_ledger_initialisation(self):
        # control PVC replaced (no ledger, no retired file) but an operator-owned unreadable slot survives on the home volume:
        # enumeration failure must NOT be read as "empty"; nothing is initialised, so a same-uid Secret cannot inherit it.
        slot = os.path.join(self.data, "home", "alice.20001")
        os.makedirs(slot)
        os.chmod(slot, 0o000)
        self.addCleanup(os.chmod, slot, 0o700)
        # Model the surviving slot faithfully: a foreign-owned (uid 20001) 0700 mount root on its own device that this process cannot
        # list. The real dir stays 0000 so enumeration really fails, but stat reports owner/mode/device so home_mode_ok cannot "repair"
        # it (the runner owns the fixture dir and could chmod it, which a CHOWN-only container cannot do for an operator-owned slot).
        shim = ('stat() { if [ "$1" = "-c" ] && [ "${3##*/}" = "alice.20001" ]; then\n'
                '  case "$2" in %d) echo 999999;; %u) echo 20001;; %a) echo 700;; *) command stat "$@";; esac\n'
                'else command stat "$@"; fi; }\n')
        self.drive(shim + f'ledger_init; echo "rc=$?" >> "{self.log}"\n')
        self.assertIn("rc=1", open(self.log).read())
        self.assertFalse(os.path.exists(os.path.join(self.data, "identities")), "ledger must not be created over an uninspectable home")
        j = self.snapshot("jr", [self.secret("alice", 20001, "gen-two-bbbb", "ssh-ed25519 AAAAnew", "TOKEN-NEW")])
        self.drive(shim + f'FAKE_JSON="{j}" sync_once\n')
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "keys", "alice")), "UID reuse over a surviving home must publish nothing")

    def test_limits_apply_with_inherited_high_soft_limits(self):
        # soft limits are lowered before hard ones, so an inherited soft limit above the target cannot make the hard-limit drop fail
        text = open(self.SRC).read()
        start = text.index("start_sshd_limited() {")
        body = text[start:text.index("exec /usr/sbin/sshd", start)]
        script = ('log() { echo "$*"; }\nulimit -S -n "$(ulimit -Hn)" 2>/dev/null\n'   # soft raised to (inherited) hard: above the 512 target
                  + body + '\n  echo "applied n=$(ulimit -Sn)/$(ulimit -Hn) u=$(ulimit -Su)/$(ulimit -Hu)"\n}\n( start_sshd_limited )\n')
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, HOSS_OP_NPROC="200", HOSS_OP_NOFILE="512"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("applied n=512/512 u=200/200", r.stdout)

    def test_home_exhaustion_does_not_block_control_records(self):
        # the ledger/retirement live under $DATA, not under $DATA/home: a refused home allocation (fixture: unwritable home) must not
        # stop the control ledger from being written
        os.chmod(os.path.join(self.data, "home"), 0o500)
        self.addCleanup(os.chmod, os.path.join(self.data, "home"), 0o700)
        self.drive(f'ledger_init && ledger_put alice 20001 gen-one-aaaa; echo "rc=$?" >> "{self.log}"\n')
        self.assertIn("rc=0", open(self.log).read())
        self.assertIn("alice 20001 gen-one-aaaa", open(os.path.join(self.data, "identities")).read())

    def test_manifests_separate_home_volume(self):
        d = [x for x in docs() if x["kind"] == "Deployment"][0]["spec"]["template"]["spec"]
        vols = {v["name"]: v for v in d["volumes"]}
        self.assertEqual(vols["home"]["persistentVolumeClaim"]["claimName"], "jumpbox-home")
        self.assertNotEqual(vols["home"]["persistentVolumeClaim"]["claimName"], vols["data"]["persistentVolumeClaim"]["claimName"])
        mounts = {m["name"]: m["mountPath"] for m in d["containers"][0]["volumeMounts"]}
        self.assertEqual((mounts["data"], mounts["home"]), ("/data", "/data/home"))
        pv = [x for x in docs() if x["kind"] == "PersistentVolume"][0]
        self.assertNotIn("hostPath", pv["spec"])
        self.assertEqual(pv["spec"]["local"]["path"], "/var/lib/hoss/jumpbox-home/mnt")
        pvc = [x for x in docs() if x["kind"] == "PersistentVolumeClaim" and x["metadata"]["name"] == "jumpbox-home"][0]
        self.assertEqual(pvc["spec"]["volumeName"], "jumpbox-home")
        self.assertNotEqual(pvc["spec"]["storageClassName"], "local-path")

    def test_recreated_identity_revokes_old_session_before_publishing(self):
        k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIkeyone"
        k2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIkeytwo"
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", k1, "TOKEN-ONE")])
        j2 = self.snapshot("j2", [self.secret("alice", 20003, "gen-two-bbbb", k2, "TOKEN-TWO")])   # same name, new Secret, new key, NEW uid (host never reuses)
        # container lifetime 1: publish gen one, resync the same generation (no restart), then the replacement appears
        self.drive(f'FAKE_JSON="{j1}" sync_once\necho PHASE2 >> "{self.log}"\nFAKE_JSON="{j1}" sync_once\n'
                   f'echo PHASE3 >> "{self.log}"\nFAKE_JSON="{j2}" sync_once; echo "rc=$?" >> "{self.log}"\n')
        lines = open(self.log).read().splitlines()
        p2, p3 = lines.index("PHASE2"), lines.index("PHASE3")
        self.assertEqual([l for l in lines[:p3] if l.startswith("RESTART")], [], "same generation must not restart the container")
        restarts = [l for l in lines[p3:] if l.startswith("RESTART")]
        self.assertEqual(len(restarts), 1, lines)
        # teardown is requested only after the old key/token were withdrawn, and sync_once stops (rc 70) without publishing anything new
        self.assertIn("keys_alice=absent", restarts[0]); self.assertIn("tok_alice=absent", restarts[0])
        self.assertIn("rc=70", lines)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "keys", "alice")), "replacement published before the restart")
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "creds", "alice", "token")), "replacement token published before the restart")
        open(self.log, "w").close()
        # container lifetime 2 (fresh process state, new PID namespace in production): only now is the current snapshot published
        self.drive(f'FAKE_JSON="{j2}" sync_once; echo "rc=$?" >> "{self.log}"\n')
        self.assertEqual([l for l in open(self.log).read().splitlines() if l.startswith("RESTART")], [])
        keys = open(os.path.join(self.run_dir, "keys", "alice")).read()
        self.assertIn("keytwo", keys); self.assertNotIn("keyone", keys)
        # `jq -r` emits the decoded token plus exactly one terminal LF. client-go's tokenFile loader trims surrounding
        # whitespace, so one terminal LF is valid; assert exactly that (no other bytes, no old token).
        tok = open(os.path.join(self.run_dir, "creds", "alice", "token")).read()
        self.assertEqual(tok, "TOKEN-TWO\n")
        self.assertNotIn("TOKEN-ONE", tok)

    def test_removed_operator_is_revoked_and_others_untouched(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeya", "TA"),
                                  self.secret("bob", 20002, "gen-one-bbbb", "ssh-ed25519 AAAAkeyb", "TB")])
        j2 = self.snapshot("j2", [self.secret("bob", 20002, "gen-one-bbbb", "ssh-ed25519 AAAAkeyb", "TB")])
        self.drive(f'FAKE_JSON="{j1}" sync_once\nFAKE_JSON="{j2}" sync_once; echo "rc=$?" >> "{self.log}"\n')
        lines = open(self.log).read().splitlines()
        self.assertEqual([l for l in lines if l.startswith("RESTART")], ["RESTART keys_alice=absent tok_alice=absent"])
        self.assertIn("rc=70", lines)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "keys", "alice")))
        # documented contract: the restart drops ALL sessions (bob included); bob is served again by the next container lifetime
        open(self.log, "w").close()
        self.drive(f'FAKE_JSON="{j2}" sync_once\n')
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, "keys", "bob")))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "keys", "alice")))

    def test_same_generation_refresh_never_restarts(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeya", "TOKEN-A")])
        j2 = self.snapshot("j2", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeya", "TOKEN-B")])   # refreshed token, same Secret uid
        self.drive(f'FAKE_JSON="{j1}" sync_once\nFAKE_JSON="{j2}" sync_once; echo "rc=$?" >> "{self.log}"\n')
        lines = open(self.log).read().splitlines()
        self.assertEqual([l for l in lines if l.startswith("RESTART")], []); self.assertIn("rc=0", lines)
        self.assertEqual(open(os.path.join(self.run_dir, "creds", "alice", "token")).read(), "TOKEN-B\n")

    def test_retired_uid_is_never_published_again(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        j2 = self.snapshot("j2", [self.secret("alice", 20001, "gen-two-bbbb", "ssh-ed25519 AAAAkeytwo", "TOKEN-TWO")])   # new generation, reused uid
        self.drive(f'FAKE_JSON="{j1}" sync_once\nFAKE_JSON="{j2}" sync_once\n')
        self.drive(f'FAKE_JSON="{j2}" sync_once\n')   # the restarted container still refuses the retired uid (ledger on the data volume)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "keys", "alice")))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "creds", "alice", "token")))

    def init_ledger(self):
        """An already-initialised (empty) identity ledger, as on any installed appliance whose host created the slot first."""
        open(os.path.join(self.data, "identities"), "w").write("# hoss-jumpbox identities v1\n")

    def published(self, name="alice"):
        return os.path.exists(os.path.join(self.run_dir, "keys", name)) or os.path.exists(os.path.join(self.run_dir, "creds", name, "token"))

    def test_secret_recreated_during_downtime_with_same_uid_is_refused(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        j2 = self.snapshot("j2", [self.secret("alice", 20001, "gen-two-bbbb", "ssh-ed25519 AAAAkeytwo", "TOKEN-TWO")])
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        self.assertTrue(self.published())
        # container stopped; Secret recreated from unchanged host state (same uid, new generation); fresh container lifetime
        shutil.rmtree(os.path.join(self.run_dir, "keys")); os.makedirs(os.path.join(self.run_dir, "keys"))
        shutil.rmtree(os.path.join(self.run_dir, "creds")); os.makedirs(os.path.join(self.run_dir, "creds"))
        self.drive(f'FAKE_JSON="{j2}" sync_once\n')
        self.assertFalse(self.published())
        self.assertEqual(sorted(os.listdir(os.path.join(self.data, "home"))), ["alice.20001"])   # no new home adopted either

    def test_same_identity_after_restart_is_republished(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        shutil.rmtree(os.path.join(self.run_dir, "keys")); os.makedirs(os.path.join(self.run_dir, "keys"))
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        self.assertTrue(self.published())

    def test_replacement_during_downtime_with_new_uid_retires_old_uid(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        j2 = self.snapshot("j2", [self.secret("alice", 20003, "gen-two-bbbb", "ssh-ed25519 AAAAkeytwo", "TOKEN-TWO")])
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        self.drive(f'FAKE_JSON="{j2}" sync_once\n')
        self.assertEqual(open(os.path.join(self.data, "retired-uids")).read().split(), ["20001"])
        self.assertIn("alice 20003 gen-two-bbbb", open(os.path.join(self.data, "identities")).read())
        self.assertTrue(os.path.isdir(os.path.join(self.data, "home", "alice.20003")))

    def test_failed_ledger_write_publishes_nothing(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        open(os.path.join(self.t, "syncfail"), "w").close()
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        self.assertFalse(self.published())
        self.assertEqual(os.listdir(os.path.join(self.data, "home")), [])

    def test_ledger_replacement_flushed_after_rename_before_admission(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        trace = open(os.path.join(self.t, "synctrace")).read().split()
        # initial ledger creation and the association write each: flush data (pre) then flush the rename (post)
        self.assertEqual(trace[:4], ["pre", "post", "pre", "post"], trace)
        self.assertTrue(self.published())

    def test_failed_post_rename_flush_publishes_nothing(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        open(os.path.join(self.t, "syncfail_post"), "w").close()
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        self.assertFalse(self.published())
        self.assertEqual(os.listdir(os.path.join(self.data, "home")), [])
        os.unlink(os.path.join(self.t, "syncfail_post"))
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')   # barrier works again: only now is the identity admitted
        self.assertTrue(self.published())

    def test_persistent_post_rename_failure_never_admits_on_later_polls(self):
        # Ledger initialised successfully; then the barrier after the association rename fails persistently. The association is
        # visible in the ledger, but no poll may admit it (no keys, credentials or home) until a barrier succeeds.
        j0 = self.snapshot("j0", [])
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        self.drive(f'FAKE_JSON="{j0}" sync_once\nls "{self.data}/identities" >/dev/null\n'
                   f'touch "{self.t}/syncfail_post"\n'
                   f'ledger_init\nFAKE_JSON="{j1}" sync_once\nFAKE_JSON="{j1}" sync_once\nFAKE_JSON="{j1}" sync_once\n')
        self.assertIn("alice 20001 gen-one-aaaa", open(os.path.join(self.data, "identities")).read())
        self.assertFalse(self.published())
        self.assertEqual(os.listdir(os.path.join(self.data, "home")), [])
        # a restarted container (fresh process) with the failure still present also refuses
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')
        self.assertFalse(self.published())
        os.unlink(os.path.join(self.t, "syncfail_post"))
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')   # recovery requires a successful barrier
        self.assertTrue(self.published())

    def test_failed_retirement_write_fails_closed_across_restart(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        j2 = self.snapshot("j2", [self.secret("alice", 20003, "gen-two-bbbb", "ssh-ed25519 AAAAkeytwo", "TOKEN-TWO")])
        self.drive(f'FAKE_JSON="{j1}" sync_once\ntouch "{self.t}/syncfail"\nFAKE_JSON="{j2}" sync_once\n')   # retire append fails (reported)
        self.assertFalse(self.published())
        self.drive(f'FAKE_JSON="{j2}" sync_once\n')   # restarted container cannot persist the retirement: still nothing published
        self.assertFalse(self.published())
        os.unlink(os.path.join(self.t, "syncfail"))
        self.drive(f'FAKE_JSON="{j2}" sync_once\n')   # persistence works again: only now the new generation is published
        self.assertTrue(self.published())

    def test_corrupt_or_legacy_state_fails_closed(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        ident = os.path.join(self.data, "identities")
        for label, setup in (("garbage", lambda: open(ident, "w").write("not a ledger\n")),
                             ("badline", lambda: open(ident, "w").write("# hoss-jumpbox identities v1\nalice twenty x\n")),
                             ("dup", lambda: open(ident, "w").write("# hoss-jumpbox identities v1\nalice 20001 gen-one-aaaa\nbob 20001 gen-bbbb-1111\n")),
                             ("legacy-home", lambda: os.makedirs(os.path.join(self.data, "home", "alice.20001"))),
                             ("legacy-retired", lambda: open(os.path.join(self.data, "retired-uids"), "w").write("20009\n"))):
            with self.subTest(label):
                for p in (ident, os.path.join(self.data, "retired-uids")):
                    if os.path.exists(p): os.unlink(p)
                shutil.rmtree(os.path.join(self.data, "home")); os.makedirs(os.path.join(self.data, "home"))
                setup()
                self.drive(f'FAKE_JSON="{j1}" sync_once\n')
                self.assertFalse(self.published())

    def test_trailing_hyphen_and_one_char_names_at_runtime(self):
        j = self.snapshot("j", [self.secret("alice-", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "T"),
                                self.secret("a", 20002, "gen-one-aaab", "ssh-ed25519 AAAAkeytwo", "T")])
        self.drive(f'FAKE_JSON="{j}" sync_once\n')
        self.assertFalse(self.published("alice-"))
        self.assertTrue(self.published("a"))

    # --- slot-root mode must be 0700 BEFORE ownership transfer (CHOWN without FOWNER cannot chmod afterwards) -----------------------
    def test_slot_mode_fixed_before_chown_and_before_publication(self):
        slot = os.path.join(self.data, "home", "alice.20001")
        os.makedirs(slot); os.chmod(slot, 0o755)          # freshly formatted ext4 root is 0755
        self.init_ledger()                                 # the host-provided slot must not be mistaken for pre-ledger legacy state
        # chown shim records the mode AND whether the key was already published at the moment ownership transfers
        p = os.path.join(self.bin, "chown")
        open(p, "w").write(f'#!/bin/bash\ncase "$2" in *home/alice.20001) echo "chown mode=$(stat -c %a "$2") key=$([ -e "{self.run_dir}/keys/alice" ] && echo present || echo absent)" >> "{self.log}";; esac\nexit 0\n')
        os.chmod(p, 0o755)
        j = self.snapshot("j", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "T")])
        self.drive(f'FAKE_JSON="{j}" sync_once\n')
        self.assertIn("chown mode=700 key=absent", open(self.log).read())
        self.assertEqual(oct(os.stat(slot).st_mode & 0o777), "0o700")
        self.assertTrue(self.published("alice"))

    def test_unsafe_operator_owned_slot_is_refused(self):
        slot = os.path.join(self.data, "home", "alice.20001")
        os.makedirs(slot); os.chmod(slot, 0o755)
        self.init_ledger()
        # stat shim: the slot already belongs to the operator (uid 20001) with mode 0755 -> cannot be repaired without FOWNER
        p = os.path.join(self.bin, "stat")
        real = shutil.which("stat")
        open(p, "w").write(f'#!/bin/bash\ncase "$*" in *"%u"*alice.20001*) echo 20001;; *) exec {real} "$@";; esac\n')
        os.chmod(p, 0o755)
        j = self.snapshot("j", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "T")])
        self.drive(f'FAKE_JSON="{j}" sync_once\n')
        self.assertFalse(self.published("alice"))

    def test_per_identity_process_limits_posture(self):
        s = open(self.SRC).read()
        self.assertIn("ulimit -H -u", s)
        self.assertIn("( start_sshd_limited ) &", s)
        self.assertIn("exec /usr/sbin/sshd", s)
        self.assertIn("MaxStartups", open(os.path.join(JB, "image", "sshd_config")).read())

    def test_outage_failclosed_withdraws_then_restarts_without_retiring(self):
        j1 = self.snapshot("j1", [self.secret("alice", 20001, "gen-one-aaaa", "ssh-ed25519 AAAAkeyone", "TOKEN-ONE")])
        self.drive(f'FAKE_JSON="{j1}" sync_once\nfail_closed_restart "API outage"\n')
        lines = open(self.log).read().splitlines()
        self.assertEqual([l for l in lines if l.startswith("RESTART")], ["RESTART keys_alice=absent tok_alice=absent"])
        open(self.log, "w").close()
        self.drive(f'FAKE_JSON="{j1}" sync_once\n')   # same identity is republished once the API answers in the new container
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, "keys", "alice")))

    def test_real_restart_boundary_exits_nonzero_and_pid1_is_required(self):
        self.drive('( restart_boundary "t" >/dev/null ); echo "boundary_rc=$?" >> "$LOGF"\n'
                   '( require_private_pid_ns >/dev/null ); echo "pid1_rc=$?" >> "$LOGF"\n', fake_restart=False, LOGF=self.log)
        lines = open(self.log).read().splitlines()
        self.assertIn("boundary_rc=70", lines)
        self.assertIn("pid1_rc=78", lines)   # this fixture shell is not PID 1: must refuse, never assume the precondition

    def test_blocked_earlier_operators_do_not_starve_a_healthy_later_one(self):
        names = ["a1", "a2", "a3", "h"]
        j = self.snapshot("j", [self.secret(n, 20001 + i, f"gen-{n}-0000", "ssh-ed25519 AAAAkey" + n, "T") for i, n in enumerate(names)])
        open(self.block, "w").write("a1\na2\na3\n")
        # pass budget 3s covers exactly the three blocked operators in pass 1; the healthy one must be served in pass 2
        dt = self.drive(f'FAKE_JSON="{j}" sync_once\nFAKE_JSON="{j}" sync_once\n', timeout=60,
                        HOSS_KUBECONFIG_TIMEOUT="1", HOSS_PASS_BUDGET="3", HOSS_KUBECONFIG_BACKOFF="600")
        self.assertTrue(os.path.exists(self.log + ".kc.h"), "healthy later operator starved behind blocked ones")
        for n in ("a1", "a2", "a3"):
            self.assertFalse(os.path.exists(self.log + ".kc." + n))
        self.assertLess(dt, 15)
        self.assertEqual(subprocess.run(["pgrep", "-f", "sleep 299"], capture_output=True, text=True).stdout.strip(), "",
                         "blocked children leaked")
        for n in names:   # credentials and keys are published for everyone regardless of the kubeconfig budget
            self.assertTrue(os.path.exists(os.path.join(self.run_dir, "keys", n)), n)

    def test_lifecycle_boundary_posture(self):
        s = open(self.SRC).read()
        for gone in ("reap_uid", "uid_alive", "pkill", "QUAR", "revoke_all"):
            self.assertNotIn(gone, s, gone)   # no uid scans / signals: PID 1 exit is the only teardown
        # invocation ordering (the helper DEFINITION that contains `sshd -D` precedes main, so compare the actual call sites)
        main = s[s.index("\nrequire_private_pid_ns\n"):]
        order = [main.index(x) for x in ("require_private_pid_ns\n", "chmod 0700 /tmp", "\nsetup\n", "until sync_once", "( start_sshd_limited ) &")]
        self.assertEqual(order, sorted(order), "PID1 guard, /tmp restriction, setup and the first sync must all precede sshd")
        self.assertEqual(main.count("( start_sshd_limited ) &"), 1)
        self.assertEqual(s.count("exec /usr/sbin/sshd"), 1)
        self.assertIn("exit 70", s)
        pod = ManifestPosture.pod(ManifestPosture())
        self.assertIs(pod["shareProcessNamespace"], False); self.assertIs(pod["hostPID"], False)
        self.assertEqual(pod["restartPolicy"], "Always")


@unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("fallocate"), "needs real mkfs.ext4 and fallocate")
class HomeImageRealMkfs(unittest.TestCase):
    """Real mke2fs on a real preallocated file (no fake): the installer's exact format sequence must leave it fully allocated."""

    def alloc(self, p):
        st = os.stat(p)
        return st.st_blocks * 512

    def test_installer_flags_keep_full_allocation(self):
        src = open(os.path.join(ROOT, "installer", "hoss-install.sh")).read()
        line = [l for l in src.splitlines() if "mkfs.ext4" in l and "HOSS-HOME" in l]
        self.assertEqual(len(line), 1)
        self.assertIn("-E nodiscard", line[0])
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or None) as d:
            img = os.path.join(d, "home.img")
            mib = 16
            subprocess.run(["fallocate", "-l", f"{mib}M", img], check=True)
            subprocess.run(["mkfs.ext4", "-q", "-F", "-m", "0", "-N", "256", "-E", "nodiscard", "-L", "HOSS-HOME", img],
                           check=True, capture_output=True, timeout=60)
            subprocess.run(["fallocate", "-l", f"{mib}M", img], check=True)
            self.assertEqual(os.stat(img).st_size, mib * 1048576)
            self.assertGreaterEqual(self.alloc(img), mib * 1048576, "home image must be fully allocated after formatting")

    def test_installer_verifies_allocation_after_format(self):
        s = open(os.path.join(ROOT, "installer", "hoss-install.sh")).read()
        self.assertIn("is not fully allocated after formatting", s)
        self.assertLess(s.index("-E nodiscard"), s.index("is not fully allocated after formatting"))


class HostReadinessOrder(unittest.TestCase):
    def test_wait_api_follows_revocation_sweep(self):
        s = open(os.path.join(JB, "host", "hoss-jumpbox")).read()
        r = s[s.index("reconcile() {"):s.index("\nadd() {")]
        self.assertLess(r.index("cannot enumerate operator Secrets"), r.index("( wait_api )"))
        self.assertNotIn("\n  wait_api\n", r)


if __name__ == "__main__":
    unittest.main()


class TempStorageIsolation(unittest.TestCase):
    """Shared /tmp must not be an operator-writable bypass of the per-identity filesystem limits (CODE 5014129377)."""

    def test_session_wrapper_puts_tmpdir_on_the_operator_home(self):
        with tempfile.TemporaryDirectory() as home:
            w = os.path.join(JB, "image", "hoss-session")
            env = dict(os.environ, HOME=home, SSH_ORIGINAL_COMMAND='echo "$TMPDIR"; test -d "$TMPDIR" && stat -c %a "$TMPDIR"')
            r = subprocess.run(["bash", w], capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.split(), [os.path.join(home, ".tmp"), "700"])

    def test_sshd_forces_the_wrapper_and_image_ships_it(self):
        self.assertIn("ForceCommand /usr/local/bin/hoss-session", open(os.path.join(JB, "image", "sshd_config")).read())
        cf = open(os.path.join(JB, "image", "Containerfile")).read()
        self.assertIn("COPY hoss-session /usr/local/bin/hoss-session", cf)
        self.assertIn("/usr/local/bin/hoss-session", cf.split("RUN chmod", 1)[1])
        self.assertIn("hoss-session", open(os.path.join(JB, "image", "build-image.sh")).read())

    def test_entrypoint_makes_tmp_root_only_and_fails_closed(self):
        s = open(os.path.join(JB, "image", "entrypoint.sh")).read()
        self.assertRegex(s, r"chmod 0700 /tmp \|\| \{[^}]*exit 1")


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock") and shutil.which("stat"), "bash/flock/stat required")
class RelayHelper(unittest.TestCase):
    """#83 step 1: the (uninstalled) front relay/admission helper `image/hoss-relay`.

    Only the SSH transport binary is stubbed; the helper's own validation, flock admission and supervision run for real. Fixture files
    are really owned by the current user and the helper is told (explicit parameter) that this is the expected control owner, so no Unix
    ownership is faked. Benign sleeps only; no resource saturation. NOT Flatcar/real-ssh/backend evidence, and the helper is not installed."""

    SRC = os.path.join(JB, "image", "hoss-relay")
    UID = 20001
    SCRIPT = 'source "$1"; relay_run "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" "${10}"; exit $?'

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-relay-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.procs = []
        self.addCleanup(self.reap)
        self.owner = os.getuid()
        self.rd, self.ld = os.path.join(self.t, "relay"), os.path.join(self.t, "lock")
        self.out = os.path.join(self.t, "out"); os.makedirs(self.out)
        os.makedirs(self.rd); os.chmod(self.rd, 0o755)
        for ext in ("conf", "key", "kh"):
            p = os.path.join(self.rd, f"{self.UID}.{ext}")
            open(p, "w").write("fixture\n"); os.chmod(p, 0o640)
        d = os.path.join(self.ld, str(self.UID))
        os.makedirs(d); os.chmod(self.ld, 0o755); os.chmod(d, 0o755)
        for i in range(1, 5):
            p = os.path.join(d, f"slot{i}")
            open(p, "w").close(); os.chmod(p, 0o640)
        self.quick = self.stub("quick", f'printf "%s\\0" "$@" > "{self.out}/args.$$"; env > "{self.out}/env.$$"; exit 0')
        self.n = 0

    def reap(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()
        subprocess.run(["pkill", "-KILL", "-f", self.t], capture_output=True)   # stub children carry the tmpdir in their argv/script path

    def stub(self, name, body):
        p = os.path.join(self.t, name)
        open(p, "w").write("#!/bin/bash\n" + body + "\n"); os.chmod(p, 0o755)
        return p

    def argv(self, ssh, uid=None, cmd=None, owner=None, max_=4):
        return ["bash", "-c", self.SCRIPT, "x", self.SRC, self.rd, self.ld, ssh, str(self.owner if owner is None else owner), str(max_),
                str(self.UID if uid is None else uid), "0" if cmd is None else "1", cmd or "", self.t]

    def run_relay(self, ssh=None, timeout=30, stdin=subprocess.DEVNULL, env=None, **kw):
        return subprocess.run(self.argv(ssh or self.quick, **kw), capture_output=True, text=True, timeout=timeout, stdin=stdin, env=env)

    def start(self, ssh, **kw):
        p = subprocess.Popen(self.argv(ssh, **kw), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def args(self):
        fs = [f for f in os.listdir(self.out) if f.startswith("args.")]
        self.assertEqual(len(fs), 1, fs)
        return open(os.path.join(self.out, fs[0]), "rb").read().decode().split("\0")[:-1]

    def wait_for(self, pred, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if pred():
                return True
            time.sleep(0.1)
        return False

    def hold_stub(self, extra=""):
        # records its pid, closes every low descriptor (so only the supervising parent can hold the admission lock), then idles
        return self.stub("hold", f'echo $$ > "{self.out}/hold.$$"\n{extra}for i in 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do eval "exec $i>&-"; done\nexec sleep 60')

    def holders(self):
        return sorted(int(open(os.path.join(self.out, f)).read()) for f in os.listdir(self.out) if f.startswith("hold."))

    # --- argument / command isolation -----------------------------------------------------------------------------------
    def test_command_is_one_argument_after_option_terminator_and_fixed_destination(self):
        cmd = "-oProxyCommand=touch /tmp/hoss-relay-pwn; $(id) `id` -p 1 evil-host"
        r = self.run_relay(cmd=cmd)
        self.assertEqual(r.returncode, 0, r.stderr)
        a = self.args()
        self.assertEqual(a[-3:], ["--", "backend", cmd])
        # the stub records "$@" only (no executable name), so the fixed config option is the very first argument pair
        self.assertEqual(a[0:2], ["-F", os.path.join(self.rd, f"{self.UID}.conf")])
        self.assertEqual(a[2:4], ["-e", "none"])
        self.assertEqual(sum(1 for x in a if "evil-host" in x), 1)       # only inside the single command argument
        self.assertIn("-T", a)                                            # stdin is not a tty
        self.assertFalse(os.path.exists("/tmp/hoss-relay-pwn"))

    def test_interactive_session_omits_the_command(self):
        r = self.run_relay(cmd=None)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.args()[-2:], ["--", "backend"])

    def test_tty_requested_when_stdin_is_a_tty(self):
        m, s = os.openpty()
        self.addCleanup(os.close, m)
        try:
            r = self.run_relay(cmd="id", stdin=s)
        finally:
            os.close(s)
        self.assertEqual(r.returncode, 0, r.stderr)
        a = self.args()
        self.assertIn("-tt", a)
        self.assertNotIn("-T", a)
        self.assertEqual(a[-3:], ["--", "backend", "id"])

    def test_exit_status_and_signal_death_are_propagated(self):
        self.assertEqual(self.run_relay(self.stub("rc7", "exit 7")).returncode, 7)
        self.assertEqual(self.run_relay(self.stub("rc255", "exit 255")).returncode, 255)
        self.assertEqual(self.run_relay(self.stub("sig", "kill -KILL $$")).returncode, 137)

    def test_environment_is_cleared_and_term_is_validated(self):
        env = dict(os.environ, SSH_AUTH_SOCK="/tmp/agent", HOSS_SECRET_PROBE="1", TERM="bad;term", SSH_ASKPASS="/tmp/x", LD_PRELOAD="/tmp/y")
        r = self.run_relay(cmd="id", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        fs = [f for f in os.listdir(self.out) if f.startswith("env.")]
        e = open(os.path.join(self.out, fs[0])).read()
        for bad in ("SSH_AUTH_SOCK", "HOSS_SECRET_PROBE", "SSH_ASKPASS", "LD_PRELOAD", "bad;term"):
            self.assertNotIn(bad, e)
        self.assertIn("TERM=xterm", e)

    def test_hardening_options_present_and_no_caller_selected_target(self):
        self.run_relay(cmd="id")
        a = " ".join(self.args())
        for o in ("ClearAllForwardings=yes", "ForwardAgent=no", "StrictHostKeyChecking=yes", "IdentitiesOnly=yes", "BatchMode=yes",
                  "ProxyCommand=none", "ProxyJump=none", "-e none"):
            self.assertIn(o, a)

    # --- production entry: fixed paths, no flags, no hooks --------------------------------------------------------------
    def test_production_entry_takes_no_arguments_and_ignores_env_selection(self):
        r = subprocess.run(["bash", self.SRC, "-F", "/tmp/x", "evil"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 64, r.stderr)
        env = dict(os.environ, RELAY_DIR=self.rd, LOCK_DIR=self.ld, SSH_BIN=self.quick, MAX_SESSIONS="1", RELAY_OWNER=str(self.owner),
                   MIN_UID="1", SSH_ORIGINAL_COMMAND="id")
        r = subprocess.run(["bash", self.SRC], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, env=env)
        self.assertEqual(r.returncode, 78, r.stderr)          # fixed /run/hoss/... (absent here) and uid below the identity range
        self.assertEqual([f for f in os.listdir(self.out) if f.startswith("args.")], [])

    def test_fixed_constants_and_not_installed(self):
        s = open(self.SRC).read()
        for c in ("RELAY_DIR=/run/hoss/front/relay", "LOCK_DIR=/run/hoss/front/admission", "SSH_BIN=/usr/bin/ssh", "MAX_SESSIONS=4"):
            self.assertIn(c, s)
        for f in ("Containerfile", "sshd_config", "entrypoint.sh", "build-image.sh"):
            self.assertNotIn("hoss-relay", open(os.path.join(JB, "image", f)).read(), f)
        self.assertNotIn("hoss-relay", open(os.path.join(JB, "host", "manifests.yaml")).read())

    # --- strict refusal ---------------------------------------------------------------------------------------------------
    def refused(self, label, **kw):
        for f in os.listdir(self.out):
            os.unlink(os.path.join(self.out, f))
        r = self.run_relay(**kw)
        self.assertEqual(r.returncode, 78, (label, r.stderr))
        self.assertEqual([f for f in os.listdir(self.out) if f.startswith("args.")], [], label)

    def test_invalid_uid_refused(self):
        for bad in ("abc", "0", "20000", "1;id", "020001", "", "-20001", "99999999999"):
            self.refused("uid " + repr(bad), uid=bad)

    def test_missing_wrong_owner_and_unsafe_routes_refused(self):
        self.refused("wrong owner", owner=self.owner + 1)
        conf = os.path.join(self.rd, f"{self.UID}.conf")
        key = os.path.join(self.rd, f"{self.UID}.key")
        kh = os.path.join(self.rd, f"{self.UID}.kh")
        os.chmod(key, 0o644); self.refused("key other-readable"); os.chmod(key, 0o640)
        os.chmod(conf, 0o660); self.refused("conf group-writable"); os.chmod(conf, 0o640)
        os.chmod(self.rd, 0o775); self.refused("dir group-writable"); os.chmod(self.rd, 0o755)
        os.rename(kh, kh + ".bak"); self.refused("missing known_hosts"); os.rename(kh + ".bak", kh)
        os.rename(conf, conf + ".real"); os.symlink(conf + ".real", conf); self.refused("symlinked conf"); os.unlink(conf); os.rename(conf + ".real", conf)
        os.link(key, key + ".link"); self.refused("hard-linked key"); os.unlink(key + ".link")
        r = self.run_relay()                                           # all restored: the same fixture is accepted
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_symlinked_or_writable_ancestors_refused_up_to_the_control_root(self):
        os.chmod(self.t, 0o775); self.refused("group-writable boundary"); os.chmod(self.t, 0o700)
        sub = os.path.join(self.t, "sub"); os.makedirs(sub); os.chmod(sub, 0o755)
        real_rd, real_ld = self.rd, self.ld
        os.rename(real_rd, os.path.join(sub, "relay"))
        os.symlink(sub, os.path.join(self.t, "lnk"))
        self.rd = os.path.join(self.t, "lnk", "relay"); self.refused("symlinked route ancestor")
        os.chmod(sub, 0o775); self.rd = os.path.join(sub, "relay"); self.refused("group-writable route ancestor"); os.chmod(sub, 0o755)
        self.assertEqual(self.run_relay().returncode, 0)                 # same tree, safe ancestors: accepted
        os.rename(real_ld, os.path.join(sub, "lock")); os.symlink(os.path.join(sub, "lock"), os.path.join(self.t, "ll"))
        self.ld = os.path.join(self.t, "ll"); self.refused("symlinked lock dir")
        self.ld = os.path.join(sub, "lock"); os.chmod(self.ld, 0o777); self.refused("world-writable lock dir")

    def test_paths_outside_the_control_root_refused(self):
        other = tempfile.mkdtemp(prefix="hossjb-relay-out-"); self.addCleanup(shutil.rmtree, other, True)
        os.chmod(other, 0o755)
        os.rename(self.rd, os.path.join(other, "relay")); self.rd = os.path.join(other, "relay")
        self.refused("route outside boundary")

    def test_unsafe_or_missing_admission_state_refused(self):
        slot = os.path.join(self.ld, str(self.UID), "slot3")
        os.unlink(slot); self.refused("missing slot"); open(slot, "w").close(); os.chmod(slot, 0o640)
        os.chmod(slot, 0o666); self.refused("world-writable slot"); os.chmod(slot, 0o640)
        shutil.rmtree(os.path.join(self.ld, str(self.UID))); self.refused("missing uid lock dir")

    # --- admission ----------------------------------------------------------------------------------------------------------
    def test_four_held_admissions_fifth_refused_promptly_and_released_after_child_exit(self):
        hold = self.hold_stub()
        held = [self.start(hold) for _ in range(4)]
        self.assertTrue(self.wait_for(lambda: len(self.holders()) == 4), "four relays did not start")
        t0 = time.monotonic()
        r = self.run_relay()
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual([f for f in os.listdir(self.out) if f.startswith("args.")], [], "refused relay must not reach ssh")
        pids = self.holders()
        for p in pids:
            os.kill(p, 0)                                              # all four children alive although they closed every low fd
        held[0].terminate()
        held[0].wait(timeout=15)
        self.assertEqual(held[0].returncode, 143)
        self.assertTrue(self.wait_for(lambda: sum(1 for p in pids if self._alive(p)) == 3))
        self.assertEqual(self.run_relay().returncode, 0)               # slot free again after the child exited
        for p in held[1:]:
            p.terminate(); p.wait(timeout=15)
        for p in pids:
            self.assertTrue(self.wait_for(lambda p=p: not self._alive(p)), "backend ssh child survived its relay")

    @staticmethod
    def _alive(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        try:
            return "Z" not in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
        except OSError:
            return False

    def test_slot_is_held_until_a_term_ignoring_child_actually_exits(self):
        # close inherited descriptors (incl. the admission lock) before any child is forked, as hold_stub does, so a surviving
        # `sleep` cannot keep the flock: only the supervisor's own descriptor is under test
        stub = self.stub("stubborn", f'echo $$ > "{self.out}/hold.$$"\ntrap "" TERM\n'
                                     'for i in 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do eval "exec $i>&-"; done\n'
                                     'while :; do sleep 0.2; done')
        p = self.start(stub, max_=1)
        self.assertTrue(self.wait_for(lambda: len(self.holders()) == 1))
        pid = self.holders()[0]
        p.terminate()                                                   # relay forwards TERM; the stub ignores it
        time.sleep(1)
        self.assertTrue(self._alive(pid))
        self.assertEqual(self.run_relay(max_=1).returncode, 75)         # still held while the child lives
        p.wait(timeout=15)                                              # escalation to KILL after the grace period
        self.assertEqual(p.returncode, 137)
        self.assertTrue(self.wait_for(lambda: not self._alive(pid)))
        self.assertEqual(self.run_relay(max_=1).returncode, 0)

    def test_sequential_relays_reuse_a_single_slot(self):
        for _ in range(3):
            self.assertEqual(self.run_relay(max_=1).returncode, 0)

    def test_helper_passes_shellcheck_when_available(self):
        sc = shutil.which("shellcheck")
        if not sc:
            self.skipTest("shellcheck not installed")
        r = subprocess.run([sc, "-S", "warning", self.SRC], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout)


class LimitsDiagnosticRegistration(unittest.TestCase):
    """Pure registration of the opt-in limits diagnostic (test_jumpbox_limits_runtime): its Docker-free logic suite runs in the ordinary
    target; the runtime class stays skipped unless HOSS_LIMITS_RUNTIME=1. No Docker, no network."""

    EXPECTED = {"test_patch_applies_once_and_changes_bytes", "test_anchor_refusals", "test_client_reports_only_after_admission",
                "test_good_records_match_the_actual_production_constants", "test_wrong_values_are_each_refused_independently",
                "test_wrong_or_missing_version_is_refused", "test_rejected_raw_bytes_never_reach_the_exception_or_its_chain",
                "test_context_digests_cover_all_six_inputs_and_only_two_change", "test_context_proof_refuses_unintended_states",
                "test_refused_preflight_makes_no_docker_call_and_writes_sanitized_evidence",
                "test_clear_preflight_arms_cleanup_for_this_run_only_including_the_bundle_volume",
                "test_readiness_success_needs_rc_zero_and_exact_op2",
                "test_readiness_known_refusals_timeouts_and_unclassified_rc_are_distinct",
                "test_readiness_unknown_state_is_never_guessed", "test_readiness_summary_is_sanitized_and_enumerated",
                "test_limits_await_ready_records_evidence_and_fails_with_a_fixed_message",
                "test_default_fixture_readiness_is_unchanged_and_bounds_are_not_enlarged",
                "test_failed_setup_after_arming_keeps_readiness_evidence_and_cleans_only_owned_objects"}

    @staticmethod
    def _flat(suite):
        for t in suite:
            if isinstance(t, unittest.TestSuite):
                yield from LimitsDiagnosticRegistration._flat(t)
            else:
                yield t

    def test_pure_logic_suite_is_discovered_and_each_case_passes_without_skips(self):
        import test_jumpbox_limits_runtime as L
        tests = list(self._flat(unittest.defaultTestLoader.loadTestsFromTestCase(L.LimitsLogic)))
        self.assertTrue(self.EXPECTED <= {t._testMethodName for t in tests}, self.EXPECTED - {t._testMethodName for t in tests})
        self.assertGreaterEqual(len(tests), 14)
        for t in tests:
            with self.subTest(t._testMethodName):               # each pure failure is surfaced individually, with its own traceback
                res = unittest.TestResult()
                t.run(res)
                self.assertEqual(res.testsRun, 1)
                self.assertEqual(res.skipped, [], "pure case was skipped")
                self.assertEqual([m for _t, m in res.failures + res.errors], [])

    def _opt_in_state(self, **env):
        """Import both modules in a FRESH interpreter under exactly the given opt-in environment. Imports only: no fixture ever starts."""
        import sys
        here = os.path.dirname(os.path.abspath(__file__))
        code = ("import json, sys; sys.path[:0] = [%r, %r]\n"
                "import test_jumpbox_front_runtime as F, test_jumpbox_limits_runtime as L\n"
                "print(json.dumps([F.ON, L.ON, bool(getattr(F.FrontRuntime, '__unittest_skip__', False)), "
                "bool(getattr(L.LimitsRuntime, '__unittest_skip__', False))]))\n"
                % (here, os.path.dirname(here)))
        e = {k: v for k, v in os.environ.items() if k not in ("HOSS_FRONT_RUNTIME", "HOSS_LIMITS_RUNTIME")}
        e.update(env)
        r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60, env=e, cwd=here)
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_default_off_both_runtime_classes_skipped(self):
        self.assertEqual(self._opt_in_state(), [False, False, True, True])

    def test_limits_opt_in_does_not_enable_the_front_runtime(self):
        self.assertEqual(self._opt_in_state(HOSS_LIMITS_RUNTIME="1"), [False, True, True, False])

    def test_front_opt_in_does_not_enable_the_limits_runtime(self):
        self.assertEqual(self._opt_in_state(HOSS_FRONT_RUNTIME="1"), [True, False, False, True])


@unittest.skipUnless(shutil.which("bash") and shutil.which("jq") and shutil.which("tar") and shutil.which("find"), "bash/jq/tar/find required")
class PerIdentityStaging(unittest.TestCase):
    """The PRODUCTION function stage_per_identity_layout, sliced out of hoss-install.sh and run directly on temporary inputs (no runtime
    override, no disk work, nothing installed). `fail` is the only stand-in (the real one exits the whole installer). Fixture-level evidence;
    written by an author who could not execute it, so the first CI run is its first execution."""

    INSTALLER = os.path.join(ROOT, "installer", "hoss-install.sh")
    TAGS = ("localhost/hoss-jumpbox:appliance", "localhost/hoss-front:appliance")
    EXPECT = (("/opt/bin/hoss-topology", 0o755, "hoss-topology"), ("/etc/hoss/jumpbox/topology.yaml", 0o444, "topology.yaml"),
              ("/etc/hoss/jumpbox/backend.yaml.tmpl", 0o444, "backend.yaml.tmpl"), ("/etc/hoss/jumpbox/audit-policy.yaml", 0o444, "audit-policy.yaml"))
    NAMES = ("hoss-topology", "topology.yaml", "backend.yaml.tmpl", "audit-policy.yaml")

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-stage-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.assets = os.path.join(self.t, "assets")
        self.reset_assets()
        self.img = os.path.join(self.t, "stage-image")
        self.archive(self.img)
        self.out = os.path.join(self.t, "out", "layout")
        os.makedirs(os.path.dirname(self.out))

    def reset_assets(self):
        shutil.rmtree(self.assets, ignore_errors=True)
        os.makedirs(self.assets)
        for name in self.NAMES:
            shutil.copyfile(os.path.join(JB, "host", name), os.path.join(self.assets, name))

    def archive(self, path, manifest=None, extra=(), drop=()):
        import io
        import tarfile
        if manifest is None:
            manifest = [{"Config": f"blobs/c{i}.json", "RepoTags": [t], "Layers": []} for i, t in enumerate(self.TAGS)]
        members = [("manifest.json", json.dumps(manifest).encode())] + [(f"blobs/c{i}.json", b"{}") for i in range(2)] + list(extra)
        with tarfile.open(path, "w") as tf:
            for n, data in members:
                if n in drop:
                    continue
                ti = tarfile.TarInfo(n)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))

    def stage(self, out=None):
        text = open(self.INSTALLER).read()
        start = text.index("SJB_NAMES=(")
        end = text.index("\n}\n", text.index("stage_per_identity_layout() {")) + 3
        script = ('fail() { echo "REFUSED: $*" >&2; exit 1; }\nset -euo pipefail\numask 077\n' + text[start:end] +
                  '\nstage_per_identity_layout "$1" "$2" "$3"\n')
        return subprocess.run(["bash", "-c", script, "x", self.assets, self.img, out or self.out], capture_output=True, text=True, timeout=60)

    def refused(self, label):
        r = self.stage()
        self.assertNotEqual(r.returncode, 0, label)
        self.assertIn("REFUSED: per-identity staging", r.stderr, label)
        self.assertFalse(os.path.exists(self.out), label + ": partial publish")
        self.assertEqual(os.listdir(os.path.dirname(self.out)), [], label + ": leftover staging files")

    def test_renders_real_bytes_modes_and_stages_image(self):
        from urllib.parse import unquote
        r = self.stage()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(os.listdir(self.out)), ["files.json", "hoss-jumpbox-image.tar"])
        self.assertEqual(oct(os.stat(os.path.join(self.out, "files.json")).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(os.path.join(self.out, "hoss-jumpbox-image.tar")).st_mode & 0o777), "0o600")
        self.assertEqual(open(os.path.join(self.out, "hoss-jumpbox-image.tar"), "rb").read(), open(self.img, "rb").read())
        doc = json.load(open(os.path.join(self.out, "files.json")))
        self.assertEqual(list(doc), ["files"])                                  # file entries only: no units, directories or seed data
        files = doc["files"]
        self.assertEqual([(f["path"], f["mode"]) for f in files], [(p, m) for p, m, _ in self.EXPECT])
        for f, (_, _, src) in zip(files, self.EXPECT):
            self.assertIs(f["overwrite"], True)
            self.assertEqual(sorted(f), ["contents", "mode", "overwrite", "path"])
            self.assertTrue(f["contents"]["source"].startswith("data:,"))
            self.assertEqual(unquote(f["contents"]["source"][6:]).encode(), open(os.path.join(JB, "host", src), "rb").read())

    def test_matches_the_live_payload_table_and_ships_no_legacy_entries(self):
        self.assertEqual([(a[0], a[2]) for a in payload.PER_IDENTITY_ASSETS], [(n, m) for _, m, n in self.EXPECT])
        self.assertEqual(self.stage().returncode, 0)
        paths = [f["path"] for f in json.load(open(os.path.join(self.out, "files.json")))["files"]]
        for legacy in ("/opt/bin/hoss-jumpbox", "/etc/hoss/jumpbox/manifests.yaml", "/etc/hoss/audit-policy.yaml"):
            self.assertNotIn(legacy, paths)

    def test_asset_set_must_be_exact(self):
        a = lambda n: os.path.join(self.assets, n)
        for label, mutate in (("legacy agent", lambda: open(a("hoss-jumpbox"), "w").write("x")),
                              ("legacy manifests", lambda: open(a("manifests.yaml"), "w").write("x")),
                              ("missing template", lambda: os.unlink(a("backend.yaml.tmpl"))),
                              ("missing audit", lambda: os.unlink(a("audit-policy.yaml"))),
                              ("extra file", lambda: open(a("note"), "w").write("x"))):
            with self.subTest(label):
                self.reset_assets()
                mutate()
                self.refused(label)

    def test_malformed_assets_refused(self):
        a = lambda n: os.path.join(self.assets, n)
        for label, mutate in (("empty", lambda: open(a("topology.yaml"), "w").close()),
                              ("nul", lambda: open(a("topology.yaml"), "wb").write(b"a\0b")),
                              ("oversized", lambda: open(a("topology.yaml"), "wb").write(b"a" * 2097153)),
                              ("not bash", lambda: open(a("hoss-topology"), "w").write("#!/bin/sh\necho x\n")),
                              ("symlink", lambda: (os.unlink(a("topology.yaml")), os.symlink(a("backend.yaml.tmpl"), a("topology.yaml"))))):
            with self.subTest(label):
                self.reset_assets()
                mutate()
                self.refused(label)

    def test_wrong_missing_duplicate_or_malformed_image_tags_refused(self):
        T = self.TAGS
        cfg = lambda i, tags: {"Config": f"blobs/c{i}.json", "RepoTags": tags, "Layers": []}
        cases = {"one image": [cfg(0, [T[0]])],
                 "missing front": [cfg(0, [T[0]]), cfg(1, ["localhost/hoss-other:appliance"])],
                 "wrong tag": [cfg(0, [T[0]]), cfg(1, ["localhost/hoss-front:latest"])],
                 "duplicate tag": [cfg(0, [T[0]]), cfg(1, [T[0]])],
                 "extra tag": [cfg(0, [T[0], "x:y"]), cfg(1, [T[1]])],
                 "three images": [cfg(0, [T[0]]), cfg(1, [T[1]]), cfg(0, ["a:b"])],
                 "no tags": [cfg(0, []), cfg(1, [T[1]])],
                 "null tags": [cfg(0, None), cfg(1, [T[1]])],
                 "not an array": {"RepoTags": list(T)},
                 "same config for both": [cfg(0, [T[0]]), cfg(0, [T[1]])],
                 "config path traversal": [{"Config": "../x", "RepoTags": [T[0]]}, cfg(1, [T[1]])],
                 "config missing in archive": [{"Config": "blobs/nope.json", "RepoTags": [T[0]]}, cfg(1, [T[1]])]}
        for label, manifest in cases.items():
            with self.subTest(label):
                self.archive(self.img, manifest=manifest)
                self.refused(label)

    def test_malformed_archives_refused(self):
        open(self.img, "wb").write(b"not a tar archive at all")
        self.refused("garbage")
        open(self.img, "wb").close()
        self.refused("empty")
        self.archive(self.img, drop=("manifest.json",))
        self.refused("no manifest")
        self.archive(self.img, extra=[("manifest.json", b"[]")])
        self.refused("duplicate manifest member")
        good = [{"Config": f"blobs/c{i}.json", "RepoTags": [t], "Layers": []} for i, t in enumerate(self.TAGS)]
        self.archive(self.img, manifest=good)
        self.assertEqual(self.stage().returncode, 0)                  # control: the unmodified fixture is accepted
        shutil.rmtree(self.out)
        import io, tarfile
        two_docs = (json.dumps(good) + "\n" + json.dumps(good)).encode()
        with tarfile.open(self.img, "w") as tf:                      # a second JSON document after a valid one
            for n, data in (("manifest.json", two_docs), ("blobs/c0.json", b"{}"), ("blobs/c1.json", b"{}")):
                ti = tarfile.TarInfo(n); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
        self.refused("two manifest documents")
        with tarfile.open(self.img, "w") as tf:                      # manifest that is not JSON
            for n, data in (("manifest.json", b"not json"), ("blobs/c0.json", b"{}"), ("blobs/c1.json", b"{}")):
                ti = tarfile.TarInfo(n); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
        self.refused("manifest not json")
        self.archive(self.img, manifest=[{"Config": "blobs/c0.json", "RepoTags": [self.TAGS[0]], "pad": "x" * 1048577}])
        self.refused("oversized manifest")
        os.unlink(self.img)
        self.refused("missing image")
        real = os.path.join(self.t, "real")
        self.archive(real)
        os.symlink(real, self.img)
        self.refused("symlinked image")

    def test_existing_output_or_missing_parent_refused_without_touching_it(self):
        os.makedirs(self.out)
        open(os.path.join(self.out, "keep"), "w").write("x")
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertEqual(os.listdir(self.out), ["keep"])
        self.assertNotEqual(self.stage(out=os.path.join(self.t, "nope", "layout")).returncode, 0)

    def test_function_is_defined_but_never_called_and_layout_refusal_is_still_first(self):
        s = open(self.INSTALLER).read()
        self.assertOnlyHelperCallsStaging(s)
        self.assertLess(s.index("stage_per_identity_layout() {"), s.index("unsupported layout"))
        self.assertLess(s.index("unsupported layout"), s.index("blkid -t LABEL=HOSS-ISO"))
        self.assertNotIn("HOSS_JUMPBOX_STAGE", s)                                # no runtime override

    # --- the ONE production final renderer (render_node_config), fed with the real staged document ----------------------------------
    def render(self, frag, out=None):
        text = open(self.INSTALLER).read()
        start = text.index("render_node_config() {")
        end = text.index("\n}\n", start) + 3
        script = ('fail() { echo "REFUSED: $*" >&2; exit 1; }\nset -euo pipefail\numask 022\n' + text[start:end] +
                  '\nrender_node_config "$1" "$2" "\\$6\\$salt\\$hash" \'["ssh-ed25519 AAAAkey admin"]\' hoss-appliance 0123abcd-0000-0000-0000-000000000000 '
                  '"data:,ksum" "data:,mount" "data:,scrub" ""\n')
        return subprocess.run(["bash", "-c", script, "x", frag, out or self.cfg], capture_output=True, text=True, timeout=60)

    def default_fragment(self):
        p = os.path.join(self.t, "default.json")
        open(p, "w").write('{"files":[],"units":[]}\n')
        return p

    @property
    def cfg(self):
        return os.path.join(self.t, "config.ign")

    def test_final_renderer_consumes_real_oversized_staged_document(self):
        from urllib.parse import unquote
        self.assertEqual(self.stage().returncode, 0)
        frag = os.path.join(self.out, "files.json")
        self.assertGreater(os.path.getsize(frag), 131072)              # larger than one Linux argv/env string (MAX_ARG_STRLEN)
        base_path = os.path.join(self.t, "base.ign")
        r = self.render(self.default_fragment(), base_path)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.render(frag)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(oct(os.stat(self.cfg).st_mode & 0o777), "0o600")
        self.assertFalse(os.path.exists(self.cfg + ".new"))
        base, new = json.load(open(base_path)), json.load(open(self.cfg))
        bf, nf = base["storage"]["files"], new["storage"]["files"]
        self.assertEqual(nf[:len(bf)], bf)                              # baseline files unchanged and first
        extra = nf[len(bf):]
        self.assertEqual([(f["path"], f["mode"]) for f in extra], [(p, m) for p, m, _ in self.EXPECT])
        for f, (_, _, src) in zip(extra, self.EXPECT):
            self.assertEqual(unquote(f["contents"]["source"][6:]).encode(), open(os.path.join(JB, "host", src), "rb").read())
        self.assertEqual(new["systemd"], base["systemd"])               # no unit added or changed
        for k in ("ignition", "passwd"):
            self.assertEqual(new[k], base[k])
        self.assertEqual(new["storage"]["directories"], base["storage"]["directories"])

    def test_omitted_units_or_files_remain_valid(self):
        for body in ('{"files":[]}', '{"units":[]}', '{}'):
            with self.subTest(body):
                frag = os.path.join(self.t, "omit.json")
                open(frag, "w").write(body)
                r = self.render(frag)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_stale_output_and_new_removed_on_every_input_refusal(self):
        for label, body in (("bad", "not json"), ("null files", '{"files":null}')):
            with self.subTest(label):
                open(self.cfg, "w").write("stale")
                open(self.cfg + ".new", "w").write("stale")
                frag = os.path.join(self.t, "frag.json")
                open(frag, "w").write(body)
                self.assertNotEqual(self.render(frag).returncode, 0)
                self.assertFalse(os.path.exists(self.cfg))
                self.assertFalse(os.path.exists(self.cfg + ".new"))

    def test_default_node_only_output_is_unchanged_by_an_empty_fragment(self):
        r = self.render(self.default_fragment())
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.load(open(self.cfg))
        self.assertEqual([f["path"] for f in d["storage"]["files"]],
                         ["/etc/hostname", "/opt/bin/hoss-state-mount.sh", "/opt/bin/hoss-scrub.sh", "/etc/hoss/k3s.sha256", "/etc/profile.d/hoss.sh"])
        self.assertEqual([u["name"] for u in d["systemd"]["units"]], ["hoss-scrub.service", "hoss-state.service", "hoss-k3s.service"])

    def test_invalid_truncated_or_multiple_fragments_refused_without_partial_output(self):
        self.assertEqual(self.stage().returncode, 0)
        good = open(os.path.join(self.out, "files.json")).read()
        one = '{"files":[{"path":"/a","mode":420,"contents":{"source":"data:,x"}}]}'
        cases = {"empty": "", "whitespace": "  \n", "truncated": good[:len(good) // 2], "garbage": "not json",
                 "two documents": good + "\n" + good, "document plus trailing garbage": one + "\n{",
                 "array": "[" + one + "]", "unknown key": '{"files":[],"passwd":{}}', "files not array": '{"files":{}}',
                 "entry without source": '{"files":[{"path":"/a","mode":420,"contents":{}}]}',
                 "non data source": '{"files":[{"path":"/a","mode":420,"contents":{"source":"http://x"}}]}',
                 "unit without name": '{"units":[{"enabled":true}]}',
                 "files null": '{"files":null}', "files false": '{"files":false}',
                 "units null": '{"units":null}', "units false": '{"units":false}'}
        for label, body in cases.items():
            with self.subTest(label):
                for p in (self.cfg, self.cfg + ".new"):
                    if os.path.exists(p):
                        os.unlink(p)
                frag = os.path.join(self.t, "frag.json")
                open(frag, "w").write(body)
                r = self.render(frag)
                self.assertNotEqual(r.returncode, 0, label)
                self.assertIn("REFUSED: node config", r.stderr, label)
                self.assertFalse(os.path.exists(self.cfg), label + ": partial output")
                self.assertFalse(os.path.exists(self.cfg + ".new"), label + ": leftover")

    def test_refusal_removes_a_stale_previous_output_and_symlink_fragment_refused(self):
        open(self.cfg, "w").write("stale")
        frag = os.path.join(self.t, "frag.json")
        open(frag, "w").write("not json")
        self.assertNotEqual(self.render(frag).returncode, 0)
        self.assertFalse(os.path.exists(self.cfg))
        real = self.default_fragment()
        os.symlink(real, frag + ".link")
        self.assertNotEqual(self.render(frag + ".link").returncode, 0)
        self.assertNotEqual(self.render(os.path.join(self.t, "missing.json")).returncode, 0)
        self.assertFalse(os.path.exists(self.cfg))

    def test_installer_uses_the_single_renderer_with_a_file_fragment_and_still_holds_the_layout(self):
        s = open(self.INSTALLER).read()
        self.assertEqual(s.count("--slurpfile jb"), 1)
        self.assertNotIn("--argjson jb", s)
        self.assertEqual(len([l for l in s.splitlines() if l.startswith("render_node_config ")]), 1)
        self.assertLess(s.index("render_node_config \"$JB_FILE\""), s.index("flatcar-install -d"))
        self.assertLess(s.index("unsupported layout"), s.index("blkid -t LABEL=HOSS-ISO"))
        self.assertOnlyHelperCallsStaging(s)

    def assertOnlyHelperCallsStaging(self, s):
        """stage_per_identity_layout has exactly ONE call site, inside the private uncalled composition helper, which itself has no caller."""
        calls = [i for i, l in enumerate(s.splitlines()) if l.strip().startswith("stage_per_identity_layout") and "()" not in l and not l.startswith("#")]
        self.assertEqual(len(calls), 1, calls)
        lines = s.splitlines()
        hs = next(i for i, l in enumerate(lines) if l.startswith("compose_per_identity_node_config() {"))
        he = next(i for i in range(hs, len(lines)) if lines[i] == "}")
        self.assertTrue(hs < calls[0] < he)
        self.assertEqual([l for i, l in enumerate(lines) if "compose_per_identity_node_config" in l and not l.lstrip().startswith("#")
                          and not l.startswith("compose_per_identity_node_config() {")], [])
        # never invoked by the installer flow: only definitions/uses inside the helper's own span reference the staging function
        self.assertEqual(s.count("emit_home_script"), 3)    # ONE definition (the single home-script source), legacy use, helper use


class PerIdentityComposition(unittest.TestCase):
    """The PRODUCTION private helper compose_per_identity_node_config (+ emit_home_script, render_node_config, stage_per_identity_layout),
    sliced out of hoss-install.sh and run on temporary inputs: real staged output -> the one renderer -> decoded config checked against
    real file paths, unit dependencies and mount guards. Nothing installed, no disk work, no activation. Written by an author who could not
    execute it: the first CI run is its first execution."""

    INSTALLER = PerIdentityStaging.INSTALLER
    TAGS, NAMES, EXPECT = PerIdentityStaging.TAGS, PerIdentityStaging.NAMES, PerIdentityStaging.EXPECT
    reset_assets = PerIdentityStaging.reset_assets
    archive = PerIdentityStaging.archive
    AUD = "/etc/hoss/jumpbox/audit-policy.yaml"

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-compose-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.assets = os.path.join(self.t, "assets")
        self.reset_assets()
        self.img = os.path.join(self.t, "stage-image")
        self.archive(self.img)
        self.wd = os.path.join(self.t, "wd")
        os.makedirs(self.wd)
        self.out = os.path.join(self.t, "config.ign")

    @staticmethod
    def slices(text):
        def span(a, b):
            return text[text.index(a):text.index(b, text.index(a))]
        parts = [text[text.index("emit_home_script() {"):text.index("JBHOMEEOF\n}\n") + len("JBHOMEEOF\n}\n")],
                 span("JB_HOME_UNIT=", "K3S_EXTRA=\"\""),
                 text[text.index("SJB_NAMES=("):text.index("\n}\n", text.index("stage_per_identity_layout() {")) + 3],
                 text[text.index("render_node_config() {"):text.index("\n}\n", text.index("render_node_config() {")) + 3],
                 text[text.index("PIC_AUDIT_POLICY="):text.index("\n}\n", text.index("compose_per_identity_node_config() {")) + 3]]
        return "\n".join(parts)

    def script(self, call):
        text = open(self.INSTALLER).read()
        return ('fail() { echo "REFUSED: $*" >&2; exit 1; }\nset -euo pipefail\numask 077\n' + self.slices(text) + "\n" + call + "\n")

    def run_script(self, call, *args):
        return subprocess.run(["bash", "-c", self.script(call), "x", *args], capture_output=True, text=True, timeout=120)

    def compose(self, assets=None, img=None, wd=None, out=None, keys='["ssh-ed25519 AAAAkey admin"]'):
        return self.run_script('compose_per_identity_node_config "$1" "$2" "$3" "$4" \'$6$salt$hash\' "$5" hoss-appliance '
                               '0123abcd-0000-0000-0000-000000000000 "data:,ksum" "data:,mount" "data:,scrub"',
                               assets or self.assets, img or self.img, wd or self.wd, out or self.out, keys)

    def test_late_renderer_refusal_cleans_owned_scratch_and_keeps_caller_entries(self):
        keep = os.path.join(self.wd, "keep.txt")
        open(keep, "w").write("mine")
        for p in (self.out, self.out + ".new"):
            open(p, "w").write("stale")
        r = self.compose(keys="INVALID")                        # layout/fragment/home built fine; the ONE renderer refuses late
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REFUSED:", r.stderr)
        self.assertFalse(os.path.exists(self.out))
        self.assertFalse(os.path.exists(self.out + ".new"))
        self.assertEqual(os.listdir(self.wd), ["keep.txt"])     # pi-layout, pi-fragment.json, pi-home.sh all removed; caller file kept
        self.assertEqual(open(keep).read(), "mine")

    def test_preexisting_fragment_or_home_script_is_refused_and_preserved(self):
        for name in ("pi-fragment.json", "pi-home.sh"):
            with self.subTest(name):
                p = os.path.join(self.wd, name)
                open(p, "w").write("caller-owned")
                open(self.out, "w").write("stale")
                r = self.compose()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("already exists", r.stderr)
                self.assertEqual(open(p).read(), "caller-owned")
                self.assertFalse(os.path.exists(self.out))
                self.assertEqual(os.listdir(self.wd), [name])
                os.unlink(p)

    def test_invalid_workdir_is_validated_before_any_removal(self):
        real = os.path.join(self.t, "realwd")
        os.makedirs(real)
        for n in ("pi-fragment.json", "pi-home.sh"):
            open(os.path.join(real, n), "w").write("keep")
        link = os.path.join(self.t, "linkwd")
        os.symlink(real, link)
        r = self.compose(wd=link)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a plain directory", r.stderr)
        self.assertEqual(sorted(os.listdir(real)), ["pi-fragment.json", "pi-home.sh"])
        self.assertEqual(open(os.path.join(real, "pi-home.sh")).read(), "keep")

    @staticmethod
    def dec(f):
        from urllib.parse import unquote
        return unquote(f["contents"]["source"][len("data:,"):])

    def decoded(self):
        return json.load(open(self.out))

    def test_decoded_real_staged_config_paths_units_ordering_and_guards(self):
        r = self.compose()
        self.assertEqual(r.returncode, 0, r.stderr)
        d = self.decoded()
        self.assertEqual(oct(os.stat(self.out).st_mode & 0o777), "0o600")
        files = {f["path"]: f for f in d["storage"]["files"]}
        paths = [f["path"] for f in d["storage"]["files"]]
        self.assertEqual(len(paths), len(set(paths)))                                    # no duplicate config paths
        for p, m, src in self.EXPECT:                                                    # staged files, byte-exact, with their modes
            self.assertEqual(files[p]["mode"], m)
            self.assertEqual(self.dec(files[p]).encode(), open(os.path.join(JB, "host", src), "rb").read())
        # audit: the k3s flags point at the STAGED policy (not the legacy path), on mounted state, with bounded retention
        k3s = {u["name"]: u for u in d["systemd"]["units"]}["hoss-k3s.service"]["contents"]
        self.assertIn("--kube-apiserver-arg=audit-policy-file=" + self.AUD + " ", k3s)
        self.assertNotIn("audit-policy-file=/etc/hoss/audit-policy.yaml", k3s)
        self.assertNotIn("/etc/hoss/audit-policy.yaml", json.dumps(d))
        self.assertIn("--kube-apiserver-arg=audit-log-path=/var/lib/hoss/audit/audit.log", k3s)
        for kv in ("maxage=30", "maxbackup=5", "maxsize=50"):
            self.assertIn("--kube-apiserver-arg=audit-log-" + kv, k3s)
        self.assertIn(self.AUD, files)                                                   # the policy file the flag names is really rendered
        # the home script is the ONE shared source
        r2 = self.run_script("emit_home_script private")
        self.assertEqual(self.dec(files["/opt/bin/hoss-jumpbox-home.sh"]), r2.stdout)
        # private output differs from the legacy/default bytes ONLY by the one exact option; everything else is identical
        r0 = self.run_script("emit_home_script")
        self.assertEqual(r0.returncode, 0, r0.stderr)
        self.assertEqual(r0.stdout, self.run_script("emit_home_script default").stdout)
        old, new = "-E nodiscard -L HOSS-OPHOME", "-E nodiscard,lazy_itable_init=0 -L HOSS-OPHOME"
        self.assertEqual(r0.stdout.count(old), 1)
        self.assertNotIn("lazy_itable_init", r0.stdout)                                   # legacy/default bytes keep no eager init
        self.assertEqual(r2.stdout.count(new), 1)
        self.assertEqual(r2.stdout, r0.stdout.replace(old, new))
        # ordering and the sparse guard are preserved: format, then final allocation, then the allocation check
        for out in (r0.stdout, r2.stdout):
            start = out.index("mk_slot() {")
            fn = out[start:out.index("\n}\n", start)]                                     # ordering is checked inside mk_slot only
            fin = '&& fallocate -l "${mib}M" "$tmp" && sync'
            guard = 'fail "home filesystem for $id is not fully allocated"'
            publish = 'mv "$tmp" "$S/$id.img"'
            fmt = '&& mkfs.ext4 -q -F -m 0 -N "$inodes"'
            for needle in (fmt, fin, guard, publish):
                self.assertEqual(fn.count(needle), 1, needle)
            self.assertLess(fn.index(fmt), fn.index(fin))
            self.assertLess(fn.index(fin), fn.index(guard))
            self.assertLess(fn.index(guard), fn.index(publish))
        self.assertEqual(self.run_script("emit_home_script bogus").returncode, 64)
        self.assertEqual(files["/opt/bin/hoss-jumpbox-home.sh"]["mode"], 493)
        self.assertIn('mountpoint -q /var/lib/hoss || fail "state is not mounted"', r2.stdout)
        # unit set: baseline three + the home unit ONLY (no listener, sshd change, reconcile service/timer)
        units = [u["name"] for u in d["systemd"]["units"]]
        self.assertEqual(units, ["hoss-scrub.service", "hoss-state.service", "hoss-k3s.service", "hoss-jumpbox-home.service"])
        self.assertNotIn("dropins", json.dumps(d["systemd"]))
        home = {u["name"]: u for u in d["systemd"]["units"]}["hoss-jumpbox-home.service"]["contents"]
        for need in ("After=hoss-state.service\\n", "Requires=hoss-state.service\\n", "Before=hoss-k3s.service\\n"):
            self.assertIn(need.replace("\\n", "\n"), home)
        self.assertIn("ExecStart=/opt/bin/hoss-jumpbox-home.sh", home)
        self.assertLess(home.index("ExecStartPre=/usr/bin/mountpoint -q /var/lib/hoss\n"), home.index("ExecStart=/opt/bin/hoss-jumpbox-home.sh"))
        self.assertLess(home.index("[Service]"), home.index("ExecStartPre="))
        # k3s requires/after the home unit and refuses to start unless the home parent is a real mount
        di = self.dec(files["/etc/systemd/system/hoss-k3s.service.d/10-jumpbox-home.conf"])
        self.assertIn("Requires=hoss-jumpbox-home.service\n", di)
        self.assertIn("After=hoss-jumpbox-home.service\n", di)
        self.assertIn("ExecStartPre=/usr/bin/mountpoint -q /var/lib/hoss/jumpbox-home/mnt\n", di)
        self.assertIn("ExecStartPre=/usr/bin/mountpoint -q /var/lib/hoss\n", k3s)          # baseline state guard preserved
        self.assertIn("hoss-state.service hoss-scrub.service", k3s)                       # baseline scrub/state ordering preserved
        # inert: no listener, no seed/secret, no slots/identities created, no stray work files
        self.assertEqual(sorted(paths), sorted(["/etc/hostname", "/opt/bin/hoss-state-mount.sh", "/opt/bin/hoss-scrub.sh", "/etc/hoss/k3s.sha256",
                                                "/etc/profile.d/hoss.sh", "/opt/bin/hoss-jumpbox-home.sh", *[p for p, _, _ in self.EXPECT],
                                                "/etc/systemd/system/hoss-k3s.service.d/10-jumpbox-home.conf"]))    # no seed/secret/identity files
        self.assertEqual([x["path"] for x in d["storage"]["directories"]], ["/var/lib/hoss"])
        self.assertEqual(sorted(os.listdir(self.wd)), ["pi-layout"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.wd, "pi-layout"))), ["files.json", "hoss-jumpbox-image.tar"])

    def test_hs_variant_propagates_a_failed_read_after_a_valid_prefix(self):
        # extract the real hs_variant; a `cat` that emits a valid prefix (containing the target) and then fails must NOT yield output
        body = ("eval \"$(sed -n '/^  hs_variant() {$/,/^  }$/p' \"$1\")\"\n"
                "prefix='a -E nodiscard -L HOSS-OPHOME b'\n"
                "printf '%s' \"$prefix\" | hs_variant private; echo \"ok_rc=$?\"\n"
                "cat() { command cat; return 7; }\n"
                "printf '%s' \"$prefix\" | hs_variant private; echo \"bad_rc=$?\"\n")
        r = subprocess.run(["bash", "-c", body, "x", self.INSTALLER], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout, "a -E nodiscard,lazy_itable_init=0 -L HOSS-OPHOME bok_rc=0\nbad_rc=1\n", r.stderr)

    def test_home_unit_text_is_shared_with_the_legacy_path(self):
        s = open(self.INSTALLER).read()
        self.assertEqual(s.count("Description=HOSS jumpbox home filesystem"), 1)           # no second copy of the home unit text
        self.assertEqual(s.count("Type=oneshot\\nExecStart=/opt/bin/hoss-scrub.sh"), 1)    # baseline units untouched
        self.assertEqual(s.count("%5BUnit%5D%0ARequires%3Dhoss-jumpbox-home.service"), 1)
        self.assertEqual(s.count("mount_slot() {"), 1)                                     # one copy of the home script
        self.assertIn("--arg d \"$JB_HOME_DROPIN_SRC\" --arg hu \"$JB_HOME_UNIT\"", s)
        # legacy audit wiring is unchanged (separate, still unreachable)
        self.assertIn("audit-policy-file=/etc/hoss/audit-policy.yaml", s)

    def refused(self, label, **kw):
        for p in (self.out, self.out + ".new"):
            open(p, "w").write("stale")
        r = self.compose(**kw)
        self.assertNotEqual(r.returncode, 0, label)
        self.assertIn("REFUSED:", r.stderr, label)
        self.assertFalse(os.path.exists(self.out), label + ": stale/partial output")
        self.assertFalse(os.path.exists(self.out + ".new"), label)
        self.assertFalse(os.path.exists(os.path.join(self.wd, "pi-fragment.json")), label)
        self.assertFalse(os.path.exists(os.path.join(self.wd, "pi-home.sh")), label)
        self.assertFalse(os.path.exists(os.path.join(self.wd, "pi-layout")), label + ": layout left behind")
        return r

    def test_missing_audit_policy_or_inputs_refused_without_stale_output(self):
        os.unlink(os.path.join(self.assets, "audit-policy.yaml"))
        self.refused("no audit policy")
        self.reset_assets()
        os.unlink(os.path.join(self.assets, "topology.yaml"))
        self.refused("no topology")
        self.reset_assets()
        open(os.path.join(self.assets, "audit-policy.yaml"), "w").close()
        self.refused("empty audit policy")
        self.reset_assets()
        self.archive(self.img, drop=("blobs/c1.json",))
        self.refused("broken image archive")
        self.archive(self.img)
        self.refused("missing work dir", wd=os.path.join(self.t, "nope"))
        self.assertEqual(self.compose().returncode, 0)                                      # restored inputs are accepted

    def test_existing_layout_directory_is_refused_and_preserved(self):
        keep = os.path.join(self.wd, "pi-layout")
        os.makedirs(keep)
        open(os.path.join(keep, "mine"), "w").write("x")
        open(self.out, "w").write("stale")
        r = self.compose()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("layout directory already exists", r.stderr)
        self.assertFalse(os.path.exists(self.out))
        self.assertEqual(open(os.path.join(keep, "mine")).read(), "x")                      # never deletes a pre-existing directory

    def test_default_node_only_config_and_refusals_are_unaffected(self):
        s = open(self.INSTALLER).read()
        self.assertIn('render_node_config "$JB_FILE" "$WORK/config.ign"', s)
        self.assertEqual(len([l for l in s.splitlines() if l.startswith("render_node_config ")]), 1)
        self.assertLess(s.index("unsupported layout"), s.index("blkid -t LABEL=HOSS-ISO"))
        self.assertLess(s.index("shared-operator jumpbox, which is unavailable"), s.index("blkid -t LABEL=HOSS-ISO"))
        self.assertNotIn("compose_per_identity_node_config \"", s)                            # never called
        # the default render still carries no audit flags, no home unit and no staged file
        r = subprocess.run(["bash", "-c", self.script('render_node_config "$1" "$2" \'$6$salt$hash\' \'["k"]\' h 0123abcd-0000-0000-0000-000000000000 '
                                                        '"data:,k" "data:,m" "data:,s" ""'), "x", self.write_default(), self.out],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        blob = open(self.out).read()
        for bad in ("audit-policy", "jumpbox-home", "/etc/hoss/jumpbox"):
            self.assertNotIn(bad, blob)

    def write_default(self):
        p = os.path.join(self.t, "default.json")
        open(p, "w").write('{"files":[],"units":[]}\n')
        return p
