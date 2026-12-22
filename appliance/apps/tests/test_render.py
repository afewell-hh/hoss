import hashlib
import os
import shutil
import tempfile
import unittest

import helpers as h
from hossapps import inventory, render
from hossapps.errors import AppsError


def secret(name, **kw):
    return {"kind": "Secret", "metadata": {"name": name}, **kw}


def pod(image):
    return {"kind": "Deployment", "spec": {"template": {"spec": {"containers": [{"name": "c", "image": image}]}}}}


class CheckRenderedTests(unittest.TestCase):
    def setUp(self):
        self.inv = inventory.load()
        self.svc = self.inv["services"][4]  # loki
        self.ref = self.inv["images"][-1]["ref"]

    def test_ok(self):
        render.check_rendered(self.svc, [pod(self.ref)], self.inv)

    def test_unexpected_image(self):
        with self.assertRaises(AppsError) as c:
            render.check_rendered(self.svc, [pod(self.ref), pod("docker.io/evil/x:1")], self.inv)
        self.assertIn("[loki]", str(c.exception))
        self.assertIn("not in the pinned inventory", str(c.exception))

    def test_stale_inventory_image(self):
        with self.assertRaises(AppsError) as c:
            render.check_rendered(self.svc, [], self.inv)
        self.assertIn("no longer renders", str(c.exception))

    def test_unallowed_secret(self):
        with self.assertRaises(AppsError) as c:
            render.check_rendered(self.svc, [pod(self.ref), secret("grafana")], self.inv)
        self.assertIn("install-time", str(c.exception))

    def test_secret_with_data(self):
        with self.assertRaises(AppsError):
            render.check_rendered(self.svc, [pod(self.ref), secret("argocd-secret", data={"admin.password": "eA=="})], self.inv)

    def test_literal_credential_in_stringdata(self):
        with self.assertRaises(AppsError) as c:
            render.check_rendered(self.svc, [pod(self.ref), secret("gitea", stringData={"x": "password: Sup3rSecretValue1"})], self.inv)
        self.assertNotIn("Sup3rSecretValue1", str(c.exception))

    def test_variable_reference_is_not_a_credential(self):
        render.check_rendered(self.svc, [pod(self.ref), secret("gitea", stringData={"x": '--password "${GITEA_ADMIN_PASSWORD}"'})], self.inv)


class ChartFetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = inventory.load()

    def test_absent_chart_offline_is_service_specific(self):
        with self.assertRaises(AppsError) as c:
            render.fetch_chart(self.inv["services"][1], self.tmp, offline=True)
        self.assertIn("[argocd]", str(c.exception))
        self.assertIn("argo-cd-10.20.12", str(c.exception))

    def test_tampered_cached_chart_refused_and_removed(self):
        svc = self.inv["services"][2]
        p = render.chart_path(svc, self.tmp)
        os.makedirs(os.path.dirname(p))
        with open(p, "wb") as f:
            f.write(b"not the chart")
        with self.assertRaises(AppsError) as c:
            render.fetch_chart(svc, self.tmp, offline=True)
        self.assertIn("sha256 mismatch", str(c.exception))
        self.assertFalse(os.path.exists(p))


@unittest.skipUnless(h.have("helm"), "helm not installed: real chart rendering NOT run")
class RealRenderTests(unittest.TestCase):
    """Renders the real, hash-pinned charts. Needs the cache (HOSSAPPS_CACHE) or network access to the chart repos."""

    @classmethod
    def setUpClass(cls):
        cls.inv = inventory.load()
        cls.out = {}
        for s in cls.inv["services"]:
            try:
                cls.out[s["name"]] = render.render(s, cls.inv, h.CACHE, offline=False)[0]
            except AppsError as e:
                if "cannot fetch chart" in str(e):
                    raise unittest.SkipTest("chart repos unreachable and cache cold: real rendering NOT run")
                raise

    def test_all_five_render_with_exact_images(self):
        self.assertEqual(set(self.out), {"gitea", "argocd", "grafana", "prometheus", "loki"})

    def test_no_install_credential_in_rendered_manifests(self):
        for name, text in self.out.items():
            self.assertNotIn("r8sA8CPHD9", text, name)  # gitea chart's documented default admin password
            self.assertNotIn("admin-password: ", text.replace("key: admin-password", ""), name)

    def test_services_use_existing_secrets_not_inline_credentials(self):
        self.assertIn("name: gitea-admin", self.out["gitea"])
        self.assertIn("grafana-admin", self.out["grafana"])

    def test_loki_is_cluster_internal(self):
        import yaml
        docs = [d for d in yaml.safe_load_all(self.out["loki"]) if d]
        for d in docs:
            if d.get("kind") == "Service":
                self.assertEqual(d["spec"].get("type", "ClusterIP"), "ClusterIP", d["metadata"]["name"])
                self.assertFalse(any("nodePort" in p for p in d["spec"]["ports"]), d["metadata"]["name"])
            self.assertNotIn(d.get("kind"), ("Ingress", "HTTPRoute"))


def svc_doc(**spec):
    return {"kind": "Service", "metadata": {"name": "loki"}, "spec": spec}


class InternalOnlyTests(unittest.TestCase):
    """Loki has no authentication: anything that would expose it outside the cluster is refused at render time."""

    def refused(self, doc):
        with self.assertRaises(AppsError) as c:
            render.check_internal_only("loki", [doc])
        self.assertIn("[loki]", str(c.exception))
        self.assertIn("cluster-internal", str(c.exception))

    def test_clusterip_service_ok(self):
        render.check_internal_only("loki", [svc_doc(type="ClusterIP", ports=[{"port": 3100}]), svc_doc(ports=[{"port": 3100}])])

    def test_nodeport_service_refused(self):
        self.refused(svc_doc(type="NodePort", ports=[{"port": 3100, "nodePort": 31000}]))

    def test_nodeport_field_on_clusterip_refused(self):
        self.refused(svc_doc(type="ClusterIP", ports=[{"port": 3100, "nodePort": 31000}]))

    def test_loadbalancer_service_refused(self):
        self.refused(svc_doc(type="LoadBalancer", ports=[{"port": 3100}]))

    def test_external_ips_refused(self):
        self.refused(svc_doc(ports=[{"port": 3100}], externalIPs=["192.0.2.1"]))

    def test_ingress_refused(self):
        self.refused({"kind": "Ingress", "metadata": {"name": "loki"}})

    def test_hostport_and_hostnetwork_refused(self):
        self.refused({"kind": "StatefulSet", "spec": {"template": {"spec": {"containers": [{"ports": [{"containerPort": 3100, "hostPort": 3100}]}]}}}})
        self.refused({"kind": "StatefulSet", "spec": {"template": {"spec": {"hostNetwork": True}}}})

    def test_check_rendered_enforces_it_only_for_internal_only_services(self):
        inv = inventory.load()
        loki = next(s for s in inv["services"] if s["name"] == "loki")
        self.assertTrue(loki.get("internal_only"))
        ref = next(i["ref"] for i in inv["images"] if i["name"] == "loki")
        with self.assertRaises(AppsError):
            render.check_rendered(loki, [pod(ref), svc_doc(type="NodePort", ports=[{"port": 3100, "nodePort": 31000}])], inv)
        for s in inv["services"]:  # the four authenticated services keep their documented NodePorts
            if s["name"] != "loki":
                self.assertFalse(s.get("internal_only"), s["name"])

    def test_no_static_manifest_exposes_loki(self):
        from hossapps import bundle
        self.assertEqual(bundle.STATIC_MANIFESTS, ("00-namespaces.yaml",))
        for f in os.listdir(os.path.join(h.APPS, "manifests")):
            with open(os.path.join(h.APPS, "manifests", f)) as fh:
                self.assertNotIn("nodePort", fh.read(), f)


class ChartSnapshotTests(unittest.TestCase):
    """Cache replacement between hash verification and `helm template` must not change the bytes helm renders or ships."""
    GOOD, EVIL = b"pinned-chart-bytes", b"attacker-chart-bytes"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = inventory.load()
        self.svc = dict(self.inv["services"][4])  # loki
        self.svc["chart"] = dict(self.svc["chart"], sha256=hashlib.sha256(self.GOOD).hexdigest())
        self.path = render.chart_path(self.svc, self.tmp)
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "wb") as f:
            f.write(self.GOOD)
        self.ref = next(i["ref"] for i in self.inv["images"] if i["name"] == "loki")
        self.seen = {}
        orig_run, orig_tool = render.subprocess.run, render.require_tool
        render.require_tool = lambda *a, **k: None
        self.addCleanup(setattr, render, "require_tool", orig_tool)
        self.addCleanup(setattr, render.subprocess, "run", orig_run)

    def fake_helm(self, swap_during):
        def run(cmd, **kw):
            chart = cmd[3]
            self.seen["path"] = chart
            self.seen["mode"] = os.stat(chart).st_mode & 0o777
            with open(chart, "rb") as f:
                self.seen["bytes"] = f.read()
            if swap_during:  # attacker replaces the shared cache file while helm runs
                with open(self.path, "wb") as f:
                    f.write(self.EVIL)
            doc = "apiVersion: apps/v1\nkind: StatefulSet\nspec: {template: {spec: {containers: [{name: c, image: %s}]}}}\n" % self.ref
            return type("R", (), {"returncode": 0, "stdout": doc, "stderr": ""})()
        render.subprocess.run = run

    def test_helm_renders_private_snapshot_not_cache_path(self):
        self.fake_helm(swap_during=True)
        text, data = render.render(self.svc, self.inv, self.tmp, offline=True)
        self.assertEqual(self.seen["bytes"], self.GOOD)
        self.assertEqual(data, self.GOOD)  # what the bundle ships is the verified bytes, not a re-read of the swapped cache
        self.assertNotEqual(os.path.realpath(self.seen["path"]), os.path.realpath(self.path))
        self.assertTrue(os.path.realpath(self.seen["path"]).startswith(os.path.realpath(tempfile.gettempdir())))
        self.assertEqual(self.seen["mode"], 0o600)
        self.assertFalse(os.path.exists(self.seen["path"]), "snapshot must be removed after rendering")
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), self.EVIL)  # the swap did happen; it just had no effect on the output

    def test_swap_between_verification_and_snapshot_is_refused(self):
        real_fetch = render.fetch_chart

        def swapping_fetch(*a, **k):
            p = real_fetch(*a, **k)  # hash check passes on the good bytes ...
            with open(p, "wb") as f:  # ... then the cache is replaced before the bytes are read for the snapshot
                f.write(self.EVIL)
            return p
        render.fetch_chart = swapping_fetch
        self.addCleanup(setattr, render, "fetch_chart", real_fetch)
        self.fake_helm(swap_during=False)
        with self.assertRaises(AppsError) as c:
            render.render(self.svc, self.inv, self.tmp, offline=True)
        self.assertIn("changed in the cache after verification", str(c.exception))
        self.assertNotIn("path", self.seen, "helm must not run on unverified bytes")


if __name__ == "__main__":
    unittest.main()
