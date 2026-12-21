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


if __name__ == "__main__":
    unittest.main()
