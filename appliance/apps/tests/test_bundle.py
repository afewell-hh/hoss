import os
import shutil
import subprocess
import tempfile
import unittest

import helpers as h
from hossapps import bundle, inventory
from hossapps.errors import AppsError

SCRIPTS = os.path.join(h.APPS, "scripts")


@unittest.skipUnless(h.have("helm") and h.have("jq"), "helm/jq not installed: bundle tests NOT run")
class BundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.inv = inventory.load()
        cls.out = os.path.join(cls.tmp, "apps")
        try:
            bundle.build(cls.inv, cls.out, h.CACHE, offline=False, with_images=False)
        except AppsError as e:
            shutil.rmtree(cls.tmp, True)
            if "cannot fetch chart" in str(e):
                raise unittest.SkipTest("chart repos unreachable and cache cold: bundle tests NOT run")
            raise

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_layout_and_checksums(self):
        for rel in ("BUNDLE.json", "SHA256SUMS", "inventory.json", "bin/hoss-apps-install.sh", "bin/hoss-apps-health.sh",
                    "systemd/hoss-apps.service", "manifests/00-namespaces.yaml", "manifests/10-loki-nodeport.yaml",
                    "manifests/20-gitea.yaml", "manifests/60-loki.yaml", "charts/gitea-12.7.0.tgz"):
            self.assertTrue(os.path.exists(os.path.join(self.out, rel)), rel)
        r = subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=self.out, capture_output=True)
        self.assertEqual(r.returncode, 0)

    def test_refuses_to_overwrite(self):
        with self.assertRaises(AppsError):
            bundle.build(self.inv, self.out, h.CACHE, offline=True, with_images=False)

    def test_images_missing_from_bundle_are_refused_per_service_by_installer(self):
        # The images-less bundle is deliberately not installable: the installer must name the service and image.
        env = {**os.environ, "HOSS_APPS_DIR": self.out, "HOSS_K3S": "/nonexistent"}
        r = subprocess.run(["bash", os.path.join(SCRIPTS, "hoss-apps-install.sh")], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("[gitea] required image docker.gitea.com/gitea:1.27.0-rootless is absent from the bundle", r.stderr)
        self.assertIn("[loki] required image docker.io/grafana/loki:3.6.11 is absent from the bundle", r.stderr)

    def test_offline_build_with_cold_image_cache_names_the_service(self):
        cold = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, cold, True)
        shutil.copytree(os.path.join(h.CACHE, "charts"), os.path.join(cold, "charts"))
        with self.assertRaises(AppsError) as c:
            bundle.build(self.inv, os.path.join(cold, "out"), cold, offline=True, with_images=True)
        self.assertIn("absent from cache and offline mode forbids", str(c.exception))
        self.assertTrue(any(f"[{s}]" in str(c.exception) for s in ("gitea", "argocd", "grafana", "prometheus", "loki")))
        self.assertFalse(os.path.exists(os.path.join(cold, "out")), "a failed build must leave no partial bundle")


if __name__ == "__main__":
    unittest.main()
