import unittest

import helpers as h
from hossapps import inventory
from hossapps.errors import AppsError


class InventoryTests(unittest.TestCase):
    def test_shipped_inventory_is_valid_and_complete(self):
        inv = inventory.load()
        self.assertEqual([s["name"] for s in inv["services"]], ["gitea", "argocd", "grafana", "prometheus", "loki"])
        for s in inv["services"]:  # each service: pinned chart + named readiness check + version
            self.assertRegex(s["chart"]["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(s["readiness"]["name"])
            self.assertTrue(s["app_version"])
        for im in inv["images"]:
            self.assertRegex(im["digest"], r"^sha256:[0-9a-f]{64}$")

    def bad(self, fn, needle):
        with self.assertRaises(AppsError) as c:
            inventory.validate(h.mutated(fn))
        self.assertIn(needle, str(c.exception))

    def test_mutable_tag_refused(self):
        self.bad(lambda d: d["images"][0].update(ref="docker.gitea.com/gitea:latest"), "mutable tag")

    def test_digest_in_ref_refused(self):
        self.bad(lambda d: d["images"][0].update(ref="x/y:1.0@sha256:" + "a" * 64), "digest")

    def test_bad_digest_refused(self):
        self.bad(lambda d: d["images"][1].update(digest="sha256:abc"), "digest must be")

    def test_unpinned_chart_refused(self):
        self.bad(lambda d: d["services"][2]["chart"].update(version="^10.0.0"), "[grafana]")

    def test_chart_hash_required(self):
        self.bad(lambda d: d["services"][4]["chart"].update(sha256="x"), "[loki]")

    def test_http_chart_repo_refused(self):
        self.bad(lambda d: d["services"][0]["chart"].update(repo="http://example.com"), "[gitea]")

    def test_unknown_image_reference(self):
        self.bad(lambda d: d["services"][3]["images"].append("nope"), "[prometheus]")

    def test_unused_image_refused(self):
        self.bad(lambda d: d["images"].append({"name": "extra", "ref": "x/y:1.0", "digest": "sha256:" + "b" * 64}), "not used")

    def test_missing_service_refused(self):
        self.bad(lambda d: d["services"].pop(), "services must be exactly")

    def test_readiness_must_be_loopback(self):
        self.bad(lambda d: d["services"][0]["readiness"].update(url="http://example.com/healthz"), "[gitea]")

    def test_every_probe_is_an_authenticated_kube_proxy_not_a_port(self):
        for s in inventory.load()["services"]:
            self.assertTrue(s["readiness"]["url"].startswith(f"kube:/api/v1/namespaces/{s['namespace']}/services/"), s["name"])
            self.assertIs(s["internal_only"], True, s["name"])

    def test_node_network_probe_or_exposure_refused(self):
        for i in range(5):
            self.bad(lambda d, i=i: d["services"][i].update(internal_only=False), "internal_only must be true")
            self.bad(lambda d, i=i: d["services"][i].pop("internal_only"), "internal_only must be true")
            self.bad(lambda d, i=i: d["services"][i]["readiness"].update(url="http://127.0.0.1:30001/healthz"), "kube:/api/v1")

    def test_kube_probe_must_be_a_service_proxy_path(self):
        for url in ("kube:/api/v1/secrets", "kube:/api/v1/namespaces/a/services/b:1/proxy/../../x/y", "kube:/healthz", "kube:http://example.com"):
            self.bad(lambda d, u=url: d["services"][4]["readiness"].update(url=u), "[loki]")


if __name__ == "__main__":
    unittest.main()
