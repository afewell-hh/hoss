import hashlib
import os
import re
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
        self.svc = next(s for s in self.inv["services"] if s["name"] == "loki")
        byname = {i["name"]: i for i in self.inv["images"]}
        self.assertEqual(len(self.svc["images"]), 1)
        self.ref = byname[self.svc["images"][0]]["ref"]  # selected by service, never by list position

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

    def test_login_session_cookies_are_secure(self):
        self.assertRegex(self.out["gitea"], r"(?i)COOKIE_SECURE.{0,6}true")
        self.assertIn("cookie_secure = true", self.out["grafana"])

    def test_single_writer_pvc_deployments_recreate_instead_of_rolling(self):
        # The installer patches the root URL after apply (second rollout); RollingUpdate would run two Grafana pods on one
        # SQLite volume, neither becoming Ready (actual runtime failure, run 50994229347).
        import yaml
        for name in ("grafana", "gitea"):
            deps = [d for d in yaml.safe_load_all(self.out[name]) if d and d.get("kind") == "Deployment"]
            self.assertTrue(deps, name)
            for d in deps:
                self.assertEqual((d["spec"].get("strategy") or {}).get("type"), "Recreate", f"{name}/{d['metadata']['name']}")

    def test_every_service_is_cluster_internal_and_has_no_management_endpoint(self):
        import yaml
        for name, text in self.out.items():
            for d in (x for x in yaml.safe_load_all(text) if x):
                if d.get("kind") == "Service":
                    self.assertEqual(d["spec"].get("type", "ClusterIP"), "ClusterIP", f"{name}/{d['metadata']['name']}")
                    self.assertFalse(any("nodePort" in p for p in (d["spec"].get("ports") or [])), f"{name}/{d['metadata']['name']}")
                    self.assertFalse(d["spec"].get("externalIPs"), f"{name}/{d['metadata']['name']}")
                self.assertNotIn(d.get("kind"), ("Ingress", "HTTPRoute"), name)
            self.assertNotIn("web.enable-lifecycle", text, name)
            self.assertNotIn("web.enable-admin-api", text, name)
        self.assertIn("web.enable-remote-write-receiver", self.out["prometheus"])  # cluster-internal only (T2 write path)
        self.assertIn("--config.auto-reload", self.out["prometheus"])  # reload without the lifecycle endpoint
        self.assertIn(render.PIN_ANNOTATION, self.out["prometheus"])

    def test_probe_services_exist_with_the_inventoried_ports(self):
        import yaml
        inv = inventory.load()
        for s in inv["services"]:
            m = re.match(r"^kube:/api/v1/namespaces/([^/]+)/services/([^:]+):(\d+)/proxy/", s["readiness"]["url"])
            ports = [str(p["port"]) for d in yaml.safe_load_all(self.out[s["name"]]) if d and d.get("kind") == "Service"
                     and d["metadata"]["name"] == m.group(2) for p in (d["spec"].get("ports") or [])]
            self.assertIn(m.group(3), ports, s["name"])

    def test_loki_is_cluster_internal(self):
        import yaml
        docs = [d for d in yaml.safe_load_all(self.out["loki"]) if d]
        for d in docs:
            if d.get("kind") == "Service":
                self.assertEqual(d["spec"].get("type", "ClusterIP"), "ClusterIP", d["metadata"]["name"])
                self.assertFalse(any("nodePort" in p for p in (d["spec"].get("ports") or [])), d["metadata"]["name"])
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

    def test_nodeport_or_lifecycle_in_any_service_refused(self):
        inv = inventory.load()
        for s in inv["services"]:
            ref = [i["ref"] for i in inv["images"] if i["name"] in s["images"]]
            base = [pod(r) for r in ref]
            with self.assertRaises(AppsError, msg=s["name"]):
                render.check_rendered(s, base + [svc_doc(type="NodePort", ports=[{"port": 80, "nodePort": 30000}])], inv)

    def test_prometheus_mutation_flags_refused(self):
        for flag in ("--web.enable-lifecycle", "--web.enable-admin-api", "web.enable-lifecycle"):
            with self.assertRaises(AppsError) as c:
                render.check_no_mutation_endpoints("prometheus", [{"kind": "Deployment", "spec": {"template": {"spec": {"containers": [{"args": ["--x", flag]}]}}}}])
            self.assertIn("[prometheus]", str(c.exception))
        render.check_no_mutation_endpoints("prometheus", [{"kind": "Deployment", "spec": {"template": {"spec": {"containers": [{"args": ["--web.enable-remote-write-receiver"]}]}}}}])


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

    def _swap_after_fetch(self, mutate):
        real_fetch = render.fetch_chart

        def swapping_fetch(*a, **k):
            p = real_fetch(*a, **k)
            mutate(p)
            return p
        render.fetch_chart = swapping_fetch
        self.addCleanup(setattr, render, "fetch_chart", real_fetch)
        self.fake_helm(swap_during=False)

    def test_fifo_without_writer_swapped_in_is_refused_promptly(self):
        def mk_fifo(p):
            os.unlink(p)
            os.mkfifo(p)
        self._swap_after_fetch(mk_fifo)
        import time
        t0 = time.monotonic()
        with self.assertRaises(AppsError) as c:
            render.render(self.svc, self.inv, self.tmp, offline=True)   # a blocking open() would hang here forever
        self.assertLess(time.monotonic() - t0, 10)
        self.assertIn("regular file", str(c.exception))
        self.assertNotIn("path", self.seen)

    def test_symlink_swapped_in_is_refused_and_target_untouched(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as f:
            f.write(self.GOOD)   # even pinned bytes behind a symlink must not be read

        def mk_link(p):
            os.unlink(p)
            os.symlink(victim, p)
        self._swap_after_fetch(mk_link)
        with self.assertRaises(AppsError):
            render.render(self.svc, self.inv, self.tmp, offline=True)
        self.assertNotIn("path", self.seen)
        with open(victim, "rb") as f:
            self.assertEqual(f.read(), self.GOOD)

    def test_entry_removed_after_verification_is_refused(self):
        self._swap_after_fetch(os.unlink)
        with self.assertRaises(AppsError) as c:
            render.render(self.svc, self.inv, self.tmp, offline=True)
        self.assertIn("changed in the cache after verification", str(c.exception))

    def test_unchanged_verified_chart_returns_exact_bytes(self):
        self.fake_helm(swap_during=False)
        _, data = render.render(self.svc, self.inv, self.tmp, offline=True)
        self.assertEqual(data, self.GOOD)
        self.assertEqual(self.seen["bytes"], self.GOOD)


if __name__ == "__main__":
    unittest.main()


class DigestQualifiedRefTests(unittest.TestCase):
    REF = "docker.io/library/caddy:2.10.2-alpine"
    DG = "sha256:" + "a" * 64

    def test_digest_ref_drops_the_mutable_tag(self):
        self.assertEqual(render.digest_ref(self.REF, self.DG), "docker.io/library/caddy@" + self.DG)
        # a registry port must not be mistaken for a tag
        self.assertEqual(render.digest_ref("reg:5000/a/b:1", self.DG), "reg:5000/a/b@" + self.DG)

    def test_every_inventoried_image_is_qualified_and_no_tag_only_ref_remains(self):
        import yaml
        text = yaml.safe_dump_all([pod(self.REF), {"kind": "Job", "spec": {"template": {"spec": {"initContainers": [{"image": self.REF}]}}}}])
        out = render.qualify_image_refs(text, {self.REF: render.digest_ref(self.REF, self.DG)})
        self.assertNotIn(self.REF, out)
        self.assertEqual(out.count("caddy@" + self.DG), 2)

    def test_missing_reference_fails_closed(self):
        import yaml
        with self.assertRaises(AppsError):
            render.qualify_image_refs(yaml.safe_dump(pod("other/img:1")), {self.REF: render.digest_ref(self.REF, self.DG)})

    def test_front_manifest_uses_the_verified_platform_digest(self):
        from hossapps import bundle
        inv = inventory.load()
        im = next(i for i in inv["images"] if i["name"] == inv["front"]["image"])
        text = bundle.front_manifest_text(inv, {im["name"]: self.DG})
        self.assertIn(im["ref"].rsplit(":", 1)[0] + "@" + self.DG, text)
        self.assertNotIn(im["ref"], text)
        self.assertIn(im["ref"], bundle.front_manifest_text(inv))  # without verified digests the tag ref is kept (no-image bundles)


class ImagePinStampTests(unittest.TestCase):
    """Digest-only repin must change the pod template (and nothing else must), so Kubernetes rolls the workload."""

    def setUp(self):
        import copy
        import yaml
        self.copy, self.yaml = copy.deepcopy, yaml
        self.inv = inventory.load()
        self.svc = next(s for s in self.inv["services"] if s["name"] == "loki")
        byname = {i["name"]: i for i in self.inv["images"]}
        loki_ref = byname[self.svc["images"][0]]["ref"]
        self.docs = lambda: [pod(loki_ref),
                             {"kind": "Job", "spec": {"template": {"spec": {}}}},
                             {"kind": "Service", "spec": {}}]

    def stamp(self, inv):
        return list(self.yaml.safe_load_all(render.stamp_image_pins(self.svc, self.docs(), inv)))

    def test_workloads_get_the_pin_and_jobs_and_services_do_not(self):
        out = self.stamp(self.inv)
        self.assertEqual(out[0]["spec"]["template"]["metadata"]["annotations"][render.PIN_ANNOTATION], render.image_pin(self.svc, self.inv))
        self.assertNotIn("metadata", out[1]["spec"]["template"])   # Job pod templates are immutable
        self.assertEqual(out[2], {"kind": "Service", "spec": {}})

    def test_digest_only_repin_changes_the_pod_template(self):
        inv2 = self.copy(self.inv)
        byname = {i["name"]: i for i in inv2["images"]}
        byname[self.svc["images"][0]]["digest"] = "sha256:" + "0" * 64   # same ref/tag, new digest
        a, b = self.stamp(self.inv)[0], self.stamp(inv2)[0]
        self.assertNotEqual(a["spec"]["template"], b["spec"]["template"])

    def test_same_pins_render_identically(self):
        self.assertEqual(self.stamp(self.inv), self.stamp(self.copy(self.inv)))

    def test_unrelated_service_pin_does_not_roll_this_service(self):
        inv2 = self.copy(self.inv)
        other = next(i for i in inv2["images"] if i["name"] not in self.svc["images"])
        other["digest"] = "sha256:" + "1" * 64
        self.assertEqual(self.stamp(self.inv), self.stamp(inv2))


class ChartCacheCleanupTests(unittest.TestCase):
    """A mismatching cached chart is removed only through an ancestor-checked directory fd (thread 5010717324)."""

    def make(self, content):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        cache = os.path.join(base, "cache")
        svc = {"name": "demo", "chart": {"name": "demo", "version": "1.0.0", "repo": "https://example.invalid",
                                         "sha256": hashlib.sha256(b"pinned").hexdigest()}}
        os.makedirs(os.path.join(cache, "charts"))
        with open(render.chart_path(svc, cache), "wb") as f:
            f.write(content)
        return base, cache, svc

    def test_mismatching_chart_in_a_trusted_cache_is_removed_and_refused(self):
        _, cache, svc = self.make(b"poisoned")
        with self.assertRaises(AppsError) as c:
            render.fetch_chart(svc, cache, offline=True)
        self.assertIn("sha256 mismatch", str(c.exception))
        self.assertFalse(os.path.exists(render.chart_path(svc, cache)))

    def test_oversized_sparse_chart_is_refused_without_a_snapshot(self):
        _, cache, svc = self.make(b"")
        with open(render.chart_path(svc, cache), "wb") as f:
            f.truncate(render.MAX_CHART_BYTES + 1)     # sparse: huge logical size, no blocks
        with self.assertRaises(AppsError) as c:
            render.fetch_chart(svc, cache, offline=True)
        self.assertIn("over the", str(c.exception))

    def test_untrusted_ancestor_is_refused_before_anything_is_read_or_deleted(self):
        base, cache, svc = self.make(b"poisoned")
        os.chmod(base, 0o777)   # anyone could swap `cache` for a symlink
        with self.assertRaises(AppsError) as c:
            render.fetch_chart(svc, cache, offline=True)
        self.assertIn("writable", str(c.exception))
        self.assertTrue(os.path.exists(render.chart_path(svc, cache)), "nothing may be deleted via an untrusted ancestor")

    def test_symlinked_charts_dir_is_refused_and_target_untouched(self):
        base, cache, svc = self.make(b"poisoned")
        other = os.path.join(base, "other")
        os.rename(os.path.join(cache, "charts"), other)
        os.symlink(other, os.path.join(cache, "charts"))
        with self.assertRaises(AppsError):
            render.fetch_chart(svc, cache, offline=True)
        self.assertTrue(os.path.exists(os.path.join(other, "demo-1.0.0.tgz")))


class ChartPublicationTests(unittest.TestCase):
    """An online chart pull publishes through a pinned dir fd; a symlink planted at the cache destination is never followed."""

    def test_planted_destination_symlink_is_replaced_not_written_through(self):
        base, tools, outside = tempfile.mkdtemp(), tempfile.mkdtemp(), tempfile.mkdtemp()
        for d in (base, tools, outside):
            self.addCleanup(shutil.rmtree, d, True)
        cache = os.path.join(base, "cache")
        data = b"pinned chart bytes"
        svc = {"name": "demo", "chart": {"name": "demo", "version": "1.0.0", "repo": "https://example.invalid",
                                         "sha256": hashlib.sha256(data).hexdigest()}}
        dest = render.chart_path(svc, cache)
        victim = os.path.join(outside, "victim")
        with open(victim, "w") as f:
            f.write("PRECIOUS")
        src = os.path.join(tools, "chart.tgz")
        with open(src, "wb") as f:
            f.write(data)
        helm = os.path.join(tools, "helm")
        with open(helm, "w") as f:   # while `helm pull` runs, the cache writer plants a symlink where the chart will be published
            f.write('#!/bin/bash\nmkdir -p "%s"; ln -s "%s" "%s"\nwhile [ $# -gt 0 ]; do [ "$1" = --destination ] && d=$2; shift; done\ncp "%s" "$d/demo-1.0.0.tgz"\n'
                    % (os.path.dirname(dest), victim, dest, src))
        os.chmod(helm, 0o755)
        old = os.environ["PATH"]
        os.environ["PATH"] = tools + os.pathsep + old
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        got = render.fetch_chart(svc, cache, offline=False)
        self.assertEqual(open(victim).read(), "PRECIOUS", "the symlink target must not be overwritten")
        self.assertFalse(os.path.islink(got))
        with open(got, "rb") as f:
            self.assertEqual(f.read(), data)

    def test_world_writable_cache_ancestor_is_refused_for_publication(self):
        base, tools = tempfile.mkdtemp(), tempfile.mkdtemp()
        for d in (base, tools):
            self.addCleanup(shutil.rmtree, d, True)
        os.chmod(base, 0o777)
        data = b"x"
        svc = {"name": "demo", "chart": {"name": "demo", "version": "1.0.0", "repo": "https://example.invalid",
                                         "sha256": hashlib.sha256(data).hexdigest()}}
        with open(os.path.join(tools, "helm"), "w") as f:
            f.write('#!/bin/bash\nwhile [ $# -gt 0 ]; do [ "$1" = --destination ] && d=$2; shift; done\nprintf x > "$d/demo-1.0.0.tgz"\n')
        os.chmod(os.path.join(tools, "helm"), 0o755)
        old = os.environ["PATH"]
        os.environ["PATH"] = tools + os.pathsep + old
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        with self.assertRaises(AppsError) as c:
            render.fetch_chart(svc, os.path.join(base, "cache"), offline=False)
        self.assertIn("writable", str(c.exception))
