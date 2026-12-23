"""Exercises hoss-apps-install.sh / hoss-apps-health.sh against a stub k3s and loopback HTTP servers.

These prove the scripts' refusal, idempotence, credential-handling and readiness logic. They are NOT runtime proof:
actual k3s/containerd behaviour is accepted only from the egress-disabled appliance run (see docs/appliance/APPS.md).
"""
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest

import helpers as h

SCRIPTS = os.path.join(h.APPS, "scripts")
STUB = r'''#!/bin/bash
# stub k3s: state in $STUB_STATE
S=$STUB_STATE; mkdir -p "$S/secrets" "$S/images"
echo "$*" >> "$S/calls"
case "$1" in
 kubectl) shift
  case "$1" in --request-timeout=*) shift;; esac
  case "$1" in
   get)
     case "$2" in
      --raw) [ -z "${STUB_HANG_READYZ:-}" ] || exec sleep 30; exit 0;;
      nodes) [ -z "${STUB_HANG_NODES:-}" ] || exec sleep 30; echo True; exit 0;;
      service) ns=$4; for f in "$S"/svc/"$ns".*; do [ -e "$f" ] && echo "$(basename "$f" | cut -d. -f2-) $(cat "$f")"; done; exit 0;;
     esac;;
   -n)
     ns=$2; shift 2
     case "$1" in
      delete) [ "$2" = service ] && rm -f "$S/svc/$ns.$3"; exit 0;;
      get) [ -e "$S/secrets/$ns.$3" ] || exit 1
        if [ "$4" = -o ]; then
          p=${5#jsonpath=\{.}; p=${p%\}}; p=${p//\\/}
          case "$p" in
            data.*) f="$S/secrets/$ns.$3.${p#data.}"; [ -e "$f" ] && base64 -w0 "$f";;
            metadata.annotations.*) key=${p#metadata.annotations.}; f="$S/secrets/$ns.$3.anno.${key//\//_}"; [ -e "$f" ] && cat "$f";;
          esac
        fi; exit 0;;
      annotate) kv=$4; key=${kv%%=*}; printf %s "${kv#*=}" > "$S/secrets/$ns.$3.anno.${key//\//_}"; exit 0;;
      create) name=$4; shift 4
        for a in "$@"; do case "$a" in
          --from-file=*) kv=${a#--from-file=}; k=${kv%%=*}; cat "${kv#*=}" > "$S/secrets/$ns.$name.$k";;
          --cert=*) cat "${a#--cert=}" > "$S/secrets/$ns.$name.tls.crt";;
          --key=*) cat "${a#--key=}" > "$S/secrets/$ns.$name.tls.key";;
        esac; done
        : > "$S/secrets/$ns.$name"; exit 0;;
     esac;;
   apply) exit 0;;
  esac;;
 ctr) shift 3  # drop: ctr -n k8s.io
  case "$1 $2" in
   "images ls") ref=${3#name==}; [ -e "$S/images/$(echo "$ref"|tr '/:' '__')" ] && echo "$ref application/vnd.oci.image.manifest.v1+json $(cat "$S/images/$(echo "$ref"|tr '/:' '__')") 1MiB linux/amd64 -"; exit 0;;
   "images import") exit ${STUB_IMPORT_RC:-0};;
  esac;;
esac
exit 0
'''


class Bundle:
    def __init__(self, tmp):
        self.apps = os.path.join(tmp, "apps")
        self.state = os.path.join(tmp, "state")
        os.makedirs(self.apps)
        for d in ("bin", "charts", "manifests", "images"):
            os.makedirs(os.path.join(self.apps, d))
        self.stub = os.path.join(tmp, "k3s")
        with open(self.stub, "w") as f:
            f.write(STUB)
        os.chmod(self.stub, 0o755)
        svcs, images = [], {}
        for name in ("gitea", "argocd", "grafana", "prometheus", "loki"):
            self.w(f"charts/{name}-1.0.0.tgz", b"chart-" + name.encode())
            self.w(f"manifests/{name}.yaml", b"kind: ConfigMap\n")
            self.w(f"images/{name}.tar", b"img-" + name.encode())
            images[name] = {"ref": f"example.invalid/{name}:1.0", "digest": "sha256:" + "0" * 64,
                            "platform_manifest_digest": "sha256:" + hashlib.sha256(name.encode()).hexdigest(), "archive": f"images/{name}.tar"}
            svcs.append({"name": name, "namespace": name, "chart": f"charts/{name}-1.0.0.tgz", "chart_version": "1.0.0", "chart_sha256": "x",
                         "app_version": "1.0", "manifest": f"manifests/{name}.yaml", "images": [name],
                         "readiness": {"name": f"{name}-ready", "url": "http://127.0.0.1:1/", "expect": "ok"}, "required_secrets": []})
        self.w("manifests/00-namespaces.yaml", b"kind: Namespace\n")
        self.w("manifests/15-front.yaml", b"kind: Deployment\n")
        self.w("images/caddy.tar", b"img-caddy")
        images["caddy"] = {"ref": "example.invalid/caddy:1.0", "digest": "sha256:" + "0" * 64,
                           "platform_manifest_digest": "sha256:" + hashlib.sha256(b"caddy").hexdigest(), "archive": "images/caddy.tar"}
        front = {"manifest": "manifests/15-front.yaml", "image": "caddy", "config_path": "/nonexistent/apps-front.json", "namespace": "monitoring",
                 "endpoints": h.inv_doc()["front"]["endpoints"]}
        self.front_cfg = os.path.join(tmp, "apps-front.json")
        self.front_pub = os.path.join(tmp, "apps-front-public")
        self.w("inventory.json", json.dumps({"schema": 1, "static_manifests": ["manifests/00-namespaces.yaml"], "services": svcs, "images": images, "front": front}).encode())
        for s in ("hoss-apps-health.sh",):
            self.w("bin/" + s, b"#!/bin/bash\necho HEALTH-STUB-RAN\n")
            os.chmod(os.path.join(self.apps, "bin", s), 0o755)
        self.seal()

    def w(self, rel, data):
        with open(os.path.join(self.apps, rel), "wb") as f:
            f.write(data)

    def seal(self):
        files = sorted(os.path.relpath(os.path.join(d, f), self.apps) for d, _, fs in os.walk(self.apps) for f in fs if f != "SHA256SUMS" and not f.startswith("."))
        with open(os.path.join(self.apps, "SHA256SUMS"), "w") as out:
            for rel in files:
                with open(os.path.join(self.apps, rel), "rb") as fh:
                    out.write(hashlib.sha256(fh.read()).hexdigest() + "  " + rel + "\n")

    def run(self, extra_env=None):
        env = {**os.environ, "HOSS_APPS_DIR": self.apps, "HOSS_K3S": self.stub, "STUB_STATE": self.state,
               "HOSS_API_WAIT_SECONDS": "5", "HOSS_READY_WAIT_SECONDS": "1", "KUBECONFIG": "/nonexistent", "HOSS_FRONT_CONFIG": self.front_cfg, "HOSS_FRONT_PUBLIC_DIR": self.front_pub, **(extra_env or {})}
        return subprocess.run(["bash", os.path.join(SCRIPTS, "hoss-apps-install.sh")], env=env, capture_output=True, text=True, timeout=60)

    def preload_images(self):
        os.makedirs(os.path.join(self.state, "images"), exist_ok=True)
        with open(os.path.join(self.apps, "inventory.json")) as fh:
            inv = json.load(fh)
        for n, im in inv["images"].items():
            with open(os.path.join(self.state, "images", im["ref"].replace("/", "_").replace(":", "_")), "w") as f:
                f.write(im["platform_manifest_digest"])


@unittest.skipUnless(h.have("jq"), "jq not installed: node-script tests NOT run")
class InstallScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.b = Bundle(self.tmp)

    def test_absent_image_refused_with_service_name(self):
        os.unlink(os.path.join(self.b.apps, "images", "grafana.tar"))
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("[grafana] required image example.invalid/grafana:1.0 is absent", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.b.state, "calls")), "must refuse before touching the cluster")

    def test_absent_chart_refused_with_service_name(self):
        os.unlink(os.path.join(self.b.apps, "charts", "loki-1.0.0.tgz"))
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("[loki] required chart charts/loki-1.0.0.tgz is absent", r.stderr)

    def test_every_missing_item_is_reported(self):
        os.unlink(os.path.join(self.b.apps, "images", "gitea.tar"))
        os.unlink(os.path.join(self.b.apps, "charts", "argocd-1.0.0.tgz"))
        r = self.b.run()
        self.assertIn("[gitea]", r.stderr)
        self.assertIn("[argocd]", r.stderr)

    def test_tampered_bundle_refused(self):
        self.b.w("images/loki.tar", b"tampered")
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("integrity check failed", r.stderr)

    def test_unlisted_manifest_is_refused_and_never_applied(self):
        self.b.preload_images()
        self.b.w("manifests/99-unlisted.yaml", b"kind: ClusterRoleBinding\n")   # SHA256SUMS unchanged
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not covered by SHA256SUMS", r.stderr)
        self.assertIn("99-unlisted.yaml", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.b.state, "calls")), "must refuse before touching the cluster")

    def test_unlisted_file_anywhere_in_bundle_is_refused(self):
        self.b.preload_images()
        self.b.w("bin/extra.sh", b"#!/bin/bash\n")
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not covered by SHA256SUMS", r.stderr)

    def test_symlink_in_bundle_is_refused(self):
        self.b.preload_images()
        os.symlink("/etc/passwd", os.path.join(self.b.apps, "manifests", "98-link.yaml"))
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(os.path.join(self.b.state, "calls")))

    def test_checksummed_but_uninventoried_manifest_is_not_applied(self):
        # Even a manifest that is sealed into SHA256SUMS is applied only if the verified inventory names it.
        self.b.preload_images()
        self.b.w("manifests/99-extra.yaml", b"kind: ClusterRoleBinding\n")
        self.b.seal()
        r = self.b.run()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = h.slurp(os.path.join(self.b.state, "calls"))
        self.assertNotIn("99-extra.yaml", calls)
        self.assertEqual(calls.count("apply --server-side"), 6)

    def test_inventory_manifest_path_traversal_is_refused(self):
        self.b.preload_images()
        with open(os.path.join(self.b.apps, "inventory.json")) as fh:
            inv = json.load(fh)
        inv["services"][0]["manifest"] = "manifests/../../outside.yaml"
        self.b.w("inventory.json", json.dumps(inv).encode())
        self.b.seal()
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("outside.yaml", h.slurp(os.path.join(self.b.state, "calls")) if os.path.exists(os.path.join(self.b.state, "calls")) else "")

    def test_digest_mismatch_after_import_refused(self):
        r = self.b.run()  # stub import records nothing -> digest never matches
        self.assertEqual(r.returncode, 1)
        self.assertIn("digest after import does not match", r.stderr)

    def test_happy_path_creates_unique_secrets_once_and_never_prints_them(self):
        self.b.preload_images()
        r = self.b.run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HEALTH-STUB-RAN", r.stdout)
        sec = os.path.join(self.b.state, "secrets")
        gp = h.slurp(os.path.join(sec, "gitea.gitea-admin.password"))
        wp = h.slurp(os.path.join(sec, "monitoring.grafana-admin.admin-password"))
        self.assertEqual((len(gp), len(wp)), (32, 32))
        self.assertNotEqual(gp, wp)
        self.assertNotIn(gp, r.stdout + r.stderr)
        self.assertNotIn(wp, r.stdout + r.stderr)
        self.assertNotIn(gp, h.slurp(os.path.join(self.b.state, "calls")), "password must not appear in any kubectl argument")
        # reboot: second run must neither rotate the credential nor re-apply manifests
        calls1 = h.slurp(os.path.join(self.b.state, "calls")).count("apply --server-side")
        self.assertEqual(calls1, 6)
        r2 = self.b.run()
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(h.slurp(os.path.join(sec, "gitea.gitea-admin.password")), gp)
        self.assertEqual(h.slurp(os.path.join(self.b.state, "calls")).count("apply --server-side"), calls1)

    def seed_service(self, ns, name, typ):
        os.makedirs(os.path.join(self.b.state, "svc"), exist_ok=True)
        with open(os.path.join(self.b.state, "svc", f"{ns}.{name}"), "w") as f:
            f.write(typ)

    def svc_exists(self, ns, name):
        return os.path.exists(os.path.join(self.b.state, "svc", f"{ns}.{name}"))

    def test_legacy_loki_nodeport_is_removed_on_upgrade(self):
        self.b.preload_images()
        self.seed_service("monitoring", "loki-nodeport", "NodePort")   # left by the earlier bundle
        self.seed_service("monitoring", "loki", "ClusterIP")
        r = self.b.run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.svc_exists("monitoring", "loki-nodeport"))
        self.assertTrue(self.svc_exists("monitoring", "loki"), "only the legacy Service is removed")

    def test_legacy_loki_nodeport_is_removed_again_on_repeat_and_retry_installs(self):
        self.b.preload_images()
        self.assertEqual(self.b.run().returncode, 0)           # applies manifests, writes the once-per-bundle marker
        self.seed_service("monitoring", "loki-nodeport", "NodePort")   # re-appears (e.g. an old manifest re-applied by hand)
        r = self.b.run()                                       # marker present: manifests are NOT re-applied, cleanup must still run
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.svc_exists("monitoring", "loki-nodeport"))
        self.assertEqual(h.slurp(os.path.join(self.b.state, "calls")).count("apply --server-side"), 6)
        self.assertEqual(self.b.run().returncode, 0)           # and a run with nothing to remove is a clean no-op

    def applies(self):
        return h.slurp(os.path.join(self.b.state, "calls")).count("apply --server-side")

    def test_rollback_a_b_a_reapplies_a_even_though_a_marker_files_survive(self):
        self.b.preload_images()
        self.assertEqual(self.b.run().returncode, 0)                 # bundle A
        self.assertEqual(self.applies(), 6)
        a_manifest = open(os.path.join(self.b.apps, "manifests", "loki.yaml"), "rb").read()
        self.b.w("manifests/loki.yaml", b"kind: ConfigMap\nmetadata: {name: b}\n"); self.b.seal()
        self.assertEqual(self.b.run().returncode, 0)                 # bundle B
        self.assertEqual(self.applies(), 12)
        self.b.w("manifests/loki.yaml", a_manifest); self.b.seal()   # restore A; any per-bundle file for A would still exist
        open(os.path.join(self.b.apps, ".applied-stale"), "w").close()
        r = self.b.run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.applies(), 18, "rolling back to A must apply A's manifests again")
        self.assertEqual(self.b.run().returncode, 0)
        self.assertEqual(self.applies(), 18, "an unchanged current bundle is not re-applied")

    def test_stalled_readyz_is_bounded_by_the_api_deadline(self):
        t = time.monotonic()
        r = self.b.run({"STUB_HANG_READYZ": "1", "HOSS_API_WAIT_SECONDS": "2"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("k3s API not ready after 2s", r.stderr)
        self.assertLess(time.monotonic() - t, 15, "a hung /readyz call must be killed, not wait for the stub's 30s sleep")

    def test_stalled_node_ready_call_is_bounded_by_the_api_deadline(self):
        t = time.monotonic()
        r = self.b.run({"STUB_HANG_NODES": "1", "HOSS_API_WAIT_SECONDS": "2"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("node not Ready after 2s", r.stderr)
        self.assertLess(time.monotonic() - t, 15)

    def test_any_node_reachable_service_in_app_namespaces_fails_closed(self):
        self.b.preload_images()
        for ns, name, typ in (("gitea", "gitea-http", "NodePort"), ("argocd", "argocd-server", "LoadBalancer"), ("monitoring", "prometheus-server", "NodePort")):
            with self.subTest(service=name):
                shutil.rmtree(os.path.join(self.b.state, "svc"), ignore_errors=True)
                self.seed_service(ns, name, typ)
                r = self.b.run()
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"externally reachable Service(s) in namespace {ns}: {name}({typ})", r.stderr)
                self.assertNotIn("HEALTH-STUB-RAN", r.stdout)   # never reports healthy while exposed

    def test_clusterip_service_with_external_ips_fails_closed(self):
        self.b.preload_images()
        self.seed_service("monitoring", "loki-extra", 'ClusterIP ["192.0.2.10"]')   # jsonpath prints the externalIPs list
        r = self.b.run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("externally reachable Service(s) in namespace monitoring: loki-extra(ClusterIP externalIPs)", r.stderr)
        self.assertNotIn("HEALTH-STUB-RAN", r.stdout)

    def test_cluster_ip_only_services_pass(self):
        self.b.preload_images()
        for ns, name in (("gitea", "gitea-http"), ("argocd", "argocd-server"), ("monitoring", "prometheus-server")):
            self.seed_service(ns, name, "ClusterIP")
        r = self.b.run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HEALTH-STUB-RAN", r.stdout)

    def test_two_installs_get_different_credentials(self):
        pw = []
        for _ in range(2):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, True)
            b = Bundle(tmp)
            b.preload_images()
            self.assertEqual(b.run().returncode, 0)
            pw.append(h.slurp(os.path.join(b.state, "secrets", "gitea.gitea-admin.password")))
        self.assertNotEqual(*pw)

    def test_no_credentials_in_bundle_sources(self):
        text = ""
        for d, _, fs in os.walk(h.APPS):
            if "__pycache__" in d or d.endswith("tests"):
                continue
            for f in fs:
                if f.endswith((".yaml", ".sh", ".py", ".service")):
                    text += h.slurp(os.path.join(d, f))
        for bad in ("r8sA8CPHD9", "hedgehog123", "admin/admin", "password: admin"):
            self.assertNotIn(bad, text)


@unittest.skipUnless(h.have("jq") and h.have("curl"), "jq/curl not installed: health tests NOT run")
class HealthScriptTests(unittest.TestCase):
    def serve(self, body):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(s):
                s.send_response(200)
                s.end_headers()
                s.wfile.write(body)

            def log_message(s, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def run_health(self, ports_bodies):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        svcs = []
        for (name, body), n in zip(ports_bodies, range(9)):
            port = self.serve(body)
            svcs.append({"name": name, "chart_version": "1.0.0", "app_version": "2.0",
                         "readiness": {"name": f"{name}-ready", "url": f"http://127.0.0.1:{port}/", "expect": '"database": "ok"'}})
        with open(os.path.join(tmp, "inventory.json"), "w") as f:
            json.dump({"services": svcs}, f)
        return subprocess.run(["bash", os.path.join(SCRIPTS, "hoss-apps-health.sh")], env={**os.environ, "HOSS_APPS_DIR": tmp}, capture_output=True, text=True, timeout=30)

    def test_all_ready_lists_named_checks_and_versions(self):
        r = self.run_health([(n, b'{\n  "database":   "ok"\n}') for n in ("gitea", "argocd", "grafana", "prometheus", "loki")])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.count("READY "), 5)
        self.assertIn("READY grafana grafana-ready chart=1.0.0 app=2.0", r.stdout)

    def run_kube_health(self, k3s_body, args=()):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        k3s = os.path.join(tmp, "k3s")
        with open(k3s, "w") as f:  # stand-in for the authenticated apiserver proxy: records the call, answers or fails
            f.write('#!/bin/bash\necho "$*" >> "%s/calls"\n%s\n' % (tmp, k3s_body))
        os.chmod(k3s, 0o755)
        url = "kube:/api/v1/namespaces/monitoring/services/loki:3100/proxy/ready"
        with open(os.path.join(tmp, "inventory.json"), "w") as f:
            json.dump({"services": [{"name": "loki", "chart_version": "7.7.0", "app_version": "3.6.11",
                                     "readiness": {"name": "loki-ready", "url": url, "expect": "ready"}}]}, f)
        r = subprocess.run(["bash", os.path.join(SCRIPTS, "hoss-apps-health.sh"), *args],
                           env={**os.environ, "HOSS_APPS_DIR": tmp, "HOSS_K3S": k3s}, capture_output=True, text=True, timeout=30)
        calls = open(os.path.join(tmp, "calls")).read() if os.path.exists(os.path.join(tmp, "calls")) else ""
        return r, calls

    def test_loki_ready_via_authenticated_kube_proxy_only(self):
        r, calls = self.run_kube_health("echo ready")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("READY loki loki-ready chart=7.7.0 app=3.6.11", r.stdout)
        self.assertRegex(calls.strip(), r"^kubectl --request-timeout=[1-5]s get --raw /api/v1/namespaces/monitoring/services/loki:3100/proxy/ready$")

    def test_hung_apiserver_probe_is_bounded_by_the_deadline(self):
        import time
        t0 = time.monotonic()
        r, _ = self.run_kube_health("sleep 60", args=("--wait", "0"))   # accepts the request, never answers
        self.assertEqual(r.returncode, 1)
        self.assertIn("NOT-READY loki loki-ready", r.stdout)
        self.assertLess(time.monotonic() - t0, 10, "a hung probe must not outlive the readiness deadline")

    def test_loki_unready_when_apiserver_refuses_the_request(self):
        r, _ = self.run_kube_health("echo Unauthorized >&2; exit 1")  # no/invalid kube credential: no answer, so not ready
        self.assertEqual(r.returncode, 1)
        self.assertIn("NOT-READY loki loki-ready", r.stdout)

    def test_no_source_opens_a_node_port_or_plaintext_login_endpoint(self):
        rels = ["scripts/hoss-apps-health.sh", "scripts/hoss-apps-proof.sh", "scripts/hoss-apps-install.sh", "inventory.yaml"] + \
               [f"values/{n}.yaml" for n in ("gitea", "argocd", "grafana", "prometheus", "loki")]
        for rel in rels:
            text = open(os.path.join(h.APPS, rel)).read()
            for port in ("31000", "30001", "30080", "30443", "30300", "30090"):
                self.assertNotIn(port, text, f"{rel}: {port}")
            self.assertNotIn("nodePort", text, rel)
            if rel != "scripts/hoss-apps-install.sh":   # the installer names it only to delete it
                self.assertNotIn("loki-nodeport", text, rel)
            self.assertNotIn("enable-lifecycle", text.replace("web.enable-lifecycle (reload/quit)", ""), rel)

    def test_one_unready_service_fails_overall(self):
        r = self.run_health([("gitea", b'{"database":"ok"}'), ("loki", b"starting")])
        self.assertEqual(r.returncode, 1)
        self.assertIn("NOT-READY loki loki-ready", r.stdout)
        self.assertIn("READY gitea", r.stdout)


if __name__ == "__main__":
    unittest.main()


class ProofPortForwardTests(unittest.TestCase):
    def test_port_forward_process_is_terminated_when_the_proof_fails(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        k3s = os.path.join(tmp, "k3s")
        with open(k3s, "w") as f:   # port-forward: record own pid, announce a port, then run; everything else (secret reads) fails
            f.write('#!/bin/bash\ncase " $* " in *" port-forward "*) echo $$ > "%s/pf.pid"; echo "Forwarding from 127.0.0.1:41999 -> 3000"; exec sleep 300;; esac\nexit 1\n' % tmp)
        os.chmod(k3s, 0o755)
        r = subprocess.run(["bash", os.path.join(SCRIPTS, "hoss-apps-proof.sh"), "seed"], capture_output=True, text=True, timeout=60,
                           env={**os.environ, "HOSS_K3S": k3s, "HOSS_PROOF_STATE": os.path.join(tmp, "state.json")})
        self.assertNotEqual(r.returncode, 0)
        pid = int(open(os.path.join(tmp, "pf.pid")).read())
        self.addCleanup(lambda: os.path.exists(f"/proc/{pid}") and os.kill(pid, 9))
        import time
        for _ in range(50):   # the script has exited; allow init a moment to reap
            if not os.path.exists(f"/proc/{pid}"):
                break
            time.sleep(0.1)
        self.assertFalse(os.path.exists(f"/proc/{pid}"), "the actual port-forward process must not outlive the proof script")


class ProofStorageDiagnosticTests(unittest.TestCase):
    def _verify(self, extra_env):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        k3s = os.path.join(tmp, "k3s")
        with open(k3s, "w") as f:   # port-forward announces a port; secret reads succeed; every other call fails (all checks FAIL)
            f.write('#!/bin/bash\ncase " $* " in *" port-forward "*) echo "Forwarding from 127.0.0.1:1 -> 3000"; exec sleep 300;;\n'
                    '*" get secret "*) printf dXNlcg==; exit 0;; esac\nexit 1\n')
        os.chmod(k3s, 0o755)
        state = os.path.join(tmp, "state.json")
        with open(state, "w") as f:
            json.dump({"owner": "o", "repo": "r", "commit": "c", "loki_marker": "m", "ts": 1}, f)
        env = {k: v for k, v in os.environ.items() if k != "HOSS_STORAGE_PATH"}
        return tmp, subprocess.run(["bash", os.path.join(SCRIPTS, "hoss-apps-proof.sh"), "verify"], capture_output=True, text=True, timeout=120,
                                   env={**env, "HOSS_K3S": k3s, "HOSS_PROOF_STATE": state, **extra_env})

    def test_fixture_storage_path_is_used_and_persistence_failures_still_fail(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        _, r = self._verify({"HOSS_STORAGE_PATH": tmp})
        self.assertIn("FAIL gitea", r.stdout)             # the (stubbed-broken) persistence checks still fail the proof
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("storage usage", r.stdout)
        self.assertNotIn("df:", r.stderr)
        self.assertRegex(r.stdout, r"\d+%")               # a df line with a Use% column was printed

    def test_real_appliance_default_path_is_still_diagnosed(self):
        _, r = self._verify({})
        if not os.path.exists("/var/lib/hoss"):           # a missing real storage path is reported, not silently ignored
            self.assertIn("/var/lib/hoss", r.stderr)
        self.assertIn("storage usage", r.stdout)


PORTS = {"gitea": 9443, "argocd": 9444, "grafana": 9445, "prometheus": 9446, "loki": 9447}


@unittest.skipUnless(h.have("jq") and h.have("openssl"), "jq/openssl not installed: front tests NOT run")
class FrontTests(unittest.TestCase):
    """The authenticated TLS front: closed without inputs, fail closed on bad inputs, per-install credentials, deny-by-default routes."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.b = Bundle(self.tmp)
        self.b.preload_images()
        self.sec = os.path.join(self.b.state, "secrets")

    def cfg(self, **over):
        doc = {"schema": 1, "bind_address": "192.0.2.10", "ports": dict(PORTS), **over}
        with open(self.b.front_cfg, "w") as f:
            json.dump(doc, f)
        os.chmod(self.b.front_cfg, 0o600)

    def calls(self):
        return h.slurp(os.path.join(self.b.state, "calls"))

    def caddyfile(self):
        return h.slurp(os.path.join(self.sec, "monitoring.hoss-front-config.Caddyfile"))

    def test_no_config_means_nothing_listens_and_front_is_removed(self):
        r = self.b.run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("delete deployment hoss-front", self.calls())
        self.assertNotIn("15-front.yaml", self.calls())
        self.assertFalse(os.path.exists(os.path.join(self.sec, "monitoring.hoss-front-tls")))

    def test_valid_config_applies_front_with_per_install_tls_and_tokens(self):
        self.cfg()
        r = self.b.run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("15-front.yaml", self.calls())
        pt = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-auth.prometheus-token"))
        lt = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-auth.loki-token"))
        self.assertEqual((len(pt), len(lt)), (32, 32))
        self.assertNotEqual(pt, lt)
        for tok in (pt, lt):
            self.assertNotIn(tok, r.stdout + r.stderr)
            self.assertNotIn(tok, self.calls(), "tokens must not appear in any kubectl argument")
        # the public CA is published; the CA private key never leaves the Secret
        ca = h.slurp(os.path.join(self.b.front_pub, "ca.crt"))
        self.assertIn("BEGIN CERTIFICATE", ca)
        self.assertNotIn("PRIVATE KEY", ca)
        self.assertFalse(os.path.exists(os.path.join(self.b.front_pub, "ca.key")))
        leaf = os.path.join(self.tmp, "leaf.crt")
        with open(leaf, "w") as f:
            f.write(h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt")))
        v = subprocess.run(["openssl", "verify", "-x509_strict", "-purpose", "sslserver", "-CAfile", os.path.join(self.b.front_pub, "ca.crt"), leaf], capture_output=True, text=True)
        self.assertIn("OK", v.stdout, v.stderr)
        txt = subprocess.run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "subjectAltName"], capture_output=True, text=True).stdout
        self.assertIn("192.0.2.10", txt)
        cat = subprocess.run(["openssl", "x509", "-in", os.path.join(self.b.front_pub, "ca.crt"), "-noout", "-ext", "basicConstraints,keyUsage,subjectKeyIdentifier"], capture_output=True, text=True).stdout
        self.assertIn("critical", cat)
        self.assertIn("CA:TRUE", cat)
        self.assertIn("Certificate Sign", cat)
        self.assertIn("CRL Sign", cat)
        self.assertIn("Subject Key Identifier", cat)
        lt = subprocess.run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "keyUsage,extendedKeyUsage,subjectKeyIdentifier,authorityKeyIdentifier,basicConstraints"], capture_output=True, text=True).stdout
        for want in ("Digital Signature", "TLS Web Server Authentication", "Subject Key Identifier", "Authority Key Identifier", "CA:FALSE"):
            self.assertIn(want, lt)

        # OpenSSL versions differ in text layout (some print `keyid:` before the hex, some do not), so compare the values:
        # the leaf's Authority Key Identifier must equal the CA's Subject Key Identifier.
        def kid(text, label):
            m = re.search(label + r"\s*:\s*(?:keyid:)?\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){7,})", text)
            self.assertIsNotNone(m, f"no {label} value in: {text}")
            return m.group(1).replace(":", "").upper()
        self.assertEqual(kid(lt, "Authority Key Identifier"), kid(cat, "Subject Key Identifier"))
        self.assertNotEqual(kid(lt, "Subject Key Identifier"), kid(cat, "Subject Key Identifier"))

    def test_old_prototype_ca_without_ca_extensions_fails_closed_with_replacement_guidance(self):
        self.cfg()
        self.assertEqual(self.b.run().returncode, 0)
        d = os.path.join(self.tmp, "oldca")
        os.makedirs(d)
        with open(os.path.join(d, "o.cnf"), "w") as f:
            f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=old\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-config", "o.cnf", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2"], check=True, capture_output=True, cwd=d)
        for ext, src in (("tls.crt", "ca.crt"), ("tls.key", "ca.key")):
            with open(os.path.join(d, src)) as s, open(os.path.join(self.sec, f"monitoring.hoss-front-ca.{ext}"), "w") as t:
                t.write(s.read())
        r = self.b.run()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REFUSED: front:", r.stderr)
        self.assertIn("old prototype CA", r.stderr)
        self.assertIn("delete secret hoss-front-ca hoss-front-tls", r.stderr)

    def test_caddyfile_is_tls_bound_deny_by_default_and_has_no_mutation_routes(self):
        self.cfg()
        self.assertEqual(self.b.run().returncode, 0)
        c = self.caddyfile()
        for name, port in PORTS.items():
            self.assertIn(f"https://:{port} {{", c, name)
        self.assertEqual(c.count("bind 192.0.2.10"), 5)
        self.assertEqual(c.count("tls /etc/hoss-front-tls/tls.crt"), 5)
        self.assertNotIn("http://", c)
        self.assertIn("auto_https off", c)
        self.assertIn("admin off", c)
        pt = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-auth.prometheus-token"))
        lt = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-auth.loki-token"))
        self.assertIn(f'@authed header Authorization "Bearer {pt}"', c)
        self.assertIn(f'@authed header Authorization "Bearer {lt}"', c)
        self.assertEqual(c.count('respond "unauthorized" 401'), 2)   # Prometheus and Loki: no token, no access
        self.assertEqual(c.count('respond "forbidden" 403'), 2)      # authed but not on the allowlist
        self.assertIn("header_up -Authorization", c)                 # the front's credential is not forwarded to the backend
        for forbidden in ("/-/reload", "/-/quit", "/api/v1/admin", "/loki/api/v1/delete", "enable-lifecycle"):
            self.assertNotIn(forbidden, c)
        self.assertEqual(c.count('header Strict-Transport-Security "max-age=31536000"'), 5)   # HSTS on every listener
        self.assertIn("servers {\n    protocols h1 h2\n  }", c)   # HTTP/3 (quic-go CVEs) disabled
        self.assertIn("path /api/v1/write /api/v1/query", c)
        self.assertIn("/loki/api/v1/push", c)
        self.assertIn("reverse_proxy gitea-http.gitea.svc.cluster.local:3000", c)   # UIs keep their own per-install login

    def test_advertised_urls_come_from_the_validated_profile_and_are_https(self):
        self.cfg()
        self.assertEqual(self.b.run().returncode, 0)
        calls = h.slurp(os.path.join(self.b.state, "calls"))
        self.assertIn(f"GITEA__server__ROOT_URL=https://192.0.2.10:{PORTS['gitea']}/", calls)
        self.assertIn(f"GF_SERVER_ROOT_URL=https://192.0.2.10:{PORTS['grafana']}/", calls)
        self.assertNotIn("http://192.0.2.10", calls)

    def test_tokens_and_certificate_are_created_once_and_stable_across_reboots(self):
        self.cfg()
        self.assertEqual(self.b.run().returncode, 0)
        pt = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-auth.prometheus-token"))
        crt = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt"))
        self.assertEqual(self.b.run().returncode, 0)
        self.assertEqual(h.slurp(os.path.join(self.sec, "monitoring.hoss-front-auth.prometheus-token")), pt)
        self.assertEqual(h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt")), crt)

    def test_changed_bind_address_reissues_the_certificate(self):
        self.cfg()
        self.assertEqual(self.b.run().returncode, 0)
        crt = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt"))
        self.cfg(bind_address="192.0.2.77")
        self.assertEqual(self.b.run().returncode, 0)
        self.assertNotEqual(h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt")), crt)
        self.assertIn("bind 192.0.2.77", self.caddyfile())

    def test_leaf_is_reissued_when_only_the_ca_secret_was_lost(self):   # thread 5010717328
        self.cfg()
        self.assertEqual(self.b.run().returncode, 0)
        old = h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt"))
        for f in os.listdir(self.sec):
            if f.startswith("monitoring.hoss-front-ca"):
                os.unlink(os.path.join(self.sec, f))
        self.assertEqual(self.b.run().returncode, 0)
        self.assertNotEqual(h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt")), old)
        leaf = os.path.join(self.tmp, "leaf2.crt")
        with open(leaf, "w") as f:
            f.write(h.slurp(os.path.join(self.sec, "monitoring.hoss-front-tls.tls.crt")))
        v = subprocess.run(["openssl", "verify", "-x509_strict", "-purpose", "sslserver", "-CAfile", os.path.join(self.b.front_pub, "ca.crt"), leaf], capture_output=True, text=True)
        self.assertIn("OK", v.stdout, v.stderr)

    def test_invalid_inputs_fail_closed_and_remove_the_front(self):
        bad = [dict(bind_address="not-an-address"), dict(bind_address="300.1.1.1"), dict(bind_address="1.2.3.4; evil"),
               dict(ports={**PORTS, "loki": PORTS["prometheus"]}),            # duplicate port
               dict(ports={**PORTS, "loki": 80}),                             # privileged port
               dict(ports={**PORTS, "loki": "9447"}),                         # wrong type
               dict(ports={k: v for k, v in PORTS.items() if k != "loki"}),   # missing endpoint
               dict(ports={**PORTS, "extra": 9999})]                          # unknown endpoint
        for over in bad:
            self.cfg(**over)
            r = self.b.run()
            self.assertNotEqual(r.returncode, 0, over)
            self.assertIn("REFUSED: front:", r.stderr, over)
            self.assertIn("delete deployment hoss-front", self.calls(), over)
        self.assertNotIn("15-front.yaml", self.calls())

    def test_group_writable_config_is_refused(self):
        self.cfg()
        os.chmod(self.b.front_cfg, 0o660)
        r = self.b.run()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not group/world-writable", r.stderr)

    def test_symlinked_config_is_refused(self):
        self.cfg()
        link = os.path.join(self.tmp, "link.json")
        os.symlink(self.b.front_cfg, link)
        r = self.b.run({"HOSS_FRONT_CONFIG": link})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a regular file", r.stderr)

    def test_front_manifest_must_be_covered_by_checksums(self):
        self.cfg()
        os.unlink(os.path.join(self.b.apps, "manifests", "15-front.yaml"))
        r = self.b.run()
        self.assertNotEqual(r.returncode, 0)


class FrontPackagingTests(unittest.TestCase):
    """Pure (no cluster) checks of the inventory contract and the shipped Deployment template."""

    def test_front_image_is_pinned_in_the_inventory(self):
        inv = h.inv_doc()
        im = {i["name"]: i for i in inv["images"]}[inv["front"]["image"]]
        self.assertRegex(im["digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertNotIn(im["ref"].rsplit(":", 1)[1], ("latest", "stable"))

    def test_backend_services_are_still_internal_and_every_endpoint_has_an_explicit_auth_mode(self):
        inv = h.inv_doc()
        self.assertTrue(all(s["internal_only"] for s in inv["services"]))
        for n, e in inv["front"]["endpoints"].items():
            self.assertIn(e["auth"], ("backend", "bearer"), n)
        for n in ("prometheus", "loki"):
            self.assertEqual(inv["front"]["endpoints"][n]["auth"], "bearer")   # no login of their own => token required

    def test_inventory_refuses_unsafe_front_definitions(self):
        from hossapps import inventory
        from hossapps.errors import AppsError
        cases = [lambda d: d["front"]["endpoints"]["loki"].update(paths=["/loki/api/v1/delete"]),
                 lambda d: d["front"]["endpoints"]["prometheus"].update(paths=["/-/reload"]),
                 lambda d: d["front"]["endpoints"]["prometheus"].update(paths=["/api/v1/admin/tsdb/delete_series"]),
                 lambda d: d["front"]["endpoints"]["loki"].update(paths=[]),                                  # bearer without allowlist
                 lambda d: d["front"]["endpoints"]["loki"].update(paths=["/../etc"]),
                 lambda d: d["front"]["endpoints"]["loki"].update(upstream="evil.example.com:3100"),          # not cluster-internal
                 lambda d: d["front"]["endpoints"]["loki"].update(auth="none"),
                 lambda d: d["front"].update(image="nope"),
                 lambda d: d["front"]["endpoints"].pop("gitea")]
        for i, fn in enumerate(cases):
            with self.assertRaises(AppsError, msg=f"case {i}"):
                inventory.validate(h.mutated(fn))

    def test_front_manifest_is_hostnetwork_without_service_and_hardened(self):
        import yaml
        docs = [d for d in yaml.safe_load_all(h.slurp(os.path.join(h.APPS, "manifests", "15-front.yaml"))) if d]
        self.assertEqual([d["kind"] for d in docs], ["Deployment"])     # no Service: the raw-backend ClusterIP invariant is untouched
        spec = docs[0]["spec"]["template"]["spec"]
        c = spec["containers"][0]
        self.assertTrue(spec["hostNetwork"])
        self.assertEqual(spec["dnsPolicy"], "ClusterFirstWithHostNet")
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])
        # Observed in CI with the pinned image: drop-ALL alone cannot exec; drop-ALL + only NET_BIND_SERVICE with
        # no-new-privileges retained works. Manifest-text check only; it cannot prove the image starts.
        sc = c["securityContext"]
        self.assertEqual(sc["capabilities"]["add"], ["NET_BIND_SERVICE"])
        self.assertIs(sc["allowPrivilegeEscalation"], False)
        self.assertFalse(sc["privileged"])
        self.assertTrue(sc["runAsNonRoot"])
        self.assertTrue(spec["securityContext"]["runAsNonRoot"])
        self.assertNotEqual(spec["securityContext"]["runAsUser"], 0)
        self.assertEqual(docs[0]["spec"]["strategy"]["type"], "Recreate")
        self.assertEqual({v["secret"]["secretName"] for v in spec["volumes"] if "secret" in v}, {"hoss-front-config", "hoss-front-tls"})
        self.assertNotIn("hostPort", h.slurp(os.path.join(h.APPS, "manifests", "15-front.yaml")))

    def test_bundle_front_manifest_carries_the_pinned_image_and_pin_fingerprint(self):
        from hossapps import bundle, inventory
        inv = inventory.load()
        text = bundle.front_manifest_text(inv)
        self.assertNotIn("__FRONT", text)
        self.assertIn("docker.io/library/caddy:2.10.2-alpine", text)
        t2 = bundle.front_manifest_text(h.mutated(lambda d: [i.update(digest="sha256:" + "1" * 64) for i in d["images"] if i["name"] == "caddy"]) | {"_dir": inv["_dir"]})
        self.assertNotEqual(text, t2, "a digest-only repin must change the pod template so the front rolls")


@unittest.skipUnless(h.have("jq") and h.have("curl") and h.have("openssl") and h.have("timeout"), "jq/curl/openssl/timeout missing: front readiness tests NOT run")
class FrontReadinessTests(unittest.TestCase):
    """Overall READY with a front profile requires the real TLS front (verified CA, 401/403/2xx behaviour); absent profile stays closed.
    Local loopback TLS servers stand in for Caddy: this proves the health logic, not real Caddy/k3s behaviour."""
    TOKEN = "T" * 32

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pki("ca1")

    def pki(self, tag):
        d = os.path.join(self.tmp, tag)
        os.makedirs(d)
        run = lambda *a: subprocess.run(a, check=True, capture_output=True, cwd=d)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-subj", "/CN=test-ca")
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=front")
        with open(os.path.join(d, "ext"), "w") as f:
            f.write("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        run("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.crt", "-days", "2", "-extfile", "ext")
        return d

    def serve(self, pkidir, authed_status=200, anonymous_ok=False):
        import ssl
        tok = self.TOKEN

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(s):
                if s.headers.get("Authorization") != f"Bearer {tok}":
                    code = 200 if anonymous_ok else 401
                elif s.path.startswith("/-/"):
                    code = 403
                else:
                    code = authed_status
                s.send_response(code)
                s.end_headers()

            def log_message(s, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(pkidir, "leaf.crt"), os.path.join(pkidir, "leaf.key"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def health(self, ports=None, ca="ca1", with_config=True):
        apps = os.path.join(self.tmp, "apps")
        os.makedirs(apps, exist_ok=True)
        with open(os.path.join(apps, "inventory.json"), "w") as f:
            json.dump({"services": []}, f)
        k3s = os.path.join(self.tmp, "k3s")
        with open(k3s, "w") as f:   # stub: Secret read returns the base64 token
            f.write('#!/bin/bash\nprintf %%s %s | base64 -w0\n' % self.TOKEN)
        os.chmod(k3s, 0o755)
        cfg = os.path.join(self.tmp, "apps-front.json")
        if with_config:
            with open(cfg, "w") as f:
                json.dump({"bind_address": "127.0.0.1", "ports": ports}, f)
        pub = os.path.join(self.tmp, "pub")
        os.makedirs(pub, exist_ok=True)
        shutil.copy(os.path.join(self.tmp, ca, "ca.crt"), os.path.join(pub, "ca.crt"))
        return subprocess.run(["bash", os.path.join(SCRIPTS, "hoss-apps-health.sh")], capture_output=True, text=True, timeout=60,
                              env={**os.environ, "HOSS_APPS_DIR": apps, "HOSS_K3S": k3s, "HOSS_FRONT_CONFIG": cfg, "HOSS_FRONT_PUBLIC_DIR": pub})

    def all_ports(self, **kw):
        d = os.path.join(self.tmp, "ca1")
        return {n: self.serve(d, **kw) for n in ("gitea", "argocd", "grafana", "prometheus", "loki")}

    def test_healthy_front_is_ready(self):
        r = self.health(self.all_ports())
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.count("READY front "), 5, r.stdout)
        self.assertNotIn(self.TOKEN, r.stdout + r.stderr)

    def test_absent_profile_is_intentionally_closed_and_ready_without_probing(self):
        r = self.health(with_config=False)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("front", r.stdout)

    def test_dead_front_port_is_not_ready(self):
        ports = self.all_ports()
        s = socket_free_port()
        ports["loki"] = s
        r = self.health(ports)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("NOT-READY front loki", r.stdout)

    def test_front_with_untrusted_ca_is_not_ready(self):
        other = self.pki("ca2")
        ports = {n: self.serve(other) for n in ("gitea", "argocd", "grafana", "prometheus", "loki")}
        r = self.health(ports)   # published CA is ca1, servers present ca2-issued certificates
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(r.stdout.count("NOT-READY front "), 5, r.stdout)

    def test_unready_backend_behind_the_front_is_not_ready(self):
        r = self.health(self.all_ports(authed_status=502))   # front up, authorized route fails
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("NOT-READY front prometheus authorized route got 502", r.stdout)

    def test_anonymous_access_that_is_not_refused_is_not_ready(self):
        r = self.health(self.all_ports(anonymous_ok=True))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("anonymous request got 200, want 401", r.stdout)


def socket_free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
