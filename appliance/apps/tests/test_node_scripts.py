"""Exercises hoss-apps-install.sh / hoss-apps-health.sh against a stub k3s and loopback HTTP servers.

These prove the scripts' refusal, idempotence, credential-handling and readiness logic. They are NOT runtime proof:
actual k3s/containerd behaviour is accepted only from the egress-disabled appliance run (see docs/appliance/APPS.md).
"""
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest

import helpers as h

SCRIPTS = os.path.join(h.APPS, "scripts")
STUB = r'''#!/bin/bash
# stub k3s: state in $STUB_STATE
S=$STUB_STATE; mkdir -p "$S/secrets" "$S/images"
echo "$*" >> "$S/calls"
case "$1" in
 kubectl) shift
  case "$1" in
   get)
     case "$2" in
      --raw) exit 0;;
      nodes) echo True; exit 0;;
      service) ns=$4; for f in "$S"/svc/"$ns".*; do [ -e "$f" ] && echo "$(basename "$f" | cut -d. -f2-) $(cat "$f")"; done; exit 0;;
     esac;;
   -n)
     ns=$2; shift 2
     case "$1" in
      delete) [ "$2" = service ] && rm -f "$S/svc/$ns.$3"; exit 0;;
      get) [ -e "$S/secrets/$ns.$3" ] && exit 0 || exit 1;;
      create) name=$4; shift 4
        for a in "$@"; do case "$a" in --from-file=*) kv=${a#--from-file=}; k=${kv%%=*}; cat "${kv#*=}" > "$S/secrets/$ns.$name.$k";; esac; done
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
        self.w("inventory.json", json.dumps({"schema": 1, "static_manifests": ["manifests/00-namespaces.yaml"], "services": svcs, "images": images}).encode())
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
               "HOSS_API_WAIT_SECONDS": "5", "HOSS_READY_WAIT_SECONDS": "1", "KUBECONFIG": "/nonexistent", **(extra_env or {})}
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
