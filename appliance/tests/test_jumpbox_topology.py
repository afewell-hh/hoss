"""#83 topology slice 1 (UNINSTALLED): posture of host/topology.yaml + host/backend.yaml.tmpl and ordering/failure behaviour of
host/hoss-topology against a fake kubectl (state in files). Fixture-level only: NOT k3s, NOT Flatcar, NOT installed (written unrun by the agent)."""
import os
import shutil
import subprocess
import tempfile
import unittest

import yaml

from helpers import ROOT

HOST = os.path.join(ROOT, "jumpbox", "host")
TOPO = os.path.join(HOST, "hoss-topology")


def load(path, **sub):
    t = open(path).read()
    for k, v in sub.items():
        t = t.replace(k, v)
    return [d for d in yaml.safe_load_all(t) if d]


class Posture(unittest.TestCase):
    def setUp(self):
        self.base = load(os.path.join(HOST, "topology.yaml"), __API_IP__="10.0.0.5")
        self.be = load(os.path.join(HOST, "backend.yaml.tmpl"), **{"@NAME@": "alice", "@UID@": "20001", "@GEN@": "gen0123456789"})

    def kind(self, docs, k):
        return [d for d in docs if d["kind"] == k]

    def test_front_rbac_is_secret_get_list_in_own_namespace_only(self):
        r = self.kind(self.base, "Role")
        self.assertEqual([(x["metadata"]["namespace"], x["rules"]) for x in r],
                         [("hoss-front", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}])])
        self.assertEqual(self.kind(self.base, "ClusterRoleBinding"), [])

    def test_front_is_fail_closed_and_bounded(self):
        d = self.kind(self.base, "Deployment")[0]
        self.assertEqual(d["spec"]["replicas"], 0)
        c = d["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(c["resources"]["requests"]["cpu"], "100m"); self.assertEqual(c["resources"]["requests"]["memory"], "128Mi")
        self.assertEqual(c["resources"]["limits"]["cpu"], "500m"); self.assertEqual(c["resources"]["limits"]["memory"], "256Mi")
        self.assertEqual(set(c["securityContext"]["capabilities"]["add"]), {"CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "KILL"})
        p = d["spec"]["template"]["spec"]
        for k in ("hostPID", "shareProcessNamespace", "automountServiceAccountToken"):
            self.assertIs(p[k], False)

    def test_backend_pod_isolation(self):
        pod = self.kind(self.be, "Pod")[0]
        s = pod["spec"]
        for k in ("automountServiceAccountToken", "hostPID", "hostNetwork", "hostIPC", "shareProcessNamespace"):
            self.assertIs(s[k], False)
        c = s["containers"][0]
        self.assertEqual(set(c["securityContext"]["capabilities"]["add"]), {"CHOWN", "SETUID", "SETGID", "SYS_CHROOT"})   # no operator CAP_KILL
        self.assertIs(c["securityContext"]["privileged"], False)
        self.assertIs(c["securityContext"]["readOnlyRootFilesystem"], True)
        self.assertEqual(c["resources"]["requests"]["cpu"], "100m"); self.assertEqual(c["resources"]["requests"]["memory"], "128Mi")
        self.assertEqual(c["resources"]["limits"]["cpu"], "250m"); self.assertEqual(c["resources"]["limits"]["memory"], "384Mi")
        vols = {v["name"]: v for v in s["volumes"]}
        self.assertEqual(set(vols), {"home", "cred"})
        self.assertFalse([v for v in s["volumes"] if "emptyDir" in v or "hostPath" in v])    # no shared/ephemeral writable bypass
        self.assertEqual(vols["cred"]["secret"]["defaultMode"], 0o400)
        mounts = {m["mountPath"]: m for m in c["volumeMounts"]}
        self.assertEqual(mounts["/tmp"]["name"], "home")                                     # /tmp lives inside the same bounded slot
        self.assertEqual(vols["home"]["persistentVolumeClaim"]["claimName"], "hjb-home-20001")
        self.assertTrue(mounts["/run/hoss/cred"]["readOnly"])

    def test_backend_storage_is_static_local_pv_of_its_own_slot(self):
        pv = self.kind(self.be, "PersistentVolume")[0]["spec"]
        self.assertEqual(pv["local"]["path"], "/var/lib/hoss/jumpbox-home/mnt/alice.20001")
        self.assertNotIn("hostPath", pv)

    def test_front_cannot_read_backend_credentials(self):
        # credentials live in ns hoss-backend; the front Role is namespaced to hoss-front
        self.assertEqual({d["metadata"]["namespace"] for d in self.kind(self.be, "Pod") + self.kind(self.be, "PersistentVolumeClaim")}, {"hoss-backend"})
        self.assertNotIn("hoss-backend", [r["metadata"]["namespace"] for r in self.kind(self.base, "Role")])

    def test_backend_ingress_only_from_front(self):
        np = [d for d in self.kind(self.base, "NetworkPolicy") if d["metadata"]["name"] == "hoss-backend"][0]["spec"]
        self.assertEqual(np["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "hoss-front")
        self.assertEqual(np["ingress"][0]["ports"], [{"protocol": "TCP", "port": 2200}])

    def test_old_single_pod_manifests_untouched(self):
        self.assertTrue(os.path.exists(os.path.join(HOST, "manifests.yaml")))
        self.assertNotIn("topology", open(os.path.join(ROOT, "installer", "hoss-install.sh")).read())


FAKE = r'''#!/bin/bash
# fake kubectl: state under $FAKE. objects: pods/<ns>/<name>, secrets/<ns>/<name>, other/<kind>/<name>
[ "$1" = kubectl ] && shift
S=$FAKE; echo "$*" >> "$S/calls"
sel_ns() { :; }
verb=$1; shift
case "$verb" in
  create) echo "SECRET $5 $3"; exit 0;;   # create secret generic NAME -n NS ...
  label) cat "$3"; exit 0;;
  apply)
    f=$2; [ -e "$S/fail_apply" ] && exit 1
    case "$(head -n1 "$f")" in SECRET*) read -r _ ns nm < <(head -n1 "$f"); mkdir -p "$S/secrets/$ns"; echo x > "$S/secrets/$ns/$nm"; exit 0;; esac
    awk '/^kind:/{k=$2} /^metadata:/{m=1} m&&/^  name:/{n=$2} m&&/^  namespace:/{ns=$2} /^spec:/{m=0} /^---/{if(k=="Pod")print ns, n; k="";m=0;n="";ns=""} END{if(k=="Pod")print ns, n}' "$f" \
      | while read -r ns nm; do
          mkdir -p "$S/pods/$ns"; touch "$S/pods/$ns/$nm"
          uid=$(grep -m1 'hoss.dev/uid:' "$f" | tr -d '" ' | cut -d: -f2); gen=$(grep -m1 'hoss.dev/generation:' "$f" | tr -d '" ' | cut -d: -f2)
          echo "$uid $gen" > "$S/pods/$ns/$nm.meta"
        done
    exit 0;;
  delete)
    kind=$1; shift; ns=""; name=""; sel=""
    while [ $# -gt 0 ]; do case "$1" in -n) ns=$2; shift;; -l) sel=$2; shift;; --ignore-not-found) ;; *) name=$1;; esac; shift; done
    [ -e "$S/fail_delete_$kind" ] && exit 1
    case "$kind" in
      pod) [ -e "$S/stuck_pods" ] && [ "$ns" = hoss-backend ] && exit 0; rm -f "$S/pods/$ns"/* ;;
      secret) if [ -n "$sel" ]; then rm -f "$S/secrets/$ns"/*; else rm -f "$S/secrets/$ns/$name"; fi;;
      *) echo "$kind $name" >> "$S/deleted_other";;
    esac; exit 0;;
  get)
    kind=$1; shift; ns=""; name=""; sel=""; jp=""
    while [ $# -gt 0 ]; do case "$1" in -n) ns=$2; shift;; -l) sel=$2; shift;; -o) jp=$2; shift;; *) name=$1;; esac; shift; done
    case "$kind" in
      pods) [ -e "$S/fail_get" ] && exit 1
            for p in "$S/pods/$ns"/*; do [ -e "$p" ] || continue; case "$p" in *.meta) continue;; esac
              case "$sel" in hoss.dev/uid=*) [ -e "$p.meta" ] && [ "$(cut -d' ' -f1 "$p.meta")" = "${sel#*=}" ] || continue;; esac
              case "$jp" in name) echo "pod/$(basename "$p")";; *) [ -e "$p.meta" ] && cut -d' ' -f2 "$p.meta";; esac; done; exit 0;;
      secrets) for p in "$S/secrets/$ns"/*; do [ -e "$p" ] && echo "secret/$(basename "$p")"; done; exit 0;;
      pod) [ -e "$S/pods/$ns/$name" ] && [ ! -e "$S/notready" ] && echo true; exit 0;;
    esac;;
esac
exit 0
'''


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen"), "bash and ssh-keygen required")
class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-topo-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fake, self.state = os.path.join(self.t, "fake"), os.path.join(self.t, "state")
        os.makedirs(self.fake)
        self.k = os.path.join(self.t, "kubectl")
        open(self.k, "w").write(FAKE); os.chmod(self.k, 0o755)
        for n in ("token", "ca", "ak"):
            open(os.path.join(self.t, n), "w").write(n + "\n")

    def run_topo(self, body, **env):
        e = dict(os.environ, FAKE=self.fake, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=HOST, HOSS_TOPO_SOURCE_ONLY="1",
                 HOSS_TOPO_WAIT="2", HOSS_TOPO_READY_WAIT="2")
        e.update(env)
        script = f'kc() {{ "{self.k}" "$@"; }}\nsource "{TOPO}"\n' + body
        return subprocess.run(["bash", "-c", script], env=e, capture_output=True, text=True, timeout=120)

    def add(self, n, uid):
        t = self.t
        return f'topo_add {n} {uid} {t}/token {t}/ca {t}/ak\n'

    def pods(self, ns="hoss-backend"):
        d = os.path.join(self.fake, "pods", ns)
        return sorted(f for f in os.listdir(d) if not f.endswith(".meta")) if os.path.isdir(d) else []

    def routes(self):
        d = os.path.join(self.fake, "secrets", "hoss-front")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def test_add_publishes_route_last_and_keys_are_private(self):
        r = self.run_topo(self.add("alice", 20001))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-alice-20001"])
        self.assertEqual(self.routes(), ["front-20001"])
        for f in ("relay", "hostkey"):
            self.assertEqual(oct(os.stat(os.path.join(self.state, "ident", "alice", f)).st_mode & 0o777), "0o600")

    def test_remove_recycles_all_backends_and_republishes_only_remaining(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-20002"])
        calls = open(os.path.join(self.fake, "calls")).read()
        self.assertIn("delete pod -n hoss-backend -l app=hoss-backend", calls)
        self.assertIn("delete pod -n hoss-front -l app=hoss-front", calls)

    def test_incomplete_teardown_fails_closed_without_republishing(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        open(os.path.join(self.fake, "stuck_pods"), "w").close()      # backend pods never terminate
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.routes(), [])                           # all routes withdrawn, none republished
        self.assertTrue(os.path.isdir(os.path.join(self.state, "ident", "bob")))
        self.assertFalse(os.path.exists(os.path.join(self.fake, "deleted_other")))   # no identity cleanup after failed teardown

    def test_api_errors_propagate(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        open(os.path.join(self.fake, "fail_get"), "w").close()
        self.assertNotEqual(self.run_topo("topo_teardown_all\n").returncode, 0)
        os.unlink(os.path.join(self.fake, "fail_get"))
        open(os.path.join(self.fake, "fail_delete_secret"), "w").close()
        self.assertNotEqual(self.run_topo("topo_teardown_all\n").returncode, 0)

    def test_replacement_refused_while_old_generation_pod_exists(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        r = self.run_topo(self.add("alice2", 20001))     # same uid still has a pod
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("still has a pod", r.stderr)

    def test_capacity_eight_identities(self):
        body = "".join(self.add(f"u{i}", 20001 + i) for i in range(8))
        self.assertEqual(self.run_topo(body).returncode, 0)
        r = self.run_topo(self.add("ninth", 20100))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("capacity", r.stderr)

    def test_invalid_identity_and_inputs_refused(self):
        for n, u in (("Alice", 20001), ("alice-", 20001), ("alice", 20000), ("alice", "x")):
            self.assertNotEqual(self.run_topo(self.add(n, u)).returncode, 0, (n, u))
        self.assertEqual(self.pods(), [])


if __name__ == "__main__":
    unittest.main()
