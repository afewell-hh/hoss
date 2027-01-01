"""#83 topology slice 1 (UNINSTALLED): posture of host/topology.yaml + host/backend.yaml.tmpl and ordering/failure behaviour of
host/hoss-topology against a fake kubectl (state in files). Fixture-level only: NOT k3s, NOT Flatcar, NOT installed (written unrun by the agent)."""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import yaml

from helpers import ROOT

sys.path.insert(0, os.path.join(ROOT, "jumpbox", "image"))
import hoss_front_stage as S  # noqa: E402  (the REAL consumer of the bundle this producer writes)

HOST = os.path.join(ROOT, "jumpbox", "host")
TOPO = os.path.join(HOST, "hoss-topology")
AK = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexampleexampleexample alice@x\n"


def load(path, **sub):
    t = open(path).read()
    for k, v in sub.items():
        t = t.replace(k, v)
    return [d for d in yaml.safe_load_all(t) if d]


STAGE_FN, COMPOSE_FN = "stage_per_identity_layout", "compose_per_identity_node_config"
ALLOWED_STAGE_CALL = re.compile(r'^\s*stage_per_identity_layout "\$1" "\$2" "\$PIC_LAYOUT"\s*$')


def containment_problems(inst):
    """Strict containment of the inert private composition. Comment-only lines are ignored; everything else is code.
    Required: exactly ONE use of stage_per_identity_layout outside its own definition, located inside the body of the composer's
    definition and of the exact expected form; NO invocation of the composer anywhere (inside or outside the definitions)."""
    lines = inst.splitlines()

    def block(name):
        start = next((i for i, l in enumerate(lines) if l.startswith(name + "() {")), None)
        if start is None:
            return None
        end = next((i for i in range(start + 1, len(lines)) if lines[i] == "}"), None)
        return (start, end) if end is not None else None
    stage, comp = block(STAGE_FN), block(COMPOSE_FN)
    problems = []
    if stage is None:
        problems.append("stage definition missing")
    if comp is None:
        problems.append("composer definition missing")
    if problems:
        return problems
    code = [(i, l) for i, l in enumerate(lines) if not l.lstrip().startswith("#")]
    uses = [(i, l) for i, l in code if STAGE_FN in l and i != stage[0]]
    if len(uses) != 1:
        problems.append(f"expected exactly one staging use, found {len(uses)}")
    for i, l in uses:
        if not (comp[0] < i < comp[1]):
            problems.append("staging use outside the composer definition")
        if not ALLOWED_STAGE_CALL.match(l):
            problems.append("staging use is not the expected call form")
    for i, l in code:
        if COMPOSE_FN in l and i != comp[0]:
            problems.append("composer is invoked or referenced")
    return problems


class ComposerContainment(unittest.TestCase):
    """The containment check accepts the real installer and rejects moved/extra staging calls and any composer activation."""

    def setUp(self):
        self.inst = open(os.path.join(ROOT, "installer/hoss-install.sh")).read()
        self.call = 'stage_per_identity_layout "$1" "$2" "$PIC_LAYOUT"\n'

    def test_real_installer_is_contained(self):
        self.assertIn(self.call, self.inst)
        self.assertEqual(containment_problems(self.inst), [])

    def test_extra_staging_call_rejected(self):
        self.assertNotEqual(containment_problems(self.inst + '\nstage_per_identity_layout a b c\n'), [])
        extra = self.inst.replace(self.call, self.call + "  " + self.call, 1)
        self.assertNotEqual(containment_problems(extra), [])

    def test_moved_staging_call_rejected(self):
        moved = self.inst.replace("  " + self.call, "", 1) + "\n" + self.call
        self.assertNotEqual(containment_problems(moved), [])
        before = self.inst.replace("  " + self.call, "", 1).replace("PIC_OUT=\"\"; PIC_LAYOUT", self.call + 'PIC_OUT=""; PIC_LAYOUT', 1)
        self.assertNotEqual(containment_problems(before), [])

    def test_missing_or_altered_staging_call_rejected(self):
        self.assertNotEqual(containment_problems(self.inst.replace("  " + self.call, "", 1)), [])
        self.assertNotEqual(containment_problems(self.inst.replace(self.call, 'stage_per_identity_layout "$1" "$2" /tmp/x\n', 1)), [])

    def test_composer_activation_rejected(self):
        self.assertNotEqual(containment_problems(self.inst + "\ncompose_per_identity_node_config a b c d e f g h i j k\n"), [])
        inner = self.inst.replace(self.call, self.call + "  compose_per_identity_node_config\n", 1)
        self.assertNotEqual(containment_problems(inner), [])
        wrapped = self.inst + "\nif true; then compose_per_identity_node_config; fi\n"
        self.assertNotEqual(containment_problems(wrapped), [])

    def test_comments_do_not_count(self):
        self.assertEqual(containment_problems(self.inst + "\n# compose_per_identity_node_config x; stage_per_identity_layout y\n"), [])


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
        self.assertEqual(set(vols), {"home", "cred", "etc"})
        self.assertFalse([v for v in s["volumes"] if "hostPath" in v])
        # the ONLY emptyDir is the pod-private, bounded, in-memory root-owned etc volume (never operator-writable, never shared)
        self.assertEqual([v["name"] for v in s["volumes"] if "emptyDir" in v], ["etc"])
        self.assertEqual(vols["etc"]["emptyDir"], {"medium": "Memory", "sizeLimit": "4Mi"})
        self.assertEqual({m["name"]: m for m in c["volumeMounts"]}["etc"]["mountPath"], "/run/hoss/etc")
        self.assertNotIn("readOnly", {m["name"]: m for m in c["volumeMounts"]}["etc"])
        self.assertEqual({e["name"]: e["value"] for e in c["env"]}, {"HOSS_UID": "20001", "HOSS_GEN": "gen0123456789"})
        self.assertEqual(vols["cred"]["secret"]["defaultMode"], 0o400)
        mounts = {m["mountPath"]: m for m in c["volumeMounts"]}
        self.assertEqual(mounts["/tmp"]["name"], "home")                                     # /tmp lives inside the same bounded slot
        self.assertEqual(vols["home"]["persistentVolumeClaim"]["claimName"], "hjb-home-20001")
        self.assertTrue(mounts["/run/hoss/cred"]["readOnly"])

    def test_front_and_backend_ready_require_the_named_ssh_listener(self):
        front = self.kind(self.base, "Deployment")[0]["spec"]["template"]["spec"]["containers"][0]
        backend = self.kind(self.be, "Pod")[0]["spec"]["containers"][0]
        for container in (front, backend):
            with self.subTest(container=container["name"]):
                probe = container["readinessProbe"]
                self.assertEqual(probe["tcpSocket"], {"port": "ssh"})
                self.assertNotIn("exec", probe)
                ports = {p["name"]: p for p in container["ports"]}
                self.assertEqual(ports[probe["tcpSocket"]["port"]]["containerPort"], 2200)
                self.assertEqual(ports["ssh"]["protocol"], "TCP")
                self.assertGreater(probe["timeoutSeconds"], 0)
                self.assertLessEqual(probe["timeoutSeconds"], probe["periodSeconds"])
                self.assertLess(probe["periodSeconds"] * probe["failureThreshold"], 120)
                self.assertNotIn("livenessProbe", container)  # readiness must not restart a backend during initialization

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

    def test_front_mounts_the_one_bundle_secret_read_only_at_the_consumer_path(self):
        d = self.kind(self.base, "Deployment")[0]
        self.assertEqual(d["spec"]["replicas"], 0)                                      # still uninstalled/disabled
        p = d["spec"]["template"]["spec"]
        vol = [v for v in p["volumes"] if v["name"] == "bundle"][0]["secret"]
        self.assertEqual((vol["secretName"], vol["defaultMode"], vol["items"]), ("front-bundle", 0o400, [{"key": "bundle.json", "path": "bundle.json"}]))
        m = [x for x in p["containers"][0]["volumeMounts"] if x["name"] == "bundle"][0]
        self.assertEqual((m["mountPath"], m["readOnly"]), (S.BUNDLE_DIR, True))
        self.assertEqual(S.BUNDLE_FILE, S.BUNDLE_DIR + "/bundle.json")

    def test_old_single_pod_manifests_untouched(self):
        self.assertTrue(os.path.exists(os.path.join(HOST, "manifests.yaml")))
        # topology stays UNINSTALLED: no installer/payload/host-agent integration of its assets or command
        txt = open(os.path.join(ROOT, "jumpbox/host/hoss-jumpbox")).read()          # legacy host agent: untouched, no topology references
        for needle in ("hoss-topology", "backend.yaml.tmpl", "topology.yaml"):
            self.assertNotIn(needle, txt, needle)
        # installer: the inert staging function may NAME the assets inside its definition, but nothing may call it or install anything
        inst = open(os.path.join(ROOT, "installer/hoss-install.sh")).read()
        self.assertEqual(containment_problems(inst), [])
        end = inst.index("\n}\n", inst.index("stage_per_identity_layout() {")) + 3
        outside = inst[:inst.index("SJB_NAMES=(")] + inst[end:]                    # everything except the inert definition block
        for needle in ("hoss-topology", "backend.yaml.tmpl", "topology.yaml", "SJB_", "sjb_refuse"):
            self.assertNotIn(needle, outside, needle)
        # ...and the DEFAULT assembled output (actual live Ignition for default params) carries no topology/jumpbox payload
        import copy
        import json
        from urllib.parse import unquote_to_bytes
        from hossfab import payload
        trust = payload.trust_bytes([("k3s-binary", "hoss/artifacts/k3s", "0" * 64)], {"state_min_gib": 40})
        ign = json.loads(payload.live_ignition(trust))
        self.assertEqual([f["path"] for f in ign["storage"]["files"]], ["/opt/hoss/hoss-install.sh", "/opt/hoss/trust.json"])
        self.assertEqual([u["name"] for u in ign["systemd"]["units"]], ["hoss-install.service"])
        params = json.loads(trust)["params"]
        self.assertNotIn("jumpbox", params)
        self.assertNotIn("jumpbox_layout", params)
        self.assertEqual([a["name"] for a in json.loads(trust)["artifacts"]], ["k3s-binary"])
        # The default Ignition legitimately carries hoss-install.sh itself as a data URI (already checked above: the installer names the
        # assets only inside its inert definition). Verify both embedded files byte-for-byte, then search everything ELSE.
        installer_entry, trust_entry = ign["storage"]["files"]
        for entry, expected in ((installer_entry, inst.encode()), (trust_entry, trust)):
            uri = entry["contents"]["source"]
            self.assertTrue(uri.startswith("data:,"), entry["path"])
            self.assertEqual(unquote_to_bytes(uri[6:]), expected, entry["path"])
        rest = copy.deepcopy(ign)
        rest["storage"]["files"][0]["contents"]["source"] = ""     # ONLY the verified installer source is excluded
        for needle in ("hoss-topology", "backend.yaml.tmpl", "topology.yaml"):
            self.assertNotIn(needle, json.dumps(rest), needle)


FAKE = r'''#!/bin/bash
# fake kubectl: state under $FAKE. objects: pods/<ns>/<name>, secrets/<ns>/<name>, other/<kind>/<name>
[ "$1" = kubectl ] && shift
S=$FAKE; echo "$*" >> "$S/calls"
sel_ns() { :; }
# every Pod object gets a unique server UID and a phase (Running unless a test rewrites <pod>.phase)
mkpod_obj() { local c; c=$(cat "$S/objctr" 2>/dev/null || echo 0); c=$((c+1)); echo "$c" > "$S/objctr"; printf 'aaaaaaaa-%04x\n' "$c" > "$1.objuid"; echo Running > "$1.phase"; }
verb=$1; shift
case "$verb" in
  create)
    if [ "$1" = -f ]; then   # create-only Pod (fails like AlreadyExists when the name is taken)
      f=$2; nm=$(awk '/^metadata:/{m=1} m&&/^  name:/{print $2; exit}' "$f"); echo "CREATE $nm" >> "$S/pod_creates"
      [ -e "$S/fail_create_pod" ] && exit 1
      [ -e "$S/pods/hoss-backend/$nm" ] && exit 1
      mkdir -p "$S/pods/hoss-backend"; touch "$S/pods/hoss-backend/$nm"
      echo "$(grep -m1 'hoss.dev/uid:' "$f" | tr -d '" ' | cut -d: -f2) $(grep -m1 'hoss.dev/generation:' "$f" | tr -d '" ' | cut -d: -f2)" > "$S/pods/hoss-backend/$nm.meta"
      mkpod_obj "$S/pods/hoss-backend/$nm"; exit 0
    fi
    echo "SECRET $5 $3"; exit 0;;   # create secret generic NAME -n NS ...
  label) cat "$3"; echo "LABELS ${*:4}"; exit 0;;
  apply)
    f=$2
    # attempt metadata is recorded BEFORE any injected failure so tests can prove which apply was actually tried
    if grep -q '^kind: Service$' "$f"; then
      asn=$(awk '/^kind: Service$/{s=1} s&&/^  name:/{print $2; exit}' "$f")
      echo "$asn pods=$(grep -c '^kind: Pod$' "$f")" >> "$S/service_attempts"
    fi
    if head -n1 "$f" | grep -q "^SECRET hoss-front "; then echo attempt >> "$S/bundle_attempts"; fi
    [ -e "$S/fail_apply" ] && exit 1
    if [ -e "$S/fail_apply_pod" ] && ! head -n1 "$f" | grep -q '^SECRET' && grep -q "$(cat "$S/fail_apply_pod")" "$f"; then exit 1; fi
    if [ -e "$S/fail_apply_front" ] && head -n1 "$f" | grep -q "^SECRET hoss-front "; then exit 1; fi
    case "$(head -n1 "$f")" in SECRET*) read -r _ ns nm < <(head -n1 "$f"); mkdir -p "$S/secrets/$ns"; grep -o "hoss.dev/bundle=[0-9a-f]*" "$f" | cut -d= -f2 > "$S/secrets/$ns/$nm"; exit 0;; esac
    if grep -q '^kind: Service$' "$f"; then
      [ -e "$S/fail_apply_service" ] && exit 1
      sn=$(awk '/^kind: Service$/{s=1} s&&/^  name:/{print $2; exit}' "$f")
      mkdir -p "$S/services"; echo x > "$S/services/$sn"; echo "$sn pods=$(grep -c '^kind: Pod$' "$f")" >> "$S/service_applies"
    fi
    awk '/^kind:/{k=$2} /^metadata:/{m=1} m&&/^  name:/{n=$2} m&&/^  namespace:/{ns=$2} /^spec:/{m=0} /^---/{if(k=="Pod")print ns, n; k="";m=0;n="";ns=""} END{if(k=="Pod")print ns, n}' "$f" \
      | while read -r ns nm; do
          mkdir -p "$S/pods/$ns"; touch "$S/pods/$ns/$nm"; echo "$nm" >> "$S/pod_applies"
          uid=$(grep -m1 'hoss.dev/uid:' "$f" | tr -d '" ' | cut -d: -f2); gen=$(grep -m1 'hoss.dev/generation:' "$f" | tr -d '" ' | cut -d: -f2)
          echo "$uid $gen" > "$S/pods/$ns/$nm.meta"; mkpod_obj "$S/pods/$ns/$nm"
        done
    exit 0;;
  delete)
    if [ "$1" = --raw ]; then   # API DeleteOptions with a UID precondition: pods only; 409 on mismatch; terminating pods linger when $S/linger_pod exists
      uri=$2; body=$(cat "$4"); pn=${uri##*/}; echo "RAW $uri $body" >> "$S/raw_deletes"
      p="$S/pods/hoss-backend/$pn"
      # fail_raw_delete_gone: the call reports failure although the object really disappeared (a following lookup would find nothing)
      if [ -e "$S/fail_raw_delete_gone" ]; then rm -f "$p" "$p".*; exit 1; fi
      [ -e "$S/fail_raw_delete" ] && exit 1
      [ -e "$p" ] || exit 1
      want=$(echo "$body" | grep -o '"uid":"[^"]*"' | cut -d'"' -f4)
      [ "$want" = "$(cat "$p.objuid")" ] || exit 1
      [ -e "$S/linger_pod" ] && exit 0
      rm -f "$p" "$p".*; exit 0
    fi
    kind=$1; shift; ns=""; name=""; sel=""
    while [ $# -gt 0 ]; do case "$1" in -n) ns=$2; shift;; -l) sel=$2; shift;; --ignore-not-found) ;; *) name=$1;; esac; shift; done
    [ -e "$S/fail_delete_$kind" ] && exit 1
    case "$kind" in
      pod) [ -e "$S/stuck_pods" ] && [ "$ns" = hoss-backend ] && exit 0; rm -f "$S/pods/$ns"/*
           # fake Deployment controller: while spec.replicas > 0 a deleted front pod is immediately replaced by a Pending one
           if [ "$ns" = hoss-front ] && [ ! -e "$S/no_recreate" ] && [ -e "$S/deploy_replicas" ] && [ "$(cat "$S/deploy_replicas")" -gt 0 ]; then
             mkdir -p "$S/pods/hoss-front"; touch "$S/pods/hoss-front/hoss-front-pending"; fi ;;
      secret) if [ -n "$sel" ]; then rm -f "$S/secrets/$ns"/*; else rm -f "$S/secrets/$ns/$name"; fi;;
      *) echo "$kind $name" >> "$S/deleted_other";;
    esac; exit 0;;
  get)
    kind=$1; shift; ns=""; name=""; sel=""; jp=""
    while [ $# -gt 0 ]; do case "$1" in -n) ns=$2; shift;; -l) sel=$2; shift;; -o) jp=$2; shift;; --ignore-not-found) ;; *) name=$1;; esac; shift; done
    case "$kind" in
      pods) [ -e "$S/fail_get" ] && exit 1
            for p in "$S/pods/$ns"/*; do [ -e "$p" ] || continue; case "$p" in *.meta|*.objuid|*.phase|*.deleting) continue;; esac
              case "$sel" in hoss.dev/uid=*) [ -e "$p.meta" ] && [ "$(cut -d' ' -f1 "$p.meta")" = "${sel#*=}" ] || continue;; esac
              case "$jp" in
                name) echo "pod/$(basename "$p")";;
                *range*) [ -e "$p.meta" ] && echo "$(basename "$p")|$(cat "$p.objuid")|$(cut -d' ' -f2 "$p.meta")|$(cut -d' ' -f1 "$p.meta")|hoss-backend|$(cat "$p.phase")|$(cat "$p.deleting" 2>/dev/null)";;
                *) [ -e "$p.meta" ] && cut -d' ' -f2 "$p.meta";; esac; done; exit 0;;
      secrets) case "$jp" in *range*) for p in "$S/secrets/$ns"/*; do [ -e "$p" ] && echo "$(basename "$p")=$(cat "$p")"; done; exit 0;; esac; for p in "$S/secrets/$ns"/*; do [ -e "$p" ] && echo "secret/$(basename "$p")"; done; exit 0;;
      pod) case "$jp" in *metadata.uid*) [ -e "$S/fail_get_pod_uid" ] && exit 1
             # deterministic race: during verification a racing controller swaps in a replacement object with another UID (one-shot)
             if [ -e "$S/swap_uid" ] && [ -e "$S/pods/$ns/$name" ]; then mv "$S/swap_uid" "$S/pods/$ns/$name.objuid"; echo Running > "$S/pods/$ns/$name.phase"; fi
             [ -e "$S/pods/$ns/$name" ] && cat "$S/pods/$ns/$name.objuid"; exit 0;; esac
           [ -e "$S/pods/$ns/$name" ] && [ ! -e "$S/notready" ] && echo true; exit 0;;
      deployment) [ -e "$S/fail_get_deploy" ] && exit 1
                  [ -e "$S/deploy_replicas" ] || exit 0
                  case "$jp" in name) echo "deployment.apps/hoss-front";; *) cat "$S/deploy_replicas";; esac; exit 0;;
    esac;;
  scale)
    [ -e "$S/fail_scale" ] && exit 1
    r=""; for a in "$@"; do case "$a" in --replicas=*) r=${a#--replicas=};; esac; done
    [ "$r" -gt 0 ] && [ -e "$S/fail_restore" ] && exit 1
    [ "$r" -gt 0 ] && [ -e "$S/ignore_restore" ] && exit 0
    echo "scale $r" >> "$S/scales"; echo "$r" > "$S/deploy_replicas"
    [ "$r" -gt 0 ] && mkdir -p "$S/pods/hoss-front" && touch "$S/pods/hoss-front/hoss-front-live"
    [ "$r" = 0 ] && rm -f "$S/pods/hoss-front"/hoss-front-live   # controller stops its pods when scaled down (the stuck Pending one is deleted explicitly)
    exit 0;;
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
            open(os.path.join(self.t, n), "w").write(AK if n == "ak" else n + "\n")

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
        return sorted(f for f in os.listdir(d) if not f.endswith((".meta", ".objuid", ".phase", ".deleting"))) if os.path.isdir(d) else []

    def routes(self):
        d = os.path.join(self.fake, "secrets", "hoss-front")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def test_add_publishes_route_last_and_keys_are_private(self):
        r = self.run_topo(self.add("alice", 20001))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-alice-20001"])
        self.assertEqual(self.routes(), ["front-bundle"])
        for f in ("relay", "hostkey"):
            self.assertEqual(oct(os.stat(os.path.join(self.state, "ident", "alice", f)).st_mode & 0o777), "0o600")

    def test_remove_recycles_all_backends_and_republishes_only_remaining(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])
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

    def test_api_query_failure_refuses_add_staging(self):
        open(os.path.join(self.fake, "fail_get"), "w").close()
        r = self.run_topo(self.add("alice", 20001))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.state, "ident", "alice")))
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.pods(), [])

    def test_teardown_failure_then_reconcile_recovers_before_any_publication(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        stuck = os.path.join(self.fake, "stuck_pods")
        open(stuck, "w").close()
        self.assertNotEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        # still stuck: reconcile and add must neither publish nor clean up
        self.assertNotEqual(self.run_topo("topo_apply_all\n").returncode, 0)
        self.assertEqual(self.routes(), [])
        self.assertNotEqual(self.run_topo(self.add("carol", 20003)).returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.state, "ident", "carol")))
        self.assertFalse(os.path.exists(os.path.join(self.fake, "deleted_other")))
        os.unlink(stuck)
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertIn("hjb-alice-20001", open(os.path.join(self.fake, "deleted_other")).read())
        rem = [d for d in os.listdir(os.path.join(self.state, "ident")) if d.startswith(".removed-alice")]
        self.assertEqual(len(rem), 1)       # retired identity dir (uid reservation) kept, marked cleaned
        self.assertTrue(os.path.exists(os.path.join(self.state, "ident", rem[0], "cleaned")))

    def test_backend_apply_failure_blocks_all_publication(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        shutil.rmtree(os.path.join(self.fake, "pods"))
        shutil.rmtree(os.path.join(self.fake, "secrets"))
        open(os.path.join(self.fake, "fail_apply_pod"), "w").write("20001")
        r = self.run_topo("topo_apply_all\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.routes(), [])          # bob's backend applied fine but nothing is published after alice's failure
        self.assertEqual(self.pods(), ["hjb-bob-20002"])

    # --- same-generation Pod must not bypass Service reconciliation ---------------------------------------------------------------
    def svc(self):
        d = os.path.join(self.fake, "services")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def svc_applies(self):
        f = os.path.join(self.fake, "service_applies")
        return open(f).read().splitlines() if os.path.exists(f) else []

    def test_missing_service_restored_with_same_generation_pod_and_idempotent(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        self.assertEqual(self.svc(), ["hjb-alice-20001"])
        os.unlink(os.path.join(self.fake, "services", "hjb-alice-20001"))            # Service lost, Pod still ready
        pf = os.path.join(self.fake, "pod_applies")
        pod_applies = open(pf).read().splitlines()
        self.assertEqual(pod_applies, ["hjb-alice-20001"])                           # created exactly once (original creation path)
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.svc(), ["hjb-alice-20001"])
        self.assertEqual(self.pods(), ["hjb-alice-20001"])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(open(pf).read().splitlines(), pod_applies)                  # no Pod (and no PV/PVC with it) re-applied
        self.assertEqual(self.svc_applies()[-1], "hjb-alice-20001 pods=0")           # only the Service document was applied
        n1 = len(self.svc_applies())
        r = self.run_topo("topo_apply_all\n")                                        # repeat: idempotent, still Service-only, no Pod re-apply
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.svc(), ["hjb-alice-20001"])
        self.assertEqual(len(self.svc_applies()), n1 + 1)
        self.assertEqual(self.svc_applies()[-1], "hjb-alice-20001 pods=0")
        self.assertEqual(open(pf).read().splitlines(), pod_applies)

    def lines(self, name):
        f = os.path.join(self.fake, name)
        return open(f).read().splitlines() if os.path.exists(f) else []

    def test_failed_service_apply_blocks_publication(self):
        # Removing the bundle makes current != desired, so topo_teardown_all withdraws BOTH Pods before the Service apply is rejected.
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        shutil.rmtree(os.path.join(self.fake, "secrets"))                            # no routes published
        os.unlink(os.path.join(self.fake, "services", "hjb-bob-20002"))
        open(os.path.join(self.fake, "fail_apply_service"), "w").close()
        a0, b0, c0 = len(self.lines("service_attempts")), len(self.lines("bundle_attempts")), len(self.lines("calls"))
        r = self.run_topo("topo_apply_all\n")
        self.assertNotEqual(r.returncode, 0)
        # the intended fault was reached: the full rebuild (Pod+Service documents) was attempted once per identity and rejected
        self.assertEqual(sorted(self.lines("service_attempts")[a0:]), ["hjb-alice-20001 pods=1", "hjb-bob-20002 pods=1"])
        self.assertTrue([l for l in self.lines("calls")[c0:] if l.startswith("delete pod -n hoss-backend")])   # withdrawal happened first
        self.assertEqual(self.routes(), [])                                           # nothing published after the failure
        self.assertEqual(self.lines("bundle_attempts")[b0:], [])                      # no bundle publication attempted
        self.assertNotIn("hjb-bob-20002", self.svc())
        self.assertEqual(self.pods(), [])                                             # both Pods withdrawn, none re-created
        os.unlink(os.path.join(self.fake, "fail_apply_service"))
        a1 = len(self.lines("service_attempts"))
        self.assertEqual(self.run_topo("topo_apply_all\n").returncode, 0)             # recovers
        self.assertEqual(sorted(self.lines("service_attempts")[a1:]), ["hjb-alice-20001 pods=1", "hjb-bob-20002 pods=1"])
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.svc(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])                             # the single bundle Secret, published after recovery
        self.assertEqual(len(self.lines("bundle_attempts")) - b0, 1)                  # exactly one publication

    def test_failed_service_only_repair_keeps_bundle_and_pods_then_retry_succeeds(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        os.unlink(os.path.join(self.fake, "services", "hjb-alice-20001"))            # Service lost; same-generation Pods and bundle intact
        open(os.path.join(self.fake, "fail_apply_service"), "w").close()
        a0, b0, p0 = len(self.lines("service_attempts")), len(self.lines("bundle_attempts")), self.lines("pod_applies")
        r = self.run_topo("topo_apply_all\n")
        self.assertNotEqual(r.returncode, 0)
        # global fault: every identity's Service is attempted exactly once, as a Service-only document
        self.assertEqual(sorted(self.lines("service_attempts")[a0:]), ["hjb-alice-20001 pods=0", "hjb-bob-20002 pods=0"])
        self.assertEqual(self.lines("pod_applies"), p0)                               # no Pod churn
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])                             # current bundle intact
        self.assertEqual(self.lines("bundle_attempts")[b0:], [])                      # no new publication attempt
        self.assertNotIn("hjb-alice-20001", self.svc())
        os.unlink(os.path.join(self.fake, "fail_apply_service"))
        a1 = len(self.lines("service_attempts"))
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(self.lines("service_attempts")[a1:]), ["hjb-alice-20001 pods=0", "hjb-bob-20002 pods=0"])
        self.assertEqual(self.svc(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.lines("pod_applies"), p0)                               # still no Pod churn
        self.assertEqual(self.lines("bundle_attempts")[b0:], [])                      # still no new bundle publication
        self.assertEqual(self.routes(), ["front-bundle"])

    # --- terminal (evicted) bare backend Pod recovery -----------------------------------------------------------------------------
    def pod_file(self, name, ext):
        return os.path.join(self.fake, "pods", "hoss-backend", f"{name}.{ext}")

    def set_phase(self, name, phase):
        open(self.pod_file(name, "phase"), "w").write(phase + "\n")

    def objuid(self, name):
        return open(self.pod_file(name, "objuid")).read().strip()

    def test_terminal_pod_replaced_once_with_uid_precondition_and_followup_is_idempotent(self):
        for phase in ("Failed", "Succeeded"):
            with self.subTest(phase):
                self.setUp()
                self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
                old, bob_uid = self.objuid("hjb-alice-20001"), self.objuid("hjb-bob-20002")
                applies0 = self.lines("pod_applies")                                       # setup legitimately applied Alice (and Alice again with Bob)
                self.set_phase("hjb-alice-20001", phase)
                homes = os.path.join(self.state, "ident", "alice")
                before_home = sorted(os.listdir(homes))
                r = self.run_topo("topo_apply_all\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                raw = self.lines("raw_deletes")
                self.assertEqual(len(raw), 1)
                self.assertIn("/pods/hjb-alice-20001", raw[0])
                self.assertIn('"preconditions":{"uid":"%s"}' % old, raw[0])
                self.assertEqual(self.lines("pod_creates"), ["CREATE hjb-alice-20001"])   # create-only, no apply over a racing replacement
                self.assertNotEqual(self.objuid("hjb-alice-20001"), old)
                self.assertEqual(open(self.pod_file("hjb-alice-20001", "phase")).read().strip(), "Running")
                self.assertEqual(self.objuid("hjb-bob-20002"), bob_uid)                    # healthy sibling untouched
                self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
                self.assertEqual(self.lines("pod_applies"), applies0)                      # no Pod apply during recovery
                self.assertEqual(self.svc(), ["hjb-alice-20001", "hjb-bob-20002"])
                self.assertEqual(self.routes(), ["front-bundle"])
                self.assertEqual(sorted(os.listdir(homes)), before_home)                  # identity state / home slot name untouched
                calls = "\n".join(self.lines("calls"))
                self.assertNotIn("delete pv", calls); self.assertNotIn("delete pvc", calls)
                self.assertFalse(os.path.exists(os.path.join(self.fake, "deleted_other")))
                n_raw = len(self.lines("raw_deletes"))
                self.assertEqual(self.run_topo("topo_apply_all\n").returncode, 0)          # follow-up: healthy, nothing more to do
                self.assertEqual(len(self.lines("raw_deletes")), n_raw)
                self.assertEqual(self.lines("pod_creates"), ["CREATE hjb-alice-20001"])
                self.assertEqual(self.lines("pod_applies"), applies0)                      # nor in the follow-up

    def test_terminal_recovery_failures_fail_closed_and_publish_nothing(self):
        def setup():
            self.setUp()
            self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
            self.set_phase("hjb-alice-20001", "Failed")       # published front-bundle stays EXACTLY as it was (unchanged bundle: no teardown-all path)
        for label, flag, want_create, env in (
                ("delete refused", "fail_raw_delete", False, {}),
                ("delete reports failure but object is gone", "fail_raw_delete_gone", False, {}),
                ("verify query fails", "fail_get_pod_uid", False, {}),
                ("create fails", "fail_create_pod", True, {}),
                ("not gone", "linger_pod", False, {}),
                ("zero verification attempts (WAIT=0)", None, False, {"HOSS_TOPO_WAIT": "0"})):
            with self.subTest(label):
                setup()
                if flag:
                    open(os.path.join(self.fake, flag), "w").close()
                b0, c0, bundle = len(self.lines("bundle_attempts")), len(self.lines("calls")), self.routes()
                r = self.run_topo("topo_apply_all\n", **env)
                self.assertNotEqual(r.returncode, 0, r.stderr)
                self.assertEqual(bool(self.lines("pod_creates")), want_create)
                self.assertEqual(self.lines("bundle_attempts")[b0:], [])                  # no bundle publication attempt at all
                self.assertEqual(self.routes(), ["front-bundle"]); self.assertEqual(self.routes(), bundle)   # original route intact
                self.assertEqual(len(self.lines("raw_deletes")), 1)                       # the exact guarded delete was observed
                self.assertIn('"preconditions":{"uid":"aaaaaaaa-', self.lines("raw_deletes")[0])
                new = self.lines("calls")[c0:]
                self.assertFalse([c for c in new if c.startswith("delete ") and not c.startswith("delete --raw")], new)   # no full teardown

    def test_terminal_pod_replaced_by_different_uid_during_recovery_is_left_untouched(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        self.set_phase("hjb-alice-20001", "Failed")
        shutil.rmtree(os.path.join(self.fake, "secrets"))
        # the guarded delete is accepted (old object lingers), then the fake swaps in a replacement with another UID during verification
        open(os.path.join(self.fake, "linger_pod"), "w").close()
        open(os.path.join(self.t, "swap"), "w").write("aaaaaaaa-9999\n")
        os.rename(os.path.join(self.t, "swap"), os.path.join(self.fake, "swap_uid"))
        r = self.run_topo('topo_apply_backend alice; echo rc=$?\n', HOSS_TOPO_WAIT="5")
        self.assertIn("rc=1", r.stdout)
        self.assertIn("replaced by a different UID", r.stderr)
        self.assertEqual(self.objuid("hjb-alice-20001"), "aaaaaaaa-9999")                 # replacement preserved
        self.assertEqual(self.lines("pod_creates"), [])
        self.assertEqual(len(self.lines("raw_deletes")), 1)                               # no second delete against the replacement

    def test_malformed_multiple_and_terminating_backend_pods_refused_without_mutation(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        calls = os.path.join(self.fake, "calls")
        def mutating(n0):
            return [l for l in open(calls).read().splitlines()[n0:] if l.startswith(("apply", "delete", "create"))]
        # multiple pods carrying the uid label
        d = os.path.join(self.fake, "pods", "hoss-backend")
        for ext, val in (("", ""), ("meta", "20001 gen0123456789\n"), ("objuid", "aaaaaaaa-7777\n"), ("phase", "Failed\n")):
            open(os.path.join(d, "hjb-extra-20001" + ("." + ext if ext else "")), "w").write(val)
        n0 = len(open(calls).read().splitlines())
        r = self.run_topo("topo_apply_backend alice\n")
        self.assertNotEqual(r.returncode, 0); self.assertIn("multiple backend pods", r.stderr)
        self.assertEqual(mutating(n0), [])
        for f in os.listdir(d):
            if f.startswith("hjb-extra"): os.unlink(os.path.join(d, f))
        # non-canonical name for the identity (terminal, but not ours to delete)
        os.rename(self.pod_file("hjb-alice-20001", "meta"), self.pod_file("hjb-rogue-20001", "meta"))
        for ext in ("objuid",):
            os.rename(self.pod_file("hjb-alice-20001", ext), self.pod_file("hjb-rogue-20001", ext))
        open(self.pod_file("hjb-rogue-20001", "phase"), "w").write("Failed\n")
        os.rename(os.path.join(d, "hjb-alice-20001"), os.path.join(d, "hjb-rogue-20001"))
        n0 = len(open(calls).read().splitlines())
        r = self.run_topo("topo_apply_backend alice\n")
        self.assertNotEqual(r.returncode, 0); self.assertIn("not the canonical object", r.stderr)
        self.assertEqual(mutating(n0), [])
        os.rename(os.path.join(d, "hjb-rogue-20001"), os.path.join(d, "hjb-alice-20001"))
        for ext in ("meta", "objuid", "phase"):
            os.rename(self.pod_file("hjb-rogue-20001", ext), self.pod_file("hjb-alice-20001", ext))
        # terminating pod: retry later, no mutation
        self.set_phase("hjb-alice-20001", "Failed")
        open(self.pod_file("hjb-alice-20001", "deleting"), "w").write("2026-01-01T00:00:00Z\n")
        n0 = len(open(calls).read().splitlines())
        r = self.run_topo("topo_apply_backend alice\n")
        self.assertNotEqual(r.returncode, 0); self.assertIn("terminating", r.stderr)
        self.assertEqual(mutating(n0), [])
        self.assertFalse(os.path.exists(os.path.join(self.fake, "raw_deletes")))

    def test_running_and_pending_same_generation_pods_are_never_replaced(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        old = self.objuid("hjb-alice-20001")
        for phase in ("Running", "Pending"):
            self.set_phase("hjb-alice-20001", phase)
            self.assertEqual(self.run_topo("topo_apply_backend alice\n").returncode, 0)
            self.assertEqual(self.objuid("hjb-alice-20001"), old)
        self.assertFalse(os.path.exists(os.path.join(self.fake, "raw_deletes")))
        self.assertEqual(self.svc_applies()[-1], "hjb-alice-20001 pods=0")                # Service reconcile preserved

    def test_generation_mismatch_refused_without_any_mutation(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        with open(os.path.join(self.state, "ident", "alice", "gen"), "w") as f:
            f.write("othergen0123456789\n")                                          # desired generation differs from the live Pod's
        os.unlink(os.path.join(self.fake, "services", "hjb-alice-20001"))
        calls = os.path.join(self.fake, "calls")
        n0 = len(open(calls).read().splitlines())
        applies = len(self.svc_applies())
        r = self.run_topo("topo_apply_backend alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("old-generation pod", r.stderr)
        self.assertEqual(self.svc(), [])                                              # Service NOT restored on the refusal path
        self.assertEqual(len(self.svc_applies()), applies)
        self.assertEqual([l for l in open(calls).read().splitlines()[n0:] if l.startswith(("apply", "delete"))], [])

    def test_replacement_refused_while_old_generation_pod_exists(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        r = self.run_topo(self.add("alice2", 20001))     # same uid is reserved by the active identity (and still has a pod)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reserved", r.stderr)

    def ident_dirs(self):
        return sorted(os.listdir(os.path.join(self.state, "ident")))

    def test_uid_not_reusable_after_remove_same_or_different_name(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        before = self.ident_dirs()
        bob_relay = open(os.path.join(self.state, "ident", "bob", "relay")).read()
        for name in ("alice", "carol"):
            r = self.run_topo(self.add(name, 20001))
            self.assertNotEqual(r.returncode, 0, name)
            self.assertIn("reserved", r.stderr)
        self.assertEqual(self.ident_dirs(), before)                    # no staging dir, no new identity
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])               # surviving identity untouched
        self.assertEqual(open(os.path.join(self.state, "ident", "bob", "relay")).read(), bob_relay)
        # a fresh uid is still accepted
        self.assertEqual(self.run_topo(self.add("alice", 20003)).returncode, 0)

    def test_removal_with_preexisting_cleaned_tombstone_is_not_nested(self):
        ident = os.path.join(self.state, "ident")
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        # a retained cleaned tombstone of an earlier alice whose name a reused pid would collide with (old naming: .removed-alice.<pid>)
        for suffix in ("1", "12345"):
            d = os.path.join(ident, ".removed-alice." + suffix)
            os.makedirs(d)
            open(os.path.join(d, "uid"), "w").write("20009\n" if suffix == "1" else "20010\n")
            open(os.path.join(d, "op"), "w").write(("a" if suffix == "1" else "b") * 24 + "\n")   # the validated ledger requires op + ledger markers
            open(os.path.join(d, "ledger"), "w").write(open(os.path.join(self.state, "ledger.id")).read())
            open(os.path.join(d, "cleaned"), "w").close()
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertIn("hjb-alice-20001", open(os.path.join(self.fake, "deleted_other")).read())   # intended cleanup actually ran
        for suffix in ("1", "12345"):                                   # pre-existing tombstones untouched, nothing nested in them
            self.assertEqual(sorted(os.listdir(os.path.join(ident, ".removed-alice." + suffix))), ["cleaned", "ledger", "op", "uid"])
        new = [d for d in os.listdir(ident) if d.startswith(".removed-alice.") and d not in (".removed-alice.1", ".removed-alice.12345")]
        self.assertEqual(len(new), 1)
        self.assertTrue(os.path.exists(os.path.join(ident, new[0], "cleaned")))
        self.assertEqual(open(os.path.join(ident, new[0], "uid")).read().strip(), "20001")
        self.assertFalse(os.path.exists(os.path.join(ident, "alice")))
        self.assertNotEqual(self.run_topo(self.add("carol", 20001)).returncode, 0)   # retired uid stays reserved

    def test_active_uid_collision_with_pod_absent(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        shutil.rmtree(os.path.join(self.fake, "pods"))                 # no pod exists for 20001 any more
        r = self.run_topo(self.add("bob", 20001))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reserved", r.stderr)
        self.assertEqual(self.ident_dirs(), ["alice"])

    def test_corrupt_or_unreadable_reservation_state_fails_closed(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        ident = os.path.join(self.state, "ident")
        uidf = os.path.join(ident, "alice", "uid")
        good = open(uidf).read()
        open(uidf, "w").write("garbage\n")
        self.assertNotEqual(self.run_topo(self.add("bob", 20002)).returncode, 0)
        self.assertEqual(self.ident_dirs(), ["alice"])
        os.unlink(uidf)
        self.assertNotEqual(self.run_topo(self.add("bob", 20002)).returncode, 0)
        self.assertEqual(self.ident_dirs(), ["alice"])
        open(uidf, "w").write(good)
        os.makedirs(os.path.join(ident, ".removed-ghost.1"))           # retired dir without a uid file
        self.assertNotEqual(self.run_topo(self.add("bob", 20002)).returncode, 0)
        self.assertEqual(self.ident_dirs(), [".removed-ghost.1", "alice"])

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

    # --- front bundle producer (hoss.front-bundle/v1) ---------------------------------------------------------------------------------
    def build(self, name="out.json"):
        out = os.path.join(self.t, name)
        r = self.run_topo(f'topo_build_bundle "{out}"\n')
        return r, out

    def mkbase(self):
        base = os.path.join(self.t, "base")
        os.makedirs(base, exist_ok=True)
        for n, c in (("passwd", "root:x:0:0:r:/root:/bin/sh\nhbtrans:x:19001:19001:t:/var/empty:/sbin/nologin\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"),
                     ("group", "root:x:0:\nhoss-operators:x:20000:\nhbtrans:x:19001:\n"), ("shadow", "root:*:19000:0:99999:7:::\n")):
            open(os.path.join(base, n), "w").write(c)
        return base

    def stage_ok(self, path):
        """Feed producer output to the REAL consumer: parse() then stage() into a tmpdir (unprivileged fixture ownership)."""
        base = self.mkbase()
        spec = S.parse(open(path, "rb").read(), base_dir=base)
        run = os.path.join(self.t, "run")
        os.makedirs(run, exist_ok=True)
        S.stage(spec, root=os.path.join(run, "hoss", "front"), base_dir=base, boundary=os.path.join(run, "hoss"),
                owner_uid=os.getuid(), transport_gid=os.getgid(), ops_gid=20000)
        return spec

    def test_frontend_reserved_accounts_refused_before_any_state_and_previous_bundle_stays_valid(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        r, out = self.build("before.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        before = open(out, "rb").read()
        idents, routes, calls = self.ident_dirs(), self.routes(), open(os.path.join(self.fake, "calls")).read()
        # every account/group the real front base files define (incl. its own hbtrans) must be refused by the producer
        base = self.mkbase()
        names = {l.split(":")[0] for f in ("passwd", "group") for l in open(os.path.join(base, f)).read().splitlines()}
        self.assertIn("hbtrans", names)
        for n in sorted(names) + ["wheel", "tty", "sys", "disk"]:
            with self.subTest(n):
                r = self.run_topo(self.add(n, 20009))
                self.assertNotEqual(r.returncode, 0, n)
        self.assertEqual(self.ident_dirs(), idents)                       # nothing persisted
        self.assertEqual(self.routes(), routes)
        self.assertEqual(open(os.path.join(self.fake, "calls")).read(), calls)   # no teardown/withdrawal was even attempted
        r, out = self.build("after.json")
        self.assertEqual(open(out, "rb").read(), before)                  # snapshot unchanged and still accepted by the real consumer
        self.stage_ok(out)

    def test_reserved_numeric_uid_refused_before_credentials_state_or_withdrawal(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        r, out = self.build("before.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        before = open(out, "rb").read()
        calls = open(os.path.join(self.fake, "calls")).read()
        idents, routes = self.ident_dirs(), self.routes()
        r = self.run_topo(self.add("bob", 65534))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.ident_dirs(), idents)
        self.assertEqual(self.routes(), routes)
        self.assertEqual(open(os.path.join(self.fake, "calls")).read(), calls)
        r, out = self.build("after.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(out, "rb").read(), before)
        self.stage_ok(out)

    def test_numeric_identity_boundaries_and_reserved_base_uid(self):
        for uid in (20001, 65533, 65535, 2147483648, 3000000000, 3999999999):
            with self.subTest(uid=uid):
                self.assertEqual(self.run_topo(f"valid_ident alice {uid}\n").returncode, 0)
        for uid in (20000, 65534, 4000000000):
            with self.subTest(uid=uid):
                self.assertNotEqual(self.run_topo(f"valid_ident alice {uid}\n").returncode, 0)

    def deploy(self, n):
        open(os.path.join(self.fake, "deploy_replicas"), "w").write(f"{n}\n")

    def scales(self):
        f = os.path.join(self.fake, "scales")
        return open(f).read().split("\n")[:-1] if os.path.exists(f) else []

    def test_remove_scales_front_to_zero_first_and_restores_replicas_after_publication(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1)
        cpath = os.path.join(self.fake, "calls")
        before = len(open(cpath).read().splitlines()) if os.path.exists(cpath) else 0   # offset: setup calls are not part of the remove
        r = self.run_topo("topo_remove alice\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.scales(), ["scale 0", "scale 1"])
        self.assertEqual(open(os.path.join(self.fake, "deploy_replicas")).read().strip(), "1")
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])
        calls = open(cpath).read().splitlines()[before:]   # only the topo_remove operation
        z = next(i for i, c in enumerate(calls) if c.startswith("scale") and "--replicas=0" in c)
        self.assertLess(z, next(i for i, c in enumerate(calls) if c.startswith("delete pod -n hoss-front")))
        self.assertLess(z, next(i for i, c in enumerate(calls) if c.startswith("delete pod -n hoss-backend")))
        self.assertGreater(max(i for i, c in enumerate(calls) if "--replicas=1" in c),
                           max(i for i, c in enumerate(calls) if c.startswith("apply")))   # restored only after the snapshot was published

    def test_running_controller_cannot_wedge_teardown_and_failed_scale_publishes_nothing(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1)
        open(os.path.join(self.fake, "fail_scale"), "w").close()
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.routes(), [])                               # withdrawn, nothing republished
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])   # backends untouched: front teardown not verified
        self.assertFalse(os.path.exists(os.path.join(self.fake, "deleted_other")))
        os.unlink(os.path.join(self.fake, "fail_scale"))
        r = self.run_topo("topo_apply_all\n")                             # recovery: pending removal finished, then publish, then restore
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(open(os.path.join(self.fake, "deploy_replicas")).read().strip(), "1")
        self.assertIn("hjb-alice-20001", open(os.path.join(self.fake, "deleted_other")).read())

    # --- failed scale-down while a RUNNING front (cached routes, independent of the deleted bundle) exists -----------------------------
    def live_front(self):
        d = os.path.join(self.fake, "pods", "hoss-front")
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "hoss-front-live"), "w").close()

    def front_pods(self):
        return self.pods("hoss-front")

    def calls(self):
        return open(os.path.join(self.fake, "calls")).read().splitlines()

    def test_failed_scale_terminates_live_front_non_force_but_stays_incomplete(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1); self.live_front()
        open(os.path.join(self.fake, "fail_scale"), "w").close()
        open(os.path.join(self.fake, "no_recreate"), "w").close()      # front pod disappears and is not recreated
        before = len(self.calls())
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)                             # pods gone does NOT make the failed scale a success
        self.assertIn("INCOMPLETE", r.stderr)
        self.assertEqual(self.front_pods(), [])                          # live front terminated defensively
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])   # front-before-backend: backends untouched
        self.assertFalse(os.path.exists(os.path.join(self.fake, "deleted_other")))
        self.assertEqual(self.scales(), [])                              # no restoration
        calls = self.calls()[before:]
        self.assertTrue(any(c.startswith("delete pod -n hoss-front -l app=hoss-front") for c in calls))
        self.assertFalse([c for c in calls if "--force" in c or "--grace-period" in c])
        self.assertFalse([c for c in calls if c.startswith("delete pod -n hoss-backend")])
        self.assertTrue(os.path.exists(os.path.join(self.state, "front", "replicas")))   # restoration intent preserved
        os.unlink(os.path.join(self.fake, "fail_scale")); os.unlink(os.path.join(self.fake, "no_recreate"))
        r = self.run_topo("topo_apply_all\n")                            # verified recovery
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertEqual(open(os.path.join(self.fake, "deploy_replicas")).read().strip(), "1")

    def test_failed_scale_with_controller_recreation_is_not_verified_and_refuses(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1); self.live_front()
        open(os.path.join(self.fake, "fail_scale"), "w").close()         # controller keeps recreating the front pod
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not verified gone", r.stderr)
        self.assertEqual(self.front_pods(), ["hoss-front-pending"])      # replacement exists: never reported as terminated
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.routes(), [])
        self.assertNotEqual(self.run_topo("topo_apply_all\n").returncode, 0)   # still refused while scale keeps failing
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.routes(), [])
        os.unlink(os.path.join(self.fake, "fail_scale"))
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_failed_scale_and_failed_front_pod_deletion_refuses(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1); self.live_front()
        open(os.path.join(self.fake, "fail_scale"), "w").close()
        open(os.path.join(self.fake, "fail_delete_pod"), "w").close()
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot delete front pods after failed scale", r.stderr)
        self.assertEqual(self.front_pods(), ["hoss-front-live"])
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.routes(), [])
        self.assertFalse(os.path.exists(os.path.join(self.fake, "deleted_other")))
        for f in ("fail_scale", "fail_delete_pod"):
            os.unlink(os.path.join(self.fake, f))
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])

    def test_replicas_state_unread_and_api_error_fail_closed(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1)
        self.live_front()
        open(os.path.join(self.fake, "fail_get_deploy"), "w").close()
        open(os.path.join(self.fake, "no_recreate"), "w").close()
        before = len(self.calls())
        r = self.run_topo("topo_remove alice\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.front_pods(), [])                          # independently live front terminated despite the lookup error
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.scales(), [])                              # no restoration
        self.assertFalse(os.path.exists(os.path.join(self.fake, "deleted_other")))
        calls = self.calls()[before:]
        dels = [i for i, c in enumerate(calls) if c.startswith("delete pod -n hoss-front -l app=hoss-front")]
        self.assertEqual(len(dels), 1)                                   # exactly one termination attempt
        sec = next(i for i, c in enumerate(calls) if c.startswith("delete secret -n hoss-front"))
        self.assertLess(sec, dels[0])                                    # after the bundle deletion
        self.assertTrue(any(c.startswith("get pods -n hoss-front") for c in calls[dels[0]:]))   # absence checked
        self.assertFalse([c for c in calls if "--force" in c or "--grace-period" in c])
        self.assertFalse([c for c in calls if c.startswith("delete pod -n hoss-backend")])
        os.unlink(os.path.join(self.fake, "fail_get_deploy")); os.unlink(os.path.join(self.fake, "no_recreate"))
        r = self.run_topo("topo_apply_all\n")                            # recovery once the fault clears
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pods(), ["hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_uninstalled_zero_replicas_never_scaled_up(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(0)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        self.assertNotIn("scale 1", self.scales())
        self.assertEqual(open(os.path.join(self.fake, "deploy_replicas")).read().strip(), "0")

    def test_completed_restore_cannot_override_a_later_explicit_disable(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        intent = os.path.join(self.state, "front", "replicas")
        self.assertFalse(os.path.exists(intent))
        self.deploy(0)  # administrator explicitly disables the front after the completed transition
        before = len(self.scales())
        r = self.run_topo(self.add("carol", 20003))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(os.path.join(self.fake, "deploy_replicas")).read().strip(), "0")
        self.assertNotIn("scale 1", self.scales()[before:])
        self.assertFalse(os.path.exists(intent))

    def test_restore_intent_survives_failed_or_unverified_restoration_then_retires(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        self.deploy(1)
        intent = os.path.join(self.state, "front", "replicas")
        dirty = os.path.join(self.state, "front", "dirty")
        flag = os.path.join(self.fake, "fail_restore")
        open(flag, "w").close()
        self.assertNotEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        self.assertEqual(open(intent).read().strip(), "1")
        self.assertTrue(os.path.exists(dirty))
        os.unlink(flag)
        flag = os.path.join(self.fake, "ignore_restore")
        open(flag, "w").close()  # API reports scale success but desired replicas remain zero
        self.assertNotEqual(self.run_topo("topo_apply_all\n").returncode, 0)
        self.assertTrue(os.path.exists(intent))
        self.assertTrue(os.path.exists(dirty))
        os.unlink(flag)
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(os.path.join(self.fake, "deploy_replicas")).read().strip(), "1")
        self.assertFalse(os.path.exists(intent))
        self.assertFalse(os.path.exists(dirty))

    def test_bundle_is_consumed_by_the_real_stage_validator(self):
        self.assertEqual(self.run_topo(self.add("bob", 20002) + self.add("alice", 20001)).returncode, 0)
        r, out = self.build()
        self.assertEqual(r.returncode, 0, r.stderr)
        raw = open(out, "rb").read()
        self.assertLessEqual(len(raw), S.MAX_BUNDLE)
        b = json.loads(raw)
        self.assertEqual(b["schema"], "hoss.front-bundle/v1")
        self.assertEqual([i["uid"] for i in b["identities"]], [20001, 20002])           # deterministic: ordered by uid
        for i in b["identities"]:
            idir = os.path.join(self.state, "ident", i["name"])
            self.assertEqual(i["backend_host"], f"hjb-{i['name']}-{i['uid']}.hoss-backend.svc")
            self.assertEqual(i["backend_pin"], " ".join(open(os.path.join(idir, "hostkey.pub")).read().split()[:2]))
            self.assertEqual(i["gen"], open(os.path.join(idir, "gen")).read().strip())
            self.assertEqual(i["relay_key"], open(os.path.join(idir, "relay")).read())
        txt = raw.decode()
        for banned in ("BEGIN CERTIFICATE", "token", "ca.crt", "kubeconfig"):            # no backend credential or cluster material
            self.assertNotIn(banned, txt)
        # backend host PRIVATE key must not be carried. Line 1 of an OpenSSH key is the shared envelope header (also in the permitted
        # front/relay keys), so compare the complete key against every decoded string value, and a unique body line against the text.
        hk = open(os.path.join(self.state, "ident", "alice", "hostkey")).read()
        vals = [v for i in b["identities"] for v in i.values() if isinstance(v, str)] + [b["host_key"]]
        for v in vals:
            self.assertNotEqual(v.strip(), hk.strip())
            self.assertNotIn(hk.strip(), v)
        body = [l for l in hk.split("\n") if l and not l.startswith("-----")]
        self.assertGreaterEqual(len(body), 3)
        for l in body[1:]:                                                                  # unique payload lines, not the shared header
            self.assertNotIn(l, txt)
        spec = self.stage_ok(out)
        self.assertEqual([i["uid"] for i in spec["identities"]], [20001, 20002])
        self.assertTrue(os.path.exists(os.path.join(self.t, "run", "hoss", "front", "relay", "20001.conf")))

    def test_front_host_key_is_stable_and_private(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        hk = os.path.join(self.state, "front", "hostkey")
        self.assertEqual(oct(os.stat(hk).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(os.path.join(self.state, "front")).st_mode & 0o777), "0o700")
        first = open(hk).read()
        r, out = self.build("a.json")
        self.assertEqual(json.load(open(out))["host_key"], first)
        self.assertEqual(self.run_topo(self.add("bob", 20002) + "topo_apply_all\n").returncode, 0)
        r, out = self.build("b.json")
        self.assertEqual(json.load(open(out))["host_key"], first)                      # reused across changes/reconcile
        self.assertEqual(open(hk).read(), first)
        open(hk, "w").write("garbage\n")                                               # corrupt: fail closed, never regenerate
        os.chmod(hk, 0o600)
        r, _ = self.build("c.json")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(open(hk).read(), "garbage\n")

    def calls(self):
        return open(os.path.join(self.fake, "calls")).read().splitlines()

    def test_unchanged_reconcile_is_idempotent_no_teardown_no_republish(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        n = len(self.calls())
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        new = self.calls()[n:]
        self.assertFalse([c for c in new if c.startswith("delete")], new)
        self.assertFalse([c for c in new if c.startswith("label")], new)
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertFalse(os.path.exists(os.path.join(self.state, "front", "dirty")))

    def test_change_withdraws_and_recycles_everything_before_publishing(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        n = len(self.calls())
        self.assertEqual(self.run_topo(self.add("bob", 20002)).returncode, 0)
        new = self.calls()[n:]
        idx = lambda pre: max(i for i, c in enumerate(new) if c.startswith(pre))
        first = lambda pre: min(i for i, c in enumerate(new) if c.startswith(pre))
        self.assertLess(first("delete secret -n hoss-front"), first("delete pod -n hoss-front"))
        self.assertLess(first("delete pod -n hoss-front"), first("delete pod -n hoss-backend"))
        self.assertLess(idx("delete pod -n hoss-backend"), idx("label --local -f") )
        self.assertTrue([c for c in new if c.startswith("label --local") and "hoss.dev/bundle=" in c])
        self.assertEqual(self.pods(), ["hjb-alice-20001", "hjb-bob-20002"])
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_last_removal_publishes_no_bundle_and_later_onboarding_works(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        self.assertEqual(self.run_topo("topo_remove alice\n").returncode, 0)
        self.assertEqual(self.routes(), [])
        self.assertEqual(self.pods(), [])
        self.assertFalse(os.path.exists(os.path.join(self.state, "front", "dirty")))
        self.assertEqual(self.run_topo("topo_apply_all\n").returncode, 0)               # zero identities: idempotent, still nothing
        self.assertEqual(self.routes(), [])
        self.assertNotEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)      # retired uid is never reused
        self.assertEqual(self.run_topo(self.add("alice", 20002)).returncode, 0)         # re-add gets a fresh uid
        self.assertEqual(self.routes(), ["front-bundle"])
        r, out = self.build()
        self.assertEqual([i["uid"] for i in json.load(open(out))["identities"]], [20002])
        self.stage_ok(out)

    def test_publication_failure_keeps_retry_intent_and_reconcile_completes(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        flag = os.path.join(self.fake, "fail_apply_front")
        open(flag, "w").close()
        r = self.run_topo(self.add("bob", 20002))
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(os.path.join(self.state, "front", "dirty")))
        self.assertEqual(self.routes(), [])                                              # old snapshot withdrawn, new one never published
        self.assertTrue(os.path.isdir(os.path.join(self.state, "ident", "bob")))        # identity state is durable
        self.assertNotEqual(self.run_topo("topo_apply_all\n").returncode, 0)             # still failing: still unpublished
        self.assertEqual(self.routes(), [])
        os.unlink(flag)
        r = self.run_topo("topo_apply_all\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.routes(), ["front-bundle"])
        self.assertFalse(os.path.exists(os.path.join(self.state, "front", "dirty")))

    def test_incomplete_withdrawal_for_a_change_publishes_nothing_and_retries(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001)).returncode, 0)
        stuck = os.path.join(self.fake, "stuck_pods")
        open(stuck, "w").close()
        self.assertNotEqual(self.run_topo(self.add("bob", 20002)).returncode, 0)         # old backends never verified gone
        self.assertEqual(self.routes(), [])
        self.assertTrue(os.path.exists(os.path.join(self.state, "front", "dirty")))
        os.unlink(stuck)
        self.assertEqual(self.run_topo("topo_apply_all\n").returncode, 0)
        self.assertEqual(self.routes(), ["front-bundle"])

    def test_bad_authorized_keys_refused_before_any_state(self):
        t = self.t
        for label, content in (("options", 'command="x" ' + AK), ("garbage", "not a key\n"), ("empty", "# only a comment\n"),
                               ("dup", AK + AK), ("17", "".join(f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{i:02d}exampleexampleexample\n" for i in range(17)))):
            open(os.path.join(t, "ak"), "w").write(content)
            r = self.run_topo(self.add("alice", 20001))
            self.assertNotEqual(r.returncode, 0, label)
            self.assertFalse(os.path.exists(os.path.join(self.state, "ident", "alice")), label)
        self.assertEqual(self.routes(), [])

    def test_producer_validator_agrees_with_the_real_consumer_on_refusals(self):
        self.assertEqual(self.run_topo(self.add("alice", 20001) + self.add("bob", 20002)).returncode, 0)
        r, out = self.build()
        good = json.load(open(out))
        base = self.mkbase()
        S.parse(json.dumps(good).encode(), base_dir=base)    # the unmutated producer output IS accepted (refusals below are not base-file errors)
        mut = {}
        d = json.loads(json.dumps(good)); d["extra"] = 1; mut["unknown top key"] = d
        d = json.loads(json.dumps(good)); d["schema"] = "hoss.front-bundle/v2"; mut["schema"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["uid"] = d["identities"][1]["uid"]; mut["dup uid"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["uid"] = 65534; mut["reserved base uid"] = d
        d = json.loads(json.dumps(good)); d["identities"][1]["name"] = d["identities"][0]["name"]; mut["dup name"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["backend_pin"] = "ssh-rsa AAAA"; mut["pin"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["authorized_keys"] = ['command="x" ' + AK.strip()]; mut["key options"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["authorized_keys"] = []; mut["no keys"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["relay_key"] = "nope"; mut["relay"] = d
        d = json.loads(json.dumps(good)); d["host_key"] = "nope"; mut["host key"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["uid"] = 19001; mut["low uid"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["backend_host"] = "a..b"; mut["host"] = d
        d = json.loads(json.dumps(good)); d["identities"] = []; mut["empty"] = d
        d = json.loads(json.dumps(good)); d["identities"] = [dict(good["identities"][0], name=f"u{i}", uid=20100 + i) for i in range(9)]; mut["nine"] = d
        d = json.loads(json.dumps(good)); d["identities"][0]["authorized_keys"] = [AK.strip().replace("alice@x", "c") + "A" * 700]; mut["long key"] = d
        for label, doc in mut.items():
            p = os.path.join(self.t, "m.json")
            open(p, "w").write(json.dumps(doc))
            pr = self.run_topo(f'topo_validate_bundle "{p}"\n')
            self.assertNotEqual(pr.returncode, 0, label)
            with self.assertRaises(S.StageError, msg=label):
                S.parse(json.dumps(doc).encode(), base_dir=base)
        big = os.path.join(self.t, "big.json")                                          # oversize
        open(big, "w").write(" " * (S.MAX_BUNDLE + 1))
        self.assertNotEqual(self.run_topo(f'topo_validate_bundle "{big}"\n').returncode, 0)
        self.assertEqual(self.run_topo(f'topo_validate_bundle "{out}"\n').returncode, 0)


@unittest.skipUnless(shutil.which("bash") and shutil.which("ssh-keygen") and shutil.which("flock"), "bash, ssh-keygen and flock required")
class StateLock(unittest.TestCase):
    """Public entry points (the real script, not sourced) are serialized by one bounded state lock. Fake kubectl; unrun by the agent."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-topolock-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fake, self.state = os.path.join(self.t, "fake"), os.path.join(self.t, "state")
        os.makedirs(self.fake)
        k = os.path.join(self.t, "kubectl")
        open(k, "w").write(FAKE); os.chmod(k, 0o755)
        self.k3s = os.path.join(self.t, "k3s")        # stands in for `k3s kubectl ...`: drops the leading "kubectl"
        open(self.k3s, "w").write(f'#!/bin/bash\nshift\nexec "{k}" "$@"\n'); os.chmod(self.k3s, 0o755)
        for n in ("token", "ca", "ak"):
            open(os.path.join(self.t, n), "w").write(AK if n == "ak" else n + "\n")
        self.procs = []
        self.addCleanup(self.reap)

    def reap(self):
        for p in self.procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    p.kill()
            p.wait()

    def env(self, **kw):
        e = dict(os.environ, FAKE=self.fake, HOSS_TOPO_STATE=self.state, HOSS_JUMPBOX_ASSETS=HOST, HOSS_K3S=self.k3s,
                 HOSS_TOPO_WAIT="2", HOSS_TOPO_READY_WAIT="2", HOSS_TOPO_LOCK_WAIT="60", HOSS_TOPO_FIXTURE_SEAM="1")
        e.update(kw)
        for k in [k for k, v in e.items() if v is None]:      # kw value None = variable absent
            del e[k]
        return e

    def args(self, n, uid):
        return ["add", n, str(uid), f"{self.t}/token", f"{self.t}/ca", f"{self.t}/ak"]

    def prod_add(self, n):
        return ["add", n, f"{self.t}/ak"]

    def flock_shim(self):
        """PATH shim recording the effective flock arguments, then running the real flock."""
        real = shutil.which("flock")
        d = os.path.join(self.t, "shimbin")
        os.makedirs(d, exist_ok=True)
        log = os.path.join(self.t, "flock.args")
        p = os.path.join(d, "flock")
        open(p, "w").write(f'#!/bin/bash\necho "$*" >> "{log}"\nexec "{real}" "$@"\n'); os.chmod(p, 0o755)
        return d, log

    def popen(self, *a, **kw):
        p = subprocess.Popen(["bash", TOPO, *a], env=self.env(**kw), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             start_new_session=True)
        self.procs.append(p)
        return p

    def run_t(self, *a, **kw):
        return subprocess.run(["bash", TOPO, *a], env=self.env(**kw), capture_output=True, text=True, timeout=120)

    def ident(self):
        d = os.path.join(self.state, "ident")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def test_concurrent_adds_of_same_uid_admit_exactly_one(self):
        ps = [self.popen(*self.args(n, 20001)) for n in ("alice", "bob", "carol")]
        rcs = []
        for p in ps:
            p.communicate(timeout=120)
            rcs.append(p.returncode)
        self.assertEqual(sorted(rcs).count(0), 1, rcs)
        self.assertEqual(len([d for d in self.ident() if not d.startswith(".")]), 1)
        uids = {open(os.path.join(self.state, "ident", d, "uid")).read().strip() for d in self.ident() if not d.startswith(".")}
        self.assertEqual(uids, {"20001"})
        self.assertEqual(len(os.listdir(os.path.join(self.fake, "secrets", "hoss-front"))), 1)

    def test_concurrent_adds_of_distinct_uids_all_succeed_with_coherent_state(self):
        ps = [self.popen(*self.args(f"u{i}", 20001 + i)) for i in range(4)]
        for p in ps:
            _, err = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, err)
        self.assertEqual(len(os.listdir(os.path.join(self.fake, "secrets", "hoss-front"))), 1)
        self.assertEqual([d for d in self.ident() if d.startswith(".new-")], [])

    def test_concurrent_add_and_remove_and_reconcile_complete(self):
        self.assertEqual(self.run_t(*self.args("keep", 20001)).returncode, 0)
        self.assertEqual(self.run_t(*self.args("gone", 20002)).returncode, 0)
        ps = [self.popen("remove", "gone"), self.popen(*self.args("new", 20003)), self.popen("reconcile")]
        for p in ps:
            p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0)
        self.assertEqual(sorted(os.listdir(os.path.join(self.fake, "secrets", "hoss-front"))), ["front-bundle"])
        self.assertTrue(os.path.exists(os.path.join(self.state, "ident", "keep", "uid")))

    def hold_lock(self):
        os.makedirs(self.state, exist_ok=True)
        os.chmod(self.state, 0o700)
        h = subprocess.Popen(["flock", os.path.join(self.state, ".lock"), "sleep", "30"])
        self.procs.append(h)
        for _ in range(50):          # wait until the holder really has the lock
            r = subprocess.run(["flock", "-n", os.path.join(self.state, ".lock"), "true"])
            if r.returncode != 0:
                return h
            time.sleep(0.1)
        self.fail("lock holder did not start")

    def test_lock_timeout_fails_closed_for_every_entry_without_side_effects(self):
        self.hold_lock()
        for a in (self.args("alice", 20001), ["remove", "alice"], ["reconcile"]):
            r = self.run_t(*a, HOSS_TOPO_LOCK_WAIT="1")
            self.assertNotEqual(r.returncode, 0, a)
            self.assertIn("could not acquire", r.stderr)
        self.assertEqual(self.ident(), [])
        self.assertFalse(os.path.isdir(os.path.join(self.fake, "secrets")))

    def entries(self):
        return [self.args("alice", 20001), self.prod_add("alice"), ["remove", "alice"], ["rotate", "alice"], ["reconcile"]]

    def test_effective_flock_argument_default_and_boundaries(self):
        shim, log = self.flock_shim()
        path = shim + os.pathsep + os.environ["PATH"]
        for wait, want in ((None, "-w 60 9"), ("60", "-w 60 9"), ("1", "-w 1 9"), ("30", "-w 30 9"), ("0", "-n 9")):
            with self.subTest(wait=wait):
                if os.path.exists(log):
                    os.unlink(log)
                r = self.run_t("reconcile", PATH=path, HOSS_TOPO_LOCK_WAIT=wait)
                self.assertNotIn("invalid lock wait", r.stderr)      # post-lock outcome of reconcile is irrelevant here
                self.assertEqual(open(log).read().split("\n")[0], want)

    def test_malformed_or_excessive_lock_wait_refused_before_any_effect(self):
        shim, log = self.flock_shim()
        path = shim + os.pathsep + os.environ["PATH"]
        bad = ("61", "100", "600", "99999999999999999999999999", "4294967297", "010", "060", "00", "-1", "+5", "1.5", " 5", "5 ", "",
               "0x10", "1e2", "٣", "5;id")
        for a in self.entries():
            for b in bad:
                with self.subTest(entry=a[0], wait=b):
                    r = self.run_t(*a, PATH=path, HOSS_TOPO_LOCK_WAIT=b)
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn("invalid lock wait", r.stderr)
                    self.assertFalse(os.path.exists(log), "flock must not run")
                    self.assertFalse(os.path.exists(self.state), "no state directory/lock file may be created")
                    self.assertFalse(os.path.exists(os.path.join(self.fake, "calls")), "no cluster call on refusal")

    def test_real_short_contention_every_entry_bounded_without_effects(self):
        self.hold_lock()
        for wait in ("1", "0"):
            for a in self.entries():
                with self.subTest(entry=a[0], wait=wait):
                    t0 = time.monotonic()
                    r = self.run_t(*a, HOSS_TOPO_LOCK_WAIT=wait)
                    self.assertLess(time.monotonic() - t0, 8)
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn("could not acquire", r.stderr)
        self.assertEqual(self.ident(), [])
        self.assertFalse(os.path.isdir(os.path.join(self.fake, "secrets")))
        self.assertFalse(os.path.exists(os.path.join(self.fake, "calls")))

    def test_default_ceiling_is_sixty_in_source(self):
        s = open(TOPO).read()
        self.assertIn("LOCK_WAIT=${HOSS_TOPO_LOCK_WAIT-60}", s)
        self.assertIn("LOCK_WAIT_MAX=60", s)
        self.assertNotIn(":-600", s)

    def test_lock_released_after_success_failure_and_kill(self):
        self.assertEqual(self.run_t(*self.args("alice", 20001)).returncode, 0)
        self.assertNotEqual(self.run_t(*self.args("alice", 20001)).returncode, 0)             # failing add must release the lock
        self.assertEqual(self.run_t(*self.args("bob", 20002), HOSS_TOPO_LOCK_WAIT="2").returncode, 0)
        # killed mid-flight WHILE HOLDING the lock: a slow kubectl keeps the add inside the critical section
        slow = os.path.join(self.t, "slowk3s")
        open(slow, "w").write("#!/bin/bash\nsleep 30\n"); os.chmod(slow, 0o755)
        lock = os.path.join(self.state, ".lock")
        p = self.popen(*self.args("carol", 20003), HOSS_K3S=slow)
        for _ in range(100):
            if os.path.exists(lock) and subprocess.run(["flock", "-n", lock, "true"]).returncode != 0:
                break                                                                        # the add really holds the lock
            time.sleep(0.1)
        else:
            self.fail("add never acquired the state lock")
        self.assertIsNone(p.poll())
        os.killpg(p.pid, signal.SIGKILL); p.wait()                                           # kill whole group: no child keeps the fd
        # p.wait() only reaps the outer shell; the group's other members (lock subshell, command-substitution subshells) may still be
        # dying. Bounded observable handshake: the lock must become free promptly; a real orphan holder would never release it.
        end = time.monotonic() + 10
        while subprocess.run(["flock", "-n", lock, "true"]).returncode != 0:
            if time.monotonic() >= end:
                self.fail("lock not released within 10s after kill (orphan holding the descriptor?)")
            time.sleep(0.05)
        self.assertEqual(self.run_t("reconcile", HOSS_TOPO_LOCK_WAIT="5").returncode, 0)

    def test_lock_path_symlink_and_bad_wait_refused(self):
        os.makedirs(self.state, mode=0o700)
        os.symlink(os.path.join(self.t, "elsewhere"), os.path.join(self.state, ".lock"))
        self.assertNotEqual(self.run_t("reconcile").returncode, 0)
        os.unlink(os.path.join(self.state, ".lock"))
        self.assertNotEqual(self.run_t("reconcile", HOSS_TOPO_LOCK_WAIT="x").returncode, 0)

    def test_source_posture_single_lock_at_public_entries_only(self):
        s = open(TOPO).read()
        self.assertEqual(s.count("flock -w"), 1)
        body = s[:s.index("topo_locked() {")]
        self.assertNotIn("flock", body)                 # internal functions never lock (no recursion)
        for e in ("topo_locked topo_add", "topo_locked topo_remove", "topo_locked topo_rotate", "topo_locked topo_reconcile"):
            self.assertIn(e, s)

@unittest.skipUnless(shutil.which("bash"), "bash required")
class DeliveredTokenPredicate(unittest.TestCase):
    """topo_token_wellformed: linear whole-stream 20..8192 byte alphabet check (the old counted-repetition grep needed >60s / >1GiB)."""
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-tok-")
        self.addCleanup(shutil.rmtree, self.t, True)

    def check(self, data, tool_dir=None):
        f, r = os.path.join(self.t, "token"), os.path.join(self.t, "token.chk")
        with open(f, "wb") as out:
            out.write(data)
        if os.path.exists(r):
            os.unlink(r)
        env = dict(os.environ, HOSS_TOPO_SOURCE_ONLY="1", HOSS_TOPO_STATE=os.path.join(self.t, "st"), HOSS_JUMPBOX_ASSETS=HOST)
        if tool_dir:
            env["PATH"] = tool_dir + os.pathsep + env["PATH"]
        script = f'source "{TOPO}"\ntopo_token_wellformed "{f}" "{r}"\n'
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, timeout=60).returncode == 0

    def test_boundaries(self):
        for n, ok in ((19, False), (20, True), (900, True), (8192, True), (8193, False), (0, False)):
            with self.subTest(n=n):
                self.assertEqual(self.check(b"a" * n), ok)

    def test_full_alphabet_and_synthetic_credential(self):
        self.assertTrue(self.check(b"eyJhbGciOi.synthetic_payload-~+/=" + b"A" * 40))
        self.assertTrue(self.check(b"ABCxyz0189._~+/=-" + b"b" * 10))

    def test_malformed_bytes_refused(self):
        good = b"a" * 30
        for label, d in (("newline_tail", good + b"\n"), ("newline_mid", good + b"\n" + good), ("extra_valid_line", good + b"\n" + good + b"\n"),
                         ("nul", good + b"\0" + good), ("nul_only_bad", b"\0" * 30), ("nonascii", good + "é".encode()), ("high_byte", good + b"\xff"),
                         ("space", good + b" a"), ("bang", good + b"!"), ("cr", good + b"\r"), ("colon", good + b":"), ("tail_bad_at_max", b"a" * 8191 + b"!")):
            with self.subTest(label=label):
                self.assertFalse(self.check(d))

    def test_padded_wc_count(self):
        b = os.path.join(self.t, "bsd")
        os.makedirs(b)
        tool = os.path.join(b, "wc")
        for count, ok in (("      30", True), ("  3 0", False), ("   30 junk", False), ("   19", False)):
            with self.subTest(count=count):
                with open(tool, "w") as out:
                    out.write(f"#!/bin/sh\necho '{count}'\n")
                os.chmod(tool, 0o755)
                self.assertEqual(self.check(b"a" * 30, b), ok)

    def test_command_errors_fail_closed(self):
        b = os.path.join(self.t, "bin")
        os.makedirs(b)
        for tool, body in (("tr", "exit 2"), ("wc", "exit 2"), ("wc", "echo garbage")):
            with open(os.path.join(b, tool), "w") as out:
                out.write("#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(b, tool), 0o755)
            with self.subTest(tool=tool, body=body):
                self.assertFalse(self.check(b"a" * 30, b))
            os.unlink(os.path.join(b, tool))

    def test_gate_uses_predicate_not_counted_grep(self):
        with open(TOPO) as source:
            src = source.read()
        body = src[src.index("topo_deliver_check() {"):src.index("topo_deliver_gate() {")]
        self.assertNotIn("{20,8192}", body)    # only the delivered check is corrected; the mint/seam validators are out of scope here
        self.assertEqual(src.count('topo_token_wellformed "$s/token" "$s/token.chk"'), 1)


@unittest.skipUnless(shutil.which("bash"), "bash required")
class CaptureTokenValidation(unittest.TestCase):
    """topo_rot_capture / topo_rm_cur_capture use topo_token_wellformed (no counted grep); invalid/partial capture never becomes evidence."""
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-cap-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.st, self.scr = os.path.join(self.t, "st"), os.path.join(self.t, "scr")
        os.makedirs(self.scr)
        self.bin = os.path.join(self.t, "bin")
        os.makedirs(self.bin)

    def tool(self, name, body):
        p = os.path.join(self.bin, name)
        with open(p, "w") as out:
            out.write("#!/bin/sh\n" + body + "\n")
        os.chmod(p, 0o755)

    def run_fn(self, fn, b64, preexisting=None):
        pd = os.path.join(self.st, "pending-private", "a" * 24)
        proof = os.path.join(pd, "old-epoch.token")
        if preexisting is not None:
            os.makedirs(pd, exist_ok=True)
            with open(proof, "wb") as out:
                out.write(preexisting)
        env = dict(os.environ, HOSS_TOPO_SOURCE_ONLY="1", HOSS_TOPO_STATE=self.st, HOSS_JUMPBOX_ASSETS=HOST,
                   PATH=self.bin + os.pathsep + os.environ["PATH"])
        script = (f'source "{TOPO}"\nSCR="{self.scr}"; R_rop={"a" * 24}; R_uid=20001; R_led=x; R_op=y; R_from=1; R_phase=R0\n'
                  f'tlog() {{ :; }}; topo_secret_provenance() {{ return 0; }}; topo_fetch_ca() {{ return 1; }}; topo_rm_cur_covered() {{ return 1; }}\n'
                  f'kc() {{ printf %s "{b64}"; }}\n{fn}\n')
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, timeout=60)
        return r, proof, os.path.join(pd, "rm-cur.token")

    def clean_scratch(self):
        self.assertEqual(os.listdir(self.scr), [])

    def test_rotation_valid(self):
        import base64
        tok = b"eyJhbGciOi.synthetic-" + b"A" * 60
        r, proof, _ = self.run_fn("topo_rot_capture", base64.b64encode(tok).decode())
        self.assertEqual(r.returncode, 0)
        self.assertEqual(open(proof, "rb").read(), tok)
        self.clean_scratch()
        self.assertNotIn(b"synthetic", r.stdout + r.stderr)

    def test_rotation_malformed_refused_nothing_durable(self):
        import base64
        for label, tok in (("short", b"abc"), ("newline", b"a" * 30 + b"\n" + b"a" * 30), ("nul", b"a" * 30 + b"\0"), ("big", b"a" * 8193)):
            with self.subTest(label):
                r, proof, _ = self.run_fn("topo_rot_capture", base64.b64encode(tok).decode())
                self.assertEqual(r.returncode, 1)
                self.assertFalse(os.path.exists(proof))
                self.clean_scratch()

    def test_rotation_failed_decode_with_valid_prefix_refused(self):
        self.tool("base64", 'printf %s "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; exit 1')
        r, proof, _ = self.run_fn("topo_rot_capture", "QUFB")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(proof))
        self.clean_scratch()
        self.assertNotIn(b"aaaaaaaaaaaa", r.stdout + r.stderr)

    def test_rotation_write_failure_leaves_no_proof(self):
        import base64
        self.tool("sync", "exit 1")
        r, proof, _ = self.run_fn("topo_rot_capture", base64.b64encode(b"a" * 40).decode())
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(proof))
        self.clean_scratch()

    def test_rotation_resume_accepts_only_valid_existing_proof_and_keeps_it(self):
        good = b"g" * 40
        r, proof, _ = self.run_fn("topo_rot_capture", "", preexisting=good)   # no cluster read needed
        self.assertEqual(r.returncode, 0)
        self.assertEqual(open(proof, "rb").read(), good)
        self.clean_scratch()

    def test_rotation_resume_refuses_partial_existing_proof_without_overwrite(self):
        import base64
        for bad in (b"short", b"a" * 30 + b"\n", b"a" * 8193):
            with self.subTest(bad=bad[:8]):
                shutil.rmtree(self.st, True)
                r, proof, _ = self.run_fn("topo_rot_capture", base64.b64encode(b"n" * 40).decode(), preexisting=bad)
                self.assertEqual(r.returncode, 1)
                self.assertEqual(open(proof, "rb").read(), bad)   # evidence neither replaced nor deleted
                self.clean_scratch()

    def test_removal_valid_then_malformed_and_failures(self):
        import base64
        tok = b"eyJhbGciOi.synthetic-" + b"B" * 60
        r, _, cur = self.run_fn("topo_rm_cur_capture", base64.b64encode(tok).decode())
        self.assertEqual(r.returncode, 0)
        self.assertEqual(open(cur, "rb").read(), tok)
        self.clean_scratch()
        for label, tok in (("short", b"abc"), ("newline", b"a" * 30 + b"\n"), ("nul", b"a" * 30 + b"\0"), ("big", b"a" * 8193)):
            with self.subTest(label):
                shutil.rmtree(self.st, True)
                r, _, cur = self.run_fn("topo_rm_cur_capture", base64.b64encode(tok).decode())
                self.assertEqual(r.returncode, 1)
                self.assertFalse(os.path.exists(cur))
                self.clean_scratch()
        shutil.rmtree(self.st, True)
        self.tool("base64", 'printf %s "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; exit 1')
        r, _, cur = self.run_fn("topo_rm_cur_capture", "QUFB")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(cur))
        self.clean_scratch()

    def test_no_counted_grep_left_in_captures(self):
        with open(TOPO) as source:
            src = source.read()
        self.assertNotIn("{20,8192}", src)


@unittest.skipUnless(shutil.which("bash"), "bash required")
class RemovalRecoveryEvidence(unittest.TestCase):
    """Resumed removal evidence (rm-cur.token / rm-cur.same) is validated before capture skips, before confirmation and before any deletion.
    topo_rm_cur_covered is NOT stubbed here. Synthetic tokens only."""
    TOK = b"eyJhbGciOi.synthetic-" + b"C" * 60

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="hossjb-rmr-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.st, self.scr = os.path.join(self.t, "st"), os.path.join(self.t, "scr")
        os.makedirs(self.scr)
        self.pd = os.path.join(self.st, "pending-private", "a" * 24)
        os.makedirs(self.pd)
        self.cur, self.same = os.path.join(self.pd, "rm-cur.token"), os.path.join(self.pd, "rm-cur.same")

    def run_fn(self, fn, b64="", rot_ckpt=True):
        import base64
        env = dict(os.environ, HOSS_TOPO_SOURCE_ONLY="1", HOSS_TOPO_STATE=self.st, HOSS_JUMPBOX_ASSETS=HOST)
        script = (f'source "{TOPO}"\nSCR="{self.scr}"; R_rop={"a" * 24}; R_uid=20001; R_led=x; R_op=y; R_from=1; R_phase=R6; R_nm=n\n'
                  f'tlog() {{ :; }}; topo_secret_provenance() {{ return 0; }}; topo_fetch_ca() {{ echo CA >&2; return 0; }}\n'
                  f'topo_rot_ckpt_ok() {{ return {0 if rot_ckpt else 1}; }}\n'
                  f'topo_old_rejected() {{ echo REJECT-CHECK >&2; return 1; }}\n'
                  f'kc() {{ echo KC >&2; printf %s "{base64.b64encode(self.TOK).decode()}"; }}\n{fn}\n')
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, timeout=60)

    def clean(self, r):
        self.assertEqual(os.listdir(self.scr), [])
        self.assertNotIn(b"synthetic", r.stdout + r.stderr)

    def put(self, path, data):
        with open(path, "wb") as out:
            out.write(data)

    def damaged_cases(self):
        yield "short token", {self.cur: b"abc"}
        yield "empty token", {self.cur: b""}
        yield "newline token", {self.cur: b"a" * 30 + b"\n"}
        yield "oversized token", {self.cur: b"a" * 8193}
        yield "nul token", {self.cur: b"a" * 30 + b"\0"}
        yield "empty marker", {self.same: b""}
        yield "altered marker", {self.same: b"sane\n"}
        yield "marker no newline", {self.same: b"same"}
        yield "marker extra", {self.same: b"same\nsame\n"}
        yield "both present", {self.cur: self.TOK, self.same: b"same\n"}

    def test_valid_token_and_marker_are_recognized_without_recapture(self):
        self.put(self.cur, self.TOK)
        r = self.run_fn("topo_rm_cur_capture")
        self.assertEqual(r.returncode, 0)
        self.assertNotIn(b"KC", r.stderr)                      # no cluster read: existing valid evidence is kept
        self.assertEqual(open(self.cur, "rb").read(), self.TOK)
        self.clean(r)
        os.unlink(self.cur)
        self.put(self.same, b"same\n")
        r = self.run_fn("topo_rm_cur_capture")
        self.assertEqual(r.returncode, 0)
        self.assertNotIn(b"KC", r.stderr)
        self.clean(r)

    def test_damaged_evidence_refused_before_capture_and_kept_intact(self):
        for label, files in self.damaged_cases():
            with self.subTest(label):
                for p in (self.cur, self.same):
                    if os.path.lexists(p):
                        os.unlink(p)
                for p, data in files.items():
                    self.put(p, data)
                r = self.run_fn("topo_rm_cur_capture")
                self.assertEqual(r.returncode, 1)
                self.assertNotIn(b"KC", r.stderr)              # never reaches the cluster read / recapture
                for p, data in files.items():
                    self.assertEqual(open(p, "rb").read(), data)
                self.clean(r)

    def test_symlink_evidence_refused_and_not_followed(self):
        good = os.path.join(self.t, "target")
        self.put(good, self.TOK)
        for link, target in ((self.cur, good), (self.same, good), (self.cur, os.path.join(self.t, "dangling"))):
            with self.subTest(link=os.path.basename(link)):
                for p in (self.cur, self.same):
                    if os.path.lexists(p):
                        os.unlink(p)
                os.symlink(target, link)
                r = self.run_fn("topo_rm_cur_capture")
                self.assertEqual(r.returncode, 1)
                self.assertNotIn(b"KC", r.stderr)
                self.assertTrue(os.path.islink(link))
                self.assertEqual(open(good, "rb").read(), self.TOK)
                self.clean(r)
                r = self.run_fn("topo_rm_cur_confirm")
                self.assertEqual(r.returncode, 1)
                self.assertNotIn(b"REJECT-CHECK", r.stderr)

    def test_confirm_refuses_damaged_proof_before_any_rejection_check_or_deletion(self):
        for label, files in self.damaged_cases():
            with self.subTest(label):
                for p in (self.cur, self.same):
                    if os.path.lexists(p):
                        os.unlink(p)
                for p, data in files.items():
                    self.put(p, data)
                r = self.run_fn("topo_rm_cur_confirm")
                self.assertEqual(r.returncode, 1)
                self.assertNotIn(b"REJECT-CHECK", r.stderr)    # no network rejection attempt with a damaged proof
                self.assertNotIn(b"CA", r.stderr)
                for p, data in files.items():
                    self.assertEqual(open(p, "rb").read(), data)
                self.assertFalse(os.path.exists(os.path.join(self.pd, "rm-cur.ckpt")))   # no revocation claim
                self.clean(r)

    def test_confirm_valid_token_proceeds_to_rejection_check_and_valid_marker_needs_rotation_checkpoint(self):
        self.put(self.cur, self.TOK)
        r = self.run_fn("topo_rm_cur_confirm")
        self.assertEqual(r.returncode, 1)                       # rejection stub fails: the proof is judged, nothing claimed
        self.assertIn(b"REJECT-CHECK", r.stderr)
        self.assertEqual(open(self.cur, "rb").read(), self.TOK)
        self.assertFalse(os.path.exists(os.path.join(self.pd, "rm-cur.ckpt")))
        self.clean(r)
        os.unlink(self.cur)
        self.put(self.same, b"same\n")
        self.assertEqual(self.run_fn("topo_rm_cur_confirm", rot_ckpt=True).returncode, 0)
        r = self.run_fn("topo_rm_cur_confirm", rot_ckpt=False)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(open(self.same, "rb").read(), b"same\n")

    def test_r7_terminal_state_skips_capture_even_with_damaged_evidence(self):
        self.put(self.cur, b"abc")
        r = self.run_fn('R_phase=R7; topo_rm_cur_capture')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(open(self.cur, "rb").read(), b"abc")

    def test_scratch_cleaned_when_check_fails(self):
        b = os.path.join(self.t, "bin")
        os.makedirs(b)
        with open(os.path.join(b, "tr"), "w") as out:
            out.write("#!/bin/sh\necho partial\nexit 2\n")
        os.chmod(os.path.join(b, "tr"), 0o755)
        self.put(self.cur, self.TOK)
        env_path = b + os.pathsep + os.environ["PATH"]
        script_fn = f'PATH="{env_path}"; topo_rm_cur_capture'
        r = self.run_fn(script_fn)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(open(self.cur, "rb").read(), self.TOK)
        self.clean(r)


if __name__ == "__main__":
    unittest.main()
