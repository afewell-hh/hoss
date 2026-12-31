"""#83 topology checkpoint 1: opt-in REAL-Kubernetes fixture for the (UNINSTALLED) front/per-identity-backend topology.
UNRUN by the implementer (the agent job denies python/docker); the lead runs it as a disposable diagnostic. NOT acceptance.

    cd appliance/tests && HOSS_TOPO_RUNTIME=1 HOSS_TOPO_HHFCTL=/path/to/verified/hhfctl [HOSS_TOPO_EVIDENCE=/path/ev.json] [GITHUB_SHA=<sha>] \
        timeout --kill-after=20s 1800s python3 -m unittest -f -v test_jumpbox_topology_runtime
    tools: docker (>=26), bash, jq, flock, ssh, ssh-keygen, the digest-verified static kubectl v1.37.3 on PATH, and the verified hhfctl v0.148.2
    binary (sha256 HHFCTL_SHA256) at HOSS_TOPO_HHFCTL. When opted in a missing tool, image or cluster FAILS (never skips).
    Expected result when opted in: runtime tests 01-07 (+ the 99 summary) plus the Docker-free wiring tests, 0 skipped. The evidence JSON lists every runtime test.
    Optional HOSS_TOPO_RUN_ID=<10 lowercase hex> lets CI pre-record ownership (default: random). It is validated before any docker call;
    an invalid value, or pre-existing objects already carrying that label, refuse without deleting anything. Evidence (+ .cleanup.json) is also
    written when setUpClass or cleanup fails (exception class only, whitelisted keys); the original failure is always the one raised.

What is real: the PUBLIC `host/hoss-topology` CLI (add / reconcile, its real flock lock and real kubectl calls; no sourcing, no test-only
mode) driving a REAL pinned rancher/k3s server (one fresh owned container). A thin K3S wrapper only enters that container
(`docker exec kubectl`). The PRODUCTION Containerfile / Containerfile.front and shipped topology.yaml / backend.yaml.tmpl are used unchanged;
the two images are built locally, loaded by k3s' airgap import (exact production names localhost/hoss-jumpbox:appliance and
localhost/hoss-front:appliance) and never pushed. Per-identity credentials are minted with the real API (ServiceAccount + TokenRequest +
ClusterRoleBinding to the shipped hoss-operator role); cluster-admin stays inside the control container (the k3s container itself) and is
never mounted into any frontend/backend pod. Two backends get their own size/inode-limited tmpfs at the shipped local-PV paths
(/var/lib/hoss/jumpbox-home/mnt/<name>.<uid>, `.tmp` inside, mounted before any pod starts, alive until the container is removed).
The shipped front stays at replicas 0 until the fixture, after backend readiness and the verified whole front-bundle, scales it to 1.
A real OpenSSH client then goes through the production frontend to each backend.

Honest limits: bootstrap needs registry egress (pinned alpine + rancher/k3s digests, and k3s system images pause/coredns): image provenance
is recorded; this is NOT offline acceptance. Consumes externally minted credentials: no revocation/refresh, audit attribution, host-agent /
installer wiring, reboot, Flatcar, 8-identity or resource-capacity claims. Privilege (privileged container, bind of the private fixture
dir read-only) is confined to the owned k3s container; frontend/backend pods keep the shipped capability/resource/network/private-PID settings.
Every fixture object carries the unique label hossjb-topo=<run>; cleanup enumerates by that label (a failed enumeration is NOT absence) and
independently re-verifies absence. Evidence never contains keys, tokens, kubeconfigs or the front bundle (only hashes/IDs/outcomes).
"""
import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import struct
import signal
import shlex
import stat
import subprocess
import tempfile
import time
import unittest
import uuid

from helpers import ROOT
from test_jumpbox_broker_runtime import BASE, QueryFailed, sh, sha, source_identity
from test_jumpbox_backend_runtime import K3S_IMAGE, KUBECTL_SHA256

HOST = os.path.join(ROOT, "jumpbox", "host")
IMG = os.path.join(ROOT, "jumpbox", "image")
TOPO = os.path.join(HOST, "hoss-topology")
ON = os.environ.get("HOSS_TOPO_RUNTIME") == "1"
HHFCTL_SHA256 = "36fb8aa8d9e48349e09013e5fa4f08f253d0de6a8076947fafa1c12172eafc3f"   # verified hhfctl v0.148.2 linux/amd64 binary
DEADLINE = 1700
LABEL_KEY = "hossjb-topo"
BACKEND_IMAGE, FRONT_IMAGE = "localhost/hoss-jumpbox:appliance", "localhost/hoss-front:appliance"
BACKEND_SRC = ("Containerfile", "sshd_config", "entrypoint.sh", "hoss-session", "sshd_config.backend", "hoss-backend-entry")
FRONT_SRC = ("Containerfile.front", "sshd_config.front", "hoss_broker.py", "hoss_front_stage.py", "hoss_front_entry.py", "hoss_front_client.py")
IDENTITIES = (("alice", 20001), ("bob", 20002))
SLOT_ROOT = "/var/lib/hoss/jumpbox-home/mnt"
SLOT_MOUNT_OPTS = "size=16m,nr_inodes=2048,mode=0755"
FRONT_CAPEFF = "00000000000400e1"     # CHOWN SETUID SETGID SYS_CHROOT KILL
BACKEND_CAPEFF = "00000000000400c1"   # CHOWN SETUID SETGID SYS_CHROOT
RUNTIME_TESTS = ("test_01_add_two_identities_publish_whole_bundle", "test_02_reconcile_is_idempotent",
                 "test_03_enable_front_and_route_ssh_to_distinct_backends", "test_04_isolation_configured_and_actual",
                 "test_05_pid_namespaces_per_identity", "test_05b_operator_limits_measured_in_admitted_contexts",
                 "test_05c_positive_backend_workload_with_extra_session", "test_06_remove_replaces_all_pods_and_retires_uid",
                 "test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete",
                 "test_06c_seed_lifecycle_and_replay_real_cluster",
                 "test_07_invalid_credential_never_ready_nothing_published", "test_99_all_runtime_checks_ran")
# Fixture-seam negative case. Its uid is deliberately NOT the next allocator value: test_06b's production `add` takes the next uid
# (20003 on a fresh run) from the helper's own allocator and must never collide with this fixture identity.
INVALID_IDENTITY = ("carol", 20010)    # fresh name+uid (never the retired bob/20002); fixture-only, never a real credential
PRODUCER_NAME = "dave"
SEED_NAME = "erin"      # seed lifecycle identity: distinct from alice, retired bob, dave and carol/20010
PRODUCER_TTL_MIN, PRODUCER_TTL_MAX = 1860, 3720   # helper's own bounds: cadence 600 + work 1020 + 2*skew 120 .. 3600 + skew 120
# Passes the producer's non-empty check but NOT the backend entry's token charset rule (spaces): the entry exits 65 before sshd starts.
INVALID_TOKEN = b"hossjb invalid fixture credential (not a token)\n"
ENTRY_VALIDATION_EXIT = 65


class _Deadline(Exception):
    pass


RUN_ID_RE = re.compile(r"[0-9a-f]{10}")
# Only these top-level keys can ever reach the evidence files (hashes/IDs/outcomes; never keys, tokens, kubeconfigs or bundle bytes).
EVIDENCE_KEYS = frozenset({"schema", "installed", "run", "base", "k3s_image", "k3s_image_id", "kubectl_sha256", "hhfctl_sha256", "hashes",
                           "tests", "created_container_ids", "limits", "source", "setup", "setup_complete", "outcome", "cleanup",
                           "bundle_sha256", "backend_pods_ready", "ssh_identities", "isolation", "pid_namespaces", "front_ssh_wait", "lifecycle",
                           "invalid_credential", "producer", "seed", "operator_limits", "workload"})


def resolve_run_id(env=None):
    """HOSS_TOPO_RUN_ID (CI pre-records ownership) must be exactly 10 lowercase hex chars; unset => fresh random id. Raises BEFORE
    anything is created or deleted; an invalid value is never normalised or truncated."""
    env = os.environ if env is None else env
    v = env.get("HOSS_TOPO_RUN_ID")
    if v is None:
        return uuid.uuid4().hex[:10]
    if not RUN_ID_RE.fullmatch(v):
        raise ValueError("HOSS_TOPO_RUN_ID must be exactly 10 lowercase hex characters")
    return v


HOST_NS_FLAGS = ("hostPID", "hostNetwork", "hostIPC")


def pod_flag(spec, key):
    """API objects omit default-false booleans: omitted -> False; anything non-boolean is rejected (never coerced)."""
    v = spec.get(key, False)
    if not isinstance(v, bool):
        raise AssertionError(f"{key} must be a boolean")
    return v


def require_source_match(ev, ident):
    """Record the source identity truthfully, then refuse a MISMATCH before any resource is built or mutated."""
    sha_, chk = ident
    ev["source"] = {"sha": sha_, "sha_check": chk}
    if chk == "MISMATCH":
        raise AssertionError("source identity mismatch (GITHUB_SHA != checkout HEAD); refusing to build or mutate anything")


def preflight_label_clear(reaper):
    """Refuse (touching nothing) when ANY object already carries this run label: we cannot tell ours from foreign. A failed
    enumeration also refuses (QueryFailed propagates)."""
    for kind in reaper.ORDER:
        if reaper.enum(kind):
            raise AssertionError(f"collision: {kind} objects already carry this run label; refusing to touch them")


def sanitized(ev):
    return {k: ev[k] for k in sorted(EVIDENCE_KEYS) if k in ev}


def write_evidence(path, ev, run_id, cleanup):
    if not path:
        return
    with open(path, "w") as f:
        json.dump(sanitized(ev), f, indent=1, sort_keys=True)
    with open(path + ".cleanup.json", "w") as f:
        json.dump({"run": run_id, "cleanup": cleanup}, f, indent=1, sort_keys=True)


def _identity(x):
    """(major, minor, inode) of non-negative ints (bool excluded) or None."""
    if isinstance(x, (tuple, list)) and len(x) == 3 and all(type(v) is int and v >= 0 for v in x):
        return tuple(x)
    return None


def loop_release_check(tracked, observe):
    """Fixed-code verdict (None = verified released) for explicitly tracked backing-file identities. One observation, no retries.
    tracked: sequence of (dev_major, dev_minor, inode); observe(): {"complete": True, "entries": [(major, minor, inode), ...]} read-only.
    Release is never inferred from container removal, paths or loop numbers: only from a complete observation lacking every identity."""
    if not isinstance(tracked, (tuple, list, set, frozenset)):
        return "tracked_malformed"
    ids = [_identity(t) for t in tracked]
    if any(i is None for i in ids):
        return "tracked_malformed"
    if len(set(ids)) != len(ids):
        return "tracked_duplicate"
    if not ids:
        return None
    if not callable(observe):
        return "loop_observation_unavailable"
    try:
        obs = observe()
    except TimeoutError:
        return "loop_observation_timeout"
    except Exception:
        return "loop_observation_failed"
    if not isinstance(obs, dict) or set(obs) != {"complete", "entries"} or not isinstance(obs["entries"], (tuple, list)):
        return "loop_observation_malformed"
    seen = [_identity(e) for e in obs["entries"]]
    if any(s is None for s in seen):
        return "loop_observation_malformed"
    if obs["complete"] is not True:
        return "loop_observation_incomplete"
    if len(set(seen)) != len(seen):
        return "loop_observation_duplicate"
    if set(ids) & set(seen):
        return "loop_backing_still_attached"
    return None


# ---- Linux backing-identity domain -------------------------------------------------------------------------------------------------
# Identity = (backing filesystem device major, minor, backing inode). It is NOT the loop device's own major:minor (loop devices are 7:N)
# and not a path or loop number. The only source is the kernel's LOOP_GET_STATUS64 answer for each attached loop device (read-only open,
# read-only ioctl); /sys/block/loopN/loop/ only enumerates which devices are attached. Never guessed from paths or `losetup` text.
LOOP_GET_STATUS64 = 0x4C05
LOOP_MAJOR = 7
_STATUS64 = struct.Struct("<QQQQQIIII64s64s32s2Q")       # struct loop_info64
assert _STATUS64.size == 232
LOOP_NAME_RE = re.compile(r"loop(0|[1-9][0-9]{0,5})")
MAX_LOOP_DEVICES = 1024
OBSERVE_DEADLINE = 5.0
BACKING_FS_TYPES = frozenset({"ext2", "ext3", "ext4", "xfs", "tmpfs"})   # st_dev == superblock dev; anything else is an uncertain domain
MISSING_CODES = frozenset({
    "loop_driver_not_visible", "sysfs_unreadable", "too_many_devices", "device_node_invalid", "status_query_failed",
    "status_domain_mismatch", "attached_set_changed", "device_reattached", "identity_unencodable", "unsupported_backing_fs",
    "loop_inventory_empty", "loop_name_invalid", "entry_unreadable"})
MAX_LOOP_NUMBER = (1 << 20) - 1                          # kernel minor space for loop devices


def _new_decode_dev(dev):
    """Inverse of the kernel's huge/new_encode_dev (the encoding lo_device uses)."""
    return (dev & 0xfff00) >> 8, (dev & 0xff) | ((dev >> 12) & 0xfff00)


def decode_status64(buf, number):
    """(backing_major, backing_minor, backing_inode) from a raw loop_info64 for loop device `number`, else None (never guessed)."""
    if len(buf) != _STATUS64.size:
        return None
    dev, ino, _rdev, _off, _lim, num, *_rest = _STATUS64.unpack(bytes(buf))
    if num != number or dev >> 32:
        return None
    major, minor = _new_decode_dev(dev)
    return major, minor, ino


def tracked_backing_identity(path, mountinfo="/proc/self/mountinfo"):
    """Identity of a private fixture backing file, taken from the file itself (stat), registered BEFORE any attach.
    Raises ValueError('unsupported_backing_fs') if the filesystem's st_dev cannot be shown to equal the superblock device the kernel
    reports in lo_device (unknown mount, btrfs/overlay/fuse/nfs...). No path is placed in the message."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("unsupported_backing_fs")
    major, minor = os.major(st.st_dev), os.minor(st.st_dev)
    if _new_decode_dev(((minor & 0xff) | (major << 8) | ((minor & ~0xff) << 12))) != (major, minor):
        raise ValueError("unsupported_backing_fs")
    fstypes = set()
    try:
        with open(mountinfo) as f:
            for line in f:
                left, sep, right = line.partition(" - ")
                fields = left.split()
                if sep and len(fields) >= 3 and fields[2] == f"{major}:{minor}":
                    fstypes.add(right.split()[0])
    except OSError:
        raise ValueError("unsupported_backing_fs")
    if not fstypes or not fstypes <= BACKING_FS_TYPES:
        raise ValueError("unsupported_backing_fs")
    return (major, minor, st.st_ino)


HOME_IMAGE_LAYOUT = ("installer-state", "jumpbox-home", "home.img")    # mirrors the installer's $WORK/state/jumpbox-home/home.img, under the owned fixture


def stage_home_image(fx, tracked, mountinfo="/proc/self/mountinfo"):
    """Create an exclusive, private, empty regular parent image under the owned fixture dir `fx` (no format, no attach, no mount, not
    exposed to any container) and register its backing identity in `tracked` BEFORE returning (i.e. before any exposure). Never adopts an
    existing path: creation is O_EXCL|O_NOFOLLOW and every directory is created fresh (0700). Ownership ambiguity (not a private regular
    single-link file of this uid, or the path identity differing from the open file's) raises ValueError and registers nothing."""
    d = fx
    for part in HOME_IMAGE_LAYOUT[:-1]:
        d = os.path.join(d, part)
        os.mkdir(d, 0o700)
    p = os.path.join(d, HOME_IMAGE_LAYOUT[-1])
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_uid != os.getuid()):
            raise ValueError("home_image_ownership")
        ident = tracked_backing_identity(p, mountinfo)
        if ident != (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino):
            raise ValueError("home_image_ownership")
        tracked.append(ident)
    finally:
        os.close(fd)
    return p, ident


def _query_status64(dev_root, name, number):
    """Default per-device query: read-only open of a real 7:N block node, read-only LOOP_GET_STATUS64. FileNotFoundError / ENXIO => not
    attached (reported as such); every other failure propagates and makes the observation incomplete."""
    p = os.path.join(dev_root, name)
    fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISBLK(st.st_mode) or (os.major(st.st_rdev), os.minor(st.st_rdev)) != (LOOP_MAJOR, number):
            raise OSError(errno.ENODEV, "device_node_invalid")
        buf = bytearray(_STATUS64.size)
        fcntl.ioctl(fd, LOOP_GET_STATUS64, buf, True)
    finally:
        os.close(fd)
    ident = decode_status64(buf, number)
    if ident is None:
        raise OSError(errno.EPROTO, "status_domain_mismatch")
    return ident


class _Coverage(Exception):
    """Observation lacks positive coverage; .args[0] is a fixed code (never a path)."""


class LinuxLoopObserver:
    """Bounded, read-only observer for cleanup_report. One call = one observation (no retries). Returns
    {"complete": bool, "entries": [(backing_major, backing_minor, backing_inode), ...]} and sets .last_missing to a fixed code when
    incomplete. complete=True only if ALL hold: the loop driver is visible; /sys/block listing succeeded; the number of attached devices is
    bounded; every attached device answered the kernel status query with a matching loop number (or was verifiably detached meanwhile);
    and a second enumeration shows no attached device that was not successfully read (no omitted or newly attached rows).
    An empty result is therefore only ever credited when the driver and a successful enumeration are positively visible."""

    def __init__(self, sysfs="/sys", dev_root="/dev", query=None, deadline=OBSERVE_DEADLINE, clock=time.monotonic, stat_fn=os.stat,
                 listdir_fn=os.listdir):
        self.sysfs, self.dev_root, self.deadline, self.clock, self.stat_fn = sysfs, dev_root, deadline, clock, stat_fn
        self.listdir_fn = listdir_fn
        self.query = query or (lambda name, number: _query_status64(self.dev_root, name, number))
        self.last_missing = None

    def _incomplete(self, code):
        self.last_missing = code
        return {"complete": False, "entries": []}

    def _attached(self):
        """Sorted loop device names with an attached `loop/` sysfs dir. Every candidate is probed with an error-preserving stat: only a
        definite ENOENT/ENOTDIR means 'not attached'; any other error makes coverage unknown. Raises OSError if the listing cannot be
        read, _Coverage for an empty inventory, lookalike/out-of-domain names or unreadable entries."""
        blk = os.path.join(self.sysfs, "block")
        names = []
        for n in os.listdir(blk):
            if n.startswith("loop"):
                if not LOOP_NAME_RE.fullmatch(n) or int(n[4:]) > MAX_LOOP_NUMBER:
                    raise _Coverage("loop_name_invalid")
                names.append(n)
        if not names:
            raise _Coverage("loop_inventory_empty")      # an empty inventory proves nothing about attachment
        if len(names) > MAX_LOOP_DEVICES:
            raise OverflowError("too_many_devices")
        attached = []
        for n in sorted(names):
            try:
                st = self.stat_fn(os.path.join(blk, n, "loop"))
            except (FileNotFoundError, NotADirectoryError):
                # ENOENT/ENOTDIR on the nested path cannot tell an absent child from a failed parent (regular file or dangling link at
                # the device name). 'Not attached' is credited only if the resolved device directory itself enumerates successfully
                # and does not list `loop`.
                try:
                    listing = self.listdir_fn(os.path.join(blk, n))
                except OSError:
                    raise _Coverage("entry_unreadable")
                if "loop" in listing:
                    raise _Coverage("entry_unreadable")  # raced into existence: not a clean absence
                continue                                 # positively not attached
            except OSError:
                raise _Coverage("entry_unreadable")
            if not stat.S_ISDIR(st.st_mode):
                raise _Coverage("entry_unreadable")
            attached.append(n)
        return attached

    def __call__(self):
        self.last_missing = None
        end = self.clock() + self.deadline

        def tick():
            if self.clock() > end:
                raise TimeoutError("observer deadline")
        if not os.path.isdir(os.path.join(self.sysfs, "module", "loop")):
            return self._incomplete("loop_driver_not_visible")
        try:
            first = self._attached()
        except _Coverage as e:
            return self._incomplete(e.args[0])
        except OverflowError:
            return self._incomplete("too_many_devices")
        except OSError:
            return self._incomplete("sysfs_unreadable")
        entries, read = [], set()
        for name in first:
            tick()
            number = int(name[4:])
            try:
                ident = self.query(name, number)
            except (FileNotFoundError, ProcessLookupError):
                continue                          # vanished: only credited if the second enumeration does not list it again
            except OSError as e:
                if e.errno == errno.ENXIO:
                    continue
                return self._incomplete("device_node_invalid" if e.errno == errno.ENODEV else
                                        "status_domain_mismatch" if e.errno == errno.EPROTO else "status_query_failed")
            ident = _identity(ident)
            if ident is None:
                return self._incomplete("status_domain_mismatch")
            entries.append(ident)
            read.add(name)
        tick()
        try:
            second = self._attached()
        except _Coverage as e:
            return self._incomplete(e.args[0])
        except OverflowError:
            return self._incomplete("too_many_devices")
        except OSError:
            return self._incomplete("sysfs_unreadable")
        if not set(second) <= set(first):
            return self._incomplete("attached_set_changed")
        if not set(second) <= read:
            return self._incomplete("device_reattached")
        return {"complete": True, "entries": sorted(entries)}      # duplicates preserved: loop_release_check refuses ambiguity


def cleanup_report(owned, reaper, fx, tracked_backing=None, observe_loops=None):
    """Remove only what this run owns. Not owned (invalid/colliding id, nothing created) => nothing is deleted and absence is NOT claimed.
    With tracked_backing (registered before each attach) the private dir (which holds the backing files) is deleted only after a valid,
    complete, read-only loop observation, taken after the reaper, shows no tracked identity. Otherwise it is kept and absence not claimed."""
    if not owned or reaper is None:
        return {"skipped": True, "nothing_owned": True, "removed": {}, "errors": [], "remaining": {}, "verified_absent": False}
    rep = reaper.reap()
    if tracked_backing is not None:
        # A surviving worker could attach an image after the snapshot.
        if rep.get("verified_absent") is not True or rep.get("errors"):
            rep.setdefault("errors", []).append("loop_reaper_unverified")
            rep["verified_absent"] = rep["loop_release_verified"] = False
            if fx:
                rep["private_dir_removed"] = False
            return rep
        try:
            code = loop_release_check(tracked_backing, observe_loops)
        except BaseException:           # cancellation: never delete, then let it propagate
            rep.setdefault("errors", []).append("loop_observation_cancelled")
            rep["verified_absent"] = False
            rep["loop_release_verified"] = False
            if fx:
                rep["private_dir_removed"] = False
            raise
        rep["loop_release_verified"] = code is None
        if code:
            rep.setdefault("errors", []).append(code)
            miss = getattr(observe_loops, "last_missing", None)
            if code == "loop_observation_incomplete" and miss in MISSING_CODES:
                rep["errors"].append("loop_missing:" + miss)      # fixed-code reason only; never paths or raw output
            rep["verified_absent"] = False
            if fx:
                rep["private_dir_removed"] = False
            return rep
    if fx:
        shutil.rmtree(fx, ignore_errors=True)
        rep["private_dir_removed"] = not os.path.exists(fx)
        rep["verified_absent"] = rep["verified_absent"] and rep["private_dir_removed"]
    return rep


def finish(state, cleanup, write):
    """Cleanup then evidence, each failure recorded and neither raised (callers decide). Returns the cleanup report."""
    try:
        rep = cleanup()
    except Exception as e:      # never fabricate absence; never mask an earlier error
        rep = {"errors": ["cleanup_exception:" + type(e).__name__], "verified_absent": False}
    state.ev["cleanup"] = rep
    t = state.ev.get("tests", {})
    if (state.ev.get("setup") or {}).get("outcome") == "failed":
        state.ev["outcome"] = "setup_failed"
    else:
        state.ev["outcome"] = "passed" if t and all(v == "pass" for v in t.values()) else "failed"
    try:
        write()
        rep["evidence_written"] = True
    except Exception:
        rep["evidence_written"] = False
    return rep


def setup_with_evidence(state, boot, cleanup, write, restore):
    """Run boot(). On ANY failure: record a sanitized outcome (exception class only), stop timers/handlers, clean up, write the evidence
    and re-raise the ORIGINAL error (tearDownClass never runs after a failed setUpClass)."""
    try:
        boot()
    except BaseException as e:
        state.ev["setup"] = {"outcome": "failed", "error_type": type(e).__name__}
        try:
            restore()
        except Exception:
            pass
        finish(state, cleanup, write)
        raise
    state.ev["setup"] = {"outcome": "ok"}
    state.ev["setup_complete"] = True


def absent(kind, ref, runner=sh):
    """True = verified absent; False = exists. Any other failure (daemon down, permission) raises: a failed query is NOT absence."""
    if kind == "network":
        # `network inspect` error wording varies by CLI version: use a SUCCESSFUL listing and exact-name membership instead.
        r = runner("docker", "network", "ls", "--format", "{{.Name}}", timeout=60)
        if r.returncode != 0:
            raise QueryFailed(f"network ls for {ref}")
        return ref not in r.stdout.decode().split()
    r = runner("docker", kind, "inspect", ref, timeout=60)
    if r.returncode == 0:
        return False
    if b"No such" in (r.stderr or b""):
        return True
    raise QueryFailed(f"{kind} inspect {ref}")


class Reaper:
    """Removes ONLY objects carrying this run's unique label, then independently re-enumerates. Enumeration failures are recorded,
    nothing is deleted by name, and absence is never inferred from a failed query."""
    KINDS = {"container": (("ps", "-aq"), ("rm", "-f", "-v")), "network": (("network", "ls", "-q"), ("network", "rm")),
             "volume": (("volume", "ls", "-q"), ("volume", "rm", "-f")), "image": (("images", "-aq"), ("rmi", "-f"))}
    ORDER = ("container", "network", "volume", "image")

    def __init__(self, run_id, runner=sh):
        self.filt = f"label={LABEL_KEY}={run_id}"
        self.runner = runner

    def enum(self, kind):
        r = self.runner("docker", *self.KINDS[kind][0], "--filter", self.filt, timeout=60)
        if r.returncode != 0:
            raise QueryFailed(f"enumerate {kind}")
        return sorted(set(r.stdout.decode().split()))

    def reap(self):
        rep = {"removed": {}, "errors": [], "remaining": {}, "verified_absent": False}
        for kind in self.ORDER:
            try:
                ids = self.enum(kind)
            except QueryFailed:
                rep["errors"].append(f"enumerate_{kind}")
                continue
            for i in ids:
                r = self.runner("docker", *self.KINDS[kind][1], i, timeout=60)
                if r.returncode != 0:
                    rep["errors"].append(f"remove_{kind}")
            rep["removed"][kind] = len(ids)
        ok = True
        for kind in self.ORDER:     # independent second enumeration
            try:
                left = self.enum(kind)
            except QueryFailed:
                rep["errors"].append(f"verify_{kind}")
                ok = False
                continue
            rep["remaining"][kind] = len(left)
            ok = ok and not left
        rep["verified_absent"] = ok and not rep["errors"]
        return rep


def ssh_argv(key, kh, ip, user, cmd):
    return ["ssh", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentityAgent=none", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR", f"{user}@{ip}", cmd]


SSH_FAIL_CATEGORIES = ("ok", "client_timeout", "host_key_mismatch", "auth_denied", "connection_refused", "no_route", "connect_timeout",
                       "closed_or_reset", "other")


def classify_ssh_failure(rc, err):
    """Allowlisted, fixed category for one failed ssh attempt. Never returns or embeds the raw stderr."""
    if rc == 0:
        return "ok"
    if rc == 124:
        return "client_timeout"
    e = (err or "").lower()
    for cat, needles in (("host_key_mismatch", ("host key verification failed", "remote host identification has changed", "no ed25519 host key is known")),
                         ("auth_denied", ("permission denied",)),
                         ("connection_refused", ("connection refused",)),
                         ("no_route", ("no route to host", "network is unreachable")),
                         ("connect_timeout", ("timed out",)),
                         ("closed_or_reset", ("connection closed", "connection reset", "kex_exchange_identification", "broken pipe"))):
        if any(n in e for n in needles):
            return cat
    return "other"


def poll_ssh(attempt, secs, step, sleep=time.sleep, clock=time.time):
    """attempt() -> (rc, stdout, stderr). Polls until rc==0 or the deadline. Returns (ok, attempts, last_rc, last_category)."""
    end = clock() + secs
    n, rc, cat = 0, None, None
    while clock() < end:
        n += 1
        try:
            rc, _out, err = attempt()
        except subprocess.TimeoutExpired:
            rc, err = 124, ""
        cat = classify_ssh_failure(rc, err)
        if rc == 0:
            return True, n, rc, cat
        sleep(step)
    return False, n, rc, cat


PIDNS_RE = re.compile(r"pid:\[(\d{1,20})\]")


def parse_pidns(text):
    """`readlink /proc/self/ns/pid` output -> the namespace inode as a string. Exactly one well-formed `pid:[N]` line, else AssertionError."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if len(lines) != 1 or not PIDNS_RE.fullmatch(lines[0]):
        raise AssertionError("unexpected PID namespace output")
    return PIDNS_RE.fullmatch(lines[0]).group(1)


def check_pidns_boundary(front, backends, control, observed):
    """front/control: inode str; backends: {name: inode} (name -> backend pod); observed: {operator: (backend_name, inode seen over SSH)}.
    Requires every namespace (front, each backend, control) to be pairwise distinct and each operator to have observed exactly its own
    assigned backend's namespace. Returns the sanitized outcome (inode ids only)."""
    ids = {"front": front, "control": control, **{"backend:" + k: v for k, v in backends.items()}}
    if len(set(ids.values())) != len(ids):
        raise AssertionError("PID namespaces are not pairwise distinct: " + ", ".join(sorted(ids)))
    for op, (be, seen) in observed.items():
        if be not in backends:
            raise AssertionError(f"operator {op} has no assigned backend")
        if seen != backends[be]:
            raise AssertionError(f"operator {op} did not observe its assigned backend's PID namespace")
    return {"front": front, "control": control, "backends": dict(backends),
            "operators": {op: {"backend": be, "ns": seen} for op, (be, seen) in observed.items()}, "distinct": True}


SESSION_SECS = 300         # a benign `sleep` session never outlives this, whatever happens to the test; long enough that natural expiry
                           # cannot fall inside the removal helper + observation window (see judge_session_end)
SESSION_EXPIRY_MARGIN = 10  # an end this close to natural expiry is not attributable to removal
CONTAINER_ID_RE = re.compile(r"^[a-z0-9]+://([0-9a-f]{12,128})$")


def summarize_pods(pods):
    """{pod name: pod object} -> {name: {"uid": metadata.uid, "containers": sorted 12-hex container IDs}}. Allowlisted IDs only; the
    containerID scheme prefix is stripped and anything not well-formed is refused (never echoed)."""
    out = {}
    for name, p in pods.items():
        cs = []
        for c in (p.get("status") or {}).get("containerStatuses") or []:
            m = CONTAINER_ID_RE.match(c.get("containerID") or "")
            if not m:
                raise AssertionError("pod container ID missing or malformed")
            cs.append(m.group(1)[:12])
        out[name] = {"uid": p["metadata"]["uid"], "containers": sorted(cs)}
    return out


def check_replacement(old_front, new_front, old_backend, new_backend, removed, kept):
    """Removal/replacement lifecycle (pure). removed/kept: backend pod names. Every OLD front/backend Pod and container identity must be gone
    (new uid + disjoint container IDs for survivors, absent for the removed backend) and the replacements must be exactly the expected set."""
    if set(old_backend) != set(removed) | set(kept):
        raise AssertionError("old backend inventory does not match the removed+kept identities")
    if set(new_backend) != set(kept):
        raise AssertionError("replacement backend set is not exactly the remaining identities")
    for name in removed:
        if name in new_backend:
            raise AssertionError("removed identity's backend Pod still exists")
    old_ids = {v["uid"] for v in list(old_front.values()) + list(old_backend.values())}
    old_ctr = {c for v in list(old_front.values()) + list(old_backend.values()) for c in v["containers"]}
    if not old_ctr or not all(v["containers"] for v in list(old_front.values()) + list(old_backend.values())):
        raise AssertionError("old inventory lacks container IDs")
    if len(new_front) != 1:
        raise AssertionError("expected exactly one replacement front Pod")
    for name, v in list(new_front.items()) + list(new_backend.items()):
        if not v["containers"]:
            raise AssertionError("replacement Pod has no container ID")
        if v["uid"] in old_ids or set(v["containers"]) & old_ctr:
            raise AssertionError("a replacement reuses an old Pod or container identity")
    return {"old_front": old_front, "new_front": new_front, "old_backend": old_backend, "new_backend": new_backend,
            "removed": sorted(removed), "kept": sorted(kept), "all_old_identities_gone": True}


def session_argv(key, kh, ip, user, secs=SESSION_SECS):
    """Benign, self-expiring session: prints a marker line then sleeps at most `secs`. Keepalives make a dropped front visible quickly."""
    a = ssh_argv(key, kh, ip, user, f"echo SESSION-UP; exec sleep {int(secs)}")
    return a[:1] + ["-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2"] + a[1:]


# ---- operator limit measurement + positive workload (component evidence; NOT installed/offline acceptance) -------------------------------
# Expected per-context limits (soft == hard), tied by TopologyFixtureWiring to hoss_broker.py / hoss-backend-entry.
FRONT_OP_LIMITS = {"nproc": "80", "nofile": "64"}          # frontend operator uid (sshd post-auth session, sh, hoss-front client)
FRONT_TRANSPORT_LIMITS = {"nproc": "40", "nofile": "64"}   # transport uid 19001
BACKEND_OP_LIMITS = {"nproc": "64", "nofile": "256"}       # backend operator (the SSH session's own shell)
TRANSPORT_UID = 19001
WORKLOAD_TASKS = 20       # legitimate backend workload: >= 16 (the old frontend limit) and far below 64
WORKLOAD_SECS = 120       # every workload/session process self-expires; teardown kills the owned ssh clients anyway
def judge_backend_limits(out):
    """Pure. `ulimit -Su/-Hu/-Sn/-Hn` printed by the admitted backend shell as k=v lines -> soft and hard must both match."""
    a = kv(out)
    want = {"su": BACKEND_OP_LIMITS["nproc"], "hu": BACKEND_OP_LIMITS["nproc"], "sn": BACKEND_OP_LIMITS["nofile"], "hn": BACKEND_OP_LIMITS["nofile"]}
    if {k: a.get(k) for k in want} != want:
        raise AssertionError("backend operator limits differ from expected soft/hard values")
    return {"nproc": [a["su"], a["hu"]], "nofile": [a["sn"], a["hn"]]}


FINISH_EXIT = 37          # distinct exit of the controlled normal completion (relayed by the broker only after waitpid + release)
FINISH_TIMEOUT_EXIT = 38  # the finisher's own bounded wait expired: NOT a controlled completion
BUSY_DIAG = "hoss-front: refused (busy)"
LIVE_MIN, LIVE_MAX = 16, 63
LIVE_MARGIN = 20          # every check must happen at least this many seconds before the workload's own expiry
FRONT_LIMITS_STATUS = {"status": "blocked", "reason": (
    "the admitted front client's own soft/hard NPROC/NOFILE cannot be read without enumerating other processes or changing the "
    "production client bytes; the unmeasured front limits are not claimed")}


def workload_argv(key, kh, ip, user, tasks=WORKLOAD_TASKS, secs=WORKLOAD_SECS):
    """One benign, self-expiring backend workload run by the session's OWN shell: `tasks` bounded sleeps (its own children), then a marker
    and, every 3 s until `secs` elapsed, a bounded liveness acknowledgment `LIVE <n>` where n counts only those own children still alive
    (kill -0). It ends by itself (exit 0) and its children self-expire."""
    tasks, secs = int(tasks), int(secs)
    if not LIVE_MIN <= tasks <= 40 or not 30 <= secs <= 300:
        raise ValueError("workload outside the benign envelope")
    cmd = (f"pids=''; i=0; while [ $i -lt {tasks} ]; do sleep {secs} & pids=\"$pids $!\"; i=$((i+1)); done; "
           f"live() {{ n=0; for p in $pids; do kill -0 $p 2>/dev/null && n=$((n+1)); done; echo $n; }}; echo SESSION-UP; t=0; "
           f"while [ $t -lt {secs} ]; do echo \"LIVE $(live)\"; sleep 3; t=$((t+3)); done; exit 0")
    a = ssh_argv(key, kh, ip, user, cmd)
    return a[:1] + ["-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2"] + a[1:]


def finisher_argv(key, kh, ip, user):
    """A session that stays up until the fixture writes one line to its stdin, then exits FINISH_EXIT (controlled normal completion).
    Its own bounded wait (100 s) exits FINISH_TIMEOUT_EXIT instead, which the judge rejects."""
    cmd = f"echo SESSION-UP; read -t 100 x || exit {FINISH_TIMEOUT_EXIT}; exit {FINISH_EXIT}"
    a = ssh_argv(key, kh, ip, user, cmd)
    return a[:1] + ["-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2"] + a[1:]


def judge_busy_refusal(rc, out, err, seconds):
    """The 5th concurrent session of one identity: status EXACTLY 75, stdout empty, stderr exactly the busy diagnostic (the client also
    returns 75 for the identity cap, whose diagnostic differs). 78, 255, timeout, auth/host-key failures, extra/ambiguous output and
    generic errors are all rejected."""
    if rc != 75:
        raise AssertionError("fifth session was not refused with status 75")
    if (out or "").strip():
        raise AssertionError("refused session produced stdout")
    lines = [l.strip() for l in (err or "").splitlines() if l.strip()]
    if lines != [BUSY_DIAG]:
        raise AssertionError("refusal diagnostic is not exactly the busy diagnostic")
    if seconds > 30:
        raise AssertionError("fifth session refusal was not prompt")
    return True


def judge_live_count(n):
    """Pure. A confirmed live count of the workload's own children: an int in [16, 63] (target 20; never missing/stale/near the 64 cap)."""
    if type(n) is not int or not LIVE_MIN <= n <= LIVE_MAX:
        raise AssertionError("workload live count missing or outside the modest range")
    return n


def check_not_near_expiry(started, secs, now, margin=LIVE_MARGIN):
    if now - started > secs - margin:
        raise AssertionError("workload is too close to its own expiry for the check to be meaningful")


def judge_finisher_exit(rc):
    if rc != FINISH_EXIT:
        raise AssertionError("controlled completion did not relay its distinct exit status")
    return True


WORKLOAD_ORDER = ("live_before_extra", "admitted_four", "live_after_admit", "busy_refused", "live_after_refusal", "bystander_ok",
                  "live_after_bystander", "finisher_exit_relayed", "reuse_admitted", "busy_refused_again", "live_after_reuse")


def judge_workload_events(events):
    """Pure. Accepted only if EVERY step happened exactly once and in this order; reuse can never precede the relayed controlled exit
    (which the broker sends only after waitpid and release in _finish)."""
    if tuple(events) != WORKLOAD_ORDER:
        raise AssertionError("workload steps missing, repeated or out of order")
    return True


def judge_cleanup(unreaped):
    if unreaped:
        raise AssertionError("owned workload sessions could not all be stopped and reaped")
    return True


def stop_sessions(procs):
    """Kill and reap every owned session client; returns the pids that could not be reaped (never raises)."""
    left = []
    for p in procs:
        try:
            if p.poll() is None:
                p.kill()
            p.wait(10)
        except Exception:
            left.append(getattr(p, "pid", 0))
    return left


class AckReader:
    """Bounded line reader over one session's stdout fd (own buffer; never mixed with buffered file reads)."""

    def __init__(self, fd, select_mod=None, read=os.read, clock=time.monotonic):
        import select as _select
        self.fd, self.sel, self.read, self.clock = fd, select_mod or _select, read, clock
        self.buf, self.eof = b"", False

    def drain(self):
        """Discard everything already available (complete lines only; a partial tail is kept) so only FRESH lines count afterwards."""
        while not self.eof:
            r, _, _ = self.sel.select([self.fd], [], [], 0)
            if not r:
                break
            d = self.read(self.fd, 4096)
            if not d:
                self.eof = True
            else:
                self.buf += d
        self.buf = self.buf[self.buf.rfind(b"\n") + 1:]

    def line(self, secs):
        end = self.clock() + secs
        while b"\n" not in self.buf:
            left = end - self.clock()
            if self.eof or left <= 0:
                return None
            r, _, _ = self.sel.select([self.fd], [], [], left)
            if r:
                d = self.read(self.fd, 4096)
                if not d:
                    self.eof = True
                else:
                    self.buf += d
        l, _, self.buf = self.buf.partition(b"\n")
        return l.decode("utf-8", "replace").strip()

    def next_live(self, secs):
        """Count from the next FRESH `LIVE <n>` acknowledgment; None on timeout, EOF or any malformed line."""
        self.drain()
        end = self.clock() + secs
        while True:
            left = end - self.clock()
            if left <= 0:
                return None
            l = self.line(left)
            m = re.fullmatch(r"LIVE (\d{1,3})", l) if l is not None else None
            if m:
                return int(m.group(1))
            return None


def wait_session_up(proc, secs, select_mod=None):
    """True when the session printed exactly its marker line within `secs`."""
    import select as _select
    sm = select_mod or _select
    r, _, _ = sm.select([proc.stdout], [], [], secs)
    return bool(r) and proc.stdout.readline().strip() == "SESSION-UP"


def wait_session_end(proc, secs, sleep=time.sleep, clock=time.monotonic):
    """(ended, seconds): polls proc until it exits or `secs` elapse. Never blocks past the deadline."""
    t0 = clock()
    while clock() - t0 < secs:
        if proc.poll() is not None:
            return True, round(clock() - t0, 1)
        sleep(1)
    return proc.poll() is not None, round(clock() - t0, 1)


def write_timeout_shim(dirpath, real=None):
    """Fixture-only PATH shim: `timeout` -> real GNU timeout with --foreground. Plain GNU timeout moves itself (and its child) into a NEW
    process group, outside the group OwnedRuns owns, so a stop of the owned group would miss it. With --foreground the wrapped command stays
    in the helper's owned group (timeout/-k still apply to the direct child), so positive group ownership covers it. Production code is
    untouched; only the fixture's PATH for the helper changes. Returns the shim directory."""
    real = real or shutil.which("timeout")
    if not real:
        raise AssertionError("GNU timeout not found")
    os.makedirs(dirpath, exist_ok=True)
    p = os.path.join(dirpath, "timeout")
    with open(p, "w") as f:
        f.write(f'#!/bin/sh\nexec "{real}" --foreground "$@"\n')
    os.chmod(p, 0o700)
    return dirpath


class OwnedRuns:
    """Synchronous, single-owner runner for helper subprocesses THIS fixture starts (own session/process group).

    Ownership rules (no generic daemon machinery, no worker threads):
    * run() executes in the CALLING thread. The child is created and registered while the interrupting signals are blocked (main thread),
      so an outer-deadline/SIGTERM exception can never land between creation and registration: it is delivered only once the child is
      owned by the surrounding try/except, which stops it before the exception unwinds to the caller.
    * The process group is signalled ONLY while the leader is still unreaped (its pid/pgid cannot be reused until it is reaped). After the
      leader has been reaped nothing is ever signalled; there is no lookup by pid/name/group id.
    * Once close()/terminate_all() ran, run() refuses to start anything new.
    Known limit: if the leader exits on its own and is reaped by communicate(), descendants it left behind are not signalled (ownership of the
    group was released); the real helper is a bash script whose children are all waited for."""

    def __init__(self):
        import threading
        self.lock, self.procs, self.closed = threading.Lock(), [], False

    def run(self, argv, env, timeout, on_started=None):
        import threading
        main = threading.current_thread() is threading.main_thread()
        sigs = (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)
        p, old = None, None
        try:
            if main:
                old = signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
            try:
                with self.lock:
                    if self.closed:
                        raise RuntimeError("owned runs are closed: no new process may start")
                    p = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         text=True, start_new_session=True,
                                         preexec_fn=(lambda: signal.pthread_sigmask(signal.SIG_SETMASK, [])) if main else None)
                    self.procs.append(p)
            finally:
                if old is not None:
                    signal.pthread_sigmask(signal.SIG_SETMASK, old)     # a deferred signal is delivered here, inside the outer try
            if on_started is not None:
                on_started()
            out, err = p.communicate(timeout=timeout)
        except BaseException:
            if p is not None:
                self._stop(p, 5)
            raise
        finally:
            if p is not None:
                with self.lock:
                    if p.returncode is not None and p in self.procs:
                        self.procs.remove(p)
        return subprocess.CompletedProcess(argv, p.returncode, out, err)

    @staticmethod
    def _unreaped(p):
        """True while the leader still exists (running or zombie) and has not been reaped by anyone."""
        if p.returncode is not None:
            return False
        try:
            os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return False
        return True

    @classmethod
    def _stop(cls, p, grace):
        """TERM then KILL the owned group while the leader is unreaped, then reap. Returns True once reaped. No signal after reaping."""
        if not cls._unreaped(p):
            return p.returncode is not None
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        end = time.monotonic() + grace
        while time.monotonic() < end:
            try:
                if os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    break                                   # leader exited, NOT reaped: group id still reserved
            except ChildProcessError:
                return p.returncode is not None
            time.sleep(0.05)
        if cls._unreaped(p):
            try:
                os.killpg(p.pid, signal.SIGKILL)            # leader (live or zombie) still owns the group: kills any leftovers
            except (ProcessLookupError, PermissionError):
                pass
        try:
            p.wait(5)                                       # reaps; ownership is released here
        except subprocess.TimeoutExpired:
            return False
        for f in (p.stdout, p.stderr):
            try:
                f.close()
            except Exception:
                pass
        return True

    def terminate_all(self, grace=5):
        """Stop+reap everything still registered (only meaningful from the owning thread after run() unwound) and refuse new starts."""
        with self.lock:
            self.closed = True
            ps = list(self.procs)
        for p in ps:
            self._stop(p, grace)
        with self.lock:
            self.procs = [p for p in self.procs if p.returncode is None]
            return not self.procs

    close = terminate_all

    def active(self):
        with self.lock:
            return [p.pid for p in self.procs if p.returncode is None]


FULL_CID_RE = re.compile(r"^[0-9a-f]{64}$")


class CancelBlocked(AssertionError):
    """The disposable container is fail-stopped or its state is uncertain: nothing may be launched in it, state teardown is not allowed."""


class ContainerCancelGuard:
    """Disconnected cancellation guard for a FUTURE in-container controller (not wired to TopologyRuntime or tool staging; launches nothing).

    Reaping a host `docker exec` client cannot prove the remote command stopped, so on ANY exceptional exit, timeout or uncertain transport
    the ENTIRE disposable owned container is fail-stopped and the fixture is never reused.
    * Ownership: register() takes the exact 64-hex container ID returned at creation and requires `docker inspect` of THAT id to show this
      run's label BEFORE it is ever trusted; before every stop the label is verified again. No name/PID/prefix lookups; no host signals.
    * Fail closed: missing/mismatched label, failed or garbled query, failed or timed-out stop, or a container still running afterwards
      => teardown stays forbidden (teardown_allowed() False) and the guard stays blocked. Only verified stopped/absent allows teardown.
    * Blocked is permanent: guarded() and register() refuse after the first cancellation or uncertainty, even once stop is verified.
    * The original failure always propagates; cleanup problems are recorded in .errors (category names only, never output)."""

    def __init__(self, run_id, runner=sh, stop_secs=5, query_secs=30):
        if not RUN_ID_RE.fullmatch(run_id or ""):
            raise ValueError("invalid run id")
        self.run_id, self.runner, self.stop_secs, self.query_secs = run_id, runner, stop_secs, query_secs
        self.cid, self.blocked, self.verified, self.errors, self.trusted = None, False, False, [], False

    def _q(self, *args, timeout):
        try:
            return self.runner("docker", *args, timeout=timeout)
        except (OSError, subprocess.SubprocessError):
            return None

    def _inspect(self):
        """Positive evidence only. ('ok', label, status, running) when a SUCCESSFUL inspect of exactly self.cid returned that exact full id and
        four well-formed fields; ('failed',) when the query ran but did not succeed; ('unknown',) for transport faults or garbled output."""
        fmt = "{{.Id}}|{{index .Config.Labels \"%s\"}}|{{.State.Status}}|{{.State.Running}}" % LABEL_KEY
        r = self._q("inspect", "--format", fmt, self.cid, timeout=self.query_secs)
        if r is None:
            return ("unknown",)
        if r.returncode != 0:
            return ("failed",)
        parts = r.stdout.decode(errors="replace").strip().split("|")
        if len(parts) != 4 or parts[0] != self.cid or parts[3] not in ("true", "false"):
            return ("unknown",)
        return ("ok", parts[1], parts[2], parts[3])

    def _listed(self):
        """Independent bounded enumeration filtered by id. True/False only on a SUCCESSFUL query whose every output line is a full id and
        which does / does not contain exactly self.cid; None otherwise (failed, timed out, garbled). Absence is never inferred from error text."""
        r = self._q("container", "ls", "-a", "--no-trunc", "--format", "{{.ID}}", "--filter", "id=" + self.cid, timeout=self.query_secs)
        if r is None or r.returncode != 0:
            return None
        lines = [x for x in r.stdout.decode(errors="replace").split() if x]
        if any(not FULL_CID_RE.fullmatch(x) for x in lines):
            return None
        return self.cid in lines

    def _state(self):
        """'match' | 'absent' | 'mismatch' | 'unknown' for exactly self.cid. 'absent' requires a failed inspect AND a successful enumeration
        that does not list the id."""
        i = self._inspect()
        if i[0] == "ok":
            return "match" if i[1] == self.run_id else "mismatch"
        if i[0] == "failed" and self._listed() is False:
            return "absent"
        return "unknown"

    def register(self, cid):
        """Bind the creation-time full ID; refused when blocked, already registered, malformed or not carrying this run's label.
        The registration stays blocked/untrusted from the first moment until ownership is positively verified, even if interrupted."""
        if self.blocked:
            raise CancelBlocked("guard is blocked: no launch")
        if self.cid is not None:
            raise CancelBlocked("a container is already registered")
        if not isinstance(cid, str) or not FULL_CID_RE.fullmatch(cid):
            raise CancelBlocked("container id is not an exact full id")
        self.cid = cid
        self.blocked = True
        try:
            st = self._state()
        except BaseException:
            self.errors.append("register_interrupted")
            raise
        if st != "match":
            self.errors.append("ownership_unverified_at_register")
            raise CancelBlocked("ownership not verified")
        self.blocked = False
        self.trusted = True

    def fail_stop(self):
        """Idempotent. Blocks permanently, then stops the registered container (bounded) and verifies stopped/absent. Returns self.verified."""
        self.blocked = True
        if self.verified:
            return True
        if self.cid is None:
            self.errors.append("no_registered_container")
            return False
        st = self._state()
        if st == "absent":
            self.verified = True
            return True
        if st != "match":
            self.errors.append("ownership_" + st)              # never stop something that is not provably ours
            return False
        r = self._q("stop", "--time", str(self.stop_secs), self.cid, timeout=self.stop_secs + 25)
        if r is None or r.returncode != 0:
            self.errors.append("stop_failed")                  # still verify below: a failed stop may nevertheless have stopped it
        v = self._inspect()
        if v[0] == "ok":
            if v[1] != self.run_id:
                self.errors.append("ownership_mismatch")
                return False
            if v[3] == "false" and v[2] in ("exited", "dead"):  # terminal stopped state, exact id, matching label
                self.verified = True
                return True
            self.errors.append("survivor" if v[3] == "true" else "verify_garbled")
            return False
        if v[0] == "failed" and self._listed() is False:        # gone: failed inspect PLUS an independent successful enumeration without the id
            self.verified = True
            return True
        self.errors.append("verify_failed")
        return False

    def teardown_allowed(self):
        """State teardown may proceed only when the container is registered (or never was) and verified stopped/absent."""
        if self.cid is None:
            return not self.blocked
        return self.verified

    def guarded(self, attempt, uncertain=lambda result: False):
        """Runs attempt() against the registered container. Any exception (incl. BaseException from deadlines/signals), or a result judged
        `uncertain` (timeout / lost transport), fail-stops the container and propagates the ORIGINAL failure (CancelBlocked for a result)."""
        if self.blocked:
            raise CancelBlocked("guard is blocked: no launch")
        if self.cid is None or not self.trusted:
            raise CancelBlocked("no registered owned container")
        try:
            result = attempt()
            bad = uncertain(result)          # classification is protected exactly like the attempt: if it raises, the container is fail-stopped
        except BaseException:
            self.blocked = True
            try:
                self.fail_stop()
            except BaseException:
                self.errors.append("fail_stop_raised")
            raise
        if bad:
            self.blocked = True
            try:
                self.fail_stop()
            except BaseException:
                self.errors.append("fail_stop_raised")
            raise CancelBlocked("uncertain transport or timeout: container fail-stopped")
        return result


class CancelProbeFailed(AssertionError):
    """The inert exec-cancellation probe did not positively prove cancellation. Message is a category name only (never command output)."""


PROBE_SLEEP = "1873"            # distinctive fixed duration, never PID 1's command; bounded, harmless
PROBE_CLIENT_SECS = 8           # the docker exec CLIENT timeout (expected to fire)
PROBE_OBSERVE_SECS = 4          # positive observation of the remote sleep must succeed well before the client timeout
PROBE_ENV_KEYS = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG")      # fixed allowlist copied from the caller's environment; nothing injected


def probe_argv(cid):
    """The ONLY command the probe may run: a fixed harmless bounded sleep in exactly the trusted full container id."""
    if not isinstance(cid, str) or not FULL_CID_RE.fullmatch(cid):
        raise CancelProbeFailed("target_not_full_id")
    return ["docker", "exec", cid, "sleep", PROBE_SLEEP]


def probe_env(environ=None):
    environ = os.environ if environ is None else environ
    return {k: environ[k] for k in PROBE_ENV_KEYS if k in environ}


def count_probe_sleeps(text):
    """Number of processes whose command is exactly `sleep <PROBE_SLEEP>` in `docker top <cid> -eo pid,args` output; None if the output is
    not well-formed (header must be PID/ARGS, every row `<digits> <args>`)."""
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines or lines[0].split() != ["PID", "COMMAND"] and lines[0].split() != ["PID", "ARGS"]:
        return None
    n = 0
    for l in lines[1:]:
        parts = l.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            return None
        if parts[1].split() == ["sleep", PROBE_SLEEP]:
            n += 1
    return n


def observe_probe_sleep(guard, secs=PROBE_OBSERVE_SECS, clock=time.monotonic, sleep=time.sleep):
    """Bounded independent positive observation (docker top of the guard's trusted id) that exactly ONE `sleep <PROBE_SLEEP>` is active.
    Raises CancelProbeFailed on anything else: not seen in time, failed/garbled/raising query, or more than one (relaunch).
    The whole observation is bounded by ONE monotonic budget: the budget is checked before and after every query, each query timeout is
    capped by the remaining budget, each pause is capped by the remaining budget, a failed/uncertain query is refused immediately (never
    retried into a pass) and any result (even a positive one) obtained at or after expiry is refused as late."""
    end = clock() + secs
    while True:
        remaining = end - clock()
        if remaining <= 0:
            raise CancelProbeFailed("sleep_not_observed")
        try:
            r = guard.runner("docker", "top", guard.cid, "-eo", "pid,args", timeout=min(guard.query_secs, remaining))
        except (OSError, subprocess.SubprocessError):
            raise CancelProbeFailed("observation_unavailable")
        if clock() >= end:
            raise CancelProbeFailed("sleep_not_observed")      # late response: never counts, even if it shows the sleep
        if r is None or r.returncode != 0:
            raise CancelProbeFailed("observation_unavailable")
        n = count_probe_sleeps(r.stdout.decode(errors="replace"))
        if n is None:
            raise CancelProbeFailed("observation_garbled")
        if n > 1:
            raise CancelProbeFailed("unexpected_multiple_sleeps")
        if n == 1:
            return True
        pause = min(0.25, end - clock())
        if pause <= 0:
            raise CancelProbeFailed("sleep_not_observed")
        sleep(pause)


def probe_exec_cancellation(guard, runs, clock=time.monotonic, sleep=time.sleep):
    """OPT-IN, INERT, never called by default or by TopologyRuntime. Establishes that a timed-out `docker exec` client does not leave the
    remote command running, using only an already registered ContainerCancelGuard (dedicated disposable container) and OwnedRuns.

    Sequence: fixed `docker exec <full cid> sleep <PROBE_SLEEP>` through runs.run under a SHORT client timeout; once the client exists, the
    remote sleep must be positively observed (docker top of the same id) BEFORE the expected client timeout is accepted. The guard then
    fail-stops that same container; success requires the verified terminal stop, a reaped client and refused reuse.
    Fails closed with CancelProbeFailed(category) for: missing/garbled/duplicate observation, unexpected completion, a timeout from any other
    source, an unverified stop (survivor/uncertain), an unreaped client, or reuse of the guard. Any other exception (e.g. a deadline) passes
    through unchanged after the guard fail-stopped the container; cleanup ownership stays with the guard and OwnedRuns. Returns a
    category-only dict (no output)."""
    argv = probe_argv(guard.cid)
    env = probe_env()
    st = {"observed": False, "launches": 0}

    def observe():
        observe_probe_sleep(guard, clock=clock, sleep=sleep)
        st["observed"] = True

    def attempt():
        st["launches"] += 1
        if st["launches"] > 1:
            raise CancelProbeFailed("relaunch")
        return runs.run(argv, env, PROBE_CLIENT_SECS, on_started=observe)

    try:
        guard.guarded(attempt, uncertain=lambda result: True)    # a normal completion is never expected: it is fail-stopped as uncertain
    except subprocess.TimeoutExpired as e:
        if list(e.cmd or []) != argv:
            raise CancelProbeFailed("timeout_from_other_command")
    except CancelBlocked:
        if st["launches"] == 0:
            raise CancelProbeFailed("guard_blocked")
        if not st["observed"]:
            raise CancelProbeFailed("sleep_not_observed")
        raise CancelProbeFailed("unexpected_completion")
    else:
        raise CancelProbeFailed("unexpected_completion")
    if not st["observed"]:
        raise CancelProbeFailed("sleep_not_observed")
    if not (guard.verified and guard.teardown_allowed()):
        raise CancelProbeFailed("stop_not_verified")
    if runs.active() or any(p.returncode is None for p in getattr(runs, "procs", [])):
        raise CancelProbeFailed("client_not_reaped")
    try:
        guard.guarded(lambda: None)
    except CancelBlocked:
        pass
    else:
        raise CancelProbeFailed("reuse_not_refused")
    return {"observed": True, "stopped": True, "client_reaped": True, "reuse_refused": True}


def observe_removal(procs, remove_fn, secs, clock=time.monotonic, sleep=time.sleep):
    """Runs remove_fn(start_observer) SYNCHRONOUSLY in the calling thread (the real helper subprocess is owned and bounded by OwnedRuns.run,
    which also stops+reaps it on any exception, e.g. the outer deadline). A small observation-only thread polls the sessions concurrently
    once remove_fn calls start_observer() (i.e. after the helper process exists); it never mutates anything and is stopped and joined in
    `finally`. Every session must be ACTIVE immediately before removal (else AssertionError).

    Returns (remove_fn result, removal_start, {name: (end_time, returncode)}). End times are captured concurrently while the helper runs; after
    it returned, sessions still alive `secs` later are absent (judged as survivors). Exceptions from remove_fn propagate unchanged."""
    import threading
    for n, p in procs.items():
        if p.poll() is not None:
            raise AssertionError(f"{n} session had already ended before removal")
    ended, lock, stop, th = {}, threading.Lock(), threading.Event(), []

    def poll_once():
        with lock:
            for n, p in procs.items():
                if n not in ended:
                    rc = p.poll()
                    if rc is not None:
                        ended[n] = (clock(), rc)

    def watch():
        while not stop.is_set():
            poll_once()
            stop.wait(0.2)

    def start():
        if not th:
            t = threading.Thread(target=watch, daemon=True)
            th.append(t)
            t.start()
    t_start = clock()
    try:
        r = remove_fn(start)
    finally:
        stop.set()
        for t in th:
            t.join(10)
    done_at = clock()
    while True:
        poll_once()
        if len(ended) == len(procs) or clock() - done_at >= secs:
            break
        sleep(0.2)
    return r, t_start, dict(ended)


def judge_session_end(name, started, removal_start, observed, secs=SESSION_SECS):
    """(True, why) only when the session ended AFTER removal began, with a failure status (an ordinary successful `sleep` exit is rc 0) and
    clearly before its natural expiry. Otherwise (False, reason)."""
    if observed is None:
        return False, f"{name} session survived the removal"
    end, rc = observed
    if end < removal_start:
        return False, f"{name} session ended before removal began"
    if rc == 0:
        return False, f"{name} session exited successfully (natural expiry), not because of removal"
    if end >= started + secs - SESSION_EXPIRY_MARGIN:
        return False, f"{name} session ended at its natural expiry window"
    return True, "ended by removal"


def kill_sessions(procs):
    for p in procs:
        try:
            if p.poll() is None:
                p.kill()
            p.wait(10)
        except Exception:
            pass


def kv(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


HOME_STAT_FMT = "%d:%i"
_STAT_SAMPLE = re.compile(r"^([1-9][0-9]{0,19}):([1-9][0-9]{0,19})$")


def home_node_argv(k3s, n, u):
    """Read-only stat of the node parent, the exact slot root and its .tmp, through the owned node container."""
    p = f"{SLOT_ROOT}/{n}.{u}"
    return ("docker", "exec", k3s, "stat", "-c", HOME_STAT_FMT, SLOT_ROOT, p, p + "/.tmp")


def home_backend_argv(pod):
    """Read-only stat of the backend root, /home/op, /home/op/.tmp and /tmp, through the owned cluster's exec path."""
    return ("exec", "-n", "hoss-backend", pod, "--", "stat", "-c", HOME_STAT_FMT, "/", "/home/op", "/home/op/.tmp", "/tmp")


def parse_stat_samples(rc, out, count):
    """[(dev, inode)] * count. A failed command, wrong line count, malformed/zero/extra value is REFUSED (never partially accepted)."""
    if rc != 0:
        raise AssertionError("placement stat command failed")
    text = out.decode() if isinstance(out, bytes) else out
    lines = text.splitlines()
    if len(lines) != count:
        raise AssertionError("placement stat output has the wrong number of samples")
    res = []
    for ln in lines:
        m = _STAT_SAMPLE.match(ln)
        if not m:
            raise AssertionError("placement stat sample is malformed")
        res.append((int(m.group(1)), int(m.group(2))))
    return res


def judge_home_placement(node, be):
    """node = [parent, slot, slot_tmp]; be = [root, home, home_tmp, tmp], each (device, inode). Returns sanitized booleans or raises.
    Device AND inode must match the exact production slot; equal devices alone are never enough (the /tmp subPath is a different mapping)."""
    parent, slot, stmp = node
    root, home, htmp, tmp = be
    checks = {
        "home_is_exact_slot_root": home == slot,
        "home_tmp_is_slot_tmp": htmp == stmp,
        "tmp_is_slot_tmp": tmp == stmp,
        "tmp_subdir_distinct_inside_slot": stmp[0] == slot[0] and stmp[1] != slot[1],
        "tmp_not_home_root": tmp != home and htmp != home,
        "dedicated_device_not_node_parent": slot[0] != parent[0],
        "dedicated_device_not_backend_root": slot[0] != root[0] and home[0] != root[0],
    }
    bad = sorted(k for k, v in checks.items() if v is not True)
    if bad:
        raise AssertionError("wrong home placement: " + ",".join(bad))
    return checks


def observe_home_placement(run_node, run_backend):
    """Exactly ONE node observation then ONE backend observation (no retries, no writes). Callables return (rc, stdout)."""
    node = parse_stat_samples(*run_node(), 3)
    be = parse_stat_samples(*run_backend(), 4)
    return judge_home_placement(node, be)


def query_names(rc, out):
    """Fail-closed list query: a failed query raises (it is NEVER an empty list / absence). out is the raw stdout."""
    if rc != 0:
        raise QueryFailed("kubectl list query failed")
    return (out.decode() if isinstance(out, bytes) else out).split()


def judge_withdrawn(replicas, front_pods, bundles):
    """Each arg is (rc, stdout) of an actual query. Requires: front Deployment replicas == 0, no front pod, no published bundle.
    Any failed/unparseable query raises QueryFailed; a violated condition raises AssertionError. Returns fixed booleans/counts only."""
    rrc, rout = replicas
    if rrc != 0:
        raise QueryFailed("front replicas query failed")
    txt = (rout.decode() if isinstance(rout, bytes) else rout).strip()
    if txt not in ("0",):
        raise AssertionError("front Deployment is not at replicas 0")
    if query_names(*front_pods):
        raise AssertionError("a frontend pod still exists")
    if query_names(*bundles):
        raise AssertionError("a front bundle Secret is still published")
    return {"front_replicas_zero": True, "front_pods": 0, "bundles_published": 0}


_CID_RE = re.compile(r"^[a-z0-9]+://([0-9a-f]{12,64})$")


def judge_never_ready(pod):
    """Verdict on the ACTUAL backend Pod object of the invalid identity. Never Ready (container + Ready condition), and the container
    instances visible in status (current + last) all ended with the entry's credential-validation exit code, i.e. sshd never started.
    Anything else (Ready, running-unready with no termination, other exit codes, missing status) raises AssertionError so the case
    cannot pass for the wrong reason. Returns allowlisted facts only (ids/booleans/ints); never logs or raw text."""
    st = pod.get("status") or {}
    cs = st.get("containerStatuses")
    if not isinstance(cs, list) or len(cs) != 1:
        raise AssertionError("backend Pod has no single container status (never started?)")
    c = cs[0]
    if c.get("ready") is not False:
        raise AssertionError("backend container is (or was reported) Ready")
    conds = {x.get("type"): x.get("status") for x in st.get("conditions") or []}
    if conds.get("Ready") != "False":
        raise AssertionError("backend Pod Ready condition is not False")
    codes = []
    for key in ("state", "lastState"):
        term = ((c.get(key) or {}).get("terminated"))
        if term is not None:
            if not isinstance(term.get("exitCode"), int):
                raise AssertionError("malformed termination state")
            codes.append(term["exitCode"])
    if (c.get("state") or {}).get("running") is not None and not codes:
        raise AssertionError("container is running but not Ready with no termination evidence")
    if not codes or any(x != ENTRY_VALIDATION_EXIT for x in codes):
        raise AssertionError("backend did not fail the entry's credential validation (unexpected exit codes)")
    m = _CID_RE.match(c.get("containerID") or "")
    rc = c.get("restartCount")
    return {"pod_uid": str(pod["metadata"]["uid"]), "container_id": m.group(1)[:12] if m else "", "ready": False, "pod_ready": False,
            "restart_count": rc if isinstance(rc, int) else -1, "exit_codes": sorted(set(codes)),
            "category": "entry_credential_validation_rejected"}


def rotation_sample(state, name, to_epoch):
    """One NON-SECRET observation of the production rotation's durable state. Existence checks only for the private proof (its content is
    never opened); the nonsecret checkpoint and cred.state are key=value files. Read order matters for the judge: checkpoint, proof, epoch
    (cred.state), proof again, rotation record, private directory, checkpoint again, so that 'proof absent' at the first proof read
    implies the checkpoint was already read before it."""
    ident = os.path.join(state, "ident", name)

    def pdirs():
        base = os.path.join(state, "pending-private")
        try:
            return [os.path.join(base, d) for d in sorted(os.listdir(base))]
        except OSError:
            return []
    # Causal read order within ONE sample (each later read happens after every earlier one):
    #   1 checkpoint, 2 proof, 3 epoch, 4 proof again, 5 rotation record, 6 private directory, 7 checkpoint again.
    d0 = pdirs()
    ck = _read_ckpt(d0)
    proof = _proof_exists(d0)
    try:
        epoch_ok = kv(open(os.path.join(ident, "cred.state")).read()).get("epoch") == str(to_epoch)
    except OSError:
        epoch_ok = False
    proof_after = _proof_exists(pdirs())
    rot = os.path.exists(os.path.join(state, "pending", f"{name}.rot"))
    d1 = pdirs()
    private_dir = bool(d1)
    ck_after = _read_ckpt(d1) is not None
    return {"epoch_new": epoch_ok, "rot": rot, "proof": proof, "proof_after": proof_after, "ckpt": ck is not None, "ckpt_after": ck_after,
            "ckpt_fields": ({k: ck.get(k) for k in ("name", "uid", "from_epoch")} if ck is not None else None), "private_dir": private_dir}


def _proof_exists(pdirs):
    """Existence check ONLY: the private old-credential proof is never opened."""
    return any(os.path.exists(os.path.join(d, "old-epoch.token")) for d in pdirs)


def _read_ckpt(pdirs):
    """The nonsecret revocation checkpoint (key=value) or None."""
    for d in pdirs:
        try:
            return kv(open(os.path.join(d, "revoked.ckpt")).read())
        except OSError:
            continue
    return None


RM_RECEIPT_KEYS = ("ledger", "op", "name", "uid", "rop", "from_epoch", "verified_epoch")


def judge_removal_receipt(receipt, tomb, name, uid, epoch):
    """Production plain-removal receipt (`rm.receipt`, nonsecret) judged against the tombstone's own nonsecret files. `receipt`/`tomb` are
    dicts of already-read text (None/missing = absent). Returns sanitized booleans; RAISES on missing, stale, mismatched or incomplete evidence
    so neither a prior rotation checkpoint, a bare deletion nor an inconclusive response can pass. No token is ever involved."""
    if not receipt or not tomb:
        raise AssertionError("removal receipt or tombstone evidence missing")
    if sorted(receipt) != sorted(RM_RECEIPT_KEYS):
        raise AssertionError("removal receipt has unexpected/missing fields")
    for k in ("ledger", "op", "uid"):
        if not tomb.get(k) or receipt[k] != tomb[k]:
            raise AssertionError(f"removal receipt {k} does not match the tombstone")
    if receipt["name"] != name or receipt["uid"] != str(uid):
        raise AssertionError("removal receipt is bound to a different identity")
    if not re.fullmatch(r"[0-9a-f]{24}", receipt["rop"]):
        raise AssertionError("removal receipt operation id malformed")
    if receipt["from_epoch"] != str(epoch) or receipt["verified_epoch"] != str(epoch):
        raise AssertionError("removal receipt does not cover the delivered epoch")
    if tomb.get("cred_epoch") != str(epoch):
        raise AssertionError("tombstone committed epoch differs from the verified epoch")
    if not (tomb.get("revoked") and tomb.get("cleaned")):
        raise AssertionError("revoked/cleaned markers missing")
    return {"receipt_bound_to_identity_ledger_op_uid": True, "from_epoch": int(receipt["from_epoch"]),
            "verified_epoch": int(receipt["verified_epoch"]), "revoked_marker": True, "cleaned_marker": True}


def judge_removal_disposal(pending_rot_exists, private_entries, uid_reserved):
    """No operation record, no private proof directory, UID reservation retained. Raises otherwise."""
    if pending_rot_exists:
        raise AssertionError("removal operation record still present")
    if private_entries:
        raise AssertionError("private proof directory still present")
    if not uid_reserved:
        raise AssertionError("UID reservation not retained")
    return {"operation_record_absent": True, "private_proof_absent": True, "uid_reservation_retained": True}


SEED_MARKER_FIELDS = ("ledger", "name", "key_sha256", "uid", "gen", "op", "source", "consumed_at")
_HEX24, _HEX64 = re.compile(r"[0-9a-f]{24}"), re.compile(r"[0-9a-f]{64}")


def norm_key_digest(text):
    """sha256 of the controller's normalized key list (non-empty, non-comment lines, one per line), as the consumption marker records it."""
    lines = [l for l in text.splitlines() if l and not l.startswith("#")]
    if not lines:
        raise AssertionError("no public key to digest")
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


def judge_seed_marker(marker, state, name, uid, keys_text, sources):
    """Permanent seed-consumption marker (nonsecret) against the ACTUAL committed/removal state of the same identity. `marker` and `state`
    ({ledger, uid, gen, op}) are dicts of already-read text (None = absent). RAISES on absent, extra/missing fields, another name/uid/gen/op/
    ledger, a key digest that is not the digest of the committed keys, or a source outside `sources`. Returns fixed booleans only."""
    if not marker or not state:
        raise AssertionError("seed consumption marker or committed state missing")
    if sorted(marker) != sorted(SEED_MARKER_FIELDS):
        raise AssertionError("seed marker has unexpected/missing fields")
    if any(not state.get(k) for k in ("ledger", "uid", "gen", "op")):
        raise AssertionError("committed state evidence incomplete")
    if marker["name"] != name or marker["uid"] != str(uid) or state["uid"] != str(uid):
        raise AssertionError("seed marker is bound to a different identity/uid")
    for k in ("ledger", "gen", "op"):
        if marker[k] != state[k]:
            raise AssertionError(f"seed marker {k} disagrees with the committed state")
    if not _HEX24.fullmatch(marker["gen"]) or not _HEX24.fullmatch(marker["op"]) or not _HEX64.fullmatch(marker["key_sha256"]):
        raise AssertionError("seed marker field malformed")
    if marker["key_sha256"] != norm_key_digest(keys_text):
        raise AssertionError("seed marker key digest is not the digest of the committed keys")
    if marker["source"] not in sources:
        raise AssertionError("seed marker provenance source not accepted here")
    if not marker["consumed_at"].isdigit():
        raise AssertionError("seed marker timestamp malformed")
    return {"marker_valid": True, "marker_bound_to_committed_state": True, "key_digest_matches_committed_keys": True,
            "source": marker["source"]}


def judge_seed_journal(journal, name, marker):
    """Seed provenance journal (A0 intent / absorbed add), if still observable, must name exactly this identity/op/key digest. `journal`
    None = not observable (recorded as such, never as a pass). Returns a fixed string label."""
    if journal is None:
        return "not_observable"
    if journal.get("seed_src") != name or journal.get("op") != marker["op"] or journal.get("keysha") != marker["key_sha256"]:
        raise AssertionError("seed provenance journal is not bound to this identity/operation/key digest")
    return "bound"


def judge_seed_delivery(obs):
    """Every delivery observation must be present and exactly True (derived from real comparisons by the caller). Unknown/missing => raise."""
    keys = ("seed_entry_retired", "uid_allocated_by_controller", "sa_uid_receipt_matches_live", "crb_uid_receipt_matches_live",
            "owned_labels_exact", "credential_secret_present", "backend_pod_ready", "front_bundle_names_identity", "ssh_login",
            "sa_username_intended", "node_read")
    if not isinstance(obs, dict) or sorted(obs) != sorted(keys):
        raise AssertionError("seed delivery observations incomplete or unexpected")
    bad = [k for k in keys if obs[k] is not True]
    if bad:
        raise AssertionError("seed delivery observation not satisfied: " + ",".join(bad))
    return {k: True for k in keys}


AUDIT_POLICY_IN_K3S = "/etc/hoss/audit-policy.yaml"
AUDIT_LOG_IN_K3S = "/run/hossjb-audit/audit.log"
AUDIT_LOG_ARGS = (f"--kube-apiserver-arg=audit-policy-file={AUDIT_POLICY_IN_K3S}", f"--kube-apiserver-arg=audit-log-path={AUDIT_LOG_IN_K3S}",
                  "--kube-apiserver-arg=audit-log-maxsize=2", "--kube-apiserver-arg=audit-log-maxbackup=1", "--kube-apiserver-arg=audit-log-maxage=1")
AUDIT_TAIL_BYTES = 1_000_000
AUDIT_BODY_KEYS = ("requestObject", "responseObject")


class AuditNoMatch(AssertionError):
    """No fresh matching completed event (yet). Retryable inside the bounded observation window; fails the check at its end."""


class AuditUnsafe(AssertionError):
    """Ambiguous or body-logging evidence: never retried, always fails. Messages are fixed strings (never log content)."""


def parse_audit_ts(s):
    """RFC3339 (optionally fractional, Z) -> epoch seconds, or None when unparseable."""
    import datetime
    if not isinstance(s, str):
        return None
    try:
        d = datetime.datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
    except ValueError:
        return None
    return d.timestamp() if d.tzinfo else None


def judge_audit_attribution(lines, user, since):
    """Decide from raw audit lines (bytes/str, consumed in memory and NEVER returned, stored or put in an error) whether EXACTLY ONE fresh,
    completed, Metadata-level, successful, non-impersonated `list` of the core `nodes` collection by exactly `user` exists with stageTimestamp
    >= since. Admin/other users, other verbs/resources, failed (non-200) and stale events are excluded; zero matches -> AuditNoMatch, several
    -> AuditUnsafe(ambiguous), any body field on a candidate -> AuditUnsafe. Returns allowlisted counts only."""
    if not isinstance(user, str) or not user.startswith("system:serviceaccount:hoss-backend:op-") or not isinstance(since, (int, float)):
        raise AssertionError("audit judge called with invalid expectation")
    matched = stale = failed = 0
    for raw in lines:
        try:
            e = json.loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            continue
        if not isinstance(e, dict) or e.get("kind") != "Event" or (e.get("user") or {}).get("username") != user:
            continue
        ref = e.get("objectRef") or {}
        if e.get("verb") != "list" or ref.get("resource") != "nodes" or ref.get("apiGroup", "") != "" or ref.get("namespace") or ref.get("name"):
            continue
        if e.get("stage") != "ResponseComplete" or e.get("level") != "Metadata" or "impersonatedUser" in e:
            continue
        if any(k in e for k in AUDIT_BODY_KEYS):
            raise AuditUnsafe("audit event carries a request/response body (policy must be Metadata only)")
        code = (e.get("responseStatus") or {}).get("code")
        if code != 200 or isinstance(code, bool):
            failed += 1
            continue
        ts = parse_audit_ts(e.get("stageTimestamp"))
        if ts is None or ts < since:
            stale += 1
            continue
        matched += 1
    if matched > 1:
        raise AuditUnsafe("ambiguous audit evidence: more than one fresh matching event")
    if matched == 0:
        raise AuditNoMatch("audit evidence inconclusive: no fresh matching completed Metadata event")
    return {"audit_event_matched": True, "matching_events": matched, "stale_excluded": stale, "failed_excluded": failed}


def read_audit_tail(run, limit=AUDIT_TAIL_BYTES):
    """Bounded tail of the fixture-private audit log (inside the owned k3s container). Unavailable/failed -> fixed-message failure."""
    r = run("tail", "-c", str(limit), AUDIT_LOG_IN_K3S)
    if getattr(r, "returncode", 1) != 0 or not isinstance(r.stdout, bytes) or not r.stdout:
        raise AuditNoMatch("audit log unavailable or empty")
    lines = r.stdout.split(b"\n")
    if len(r.stdout) >= limit:
        lines = lines[1:]                   # first line may be cut by the byte bound
    return lines


def observe_audit(read, user, since, timeout=60, interval=2, sleep=time.sleep, clock=time.monotonic):
    """Bounded observation: poll until a fresh match is judged; ambiguous/body evidence fails at once; the window end re-raises the last
    inconclusive result. Never depends on the controller; the audit file is only read here."""
    end = clock() + timeout
    while True:
        try:
            return judge_audit_attribution(read(), user, since)
        except AuditNoMatch:
            if clock() >= end:
                raise
        sleep(interval)


def judge_ssh_denial(rc, err, front_ok):
    """Strict judge for 'this key must be refused': ONLY an explicit SSH authentication denial (rc 255, category auth_denied) from a front that
    was independently observed healthy (front_ok is exactly True, e.g. an unrelated login just succeeded through the same pinned host key).
    Timeouts, refused/closed connections, host-key mismatches and unknown errors are INCONCLUSIVE and raise. Returns a fixed label only."""
    if front_ok is not True:
        raise AssertionError("front health not established: a refusal would be inconclusive")
    if rc != 255 or classify_ssh_failure(rc, err if isinstance(err, str) else "") != "auth_denied":
        raise AssertionError("inconclusive: not an explicit SSH authentication denial")
    return "auth_denied"


def judge_seed_key_refused(rc, err, front_ok, user, host):
    """STRICT judge for the seed removal/replay probes: the whole stderr must be exactly ONE OpenSSH remote authentication denial
    '<user>@<host>: Permission denied (publickey).' for the intended login and pinned destination, rc 255, from a front independently observed
    healthy. `host` is REQUIRED: the actual destination the pinned SSH connection used (never inferred from stderr, no default). Any extra/mixed line (local key-load errors, transport errors), wrong user/host, bare or ambiguous text is inconclusive and raises.
    Returns a fixed label only."""
    if front_ok is not True:
        raise AssertionError("front health not established: a refusal would be inconclusive")
    if rc != 255 or not isinstance(err, str) or not isinstance(user, str) or not user or not isinstance(host, str) or not host:
        raise AssertionError("inconclusive: not an explicit remote SSH authentication denial")
    lines = [l.strip() for l in err.strip().splitlines() if l.strip()]
    if lines != [f"{user}@{host}: Permission denied (publickey)."]:
        raise AssertionError("inconclusive: not exactly one remote publickey denial for the intended login and destination")
    return "auth_denied"


def seed_pod_ready(pods, expected_name):
    """ONE observed snapshot ({name: pod object}): exactly the expected seeded Pod, non-empty container statuses all ready, and a real Ready
    condition. Absent/empty statuses are never ready."""
    if not isinstance(pods, dict) or sorted(pods) != [expected_name]:
        return False
    st = pods[expected_name].get("status") or {}
    cs = st.get("containerStatuses") or []
    if not cs or not all(c.get("ready") is True for c in cs):
        return False
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in st.get("conditions") or [])


def seed_owned_ok(sa, crb, sec, st, marker, uid, sa_name, install_ledger):
    """Owned-object evidence of the seeded identity against the installation ledger/op of the committed state AND the permanent marker:
    SA/CRB/credential Secret all carry the exact ledger/op/uid labels (SA+CRB also the epoch; the Secret's uid label is what production
    sets and replay inventories select on), the installation's own ledger.id (read explicitly by the caller) equals the state's ledger, CRB role is the intended operator role and its
    only subject is the owned SA. Pure; returns a bool."""
    try:
        want = {"hoss.dev/ledger": st["ledger"], "hoss.dev/op": st["op"], "hoss.dev/uid": str(uid)}
        if not all(want.values()) or marker["ledger"] != st["ledger"] or marker["op"] != st["op"]:
            return False
        if not isinstance(install_ledger, str) or not install_ledger or install_ledger != st["ledger"]:
            return False
        for o in (sa, crb):
            lab = o["metadata"]["labels"]
            if any(lab.get(k) != v for k, v in want.items()) or lab.get("hoss.dev/epoch") != "1":
                return False
        slab = sec["metadata"]["labels"]
        if any(slab.get(k) != want[k] for k in ("hoss.dev/ledger", "hoss.dev/op", "hoss.dev/uid")):
            return False
        return crb["roleRef"]["name"] == "hoss-operator" and \
            [(s["kind"], s["name"], s["namespace"]) for s in crb["subjects"]] == [("ServiceAccount", sa_name, "hoss-backend")]
    except (KeyError, TypeError):
        return False


_HEXRE64 = re.compile(r"[0-9a-f]{64}")


def _need_pods(p):
    if not isinstance(p, dict) or not p:
        raise AssertionError("no-op snapshot has no observed Pods (ambiguous)")
    for v in p.values():
        if not isinstance(v, dict) or not v.get("uid") or not v.get("containers") or not all(isinstance(c, str) and c for c in v["containers"]):
            raise AssertionError("no-op snapshot Pod lacks a uid or container identity")


def judge_seed_noop(before, after, expect):
    """Unchanged reconcile: measured server object / Pod identities and state facts are identical AND concrete (non-empty, well-formed) on both
    sides, and contain the expected seeded facts. expect = {sa_uid, crb_uid, backend_names}. Exit status is not an input."""
    need = ("front_pods", "backend_pods", "bundle_sha256", "bundle_rv", "ident", "next_uid", "sa_uid", "crb_uid", "marker_text")
    if not isinstance(expect, dict) or not expect.get("sa_uid") or not expect.get("crb_uid") or not expect.get("backend_names"):
        raise AssertionError("expected seeded facts missing")
    for snap in (before, after):
        if not isinstance(snap, dict) or sorted(snap) != sorted(need):
            raise AssertionError("no-op snapshot incomplete")
        _need_pods(snap["front_pods"])
        _need_pods(snap["backend_pods"])
        if len(snap["front_pods"]) != 1 or sorted(snap["backend_pods"]) != sorted(expect["backend_names"]):
            raise AssertionError("no-op snapshot Pod inventory is not the expected front/backend set")
        if not isinstance(snap["bundle_sha256"], str) or not _HEXRE64.fullmatch(snap["bundle_sha256"]):
            raise AssertionError("no-op snapshot bundle digest missing")
        if not isinstance(snap["bundle_rv"], str) or not snap["bundle_rv"].isdigit():
            raise AssertionError("no-op snapshot bundle resourceVersion missing")
        idn = snap["ident"]
        if not isinstance(idn, dict) or any(not isinstance(idn.get(f), str) or not idn[f] for f in ("uid", "gen", "op", "ledger", "authorized_keys")):
            raise AssertionError("no-op snapshot identity state missing/empty")
        for f in ("next_uid", "marker_text"):
            if not isinstance(snap[f], str) or not snap[f]:
                raise AssertionError(f"no-op snapshot {f} missing")
        for f, want in (("sa_uid", expect["sa_uid"]), ("crb_uid", expect["crb_uid"])):
            if not isinstance(snap[f], list) or want not in snap[f] or not all(isinstance(x, str) and x for x in snap[f]):
                raise AssertionError(f"no-op snapshot lacks the seeded {f}")
    for k in need:
        if before[k] != after[k]:
            raise AssertionError(f"unchanged reconcile altered {k}")
    return {"pod_identities_unchanged": True, "bundle_unchanged": True, "identity_state_unchanged": True, "server_uids_unchanged": True}


def judge_seed_replay(before, after, name, unrelated="alice"):
    """Replay of a consumed seed: nothing may be created. before/after are snapshots of observed facts (unknown/None is never accepted; a
    legitimately empty inventory is an empty list). Requires the removed identity's retirement tombstone and an intact unrelated identity."""
    need = ("marker_text", "next_uid", "ident_dirs", "owned_sa", "owned_crb", "cred_secrets", "bundle_names", "pending", "seed_entry_present")
    lists = ("ident_dirs", "owned_sa", "owned_crb", "cred_secrets", "bundle_names", "pending")
    for snap in (before, after):
        if not isinstance(snap, dict) or sorted(snap) != sorted(need):
            raise AssertionError("replay snapshot incomplete")
        if not isinstance(snap["marker_text"], str) or not snap["marker_text"]:
            raise AssertionError("consumption marker absent")
        if not isinstance(snap["next_uid"], str) or not snap["next_uid"].isdigit():
            raise AssertionError("next UID unknown")
        if type(snap["seed_entry_present"]) is not bool:
            raise AssertionError("seed entry presence unknown")
        if any(not isinstance(snap[k], list) for k in lists):
            raise AssertionError("replay inventory unknown")
        if not any(d.startswith(f".removed-{name}.") for d in snap["ident_dirs"]):
            raise AssertionError("removed identity's retirement tombstone not observed")
        if unrelated not in snap["ident_dirs"] or unrelated not in snap["bundle_names"]:
            raise AssertionError("unrelated identity not intact")
    if before["seed_entry_present"] or after["seed_entry_present"]:
        raise AssertionError("replayed seed entry was not retired")
    for k in ("marker_text", "next_uid", "ident_dirs", "owned_sa", "owned_crb", "cred_secrets", "bundle_names", "pending"):
        if before[k] != after[k]:
            raise AssertionError(f"replay changed {k}")
    if name in after["bundle_names"] or name in after["ident_dirs"]:
        raise AssertionError("replayed identity reappeared")
    if after["pending"]:
        raise AssertionError("replay left a pending operation")
    return {"no_new_uid": True, "no_new_identity_or_route": True, "no_owned_objects_created": True, "marker_unchanged": True,
            "replayed_seed_retired": True}


def judge_rotation_observations(samples, name, uid, from_epoch):
    """Verdict on time-ordered rotation_sample() dicts. Returns allowlisted booleans only; raises AssertionError otherwise.

    Causality: inside one sample the reads are ordered (checkpoint, proof, epoch, proof, record, private dir, checkpoint). A state change
    is accepted only with a WITNESS that the checkpoint existed BEFORE the change: an earlier observation in which the checkpoint was present
    and the changing state was still in its old form (read after the checkpoint). A checkpoint first seen in the same or a later sample than
    the change proves nothing about order, so such a run is INCONCLUSIVE ("inconclusive: ...") and fails; a change observed while the
    checkpoint provably did not yet exist is a VIOLATION ("violation: ..."). The private directory is only judged as retired after it
    was itself observed (the rotation record legitimately exists first)."""
    if not samples:
        raise AssertionError("no rotation observations recorded")

    def fail(definite, msg):
        raise AssertionError(("violation: " if definite else "inconclusive: ") + msg)
    seen = {"proof": False, "rot": False, "pdir": False}
    wit = {"proof": False, "epoch": False, "rot": False, "pdir": False,      # ckpt provably existed before that state changed
           "gone": False}      # proof removal provably preceded the epoch commit (proof absent while epoch still old, earlier sample)
    ckpt_ever = committed = proof_gone = False
    for s in samples:
        if s["ckpt"]:
            f = s["ckpt_fields"] or {}
            if f.get("name") != name or f.get("uid") != str(uid) or f.get("from_epoch") != str(from_epoch):
                raise AssertionError("violation: revocation checkpoint does not describe this identity/epoch")
        none_yet = not (ckpt_ever or s["ckpt"] or s["ckpt_after"])            # checkpoint absent even at the LAST read of this sample
        if seen["proof"] and not s["proof_after"]:
            if not (wit["proof"] or (s["ckpt"] and s["proof"])):
                fail(none_yet, "old-credential proof disappeared without an earlier checkpoint-before-removal observation")
            proof_gone = True
        if s["epoch_new"] and s["proof_after"]:
            raise AssertionError("violation: new credential epoch committed while the old-credential proof still existed")
        if committed and (s["proof"] or s["proof_after"]):
            raise AssertionError("violation: old-credential proof observed after the new epoch was already committed")
        if s["epoch_new"] and not committed:
            if not wit["epoch"]:
                fail(none_yet, "new credential epoch observed without an earlier checkpoint-before-commit observation")
            if not wit["gone"]:
                # proof-gone and epoch-new first seen together (or proof removal never seen with the epoch still old): the commit may
                # have preceded the removal, so the ordering is unprovable
                fail(False, "new credential epoch observed without an earlier proof-absent/old-epoch witness (removal-before-commit unproven)")
            committed = True
        if seen["rot"] and not s["rot"] and not wit["rot"]:
            fail(none_yet, "rotation record retired without an earlier checkpoint-before-retirement observation")
        if seen["pdir"] and not s["private_dir"] and not wit["pdir"]:
            fail(none_yet, "private rotation directory retired without an earlier checkpoint-before-retirement observation")
        if seen["proof"] and not s["proof"] and not s["epoch_new"]:           # proof read absent, THEN epoch read still old (later sample use only)
            wit["gone"] = True
        if s["ckpt"]:                                                          # witnesses apply to LATER samples only
            wit["proof"] |= s["proof"]; wit["epoch"] |= not s["epoch_new"]; wit["rot"] |= s["rot"]; wit["pdir"] |= s["private_dir"]
        seen["proof"] |= s["proof"] or s["proof_after"]; seen["rot"] |= s["rot"]; seen["pdir"] |= s["private_dir"]
        ckpt_ever |= s["ckpt"] or s["ckpt_after"]
    if not ckpt_ever:
        raise AssertionError("inconclusive: revocation checkpoint never observed")
    if not seen["rot"]:
        raise AssertionError("inconclusive: rotation record never observed")
    if not committed:
        raise AssertionError("inconclusive: new credential epoch never observed")
    last = samples[-1]
    if last["rot"] or last["private_dir"] or last["proof"] or last["proof_after"] or not last["epoch_new"]:
        raise AssertionError("rotation intent/private evidence not retired (or epoch not committed) after rotate returned")
    return {"proof_observed_before_checkpoint": seen["proof"], "checkpoint_observed": True, "proof_gone_only_after_checkpoint": proof_gone,
            "new_epoch_committed_after_checkpoint": True, "intent_retired_after_checkpoint": True, "samples": len(samples)}


def start_thread_signals_blocked(t):
    """Start thread t with SIGALRM/SIGTERM/SIGINT blocked in the CALLING (main) thread, so the new thread inherits the blocked mask and the
    kernel cannot pick it as the target of the fixture's interrupting signals (OwnedRuns.run only protects the main thread). The caller's
    mask is restored afterwards; a signal pending meanwhile is then delivered to the main thread."""
    import threading
    if threading.current_thread() is not threading.main_thread():
        t.start()
        return
    old = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGALRM, signal.SIGTERM, signal.SIGINT))
    try:
        t.start()
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


class RotationWatcher:
    """Background poller (20 ms) of rotation_sample() while the production `rotate` runs. Reads no credential. Its thread is started with
    the interrupting signals blocked (inherited mask), so OwnedRuns' creation-and-registration protection holds while it is active."""
    POLL = 0.02    # short: the checkpoint-before-change witness needs an observation inside that window

    def __init__(self, state, name, to_epoch):
        import threading
        self.state, self.name, self.to = state, name, to_epoch
        self.samples, self._stop = [], threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self._stop.is_set():
            try:
                self.samples.append(rotation_sample(self.state, self.name, self.to))
            except OSError:
                pass
            self._stop.wait(self.POLL)

    def __enter__(self):
        start_thread_signals_blocked(self._t)
        return self

    def __exit__(self, *a):
        self._stop.set()
        self._t.join(10)
        try:
            self.samples.append(rotation_sample(self.state, self.name, self.to))
        except OSError:
            pass
        return False


# ---------------------------------------------------------------------------------------------------------------------------------
# Controller toolset and private home helper staging (P2 5097525366). TopologyRuntime._bootstrap prepares the tree before node
# creation. The existing read-only fixture bind exposes the files. Executing the controller inside the node still requires a
# separate isolated root. Staging leaves the k3s image, launch arguments and PATH unchanged.
#
# Design (no second privileged container, no mounted-image copy, no shared propagation, no credential export, no CLI override):
#   * a disposable, label-owned image is built FROM the pinned BASE (build-time registry egress only, as the other fixture images);
#   * a private ROOT LAYOUT is built in a build stage and becomes the whole rootfs of a FROM-scratch image: the GNU tools at their real
#     paths (/bin/bash, /usr/bin/env, /usr/bin/timeout, mke2fs copied as mkfs.ext4, ...), their libraries and the musl loader at their
#     absolute paths, /etc/mke2fs.conf, and the private helper at /opt/bin/hoss-jumpbox-home.sh with its `#!/bin/bash` shebang. The exact
#     command line of hoss-topology's topo_home_run (`env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin timeout -k 5 120 <helper> ensure ...`) is
#     pinned, re-read from the CLI source (drift => refuse) and executed (mutation-free) as the validation step INSIDE that root. Nothing
#     of the k3s container is shadowed or edited: the root only ever exists as its own image/container rootfs. Running it inside k3s itself
#     would need chroot/mount privilege and is NOT attempted here;
#   * the root is validated in a throw-away container (no network, read-only, no capabilities, never privileged), then a never-started
#     labelled container is only `docker create`d so `docker cp` can copy ONLY the fixture-root paths OUT into the private fixture dir (0700);
#   * the extracted tree is re-digested on the host and must equal the digests measured in the image (drift => refuse);
#   * the PRIVATE home helper is emitted by the unmodified installer function and the public CLI is copied; both stay byte-exact
#     (digests recorded; the private variant must differ from the default by EXACTLY the one shipped option).
# Every docker object carries the run label, so the existing Reaper enumerates and removes it; the created container is also removed by
# the id this function itself received. Failures are finite categories only (tool NAMES from a fixed table; never command output).
# ---------------------------------------------------------------------------------------------------------------------------------
CTL_ROOT = "/opt/hoss-ctl"            # part-two destination probe only (preflight); the staged root layout below never writes here
CTL_BUILD_ROOT = "/fxroot"            # build-stage directory that becomes the ROOT of the final (FROM scratch) fixture image
CTL_PLATFORM = "linux/amd64"
CTL_LOADER = "ld-musl-x86_64.so.1"
CTL_HELPER_NAME = "hoss-jumpbox-home.sh"
# The EXACT contract of hoss-topology's topo_home_run, pinned here and re-read from the CLI source on every staging (drift => refuse):
#   env -i PATH=<CTL_HOME_PATH> timeout -k 5 <CTL_HOME_TIMEOUT> <CTL_HOME_SCRIPT> ensure NAME UID
CTL_HOME_SCRIPT = "/opt/bin/hoss-jumpbox-home.sh"
CTL_HOME_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
CTL_HOME_TIMEOUT = "120"
CTL_HELPER_REL = CTL_HOME_SCRIPT.lstrip("/")
CTL_CP_PATHS = ("bin", "sbin", "lib", "usr", "opt", "etc/mke2fs.conf")   # the ONLY paths copied out (never /etc, /dev, /proc: docker adds files there)
CTL_REQUIRED_FILES = ("bin/bash", "usr/bin/env", "usr/bin/timeout", "etc/mke2fs.conf", "lib/" + CTL_LOADER, CTL_HELPER_REL)
CTL_CLI_NAME = "hoss-topology"
CTL_VALIDATE_IN_IMAGE = "/ctl-validate.sh"
CTL_STAGE_IN_IMAGE = "/ctl-stage.sh"
CTL_HELPER_IN_CONTEXT = "/ctl-helper.sh"
CTL_INSTALLER = os.path.join(ROOT, "installer", "hoss-install.sh")
CTL_HELPER_END = "JBHOMEEOF\n}\n"
CTL_HELPER_OLD = "-E nodiscard -L HOSS-OPHOME"
CTL_HELPER_NEW = "-E nodiscard,lazy_itable_init=0 -L HOSS-OPHOME"
CTL_APK = ("bash", "coreutils", "util-linux", "util-linux-misc", "e2fsprogs", "jq", "openssh-keygen", "findutils", "grep", "sed", "gawk", "diffutils")
_GNU = "GNU coreutils"
_UL = "util-linux"
# (name, real binary, forced destination dir inside the fixture root ("" = the dir it was found in), version argv, required version text;
#  "" = presence only). The binary is COPIED under `name` (mkfs.ext4 selects its fs type by program name).
_DEST = {"env": "/usr/bin", "timeout": "/usr/bin"}
CTL_TOOLS = tuple((n, n, _DEST.get(n, ""), ("--version",), _GNU) for n in
                  ("stat", "cat", "ls", "chmod", "mkdir", "rmdir", "rm", "mv", "basename", "sort", "cut", "tr", "od", "wc", "mktemp",
                   "env", "timeout", "seq", "sync", "sha256sum",
                   "cp", "base64", "date", "sleep", "readlink")) + (
    ("bash", "bash", "/bin", ("--version",), "GNU bash"),
    ("mount", "mount", "", ("--version",), _UL), ("umount", "umount", "", ("--version",), _UL),
    ("mountpoint", "mountpoint", "", ("--version",), _UL), ("fallocate", "fallocate", "", ("--version",), _UL),
    ("losetup", "losetup", "", ("--version",), _UL), ("flock", "flock", "", ("--version",), _UL),
    ("mkfs.ext4", "mke2fs", "", ("-V",), "mke2fs"),
    ("jq", "jq", "", ("--version",), "jq-"), ("ssh-keygen", "ssh-keygen", "", (), ""),
    ("find", "find", "", ("--version",), "GNU findutils"), ("grep", "grep", "", ("--version",), "GNU grep"),
    ("sed", "sed", "", ("--version",), "GNU sed"), ("awk", "gawk", "", ("--version",), "GNU Awk"),
    ("cmp", "cmp", "", ("--version",), "GNU diffutils"))
CTL_TOOL_NAMES = tuple(t[0] for t in CTL_TOOLS)
# Harmless read-only SEMANTIC probes of the exact forms hoss-topology uses (date -u -d RFC3339 +%s, date +%s%N, cmp -s equal/unequal,
# base64 -d, fractional sleep, readlink -f, cp). (name, bash condition). Run inside the scratch root; nothing is written (read-only rootfs).
CTL_PROBES = (
    ("probe_date_rfc3339", '[ "$(date -u -d 2026-01-02T03:04:05Z +%s)" = 1767323045 ]'),
    ("probe_date_nanos", 'x=$(date +%s%N) && case "$x" in ""|*[!0-9]*) false;; *) [ "${#x}" -ge 19 ];; esac'),
    ("probe_cmp_equal", 'cmp -s <(printf abc) <(printf abc)'),
    ("probe_cmp_unequal", '! cmp -s <(printf abc) <(printf abd)'),
    ("probe_base64_decode", '[ "$(printf aGVsbG8= | base64 -d)" = hello ]'),
    ("probe_sleep_fraction", 'sleep 0.001'),
    ("probe_readlink_f", '[ "$(readlink -f /bin/../bin/bash)" = /bin/bash ]'),
    ("probe_cp", 'cp /etc/mke2fs.conf /dev/null'),
)
CTL_PROBE_NAMES = tuple(n for n, _c in CTL_PROBES)
CTL_HELPER_TOOLS = ("bash", "mount", "umount", "mountpoint", "stat", "fallocate", "mkfs.ext4", "sync", "cat", "ls", "grep", "chmod", "mkdir",
                    "rmdir", "rm", "mv", "basename", "losetup")     # what the emitted helper itself invokes (must be a subset of CTL_TOOLS)
CTL_CATEGORIES = ("invalid_run_id", "fixture_dir_unsafe", "stage_path_exists", "image_tag_collision", "ownership_query_failed", "arch_query_failed",
                  "platform_mismatch", "image_build_failed", "image_id_failed", "validate_failed", "report_malformed", "report_incomplete",
                  "report_no_files", "create_failed", "create_id_malformed", "copy_failed", "tree_unsafe_symlink", "tree_unsafe_mode",
                  "tree_unsafe_type", "tree_drift", "helper_emit_failed", "helper_drift", "helper_write_failed", "cli_missing", "cli_drift",
                  "created_container_not_removed", "tools_not_usable", "preflight_malformed", "preflight_failed",
                  "invocation_drift", "helper_not_runnable", "layout_incomplete") + tuple(
    c + s for c in ("arch_query", "image_build", "image_id", "validate", "create", "copy", "remove") for s in ("_timeout", "_unavailable"))


class ToolsetError(AssertionError):
    """Finite failure category (plus fixed tool names / counts). Never carries command output, paths or file content."""

    def __init__(self, category):
        super().__init__(category)
        self.category = category


def ctl_image_tag(run_id):
    if not RUN_ID_RE.fullmatch(run_id or ""):
        raise ToolsetError("invalid_run_id")
    return f"localhost/hossjb-topo-ctl:{run_id}"


def render_ctl_stage_script():
    """Runs in the BUILD stage: lays out the fixture ROOT under CTL_BUILD_ROOT with every tool at its real path (/bin/bash, /usr/bin/env, ...),
    its libraries and the musl loader at their absolute paths, /etc/mke2fs.conf and the helper at CTL_HOME_SCRIPT. Real copies only (no symlinks)."""
    lines = ["set -eu", f"R={CTL_BUILD_ROOT}", f"L={CTL_LOADER}", f"H={shlex.quote(CTL_HOME_SCRIPT)}",
             'mkdir -p "$R/bin" "$R/sbin" "$R/lib" "$R/etc" "$R/usr/bin" "$R/usr/sbin" "$R/opt/bin"',
             '[ -e "/lib/$L" ] || { echo "stage: musl loader missing" >&2; exit 1; }', 'cp -L "/lib/$L" "$R/lib/$L"',
             '[ -f /etc/mke2fs.conf ] || { echo "stage: mke2fs.conf missing" >&2; exit 1; }', 'cp -L /etc/mke2fs.conf "$R/etc/mke2fs.conf"',
             "find_real() {", "  for d in /usr/bin /usr/sbin /bin /sbin; do", '    p=$d/$1', '    [ -e "$p" ] || continue',
             '    t=$(readlink -f "$p")', '    case "$t" in */busybox*) continue;; esac', '    echo "$d $t"; return 0', "  done", "  return 1", "}",
             "stage() {", '  n=$1; r=$2; x=${3:-}',
             '  f=$(find_real "$r") || { echo "stage: no GNU (non-busybox) $r" >&2; exit 1; }',
             '  d=${x:-${f% *}}; src=${f#* }',
             '  mkdir -p "$R$d"; cp -L "$src" "$R$d/$n"',
             "  for lib in $(ldd \"$src\" 2>/dev/null | awk '/=>/ {print $3}'); do",
             '    if [ -e "$lib" ]; then mkdir -p "$R$(dirname "$lib")"; cp -L "$lib" "$R$lib"; fi', "  done", "}"]
    lines += [f"stage {shlex.quote(n)} {shlex.quote(real)} {shlex.quote(dest)}" for n, real, dest, _a, _m in CTL_TOOLS]
    lines += ['mkdir -p "$R$(dirname "$H")"', f'cp {CTL_HELPER_IN_CONTEXT} "$R$H"', 'chmod 0555 "$R$H"', 'chmod -R go-w,u-s,g-s,o-t "$R"', ""]
    return "\n".join(lines)


def render_ctl_validate_script():
    """Runs as /bin/bash INSIDE the scratch image whose root is the fixture root: tools resolve by the helper's own PATH, and the exact
    topo_home_run command line is executed (mutation-free: the helper refuses at its first state check, which proves shebang + tools)."""
    lines = ["set -u", "chk() {", "  n=$1; m=$2; shift 2",
             '  p=$(command -v "$n" 2>/dev/null) || { echo "TOOL $n missing"; return 0; }',
             '  case "$p" in /usr/sbin/"$n"|/usr/bin/"$n"|/sbin/"$n"|/bin/"$n") ;; *) echo "TOOL $n outside"; return 0;; esac',
             '  if [ -z "$m" ]; then echo "TOOL $n ok"; return 0; fi',
             '  o=$("$n" "$@" 2>&1 </dev/null) || true', '  case "$o" in *"$m"*) echo "TOOL $n ok";; *) echo "TOOL $n bad";; esac', "}"]
    lines += ["chk " + " ".join(shlex.quote(x) for x in (n, m) + tuple(a)) for n, _r, _x, a, m in CTL_TOOLS]
    lines += [f"if ( {c} ) >/dev/null 2>&1; then echo \"TOOL {n} ok\"; else echo \"TOOL {n} bad\"; fi" for n, c in CTL_PROBES]
    lines += [f"o=$(env -i PATH={CTL_HOME_PATH} timeout -k 5 {CTL_HOME_TIMEOUT} {CTL_HOME_SCRIPT} ensure 2>&1 </dev/null); rc=$?",
              'if [ "$rc" = 1 ] && [ "$o" = "hoss-jumpbox-home: state is not mounted" ]; then echo "HELPER ok"; else echo "HELPER bad"; fi',
              "cd / && find " + " ".join(CTL_CP_PATHS) + " -type f -exec sha256sum {} + | while read -r d p; do echo \"FILE $d $p\"; done", ""]
    return "\n".join(lines)


def render_ctl_dockerfile(run_id):
    return "\n".join(["ARG BASE_IMAGE", "FROM ${BASE_IMAGE} AS build", f"LABEL {LABEL_KEY}={run_id}", "RUN apk add --no-cache " + " ".join(CTL_APK),
                      f"COPY {CTL_HELPER_NAME} {CTL_HELPER_IN_CONTEXT}", f"COPY stage.sh {CTL_STAGE_IN_IMAGE}", f"RUN sh {CTL_STAGE_IN_IMAGE}",
                      "FROM scratch", f"LABEL {LABEL_KEY}={run_id}", f"COPY --from=build {CTL_BUILD_ROOT}/ /",
                      f"COPY validate.sh {CTL_VALIDATE_IN_IMAGE}", ""])


def write_ctl_context(ctxd, run_id, helper):
    os.makedirs(ctxd, 0o700)
    for name, text in (("Dockerfile", render_ctl_dockerfile(run_id)), ("stage.sh", render_ctl_stage_script()), ("validate.sh", render_ctl_validate_script()),
                       (CTL_HELPER_NAME, helper)):
        with open(os.path.join(ctxd, name), "wb" if isinstance(text, bytes) else "w") as f:
            f.write(text)
        os.chmod(os.path.join(ctxd, name), 0o600)


def ctl_validate_argv(tag, lbl):
    """Throw-away validation container whose ROOT is the fixture root: no network, read-only rootfs, no capabilities, no mounts, never
    privileged. PATH is exactly the helper's. Nothing outside the fixture root exists in it."""
    return ("docker", "run", "--rm", "--label", lbl, "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "64", "--memory", "256m", "-e", f"PATH={CTL_HOME_PATH}", "--entrypoint", "/bin/bash", tag, CTL_VALIDATE_IN_IMAGE)


def ctl_home_argv(name, uid):
    """The exact command line hoss-topology's topo_home_run executes (pinned and re-read from its source by judge_home_invocation)."""
    return ("env", "-i", f"PATH={CTL_HOME_PATH}", "timeout", "-k", "5", CTL_HOME_TIMEOUT, CTL_HOME_SCRIPT, "ensure", name, uid)


def judge_home_invocation(cli=TOPO):
    """Refuse (invocation_drift) unless the CLI source still contains exactly the pinned helper path, PATH, timeout and command line."""
    try:
        text = open(cli).read()
    except OSError:
        raise ToolsetError("cli_missing")
    run = re.findall(r'^topo_home_run\(\) \{ env -i PATH=(\S+) timeout -k 5 "\$HOME_TIMEOUT" "\$HOME_SCRIPT" ensure "\$1" "\$2" 9>&-; \}$', text, re.M)
    scr, tmo = re.findall(r"^HOME_SCRIPT=(\S+)$", text, re.M), re.findall(r"^HOME_TIMEOUT=(\d+)$", text, re.M)
    if run != [CTL_HOME_PATH] or scr != [CTL_HOME_SCRIPT] or tmo != [CTL_HOME_TIMEOUT]:
        raise ToolsetError("invocation_drift")


def judge_root_layout(files, helper_sha):
    """Every fixed path the invocation needs exists in the fixture root, and the staged helper is byte-identical to the private helper."""
    if any(p not in files for p in CTL_REQUIRED_FILES):
        raise ToolsetError("layout_incomplete")
    if files[CTL_HELPER_REL] != helper_sha:
        raise ToolsetError("helper_drift")


def judge_tool_report(text, tools=CTL_TOOL_NAMES + CTL_PROBE_NAMES):
    seen, files, helper = {}, {}, None
    for line in text.splitlines():
        p = line.split()
        if not p:
            continue
        if p[0] == "TOOL" and len(p) == 3 and p[1] in tools and p[1] not in seen and p[2] in ("ok", "bad", "outside", "missing"):
            seen[p[1]] = p[2]
        elif p[0] == "HELPER" and len(p) == 2 and helper is None and p[1] in ("ok", "bad"):
            helper = p[1]
        elif p[0] == "FILE" and len(p) == 3 and re.fullmatch(r"[0-9a-f]{64}", p[1]) and p[2] not in files:
            files[p[2][2:] if p[2].startswith("./") else p[2]] = p[1]
        else:
            raise ToolsetError("report_malformed")
    if set(seen) != set(tools) or helper is None:
        raise ToolsetError("report_incomplete")
    bad = sorted(n for n, v in seen.items() if v != "ok")
    if bad:
        raise ToolsetError("tools_not_usable:" + ",".join(bad))
    if helper != "ok":
        raise ToolsetError("helper_not_runnable")
    if not files:
        raise ToolsetError("report_no_files")
    return files


def read_ctl_tree(root):
    """relative path -> sha256 of every regular file; refuses symlinks, special files and setuid/setgid/sticky/group- or world-writable entries."""
    def check(p):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            raise ToolsetError("tree_unsafe_symlink")
        if st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | stat.S_IWGRP | stat.S_IWOTH):
            raise ToolsetError("tree_unsafe_mode")
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise ToolsetError("tree_unsafe_type")
        return st
    check(root)
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            if stat.S_ISREG(check(p).st_mode):
                out[os.path.relpath(p, root)] = sha(p)
    return out


def compare_ctl_trees(image, host):
    if image != host:
        m, e = len(set(image) - set(host)), len(set(host) - set(image))
        c = len([k for k in set(image) & set(host) if image[k] != host[k]])
        raise ToolsetError(f"tree_drift:missing={m},extra={e},changed={c}")


def emit_private_helper(installer=CTL_INSTALLER, runner=sh):
    """(default_bytes, private_bytes) emitted by the UNMODIFIED installer function (sliced exactly like the existing helper tests)."""
    text = open(installer).read()
    a = text.index("emit_home_script() {")
    b = text.index(CTL_HELPER_END, a) + len(CTL_HELPER_END)
    out = []
    for variant in ("default", "private"):
        try:
            r = runner("bash", "-c", "set -euo pipefail\n" + text[a:b] + f"\nemit_home_script {variant}\n", timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            raise ToolsetError("helper_emit_failed")
        if r.returncode != 0 or not r.stdout:
            raise ToolsetError("helper_emit_failed")
        out.append(r.stdout)
    return out[0], out[1]


def judge_helper(default, private):
    """The private helper must be the default helper with EXACTLY the one shipped option change, and a plain bash script."""
    ok = (default.startswith(b"#!/bin/bash\n") and private.startswith(b"#!/bin/bash\n") and b"\0" not in default + private
          and default.count(CTL_HELPER_OLD.encode()) == 1 and private.count(CTL_HELPER_NEW.encode()) == 1
          and private.count(CTL_HELPER_OLD.encode()) == 0 and private == default.replace(CTL_HELPER_OLD.encode(), CTL_HELPER_NEW.encode()))
    if not ok:
        raise ToolsetError("helper_drift")
    return {"sha256_default": hashlib.sha256(default).hexdigest(), "sha256_private": hashlib.sha256(private).hexdigest()}


def _ctl_run(runner, cat, *argv, timeout=60):
    try:
        return runner(*argv, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ToolsetError(cat + "_timeout")
    except OSError:
        raise ToolsetError(cat + "_unavailable")


def stage_controller_toolset(fx, run_id, base, k3s_image, installer=CTL_INSTALLER, cli=TOPO, runner=sh, absent_fn=absent):
    """Prepare + validate the staged toolset under <fx>/ctl (tree/, helper, CLI). Returns a manifest of digests/ids only.
    Raises ToolsetError(category). Touches NO k3s container. Owned docker objects: one labelled image tag, one never-started labelled
    container (removed by the id received from `docker create`)."""
    tag = ctl_image_tag(run_id)
    lbl = f"{LABEL_KEY}={run_id}"
    if os.path.islink(fx) or not os.path.isdir(fx) or os.stat(fx).st_mode & 0o077:
        raise ToolsetError("fixture_dir_unsafe")
    ctxd, stage = os.path.join(fx, "ctx", "ctl"), os.path.join(fx, "ctl")
    if os.path.lexists(ctxd) or os.path.lexists(stage):
        raise ToolsetError("stage_path_exists")
    try:
        if not absent_fn("image", tag, runner=runner):
            raise ToolsetError("image_tag_collision")
    except QueryFailed:
        raise ToolsetError("ownership_query_failed")
    try:
        plat = {}
        for ref in (base, k3s_image):
            r = _ctl_run(runner, "arch_query", "docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", ref)
            if r.returncode != 0:
                raise ToolsetError("arch_query_failed")
            plat[ref] = r.stdout.decode().strip()
        if set(plat.values()) != {CTL_PLATFORM}:
            raise ToolsetError("platform_mismatch")
        judge_home_invocation(cli)                    # the invocation the fixture is built for must still be the CLI's actual one
        default, private = emit_private_helper(installer, runner)
        hashes = judge_helper(default, private)
        os.makedirs(os.path.join(fx, "ctx"), 0o700, exist_ok=True)
        write_ctl_context(ctxd, run_id, private)
        r = _ctl_run(runner, "image_build", "docker", "build", "-q", "--label", lbl, "--build-arg", f"BASE_IMAGE={base}", "-t", tag, ctxd, timeout=500)
        if r.returncode != 0:
            raise ToolsetError("image_build_failed")
        r = _ctl_run(runner, "image_id", "docker", "image", "inspect", "--format", "{{.Id}}", tag)
        image_id = r.stdout.decode().strip()
        if r.returncode != 0 or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            raise ToolsetError("image_id_failed")
        r = _ctl_run(runner, "validate", *ctl_validate_argv(tag, lbl), timeout=120)
        if r.returncode != 0:
            raise ToolsetError("validate_failed")
        image_files = judge_tool_report(r.stdout.decode(errors="replace"))
        judge_root_layout(image_files, hashes["sha256_private"])
        # The scratch image has no CMD. Docker requires a command even for a container used only by docker cp.
        r = _ctl_run(runner, "create", "docker", "create", "--label", lbl, "--network", "none", tag, "/bin/bash", "-c", "exit 0")
        cid = r.stdout.decode().strip()
        if r.returncode != 0:
            raise ToolsetError("create_failed")
        if not re.fullmatch(r"[0-9a-f]{12,64}", cid):
            raise ToolsetError("create_id_malformed")
        removed = False
        try:
            os.makedirs(stage, 0o700)
            os.makedirs(os.path.join(stage, "tree"), 0o700)
            for rel in CTL_CP_PATHS:      # only the fixture-root paths: never /etc, /dev, /proc or /sys (docker adds files there)
                dst = os.path.join(stage, "tree", os.path.dirname(rel))
                os.makedirs(dst, 0o700, exist_ok=True)
                r = _ctl_run(runner, "copy", "docker", "cp", f"{cid}:/{rel}", dst, timeout=120)
                if r.returncode != 0:
                    raise ToolsetError("copy_failed")
        finally:
            try:
                removed = _ctl_run(runner, "remove", "docker", "rm", "-f", "-v", cid).returncode == 0
            except ToolsetError:
                removed = False
        if not removed:
            raise ToolsetError("created_container_not_removed")
        compare_ctl_trees(image_files, read_ctl_tree(os.path.join(stage, "tree")))
        hp = os.path.join(stage, CTL_HELPER_NAME)
        try:
            fd = os.open(hp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(fd, "wb") as f:
                f.write(private)
        except OSError:
            raise ToolsetError("helper_write_failed")
        if sha(hp) != hashes["sha256_private"]:
            raise ToolsetError("helper_drift")
        if not os.path.isfile(cli):
            raise ToolsetError("cli_missing")
        cp = os.path.join(stage, CTL_CLI_NAME)
        with open(cli, "rb") as s_, os.fdopen(os.open(cp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o500), "wb") as d_:
            d_.write(s_.read())
        if sha(cp) != sha(cli):
            raise ToolsetError("cli_drift")
        return {"image": tag, "image_id": image_id, "platform": CTL_PLATFORM, "tools": list(CTL_TOOL_NAMES), "tree": dict(sorted(image_files.items())),
                "tree_sha256": hashlib.sha256("".join(f"{k} {v}\n" for k, v in sorted(image_files.items())).encode()).hexdigest(),
                "helper": dict(hashes, path=CTL_HOME_SCRIPT, interpreter="/bin/bash"), "cli": {"sha256": sha(cp)}}
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)      # only paths this function created; the label-owned docker objects are swept by Reaper
        shutil.rmtree(ctxd, ignore_errors=True)
        raise


CTL_K3S_PREFLIGHT = ('command -v sh >/dev/null && echo "BIN sh ok" || echo "BIN sh missing"; '
                     '[ -c /dev/loop-control ] && echo "LOOP control ok" || echo "LOOP control missing"; '
                     'grep -qw loop /proc/devices && echo "LOOP driver ok" || echo "LOOP driver missing"; '
                     '[ -e ' + CTL_ROOT + ' ] && echo "CTL present" || echo "CTL absent"')


def ctl_k3s_preflight_argv(k3s):
    """For part two: read-only probe INSIDE the already-owned k3s container (not called by anything yet)."""
    return ("docker", "exec", k3s, "sh", "-c", CTL_K3S_PREFLIGHT)


def judge_k3s_preflight(out, ctl="absent"):
    want = {("BIN", "sh"): "ok", ("LOOP", "control"): "ok", ("LOOP", "driver"): "ok", ("CTL", ctl): None}
    got = set()
    for line in out.splitlines():
        p = tuple(line.split())
        if not p:
            continue
        if len(p) == 3 and (p[0], p[1]) in want and want[(p[0], p[1])] is not None:
            if p[2] != "ok":
                raise ToolsetError("preflight_failed")
            got.add((p[0], p[1]))
        elif len(p) == 2 and p[0] == "CTL" and p[1] in ("present", "absent"):
            if p[1] != ctl:
                raise ToolsetError("preflight_failed")
            got.add(("CTL", ctl))
        else:
            raise ToolsetError("preflight_malformed")
    if got != set(want):
        raise ToolsetError("preflight_malformed")


class NodePreflightError(AssertionError):
    """Category only; never carries raw container output."""

    def __init__(self, category, codes=()):
        super().__init__(category + (": " + ",".join(codes) if codes else ""))
        self.category = category
        self.codes = tuple(codes)


NODE_PREFLIGHT_DESTS = (CTL_ROOT, "/var/lib/hoss")
NODE_PREFLIGHT_TIMEOUT = 30
NODE_PREFLIGHT_MAX_OUT = 4096
# Read-only probe. Absence is never inferred from error text: each path is walked component by component from / and a component is
# "absent" only when a SUCCESSFUL, complete `LC_ALL=C ls -1a` of its (existing, real, searchable) parent lists the dot entries but not
# the component as an entire line. A listed leaf (even a dangling link) is present. Any existing symlink/non-directory ancestor,
# unreadable/unsearchable parent, listing failure or inconsistent evidence is "error". Listing output is never echoed.
# dest_state ROOT PATH: ROOT is "" in production (the real /); tests pass a temporary tree root.
NODE_DEST_FN = r'''dest_state() {
R=$1; D=$2; cur=/; rest=${D#/}
nl='
'
while :; do
comp=${rest%%/*}
if [ "$comp" = "$rest" ]; then leaf=1; else leaf=0; rest=${rest#*/}; fi
if [ "$cur" = / ]; then dir=$R/; p=$R/$comp; nxt=/$comp; else dir=$R$cur; p=$R$cur/$comp; nxt=$cur/$comp; fi
[ -n "$comp" ] || { echo error; return; }
[ -d "$dir" ] && { [ "$cur" = / ] || [ ! -L "$dir" ]; } && [ -r "$dir" ] && [ -x "$dir" ] || { echo error; return; }
l=$(LC_ALL=C ls -1a -- "$dir" 2>/dev/null) || { echo error; return; }
l=$nl$l$nl
case $l in *"$nl.$nl"*) ;; *) echo error; return;; esac
case $l in *"$nl..$nl"*) ;; *) echo error; return;; esac
case $l in *"$nl$comp$nl"*) f=1;; *) f=0;; esac
if [ "$f" = 0 ]; then
if [ -e "$p" ] || [ -L "$p" ]; then echo error; return; fi
echo absent; return
fi
{ [ -e "$p" ] || [ -L "$p" ]; } || { echo error; return; }
if [ "$leaf" = 1 ]; then echo present; return; fi
[ ! -L "$p" ] && [ -d "$p" ] || { echo error; return; }
cur=$nxt
done
}
'''
NODE_PREFLIGHT_SCRIPT = (
    'command -v sh >/dev/null && echo "BIN sh ok" || echo "BIN sh missing"; '
    '[ -c /dev/loop-control ] && echo "LOOP control ok" || echo "LOOP control missing"; '
    'grep -qw loop /proc/devices && echo "LOOP driver ok" || echo "LOOP driver missing"; '
    + NODE_DEST_FN +
    'for d in ' + " ".join(NODE_PREFLIGHT_DESTS) + '; do s=$(dest_state "" "$d") || s=error; '
    'case $s in absent|present|error) ;; *) s=error;; esac; echo "DEST $d $s"; done')


def node_preflight_argv(cid):
    return ("docker", "exec", cid, "sh", "-c", NODE_PREFLIGHT_SCRIPT)


# Fixed allowlist, deterministic report order. Codes are constants: never derived from container output.
_PREFLIGHT_CODES = (
    (("BIN", "sh"), "missing", "shell_missing"),
    (("LOOP", "control"), "missing", "loop_control_missing"),
    (("LOOP", "driver"), "missing", "loop_driver_missing"),
    (("DEST", NODE_PREFLIGHT_DESTS[0]), "present", "ctl_dest_present"),
    (("DEST", NODE_PREFLIGHT_DESTS[0]), "error", "ctl_dest_error"),
    (("DEST", NODE_PREFLIGHT_DESTS[1]), "present", "state_dest_present"),
    (("DEST", NODE_PREFLIGHT_DESTS[1]), "error", "state_dest_error"),
)


def judge_node_preflight(out):
    """Exactly five distinct observations, each once. Valid status/key pairings only; a valid negative reports ALL failed codes."""
    ok = {("BIN", "sh"): ("ok", "missing"), ("LOOP", "control"): ("ok", "missing"), ("LOOP", "driver"): ("ok", "missing")}
    ok.update({("DEST", d): ("absent", "present", "error") for d in NODE_PREFLIGHT_DESTS})
    seen = {}
    for line in out.splitlines():
        p = tuple(line.split(" "))
        if len(p) != 3 or p[0] not in ("BIN", "LOOP", "DEST"):
            raise NodePreflightError("preflight_malformed")
        key = (p[0], p[1])
        if key not in ok or key in seen or p[2] not in ok[key]:
            raise NodePreflightError("preflight_malformed")
        seen[key] = p[2]
    if set(seen) != set(ok):
        raise NodePreflightError("preflight_malformed")
    codes = tuple(c for key, val, c in _PREFLIGHT_CODES if seen[key] == val)
    if codes:
        raise NodePreflightError("preflight_failed", codes)


def node_suitability_preflight(cid, run_id, runner=sh):
    """One attempt, no retries. Verifies the exact full running container ID and its run label, then ONE bounded read-only exec by that ID."""
    if not isinstance(cid, str) or not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise NodePreflightError("preflight_bad_id")
    fmt = '{{.Id}} {{.State.Running}} {{index .Config.Labels "' + LABEL_KEY + '"}}'
    try:
        r = runner("docker", "inspect", "--format", fmt, cid, timeout=NODE_PREFLIGHT_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise NodePreflightError("preflight_timeout") from None
    if r.returncode != 0 or not isinstance(r.stdout, bytes) or len(r.stdout) > NODE_PREFLIGHT_MAX_OUT:
        raise NodePreflightError("preflight_ownership")
    try:
        parts = r.stdout.decode("ascii").rstrip("\n").split(" ")
    except UnicodeDecodeError:
        raise NodePreflightError("preflight_ownership") from None
    if len(parts) != 3 or parts[0] != cid or parts[1] != "true" or not run_id or parts[2] != run_id:
        raise NodePreflightError("preflight_ownership")
    try:
        r = runner(*node_preflight_argv(cid), timeout=NODE_PREFLIGHT_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise NodePreflightError("preflight_timeout") from None
    if r.returncode != 0:
        raise NodePreflightError("preflight_failed")
    if not isinstance(r.stdout, bytes) or len(r.stdout) > NODE_PREFLIGHT_MAX_OUT:
        raise NodePreflightError("preflight_malformed")
    try:
        text = r.stdout.decode("ascii")
    except UnicodeDecodeError:
        raise NodePreflightError("preflight_malformed") from None
    judge_node_preflight(text)


class NodeToolsetError(NodePreflightError):
    """Category (+ counts) only; never carries raw container output."""


NODE_TOOLSET_TIMEOUT = 60
NODE_TOOLSET_MAX_OUT = 2 * 1024 * 1024
NODE_TOOLSET_PATH_RE = re.compile(r"/[A-Za-z0-9._/-]{1,200}")
NODE_TOOLSET_SHA_RE = re.compile(r"[0-9a-f]{64}")
NODE_TOOLSET_LINE_RE = re.compile(r"([0-9a-f]{64})  \./(.+)")
# Read-only, in-node, existing node utilities only (sh, find, sha256sum, echo). The fixture dir arrives as $1 (never interpolated).
# Nothing is executed from the staged tree. Any failing step exits non-zero before END, so an incomplete observation is never accepted.
NODE_TOOLSET_SCRIPT = (
    'd=$1/ctl\n'
    '[ -d "$d" ] && [ ! -L "$d" ] && [ -d "$d/tree" ] && [ ! -L "$d/tree" ] || exit 1\n'
    'x=$(find "$d" ! -type f ! -type d) || exit 1\n'
    'if [ -z "$x" ]; then echo "NONREG 0"; else echo "NONREG 1"; echo END; exit 0; fi\n'
    'for e in "$d"/* "$d"/.[!.]* "$d"/..?*; do [ -e "$e" ] || continue; echo "TOP ${e##*/}"; done\n'
    'for f in ' + CTL_HELPER_NAME + ' ' + CTL_CLI_NAME + '; do s=$(sha256sum "$d/$f") || exit 1; echo "ROOT $f ${s%% *}"; done\n'
    'cd "$d/tree" || exit 1\n'
    'find . -type f -exec sha256sum {} + || exit 1\n'
    'echo END\n')


def node_toolset_argv(cid, fx):
    return ("docker", "exec", cid, "sh", "-c", NODE_TOOLSET_SCRIPT, "sh", fx)


def node_toolset_judge_mounts(text, cid, run_id, fx):
    """Header: exact full ID, running, run label. Mounts: exactly ONE mount with destination fx, type bind, read-only, source fx (or its real path)."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise NodeToolsetError("toolset_ownership")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[0] != cid or parts[1] != "true" or not run_id or parts[2] != run_id:
        raise NodeToolsetError("toolset_ownership")
    sources = {fx, os.path.realpath(fx)}
    hits = []
    for ln in lines[1:]:
        try:
            typ, src, dst, rw = ln.split("\t")
        except ValueError:
            raise NodeToolsetError("toolset_mount_malformed") from None
        if dst.startswith(fx + "/"):
            raise NodeToolsetError("toolset_mount_ambiguous")
        if dst == fx:
            hits.append((typ, src, rw))
    if len(hits) != 1:
        raise NodeToolsetError("toolset_mount_ambiguous")
    typ, src, rw = hits[0]
    if typ != "bind" or src not in sources or rw != "false":
        raise NodeToolsetError("toolset_mount_wrong")


def node_toolset_judge_observation(text, staged):
    """Compare the in-node observation to the staged digests. Exact: no extra, missing, duplicate or unparseable entry is tolerated."""
    tree, helper, cli = staged.get("tree"), (staged.get("helper") or {}).get("sha256_private"), (staged.get("cli") or {}).get("sha256")
    if (not isinstance(tree, dict) or not tree or not all(isinstance(k, str) and isinstance(v, str) and NODE_TOOLSET_SHA_RE.fullmatch(v) for k, v in tree.items())
            or not all(isinstance(x, str) and NODE_TOOLSET_SHA_RE.fullmatch(x) for x in (helper, cli))):
        raise NodeToolsetError("toolset_manifest_invalid")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[-1] != "END" or lines.count("END") != 1:
        raise NodeToolsetError("toolset_incomplete")
    lines.pop()
    nonreg, top, roots, seen = [], [], {}, {}
    for ln in lines:
        p = ln.split(" ")
        if p[0] == "NONREG" and len(p) == 2:
            nonreg.append(p[1])
        elif p[0] == "TOP" and len(p) == 2 and p[1]:
            top.append(p[1])
        elif p[0] == "ROOT" and len(p) == 3 and p[1] not in roots and NODE_TOOLSET_SHA_RE.fullmatch(p[2]):
            roots[p[1]] = p[2]
        else:
            m = NODE_TOOLSET_LINE_RE.fullmatch(ln)
            if not m or m.group(2) in seen:
                raise NodeToolsetError("toolset_malformed")
            seen[m.group(2)] = m.group(1)
    if nonreg != ["0"]:
        raise NodeToolsetError("toolset_nonregular" if nonreg == ["1"] else "toolset_malformed")
    if sorted(top) != sorted(["tree", CTL_HELPER_NAME, CTL_CLI_NAME]) or set(roots) != {CTL_HELPER_NAME, CTL_CLI_NAME}:
        raise NodeToolsetError("toolset_layout")
    if roots[CTL_HELPER_NAME] != helper or roots[CTL_CLI_NAME] != cli:
        raise NodeToolsetError("toolset_mismatch", ("helper" if roots[CTL_HELPER_NAME] != helper else "cli",))
    if seen != tree:
        m = len(set(tree) - set(seen))
        e = len(set(seen) - set(tree))
        c = len([k for k in set(tree) & set(seen) if tree[k] != seen[k]])
        raise NodeToolsetError("toolset_mismatch", (f"tree:missing={m},extra={e},changed={c}",))


def node_toolset_observation(cid, run_id, fx, staged, runner=sh):
    """One attempt, no retries. Verifies the exact running container ID, run label and the read-only fixture bind, then ONE bounded read-only
    in-node observation by ID; the tree, helper and CLI digests must equal the staged ones. Raises NodeToolsetError (category only)."""
    if not isinstance(cid, str) or not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise NodeToolsetError("toolset_bad_id")
    if not isinstance(fx, str) or not NODE_TOOLSET_PATH_RE.fullmatch(fx) or "//" in fx or not isinstance(staged, dict):
        raise NodeToolsetError("toolset_bad_input")
    fmt = ('{{.Id}} {{.State.Running}} {{index .Config.Labels "' + LABEL_KEY + '"}}'
           '{{range .Mounts}}{{"\\n"}}{{.Type}}{{"\\t"}}{{.Source}}{{"\\t"}}{{.Destination}}{{"\\t"}}{{.RW}}{{end}}')
    try:
        r = runner("docker", "inspect", "--format", fmt, cid, timeout=NODE_PREFLIGHT_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise NodeToolsetError("toolset_timeout") from None
    except OSError:
        raise NodeToolsetError("toolset_unavailable") from None
    if r.returncode != 0 or not isinstance(r.stdout, bytes) or len(r.stdout) > NODE_PREFLIGHT_MAX_OUT:
        raise NodeToolsetError("toolset_ownership")
    try:
        node_toolset_judge_mounts(r.stdout.decode("ascii"), cid, run_id, fx)
    except UnicodeDecodeError:
        raise NodeToolsetError("toolset_ownership") from None
    try:
        r = runner(*node_toolset_argv(cid, fx), timeout=NODE_TOOLSET_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise NodeToolsetError("toolset_timeout") from None
    except OSError:
        raise NodeToolsetError("toolset_unavailable") from None
    if r.returncode != 0:
        raise NodeToolsetError("toolset_observation_failed")
    if not isinstance(r.stdout, bytes) or len(r.stdout) > NODE_TOOLSET_MAX_OUT:
        raise NodeToolsetError("toolset_malformed")
    try:
        text = r.stdout.decode("ascii")
    except UnicodeDecodeError:
        raise NodeToolsetError("toolset_malformed") from None
    node_toolset_judge_observation(text, staged)


class NodeRootError(NodeToolsetError):
    """Category only (finite set); never carries raw container output."""


NODE_ROOT_TIMEOUT = 120
NODE_ROOT_MAX_OUT = 1024 * 1024
NODE_ROOT_DEST = CTL_ROOT
NODE_ROOT_CLI_REL = "opt/bin/" + CTL_CLI_NAME
NODE_ROOT_PATH_RE = re.compile(r"[A-Za-z0-9._+/-]{1,300}")
NODE_ROOT_EXIT = {10: "root_identity", 11: "root_source", 12: "root_parent", 13: "root_dest_present", 14: "root_dest_create", 15: "root_copy"}
# In-node build of the PRIVATE controller root. Existing node utilities only (sh, find, sort, cp, mkdir, chmod, chown, stat, sha256sum, awk).
# $1 = fixture dir (read-only bind), $2 = destination. Nothing from the staged tree is executed. No -p/-a (caller ownership is never
# preserved), no symlinks or special files are copied (the source is re-checked), the destination is created with an exclusive mkdir and is
# never deleted by this script: a partial result is left in place and the whole node is fail-stopped by the caller.
NODE_ROOT_SCRIPT = (
    'fx=$1; d=$2; s=$fx/ctl; p=${d%/*}\n'
    'umask 077\n'
    '[ "$(id -u)" = 0 ] && [ "$(id -g)" = 0 ] || exit 10\n'
    '[ -d "$s" ] && [ ! -L "$s" ] && [ -d "$s/tree" ] && [ ! -L "$s/tree" ] || exit 11\n'
    '[ -f "$s/' + CTL_CLI_NAME + '" ] && [ ! -L "$s/' + CTL_CLI_NAME + '" ] || exit 11\n'
    'x=$(find "$s" ! -type f ! -type d) || exit 11\n'
    '[ -z "$x" ] || exit 11\n'
    'bad=$(LC_ALL=C find "$s" -name "*[!a-zA-Z0-9._+-]*") || exit 11\n'
    '[ -z "$bad" ] || exit 11\n'
    'mt=$(awk -v p="$p" -v d="$d" \'$5 == p || $5 == d || index($5, d "/") == 1 {print 1}\' /proc/self/mountinfo) || exit 12\n'
    '[ -z "$mt" ] || exit 12\n'
    'if [ -L "$p" ]; then exit 12; fi\n'
    'if [ -e "$p" ]; then [ -d "$p" ] || exit 12; else mkdir "$p" || exit 12; chmod 0755 "$p" || exit 12; fi\n'
    'o=$(stat -c %u "$p") && m=$(stat -c %a "$p") || exit 12\n'
    '[ "$o" = 0 ] || exit 12\n'
    'l=${m#"${m%??}"}\n'
    'case $l in [2367]?|?[2367]) exit 12;; esac\n'
    '[ ! -e "$d" ] && [ ! -L "$d" ] || exit 13\n'
    'mkdir "$d" || exit 14\n'
    'chmod 0755 "$d" && chown 0:0 "$d" || exit 14\n'
    'cd "$s/tree" || exit 15\n'
    'dl=$(find . -type d) || exit 15\n'
    'printf \'%s\\n\' "$dl" | while IFS= read -r e; do [ "$e" = . ] && continue; '
    # The scratch build pre-creates optional search paths. Only materialize parents of manifest files.
    'children=$(find "$e" -type f) || exit 1; [ -n "$children" ] || continue; mkdir "$d/$e" && chmod 0755 "$d/$e" && chown 0:0 "$d/$e" || exit 1; done || exit 15\n'
    'fl=$(find . -type f) || exit 15\n'
    'printf \'%s\\n\' "$fl" | while IFS= read -r f; do cp -- "$f" "$d/$f" && chown 0:0 "$d/$f" || exit 1; '
    'if [ -x "$f" ]; then chmod 0755 "$d/$f"; else chmod 0644 "$d/$f"; fi || exit 1; done || exit 15\n'
    '[ -d "$d/opt/bin" ] && [ ! -L "$d/opt/bin" ] || exit 15\n'
    '[ ! -e "$d/' + NODE_ROOT_CLI_REL + '" ] && [ ! -L "$d/' + NODE_ROOT_CLI_REL + '" ] || exit 15\n'
    'cp -- "$s/' + CTL_CLI_NAME + '" "$d/' + NODE_ROOT_CLI_REL + '" && chown 0:0 "$d/' + NODE_ROOT_CLI_REL + '" && chmod 0755 "$d/' + NODE_ROOT_CLI_REL + '" || exit 15\n'
    'echo BEGIN\n'
    'entries=$(find "$d") || exit 15\n'
    'printf \'%s\\n\' "$entries" | while IFS= read -r e; do\n'
    '  if [ -L "$e" ]; then echo "L $e"\n'
    '  elif [ -d "$e" ]; then echo "D $(stat -c \'%u %g %a\' "$e") $e"\n'
    '  elif [ -f "$e" ]; then echo "F $(stat -c \'%u %g %a\' "$e") $(sha256sum "$e" | cut -d\' \' -f1) $e"\n'
    '  else echo "O $e"; fi\n'
    'done || exit 15\n'
    'echo END\n')


def node_root_argv(cid, fx, dest=NODE_ROOT_DEST):
    return ("docker", "exec", cid, "sh", "-c", NODE_ROOT_SCRIPT, "sh", fx, dest)


def _mode_safe(mode, is_dir):
    """Three octal digits; no group/other write; regular files must not be setuid/setgid (3 digits already excludes that)."""
    return bool(re.fullmatch(r"[0-7]{3}", mode)) and mode[1] not in "2367" and mode[2] not in "2367"


def node_root_judge(text, staged, dest=NODE_ROOT_DEST):
    """Exact comparison of the in-node result with the staged digests: every staged file once with its staged hash plus the CLI; root-owned,
    safe modes, helper and CLI 0755, no symlink or special file, no unexpected file. Raises NodeRootError(category)."""
    tree, helper, cli = staged.get("tree"), (staged.get("helper") or {}).get("sha256_private"), (staged.get("cli") or {}).get("sha256")
    if (not isinstance(tree, dict) or not tree or not all(isinstance(v, str) and NODE_TOOLSET_SHA_RE.fullmatch(v) for v in tree.values())
            or not all(isinstance(x, str) and NODE_TOOLSET_SHA_RE.fullmatch(x) for x in (helper, cli))):
        raise NodeRootError("root_manifest_invalid")
    if tree.get(CTL_HELPER_REL) != helper:
        raise NodeRootError("root_helper_mismatch")
    want = dict(tree)
    if NODE_ROOT_CLI_REL in want:
        raise NodeRootError("root_manifest_invalid")
    want[NODE_ROOT_CLI_REL] = cli
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) < 3 or lines[0] != "BEGIN" or lines[-1] != "END" or lines.count("BEGIN") != 1 or lines.count("END") != 1:
        raise NodeRootError("root_incomplete")
    expected_dirs = {dest}
    for rel in want:
        if not isinstance(rel, str) or any(c in ("", ".", "..") for c in rel.split("/")):
            raise NodeRootError("root_manifest_invalid")
        parent = os.path.dirname(rel)
        while parent:
            expected_dirs.add(dest + "/" + parent)
            parent = os.path.dirname(parent)
    seen, dirs = {}, set()
    for ln in lines[1:-1]:
        p = ln.split(" ")
        if p[0] == "D" and len(p) == 5:
            _, u, g, mode, path = p
        elif p[0] == "F" and len(p) == 6:
            _, u, g, mode, sh_, path = p
            if not NODE_TOOLSET_SHA_RE.fullmatch(sh_):
                raise NodeRootError("root_malformed")
        else:
            raise NodeRootError("root_nonregular" if p[0] in ("L", "O") and len(p) == 2 else "root_malformed")
        if not NODE_ROOT_PATH_RE.fullmatch(path) or "//" in path or "/./" in path or "/../" in path or not (path == dest or path.startswith(dest + "/")):
            raise NodeRootError("root_malformed")
        if u != "0" or g != "0":
            raise NodeRootError("root_ownership")
        if not _mode_safe(mode, p[0] == "D"):
            raise NodeRootError("root_mode")
        if p[0] == "F":
            rel = path[len(dest) + 1:]
            if rel in seen:
                raise NodeRootError("root_malformed")
            if mode not in ("644", "755") or (rel in (CTL_HELPER_REL, NODE_ROOT_CLI_REL) and mode != "755"):
                raise NodeRootError("root_mode")
            seen[rel] = sh_
        else:
            if path in dirs:
                raise NodeRootError("root_malformed")
            dirs.add(path)
            if mode != "755":
                raise NodeRootError("root_mode")
    if dirs != expected_dirs:
        raise NodeRootError("root_directory_mismatch", (f"missing={len(expected_dirs - dirs)},extra={len(dirs - expected_dirs)}",))
    if seen != want:
        m, e = len(set(want) - set(seen)), len(set(seen) - set(want))
        c = len([k for k in set(want) & set(seen) if want[k] != seen[k]])
        raise NodeRootError("root_mismatch", (f"missing={m},extra={e},changed={c}",))


def node_controller_root(cid, run_id, fx, staged, runner=sh, dest=NODE_ROOT_DEST):
    """One attempt, zero retries. Builds the private controller root at /opt/hoss-ctl INSIDE the owned node from the verified staged tree
    and CLI only, then verifies it. Input errors are refused before the node is touched. After that every step runs under a
    ContainerCancelGuard registered on the exact full container ID: any failure, timeout, cancellation or uncertainty fail-stops the whole
    node (nothing is deleted) and the guard stays blocked, so no child can be launched. Raises NodeRootError (category only)."""
    if not isinstance(cid, str) or not FULL_CID_RE.fullmatch(cid):
        raise NodeRootError("root_bad_id")
    if (not isinstance(fx, str) or not NODE_TOOLSET_PATH_RE.fullmatch(fx) or "//" in fx or not isinstance(staged, dict)
            or dest != NODE_ROOT_DEST or not RUN_ID_RE.fullmatch(run_id or "")):
        raise NodeRootError("root_bad_input")
    guard = ContainerCancelGuard(run_id, runner=runner)
    try:
        guard.register(cid)
    except CancelBlocked:
        raise NodeRootError("root_ownership") from None
    fmt = ('{{.Id}} {{.State.Running}} {{index .Config.Labels "' + LABEL_KEY + '"}}'
           '{{range .Mounts}}{{"\\n"}}{{.Type}}{{"\\t"}}{{.Source}}{{"\\t"}}{{.Destination}}{{"\\t"}}{{.RW}}{{end}}')

    def attempt():
        try:
            r = runner("docker", "inspect", "--format", fmt, cid, timeout=NODE_PREFLIGHT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise NodeRootError("root_timeout") from None
        except OSError:
            raise NodeRootError("root_unavailable") from None
        if r.returncode != 0 or not isinstance(r.stdout, bytes) or len(r.stdout) > NODE_PREFLIGHT_MAX_OUT:
            raise NodeRootError("root_ownership")
        try:
            node_toolset_judge_mounts(r.stdout.decode("ascii"), cid, run_id, fx)
        except UnicodeDecodeError:
            raise NodeRootError("root_ownership") from None
        except NodeToolsetError:
            raise NodeRootError("root_source_mount") from None
        try:
            r = runner(*node_root_argv(cid, fx, dest), timeout=NODE_ROOT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise NodeRootError("root_timeout") from None
        except OSError:
            raise NodeRootError("root_unavailable") from None
        if r.returncode != 0:
            raise NodeRootError(NODE_ROOT_EXIT.get(r.returncode, "root_copy"))
        if not isinstance(r.stdout, bytes) or len(r.stdout) > NODE_ROOT_MAX_OUT:
            raise NodeRootError("root_malformed")
        try:
            text = r.stdout.decode("ascii")
        except UnicodeDecodeError:
            raise NodeRootError("root_malformed") from None
        node_root_judge(text, staged, dest)

    guard.guarded(attempt)
    return guard


class NodeHelperError(NodeRootError):
    """Category only (finite set); never carries raw container output."""


NODE_HELPER_TIMEOUT = 60
NODE_HELPER_INNER_SECS = "20"
NODE_HELPER_PATH = CTL_HOME_PATH
NODE_HELPER_PROBE_ARG = "refusal-probe"      # not a helper command: the shipped state check precedes the command switch, so nothing can run
NODE_HELPER_DIAG = "hoss-jumpbox-home: state is not mounted"
NODE_HELPER_EXIT = {10: "helper_identity", 11: "helper_layout", 12: "helper_isolation", 13: "helper_chroot_missing", 14: "helper_dev_setup", 20: "helper_syntax",
                    21: "helper_timeout", 22: "helper_refusal_mismatch"}
NODE_HELPER_OUT = "SYNTAX ok\nHELPER state_not_mounted\nEND\n"
# One bounded preflight INSIDE the owned privileged node (no new capability, mount or state). $1 = the private root. Order: identity,
# root layout (regular root-owned executables, `#!/bin/bash` shebang, no symlinked directory), isolation (no var/proc/dev/sys in the root, no
# mount at or below it, chroot present), `bash -n` of the UNMODIFIED CLI (parse only; none of its operations run), then the UNMODIFIED
# shipped helper under a clean `env -i` with a non-command argument, which can only reach its first state check and must refuse with
# exactly that diagnostic and status 1. The helper's output is compared in-node and never echoed.
NODE_HELPER_SCRIPT = (
    'd=$1; P=' + NODE_HELPER_PATH + '; H=' + CTL_HELPER_REL + '; C=' + NODE_ROOT_CLI_REL + '\n'
    '[ "$(id -u)" = 0 ] && [ "$(id -g)" = 0 ] || exit 10\n'
    '[ -d "$d" ] && [ ! -L "$d" ] && [ "$(stat -c %u "$d")" = 0 ] || exit 11\n'
    'for e in bin lib usr usr/bin opt opt/bin; do [ -d "$d/$e" ] && [ ! -L "$d/$e" ] || exit 11; done\n'
    'for f in bin/bash usr/bin/env usr/bin/timeout "$H" "$C"; do '
    '[ -f "$d/$f" ] && [ ! -L "$d/$f" ] && [ -x "$d/$f" ] && [ "$(stat -c %u "$d/$f")" = 0 ] || exit 11; done\n'
    '[ -f "$d/lib/' + CTL_LOADER + '" ] && [ ! -L "$d/lib/' + CTL_LOADER + '" ] || exit 11\n'
    'IFS= read -r l < "$d/$H" || exit 11\n'
    '[ "$l" = "#!/bin/bash" ] || exit 11\n'
    'for e in var proc dev sys; do [ ! -e "$d/$e" ] && [ ! -L "$d/$e" ] || exit 12; done\n'
    'mt=$(awk -v d="$d" \'$5 == d || index($5, d "/") == 1 {print 1}\' /proc/self/mountinfo) || exit 12\n'
    '[ -z "$mt" ] || exit 12\n'
    'command -v chroot >/dev/null || exit 13\n'
    # The shipped helper/CLI redirect to /dev/null; the private root deliberately has no /dev, so after ALL isolation checks and before
    # the first chroot exactly ONE exclusive directory and ONE real character device (null, 1:3) are created with fixed literals, then
    # verified (type, owner, mode, device numbers). Nothing is adopted, bound, linked or deleted; any failure stops (exit 14).
    'mkdir -m 0755 "$d/dev" || exit 14\n'
    'mknod -m 0666 "$d/dev/null" c 1 3 || exit 14\n'
    '[ -d "$d/dev" ] && [ ! -L "$d/dev" ] && [ "$(stat -c \'%u %g %a\' "$d/dev")" = "0 0 755" ] || exit 14\n'
    '[ -c "$d/dev/null" ] && [ ! -L "$d/dev/null" ] && [ "$(stat -c \'%u %g %a %t %T\' "$d/dev/null")" = "0 0 666 1 3" ] || exit 14\n'
    'chroot "$d" /usr/bin/env -i PATH=$P /bin/bash -n "/$C" </dev/null >/dev/null 2>&1 || exit 20\n'
    'echo "SYNTAX ok"\n'
    'o=$(chroot "$d" /usr/bin/env -i PATH=$P /usr/bin/timeout -k 5 ' + NODE_HELPER_INNER_SECS + ' "/$H" ' + NODE_HELPER_PROBE_ARG + ' 2>&1 </dev/null); rc=$?\n'
    'case $rc in 124|137) exit 21;; esac\n'
    '[ "$rc" = 1 ] && [ "$o" = "' + NODE_HELPER_DIAG + '" ] || exit 22\n'
    'echo "HELPER state_not_mounted"\n'
    'echo END\n')


def node_helper_argv(cid, dest=NODE_ROOT_DEST):
    return ("docker", "exec", cid, "sh", "-c", NODE_HELPER_SCRIPT, "sh", dest)


def node_helper_preflight(cid, run_id, fx, staged, runner=sh, dest=NODE_ROOT_DEST):
    """One attempt, zero retries, after node_controller_root and before any child slot. Same exact owned running full ID + run label and a
    verified read-only fixture source, then ONE bounded in-node exec under a ContainerCancelGuard (any failure, timeout, cancellation or
    uncertainty fail-stops the whole node and blocks every child; nothing is deleted). Only the exact missing-state refusal passes: the
    specific diagnostic AND status 1, judged in-node; stdout must be exactly NODE_HELPER_OUT. Raises NodeHelperError (category only)."""
    if not isinstance(cid, str) or not FULL_CID_RE.fullmatch(cid):
        raise NodeHelperError("helper_bad_id")
    if (not isinstance(fx, str) or not NODE_TOOLSET_PATH_RE.fullmatch(fx) or "//" in fx or not isinstance(staged, dict)
            or dest != NODE_ROOT_DEST or not RUN_ID_RE.fullmatch(run_id or "")):
        raise NodeHelperError("helper_bad_input")
    guard = ContainerCancelGuard(run_id, runner=runner)
    try:
        guard.register(cid)
    except CancelBlocked:
        raise NodeHelperError("helper_ownership") from None
    fmt = ('{{.Id}} {{.State.Running}} {{index .Config.Labels "' + LABEL_KEY + '"}}'
           '{{range .Mounts}}{{"\\n"}}{{.Type}}{{"\\t"}}{{.Source}}{{"\\t"}}{{.Destination}}{{"\\t"}}{{.RW}}{{end}}')

    def attempt():
        try:
            r = runner("docker", "inspect", "--format", fmt, cid, timeout=NODE_PREFLIGHT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise NodeHelperError("helper_timeout") from None
        except OSError:
            raise NodeHelperError("helper_unavailable") from None
        if r.returncode != 0 or not isinstance(r.stdout, bytes) or len(r.stdout) > NODE_PREFLIGHT_MAX_OUT:
            raise NodeHelperError("helper_ownership")
        try:
            node_toolset_judge_mounts(r.stdout.decode("ascii"), cid, run_id, fx)
        except UnicodeDecodeError:
            raise NodeHelperError("helper_ownership") from None
        except NodeToolsetError:
            raise NodeHelperError("helper_source_mount") from None
        try:
            r = runner(*node_helper_argv(cid, dest), timeout=NODE_HELPER_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise NodeHelperError("helper_timeout") from None
        except OSError:
            raise NodeHelperError("helper_unavailable") from None
        if r.returncode != 0:
            raise NodeHelperError(NODE_HELPER_EXIT.get(r.returncode, "helper_failed"))
        if not isinstance(r.stdout, bytes) or r.stdout != NODE_HELPER_OUT.encode("ascii"):
            raise NodeHelperError("helper_malformed")

    guard.guarded(attempt)
    return guard


_CTL_NAMES = {"stage_controller_toolset","ControllerToolset", "emit_private_helper", "ToolsetError", "judge_home_invocation", "judge_root_layout",
              "judge_tool_report", "judge_helper", "read_ctl_tree"}


def ctl_references(src):
    """Identifiers (Name/Attribute/def/class/arg) starting CTL_/ctl_ or naming the staging API, plus string constants naming the staged tree."""
    import ast
    import textwrap
    out = set()
    for node in ast.walk(ast.parse(textwrap.dedent(src))):
        names = []
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, ast.arg):
            names.append(node.arg)
        out |= {n for n in names if n.startswith(("CTL_", "ctl_")) or n in _CTL_NAMES}
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and any(s in node.value for s in ("hoss-ctl", CTL_BUILD_ROOT)):
            out.add(repr(node.value))
    return out


class NodeToolsetObservationWiring(unittest.TestCase):
    """Always runs, no Docker. The in-node script really runs locally (sh/find/ls/sha256sum) against a real staged-shaped tree; docker calls are recorders."""
    CID = "ab" * 32
    RUN = "run-1"

    class _R:
        def __init__(self, rc=0, out=b""):
            self.returncode, self.stdout, self.stderr = rc, out, b""

    def setUp(self):
        import tempfile
        self.fx = tempfile.mkdtemp(prefix="hossjb-ntw-")
        self.addCleanup(shutil.rmtree, self.fx, True)
        os.chmod(self.fx, 0o700)
        st = os.path.join(self.fx, "ctl")
        files = {"bin/bash": b"a", "usr/bin/env": b"b", "opt/bin/" + CTL_HELPER_NAME: b"helper-bytes", "etc/mke2fs.conf": b"c"}
        for rel, data in files.items():
            p = os.path.join(st, "tree", rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as out:
                out.write(data)
        with open(os.path.join(st, CTL_HELPER_NAME), "wb") as out:
            out.write(b"private-helper")
        with open(os.path.join(st, CTL_CLI_NAME), "wb") as out:
            out.write(b"cli-bytes")
        h = lambda b: hashlib.sha256(b).hexdigest()
        self.staged = {"tree": {k: h(v) for k, v in files.items()}, "helper": {"sha256_private": h(b"private-helper")}, "cli": {"sha256": h(b"cli-bytes")}}
        self.calls = []

    def inspect_out(self, cid=None, running="true", label=None, mounts=None):
        m = mounts if mounts is not None else [("bind", self.fx, self.fx, "false"), ("bind", "/a/b c", "/var/lib/x", "true")]
        return (f"{cid or self.CID} {running} {label or self.RUN}\n" + "".join(f"{t}\t{s}\t{d}\t{rw}\n" for t, s, d, rw in m)).encode()

    def runner(self, inspect=None, exec_over=None, exec_rc=None):
        def run(*a, timeout=60, **kw):
            self.calls.append(a)
            if a[:2] == ("docker", "inspect"):
                if isinstance(inspect, BaseException):
                    raise inspect
                return self._R(0, inspect if inspect is not None else self.inspect_out())
            if a[:2] == ("docker", "exec"):
                if isinstance(exec_over, BaseException):
                    raise exec_over
                if exec_over is not None:
                    return self._R(exec_rc or 0, exec_over)
                r = subprocess.run(a[3:], capture_output=True, timeout=timeout)
                return self._R(r.returncode, r.stdout)
            raise AssertionError(a)
        return run

    def observe(self, **kw):
        return node_toolset_observation(kw.pop("cid", self.CID), kw.pop("run", self.RUN), kw.pop("fx", self.fx), kw.pop("staged", self.staged),
                                        runner=self.runner(**kw))

    def refused(self, cat, **kw):
        with self.assertRaises(NodeToolsetError) as e:
            self.observe(**kw)
        self.assertEqual(e.exception.category, cat)
        self.assertNotIn(self.fx + "/ctl", str(e.exception))
        return e.exception

    @unittest.skipUnless(shutil.which("sh") and shutil.which("find") and shutil.which("sha256sum"), "needs sh, find, sha256sum")
    def test_real_script_success_and_argv_is_read_only_one_shot(self):
        self.observe()
        self.assertEqual([c[:2] for c in self.calls], [("docker", "inspect"), ("docker", "exec")])
        ex = self.calls[1]
        self.assertEqual(ex[:5], ("docker", "exec", self.CID, "sh", "-c"))
        self.assertEqual(ex[6:], ("sh", self.fx))                     # fixture dir is a positional argument, never interpolated
        self.assertNotIn("--privileged", ex)
        for bad in (">", "rm ", "chmod", "mv ", "cp ", "mount", "&& $d", "exec \"$d"):
            self.assertNotIn(bad, NODE_TOOLSET_SCRIPT)

    @unittest.skipUnless(shutil.which("sh") and shutil.which("find") and shutil.which("sha256sum"), "needs sh, find, sha256sum")
    def test_real_script_detects_drift_extras_symlinks_and_missing(self):
        st = os.path.join(self.fx, "ctl")
        p = os.path.join(st, "tree", "bin", "bash")
        with open(p, "wb") as out:
            out.write(b"changed")
        e = self.refused("toolset_mismatch")
        self.assertIn("changed=1", e.codes[0])
        with open(p, "wb") as out:
            out.write(b"a")
        with open(os.path.join(st, "tree", "bin", "extra"), "wb") as out:
            out.write(b"x")
        self.assertIn("extra=1", self.refused("toolset_mismatch").codes[0])
        os.unlink(os.path.join(st, "tree", "bin", "extra"))
        os.symlink("/bin/sh", os.path.join(st, "tree", "bin", "lnk"))
        self.refused("toolset_nonregular")
        os.unlink(os.path.join(st, "tree", "bin", "lnk"))
        with open(os.path.join(st, "stray"), "wb") as out:
            out.write(b"x")
        self.refused("toolset_layout")
        os.unlink(os.path.join(st, "stray"))
        with open(os.path.join(st, CTL_CLI_NAME), "wb") as out:
            out.write(b"other")
        self.assertEqual(self.refused("toolset_mismatch").codes, ("cli",))
        with open(os.path.join(st, CTL_CLI_NAME), "wb") as out:
            out.write(b"cli-bytes")
        os.unlink(os.path.join(st, "tree", "etc", "mke2fs.conf"))
        self.assertIn("missing=1", self.refused("toolset_mismatch").codes[0])

    @unittest.skipUnless(shutil.which("sh") and shutil.which("find") and shutil.which("sha256sum"), "needs sh, find, sha256sum")
    def test_real_script_fails_when_tree_dir_is_missing_or_symlinked(self):
        shutil.rmtree(os.path.join(self.fx, "ctl", "tree"))
        self.refused("toolset_observation_failed")

    def test_incomplete_or_malformed_observations_refused(self):
        good = ("NONREG 0\nTOP tree\nTOP " + CTL_HELPER_NAME + "\nTOP " + CTL_CLI_NAME + "\nROOT " + CTL_HELPER_NAME + " " + self.staged["helper"]["sha256_private"]
                + "\nROOT " + CTL_CLI_NAME + " " + self.staged["cli"]["sha256"] + "\n"
                + "".join(f"{v}  ./{k}\n" for k, v in self.staged["tree"].items()) + "END\n")
        self.observe(exec_over=good.encode())                           # the pure judge accepts exactly the staged digests
        first = good.splitlines()[0]
        cases = (("toolset_incomplete", good.replace("END\n", "")), ("toolset_incomplete", good + "END\n"), ("toolset_incomplete", ""),
                 ("toolset_malformed", good.replace("NONREG 0\n", "NONREG 0\n" + "junk\n")),
                 ("toolset_malformed", good.replace("NONREG 0\n", "")),
                 ("toolset_malformed", good.replace("END\n", first + "\nEND\n")),
                 ("toolset_malformed", good.replace(" ./bin/bash", " bin/bash")),
                 ("toolset_malformed", good.replace("END\n", good.splitlines()[-2] + "\nEND\n")),
                 ("toolset_layout", good.replace("TOP tree\n", "")))
        for cat, text in cases:
            with self.subTest(cat=cat, text=text[:30]):
                self.refused(cat, exec_over=text.encode())
        self.refused("toolset_malformed", exec_over="\xe9".encode("latin-1") + b"END\n")
        self.refused("toolset_malformed", exec_over=b"x" * (NODE_TOOLSET_MAX_OUT + 1))
        self.refused("toolset_observation_failed", exec_over=good.encode(), exec_rc=1)
        self.refused("toolset_observation_failed", exec_over=good.encode(), exec_rc=127)       # unavailable utility: exec returns 127

    def test_manifest_shape_is_validated(self):
        for bad in ({}, {"tree": {}, "helper": {"sha256_private": "0" * 64}, "cli": {"sha256": "0" * 64}},
                    {**self.staged, "cli": {}}, {**self.staged, "helper": {"sha256_private": "xyz"}},
                    {**self.staged, "tree": {"a": "short"}}):
            with self.subTest(bad=str(bad)[:40]):
                self.refused("toolset_manifest_invalid", staged=bad, exec_over=b"END\n")
        self.refused("toolset_bad_input", staged="nope")

    def test_ownership_and_mount_refusals_happen_before_any_exec(self):
        cases = (("toolset_bad_id", dict(cid="short")), ("toolset_bad_id", dict(cid="AB" * 32)), ("toolset_bad_id", dict(cid=None)),
                 ("toolset_bad_input", dict(fx="/fx with space")), ("toolset_bad_input", dict(fx="rel/path")), ("toolset_bad_input", dict(fx="/a//b")),
                 ("toolset_ownership", dict(inspect=self.inspect_out(cid="cd" * 32))), ("toolset_ownership", dict(inspect=self.inspect_out(running="false"))),
                 ("toolset_ownership", dict(inspect=self.inspect_out(label="other"))), ("toolset_ownership", dict(inspect=b"")),
                 ("toolset_ownership", dict(inspect=b"x" * (NODE_PREFLIGHT_MAX_OUT + 1))),
                 ("toolset_mount_wrong", dict(inspect=self.inspect_out(mounts=[("bind", self.fx, self.fx, "true")]))),
                 ("toolset_mount_wrong", dict(inspect=self.inspect_out(mounts=[("bind", "/other", self.fx, "false")]))),
                 ("toolset_mount_wrong", dict(inspect=self.inspect_out(mounts=[("volume", self.fx, self.fx, "false")]))),
                 ("toolset_mount_ambiguous", dict(inspect=self.inspect_out(mounts=[]))),
                 ("toolset_mount_ambiguous", dict(inspect=self.inspect_out(mounts=[
                     ("bind", self.fx, self.fx, "false"), ("bind", "/other", self.fx + "/ctl", "true")]))),
                 ("toolset_mount_ambiguous", dict(inspect=self.inspect_out(mounts=[("bind", self.fx, self.fx, "false"), ("bind", "/z", self.fx, "false")]))),
                 ("toolset_mount_malformed", dict(inspect=self.inspect_out(mounts=[]) + b"nospaces\n")),
                 ("toolset_timeout", dict(inspect=subprocess.TimeoutExpired("docker", 1))), ("toolset_unavailable", dict(inspect=FileNotFoundError())))
        for cat, kw in cases:
            with self.subTest(cat=cat):
                self.calls.clear()
                self.refused(cat, **kw)
                self.assertFalse([c for c in self.calls if c[1] == "exec"])

    def test_exec_timeout_and_unavailable_runner(self):
        self.refused("toolset_timeout", exec_over=subprocess.TimeoutExpired("docker", 1))
        self.refused("toolset_unavailable", exec_over=FileNotFoundError())

    def test_nonexistent_real_path_still_matches_only_exact_or_realpath_source(self):
        link = self.fx + "-lnk"
        os.symlink(self.fx, link)
        self.addCleanup(os.unlink, link)
        with self.assertRaises(NodeToolsetError) as e:
            node_toolset_judge_mounts(self.inspect_out(mounts=[("bind", link, self.fx, "false")]).decode(), self.CID, self.RUN, self.fx)
        self.assertEqual(e.exception.category, "toolset_mount_wrong")      # a different path string is not accepted; only fx or realpath(fx)

    # ---- real _bootstrap wiring (Docker-free): staged result flows in, observation precedes every child slot, refusal stops setup
    def _drive(self, observe_effect, root_effect=lambda: None, helper_effect=lambda: None):
        import tempfile
        import types
        from unittest import mock
        order = []
        staged = {"marker": object()}

        class _R:
            returncode, stdout, stderr = 0, b"sha256:" + b"0" * 64, b""

        def fake_sh(*a, **kw):
            order.append(("sh", a[:3]))
            return _R()

        def fake_stage(*a, **kw):
            order.append(("stage",))
            return staged

        def fake_pre(cid, run_id, *a, **kw):
            order.append(("preflight", cid, run_id))

        def fake_obs(*a, **kw):
            order.append(("observe", a, kw))
            return observe_effect()

        def fake_root(*a, **kw):
            order.append(("root", a, kw))
            return root_effect()

        def fake_helper(*a, **kw):
            order.append(("helper", a, kw))
            return helper_effect()

        tmp = tempfile.mkdtemp(prefix="hossjb-ntd-")
        self.addCleanup(shutil.rmtree, tmp, True)
        for n in ("kubectl", "hhfctl"):
            with open(os.path.join(tmp, n), "wb") as out:
                out.write(b"x")
        cid = "ef" * 32

        def docker_run(*a, **kw):
            order.append(("docker_run",))
            return types.SimpleNamespace(stdout=cid.encode())
        cls = types.SimpleNamespace(fx=os.path.join(tmp, "fx"), run_id="run-9", lbl="l=run-9", net="n", k3s="k", ev={"hashes": {}}, kubectl_src=os.path.join(tmp, "kubectl"),
                                    hhfctl_src=os.path.join(tmp, "hhfctl"), docker_run=docker_run, _mount_slot=lambda *a: order.append(("slot",)),
                                    until=lambda *a, **k: order.append(("until",)), kc=lambda *a, **k: order.append(("kc",)))
        os.makedirs(cls.fx)
        g = TopologyRuntime._bootstrap.__func__.__globals__
        with mock.patch.dict(g, {"sh": fake_sh, "stage_controller_toolset": fake_stage, "node_suitability_preflight": fake_pre,
                                 "node_toolset_observation": fake_obs, "node_controller_root": fake_root,
                                 "node_helper_preflight": fake_helper}):
            try:
                TopologyRuntime._bootstrap.__func__(cls)
            except (NodeToolsetError, NodePreflightError) as e:
                return order, e, cls, staged, cid
            except Exception as e:           # anything after a passing observation may fail on the thin fake; order is what matters
                return order, e, cls, staged, cid
        return order, None, cls, staged, cid

    def test_bootstrap_observes_the_actual_staged_result_before_any_slot_or_child(self):
        def stop():
            raise NodeToolsetError("toolset_mismatch")
        order, exc, cls, staged, cid = self._drive(stop)
        self.assertIsInstance(exc, NodeToolsetError)
        names = [o[0] for o in order]
        self.assertEqual(names.count("observe"), 1)
        self.assertEqual(names.count("stage"), 1)
        self.assertEqual(names.count("preflight"), 1)
        self.assertLess(names.index("stage"), names.index("docker_run"))
        self.assertLess(names.index("docker_run"), names.index("preflight"))
        self.assertLess(names.index("preflight"), names.index("observe"))
        self.assertEqual(names[-1], "observe")                       # refusal: nothing at all after it (no ip query, no slot, no pod, no kc)
        self.assertNotIn("slot", names)
        self.assertNotIn("kc", names)
        obs = order[-1]
        self.assertEqual(obs[1], (cid, "run-9", cls.fx, staged))      # exact full ID, run id, fixture dir and the ACTUAL staging result object
        self.assertIs(obs[1][3], staged)
        self.assertEqual(obs[2], {})

    def test_bootstrap_continues_only_after_a_passing_observation(self):
        order, exc, cls, staged, cid = self._drive(lambda: None)
        names = [o[0] for o in order]
        self.assertLess(names.index("observe"), len(names) - 1)      # setup proceeded (to the inspect of the node IP) only after observation passed
        self.assertEqual(names[names.index("observe") + 1], "root")  # the controller root is built immediately after, before anything else

    def test_controller_root_gets_actual_arguments_once_and_refusal_blocks_every_child(self):
        order, exc, cls, staged, cid = self._drive(lambda: None)
        roots = [o for o in order if o[0] == "root"]
        self.assertEqual(len(roots), 1)
        self.assertEqual(roots[0][1], (cid, "run-9", cls.fx, staged))
        self.assertIs(roots[0][1][3], staged)
        self.assertEqual(roots[0][2], {})                            # no runner/dest override
        def refuse():
            raise NodeRootError("root_copy")
        order, exc, cls, staged, cid = self._drive(lambda: None, refuse)
        self.assertIsInstance(exc, NodeRootError)
        names = [o[0] for o in order]
        self.assertEqual(names[-1], "root")                          # nothing after it: no ip query, slot, pod or kc
        self.assertNotIn("slot", names)
        self.assertNotIn("kc", names)
        # an observation refusal never reaches the root build
        def stop():
            raise NodeToolsetError("toolset_mismatch")
        order, exc, *_ = self._drive(stop)
        self.assertNotIn("root", [o[0] for o in order])

    def test_root_wiring_in_source_only_in_bootstrap(self):
        import inspect
        boot = inspect.getsource(TopologyRuntime._bootstrap)
        self.assertEqual(boot.count("node_controller_root("), 1)
        self.assertLess(boot.index("node_toolset_observation("), boot.index("node_controller_root("))
        self.assertLess(boot.index("node_controller_root("), boot.index("cls._mount_slot(n, u)"))
        self.assertLess(boot.index("node_controller_root("), boot.index("cls.ip ="))
        for other in inspect.getmembers(TopologyRuntime, inspect.isroutine):
            if other[0] in vars(TopologyRuntime) and other[0] != "_bootstrap":
                self.assertNotIn("node_controller_root", inspect.getsource(other[1]), other[0])

    def test_helper_preflight_runs_once_right_after_the_root_and_a_refusal_blocks_every_child(self):
        order, exc, cls, staged, cid = self._drive(lambda: None)
        names = [o[0] for o in order]
        self.assertEqual(names.count("helper"), 1)
        self.assertEqual(names[names.index("root") + 1], "helper")            # immediately after the root build, before ip/slot/pod/kc
        h = [o for o in order if o[0] == "helper"][0]
        self.assertEqual(h[1], (cid, "run-9", cls.fx, staged))                 # exact full ID, run id, fixture dir, the ACTUAL staging result
        self.assertIs(h[1][3], staged)
        self.assertEqual(h[2], {})                                             # no runner/dest override

        def refuse():
            raise NodeHelperError("helper_refusal_mismatch")
        order, exc, cls, staged, cid = self._drive(lambda: None, helper_effect=refuse)
        self.assertIsInstance(exc, NodeHelperError)
        names = [o[0] for o in order]
        self.assertEqual(names[-1], "helper")                                  # nothing after it: no ip query, slot, pod or kc
        self.assertNotIn("slot", names)
        self.assertNotIn("kc", names)
        self.assertNotIn("until", names)

        def root_refuse():
            raise NodeRootError("root_copy")
        order, exc, *_ = self._drive(lambda: None, root_effect=root_refuse)
        self.assertNotIn("helper", [o[0] for o in order])                      # a root failure never reaches the helper preflight
        order, exc, *_ = self._drive(lambda: (_ for _ in ()).throw(NodeToolsetError("toolset_mismatch")))
        self.assertNotIn("helper", [o[0] for o in order])

    def test_helper_wiring_in_source_only_in_bootstrap_and_adds_no_privilege(self):
        import inspect
        boot = inspect.getsource(TopologyRuntime._bootstrap)
        self.assertEqual(boot.count("node_helper_preflight("), 1)
        self.assertLess(boot.index("node_controller_root("), boot.index("node_helper_preflight("))
        self.assertLess(boot.index("node_helper_preflight("), boot.index("cls._mount_slot(n, u)"))
        self.assertLess(boot.index("node_helper_preflight("), boot.index("cls.ip ="))
        self.assertEqual(boot.count("--privileged"), 1)
        self.assertEqual(boot.count("type=bind,src="), 3)
        for other in inspect.getmembers(TopologyRuntime, inspect.isroutine):
            if other[0] in vars(TopologyRuntime) and other[0] != "_bootstrap":
                self.assertNotIn("node_helper_preflight", inspect.getsource(other[1]), other[0])

    def test_source_wiring_and_no_new_privilege_or_mounts(self):
        import inspect
        boot = inspect.getsource(TopologyRuntime._bootstrap)
        self.assertEqual(boot.count("node_toolset_observation("), 1)
        self.assertEqual(boot.count("staged = stage_controller_toolset("), 1)
        self.assertLess(boot.index("node_suitability_preflight("), boot.index("node_toolset_observation("))
        self.assertLess(boot.index("node_toolset_observation("), boot.index("cls._mount_slot(n, u)"))
        self.assertLess(boot.index("node_toolset_observation("), boot.index("cls.ip ="))
        self.assertEqual(boot.count("--privileged"), 1)
        self.assertEqual(boot.count("type=bind,src="), 2 + 1)         # fx(readonly), audit policy, image tars: unchanged set of mounts
        self.assertIn('f"type=bind,src={fx},dst={fx},readonly"', boot)
        for other in inspect.getmembers(TopologyRuntime, inspect.isroutine):
            if other[0] in vars(TopologyRuntime) and other[0] != "_bootstrap":
                self.assertNotIn("node_toolset_observation", inspect.getsource(other[1]), other[0])


class NodeControllerRootTests(unittest.TestCase):
    """Always runs, no Docker. The guard and the root builder run for real against a recording docker fake; the in-node script itself is
    only run locally for its refusals (and fully when the test runner is root). Written unrun by the agent (no python in its job)."""
    CID, RUN, FX = "a" * 64, "0123456789", "/tmp/hossjb-fx-test"
    D = NODE_ROOT_DEST
    H = lambda self, b: hashlib.sha256(b).hexdigest()

    def setUp(self):
        h = self.H
        self.staged = {"tree": {"bin/bash": h(b"bash"), "etc/mke2fs.conf": h(b"conf"), CTL_HELPER_REL: h(b"helper")},
                       "helper": {"sha256_private": h(b"helper")}, "cli": {"sha256": h(b"cli")}}

    def good(self, **over):
        rows = [("D", "0 0 755", self.D), ("D", "0 0 755", self.D + "/bin"), ("D", "0 0 755", self.D + "/opt"), ("D", "0 0 755", self.D + "/opt/bin"),
                ("D", "0 0 755", self.D + "/etc"),
                ("F", "0 0 755", self.D + "/bin/bash", self.staged["tree"]["bin/bash"]),
                ("F", "0 0 644", self.D + "/etc/mke2fs.conf", self.staged["tree"]["etc/mke2fs.conf"]),
                ("F", "0 0 755", self.D + "/" + CTL_HELPER_REL, self.staged["tree"][CTL_HELPER_REL]),
                ("F", "0 0 755", self.D + "/" + NODE_ROOT_CLI_REL, self.staged["cli"]["sha256"])]
        out = ["BEGIN"]
        for r in rows:
            if r[0] == "D":
                out.append(f"D {r[1]} {r[2]}")
            else:
                out.append(f"F {r[1]} {r[3]} {r[2]}")
        return "\n".join(out + ["END"]) + "\n"

    def runner(self, out=None, rc=0, exec_raises=None, rw="false", **faults):
        import types
        fd = _FakeDocker({self.CID: {"label": self.RUN, "running": True}}, **faults)
        fd.exec_calls = []

        def run(*a, timeout=60, **kw):
            if a[1] == "inspect" and a[3].startswith("{{.Id}} "):
                fd.calls.append((a, timeout))
                return types.SimpleNamespace(returncode=0, stdout=(f"{self.CID} true {self.RUN}\nbind\t{self.FX}\t{self.FX}\t{rw}\n").encode(), stderr=b"")
            if a[1] == "exec":
                fd.calls.append((a, timeout))
                fd.exec_calls.append((a, timeout))
                if exec_raises is not None:
                    raise exec_raises
                return types.SimpleNamespace(returncode=rc, stdout=(out if out is not None else self.good()).encode(), stderr=b"")
            return fd(*a, timeout=timeout, **kw)
        return run, fd

    def build(self, **kw):
        run, fd = self.runner(**kw)
        return node_controller_root(self.CID, self.RUN, self.FX, self.staged, runner=run), fd

    def refused(self, cat, stopped=True, **kw):
        run, fd = self.runner(**kw)
        with self.assertRaises(NodeRootError) as e:
            node_controller_root(self.CID, self.RUN, self.FX, self.staged, runner=run)
        self.assertEqual(e.exception.category, cat)
        self.assertEqual(fd.stopped, stopped)                         # every failure after registration fail-stops the whole node
        if stopped:
            self.assertFalse(fd.c[self.CID]["running"])
        self.assertNotIn(self.FX, str(e.exception))
        return fd

    def test_success_is_one_bounded_exec_by_exact_id_after_ownership_checks_and_stops_nothing(self):
        guard, fd = self.build()
        self.assertFalse(fd.stopped)
        self.assertFalse(guard.blocked)
        self.assertEqual(len(fd.exec_calls), 1)
        a, t = fd.exec_calls[0]
        self.assertEqual(a, node_root_argv(self.CID, self.FX))
        self.assertEqual(t, NODE_ROOT_TIMEOUT)
        self.assertEqual(a[:4], ("docker", "exec", self.CID, "sh"))
        self.assertEqual(a[-2:], (self.FX, NODE_ROOT_DEST))
        self.assertNotIn("--privileged", a)
        self.assertEqual(fd.verbs()[0], "inspect")                    # guard registration first, then the mount inspect, then the exec
        self.assertEqual(fd.verbs()[-1], "exec")
        self.assertNotIn("stop", fd.verbs())

    def test_bad_inputs_refused_before_any_docker_call(self):
        run, fd = self.runner()
        for kw in (dict(cid="a" * 12), dict(cid="A" * 64), dict(cid=None), dict(run_id="XYZ"), dict(run_id=""), dict(fx="relative"),
                   dict(fx="/a//b"), dict(fx="/a b"), dict(staged=[]), dict(dest="/opt/other")):
            args = dict(cid=self.CID, run_id=self.RUN, fx=self.FX, staged=self.staged, dest=NODE_ROOT_DEST)
            args.update(kw)
            with self.subTest(kw=kw), self.assertRaises(NodeRootError):
                node_controller_root(args["cid"], args["run_id"], args["fx"], args["staged"], runner=run, dest=args["dest"])
        self.assertEqual(fd.calls, [])

    def test_wrong_label_or_absent_node_is_refused_without_stopping_foreign_containers(self):
        run, fd = self.runner()
        with self.assertRaises(NodeRootError) as e:
            node_controller_root("b" * 64, self.RUN, self.FX, self.staged, runner=run)
        self.assertEqual(e.exception.category, "root_ownership")
        self.assertNotIn("stop", fd.verbs())
        self.assertEqual(fd.exec_calls, [])

    def test_in_node_failures_failstop_the_node_and_never_continue(self):
        for rc, cat in ((10, "root_identity"), (11, "root_source"), (12, "root_parent"), (13, "root_dest_present"), (14, "root_dest_create"),
                        (15, "root_copy"), (1, "root_copy"), (127, "root_copy")):
            with self.subTest(rc=rc):
                fd = self.refused(cat, rc=rc)
                self.assertEqual(len(fd.exec_calls), 1)               # zero retries
        fd = self.refused("root_timeout", exec_raises=subprocess.TimeoutExpired("x", 1))
        self.assertEqual(len(fd.exec_calls), 1)
        self.refused("root_unavailable", exec_raises=FileNotFoundError())
        self.refused("root_source_mount", rw="true")                  # source bind must be verified read-only
        fd = self.refused("root_mismatch", out=self.good().replace(self.staged["tree"]["bin/bash"], "0" * 64))
        self.assertEqual(len(fd.exec_calls), 1)

    def test_cancellation_failstops_before_cleanup_and_original_failure_propagates(self):
        run, fd = self.runner(exec_raises=KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            node_controller_root(self.CID, self.RUN, self.FX, self.staged, runner=run)
        self.assertTrue(fd.stopped)
        self.assertFalse(fd.c[self.CID]["running"])

    def test_unstoppable_node_keeps_teardown_forbidden(self):
        run, fd = self.runner(rc=15, survivor=True)
        guard_holder = []
        orig = ContainerCancelGuard.__init__

        def spy(g, *a, **kw):
            orig(g, *a, **kw)
            guard_holder.append(g)
        ContainerCancelGuard.__init__ = spy
        try:
            with self.assertRaises(NodeRootError):
                node_controller_root(self.CID, self.RUN, self.FX, self.staged, runner=run)
        finally:
            ContainerCancelGuard.__init__ = orig
        g = guard_holder[0]
        self.assertTrue(g.blocked)
        self.assertFalse(g.teardown_allowed())                        # survivor: cleanup must not delete state under a possibly live node
        with self.assertRaises(CancelBlocked):
            g.guarded(lambda: None)                                   # and no child can be launched through the blocked guard

    # ---- helper state-check preflight (node_helper_preflight)
    def helper_ok(self):
        return NODE_HELPER_OUT

    def hbuild(self, **kw):
        run, fd = self.runner(**kw)
        return node_helper_preflight(self.CID, self.RUN, self.FX, self.staged, runner=run), fd

    def hrefused(self, cat, stopped=True, **kw):
        kw.setdefault("out", self.helper_ok())
        run, fd = self.runner(**kw)
        with self.assertRaises(NodeHelperError) as e:
            node_helper_preflight(self.CID, self.RUN, self.FX, self.staged, runner=run)
        self.assertEqual(e.exception.category, cat)
        self.assertEqual(fd.stopped, stopped)
        if stopped:
            self.assertFalse(fd.c[self.CID]["running"])
        self.assertNotIn(self.FX, str(e.exception))
        return fd

    def test_helper_success_is_one_bounded_exec_by_exact_id_and_stops_nothing(self):
        guard, fd = self.hbuild(out=self.helper_ok())
        self.assertFalse(fd.stopped)
        self.assertFalse(guard.blocked)
        self.assertEqual(len(fd.exec_calls), 1)
        a, t = fd.exec_calls[0]
        self.assertEqual(a, node_helper_argv(self.CID))
        self.assertEqual(t, NODE_HELPER_TIMEOUT)
        self.assertEqual(a[:4], ("docker", "exec", self.CID, "sh"))
        self.assertEqual(a[-1], NODE_ROOT_DEST)
        self.assertNotIn("--privileged", a)
        self.assertEqual(fd.verbs()[-1], "exec")
        self.assertNotIn("stop", fd.verbs())

    def test_helper_bad_inputs_refused_before_any_docker_call(self):
        run, fd = self.runner()
        for kw in (dict(cid="a" * 12), dict(cid="A" * 64), dict(cid=None), dict(run_id="XYZ"), dict(run_id=""), dict(fx="relative"),
                   dict(fx="/a//b"), dict(staged=[]), dict(dest="/opt/other")):
            args = dict(cid=self.CID, run_id=self.RUN, fx=self.FX, staged=self.staged, dest=NODE_ROOT_DEST)
            args.update(kw)
            with self.subTest(kw=kw), self.assertRaises(NodeHelperError):
                node_helper_preflight(args["cid"], args["run_id"], args["fx"], args["staged"], runner=run, dest=args["dest"])
        self.assertEqual(fd.calls, [])

    def test_helper_foreign_node_refused_without_stopping_it(self):
        run, fd = self.runner()
        with self.assertRaises(NodeHelperError) as e:
            node_helper_preflight("b" * 64, self.RUN, self.FX, self.staged, runner=run)
        self.assertEqual(e.exception.category, "helper_ownership")
        self.assertNotIn("stop", fd.verbs())
        self.assertEqual(fd.exec_calls, [])

    def test_helper_every_failure_failstops_with_one_attempt(self):
        for rc, cat in ((10, "helper_identity"), (11, "helper_layout"), (12, "helper_isolation"), (13, "helper_chroot_missing"),
                        (14, "helper_dev_setup"), (20, "helper_syntax"), (21, "helper_timeout"), (22, "helper_refusal_mismatch"), (1, "helper_failed"), (127, "helper_failed")):
            with self.subTest(rc=rc):
                fd = self.hrefused(cat, rc=rc)
                self.assertEqual(len(fd.exec_calls), 1)                       # zero retries
        fd = self.hrefused("helper_timeout", exec_raises=subprocess.TimeoutExpired("x", 1))
        self.assertEqual(len(fd.exec_calls), 1)
        self.hrefused("helper_unavailable", exec_raises=FileNotFoundError())
        self.hrefused("helper_source_mount", rw="true")                       # source bind must be verified read-only
        for bad in ("", "SYNTAX ok\nEND\n", NODE_HELPER_OUT + "extra\n", NODE_HELPER_OUT.replace("state_not_mounted", "other"),
                    "usage: mount-all\n" + NODE_HELPER_OUT):
            with self.subTest(bad=bad):
                fd = self.hrefused("helper_malformed", out=bad)               # rc 0 but not the exact refusal evidence: never a pass
                self.assertEqual(len(fd.exec_calls), 1)

    def test_helper_cancellation_failstops_and_unstoppable_node_keeps_children_blocked(self):
        run, fd = self.runner(exec_raises=KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            node_helper_preflight(self.CID, self.RUN, self.FX, self.staged, runner=run)
        self.assertTrue(fd.stopped)
        self.assertFalse(fd.c[self.CID]["running"])
        run, fd = self.runner(rc=22, survivor=True)
        holder, orig = [], ContainerCancelGuard.__init__

        def spy(g, *a, **kw):
            orig(g, *a, **kw)
            holder.append(g)
        ContainerCancelGuard.__init__ = spy
        try:
            with self.assertRaises(NodeHelperError):
                node_helper_preflight(self.CID, self.RUN, self.FX, self.staged, runner=run)
        finally:
            ContainerCancelGuard.__init__ = orig
        self.assertTrue(holder[0].blocked)
        self.assertFalse(holder[0].teardown_allowed())
        with self.assertRaises(CancelBlocked):
            holder[0].guarded(lambda: None)

    def test_helper_script_posture_and_exact_contract_with_the_shipped_sources(self):
        s = NODE_HELPER_SCRIPT
        for banned in ("cp ", "rm ", "rmdir", "mv ", "ln ", "mkfifo", "mount ", "umount", "nsenter", "sudo", "su ", "curl", "wget",
                       "tee", "touch", "chmod", "chown", "sed -i", "dd ", "kubectl", "ssh", "docker", "-exec", " > /", ">>", "unshare"):
            self.assertNotIn(banned, s, banned)
        # the ONLY creation permitted: one exclusive dev dir and one real null device (1:3), fixed literals, after isolation, before chroot
        self.assertEqual(s.count("mkdir"), 1)
        self.assertEqual(s.count("mknod"), 1)
        self.assertIn('mkdir -m 0755 "$d/dev" || exit 14\n', s)
        self.assertIn('mknod -m 0666 "$d/dev/null" c 1 3 || exit 14\n', s)
        self.assertEqual(len(re.findall(r"\bmknod\b[^\n]*", s)), 1)
        self.assertIn('"0 0 755"', s)
        self.assertIn('"0 0 666 1 3"', s)
        self.assertIn('[ -c "$d/dev/null" ] && [ ! -L "$d/dev/null" ]', s)
        self.assertNotIn("mount --bind", s)
        self.assertNotIn("-p ", s.split("mkdir", 1)[1].split("\n", 1)[0])       # no parents, so creation is exclusive
        self.assertLess(s.index("exit 12"), s.index("mkdir"))                   # after every isolation check
        self.assertLess(s.index("exit 13"), s.index("mkdir"))
        self.assertLess(s.index("mkdir"), s.index("mknod"))
        self.assertLess(s.index("mknod"), s.index('chroot "$d"'))               # before the first chroot (parse and probe)
        self.assertLess(s.index("exit 14"), s.index("exit 20"))
        self.assertEqual(s.count("exit 14"), 4)
        self.assertEqual(s.count("command -v chroot "), 1)
        self.assertEqual(s.count('chroot "$d" '), 2)  # parse and probe, excluding the availability check
        self.assertEqual(s.count("/bin/bash -n"), 1)
        self.assertEqual(s.count("env -i PATH=$P"), 2)                         # fixed clean environment for both
        self.assertEqual(NODE_HELPER_PATH, CTL_HOME_PATH)
        self.assertNotIn(NODE_ROOT_DEST, s)                                    # destination arrives only as $1
        order = [s.index(x) for x in ("exit 10", "exit 11", "exit 12", "exit 13", "exit 20", "exit 21", "exit 22")]
        self.assertEqual(order, sorted(order))
        self.assertLess(s.index("bash -n"), s.index(NODE_HELPER_PROBE_ARG))     # parse first, helper only after
        self.assertIn('[ "$rc" = 1 ] && [ "$o" = "' + NODE_HELPER_DIAG + '" ]', s)   # specific diagnostic AND status, never generic failure
        self.assertNotIn('echo "$o"', s)                                       # raw helper output is never echoed
        self.assertNotIn('"$o"\n', s.replace('[ "$o" = "' + NODE_HELPER_DIAG + '" ]', ""))
        # the contract against the actual installer helper: the diagnostic is its FIRST state check, before any command dispatch,
        # and the probe argument is not a command, so nothing past that check (mount, mkdir, mkfs) can run
        with open(CTL_INSTALLER) as installer:
            src = installer.read()
        helper = src[src.index("#!/bin/bash\n# hoss-jumpbox-home.sh"):src.index("JBHOMEEOF\n", src.index("hoss-jumpbox-home.sh [mount-all"))]
        check = 'mountpoint -q /var/lib/hoss || fail "state is not mounted"'
        self.assertEqual(helper.count(check), 1)
        self.assertIn('fail() { echo "hoss-jumpbox-home: $*" >&2; exit 1; }', helper)
        self.assertEqual("hoss-jumpbox-home: state is not mounted", NODE_HELPER_DIAG)
        self.assertLess(helper.index('for t in mount stat mountpoint'), helper.index(check))
        self.assertLess(helper.index(check), helper.index('case "$cmd" in'))
        self.assertLess(helper.index(check), helper.index("mount_shared() {"))
        labels = re.findall(r"^  ([a-z-]+)\)", helper[helper.index('case "$cmd" in'):], re.M)
        self.assertEqual(labels, ["mount-all", "ensure", "purge"])
        self.assertNotIn(NODE_HELPER_PROBE_ARG, labels)
        self.assertEqual(NODE_HELPER_OUT, "SYNTAX ok\nHELPER state_not_mounted\nEND\n")

    @unittest.skipUnless(all(shutil.which(t) for t in ("sh", "stat", "awk", "id")), "needs POSIX tools")
    def test_helper_real_script_refuses_without_a_root_or_identity(self):
        import tempfile
        t = tempfile.mkdtemp(prefix="hossjb-nhp-")
        self.addCleanup(shutil.rmtree, t, True)
        r = subprocess.run(["sh", "-c", NODE_HELPER_SCRIPT, "sh", os.path.join(t, "absent")], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 10 if os.geteuid() != 0 else 11)       # not root: identity refusal; root: no layout. Never output.
        self.assertEqual(r.stdout, "")
        if os.geteuid() == 0:
            os.makedirs(os.path.join(t, "r", "var"))                          # incomplete layout is refused before isolation or execution
            r = subprocess.run(["sh", "-c", NODE_HELPER_SCRIPT, "sh", os.path.join(t, "r")], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 11)
            self.assertEqual(r.stdout, "")

            # A structurally complete but inert tree must refuse even an empty or dangling dev entry.
            from pathlib import Path
            root = Path(t) / "r"
            (root / "var").rmdir()
            for rel in ("bin/bash", "usr/bin/env", "usr/bin/timeout", CTL_HELPER_REL, NODE_ROOT_CLI_REL, "lib/" + CTL_LOADER):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"#!/bin/bash\nexit 99\n")
                path.chmod(0o755)
            dev = root / "dev"
            for link in (False, True):
                if link:
                    dev.symlink_to(root / "missing")
                else:
                    dev.mkdir()
                before = dev.lstat().st_ino
                r = subprocess.run(["sh", "-c", NODE_HELPER_SCRIPT, "sh", str(root)], capture_output=True, timeout=10)
                self.assertEqual((r.returncode, r.stdout), (12, b""))
                self.assertEqual(dev.lstat().st_ino, before)
                self.assertFalse((dev / "null").exists())
                if not link:
                    dev.rmdir()

    def test_judge_rejects_every_deviation(self):
        node_root_judge(self.good(), self.staged)
        g = self.good()
        D = self.D
        cases = {
            "root_ownership": g.replace(f"F 0 0 644 {self.staged['tree']['etc/mke2fs.conf']}", f"F 1000 0 644 {self.staged['tree']['etc/mke2fs.conf']}"),
            "root_mode": g.replace("0 0 644", "0 0 666"),
            "root_nonregular": g.replace("END\n", f"L {D}/evil\nEND\n"),
            "root_incomplete": g.replace("BEGIN\n", ""),
            "root_malformed": g.replace("END\n", f"F 0 0 644 {'1' * 64} /etc/passwd\nEND\n"),
            "root_mismatch": g.replace("END\n", f"F 0 0 644 {'1' * 64} {D}/extra\nEND\n"),
        }
        for cat, text in cases.items():
            with self.subTest(cat), self.assertRaises(NodeRootError) as e:
                node_root_judge(text, self.staged)
            self.assertEqual(e.exception.category, cat)
        for label, mutate in (("helper 0700", lambda t: t.replace(f"F 0 0 755 {self.staged['tree'][CTL_HELPER_REL]}", f"F 0 0 700 {self.staged['tree'][CTL_HELPER_REL]}")),
                              ("cli 0555", lambda t: t.replace(f"F 0 0 755 {self.staged['cli']['sha256']}", f"F 0 0 555 {self.staged['cli']['sha256']}")),
                              ("root dir 0775", lambda t: t.replace(f"D 0 0 755 {D}\n", f"D 0 0 775 {D}\n"))):
            with self.subTest(label), self.assertRaises(NodeRootError):
                node_root_judge(mutate(g), self.staged)
        lines = g.splitlines()
        with self.assertRaises(NodeRootError) as e:                   # a missing file (CLI) and a duplicated entry
            node_root_judge("\n".join(l for l in lines if NODE_ROOT_CLI_REL not in l) + "\n", self.staged)
        self.assertEqual(e.exception.category, "root_mismatch")
        with self.assertRaises(NodeRootError) as e:
            node_root_judge("\n".join(lines[:-1] + [lines[-2], "END"]) + "\n", self.staged)
        for extra in (lines[1], f"D 0 0 755 {D}/unused"):
            with self.assertRaises(NodeRootError):
                node_root_judge(g.replace("END\n", extra + "\nEND\n"), self.staged)
        with self.assertRaises(NodeRootError):
            node_root_judge(g.replace(f"D 0 0 755 {D}/etc\n", ""), self.staged)
        self.assertEqual(e.exception.category, "root_malformed")
        bad = dict(self.staged, helper={"sha256_private": "2" * 64})
        with self.assertRaises(NodeRootError) as e:
            node_root_judge(g, bad)
        self.assertEqual(e.exception.category, "root_helper_mismatch")

    def test_script_posture_no_preserve_no_delete_no_privilege_no_execution(self):
        s = NODE_ROOT_SCRIPT
        for banned in ("cp -a", "cp -p", "--preserve", "rm ", "rmdir", "ln ", "mknod", "mkfifo", "chroot", "mount ", "umount", "nsenter", "sudo", "su ",
                       "curl", "wget", "ip ", "iptables", "chmod -R", "chown -R", "-exec"):
            self.assertNotIn(banned, s, banned)
        self.assertIn('mkdir "$d" || exit 14', s)                     # exclusive creation of the destination
        self.assertLess(s.index("exit 12"), s.index("exit 13"))
        self.assertLess(s.index("exit 13"), s.index('mkdir "$d"'))
        self.assertLess(s.index('mkdir "$d"'), s.index("cp --"))
        self.assertIn('[ -L "$p" ]', s)                               # symlinked /opt refused
        self.assertIn("/proc/self/mountinfo", s)                      # a mount at the destination is refused
        self.assertEqual(NODE_ROOT_DEST, "/opt/hoss-ctl")
        self.assertNotIn(NODE_ROOT_DEST, s)                           # the destination arrives only as an argument

    @unittest.skipUnless(all(shutil.which(t) for t in ("sh", "find", "sort", "awk", "stat", "sha256sum", "cut", "cp", "chown")), "needs POSIX tools")
    def test_real_script_refusals_and_full_run(self):
        import tempfile
        t = tempfile.mkdtemp(prefix="hossjb-nrs-")
        self.addCleanup(shutil.rmtree, t, True)
        os.chmod(t, 0o755)
        fx = os.path.join(t, "fx")
        files = {"bin/bash": (b"bash", 0o700), "etc/mke2fs.conf": (b"conf", 0o600), CTL_HELPER_REL: (b"helper", 0o500)}
        for rel, (data, mode) in files.items():
            p = os.path.join(fx, "ctl", "tree", rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
            os.chmod(p, mode)
        with open(os.path.join(fx, "ctl", CTL_CLI_NAME), "wb") as f:
            f.write(b"cli")
        h = self.H
        staged = {"tree": {k: h(v[0]) for k, v in files.items()}, "helper": {"sha256_private": h(b"helper")}, "cli": {"sha256": h(b"cli")}}
        os.makedirs(os.path.join(fx, "ctl", "tree", "usr", "sbin"))
        os.makedirs(os.path.join(fx, "ctl", "tree", "opt", "unused"))
        parent = os.path.join(t, "opt")
        dest = parent + "/hoss-ctl"

        def run():
            return subprocess.run(["sh", "-c", NODE_ROOT_SCRIPT, "sh", fx, dest], capture_output=True, text=True, timeout=60)
        if os.geteuid() != 0:
            r = run()
            self.assertEqual(r.returncode, 10)                        # not root: refused before anything is created
            self.assertFalse(os.path.lexists(parent))
            return
        r = run()                                                     # fresh parent: created exclusively
        self.assertEqual(r.returncode, 0, r.stderr)
        node_root_judge(r.stdout, staged, dest)
        self.assertFalse(os.path.lexists(os.path.join(dest, "usr")))
        self.assertFalse(os.path.lexists(os.path.join(dest, "opt", "unused")))
        self.assertEqual(run().returncode, 13)                        # destination exists
        os.rename(dest, dest + ".old")
        os.symlink(os.path.join(t, "nowhere"), dest)                  # dangling link
        self.assertEqual(run().returncode, 13)
        os.unlink(dest)
        os.chmod(parent, 0o775)
        self.assertEqual(run().returncode, 12)                        # untrusted (group-writable) parent
        os.chmod(parent, 0o755)
        shutil.rmtree(dest + ".old")
        os.rename(parent, parent + "-real")
        os.symlink(parent + "-real", parent)
        self.assertEqual(run().returncode, 12)                        # symlinked parent


class ControllerToolsetWiring(unittest.TestCase):
    """Always runs, no Docker (sorted before TopologyRuntime so -f stops early). Every docker call goes to a recording fake."""

    class _R:
        def __init__(self, rc=0, out=b"", err=b""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    class Fake:
        CID = "0123456789ab0123456789ab"

        def __init__(self, tree=None, **over):
            self.calls, self.over = [], over
            # the staged helper is byte-pinned to the real private helper; every other required path gets a distinct fake body
            self.helper = emit_private_helper()[1] if shutil.which("bash") else b""
            base = {p: b"x:" + p.encode() for p in CTL_REQUIRED_FILES if p != CTL_HELPER_REL}
            self.tree = tree if tree is not None else base
            self.tree = {**self.tree, CTL_HELPER_REL: self.helper}

        def _t(self, key):
            return {**self.over.get(key, self.tree), CTL_HELPER_REL: self.helper} if key in self.over else self.tree

        def _o(self, key, default):
            v = self.over.get(key)
            if isinstance(v, BaseException):
                raise v
            return default if v is None else v

        def report(self):
            bad = self.over.get("bad_tools", {})
            lines = [f"TOOL {n} {bad.get(n, 'ok')}" for n in CTL_TOOL_NAMES + CTL_PROBE_NAMES] + [f"HELPER {self.over.get('helper', 'ok')}"]
            lines += [f"FILE {hashlib.sha256(d).hexdigest()} {k}" for k, d in sorted(self._t("report_tree").items())]
            return "\n".join(lines).encode()

        def __call__(self, *a, timeout=60, **kw):
            R = ControllerToolsetWiring._R
            self.calls.append(a)
            if a[0] == "bash":
                return subprocess.run(a, capture_output=True, timeout=timeout)
            sub = a[1]
            if sub == "image" and a[2] == "inspect":
                if "--format" in a:
                    if "{{.Id}}" in a[a.index("--format") + 1]:
                        return self._o("id", R(0, b"sha256:" + b"a" * 64 + b"\n"))
                    return self._o("arch", R(0, b"linux/amd64\n"))
                return R(0) if self.over.get("image_exists") else R(1, b"", b"Error: No such image: x")
            if sub == "build":
                return self._o("build", R(0, b"sha256:x\n"))
            if sub == "run":
                return self._o("run", R(0, self.report()))
            if sub == "create":
                return self._o("create", R(0, self.CID.encode() + b"\n"))
            if sub == "cp":
                r = self._o("cp", R(0))
                if r.returncode == 0:
                    rel = a[2].split(":", 1)[1].lstrip("/")           # docker cp CID:/<rel> <existing parent dir>
                    parent = os.path.dirname(rel)
                    for k, d in self._t("cp_tree").items():
                        if k != rel and not k.startswith(rel + "/"):
                            continue
                        p = os.path.join(a[-1], k[len(parent) + 1:] if parent else k)
                        os.makedirs(os.path.dirname(p), 0o755, exist_ok=True)
                        with open(p, "wb") as f:
                            f.write(d)
                        os.chmod(p, self.over.get("cp_modes", {}).get(k, 0o555))
                    for k, link in self.over.get("cp_links", {}).items():
                        if k.startswith(rel + "/"):
                            os.symlink(link, os.path.join(a[-1], k[len(parent) + 1:] if parent else k))
                return r
            if sub == "rm":
                return self._o("rm", R(0))
            raise AssertionError(f"unexpected command {a[:3]}")

    RUN = "0123456789"
    K3S = "docker.io/rancher/k3s:v0@sha256:" + "b" * 64

    def setUp(self):
        self.fx = tempfile.mkdtemp(prefix="hossjb-ctlwire-")
        os.chmod(self.fx, 0o700)
        self.addCleanup(shutil.rmtree, self.fx, True)

    def stage(self, fake, **kw):
        return stage_controller_toolset(self.fx, kw.pop("run", self.RUN), BASE, self.K3S, runner=fake, **kw)

    def subs(self, fake):
        return [c[1] for c in fake.calls if c[0] == "docker"]

    def stage_left(self):
        return [os.path.exists(os.path.join(self.fx, "ctl")), os.path.exists(os.path.join(self.fx, "ctx", "ctl"))]

    # ---- single source tables
    def test_tool_tables_are_consistent_and_cover_the_helper_and_controller(self):
        self.assertEqual(len(set(CTL_TOOL_NAMES)), len(CTL_TOOL_NAMES))
        self.assertTrue(set(CTL_HELPER_TOOLS) <= set(CTL_TOOL_NAMES))
        for need in ("bash", "jq", "flock", "ssh-keygen", "mount", "losetup", "mkfs.ext4", "fallocate", "timeout", "sha256sum"):
            self.assertIn(need, CTL_TOOL_NAMES)
        stage, val, df = render_ctl_stage_script(), render_ctl_validate_script(), render_ctl_dockerfile(self.RUN)
        for n in CTL_TOOL_NAMES:
            self.assertIn("stage " + shlex.quote(n) + " ", stage)
            self.assertIn("chk " + shlex.quote(n) + " ", val)
        self.assertIn("stage mkfs.ext4 mke2fs ''", stage)               # copied UNDER the name mkfs.ext4: mke2fs picks the fs type from argv[0]
        self.assertIn("stage bash bash /bin", stage)                    # fixed shebang path /bin/bash
        self.assertIn("stage env env /usr/bin", stage); self.assertIn("stage timeout timeout /usr/bin", stage)
        self.assertIn("*/busybox*) continue", stage)                     # a busybox applet is never accepted as a "GNU" tool
        self.assertIn("ARG BASE_IMAGE\nFROM ${BASE_IMAGE} AS build", df)
        self.assertIn("\nFROM scratch\n", df)                            # the validated root contains ONLY the fixture root
        self.assertEqual(df.count(f"LABEL {LABEL_KEY}={self.RUN}"), 2)
        self.assertIn("apk add --no-cache " + " ".join(CTL_APK), df)
        for banned in ("USER", "ENTRYPOINT", "ADD ", "http://", "https://", "curl", "wget"):
            self.assertNotIn(banned, df)
        # everything is written under the BUILD root of the fixture image: no redirect or cp destination is a k3s-visible absolute path
        self.assertNotRegex(stage, r">\s*/(bin|usr|etc|sbin|opt|lib)/")
        for line in stage.splitlines():
            if line.lstrip().startswith(("cp ", "mkdir ")) or "; cp " in line:
                for cp in re.findall(r"cp (?:-L )?(\S+) (\S+)", line):
                    self.assertTrue(cp[1].startswith('"$R'), line)
        self.assertIn("mke2fs.conf", stage)

    def test_cli_dependencies_are_staged_as_gnu_with_semantic_probes(self):
        need = ("cp", "base64", "date", "sleep", "readlink", "cmp")
        for n in need:
            self.assertIn(n, CTL_TOOL_NAMES)
        by = {t[0]: t for t in CTL_TOOLS}
        for n in need[:-1]:
            self.assertEqual(by[n][4], _GNU)                              # coreutils, never a busybox applet (find_real skips */busybox*)
        self.assertEqual(by["cmp"][4], "GNU diffutils")
        self.assertIn("diffutils", CTL_APK)
        val = render_ctl_validate_script()
        for n in CTL_PROBE_NAMES:
            self.assertIn(f'TOOL {n} ok', val)
        for frag in ("date -u -d 2026-01-02T03:04:05Z +%s", "date +%s%N", "cmp -s <(printf abc) <(printf abc)", "! cmp -s <(printf abc) <(printf abd)",
                     "base64 -d", "readlink -f", "sleep 0.001"):
            self.assertIn(frag, val)
        # the CLI still uses exactly these forms (drift => this test must be revisited)
        cli = open(TOPO).read()
        for frag in ("base64 -d", "cmp -s", 'date -u -d "$ets" +%s', "date +%s%N", "readlink -f", "sleep "):
            self.assertIn(frag, cli)
        # probes are read-only: no mutating commands, no redirect to anything but /dev/null
        for _n, c in CTL_PROBES:
            self.assertNotRegex(c, r"\b(rm|mv|touch|mkdir|chmod)\b")
            self.assertNotRegex(c, r">\s*(?!/dev/null)\S")

    def test_missing_or_bad_cli_dependency_and_probe_is_refused(self):
        for bad in ({"cmp": "missing"}, {"date": "outside"}, {"base64": "bad"}, {"probe_date_rfc3339": "bad"}, {"probe_cmp_unequal": "bad"},
                    {"probe_base64_decode": "bad"}):
            with self.subTest(bad=bad):
                fake = self.Fake(bad_tools=bad)
                with self.assertRaises(ToolsetError) as e:
                    self.stage(fake)
                self.assertEqual(e.exception.category, "tools_not_usable:" + ",".join(sorted(bad)))
                self.assertNotIn("create", self.subs(fake))
                self.assertEqual(self.stage_left(), [False, False])

    def test_exact_helper_invocation_is_pinned_and_validated_inside_the_root(self):
        self.assertEqual(ctl_home_argv("alice", "20001"), ("env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "timeout", "-k", "5", "120",
                                                           "/opt/bin/hoss-jumpbox-home.sh", "ensure", "alice", "20001"))
        judge_home_invocation()                                           # the real CLI source still has exactly this command line
        val = render_ctl_validate_script()
        self.assertIn("env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin timeout -k 5 120 /opt/bin/hoss-jumpbox-home.sh ensure", val)
        argv = ctl_validate_argv("img", "l=1")
        self.assertEqual(argv[argv.index("-e") + 1], "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
        self.assertEqual(argv[argv.index("--entrypoint") + 1], "/bin/bash")           # the validation container's rootfs IS the fixture root
        for p in ("bin/bash", "usr/bin/env", "usr/bin/timeout", "etc/mke2fs.conf", "opt/bin/hoss-jumpbox-home.sh"):
            self.assertIn(p, CTL_REQUIRED_FILES)

    def test_invocation_or_path_drift_in_the_cli_is_refused(self):
        src = open(TOPO).read()
        for label, a, b in (("path", "env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin timeout", "env -i PATH=/usr/bin:/bin timeout"),
                            ("script", "HOME_SCRIPT=/opt/bin/hoss-jumpbox-home.sh", "HOME_SCRIPT=/usr/local/bin/hoss-jumpbox-home.sh"),
                            ("timeout", "HOME_TIMEOUT=120", "HOME_TIMEOUT=60"),
                            ("flag", 'timeout -k 5 "$HOME_TIMEOUT"', 'timeout "$HOME_TIMEOUT"'),
                            ("override", "topo_home_run() { env -i", "topo_home_run() { env")):
            with self.subTest(label):
                self.assertEqual(src.count(a), 1, a)
                p = os.path.join(self.fx, "cli-" + label)
                open(p, "w").write(src.replace(a, b))
                with self.assertRaises(ToolsetError) as e:
                    judge_home_invocation(p)
                self.assertEqual(e.exception.category, "invocation_drift")
        with self.assertRaises(ToolsetError) as e:
            judge_home_invocation(os.path.join(self.fx, "absent"))
        self.assertEqual(e.exception.category, "cli_missing")
        fake = self.Fake()
        p = os.path.join(self.fx, "cli-drift")
        open(p, "w").write(src.replace("HOME_TIMEOUT=120", "HOME_TIMEOUT=60"))
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake, cli=p)
        self.assertEqual(e.exception.category, "invocation_drift")
        self.assertNotIn("build", self.subs(fake))                       # refused before any image is built
        self.assertEqual(self.stage_left(), [False, False])

    def test_layout_judge_requires_every_fixed_path_and_the_exact_helper(self):
        files = {p: "a" * 64 for p in CTL_REQUIRED_FILES}
        judge_root_layout(files, "a" * 64)
        for p in CTL_REQUIRED_FILES:
            with self.assertRaises(ToolsetError, msg=p) as e:
                judge_root_layout({k: v for k, v in files.items() if k != p}, "a" * 64)
            self.assertEqual(e.exception.category, "layout_incomplete")
        with self.assertRaises(ToolsetError) as e:
            judge_root_layout(files, "b" * 64)
        self.assertEqual(e.exception.category, "helper_drift")

    def test_helper_that_cannot_run_in_the_root_is_refused_before_extraction(self):
        fake = self.Fake(helper="bad")
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "helper_not_runnable")
        self.assertNotIn("create", self.subs(fake))
        fake = self.Fake(tree={p: b"x" for p in CTL_REQUIRED_FILES if p != "usr/bin/env" and p != CTL_HELPER_REL})   # env absent from the report
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "layout_incomplete")
        self.assertNotIn("create", self.subs(fake))

    # ---- happy path: commands, ownership, byte-exactness
    @unittest.skipUnless(shutil.which("bash"), "bash required to emit the real helper")
    def test_stage_commands_flags_and_byte_exact_artifacts(self):
        fake = self.Fake()
        m = self.stage(fake)
        self.assertEqual(self.subs(fake), ["image", "image", "image", "build", "image", "run", "create"] + ["cp"] * len(CTL_CP_PATHS) + ["rm"])
        docker = [c for c in fake.calls if c[0] == "docker"]
        lbl = f"{LABEL_KEY}={self.RUN}"
        build = [c for c in docker if c[1] == "build"][0]
        self.assertEqual(build[build.index("--label") + 1], lbl)
        self.assertIn(f"BASE_IMAGE={BASE}", build)
        self.assertEqual(build[build.index("-t") + 1], f"localhost/hossjb-topo-ctl:{self.RUN}")
        run = [c for c in docker if c[1] == "run"][0]
        for need in ("--rm", "--read-only", "--cap-drop", "ALL", "no-new-privileges", "none"):
            self.assertIn(need, run)
        self.assertEqual(run[run.index("--label") + 1], lbl)
        create = [c for c in docker if c[1] == "create"][0]
        self.assertEqual((create[create.index("--label") + 1], create[create.index("--network") + 1]), (lbl, "none"))
        self.assertEqual(tuple(create[-4:]), (ctl_image_tag(self.RUN), "/bin/bash", "-c", "exit 0"))
        cps = [c for c in docker if c[1] == "cp"]
        self.assertEqual([c[2] for c in cps], [f"{Fake_CID}:/{p}" for p in CTL_CP_PATHS])   # fixture-root paths only, never /etc, /dev, /proc
        self.assertNotIn(CTL_ROOT, " ".join(" ".join(c) for c in docker))                  # nothing targets the k3s-side destination
        self.assertEqual([c for c in docker if c[1] == "rm"][0][-1], Fake_CID)          # removed by the id this function received
        flat = " ".join(" ".join(c) for c in docker)
        for banned in ("--privileged", " exec ", "--mount", "--volume", "--pid=", "--pid ", "--net=host", "--network host", "docker.sock", "--publish",
                       "--device", "--user"):
            self.assertNotIn(banned, flat + " ")
        self.assertNotIn("hossjb-topo-k3s", flat)                                          # the owned k3s container is never named
        # byte-exact artifacts
        default, private = emit_private_helper()
        hp = os.path.join(self.fx, "ctl", CTL_HELPER_NAME)
        self.assertEqual(open(hp, "rb").read(), private)
        self.assertEqual(m["helper"]["sha256_private"], hashlib.sha256(private).hexdigest())
        self.assertEqual(m["helper"]["sha256_default"], hashlib.sha256(default).hexdigest())
        self.assertEqual(open(os.path.join(self.fx, "ctl", CTL_CLI_NAME), "rb").read(), open(TOPO, "rb").read())
        self.assertEqual(m["cli"]["sha256"], sha(TOPO))
        self.assertEqual(oct(os.stat(hp).st_mode & 0o777), "0o400")
        self.assertEqual(m["tree"], {k: hashlib.sha256(v).hexdigest() for k, v in fake.tree.items()})
        self.assertEqual(open(os.path.join(self.fx, "ctl", "tree", CTL_HELPER_REL), "rb").read(), private)   # the helper inside the root is the private one
        self.assertEqual(m["helper"]["path"], "/opt/bin/hoss-jumpbox-home.sh")
        self.assertEqual(sorted(os.listdir(os.path.join(self.fx, "ctl"))), sorted(["tree", CTL_HELPER_NAME, CTL_CLI_NAME]))
        self.assertEqual(m["platform"], CTL_PLATFORM)
        # every docker object carries the label the existing Reaper filters on
        self.assertEqual(Reaper(self.RUN).filt, "label=" + lbl)

    @unittest.skipUnless(shutil.which("bash"), "bash required")
    def test_the_real_emitted_helper_is_a_one_option_variant(self):
        default, private = emit_private_helper()
        h = judge_helper(default, private)
        self.assertEqual(set(h), {"sha256_default", "sha256_private"})
        self.assertNotEqual(h["sha256_default"], h["sha256_private"])
        text = open(CTL_INSTALLER).read()
        self.assertEqual(text.count("emit_home_script() {"), 1)                           # the installer source itself is untouched/unforked here

    def test_helper_judge_refuses_drift(self):
        d = b"#!/bin/bash\nmkfs.ext4 -E nodiscard -L HOSS-OPHOME x\n"
        p = d.replace(CTL_HELPER_OLD.encode(), CTL_HELPER_NEW.encode())
        judge_helper(d, p)
        for bad_d, bad_p in ((d, d), (d, p + b"# extra\n"), (d + d, p + p), (b"#!/bin/sh\n" + d[12:], p), (d, p.replace(b"#!/bin/bash", b"#!/bin/sh")),
                             (d, p + b"\0"), (b"", b"")):
            with self.assertRaises(ToolsetError, msg=bad_p) as e:
                judge_helper(bad_d, bad_p)
            self.assertEqual(e.exception.category, "helper_drift")

    # ---- tool absence / non-GNU / report shape
    def test_missing_or_non_gnu_tool_refuses_before_any_extraction(self):
        fake = self.Fake(bad_tools={"mount": "bad", "fallocate": "missing", "flock": "outside"})
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "tools_not_usable:fallocate,flock,mount")
        self.assertNotIn("create", self.subs(fake))                  # nothing was extracted, no container was created
        self.assertEqual(self.stage_left(), [False, False])

    def test_report_judge_rejects_malformed_incomplete_and_duplicate(self):
        good = "\n".join([f"TOOL {n} ok" for n in CTL_TOOL_NAMES + CTL_PROBE_NAMES] + ["HELPER ok", "FILE " + "a" * 64 + " bin/bash"])
        self.assertEqual(judge_tool_report(good), {"bin/bash": "a" * 64})
        for text, cat in ((good + "\nTOOL bash ok", "report_malformed"), (good + "\nFILE zz ./x", "report_malformed"), (good + "\nGARBAGE", "report_malformed"),
                          (good + "\nHELPER ok", "report_malformed"), (good + "\nTOOL nosuch ok", "report_malformed"),
                          ("\n".join(good.splitlines()[1:]), "report_incomplete"), (good.replace("HELPER ok\n", ""), "report_incomplete"),
                          (good.replace("HELPER ok", "HELPER bad"), "helper_not_runnable"),
                          ("\n".join(good.splitlines()[:-1]), "report_no_files"), (good.replace("TOOL jq ok", "TOOL jq weird"), "report_malformed")):
            with self.assertRaises(ToolsetError, msg=text[-40:]) as e:
                judge_tool_report(text)
            self.assertEqual(e.exception.category, cat)

    # ---- drift of the extracted tree
    def test_extracted_tree_drift_is_refused_and_container_still_removed(self):
        base = {p: b"x:" + p.encode() for p in CTL_REQUIRED_FILES}
        n = len(base)
        for label, over, want in (("changed", dict(cp_tree={**base, "bin/bash": b"EVIL"}), "tree_drift:missing=0,extra=0,changed=1"),
                                  ("missing", dict(cp_tree={"bin/bash": b"x:bin/bash"}), f"tree_drift:missing={n - 2},extra=0,changed=0"),   # bash + the pinned helper still arrive
                                  ("extra", dict(cp_tree={**base, "bin/new": b"n"}), "tree_drift:missing=0,extra=1,changed=0")):
            with self.subTest(label):
                fake = self.Fake(**over)
                with self.assertRaises(ToolsetError) as e:
                    self.stage(fake)
                self.assertEqual(e.exception.category, want)
                self.assertIn(Fake_CID, [c[-1] for c in fake.calls if c[:2] == ("docker", "rm")])
                self.assertEqual(self.stage_left(), [False, False])

    def test_unsafe_tree_entries_are_refused(self):
        for label, over, cat in (("setuid", dict(cp_modes={"bin/bash": 0o4555}), "tree_unsafe_mode"),
                                 ("worldwritable", dict(cp_modes={"usr/bin/env": 0o777}), "tree_unsafe_mode"),
                                 ("groupwritable", dict(cp_modes={"usr/bin/env": 0o575}), "tree_unsafe_mode"),
                                 ("symlink", dict(cp_links={"bin/escape": "/etc/passwd"}), "tree_unsafe_symlink")):
            with self.subTest(label):
                fake = self.Fake(**over)
                with self.assertRaises(ToolsetError) as e:
                    self.stage(fake)
                self.assertEqual(e.exception.category, cat)
                self.assertEqual(self.stage_left(), [False, False])

    # ---- ownership / preconditions
    def test_ownership_and_precondition_refusals_touch_nothing(self):
        fake = self.Fake(image_exists=True)
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "image_tag_collision")
        self.assertEqual(self.subs(fake), ["image"])                              # only the absence query ran: no build, run, create, rm
        for bad in ("", "xyz", "0123456789a", "0123456789AB", "../x" + "0" * 7, None):
            with self.assertRaises(ToolsetError) as e:
                self.stage(self.Fake(), run=bad)
            self.assertEqual(e.exception.category, "invalid_run_id")

        def failing(*a, **k):
            return self._R(1, b"", b"Cannot connect to the Docker daemon")
        with self.assertRaises(ToolsetError) as e:
            stage_controller_toolset(self.fx, self.RUN, BASE, self.K3S, runner=failing)
        self.assertEqual(e.exception.category, "ownership_query_failed")
        os.chmod(self.fx, 0o755)
        with self.assertRaises(ToolsetError) as e:
            self.stage(self.Fake())
        self.assertEqual(e.exception.category, "fixture_dir_unsafe")
        os.chmod(self.fx, 0o700)
        os.makedirs(os.path.join(self.fx, "ctl"))
        with self.assertRaises(ToolsetError) as e:
            self.stage(self.Fake())
        self.assertEqual(e.exception.category, "stage_path_exists")
        self.assertTrue(os.path.isdir(os.path.join(self.fx, "ctl")))               # a pre-existing path is never removed

    def test_platform_must_match_for_base_and_k3s_image(self):
        fake = self.Fake(arch=self._R(0, b"linux/arm64\n"))
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "platform_mismatch")
        self.assertNotIn("build", self.subs(fake))
        with self.assertRaises(ToolsetError) as e:
            self.stage(self.Fake(arch=self._R(1)))
        self.assertEqual(e.exception.category, "arch_query_failed")
        fake = self.Fake()
        try:
            self.stage(fake)
        except ToolsetError:
            pass
        refs = [c[-1] for c in fake.calls if c[:3] == ("docker", "image", "inspect") and "{{.Os}}/{{.Architecture}}" in c]
        self.assertEqual(refs, [BASE, self.K3S])

    # ---- failure / cleanup
    def test_failures_clean_up_and_report_finite_categories(self):
        R = self._R
        cases = (("build", dict(build=R(1, b"SECRET-OUTPUT")), "image_build_failed", False),
                 ("id", dict(id=R(0, b"junk")), "image_id_failed", False),
                 ("validate", dict(run=R(125, b"x")), "validate_failed", False),
                 ("create", dict(create=R(1)), "create_failed", False),
                 ("create_id", dict(create=R(0, b"not an id!\n")), "create_id_malformed", False),
                 ("cp", dict(cp=R(1, b"", b"/home/x/secret")), "copy_failed", True),
                 ("build_timeout", dict(build=subprocess.TimeoutExpired("docker", 1)), "image_build_timeout", False),
                 ("run_oserror", dict(run=OSError("no docker")), "validate_unavailable", False))
        for label, over, cat, created in cases:
            with self.subTest(label):
                fake = self.Fake(**over)
                with self.assertRaises(ToolsetError) as e:
                    self.stage(fake)
                self.assertEqual(e.exception.category, cat)
                self.assertNotIn("SECRET", str(e.exception))
                self.assertNotIn("/home", str(e.exception))
                self.assertEqual(self.stage_left(), [False, False])
                rms = [c for c in fake.calls if c[:2] == ("docker", "rm")]
                self.assertEqual(len(rms), 1 if created else 0)                    # only a created container is removed, by its own id
                if created:
                    self.assertEqual(rms[0][-1], Fake_CID)

    def test_a_container_that_cannot_be_removed_is_reported(self):
        fake = self.Fake(rm=self._R(1))
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "created_container_not_removed")
        self.assertEqual(self.stage_left(), [False, False])
        fake = self.Fake(rm=subprocess.TimeoutExpired("docker", 1))
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "created_container_not_removed")

    def test_original_failure_is_not_masked_by_a_failed_removal(self):
        fake = self.Fake(cp=self._R(1), rm=self._R(1))
        with self.assertRaises(ToolsetError) as e:
            self.stage(fake)
        self.assertEqual(e.exception.category, "copy_failed")

    def test_cli_and_installer_inputs_are_verified(self):
        with self.assertRaises(ToolsetError) as e:
            self.stage(self.Fake(), cli=os.path.join(self.fx, "nope"))
        self.assertIn(e.exception.category, ("cli_missing", "helper_emit_failed"))
        self.assertEqual(self.stage_left(), [False, False])

    # ---- k3s-side probes (defined for part two; pure judges here)
    def test_k3s_preflight_argv_and_judge(self):
        argv = ctl_k3s_preflight_argv("hossjb-topo-k3s-x")
        self.assertEqual(argv[:4], ("docker", "exec", "hossjb-topo-k3s-x", "sh"))
        self.assertNotIn("--privileged", argv)
        good = "BIN sh ok\nLOOP control ok\nLOOP driver ok\nCTL absent\n"
        judge_k3s_preflight(good)
        judge_k3s_preflight(good.replace("absent", "present"), ctl="present")
        for text, cat in ((good.replace("LOOP control ok", "LOOP control missing"), "preflight_failed"),
                          (good.replace("LOOP driver ok", "LOOP driver missing"), "preflight_failed"),
                          (good.replace("BIN sh ok", "BIN sh missing"), "preflight_failed"),
                          (good.replace("absent", "present"), "preflight_failed"),
                          ("BIN sh ok\n", "preflight_malformed"), (good + "WAT\n", "preflight_malformed")):
            with self.assertRaises(ToolsetError, msg=text) as e:
                judge_k3s_preflight(text)
            self.assertEqual(e.exception.category, cat)

    # ---- connection: the runtime fixture performs ONLY the staging call; tool/helper/CLI execution stays disconnected
    def test_runtime_fixture_only_stages_and_k3s_launch_is_unchanged(self):
        import ast
        import inspect
        import textwrap
        # identifier/AST check (a substring test would trip on KUBECTL_SHA256, which legitimately contains "CTL_")
        rt = inspect.getsource(TopologyRuntime)
        self.assertEqual(ctl_references(rt), {"stage_controller_toolset"})
        calls = [n for n in ast.walk(ast.parse(textwrap.dedent(rt))) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == "stage_controller_toolset"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(calls[0].args), 4)
        self.assertEqual(calls[0].keywords, [])        # no runner/installer/cli override: the real defaults only
        boot_src = inspect.getsource(TopologyRuntime._bootstrap)
        self.assertEqual(boot_src.count("stage_controller_toolset("), 1)
        self.assertLess(boot_src.index("stage_controller_toolset("), boot_src.index("docker_run("))
        self.assertLess(boot_src.index("stage_controller_toolset("), boot_src.index('"network", "create"'))
        # negative controls: the checker really flags staging identifiers and strings, and ignores the unrelated KUBECTL_SHA256
        self.assertEqual(ctl_references("def f():\n    return CTL_ROOT"), {"CTL_ROOT"})
        self.assertEqual(ctl_references("stage_controller_toolset(fx)"), {"stage_controller_toolset"})
        self.assertEqual(ctl_references("x.ctl_home_argv('a', 'b')"), {"ctl_home_argv"})
        self.assertEqual(ctl_references("ToolsetError('x')"), {"ToolsetError"})
        self.assertEqual(ctl_references("p = '/opt/hoss-ctl/bin'"), {"'/opt/hoss-ctl/bin'"})
        self.assertEqual(ctl_references("if sha(a) != KUBECTL_SHA256: pass"), set())
        boot = inspect.getsource(TopologyRuntime._bootstrap)
        self.assertIn('"--privileged"', boot)
        self.assertEqual(boot.count("--privileged"), 1)                             # still exactly one privileged object: the owned k3s container
        self.assertIn('K3S_IMAGE, "server", "--disable=servicelb"', boot)           # pinned image + startup arguments unchanged
        self.assertNotIn("bind,src=/", boot)

    # ---- real _bootstrap, Docker-free: module-level `sh` and the staging function are replaced by recorders
    class _Stop(Exception):
        pass

    def _drive_bootstrap(self, stage_effect):
        import types
        from unittest import mock
        order = []

        class _R:
            returncode, stdout, stderr = 0, b"", b""

        def fake_sh(*a, **kw):
            if a[:2] == ("docker", "pull"):
                order.append(("pull", a[-1]))
                return _R()
            order.append(("sh", a[:3]))
            raise self._Stop()                 # anything after the pulls that is not the staging call ends the drive

        def fake_stage(*a, **kw):
            order.append(("stage", a, kw))
            return stage_effect()

        fake_cls = types.SimpleNamespace(fx="/fx-private", run_id="run-1", ev={}, lbl="l=run-1")
        g = TopologyRuntime._bootstrap.__func__.__globals__
        with mock.patch.dict(g, {"sh": fake_sh, "stage_controller_toolset": fake_stage}):
            try:
                TopologyRuntime._bootstrap.__func__(fake_cls)
            except (self._Stop, ToolsetError) as e:
                return order, e
        return order, None

    def test_bootstrap_stages_once_after_both_pulls_with_owned_arguments(self):
        order, exc = self._drive_bootstrap(lambda: {})
        self.assertIsInstance(exc, self._Stop)
        self.assertEqual([o[0] for o in order], ["pull", "pull", "stage", "sh"])
        self.assertEqual([o[1] for o in order[:2]], [BASE, K3S_IMAGE])
        self.assertEqual(order[2][1], ("/fx-private", "run-1", BASE, K3S_IMAGE))
        self.assertEqual(order[2][2], {})
        self.assertEqual(sum(1 for o in order if o[0] == "stage"), 1)

    def test_staging_failure_stops_setup_before_any_node_or_network_object(self):
        def boom():
            raise ToolsetError("image_build_failed")
        order, exc = self._drive_bootstrap(boom)
        self.assertIsInstance(exc, ToolsetError)
        self.assertEqual(exc.category, "image_build_failed")
        self.assertEqual([o[0] for o in order], ["pull", "pull", "stage"])      # no k3s inspect, build, network create or docker run

    def test_only_bootstrap_stages_and_setup_has_a_single_bootstrap_caller(self):
        import inspect
        for name, fn in inspect.getmembers(TopologyRuntime, inspect.isroutine):
            if name in vars(TopologyRuntime) and name != "_bootstrap":
                self.assertNotIn("stage_controller_toolset", inspect.getsource(fn), name)
        self.assertEqual(inspect.getsource(TopologyRuntime.setUpClass).count("cls._bootstrap()"), 1)

    def test_failure_categories_are_finite(self):
        import inspect
        src = inspect.getsource(stage_controller_toolset) + inspect.getsource(judge_helper) + inspect.getsource(emit_private_helper) \
            + inspect.getsource(read_ctl_tree) + inspect.getsource(judge_tool_report) + inspect.getsource(judge_k3s_preflight)
        used = set(re.findall(r'ToolsetError\(\s*"([a-z_]+)', src))
        self.assertTrue(used)
        self.assertEqual(used - set(CTL_CATEGORIES), set())


class NodePreflightWiring(unittest.TestCase):
    """Docker-free: the read-only node preflight in real _bootstrap, ordering and fail-closed behaviour."""
    CID = "a" * 64
    RUN = "run-1"
    GOOD = (b"BIN sh ok\nLOOP control ok\nLOOP driver ok\nDEST /opt/hoss-ctl absent\nDEST /var/lib/hoss absent\n")

    class R:
        def __init__(self, rc=0, out=b""):
            self.returncode, self.stdout = rc, out

    def runner(self, inspect_out=None, exec_out=None, exec_rc=0, inspect_rc=0, timeout_on=None):
        calls = []

        def run(*a, **kw):
            calls.append((a, kw))
            kind = "inspect" if a[1] == "inspect" else "exec"
            if timeout_on == kind:
                raise subprocess.TimeoutExpired(a, 1)
            if kind == "inspect":
                out = inspect_out if inspect_out is not None else f"{self.CID} true {self.RUN}\n".encode()
                return self.R(inspect_rc, out)
            return self.R(exec_rc, self.GOOD if exec_out is None else exec_out)
        return run, calls

    def cat(self, **kw):
        run, calls = self.runner(**kw)
        with self.assertRaises(NodePreflightError) as e:
            node_suitability_preflight(self.CID, self.RUN, runner=run)
        return e.exception.category, calls

    def test_valid_order_one_inspect_then_one_bounded_exec_by_full_id(self):
        run, calls = self.runner()
        node_suitability_preflight(self.CID, self.RUN, runner=run)
        self.assertEqual([c[0][1] for c in calls], ["inspect", "exec"])
        self.assertEqual(calls[1][0][:3], ("docker", "exec", self.CID))
        self.assertNotIn("--privileged", calls[1][0])
        self.assertTrue(all(c[1].get("timeout") == NODE_PREFLIGHT_TIMEOUT for c in calls))

    def test_wrong_ownership_or_id_makes_zero_exec_calls(self):
        for kw in (dict(inspect_out=f"{self.CID} true other\n".encode()), dict(inspect_out=f"{self.CID} false {self.RUN}\n".encode()),
                   dict(inspect_out=f"{'b' * 64} true {self.RUN}\n".encode()), dict(inspect_out=f"{self.CID} true \n".encode()),
                   dict(inspect_out=b"junk\n"), dict(inspect_rc=1)):
            cat, calls = self.cat(**kw)
            self.assertEqual(cat, "preflight_ownership", kw)
            self.assertEqual([c[0][1] for c in calls], ["inspect"])
        for bad in ("abc", "A" * 64, "", None, "a" * 12):
            with self.assertRaises(NodePreflightError):
                node_suitability_preflight(bad, self.RUN, runner=self.runner()[0])

    def test_unsuitable_observations_fail_without_retry(self):
        g = self.GOOD.decode()
        for text, want in ((g.replace("DEST /opt/hoss-ctl absent", "DEST /opt/hoss-ctl present"), "preflight_failed"),
                           (g.replace("DEST /var/lib/hoss absent", "DEST /var/lib/hoss present"), "preflight_failed"),
                           (g.replace("DEST /var/lib/hoss absent", "DEST /var/lib/hoss error"), "preflight_failed"),
                           (g.replace("LOOP control ok", "LOOP control missing"), "preflight_failed"),
                           (g.replace("LOOP driver ok", "LOOP driver missing"), "preflight_failed"),
                           (g.replace("BIN sh ok", "BIN sh missing"), "preflight_failed"),
                           (g + "BIN sh ok\n", "preflight_malformed"), (g + "WAT\n", "preflight_malformed"),
                           ("BIN sh ok\n", "preflight_malformed"), (g.replace("DEST /var/lib/hoss absent\n", "DEST /elsewhere absent\n"), "preflight_malformed"),
                           (g.replace("BIN sh ok", "BIN sh maybe"), "preflight_malformed"), ("", "preflight_malformed")):
            cat, calls = self.cat(exec_out=text.encode())
            self.assertEqual(cat, want, text)
            self.assertEqual(len(calls), 2)                                   # exactly one attempt
        self.assertEqual(self.cat(exec_out=b"\xff\xfe")[0], "preflight_malformed")
        self.assertEqual(self.cat(exec_out=b"x" * (NODE_PREFLIGHT_MAX_OUT + 1))[0], "preflight_malformed")
        self.assertEqual(self.cat(exec_rc=1)[0], "preflight_failed")

    def codes(self, text):
        run, calls = self.runner(exec_out=text.encode())
        with self.assertRaises(NodePreflightError) as e:
            node_suitability_preflight(self.CID, self.RUN, runner=run)
        self.assertEqual([c[0][1] for c in calls], ["inspect", "exec"])      # one attempt, no retry, no extra child
        return e.exception

    def test_each_negative_outcome_reports_its_code(self):
        g = self.GOOD.decode()
        for old, new, code in (("BIN sh ok", "BIN sh missing", "shell_missing"),
                               ("LOOP control ok", "LOOP control missing", "loop_control_missing"),
                               ("LOOP driver ok", "LOOP driver missing", "loop_driver_missing"),
                               ("DEST /opt/hoss-ctl absent", "DEST /opt/hoss-ctl present", "ctl_dest_present"),
                               ("DEST /opt/hoss-ctl absent", "DEST /opt/hoss-ctl error", "ctl_dest_error"),
                               ("DEST /var/lib/hoss absent", "DEST /var/lib/hoss present", "state_dest_present"),
                               ("DEST /var/lib/hoss absent", "DEST /var/lib/hoss error", "state_dest_error")):
            e = self.codes(g.replace(old, new))
            self.assertEqual((e.category, e.codes, str(e)), ("preflight_failed", (code,), "preflight_failed: " + code))

    def test_simultaneous_failures_report_all_codes_in_fixed_order(self):
        text = "DEST /var/lib/hoss error\nDEST /opt/hoss-ctl present\nLOOP driver missing\nLOOP control missing\nBIN sh missing\n"
        e = self.codes(text)
        self.assertEqual(e.codes, ("shell_missing", "loop_control_missing", "loop_driver_missing", "ctl_dest_present", "state_dest_error"))
        self.assertEqual(str(e), "preflight_failed: " + ",".join(e.codes))
        self.assertEqual(self.codes(self.GOOD.decode().replace("absent", "present")).codes, ("ctl_dest_present", "state_dest_present"))

    def test_impossible_pairings_are_malformed_with_no_codes(self):
        g = self.GOOD.decode()
        for old, new in (("BIN sh ok", "BIN sh present"), ("BIN sh ok", "BIN sh error"), ("BIN sh ok", "BIN sh absent"),
                         ("LOOP control ok", "LOOP control present"), ("LOOP driver ok", "LOOP driver error"),
                         ("DEST /opt/hoss-ctl absent", "DEST /opt/hoss-ctl ok"), ("DEST /var/lib/hoss absent", "DEST /var/lib/hoss missing")):
            e = self.codes(g.replace(old, new))
            self.assertEqual((e.category, e.codes, str(e)), ("preflight_malformed", (), "preflight_malformed"), new)

    def test_codes_never_reflect_raw_output_or_paths(self):
        e = self.codes("BIN sh missing\nDEST /opt/hoss-ctl present\nSECRET-MARKER /x/y\n")
        self.assertEqual((e.category, str(e)), ("preflight_malformed", "preflight_malformed"))
        e = self.codes(self.GOOD.decode().replace("DEST /var/lib/hoss absent", "DEST /var/lib/hoss present"))
        self.assertNotIn("/", str(e))
        self.assertTrue(set(e.codes) <= {c for _k, _v, c in _PREFLIGHT_CODES})

    def test_timeouts_are_categorised_and_not_retried(self):
        cat, calls = self.cat(timeout_on="inspect")
        self.assertEqual((cat, len(calls)), ("preflight_timeout", 1))
        cat, calls = self.cat(timeout_on="exec")
        self.assertEqual((cat, len(calls)), ("preflight_timeout", 2))

    def test_errors_never_carry_raw_output(self):
        marker = b"SECRET-MARKER"
        cat, _ = self.cat(exec_out=marker + b"\n")
        run, _c = self.runner(exec_out=marker + b"\n")
        with self.assertRaises(NodePreflightError) as e:
            node_suitability_preflight(self.CID, self.RUN, runner=run)
        self.assertNotIn("SECRET-MARKER", str(e.exception))

    def test_script_is_read_only_and_covers_dangling_links_and_query_errors(self):
        s = NODE_PREFLIGHT_SCRIPT
        for w in ("mkdir", "mount", "rm ", "touch", ">>", "chmod", "chown", "ln "):
            self.assertNotIn(w, s)
        self.assertIn("LC_ALL=C ls -1a --", s)                                 # successful complete parent listing is the only absence evidence
        self.assertNotIn("No such file or directory", s)                       # never parse error text
        self.assertNotIn("2>&1", s)
        self.assertIn("error", s)                                              # any other query failure is a distinct, failing value
        for d in ("/opt/hoss-ctl", "/var/lib/hoss"):
            self.assertIn(d, s)

    # --- Docker-free: the ACTUAL shell fragment against temporary trees --------------------------------------------------------------
    def probe(self, root, dest, path=None):
        import os
        env = dict(os.environ)
        if path:
            env["PATH"] = path
        r = subprocess.run(["sh", "-c", NODE_DEST_FN + 'dest_state "$1" "$2"', "x", root, dest], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, "")
        self.assertIn(r.stdout, ("absent\n", "present\n", "error\n"))          # raw listing/paths never reach the output
        return r.stdout.strip()

    def tree(self):
        import os
        import shutil
        import tempfile
        t = tempfile.mkdtemp(prefix="hossjb-pf-")
        self.addCleanup(shutil.rmtree, t, True)
        return t

    def test_dest_probe_missing_ancestor_leaf_and_present(self):
        import os
        t = self.tree()
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "absent")             # /opt itself missing
        os.makedirs(t + "/opt")
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "absent")             # parent exists, leaf missing
        os.makedirs(t + "/opt/hoss-ctl")
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "present")
        os.makedirs(t + "/var/lib")
        self.assertEqual(self.probe(t, "/var/lib/hoss"), "absent")
        open(t + "/var/lib/hoss", "w").close()                                 # a regular-file leaf exists too
        self.assertEqual(self.probe(t, "/var/lib/hoss"), "present")

    def test_dest_probe_whole_line_literal_match(self):
        import os
        t = self.tree()
        os.makedirs(t + "/opt/hoss-ctl-old")
        os.makedirs(t + "/opt/x hoss-ctl")
        os.makedirs(t + "/opt/hoss-c*")
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "absent")             # prefixes, suffixes and globs are not matches
        os.makedirs(t + "/opt/hoss-ctl")
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "present")

    def test_dest_probe_dangling_leaf_is_present(self):
        import os
        t = self.tree()
        os.makedirs(t + "/opt")
        os.symlink("/nonexistent-target", t + "/opt/hoss-ctl")
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "present")

    def test_dest_probe_symlink_or_non_directory_ancestor_is_error(self):
        import os
        t = self.tree()
        os.makedirs(t + "/real/hoss-ctl")
        os.symlink("real", t + "/opt")                                         # existing symlink ancestor, even to a directory
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "error")
        os.makedirs(t + "/var")
        open(t + "/var/lib", "w").close()                                      # non-directory ancestor
        self.assertEqual(self.probe(t, "/var/lib/hoss"), "error")
        os.symlink("/nonexistent-target", t + "/var2")                         # dangling ancestor
        self.assertEqual(self.probe(t, "/var2/lib"), "error")

    def test_dest_probe_inaccessible_parent_is_error(self):
        import os
        if os.geteuid() == 0:
            self.skipTest("root bypasses directory permissions")
        t = self.tree()
        os.makedirs(t + "/opt/hoss-ctl")
        for mode in (0o000, 0o600, 0o500 & ~0o100, 0o044):
            os.chmod(t + "/opt", mode)
            self.addCleanup(os.chmod, t + "/opt", 0o700)
            self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "error", oct(mode))
        os.chmod(t + "/opt", 0o700)
        self.assertEqual(self.probe(t, "/opt/hoss-ctl"), "present")

    def test_dest_probe_failed_or_incomplete_listing_is_error_without_raw_output(self):
        import os
        t = self.tree()
        os.makedirs(t + "/opt")
        b = t + "-bin"
        os.makedirs(b)
        self.addCleanup(__import__("shutil").rmtree, b, True)
        path = b + os.pathsep + os.environ["PATH"]
        def shim(body):
            with open(b + "/ls", "w") as script:
                script.write("#!/bin/sh\n" + body + "\n")
            os.chmod(b + "/ls", 0o755)
        shim('echo "SECRET-MARKER ."; echo SECRET-MARKER-2 >&2; exit 2')       # utility failure after partial output
        self.assertEqual(self.probe(t, "/opt/hoss-ctl", path), "error")
        shim('printf "hoss-ctl\\n"; exit 0')                                   # success but dot entries missing: inconsistent
        self.assertEqual(self.probe(t, "/opt/hoss-ctl", path), "error")
        shim('printf ".\\n..\\n"; exit 0')                                     # claims absent but the leaf really exists
        os.makedirs(t + "/opt/hoss-ctl")
        self.assertEqual(self.probe(t, "/opt/hoss-ctl", path), "error")
        shim('printf ".\\n..\\nhoss-ctl\\n"; exit 0')                          # claims present but it does not exist
        os.rmdir(t + "/opt/hoss-ctl")
        self.assertEqual(self.probe(t, "/opt/hoss-ctl", path), "error")

    def test_dest_probe_uses_no_pipeline_and_full_script_shape(self):
        s = NODE_DEST_FN
        self.assertNotIn("|", s.replace("||", ""))                             # no pipeline can mask a failing listing
        self.assertIn("-r \"$dir\"", s)
        self.assertIn("-x \"$dir\"", s)
        self.assertEqual(NODE_PREFLIGHT_SCRIPT.count("dest_state \"\" "), 1)
        self.assertEqual(NODE_PREFLIGHT_SCRIPT.count("DEST $d $s"), 1)

    def test_bootstrap_calls_preflight_once_after_k3s_run_and_before_any_slot(self):
        import ast
        import inspect
        import textwrap
        tree = ast.parse(textwrap.dedent(inspect.getsource(TopologyRuntime._bootstrap)))
        calls = [(n.lineno, n) for n in ast.walk(tree) if isinstance(n, ast.Call)]

        def name(n):
            f = n.func
            return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
        pre = [(l, n) for l, n in calls if name(n) == "node_suitability_preflight"]
        self.assertEqual(len(pre), 1)
        self.assertEqual(len(pre[0][1].args), 2)
        self.assertEqual(pre[0][1].keywords, [])                               # no runner override / retry parameters in the real call
        runs = [l for l, n in calls if name(n) == "docker_run" and any(isinstance(a, ast.Attribute) and a.attr == "k3s" for a in n.args)]
        slots = [l for l, n in calls if name(n) == "_mount_slot"]
        self.assertEqual(len(runs), 1)
        self.assertTrue(slots)
        self.assertLess(runs[0], pre[0][0])
        self.assertLess(pre[0][0], min(slots))
        # the full ID comes from the docker_run result, not a shortened/recorded ID
        src = inspect.getsource(TopologyRuntime._bootstrap)
        self.assertIn("k3s_run.stdout.decode().strip()", src)
        self.assertEqual(src.count("--privileged"), 1)


Fake_CID = ControllerToolsetWiring.Fake.CID


class TopologyFixtureWiring(unittest.TestCase):
    @staticmethod
    def _rs(**k):
        d = {"epoch_new": False, "rot": True, "proof": False, "proof_after": False, "ckpt": False, "ckpt_after": False,
             "ckpt_fields": None, "private_dir": False}
        d.update(k)
        if d["ckpt"] and d["ckpt_fields"] is None:
            d["ckpt_fields"] = {"name": "dave", "uid": "20003", "from_epoch": "1"}
        return d

    def _good_rotation(self):
        s = self._rs
        P = dict(private_dir=True, proof=True, proof_after=True)
        C = dict(ckpt=True, ckpt_after=True)
        return [s(), s(), s(**P), s(**P, **C), s(private_dir=True, **C), s(private_dir=True, epoch_new=True, **C),
                s(rot=False, epoch_new=True)]

    # ---- home placement observation (inert: no docker, no cluster) ----
    GOOD_NODE = ("5:1\n", "20:100\n", "20:200\n")          # parent, slot root, slot .tmp
    GOOD_BE = ("30:2\n", "20:100\n", "20:200\n", "20:200\n")   # backend root, /home/op, /home/op/.tmp, /tmp

    def _place(self, node=None, be=None, nrc=0, brc=0):
        node = node or self.GOOD_NODE
        be = be or self.GOOD_BE
        calls = []

        def rn():
            calls.append("node")
            return nrc, "".join(node).encode()

        def rb():
            calls.append("backend")
            return brc, "".join(be).encode()
        return observe_home_placement(rn, rb), calls

    def test_placement_accepts_exact_slot_once_node_then_backend(self):
        v, calls = self._place()
        self.assertTrue(v and all(x is True for x in v.values()))
        self.assertEqual(calls, ["node", "backend"])

    def test_placement_rejects_same_device_wrong_inode_at_each_mapping(self):
        for label, be in (("home", ("30:2\n", "20:101\n", "20:200\n", "20:200\n")),
                          ("home_tmp", ("30:2\n", "20:100\n", "20:201\n", "20:200\n")),
                          ("tmp", ("30:2\n", "20:100\n", "20:200\n", "20:201\n")),
                          ("tmp_is_home_root", ("30:2\n", "20:100\n", "20:200\n", "20:100\n"))):
            with self.subTest(label):
                with self.assertRaises(AssertionError):
                    self._place(be=be)

    def test_placement_rejects_wrong_device_each_mapping(self):
        for be in (("30:2\n", "21:100\n", "20:200\n", "20:200\n"), ("30:2\n", "20:100\n", "21:200\n", "20:200\n"),
                   ("30:2\n", "20:100\n", "20:200\n", "21:200\n")):
            with self.assertRaises(AssertionError):
                self._place(be=be)

    def test_placement_rejects_shared_device_and_non_distinct_tmp(self):
        with self.assertRaises(AssertionError):
            self._place(node=("20:1\n", "20:100\n", "20:200\n"))                  # slot on the node parent's device
        with self.assertRaises(AssertionError):
            self._place(be=("20:2\n", "20:100\n", "20:200\n", "20:200\n"))         # slot on the backend root's device
        with self.assertRaises(AssertionError):
            self._place(node=("5:1\n", "20:100\n", "20:100\n"), be=("30:2\n", "20:100\n", "20:100\n", "20:100\n"))   # .tmp == slot root
        with self.assertRaises(AssertionError):
            self._place(node=("5:1\n", "20:100\n", "21:200\n"))                   # .tmp on a different device than the slot

    def test_placement_rejects_failed_missing_malformed_and_ambiguous_samples(self):
        with self.assertRaises(AssertionError):
            self._place(nrc=1)
        with self.assertRaises(AssertionError):
            self._place(brc=1)
        for bad in ("", "20:\n", "x:y\n", "0:5\n", "20:0\n", "20:100:7\n", " 20:100\n", "20:100 \n", "-1:5\n"):
            with self.subTest(bad):
                with self.assertRaises(AssertionError):
                    self._place(be=("30:2\n", bad, "20:200\n", "20:200\n"))
        with self.assertRaises(AssertionError):
            self._place(be=self.GOOD_BE + ("20:200\n",))                           # extra sample
        with self.assertRaises(AssertionError):
            self._place(node=self.GOOD_NODE[:2])                                   # missing sample

    def test_placement_backend_not_observed_after_node_failure(self):
        calls = []
        with self.assertRaises(AssertionError):
            observe_home_placement(lambda: (calls.append("node"), (1, b""))[1], lambda: (calls.append("backend"), (0, b""))[1])
        self.assertEqual(calls, ["node"])

    def test_placement_commands_are_read_only_exact_paths(self):
        a = home_node_argv("k3s-x", "alice", 20001)
        self.assertEqual(a[:4], ("docker", "exec", "k3s-x", "stat"))
        self.assertEqual(a[-3:], (SLOT_ROOT, f"{SLOT_ROOT}/alice.20001", f"{SLOT_ROOT}/alice.20001/.tmp"))
        b = home_backend_argv("hjb-alice-20001")
        self.assertEqual(b[-7:], ("stat", "-c", HOME_STAT_FMT, "/", "/home/op", "/home/op/.tmp", "/tmp"))
        self.assertEqual(b[:5], ("exec", "-n", "hoss-backend", "hjb-alice-20001", "--"))
        for argv in (a, b):
            joined = " ".join(argv)
            for banned in ("mkdir", "mount", "chmod", "chown", "touch", "rm ", ">", "sh -"):
                self.assertNotIn(banned, joined)

    def test_placement_wired_before_each_login_in_06b_and_06c(self):
        import inspect
        b = inspect.getsource(TopologyRuntime.test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete)
        calls = [i for i in range(len(b)) if b.startswith("self.check_home_placement(n, uid)", i)]
        logins = [i for i in range(len(b)) if b.startswith('poll_ssh(lambda: self.ssh(n, "true")', i)]
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(logins), 2)
        self.assertLess(calls[0], logins[0])
        self.assertLess(b.index('self.topo("rotate"'), calls[1])
        self.assertLess(calls[1], logins[1])
        self.assertGreater(calls[1], logins[0])
        c = inspect.getsource(TopologyRuntime.test_06c_seed_lifecycle_and_replay_real_cluster)
        self.assertEqual(c.count("self.check_home_placement(n, uid)"), 1)
        self.assertLess(c.index("self.check_home_placement(n, uid)"), c.index('poll_ssh(lambda: self.ssh(n, "true")'))
        m = inspect.getsource(TopologyRuntime.check_home_placement)
        self.assertLess(m.index("seed_pod_ready"), m.index("observe_home_placement"))
        for banned in ("retry", "poll_ssh", "_mount_slot", "docker\", \"run"):
            self.assertNotIn(banned, m)

    def test_rotation_judge_accepts_correct_order(self):
        v = judge_rotation_observations(self._good_rotation(), "dave", 20003, 1)
        self.assertEqual(v["checkpoint_observed"], True)
        self.assertTrue(v["new_epoch_committed_after_checkpoint"] and v["intent_retired_after_checkpoint"] and v["proof_gone_only_after_checkpoint"])
        self.assertTrue(set(v) <= {"proof_observed_before_checkpoint", "checkpoint_observed", "proof_gone_only_after_checkpoint",
                                   "new_epoch_committed_after_checkpoint", "intent_retired_after_checkpoint", "samples"})

    def test_rotation_judge_legitimate_startup_record_before_private_directory(self):
        # R0: the record is durable before the private directory exists; any number of polls may see only the record (finding 5036084901)
        for n in (1, 2, 5):
            good = self._good_rotation()
            good[0:2] = [self._rs() for _ in range(n)]
            judge_rotation_observations(good, "dave", 20003, 1)

    def test_rotation_judge_requires_causal_witnesses_and_separates_ambiguity_from_violation(self):
        s = self._rs
        P = dict(private_dir=True, proof=True, proof_after=True)
        C = dict(ckpt=True, ckpt_after=True)
        tail = s(rot=False, epoch_new=True)
        # finding 5036084894: epoch commit + proof removal + checkpoint all first observed together => order unprovable => INCONCLUSIVE
        interleave = [s(**P), s(private_dir=True, epoch_new=True, **C), tail]
        with self.assertRaisesRegex(AssertionError, "^inconclusive"):
            judge_rotation_observations(interleave, "dave", 20003, 1)
        # checkpoint first seen only at a LATER read of the same sample (ckpt_after) still proves nothing about order
        late = [s(**P), s(private_dir=True, epoch_new=True, ckpt_after=True), tail]
        with self.assertRaisesRegex(AssertionError, "^inconclusive"):
            judge_rotation_observations(late, "dave", 20003, 1)
        # checkpoint provably absent when the changes were observed => definite VIOLATION
        for label, samples in {
            "proof gone, no checkpoint": [s(**P), s(private_dir=True), s(private_dir=True, epoch_new=True), tail],
            "epoch with no checkpoint": [s(private_dir=True), s(private_dir=True, epoch_new=True), tail],
            "dir retired, no checkpoint": [s(private_dir=True), s(private_dir=False)],
            "epoch with proof still present": [s(**P, **C), s(private_dir=True, epoch_new=True, proof_after=True, **C), tail],
            "wrong checkpoint": [s(**P), s(private_dir=True, ckpt=True, ckpt_after=True,
                                           ckpt_fields={"name": "dave", "uid": "1", "from_epoch": "1"}), tail],
        }.items():
            with self.subTest(label):
                with self.assertRaisesRegex(AssertionError, "^violation"):
                    judge_rotation_observations(samples, "dave", 20003, 1)
        # missing evidence is inconclusive, never a pass
        for label, samples in {
            "never checkpoint": [s(**P), s(**P)],
            "never record": [s(rot=False, **P, **C), s(rot=False, private_dir=True, epoch_new=True, **C), s(rot=False, epoch_new=True)],
            "never epoch": [s(**P, **C), s(private_dir=True, **C), s(rot=False)],
        }.items():
            with self.subTest(label):
                with self.assertRaisesRegex(AssertionError, "^inconclusive"):
                    judge_rotation_observations(samples, "dave", 20003, 1)
        with self.assertRaises(AssertionError):
            judge_rotation_observations(self._good_rotation()[:-1], "dave", 20003, 1)     # not retired
        with self.assertRaises(AssertionError):
            judge_rotation_observations([], "dave", 20003, 1)

    def test_rotation_judge_requires_proof_removal_witness_before_epoch_commit(self):
        s = self._rs
        P = dict(private_dir=True, proof=True, proof_after=True)
        C = dict(ckpt=True, ckpt_after=True)
        tail = s(rot=False, epoch_new=True)
        # finding 5036483299: checkpoint+proof+old epoch, then checkpoint+NO proof+NEW epoch. Removal and commit were first seen together
        # (removal in (prev.read4, cur.read2), commit in (prev.read3, cur.read3)), so the commit may have come first => INCONCLUSIVE.
        ambiguous = [s(), s(**P, **C), s(private_dir=True, epoch_new=True, **C), tail]
        with self.assertRaisesRegex(AssertionError, "^inconclusive.*removal-before-commit"):
            judge_rotation_observations(ambiguous, "dave", 20003, 1)
        # valid witnessed trace: an intermediate sample read the proof absent while the epoch was still old
        witnessed = [s(), s(**P, **C), s(private_dir=True, **C), s(private_dir=True, epoch_new=True, **C), tail]
        v = judge_rotation_observations(witnessed, "dave", 20003, 1)
        self.assertTrue(v["new_epoch_committed_after_checkpoint"] and v["proof_gone_only_after_checkpoint"])
        # definite ordering violations: proof still present at/after the commit
        with self.assertRaisesRegex(AssertionError, "^violation"):
            judge_rotation_observations([s(), s(**P, **C), s(private_dir=True, epoch_new=True, proof=True, proof_after=True, **C), tail],
                                        "dave", 20003, 1)
        later_proof = [s(), s(**P, **C), s(private_dir=True, **C), s(private_dir=True, epoch_new=True, **C),
                       s(private_dir=True, epoch_new=True, proof=True, proof_after=True, **C), tail]
        with self.assertRaisesRegex(AssertionError, "^violation"):
            judge_rotation_observations(later_proof, "dave", 20003, 1)

    def test_rotation_sample_reads_only_nonsecret_state_in_causal_order(self):
        import inspect
        src = inspect.getsource(rotation_sample)
        self.assertNotIn("open(os.path.join(d", inspect.getsource(_proof_exists))
        self.assertNotIn("open(", inspect.getsource(_proof_exists))
        self.assertNotIn("read()", inspect.getsource(_proof_exists))
        for banned in ('"relay"', '"hostkey"', '"token"', "old-epoch.token"):
            self.assertNotIn(banned, src)
        # Order of EXECUTABLE top-level statements (AST), so docstrings/comments can never satisfy or confuse the check.
        import ast
        import textwrap
        fn = ast.parse(textwrap.dedent(src)).body[0]
        stmts = [ast.unparse(s) for s in fn.body[1:] if not isinstance(s, (ast.FunctionDef, ast.Return))]   # [0] is the docstring
        marks = ("ck = _read_ckpt(d0)", "proof = _proof_exists(d0)", "cred.state", "proof_after = _proof_exists(",
                 ".rot", "private_dir = bool(d1)", "ck_after = _read_ckpt(d1)")
        order = []
        for m in marks:
            hits = [i for i, t in enumerate(stmts) if m in t]
            self.assertEqual(len(hits), 1, (m, hits))
            order.append(hits[0])
        self.assertEqual(order, sorted(order))
        self.assertEqual(len(set(order)), len(order), order)

    def test_watcher_thread_inherits_blocked_interrupt_signals_and_caller_mask_is_restored(self):
        import threading
        got = {}
        sigs = {signal.SIGALRM, signal.SIGTERM, signal.SIGINT}

        def probe():
            got["mask"] = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        t = threading.Thread(target=probe, daemon=True)
        try:
            start_thread_signals_blocked(t)
        finally:
            t.join(10)
        self.assertTrue(sigs <= set(got["mask"]), got)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []), before)

    def test_interrupt_during_registration_with_active_watcher_is_deferred_and_child_stopped(self):
        # finding 5036084911: same creation-vs-registration interruption as the OwnedRuns regression, but with the rotation watcher thread
        # ACTIVE. The interrupt may only be delivered to the main thread, after registration, so the helper is still stopped and reaped.
        import tempfile
        import threading
        from unittest import mock
        runs, made, base = OwnedRuns(), [], threading.active_count()
        real = subprocess.Popen

        def popen_then_interrupt(*a, **kw):
            p = real(*a, **kw)
            made.append(p)
            os.kill(os.getpid(), signal.SIGALRM)
            return p
        try:
            with tempfile.TemporaryDirectory() as d:
                argv = ["sh", "-c", "exec sleep 300"]
                calls, patch = self._kill_recorder()
                with patch, self._Alarm(0), mock.patch.object(subprocess, "Popen", popen_then_interrupt):
                    with self.assertRaises(_Deadline):
                        with RotationWatcher(d, "dave", 2) as w:
                            self.assertTrue(w._t.is_alive())
                            runs.run(argv, {"PATH": os.environ["PATH"]}, 900)
            self.assertEqual(len(made), 1)
            self.assertIsNotNone(made[0].returncode, "child was not reaped")
            self.assertEqual(runs.active(), [])
            self.assertTrue(calls and all(c[2] for c in calls), calls)
            self.assertFalse(w._t.is_alive())
            self.assertEqual(threading.active_count(), base)
        finally:
            runs.terminate_all()
            for p in made:
                if p.poll() is None:
                    p.kill()
                    p.wait(5)

    def test_query_failure_is_never_empty_or_absent(self):
        self.assertEqual(query_names(0, b""), [])
        self.assertEqual(query_names(0, b"secret/a\nsecret/b\n"), ["secret/a", "secret/b"])
        with self.assertRaises(QueryFailed):
            query_names(1, b"")
        with self.assertRaises(QueryFailed):
            judge_withdrawn((1, b""), (0, b""), (0, b""))
        with self.assertRaises(QueryFailed):
            judge_withdrawn((0, b"0"), (1, b""), (0, b""))
        with self.assertRaises(QueryFailed):
            judge_withdrawn((0, b"0"), (0, b""), (1, b""))

    def test_judge_withdrawn_requires_zero_replicas_no_pods_no_bundle(self):
        self.assertEqual(judge_withdrawn((0, b"0"), (0, b""), (0, b"")), {"front_replicas_zero": True, "front_pods": 0, "bundles_published": 0})
        for bad in (((0, b"1"), (0, b""), (0, b"")), ((0, b""), (0, b""), (0, b"")),
                    ((0, b"0"), (0, b"pod/x"), (0, b"")), ((0, b"0"), (0, b""), (0, b"secret/front-bundle"))):
            with self.assertRaises(AssertionError):
                judge_withdrawn(*bad)

    def _pod(self, ready=False, cond="False", state=None, last=None, rc=2, cid="containerd://" + "ab" * 8):
        c = {"ready": ready, "restartCount": rc, "containerID": cid, "state": state or {"waiting": {"reason": "CrashLoopBackOff"}}}
        if last is not None:
            c["lastState"] = last
        return {"metadata": {"uid": "u-1"}, "status": {"containerStatuses": [c], "conditions": [{"type": "Ready", "status": cond}]}}

    def test_judge_never_ready_accepts_only_entry_validation_rejection(self):
        t = {"terminated": {"exitCode": 65}}
        v = judge_never_ready(self._pod(last=t))
        self.assertEqual((v["ready"], v["pod_ready"], v["exit_codes"], v["container_id"], v["restart_count"]), (False, False, [65], "abababababab", 2))
        self.assertEqual(sorted(v), ["category", "container_id", "exit_codes", "pod_ready", "pod_uid", "ready", "restart_count"])
        judge_never_ready(self._pod(state=t))                                   # also valid when only the current state is terminated
        for label, pod in (("ready", self._pod(ready=True, cond="True", last=t)),
                           ("cond-true", self._pod(cond="True", last=t)),
                           ("no-termination", self._pod()),
                           ("running-unready", self._pod(state={"running": {}})),
                           ("other-exit", self._pod(last={"terminated": {"exitCode": 1}})),
                           ("mixed-exit", self._pod(state={"terminated": {"exitCode": 65}}, last={"terminated": {"exitCode": 137}})),
                           ("malformed-exit", self._pod(last={"terminated": {"exitCode": "65"}})),
                           ("no-status", {"metadata": {"uid": "u"}, "status": {}}),
                           ("two-containers", {"metadata": {"uid": "u"}, "status": {"containerStatuses": [{}, {}]}})):
            with self.subTest(label), self.assertRaises(AssertionError):
                judge_never_ready(pod)

    def test_invalid_credential_case_wiring_order_and_evidence_hygiene(self):
        import inspect
        body = inspect.getsource(TopologyRuntime.test_07_invalid_credential_never_ready_nothing_published)
        order = [body.index(x) for x in ("_mount_slot(", 'self.topo("add"', "judge_never_ready(", "judge_withdrawn(", 'self.ssh("carol"')]
        self.assertEqual(order, sorted(order))
        self.assertIn('self.ev["invalid_credential"]', body)
        self.assertIn("invalid_credential", EVIDENCE_KEYS)
        self.assertNotEqual(INVALID_IDENTITY[1], IDENTITIES[1][1])             # never the retired uid
        self.assertNotIn(INVALID_IDENTITY[0], [n for n, _ in IDENTITIES])
        for banned in ("docker logs", "logs\"", "capture_output", "r.stderr[", "kubeconfig", "ps -e", "/proc/["):
            self.assertNotIn(banned, body, banned)
        self.assertLess(RUNTIME_TESTS.index("test_06_remove_replaces_all_pods_and_retires_uid"),
                        RUNTIME_TESTS.index("test_07_invalid_credential_never_ready_nothing_published"))
        # the token must really fail the backend charset rule yet pass the producer's non-empty check
        self.assertIsNone(re.fullmatch(rb"[A-Za-z0-9._~+/=-]+", INVALID_TOKEN.strip()))
        self.assertTrue(len(INVALID_TOKEN.strip()) >= 20 and INVALID_TOKEN.strip())

    def test_mount_slot_refuses_non_fixture_pairs_before_any_effect(self):
        """Inert: sh is replaced, so no docker/mount can run. Producer, seed and any wrong pair are refused before the command."""
        import unittest.mock as um
        calls = []
        class R:
            returncode = 0
        with um.patch(__name__ + ".sh", lambda *a, **k: calls.append(a) or R()), um.patch.object(TopologyRuntime, "k3s", "k3s-inert", create=True):
            for pair in ((PRODUCER_NAME, 20003), (SEED_NAME, 20004), ("alice", 20002), ("bob", 20001), ("alice", 29999),
                         (INVALID_IDENTITY[0], 20001), ("alice", INVALID_IDENTITY[1])):
                with self.subTest(pair=pair), self.assertRaises(AssertionError):
                    TopologyRuntime._mount_slot(*pair)
            self.assertEqual(calls, [], "a refused pair reached the mount command")
            for pair in tuple(IDENTITIES) + (INVALID_IDENTITY,):          # allowed pairs are unchanged: still reach the same one command
                n0 = len(calls)
                TopologyRuntime._mount_slot(*pair)
                self.assertEqual(len(calls) - n0, 1, pair)
                joined = " ".join(map(str, calls[-1]))
                self.assertIn(f"{SLOT_ROOT}/{pair[0]}.{pair[1]}", joined)
                self.assertIn("/.tmp", joined)

    def test_producer_and_seed_cases_never_premount_homes(self):
        import inspect
        for fn in (TopologyRuntime.test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete,
                   TopologyRuntime.test_06c_seed_lifecycle_and_replay_real_cluster):
            code = "\n".join(l for l in inspect.getsource(fn).splitlines() if not l.lstrip().startswith(("#", '"""')))
            self.assertNotIn("_mount_slot", code, fn.__name__)
            self.assertNotIn("mount -t tmpfs", code, fn.__name__)
        # fixture-seam callers remain: bootstrap pairs and the invalid credential case
        self.assertIn("_mount_slot(n, u)", inspect.getsource(TopologyRuntime._bootstrap))
        self.assertIn("_mount_slot(n, u)", inspect.getsource(TopologyRuntime.test_07_invalid_credential_never_ready_nothing_published))
        self.assertNotIn("mounted by the test", inspect.getsource(TopologyRuntime.test_06c_seed_lifecycle_and_replay_real_cluster))

    def test_ssh_failure_classifier_is_allowlisted_and_never_echoes_stderr(self):
        secret = "SECRET-TOKEN-ABC"
        cases = ((0, "", "ok"), (124, "", "client_timeout"),
                 (255, "ssh: connect to host 1.2.3.4 port 22: Connection refused " + secret, "connection_refused"),
                 (255, "Permission denied (publickey)." + secret, "auth_denied"),
                 (255, "Host key verification failed.", "host_key_mismatch"),
                 (255, "ssh: connect to host x port 22: No route to host", "no_route"),
                 (255, "Connection timed out during banner exchange", "connect_timeout"),
                 (255, "kex_exchange_identification: read: Connection reset by peer", "closed_or_reset"),
                 (1, "something " + secret, "other"), (255, None, "other"))
        for rc, err, want in cases:
            got = classify_ssh_failure(rc, err)
            self.assertEqual(got, want, (rc, err))
            self.assertIn(got, SSH_FAIL_CATEGORIES)
            self.assertNotIn("SECRET", got)

    def test_poll_ssh_reports_attempts_rc_category_and_survives_timeouts(self):
        t = [0.0]
        seq = iter([(255, "", "Connection refused"), subprocess.TimeoutExpired("ssh", 1), (255, "", "Permission denied (publickey)")] * 50)
        def attempt():
            v = next(seq)
            if isinstance(v, Exception):
                raise v
            return v
        def sleep(s): t[0] += s
        ok, n, rc, cat = poll_ssh(attempt, 30, 5, sleep=sleep, clock=lambda: t[0])
        self.assertEqual((ok, n), (False, 6))
        self.assertEqual((rc, cat), (255, "auth_denied"))
        t[0] = 0.0
        seq2 = iter([(255, "", "Connection refused"), (0, "", "")])
        ok, n, rc, cat = poll_ssh(lambda: next(seq2), 30, 5, sleep=sleep, clock=lambda: t[0])
        self.assertEqual((ok, n, rc, cat), (True, 2, 0, "ok"))

    def test_front_ssh_wait_wiring_keeps_timeout_failure_and_evidence_key(self):
        import inspect
        body = inspect.getsource(TopologyRuntime.test_03_enable_front_and_route_ssh_to_distinct_backends)
        self.assertIn("poll_ssh(", body)
        self.assertIn("raise AssertionError(f\"timeout 180s: operator SSH through the front", body)
        self.assertIn("front_ssh_wait", EVIDENCE_KEYS)
        self.assertNotIn("stderr", body.split("poll_ssh(")[1].split("ident =")[0])

    def test_pod_flag_normalizes_omitted_false_and_rejects_true(self):
        for k in HOST_NS_FLAGS:
            self.assertIs(pod_flag({}, k), False)
            self.assertIs(pod_flag({k: False}, k), False)
            self.assertIs(pod_flag({k: True}, k), True)       # the caller's assertIs(..., False) then fails
            with self.assertRaises(AssertionError):
                pod_flag({k: "false"}, k)
        with self.assertRaises(AssertionError):
            self.assertIs(pod_flag({"hostPID": True}, "hostPID"), False)

    def test_parse_pidns_accepts_one_wellformed_line_only(self):
        self.assertEqual(parse_pidns("pid:[4026532001]\n"), "4026532001")
        for bad in ("", "pid:[]", "net:[4026532001]", "pid:[1]\npid:[2]", "pid:[12a]", "x pid:[1]"):
            with self.assertRaises(AssertionError):
                parse_pidns(bad)

    def test_pidns_boundary_requires_distinct_and_matching_assignment(self):
        be = {"hjb-alice-20001": "11", "hjb-bob-20002": "12"}
        obs = {"alice": ("hjb-alice-20001", "11"), "bob": ("hjb-bob-20002", "12")}
        out = check_pidns_boundary("10", be, "9", obs)
        self.assertTrue(out["distinct"])
        self.assertEqual(out["operators"]["bob"], {"backend": "hjb-bob-20002", "ns": "12"})
        with self.assertRaises(AssertionError):
            check_pidns_boundary("11", be, "9", obs)                       # front shares a backend namespace
        with self.assertRaises(AssertionError):
            check_pidns_boundary("10", {"a": "11", "b": "11"}, "9", {})    # backends share one namespace
        with self.assertRaises(AssertionError):
            check_pidns_boundary("10", be, "12", obs)                      # control collides
        with self.assertRaises(AssertionError):
            check_pidns_boundary("10", be, "9", {"alice": ("hjb-alice-20001", "12")})   # alice landed in bob's backend
        with self.assertRaises(AssertionError):
            check_pidns_boundary("10", be, "9", {"alice": ("missing", "11")})

    # ---- removal/replacement lifecycle helpers (Docker-free)
    @staticmethod
    def pod(uid, ids):
        return {"metadata": {"uid": uid}, "status": {"containerStatuses": [{"containerID": "containerd://" + i} for i in ids]}}

    def test_summarize_pods_allowlists_ids_and_refuses_malformed(self):
        s = summarize_pods({"p": self.pod("u1", ["b" * 64, "a" * 64])})
        self.assertEqual(s, {"p": {"uid": "u1", "containers": ["a" * 12, "b" * 12]}})
        for bad in ("", "nonsense", "containerd://XYZ", "containerd://abc"):
            with self.assertRaises(AssertionError):
                summarize_pods({"p": {"metadata": {"uid": "u"}, "status": {"containerStatuses": [{"containerID": bad}]}}})
        self.assertEqual(summarize_pods({"p": {"metadata": {"uid": "u"}}}), {"p": {"uid": "u", "containers": []}})

    def lifecycle_fixture(self):
        c = lambda ch: [ch * 12]
        old_f = {"f-old": {"uid": "uf0", "containers": c("1")}}
        old_b = {"hjb-alice-20001": {"uid": "ua0", "containers": c("2")}, "hjb-bob-20002": {"uid": "ub0", "containers": c("3")}}
        new_f = {"f-new": {"uid": "uf1", "containers": c("4")}}
        new_b = {"hjb-alice-20001": {"uid": "ua1", "containers": c("5")}}
        return old_f, new_f, old_b, new_b

    def test_check_replacement_accepts_full_replacement_and_rejects_every_survivor(self):
        of, nf, ob, nb = self.lifecycle_fixture()
        out = check_replacement(of, nf, ob, nb, ["hjb-bob-20002"], ["hjb-alice-20001"])
        self.assertTrue(out["all_old_identities_gone"])
        rm, kp = ["hjb-bob-20002"], ["hjb-alice-20001"]
        bad = {
            "removed backend survives": (of, nf, ob, dict(nb, **{"hjb-bob-20002": {"uid": "ub1", "containers": ["6" * 12]}})),
            "kept backend same pod uid": (of, nf, ob, {"hjb-alice-20001": {"uid": "ua0", "containers": ["5" * 12]}}),
            "kept backend same container": (of, nf, ob, {"hjb-alice-20001": {"uid": "ua1", "containers": ["2" * 12]}}),
            "front same pod": (of, {"f-old": {"uid": "uf0", "containers": ["4" * 12]}}, ob, nb),
            "front same container": (of, {"f-new": {"uid": "uf1", "containers": ["1" * 12]}}, ob, nb),
            "two fronts": (of, dict(nf, x={"uid": "ux", "containers": ["7" * 12]}), ob, nb),
            "no front": (of, {}, ob, nb),
            "replacement without container ids": (of, nf, ob, {"hjb-alice-20001": {"uid": "ua1", "containers": []}}),
            "unexpected extra backend": (of, nf, ob, dict(nb, **{"hjb-carol-20003": {"uid": "uc", "containers": ["8" * 12]}})),
        }
        for label, (a, b, c, d) in bad.items():
            with self.subTest(label), self.assertRaises(AssertionError):
                check_replacement(a, b, c, d, rm, kp)
        with self.assertRaises(AssertionError):      # old inventory not matching the claimed identities
            check_replacement(of, nf, {"hjb-alice-20001": ob["hjb-alice-20001"]}, nb, rm, kp)
        with self.assertRaises(AssertionError):      # old inventory without container IDs cannot prove anything
            check_replacement(of, nf, {k: {"uid": v["uid"], "containers": []} for k, v in ob.items()}, nb, rm, kp)

    def test_session_argv_is_benign_bounded_and_strict(self):
        a = session_argv("/k", "/kh", "1.2.3.4", "alice")
        self.assertEqual(a[0], "ssh")
        self.assertIn("StrictHostKeyChecking=yes", a)
        self.assertIn("ServerAliveInterval=5", a)
        self.assertEqual(a[-1], f"echo SESSION-UP; exec sleep {SESSION_SECS}")
        self.assertLessEqual(SESSION_SECS, 600)

    def test_wait_session_end_is_bounded_and_reports_state(self):
        class P:
            def __init__(self, ends_at, t): self.ends_at, self.t = ends_at, t
            def poll(self): return 0 if self.t[0] >= self.ends_at else None
        t = [0.0]
        sleep = lambda s: t.__setitem__(0, t[0] + s)
        self.assertEqual(wait_session_end(P(3, t), 10, sleep=sleep, clock=lambda: t[0]), (True, 3.0))
        t[0] = 0.0
        ended, secs = wait_session_end(P(10 ** 6, t), 5, sleep=sleep, clock=lambda: t[0])
        self.assertFalse(ended)
        self.assertLessEqual(secs, 6)

    def test_session_end_judgement_rejects_natural_expiry_and_pre_removal_end(self):
        S = SESSION_SECS
        self.assertTrue(judge_session_end("b", 0, 100, (130, 255))[0])
        self.assertFalse(judge_session_end("b", 0, 100, None)[0])                       # survived
        self.assertFalse(judge_session_end("b", 0, 100, (130, 0))[0])                   # successful exit = natural expiry
        self.assertFalse(judge_session_end("b", 0, 100, (S + 1, 255))[0])               # at/after expiry window
        self.assertFalse(judge_session_end("b", 0, 100, (S - SESSION_EXPIRY_MARGIN, 255))[0])
        self.assertFalse(judge_session_end("b", 0, 100, (90, 255))[0])                  # ended before removal began

    def test_observe_removal_requires_active_sessions_and_records_end_times(self):
        class P:
            def __init__(self, after=None): self.t0, self.after = time.monotonic(), after
            def poll(self):
                return self.after[1] if self.after and time.monotonic() - self.t0 >= self.after[0] else None
        with self.assertRaises(AssertionError):                                          # already ended before removal
            observe_removal({"a": P((0, 0))}, lambda start: "x", 1)
        r, t, ended = observe_removal({"a": P((0.3, 255)), "b": P()}, lambda start: (start(), time.sleep(0.8), "done")[2], 1)
        self.assertEqual(r, "done")
        self.assertEqual(set(ended), {"a"})            # b never ended: absent, judged as survived
        self.assertEqual(ended["a"][1], 255)
        self.assertGreaterEqual(ended["a"][0], t)
        self.assertLess(ended["a"][0] - t, 0.75)       # captured concurrently while the helper was still running

    def test_observe_removal_waits_for_completion_propagates_and_joins_observer(self):
        import threading
        before = threading.active_count()

        class P:
            def __init__(self, ev=None): self.ev = ev
            def poll(self): return 255 if self.ev is not None and self.ev.is_set() else None
        ea, eb = threading.Event(), threading.Event()

        def slow(start):
            start(); ea.set(); eb.set()
            time.sleep(1.0)
            return "finished"
        r, t, ended = observe_removal({"a": P(ea), "b": P(eb)}, slow, 0.2)
        self.assertEqual((r, set(ended)), ("finished", {"a", "b"}))
        self.assertEqual(threading.active_count(), before, "observer thread not joined")

        def boom(start):
            start()
            raise RuntimeError("remove blew up")
        with self.assertRaises(RuntimeError):
            observe_removal({"a": P()}, boom, 0.2)
        self.assertEqual(threading.active_count(), before)
        r, t, ended = observe_removal({"a": P(), "b": P(threading.Event())}, lambda start: "ok", 0.3)
        self.assertEqual((r, set(ended)), ("ok", set()))

    # ---- OwnedRuns ownership lifecycle (Docker-free; benign sleeps in the fixture's own session; no pid probing of foreign processes) -----
    @staticmethod
    def _gone(pid, secs=5):
        """True once pid is neither running nor an unreaped zombie of ours (a grandchild may linger as a zombie until its reaper runs)."""
        end = time.monotonic() + secs
        while time.monotonic() < end:
            try:
                st = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
            except (OSError, IndexError):
                return True
            if st == "Z":
                return True
            time.sleep(0.05)
        return False

    @staticmethod
    def _wait_file(path, secs=10):
        end = time.monotonic() + secs
        while time.monotonic() < end and not os.path.exists(path):
            time.sleep(0.02)
        return os.path.exists(path)

    class _Alarm:
        """Real SIGALRM whose handler raises _Deadline in the main thread, exactly like the fixture's outer deadline."""
        def __init__(self, after): self.after = after
        def __enter__(self):
            self.old = signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(_Deadline("outer deadline")))
            if self.after:
                signal.setitimer(signal.ITIMER_REAL, self.after)
            return self
        def __exit__(self, *a):
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self.old)

    def _kill_recorder(self):
        """Patches os.killpg; records for every call whether the leader was still unreaped at that moment (no post-reap signalling)."""
        from unittest import mock
        calls, real = [], os.killpg

        def rec(pgid, sig):
            try:
                os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                calls.append((pgid, sig, True))
            except ChildProcessError:
                calls.append((pgid, sig, False))
            return real(pgid, sig)
        return calls, mock.patch.object(os, "killpg", rec)

    def test_outer_interrupt_during_running_command_stops_and_reaps_before_unwinding(self):
        import tempfile
        import threading
        runs, before = OwnedRuns(), threading.active_count()
        with tempfile.TemporaryDirectory() as d:
            pidf, kid = os.path.join(d, "pid"), os.path.join(d, "kid")
            argv = ["sh", "-c", f"echo $$ > {pidf}; sleep 300 & echo $! > {kid}; wait"]
            calls, patch = self._kill_recorder()
            t0 = time.monotonic()
            with patch, self._Alarm(1.0):
                with self.assertRaises(_Deadline):
                    observe_removal({"a": type("P", (), {"poll": lambda s: None})()},
                                    lambda start: runs.run(argv, {"PATH": os.environ["PATH"]}, 900, on_started=start), 1)
            self.assertLess(time.monotonic() - t0, 30)
            # at the moment the exception reaches the caller (where tearDownClass/_cleanup would start):
            self.assertEqual(runs.active(), [])
            self.assertEqual(threading.active_count(), before)
            self.assertTrue(self._gone(int(open(pidf).read())))
            self.assertTrue(self._gone(int(open(kid).read())), "group member survived")
            self.assertTrue(calls and all(c[2] for c in calls), f"a signal was sent after the leader was reaped: {calls}")
            self.assertTrue(runs.terminate_all())             # repeated cleanup: idempotent, no further signals
            self.assertTrue(runs.terminate_all())
            self.assertEqual(len(calls), len([c for c in calls]))

    def test_signal_between_creation_and_registration_is_deferred_and_child_is_stopped(self):
        # the interrupt is raised exactly while Popen has returned but the child is not yet registered: signals are blocked there, the
        # exception is delivered afterwards inside the owning try, so the already-created child is still stopped and reaped.
        import tempfile
        from unittest import mock
        runs, made = OwnedRuns(), []
        real = subprocess.Popen

        def popen_then_interrupt(*a, **kw):
            p = real(*a, **kw)
            made.append(p)
            os.kill(os.getpid(), signal.SIGALRM)          # pending (blocked) until the owner is in place
            return p
        with tempfile.TemporaryDirectory() as d:
            argv = ["sh", "-c", f"echo $$ > {d}/pid; exec sleep 300"]
            calls, patch = self._kill_recorder()
            with patch, self._Alarm(0), mock.patch.object(subprocess, "Popen", popen_then_interrupt):
                with self.assertRaises(_Deadline):
                    runs.run(argv, {"PATH": os.environ["PATH"]}, 900)
        self.assertEqual(len(made), 1)
        self.assertIsNotNone(made[0].returncode, "child was not reaped")
        self.assertEqual(runs.active(), [])
        self.assertTrue(calls and all(c[2] for c in calls), calls)

    def test_helper_timeout_and_exception_stop_the_group_and_propagate(self):
        import tempfile
        runs = OwnedRuns()
        with tempfile.TemporaryDirectory() as d:
            kid = os.path.join(d, "kid")
            argv = ["sh", "-c", f"sleep 300 & echo $! > {kid}; wait"]
            calls, patch = self._kill_recorder()
            with patch:
                with self.assertRaises(subprocess.TimeoutExpired):
                    runs.run(argv, {"PATH": os.environ["PATH"]}, 1)
                self.assertEqual(runs.active(), [])
                self.assertTrue(self._wait_file(kid) and self._gone(int(open(kid).read())))
                self.assertTrue(calls and all(c[2] for c in calls), calls)
                n = len(calls)
                self.assertTrue(runs.terminate_all())
                self.assertEqual(len(calls), n, "cleanup signalled after ownership was released")

        def boom(start):
            start()
            raise RuntimeError("helper failed")
        runs2 = OwnedRuns()
        with self.assertRaises(RuntimeError):
            observe_removal({"a": type("P", (), {"poll": lambda s: None})()}, boom, 0.2)
        self.assertEqual(runs2.active(), [])

    @unittest.skipUnless(shutil.which("timeout"), "GNU timeout required")
    def test_timeout_wrapped_helper_command_is_stopped_with_the_owned_group(self):
        # benign: `timeout` wraps a plain sleep, exactly like hoss-topology's kc(). Through the fixture shim the wrapped command stays in the
        # owned group, so both the helper-timeout path and the exception path stop it by positive group ownership (no pid scanning).
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            shim = write_timeout_shim(os.path.join(d, "shim"))
            self.assertIn("--foreground", open(os.path.join(shim, "timeout")).read())
            env = {"PATH": shim + os.pathsep + os.environ["PATH"]}
            kid = os.path.join(d, "kid")
            argv = ["sh", "-c", f"timeout -k 5 300 sh -c 'echo $$ > {kid}; exec sleep 300'"]
            calls, patch = self._kill_recorder()
            runs = OwnedRuns()
            with patch:
                with self.assertRaises(subprocess.TimeoutExpired):
                    runs.run(argv, env, 2)
                self.assertTrue(self._wait_file(kid))
                self.assertTrue(self._gone(int(open(kid).read())), "timeout-wrapped command survived helper shutdown")
                self.assertEqual(runs.active(), [])
                self.assertTrue(calls and all(c[2] for c in calls), calls)
                n = len(calls)
                self.assertTrue(runs.terminate_all())
                self.assertEqual(len(calls), n)
            # exception path (outer deadline)
            os.unlink(kid)
            calls2, patch2 = self._kill_recorder()
            with patch2, self._Alarm(2.0):
                with self.assertRaises(_Deadline):
                    OwnedRuns().run(argv, env, 900)
            self.assertTrue(self._wait_file(kid))
            self.assertTrue(self._gone(int(open(kid).read())))
            self.assertTrue(calls2 and all(c[2] for c in calls2), calls2)

    def test_normal_completion_and_closed_runner_start_nothing(self):
        import tempfile
        runs = OwnedRuns()
        calls, patch = self._kill_recorder()
        with patch:
            r = runs.run(["sh", "-c", "echo ok"], {"PATH": os.environ["PATH"]}, 30)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "ok"))
            self.assertEqual(runs.run(["sh", "-c", "exit 7"], {"PATH": os.environ["PATH"]}, 30).returncode, 7)
            self.assertEqual(runs.active(), [])
            self.assertTrue(runs.terminate_all())
            self.assertTrue(runs.terminate_all())            # repeated cleanup
        self.assertEqual(calls, [], "no process group may be signalled after normal reaping")
        with tempfile.TemporaryDirectory() as d:             # cancellation prevents new starts
            with self.assertRaises(RuntimeError):
                runs.run(["sh", "-c", f"touch {d}/started"], {"PATH": os.environ["PATH"]}, 30)
            self.assertFalse(os.path.exists(os.path.join(d, "started")))

    def test_marker_readback_output_parses_as_two_tokens(self):
        import inspect
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "m")
            subprocess.run(["sh", "-c", f"printf %s MARK > {f}"], check=True)    # no trailing newline, exactly as the test writes it
            out = subprocess.run(["sh", "-c", f"cat {f}; echo; echo uid=$(id -u)"], capture_output=True, text=True, check=True).stdout
            self.assertEqual(out.split(), ["MARK", f"uid={os.getuid()}"])
        src = inspect.getsource(TopologyRuntime.test_06_remove_replaces_all_pods_and_retires_uid)
        self.assertIn("cat /home/op/lifecycle.marker; echo; echo uid=", src)

    def test_kill_sessions_kills_and_tolerates_errors(self):
        calls = []
        class P:
            def poll(self): return None
            def kill(self): calls.append("kill")
            def wait(self, t): calls.append("wait")
        class Bad(P):
            def kill(self): raise OSError("x")
        kill_sessions([Bad(), P()])
        self.assertEqual(calls, ["kill", "wait"])

    def test_lifecycle_test_wiring_order_scope_and_evidence(self):
        import inspect
        body = inspect.getsource(TopologyRuntime.test_06_remove_replaces_all_pods_and_retires_uid)
        order = [body.index(x) for x in ("observe_removal(sess", 'self.topo("remove"', "check_replacement(", "poll_ssh(",
                                         "cat /home/op/lifecycle.marker; echo; echo uid", 'self.topo("add", "carol"')]
        self.assertEqual(order, sorted(order))
        self.assertIn("finally:", body)
        self.assertLess(body.index("finally:"), body.index("check_replacement("))
        self.assertIn('self.ev["lifecycle"]', body)
        self.assertIn("lifecycle", EVIDENCE_KEYS)
        for banned in ("docker\", \"exec", "kill -", "pkill", "/proc/[", "ps -e", "docker logs", "capture_output", "stderr=subprocess.PIPE"):
            self.assertNotIn(banned, body, banned)
        self.assertIn("test_06_remove_replaces_all_pods_and_retires_uid", RUNTIME_TESTS)
        self.assertLess(RUNTIME_TESTS.index("test_06_remove_replaces_all_pods_and_retires_uid"), RUNTIME_TESTS.index("test_99_all_runtime_checks_ran"))
        self.assertIn("kill_sessions(", inspect.getsource(TopologyRuntime._cleanup))
        self.assertIn("session_procs = []", inspect.getsource(TopologyRuntime.setUpClass))

    def test_source_mismatch_refused_before_any_mutation(self):
        import inspect
        ev = {}
        with self.assertRaises(AssertionError):
            require_source_match(ev, ("a" * 40, "MISMATCH"))
        self.assertEqual(ev["source"], {"sha": "a" * 40, "sha_check": "MISMATCH"})   # truthful evidence kept
        for ok in ("matched", "unverified_single_source", "unavailable"):
            require_source_match({}, ("b", ok))
        body = inspect.getsource(TopologyRuntime.setUpClass)
        self.assertLess(body.index("require_source_match("), body.index("preflight_label_clear("))
        self.assertLess(body.index("require_source_match("), body.index("cls._bootstrap()"))

    """Always runs (no Docker): ownership/absence semantics and that the runtime fixture really drives the public CLI against real tools."""

    class R:
        def __init__(self, rc=0, out=b"", err=b""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    def test_absent_distinguishes_missing_from_failed_query(self):
        self.assertTrue(absent("container", "x", runner=lambda *a, **k: self.R(1, b"", b"Error: No such container: x")))
        self.assertFalse(absent("container", "x", runner=lambda *a, **k: self.R(0, b"[{}]")))
        with self.assertRaises(QueryFailed):
            absent("container", "x", runner=lambda *a, **k: self.R(1, b"", b"Cannot connect to the Docker daemon"))

    def test_absent_network_uses_exact_name_listing(self):
        ls = lambda out, rc=0: (lambda *a, **k: self.R(rc, out, b"whatever wording"))
        self.assertFalse(absent("network", "net-a", runner=ls(b"bridge\nnet-a\nhost\n")))
        self.assertTrue(absent("network", "net-a", runner=ls(b"bridge\nhost\n")))
        self.assertTrue(absent("network", "net-a", runner=ls(b"")))
        self.assertTrue(absent("network", "net-a", runner=ls(b"net-a2\nxnet-a\nnet\n")))   # similar names are not the same network
        with self.assertRaises(QueryFailed):
            absent("network", "net-a", runner=ls(b"", 1))                                   # failed listing is never absence

    def test_reaper_deletes_only_label_enumerated_objects_and_verifies(self):
        calls, state = [], {"container": ["c1", "c2"], "network": ["n1"], "volume": [], "image": ["i1"]}

        def run(*a, **k):
            calls.append(a)
            if "--filter" in a:
                assert a[a.index("--filter") + 1] == f"label={LABEL_KEY}=RUN"
                kind = {"ps": "container", "network": "network", "volume": "volume", "images": "image"}[a[1]]
                return self.R(0, "\n".join(state[kind]).encode())
            for kind, (_, rm) in Reaper.KINDS.items():
                if a[1:1 + len(rm)] == rm:
                    state[kind] = [x for x in state[kind] if x != a[-1]]
            return self.R(0)
        rep = Reaper("RUN", runner=run).reap()
        self.assertTrue(rep["verified_absent"], rep)
        self.assertEqual(rep["removed"], {"container": 2, "network": 1, "volume": 0, "image": 1})
        removed = [a[-1] for a in calls if "--filter" not in a]
        self.assertEqual(sorted(removed), ["c1", "c2", "i1", "n1"])        # nothing deleted by guessed name

    def test_reaper_failed_enumeration_deletes_nothing_and_is_not_absence(self):
        calls = []

        def run(*a, **k):
            calls.append(a)
            return self.R(1, b"", b"daemon unreachable")
        rep = Reaper("RUN", runner=run).reap()
        self.assertFalse(rep["verified_absent"])
        self.assertTrue(rep["errors"])
        self.assertTrue(all("--filter" in a for a in calls), "no removal may be attempted without a successful enumeration")

    class _Reaper:
        def __init__(self, rep=None):
            self.n = 0
            self.rep = rep

        def reap(self):
            self.n += 1
            return dict(self.rep or {"removed": {}, "errors": [], "remaining": {}, "verified_absent": True})

    def _cleanup_case(self, tracked, observe, rep=None):
        import tempfile
        fx = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx, True)
        with open(os.path.join(fx, "home.img"), "w") as image:
            image.write("x")
        calls = []

        def obs():
            calls.append(1)
            return observe()
        reaper = self._Reaper(rep)
        r = cleanup_report(True, reaper, fx, tracked_backing=tracked, observe_loops=obs)
        return r, fx, len(calls), reaper

    def test_loop_release_credited_only_after_complete_observation_without_tracked_identity(self):
        t = [(7, 0, 11), (7, 0, 12)]
        # valid, unrelated entries (same inode on another device, different inode) => released, dir removed, one observation
        r, fx, n, rp = self._cleanup_case(t, lambda: {"complete": True, "entries": [(8, 0, 11), (7, 0, 99)]})
        self.assertEqual((n, rp.n), (1, 1))
        self.assertTrue(r["loop_release_verified"] and r["private_dir_removed"] and r["verified_absent"], r)
        self.assertFalse(os.path.exists(fx))
        r, fx, n, _ = self._cleanup_case(t, lambda: {"complete": True, "entries": []})
        self.assertTrue(r["verified_absent"] and not os.path.exists(fx))

    def test_loop_surviving_parent_or_child_keeps_backing_files(self):
        t = [(7, 0, 11), (7, 0, 12)]            # parent image and nested child image
        for surviving in ([(7, 0, 11)], [(7, 0, 12)], [(1, 0, 1), (7, 0, 12), (7, 0, 11)]):
            r, fx, n, _ = self._cleanup_case(t, lambda s=surviving: {"complete": True, "entries": s})
            self.assertIn("loop_backing_still_attached", r["errors"])
            self.assertFalse(r["loop_release_verified"] or r["verified_absent"] or r["private_dir_removed"])
            self.assertTrue(os.path.exists(os.path.join(fx, "home.img")))
            self.assertEqual(n, 1)

    def test_loop_bad_evidence_fails_closed_with_fixed_codes(self):
        t = [(7, 0, 11)]
        cases = {
            "loop_observation_duplicate": lambda: {"complete": True, "entries": [(8, 0, 42), [8, 0, 42]]},
            "loop_observation_incomplete": lambda: {"complete": False, "entries": []},
            "loop_observation_malformed": [lambda: None, lambda: [], lambda: {"complete": True},
                                           lambda: {"complete": True, "entries": [(7, 0)]},
                                           lambda: {"complete": True, "entries": [(7, 0, -1)]},
                                           lambda: {"complete": True, "entries": [(True, 0, 11)]},
                                           lambda: {"complete": "yes", "entries": "x"},
                                           lambda: {"complete": True, "entries": [], "extra": 1}],
            "loop_observation_failed": lambda: (_ for _ in ()).throw(RuntimeError("SECRET-DETAIL")),
            "loop_observation_timeout": lambda: (_ for _ in ()).throw(TimeoutError("SECRET-DETAIL")),
        }
        for code, fns in cases.items():
            for fn in (fns if isinstance(fns, list) else [fns]):
                r, fx, n, _ = self._cleanup_case(t, fn)
                self.assertIn(code, r["errors"], (code, r))
                self.assertFalse(r["loop_release_verified"] or r["verified_absent"] or r["private_dir_removed"])
                self.assertTrue(os.path.exists(fx))
                self.assertEqual(n, 1)                           # zero retries
                self.assertNotIn("SECRET", repr(r))
        # unavailable observer
        import tempfile
        fx = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx, True)
        r = cleanup_report(True, self._Reaper(), fx, tracked_backing=t, observe_loops=None)
        self.assertIn("loop_observation_unavailable", r["errors"])
        self.assertTrue(os.path.exists(fx))

    def test_loop_tracked_set_validation_and_duplicates(self):
        for bad, code in (([(7, 0, 11), (7, 0, 11)], "tracked_duplicate"), ([(7, 0)], "tracked_malformed"), ("abc", "tracked_malformed"),
                          ([(7, 0, "11")], "tracked_malformed")):
            r, fx, n, _ = self._cleanup_case(bad, lambda: {"complete": True, "entries": []})
            self.assertIn(code, r["errors"], (bad, r))
            self.assertTrue(os.path.exists(fx))
            self.assertEqual(n, 0)

    def test_loop_cancelled_observation_never_deletes_and_propagates(self):
        import tempfile
        fx = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx, True)

        def cancel():
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            cleanup_report(True, self._Reaper(), fx, tracked_backing=[(7, 0, 11)], observe_loops=cancel)
        self.assertTrue(os.path.isdir(fx))

    def test_loop_check_preserves_reaper_failures_no_ownership_and_non_loop_callers(self):
        bad = {"removed": {}, "errors": ["remove_container"], "remaining": {}, "verified_absent": False}
        r, fx, calls, _ = self._cleanup_case([(7, 0, 11)], lambda: {"complete": True, "entries": []}, rep=bad)
        self.assertEqual(calls, 0)
        self.assertIn("loop_reaper_unverified", r["errors"])
        self.assertFalse(r["loop_release_verified"] or r["private_dir_removed"])
        self.assertTrue(os.path.isfile(os.path.join(fx, "home.img")))
        self.assertIn("remove_container", r["errors"])
        self.assertFalse(r["verified_absent"])
        # not owned: refused before any observation or deletion
        import tempfile
        fx2 = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx2, True)
        seen = []
        r = cleanup_report(False, self._Reaper(), fx2, tracked_backing=[(7, 0, 11)], observe_loops=lambda: seen.append(1))
        self.assertTrue(r["skipped"] and not seen and os.path.isdir(fx2))
        # existing non-loop callers (tracked_backing omitted) are unchanged and never observe
        fx3 = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx3, True)
        r = cleanup_report(True, self._Reaper(), fx3)
        self.assertTrue(r["verified_absent"] and r["private_dir_removed"] and "loop_release_verified" not in r)
        # empty tracked set: nothing attached, no observation needed
        fx4 = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx4, True)
        r = cleanup_report(True, self._Reaper(), fx4, tracked_backing=[], observe_loops=None)
        self.assertTrue(r["verified_absent"] and not os.path.exists(fx4))

    # ---- real Linux observer: fixture sysfs tree + injected kernel answers; no attach/detach, no mounts, no devices touched ----------
    def _sys(self, attached=(), driver=True, plain=()):
        import tempfile
        root = tempfile.mkdtemp(prefix="hossjb-sys-")
        self.addCleanup(shutil.rmtree, root, True)
        if driver:
            os.makedirs(os.path.join(root, "module", "loop"))
        os.makedirs(os.path.join(root, "block"))
        for n in attached:
            os.makedirs(os.path.join(root, "block", f"loop{n}", "loop"))
        for n in plain:
            os.makedirs(os.path.join(root, "block", f"loop{n}"))      # unattached device: no loop/ dir
        os.makedirs(os.path.join(root, "block", "sda"))
        return root

    def _real_cleanup(self, tracked, observer):
        import tempfile
        fx = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx, True)
        open(os.path.join(fx, "home.img"), "w").write("x")
        return cleanup_report(True, self._Reaper(), fx, tracked_backing=tracked, observe_loops=observer), fx

    # ---- fixture-owned parent image: staged at setUpClass, observed at the actual _cleanup (real temp files, injected observations) ------
    def _mountinfo_for(self, path):
        st = os.stat(path)
        f = os.path.join(os.path.dirname(path) if os.path.isfile(path) else path, ".mountinfo-fixture")
        open(f, "w").write(f"36 25 {os.major(st.st_dev)}:{os.minor(st.st_dev)} / /x rw - ext4 src rw\n")
        return f

    def _staged_fixture(self):
        import tempfile
        fx = tempfile.mkdtemp(prefix="hossjb-fx-")
        self.addCleanup(shutil.rmtree, fx, True)
        os.chmod(fx, 0o700)
        mi = self._mountinfo_for(fx)
        tracked = []
        p, ident = stage_home_image(fx, tracked, mountinfo=mi)
        return fx, tracked, p, ident

    def _fixture_cls(self, fx, tracked, observer, rep=None, owned=True):
        order = []
        reaper = self._Reaper(rep)
        real_reap = reaper.reap

        def reap():
            order.append("reap")
            return real_reap()

        reaper.reap = reap

        class Runs:
            def terminate_all(self_inner):
                order.append("helpers")
                return True

        def obs():
            order.append("observe")
            return observer()

        class Fake:
            pass
        Fake.owned_runs, Fake.session_procs, Fake.owned = Runs(), [], owned
        Fake.reaper, Fake.fx, Fake.tracked_backing = reaper, fx, tracked
        Fake.loop_observer = obs
        return Fake, order

    def _run_cleanup(self, fake):
        return TopologyRuntime._cleanup.__func__(fake)

    def test_stage_home_image_is_private_exclusive_registered_and_unadopted(self):
        fx, tracked, p, ident = self._staged_fixture()
        self.assertTrue(p.endswith("/installer-state/jumpbox-home/home.img") and os.path.dirname(p).startswith(fx))
        st = os.stat(p)
        self.assertTrue(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size == 0 and st.st_nlink == 1)
        for d in (os.path.dirname(os.path.dirname(p)), os.path.dirname(p)):
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        self.assertEqual(tracked, [ident])
        self.assertEqual(ident, (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino))
        # no adoption: a second staging into the same fixture, or over a pre-existing path/symlink, fails and registers nothing
        again = []
        with self.assertRaises(FileExistsError):
            stage_home_image(fx, again, mountinfo=self._mountinfo_for(fx))
        self.assertEqual(again, [])
        import tempfile
        fx2 = tempfile.mkdtemp(prefix="hossjb-fx-")
        self.addCleanup(shutil.rmtree, fx2, True)
        d = os.path.join(fx2, "installer-state", "jumpbox-home")
        os.makedirs(d, mode=0o700)
        os.symlink(p, os.path.join(d, "home.img"))
        pre = os.path.join(fx2, "installer-state")
        with self.assertRaises(FileExistsError):                     # directory already exists: never adopted
            stage_home_image(fx2, again, mountinfo=self._mountinfo_for(fx2))
        self.assertEqual(again, [])
        self.assertTrue(os.path.isdir(pre))
        # unsupported/uncertain filesystem: refused, nothing registered, no path in the message
        fx3 = tempfile.mkdtemp(prefix="hossjb-fx-")
        self.addCleanup(shutil.rmtree, fx3, True)
        bad = os.path.join(fx3, "mi")
        open(bad, "w").write("36 25 9:9 / /x rw - overlay src rw\n")
        t3 = []
        with self.assertRaises(ValueError) as c:
            stage_home_image(fx3, t3, mountinfo=bad)
        self.assertEqual(t3, [])
        self.assertNotIn(fx3, str(c.exception))

    def test_staging_is_wired_into_setup_before_bootstrap_and_cleanup_feeds_observer(self):
        import inspect
        boot = inspect.getsource(TopologyRuntime.setUpClass)
        self.assertLess(boot.index("cls.tracked_backing = None"), boot.index("def boot()"))        # reset per run
        self.assertLess(boot.index("stage_home_image(cls.fx, tracked)"), boot.index("cls._bootstrap()"))
        self.assertLess(boot.index("cls.tracked_backing = tracked"), boot.index("stage_home_image(cls.fx, tracked)"))
        self.assertNotIn("home.img", inspect.getsource(TopologyRuntime._bootstrap))               # no mount/format/attach/exposure here
        clean = inspect.getsource(TopologyRuntime._cleanup)
        self.assertIn("tracked_backing=tracked", clean)
        self.assertIn("LinuxLoopObserver()", clean)
        self.assertLess(clean.index("terminate_all"), clean.index("kill_sessions"))
        self.assertLess(clean.index("kill_sessions"), clean.index("cleanup_report"))

    def test_fixture_cleanup_clean_removal_after_helpers_then_reaper_then_one_observation(self):
        fx, tracked, p, ident = self._staged_fixture()
        fake, order = self._fixture_cls(fx, tracked, lambda: {"complete": True, "entries": [(ident[0], ident[1], ident[2] + 1)]})
        r = self._run_cleanup(fake)
        self.assertEqual(order, ["helpers", "reap", "observe"])
        self.assertTrue(r["loop_release_verified"] and r["private_dir_removed"] and r["verified_absent"], r)
        self.assertFalse(os.path.exists(fx))

    def test_fixture_cleanup_retains_image_for_match_incomplete_malformed_and_failed_reaping(self):
        cases = []
        fx, t, p, i = self._staged_fixture()
        cases.append((fx, t, p, lambda i=i: {"complete": True, "entries": [i]}, None, "loop_backing_still_attached", 1))
        fx, t, p, i = self._staged_fixture()
        cases.append((fx, t, p, lambda: {"complete": False, "entries": []}, None, "loop_observation_incomplete", 1))
        fx, t, p, i = self._staged_fixture()
        cases.append((fx, t, p, lambda: (_ for _ in ()).throw(RuntimeError("SECRET")), None, "loop_observation_failed", 1))
        fx, t, p, i = self._staged_fixture()
        bad = {"removed": {}, "errors": ["remove_container"], "remaining": {}, "verified_absent": False}
        cases.append((fx, t, p, lambda: {"complete": True, "entries": []}, bad, "loop_reaper_unverified", 0))
        for fx, t, p, observer, rep, code, n in cases:
            fake, order = self._fixture_cls(fx, t, observer, rep=rep)
            r = self._run_cleanup(fake)
            self.assertIn(code, r["errors"], (code, r))
            self.assertFalse(r["verified_absent"] or r["private_dir_removed"] or r["loop_release_verified"])
            self.assertTrue(os.path.isfile(p), code)
            self.assertEqual(order.count("observe"), n, (code, order))     # zero retries; no observation after a failed reaping
            self.assertNotIn("SECRET", repr(r))

    def test_fixture_cleanup_cancellation_keeps_image_and_propagates_and_setup_failure_is_observed(self):
        fx, t, p, i = self._staged_fixture()

        def cancel():
            raise KeyboardInterrupt()
        fake, _ = self._fixture_cls(fx, t, cancel)
        with self.assertRaises(KeyboardInterrupt):
            self._run_cleanup(fake)
        self.assertTrue(os.path.isfile(p))
        # setup failed right after staging (tracked set, bootstrap never ran): the same observed cleanup path; a match still retains it
        fx, t, p, i = self._staged_fixture()
        fake, order = self._fixture_cls(fx, t, lambda: {"complete": True, "entries": [i]})
        r = finish(type("S", (), {"ev": {"setup": {"outcome": "failed"}}}), lambda: self._run_cleanup(fake), lambda: None)
        self.assertIn("loop_backing_still_attached", r["errors"])
        self.assertTrue(os.path.isfile(p) and not r["verified_absent"])
        # and a clean observation removes it
        fx, t, p, i = self._staged_fixture()
        fake, order = self._fixture_cls(fx, t, lambda: {"complete": True, "entries": []})
        self.assertTrue(self._run_cleanup(fake)["verified_absent"] and not os.path.exists(fx))

    def test_fixture_cleanup_with_real_observer_credits_only_a_positively_covered_empty_set(self):
        fx, t, p, i = self._staged_fixture()
        root = self._sys(attached=(), plain=(0, 1))
        fake, order = self._fixture_cls(fx, t, LinuxLoopObserver(sysfs=root))
        self.assertTrue(self._run_cleanup(fake)["verified_absent"] and not os.path.exists(fx))
        fx, t, p, i = self._staged_fixture()
        fake, _ = self._fixture_cls(fx, t, LinuxLoopObserver(sysfs=self._sys(driver=False)))
        r = self._run_cleanup(fake)
        self.assertTrue(os.path.isfile(p) and not r["verified_absent"] and "loop_observation_incomplete" in r["errors"])

    def test_fixture_cleanup_without_a_staged_image_is_unchanged_and_never_observes(self):
        import tempfile
        fx = tempfile.mkdtemp(prefix="hossjb-fx-")
        self.addCleanup(shutil.rmtree, fx, True)
        seen = []
        fake, order = self._fixture_cls(fx, None, lambda: seen.append(1))
        r = self._run_cleanup(fake)
        self.assertEqual((seen, order), ([], ["helpers", "reap"]))
        self.assertTrue(r["verified_absent"] and "loop_release_verified" not in r and not os.path.exists(fx))
        fake, order = self._fixture_cls(fx, [], lambda: seen.append(1), owned=False)    # not owned: nothing deleted, absence not claimed
        os.makedirs(fx)
        r = self._run_cleanup(fake)
        self.assertTrue(r["skipped"] and os.path.isdir(fx) and not seen)

    def test_status64_decode_distinguishes_backing_fs_from_loop_device_and_rejects_mismatch(self):
        def pack(dev, ino, num, rdev=0):
            return _STATUS64.pack(dev, ino, rdev, 0, 0, num, 0, 0, 0, b"", b"", b"", 0, 0)
        enc = lambda ma, mi: (mi & 0xff) | (ma << 8) | ((mi & ~0xff) << 12)
        # backing fs 259:300000 (minor > 8 bits), the loop device itself is 7:3 and must not be what is reported
        self.assertEqual(decode_status64(pack(enc(259, 300000), 4242, 3), 3), (259, 300000, 4242))
        self.assertEqual(decode_status64(pack(enc(8, 1), 5, 3, rdev=enc(7, 3)), 3), (8, 1, 5))
        self.assertIsNone(decode_status64(pack(enc(8, 1), 5, 4), 3))            # wrong loop number: ambiguous domain
        self.assertIsNone(decode_status64(pack(1 << 40, 5, 3), 3))              # not a 32-bit encoded dev
        self.assertIsNone(decode_status64(b"short", 3))

    def test_tracked_identity_comes_from_stat_and_refuses_uncertain_filesystems(self):
        import tempfile
        d = tempfile.mkdtemp(prefix="hossjb-id-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "home.img")
        open(p, "w").write("x")
        st = os.stat(p)
        ma, mi = os.major(st.st_dev), os.minor(st.st_dev)

        def mi_file(fstype, dev=f"{ma}:{mi}"):
            f = os.path.join(d, "mountinfo")
            open(f, "w").write(f"36 25 {dev} / /x rw - {fstype} src rw\n")
            return f
        self.assertEqual(tracked_backing_identity(p, mi_file("ext4")), (ma, mi, st.st_ino))
        for bad in (mi_file("btrfs"), mi_file("overlay"), mi_file("ext4", dev="9:9"), os.path.join(d, "absent")):
            with self.assertRaises(ValueError) as c:
                tracked_backing_identity(p, bad)
            self.assertEqual(str(c.exception), "unsupported_backing_fs")
            self.assertNotIn(d, str(c.exception))
        with self.assertRaises(ValueError):
            tracked_backing_identity(d, mi_file("ext4"))                        # directories are not backing files

    def test_observer_match_is_retained_and_unrelated_identities_release(self):
        root = self._sys(attached=(0, 1), plain=(2,))
        answers = {"loop0": (8, 1, 11), "loop1": (8, 1, 99)}
        calls = []

        def q(name, number):
            calls.append(name)
            return answers[name]
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=q))
        self.assertIn("loop_backing_still_attached", r["errors"])
        self.assertFalse(r["verified_absent"] or r["private_dir_removed"] or r["loop_release_verified"])
        self.assertTrue(os.path.isfile(os.path.join(fx, "home.img")))
        self.assertEqual(sorted(calls), ["loop0", "loop1"])                    # unattached loop2 is never opened
        # same inode on ANOTHER filesystem and a different inode on the same one are unrelated => released
        answers.update(loop0=(9, 1, 11), loop1=(8, 1, 12))
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=q))
        self.assertTrue(r["verified_absent"] and r["loop_release_verified"] and not os.path.exists(fx), r)
        # a loop device's own 7:N numbers are never the backing domain: tracked (7,0,11) must not match backing (8,1,11)
        # (one attached device only: two identical answers would be duplicate evidence, which is refused)
        root1 = self._sys(attached=(0,), plain=(2,))
        r, fx = self._real_cleanup([(7, 0, 11)], LinuxLoopObserver(sysfs=root1, query=lambda n, k: (8, 1, 11)))
        self.assertTrue(r["verified_absent"], r)

    def test_missing_child_needs_successful_enumeration_of_the_resolved_device_directory(self):
        import tempfile
        elsewhere = tempfile.mkdtemp(prefix="hossjb-moved-")
        self.addCleanup(shutil.rmtree, elsewhere, True)
        q = lambda n, k: (8, 1, 99)

        def retained(root):
            r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=q))
            self.assertIn("loop_observation_incomplete", r["errors"], r)
            self.assertIn("loop_missing:entry_unreadable", r["errors"], r)
            self.assertFalse(r["verified_absent"] or r["private_dir_removed"] or r["loop_release_verified"])
            self.assertTrue(os.path.isfile(os.path.join(fx, "home.img")))
        for victim, kw in (("loop0", dict(attached=(0,), plain=(1,))), ("loop1", dict(attached=(0,), plain=(1,)))):
            for kind in ("regular", "dangling"):
                with self.subTest(victim=victim, kind=kind):
                    root = self._sys(**kw)
                    p = os.path.join(root, "block", victim)
                    moved = os.path.join(elsewhere, f"{victim}-{kind}")
                    os.rename(p, moved)                                    # the real device dir now lives elsewhere
                    if kind == "regular":
                        open(p, "w").close()
                    else:
                        os.symlink(os.path.join(elsewhere, "nonexistent"), p)
                    retained(root)
        # a parent whose enumeration fails (injected: root bypasses modes) with a definite-absent child is not credited
        root = self._sys(attached=(0,), plain=(1,))
        def failing_listdir(path):
            if os.path.basename(path) == "loop1":
                raise PermissionError(errno.EACCES, "SECRET /sys")
            return os.listdir(path)
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=q, listdir_fn=failing_listdir))
        self.assertIn("loop_missing:entry_unreadable", r["errors"])
        self.assertNotIn("SECRET", repr(r))
        self.assertTrue(os.path.isfile(os.path.join(fx, "home.img")))
        # a child that appears between the failed stat and the listing is not a clean absence
        raced = LinuxLoopObserver(sysfs=root, query=q, listdir_fn=lambda p: ["loop"] if p.endswith("loop1") else os.listdir(p))
        self.assertFalse(raced()["complete"])
        # controls: valid sysfs-style link to a moved real directory (attached, tracked match) is retained; plain device still released
        root = self._sys(attached=(0,), plain=(1,))
        p0 = os.path.join(root, "block", "loop0")
        moved = os.path.join(elsewhere, "loop0-link")
        os.rename(p0, moved)
        os.symlink(moved, p0)
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=lambda n, k: (8, 1, 11)))
        self.assertIn("loop_backing_still_attached", r["errors"], r)
        self.assertTrue(os.path.isfile(os.path.join(fx, "home.img")))
        os.unlink(p0)
        os.rename(moved, p0)
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=q))
        self.assertTrue(r["verified_absent"] and not os.path.exists(fx), r)
        # plain control: a plain unattached device behind a valid link is credited as absent
        root = self._sys(attached=(0,), plain=(1,))
        p1 = os.path.join(root, "block", "loop1")
        moved1 = os.path.join(elsewhere, "loop1-link")
        os.rename(p1, moved1)
        os.symlink(moved1, p1)
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=q))
        self.assertTrue(r["verified_absent"] and not os.path.exists(fx), r)

    def test_observer_empty_listing_is_credited_only_with_visible_driver_and_successful_enumeration(self):
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=self._sys(attached=(), plain=(0,)), query=lambda n, k: 1 / 0))
        self.assertTrue(r["verified_absent"] and not os.path.exists(fx), r)
        # no driver visible: an empty listing proves nothing
        obs = LinuxLoopObserver(sysfs=self._sys(driver=False))
        r, fx = self._real_cleanup([(8, 1, 11)], obs)
        self.assertIn("loop_observation_incomplete", r["errors"])
        self.assertIn("loop_missing:loop_driver_not_visible", r["errors"])
        self.assertTrue(os.path.isfile(os.path.join(fx, "home.img")) and not r["verified_absent"])
        # unreadable /sys/block
        root = self._sys()
        shutil.rmtree(os.path.join(root, "block"))
        obs = LinuxLoopObserver(sysfs=root)
        r, fx = self._real_cleanup([(8, 1, 11)], obs)
        self.assertIn("loop_missing:sysfs_unreadable", r["errors"])
        self.assertTrue(os.path.isdir(fx))

    def test_observer_detects_omitted_rows_changed_sets_and_ambiguity(self):
        # a device attached after the first enumeration (silently omitted row) => incomplete
        root = self._sys(attached=(0,))

        def late(name, number):
            os.makedirs(os.path.join(root, "block", "loop5", "loop"))
            return (8, 1, 99)
        obs = LinuxLoopObserver(sysfs=root, query=late)
        self.assertEqual(obs(), {"complete": False, "entries": []})
        self.assertEqual(obs.last_missing, "attached_set_changed")
        # device vanished then re-attached to something unread: still listed in the second enumeration => incomplete, not released
        root = self._sys(attached=(0,))

        def gone(name, number):
            raise OSError(errno.ENXIO, "x")
        obs = LinuxLoopObserver(sysfs=root, query=gone)
        self.assertEqual(obs()["complete"], False)
        self.assertEqual(obs.last_missing, "device_reattached")
        # truly detached meanwhile (second enumeration no longer lists it) => complete and empty
        root = self._sys(attached=(0,))

        def detach(name, number):
            shutil.rmtree(os.path.join(root, "block", name, "loop"))
            raise OSError(errno.ENXIO, "x")
        self.assertEqual(LinuxLoopObserver(sysfs=root, query=detach)(), {"complete": True, "entries": []})
        # query errors, wrong domain, malformed identity, oversized device set
        for exc, code in ((OSError(errno.EACCES, "x"), "status_query_failed"), (OSError(errno.ENODEV, "x"), "device_node_invalid"),
                          (OSError(errno.EPROTO, "x"), "status_domain_mismatch")):
            def bad(n, k, e=exc):
                raise e
            o = LinuxLoopObserver(sysfs=self._sys(attached=(0,)), query=bad)
            self.assertFalse(o()["complete"])
            self.assertEqual(o.last_missing, code)
        o = LinuxLoopObserver(sysfs=self._sys(attached=(0,)), query=lambda n, k: (8, 1))
        self.assertFalse(o()["complete"])
        self.assertEqual(o.last_missing, "status_domain_mismatch")
        o = LinuxLoopObserver(sysfs=self._sys(attached=range(MAX_LOOP_DEVICES + 1)), query=lambda n, k: (8, 1, k))
        self.assertFalse(o()["complete"])
        self.assertEqual(o.last_missing, "too_many_devices")
        # the same identity from two loops: duplicate evidence is preserved (never collapsed) and refused by loop_release_check
        root = self._sys(attached=(0, 1))
        self.assertEqual(LinuxLoopObserver(sysfs=root, query=lambda n, k: (8, 1, 7))(), {"complete": True, "entries": [(8, 1, 7), (8, 1, 7)]})

    def test_cleanup_retains_files_without_positive_coverage(self):
        def denied(p):
            if os.path.basename(os.path.dirname(p)) == "loop0":
                raise PermissionError(errno.EACCES, "SECRET /sys")      # deterministic per-entry error, effective even as root
            return os.stat(p)
        calls = []
        q = lambda n, k: calls.append(n) or (8, 1, 99)

        def retained(root, code, miss, obs=None, tracked=((8, 1, 11),)):
            r, fx = self._real_cleanup(list(tracked), obs or LinuxLoopObserver(sysfs=root, query=q))
            self.assertIn(code, r["errors"], r)
            if miss:
                self.assertIn("loop_missing:" + miss, r["errors"])
            self.assertFalse(r["verified_absent"] or r["private_dir_removed"] or r["loop_release_verified"])
            self.assertTrue(os.path.isfile(os.path.join(fx, "home.img")))
            return r
        # (a) the tracked backing file is attached on loop0 but loop0's entry cannot be inspected: never released, never queried
        root = self._sys(attached=(0,), plain=(1,))
        r = retained(root, "loop_observation_incomplete", "entry_unreadable",
                     LinuxLoopObserver(sysfs=root, query=lambda n, k: calls.append(n) or (8, 1, 11), stat_fn=denied))
        self.assertEqual(calls, [])
        self.assertNotIn("SECRET", repr(r))
        # (b) empty inventory (no loop devices listed at all) and lookalike / out-of-domain loop names
        retained(self._sys(), "loop_observation_incomplete", "loop_inventory_empty")
        for bad in ("loop01", "loopX", "loop1048576", "loop0.bak"):
            root = self._sys(plain=(0,))
            os.makedirs(os.path.join(root, "block", bad))
            retained(root, "loop_observation_incomplete", "loop_name_invalid")
        # (c) duplicate unrelated identities are ambiguous, even though neither matches the tracked file
        root = self._sys(attached=(0, 1))
        retained(root, "loop_observation_duplicate", None)
        # (d) a non-directory where `loop/` should be is not coverage
        root = self._sys(plain=(0,))
        open(os.path.join(root, "block", "loop0", "loop"), "w").close()
        retained(root, "loop_observation_incomplete", "entry_unreadable")
        # controls: a match is retained; positively covered unrelated identities release
        root = self._sys(attached=(0, 1), plain=(2,))
        ans = {"loop0": (8, 1, 11), "loop1": (8, 1, 12)}
        retained(root, "loop_backing_still_attached", None, LinuxLoopObserver(sysfs=root, query=lambda n, k: ans[n]))
        ans["loop0"] = (9, 1, 11)
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=lambda n, k: ans[n]))
        self.assertTrue(r["verified_absent"] and r["loop_release_verified"] and not os.path.exists(fx), r)

    def test_observer_default_query_refuses_non_block_nodes_without_ioctl(self):
        import tempfile
        dev = tempfile.mkdtemp(prefix="hossjb-dev-")
        self.addCleanup(shutil.rmtree, dev, True)
        open(os.path.join(dev, "loop0"), "w").write("")                         # a regular file posing as a loop node
        o = LinuxLoopObserver(sysfs=self._sys(attached=(0,)), dev_root=dev)
        self.assertFalse(o()["complete"])
        self.assertEqual(o.last_missing, "device_node_invalid")
        o = LinuxLoopObserver(sysfs=self._sys(attached=(0,)), dev_root=os.path.join(dev, "none"))
        self.assertFalse(o()["complete"])                                       # node absent but sysfs still says attached: never released
        self.assertEqual(o.last_missing, "device_reattached")

    def test_observer_timeout_cancellation_and_evidence_hygiene_through_real_cleanup(self):
        root = self._sys(attached=(0, 1))
        t = [0.0]

        def clock():
            t[0] += 3.0
            return t[0]
        r, fx = self._real_cleanup([(8, 1, 11)], LinuxLoopObserver(sysfs=root, query=lambda n, k: (8, 1, 1), clock=clock, deadline=5.0))
        self.assertIn("loop_observation_timeout", r["errors"])
        self.assertTrue(os.path.isdir(fx) and not r["verified_absent"])
        import tempfile
        fx2 = tempfile.mkdtemp(prefix="hossjb-cleanup-")
        self.addCleanup(shutil.rmtree, fx2, True)

        def cancel(n, k):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            cleanup_report(True, self._Reaper(), fx2, tracked_backing=[(8, 1, 11)], observe_loops=LinuxLoopObserver(sysfs=root, query=cancel))
        self.assertTrue(os.path.isdir(fx2))
        # no raw paths or diagnostic text in any report
        o = LinuxLoopObserver(sysfs=self._sys(attached=(0,)), query=lambda n, k: (_ for _ in ()).throw(OSError(errno.EACCES, "SECRET-DETAIL /dev/loop0")))
        r, fx = self._real_cleanup([(8, 1, 11)], o)
        blob = repr(r)
        for leak in ("SECRET", "/dev/", fx, root, "home.img"):
            self.assertNotIn(leak, blob)

    def test_runtime_fixture_uses_public_cli_and_real_tools_only(self):
        import inspect
        src = inspect.getsource(TopologyRuntime)
        self.assertIn('["bash", TOPO', src)
        self.assertNotIn("HOSS_TOPO" + "_SOURCE_ONLY", src)
        self.assertNotIn("def kubectl", src)                                # no stand-in kubectl
        self.assertIn("exec docker exec -i", src)                           # the wrapper only enters the owned cluster container
        self.assertNotIn("docker.sock", src)
        self.assertRegex(BASE, r"@sha256:[0-9a-f]{64}$")
        self.assertRegex(K3S_IMAGE, r"@sha256:[0-9a-f]{64}$")
        self.assertRegex(HHFCTL_SHA256, r"^[0-9a-f]{64}$")
        self.assertRegex(KUBECTL_SHA256, r"^[0-9a-f]{64}$")

    def test_shipped_front_is_disabled_and_caps_match_expected_masks(self):
        import yaml
        docs = [d for d in yaml.safe_load_all(open(os.path.join(HOST, "topology.yaml")).read().replace("__API_IP__", "10.0.0.5")) if d]
        dep = [d for d in docs if d["kind"] == "Deployment"][0]
        self.assertEqual(dep["spec"]["replicas"], 0)
        caps = dep["spec"]["template"]["spec"]["containers"][0]["securityContext"]["capabilities"]["add"]
        bits = {"CHOWN": 0, "KILL": 5, "SETGID": 6, "SETUID": 7, "SYS_CHROOT": 18}
        self.assertEqual("%016x" % sum(1 << bits[c] for c in caps), FRONT_CAPEFF)
        be = open(os.path.join(HOST, "backend.yaml.tmpl")).read()
        self.assertIn('add: ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT"]', be)
        self.assertEqual("%016x" % sum(1 << bits[c] for c in ("CHOWN", "SETUID", "SETGID", "SYS_CHROOT")), BACKEND_CAPEFF)
        for n, u in IDENTITIES:
            self.assertIn("@NAME@.@UID@", be)

    def test_producer_case_uses_production_add_only_and_never_reads_credentials(self):
        import inspect
        body = inspect.getsource(TopologyRuntime.test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete)
        self.assertIn('self.topo("add", n, ak)', body)                      # 2-argument production interface
        for banned in ('"create", "token"', ".token", "FIXTURE_SEAM", "b64decode(sec", 'sec["data"]["token"]', "docker logs"):
            self.assertNotIn(banned, body, banned)
        self.assertLess(RUNTIME_TESTS.index("test_06_remove_replaces_all_pods_and_retires_uid"),
                        RUNTIME_TESTS.index("test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete"))
        self.assertLess(RUNTIME_TESTS.index("test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete"),
                        RUNTIME_TESTS.index("test_07_invalid_credential_never_ready_nothing_published"))
        self.assertIn('self.topo("rotate", n, timeout=900)', body)          # production explicit rotation of the fixture identity only
        self.assertIn("judge_rotation_observations(", body)
        self.assertLess(body.index('self.topo("rotate"'), body.index('"delete", "--raw"'))
        self.assertLess(body.index('self.topo("rotate"'), body.index('self.topo("remove", n)'))
        self.assertEqual(body.count('self.topo("rotate"'), 1)
        # plain production removal receipt evidence: one remove, after rotation, judged from the helper's own nonsecret files
        self.assertEqual(body.count('self.topo("remove"'), 1)
        self.assertLess(body.index('self.topo("remove"'), body.index("judge_removal_receipt("))
        self.assertLess(body.index("judge_removal_receipt("), body.index("judge_removal_disposal("))
        self.assertLess(body.index("judge_removal_disposal("), body.index('pr["limits"]'))
        self.assertIn('"rm.receipt"', body)
        self.assertIn('self.ssh("alice"', body[body.index("judge_removal_disposal("):])
        self.assertIn("judge_removal_receipt(receipt, tinfo, n, uid, 2)", body)
        for banned in ("old-epoch.token", "revoked.ckpt", "get\", \"--raw\""):
            self.assertNotIn(banned, body[body.index('self.topo("remove"'):], banned)
        self.assertNotIn("PRODUCER_NAME_OTHER", body)
        self.assertEqual(sorted(RUNTIME_TESTS), sorted(set(RUNTIME_TESTS)))
        self.assertIn("producer", EVIDENCE_KEYS)
        self.assertNotIn(INVALID_IDENTITY[1], (20003,))                    # the allocator's next uid on a fresh run belongs to the producer case
        self.assertNotIn(PRODUCER_NAME, [n for n, _ in IDENTITIES] + [INVALID_IDENTITY[0]])

    def test_removal_receipt_judges_accept_only_bound_complete_evidence(self):
        rec = {"ledger": "L" * 8, "op": "o" * 8, "name": "prod", "uid": "20003", "rop": "a" * 24, "from_epoch": "2", "verified_epoch": "2"}
        tomb = {"ledger": "L" * 8, "op": "o" * 8, "uid": "20003", "cred_epoch": "2", "revoked": True, "cleaned": True}
        ok = judge_removal_receipt(rec, tomb, "prod", 20003, 2)
        self.assertEqual((ok["from_epoch"], ok["verified_epoch"]), (2, 2))
        bad = [(None, tomb), (rec, None), (dict(rec, verified_epoch="1"), tomb), (dict(rec, from_epoch="1"), tomb),
               (dict(rec, uid="20004"), tomb), (dict(rec, name="alice"), tomb), (dict(rec, op="x" * 8), tomb), (dict(rec, ledger="M" * 8), tomb),
               (dict(rec, rop="zz"), tomb), ({k: v for k, v in rec.items() if k != "rop"}, tomb), (dict(rec, extra="1"), tomb),
               (rec, dict(tomb, cred_epoch="1")), (rec, dict(tomb, revoked=False)), (rec, dict(tomb, cleaned=False)),
               (rec, {k: v for k, v in tomb.items() if k != "op"})]
        for r, t in bad:
            with self.assertRaises(AssertionError):
                judge_removal_receipt(r, t, "prod", 20003, 2)
        self.assertEqual(judge_removal_disposal(False, [], True)["uid_reservation_retained"], True)
        for a in ((True, [], True), (False, ["rop"], True), (False, [], False)):
            with self.assertRaises(AssertionError):
                judge_removal_disposal(*a)

    SEED_STATE = {"ledger": "L" * 8, "uid": "20004", "gen": "a" * 24, "op": "b" * 24}
    SEED_KEYS = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample x@y\n"

    def seed_marker(self, **o):
        m = {"ledger": "L" * 8, "name": "erin", "key_sha256": norm_key_digest(self.SEED_KEYS), "uid": "20004", "gen": "a" * 24, "op": "b" * 24,
             "source": "commit", "consumed_at": "1700000000"}
        m.update(o)
        return m

    def test_seed_marker_judge_accepts_only_bound_complete_evidence(self):
        ok = judge_seed_marker(self.seed_marker(), self.SEED_STATE, "erin", 20004, self.SEED_KEYS, ("commit",))
        self.assertEqual((ok["marker_valid"], ok["source"]), (True, "commit"))
        bad = [(None, self.SEED_STATE), (self.seed_marker(), None), (self.seed_marker(uid="20005"), self.SEED_STATE),
               (self.seed_marker(name="alice"), self.SEED_STATE), (self.seed_marker(gen="c" * 24), self.SEED_STATE),
               (self.seed_marker(op="c" * 24), self.SEED_STATE), (self.seed_marker(ledger="M" * 8), self.SEED_STATE),
               (self.seed_marker(key_sha256="0" * 64), self.SEED_STATE), (self.seed_marker(key_sha256="zz"), self.SEED_STATE),
               (self.seed_marker(source="tombstone"), self.SEED_STATE), (self.seed_marker(source="x"), self.SEED_STATE),
               (self.seed_marker(consumed_at="soon"), self.SEED_STATE), (dict(self.seed_marker(), extra="1"), self.SEED_STATE),
               ({k: v for k, v in self.seed_marker().items() if k != "op"}, self.SEED_STATE),
               (self.seed_marker(), dict(self.SEED_STATE, gen="")), (self.seed_marker(), {k: v for k, v in self.SEED_STATE.items() if k != "op"}),
               (self.seed_marker(), dict(self.SEED_STATE, uid="20005")), (self.seed_marker(gen="A" * 24), dict(self.SEED_STATE, gen="A" * 24))]
        for m, s in bad:
            with self.assertRaises(AssertionError):
                judge_seed_marker(m, s, "erin", 20004, self.SEED_KEYS, ("commit",))
        with self.assertRaises(AssertionError):      # digest of DIFFERENT (newly staged) keys is never accepted
            judge_seed_marker(self.seed_marker(), self.SEED_STATE, "erin", 20004, "ssh-ed25519 AAAAOTHERKEYOTHERKEY z@z\n", ("commit",))
        with self.assertRaises(AssertionError):
            norm_key_digest("# only a comment\n\n")

    def test_seed_journal_judge_requires_binding_when_observable(self):
        m = self.seed_marker()
        self.assertEqual(judge_seed_journal(None, "erin", m), "not_observable")
        self.assertEqual(judge_seed_journal({"seed_src": "erin", "op": m["op"], "keysha": m["key_sha256"]}, "erin", m), "bound")
        for j in ({"seed_src": "alice", "op": m["op"], "keysha": m["key_sha256"]}, {"op": m["op"], "keysha": m["key_sha256"]},
                  {"seed_src": "erin", "op": "c" * 24, "keysha": m["key_sha256"]}, {"seed_src": "erin", "op": m["op"], "keysha": "0" * 64}):
            with self.assertRaises(AssertionError):
                judge_seed_journal(j, "erin", m)

    def test_seed_delivery_judge_fails_closed_on_incomplete_or_unknown(self):
        keys = ("seed_entry_retired", "uid_allocated_by_controller", "sa_uid_receipt_matches_live", "crb_uid_receipt_matches_live",
                "owned_labels_exact", "credential_secret_present", "backend_pod_ready", "front_bundle_names_identity", "ssh_login",
                "sa_username_intended", "node_read")
        good = {k: True for k in keys}
        self.assertEqual(sorted(judge_seed_delivery(good)), sorted(keys))
        for k in keys:
            for bad in (dict(good, **{k: False}), dict(good, **{k: None}), dict(good, **{k: 1}), {x: True for x in keys if x != k}):
                with self.assertRaises(AssertionError):
                    judge_seed_delivery(bad)
        for bad in (dict(good, extra=True), None, {}):
            with self.assertRaises(AssertionError):
                judge_seed_delivery(bad)

    def seed_snap(self, **o):
        s = {"front_pods": {"f": {"uid": "u1", "containers": ["aaaaaaaaaaaa"]}}, "backend_pods": {"b": {"uid": "u2", "containers": ["bbbbbbbbbbbb"]}},
             "bundle_sha256": "a" * 64, "bundle_rv": "100",
             "ident": {"uid": "20004", "gen": "g", "op": "o", "ledger": "L", "authorized_keys": "ssh-ed25519 AAAA k\n"}, "next_uid": "20005",
             "sa_uid": ["x"], "crb_uid": ["y"], "marker_text": "m"}
        s.update(o)
        return s

    NOOP_EXPECT = {"sa_uid": "x", "crb_uid": "y", "backend_names": ["b"]}

    def test_seed_noop_judge_requires_measured_identical_nonempty_observations(self):
        E = self.NOOP_EXPECT
        self.assertTrue(judge_seed_noop(self.seed_snap(), self.seed_snap(), E)["pod_identities_unchanged"])
        for k, v in (("front_pods", {"f": {"uid": "u9", "containers": ["aaaaaaaaaaaa"]}}), ("backend_pods", {"b": {"uid": "u2", "containers": ["cccccccccccc"]}}),
                     ("bundle_sha256", "b" * 64), ("bundle_rv", "101"),
                     ("ident", {"uid": "20004", "gen": "g2", "op": "o", "ledger": "L", "authorized_keys": "k"}), ("next_uid", "20006"),
                     ("sa_uid", ["z", "x"]), ("crb_uid", ["y", "w"]), ("marker_text", "n")):
            with self.assertRaises(AssertionError, msg=k):
                judge_seed_noop(self.seed_snap(), self.seed_snap(**{k: v}), E)
        # republishing identical bytes still bumps resourceVersion: not a no-op
        with self.assertRaises(AssertionError):
            judge_seed_noop(self.seed_snap(), self.seed_snap(bundle_rv="101"), E)
        for k in ("front_pods", "backend_pods", "bundle_sha256", "bundle_rv"):     # empty observations are ambiguous, never a "no-op"
            e = {} if k.endswith("pods") else ""
            with self.assertRaises(AssertionError, msg=k):
                judge_seed_noop(self.seed_snap(**{k: e}), self.seed_snap(**{k: e}), E)
        with self.assertRaises(AssertionError):
            judge_seed_noop({k: v for k, v in self.seed_snap().items() if k != "ident"}, self.seed_snap(), E)

    def test_seed_noop_judge_rejects_equal_but_invalid_snapshots(self):
        E = self.NOOP_EXPECT
        for k, v in (("sa_uid", []), ("crb_uid", []), ("sa_uid", None), ("marker_text", ""), ("marker_text", None), ("next_uid", None), ("next_uid", ""),
                     ("ident", None), ("ident", {"uid": "20004", "gen": "g", "op": "o"}),
                     ("ident", {"uid": "", "gen": "g", "op": "o", "ledger": "L", "authorized_keys": "k"}),
                     ("bundle_sha256", None), ("bundle_rv", None), ("bundle_rv", "x"),
                     ("front_pods", {"f": {"uid": "u1", "containers": []}}), ("backend_pods", {"b": {"uid": "", "containers": ["bbbbbbbbbbbb"]}}),
                     ("front_pods", {"f": {"uid": "u1", "containers": ["a"]}, "g": {"uid": "u3", "containers": ["c"]}}),
                     ("backend_pods", {"b": {"uid": "u2", "containers": ["bbbbbbbbbbbb"]}, "extra": {"uid": "u5", "containers": ["e"]}})):
            with self.subTest(k=k, v=str(v)[:30]):
                with self.assertRaises(AssertionError):
                    judge_seed_noop(self.seed_snap(**{k: v}), self.seed_snap(**{k: v}), E)
        for bad in (None, {}, {"sa_uid": "x", "crb_uid": "y"}, {"sa_uid": "q", "crb_uid": "y", "backend_names": ["b"]},
                    {"sa_uid": "x", "crb_uid": "q", "backend_names": ["b"]}, {"sa_uid": "x", "crb_uid": "y", "backend_names": ["other"]}):
            with self.assertRaises(AssertionError):
                judge_seed_noop(self.seed_snap(), self.seed_snap(), bad)

    def test_ssh_denial_judge_accepts_only_explicit_auth_denial_from_healthy_front(self):
        self.assertEqual(judge_ssh_denial(255, "erin@1.2.3.4: Permission denied (publickey).", True), "auth_denied")
        for rc, err in ((124, "ssh timed out"), (255, "ssh: connect to host x port 22: Connection refused"), (255, "Connection timed out"),
                        (255, "Connection closed by 1.2.3.4"), (255, "No route to host"), (255, "Host key verification failed."),
                        (255, "kex_exchange_identification: read: Connection reset"), (1, "Permission denied"), (255, "something odd"), (255, None),
                        (0, ""), (255, "")):
            with self.assertRaises(AssertionError, msg=str((rc, err))):
                judge_ssh_denial(rc, err, True)
        for fo in (False, None, 1, "yes"):                     # no healthy-front evidence: even a real denial is inconclusive
            with self.assertRaises(AssertionError):
                judge_ssh_denial(255, "Permission denied (publickey).", fo)

    def test_seed_key_refused_requires_one_remote_publickey_denial_for_intended_login(self):
        H = "192.0.2.44"                       # non-loopback fixture destination (like the real fresh-network container IP)
        ok = f"erin@{H}: Permission denied (publickey).\n"
        self.assertEqual(judge_seed_key_refused(255, ok, True, "erin", H), "auth_denied")
        for label, rc, err in (
                ("transport_permission", 255, "ssh: connect to host 192.0.2.1 port 22: Permission denied\n"),
                ("local_keyload_then_denial", 255, 'Load key "/x/k": Permission denied\n' + ok),
                ("denial_then_local_error", 255, ok + 'Warning: Identity file /x/k not accessible: No such file or directory.\n'),
                ("missing_key", 255, f"Warning: Identity file /x/k not accessible: No such file or directory.\nerin@{H}: Permission denied (publickey).\n"),
                ("wrong_user", 255, f"alice@{H}: Permission denied (publickey).\n"),
                ("wrong_host", 255, "erin@192.0.2.1: Permission denied (publickey).\n"),
                ("loopback_denial", 255, "erin@127.0.0.1: Permission denied (publickey).\n"),
                ("bare", 255, "Permission denied (publickey).\n"), ("bare_word", 255, "Permission denied"),
                ("other_methods", 255, f"erin@{H}: Permission denied (publickey,password).\n"),
                ("wrong_rc", 1, ok), ("timeout_rc", 124, ok), ("ok_rc", 0, ok), ("empty", 255, ""), ("none", 255, None),
                ("duplicated", 255, ok + ok)):
            with self.subTest(label):
                with self.assertRaises(AssertionError):
                    judge_seed_key_refused(rc, err, True, "erin", H)
        for fo in (False, None, 1, "yes"):
            with self.assertRaises(AssertionError):
                judge_seed_key_refused(255, ok, fo, "erin", H)
        with self.assertRaises(AssertionError):
            judge_seed_key_refused(255, ok, True, "", H)
        # the expected destination is mandatory and never inferred: no default, loopback only if it is the real destination
        with self.assertRaises(TypeError):
            judge_seed_key_refused(255, ok, True, "erin")
        for bad_host in ("", None, 0, "127.0.0.1", "192.0.2.45"):
            with self.assertRaises(AssertionError, msg=str(bad_host)):
                judge_seed_key_refused(255, ok, True, "erin", bad_host)
        self.assertEqual(judge_seed_key_refused(255, "erin@127.0.0.1: Permission denied (publickey).\n", True, "erin", "127.0.0.1"), "auth_denied")

    def test_seed_case_passes_the_pinned_ssh_destination_to_every_strict_judge_call(self):
        import inspect
        import re as _re
        body = inspect.getsource(TopologyRuntime.test_06c_seed_lifecycle_and_replay_real_cluster)
        calls = _re.findall(r"judge_seed_key_refused\(([^)\n]*)\)", body)
        self.assertEqual(len(calls), 3, calls)          # removal, replay (both keys, one loop), inconclusive controls
        for c in calls:
            self.assertTrue(c.rstrip().endswith(", cls.ip"), c)
            self.assertNotIn("127.0.0.1", c)
        self.assertNotIn("SEED_SSH_HOST", body)
        # the pinned connection itself uses the same address, and the probes are the same helper as the pinned known_hosts connection
        ssh_src = inspect.getsource(TopologyRuntime.ssh)
        self.assertIn("cls.ip", ssh_src)
        # exactly the two direct refusal probes (removal, replay); the successful onboarding poll (a lambda inside poll_ssh) is excluded
        # by construction, since only whole statements of the exact probe form are counted
        lines = [l.strip() for l in body.splitlines()]
        self.assertEqual(lines.count('rc, _o, err = self.ssh(n, "true")'), 1)
        self.assertEqual(lines.count('rc, _o, err = self.ssh(who, "true", user=n)'), 1)
        self.assertNotIn("SEED_SSH_HOST", inspect.getsource(judge_seed_key_refused))
        self.assertIs(inspect.signature(judge_seed_key_refused).parameters["host"].default, inspect.Parameter.empty)

    def test_seed_owned_ok_requires_secret_uid_label_and_install_ledger(self):
        st = {"ledger": "L" * 8, "op": "b" * 24}
        mk = dict(st)
        lab = {"hoss.dev/ledger": "L" * 8, "hoss.dev/op": "b" * 24, "hoss.dev/uid": "20004", "hoss.dev/epoch": "1"}
        sa = {"metadata": {"labels": dict(lab)}}
        crb = {"metadata": {"labels": dict(lab)}, "roleRef": {"name": "hoss-operator"},
               "subjects": [{"kind": "ServiceAccount", "name": "op-20004-e1", "namespace": "hoss-backend"}]}
        sec = lambda **o: {"metadata": {"labels": {k: v for k, v in dict({k: lab[k] for k in ("hoss.dev/ledger", "hoss.dev/op", "hoss.dev/uid")}, **o).items() if v is not None}}}
        self.assertTrue(seed_owned_ok(sa, crb, sec(), st, mk, 20004, "op-20004-e1", "L" * 8))
        self.assertFalse(seed_owned_ok(sa, crb, sec(**{"hoss.dev/uid": None}), st, mk, 20004, "op-20004-e1", "L" * 8))      # missing label
        self.assertFalse(seed_owned_ok(sa, crb, sec(**{"hoss.dev/uid": "20005"}), st, mk, 20004, "op-20004-e1", "L" * 8))   # wrong UID
        for il in (None, "", "M" * 8):
            self.assertFalse(seed_owned_ok(sa, crb, sec(), st, mk, 20004, "op-20004-e1", il), repr(il))

    def test_seed_pod_ready_requires_single_snapshot_with_real_ready(self):
        def pod(**st):
            return {"status": st}
        ok = pod(containerStatuses=[{"ready": True}], conditions=[{"type": "Ready", "status": "True"}])
        self.assertTrue(seed_pod_ready({"hjb-erin-20004": ok}, "hjb-erin-20004"))
        for label, pods in (("absent_statuses", {"hjb-erin-20004": pod(conditions=[{"type": "Ready", "status": "True"}])}),
                            ("empty_statuses", {"hjb-erin-20004": pod(containerStatuses=[], conditions=[{"type": "Ready", "status": "True"}])}),
                            ("not_ready_ctr", {"hjb-erin-20004": pod(containerStatuses=[{"ready": True}, {"ready": False}], conditions=[{"type": "Ready", "status": "True"}])}),
                            ("no_condition", {"hjb-erin-20004": pod(containerStatuses=[{"ready": True}])}),
                            ("cond_false", {"hjb-erin-20004": pod(containerStatuses=[{"ready": True}], conditions=[{"type": "Ready", "status": "False"}])}),
                            ("no_pod", {}), ("other_pod", {"hjb-alice-20001": ok}), ("extra_pod", {"hjb-erin-20004": ok, "hjb-alice-20001": ok}),
                            ("not_dict", None)):
            self.assertFalse(seed_pod_ready(pods, "hjb-erin-20004"), label)

    def test_seed_owned_ok_binds_labels_role_and_subject(self):
        st = {"ledger": "L" * 8, "op": "b" * 24}
        mk = {"ledger": "L" * 8, "op": "b" * 24}
        lab = {"hoss.dev/ledger": "L" * 8, "hoss.dev/op": "b" * 24, "hoss.dev/uid": "20004", "hoss.dev/epoch": "1"}
        sa = {"metadata": {"labels": dict(lab)}}
        crb = {"metadata": {"labels": dict(lab)}, "roleRef": {"name": "hoss-operator"},
               "subjects": [{"kind": "ServiceAccount", "name": "op-20004-e1", "namespace": "hoss-backend"}]}
        sec = {"metadata": {"labels": {k: lab[k] for k in ("hoss.dev/ledger", "hoss.dev/op", "hoss.dev/uid")}}}
        self.assertTrue(seed_owned_ok(sa, crb, sec, st, mk, 20004, "op-20004-e1", "L" * 8))
        bad = [(dict(sa, metadata={"labels": dict(lab, **{"hoss.dev/uid": "1"})}), crb, sec, st, mk),
               (sa, dict(crb, roleRef={"name": "cluster-admin"}), sec, st, mk),
               (sa, dict(crb, subjects=[]), sec, st, mk),
               (sa, crb, {"metadata": {"labels": {}}}, st, mk),
               (sa, crb, sec, st, dict(mk, ledger="M" * 8)), (sa, crb, sec, st, dict(mk, op="c" * 24)),
               (sa, crb, sec, {"ledger": "", "op": ""}, mk), (None, crb, sec, st, mk),
               (dict(sa, metadata={"labels": dict(lab, **{"hoss.dev/epoch": "2"})}), crb, sec, st, mk)]
        for i, a in enumerate(bad):
            self.assertFalse(seed_owned_ok(*a, 20004, "op-20004-e1", "L" * 8), i)

    def replay_snap(self, **o):
        s = {"marker_text": "m", "next_uid": "20005", "ident_dirs": ["alice", ".removed-erin.1"], "owned_sa": ["serviceaccount/a"],
             "owned_crb": ["clusterrolebinding/a"], "cred_secrets": ["secret/hjb-cred-20001"], "bundle_names": ["alice"], "pending": [],
             "seed_entry_present": False}
        s.update(o)
        return s

    def test_seed_replay_judge_rejects_unknown_and_equal_but_invalid(self):
        for k, v in (("next_uid", None), ("next_uid", ""), ("next_uid", "x"), ("seed_entry_present", None), ("seed_entry_present", 0),
                     ("ident_dirs", None), ("owned_sa", None), ("owned_crb", None), ("cred_secrets", None), ("bundle_names", None), ("pending", None),
                     ("ident_dirs", ["alice"]), ("ident_dirs", [".removed-erin.1"]), ("bundle_names", []), ("bundle_names", ["bob"]),
                     ("marker_text", None), ("marker_text", ""), ("seed_entry_present", True)):
            with self.subTest(k=k, v=str(v)):
                with self.assertRaises(AssertionError):
                    judge_seed_replay(self.replay_snap(**{k: v}), self.replay_snap(**{k: v}), "erin")
        with self.assertRaises(AssertionError):      # before-snapshot unknown while after is fine
            judge_seed_replay(self.replay_snap(next_uid=None), self.replay_snap(), "erin")
        # legitimately empty inventories are accepted
        e = dict(owned_sa=[], owned_crb=[], cred_secrets=[])
        self.assertTrue(judge_seed_replay(self.replay_snap(**e), self.replay_snap(**e), "erin")["no_new_uid"])

    def test_seed_replay_judge_rejects_every_resurrection_and_ambiguity(self):
        b = self.replay_snap()
        self.assertTrue(judge_seed_replay(b, self.replay_snap(), "erin")["no_new_uid"])
        for mut in ({"next_uid": "20006"}, {"ident_dirs": ["alice", ".removed-erin.1", "erin"]}, {"bundle_names": ["alice", "erin"]},
                    {"owned_sa": ["serviceaccount/a", "serviceaccount/n"]}, {"owned_crb": []}, {"cred_secrets": ["secret/x"]},
                    {"marker_text": "other"}, {"marker_text": None}, {"marker_text": ""}, {"pending": ["erin.add"]}, {"seed_entry_present": True}):
            with self.assertRaises(AssertionError, msg=str(mut)):
                judge_seed_replay(b, self.replay_snap(**mut), "erin")
        with self.assertRaises(AssertionError):
            judge_seed_replay(self.replay_snap(marker_text=None), self.replay_snap(marker_text=None), "erin")
        with self.assertRaises(AssertionError):      # incomplete snapshot
            judge_seed_replay(b, {k: v for k, v in b.items() if k != "pending"}, "erin")

    def test_seed_case_wiring_public_interface_order_scope_and_hygiene(self):
        import inspect
        body = inspect.getsource(TopologyRuntime.test_06c_seed_lifecycle_and_replay_real_cluster)
        helpers = inspect.getsource(TopologyRuntime._seed_snapshot) + inspect.getsource(TopologyRuntime._bundle)
        # public commands only: reconcile / remove; never the fixture seam, never a credential read, never a mocked production gate
        self.assertNotIn('self.topo("add"', body)
        for banned in ('"create", "token"', "FIXTURE_SEAM", "docker logs", '["token"]', "b64decode(sec", "mock", "patch("):
            self.assertNotIn(banned, body + helpers, banned)
        self.assertEqual(body.count('self.topo("reconcile"'), 3)      # seed, unchanged, replay
        self.assertEqual(body.count('self.topo("remove"'), 1)
        order = [body.index(x) for x in ('os.makedirs(os.path.join(sd, n), mode=0o700)', 'self.topo("reconcile"', "judge_seed_marker(", "judge_seed_delivery(",
                                         "judge_seed_noop(", 'self.topo("remove"', "judge_removal_receipt(", "judge_removal_disposal(",
                                         'os.makedirs(os.path.join(sd, n), mode=0o700, exist_ok=True)', "judge_seed_replay(", 'self.ev["seed"]')]
        self.assertEqual(order, sorted(order))
        self.assertLess(body.index("before, _n1 = self._seed_snapshot"), body.index("after, _n2 = self._seed_snapshot"))
        self.assertLess(body.index("after, _n2 = self._seed_snapshot"), body.index("judge_seed_noop("))
        # no pass label is written from a planned action: every recorded value comes from a judge or a real comparison
        self.assertIn("seed", EVIDENCE_KEYS)
        self.assertNotIn(SEED_NAME, [x for x, _ in IDENTITIES] + [INVALID_IDENTITY[0], PRODUCER_NAME, "bob"])
        i = RUNTIME_TESTS.index("test_06c_seed_lifecycle_and_replay_real_cluster")
        self.assertEqual((RUNTIME_TESTS[i - 1], RUNTIME_TESTS[i + 1]), ("test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete",
                                                                       "test_07_invalid_credential_never_ready_nothing_published"))
        self.assertIn("NOT installed/offline acceptance", body)
        self.assertIn("no independent post-removal api authentication probe", body.lower())
        # strict denial judging and single-snapshot readiness are what the case actually uses (no weak inline `rc != 0` refusal proof)
        for need in ("judge_ssh_denial(", "judge_seed_key_refused(", "seed_pod_ready(", "seed_owned_ok(", 'os.path.join(state, "ledger.id")'):
            self.assertIn(need, body, need)
        self.assertNotIn("rc != 0 and classify_ssh_failure", body)
        self.assertNotIn("assertNotEqual(norm_key_digest(keys_text)", body)
        self.assertIn('marker["key_sha256"], norm_key_digest(keys_text)', body)
        # the stale producer wording is corrected (production bound receipt exists; no independent authentication probe)
        pb = inspect.getsource(TopologyRuntime.test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete)
        self.assertNotIn("no plain-removal revocation proof", pb)
        self.assertIn("NO independent post-removal API authentication probe", pb)

    # ---- audit attribution (Docker-free): wiring, event judge, bounded observation, sanitization
    AUD_USER = "system:serviceaccount:hoss-backend:op-20003-e1"

    @staticmethod
    def aud_ev(**kw):
        e = {"kind": "Event", "stage": "ResponseComplete", "level": "Metadata", "verb": "list",
             "user": {"username": "system:serviceaccount:hoss-backend:op-20003-e1"}, "requestURI": "/api/v1/nodes",
             "objectRef": {"resource": "nodes", "apiVersion": "v1"}, "responseStatus": {"code": 200},
             "stageTimestamp": "2026-12-24T01:00:10.500000Z"}
        e.update(kw)
        return json.dumps(e).encode()

    SINCE = parse_audit_ts("2026-12-24T01:00:05Z")

    def test_audit_runtime_wiring_uses_shipped_policy_read_only_and_orders_before_ssh(self):
        import inspect
        boot = inspect.getsource(TopologyRuntime._bootstrap)
        self.assertIn("'audit-policy.yaml'", boot)
        self.assertIn("readonly", boot[boot.index("'audit-policy.yaml'"):boot.index("'audit-policy.yaml'") + 200])
        self.assertIn("*AUDIT_LOG_ARGS", boot)
        self.assertIn('"audit-policy.yaml"', boot)                       # hashed with the other inputs
        self.assertIn(f"audit-policy-file={AUDIT_POLICY_IN_K3S}", "".join(AUDIT_LOG_ARGS))
        self.assertTrue(any("audit-log-maxsize=" in a for a in AUDIT_LOG_ARGS) and any("audit-log-maxbackup=" in a for a in AUDIT_LOG_ARGS)
                        and any("audit-log-maxage=" in a for a in AUDIT_LOG_ARGS))
        self.assertTrue(AUDIT_LOG_IN_K3S.startswith("/run/"))            # private tmpfs of the owned container only
        body = inspect.getsource(TopologyRuntime.test_06c_seed_lifecycle_and_replay_real_cluster)
        order = [body.index(x) for x in ('self.topo("reconcile"', "seed_pod_ready(", "observe_audit(", "poll_ssh(lambda: self.ssh(n,", "judge_seed_delivery(")]
        self.assertEqual(order, sorted(order))
        pre = body[:body.index("observe_audit(")]
        self.assertNotIn("self.ssh(n", pre)                              # no SSH command for the seeded identity before the audit read
        self.assertIn('"exec", "-n", "hoss-backend", pod_name', body)    # the identity's own read, not admin impersonation
        self.assertNotIn("--as", body)
        self.assertNotIn("print(", inspect.getsource(judge_audit_attribution) + inspect.getsource(read_audit_tail) + inspect.getsource(observe_audit))

    def test_audit_judge_accepts_exactly_one_fresh_matching_event(self):
        r = judge_audit_attribution([self.aud_ev()], self.AUD_USER, self.SINCE)
        self.assertEqual(r, {"audit_event_matched": True, "matching_events": 1, "stale_excluded": 0, "failed_excluded": 0})
        r = judge_audit_attribution([b"not json", self.aud_ev(stageTimestamp="2026-12-24T01:00:01Z"), self.aud_ev(responseStatus={"code": 403}), self.aud_ev()],
                                    self.AUD_USER, self.SINCE)
        self.assertEqual((r["matching_events"], r["stale_excluded"], r["failed_excluded"]), (1, 1, 1))

    def test_audit_judge_rejects_every_non_matching_shape(self):
        other = {"username": "system:serviceaccount:hoss-backend:op-20004-e1"}
        for label, ev in (("admin", self.aud_ev(user={"username": "system:admin"})), ("other_user", self.aud_ev(user=other)),
                          ("legacy_group_user", self.aud_ev(user={"username": "system:serviceaccount:hoss-jumpbox:op-erin"})),
                          ("wrong_epoch", self.aud_ev(user={"username": "system:serviceaccount:hoss-backend:op-20003-e2"})),
                          ("get_verb", self.aud_ev(verb="get")), ("other_resource", self.aud_ev(objectRef={"resource": "pods"})),
                          ("single_node", self.aud_ev(objectRef={"resource": "nodes", "name": "n1"})),
                          ("other_group", self.aud_ev(objectRef={"resource": "nodes", "apiGroup": "metrics.k8s.io"})),
                          ("request_received", self.aud_ev(stage="RequestReceived")), ("wrong_level", self.aud_ev(level="Request")),
                          ("impersonated", self.aud_ev(impersonatedUser={"username": "x"})), ("failed", self.aud_ev(responseStatus={"code": 403})),
                          ("no_status", self.aud_ev(responseStatus=None)), ("stale", self.aud_ev(stageTimestamp="2026-12-24T01:00:01Z")),
                          ("bad_ts", self.aud_ev(stageTimestamp="garbage")), ("no_ts", self.aud_ev(stageTimestamp=None))):
            with self.subTest(label), self.assertRaises(AuditNoMatch):
                judge_audit_attribution([ev], self.AUD_USER, self.SINCE)
        with self.assertRaises(AuditNoMatch):
            judge_audit_attribution([], self.AUD_USER, self.SINCE)

    def test_audit_judge_ambiguous_and_body_evidence_are_unsafe(self):
        with self.assertRaises(AuditUnsafe):
            judge_audit_attribution([self.aud_ev(), self.aud_ev()], self.AUD_USER, self.SINCE)
        for k in AUDIT_BODY_KEYS:
            with self.assertRaises(AuditUnsafe):
                judge_audit_attribution([self.aud_ev(**{k: {"x": 1}})], self.AUD_USER, self.SINCE)
        for bad_user in ("system:admin", "", None, "system:serviceaccount:hoss-jumpbox:op-erin"):
            with self.assertRaises(AssertionError):
                judge_audit_attribution([self.aud_ev()], bad_user, self.SINCE)

    def test_audit_failures_and_results_never_carry_log_content(self):
        secret = "SENTINEL-SECRET-VALUE"
        lines = [self.aud_ev(user={"username": "system:serviceaccount:hoss-backend:op-20003-e1"}, annotations={"x": secret}, requestURI="/x/" + secret,
                             requestObject={"k": secret}), self.aud_ev(), self.aud_ev(auditID=secret)]
        for case in (lines[:1], lines[1:], lines[2:], [b"{" + secret.encode()]):
            try:
                r = judge_audit_attribution(case, self.AUD_USER, self.SINCE)
                self.assertTrue(secret not in json.dumps(r) and set(r) == {"audit_event_matched", "matching_events", "stale_excluded", "failed_excluded"})
            except AssertionError as e:
                self.assertNotIn(secret, str(e))
                self.assertNotIn(self.AUD_USER, str(e))

    def test_audit_tail_reader_fails_closed_and_is_bounded(self):
        class R:
            def __init__(self, rc, out): self.returncode, self.stdout = rc, out
        with self.assertRaises(AuditNoMatch):
            read_audit_tail(lambda *c: R(1, b""))
        with self.assertRaises(AuditNoMatch):
            read_audit_tail(lambda *c: R(0, b""))
        seen = []
        self.assertEqual(read_audit_tail(lambda *c: (seen.append(c), R(0, b"a\nb\n"))[1]), [b"a", b"b", b""])
        self.assertEqual(seen[0], ("tail", "-c", str(AUDIT_TAIL_BYTES), AUDIT_LOG_IN_K3S))
        self.assertEqual(read_audit_tail(lambda *c: R(0, b"cut\nfull\n"), limit=9), [b"full", b""])    # first (possibly cut) line dropped at the bound

    def test_audit_observation_is_bounded_retries_only_inconclusive(self):
        now = [0.0]
        clock, sleep = (lambda: now[0]), (lambda s: now.__setitem__(0, now[0] + s))
        calls = []

        def read():
            calls.append(now[0])
            return [self.aud_ev()] if now[0] >= 6 else []
        self.assertEqual(observe_audit(read, self.AUD_USER, self.SINCE, timeout=20, interval=2, sleep=sleep, clock=clock)["matching_events"], 1)
        self.assertEqual(calls, [0.0, 2.0, 4.0, 6.0])
        now[0] = 0.0
        with self.assertRaises(AuditNoMatch):
            observe_audit(lambda: [], self.AUD_USER, self.SINCE, timeout=5, interval=2, sleep=sleep, clock=clock)
        self.assertLessEqual(now[0], 8)                                  # bounded: gives up at the window end
        n = []
        with self.assertRaises(AuditUnsafe):
            observe_audit(lambda: (n.append(1), [self.aud_ev(), self.aud_ev()])[1], self.AUD_USER, self.SINCE, timeout=50, sleep=sleep, clock=clock)
        self.assertEqual(len(n), 1)                                      # ambiguous evidence is never retried

    # ---- operator limit measurement and positive workload (Docker-free)
    def test_expected_limits_match_the_shipped_settings(self):
        import importlib.util
        s = importlib.util.spec_from_file_location("hoss_broker_for_limits", os.path.join(IMG, "hoss_broker.py"))
        B = importlib.util.module_from_spec(s)
        s.loader.exec_module(B)
        self.assertEqual((FRONT_OP_LIMITS["nproc"], FRONT_OP_LIMITS["nofile"]), (str(B.OP_NPROC), str(B.OP_NOFILE)))
        self.assertEqual((FRONT_TRANSPORT_LIMITS["nproc"], FRONT_TRANSPORT_LIMITS["nofile"]), (str(B.TRANSPORT_NPROC), str(B.TRANSPORT_NOFILE)))
        self.assertEqual(TRANSPORT_UID, B.TRANSPORT_UID)
        be = open(os.path.join(IMG, "hoss-backend-entry")).read()
        self.assertIn("${HOSS_OP_NPROC:-%s}" % BACKEND_OP_LIMITS["nproc"], be)
        self.assertIn("${HOSS_OP_NOFILE:-%s}" % BACKEND_OP_LIMITS["nofile"], be)
        self.assertGreaterEqual(WORKLOAD_TASKS, 16)
        self.assertLess(WORKLOAD_TASKS, int(BACKEND_OP_LIMITS["nproc"]) - 12)

    def test_no_process_enumeration_or_cross_user_probe_remains(self):
        import inspect
        src = open(os.path.abspath(__file__)).read()
        for banned in ("LIMITS_" + "PROBE", "_front_" + "rows", "parse_limit_" + "rows", "judge_front_" + "limits", "kids(" + "1)",
                       "/proc/%d/" + "task", "/chil" + "dren"):
            self.assertNotIn(banned, src, banned)
        for fn in (TopologyRuntime.test_05b_operator_limits_measured_in_admitted_contexts,
                   TopologyRuntime.test_05c_positive_backend_workload_with_extra_session):
            s = inspect.getsource(fn)
            for banned in ('"exec"', "python3", "/proc", "docker"):
                self.assertNotIn(banned, s, (fn.__name__, banned))
        self.assertEqual(FRONT_LIMITS_STATUS["status"], "blocked")

    def test_backend_limit_judge_checks_soft_and_hard(self):
        good = "su=64\nhu=64\nsn=256\nhn=256\n"
        self.assertEqual(judge_backend_limits(good), {"nproc": ["64", "64"], "nofile": ["256", "256"]})
        for bad in ("su=16\nhu=64\nsn=256\nhn=256\n", "su=64\nhu=64\nsn=256\n", "su=64\nhu=unlimited\nsn=256\nhn=256\n", ""):
            with self.assertRaises(AssertionError, msg=bad):
                judge_backend_limits(bad)

    def test_workload_envelope_and_scripts(self):
        a = workload_argv("k", "kh", "10.0.0.1", "alice")
        self.assertIn("SESSION-UP", a[-1]); self.assertIn(f"-lt {WORKLOAD_TASKS}", a[-1]); self.assertIn("kill -0", a[-1])
        self.assertIn("LIVE", a[-1])
        for t in (0, 15, 41, 500):
            with self.assertRaises(ValueError):
                workload_argv("k", "kh", "10.0.0.1", "alice", tasks=t)
        for s in (29, 100000):
            with self.assertRaises(ValueError):
                workload_argv("k", "kh", "10.0.0.1", "alice", secs=s)
        f = finisher_argv("k", "kh", "10.0.0.1", "alice")[-1]
        self.assertIn(f"exit {FINISH_EXIT}", f); self.assertIn(f"exit {FINISH_TIMEOUT_EXIT}", f); self.assertIn("read -t", f)
        self.assertNotEqual(FINISH_EXIT, FINISH_TIMEOUT_EXIT)
        self.assertTrue(LIVE_MIN <= WORKLOAD_TASKS <= LIVE_MAX)

    def test_busy_refusal_requires_status_75_and_exact_diagnostic(self):
        self.assertTrue(judge_busy_refusal(75, "", BUSY_DIAG + "\n", 2.0))
        bad = ((75, "", "hoss-front: refused (identities)\n", 2.0),       # the other 75: identity cap
               (78, "", "hoss-front: refused (unavailable)\n", 2.0), (255, "", "Connection closed by remote host\n", 2.0),
               (124, "", "ssh timed out", 2.0), (255, "", "Permission denied (publickey).\n", 2.0),
               (255, "", "Host key verification failed.\n", 2.0), (1, "", "", 2.0), (0, "", "", 2.0),
               (75, "", "", 2.0), (75, "", BUSY_DIAG + "\nextra\n", 2.0), (75, "", "warning\n" + BUSY_DIAG + "\n", 2.0),
               (75, "x\n", BUSY_DIAG + "\n", 2.0), (75, "", BUSY_DIAG + "\n", 31.0), (75, "", "hoss-front: refused (busy) now\n", 2.0))
        for args in bad:
            with self.assertRaises(AssertionError, msg=args):
                judge_busy_refusal(*args)

    def test_live_count_range_expiry_and_finisher_judges(self):
        self.assertEqual(judge_live_count(20), 20)
        self.assertEqual((judge_live_count(16), judge_live_count(63)), (16, 63))
        for bad in (None, 0, 15, 64, 200, "20", True, -1):
            with self.assertRaises(AssertionError, msg=bad):
                judge_live_count(bad)
        check_not_near_expiry(0, 120, 99)
        with self.assertRaises(AssertionError):                           # early expiry: the workload is about to end on its own
            check_not_near_expiry(0, 120, 101)
        self.assertTrue(judge_finisher_exit(FINISH_EXIT))
        for rc in (0, 1, FINISH_TIMEOUT_EXIT, 75, 255, 124, 143):
            with self.assertRaises(AssertionError, msg=rc):
                judge_finisher_exit(rc)

    def test_workload_event_order_rejects_premature_reuse_and_missing_steps(self):
        self.assertTrue(judge_workload_events(list(WORKLOAD_ORDER)))
        ev = list(WORKLOAD_ORDER)
        i, j = ev.index("finisher_exit_relayed"), ev.index("reuse_admitted")
        swapped = ev[:]; swapped[i], swapped[j] = swapped[j], swapped[i]   # reuse before the relayed controlled exit
        for bad in (swapped, ev[:-1], ev + ["live_after_reuse"], [e for e in ev if e != "live_after_refusal"],
                    [e for e in ev if e != "finisher_exit_relayed"], ev[1:], []):
            with self.assertRaises(AssertionError, msg=bad):
                judge_workload_events(bad)

    def test_cleanup_failure_is_reported_and_sessions_are_reaped(self):
        class P:
            def __init__(self, fail=False): self.fail, self.killed, self.pid = fail, False, 7
            def poll(self): return None
            def kill(self): self.killed = True
            def wait(self, t):
                if self.fail: raise subprocess.TimeoutExpired("x", t)
        a, b = P(), P(fail=True)
        left = stop_sessions([a, b])
        self.assertTrue(a.killed and b.killed)                             # one failure never skips the others
        self.assertEqual(left, [7])
        with self.assertRaises(AssertionError):
            judge_cleanup(left)
        self.assertTrue(judge_cleanup(stop_sessions([P()])))

    def test_ack_reader_is_bounded_fresh_only_and_strict(self):
        import threading
        r, w = os.pipe()
        self.addCleanup(lambda: [os.close(x) for x in (r, w) if x >= 0])
        rd = AckReader(r)
        os.write(w, b"LIVE 3\nLIVE 4\n")                                   # stale acknowledgments are never reused
        t = threading.Timer(0.3, lambda: os.write(w, b"LIVE 20\n")); t.start()
        self.assertEqual(rd.next_live(5), 20)
        t.join()
        t0 = time.monotonic()
        self.assertIsNone(rd.next_live(1))                                 # missing count: bounded None, not a pass
        self.assertLess(time.monotonic() - t0, 3)
        t = threading.Timer(0.3, lambda: os.write(w, b"garbage\n")); t.start()
        self.assertIsNone(rd.next_live(5))                                 # malformed is not a count
        t.join()
        t = threading.Timer(0.3, lambda: os.write(w, b"LIVE 2x\n")); t.start()
        self.assertIsNone(rd.next_live(5))
        t.join()
        os.close(w)
        self.assertIsNone(rd.next_live(1))                                 # EOF (session ended early)
        w = -1

    def test_limit_and_workload_tests_wiring(self):
        import inspect
        self.assertLess(RUNTIME_TESTS.index("test_05_pid_namespaces_per_identity"), RUNTIME_TESTS.index("test_05b_operator_limits_measured_in_admitted_contexts"))
        self.assertLess(RUNTIME_TESTS.index("test_05c_positive_backend_workload_with_extra_session"), RUNTIME_TESTS.index("test_06_remove_replaces_all_pods_and_retires_uid"))
        b = inspect.getsource(TopologyRuntime.test_05b_operator_limits_measured_in_admitted_contexts)
        self.assertIn("judge_backend_limits(", b); self.assertIn("FRONT_LIMITS_STATUS", b)
        c = inspect.getsource(TopologyRuntime.test_05c_positive_backend_workload_with_extra_session)
        idx = [c.index(f'ev.append("{e}")') for e in WORKLOAD_ORDER]       # every step is recorded exactly where the order says
        self.assertEqual(idx, sorted(idx))
        for e in WORKLOAD_ORDER:
            self.assertEqual(c.count(f'ev.append("{e}")'), 1, e)
        self.assertLess(c.index("judge_workload_events(ev)"), c.index("finally:"))
        self.assertLess(c.index("fin.stdin.write"), c.index("judge_finisher_exit("))
        self.assertLess(c.index("judge_finisher_exit("), c.index('ev.append("reuse_admitted")'))
        self.assertEqual(c.count("judge_busy_refusal("), 2)
        self.assertNotIn("poll_ssh", c)                                     # reuse is ONE attempt, never a retry loop
        self.assertIn("stop_sessions(held)", c); self.assertIn("judge_cleanup(left)", c)
        for banned in ("range(100", "while True", "stress", "yes >", "xargs", "kill()"):
            self.assertNotIn(banned, c)
        for k in ("operator_limits", "workload"):
            self.assertIn(k, EVIDENCE_KEYS)

    def test_runtime_test_list_matches_methods(self):
        names = sorted(n for n in dir(TopologyRuntime) if n.startswith("test_"))
        self.assertEqual(names, sorted(RUNTIME_TESTS))

    # ---- run id ownership (Docker-free)
    def test_run_id_default_is_valid_hex_and_external_valid_is_used_verbatim(self):
        self.assertRegex(resolve_run_id({}), r"^[0-9a-f]{10}$")
        self.assertNotEqual(resolve_run_id({}), resolve_run_id({}))
        self.assertEqual(resolve_run_id({"HOSS_TOPO_RUN_ID": "0123456789"}), "0123456789")
        self.assertEqual(resolve_run_id({"HOSS_TOPO_RUN_ID": "abcdef0123"}), "abcdef0123")

    def test_invalid_external_run_ids_are_refused_not_normalised(self):
        for bad in ("", "ABCDEF0123", "abcdef012", "abcdef01234", "abcdef012g", "abcdef0123\n", " abcdef0123", "../abcdef01", "abc def012", "label=x,y"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    resolve_run_id({"HOSS_TOPO_RUN_ID": bad})

    class FakeState:
        def __init__(self):
            self.ev = {"schema": "s", "run": None, "tests": {}, "hashes": {}, "token": "SECRET-TOKEN-VALUE", "kubeconfig": "SECRET-KC"}

    def lifecycle(self, boot, cleanup, write=None, restore=None):
        st, calls = self.FakeState(), []
        w = write or (lambda: calls.append("write"))
        r = restore or (lambda: calls.append("restore"))
        err = None
        try:
            setup_with_evidence(st, boot, lambda: (calls.append("cleanup"), cleanup())[1], w, r)
        except BaseException as e:
            err = e
        return st, calls, err

    def test_invalid_run_id_refuses_before_any_docker_call_or_deletion(self):
        docker = []

        def boot():
            resolve_run_id({"HOSS_TOPO_RUN_ID": "NOT-VALID"})
            docker.append("would-touch-docker")      # unreachable
        st, calls, err = self.lifecycle(boot, lambda: cleanup_report(False, None, None))
        self.assertIsInstance(err, ValueError)
        self.assertEqual(docker, [])
        rep = st.ev["cleanup"]
        self.assertTrue(rep["skipped"] and rep["nothing_owned"])
        self.assertFalse(rep["verified_absent"])           # absence is never claimed for something we never owned
        self.assertEqual(rep["removed"], {})
        self.assertEqual(calls, ["restore", "cleanup", "write"])
        self.assertEqual(st.ev["outcome"], "setup_failed")

    def test_preexisting_label_objects_refuse_and_nothing_is_deleted(self):
        seen = []

        def run(*a, **k):
            seen.append(a)
            if "--filter" in a and a[1] == "ps":
                return self.R(0, b"foreign1\n")
            return self.R(0, b"")
        reaper = Reaper("abcdef0123", runner=run)
        owned = {"v": False}

        def boot():
            preflight_label_clear(reaper)
            owned["v"] = True
        st, calls, err = self.lifecycle(boot, lambda: cleanup_report(owned["v"], reaper, None))
        self.assertIsInstance(err, AssertionError)
        self.assertIn("collision", str(err))
        self.assertTrue(all("--filter" in a for a in seen), "enumeration only; no removal")
        self.assertTrue(st.ev["cleanup"]["skipped"])
        # a failed enumeration also refuses, deletes nothing
        seen.clear()
        bad = Reaper("abcdef0123", runner=lambda *a, **k: (seen.append(a), self.R(1, b"", b"daemon down"))[1])
        with self.assertRaises(QueryFailed):
            preflight_label_clear(bad)
        self.assertTrue(all("--filter" in a for a in seen))

    # ---- setup/cleanup failure evidence (Docker-free)
    def test_setup_failure_records_sanitized_evidence_preserves_error_and_restores(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as d:
            p = os.path.join(d, "ev.json")
            st = self.FakeState()
            st.run_id = "abcdef0123"
            calls = []

            def boot():
                raise RuntimeError("detail with SECRET-TOKEN-VALUE inside")
            rep0 = {"removed": {"container": 1}, "errors": [], "remaining": {}, "verified_absent": True}
            with self.assertRaises(RuntimeError) as cm:
                setup_with_evidence(st, boot, lambda: rep0, lambda: write_evidence(p, st.ev, st.run_id, st.ev["cleanup"]),
                                    lambda: calls.append("restore"))
            self.assertIn("detail", str(cm.exception))                 # the ORIGINAL error is what propagates
            self.assertEqual(calls, ["restore"])
            ev, cl = json.load(open(p)), json.load(open(p + ".cleanup.json"))
            self.assertEqual(ev["setup"], {"outcome": "failed", "error_type": "RuntimeError"})
            self.assertEqual(ev["outcome"], "setup_failed")
            self.assertEqual(cl["run"], "abcdef0123")
            self.assertTrue(cl["cleanup"]["verified_absent"])
            self.assertEqual(cl["cleanup"]["removed"], {"container": 1})
            blob = open(p).read() + open(p + ".cleanup.json").read()
            for leak in ("SECRET-TOKEN-VALUE", "SECRET-KC", "detail with"):
                self.assertNotIn(leak, blob)
            self.assertNotIn("setup_complete", ev)

    def test_cleanup_failure_never_masks_setup_error_and_is_not_absence(self):
        def boom():
            raise OSError("cleanup exploded")
        st, calls, err = self.lifecycle(lambda: (_ for _ in ()).throw(KeyError("orig")), boom)
        self.assertIsInstance(err, KeyError)                          # original, not the OSError
        rep = st.ev["cleanup"]
        self.assertFalse(rep["verified_absent"])
        self.assertEqual(rep["errors"], ["cleanup_exception:OSError"])
        self.assertIn("write", calls)                                 # evidence still written

    def test_evidence_write_failure_neither_masks_error_nor_skips_cleanup(self):
        def bad_write():
            raise OSError("disk full")
        st, calls, err = self.lifecycle(lambda: (_ for _ in ()).throw(ValueError("orig")), lambda: {"verified_absent": True, "errors": []}, write=bad_write)
        self.assertIsInstance(err, ValueError)
        self.assertIn("cleanup", calls)
        self.assertFalse(st.ev["cleanup"]["evidence_written"])
        self.assertTrue(st.ev["cleanup"]["verified_absent"])

    def test_restore_failure_does_not_mask_original_error(self):
        def bad_restore():
            raise RuntimeError("restore")
        st, calls, err = self.lifecycle(lambda: (_ for _ in ()).throw(ValueError("orig")), lambda: {"verified_absent": True, "errors": []}, restore=bad_restore)
        self.assertIsInstance(err, ValueError)
        self.assertEqual(calls, ["cleanup", "write"])

    def test_successful_setup_marks_complete_and_teardown_failure_is_unverified(self):
        st, calls, err = self.lifecycle(lambda: None, lambda: {})
        self.assertIsNone(err)
        self.assertEqual((st.ev["setup"], st.ev["setup_complete"]), ({"outcome": "ok"}, True))
        self.assertEqual(calls, [])                                   # nothing cleaned or written on success until teardown
        st.ev["tests"] = {"a": "pass", "b": "fail"}
        rep = finish(st, lambda: (_ for _ in ()).throw(RuntimeError("x")), lambda: None)
        self.assertFalse(rep["verified_absent"])
        self.assertEqual(st.ev["outcome"], "failed")
        st.ev["tests"] = {"a": "pass"}
        finish(st, lambda: {"verified_absent": True, "errors": []}, lambda: None)
        self.assertEqual(st.ev["outcome"], "passed")

    def test_evidence_is_whitelisted_and_every_fixture_key_is_covered(self):
        s = sanitized({"schema": "x", "token": "t", "kubeconfig": "k", "bundle": "b", "run": "r"})
        self.assertEqual(sorted(s), ["run", "schema"])
        src = open(os.path.abspath(__file__)).read()
        used = set(re.findall(r'\bev\["(\w+)"\]\s*=', src))
        self.assertTrue(used)
        self.assertEqual(used - EVIDENCE_KEYS, set())
        for banned in ("token", "kubeconfig", "key", "bundle", "bundle_json"):
            self.assertNotIn(banned, EVIDENCE_KEYS)

    def test_setup_validates_run_id_and_preflights_before_any_creation(self):
        import inspect
        src = inspect.getsource(TopologyRuntime.setUpClass)
        order = [src.index(x) for x in ("resolve_run_id()", "preflight_label_clear(", "cls.owned = True", "tempfile.mkdtemp", "cls._bootstrap()")]
        self.assertEqual(order, sorted(order))
        self.assertIn("setup_with_evidence(", src)


class _FakeDocker:
    """Docker-free runner: containers {cid: {"label": str, "running": bool}}; records every call; faults by flag."""
    class R:
        def __init__(self, rc=0, out=b"", err=b""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    def __init__(self, containers, **faults):
        self.c, self.calls, self.f, self.stopped = containers, [], faults, False

    def __call__(self, *a, timeout=60, **kw):
        self.calls.append((a, timeout))
        R = self.R
        if self.f.get("raise"):
            raise subprocess.TimeoutExpired(a, timeout)
        verb, args = a[1], a[2:]
        if verb == "container":                                   # `container ls -a --no-trunc --format .. --filter id=<cid>`
            if self.f.get("ls_fails"):
                return R(1, b"", b"Cannot connect to the Docker daemon")
            if self.f.get("ls_garbled"):
                return R(0, b"not-an-id\n")
            want = [x[3:] for x in args if x.startswith("id=")][0]
            return R(0, "".join(k + "\n" for k in self.c if k.startswith(want)).encode())
        cid = args[-1]
        c = self.c.get(cid)
        if verb == "inspect":
            if self.f.get("inspect_fails") or (self.f.get("inspect_fails_after_stop") and self.stopped):
                return R(1, b"", self.f.get("inspect_err", b"daemon down"))
            if c is None:
                return R(1, b"", self.f.get("inspect_err", b"Error: No such object: x"))
            if self.f.get("verify_garbled") and self.stopped:
                return R(0, b"maybe\n")
            rid = "d" * 64 if self.f.get("wrong_id") else cid
            status = self.f.get("status_after_stop") if (self.stopped and self.f.get("status_after_stop")) else ("running" if c["running"] else "exited")
            return R(0, f"{rid}|{c['label']}|{status}|{'true' if c['running'] else 'false'}\n".encode())
        if verb == "stop":
            self.stopped = True
            if self.f.get("stop_fails"):
                return R(1, b"", b"boom")
            if not self.f.get("survivor") and c is not None:
                c["running"] = False
            return R(0)
        raise AssertionError("unexpected docker verb " + verb)

    def verbs(self):
        return [c[0][1] for c in self.calls]


class ContainerCancelGuardTests(unittest.TestCase):
    RID, CID, OTHER = "0123456789", "a" * 64, "b" * 64

    def mk(self, **faults):
        d = _FakeDocker({self.CID: {"label": self.RID, "running": True}, self.OTHER: {"label": "ffffffffff", "running": True}}, **faults)
        return ContainerCancelGuard(self.RID, runner=d), d

    def reg(self, **faults):
        g, d = self.mk(**faults)
        g.register(self.CID)
        d.calls.clear()
        return g, d

    def test_invalid_run_id_and_ids_refused_without_any_query(self):
        for bad in ("", None, "XYZ", "0123456789a"):
            with self.assertRaises(ValueError):
                ContainerCancelGuard(bad, runner=_FakeDocker({}))
        g, d = self.mk()
        for bad in ("abc", "a" * 12, "A" * 64, "a" * 65, None, "a" * 63 + "g"):
            with self.assertRaises(CancelBlocked):
                g.register(bad)
        self.assertEqual(d.calls, [])

    def test_register_requires_matching_label_wrong_label_and_absent_block(self):
        g, d = self.mk()
        with self.assertRaises(CancelBlocked):
            g.register(self.OTHER)
        self.assertTrue(g.blocked)
        g2, _ = self.mk()
        with self.assertRaises(CancelBlocked):
            g2.register("c" * 64)          # not present
        g3, _ = self.mk(inspect_fails=True)
        with self.assertRaises(CancelBlocked):
            g3.register(self.CID)
        self.assertTrue(g3.blocked and not g3.teardown_allowed())

    def test_success_path_leaves_container_alone_and_teardown_not_yet_proven(self):
        g, d = self.reg()
        self.assertEqual(g.guarded(lambda: 7), 7)
        self.assertEqual(d.calls, [])
        self.assertFalse(g.blocked)
        self.assertFalse(g.teardown_allowed())      # a registered live container is never teardown-ready without a verified stop

    def test_interruption_fail_stops_verifies_preserves_original_and_blocks_reuse(self):
        for exc in (_Deadline("outer"), KeyboardInterrupt(), RuntimeError("boom")):
            g, d = self.reg()
            def attempt(e=exc):
                raise e
            with self.assertRaises(type(exc)) as cm:
                g.guarded(attempt)
            self.assertIs(cm.exception, exc)
            self.assertEqual(d.verbs(), ["inspect", "stop", "inspect"])
            self.assertTrue(g.teardown_allowed() and g.blocked and g.errors == [])
            self.assertFalse(d.c[self.CID]["running"])
            self.assertTrue(d.c[self.OTHER]["running"])                       # only the owned id was touched
            self.assertTrue(all(c[0][-1] == self.CID for c in d.calls))
            self.assertTrue(all(c[1] <= 40 for c in d.calls))                 # every call bounded
            with self.assertRaises(CancelBlocked):
                g.guarded(lambda: 1)                                          # refuses relaunch/reuse
            with self.assertRaises(CancelBlocked):
                g.register(self.CID)

    def test_timeout_or_lost_transport_result_is_uncertain_and_fail_stops(self):
        g, d = self.reg()
        with self.assertRaises(CancelBlocked):
            g.guarded(lambda: 124, uncertain=lambda rc: rc in (124, 255))
        self.assertTrue(g.teardown_allowed() and g.blocked)
        self.assertFalse(d.c[self.CID]["running"])

    def test_mismatched_label_never_stops_and_forbids_teardown(self):
        g, d = self.reg()
        d.c[self.CID]["label"] = "ffffffffff"
        with self.assertRaises(RuntimeError):
            g.guarded(lambda: (_ for _ in ()).throw(RuntimeError("x")))
        self.assertNotIn("stop", d.verbs())
        self.assertFalse(g.teardown_allowed())
        self.assertIn("ownership_mismatch", g.errors)
        self.assertTrue(d.c[self.CID]["running"])

    def test_failed_query_never_stops_and_forbids_teardown(self):
        g, d = self.reg()
        d.f["inspect_fails"] = True
        with self.assertRaises(RuntimeError):
            g.guarded(lambda: (_ for _ in ()).throw(RuntimeError("x")))
        self.assertNotIn("stop", d.verbs())
        self.assertFalse(g.teardown_allowed())
        self.assertIn("ownership_unknown", g.errors)

    def test_failed_stop_survivor_garbled_and_runner_exception_fail_closed(self):
        for fault, cat in (("stop_fails", "stop_failed"), ("survivor", "survivor"), ("verify_garbled", "verify_failed")):
            g, d = self.reg(**{fault: True})
            with self.assertRaises(RuntimeError):
                g.guarded(lambda: (_ for _ in ()).throw(RuntimeError("x")))
            self.assertFalse(g.teardown_allowed(), fault)
            self.assertIn(cat, g.errors)
            with self.assertRaises(CancelBlocked):
                g.guarded(lambda: 1)
        g, d = self.reg()
        d.f["raise"] = True
        with self.assertRaises(RuntimeError) as cm:
            g.guarded(lambda: (_ for _ in ()).throw(RuntimeError("orig")))
        self.assertEqual(str(cm.exception), "orig")                         # the runner's own TimeoutExpired never masks the original
        self.assertFalse(g.teardown_allowed())

    def test_failed_stop_that_nevertheless_stopped_is_verified_independently(self):
        g, d = self.reg()
        real = d.__call__
        def flaky(*a, **kw):
            r = real(*a, **kw)
            if a[1] == "stop":
                return _FakeDocker.R(1, b"", b"error but stopped")
            return r
        g.runner = flaky
        with self.assertRaises(RuntimeError):
            g.guarded(lambda: (_ for _ in ()).throw(RuntimeError("x")))
        self.assertTrue(g.teardown_allowed())
        self.assertIn("stop_failed", g.errors)                              # recorded, yet verification (not the stop status) decides

    def test_repeat_cleanup_is_idempotent_and_container_already_absent_is_verified(self):
        g, d = self.reg()
        self.assertTrue(g.fail_stop())
        n = len(d.calls)
        self.assertTrue(g.fail_stop())
        self.assertEqual(len(d.calls), n)                                   # no second stop
        g2, d2 = self.reg()
        del d2.c[self.CID]
        self.assertTrue(g2.fail_stop())
        self.assertNotIn("stop", d2.verbs())
        self.assertTrue(g2.teardown_allowed())

    def test_retry_after_failed_verification_can_succeed_but_guard_stays_blocked(self):
        g, d = self.reg(survivor=True)
        self.assertFalse(g.fail_stop())
        d.f["survivor"] = False
        self.assertTrue(g.fail_stop())
        self.assertTrue(g.teardown_allowed())
        with self.assertRaises(CancelBlocked):
            g.guarded(lambda: 1)

    # --- positive-evidence regressions: stderr text is never evidence of absence or of a stop ---------------------------------------
    DOWN = b"Cannot connect to the Docker daemon: No such file or directory"

    def boom(self):
        raise RuntimeError("x")

    def test_inspect_failure_before_stop_with_daemon_message_is_never_teardown_ready(self):
        for ls_fails in (True, False):
            g, d = self.reg(stop_fails=True)
            d.f.update(inspect_fails=True, inspect_err=self.DOWN, ls_fails=ls_fails)    # rc 1 + "No such file" text: NOT absence
            with self.assertRaises(RuntimeError):
                g.guarded(self.boom)
            self.assertFalse(g.teardown_allowed(), ls_fails)
            self.assertFalse(g.fail_stop())
            self.assertNotIn("stop", d.verbs())                                  # not provably ours => never stopped
            self.assertTrue(d.c[self.CID]["running"] and g.blocked)

    def test_verification_failure_after_failed_stop_is_never_teardown_ready(self):
        for ls in ({"ls_fails": True}, {"ls_garbled": True}, {}):               # {}: enumeration succeeds and STILL lists the running container
            g, d = self.reg(stop_fails=True, survivor=True)
            d.f.update(inspect_fails_after_stop=True, inspect_err=self.DOWN, **ls)
            with self.assertRaises(RuntimeError):
                g.guarded(self.boom)
            self.assertFalse(g.teardown_allowed(), ls)
            self.assertIn("verify_failed", g.errors)
            self.assertIn("stop_failed", g.errors)
            self.assertTrue(d.c[self.CID]["running"])

    def test_absence_needs_failed_inspect_plus_successful_enumeration_without_the_id(self):
        g, d = self.reg(stop_fails=True)                                        # positive control: really gone after a failed stop
        d.f.update(inspect_fails_after_stop=True)
        orig = d.__call__
        def gone(*a, **kw):
            r = orig(*a, **kw)
            if a[1] == "stop":
                d.c.pop(self.CID, None)
            return r
        g.runner = gone
        with self.assertRaises(RuntimeError):
            g.guarded(self.boom)
        self.assertTrue(g.teardown_allowed())
        self.assertIn("container", d.verbs())

    def test_wrong_returned_id_or_non_terminal_state_is_not_a_verified_stop(self):
        g, d = self.reg()
        d.f["wrong_id"] = True
        self.assertFalse(g.fail_stop())
        self.assertNotIn("stop", d.verbs())
        self.assertFalse(g.teardown_allowed())
        for st in ("paused", "restarting", "created"):
            g, d = self.reg(status_after_stop=st)
            self.assertFalse(g.fail_stop(), st)
            self.assertFalse(g.teardown_allowed(), st)

    def test_uncertain_classifier_raising_fail_stops_blocks_and_preserves_original(self):
        g, d = self.reg()
        def uncertain(result):
            raise TimeoutError("classifier")
        with self.assertRaises(TimeoutError):
            g.guarded(lambda: 1, uncertain=uncertain)
        self.assertTrue(g.blocked and g.teardown_allowed())
        self.assertFalse(d.c[self.CID]["running"])
        with self.assertRaises(CancelBlocked):
            g.guarded(lambda: 2)                                                # no second guarded call
        g2, d2 = self.reg(stop_fails=True, survivor=True)
        with self.assertRaises(TimeoutError):
            g2.guarded(lambda: 1, uncertain=uncertain)
        self.assertFalse(g2.teardown_allowed())
        with self.assertRaises(CancelBlocked):
            g2.guarded(lambda: 2)

    def test_interrupted_registration_stays_untrusted_and_blocked(self):
        g, d = self.mk()
        def interrupted(*a, **kw):
            raise KeyboardInterrupt()
        g.runner = interrupted
        with self.assertRaises(KeyboardInterrupt):
            g.register(self.CID)
        self.assertTrue(g.blocked and not g.trusted)
        self.assertIn("register_interrupted", g.errors)
        with self.assertRaises(CancelBlocked):
            g.guarded(lambda: 1)
        with self.assertRaises(CancelBlocked):
            g.register(self.CID)
        self.assertFalse(g.teardown_allowed())

    def test_guard_source_never_infers_from_stderr(self):
        import inspect
        src = inspect.getsource(ContainerCancelGuard)
        self.assertNotIn("stderr", src)
        self.assertNotIn("No such", src)

    def test_guard_is_disconnected_and_never_logs_or_launches(self):
        import inspect
        src = inspect.getsource(ContainerCancelGuard)
        for banned in ("print(", "logging", "os.kill", "killpg", "subprocess.Popen", '"exec"', '"run"', '"rm"', '"kill"', "docker ps"):
            self.assertNotIn(banned, src)
        self.assertNotIn("ContainerCancelGuard", inspect.getsource(TopologyRuntime))
        self.assertNotIn("ContainerCancelGuard", inspect.getsource(ControllerToolsetWiring))


class _TopDocker(_FakeDocker):
    """_FakeDocker plus `docker top`: .top is the output text (or a callable returning it); faults: top_fails, top_raises."""
    HDR = "PID                 ARGS\n"

    def __init__(self, containers, top=None, **faults):
        super().__init__(containers, **faults)
        self.top = top

    def __call__(self, *a, timeout=60, **kw):
        if len(a) > 1 and a[1] == "top":
            self.calls.append((a, timeout))
            if self.f.get("top_raises"):
                raise subprocess.TimeoutExpired(a, timeout)
            if self.f.get("top_fails"):
                return self.R(1, b"", b"x")
            t = self.top() if callable(self.top) else self.top
            return self.R(0, (t or "").encode())
        return super().__call__(*a, timeout=timeout, **kw)


class _FakeRuns:
    """OwnedRuns stand-in. mode: 'timeout' (observer runs, then client timeout), 'complete', 'raise' (RuntimeError), 'no_observe'."""
    def __init__(self, mode="timeout", argv_override=None):
        self.mode, self.calls, self.procs, self.live, self.argv_override = mode, [], [], [], argv_override

    def active(self):
        return list(self.live)

    def run(self, argv, env, timeout, on_started=None):
        self.calls.append((list(argv), dict(env), timeout))
        if self.mode == "raise":
            raise RuntimeError("unrelated")
        if on_started is not None and self.mode != "no_observe":
            on_started()
        if self.mode == "complete":
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise subprocess.TimeoutExpired(self.argv_override or argv, timeout)


class ExecCancellationProbeTests(unittest.TestCase):
    RID, CID, OTHER = "0123456789", "a" * 64, "b" * 64
    SEEN = _TopDocker.HDR + "1   sleep 3600\n4242   sleep " + PROBE_SLEEP + "\n"
    NOTSEEN = _TopDocker.HDR + "1   sleep 3600\n"

    def mk(self, top=None, **faults):
        d = _TopDocker({self.CID: {"label": self.RID, "running": True}, self.OTHER: {"label": "ffffffffff", "running": True}},
                       top=self.SEEN if top is None else top, **faults)
        g = ContainerCancelGuard(self.RID, runner=d)
        g.register(self.CID)
        d.calls.clear()
        return g, d

    class Clock:
        """Deterministic monotonic clock: advances only via sleep()/advance(); finite call protection so a regression fails, never hangs."""
        def __init__(self, limit=200):
            self.t, self.calls, self.sleeps, self.limit = 0.0, 0, [], limit

        def __call__(self):
            self.calls += 1
            if self.calls > self.limit:
                raise AssertionError("clock called too often: unbounded observation loop")
            return self.t

        def sleep(self, s):
            self.sleeps.append(s)
            if len(self.sleeps) > self.limit:
                raise AssertionError("too many pauses: unbounded observation loop")
            self.t += s

        def advance(self, s):
            self.t += s

    def go(self, g, runs, clk=None):
        clk = clk or self.Clock()
        return probe_exec_cancellation(g, runs, clock=clk, sleep=clk.sleep)

    def test_failed_query_is_refused_immediately_and_cannot_be_followed_by_a_pass(self):
        class Flaky(_TopDocker):
            n = 0
            def __call__(self, *a, timeout=60, **kw):
                if len(a) > 1 and a[1] == "top":
                    Flaky.n += 1
                    if Flaky.n == 1:
                        self.calls.append((a, timeout))
                        return self.R(1, b"", b"x")
                return super().__call__(*a, timeout=timeout, **kw)
        d = Flaky({self.CID: {"label": self.RID, "running": True}}, top=self.SEEN)
        g = ContainerCancelGuard(self.RID, runner=d)
        g.register(self.CID)
        d.calls.clear()
        clk = self.Clock()
        with self.assertRaises(CancelProbeFailed) as cm:
            self.go(g, _FakeRuns("timeout"), clk)
        self.assertEqual(str(cm.exception), "observation_unavailable")
        self.assertEqual(Flaky.n, 1)                                  # no retry into a valid result
        self.assertEqual(clk.sleeps, [])
        self.assertTrue(g.blocked and g.teardown_allowed())

    def test_absent_sleep_terminates_within_budget_and_fail_stops(self):
        g, d = self.mk(top=self.NOTSEEN)
        clk = self.Clock()
        with self.assertRaises(CancelProbeFailed) as cm:
            self.go(g, _FakeRuns("timeout"), clk)
        self.assertEqual(str(cm.exception), "sleep_not_observed")
        self.assertLessEqual(clk.t, PROBE_OBSERVE_SECS + 1e-9)
        self.assertLessEqual(sum(clk.sleeps), PROBE_OBSERVE_SECS + 1e-9)
        self.assertTrue(g.blocked and g.teardown_allowed())

    def test_late_response_is_refused_even_when_it_shows_the_sleep(self):
        clk = self.Clock()
        for jump in (12.0, float(PROBE_OBSERVE_SECS)):                # far late, and EXACTLY at the boundary
            clk = self.Clock()
            g, d = self.mk(top=lambda: clk.advance(jump) or self.SEEN)
            with self.assertRaises(CancelProbeFailed) as cm:
                self.go(g, _FakeRuns("timeout"), clk)
            self.assertEqual(str(cm.exception), "sleep_not_observed", jump)
            self.assertTrue(g.blocked and g.teardown_allowed(), jump)
            self.assertFalse(d.c[self.CID]["running"], jump)          # verified fail-stop
            self.assertEqual(d.verbs().count("top"), 1)

    def test_timely_positive_just_inside_the_budget_passes(self):
        clk = self.Clock()
        g, d = self.mk(top=lambda: clk.advance(PROBE_OBSERVE_SECS - 0.5) or self.SEEN)
        self.assertEqual(self.go(g, _FakeRuns("timeout"), clk)["observed"], True)

    def test_query_timeout_and_pause_are_capped_by_remaining_budget(self):
        def run_case(first_query_secs):
            # fresh clock, guard and docker double per case; the FIRST top query consumes first_query_secs, later ones consume nothing
            clk = self.Clock()
            state = {"n": 0}
            def top():
                state["n"] += 1
                if state["n"] == 1:
                    clk.advance(first_query_secs)
                return self.NOTSEEN
            g, d = self.mk(top=top)
            with self.assertRaises(CancelProbeFailed) as cm:
                self.go(g, _FakeRuns("timeout"), clk)
            self.assertEqual(str(cm.exception), "sleep_not_observed")
            tops = [t for a, t in d.calls if len(a) > 1 and a[1] == "top"]
            self.assertTrue(g.blocked and g.teardown_allowed())
            self.assertFalse(d.c[self.CID]["running"])                 # verified fail-stop
            self.assertAlmostEqual(clk.t, PROBE_OBSERVE_SECS, places=6)   # expired exactly at the budget, never past it
            self.assertLessEqual(clk.t, PROBE_OBSERVE_SECS + 1e-9)
            return tops, clk.sleeps

        # A: first query leaves 0.1s; the capped last pause consumes it; expiry must NOT be followed by any query
        tops, pauses = run_case(PROBE_OBSERVE_SECS - 0.1)
        self.assertEqual(len(tops), 1, tops)
        self.assertAlmostEqual(tops[0], PROBE_OBSERVE_SECS, places=6)
        self.assertEqual(len(pauses), 1, pauses)
        self.assertAlmostEqual(pauses[0], 0.1, places=6)

        # B: first query leaves 0.5s; the polling pause leaves 0.25s for exactly one further query (timeout capped to 0.25), then expiry
        tops, pauses = run_case(PROBE_OBSERVE_SECS - 0.5)
        self.assertEqual(len(tops), 2, tops)
        self.assertAlmostEqual(tops[0], PROBE_OBSERVE_SECS, places=6)
        self.assertAlmostEqual(tops[1], 0.25, places=6)
        self.assertEqual(len(pauses), 2, pauses)
        self.assertAlmostEqual(pauses[0], 0.25, places=6)
        self.assertAlmostEqual(pauses[1], 0.25, places=6)

    def test_positive_control_observed_timeout_stops_same_container_reaped_reuse_refused(self):
        g, d = self.mk()
        runs = _FakeRuns("timeout")
        self.assertEqual(self.go(g, runs), {"observed": True, "stopped": True, "client_reaped": True, "reuse_refused": True})
        self.assertEqual(runs.calls, [(["docker", "exec", self.CID, "sleep", PROBE_SLEEP], probe_env(), PROBE_CLIENT_SECS)])
        self.assertLess(PROBE_OBSERVE_SECS, PROBE_CLIENT_SECS)
        self.assertEqual(d.verbs(), ["top", "inspect", "stop", "inspect"])
        self.assertTrue(all(c[0][-1] in (self.CID, "pid,args") for c in d.calls))
        self.assertFalse(d.c[self.CID]["running"])
        self.assertTrue(d.c[self.OTHER]["running"])
        with self.assertRaises(CancelBlocked):
            g.guarded(lambda: 1)

    def test_environment_is_a_fixed_allowlist_and_argv_is_fixed(self):
        env = probe_env({"PATH": "/p", "HOME": "/h", "LD_PRELOAD": "/x", "DOCKER_HOST": "unix:///s", "SECRET": "1"})
        self.assertEqual(env, {"PATH": "/p", "HOME": "/h", "DOCKER_HOST": "unix:///s"})
        for bad in ("abc", "A" * 64, None, "a" * 12):
            with self.assertRaises(CancelProbeFailed):
                probe_argv(bad)

    def test_missing_observation_disproves_and_fail_stops(self):
        for top, runs_mode, cat in ((self.NOTSEEN, "timeout", "sleep_not_observed"), (self.SEEN, "no_observe", "sleep_not_observed")):
            g, d = self.mk(top=top)
            with self.assertRaises(CancelProbeFailed) as cm:
                self.go(g, _FakeRuns(runs_mode))
            self.assertEqual(str(cm.exception), cat)
            self.assertTrue(g.blocked and g.teardown_allowed())          # still fail-stopped, never left running

    def test_garbled_failed_or_raising_or_duplicate_observation_disproves(self):
        cases = (("garbled", dict(top="nonsense\n")), ("badrow", dict(top=_TopDocker.HDR + "x sleep\n")), ("failed", dict(top_fails=True)),
                 ("raises", dict(top_raises=True)), ("dup", dict(top=self.SEEN + "4343   sleep " + PROBE_SLEEP + "\n")))
        for label, kw in cases:
            g, d = self.mk(**kw)
            with self.assertRaises(CancelProbeFailed, msg=label):
                self.go(g, _FakeRuns("timeout"))
            self.assertTrue(g.blocked, label)

    def test_pid1_or_similar_sleep_does_not_count_as_observation(self):
        self.assertEqual(count_probe_sleeps(self.NOTSEEN), 0)
        self.assertEqual(count_probe_sleeps(_TopDocker.HDR + "1   sleep " + PROBE_SLEEP + "0\n2   sh -c sleep " + PROBE_SLEEP + "\n"), 0)
        self.assertEqual(count_probe_sleeps(self.SEEN), 1)

    def test_unexpected_completion_is_disproof_and_fail_stops(self):
        g, d = self.mk()
        with self.assertRaises(CancelProbeFailed) as cm:
            self.go(g, _FakeRuns("complete"))
        self.assertEqual(str(cm.exception), "unexpected_completion")
        self.assertTrue(g.blocked and g.teardown_allowed())

    def test_timeout_from_another_command_is_not_accepted(self):
        g, d = self.mk()
        with self.assertRaises(CancelProbeFailed) as cm:
            self.go(g, _FakeRuns("timeout", argv_override=["docker", "exec", self.OTHER, "sleep", PROBE_SLEEP]))
        self.assertEqual(str(cm.exception), "timeout_from_other_command")

    def test_survivor_or_unverified_stop_disproves(self):
        for faults in (dict(survivor=True), dict(stop_fails=True, survivor=True), dict(verify_garbled=True), dict(status_after_stop="paused")):
            g, d = self.mk(**faults)
            with self.assertRaises(CancelProbeFailed) as cm:
                self.go(g, _FakeRuns("timeout"))
            self.assertEqual(str(cm.exception), "stop_not_verified", faults)
            self.assertFalse(g.teardown_allowed())

    def test_mismatched_label_wrong_target_never_stops(self):
        g, d = self.mk()
        d.c[self.CID]["label"] = "ffffffffff"
        with self.assertRaises(CancelProbeFailed):
            self.go(g, _FakeRuns("timeout"))
        self.assertNotIn("stop", d.verbs())
        self.assertFalse(g.teardown_allowed())

    def test_unreaped_client_disproves(self):
        g, d = self.mk()
        runs = _FakeRuns("timeout")
        runs.live = [1234]
        with self.assertRaises(CancelProbeFailed) as cm:
            self.go(g, runs)
        self.assertEqual(str(cm.exception), "client_not_reaped")

    def test_blocked_unregistered_or_reused_guard_refuses_before_any_launch(self):
        g, d = self.mk()
        g.blocked = True
        runs = _FakeRuns("timeout")
        with self.assertRaises(CancelProbeFailed) as cm:
            self.go(g, runs)
        self.assertEqual(str(cm.exception), "guard_blocked")
        self.assertEqual(runs.calls, [])
        g2 = ContainerCancelGuard(self.RID, runner=_TopDocker({}))
        with self.assertRaises(CancelProbeFailed):
            self.go(g2, runs)                                              # no cid => not a full id
        self.assertEqual(runs.calls, [])
        g3, _ = self.mk()
        self.go(g3, _FakeRuns("timeout"))
        r2 = _FakeRuns("timeout")
        with self.assertRaises(CancelProbeFailed):
            self.go(g3, r2)                                                 # second probe: guard permanently blocked
        self.assertEqual(r2.calls, [])

    def test_unrelated_exceptions_pass_through_unchanged_after_fail_stop(self):
        for exc_mode, typ in (("raise", RuntimeError),):
            g, d = self.mk()
            with self.assertRaises(typ) as cm:
                self.go(g, _FakeRuns(exc_mode))
            self.assertEqual(str(cm.exception), "unrelated")
            self.assertTrue(g.teardown_allowed() and g.blocked)
        g, d = self.mk()
        class Boom(_FakeRuns):
            def run(self, *a, **kw):
                raise _Deadline("outer")
        with self.assertRaises(_Deadline):
            self.go(g, Boom())
        self.assertTrue(g.teardown_allowed())

    def test_real_owned_runs_client_is_reaped_with_fake_docker_binary(self):
        # real OwnedRuns + a fake `docker` script on PATH (benign sleep in its own session); the guard's runner stays fake.
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            b = os.path.join(td, "docker")
            with open(b, "w") as f:
                f.write('#!/bin/sh\n[ "$1" = exec ] && exec /bin/sleep 30\nexit 1\n')
            os.chmod(b, 0o700)
            old = os.environ.get("PATH", "")
            os.environ["PATH"] = td   # private dir only: no fall-through to a real docker on the ambient PATH
            self.addCleanup(os.environ.__setitem__, "PATH", old)
            g, d = self.mk()
            runs = OwnedRuns()
            self.addCleanup(runs.close)
            import sys
            import unittest.mock as um
            with um.patch.object(sys.modules[__name__], "PROBE_CLIENT_SECS", 2):
                res = probe_exec_cancellation(g, runs, clock=time.monotonic, sleep=lambda s: None)
            self.assertTrue(res["client_reaped"])
            self.assertEqual(runs.active(), [])
            self.assertEqual(runs.procs, [])

    def test_probe_is_inert_never_default_and_never_leaks_output(self):
        import inspect
        src = inspect.getsource(probe_exec_cancellation) + inspect.getsource(observe_probe_sleep) + inspect.getsource(probe_argv)
        for banned in ("print(", "logging", "os.kill", "killpg", "subprocess.Popen", '"run"', '"rm"', '"kill"', "shell=True", "stderr"):
            self.assertNotIn(banned, src)
        for cls in (TopologyRuntime, ControllerToolsetWiring):
            self.assertNotIn("probe_exec_cancellation", inspect.getsource(cls))
        self.assertNotIn("probe_exec_cancellation", inspect.getsource(setup_with_evidence))


@unittest.skipUnless(ON, "set HOSS_TOPO_RUNTIME=1 (needs docker, ssh, ssh-keygen, jq, flock, verified kubectl + hhfctl)")
class TopologyRuntime(unittest.TestCase):
    ev = {}

    # ---------------------------------------------------------------- fixture lifecycle
    def run(self, result=None):
        before = (len(result.failures) + len(result.errors) + len(result.skipped)) if result is not None else 0
        out = super().run(result)
        if result is not None:
            after = len(result.failures) + len(result.errors) + len(result.skipped)
            type(self).ev.setdefault("tests", {})[self._testMethodName] = "pass" if after == before else "fail"
        return out

    @classmethod
    def setUpClass(cls):
        cls.run_id = cls.reaper = cls.fx = None
        cls.owned_runs = OwnedRuns()   # helper subprocesses (e.g. removal) this fixture started; terminated+reaped before any cleanup
        cls.session_procs = []      # benign SSH sessions started by the lifecycle test; always killed in cleanup
        cls.owned = False           # becomes True only after every collision/ownership preflight passed (nothing created before)
        cls.tracked_backing = None  # None until a parent image is staged this run (reset per run; no adoption); then the tracked identities
        cls.loop_observer = None    # injectable in tests; default is the read-only LinuxLoopObserver
        cls.ev = {"schema": "hoss.topology-runtime-evidence/v1", "installed": False, "run": None, "base": BASE, "k3s_image": K3S_IMAGE,
                  "kubectl_sha256": KUBECTL_SHA256, "hhfctl_sha256": HHFCTL_SHA256, "hashes": {}, "tests": {}, "created_container_ids": [],
                  "limits": ["bootstrap needs registry egress (pinned images + k3s system images): NOT offline acceptance",
                             "externally minted credentials: no revocation/refresh/audit/host-agent/installer/reboot/Flatcar/8-identity/capacity claims"]}
        cls._old = signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(_Deadline("outer deadline")))
        signal.alarm(DEADLINE)

        def boot():
            cls.run_id = resolve_run_id()            # validated before any docker call / mutation
            cls.ev["run"] = cls.run_id
            cls.lbl = f"{LABEL_KEY}={cls.run_id}"
            cls.k3s, cls.net = f"hossjb-topo-k3s-{cls.run_id}", f"hossjb-topo-net-{cls.run_id}"
            cls.reaper = Reaper(cls.run_id)
            for tool in ("docker", "ssh", "ssh-keygen", "jq", "flock", "bash", "kubectl"):
                if not shutil.which(tool):
                    raise AssertionError(f"HOSS_TOPO_RUNTIME=1 requires {tool} (no skip when opted in)")
            cls.kubectl_src = shutil.which("kubectl")
            if sha(cls.kubectl_src) != KUBECTL_SHA256:
                raise AssertionError("kubectl on PATH does not match the pinned sha256")
            cls.hhfctl_src = os.environ.get("HOSS_TOPO_HHFCTL", "")
            if not cls.hhfctl_src or not os.path.isfile(cls.hhfctl_src) or sha(cls.hhfctl_src) != HHFCTL_SHA256:
                raise AssertionError("HOSS_TOPO_HHFCTL must point to the verified hhfctl binary (sha256 mismatch or missing)")
            require_source_match(cls.ev, source_identity())
            preflight_label_clear(cls.reaper)
            for kind, ref in (("image", BACKEND_IMAGE), ("image", FRONT_IMAGE), ("container", cls.k3s), ("network", cls.net)):
                if not absent(kind, ref):
                    raise AssertionError(f"collision: {kind} {ref.split(':')[0]} already exists; refusing to touch it")
            cls.owned = True
            cls.fx = tempfile.mkdtemp(prefix="hossjb-topo-")
            os.chmod(cls.fx, 0o700)
            for d in ("state", "tmp", "creds", "keys", "ctx"):
                os.mkdir(os.path.join(cls.fx, d), 0o700)
            # private parent image (empty, unformatted, unattached, never mounted into any container) registered before node creation
            tracked = []
            cls.tracked_backing = tracked      # set first: a failure after the file exists must still go through the observed cleanup
            stage_home_image(cls.fx, tracked)
            cls._bootstrap()

        setup_with_evidence(cls, boot, cls._cleanup, cls._write, cls._restore)

    @classmethod
    def _restore(cls):
        signal.alarm(0)
        signal.signal(signal.SIGALRM, cls._old)

    @classmethod
    def _write(cls):
        write_evidence(os.environ.get("HOSS_TOPO_EVIDENCE"), cls.ev, cls.run_id, cls.ev.get("cleanup", {}))

    @classmethod
    def tearDownClass(cls):
        signal.alarm(0)             # cleanup must not be interrupted by the outer deadline
        rep = finish(cls, cls._cleanup, cls._write)
        signal.signal(signal.SIGALRM, cls._old)
        if not rep.get("verified_absent"):
            raise AssertionError("cleanup could not be verified: " + json.dumps(rep, sort_keys=True))

    @classmethod
    def _cleanup(cls):
        runs = getattr(cls, "owned_runs", None)
        if runs is not None and not runs.terminate_all():      # owned helper subprocesses must be gone before state/cluster is deleted
            raise AssertionError("owned helper subprocess still running at cleanup start")
        kill_sessions(getattr(cls, "session_procs", []))
        tracked = getattr(cls, "tracked_backing", None)
        if tracked is None:                    # no parent image was ever staged: unchanged no-image behaviour
            return cleanup_report(cls.owned, cls.reaper, cls.fx)
        # helpers/sessions are gone above and the reaper runs inside cleanup_report; the observation is taken after the reaper
        return cleanup_report(cls.owned, cls.reaper, cls.fx, tracked_backing=tracked,
                              observe_loops=getattr(cls, "loop_observer", None) or LinuxLoopObserver())

    # ---------------------------------------------------------------- helpers
    @classmethod
    def kc(cls, *a, stdin=None, timeout=60):
        """Admin kubectl INSIDE the owned k3s container (the control side; cluster-admin never leaves it)."""
        return sh("docker", "exec", "-i", cls.k3s, "kubectl", *a, input=stdin or b"", timeout=timeout)

    @classmethod
    def kcj(cls, *a):
        r = cls.kc(*a, "-o", "json")
        assert r.returncode == 0, f"kubectl {a[0]} failed"
        return json.loads(r.stdout)

    @classmethod
    def until(cls, desc, fn, secs, step=3):
        end = time.time() + secs
        while time.time() < end:
            try:
                v = fn()
            except subprocess.TimeoutExpired:
                v = None
            if v:
                return v
            time.sleep(step)
        raise AssertionError(f"timeout {secs}s: {desc}")

    @classmethod
    def docker_run(cls, *a, **kw):
        r = sh("docker", "run", "-d", "--label", cls.lbl, *a, **kw)
        assert r.returncode == 0, "docker run failed"
        cls.ev["created_container_ids"].append(r.stdout.decode().strip()[:12])
        return r

    @classmethod
    def _mount_slot(cls, n, u):
        """Bounded tmpfs home slot at the shipped local-PV path inside the owned k3s container, `.tmp` present before any pod uses it.
        Fixture-seam identities ONLY (IDENTITIES bootstrap pairs and INVALID_IDENTITY). Producer and seed homes are created solely by
        production onboarding; any other (name, uid) pair is refused BEFORE any effect (no docker call)."""
        if (n, u) not in IDENTITIES and (n, u) != INVALID_IDENTITY:
            raise AssertionError("refusing to pre-create a home for a production-onboarded identity")
        p = f"{SLOT_ROOT}/{n}.{u}"
        r = sh("docker", "exec", cls.k3s, "sh", "-ec", f"mkdir -p {p} && mount -t tmpfs -o {SLOT_MOUNT_OPTS} tmpfs {p} && mkdir -p {p}/.tmp", timeout=60)
        assert r.returncode == 0, f"slot mount failed for {n}"

    @classmethod
    def _bootstrap(cls):
        fx = cls.fx
        for ref in (BASE, K3S_IMAGE):
            assert sh("docker", "pull", "-q", ref, timeout=300).returncode == 0, f"BLOCKER: cannot pull pinned image {ref.split('@')[0]}"
        # controller toolset staging (exactly once, after both pinned pulls, BEFORE any node/network object exists). It touches no k3s
        # container; its only docker objects are one run-labelled image tag and a never-started labelled container the stage removes
        # itself. The result lives under the private <fx>/ctl and is reached by the node only through the existing read-only fx bind.
        # A ToolsetError propagates uncaught: setup fails closed here and nothing is launched. The staged tool/helper/CLI is NOT executed.
        staged = stage_controller_toolset(fx, cls.run_id, BASE, K3S_IMAGE)
        cls.ev["k3s_image_id"] = sh("docker", "image", "inspect", "--format", "{{.Id}}", K3S_IMAGE, check=True).stdout.decode().strip()
        # --- images from the production Containerfiles (exact production tags, labelled for ownership)
        bctx, fctx = os.path.join(fx, "ctx", "backend"), os.path.join(fx, "ctx", "front")
        os.makedirs(os.path.join(bctx, "tools"))
        os.makedirs(fctx)
        for f in BACKEND_SRC:
            shutil.copy(os.path.join(IMG, f), bctx)
        shutil.copy(cls.kubectl_src, os.path.join(bctx, "tools", "kubectl"))
        shutil.copy(cls.hhfctl_src, os.path.join(bctx, "tools", "hhfctl"))
        for f in FRONT_SRC:
            shutil.copy(os.path.join(IMG, f), os.path.join(fctx, "Dockerfile" if f == "Containerfile.front" else f))
        h = cls.ev["hashes"]
        for f in BACKEND_SRC + FRONT_SRC:
            h[f] = sha(os.path.join(IMG, f))
        for f in ("hoss-topology", "backend.yaml.tmpl", "topology.yaml", "audit-policy.yaml"):
            h[f] = sha(os.path.join(HOST, f))
        h["test_sha256"] = sha(os.path.abspath(__file__))
        for tag, ctxd, extra in ((BACKEND_IMAGE, bctx, ["-f", os.path.join(bctx, "Containerfile")]), (FRONT_IMAGE, fctx, [])):
            r = sh("docker", "build", "-q", "--label", cls.lbl, "--build-arg", f"BASE_IMAGE={BASE}", *extra, "-t", tag, ctxd, timeout=500)
            assert r.returncode == 0, f"image build failed: {tag}"
            cls.ev["hashes"]["image_id_" + tag.split("/")[1].split(":")[0]] = sh("docker", "image", "inspect", "--format", "{{.Id}}", tag, check=True).stdout.decode().strip()
        tars = {}
        for tag, name in ((BACKEND_IMAGE, "hossjb-backend.tar"), (FRONT_IMAGE, "hossjb-front.tar")):
            tars[name] = os.path.join(fx, "ctx", name)
            assert sh("docker", "save", "-o", tars[name], tag, timeout=300).returncode == 0, "docker save failed"
        # --- one fresh owned cluster (privilege confined to this container; the fixture dir is mounted read-only)
        r = sh("docker", "network", "create", "--label", cls.lbl, cls.net)
        assert r.returncode == 0, "network create failed"
        mounts = ["--mount", f"type=bind,src={fx},dst={fx},readonly",
                  # the ACTUAL shipped audit policy, read-only; the audit log lives only in the owned container's tmpfs (bounded 2 MiB x 2, 1 day)
                  "--mount", f"type=bind,src={os.path.join(HOST, 'audit-policy.yaml')},dst={AUDIT_POLICY_IN_K3S},readonly"]
        for name, p in tars.items():
            mounts += ["--mount", f"type=bind,src={p},dst=/var/lib/rancher/k3s/agent/images/{name},readonly"]
        k3s_run = cls.docker_run("--name", cls.k3s, "--network", cls.net, "--privileged", "--tmpfs", "/run", "--tmpfs", "/var/run", "--pids-limit", "4096",
                       "--memory", "3g", *mounts, K3S_IMAGE, "server", "--disable=servicelb", "--disable=traefik", "--disable=metrics-server",
                       "--disable=local-storage", *AUDIT_LOG_ARGS, timeout=120)
        # refuse an unsuitable node BEFORE any fixture slot is mounted (read-only, one attempt, by full verified container ID)
        node_suitability_preflight(k3s_run.stdout.decode().strip(), cls.run_id)
        # the owned node must see EXACTLY the staged controller payload (read-only, one attempt) before any child slot or pod exists
        node_toolset_observation(k3s_run.stdout.decode().strip(), cls.run_id, fx, staged)
        # then build the private controller root INSIDE the owned node from the verified tree and CLI only (one attempt, guarded: a failure
        # fail-stops the node and propagates; nothing after it runs). Nothing staged is executed.
        node_controller_root(k3s_run.stdout.decode().strip(), cls.run_id, fx, staged)
        # then ONE bounded preflight inside that root: the unmodified helper may only reach its first state check and must refuse exactly
        # there (one attempt, same guard rules). Any mismatch fail-stops the node and propagates: no child slot is ever mounted.
        node_helper_preflight(k3s_run.stdout.decode().strip(), cls.run_id, fx, staged)
        cls.ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cls.k3s, check=True).stdout.decode().strip()
        assert cls.ip, "no k3s container IP"
        cls.until("k3s node Ready", lambda: b" Ready" in cls.kc("get", "nodes", "--no-headers").stdout, 300)
        cls.until("coredns available", lambda: cls.kc("get", "deployment", "coredns", "-n", "kube-system", "-o", "jsonpath={.status.readyReplicas}").stdout.strip() == b"1", 300)
        cls.until("production images imported by k3s", lambda: all(
            n.encode() in sh("docker", "exec", cls.k3s, "crictl", "images").stdout for n in ("localhost/hoss-front", "localhost/hoss-jumpbox")), 180)
        # --- two own bounded home slots at the shipped local-PV paths (tmpfs inside the owned container, `.tmp` present before any pod)
        for n, u in IDENTITIES:
            cls._mount_slot(n, u)
        # --- static topology (front replicas 0) with the real API endpoint IP
        api = cls.until("API endpoint address", lambda: cls.kc("get", "endpointslices", "-n", "default", "-l", "kubernetes.io/service-name=kubernetes",
                                                              "-o", "jsonpath={.items[0].endpoints[0].addresses[0]}").stdout.decode().strip(), 120)
        base = open(os.path.join(HOST, "topology.yaml")).read().replace("__API_IP__", api)
        assert cls.kc("apply", "-f", "-", stdin=base.encode()).returncode == 0, "applying the static topology failed"
        assert cls.kc("get", "deployment", "hoss-front", "-n", "hoss-front", "-o", "jsonpath={.spec.replicas}").stdout.strip() == b"0", "shipped front is not at replicas 0"
        # --- per-identity credentials from the real API (RBAC = shipped hoss-operator), operator keypairs, CA
        ca = sh("docker", "exec", cls.k3s, "cat", "/var/lib/rancher/k3s/server/tls/server-ca.crt", check=True).stdout
        assert b"BEGIN CERTIFICATE" in ca
        open(os.path.join(fx, "creds", "ca"), "wb").write(ca)
        os.chmod(os.path.join(fx, "creds", "ca"), 0o600)
        for n, u in IDENTITIES:
            sa = f"hossjb-op-{n}"
            m = (f"apiVersion: v1\nkind: ServiceAccount\nmetadata: {{name: {sa}, namespace: default}}\n---\napiVersion: rbac.authorization.k8s.io/v1\n"
                 f"kind: ClusterRoleBinding\nmetadata: {{name: {sa}}}\nroleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: hoss-operator}}\n"
                 f"subjects: [{{kind: ServiceAccount, name: {sa}, namespace: default}}]\n")
            assert cls.kc("apply", "-f", "-", stdin=m.encode()).returncode == 0, "minting identity RBAC failed"
            t = cls.kc("create", "token", sa, "-n", "default", "--duration=2h")
            assert t.returncode == 0 and t.stdout.strip(), "TokenRequest failed"
            tp = os.path.join(fx, "creds", f"{n}.token")
            open(tp, "wb").write(t.stdout.strip() + b"\n")
            os.chmod(tp, 0o600)
            kp = os.path.join(fx, "keys", n)
            sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-topo", "-f", kp, check=True)
            shutil.copy(kp + ".pub", os.path.join(fx, "creds", f"{n}.ak"))
        # --- K3S wrapper: only enters the owned cluster container (files are visible at identical paths via the read-only bind mount)
        wrap = os.path.join(fx, "k3s-wrap")
        open(wrap, "w").write(f'#!/bin/sh\n[ "$1" = kubectl ] || exit 64\nshift\nexec docker exec -i {cls.k3s} kubectl "$@"\n')
        os.chmod(wrap, 0o700)
        cls.wrap = wrap

    # ---------------------------------------------------------------- public CLI
    def topo(self, *args, timeout=900, on_started=None, ready_wait="300"):
        cls = type(self)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
        # hoss-topology's kc() wraps kubectl in GNU timeout, which would leave the owned process group; keep it inside (see write_timeout_shim)
        env["PATH"] = write_timeout_shim(os.path.join(cls.fx, "shim")) + os.pathsep + env.get("PATH", "")
        env.update(HOSS_TOPO_STATE=os.path.join(cls.fx, "state"), HOSS_JUMPBOX_ASSETS=HOST, HOSS_K3S=cls.wrap, TMPDIR=os.path.join(cls.fx, "tmp"),
                   HOSS_TOPO_READY_WAIT=ready_wait, HOSS_TOPO_WAIT="120", HOSS_TOPO_LOCK_WAIT="60", HOSS_KC_TIMEOUT="60",
                   HOSS_TOPO_FIXTURE_SEAM="1")   # this opt-in runtime fixture still supplies caller token/CA/UID (fixture-only seam)
        return cls.owned_runs.run(["bash", TOPO, *args], env, timeout, on_started=on_started)

    def ssh(self, name, cmd, user=None, timeout=60):
        cls = type(self)
        argv = ssh_argv(os.path.join(cls.fx, "keys", name), os.path.join(cls.fx, "known_hosts"), cls.ip, user or name, cmd)
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, "", "ssh timed out"
        return r.returncode, r.stdout, r.stderr

    def pods(self, ns, sel):
        return {p["metadata"]["name"]: p for p in self.kcj("get", "pods", "-n", ns, "-l", sel)["items"]}

    def check_home_placement(self, n, u):
        """Once the EXPECTED backend is ready and before any operator login: the backend's /home/op, /home/op/.tmp and /tmp are the exact
        production slot root and its .tmp (device AND inode), on a dedicated device. Read-only, one attempt; failure stops the test."""
        cls = type(self)
        pod = f"hjb-{n}-{u}"
        self.until(f"{pod} ready", lambda: seed_pod_ready(self.pods("hoss-backend", f"hoss.dev/uid={u}"), pod), 240)

        def run_node():
            r = sh(*home_node_argv(cls.k3s, n, u), timeout=30)
            return r.returncode, r.stdout

        def run_backend():
            r = self.kc(*home_backend_argv(pod), timeout=30)
            return r.returncode, r.stdout
        return observe_home_placement(run_node, run_backend)

    # ---------------------------------------------------------------- tests (ordered; run with -f)
    def test_01_add_two_identities_publish_whole_bundle(self):
        cls = type(self)
        for n, u in IDENTITIES:
            c = os.path.join(cls.fx, "creds")
            r = self.topo("add", n, str(u), f"{c}/{n}.token", f"{c}/ca", f"{c}/{n}.ak")
            self.assertEqual(r.returncode, 0, f"add {n} failed:\n" + r.stderr[-800:])
        be = self.pods("hoss-backend", "app=hoss-backend")
        self.assertEqual(sorted(be), [f"hjb-{n}-{u}" for n, u in IDENTITIES])
        for name, p in be.items():
            self.assertEqual(p["status"]["phase"], "Running", name)
            self.assertTrue(all(c.get("ready") for c in p["status"]["containerStatuses"]), name)
            self.assertIn("tcpSocket", p["spec"]["containers"][0]["readinessProbe"], name)
        routes = self.kc("get", "secrets", "-n", "hoss-front", "-l", "hoss.dev/front=true", "-o", "name").stdout.decode().split()
        self.assertEqual(routes, ["secret/front-bundle"])               # ONE whole-bundle object, nothing per-identity
        sec = self.kcj("get", "secret", "front-bundle", "-n", "hoss-front")
        import base64
        raw = base64.b64decode(sec["data"]["bundle.json"])
        b = json.loads(raw)
        self.assertEqual(b["schema"], "hoss.front-bundle/v1")
        self.assertEqual([(i["name"], i["uid"]) for i in b["identities"]], list(IDENTITIES))
        self.assertEqual(sorted(b), ["host_key", "identities", "schema"])
        self.assertEqual(self.kc("get", "deployment", "hoss-front", "-n", "hoss-front", "-o", "jsonpath={.spec.replicas}").stdout.strip(), b"0")
        type(self).bundle_sha = hashlib.sha256(raw).hexdigest()
        self.ev["bundle_sha256"] = type(self).bundle_sha
        self.ev["backend_pods_ready"] = sorted(be)

    def test_02_reconcile_is_idempotent(self):
        before = {n: p["metadata"]["uid"] for n, p in self.pods("hoss-backend", "app=hoss-backend").items()}
        rv = self.kcj("get", "secret", "front-bundle", "-n", "hoss-front")["metadata"]["resourceVersion"]
        r = self.topo("reconcile")
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        after = {n: p["metadata"]["uid"] for n, p in self.pods("hoss-backend", "app=hoss-backend").items()}
        self.assertEqual(before, after, "unchanged reconcile must not recycle backends")
        self.assertEqual(self.kcj("get", "secret", "front-bundle", "-n", "hoss-front")["metadata"]["resourceVersion"], rv)

    def test_03_enable_front_and_route_ssh_to_distinct_backends(self):
        cls = type(self)
        self.assertEqual(self.kc("scale", "deployment", "hoss-front", "-n", "hoss-front", "--replicas=1").returncode, 0)
        self.until("front Deployment ready", lambda: self.kc("get", "deployment", "hoss-front", "-n", "hoss-front", "-o",
                                                              "jsonpath={.status.readyReplicas}").stdout.strip() == b"1", 240)
        hk = sh("ssh-keygen", "-y", "-f", os.path.join(cls.fx, "state", "front", "hostkey"), check=True).stdout.decode().split()[:2]
        open(os.path.join(cls.fx, "known_hosts"), "w").write(f"{cls.ip} {hk[0]} {hk[1]}\n")
        ok, attempts, last_rc, last_cat = poll_ssh(lambda: self.ssh("alice", "true"), 180, 5)
        self.ev.setdefault("front_ssh_wait", {}).update(attempts=attempts, last_rc=last_rc, last_category=last_cat)   # fixed fields only
        if not ok:
            raise AssertionError(f"timeout 180s: operator SSH through the front (attempts={attempts}, last_rc={last_rc}, last_category={last_cat})")
        ident = ("echo uid=$(id -u); echo home=$HOME; echo tmpdir=$TMPDIR; echo mode=$(stat -c %a /home/op); echo nproc=$(ulimit -u); "
                 "echo tmpdev=$([ \"$(stat -c %d /home/op)\" = \"$(stat -c %d /tmp)\" ] && echo same || echo diff); "
                 "echo rootdev=$([ \"$(stat -c %d /home/op)\" != \"$(stat -c %d /)\" ] && echo own || echo shared); "
                 "echo dfk=$(df -k /home/op | tail -n 1 | tr -s ' ' | cut -d' ' -f2); echo homes=$(ls /home | tr '\\n' ,); "
                 "echo cap=$(grep '^CapEff' /proc/1/status | tr -d '\\t ')")
        api = ("echo ctx=$(kubectl config current-context); echo nodes=$(kubectl --context hoss get nodes --no-headers 2>&1 | awk '{print $2}' | tr '\\n' ,); "
               "echo who=$(kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}' 2>&1); "
               "echo createpods=$(kubectl --context hoss auth can-i create pods 2>&1 | head -n 1); "
               "echo getsecrets=$(kubectl --context hoss auth can-i get secrets 2>&1 | head -n 1)")
        seen = {}
        for n, u in IDENTITIES:
            rc, out, err = self.ssh(n, ident)
            self.assertEqual(rc, 0, f"{n} identity probe failed: " + err[-300:])
            a = kv(out)
            self.assertEqual(a.get("uid"), str(u), n)
            self.assertEqual((a.get("home"), a.get("tmpdir")), ("/home/op", "/home/op/.tmp"), n)
            self.assertEqual((a.get("mode"), a.get("tmpdev"), a.get("rootdev"), a.get("homes")), ("700", "same", "own", "op,"), n)
            self.assertEqual(a.get("dfk"), "16384", n)                  # the bounded 16 MiB slot
            self.assertEqual(a.get("cap"), "CapEff:" + BACKEND_CAPEFF, n)
            rc, out, err = self.ssh(n, api)
            self.assertEqual(rc, 0, f"{n} API probe failed: " + err[-300:])
            b = kv(out)
            self.assertEqual(b.get("ctx"), "hoss", n)
            self.assertTrue(b.get("nodes", "").startswith("Ready"), n)
            self.assertEqual(b.get("who"), f"system:serviceaccount:default:hossjb-op-{n}", n)
            self.assertEqual((b.get("createpods"), b.get("getsecrets")), ("no", "no"), n)
            seen[n] = {"uid": a["uid"], "nproc": a.get("nproc"), "dfk": a.get("dfk"), "who": b["who"]}
        self.assertNotEqual(seen["alice"]["uid"], seen["bob"]["uid"])
        self.assertNotEqual(seen["alice"]["who"], seen["bob"]["who"])
        rc, out, err = self.ssh("alice", "true", user="bob")             # alice's key must not open bob's front account
        self.assertEqual(rc, 255)
        self.assertIn("Permission denied", err)
        self.ev["ssh_identities"] = seen

    def test_04_isolation_configured_and_actual(self):
        exp_be = {"drop": ["ALL"], "add": ["CHOWN", "SETGID", "SETUID", "SYS_CHROOT"]}
        out = {}
        for name, p in self.pods("hoss-backend", "app=hoss-backend").items():
            s, c = p["spec"], p["spec"]["containers"][0]
            caps = c["securityContext"]["capabilities"]
            self.assertEqual({"drop": caps["drop"], "add": sorted(caps["add"])}, exp_be, name)
            for k in HOST_NS_FLAGS:
                self.assertIs(pod_flag(s, k), False, (name, k))
            for k in ("shareProcessNamespace", "automountServiceAccountToken"):
                self.assertIs(s.get(k), False, (name, k))
            self.assertIs(c["securityContext"]["privileged"], False)
            self.assertIs(c["securityContext"]["readOnlyRootFilesystem"], True)
            self.assertEqual(c["resources"]["limits"]["cpu"], "250m")
            self.assertEqual(c["resources"]["limits"]["memory"], "384Mi")
            self.assertEqual(sorted(v["name"] for v in s["volumes"]), ["cred", "etc", "home"])
            self.assertEqual(p["status"]["qosClass"], "Burstable")
            out[name] = {"caps": exp_be, "limits": c["resources"]["limits"], "requests": c["resources"]["requests"]}
        fp = list(self.pods("hoss-front", "app=hoss-front").items())
        self.assertEqual(len(fp), 1)
        fname, f = fp[0]
        fc = f["spec"]["containers"][0]
        self.assertEqual(sorted(fc["securityContext"]["capabilities"]["add"]), ["CHOWN", "KILL", "SETGID", "SETUID", "SYS_CHROOT"])
        for k in HOST_NS_FLAGS:
            self.assertIs(pod_flag(f["spec"], k), False, k)
        self.assertIs(f["spec"].get("shareProcessNamespace"), False)
        self.assertEqual(fc["resources"]["limits"]["memory"], "256Mi")
        r = self.kc("exec", "-n", "hoss-front", fname, "--", "sh", "-c", "grep '^CapEff' /proc/1/status; tr '\\0' ' ' < /proc/1/cmdline")
        self.assertEqual(r.returncode, 0)
        txt = r.stdout.decode()
        self.assertIn(FRONT_CAPEFF, txt)
        self.assertIn("hoss_front_entry.py", txt)                       # the broker is PID 1 of the front's private PID namespace
        out["front"] = {"caps": sorted(fc["securityContext"]["capabilities"]["add"]), "limits": fc["resources"]["limits"], "capeff": FRONT_CAPEFF}
        self.ev["isolation"] = out

    def test_05_pid_namespaces_per_identity(self):
        """Benign positive check: each context reads ONLY ITS OWN /proc/self/ns/pid (no cross-process /proc scanning)."""
        cls = type(self)
        cmd = ["sh", "-c", "readlink /proc/self/ns/pid"]
        bes = {}
        for name in sorted(self.pods("hoss-backend", "app=hoss-backend")):
            r = self.kc("exec", "-n", "hoss-backend", name, "--", *cmd)
            self.assertEqual(r.returncode, 0, name)
            bes[name] = parse_pidns(r.stdout.decode())
        self.assertEqual(sorted(bes), [f"hjb-{n}-{u}" for n, u in IDENTITIES])
        fp = list(self.pods("hoss-front", "app=hoss-front"))
        self.assertEqual(len(fp), 1)
        r = self.kc("exec", "-n", "hoss-front", fp[0], "--", *cmd)
        self.assertEqual(r.returncode, 0)
        front = parse_pidns(r.stdout.decode())
        r = sh("docker", "exec", cls.k3s, "readlink", "/proc/self/ns/pid", timeout=60)
        self.assertEqual(r.returncode, 0)
        control = parse_pidns(r.stdout.decode())
        observed = {}
        for n, u in IDENTITIES:
            rc, out, err = self.ssh(n, "readlink /proc/self/ns/pid")
            self.assertEqual(rc, 0, f"{n} namespace probe failed: " + err[-300:])
            observed[n] = (f"hjb-{n}-{u}", parse_pidns(out))
        self.ev["pid_namespaces"] = check_pidns_boundary(front, bes, control, observed)

    def _open(self, n, argv_fn=session_argv, stdin_pipe=False):
        cls = type(self)
        p = subprocess.Popen(argv_fn(os.path.join(cls.fx, "keys", n), os.path.join(cls.fx, "known_hosts"), cls.ip, n),
                             stdin=subprocess.PIPE if stdin_pipe else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        cls.session_procs.append(p)        # always killed by _cleanup, whatever happens next
        return p

    def test_05b_operator_limits_measured_in_admitted_contexts(self):
        """Backend: MEASURES soft AND hard NPROC/NOFILE from the admitted SSH session's own shell (`ulimit`), for each identity.
        Front: BLOCKED (recorded as such, never claimed): the admitted client's own limits cannot be read without enumerating other
        processes or altering production client bytes, so no front limit (operator or transport) is asserted here."""
        backend = {}
        for n, _u in IDENTITIES:
            rc, out, err = self.ssh(n, "echo su=$(ulimit -Su); echo hu=$(ulimit -Hu); echo sn=$(ulimit -Sn); echo hn=$(ulimit -Hn)")
            self.assertEqual(rc, 0, f"{n} backend limit probe failed")
            backend[n] = judge_backend_limits(out)
        self.ev["operator_limits"] = {"method": "backend: the admitted session's own ulimit; front: blocked (not measured)",
                                      "front": dict(FRONT_LIMITS_STATUS), "backend": backend}

    def test_05c_positive_backend_workload_with_extra_session(self):
        """One owned workload (its own supervised children, WORKLOAD_TASKS >= 16, far below the backend limit 64) acknowledges its live
        count before AND after every later step. alice then holds exactly four sessions, the fifth is refused with 75 + the exact busy
        diagnostic, bob is unaffected, a controlled session completes with a distinct exit relayed by the broker (sent only after
        waitpid and release), the freed slot is reused at once (single attempt), and a fifth is refused again. No saturation."""
        wl = {"tasks": WORKLOAD_TASKS}
        ev, counts, held = [], [], []
        left = []
        try:
            pw = self._open("alice", workload_argv)
            held.append(pw)
            started = time.monotonic()
            rd = AckReader(pw.stdout.fileno())
            self.assertEqual(rd.line(60), "SESSION-UP", "workload session did not come up")

            def live():
                check_not_near_expiry(started, WORKLOAD_SECS, time.monotonic())
                self.assertEqual(pw.poll(), None, "workload session ended early")
                counts.append(judge_live_count(rd.next_live(15)))

            live(); ev.append("live_before_extra")
            for i in range(2):                                       # sessions 2 and 3 are opened AFTER the workload is confirmed
                p = self._open("alice")
                held.append(p)
                self.assertTrue(wait_session_up(p, 30), f"alice session {i + 2} (with workload held) did not come up")
            fin = self._open("alice", finisher_argv, stdin_pipe=True)
            held.append(fin)
            self.assertTrue(wait_session_up(fin, 30), "alice controlled session did not come up")
            self.assertEqual(len(held), 4)
            self.assertTrue(all(p.poll() is None for p in held), "an admitted session ended early")
            ev.append("admitted_four")
            live(); ev.append("live_after_admit")
            t0 = time.monotonic()
            rc, out, err = self.ssh("alice", "true", timeout=40)
            judge_busy_refusal(rc, out, err, time.monotonic() - t0)
            ev.append("busy_refused")
            live(); ev.append("live_after_refusal")
            rc, out, err = self.ssh("bob", "echo uid=$(id -u)")       # a different identity is unaffected by alice's load/cap
            self.assertEqual((rc, out.strip()), (0, f"uid={IDENTITIES[1][1]}"))
            ev.append("bystander_ok")
            live(); ev.append("live_after_bystander")
            fin.stdin.write("\n"); fin.stdin.flush(); fin.stdin.close()   # controlled normal completion of one admitted session
            try:
                frc = fin.wait(30)
            except subprocess.TimeoutExpired:
                raise AssertionError("controlled session did not complete")
            judge_finisher_exit(frc)                                  # the broker relays this only after waitpid + release (_finish)
            ev.append("finisher_exit_relayed")
            p = self._open("alice")                                   # ONE attempt, no retry/poll: the slot must already be free
            held.append(p)
            self.assertTrue(wait_session_up(p, 30), "freed slot was not reusable immediately after the relayed exit")
            ev.append("reuse_admitted")
            t0 = time.monotonic()
            rc, out, err = self.ssh("alice", "true", timeout=40)
            judge_busy_refusal(rc, out, err, time.monotonic() - t0)   # exactly four live again: one slot was freed, one reused
            ev.append("busy_refused_again")
            live(); ev.append("live_after_reuse")
            judge_workload_events(ev)
        finally:
            left = stop_sessions(held)
        judge_cleanup(left)
        wl.update(live_counts=counts, admitted_sessions=4, refusal_status=75, busy_diagnostic_exact=True, other_identity_unaffected=True,
                  finisher_exit=FINISH_EXIT, reuse_immediate=True, refused_again=True, cleanup_unreaped=0,
                  reap_confirmed_by="broker exit reply sent after waitpid and release")
        self.ev["workload"] = wl

    def test_06_remove_replaces_all_pods_and_retires_uid(self):
        """Removal lifecycle through the supported helper. Prerequisites: tests 01-05 (alice+bob admitted, front enabled and routing)."""
        cls = type(self)
        alice, bob = IDENTITIES
        kept, removed = [f"hjb-{alice[0]}-{alice[1]}"], [f"hjb-{bob[0]}-{bob[1]}"]
        marker = f"hossjb-lifecycle-{cls.run_id}"
        lc = {}
        # 0. own-home marker for the remaining identity (bounded slot; written and read back over the real front)
        rc, out, err = self.ssh("alice", f"umask 077; printf %s {marker} > /home/op/lifecycle.marker && cat /home/op/lifecycle.marker")
        self.assertEqual((rc, out.strip()), (0, marker), "marker write failed")
        # 1. one bounded benign session per identity (the removed one must end; the remaining one is observed)
        sess = {}
        cls.session_started = {}
        try:
            for n, _u in IDENTITIES:
                p = subprocess.Popen(session_argv(os.path.join(cls.fx, "keys", n), os.path.join(cls.fx, "known_hosts"), cls.ip, n),
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                cls.session_procs.append(p)
                sess[n] = p
                self.assertTrue(wait_session_up(p, 30), f"{n} benign session did not come up")
                cls.session_started[n] = time.monotonic()
            old_front = summarize_pods(self.pods("hoss-front", "app=hoss-front"))
            old_backend = summarize_pods(self.pods("hoss-backend", "app=hoss-backend"))
            old_sum = type(self).bundle_sha
            # 2+3. remove bob through the supported helper (it itself recycles front + ALL backends, verifies gone, then republishes) while
            # observing the sessions, each verified ACTIVE immediately before removal. A session counts as ended by removal only if it ended
            # after removal began, with a failure status, clearly before its natural expiry (front recycle drops every session).
            t0 = time.monotonic()
            r, t_rm, ended = observe_removal(sess, lambda start: self.topo("remove", bob[0], on_started=start), 120)
            lc["remove_seconds"] = round(time.monotonic() - t0, 1)
            self.assertEqual(r.returncode, 0, "remove failed:\n" + r.stderr[-800:])
            for n, key in (("bob", "removed"), ("alice", "kept")):
                ok, why = judge_session_end(n, cls.session_started[n], t_rm, ended.get(n))
                lc[f"{key}_session_ended_by_removal"] = ok
                lc[f"{key}_session_end_seconds"] = round(ended[n][0] - t_rm, 1) if n in ended else None
                self.assertTrue(ok, why)
        finally:
            kill_sessions(list(sess.values()))
        # 4. old Pod/container identities are gone; replacements are exactly the remaining identity + one new front
        self.until("replacement front Deployment ready", lambda: self.kc("get", "deployment", "hoss-front", "-n", "hoss-front", "-o",
                                                                          "jsonpath={.status.readyReplicas}").stdout.strip() == b"1", 240)
        self.until("replacement backend ready", lambda: all(
            c.get("ready") for p in self.pods("hoss-backend", "app=hoss-backend").values() for c in p["status"].get("containerStatuses", [])) and
            sorted(self.pods("hoss-backend", "app=hoss-backend")) == kept, 240)
        new_front = summarize_pods(self.pods("hoss-front", "app=hoss-front"))
        new_backend = summarize_pods(self.pods("hoss-backend", "app=hoss-backend"))
        lc["pods"] = check_replacement(old_front, new_front, old_backend, new_backend, removed, kept)
        import base64
        raw = base64.b64decode(self.kcj("get", "secret", "front-bundle", "-n", "hoss-front")["data"]["bundle.json"])
        self.assertEqual([(i["name"], i["uid"]) for i in json.loads(raw)["identities"]], [alice])
        new_sum = hashlib.sha256(raw).hexdigest()
        self.assertNotEqual(new_sum, old_sum)
        lc["bundle_sha256_before"], lc["bundle_sha256_after"] = old_sum, new_sum
        # 5. remaining identity reconnects through the replacement front; its own-home marker is intact; the removed one is refused
        t0 = time.monotonic()
        ok, attempts, last_rc, last_cat = poll_ssh(lambda: self.ssh("alice", "true"), 180, 5)
        lc["reconnect"] = {"ok": ok, "attempts": attempts, "last_category": last_cat, "seconds": round(time.monotonic() - t0, 1)}
        self.assertTrue(ok, f"remaining identity could not reconnect (attempts={attempts}, last_category={last_cat})")
        rc, out, err = self.ssh("alice", "cat /home/op/lifecycle.marker; echo; echo uid=$(id -u)")
        self.assertEqual(rc, 0)
        self.assertEqual(out.split(), [marker, f"uid={alice[1]}"])
        lc["marker_intact"] = True
        rc, out, err = self.ssh("bob", "true")
        lc["removed_identity_refused"] = rc != 0
        self.assertNotEqual(rc, 0, "removed identity can still log in")
        # 6. the retired UID is refused by the supported assignment interface and nothing is mutated
        before = sorted(os.listdir(os.path.join(cls.fx, "state", "ident")))
        c = os.path.join(cls.fx, "creds")
        r = self.topo("add", "carol", str(bob[1]), f"{c}/bob.token", f"{c}/ca", f"{c}/bob.ak")
        self.assertNotEqual(r.returncode, 0, "retired uid was accepted")
        self.assertIn("reserved", r.stderr)
        self.assertEqual(sorted(os.listdir(os.path.join(cls.fx, "state", "ident"))), before)
        self.assertEqual(sorted(self.pods("hoss-backend", "app=hoss-backend")), kept)
        lc["retired_uid_refused"] = True
        self.ev["lifecycle"] = lc

    def test_06b_producer_add_real_tokenrequest_uid_receipts_and_uid_delete(self):
        """PRODUCER evidence (component level, NOT installed/offline acceptance). Prerequisites: tests 01-06. After the delivered-credential
        check, production `rotate NAME` runs for ONLY this fixture identity: logical uid/gen/op/relay stay stable, epoch 1->2 with new
        server UID receipts, old-epoch objects absent, the private proof/checkpoint order is observed (sanitized booleans, credentials never
        read), the intent is retired only after verified publication, the new credential works over the real front, alice is preserved.
        Uses ONLY the production interface `add NAME AUTHORIZED_KEYS`: the helper allocates the uid, creates the owned ServiceAccount +
        ClusterRoleBinding, performs the real TokenRequest, enforces the server-granted expiry bounds, runs its own-SA/node-read gate and
        writes the Secret. No caller token/CA/uid is supplied. Checked: recorded UID receipts equal the live server UIDs and the exact
        ownership labels; granted lifetime inside the helper's bounds; own-SA and least privilege (impersonation, no token read); the
        delivered credential works end to end over the real front; a DeleteOptions precondition with a WRONG uid is refused by the real API
        and mutates nothing; `remove` deletes every owned object by UID precondition and absence is verified. Only own-namespace metadata
        and booleans are recorded; no credential value is read, logged or recorded."""
        cls = type(self)
        n = PRODUCER_NAME
        state = os.path.join(cls.fx, "state")
        uid = int(open(os.path.join(state, "next-uid")).read().strip())
        self.assertGreaterEqual(uid, 20003)
        kp = os.path.join(cls.fx, "keys", n)
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-topo", "-f", kp, check=True)
        ak =os.path.join(cls.fx, "creds", f"{n}.ak")
        shutil.copy(kp + ".pub", ak)
        pr = {}
        r = self.topo("add", n, ak)
        self.assertEqual(r.returncode, 0, "production add failed:\n" + r.stderr[-800:])
        ident = os.path.join(state, "ident", n)
        rd = lambda f: open(os.path.join(ident, f)).read().strip()
        self.assertEqual(rd("uid"), str(uid))
        sa_name, crb_name, sa_user = f"op-{uid}-e1", f"hoss-op-{uid}-e1", f"system:serviceaccount:hoss-backend:op-{uid}-e1"
        # 1. owned object UID receipts == live server UIDs, exact ownership labels
        sa = self.kcj("get", "serviceaccount", sa_name, "-n", "hoss-backend")
        crb = self.kcj("get", "clusterrolebinding", crb_name)
        self.assertEqual(sa["metadata"]["uid"], rd("sa.uid"))
        self.assertEqual(crb["metadata"]["uid"], rd("crb.uid"))
        want = {"hoss.dev/ledger": rd("ledger"), "hoss.dev/op": rd("op"), "hoss.dev/uid": str(uid), "hoss.dev/epoch": "1"}
        for o in (sa, crb):
            for k, v in want.items():
                self.assertEqual(o["metadata"]["labels"].get(k), v, k)
        self.assertEqual(crb["roleRef"]["name"], "hoss-operator")
        self.assertEqual([(s["kind"], s["name"], s["namespace"]) for s in crb["subjects"]], [("ServiceAccount", sa_name, "hoss-backend")])
        sec = self.kcj("get", "secret", f"hjb-cred-{uid}", "-n", "hoss-backend")
        self.assertEqual(sorted(sec["data"]), ["authorized_keys", "ca.crt", "hostkey", "relay.pub", "token"])   # key names only; values never read
        for k in ("hoss.dev/ledger", "hoss.dev/op"):
            self.assertEqual(sec["metadata"]["labels"].get(k), want[k], k)
        pr["owned_uid_receipts_match_live"] = True
        # 2. real TokenRequest: the helper's recorded server-granted lifetime is inside its own bounds and still in the future
        cs = kv(open(os.path.join(ident, "cred.state")).read())
        granted = int(cs["granted_seconds"])
        self.assertTrue(PRODUCER_TTL_MIN <= granted <= PRODUCER_TTL_MAX, granted)
        self.assertGreater(int(cs["server_expiry_wall"]), time.time())
        pr["granted_seconds"] = granted
        # 3. own-SA / least privilege, from the real RBAC (impersonation by the control side; no token involved)
        can = lambda *a: self.kc("auth", "can-i", *a, "--as", sa_user).stdout.decode().strip().split("\n")[0]
        self.assertEqual(can("list", "nodes"), "yes")
        self.assertEqual((can("get", "secrets", "-A"), can("create", "pods", "-n", "default")), ("no", "no"))
        pr["rbac_nodes_read_only"] = True
        # 4. the delivered credential works end to end over the real front (own identity + node read)
        self.until("front Deployment ready", lambda: self.kc("get", "deployment", "hoss-front", "-n", "hoss-front", "-o",
                                                              "jsonpath={.status.readyReplicas}").stdout.strip() == b"1", 240)
        pr["home_placement_after_add"] = self.check_home_placement(n, uid)
        ok, attempts, _rc, cat = poll_ssh(lambda: self.ssh(n, "true"), 180, 5)
        self.assertTrue(ok, f"producer identity could not log in (attempts={attempts}, last_category={cat})")
        rc, out, err = self.ssh(n, "echo who=$(kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}' 2>&1); "
                                   "echo nodes=$(kubectl --context hoss get nodes --no-headers 2>&1 | awk '{print $2}' | tr '\\n' ,)")
        self.assertEqual(rc, 0, err[-300:])
        a = kv(out)
        self.assertEqual(a.get("who"), sa_user)
        self.assertTrue(a.get("nodes", "").startswith("Ready"))
        pr["delivered_credential_end_to_end"] = True
        # 4b. PRODUCTION explicit rotation `rotate NAME` of ONLY this disposable fixture identity (never another target)
        rc, _o, _e = self.ssh(n, "echo rotation-marker > /home/op/rot.marker")
        self.assertEqual(rc, 0)
        idf = lambda who, f: open(os.path.join(state, "ident", who, f)).read().strip()
        before = {f: rd(f) for f in ("uid", "gen", "op", "ledger", "relay.pub", "sa.uid", "crb.uid")}
        alice_before = {f: idf("alice", f) for f in ("uid", "gen")}
        with RotationWatcher(state, n, 2) as watcher:
            rr = self.topo("rotate", n, timeout=900)
        self.assertEqual(rr.returncode, 0, "production rotate failed:\n" + rr.stderr[-800:])
        pr["rotation_observations"] = judge_rotation_observations(watcher.samples, n, uid, 1)
        # stable logical identity; epoch incremented; new server UID receipts
        for f in ("uid", "gen", "op", "ledger", "relay.pub"):
            self.assertEqual(rd(f), before[f], f)
        self.assertNotEqual(rd("sa.uid"), before["sa.uid"])
        self.assertNotEqual(rd("crb.uid"), before["crb.uid"])
        old_sa, old_crb, old_user = sa_name, crb_name, sa_user
        sa_name, crb_name, sa_user = f"op-{uid}-e2", f"hoss-op-{uid}-e2", f"system:serviceaccount:hoss-backend:op-{uid}-e2"
        self.assertEqual(kv(open(os.path.join(ident, "cred.state")).read())["epoch"], "2")
        self.assertEqual(rd("cred.epoch"), "2")
        sa = self.kcj("get", "serviceaccount", sa_name, "-n", "hoss-backend")
        crb = self.kcj("get", "clusterrolebinding", crb_name)
        self.assertEqual(sa["metadata"]["uid"], rd("sa.uid"))
        self.assertEqual(crb["metadata"]["uid"], rd("crb.uid"))
        want["hoss.dev/epoch"] = "2"
        for o in (sa, crb):
            for k, v in want.items():
                self.assertEqual(o["metadata"]["labels"].get(k), v, k)
        self.assertEqual([(s["kind"], s["name"], s["namespace"]) for s in crb["subjects"]], [("ServiceAccount", sa_name, "hoss-backend")])
        # old epoch's owned objects are absent (and were the recorded server objects, not merely same-named)
        gone = lambda *a: (lambda x: x.returncode == 0 and not x.stdout.strip())(self.kc("get", *a, "--ignore-not-found", "-o", "name"))
        self.assertTrue(gone("serviceaccount", old_sa, "-n", "hoss-backend"))
        self.assertTrue(gone("clusterrolebinding", old_crb))
        self.assertTrue(gone("serviceaccount", "-n", "hoss-backend", "-l", f"hoss.dev/uid={uid},hoss.dev/epoch=1"))
        self.assertTrue(gone("clusterrolebinding", "-l", f"hoss.dev/uid={uid},hoss.dev/epoch=1"))
        pr["rotation_old_epoch_objects_absent"] = True
        cs = kv(open(os.path.join(ident, "cred.state")).read())
        self.assertTrue(PRODUCER_TTL_MIN <= int(cs["granted_seconds"]) <= PRODUCER_TTL_MAX)
        self.assertGreater(int(cs["server_expiry_wall"]), time.time())
        # the pending intent and private evidence are gone after the verified publication
        self.assertFalse(os.path.exists(os.path.join(state, "pending", f"{n}.rot")))
        pp = os.path.join(state, "pending-private")
        self.assertEqual(os.listdir(pp) if os.path.isdir(pp) else [], [])
        pr["rotation_intent_retired"] = True
        # new credential delivered through the real front: new own SA, node metadata read, stable host key (strict pin), home and relay
        pr["home_placement_after_rotation"] = self.check_home_placement(n, uid)
        ok, attempts, _rc, cat = poll_ssh(lambda: self.ssh(n, "true"), 240, 5)
        self.assertTrue(ok, f"rotated identity could not log in (attempts={attempts}, last_category={cat})")
        rc, out, err = self.ssh(n, "echo who=$(kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}' 2>&1); "
                                   "echo nodes=$(kubectl --context hoss get nodes --no-headers 2>&1 | awk '{print $2}' | tr '\\n' ,); "
                                   "echo marker=$(cat /home/op/rot.marker); echo uid=$(id -u)")
        self.assertEqual(rc, 0, err[-300:])
        a = kv(out)
        self.assertEqual(a.get("who"), sa_user)
        self.assertNotEqual(a.get("who"), old_user)
        self.assertTrue(a.get("nodes", "").startswith("Ready"))
        self.assertEqual((a.get("marker"), a.get("uid")), ("rotation-marker", str(uid)))
        self.assertTrue(can("list", "nodes") == "yes" and can("get", "secrets", "-A") == "no")
        pr["rotated_credential_end_to_end"] = True
        # the unrelated fixture identity is preserved and still served
        self.assertEqual({f: idf("alice", f) for f in ("uid", "gen")}, alice_before)
        rc, out, err = self.ssh("alice", "echo uid=$(id -u)")
        self.assertEqual(rc, 0, err[-300:])
        self.assertEqual(kv(out).get("uid"), str(alice_before["uid"]))
        pr["rotation_unrelated_identity_preserved"] = True
        pr["rotation_scope"] = "explicit single-identity rotate of the disposable fixture identity only; not plain-removal revocation, scheduled/batch rotation or all-identity validation"
        # 5. API DeleteOptions interoperability: a precondition with a WRONG uid is refused by the real server and mutates nothing
        bp = os.path.join(cls.fx, "tmp", f"deleteopts-{cls.run_id}.json")
        with open(bp, "w") as f:
            f.write('{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"00000000-0000-0000-0000-000000000000"}}\n')
        try:
            r2 = self.kc("delete", "--raw", f"/api/v1/namespaces/hoss-backend/serviceaccounts/{sa_name}", "-f", bp)
        finally:
            os.unlink(bp)
        self.assertNotEqual(r2.returncode, 0, "a wrong-uid precondition delete was accepted")
        self.assertEqual(self.kcj("get", "serviceaccount", sa_name, "-n", "hoss-backend")["metadata"]["uid"], rd("sa.uid"))
        pr["wrong_uid_precondition_refused_object_intact"] = True
        # 6. removal through the helper (uses the matching-uid precondition delete) and verified absence
        r3 = self.topo("remove", n)
        self.assertEqual(r3.returncode, 0, "remove failed:\n" + r3.stderr[-800:])
        absent = lambda *a: (lambda x: x.returncode == 0 and not x.stdout.strip())(self.kc("get", *a, "--ignore-not-found", "-o", "name"))
        self.assertTrue(absent("serviceaccount", sa_name, "-n", "hoss-backend"))
        self.assertTrue(absent("clusterrolebinding", crb_name))
        self.assertTrue(absent("secret", f"hjb-cred-{uid}", "-n", "hoss-backend"))
        self.assertTrue(absent("pods", "-n", "hoss-backend", "-l", f"hoss.dev/uid={uid}"))
        import base64
        raw = base64.b64decode(self.kcj("get", "secret", "front-bundle", "-n", "hoss-front")["data"]["bundle.json"])
        self.assertEqual([i["name"] for i in json.loads(raw)["identities"]], ["alice"])
        tomb = [d for d in os.listdir(os.path.join(state, "ident")) if d.startswith(f".removed-{n}.")]
        self.assertEqual(len(tomb), 1)
        self.assertTrue(os.path.exists(os.path.join(state, "ident", tomb[0], "cleaned")))
        pr["removed_objects_verified_absent"] = True
        # 7. production removal receipt: the helper's own nonsecret terminal receipt for the delivered epoch (2). Only nonsecret files of the
        #    tombstone are read; no credential is read, derived or probed by this test.
        td = os.path.join(state, "ident", tomb[0])
        rf = lambda f: (open(os.path.join(td, f)).read().strip() if os.path.isfile(os.path.join(td, f)) else None)
        receipt = kv(open(os.path.join(td, "rm.receipt")).read()) if os.path.isfile(os.path.join(td, "rm.receipt")) else None
        tinfo = {"ledger": rf("ledger"), "op": rf("op"), "uid": rf("uid"),
                 "cred_epoch": rf("cred.epoch"), "revoked": os.path.exists(os.path.join(td, "revoked")),
                 "cleaned": os.path.exists(os.path.join(td, "cleaned"))}
        pr["removal_receipt"] = judge_removal_receipt(receipt, tinfo, n, uid, 2)
        # incomplete/stale/mismatched evidence must NOT be accepted by the same judge (negative controls on the real evidence)
        for label, rec, tb in (("missing", None, tinfo), ("stale_epoch", dict(receipt, verified_epoch="1"), tinfo),
                               ("from_epoch_stale", dict(receipt, from_epoch="1"), tinfo),
                               ("other_uid", dict(receipt, uid=str(uid + 1)), tinfo), ("other_name", dict(receipt, name="alice"), tinfo),
                               ("other_op", dict(receipt, op="0" * len(receipt["op"])), tinfo),
                               ("no_revoked", receipt, dict(tinfo, revoked=False)), ("no_cleaned", receipt, dict(tinfo, cleaned=False))):
            with self.assertRaises(AssertionError, msg=label):
                judge_removal_receipt(rec, tb, n, uid, 2)
        pending_rot = os.path.exists(os.path.join(state, "pending", f"{n}.rot"))
        priv = os.listdir(pp) if os.path.isdir(pp) else []
        reserved = rf("uid") == str(uid) and int(open(os.path.join(state, "next-uid")).read().strip()) > uid
        pr["removal_disposal"] = judge_removal_disposal(pending_rot, priv, reserved)
        for args in ((True, [], True), (False, ["x"], True), (False, [], False)):
            with self.assertRaises(AssertionError):
                judge_removal_disposal(*args)
        # delivered objects of the removed identity are gone (checked above) and the unrelated identity is untouched and still served
        self.assertEqual({f: idf("alice", f) for f in ("uid", "gen")}, alice_before)
        ok, attempts, _rc, cat = poll_ssh(lambda: self.ssh("alice", "true"), 240, 5)
        self.assertTrue(ok, f"unrelated identity could not log in after removal (attempts={attempts}, last_category={cat})")
        rc, out, err = self.ssh("alice", "echo uid=$(id -u)")
        self.assertEqual((rc, kv(out).get("uid")), (0, str(alice_before["uid"])), err[-300:])
        pr["removal_unrelated_identity_preserved"] = True
        pr["removal_scope"] = ("PRODUCTION receipt evidence: the helper's own bound nonsecret rm.receipt for the delivered epoch 2 of the disposable "
                               "fixture identity, produced by one plain `remove`; this test handles no token and runs no independent rejection probe")
        pr["limits"] = ("component only: one explicit rotate of the disposable fixture identity (old-token rejection shown only through the production "
                        "checkpoint, observed as sanitized booleans) and one plain remove (production bound current-epoch receipt, revoked/cleaned markers and "
                        "operation/proof disposal; NO independent post-removal API authentication probe was run); no scheduled/batch rotation, "
                        "all-identity validation, systemd/installer, watchdog or audit; credential expiry is not refreshed outside rotate. Seed onboarding "
                        "is a separate case (evidence key `seed`)")
        self.ev["producer"] = pr

    # ---- seed lifecycle helpers (nonsecret observations only; no credential, key or bundle content is ever recorded)
    def _bundle(self):
        import base64
        raw = base64.b64decode(self.kcj("get", "secret", "front-bundle", "-n", "hoss-front")["data"]["bundle.json"])
        return [i["name"] for i in json.loads(raw)["identities"]], hashlib.sha256(raw).hexdigest()

    def _names(self, *a):
        rc, out = self._q(*a, "-o", "name")
        return sorted(query_names(rc, out))

    def _fileval(self, path):
        try:
            return open(path).read().strip()
        except FileNotFoundError:
            return None

    def _seed_snapshot(self, n, uid=None):
        """One snapshot of ACTUAL observed facts (server object UIDs, Pod/container identities, bundle, state files)."""
        cls = type(self)
        state = os.path.join(cls.fx, "state")
        names, bsha = self._bundle()
        snap = {"front_pods": summarize_pods(self.pods("hoss-front", "app=hoss-front")),
                "backend_pods": summarize_pods(self.pods("hoss-backend", "app=hoss-backend")),
                "bundle_sha256": bsha, "bundle_rv": self.kcj("get", "secret", "front-bundle", "-n", "hoss-front")["metadata"]["resourceVersion"],
                "next_uid":self._fileval(os.path.join(state, "next-uid")),
                "marker_text": self._fileval(os.path.join(state, "seed.consumed", n))}
        ident = os.path.join(state, "ident", n)
        snap["ident"] = {f: self._fileval(os.path.join(ident, f)) for f in ("uid", "gen", "op", "ledger", "authorized_keys")} if os.path.isdir(ident) else None
        snap["sa_uid"] = self._uids("get", "serviceaccount", "-n", "hoss-backend", "-l", "hoss.dev/uid")      # live SERVER object UIDs
        snap["crb_uid"] = self._uids("get", "clusterrolebinding", "-l", "hoss.dev/uid")
        return snap, names

    def _uids(self, *a):
        rc, out = self._q(*a, "-o", 'jsonpath={range .items[*]}{.metadata.uid}{"\\n"}{end}')
        return sorted(query_names(rc, out))

    def _read_state(self, d):
        return {f: self._fileval(os.path.join(d, f)) for f in ("ledger", "uid", "gen", "op")}

    def test_06c_seed_lifecycle_and_replay_real_cluster(self):
        """SEED lifecycle + replay (component level on the disposable fixture cluster; NOT installed/offline acceptance). Prerequisites: 01-06b.
        Only public commands: the test stages ONE fresh identity's generated PUBLIC authorized_keys in the root-private seed directory
        (state/seed/<name>/authorized_keys, what the future installer will do) and runs the public locked `reconcile`; the controller allocates
        the UID and creates the owned identity/credential. The test creates NO home slot: production onboarding alone creates the seed
        home (installed home provisioning and same-home/.tmp placement remain unproven). Then: unchanged reconcile (measured no-op), plain `remove` (production bound receipt), and a replay of
        the consumed seed with a DIFFERENT valid key (must create nothing). No token, private key, kubeconfig or log is read or recorded;
        every recorded value is a fixed boolean/label or a numeric nonsecret fact derived from a real observation."""
        cls = type(self)
        n = SEED_NAME
        state = os.path.join(cls.fx, "state")
        sd = os.path.join(state, "seed")
        seed = {}
        alice_dir = os.path.join(state, "ident", "alice")
        alice_before = self._read_state(alice_dir)
        self.assertTrue(alice_before["uid"] and alice_before["gen"])              # fixture-seam identity: uid/gen at least
        rc, _o, err = self.ssh("alice", "umask 077; printf seed-case-marker > /home/op/seed.alice.marker")
        self.assertEqual(rc, 0, err[-200:])
        alice_uid = self._fileval(os.path.join(alice_dir, "uid"))
        alice_gen = self._fileval(os.path.join(alice_dir, "gen"))
        # 1. stage ONE fresh seed through the trusted root-private directory
        uid = int(open(os.path.join(state, "next-uid")).read().strip())
        self.assertGreaterEqual(uid, 20003)
        self.assertNotIn(uid, [u for _n, u in IDENTITIES] + [INVALID_IDENTITY[1]])
        kp = os.path.join(cls.fx, "keys", n)
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-topo", "-f", kp, check=True)
        keys_text = open(kp + ".pub").read()
        os.makedirs(os.path.join(sd, n), mode=0o700)
        sf = os.path.join(sd, n, "authorized_keys")
        with open(sf, "w") as f:
            f.write(keys_text)
        os.chmod(sf, 0o600)
        r = self.topo("reconcile", timeout=900)
        self.assertEqual(r.returncode, 0, "seed reconcile failed:\n" + r.stderr[-800:])
        ident = os.path.join(state, "ident", n)
        st = self._read_state(ident)
        self.assertEqual(st["uid"], str(uid))                                           # the controller allocated exactly the next UID
        sa_name, crb_name, sa_user = f"op-{uid}-e1", f"hoss-op-{uid}-e1", f"system:serviceaccount:hoss-backend:op-{uid}-e1"
        # 2. exact bindings: marker vs actual committed state, seed retirement, provenance
        mk = os.path.join(state, "seed.consumed", n)
        marker = kv(open(mk).read()) if os.path.isfile(mk) else None
        seed["marker"] = judge_seed_marker(marker, st, n, uid, open(os.path.join(ident, "authorized_keys")).read(), ("commit",))
        self.assertEqual(marker["key_sha256"], norm_key_digest(keys_text))             # the STAGED public keys, bound to the permanent marker
        journal = None
        for jp in (os.path.join(state, "pending", f"{n}.add"), os.path.join(ident, "absorbed-add")):
            if os.path.isfile(jp):
                journal = kv(open(jp).read()); break
        seed["provenance_journal"] = judge_seed_journal(journal, n, marker)
        obs = {"seed_entry_retired": not os.path.exists(os.path.join(sd, n)),
               "uid_allocated_by_controller": st["uid"] == str(uid) and int(open(os.path.join(state, "next-uid")).read().strip()) > uid}
        sa = self.kcj("get", "serviceaccount", sa_name, "-n", "hoss-backend")
        crb = self.kcj("get", "clusterrolebinding", crb_name)
        obs["sa_uid_receipt_matches_live"] = sa["metadata"]["uid"] == self._fileval(os.path.join(ident, "sa.uid"))
        obs["crb_uid_receipt_matches_live"] = crb["metadata"]["uid"] == self._fileval(os.path.join(ident, "crb.uid"))
        sec = self.kcj("get", "secret", f"hjb-cred-{uid}", "-n", "hoss-backend")
        obs["owned_labels_exact"] = seed_owned_ok(sa, crb, sec, st, marker, uid, sa_name, self._fileval(os.path.join(state, "ledger.id")))
        obs["credential_secret_present"] = sorted(sec["data"]) == ["authorized_keys", "ca.crt", "hostkey", "relay.pub", "token"]   # key names only
        pod_name = f"hjb-{n}-{uid}"
        self.until("seed backend Pod ready", lambda: seed_pod_ready(self.pods("hoss-backend", f"hoss.dev/uid={uid}"), pod_name), 240)
        obs["backend_pod_ready"] = True
        names, _bs = self._bundle()
        obs["front_bundle_names_identity"] = sorted(names) == sorted(["alice", n])
        self.until("front Deployment ready", lambda: self.kc("get", "deployment", "hoss-front", "-n", "hoss-front", "-o",
                                                              "jsonpath={.status.readyReplicas}").stdout.strip() == b"1", 240)
        # Audit attribution: the identity's OWN node collection read, made from inside its backend Pod as the operator account with its
        # own credential (NOT via SSH, NOT admin impersonation), strictly before any SSH command for this identity.
        audit_since = time.time()
        rd = self.kc("exec", "-n", "hoss-backend", pod_name, "--", "su", "-s", "/bin/bash", "op", "-c",
                     "/usr/local/bin/kubectl --context hoss get nodes --no-headers 2>/dev/null | awk '{print $2}'", timeout=90)
        self.assertEqual(rd.returncode, 0)
        self.assertTrue(rd.stdout.startswith(b"Ready"), "identity's own node read did not succeed")
        seed["audit_attribution"] = observe_audit(lambda: read_audit_tail(lambda *c: sh("docker", "exec", cls.k3s, *c, timeout=60)),
                                                  sa_user, audit_since)
        seed["home_placement"] = self.check_home_placement(n, uid)
        ok, attempts, _rc, cat = poll_ssh(lambda: self.ssh(n, "true"), 240, 5)
        obs["ssh_login"] = ok
        self.assertTrue(ok, f"seeded identity could not log in (attempts={attempts}, last_category={cat})")
        rc, out, err = self.ssh(n, "echo who=$(kubectl --context hoss auth whoami -o jsonpath='{.status.userInfo.username}' 2>&1); "
                                   "echo nodes=$(kubectl --context hoss get nodes --no-headers 2>&1 | awk '{print $2}' | tr '\\n' ,); echo uid=$(id -u)")
        self.assertEqual(rc, 0, err[-300:])
        a = kv(out)
        obs["sa_username_intended"] = a.get("who") == sa_user and a.get("uid") == str(uid)
        obs["node_read"] = a.get("nodes", "").startswith("Ready")
        seed["delivery"] = judge_seed_delivery(obs)
        # negative controls on the same judge (real evidence, one deficiency at a time)
        for k in obs:
            with self.assertRaises(AssertionError, msg=k):
                judge_seed_delivery(dict(obs, **{k: False}))
        # 3. unchanged public reconcile: measured identities, not an exit status
        before, _n1 = self._seed_snapshot(n)
        r = self.topo("reconcile", timeout=900)
        self.assertEqual(r.returncode, 0, "unchanged reconcile failed:\n" + r.stderr[-800:])
        after, _n2 = self._seed_snapshot(n)
        seed["unchanged_reconcile"] = judge_seed_noop(before, after, {
            "sa_uid": sa["metadata"]["uid"], "crb_uid": crb["metadata"]["uid"],
            "backend_names": [f"hjb-alice-{alice_uid}", pod_name]})
        self.assertEqual({f: self._fileval(os.path.join(ident, f)) for f in ("uid", "gen", "op")}, {f: st[f] for f in ("uid", "gen", "op")})
        # 4. plain removal through the real helper
        r = self.topo("remove", n, timeout=900)
        self.assertEqual(r.returncode, 0, "seed identity remove failed:\n" + r.stderr[-800:])
        tomb = [d for d in os.listdir(os.path.join(state, "ident")) if d.startswith(f".removed-{n}.")]
        self.assertEqual(len(tomb), 1)
        td = os.path.join(state, "ident", tomb[0])
        rf = lambda f: self._fileval(os.path.join(td, f))
        receipt = kv(open(os.path.join(td, "rm.receipt")).read()) if os.path.isfile(os.path.join(td, "rm.receipt")) else None
        tinfo = {"ledger": rf("ledger"), "op": rf("op"), "uid": rf("uid"), "cred_epoch": rf("cred.epoch"),
                 "revoked": os.path.exists(os.path.join(td, "revoked")), "cleaned": os.path.exists(os.path.join(td, "cleaned"))}
        seed["removal_receipt"] = judge_removal_receipt(receipt, tinfo, n, uid, 1)
        for label, rec, tb in (("missing", None, tinfo), ("stale_epoch", dict(receipt, verified_epoch="2"), tinfo),
                               ("other_uid", dict(receipt, uid=str(uid + 1)), tinfo), ("other_name", dict(receipt, name="alice"), tinfo),
                               ("no_revoked", receipt, dict(tinfo, revoked=False)), ("no_cleaned", receipt, dict(tinfo, cleaned=False))):
            with self.assertRaises(AssertionError, msg=label):
                judge_removal_receipt(rec, tb, n, uid, 1)
        pp = os.path.join(state, "pending-private")
        priv = os.listdir(pp) if os.path.isdir(pp) else []
        reserved = rf("uid") == str(uid) and int(open(os.path.join(state, "next-uid")).read().strip()) > uid
        seed["removal_disposal"] = judge_removal_disposal(os.path.exists(os.path.join(state, "pending", f"{n}.rot")), priv, reserved)
        # tombstone keeps the same bound marker facts (history now `tombstone`-readable); the marker itself is never touched by removal
        jt = os.path.join(td, "absorbed-add")
        seed["provenance_journal_after_removal"] = judge_seed_journal(kv(open(jt).read()) if os.path.isfile(jt) else None, n, marker)
        seed["marker_after_removal"] = judge_seed_marker(kv(open(mk).read()) if os.path.isfile(mk) else None, tinfo | {"gen": rf("gen")}, n, uid,
                                                         open(os.path.join(td, "authorized_keys")).read(), ("commit",))
        absent = lambda *x: (lambda y: y.returncode == 0 and not y.stdout.strip())(self.kc("get", *x, "--ignore-not-found", "-o", "name"))
        seed["owned_objects_absent"] = all((absent("serviceaccount", sa_name, "-n", "hoss-backend"), absent("clusterrolebinding", crb_name),
                                            absent("secret", f"hjb-cred-{uid}", "-n", "hoss-backend"),
                                            absent("pods", "-n", "hoss-backend", "-l", f"hoss.dev/uid={uid}")))
        self.assertTrue(seed["owned_objects_absent"])
        self.until("front Deployment ready after seed removal", lambda: self.kc("get", "deployment", "hoss-front", "-n", "hoss-front", "-o",
                                                                                 "jsonpath={.status.readyReplicas}").stdout.strip() == b"1", 240)
        names, _bs = self._bundle()
        self.assertEqual(names, ["alice"])
        ok, attempts, _rc, cat = poll_ssh(lambda: self.ssh("alice", "true"), 240, 5)
        self.assertTrue(ok, f"unrelated identity could not log in after seed removal (attempts={attempts}, last_category={cat})")
        rc, out, err = self.ssh("alice", "echo uid=$(id -u); echo m=$(cat /home/op/seed.alice.marker)")
        self.assertEqual((rc, kv(out).get("uid"), kv(out).get("m")), (0, alice_uid, "seed-case-marker"), err[-200:])
        self.assertEqual((self._fileval(os.path.join(alice_dir, "uid")), self._fileval(os.path.join(alice_dir, "gen"))), (alice_uid, alice_gen))
        front_ok = ok                              # the unrelated login just succeeded through the same pinned healthy front
        rc, _o, err = self.ssh(n, "true")
        seed["removed_key_refused"] = judge_seed_key_refused(rc, err, front_ok, n, cls.ip) == "auth_denied"   # strict remote denial; fixed label, no raw error
        self.assertTrue(seed["removed_key_refused"])
        seed["removal_unrelated_identity_preserved"] = True
        # 5. replay: re-stage the consumed seed with a DIFFERENT valid key; nothing may be created
        def replay_snapshot():
            names, bsha = self._bundle()
            return {"marker_text": self._fileval(mk), "next_uid": self._fileval(os.path.join(state, "next-uid")),
                    "ident_dirs": sorted(os.listdir(os.path.join(state, "ident"))),
                    "owned_sa": self._names("get", "serviceaccount", "-n", "hoss-backend", "-l", "hoss.dev/uid"),
                    "owned_crb": self._names("get", "clusterrolebinding", "-l", "hoss.dev/uid"),
                    "cred_secrets": self._names("get", "secrets", "-n", "hoss-backend", "-l", "hoss.dev/uid"),
                    "bundle_names": names,
                    "pending": sorted(os.listdir(os.path.join(state, "pending"))) if os.path.isdir(os.path.join(state, "pending")) else [],
                    "seed_entry_present": os.path.exists(os.path.join(sd, n))}
        rb = replay_snapshot()
        alice_pods = summarize_pods(self.pods("hoss-backend", "app=hoss-backend"))
        kp2 = os.path.join(cls.fx, "keys", n + "-replay")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-topo", "-f", kp2, check=True)
        os.makedirs(os.path.join(sd, n), mode=0o700, exist_ok=True)
        with open(sf, "w") as f:
            f.write(open(kp2 + ".pub").read())
        os.chmod(sf, 0o600)
        self.assertNotEqual(norm_key_digest(open(kp2 + ".pub").read()), norm_key_digest(keys_text))
        r = self.topo("reconcile", timeout=900)
        self.assertEqual(r.returncode, 0, "replay reconcile failed:\n" + r.stderr[-800:])
        ra = replay_snapshot()
        seed["replay"] = judge_seed_replay(rb, ra, n)
        ok, attempts, _rc, cat = poll_ssh(lambda: self.ssh("alice", "true"), 180, 5)
        self.assertTrue(ok, f"unrelated operator service broken by the replay (attempts={attempts}, last_category={cat})")
        for who in (n, n + "-replay"):                                               # neither the old nor the replayed key admits the name
            rc, _o, err = self.ssh(who, "true", user=n)
            self.assertEqual(judge_seed_key_refused(rc, err, ok, n, cls.ip), "auth_denied")
        seed["replay"]["old_and_replayed_keys_refused"] = True
        self.assertEqual(summarize_pods(self.pods("hoss-backend", "app=hoss-backend")).keys(), alice_pods.keys())
        seed["replay"]["unrelated_operator_service_intact"] = True
        # replay negative controls: the judge must reject every resurrection shape
        for label, mut in (("new_uid", {"next_uid": "99999"}), ("identity_created", {"ident_dirs": ra["ident_dirs"] + [n]}),
                           ("route", {"bundle_names": ra["bundle_names"] + [n]}), ("sa", {"owned_sa": ra["owned_sa"] + ["serviceaccount/x"]}),
                           ("marker_changed", {"marker_text": "x"}), ("seed_left", {"seed_entry_present": True}),
                           ("pending", {"pending": ["x.add"]})):
            with self.assertRaises(AssertionError, msg=label):
                judge_seed_replay(rb, dict(ra, **mut), n)
        for k, v in (("marker_text", None), ("next_uid", None), ("seed_entry_present", None), ("owned_sa", None)):
            with self.assertRaises(AssertionError, msg=k):
                judge_seed_replay(dict(rb, **{k: v}), dict(ra, **{k: v}), n)
        for rc_, err_ in ((124, ""), (255, "Connection refused"), (255, "Connection timed out")):      # inconclusive outcomes never prove denial
            with self.assertRaises(AssertionError):
                judge_ssh_denial(rc_, err_, True)
            with self.assertRaises(AssertionError):
                judge_seed_key_refused(rc_, err_, True, n, cls.ip)
        seed["scope"] = ("component only, disposable fixture cluster: seed onboarding via public reconcile, unchanged-reconcile no-op measured by Pod/container/"
                         "server-object identities, plain remove judged by the production bound removal receipt, replay of the consumed seed. The home slot "
                         "is mounted by the fixture (installed home provisioning unproven). Audit: only the shipped Metadata policy's attribution of the "
                         "seeded identity's own node list (fixture cluster, bounded private log). No independent post-removal API authentication probe; no "
                         "installer staging, systemd, scheduled/batch rotation, operation watchdog, offline/reboot or full appliance claim")
        self.ev["seed"] = seed

    def test_07_invalid_credential_never_ready_nothing_published(self):
        """ONE controlled negative case through the public CLI. Prerequisites: tests 01-06. Fresh identity carol/20010 with its own bounded
        slot and a fixture-only credential file that passes the producer's checks (non-empty) but is rejected by the real backend entry
        (token charset), so the real Pod is created and never becomes Ready. Expected: `add` fails (non-zero, bounded), nothing is published
        (no bundle, front at replicas 0, no front pod) and the identity cannot log in. Honest limit: a syntactically valid but unauthorised
        token would NOT fail readiness (the shipped readiness probe is a TCP check on sshd and the entry never calls the API at startup), so
        this proves entry-validation rejection, not API authentication failure."""
        cls = type(self)
        n, u = INVALID_IDENTITY
        c = os.path.join(cls.fx, "creds")
        cls._mount_slot(n, u)
        kp = os.path.join(cls.fx, "keys", n)
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hossjb-topo", "-f", kp, check=True)
        shutil.copy(kp + ".pub", os.path.join(c, f"{n}.ak"))
        tp = os.path.join(c, f"{n}.token")
        with open(tp, "wb") as f:
            f.write(INVALID_TOKEN)
        os.chmod(tp, 0o600)
        t0 = time.monotonic()
        r = self.topo("add", n, str(u), tp, f"{c}/ca", f"{c}/{n}.ak", timeout=480, ready_wait="90")
        secs = round(time.monotonic() - t0, 1)
        self.assertNotEqual(r.returncode, 0, "add unexpectedly succeeded with an invalid credential")
        self.assertIn("not ready", r.stderr)                         # fixed helper message only; never recorded
        self.assertLess(secs, 470)
        # actual cluster state (each query fails closed): the Pod exists, was never Ready, died in the entry's credential validation
        pod = self.kcj("get", "pod", f"hjb-{n}-{u}", "-n", "hoss-backend")
        verdict = judge_never_ready(pod)
        # nothing published; front withdrawn
        wd = judge_withdrawn(self._q("get", "deployment", "hoss-front", "-n", "hoss-front", "-o", "jsonpath={.spec.replicas}"),
                             self._q("get", "pods", "-n", "hoss-front", "-l", "app=hoss-front", "-o", "name"),
                             self._q("get", "secrets", "-n", "hoss-front", "-l", "hoss.dev/front=true", "-o", "name"))
        # no SSH admission for the failed identity (and no frontend to admit anyone)
        rc, _out, err = self.ssh("carol", "true")
        cat = classify_ssh_failure(rc, err)
        self.assertNotEqual(rc, 0, "failed identity gained SSH admission")
        self.assertNotIn(cat, ("ok", "host_key_mismatch"))
        self.ev["invalid_credential"] = {"identity": f"{n}/{u}", "helper_returncode": r.returncode, "helper_category": "nonzero_backend_not_ready_nothing_published",
                                         "helper_seconds": secs, "ready_wait_seconds": 90, "pod": verdict, "withdrawn": wd,
                                         "ssh_category": cat, "ssh_admitted": False}

    def _q(self, *a):
        r = self.kc(*a)
        return r.returncode, r.stdout

    def test_99_all_runtime_checks_ran(self):
        t = type(self).ev.get("tests", {})
        self.assertTrue(type(self).ev.get("setup_complete"))
        for name in RUNTIME_TESTS[:-1]:
            self.assertEqual(t.get(name), "pass", name)
