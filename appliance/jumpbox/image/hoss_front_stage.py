#!/usr/bin/env python3
"""HOSS frontend trusted-material staging (#83). NOT INSTALLED: the topology stays uninstalled (replicas 0).

Consumes ONE control-owned, read-only, versioned bundle at a fixed path and stages everything the frontend needs under /run/hoss/front,
BEFORE the broker binds its socket and BEFORE the authentication sshd starts. Python 3 standard library + OpenSSH `ssh-keygen` only.

Bundle (BUNDLE_FILE, JSON, <= MAX_BUNDLE bytes, read ONCE = one snapshot; duplicate keys / unknown keys / wrong types rejected):
  {"schema": "hoss.front-bundle/v1",
   "host_key": "<unencrypted OpenSSH ed25519 private key, PEM text>",           # stable, control-generated; never generated here
   "identities": [                                                              # 1..8
     {"name": "alice", "uid": 20001, "gen": "<8-64 [A-Za-z0-9-]>",
      "authorized_keys": ["ssh-ed25519 AAAA... [comment]", ...],                # 1..16 plain ssh-ed25519/ssh-rsa keys, no options
      "relay_key": "<unencrypted OpenSSH ed25519 private key>",                 # front transport -> THIS identity's backend only
      "backend_host": "<DNS name>", "backend_pin": "ssh-ed25519 AAAA...",       # strict pin of the backend host key
      "backend_user": "op"}]}                                                   # optional, default "op"; backend port is fixed 2200
Producer contract: write bundle.json into a read-only mount at BUNDLE_DIR (a Secret volume is fine: the file may be a symlink INTO the
same directory; it is resolved and must stay inside it). Names/uids/gens are unique; the bundle is replaced as a whole, never edited.
Consumer contract (here): validate everything in memory first; only then wipe and re-create the staged tree (a restart never trusts a
previous run's files), then verify. Any problem raises StageError (the entry exits 78 and serves nothing). Nothing private is logged.
"""
import json
import os
import re
import shutil
import stat
import subprocess

SCHEMA = "hoss.front-bundle/v1"
BUNDLE_DIR = "/run/hoss/bundle"
BUNDLE_FILE = BUNDLE_DIR + "/bundle.json"
BOUNDARY = "/run/hoss"
FRONT_ROOT = "/run/hoss/front"
RUN_PARENT = "/run"
BASE_DIR = "/usr/share/hoss"
MAX_BUNDLE = 262144
MAX_IDENTITIES = 8
MAX_KEYS = 16
MAX_LINE = 600
MAX_PEM = 4096
MIN_UID = 20001
MAX_UID = 3999999999
TRANSPORT_UID = 19001
OPS_GID = 20000
NAME_RE = re.compile(r"^[a-z]([a-z0-9-]{0,29}[a-z0-9])?\Z")
GEN_RE = re.compile(r"^[A-Za-z0-9-]{8,64}\Z")
KEY_RE = re.compile(r"^ssh-(ed25519|rsa) [A-Za-z0-9+/=]{20,1000}( [A-Za-z0-9@._-]{1,64})?\Z")
PIN_RE = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/=]{20,200}\Z")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\Z")
USER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}\Z")
PEM_RE = re.compile(r"^-----BEGIN OPENSSH PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END OPENSSH PRIVATE KEY-----\n?\Z")


class StageError(Exception):
    pass


def _dup_free(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise StageError("duplicate key in bundle")
        d[k] = v
    return d


def _bad_const(_):
    raise StageError("non-finite number in bundle")


def read_bundle(bundle_dir=BUNDLE_DIR, owner=0):
    """One bounded read of the bundle snapshot. The file must resolve (symlinks allowed only INSIDE bundle_dir, e.g. a Secret's ..data)
    to a regular, root-owned, not group/other-writable file of <= MAX_BUNDLE bytes."""
    try:
        base = os.path.realpath(bundle_dir)
        real = os.path.realpath(os.path.join(bundle_dir, "bundle.json"))
        if not (real == base + "/bundle.json" or real.startswith(base + "/")):
            raise StageError("bundle resolves outside its directory")
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise StageError("bundle missing or unreadable")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or (stat.S_IMODE(st.st_mode) & 0o022):
            raise StageError("bundle is not a root-owned, non-writable regular file")
        if st.st_size > MAX_BUNDLE:
            raise StageError("bundle too large")
        data = os.read(fd, MAX_BUNDLE + 1)
    except OSError:
        raise StageError("bundle unreadable")
    finally:
        os.close(fd)
    if not data or len(data) > MAX_BUNDLE:
        raise StageError("bundle empty or too large")
    return data


def _names(path):
    out = set()
    try:
        with open(path) as f:
            for line in f:
                if line and not line.startswith("#"):
                    out.add(line.split(":", 1)[0])
    except OSError:
        raise StageError("base account file missing")
    return out


def _uids(path):
    out = set()
    try:
        with open(path) as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) > 3 and p[2].isdigit():
                    out.add(int(p[2]))
    except OSError:
        raise StageError("base account file missing")
    return out


def _pem(v, what):
    if not isinstance(v, str) or len(v) > MAX_PEM or not PEM_RE.match(v):
        raise StageError(f"{what} is not an OpenSSH private key")
    return v if v.endswith("\n") else v + "\n"


def parse(data, base_dir=BASE_DIR):
    """Validate the whole bundle IN MEMORY (no filesystem side effects). Returns a normalised dict or raises StageError."""
    try:
        b = json.loads(data.decode("utf-8"), object_pairs_hook=_dup_free, parse_constant=_bad_const)
    except StageError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise StageError("bundle is not valid JSON")
    if not isinstance(b, dict) or set(b) != {"schema", "host_key", "identities"} or b["schema"] != SCHEMA:
        raise StageError("bundle schema/keys mismatch")
    host_key = _pem(b["host_key"], "host_key")
    ids = b["identities"]
    if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_IDENTITIES:
        raise StageError(f"identities must be a list of 1..{MAX_IDENTITIES}")
    reserved_names = _names(base_dir + "/passwd") | _names(base_dir + "/group")
    reserved_uids = _uids(base_dir + "/passwd") | {TRANSPORT_UID, OPS_GID}
    names, uids, out = set(), set(), []
    allowed = {"name", "uid", "gen", "authorized_keys", "relay_key", "backend_host", "backend_pin"}
    for i in ids:
        if not isinstance(i, dict) or not set(i) >= allowed or not set(i) <= allowed | {"backend_user"}:
            raise StageError("identity keys mismatch")
        n, u, g = i["name"], i["uid"], i["gen"]
        if not isinstance(n, str) or not NAME_RE.match(n):
            raise StageError("identity name invalid")
        if type(u) is not int or not MIN_UID <= u <= MAX_UID:
            raise StageError("identity uid invalid")
        if not isinstance(g, str) or not GEN_RE.match(g):
            raise StageError("identity gen invalid")
        if n in reserved_names or u in reserved_uids:
            raise StageError("identity name or uid is reserved")
        if n in names or u in uids:
            raise StageError("duplicate identity name or uid")
        names.add(n)
        uids.add(u)
        ak = i["authorized_keys"]
        if not isinstance(ak, list) or not 1 <= len(ak) <= MAX_KEYS or len(set(ak)) != len(ak):
            raise StageError("authorized_keys must be 1..16 unique keys")
        for k in ak:
            if not isinstance(k, str) or len(k) > MAX_LINE or not KEY_RE.match(k):
                raise StageError("authorized key invalid (plain ssh-ed25519/ssh-rsa only)")
        h, p = i["backend_host"], i["backend_pin"]
        if not isinstance(h, str) or not HOST_RE.match(h) or ".." in h:
            raise StageError("backend_host invalid")
        if not isinstance(p, str) or not PIN_RE.match(p):
            raise StageError("backend_pin invalid")
        user = i.get("backend_user", "op")
        if not isinstance(user, str) or not USER_RE.match(user):
            raise StageError("backend_user invalid")
        out.append({"name": n, "uid": u, "gen": g, "authorized_keys": ak, "relay_key": _pem(i["relay_key"], "relay_key"),
                    "host": h, "pin": p, "user": user})
    return {"host_key": host_key, "identities": out}


def _write(path, data, mode, uid, gid):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, data if isinstance(data, bytes) else data.encode())
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def _mkdir(path, mode, uid=0, gid=0):
    os.mkdir(path, 0o700)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def _keycheck(path, env):
    try:
        r = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", path], capture_output=True, timeout=15, env=env)
    except (OSError, subprocess.SubprocessError):
        raise StageError("ssh-keygen unavailable or timed out")
    if r.returncode != 0 or not r.stdout.startswith(b"ssh-ed25519 "):
        raise StageError("private key is not a usable unencrypted ed25519 key")


def stage(spec, root=FRONT_ROOT, base_dir=BASE_DIR, boundary=BOUNDARY, owner_uid=0, transport_gid=19001, ops_gid=OPS_GID,
          parent=None):
    """Wipe and re-create the staged tree from a validated `spec`. Fixture arguments exist only for unprivileged unit tests; the
    production entry passes none. Layout (all root-owned; relay material root:<transport_gid> 0640):
      root/{broker 0711, etc, keys, relay, sshd 0700}; etc/{passwd,group,shadow}; keys/<name>; relay/<uid>.{conf,key,kh}; sshd/<hostkey>"""
    env = {"PATH": "/usr/bin:/bin", "LANG": "C"}
    try:
        # sshd StrictModes rejects authorized_keys under ANY group/other-writable ancestor up to "/". In the pod /run is an emptyDir,
        # which kubelet creates 0777, so the parent of the boundary must be made 0755 (we are root-owned-capable: owner chmod needs no
        # FOWNER). Production only (default boundary); fixtures pass their own boundary and never touch a real directory.
        if parent is None and boundary == BOUNDARY:
            parent = RUN_PARENT
        if parent is not None and os.path.isdir(parent) and not os.path.islink(parent):
            os.chmod(parent, 0o755)
        if not os.path.isdir(boundary):
            os.mkdir(boundary, 0o755)
            os.chown(boundary, owner_uid, 0 if owner_uid == 0 else os.getgid())
        os.chmod(boundary, 0o755)
        if os.path.lexists(root):
            if os.path.islink(root) or not os.path.isdir(root):
                raise StageError("front root is not a directory")
            for e in os.listdir(root):                   # emptyDir content survives container restarts: never trust it
                p = os.path.join(root, e)
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p)
                else:
                    os.unlink(p)
        else:
            os.mkdir(root, 0o700)
        gid0 = 0 if owner_uid == 0 else os.getgid()
        os.chown(root, owner_uid, gid0)
        os.chmod(root, 0o755)
        for d, m in (("broker", 0o711), ("etc", 0o755), ("keys", 0o755), ("relay", 0o755), ("sshd", 0o700)):
            _mkdir(f"{root}/{d}", m, owner_uid, gid0)
        ids = spec["identities"]
        ops = ",".join(i["name"] for i in ids)

        def base(name):
            with open(f"{base_dir}/{name}") as f:
                return f.read()
        grp = [l for l in base("group").splitlines() if not l.startswith("hoss-operators:")]
        _write(f"{root}/etc/passwd", base("passwd") + "".join(
            f"{i['name']}:x:{i['uid']}:{ops_gid}:operator:/var/empty:/bin/sh\n" for i in ids), 0o644, owner_uid, gid0)
        _write(f"{root}/etc/group", "\n".join(grp) + f"\nhoss-operators:x:{ops_gid}:{ops}\n", 0o644, owner_uid, gid0)
        _write(f"{root}/etc/shadow", base("shadow") + "".join(f"{i['name']}:*:19000:0:99999:7:::\n" for i in ids), 0o600, owner_uid, gid0)
        _write(f"{root}/sshd/ssh_host_ed25519_key", spec["host_key"], 0o600, owner_uid, gid0)
        for i in ids:
            u = i["uid"]
            _write(f"{root}/keys/{i['name']}", "".join(k + "\n" for k in i["authorized_keys"]), 0o644, owner_uid, gid0)
            conf = (f"Host backend\n  HostName {i['host']}\n  Port 2200\n  User {i['user']}\n  IdentityFile {root}/relay/{u}.key\n"
                    f"  UserKnownHostsFile {root}/relay/{u}.kh\n  GlobalKnownHostsFile /dev/null\n  ConnectTimeout 8\n")
            _write(f"{root}/relay/{u}.conf", conf, 0o640, owner_uid, transport_gid)
            _write(f"{root}/relay/{u}.key", i["relay_key"], 0o600, owner_uid, gid0)   # 0640 only AFTER the usability check below
            _write(f"{root}/relay/{u}.kh", f"[{i['host']}]:2200 {i['pin']}\n", 0o640, owner_uid, transport_gid)
    except OSError as e:
        raise StageError(f"staging failed: {e.strerror or 'io error'}")
    # key usability is checked with the staged account files in place (ssh-keygen resolves uid 0 through /etc/passwd)
    _keycheck(f"{root}/sshd/ssh_host_ed25519_key", env)
    for i in ids:
        k = f"{root}/relay/{i['uid']}.key"
        _keycheck(k, env)
        try:                      # transport-only access: root:<transport gid> 0640 (ssh-keygen/ssh refuse group-readable keys owned by the caller)
            os.chown(k, owner_uid, transport_gid)
            os.chmod(k, 0o640)
        except OSError as e:
            raise StageError(f"staging failed: {e.strerror or 'io error'}")
    return [i["uid"] for i in ids]


def stage_from_bundle(bundle_dir=BUNDLE_DIR, **kw):
    """Read once, validate fully in memory, then stage. Production entry: no arguments."""
    # The bundle must be owned by the SAME control owner that owns the staged tree: root (0) in production (no arguments), an explicit
    # owner_uid only in unprivileged unit fixtures.
    return stage(parse(read_bundle(bundle_dir, owner=kw.get("owner_uid", 0)), kw.get("base_dir", BASE_DIR)), **kw)
