#!/usr/bin/env python3
"""HOSS front admission broker (#83 step 2). NOT INSTALLED: not referenced by the Containerfile, entrypoint, sshd_config or manifests.
installed=false; the resource-isolation architecture is INCOMPLETE (see docs/appliance/JUMPBOX-ARCHITECTURE-CHECKPOINT.md).

The broker owns the real SSH transport child (standard OpenSSH, fixed argv) for each relayed session and releases a per-peer admission
only after waitpid() confirmed that the child it spawned exited. Rules:

* Peer identity = Unix SO_PEERCRED of the connecting socket. Nothing in the message (uid, route, target, path, pid) is trusted;
  a message carrying any extra field is rejected.
* The backend is selected only by the broker's own route table (loaded once from control-owned files); the caller supplies at most the
  original command (one bounded string) and tty flag, plus exactly three descriptors (stdin, stdout, stderr).
* Local IPC only: one SOCK_STREAM Unix socket under a checked fixed control root; one request (<= MAX_REQUEST bytes: the worst-case
  json.dumps encoding of the 2048-character command domain, 12 bytes per supplementary character, plus envelope; replies stay <= MAX_MSG).
  The request may arrive in any number of fragments (nonblocking, one recvmsg per readiness event, all under the ORIGINAL pending
  deadline); the descriptors are sent once, with the first fragment, and held (<= NFDS per pending connection) until it completes. Exactly NFDS
  SCM_RIGHTS descriptors; no TCP. Pending (not yet read) connections are bounded and time out.
* Admission: <= MAX_PER_PEER live transports per uid, <= MAX_IDENTITIES distinct uids with live transports. A client "release" is never
  honoured; client EOF cancels its transport (SIGTERM to the owned process group, bounded escalation to SIGKILL) and the slot is freed
  only after the child was reaped.
* Lifecycle: production main() refuses to run unless it is PID 1 of a private PID namespace, so if the broker dies the kernel tears down
  every transport before a restarted frontend can accept anything. PR_SET_PDEATHSIG (set AFTER the uid/gid change, parent re-checked)
  is defence in depth only and is NOT relied on for accounting.

Python 3 standard library only. Library classes take explicit fixture dependencies (getpeer, argv_for, allowed, confine); the production
entry main() takes no arguments and reads no path/uid/target from argv or the environment.
"""
import array
import collections
import ctypes
import json
import math
import os
import resource
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time
import weakref

MAX_MSG = 4096          # REPLY bound only (broker replies, ReplyReader); requests use MAX_REQUEST
MAX_CMD = 2048
# Request bound: json.dumps (ensure_ascii) of MAX_CMD supplementary characters is 12 bytes each (surrogate pair \uXXXX\uXXXX);
# envelope '{"v": 1, "cmd": "", "tty": false}' is 33 bytes -> 24609 worst case; 31 bytes of slack for other whitespace.
MAX_REQUEST = MAX_CMD * 12 + 64
NFDS = 3
MAX_PER_PEER = 4
MAX_IDENTITIES = 8
MAX_PENDING = 16
PENDING_TIMEOUT = 5.0
GRACE = 3.0
MIN_UID = 20001
MAX_PID = 2**31 - 1   # pid_t is a signed 32-bit value
ORPHAN_BATCH = 8      # LifetimeSet opt-in orphan collection: at most this many consumptions per poll / shutdown


def _is_child_reaper():
    """True iff orphans can be re-parented to this process: PID 1 of its namespace or a PR_SET_CHILD_SUBREAPER process."""
    if os.getpid() == 1:
        return True
    flag = ctypes.c_int(0)
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.prctl(37, ctypes.byref(flag), 0, 0, 0) == 0 and flag.value == 1     # PR_GET_CHILD_SUBREAPER

# fixed production constants (main() uses ONLY these)
BOUNDARY = "/run/hoss"   # fixed trust boundary: every ancestor of the control paths up to here must be root-owned, not group/other-writable
CONTROL_ROOT = "/run/hoss/front"
SOCK_DIR = CONTROL_ROOT + "/broker"
SOCK_PATH = SOCK_DIR + "/broker.sock"
RELAY_DIR = CONTROL_ROOT + "/relay"
SSH_BIN = "/usr/bin/ssh"
TRANSPORT_UID = 19001   # dedicated trusted transport uid, disjoint from operator/backend uids (provisioning is NOT done here)
TRANSPORT_GID = 19001
PR_SET_PDEATHSIG = 1

# frontend image only (main_front): the trusted authentication sshd the broker supervises as a child. Fixed paths, no overrides.
FRONT_SSHD = ["/usr/sbin/sshd", "-D", "-e", "-f", "/etc/hoss/sshd_config.front"]
FRONT_SSHD_CONFIG = "/etc/hoss/sshd_config.front"
FRONT_HOSTKEY = CONTROL_ROOT + "/sshd/ssh_host_ed25519_key"
FRONT_KEYS_DIR = CONTROL_ROOT + "/keys"
FRONT_ETC = CONTROL_ROOT + "/etc"
# Hard per-uid limits (RLIMIT_NPROC is counted per REAL uid; uid 0 is exempt in the init user namespace, so control is budgeted by the
# pod pids limit instead). sshd inherits the operator limits; operator sessions inherit them from sshd and cannot raise them.
# RLIMIT_NPROC counts ALL processes of a REAL uid system-wide (every pod/container on the node), not per container. The frontend operator
# uid is the SAME uid as that identity's backend operator, so backend work (hard limit BACKEND_NPROC) shares one counter with the
# frontend session tasks. The frontend limit must therefore cover backend tasks + frontend tasks, otherwise ordinary backend work blocks
# new SSH sessions. NOTE: the larger uid limit also raises the per-uid ceiling of frontend tasks to OP_NPROC - backend tasks; only
# ADMITTED relays are capped at FRONT_TASKS_PER_IDENTITY (see below). This limit is the shared-counter correction, not a pod budget.
BACKEND_NPROC = 64                             # equals hoss-backend-entry's default HOSS_OP_NPROC (checked by test)
FRONT_TASKS_PER_RELAY = 3                      # sshd post-auth session (operator uid) + sh (ForceCommand) + hoss-front client
FRONT_TASKS_PER_IDENTITY = MAX_PER_PEER * FRONT_TASKS_PER_RELAY   # 12: ADMITTED relays only (see "what is NOT bounded" below)
FRONT_NPROC_SLACK = 4
OP_NPROC = BACKEND_NPROC + FRONT_TASKS_PER_IDENTITY + FRONT_NPROC_SLACK   # 80, shared counter with the backend
OP_NOFILE = 64
TRANSPORT_NPROC = 40   # uid 19001, shared by all relays: 8 identities x 4 relays = 32 transports, +8 headroom
TRANSPORT_NOFILE = 64
FRONT_POD_PIDS = 256       # pod pids limit (cgroup), the only bound on the whole front pod
FRONT_PIDS_HEADROOM = 32   # required spare pids for control (broker, listener, [priv] children, transports starting)
# What is enforced, honestly (see docs/appliance/JUMPBOX-ARCHITECTURE-CHECKPOINT.md "front process budget"):
#  * kernel RLIMIT_NPROC, per REAL uid, system-wide: total tasks of an operator uid (front + backend) can never exceed OP_NPROC for a
#    front fork and BACKEND_NPROC for a backend fork. This is the ONLY per-identity bound on front tasks: OP_NPROC - backend tasks.
#  * broker admission: <= MAX_PER_PEER live RELAYS per uid. It runs AFTER sshd has authenticated and forked the session tasks, so it
#    bounds admitted relays (12 tasks), not authenticated-but-not-yet-admitted, rejecting or reaping connections.
#  * sshd MaxSessions is per NETWORK CONNECTION and MaxStartups covers UNAUTHENTICATED connections only; neither bounds the number of
#    authenticated connections of one uid.
# So the "<= 12 front tasks per identity" figure holds for admitted relays only; transient authenticated connections are bounded per
# uid only by the kernel cap and for the pod only by FRONT_POD_PIDS. The pod headroom is therefore NOT established by per-uid limits.


def nproc_accounting(backend_tasks, front_sessions, front_limit=None, backend_limit=None, pending=0):
    """Pure accounting of the shared per-uid counter: (can_open_one_more_session, backend_headroom_left).
    front_sessions = admitted relays; pending = authenticated connections not (yet) admitted/being rejected or reaped, each holding up to
    FRONT_TASKS_PER_RELAY tasks. The kernel admits a front fork only while the uid's total task count stays within the front limit;
    a backend fork needs the total below the backend limit (so front tasks shrink what the backend may fork)."""
    fl = OP_NPROC if front_limit is None else front_limit
    bl = BACKEND_NPROC if backend_limit is None else backend_limit
    front_now = (front_sessions + pending) * FRONT_TASKS_PER_RELAY
    can_open = front_sessions < MAX_PER_PEER and backend_tasks + front_now + FRONT_TASKS_PER_RELAY <= fl
    return can_open, bl - (backend_tasks + front_now)


def front_tasks_bound_per_uid(backend_tasks, limit=None):
    """Kernel-enforced upper bound on FRONT tasks of one operator uid given its current backend tasks (the real per-identity bound)."""
    return max(0, (OP_NPROC if limit is None else limit) - backend_tasks)


def front_pod_worst_case(backend_by_uid=None, identities=MAX_IDENTITIES):
    """ANALYSIS ONLY (callers: tests/docs; no runtime decision uses it). NOT an enforced upper bound and NOT an admission fix.
    Conservative scenario of what the PER-UID kernel limits alone allow: every identity's front tasks up to its kernel bound
    + transports (uid 19001, constant) + root control (broker, listener = 2; <= 8 pre-auth [priv]+privsep = 16 constants)
    + one root monitor ([priv]) per single operator task (each task modeled as its own authenticated connection, which
    is conservative: idle authenticated connections need not have a session client, so no division by two; odd residual counts
    count fully). Exclusions: no real sshd/session task layout, pending/reaping transitions, kernel/cgroup accounting overhead,
    or other pod processes. Returns (total, per_uid_front_bound)."""
    backend_by_uid = backend_by_uid or {}
    per_uid = [front_tasks_bound_per_uid(backend_by_uid.get(i, 0)) for i in range(identities)]
    priv = sum(per_uid)   # one monitor per operator task (conservative; see docstring)
    return sum(per_uid) + TRANSPORT_NPROC + 2 + 16 + priv, per_uid


def limits_pre(nproc, nofile):
    """preexec helper: hard AND soft limits (lowers soft first by setting both at once)."""
    def f():
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return f


def _close_all(fds):
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


def peer_uid(conn):
    """The ONLY source of caller identity: kernel-reported credentials of the connected socket."""
    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    # Linux struct ucred: signed pid_t, unsigned uid_t and gid_t. Operator UIDs
    # may exceed INT_MAX; treating them as signed denies an otherwise valid route.
    _pid, uid, _gid = __import__("struct").unpack("iII", cred)
    return uid


class Admission:
    def __init__(self, per_peer=MAX_PER_PEER, identities=MAX_IDENTITIES):
        self.per_peer, self.identities, self.live = per_peer, identities, {}

    def try_admit(self, uid, token):
        """None when admitted, else 'busy' (peer at its limit) or 'identities' (too many distinct identities)."""
        s = self.live.get(uid)
        if s is None:
            if len(self.live) >= self.identities:
                return "identities"
            s = set()
        if len(s) >= self.per_peer:
            return "busy"
        s.add(token)
        self.live[uid] = s
        return None

    def release(self, uid, token):
        s = self.live.get(uid)
        if s is not None:
            s.discard(token)
            if not s:
                del self.live[uid]

    def count(self, uid):
        return len(self.live.get(uid, ()))


class StartFailedNoChild(Exception):
    """Raised by a supervisor starter that can PROVE no child/process was created (e.g. failed before any spawn). Only this frees a
    reservation without terminal evidence; every other starter failure is ambiguous and keeps the slot held."""


class ConnectionReservation:
    """One reservation: a fresh identity bound to (at most) one owned supervisor. Identity is object identity, never a reusable number."""
    __slots__ = ("generation", "supervisor", "state", "terminal", "exit_ok", "poisoned", "outcome", "cleanup")

    def __init__(self, generation):
        self.generation = generation
        self.outcome = None       # OBSERVATION ONLY: "worker_failed" iff the bound supervisor's collected status was exactly a normal exit
        self.cleanup = None       # SUP_WORKER_FAILED; cleanup: None | "clean" | "invalid" | "missing" (the one frame judged through EOF).
        #                           Neither value ever frees, credits or un-poisons anything: a failed worker stays poisoned and held.
        self.supervisor = None
        self.state = "starting"   # starting | running | ambiguous
        self.terminal = None      # None (no report yet) | "clean"
        self.exit_ok = None       # None (no collected status yet) | True (normal zero exit of the bound supervisor)
        self.poisoned = None      # reason string once evidence failed/conflicted: the slot can then never be freed by events


class ConnectionReservations:
    """Pre-worker connection admission, independent of the relay admission table. DISABLED library component: nothing in the broker uses it yet.

    * capacity is explicit (positive int, no default); a reservation is taken BEFORE the supplied starter runs; the starter never runs when full.
    * A slot is freed ONLY when, for the same reservation, BOTH (a) an explicit clean terminal report with no remaining children and (b) the
      actual collected wait status of the bound supervisor showing a normal zero exit have arrived (either order). There is no token-only
      release. Incomplete evidence stays held; failed/abnormal/conflicting evidence or EOF without a report poisons the reservation (held).
    * Each live reservation has its own distinct supervisor object; a starter returning a handle already bound to a live reservation is an
      ambiguous (held) start that does not disturb the original.
    * Stale (already freed/unknown) or wrong-source events (reports, EOF and exits alike) raise ValueError and touch no reservation.
      Held (ambiguous/failed/conflicting) evidence is held for the table lifetime; there is no timeout release.
    * State is exactly the live reservations (<= capacity); freed reservations leave no history.
    """

    def __init__(self, capacity):
        if type(capacity) is not int or capacity < 1:
            raise ValueError("capacity must be an explicit positive integer")
        self.capacity = capacity
        self._live = {}
        self._gen = 0

    def held(self):
        return len(self._live)

    def reserve(self, starter):
        """(reservation, None) when started; (None, 'full') when at capacity (starter NOT invoked); (None, 'no_child') for a definite
        no-child start failure (slot freed); (reservation, 'ambiguous') when the start outcome is unknown (slot stays held, no events can free it)."""
        if len(self._live) >= self.capacity:
            return None, "full"
        self._gen += 1
        res = ConnectionReservation(self._gen)
        self._live[res] = res
        try:
            sup = starter(res)
        except StartFailedNoChild:
            del self._live[res]
            return None, "no_child"
        except BaseException as e:
            res.state, res.poisoned = "ambiguous", "ambiguous start"   # held first, so even an interrupt cannot free it
            if not isinstance(e, Exception):
                raise
            return res, "ambiguous"
        if sup is None:
            res.state, res.poisoned = "ambiguous", "starter returned no supervisor"
            return res, "ambiguous"
        if any(o.supervisor is sup for o in self._live.values()):
            # an already-bound handle: not proven to be a distinct owned supervisor. Hold it (no owner bound, so no event can ever free
            # it) and leave the original reservation and its owner untouched.
            res.state, res.poisoned = "ambiguous", "starter returned an already-bound supervisor"
            return res, "ambiguous"
        res.supervisor, res.state = sup, "running"
        return res, None

    def _check(self, res, supervisor=None, need_owner=False):
        # type first: None / unhashable / arbitrary objects are rejected before any dereference or hashing
        if type(res) is not ConnectionReservation or self._live.get(res) is not res:
            raise ValueError("stale or foreign reservation")
        if need_owner and (res.supervisor is None or supervisor is not res.supervisor):
            raise ValueError("event from a supervisor that does not own this reservation")

    def _poison(self, res, why):
        if res.poisoned is None:
            res.poisoned = why
        return False

    def _try_free(self, res):
        if res.poisoned is None and res.terminal == "clean" and res.exit_ok is True:
            del self._live[res]
            return True
        return False

    def terminal_report(self, res, source, report):
        """Terminal cleanup report for `res`, which must come from the supervisor handle `source` that owns `res` (checked together with the
        reservation identity; a foreign source raises ValueError and changes nothing). Only {"terminal": True, "clean": True,
        "remaining_children": 0} counts; anything else poisons. Returns True iff this event completed the reservation (slot freed)."""
        self._check(res, source, need_owner=True)
        good = (isinstance(report, dict) and set(report) == {"terminal", "clean", "remaining_children"} and report["terminal"] is True
                and report["clean"] is True and type(report["remaining_children"]) is int and report["remaining_children"] == 0)
        if res.poisoned is not None:
            if res.outcome == "worker_failed" and res.cleanup is None:
                res.cleanup = "clean" if good else "invalid"     # observation only; the reservation stays poisoned and held
            return False
        if not good:
            return self._poison(res, "failed or malformed terminal report")
        res.terminal = "clean"            # an identical duplicate is idempotent
        return self._try_free(res)

    def supervisor_exit(self, res, supervisor, status):
        """The actual integer wait status collected for the bound supervisor. Normal zero exit counts; anything else poisons."""
        self._check(res, supervisor, need_owner=True)
        if res.poisoned is not None:
            return False
        if type(status) is not int or not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
            if type(status) is int and os.WIFEXITED(status) and os.WEXITSTATUS(status) == SUP_WORKER_FAILED and res.outcome is None:
                res.outcome = "worker_failed"                    # the supervisor's own code only; no other status is ever recorded
                res.cleanup = "clean" if res.terminal == "clean" else None   # a clean frame already judged before this status
            return self._poison(res, "abnormal or unproven supervisor exit")
        res.exit_ok = True
        return self._try_free(res)

    def is_live(self, res):
        """True iff `res` is a live reservation of THIS table (never raises)."""
        return type(res) is ConnectionReservation and self._live.get(res) is res

    def supervisor_lost(self, res, supervisor):
        """The bound supervisor's wait status can never be collected (e.g. ECHILD): missing evidence, the slot stays held for good."""
        self._check(res, supervisor, need_owner=True)
        return self._poison(res, "supervisor status lost")

    def channel_eof(self, res, source):
        """EOF on the report channel of `source`, which must own `res` (else ValueError, no change). Without a clean terminal report already
        recorded this is a missing-evidence failure (held for good)."""
        self._check(res, source, need_owner=True)
        if res.poisoned is not None and res.outcome == "worker_failed" and res.cleanup is None:
            res.cleanup = "missing"                              # observation only: EOF with no frame
        if res.terminal != "clean":
            self._poison(res, "EOF without a terminal report")
        return False

    def failed_worker_cleanup_observed(self, res):
        """True iff, for this reservation, the bound supervisor exited with SUP_WORKER_FAILED AND the exact clean frame was judged through EOF
        (either order). Pure observation: the reservation is still poisoned and held; nothing was freed or credited."""
        return self.is_live(res) and res.outcome == "worker_failed" and res.cleanup == "clean" and res.poisoned is not None


def validate_message(data):
    """(cmd, tty, None) or (None, None, reason). Exact schema {"v":1,"cmd":null|str,"tty":bool}; bounded; nothing else accepted."""
    if len(data) > MAX_REQUEST:
        return None, None, "too_large"
    try:
        m = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, None, "bad_message"
    if not isinstance(m, dict) or set(m) != {"v", "cmd", "tty"}:
        return None, None, "bad_schema"
    if type(m["v"]) is not int or m["v"] != 1 or type(m["tty"]) is not bool:
        return None, None, "bad_schema"
    c = m["cmd"]
    if c is not None and (not isinstance(c, str) or len(c) > MAX_CMD or "\0" in c):
        return None, None, "bad_cmd"
    return c, m["tty"], None


_LITERALS = ("true", "false", "null")


def classify_request(buf):
    """'incomplete' (more bytes could still make a valid request), or 'final' (complete or definitively malformed: validate_message decides).
    Bounded and conservative: only a parse that ran out of input counts as incomplete; anything else is rejected immediately."""
    try:
        text = buf.decode("utf-8")
    except UnicodeDecodeError as e:
        return "incomplete" if (e.reason == "unexpected end of data" and e.end == len(buf)) else "final"
    try:
        json.loads(text)
        return "final"
    except json.JSONDecodeError as e:
        m, p, tail = e.msg, e.pos, text[e.pos:]
        if m.startswith("Unterminated"):
            return "incomplete"
        if m.startswith("Expecting") and (p >= len(text) or (m.startswith("Expecting value") and (tail == "-" or any(w.startswith(tail) for w in _LITERALS)))):
            return "incomplete"
        if m.startswith("Invalid \\uXXXX escape") and p >= len(text) - 12:
            return "incomplete"
        return "final"
    except (ValueError, RecursionError):
        return "final"


class PendingRequest:
    """Incremental receive state of ONE not-yet-admitted connection. feed() performs exactly one nonblocking recvmsg per readiness event.
    SCM_RIGHTS descriptors (<= NFDS, accumulated here) travel with the first fragment; this object owns them until take() hands them over.
    Costs: <= MAX_REQUEST+1 buffered bytes and <= NFDS descriptors per pending connection, i.e. <= MAX_PENDING of each in total."""

    def __init__(self):
        self.buf, self.fds = b"", []

    def take(self):
        fds, self.fds = self.fds, []
        return fds

    def feed(self, conn):
        """None = need more bytes; "" = request complete (validate_message decides); other string = rejection reason."""
        try:
            data, anc, flags, _ = conn.recvmsg(MAX_REQUEST + 1 - len(self.buf), socket.CMSG_SPACE((NFDS + 1) * 4), socket.MSG_CMSG_CLOEXEC)
        except (BlockingIOError, InterruptedError):
            return None
        except OSError:
            return "io"
        for lvl, typ, d in anc:
            if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                a = array.array("i")
                a.frombytes(d[:len(d) - (len(d) % a.itemsize)])
                self.fds.extend(a)
        if flags & socket.MSG_CTRUNC or len(self.fds) > NFDS:
            return "too_many_fds"
        if flags & socket.MSG_TRUNC:
            return "too_large"
        self.buf += data
        if len(self.buf) > MAX_REQUEST:
            return "too_large"
        if not data:                                  # EOF
            return "empty" if not self.buf else self._final()
        if classify_request(self.buf) == "incomplete":
            return None
        return self._final()

    def _final(self):
        return "bad_fd_count" if len(self.fds) != NFDS else ""


def send_request(sock, data, fds):
    """Send one request: descriptors go out exactly ONCE (with the first byte); a short write continues with plain send of the rest."""
    n = sock.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", list(fds)))])
    if n < len(data):
        sock.sendall(memoryview(data)[n:])


class SupervisorHandle:
    """Owned handle for ONE trusted direct child supervisor; identity is object identity, the pid is only the wait target."""
    __slots__ = ("pid",)

    def __init__(self, pid):
        self.pid = pid


class SupervisorCollector:
    """DISABLED parent-side status collector for a reservation table (not wired anywhere).

    * reserve() takes the reservation BEFORE the trusted spawn callback runs (refused when full: no child is created).
    * Each successful start is bound to a fresh SupervisorHandle and the callback's own direct-child pid. A pid that is not a positive int
      or is already indexed for a live wait is an ambiguous start (held, never indexed, never waited on).
    * poll() does ONLY exact-pid nonblocking waitpid(pid, WNOHANG): no wildcard wait, no signals, no delays. The wait entry is retired
      the moment a status is collected (or lost) and the pid is never waited on again for that generation, whatever happens to the
      terminal evidence. The collected raw wait status goes through supervisor_exit unchanged; nothing is inferred.
    * The pid index is separate from reservation identity; it holds <= one entry per live reservation (<= capacity)."""

    def __init__(self, table):
        self.table = table
        self._wait = {}            # pid -> (reservation, handle)
        self._lost = set()         # pids whose status was lost DURING THE CURRENT PASS only (see begin_pass); never a cross-pass blacklist

    def begin_pass(self):
        """Start of one Broker._reap pass: forget last pass's loss markers. A later fresh kernel peek of the same number is new evidence of a
        waitable child, so it is never treated as the lost generation. The lost reservation itself stays poisoned/held in the table."""
        self._lost.clear()

    def was_lost(self, pid):
        """True only for a status lost earlier in the SAME pass: the generic orphan path must yield instead of waiting on it."""
        return pid in self._lost and pid not in self._wait

    def pids(self):
        return list(self._wait)

    def pending(self):
        return len(self._wait)

    def reserve(self, spawn):
        def starter(res):
            pid = spawn(res)       # StartFailedNoChild / other errors propagate to the table's rules
            if type(pid) is not int or pid <= 0 or pid > MAX_PID or pid in self._wait:
                return None        # wrong or duplicate pid: ambiguous, held, no wait entry
            h = SupervisorHandle(pid)
            self._lost.discard(pid)        # a new reservation for this number is a new generation
            self._wait[pid] = (res, h)
            return h
        return self.table.reserve(starter)

    def owns(self, pid):
        """True while pid is indexed for a live wait (a lookup only; nothing is waited on)."""
        return pid in self._wait

    def is_waiting(self, h):
        """True iff THIS exact handle object still has a live wait entry (identity, never the pid number: a reused number is another
        generation). A lookup only."""
        ent = self._wait.get(h.pid) if type(h) is SupervisorHandle else None
        return ent is not None and ent[1] is h

    def is_bound(self, res, h):
        """True iff the live wait entry for `h` is bound to exactly this reservation object (identity). A lookup only."""
        ent = self._wait.get(h.pid) if type(h) is SupervisorHandle else None
        return ent is not None and ent[1] is h and ent[0] is res

    def _step(self, pid):
        """Exact-pid nonblocking wait for ONE indexed entry. Returns None (no progress: running, interrupted or unknown failure; the entry
        is kept), 'exit' (a real wait status was collected and delivered), 'lost' (status lost: delivered as a loss, never as a clean exit)
        or 'retired' (ownership already gone: entry dropped, nothing waited)."""
        ent = self._wait.get(pid)
        if ent is None:
            return None
        res, h = ent
        if not self.table.is_live(res) or res.supervisor is not h:
            del self._wait[pid]              # ownership lost: never wait for this generation again
            return "retired"
        try:
            rpid, status = os.waitpid(pid, os.WNOHANG)
        except InterruptedError:
            return None                      # try again on the next poll
        except ChildProcessError:
            del self._wait[pid]
            self._note_lost(pid)
            self._deliver(self.table.supervisor_lost, res, h)
            return "lost"
        except OSError:
            return None                      # unknown failure: keep the entry, nothing inferred
        if rpid == 0:
            return None                      # still running
        del self._wait[pid]                  # retire on collection, before any evidence handling
        if rpid != pid:
            self._note_lost(pid)
            self._deliver(self.table.supervisor_lost, res, h)
            return "lost"
        self._deliver(self.table.supervisor_exit, res, h, status)
        return "exit"

    def collect_exact(self, pid):
        """Exact-child collection for a status a PID-1 peek already showed (see Broker._reap); same result codes as _step."""
        return self._step(pid)

    def _note_lost(self, pid):
        self._lost.add(pid)                  # bounded by reservation capacity per pass; cleared by begin_pass()

    def poll(self, skip=()):
        """One pass over the pending entries (except pids in skip: conflicting ownership, left untouched); returns statuses collected."""
        done = 0
        for pid in list(self._wait):
            if pid in skip:
                continue
            if self._step(pid) == "exit":
                done += 1
        return done

    @staticmethod
    def _deliver(fn, *args):
        try:
            fn(*args)
        except ValueError:
            pass                             # ownership already lost: nothing more to do, and never wait again


REPORT_OBSERVE = 2.0   # seconds a channel of a SUP_WORKER_FAILED reservation may stay open for observation after the status (then dropped)
REPORT_MAX = 256   # bytes of the ONE accepted report frame, newline included (well under PIPE_BUF: a single write is atomic)


def parse_report(data):
    """Wire parser for a COMPLETE report stream (everything read up to EOF): exactly ONE newline-terminated JSON-object frame of at most
    REPORT_MAX bytes. Returns (report, None) or (None, reason). More than one frame is rejected even when identical (the in-memory
    ConnectionReservations API alone tolerates an identical duplicate); a missing final newline is a truncation. Content is NOT judged here:
    ConnectionReservations.terminal_report accepts only the exact clean zero-children shape."""
    if len(data) > REPORT_MAX:
        return None, "too_large"
    if not data.endswith(b"\n"):
        return None, "truncated"
    if data.count(b"\n") != 1:
        return None, "multiple_frames"
    try:
        r = json.loads(data[:-1].decode("utf-8"), object_pairs_hook=_unique_pairs)
    except _DuplicateField:
        return None, "duplicate_field"
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, "bad_message"
    if not isinstance(r, dict):
        return None, "bad_schema"
    return r, None


class _DuplicateField(ValueError):
    pass


def _unique_pairs(pairs):
    """object_pairs_hook: field names are compared AFTER JSON decoding (so escaped equivalents collide); any repeat, even an identical
    value, is rejected instead of silently keeping the last one."""
    d = {}
    for k, v in pairs:
        if k in d:
            raise _DuplicateField("duplicate field")
        d[k] = v
    return d


class ReportWriter:
    """Write end of ONE reservation's private report pipe, handed to the trusted starter. close() is idempotent, so the starter (or the
    forked supervisor, for its own process copy) closing it can never make the broker close an unrelated reused descriptor."""
    __slots__ = ("fd", "parent_read_fd")

    def __init__(self, fd, parent_read_fd=-1):
        self.fd = fd
        self.parent_read_fd = parent_read_fd   # the broker's read end: a FORKED supervisor must close its inherited copy (never call in the parent)

    def fileno(self):
        return self.fd

    def close(self):
        fd, self.fd = self.fd, -1
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


class ReportChannel:
    """Private one-way bounded report pipe for exactly one reservation, created only AFTER the reservation was taken. The parent holds the
    nonblocking read end (buffer <= REPORT_MAX+1 bytes); the write end exists in the broker only while the starter runs. Never a listener,
    never a path, never a number sent in a message."""
    __slots__ = ("rfd", "writer", "buf", "obs_end")

    def __init__(self):
        self.rfd, self.writer, self.buf, self.obs_end = -1, None, b"", None
        r, w = os.pipe()                 # non-inheritable (close-on-exec) by default
        try:
            self.rfd = r                 # from allocation onwards every owned end is closed exactly once on any failure
            self.writer = ReportWriter(w, r)
            os.set_blocking(r, False)
        except BaseException:
            try:
                self.writer.close() if self.writer is not None else os.close(w)
            except OSError:
                pass
            self.close_reader()
            raise

    def close_reader(self):
        fd, self.rfd = self.rfd, -1
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    def close(self):
        self.writer.close()
        self.close_reader()


class _ReportBindFailed(Exception):
    pass


# -- trusted child-side supervisor (DISABLED library: only a caller-supplied spawn hook for Broker.handoff_connection may use it) ----------
# Runs ONLY in its own freshly forked Linux process; never in the broker, never as an extra per-connection outer process. The broker's own
# child handling (relay children, exact-pid collector, aux) is not touched by anything here.
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37
# supervisor exit codes (its wait status is what the parent-side collector sees; only 0 can ever contribute to freeing a slot)
SUP_OK = 0               # worker exited 0 AND the tree was fully collected AND the one clean frame was written
SUP_WORKER_FAILED = 10   # worker exited non-zero: cleanup was still completed and reported (see "outcome vs completeness")
SUP_WORKER_SIGNALED = 11
SUP_SETUP = 70           # setup error (bad arguments, subreaper not verified, descriptor hygiene, worker fork failed): no frame
SUP_REPORT = 71          # the frame could not be written completely: nothing claimed
SUP_DEADLINE = 72        # explicit test deadline missed with the tree still live: no frame
SUP_EVIDENCE = 73        # incomplete evidence (e.g. ECHILD without the direct child's status): no frame
NO_EXPIRY = object()     # sentinel: the deliberate deadline=None contract (no expiry; blocking wait in the isolated supervisor only)
SUP_POLL = 0.02
SUPERVISOR_FRAME = b'{"terminal": true, "clean": true, "remaining_children": 0}\n'


def _set_subreaper():
    """Set AND verify PR_SET_CHILD_SUBREAPER on the calling process (the forked supervisor only). False on any failure."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
            return False
        v = ctypes.c_int(0)
        return libc.prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(v), 0, 0, 0) == 0 and v.value == 1
    except (OSError, AttributeError):
        return False


def _close_fds_except(keep):
    """Close every descriptor of THIS (forked) process except `keep` (Linux /proc/self/fd). Raises OSError if the list is unavailable."""
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd not in keep:
            try:
                os.close(fd)
            except OSError:
                pass


def _fd_is_closed(fd):
    try:
        os.fstat(fd)
    except OSError:
        return True
    return False


def _reset_signals():
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT, signal.SIGCHLD, signal.SIGWINCH):
        try:
            signal.signal(s, signal.SIG_DFL)      # no inherited broker handler may ever run in a supervisor or its worker
        except (OSError, ValueError):
            pass


def _write_report_frame(fd):
    """Write the ONE clean terminal frame completely (it is far below PIPE_BUF: a single write is atomic), then close the end (EOF).
    Raises OSError on any short or failed write; a partial frame is never retried (the parser rejects a truncated frame)."""
    n = os.write(fd, SUPERVISOR_FRAME)
    if n != len(SUPERVISOR_FRAME):
        raise OSError("short report write")


def _budget_end(budget, now=time.monotonic):
    """Absolute monotonic expiry for a collection budget. Deliberate None ("no deadline") returns the NO_EXPIRY sentinel (no clock read);
    an INVALID budget returns None. Rejects bool/non-numeric, NaN/inf, <= 0 and values whose expiry is not a finite float strictly
    after `now` (unrepresentable)."""
    if budget is None:
        return NO_EXPIRY
    if type(budget) not in (int, float):
        return None
    try:
        b = float(budget)
        t = now()
        end = t + b
    except (OverflowError, ValueError, TypeError):
        return None
    if not math.isfinite(b) or b <= 0 or not math.isfinite(t) or not math.isfinite(end) or not end > t:
        return None
    return end


def _collect_and_report(w, rfd, end, waitpid=os.waitpid, now=time.monotonic, sleep=time.sleep, write=_write_report_frame, close=os.close):
    """Collect the supervisor's tree under the absolute deadline `end` and publish the one frame. Dependencies are injectable so the
    logic is testable without real children. Expiry is checked before EVERY wait (a continuous stream of statuses cannot postpone it),
    after the terminal ECHILD and immediately before publication; a sleep never exceeds the remaining budget. At or beyond the deadline
    the result is SUP_DEADLINE and NO frame is written. `end is NO_EXPIRY` (deliberate deadline=None) means no expiry: blocking
    waitpid(-1, 0) until the terminal ECHILD, no clock reads, no polling, no sleep (only reachable in the isolated supervisor)."""
    wstatus = None
    bounded = end is not NO_EXPIRY
    while True:
        if not bounded:
            try:
                pid, st = waitpid(-1, 0)
            except ChildProcessError:
                break
            except OSError:
                return SUP_EVIDENCE
            if pid == w:
                if wstatus is not None:
                    return SUP_EVIDENCE
                wstatus = st
            continue
        if now() >= end:
            return SUP_DEADLINE
        try:
            pid, st = waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break                                  # terminal ECHILD: nothing of this tree is left
        except OSError:
            return SUP_EVIDENCE
        if pid == 0:
            remaining = end - now()
            if remaining <= 0:
                return SUP_DEADLINE
            sleep(min(SUP_POLL, remaining))
            continue
        if pid == w:
            if wstatus is not None:
                return SUP_EVIDENCE
            wstatus = st
    if bounded and now() >= end:
        return SUP_DEADLINE                        # late ECHILD: too late to claim anything
    if wstatus is None:
        return SUP_EVIDENCE
    if bounded and now() >= end:
        return SUP_DEADLINE                        # last check before publication
    try:
        write(rfd)
    except OSError:
        return SUP_REPORT
    try:
        close(rfd)                                 # EOF is the end of the report stream
    except OSError:
        return SUP_REPORT
    if os.WIFEXITED(wstatus):
        return SUP_OK if os.WEXITSTATUS(wstatus) == 0 else SUP_WORKER_FAILED
    return SUP_WORKER_SIGNALED


def _supervise(conn, report, worker, deadline):
    """Body of the forked supervisor; returns its exit code. Every path that does not return SUP_OK / SUP_WORKER_* has written NO frame.

    Order: (1) validate arguments; (2) set+verify the subreaper (before ANY worker exists); (3) close every descriptor except 0/1/2, `conn`
    and the report writer, and verify the broker's read end and nothing else of the report pipe is reachable; (4) fork the worker, which closes
    the report writer and every descriptor except 0/1/2 and `conn` BEFORE `worker(conn)` runs; (5) close this process's own copy of `conn`;
    (6) collect: the direct worker's actual wait status and every adopted descendant, until the terminal ECHILD: polling (WNOHANG) under an explicit finite deadline, or (deadline=None) a blocking wait with no expiry. A live
    descendant, the worker's exit, or EOF on the peer socket alone can therefore never produce success; (7) only then write the one frame."""
    if not isinstance(report, ReportWriter) or report.fd < 0 or not callable(worker) or not hasattr(conn, "fileno"):
        return SUP_SETUP
    end = _budget_end(deadline)           # computed ONCE, before any side effect; the clock is not restarted after setup
    if end is None:
        return SUP_SETUP                  # invalid / nonfinite / unrepresentable budget: rejected before any side effect
    try:
        cfd, rfd = conn.fileno(), report.fd
    except (OSError, ValueError):
        return SUP_SETUP
    if cfd < 0 or cfd == rfd:
        return SUP_SETUP
    _reset_signals()
    if not _set_subreaper():
        return SUP_SETUP
    try:
        _close_fds_except({0, 1, 2, cfd, rfd})
    except (OSError, ValueError):
        return SUP_SETUP
    if report.parent_read_fd >= 0 and report.parent_read_fd not in (cfd, rfd) and not _fd_is_closed(report.parent_read_fd):
        return SUP_SETUP
    try:
        w = os.fork()
    except OSError:
        return SUP_SETUP                  # no worker exists; nothing is claimed
    if w == 0:
        code = SUP_SETUP
        try:
            try:
                _close_fds_except({0, 1, 2, cfd})        # the report writer is closed here, before any worker code
                if not _fd_is_closed(rfd) and rfd != cfd:
                    code = SUP_SETUP
                else:
                    rc = worker(conn)
                    code = rc if type(rc) is int and 0 <= rc <= 255 else 98
            except BaseException:
                code = 99
        finally:
            os._exit(code)
    try:
        conn.close()                       # the supervisor's own copy is not needed after worker creation
    except OSError:
        pass
    return _collect_and_report(w, rfd, end)


def spawn_supervisor(res, conn, report, worker, deadline=None):
    """Trusted spawn callback body for Broker.handoff_connection(conn, spawn) (DISABLED: nothing calls it). Forks the supervisor and returns
    its pid; the parent returns immediately (the broker's collector then waits that exact pid; the broker's reader judges the report).

    * The supervisor is a fresh process; the broker is never a subreaper and never waits with a wildcard on its behalf.
    * `worker(conn) -> int` is the supplied benign worker body: it runs in a process forked by the supervisor with ONLY descriptors 0/1/2
      and `conn` (never the report writer, the broker's read end or any other descriptor) and its return value (0..255) is its exit code.
    * os.fork() failing raises StartFailedNoChild (no process exists: the slot is freed); nothing else is proved before a pid exists.
    * `deadline` is an EXPLICIT test knob (seconds, monotonic); None means NO expiry (blocking wait in this isolated supervisor only).
    Outcome vs completeness: the frame {"terminal":true,"clean":true,"remaining_children":0} asserts ONLY that the supervisor's whole tree was
    collected (the direct child's real wait status plus every adopted descendant, then ECHILD); it says nothing about whether the worker
    succeeded. The worker's outcome is carried by the supervisor's own exit status (0 only when the worker exited 0). Both are required
    before the table frees the slot, so a failed worker with complete cleanup still holds it. Neither is ever manufactured: any setup error,
    ambiguous start, incomplete evidence, report failure or missed deadline exits non-zero WITHOUT a frame (EOF alone poisons the slot)."""
    try:
        pid = os.fork()
    except OSError:
        raise StartFailedNoChild("cannot fork the supervisor")
    if pid == 0:
        code = SUP_SETUP
        try:
            code = _supervise(conn, report, worker, deadline)
        except BaseException:
            code = SUP_SETUP
        finally:
            os._exit(code)
    return pid


def make_supervisor_spawn(worker, deadline=None):
    """spawn(res, conn, report) for Broker.handoff_connection built on spawn_supervisor (the broker's own code path is unchanged)."""
    def spawn(res, conn, report):
        return spawn_supervisor(res, conn, report, worker, deadline)
    return spawn


WORKER_STDIO_SETUP = 95     # worker exit codes (all non-zero => the supervisor reports SUP_WORKER_FAILED => the slot stays held)
WORKER_STDIO_RETURNED = 96


def exec_fixed(argv, env=None):
    """Trusted, construction-time-validated exec target for make_stdio_worker (DISABLED: no production caller, no production target).
    Returns run() which execs exactly this argv: no shell, no PATH search, nothing client-controlled. Returns only if exec failed."""
    if type(argv) not in (tuple, list) or not argv or any(type(a) is not str or "\0" in a for a in argv) or not os.path.isabs(argv[0]):
        raise ValueError("argv must be a non-empty sequence of strings with an absolute program path")
    argv, env = tuple(argv), dict(env or {"PATH": "/usr/bin:/bin", "LANG": "C"})

    def run():
        os.execve(argv[0], list(argv), env)
    return run


def make_stdio_worker(run, _dup2=os.dup2, _limits=None):
    """Trusted worker body for make_supervisor_spawn(worker): DISABLED, private trusted injection only (nothing selects `run` from the
    client; no default). It runs ONLY inside the worker forked by the supervisor (after the reservation), where the only descriptors are
    0/1/2 and `conn`. Order: (1) validate; (2) reject `conn` sitting on 0/1/2 (dup2 onto itself would not give a clean separate
    stderr and closing it would close stdio) and require stderr (2) to exist; (3) make the stream blocking; (4) dup2 it onto 0 and 1
    (inheritable, so they survive exec); stderr is NOT touched; (5) close the original descriptor and verify it is closed; (6) apply
    the SAME existing limits_pre(OP_NPROC, OP_NOFILE) soft+hard NPROC/NOFILE and zero CORE in this worker only (they survive exec; the
    broker is never touched; `_limits` is a test-only injection, the default is exactly that helper); (7) call run(), which must exec.
    ANY failure before step 7 (including a limit failure) returns non-zero WITHOUT calling `run`; if `run` returns or raises (exec failed)
    the worker exits non-zero. Non-zero worker exits keep the slot held (existing supervisor semantics); no fork happens here."""
    if not callable(run):
        raise TypeError("run must be callable")
    limits = limits_pre(OP_NPROC, OP_NOFILE) if _limits is None else _limits

    def worker(conn):
        try:
            cfd = conn.fileno()
            if type(cfd) is not int or cfd < 3:
                return WORKER_STDIO_SETUP          # closed, or colliding with a standard descriptor: rejected, nothing touched
            os.fstat(2)
            conn.settimeout(None)
            _dup2(cfd, 0)
            _dup2(cfd, 1)
            conn.close()
            if not _fd_is_closed(cfd):
                return WORKER_STDIO_SETUP
            limits()                               # worker only, after descriptor setup, before the trusted exec callback
        except BaseException:
            return WORKER_STDIO_SETUP
        try:
            run()
        except BaseException:
            pass
        return WORKER_STDIO_RETURNED
    return worker


def _candidate_inetd_starter():
    """DISABLED composition only (nothing calls it: not main_front, not any listener/default/config). Returns a supervisor starter
    spawn(res, conn, report) = make_supervisor_spawn(make_stdio_worker(exec_fixed(<fixed candidate inetd argv>))) with default limits.
    Construction has no side effects (no fork, exec, descriptor or filesystem access). The argv is a literal, not FRONT_SSHD; the
    environment is exec_fixed's existing minimal fixed one. Makes NO claim of inetd compatibility or any resource guarantee."""
    return make_supervisor_spawn(make_stdio_worker(exec_fixed(("/usr/sbin/sshd", "-i", "-e", "-f", FRONT_SSHD_CONFIG))))


class HandoffAttempt:
    """Per-attempt outcome record written ONLY by Broker.handoff_connection's own starter wrapper for ONE handoff: `res` is the exact
    inner reservation the broker took for this attempt (None while none was taken: stopped / inner full); `no_start` becomes True only
    when the broker saw a definite no-child failure for that exact attempt (its own report-channel failure or the trusted starter's
    StartFailedNoChild). Nothing a caller or a message says is stored here."""
    __slots__ = ("res", "no_start")

    def __init__(self):
        self.res = None
        self.no_start = False


class _AdmTask:
    """One outer task slot. Holds the EXACT objects the real handoff produced (identity, never numbers or caller verdicts)."""
    __slots__ = ("broker", "collector", "table", "attempt", "entered", "res", "sup", "state")

    def __init__(self, broker, collector, table):
        self.broker, self.collector, self.table = broker, collector, table
        self.attempt = HandoffAttempt()   # the broker's trusted outcome for exactly this handoff
        self.entered = False          # the trusted starter was entered (so a start MAY have happened)
        self.res = self.sup = None
        self.state = "pending"        # pending (claimed, handoff running) | active (bound to a started tree) | held (never returns)


class SharedAdmission:
    """DISABLED library component (no caller, no listener, no entrypoint, no config): ONE bounded outer task budget shared by every Broker
    that is passed to admit(). It wraps the existing Broker.handoff_connection unchanged.

    * The slot is taken BEFORE the broker (and so before the starter, any fork or any inner reservation) is touched. When the budget is
      full the accepted socket is closed and nothing else happens. One slot per task covers its pending, active and cleanup phases: it is
      counted exactly once, across brokers.
    * Provenance is captured from the broker itself (its own collector and that collector's table), never from the caller. After the
      handoff returns, the started reservation must be live in that table, bound to a SupervisorHandle that the same collector is
      waiting on for that exact reservation, and not bound to another task. Otherwise the slot stays held for good.
    * A slot is returned ONLY for (a) a definite no-start (stopped / inner full with the starter never entered / StartFailedNoChild),
      with the inner table unchanged, or (b) a started task whose collection is complete, judged by collect() from the broker's OWN state:
        - clean path: the inner reservation was freed by the table (clean terminal frame judged through EOF AND the exact zero-exit wait
          status of the bound supervisor), no poison;
        - failed path: the supervisor exited exactly SUP_WORKER_FAILED and the single clean frame was judged through EOF
          (failed_worker_cleanup_observed). The inner reservation stays poisoned, live and held: it is NEVER revived or credited here;
      and in both cases the collector has no wait entry for the handle, the broker has no report channel for the reservation, and the
      broker/collector/table are still the ones captured. Nothing is inferred from a missing pid, an empty report map or a shutdown.
    * Ambiguous starts, any exception out of the handoff (including interrupts), unprovable bindings, poisoned-for-other-reasons
      reservations and everything incoherent stay held: no timeout, no retry. Held slots are bounded by capacity (state never grows).
    * A released task leaves no history. The transition is once-only; collect() is guarded against reentrancy.
    Single-threaded like the broker's event loop. Residual (NOT proven here): it bounds supervisor trees, not per-UID NPROC, idle
    sessions or sshd pre-auth workers; the 8 identities x 4 sessions within 224 tasks budget, the installed frontend and the real
    listening path remain separate proof obligations. Anyone holding a table object could call its callbacks directly: the table is a
    broker-internal trust boundary."""

    def __init__(self, capacity):
        if type(capacity) is not int or capacity < 1:
            raise ValueError("capacity must be an explicit positive integer")
        self.capacity = capacity
        self._tasks = {}
        self._busy = False

    def used(self):
        return len(self._tasks)

    def outstanding_for(self, broker):
        """Tasks of ANY state (pending, active, held) attributable to exactly this broker object. A lookup only; it never frees anything."""
        return sum(1 for t in self._tasks if t.broker is broker)

    def snapshot(self):
        """Bounded counts only: every task is counted once; 'cleanup' = started but its supervisor is no longer being waited on."""
        c = {"used": len(self._tasks), "capacity": self.capacity, "pending": 0, "active": 0, "cleanup": 0, "held": 0}
        for t in self._tasks:
            if t.state == "active" and not t.collector.is_waiting(t.sup):
                c["cleanup"] += 1
            else:
                c[t.state] += 1
        return c

    @staticmethod
    def _close(conn):
        try:
            conn.close()
        except (OSError, AttributeError):
            pass

    def admit(self, broker, conn, spawn):
        """Same result shape as Broker.handoff_connection plus (None,'capacity') for an outer refusal and (None,'no_collector'). The
        accepted socket `conn` is closed on every outcome."""
        refusal = None
        try:
            if not isinstance(broker, Broker) or not callable(spawn):
                raise TypeError("broker must be a Broker and spawn callable")
            col = broker.collector
            if col is None:
                refusal = "no_collector"
            elif type(col) is not SupervisorCollector or type(col.table) is not ConnectionReservations:
                raise TypeError("broker collector is not a SupervisorCollector over a ConnectionReservations")
            elif len(self._tasks) >= self.capacity:
                refusal = "capacity"              # no starter, no fork, no inner allocation
        except BaseException:
            self._close(conn)
            raise
        if refusal is not None:
            self._close(conn)
            return None, refusal
        task = None
        called = False
        try:
            task = _AdmTask(broker, col, col.table)
            self._tasks[task] = task

            def guarded(res, c, report):
                task.entered = True
                return spawn(res, c, report)
            called = True                         # from here on a start MAY have happened
            res, why = broker.handoff_connection(conn, guarded, task.attempt)
        except BaseException:
            if task is not None and task in self._tasks:
                if called:
                    task.state = "held"           # a start may have happened: never returned
                else:
                    del self._tasks[task]         # failed before the broker was touched: definitely no start, no claim kept
            self._close(conn)
            raise
        self._close(conn)
        return self._classify(task, res, why)

    def _classify(self, task, res, why):
        table, col, broker = task.table, task.collector, task.broker
        same = broker.collector is col and col.table is table
        if res is None and why in ("stopped", "full", "no_child"):
            # Proof comes from the broker's outcome record for THIS attempt, never from aggregate table occupancy (other tasks may
            # legitimately change it, e.g. a nested admit run by the starter).
            at = task.attempt
            if why == "no_child":
                # the exact reservation of this attempt was taken, definitely produced no child, and is gone from the table again
                proven = (same and at.no_start is True and type(at.res) is ConnectionReservation and at.res.supervisor is None
                          and not table.is_live(at.res) and not any(o.res is at.res for o in self._tasks))
            else:
                # stopped / inner full: the broker never reserved for this attempt and the starter was never entered
                proven = same and at.res is None and not at.no_start and not task.entered
            if proven:
                self._tasks.pop(task, None)       # definite no-start: capacity returned once
            else:
                task.state = "held"
            return None, why
        if why is None and res is not None:
            sup = res.supervisor if type(res) is ConnectionReservation else None
            ok = (same and table.is_live(res) and type(sup) is SupervisorHandle and res.poisoned is None
                  and col.is_bound(res, sup) and not any(o is not task and (o.res is res or o.sup is sup) for o in self._tasks))
            if ok:
                task.res, task.sup, task.state = res, sup, "active"
            else:
                task.state = "held"
            return res, why
        task.state = "held"                       # ambiguous or anything unrecognised
        return res, why

    def _complete(self, t):
        b, col, table, res, sup = t.broker, t.collector, t.table, t.res, t.sup
        if b.collector is not col or col.table is not table or res.supervisor is not sup:
            return False
        owned = int(col.is_waiting(sup)) + int(res in b._rmap())
        if type(owned) is not int or owned != 0:
            return False
        if not table.is_live(res):                # clean path: freed by the table's own two-part evidence
            return res.poisoned is None and res.terminal == "clean" and res.exit_ok is True and res.outcome is None
        return (res.poisoned is not None and res.outcome == "worker_failed" and res.cleanup == "clean"
                and table.failed_worker_cleanup_observed(res))

    def collect(self, skip=()):
        """Return the slots of every started task whose collection is complete NOW (see class doc). Returns the number returned.
        `skip`: brokers (compared by identity) whose tasks are left untouched this call (ambiguous ownership); default none."""
        if self._busy:
            return 0
        self._busy = True
        skip = list(skip)
        try:
            n = 0
            for t in list(self._tasks):
                if any(t.broker is b for b in skip):
                    continue
                if t.state == "active" and t in self._tasks and self._complete(t):
                    del self._tasks[t]
                    t.state = "released"
                    n += 1
            return n
        finally:
            self._busy = False


class RollingBudget:
    """At most `limit` events in any `window` monotonic seconds. Storage is ONE deque of at most `limit` timestamps of events that actually
    happened (a refused or deferred attempt is never recorded). A stamp expires exactly `window` seconds after it was taken; a clock that
    went backwards is a doubt and closes the budget. It makes no drain judgement: it can only further restrict an already verified event."""
    __slots__ = ("_stamps", "_limit", "_window", "_now")

    def __init__(self, limit, window, now=time.monotonic):
        if type(limit) is not int or limit < 1 or not isinstance(window, (int, float)) or not window > 0 or not callable(now):
            raise ValueError("explicit positive limit, window and clock required")
        self._stamps = collections.deque(maxlen=limit)
        self._limit, self._window, self._now = limit, window, now

    def eligible(self):
        t = self._now()
        st = self._stamps
        if st and t < st[-1]:
            return False
        while st and t - st[0] >= self._window:
            st.popleft()
        return len(st) < self._limit

    def record(self):
        self._stamps.append(self._now())

    def __len__(self):
        return len(self._stamps)


class SlotLifetime:
    """One independently owned one-slot lifetime: its own Broker, SupervisorCollector and ConnectionReservations(1). Identity only."""
    __slots__ = ("index", "broker", "collector", "table", "generation", "suspect", "noted")

    def __init__(self, index, broker):
        self.index, self.broker = index, broker
        self.collector = broker.collector
        self.table = broker.collector.table
        self.generation = 0
        self.suspect = False     # provenance doubt (foreign replacement, shared pid): never admitted to again, never renewed
        self.noted = False       # one deferral note per exhaustion episode


class LifetimeSet:
    """DISABLED library component (no caller, no config, no entrypoint, no manifest): N INDEPENDENT one-slot lifetimes under one finite
    shared outer budget and one shared rolling renewal budget. It exists so that ONE verified failed drain can be replaced while the other
    lifetimes stay active, without ever freeing, reviving or crediting a poisoned reservation.

    * Each lifetime is a real Broker (polled for real) with its own one-slot table/collector. A lifetime is NEVER shared: a connection
      is handed to exactly one lifetime through SharedAdmission.admit(broker, conn, starter), the same path the single-lifetime stream
      intake uses (outer slot BEFORE the starter, inner reservation BEFORE any spawn).
    * Admission picks a lifetime only when that lifetime has no task of any state (pending/active/held), no live reservation and no wait
      entry. Otherwise the connection is closed with NO outer claim and NO starter (saturation, including pending and cleanup phases).
    * A lifetime is replaced (its collector+table swapped for a fresh one-slot pair; the old pair is simply dropped) ONLY when, for THAT
      lifetime alone: nothing of it is outstanding anywhere (no outer task, wait entry, report channel, relay or pending request) and its
      sole live reservation is poisoned for exactly the worker-failed reason with the single clean frame judged through EOF
      (failed_worker_cleanup_observed: exact SUP_WORKER_FAILED wait status + clean frame through EOF). Any doubt, ambiguity, other
      poison, missing frame or provenance conflict keeps the lifetime held for good: no time, pid or unrelated-activity inference.
      Another lifetime's state is never consulted and never credited.
    * Renewals share ONE RollingBudget (default 16 per 60 s). When it is closed, a verified drain simply waits (one note per episode);
      every predicate is re-checked at rotation time. State is bounded: <= N lifetimes, <= `limit` timestamps, a few counters.
    * Lifetime brokers must not reap orphans: a wildcard wait of one lifetime could consume another lifetime's supervisor status.
    * shutdown(): stop accepting, shut every lifetime under ONE monotonic budget, collect once more. The listener is caller-owned and is
      never closed here. Single-threaded, like the Broker event loop.
    * OPT-IN orphan collection (`collect_orphans=True`, default False, no caller): lifetimes still never reap orphans. Instead the SET alone,
      once per poll (after every lifetime poll and the outer collection) and once in shutdown (inside the shared deadline), peeks the
      kernel with waitid(P_ALL, WNOHANG|WNOWAIT) (consumes nothing) and consumes ONLY the exact peeked pid with a nonblocking
      waitpid(pid, WNOHANG) when ALL hold: this process is the creator, no other set owns orphans here, the process is a child reaper
      (PID 1 or PR_SET_CHILD_SUBREAPER), claims are completely visible (no lifetime suspect or in conflict, no auxiliary/stream/orphan-reaping
      broker, every live reservation bound to a supervisor handle so no possibly-live child is unaccounted), and the pid is neither claimed by
      any lifetime (relay child or supervisor wait entry) nor lost in this pass. Any doubt consumes nothing and yields. Never signals,
      never releases or credits admission, never renews. At most ORPHAN_BATCH consumptions per poll. RESIDUAL (a caller attestation, not
      provable here): no OTHER code in this process owns children, e.g. its own Popen objects.
    Residual (NOT proven here): production wiring, per-UID NPROC, sizing and activation are separate decisions."""

    _orphan_owner = None     # weakref to the ONE set allowed to collect orphans in this process

    def __init__(self, brokers, starter, listener, renew_limit=16, renew_window=60.0, now=time.monotonic, collect_orphans=False,
                 relay=None):
        """relay: OPTIONAL (default None: behaviour unchanged) ONE shared relay authority: a real Broker that owns the single private
        relay socket, the real request/validation/admission code and every relay child. Lifetime brokers then become CONNECTION-ONLY:
        their own relay listeners are unregistered (never accepted from), so no second relay authority, budget or per-UID table exists.
        Caller identity stays SO_PEERCRED on the one relay socket (no lifetime or UID is ever supplied by a caller). The set polls the
        relay owner, includes its children in every ownership/orphan claim and holds ALL lifetime renewals until the relay owner is
        completely quiet (a relay child cannot be attributed to a worker lifetime, so it is never assumed gone). See `_relay_quiet`."""
        if collect_orphans is not True and collect_orphans is not False:
            raise TypeError("collect_orphans must be exactly True or False")
        if relay is not None:
            if type(relay) is not Broker:
                raise TypeError("relay must be a Broker")
            if relay.reap_orphans or relay.aux is not None or relay._stream is not None or relay._stop or getattr(relay, "_shut", False):
                raise ValueError("relay owner must be idle: no orphan reaping, no auxiliary, no stream intake, not stopped")
            if relay.children or relay.pending or getattr(relay, "_pst", None) or relay._rmap():
                raise ValueError("relay owner must be idle: no relay child, pending request or report channel")
            if relay.collector is not None and (relay.collector.pids() or relay.collector.pending()):
                raise ValueError("relay owner must not own supervisors")
            if relay.pid != os.getpid():
                raise ValueError("relay owner must belong to this process")
        if not callable(starter):
            raise TypeError("starter must be callable: starter(res, conn, report)")
        brokers = list(brokers)
        if not brokers:
            raise ValueError("at least one lifetime is required")
        seen = set()
        for b in brokers:
            if type(b) is not Broker:
                raise TypeError("every lifetime must be a Broker")
            col = b.collector
            if type(col) is not SupervisorCollector or type(col.table) is not ConnectionReservations:
                raise TypeError("every lifetime needs an explicit SupervisorCollector over a ConnectionReservations")
            if col.table.capacity != 1 or col.table.held() != 0 or col.pending() != 0:
                raise ValueError("every lifetime must start with a fresh, empty one-slot table")
            if b.reap_orphans or b.aux is not None or b._stream is not None or b._stop or getattr(b, "_shut", False):
                raise ValueError("lifetime broker must be idle: no orphan reaping, no auxiliary, no stream intake, not stopped")
            if b.children or b.pending or getattr(b, "_pst", None) or b._rmap() or col.pids():
                raise ValueError("lifetime broker must be idle: no relay child, pending request, report channel or wait entry")
            ids = (id(b), id(col), id(col.table))
            if seen.intersection(ids):
                raise ValueError("lifetimes must be distinct (broker, collector and table are never shared)")
            seen.update(ids)
        if not isinstance(listener, socket.socket) or listener.type != socket.SOCK_STREAM \
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1:
            raise TypeError("listener must be an already listening SOCK_STREAM socket (caller-owned; never bound or closed here)")
        for b in brokers:
            if listener is b.listener or listener.fileno() == b.listener.fileno():
                raise ValueError("listener must be distinct from every relay listener")
        if relay is not None:
            if any(relay is b for b in brokers) or relay.collector in [b.collector for b in brokers] and relay.collector is not None:
                raise ValueError("the relay owner must be distinct from every lifetime")
            rl = relay.listener
            if rl is listener or rl.fileno() == listener.fileno():
                raise ValueError("the relay socket must be distinct from the connection intake")
            for b in brokers:
                if rl is b.listener or rl.fileno() == b.listener.fileno():
                    raise ValueError("the shared relay socket must be distinct from every lifetime's own listener")
            for b in brokers:
                try:
                    b.sel.unregister(b.listener)      # connection-only: a lifetime broker can never accept a relay request itself
                except (KeyError, ValueError, OSError):
                    pass
        self._relay, self._relay_suspect, self._rnoted = relay, False, set()
        self.relay_deferred = 0
        self._collect, self._owner_pid = False, os.getpid()
        self.orphans_collected = self.orphans_blocked = 0
        self._waitid, self._waitpid, self._reaper = os.waitid, os.waitpid, _is_child_reaper   # injectable for isolated tests only
        if collect_orphans:
            if any(b.pid != self._owner_pid for b in brokers):
                raise ValueError("orphan collection needs a single-owner process: every lifetime broker must belong to this process")
            cur = type(self)._orphan_owner() if type(self)._orphan_owner is not None else None
            if cur is not None and cur._collect and not cur._shut and cur._owner_pid == self._owner_pid:
                raise ValueError("another lifetime set already collects orphans in this process")
        self.outer = SharedAdmission(len(brokers))
        self._lts = [SlotLifetime(i, b) for i, b in enumerate(brokers)]
        self._starter = starter
        self._budget = RollingBudget(renew_limit, renew_window, now)
        self._lsn, self._prev = listener, listener.gettimeout()
        self._sel = selectors.DefaultSelector()
        self._stop = self._shut = self._detached = False
        self.refused = self.starts = self.renewals = self.deferred = 0
        try:
            listener.setblocking(False)
            self._sel.register(listener, selectors.EVENT_READ)
        except BaseException:
            try:
                listener.settimeout(self._prev)
            except OSError:
                pass
            self._sel.close()
            raise
        if collect_orphans:
            self._collect = True
            type(self)._orphan_owner = weakref.ref(self)

    # -- observation--------------------------------------------------------------------------------------------------------------
    def lifetimes(self):
        return list(self._lts)

    def snapshot(self):
        """Bounded counts only."""
        return {"lifetimes": len(self._lts), "used": self.outer.used(), "held": sum(l.table.held() for l in self._lts),
                "suspect": sum(1 for l in self._lts if l.suspect), "refused": self.refused, "starts": self.starts,
                "renewals": self.renewals, "deferred": self.deferred, "window": len(self._budget),
                "relay_children": len(self._relay.children) if self._relay is not None else 0,
                "relay_deferred": self.relay_deferred, "relay_suspect": self._relay_suspect}

    def _relay_quiet(self):
        """True when no shared relay authority exists, or it is healthy and holds NOTHING (no child, pending request or status loss).
        A relay child is admitted by verified peer uid only; nothing attributes it to a worker lifetime, so a lifetime is never renewed
        while any relay child may still be alive (a supervisor exit is not proof its relay clients are gone). Every doubt is False."""
        r = self._relay
        if r is None:
            return True
        if self._relay_suspect or r._stop or getattr(r, "_shut", False):
            return False
        return not (r.children or r.pending or getattr(r, "_pst", None) or getattr(r, "_lost_pass", None))

    def stop(self):
        self._stop = True

    def _detach(self):
        if self._detached:
            return
        self._detached = True
        try:
            self._sel.unregister(self._lsn)
        except (KeyError, ValueError, OSError):
            pass
        try:
            self._lsn.settimeout(self._prev)
        except OSError:
            pass

    # -- admission ----------------------------------------------------------------------------------------------------------------
    def _coherent(self, lt):
        b = lt.broker
        return (not lt.suspect and b.collector is lt.collector and lt.collector.table is lt.table
                and not b._stop and not getattr(b, "_shut", False))

    def _free(self):
        for lt in self._lts:
            if not self._coherent(lt):
                if not lt.suspect and lt.broker.collector is not lt.collector:
                    lt.suspect = True        # replaced behind our back: provenance lost for good
                continue
            if lt.table.held() == 0 and lt.collector.pending() == 0 and self.outer.outstanding_for(lt.broker) == 0:
                return lt
        return None

    def _accept(self):
        try:
            conn, _ = self._lsn.accept()
        except (BlockingIOError, InterruptedError, ConnectionAbortedError):
            return
        except OSError:
            sys.stderr.write("hoss-broker: lifetime set accept failed; intake detached\n")
            self._detach()
            return
        # main_front signals the relay owner. Its stop may arrive while select waits.
        if self._relay is not None and self._relay._stop:
            self.stop()
            conn.close()
            return
        lt = None if (self._stop or self._shut) else self._free()
        if lt is None:
            self.refused += 1                 # no outer claim, no inner reservation, no starter, no fork
            try:
                conn.close()
            except OSError:
                pass
            return

        def counted(res, c, report):
            self.starts += 1
            return self._starter(res, c, report)
        try:
            self.outer.admit(lt.broker, conn, counted)      # closes `conn` on every outcome; errors are never retried
        except BaseException:
            try:
                conn.close()
            except (OSError, AttributeError):
                pass
            raise

    # -- recovery -----------------------------------------------------------------------------------------------------------------
    def _drained_failed(self, lt):
        """True ONLY when THIS lifetime holds exactly one live reservation that is a fully collected failed worker and NOTHING of this
        lifetime is outstanding anywhere. Pure observation; every doubt is False."""
        if not self._coherent(lt):
            return False
        b, col, table = lt.broker, lt.collector, lt.table
        if self.outer.outstanding_for(b) != 0 or col.pending() != 0 or col.pids():
            return False
        if b._rmap() or b.children or b.pending or getattr(b, "_pst", None):
            return False
        live = list(table._live)
        if len(live) != 1 or table.held() != 1:
            return False
        res = live[0]
        if type(res) is not ConnectionReservation or res.poisoned is None:
            return False
        sup = res.supervisor
        if type(sup) is not SupervisorHandle or col.is_waiting(sup) or col.is_bound(res, sup):
            return False
        return bool(res.outcome == "worker_failed" and res.cleanup == "clean" and table.failed_worker_cleanup_observed(res))

    @staticmethod
    def _claims(lt):
        """Every pid this lifetime currently claims for a wait or a signal: its relay children AND its supervisor wait entries."""
        return set(lt.broker.children) | set(lt.collector.pids())

    def _overlap(self):
        """Mark every lifetime sharing a claimed pid with another lifetime as suspect (permanent: never admitted to, never renewed) and
        return the lifetimes in conflict RIGHT NOW. Pure observation: callers must not wait on, signal, release or credit anything of
        a returned lifetime."""
        owners = {}
        for lt in self._lts:
            for pid in self._claims(lt):
                owners.setdefault(pid, []).append(lt)
        blocked = []
        if self._relay is not None:
            # the relay owner is one more owner: a pid it shares with ANY lifetime is ambiguous for both sides, permanently
            rpids = set(self._relay.children)
            for pid, lts in owners.items():
                if pid in rpids:
                    self._relay_suspect = True
                    for lt in lts:
                        lt.suspect = True
                        if lt not in blocked:
                            blocked.append(lt)
        for lts in owners.values():
            if len(lts) > 1:
                for lt in lts:
                    lt.suspect = True        # one pid claimed by several lifetimes: nobody may judge or renew it
                    if lt not in blocked:
                        blocked.append(lt)
        return blocked

    def _renew(self, lt):
        if self._stop or self._shut or self._detached:
            return                       # nothing is renewed once stopping
        if not self._drained_failed(lt):
            lt.noted = False
            self._rnoted.discard(lt.index)
            return
        if not self._relay_quiet():
            if lt.index not in self._rnoted:      # held: one note per episode, no replacement, no budget spent
                self._rnoted.add(lt.index)
                self.relay_deferred += 1
            return
        self._rnoted.discard(lt.index)
        if not self._budget.eligible():
            if not lt.noted:
                lt.noted = True
                self.deferred += 1
            return
        col = SupervisorCollector(ConnectionReservations(1))
        self._budget.record()
        lt.broker.collector, lt.collector, lt.table = col, col, col.table    # the old poisoned pair is dropped, never freed or credited
        lt.generation += 1
        lt.noted = False
        self.renewals += 1

    # -- opt-in orphan collection -------------------------------------------------------------------------------------------------
    def _orphan_scan(self):
        """(claims, lost) when claim visibility is COMPLETE, else None (nothing may be consumed). Pure observation."""
        if not self._collect or os.getpid() != self._owner_pid or self._overlap():
            return None
        try:
            if not self._reaper():
                return None
        except Exception:
            return None
        claims, lost = set(), set()
        r = self._relay
        if r is not None:
            # every relay child must be visible to this single orphan owner, or nothing is consumed
            if (self._relay_suspect or r.pid != self._owner_pid or r.reap_orphans or r.aux is not None or r._stream is not None
                    or getattr(r, "_lost_pass", None)):
                return None
            claims.update(r.children)
            lost.update(getattr(r, "_lost_pass", ()))
        for lt in self._lts:
            b, col = lt.broker, lt.collector
            if (lt.suspect or b.pid != self._owner_pid or b.reap_orphans or b.aux is not None
                    or b._stream is not None or b.collector is not col or col.table is not lt.table):
                return None
            for res in list(lt.table._live):
                if type(res) is not ConnectionReservation or type(res.supervisor) is not SupervisorHandle:
                    return None      # ambiguous start: a possibly live child that nobody indexed
            claims.update(b.children)
            claims.update(col.pids())
            lost.update(col._lost)
            lost.update(getattr(b, "_lost_pass", ()))
        return claims, lost

    def _collect_orphans(self, end=None):
        """Peek, then consume exactly one confirmed-unclaimed child per step, nonblocking. Finite: <= ORPHAN_BATCH steps, no sleep."""
        done = 0
        for _ in range(ORPHAN_BATCH):
            if not self._collect or (end is not None and time.monotonic() >= end):
                break
            scan = self._orphan_scan()
            if scan is None:
                self.orphans_blocked += 1
                break
            claims, lost = scan
            try:
                r = self._waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except (ChildProcessError, InterruptedError, OSError):
                break
            if r is None or not r.si_pid:
                break
            pid = r.si_pid
            if pid in claims or pid in lost:
                break                # owned, ambiguous or recently lost: consume nothing, yield (owners collect it in their own polls)
            try:
                rpid, _ = self._waitpid(pid, os.WNOHANG)
            except (ChildProcessError, InterruptedError, OSError):
                break
            if rpid != pid:
                break
            done += 1
            self.orphans_collected += 1
        return done

    def _orphans_release(self):
        self._collect = False
        cur = type(self)._orphan_owner() if type(self)._orphan_owner is not None else None
        if cur is self:
            type(self)._orphan_owner = None

    def _poll_relay(self):
        """One real poll() of the shared relay owner (accept, request, admission, spawn, reap, escalation). Skipped while the owner is
        in ownership doubt. A lost relay status stops new intake (the owner already requested its own stop) and keeps recovery held."""
        r = self._relay
        if r is None or self._relay_suspect or getattr(r, "_shut", False):
            return
        r.poll(0)
        if r._stop:
            self._stop = True
            self._relay_suspect = self._relay_suspect or bool(getattr(r, "_lost_pass", None))

    def poll(self, timeout=0.1):
        """One step: at most one accept, one real poll() of every lifetime broker, one outer collection, then per-lifetime recovery.
        Ownership is checked BEFORE any wait, signal, release, admission or renewal and again wherever claims may have changed (after
        accept, before each lifetime's poll, before collection). A lifetime in conflict is skipped for that step (its pids are neither
        waited on nor signalled, its outer tasks are not released); unrelated lifetimes proceed."""
        self._overlap()
        if (self._stop or self._shut) and not self._detached:
            self._detach()
        if self._detached:
            time.sleep(min(max(timeout, 0.0), 0.02))
        else:
            for _ in self._sel.select(timeout):
                self._accept()
        for lt in self._lts:
            if lt in self._overlap():
                continue
            lt.broker.poll(0)
        self._poll_relay()
        self.outer.collect(skip=[lt.broker for lt in self._overlap()])
        if self._collect:
            self._collect_orphans()
        blocked = self._overlap()
        for lt in self._lts:
            if lt not in blocked:
                self._renew(lt)

    def shutdown(self, deadline=None):
        self._shut = True
        self._detach()
        end = time.monotonic() + (deadline if deadline is not None else GRACE + 5)
        r = self._relay
        if r is not None:
            self._overlap()
            if self._relay_suspect:
                r._shut = True          # ambiguous ownership: no signal, no wait; only new relay starts are stopped
            else:
                r.shutdown(deadline=max(0.0, end - time.monotonic()))     # stops new relays first, same shared budget
        for lt in self._lts:
            if lt in self._overlap():
                # ambiguous ownership: neither signalled nor waited on; only new starts are stopped
                lt.broker._shut = True
                continue
            lt.broker.shutdown(deadline=max(0.0, end - time.monotonic()))
        self.outer.collect(skip=[lt.broker for lt in self._overlap()])
        if self._collect:
            self._collect_orphans(end=end)       # same shared deadline; stops being a collector afterwards
            self._orphans_release()
        try:
            self._sel.close()
        except OSError:
            pass


class _Child:
    def __init__(self, proc, uid, conn):
        self.proc, self.pid, self.uid, self.conn = proc, proc.pid, uid, conn
        self.term_at = None
        self.killed = False


class Broker:
    def __init__(self, sock_path, argv_for, allowed, getpeer=peer_uid, min_uid=MIN_UID, grace=GRACE, confine=None,
                 reap_orphans=False, per_peer=MAX_PER_PEER, identities=MAX_IDENTITIES, listener=None, collector=None,
                 stream_listener=None, stream_starter=None, stream_admission=None):
        """argv_for(uid, cmd, tty) -> fixed transport argv; allowed(uid) -> bool (the control-owned route table);
        confine=(uid, gid) drops to the dedicated transport identity before exec (None in library tests).
        stream_listener / stream_starter / stream_admission: OPTIONAL, DISABLED by default, no production caller. See _stream_attach."""
        self._stream, self._stream_starter, self._stream_prev = None, None, None   # set first: every later path tolerates a partial build
        self._stream_adm = None         # optional shared outer budget for the stream intake; once set it is never changed or dropped
        self.argv_for, self.allowed, self.getpeer, self.min_uid, self.grace = argv_for, allowed, getpeer, min_uid, grace
        self.confine, self.reap_orphans = confine, reap_orphans
        if collector is not None and type(collector) is not SupervisorCollector:
            raise TypeError("collector must be a SupervisorCollector (or None, the default: behaviour unchanged)")
        self.collector = collector      # optional, DISABLED by default: no supervisor starter is wired anywhere
        self.adm = Admission(per_peer, identities)
        self.children, self.pending, self._pst = {}, {}, {}   # pending: conn -> ORIGINAL deadline; _pst: conn -> PendingRequest
        self._reports = {}              # reservation -> ReportChannel (handoff path only; <= collector capacity entries)
        self.sel = selectors.DefaultSelector()
        self._stop = False
        self.aux = None                 # optional supervised trusted child (the frontend authentication sshd)
        self.pid = os.getpid()
        made = listener is None
        if made:
            listener = self._listen(sock_path)
        self.listener = listener
        try:
            self.listener.setblocking(False)
            self.sel.register(self.listener, selectors.EVENT_READ, ("accept", None))
            if stream_listener is not None or stream_starter is not None or stream_admission is not None:
                self._stream_attach(stream_listener, stream_starter, stream_admission)
        except BaseException:
            # construction failed: leave NO registration behind; close only what this constructor created (the caller keeps its sockets)
            try:
                self.sel.close()
            except Exception:
                pass
            if made:
                try:
                    listener.close()
                except OSError:
                    pass
            raise

    def _stream_attach(self, s, starter, admission=None):
        """Connect an OPTIONAL, already-listening, private AF_UNIX stream socket to poll(). The library never binds or listens, never
        closes the socket (the CALLER owns it, also on stop/shutdown/errors/construction failure) and never queues: at most ONE accept per
        poll() goes straight to handoff_connection(conn, starter), or, with an explicit shared `admission` (a SharedAdmission instance,
        possibly shared with other brokers), to admission.admit(self, conn, starter) exactly once. Requires an explicit
        SupervisorCollector. The relay listener is a different socket (same object or same underlying descriptor/inode is refused) and is
        unchanged."""
        self._stream_register(s, starter, socket.AF_UNIX, admission)

    def _candidate_stream_attach_inet(self, s, starter, admission=None):
        """INTERNAL, DISABLED candidate (no production caller, no config/CLI, never called by main_front): attach an ALREADY listening
        AF_INET SOCK_STREAM socket through exactly the same registration/one-accept/handoff/detach logic as the private AF_UNIX intake.
        The constructor and _stream_attach stay AF_UNIX-only. Never binds/listens/closes; refuses a stopped/shut broker and replacing an
        existing intake (the existing registration and its timeout are left untouched)."""
        self._stream_register(s, starter, socket.AF_INET, admission)

    def _stream_register(self, s, starter, family, admission=None):
        if self._stop or getattr(self, "_shut", False):
            raise ValueError("cannot attach a stream listener to a stopped or shut broker")
        if self._stream is not None:
            raise ValueError("a stream intake is already attached (replacement refused)")
        if self.collector is None:
            raise ValueError("a stream listener requires an explicit SupervisorCollector")
        if not callable(starter):
            raise TypeError("stream_starter must be callable: starter(res, conn, report)")
        if not isinstance(s, socket.socket) or s.family != family or s.type != socket.SOCK_STREAM:
            raise TypeError("stream_listener must be an %s SOCK_STREAM socket" % ("AF_UNIX" if family == socket.AF_UNIX else "AF_INET"))
        if s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1:
            raise ValueError("stream_listener must already be listening (the library never binds or listens)")
        if s is self.listener or s.fileno() == self.listener.fileno():
            raise ValueError("stream_listener must be distinct from the relay listener")
        a, b = os.fstat(s.fileno()), os.fstat(self.listener.fileno())
        if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
            raise ValueError("stream_listener must not be a duplicate descriptor of the relay listener")
        if admission is not None and type(admission) is not SharedAdmission:
            raise TypeError("stream admission must be a SharedAdmission instance (or None: unchanged direct handoff)")
        if self._stream_adm is not None and admission is not self._stream_adm:
            # tasks already counted in the old budget are collected only through it; an unbudgeted or different start is never allowed
            raise ValueError("this broker already has a stream admission budget; it cannot be changed or dropped")
        prev = s.gettimeout()
        try:
            s.setblocking(False)
            self.sel.register(s, selectors.EVENT_READ, ("stream", None))
        except BaseException:
            try:
                self.sel.unregister(s)
            except (KeyError, ValueError, OSError):
                pass
            try:
                s.settimeout(prev)
            except OSError:
                pass
            raise
        self._stream, self._stream_starter, self._stream_prev = s, starter, prev
        self._stream_adm = admission     # kept through detach/stop/shutdown: collection of its tasks continues from this broker's progress

    def _stream_collect(self):
        """Return the budget slots of tasks whose collection is complete NOW. Called only after this broker's own reap and report
        processing; the budget judges each task from that task's own broker state, so another broker's progress is never assumed."""
        adm = getattr(self, "_stream_adm", None)
        if adm is not None:
            adm.collect()

    def _stream_detach(self):
        """Stop watching the stream listener (idempotent). Never closes it; restores its previous blocking mode when still possible."""
        s = self._stream
        if s is None:
            return
        self._stream = None
        try:
            self.sel.unregister(s)
        except (KeyError, ValueError, OSError):
            pass
        try:
            s.settimeout(self._stream_prev)
        except OSError:
            pass

    def _stream_accept(self):
        """At most one accept per poll. Transient conditions return; any other accept error detaches the stream intake (level-triggered
        readiness would otherwise spin) while relay and report collection continue."""
        s = self._stream
        if s is None or self._stop or getattr(self, "_shut", False):
            self._stream_detach()
            return
        try:
            conn, _ = s.accept()
        except (BlockingIOError, InterruptedError, ConnectionAbortedError):
            return
        except OSError:
            sys.stderr.write("hoss-broker: stream accept failed; stream intake detached\n")
            self._stream_detach()
            return
        # reservation happens inside handoff_connection BEFORE the starter; it closes `conn` on every outcome
        adm = getattr(self, "_stream_adm", None)
        if adm is None:
            self.handoff_connection(conn, self._stream_starter)
        else:
            try:
                adm.admit(self, conn, self._stream_starter)   # outer slot first; closes `conn` on every outcome; errors never fall back
            except BaseException:
                try:
                    conn.close()                  # deterministic closure even if admission failed before taking ownership (idempotent)
                except (OSError, AttributeError):
                    pass
                raise                             # original exception preserved; no retry, no direct start; the caller's listener stays open

    @staticmethod
    def _listen(path):
        d = os.path.dirname(path)
        if os.path.islink(d) or not os.path.isdir(d):
            raise OSError("broker socket directory missing or a symlink")
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o000)
        try:
            s.bind(path)
        finally:
            os.umask(old)
        os.chmod(path, 0o666)           # access is decided by SO_PEERCRED + route table, not by file mode
        s.listen(MAX_PENDING)
        return s

    def stop(self):
        self._stop = True

    # -- reply ------------------------------------------------------------------------------------------------------------------
    @staticmethod
    def _reply(conn, obj):
        try:
            conn.setblocking(False)
            conn.send((json.dumps(obj) + "\n").encode())
        except OSError:
            pass

    def _reject(self, conn, reason, fds=()):
        _close_all(fds)
        self._reply(conn, {"error": reason})
        conn.close()

    # -- accept / request -------------------------------------------------------------------------------------------------------
    def _accept(self):
        try:
            conn, _ = self.listener.accept()
        except (BlockingIOError, InterruptedError, OSError):
            return
        if len(self.pending) >= MAX_PENDING:
            conn.close()
            return
        conn.setblocking(False)
        self.pending[conn] = time.monotonic() + PENDING_TIMEOUT      # fixed here; fragments never extend it
        self._pst[conn] = PendingRequest()
        self.sel.register(conn, selectors.EVENT_READ, ("pending", None))

    def _expire_pending(self):
        now = time.monotonic()
        for conn, dl in list(self.pending.items()):
            if now >= dl:
                fds = self._drop_pending(conn)
                self._reject(conn, "timeout", fds)

    def _drop_pending(self, conn):
        """Forget a pending connection; returns the descriptors it still owned (caller closes or hands them on)."""
        self.pending.pop(conn, None)
        st = self._pst.pop(conn, None)
        try:
            self.sel.unregister(conn)
        except (KeyError, ValueError):
            pass
        return st.take() if st else []

    def _request(self, conn):
        st = self._pst.get(conn)
        if st is None:
            self._drop_pending(conn)
            conn.close()
            return
        verdict = st.feed(conn)
        if verdict is None:
            return                                   # fragment consumed; keep waiting under the original deadline
        fds = self._drop_pending(conn)
        if verdict:
            return self._reject(conn, verdict, fds)
        try:
            uid = self.getpeer(conn)
        except OSError:
            _close_all(fds)
            conn.close()
            return
        data = st.buf
        cmd, tty, reason = validate_message(data)
        if reason:
            return self._reject(conn, reason, fds)
        if uid < self.min_uid or not self.allowed(uid):
            return self._reject(conn, "denied", fds)
        token = object()
        why = self.adm.try_admit(uid, token)
        if why:
            return self._reject(conn, why, fds)
        try:
            proc = self._spawn(uid, cmd, tty, fds)
        except (OSError, ValueError, subprocess.SubprocessError):
            self.adm.release(uid, token)
            return self._reject(conn, "spawn_failed", fds)
        _close_all(fds)                  # the child owns its copies now
        rec = _Child(proc, uid, conn)
        rec.token = token
        self.children[proc.pid] = rec
        self._reply(conn, {"ok": True})
        self.sel.register(conn, selectors.EVENT_READ, ("active", rec))

    def _spawn(self, uid, cmd, tty, fds):
        argv = self.argv_for(uid, cmd, tty)
        env = {"PATH": "/usr/bin:/bin", "LANG": "C", "TERM": "xterm"}
        parent, confine = self.pid, self.confine
        libc = ctypes.CDLL(None, use_errno=True) if confine else None
        limited = bool(getattr(self, "transport_limits", False))

        def pre():
            # order matters: drop identity first (setuid can clear PDEATHSIG), then arm PDEATHSIG, then re-check the parent
            if limited:
                limits_pre(TRANSPORT_NPROC, TRANSPORT_NOFILE)()     # while still root; the hard limit then binds uid 19001
            os.setgroups([])
            os.setgid(confine[1])
            os.setuid(confine[0])
            libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)
            if os.getppid() != parent:
                os._exit(127)
        return subprocess.Popen(argv, stdin=fds[0], stdout=fds[1], stderr=fds[2], env=env, close_fds=True, start_new_session=True,
                                preexec_fn=pre if confine else None)

    # -- lifecycle ----------------------------------------------------------------------------------------------------------------
    def _killpg(self, rec, sig):
        try:
            os.killpg(rec.pid, sig)     # only a process group this broker created (start_new_session) and has not yet reaped
        except (ProcessLookupError, PermissionError):
            pass

    def cancel(self, rec):
        if rec.term_at is None:
            rec.term_at = time.monotonic()
            self._killpg(rec, signal.SIGTERM)
            try:
                self.sel.unregister(rec.conn)
            except (KeyError, ValueError):
                pass

    def _escalate(self, skip=()):
        now = time.monotonic()
        for rec in self.children.values():
            if rec.pid in skip:
                continue            # conflicting ownership: never signalled
            if rec.term_at is not None and not rec.killed and now - rec.term_at >= self.grace:
                rec.killed = True
                self._killpg(rec, signal.SIGKILL)

    def _finish(self, rec, status):
        self.children.pop(rec.pid, None)
        code = os.waitstatus_to_exitcode(status)
        rec.proc.returncode = code      # keep subprocess from ever waitpid()-ing this pid itself
        self.adm.release(rec.uid, rec.token)   # release ONLY here, after waitpid confirmed the owned child exited
        try:
            self.sel.unregister(rec.conn)
        except (KeyError, ValueError):
            pass
        self._reply(rec.conn, {"exit": code})
        rec.conn.close()

    # -- supervised trusted child (frontend authentication sshd) -------------------------------------------------------------------
    def start_aux(self, argv, pre=None):
        """Start the fixed authentication sshd in its own session. Called only AFTER the listener exists and routes/keys were staged and
        validated, so nothing can authenticate (and so nothing can request admission) before the broker is ready."""
        self.aux = subprocess.Popen(argv, stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C"}, close_fds=True,
                                    start_new_session=True, preexec_fn=pre)

    def reserve_supervisor(self, spawn):
        """Reserve through the collector (library hook; nothing calls it). A pid that already belongs to a relay child or the auxiliary is
        overlapping ownership: it is reported as an ambiguous start (held, never indexed, never waited on by the collector)."""
        if self.collector is None:
            raise RuntimeError("no supervisor collector configured")

        def guarded(res):
            pid = spawn(res)
            if type(pid) is int and (pid in self.children or (self.aux is not None and pid == self.aux.pid)):
                return None
            return pid
        return self.collector.reserve(guarded)

    def handoff_connection(self, conn, spawn, attempt=None):
        """DISABLED library hook (nothing calls it; no listener, no entrypoint wiring): hand an ALREADY ACCEPTED connection to a trusted
        supervisor under the global reservation limit. Separate from the relay request socket and from per-identity Admission.

        Ownership: the broker takes ownership of the `conn` socket object on entry and closes ITS OWN copy on every outcome, including a
        missing collector (RuntimeError), stopped/shut-down broker, full capacity, definite and ambiguous start failures, an exception
        and success. Nothing is stored: no reservation, collector entry or table keeps the socket (state stays bounded by the collector).
        Result: same as reserve_supervisor: (res, None) started; (None, 'stopped'); (None, 'full'); (None, 'no_child'); (res, 'ambiguous').
        * stopped/shut down or at capacity: `spawn` is NEVER invoked and no worker-side resource is allocated (the peer sees EOF).
        * `spawn(res, conn, report)` is a trusted starter called synchronously ONLY after the reservation was taken; it may inherit or
          duplicate `conn` and returns its direct child pid (collected exactly like any supervisor). The child's copy is the only usable one
          after return. A definite no-child failure is StartFailedNoChild (slot freed); any other failure is ambiguous: the slot stays held,
          no retry, and an interrupt (BaseException) propagates AFTER the reservation was marked ambiguous and the socket closed.
        * `report` is a ReportWriter: the write end of a private one-way bounded pipe created after the reservation and bound by the broker to
          THIS reservation and the returned supervisor handle (never to a pid or anything a message says). The starter must give it to the
          trusted supervisor only (fork inheritance or pass_fds) and must not use it otherwise; the broker closes its own copy when the starter
          returns (every outcome). The accepted-socket and report endpoints stay separate.
        * Release needs BOTH the exact reap of the direct child (zero exit) AND exactly one complete clean terminal frame
          ({"terminal":true,"clean":true,"remaining_children":0}\\n) followed by END OF THE REPORT STREAM (EOF), read nonblocking through
          poll()/shutdown(). Missing/truncated/extra/conflicting/invalid data, EOF without a frame, abnormal exit, ambiguous start, a stale
          handle, shutdown or a timeout alone never release; peer EOF on `conn` never releases.
        * TRUST BOUNDARY: EOF is only meaningful if every write-end copy is closed. The supervisor must close the report write end in (and
          never inherit it to) any untrusted worker it starts, and must close inherited copies of the accepted socket, of OTHER reservations'
          report ends and of every unrelated descriptor before an untrusted worker runs. A leaked write end only keeps a slot HELD (no EOF, no
          credit): it can never forge credit. The report is the supervisor's own claim about its tree; what proves that claim is production
          supervisor code, not this library (fixture self-reports are only fixtures).
        make_supervisor_spawn(worker) / spawn_supervisor (this module, also DISABLED) are the library implementation of such a trusted starter:
        the report frame is then derived from the supervisor's own ownership evidence (see spawn_supervisor); production wiring is not done.
        Shutdown: after shutdown()/stop() no new handoff starts. shutdown() reads available reports within its one budget (a complete clean
        pair can still free a slot) and closes ALL remaining report descriptors before returning; unreported reservations then stay held."""
        chans = []

        def starter(res):
            if attempt is not None:
                attempt.res = res           # the exact reservation taken for THIS attempt
            try:
                ch = ReportChannel()
            except OSError:
                if attempt is not None:
                    attempt.no_start = True
                raise StartFailedNoChild("cannot create the report channel")   # nothing was started
            chans.append(ch)
            try:
                return spawn(res, conn, ch.writer)
            except StartFailedNoChild:
                if attempt is not None:
                    attempt.no_start = True
                raise
        bound = False
        try:
            if attempt is not None and type(attempt) is not HandoffAttempt:
                raise TypeError("attempt must be a HandoffAttempt")
            if self.collector is None:
                raise RuntimeError("no supervisor collector configured")
            if self._stop or getattr(self, "_shut", False):
                return None, "stopped"
            out = self.reserve_supervisor(starter)
            if out[1] is None and chans:
                try:
                    self._bind_report(out[0], chans[0])
                except _ReportBindFailed:
                    return out[0], "ambiguous"   # held, poisoned, no report can ever arrive; exact child still collected; no retry
                bound = True
            return out
        finally:
            for ch in chans:
                ch.writer.close()           # the broker keeps no write end: only the supervisor's copy can ever produce EOF
                if not bound:
                    ch.close()
            try:
                conn.close()
            except OSError:
                pass

    def _aux_check(self):
        a = self.aux
        if a is not None and a.returncode is None and a.poll() is not None:
            sys.stderr.write("hoss-broker: authentication sshd exited; shutting down (PID 1 exit tears the namespace down)\n")
            self._stop = True

    def _stop_aux(self):
        """Bounded: SIGTERM to the sshd group, escalate to SIGKILL after the grace period, reap. Done FIRST on shutdown so nothing new
        can authenticate while owned transports are being cancelled."""
        a = self.aux
        if a is None or a.returncode is not None:
            return
        for sig, wait in ((signal.SIGTERM, self.grace), (signal.SIGKILL, 2.0)):
            try:
                os.killpg(a.pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            end = time.monotonic() + wait
            while a.returncode is None and a.poll() is None and time.monotonic() < end:
                time.sleep(0.02)
            if a.returncode is not None:
                return

    def _reap_owned(self, pid, rec):
        """Owned leader exited but is still UNREAPED (its pgid is reserved): clean only its own group, reap exactly this pid, and only
        then release admission."""
        self._killpg(rec, signal.SIGKILL)
        try:
            _, st = os.waitpid(pid, 0)
        except ChildProcessError:
            self._lose_relay(rec)       # exact status unavailable: never invent one (no success, no release)
            return
        self._finish(rec, st)

    def _lose_relay(self, rec):
        """The exact wait status of an owned relay child is gone (ChildProcessError). Fail closed: never report success, never fabricate a
        status, NEVER release its admission token (the slot stays held until PID 1 teardown), never signal or wait on the lost numeric
        identity again (it may be reused), detach stale tracking, close the connection without an exit reply (client sees EOF = failure) and
        request an orderly broker stop: PID 1 exit is the recovery boundary. No generic orphan fallback for this pid in this pass."""
        pid = rec.pid
        self.children.pop(pid, None)
        if not hasattr(self, "_lost_pass"):
            self._lost_pass = set()
        self._lost_pass.add(pid)
        rec.proc.returncode = -1        # non-None: Popen can never wait()/poll() against a possibly reused pid (also at __del__)
        rec.term_at = rec.term_at if rec.term_at is not None else time.monotonic()
        rec.killed = True               # no later escalation signal
        try:
            self.sel.unregister(rec.conn)
        except (KeyError, ValueError):
            pass
        try:
            rec.conn.close()
        except OSError:
            pass
        sys.stderr.write("hoss-broker: relay child status lost; failing closed and stopping\n")
        self._stop = True

    def _claimants(self, pid):
        return ((pid in self.children) + (self.collector is not None and self.collector.owns(pid))
                + (self.aux is not None and pid == self.aux.pid))

    def _conflicts(self):
        """Pids claimed by more than one live owner. Computed BEFORE any handler runs: no wait, poll, signal, finish, credit or release
        may touch such a pid, so an ambiguous status is left untouched."""
        cand = set(self.children)
        if self.collector is not None:
            cand.update(self.collector.pids())
        if self.aux is not None:
            cand.add(self.aux.pid)
        return {p for p in cand if self._claimants(p) > 1}

    def _reap(self, orphans=True):
        self._lost_pass = set()          # pids whose exact status was lost in THIS pass only (no permanent blacklist)
        conflicts = self._conflicts()
        if conflicts:
            sys.stderr.write("hoss-broker: ambiguous child ownership; not waiting on it\n")
        if self.aux is None or self.aux.pid not in conflicts:
            self._aux_check()
        for pid, rec in list(self.children.items()):
            if pid in conflicts:
                continue
            try:
                r = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                self._lose_relay(rec)
                continue
            if r is None:
                continue
            self._reap_owned(pid, rec)
        if self.collector is not None:   # supervisors: exact-pid nonblocking collection, also when orphan cleanup is disabled
            self.collector.begin_pass()
            self.collector.poll(conflicts)
        if self.reap_orphans and orphans:   # PID 1 duty: reap re-parented orphans; owned leaders are never reaped before group cleanup
            while True:
                try:
                    r = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)   # peek only: nothing is reaped here
                except ChildProcessError:
                    break
                if r is None or not r.si_pid:
                    break
                pid = r.si_pid
                if pid in self._lost_pass:
                    break                # status for this pid was lost in this pass: no generic wait, yield
                rec = self.children.get(pid)
                sup = self.collector is not None and self.collector.owns(pid)
                if pid in conflicts or self._claimants(pid) > 1:
                    break                # no handler may consume a status with more than one claimant; yield to the loop
                if rec is not None:
                    self._reap_owned(pid, rec)
                    if pid in self._lost_pass:
                        break
                    continue
                if sup:
                    # a supervisor exited after the poll above: exact-child nonblocking wait, never the generic orphan path
                    if self.collector.collect_exact(pid) == "exit":
                        continue         # confirmed collector progress only
                    break                # interrupted / no progress / lost: yield to the event loop (no spin, no fall-through)
                if self.collector is not None and self.collector.was_lost(pid):
                    break                # lost earlier in THIS pass: no generic wait, yield (a later pass's fresh peek is new evidence)
                try:
                    # exactly the peeked pid. With the collector enabled the wait is nonblocking (intentional adjustment); the default
                    # no-collector path keeps its original blocking flag.
                    rpid, st = os.waitpid(pid, os.WNOHANG if self.collector is not None else 0)
                except (ChildProcessError, InterruptedError):
                    break                # missing / interrupted: yield, never spin on the same peek
                if rpid != pid:
                    break                # no progress or a different pid: consume nothing, update nothing, yield
                if self.aux is not None and pid == self.aux.pid:
                    self.aux.returncode = os.waitstatus_to_exitcode(st)
                    self._stop = True

    def poll(self, timeout=0.1):
        if self._stream is not None and (self._stop or getattr(self, "_shut", False)):
            self._stream_detach()       # stop is a plain flag (signal-safe); it is observed here, before any blocking select
        for key, _ in self.sel.select(timeout):
            kind, rec = key.data
            if kind == "accept":
                self._accept()
            elif kind == "stream":
                self._stream_accept()
            elif kind == "pending":
                self._request(key.fileobj)
            elif kind == "report":
                self._report_event(rec)
            elif kind == "active":
                try:
                    d = key.fileobj.recv(64)   # anything the client sends is ignored: it is never proof of anything
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    d = b""
                if not d:
                    self.cancel(rec)
                elif b"W" in d and rec.term_at is None:
                    # resize notification: the only accepted client byte. Signals ONLY this connection's owned transport group
                    # (target is never client-supplied); everything else the client sends stays ignored.
                    self._killpg(rec, signal.SIGWINCH)
        self._expire_pending()
        self._escalate()
        self._reap()
        self._report_sweep()
        self._stream_collect()

    def run(self):
        while not self._stop:
            self.poll()
        self.shutdown()

    def shutdown(self, deadline=None):
        """Stop accepting, terminate ONLY owned process groups, escalate, wait for every owned child, then forget them."""
        self._shut = True               # no further handoff_connection may start a supervisor
        self._stream_detach()           # optional stream intake: unregistered, never closed (caller-owned)
        conflicts = self._conflicts()
        if conflicts:
            sys.stderr.write("hoss-broker: ambiguous child ownership; not signalling or waiting on it\n")
        if self.aux is None or self.aux.pid not in conflicts:
            self._stop_aux()
        try:
            self.sel.unregister(self.listener)
        except (KeyError, ValueError):
            pass
        self.listener.close()
        for conn in list(self.pending):
            _close_all(self._drop_pending(conn))
            conn.close()
        conflicts = self._conflicts()
        for rec in list(self.children.values()):
            if rec.pid not in conflicts:
                self.cancel(rec)
        end = time.monotonic() + (deadline if deadline is not None else self.grace + 5)
        # One monotonic budget for relays AND supervisors. Supervisors are only collected (exact-pid nonblocking wait via the collector),
        # never signalled; held-only slots (no live wait entry) are not work, so they never keep this loop spinning.
        # Reports are drained (nonblocking reads, no waiting of their own) before the first check and after every reap pass, so a complete
        # clean report+exit pair is credited in either order; report descriptors are all closed before the drain phase returns.
        try:
            self._report_drain()
            while time.monotonic() < end:
                conflicts = self._conflicts()
                relays = bool(self.children)
                if not relays and not self._sup_eligible(conflicts):
                    break
                self._escalate(conflicts)
                self._reap(orphans=relays)       # supervisor-only drain never broadens orphan processing
                self._report_drain()
                self._stream_collect()
                time.sleep(0.02)
        finally:
            self._report_close_all()
        self._stream_collect()
        conflicts = self._conflicts()
        for rec in list(self.children.values()):    # last resort
            if rec.pid not in conflicts:
                self._killpg(rec, signal.SIGKILL)
        while self.children and time.monotonic() < end + 2:
            self._reap()
            time.sleep(0.02)

    def _rmap(self):
        return self.__dict__.setdefault("_reports", {})   # tolerant of partially built brokers in fixtures

    # -- report channels (handoff path): bound to (reservation, supervisor handle); at most one per live reservation ----------------------
    def _bind_report(self, res, ch):
        """Bind the receiving end to exactly this reservation (its supervisor handle is res.supervisor). Called only for a started
        reservation; the channel is then owned by the broker until it is dropped."""
        sel = getattr(self, "sel", None)
        if sel is not None:
            try:
                sel.register(ch.rfd, selectors.EVENT_READ, ("report", res))
            except BaseException as e:
                # FAIL CLOSED: nothing reads this channel, so it could never be judged. Close our owned pipe, record no map entry (nothing
                # stale), and poison the reservation: it stays held (never failed-as-freed, never completed) and its supervisor child stays
                # collectable by the exact-pid wait. The selector is NEVER unregistered here (registration did not succeed, and the fd
                # number may belong to an unrelated entry).
                ch.close()
                try:
                    self.collector.table.channel_eof(res, res.supervisor)
                except (ValueError, AttributeError):
                    pass
                if isinstance(e, (OSError, ValueError, KeyError)):
                    raise _ReportBindFailed("cannot register the report channel") from e
                raise
        self._rmap()[res] = ch

    def _report_drop(self, res):
        ch = self._rmap().pop(res, None)
        if ch is None:
            return
        sel = getattr(self, "sel", None)
        if sel is not None and ch.rfd >= 0:
            try:
                sel.unregister(ch.rfd)
            except (KeyError, ValueError, OSError):
                pass
        ch.close()

    def _report_close_all(self):
        for res in list(self._rmap()):
            self._report_drop(res)

    def _report_sweep(self):
        """Close channels whose reservation is gone (freed) or can never be credited (poisoned): no descriptor outlives its purpose."""
        table = self.collector.table if self.collector is not None else None
        for res in list(self._rmap()):
            if table is None or not table.is_live(res):
                self._report_drop(res)
            elif res.poisoned is not None and not self._observing(res, self._rmap()[res]):
                self._report_drop(res)

    def _observing(self, res, ch):
        """A reservation poisoned ONLY by a SUP_WORKER_FAILED status keeps its (sole, original) channel for a bounded window so the one
        clean frame can still be judged through EOF. Poison and hold are untouched. Every other poisoned reservation, a finished judgment
        or an expired window means the channel is dropped (closed and unregistered) as before."""
        if res.outcome != "worker_failed" or res.cleanup is not None:
            return False
        now = time.monotonic()
        if ch.obs_end is None:
            ch.obs_end = now + REPORT_OBSERVE
        return now < ch.obs_end

    def _report_drain(self):
        for res in list(self._rmap()):
            self._report_event(res)
        self._report_sweep()

    def _report_event(self, res):
        """Nonblocking, bounded read of ONE reservation's channel; judges only at EOF (the complete stream). Evidence is delivered to the
        table with the broker-held supervisor handle (res.supervisor), never with anything the stream says."""
        ch = self._rmap().get(res)
        if ch is None or self.collector is None:
            return
        table = self.collector.table
        if not table.is_live(res) or (res.poisoned is not None and not self._observing(res, ch)):
            return self._report_drop(res)
        sup = res.supervisor
        for _ in range(8):                   # bounded work per event; level-triggered readiness resumes the rest
            try:
                d = os.read(ch.rfd, REPORT_MAX + 1 - len(ch.buf))
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                d = None
            try:
                if d is None:
                    table.terminal_report(res, sup, {"invalid": "io"})
                    return self._report_drop(res)
                if d:
                    ch.buf += d
                    if len(ch.buf) > REPORT_MAX:         # more than one bounded frame can ever be: invalid, stop reading
                        table.terminal_report(res, sup, {"invalid": "too_large"})
                        return self._report_drop(res)
                    continue
                if not ch.buf:                           # EOF with nothing: missing evidence (poisons, held)
                    table.channel_eof(res, sup)
                else:
                    rep, why = parse_report(ch.buf)
                    table.terminal_report(res, sup, rep if why is None else {"invalid": why})
            except ValueError:
                pass                                     # stale/foreign: nothing changed
            return self._report_drop(res)                # EOF seen: the stream is complete either way

    def _sup_eligible(self, conflicts):
        """True while some indexed supervisor wait entry has no conflicting claim (a lookup only)."""
        return self.collector is not None and any(p not in conflicts for p in self.collector.pids())


# -- client helper (used by tests and by the future front ForceCommand helper) ----------------------------------------------------
class ReplyReader:
    """Explicit buffered line reader for a SOCK_STREAM socket (builtin sockets accept no extra attributes). SOCK_STREAM may deliver
    several replies in one recv (e.g. {"ok"} and {"exit"} from a fast transport): bytes after the first newline stay in this object.
    Strict: a line longer than `limit` or an EOF in the middle of a line raises ValueError; clean EOF returns None."""

    def __init__(self, sock, limit=MAX_MSG):
        self.sock, self.limit, self.buf = sock, limit, b""

    def read_line(self, timeout):
        self.sock.settimeout(timeout)
        while b"\n" not in self.buf:
            if len(self.buf) >= self.limit:
                raise ValueError("reply too long")
            c = self.sock.recv(256)
            if not c:
                if self.buf:
                    self.buf = b""
                    raise ValueError("EOF inside a reply")
                return None
            self.buf += c
        line, _, self.buf = self.buf.partition(b"\n")
        if len(line) > self.limit:
            raise ValueError("reply too long")
        return line

    def read(self, timeout):
        line = self.read_line(timeout)
        if line is None or not line.strip():
            return None
        return json.loads(line.decode())


_READERS = weakref.WeakKeyDictionary()      # socket -> ReplyReader (socket.socket supports weak references)


def read_reply(sock, timeout=10.0):
    """Read exactly ONE newline-delimited reply from `sock` (or from an explicit ReplyReader); buffering is per socket."""
    if isinstance(sock, ReplyReader):
        return sock.read(timeout)
    r = _READERS.get(sock)
    if r is None:
        r = _READERS[sock] = ReplyReader(sock)
    return r.read(timeout)


def request(sock_path, cmd, tty, fds, raw=None, timeout=10.0):
    """Connect, send ONE message with the descriptors, return (socket, first reply). Caller keeps the socket for the session."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(sock_path)
    data = raw if raw is not None else json.dumps({"v": 1, "cmd": cmd, "tty": tty}).encode()
    send_request(s, data, fds)
    return s, read_reply(s, timeout)


# -- production configuration (fixed paths only) ----------------------------------------------------------------------------------
def check_path(p, owner, max_mode, kind):
    """Not a symlink, right type, owned by `owner`, no mode bits beyond max_mode; files: single hard link."""
    if os.path.islink(p):
        return False
    try:
        st = os.stat(p)
    except OSError:
        return False
    if st.st_uid != owner or (stat.S_IMODE(st.st_mode) & ~max_mode):
        return False
    if kind == "d":
        return stat.S_ISDIR(st.st_mode)
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def check_chain(p, boundary, owner):
    """Directory `p` must be its own canonical path (no symlink in any component), lie at or under `boundary`, and `p` plus EVERY
    ancestor up to and including `boundary` must be a directory owned by `owner` and not writable by group/other (mode within 0755).
    Mirrors relay_ancestors_ok in hoss-relay."""
    if not (isinstance(p, str) and isinstance(boundary, str) and os.path.isabs(p) and os.path.isabs(boundary)):
        return False
    if p != os.path.normpath(p) or boundary != os.path.normpath(boundary):
        return False
    if not (p == boundary or p.startswith(boundary.rstrip("/") + "/")):
        return False
    try:
        if os.path.realpath(p) != p:
            return False
    except OSError:
        return False
    d = p
    while True:
        if not check_path(d, owner, 0o755, "d"):
            return False
        if d == boundary:
            return True
        parent = os.path.dirname(d)
        if parent == d:
            return False
        d = parent


def load_routes(relay_dir, owner=0, min_uid=MIN_UID, boundary=BOUNDARY):
    """Immutable route table, loaded ONCE: uids that have a complete, control-owned <uid>.conf/.key/.kh triple."""
    if not check_chain(relay_dir, boundary, owner):
        raise OSError("relay directory or an ancestor missing or unsafe")
    uids = set()
    for name in os.listdir(relay_dir):
        if name.endswith(".conf") and name[:-5].isdigit() and not name.startswith("0") and int(name[:-5]) >= min_uid:
            u = name[:-5]
            if all(check_path(f"{relay_dir}/{u}.{e}", owner, 0o640, "f") for e in ("conf", "key", "kh")):
                uids.add(int(u))
    return uids


def make_argv_for(relay_dir, ssh_bin):
    def argv_for(uid, cmd, tty):
        a = [ssh_bin, "-F", f"{relay_dir}/{int(uid)}.conf", "-e", "none",
             "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "PermitLocalCommand=no",
             "-o", "ProxyCommand=none", "-o", "ProxyJump=none", "-o", "SendEnv=-*", "-tt" if tty else "-T", "--", "backend"]
        if cmd is not None:
            a.append(cmd)               # ONE argument after the fixed destination; never evaluated here
        return a
    return argv_for


def main_front(argv=None, _pilot=None):
    """FRONTEND IMAGE entry (hoss_front_entry.py). Same fixed-path/PID-1 rules as main(), plus: the root/control-owned staged material
    (sshd config in the read-only image, host key, authorized-keys dir, account files) must already be present and safe BEFORE the
    listener is bound and BEFORE the authentication sshd is started; the broker then supervises that sshd as a trusted child. Takes no
    arguments, reads no path, uid or target from argv or the environment. Any failure refuses to start (78); the kubelet restarts the
    container, and PID 1 exit has already destroyed every transport of the previous namespace, so a restart can never admit while old
    transports are alive."""
    argv = sys.argv if argv is None else argv
    if len(argv) != 1:
        sys.stderr.write("hoss-broker: takes no arguments\n")
        return 64
    if os.getpid() != 1:
        sys.stderr.write("hoss-broker: refusing to run: not PID 1 of a private PID namespace\n")
        return 78
    if os.geteuid() != 0:
        sys.stderr.write("hoss-broker: must run as root; refusing to start\n")
        return 78
    # Stage ALL trusted material from the single control bundle BEFORE anything is bound or started. No fallback to pre-staged files.
    try:
        import hoss_front_stage
        hoss_front_stage.stage_from_bundle()
    except Exception as e:          # StageError or an import/IO problem: never continue with unvalidated material
        sys.stderr.write(f"hoss-broker: trusted-material staging failed: {e}; refusing to start\n")
        return 78
    ok = os.geteuid() == 0 and check_chain(CONTROL_ROOT, BOUNDARY, 0) and check_chain(SOCK_DIR, BOUNDARY, 0) \
        and check_path(SOCK_DIR, 0, 0o711, "d") and check_chain(FRONT_KEYS_DIR, BOUNDARY, 0) and check_chain(FRONT_ETC, BOUNDARY, 0) \
        and check_chain(os.path.dirname(FRONT_HOSTKEY), BOUNDARY, 0) and check_path(FRONT_HOSTKEY, 0, 0o600, "f") \
        and check_path(FRONT_SSHD_CONFIG, 0, 0o644, "f") and check_path(FRONT_ETC + "/passwd", 0, 0o644, "f")
    if not ok:
        sys.stderr.write("hoss-broker: staged control material missing/unsafe; refusing to start\n")
        return 78
    try:
        routes = load_routes(RELAY_DIR)
        b = Broker(SOCK_PATH, make_argv_for(RELAY_DIR, SSH_BIN), routes.__contains__, confine=(TRANSPORT_UID, TRANSPORT_GID),
                   reap_orphans=True)
    except OSError as e:
        sys.stderr.write(f"hoss-broker: refusing to start: {e}\n")
        return 78
    b.transport_limits = True
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, lambda *_: b.stop())
    if _pilot is not None:
        # INTERNAL explicit integration hook (never set by hoss_front_entry's default invocation, no environment/CLI/config switch):
        # everything above (PID 1, staging, validation, routes, confinement, limits, signals) has already run unchanged. The pilot takes
        # over from here INSTEAD of the authentication sshd and never falls back to it.
        return _pilot(b)
    try:
        b.start_aux(FRONT_SSHD, pre=limits_pre(OP_NPROC, OP_NOFILE))
    except (OSError, subprocess.SubprocessError) as e:
        sys.stderr.write(f"hoss-broker: cannot start the authentication sshd: {e}\n")
        b.shutdown(deadline=1)
        return 78
    b.run()
    return 70


def main(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) != 1:
        sys.stderr.write("hoss-broker: takes no arguments\n")
        return 64
    if os.getpid() != 1:
        sys.stderr.write("hoss-broker: refusing to run: not PID 1 of a private PID namespace\n")
        return 78
    if os.geteuid() != 0 or not check_chain(CONTROL_ROOT, BOUNDARY, 0) or not check_chain(SOCK_DIR, BOUNDARY, 0) \
            or not check_path(SOCK_DIR, 0, 0o711, "d"):
        sys.stderr.write("hoss-broker: control root or socket directory missing/unsafe\n")
        return 78
    try:
        routes = load_routes(RELAY_DIR)
        b = Broker(SOCK_PATH, make_argv_for(RELAY_DIR, SSH_BIN), routes.__contains__, confine=(TRANSPORT_UID, TRANSPORT_GID),
                   reap_orphans=True)
    except OSError as e:
        sys.stderr.write(f"hoss-broker: refusing to start: {e}\n")
        return 78
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, lambda *_: b.stop())
    b.run()
    return 70                            # PID 1 exit: namespace teardown kills anything left


if __name__ == "__main__":
    sys.exit(main())
