#!/usr/bin/env python3
"""HOSS front ForceCommand client (#83 step 3). NOT INSTALLED: not referenced by the Containerfile, entrypoint, sshd_config or manifests.

Takes NO arguments. Connects to the broker's FIXED Unix socket, sends ONE schema message {"v":1,"cmd":null|str,"tty":bool} with its own
stdin/stdout/stderr as SCM_RIGHTS, and waits for the broker's replies. Identity is never sent: the broker reads SO_PEERCRED. The caller
influences only the original command (SSH_ORIGINAL_COMMAND, passed as data) and whether stdin is a tty. No uid/route/target/path is read
from argv or the environment other than SSH_ORIGINAL_COMMAND.

Exit status: the transport's status (128+n if killed by signal n); 75 busy/identity cap; 78 refused/unavailable; 64 usage.
On SIGTERM/SIGHUP/SIGINT/SIGQUIT or stdin-less failure the connection is closed (the broker then cancels and reaps its owned transport).
Python 3 standard library only.
"""
import array
import json
import os
import signal
import socket
import sys

SOCK_PATH = "/run/hoss/front/broker/broker.sock"   # must equal hoss_broker.SOCK_PATH
CONNECT_TIMEOUT = 5.0
REPLY_TIMEOUT = 10.0
MAX_CMD = 2048
MAX_REPLY = 4096


def _read_line(sock, timeout):
    """One newline-delimited reply, bytes after the first newline preserved on the socket (SOCK_STREAM can coalesce replies)."""
    sock.settimeout(timeout)
    buf = getattr(sock, "_hoss_buf", b"")
    while b"\n" not in buf and len(buf) < MAX_REPLY:
        c = sock.recv(256)
        if not c:
            break
        buf += c
    line, nl, rest = buf.partition(b"\n")
    sock._hoss_buf = rest if nl else b""
    if not line.strip():
        return None
    try:
        m = json.loads(line.decode())
    except (ValueError, UnicodeDecodeError):
        return None
    return m if isinstance(m, dict) else None


def run(sock_path=SOCK_PATH, cmd=None, tty=None, fds=(0, 1, 2), connect_timeout=CONNECT_TIMEOUT, reply_timeout=REPLY_TIMEOUT):
    """Returns the process exit status. Parameters exist for the library/fixture caller; main() passes only the fixed constants."""
    if cmd is not None and (len(cmd) > MAX_CMD or "\0" in cmd):
        sys.stderr.write("hoss-front: command too long\n")
        return 64
    if tty is None:
        tty = os.isatty(fds[0])
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    state = {"sig": None}

    def on_sig(n, _f):
        state["sig"] = n
        try:
            s.close()                    # EOF tells the broker to cancel and reap its owned transport
        except OSError:
            pass
    for n in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT):
        signal.signal(n, on_sig)
    try:
        s.settimeout(connect_timeout)
        s.connect(sock_path)
        msg = json.dumps({"v": 1, "cmd": cmd, "tty": bool(tty)}).encode()
        s.sendmsg([msg], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", list(fds)))])
        first = _read_line(s, reply_timeout)
    except (OSError, ValueError):
        if state["sig"]:
            return 128 + state["sig"]
        sys.stderr.write("hoss-front: broker unavailable\n")
        return 78
    if first is None or first.get("ok") is not True:
        why = (first or {}).get("error", "no_reply")
        try:
            s.close()
        except OSError:
            pass
        sys.stderr.write(f"hoss-front: refused ({why if isinstance(why, str) and len(why) < 40 else 'error'})\n")
        return 75 if why in ("busy", "identities") else 78
    # admitted: wait (unbounded by design, the session is interactive) for the exit reply; a signal closes the socket
    try:
        s.settimeout(None)
        while True:
            m = _read_line(s, None)
            if m is None:
                return 128 + state["sig"] if state["sig"] else 78
            if "exit" in m and type(m["exit"]) is int:
                c = m["exit"]
                return 128 - c if c < 0 else c & 0xFF
    except OSError:
        return 128 + state["sig"] if state["sig"] else 78
    finally:
        try:
            s.close()
        except OSError:
            pass


def main(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) != 1:
        sys.stderr.write("hoss-front: takes no arguments\n")
        return 64
    return run(cmd=os.environ.get("SSH_ORIGINAL_COMMAND") or None)


if __name__ == "__main__":
    sys.exit(main())
