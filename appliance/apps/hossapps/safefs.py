"""Symlink-safe access to the (untrusted, possibly shared) build cache.

Policy: the cache directory is resolved once, then every component from `/` down is opened relative to its parent fd with
O_NOFOLLOW|O_DIRECTORY and inspected. A component must be owned by root or the builder, and must not be group/world-writable
unless it is sticky and root-owned (like /tmp). Anyone who could rename/replace a component would otherwise be able to
redirect later writes, so such a path is REFUSED instead of being trusted. All later operations use the returned fd.
"""
import os
import shutil
import stat

from .errors import AppsError

NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def open_trusted_dir(path, svc="bundle"):
    """Return an fd for `path`, refusing replaceable ancestors (see module docstring). Caller closes the fd."""
    # Nothing is resolved with realpath (that would follow an attacker-planted cache-root symlink before any ownership check).
    # Instead every component is looked at with lstat relative to its parent fd. A symlink is followed ONLY when it is owned by
    # root or the builder (system links such as /var -> /private/var, or the builder's own); a symlink owned by anyone else
    # (for example one pre-created in a sticky /tmp) is refused. The containing directory has already been checked to be
    # non-replaceable by others, so a trusted-owner symlink cannot have been planted by an unprivileged user.
    me = os.geteuid()
    pending = [p for p in os.path.abspath(path).split(os.sep) if p]
    pending.reverse()           # pop() yields the next component
    links = 0
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        while pending:
            part = pending.pop()
            try:
                lst = os.stat(part, dir_fd=fd, follow_symlinks=False)
            except OSError as e:
                raise AppsError(svc, f"cache path component {part!r} of {path} is unreadable ({e.strerror}); refused")
            if stat.S_ISLNK(lst.st_mode):
                links += 1
                if not pending:   # the final component (images/, charts/) is never followed, whoever owns the link
                    raise AppsError(svc, f"cache directory {part!r} of {path} is a symlink; refused")
                if lst.st_uid not in (0, me):
                    raise AppsError(svc, f"cache path component {part!r} of {path} is a symlink owned by uid {lst.st_uid}; refused")
                if links > 16:
                    raise AppsError(svc, f"too many symlinks in cache path {path}; refused")
                target = os.readlink(part, dir_fd=fd)
                parts = [p for p in target.split(os.sep) if p]
                if ".." in parts:
                    raise AppsError(svc, f"cache path symlink {part!r} of {path} uses '..'; refused")
                if target.startswith(os.sep):
                    os.close(fd)
                    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
                pending.extend(reversed([p for p in parts if p != "."]))
                continue
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW, dir_fd=fd)
            except OSError as e:
                raise AppsError(svc, f"cache path component {part!r} of {path} is not a plain directory ({e.strerror}); refused")
            os.close(fd)
            fd = nfd
            st = os.fstat(fd)
            if st.st_uid not in (0, me):
                raise AppsError(svc, f"cache path component {part!r} of {path} is owned by uid {st.st_uid}; refused")
            if st.st_mode & 0o022 and not (st.st_mode & stat.S_ISVTX and st.st_uid == 0):
                raise AppsError(svc, f"cache path component {part!r} of {path} is group/world-writable and could be replaced; refused")
        return fd
    except BaseException:
        os.close(fd)
        raise


def publish(src, dir_path, name, svc="bundle", mode=0o644):
    """Copy the already-verified private file `src` into trusted directory `dir_path` as `name`: new O_EXCL random-name file
    relative to the pinned directory fd, then rename over `name` (replaces, never follows, an existing entry)."""
    dfd = open_trusted_dir(dir_path, svc)
    try:
        tmpname = ".publish-" + os.urandom(8).hex()
        fd = os.open(tmpname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, mode, dir_fd=dfd)
        try:
            with open(src, "rb") as s, os.fdopen(fd, "wb") as d:
                shutil.copyfileobj(s, d, 1 << 20)
            os.rename(tmpname, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(tmpname, dir_fd=dfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dfd)


DEFAULT_MAX_BYTES = 2 << 30   # ceiling for one image archive (largest pinned image is far smaller); callers pass tighter limits


def _bounded_copy(src, dst, limit):
    """Copy at most `limit` bytes; return False (without reading further) if the source has more (concurrent growth)."""
    done = 0
    while True:
        chunk = src.read(min(1 << 20, limit - done + 1))
        if not chunk:
            return True
        done += len(chunk)
        if done > limit:
            return False
        dst.write(chunk)


class SnapshotRefused(AppsError):
    """A cache entry was refused for size/growth/bound reasons (as opposed to an unsafe path)."""


class Budget:
    """Explicit cumulative byte budget for private snapshots/staging held at the same time (e.g. all images inside build())."""

    def __init__(self, limit):
        self.limit, self.used = limit, 0

    def reserve(self, n, svc="bundle", what="snapshot"):
        if self.used + n > self.limit:
            raise SnapshotRefused(svc, f"{what} needs {n} bytes but only {self.limit - self.used} of the {self.limit}-byte private "
                                       f"snapshot budget remain; refused")
        self.used += n

    def release(self, n):
        self.used = max(0, self.used - n)


def snapshot(dir_path, name, dest, svc="bundle", max_bytes=DEFAULT_MAX_BYTES, bound=None, budget=None):
    """Copy cache entry `dir_path/name` into the private new file `dest` (0600, O_EXCL) through a pinned directory fd and an
    O_NOFOLLOW file open. Returns False if the entry is absent. A symlink entry is refused (never read).
    The entry is untrusted: its st_size is checked before any copy, the copy itself is capped at `max_bytes` (the file may grow
    while it is read), and a partial or refused snapshot is removed."""
    dfd = open_trusted_dir(dir_path, svc)
    try:
        try:
            sfd = os.open(name, os.O_RDONLY | NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
        except FileNotFoundError:
            return False
        except OSError as e:
            raise AppsError(svc, f"cache entry {name} is not a regular file ({e.strerror}); refused")
        with os.fdopen(sfd, "rb") as s:
            if not stat.S_ISREG(os.fstat(s.fileno()).st_mode):
                raise AppsError(svc, f"cache entry {name} is not a regular file; refused")
            size = os.fstat(s.fileno()).st_size
            if dest is None:        # presence probe: the entry exists and is a regular file; nothing is copied or allocated
                return True
            if bound is not None:   # limit derived from TRUSTED metadata, read through this same pinned descriptor
                max_bytes = bound(s, size)
                s.seek(0)
            if size > max_bytes:
                raise SnapshotRefused(svc, f"cache entry {name} is {size} bytes, over the {max_bytes}-byte limit; refused")
            reserved = 0
            if budget is not None:
                budget.reserve(size, svc, f"cache entry {name}")   # charged BEFORE any byte is allocated
                reserved = size
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600)
            ok = False
            try:
                with os.fdopen(fd, "wb") as d:
                    ok = _bounded_copy(s, d, size)   # never more than what was charged: concurrent growth is refused
            finally:
                if not ok:
                    try:
                        os.unlink(dest)
                    except OSError:
                        pass
                    if budget is not None:
                        budget.release(reserved)
            if not ok:
                raise SnapshotRefused(svc, f"cache entry {name} grew past the {size}-byte size it was admitted at (limit {max_bytes}) while being read; refused")
        return True
    finally:
        os.close(dfd)


def unlink(dir_path, name, svc="bundle"):
    """Remove cache entry `name` relative to an ancestor-checked pinned directory fd (never through a re-resolved path)."""
    dfd = open_trusted_dir(dir_path, svc)
    try:
        os.unlink(name, dir_fd=dfd)
    except FileNotFoundError:
        pass
    finally:
        os.close(dfd)
