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
    # The caller-chosen parent (e.g. the cache root, possibly reached through system symlinks like /var -> /private/var) is
    # resolved once; the final component (images/, charts/) is NEVER resolved, so a symlink swapped in there is refused.
    parent, leaf = os.path.split(os.path.abspath(path))
    real = os.path.join(os.path.realpath(parent), leaf)
    me = os.geteuid()
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in [p for p in real.split(os.sep) if p]:
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW, dir_fd=fd)
            except OSError as e:
                raise AppsError(svc, f"cache path component {part!r} of {path} is a symlink or unreadable ({e.strerror}); refused")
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


def snapshot(dir_path, name, dest, svc="bundle"):
    """Copy cache entry `dir_path/name` into the private new file `dest` (0600, O_EXCL) through a pinned directory fd and an
    O_NOFOLLOW file open. Returns False if the entry is absent. A symlink entry is refused (never read)."""
    dfd = open_trusted_dir(dir_path, svc)
    try:
        try:
            sfd = os.open(name, os.O_RDONLY | NOFOLLOW, dir_fd=dfd)
        except FileNotFoundError:
            return False
        except OSError as e:
            raise AppsError(svc, f"cache entry {name} is not a regular file ({e.strerror}); refused")
        with os.fdopen(sfd, "rb") as s:
            if not stat.S_ISREG(os.fstat(s.fileno()).st_mode):
                raise AppsError(svc, f"cache entry {name} is not a regular file; refused")
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as d:
                shutil.copyfileobj(s, d, 1 << 20)
        return True
    finally:
        os.close(dfd)
