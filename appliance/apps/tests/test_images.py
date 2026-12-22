"""Image-cache integrity: every cached OCI archive must be verified against the inventory pin, never against its own contents.

Archives here are small synthetic OCI layouts (no network, no skopeo). The cache is treated as attacker-writable.
"""
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock

import helpers as h  # noqa: F401  (puts apps/ on sys.path)
from hossapps import bundle
from hossapps.errors import AppsError


def sha(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def make_image(tag=b"a", with_arm=True):
    """Return (index_raw, platform_digest, {blob_digest: bytes}) for a tiny image."""
    layer, config = b"layer-" + tag, json.dumps({"os": "linux", "architecture": "amd64", "t": tag.decode()}).encode()
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": sha(config), "size": len(config)},
                           "layers": [{"digest": sha(layer), "size": len(layer)}]}).encode()
    ms = [{"digest": sha(manifest), "size": len(manifest), "platform": {"os": "linux", "architecture": "amd64"}}]
    if with_arm:
        ms.append({"digest": "sha256:" + "ab" * 32, "size": 1, "platform": {"os": "linux", "architecture": "arm64"}})
    index = json.dumps({"schemaVersion": 2, "manifests": ms}).encode()
    return index, sha(manifest), {sha(manifest): manifest, sha(config): config, sha(layer): layer}


def write_archive(path, plat, blobs, index_digest=None):
    with tarfile.open(path, "w") as t:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        add("index.json", json.dumps({"schemaVersion": 2, "manifests": [{"digest": index_digest or plat}]}).encode())
        for d, data in blobs.items():
            add("blobs/sha256/" + d.split(":")[1], data)


def write_dir(path, plat, blobs, skip=(), manifest=None):
    """A skopeo `dir:` copy: manifest.json (exact served bytes) plus one file per blob named by its hex digest."""
    os.makedirs(path)
    with open(os.path.join(path, "manifest.json"), "wb") as f:
        f.write(manifest if manifest is not None else blobs[plat])
    with open(os.path.join(path, "version"), "w") as f:
        f.write("Directory Transport Version: 1.1\n")
    for d, data in blobs.items():
        if d != plat and d not in skip:
            with open(os.path.join(path, d.split(":")[1]), "wb") as f:
                f.write(data)


def fake_skopeo(tools, index, srcdir, pre=""):
    """Stand-in skopeo: `inspect --raw` -> index; `copy ... dir:<dst>` -> copy of srcdir. Records destinations in dests.log."""
    idxf = os.path.join(tools, "index.json")
    with open(idxf, "wb") as f:
        f.write(index)
    log = os.path.join(tools, "dests.log")
    with open(os.path.join(tools, "skopeo"), "w") as f:
        f.write('#!/bin/bash\nif [ "$1" = inspect ]; then cat "%s"; exit 0; fi\n%s'
                'for a in "$@"; do case "$a" in dir:*) d=${a#dir:}; echo "$d" >> "%s"; cp -r "%s" "$d";; esac; done\n'
                % (idxf, pre, log, srcdir))
    os.chmod(os.path.join(tools, "skopeo"), 0o755)
    return log


class ImageCacheTests(unittest.TestCase):
    def setUp(self):
        self.cache = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.cache, True)
        os.makedirs(os.path.join(self.cache, "images"))
        self.index, self.plat, self.blobs = make_image(b"good")
        self.pin = sha(self.index)
        self.im = {"name": "x", "ref": "example.invalid/x:1.0", "digest": self.pin}
        self.hexd = self.pin.split(":")[1]
        self.tar = os.path.join(self.cache, "images", self.hexd + ".tar")
        self.idx = os.path.join(self.cache, "images", self.hexd + ".index.json")

    def put(self, index=None, plat=None, blobs=None, index_digest=None):
        write_archive(self.tar, plat or self.plat, blobs or self.blobs, index_digest)
        if index is not False:
            with open(self.idx, "wb") as f:
                f.write(index or self.index)

    def fetch(self):
        return bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True)

    # ---- valid ----
    def test_valid_cache_is_accepted_and_platform_digest_comes_from_the_pinned_index(self):
        self.put()
        path, plat, raw = self.fetch()
        self.assertEqual((path, plat, raw), (self.tar, self.plat, self.index))

    def test_single_manifest_pin_is_accepted(self):
        manifest = next(v for d, v in self.blobs.items() if d == self.plat)
        self.im["digest"] = sha(manifest)
        self.hexd = self.im["digest"].split(":")[1]
        self.tar = os.path.join(self.cache, "images", self.hexd + ".tar")
        self.idx = os.path.join(self.cache, "images", self.hexd + ".index.json")
        self.put(index=manifest)
        self.assertEqual(self.fetch()[1], self.plat)

    # ---- poisoned cache: all must be refused offline, naming the service ----
    def test_poisoned_archive_with_unrelated_manifest_is_refused(self):
        _, evil_plat, evil_blobs = make_image(b"evil")
        self.put(plat=evil_plat, blobs=evil_blobs)   # internally consistent, but not the pinned image
        with self.assertRaises(AppsError) as c:
            self.fetch()
        self.assertIn("does not match pin", str(c.exception))
        self.assertIn("[gitea]", str(c.exception))

    def test_poisoned_layer_content_is_refused(self):
        blobs = dict(self.blobs)
        layer = next(d for d, v in blobs.items() if v.startswith(b"layer-"))
        blobs[layer] = b"layer-EVIL"                 # same digest name, different bytes
        self.put(blobs=blobs)
        with self.assertRaises(AppsError) as c:
            self.fetch()
        self.assertIn("content hash mismatch", str(c.exception))

    def test_missing_layer_blob_is_refused(self):
        blobs = {d: v for d, v in self.blobs.items() if not v.startswith(b"layer-")}
        self.put(blobs=blobs)
        with self.assertRaises(AppsError) as c:
            self.fetch()
        self.assertIn("missing", str(c.exception))

    def test_archive_index_pointing_elsewhere_is_refused(self):
        self.put(index_digest="sha256:" + "11" * 32)
        with self.assertRaises(AppsError):
            self.fetch()

    def test_poisoned_archive_and_attacker_index_sidecar_is_refused(self):
        # The attacker controls both files, but the sidecar must hash to the inventory pin, which they cannot forge.
        evil_index, evil_plat, evil_blobs = make_image(b"evil")
        self.put(index=evil_index, plat=evil_plat, blobs=evil_blobs)
        with self.assertRaises(AppsError) as c:
            self.fetch()
        self.assertIn("no verifiable pinned index", str(c.exception))

    def test_archive_without_index_sidecar_is_refused_offline(self):
        self.put(index=False)
        with self.assertRaises(AppsError) as c:
            self.fetch()
        self.assertIn("no verifiable pinned index", str(c.exception))

    def test_garbage_archive_is_refused(self):
        self.put()
        with open(self.tar, "wb") as f:
            f.write(b"not a tar")
        with self.assertRaises(AppsError):
            self.fetch()

    def test_absent_image_offline_still_names_service(self):
        with self.assertRaises(AppsError) as c:
            self.fetch()
        self.assertIn("absent from cache and offline mode forbids", str(c.exception))

    def test_index_without_unique_linux_amd64_entry_is_refused(self):
        idx = json.dumps({"manifests": [{"digest": self.plat, "platform": {"os": "linux", "architecture": "arm64"}}]}).encode()
        with self.assertRaises(AppsError):
            bundle.trusted_platform_digest(idx, sha(idx))

    def test_index_not_matching_pin_is_refused(self):
        with self.assertRaises(AppsError):
            bundle.trusted_platform_digest(self.index, "sha256:" + "00" * 32)


if __name__ == "__main__":
    unittest.main()


class OnlineStagingTests(unittest.TestCase):
    """Online fetch must not write to predictable, cache-controlled paths (a planted `.part` symlink must not be followed)."""

    def test_planted_part_symlinks_are_not_followed_or_truncated(self):
        cache, tools = tempfile.mkdtemp(), tempfile.mkdtemp()
        victim = os.path.join(tempfile.mkdtemp(), "victim")
        for d in (cache, tools, os.path.dirname(victim)):
            self.addCleanup(shutil.rmtree, d, True)
        index, plat, blobs = make_image(b"net")
        pin = sha(index)
        hexd = pin.split(":")[1]
        os.makedirs(os.path.join(cache, "images"))
        with open(victim, "w") as f:
            f.write("PRECIOUS")
        for name in (hexd + ".index.json.part", hexd + ".tar.part"):   # the old predictable staging names
            os.symlink(victim, os.path.join(cache, "images", name))
        src = os.path.join(tools, "image-dir")
        write_dir(src, plat, blobs)
        fake_skopeo(tools, index, src)
        old = os.environ["PATH"]
        os.environ["PATH"] = tools + os.pathsep + old
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        im = {"name": "x", "ref": "example.invalid/x:1.0", "digest": pin}
        path, got_plat, _ = bundle.fetch_image(im, ["gitea"], cache, offline=False)
        self.assertEqual(got_plat, plat)
        self.assertEqual(open(victim).read(), "PRECIOUS", "a cache-controlled symlink must never be written through")
        self.assertFalse(os.path.islink(path))
        self.assertEqual([n for n in os.listdir(os.path.join(cache, "images")) if n.startswith(".")], [], "no staging leftovers in the cache")


class PrivateStagingOutsideCacheTests(unittest.TestCase):
    """Downloads are staged outside the (untrusted, writable) cache tree; a replaceable cache parent is never written through."""

    def _setup(self, swap):
        cache, tools, outside = tempfile.mkdtemp(), tempfile.mkdtemp(), tempfile.mkdtemp()
        for d in (cache, tools, outside):
            self.addCleanup(shutil.rmtree, d, True)
        index, plat, blobs = make_image(b"net2")
        pin = sha(index)
        hexd = pin.split(":")[1]
        src = os.path.join(tools, "image-dir")
        write_dir(src, plat, blobs)
        victim = os.path.join(outside, "victim")
        with open(victim, "w") as f:
            f.write("PRECIOUS")
        for n in (hexd + ".tar", hexd + ".index.json"):   # attacker-planted targets reachable through a swapped parent
            os.symlink(victim, os.path.join(outside, n))
        swap_cmd = ""
        if swap:   # the attacker replaces the cache's images/ directory with a symlink while skopeo runs
            swap_cmd = 'mv "%s/images" "%s/images.old"; ln -s "%s" "%s/images"\n' % (cache, cache, outside, cache)
        log = fake_skopeo(tools, index, src, pre=swap_cmd)
        old = os.environ["PATH"]
        os.environ["PATH"] = tools + os.pathsep + old
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        im = {"name": "x", "ref": "example.invalid/x:1.0", "digest": pin}
        return cache, outside, victim, log, im, plat

    def test_downloads_are_staged_outside_the_cache(self):
        cache, _, _, log, im, plat = self._setup(swap=False)
        path, got, _ = bundle.fetch_image(im, ["gitea"], cache, offline=False)
        self.assertEqual(got, plat)
        dests = open(log).read().split()
        self.assertTrue(dests)
        for d in dests:
            self.assertFalse(os.path.realpath(d).startswith(os.path.realpath(cache) + os.sep), "skopeo wrote inside the cache: " + d)
        self.assertEqual([n for n in os.listdir(os.path.join(cache, "images")) if n.startswith(".")], [], "no staging/publish leftovers")
        with open(path[:-4] + ".index.json", "rb") as f:
            bundle.verify_archive(path, f.read(), im["digest"])

    def test_replaced_cache_parent_is_never_written_through(self):
        cache, outside, victim, _, im, _ = self._setup(swap=True)
        with self.assertRaises(Exception):
            bundle.fetch_image(im, ["gitea"], cache, offline=False)
        self.assertEqual(open(victim).read(), "PRECIOUS")
        extra = [n for n in os.listdir(outside) if n != "victim" and not os.path.islink(os.path.join(outside, n))]
        self.assertEqual(extra, [], "nothing was created in the attacker-chosen directory")

    def test_temp_dir_inside_cache_is_refused(self):
        cache = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, cache, True)
        old = tempfile.tempdir
        tempfile.tempdir = cache
        try:
            with self.assertRaises(AppsError):
                bundle.make_stage(cache)
        finally:
            tempfile.tempdir = old
        self.assertEqual(os.listdir(cache), [], "refused staging directory is removed")


class CacheBoundaryTests(unittest.TestCase):
    """Untrusted cache ancestors are refused; verified bytes are snapshotted privately and never re-read from the cache."""

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.cache = os.path.join(self.base, "cache")
        os.makedirs(os.path.join(self.cache, "images"))
        self.index, self.plat, self.blobs = make_image(b"snap")
        self.pin = sha(self.index)
        self.hexd = self.pin.split(":")[1]
        self.im = {"name": "x", "ref": "example.invalid/x:1.0", "digest": self.pin}
        self.tar = os.path.join(self.cache, "images", self.hexd + ".tar")
        write_archive(self.tar, self.plat, self.blobs)
        with open(os.path.join(self.cache, "images", self.hexd + ".index.json"), "wb") as f:
            f.write(self.index)

    def test_oversized_sparse_entry_is_refused_before_any_allocation(self):
        from hossapps import safefs
        big = os.path.join(self.cache, "images", "big.bin")
        with open(big, "wb") as f:
            f.truncate(5 << 20)          # sparse: 5 MiB logical, ~0 blocks
        dest = os.path.join(self.base, "snap")
        with self.assertRaises(AppsError) as c:
            safefs.snapshot(os.path.join(self.cache, "images"), "big.bin", dest, "x", max_bytes=1 << 20)
        self.assertIn("over the", str(c.exception))
        self.assertFalse(os.path.exists(dest), "no private snapshot may be left behind")

    def test_entry_that_grows_while_copied_is_cut_off_and_cleaned(self):
        from hossapps import safefs
        import io
        dst = io.BytesIO()
        self.assertFalse(safefs._bounded_copy(io.BytesIO(b"x" * 100), dst, 10))   # reports overflow
        self.assertLessEqual(len(dst.getvalue()), 10)
        self.assertTrue(safefs._bounded_copy(io.BytesIO(b"x" * 10), io.BytesIO(), 10))

    def test_oversized_index_in_cache_is_ignored_and_offline_is_refused(self):
        idx = os.path.join(self.cache, "images", self.hexd + ".index.json")
        with open(idx, "wb") as f:
            f.truncate(bundle.MAX_INDEX_BYTES + 1)
        with self.assertRaises(AppsError):
            bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True)

    def test_oversized_cached_archive_is_refused(self):
        from unittest import mock
        from hossapps import safefs
        # A valid pinned archive + verified index, but the descriptor-derived bound is forced below the real size.
        snaps = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, snaps, True)
        with mock.patch.object(bundle, "archive_size_bound", return_value=16):
            with self.assertRaises(AppsError) as c:
                bundle.fetch_image(self.im, ["gitea"], self.cache, True, snaps, safefs.Budget(1 << 20))
        self.assertIn("limit", str(c.exception))
        self.assertEqual(os.listdir(snaps), [], "no private snapshot may be left behind")

    def test_world_writable_ancestor_is_refused(self):
        os.chmod(self.base, 0o777)   # anyone could rename `cache` and plant a symlink
        with self.assertRaises(AppsError) as c:
            bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True)
        self.assertIn("writable", str(c.exception))

    def test_symlinked_images_dir_is_refused_offline(self):
        other = os.path.join(self.base, "other")
        os.rename(os.path.join(self.cache, "images"), other)
        os.symlink(other, os.path.join(self.cache, "images"))
        with self.assertRaises(AppsError):
            bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True)

    def _linked_root(self):
        real_root = os.path.join(self.base, "real-cache")
        os.rename(self.cache, real_root)
        os.symlink(real_root, self.cache)    # `cache` is now a symlink to the populated cache
        return real_root

    def test_builder_owned_symlinked_cache_root_still_works(self):
        self._linked_root()
        path, plat, _ = bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True)
        self.assertEqual(plat, self.plat)

    def test_foreign_owned_symlinked_cache_root_is_refused(self):
        """A cache-root symlink pre-created by another user (sticky /tmp) must be refused before it is resolved."""
        from unittest import mock
        from hossapps import safefs
        self._linked_root()
        real_stat = os.stat

        class Foreign:
            def __init__(self, st):
                self.st_mode, self.st_uid = st.st_mode, 65534

        def fake_stat(p, *a, **kw):
            st = real_stat(p, *a, **kw)
            return Foreign(st) if p == "cache" and kw.get("follow_symlinks") is False else st
        with mock.patch.object(safefs.os, "stat", fake_stat), self.assertRaises(AppsError) as c:
            bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True)
        self.assertIn("symlink owned by uid 65534", str(c.exception))

    def test_symlink_with_dotdot_target_is_refused(self):
        os.rename(self.cache, os.path.join(self.base, "real-cache"))
        os.symlink(os.path.join("..", os.path.basename(self.base), "real-cache"), self.cache)
        with self.assertRaises(AppsError):
            bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True)

    def test_symlinked_archive_entry_is_never_read(self):
        secret_path = os.path.join(self.base, "secret")
        with open(secret_path, "w") as f:
            f.write("BUILDER-ONLY")
        os.unlink(self.tar)
        os.symlink(secret_path, self.tar)
        snap = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, snap, True)
        with self.assertRaises(AppsError):
            bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True, snap_dir=snap)
        self.assertEqual(os.listdir(snap), [], "nothing from the symlink target was copied")

    def test_returned_path_is_a_private_snapshot_outside_the_cache(self):
        snap = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, snap, True)
        path, plat, raw = bundle.fetch_image(self.im, ["gitea"], self.cache, offline=True, snap_dir=snap)
        self.assertEqual(plat, self.plat)
        self.assertTrue(os.path.realpath(path).startswith(os.path.realpath(snap) + os.sep))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        os.unlink(self.tar)                               # the cache path changes after verification...
        os.symlink(os.path.join(self.base, "nowhere"), self.tar)
        self.assertEqual(bundle.verify_archive(path, raw, self.pin), self.plat)   # ...the snapshot is still the verified bytes


DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"


def make_docker_v2_image():
    """Like make_image, but the platform manifest is Docker-v2 (as served by many registries); the index entry says so."""
    layer, config = b"layer-d2", json.dumps({"os": "linux", "architecture": "amd64", "t": "d2"}).encode()
    manifest = json.dumps({"schemaVersion": 2, "mediaType": DOCKER_V2,
                           "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "digest": sha(config), "size": len(config)},
                           "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": sha(layer), "size": len(layer)}]}).encode()
    index = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
                        "manifests": [{"mediaType": DOCKER_V2, "digest": sha(manifest), "size": len(manifest),
                                       "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
    return index, sha(manifest), {sha(manifest): manifest, sha(config): config, sha(layer): layer}


class DirTransportCopyTests(unittest.TestCase):
    """The download uses skopeo's byte-preserving `dir:` transport and assembles the archive itself (no manifest conversion)."""

    def _env(self, srcmaker):
        cache, tools = tempfile.mkdtemp(), tempfile.mkdtemp()
        for d in (cache, tools):
            self.addCleanup(shutil.rmtree, d, True)
        index, plat, blobs = make_docker_v2_image()
        pin = sha(index)
        srcmaker(os.path.join(tools, "image-dir"), plat, blobs)
        fake_skopeo(tools, index, os.path.join(tools, "image-dir"))
        old = os.environ["PATH"]
        os.environ["PATH"] = tools + os.pathsep + old
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        return cache, {"name": "x", "ref": "example.invalid/x:1.0", "digest": pin}, plat, blobs, index

    def test_docker_v2_manifest_bytes_and_media_type_are_preserved(self):
        cache, im, plat, blobs, index = self._env(lambda p, pl, b: write_dir(p, pl, b))
        path, got, _ = bundle.fetch_image(im, ["argocd"], cache, offline=False)
        self.assertEqual(got, plat)
        with tarfile.open(path) as t:
            self.assertEqual(t.extractfile("blobs/sha256/" + plat.split(":")[1]).read(), blobs[plat])
            desc = json.load(t.extractfile("index.json"))["manifests"][0]
            self.assertTrue(t.extractfile("oci-layout"))
        self.assertEqual((desc["digest"], desc["mediaType"]), (plat, DOCKER_V2))
        self.assertEqual(desc["annotations"]["org.opencontainers.image.ref.name"], im["ref"])
        bundle.verify_archive(path, index, im["digest"])   # full blob verification against the pin still passes

    def test_converted_manifest_is_refused(self):
        """If the copy changed the manifest (e.g. Docker-v2 -> OCI), its digest differs from the pinned platform digest."""
        def conv(p, pl, b):
            m = json.loads(b[pl])
            m["mediaType"] = "application/vnd.oci.image.manifest.v1+json"
            write_dir(p, pl, b, manifest=json.dumps(m).encode())
        cache, im, *_ = self._env(conv)
        with self.assertRaises(AppsError) as c:
            bundle.fetch_image(im, ["argocd"], cache, offline=False)
        self.assertIn("copied platform manifest is not the pinned linux/amd64 manifest", str(c.exception))
        self.assertEqual([n for n in os.listdir(os.path.join(cache, "images"))], [], "nothing is published to the cache")

    def test_missing_blob_is_refused(self):
        cache, im, plat, blobs, _ = self._env(lambda p, pl, b: write_dir(p, pl, b, skip=[d for d in b if d != pl][:1]))
        with self.assertRaises(AppsError) as c:
            bundle.fetch_image(im, ["argocd"], cache, offline=False)
        self.assertIn("missing from the download", str(c.exception))

    def test_tampered_blob_is_refused_by_full_verification(self):
        def tamper(p, pl, b):
            b = dict(b)
            lay = [d for d in b if d != pl and b[d].startswith(b"layer")][0]
            b[lay] = b"evil"
            write_dir(p, pl, b)
        cache, im, *_ = self._env(tamper)
        with self.assertRaises(AppsError) as c:
            bundle.fetch_image(im, ["argocd"], cache, offline=False)
        self.assertIn("content hash mismatch", str(c.exception))
        self.assertEqual(os.listdir(os.path.join(cache, "images")), [])

    def test_copy_uses_dir_transport_and_preserve_digests(self):
        cache, im, *_ = self._env(lambda p, pl, b: write_dir(p, pl, b))
        argv = os.path.join(os.environ["PATH"].split(os.pathsep)[0], "argv.log")
        with open(os.path.join(os.path.dirname(argv), "skopeo")) as f:
            body = f.read()
        with open(os.path.join(os.path.dirname(argv), "skopeo"), "w") as f:
            f.write(body.replace("#!/bin/bash\n", '#!/bin/bash\necho "$@" >> "%s"\n' % argv, 1))
        bundle.fetch_image(im, ["argocd"], cache, offline=False)
        copies = [l for l in open(argv).read().splitlines() if l.startswith("copy")]
        self.assertEqual(len(copies), 1)
        self.assertIn("--preserve-digests", copies[0])
        self.assertIn(" dir:", copies[0])
        self.assertNotIn("oci-archive:", copies[0])


class ArchiveFormatLimitTests(unittest.TestCase):
    """verify_archive must bound metadata reads and refuse non-plain archive forms BEFORE parsing/hashing. Fixtures are tiny:
    limits are lowered with mock.patch instead of allocating large data."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.index, self.plat, self.blobs = make_image(b"lim")
        self.pin = sha(self.index)
        self.tar = os.path.join(self.d, "a.tar")

    def verify(self):
        return bundle.verify_archive(self.tar, self.index, self.pin, "gitea")

    def members(self, extra=(), index=None, blobs=None):
        idx = index if index is not None else json.dumps({"schemaVersion": 2, "manifests": [{"digest": self.plat}]}).encode()
        out = [("index.json", idx)] + [("blobs/sha256/" + d.split(":")[1], v) for d, v in (blobs or self.blobs).items()]
        return out + list(extra)

    def write(self, members, mode="w", types=None):
        with tarfile.open(self.tar, mode) as t:
            for name, data in members:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                if types and name in types:
                    ti.type = types[name]
                    ti.size = 0
                    ti.linkname = "/etc/passwd"
                    t.addfile(ti)
                else:
                    t.addfile(ti, io.BytesIO(data))

    def refused(self, text):
        with self.assertRaises(AppsError) as c:
            self.verify()
        self.assertIn(text, str(c.exception))
        self.assertIn("[gitea]", str(c.exception))

    def test_normal_archive_still_verifies(self):
        self.write(self.members())
        self.assertEqual(self.verify(), self.plat)

    def test_oversized_index_member_is_refused_before_parsing(self):
        self.write(self.members(index=b"[" + b" " * (bundle.MAX_INDEX_BYTES + 1) + b"]"))
        self.refused("byte limit")

    def test_oversized_manifest_member_is_refused_before_hashing(self):
        self.write(self.members())
        with mock.patch.object(bundle, "MAX_MANIFEST_BYTES", 8):
            self.refused("byte limit")

    def test_header_size_lying_about_a_small_member_is_still_bounded(self):
        self.write(self.members())
        with mock.patch.object(bundle, "MAX_INDEX_BYTES", 10):
            self.refused("byte limit")

    def test_compressed_archive_is_refused(self):
        self.write(self.members(), "w:gz")
        self.refused("not a readable OCI archive")

    def test_symlink_member_is_refused(self):
        self.write(self.members(extra=[("blobs/sha256/" + "aa" * 32, b"")]), types={"blobs/sha256/" + "aa" * 32: tarfile.SYMTYPE})
        self.refused("entry type other than a plain file or directory")

    def test_device_member_is_refused(self):
        self.write(self.members(extra=[("dev", b"")]), types={"dev": tarfile.CHRTYPE})
        self.refused("entry type other than a plain file or directory")

    def test_sparse_member_is_refused(self):
        self.write(self.members())
        with mock.patch.object(tarfile.TarInfo, "issparse", lambda self: self.name == "index.json"):
            self.refused("not a plain regular file")

    def test_duplicate_member_is_refused(self):
        self.write(self.members(extra=[("index.json", b"{}")]))
        self.refused("duplicate member")

    def test_too_many_members_is_refused(self):
        self.write(self.members())
        with mock.patch.object(bundle, "MAX_ARCHIVE_MEMBERS", 2):
            self.refused("more than 2 archive entries")

    def test_too_many_layers_is_refused(self):
        self.write(self.members())
        with mock.patch.object(bundle, "MAX_LAYERS", 0):
            self.refused("layers")

    def test_missing_index_member_is_refused(self):
        self.write(self.members()[1:])
        self.refused("index.json missing")

    def test_refusal_leaves_no_private_snapshot_behind(self):
        cache, tmp = tempfile.mkdtemp(), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, cache, True)
        self.addCleanup(shutil.rmtree, tmp, True)
        os.makedirs(os.path.join(cache, "images"))
        hexd = self.pin.split(":")[1]
        self.write(self.members(), "w:gz")
        shutil.copy(self.tar, os.path.join(cache, "images", hexd + ".tar"))
        with open(os.path.join(cache, "images", hexd + ".index.json"), "wb") as f:
            f.write(self.index)
        im = {"name": "x", "ref": "example.invalid/x:1.0", "digest": self.pin}
        with mock.patch.dict(os.environ, {"TMPDIR": tmp}), mock.patch.object(tempfile, "tempdir", None):
            with self.assertRaises(AppsError):
                bundle.fetch_image(im, ["gitea"], cache, offline=True)
        self.assertEqual(os.listdir(tmp), [])
