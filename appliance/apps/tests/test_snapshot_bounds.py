"""Private snapshot bounds (#84 thread 5012315188): per-image limit derived from the pinned, verified platform manifest, an explicit
cumulative budget across retained snapshots, concurrent-growth refusal, cleanup, and prompt refusal of a FIFO cache entry.

Everything uses tiny synthetic archives; limits are lowered with mock.patch. Nothing reproduces host exhaustion or touches a live target.
"""
import io
import os
import shutil
import signal
import tempfile
import unittest
from unittest import mock

import helpers as h  # noqa: F401  (puts apps/ on sys.path)
import test_images as ti
from hossapps import bundle, safefs
from hossapps.errors import AppsError

TINY = {"MAX_ARCHIVE_MEMBERS": 8, "MAX_INDEX_BYTES": 1024}


class Base(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.cache = os.path.join(self.base, "cache")
        self.images = os.path.join(self.cache, "images")
        os.makedirs(self.images)
        self.snaps = os.path.join(self.base, "snaps")
        os.makedirs(self.snaps, mode=0o700)
        for k, v in TINY.items():
            p = mock.patch.object(bundle, k, v)
            p.start()
            self.addCleanup(p.stop)

    def place(self, tag, extra_tail=0, blobs_edit=None):
        index, plat, blobs = ti.make_image(tag)
        if blobs_edit:
            blobs = blobs_edit(plat, dict(blobs))
        pin = ti.sha(index)
        hexd = pin.split(":")[1]
        tar = os.path.join(self.images, hexd + ".tar")
        ti.write_archive(tar, plat, blobs)
        with open(os.path.join(self.images, hexd + ".index.json"), "wb") as f:
            f.write(index)
        if extra_tail:
            with open(tar, "ab") as f:
                f.write(b"\0" * extra_tail)
        return {"name": tag.decode(), "ref": f"example.invalid/{tag.decode()}:1", "digest": pin}, tar, index

    def bound_of(self, tar, index, im):
        with open(tar, "rb") as f:
            return bundle.archive_size_bound(f, os.path.getsize(tar), index, im["digest"], "x", "t")

    def leftovers(self):
        return sorted(os.listdir(self.snaps))


class PerImageBoundTests(Base):
    def test_bound_comes_from_verified_descriptor_sizes_and_admits_the_honest_archive(self):
        im, tar, index = self.place(b"ok")
        b = self.bound_of(tar, index, im)
        self.assertGreaterEqual(b, os.path.getsize(tar))
        self.assertLess(b, 1 << 20, "tiny fixture + lowered format limits give a tiny bound, not a fixed multi-GiB ceiling")
        path, plat, _ = bundle.fetch_image(im, ["gitea"], self.cache, True, self.snaps)
        self.assertTrue(path.startswith(self.snaps))

    def test_trailing_data_past_the_bound_is_refused_before_any_copy(self):
        im, tar, index = self.place(b"trail")
        b = self.bound_of(tar, index, im)
        with open(tar, "ab") as f:
            f.truncate(b + 1)                       # sparse tail: no real allocation in the cache either
        with self.assertRaises(AppsError) as c:
            bundle.fetch_image(im, ["gitea"], self.cache, True, self.snaps, safefs.Budget(1 << 30))
        self.assertIn("over the", str(c.exception))
        self.assertEqual(self.leftovers(), [], "nothing may be allocated in the private snapshot directory")

    def test_bound_is_not_taken_from_the_archive_manifest_claims(self):
        # an archive whose manifest blob is not the pinned one cannot establish ANY bound: refused, nothing copied
        im, tar, index = self.place(b"liar", blobs_edit=lambda plat, b: {**b, plat: b"x" * 5000})
        with self.assertRaises(AppsError) as c:
            bundle.fetch_image(im, ["gitea"], self.cache, True, self.snaps)
        self.assertIn("does not match pin", str(c.exception))
        self.assertEqual(self.leftovers(), [])

    def test_missing_manifest_or_garbage_archive_has_no_bound(self):
        im, tar, index = self.place(b"junk")
        with open(tar, "wb") as f:
            f.write(b"not a tar" * 100)
        with self.assertRaises(AppsError):
            bundle.fetch_image(im, ["gitea"], self.cache, True, self.snaps)
        self.assertEqual(self.leftovers(), [])

    def test_oversized_blob_in_a_download_is_refused_before_it_is_archived(self):
        index, plat, blobs = ti.make_image(b"dl")
        d = os.path.join(self.base, "dl")
        big = dict(blobs)
        layer = [k for k in blobs if blobs[k].startswith(b"layer-")][0]
        big[layer] = blobs[layer] + b"extra"
        ti.write_dir(d, plat, big)
        with self.assertRaises(AppsError) as c:
            bundle.assemble_oci_archive(d, os.path.join(self.base, "o.tar"), index, ti.sha(index), "r:1", "x")
        self.assertIn("over the", str(c.exception))


class CumulativeBudgetTests(Base):
    def test_budget_caps_all_snapshots_held_by_one_build(self):
        ims = [self.place(t) for t in (b"one", b"two", b"three")]
        sizes = [os.path.getsize(t) for _, t, _ in ims]
        budget = safefs.Budget(sizes[0] + sizes[1] + 1)
        for im, _, _ in ims[:2]:
            bundle.fetch_image(im, ["gitea"], self.cache, True, self.snaps, budget)
        self.assertEqual(budget.used, sizes[0] + sizes[1])
        with self.assertRaises(AppsError) as c:
            bundle.fetch_image(ims[2][0], ["gitea"], self.cache, True, self.snaps, budget)
        self.assertIn("budget", str(c.exception))
        self.assertEqual(len(self.leftovers()), 2, "the refused third image allocated nothing")
        self.assertEqual(budget.used, sizes[0] + sizes[1])

    def test_build_cleans_up_every_snapshot_when_the_budget_is_exceeded(self):
        from hossapps import inventory
        inv = inventory.load()
        before = set(os.listdir(tempfile.gettempdir()))
        out = os.path.join(self.base, "out")
        with mock.patch.object(bundle, "DEFAULT_SNAPSHOT_BUDGET", 1), mock.patch.object(bundle.rnd, "render", return_value=("", b"")):
            with self.assertRaises(AppsError):
                bundle.build(inv, out, self.cache, offline=True)
        self.assertFalse(os.path.exists(out))
        new = [n for n in set(os.listdir(tempfile.gettempdir())) - before if n.startswith("hossapps-stage-")]
        self.assertEqual(new, [], "private snapshot directory must be removed on failure")

    def test_budget_env_override_is_validated(self):
        with mock.patch.dict(os.environ, {"HOSSAPPS_SNAPSHOT_BUDGET_BYTES": "abc"}):
            with self.assertRaises(AppsError):
                bundle.snapshot_budget_limit()
        with mock.patch.dict(os.environ, {"HOSSAPPS_SNAPSHOT_BUDGET_BYTES": "4096"}):
            self.assertEqual(bundle.snapshot_budget_limit(), 4096)

    def test_budget_is_released_when_an_online_bad_entry_is_discarded(self):
        b = safefs.Budget(100)
        b.reserve(60)
        b.release(60)
        self.assertEqual(b.used, 0)
        with self.assertRaises(AppsError):
            b.reserve(101)


class GrowthAndFifoTests(Base):
    def test_growth_during_copy_is_refused_cleaned_and_uncharged(self):
        with open(os.path.join(self.images, "e.bin"), "wb") as fh:
            fh.write(b"x" * 100)
        dest = os.path.join(self.snaps, "e.bin")
        b = safefs.Budget(1000)
        with mock.patch.object(safefs, "_bounded_copy", return_value=False):   # the source grew past what was admitted
            with self.assertRaises(AppsError) as c:
                safefs.snapshot(self.images, "e.bin", dest, "x", max_bytes=1000, budget=b)
        self.assertIn("grew past", str(c.exception))
        self.assertFalse(os.path.exists(dest))
        self.assertEqual(b.used, 0)

    def test_copy_is_capped_at_the_admitted_size_not_the_ceiling(self):
        src = io.BytesIO(b"y" * 50)
        dst = io.BytesIO()
        self.assertFalse(safefs._bounded_copy(src, dst, 10))
        self.assertLessEqual(len(dst.getvalue()), 10)

    def test_fifo_without_a_writer_is_refused_promptly(self):
        fifo = os.path.join(self.images, "f.tar")
        os.mkfifo(fifo)

        def boom(*a):
            raise AssertionError("blocked opening a FIFO (O_NONBLOCK missing)")
        old = signal.signal(signal.SIGALRM, boom)
        signal.alarm(10)
        try:
            with self.assertRaises(AppsError) as c:
                safefs.snapshot(self.images, "f.tar", os.path.join(self.snaps, "f"), "x")
            self.assertIn("not a regular file", str(c.exception))
            with self.assertRaises(AppsError):
                safefs.snapshot(self.images, "f.tar", None, "x")      # presence probe refuses it too
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
        self.assertEqual(self.leftovers(), [])

    def test_fifo_archive_in_fetch_image_is_refused_promptly(self):
        im, tar, index = self.place(b"fifo")
        os.unlink(tar)
        os.mkfifo(tar)
        signal.signal(signal.SIGALRM, lambda *a: (_ for _ in ()).throw(AssertionError("blocked on FIFO")))
        signal.alarm(10)
        try:
            with self.assertRaises(AppsError):
                bundle.fetch_image(im, ["gitea"], self.cache, True, self.snaps)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)


if __name__ == "__main__":
    unittest.main()
