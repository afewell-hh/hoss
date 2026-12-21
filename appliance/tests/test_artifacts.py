"""Signature cache keying: two verified pinned versions coexist in one cache. gpg verification is stubbed
(only the cache-path wiring is under test); sha256 verification is real."""
import copy
import os
import tempfile
import unittest

import helpers  # noqa: F401  (sets sys.path)
from hossfab import artifacts, config

DIG1, DIG2 = "a" * 64, "b" * 64


class SigCacheKey(unittest.TestCase):
    def test_path_differs_by_digest_and_name(self):
        a = config.sig_cache_path("c", "flatcar-image", DIG1)
        self.assertNotEqual(a, config.sig_cache_path("c", "flatcar-image", DIG2))
        self.assertNotEqual(a, config.sig_cache_path("c", "flatcar-live-iso", DIG1))

    def test_version_change_in_same_cache_fetches_and_verifies_new_signature(self):
        with tempfile.TemporaryDirectory() as t:
            dl = os.path.join(t, "dl"); os.makedirs(dl)
            verified = []
            orig = artifacts.verify_gpg
            artifacts.verify_gpg = lambda blob, sig, fpr, name: verified.append((open(blob, "rb").read(), open(sig, "rb").read()))
            try:
                for ver in (b"v1", b"v2"):
                    open(os.path.join(dl, "img"), "wb").write(b"image-" + ver)
                    open(os.path.join(dl, "img.sig"), "wb").write(b"sig-" + ver)
                    doc = {"build": {"cache_dir": "cache", "offline": False},
                           "artifacts": [{"name": "flatcar-image", "source": "file://" + os.path.join(dl, "img"),
                                          "sha256": helpers.sha(b"image-" + ver),
                                          "signature": {"source": "file://" + os.path.join(dl, "img.sig"), "key_fingerprint": "F" * 40}}]}
                    artifacts.resolve(doc, t)
            finally:
                artifacts.verify_gpg = orig
            # each blob was checked against ITS OWN signature, never the earlier version's
            self.assertEqual(verified, [(b"image-v1", b"sig-v1"), (b"image-v2", b"sig-v2")])
            self.assertEqual(len(os.listdir(os.path.join(t, "cache", "sig"))), 2)

    def test_offline_missing_signature_for_new_digest_fails_closed(self):
        with tempfile.TemporaryDirectory() as t:
            blob = b"image-v3"
            d = helpers.sha(blob)
            os.makedirs(os.path.join(t, "cache", "sha256")); os.makedirs(os.path.join(t, "cache", "sig"))
            open(os.path.join(t, "cache", "sha256", d), "wb").write(blob)
            open(config.sig_cache_path(os.path.join(t, "cache"), "flatcar-image", DIG1), "wb").write(b"old")  # other version's sig
            doc = {"build": {"cache_dir": "cache", "offline": True},
                   "artifacts": [{"name": "flatcar-image", "source": "file:///x", "sha256": d,
                                  "signature": {"source": "file:///x.sig", "key_fingerprint": "F" * 40}}]}
            with self.assertRaises(artifacts.HossfabError):
                artifacts.resolve(doc, t)


if __name__ == "__main__":
    unittest.main()
