"""Config validation + secret lint (ADR §5/§6, T1/T1b/T10). Pure local; no tools or network needed."""
import copy
import os
import tempfile
import unittest

from helpers import example_doc, run_cli, write_cfg
import helpers  # noqa: F401


def check(doc, offline=False):
    doc = copy.deepcopy(doc)
    doc["build"]["offline"] = offline
    with tempfile.TemporaryDirectory() as d:
        return run_cli("validate", "-f", write_cfg(d, doc))


class T1(unittest.TestCase):
    def test_example_is_valid(self):
        code, out, _ = check(example_doc())
        self.assertEqual(code, 0, out)

    def test_init_writes_skeleton_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run_cli("init", "--dir", d)[0], 0)
            self.assertEqual(run_cli("init", "--dir", d)[0], 2)
            # skeleton still has placeholders -> invalid (exit 3), never secret-flagged
            code, out, _ = run_cli("validate", "-f", os.path.join(d, "hossfab.yaml"))
            self.assertEqual(code, 3)
            self.assertIn("unresolved placeholder", out)

    def test_secret_key_names_exit_4_and_value_not_printed(self):
        for key in ("password", "token_ref_x", "private_key", "credential"):
            doc = example_doc()
            doc["node"][key] = "hunter2-not-shown"
            code, out, _ = check(doc)
            self.assertEqual(code, 4, key)
            self.assertNotIn("hunter2", out)

    def test_ref_suffix_with_seed_key_name_is_allowed_by_lint(self):
        doc = example_doc()
        doc["node"]["x_token_ref"] = "gitops.token"  # allowed by lint, rejected by schema (unknown key => exit 3)
        self.assertEqual(check(doc)[0], 3)

    def test_secrets_in_iso_policy_field(self):
        doc = example_doc(); doc["identity"]["secrets_in_iso"] = "allowed"
        self.assertEqual(check(doc)[0], 3)
        doc = example_doc(); doc["node"]["secrets_in_iso"] = "forbidden"
        self.assertEqual(check(doc)[0], 4)

    def test_value_rules(self):
        for val in ("$6$abc$" + "x" * 30, "-----BEGIN OPENSSH PRIVATE KEY-----", "ssh-ed25519 AAAA", "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL"):
            doc = example_doc(); doc["metadata"]["name"] = val
            code, out, _ = check(doc)
            self.assertEqual(code, 4, val)
            self.assertNotIn(val, out)

    def test_digest_qualified_refs_t1b(self):
        h = "a" * 63 + "b"
        ok = [f"registry.example/repo/img:tag@sha256:{h}", f"registry.example/repo/img@sha256:{h}"]
        bad = [f"registry.example/repo/img@sha256:{h[:-1]}", f"registry.example/repo/img@sha256:{h}0",
               f"registry.example/repo/img@sha256:{h.upper()}", f"sha256:{h}",
               f"registry.example/repo/img@sha256:{h}Zq9Xk2Lm4Np6Rs8Tv0Wy2Bd4Fg6Hj8Kl0",
               "registry.example/repo/img:Zq9Xk2Lm4Np6Rs8Tv0Wy2Bd4Fg6Hj8Kl0@sha256:" + h]
        from hossfab import lint
        for r in ok:
            self.assertEqual(lint.lint_config({"source": r}), [], r)
        for r in bad:
            self.assertTrue(lint.lint_config({"source": r}), r)
        self.assertTrue(lint.lint_config({"token": ok[0]}))  # secret-looking key never rescued by a digest ref

    def test_digest_fields_not_flagged(self):
        from hossfab import lint
        self.assertEqual(lint.lint_config({"artifacts": [{"sha256": "a" * 64}]}), [])


class Unsupported(unittest.TestCase):
    def _bad(self, path, value):
        doc = example_doc()
        d = doc
        for p in path[:-1]:
            d = d.setdefault(p, {})
        d[path[-1]] = value
        code, out, _ = check(doc)
        self.assertEqual(code, 3, out)
        return out

    def test_t10_app_pack_bundled_rejected(self):
        self.assertIn("not supported in this release", self._bad(["app_pack", "mode"], "bundled"))

    def test_jumpbox_container_rejected_until_83(self):
        self.assertIn("not supported in this release", self._bad(["jumpbox", "mode"], "container"))

    def test_services_external_rejected(self):
        self.assertIn("not supported", self._bad(["services", "gitops", "mode"], "external"))

    def test_local_user_jumpbox_does_not_exist(self):
        self._bad(["jumpbox", "mode"], "local_user")

    def test_floating_versions_rejected(self):
        self._bad(["versions", "k3s"], "latest")
        self._bad(["versions", "flatcar"], "stable")

    def test_unknown_keys_rejected(self):
        self._bad(["bogus"], 1)
        self._bad(["node", "bogus"], 1)

    def test_pin_must_match_source(self):
        self._bad(["versions", "flatcar"], "v9999.0.0")

    def test_missing_and_bad_digest(self):
        doc = example_doc(); doc["artifacts"][2]["sha256"] = "abc"
        self.assertEqual(check(doc)[0], 3)
        doc = example_doc(); del doc["artifacts"][3]
        self.assertEqual(check(doc)[0], 3)

    def test_offline_requires_warm_cache(self):
        code, out, _ = check(example_doc(), offline=True)
        self.assertEqual(code, 3)
        self.assertIn("not in cache_dir", out)

    def test_static_network_not_supported(self):
        self._bad(["node", "network", "mode"], "static")


if __name__ == "__main__":
    unittest.main()
