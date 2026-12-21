"""Config validation + secret lint (ADR §5/§6, T1/T1b/T10). Pure local; no tools or network needed."""
import copy
import os
import tempfile
import unittest

from helpers import example_doc, run_cli, write_cfg
import helpers  # noqa: F401


def check(doc, offline=False):
    doc = copy.deepcopy(doc)
    if isinstance(doc.get("build"), dict):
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

    def test_bare_64hex_url_credential_rejected_but_digest_fields_kept(self):
        from hossfab import lint
        bearer = "3f9a1c7e5b2d8046af1e9c3b7d5a2f80c4e6b8a1d3f5072949b6c8e0a2d4f6b1"
        self.assertEqual(len(bearer), 64)
        for url in (f"https://registry.example/{bearer}/k3s", f"https://registry.example/k3s/{bearer}",
                    f"https://registry.example/v1.37.3%2Bk3s1/{bearer}"):
            doc = example_doc(); doc["artifacts"][2]["source"] = url
            code, out, _ = check(doc)
            self.assertEqual(code, 4, url)
            self.assertNotIn(bearer, out)
        self.assertTrue(lint.lint_config({"metadata": {"name": bearer}}))
        # legitimate digest uses stay accepted: *.sha256 fields and @sha256: OCI suffixes
        self.assertEqual(lint.lint_config({"artifacts": [{"sha256": bearer}]}), [])
        self.assertEqual(lint.lint_config({"source": "registry.example/r/i@sha256:" + bearer}), [])
        self.assertEqual(check(example_doc())[0], 0)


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


class MalformedShapes(unittest.TestCase):
    """Wrong-typed sections must give structured exit 3 with no traceback and no value disclosure."""
    CANARY = "canary-value-xyz"

    def check_bad(self, mutate):
        doc = example_doc()
        mutate(doc)
        code, out, err = check(doc)
        self.assertEqual(code, 3, out + err)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn(self.CANARY, out + err)
        self.assertIn("must be", out)

    def test_section_not_a_mapping(self):
        for path in ("versions", "build", "node", "identity", "metadata", "app_pack", "jumpbox", "services"):
            self.check_bad(lambda d, p=path: d.__setitem__(p, self.CANARY))
        self.check_bad(lambda d: d["node"].__setitem__("disk", [self.CANARY]))
        self.check_bad(lambda d: d["node"].__setitem__("network", self.CANARY))
        self.check_bad(lambda d: d["identity"].__setitem__("seed", self.CANARY))
        self.check_bad(lambda d: d["services"].__setitem__("gitops", [self.CANARY]))

    def test_non_string_scalars_and_lists(self):
        self.check_bad(lambda d: d["versions"].__setitem__("k3s", {"a": 1}))
        self.check_bad(lambda d: d["node"].__setitem__("hostname_default", [1]))
        self.check_bad(lambda d: d["build"].__setitem__("output_dir", {"x": 1}))
        self.check_bad(lambda d: d["identity"]["seed"].__setitem__("required_keys", self.CANARY))
        self.check_bad(lambda d: d.__setitem__("artifacts", self.CANARY))

    def test_invalid_artifact_name_list_or_map_exit3_no_traceback(self):
        for bad in ([self.CANARY], {"k": self.CANARY}, 7, None):
            doc = example_doc()
            doc["artifacts"][0]["name"] = bad
            code, out, err = check(doc)
            self.assertEqual(code, 3, out + err)
            self.assertNotIn("Traceback", out + err)
            self.assertNotIn(self.CANARY, out + err)

    def test_offline_empty_cache_invalid_names_not_disclosed(self):
        """offline: true + empty cache: diagnostics use indices, never caller-supplied names (validate AND build)."""
        for bad in ([self.CANARY], {self.CANARY: 1}, 7, None, self.CANARY):
            for cmd in ("validate", "build"):
                doc = example_doc()
                doc["artifacts"][0]["name"] = bad
                doc["build"]["offline"] = True
                with tempfile.TemporaryDirectory() as d:
                    code, out, err = run_cli(cmd, "-f", write_cfg(d, doc))
                    self.assertEqual(code, 3, (cmd, bad, out + err))
                    self.assertNotIn("Traceback", out + err)
                    self.assertNotIn(self.CANARY, out + err)
                    self.assertFalse(os.path.exists(os.path.join(d, "out")), "no build output on invalid config")

    def test_offline_empty_cache_valid_names_still_reported(self):
        doc = example_doc()
        doc["build"]["offline"] = True
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = run_cli("validate", "-f", write_cfg(d, doc))
        self.assertEqual(code, 3)
        self.assertIn("not in cache_dir", out)
        self.assertIn("artifacts[0]", out)

    def test_unsupported_mode_value_not_disclosed(self):
        doc = example_doc()
        doc["jumpbox"]["mode"] = self.CANARY
        code, out, err = check(doc)
        self.assertEqual(code, 3)
        self.assertNotIn(self.CANARY, out + err)

    def test_raw_malformed_yaml_files(self):
        for text in ("- a\n- b\n", "versions: [unclosed\n", "just a string\n", ""):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "hossfab.yaml")
                with open(p, "w") as f:
                    f.write(text)
                code, out, err = run_cli("validate", "-f", p)
                self.assertEqual(code, 3, text)
                self.assertNotIn("Traceback", out + err)


class CanonicalEmbed(unittest.TestCase):
    def test_canonical_bytes_drop_comments_and_roundtrip(self):
        import yaml
        from hossfab import config
        canary = "Zk9QmX7vB2nLw4Rt8YcEh3JdAs6UfGpV1oNi5KxT"
        with tempfile.TemporaryDirectory() as d:
            p = write_cfg(d, example_doc())
            with open(p, "a") as f:
                f.write(f"# note {canary}\n")
            code, out, _ = run_cli("validate", "-f", p)
            self.assertEqual(code, 0, out)   # comments are not validated: the lint cannot see them
            doc, raw = config.load(p)
        self.assertIn(canary.encode(), raw)
        emb = config.canonical_config_bytes(doc)
        self.assertNotIn(canary.encode(), emb)
        self.assertEqual(yaml.safe_load(emb), example_doc())


class CredentialUrls(unittest.TestCase):
    CANARY = "example-pass"
    K3S = "https://operator:example-pass@registry.example/v1.37.3%2Bk3s1/k3s"

    def _art(self, doc, name):
        return next(a for a in doc["artifacts"] if a["name"] == name)

    def test_userinfo_in_source_rejected_without_echo(self):
        doc = example_doc()
        self._art(doc, "k3s-binary")["source"] = self.K3S
        code, out, err = check(doc)
        self.assertEqual(code, 4, out)
        self.assertNotIn(self.CANARY, out + err)
        self.assertNotIn("operator", out + err)

    def test_userinfo_query_and_fragment_in_signature_source_rejected(self):
        for bad in ("https://u:example-pass@keys.example/x.sig", "https://keys.example/x.sig?token=example-pass",
                    "https://keys.example/x.sig#example-pass"):
            doc = example_doc()
            self._art(doc, "flatcar-image")["signature"]["source"] = bad
            code, out, err = check(doc)
            self.assertEqual(code, 4, bad)
            self.assertNotIn(self.CANARY, out + err)

    def test_single_case_path_bearers_rejected_without_echo(self):
        for tok in ("q7w3e9r5t1y6u2i8o4p0a7s3d9f5g1h6j2k8l4z0", "Q7W3E9R5T1Y6U2I8O4P0A7S3D9F5G1H6J2K8L4Z0",
                    "q7w3e9r5t1y6u2i8o4p0a7s3d9f5g1h6" + "j2k8l4z0x6c1v7b3n9m5" ):
            for field in ("source", "sig"):
                doc = example_doc()
                if field == "source":
                    self._art(doc, "k3s-binary")["source"] = "https://registry.example/v1.37.3%2Bk3s1/" + tok + "/k3s"
                else:
                    self._art(doc, "flatcar-image")["signature"]["source"] = "https://keys.example/" + tok + "/x.sig"
                code, out, err = check(doc)
                self.assertEqual(code, 4, tok)
                self.assertNotIn(tok, out + err)

    def test_structured_lowercase_bearers_rejected_without_echo(self):
        from urllib.parse import quote
        base = ("f47ac10b-58cc-4372-a567-0e02b2c3d479", "api_f47ac10b58cc4372a5670e02b2c3d479")
        toks = list(base) + [quote(t, safe="") for t in base] + [quote(quote(t, safe=""), safe="") for t in base]
        for tok in toks:
            for field in ("source", "sig"):
                doc = example_doc()
                if field == "source":
                    self._art(doc, "k3s-binary")["source"] = "https://registry.example/v1.37.3%2Bk3s1/" + tok + "/k3s"
                else:
                    self._art(doc, "flatcar-image")["signature"]["source"] = "https://keys.example/" + tok + "/x.sig"
                code, out, err = check(doc)
                self.assertEqual(code, 4, tok)
                self.assertNotIn(tok, out + err)

    def test_legitimate_pinned_names_not_flagged(self):
        from hossfab import lint
        for ok in ("k3s-airgap-images-amd64", "flatcar_production_iso_image", "hoss-appliance-0.1.0-dev",
                   "https://stable.release.flatcar-linux.net/amd64-usr/4757.2.6/flatcar_production_image.bin.bz2"):
            self.assertFalse(lint.entropy_hit(ok), ok)

    def test_alphabet_only_path_bearers_rejected_without_echo(self):
        for tok in ("qwertyuiopasdfghjklzxcvbnmqwertyuiopasdfghjklzx"[:51] + "mzpqkxjvbw",
                    "kqzjxwvpmbtnhgfdsrlcyaeiouqzjxwvpkmbtnhgfdsr",
                    "QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjk"):
            doc = example_doc()
            self._art(doc, "k3s-binary")["source"] = "https://registry.example/v1.37.3%2Bk3s1/" + tok + "/k3s"
            code, out, err = check(doc)
            self.assertEqual(code, 4, tok)
            self.assertNotIn(tok, out + err)

    def test_pinned_example_and_word_urls_still_valid(self):
        from hossfab import lint
        self.assertIsNone(lint.value_rule("https://example.org/k3s-airgap-images-amd64-release-notes-for-the-pinned-version.tar.zst"))
        code, out, err = check(example_doc())
        self.assertEqual(code, 0, out + err)

    TOKEN = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW3xY5zA7bC9"

    def _enc(self, t):
        return "".join("%%%02X" % ord(c) for c in t)

    def test_plaintext_and_percent_encoded_path_token_rejected_without_echo(self):
        from urllib.parse import quote
        for tok in (self.TOKEN, self._enc(self.TOKEN), self._enc(self._enc(self.TOKEN)), quote(self.TOKEN)):
            for where in ("source", "sig"):
                doc = example_doc()
                if where == "source":
                    a = self._art(doc, "k3s-binary")
                    a["source"] = a["source"].rsplit("/", 1)[0] + "/" + tok + "/k3s"
                else:
                    self._art(doc, "flatcar-image")["signature"]["source"] = "https://keys.example/" + tok + "/x.sig"
                code, out, err = check(doc)
                self.assertEqual(code, 4, (where, tok))
                self.assertNotIn(self.TOKEN, out + err)
                self.assertNotIn(tok, out + err)

    def _deep(self, rounds):
        enc = self._enc(self.TOKEN)
        for _ in range(rounds):
            enc = enc.replace("%", "%25")
        return enc

    def test_over_deep_percent_encoding_fails_closed_validate_and_build(self):
        for rounds in (3, 4, 6):     # at and above the decode limit: never accepted unscanned
            for where in ("source", "sig"):
                doc = example_doc()
                tok = self._deep(rounds)
                if where == "source":
                    a = self._art(doc, "k3s-binary")
                    a["source"] = a["source"].rsplit("/", 1)[0] + "/" + tok + "/k3s"
                else:
                    self._art(doc, "flatcar-image")["signature"]["source"] = "https://keys.example/" + tok + "/x.sig"
                code, out, err = check(doc)
                self.assertEqual(code, 4, (rounds, where))
                self.assertNotIn(self.TOKEN, out + err)
                self.assertNotIn(tok, out + err)
                self.assertNotIn("Traceback", out + err)

    def test_malformed_percent_escape_in_url_rejected_without_echo(self):
        from hossfab import lint
        for bad in ("https://x.example/a%zz/k3s", "https://x.example/a%/k3s", "https://x.example/a%2/k3s"):
            self.assertEqual(lint.url_encoding_problem(bad), "malformed-percent-encoding")
            self.assertEqual([r for _, r in lint.lint_config({"source": bad})], ["malformed-percent-encoding"])

    def test_legit_pinned_url_encoding_still_passes(self):
        from hossfab import lint
        self.assertIsNone(lint.url_encoding_problem("https://github.com/k3s-io/k3s/releases/download/v1.37.3%2Bk3s1/k3s"))
        self.assertEqual(lint.lint_config({"source": "https://github.com/k3s-io/k3s/releases/download/v1.37.3%2Bk3s1/k3s"}), [])

    def test_malformed_percent_encoding_does_not_crash_and_safe_urls_pass(self):
        doc = example_doc()
        a = self._art(doc, "k3s-binary")
        a["source"] = a["source"] + "%zz%"
        code, out, err = check(doc)
        self.assertNotIn("Traceback", out + err)
        code, out, err = check(example_doc())
        self.assertEqual(code, 0, out + err)

    def test_query_in_source_rejected(self):
        doc = example_doc()
        a = self._art(doc, "k3s-binary")
        a["source"] = a["source"] + "?sig=example-pass"
        code, out, err = check(doc)
        self.assertEqual(code, 4)
        self.assertNotIn(self.CANARY, out + err)

    def test_clean_https_and_file_sources_still_valid(self):
        doc = example_doc()
        self.assertEqual(check(doc)[0], 0)
        a = self._art(doc, "k3s-binary")
        a["source"] = "file:///tmp/v1.37.3%2Bk3s1/k3s"
        self.assertEqual(check(doc)[0], 0)

    def test_fetch_error_withholds_url(self):
        from hossfab import artifacts
        from hossfab.errors import HossfabError
        with tempfile.TemporaryDirectory() as d:
            try:
                artifacts._fetch_into_cache("file:///nonexistent/example-pass/k3s", os.path.join(d, "c", "x"))
            except HossfabError as e:
                self.assertNotIn(self.CANARY, str(e))
            else:
                self.fail("expected HossfabError")
