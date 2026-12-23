"""The workflow executes this inline classifier, never an agent-edited script."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest


WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/claude.yml"
SOURCE = textwrap.dedent(WORKFLOW.read_text().split("# HOSS_SAFE_DIAGNOSTIC_BEGIN\n", 1)[1].split("# HOSS_SAFE_DIAGNOSTIC_END", 1)[0])
NS = {"__name__": "diagnostic_test"}
exec(compile(SOURCE, "inline-diagnostic", "exec"), NS)


class SafeDiagnostic(unittest.TestCase):
    def test_known_sdk_failure_categories(self):
        for text, category in (
            ("OAuth token has expired", "authentication"),
            ("You've hit your limit", "quota_or_rate_limit"),
            ("Prompt is too long", "context_limit"),
            ("permission denied", "permission"),
            ("service unavailable", "service_or_network"),
            ("unrecognized failure", "unknown"),
        ):
            with self.subTest(category=category):
                self.assertEqual(NS["classify"]([{"type": "result", "is_error": True, "result": text}]), category)
                self.assertEqual(NS["classify"]([{"type": "result", "is_error": True, "errors": [text]}]), category)
        self.assertEqual(NS["classify"]([{"type": "assistant", "error": "rate_limit"}]), "quota_or_rate_limit")

    def test_ordinary_conversation_is_not_treated_as_an_sdk_error(self):
        messages = [{"type": "user", "content": "invalid api key"},
                    {"type": "assistant", "message": {"content": "rate limit"}},
                    {"type": "result", "is_error": False, "result": "token expired"}]
        self.assertEqual(NS["classify"](messages), "unknown")

    def test_missing_malformed_deep_and_oversized_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "claude-execution-output.json"
            self.assertEqual(NS["read_category"](path), "missing_output")
            for raw in (b"not json", b"\xff", b"[" * 5000, b"{}"):
                path.write_bytes(raw)
                self.assertEqual(NS["read_category"](path), "invalid_output")
            path.write_bytes(b"x" * (NS["MAX_BYTES"] + 1))
            self.assertEqual(NS["read_category"](path), "oversized_output")

    def test_executable_emits_only_a_literal_category(self):
        sensitive = "SENSITIVE_CANARY_12345\n::error::injected workflow command\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "claude-execution-output.json"
            for text, category in ((sensitive + "token expired", "authentication"), (sensitive, "unknown")):
                path.write_text(json.dumps([{"type": "result", "is_error": True, "result": text}]))
                import os
                result = subprocess.run([sys.executable, "-c", SOURCE], env=dict(os.environ, RUNNER_TEMP=directory),
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, f"Claude failure category: {category}\n")
                self.assertEqual(result.stderr, "")

    def test_isolated_interpreter_ignores_checkout_modules(self):
        import os
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "json.py").write_text("raise RuntimeError('checkout module must not load')\n")
            (root / "sitecustomize.py").write_text("raise RuntimeError('site hook must not load')\n")
            (root / "claude-execution-output.json").write_text("[]")
            result = subprocess.run([sys.executable, "-I", "-c", SOURCE], cwd=root,
                                    env=dict(os.environ, RUNNER_TEMP=directory, PYTHONPATH=directory),
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "Claude failure category: unknown\n")
            self.assertEqual(result.stderr, "")
        workflow = WORKFLOW.read_text()
        self.assertIn("shell: /bin/bash --noprofile --norc -p {0}", workflow)
        self.assertIn('/usr/bin/env -i RUNNER_TEMP="$RUNNER_TEMP" /usr/bin/python3 -I -', workflow)

    def test_classifier_never_prints_sdk_content(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(NS["classify"]([{"type": "result", "is_error": True, "errors": [{"unexpected": "SENSITIVE"}]}]), "unknown")
        self.assertEqual(output.getvalue(), "")

    def test_shell_launch_has_defensive_step_environment(self):
        # Configuration check only: no native loader payload is built or run.
        step = WORKFLOW.read_text().split("- name: Classify Claude failure", 1)[1]
        launch, body = step.split("        run: |", 1)
        self.assertIn("        env:\n", launch)
        for variable in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH", "BASH_ENV", "ENV"):
            self.assertIn(f"          {variable}: ''\n", launch)
        self.assertIn("          RUNNER_TEMP: ${{ runner.temp }}\n", launch)
        self.assertIn("          PATH: /usr/bin:/bin\n", launch)
        self.assertIn("          LC_ALL: C\n", launch)
        self.assertIn("shell: /bin/bash --noprofile --norc -p {0}", launch)
        self.assertIn('/usr/bin/env -i RUNNER_TEMP="$RUNNER_TEMP" /usr/bin/python3 -I -', body)


if __name__ == "__main__":
    unittest.main()
