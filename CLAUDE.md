# CLAUDE.md

Follow [AGENTS.md](AGENTS.md) and [docs/process/delivery-control.md](docs/process/delivery-control.md).

Claude-specific:
- Work on the branch the workflow gives you; open a focused PR against `main`; comment `@codex review` on it (the PR body should include the exact head SHA tested).
- You cannot modify `.github/workflows/**` or branch protection (GitHub App limits). Put proposed workflow changes under `docs/process/proposed-workflows/` and say so in the PR.
- Do not merge, approve, or close issues. Report blockers explicitly in the issue/PR comment.
- Local checks: `make review-kit`, `shellcheck`, `bash tests/ci/test-codex-review-gate.sh`.
