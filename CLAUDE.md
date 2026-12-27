# CLAUDE.md

Follow [AGENTS.md](AGENTS.md) and [docs/process/delivery-control.md](docs/process/delivery-control.md).

Claude-specific:
- Start from the lead's current checkpoint on the owning story ([delivery-control §4.1](docs/process/delivery-control.md)); do not reconstruct state from a long PR thread or replay an unchanged attempt.
- Work on the dedicated branch the workflow gives you; open/update a focused PR against `main` linked to the owning issue (epic #78).
- After pushing, comment `@codex review` as a standalone PR comment; the PR body includes the exact head SHA tested.
- One shared account: no second-account approvals, no `APPROVED` state, no new mandatory GitHub gates. Lead does CI/evidence acceptance and merge; do not merge, approve, or close issues. Done only after merge.
- You cannot modify `.github/workflows/**`, branch protection or tool permissions. Put proposed workflow changes under `docs/process/proposed-workflows/` (uninstalled prototypes) and say so in the PR. If an edit is denied, stop and report the exact denial; do not route around it.
- Preserve legacy releases; no release/cloud/course-image/production changes.
- Cloud test runners (AGENTS.md rule 11): create only just before needed; every VM creation uses `--max-run-duration=8h --instance-termination-action=STOP` with scheduling verified; stop as soon as active work ends; delete VM/disks and task-created temporary network/firewall/IP resources when no longer needed. The timer is only a safety net. No standby resources. Never create cloud resources from Actions or request cloud credentials.
- Local checks: `make review-kit`, `shellcheck`.
