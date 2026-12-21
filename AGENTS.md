# AGENTS.md — delivery rules for AI agents (Claude implements, Codex reviews)

Full process: [docs/process/delivery-control.md](docs/process/delivery-control.md). Keep this file short.

1. **One issue, one PR, bounded scope.** Link the owning issue (`Refs #N`; do not use `Fixes` on story/parent issues). Do not touch files owned by another in-flight issue.
2. **Evidence, not assertion.** PR body must map every acceptance criterion to evidence (command + result, link, or file), name the exact tested commit SHA and tool versions, list limitations and rollback. Research claims need source citations (URL + access date).
3. **Never self-approve or fake review.** Implementer must not merge, close the issue, or claim "Codex approved". Codex reviews are `COMMENTED` reviews or a 👍 reaction, never `APPROVED`.
4. **Request review of the current head.** After every push, make sure `@codex review` was requested for the new head SHA; address actionable findings (fix, or reply with justification) and resolve threads.
5. **Done = accepted evidence + merged PR.** An agent "success" message is not completion.
6. **No secrets.** No API keys/OAuth tokens in Git; no new OpenAI API dependency (use the installed Codex GitHub integration).
7. **Protect legacy.** Do not alter or delete historical releases, tags, or legacy behavior. Workflow files in `.github/workflows/` and branch protection are changed by the lead only.
8. Before pushing: `make review-kit` where applicable, `shellcheck` on shell, `bash tests/ci/test-codex-review-gate.sh` if the gate changed.
