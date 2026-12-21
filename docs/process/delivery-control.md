# Delivery control (Claude implements, Codex reviews)

Owner: issue #89 (parent #78). Applies to stories #79–#87. Short rules live in [AGENTS.md](../../AGENTS.md).

## 1. Findings from inspecting the current integrations (2026-12-21)

| Item | Observed | Source |
| --- | --- | --- |
| Codex integration | Installed. `chatgpt-codex-connector[bot]` reviewed PR #75 (state `COMMENTED`, never `APPROVED`). Its own text: reviews trigger on **PR open, draft→ready, and `@codex review` comment**; "if Codex has suggestions it will comment; otherwise it will react with 👍". | `gh pr view 75 --json reviews` |
| Codex on new pushes | **Not documented as automatic.** `synchronize` therefore needs an explicit `@codex review` per new head SHA (proposed workflow below). | same |
| Claude workflow | `Claude Code` (`claude.yml`) is `active`; triggered by `@claude`. | `gh api repos/.../actions/workflows` |
| review-kit workflow | State `disabled_inactivity` (also `digest-drift-watcher`, `tag-drift-watcher`, `Nightly GA Validation`). | same |
| `protection.json` (in Git, may differ from live) | required contexts: `review-kit (best-effort)`, `review-kit (strict)`, `actionlint`; no required reviews. | `protection.json` |
| Live branch protection | **Not readable** with the workflow token (`403 Resource not accessible by integration`). Lead must confirm live values. | `gh api .../branches/main/protection` |

### Check-name matching (diagnosed from workflow YAML)

| Required context | Emitted by | Status |
| --- | --- | --- |
| `actionlint` | job `actionlint` in `actionlint.yml` | matches |
| `review-kit (strict)` | job `review_kit_strict` with `name: review-kit (strict)` | matches |
| `review-kit (best-effort)` | **nothing.** Job `smoke-local` has no `name:`, so it emits `smoke-local`. | **mismatch** — a required context that never reports blocks every PR |

Recommendation: do **not** rename blindly. Either (a) drop `review-kit (best-effort)` from required contexts (it is `continue-on-error`/informational per `docs/runbooks/review-kit.md`, so this does not weaken a real gate), or (b) add `name: review-kit (best-effort)` to `smoke-local` so the existing context becomes real. Option (b) keeps protection unchanged and is preferred; it is a one-line workflow change for the lead (the Claude App cannot edit workflow files).

### Why review-kit is `disabled_inactivity`
GitHub auto-disables workflows (notably those with `schedule:` triggers) after 60 days without repository activity. While disabled, `pull_request` runs of that workflow do not start, so required contexts stay "Expected" forever. The workflow YAML is valid; no code fix is needed. **Re-enable** (needs `actions: write`, not available to the Claude token):
```bash
gh workflow enable review-kit.yml   # likewise digest-drift-watcher.yml, tag-drift-watcher.yml, nightly-ga-validation.yml if wanted
```
Then verify by a PR and confirm both emitted names (`gh api repos/afewell-hh/hoss/commits/<sha>/check-runs --jq '.check_runs[].name'`). To avoid recurrence, repository activity (any commit) within 60 days keeps schedules alive.

## 2. Codex review request (automatic, deduplicated)

Preferred: the installed integration (no API key, no OpenAI dependency). It covers *opened* and *ready_for_review*. For *reopened* and *synchronize* a minimal workflow posts `@codex review` once per head SHA:
[`proposed-workflows/codex-review-request.yml`](proposed-workflows/codex-review-request.yml).
- Dedupe: comment contains `<!-- codex-review-request:sha=<head> -->`; skipped if already present.
- Permissions: `contents: read`, `pull-requests: write`. Actions pinned by SHA. No PR code is checked out or executed.
- Not installed by this PR (App cannot write `.github/workflows/`); lead installs. Until then, the implementer comments `@codex review` after each push.
- **A posted request is not proof.** Proof is a `chatgpt-codex-connector[bot]` review/comment or 👍 reaction after the request (see §3).

## 3. Merge gates and recognizing a no-findings Codex result

A PR may merge only when all hold for the **current head SHA**:
1. Required checks pass (`actionlint`, `review-kit (strict)`, plus `review-kit (best-effort)` per §1 resolution).
2. **Codex completed review of the current head**: either
   - a review by `chatgpt-codex-connector[bot]` whose `commit_id` == head SHA (state is `COMMENTED`), or
   - **no-findings:** a `+1` reaction by `chatgpt-codex-connector[bot]` on the PR created **after** the `@codex review` marker comment for that head SHA. (Codex reacts 👍 instead of reviewing when it has nothing to say. A human 👍, or one from before the request, does not count.)
3. **Zero unresolved Codex review threads.** Actionable findings are fixed (new push → new head → new review) or answered with justification, then resolved.
4. No human or agent substitutes approval: the gate never treats a Codex `COMMENTED` review as `APPROVED`, and nobody should click Approve on its behalf.

Implemented by [`scripts/ci/codex-review-gate.sh`](../../scripts/ci/codex-review-gate.sh) (read-only, fixture-tested by `tests/ci/test-codex-review-gate.sh`) and published as commit status `codex-review-gate` by [`proposed-workflows/codex-review-gate.yml`](proposed-workflows/codex-review-gate.yml). The status is posted on the PR head SHA because `issue_comment`/`pull_request_target` runs attach checks to the base SHA. New push ⇒ new head ⇒ gate resets to pending.

Known limitation: the 👍 recognition is inferred from Codex's documented behavior; if Codex changes it, only the script needs updating. Reaction events don't trigger workflows, so a gate run after a 👍 happens on the next comment/review event or manual re-run (`gh workflow run`/re-run). Adding a `schedule`/`workflow_dispatch` poller is an option if this proves annoying.

### Proposed branch-protection change (for the lead to apply — not applied here)
Sequence, so nothing is ever weakened or deadlocked:
1. `gh workflow enable review-kit.yml`; confirm emitted names on a test PR.
2. Resolve the `review-kit (best-effort)` mismatch (prefer adding `name:` to `smoke-local`).
3. Install both proposed workflows; verify `codex-review-gate` posts a status on a real PR with a real Codex response.
4. Then add `codex-review-gate` to required contexts, keeping existing ones:
```json
"required_status_checks": { "strict": true,
  "contexts": ["review-kit (best-effort)", "review-kit (strict)", "actionlint", "codex-review-gate"] }
```
5. Also set (UI/API, not in Git): require conversation resolution before merge; keep "Do not allow bypassing" for admins as policy permits. Required approving human reviews are optional: Codex cannot approve, so requiring one approval means the lead's approval.
`protection.json` should be updated in a lead-owned PR to match once applied.

### External settings that cannot be configured in Git
- Codex GitHub integration and its per-repo "Code review" / automatic review toggles: ChatGPT Codex settings (`chatgpt.com/codex/settings`). Confirm automatic reviews are on for `afewell-hh/hoss`.
- Branch protection / rulesets, required conversation resolution (repo settings).
- Re-enabling disabled workflows (needs `actions: write` or UI).
- `CLAUDE_CODE_OAUTH_TOKEN` secret (already exists; nothing new needed). No new secrets are introduced.

## 4. Supervisor lifecycle

`Ready → Dispatched → In progress → In review → (Changes requested | Blocked) → Ready to merge → Done`

| State | Enter when | Evidence required to leave |
| --- | --- | --- |
| Ready | Prerequisites accepted (research #79–#81 before #82–#87) | Lead dispatches `@claude` with scope, owned files, acceptance |
| Dispatched | `@claude` comment posted | Claude run started / branch exists |
| In progress | Branch has commits | PR opened using template, `@codex review` requested |
| In review | PR open, head SHA recorded | Codex result for **that head** + checks |
| Changes requested | Actionable Codex/human finding | New push addresses it → back to In review (new head SHA) |
| Blocked | Missing permission/integration/prereq | Blocker stated in issue; owner named |
| Ready to merge | All §3 gates pass on current head | Lead merges |
| Done | **PR merged** and accepted evidence linked in the issue | — |

"Done" is never an agent success message. Supervisor tracking record per story (issue comment or project note): `state | PR # | head SHA | checks | Codex status (pending/reviewed/no-findings) | open findings | blocker`. Any push resets Codex status to pending.

## 5. Demonstration / validation status
See the PR description: gate unit tests, shellcheck, and the live Codex response on this PR (or an explicit statement if not yet observed).
