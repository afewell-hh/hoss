# Delivery control (Claude implements, Codex reviews)

Owner: issue #89 (parent epic #78, one-node Flatcar/k3s). Applies to stories #79–#87. Short rules live in [AGENTS.md](../../AGENTS.md). Legacy releases and tags are preserved; this process changes none of them.

## 0. Operating model (one shared account)

- There is **one shared GitHub account**. No second-account approvals, no `APPROVED` review state, no CODEOWNER approval, no approval counts.
- **No new mandatory GitHub gates.** No required Codex status, no required reviews, no branch-protection changes are needed or proposed.
- Oversight = actual Codex review of the current head + findings resolved + existing required CI + lead CI/evidence acceptance + merge before Done.
- Everything under `docs/process/proposed-workflows/`, `scripts/ci/codex-review-gate.sh` and `tests/ci/test-codex-review-gate.sh` is an **uninstalled, non-authoritative prototype**. It is not part of the process, is not required by anything, and may be removed in a later change. The helper script now implements the §3 definition (reactions and request markers removed); it is still informational only.

## 1. Findings from inspecting the current integrations (2026-12-21)

| Item | Observed | Source |
| --- | --- | --- |
| Codex integration | Installed. `chatgpt-codex-connector[bot]` reviews as `COMMENTED`, never `APPROVED`. Triggers: PR open, draft→ready, `@codex review` comment. It posts a "Codex Review Summary" comment and a review/receipt tied to a commit. | PR #75, #90, #92 |
| Codex on new pushes | Not documented as automatic: request `@codex review` per new head SHA. | same |
| Claude workflow | `Claude Code` (`claude.yml`) is `active`; triggered by `@claude`. | `gh api repos/.../actions/workflows` |
| review-kit workflow (193808640) | Was `disabled_inactivity` (GitHub auto-disables after 60 days of repo inactivity). **Lead has since re-enabled it** and dispatched it on the three research branches. Emitted check names on representative docs and implementation PRs are still to be validated (§1.2). | lead comment on #92 |
| Live `main` protection (read by lead with admin credentials) | Required contexts are exactly `review-kit (strict)`, `actionlint`, `smoke-local`. `required_pull_request_reviews` is null. | lead comment on #92 |
| `protection.json` in Git | An **unapplied sample**; it lists `review-kit (best-effort)`, which is **not** a live required context. It is not authoritative. | `protection.json` |

### 1.1 Check names

| Live required context | Emitted by | Note |
| --- | --- | --- |
| `actionlint` | job `actionlint` in `actionlint.yml` | matches |
| `review-kit (strict)` | job `review_kit_strict` (`name: review-kit (strict)`) in `review-kit.yml` | matches |
| `smoke-local` | job `smoke-local` in `review-kit.yml` | matches. **Do not rename it** to match the unapplied `protection.json` sample. |

`review-kit (best-effort)` is not a live required context; nothing should be changed to produce it. No protection edits are authorized.

### 1.2 review-kit repair (existing workflow, no check skipped)

While the workflow was disabled, sprint PRs received no `review-kit (strict)` / `smoke-local` checks. Repair:
1. Re-enable the existing workflow (**done by the lead**; `gh workflow enable review-kit.yml`, id 193808640).
2. Validate that the exact names `review-kit (strict)` and `smoke-local` appear on one representative docs-only PR and one implementation PR: `gh api repos/afewell-hh/hoss/commits/<sha>/check-runs --jq '.check_runs[].name'`. **Not yet run by this PR; unrun integration test.**
3. Diagnose any failure before accepting a PR. Never skip a required check silently.
4. Recurrence: GitHub re-disables workflows after 60 days without repository activity; periodic commits or a lead-owned keep-alive prevent this. Workflow edits and installation are a **capability blocker for the Claude App** (it cannot write `.github/workflows/`); the lead/owner must install any workflow change.

## 2. Codex review request

The installed integration covers *opened* and *ready_for_review*. After every push (new head SHA) the implementer posts a **standalone** `@codex review` comment. [`proposed-workflows/codex-review-request.yml`](proposed-workflows/codex-review-request.yml) is an **uninstalled prototype** showing how this could be automated and deduplicated per head SHA; the lead/owner would have to install it. It is not required.

## 3. Recognizing a completed Codex review (evidence, not a gate)

For the **current head SHA**, a completed review is an *actual `chatgpt-codex-connector[bot]` response tied to that head*:
- a Codex review whose commit is the head SHA, or
- a Codex "Codex Review Summary" comment/receipt showing status Completed for that commit (e.g. PR #90 for `f70e05c`, comment 7899204621).

Not sufficient on their own:
- A reaction (👀 or 👍) alone; it does not establish a completed review.
- A summary that still says running, or one for an older head SHA.
- A human-authored comment containing marker text.

Then: actionable findings are fixed (new push → new head → new `@codex review`) or answered with justification, and threads are resolved. The lead verifies this evidence and the required CI before merging. Nothing is enforced by GitHub, and nobody clicks Approve.

The retained prototype `scripts/ci/codex-review-gate.sh` (uninstalled, non-authoritative, informational) follows this definition when read or run:
- Evidence must be authored by exactly `chatgpt-codex-connector[bot]` and tied to the head (a full or ≥7-hex abbreviated SHA prefix). Recognized: a "Codex Review: … **Reviewed commit:** `<sha>`" comment (Security Review comments are not code-review completion), a summary table whose Code Review row is Completed with commit `<sha>`, or a bot review with `commit_id` = head whose state is not `DISMISSED`/`PENDING`.
- Reactions are ignored entirely, as are human comments (including any marker text), running summaries, other-head receipts and dismissed reviews. No private request marker is needed: a plain standalone `@codex review` is the request.
- Review threads are fetched with cursor pagination; if pagination is incomplete or malformed it fails closed (`INCOMPLETE`). Unresolved Codex threads fail it.
- Its exit status is a convenience for the lead, never an acceptance decision. The hidden `codex-review-state:v1` / `codex-review-receipt:v1` formats seen on PR #90 are not parsed because their exact schema was not verified here; only the visible formats above (observed on PR #92) are.

The prototype fork-event workflow (`proposed-workflows/codex-review-gate.yml`) is a non-executable illustration. It only uses triggers that run in the base repository context with a write-capable token (`pull_request_target`, `issue_comment`, `workflow_dispatch`), checks the script out from the default branch, and never checks out or executes PR code. `pull_request_review`/`pull_request_review_comment` triggers were removed because fork PRs get a read-only token for them.

### Applying GitHub settings
None. This PR requests no branch-protection, ruleset, secret or workflow changes. Codex per-repo settings live in ChatGPT Codex settings and are unchanged.

## 4. Supervisor lifecycle

`Ready → Dispatched → In progress → In review → (Changes requested | Blocked) → Ready to merge → Done`

| State | Enter when | Evidence required to leave |
| --- | --- | --- |
| Ready | Prerequisites accepted (research #79–#81 before #82–#87) | Lead dispatches `@claude` using the ticket template in AGENTS.md |
| Dispatched | `@claude` comment posted | Claude run started / dedicated branch exists |
| In progress | Branch has commits | Linked PR opened using the template, `@codex review` requested |
| In review | PR open, head SHA recorded | Actual Codex response for **that head** (§3) + checks |
| Changes requested | Actionable Codex/lead finding | New push addresses it → back to In review (new head SHA) |
| Blocked | Missing permission/integration/prereq | Blocker stated in issue; owner named; no workaround of a denial |
| Ready to merge | Codex current-head evidence, findings resolved, required CI green, lead accepts evidence | Lead merges |
| Done | **PR merged** and accepted evidence linked in the issue | — |

"Done" is never an agent success message; merge comes before Done. Tracking record per story: `state | PR # | head SHA | checks | Codex status (pending/completed on head/old head) | open findings | blocker`. Any push resets Codex status to pending.

### 4.1 Current checkpoint on the owning story

Keep one lead-maintained checkpoint at the top of the owning story (or a single linked comment) so a fresh agent can find the current proof, the unresolved condition and the next authorized decision without replaying a long PR thread. It reuses the tracking record above and links existing PR evidence; it is not a second report or a new gate. Update it when the decision changes, not on every run. The epic only lists dependencies and links to the story. A bot reply, extra tests or a new head alone does not advance acceptance.

Fields: operator result; last accepted proof and its limit; current revision and unresolved blocker; one owner and one bounded next decision with a falsifier; attempts left and stop rule.

- **Each next assignment names what changes the acceptance decision.** After two attempts that do not advance the same condition, the lead checks a different explanation with a separate reader before more of the same. No unchanged replays. Offer a smaller independently useful slice or a specific escalation. There is no automatic permission to retry; time estimates prompt a check, never override a deadline, hard cap or hold.
- **Roles (no mandatory extra agents or forms):** lead (owns the checkpoint, accepts evidence, merges); writer (implements the bounded change); independent reader (checks the checkpoint against the story and PR from scratch); evidence verifier (confirms actual current-head CODE and SECURITY receipts, findings, ordinary checks and runtime evidence separately). Evidence for a changed condition stays separate from earlier accepted evidence; accepted milestones and holds are preserved.

**Historical example · 27 Dec 2026 UTC · no assignment.** [#82](https://github.com/afewell-hh/hoss/issues/82#issuecomment-7930132096) established installer acceptance only. In the [#83 private experiment at 2117cff](https://github.com/afewell-hh/hoss/issues/78#issuecomment-8113966404), two sequential SSH clients succeeded with one collector change. Both workers exited 255. That result proves neither clean release on the original collector nor operator access on an installed offline appliance after reboot. The HOSS lead checks the live #98 revision, CI, findings and prior decisions before any separate decision. Would the result hold without changing collectors? If the evidence depends on that change, leave the question open and examine another explanation or escalate. Zero retries are granted here. All holds remain, including #84 shared integration pending accepted #83 offline and two-instance evidence and merge.

## 5. Ticket / dispatch template

Every new ticket or `@claude` dispatch includes: epic (#78) and dependencies; bounded deliverable and owned files; appropriate commands and acceptance evidence; Claude dedicated branch and linked PR; current-head Codex review; fixes; lead CI/evidence acceptance; merge before Done; cloud test-runner creation flags, scheduling verification and cleanup evidence when cloud runners are used (§5.1); and the single-account constraint (§0) with the one-node Flatcar/k3s and legacy-preservation context. The same list is in [AGENTS.md](../../AGENTS.md).

### 5.1 Disposable GCP test-runner lifecycle (owner rule)

Applies to any story that uses a disposable GCP VM as a test runner. This is a process rule, not a GitHub gate.
1. **Just in time.** Create a runner only just before it is needed. Keep no standby resources speculatively.
2. **Explicit limits on EVERY VM creation:** `--max-run-duration=8h --instance-termination-action=STOP`. After creation, verify the scheduling (e.g. `gcloud compute instances describe <vm> --format='value(scheduling.maxRunDuration,scheduling.instanceTerminationAction)'`) and record the result.
3. **Stop proactively** as soon as active work ends.
4. **Delete** the VM, its disks, and task-created temporary network, firewall and IP resources when the task no longer needs them. Verify deletion (e.g. `gcloud compute instances list`, `disks list`, `firewall-rules list`, `networks list`, `addresses list` filtered to the task) and record it.
5. The 8h timer is only a safety net, not the normal cleanup mechanism.
6. Cloud resources are not created from GitHub Actions, and Actions/agents never receive cloud credentials; lead/owner or a human-run session performs cloud steps. Do not delete resources you did not create for the task.
7. **Cleanup evidence** goes in the PR (template section "Cloud test-runner cleanup evidence") and the issue; the lead checks it during evidence acceptance before merge.

## 6. Validation status
See the PR description. The helper's offline fixture suite (`./tests/ci/test-codex-review-gate.sh`, 25 cases) and `shellcheck` on the helper and test passed locally; the commit is recorded in the PR comment. Live-API mode (`gh api` REST/GraphQL pagination loop) was **not** exercised. Unrun: review-kit emitted-name validation on representative PRs (§1.2), live installation of any workflow, and any cloud resource command in §5.1 (documentation only; none executed).
