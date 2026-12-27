# AGENTS.md — delivery rules for AI agents (Claude implements, Codex reviews)

Full process: [docs/process/delivery-control.md](docs/process/delivery-control.md). Keep this file short.

Context: work is tracked under epic #78 (one-node Flatcar/k3s). Legacy releases, tags and behavior are preserved; nothing here changes them.

1. **One issue, one PR, bounded scope.** Link the owning issue (`Refs #N`; do not use `Fixes` on story/parent issues). Do not touch files owned by another in-flight issue.
2. **Evidence, not assertion.** PR body maps every acceptance criterion to evidence (command + result, link, or file), names the exact tested commit SHA and tool versions, lists limitations and rollback. Research claims need source citations (URL + access date).
3. **One shared GitHub account.** There is no second account, no `APPROVED` review state, no CODEOWNER approval and no approval counts. **No new mandatory GitHub gates** (required reviews, required Codex status) are needed or proposed. Oversight is the lead's evidence acceptance plus the existing required checks.
4. **Actual Codex review of the current head.** Dedicated Claude branch, linked PR. After every push, request `@codex review` in a standalone PR comment. Only an actual `chatgpt-codex-connector[bot]` response tied to the current head SHA counts (a completed review/summary, or a no-findings result). A reaction alone does not establish a completed review. Fix actionable findings (or reply with justification) and resolve threads.
5. **Implementer does not merge or close.** Never claim "Codex approved". Lead performs CI/evidence acceptance and merge.
6. **Done = accepted evidence + merged PR.** An agent "success" message is not completion. Merge before Done.
7. **No secrets.** No API keys/OAuth tokens in Git; no new OpenAI API dependency (use the installed Codex GitHub integration).
8. **Protect legacy and scope.** Do not alter or delete historical releases or tags. No release, cloud, course-image or production changes. `.github/workflows/**`, branch protection and tool permissions are changed by the lead/owner only; do not work around denials, report them.
9. **Prototypes are non-authoritative.** Files under `docs/process/proposed-workflows/` and the `codex-review-gate` helper script/test are uninstalled prototypes, not process requirements.
10. Before pushing: `make review-kit` where applicable and `shellcheck` on shell you changed.
11. **Disposable GCP test-runner lifecycle (owner rule, #89).** Create a runner only just before it is needed, never speculatively; keep no standby resources. EVERY VM creation passes explicit `--max-run-duration=8h --instance-termination-action=STOP` and the scheduling is verified after creation (e.g. `gcloud compute instances describe` shows the max run duration and termination action). Proactively STOP the VM as soon as active work ends. DELETE the VM, its disks and any task-created temporary network, firewall rule and IP resources once the task no longer needs them. The 8h timer is only a safety net, never the normal cleanup. Cloud resources are created only by the lead/owner or a human-run session, never from GitHub Actions, and Actions/agents never receive cloud credentials. Record cleanup evidence (see ticket template).

12. **Current checkpoint.** Find the current proof, unresolved condition and next authorized decision in the lead-maintained checkpoint on the owning story ([delivery-control §4.1](docs/process/delivery-control.md)). Each assignment names what changes the acceptance decision; no unchanged replays; a new head, bot reply or extra tests alone do not advance acceptance.

## Ticket / dispatch template (every new ticket or `@claude` dispatch must include)
- Epic (#78) and dependencies
- Bounded deliverable and owned files
- Appropriate commands and acceptance evidence
- Claude dedicated branch and linked PR
- Current-head Codex review (standalone `@codex review` comment after each push)
- Fixes for actionable findings
- Lead CI/evidence acceptance; merge before Done
- If cloud test runners are used: creation flags, scheduling verification, stop time, and delete evidence for VM/disks/temporary network/firewall/IP (rule 11)
- Single-account constraint (rule 3) and one-node Flatcar/k3s / legacy-preservation context
