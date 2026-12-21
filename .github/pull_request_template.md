## Summary
-

## Owning issue / scope
- Owning issue: Refs #<n>
- In scope:
- Out of scope / files owned by other issues:

## Acceptance → evidence
| Acceptance criterion | Evidence (command + result / link / file) |
| --- | --- |
|  |  |

## Tested version
- Exact tested commit SHA: `<full sha>`
- Tool versions (hhfab, shellcheck, etc.):

## Commands run and results
```
<command> → <result>
```

## Cloud test-runner cleanup evidence (N/A if no cloud resources were used)
- [ ] Every VM created with explicit `--max-run-duration=8h --instance-termination-action=STOP`; scheduling verified (command + result):
- [ ] VM stopped when active work ended (time):
- [ ] VM, disks and task-created temporary network/firewall/IP resources deleted (list + verification command/result):
- [ ] No standby resources retained; timer used only as a safety net

## Limitations / known gaps
-

## Rollback
-

## Sources (required for research/docs claims)
- <URL> (accessed YYYY-MM-DD)

## Review & acceptance (informational checklist; one shared account, no new mandatory gates; do not tick on behalf of Codex)
- [ ] `@codex review` requested in a standalone comment for the current head SHA
- [ ] Actual Codex bot response tied to the current head (a reaction alone is not enough) — link:
- [ ] Actionable findings fixed or answered, threads resolved
- [ ] Required checks green on the current head (lead performs CI/evidence acceptance and merge; no second-account approval needed)

## Checklist
- [ ] I ran strict locally (or confirmed the strict job ran in CI) for hhfab-sensitive paths and reviewed `.artifacts/review-kit/summary.json`.

### Review Kit (PR #13 pattern)
Please follow **REVIEW_KIT_PR13.md** before requesting merge:

- [ ] Lint/type/tests green
- [ ] ONF alignment quick-probes completed
- [ ] Goldens + `hhfab validate` smoke present (or tracked as follow-ups)
- [ ] I ran `make review-kit` locally and it passed
- [ ] I attached hhfab logs if any validations failed
