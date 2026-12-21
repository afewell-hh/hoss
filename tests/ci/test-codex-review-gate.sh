#!/usr/bin/env bash
# shellcheck disable=SC2016  # literal backticks/markdown in fixtures
# Fixture tests for scripts/ci/codex-review-gate.sh (non-authoritative, uninstalled prototype).
# Fixtures mirror real bot comment formats observed on PR #92 (summary table, "Reviewed commit").
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
gate="$root/scripts/ci/codex-review-gate.sh"
B='chatgpt-codex-connector[bot]'
H=481dfce95e49e1325e6ea8c74e4f48433c3dbd4b
OLD=6a7178e645aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fails=0

# Build a JSON comment: author, body
cm() { jq -cn --arg u "$1" --arg b "$2" '{user:{login:$u},body:$b}'; }
rv() { jq -cn --arg u "$1" --arg c "$2" --arg s "$3" '{user:{login:$u},commit_id:$c,state:$s}'; }

RECEIPT_HEAD=$(printf 'Codex Review: Didn'"'"'t find any major issues. Keep them coming!\n\n**Reviewed commit:** `481dfce95e`\n')
RECEIPT_OLD=$(printf 'Codex Review: Didn'"'"'t find any major issues.\n\n**Reviewed commit:** `6a7178e645`\n')
SEC_HEAD=$(printf '### Codex Security Review\n\nSecurity review completed.\n\n**Reviewed commit:** `481dfce95e`\n')
SUM_DONE=$(printf '|  Review |  Status |  Commit |  Review trigger |\n|  📝 **Code Review** |  ✅ **Completed** 2026-12-21T03:05:46Z |  `481dfce` |  Manual request |\n')
SUM_RUN=$(printf '|  Review |  Status |  Commit |  Review trigger |\n|  📝 **Code Review** |  ⏳ **Running** |  `481dfce` |  Manual request |\n')
SUM_OLD=$(printf '|  Review |  Status |  Commit |  Review trigger |\n|  📝 **Code Review** |  ✅ **Completed** 2026-12-21T02:49:54Z |  `6a7178e` |  Manual request |\n')

run() { # name want-exit reviews comments threads
  local dir="$tmp/$1"; mkdir -p "$dir"
  echo "$H" > "$dir/head.txt"
  echo "$3" > "$dir/reviews.json"; echo "$4" > "$dir/comments.json"; echo "$5" > "$dir/threads.json"
  set +e; out=$(CODEX_GATE_FIXTURE_DIR="$dir" "$gate" 2>&1); rc=$?; set -e
  if [[ $rc -eq $2 ]]; then echo "ok   $1"; else echo "FAIL $1 (rc=$rc want $2)"; echo "$out"; fails=$((fails+1)); fi
}
T_OK='[]'
T_UNRES='[{"author":"chatgpt-codex-connector","isResolved":false}]'
T_RES='[{"author":"chatgpt-codex-connector","isResolved":true}]'

# --- completion evidence (comments) ---
run receipt-current-head      0 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" "$T_OK"
run summary-completed-head    0 '[]' "[$(cm "$B" "$SUM_DONE")]" "$T_OK"
run receipt-old-head          1 '[]' "[$(cm "$B" "$RECEIPT_OLD")]" "$T_OK"
run summary-old-head          1 '[]' "[$(cm "$B" "$SUM_OLD")]" "$T_OK"
run summary-running           1 '[]' "[$(cm "$B" "$SUM_RUN")]" "$T_OK"
run security-only-not-code    1 '[]' "[$(cm "$B" "$SEC_HEAD")]" "$T_OK"
run no-signal                 1 '[]' '[]' "$T_OK"
# arbitrary bot text (no review evidence) never counts, even if it mentions the head sha
run ordinary-bot-comment      1 '[]' "[$(cm "$B" 'Thanks for the ping! Working on it.')]" "$T_OK"
run ordinary-bot-mentions-sha 1 '[]' "[$(cm "$B" 'Looking at commit `481dfce95e` now.')]" "$T_OK"
run bot-comment-null-body     1 '[]' '[{"user":{"login":"chatgpt-codex-connector[bot]"},"body":null}]' "$T_OK"
# --- forged authors: identical text from a human or look-alike bot never counts ---
run forged-human-receipt      1 '[]' "[$(cm afewell-hh "$RECEIPT_HEAD")]" "$T_OK"
run forged-human-summary      1 '[]' "[$(cm afewell-hh "$SUM_DONE")]" "$T_OK"
run forged-lookalike-bot      1 '[]' "[$(cm 'chatgpt-codex-connector-fake[bot]' "$RECEIPT_HEAD")]" "$T_OK"
run forged-private-marker     1 '[]' "[$(cm afewell-hh '<!-- codex-review-request:sha='"$H"' -->')]" "$T_OK"
# --- reactions are not evidence at all (fixtures no longer even supply them) ---
run reaction-only-no-evidence 1 '[]' '[]' "$T_OK"
# --- formal reviews ---
run review-current-head       0 "[$(rv "$B" "$H" COMMENTED)]" '[]' "$T_OK"
run review-old-head           1 "[$(rv "$B" "$OLD" COMMENTED)]" '[]' "$T_OK"
run review-dismissed          1 "[$(rv "$B" "$H" DISMISSED)]" '[]' "$T_OK"
run review-pending            1 "[$(rv "$B" "$H" PENDING)]" '[]' "$T_OK"
run review-by-human           1 "[$(rv afewell-hh "$H" COMMENTED)]" '[]' "$T_OK"
run human-approval-only       1 "[$(rv afewell-hh "$H" APPROVED)]" '[]' "$T_OK"
# --- thread resolution ---
run completed-but-unresolved  1 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" "$T_UNRES"
run completed-resolved        0 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" "$T_RES"
run unresolved-human-thread   0 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" '[{"author":"afewell-hh","isResolved":false}]'
# --- pagination: incomplete fetch fails closed even with a completed receipt ---
run threads-incomplete        1 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" '{"complete":false,"nodes":[]}'
run threads-incomplete-unres  1 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" '{"complete":false,"nodes":[{"author":"chatgpt-codex-connector","isResolved":true}]}'
run threads-complete-object   0 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" '{"complete":true,"nodes":[{"author":"chatgpt-codex-connector","isResolved":true}]}'
run threads-malformed         1 '[]' "[$(cm "$B" "$RECEIPT_HEAD")]" '"oops"'

(( fails == 0 )) || { echo "$fails failure(s)"; exit 1; }
echo "all passed"
