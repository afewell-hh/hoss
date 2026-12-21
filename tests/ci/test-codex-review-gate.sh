#!/usr/bin/env bash
# Fixture tests for scripts/ci/codex-review-gate.sh
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
gate="$root/scripts/ci/codex-review-gate.sh"
B='chatgpt-codex-connector[bot]'
H=aaaa1111; OLD=bbbb2222
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fails=0
run() { # name expected-exit reviews comments reactions threads
  local dir="$tmp/$1"; mkdir -p "$dir"
  echo "$H" > "$dir/head.txt"
  echo "$3" > "$dir/reviews.json"; echo "$4" > "$dir/comments.json"
  echo "$5" > "$dir/reactions.json"; echo "$6" > "$dir/threads.json"
  set +e; CODEX_GATE_FIXTURE_DIR="$dir" "$gate" >/dev/null 2>&1; rc=$?; set -e
  if [[ $rc -eq $2 ]]; then echo "ok   $1"; else echo "FAIL $1 (rc=$rc want $2)"; fails=$((fails+1)); fi
}
REQ="[{\"body\":\"@codex review <!-- codex-review-request:sha=$H -->\",\"created_at\":\"2026-01-01T00:00:00Z\"}]"
run no-signal            1 '[]' "$REQ" '[]' '[]'
run review-old-head      1 "[{\"user\":{\"login\":\"$B\"},\"commit_id\":\"$OLD\"}]" "$REQ" '[]' '[]'
run review-current-head  0 "[{\"user\":{\"login\":\"$B\"},\"commit_id\":\"$H\"}]" "$REQ" '[]' '[]'
run review-but-unresolved 1 "[{\"user\":{\"login\":\"$B\"},\"commit_id\":\"$H\"}]" "$REQ" '[]' '[{"author":"chatgpt-codex-connector","isResolved":false}]'
run review-resolved      0 "[{\"user\":{\"login\":\"$B\"},\"commit_id\":\"$H\"}]" "$REQ" '[]' '[{"author":"chatgpt-codex-connector","isResolved":true}]'
run thumbs-after-request 0 '[]' "$REQ" "[{\"user\":{\"login\":\"$B\"},\"content\":\"+1\",\"created_at\":\"2026-01-01T00:05:00Z\"}]" '[]'
run thumbs-before-request 1 '[]' "$REQ" "[{\"user\":{\"login\":\"$B\"},\"content\":\"+1\",\"created_at\":\"2025-12-31T00:00:00Z\"}]" '[]'
run thumbs-by-human      1 '[]' "$REQ" '[{"user":{"login":"someone"},"content":"+1","created_at":"2026-01-01T00:05:00Z"}]' '[]'
run thumbs-no-request    1 '[]' '[]' "[{\"user\":{\"login\":\"$B\"},\"content\":\"+1\",\"created_at\":\"2026-01-01T00:05:00Z\"}]" '[]'
run human-approval-only  1 '[{"user":{"login":"afewell-hh"},"commit_id":"aaaa1111","state":"APPROVED"}]' "$REQ" '[]' '[]'
(( fails == 0 )) || { echo "$fails failure(s)"; exit 1; }
echo "all passed"
