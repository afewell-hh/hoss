#!/usr/bin/env bash
# Evaluate whether the CURRENT head of a PR has a completed, independent Codex review
# with no unresolved actionable findings. Read-only; never executes PR code.
#
# Usage: codex-review-gate.sh <owner/repo> <pr-number>
# Fixture mode (tests): CODEX_GATE_FIXTURE_DIR=<dir> with head.txt, reviews.json,
#   comments.json, reactions.json, threads.json (each a JSON array; head.txt = sha).
# Exit: 0 pass, 1 fail/pending, 2 usage/error.
set -Eeuo pipefail

BOT="${CODEX_BOT_LOGIN:-chatgpt-codex-connector[bot]}"
repo="${1:-}"; pr="${2:-}"
if [[ -z "${CODEX_GATE_FIXTURE_DIR:-}" && ( -z "$repo" || -z "$pr" ) ]]; then
  echo "usage: $0 <owner/repo> <pr-number>" >&2; exit 2
fi

if [[ -n "${CODEX_GATE_FIXTURE_DIR:-}" ]]; then
  d="$CODEX_GATE_FIXTURE_DIR"
  head=$(tr -d '[:space:]' < "$d/head.txt")
  reviews=$(cat "$d/reviews.json"); comments=$(cat "$d/comments.json")
  reactions=$(cat "$d/reactions.json"); threads=$(cat "$d/threads.json")
else
  head=$(gh api "repos/$repo/pulls/$pr" --jq .head.sha)
  reviews=$(gh api --paginate "repos/$repo/pulls/$pr/reviews" | jq -s 'add // []')
  comments=$(gh api --paginate "repos/$repo/issues/$pr/comments" | jq -s 'add // []')
  reactions=$(gh api --paginate -H 'Accept: application/vnd.github+json' "repos/$repo/issues/$pr/reactions" | jq -s 'add // []')
  owner=${repo%%/*}; name=${repo##*/}
  # shellcheck disable=SC2016  # GraphQL variables, not shell
  threads=$(gh api graphql -F owner="$owner" -F name="$name" -F pr="$pr" -f query='
    query($owner:String!,$name:String!,$pr:Int!){repository(owner:$owner,name:$name){pullRequest(number:$pr){
      reviewThreads(first:100){nodes{isResolved isOutdated comments(first:1){nodes{author{login} commit{oid}}}}}}}}' \
    --jq '[.data.repository.pullRequest.reviewThreads.nodes[]|{isResolved,isOutdated,author:.comments.nodes[0].author.login,commit:.comments.nodes[0].commit.oid}]')
fi

# Normalise bot login (REST uses "...[bot]", GraphQL omits the suffix).
bare="${BOT%\[bot\]}"

# 1. Unresolved Codex threads (any commit) block the gate. Outdated-but-unresolved still block:
#    a human or agent must explicitly resolve or answer them.
unresolved=$(jq --arg b "$bare" '[.[]|select(.author==$b and .isResolved==false)]|length' <<<"$threads")

# 2. Request marker for the current head, posted by the request workflow/human.
req_at=$(jq -r --arg h "$head" '[.[]|select(.body|contains("codex-review-request:sha="+$h))|.created_at]|sort|last // empty' <<<"$comments")

# 3a. Review by Codex bound to the current head commit (state is COMMENTED; never APPROVED).
review_hit=$(jq -r --arg b "$BOT" --arg h "$head" '[.[]|select(.user.login==$b and .commit_id==$h)]|length' <<<"$reviews")

# 3b. No-findings signal: Codex +1 reaction on the PR created AFTER the request marker for this head.
thumb_hit=0
if [[ -n "$req_at" ]]; then
  thumb_hit=$(jq -r --arg b "$BOT" --arg t "$req_at" '[.[]|select(.user.login==$b and .content=="+1" and .created_at>=$t)]|length' <<<"$reactions")
fi

echo "head=$head request_marker=${req_at:-none} codex_review_on_head=$review_hit codex_thumbs_after_request=$thumb_hit unresolved_codex_threads=$unresolved"

if (( unresolved > 0 )); then
  echo "FAIL: $unresolved unresolved Codex thread(s)"; exit 1
fi
if (( review_hit > 0 )); then
  echo "PASS: Codex reviewed current head with no unresolved findings"; exit 0
fi
if (( thumb_hit > 0 )); then
  echo "PASS: Codex no-findings reaction recorded for current head request"; exit 0
fi
echo "PENDING: no completed Codex review of current head"; exit 1
