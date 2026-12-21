#!/usr/bin/env bash
# NON-AUTHORITATIVE, UNINSTALLED PROTOTYPE (issue #89). Not a required gate and not wired to any
# workflow or branch protection. Lead oversight (docs/process/delivery-control.md) is the process.
#
# Reports whether the CURRENT head of a PR has an actual completed Codex code review recorded by
# chatgpt-codex-connector[bot] and no unresolved Codex review threads. Read-only; never executes PR code.
#
# Evidence accepted (all must be authored by exactly the Codex bot login, tied to the current head):
#   a. a bot comment "Codex Review: ... **Reviewed commit:** `<sha>`" (not a Security Review comment)
#   b. a bot "Codex Review Summary" table whose Code Review row is Completed with commit `<sha>`
#   c. a bot PR review with commit_id == head and state not DISMISSED/PENDING
# Never accepted: reactions, human comments (any marker text), running summaries, other heads,
# dismissed reviews. <sha> may be an abbreviated prefix (>=7 hex) of the head.
# Review threads are fetched with cursor pagination; if pagination is incomplete the result fails closed.
#
# Usage: codex-review-gate.sh <owner/repo> <pr-number>
# Fixture mode (tests): CODEX_GATE_FIXTURE_DIR=<dir> with head.txt, reviews.json, comments.json and
#   threads.json. threads.json is either an array (treated as complete) or
#   {"complete":true|false,"nodes":[...]}; nodes: {author,isResolved}.
# Exit: 0 evidence present, 1 not present / unresolved / incomplete, 2 usage/error.
set -Eeuo pipefail

BOT="${CODEX_BOT_LOGIN:-chatgpt-codex-connector[bot]}"
MAX_PAGES="${CODEX_GATE_MAX_PAGES:-50}"
repo="${1:-}"; pr="${2:-}"
if [[ -z "${CODEX_GATE_FIXTURE_DIR:-}" && ( -z "$repo" || -z "$pr" ) ]]; then
  echo "usage: $0 <owner/repo> <pr-number>" >&2; exit 2
fi

if [[ -n "${CODEX_GATE_FIXTURE_DIR:-}" ]]; then
  d="$CODEX_GATE_FIXTURE_DIR"
  head=$(tr -d '[:space:]' < "$d/head.txt")
  reviews=$(cat "$d/reviews.json"); comments=$(cat "$d/comments.json"); threads_raw=$(cat "$d/threads.json")
else
  head=$(gh api "repos/$repo/pulls/$pr" --jq .head.sha)
  reviews=$(gh api --paginate "repos/$repo/pulls/$pr/reviews" | jq -s 'add // []')
  comments=$(gh api --paginate "repos/$repo/issues/$pr/comments" | jq -s 'add // []')
  owner=${repo%%/*}; name=${repo##*/}
  nodes='[]'; complete=false; cursor=''
  for ((i = 0; i < MAX_PAGES; i++)); do
    args=(-F owner="$owner" -F name="$name" -F pr="$pr")
    [[ -n "$cursor" ]] && args+=(-F cursor="$cursor")
    # shellcheck disable=SC2016  # GraphQL variables, not shell
    page=$(gh api graphql "${args[@]}" -f query='
      query($owner:String!,$name:String!,$pr:Int!,$cursor:String){repository(owner:$owner,name:$name){pullRequest(number:$pr){
        reviewThreads(first:100,after:$cursor){pageInfo{hasNextPage endCursor}
          nodes{isResolved isOutdated comments(first:1){nodes{author{login}}}}}}}}')
    nodes=$(jq -c --argjson prev "$nodes" '$prev + [.data.repository.pullRequest.reviewThreads.nodes[]
      | {isResolved, isOutdated, author: (.comments.nodes[0].author.login // "")}]' <<<"$page")
    if [[ $(jq -r '.data.repository.pullRequest.reviewThreads.pageInfo.hasNextPage' <<<"$page") != true ]]; then
      complete=true; break
    fi
    cursor=$(jq -r '.data.repository.pullRequest.reviewThreads.pageInfo.endCursor' <<<"$page")
  done
  threads_raw=$(jq -cn --argjson n "$nodes" --argjson c "$complete" '{complete:$c,nodes:$n}')
fi

# Normalise: array => complete; object => as given. Anything else fails closed.
threads_complete=$(jq -r 'if type=="array" then true elif type=="object" then (.complete==true) else false end' <<<"$threads_raw")
threads=$(jq -c 'if type=="array" then . elif type=="object" then (.nodes // []) else [] end' <<<"$threads_raw")

# REST logins end in "[bot]"; GraphQL omits it.
bare="${BOT%\[bot\]}"
unresolved=$(jq --arg b "$bare" '[.[]|select(.author==$b and .isResolved==false)]|length' <<<"$threads")

# a + b: completed code-review comments/summaries authored by the bot for this head.
comment_hit=$(jq -r --arg b "$BOT" --arg h "$head" '
  [ .[] | select(.user.login == $b) | (.body // "") as $t
    | ( ( if ($t | test("Security Review")) then []
          else [ $t | scan("Reviewed commit:\\*\\*\\s*`([0-9a-f]{7,40})`") | .[0] ] end )
        + [ $t | scan("Code Review[^\\n]*Completed[^\\n]*`([0-9a-f]{7,40})`") | .[0] ] )
    | .[] | select(. as $s | $h | startswith($s)) ] | length' <<<"$comments")

# c: bot review bound to the head; dismissed/pending reviews do not count.
review_hit=$(jq -r --arg b "$BOT" --arg h "$head" \
  '[.[]|select(.user.login==$b and .commit_id==$h and (.state // "COMMENTED") != "DISMISSED" and (.state // "COMMENTED") != "PENDING")]|length' <<<"$reviews")

echo "head=$head codex_completed_comment_on_head=$comment_hit codex_review_on_head=$review_hit unresolved_codex_threads=$unresolved threads_complete=$threads_complete"

if [[ $threads_complete != true ]]; then
  echo "INCOMPLETE: review threads not fully fetched; failing closed"; exit 1
fi
if (( unresolved > 0 )); then
  echo "FAIL: $unresolved unresolved Codex thread(s)"; exit 1
fi
if (( comment_hit > 0 || review_hit > 0 )); then
  echo "PASS: actual Codex response for current head, no unresolved Codex threads (informational; lead still verifies)"; exit 0
fi
echo "PENDING: no completed Codex review of current head"; exit 1
