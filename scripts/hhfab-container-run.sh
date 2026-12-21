#!/usr/bin/env bash
# Launch the digest-pinned hhfab container and ALWAYS leave a summary behind.
# If the container cannot start (pull denied, missing image, runtime error) a
# structured failure summary is written containing the original docker
# diagnostic. Exits 0 so the caller can publish summary_path; the strict gates
# in review-kit.yml fail on status != ok. Hardening flags are unchanged.
set -Eeuo pipefail

SUMMARY="${SUMMARY:-.artifacts/review-kit/summary.json}"
IMG="${1:-}"
STRICT="${STRICT:-false}"
mkdir -p "$(dirname "$SUMMARY")"
LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

write_failure() { # reason, exit_code
  local tail_txt
  tail_txt="$(tail -n 40 "$LOG" | tail -c 4000)"
  jq -n --arg reason "$1" --argjson code "$2" --arg img "$IMG" --arg diag "$tail_txt" \
    --argjson strict "$([[ "$STRICT" == "true" || "$STRICT" == "1" ]] && echo true || echo false)" '{
      status: "error", strict: $strict,
      counts: {validated: 0, failures: 1, warnings: 0},
      image: {digest: $img}, matrix: [],
      skipReason: $reason,
      error: {stage: "container-launch", exitCode: $code, diagnostic: $diag}
    }' > "$SUMMARY"
}

if [[ -z "$IMG" || "$IMG" != *@sha256:* ]]; then
  echo "Container image must be digest-pinned (@sha256…)" | tee "$LOG" >&2
  write_failure "container image not digest-pinned" 2
  exit 0
fi

rm -f "$SUMMARY"  # never trust a stale/pre-existing summary
set +e
docker run --rm \
  --network=none \
  --user "$(id -u):$(id -g)" \
  --security-opt=no-new-privileges \
  --read-only \
  --tmpfs /tmp:rw \
  -e TMPDIR=/tmp \
  -e HHFAB_CACHE_DIR=/tmp/.hhfab-cache \
  -e MATRIX \
  -e STRICT \
  -e HHFAB_IMAGE \
  -e HHFAB_IMAGE_DIGEST \
  -e GITHUB_SHA \
  -e GITHUB_REF \
  -e CI=1 \
  -e MATRIX_FILE=/workspace/.github/review-kit/matrix.txt \
  -v "$PWD:/workspace:ro" \
  -v "$PWD/.artifacts:/workspace/.artifacts" \
  -w /workspace \
  "$IMG" \
  'set -Eeuo pipefail; echo "[strict] id: $(id -u):$(id -g)"; echo "[strict] pwd: $(pwd)"; ls -la /workspace/.artifacts || true; if [ -z "${MATRIX:-}" ] && [ -f "${MATRIX_FILE}" ]; then echo "[strict] deriving MATRIX from ${MATRIX_FILE}"; MATRIX="$(cat "${MATRIX_FILE}")"; fi; export HHFAB_MATRIX="$MATRIX"; echo "[strict] MATRIX lines: $(printf "%s\n" "${MATRIX:-}" | wc -l)"; scripts/hhfab-validate.sh || true' \
  2>&1 | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e

if [[ ! -s "$SUMMARY" ]]; then
  # Container exited without producing a summary: launch/pull failure or crash.
  write_failure "container failed to start or produced no summary (docker exit ${rc})" "$rc"
  echo "::error::hhfab container failed (docker exit ${rc}); see summary skipReason/error.diagnostic" >&2
elif (( rc != 0 )); then
  # Nonzero docker exit is authoritative: never leave a container-written
  # status=ok in place. Keep the validator's summary as non-authoritative evidence.
  EVID="$(mktemp)"
  mv "$SUMMARY" "$EVID"
  write_failure "docker exited ${rc} despite producing a summary" "$rc"
  if jq -e . "$EVID" >/dev/null 2>&1; then
    jq --slurpfile v "$EVID" '.error.validatorSummary = $v[0]' "$SUMMARY" > "$SUMMARY.tmp"
  else
    jq --rawfile v "$EVID" '.error.validatorSummaryRaw = $v' "$SUMMARY" > "$SUMMARY.tmp"
  fi
  mv "$SUMMARY.tmp" "$SUMMARY"
  rm -f "$EVID"
  echo "::error::docker exited ${rc} although a summary was produced; summary overridden with status=error" >&2
fi
exit 0
