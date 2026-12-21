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

# The pinned image ships no jq, which hhfab-validate.sh requires (observed:
# "jq: command not found" -> no summary). Provide a checksum-pinned STATIC jq
# fetched on the runner (the container keeps --network=none) and bind-mounted
# read-only; the image, digest and hardening flags are unchanged.
JQ_VERSION="${JQ_VERSION:-1.7.1}"
JQ_BASE_URL="${JQ_BASE_URL:-https://github.com/jqlang/jq/releases/download/jq-${JQ_VERSION}}"
jq_pinned_sha() {
  case "$1" in
    amd64) echo "${JQ_SHA256_LINUX_AMD64:-5942c9b0934e510ee61eb3e30273f1b3fe2590df93933a93d7c58b81d19c8ff5}" ;;
    arm64) echo "${JQ_SHA256_LINUX_ARM64:-4dd2d8a0661df0b22f1bb9a1f9830f06b6f3b8f7d91211a1ef5d7c4f06a8b4a5}" ;;
    *) return 1 ;;
  esac
}
fetch_static_jq() { # echoes path of verified binary, or returns 1 after logging why
  local arch want got
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) arch="$(uname -m)" ;; esac
  want="$(jq_pinned_sha "$arch")" || { echo "no pinned static jq ${JQ_VERSION} for ${arch}" | tee -a "$LOG" >&2; return 1; }
  JQ_DIR="$(mktemp -d)"
  for _ in 1 2 3; do
    if curl -fsSL -m 60 -o "$JQ_DIR/jq" "${JQ_BASE_URL}/jq-linux-${arch}" 2>>"$LOG"; then
      got="$(sha256sum "$JQ_DIR/jq" | cut -d' ' -f1)"
      if [[ "$got" == "$want" ]]; then chmod 0755 "$JQ_DIR" "$JQ_DIR/jq"; return 0; fi
      echo "static jq sha256 mismatch: expected ${want}, got ${got}" | tee -a "$LOG" >&2
      return 1
    fi
    sleep "${JQ_RETRY_SLEEP:-2}"
  done
  echo "failed to download static jq ${JQ_VERSION} (${JQ_BASE_URL}/jq-linux-${arch})" | tee -a "$LOG" >&2
  return 1
}

JQ_DIR=""
if [[ -n "${JQ_STATIC_BIN:-}" ]]; then  # fixture/lead-provided override
  JQ_DIR="$(mktemp -d)"; cp "$JQ_STATIC_BIN" "$JQ_DIR/jq"; chmod 0755 "$JQ_DIR" "$JQ_DIR/jq"
elif ! fetch_static_jq; then
  write_failure "pinned static jq unavailable for container validator" 3
  echo "::error::could not provision pinned static jq for the container; see summary error.diagnostic" >&2
  exit 0
fi
trap 'rm -rf "$LOG" "$JQ_DIR"' EXIT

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
  -v "$JQ_DIR:/opt/hoss-tools:ro" \
  -v "$PWD:/workspace:ro" \
  -v "$PWD/.artifacts:/workspace/.artifacts" \
  -w /workspace \
  "$IMG" \
  'set -Eeuo pipefail; export PATH="/opt/hoss-tools:$PATH"; echo "[strict] id: $(id -u):$(id -g)"; echo "[strict] jq: $(jq --version 2>&1)"; echo "[strict] pwd: $(pwd)"; ls -la /workspace/.artifacts || true; if [ -z "${MATRIX:-}" ] && [ -f "${MATRIX_FILE}" ]; then echo "[strict] deriving MATRIX from ${MATRIX_FILE}"; MATRIX="$(cat "${MATRIX_FILE}")"; fi; export HHFAB_MATRIX="$MATRIX"; echo "[strict] MATRIX lines: $(printf "%s\n" "${MATRIX:-}" | wc -l)"; scripts/hhfab-validate.sh || true' \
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
