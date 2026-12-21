#!/usr/bin/env bash
# Fixture test: a failing docker launch must yield a failure summary carrying
# the original diagnostic, never status ok. Uses a fake `docker` on PATH.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/repo/.artifacts"
IMG="ghcr.io/example/hhfab@sha256:$(printf 'a%.0s' {1..64})"
MSG="Error response from daemon: denied: HEAD 403 Forbidden"
fail=0
# Avoid network in fixtures: supply a local stand-in for the pinned static jq.
JQ_STATIC_BIN="$(command -v jq)"; export JQ_STATIC_BIN
check() { if ! "$@"; then echo "FAIL: $*" >&2; fail=1; fi; }

cat > "$WORK/bin/docker" <<DOCKER
#!/usr/bin/env bash
echo "$MSG" >&2
exit 125
DOCKER
chmod +x "$WORK/bin/docker"
cd "$WORK/repo"
S=.artifacts/review-kit/summary.json
PATH="$WORK/bin:$PATH" SUMMARY="$S" STRICT=true bash "$ROOT/scripts/hhfab-container-run.sh" "$IMG" >out.log 2>&1
check test -s "$S"
check jq -e '.status=="error" and .strict==true and .counts.validated==0 and .counts.failures==1' "$S" >/dev/null
# shellcheck disable=SC2016
check jq -e --arg m "$MSG" '.error.diagnostic|contains($m)' "$S" >/dev/null
check jq -e '.error.exitCode==125' "$S" >/dev/null
check grep -q "403 Forbidden" out.log   # primary diagnostic still in log

# Non-digest image is rejected with failure summary
rm -f "$S"
PATH="$WORK/bin:$PATH" SUMMARY="$S" STRICT=true bash "$ROOT/scripts/hhfab-container-run.sh" "img:latest" >/dev/null 2>&1
check jq -e '.status=="error"' "$S" >/dev/null

# A stale ok summary must not mask a failed launch
printf '{"status":"ok","strict":true,"counts":{"validated":3}}' > "$S"
PATH="$WORK/bin:$PATH" SUMMARY="$S" STRICT=true bash "$ROOT/scripts/hhfab-container-run.sh" "$IMG" >/dev/null 2>&1
check jq -e '.status=="error"' "$S" >/dev/null

# Control: container that writes an ok summary is preserved
cat > "$WORK/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
printf '{"status":"ok","strict":true,"counts":{"validated":1,"warnings":0}}' > "$PWD/.artifacts/review-kit/summary.json"
DOCKER
PATH="$WORK/bin:$PATH" SUMMARY="$S" STRICT=true bash "$ROOT/scripts/hhfab-container-run.sh" "$IMG" >/dev/null 2>&1
check jq -e '.status=="ok"' "$S" >/dev/null

# Regression: valid ok summary but nonzero docker exit must NOT stay ok
cat > "$WORK/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
printf '{"status":"ok","strict":true,"counts":{"validated":1,"failures":0,"warnings":0}}' > "$PWD/.artifacts/review-kit/summary.json"
exit 125
DOCKER
PATH="$WORK/bin:$PATH" SUMMARY="$S" STRICT=true bash "$ROOT/scripts/hhfab-container-run.sh" "$IMG" >out2.log 2>&1
check jq -e '.status=="error" and .strict==true and .counts.validated==0 and .counts.failures==1' "$S" >/dev/null
check jq -e '.error.exitCode==125 and .error.stage=="container-launch"' "$S" >/dev/null
check jq -e '.error.validatorSummary.status=="ok"' "$S" >/dev/null  # evidence preserved, not authoritative
check grep -q "docker exited 125" out2.log

# Static jq is mounted read-only and hardening is intact (args captured by fake docker)
cat > "$WORK/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$PWD/docker-args.txt"
printf '{"status":"ok","strict":true,"counts":{"validated":1,"warnings":0}}' > "$PWD/.artifacts/review-kit/summary.json"
DOCKER
PATH="$WORK/bin:$PATH" SUMMARY="$S" STRICT=true bash "$ROOT/scripts/hhfab-container-run.sh" "$IMG" >/dev/null 2>&1
check grep -qE '^[^ ]+:/opt/hoss-tools:ro$' docker-args.txt
check grep -qx -- '--network=none' docker-args.txt
check grep -qx -- '--read-only' docker-args.txt
check grep -qx -- '--security-opt=no-new-privileges' docker-args.txt
check grep -q 'export PATH="/opt/hoss-tools:' docker-args.txt

# Unavailable pinned jq: failure summary, docker never invoked
rm -f docker-args.txt "$S"
env -u JQ_STATIC_BIN PATH="$WORK/bin:$PATH" JQ_BASE_URL="file://$WORK/nonexistent" JQ_RETRY_SLEEP=0 SUMMARY="$S" STRICT=true \
  bash "$ROOT/scripts/hhfab-container-run.sh" "$IMG" >out3.log 2>&1
check jq -e '.status=="error" and .counts.validated==0 and .error.exitCode==3' "$S" >/dev/null
check test ! -e docker-args.txt

# Checksum mismatch of the downloaded jq is rejected
mkdir -p "$WORK/rel"; arch=amd64; [[ "$(uname -m)" == aarch64 ]] && arch=arm64
echo tampered > "$WORK/rel/jq-linux-$arch"
env -u JQ_STATIC_BIN PATH="$WORK/bin:$PATH" JQ_BASE_URL="file://$WORK/rel" JQ_RETRY_SLEEP=0 SUMMARY="$S" STRICT=true \
  bash "$ROOT/scripts/hhfab-container-run.sh" "$IMG" >out4.log 2>&1
check jq -e '.status=="error"' "$S" >/dev/null
check jq -e '.error.diagnostic|contains("sha256 mismatch")' "$S" >/dev/null
check test ! -e docker-args.txt

# Validator without jq must fail loudly with an error summary, never succeed
NOJQ="$WORK/nojq"; mkdir -p "$NOJQ"
for t in bash env dirname mkdir date hostname uname tr sed head cat; do ln -sf "$(command -v $t)" "$NOJQ/$t" 2>/dev/null || true; done
rm -rf "$WORK/v" && mkdir -p "$WORK/v" && cd "$WORK/v"
rc=0; PATH="$NOJQ" STRICT=true HHFAB_MATRIX="a.yaml" "$NOJQ/bash" "$ROOT/scripts/hhfab-validate.sh" >v.log 2>&1 || rc=$?
check test "$rc" -eq 127
check grep -q "required dependency 'jq'" v.log
check jq -e '.status=="error" and .strict==true and .counts.validated==0 and (.skipReason|contains("jq"))' .artifacts/review-kit/summary.json >/dev/null

# Real-validator control (jq present): produces a parsable summary with validated>0
cd "$WORK/v" && rm -rf .artifacts && printf 'x: 1\n' > a.yaml
rc=0; STRICT=true HHFAB_MATRIX="a.yaml" bash "$ROOT/scripts/hhfab-validate.sh" >v2.log 2>&1 || rc=$?
echo "validator control rc=$rc"
check jq -e '.status=="ok" and .strict==true and .counts.validated>0 and .counts.warnings==0 and .validated==.counts.validated' .artifacts/review-kit/summary.json >/dev/null

if (( fail == 0 )); then echo "PASS"; else echo "FAILED"; exit 1; fi
