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

if (( fail == 0 )); then echo "PASS"; else echo "FAILED"; exit 1; fi
