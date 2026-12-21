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

# --- Validator target semantics (instrumented fake hhfab; NOT a pinned-image smoke) ---
FH="$WORK/fakehhfab"; mkdir -p "$FH"
cat > "$FH/hhfab" <<'FAKE'
#!/usr/bin/env bash
echo "hhfab $* (cwd=$PWD)" >> "$HHFAB_CALLS"
[[ "${1:-}" == "--version" ]] && { echo "hhfab fake"; exit 0; }
[[ "${1:-}" == "init" && -n "${FAKE_INIT_FAIL:-}" ]] && { echo "init error" >&2; exit 4; }
[[ "${1:-}" == "validate" && -n "${FAKE_VALIDATE_FAIL:-}" ]] && { echo "validation error" >&2; exit 3; }
[[ "${1:-}" == "validate" && -n "${FAKE_VALIDATE_WARN:-}" ]] && printf '%s\n' "$FAKE_VALIDATE_WARN"
[[ "${1:-}" == "validate" ]] && echo "09:00:00 INF warning: this INFO text mentions warning"
exit 0
FAKE
chmod +x "$FH/hhfab"
runv() { # matrix [extra env...]; fresh cwd each time
  rm -rf "$WORK/v" && mkdir -p "$WORK/v/samples" && cd "$WORK/v"
  printf 'apiVersion: wiring.githedgehog.com/v1beta1\nkind: Switch\n' > samples/good.yaml
  printf '# only a comment\n' > samples/empty.yaml
  printf '{}' > samples/c.json
  : > calls.txt
  rc=0; STRICT=true HHFAB_CALLS="$PWD/calls.txt" HHFAB_MATRIX="$1" bash "$ROOT/scripts/hhfab-validate.sh" >v.log 2>&1 || rc=$?
}
SUM=.artifacts/review-kit/summary.json

# Positive: real (fake-instrumented) invocation, exit 0 counted, runs in a scratch dir
PATH="$FH:$PATH" runv "samples/good.yaml"
check test "$rc" -eq 0
check jq -e '.status=="ok" and .counts.validated==1 and .counts.warnings==0' $SUM >/dev/null
check grep -q 'hhfab init --dev --wiring' calls.txt
check grep -q 'hhfab validate' calls.txt
check bash -c "! grep -q \"cwd=$WORK/v\\$\" calls.txt"   # never validated in the repo workdir

# Negatives: none may count as validated or status ok
PATH="$FH:$PATH" runv "samples/empty.yaml"
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0' $SUM >/dev/null
check bash -c '! grep -q "init" calls.txt'
PATH="$FH:$PATH" runv "samples/missing.yaml"
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0' $SUM >/dev/null
PATH="$FH:$PATH" runv "samples/c.json"
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0' $SUM >/dev/null
check grep -q 'unsupported input type' .artifacts/review-kit/target-0/validation.log
FAKE_VALIDATE_FAIL=1 PATH="$FH:$PATH" runv "samples/good.yaml"
check grep -q 'validation.log tail' v.log          # failed-target log tail is surfaced
check grep -q 'validation error' v.log              # real tool error survives in CI output
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0 and .counts.failures==1' $SUM >/dev/null
# init fails but validate would succeed: must still be a failed target
FAKE_INIT_FAIL=1 PATH="$FH:$PATH" runv "samples/good.yaml"
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0 and .counts.failures==1' $SUM >/dev/null
check bash -c '! grep -q "hhfab validate" calls.txt'   # fake validate would succeed; init failure alone must fail the target
# hhfab missing: explicit tools-only PATH without hhfab (independent of host install)
TOOLS="$WORK/tools"; mkdir -p "$TOOLS"
for t in bash jq sha256sum awk grep sed find mktemp date hostname uname tr head wc dirname basename cat rm mkdir sort env; do
  p="$(command -v "$t" 2>/dev/null || true)"; [[ -n "$p" ]] && ln -sf "$p" "$TOOLS/$t"
done
check bash -c '! PATH="'"$TOOLS"'" command -v hhfab'
PATH="$TOOLS" runv "samples/good.yaml"
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0' $SUM >/dev/null
check grep -q 'hhfab not found' .artifacts/review-kit/target-0/validation.log
# Stale result + crashed worker: a previous ok result must not count for this run
rm -rf "$WORK/v" && mkdir -p "$WORK/v/samples/" "$WORK/v/.artifacts/review-kit/target-0" && cd "$WORK/v"
printf 'kind: Switch\n' > samples/good.yaml
printf '{"path":"samples/good.yaml","status":"ok","validated":1,"warnings":0,"failures":0}' > .artifacts/review-kit/target-0/result.json
rc=0; PATH="$FH:$PATH" TMPDIR="$WORK/does-not-exist" STRICT=true HHFAB_CALLS="$PWD/calls.txt" HHFAB_MATRIX="samples/good.yaml" bash "$ROOT/scripts/hhfab-validate.sh" >v.log 2>&1 || rc=$?
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0' $SUM >/dev/null
# Mixed: one good + one bad => overall failed, only the good one counted
PATH="$FH:$PATH" runv "$(printf 'samples/good.yaml\nsamples/empty.yaml')"
check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==1 and .counts.failures==1' $SUM >/dev/null
# Warnings are counted (strict gate requires zero)
FAKE_VALIDATE_WARN="WRN something suspicious" PATH="$FH:$PATH" runv "samples/good.yaml"
check jq -e '.counts.warnings==1' $SUM >/dev/null
FAKE_VALIDATE_WARN="09:00:01 WRN timestamped diagnostic" PATH="$FH:$PATH" runv "samples/good.yaml"
check jq -e '.counts.warnings==1' $SUM >/dev/null
# Zero warnings: INFO text mentioning "warning" is not a warning (hhfab stub emits one)
PATH="$FH:$PATH" runv "samples/good.yaml"
check jq -e '.status=="ok" and .counts.warnings==0' $SUM >/dev/null
# Same valid data under names/paths containing "warn"/"warning" must still be zero warnings
for nm in normal.yaml warning.yaml; do
  PATH="$FH:$PATH" runv "samples/good.yaml"
  mkdir -p samples/warn-dir; cp samples/good.yaml "samples/warn-dir/$nm"
  rc=0; PATH="$FH:$PATH" STRICT=true HHFAB_CALLS="$PWD/calls.txt" HHFAB_MATRIX="samples/warn-dir/$nm" bash "$ROOT/scripts/hhfab-validate.sh" >v.log 2>&1 || rc=$?
  check test "$rc" -eq 0; check jq -e '.status=="ok" and .counts.validated==1 and .counts.warnings==0' $SUM >/dev/null
done

# BusyBox-style date: exits 0 but prints literal %3N. Must fall back to numeric seconds, no worker drop.
BB="$WORK/bbdate"; mkdir -p "$BB"
REALDATE="$(command -v date)"
cat > "$BB/date" <<BBD
#!/usr/bin/env bash
for a in "\$@"; do [[ "\$a" == *%3N* ]] && { echo "\${a//%3N/%3N}" | sed 's/^+//' | tr -d '\\n'; echo; exit 0; }; done
exec "$REALDATE" "\$@"
BBD
chmod +x "$BB/date"
PATH="$BB:$FH:$PATH" runv "samples/good.yaml"
check test "$rc" -eq 0
check jq -e '.status=="ok" and .counts.validated==1' $SUM >/dev/null
check jq -e '.execution.startTime|test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{3})?Z$")' $SUM >/dev/null
check jq -e '(.matrix.executionTimeMs|type)=="number" and (.matrix.targets[0].executionTimeMs|type)=="number"' $SUM >/dev/null
check bash -c '! grep -qi "syntax error\|arithmetic" v.log'
# Real sample: structural sanity + genuine non-comment content, run through instrumented fake hhfab
check grep -q '^kind: Switch' "$ROOT/samples/topology-min.yaml"
check grep -qvE '^[[:space:]]*(#|$)' "$ROOT/samples/topology-min.yaml"
rm -rf "$WORK/v" && mkdir -p "$WORK/v" && cd "$WORK/v" && cp -r "$ROOT/samples" . && : > calls.txt
rc=0; PATH="$FH:$PATH" STRICT=true HHFAB_CALLS="$PWD/calls.txt" HHFAB_MATRIX="samples/topology-min.yaml" bash "$ROOT/scripts/hhfab-validate.sh" >v.log 2>&1 || rc=$?
check test "$rc" -eq 0
check jq -e '.counts.validated==1 and .counts.warnings==0' $SUM >/dev/null
check grep -q "hhfab init --dev --wiring $WORK/v/samples/topology-min.yaml" calls.txt
# Committed matrix proposal: exactly the one genuine target; former placeholders rejected
check test "$(grep -vE '^[[:space:]]*(#|$)' "$ROOT/samples/review-kit-matrix.proposed.txt")" = "samples/topology-min.yaml"
# Former placeholders fail closed (never counted) even via the real sample dir
for f in samples/topology-basic.yaml samples/topology-complex.yaml samples/contract-min.json; do
  PATH="$FH:$PATH" runv "$f"
  check test "$rc" -ne 0; check jq -e '.status!="ok" and .counts.validated==0' $SUM >/dev/null
done

if (( fail == 0 )); then echo "PASS"; else echo "FAILED"; exit 1; fi
