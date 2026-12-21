#!/usr/bin/env bash
# HOSS Enhanced Validation Script
# Implements RFC 0001 (Multi-topology matrix orchestration) and
# RFC 0002 (Contract metadata and traceability fields)

set -euo pipefail

# === Dependency preflight ===
# jq is required to build every result/summary. Never continue (and never look
# like success) without it: leave an explicit error summary using plain printf.
if ! command -v jq >/dev/null 2>&1; then
  echo "::error::hhfab-validate: required dependency 'jq' not found in PATH" >&2
  mkdir -p "${PWD}/.artifacts/review-kit" 2>/dev/null || true
  printf '{"status":"error","strict":%s,"counts":{"validated":0,"failures":1,"warnings":0},"skipReason":"missing dependency: jq"}\n' \
    "$([[ "${STRICT:-false}" == "true" || "${STRICT:-}" == "1" ]] && echo true || echo false)" \
    > "${PWD}/.artifacts/review-kit/summary.json" 2>/dev/null || true
  exit 127
fi

# === Configuration ===
ARTIFACT_DIR="${PWD}/.artifacts/review-kit"
mkdir -p "${ARTIFACT_DIR}" 2>/dev/null || true

# Concurrency control (default: 4, max: 16)
CONCURRENCY=${HOSS_CONCURRENCY:-4}
if [[ $CONCURRENCY -gt 16 ]]; then
  CONCURRENCY=16
elif [[ $CONCURRENCY -lt 1 ]]; then
  CONCURRENCY=1
fi

# Max topology limit (security: prevent resource exhaustion)
MAX_TOPOLOGIES=100

# === Portable time helpers (GNU date and Alpine/BusyBox date) ===
# BusyBox date may exit 0 yet print a literal "%3N"; only accept numeric output
# and otherwise fall back to whole-second resolution (documented, never NaN).
now_ms() {
  local v
  v=$(date +%s%3N 2>/dev/null || true)
  if [[ "$v" =~ ^[0-9]{13,}$ ]]; then
    echo "$v"
  else
    v=$(date +%s 2>/dev/null || true)
    [[ "$v" =~ ^[0-9]+$ ]] || v=0
    echo $((v * 1000))
  fi
}
now_iso() {
  local v
  v=$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ" 2>/dev/null || true)
  if [[ "$v" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$ ]]; then
    echo "$v"
  else
    date -u +"%Y-%m-%dT%H:%M:%SZ"
  fi
}

# === Execution Metadata Collection ===
EXECUTION_START=$(now_iso)
EXECUTION_START_MS=$(now_ms)
EXECUTION_HOSTNAME=$(hostname 2>/dev/null || echo "unknown")
EXECUTION_WORKSPACE=$(pwd)

# === Tool Metadata Extraction ===
# Extract hhfab version
HHFAB_VERSION=$(hhfab --version 2>/dev/null | head -1 || echo "unknown")

# Extract git SHA if available (from hhfab --version or env var)
HHFAB_GIT_SHA=${HHFAB_GIT_SHA:-$(hhfab --version 2>/dev/null | grep -oE '[0-9a-f]{40}' | head -1 || echo "")}
HHFAB_GIT_SHORT=""
if [[ -n "$HHFAB_GIT_SHA" ]]; then
  HHFAB_GIT_SHORT="${HHFAB_GIT_SHA:0:7}"
fi

# Container digest from env var (set by Demon or CI)
HHFAB_CONTAINER_DIGEST=${HHFAB_CONTAINER_DIGEST:-${HHFAB_IMAGE_DIGEST:-""}}

# Platform detection
PLATFORM="$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo 'unknown')/$(uname -m 2>/dev/null | sed 's/x86_64/amd64/; s/aarch64/arm64/' || echo 'unknown')"

# === Parse Input: Single vs Multi-topology Mode ===
declare -a TOPOLOGIES
MATRIX_ENABLED=false

# Check for HHFAB_MATRIX (newline or comma-separated list)
if [[ -n "${HHFAB_MATRIX:-}" ]]; then
  MATRIX_ENABLED=true
  # Parse matrix: handle both newline-separated and comma-separated
  if [[ "$HHFAB_MATRIX" =~ $'\n' ]]; then
    # Newline-separated
    mapfile -t TOPOLOGIES < <(printf '%s\n' "$HHFAB_MATRIX" | sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d')
  else
    # Comma-separated
    IFS=',' read -ra TOPOLOGIES <<< "$HHFAB_MATRIX"
  fi
elif [[ -f "fab.yaml" ]]; then
  # Single topology mode (backward compat: validate current directory)
  TOPOLOGIES=(".")
  MATRIX_ENABLED=false
else
  # No topology specified and no fab.yaml
  echo '{"status":"failed","error":"No topology specified (HHFAB_MATRIX) and no fab.yaml found"}' > "${ARTIFACT_DIR}/summary.json"
  exit 1
fi

# Validate topology count
if [[ ${#TOPOLOGIES[@]} -eq 0 ]]; then
  echo '{"status":"failed","error":"Empty topology list"}' > "${ARTIFACT_DIR}/summary.json"
  exit 1
fi

if [[ ${#TOPOLOGIES[@]} -gt $MAX_TOPOLOGIES ]]; then
  echo "{\"status\":\"failed\",\"error\":\"Too many topologies (${#TOPOLOGIES[@]} > $MAX_TOPOLOGIES)\"}" > "${ARTIFACT_DIR}/summary.json"
  exit 1
fi

# === Parallel Validation Execution ===
declare -a PIDS

echo "[hoss-validate] Starting validation: ${#TOPOLOGIES[@]} topology/topologies, concurrency=$CONCURRENCY"

for i in "${!TOPOLOGIES[@]}"; do
  topology="${TOPOLOGIES[$i]}"

  # Create per-target artifact directory
  # Clear anything from a previous invocation so a stale result.json can never
  # stand in for a crashed current worker.
  target_dir="${ARTIFACT_DIR}/target-$i"
  rm -rf "$target_dir"
  mkdir -p "$target_dir"

  # Launch validation in background
  (
    target_start_ms=$(now_ms)

    # Compute topology checksum (if it's a file)
    topology_checksum=""
    if [[ -f "$topology" ]]; then
      topology_checksum=$(sha256sum "$topology" 2>/dev/null | awk '{print "sha256:" $1}' || echo "")
    fi

    # Run hhfab validation
    validation_log="$target_dir/validation.log"
    validation_status=0

    if [[ "$topology" == "." ]]; then
      # Current directory mode (fab.yaml in current dir)
      # Each required command must succeed: inside an `|| ...` list errexit is
      # disabled, so propagate every failure explicitly.
      (
        hhfab init --dev || exit $?
        hhfab vlab gen || exit $?
        hhfab validate || exit $?
      ) >> "$validation_log" 2>&1 || validation_status=$?
    else
      # Topology file mode: every counted success needs a real hhfab run (exit 0).
      # The tool's contract is a workdir (fab.yaml + wiring includes); a single
      # file is validated by including it as wiring in an isolated scratch dir.
      echo "[target-$i] Validating: $topology" >> "$validation_log"
      if [[ ! -f "$topology" ]]; then
        echo "[target-$i] ERROR: input file not found" >> "$validation_log"; validation_status=2
      elif [[ "$topology" != *.yaml && "$topology" != *.yml ]]; then
        echo "[target-$i] ERROR: unsupported input type (hhfab consumes YAML wiring/topology)" >> "$validation_log"; validation_status=2
      elif ! grep -qvE '^[[:space:]]*(#|$)' "$topology"; then
        echo "[target-$i] ERROR: input has no content (comments/blank only); refusing to count it as validated" >> "$validation_log"; validation_status=2
      elif ! command -v hhfab >/dev/null 2>&1; then
        echo "[target-$i] ERROR: hhfab not found in PATH" >> "$validation_log"; validation_status=127
      else
        scratch=$(mktemp -d "${TMPDIR:-/tmp}/hoss-target-$i-XXXXXX") || { echo "[target-$i] ERROR: cannot create scratch dir" >> "$validation_log"; exit 1; }
        abs_topology="$(cd "$(dirname "$topology")" && pwd)/$(basename "$topology")"
        (
          # errexit is ineffective in an `|| ...` list: check both commands explicitly.
          cd "$scratch" || exit 1
          echo "[target-$i] + hhfab init --dev --wiring $abs_topology"
          hhfab init --dev --wiring "$abs_topology" || exit $?
          echo "[target-$i] + hhfab validate"
          hhfab validate || exit $?
        ) >> "$validation_log" 2>&1 || validation_status=$?
        echo "[target-$i] hhfab exit status: $validation_status" >> "$validation_log"
        rm -rf "$scratch"
      fi
    fi

    target_end_ms=$(now_ms)
    target_execution_time=$((target_end_ms - target_start_ms))

    # Collect artifact paths
    artifact_paths="[]"
    if [[ -d "$target_dir" ]]; then
      artifact_paths=$(find "$target_dir" -type f | sed "s|^$target_dir/||" | jq -R . | jq -s . || echo "[]")
    fi

    # Count only tool-emitted warning levels (ConsoleWriter: optional HH:MM:SS then WRN/WARN
    # at line start); wrapper lines start with '[target-N]' and INF text/paths never match.
    target_warnings=$(grep -cE '^([0-9]{2}:[0-9]{2}:[0-9]{2}[[:space:]]+)?(WRN|WARN)([[:space:]]|$)' "$validation_log" 2>/dev/null || true)
    target_warnings=${target_warnings:-0}
    [[ "$target_warnings" =~ ^[0-9]+$ ]] || target_warnings=0

    # Determine status
    target_status="ok"
    if [[ $validation_status -ne 0 ]]; then
      target_status="failed"
    fi

    # Surface a bounded tail of the target log for failed targets so real tool
    # errors survive in CI output (hhfab output only; no env/credentials dumped).
    if [[ "$target_status" == "failed" && -f "$validation_log" ]]; then
      echo "::group::[target-$i] validation.log tail (failed: $topology)"
      tail -n 40 "$validation_log" | cut -c1-500
      echo "::endgroup::"
    fi

    # Build per-target result JSON
    jq -n \
      --arg path "$topology" \
      --arg status "$target_status" \
      --argjson exec_time "$target_execution_time" \
      --argjson artifact_paths "$artifact_paths" \
      --arg checksum "$topology_checksum" \
      --argjson warn "$target_warnings" \
      '{
        path: $path,
        status: $status,
        validated: (if $status == "ok" then 1 else 0 end),
        warnings: $warn,
        failures: (if $status == "failed" then 1 else 0 end),
        executionTimeMs: $exec_time,
        artifactPaths: $artifact_paths,
        checksum: (if $checksum != "" then $checksum else null end)
      }' > "$target_dir/result.json"

    exit $validation_status
  ) &

  PIDS[$i]=$!

  # Limit concurrency (wait if at limit)
  active_jobs=$(jobs -r | wc -l)
  if [[ $active_jobs -ge $CONCURRENCY ]]; then
    wait -n || true
  fi
done

# Wait for all validations to complete
overall_exit=0
for pid in "${PIDS[@]}"; do
  wait "$pid" || overall_exit=1
done

# === Execution End Timestamp ===
EXECUTION_END=$(now_iso)
EXECUTION_END_MS=$(now_ms)
TOTAL_EXECUTION_TIME=$((EXECUTION_END_MS - EXECUTION_START_MS))

# === Build Tool Metadata JSON ===
TOOL_METADATA=$(jq -n \
  --arg name "hhfab" \
  --arg version "$HHFAB_VERSION" \
  --arg git_sha "$HHFAB_GIT_SHA" \
  --arg git_short "$HHFAB_GIT_SHORT" \
  --arg digest "$HHFAB_CONTAINER_DIGEST" \
  --arg platform "$PLATFORM" \
  '{
    name: $name,
    version: $version,
    gitSha: (if $git_sha != "" then $git_sha else null end),
    gitShort: (if $git_short != "" then $git_short else null end),
    containerDigest: (if $digest != "" then $digest else null end),
    platform: $platform
  }')

# === Build Execution Metadata JSON ===
EXECUTION_METADATA=$(jq -n \
  --arg start "$EXECUTION_START" \
  --arg endtime "$EXECUTION_END" \
  --arg hostname "$EXECUTION_HOSTNAME" \
  --arg workspace "$EXECUTION_WORKSPACE" \
  '{
    startTime: $start,
    endTime: $endtime,
    hostname: $hostname,
    workspace: $workspace
  }')

# === Aggregate Results ===
echo "[hoss-validate] Aggregating results..."

# Collect all per-target results
# Numeric order without relying on sort -V / xargs / find -printf (BusyBox-safe).
# A missing result.json (crashed worker) is simply absent and fails the count check.
target_results='[]'
result_files=()
for i in "${!TOPOLOGIES[@]}"; do
  [[ -f "${ARTIFACT_DIR}/target-$i/result.json" ]] && result_files+=("${ARTIFACT_DIR}/target-$i/result.json")
done
if [[ ${#result_files[@]} -gt 0 ]]; then
  target_results=$(jq -s . "${result_files[@]}")
fi

# Build final aggregated result envelope
jq -n \
  --argjson targets "$target_results" \
  --argjson tool_metadata "$TOOL_METADATA" \
  --argjson execution_metadata "$EXECUTION_METADATA" \
  --argjson matrix_enabled "$MATRIX_ENABLED" \
  --argjson concurrency "$CONCURRENCY" \
  --argjson total_time "$TOTAL_EXECUTION_TIME" \
  --argjson expected "${#TOPOLOGIES[@]}" \
  --argjson overall "$overall_exit" \
  '
  {
    status: (if $overall == 0 and ($targets | length) == $expected and ($targets | all(.status == "ok")) then "ok" else "failed" end),
    validated: ($targets | map(.validated // 0) | add // 0),
    warnings: ($targets | map(.warnings // 0) | add // 0),
    failures: ($targets | map(.failures // 0) | add // 0),
    counts: {
      validated: ($targets | map(.validated // 0) | add // 0),
      warnings: ($targets | map(.warnings // 0) | add // 0),
      failures: ($targets | map(.failures // 0) | add // 0)
    },
    strict: (env.STRICT == "true"),
    tool: $tool_metadata,
    matrix: {
      enabled: $matrix_enabled,
      concurrency: $concurrency,
      executionTimeMs: $total_time,
      targets: $targets
    },
    execution: $execution_metadata,
    image: {
      digest: $tool_metadata.containerDigest
    },
    hhfab: {
      version: $tool_metadata.version
    }
  }
  ' > "${ARTIFACT_DIR}/summary.json"

echo "[hoss-validate] Validation complete"
echo "[hoss-validate] Summary: ${ARTIFACT_DIR}/summary.json"

# Display summary
if command -v jq &>/dev/null; then
  echo ""
  echo "=== Validation Summary ==="
  jq -C '.' "${ARTIFACT_DIR}/summary.json" || cat "${ARTIFACT_DIR}/summary.json"
fi

# Exit with error if any validation failed
if [[ $overall_exit -ne 0 ]]; then
  echo "[hoss-validate] Some validations failed" >&2
  exit $overall_exit
fi

exit 0
