#!/usr/bin/env bash
# Fixture test for scripts/tool-bootstrap.sh using local file:// artifacts.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
fail=0
check() { if ! "$@"; then echo "FAIL: $*" >&2; fail=1; fi; }

case "$(uname -m)" in x86_64) A=amd64; V=AMD64 ;; aarch64|arm64) A=arm64; V=ARM64 ;; *) echo "SKIP arch"; exit 0 ;; esac
mkdir -p "$WORK/rel" "$WORK/pkg" "$WORK/home"
printf '#!/bin/sh\necho "oras fake"\n' > "$WORK/pkg/oras"; chmod +x "$WORK/pkg/oras"
tar -czf "$WORK/rel/oras_1.3.0_linux_${A}.tar.gz" -C "$WORK/pkg" oras
SHA="$(sha256sum "$WORK/rel/oras_1.3.0_linux_${A}.tar.gz" | cut -d' ' -f1)"
# Minimal PATH so a real oras/hhfab on the host is not picked up.
SYS="/usr/bin:/bin"
run() { # name, extra env...
  local b="$WORK/bin-$1"; shift
  mkdir -p "$b"
  env -i PATH="$SYS" HOME="$WORK/home" BIN_DIR="$b" BOOTSTRAP_ATTEMPTS=2 BOOTSTRAP_RETRY_SLEEP=0 \
    ORAS_BASE_URL="file://$WORK/rel" "$@" bash "$ROOT/scripts/tool-bootstrap.sh"
}
# Controlled STUB artifacts (not live proof): the oras stub shipped in the tarball
# emulates `oras pull REF -o DIR` by copying $FAKE_PULL_SRC into DIR, or failing.
ORASSTUB='#!/bin/sh
case "$1" in
  version) echo "oras fake"; exit 0 ;;
  pull) [ -z "$FAKE_PULL_FAIL" ] || { echo "denied: pull failed" >&2; exit 1; }
        out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
        cp "$FAKE_PULL_SRC" "$out/hhfab"; exit 0 ;;
esac'
printf '%s\n' "$ORASSTUB" > "$WORK/pkg/oras"; chmod +x "$WORK/pkg/oras"
tar -czf "$WORK/rel/oras_1.3.0_linux_${A}.tar.gz" -C "$WORK/pkg" oras
SHA="$(sha256sum "$WORK/rel/oras_1.3.0_linux_${A}.tar.gz" | cut -d' ' -f1)"
printf '#!/bin/sh\necho "hhfab version v0.41.3"\n' > "$WORK/hhfab-stub"; chmod +x "$WORK/hhfab-stub"
HSHA="$(sha256sum "$WORK/hhfab-stub" | cut -d' ' -f1)"
BADSHA="$(printf '0%.0s' {1..64})"
COMMON=("ORAS_SHA256_LINUX_${V}=$SHA" "FAKE_PULL_SRC=$WORK/hhfab-stub" "HHFAB_BLOB_SHA256=$HSHA")

# 1. success: oras + sha-verified pinned hhfab land in BIN_DIR
check run ok "${COMMON[@]}" >"$WORK/ok.log" 2>&1
check test -x "$WORK/bin-ok/oras"
check test -x "$WORK/bin-ok/hhfab"
check grep -q "oras 1.3.0 installed into $WORK/bin-ok/oras" "$WORK/ok.log"
check grep -q "hhfab 0.41.3 (sha256 $HSHA) installed" "$WORK/ok.log"
check grep -q "hhfab: hhfab version v0.41.3" "$WORK/ok.log"

# 2. oras checksum mismatch must fail and install nothing
if run bad "${COMMON[@]}" "ORAS_SHA256_LINUX_${V}=$BADSHA" >"$WORK/bad.log" 2>&1; then
  echo "FAIL: sha mismatch succeeded" >&2; fail=1; fi
check grep -q "sha256 mismatch" "$WORK/bad.log"
check test ! -e "$WORK/bin-bad/oras"

# 3. oras download failure fails with bounded diagnostic and retries
if run dl "${COMMON[@]}" "ORAS_BASE_URL=file://$WORK/missing" >"$WORK/dl.log" 2>&1; then
  echo "FAIL: download failure succeeded" >&2; fail=1; fi
check grep -q "attempt 2/2" "$WORK/dl.log"
check grep -q "failed to download oras" "$WORK/dl.log"

# 4. hhfab pull failure is not ignored, retried, output tail retained
if run hh "${COMMON[@]}" FAKE_PULL_FAIL=1 >"$WORK/hh.log" 2>&1; then
  echo "FAIL: hhfab pull failure succeeded" >&2; fail=1; fi
check grep -q "denied: pull failed" "$WORK/hh.log"
check grep -q "failed to pull pinned hhfab 0.41.3 after 2 attempts" "$WORK/hh.log"
check test ! -e "$WORK/bin-hh/hhfab"

# 5. hhfab binary checksum mismatch installs nothing
if run hs "${COMMON[@]}" "HHFAB_BLOB_SHA256=$BADSHA" >"$WORK/hs.log" 2>&1; then
  echo "FAIL: hhfab sha mismatch succeeded" >&2; fail=1; fi
check grep -q "no pulled file matched pinned hhfab sha256" "$WORK/hs.log"
check test ! -e "$WORK/bin-hs/hhfab"

# 6. unsupported arch fails closed (oras pre-provided on PATH, uname faked)
mkdir -p "$WORK/fake6"
cp "$WORK/pkg/oras" "$WORK/fake6/oras"
printf '#!/bin/sh\ncase "$1" in -m) echo riscv64;; -s) echo Linux;; *) echo Linux;; esac\n' > "$WORK/fake6/uname"; chmod +x "$WORK/fake6/uname"
if run ua "PATH=$WORK/fake6:$SYS" "${COMMON[@]}" >"$WORK/ua.log" 2>&1; then
  echo "FAIL: unsupported arch succeeded" >&2; fail=1; fi
check grep -q "no pinned hhfab 0.41.3 build for linux_riscv64" "$WORK/ua.log"
check test ! -e "$WORK/bin-ua/hhfab"

# 7. existing hhfab: mismatched version is reported and shadowed; matching is kept
mkdir -p "$WORK/ex-old" "$WORK/ex-ok"
cp "$WORK/pkg/oras" "$WORK/ex-old/oras"; cp "$WORK/pkg/oras" "$WORK/ex-ok/oras"
printf '#!/bin/sh\necho "hhfab version v0.52.3"\n' > "$WORK/ex-old/hhfab"; chmod +x "$WORK/ex-old/hhfab"
cp "$WORK/hhfab-stub" "$WORK/ex-ok/hhfab"
check run mm "PATH=$WORK/ex-old:$SYS" "${COMMON[@]}" >"$WORK/mm.log" 2>&1
check grep -q "::warning::.*v0.52.3.*not pinned 0.41.3" "$WORK/mm.log"
check grep -q "hhfab: hhfab version v0.41.3" "$WORK/mm.log"
check test -x "$WORK/bin-mm/hhfab"
check run mt "PATH=$WORK/ex-ok:$SYS" "${COMMON[@]}" >"$WORK/mt.log" 2>&1
check grep -q "existing hhfab matches pinned 0.41.3" "$WORK/mt.log"
check test ! -e "$WORK/bin-mt/hhfab"

# 8. lookalike versions (0.41.30, 0.41.3-rc1) must not be certified as pinned
for lk in 0.41.30 0.41.3-rc1; do
  d="$WORK/ex-lk-$lk"; mkdir -p "$d"; cp "$WORK/pkg/oras" "$d/oras"
  printf '#!/bin/sh\necho "hhfab version v%s"\n' "$lk" > "$d/hhfab"; chmod +x "$d/hhfab"
  check run "lk-$lk" "PATH=$d:$SYS" "${COMMON[@]}" >"$WORK/lk-$lk.log" 2>&1
  check grep -q "::warning::.*not pinned 0.41.3" "$WORK/lk-$lk.log"
  check test -x "$WORK/bin-lk-$lk/hhfab"
done

if [ "$fail" = 0 ]; then echo PASS; else exit 1; fi
