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
# hhfab stub installer honouring INSTALL_DIR/USE_SUDO like upstream
cat > "$WORK/hhfab-ok.sh" <<'S'
#!/usr/bin/env bash
[ "$USE_SUDO" = false ] || exit 3
printf '#!/bin/sh\necho hhfab fake\n' > "$INSTALL_DIR/hhfab"; chmod +x "$INSTALL_DIR/hhfab"
S
printf '#!/usr/bin/env bash\necho "Failed to install hhfab"; exit 1\n' > "$WORK/hhfab-bad.sh"

# 1. success: oras + hhfab land in BIN_DIR (not /usr/local/bin)
check run ok "ORAS_SHA256_LINUX_${V}=$SHA" "HHFAB_INSTALLER_URL=file://$WORK/hhfab-ok.sh" >"$WORK/ok.log" 2>&1
check test -x "$WORK/bin-ok/oras"
check test -x "$WORK/bin-ok/hhfab"
check grep -q "oras 1.3.0 installed into $WORK/bin-ok/oras" "$WORK/ok.log"

# 2. checksum mismatch must fail and install nothing
if run bad "ORAS_SHA256_LINUX_${V}=$(printf '0%.0s' {1..64})" "HHFAB_INSTALLER_URL=file://$WORK/hhfab-ok.sh" >"$WORK/bad.log" 2>&1; then
  echo "FAIL: sha mismatch succeeded" >&2; fail=1; fi
check grep -q "sha256 mismatch" "$WORK/bad.log"
check test ! -e "$WORK/bin-bad/oras"

# 3. download failure fails with bounded diagnostic and retries
if run dl "ORAS_SHA256_LINUX_${V}=$SHA" "ORAS_BASE_URL=file://$WORK/missing" "HHFAB_INSTALLER_URL=file://$WORK/hhfab-ok.sh" >"$WORK/dl.log" 2>&1; then
  echo "FAIL: download failure succeeded" >&2; fail=1; fi
check grep -q "attempt 2/2" "$WORK/dl.log"
check grep -q "failed to download oras" "$WORK/dl.log"

# 4. hhfab installer failure is not ignored, output tail retained
if run hh "ORAS_SHA256_LINUX_${V}=$SHA" "HHFAB_INSTALLER_URL=file://$WORK/hhfab-bad.sh" >"$WORK/hh.log" 2>&1; then
  echo "FAIL: hhfab failure succeeded" >&2; fail=1; fi
check grep -q "Failed to install hhfab" "$WORK/hh.log"
check grep -q "failed to install hhfab after 2 attempts" "$WORK/hh.log"

if [ "$fail" = 0 ]; then echo PASS; else exit 1; fi
