#!/usr/bin/env bash
set -Eeuo pipefail

# Where to drop tools locally & in GitHub Actions.
BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"
mkdir -p "$BIN_DIR"
export PATH="$BIN_DIR:$PATH"
echo "Using BIN_DIR=$BIN_DIR"

# Root cause of the former "Failed to install oras" (exit 1 in ~0.2s, no detail):
# the upstream https://i.hhdev.io/oras installer ignores BIN_DIR (installs to
# /usr/local/bin via sudo) and resolves the version through the unauthenticated
# GitHub API; under `set -e -o pipefail` a rate-limited/empty response makes its
# `grep | sed` assignment abort silently before its own error message prints.
# oras is therefore installed directly from a pinned release with a pinned
# sha256, with no API lookup. Overrides exist for fixtures only.
ORAS_VERSION="${ORAS_VERSION:-1.3.0}"
ORAS_BASE_URL="${ORAS_BASE_URL:-https://github.com/oras-project/oras/releases/download/v${ORAS_VERSION}}"
HHFAB_INSTALLER_URL="${HHFAB_INSTALLER_URL:-https://i.hhdev.io/hhfab}"
ATTEMPTS="${BOOTSTRAP_ATTEMPTS:-3}"
RETRY_SLEEP="${BOOTSTRAP_RETRY_SLEEP:-2}"

# sha256 of oras_1.3.0_linux_*.tar.gz (from the upstream v1.3.0 checksums file).
oras_pinned_sha() {
  case "$1" in
    linux_amd64) echo "${ORAS_SHA256_LINUX_AMD64:-6cdc692f929100feb08aa8de584d02f7bcc30ec7d88bc2adc2054d782db57c64}" ;;
    linux_arm64) echo "${ORAS_SHA256_LINUX_ARM64:-7649738b48fde10542bcc8b0e9b460ba83936c75fb5be01ee6d4443764a14352}" ;;
    *) return 1 ;;
  esac
}

die() { echo "::error::[bootstrap] $*" >&2; exit 1; }
tail_log() { tail -n 20 "$1" | sed 's/^/[bootstrap]   | /' >&2 || true; }

rate_limit_hint() {
  # Bounded, unauthenticated diagnostic: is the GitHub API rate limiting us?
  curl -sS -m 10 https://api.github.com/rate_limit 2>&1 | grep -E '"(remaining|limit)"|message' | head -n 4 \
    | sed 's/^/[bootstrap]   rate_limit: /' >&2 || true
}

install_oras() {
  local os arch key want tmp dist got
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) arch="$(uname -m)" ;; esac
  key="${os}_${arch}"
  want="$(oras_pinned_sha "$key")" || die "no pinned oras ${ORAS_VERSION} build for ${key}"
  dist="oras_${ORAS_VERSION}_${key}.tar.gz"
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" RETURN
  local i ok=0
  for ((i = 1; i <= ATTEMPTS; i++)); do
    echo "[bootstrap] downloading ${ORAS_BASE_URL}/${dist} (attempt ${i}/${ATTEMPTS})"
    if curl -fsSL -m 120 -o "$tmp/$dist" "${ORAS_BASE_URL}/${dist}" 2>"$tmp/err"; then ok=1; break; fi
    tail_log "$tmp/err"
    [ "$i" -lt "$ATTEMPTS" ] && sleep "$RETRY_SLEEP"
  done
  [ "$ok" = 1 ] || { rate_limit_hint; die "failed to download oras ${ORAS_VERSION} after ${ATTEMPTS} attempts"; }
  got="$(sha256sum "$tmp/$dist" | cut -d' ' -f1)"
  [ "$got" = "$want" ] || die "oras sha256 mismatch for ${dist}: expected ${want}, got ${got}"
  mkdir -p "$tmp/x"
  tar -xzf "$tmp/$dist" -C "$tmp/x" oras || die "failed to extract oras from ${dist}"
  install -m 0755 "$tmp/x/oras" "$BIN_DIR/oras"
  echo "[bootstrap] oras ${ORAS_VERSION} installed into $BIN_DIR/oras"
}

install_hhfab() {
  # Upstream installer defaults to sudo + /usr/local/bin; force BIN_DIR, no sudo.
  local tmp i ok=0
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" RETURN
  for ((i = 1; i <= ATTEMPTS; i++)); do
    echo "[bootstrap] installing hhfab via ${HHFAB_INSTALLER_URL} (attempt ${i}/${ATTEMPTS})"
    if curl -fsSL -m 60 -o "$tmp/install.sh" "$HHFAB_INSTALLER_URL" 2>"$tmp/log" \
      && INSTALL_DIR="$BIN_DIR" USE_SUDO=false bash "$tmp/install.sh" >"$tmp/log" 2>&1; then
      ok=1; break
    fi
    tail_log "$tmp/log"
    [ "$i" -lt "$ATTEMPTS" ] && sleep "$RETRY_SLEEP"
  done
  [ "$ok" = 1 ] || { rate_limit_hint; die "failed to install hhfab after ${ATTEMPTS} attempts"; }
  [ -x "$BIN_DIR/hhfab" ] || die "hhfab installer succeeded but $BIN_DIR/hhfab is missing"
  tail_log "$tmp/log"
}

if ! command -v oras >/dev/null 2>&1; then
  echo "[bootstrap] installing oras…"
  install_oras
fi

if ! command -v hhfab >/dev/null 2>&1; then
  echo "[bootstrap] installing hhfab…"
  install_hhfab
fi

echo "[bootstrap] versions:"
command -v oras  && oras version || true
command -v hhfab && hhfab version || true
