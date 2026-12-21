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

# hhfab is pinned to the exact v0.41.3 binary shipped in the strict image
# (identical sha256), pulled from the public digest-pinned upstream OCI artifact
# with the checksum-pinned oras above. No floating installer, no sudo, no API.
HHFAB_VERSION="${HHFAB_VERSION:-0.41.3}"
hhfab_pinned() { # arch -> "repo manifest-digest blob-sha"
  case "$1" in
    amd64) echo "${HHFAB_REPO:-ghcr.io/githedgehog/fabricator/hhfab-linux-amd64} ${HHFAB_MANIFEST:-sha256:1c45eddc5ebbbc8d34fb66cf824d71f466daf606bfb094ee1e4827efa0761d24} ${HHFAB_BLOB_SHA256:-5917b3b10d1f5e96964faad0c9e6600cb29dcb319d931d4e93a294ba22a01f49}" ;;
    arm64) echo "${HHFAB_REPO:-ghcr.io/githedgehog/fabricator/hhfab-linux-arm64} ${HHFAB_MANIFEST:-sha256:ee3a4bb1defd280d557110e9872c3a86c8f76a6bb5bbb3da0b6f0e85facf3bce} ${HHFAB_BLOB_SHA256:-0786b969b3e6b8c363960a476929375c58807cb48978ecca5c1b2f48881fcfb8}" ;;
    *) return 1 ;;
  esac
}

install_hhfab() {
  local os arch tmp i ok=0 repo manifest want f got found=""
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  [ "$os" = linux ] || die "no pinned hhfab ${HHFAB_VERSION} build for ${os}"
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) arch="$(uname -m)" ;; esac
  read -r repo manifest want < <(hhfab_pinned "$arch") || die "no pinned hhfab ${HHFAB_VERSION} build for linux_${arch}"
  command -v oras >/dev/null 2>&1 || die "oras is required to fetch pinned hhfab"
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" RETURN
  mkdir -p "$tmp/pull"
  for ((i = 1; i <= ATTEMPTS; i++)); do
    echo "[bootstrap] pulling ${repo}@${manifest} (attempt ${i}/${ATTEMPTS})"
    if (cd "$tmp/pull" && timeout 180 oras pull "${repo}@${manifest}" -o "$tmp/pull") >"$tmp/log" 2>&1; then ok=1; break; fi
    tail_log "$tmp/log"
    [ "$i" -lt "$ATTEMPTS" ] && sleep "$RETRY_SLEEP"
  done
  [ "$ok" = 1 ] || die "failed to pull pinned hhfab ${HHFAB_VERSION} after ${ATTEMPTS} attempts"
  # Accept only a pulled file whose sha256 equals the pinned binary digest.
  while IFS= read -r f; do
    got="$(sha256sum "$f" | cut -d' ' -f1)"
    if [ "$got" = "$want" ]; then found="$f"; break; fi
  done < <(find "$tmp/pull" -type f)
  [ -n "$found" ] || die "no pulled file matched pinned hhfab sha256 ${want}"
  install -m 0755 "$found" "$BIN_DIR/hhfab"
  echo "[bootstrap] hhfab ${HHFAB_VERSION} (sha256 ${want}) installed into $BIN_DIR/hhfab"
}

if ! command -v oras >/dev/null 2>&1; then
  echo "[bootstrap] installing oras…"
  install_oras
fi

# Exact semantic-version match: some whitespace-separated token, minus an optional
# leading "v", must equal the pinned version (so 0.41.30 / 0.41.3-rc do not match).
ver_is_pinned() { local t; for t in $1; do [[ "${t#v}" == "${HHFAB_VERSION}" ]] && return 0; done; return 1; }
hhfab_ver() { hhfab --version 2>&1 | head -n 1 || true; }
if command -v hhfab >/dev/null 2>&1; then
  have="$(hhfab_ver)"
  if ver_is_pinned "$have"; then
    echo "[bootstrap] existing hhfab matches pinned ${HHFAB_VERSION}: ${have}"
  else
    # Compat behaviour: never certify a different version as the pinned one.
    # Install the pinned binary into BIN_DIR, which is first on PATH and so
    # shadows the existing one.
    echo "::warning::[bootstrap] existing hhfab ($(command -v hhfab)) reports '${have}', not pinned ${HHFAB_VERSION}; installing pinned binary into $BIN_DIR"
    install_hhfab
  fi
else
  echo "[bootstrap] installing hhfab…"
  install_hhfab
fi

echo "[bootstrap] versions:"
command -v oras  && oras version || true
if command -v hhfab >/dev/null 2>&1; then
  echo "hhfab: $(hhfab_ver)"
  ver_is_pinned "$(hhfab_ver)" || echo "::warning::[bootstrap] active hhfab does not report ${HHFAB_VERSION}: $(command -v hhfab)"
fi
