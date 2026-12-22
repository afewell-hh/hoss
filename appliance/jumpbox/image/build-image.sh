#!/bin/bash
# Build the jumpbox image tar (the `jumpbox-image` artifact). Maintainer-side; run on a build machine, NOT the appliance.
# usage: build-image.sh PINS_FILE OUT_TAR
# PINS_FILE (shell vars, supplied by the lead; this script never invents or fetches pins):
#   BASE_IMAGE=name@sha256:<64hex>          digest-pinned base
#   KUBECTL_FILE=/path/kubectl   KUBECTL_SHA256=<64hex>
#   HHFCTL_FILE=/path/hhfctl     HHFCTL_SHA256=<64hex>
# Nothing is pushed anywhere. The output tar's own sha256 is the pin recorded in hossfab.yaml.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 PINS_FILE OUT_TAR" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd); pins=$1; out=$2
# shellcheck disable=SC1090
. "$pins"
for v in BASE_IMAGE KUBECTL_FILE KUBECTL_SHA256 HHFCTL_FILE HHFCTL_SHA256; do [ -n "${!v:-}" ] || { echo "pins file missing $v" >&2; exit 2; }; done
[[ $BASE_IMAGE =~ @sha256:[0-9a-f]{64}$ ]] || { echo "BASE_IMAGE must be digest pinned (name@sha256:...)" >&2; exit 2; }
for t in KUBECTL HHFCTL; do
  f=${t}_FILE; s=${t}_SHA256
  got=$(sha256sum "${!f}" | cut -d' ' -f1)
  [ "$got" = "${!s}" ] || { echo "$t digest mismatch: refusing to build" >&2; exit 3; }
done
ctx=$(mktemp -d); trap 'rm -rf "$ctx"' EXIT
mkdir "$ctx/tools"; cp "$HERE/Containerfile" "$HERE/sshd_config" "$HERE/entrypoint.sh" "$HERE/hoss-session" "$HERE/sshd_config.backend" "$HERE/hoss-backend-entry" "$ctx/"
cp "$KUBECTL_FILE" "$ctx/tools/kubectl"; cp "$HHFCTL_FILE" "$ctx/tools/hhfctl"
tag=localhost/hoss-jumpbox:appliance
docker build --build-arg "BASE_IMAGE=$BASE_IMAGE" -f "$ctx/Containerfile" -t "$tag" "$ctx"
docker save "$tag" -o "$out"
echo "jumpbox-image sha256: $(sha256sum "$out" | cut -d' ' -f1)"
