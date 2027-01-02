#!/bin/bash
# Build the jumpbox image archive (the single `jumpbox-image` artifact). Maintainer-side; run on a build machine, NOT the appliance.
# usage: build-image.sh PINS_FILE OUT_TAR
# The ONE archive contains exactly TWO images, each built from its own production Containerfile:
#   localhost/hoss-jumpbox:appliance  (Containerfile        : backend / legacy single-pod jumpbox)
#   localhost/hoss-front:appliance    (Containerfile.front  : frontend broker + auth sshd)
# PINS_FILE (shell vars, supplied by the lead; this script never invents or fetches pins):
#   BASE_IMAGE=name@sha256:<64hex>          digest-pinned base (used for both images)
#   KUBECTL_FILE=/path/kubectl   KUBECTL_SHA256=<64hex>
#   HHFCTL_FILE=/path/hhfctl     HHFCTL_SHA256=<64hex>
# Nothing is pushed anywhere. The archive is written only after BOTH builds succeeded, via a temp file renamed into place, so a
# partial archive is never left at OUT_TAR. The output tar's own sha256 is the pin recorded in hossfab.yaml.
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
BACK_SRC=(Containerfile sshd_config entrypoint.sh hoss-session sshd_config.backend hoss-backend-entry)
FRONT_SRC=(Containerfile.front sshd_config.front hoss_broker.py hoss_front_stage.py hoss_front_entry.py hoss_front_client.py)
for f in "${BACK_SRC[@]}" "${FRONT_SRC[@]}"; do [ -f "$HERE/$f" ] || { echo "missing build source: $f" >&2; exit 4; }; done
ctx_back=""; ctx_front=""; tmp_out=""
trap 'rm -rf "$ctx_back" "$ctx_front"; [ -z "$tmp_out" ] || rm -f "$tmp_out"' EXIT
ctx_back=$(mktemp -d); ctx_front=$(mktemp -d)
mkdir "$ctx_back/tools"
for f in "${BACK_SRC[@]}"; do cp "$HERE/$f" "$ctx_back/"; done
cp "$KUBECTL_FILE" "$ctx_back/tools/kubectl"; cp "$HHFCTL_FILE" "$ctx_back/tools/hhfctl"
for f in "${FRONT_SRC[@]}"; do cp "$HERE/$f" "$ctx_front/"; done
tag_back=localhost/hoss-jumpbox:appliance
tag_front=localhost/hoss-front:appliance
docker build --build-arg "BASE_IMAGE=$BASE_IMAGE" -f "$ctx_back/Containerfile" -t "$tag_back" "$ctx_back"
docker build --build-arg "BASE_IMAGE=$BASE_IMAGE" -f "$ctx_front/Containerfile.front" -t "$tag_front" "$ctx_front"
tmp_out=$(mktemp "$out.tmp.XXXXXX")
docker save "$tag_back" "$tag_front" -o "$tmp_out"
[ -s "$tmp_out" ] || { echo "docker save produced an empty archive" >&2; exit 5; }
mv -f "$tmp_out" "$out"; tmp_out=""
echo "jumpbox-image (images: $tag_back $tag_front) sha256: $(sha256sum "$out" | cut -d' ' -f1)"
