"""Assemble the offline apps bundle: charts, rendered manifests, image archives, node scripts, manifest + checksums.

Layout (relative to the bundle root, shipped to /var/lib/hoss/apps on the node by the installer integration):
  BUNDLE.json  SHA256SUMS  inventory.json  charts/*.tgz  manifests/*.yaml  images/<name>.tar  bin/*  systemd/hoss-apps.service
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile

from .errors import AppsError
from . import safefs
from . import render as rnd
from .inventory import DIGEST_RE, image_by_name

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_MANIFESTS = ("00-namespaces.yaml",)  # no Loki NodePort: Loki is ClusterIP-only (see docs/appliance/APPS.md section 3)
NODE_FILES = {"scripts/hoss-apps-install.sh": "bin/hoss-apps-install.sh", "scripts/hoss-apps-health.sh": "bin/hoss-apps-health.sh", "scripts/hoss-apps-proof.sh": "bin/hoss-apps-proof.sh",
              "scripts/hoss-apps.service": "systemd/hoss-apps.service"}


MAX_ARCHIVE_MEMBERS = 4096   # tar members in a cached image archive (index + manifest + config + layers)
MAX_MANIFEST_BYTES = 4 << 20  # image manifests are a few KiB
MAX_LAYERS = 512


def _prescan_tar_headers(archive, bad):
    """Walk the raw 512-byte tar headers BEFORE tarfile parses anything, with O(1) memory. Every entry (directories included)
    counts toward MAX_ARCHIVE_MEMBERS, and only plain files and directories (typeflag '0', NUL, '5') are allowed, so the
    variable-size GNU long-name/pax/sparse headers that tarfile would read fully into memory are refused up front."""
    count = 0
    with open(archive, "rb") as f:
        total = os.fstat(f.fileno()).st_size
        pos = 0
        while pos + 512 <= total:
            f.seek(pos)
            h = f.read(512)
            if h == b"\0" * 512:
                break
            count += 1
            if count > MAX_ARCHIVE_MEMBERS:
                raise bad(f"more than {MAX_ARCHIVE_MEMBERS} archive entries")
            if h[156:157] not in (b"0", b"\0", b"5"):
                raise bad("archive has an entry type other than a plain file or directory (extended, link, device or sparse headers are refused)")
            if h[124] & 0x80:
                raise bad("archive entry size uses a non-octal encoding")
            try:
                size = int(h[124:136].split(b"\0")[0].strip() or b"0", 8)
            except ValueError:
                raise bad("archive entry has a malformed size")
            if (h[156:157] == b"5" or (h[156:157] == b"\0" and h[0:100].split(b"\0")[0].endswith(b"/"))) and size != 0:
                raise bad("archive directory entry has a nonzero size (tarfile would not skip the payload; passes would desynchronize)")
            pos += 512 + (size + 511) // 512 * 512
            if pos > total + 511:
                raise bad("archive entry runs past the end of the archive")


def _sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def trusted_platform_digest(index_raw, pin, svc="bundle"):
    """linux/amd64 manifest digest, derived ONLY from raw index bytes whose sha256 equals the inventory pin."""
    if _sha(index_raw) != pin:
        raise AppsError(svc, f"index content does not hash to the pinned digest {pin[:19]}...")
    try:
        doc = json.loads(index_raw)
    except ValueError:
        raise AppsError(svc, "pinned index is not valid JSON")
    if "manifests" not in doc:      # the pin is itself a single-platform image manifest
        return pin
    cand = [m for m in doc["manifests"] if (m.get("platform") or {}).get("os") == "linux"
            and (m.get("platform") or {}).get("architecture") == "amd64"]
    if len(cand) != 1 or not DIGEST_RE.match(cand[0].get("digest", "")):
        raise AppsError(svc, "pinned index has no unique linux/amd64 manifest")
    return cand[0]["digest"]


class ArchiveBoundError(safefs.SnapshotRefused):
    """The trusted size bound for a cached archive could not be established from the archive's pinned platform manifest."""


# One pinned image's snapshot is bounded by its verified descriptor sizes; this is the explicit CUMULATIVE ceiling for every
# snapshot build() holds at once (the nine pinned images are a few GiB in total; see docs/appliance/APPS.md section 12.5).
DEFAULT_SNAPSHOT_BUDGET = 16 << 30


def snapshot_budget_limit():
    v = os.environ.get("HOSSAPPS_SNAPSHOT_BUDGET_BYTES")
    try:
        n = int(v) if v else DEFAULT_SNAPSHOT_BUDGET
    except ValueError:
        raise AppsError("bundle", "HOSSAPPS_SNAPSHOT_BUDGET_BYTES must be an integer byte count")
    if n <= 0:
        raise AppsError("bundle", "HOSSAPPS_SNAPSHOT_BUDGET_BYTES must be positive")
    return n


def _pad512(n):
    return (n + 511) // 512 * 512


def archive_size_bound(f, total, index_raw, pin, svc="bundle", label="archive"):
    """Largest size an honest cached archive for `pin` can have, derived ONLY from trusted data.

    `index_raw` hashes to the inventory pin, so the platform manifest digest (and its size) are trusted. The manifest bytes are
    located by walking raw tar headers through the already-open, pinned, regular-file descriptor `f` (bounded: at most
    MAX_ARCHIVE_MEMBERS headers, no payload is read except the one manifest member, at most MAX_MANIFEST_BYTES) and are accepted
    only if they hash to the trusted platform digest. The config/layer sizes in that verified manifest then give the bound, plus a
    fixed, strictly bounded tar overhead. Sizes claimed by the unverified archive are never used."""
    plat, msize = platform_descriptor(index_raw, pin, svc)

    def bad(why):
        return ArchiveBoundError(svc, f"image archive {label} does not match pin {pin[:19]}...: {why}")
    limit = msize if msize is not None else MAX_MANIFEST_BYTES
    want = ("blobs/sha256/" + plat.split(":", 1)[1]).encode()
    pos = count = 0
    mraw = None
    while pos + 512 <= total:
        f.seek(pos)
        h = f.read(512)
        if len(h) < 512 or h == b"\0" * 512:
            break
        count += 1
        if count > MAX_ARCHIVE_MEMBERS:
            raise bad(f"more than {MAX_ARCHIVE_MEMBERS} archive entries")
        if h[156:157] not in (b"0", b"\0", b"5") or h[124] & 0x80:
            raise bad("archive has an unsupported entry type or size encoding")
        try:
            size = int(h[124:136].split(b"\0")[0].strip() or b"0", 8)
        except ValueError:
            raise bad("archive entry has a malformed size")
        if h[0:100].split(b"\0")[0] == want:
            if h[156:157] == b"5" or size > limit or (msize is not None and size != msize):
                raise bad("platform manifest entry does not have the size the pinned index states")
            mraw = f.read(size)
            if len(mraw) != size:
                raise bad("platform manifest entry is truncated")
            break
        pos += 512 + _pad512(size)
    if mraw is None:
        raise bad("manifest blob missing")
    if _sha(mraw) != plat:
        raise bad("manifest blob content hash mismatch")
    return manifest_bound(mraw, bad)


def manifest_bound(mraw, bad):
    """Archive-size bound from already-verified platform manifest bytes (descriptor sizes + fixed tar overhead)."""
    try:
        m = json.loads(mraw)
        layers = list(m["layers"])
        sizes = [d["size"] for d in [m["config"]] + layers]
    except (ValueError, KeyError, TypeError):
        raise bad("platform manifest has no usable config/layers/sizes")
    if len(layers) > MAX_LAYERS or not all(type(s) is int and 0 <= s < (1 << 40) for s in sizes):
        raise bad("platform manifest has too many layers or malformed descriptor sizes")
    blobs = sum(512 + _pad512(s) for s in sizes)
    overhead = (512 + _pad512(len(mraw))) + (512 + _pad512(MAX_INDEX_BYTES)) + 1024 + MAX_ARCHIVE_MEMBERS * 512 + 1024 + 10240
    return blobs + overhead


def platform_descriptor(index_raw, pin, svc="bundle"):
    """(platform digest, its descriptor size or None) from the index bytes that hash to the pin."""
    plat = trusted_platform_digest(index_raw, pin, svc)
    doc = json.loads(index_raw)
    for m in doc.get("manifests") or []:
        if m.get("digest") == plat and type(m.get("size")) is int and 0 < m["size"] <= MAX_MANIFEST_BYTES:
            return plat, m["size"]
    return plat, None


def verify_archive(archive, index_raw, pin, svc="bundle"):
    """Verify an oci-archive against the pinned index digest: its single manifest must be the pin's linux/amd64 entry and
    every blob (manifest, config, layers) must exist in the archive and hash to the digest named by that manifest.
    Nothing is trusted from the archive itself. Returns the platform manifest digest."""
    plat = trusted_platform_digest(index_raw, pin, svc)

    def bad(why):
        return AppsError(svc, f"image archive {os.path.basename(archive)} does not match pin {pin[:19]}...: {why}")
    try:
        # "r:" = plain uncompressed tar only: a compressed archive could expand far beyond the snapshot ceiling.
        _prescan_tar_headers(archive, bad)
        with tarfile.open(archive, "r:") as t:
            members = {}
            for ti in iter(t.next, None):       # prescan already bounded the entry count and refused extended/sparse headers
                if len(members) >= MAX_ARCHIVE_MEMBERS:
                    raise bad(f"more than {MAX_ARCHIVE_MEMBERS} archive members")
                if ti.isdir():
                    continue
                if not ti.isreg() or ti.issparse():
                    raise bad(f"member {ti.name[:60]!r} is not a plain regular file (links, devices and sparse files are refused)")
                if ti.name in members:
                    raise bad(f"duplicate member {ti.name[:60]!r}")
                members[ti.name] = ti

            def blob(d):
                ti = members.get("blobs/sha256/" + d.split(":", 1)[1])
                return t.extractfile(ti) if ti is not None else None

            def read_meta(ti, what, limit):
                if ti.size > limit:
                    raise bad(f"{what} is {ti.size} bytes, over the {limit} byte limit")
                with t.extractfile(ti) as mf:
                    data = mf.read(limit + 1)   # bounded read even if the header size lied
                if len(data) > limit:
                    raise bad(f"{what} is over the {limit} byte limit")
                return data
            if "index.json" not in members:
                raise bad("index.json missing")
            ms = json.loads(read_meta(members["index.json"], "index.json", MAX_INDEX_BYTES)).get("manifests") or []
            if len(ms) != 1 or ms[0].get("digest") != plat:
                raise bad("archive manifest is not the pinned linux/amd64 manifest")
            mti = members.get("blobs/sha256/" + plat.split(":", 1)[1])
            if mti is None:
                raise bad("manifest blob missing")
            mraw = read_meta(mti, "manifest blob", MAX_MANIFEST_BYTES)
            if _sha(mraw) != plat:
                raise bad("manifest blob content hash mismatch")
            m = json.loads(mraw)
            if not m.get("config") or not m.get("layers"):
                raise bad("manifest lacks config or layers")
            if len(m["layers"]) > MAX_LAYERS:
                raise bad(f"more than {MAX_LAYERS} layers")
            for d in [m["config"]] + list(m["layers"]):
                dg = d.get("digest", "")
                if not DIGEST_RE.match(dg):
                    raise bad("malformed blob digest")
                f = blob(dg)
                if f is None:
                    raise bad(f"blob {dg[:19]}... missing")
                h = hashlib.sha256()
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
                if "sha256:" + h.hexdigest() != dg:
                    raise bad(f"blob {dg[:19]}... content hash mismatch")
    except AppsError:
        raise
    except (tarfile.TarError, OSError, ValueError, KeyError, AttributeError, TypeError):
        raise bad("not a readable OCI archive")
    return plat


def assemble_oci_archive(src_dir, dest, index_raw, pin, ref, svc="bundle"):
    """Build an oci-archive from a skopeo `dir:` copy WITHOUT altering any manifest/config/layer bytes.

    The platform manifest bytes must hash to the platform digest taken from the pinned index; each blob is copied byte-for-byte
    under its own digest name (verify_archive re-hashes everything afterwards). The manifest descriptor keeps the media type
    the registry served (from the pinned index entry, else the manifest's own mediaType), so Docker-v2 manifests stay Docker-v2."""
    plat = trusted_platform_digest(index_raw, pin, svc)
    doc = json.loads(index_raw)
    mtype = None
    if "manifests" in doc:
        for m in doc["manifests"]:
            if m.get("digest") == plat:
                mtype = m.get("mediaType")

    def bad(why):
        return AppsError(svc, f"downloaded image for pin {pin[:19]}... is unusable: {why}")

    def read(name):
        p = os.path.join(src_dir, name)
        if os.path.islink(p) or not os.path.isfile(p):
            return None
        with open(p, "rb") as f:
            return f.read()
    mraw = read("manifest.json")
    if mraw is None:
        raise bad("skopeo produced no manifest.json")
    if _sha(mraw) != plat:
        raise bad("copied platform manifest is not the pinned linux/amd64 manifest (digest changed during copy)")
    try:
        m = json.loads(mraw)
        descs = [m["config"]] + list(m["layers"])
        digests = [d["digest"] for d in descs]
    except (ValueError, KeyError, TypeError):
        raise bad("platform manifest has no usable config/layers")
    if not all(DIGEST_RE.match(d) for d in digests):
        raise bad("malformed blob digest")
    mtype = mtype or m.get("mediaType") or "application/vnd.oci.image.manifest.v1+json"
    index = json.dumps({"schemaVersion": 2, "manifests": [{
        "mediaType": mtype, "digest": plat, "size": len(mraw),
        "annotations": {"org.opencontainers.image.ref.name": ref, "io.containerd.image.name": ref}}]}).encode()
    layout = b'{"imageLayoutVersion":"1.0.0"}'

    def add_bytes(t, name, data):
        ti = tarfile.TarInfo(name)
        ti.size, ti.mode, ti.mtime = len(data), 0o644, 0
        t.addfile(ti, io.BytesIO(data))
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as out, tarfile.open(fileobj=out, mode="w") as t:
        add_bytes(t, "oci-layout", layout)
        add_bytes(t, "index.json", index)
        add_bytes(t, "blobs/sha256/" + plat.split(":", 1)[1], mraw)
        for d in dict.fromkeys(digests):
            hx = d.split(":", 1)[1]
            p = next((os.path.join(src_dir, n) for n in (hx, "sha256:" + hx) if os.path.isfile(os.path.join(src_dir, n))
                      and not os.path.islink(os.path.join(src_dir, n))), None)
            if p is None:
                raise bad(f"blob {d[:19]}... missing from the download")
            ti = tarfile.TarInfo("blobs/sha256/" + hx)
            ti.size, ti.mode, ti.mtime = os.path.getsize(p), 0o644, 0
            want_size = next((x.get("size") for x in descs if x.get("digest") == d), None)
            if type(want_size) is not int or ti.size > want_size:   # a smaller blob cannot hash to its digest; verify_archive refuses it
                raise bad(f"blob {d[:19]}... is {ti.size} bytes, over the {want_size} the verified manifest states")
            with open(p, "rb") as f:
                t.addfile(ti, f)


def make_stage(cache_dir, svc="bundle"):
    """Builder-private staging directory (fresh 0700 mkdtemp) that is NOT inside the selected cache tree. The cache parent may be
    writable/replaceable by others, so nothing downloaded is ever written below it until it has been verified."""
    stage = tempfile.mkdtemp(prefix="hossapps-stage-")
    real, cache = os.path.realpath(stage), os.path.realpath(cache_dir)
    if real == cache or real.startswith(cache + os.sep):
        shutil.rmtree(stage, ignore_errors=True)
        raise AppsError(svc, "temporary directory lies inside the image cache; set TMPDIR outside the cache")
    return stage


def _publish(src, images_dir, name, svc="bundle"):
    """Publish verified private `src` into the cache via a pinned, ancestor-checked directory fd (see safefs)."""
    safefs.publish(src, images_dir, name, svc)


def _fetch_index(im, svc, stage):
    """Download + verify the pinned index into the private `stage`; returns the verified bytes (the caller publishes them)."""
    repo = im["ref"].rsplit(":", 1)[0]
    r = subprocess.run(["skopeo", "inspect", "--raw", f"docker://{repo}@{im['digest']}"], capture_output=True)
    if r.returncode != 0 or _sha(r.stdout) != im["digest"]:
        raise AppsError(svc, f"cannot fetch a verified index for image {im['ref']}@{im['digest'][:19]}...")
    part = os.path.join(stage, "index.json")
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(r.stdout)
    return r.stdout


MAX_INDEX_BYTES = 1 << 20      # an OCI index is a few KiB; anything bigger in the cache is not one


def _read_cached_index(im, images_dir, idx_name, work, svc):
    """Snapshot the cached index into the private `work` dir; accept it only if it hashes to the inventory pin."""
    dest = os.path.join(work, "cached-index.json")
    try:
        if not safefs.snapshot(images_dir, idx_name, dest, svc, max_bytes=MAX_INDEX_BYTES):
            return None
    except AppsError:
        return None
    with open(dest, "rb") as f:
        raw = f.read()
    os.unlink(dest)
    return raw if _sha(raw) == im["digest"] else None


def _download_bound(dirdst, index_raw, pin, svc):
    plat, _ = platform_descriptor(index_raw, pin, svc)
    p = os.path.join(dirdst, "manifest.json")

    def bad(why):
        return AppsError(svc, f"downloaded image for pin {pin[:19]}... is unusable: {why}")
    if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > MAX_MANIFEST_BYTES:
        raise bad("manifest.json is missing, not a plain file, or oversized")
    with open(p, "rb") as f:
        mraw = f.read()
    if _sha(mraw) != plat:
        raise bad("copied platform manifest is not the pinned linux/amd64 manifest")
    return manifest_bound(mraw, bad)


def _tree_size(root):
    total = 0
    for dp, _, fns in os.walk(root):
        for fn in fns:
            fp = os.path.join(dp, fn)
            if not os.path.islink(fp):
                total += os.path.getsize(fp)
    return total


def fetch_image(im, svc_names, cache_dir, offline, snap_dir=None, budget=None):
    """Return (archive_path, platform_digest, verified_index_bytes). The cache is untrusted: every use re-verifies the archive against the
    inventory pin via the raw index stored beside it (re-hashed against the pin), never against the archive's own claims.

    Cache bytes are read once, through a pinned directory fd (ancestors checked by safefs), into a private snapshot, and the
    snapshot is what gets verified. With `snap_dir` (a builder-private directory) the returned path IS that verified snapshot, so
    later copies never reopen a mutable cache path. Without it the cache path is returned (verification only)."""
    svc = svc_names[0]
    hexd = im["digest"].split(":")[1]
    images_dir = os.path.join(cache_dir, "images")
    name, idx_name = hexd + ".tar", hexd + ".index.json"
    path = os.path.join(images_dir, name)
    own = snap_dir is None
    work = make_stage(cache_dir, svc) if own else snap_dir
    snap = os.path.join(work, name)
    try:
        raw, have, snapped = None, False, False
        if os.path.isdir(images_dir):
            raw = _read_cached_index(im, images_dir, idx_name, work, svc)
            if raw is None:
                # no trusted index => no trusted size bound: only probe for presence (nonblocking, regular file), copy nothing
                have = safefs.snapshot(images_dir, name, None, svc)
            else:
                try:
                    # unsafe ancestors / symlink entry -> AppsError (refused). The size limit is derived from the pinned
                    # platform manifest through the same pinned descriptor, BEFORE any byte is copied or allocated.
                    have = snapped = safefs.snapshot(
                        images_dir, name, snap, svc, budget=budget,
                        bound=lambda f, total: archive_size_bound(f, total, raw, im["digest"], svc, name))
                except safefs.SnapshotRefused:
                    if offline:
                        raise
                    have = True     # online: an oversize/ill-formed cache entry is discarded and refetched, like any bad entry
        if have:
            if raw is not None:
                try:
                    return (path if own else snap), verify_archive(snap, raw, im["digest"], svc), raw
                except AppsError:
                    if offline:
                        raise
            elif offline:
                raise AppsError(svc, f"cached image {im['ref']} has no verifiable pinned index beside it; offline mode forbids refetching")
            if snapped:         # online: discard the unverifiable cache entry and refetch from the pinned digest
                if budget is not None:
                    budget.release(os.path.getsize(snap))
                os.unlink(snap)
        if offline:
            raise AppsError(svc, f"image {im['ref']} absent from cache and offline mode forbids fetching it")
        rnd.require_tool("skopeo", svc)
        os.makedirs(images_dir, exist_ok=True)
        # All downloads go to a private 0700 directory OUTSIDE the cache tree; only verified bytes are published into the cache.
        stage = make_stage(cache_dir, svc)
        try:
            raw = _fetch_index(im, svc, stage)
            tmp = os.path.join(stage, "image.tar")
            repo = im["ref"].rsplit(":", 1)[0]
            # `dir:` stores the platform manifest and blobs byte-for-byte. The `oci-archive:` destination only accepts OCI
            # manifests, so skopeo would convert a Docker-v2 platform manifest and change its digest (the pinned digest could
            # then never match). --preserve-digests makes any attempted conversion a hard error instead of a silent change.
            dirdst = os.path.join(stage, "image-dir")
            r = subprocess.run(["skopeo", "copy", "--quiet", "--preserve-digests", "--override-os", "linux", "--override-arch", "amd64",
                                f"docker://{repo}@{im['digest']}", f"dir:{dirdst}"], capture_output=True, text=True)
            if r.returncode != 0:
                raise AppsError(svc, f"cannot fetch image {im['ref']}@{im['digest'][:19]}...")
            # Descriptor-derived bound from the platform manifest (hash-checked against the pinned index) BEFORE assembling.
            # Residual boundary: skopeo's own `dir:` download cannot be capped through its supported CLI, so the transient
            # download is checked against the bound only after it lands; everything we ourselves allocate (the assembled
            # archive, publication, retained snapshot) is reserved first.
            bound = _download_bound(dirdst, raw, im["digest"], svc)
            dsize = _tree_size(dirdst)
            if dsize > bound:
                raise safefs.SnapshotRefused(svc, f"downloaded image {im['ref']} occupies {dsize} bytes, over the {bound}-byte "
                                                  f"limit derived from its pinned manifest; refused")
            reserved = 0
            if budget is not None:
                # transient stage = download dir + assembled archive (one image at a time, released in finally);
                # the retained snapshot is then charged separately below
                reserved = bound + dsize
                budget.reserve(reserved, svc, f"transient stage for {im['ref']}")
            try:
                assemble_oci_archive(dirdst, tmp, raw, im["digest"], im["ref"], svc)
                plat = verify_archive(tmp, raw, im["digest"], svc)
                asize = os.path.getsize(tmp)
                if asize > bound:
                    raise safefs.SnapshotRefused(svc, f"assembled archive for {im['ref']} is {asize} bytes, over the {bound}-byte limit; refused")
                if not own and budget is not None:
                    budget.reserve(asize, svc, f"retained snapshot of {im['ref']}")
            finally:
                if budget is not None:
                    budget.release(reserved)
            _publish(os.path.join(stage, "index.json"), images_dir, idx_name, svc)
            _publish(tmp, images_dir, name, svc)
            if not own:
                shutil.move(tmp, snap)   # same private filesystem tree; mode 0600 from mkdtemp-owned skopeo output
                os.chmod(snap, 0o600)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        return (path if own else snap), plat, raw
    finally:
        if own:
            shutil.rmtree(work, ignore_errors=True)


def render_front_manifest(inv):
    return inv["front"]["manifest_template"]


def front_manifest_text(inv, plat=None):
    """The front Deployment with the pinned image ref and an image-pin fingerprint (so a digest-only repin rolls the pod).
    With `plat` ({image name: verified platform digest}) the image is digest-qualified (`repo@sha256:...`)."""
    im = image_by_name(inv)[inv["front"]["image"]]
    image = rnd.digest_ref(im["ref"], plat[im["name"]]) if plat and im["name"] in plat else im["ref"]
    with open(os.path.join(inv["_dir"], inv["front"]["manifest_template"])) as f:
        text = f.read()
    pin = rnd.image_pin({"images": [im["name"]]}, inv)
    if "__FRONT_IMAGE__" not in text or "__FRONT_PIN__" not in text:
        raise AppsError("front", "front manifest template lacks its image/pin placeholders")
    return text.replace("__FRONT_IMAGE__", image).replace("__FRONT_PIN__", pin)


def build(inv, out_dir, cache_dir, offline=False, with_images=True):
    """Write the bundle under out_dir (must not exist). Returns the BUNDLE.json dict."""
    if os.path.exists(out_dir):
        raise AppsError("bundle", f"{out_dir} already exists; refusing to overwrite")
    byname = image_by_name(inv)
    svc_of = {}
    for s in inv["services"]:
        for i in s["images"]:
            svc_of.setdefault(i, []).append(s["name"])
    svc_of.setdefault(inv["front"]["image"], []).append("front")
    rendered = {}
    # Do all fallible, network-touching work before creating the output tree.
    for n, s in enumerate(inv["services"]):
        rendered[s["name"]] = rnd.render(s, inv, cache_dir, offline)
    archives = {}
    snap_dir = make_stage(cache_dir, "bundle") if with_images else None   # private snapshots of the verified cache bytes
    budget = safefs.Budget(snapshot_budget_limit())   # cumulative cap over every snapshot retained until the bundle is sealed
    try:
        if with_images:
            for name, im in byname.items():
                archives[name] = fetch_image(im, svc_of[name], cache_dir, offline, snap_dir, budget)
        os.makedirs(out_dir)
    except BaseException:
        if snap_dir:
            shutil.rmtree(snap_dir, ignore_errors=True)
        raise
    try:
        for sub in ("charts", "manifests", "images", "bin", "systemd"):
            os.makedirs(os.path.join(out_dir, sub))
        for m in STATIC_MANIFESTS:
            shutil.copy(os.path.join(inv["_dir"], "manifests", m), os.path.join(out_dir, "manifests", m))
        manifests = {}
        # Platform digests come from the verified pinned index (fetch_image's 2nd element), never from archive claims.
        plat = {n: a[1] for n, a in archives.items()}
        for n, s in enumerate(inv["services"]):
            text, chart_bytes = rendered[s["name"]]
            if plat:
                text = rnd.qualify_image_refs(text, {byname[i]["ref"]: rnd.digest_ref(byname[i]["ref"], plat[i]) for i in s["images"]}, s["name"])
            fn = f"{20 + n * 10}-{s['name']}.yaml"
            with open(os.path.join(out_dir, "manifests", fn), "w") as f:
                f.write(text)
            # Ship the exact verified bytes that were rendered, not a second read of the shared cache.
            with open(os.path.join(out_dir, "charts", f"{s['chart']['name']}-{s['chart']['version']}.tgz"), "wb") as f:
                f.write(chart_bytes)
            manifests[s["name"]] = fn
        front_manifest = render_front_manifest(inv)
        with open(os.path.join(out_dir, front_manifest), "w") as f:
            f.write(front_manifest_text(inv, plat))
        images = {}
        for name, (path, _, raw) in archives.items():
            dst = os.path.join(out_dir, "images", name + ".tar")
            # `path` is the verified private snapshot, not the mutable cache; the copy is 0600 until the bundle is sealed.
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | safefs.NOFOLLOW, 0o600)
            with open(path, "rb") as src, os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            os.chmod(dst, 0o644)
            # Re-verify the bytes actually shipped (closes the check/copy gap); the recorded platform digest is derived
            # from the index that hashes to the inventory pin, never from the archive.
            images[name] = {"archive": f"images/{name}.tar",
                            "platform_manifest_digest": verify_archive(dst, raw, byname[name]["digest"], svc_of[name][0])}
        for src, dst in NODE_FILES.items():
            shutil.copy(os.path.join(inv["_dir"], src), os.path.join(out_dir, dst))
            os.chmod(os.path.join(out_dir, dst), 0o755 if dst.startswith("bin/") else 0o644)
        # Node-side inventory: flat, parseable with jq (no YAML on the node). Contains only pins and public URLs.
        node_inv = {"schema": 1, "static_manifests": [f"manifests/{m}" for m in STATIC_MANIFESTS], "services": [
            {"name": s["name"], "namespace": s["namespace"], "chart": f"charts/{s['chart']['name']}-{s['chart']['version']}.tgz",
             "chart_version": s["chart"]["version"], "chart_sha256": s["chart"]["sha256"], "app_version": s["app_version"],
             "manifest": f"manifests/{manifests[s['name']]}", "images": s["images"], "readiness": s["readiness"],
             "required_secrets": s["required_secrets"]} for s in inv["services"]],
            "front": {"manifest": front_manifest, "image": inv["front"]["image"], "config_path": inv["front"]["config_path"],
                      "namespace": inv["front"]["namespace"], "endpoints": inv["front"]["endpoints"]},
            "images": {n: {"ref": byname[n]["ref"], "digest": byname[n]["digest"], **({"platform_manifest_digest": images[n]["platform_manifest_digest"], "archive": images[n]["archive"]} if n in images else {})} for n in byname}}
        with open(os.path.join(out_dir, "inventory.json"), "w") as f:
            json.dump(node_inv, f, indent=1, sort_keys=True)
            f.write("\n")
        meta = {"schema": "hossapps.hoss.dev/bundle/v1", "helm": rnd.tool_version("helm", "version", "--short"),
                "skopeo": rnd.tool_version("skopeo", "--version") if with_images else None, "images_included": with_images}
        with open(os.path.join(out_dir, "BUNDLE.json"), "w") as f:
            json.dump(meta, f, indent=1, sort_keys=True)
            f.write("\n")
        files = sorted(os.path.relpath(os.path.join(d, fn), out_dir) for d, _, fs in os.walk(out_dir) for fn in fs)
        with open(os.path.join(out_dir, "SHA256SUMS"), "w") as f:
            for rel in files:
                f.write(f"{rnd.sha256_file(os.path.join(out_dir, rel))}  {rel}\n")
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise
    finally:
        if snap_dir:
            shutil.rmtree(snap_dir, ignore_errors=True)
    return meta
