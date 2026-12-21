"""Artifact resolution: cache lookup, optional fetch (offline: false only), sha256 + GPG verification.

Fail closed: a missing or mismatching artifact is exit 5 and nothing is published.
"""
import hashlib
import os
import shutil
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlparse
from urllib.request import url2pathname

from .config import artifact_cache_path, sig_cache_path
from .errors import HossfabError, ARTIFACT

KEYRING = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "keys", "flatcar-image-signing.asc")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url, dest):
    u = urlparse(url)
    if u.scheme == "file":
        shutil.copyfile(url2pathname(u.path), dest)
        return
    req = urllib.request.Request(url, headers={"User-Agent": "hossfab"})
    with urllib.request.urlopen(req, timeout=60) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)


def _fetch_into_cache(url, dest_path):
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dest_path), prefix=".dl-")
    os.close(fd)
    try:
        _download(url, tmp)
        return tmp
    except Exception as e:  # noqa: BLE001 - any transport failure is a fetch failure; message carries no secrets
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise HossfabError(ARTIFACT, f"fetch failed ({type(e).__name__}; source URL withheld)")


def verify_gpg(blob, sig, fingerprint, name):
    gpg = shutil.which("gpg")
    if not gpg:
        raise HossfabError(ARTIFACT, f"{name}: gpg is required to verify the signature")
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        env = {**os.environ, "GNUPGHOME": home}
        r = subprocess.run([gpg, "--batch", "--import", KEYRING], env=env, capture_output=True)
        if r.returncode != 0:
            raise HossfabError(ARTIFACT, f"{name}: cannot import pinned public key")
        r = subprocess.run([gpg, "--batch", "--status-fd", "1", "--verify", sig, blob], env=env, capture_output=True, text=True)
        good = [l for l in r.stdout.splitlines() if l.startswith("[GNUPG:] VALIDSIG")]
        # VALIDSIG <fpr of signing key> ... <primary key fpr as last field>
        if r.returncode != 0 or not good or fingerprint not in good[0].split():
            raise HossfabError(ARTIFACT, f"{name}: signature verification failed against pinned key {fingerprint}")


def resolve(doc, base_dir):
    """Returns {name: {path, sha256, size, source}} for all artifacts; all verified."""
    cache = os.path.join(base_dir, doc["build"]["cache_dir"])
    offline = doc["build"]["offline"]
    out = {}
    for a in doc["artifacts"]:
        name, want, src = a["name"], a["sha256"], a["source"]
        path = artifact_cache_path(cache, want)
        if not os.path.isfile(path):
            if offline:
                raise HossfabError(ARTIFACT, f"artifact {name}: not in cache and offline: true")
            tmp = _fetch_into_cache(src, path)
            got = sha256_file(tmp)
            if got != want:
                os.unlink(tmp)
                raise HossfabError(ARTIFACT, f"artifact {name}: sha256 mismatch after fetch (expected {want}, got {got})")
            os.replace(tmp, path)
        got = sha256_file(path)  # always re-verify cached bytes
        if got != want:
            raise HossfabError(ARTIFACT, f"artifact {name}: cached file sha256 mismatch (expected {want}, got {got})")
        sig = a.get("signature")
        if sig:
            sp = sig_cache_path(cache, name, want)
            if not os.path.isfile(sp):
                if offline:
                    raise HossfabError(ARTIFACT, f"artifact {name}: signature not in cache and offline: true")
                tmp = _fetch_into_cache(sig["source"], sp)
                os.replace(tmp, sp)
            verify_gpg(path, sp, sig["key_fingerprint"], name)
        out[name] = {"path": path, "sha256": got, "size": os.path.getsize(path), "source": src,
                     "signature_verified": bool(sig)}
    return out
