"""Child for test_extract_quota: runs INSIDE `unshare -Urm` against real tmpfs mounts (never imported by unittest)."""
import json, os, subprocess, sys

sys.path.insert(0, sys.argv[1])
from hossfab import diskscan, scan          # noqa: E402
from hossfab.errors import HossfabError      # noqa: E402

work, img_hard, img_inodes, img_ok = sys.argv[2:6]
res = {}


def mount(path, opts):
    os.makedirs(path, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", opts, "tmpfs", path], check=True)
    os.environ[diskscan.EXTRACT_ROOT_ENV] = path


def verify():
    try:
        return "ok:" + diskscan.verify_extract_root()
    except HossfabError as e:
        return "refused(%d):%s" % (e.code, e.message)


def scan_img(img):
    try:
        scan._scan_file(img, "t", [b"CANARY-never-present"], 0, work, pat=False)
        return "clean"
    except HossfabError as e:
        return "refused(%d)" % e.code


# --- verification refusals on real mounts
mount(work + "/unb", "nodev,nosuid,noexec")                                # no size/nr_inodes
res["unbounded"] = verify()
mount(work + "/big", "size=32g,nr_inodes=1000,nodev,nosuid,noexec")        # capacity above bound
res["big_bytes"] = verify()
mount(work + "/inodes", "size=1m,nr_inodes=2000000,nodev,nosuid,noexec")   # inodes above bound
res["big_inodes"] = verify()
mount(work + "/exec", "size=1m,nr_inodes=100")                             # missing nodev,nosuid,noexec
res["no_flags"] = verify()
os.symlink(work + "/exec", work + "/link")
os.environ[diskscan.EXTRACT_ROOT_ENV] = work + "/link"
res["symlink"] = verify()

# --- small, properly bounded tmpfs: kernel enforcement
small = work + "/small"
mount(small, "size=512k,nr_inodes=64,nodev,nosuid,noexec")
res["good"] = verify()
res["control_clean"] = scan_img(img_ok)
res["after_clean_left"] = sorted(os.listdir(small))
res["hardlinks"] = scan_img(img_hard)          # expands to ~2 MiB > 512k
res["after_hard_left"] = sorted(os.listdir(small))
res["inodes"] = scan_img(img_inodes)           # 200 files > 64 inodes
res["after_inodes_left"] = sorted(os.listdir(small))
v = os.statvfs(small)
res["within_quota"] = v.f_blocks * v.f_frsize <= 512 * 1024 and v.f_files <= 64
print(json.dumps(res))
