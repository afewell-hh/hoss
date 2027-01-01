#!/usr/bin/env python3
"""Check real bundle imports in disposable pinned k3s/containerd, without applying workloads."""
import argparse
import json
from pathlib import Path
import signal
import subprocess
import time
import uuid

K3S = "rancher/k3s@sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956"


def run(*args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def interrupted(signum, frame):
    raise RuntimeError("image import check interrupted")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    bundle = args.bundle.resolve(strict=True)
    inventory = json.loads((bundle / "inventory.json").read_text())
    images = inventory["images"]
    assert len(images) == 9, "expected all nine pinned application/front images"
    name = "hossapps-import-" + uuid.uuid4().hex[:12]
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupted)
    try:
        pulled = run("docker", "pull", K3S, timeout=180)
        assert pulled.returncode == 0, "pinned k3s test image pull failed"
        started = run("docker", "run", "-d", "--privileged", "--name", name,
                      "--mount", f"type=bind,src={bundle},dst=/bundle,readonly",
                      K3S, "server", "--disable", "traefik", "--disable", "servicelb")
        assert started.returncode == 0, "test k3s container did not start"
        deadline = time.monotonic() + 120
        while True:
            ready = run("docker", "exec", name, "ctr", "--address", "/run/k3s/containerd/containerd.sock", "-n", "k8s.io", "images", "ls", timeout=10)
            if ready.returncode == 0:
                break
            assert time.monotonic() < deadline, "test containerd did not become ready"
            time.sleep(2)
        checked = []
        for key, image in sorted(images.items()):
            archive = Path(image["archive"])
            assert not archive.is_absolute() and ".." not in archive.parts
            assert (bundle / archive).is_file()
            imported = run("docker", "exec", name, "ctr", "--address", "/run/k3s/containerd/containerd.sock", "-n", "k8s.io", "images", "import",
                           str(Path("/bundle") / archive), timeout=120)
            assert imported.returncode == 0, f"containerd refused archive for {key}: {imported.stderr[-400:]}"
            listed = run("docker", "exec", name, "ctr", "--address", "/run/k3s/containerd/containerd.sock", "-n", "k8s.io", "images", "ls", f"name=={image['ref']}")
            assert listed.returncode == 0, f"cannot list imported {key}"
            rows = [line.split() for line in listed.stdout.splitlines()]
            matches = [row for row in rows if len(row) >= 3 and row[0] == image["ref"]]
            assert len(matches) == 1 and matches[0][2] == image["platform_manifest_digest"], f"imported digest mismatch for {key}"
            checked.append(key)
        print(json.dumps({"pinned_k3s": K3S, "containerd_imports": checked,
                          "exact_platform_digests": True, "workloads_applied": False,
                          "full_appliance_acceptance": False}, sort_keys=True))
    finally:
        # The test name is registered before creation, including a timed-out docker run.
        removed = run("docker", "rm", "-f", "-v", name, timeout=60)
        remaining = run("docker", "ps", "-a", "--filter", f"name=^{name}$", "--format", "{{.Names}}")
        assert remaining.returncode == 0 and not remaining.stdout.strip(), "test container cleanup failed"
        print(json.dumps({"test_container_removed": True, "remove_returncode": removed.returncode}))


if __name__ == "__main__":
    main()
