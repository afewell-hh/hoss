"""Offline evidence checks for paired disposable appliance installations."""
import re


def instance_identity(result):
    """Compare only full digests from successful, cleaned three-boot runs."""
    if (result.get("result") != "PASS" or result.get("guests_surviving_cleanup") != []
            or result.get("guests_started") != ["rehearsal-boot1", "rehearsal-boot2", "rehearsal-boot3"]
            or result.get("cleanup_errors") or result.get("teardown_failed")):
        raise ValueError("installed run or cleanup incomplete")
    boots = result.get("k8s_identity_digests")
    if not isinstance(boots, list) or len(boots) != 3 or not isinstance(boots[0], dict) or not boots[0] == boots[1] == boots[2]:
        raise ValueError("missing or unstable Kubernetes identity")
    fields = {k: boots[0].get(k + "_digest") for k in ("node_uid", "cluster_ca_sha256")}
    fields["front_pin"] = result.get("front_pin_sha256")
    if any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in fields.values()):
        raise ValueError("missing or malformed installed identity")
    return fields


def verify_instance_pair(first, second):
    a, b = instance_identity(first), instance_identity(second)
    for field in a:
        if a[field] == b[field]:
            raise ValueError(f"shared installed identity: {field}")
