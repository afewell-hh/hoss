"""Secret lint for hossfab.yaml and scan rules for ISO content (ADR §6.2/§6.3).

Findings never contain the offending value: only a path and a rule id.
"""
import math
import re
from urllib.parse import unquote

KEY_RE = re.compile(r"(?i)(password|passwd|secret|token|private_?key|credential)")
HASH_RE = re.compile(r"\$[156y]\$")
PRIVKEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY")
SSH_RE = re.compile(r"ssh-(rsa|ed25519) ")
TOKEN_RE = re.compile(r"[A-Za-z0-9+=_-]{32,}")
# exact digest-qualified OCI ref grammar (ADR §6.2): <registry>/<repo>[:<tag>]@sha256:<64 lowercase hex>
DIGEST_SUFFIX_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SEED_KEY_RE = re.compile(r"^[a-z0-9_.]+$")
# Exact-path policy fields exempt from the key regex (value rules still apply).
POLICY_PATHS = {"identity.secrets_in_iso"}


def _entropy(s):
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in counts.values())


def entropy_hit(text):
    """True if text contains a >=32 char high-entropy run (digest-qualified refs exempt only for the digest suffix)."""
    text = DIGEST_SUFFIX_RE.sub("", text)
    for m in TOKEN_RE.finditer(text):
        tok = m.group(0)
        # No bare-64-hex exemption: a digest is exempt only where its FIELD is known (`*.sha256`, handled in
        # lint_config) or as the `@sha256:` suffix of an OCI ref (stripped above). A 64-hex run in a URL path
        # or any other value can be a reusable bearer and is treated as a secret.
        if _entropy(tok) < 3.8:
            continue
        has_upper = any(c.isupper() for c in tok)
        hex_only = re.fullmatch(r"[0-9a-f]+", tok) is not None
        alnum_only = re.fullmatch(r"[A-Za-z0-9]+", tok) is not None
        # Any uppercase, hex-only, or separator-free alphanumeric run (single-case lowercase/digit or uppercase/digit
        # bearers included) is secret-shaped; only lowercase hyphen/underscore-separated words (names) are not.
        if has_upper or hex_only or alnum_only:
            return True
        # Separator-structured bearers: a UUID (8-4-4-4-12) or a prefixed hex token (`api_<32hex>`) is hex once the
        # separators are removed; any long mixed letter+digit segment is also secret-shaped. Plain words are not.
        compact = re.sub(r"[-_+=]", "", tok)
        if len(compact) >= 32 and re.fullmatch(r"[0-9a-f]+", compact):
            return True
        for seg in re.split(r"[-_+=]", tok):
            if (len(seg) >= 20 and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg)
                    and _entropy(seg) >= 3.5):
                return True
    return False


MALFORMED_REF_RE = re.compile(r"(^|@)sha256:")


def value_rule(text):
    """Return a rule id if the text looks like a secret, else None."""
    if MALFORMED_REF_RE.search(text) and not (DIGEST_SUFFIX_RE.search(text) and text.count("sha256:") == 1 and "@sha256:" in text):
        return "malformed-digest-ref"
    if HASH_RE.search(text):
        return "crypt-hash"
    if PRIVKEY_RE.search(text):
        return "private-key"
    if SSH_RE.search(text):
        return "ssh-key"
    if entropy_hit(text):
        return "high-entropy"
    return None


def decoded_forms(text, rounds=3):
    """The text plus its bounded percent-decoded forms (a %XX-encoded token must not hide from the value rules)."""
    forms, cur = [text], text
    for _ in range(rounds):
        nxt = unquote(cur, errors="replace")
        if nxt == cur:
            break
        forms.append(nxt)
        cur = nxt
    return forms


URL_RE = re.compile(r"^(https?|file)://", re.I)
VALID_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
DECODE_ROUNDS = 3


def url_encoding_problem(text):
    """Fail-closed canonicalization check for URL values. Returns a rule id, or None when the value fully
    canonicalizes within DECODE_ROUNDS rounds. Over-deep nesting or a malformed '%' escape is ambiguous, so it is
    rejected rather than accepted unscanned. Never echoes the value."""
    cur = text
    for _ in range(DECODE_ROUNDS):
        if cur.count("%") != len(VALID_PCT_RE.findall(cur)):
            return "malformed-percent-encoding"
        nxt = unquote(cur, errors="replace")
        if nxt == cur:
            return None
        cur = nxt
    if "%" in cur:
        return "percent-encoding-too-deep" if VALID_PCT_RE.search(cur) else "malformed-percent-encoding"
    return None


def lint_config(node, path=""):
    """Walk a parsed config. Returns list of (path, rule_id)."""
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if KEY_RE.search(str(k)) and p not in POLICY_PATHS:
                ok_ref = (str(k).endswith("_ref") or str(k).endswith("_seed_key")) and isinstance(v, str) and SEED_KEY_RE.match(v)
                if not ok_ref:
                    out.append((p, "secret-key-name"))
                    continue
            out.extend(lint_config(v, p))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out.extend(lint_config(v, f"{path}[{i}]"))
    elif isinstance(node, str):
        if path.endswith(".sha256"):
            return out  # shape is enforced by config.validate (exit 3); a digest is never treated as a secret
        if URL_RE.match(node):
            prob = url_encoding_problem(node)
            if prob:
                out.append((path, prob))
                return out
        for form in decoded_forms(node):
            rule = value_rule(form)
            if rule:
                out.append((path, rule))
                break
    return out


def scan_bytes(data):
    """Scan raw bytes of a HOSS-authored ISO file. Returns rule id or None."""
    text = data.decode("latin-1")
    if HASH_RE.search(text):
        # `$6$` style strings in installer shell source are regex literals, not hashes: require crypt shape
        if re.search(r"\$[156y]\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{20,}", text):
            return "crypt-hash"
    if PRIVKEY_RE.search(text):
        return "private-key"
    if re.search(r"ssh-(rsa|ed25519) AAAA[A-Za-z0-9+/]{20,}", text):
        return "ssh-key"
    return None
