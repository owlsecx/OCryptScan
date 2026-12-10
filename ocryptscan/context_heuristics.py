from __future__ import annotations

import math
import re
from typing import Any, Dict, Optional, Tuple

from .finding_model import sev_shift
from .language_map import _COMMENT_PREFIX

_PLACEHOLDER_RE = re.compile(
    r"^(?:x{3,}|\*{3,}|\.{3,}|-+|_+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%\(?\w+\)?s?|%s|\$\w+|"
    r"your[_\- ]?\w*|example\w*|sample\w*|dummy\w*|placeholder\w*|replace[_\- ]?me|todo|tbd|fixme|"
    r"none|null|nil|undefined|true|false|test|testing|redacted|hidden|secret_here|insert[_\- ]\w*|"
    r"env\(.*|os\.environ.*|process\.env.*|getenv.*|\w+\.get\(.*)$", re.I)


def _looks_placeholder(s: Optional[str]) -> bool:
    """True if a literal is obviously a template / placeholder / env reference."""
    if s is None:
        return True
    v = s.strip()
    if not v:
        return True
    if _PLACEHOLDER_RE.match(v):
        return True
    if len(set(v)) <= 2 and len(v) > 3 and v[0] in "x*X#0.-_":
        return True
    if v.startswith(("$", "%", "{{", "<", "ENC(", "vault:", "arn:aws:secretsmanager", "projects/")):
        return True
    return False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_HASH_BENIGN = re.compile(
    r"checksum|etag|e_tag|cache[_ ]?key|cachekey|fingerprint|file_?hash|content_?hash|dedup|bucket|shard|"
    r"partition|integrity|md5sum|sha1sum|digest_?file|git|gravatar|non[-_ ]?crypto|not\s+for\s+security|"
    r"usedforsecurity|consistent[_ ]?hash|hash_?ring|cache|uuid3|uuid5|content-md5|s3|boto|legacy[_ ]?compat",
    re.I)


_HASH_SECURITY = re.compile(
    r"passw|passwd|pwd|secret|token|sign(?:ature)?|auth|hmac|credential|session|verify|cert|key|nonce|"
    r"salt|otp|login|api_?key|crypt", re.I)


_RNG_SECURITY = re.compile(
    r"token|passw|secret|salt|nonce|\biv\b|_iv\b|key|otp|session|csrf|xsrf|reset|auth|crypt|captcha|"
    r"\bpin\b|verification|activation|invite|api_?key|uuid|guid|cookie|sign", re.I)


_TEST_PATH = re.compile(r"(?:^|[/\\])(?:tests?|spec|specs|__tests__|testdata|fixtures?|mocks?|examples?|samples?|demo)(?:[/\\]|$)|"
                        r"(?:_test|\.test|\.spec|_spec|Test|Tests)\.[A-Za-z]+$", re.I)


_SUPPRESS = re.compile(r"\bnocrypt\b(?:\s*[:=]\s*(?P<ids>[A-Z0-9\-, ]+))?", re.I)


_HASH_ID_TRUNC = re.compile(r"(?:hexdigest|digest)\s*\(\s*\)\s*\[\s*:\s*\d{1,2}\s*\]")


_TLS_GATED = re.compile(r"\bif\s*\(?\s*!?\s*(?:not\s+)?[\w.\[\]'\"]*(?:verify|insecure)|args\.insecure|verify_tls|\binsecure\s*=\s*(?:True|true)\b|allow_insecure|--insecure", re.I)


_DATA_LINE = re.compile(r"""^\s*(?:[rbuf]{0,2}["'`]|re\.compile\s*\(|\(\s*r?["'])""")


def _pem_body_check(m: "re.Match[str]", line: str, window: str) -> Any:
    tail = line[m.end():] + "\n" + window.split(line, 1)[-1] if line in window else line[m.end():]
    if re.search(r"[A-Za-z0-9+/=]{40,}", tail):
        return "critical"
    return ("low", "PEM header without key body — likely a detection pattern or docs")


def in_data_line(line: str, lang: str = "") -> bool:
    """Line is a bare string literal / regex / table row (signature data, docs)."""
    if lang == "go" and re.match(r"^\s*(?:\w+\s+)?\"[\w./-]+\"\s*$", line):
        return False   # Go import spec, not data
    return bool(_DATA_LINE.match(line)) or "re.compile(" in line


def is_comment_line(line: str, lang: str) -> bool:
    s = line.lstrip()
    if not s:
        return False
    return s.startswith(_COMMENT_PREFIX.get(lang, ("#", "//")))


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel))


def suppressed_ids(line: str) -> Optional[set]:
    """Return None if not suppressed, empty set = all rules, else specific ids."""
    m = _SUPPRESS.search(line)
    if not m:
        return None
    ids = m.group("ids")
    if not ids:
        return set()
    return {x.strip().upper() for x in re.split(r"[,\s]+", ids) if x.strip()}


def _apply_context(rule: Dict[str, Any], sev: str, line: str, window: str, rel: str) -> Tuple[Optional[str], str]:
    """Adjust severity using local context. Returns (severity|None, note)."""
    ctx = rule.get("ctx")
    note = ""
    if ctx == "hash":
        sec = _HASH_SECURITY.search(window)
        ben = _HASH_BENIGN.search(window)
        on_line = _HASH_SECURITY.search(line)
        if (ben or _HASH_ID_TRUNC.search(line)) and not on_line:
            why = ben.group(0).lower() if ben else "truncated digest id"
            return "low", "non-security context (" + why + ") — likely checksum / identifier use"
        if on_line:
            lvl = "high" if re.search(r"passw|pwd|sign|hmac|token|secret|credential", line, re.I) else sev
            return lvl, "security context on line (" + on_line.group(0).lower() + ")"
        if sec:
            return sev, "security-related terms nearby (" + sec.group(0).lower() + ")"
        return sev, "no clear context — review intent"
    if rule["category"] == "tls" and _TLS_GATED.search(window):
        return sev_shift(sev, -1), "appears gated behind an explicit verify/insecure option"
    if ctx == "random":
        m = _RNG_SECURITY.search(window)
        if m:
            return "high", "used near security-sensitive identifier '" + m.group(0).lower() + "'"
        return "info", "no security context nearby — fine for simulations / UI"
    if ctx == "secret":
        if re.search(r"(?:getenv|environ|process\.env|ENV\[|System\.getenv|config\.get|vault|secrets\.get)", line, re.I):
            return None, ""
        if re.search(r"(?:=|:)\s*['\"`](?:[^'\"`]*\s[^'\"`]*){3,}['\"`]", line):
            return None, ""   # prose sentence, not a secret
    return sev, note
