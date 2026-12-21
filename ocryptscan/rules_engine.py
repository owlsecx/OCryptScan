from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional

from .taxonomy import MITRE_WEAKEN, OWASP_CRYPTO

RULES: List[Dict[str, Any]] = []
RULE_INDEX: Dict[str, Dict[str, Any]] = {}

def R(rid: str, cat: str, sev: str, title: str, langs: Iterable[str], pattern: str,
      cwe: Iterable[str], fix: str, desc: str = "", owasp: str = OWASP_CRYPTO,
      mitre: str = MITRE_WEAKEN, ctx: Optional[str] = None,
      check: Optional[Callable[..., Any]] = None, absent: Optional[str] = None,
      negative: Optional[str] = None, flags: int = 0, conf: str = "medium") -> None:
    """Register one detection rule.

    ctx      : context heuristic family ('hash', 'random', 'secret', 'cipher')
    check    : callable(match, line, window) → None (drop) | severity | (severity, note)
    absent   : file-level regex; finding is only kept if this does NOT match the file
    negative : line-level regex; finding dropped when it matches the line
    """
    if rid in RULE_INDEX:
        raise ValueError("duplicate rule id " + rid)
    rule = {
        "id": rid, "category": cat, "severity": sev, "title": title,
        "langs": tuple(langs), "pattern": re.compile(pattern, flags),
        "cwe": list(cwe), "fix": fix, "desc": desc or title, "owasp": owasp,
        "mitre": mitre, "ctx": ctx, "check": check,
        "absent": re.compile(absent, re.I) if absent else None,
        "negative": re.compile(negative, re.I) if negative else None,
        "confidence": conf,
    }
    RULES.append(rule)
    RULE_INDEX[rid] = rule
