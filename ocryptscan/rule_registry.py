from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional

OWASP_CRYPTO = "A02:2021 Cryptographic Failures"


OWASP_AUTH   = "A07:2021 Identification & Authentication Failures"


OWASP_MISCFG = "A05:2021 Security Misconfiguration"


OWASP_COMP   = "A06:2021 Vulnerable & Outdated Components"


OWASP_INTEG  = "A08:2021 Software & Data Integrity Failures"


MITRE_WEAKEN = "T1600 Weaken Encryption"


MITRE_CREDS  = "T1552.001 Unsecured Credentials: Credentials In Files"


MITRE_AITM   = "T1557 Adversary-in-the-Middle"


MITRE_CRACK  = "T1110.002 Brute Force: Password Cracking"


MITRE_FORGE  = "T1606 Forge Web Credentials"


MITRE_KEYS   = "T1552.004 Unsecured Credentials: Private Keys"


CWE_NAMES: Dict[str, str] = {
    "CWE-261": "Weak Encoding for Password",
    "CWE-295": "Improper Certificate Validation",
    "CWE-297": "Improper Validation of Certificate with Host Mismatch",
    "CWE-321": "Use of Hard-coded Cryptographic Key",
    "CWE-323": "Reusing a Nonce, Key Pair in Encryption",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-328": "Use of Weak Hash",
    "CWE-329": "Generation of Predictable IV with CBC Mode",
    "CWE-330": "Use of Insufficiently Random Values",
    "CWE-338": "Use of Cryptographically Weak PRNG",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-353": "Missing Support for Integrity Check",
    "CWE-757": "Selection of Less-Secure Algorithm During Negotiation",
    "CWE-759": "Use of a One-Way Hash without a Salt",
    "CWE-760": "Use of a One-Way Hash with a Predictable Salt",
    "CWE-780": "Use of RSA Algorithm without OAEP",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-916": "Use of Password Hash With Insufficient Computational Effort",
    "CWE-1204": "Generation of Weak Initialization Vector (IV)",
    "CWE-1240": "Use of a Cryptographic Primitive with a Risky Implementation",
}


ALL_LANGS = ("py", "java", "js", "go", "php", "cs", "c", "rb", "cfg")


CODE_LANGS = ("py", "java", "js", "go", "php", "cs", "c", "rb")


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
