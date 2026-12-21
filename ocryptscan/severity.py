from __future__ import annotations

from typing import Dict, List, Tuple

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_PENALTY: Dict[str, float] = {
    "critical": 30.0, "high": 14.0, "medium": 6.0, "low": 2.0, "info": 0.0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}

# Category key → (display name, weight in overall score)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "hash":     ("Broken / Weak Hashes",       12),
    "cipher":   ("Weak Ciphers & Modes",       16),
    "keysize":  ("Key Sizes",                  10),
    "random":   ("Randomness",                 10),
    "secret":   ("Hardcoded Secrets",          16),
    "password": ("Password Hashing / KDF",     12),
    "tls":      ("TLS / Certificate Code",     14),
    "api":      ("Risky Crypto APIs",           6),
    "jwt":      ("JWT / Token Signing",         4),
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

def sev_shift(sev: str, delta: int) -> str:
    r = max(0, min(4, _SEV_RANK.get(sev, 0) + delta))
    for k, v in _SEV_RANK.items():
        if v == r:
            return k
    return sev
