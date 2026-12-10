from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .ansi_colour_system import C, color
from .finding_model import CATEGORIES, _SEV_PENALTY

_GRADE_STEPS: List[Tuple[float, str]] = [
    (97, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D"), (45, "E"), (0, "F"),
]


def _letter(score: float) -> str:
    for th, g in _GRADE_STEPS:
        if score >= th:
            return g
    return "F"


def grade_color(g: str) -> str:
    clr = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
           "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)
    return color(g, clr)


def compute_grade(findings: List[Dict[str, Any]], files: int, lines: int) -> Dict[str, Any]:
    """Category subscores with diminishing penalties; caps for critical issues."""
    sub: Dict[str, int] = {}
    for cat in CATEGORIES:
        pen = 0.0
        hits = sorted((f for f in findings if f["category"] == cat),
                      key=lambda f: -_SEV_PENALTY[f["severity"]])
        for i, f in enumerate(hits):
            pen += _SEV_PENALTY[f["severity"]] / (1.0 + 0.35 * i)   # diminishing returns per category
        sub[cat] = max(0, int(round(100 - min(100.0, pen * 1.6))))
    total_w = sum(w for _, w in CATEGORIES.values())
    score = sum(sub[c] * w for c, (_, w) in CATEGORIES.items()) / float(total_w)
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    caps: List[str] = []
    if crit:
        score = min(score, 59.0 - min(14, crit * 2))
        caps.append(str(crit) + " critical finding(s) cap the grade at E/F")
    elif high >= 5:
        score = min(score, 69.0)
        caps.append("≥5 high findings cap the grade at D")
    elif high:
        score = min(score, 89.0)
        caps.append("high findings prevent an A grade")
    density = (len(findings) / max(1.0, lines / 1000.0)) if lines else 0.0
    g = _letter(score)
    if g == "A" and not findings:
        g = "A+"
    return {"grade": g, "score": round(score, 1), "subscores": sub, "caps": caps,
            "density_per_kloc": round(density, 2), "critical": crit, "high": high}
