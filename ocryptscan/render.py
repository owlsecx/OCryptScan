from __future__ import annotations

import textwrap
from typing import Any, Dict, Iterable, List, Optional

from .colours import C, color, terminal_width
from .config import CONFIG
from .grade import grade_color
from .severity import CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_PENALTY, _SEV_RANK, sev_label
from .ui import err, hint, ok, print_header, section, table

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100.0))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_summary(report: Dict[str, Any]) -> None:
    section("Scan Summary")
    print(f"  │ Target        : {color(report['target'], C.CYAN)}")
    print(f"  │ Files scanned : {report['files_scanned']}  "
          + color("(" + str(report.get('lines_scanned', 0)) + " lines, " + str(report.get('duration', 0)) + "s)", C.DIM))
    langs = ", ".join(k + "=" + str(v) for k, v in sorted(report.get("languages", {}).items()))
    print(f"  │ Languages     : {langs or color('none', C.DIM)}")
    if report.get("skipped"):
        sk = ", ".join(k + "=" + str(v) for k, v in report["skipped"].items())
        print(f"  │ Skipped       : {color(sk, C.DIM)}")
    extra = []
    if report.get("suppressed"):
        extra.append("inline nocrypt=" + str(report["suppressed"]))
    if report.get("allowlisted"):
        extra.append("allowlist=" + str(report["allowlisted"]))
    if report.get("baselined"):
        extra.append("baseline=" + str(report["baselined"]))
    if report.get("hidden_below_floor"):
        extra.append("below " + report.get("min_severity", "low") + "=" + str(report["hidden_below_floor"]))
    if extra:
        print(f"  │ Filtered      : {color(', '.join(extra), C.DIM)}")
    counts = report.get("counts", {})
    parts = [color(s.upper() + " " + str(counts.get(s, 0)), _SEV_COLOR[s]) for s in SEVERITIES]
    print(f"  │ Findings      : {'  '.join(parts)}")

def render_grade(report: Dict[str, Any]) -> None:
    g = report["grade"]
    section("Crypto-Posture Grade")
    print(f"  │ Grade : {grade_color(g['grade'])}   Score : {color(str(g['score']), C.BOLD)}/100   "
          + color("density " + str(g.get('density_per_kloc', 0)) + " findings/kLOC", C.DIM))
    for cat, (name, w) in CATEGORIES.items():
        s = g["subscores"].get(cat, 100)
        n = report.get("by_category", {}).get(cat, 0)
        print(f"  │ {name:<26} {score_bar(s)} {s:>3}  " + color("(" + str(n) + " finding" + ("" if n == 1 else "s") + ", w" + str(w) + ")", C.DIM))
    for c in g.get("caps", []):
        print(f"  │ {color('cap: ' + c, C.ORANGE)}")

def render_findings(report: Dict[str, Any], limit: int = 0, show_fix: bool = True,
                    categories: Optional[Iterable[str]] = None) -> None:
    ff = report.get("findings", [])
    if categories:
        cs = set(categories)
        ff = [f for f in ff if f["category"] in cs]
    section("Findings (" + str(len(ff)) + ")")
    if not ff:
        ok("No weak-cryptography findings at or above the severity floor.")
        return
    shown = ff[:limit] if limit else ff
    last_file = None
    for f in shown:
        if f["file"] != last_file:
            print(f"  │")
            print(f"  │ {color('▸ ' + f['file'], C.BOLD + C.WHITE)}")
            last_file = f["file"]
        loc = color(":" + str(f["line"]), C.CYAN)
        print(f"  │   {sev_label(f['severity'])} {loc}  {color(f['title'], C.WHITE)}  " + color("[" + f["rule"] + "]", C.DIM))
        if CONFIG.get("show_snippets", True):
            print(f"  │       {color(f['snippet'], C.MAGENTA)}")
        tags = ", ".join(f["cwe"]) + " │ " + f["owasp"].split(" ")[0] + " │ " + f["mitre"].split(" ")[0]
        print(f"  │       {color(tags, C.DIM)}")
        if f.get("note"):
            print(f"  │       {color('context: ' + f['note'], C.BLUE)}")
        if show_fix:
            for ln in textwrap.wrap("fix: " + f["fix"], width=max(40, min(terminal_width(), 110) - 12)):
                print(f"  │       {color(ln, C.GREEN)}")
    if limit and len(ff) > limit:
        hint(str(len(ff) - limit) + " more finding(s) — export the report to see all.")

def render_category_table(report: Dict[str, Any]) -> None:
    section("By Category")
    rows = []
    for cat, (name, _w) in CATEGORIES.items():
        sub = [f for f in report["findings"] if f["category"] == cat]
        if not sub:
            continue
        worst = max(sub, key=lambda f: _SEV_RANK[f["severity"]])["severity"]
        rows.append([name, str(len(sub)), sev_label(worst),
                     str(len({f["file"] for f in sub})), str(report["grade"]["subscores"][cat])])
    if rows:
        table(["CATEGORY", "COUNT", "WORST", "FILES", "SUBSCORE"], rows)
    else:
        ok("Nothing to show.")

def render_hotspots(report: Dict[str, Any], n: int = 10) -> None:
    section("Hotspot Files")
    agg: Dict[str, List[int]] = {}
    for f in report["findings"]:
        a = agg.setdefault(f["file"], [0, 0])
        a[0] += 1
        a[1] += int(_SEV_PENALTY[f["severity"]])
    rows = [[k, str(v[0]), str(v[1])] for k, v in sorted(agg.items(), key=lambda kv: -kv[1][1])[:n]]
    if rows:
        table(["FILE", "FINDINGS", "RISK"], rows, max_col=60)
    else:
        ok("No hotspots.")

def top_actions(report: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for f in report.get("findings", []):
        if f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out

def render_report(report: Dict[str, Any], limit: int = 0) -> None:
    if report.get("error"):
        err(report["error"]); return
    print_header("OCryptScan Report — " + report["target"])
    render_summary(report)
    render_grade(report)
    render_category_table(report)
    render_findings(report, limit=limit)
    if report["findings"]:
        render_hotspots(report)
        section("Top Priority Fixes")
        for i, x in enumerate(top_actions(report, 5), 1):
            print(f"  │ {color(str(i) + '.', C.BOLD)} {sev_label(x['severity'])} {x['title']}  "
                  + color(x["file"] + ":" + str(x["line"]), C.DIM))
