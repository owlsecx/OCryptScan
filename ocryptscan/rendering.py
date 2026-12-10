from __future__ import annotations

import csv
import io
import json
import re
import textwrap
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import __version__, __website__
from .ansi_colour_system import C, color, terminal_width
from .configuration import CONFIG
from .crypto_posture_grading import grade_color
from .finding_model import CATEGORIES, SEVERITIES, _SARIF_LEVEL, _SEV_COLOR, _SEV_PENALTY, _SEV_RANK, sev_label
from .rule_registry import RULE_INDEX
from .ui_primitives import err, hint, ok, print_header, section, stamp, table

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


def report_to_txt(report: Dict[str, Any]) -> str:
    g = report.get("grade", {})
    out = io.StringIO()
    w = out.write
    w("OCryptScan v" + __version__ + " — Weak-Cryptography Audit Report\n")
    w("=" * 72 + "\n")
    w("Target     : " + str(report.get("target")) + "\n")
    w("Generated  : " + stamp() + "\n")
    w("Files      : " + str(report.get("files_scanned", 0)) + " scanned, "
      + str(report.get("lines_scanned", 0)) + " lines\n")
    w("Grade      : " + str(g.get("grade")) + "  (score " + str(g.get("score")) + "/100)\n")
    for c in g.get("caps", []):
        w("             cap: " + c + "\n")
    w("Severities : " + "  ".join(s.upper() + "=" + str(report.get("counts", {}).get(s, 0)) for s in SEVERITIES) + "\n")
    w("\nSubscores\n" + "-" * 72 + "\n")
    for cat, (name, _w) in CATEGORIES.items():
        w("  " + name.ljust(28) + str(g.get("subscores", {}).get(cat, 100)).rjust(3) + "\n")
    w("\nFindings\n" + "-" * 72 + "\n")
    for i, f in enumerate(report.get("findings", []), 1):
        w("\n[" + str(i) + "] " + f["severity"].upper() + "  " + f["title"] + "  (" + f["rule"] + ")\n")
        w("    Location : " + f["file"] + ":" + str(f["line"]) + "\n")
        w("    Code     : " + f["snippet"] + "\n")
        w("    Tags     : " + ", ".join(f["cwe"]) + " | " + f["owasp"] + " | " + f["mitre"] + "\n")
        if f.get("note"):
            w("    Context  : " + f["note"] + "\n")
        for j, ln in enumerate(textwrap.wrap(f["fix"], 90)):
            w(("    Fix      : " if j == 0 else "               ") + ln + "\n")
    if not report.get("findings"):
        w("\nNo findings at or above the severity floor.\n")
    w("\n-- " + __website__ + "\n")
    return out.getvalue()


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("`", "'")


def report_to_md(report: Dict[str, Any]) -> str:
    g = report.get("grade", {})
    L: List[str] = []
    L.append("# OCryptScan Report")
    L.append("")
    L.append("| Item | Value |")
    L.append("|---|---|")
    L.append("| Target | `" + _md_escape(str(report.get("target"))) + "` |")
    L.append("| Generated | " + stamp() + " |")
    L.append("| Files scanned | " + str(report.get("files_scanned", 0)) + " |")
    L.append("| Grade | **" + str(g.get("grade")) + "** (" + str(g.get("score")) + "/100) |")
    for s in SEVERITIES:
        L.append("| " + s.capitalize() + " | " + str(report.get("counts", {}).get(s, 0)) + " |")
    L.append("")
    L.append("## Category subscores")
    L.append("")
    L.append("| Category | Score | Findings |")
    L.append("|---|---:|---:|")
    for cat, (name, _w) in CATEGORIES.items():
        L.append("| " + name + " | " + str(g.get("subscores", {}).get(cat, 100)) + " | "
                 + str(report.get("by_category", {}).get(cat, 0)) + " |")
    L.append("")
    L.append("## Findings")
    L.append("")
    if not report.get("findings"):
        L.append("_No findings at or above the severity floor._")
    for i, f in enumerate(report.get("findings", []), 1):
        L.append("### " + str(i) + ". [" + f["severity"].upper() + "] " + _md_escape(f["title"]))
        L.append("")
        L.append("- **Rule:** `" + f["rule"] + "`  **Location:** `" + _md_escape(f["file"]) + ":" + str(f["line"]) + "`")
        L.append("- **Tags:** " + ", ".join(f["cwe"]) + " · " + f["owasp"] + " · " + f["mitre"])
        if f.get("note"):
            L.append("- **Context:** " + _md_escape(f["note"]))
        L.append("- **Fix:** " + _md_escape(f["fix"]))
        L.append("")
        L.append("```" + {"py": "python", "js": "javascript", "cs": "csharp", "c": "c", "rb": "ruby",
                          "cfg": "", "go": "go", "php": "php", "java": "java"}.get(f["lang"], ""))
        L.append(f["snippet"].replace("```", "'''"))
        L.append("```")
        L.append("")
    L.append("---")
    L.append("_Generated by OCryptScan " + __version__ + " — " + __website__ + "_")
    return "\n".join(L) + "\n"


def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str, ensure_ascii=False)


def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["severity", "rule", "category", "title", "file", "line", "column", "cwe", "owasp",
                 "mitre", "confidence", "snippet", "note", "fix", "fingerprint"])
    for f in report.get("findings", []):
        wr.writerow([f["severity"], f["rule"], f["category"], f["title"], f["file"], f["line"],
                     f["column"], ";".join(f["cwe"]), f["owasp"], f["mitre"], f["confidence"],
                     f["snippet"], f.get("note", ""), f["fix"], f["fingerprint"]])
    return buf.getvalue()


def report_to_sarif(report: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in report.get("findings", [])})
    rule_objs = []
    for rid in used:
        r = RULE_INDEX[rid]
        rule_objs.append({
            "id": rid,
            "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:60] or rid,
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["desc"]},
            "help": {"text": r["fix"], "markdown": "**Fix:** " + r["fix"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {
                "tags": ["security", "cryptography", r["category"]] + r["cwe"],
                "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                      "low": "3.0", "info": "1.0"}[r["severity"]],
                "precision": {"high": "high", "medium": "medium", "low": "low"}[r["confidence"]],
            },
        })
    results = []
    for f in report.get("findings", []):
        results.append({
            "ruleId": f["rule"],
            "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f["title"] + (" — " + f["note"] if f.get("note") else "") + ". Fix: " + f["fix"]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"], "uriBaseId": "SRCROOT"},
                "region": {"startLine": f["line"], "startColumn": f["column"],
                           "snippet": {"text": f["snippet"]}}}}],
            "partialFingerprints": {"ocryptscan/v1": f["fingerprint"]},
            "properties": {"severity": f["severity"], "cwe": f["cwe"], "owasp": f["owasp"], "mitre": f["mitre"]},
        })
    root_uri = Path(report.get("target", ".")).expanduser().resolve().as_uri()
    if not root_uri.endswith("/"):
        root_uri += "/"
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OCryptScan", "version": __version__,
                                "informationUri": "https://" + __website__, "rules": rule_objs}},
            "originalUriBaseIds": {"SRCROOT": {"uri": root_uri}},
            "results": results,
            "properties": {"grade": report.get("grade", {}).get("grade"),
                           "score": report.get("grade", {}).get("score")},
        }],
    }
    return json.dumps(sarif, indent=2)


EXPORTERS: Dict[str, Tuple[Callable[[Dict[str, Any]], str], str]] = {
    "txt":   (report_to_txt, ".txt"),
    "md":    (report_to_md, ".md"),
    "json":  (report_to_json, ".json"),
    "csv":   (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}
