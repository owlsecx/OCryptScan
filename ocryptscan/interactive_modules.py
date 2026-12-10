from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __author__, __version__, __website__
from .allowlist_baseline import Allowlist, load_baseline, save_baseline
from .ansi_colour_system import C, _strip_ansi, color
from .configuration import CONFIG, _ALLOWLIST, _APP_DIR, _BASELINE_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .crypto_posture_grading import grade_color
from .demo_self_test_corpus import DEMO_FILES, run_demo
from .finding_model import CATEGORIES, SEVERITIES, sev_label
from .language_map import LANGUAGES, parse_lang_filter
from .rendering import render_category_table, render_findings, render_grade, render_hotspots, render_report, render_summary, report_to_md, top_actions
from .rule_catalogue import explain_rule, render_rules, rules_catalogue
from .rule_registry import RULES
from .save_clipboard import offer_clipboard, offer_export
from .scan_engine import finalize_report, scan_path, scan_text
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, stamp, table, warn

_LAST: Dict[str, Any] = {"report": None}


def _ask_path(prompt: str = "Project directory or file to scan") -> Optional[str]:
    raw = ask(prompt, str(Path.cwd()))
    raw = raw.strip().strip("'\"")
    if not raw:
        err("No path given."); return None
    p = Path(raw).expanduser()
    if not p.exists():
        err("Path not found: " + str(p)); return None
    return str(p)


def _default_opts() -> Dict[str, Any]:
    opts: Dict[str, Any] = {"allowlist": Allowlist.load(str(_ALLOWLIST))}
    if len(opts["allowlist"]):
        info("Allowlist active: " + str(len(opts["allowlist"])) + " entr" + ("y" if len(opts["allowlist"]) == 1 else "ies"))
    return opts


def _run_scan(path: str, opts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    o = _default_opts()
    o.update(opts or {})
    info("Scanning " + path + "  (max " + str(CONFIG["max_file_kb"]) + " KB/file, floor " + str(o.get("min_severity") or CONFIG["min_severity"]) + ")")
    rep = scan_path(path, o, live=True)
    _LAST["report"] = rep
    if rep.get("error"):
        err(rep["error"])
    else:
        ok("Scanned " + str(rep["files_scanned"]) + " file(s) in " + str(rep["duration"]) + "s — "
           + str(len(rep["findings"])) + " finding(s), grade " + _strip_ansi(rep["grade"]["grade"]))
    return rep


def module_scan() -> None:
    print_header("Full Project Scan")
    path = _ask_path()
    if not path:
        return
    rep = _run_scan(path)
    if rep.get("error"):
        return
    render_report(rep)
    offer_export(rep)


def module_grade() -> None:
    print_header("Quick Crypto-Posture Grade")
    path = _ask_path()
    if not path:
        return
    rep = _run_scan(path)
    if rep.get("error"):
        return
    render_grade(rep)
    render_category_table(rep)
    top = top_actions(rep, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print(f"  │ {color(str(i) + '.', C.BOLD)} {sev_label(x['severity'])} {x['title']}  "
                  + color(x["file"] + ":" + str(x["line"]), C.DIM))


def module_language() -> None:
    print_header("Language-Filtered Scan")
    opts = {str(i): k + "  — " + v for i, (k, v) in enumerate(LANGUAGES.items(), 1)}
    for k, v in opts.items():
        print(f"  {color('[' + k + ']', C.GREEN)}  {color(v, C.WHITE)}")
    raw = ask("Languages (numbers or names, comma-separated)", "1")
    keys = list(LANGUAGES)
    chosen = set()
    for part in re.split(r"[,\s]+", raw):
        if part.isdigit() and 1 <= int(part) <= len(keys):
            chosen.add(keys[int(part) - 1])
        else:
            pf = parse_lang_filter(part)
            if pf:
                chosen |= pf
    if not chosen:
        err("No valid language selected."); return
    path = _ask_path()
    if not path:
        return
    rep = _run_scan(path, {"langs": chosen})
    if not rep.get("error"):
        render_report(rep)
        offer_export(rep)


def module_category() -> None:
    print_header("Category Focus Scan")
    keys = list(CATEGORIES)
    for i, k in enumerate(keys, 1):
        n = len(rules_catalogue(k))
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {CATEGORIES[k][0]:<28} " + color(str(n) + " rules", C.DIM))
    raw = ask("Categories (comma-separated numbers)", "1")
    cats = set()
    for part in re.split(r"[,\s]+", raw):
        if part.isdigit() and 1 <= int(part) <= len(keys):
            cats.add(keys[int(part) - 1])
        elif part in CATEGORIES:
            cats.add(part)
    if not cats:
        err("No valid category."); return
    path = _ask_path()
    if not path:
        return
    rep = _run_scan(path, {"categories": cats})
    if not rep.get("error"):
        render_summary(rep)
        render_findings(rep, categories=cats)
        offer_export(rep)


def module_snippet() -> None:
    print_header("Scan a Pasted Snippet")
    keys = list(LANGUAGES)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {LANGUAGES[k]}")
    ch = ask("Language", "1")
    lang = keys[int(ch) - 1] if ch.isdigit() and 1 <= int(ch) <= len(keys) else (parse_lang_filter(ch) or {"py"}).pop()
    info("Paste code, finish with a line containing only 'EOF' (or Ctrl-D).")
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        lines.append(ln)
    text = "\n".join(lines)
    if not text.strip():
        err("Nothing pasted."); return
    ff, sup = scan_text(text, lang, "snippet." + lang, {"scan_comments": False})
    rep = {"tool": "OCryptScan", "version": __version__, "target": "<pasted " + LANGUAGES[lang] + ">",
           "findings": ff, "files_scanned": 1, "lines_scanned": len(lines), "suppressed": sup,
           "languages": {lang: 1}, "skipped": {}, "duration": 0, "allowlisted": 0, "baselined": 0}
    finalize_report(rep, "info")
    _LAST["report"] = rep
    render_grade(rep)
    render_findings(rep)
    offer_export(rep)


def module_rules() -> None:
    print_header("Rule Catalogue")
    keys = ["all"] + list(CATEGORIES)
    for i, k in enumerate(keys):
        label = "All categories" if k == "all" else CATEGORIES[k][0]
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {label}")
    ch = ask("Category", "0")
    cat = None
    if ch.isdigit() and 0 < int(ch) < len(keys):
        cat = keys[int(ch)]
    lang_raw = ask("Language filter (blank = all)", "")
    lf = parse_lang_filter(lang_raw) if lang_raw else None
    lang = next(iter(lf)) if lf else None
    render_rules(cat, lang)
    print()
    rid = ask("Rule id to explain (blank to skip)", "")
    if rid:
        explain_rule(rid)


def module_explain() -> None:
    print_header("Explain a Rule / Finding")
    rep = _LAST.get("report")
    if rep and rep.get("findings"):
        info("Last scan rules: " + ", ".join(sorted({f["rule"] for f in rep["findings"]}))[:200])
    rid = ask("Rule id (e.g. CIPH-JAVA-002)")
    if rid:
        explain_rule(rid)


def module_demo() -> None:
    print_header("Demo / Self-Test")
    info("Writes " + str(len(DEMO_FILES)) + " deliberately vulnerable files in 9 languages to a temp dir,")
    info("scans them (read-only, never executed) and deletes them afterwards.")
    keep = confirm("Keep the demo corpus for inspection?", False)
    rep, passed = run_demo(keep=keep)
    _LAST["report"] = rep
    if passed:
        ok("Self-test PASSED")
    else:
        warn("Self-test finished with missing detections")
    offer_export(rep)


def module_baseline() -> None:
    print_header("Baseline Snapshot & Regression Diff")
    ch = menu_choice({"1": "Save baseline from a new scan", "2": "Save baseline from last scan",
                      "3": "Scan and show only NEW findings vs baseline", "4": "List saved baselines"}, "Choose")
    if ch == "4":
        files = sorted(_BASELINE_DIR.glob("*.json")) if _BASELINE_DIR.is_dir() else []
        if not files:
            warn("No baselines in " + str(_BASELINE_DIR)); return
        rows = []
        for p in files:
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                rows.append([p.name, str(d.get("target", ""))[-40:], grade_color(str(d.get("grade", "?"))),
                             str(len(d.get("fingerprints", []))), str(d.get("taken", ""))])
            except (OSError, ValueError):
                rows.append([p.name, color("(unreadable)", C.RED), "", "", ""])
        table(["FILE", "TARGET", "GRADE", "FINDINGS", "TAKEN"], rows, max_col=44)
        return
    if ch == "2":
        rep = _LAST.get("report")
        if not rep or rep.get("error"):
            err("No previous scan in this session."); return
    elif ch in ("1", "3"):
        path = _ask_path()
        if not path:
            return
        if ch == "3":
            bp = ask("Baseline file")
            base = load_baseline(bp) if bp else None
            if not base:
                return
            rep = _run_scan(path, {"baseline_fps": base["fingerprints"]})
            if not rep.get("error"):
                info(str(rep["baselined"]) + " known finding(s) hidden by baseline (" + str(base.get("taken")) + ")")
                prev = base.get("grade")
                if prev:
                    info("Baseline grade " + str(prev) + " → now " + rep["grade"]["grade"] + " (new issues only)")
                render_findings(rep)
                offer_export(rep)
            return
        rep = _run_scan(path, {"min_severity": "info"})
        if rep.get("error"):
            return
    else:
        return
    p = save_baseline(rep, ask("Baseline file (blank = default dir)", "") or None)
    if p:
        ok("Baseline saved → " + str(p) + "  (" + str(len(rep.get("all_fingerprints", rep["findings"]))) + " fingerprints)")


def module_allowlist() -> None:
    while True:
        print_header("Allowlist — " + str(_ALLOWLIST))
        al = Allowlist.load(str(_ALLOWLIST))
        if _ALLOWLIST.is_file():
            try:
                body = [l for l in _ALLOWLIST.read_text(encoding="utf-8").splitlines() if l.strip()]
            except OSError:
                body = []
            for l in body[:40]:
                print(f"  │ {color(l, C.CYAN if not l.startswith('#') else C.DIM)}")
            info(str(len(al)) + " active entr" + ("y" if len(al) == 1 else "ies"))
        else:
            info("No allowlist yet.")
        print()
        ch = menu_choice({"1": "Add entry (RULE-ID, glob, RULE-ID:glob, fp:<fingerprint>)",
                          "2": "Allowlist a finding from the last scan", "3": "Clear allowlist",
                          "B": "Back"}, "Choose")
        if ch in (None, "B"):
            return
        if ch == "3":
            if confirm("Really clear the allowlist?"):
                try:
                    _ALLOWLIST.unlink()
                    ok("Allowlist removed.")
                except OSError as e:
                    err(str(e))
            continue
        entry = ""
        if ch == "1":
            entry = ask("Entry")
        elif ch == "2":
            rep = _LAST.get("report")
            if not rep or not rep.get("findings"):
                err("No findings from a previous scan."); continue
            for i, f in enumerate(rep["findings"][:30], 1):
                print(f"  {color('[' + str(i) + ']', C.GREEN)} {f['rule']:<13} {f['file']}:{f['line']}")
            n = ask("Finding number")
            if n.isdigit() and 1 <= int(n) <= min(30, len(rep["findings"])):
                entry = "fp:" + rep["findings"][int(n) - 1]["fingerprint"]
        if not entry:
            continue
        reason = ask("Reason / justification", "accepted risk")
        try:
            _APP_DIR.mkdir(parents=True, exist_ok=True)
            with open(_ALLOWLIST, "a", encoding="utf-8") as fh:
                fh.write(entry + "    # " + reason + " (" + stamp() + ")\n")
            ok("Added: " + entry)
        except OSError as e:
            err("Cannot write allowlist: " + str(e))


def module_export_last() -> None:
    print_header("Export / Re-render Last Report")
    rep = _LAST.get("report")
    if not rep or rep.get("error"):
        err("No scan in this session yet."); return
    ch = menu_choice({"1": "Show full report", "2": "Export to file", "3": "Copy Markdown summary to clipboard",
                      "4": "Show hotspots only"}, "Choose")
    if ch == "1":
        render_report(rep)
    elif ch == "2":
        offer_export(rep)
    elif ch == "3":
        offer_clipboard(report_to_md(rep))
    elif ch == "4":
        render_hotspots(rep, 20)


def module_settings() -> None:
    while True:
        print_header("Settings — " + str(_CONFIG_FILE))
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    lim = {"max_file_kb": (1, 102400), "max_files": (1, 10000000), "context_lines": (0, 20)}.get(k, (0, 10 ** 9))
                    if not lim[0] <= nv <= lim[1]:
                        raise ValueError(k + " must be " + str(lim[0]) + "–" + str(lim[1]))
                elif k == "min_severity":
                    nv = v.lower()
                    if nv not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                elif k == "languages":
                    nv = v.lower()
                    if parse_lang_filter(nv) is None and nv not in ("all", "*", "any"):
                        raise ValueError("use 'all' or e.g. py,js,java")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OCryptScan")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)} across {len(CATEGORIES)} categories and {len(LANGUAGES)} language families")
    print()
    section("Grading model (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<28} {color('■' * w, C.CYAN)} {w}")
    print()
    hint("Critical findings cap the grade at E/F; ≥5 high findings cap it at D; any high blocks A.")
    hint("Hash / RNG findings are context-weighted: checksum use is LOW, password/token use is HIGH.")
    hint("Suppress with '# nocrypt' or '// nocrypt:RULE-ID' on (or just above) the line.")
    hint("OCryptScan is strictly read-only and offline — scanned code is never executed.")
