from __future__ import annotations

from .ansi_colour_system import set_no_color

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import ansi_colour_system as ui
from . import __version__
from .allowlist_baseline import Allowlist, load_baseline, save_baseline
from .configuration import CONFIG, _ALLOWLIST
from .demo_self_test_corpus import run_demo
from .finding_model import CATEGORIES, SEVERITIES, sev_at_least
from .language_map import LANGUAGES, parse_lang_filter
from .rendering import EXPORTERS, render_grade, render_report, render_summary, report_to_txt
from .rule_catalogue import explain_rule, render_rules, rules_as_text, rules_catalogue
from .scan_engine import scan_path

_EPILOG = """examples:
  OCryptScan --path ./myproject                    full scan + grade
  OCryptScan --path . --lang py,js --min-severity medium
  OCryptScan --path . --category tls,secret        focus on TLS code and secrets
  OCryptScan --path . --format sarif -o crypto.sarif   CI / code-scanning upload
  OCryptScan --path . --fail-on high               exit 2 if any HIGH+ finding (CI gate)
  OCryptScan --path . --min-grade B                exit 2 if grade is below B
  OCryptScan --path . --save-baseline base.json    snapshot current findings
  OCryptScan --path . --baseline base.json         report only NEW findings
  OCryptScan --path . --allowlist allow.txt        suppress accepted risks
  OCryptScan --list-rules --category cipher        browse rules
  OCryptScan --explain API-JAVA-001                rule details & fix
  OCryptScan --demo                                self-test on a vulnerable corpus

suppression:
  add  '# nocrypt'  or  '// nocrypt:RULE-ID'  on the offending line (or the line above).

exit codes:
  0 ok   1 error   2 --fail-on / --min-grade threshold breached   3 demo self-test failed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def _fmt_from_output(out: Optional[str]) -> Optional[str]:
    if not out:
        return None
    ext = Path(out).suffix.lower().lstrip(".")
    return {"txt": "txt", "md": "md", "markdown": "md", "json": "json", "csv": "csv",
            "sarif": "sarif"}.get(ext)


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OCryptScan", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OCryptScan — static weak-cryptography auditor for source code & configuration "
                    "(read-only, offline, never executes scanned code)")
    parser.add_argument("-p", "--path", help="directory or file to scan")
    parser.add_argument("-l", "--lang", help="language filter: " + ",".join(LANGUAGES) + " (default all)")
    parser.add_argument("-c", "--category", help="category filter: " + ",".join(CATEGORIES))
    parser.add_argument("-s", "--min-severity", choices=SEVERITIES, help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES, help="exit 2 if any finding is at/above this severity")
    parser.add_argument("--min-grade", metavar="G", help="exit 2 if crypto grade is below G (A+,A,B,C,D,E,F)")
    parser.add_argument("--allowlist", metavar="FILE", help="allowlist file (default ~/OCryptScan/allowlist.txt)")
    parser.add_argument("--no-allowlist", action="store_true", help="ignore the default allowlist")
    parser.add_argument("--baseline", metavar="FILE", help="hide findings present in this baseline")
    parser.add_argument("--save-baseline", nargs="?", const="", metavar="FILE",
                        help="save a baseline of current findings (default ~/OCryptScan/baselines)")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="output format (default: coloured console)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", help="write report to file (format inferred from extension)")
    parser.add_argument("-e", "--exclude", help="extra comma-separated exclude globs")
    parser.add_argument("--max-size", type=int, metavar="KB", help="skip files larger than KB (default 1024)")
    parser.add_argument("--include-comments", action="store_true", help="also scan commented-out code")
    parser.add_argument("--no-tests", action="store_true", help="skip test / example / fixture paths")
    parser.add_argument("--no-snippets", action="store_true", help="hide code snippets in console output")
    parser.add_argument("--limit", type=int, default=0, help="console: show at most N findings")
    parser.add_argument("-g", "--grade", action="store_true", help="console: grade + subscores only")
    parser.add_argument("--list-rules", action="store_true", help="list detection rules (honours --lang/--category)")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule")
    parser.add_argument("--demo", action="store_true", help="write a vulnerable sample corpus, scan it, clean up")
    parser.add_argument("--keep-demo", action="store_true", help="with --demo: keep the corpus on disk")
    parser.add_argument("-q", "--quiet", action="store_true", help="minimal console output")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OCryptScan {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_snippets:
        CONFIG["show_snippets"] = False
    fmt = "json" if args.json else "sarif" if args.sarif else (args.format or _fmt_from_output(args.output))

    cats: Optional[set] = None
    if args.category:
        cats = {c.strip().lower() for c in args.category.split(",") if c.strip()}
        bad = cats - set(CATEGORIES)
        if bad:
            parser.error("unknown category: " + ", ".join(sorted(bad)) + " (valid: " + ",".join(CATEGORIES) + ")")
    langs = parse_lang_filter(args.lang) if args.lang else None
    if args.lang and langs is None and args.lang.lower() not in ("all", "*", "any"):
        parser.error("unknown language filter: " + args.lang + " (valid: " + ",".join(LANGUAGES) + ")")

    # ── informational commands ──
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.list_rules:
        lang1 = next(iter(langs)) if langs else None
        if cats and len(cats) == 1:
            cat1: Optional[str] = next(iter(cats))
        else:
            cat1 = None
        if fmt == "json":
            data = [{"id": r["id"], "category": r["category"], "severity": r["severity"], "title": r["title"],
                     "cwe": r["cwe"], "owasp": r["owasp"], "mitre": r["mitre"], "languages": list(r["langs"]),
                     "fix": r["fix"]} for r in rules_catalogue(cat1, lang1)
                    if not cats or r["category"] in cats]
            return _emit(json.dumps(data, indent=2), args.output)
        if ui._NO_COLOR or args.output:
            return _emit(rules_as_text(cat1, lang1), args.output)
        render_rules(cat1, lang1)
        return 0
    if args.demo:
        rep, passed = run_demo(keep=args.keep_demo, quiet=args.quiet or bool(fmt), fmt=fmt if not args.output else None)
        if args.output and fmt:
            _emit(EXPORTERS[fmt][0](rep), args.output)
        if args.quiet:
            d = rep["demo"]
            print("demo: " + str(d["detected"]) + "/" + str(d["expected"]) + " expected detections, grade "
                  + rep["grade"]["grade"] + (" PASS" if passed else " FAIL missing=" + ",".join(d["missing"])))
        return 0 if passed else 3

    if not args.path:
        parser.print_help()
        return 0

    # ── scan ──
    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"[ERROR] path not found: {target}", file=sys.stderr)
        return 1
    opts: Dict[str, Any] = {"langs": langs, "categories": cats, "min_severity": args.min_severity}
    if args.exclude:
        opts["excludes"] = str(CONFIG.get("excludes", "")) + "," + args.exclude
    if args.max_size:
        opts["max_file_kb"] = max(1, args.max_size)
    if args.include_comments:
        opts["scan_comments"] = True
    if args.no_tests:
        CONFIG["scan_tests"] = False
    if not args.no_allowlist:
        opts["allowlist"] = Allowlist.load(args.allowlist or str(_ALLOWLIST))
        if args.allowlist and not Path(args.allowlist).expanduser().is_file():
            print(f"[WARN] allowlist not found: {args.allowlist}", file=sys.stderr)
    if args.baseline:
        base = load_baseline(args.baseline)
        if not base:
            return 1
        opts["baseline_fps"] = base["fingerprints"]

    live = sys.stdout.isatty() and not fmt and not args.quiet
    rep = scan_path(str(target), opts, live=live)
    if rep.get("error"):
        print(f"[ERROR] {rep['error']}", file=sys.stderr)
        return 1

    if args.save_baseline is not None:
        p = save_baseline(rep, args.save_baseline or None)
        if p:
            print(f"[+] baseline saved: {p} ({len(rep['all_fingerprints'])} fingerprints)", file=sys.stderr)

    rc = 0
    if fmt:
        rc = _emit(EXPORTERS[fmt][0](rep), args.output)
    elif args.output:
        rc = _emit(report_to_txt(rep), args.output)
    elif args.quiet:
        c = rep["counts"]
        print("OCryptScan " + rep["target"] + ": grade " + rep["grade"]["grade"] + " (" + str(rep["grade"]["score"])
              + ") — " + " ".join(s + "=" + str(c[s]) for s in SEVERITIES) + " — " + str(rep["files_scanned"]) + " files")
    elif args.grade:
        render_summary(rep)
        render_grade(rep)
    else:
        render_report(rep, limit=args.limit)

    if args.fail_on:
        breach = [f for f in rep["findings"] if sev_at_least(f["severity"], args.fail_on)]
        if breach:
            print(f"[FAIL] {len(breach)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    if args.min_grade:
        order = ["F", "E", "D", "C", "B", "A", "A+"]
        want = args.min_grade.upper()
        if want not in order:
            print(f"[WARN] invalid --min-grade {args.min_grade}", file=sys.stderr)
        elif order.index(rep["grade"]["grade"]) < order.index(want):
            print(f"[FAIL] grade {rep['grade']['grade']} below required {want}", file=sys.stderr)
            rc = 2
    return rc
