from __future__ import annotations

import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .allowlist_baseline import Allowlist, finding_fingerprint
from .configuration import CONFIG
from .context_heuristics import _apply_context, in_data_line, is_comment_line, is_test_path, suppressed_ids
from .crypto_posture_grading import compute_grade
from .file_discovery import _exclude_patterns, discover_files, read_text_safely
from .finding_model import CATEGORIES, SEVERITIES, _SEV_RANK, sev_at_least, sev_shift
from .language_map import parse_lang_filter
from .rule_registry import RULES
from .ui_primitives import Spinner, stamp

_RULES_BY_LANG: Dict[str, List[Dict[str, Any]]] = {}


def rules_for(lang: str, categories: Optional[set] = None) -> List[Dict[str, Any]]:
    key = lang + "|" + ",".join(sorted(categories)) if categories else lang
    if key not in _RULES_BY_LANG:
        _RULES_BY_LANG[key] = [r for r in RULES if lang in r["langs"] and
                               (not categories or r["category"] in categories)]
    return _RULES_BY_LANG[key]


def _snippet(line: str, limit: int = 160) -> str:
    s = line.strip().replace("\t", " ")
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _mask_secrets(snip: str, rule: Dict[str, Any]) -> str:
    """Partially redact literal secrets in snippets so reports don't leak them."""
    if rule["category"] not in ("secret", "jwt") or rule["id"] == "SEC-ANY-001":
        return snip

    def _m(mo: "re.Match[str]") -> str:
        q, body = mo.group(1), mo.group(2)
        if len(body) <= 4:
            return q + "*" * len(body) + q
        keep = max(2, len(body) // 6)
        return q + body[:keep] + "*" * min(12, len(body) - keep) + q
    return re.sub(r"(['\"`])([^'\"`]{4,})\1", _m, snip)


def scan_text(text: str, lang: str, rel: str, opts: Optional[Dict[str, Any]] = None) -> Tuple[List[Dict[str, Any]], int]:
    """Scan one file's content. Returns (findings, suppressed_count). Pure function, no I/O."""
    opts = opts or {}
    categories = opts.get("categories")
    ctx_n = int(opts.get("context_lines", CONFIG.get("context_lines", 4)))
    scan_comments = bool(opts.get("scan_comments", CONFIG.get("scan_comments", False)))
    test_file = is_test_path(rel)
    lines = text.splitlines()
    findings: List[Dict[str, Any]] = []
    suppressed = 0
    rules = rules_for(lang, categories)
    absent_cache: Dict[str, bool] = {}
    in_block_comment = False
    for idx, line in enumerate(lines):
        if not line.strip() or len(line) > 4000:
            continue
        stripped = line.strip()
        # crude block-comment tracking for C-like languages
        if lang in ("java", "js", "go", "php", "cs", "c"):
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                if not scan_comments:
                    continue
            elif stripped.startswith("/*") and "*/" not in stripped:
                in_block_comment = True
                if not scan_comments:
                    continue
        if lang == "py" and stripped.startswith(('"""', "'''")) and stripped.count('"""') + stripped.count("'''") == 1:
            in_block_comment = not in_block_comment
            if not scan_comments:
                continue
        elif lang == "py" and in_block_comment:
            if not scan_comments:
                continue
        comment = is_comment_line(line, lang)
        if comment and not scan_comments:
            # PEM keys and secrets inside comments still matter
            if "PRIVATE KEY" not in line:
                continue
        sup = suppressed_ids(line)
        prev_sup = suppressed_ids(lines[idx - 1]) if idx > 0 and is_comment_line(lines[idx - 1], lang) else None
        lo, hi = max(0, idx - ctx_n), min(len(lines), idx + ctx_n + 1)
        window = "\n".join(lines[lo:hi])
        seen_here: Dict[str, int] = {}
        for rule in rules:
            m = rule["pattern"].search(line)
            if not m:
                continue
            if rule["negative"] is not None and rule["negative"].search(line):
                continue
            if rule["absent"] is not None:
                rid = rule["id"]
                if rid not in absent_cache:
                    absent_cache[rid] = bool(rule["absent"].search(text))
                if absent_cache[rid]:
                    continue
            sev = rule["severity"]
            note = ""
            if rule["check"] is not None:
                try:
                    res = rule["check"](m, line, window)
                except Exception:
                    res = None
                if res is None:
                    continue
                if isinstance(res, tuple):
                    sev, note = res[0], res[1]
                else:
                    sev = str(res)
            sev2, note2 = _apply_context(rule, sev, line, window, rel)
            if sev2 is None:
                continue
            sev = sev2
            note = "; ".join(x for x in (note, note2) if x)
            if lang != "cfg" and rule["category"] not in ("secret", "jwt") and in_data_line(line, lang):
                sev = sev_shift(sev, -2)
                note = (note + "; " if note else "") + "string-literal data line (lookup table / pattern / docs)"
            if comment:
                sev = sev_shift(sev, -1)
                note = (note + "; " if note else "") + "found in a comment"
            if test_file:
                sev = sev_shift(sev, -1)
                note = (note + "; " if note else "") + "test / example path"
            snip = _mask_secrets(_snippet(line), rule)
            f = {
                "rule": rule["id"], "category": rule["category"], "severity": sev,
                "title": rule["title"], "file": rel.replace("\\", "/"), "line": idx + 1,
                "column": m.start() + 1, "snippet": snip, "lang": lang,
                "cwe": rule["cwe"], "owasp": rule["owasp"], "mitre": rule["mitre"],
                "fix": rule["fix"], "note": note, "confidence": rule["confidence"],
                "fingerprint": finding_fingerprint(rule["id"], rel, line),
            }
            if (sup is not None and (not sup or rule["id"] in sup)) or \
               (prev_sup is not None and (not prev_sup or rule["id"] in prev_sup)):
                suppressed += 1
                continue
            # one finding per category per line — keep the most severe
            cat = rule["category"]
            if cat in ("secret", "hash", "password", "random") and cat in seen_here:
                j = seen_here[cat]
                if _SEV_RANK[sev] > _SEV_RANK[findings[j]["severity"]]:
                    findings[j] = f
                continue
            if cat in ("secret", "hash", "password", "random"):
                seen_here[cat] = len(findings)
            findings.append(f)
    return findings, suppressed


def scan_path(target: str, opts: Optional[Dict[str, Any]] = None,
              live: bool = False) -> Dict[str, Any]:
    """Scan a directory or file. Read-only; never executes anything."""
    opts = dict(opts or {})
    t0 = time.time()
    root = Path(target).expanduser()
    report: Dict[str, Any] = {
        "tool": "OCryptScan", "version": __version__, "target": str(root),
        "started": stamp(), "started_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "findings": [], "files_scanned": 0, "lines_scanned": 0, "skipped": {}, "skipped_files": [],
        "languages": {}, "suppressed": 0, "allowlisted": 0, "baselined": 0, "error": "",
    }
    if not root.exists():
        report["error"] = "path not found: " + str(root)
        return report
    langs = opts.get("langs")
    if langs is None:
        langs = parse_lang_filter(str(CONFIG.get("languages", "all")))
    excludes = _exclude_patterns(opts.get("excludes", CONFIG.get("excludes", "")))
    max_bytes = int(opts.get("max_file_kb", CONFIG.get("max_file_kb", 1024))) * 1024
    files, skipped = discover_files(root, langs, excludes, bool(CONFIG.get("follow_symlinks")),
                                    int(CONFIG.get("max_files", 50000)))
    if not CONFIG.get("scan_tests", True) and not opts.get("force_tests"):
        kept = []
        for p, lg in files:
            rel = os.path.relpath(str(p), str(root)) if root.is_dir() else p.name
            if is_test_path(rel):
                skipped["excluded"] = skipped.get("excluded", 0) + 1
            else:
                kept.append((p, lg))
        files = kept
    allow: Allowlist = opts.get("allowlist") or Allowlist()
    base_fps = set(opts.get("baseline_fps") or [])
    spin = Spinner("scanning") if live else None
    total = len(files)
    for i, (p, lang) in enumerate(files, 1):
        rel = os.path.relpath(str(p), str(root)) if root.is_dir() else p.name
        if spin:
            spin.tick(str(i) + "/" + str(total) + " " + rel[-36:])
        text, reason = read_text_safely(p, max_bytes)
        if text is None:
            rkey = ("too_large" if reason.startswith("too large") else "minified" if reason.startswith("minified")
                    else reason.split(":")[0].strip() or "other")
            skipped[rkey] = skipped.get(rkey, 0) + 1
            if len(report["skipped_files"]) < 200:
                report["skipped_files"].append({"file": rel, "reason": reason})
            continue
        report["files_scanned"] += 1
        report["lines_scanned"] += text.count("\n") + 1
        report["languages"][lang] = report["languages"].get(lang, 0) + 1
        try:
            ff, sup = scan_text(text, lang, rel, opts)
        except Exception as e:  # never crash on a pathological file
            report["skipped_files"].append({"file": rel, "reason": "scanner error: " + str(e)[:80]})
            continue
        report["suppressed"] += sup
        for f in ff:
            if allow.allows(f):
                report["allowlisted"] += 1
            elif f["fingerprint"] in base_fps:
                report["baselined"] += 1
            else:
                report["findings"].append(f)
    if spin:
        spin.done()
    report["skipped"] = {k: v for k, v in skipped.items() if v}
    report["files_total"] = total
    report["duration"] = round(time.time() - t0, 3)
    finalize_report(report, opts.get("min_severity"))
    return report


def finalize_report(report: Dict[str, Any], min_sev: Optional[str] = None) -> None:
    """Sort, compute counters and grade (grade uses ALL findings, display uses min_sev)."""
    ff = report["findings"]
    ff.sort(key=lambda f: (-_SEV_RANK[f["severity"]], f["file"], f["line"], f["rule"]))
    report["grade"] = compute_grade(ff, report.get("files_scanned", 0), report.get("lines_scanned", 0))
    report["all_fingerprints"] = sorted({f["fingerprint"] for f in ff})
    floor = min_sev or CONFIG.get("min_severity", "low")
    report["min_severity"] = floor
    report["hidden_below_floor"] = sum(1 for f in ff if not sev_at_least(f["severity"], floor))
    report["findings"] = [f for f in ff if sev_at_least(f["severity"], floor)]
    report["counts"] = {s: sum(1 for f in report["findings"] if f["severity"] == s) for s in SEVERITIES}
    report["by_category"] = {c: sum(1 for f in report["findings"] if f["category"] == c) for c in CATEGORIES}
