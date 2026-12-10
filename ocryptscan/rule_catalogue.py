from __future__ import annotations

from typing import Any, Dict, List, Optional

from .ansi_colour_system import C, color
from .configuration import _ALLOWLIST
from .finding_model import CATEGORIES, sev_label
from .language_map import LANGUAGES
from .rule_registry import ALL_LANGS, CWE_NAMES, RULES, RULE_INDEX
from .ui_primitives import err, hint, print_header, section, table, wrap_print

def rules_catalogue(category: Optional[str] = None, lang: Optional[str] = None) -> List[Dict[str, Any]]:
    out = []
    for r in RULES:
        if category and r["category"] != category:
            continue
        if lang and lang not in r["langs"]:
            continue
        out.append(r)
    return out


def render_rules(category: Optional[str] = None, lang: Optional[str] = None) -> None:
    rs = rules_catalogue(category, lang)
    section("Rule Catalogue (" + str(len(rs)) + " rules)")
    rows = []
    for r in rs:
        langs = "all" if set(r["langs"]) >= set(ALL_LANGS) else ",".join(r["langs"])
        rows.append([r["id"], sev_label(r["severity"]), r["category"], ",".join(r["cwe"]), langs, r["title"]])
    table(["ID", "SEVERITY", "CAT", "CWE", "LANGS", "TITLE"], rows, max_col=52)


def rules_as_text(category: Optional[str] = None, lang: Optional[str] = None) -> str:
    out = []
    for r in rules_catalogue(category, lang):
        out.append(r["id"].ljust(14) + r["severity"].ljust(9) + r["category"].ljust(10)
                   + ",".join(r["cwe"]).ljust(22) + r["title"])
    return "\n".join(out)


def explain_rule(rid: str) -> bool:
    r = RULE_INDEX.get(rid.strip().upper())
    if not r:
        err("Unknown rule id: " + rid)
        near = [k for k in RULE_INDEX if rid.strip().upper()[:4] in k][:8]
        if near:
            hint("Did you mean: " + ", ".join(near))
        return False
    print_header("Rule " + r["id"])
    print(f"  │ Title      : {color(r['title'], C.WHITE + C.BOLD)}")
    print(f"  │ Category   : {CATEGORIES[r['category']][0]}")
    print(f"  │ Severity   : {sev_label(r['severity'])}  " + color("(default — context may adjust)", C.DIM))
    print(f"  │ Confidence : {r['confidence']}")
    print(f"  │ Languages  : {', '.join(LANGUAGES[x].split(' ')[0] for x in r['langs'])}")
    for cw in r["cwe"]:
        print(f"  │ CWE        : {cw}  " + color(CWE_NAMES.get(cw, ""), C.DIM))
    print(f"  │ OWASP      : {r['owasp']}")
    print(f"  │ MITRE      : {r['mitre']}")
    if r["ctx"]:
        print(f"  │ Context    : {r['ctx']} heuristic (severity adjusted from surrounding code)")
    if r["absent"] is not None:
        print(f"  │ Condition  : only reported when the file lacks /{r['absent'].pattern[:60]}/")
    section("Why it matters")
    wrap_print(r["desc"])
    section("Fix")
    wrap_print(r["fix"], clr=C.GREEN)
    section("Pattern")
    wrap_print(r["pattern"].pattern, clr=C.MAGENTA)
    section("Suppress")
    hint("inline:     <code>  # nocrypt:" + r["id"] + "   (or // nocrypt:" + r["id"] + ")")
    hint("allowlist:  " + r["id"] + ":path/glob/**   in " + str(_ALLOWLIST))
    return True
