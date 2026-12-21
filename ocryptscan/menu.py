from __future__ import annotations

import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .interactive import module_about, module_allowlist, module_baseline, module_category, module_demo, module_explain, module_export_last, module_grade, module_language, module_rules, module_scan, module_settings, module_snippet
from .rules_engine import RULES
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Project Scan",   "all rules, grade, findings, fixes"),
    ("2",  C.GREEN,   "Quick Grade",         "A+…F crypto posture with subscores"),
    ("3",  C.CYAN,    "Language Filter",     "scan only selected languages"),
    ("4",  C.CYAN,    "Category Focus",      "hashes / ciphers / keys / RNG / TLS ..."),
    ("5",  C.CYAN,    "Scan Snippet",        "paste code and audit it instantly"),
    ("6",  C.MAGENTA, "Rule Catalogue",      "browse " + str(len(RULES)) + " rules with CWE tags"),
    ("7",  C.MAGENTA, "Explain Rule",        "why it matters & how to fix"),
    ("8",  C.MAGENTA, "Baseline / Diff",     "snapshot & show only new findings"),
    ("9",  C.BLUE,    "Allowlist",           "accepted risks & false positives"),
    ("10", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF"),
    ("11", C.BLUE,    "Demo / Self-Test",    "multi-language vulnerable corpus"),
    ("S",  C.YELLOW,  "Settings",            "size limit, excludes, floor ..."),
    ("A",  C.YELLOW,  "About",               "version & grading model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_scan,
    "2":  module_grade,
    "3":  module_language,
    "4":  module_category,
    "5":  module_snippet,
    "6":  module_rules,
    "7":  module_explain,
    "8":  module_baseline,
    "9":  module_allowlist,
    "10": module_export_last,
    "11": module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
