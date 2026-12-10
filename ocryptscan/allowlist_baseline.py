from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .configuration import _BASELINE_DIR
from .ui_primitives import err, stamp

class Allowlist:
    """Entries (one per line):
         RULE-ID                    suppress rule everywhere
         path/glob/**               suppress all rules in matching files
         RULE-ID:path/glob          suppress rule in matching files
         fp:<fingerprint>           suppress a single finding
    """

    def __init__(self) -> None:
        self.rules: set = set()
        self.globs: List[str] = []
        self.rule_globs: List[Tuple[str, str]] = []
        self.fps: set = set()
        self.source: str = ""

    @classmethod
    def load(cls, path: Optional[str]) -> "Allowlist":
        al = cls()
        if not path:
            return al
        p = Path(path).expanduser()
        if not p.is_file():
            return al
        try:
            for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
                al.add(raw)
            al.source = str(p)
        except OSError:
            pass
        return al

    def add(self, raw: str) -> None:
        ln = raw.split("#", 1)[0].strip()
        if not ln:
            return
        if ln.lower().startswith("fp:"):
            self.fps.add(ln[3:].strip())
        elif re.fullmatch(r"[A-Z]+-[A-Z]+-\d{3}", ln):
            self.rules.add(ln)
        elif re.match(r"[A-Z]+-[A-Z]+-\d{3}:", ln):
            rid, g = ln.split(":", 1)
            self.rule_globs.append((rid, g.strip()))
        else:
            self.globs.append(ln)

    def __len__(self) -> int:
        return len(self.rules) + len(self.globs) + len(self.rule_globs) + len(self.fps)

    @staticmethod
    def _gmatch(rel: str, g: str) -> bool:
        rel = rel.replace("\\", "/")
        return fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, "*/" + g) or rel.startswith(g.rstrip("*/") + "/")

    def allows(self, f: Dict[str, Any]) -> bool:
        if f["rule"] in self.rules or f.get("fingerprint") in self.fps:
            return True
        rel = f["file"]
        if any(self._gmatch(rel, g) for g in self.globs):
            return True
        return any(rid == f["rule"] and self._gmatch(rel, g) for rid, g in self.rule_globs)


def finding_fingerprint(rule_id: str, rel: str, snippet: str) -> str:
    norm = re.sub(r"\s+", " ", snippet.strip())
    return hashlib.sha256((rule_id + "|" + rel.replace("\\", "/") + "|" + norm).encode("utf-8", "replace")).hexdigest()[:16]


def save_baseline(report: Dict[str, Any], path: Optional[str] = None) -> Optional[Path]:
    target = Path(path).expanduser() if path else _BASELINE_DIR / (
        _safe_name(report.get("target", "scan")) + "-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".json")
    data = {
        "tool": "OCryptScan", "version": __version__, "taken": stamp(),
        "target": report.get("target"), "grade": report.get("grade", {}).get("grade"),
        "score": report.get("grade", {}).get("score"),
        "fingerprints": report.get("all_fingerprints") or sorted({f["fingerprint"] for f in report.get("findings", [])}),
        "findings": [{k: f[k] for k in ("fingerprint", "rule", "file", "line", "severity", "title")}
                     for f in report.get("findings", [])],
    }
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return target
    except OSError as e:
        err("Cannot write baseline: " + str(e))
        return None


def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    try:
        d = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        if isinstance(d, dict) and "fingerprints" in d:
            return d
        err("Not an OCryptScan baseline file.")
    except (OSError, ValueError) as e:
        err("Cannot load baseline: " + str(e))
    return None


def _safe_name(s: str) -> str:
    base = Path(str(s)).name or "scan"
    return re.sub(r"[^A-Za-z0-9._-]", "_", base)[:60] or "scan"
