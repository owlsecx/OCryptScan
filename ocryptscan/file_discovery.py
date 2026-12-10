from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .language_map import detect_language

def _exclude_patterns(spec: str) -> List[str]:
    return [p.strip() for p in (spec or "").split(",") if p.strip()]


def _is_excluded(name: str, rel: str, pats: List[str]) -> bool:
    for p in pats:
        if fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p):
            return True
    return False


def discover_files(root: Path, langs: Optional[set], excludes: List[str],
                   follow: bool = False, max_files: int = 50000) -> Tuple[List[Tuple[Path, str]], Dict[str, int]]:
    """Walk root and return [(path, lang)] plus skip counters. Never raises."""
    skipped = {"excluded": 0, "unknown_type": 0, "lang_filtered": 0, "unreadable": 0, "limit": 0}
    out: List[Tuple[Path, str]] = []
    if root.is_file():
        lang = detect_language(root)
        if lang is None:
            lang = _sniff_language(root)
        if lang and (langs is None or lang in langs):
            out.append((root, lang))
        else:
            skipped["unknown_type" if lang is None else "lang_filtered"] += 1
        return out, skipped

    def _onerror(e: OSError) -> None:
        skipped["unreadable"] += 1

    for dirpath, dirnames, filenames in os.walk(str(root), topdown=True, onerror=_onerror, followlinks=follow):
        rel_dir = os.path.relpath(dirpath, str(root))
        keep = []
        for d in dirnames:
            rd = os.path.normpath(os.path.join(rel_dir, d))
            if _is_excluded(d, rd, excludes):
                skipped["excluded"] += 1
            else:
                keep.append(d)
        dirnames[:] = sorted(keep)
        for fn in sorted(filenames):
            rel = os.path.normpath(os.path.join(rel_dir, fn))
            if _is_excluded(fn, rel, excludes):
                skipped["excluded"] += 1
                continue
            p = Path(dirpath) / fn
            if p.is_symlink() and not follow:
                skipped["excluded"] += 1
                continue
            lang = detect_language(p)
            if lang is None:
                skipped["unknown_type"] += 1
                continue
            if langs is not None and lang not in langs:
                skipped["lang_filtered"] += 1
                continue
            if len(out) >= max_files:
                skipped["limit"] += 1
                continue
            out.append((p, lang))
    return out, skipped


def _sniff_language(p: Path) -> Optional[str]:
    """Guess language from a shebang for extension-less single files."""
    try:
        with open(p, "rb") as fh:
            head = fh.read(200).decode("utf-8", "replace")
    except OSError:
        return None
    first = head.splitlines()[0] if head else ""
    if first.startswith("#!"):
        for key, lang in (("python", "py"), ("node", "js"), ("ruby", "rb"), ("php", "php")):
            if key in first:
                return lang
    return None


def read_text_safely(p: Path, max_bytes: int) -> Tuple[Optional[str], str]:
    """Return (text, reason). text None means skipped (binary/huge/unreadable)."""
    try:
        size = p.stat().st_size
    except OSError as e:
        return None, "unreadable: " + str(e.strerror or e)
    if size > max_bytes:
        return None, "too large (" + str(size // 1024) + " KB)"
    try:
        with open(p, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except (OSError, PermissionError) as e:
        return None, "unreadable: " + str(getattr(e, "strerror", "") or e)
    if b"\x00" in data[:8192]:
        return None, "binary"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", "replace")
    if text and max(len(x) for x in text.splitlines() or [""]) > 5000 and text.count("\n") < 5:
        return None, "minified / single-line blob"
    return text, ""
