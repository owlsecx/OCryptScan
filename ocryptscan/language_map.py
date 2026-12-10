from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Optional, Tuple

LANGUAGES: Dict[str, str] = {
    "py":   "Python",
    "java": "Java / Kotlin / Scala",
    "js":   "JavaScript / TypeScript",
    "go":   "Go",
    "php":  "PHP",
    "cs":   "C# / .NET",
    "c":    "C / C++",
    "rb":   "Ruby",
    "cfg":  "Config (YAML/JSON/XML/INI/.env/properties)",
}


_EXT_LANG: Dict[str, str] = {
    ".py": "py", ".pyw": "py", ".pyi": "py",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
    ".vue": "js", ".svelte": "js",
    ".go": "go",
    ".php": "php", ".phtml": "php", ".php5": "php", ".php7": "php", ".inc": "php",
    ".cs": "cs", ".vb": "cs", ".cshtml": "cs",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c",
    ".hxx": "c", ".m": "c", ".mm": "c",
    ".rb": "rb", ".erb": "rb", ".rake": "rb", ".gemspec": "rb",
    ".yml": "cfg", ".yaml": "cfg", ".json": "cfg", ".xml": "cfg", ".ini": "cfg",
    ".conf": "cfg", ".cfg": "cfg", ".cnf": "cfg", ".properties": "cfg", ".toml": "cfg",
    ".env": "cfg", ".config": "cfg", ".tf": "cfg", ".hcl": "cfg", ".plist": "cfg",
    ".pem": "cfg", ".key": "cfg", ".p8": "cfg", ".ppk": "cfg", ".asc": "cfg",
}


_NAME_LANG: Dict[str, str] = {
    "dockerfile": "cfg", ".env": "cfg", "gemfile": "rb", "rakefile": "rb",
    "docker-compose.yml": "cfg", "nginx.conf": "cfg", "openssl.cnf": "cfg",
    "web.config": "cfg", "app.config": "cfg", ".npmrc": "cfg", ".pypirc": "cfg",
}


_COMMENT_PREFIX: Dict[str, Tuple[str, ...]] = {
    "py":   ("#",),
    "rb":   ("#",),
    "cfg":  ("#", ";", "//", "<!--"),
    "php":  ("//", "#", "*", "/*"),
    "java": ("//", "*", "/*"),
    "js":   ("//", "*", "/*"),
    "go":   ("//", "*", "/*"),
    "cs":   ("//", "*", "/*", "'"),
    "c":    ("//", "*", "/*"),
}


def detect_language(path: Path) -> Optional[str]:
    name = path.name.lower()
    if name in _NAME_LANG:
        return _NAME_LANG[name]
    if name.startswith(".env"):
        return "cfg"
    return _EXT_LANG.get(path.suffix.lower())


def parse_lang_filter(spec: str) -> Optional[set]:
    """'all' → None; 'py,js' → {'py','js'}. Accepts friendly aliases."""
    if not spec or spec.strip().lower() in ("all", "*", "any"):
        return None
    alias = {"python": "py", "javascript": "js", "typescript": "js", "ts": "js", "node": "js",
             "kotlin": "java", "scala": "java", "golang": "go", "csharp": "cs", "c#": "cs",
             "dotnet": "cs", "cpp": "c", "c++": "c", "ruby": "rb", "config": "cfg",
             "yaml": "cfg", "json": "cfg", "xml": "cfg"}
    out = set()
    for part in re.split(r"[,\s]+", spec.strip().lower()):
        if not part:
            continue
        part = alias.get(part, part)
        if part in LANGUAGES:
            out.add(part)
    return out or None
