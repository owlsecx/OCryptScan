# OCryptScan — Weak-Cryptography Source Auditor
# Static, read-only auditor for weak cryptography in source and config: broken
# hashes and ciphers, small key sizes, insecure RNG, hard-coded secrets, weak
# KDFs/password hashing, risky TLS code and configuration, dangerous crypto APIs
# and JWT pitfalls across many languages. Context heuristics, an allowlist and
# baseline, a letter grade, and TXT/MD/JSON/CSV/SARIF export.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

# Importing the checks catalogue runs its R(...) registration calls, which
# populate the shared RULES table before any scan is performed.
from . import checks as _checks  # noqa: E402,F401
