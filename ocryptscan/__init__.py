# OCryptScan — Weak-Cryptography Source Auditor
# Crypto-focused static analyser (SAST) for source and config across many
# languages: broken/weak hashes with context heuristics, weak ciphers and
# modes, weak key sizes, insecure randomness, hardcoded keys/secrets, weak
# password hashing/KDF, insecure TLS code, risky crypto APIs and JWT signing.
# Grades crypto posture, with allowlist/baseline and SARIF. Standard library only.

__version__ = "1.0.1"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

# Importing this module runs its rule-registration calls, populating the
# rule registry before any scan uses it.
from . import rules as _rules  # noqa: E402,F401
