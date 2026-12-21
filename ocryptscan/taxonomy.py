from __future__ import annotations

from typing import Dict

OWASP_CRYPTO = "A02:2021 Cryptographic Failures"
OWASP_AUTH   = "A07:2021 Identification & Authentication Failures"
OWASP_MISCFG = "A05:2021 Security Misconfiguration"
OWASP_COMP   = "A06:2021 Vulnerable & Outdated Components"
OWASP_INTEG  = "A08:2021 Software & Data Integrity Failures"

MITRE_WEAKEN = "T1600 Weaken Encryption"
MITRE_CREDS  = "T1552.001 Unsecured Credentials: Credentials In Files"
MITRE_AITM   = "T1557 Adversary-in-the-Middle"
MITRE_CRACK  = "T1110.002 Brute Force: Password Cracking"
MITRE_FORGE  = "T1606 Forge Web Credentials"
MITRE_KEYS   = "T1552.004 Unsecured Credentials: Private Keys"

CWE_NAMES: Dict[str, str] = {
    "CWE-261": "Weak Encoding for Password",
    "CWE-295": "Improper Certificate Validation",
    "CWE-297": "Improper Validation of Certificate with Host Mismatch",
    "CWE-321": "Use of Hard-coded Cryptographic Key",
    "CWE-323": "Reusing a Nonce, Key Pair in Encryption",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-328": "Use of Weak Hash",
    "CWE-329": "Generation of Predictable IV with CBC Mode",
    "CWE-330": "Use of Insufficiently Random Values",
    "CWE-338": "Use of Cryptographically Weak PRNG",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-353": "Missing Support for Integrity Check",
    "CWE-757": "Selection of Less-Secure Algorithm During Negotiation",
    "CWE-759": "Use of a One-Way Hash without a Salt",
    "CWE-760": "Use of a One-Way Hash with a Predictable Salt",
    "CWE-780": "Use of RSA Algorithm without OAEP",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-916": "Use of Password Hash With Insufficient Computational Effort",
    "CWE-1204": "Generation of Weak Initialization Vector (IV)",
    "CWE-1240": "Use of a Cryptographic Primitive with a Risky Implementation",
}

ALL_LANGS = ("py", "java", "js", "go", "php", "cs", "c", "rb", "cfg")
CODE_LANGS = ("py", "java", "js", "go", "php", "cs", "c", "rb")
