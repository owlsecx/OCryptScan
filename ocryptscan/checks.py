from __future__ import annotations

import re
from typing import Any, Callable, Optional

from .context import _looks_placeholder, _pem_body_check, shannon_entropy
from .rules_engine import R
from .taxonomy import ALL_LANGS, CODE_LANGS, CWE_NAMES, MITRE_AITM, MITRE_CRACK, MITRE_CREDS, MITRE_FORGE, MITRE_KEYS, OWASP_AUTH, OWASP_COMP, OWASP_CRYPTO

def _int_group(m: "re.Match[str]", name: str = "n") -> Optional[int]:
    try:
        raw = m.group(name)
    except (IndexError, KeyError):
        return None
    if raw is None:
        return None
    raw = raw.replace("_", "").replace("'", "")
    try:
        if raw.lower().startswith("0x"):
            return int(raw, 16)
        return int(raw)
    except ValueError:
        return None

def keysize_check(min_ok: int, hard_fail: int) -> Callable[..., Any]:
    """Return severity based on a captured key size (group 'n')."""
    def _chk(m: "re.Match[str]", line: str, window: str) -> Any:
        n = _int_group(m)
        if n is None:
            return None
        if n < hard_fail:
            return ("critical", str(n) + "-bit key is trivially breakable")
        if n < min_ok:
            return ("high", str(n) + "-bit key is below the " + str(min_ok) + "-bit minimum")
        return None
    return _chk

def ec_check(m: "re.Match[str]", line: str, window: str) -> Any:
    raw = (m.group("n") or "").lower()
    digits = re.findall(r"\d{3}", raw)
    if not digits:
        return None
    n = int(digits[0])
    if n < 224:
        return ("high", "elliptic curve of " + str(n) + " bits (< 256)")
    if n < 256:
        return ("medium", "elliptic curve of " + str(n) + " bits (< 256)")
    return None

def iter_check(m: "re.Match[str]", line: str, window: str) -> Any:
    n = _int_group(m)
    if n is None:
        return None
    if n < 10000:
        return ("high", str(n) + " iterations — trivially brute-forced (OWASP: ≥600,000 for PBKDF2-SHA256)")
    if n < 100000:
        return ("medium", str(n) + " iterations — below modern guidance (≥600,000)")
    if n < 310000:
        return ("low", str(n) + " iterations — consider ≥600,000 for PBKDF2-SHA256")
    return None

def bcrypt_cost_check(m: "re.Match[str]", line: str, window: str) -> Any:
    n = _int_group(m)
    if n is None:
        return None
    if n < 8:
        return ("high", "bcrypt cost " + str(n) + " is far too low")
    if n < 10:
        return ("medium", "bcrypt cost " + str(n) + " — use ≥ 12")
    return None

def aes128_check(m: "re.Match[str]", line: str, window: str) -> Any:
    n = _int_group(m)
    if n is None:
        return None
    if n in (128, 16):
        return ("info", "AES-128 is still secure, AES-256 preferred for long-term / PQ margin")
    if n in (64, 56, 40, 8, 7, 5):
        return ("high", str(n) + "-unit symmetric key is too short")
    return None

def php_openssl_noiv(m: "re.Match[str]", line: str, window: str) -> Any:
    start = m.end() - 1
    depth, args, i = 0, 1, start
    text = line
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                break
        elif ch == "," and depth == 1:
            args += 1
        i += 1
    if depth != 0:
        return None
    if args < 5:
        return ("high", "openssl_encrypt() called with " + str(args) + " args — no IV supplied")
    if re.search(r",\s*(['\"])\s*\1\s*\)", line) or re.search(r",\s*(null|''|\"\")\s*[,)]", line, re.I):
        return ("high", "openssl_encrypt() with empty IV")
    return None

def jwt_secret_check(m: "re.Match[str]", line: str, window: str) -> Any:
    lit = m.group("s") if "s" in m.re.groupindex else ""
    if lit is None:
        return None
    if len(lit) < 32:
        return ("high", "HMAC secret literal of " + str(len(lit)) + " chars (needs ≥ 32 random bytes)")
    return ("medium", "hardcoded JWT signing secret")

def literal_bytes_check(m: "re.Match[str]", line: str, window: str) -> Any:
    lit = m.group("s") if "s" in m.re.groupindex else None
    if lit is None:
        return "high"
    if _looks_placeholder(lit):
        return None
    return "high"

_WEAK_SUITE_TOKENS = re.compile(r"(?<![\w-])(?:RC4|DES-CBC3|3DES|DES|NULL|EXPORT|aNULL|eNULL|MD5|ADH|aes-\d{3}-ecb)(?![\w-])", re.I)

def _cfg_cipher_check(m: "re.Match[str]", line: str, window: str) -> Any:
    """Ignore tokens that are explicitly excluded (!RC4, -DES) in cipher strings."""
    tokens = re.split(r"[\s:,;'\"=]+", line)
    live = [t for t in tokens if t and not t.startswith(("!", "-", "+!"))]
    hits = [t for t in live if _WEAK_SUITE_TOKENS.fullmatch(t) or
            re.fullmatch(r"(?:\w+-)*(?:RC4|DES|3DES|NULL|EXPORT|MD5)(?:-\w+)*", t, re.I)]
    hits = [h for h in hits if not re.fullmatch(r"(?:ssl_?)?ciphers?|SSLCipherSuite|encryption|algorithm", h, re.I)]
    if not hits:
        return None
    return ("high", "weak suite token(s): " + ", ".join(sorted(set(hits))[:5]))

# ═══════════════════════════════════════════════════════════════
# RULES — (1) BROKEN / WEAK HASHES
# ═══════════════════════════════════════════════════════════════

_FIX_HASH = ("Use SHA-256/SHA-3/BLAKE2 for integrity; HMAC-SHA256 for authentication; "
             "Argon2id/scrypt/bcrypt for passwords. Keep MD5/SHA-1 only for non-security "
             "checksums and mark them explicitly (e.g. hashlib.md5(data, usedforsecurity=False)).")

R("HASH-PY-001", "hash", "medium", "MD5 used via hashlib", ["py"],
  r"\bhashlib\s*\.\s*(?:md5|new\s*\(\s*['\"]md5['\"])", ["CWE-328", "CWE-327"], _FIX_HASH,
  "MD5 is collision-broken since 2004; chosen-prefix collisions are practical.",
  ctx="hash", negative=r"usedforsecurity\s*=\s*False")
R("HASH-PY-002", "hash", "medium", "SHA-1 used via hashlib", ["py"],
  r"\bhashlib\s*\.\s*(?:sha1\b|new\s*\(\s*['\"]sha1['\"])", ["CWE-328", "CWE-327"], _FIX_HASH,
  "SHA-1 collisions are practical (SHAttered 2017, chosen-prefix 2020).",
  ctx="hash", negative=r"usedforsecurity\s*=\s*False")
R("HASH-PY-003", "hash", "high", "MD4/MD2 used via hashlib or PyCryptodome", ["py"],
  r"\b(?:hashlib\s*\.\s*new\s*\(\s*['\"]md[24]['\"]|Crypto\.Hash\s+import\s+MD[24]|\bMD[24]\.new\s*\()",
  ["CWE-328", "CWE-327"], _FIX_HASH, "MD2/MD4 are fully broken (preimage-level weaknesses).", ctx="hash")
R("HASH-PY-004", "hash", "medium", "Weak hash from PyCryptodome / cryptography", ["py"],
  r"\b(?:Crypto(?:dome)?\.Hash\s+import\s+(?:MD5|SHA1?)\b|\b(?:MD5|SHA1?)\.new\s*\(|hashes\.(?:MD5|SHA1)\s*\()",
  ["CWE-328"], _FIX_HASH, ctx="hash")
R("HASH-JAVA-001", "hash", "medium", "MessageDigest with MD5/SHA-1/MD2", ["java"],
  r"MessageDigest\s*\.\s*getInstance\s*\(\s*\"(?:MD5|MD2|MD4|SHA-?1|SHA)\"",
  ["CWE-328", "CWE-327"], _FIX_HASH, ctx="hash", flags=re.I)
R("HASH-JAVA-002", "hash", "medium", "Apache Commons DigestUtils weak hash", ["java"],
  r"DigestUtils\s*\.\s*(?:md5|sha1|sha|md2)(?:Hex)?\s*\(", ["CWE-328"], _FIX_HASH, ctx="hash")
R("HASH-JAVA-003", "hash", "medium", "Guava Hashing.md5()/sha1()", ["java"],
  r"Hashing\s*\.\s*(?:md5|sha1)\s*\(", ["CWE-328"], _FIX_HASH, ctx="hash")
R("HASH-JS-001", "hash", "medium", "Node crypto.createHash with MD5/SHA-1", ["js"],
  r"\bcreate(?:Hash|Hmac)\s*\(\s*['\"`](?:md5|md4|sha1|ripemd160|md5-sha1)['\"`]",
  ["CWE-328", "CWE-327"], _FIX_HASH, ctx="hash", flags=re.I)
R("HASH-JS-002", "hash", "medium", "Weak hash library (md5 / js-sha1 / CryptoJS.MD5)", ["js"],
  r"(?:require\s*\(\s*['\"](?:md5|blueimp-md5|js-md5|sha1|js-sha1)['\"]\s*\)|CryptoJS\s*\.\s*(?:MD5|SHA1|HmacMD5|HmacSHA1)\s*\()",
  ["CWE-328"], _FIX_HASH, ctx="hash")
R("HASH-GO-001", "hash", "medium", "Go crypto/md5 or crypto/sha1", ["go"],
  r"(?:\"crypto/(?:md5|sha1)\"|\b(?:md5|sha1)\s*\.\s*(?:New|Sum)\s*\(|golang\.org/x/crypto/md4)",
  ["CWE-328", "CWE-327"], _FIX_HASH, ctx="hash")
R("HASH-PHP-001", "hash", "medium", "PHP md5()/sha1() call", ["php"],
  r"(?<![\w$>:])(?:md5|sha1|md5_file|sha1_file)\s*\(", ["CWE-328"], _FIX_HASH, ctx="hash",
  negative=r"function\s+(?:md5|sha1)\b")
R("HASH-PHP-002", "hash", "medium", "PHP hash()/hash_hmac() with weak algorithm", ["php"],
  r"\bhash(?:_hmac|_init|_file)?\s*\(\s*['\"](?:md2|md4|md5|sha1|crc32b?|adler32|fnv\w*)['\"]",
  ["CWE-328"], _FIX_HASH, ctx="hash", flags=re.I)
R("HASH-CS-001", "hash", "medium", ".NET MD5 / SHA1 provider", ["cs"],
  r"\b(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)?\s*\.\s*Create\s*\(|new\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\s*\(|HMAC(?:MD5|SHA1)\s*\(|HashAlgorithm\s*\.\s*Create\s*\(\s*\"(?:MD5|SHA1)\"",
  ["CWE-328", "CWE-327"], _FIX_HASH, ctx="hash")
R("HASH-C-001", "hash", "medium", "OpenSSL MD5/SHA1/MD4 API", ["c"],
  r"\b(?:MD5|MD4|MD2|SHA1)(?:_Init|_Update|_Final)?\s*\(|\bEVP_(?:md5|md4|sha1|md5_sha1)\s*\(\s*\)|CC_(?:MD5|SHA1)\s*\(",
  ["CWE-328", "CWE-327"], _FIX_HASH, ctx="hash")
R("HASH-RB-001", "hash", "medium", "Ruby Digest::MD5 / SHA1", ["rb"],
  r"\b(?:Digest::(?:MD5|SHA1|RMD160)|OpenSSL::Digest::(?:MD5|SHA1)|OpenSSL::Digest\.new\s*\(\s*['\"](?:md5|sha1)['\"])",
  ["CWE-328"], _FIX_HASH, ctx="hash", flags=re.I)
R("HASH-CFG-001", "hash", "medium", "Weak digest algorithm in configuration", ["cfg"],
  r"(?:digest|hash|algorithm|signature_?alg|default_md|hash_?algo)\w*\s*[:=]\s*['\"]?(?:md5|md4|md2|sha1|sha-1)\b",
  ["CWE-328"], _FIX_HASH, ctx="hash", flags=re.I)
R("HASH-ANY-001", "hash", "high", "Signature scheme using MD5/SHA-1 (e.g. SHA1withRSA)", ALL_LANGS,
  r"\b(?:MD5|SHA1|SHA-1|MD2)with(?:RSA|DSA|ECDSA)(?:Encryption)?\b|\bsha1WithRSAEncryption\b|\bRSA-(?:MD5|SHA1)\b",
  ["CWE-327", "CWE-347"], "Sign with SHA-256 or stronger (SHA256withRSA/PSS, ECDSA-P256-SHA256, Ed25519).",
  "Signatures over weak hashes allow forgery via collisions (Flame malware, SHAmbles).", flags=re.I)

# ═══════════════════════════════════════════════════════════════
# RULES — (2) WEAK CIPHERS & MODES
# ═══════════════════════════════════════════════════════════════

_FIX_CIPHER = ("Replace with AES-256-GCM or ChaCha20-Poly1305 (AEAD) using a random 96-bit nonce "
               "per message; prefer high-level libraries (libsodium, Tink, cryptography Fernet/AESGCM).")
_FIX_ECB = ("Never use ECB: it leaks plaintext patterns. Use AES-GCM (\"AES/GCM/NoPadding\") "
            "or ChaCha20-Poly1305 with a unique nonce.")
_FIX_CBC = ("CBC without a MAC is malleable and padding-oracle prone. Use AES-GCM, or "
            "Encrypt-then-MAC with HMAC-SHA256 over IV||ciphertext and constant-time compare.")
_FIX_IV = ("Generate a fresh random IV/nonce for every encryption (os.urandom(12/16), SecureRandom, "
           "crypto.randomBytes) and prepend it to the ciphertext. Never hardcode or reuse IVs.")

R("CIPH-PY-001", "cipher", "high", "DES / 3DES / RC2 / RC4 / Blowfish (PyCryptodome)", ["py"],
  r"\b(?:from\s+Crypto(?:dome)?\.Cipher\s+import\s+[\w ,]*\b(?:DES3?|ARC2|ARC4|Blowfish|CAST|XOR)\b|\b(?:DES3?|ARC2|ARC4|Blowfish|CAST)\.new\s*\()",
  ["CWE-327"], _FIX_CIPHER, "Legacy 64-bit block ciphers (Sweet32) and RC4 (biased keystream) are broken.")
R("CIPH-PY-002", "cipher", "high", "Weak algorithm in pyca/cryptography", ["py"],
  r"\balgorithms\s*\.\s*(?:TripleDES|Blowfish|ARC4|CAST5|IDEA|SEED)\s*\(", ["CWE-327"], _FIX_CIPHER)
R("CIPH-PY-003", "cipher", "high", "ECB mode (Python)", ["py"],
  r"\b(?:MODE_ECB|modes\s*\.\s*ECB\s*\()", ["CWE-327"], _FIX_ECB, "ECB encrypts identical blocks identically.")
R("CIPH-PY-004", "cipher", "medium", "CBC mode without integrity protection (Python)", ["py"],
  r"\b(?:MODE_CBC|modes\s*\.\s*CBC\s*\()", ["CWE-353", "CWE-327"], _FIX_CBC,
  absent=r"\bhmac\b|HMAC|MODE_GCM|modes\.GCM|AESGCM|ChaCha20Poly1305|Poly1305|MODE_EAX|MODE_SIV|Fernet")
R("CIPH-JAVA-001", "cipher", "high", "Java Cipher with DES/3DES/RC4/RC2/Blowfish", ["java"],
  r"Cipher\s*\.\s*getInstance\s*\(\s*\"(?:DES|DESede|TripleDES|RC4|ARCFOUR|RC2|Blowfish|PBEWithMD5AndDES|PBEWithSHA1AndDESede|PBEWithMD5AndTripleDES)\b",
  ["CWE-327"], _FIX_CIPHER, flags=re.I)
R("CIPH-JAVA-002", "cipher", "high", "Java Cipher in explicit ECB mode", ["java"],
  r"Cipher\s*\.\s*getInstance\s*\(\s*\"[A-Za-z0-9]+/ECB/", ["CWE-327"], _FIX_ECB)
R("CIPH-JAVA-003", "cipher", "medium", "Java Cipher in CBC mode without MAC", ["java"],
  r"Cipher\s*\.\s*getInstance\s*\(\s*\"AES/CBC/", ["CWE-353"], _FIX_CBC,
  absent=r"Mac\.getInstance|Hmac|/GCM/")
R("CIPH-JAVA-004", "cipher", "high", "Java SecretKeySpec / KeyGenerator for DES/RC4", ["java"],
  r"(?:new\s+SecretKeySpec\s*\([^;]*\"(?:DES|DESede|RC4|ARCFOUR|Blowfish|RC2)\"|KeyGenerator\s*\.\s*getInstance\s*\(\s*\"(?:DES|DESede|RC4|ARCFOUR|Blowfish|RC2)\")",
  ["CWE-327"], _FIX_CIPHER)
R("CIPH-JAVA-005", "cipher", "high", "Zero / static IV (Java IvParameterSpec)", ["java"],
  r"new\s+IvParameterSpec\s*\(\s*(?:new\s+byte\s*\[\s*\d+\s*\]|\"[^\"]*\"\s*\.\s*getBytes|[A-Z_][A-Z0-9_]{2,}\b|\{)",
  ["CWE-329", "CWE-1204"], _FIX_IV, "A fixed IV makes CBC deterministic and CTR/GCM catastrophically insecure.")
R("CIPH-JAVA-006", "cipher", "high", "Static GCM nonce (GCMParameterSpec with fixed bytes)", ["java"],
  r"new\s+GCMParameterSpec\s*\(\s*\d+\s*,\s*(?:new\s+byte\s*\[|\"[^\"]*\"\s*\.\s*getBytes|[A-Z_][A-Z0-9_]{2,}\b)",
  ["CWE-323", "CWE-1204"], _FIX_IV, "Reusing a GCM nonce leaks the authentication key and XOR of plaintexts.")
R("CIPH-JS-001", "cipher", "high", "Node createCipheriv with weak algorithm", ["js"],
  r"create(?:De)?[Cc]ipher(?:iv)?\s*\(\s*['\"`](?:des|des3|des-ede\w*|des-ede3\w*|rc4\w*|rc2\w*|bf\w*|blowfish\w*|cast5?\w*|idea\w*)['\"`]",
  ["CWE-327"], _FIX_CIPHER, flags=re.I)
R("CIPH-JS-002", "cipher", "high", "ECB mode (Node / CryptoJS / forge)", ["js"],
  r"(?:['\"`]aes-\d{3}-ecb['\"`]|CryptoJS\s*\.\s*mode\s*\.\s*ECB|['\"`]AES-ECB['\"`]|mode\s*:\s*['\"`]ECB['\"`])",
  ["CWE-327"], _FIX_ECB, flags=re.I)
R("CIPH-JS-003", "cipher", "medium", "AES-CBC without MAC (Node / CryptoJS)", ["js"],
  r"(?:['\"`]aes-\d{3}-cbc['\"`]|CryptoJS\s*\.\s*mode\s*\.\s*CBC|name\s*:\s*['\"`]AES-CBC['\"`])",
  ["CWE-353"], _FIX_CBC, absent=r"createHmac|HmacSHA|['\"`]aes-\d{3}-gcm|AES-GCM|sign\s*\(", flags=re.I)
R("CIPH-JS-004", "cipher", "high", "CryptoJS DES / TripleDES / RC4 / Rabbit", ["js"],
  r"CryptoJS\s*\.\s*(?:DES|TripleDES|RC4|RC4Drop|Rabbit)\s*\.\s*(?:encrypt|decrypt)", ["CWE-327"], _FIX_CIPHER)
R("CIPH-JS-005", "cipher", "high", "Static IV / nonce in JavaScript", ["js"],
  r"\b(?:iv|nonce)\s*[:=]\s*(?:Buffer\s*\.\s*(?:from|alloc)\s*\(\s*(?:['\"`][^'\"`]+['\"`]|\d+)|new\s+Uint8Array\s*\(\s*(?:\d+|\[)|['\"`][0-9A-Fa-f]{16,}['\"`])",
  ["CWE-329", "CWE-1204"], _FIX_IV, flags=re.I, negative=r"randomBytes|getRandomValues")
R("CIPH-GO-001", "cipher", "high", "Go crypto/des or crypto/rc4", ["go"],
  r"(?:\"crypto/(?:des|rc4)\"|\bdes\s*\.\s*New(?:TripleDES)?Cipher\s*\(|\brc4\s*\.\s*NewCipher\s*\(|golang\.org/x/crypto/(?:blowfish|cast5|tea|xtea))",
  ["CWE-327"], _FIX_CIPHER)
R("CIPH-GO-002", "cipher", "medium", "Go CBC mode without MAC", ["go"],
  r"\bcipher\s*\.\s*NewCBC(?:En|De)crypter\s*\(", ["CWE-353"], _FIX_CBC, absent=r"crypto/hmac|NewGCM|chacha20poly1305")
R("CIPH-GO-003", "cipher", "high", "Go static IV / nonce", ["go"],
  r"\b(?:iv|nonce)\s*:?=\s*(?:\[\]byte\s*\(\s*\"|make\s*\(\s*\[\]byte\s*,\s*\d+\s*\)\s*$|\[\]byte\s*\{)",
  ["CWE-329", "CWE-323"], _FIX_IV, flags=re.I)
R("CIPH-GO-004", "cipher", "high", "Go ECB-style manual block encryption loop", ["go"],
  r"\bblock\s*\.\s*Encrypt\s*\(\s*\w+\s*\[\s*\w+\s*:\s*\w+\s*\+\s*(?:aes\.)?BlockSize", ["CWE-327"], _FIX_ECB, conf="low")
R("CIPH-PHP-001", "cipher", "high", "PHP openssl with DES/RC4/BF or ECB", ["php"],
  r"openssl_(?:en|de)crypt\s*\([^;]*['\"](?:des[\w-]*|rc4[\w-]*|rc2[\w-]*|bf[\w-]*|blowfish[\w-]*|cast5[\w-]*|aes-\d{3}-ecb|idea[\w-]*)['\"]",
  ["CWE-327"], _FIX_CIPHER, flags=re.I)
R("CIPH-PHP-002", "cipher", "medium", "PHP AES-CBC without MAC", ["php"],
  r"['\"]aes-\d{3}-cbc['\"]", ["CWE-353"], _FIX_CBC, absent=r"hash_hmac|sodium_|-gcm", flags=re.I)
R("CIPH-CS-001", "cipher", "high", ".NET DES / TripleDES / RC2 provider", ["cs"],
  r"\b(?:DES|TripleDES|RC2)(?:CryptoServiceProvider|Cng)?\s*\.\s*Create\s*\(|new\s+(?:DES|TripleDES|RC2)CryptoServiceProvider\s*\(",
  ["CWE-327"], _FIX_CIPHER)
R("CIPH-CS-002", "cipher", "high", ".NET CipherMode.ECB", ["cs"], r"CipherMode\s*\.\s*ECB\b", ["CWE-327"], _FIX_ECB)
R("CIPH-CS-003", "cipher", "medium", ".NET CipherMode.CBC without HMAC", ["cs"],
  r"CipherMode\s*\.\s*CBC\b", ["CWE-353"], _FIX_CBC, absent=r"HMACSHA|AesGcm|ChaCha20Poly1305")
R("CIPH-CS-004", "cipher", "high", ".NET static IV assignment", ["cs"],
  r"\.\s*IV\s*=\s*(?:new\s+byte\s*\[\s*\d*\s*\]|Encoding\s*\.\s*\w+\s*\.\s*GetBytes\s*\(\s*\"|[A-Z_][A-Za-z0-9_]{2,}\s*;)",
  ["CWE-329", "CWE-1204"], _FIX_IV, negative=r"GenerateIV|RandomNumberGenerator")
R("CIPH-C-001", "cipher", "high", "OpenSSL legacy cipher (DES/RC4/RC2/BF/ECB)", ["c"],
  r"\bEVP_(?:des_\w+|rc4\w*|rc2_\w+|bf_\w+|cast5_\w+|aes_\d{3}_ecb|idea_\w+)\s*\(\s*\)|\b(?:DES_(?:ecb|ncbc|ede3)\w*|RC4_set_key|RC4|BF_set_key|AES_ecb_encrypt)\s*\(",
  ["CWE-327"], _FIX_CIPHER)
R("CIPH-C-002", "cipher", "medium", "OpenSSL CBC without MAC", ["c"],
  r"\bEVP_aes_\d{3}_cbc\s*\(\s*\)|AES_cbc_encrypt\s*\(", ["CWE-353"], _FIX_CBC, absent=r"HMAC|EVP_aes_\d{3}_gcm|EVP_MAC|poly1305")
R("CIPH-C-003", "cipher", "high", "Static IV array in C/C++", ["c"],
  r"(?:unsigned\s+char|uint8_t|u8|BYTE)\s+\w*(?:iv|nonce)\w*\s*\[\s*\d*\s*\]\s*=\s*(?:\{|\")",
  ["CWE-329", "CWE-1204"], _FIX_IV, flags=re.I)
R("CIPH-RB-001", "cipher", "high", "Ruby OpenSSL::Cipher legacy algorithm or ECB", ["rb"],
  r"OpenSSL::Cipher(?:::\w+)?\s*\.new\s*\(\s*['\"](?:des[\w-]*|rc4[\w-]*|rc2[\w-]*|bf[\w-]*|aes-\d{3}-ecb|cast5[\w-]*)['\"]|OpenSSL::Cipher::(?:DES|RC4|RC2|BF)\b",
  ["CWE-327"], _FIX_CIPHER, flags=re.I)
R("CIPH-RB-002", "cipher", "high", "Ruby static IV", ["rb"],
  r"\.iv\s*=\s*['\"][^'\"]+['\"]", ["CWE-329"], _FIX_IV)
R("CIPH-PY-005", "cipher", "high", "Static IV / nonce literal (Python)", ["py"],
  r"\b(?:iv|nonce|IV|NONCE|init_vector)\s*=\s*(?:b['\"][^'\"]{4,}['\"]|bytes\s*\(\s*\d+\s*\)|bytes\.fromhex\s*\(\s*['\"]|b['\"]\\x00)",
  ["CWE-329", "CWE-323", "CWE-1204"], _FIX_IV, negative=r"urandom|token_bytes|get_random_bytes")
R("CIPH-PY-006", "cipher", "high", "Cipher constructed with literal IV/nonce argument (Python)", ["py"],
  r"\.new\s*\([^)]*(?:iv|nonce)\s*=\s*b['\"]", ["CWE-329", "CWE-323"], _FIX_IV)
R("CIPH-ANY-001", "cipher", "high", "RSA without OAEP (PKCS#1 v1.5 / no padding)", CODE_LANGS,
  r"RSA/(?:ECB|NONE)/(?:PKCS1Padding|NoPadding)|\bPKCS1_v1_5\b|RSA_PKCS1_PADDING|RSA_NO_PADDING|padding\s*\.\s*PKCS1v15\s*\(\s*\)|RSAEncryptionPadding\s*\.\s*Pkcs1|OPENSSL_PKCS1_PADDING|OPENSSL_NO_PADDING",
  ["CWE-780", "CWE-327"], "Use RSA-OAEP with SHA-256 (or better: hybrid ECIES / X25519 + AEAD). PKCS#1 v1.5 encryption is Bleichenbacher-prone.",
  "PKCS#1 v1.5 encryption padding enables Bleichenbacher/ROBOT padding-oracle attacks.")
R("CIPH-CFG-001", "cipher", "high", "Weak cipher suite / algorithm in configuration", ["cfg"],
  r"(?:cipher|ciphers|ssl_?ciphers|encryption|algorithm|SSLCipherSuite)\w*\s*[:= ]\s*['\"]?[^#\n]*\b(?:RC4|DES-CBC3|3DES|DES|NULL|EXPORT|aNULL|eNULL|MD5|ADH|aes-\d{3}-ecb)\b",
  ["CWE-327", "CWE-757"], "Restrict to AEAD suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, ECDHE+AESGCM. Exclude !aNULL:!eNULL:!RC4:!3DES:!MD5:!EXPORT.",
  check=_cfg_cipher_check, flags=re.I)
R("CIPH-ANY-002", "cipher", "low", "XOR 'encryption' routine", CODE_LANGS,
  r"\b(?:def|function|func|static\s+\w+|public\s+\w+)\s+\w*xor_?(?:encrypt|decrypt|cipher|crypt)\w*\s*\(",
  ["CWE-327"], "XOR with a repeating key is not encryption; use an AEAD cipher.", flags=re.I, conf="low")

# ═══════════════════════════════════════════════════════════════
# RULES — (3) WEAK KEY SIZES
# ═══════════════════════════════════════════════════════════════

_FIX_RSA = "Use RSA ≥ 3072 bits (2048 minimum until 2030), or migrate to ECDSA P-256 / Ed25519 / X25519."
_FIX_EC = "Use P-256, P-384, Curve25519 (X25519/Ed25519) — never curves below 256 bits (secp192r1, secp224r1)."

R("KEY-PY-001", "keysize", "high", "RSA/DSA/DH key generation below 2048 bits (Python)", ["py"],
  r"(?:generate_private_key\s*\([^)]*key_size\s*=\s*|RSA\.generate\s*\(\s*|DSA\.generate\s*\(\s*|generate_parameters\s*\([^)]*key_size\s*=\s*|rsa\.newkeys\s*\(\s*|bits\s*=\s*)(?P<n>\d{3,4})\b",
  ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024))
R("KEY-JAVA-001", "keysize", "high", "KeyPairGenerator initialised below 2048 bits", ["java"],
  r"(?:(?:kpg|keyPairGen\w*|generator|keyGen\w*|gen)\s*\.\s*initialize\s*\(\s*|new\s+RSAKeyGenParameterSpec\s*\(\s*)(?P<n>\d{3,4})\b",
  ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024), flags=re.I)
R("KEY-JAVA-002", "keysize", "info", "Symmetric KeyGenerator size", ["java"],
  r"(?:keyGen\w*|kg|generator)\s*\.\s*init\s*\(\s*(?P<n>\d{2,3})\b", ["CWE-326"],
  "Prefer 256-bit AES keys for long-lived data.", check=aes128_check, flags=re.I)
R("KEY-JS-001", "keysize", "high", "Node generateKeyPair with small modulus", ["js"],
  r"(?:modulusLength|primeLength|divisorLength)\s*:\s*(?P<n>\d{3,4})\b", ["CWE-326"], _FIX_RSA,
  check=keysize_check(2048, 1024))
R("KEY-JS-002", "keysize", "high", "node-forge / node-rsa small key", ["js"],
  r"(?:rsa\s*\.\s*generateKeyPair\s*\(\s*\{\s*bits\s*:\s*|new\s+NodeRSA\s*\(\s*\{\s*b\s*:\s*|generateKeyPair\s*\(\s*)(?P<n>\d{3,4})\b",
  ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024))
R("KEY-GO-001", "keysize", "high", "Go rsa.GenerateKey below 2048 bits", ["go"],
  r"rsa\s*\.\s*GenerateKey\s*\(\s*[^,]+,\s*(?P<n>\d{3,4})\s*\)", ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024))
R("KEY-GO-002", "keysize", "high", "Go DSA L1024 parameters", ["go"],
  r"dsa\s*\.\s*L(?P<n>1024)N160", ["CWE-326"], _FIX_EC, check=keysize_check(2048, 1024))
R("KEY-PHP-001", "keysize", "high", "PHP openssl_pkey_new with small key", ["php"],
  r"['\"]private_key_bits['\"]\s*=>\s*(?P<n>\d{3,4})", ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024))
R("KEY-CS-001", "keysize", "high", ".NET RSA/DSA with small KeySize", ["cs"],
  r"(?:new\s+(?:RSA|DSA)CryptoServiceProvider\s*\(\s*|RSA\s*\.\s*Create\s*\(\s*|\.KeySize\s*=\s*)(?P<n>\d{3,4})\b",
  ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024))
R("KEY-C-001", "keysize", "high", "OpenSSL RSA/DH generation below 2048 bits", ["c"],
  r"(?:RSA_generate_key(?:_ex)?\s*\(\s*(?:\w+\s*,\s*)?|EVP_PKEY_CTX_set_rsa_keygen_bits\s*\(\s*\w+\s*,\s*|DH_generate_parameters(?:_ex)?\s*\(\s*(?:\w+\s*,\s*)?)(?P<n>\d{3,4})\b",
  ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024))
R("KEY-RB-001", "keysize", "high", "Ruby OpenSSL::PKey small key", ["rb"],
  r"OpenSSL::PKey::(?:RSA|DSA|DH)\s*\.\s*(?:new|generate)\s*\(\s*(?P<n>\d{3,4})\b", ["CWE-326"], _FIX_RSA,
  check=keysize_check(2048, 1024))
R("KEY-ANY-001", "keysize", "high", "Weak elliptic curve (< 256 bits)", ALL_LANGS,
  r"(?P<n>\b(?:secp1[0-9]{2}[rk]1|secp2[0-2][0-9][rk]1|prime192v\d|P-?192|P-?224|nistp192|nistp224|sect1[0-9]{2}\w+|sect2[0-3][0-9]\w+|brainpoolP1[0-9]{2}\w+|brainpoolP2[0-2][0-9]\w+)\b)",
  ["CWE-326"], _FIX_EC, check=ec_check)
R("KEY-CFG-001", "keysize", "high", "Small key size in configuration", ["cfg"],
  r"(?:key_?size|keysize|key_?bits|default_bits|rsa_?bits|keylength|key-length|dh_?bits)\s*[:= ]\s*['\"]?(?P<n>\d{3,4})\b",
  ["CWE-326"], _FIX_RSA, check=keysize_check(2048, 1024), flags=re.I)
R("KEY-PY-002", "keysize", "info", "AES-128 key generation (informational)", ["py"],
  r"(?:AESGCM\s*\.\s*generate_key\s*\(\s*bit_length\s*=\s*|get_random_bytes\s*\(\s*|token_bytes\s*\(\s*)(?P<n>128|16)\s*\)",
  ["CWE-326"], "AES-128 is acceptable; AES-256 offers additional post-quantum margin.", check=aes128_check)
R("KEY-ANY-002", "keysize", "info", "AES-128 algorithm identifier (informational)", CODE_LANGS,
  r"['\"`/]aes[-_]?128[-_/]?(?:gcm|ctr|cbc|cfb|ofb)?['\"`/]|\bAES_128_GCM\b|\bEVP_aes_128_\w+",
  ["CWE-326"], "AES-128 is not broken; consider AES-256 for long-term confidentiality.",
  flags=re.I, conf="low")
R("KEY-ANY-003", "keysize", "medium", "Short HMAC / symmetric key literal", CODE_LANGS,
  r"\b(?:hmac_?key|mac_?key|signing_?key|aes_?key|enc(?:ryption)?_?key)\s*[:=]\s*b?['\"`](?P<s>[^'\"`]{1,15})['\"`]",
  ["CWE-326", "CWE-321"], "Keys must be ≥ 256 bits of CSPRNG output and loaded from a secret store.",
  flags=re.I, check=lambda m, l, w: None if _looks_placeholder(m.group("s")) else ("medium", "key literal only " + str(len(m.group("s"))) + " chars"))

# ═══════════════════════════════════════════════════════════════
# RULES — (4) INSECURE RANDOMNESS
# ═══════════════════════════════════════════════════════════════

_FIX_RNG = ("Use a CSPRNG for anything security-relevant: Python secrets / os.urandom, Java SecureRandom, "
            "Node crypto.randomBytes / crypto.randomUUID / getRandomValues, Go crypto/rand, PHP random_bytes / "
            "random_int, .NET RandomNumberGenerator, Ruby SecureRandom, C getrandom()/arc4random_buf().")

R("RNG-PY-001", "random", "medium", "Python 'random' module (non-CSPRNG)", ["py"],
  r"\brandom\s*\.\s*(?:random|randint|randrange|choice|choices|getrandbits|sample|shuffle|uniform|randbytes)\s*\(",
  ["CWE-330", "CWE-338"], _FIX_RNG, "Mersenne Twister output is predictable after 624 observed values.",
  ctx="random", negative=r"SystemRandom|secrets\.")
R("RNG-PY-002", "random", "high", "Python random.seed() with fixed / time seed", ["py"],
  r"\brandom\s*\.\s*seed\s*\(\s*(?:\d+|time\.time\s*\(\s*\)|int\s*\(\s*time)", ["CWE-330", "CWE-338"], _FIX_RNG)
R("RNG-PY-003", "random", "medium", "NumPy RNG used for secrets", ["py"],
  r"\b(?:np|numpy)\s*\.\s*random\s*\.\s*(?:rand|randint|bytes|choice|random)\s*\(", ["CWE-338"], _FIX_RNG, ctx="random")
R("RNG-JAVA-001", "random", "medium", "java.util.Random / Math.random()", ["java"],
  r"\bnew\s+Random\s*\(|\bMath\s*\.\s*random\s*\(|\bThreadLocalRandom\s*\.\s*current\s*\(|import\s+java\.util\.Random\s*;|RandomStringUtils\s*\.\s*random(?:Alphanumeric|Numeric|Alphabetic|Ascii)?\s*\(",
  ["CWE-330", "CWE-338"], _FIX_RNG, ctx="random", negative=r"SecureRandom")
R("RNG-JAVA-002", "random", "high", "SecureRandom seeded with constant", ["java"],
  r"(?:new\s+SecureRandom\s*\(\s*(?:\"|new\s+byte|\w+\.getBytes)|\.setSeed\s*\(\s*(?:\d+L?|\"|System\.currentTimeMillis))",
  ["CWE-330", "CWE-337"], "Do not seed SecureRandom manually — let it self-seed from the OS entropy pool.")
R("RNG-JS-001", "random", "medium", "Math.random() (non-CSPRNG)", ["js"],
  r"\bMath\s*\.\s*random\s*\(", ["CWE-330", "CWE-338"], _FIX_RNG, ctx="random")
R("RNG-GO-001", "random", "medium", "Go math/rand (non-CSPRNG)", ["go"],
  r"\"math/rand(?:/v2)?\"|\brand\s*\.\s*(?:Intn|Int63|Int31n?|Read|Uint32|Uint64|Float64|Perm|Seed)\s*\(",
  ["CWE-330", "CWE-338"], _FIX_RNG, ctx="random", absent=r"\"crypto/rand\"")
R("RNG-PHP-001", "random", "medium", "PHP rand()/mt_rand()/uniqid()/lcg_value()", ["php"],
  r"(?<![\w>$])(?:rand|mt_rand|mt_srand|srand|uniqid|lcg_value|str_shuffle|array_rand|shuffle)\s*\(",
  ["CWE-330", "CWE-338"], _FIX_RNG, ctx="random", negative=r"random_(?:bytes|int)")
R("RNG-CS-001", "random", "medium", ".NET System.Random", ["cs"],
  r"\bnew\s+(?:System\s*\.\s*)?Random\s*\(|\bRandom\s*\.\s*Shared\b", ["CWE-330", "CWE-338"], _FIX_RNG, ctx="random")
R("RNG-C-001", "random", "medium", "C rand()/random()/drand48()", ["c"],
  r"(?<![\w.>])(?:rand|random|drand48|lrand48|mrand48|rand_r)\s*\(\s*\)|(?<![\w.>])srand\s*\(", ["CWE-330", "CWE-338"],
  _FIX_RNG, ctx="random")
R("RNG-RB-001", "random", "medium", "Ruby rand()/Random.new (non-CSPRNG)", ["rb"],
  r"(?<![\w.:])(?:rand|srand)\s*[\(\s]\s*\d*|\bRandom\s*\.\s*(?:new|rand)\b|\.(?:shuffle|sample)\b", ["CWE-330", "CWE-338"],
  _FIX_RNG, ctx="random", negative=r"SecureRandom")
R("RNG-ANY-001", "random", "high", "Timestamp / PID used as token or seed", CODE_LANGS,
  r"\b(?:token|nonce|salt|secret|session_?id|otp|reset_?code|api_?key)\w*\s*[:=]\s*[^;\n]*(?:time\.time\s*\(|Date\.now\s*\(|currentTimeMillis\s*\(|microtime\s*\(|time\s*\(\s*(?:NULL|0)?\s*\)|getpid\s*\()",
  ["CWE-330"], _FIX_RNG, flags=re.I, negative=r"expir|ttl|created|issued|timestamp|_at\b|iat|exp\b")
R("RNG-ANY-002", "random", "medium", "UUIDv1 / uuid4 misuse as secret token", CODE_LANGS,
  r"\b(?:token|secret|password|reset|api_?key)\w*\s*[:=]\s*[^;\n]*\buuid\s*\.\s*uuid1\s*\(", ["CWE-330"],
  "UUIDv1 embeds MAC and timestamp. Use secrets.token_urlsafe(32) or equivalent.", flags=re.I)

# ═══════════════════════════════════════════════════════════════
# RULES — (5) HARDCODED KEYS / SECRETS
# ═══════════════════════════════════════════════════════════════

_FIX_SECRET = ("Remove the literal, rotate the secret immediately, and load it at runtime from a "
               "secret manager / environment variable / KMS (Vault, AWS KMS/Secrets Manager, Azure Key Vault).")

R("SEC-ANY-001", "secret", "critical", "Embedded PEM private key", ALL_LANGS,
  r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
  ["CWE-321", "CWE-798"], _FIX_SECRET, "Private key material is committed alongside source code.",
  mitre=MITRE_KEYS, conf="high", check=lambda m, l, w: _pem_body_check(m, l, w))
R("SEC-ANY-002", "secret", "high", "Hardcoded cryptographic key", ALL_LANGS,
  r"\b(?:(?:secret|private|aes|des|enc(?:ryption)?|crypto|cipher|hmac|signing|master|jwt)_?key|SECRET_KEY|AES_KEY|ENCRYPTION_KEY|key_?bytes)\b\s*(?:=|:|=>|:=)\s*(?:b|u8)?['\"`](?P<s>[^'\"`\s]{8,})['\"`]",
  ["CWE-321", "CWE-798"], _FIX_SECRET, ctx="secret", flags=re.I, mitre=MITRE_CREDS, check=literal_bytes_check)
R("SEC-ANY-003", "secret", "high", "Hardcoded password / credential", ALL_LANGS,
  r"\b(?:password|passwd|pwd|pass|db_?pass(?:word)?|admin_?pass(?:word)?|client_?secret|api_?secret|auth_?token|access_?token|api_?key)\b\s*(?:=|:|=>|:=)\s*['\"`](?P<s>[^'\"`\s]{4,})['\"`]",
  ["CWE-798", "CWE-259"], _FIX_SECRET, ctx="secret", flags=re.I, mitre=MITRE_CREDS, check=literal_bytes_check,
  owasp=OWASP_AUTH)
R("SEC-ANY-004", "secret", "high", "Hardcoded salt", ALL_LANGS,
  r"\b(?:salt|SALT|pepper|PEPPER)\w*\s*(?:=|:|=>|:=)\s*(?:b|u8)?['\"`](?P<s>[^'\"`\s(){}]{2,})['\"`]",
  ["CWE-760"], "Generate a unique random salt (≥16 bytes) per password; store it with the hash. Peppers belong in a KMS.",
  flags=re.I, check=literal_bytes_check, mitre=MITRE_CRACK)
R("SEC-ANY-005", "secret", "high", "Hardcoded IV / nonce string", ALL_LANGS,
  r"\b(?:iv|IV|nonce|NONCE|init_?vector|initVector)\s*(?:=|:|=>|:=)\s*(?:b|u8)?['\"`](?P<s>[^'\"`\s(){}]{8,})['\"`]",
  ["CWE-329", "CWE-1204"], _FIX_IV, check=literal_bytes_check)
R("SEC-ANY-006", "secret", "critical", "AWS access key ID", ALL_LANGS,
  r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b", ["CWE-798"], _FIX_SECRET, mitre=MITRE_CREDS, conf="high",
  negative=r"EXAMPLE")
R("SEC-ANY-007", "secret", "high", "Generic high-entropy secret in assignment", ALL_LANGS,
  r"\b\w*(?:secret|token|key|credential)\w*\s*(?:=|:|=>|:=)\s*['\"`](?P<s>[A-Za-z0-9+/=_\-]{32,})['\"`]",
  ["CWE-798"], _FIX_SECRET, flags=re.I, mitre=MITRE_CREDS, conf="low",
  check=lambda m, l, w: ("high", "entropy " + format(shannon_entropy(m.group("s")), ".2f") + " bits/char")
  if shannon_entropy(m.group("s")) >= 4.0 and not _looks_placeholder(m.group("s")) else None)
R("SEC-JAVA-001", "secret", "high", "SecretKeySpec built from string literal", ["java"],
  r"new\s+SecretKeySpec\s*\(\s*\"[^\"]+\"\s*\.\s*getBytes", ["CWE-321"], _FIX_SECRET, mitre=MITRE_CREDS)
R("SEC-CS-001", "secret", "high", ".NET key from string literal", ["cs"],
  r"\.Key\s*=\s*Encoding\s*\.\s*\w+\s*\.\s*GetBytes\s*\(\s*\"", ["CWE-321"], _FIX_SECRET, mitre=MITRE_CREDS)
R("SEC-GO-001", "secret", "high", "Go key from string literal", ["go"],
  r"\b\w*[kK]ey\w*\s*:?=\s*\[\]byte\s*\(\s*\"(?P<s>[^\"]{8,})\"\s*\)", ["CWE-321"], _FIX_SECRET,
  mitre=MITRE_CREDS, check=literal_bytes_check)
R("SEC-CFG-001", "secret", "high", "Credential URL with embedded password", ALL_LANGS,
  r"\b[a-z][a-z0-9+.\-]{1,15}://[^\s:/@'\"]{1,64}:(?P<s>[^\s:/@'\"]{3,64})@[\w.\-]+", ["CWE-798"], _FIX_SECRET,
  flags=re.I, mitre=MITRE_CREDS, check=literal_bytes_check)
R("SEC-ANY-008", "secret", "medium", "Private key / keystore password default", ALL_LANGS,
  r"\b(?:keystore|truststore|key_?store|pfx|p12)_?(?:pass(?:word)?|pwd)\s*(?:=|:)\s*['\"]?(?P<s>changeit|changeme|password|secret|123456|admin)\b",
  ["CWE-798", "CWE-521"], "Use unique strong keystore passwords from a secret store; 'changeit' is the JDK default.",
  flags=re.I, mitre=MITRE_KEYS)

# ═══════════════════════════════════════════════════════════════
# RULES — (6) WEAK PASSWORD HASHING / KDF
# ═══════════════════════════════════════════════════════════════

_FIX_PWHASH = ("Store passwords with Argon2id (m=19MiB,t=2,p=1), scrypt (N=2^17,r=8,p=1), bcrypt "
               "(cost ≥ 12) or PBKDF2-HMAC-SHA256 (≥ 600,000 iterations) with a unique random salt.")

_PW_CTX = r"(?:pass(?:word|wd)?|pwd|pin|passphrase|credential|user_?pass)"

R("PW-ANY-001", "password", "critical", "Password hashed with a fast digest", CODE_LANGS,
  r"(?:md5|sha1|sha256|sha512|sha-?1|sha-?256|createHash|MessageDigest|hashlib\.\w+|Digest::\w+|hash)\s*\([^)\n]*\b" + _PW_CTX + r"\w*",
  ["CWE-916", "CWE-328", "CWE-759"], _FIX_PWHASH,
  "Fast general-purpose hashes can be brute-forced at billions of guesses/sec on GPUs.",
  flags=re.I, owasp=OWASP_AUTH, mitre=MITRE_CRACK,
  negative=r"^\s*(?:def|function|func|public|private|protected|static|fn)\b|bcrypt|scrypt|argon2|pbkdf2|password_hash|password_verify|hash_pbkdf2|PasswordHasher|Rfc2898|crypt_r|hashpw|check_password|make_password|hash_equals|compare_digest|BCrypt|Pbkdf2")
R("PW-ANY-002", "password", "high", "Password hash variable assigned from fast digest", CODE_LANGS,
  r"\b\w*" + _PW_CTX + r"\w*_?hash\w*\s*(?:=|:=)\s*[^;\n]*\b(?:md5|sha1|sha256|sha512|hexdigest|createHash|DigestUtils|MessageDigest)\b",
  ["CWE-916", "CWE-328"], _FIX_PWHASH, flags=re.I, owasp=OWASP_AUTH, mitre=MITRE_CRACK)
R("PW-PY-001", "password", "high", "PBKDF2 with low iteration count (Python)", ["py"],
  r"pbkdf2_hmac\s*\(\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*(?:iterations\s*=\s*)?(?P<n>[\d_]+)", ["CWE-916"], _FIX_PWHASH,
  check=iter_check, mitre=MITRE_CRACK)
R("PW-PY-002", "password", "high", "PBKDF2HMAC with low iterations (cryptography)", ["py"],
  r"PBKDF2(?:HMAC)?\s*\([^)]*?(?:iterations|count)\s*=\s*(?P<n>[\d_]+)", ["CWE-916"], _FIX_PWHASH, check=iter_check,
  mitre=MITRE_CRACK)
R("PW-PY-003", "password", "medium", "Low bcrypt cost (Python)", ["py"],
  r"(?:gensalt\s*\(\s*(?:rounds\s*=\s*)?|rounds\s*=\s*)(?P<n>\d{1,2})\b", ["CWE-916"], _FIX_PWHASH, check=bcrypt_cost_check,
  mitre=MITRE_CRACK)
R("PW-PY-004", "password", "high", "Unsalted / static-salted crypt() or Django unsalted hasher", ["py"],
  r"(?:UnsaltedMD5PasswordHasher|UnsaltedSHA1PasswordHasher|MD5PasswordHasher|SHA1PasswordHasher|crypt\.crypt\s*\([^,]+,\s*['\"][^'\"]{2}['\"])",
  ["CWE-759", "CWE-916"], _FIX_PWHASH, mitre=MITRE_CRACK)
R("PW-JAVA-001", "password", "high", "PBEKeySpec with low iteration count", ["java"],
  r"new\s+PBEKeySpec\s*\(\s*[^,]+,\s*[^,]+,\s*(?P<n>\d+)", ["CWE-916"], _FIX_PWHASH, check=iter_check, mitre=MITRE_CRACK)
R("PW-JAVA-002", "password", "medium", "Low BCrypt log rounds (Java/Spring)", ["java"],
  r"(?:BCrypt\s*\.\s*gensalt\s*\(\s*|new\s+BCryptPasswordEncoder\s*\(\s*)(?P<n>\d{1,2})\b", ["CWE-916"], _FIX_PWHASH,
  check=bcrypt_cost_check, mitre=MITRE_CRACK)
R("PW-JAVA-003", "password", "critical", "Spring insecure password encoder", ["java"],
  r"\b(?:NoOpPasswordEncoder|StandardPasswordEncoder|Md5PasswordEncoder|ShaPasswordEncoder|MessageDigestPasswordEncoder|LdapShaPasswordEncoder)\b",
  ["CWE-916", "CWE-256"], "Use DelegatingPasswordEncoder with Argon2PasswordEncoder or BCryptPasswordEncoder(12).",
  owasp=OWASP_AUTH, mitre=MITRE_CRACK)
R("PW-JS-001", "password", "high", "Node pbkdf2 with low iterations", ["js"],
  r"pbkdf2(?:Sync)?\s*\(\s*[^,]+,\s*[^,]+,\s*(?P<n>[\d_]+)", ["CWE-916"], _FIX_PWHASH, check=iter_check, mitre=MITRE_CRACK)
R("PW-JS-002", "password", "medium", "Low bcrypt salt rounds (Node)", ["js"],
  r"(?:genSalt(?:Sync)?\s*\(\s*|bcrypt\s*\.\s*hash(?:Sync)?\s*\([^,]+,\s*|saltRounds\s*=\s*)(?P<n>\d{1,2})\b", ["CWE-916"],
  _FIX_PWHASH, check=bcrypt_cost_check, mitre=MITRE_CRACK)
R("PW-JS-003", "password", "medium", "CryptoJS PBKDF2 with low iterations", ["js"],
  r"iterations\s*:\s*(?P<n>[\d_]+)", ["CWE-916"], _FIX_PWHASH, check=iter_check, mitre=MITRE_CRACK)
R("PW-GO-001", "password", "high", "Go pbkdf2.Key with low iterations", ["go"],
  r"pbkdf2\s*\.\s*Key\s*\(\s*[^,]+,\s*[^,]+,\s*(?P<n>\d+)", ["CWE-916"], _FIX_PWHASH, check=iter_check, mitre=MITRE_CRACK)
R("PW-GO-002", "password", "medium", "Go bcrypt with MinCost / low cost", ["go"],
  r"bcrypt\s*\.\s*GenerateFromPassword\s*\([^,]+,\s*(?:bcrypt\s*\.\s*MinCost|(?P<n>\d{1,2}))", ["CWE-916"], _FIX_PWHASH,
  check=lambda m, l, w: ("high", "bcrypt.MinCost (4)") if "MinCost" in l else bcrypt_cost_check(m, l, w),
  mitre=MITRE_CRACK)
R("PW-PHP-001", "password", "high", "PHP hash_pbkdf2 with low iterations", ["php"],
  r"hash_pbkdf2\s*\(\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*(?P<n>\d+)", ["CWE-916"], _FIX_PWHASH, check=iter_check, mitre=MITRE_CRACK)
R("PW-PHP-002", "password", "medium", "PHP password_hash with low cost", ["php"],
  r"['\"]cost['\"]\s*=>\s*(?P<n>\d{1,2})", ["CWE-916"], _FIX_PWHASH, check=bcrypt_cost_check, mitre=MITRE_CRACK)
R("PW-PHP-003", "password", "high", "PHP crypt() with DES/MD5 salt", ["php"],
  r"(?<![\w>])crypt\s*\(\s*[^,]+,\s*['\"](?:\$1\$|[A-Za-z0-9./]{2}['\"])", ["CWE-916", "CWE-327"], _FIX_PWHASH, mitre=MITRE_CRACK)
R("PW-CS-001", "password", "high", "Rfc2898DeriveBytes with low iterations or SHA1 default", ["cs"],
  r"new\s+Rfc2898DeriveBytes\s*\(\s*[^,]+,\s*[^,]+(?:,\s*(?P<n>\d+))?", ["CWE-916"], _FIX_PWHASH, mitre=MITRE_CRACK,
  check=lambda m, l, w: iter_check(m, l, w) if m.group("n") else ("high", "default 1000 iterations + HMAC-SHA1"))
R("PW-RB-001", "password", "medium", "Low BCrypt cost (Ruby)", ["rb"],
  r"(?:BCrypt::Password\s*\.\s*create\s*\([^)]*cost\s*:\s*|BCrypt::Engine\s*\.\s*cost\s*=\s*)(?P<n>\d{1,2})", ["CWE-916"],
  _FIX_PWHASH, check=bcrypt_cost_check, mitre=MITRE_CRACK)
R("PW-ANY-003", "password", "high", "Low PBKDF2 / KDF iteration count literal", ALL_LANGS,
  r"\b(?:pbkdf2_?iterations|kdf_?iterations|hash_?iterations|ITERATIONS|iteration_?count|PBKDF2_ITER\w*)\s*(?:=|:|=>)\s*(?P<n>[\d_]+)\b",
  ["CWE-916"], _FIX_PWHASH, check=iter_check, flags=re.I, mitre=MITRE_CRACK)
R("PW-ANY-004", "password", "high", "Weak scrypt parameters", CODE_LANGS,
  r"scrypt\w*\s*\([^)]*?\b(?:N|n|cost)\s*[:=]\s*(?P<n>\d+)", ["CWE-916"], _FIX_PWHASH, mitre=MITRE_CRACK,
  check=lambda m, l, w: ("high", "scrypt N=" + m.group("n") + " (< 2^14)") if (_int_group(m) or 0) < 16384 else None)
R("PW-ANY-005", "password", "medium", "Base64 / reversible encoding used as password protection", CODE_LANGS,
  r"(?:b64encode|btoa|base64_encode|Base64\s*\.\s*(?:getEncoder|encode)\w*|Convert\s*\.\s*ToBase64String)\s*\([^)\n]*\b" + _PW_CTX,
  ["CWE-261"], _FIX_PWHASH, flags=re.I, owasp=OWASP_AUTH, mitre=MITRE_CRACK)

# ═══════════════════════════════════════════════════════════════
# RULES — (7) INSECURE TLS / CERTIFICATE CODE
# ═══════════════════════════════════════════════════════════════

CWE_NAMES.update({
    "CWE-256": "Plaintext Storage of a Password",
    "CWE-259": "Use of Hard-coded Password",
    "CWE-337": "Predictable Seed in PRNG",
    "CWE-521": "Weak Password Requirements",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-208": "Observable Timing Discrepancy",
})

_FIX_VERIFY = ("Keep certificate and hostname verification ON. For private PKI, pin or add your CA "
               "bundle (verify='/path/ca.pem', RootCAs, custom TrustManager over a dedicated KeyStore) "
               "instead of disabling validation.")
_FIX_PROTO = ("Require TLS 1.2+ (prefer TLS 1.3): ssl.TLSVersion.TLSv1_2 minimum, MinVersion: tls.VersionTLS12, "
              "SSLContext.getInstance(\"TLSv1.3\"), SslProtocols.Tls12 | Tls13. SSLv2/3 and TLS 1.0/1.1 are deprecated (RFC 8996).")

R("TLS-PY-001", "tls", "high", "Certificate verification disabled (verify=False)", ["py"],
  r"\bverify\s*=\s*False\b", ["CWE-295"], _FIX_VERIFY,
  "requests/httpx/aiohttp will accept any certificate — trivial MITM.", owasp=OWASP_CRYPTO, mitre=MITRE_AITM)
R("TLS-PY-002", "tls", "high", "ssl.CERT_NONE / check_hostname=False", ["py"],
  r"\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b|\bcert_reqs\s*=\s*['\"]?(?:ssl\.)?CERT_NONE", ["CWE-295", "CWE-297"],
  _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-PY-003", "tls", "high", "Unverified SSL context API", ["py"],
  r"\bssl\s*\.\s*_create_unverified_context\b|_create_default_https_context\s*=", ["CWE-295"], _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-PY-004", "tls", "high", "Deprecated SSL/TLS protocol forced (Python)", ["py"],
  r"\bPROTOCOL_(?:SSLv2|SSLv3|SSLv23|TLSv1|TLSv1_1)\b|TLSVersion\s*\.\s*(?:SSLv3|TLSv1|TLSv1_1)\b(?!_)|ssl_version\s*=\s*ssl\.PROTOCOL_TLSv1\b",
  ["CWE-327", "CWE-757"], _FIX_PROTO, mitre=MITRE_AITM)
R("TLS-PY-005", "tls", "medium", "urllib3 InsecureRequestWarning silenced", ["py"],
  r"disable_warnings\s*\(\s*(?:urllib3\.exceptions\.|requests\.packages\.urllib3\.exceptions\.)?InsecureRequestWarning", ["CWE-295"],
  "Silencing the warning usually hides verify=False elsewhere — remove both.", mitre=MITRE_AITM)
R("TLS-PY-006", "tls", "high", "Paramiko AutoAddPolicy / host key check disabled", ["py"],
  r"set_missing_host_key_policy\s*\(\s*(?:paramiko\.)?(?:AutoAddPolicy|WarningPolicy)\s*\(", ["CWE-295"],
  "Load known_hosts and use RejectPolicy; verify SSH host key fingerprints.", mitre=MITRE_AITM)
R("TLS-JAVA-001", "tls", "critical", "Trust-all X509TrustManager", ["java"],
  r"(?:implements\s+X509TrustManager|new\s+X509TrustManager\s*\(|TrustAllCerts|trustAllCerts|TrustAllStrategy|TrustSelfSignedStrategy|InsecureTrustManagerFactory)",
  ["CWE-295"], _FIX_VERIFY, "Custom trust managers that accept everything nullify TLS.", mitre=MITRE_AITM)
R("TLS-JAVA-002", "tls", "high", "Hostname verification disabled (Java)", ["java"],
  r"(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier|setHostnameVerifier\s*\(\s*\(?\s*\w*\s*,?\s*\w*\s*\)?\s*->\s*true|verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true)",
  ["CWE-297"], _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-JAVA-003", "tls", "high", "Deprecated SSL/TLS protocol (Java)", ["java"],
  r"SSLContext\s*\.\s*getInstance\s*\(\s*\"(?:SSL|SSLv2|SSLv3|TLS|TLSv1|TLSv1\.1)\"|setEnabledProtocols\s*\([^)]*\"(?:SSLv3|TLSv1|TLSv1\.1)\"",
  ["CWE-327", "CWE-757"], _FIX_PROTO, mitre=MITRE_AITM,
  check=lambda m, l, w: ("low", "generic \"TLS\" lets the JVM negotiate — pin TLSv1.2+") if re.search(r"getInstance\s*\(\s*\"TLS\"", l) else "high")
R("TLS-JAVA-004", "tls", "high", "checkServerTrusted with empty body", ["java"],
  r"checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+\w+\s*)?\{\s*\}", ["CWE-295"], _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-JS-001", "tls", "critical", "NODE_TLS_REJECT_UNAUTHORIZED disabled", ["js", "cfg", "py", "rb", "go"],
  r"NODE_TLS_REJECT_UNAUTHORIZED['\"`]?\s*\]?\s*(?:=|:)\s*['\"`]?0", ["CWE-295"], _FIX_VERIFY,
  "Disables TLS validation for the entire Node process.", mitre=MITRE_AITM)
R("TLS-JS-002", "tls", "high", "rejectUnauthorized: false", ["js"],
  r"rejectUnauthorized\s*:\s*false|strictSSL\s*:\s*false|insecure\s*:\s*true|checkServerIdentity\s*:\s*\(\s*\)\s*=>\s*(?:undefined|null|\{\s*\})",
  ["CWE-295"], _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-JS-003", "tls", "high", "Deprecated TLS method (Node)", ["js"],
  r"(?:secureProtocol\s*:\s*['\"`](?:SSLv2|SSLv3|TLSv1|TLSv1_1)_method['\"`]|minVersion\s*:\s*['\"`]TLSv1(?:\.1)?['\"`])", ["CWE-327"],
  _FIX_PROTO, mitre=MITRE_AITM)
R("TLS-GO-001", "tls", "critical", "InsecureSkipVerify: true", ["go"],
  r"InsecureSkipVerify\s*:\s*true", ["CWE-295"], _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-GO-002", "tls", "high", "Go weak MinVersion / legacy cipher suite", ["go"],
  r"(?:MinVersion\s*:\s*tls\s*\.\s*Version(?:SSL30|TLS10|TLS11)|MaxVersion\s*:\s*tls\s*\.\s*Version(?:SSL30|TLS10|TLS11)|tls\s*\.\s*TLS_RSA_WITH_(?:RC4|3DES)\w*|TLS_ECDHE_\w+_WITH_RC4\w*)",
  ["CWE-327", "CWE-757"], _FIX_PROTO, mitre=MITRE_AITM)
R("TLS-GO-003", "tls", "high", "ssh.InsecureIgnoreHostKey()", ["go"],
  r"ssh\s*\.\s*InsecureIgnoreHostKey\s*\(", ["CWE-295"], "Use knownhosts.New(...) callback or a pinned FixedHostKey.", mitre=MITRE_AITM)
R("TLS-PHP-001", "tls", "high", "PHP cURL / stream verification disabled", ["php"],
  r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|CURLOPT_SSL_VERIFYHOST\s*,\s*(?:false|0|1)\b|['\"]verify_peer(?:_name)?['\"]\s*=>\s*false|['\"]allow_self_signed['\"]\s*=>\s*true",
  ["CWE-295"], _FIX_VERIFY, flags=re.I, mitre=MITRE_AITM)
R("TLS-PHP-002", "tls", "high", "PHP deprecated SSL version", ["php"],
  r"CURL_SSLVERSION_(?:SSLv2|SSLv3|TLSv1_0|TLSv1_1|TLSv1)\b|STREAM_CRYPTO_METHOD_(?:SSLv2|SSLv3|SSLv23|TLSv1_0|TLSv1_1)_", ["CWE-327"],
  _FIX_PROTO, mitre=MITRE_AITM)
R("TLS-CS-001", "tls", "critical", ".NET certificate validation bypass", ["cs"],
  r"ServerCertificateValidationCallback\s*(?:\+?=)\s*(?:\([^)]*\)|delegate[^{]*|\w+)\s*(?:=>)?\s*\{?\s*(?:return\s+)?true|DangerousAcceptAnyServerCertificateValidator|ServerCertificateCustomValidationCallback\s*=\s*\([^)]*\)\s*=>\s*true",
  ["CWE-295"], _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-CS-002", "tls", "high", ".NET legacy SecurityProtocol", ["cs"],
  r"SecurityProtocolType\s*\.\s*(?:Ssl3|Tls|Tls11)\b(?!\d)|SslProtocols\s*\.\s*(?:Ssl2|Ssl3|Tls|Tls11)\b(?!\d)", ["CWE-327"], _FIX_PROTO,
  mitre=MITRE_AITM)
R("TLS-C-001", "tls", "high", "OpenSSL SSL_VERIFY_NONE / legacy method", ["c"],
  r"SSL_(?:CTX_)?set_verify\s*\([^,]+,\s*SSL_VERIFY_NONE|\b(?:SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\s*\(|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*0L?",
  ["CWE-295", "CWE-327"], _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-RB-001", "tls", "high", "Ruby VERIFY_NONE", ["rb"],
  r"OpenSSL::SSL::VERIFY_NONE|verify_mode\s*[:=]>?\s*(?:OpenSSL::SSL::)?VERIFY_NONE|ssl_verify\w*\s*[:=]>?\s*false", ["CWE-295"],
  _FIX_VERIFY, mitre=MITRE_AITM)
R("TLS-CFG-001", "tls", "high", "TLS verification disabled in configuration", ["cfg"],
  r"(?:ssl_?verify|verify_?ssl|tls_?verify|verify_?certs?|ssl-verify|sslverify|strict-ssl|insecure_?skip_?verify|tls_?insecure|skip_?tls_?verify|validate_?certs)\s*[:=]\s*['\"]?(?:false|no|0|off)\b|insecure_?skip_?verify\s*[:=]\s*['\"]?true",
  ["CWE-295"], _FIX_VERIFY, flags=re.I, mitre=MITRE_AITM)
def _proto_cfg_check(m: "re.Match[str]", line: str, window: str) -> Any:
    """Drop explicitly-disabled protocols (-TLSv1, !SSLv3) before deciding."""
    cleaned = re.sub(r"[-!]\s*(?:SSLv2|SSLv3|TLSv1(?:\.[0-3])?|TLSv1_[0-3]|TLS1(?:\.[0-3])?)", " ", line, flags=re.I)
    weak = re.findall(r"(?<![\w.])(SSLv2|SSLv3|TLSv1(?:\.[01])?|TLS1(?:\.[01])?|TLSv1_1)(?![\w.]*[23])", cleaned, re.I)
    if not weak:
        return None
    return ("high", "legacy protocol(s) enabled: " + ", ".join(sorted(set(weak))))

R("TLS-CFG-002", "tls", "high", "Deprecated protocol enabled in configuration", ["cfg"],
  r"(?:ssl_?protocols|SSLProtocol|tls_?versions?|min_?tls_?version|MinProtocol|protocols?)\s*[:= ]\s*['\"]?[^#\n]*?(?<![!\-])\b(?:SSLv2|SSLv3|TLSv1(?:\.[01])?|TLS1(?:\.[01])?|TLSv1_1)\b(?![.\d_]*[2-9])",
  ["CWE-327", "CWE-757"], _FIX_PROTO, flags=re.I, mitre=MITRE_AITM,
  check=_proto_cfg_check)

# ═══════════════════════════════════════════════════════════════
# RULES — (8) RISKY / DEPRECATED CRYPTO APIs
# ═══════════════════════════════════════════════════════════════

R("API-JAVA-001", "api", "high", "Cipher.getInstance(\"AES\") — provider default is ECB", ["java"],
  r"Cipher\s*\.\s*getInstance\s*\(\s*\"(?:AES|DES|DESede|RSA)\"\s*[,)]", ["CWE-327"],
  "Always specify a full transformation, e.g. \"AES/GCM/NoPadding\" or \"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\".",
  "SunJCE resolves 'AES' to AES/ECB/PKCS5Padding and 'RSA' to PKCS#1 v1.5.")
R("API-PHP-001", "api", "critical", "PHP mcrypt extension (removed in PHP 7.2)", ["php"],
  r"\bmcrypt_(?:encrypt|decrypt|generic|module_open|create_iv|cbc|ecb|cfb|ofb)\s*\(|MCRYPT_(?:RIJNDAEL|DES|TRIPLEDES|BLOWFISH|MODE_ECB)\w*",
  ["CWE-327", "CWE-1240"], "Migrate to libsodium (sodium_crypto_secretbox / aead_xchacha20poly1305) or openssl_encrypt with aes-256-gcm.",
  owasp=OWASP_COMP)
R("API-PHP-002", "api", "high", "openssl_encrypt() without IV", ["php"],
  r"\bopenssl_encrypt\s*\(", ["CWE-329", "CWE-1204"], _FIX_IV, check=php_openssl_noiv)
R("API-JS-001", "api", "high", "Deprecated crypto.createCipher (no IV, MD5 KDF)", ["js"],
  r"\bcrypto\s*\.\s*create(?:De)?[Cc]ipher\s*\(|\bcreate(?:De)?[Cc]ipher\s*\(\s*['\"`]", ["CWE-327", "CWE-916"],
  "Use crypto.createCipheriv('aes-256-gcm', key, iv) with a random 12-byte IV and a properly derived key.",
  negative=r"createCipheriv|createDecipheriv", owasp=OWASP_COMP)
R("API-PY-001", "api", "high", "pycrypto (unmaintained, CVE-2013-7459)", ["py"],
  r"^\s*(?:from\s+Crypto\b|import\s+Crypto\b)", ["CWE-1240"],
  "Replace PyCrypto with pyca/cryptography or PyCryptodome (Cryptodome namespace).", owasp=OWASP_COMP, conf="low",
  check=lambda m, l, w: "low")
R("API-PY-002", "api", "medium", "Non-constant-time comparison of MAC / signature", ["py", "js", "php", "rb", "go"],
  r"\b\w*(?:signature|digest|hmac|mac|token|sig)\w*\s*(?:==|===|!=)\s*\w*(?:signature|digest|hmac|mac|expected|computed|sig)\w*",
  ["CWE-208"], "Use hmac.compare_digest / crypto.timingSafeEqual / hash_equals / subtle.ConstantTimeCompare / Rack::Utils.secure_compare.",
  flags=re.I, conf="low")
R("API-C-001", "api", "medium", "Deprecated low-level OpenSSL APIs", ["c"],
  r"\b(?:AES_set_encrypt_key|AES_encrypt|DES_set_key\w*|RSA_public_encrypt|RSA_private_decrypt|EVP_BytesToKey)\s*\(",
  ["CWE-1240", "CWE-916"], "Use EVP_EncryptInit_ex2 with AEAD ciphers and EVP_PKEY APIs; derive keys with PBKDF2/HKDF/Argon2, not EVP_BytesToKey.",
  owasp=OWASP_COMP)
R("API-CS-001", "api", "medium", ".NET obsolete RijndaelManaged / PasswordDeriveBytes", ["cs"],
  r"\bnew\s+(?:RijndaelManaged|PasswordDeriveBytes|AesManaged)\s*\(", ["CWE-1240", "CWE-916"],
  "Use Aes.Create() with AesGcm, and Rfc2898DeriveBytes.Pbkdf2(..., 600000, HashAlgorithmName.SHA256).", owasp=OWASP_COMP)
R("API-JS-002", "api", "medium", "Weak WebCrypto parameters", ["js"],
  r"name\s*:\s*['\"`](?:RSASSA-PKCS1-v1_5|RSA-PKCS1|AES-CTR)['\"`]|hash\s*:\s*['\"`]SHA-1['\"`]", ["CWE-327"],
  "Prefer RSA-PSS / ECDSA P-256 with SHA-256, AES-GCM for encryption.")
R("API-RB-001", "api", "medium", "Ruby Cipher without random_iv", ["rb"],
  r"OpenSSL::Cipher\s*\.\s*new\s*\(", ["CWE-329"], _FIX_IV, absent=r"random_iv|\.iv\s*=")
R("API-ANY-001", "api", "low", "Custom / homegrown crypto routine name", CODE_LANGS,
  r"\b(?:def|function|func|void|static|public|private)\s+[\w<>\[\]]*\s*(?:my_?|custom_?|simple_?|home_?)(?:encrypt|cipher|crypt|hash)\w*\s*\(",
  ["CWE-327"], "Do not roll your own crypto; use vetted library primitives (libsodium, Tink).", flags=re.I, conf="low")

# ═══════════════════════════════════════════════════════════════
# RULES — (9) JWT / TOKEN SIGNING
# ═══════════════════════════════════════════════════════════════

_FIX_JWT = ("Pin the accepted algorithm list explicitly (e.g. algorithms=['RS256'] / ['EdDSA']), never "
            "accept 'none', always verify signatures, and use ≥ 256-bit random HMAC secrets from a vault.")

R("JWT-ANY-001", "jwt", "critical", "JWT 'none' algorithm accepted / used", CODE_LANGS + ("cfg",),
  r"(?:alg(?:orithm)?s?\s*[:=]\s*\[?\s*['\"`]none['\"`]|Algorithm\s*\.\s*none\b|SignatureAlgorithm\s*\.\s*NONE|['\"`]alg['\"`]\s*:\s*['\"`]none['\"`]|JWSAlgorithm\s*\.\s*NONE)",
  ["CWE-347", "CWE-327"], _FIX_JWT, "Unsigned tokens let attackers forge any identity.", flags=re.I,
  owasp=OWASP_AUTH, mitre=MITRE_FORGE)
R("JWT-PY-001", "jwt", "critical", "PyJWT signature verification disabled", ["py"],
  r"verify_signature['\"]\s*:\s*False|jwt\.decode\s*\([^)]*verify\s*=\s*False", ["CWE-347"], _FIX_JWT,
  owasp=OWASP_AUTH, mitre=MITRE_FORGE)
R("JWT-PY-002", "jwt", "high", "jwt.decode without algorithms pinned", ["py"],
  r"jwt\s*\.\s*decode\s*\((?![^)]*algorithms)[^)]*\)", ["CWE-347", "CWE-757"], _FIX_JWT, owasp=OWASP_AUTH, mitre=MITRE_FORGE,
  check=lambda m, l, w: None if "algorithms" in w else "high")
R("JWT-JS-001", "jwt", "high", "jsonwebtoken decode() used instead of verify()", ["js"],
  r"\bjwt\s*\.\s*decode\s*\(", ["CWE-347"], "jwt.decode() does not check signatures. Use jwt.verify(token, key, { algorithms: ['RS256'] }).",
  owasp=OWASP_AUTH, mitre=MITRE_FORGE, conf="low",
  check=lambda m, l, w: None if re.search(r"jwt\s*\.\s*verify\s*\(", w) else "high")
R("JWT-JS-002", "jwt", "high", "jwt.verify without algorithms option", ["js"],
  r"\bjwt\s*\.\s*verify\s*\(\s*\w+\s*,\s*[\w.'\"`]+\s*\)", ["CWE-347", "CWE-757"], _FIX_JWT, owasp=OWASP_AUTH, mitre=MITRE_FORGE)
R("JWT-ANY-002", "jwt", "high", "Hardcoded / weak JWT HMAC secret", CODE_LANGS + ("cfg",),
  r"(?:jwt|JWT|token)_?(?:secret|key|signing_?key)\w*\s*(?:=|:|=>)\s*['\"`](?P<s>[^'\"`]{3,})['\"`]|jwt\s*\.\s*(?:sign|encode)\s*\([^,]+,\s*['\"`](?P<s2>[^'\"`]{3,})['\"`]",
  ["CWE-798", "CWE-326"], _FIX_JWT, owasp=OWASP_AUTH, mitre=MITRE_FORGE, flags=re.I,
  check=lambda m, l, w: _jwt_lit(m))
R("JWT-JAVA-001", "jwt", "high", "Java JWT parser without signature verification", ["java"],
  r"Jwts\s*\.\s*parser\s*\(\s*\)\s*\.\s*parse\s*\(|\.parseClaimsJwt\s*\(|JWT\s*\.\s*decode\s*\(", ["CWE-347"], _FIX_JWT,
  owasp=OWASP_AUTH, mitre=MITRE_FORGE)
R("JWT-GO-001", "jwt", "high", "Go JWT ParseUnverified / no alg check", ["go"],
  r"\.ParseUnverified\s*\(|jwt\s*\.\s*Parse\s*\([^,]+,\s*func\s*\([^)]*\)\s*\(\s*interface\s*\{\s*\}\s*,\s*error\s*\)\s*\{\s*return", ["CWE-347"],
  _FIX_JWT + " In Go, check token.Method is the expected *jwt.SigningMethodRSA / ECDSA before returning the key.",
  owasp=OWASP_AUTH, mitre=MITRE_FORGE)
R("JWT-PHP-001", "jwt", "high", "firebase/php-jwt decode without Key/alg", ["php"],
  r"JWT::decode\s*\(\s*\$\w+\s*,\s*\$\w+\s*\)", ["CWE-347"], _FIX_JWT + " Use JWT::decode($jwt, new Key($key, 'RS256')).",
  owasp=OWASP_AUTH, mitre=MITRE_FORGE)
R("JWT-ANY-003", "jwt", "medium", "JWT signed with HS256 using a shared secret in multi-party context", CODE_LANGS,
  r"(?:algorithm\s*[:=]\s*['\"`]HS256['\"`]|SignatureAlgorithm\s*\.\s*HS256|SigningMethodHS256)", ["CWE-327"],
  "Prefer asymmetric RS256/ES256/EdDSA when tokens cross trust boundaries; if HS256, use ≥ 256-bit random secrets.",
  owasp=OWASP_AUTH, mitre=MITRE_FORGE, conf="low", check=lambda m, l, w: "low")

def _jwt_lit(m: "re.Match[str]") -> Any:
    lit = m.group("s") or m.group("s2")
    if not lit or _looks_placeholder(lit):
        return None
    if re.match(r"^(?:process\.env|os\.environ|getenv|\$\{|ENV\[)", lit):
        return None
    if len(lit) < 32:
        return ("high", "JWT HMAC secret of " + str(len(lit)) + " chars — brute-forceable with hashcat -m 16500")
    return ("medium", "hardcoded JWT secret (" + str(len(lit)) + " chars)")
