<h1 align="center">🦉 OCryptScan</h1>

<p align="center"><b>Weak-Cryptography Source Auditor</b><br/>
weak hashes · ciphers & modes · key sizes · randomness · hardcoded secrets · TLS code · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCryptScan/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only code you own or are authorised to assess. OCryptScan is static: it never executes scanned code. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCryptScan is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCryptScan is a crypto-focused static analyser (SAST) for source code and configuration.
It reads your code — **read-only, offline, never executing it** — and flags weak
cryptography: broken hashes, weak ciphers and modes, small key sizes, insecure
randomness, hardcoded secrets, weak password hashing, insecure TLS code, risky crypto
APIs and bad JWT signing. Findings are context-aware (a checksum MD5 is downgraded, a
password MD5 is escalated), graded **A+..F**, and exportable to **SARIF**. One package,
**standard library only**.

Languages: Python, Java/Kotlin, JavaScript/TypeScript, Go, PHP, C#, C/C++, Ruby, and
config formats (YAML / JSON / XML / INI / `.env` / properties).

---

## 💭 Why I built this

Grep-for-`md5` is how most people "audit" crypto, and it's wrong in both directions: it
screams about an MD5 used as a cache key and stays silent about an AES key built from
`random.random()`. I wanted a scanner that knew the *context* — that a hash guarding a
password is a crisis and the same hash on a file checksum usually isn't — and that
covered the whole zoo of weak-crypto mistakes across the languages I actually review. So
OCryptScan carries 160 rules with escalate/downgrade heuristics, grades the result the way
I'd grade it in a report, and emits SARIF so it lands in a code-scanning dashboard instead
of a text file nobody reads. It never runs the code it scans — that's non-negotiable for
something I point at untrusted repos — and it's stdlib-only so it works in a CI image with
nothing added.

---

## ✨ Features

- **160 crypto rules** across nine categories — broken/weak hashes, weak ciphers &
  modes, weak key sizes, insecure randomness, hardcoded keys/secrets, weak password
  hashing/KDF, insecure TLS/certificate code, risky/deprecated crypto APIs, JWT signing.
- **Context heuristics** — checksum / cache-key use downgraded; password / signature /
  token use escalated.
- **Crypto-posture grading** — A+..F with per-category breakdown.
- **Allowlist & baseline** — suppress known findings; diff against a saved baseline.
- **Reports** — TXT, Markdown, JSON, CSV, SARIF.
- **CI gates** — `--fail-on` / `--min-grade`.
- **`--list-rules`**, **`--explain RULE`**, and a **`--demo`** self-test corpus.

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCryptScan` from the
[v1.0 release](https://github.com/owlsecx/OCryptScan/releases/tag/v1.0):

```bash
chmod +x OCryptScan
./OCryptScan --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCryptScan.git
cd OCryptScan
python3 -m ocryptscan --help        # run in place
pip install .                  # or install the `ocryptscan` command
```

---

## 🚀 Usage

```bash
OCryptScan                                  # interactive menu
OCryptScan -p ./src                         # scan a project
OCryptScan -p ./src -l py -f sarif -o crypto.sarif --fail-on high
OCryptScan -p ./src --save-baseline         # baseline workflow
OCryptScan -p ./src --baseline .ocryptscan_baseline.json
OCryptScan --list-rules
OCryptScan --explain <RULE-ID>
OCryptScan --demo                           # built-in self-test corpus
OCryptScan --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ocryptscan/`), standard library only:

```
LICENSE
README.md
pyproject.toml
.gitignore
OCryptScan.desktop
ocryptscan/
ocryptscan/__init__.py
ocryptscan/__main__.py
ocryptscan/allowlist_baseline.py
ocryptscan/ansi_colour_system.py
ocryptscan/cli_mode.py
ocryptscan/configuration.py
ocryptscan/context_heuristics.py
ocryptscan/crypto_posture_grading.py
ocryptscan/demo_self_test_corpus.py
ocryptscan/entry_point.py
ocryptscan/file_discovery.py
ocryptscan/finding_model.py
ocryptscan/interactive_modules.py
ocryptscan/language_map.py
ocryptscan/menu.py
ocryptscan/rendering.py
ocryptscan/rule_catalogue.py
ocryptscan/rule_registry.py
ocryptscan/rules.py
ocryptscan/save_clipboard.py
ocryptscan/scan_engine.py
ocryptscan/ui_primitives.py
```

---

## 🔍 Transparency

OCryptScan is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OCryptScan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OCryptScan is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
