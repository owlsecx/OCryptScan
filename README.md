<h1 align="center">🦉 OCryptScan</h1>

<p align="center"><b>Weak-Cryptography Source Auditor</b><br/>
hashes · ciphers · key sizes · RNG · secrets · KDFs · TLS code · risky APIs · JWT · grade · SARIF · baseline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCipher"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCryptScan/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Scan only source you own or are explicitly
> permitted to assess. OCryptScan is a **static, read-only** auditor — it reads
> files, it never executes or modifies the code it scans.

## 📌 Overview

OCryptScan is a **static source auditor for weak cryptography**. It flags broken
**hashes** (MD5/SHA-1) and **ciphers** (DES/3DES/RC4/ECB/CBC-without-MAC), small
**key sizes** (RSA/EC/AES), insecure **RNG**, hard-coded **secrets**, weak
**KDFs / password hashing**, risky **TLS code and configuration**, dangerous
crypto **APIs**, and **JWT** pitfalls (`alg:none`, hard-coded signing keys) —
across many languages and config formats. Context heuristics cut noise
(comments, test paths, placeholder values), an **allowlist** and **baseline**
suppress accepted findings, results roll up into a letter **grade** with
subscores, and reports export to **TXT / MD / JSON / CSV / SARIF**.

## 💭 Why I built this

Weak crypto hides in plain sight — an `md5()` here, a `DES.new()` there, a 1024-bit
RSA key, a JWT verified with `alg:none`, a secret pasted into a constant. Generic
linters miss most of it and SARIF-grade crypto scanners are heavy. I wanted one
fast, read-only auditor that knows the broken primitives and the risky API
shapes, understands enough context to skip comments and test fixtures, grades
the result, and emits SARIF for CI.

## ✨ Features

- **Coverage** — hashes, ciphers, key sizes, RNG, secrets, KDFs/password hashing, TLS code & config, risky APIs, JWT
- **Multi-language** — source and config formats, with `--lang` / `--category` filters
- **Low noise** — comment/test-path/placeholder context heuristics, entropy checks, secret masking
- **Triage** — allowlist, baseline suppression, letter grade with subscores, hotspots and top actions
- **Export** — TXT / MD / JSON / CSV / SARIF, `--fail-on`, `--min-grade`
- Interactive console TUI and a full non-interactive CLI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OCryptScan.git
cd OCryptScan
pip install .           # installs the `OCryptScan` command
# or: python3 -m ocryptscan
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OCryptScan -p ./src                       # scan a directory (coloured console)
OCryptScan -p ./src --json -o out.json    # JSON report
OCryptScan -p ./src --sarif -o out.sarif  # SARIF for CI
OCryptScan -p ./src --fail-on high        # exit 2 on any high+ finding
OCryptScan --list-rules
OCryptScan --explain HASH-PY-001
OCryptScan --demo                         # vulnerable sample corpus + scan
OCryptScan                                # interactive console
```

## 🗂️ Project layout

A Python package (`ocryptscan/`): `identity`, `colours`, `ui`, `spinner`,
`config`, `severity`, `languages`, `taxonomy`, `rules_engine`, `checks`,
`context`, `allowlist`, `discover`, `scan`, `grade`, `render`, `exporters`,
`save_export`, `demo`, `rules_view`, `interactive`, `menu`, `cli` and
`entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCryptScan/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
