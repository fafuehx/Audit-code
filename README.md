<div align="center">

<img src="assets/icon.png" alt="Audit Code Logo" width="112" height="112" />

# Audit Code

**Local-First Code Secret & Git History Scanner**

*Fast concurrent Go detection engine paired with a deep-dark native Windows Desktop App & CLI.*

[![CI](https://github.com/fafuehx/audit-code/actions/workflows/ci.yml/badge.svg)](https://github.com/fafuehx/audit-code/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fafuehx/audit-code?color=10b981)](https://github.com/fafuehx/audit-code/releases)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![React + TypeScript](https://img.shields.io/badge/React%20%2B%20TypeScript-Vite-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Wails v2](https://img.shields.io/badge/Desktop-Wails%20v2-10b981)](https://wails.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-neutral.svg)](LICENSE)

</div>

---

## Overview

**Audit Code** scans source code repositories, Git commit histories, uploaded archives, and pasted code snippets to uncover accidentally committed secrets before they reach production or public repositories — running **100% locally** with zero cloud dependencies or telemetry.

### What It Detects (20 Built-In Rules Across 4 Categories)

| Category | Examples | Default Severity |
| :--- | :--- | :---: |
| **API Keys & Secret Tokens** (`AC-API-*`) | AWS Access & Secret Keys, GitHub PATs (`ghp_`, `github_pat_`), Stripe live keys (`sk_live_`, `rk_live_`), Google/GCP (`AIza`), Slack (`xox*`), OpenAI/Anthropic (`sk-`), SendGrid, Twilio, JWTs, Bearer tokens, generic high-entropy secrets | `CRITICAL` / `HIGH` |
| **Private Cryptographic Keys** (`AC-KEY-*`) | Multi-line PEM, RSA, DSA, EC, PKCS#8, OpenSSH, and PGP private key blocks + inline escaped private keys | `CRITICAL` |
| **Database Connection Strings** (`AC-DB-*`) | PostgreSQL, MySQL, MariaDB, MongoDB (`mongodb+srv://`), Redis, AMQP, MSSQL URIs, JDBC URLs, and ADO.NET DSNs with embedded passwords | `CRITICAL` / `HIGH` |
| **Hardcoded Passwords** (`AC-PWD-*`) | Quoted and unquoted password assignments in source files, `.env`, YAML, JSON, INI, and properties files | `HIGH` |

---

## Key Features

- **Native Windows Desktop App (`AuditCode-Desktop.exe`):** Built with Wails v2 (WebView2, zero CGO, zero open TCP ports), deep pitch-black UI (`#050507`) with matching Windows dark title bar, native OS **Folder Picker**, and native **Save As** export dialogs.
- **Pure-Go Git History Scanner (`go-git/v5`):** Walks past Git commits & diffs to uncover secrets that were deleted from `HEAD` but remain exposed in commit history — works even without `git.exe` installed, displaying commit SHA, author, date, and message provenance.
- **Persistent Local Scan History:** Completed (fully redacted) reports are automatically saved atomically to `%APPDATA%\AuditCode\history.json` so your scan history remains available after closing and reopening the app.
- **5-Stage Hybrid Detection Pipeline:**
  1. **File Discovery & Pre-Filtering:** Concurrent directory walker skipping `.git`, `node_modules`, lockfiles, minified bundles, binary files (NUL-byte sniffing), and oversized files (`> 2 MB`), honoring `.gitignore` and `.auditcodeignore`.
  2. **RE2 Prefilter & Multi-Line PEM State Machine:** Fast keyword prefiltering + linear-time Go RE2 rules (zero ReDoS risk) + stateful multi-line private key verification (suppresses header-only comments).
  3. **Length-Adaptive Shannon Entropy:** Charset-aware thresholds (Hex / Base64-Alnum / Password) mathematically bounded below $\min(\log_2(n), \log_2(|\Sigma|))$ so random 16–20 character keys are accurately caught.
  4. **Context-Aware False-Positive Filter:** Suppresses placeholders (`your_api_key_here`, `changeme`), environment lookups (`process.env`, `os.Getenv`, `${VAR}`), UUIDs, SRI hashes, test/doc noise, and inline `auditcode:ignore` directives.
  5. **File-Wide Redaction & Keyed HMAC Fingerprints:** Masks detected secrets across both `MaskedSecret` and neighboring `Snippet` context lines, generating brute-force-resistant `acfp_<16hex>` HMAC-SHA256 fingerprints.
- **Hardened Archive & Web Security:** ZIP uploads enforce Zip Slip traversal guards, Zip Bomb limits (`50 MB` upload / `100 MB` decompressed / `2 MB` per file / `5,000` files), and symlink rejection. Optional browser mode (`auditcode serve`) binds strictly to `127.0.0.1` with `Host`/`Origin` validation and a per-launch 256-bit `X-AuditCode-Token`.
- **Multiple Export Formats:** Console table, structured **JSON**, **SARIF 2.1.0** (for GitHub Code Scanning / VS Code), and **CSV**.

---

## Quick Start

### Option 1: Download Pre-Built Binaries (Recommended)

Download the latest release directly from [GitHub Releases](https://github.com/fafuehx/audit-code/releases):

- **Windows Desktop App:** Run `AuditCode-Desktop-windows-amd64.exe` (single standalone `.exe`, double-click to launch).
- **CLI Scanner:** Use `auditcode-windows-amd64.exe` or `auditcode-linux-amd64`.

### Option 2: Build from Source

**Prerequisites:** Go `1.22+` (`1.26+` recommended) and Node.js `18+`.

#### Windows (PowerShell)

```powershell
git clone https://github.com/fafuehx/audit-code.git
cd audit-code

# Builds React UI, runs all Go tests, and outputs bin/AuditCode-Desktop.exe + bin/auditcode.exe
.\scripts\build.ps1 -RunTests
```

#### Linux / macOS

```bash
git clone https://github.com/fafuehx/audit-code.git
cd audit-code

make test-race
make build
```

---

## CLI Usage

```powershell
# Scan a local directory or file
.\bin\auditcode.exe scan ./testdata

# Scan Git commit history to detect historical & deleted secrets
.\bin\auditcode.exe scan --git-history --max-commits 500 --all-branches C:\path\to\git-repo

# Export reports in JSON, SARIF 2.1.0, or CSV
.\bin\auditcode.exe scan --format json --output report.json ./my-project
.\bin\auditcode.exe scan --format sarif --sensitivity strict --output report.sarif ./my-project
.\bin\auditcode.exe scan --format csv --output findings.csv ./my-project

# List all 20 built-in detection rules
.\bin\auditcode.exe rules

# Launch optional localhost-only Web Dashboard (127.0.0.1)
.\bin\auditcode.exe serve --port 8080 --open
```

**CLI Exit Codes:**
- `0` — No findings at or above `--fail-on` severity
- `1` — One or more secrets detected
- `2` — Configuration or runtime error

### Inline Suppression

Suppress a verified non-secret line using inline comments:

```go
example := "synthetic_demo_value" // auditcode:ignore
```

Or on the line immediately above:

```go
// auditcode:ignore-next-line
example := "synthetic_demo_value"
```

---

## Project Structure

```text
audit-code/
├── cmd/
│   ├── auditcode/             # Unified CLI (`scan`, `serve`, `rules`)
│   └── auditcode-desktop/     # Wails v2 native Windows Desktop App + embedded .syso icon
├── internal/
│   ├── config/                # .auditcode.json & .gitignore/.auditcodeignore matcher
│   ├── desktop/               # Wails v2 IPC bindings & native OS dialogs
│   ├── entropy/               # Length-adaptive Shannon entropy & charset classifier
│   ├── filter/                # False-positive suppression, inline ignore & confidence scoring
│   ├── model/                 # Core domain types (Finding, GitCommitInfo, ScanReport)
│   ├── reporter/              # File-wide redaction, HMAC fingerprinter, Console/JSON/SARIF/CSV
│   ├── rules/                 # 20 RE2-safe curated rules across 4 core categories
│   ├── scanner/               # Concurrent worker-pool scanner, PEM tracker & Git history walker
│   ├── server/                # Hardened 127.0.0.1 HTTP/SSE server, safe ZIP extractor, persistent store
│   └── walker/                # Recursive file discovery & binary NUL-byte sniffing
├── web/                       # Embedded React + TypeScript + Tailwind deep-dark UI
├── assets/                    # App icon assets (icon.png, icon.ico)
├── docs/ARCHITECTURE.md       # Complete technical & security specification
├── scripts/                   # PowerShell build script & pure-Go Windows .syso icon generator
└── testdata/                  # Safe synthetic fixtures (fake secrets + false-positive gauntlet)
```

---

## Documentation & Security

- [Architecture & Technical Specification](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

Released under the [MIT License](LICENSE) — Copyright (c) 2026 apex (`@fafuehx`).
