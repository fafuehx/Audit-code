# Changelog

All notable changes to **Audit Code** are documented in this file.

## [1.2.0] — 2026-11-22

### Added
- **Custom Application Icon:** Multi-resolution icon (`assets/icon.ico`, `assets/icon.png`, `web/public/icon.png`) embedded directly into `AuditCode-Desktop.exe` via Windows PE/COFF `.syso` resource (`RT_GROUP_ICON` ID `3` for Wails v2 & File Explorer + DPI-aware manifest).
- **Persistent Scan History:** Completed (fully redacted) scan reports now persist atomically to `%APPDATA%\AuditCode\history.json` across restarts alongside a stable local HMAC fingerprint key (`fingerprint.key`), with a **Clear All History** action and per-scan deletion.
- **Deep Pitch-Black Theme:** Pure dark obsidian UI (`#050507` / `#0c0c10` / `#030304`) with matching native Windows dark title bar via Wails `CustomTheme`.
- **Full Audit Code Branding & GitHub Release Kit:** Unified module path (`github.com/fafuehx/audit-code`), rule IDs (`AC-*`), fingerprints (`acfp_*`), headers (`X-AuditCode-Token`), inline directives (`auditcode:ignore`), MIT license, security policy, and GitHub Actions CI & Release workflows.

## [1.1.0] — 2026-11-20

### Added
- **Native Windows Desktop App (`AuditCode-Desktop.exe`):** Built with Wails v2 (WebView2, zero CGO, zero network ports) featuring native Windows Folder Picker (`Browse...`) and native Save As export dialogs.
- **Pure-Go Git History Scanner (`go-git/v5`):** Walks commit history and parent-child diffs without requiring `git.exe`, detecting historical and previously deleted secrets with commit SHA, author, timestamp, and message provenance across Desktop UI, Web UI, and CLI (`--git-history`, `--all-branches`, `--max-commits`).

## [1.0.0] — 2026-11-20

### Added
- **5-Stage Hybrid Detection Engine (Go):** Concurrent worker-pool scanner with 20 RE2-safe rules across API Keys & Tokens, Private Cryptographic Keys (multi-line PEM/PGP state machine), Database Connection Strings (URI/JDBC/ADO.NET), and Hardcoded Passwords.
- **Length-Adaptive Shannon Entropy:** Charset-aware thresholds mathematically bounded below $\min(\log_2(n), \log_2(|\Sigma|))$ so 16–20 character random keys are accurately detected.
- **Context-Aware False-Positive Suppression & File-Wide Redaction:** Placeholder allowlists, environment-variable/template detection, UUID/SRI filtering, test-file confidence weighting, and sibling-line snippet redaction.
- **CLI & Hardened Local Web Server:** Table, JSON, SARIF 2.1.0, and CSV exporters, plus `127.0.0.1`-only server with Host/Origin/Session-Token and ZIP Zip-Slip/Zip-Bomb protections.
