# Audit Code — Architecture & Technical Specification

**Audit Code** (`github.com/fafuehx/audit-code`) is a local-first, high-performance secret & Git history scanner that detects accidentally committed sensitive data inside source code repositories. It pairs a concurrent **Go** scanning engine with an embedded deep-dark **React + TypeScript** interface delivered as both a native **Windows Desktop Application (`AuditCode-Desktop.exe`)** and a unified **CLI + hardened local Web Server (`auditcode.exe`)**.

---

## 1. Scope & Detection Categories

Audit Code provides 20 built-in rules across four primary secret categories:

| Category | Rule Prefix | Examples | Default Severity |
| :--- | :---: | :--- | :---: |
| `api_key` (**API Keys & Secret Tokens**) | `AC-API-*` | AWS Access Key IDs (`AKIA...`) & Secret Keys, GitHub PATs (`ghp_`, `github_pat_`), Stripe keys (`sk_live_`, `rk_live_`), Google/GCP (`AIza...`), Slack (`xox[baprs]-`), OpenAI/Anthropic (`sk-...`), SendGrid, Twilio, JWTs, Bearer tokens, generic high-entropy tokens | `CRITICAL` / `HIGH` |
| `private_key` (**Private Cryptographic Keys**) | `AC-KEY-*` | Multi-line PEM/OpenSSH/PGP private key blocks (`BEGIN RSA/DSA/EC/OPENSSH/PRIVATE KEY`, `BEGIN PGP PRIVATE KEY BLOCK`) & inline escaped PEM strings | `CRITICAL` |
| `database` (**Database Connection Strings**) | `AC-DB-*` | Embedded credentials in URI or key-value DSNs (`postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `mongodb://`, `mongodb+srv://`, `redis://`, `amqp://`, `sqlserver://`, JDBC, ADO.NET) | `CRITICAL` / `HIGH` |
| `password` (**Hardcoded Passwords**) | `AC-PWD-*` | Direct quoted & unquoted credential assignments (`password`, `passwd`, `passphrase`, `db_pass`, `smtp_pass`, `auth_pass`) in source files, `.env`, YAML, JSON, INI, properties | `HIGH` |

---

## 2. System Architecture

### Go Core + Embedded React/TypeScript (Wails v2 & `go:embed`)

- **Go Core (`cmd/auditcode`, `cmd/auditcode-desktop`, `internal/*`)**:
  - **Linear-time Regex Safety (RE2):** Go's standard `regexp` engine runs in $O(n)$ time and eliminates ReDoS (catastrophic backtracking) risks on adversarial or minified files.
  - **Native Concurrency:** Bounded goroutine worker pools scan thousands of files concurrently with low memory overhead.
  - **Dual Distribution:**
    - **`bin/AuditCode-Desktop.exe` (Wails v2):** Native Windows GUI application powered by WebView2 (zero CGO, zero open TCP ports), custom embedded `.syso` app icon (`RT_GROUP_ICON` ID `3`), deep pitch-black dark title bar, native OS Folder Picker, and native Save As dialogs.
    - **`bin/auditcode.exe` (CLI + Hardened Local Web Server):** Single executable delivering `auditcode scan`, `auditcode scan --git-history`, `auditcode rules`, and `auditcode serve` (`127.0.0.1` + Host/Origin/Token protection).
  - **Pure-Go Git History Scanner (`go-git/v5`):** Walks commit history and parent-child diffs without requiring an external `git` binary, uncovering deleted secrets with commit SHA, author, timestamp, and message provenance.
- **Persistent Local History (`internal/server/store.go`):**
  - Completed (fully redacted) scan reports persist atomically to `%APPDATA%\AuditCode\history.json` (capped to newest 100 scans, mode `0600`).
  - A local 256-bit HMAC key persists at `%APPDATA%\AuditCode\fingerprint.key` (mode `0600`) for stable, brute-force-resistant fingerprints across restarts.
- **Deep-Dark Frontend (`web/`):**
  - **React + TypeScript + Vite + Tailwind CSS** in a pure obsidian black theme (`#050507` canvas, `#0c0c10` panels, `#030304` code blocks), auto-switching between native Wails IPC and localhost REST/SSE.

### High-Level Architecture

```mermaid
flowchart LR
    subgraph Interfaces["User Interfaces (English, Deep-Dark Theme)"]
        DESKTOP["Desktop Window (AuditCode-Desktop.exe / Wails v2)"]
        WEB["Browser Dashboard (auditcode serve)"]
        CLI["CLI Mode (auditcode scan / --git-history)"]
    end

    subgraph Engine["Go Core Engine"]
        IPC["Wails Native IPC + OS Dialogs"]
        SEC["127.0.0.1 Security Middleware (Host + Origin + X-AuditCode-Token)"]
        ORCH["Scanner Orchestrator (Worker Pool + Pure-Go Git Walker)"]
        PIPE["5-Stage Hybrid Detection Pipeline"]
        STORE["Persistent Atomic Store (%APPDATA%/AuditCode/history.json)"]
        REP["File-Wide Redactor, Keyed HMAC & Exporters"]
    end

    DESKTOP -->|"Zero-Port Native IPC"| IPC
    WEB -->|"REST + SSE"| SEC
    IPC --> ORCH
    SEC --> ORCH
    CLI --> ORCH
    ORCH --> PIPE
    PIPE --> REP
    REP --> STORE
```

---

## 3. Five-Stage Hybrid Detection Pipeline

```mermaid
flowchart TD
    IN["Input (Snippet / Local Dir / Git History / Upload or ZIP)"] --> S1["Stage 1: File Discovery, Ignore Engine & Binary Sniffing"]
    S1 --> S2["Stage 2: Keyword Prefilter, RE2 Rules & Multi-Line PEM State Machine"]
    S2 --> S3["Stage 3: Length-Adaptive Shannon Entropy Analyzer"]
    S3 --> S4["Stage 4: Context-Aware False-Positive Filter & Confidence Scoring"]
    S4 --> S5["Stage 5: File-Wide Redaction & Keyed HMAC-SHA256 Fingerprinting"]
    S5 --> OUT["Structured Findings, Summary & Persistent History"]
```

### Stage 1 — File Discovery & Pre-Filtering (`internal/walker`, `internal/config`)

- Walks directories with `filepath.WalkDir` (rejecting symlinks and non-regular files).
- Automatically skips `.git`, `node_modules`, `vendor`, `dist`, `build`, `.next`, `target`, `__pycache__`, lockfiles, minified bundles (`*.min.js`, `*.min.css`), binary files (8 KB NUL-byte sniff), and files exceeding `2 MB` (configurable).
- Respects `.gitignore`, `.auditcodeignore`, and optional `.auditcode.json`.

### Stage 2 — Keyword Prefilter, RE2 Rules & Multi-Line PEM State Machine (`internal/rules`, `internal/scanner`)

- **Keyword Prefilter:** Each rule declares lowercase literal keywords so non-matching lines skip regex execution.
- **RE2 Compatibility:** All rules are native Go RE2 (no lookahead, lookbehind, or backreferences). Identifier boundaries (`HasValidBoundaries`) and matching quote pairs (`HasMatchingQuotes`) are enforced cleanly in Go.
- **Multi-Line Private Key State Machine:** Tracks `-----BEGIN ... PRIVATE KEY-----` / `-----BEGIN PGP PRIVATE KEY BLOCK-----` headers over a bounded 64-line window, requiring genuine Base64 body material (suppressing header-only comments/docs) and redacting all key material lines.

### Stage 3 — Length-Adaptive Shannon Entropy (`internal/entropy`)

$$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i), \qquad H_{\max}(n, |\Sigma|) = \min(\log_2(n),\ \log_2(|\Sigma|))$$

Because a 16-character string cannot mathematically exceed $\log_2(16) = 4.0$ bits/char, thresholds scale by length tier and alphabet class and are clamped at $\le 0.95 \cdot H_{\max}$:

| Charset Class | Short ($16 \le n \le 23$) | Medium ($24 \le n \le 31$) | Long ($n \ge 32$) |
| :--- | :---: | :---: | :---: |
| **Base64 / Alphanumeric / General** | `3.45` | `3.85` | `4.25` |
| **Hexadecimal** (`0-9a-fA-F`) | `2.90` | `3.10` | `3.30` |
| **Password Assignments** ($n \ge 8$) | `2.60` ($8 \le n \le 15$) / `3.20` ($n \ge 16$) | `3.50` | `3.80` |

### Stage 4 — Context-Aware False-Positive Filter (`internal/filter`)

- Suppresses dummy/placeholder strings (`changeme`, `your_api_key_here`, `example`, `dummy`, `xxxx`, `AKIAIOSFODNN7EXAMPLE`).
- Ignores dynamic environment and template lookups (`process.env`, `os.Getenv`, `${VAR}`, `{{...}}`).
- Filters non-secret high-entropy tokens (RFC-4122 UUIDs, SRI integrity hashes, public URLs, local secret mount paths).
- Downgrades confidence on test/fixture/doc paths and honors inline `auditcode:ignore` and `auditcode:ignore-next-line` comments.

### Stage 5 — File-Wide Redaction & Keyed Fingerprinting (`internal/reporter`, `internal/scanner`)

- **File-Wide Redaction Buffer:** All detected secrets in a file (including PEM body lines) are redacted into a shared line buffer *before* slicing ±2-line `Snippet` contexts, preventing neighboring secrets on adjacent lines from leaking into each other's snippet.
- **Brute-Force-Resistant Fingerprints:** Computes `HMAC-SHA256(localKey, ruleID + "\x00" + relativePath + "\x00" + secret)` truncated to 16 hex chars (`acfp_<16hex>`).

---

## 4. Security Hardening

### 4.1 Local Web Mode (`auditcode serve`)
1. **Loopback-Only Binding:** Binds strictly to `127.0.0.1:<port>`.
2. **Anti-DNS-Rebinding & CSRF:** Strict `Host` validation (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`) and `Origin` validation.
3. **Per-Launch 256-Bit Session Token:** Injected dynamically into embedded `index.html` (`<meta name="auditcode-token" ...>`, `Cache-Control: no-store`) and validated in constant time via `X-AuditCode-Token` on all `/api/*` endpoints and `fetch`-based SSE streams.

### 4.2 Archive Upload Hardening (`internal/server/archive.go`)
Applies identically to both Desktop drag-and-drop and HTTP uploads:
- **Zip Slip Prevention:** Rejects absolute paths, drive letters/NTFS streams, `..` traversal, and verifies `filepath.Rel(destDir, target)` stays inside `destDir`.
- **Zip Bomb Prevention:** Caps upload size (`50 MB`), cumulative decompressed size (`100 MB`), per-file decompressed size (`2 MB` via `io.LimitReader`), and file count (`5,000`).
- **Symlink Rejection & Cleanup:** Skips symlinks and special files; removes temporary directories immediately via `defer os.RemoveAll`.

---

## 5. Build Pipeline & Windows Icon Resource

- **Icon Generator (`scripts/build_icon.go`):** Crops and masks the master icon into transparent rounded-square PNGs (`assets/icon.png`, `web/public/icon.png`), a multi-resolution Windows ICO (`assets/icon.ico`), and a pure-Go AMD64 PE/COFF `.syso` object (`cmd/auditcode-desktop/resource_windows_amd64.syso`) containing `RT_ICON`, `RT_GROUP_ICON` (ID `3` for Wails v2 `winc.AppIconID` & File Explorer), and a PerMonitorV2 DPI-aware `RT_MANIFEST`.
- **Unified Build Order:** `scripts/build.ps1` and GitHub Actions workflows build `web/dist` via `npm run build` first, run all Go tests, and then compile `bin/AuditCode-Desktop.exe` and `bin/auditcode.exe`.

---

## 6. Roadmap (Post-v1.2)

- **Baseline File (`.auditcode-baseline.json`):** Track accepted legacy findings by keyed fingerprint so CI fails only on newly introduced secrets.
- **Git Pre-Commit Hook (`auditcode hook install`):** Automatically scan staged diffs prior to commit creation.
- **User-Defined Custom Rules:** Load additional RE2 patterns from `.auditcode.json`.
