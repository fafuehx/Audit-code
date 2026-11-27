# Security Policy

## Privacy & Local-First Design

**Audit Code** is designed to run 100% locally on your workstation:

- **Zero Telemetry / Zero External Network Calls:** Source code, Git repositories, snippets, and scan findings never leave your machine.
- **Automatic File-Wide Redaction:** Detected secrets are masked in memory before building reports or code snippets (including adjacent context lines), ensuring raw secrets are not persisted into `%APPDATA%\AuditCode\history.json` or exported reports.
- **Brute-Force-Resistant Fingerprints:** Finding fingerprints (`acfp_<16hex>`) use keyed `HMAC-SHA256` with a locally generated 256-bit key (`%APPDATA%\AuditCode\fingerprint.key`, mode `0600`) rather than unsalted `SHA-256`.
- **Desktop App Isolation (`AuditCode-Desktop.exe`):** Communicates strictly over Wails v2 native IPC with zero open TCP network ports.
- **Hardened Local Web Server (`auditcode serve`):**
  - Binds exclusively to `127.0.0.1` (never `0.0.0.0`).
  - Enforces strict `Host` and `Origin` header validation to neutralize DNS rebinding and CSRF attacks.
  - Requires a per-launch 256-bit random `X-AuditCode-Token` header on all `/api/*` endpoints and SSE streams.
- **Hardened Archive Uploads:** Enforces Zip Slip path traversal guards, Zip Bomb limits (`50 MB` upload / `100 MB` total decompressed / `2 MB` per file / `5,000` files), symlink rejection, and immediate temporary workspace cleanup.
- **Linear-Time Regex Safety:** All detection rules are written in Go RE2 (no lookarounds or backreferences), preventing catastrophic backtracking (ReDoS).

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.2.x` | Yes |
| `< 1.2` | Please upgrade to the latest release |

## Reporting a Vulnerability

If you discover a security vulnerability in **Audit Code** (such as a redaction bypass, Zip Slip edge case, server authorization issue, or ReDoS trigger):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately using GitHub Security Advisories:
   `https://github.com/fafuehx/audit-code/security/advisories/new`
3. Include reproduction steps, affected version, and suggested mitigation if known.
