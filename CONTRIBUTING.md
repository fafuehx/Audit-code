# Contributing to Audit Code

Thank you for your interest in contributing to **Audit Code**!

## Development Prerequisites

- **Go 1.22+** (1.26+ recommended)
- **Node.js 18+ & npm**
- **Windows 10/11 WebView2 Runtime** (pre-installed on Windows 10/11) for building/running `AuditCode-Desktop.exe`

## Quick Local Workflow

```bash
# 1. Install frontend dependencies & build the embedded React bundle
npm --prefix web install
npm --prefix web run build

# 2. Run all Go unit, security, and persistence tests
go test -count=1 -v ./...
go vet ./...

# 3. Build Desktop & CLI binaries
# Windows (PowerShell):
.\scripts\build.ps1 -RunTests

# Linux / macOS:
make build
```

## Guidelines for Adding Detection Rules

1. **Pure RE2 Only:** Go's `regexp` package does not support lookahead (`(?=...)`), lookbehind, or backreferences (`\1`). Enforce boundary or quote-pair checks in Go helper functions (`HasValidBoundaries`, `HasMatchingQuotes`).
2. **Always Provide Prefilter Keywords:** Every rule in `internal/rules/rules.go` should list lowercase literal keywords so non-matching lines skip regex execution.
3. **Never Commit Real Credentials:** All test fixtures in `testdata/` and `*_test.go` must use strictly synthetic, non-functional values.
4. **Verify Redaction & False-Positive Resistance:** Add both true-positive and false-positive test cases, and ensure raw synthetic values never leak into `MaskedSecret` or `Snippet`.
