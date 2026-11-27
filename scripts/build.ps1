param(
    [switch]$SkipFrontend,
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    if (-not $SkipFrontend) {
        Write-Host "==> Building React + TypeScript frontend (web/dist)..." -ForegroundColor Cyan
        Push-Location (Join-Path $RepoRoot "web")
        try {
            if (-not (Test-Path "node_modules")) {
                npm install
            }
            npm run build
        } finally {
            Pop-Location
        }
    }

    $goCmd = "go"
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        $fallbackGo = Join-Path $env:LOCALAPPDATA "Programs\go\bin\go.exe"
        if (Test-Path $fallbackGo) {
            $goCmd = $fallbackGo
        } else {
            throw "Go toolchain not found. Install Go 1.22+ and reopen your terminal."
        }
    }

    if ($RunTests) {
        if (Get-Command gcc -ErrorAction SilentlyContinue) {
            Write-Host "==> Running Go tests with race detector..." -ForegroundColor Cyan
            & $goCmd test -race -count=1 -v ./...
        } else {
            Write-Host "==> Running Go tests (install MinGW gcc to enable -race on Windows)..." -ForegroundColor Cyan
            & $goCmd test -count=1 -v ./...
        }
    }

    if (-not (Test-Path "bin")) {
        New-Item -ItemType Directory -Path "bin" | Out-Null
    }

    Write-Host "==> Building Audit Code Desktop App (Wails v2 native Windows GUI + embedded icon)..." -ForegroundColor Cyan
    & $goCmd build -tags production -trimpath -ldflags "-s -w -H windowsgui" -o "bin/AuditCode-Desktop.exe" ./cmd/auditcode-desktop

    Write-Host "==> Building Audit Code CLI & Local Web Server binary..." -ForegroundColor Cyan
    & $goCmd build -trimpath -ldflags "-s -w" -o "bin/auditcode.exe" ./cmd/auditcode

    Write-Host "==> Build complete:" -ForegroundColor Green
    Write-Host "    Desktop App: bin/AuditCode-Desktop.exe (double-click to launch)" -ForegroundColor Green
    Write-Host "    CLI / Web:   bin/auditcode.exe" -ForegroundColor Green
} finally {
    Pop-Location
}
