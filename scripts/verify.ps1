# Veloscan local verification (Windows PowerShell).
# Run from the repo root:  .\scripts\verify.ps1
$ErrorActionPreference = "Stop"

cargo fmt --check
if ($LASTEXITCODE -ne 0) { throw "cargo fmt failed - run: cargo fmt" }

cargo clippy --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw "clippy failed" }

cargo test
if ($LASTEXITCODE -ne 0) { throw "tests failed" }

Write-Host "OK: format, clippy, tests all green."
