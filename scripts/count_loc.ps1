<#
.SYNOPSIS
    Runs verified LOC counting for SecureSphere excluding dependencies, build outputs, and docs.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    if (Get-Command cloc -ErrorAction SilentlyContinue) {
        Write-Host "Running cloc verification..."
        cloc backend frontend infrastructure scripts .github docker-compose.yml `
            --exclude-dir=.git,.venv,venv,node_modules,dist,build,.vite,__pycache__,.pytest_cache,.mypy_cache,.ruff_cache,coverage,htmlcov,playwright-report,test-results `
            --by-file-by-lang
    }
    Write-Host "`nRunning subsystem summary..."
    python scripts/count_loc.py
}
finally {
    Pop-Location
}
