<#
.SYNOPSIS
    Starts SecureSphere backing data services (PostgreSQL, Redis, MongoDB) via Docker Compose.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    docker compose up -d postgres redis mongodb
    docker compose ps
}
finally {
    Pop-Location
}
