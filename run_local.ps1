# Run the complete NEXORA app locally using SQLite (no Docker required).
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $RepoRoot "backend"
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$AlembicExe = Join-Path $RepoRoot ".venv\Scripts\alembic.exe"
$UvicornExe = Join-Path $RepoRoot ".venv\Scripts\uvicorn.exe"

$env:DATABASE_URL = "sqlite:///./nexora_dev.db"

Push-Location $BackendDir
try {
    Write-Host "Running database migrations on SQLite..." -ForegroundColor Cyan
    & $AlembicExe upgrade head

    Write-Host ""
    Write-Host "Starting NEXORA at http://127.0.0.1:8000/dashboard" -ForegroundColor Green
    Write-Host "Swagger API Docs at http://127.0.0.1:8000/docs" -ForegroundColor Green
    Write-Host "Press Ctrl+C to stop." -ForegroundColor Yellow
    Write-Host ""
    & $UvicornExe app.main:app --reload
} finally {
    Pop-Location
}
