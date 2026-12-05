# ARGUS AI – One-Command Local Demo Launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $Root "backend"
$FrontendDir = Join-Path $Root "frontend"

if (-not (Test-Path (Join-Path $BackendDir ".env")) -and (Test-Path (Join-Path $BackendDir ".env.example"))) {
    Copy-Item (Join-Path $BackendDir ".env.example") (Join-Path $BackendDir ".env")
}
if (-not (Test-Path (Join-Path $FrontendDir ".env.local")) -and (Test-Path (Join-Path $FrontendDir ".env.example"))) {
    Copy-Item (Join-Path $FrontendDir ".env.example") (Join-Path $FrontendDir ".env.local")
}

Write-Host "Starting ARGUS AI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
$PythonCmd = if (Test-Path (Join-Path $BackendDir ".venv\Scripts\python.exe")) {
    Join-Path $BackendDir ".venv\Scripts\python.exe"
} else {
    "python"
}
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$BackendDir'; & '$PythonCmd' -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000"

Write-Host "Starting ARGUS AI Frontend on http://127.0.0.1:3000 ..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$FrontendDir'; pnpm dev"

Write-Host "`nDemo URLs:`n  Dashboard: http://127.0.0.1:3000 (open 'Gateway Demo' tab)`n  API Docs:  http://127.0.0.1:8000/docs" -ForegroundColor Yellow
