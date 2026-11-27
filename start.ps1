# InboxSec Windows PowerShell Start Script
$ErrorActionPreference = "Stop"

$pidFile = Join-Path $PSScriptRoot "data\inboxsec.pid"
New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot "data") | Out-Null

if (Test-Path $pidFile) {
    $existingPid = Get-Content $pidFile -ErrorAction SilentlyContinue
    if ($existingPid -and (Get-Process -Id $existingPid -ErrorAction SilentlyContinue)) {
        Write-Host "InboxSec is already running (PID $existingPid) at http://127.0.0.1:3000" -ForegroundColor Yellow
        exit 0
    }
}

Write-Host "Starting InboxSec server on http://127.0.0.1:3000 ..." -ForegroundColor Cyan
$proc = Start-Process -FilePath "node" -ArgumentList "server.ts" -WorkingDirectory $PSScriptRoot -PassThru -WindowStyle Hidden
$proc.Id | Out-File -FilePath $pidFile -Encoding ascii

Start-Sleep -Seconds 2
try {
    $resp = Invoke-RestMethod -Uri "http://127.0.0.1:3000/api/health" -TimeoutSec 5
    Write-Host "InboxSec started (PID $($proc.Id)) - Status: $($resp.status)" -ForegroundColor Green
} catch {
    Write-Warning "Server process started (PID $($proc.Id)), health endpoint still warming up."
}
