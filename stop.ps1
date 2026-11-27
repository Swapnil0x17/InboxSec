# InboxSec Windows PowerShell Stop Script
$ErrorActionPreference = "Stop"

$pidFile = Join-Path $PSScriptRoot "data\inboxsec.pid"
if (-not (Test-Path $pidFile)) {
    Write-Host "No running InboxSec PID file found." -ForegroundColor Yellow
    exit 0
}

$targetPid = Get-Content $pidFile -ErrorAction SilentlyContinue
if ($targetPid) {
    $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if ($proc) {
        Stop-Process -Id $targetPid -Force
        Write-Host "Stopped InboxSec (PID $targetPid)." -ForegroundColor Green
    } else {
        Write-Host "Process $targetPid is not running." -ForegroundColor Yellow
    }
}
Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
