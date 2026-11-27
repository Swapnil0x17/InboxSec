# InboxSec Windows PowerShell Health Check Script
$ErrorActionPreference = "Stop"

try {
    $resp = Invoke-RestMethod -Uri "http://127.0.0.1:3000/api/health" -TimeoutSec 5
    Write-Host "InboxSec Health: $($resp.status)" -ForegroundColor Green
    Write-Host "SQLite Connected: $($resp.database.connected) ($($resp.database.path))"
    Write-Host "Python Forensics: $($resp.python_forensics.available) ($($resp.python_forensics.version))"
    Write-Host "Node.js: $($resp.node_version) | RSS Memory: $($resp.memory_mb) MB"
} catch {
    Write-Error "InboxSec health check failed: $_"
    exit 1
}
