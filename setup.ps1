# InboxSec Windows PowerShell Setup Script
$ErrorActionPreference = "Stop"

Write-Host "=== InboxSec Local Setup ===" -ForegroundColor Cyan

# Check Node.js >= 22
$nodeVer = & node -v 2>$null
if (-not $nodeVer) {
    Write-Error "Node.js 22+ is required. Install from https://nodejs.org/"
}
Write-Host "Detected Node.js: $nodeVer" -ForegroundColor Green

# Check Python 3.10+
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) { $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $pyCmd) {
    Write-Error "Python 3.10+ is required on PATH for MIME email & archive forensics."
}
$pyVer = & $pyCmd.Source --version
Write-Host "Detected Python: $pyVer" -ForegroundColor Green

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example. Add optional API keys if desired." -ForegroundColor Yellow
}

Write-Host "Installing Node dependencies..." -ForegroundColor Cyan
& npm install
if ($LASTEXITCODE -ne 0) { Write-Error "npm install failed." }

Write-Host "Building production frontend bundle..." -ForegroundColor Cyan
& npm run build
if ($LASTEXITCODE -ne 0) { Write-Error "npm run build failed." }

Write-Host "Setup complete. Run .\start.ps1 to launch InboxSec." -ForegroundColor Green
