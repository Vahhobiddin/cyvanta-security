<#
.SYNOPSIS
    CYVANTA SECURITY — Windows 11 Continuous TShark Passive Sensor Launcher
.DESCRIPTION
    Lists available Windows 11 Npcap network interfaces or launches the continuous
    metadata-only TShark sensor communicating with http://127.0.0.1:8000.
#>

param(
    [string]$Interface = "",
    [int]$BatchSize = 25,
    [double]$IntervalSeconds = 5.0,
    [string]$Scope = "Windows 11 Authorized Local Lab Subnet",
    [switch]$ListInterfaces
)

$ErrorActionPreference = "Stop"

# Read SENSOR_REGISTRATION_TOKEN from .env if not already in environment
if (-not $env:SENSOR_REGISTRATION_TOKEN -and (Test-Path ".env")) {
    Get-Content ".env" | ForEach-Object {
        if ($_ -match "^SENSOR_REGISTRATION_TOKEN=(.+)$") {
            $env:SENSOR_REGISTRATION_TOKEN = $Matches[1].Trim()
        }
    }
}

if ($ListInterfaces -or [string]::IsNullOrWhiteSpace($Interface)) {
    Write-Host "[*] Enumerating Windows 11 TShark / Npcap capture interfaces..." -ForegroundColor Cyan
    python .\sensor\cyvanta_tshark_sensor.py --list-interfaces
    Write-Host ""
    Write-Host "To start continuous passive monitoring on an authorized lab interface, run:" -ForegroundColor Yellow
    Write-Host "  .\scripts\run-sensor-windows11.ps1 -Interface `"1`" -BatchSize 25 -IntervalSeconds 5" -ForegroundColor White
    exit 0
}

Write-Host "[*] Starting continuous passive TShark sensor on Windows 11 interface '$Interface'..." -ForegroundColor Cyan
python .\sensor\cyvanta_tshark_sensor.py `
    --api-url "http://127.0.0.1:8000" `
    --sensor-id "CYV-SENSOR-WIN11-01" `
    --interface "$Interface" `
    --scope "$Scope" `
    --batch-size $BatchSize `
    --interval $IntervalSeconds `
    --confirm-authorized-lab
