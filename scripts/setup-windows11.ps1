<#
.SYNOPSIS
    CYVANTA SECURITY — Windows 11 Complete Environment & Docker Desktop Setup Script
.DESCRIPTION
    1. Verifies Docker Desktop, Python 3, Nmap, and Wireshark/TShark on Windows 11.
    2. Generates a secure .env file with cryptographically random secrets (if .env does not exist).
    3. Builds and starts the PostgreSQL, FastAPI (with Nmap & Gemini SDK), and React containers via Docker Compose.
#>

$ErrorActionPreference = "Stop"

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host " CYVANTA SECURITY — Windows 11 AI Cybersecurity Platform Setup" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. Verify Docker Desktop is installed and running
if (-not (Get-Command "docker" -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] Docker Desktop is not installed or not in PATH." -ForegroundColor Red
    Write-Host "Install Docker Desktop on Windows 11 via PowerShell:" -ForegroundColor Yellow
    Write-Host "  winget install -e --id Docker.DockerDesktop" -ForegroundColor White
    exit 1
}

try {
    docker info | Out-Null
    Write-Host "[OK] Docker Desktop daemon is running." -ForegroundColor Green
} catch {
    Write-Host "[ERROR] Docker Desktop is installed, but the Docker engine is not running." -ForegroundColor Red
    Write-Host "Please start Docker Desktop from the Windows Start Menu and wait for it to report 'Engine running'." -ForegroundColor Yellow
    exit 1
}

# 2. Check Nmap installation on Windows 11 (Optional on Host; also installed inside Backend container)
$NmapWinPath = "C:\Program Files (x86)\Nmap\nmap.exe"
if (Get-Command "nmap" -ErrorAction SilentlyContinue) {
    $NmapWinPath = (Get-Command "nmap").Source
    Write-Host "[OK] Nmap found in Windows PATH: $NmapWinPath" -ForegroundColor Green
} elseif (Test-Path $NmapWinPath) {
    Write-Host "[OK] Nmap found at default Windows 11 location: $NmapWinPath" -ForegroundColor Green
} else {
    Write-Host "[INFO] Nmap is not installed on the Windows 11 host (Nmap IS pre-installed inside the cyvanta_backend Docker container)." -ForegroundColor Yellow
    Write-Host "       To install Nmap natively on Windows 11, run: winget install -e --id Insecure.Nmap" -ForegroundColor Gray
}

# 3. Check TShark installation on Windows 11 (Optional for Host Passive Sensor)
$TsharkPath = "C:\Program Files\Wireshark\tshark.exe"
if (Get-Command "tshark" -ErrorAction SilentlyContinue) {
    $TsharkPath = (Get-Command "tshark").Source
    Write-Host "[OK] TShark found in PATH: $TsharkPath" -ForegroundColor Green
} elseif (Test-Path $TsharkPath) {
    Write-Host "[OK] TShark found at default Windows 11 location: $TsharkPath" -ForegroundColor Green
} else {
    Write-Host "[INFO] TShark is not installed on this Windows 11 host (Sensor will stay disabled by default)." -ForegroundColor Yellow
    Write-Host "       To install Wireshark + TShark + Npcap later, run: winget install -e --id WiresharkFoundation.Wireshark" -ForegroundColor Gray
}

# 4. Generate secure .env file with random secrets if not already present
if (-not (Test-Path ".env")) {
    Write-Host "[*] Generating .env with cryptographically strong random secrets..." -ForegroundColor Cyan
    $Rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    function New-RandomHex([int]$ByteCount) {
        $Bytes = New-Object Byte[] $ByteCount
        $Rng.GetBytes($Bytes)
        return ($Bytes | ForEach-Object { $_.ToString("x2") }) -join ""
    }

    $DbPass = New-RandomHex 20
    $JwtSecret = New-RandomHex 32
    $SensorToken = New-RandomHex 24
    $AdminPass = "CyvantaWin11!" + (New-RandomHex 6)

    $EnvContent = @"
APP_ENV=development
APP_HOST=0.0.0.0
APP_PORT=8000
CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000
DEMO_MODE_ENABLED=false

POSTGRES_USER=cyvanta_user
POSTGRES_PASSWORD=$DbPass
POSTGRES_DB=cyvanta_security
POSTGRES_HOST=db
POSTGRES_PORT=5432
DATABASE_URL=postgresql+psycopg2://cyvanta_user:$DbPass@db:5432/cyvanta_security

JWT_SECRET_KEY=$JwtSecret
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=120

ADMIN_INITIAL_USERNAME=admin
ADMIN_INITIAL_EMAIL=admin@cyvanta.local
ADMIN_INITIAL_PASSWORD=$AdminPass
ADMIN_INITIAL_ROLE=superadmin
DEFAULT_ORG_CODE=CYV-ORG-DEFAULT
DEFAULT_ORG_NAME=CYVANTA Authorized Security Lab

CONTACT_RATE_LIMIT_MAX_REQUESTS=5
CONTACT_RATE_LIMIT_WINDOW_SECONDS=300

SMTP_ENABLED=false
SMTP_HOST=
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_USE_TLS=true
SMTP_FROM_EMAIL=
CONTACT_NOTIFICATION_EMAIL=

NMAP_ENABLED=false
NMAP_BINARY_PATH=
NMAP_ALLOWED_CIDRS=127.0.0.1/32,10.20.0.0/16,192.168.0.0/16,172.16.0.0/12
NMAP_SCAN_TIMEOUT_SECONDS=120
NMAP_MAX_TARGETS_PER_SCAN=64
NMAP_RATE_LIMIT_MAX_REQUESTS=10
NMAP_RATE_LIMIT_WINDOW_SECONDS=300

SENSOR_ENABLED=false
SENSOR_REGISTRATION_TOKEN=$SensorToken
SENSOR_HEARTBEAT_TIMEOUT_SECONDS=120
SENSOR_DEFAULT_BATCH_SIZE=25
SENSOR_DEFAULT_INTERVAL_SECONDS=5
SENSOR_ALLOWED_INTERFACES=eth0,Ethernet,Wi-Fi,lo,Loopback,1,2,3,4

WAZUH_ENABLED=true
WAZUH_MANAGER_API_URL=
WAZUH_MANAGER_USERNAME=
WAZUH_MANAGER_PASSWORD=

WAZUH_INDEXER_API_URL=
WAZUH_INDEXER_USERNAME=
WAZUH_INDEXER_PASSWORD=
WAZUH_INDEXER_INDEX_PATTERN=wazuh-alerts*

WAZUH_VERIFY_SSL=true
WAZUH_CA_BUNDLE_PATH=
WAZUH_TIMEOUT_SECONDS=8

GEMINI_ENABLED=true
GEMINI_API_KEY=
GEMINI_MODEL=gemini-2.5-flash
GEMINI_TIMEOUT_SECONDS=45
GEMINI_REQUIRE_DATA_APPROVAL=true
GEMINI_RATE_LIMIT_MAX_REQUESTS=10
GEMINI_RATE_LIMIT_WINDOW_SECONDS=300
"@
    Set-Content -Path ".env" -Value $EnvContent -Encoding UTF8
    Write-Host "[OK] Created .env with unique secrets." -ForegroundColor Green
    Write-Host "     Initial Admin Username : admin" -ForegroundColor White
    Write-Host "     Initial Admin Password : $AdminPass" -ForegroundColor Yellow
    Write-Host "     (Saved in .env — add your GEMINI_API_KEY to .env when ready!)" -ForegroundColor Gray
} else {
    Write-Host "[OK] Existing .env file detected; preserving current configuration." -ForegroundColor Green
}

# 5. Build and launch stack via Docker Compose
Write-Host "[*] Building and starting CYVANTA SECURITY services via Docker Compose..." -ForegroundColor Cyan
docker compose up --build -d

Write-Host "======================================================================" -ForegroundColor Green
Write-Host " CYVANTA SECURITY Platform is running on localhost!" -ForegroundColor Green
Write-Host " - Website, 6-Tab SOC Platform & Admin Portal : http://localhost:5173" -ForegroundColor White
Write-Host " - FastAPI Backend & Swagger API Docs         : http://127.0.0.1:8000/api/docs" -ForegroundColor White
Write-Host " - Health Check Endpoint                      : http://127.0.0.1:8000/api/v1/health" -ForegroundColor White
Write-Host "======================================================================" -ForegroundColor Green
