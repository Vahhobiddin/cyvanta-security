# CYVANTA SECURITY — Windows 11 PowerShell, Nmap, Wireshark/Npcap, TShark, Wazuh & Gemini Setup Guide

This guide provides step-by-step instructions to deploy and run the **CYVANTA SECURITY AI-Powered Assessment & Monitoring Platform** on **Windows 11**, configure **Nmap**, **Wireshark / Npcap / TShark**, **Wazuh Manager & Indexer**, and **Google Gemini API**.

---

## 1. Windows 11 Prerequisites & Tool Installation

Open **Windows PowerShell (Run as Administrator)** and install the required components:

```powershell
# 1. Docker Desktop for Windows 11 (WSL2 backend)
winget install -e --id Docker.DockerDesktop

# 2. Python 3.11+ (for running the local TShark passive sensor on the Windows 11 host)
winget install -e --id Python.Python.3.11

# 3. Nmap for Windows 11 (includes Nmap CLI and Npcap)
winget install -e --id Insecure.Nmap

# 4. Wireshark for Windows 11 (includes TShark CLI at C:\Program Files\Wireshark\tshark.exe and Npcap)
winget install -e --id WiresharkFoundation.Wireshark
```

### Important Nmap & Npcap Notes on Windows 11
- **Nmap Binary Location**: On Windows 11, Nmap installs to `C:\Program Files (x86)\Nmap\nmap.exe` (or `C:\Program Files\Nmap\nmap.exe`). Note that when running CYVANTA via Docker Compose, `nmap` is also pre-installed inside the `cyvanta_backend` Linux container (`/usr/bin/nmap`).
- **Npcap Driver Options**: During Wireshark/Nmap installation, ensure **"Install Npcap"** and **"Support loopback traffic (`NPF_Loopback`)"** are checked.

---

## 2. Automated PowerShell Setup & Secret Generation

From the project root directory in PowerShell:

```powershell
# Allow local script execution for the current PowerShell session
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# Run the automated Windows 11 setup script
.\scripts\setup-windows11.ps1
```

What `.\scripts\setup-windows11.ps1` does:
1. Verifies Docker Desktop, Nmap, and TShark on Windows 11.
2. Generates a `.env` file populated with cryptographically random secrets (`POSTGRES_PASSWORD`, `JWT_SECRET_KEY`, `SENSOR_REGISTRATION_TOKEN`, and `ADMIN_INITIAL_PASSWORD`).
3. Builds and starts `cyvanta_postgres`, `cyvanta_backend`, and `cyvanta_frontend` bound strictly to `127.0.0.1`.
4. Initializes all 14 PostgreSQL tables idempotently via SQLAlchemy ORM.

Access the running platform at:
- **Main Website, 6-Tab SOC Platform & Admin Portal:** `http://localhost:5173`
- **FastAPI Swagger API Docs:** `http://127.0.0.1:8000/api/docs`

---

## 3. Enabling & Using Nmap Network Assessment

By default, live Nmap scanning is **disabled** (`NMAP_ENABLED=false`) as a safety control.

1. To enable live Nmap scanning on authorized lab ranges, open `.env` and set:
   ```env
   NMAP_ENABLED=true
   NMAP_ALLOWED_CIDRS=127.0.0.1/32,10.20.0.0/16,192.168.0.0/16,172.16.0.0/12
   ```
2. Restart the backend container:
   ```powershell
   docker compose up -d backend
   ```
3. In the CYVANTA UI (`http://localhost:5173` -> **SOC Monitor** -> **B. Network Assessment (Nmap)**):
   - Select an **Authorized Assessment Scope** (`SCOPE-LAB-DEFAULT` or create a new scope).
   - Choose a conservative scan profile:
     - **A. Basic Discovery** (`-sT -T3 --top-ports 20`)
     - **B. Service Inventory** (`-sT -sV --version-light -T3 --top-ports 100`)
     - **C. Security Exposure Review** (26 key admin, cleartext, and database ports)
   - Enter approved target IPs within your allowlist, check the **Mandatory Authorization Confirmation** box, and click **Start Authorized Network Scan**.
   - You can also check **Controlled Lab Demo Scan Mode** at any time to test the full XML parser and AI pipeline using the built-in controlled lab XML dataset without running a live network scan.

---

## 4. Configuring & Running the Local TShark Sensor on Windows 11

1. Enable sensor ingestion in `.env`:
   ```env
   SENSOR_ENABLED=true
   ```
   Restart the backend container:
   ```powershell
   docker compose up -d backend
   ```
2. List your Windows 11 Npcap network interfaces:
   ```powershell
   .\scripts\run-sensor-windows11.ps1 -ListInterfaces
   ```
3. Start continuous passive metadata collection on an authorized interface (e.g. interface `"1"`):
   ```powershell
   .\scripts\run-sensor-windows11.ps1 -Interface "1" -BatchSize 25 -IntervalSeconds 5
   ```
   The sensor extracts **only** privacy-conscious metadata (timestamp, protocol, src/dst IP, src/dst port, packet/byte counts, flow duration in ms, and DNS query/response code metadata) and streams it to PostgreSQL. Press `Ctrl+C` for graceful shutdown.

---

## 5. Configuring Wazuh Manager & Wazuh Indexer

When Wazuh is not configured or unreachable, CYVANTA explicitly displays:
> **`WAZUH NOT CONNECTED`**

To connect a live Wazuh 4.x deployment:
1. Deploy Wazuh single-node via Docker (or point to your existing Wazuh server) and set separate Manager and Indexer credentials in `.env`:
   ```env
   WAZUH_MANAGER_API_URL=https://host.docker.internal:55000
   WAZUH_MANAGER_USERNAME=wazuh-wui
   WAZUH_MANAGER_PASSWORD=MyS3cr37P450r.*-

   WAZUH_INDEXER_API_URL=https://host.docker.internal:9200
   WAZUH_INDEXER_USERNAME=admin
   WAZUH_INDEXER_PASSWORD=SecretPassword
   WAZUH_INDEXER_INDEX_PATTERN=wazuh-alerts*
   ```
2. Restart `cyvanta_backend` (`docker compose up -d backend`) and click **Test Wazuh Connection** in Tab D (**Endpoint Security**).

---

## 6. Configuring Google Gemini API (`GEMINI_API_KEY`)

1. Generate a Google Gemini API key in Google AI Studio.
2. Open your backend `.env` file (never place the key in frontend code or commit it to Git) and set:
   ```env
   GEMINI_ENABLED=true
   GEMINI_API_KEY=your_actual_gemini_api_key_here
   GEMINI_MODEL=gemini-2.5-flash
   GEMINI_REQUIRE_DATA_APPROVAL=true
   ```
3. Restart `cyvanta_backend`:
   ```powershell
   docker compose up -d backend
   ```
4. Open **SOC Monitor** -> **E. AI Security Analyst (Gemini)**:
   - Click **Step 1: Prepare Sanitized Evidence Bundle** to normalize and sanitize Nmap, TShark, and Wazuh findings.
   - Review the sanitized JSON payload, check **Approve Sanitized Data for AI Analysis**, and click **Step 2: Approve & Run Gemini Analysis**.
   - View structured findings and ask follow-up questions in the **Analyst Q&A** panel, then export a full 11-section PDF report in **Tab F (Reports & PDF Export)**.
