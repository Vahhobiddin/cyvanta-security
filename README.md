# CYVANTA SECURITY — AI-Powered Cybersecurity Assessment & SOC Platform

**Tagline:** Securing Your Digital Future.  
**Positioning:** Advanced Cybersecurity. Built for Central Asia.

This repository contains the complete full-stack **CYVANTA SECURITY** platform, combining the **CYVANTA corporate website & inquiry portal** with a functional **AI-Powered Cybersecurity Assessment and SOC Monitoring Platform** built on **React + TypeScript + Tailwind CSS**, **Python FastAPI**, **PostgreSQL (`SQLAlchemy ORM`)**, **Nmap**, **Wireshark / TShark**, **Wazuh Manager & Indexer**, **Google Gemini API (`google-genai` SDK)**, and **ReportLab PDF Report Generation**.

---

## 1. Core Platform Architecture

```text
CYVANTA WEB INTERFACE (React + TypeScript + Tailwind CSS)
  │  ├─ Corporate Website & Database-Backed Contact Inquiry Form
  │  ├─ Protected RBAC Admin Portal
  │  └─ 6-Module SOC & AI Assessment Workspace (Overview, Nmap, TShark, Wazuh, Gemini AI, Reports)
  ▼
FASTAPI BACKEND (JWT Auth, RBAC, Rate Limiting, Input Validation, WebSocket /ws/soc)
  │
  ▼
SECURITY ASSESSMENT ORCHESTRATOR (backend/app/orchestrator.py)
  ├──► Nmap Integration (backend/app/integrations/nmap_scanner.py)
  │      • Authorized network asset discovery, service inventory & exposure flags
  │      • Strict CIDR allowlist, ownership confirmation & conservative profiles (A, B, C)
  ├──► TShark Integration (sensor/cyvanta_tshark_sensor.py + backend/app/integrations/tshark_sensor.py)
  │      • Local passive sensor extracting header/flow/DNS metadata only (zero payloads/PCAPs)
  └──► Wazuh Integration (backend/app/integrations/wazuh.py)
         • Wazuh Manager API (/agents) + Wazuh Indexer API (wazuh-alerts*/_search)
         • Explicitly displays "WAZUH NOT CONNECTED" when unconfigured or unreachable
  │
  ▼
NORMALIZED & SANITIZED SECURITY DATA (Untrusted input sanitization + Analyst Data Approval Gate)
  │
  ▼
GOOGLE GEMINI AI ANALYSIS ENGINE (backend/app/integrations/gemini_analyst.py)
  │  • Official Google Gen AI SDK (`google-genai`), backend-only GEMINI_API_KEY
  │  • Distinguishes OBSERVED_FACT vs HYPOTHESIS; cites real scan evidence; supports follow-up Q&A
  ▼
RISK SCORING, FINDINGS & 11-SECTION CYVANTA SECURITY REPORT (backend/app/integrations/report_generator.py)
  │  • Print-ready PDF Exporter (ReportLab charts, tables, posture score) & Longitudinal Comparison
  ▼
POSTGRESQL DATABASE (14 SQLAlchemy ORM Models in backend/app/models.py & backend/app/database.py)
```

---

## 2. Project Directory Structure

```text
cyvanta-security-fullstack/
├── .env.example                          # Placeholder environment variables (Zero real secrets)
├── docker-compose.yml                    # PostgreSQL 16 + FastAPI + React/Nginx bound to 127.0.0.1
├── README.md                             # Complete platform architecture & setup guide
├── WINDOWS11_SETUP.md                    # Step-by-step Windows 11 PowerShell, Nmap, TShark, Wazuh & Gemini guide
├── WAZUH_INTEGRATION.md                  # Wazuh Manager API & Wazuh Indexer (_search) guide
├── TEST_REPORT.md                        # Executed component verification & honest test report
├── scripts/
│   ├── setup-windows11.ps1               # Windows 11 PowerShell secret generator & Docker Compose launcher
│   └── run-sensor-windows11.ps1          # Windows 11 Npcap interface enumerator & TShark sensor launcher
├── backend/
│   ├── Dockerfile                        # Non-root Python 3.11 container with Nmap pre-installed
│   ├── requirements.txt                  # FastAPI, Uvicorn, SQLAlchemy 2.0, Psycopg2, google-genai, reportlab, defusedxml
│   ├── init_db.py                        # Idempotent 14-table PostgreSQL initializer & bootstrap admin creator
│   ├── migrations/
│   │   └── 001_initial_schema.sql        # Canonical PostgreSQL DDL for all 14 tables & indexes
│   └── app/
│       ├── main.py                       # FastAPI REST API + BackgroundTasks + Protected /ws/soc WebSocket
│       ├── config.py                     # Modular tool settings, allowlists & production secret validation
│       ├── models.py                     # 14 SQLAlchemy ORM models
│       ├── database.py                   # Unified SQLAlchemy ORM repository across all 14 entities
│       ├── security.py                   # PBKDF2-HMAC-SHA256, HS256 JWT, RBAC & sliding-window rate limiter
│       ├── orchestrator.py               # Security Assessment Orchestrator
│       └── integrations/
│           ├── nmap_scanner.py           # Authorized Nmap service module (Profiles A/B/C & XML parser)
│           ├── tshark_sensor.py          # Passive TShark metadata manager & labeled Demo Mode
│           ├── wazuh.py                  # Two-tier Wazuh Manager + Indexer client ("WAZUH NOT CONNECTED")
│           ├── gemini_analyst.py         # Google Gemini AI analysis service & Follow-Up Q&A
│           ├── report_generator.py       # 11-section report builder, PDF exporter & report comparator
│           └── email_notifier.py         # Optional SMTP notifier distinguishing DB persistence vs email delivery
├── frontend/
│   ├── Dockerfile                        # Multi-stage Node 20 build + Nginx reverse proxy (/api & /ws)
│   ├── nginx.conf                        # Reverse proxy for REST API and WebSockets
│   ├── package.json                      # React 18, TypeScript, Tailwind CSS, Lucide React, Vite
│   └── src/
│       ├── App.tsx                       # Main application preserving CYVANTA website + Admin Portal + SOC Platform
│       └── components/
│           └── SOCPlatformView.tsx       # 6-Module SOC Interface (Overview, Nmap, TShark, Wazuh, Gemini, Reports)
└── sensor/
    └── cyvanta_tshark_sensor.py          # Continuous local TShark passive metadata sensor (Windows 11 & Linux)
```

---

## 3. Quick Start (Windows 11 & Linux)

### Option A — Windows 11 PowerShell (Automated)
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\setup-windows11.ps1
```
See [`WINDOWS11_SETUP.md`](./WINDOWS11_SETUP.md) for detailed Windows 11 instructions for installing **Nmap**, **Wireshark + Npcap**, running the **TShark sensor**, connecting **Wazuh**, and setting **`GEMINI_API_KEY`**.

### Option B — Linux / macOS (Docker Compose)
```bash
cp .env.example .env
# Edit .env and replace placeholder passwords/keys with strong values
docker compose up --build -d
```

Once running:
- **Corporate Website, 6-Tab SOC Platform & Admin Portal:** `http://localhost:5173`
- **FastAPI OpenAPI Documentation:** `http://127.0.0.1:8000/api/docs`
- **System Health Endpoint:** `http://127.0.0.1:8000/api/v1/health`

---

## 4. What You Need to Configure for External Tools & Credentials

In strict accordance with ethical and transparent engineering practices, all active scanning and external integrations are disabled or explicitly report disconnected status until you configure them:

1. **Nmap Live Scanning (`NMAP_ENABLED`)**:
   - Disabled by default (`NMAP_ENABLED=false`).
   - Install Nmap (`winget install -e --id Insecure.Nmap` on Windows 11; pre-installed in the Docker backend container), verify `NMAP_ALLOWED_CIDRS` in `.env`, and set `NMAP_ENABLED=true`.
   - You can also use **Controlled Lab Demo Scan Mode** in the UI to test Nmap XML parsing and AI analysis without enabling live network scanning.
2. **TShark Passive Network Sensor (`SENSOR_ENABLED`)**:
   - Disabled by default (`SENSOR_ENABLED=false`).
   - Install Wireshark + Npcap (`winget install -e --id WiresharkFoundation.Wireshark`), set `SENSOR_ENABLED=true` and `SENSOR_REGISTRATION_TOKEN` in `.env`, and run `.\scripts\run-sensor-windows11.ps1 -Interface "1"`.
3. **Wazuh Manager & Wazuh Indexer (`WAZUH_MANAGER_API_URL`, `WAZUH_INDEXER_API_URL`)**:
   - Displays **`WAZUH NOT CONNECTED`** until you provide valid credentials for your Wazuh Manager API (port `55000`) and Wazuh Indexer API (port `9200`) in `.env`.
4. **Google Gemini API (`GEMINI_API_KEY`)**:
   - Obtain a Gemini API key from Google AI Studio and set `GEMINI_API_KEY=<your_key>` in `.env` (backend-only).
   - When `GEMINI_API_KEY` is not set, the backend reports `API_KEY_NOT_CONFIGURED` and allows optional offline deterministic evidence evaluation clearly labeled as non-LLM.
