"""
CYVANTA SECURITY — FastAPI Main Application
Provides:
  - Functional Contact Inquiry API with validation, PostgreSQL persistence, explicit DB vs Email status, and rate limiting
  - Protected Admin Authentication & RBAC Dashboard API
  - Security Assessment Orchestrator:
      A. Security Overview (/api/v1/soc/overview)
      B. Network Assessment & Nmap Background Scanner (/api/v1/assessments/*)
      C. Network Monitoring & Local TShark Sensor (/api/v1/monitoring/*)
      D. Endpoint Security & Two-Tier Wazuh Manager + Indexer (/api/v1/endpoint/wazuh)
      E. AI Security Analyst powered by Google Gemini (/api/v1/ai/*)
      F. Security Reports, 11-Section PDF Exporter & Longitudinal Comparison (/api/v1/reports/*)
  - Authenticated Live WebSocket stream (/ws/soc)
"""
import asyncio
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, validator

from .config import settings
from .database import db_repo
from .integrations.email_notifier import send_inquiry_notification_email
from .integrations.gemini_analyst import get_gemini_integration_status
from .integrations.nmap_scanner import get_nmap_integration_status
from .integrations.tshark_sensor import (
    get_sensor_integration_status,
    seed_demo_network_telemetry,
)
from .integrations.wazuh import wazuh_client
from .orchestrator import orchestrator
from .security import (
    create_access_token,
    decode_access_token,
    hash_client_ip,
    hash_password,
    rate_limiter,
    require_role,
    verify_password,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z"


app = FastAPI(
    title="CYVANTA SECURITY AI Assessment & SOC Platform API",
    description=(
        "Full-stack AI-powered cybersecurity assessment and monitoring platform for CYVANTA SECURITY "
        "(Uzbekistan & Central Asia). Combines authorized Nmap discovery, passive TShark network telemetry, "
        "Wazuh Manager & Indexer endpoint monitoring, Google Gemini AI analysis, and 11-section PDF reporting."
    ),
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Sensor-Token"],
)


# ---------------------------------------------------------------------------
# Pydantic Schemas with Strict Server-Side Validation
# ---------------------------------------------------------------------------
EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

ALLOWED_SERVICES = {
    "Security Assessment",
    "Security Monitoring",
    "Security Awareness",
    "Detection Engineering",
    "Incident Response Consulting",
    "General Cybersecurity Inquiry",
}

ALLOWED_INQUIRY_STATUSES = {"NEW", "IN_REVIEW", "RESOLVED", "ARCHIVED"}


class ContactInquiryCreate(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    company_name: str = Field(..., min_length=2, max_length=160)
    business_email: str = Field(..., min_length=5, max_length=160)
    service_of_interest: str = Field(..., min_length=3, max_length=120)
    message: str = Field(..., min_length=15, max_length=4000)

    @validator("full_name", "company_name")
    def clean_text_fields(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Field must contain at least 2 non-whitespace characters.")
        if "<script" in cleaned.lower() or "javascript:" in cleaned.lower():
            raise ValueError("Invalid characters detected.")
        return cleaned

    @validator("business_email")
    def validate_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not EMAIL_REGEX.match(cleaned):
            raise ValueError("Please provide a valid business email address.")
        return cleaned

    @validator("service_of_interest")
    def validate_service(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned not in ALLOWED_SERVICES:
            raise ValueError(
                f"Service must be one of: {', '.join(sorted(ALLOWED_SERVICES))}"
            )
        return cleaned

    @validator("message")
    def validate_message(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 15:
            raise ValueError(
                "Please provide at least 15 characters describing your security requirements."
            )
        return cleaned


class InquiryStatusUpdate(BaseModel):
    status: str = Field(..., description="NEW | IN_REVIEW | RESOLVED | ARCHIVED")
    admin_notes: Optional[str] = Field(None, max_length=2000)

    @validator("status")
    def check_status(cls, v: str) -> str:
        up = v.strip().upper()
        if up not in ALLOWED_INQUIRY_STATUSES:
            raise ValueError(
                f"Status must be one of {sorted(ALLOWED_INQUIRY_STATUSES)}"
            )
        return up


class AdminLoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=6, max_length=128)


class SensorTelemetryRecord(BaseModel):
    protocol: str = Field(..., max_length=32)
    src_ip: str = Field(..., max_length=64)
    dst_ip: str = Field(..., max_length=64)
    src_port: Optional[int] = Field(None, ge=0, le=65535)
    dst_port: Optional[int] = Field(None, ge=0, le=65535)
    packet_count: int = Field(1, ge=1, le=1_000_000)
    byte_count: int = Field(64, ge=1, le=1_000_000_000)
    flow_duration_ms: int = Field(0, ge=0, le=3_600_000)
    dns_query: Optional[str] = Field(None, max_length=255)
    dns_rcode: Optional[str] = Field(None, max_length=64)
    connection_status: Optional[str] = Field("OBSERVED", max_length=32)
    captured_at: Optional[str] = None


class SensorIngestPayload(BaseModel):
    sensor_id: str = Field(..., min_length=3, max_length=64)
    interface_name: str = Field("eth0", max_length=64)
    network_scope: str = Field("Authorized Local Lab Subnet", max_length=160)
    events: List[SensorTelemetryRecord] = Field(..., max_items=500)


class SensorHeartbeatPayload(BaseModel):
    sensor_id: str = Field(..., min_length=3, max_length=64)
    interface_name: str = Field("eth0", max_length=64)
    network_scope: str = Field("Authorized Local Lab Subnet", max_length=160)
    status: str = Field("CONNECTED", max_length=32)
    collection_interval_seconds: int = Field(5, ge=1, le=3600)


class AssessmentScopeCreateRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=160)
    description: Optional[str] = Field("", max_length=1000)
    target_cidr_allowlist: List[str] = Field(..., min_items=1, max_items=20)
    authorized_targets: List[str] = Field(..., min_items=1, max_items=64)
    environment_type: str = Field("AUTHORIZED_LAB", max_length=64)
    ownership_confirmed: bool = Field(
        ...,
        description="Must be true to confirm ownership or explicit written authorization.",
    )
    authorization_statement: str = Field(..., min_length=10, max_length=1000)


class ScanJobCreateRequest(BaseModel):
    scope_id: str = Field("SCOPE-LAB-DEFAULT", min_length=3, max_length=64)
    profile: str = Field(
        ...,
        description="BASIC_DISCOVERY | SERVICE_INVENTORY | SECURITY_EXPOSURE_REVIEW",
    )
    targets: List[str] = Field(..., min_items=1, max_items=64)
    ownership_confirmed: bool = Field(
        ...,
        description="User must confirm ownership or explicit authorization before scanning.",
    )
    authorization_reference: str = Field(
        "Authorized Local Lab Assessment", min_length=5, max_length=256
    )
    use_demo_dataset: bool = Field(
        False,
        description="If true, parses the controlled lab sample Nmap XML dataset (clearly labeled DEMO).",
    )


class AIAnalysisPrepareRequest(BaseModel):
    title: str = Field(
        "Comprehensive Cybersecurity Posture & Telemetry Analysis",
        min_length=3,
        max_length=200,
    )
    scan_id: Optional[str] = Field(None, max_length=64)
    include_nmap: bool = True
    include_tshark: bool = True
    include_wazuh: bool = True
    include_demo_data: bool = True


class AIAnalysisApproveRequest(BaseModel):
    data_approved: bool = Field(
        ...,
        description="Analyst confirmation that the sanitized evidence bundle has been reviewed and approved for AI submission.",
    )
    allow_offline_fallback: bool = Field(
        True,
        description="If true and GEMINI_API_KEY is unconfigured, runs deterministic evidence-based analysis clearly labeled as non-LLM.",
    )


class AIFollowupQuestionRequest(BaseModel):
    question: str = Field(..., min_length=4, max_length=500)


class SecurityReportCreateRequest(BaseModel):
    title: str = Field(
        "CYVANTA Comprehensive Security Posture & Risk Assessment Report",
        min_length=4,
        max_length=240,
    )
    scan_id: Optional[str] = Field(None, max_length=64)
    analysis_id: Optional[str] = Field(None, max_length=64)
    include_demo: bool = True


# ---------------------------------------------------------------------------
# Clearly Labeled Sample / Demo Alerts (Seeded ONLY when DEMO_MODE_ENABLED=true or via Demo Seed endpoint)
# ---------------------------------------------------------------------------
DEMO_SECURITY_ALERTS: List[Dict[str, Any]] = [
    {
        "alert_id": "DEMO-WAZUH-1001",
        "source": "DEMO",
        "rule_id": "100201",
        "severity": "CRITICAL",
        "severity_level": 14,
        "agent_id": "001",
        "agent_name": "DEMO-uz-fin-dc01",
        "agent_ip": "10.20.1.10",
        "mitre_technique": "T1059.001 PowerShell",
        "description": "[DEMO SAMPLE] Suspicious encoded PowerShell execution detected via Sysmon Event ID 1 (-EncodedCommand).",
        "is_demo": True,
        "offset_minutes": 4,
    },
    {
        "alert_id": "DEMO-WAZUH-1002",
        "source": "DEMO",
        "rule_id": "5712",
        "severity": "HIGH",
        "severity_level": 10,
        "agent_id": "002",
        "agent_name": "DEMO-uz-app-gw02",
        "agent_ip": "10.20.2.18",
        "mitre_technique": "T1110.001 Password Guessing",
        "description": "[DEMO SAMPLE] Multiple failed SSH authentication attempts followed by lockout from external IP.",
        "is_demo": True,
        "offset_minutes": 14,
    },
    {
        "alert_id": "DEMO-WAZUH-1003",
        "source": "DEMO",
        "rule_id": "554",
        "severity": "HIGH",
        "severity_level": 11,
        "agent_id": "003",
        "agent_name": "DEMO-uz-core-db01",
        "agent_ip": "10.20.1.25",
        "mitre_technique": "T1543.002 Systemd Service",
        "description": "[DEMO SAMPLE] File integrity monitoring alert: unauthorized modification in /etc/systemd/system/.",
        "is_demo": True,
        "offset_minutes": 29,
    },
]


def initialize_platform_database() -> None:
    """
    Idempotently initializes all 14 PostgreSQL tables via SQLAlchemy ORM,
    ensures the default organization, assessment scope, and passive sensor exist,
    and bootstraps the initial administrator account.
    """
    security_warnings = settings.validate_security_policy()

    db_repo.init_schema()
    org = db_repo.ensure_default_organization()
    db_repo.ensure_default_assessment_scope(organization_id=org["id"])
    db_repo.ensure_default_sensor_record()

    if settings.admin_initial_username and settings.admin_initial_password:
        existing_admin = db_repo.get_admin_by_username(settings.admin_initial_username)
        if not existing_admin:
            pwd_hash = hash_password(settings.admin_initial_password)
            db_repo.create_admin_user(
                username=settings.admin_initial_username,
                email=settings.admin_initial_email,
                password_hash=pwd_hash,
                role=settings.admin_initial_role,
                organization_id=org["id"],
            )
            db_repo.log_activity(
                actor="SYSTEM_BOOTSTRAP",
                action="INITIALIZE_ADMIN_ACCOUNT",
                category="AUTH",
                target=settings.admin_initial_username,
                status="SUCCESS",
                details="Initialized RBAC administrator account from environment configuration.",
                organization_id=org["id"],
            )
    else:
        db_repo.log_activity(
            actor="SYSTEM_BOOTSTRAP",
            action="ADMIN_BOOTSTRAP_SKIPPED",
            category="AUTH",
            target="admin_users",
            status="WARNING",
            details="ADMIN_INITIAL_PASSWORD not set in environment; skipped initial admin bootstrap.",
            organization_id=org["id"],
        )

    if security_warnings:
        for w in security_warnings:
            db_repo.log_activity(
                actor="SECURITY_POLICY_CHECK",
                action="DEV_SECRET_WARNING",
                category="SECURITY",
                target="env_config",
                status="WARNING",
                details=w,
                organization_id=org["id"],
            )

    if settings.demo_mode_enabled and settings.app_env != "production":
        now = datetime.now(timezone.utc)
        for item in DEMO_SECURITY_ALERTS:
            ts = (
                (now - timedelta(minutes=item["offset_minutes"]))
                .replace(tzinfo=None)
                .isoformat()
                + "Z"
            )
            db_repo.upsert_security_alert(
                {
                    **item,
                    "event_timestamp": ts,
                }
            )


@app.on_event("startup")
async def on_startup():
    initialize_platform_database()


# ---------------------------------------------------------------------------
# WebSocket Connection Manager for Authenticated Live SOC Updates
# ---------------------------------------------------------------------------
class SOCWebSocketManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, payload: Dict[str, Any]):
        stale: List[WebSocket] = []
        for ws in self.active_connections:
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)


ws_manager = SOCWebSocketManager()


def _authenticate_websocket_admin(websocket: WebSocket) -> Optional[Dict[str, Any]]:
    token = (websocket.query_params.get("token") or "").strip()
    if not token:
        auth_header = (websocket.headers.get("authorization") or "").strip()
        if auth_header.lower().startswith("bearer "):
            token = auth_header.split(" ", 1)[1].strip()
    if not token:
        return None

    try:
        payload = decode_access_token(token)
        username = payload.get("sub")
        if not username:
            return None
        admin = db_repo.get_admin_by_username(username)
        if not admin or not admin.get("is_active"):
            return None
        if admin.get("role") not in ("superadmin", "analyst", "auditor"):
            return None
        return admin
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 1. Public Health & System Status Endpoint (No sensitive internal IPs/URLs exposed)
# ---------------------------------------------------------------------------
@app.get("/api/v1/health", tags=["System Health"])
async def get_system_health():
    db_health = db_repo.check_health()
    wazuh_status = wazuh_client.get_status_summary()
    sensor_status = get_sensor_integration_status()
    nmap_status = get_nmap_integration_status()
    gemini_status = get_gemini_integration_status()
    live_source_connected = bool(
        wazuh_status["connected"] or sensor_status["connected"]
    )

    return {
        "status": "HEALTHY" if db_health["connected"] else "DEGRADED",
        "timestamp": _utc_now_iso(),
        "version": "2.0.0",
        "app_env": settings.app_env,
        "database": {
            "connected": db_health["connected"],
            "engine": db_health["engine"],
            "status": db_health["status"],
        },
        "nmap": {
            "enabled": nmap_status["enabled"],
            "binary_installed": nmap_status["binary_installed"],
            "ready": nmap_status["ready"],
            "status": nmap_status["status"],
        },
        "wazuh": {
            "configured": wazuh_status["configured"],
            "connected": wazuh_status["connected"],
            "manager_connected": wazuh_status["manager_connected"],
            "indexer_connected": wazuh_status["indexer_connected"],
            "status": wazuh_status["status"],
            "display_status": wazuh_status["display_status"],
        },
        "sensor": {
            "connected": sensor_status["connected"],
            "status": sensor_status["status"],
            "online_status": sensor_status["online_status"],
            "status_label": sensor_status["status_label"],
            "last_heartbeat_at": sensor_status["last_heartbeat_at"],
            "last_event_at": sensor_status["last_event_at"],
        },
        "gemini": {
            "enabled": gemini_status["enabled"],
            "configured": gemini_status["configured"],
            "model": gemini_status["model"],
            "status": gemini_status["status"],
        },
        "live_security_source_connected": live_source_connected,
    }


# ---------------------------------------------------------------------------
# 2. Functional Contact Inquiry Endpoint (Distinguishes DB Persistence vs Email Delivery)
# ---------------------------------------------------------------------------
@app.post(
    "/api/v1/inquiries",
    status_code=status.HTTP_201_CREATED,
    tags=["Contact Inquiries"],
)
async def submit_contact_inquiry(payload: ContactInquiryCreate, request: Request):
    ip_hash = hash_client_ip(request)
    rate_limiter.check(
        key=f"inquiry:{ip_hash}",
        max_requests=settings.contact_rate_limit_max,
        window_seconds=settings.contact_rate_limit_window,
    )

    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    rand_part = secrets.token_hex(2).upper()
    inquiry_id = f"CYV-{date_part}-{rand_part}"

    saved = db_repo.create_inquiry(
        inquiry_id=inquiry_id,
        full_name=payload.full_name,
        company_name=payload.company_name,
        business_email=payload.business_email,
        service_of_interest=payload.service_of_interest,
        message=payload.message,
        client_ip_hash=ip_hash,
    )

    email_result = send_inquiry_notification_email(saved)

    db_repo.log_activity(
        actor=payload.business_email,
        action="CREATE_CONTACT_INQUIRY",
        category="INQUIRY",
        target=inquiry_id,
        status="SUCCESS",
        details=(
            f"Inquiry stored in PostgreSQL for '{payload.service_of_interest}' by {payload.company_name}. "
            f"Email notification status: {email_result['status']} (sent={email_result['sent']})."
        ),
        ip_hash=ip_hash,
    )

    await ws_manager.broadcast(
        {
            "event": "NEW_INQUIRY",
            "inquiry_id": inquiry_id,
            "service_of_interest": payload.service_of_interest,
            "stored_in_database": True,
            "email_sent": email_result["sent"],
            "timestamp": saved["created_at"],
        }
    )

    if email_result["sent"]:
        user_msg = (
            f"Your inquiry ({saved['inquiry_id']}) has been stored in the CYVANTA SECURITY PostgreSQL database, "
            "and an email notification was delivered to our security team."
        )
    elif email_result["configured"]:
        user_msg = (
            f"Your inquiry ({saved['inquiry_id']}) has been stored in the CYVANTA SECURITY PostgreSQL database. "
            "However, outbound email notification delivery failed; our team will review your inquiry directly from the database."
        )
    else:
        user_msg = (
            f"Your inquiry ({saved['inquiry_id']}) has been stored in the CYVANTA SECURITY PostgreSQL database. "
            "No outbound email notification was sent (email provider not configured); our team will review your submission in the Admin Portal."
        )

    return {
        "confirmed": True,
        "stored_in_database": True,
        "database_status": "STORED",
        "email_sent": email_result["sent"],
        "email_status": email_result["status"],
        "email_notification": email_result,
        "inquiry_id": saved["inquiry_id"],
        "status": saved["status"],
        "created_at": saved["created_at"],
        "message": user_msg,
        "inquiry": {
            "inquiry_id": saved["inquiry_id"],
            "full_name": saved["full_name"],
            "company_name": saved["company_name"],
            "business_email": saved["business_email"],
            "service_of_interest": saved["service_of_interest"],
            "status": saved["status"],
            "created_at": saved["created_at"],
        },
    }


# ---------------------------------------------------------------------------
# 3. Admin Authentication & Protected Admin Dashboard Endpoints
# ---------------------------------------------------------------------------
@app.post("/api/v1/auth/login", tags=["Admin Authentication"])
async def admin_login(payload: AdminLoginRequest, request: Request):
    ip_hash = hash_client_ip(request)
    rate_limiter.check(key=f"login:{ip_hash}", max_requests=10, window_seconds=300)

    admin = db_repo.get_admin_by_username(payload.username.strip())
    if not admin or not verify_password(payload.password, admin["password_hash"]):
        db_repo.log_activity(
            actor=payload.username.strip(),
            action="ADMIN_LOGIN_FAILED",
            category="AUTH",
            target="admin_dashboard",
            status="FAILURE",
            details="Invalid username or password provided.",
            ip_hash=ip_hash,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrator username or password.",
        )

    if not admin.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator account is disabled.",
        )

    db_repo.update_admin_last_login(admin["username"])
    org_id = int(admin.get("organization_id", 1))
    token = create_access_token(
        subject=admin["username"], role=admin["role"], organization_id=org_id
    )

    db_repo.log_activity(
        actor=admin["username"],
        action="ADMIN_LOGIN_SUCCESS",
        category="AUTH",
        target="admin_dashboard",
        status="SUCCESS",
        details=f"Authenticated with role '{admin['role']}' (org_id={org_id}).",
        ip_hash=ip_hash,
        organization_id=org_id,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": settings.jwt_expire_minutes,
        "admin": {
            "username": admin["username"],
            "email": admin["email"],
            "role": admin["role"],
            "organization_id": org_id,
        },
    }


@app.get("/api/v1/admin/overview", tags=["Protected Admin Dashboard"])
async def get_admin_dashboard_overview(
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    inquiries = db_repo.list_inquiries(limit=500)
    total_inquiries = len(inquiries)
    new_inquiries = sum(1 for i in inquiries if i.get("status") == "NEW")
    in_review_inquiries = sum(1 for i in inquiries if i.get("status") == "IN_REVIEW")
    resolved_inquiries = sum(1 for i in inquiries if i.get("status") == "RESOLVED")

    service_stats: Dict[str, int] = {}
    for inq in inquiries:
        svc = inq.get("service_of_interest", "Other")
        service_stats[svc] = service_stats.get(svc, 0) + 1

    wazuh_status = wazuh_client.get_status_summary()
    sensor_status = get_sensor_integration_status()
    nmap_status = get_nmap_integration_status()
    gemini_status = get_gemini_integration_status()
    db_health = db_repo.check_health()
    recent_logs = db_repo.list_activity_logs(
        limit=35, organization_id=current_admin["organization_id"]
    )

    return {
        "admin": current_admin,
        "metrics": {
            "total_inquiries": total_inquiries,
            "new_inquiries": new_inquiries,
            "in_review_inquiries": in_review_inquiries,
            "resolved_inquiries": resolved_inquiries,
            "service_breakdown": [
                {"service": k, "count": v}
                for k, v in sorted(
                    service_stats.items(), key=lambda item: item[1], reverse=True
                )
            ],
        },
        "monitoring_status": {
            "wazuh": wazuh_status,
            "sensor": sensor_status,
            "nmap": nmap_status,
            "gemini": gemini_status,
        },
        "system_health": {
            "database": db_health,
            "api_status": "HEALTHY",
            "websocket_clients": len(ws_manager.active_connections),
            "timestamp": _utc_now_iso(),
        },
        "recent_activity": recent_logs,
    }


@app.get("/api/v1/admin/inquiries", tags=["Protected Admin Dashboard"])
async def list_admin_inquiries(
    status_filter: Optional[str] = Query("ALL"),
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    items = db_repo.list_inquiries(status_filter=status_filter, limit=200)
    return {
        "count": len(items),
        "status_filter": status_filter or "ALL",
        "inquiries": items,
    }


@app.patch("/api/v1/admin/inquiries/{inquiry_id}", tags=["Protected Admin Dashboard"])
async def update_admin_inquiry(
    inquiry_id: str,
    payload: InquiryStatusUpdate,
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    updated = db_repo.update_inquiry_status(
        inquiry_id=inquiry_id,
        new_status=payload.status,
        admin_notes=payload.admin_notes,
    )
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Inquiry '{inquiry_id}' not found.",
        )

    db_repo.log_activity(
        actor=current_admin["username"],
        action="UPDATE_INQUIRY_STATUS",
        category="INQUIRY",
        target=inquiry_id,
        status="SUCCESS",
        details=f"Updated status to '{payload.status}'.",
        ip_hash=hash_client_ip(request),
        organization_id=current_admin["organization_id"],
    )

    return {"updated": True, "inquiry": updated}


@app.post("/api/v1/admin/wazuh/test", tags=["Protected Admin Dashboard"])
async def trigger_wazuh_connection_test(
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    status_summary = await wazuh_client.test_connection()
    target_desc = (
        f"manager={settings.wazuh_manager_api_url or 'UNSET'}, "
        f"indexer={settings.wazuh_indexer_api_url or 'UNSET'}"
    )
    db_repo.log_activity(
        actor=current_admin["username"],
        action="TEST_WAZUH_CONNECTION",
        category="MONITORING",
        target=target_desc[:160],
        status=status_summary["status"],
        details=status_summary["message"],
        ip_hash=hash_client_ip(request),
        organization_id=current_admin["organization_id"],
    )
    return status_summary


# ---------------------------------------------------------------------------
# 4. SOC Platform Page A: Security Overview (/api/v1/soc/overview)
# ---------------------------------------------------------------------------
@app.get("/api/v1/soc/overview", tags=["SOC A: Security Overview"])
async def get_soc_security_overview(
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    return orchestrator.get_security_overview_summary(
        organization_id=current_admin["organization_id"]
    )


# ---------------------------------------------------------------------------
# 5. SOC Platform Page B: Network Assessment (Nmap Scopes, Assets & Scans)
# ---------------------------------------------------------------------------
@app.get("/api/v1/assessments/scopes", tags=["SOC B: Network Assessment (Nmap)"])
async def list_assessment_scopes_endpoint(
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    org_id = current_admin["organization_id"]
    db_repo.ensure_default_assessment_scope(organization_id=org_id)
    scopes = db_repo.list_assessment_scopes(organization_id=org_id)
    return {
        "count": len(scopes),
        "nmap_status": get_nmap_integration_status(),
        "scopes": scopes,
    }


@app.post(
    "/api/v1/assessments/scopes",
    status_code=status.HTTP_201_CREATED,
    tags=["SOC B: Network Assessment (Nmap)"],
)
async def create_assessment_scope_endpoint(
    payload: AssessmentScopeCreateRequest,
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    if not payload.ownership_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must confirm system ownership or explicit written authorization before registering an assessment scope.",
        )

    try:
        validate_and_authorize_targets(
            raw_targets=payload.authorized_targets,
            ownership_confirmed=payload.ownership_confirmed,
            scope_cidrs=payload.target_cidr_allowlist,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    scope_id = f"SCOPE-{secrets.token_hex(3).upper()}"
    created = db_repo.create_assessment_scope(
        scope_id=scope_id,
        name=payload.name.strip(),
        description=(payload.description or "").strip(),
        target_cidr_allowlist=payload.target_cidr_allowlist,
        authorized_targets=payload.authorized_targets,
        environment_type=payload.environment_type.strip().upper(),
        ownership_confirmed=payload.ownership_confirmed,
        authorized_by=current_admin["username"],
        authorization_statement=payload.authorization_statement.strip(),
        organization_id=current_admin["organization_id"],
    )

    db_repo.log_activity(
        actor=current_admin["username"],
        action="CREATE_ASSESSMENT_SCOPE",
        category="ASSESSMENT",
        target=scope_id,
        status="SUCCESS",
        details=f"Created authorized scope '{created['name']}' for CIDRs {', '.join(created['target_cidr_allowlist'])}.",
        ip_hash=hash_client_ip(request),
        organization_id=current_admin["organization_id"],
    )
    return created


@app.get("/api/v1/assessments/assets", tags=["SOC B: Network Assessment (Nmap)"])
async def list_authorized_assets_endpoint(
    include_demo: bool = Query(True),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    assets = db_repo.list_authorized_assets(
        organization_id=current_admin["organization_id"],
        include_demo=include_demo,
        limit=limit,
        offset=offset,
    )
    return {
        "count": len(assets),
        "limit": limit,
        "offset": offset,
        "assets": assets,
    }


@app.get("/api/v1/assessments/scans", tags=["SOC B: Network Assessment (Nmap)"])
async def list_nmap_scans_endpoint(
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    scans = db_repo.list_scan_jobs(
        organization_id=current_admin["organization_id"],
        limit=limit,
        offset=offset,
    )
    return {
        "count": len(scans),
        "nmap_status": get_nmap_integration_status(),
        "scans": scans,
    }


@app.get(
    "/api/v1/assessments/scans/{scan_id}", tags=["SOC B: Network Assessment (Nmap)"]
)
async def get_nmap_scan_detail_endpoint(
    scan_id: str,
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    job = db_repo.get_scan_job(
        scan_id=scan_id, organization_id=current_admin["organization_id"]
    )
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan job '{scan_id}' not found.",
        )
    return job


@app.post(
    "/api/v1/assessments/scans",
    status_code=status.HTTP_202_ACCEPTED,
    tags=["SOC B: Network Assessment (Nmap)"],
)
async def create_authorized_nmap_scan_endpoint(
    payload: ScanJobCreateRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    """
    Validates target allowlist and explicit ownership confirmation, creates a
    QUEUED scan job in PostgreSQL, and dispatches execution to a background worker
    so long-running scans never block HTTP requests.
    """
    ip_hash = hash_client_ip(request)
    rate_limiter.check(
        key=f"nmap_scan:{current_admin['username']}",
        max_requests=settings.nmap_rate_limit_max,
        window_seconds=settings.nmap_rate_limit_window,
    )

    org_id = current_admin["organization_id"]
    try:
        job = orchestrator.enqueue_authorized_nmap_scan(
            scope_id=payload.scope_id,
            profile=payload.profile.strip().upper(),
            raw_targets=payload.targets,
            ownership_confirmed=payload.ownership_confirmed,
            authorization_reference=payload.authorization_reference.strip(),
            initiated_by=current_admin["username"],
            use_demo_dataset=payload.use_demo_dataset,
            organization_id=org_id,
        )
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    db_repo.log_activity(
        actor=current_admin["username"],
        action="ENQUEUE_NMAP_SCAN",
        category="ASSESSMENT",
        target=job["scan_id"],
        status="SUCCESS",
        details=(
            f"Queued Nmap scan ({job['profile']}) for targets {', '.join(job['targets'])} "
            f"(mode={job['execution_mode']}, ownership_confirmed=True)."
        ),
        ip_hash=ip_hash,
        organization_id=org_id,
    )

    background_tasks.add_task(
        orchestrator.run_background_nmap_scan_job,
        job["scan_id"],
        org_id,
        ws_manager.broadcast,
    )

    return job


# ---------------------------------------------------------------------------
# 6. SOC Platform Page C & D: Network Monitoring (TShark) & Endpoint Security (Wazuh)
# ---------------------------------------------------------------------------
@app.get("/api/v1/monitoring/dashboard", tags=["Security Monitoring & SOC"])
async def get_soc_dashboard_data(
    severity: Optional[str] = Query("ALL"),
    search: Optional[str] = Query(""),
    include_demo: bool = Query(True),
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    if wazuh_client.is_configured:
        live_alerts = await wazuh_client.fetch_live_alerts(limit=25)
        for alert in live_alerts:
            db_repo.upsert_security_alert(alert)

    wazuh_status = wazuh_client.get_status_summary()
    sensor_status = get_sensor_integration_status(include_demo_fallback=include_demo)
    live_connected = bool(wazuh_status["connected"] or sensor_status["connected"])

    use_demo_alerts = bool(
        (include_demo or settings.demo_mode_enabled)
        and settings.app_env != "production"
        and not wazuh_status["indexer_connected"]
    )

    alerts = db_repo.list_security_alerts(
        severity=severity,
        search=search,
        include_demo=use_demo_alerts,
        limit=50,
    )

    all_mode_alerts = db_repo.list_security_alerts(
        severity="ALL",
        search="",
        include_demo=use_demo_alerts,
        limit=200,
    )
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in all_mode_alerts:
        sev = a.get("severity", "LOW").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    has_demo_alerts = any(a.get("is_demo") for a in all_mode_alerts)
    if live_connected:
        banner_notice = (
            "LIVE TELEMETRY — Connected to authorized security monitoring source."
        )
    elif has_demo_alerts or sensor_status.get("data_mode") == "DEMO":
        banner_notice = (
            "WAZUH NOT CONNECTED | DEMO MODE — Showing clearly labeled [DEMO SAMPLE] telemetry for evaluation."
        )
    else:
        banner_notice = (
            "WAZUH NOT CONNECTED — No live Wazuh Indexer or passive network sensor connected."
        )

    return {
        "live_security_source_connected": live_connected,
        "alerts_are_demo": has_demo_alerts,
        "banner_notice": banner_notice,
        "wazuh": wazuh_status,
        "sensor": sensor_status,
        "severity_summary": severity_counts,
        "total_alerts": len(all_mode_alerts),
        "filtered_count": len(alerts),
        "alerts": alerts,
        "network_protocol_stats": sensor_status.get("protocol_stats", []),
        "recent_network_telemetry": sensor_status.get("recent_telemetry", []),
        "timestamp": _utc_now_iso(),
    }


@app.get("/api/v1/monitoring/telemetry", tags=["Security Monitoring & SOC"])
async def get_monitoring_telemetry_data(
    limit: int = Query(25, ge=1, le=200),
    include_demo: bool = Query(True),
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    sensor_status = get_sensor_integration_status(include_demo_fallback=include_demo)
    use_demo = bool(
        include_demo
        and not sensor_status["connected"]
        and settings.app_env != "production"
    )
    return {
        "sensor": sensor_status,
        "protocol_stats": db_repo.get_live_protocol_stats(include_demo=use_demo),
        "recent_telemetry": db_repo.list_recent_telemetry_events(
            limit=limit, include_demo=use_demo
        ),
        "timestamp": _utc_now_iso(),
    }


@app.post("/api/v1/monitoring/sensor/demo-seed", tags=["Security Monitoring & SOC"])
async def seed_demo_tshark_telemetry_endpoint(
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    if settings.app_env == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo telemetry seeding is disabled in production mode.",
        )
    res = seed_demo_network_telemetry()
    db_repo.log_activity(
        actor=current_admin["username"],
        action="SEED_DEMO_TSHARK_TELEMETRY",
        category="MONITORING",
        target="CYV-SENSOR-LAB-01",
        status="SUCCESS",
        details=res["message"],
        ip_hash=hash_client_ip(request),
        organization_id=current_admin["organization_id"],
    )
    return res


@app.get("/api/v1/endpoint/wazuh", tags=["SOC D: Endpoint Security (Wazuh)"])
async def get_wazuh_endpoint_security_status(
    severity: Optional[str] = Query("ALL"),
    search: Optional[str] = Query(""),
    include_demo: bool = Query(True),
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    if wazuh_client.is_configured:
        live_alerts = await wazuh_client.fetch_live_alerts(limit=30)
        for alert in live_alerts:
            db_repo.upsert_security_alert(alert)

    w_status = wazuh_client.get_status_summary()
    use_demo = bool(
        include_demo
        and not w_status["indexer_connected"]
        and settings.app_env != "production"
    )
    alerts = db_repo.list_security_alerts(
        severity=severity, search=search, include_demo=use_demo, limit=60
    )
    return {
        "display_status": w_status["display_status"],  # "WAZUH NOT CONNECTED" when unavailable
        "wazuh": w_status,
        "alerts": alerts,
        "alerts_count": len(alerts),
        "timestamp": _utc_now_iso(),
    }


@app.post(
    "/api/v1/endpoint/wazuh/seed-demo", tags=["SOC D: Endpoint Security (Wazuh)"]
)
async def seed_demo_wazuh_alerts_endpoint(
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    if settings.app_env == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo alert seeding is disabled in production mode.",
        )
    now = datetime.now(timezone.utc)
    for item in DEMO_SECURITY_ALERTS:
        ts = (
            (now - timedelta(minutes=item["offset_minutes"]))
            .replace(tzinfo=None)
            .isoformat()
            + "Z"
        )
        db_repo.upsert_security_alert({**item, "event_timestamp": ts})

    db_repo.log_activity(
        actor=current_admin["username"],
        action="SEED_DEMO_WAZUH_ALERTS",
        category="MONITORING",
        target="security_alerts",
        status="SUCCESS",
        details=f"Seeded {len(DEMO_SECURITY_ALERTS)} labeled [DEMO SAMPLE] Wazuh alerts.",
        ip_hash=hash_client_ip(request),
        organization_id=current_admin["organization_id"],
    )
    return {
        "seeded": True,
        "count": len(DEMO_SECURITY_ALERTS),
        "message": f"Seeded {len(DEMO_SECURITY_ALERTS)} clearly labeled [DEMO SAMPLE] endpoint alerts.",
    }


def _verify_sensor_request(
    sensor_id: str, x_sensor_token: Optional[str], request: Request
) -> None:
    if not settings.sensor_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Passive monitoring sensor ingestion is disabled by default (SENSOR_ENABLED=false).",
        )

    if not settings.sensor_registration_token or not secrets.compare_digest(
        x_sensor_token or "", settings.sensor_registration_token
    ):
        db_repo.log_activity(
            actor=sensor_id,
            action="SENSOR_AUTH_REJECTED",
            category="MONITORING",
            target=sensor_id,
            status="FAILURE",
            details="Invalid or missing X-Sensor-Token.",
            ip_hash=hash_client_ip(request),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Sensor-Token header.",
        )


@app.post("/api/v1/monitoring/sensor/heartbeat", tags=["Security Monitoring & SOC"])
async def record_sensor_heartbeat_endpoint(
    payload: SensorHeartbeatPayload,
    request: Request,
    x_sensor_token: Optional[str] = Header(None),
):
    _verify_sensor_request(payload.sensor_id, x_sensor_token, request)

    updated = db_repo.record_sensor_heartbeat(
        sensor_id=payload.sensor_id,
        interface_name=payload.interface_name,
        network_scope=payload.network_scope,
        status_state=payload.status,
        collection_interval_seconds=payload.collection_interval_seconds,
    )

    db_repo.log_activity(
        actor=payload.sensor_id,
        action="SENSOR_HEARTBEAT",
        category="MONITORING",
        target=payload.interface_name,
        status="SUCCESS",
        details=f"Sensor heartbeat received (status={updated.get('status')}).",
        ip_hash=hash_client_ip(request),
    )

    await ws_manager.broadcast(
        {
            "event": "SENSOR_HEARTBEAT_UPDATE",
            "sensor_id": payload.sensor_id,
            "status": updated.get("status"),
            "last_heartbeat_at": updated.get("last_heartbeat_at"),
            "timestamp": _utc_now_iso(),
        }
    )

    return {
        "status": updated.get("status"),
        "online_status": "ONLINE"
        if updated.get("status") == "CONNECTED"
        else "OFFLINE",
        "sensor_id": payload.sensor_id,
        "last_heartbeat_at": updated.get("last_heartbeat_at"),
        "last_event_at": updated.get("last_event_at"),
    }


@app.post("/api/v1/monitoring/sensor/ingest", tags=["Security Monitoring & SOC"])
async def ingest_sanitized_sensor_telemetry(
    payload: SensorIngestPayload,
    request: Request,
    x_sensor_token: Optional[str] = Header(None),
):
    _verify_sensor_request(payload.sensor_id, x_sensor_token, request)

    result = db_repo.record_sensor_telemetry(
        sensor_id=payload.sensor_id,
        events=[e.dict() for e in payload.events],
        interface_name=payload.interface_name,
        network_scope=payload.network_scope,
        is_demo=False,
    )

    db_repo.log_activity(
        actor=payload.sensor_id,
        action="SENSOR_TELEMETRY_INGESTED",
        category="MONITORING",
        target=payload.interface_name,
        status="SUCCESS",
        details=f"Ingested {result['ingested_events']} sanitized passive metadata records.",
        ip_hash=hash_client_ip(request),
    )

    await ws_manager.broadcast(
        {
            "event": "SENSOR_TELEMETRY_UPDATE",
            "sensor_id": payload.sensor_id,
            "ingested_events": result["ingested_events"],
            "last_heartbeat_at": result["last_heartbeat_at"],
            "last_event_at": result["last_event_at"],
            "timestamp": _utc_now_iso(),
        }
    )

    return {
        "status": "CONNECTED",
        "online_status": "ONLINE",
        "sensor_id": payload.sensor_id,
        "ingested_events": result["ingested_events"],
        "packets_added": result["packets_added"],
        "last_heartbeat_at": result["last_heartbeat_at"],
        "last_event_at": result["last_event_at"],
    }


# ---------------------------------------------------------------------------
# 7. SOC Platform Page E: AI Security Analyst (Google Gemini API)
# ---------------------------------------------------------------------------
@app.get("/api/v1/ai/status", tags=["SOC E: AI Security Analyst (Gemini)"])
async def get_gemini_status_endpoint(
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    return get_gemini_integration_status()


@app.get("/api/v1/ai/analyses", tags=["SOC E: AI Security Analyst (Gemini)"])
async def list_ai_analyses_endpoint(
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    jobs = db_repo.list_ai_analysis_jobs(
        organization_id=current_admin["organization_id"], limit=30
    )
    return {
        "count": len(jobs),
        "gemini_status": get_gemini_integration_status(),
        "analyses": jobs,
    }


@app.get(
    "/api/v1/ai/analyses/{analysis_id}", tags=["SOC E: AI Security Analyst (Gemini)"]
)
async def get_ai_analysis_detail_endpoint(
    analysis_id: str,
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    job = db_repo.get_ai_analysis_job(
        analysis_id=analysis_id, organization_id=current_admin["organization_id"]
    )
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AI analysis job '{analysis_id}' not found.",
        )
    return job


@app.post(
    "/api/v1/ai/analyses/prepare",
    status_code=status.HTTP_201_CREATED,
    tags=["SOC E: AI Security Analyst (Gemini)"],
)
async def prepare_ai_analysis_evidence_endpoint(
    payload: AIAnalysisPrepareRequest,
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    """
    Step 1: Collects, normalizes, and sanitizes findings from Nmap, TShark, and Wazuh.
    Stores the job in `PENDING_APPROVAL` status so the analyst can review and approve
    the exact sanitized evidence before sending it to Google Gemini.
    """
    org_id = current_admin["organization_id"]
    job = orchestrator.prepare_ai_analysis_for_approval(
        title=payload.title.strip(),
        scan_id=payload.scan_id,
        include_nmap=payload.include_nmap,
        include_tshark=payload.include_tshark,
        include_wazuh=payload.include_wazuh,
        include_demo_data=payload.include_demo_data,
        requested_by=current_admin["username"],
        organization_id=org_id,
    )

    db_repo.log_activity(
        actor=current_admin["username"],
        action="PREPARE_AI_EVIDENCE_BUNDLE",
        category="AI_ANALYST",
        target=job["analysis_id"],
        status="SUCCESS",
        details=f"Prepared sanitized evidence bundle (hash={job['evidence_hash'][:12]}) awaiting analyst approval.",
        ip_hash=hash_client_ip(request),
        organization_id=org_id,
    )
    return job


@app.post(
    "/api/v1/ai/analyses/{analysis_id}/approve-and-run",
    tags=["SOC E: AI Security Analyst (Gemini)"],
)
async def approve_and_run_ai_analysis_endpoint(
    analysis_id: str,
    payload: AIAnalysisApproveRequest,
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    """
    Step 2: Requires explicit analyst approval (`data_approved=True`), enforces rate
    limits, executes Google Gemini AI analysis (or explicitly labeled deterministic
    evidence review if offline), and stores findings in PostgreSQL.
    """
    ip_hash = hash_client_ip(request)
    rate_limiter.check(
        key=f"gemini:{current_admin['username']}",
        max_requests=settings.gemini_rate_limit_max,
        window_seconds=settings.gemini_rate_limit_window,
    )

    org_id = current_admin["organization_id"]
    try:
        completed = await orchestrator.approve_and_execute_ai_analysis(
            analysis_id=analysis_id,
            approved_by=current_admin["username"],
            data_approved=payload.data_approved,
            allow_offline_fallback=payload.allow_offline_fallback,
            organization_id=org_id,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc

    db_repo.log_activity(
        actor=current_admin["username"],
        action="RUN_AI_SECURITY_ANALYSIS",
        category="AI_ANALYST",
        target=analysis_id,
        status="SUCCESS",
        details=(
            f"Approved data and completed analysis via {completed['ai_provider']} "
            f"(Risk: {completed['overall_risk_level']}, Findings: {len(completed.get('findings', []))})."
        ),
        ip_hash=ip_hash,
        organization_id=org_id,
    )

    await ws_manager.broadcast(
        {
            "event": "AI_ANALYSIS_COMPLETED",
            "analysis_id": analysis_id,
            "overall_risk_level": completed["overall_risk_level"],
            "overall_risk_score": completed["overall_risk_score"],
            "timestamp": _utc_now_iso(),
        }
    )

    return completed


@app.post(
    "/api/v1/ai/analyses/{analysis_id}/ask",
    tags=["SOC E: AI Security Analyst (Gemini)"],
)
async def ask_ai_followup_question_endpoint(
    analysis_id: str,
    payload: AIFollowupQuestionRequest,
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    rate_limiter.check(
        key=f"gemini_qa:{current_admin['username']}",
        max_requests=settings.gemini_rate_limit_max * 2,
        window_seconds=settings.gemini_rate_limit_window,
    )
    org_id = current_admin["organization_id"]
    try:
        entry = await orchestrator.ask_ai_analyst_followup(
            analysis_id=analysis_id,
            question=payload.question,
            asked_by=current_admin["username"],
            organization_id=org_id,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    db_repo.log_activity(
        actor=current_admin["username"],
        action="AI_FOLLOWUP_QUESTION",
        category="AI_ANALYST",
        target=analysis_id,
        status="SUCCESS",
        details=f"Asked follow-up question on {analysis_id}.",
        ip_hash=hash_client_ip(request),
        organization_id=org_id,
    )
    return entry


# ---------------------------------------------------------------------------
# 8. SOC Platform Page F: Security Reports & PDF Export (/api/v1/reports/*)
# ---------------------------------------------------------------------------
@app.get("/api/v1/reports", tags=["SOC F: Security Reports & PDF Export"])
async def list_security_reports_endpoint(
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    reports = db_repo.list_security_reports(
        organization_id=current_admin["organization_id"], limit=50
    )
    return {
        "count": len(reports),
        "reports": reports,
    }


@app.post(
    "/api/v1/reports",
    status_code=status.HTTP_201_CREATED,
    tags=["SOC F: Security Reports & PDF Export"],
)
async def create_security_report_endpoint(
    payload: SecurityReportCreateRequest,
    request: Request,
    current_admin: Dict[str, Any] = Depends(require_role(["superadmin", "analyst"])),
):
    org_id = current_admin["organization_id"]
    report = orchestrator.generate_and_store_security_report(
        title=payload.title.strip(),
        scan_id=payload.scan_id,
        analysis_id=payload.analysis_id,
        include_demo=payload.include_demo,
        created_by=current_admin["username"],
        organization_id=org_id,
    )

    db_repo.log_activity(
        actor=current_admin["username"],
        action="GENERATE_SECURITY_REPORT",
        category="REPORTING",
        target=report["report_id"],
        status="SUCCESS",
        details=f"Generated 11-section report '{report['title']}' (Posture: {report['overall_posture']}).",
        ip_hash=hash_client_ip(request),
        organization_id=org_id,
    )
    return report


@app.get("/api/v1/reports/compare", tags=["SOC F: Security Reports & PDF Export"])
async def compare_security_reports_endpoint(
    base_report_id: str = Query(..., min_length=3),
    target_report_id: str = Query(..., min_length=3),
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    try:
        return orchestrator.compare_reports(
            base_report_id=base_report_id,
            target_report_id=target_report_id,
            organization_id=current_admin["organization_id"],
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


@app.get("/api/v1/reports/{report_id}", tags=["SOC F: Security Reports & PDF Export"])
async def get_security_report_detail_endpoint(
    report_id: str,
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    rep = db_repo.get_security_report(
        report_id=report_id, organization_id=current_admin["organization_id"]
    )
    if not rep:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security report '{report_id}' not found.",
        )
    return rep


@app.get(
    "/api/v1/reports/{report_id}/pdf",
    tags=["SOC F: Security Reports & PDF Export"],
)
async def export_security_report_pdf_endpoint(
    report_id: str,
    request: Request,
    current_admin: Dict[str, Any] = Depends(
        require_role(["superadmin", "analyst", "auditor"])
    ),
):
    org_id = current_admin["organization_id"]
    try:
        pdf_bytes = orchestrator.export_report_pdf_bytes(
            report_id=report_id, organization_id=org_id
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    db_repo.log_activity(
        actor=current_admin["username"],
        action="EXPORT_REPORT_PDF",
        category="REPORTING",
        target=report_id,
        status="SUCCESS",
        details=f"Exported PDF report {report_id} ({len(pdf_bytes)} bytes).",
        ip_hash=hash_client_ip(request),
        organization_id=org_id,
    )

    filename = f"CYVANTA-Security-Report-{report_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(pdf_bytes)),
        },
    )


# ---------------------------------------------------------------------------
# 9. Protected Live WebSocket Endpoint (/ws/soc)
# ---------------------------------------------------------------------------
@app.websocket("/ws/soc")
async def soc_live_websocket(websocket: WebSocket):
    admin = _authenticate_websocket_admin(websocket)
    if not admin:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await ws_manager.connect(websocket)
    try:
        wazuh_status = wazuh_client.get_status_summary()
        sensor_status = get_sensor_integration_status()
        live_connected = bool(
            wazuh_status["connected"] or sensor_status["connected"]
        )

        await websocket.send_json(
            {
                "event": "SOC_STREAM_INITIALIZED",
                "authenticated_as": admin["username"],
                "role": admin["role"],
                "live_security_source_connected": live_connected,
                "banner_notice": (
                    "LIVE TELEMETRY — Connected to authorized security monitoring source."
                    if live_connected
                    else "WAZUH NOT CONNECTED — No live security source connected."
                ),
                "wazuh_status": wazuh_status["display_status"],
                "sensor_status_label": sensor_status["status_label"],
                "last_heartbeat_at": sensor_status["last_heartbeat_at"],
                "last_event_at": sensor_status["last_event_at"],
                "timestamp": _utc_now_iso(),
            }
        )
        while True:
            msg = await websocket.receive_text()
            if msg.strip().lower() == "ping":
                await websocket.send_json(
                    {
                        "event": "PONG",
                        "timestamp": _utc_now_iso(),
                    }
                )
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
