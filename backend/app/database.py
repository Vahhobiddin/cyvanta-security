"""
Database Engine & Repository Layer for CYVANTA SECURITY AI Assessment Platform.
Uses SQLAlchemy ORM consistently across all 14 application entities in PostgreSQL:
  1. Organization (organizations)
  2. AdminUser / User (admin_users)
  3. AuthorizedAsset (authorized_assets)
  4. AssessmentScope (assessment_scopes)
  5. ScanJob (scan_jobs)
  6. ScanResult (scan_results)
  7. MonitoringSensor (monitoring_sensors)
  8. NetworkTelemetryEvent (network_telemetry_events)
  9. SecurityAlert / WazuhAlert (security_alerts)
 10. AIAnalysisJob (ai_analysis_jobs)
 11. AIFinding (ai_findings)
 12. SecurityReport (security_reports)
 13. SystemActivityLog / AuditLog (system_activity_logs)
 14. ContactInquiry (contact_inquiries)
"""
from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional
from sqlalchemy import create_engine, func, or_, text
from sqlalchemy.orm import sessionmaker

from .config import settings
from .models import (
    AIAnalysisJob,
    AIFinding,
    AdminUser,
    AssessmentScope,
    AuthorizedAsset,
    Base,
    ContactInquiry,
    MonitoringSensor,
    NetworkTelemetryEvent,
    Organization,
    ScanJob,
    ScanResult,
    SecurityAlert,
    SecurityReport,
    SystemActivityLog,
    utc_now,
)


def _normalize_database_url(db_url: str) -> str:
    cleaned = (db_url or "").strip()
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg2://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg2://" + cleaned[len("postgresql://") :]
    return cleaned


def _parse_utc_datetime(val: Any) -> datetime:
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc)
    if isinstance(val, str) and val.strip():
        s = val.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        elif len(s) >= 5 and (s[-5] in ("+", "-")) and ":" not in s[-5:]:
            s = s[:-2] + ":" + s[-2:]
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
    return utc_now()


def _format_utc_iso(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, datetime):
        if val.tzinfo is not None:
            val = val.astimezone(timezone.utc).replace(tzinfo=None)
        return val.isoformat() + "Z"
    if isinstance(val, str):
        dt = _parse_utc_datetime(val)
        return dt.astimezone(timezone.utc).replace(tzinfo=None).isoformat() + "Z"
    return str(val)


def _safe_json_loads(raw: Optional[str], fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except Exception:
        return fallback


class DatabaseRepository:
    """
    Unified SQLAlchemy ORM repository.
    All reads and writes go through the same configured SQLAlchemy database engine.
    Enforces organization-level isolation across multi-tenant security entities.
    """

    def __init__(self, db_url: str):
        self.db_url = _normalize_database_url(db_url)
        connect_args: Dict[str, Any] = {}
        if self.db_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False

        self.engine = create_engine(
            self.db_url,
            pool_pre_ping=True,
            connect_args=connect_args,
        )
        self.SessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
            bind=self.engine,
        )

    def init_schema(self) -> None:
        """
        Idempotently initializes all 14 application tables in PostgreSQL
        using SQLAlchemy metadata.
        """
        Base.metadata.create_all(bind=self.engine)

    def check_health(self) -> Dict[str, Any]:
        try:
            with self.SessionLocal() as session:
                session.execute(text("SELECT 1"))
            dialect_name = getattr(getattr(self.engine, "dialect", None), "name", "postgresql")
            engine_label = (
                "PostgreSQL (SQLAlchemy ORM)"
                if str(dialect_name).startswith("postgres")
                else f"SQLAlchemy ORM ({dialect_name})"
            )
            return {
                "connected": True,
                "engine": engine_label,
                "status": "HEALTHY",
            }
        except Exception as exc:
            return {
                "connected": False,
                "engine": "PostgreSQL (SQLAlchemy ORM)",
                "status": "DEGRADED",
                "error": str(exc),
            }

    # -----------------------------------------------------------------------
    # 1. Organizations & Default Bootstrap
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_org(o: Organization) -> Dict[str, Any]:
        return {
            "id": o.id,
            "org_code": o.org_code,
            "name": o.name,
            "sector": o.sector,
            "region": o.region,
            "allowed_cidr_ranges": [
                c.strip() for c in (o.allowed_cidr_ranges or "").split(",") if c.strip()
            ],
            "is_active": bool(o.is_active),
            "created_at": _format_utc_iso(o.created_at),
        }

    def ensure_default_organization(self) -> Dict[str, Any]:
        with self.SessionLocal() as s:
            existing = (
                s.query(Organization)
                .filter(Organization.org_code == settings.default_org_code)
                .first()
            )
            if existing:
                return self._serialize_org(existing)
            org = Organization(
                org_code=settings.default_org_code,
                name=settings.default_org_name,
                sector="Technology & Critical Infrastructure",
                region="Uzbekistan & Central Asia",
                allowed_cidr_ranges=",".join(settings.nmap_allowed_cidrs),
                is_active=True,
                created_at=utc_now(),
            )
            s.add(org)
            s.commit()
            s.refresh(org)
            return self._serialize_org(org)

    def get_organization_by_id(self, org_id: int) -> Optional[Dict[str, Any]]:
        with self.SessionLocal() as s:
            org = s.query(Organization).filter(Organization.id == org_id).first()
            return self._serialize_org(org) if org else None

    # -----------------------------------------------------------------------
    # 2. Users (AdminUser)
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_admin(u: AdminUser) -> Dict[str, Any]:
        return {
            "id": u.id,
            "organization_id": int(getattr(u, "organization_id", 1) or 1),
            "username": u.username,
            "email": u.email,
            "password_hash": u.password_hash,
            "role": u.role,
            "is_active": bool(u.is_active),
            "last_login_at": _format_utc_iso(u.last_login_at),
            "created_at": _format_utc_iso(u.created_at),
        }

    def get_admin_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self.SessionLocal() as s:
            u = s.query(AdminUser).filter(AdminUser.username == username).first()
            if not u:
                return None
            return self._serialize_admin(u)

    def create_admin_user(
        self,
        username: str,
        email: str,
        password_hash: str,
        role: str = "superadmin",
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        with self.SessionLocal() as s:
            existing = (
                s.query(AdminUser)
                .filter(or_(AdminUser.username == username, AdminUser.email == email))
                .first()
            )
            if existing:
                return {
                    "id": existing.id,
                    "organization_id": int(getattr(existing, "organization_id", 1) or 1),
                    "username": existing.username,
                    "email": existing.email,
                    "role": existing.role,
                }
            u = AdminUser(
                organization_id=organization_id,
                username=username,
                email=email,
                password_hash=password_hash,
                role=role,
                is_active=True,
                created_at=utc_now(),
            )
            s.add(u)
            s.commit()
            s.refresh(u)
            return {
                "id": u.id,
                "organization_id": u.organization_id,
                "username": u.username,
                "email": u.email,
                "role": u.role,
            }

    def update_admin_last_login(self, username: str) -> None:
        with self.SessionLocal() as s:
            u = s.query(AdminUser).filter(AdminUser.username == username).first()
            if u:
                u.last_login_at = utc_now()
                s.commit()

    # -----------------------------------------------------------------------
    # 3. Contact Inquiries (Preserved from Existing Website)
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_inquiry(r: ContactInquiry) -> Dict[str, Any]:
        return {
            "id": r.id,
            "inquiry_id": r.inquiry_id,
            "full_name": r.full_name,
            "company_name": r.company_name,
            "business_email": r.business_email,
            "service_of_interest": r.service_of_interest,
            "message": r.message,
            "status": r.status,
            "admin_notes": r.admin_notes,
            "created_at": _format_utc_iso(r.created_at),
            "updated_at": _format_utc_iso(r.updated_at),
        }

    def create_inquiry(
        self,
        inquiry_id: str,
        full_name: str,
        company_name: str,
        business_email: str,
        service_of_interest: str,
        message: str,
        client_ip_hash: str,
    ) -> Dict[str, Any]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            inq = ContactInquiry(
                inquiry_id=inquiry_id,
                full_name=full_name,
                company_name=company_name,
                business_email=business_email,
                service_of_interest=service_of_interest,
                message=message,
                status="NEW",
                client_ip_hash=client_ip_hash,
                created_at=now_dt,
                updated_at=now_dt,
            )
            s.add(inq)
            s.commit()
            s.refresh(inq)
            return self._serialize_inquiry(inq)

    def list_inquiries(
        self, status_filter: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            q = s.query(ContactInquiry)
            if status_filter and status_filter.upper() != "ALL":
                q = q.filter(ContactInquiry.status == status_filter.upper())
            rows = (
                q.order_by(ContactInquiry.created_at.desc(), ContactInquiry.id.desc())
                .limit(limit)
                .all()
            )
            return [self._serialize_inquiry(r) for r in rows]

    def update_inquiry_status(
        self, inquiry_id: str, new_status: str, admin_notes: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        with self.SessionLocal() as s:
            inq = (
                s.query(ContactInquiry)
                .filter(ContactInquiry.inquiry_id == inquiry_id)
                .first()
            )
            if not inq:
                return None
            inq.status = new_status
            if admin_notes is not None:
                inq.admin_notes = admin_notes
            inq.updated_at = utc_now()
            s.commit()
            s.refresh(inq)
            return self._serialize_inquiry(inq)

    # -----------------------------------------------------------------------
    # 4. Assessment Scopes & Authorized Assets
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_scope(r: AssessmentScope) -> Dict[str, Any]:
        return {
            "id": r.id,
            "scope_id": r.scope_id,
            "organization_id": int(r.organization_id or 1),
            "name": r.name,
            "description": r.description or "",
            "target_cidr_allowlist": [
                x.strip() for x in (r.target_cidr_allowlist or "").split(",") if x.strip()
            ],
            "authorized_targets": [
                x.strip() for x in (r.authorized_targets or "").split(",") if x.strip()
            ],
            "environment_type": r.environment_type,
            "ownership_confirmed": bool(r.ownership_confirmed),
            "authorized_by": r.authorized_by,
            "authorization_statement": r.authorization_statement,
            "is_active": bool(r.is_active),
            "approved_at": _format_utc_iso(r.approved_at),
            "created_at": _format_utc_iso(r.created_at),
        }

    def ensure_default_assessment_scope(self, organization_id: int = 1) -> Dict[str, Any]:
        default_scope_id = "SCOPE-LAB-DEFAULT"
        with self.SessionLocal() as s:
            existing = (
                s.query(AssessmentScope)
                .filter(AssessmentScope.scope_id == default_scope_id)
                .first()
            )
            if existing:
                return self._serialize_scope(existing)
            now_dt = utc_now()
            scope = AssessmentScope(
                scope_id=default_scope_id,
                organization_id=organization_id,
                name="Authorized Local Lab & Loopback Scope",
                description="Pre-authorized local lab and loopback verification scope (127.0.0.1/32, 10.20.0.0/24).",
                target_cidr_allowlist="127.0.0.1/32,10.20.1.0/24,10.20.2.0/24,192.168.1.0/24",
                authorized_targets="127.0.0.1,10.20.1.10,10.20.1.25,10.20.2.18",
                environment_type="AUTHORIZED_LAB",
                ownership_confirmed=True,
                authorized_by="SYSTEM_BOOTSTRAP",
                authorization_statement=(
                    "Authorized internal lab subnet and localhost environment owned by CYVANTA SECURITY."
                ),
                is_active=True,
                approved_at=now_dt,
                created_at=now_dt,
            )
            s.add(scope)
            s.commit()
            s.refresh(scope)
            return self._serialize_scope(scope)

    def create_assessment_scope(
        self,
        scope_id: str,
        name: str,
        description: str,
        target_cidr_allowlist: List[str],
        authorized_targets: List[str],
        environment_type: str,
        ownership_confirmed: bool,
        authorized_by: str,
        authorization_statement: str,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            scope = AssessmentScope(
                scope_id=scope_id,
                organization_id=organization_id,
                name=name,
                description=description,
                target_cidr_allowlist=",".join(target_cidr_allowlist),
                authorized_targets=",".join(authorized_targets),
                environment_type=environment_type,
                ownership_confirmed=ownership_confirmed,
                authorized_by=authorized_by,
                authorization_statement=authorization_statement,
                is_active=True,
                approved_at=now_dt,
                created_at=now_dt,
            )
            s.add(scope)
            s.commit()
            s.refresh(scope)
            return self._serialize_scope(scope)

    def list_assessment_scopes(self, organization_id: int = 1) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            rows = (
                s.query(AssessmentScope)
                .filter(AssessmentScope.organization_id == organization_id)
                .order_by(AssessmentScope.id.desc())
                .all()
            )
            return [self._serialize_scope(r) for r in rows]

    def get_assessment_scope(
        self, scope_id: str, organization_id: int = 1
    ) -> Optional[Dict[str, Any]]:
        with self.SessionLocal() as s:
            row = (
                s.query(AssessmentScope)
                .filter(
                    AssessmentScope.scope_id == scope_id,
                    AssessmentScope.organization_id == organization_id,
                )
                .first()
            )
            return self._serialize_scope(row) if row else None

    @staticmethod
    def _serialize_asset(a: AuthorizedAsset) -> Dict[str, Any]:
        return {
            "id": a.id,
            "asset_id": a.asset_id,
            "organization_id": int(a.organization_id or 1),
            "hostname": a.hostname,
            "ip_address": a.ip_address,
            "asset_type": a.asset_type,
            "os_family": a.os_family,
            "criticality": a.criticality,
            "environment": a.environment,
            "owner_confirmed": bool(a.owner_confirmed),
            "authorized_by": a.authorized_by,
            "discovered_via": a.discovered_via,
            "open_ports": _safe_json_loads(a.open_ports_json, []),
            "services": _safe_json_loads(a.services_json, []),
            "exposure_level": a.exposure_level,
            "is_demo": bool(a.is_demo),
            "last_seen_at": _format_utc_iso(a.last_seen_at),
            "created_at": _format_utc_iso(a.created_at),
        }

    def upsert_authorized_asset(self, asset_data: Dict[str, Any]) -> Dict[str, Any]:
        ip_addr = str(asset_data["ip_address"]).strip()
        org_id = int(asset_data.get("organization_id", 1))
        now_dt = utc_now()
        with self.SessionLocal() as s:
            existing = (
                s.query(AuthorizedAsset)
                .filter(
                    AuthorizedAsset.ip_address == ip_addr,
                    AuthorizedAsset.organization_id == org_id,
                )
                .first()
            )
            open_ports_str = json.dumps(asset_data.get("open_ports", []))
            services_str = json.dumps(asset_data.get("services", []))
            if existing:
                if asset_data.get("hostname"):
                    existing.hostname = str(asset_data["hostname"])[:160]
                if asset_data.get("os_family"):
                    existing.os_family = str(asset_data["os_family"])[:120]
                if asset_data.get("discovered_via"):
                    existing.discovered_via = str(asset_data["discovered_via"])[:64]
                if "open_ports" in asset_data:
                    existing.open_ports_json = open_ports_str
                if "services" in asset_data:
                    existing.services_json = services_str
                if asset_data.get("exposure_level"):
                    existing.exposure_level = str(asset_data["exposure_level"])[:32]
                if "is_demo" in asset_data:
                    existing.is_demo = bool(asset_data["is_demo"])
                existing.last_seen_at = now_dt
                record = existing
            else:
                asset_id = str(
                    asset_data.get("asset_id")
                    or f"AST-{ip_addr.replace('.', '-').replace(':', '-')}"
                )[:64]
                record = AuthorizedAsset(
                    asset_id=asset_id,
                    organization_id=org_id,
                    hostname=str(asset_data.get("hostname") or ip_addr)[:160],
                    ip_address=ip_addr[:64],
                    asset_type=str(asset_data.get("asset_type", "SERVER"))[:64],
                    os_family=str(asset_data.get("os_family", "Linux / Unknown"))[:120],
                    criticality=str(asset_data.get("criticality", "HIGH"))[:32],
                    environment=str(asset_data.get("environment", "AUTHORIZED_LAB"))[:64],
                    owner_confirmed=bool(asset_data.get("owner_confirmed", True)),
                    authorized_by=str(asset_data.get("authorized_by", "admin"))[:120],
                    discovered_via=str(asset_data.get("discovered_via", "NMAP"))[:64],
                    open_ports_json=open_ports_str,
                    services_json=services_str,
                    exposure_level=str(asset_data.get("exposure_level", "LOW"))[:32],
                    is_demo=bool(asset_data.get("is_demo", False)),
                    last_seen_at=now_dt,
                    created_at=now_dt,
                )
                s.add(record)
            s.commit()
            s.refresh(record)
            return self._serialize_asset(record)

    def list_authorized_assets(
        self,
        organization_id: int = 1,
        include_demo: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            q = s.query(AuthorizedAsset).filter(
                AuthorizedAsset.organization_id == organization_id
            )
            if not include_demo:
                q = q.filter(AuthorizedAsset.is_demo.is_(False))
            rows = (
                q.order_by(AuthorizedAsset.last_seen_at.desc(), AuthorizedAsset.id.desc())
                .limit(limit + offset)
                .all()
            )
            sliced = rows[offset : offset + limit]
            return [self._serialize_asset(r) for r in sliced]

    # -----------------------------------------------------------------------
    # 5. Scan Jobs & Scan Results (Nmap Integration)
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_scan_job(j: ScanJob) -> Dict[str, Any]:
        return {
            "id": j.id,
            "scan_id": j.scan_id,
            "organization_id": int(j.organization_id or 1),
            "scope_id": j.scope_id,
            "profile": j.profile,
            "targets": [t.strip() for t in (j.targets or "").split(",") if t.strip()],
            "ownership_confirmed": bool(j.ownership_confirmed),
            "authorization_reference": getattr(j, "authorization_reference", None) or "",
            "initiated_by": j.initiated_by,
            "status": j.status,
            "progress_pct": int(j.progress_pct or 0),
            "status_message": j.status_message or "",
            "command_summary": j.command_summary or "",
            "hosts_scanned": int(j.hosts_scanned or 0),
            "hosts_up": int(j.hosts_up or 0),
            "open_ports_count": int(j.open_ports_count or 0),
            "exposure_findings_count": int(j.exposure_findings_count or 0),
            "execution_mode": j.execution_mode,
            "is_demo": bool(j.is_demo),
            "error_message": j.error_message,
            "started_at": _format_utc_iso(j.started_at),
            "completed_at": _format_utc_iso(j.completed_at),
            "created_at": _format_utc_iso(j.created_at),
        }

    @staticmethod
    def _serialize_scan_result(r: ScanResult) -> Dict[str, Any]:
        return {
            "id": r.id,
            "result_id": r.result_id,
            "scan_id": r.scan_id,
            "organization_id": int(r.organization_id or 1),
            "host_ip": r.host_ip,
            "hostname": r.hostname or r.host_ip,
            "host_status": r.host_status,
            "os_detected": r.os_detected or "Unknown / Unspecified",
            "latency_ms": r.latency_ms,
            "open_ports_count": int(r.open_ports_count or 0),
            "ports": _safe_json_loads(r.ports_json, []),
            "services": _safe_json_loads(r.services_json, []),
            "exposure_flags": _safe_json_loads(r.exposure_flags_json, []),
            "risk_level": r.risk_level,
            "is_demo": bool(r.is_demo),
            "captured_at": _format_utc_iso(r.captured_at),
        }

    def create_scan_job(
        self,
        scan_id: str,
        scope_id: str,
        profile: str,
        targets: List[str],
        ownership_confirmed: bool,
        authorization_reference: str,
        initiated_by: str,
        execution_mode: str = "LIVE_NMAP",
        is_demo: bool = False,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            job = ScanJob(
                scan_id=scan_id,
                organization_id=organization_id,
                scope_id=scope_id,
                profile=profile,
                targets=",".join(targets),
                ownership_confirmed=ownership_confirmed,
                authorization_reference=authorization_reference,
                initiated_by=initiated_by,
                status="QUEUED",
                progress_pct=5,
                status_message="Authorized scan job queued for background execution.",
                execution_mode=execution_mode,
                is_demo=is_demo,
                created_at=now_dt,
            )
            s.add(job)
            s.commit()
            s.refresh(job)
            return self._serialize_scan_job(job)

    def update_scan_job_progress(
        self,
        scan_id: str,
        status_val: str,
        progress_pct: int,
        status_message: str,
        command_summary: Optional[str] = None,
        hosts_scanned: Optional[int] = None,
        hosts_up: Optional[int] = None,
        open_ports_count: Optional[int] = None,
        exposure_findings_count: Optional[int] = None,
        error_message: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            job = s.query(ScanJob).filter(ScanJob.scan_id == scan_id).first()
            if not job:
                return None
            job.status = status_val
            job.progress_pct = progress_pct
            job.status_message = status_message
            if command_summary is not None:
                job.command_summary = command_summary[:512]
            if hosts_scanned is not None:
                job.hosts_scanned = hosts_scanned
            if hosts_up is not None:
                job.hosts_up = hosts_up
            if open_ports_count is not None:
                job.open_ports_count = open_ports_count
            if exposure_findings_count is not None:
                job.exposure_findings_count = exposure_findings_count
            if error_message is not None:
                job.error_message = error_message
            if status_val == "RUNNING" and job.started_at is None:
                job.started_at = now_dt
            if status_val in ("COMPLETED", "FAILED", "CANCELLED"):
                if job.started_at is None:
                    job.started_at = now_dt
                job.completed_at = now_dt
            s.commit()
            s.refresh(job)
            return self._serialize_scan_job(job)

    def save_scan_results(
        self,
        scan_id: str,
        host_records: List[Dict[str, Any]],
        organization_id: int = 1,
        is_demo: bool = False,
    ) -> List[Dict[str, Any]]:
        now_dt = utc_now()
        saved: List[Dict[str, Any]] = []
        with self.SessionLocal() as s:
            for idx, h in enumerate(host_records):
                res_id = f"{scan_id}-H{idx + 1:02d}"
                ports = h.get("ports", [])
                services = h.get("services", [])
                flags = h.get("exposure_flags", [])
                row = ScanResult(
                    result_id=res_id,
                    scan_id=scan_id,
                    organization_id=organization_id,
                    host_ip=str(h.get("host_ip", "0.0.0.0"))[:64],
                    hostname=str(h.get("hostname") or h.get("host_ip") or "")[:160],
                    host_status=str(h.get("host_status", "up"))[:32],
                    os_detected=str(h.get("os_detected") or "Unknown")[:160],
                    latency_ms=h.get("latency_ms"),
                    open_ports_count=len(ports),
                    ports_json=json.dumps(ports),
                    services_json=json.dumps(services),
                    exposure_flags_json=json.dumps(flags),
                    risk_level=str(h.get("risk_level", "LOW"))[:32],
                    is_demo=is_demo,
                    captured_at=now_dt,
                )
                s.add(row)
                s.commit()
                s.refresh(row)
                saved.append(self._serialize_scan_result(row))

        # Also update the organization's authorized asset inventory from discovered hosts
        for h in host_records:
            if h.get("host_status", "up") == "up":
                self.upsert_authorized_asset(
                    {
                        "organization_id": organization_id,
                        "ip_address": h.get("host_ip"),
                        "hostname": h.get("hostname") or h.get("host_ip"),
                        "os_family": h.get("os_detected") or "Discovered Host",
                        "discovered_via": "DEMO_NMAP" if is_demo else "LIVE_NMAP",
                        "open_ports": h.get("ports", []),
                        "services": h.get("services", []),
                        "exposure_level": h.get("risk_level", "LOW"),
                        "is_demo": is_demo,
                    }
                )
        return saved

    def get_scan_job(
        self, scan_id: str, organization_id: int = 1
    ) -> Optional[Dict[str, Any]]:
        with self.SessionLocal() as s:
            job = (
                s.query(ScanJob)
                .filter(
                    ScanJob.scan_id == scan_id,
                    ScanJob.organization_id == organization_id,
                )
                .first()
            )
            if not job:
                return None
            results = (
                s.query(ScanResult)
                .filter(ScanResult.scan_id == scan_id)
                .order_by(ScanResult.id.asc())
                .all()
            )
            serialized = self._serialize_scan_job(job)
            serialized["results"] = [self._serialize_scan_result(r) for r in results]
            return serialized

    def list_scan_jobs(
        self,
        organization_id: int = 1,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            rows = (
                s.query(ScanJob)
                .filter(ScanJob.organization_id == organization_id)
                .order_by(ScanJob.created_at.desc(), ScanJob.id.desc())
                .limit(limit + offset)
                .all()
            )
            sliced = rows[offset : offset + limit]
            out = []
            for j in sliced:
                d = self._serialize_scan_job(j)
                results = (
                    s.query(ScanResult)
                    .filter(ScanResult.scan_id == j.scan_id)
                    .order_by(ScanResult.id.asc())
                    .all()
                )
                d["results"] = [self._serialize_scan_result(r) for r in results]
                out.append(d)
            return out

    # -----------------------------------------------------------------------
    # 6. Security Alerts (Wazuh)
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_alert(r: SecurityAlert) -> Dict[str, Any]:
        return {
            "id": r.id,
            "alert_id": r.alert_id,
            "organization_id": int(getattr(r, "organization_id", 1) or 1),
            "source": r.source,
            "rule_id": r.rule_id or "",
            "severity": r.severity,
            "severity_level": int(r.severity_level or 3),
            "agent_id": getattr(r, "agent_id", None) or "",
            "agent_name": r.agent_name,
            "agent_ip": r.agent_ip or "",
            "mitre_technique": r.mitre_technique or "",
            "description": r.description,
            "is_demo": bool(r.is_demo),
            "event_timestamp": _format_utc_iso(r.event_timestamp),
        }

    def upsert_security_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        alert_id = str(alert["alert_id"])
        event_dt = _parse_utc_datetime(alert.get("event_timestamp"))
        org_id = int(alert.get("organization_id", 1))
        with self.SessionLocal() as s:
            existing = (
                s.query(SecurityAlert)
                .filter(SecurityAlert.alert_id == alert_id)
                .first()
            )
            if existing:
                existing.source = str(alert.get("source", "WAZUH"))
                existing.rule_id = str(alert.get("rule_id", ""))
                existing.severity = str(alert.get("severity", "LOW")).upper()
                existing.severity_level = int(alert.get("severity_level", 3))
                existing.agent_id = str(alert.get("agent_id", ""))
                existing.agent_name = str(alert.get("agent_name", "wazuh-agent"))
                existing.agent_ip = str(alert.get("agent_ip", ""))
                existing.mitre_technique = str(alert.get("mitre_technique", ""))
                existing.description = str(alert.get("description", ""))
                existing.is_demo = bool(alert.get("is_demo", False))
                existing.event_timestamp = event_dt
                record = existing
            else:
                record = SecurityAlert(
                    alert_id=alert_id,
                    organization_id=org_id,
                    source=str(alert.get("source", "WAZUH")),
                    rule_id=str(alert.get("rule_id", "")),
                    severity=str(alert.get("severity", "LOW")).upper(),
                    severity_level=int(alert.get("severity_level", 3)),
                    agent_id=str(alert.get("agent_id", "")),
                    agent_name=str(alert.get("agent_name", "wazuh-agent")),
                    agent_ip=str(alert.get("agent_ip", "")),
                    mitre_technique=str(alert.get("mitre_technique", "")),
                    description=str(alert.get("description", "")),
                    is_demo=bool(alert.get("is_demo", False)),
                    event_timestamp=event_dt,
                )
                s.add(record)
            s.commit()
            s.refresh(record)
            return self._serialize_alert(record)

    def list_security_alerts(
        self,
        severity: Optional[str] = None,
        search: Optional[str] = None,
        include_demo: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            q = s.query(SecurityAlert)
            if not include_demo:
                q = q.filter(SecurityAlert.is_demo.is_(False))
            if severity and severity.upper() != "ALL":
                q = q.filter(SecurityAlert.severity == severity.upper())
            if search and search.strip():
                pattern = f"%{search.strip()}%"
                q = q.filter(
                    or_(
                        SecurityAlert.description.ilike(pattern),
                        SecurityAlert.agent_name.ilike(pattern),
                        SecurityAlert.mitre_technique.ilike(pattern),
                        SecurityAlert.alert_id.ilike(pattern),
                        SecurityAlert.rule_id.ilike(pattern),
                    )
                )
            rows = (
                q.order_by(
                    SecurityAlert.event_timestamp.desc(), SecurityAlert.id.desc()
                )
                .limit(limit + offset)
                .all()
            )
            sliced = rows[offset : offset + limit]
            return [self._serialize_alert(r) for r in sliced]

    # -----------------------------------------------------------------------
    # 7. Monitoring Sensors & Network Telemetry (TShark)
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_sensor(r: MonitoringSensor) -> Dict[str, Any]:
        return {
            "id": r.id,
            "sensor_id": r.sensor_id,
            "organization_id": int(getattr(r, "organization_id", 1) or 1),
            "name": r.name,
            "sensor_type": r.sensor_type,
            "network_scope": r.network_scope,
            "interface_name": r.interface_name,
            "collection_interval_seconds": int(
                getattr(r, "collection_interval_seconds", 5) or 5
            ),
            "status": r.status,
            "is_enabled": bool(r.is_enabled),
            "packets_processed": int(r.packets_processed or 0),
            "last_heartbeat_at": _format_utc_iso(r.last_heartbeat_at),
            "last_event_at": _format_utc_iso(r.last_event_at),
            "created_at": _format_utc_iso(r.created_at),
        }

    @staticmethod
    def _serialize_telemetry(r: NetworkTelemetryEvent) -> Dict[str, Any]:
        return {
            "id": r.id,
            "sensor_id": r.sensor_id,
            "organization_id": int(getattr(r, "organization_id", 1) or 1),
            "protocol": r.protocol,
            "src_ip": r.src_ip,
            "dst_ip": r.dst_ip,
            "src_port": r.src_port,
            "dst_port": r.dst_port,
            "packet_count": int(r.packet_count or 1),
            "byte_count": int(r.byte_count or 0),
            "flow_duration_ms": int(getattr(r, "flow_duration_ms", 0) or 0),
            "dns_query": getattr(r, "dns_query", None) or None,
            "dns_rcode": getattr(r, "dns_rcode", None) or None,
            "connection_status": getattr(r, "connection_status", "OBSERVED") or "OBSERVED",
            "is_demo": bool(r.is_demo),
            "captured_at": _format_utc_iso(r.captured_at),
        }

    def list_sensors(self) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            rows = s.query(MonitoringSensor).order_by(MonitoringSensor.id.asc()).all()
            return [self._serialize_sensor(r) for r in rows]

    def ensure_default_sensor_record(self) -> Dict[str, Any]:
        default_id = "CYV-SENSOR-LAB-01"
        with self.SessionLocal() as s:
            existing = (
                s.query(MonitoringSensor)
                .filter(MonitoringSensor.sensor_id == default_id)
                .first()
            )
            if existing:
                return self._serialize_sensor(existing)

            sensor = MonitoringSensor(
                sensor_id=default_id,
                organization_id=1,
                name="Tashkent Lab Passive TShark Sensor",
                sensor_type="TSHARK_PASSIVE",
                network_scope="Authorized Lab Subnet (10.20.0.0/24)",
                interface_name="Ethernet / eth0",
                collection_interval_seconds=5,
                status="DISCONNECTED",
                is_enabled=bool(settings.sensor_enabled),
                packets_processed=0,
                last_heartbeat_at=None,
                last_event_at=None,
                created_at=utc_now(),
            )
            s.add(sensor)
            s.commit()
            s.refresh(sensor)
            return self._serialize_sensor(sensor)

    def record_sensor_heartbeat(
        self,
        sensor_id: str,
        interface_name: str = "eth0",
        network_scope: str = "Authorized Local Lab Subnet",
        status_state: str = "CONNECTED",
        collection_interval_seconds: int = 5,
    ) -> Dict[str, Any]:
        now_dt = utc_now()
        normalized_status = (
            "DISCONNECTED"
            if status_state.strip().upper() in ("STOPPED", "DISCONNECTED", "OFFLINE")
            else "CONNECTED"
        )
        with self.SessionLocal() as s:
            existing = (
                s.query(MonitoringSensor)
                .filter(MonitoringSensor.sensor_id == sensor_id)
                .first()
            )
            if existing:
                existing.status = normalized_status
                existing.is_enabled = normalized_status == "CONNECTED"
                existing.interface_name = interface_name
                existing.network_scope = network_scope
                existing.collection_interval_seconds = collection_interval_seconds
                existing.last_heartbeat_at = now_dt
                record = existing
            else:
                record = MonitoringSensor(
                    sensor_id=sensor_id,
                    organization_id=1,
                    name=f"Passive Sensor ({sensor_id})",
                    sensor_type="TSHARK_PASSIVE",
                    network_scope=network_scope,
                    interface_name=interface_name,
                    collection_interval_seconds=collection_interval_seconds,
                    status=normalized_status,
                    is_enabled=normalized_status == "CONNECTED",
                    packets_processed=0,
                    last_heartbeat_at=now_dt,
                    last_event_at=None,
                    created_at=now_dt,
                )
                s.add(record)
            s.commit()
            s.refresh(record)
            return self._serialize_sensor(record)

    def record_sensor_telemetry(
        self,
        sensor_id: str,
        events: List[Dict[str, Any]],
        interface_name: str = "eth0",
        network_scope: str = "Authorized Lab Subnet",
        is_demo: bool = False,
    ) -> Dict[str, Any]:
        now_dt = utc_now()
        total_packets = sum(int(e.get("packet_count", 1)) for e in events)
        parsed_timestamps: List[datetime] = [
            _parse_utc_datetime(e.get("captured_at") or now_dt) for e in events
        ]
        latest_event_dt: Optional[datetime] = (
            max(parsed_timestamps) if parsed_timestamps else None
        )

        with self.SessionLocal() as s:
            existing = (
                s.query(MonitoringSensor)
                .filter(MonitoringSensor.sensor_id == sensor_id)
                .first()
            )
            if existing:
                if not is_demo:
                    existing.status = "CONNECTED"
                    existing.is_enabled = True
                    existing.last_heartbeat_at = now_dt
                existing.interface_name = interface_name
                existing.network_scope = network_scope
                existing.packets_processed = (
                    int(existing.packets_processed or 0) + total_packets
                )
                if latest_event_dt is not None:
                    existing.last_event_at = latest_event_dt
                sensor_record = existing
            else:
                sensor_record = MonitoringSensor(
                    sensor_id=sensor_id,
                    organization_id=1,
                    name=f"Passive Sensor ({sensor_id})",
                    sensor_type="TSHARK_PASSIVE",
                    network_scope=network_scope,
                    interface_name=interface_name,
                    collection_interval_seconds=5,
                    status="DISCONNECTED" if is_demo else "CONNECTED",
                    is_enabled=not is_demo,
                    packets_processed=total_packets,
                    last_heartbeat_at=None if is_demo else now_dt,
                    last_event_at=latest_event_dt,
                    created_at=now_dt,
                )
                s.add(sensor_record)

            for ev, ev_dt in zip(events, parsed_timestamps):
                telemetry_row = NetworkTelemetryEvent(
                    sensor_id=sensor_id,
                    organization_id=1,
                    protocol=str(ev.get("protocol", "TCP")).strip().upper()[:32],
                    src_ip=str(ev.get("src_ip", "0.0.0.0")).strip()[:64],
                    dst_ip=str(ev.get("dst_ip", "0.0.0.0")).strip()[:64],
                    src_port=(
                        int(ev["src_port"])
                        if ev.get("src_port") is not None
                        else None
                    ),
                    dst_port=(
                        int(ev["dst_port"])
                        if ev.get("dst_port") is not None
                        else None
                    ),
                    packet_count=int(ev.get("packet_count", 1)),
                    byte_count=int(ev.get("byte_count", 64)),
                    flow_duration_ms=int(ev.get("flow_duration_ms", 0) or 0),
                    dns_query=(
                        str(ev["dns_query"]).strip()[:255]
                        if ev.get("dns_query")
                        else None
                    ),
                    dns_rcode=(
                        str(ev["dns_rcode"]).strip()[:64]
                        if ev.get("dns_rcode")
                        else None
                    ),
                    connection_status=str(
                        ev.get("connection_status", "OBSERVED")
                    ).strip()[:32],
                    is_demo=bool(ev.get("is_demo", is_demo)),
                    captured_at=ev_dt,
                )
                s.add(telemetry_row)

            s.commit()
            s.refresh(sensor_record)
            return {
                "ingested_events": len(events),
                "packets_added": total_packets,
                "is_demo": is_demo,
                "last_heartbeat_at": _format_utc_iso(sensor_record.last_heartbeat_at),
                "last_event_at": _format_utc_iso(sensor_record.last_event_at),
            }

    def get_live_protocol_stats(self, include_demo: bool = False) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            q = s.query(
                NetworkTelemetryEvent.protocol,
                func.sum(NetworkTelemetryEvent.packet_count).label("total_packets"),
                func.sum(NetworkTelemetryEvent.byte_count).label("total_bytes"),
                func.max(NetworkTelemetryEvent.captured_at).label("last_seen_at"),
            )
            if not include_demo:
                q = q.filter(NetworkTelemetryEvent.is_demo.is_(False))
            rows = (
                q.group_by(NetworkTelemetryEvent.protocol)
                .order_by(func.sum(NetworkTelemetryEvent.packet_count).desc())
                .all()
            )
            return [
                {
                    "protocol": r.protocol,
                    "total_packets": int(r.total_packets or 0),
                    "total_bytes": int(r.total_bytes or 0),
                    "last_seen_at": _format_utc_iso(r.last_seen_at),
                }
                for r in rows
            ]

    def list_recent_telemetry_events(
        self, limit: int = 25, include_demo: bool = False
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            q = s.query(NetworkTelemetryEvent)
            if not include_demo:
                q = q.filter(NetworkTelemetryEvent.is_demo.is_(False))
            rows = (
                q.order_by(NetworkTelemetryEvent.id.desc())
                .limit(limit)
                .all()
            )
            return [self._serialize_telemetry(r) for r in rows]

    # -----------------------------------------------------------------------
    # 8. AI Analysis Jobs & AI Findings (Google Gemini)
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_ai_finding(f: AIFinding) -> Dict[str, Any]:
        return {
            "id": f.id,
            "finding_id": f.finding_id,
            "analysis_id": f.analysis_id,
            "organization_id": int(f.organization_id or 1),
            "domain": f.domain,
            "title": f.title,
            "severity": f.severity,
            "finding_classification": f.finding_classification,
            "affected_asset": f.affected_asset,
            "evidence_from_scan": f.evidence_from_scan,
            "explanation": f.explanation,
            "business_impact": f.business_impact,
            "recommended_remediation": f.recommended_remediation,
            "confidence_level": f.confidence_level,
            "mitre_technique": f.mitre_technique or "None (Not Applicable)",
            "is_demo": bool(f.is_demo),
            "created_at": _format_utc_iso(f.created_at),
        }

    @staticmethod
    def _serialize_ai_job(j: AIAnalysisJob) -> Dict[str, Any]:
        return {
            "id": j.id,
            "analysis_id": j.analysis_id,
            "organization_id": int(j.organization_id or 1),
            "scan_id": j.scan_id,
            "title": j.title,
            "status": j.status,
            "include_nmap": bool(j.include_nmap),
            "include_tshark": bool(j.include_tshark),
            "include_wazuh": bool(j.include_wazuh),
            "sanitized_evidence": _safe_json_loads(j.sanitized_evidence_json, {}),
            "evidence_hash": j.evidence_hash,
            "data_approved": bool(j.data_approved),
            "approved_by": j.approved_by,
            "approved_at": _format_utc_iso(j.approved_at),
            "requested_by": j.requested_by,
            "ai_provider": j.ai_provider,
            "model_used": j.model_used,
            "overall_risk_level": j.overall_risk_level,
            "overall_risk_score": int(j.overall_risk_score or 0),
            "executive_summary": j.executive_summary or "",
            "network_exposure_analysis": j.network_exposure_analysis or "",
            "network_traffic_analysis": j.network_traffic_analysis or "",
            "endpoint_security_analysis": j.endpoint_security_analysis or "",
            "limitations_notes": j.limitations_notes or "",
            "qa_history": _safe_json_loads(j.qa_history_json, []),
            "contains_demo_data": bool(j.contains_demo_data),
            "ai_assisted": bool(j.ai_assisted),
            "error_message": j.error_message,
            "created_at": _format_utc_iso(j.created_at),
            "completed_at": _format_utc_iso(j.completed_at),
        }

    def create_ai_analysis_job(
        self,
        analysis_id: str,
        title: str,
        scan_id: Optional[str],
        include_nmap: bool,
        include_tshark: bool,
        include_wazuh: bool,
        sanitized_evidence: Dict[str, Any],
        evidence_hash: str,
        requested_by: str,
        contains_demo_data: bool = False,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            job = AIAnalysisJob(
                analysis_id=analysis_id,
                organization_id=organization_id,
                scan_id=scan_id,
                title=title,
                status="PENDING_APPROVAL",
                include_nmap=include_nmap,
                include_tshark=include_tshark,
                include_wazuh=include_wazuh,
                sanitized_evidence_json=json.dumps(sanitized_evidence),
                evidence_hash=evidence_hash,
                data_approved=False,
                requested_by=requested_by,
                ai_provider="GOOGLE_GEMINI",
                model_used=settings.gemini_model,
                overall_risk_level="PENDING",
                overall_risk_score=0,
                contains_demo_data=contains_demo_data,
                ai_assisted=True,
                created_at=now_dt,
            )
            s.add(job)
            s.commit()
            s.refresh(job)
            out = self._serialize_ai_job(job)
            out["findings"] = []
            return out

    def approve_and_complete_ai_job(
        self,
        analysis_id: str,
        approved_by: str,
        ai_provider: str,
        model_used: str,
        ai_assisted: bool,
        overall_risk_level: str,
        overall_risk_score: int,
        executive_summary: str,
        network_exposure_analysis: str,
        network_traffic_analysis: str,
        endpoint_security_analysis: str,
        limitations_notes: str,
        findings: List[Dict[str, Any]],
        organization_id: int = 1,
    ) -> Optional[Dict[str, Any]]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            job = (
                s.query(AIAnalysisJob)
                .filter(
                    AIAnalysisJob.analysis_id == analysis_id,
                    AIAnalysisJob.organization_id == organization_id,
                )
                .first()
            )
            if not job:
                return None
            job.data_approved = True
            job.approved_by = approved_by
            job.approved_at = now_dt
            job.status = "COMPLETED"
            job.ai_provider = ai_provider
            job.model_used = model_used
            job.ai_assisted = ai_assisted
            job.overall_risk_level = overall_risk_level
            job.overall_risk_score = overall_risk_score
            job.executive_summary = executive_summary
            job.network_exposure_analysis = network_exposure_analysis
            job.network_traffic_analysis = network_traffic_analysis
            job.endpoint_security_analysis = endpoint_security_analysis
            job.limitations_notes = limitations_notes
            job.completed_at = now_dt
            job.error_message = None
            s.commit()

            # Re-running an analysis (e.g. after a prior partial failure, or the
            # analyst re-approving the same job) must not collide with findings
            # already stored under this analysis_id's finding_id sequence.
            s.query(AIFinding).filter(
                AIFinding.analysis_id == analysis_id,
                AIFinding.organization_id == organization_id,
            ).delete(synchronize_session=False)
            s.commit()

            saved_findings: List[Dict[str, Any]] = []
            for idx, item in enumerate(findings):
                f_id = f"{analysis_id}-F{idx + 1:02d}"
                f_row = AIFinding(
                    finding_id=f_id,
                    analysis_id=analysis_id,
                    organization_id=organization_id,
                    domain=str(item.get("domain", "OVERALL_RISK"))[:64],
                    title=str(item.get("title", "Security Observation"))[:240],
                    severity=str(item.get("severity", "MEDIUM")).upper()[:32],
                    finding_classification=str(
                        item.get("finding_classification", "OBSERVED_FACT")
                    ).upper()[:32],
                    affected_asset=str(item.get("affected_asset", "Scoped Network"))[:160],
                    evidence_from_scan=str(
                        item.get("evidence_from_scan", "Collected telemetry evidence")
                    ),
                    explanation=str(item.get("explanation", "")),
                    business_impact=str(item.get("business_impact", "")),
                    recommended_remediation=str(item.get("recommended_remediation", "")),
                    confidence_level=str(item.get("confidence_level", "HIGH")).upper()[:32],
                    mitre_technique=str(
                        item.get("mitre_technique") or "None (Not Applicable)"
                    )[:120],
                    is_demo=bool(job.contains_demo_data),
                    created_at=now_dt,
                )
                s.add(f_row)
                s.commit()
                s.refresh(f_row)
                saved_findings.append(self._serialize_ai_finding(f_row))

            s.refresh(job)
            out = self._serialize_ai_job(job)
            out["findings"] = saved_findings
            return out

    def mark_ai_job_failed(
        self, analysis_id: str, error_msg: str, approved_by: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            job = (
                s.query(AIAnalysisJob)
                .filter(AIAnalysisJob.analysis_id == analysis_id)
                .first()
            )
            if not job:
                return None
            if approved_by:
                job.data_approved = True
                job.approved_by = approved_by
                job.approved_at = now_dt
            job.status = "FAILED"
            job.error_message = error_msg
            job.completed_at = now_dt
            s.commit()
            s.refresh(job)
            out = self._serialize_ai_job(job)
            out["findings"] = []
            return out

    def append_ai_qa_entry(
        self,
        analysis_id: str,
        question: str,
        answer: str,
        asked_by: str,
        ai_provider: str,
        organization_id: int = 1,
    ) -> Optional[Dict[str, Any]]:
        now_iso = _format_utc_iso(utc_now())
        with self.SessionLocal() as s:
            job = (
                s.query(AIAnalysisJob)
                .filter(
                    AIAnalysisJob.analysis_id == analysis_id,
                    AIAnalysisJob.organization_id == organization_id,
                )
                .first()
            )
            if not job:
                return None
            history = _safe_json_loads(job.qa_history_json, [])
            entry = {
                "question": question,
                "answer": answer,
                "asked_by": asked_by,
                "ai_provider": ai_provider,
                "asked_at": now_iso,
            }
            history.append(entry)
            job.qa_history_json = json.dumps(history)
            s.commit()
            s.refresh(job)
            return entry

    def get_ai_analysis_job(
        self, analysis_id: str, organization_id: int = 1
    ) -> Optional[Dict[str, Any]]:
        with self.SessionLocal() as s:
            job = (
                s.query(AIAnalysisJob)
                .filter(
                    AIAnalysisJob.analysis_id == analysis_id,
                    AIAnalysisJob.organization_id == organization_id,
                )
                .first()
            )
            if not job:
                return None
            findings = (
                s.query(AIFinding)
                .filter(AIFinding.analysis_id == analysis_id)
                .order_by(AIFinding.id.asc())
                .all()
            )
            out = self._serialize_ai_job(job)
            out["findings"] = [self._serialize_ai_finding(f) for f in findings]
            return out

    def list_ai_analysis_jobs(
        self, organization_id: int = 1, limit: int = 30
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            rows = (
                s.query(AIAnalysisJob)
                .filter(AIAnalysisJob.organization_id == organization_id)
                .order_by(AIAnalysisJob.created_at.desc(), AIAnalysisJob.id.desc())
                .limit(limit)
                .all()
            )
            out = []
            for j in rows:
                d = self._serialize_ai_job(j)
                findings = (
                    s.query(AIFinding)
                    .filter(AIFinding.analysis_id == j.analysis_id)
                    .order_by(AIFinding.id.asc())
                    .all()
                )
                d["findings"] = [self._serialize_ai_finding(f) for f in findings]
                out.append(d)
            return out

    # -----------------------------------------------------------------------
    # 9. Security Reports
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_report(r: SecurityReport) -> Dict[str, Any]:
        return {
            "id": r.id,
            "report_id": r.report_id,
            "organization_id": int(r.organization_id or 1),
            "scan_id": r.scan_id,
            "analysis_id": r.analysis_id,
            "title": r.title,
            "assessment_scope": r.assessment_scope,
            "data_sources_used": [
                x.strip() for x in (r.data_sources_used or "").split(",") if x.strip()
            ],
            "ai_assisted": bool(r.ai_assisted),
            "monitoring_data_mode": r.monitoring_data_mode,
            "overall_posture": r.overall_posture,
            "risk_score": int(r.risk_score or 0),
            "severity_counts": {
                "CRITICAL": int(r.critical_count or 0),
                "HIGH": int(r.high_count or 0),
                "MEDIUM": int(r.medium_count or 0),
                "LOW": int(r.low_count or 0),
                "INFORMATIONAL": int(r.info_count or 0),
            },
            "sections": _safe_json_loads(r.report_sections_json, {}),
            "created_by": r.created_by,
            "created_at": _format_utc_iso(r.created_at),
        }

    def create_security_report(
        self,
        report_id: str,
        title: str,
        scan_id: Optional[str],
        analysis_id: Optional[str],
        assessment_scope: str,
        data_sources_used: List[str],
        ai_assisted: bool,
        monitoring_data_mode: str,
        overall_posture: str,
        risk_score: int,
        severity_counts: Dict[str, int],
        sections: Dict[str, Any],
        created_by: str,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        now_dt = utc_now()
        with self.SessionLocal() as s:
            rep = SecurityReport(
                report_id=report_id,
                organization_id=organization_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                title=title[:240],
                assessment_scope=assessment_scope,
                data_sources_used=",".join(data_sources_used)[:240],
                ai_assisted=ai_assisted,
                monitoring_data_mode=monitoring_data_mode[:32],
                overall_posture=overall_posture[:64],
                risk_score=risk_score,
                critical_count=int(severity_counts.get("CRITICAL", 0)),
                high_count=int(severity_counts.get("HIGH", 0)),
                medium_count=int(severity_counts.get("MEDIUM", 0)),
                low_count=int(severity_counts.get("LOW", 0)),
                info_count=int(severity_counts.get("INFORMATIONAL", 0)),
                report_sections_json=json.dumps(sections),
                created_by=created_by[:120],
                created_at=now_dt,
            )
            s.add(rep)
            s.commit()
            s.refresh(rep)
            return self._serialize_report(rep)

    def get_security_report(
        self, report_id: str, organization_id: int = 1
    ) -> Optional[Dict[str, Any]]:
        with self.SessionLocal() as s:
            rep = (
                s.query(SecurityReport)
                .filter(
                    SecurityReport.report_id == report_id,
                    SecurityReport.organization_id == organization_id,
                )
                .first()
            )
            return self._serialize_report(rep) if rep else None

    def list_security_reports(
        self, organization_id: int = 1, limit: int = 50
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            rows = (
                s.query(SecurityReport)
                .filter(SecurityReport.organization_id == organization_id)
                .order_by(SecurityReport.created_at.desc(), SecurityReport.id.desc())
                .limit(limit)
                .all()
            )
            return [self._serialize_report(r) for r in rows]

    # -----------------------------------------------------------------------
    # 10. System Activity & Audit Logs
    # -----------------------------------------------------------------------
    @staticmethod
    def _serialize_activity_log(r: SystemActivityLog) -> Dict[str, Any]:
        return {
            "id": r.id,
            "organization_id": int(getattr(r, "organization_id", 1) or 1),
            "actor": r.actor,
            "action": r.action,
            "category": r.category,
            "target": r.target,
            "status": r.status,
            "details": r.details or "",
            "ip_hash": r.ip_hash,
            "created_at": _format_utc_iso(r.created_at),
        }

    def log_activity(
        self,
        actor: str,
        action: str,
        category: str = "SECURITY",
        target: Optional[str] = None,
        status: str = "SUCCESS",
        details: Optional[str] = None,
        ip_hash: Optional[str] = None,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        with self.SessionLocal() as s:
            entry = SystemActivityLog(
                organization_id=organization_id,
                actor=actor[:120],
                action=action[:120],
                category=category[:64],
                target=target[:160] if target else None,
                status=status[:32],
                details=details,
                ip_hash=ip_hash[:64] if ip_hash else None,
                created_at=utc_now(),
            )
            s.add(entry)
            s.commit()
            s.refresh(entry)
            return self._serialize_activity_log(entry)

    def list_activity_logs(
        self, limit: int = 40, organization_id: int = 1
    ) -> List[Dict[str, Any]]:
        with self.SessionLocal() as s:
            rows = (
                s.query(SystemActivityLog)
                .filter(SystemActivityLog.organization_id == organization_id)
                .order_by(SystemActivityLog.id.desc())
                .limit(limit)
                .all()
            )
            return [self._serialize_activity_log(r) for r in rows]


db_repo = DatabaseRepository(settings.database_url)
