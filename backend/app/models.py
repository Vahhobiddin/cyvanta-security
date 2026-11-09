"""
Database Models for CYVANTA SECURITY AI-Powered Assessment & Monitoring Platform.
Defines canonical SQLAlchemy ORM models for PostgreSQL across all 14 platform entities:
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
from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text
from sqlalchemy.orm import declarative_base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


Base = declarative_base()


# ---------------------------------------------------------------------------
# 1. Organizations (Multi-Tenant / Organization-Level Isolation)
# ---------------------------------------------------------------------------
class Organization(Base):
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, index=True)
    org_code = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(160), nullable=False)
    sector = Column(String(120), nullable=False, default="Technology & Enterprise")
    region = Column(String(120), nullable=False, default="Uzbekistan & Central Asia")
    allowed_cidr_ranges = Column(
        Text, nullable=False, default="127.0.0.1/32,10.20.1.0/24,10.20.2.0/24,192.168.1.0/24"
    )
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


# ---------------------------------------------------------------------------
# 2. Users (RBAC: superadmin, analyst, auditor)
# ---------------------------------------------------------------------------
class AdminUser(Base):
    __tablename__ = "admin_users"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(160), unique=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(32), nullable=False, default="superadmin")
    is_active = Column(Boolean, nullable=False, default=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


# Alias for clarity
User = AdminUser


# ---------------------------------------------------------------------------
# 3. Authorized Assets (Inventory of Confirmed Owned/Authorized Targets)
# ---------------------------------------------------------------------------
class AuthorizedAsset(Base):
    __tablename__ = "authorized_assets"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(String(64), unique=True, nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    hostname = Column(String(160), nullable=False)
    ip_address = Column(String(64), nullable=False, index=True)
    asset_type = Column(String(64), nullable=False, default="SERVER")
    os_family = Column(String(120), nullable=False, default="Linux / Unknown")
    criticality = Column(String(32), nullable=False, default="HIGH")
    environment = Column(String(64), nullable=False, default="LAB")
    owner_confirmed = Column(Boolean, nullable=False, default=True)
    authorized_by = Column(String(120), nullable=False, default="admin")
    discovered_via = Column(String(64), nullable=False, default="MANUAL")
    open_ports_json = Column(Text, nullable=False, default="[]")
    services_json = Column(Text, nullable=False, default="[]")
    exposure_level = Column(String(32), nullable=False, default="LOW")
    is_demo = Column(Boolean, nullable=False, default=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


# ---------------------------------------------------------------------------
# 4. Assessment Scopes (Target Allowlist & Ownership Confirmation)
# ---------------------------------------------------------------------------
class AssessmentScope(Base):
    __tablename__ = "assessment_scopes"

    id = Column(Integer, primary_key=True, index=True)
    scope_id = Column(String(64), unique=True, nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    name = Column(String(160), nullable=False)
    description = Column(Text, nullable=True)
    target_cidr_allowlist = Column(Text, nullable=False)
    authorized_targets = Column(Text, nullable=False)
    environment_type = Column(String(64), nullable=False, default="AUTHORIZED_LAB")
    ownership_confirmed = Column(Boolean, nullable=False, default=False)
    authorized_by = Column(String(120), nullable=False)
    authorization_statement = Column(Text, nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)
    approved_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


# ---------------------------------------------------------------------------
# 5. Scan Jobs (Background Nmap Assessment Jobs & Progress Tracking)
# ---------------------------------------------------------------------------
class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String(64), unique=True, nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    scope_id = Column(String(64), nullable=False, index=True)
    profile = Column(String(64), nullable=False, index=True)
    targets = Column(Text, nullable=False)
    ownership_confirmed = Column(Boolean, nullable=False, default=False)
    authorization_reference = Column(String(256), nullable=True)
    initiated_by = Column(String(120), nullable=False)
    status = Column(String(32), nullable=False, default="QUEUED", index=True)
    progress_pct = Column(Integer, nullable=False, default=0)
    status_message = Column(Text, nullable=True)
    command_summary = Column(String(512), nullable=True)
    hosts_scanned = Column(Integer, nullable=False, default=0)
    hosts_up = Column(Integer, nullable=False, default=0)
    open_ports_count = Column(Integer, nullable=False, default=0)
    exposure_findings_count = Column(Integer, nullable=False, default=0)
    execution_mode = Column(String(32), nullable=False, default="LIVE_NMAP")
    is_demo = Column(Boolean, nullable=False, default=False)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


# ---------------------------------------------------------------------------
# 6. Scan Results (Structured Host, Port, Service & Exposure Records)
# ---------------------------------------------------------------------------
class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    result_id = Column(String(64), unique=True, nullable=False, index=True)
    scan_id = Column(String(64), nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    host_ip = Column(String(64), nullable=False, index=True)
    hostname = Column(String(160), nullable=True)
    host_status = Column(String(32), nullable=False, default="up")
    os_detected = Column(String(160), nullable=True)
    latency_ms = Column(Integer, nullable=True)
    open_ports_count = Column(Integer, nullable=False, default=0)
    ports_json = Column(Text, nullable=False, default="[]")
    services_json = Column(Text, nullable=False, default="[]")
    exposure_flags_json = Column(Text, nullable=False, default="[]")
    risk_level = Column(String(32), nullable=False, default="LOW")
    is_demo = Column(Boolean, nullable=False, default=False)
    captured_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


# ---------------------------------------------------------------------------
# 7. Monitoring Sensors (Local TShark Passive Sensors)
# ---------------------------------------------------------------------------
class MonitoringSensor(Base):
    __tablename__ = "monitoring_sensors"

    id = Column(Integer, primary_key=True, index=True)
    sensor_id = Column(String(64), unique=True, nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    name = Column(String(120), nullable=False)
    sensor_type = Column(String(64), nullable=False, default="TSHARK_PASSIVE")
    network_scope = Column(String(160), nullable=False, default="Lab / Authorized Subnet")
    interface_name = Column(String(64), nullable=False, default="eth0")
    collection_interval_seconds = Column(Integer, nullable=False, default=5)
    status = Column(String(32), nullable=False, default="DISCONNECTED")
    is_enabled = Column(Boolean, nullable=False, default=False)
    packets_processed = Column(Integer, nullable=False, default=0)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    last_event_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


# ---------------------------------------------------------------------------
# 8. Network Telemetry Events (Sanitized TShark Packet/Flow Metadata)
# ---------------------------------------------------------------------------
class NetworkTelemetryEvent(Base):
    __tablename__ = "network_telemetry_events"

    id = Column(Integer, primary_key=True, index=True)
    sensor_id = Column(String(64), nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    protocol = Column(String(32), nullable=False, index=True)
    src_ip = Column(String(64), nullable=False)
    dst_ip = Column(String(64), nullable=False)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    packet_count = Column(Integer, nullable=False, default=1)
    byte_count = Column(Integer, nullable=False, default=0)
    flow_duration_ms = Column(Integer, nullable=False, default=0)
    dns_query = Column(String(255), nullable=True)
    dns_rcode = Column(String(64), nullable=True)
    connection_status = Column(String(32), nullable=True, default="OBSERVED")
    is_demo = Column(Boolean, nullable=False, default=False)
    captured_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


# ---------------------------------------------------------------------------
# 9. Wazuh Alerts / Security Alerts
# ---------------------------------------------------------------------------
class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), unique=True, nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    source = Column(String(32), nullable=False, index=True)  # WAZUH | SENSOR | DEMO
    rule_id = Column(String(64), nullable=True)
    severity = Column(String(24), nullable=False, index=True)  # CRITICAL | HIGH | MEDIUM | LOW
    severity_level = Column(Integer, nullable=False, default=3)
    agent_id = Column(String(64), nullable=True)
    agent_name = Column(String(120), nullable=False, index=True)
    agent_ip = Column(String(64), nullable=True)
    mitre_technique = Column(String(120), nullable=True)
    description = Column(Text, nullable=False)
    is_demo = Column(Boolean, nullable=False, default=False)
    event_timestamp = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


WazuhAlert = SecurityAlert


# ---------------------------------------------------------------------------
# 10. AI Analysis Jobs (Google Gemini Evidence Review, Approval Gate & Output)
# ---------------------------------------------------------------------------
class AIAnalysisJob(Base):
    __tablename__ = "ai_analysis_jobs"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String(64), unique=True, nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    scan_id = Column(String(64), nullable=True, index=True)
    title = Column(String(200), nullable=False)
    status = Column(
        String(32), nullable=False, default="PENDING_APPROVAL", index=True
    )  # PENDING_APPROVAL | APPROVED | RUNNING | COMPLETED | FAILED
    include_nmap = Column(Boolean, nullable=False, default=True)
    include_tshark = Column(Boolean, nullable=False, default=True)
    include_wazuh = Column(Boolean, nullable=False, default=True)
    sanitized_evidence_json = Column(Text, nullable=False, default="{}")
    evidence_hash = Column(String(64), nullable=True)
    data_approved = Column(Boolean, nullable=False, default=False)
    approved_by = Column(String(120), nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)
    requested_by = Column(String(120), nullable=False)
    ai_provider = Column(String(64), nullable=False, default="GOOGLE_GEMINI")
    model_used = Column(String(64), nullable=False, default="gemini-2.5-flash")
    overall_risk_level = Column(String(32), nullable=False, default="PENDING")
    overall_risk_score = Column(Integer, nullable=False, default=0)
    executive_summary = Column(Text, nullable=True)
    network_exposure_analysis = Column(Text, nullable=True)
    network_traffic_analysis = Column(Text, nullable=True)
    endpoint_security_analysis = Column(Text, nullable=True)
    limitations_notes = Column(Text, nullable=True)
    qa_history_json = Column(Text, nullable=False, default="[]")
    contains_demo_data = Column(Boolean, nullable=False, default=False)
    ai_assisted = Column(Boolean, nullable=False, default=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)


# ---------------------------------------------------------------------------
# 11. AI Findings (Individual Evidence-Backed Security Findings)
# ---------------------------------------------------------------------------
class AIFinding(Base):
    __tablename__ = "ai_findings"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String(64), unique=True, nullable=False, index=True)
    analysis_id = Column(String(64), nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    domain = Column(
        String(64), nullable=False, index=True
    )  # NETWORK_EXPOSURE | NETWORK_TRAFFIC | ENDPOINT_SECURITY | OVERALL_RISK
    title = Column(String(240), nullable=False)
    severity = Column(
        String(32), nullable=False, index=True
    )  # CRITICAL | HIGH | MEDIUM | LOW | INFORMATIONAL
    finding_classification = Column(
        String(32), nullable=False, default="OBSERVED_FACT"
    )  # OBSERVED_FACT | HYPOTHESIS
    affected_asset = Column(String(160), nullable=False)
    evidence_from_scan = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    business_impact = Column(Text, nullable=False)
    recommended_remediation = Column(Text, nullable=False)
    confidence_level = Column(String(32), nullable=False, default="HIGH")
    mitre_technique = Column(String(120), nullable=True)
    is_demo = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


# ---------------------------------------------------------------------------
# 12. Security Reports (Generated Comprehensive Reports & PDF Exports)
# ---------------------------------------------------------------------------
class SecurityReport(Base):
    __tablename__ = "security_reports"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(String(64), unique=True, nullable=False, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    scan_id = Column(String(64), nullable=True, index=True)
    analysis_id = Column(String(64), nullable=True, index=True)
    title = Column(String(240), nullable=False)
    assessment_scope = Column(Text, nullable=False)
    data_sources_used = Column(String(240), nullable=False)
    ai_assisted = Column(Boolean, nullable=False, default=True)
    monitoring_data_mode = Column(
        String(32), nullable=False, default="LIVE"
    )  # LIVE | DEMO | NONE
    overall_posture = Column(String(64), nullable=False, default="MODERATE RISK")
    risk_score = Column(Integer, nullable=False, default=50)
    critical_count = Column(Integer, nullable=False, default=0)
    high_count = Column(Integer, nullable=False, default=0)
    medium_count = Column(Integer, nullable=False, default=0)
    low_count = Column(Integer, nullable=False, default=0)
    info_count = Column(Integer, nullable=False, default=0)
    report_sections_json = Column(Text, nullable=False, default="{}")
    created_by = Column(String(120), nullable=False, default="admin")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


# ---------------------------------------------------------------------------
# 13. Audit Logs / System Activity Logs
# ---------------------------------------------------------------------------
class SystemActivityLog(Base):
    __tablename__ = "system_activity_logs"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, nullable=False, default=1, index=True)
    actor = Column(String(120), nullable=False, index=True)
    action = Column(String(120), nullable=False, index=True)
    category = Column(String(64), nullable=False, default="SECURITY")
    target = Column(String(160), nullable=True)
    status = Column(String(32), nullable=False, default="SUCCESS")
    details = Column(Text, nullable=True)
    ip_hash = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)


AuditLog = SystemActivityLog


# ---------------------------------------------------------------------------
# 14. Contact Inquiries (Corporate Website Inquiry Persistence)
# ---------------------------------------------------------------------------
class ContactInquiry(Base):
    __tablename__ = "contact_inquiries"

    id = Column(Integer, primary_key=True, index=True)
    inquiry_id = Column(String(32), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    company_name = Column(String(160), nullable=False)
    business_email = Column(String(160), nullable=False, index=True)
    service_of_interest = Column(String(120), nullable=False, index=True)
    message = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="NEW", index=True)
    admin_notes = Column(Text, nullable=True)
    client_ip_hash = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )
