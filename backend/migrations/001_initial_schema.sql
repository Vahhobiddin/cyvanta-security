-- =============================================================================
-- CYVANTA SECURITY — PostgreSQL Schema Migration (001_initial_schema.sql)
-- Complete Schema for Users, Organizations, Authorized Assets, Assessment Scopes,
-- Scan Jobs, Scan Results, Monitoring Sensors, Network Telemetry, Wazuh Alerts,
-- AI Analysis Jobs, AI Findings, Security Reports, Audit Logs & Contact Inquiries
-- =============================================================================

CREATE TABLE IF NOT EXISTS organizations (
    id SERIAL PRIMARY KEY,
    org_code VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(160) NOT NULL,
    sector VARCHAR(120) NOT NULL DEFAULT 'Technology & Enterprise',
    region VARCHAR(120) NOT NULL DEFAULT 'Uzbekistan & Central Asia',
    allowed_cidr_ranges TEXT NOT NULL DEFAULT '127.0.0.1/32,10.20.1.0/24,10.20.2.0/24,192.168.1.0/24',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admin_users (
    id SERIAL PRIMARY KEY,
    organization_id INTEGER NOT NULL DEFAULT 1,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(160) NOT NULL UNIQUE,
    password_hash VARCHAR(256) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'superadmin',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS contact_inquiries (
    id SERIAL PRIMARY KEY,
    inquiry_id VARCHAR(32) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    company_name VARCHAR(160) NOT NULL,
    business_email VARCHAR(160) NOT NULL,
    service_of_interest VARCHAR(120) NOT NULL,
    message TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'NEW',
    admin_notes TEXT,
    client_ip_hash VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_contact_inquiries_status ON contact_inquiries(status);
CREATE INDEX IF NOT EXISTS idx_contact_inquiries_created_at ON contact_inquiries(created_at DESC);

CREATE TABLE IF NOT EXISTS authorized_assets (
    id SERIAL PRIMARY KEY,
    asset_id VARCHAR(64) NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL DEFAULT 1,
    hostname VARCHAR(160) NOT NULL,
    ip_address VARCHAR(64) NOT NULL,
    asset_type VARCHAR(64) NOT NULL DEFAULT 'SERVER',
    os_family VARCHAR(120) NOT NULL DEFAULT 'Linux / Unknown',
    criticality VARCHAR(32) NOT NULL DEFAULT 'HIGH',
    environment VARCHAR(64) NOT NULL DEFAULT 'LAB',
    owner_confirmed BOOLEAN NOT NULL DEFAULT TRUE,
    authorized_by VARCHAR(120) NOT NULL DEFAULT 'admin',
    discovered_via VARCHAR(64) NOT NULL DEFAULT 'MANUAL',
    open_ports_json TEXT NOT NULL DEFAULT '[]',
    services_json TEXT NOT NULL DEFAULT '[]',
    exposure_level VARCHAR(32) NOT NULL DEFAULT 'LOW',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_authorized_assets_ip ON authorized_assets(ip_address);

CREATE TABLE IF NOT EXISTS assessment_scopes (
    id SERIAL PRIMARY KEY,
    scope_id VARCHAR(64) NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL DEFAULT 1,
    name VARCHAR(160) NOT NULL,
    description TEXT,
    target_cidr_allowlist TEXT NOT NULL,
    authorized_targets TEXT NOT NULL,
    environment_type VARCHAR(64) NOT NULL DEFAULT 'AUTHORIZED_LAB',
    ownership_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    authorized_by VARCHAR(120) NOT NULL,
    authorization_statement TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    approved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id SERIAL PRIMARY KEY,
    scan_id VARCHAR(64) NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL DEFAULT 1,
    scope_id VARCHAR(64) NOT NULL,
    profile VARCHAR(64) NOT NULL,
    targets TEXT NOT NULL,
    ownership_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_reference VARCHAR(256),
    initiated_by VARCHAR(120) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'QUEUED',
    progress_pct INTEGER NOT NULL DEFAULT 0,
    status_message TEXT,
    command_summary VARCHAR(512),
    hosts_scanned INTEGER NOT NULL DEFAULT 0,
    hosts_up INTEGER NOT NULL DEFAULT 0,
    open_ports_count INTEGER NOT NULL DEFAULT 0,
    exposure_findings_count INTEGER NOT NULL DEFAULT 0,
    execution_mode VARCHAR(32) NOT NULL DEFAULT 'LIVE_NMAP',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    error_message TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_created_at ON scan_jobs(created_at DESC);

CREATE TABLE IF NOT EXISTS scan_results (
    id SERIAL PRIMARY KEY,
    result_id VARCHAR(64) NOT NULL UNIQUE,
    scan_id VARCHAR(64) NOT NULL,
    organization_id INTEGER NOT NULL DEFAULT 1,
    host_ip VARCHAR(64) NOT NULL,
    hostname VARCHAR(160),
    host_status VARCHAR(32) NOT NULL DEFAULT 'up',
    os_detected VARCHAR(160),
    latency_ms INTEGER,
    open_ports_count INTEGER NOT NULL DEFAULT 0,
    ports_json TEXT NOT NULL DEFAULT '[]',
    services_json TEXT NOT NULL DEFAULT '[]',
    exposure_flags_json TEXT NOT NULL DEFAULT '[]',
    risk_level VARCHAR(32) NOT NULL DEFAULT 'LOW',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_host_ip ON scan_results(host_ip);

CREATE TABLE IF NOT EXISTS security_alerts (
    id SERIAL PRIMARY KEY,
    alert_id VARCHAR(64) NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL DEFAULT 1,
    source VARCHAR(32) NOT NULL,
    rule_id VARCHAR(64),
    severity VARCHAR(24) NOT NULL,
    severity_level INTEGER NOT NULL DEFAULT 3,
    agent_id VARCHAR(64),
    agent_name VARCHAR(120) NOT NULL,
    agent_ip VARCHAR(64),
    mitre_technique VARCHAR(120),
    description TEXT NOT NULL,
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    event_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_alerts_severity ON security_alerts(severity);
CREATE INDEX IF NOT EXISTS idx_security_alerts_timestamp ON security_alerts(event_timestamp DESC);

CREATE TABLE IF NOT EXISTS monitoring_sensors (
    id SERIAL PRIMARY KEY,
    sensor_id VARCHAR(64) NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL DEFAULT 1,
    name VARCHAR(120) NOT NULL,
    sensor_type VARCHAR(64) NOT NULL DEFAULT 'TSHARK_PASSIVE',
    network_scope VARCHAR(160) NOT NULL,
    interface_name VARCHAR(64) NOT NULL,
    collection_interval_seconds INTEGER NOT NULL DEFAULT 5,
    status VARCHAR(32) NOT NULL DEFAULT 'DISCONNECTED',
    is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    packets_processed INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_at TIMESTAMPTZ,
    last_event_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS network_telemetry_events (
    id SERIAL PRIMARY KEY,
    sensor_id VARCHAR(64) NOT NULL,
    organization_id INTEGER NOT NULL DEFAULT 1,
    protocol VARCHAR(32) NOT NULL,
    src_ip VARCHAR(64) NOT NULL,
    dst_ip VARCHAR(64) NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    packet_count INTEGER NOT NULL DEFAULT 1,
    byte_count INTEGER NOT NULL DEFAULT 0,
    flow_duration_ms INTEGER NOT NULL DEFAULT 0,
    dns_query VARCHAR(255),
    dns_rcode VARCHAR(64),
    connection_status VARCHAR(32) DEFAULT 'OBSERVED',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_telemetry_protocol ON network_telemetry_events(protocol);
CREATE INDEX IF NOT EXISTS idx_telemetry_captured_at ON network_telemetry_events(captured_at DESC);

CREATE TABLE IF NOT EXISTS ai_analysis_jobs (
    id SERIAL PRIMARY KEY,
    analysis_id VARCHAR(64) NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL DEFAULT 1,
    scan_id VARCHAR(64),
    title VARCHAR(200) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING_APPROVAL',
    include_nmap BOOLEAN NOT NULL DEFAULT TRUE,
    include_tshark BOOLEAN NOT NULL DEFAULT TRUE,
    include_wazuh BOOLEAN NOT NULL DEFAULT TRUE,
    sanitized_evidence_json TEXT NOT NULL DEFAULT '{}',
    evidence_hash VARCHAR(64),
    data_approved BOOLEAN NOT NULL DEFAULT FALSE,
    approved_by VARCHAR(120),
    approved_at TIMESTAMPTZ,
    requested_by VARCHAR(120) NOT NULL,
    ai_provider VARCHAR(64) NOT NULL DEFAULT 'GOOGLE_GEMINI',
    model_used VARCHAR(64) NOT NULL DEFAULT 'gemini-2.5-flash',
    overall_risk_level VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    overall_risk_score INTEGER NOT NULL DEFAULT 0,
    executive_summary TEXT,
    network_exposure_analysis TEXT,
    network_traffic_analysis TEXT,
    endpoint_security_analysis TEXT,
    limitations_notes TEXT,
    qa_history_json TEXT NOT NULL DEFAULT '[]',
    contains_demo_data BOOLEAN NOT NULL DEFAULT FALSE,
    ai_assisted BOOLEAN NOT NULL DEFAULT TRUE,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_ai_analysis_jobs_created_at ON ai_analysis_jobs(created_at DESC);

CREATE TABLE IF NOT EXISTS ai_findings (
    id SERIAL PRIMARY KEY,
    finding_id VARCHAR(64) NOT NULL UNIQUE,
    analysis_id VARCHAR(64) NOT NULL,
    organization_id INTEGER NOT NULL DEFAULT 1,
    domain VARCHAR(64) NOT NULL,
    title VARCHAR(240) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    finding_classification VARCHAR(32) NOT NULL DEFAULT 'OBSERVED_FACT',
    affected_asset VARCHAR(160) NOT NULL,
    evidence_from_scan TEXT NOT NULL,
    explanation TEXT NOT NULL,
    business_impact TEXT NOT NULL,
    recommended_remediation TEXT NOT NULL,
    confidence_level VARCHAR(32) NOT NULL DEFAULT 'HIGH',
    mitre_technique VARCHAR(120),
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_findings_analysis_id ON ai_findings(analysis_id);
CREATE INDEX IF NOT EXISTS idx_ai_findings_severity ON ai_findings(severity);

CREATE TABLE IF NOT EXISTS security_reports (
    id SERIAL PRIMARY KEY,
    report_id VARCHAR(64) NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL DEFAULT 1,
    scan_id VARCHAR(64),
    analysis_id VARCHAR(64),
    title VARCHAR(240) NOT NULL,
    assessment_scope TEXT NOT NULL,
    data_sources_used VARCHAR(240) NOT NULL,
    ai_assisted BOOLEAN NOT NULL DEFAULT TRUE,
    monitoring_data_mode VARCHAR(32) NOT NULL DEFAULT 'LIVE',
    overall_posture VARCHAR(64) NOT NULL DEFAULT 'MODERATE RISK',
    risk_score INTEGER NOT NULL DEFAULT 50,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    report_sections_json TEXT NOT NULL DEFAULT '{}',
    created_by VARCHAR(120) NOT NULL DEFAULT 'admin',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_reports_created_at ON security_reports(created_at DESC);

CREATE TABLE IF NOT EXISTS system_activity_logs (
    id SERIAL PRIMARY KEY,
    organization_id INTEGER NOT NULL DEFAULT 1,
    actor VARCHAR(120) NOT NULL,
    action VARCHAR(120) NOT NULL,
    category VARCHAR(64) NOT NULL DEFAULT 'SECURITY',
    target VARCHAR(160),
    status VARCHAR(32) NOT NULL DEFAULT 'SUCCESS',
    details TEXT,
    ip_hash VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_activity_logs_created_at ON system_activity_logs(created_at DESC);
