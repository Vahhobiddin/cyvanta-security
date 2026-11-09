"""
SECURITY ASSESSMENT ORCHESTRATOR for CYVANTA SECURITY.

Coordinates the end-to-end platform data pipeline:
  1. Nmap Integration (authorized asset discovery, service inventory, exposure flags)
  2. TShark Integration (passive network traffic metadata & DNS/flow statistics)
  3. Wazuh Integration (endpoint agent status & real OpenSearch security alerts)
  4. Normalized Security Data assembly & sanitization
  5. Google Gemini AI Analysis Engine (with analyst approval gate)
  6. Risk Scoring, Findings, and 11-Section Security Report generation
  7. PostgreSQL persistence & real-time WebSocket progress notifications
"""
from datetime import datetime, timezone
import secrets
from typing import Any, Callable, Coroutine, Dict, List, Optional

from .config import settings
from .database import db_repo
from .integrations.gemini_analyst import (
    answer_analyst_followup_question,
    build_normalized_sanitized_evidence,
    get_gemini_integration_status,
    run_gemini_security_analysis,
)
from .integrations.nmap_scanner import (
    SCAN_PROFILES,
    execute_authorized_nmap_scan,
    get_nmap_integration_status,
    validate_and_authorize_targets,
)
from .integrations.report_generator import (
    assemble_11_section_report,
    compare_security_reports,
    render_security_report_pdf,
)
from .integrations.tshark_sensor import get_sensor_integration_status
from .integrations.wazuh import wazuh_client


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z"


class SecurityAssessmentOrchestrator:
    """
    Central orchestrator connecting Nmap, TShark, Wazuh, Google Gemini AI,
    and Report Generation over PostgreSQL.
    """

    def get_security_overview_summary(
        self, organization_id: int = 1
    ) -> Dict[str, Any]:
        """
        Builds the unified Security Overview dashboard state:
        - Overall security posture & risk score
        - Active authorized assets
        - Recent Nmap assessments
        - Critical & High-risk findings counts
        - Real-time connection status for Nmap, TShark, Wazuh ("WAZUH NOT CONNECTED" if unavailable), and Gemini AI
        """
        nmap_status = get_nmap_integration_status()
        wazuh_status = wazuh_client.get_status_summary()
        sensor_status = get_sensor_integration_status(include_demo_fallback=True)
        gemini_status = get_gemini_integration_status()

        assets = db_repo.list_authorized_assets(
            organization_id=organization_id, include_demo=True, limit=100
        )
        scans = db_repo.list_scan_jobs(organization_id=organization_id, limit=15)
        ai_jobs = db_repo.list_ai_analysis_jobs(
            organization_id=organization_id, limit=15
        )
        reports = db_repo.list_security_reports(
            organization_id=organization_id, limit=15
        )
        alerts = db_repo.list_security_alerts(
            include_demo=bool(settings.demo_mode_enabled), limit=100
        )

        # Compute Critical and High-Risk Findings from latest completed AI analysis + Wazuh alerts + Nmap exposure flags
        latest_completed_ai = next(
            (j for j in ai_jobs if j.get("status") == "COMPLETED"), None
        )
        if latest_completed_ai:
            findings = latest_completed_ai.get("findings", [])
            crit_findings = sum(
                1 for f in findings if f.get("severity") == "CRITICAL"
            )
            high_findings = sum(1 for f in findings if f.get("severity") == "HIGH")
            med_findings = sum(1 for f in findings if f.get("severity") == "MEDIUM")
            low_findings = sum(1 for f in findings if f.get("severity") == "LOW")
            posture_level = latest_completed_ai.get("overall_risk_level", "MODERATE")
            posture_score = int(latest_completed_ai.get("overall_risk_score", 35))
        else:
            crit_alerts = sum(1 for a in alerts if a.get("severity") == "CRITICAL")
            high_alerts = sum(1 for a in alerts if a.get("severity") == "HIGH")
            exp_hosts = sum(
                1 for a in assets if a.get("exposure_level") in ("CRITICAL", "HIGH")
            )
            crit_findings = crit_alerts
            high_findings = high_alerts + exp_hosts
            med_findings = sum(1 for a in alerts if a.get("severity") == "MEDIUM")
            low_findings = sum(1 for a in alerts if a.get("severity") == "LOW")
            posture_score = min(
                100, max(10, crit_findings * 25 + high_findings * 12 + med_findings * 5)
            )
            posture_level = (
                "CRITICAL"
                if crit_findings > 0
                else ("HIGH" if high_findings > 0 else "LOW")
            )

        return {
            "timestamp": _utc_now_iso(),
            "overall_security_posture": {
                "risk_level": posture_level,
                "risk_score": posture_score,
                "critical_findings": crit_findings,
                "high_risk_findings": high_findings,
                "medium_risk_findings": med_findings,
                "low_risk_findings": low_findings,
            },
            "active_assets_count": len(assets),
            "active_assets": assets[:15],
            "recent_assessments_count": len(scans),
            "recent_assessments": scans[:8],
            "recent_ai_analyses": ai_jobs[:5],
            "recent_reports": reports[:5],
            "integrations": {
                "nmap": nmap_status,
                "tshark": sensor_status,
                "wazuh": wazuh_status,
                "gemini": gemini_status,
            },
        }

    def enqueue_authorized_nmap_scan(
        self,
        scope_id: str,
        profile: str,
        raw_targets: List[str],
        ownership_confirmed: bool,
        authorization_reference: str,
        initiated_by: str,
        use_demo_dataset: bool = False,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        """
        Validates target scope, allowlist, and ownership confirmation, then creates
        a `QUEUED` ScanJob in PostgreSQL for background execution.
        """
        if profile not in SCAN_PROFILES:
            raise ValueError(
                f"Invalid scan profile '{profile}'. Must be one of: {', '.join(SCAN_PROFILES.keys())}"
            )

        scope = db_repo.get_assessment_scope(
            scope_id=scope_id, organization_id=organization_id
        )
        scope_cidrs = scope.get("target_cidr_allowlist") if scope else None

        validated_targets, _host_count = validate_and_authorize_targets(
            raw_targets=raw_targets,
            ownership_confirmed=ownership_confirmed,
            scope_cidrs=scope_cidrs,
        )

        if not use_demo_dataset and not settings.nmap_enabled:
            raise PermissionError(
                "Live Nmap scanning is disabled until configured (NMAP_ENABLED=false). "
                "Set NMAP_ENABLED=true in .env after verifying Nmap installation, or select 'Controlled Lab Demo Scan'."
            )

        date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
        scan_id = f"SCAN-{date_str}-{secrets.token_hex(2).upper()}"
        exec_mode = "DEMO_CONTROLLED_XML" if use_demo_dataset else "LIVE_NMAP"

        job = db_repo.create_scan_job(
            scan_id=scan_id,
            scope_id=scope_id,
            profile=profile,
            targets=validated_targets,
            ownership_confirmed=ownership_confirmed,
            authorization_reference=authorization_reference,
            initiated_by=initiated_by,
            execution_mode=exec_mode,
            is_demo=use_demo_dataset,
            organization_id=organization_id,
        )
        return job

    async def run_background_nmap_scan_job(
        self,
        scan_id: str,
        organization_id: int = 1,
        ws_broadcast: Optional[
            Callable[[Dict[str, Any]], Coroutine[Any, Any, None]]
        ] = None,
    ) -> None:
        """
        Executes the queued Nmap scan asynchronously in the background and streams
        progress updates to PostgreSQL and connected WebSocket clients.
        """
        job = db_repo.get_scan_job(scan_id, organization_id=organization_id)
        if not job:
            return

        async def _report_progress(pct: int, msg: str) -> None:
            db_repo.update_scan_job_progress(
                scan_id=scan_id,
                status_val="RUNNING",
                progress_pct=pct,
                status_message=msg,
            )
            if ws_broadcast:
                await ws_broadcast(
                    {
                        "event": "SCAN_PROGRESS_UPDATE",
                        "scan_id": scan_id,
                        "status": "RUNNING",
                        "progress_pct": pct,
                        "message": msg,
                        "timestamp": _utc_now_iso(),
                    }
                )

        try:
            await _report_progress(15, "Initializing Nmap scan worker...")
            scan_output = await execute_authorized_nmap_scan(
                profile_code=job["profile"],
                validated_targets=job["targets"],
                use_demo_dataset=bool(job.get("is_demo", False)),
                progress_callback=_report_progress,
            )

            db_repo.save_scan_results(
                scan_id=scan_id,
                host_records=scan_output["hosts"],
                organization_id=organization_id,
                is_demo=bool(scan_output.get("is_demo", False)),
            )

            done_msg = (
                f"Scan completed: {scan_output['hosts_up']} host(s) up, "
                f"{scan_output['total_open_ports']} open port(s), "
                f"{scan_output['total_exposure_findings']} exposure flag(s)."
            )
            db_repo.update_scan_job_progress(
                scan_id=scan_id,
                status_val="COMPLETED",
                progress_pct=100,
                status_message=done_msg,
                command_summary=scan_output.get("command_summary", ""),
                hosts_scanned=scan_output["hosts_scanned"],
                hosts_up=scan_output["hosts_up"],
                open_ports_count=scan_output["total_open_ports"],
                exposure_findings_count=scan_output["total_exposure_findings"],
            )
            db_repo.log_activity(
                actor=job["initiated_by"],
                action="NMAP_SCAN_COMPLETED",
                category="ASSESSMENT",
                target=scan_id,
                status="SUCCESS",
                details=done_msg,
                organization_id=organization_id,
            )
            if ws_broadcast:
                await ws_broadcast(
                    {
                        "event": "SCAN_COMPLETED",
                        "scan_id": scan_id,
                        "status": "COMPLETED",
                        "progress_pct": 100,
                        "hosts_up": scan_output["hosts_up"],
                        "open_ports_count": scan_output["total_open_ports"],
                        "message": done_msg,
                        "timestamp": _utc_now_iso(),
                    }
                )
        except Exception as exc:
            err_str = str(exc)[:300]
            db_repo.update_scan_job_progress(
                scan_id=scan_id,
                status_val="FAILED",
                progress_pct=100,
                status_message=f"Scan failed: {err_str}",
                error_message=err_str,
            )
            db_repo.log_activity(
                actor=job["initiated_by"],
                action="NMAP_SCAN_FAILED",
                category="ASSESSMENT",
                target=scan_id,
                status="FAILURE",
                details=err_str,
                organization_id=organization_id,
            )
            if ws_broadcast:
                await ws_broadcast(
                    {
                        "event": "SCAN_FAILED",
                        "scan_id": scan_id,
                        "status": "FAILED",
                        "error": err_str,
                        "timestamp": _utc_now_iso(),
                    }
                )

    def prepare_ai_analysis_for_approval(
        self,
        title: str,
        scan_id: Optional[str],
        include_nmap: bool,
        include_tshark: bool,
        include_wazuh: bool,
        include_demo_data: bool,
        requested_by: str,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        """
        Step 1 of AI Security Analyst workflow:
        Gathers and sanitizes evidence from Nmap, TShark, and Wazuh, then saves
        an `AIAnalysisJob` in `PENDING_APPROVAL` status so the analyst can review
        and approve the exact payload before sending it to Google Gemini.
        """
        scan_job = None
        if include_nmap:
            if scan_id:
                scan_job = db_repo.get_scan_job(
                    scan_id, organization_id=organization_id
                )
            else:
                scans = db_repo.list_scan_jobs(
                    organization_id=organization_id, limit=5
                )
                scan_job = next(
                    (s for s in scans if s.get("status") == "COMPLETED"), None
                )

        telemetry_events = (
            db_repo.list_recent_telemetry_events(
                limit=30, include_demo=include_demo_data
            )
            if include_tshark
            else []
        )
        protocol_stats = (
            db_repo.get_live_protocol_stats(include_demo=include_demo_data)
            if include_tshark
            else []
        )
        wazuh_status = wazuh_client.get_status_summary()
        wazuh_alerts = (
            db_repo.list_security_alerts(
                include_demo=include_demo_data, limit=30
            )
            if include_wazuh
            else []
        )

        evidence_bundle = build_normalized_sanitized_evidence(
            scan_job=scan_job,
            telemetry_events=telemetry_events,
            protocol_stats=protocol_stats,
            wazuh_alerts=wazuh_alerts,
            wazuh_status=wazuh_status,
            include_nmap=include_nmap,
            include_tshark=include_tshark,
            include_wazuh=include_wazuh,
        )

        date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
        analysis_id = f"AI-{date_str}-{secrets.token_hex(2).upper()}"

        return db_repo.create_ai_analysis_job(
            analysis_id=analysis_id,
            title=title,
            scan_id=scan_job.get("scan_id") if scan_job else scan_id,
            include_nmap=include_nmap,
            include_tshark=include_tshark,
            include_wazuh=include_wazuh,
            sanitized_evidence=evidence_bundle,
            evidence_hash=evidence_bundle.get("evidence_sha256", ""),
            requested_by=requested_by,
            contains_demo_data=bool(evidence_bundle.get("contains_demo_data", False)),
            organization_id=organization_id,
        )

    async def approve_and_execute_ai_analysis(
        self,
        analysis_id: str,
        approved_by: str,
        data_approved: bool,
        allow_offline_fallback: bool = False,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        """
        Step 2 of AI Security Analyst workflow:
        Verifies analyst approval of the sanitized data payload, then runs the
        Google Gemini analysis service and stores structured findings in PostgreSQL.
        """
        if not data_approved:
            raise ValueError(
                "Analyst must explicitly approve the sanitized evidence bundle (data_approved=true) before AI analysis."
            )

        job = db_repo.get_ai_analysis_job(
            analysis_id=analysis_id, organization_id=organization_id
        )
        if not job:
            raise LookupError(f"AI Analysis Job '{analysis_id}' not found.")

        try:
            ai_result = await run_gemini_security_analysis(
                sanitized_evidence=job["sanitized_evidence"],
                allow_offline_fallback=allow_offline_fallback,
            )
            completed = db_repo.approve_and_complete_ai_job(
                analysis_id=analysis_id,
                approved_by=approved_by,
                ai_provider=ai_result["ai_provider"],
                model_used=ai_result["model_used"],
                ai_assisted=bool(ai_result["ai_assisted"]),
                overall_risk_level=ai_result["overall_risk_level"],
                overall_risk_score=int(ai_result["overall_risk_score"]),
                executive_summary=ai_result["executive_summary"],
                network_exposure_analysis=ai_result["network_exposure_analysis"],
                network_traffic_analysis=ai_result["network_traffic_analysis"],
                endpoint_security_analysis=ai_result["endpoint_security_analysis"],
                limitations_notes=ai_result["limitations_notes"],
                findings=ai_result["findings"],
                organization_id=organization_id,
            )
            return completed or job
        except Exception as exc:
            db_repo.mark_ai_job_failed(
                analysis_id=analysis_id,
                error_msg=str(exc),
                approved_by=approved_by,
            )
            raise

    async def ask_ai_analyst_followup(
        self,
        analysis_id: str,
        question: str,
        asked_by: str,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        job = db_repo.get_ai_analysis_job(
            analysis_id=analysis_id, organization_id=organization_id
        )
        if not job:
            raise LookupError(f"AI Analysis Job '{analysis_id}' not found.")
        if not job.get("data_approved"):
            raise ValueError(
                "Evidence must be approved before submitting follow-up analyst queries."
            )

        ans = await answer_analyst_followup_question(
            question=question,
            sanitized_evidence=job["sanitized_evidence"],
            findings=job.get("findings", []),
            allow_offline_fallback=True,
        )
        entry = db_repo.append_ai_qa_entry(
            analysis_id=analysis_id,
            question=question,
            answer=ans["answer"],
            asked_by=asked_by,
            ai_provider=ans["ai_provider"],
            organization_id=organization_id,
        )
        return entry or ans

    def generate_and_store_security_report(
        self,
        title: str,
        scan_id: Optional[str],
        analysis_id: Optional[str],
        include_demo: bool,
        created_by: str,
        organization_id: int = 1,
    ) -> Dict[str, Any]:
        scan_job = (
            db_repo.get_scan_job(scan_id, organization_id=organization_id)
            if scan_id
            else None
        )
        ai_job = (
            db_repo.get_ai_analysis_job(analysis_id, organization_id=organization_id)
            if analysis_id
            else None
        )
        if not ai_job:
            ai_jobs = db_repo.list_ai_analysis_jobs(
                organization_id=organization_id, limit=5
            )
            ai_job = next(
                (j for j in ai_jobs if j.get("status") == "COMPLETED"), None
            )
        if not scan_job and ai_job and ai_job.get("scan_id"):
            scan_job = db_repo.get_scan_job(
                ai_job["scan_id"], organization_id=organization_id
            )

        assets = db_repo.list_authorized_assets(
            organization_id=organization_id, include_demo=include_demo, limit=50
        )
        telemetry_events = db_repo.list_recent_telemetry_events(
            limit=30, include_demo=include_demo
        )
        protocol_stats = db_repo.get_live_protocol_stats(include_demo=include_demo)
        wazuh_status = wazuh_client.get_status_summary()
        wazuh_alerts = db_repo.list_security_alerts(
            include_demo=include_demo, limit=30
        )

        date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
        report_id = f"REP-{date_str}-{secrets.token_hex(2).upper()}"

        assembled = assemble_11_section_report(
            report_id=report_id,
            title=title,
            scan_job=scan_job,
            ai_job=ai_job,
            assets=assets,
            telemetry_events=telemetry_events,
            protocol_stats=protocol_stats,
            wazuh_status=wazuh_status,
            wazuh_alerts=wazuh_alerts,
            created_by=created_by,
        )

        return db_repo.create_security_report(
            report_id=report_id,
            title=assembled["title"],
            scan_id=assembled["scan_id"],
            analysis_id=assembled["analysis_id"],
            assessment_scope=assembled["assessment_scope"],
            data_sources_used=assembled["data_sources_used"],
            ai_assisted=assembled["ai_assisted"],
            monitoring_data_mode=assembled["monitoring_data_mode"],
            overall_posture=assembled["overall_posture"],
            risk_score=assembled["risk_score"],
            severity_counts=assembled["severity_counts"],
            sections=assembled["sections"],
            created_by=created_by,
            organization_id=organization_id,
        )

    def export_report_pdf_bytes(
        self, report_id: str, organization_id: int = 1
    ) -> bytes:
        rep = db_repo.get_security_report(
            report_id=report_id, organization_id=organization_id
        )
        if not rep:
            raise LookupError(f"Security report '{report_id}' not found.")
        return render_security_report_pdf(rep)

    def compare_reports(
        self, base_report_id: str, target_report_id: str, organization_id: int = 1
    ) -> Dict[str, Any]:
        base_rep = db_repo.get_security_report(
            report_id=base_report_id, organization_id=organization_id
        )
        target_rep = db_repo.get_security_report(
            report_id=target_report_id, organization_id=organization_id
        )
        if not base_rep or not target_rep:
            raise LookupError("One or both report IDs could not be found.")
        return compare_security_reports(base_rep, target_rep)


orchestrator = SecurityAssessmentOrchestrator()
