"""
CYVANTA SECURITY — Professional Cybersecurity Assessment Report & PDF Exporter.

Builds structured 11-section security assessment reports and exports print-ready
PDF documents using ReportLab with executive charts, risk indicators, asset tables,
and evidence-backed remediation roadmaps.

Required 11 Report Sections:
1. Executive Summary
2. Assessment Scope
3. Asset Inventory
4. Network Exposure Analysis
5. Network Traffic Analysis
6. Endpoint Security Findings
7. Risk Classification
8. Evidence and Observations
9. Recommended Remediation
10. Overall Security Posture
11. Assessment Limitations
"""
from datetime import datetime, timezone
import io
from typing import Any, Dict, List, Optional

from reportlab.graphics.shapes import Drawing, Rect, String as DString
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z"


def assemble_11_section_report(
    report_id: str,
    title: str,
    scan_job: Optional[Dict[str, Any]],
    ai_job: Optional[Dict[str, Any]],
    assets: List[Dict[str, Any]],
    telemetry_events: List[Dict[str, Any]],
    protocol_stats: List[Dict[str, Any]],
    wazuh_status: Dict[str, Any],
    wazuh_alerts: List[Dict[str, Any]],
    created_by: str,
) -> Dict[str, Any]:
    """
    Compiles all 11 required sections into a canonical report dictionary and
    computes risk classification metrics.
    """
    now_iso = _utc_now_iso()
    scan_id = (
        scan_job.get("scan_id")
        if scan_job
        else (ai_job.get("scan_id") if ai_job else "N/A")
    )
    analysis_id = ai_job.get("analysis_id") if ai_job else None

    data_sources: List[str] = []
    if scan_job:
        data_sources.append(f"Nmap ({scan_job.get('profile', 'SCAN')})")
    if telemetry_events or protocol_stats:
        data_sources.append("TShark Passive Sensor")
    if wazuh_status.get("connected") or wazuh_alerts:
        data_sources.append(
            f"Wazuh ({wazuh_status.get('display_status', 'WAZUH NOT CONNECTED')})"
        )
    if not data_sources:
        data_sources.append("PostgreSQL Baseline Inventory")

    is_demo = bool(
        (scan_job and scan_job.get("is_demo"))
        or (ai_job and ai_job.get("contains_demo_data"))
        or any(e.get("is_demo") for e in telemetry_events)
        or any(a.get("is_demo") for a in wazuh_alerts)
    )
    if is_demo:
        monitoring_mode = "DEMO"
    elif (
        (scan_job and not scan_job.get("is_demo"))
        or wazuh_status.get("connected")
        or any(not e.get("is_demo") for e in telemetry_events)
    ):
        monitoring_mode = "LIVE"
    else:
        monitoring_mode = "NONE"

    ai_assisted = bool(ai_job and ai_job.get("ai_assisted", False))
    findings: List[Dict[str, Any]] = (ai_job.get("findings") or []) if ai_job else []

    sev_counts = {
        "CRITICAL": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
        "HIGH": sum(1 for f in findings if f.get("severity") == "HIGH"),
        "MEDIUM": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
        "LOW": sum(1 for f in findings if f.get("severity") == "LOW"),
        "INFORMATIONAL": sum(
            1 for f in findings if f.get("severity") == "INFORMATIONAL"
        ),
    }

    risk_score = int(ai_job.get("overall_risk_score", 35)) if ai_job else 25
    overall_level = (
        ai_job.get("overall_risk_level", "MODERATE") if ai_job else "MODERATE"
    )
    overall_posture = f"{overall_level} RISK (Score: {risk_score}/100)"

    scope_targets = (
        ", ".join(scan_job.get("targets", []))
        if scan_job
        else "Authorized Local Lab & Monitored Subnets (10.20.0.0/24, 127.0.0.1/32)"
    )

    sections = {
        "1_executive_summary": (
            ai_job.get("executive_summary")
            if ai_job and ai_job.get("executive_summary")
            else (
                f"CYVANTA SECURITY conducted an authorized cybersecurity posture and telemetry assessment "
                f"(Report ID: {report_id}, Scan ID: {scan_id or 'N/A'}). The platform evaluated {len(assets)} "
                f"authorized asset(s), {len(telemetry_events)} passive TShark flow record(s), and "
                f"{len(wazuh_alerts)} endpoint alert(s). Overall posture is rated {overall_posture}."
            )
        ),
        "2_assessment_scope": {
            "report_id": report_id,
            "assessment_date_utc": now_iso,
            "scan_id": scan_id or "N/A",
            "analysis_id": analysis_id or "N/A",
            "authorized_targets": scope_targets,
            "data_sources_used": data_sources,
            "ai_assisted": ai_assisted,
            "ai_provider": ai_job.get("ai_provider", "N/A") if ai_job else "None",
            "monitoring_data_mode": monitoring_mode,
            "wazuh_connection_state": wazuh_status.get(
                "display_status", "WAZUH NOT CONNECTED"
            ),
        },
        "3_asset_inventory": [
            {
                "hostname": a.get("hostname", ""),
                "ip_address": a.get("ip_address", ""),
                "os_family": a.get("os_family", "Unknown"),
                "open_ports_count": len(a.get("open_ports", [])),
                "services": a.get("services", [])[:6],
                "exposure_level": a.get("exposure_level", "LOW"),
                "discovered_via": a.get("discovered_via", "NMAP"),
            }
            for a in assets[:25]
        ],
        "4_network_exposure_analysis": (
            ai_job.get("network_exposure_analysis")
            if ai_job and ai_job.get("network_exposure_analysis")
            else "Network exposure was evaluated via conservative Nmap service discovery across authorized lab targets."
        ),
        "5_network_traffic_analysis": (
            ai_job.get("network_traffic_analysis")
            if ai_job and ai_job.get("network_traffic_analysis")
            else "Passive network traffic metadata (protocols, packet/byte counts, flow durations, and DNS response codes) was evaluated without capturing packet payloads."
        ),
        "6_endpoint_security_findings": (
            ai_job.get("endpoint_security_analysis")
            if ai_job and ai_job.get("endpoint_security_analysis")
            else f"Endpoint security status: {wazuh_status.get('display_status', 'WAZUH NOT CONNECTED')}. Evaluated {len(wazuh_alerts)} alert(s)."
        ),
        "7_risk_classification": {
            "overall_risk_level": overall_level,
            "risk_score_out_of_100": risk_score,
            "severity_breakdown": sev_counts,
            "total_findings": len(findings),
        },
        "8_evidence_and_observations": [
            {
                "finding_id": f.get("finding_id", f"F-{idx + 1:02d}"),
                "domain": f.get("domain", "SECURITY"),
                "title": f.get("title", ""),
                "severity": f.get("severity", "MEDIUM"),
                "classification": f.get("finding_classification", "OBSERVED_FACT"),
                "affected_asset": f.get("affected_asset", ""),
                "evidence": f.get("evidence_from_scan", ""),
                "explanation": f.get("explanation", ""),
                "confidence": f.get("confidence_level", "HIGH"),
                "mitre_technique": f.get("mitre_technique", "None"),
            }
            for idx, f in enumerate(findings)
        ],
        "9_recommended_remediation": [
            {
                "priority": f.get("severity", "MEDIUM"),
                "target_asset": f.get("affected_asset", ""),
                "finding_title": f.get("title", ""),
                "business_impact": f.get("business_impact", ""),
                "remediation_action": f.get("recommended_remediation", ""),
            }
            for f in findings
        ],
        "10_overall_security_posture": {
            "posture_rating": overall_posture,
            "summary": (
                f"Based on {len(findings)} evidence-backed finding(s), the environment exhibits a {overall_level} risk profile "
                f"(Risk Score {risk_score}/100). Immediate focus should be placed on remediating {sev_counts['CRITICAL']} Critical "
                f"and {sev_counts['HIGH']} High severity exposures."
            ),
        },
        "11_assessment_limitations": (
            ai_job.get("limitations_notes")
            if ai_job and ai_job.get("limitations_notes")
            else (
                "1. Scans were restricted to explicitly authorized IP ranges using conservative non-intrusive profiles. "
                "2. TShark passive monitoring collected header/flow/DNS metadata only (zero packet payloads). "
                f"3. Wazuh status during report generation: {wazuh_status.get('display_status', 'WAZUH NOT CONNECTED')}. "
                f"4. Monitoring data mode: {monitoring_mode}."
            )
        ),
    }

    return {
        "report_id": report_id,
        "title": title,
        "scan_id": scan_id,
        "analysis_id": analysis_id,
        "assessment_scope": scope_targets,
        "data_sources_used": data_sources,
        "ai_assisted": ai_assisted,
        "monitoring_data_mode": monitoring_mode,
        "overall_posture": overall_posture,
        "risk_score": risk_score,
        "severity_counts": sev_counts,
        "sections": sections,
        "created_by": created_by,
    }


def _build_severity_chart_drawing(
    sev_counts: Dict[str, int], risk_score: int
) -> Drawing:
    """
    Creates a clean vector horizontal risk & severity breakdown chart for the PDF report.
    """
    d = Drawing(460, 95)
    # Background panel
    d.add(
        Rect(
            0,
            0,
            460,
            95,
            rx=6,
            ry=6,
            fillColor=colors.HexColor("#0B142E"),
            strokeColor=colors.HexColor("#1E293B"),
            strokeWidth=1,
        )
    )

    # Risk Score Gauge on Left
    d.add(
        DString(
            18,
            72,
            "OVERALL RISK SCORE",
            fontName="Helvetica-Bold",
            fontSize=8,
            fillColor=colors.HexColor("#38BDF8"),
        )
    )
    score_color = (
        "#F43F5E"
        if risk_score >= 70
        else ("#F59E0B" if risk_score >= 40 else "#10B981")
    )
    d.add(
        DString(
            18,
            40,
            f"{risk_score} / 100",
            fontName="Helvetica-Bold",
            fontSize=22,
            fillColor=colors.HexColor(score_color),
        )
    )
    # Bar track
    d.add(
        Rect(
            18,
            18,
            130,
            8,
            rx=3,
            ry=3,
            fillColor=colors.HexColor("#1E293B"),
            strokeColor=None,
        )
    )
    fill_w = max(4, min(130, int(130 * (risk_score / 100.0))))
    d.add(
        Rect(
            18,
            18,
            fill_w,
            8,
            rx=3,
            ry=3,
            fillColor=colors.HexColor(score_color),
            strokeColor=None,
        )
    )

    # Severity Breakdown Bars on Right
    d.add(
        DString(
            180,
            72,
            "FINDINGS BY SEVERITY CLASSIFICATION",
            fontName="Helvetica-Bold",
            fontSize=8,
            fillColor=colors.HexColor("#38BDF8"),
        )
    )
    items = [
        ("CRITICAL", sev_counts.get("CRITICAL", 0), "#F43F5E"),
        ("HIGH", sev_counts.get("HIGH", 0), "#F59E0B"),
        ("MEDIUM", sev_counts.get("MEDIUM", 0), "#0EA5E9"),
        ("LOW", sev_counts.get("LOW", 0), "#10B981"),
        ("INFO", sev_counts.get("INFORMATIONAL", 0), "#94A3B8"),
    ]
    max_c = max(1, max(c for _, c, _ in items))
    y_pos = 56
    for label, count, hex_col in items:
        d.add(
            DString(
                180,
                y_pos,
                f"{label}: {count}",
                fontName="Helvetica-Bold",
                fontSize=7.5,
                fillColor=colors.HexColor("#E2E8F0"),
            )
        )
        bar_w = int(170 * (count / max_c)) if count > 0 else 4
        d.add(
            Rect(
                255,
                y_pos - 1,
                bar_w,
                7,
                rx=2,
                ry=2,
                fillColor=colors.HexColor(hex_col),
                strokeColor=None,
            )
        )
        y_pos -= 12

    return d


def render_security_report_pdf(report_record: Dict[str, Any]) -> bytes:
    """
    Renders a print-ready, multi-section CYVANTA SECURITY Assessment Report PDF
    with tables, charts, risk badges, and all 11 required sections.
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"CYVANTA Security Report - {report_record.get('report_id')}",
        author="CYVANTA SECURITY Platform",
    )

    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CyvTitle",
        parent=base_styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=21,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    sub_style = ParagraphStyle(
        "CyvSub",
        parent=base_styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#0284C7"),
        spaceAfter=8,
    )
    h2_style = ParagraphStyle(
        "CyvH2",
        parent=base_styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        leading=15,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=10,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "CyvBody",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=5,
    )
    cell_style = ParagraphStyle(
        "CyvCell",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#1E293B"),
    )
    cell_bold = ParagraphStyle(
        "CyvCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )

    sections = report_record.get("sections", {})
    scope_meta = sections.get("2_assessment_scope", {})
    sev_counts = report_record.get("severity_counts", {})
    risk_score = int(report_record.get("risk_score", 0))

    story: List[Any] = []

    # Header Banner
    story.append(
        Paragraph(
            "CYVANTA SECURITY // AI-POWERED CYBERSECURITY ASSESSMENT REPORT",
            sub_style,
        )
    )
    story.append(
        Paragraph(
            report_record.get("title", "Cybersecurity Posture & Telemetry Report"),
            title_style,
        )
    )
    story.append(
        HRFlowable(
            width="100%",
            thickness=1.5,
            color=colors.HexColor("#0284C7"),
            spaceAfter=8,
        )
    )

    # Metadata Grid (Required fields: Date, Scan ID, Scope, Data sources, AI-assisted, Live vs Demo)
    meta_rows = [
        [
            Paragraph("<b>Report ID:</b>", cell_style),
            Paragraph(str(report_record.get("report_id", "")), cell_style),
            Paragraph("<b>Assessment Date (UTC):</b>", cell_style),
            Paragraph(str(report_record.get("created_at", "")), cell_style),
        ],
        [
            Paragraph("<b>Scan ID:</b>", cell_style),
            Paragraph(str(report_record.get("scan_id") or "N/A"), cell_style),
            Paragraph("<b>Assessment Scope:</b>", cell_style),
            Paragraph(str(report_record.get("assessment_scope", "")), cell_style),
        ],
        [
            Paragraph("<b>Data Sources Used:</b>", cell_style),
            Paragraph(
                ", ".join(report_record.get("data_sources_used", [])), cell_style
            ),
            Paragraph("<b>AI-Assisted Findings:</b>", cell_style),
            Paragraph(
                "YES (Google Gemini)"
                if report_record.get("ai_assisted")
                else "NO (Deterministic Rule Review)",
                cell_bold,
            ),
        ],
        [
            Paragraph("<b>Monitoring Data Mode:</b>", cell_style),
            Paragraph(
                str(report_record.get("monitoring_data_mode", "LIVE")), cell_bold
            ),
            Paragraph("<b>Overall Security Posture:</b>", cell_style),
            Paragraph(str(report_record.get("overall_posture", "")), cell_bold),
        ],
    ]
    meta_table = Table(meta_rows, colWidths=[36 * mm, 52 * mm, 40 * mm, 50 * mm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 8))

    # Visual Risk & Severity Chart
    story.append(_build_severity_chart_drawing(sev_counts, risk_score))
    story.append(Spacer(1, 8))

    # Section 1: Executive Summary
    story.append(Paragraph("1. Executive Summary", h2_style))
    story.append(
        Paragraph(str(sections.get("1_executive_summary", "")), body_style)
    )

    # Section 2: Assessment Scope
    story.append(Paragraph("2. Assessment Scope", h2_style))
    story.append(
        Paragraph(
            f"<b>Authorized Targets:</b> {scope_meta.get('authorized_targets', report_record.get('assessment_scope', ''))}<br/>"
            f"<b>Wazuh Integration Status:</b> {scope_meta.get('wazuh_connection_state', 'WAZUH NOT CONNECTED')}<br/>"
            f"<b>Analysis Engine:</b> {scope_meta.get('ai_provider', 'CYVANTA Assessment Engine')} "
            f"(Monitoring Data Mode: {report_record.get('monitoring_data_mode', 'LIVE')})",
            body_style,
        )
    )

    # Section 3: Asset Inventory
    story.append(Paragraph("3. Asset Inventory", h2_style))
    assets_list = sections.get("3_asset_inventory", [])
    if assets_list:
        asset_rows = [
            [
                Paragraph("<b>Hostname</b>", cell_style),
                Paragraph("<b>IP Address</b>", cell_style),
                Paragraph("<b>OS / Platform</b>", cell_style),
                Paragraph("<b>Open Ports &amp; Services</b>", cell_style),
                Paragraph("<b>Exposure</b>", cell_style),
            ]
        ]
        for a in assets_list:
            svcs = ", ".join(a.get("services", [])[:4]) or "None"
            asset_rows.append(
                [
                    Paragraph(str(a.get("hostname", "")), cell_style),
                    Paragraph(str(a.get("ip_address", "")), cell_style),
                    Paragraph(str(a.get("os_family", "")), cell_style),
                    Paragraph(svcs, cell_style),
                    Paragraph(str(a.get("exposure_level", "LOW")), cell_bold),
                ]
            )
        at = Table(
            asset_rows, colWidths=[42 * mm, 25 * mm, 33 * mm, 56 * mm, 22 * mm]
        )
        at.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(at)
    else:
        story.append(
            Paragraph("No active assets recorded in this assessment slice.", body_style)
        )

    # Section 4, 5, 6: Domain Analyses
    story.append(Paragraph("4. Network Exposure Analysis (Nmap)", h2_style))
    story.append(
        Paragraph(str(sections.get("4_network_exposure_analysis", "")), body_style)
    )

    story.append(Paragraph("5. Network Traffic Analysis (TShark Sensor)", h2_style))
    story.append(
        Paragraph(str(sections.get("5_network_traffic_analysis", "")), body_style)
    )

    story.append(Paragraph("6. Endpoint Security Findings (Wazuh)", h2_style))
    story.append(
        Paragraph(str(sections.get("6_endpoint_security_findings", "")), body_style)
    )

    # Section 7: Risk Classification
    story.append(Paragraph("7. Risk Classification", h2_style))
    story.append(
        Paragraph(
            f"Overall Risk Posture: <b>{report_record.get('overall_posture')}</b> — "
            f"Critical: {sev_counts.get('CRITICAL', 0)} | High: {sev_counts.get('HIGH', 0)} | "
            f"Medium: {sev_counts.get('MEDIUM', 0)} | Low: {sev_counts.get('LOW', 0)} | "
            f"Informational: {sev_counts.get('INFORMATIONAL', 0)}.",
            body_style,
        )
    )

    # Section 8: Evidence and Observations
    story.append(Paragraph("8. Evidence and Observations", h2_style))
    obs_list = sections.get("8_evidence_and_observations", [])
    if obs_list:
        obs_rows = [
            [
                Paragraph("<b>Severity / Type</b>", cell_style),
                Paragraph("<b>Finding &amp; Asset</b>", cell_style),
                Paragraph("<b>Evidence &amp; Explanation</b>", cell_style),
                Paragraph("<b>MITRE / Conf.</b>", cell_style),
            ]
        ]
        for o in obs_list:
            obs_rows.append(
                [
                    Paragraph(
                        f"<b>{o.get('severity')}</b><br/>({str(o.get('classification', '')).replace('_', ' ')})",
                        cell_style,
                    ),
                    Paragraph(
                        f"<b>{str(o.get('title', '')).replace('_', ' ')}</b><br/>Asset: {o.get('affected_asset')}",
                        cell_style,
                    ),
                    Paragraph(
                        f"<b>Evidence:</b> {o.get('evidence')}<br/>{o.get('explanation')}",
                        cell_style,
                    ),
                    Paragraph(
                        f"{o.get('mitre_technique')}<br/>Conf: {o.get('confidence')}",
                        cell_style,
                    ),
                ]
            )
        ot = Table(obs_rows, colWidths=[30 * mm, 46 * mm, 72 * mm, 30 * mm])
        ot.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ot)

    # Section 9: Recommended Remediation
    story.append(Paragraph("9. Recommended Remediation", h2_style))
    rem_list = sections.get("9_recommended_remediation", [])
    if rem_list:
        rem_rows = [
            [
                Paragraph("<b>Priority</b>", cell_style),
                Paragraph("<b>Target Asset &amp; Finding</b>", cell_style),
                Paragraph("<b>Defensive Remediation Action</b>", cell_style),
            ]
        ]
        for r in rem_list:
            rem_rows.append(
                [
                    Paragraph(f"<b>{r.get('priority')}</b>", cell_style),
                    Paragraph(
                        f"<b>{r.get('target_asset')}</b><br/>{r.get('finding_title')}",
                        cell_style,
                    ),
                    Paragraph(str(r.get("remediation_action", "")), cell_style),
                ]
            )
        rt = Table(rem_rows, colWidths=[24 * mm, 56 * mm, 98 * mm])
        rt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(rt)

    # Section 10: Overall Security Posture
    story.append(Paragraph("10. Overall Security Posture", h2_style))
    posture_obj = sections.get("10_overall_security_posture", {})
    story.append(
        Paragraph(
            str(posture_obj.get("summary", report_record.get("overall_posture", ""))),
            body_style,
        )
    )

    # Section 11: Assessment Limitations
    story.append(Paragraph("11. Assessment Limitations", h2_style))
    story.append(
        Paragraph(str(sections.get("11_assessment_limitations", "")), body_style)
    )

    def _add_page_footer(canvas_obj: Any, doc_obj: Any) -> None:
        canvas_obj.saveState()
        canvas_obj.setFont("Helvetica", 7.5)
        canvas_obj.setFillColor(colors.HexColor("#64748B"))
        canvas_obj.drawString(
            16 * mm,
            10 * mm,
            f"CYVANTA SECURITY | Report {report_record.get('report_id')} | Mode: {report_record.get('monitoring_data_mode')} | AI-Assisted: {report_record.get('ai_assisted')}",
        )
        canvas_obj.drawRightString(
            A4[0] - 16 * mm, 10 * mm, f"Page {doc_obj.page}"
        )
        canvas_obj.restoreState()

    doc.build(story, onFirstPage=_add_page_footer, onLaterPages=_add_page_footer)
    return buf.getvalue()


def compare_security_reports(
    base_report: Dict[str, Any], target_report: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Compares two CYVANTA security assessment reports over time to track posture
    improvements, risk score delta, and finding changes.
    """
    base_score = int(base_report.get("risk_score", 0))
    target_score = int(target_report.get("risk_score", 0))
    score_delta = target_score - base_score

    base_sev = base_report.get("severity_counts", {})
    target_sev = target_report.get("severity_counts", {})

    sev_deltas = {}
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
        sev_deltas[k] = int(target_sev.get(k, 0)) - int(base_sev.get(k, 0))

    base_obs = (base_report.get("sections") or {}).get(
        "8_evidence_and_observations", []
    )
    target_obs = (target_report.get("sections") or {}).get(
        "8_evidence_and_observations", []
    )

    base_titles = {f.get("title", "") for f in base_obs if f.get("title")}
    target_titles = {f.get("title", "") for f in target_obs if f.get("title")}

    new_findings = sorted(target_titles - base_titles)
    resolved_findings = sorted(base_titles - target_titles)
    persisting_findings = sorted(base_titles & target_titles)

    if score_delta < 0:
        trend = "IMPROVED (Risk Reduced)"
    elif score_delta > 0:
        trend = "DEGRADED (Risk Increased)"
    else:
        trend = "UNCHANGED"

    return {
        "base_report_id": base_report.get("report_id"),
        "base_created_at": base_report.get("created_at"),
        "base_risk_score": base_score,
        "target_report_id": target_report.get("report_id"),
        "target_created_at": target_report.get("created_at"),
        "target_risk_score": target_score,
        "risk_score_delta": score_delta,
        "posture_trend": trend,
        "severity_deltas": sev_deltas,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persisting_findings": persisting_findings,
    }
