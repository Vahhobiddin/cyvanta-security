"""
Wireshark / TShark Passive Network Sensor Integration Manager.

IMPORTANT POLICY:
- Disabled by default (`SENSOR_ENABLED=false`).
- Never captures or stores packet payloads, credentials, private messages, or PCAP files.
- Collects only privacy-conscious metadata: timestamp, protocol, src/dst IP, src/dst port,
  packet counts, byte counts, flow duration (ms), DNS query metadata, and protocol statistics.
- Stores and queries all sensor records and network telemetry in PostgreSQL via SQLAlchemy ORM.
- Tracks actual sensor `last_heartbeat_at`, `last_event_at`, and online/offline status.
- Provides a clearly labeled Demo Mode sample dataset (`DEMO_TELEMETRY_EVENTS`) for evaluation.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from ..config import settings
from ..database import db_repo

DEMO_TELEMETRY_EVENTS: List[Dict[str, Any]] = [
    {
        "protocol": "TLSv1.3",
        "src_ip": "10.20.1.10",
        "dst_ip": "10.20.1.25",
        "src_port": 52410,
        "dst_port": 5432,
        "packet_count": 48,
        "byte_count": 18420,
        "flow_duration_ms": 340,
        "dns_query": None,
        "dns_rcode": None,
        "connection_status": "ESTABLISHED_FLOW",
        "is_demo": True,
        "offset_seconds": 25,
    },
    {
        "protocol": "DNS",
        "src_ip": "10.20.1.10",
        "dst_ip": "10.20.1.1",
        "src_port": 59112,
        "dst_port": 53,
        "packet_count": 6,
        "byte_count": 512,
        "flow_duration_ms": 42,
        "dns_query": "update-check-sync-c2.example-bad-domain.internal",
        "dns_rcode": "NXDOMAIN",
        "connection_status": "DNS_NXDOMAIN_REPEAT",
        "is_demo": True,
        "offset_seconds": 40,
    },
    {
        "protocol": "TCP",
        "src_ip": "10.20.2.18",
        "dst_ip": "10.20.1.25",
        "src_port": 44819,
        "dst_port": 6379,
        "packet_count": 19,
        "byte_count": 2840,
        "flow_duration_ms": 210,
        "dns_query": None,
        "dns_rcode": None,
        "connection_status": "UNENCRYPTED_DB_TRAFFIC",
        "is_demo": True,
        "offset_seconds": 65,
    },
    {
        "protocol": "SSH",
        "src_ip": "192.168.1.99",
        "dst_ip": "10.20.2.18",
        "src_port": 60122,
        "dst_port": 22,
        "packet_count": 34,
        "byte_count": 4120,
        "flow_duration_ms": 1850,
        "dns_query": None,
        "dns_rcode": None,
        "connection_status": "REPEATED_AUTH_RESET",
        "is_demo": True,
        "offset_seconds": 95,
    },
    {
        "protocol": "SMB2",
        "src_ip": "10.20.2.18",
        "dst_ip": "10.20.1.10",
        "src_port": 51004,
        "dst_port": 445,
        "packet_count": 62,
        "byte_count": 31900,
        "flow_duration_ms": 620,
        "dns_query": None,
        "dns_rcode": None,
        "connection_status": "ESTABLISHED_FLOW",
        "is_demo": True,
        "offset_seconds": 130,
    },
]


def seed_demo_network_telemetry() -> Dict[str, Any]:
    """
    Seeds clearly labeled sample TShark network telemetry (`is_demo=True`)
    for demonstration and AI analysis testing.
    """
    now = datetime.now(timezone.utc)
    existing_demo = db_repo.list_recent_telemetry_events(limit=50, include_demo=True)
    if any(ev.get("is_demo") for ev in existing_demo):
        return {
            "seeded": False,
            "message": "Labeled demo telemetry events are already present in PostgreSQL.",
            "count": sum(1 for ev in existing_demo if ev.get("is_demo")),
        }

    batch = []
    for item in DEMO_TELEMETRY_EVENTS:
        ts = (
            (now - timedelta(seconds=item["offset_seconds"]))
            .replace(tzinfo=None)
            .isoformat()
            + "Z"
        )
        batch.append({**item, "captured_at": ts})

    res = db_repo.record_sensor_telemetry(
        sensor_id="CYV-SENSOR-LAB-01",
        events=batch,
        interface_name="demo-lab-eth0",
        network_scope="[DEMO SAMPLE] Authorized Lab Subnet (10.20.0.0/24)",
        is_demo=True,
    )
    return {
        "seeded": True,
        "message": f"Seeded {res['ingested_events']} clearly labeled [DEMO SAMPLE] TShark metadata flows.",
        "count": res["ingested_events"],
    }


def get_sensor_integration_status(include_demo_fallback: bool = False) -> Dict[str, Any]:
    db_repo.ensure_default_sensor_record()
    sensors = db_repo.list_sensors()
    active_sensors = []
    now = datetime.now(timezone.utc)

    latest_heartbeat_at: Optional[str] = None
    latest_event_at: Optional[str] = None

    for s in sensors:
        hb = s.get("last_heartbeat_at")
        ev_ts = s.get("last_event_at")
        if hb and (latest_heartbeat_at is None or hb > latest_heartbeat_at):
            latest_heartbeat_at = hb
        if ev_ts and (latest_event_at is None or ev_ts > latest_event_at):
            latest_event_at = ev_ts

        is_recent = False
        heartbeat_age_seconds: Optional[int] = None
        if hb:
            try:
                hb_dt = datetime.fromisoformat(hb.replace("Z", "+00:00"))
                if hb_dt.tzinfo is None:
                    hb_dt = hb_dt.replace(tzinfo=timezone.utc)
                age_sec = max(0.0, (now - hb_dt).total_seconds())
                heartbeat_age_seconds = int(age_sec)
                is_recent = age_sec <= settings.sensor_heartbeat_timeout_seconds
            except Exception:
                is_recent = False

        s["heartbeat_age_seconds"] = heartbeat_age_seconds
        s["is_online"] = bool(
            settings.sensor_enabled
            and s.get("is_enabled")
            and s.get("status") == "CONNECTED"
            and is_recent
        )
        s["online_status"] = "ONLINE" if s["is_online"] else "OFFLINE"
        if not s["is_online"] and s.get("status") == "CONNECTED" and not is_recent:
            s["status"] = "DISCONNECTED"

        if s["is_online"]:
            active_sensors.append(s)

    live_connected = bool(settings.sensor_enabled and len(active_sensors) > 0)
    use_demo = bool(
        not live_connected
        and (include_demo_fallback or settings.demo_mode_enabled)
        and settings.app_env != "production"
    )

    protocol_stats = db_repo.get_live_protocol_stats(include_demo=use_demo)
    recent_telemetry = db_repo.list_recent_telemetry_events(
        limit=25, include_demo=use_demo
    )
    has_demo_rows = any(ev.get("is_demo") for ev in recent_telemetry)

    if not live_connected:
        return {
            "connected": False,
            "sensor_enabled_env": settings.sensor_enabled,
            "status": "DISCONNECTED",
            "online_status": "OFFLINE",
            "data_mode": "DEMO" if has_demo_rows else "NONE",
            "status_label": (
                "Monitoring sensor not connected (Showing labeled DEMO telemetry)."
                if has_demo_rows
                else "Monitoring sensor not connected."
            ),
            "last_heartbeat_at": latest_heartbeat_at,
            "last_event_at": latest_event_at,
            "detail": (
                "Optional passive TShark sensor is offline. "
                "To connect an authorized lab sensor on Windows 11 or Linux, set SENSOR_ENABLED=true and "
                "SENSOR_REGISTRATION_TOKEN in .env, then run sensor/cyvanta_tshark_sensor.py --confirm-authorized-lab."
            ),
            "sensors": sensors,
            "protocol_stats": protocol_stats if has_demo_rows else [],
            "recent_telemetry": recent_telemetry if has_demo_rows else [],
        }

    return {
        "connected": True,
        "sensor_enabled_env": True,
        "status": "CONNECTED",
        "online_status": "ONLINE",
        "data_mode": "LIVE",
        "status_label": f"{len(active_sensors)} Authorized Monitoring Sensor(s) Online",
        "last_heartbeat_at": latest_heartbeat_at,
        "last_event_at": latest_event_at,
        "detail": (
            f"Continuous passive TShark sensor online (Last heartbeat: {latest_heartbeat_at or 'N/A'}, "
            f"Last event: {latest_event_at or 'Awaiting traffic'})."
        ),
        "sensors": sensors,
        "protocol_stats": protocol_stats,
        "recent_telemetry": recent_telemetry,
    }
