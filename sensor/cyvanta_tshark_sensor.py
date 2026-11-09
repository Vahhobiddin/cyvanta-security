#!/usr/bin/env python3
"""
CYVANTA SECURITY — Continuous Passive TShark Network Metadata Sensor
====================================================================
Compatible with Windows 11 (Npcap / Wireshark) and Linux lab hosts.

Key Capabilities:
1. Continuous Operation: Runs in a continuous collection loop until stopped
   (Ctrl+C / SIGINT / SIGTERM) or for an optional `--max-batches` count.
2. Configurable Batch Size & Interval:
   - `--batch-size` (default: 25 packets per window)
   - `--interval` (default: 5 seconds between collection cycles)
   - `--capture-duration` (default: 4 seconds max wait per TShark slice so quiet
     networks never block heartbeats)
3. Periodic Heartbeat & Registration Updates: Sends authenticated heartbeats to
   `POST /api/v1/monitoring/sensor/heartbeat` even during quiet periods, and
   notifies the backend (`status=STOPPED`) on graceful shutdown.
4. Windows 11 Compatibility & Interface Selection:
   - Automatically locates `tshark.exe` in PATH or standard Windows 11 install
     paths (`C:\\Program Files\\Wireshark\\tshark.exe`).
   - Supports `--list-interfaces` (`tshark -D`) so administrators can inspect
     available Windows Npcap or Linux interfaces by index or name.
5. Strict Privacy-Conscious Metadata Collection:
   - Extracts ONLY timestamp, protocol, source/destination IP, source/destination
     port, packet count, byte length, flow duration (ms), and DNS query/response
     code metadata where appropriate.
   - NEVER collects passwords, credentials, private message contents, packet payloads,
     or raw PCAP files.
"""
import argparse
import datetime
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

SHUTDOWN_REQUESTED = False

DNS_RCODE_LABELS = {
    "0": "NOERROR",
    "1": "FORMERR",
    "2": "SERVFAIL",
    "3": "NXDOMAIN",
    "4": "NOTIMP",
    "5": "REFUSED",
}


def _handle_shutdown_signal(signum: int, _frame: Any) -> None:
    global SHUTDOWN_REQUESTED
    sig_name = (
        signal.Signals(signum).name if hasattr(signal, "Signals") else str(signum)
    )
    print(f"\n[!] Received {sig_name}. Initiating graceful sensor shutdown...")
    SHUTDOWN_REQUESTED = True


signal.signal(signal.SIGINT, _handle_shutdown_signal)
if hasattr(signal, "SIGTERM"):
    signal.signal(signal.SIGTERM, _handle_shutdown_signal)


def resolve_tshark_binary(custom_path: Optional[str] = None) -> Optional[str]:
    """
    Resolves the TShark executable across Windows 11 and Linux environments.
    Checks custom path, PATH environment variable, and standard Windows 11
    Wireshark installation directories.
    """
    if custom_path and os.path.isfile(custom_path):
        return custom_path

    env_path = os.getenv("TSHARK_BIN", "").strip()
    if env_path and os.path.isfile(env_path):
        return env_path

    which_bin = shutil.which("tshark") or shutil.which("tshark.exe")
    if which_bin:
        return which_bin

    if platform.system().lower() == "windows":
        win_candidates = [
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
            os.path.expandvars(r"%ProgramFiles%\Wireshark\tshark.exe"),
        ]
        for candidate in win_candidates:
            if os.path.isfile(candidate):
                return candidate

    return None


def list_network_interfaces(tshark_bin: str) -> List[str]:
    """Runs `tshark -D` to list available capture interfaces on Windows 11 or Linux."""
    try:
        proc = subprocess.run(
            [tshark_bin, "-D"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return lines
    except Exception as exc:
        print(f"[!] Failed to enumerate network interfaces via TShark: {exc}")
        return []


def capture_sanitized_batch(
    tshark_bin: str,
    interface: str,
    batch_size: int = 25,
    capture_duration: int = 4,
) -> List[Dict[str, Any]]:
    """
    Executes a bounded passive TShark capture slice extracting ONLY header metadata:
    protocol, source IP, destination IP, source/dest ports, frame byte length,
    relative timestamp (for flow duration computation), and DNS query/rcode metadata.
    Never captures or writes packet payloads, credentials, or raw PCAP files.
    """
    cmd = [
        tshark_bin,
        "-i",
        interface,
        "-c",
        str(max(1, batch_size)),
        "-a",
        f"duration:{max(1, capture_duration)}",
        "-n",
        "-Q",
        "-T",
        "fields",
        "-E",
        "separator=|",
        "-e",
        "_ws.col.Protocol",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.src",
        "-e",
        "ipv6.dst",
        "-e",
        "tcp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.srcport",
        "-e",
        "udp.dstport",
        "-e",
        "frame.len",
        "-e",
        "frame.time_relative",
        "-e",
        "dns.qry.name",
        "-e",
        "dns.flags.rcode",
        "-e",
        "tcp.flags.reset",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=max(10, capture_duration + 8),
        check=False,
    )

    now_iso = datetime.datetime.utcnow().isoformat() + "Z"
    # Aggregate packets into privacy-conscious flow records keyed by 5-tuple
    flows: Dict[Tuple[str, str, str, Optional[int], Optional[int]], Dict[str, Any]] = {}

    for line in proc.stdout.splitlines():
        parts = line.strip().split("|")
        if len(parts) < 10:
            continue
        padded = parts + [""] * (14 - len(parts))
        (
            proto,
            ip4_src,
            ip4_dst,
            ip6_src,
            ip6_dst,
            tcp_sport,
            tcp_dport,
            udp_sport,
            udp_dport,
            frame_len,
            time_rel,
            dns_qname,
            dns_rcode,
            tcp_rst,
        ) = padded[:14]

        src_ip = (ip4_src or ip6_src or "").split(",")[0].strip()
        dst_ip = (ip4_dst or ip6_dst or "").split(",")[0].strip()
        if not src_ip or not dst_ip:
            continue

        sport_str = (tcp_sport or udp_sport or "").split(",")[0].strip()
        dport_str = (tcp_dport or udp_dport or "").split(",")[0].strip()
        sport = int(sport_str) if sport_str.isdigit() else None
        dport = int(dport_str) if dport_str.isdigit() else None

        f_len_str = (frame_len or "64").split(",")[0].strip()
        pkt_bytes = int(f_len_str) if f_len_str.isdigit() else 64

        try:
            rel_sec = float((time_rel or "0.0").split(",")[0].strip())
        except ValueError:
            rel_sec = 0.0

        proto_clean = (proto or "TCP").strip().upper()[:32]
        qname_clean = (dns_qname or "").split(",")[0].strip()[:255] or None
        rcode_raw = (dns_rcode or "").split(",")[0].strip()
        rcode_label = DNS_RCODE_LABELS.get(rcode_raw, rcode_raw) if rcode_raw else None
        is_rst = (tcp_rst or "").split(",")[0].strip() in ("1", "True", "true")

        flow_key = (proto_clean, src_ip[:64], dst_ip[:64], sport, dport)
        if flow_key not in flows:
            flows[flow_key] = {
                "protocol": proto_clean,
                "src_ip": src_ip[:64],
                "dst_ip": dst_ip[:64],
                "src_port": sport,
                "dst_port": dport,
                "packet_count": 1,
                "byte_count": pkt_bytes,
                "first_ts": rel_sec,
                "last_ts": rel_sec,
                "dns_query": qname_clean,
                "dns_rcode": rcode_label,
                "connection_status": "RST_REJECTED" if is_rst else "OBSERVED",
                "captured_at": now_iso,
            }
        else:
            existing = flows[flow_key]
            existing["packet_count"] += 1
            existing["byte_count"] += pkt_bytes
            existing["last_ts"] = max(existing["last_ts"], rel_sec)
            if qname_clean and not existing["dns_query"]:
                existing["dns_query"] = qname_clean
            if rcode_label:
                existing["dns_rcode"] = rcode_label
            if is_rst:
                existing["connection_status"] = "RST_REJECTED"

    events: List[Dict[str, Any]] = []
    for flow in flows.values():
        duration_ms = max(0, int((flow["last_ts"] - flow["first_ts"]) * 1000))
        events.append(
            {
                "protocol": flow["protocol"],
                "src_ip": flow["src_ip"],
                "dst_ip": flow["dst_ip"],
                "src_port": flow["src_port"],
                "dst_port": flow["dst_port"],
                "packet_count": flow["packet_count"],
                "byte_count": flow["byte_count"],
                "flow_duration_ms": duration_ms,
                "dns_query": flow["dns_query"],
                "dns_rcode": flow["dns_rcode"],
                "connection_status": flow["connection_status"],
                "captured_at": flow["captured_at"],
            }
        )
    return events


def _post_json(
    url: str, sensor_token: str, payload: Dict[str, Any]
) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Sensor-Token": sensor_token,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def send_heartbeat(
    api_url: str,
    sensor_token: str,
    sensor_id: str,
    interface_name: str,
    network_scope: str,
    status_state: str = "CONNECTED",
    collection_interval_seconds: int = 5,
) -> Dict[str, Any]:
    url = f"{api_url.rstrip('/')}/api/v1/monitoring/sensor/heartbeat"
    return _post_json(
        url,
        sensor_token,
        {
            "sensor_id": sensor_id,
            "interface_name": interface_name,
            "network_scope": network_scope,
            "status": status_state,
            "collection_interval_seconds": collection_interval_seconds,
        },
    )


def post_metadata_to_backend(
    api_url: str, sensor_token: str, payload: Dict[str, Any]
) -> Dict[str, Any]:
    url = f"{api_url.rstrip('/')}/api/v1/monitoring/sensor/ingest"
    return _post_json(url, sensor_token, payload)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CYVANTA SECURITY — Continuous Passive TShark Network Metadata Sensor (Windows 11 & Linux)"
    )
    parser.add_argument(
        "--api-url",
        default=os.getenv("CYVANTA_API_URL", "http://127.0.0.1:8000"),
        help="CYVANTA Backend API URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--sensor-id",
        default=os.getenv("CYVANTA_SENSOR_ID", "CYV-SENSOR-LAB-01"),
        help="Unique sensor identifier (default: CYV-SENSOR-LAB-01)",
    )
    parser.add_argument(
        "--interface",
        default=os.getenv(
            "CYVANTA_SENSOR_IFACE",
            "1" if platform.system().lower() == "windows" else "eth0",
        ),
        help="Network interface name or numeric index from --list-interfaces",
    )
    parser.add_argument(
        "--scope",
        default=os.getenv("CYVANTA_SENSOR_SCOPE", "Authorized Local Lab Network"),
        help="Description of the authorized monitored network segment",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=int(os.getenv("SENSOR_DEFAULT_BATCH_SIZE", "25")),
        help="Maximum packets per collection batch (default: 25)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=float(os.getenv("SENSOR_DEFAULT_INTERVAL_SECONDS", "5")),
        help="Interval in seconds between collection cycles (default: 5.0)",
    )
    parser.add_argument(
        "--capture-duration",
        type=int,
        default=4,
        help="Max duration in seconds per TShark capture slice (default: 4)",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        default=15.0,
        help="Maximum seconds between periodic heartbeat updates (default: 15.0)",
    )
    parser.add_argument(
        "--max-batches",
        type=int,
        default=0,
        help="Optional number of batches to run before exiting (0 = continuous operation until Ctrl+C)",
    )
    parser.add_argument(
        "--tshark-path",
        default=None,
        help="Optional explicit path to tshark / tshark.exe binary",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available TShark network interfaces on this machine and exit",
    )
    parser.add_argument(
        "--confirm-authorized-lab",
        action="store_true",
        help="Required flag confirming explicit authorization to monitor the target lab interface.",
    )
    args = parser.parse_args()

    tshark_bin = resolve_tshark_binary(args.tshark_path)
    if not tshark_bin:
        print("Monitoring sensor not connected. (TShark binary not found on this host.)")
        if platform.system().lower() == "windows":
            print(
                "Windows 11 Hint: Install Wireshark (with TShark & Npcap) via `winget install WiresharkFoundation.Wireshark` "
                "or verify `C:\\Program Files\\Wireshark\\tshark.exe` exists."
            )
        sys.exit(1)

    if args.list_interfaces:
        print(f"[*] Using TShark binary: {tshark_bin}")
        interfaces = list_network_interfaces(tshark_bin)
        if not interfaces:
            print(
                "[!] No capture interfaces found. Ensure Npcap (Windows 11) or dumpcap permissions are configured."
            )
            sys.exit(1)
        print(
            "=== Available Network Interfaces (Use index number or name with --interface) ==="
        )
        for line in interfaces:
            print(f"  {line}")
        sys.exit(0)

    if not args.confirm_authorized_lab:
        print(
            "ABORTED: Passive monitoring requires explicit authorization. "
            "Pass --confirm-authorized-lab only on an authorized lab network."
        )
        sys.exit(1)

    sensor_token = os.getenv("SENSOR_REGISTRATION_TOKEN", "").strip()
    if not sensor_token:
        print("ABORTED: SENSOR_REGISTRATION_TOKEN environment variable is not set.")
        sys.exit(1)

    print("======================================================================")
    print(" CYVANTA SECURITY — Continuous Passive TShark Metadata Sensor")
    print(f" Host OS        : {platform.system()} {platform.release()}")
    print(f" TShark Binary  : {tshark_bin}")
    print(f" Sensor ID      : {args.sensor_id}")
    print(f" Interface      : {args.interface} ({args.scope})")
    print(f" Batch / Cycle  : max {args.batch_size} pkts | {args.interval}s interval")
    print(f" Backend API    : {args.api_url}")
    print(" Privacy Policy : Header/Flow/DNS metadata ONLY (zero payloads, zero PCAPs)")
    print(" Press Ctrl+C at any time for graceful shutdown.")
    print("======================================================================")

    batch_counter = 0
    last_heartbeat_ts = 0.0

    # Send initial startup heartbeat
    try:
        send_heartbeat(
            args.api_url,
            sensor_token,
            args.sensor_id,
            args.interface,
            args.scope,
            status_state="CONNECTED",
            collection_interval_seconds=int(args.interval),
        )
        last_heartbeat_ts = time.time()
        print("[+] Initial sensor heartbeat registered with CYVANTA backend.")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        print(f"[!] Backend rejected initial heartbeat (HTTP {exc.code}): {err_body}")
        sys.exit(1)
    except Exception as exc:
        print(f"[!] Warning: Could not reach backend for initial heartbeat: {exc}")

    while not SHUTDOWN_REQUESTED:
        batch_counter += 1
        cycle_start = time.time()
        try:
            events = capture_sanitized_batch(
                tshark_bin=tshark_bin,
                interface=args.interface,
                batch_size=args.batch_size,
                capture_duration=args.capture_duration,
            )
            if SHUTDOWN_REQUESTED:
                break

            if events:
                res = post_metadata_to_backend(
                    args.api_url,
                    sensor_token,
                    {
                        "sensor_id": args.sensor_id,
                        "interface_name": args.interface,
                        "network_scope": args.scope,
                        "events": events,
                    },
                )
                last_heartbeat_ts = time.time()
                print(
                    f"[Batch #{batch_counter}] Ingested {res.get('ingested_events', len(events))} sanitized flow records "
                    f"(Last event: {res.get('last_event_at', 'now')})."
                )
            else:
                now = time.time()
                if (now - last_heartbeat_ts) >= args.heartbeat_interval:
                    send_heartbeat(
                        args.api_url,
                        sensor_token,
                        args.sensor_id,
                        args.interface,
                        args.scope,
                        status_state="CONNECTED",
                        collection_interval_seconds=int(args.interval),
                    )
                    last_heartbeat_ts = now
                    print(
                        f"[Batch #{batch_counter}] Quiet network window — periodic heartbeat sent."
                    )
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            print(f"[!] Backend HTTP error ({exc.code}): {err_body}")
        except Exception as exc:
            print(f"[!] Sensor cycle warning: {exc}")

        if args.max_batches > 0 and batch_counter >= args.max_batches:
            print(
                f"[*] Reached configured --max-batches ({args.max_batches}). Stopping sensor."
            )
            break

        elapsed = time.time() - cycle_start
        sleep_remaining = max(0.2, args.interval - elapsed)
        slept = 0.0
        while slept < sleep_remaining and not SHUTDOWN_REQUESTED:
            step = min(0.25, sleep_remaining - slept)
            time.sleep(step)
            slept += step

    try:
        send_heartbeat(
            args.api_url,
            sensor_token,
            args.sensor_id,
            args.interface,
            args.scope,
            status_state="STOPPED",
            collection_interval_seconds=int(args.interval),
        )
        print(
            "[+] Graceful shutdown complete. Sensor status marked as DISCONNECTED on backend."
        )
    except Exception:
        print("[*] Sensor stopped.")


if __name__ == "__main__":
    main()
