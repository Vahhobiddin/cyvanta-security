"""
Nmap Network Discovery, Service Inventory & Exposure Assessment Integration Module.

Security & Operational Safeguards:
1. Disabled by default (`NMAP_ENABLED=false` in `.env`).
2. Requires explicit user ownership/authorization confirmation (`ownership_confirmed=True`).
3. Enforces strict target scope and CIDR allowlist (`NMAP_ALLOWED_CIDRS` + `AssessmentScope`).
4. Rejects public internet IPs, wildcards, shell metacharacters, and subnets larger than /24.
5. Uses conservative TCP connect (`-sT`) scan profiles with strict timeouts (`NMAP_SCAN_TIMEOUT_SECONDS`).
6. Never implements stealth scanning, evasion, exploitation, or denial-of-service flags.
7. Never executes commands from AI output or shell strings (`shell=False`).
8. Parses standard Nmap XML (`-oX -`) into structured JSON and stores results in PostgreSQL.
"""
import asyncio
import ipaddress
import os
import platform
import re
import shutil
import subprocess
from typing import Any, Callable, Coroutine, Dict, List, Optional, Tuple

try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET  # type: ignore[no-redef]

from ..config import settings

# Strict regex for target tokens (IPv4, IPv4 CIDR, IPv6, or `localhost`)
SAFE_TARGET_TOKEN_RE = re.compile(r"^[0-9a-fA-F:./]+$|^localhost$")

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    "BASIC_DISCOVERY": {
        "code": "BASIC_DISCOVERY",
        "label": "A. Basic Discovery",
        "description": (
            "Conservative host availability check and discovery of top 20 standard TCP service ports."
        ),
        "nmap_args": [
            "-sT",
            "-Pn",
            "-T3",
            "--top-ports",
            "20",

            "--max-retries",
            "2",
            "--host-timeout",
            "30s",
        ],
    },
    "SERVICE_INVENTORY": {
        "code": "SERVICE_INVENTORY",
        "label": "B. Service Inventory",
        "description": (
            "Port and service inventory across top 100 TCP ports with light banner/version identification."
        ),
        "nmap_args": [
            "-sT",
            "-Pn",
            "-sV",
            "--version-light",
            "-T3",
            "--top-ports",
            "100",

            "--max-retries",
            "2",
            "--host-timeout",
            "45s",
        ],
    },
    "SECURITY_EXPOSURE_REVIEW": {
        "code": "SECURITY_EXPOSURE_REVIEW",
        "label": "C. Security Exposure Review",
        "description": (
            "Focused review of administrative, cleartext, database, and remote-access ports "
            "(FTP, SSH, Telnet, SMTP, DNS, HTTP/S, RPC, SMB, MSSQL, Oracle, NFS, MySQL, RDP, PostgreSQL, VNC, Redis, OpenSearch, MongoDB)."
        ),
        "nmap_args": [
            "-sT",
            "-Pn",
            "-sV",
            "--version-light",
            "-T3",
            "-p",
            "21,22,23,25,53,80,110,111,135,139,143,443,445,1433,1521,2049,3306,3389,5432,5900,6379,8000,8080,8443,9200,27017",

            "--max-retries",
            "2",
            "--host-timeout",
            "45s",
        ],
    },
}

# Risk catalog for deterministic port exposure tagging
PORT_EXPOSURE_RULES: Dict[int, Dict[str, str]] = {
    21: {
        "flag": "CLEARTEXT_FTP_EXPOSED",
        "severity": "HIGH",
        "reason": "FTP (TCP/21) transmits credentials and data in cleartext.",
    },
    22: {
        "flag": "SSH_REMOTE_ADMIN_EXPOSED",
        "severity": "LOW",
        "reason": "SSH (TCP/22) administrative interface exposed; verify key-based auth and fail2ban/rate limits.",
    },
    23: {
        "flag": "CRITICAL_TELNET_CLEARTEXT",
        "severity": "CRITICAL",
        "reason": "Telnet (TCP/23) exposes unencrypted interactive remote shell authentication.",
    },
    80: {
        "flag": "UNENCRYPTED_HTTP_SERVICE",
        "severity": "MEDIUM",
        "reason": "HTTP (TCP/80) web service running without TLS transport encryption.",
    },
    135: {
        "flag": "MSRPC_ENDPOINT_MAPPER_EXPOSED",
        "severity": "MEDIUM",
        "reason": "Microsoft RPC Endpoint Mapper (TCP/135) exposed to network segment.",
    },
    139: {
        "flag": "NETBIOS_SSN_EXPOSED",
        "severity": "HIGH",
        "reason": "NetBIOS Session Service (TCP/139) exposed; restrict legacy file-sharing protocols.",
    },
    445: {
        "flag": "SMB_FILE_SHARING_EXPOSED",
        "severity": "HIGH",
        "reason": "SMB (TCP/445) exposed; frequent target for lateral movement and credential relay.",
    },
    1433: {
        "flag": "DATABASE_MSSQL_EXPOSED",
        "severity": "HIGH",
        "reason": "Microsoft SQL Server (TCP/1433) directly reachable on network segment.",
    },
    3306: {
        "flag": "DATABASE_MYSQL_EXPOSED",
        "severity": "HIGH",
        "reason": "MySQL/MariaDB database port (TCP/3306) reachable; restrict to application tier only.",
    },
    3389: {
        "flag": "RDP_REMOTE_DESKTOP_EXPOSED",
        "severity": "HIGH",
        "reason": "Remote Desktop Protocol (TCP/3389) exposed; enforce NLA, MFA, and jump-host isolation.",
    },
    5432: {
        "flag": "DATABASE_POSTGRESQL_EXPOSED",
        "severity": "MEDIUM",
        "reason": "PostgreSQL database service (TCP/5432) listening; verify pg_hba.conf and localhost/VLAN binding.",
    },
    5900: {
        "flag": "VNC_REMOTE_ACCESS_EXPOSED",
        "severity": "HIGH",
        "reason": "VNC remote desktop service (TCP/5900) exposed on network segment.",
    },
    6379: {
        "flag": "CRITICAL_REDIS_DATASTORE_EXPOSED",
        "severity": "CRITICAL",
        "reason": "Redis in-memory datastore (TCP/6379) exposed; often lacks strong authentication by default.",
    },
    8080: {
        "flag": "ALT_HTTP_ADMIN_PORT_EXPOSED",
        "severity": "MEDIUM",
        "reason": "Alternative HTTP/management port (TCP/8080) exposed without TLS.",
    },
    9200: {
        "flag": "SEARCH_INDEXER_API_EXPOSED",
        "severity": "MEDIUM",
        "reason": "OpenSearch/Elasticsearch REST port (TCP/9200) listening; verify TLS and RBAC authentication.",
    },
    27017: {
        "flag": "DATABASE_MONGODB_EXPOSED",
        "severity": "HIGH",
        "reason": "MongoDB port (TCP/27017) exposed on network segment.",
    },
}

# Controlled Sample Nmap XML Output for Authorized Local Lab Verification / Demo Mode
CONTROLLED_LAB_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sT -sV --version-light -T3 -oX - 10.20.1.10 10.20.1.25 10.20.2.18" start="1762588800" version="7.95" xmloutputversion="1.05">
  <scaninfo type="connect" protocol="tcp" numservices="26" services="21,22,23,25,53,80,110,111,135,139,143,443,445,1433,1521,2049,3306,3389,5432,5900,6379,8000,8080,8443,9200,27017"/>
  <host starttime="1762588801" endtime="1762588804">
    <status state="up" reason="syn-ack" reason_ttl="64"/>
    <address addr="10.20.1.10" addrtype="ipv4"/>
    <hostnames><hostname name="uz-fin-dc01.cyvanta.lab" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="53"><state state="open" reason="syn-ack"/><service name="domain" product="Microsoft DNS" version="10.0.20348"/></port>
      <port protocol="tcp" portid="135"><state state="open" reason="syn-ack"/><service name="msrpc" product="Microsoft Windows RPC"/></port>
      <port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" product="Windows Server 2022 microsoft-ds"/></port>
      <port protocol="tcp" portid="3389"><state state="open" reason="syn-ack"/><service name="ms-wbt-server" product="Microsoft Terminal Services"/></port>
    </ports>
    <os><osmatch name="Microsoft Windows Server 2022" accuracy="96"/></os>
    <times srtt="1200" rttvar="400" to="100000"/>
  </host>
  <host starttime="1762588804" endtime="1762588807">
    <status state="up" reason="syn-ack" reason_ttl="64"/>
    <address addr="10.20.1.25" addrtype="ipv4"/>
    <hostnames><hostname name="uz-core-db01.cyvanta.lab" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.2p1 Debian"/></port>
      <port protocol="tcp" portid="5432"><state state="open" reason="syn-ack"/><service name="postgresql" product="PostgreSQL DB" version="16.4"/></port>
      <port protocol="tcp" portid="6379"><state state="open" reason="syn-ack"/><service name="redis" product="Redis key-value store" version="7.2.4"/></port>
    </ports>
    <os><osmatch name="Linux 6.1 (Debian 12)" accuracy="98"/></os>
    <times srtt="850" rttvar="250" to="100000"/>
  </host>
  <host starttime="1762588807" endtime="1762588810">
    <status state="up" reason="syn-ack" reason_ttl="64"/>
    <address addr="10.20.2.18" addrtype="ipv4"/>
    <hostnames><hostname name="uz-app-gw02.cyvanta.lab" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/><service name="ftp" product="vsftpd" version="3.0.5"/></port>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu"/></port>
      <port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.24.0"/></port>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="nginx" version="1.24.0"/></port>
      <port protocol="tcp" portid="8080"><state state="open" reason="syn-ack"/><service name="http-proxy" product="Uvicorn/FastAPI Internal Gateway" version="0.29"/></port>
    </ports>
    <os><osmatch name="Linux 5.15 (Ubuntu 22.04)" accuracy="95"/></os>
    <times srtt="1450" rttvar="350" to="100000"/>
  </host>
  <runstats><finished time="1762588810" elapsed="10.24" summary="Nmap done; 3 IP addresses (3 hosts up) scanned in 10.24 seconds" exit="success"/><hosts up="3" down="0" total="3"/></runstats>
</nmaprun>
"""


def resolve_nmap_binary() -> Optional[str]:
    """
    Locates the Nmap binary across Linux and Windows 11 environments.
    Never executes untrusted paths.
    """
    if settings.nmap_binary_path and os.path.isfile(settings.nmap_binary_path):
        return settings.nmap_binary_path

    which_bin = shutil.which("nmap") or shutil.which("nmap.exe")
    if which_bin:
        return which_bin

    if platform.system().lower() == "windows":
        win_candidates = [
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
            os.path.expandvars(r"%ProgramFiles(x86)%\Nmap\nmap.exe"),
            os.path.expandvars(r"%ProgramFiles%\Nmap\nmap.exe"),
        ]
        for candidate in win_candidates:
            if os.path.isfile(candidate):
                return candidate

    return None


def get_nmap_integration_status() -> Dict[str, Any]:
    nmap_bin = resolve_nmap_binary()
    allowed_nets = [str(n) for n in settings.get_parsed_allowed_networks()]
    binary_installed = bool(nmap_bin)
    ready_for_live_scans = bool(
        settings.nmap_enabled and binary_installed and len(allowed_nets) > 0
    )

    if not settings.nmap_enabled:
        status_code = "DISABLED_BY_POLICY"
        status_label = "Nmap Scanning Disabled (Set NMAP_ENABLED=true in .env)"
    elif not binary_installed:
        status_code = "BINARY_NOT_INSTALLED"
        status_label = "Nmap Binary Not Found on Host (Install Nmap to run live scans)"
    else:
        status_code = "READY"
        status_label = "Authorized Nmap Scanner Ready"

    return {
        "enabled": settings.nmap_enabled,
        "binary_installed": binary_installed,
        "binary_path": nmap_bin,
        "ready": ready_for_live_scans,
        "status": status_code,
        "status_label": status_label,
        "allowed_cidrs": allowed_nets,
        "max_targets_per_scan": settings.nmap_max_targets_per_scan,
        "timeout_seconds": settings.nmap_scan_timeout_seconds,
        "profiles": list(SCAN_PROFILES.values()),
    }


def validate_and_authorize_targets(
    raw_targets: List[str],
    ownership_confirmed: bool,
    scope_cidrs: Optional[List[str]] = None,
) -> Tuple[List[str], int]:
    """
    Validates that:
    1. User explicitly confirmed ownership/authorization (`ownership_confirmed=True`).
    2. Every target is a valid IPv4/IPv6 address or bounded CIDR (no shell characters, no wildcards).
    3. Every target is strictly contained within BOTH the platform allowlist (`NMAP_ALLOWED_CIDRS`)
       and the assessment scope allowlist (`scope_cidrs`).
    4. No target is a public/global internet IP or a broad range (> /24 or > max_targets_per_scan).
    Returns `(normalized_targets, total_host_count)`.
    """
    if not ownership_confirmed:
        raise ValueError(
            "Explicit ownership and authorization confirmation is required before creating a network scan."
        )

    if not raw_targets:
        raise ValueError("At least one authorized target IP or CIDR must be provided.")

    global_allowed = settings.get_parsed_allowed_networks()
    if not global_allowed:
        raise ValueError(
            "No allowed CIDR ranges are configured in NMAP_ALLOWED_CIDRS."
        )

    scope_allowed = (
        settings.get_parsed_allowed_networks(scope_cidrs)
        if scope_cidrs
        else global_allowed
    )

    normalized: List[str] = []
    total_hosts = 0

    for item in raw_targets:
        token = item.strip()
        if not token:
            continue
        if token.lower() == "localhost":
            token = "127.0.0.1"

        if not SAFE_TARGET_TOKEN_RE.match(token) or "*" in token:
            raise ValueError(
                f"Invalid target '{token}'. Only explicit IP addresses or CIDR ranges (no wildcards or hostnames) are permitted."
            )

        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
            else:
                addr = ipaddress.ip_address(token)
                net = ipaddress.ip_network(
                    f"{addr}/{32 if addr.version == 4 else 128}", strict=False
                )
        except ValueError as exc:
            raise ValueError(f"Invalid IP or CIDR target '{token}': {exc}") from exc

        # Reject internet-wide or non-private addresses
        if net.prefixlen == 0:
            raise ValueError("Internet-wide scanning (0.0.0.0/0) is strictly prohibited.")

        if net.version == 4 and net.prefixlen < 24:
            raise ValueError(
                f"Target network '{net}' is broader than /24. Restrict scans to /24 or smaller lab subnets."
            )

        if not (net.is_private or net.is_loopback):
            raise ValueError(
                f"Target '{net}' is a public/external IP address. Only authorized private lab ranges and loopback addresses are permitted."
            )

        in_global = any(
            net.version == allowed.version and net.subnet_of(allowed)
            for allowed in global_allowed
        )
        if not in_global:
            raise ValueError(
                f"Target '{token}' is outside the configured NMAP_ALLOWED_CIDRS allowlist ({', '.join(str(x) for x in global_allowed)})."
            )

        if scope_cidrs:
            parsed_scope = []
            for sc in scope_cidrs:
                try:
                    parsed_scope.append(ipaddress.ip_network(sc.strip(), strict=False))
                except ValueError:
                    pass
            if parsed_scope and not any(
                net.version == snet.version and net.subnet_of(snet)
                for snet in parsed_scope
            ):
                raise ValueError(
                    f"Target '{token}' is outside the selected Assessment Scope allowlist ({', '.join(scope_cidrs)})."
                )

        num_hosts = max(1, net.num_addresses if net.prefixlen == 32 else net.num_addresses - 2)
        total_hosts += num_hosts
        normalized.append(token)

    if not normalized:
        raise ValueError("No valid targets were provided.")

    if total_hosts > settings.nmap_max_targets_per_scan:
        raise ValueError(
            f"Target scope includes {total_hosts} hosts, exceeding NMAP_MAX_TARGETS_PER_SCAN ({settings.nmap_max_targets_per_scan})."
        )

    return normalized, total_hosts


def parse_nmap_xml_output(xml_content: str) -> Dict[str, Any]:
    """
    Parses standard Nmap XML output (`-oX`) into structured JSON records for
    PostgreSQL storage and normalized AI analysis.
    """
    if not xml_content or not xml_content.strip():
        raise ValueError("Empty Nmap XML output received.")

    try:
        root = ET.fromstring(xml_content.strip())
    except Exception as exc:
        raise ValueError(f"Failed to parse Nmap XML output: {exc}") from exc

    if root.tag != "nmaprun":
        raise ValueError("Invalid XML root element: expected <nmaprun>.")

    scanner_args = root.attrib.get("args", "nmap")
    scanner_version = root.attrib.get("version", "unknown")

    hosts_out: List[Dict[str, Any]] = []
    total_open_ports = 0
    total_exposure_findings = 0
    hosts_up_count = 0

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        host_state = (
            status_el.attrib.get("state", "down") if status_el is not None else "down"
        )

        ip_addr = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            if atype in ("ipv4", "ipv6"):
                ip_addr = addr_el.attrib.get("addr", "")
                break
        if not ip_addr:
            continue

        hostname = ip_addr
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None and hn_el.attrib.get("name"):
                hostname = hn_el.attrib["name"]

        os_detected = "Unknown / Unspecified"
        os_el = host_el.find("os")
        if os_el is not None:
            osmatch_el = os_el.find("osmatch")
            if osmatch_el is not None and osmatch_el.attrib.get("name"):
                os_detected = osmatch_el.attrib["name"]

        latency_ms: Optional[int] = None
        times_el = host_el.find("times")
        if times_el is not None and times_el.attrib.get("srtt"):
            try:
                latency_ms = max(1, int(int(times_el.attrib["srtt"]) / 1000))
            except (ValueError, TypeError):
                latency_ms = None

        open_ports: List[Dict[str, Any]] = []
        services_list: List[str] = []
        exposure_flags: List[Dict[str, str]] = []
        highest_severity = "LOW"
        sev_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                st_el = port_el.find("state")
                p_state = (
                    st_el.attrib.get("state", "closed")
                    if st_el is not None
                    else "closed"
                )
                if p_state != "open":
                    continue

                proto = port_el.attrib.get("protocol", "tcp").lower()
                try:
                    port_num = int(port_el.attrib.get("portid", "0"))
                except ValueError:
                    continue

                svc_el = port_el.find("service")
                svc_name = (
                    svc_el.attrib.get("name", "unknown")
                    if svc_el is not None
                    else "unknown"
                )
                product = (
                    svc_el.attrib.get("product", "") if svc_el is not None else ""
                )
                version = (
                    svc_el.attrib.get("version", "") if svc_el is not None else ""
                )
                extrainfo = (
                    svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
                )

                banner = " ".join(
                    part for part in [product, version, extrainfo] if part
                ).strip()

                open_ports.append(
                    {
                        "port": port_num,
                        "protocol": proto,
                        "state": p_state,
                        "service": svc_name,
                        "product": product,
                        "version": version,
                        "banner": banner or svc_name,
                    }
                )
                services_list.append(
                    f"{port_num}/{proto} ({svc_name}{': ' + banner if banner else ''})"
                )

                if port_num in PORT_EXPOSURE_RULES:
                    rule = PORT_EXPOSURE_RULES[port_num]
                    exposure_flags.append(
                        {
                            "port": str(port_num),
                            "service": svc_name,
                            "flag": rule["flag"],
                            "severity": rule["severity"],
                            "reason": rule["reason"],
                        }
                    )
                    if sev_rank.get(rule["severity"], 1) > sev_rank.get(
                        highest_severity, 1
                    ):
                        highest_severity = rule["severity"]

        if host_state == "up":
            hosts_up_count += 1
        total_open_ports += len(open_ports)
        total_exposure_findings += len(exposure_flags)

        hosts_out.append(
            {
                "host_ip": ip_addr,
                "hostname": hostname,
                "host_status": host_state,
                "os_detected": os_detected,
                "latency_ms": latency_ms,
                "open_ports_count": len(open_ports),
                "ports": open_ports,
                "services": services_list,
                "exposure_flags": exposure_flags,
                "risk_level": highest_severity,
            }
        )

    return {
        "scanner_args": scanner_args,
        "scanner_version": scanner_version,
        "hosts_scanned": len(hosts_out),
        "hosts_up": hosts_up_count,
        "total_open_ports": total_open_ports,
        "total_exposure_findings": total_exposure_findings,
        "hosts": hosts_out,
    }


async def execute_authorized_nmap_scan(
    profile_code: str,
    validated_targets: List[str],
    use_demo_dataset: bool = False,
    progress_callback: Optional[
        Callable[[int, str], Coroutine[Any, Any, None]]
    ] = None,
) -> Dict[str, Any]:
    """
    Executes an authorized Nmap scan in a background worker thread without blocking
    the FastAPI event loop, or parses the controlled lab sample XML dataset when
    `use_demo_dataset=True`.
    """
    profile = SCAN_PROFILES.get(profile_code)
    if not profile:
        raise ValueError(f"Unsupported scan profile '{profile_code}'.")

    if use_demo_dataset:
        if progress_callback:
            await progress_callback(
                35,
                "[DEMO LAB MODE] Loading controlled lab Nmap XML sample dataset...",
            )
        await asyncio.sleep(0.3)
        parsed = parse_nmap_xml_output(CONTROLLED_LAB_NMAP_XML)
        if progress_callback:
            await progress_callback(
                90,
                f"[DEMO LAB MODE] Parsed {parsed['hosts_up']} hosts and {parsed['total_open_ports']} open ports.",
            )
        return {
            **parsed,
            "command_summary": f"[DEMO SAMPLE XML] nmap {' '.join(profile['nmap_args'])} {' '.join(validated_targets)}",
            "is_demo": True,
            "execution_mode": "DEMO_CONTROLLED_XML",
        }

    if not settings.nmap_enabled:
        raise RuntimeError(
            "Live Nmap scanning is disabled by default (NMAP_ENABLED=false). "
            "Set NMAP_ENABLED=true in .env after confirming target scope, or run a Controlled Lab Demo Scan."
        )

    nmap_bin = resolve_nmap_binary()
    if not nmap_bin:
        raise RuntimeError(
            "Nmap binary was not found on this host. Install Nmap (Windows 11: `winget install Insecure.Nmap` "
            "or Linux: `apt install nmap`) and verify NMAP_BINARY_PATH, or use Controlled Lab Demo Scan."
        )

    cmd: List[str] = (
        [nmap_bin] + list(profile["nmap_args"]) + ["-oX", "-"] + list(validated_targets)
    )
    cmd_summary = " ".join(cmd)

    if progress_callback:
        await progress_callback(
            25,
            f"Executing conservative Nmap profile '{profile['label']}' against {len(validated_targets)} authorized target(s)...",
        )

    def _run_subprocess() -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=settings.nmap_scan_timeout_seconds,
            shell=False,
            check=False,
        )

    proc = await asyncio.to_thread(_run_subprocess)

    if proc.returncode != 0 and not proc.stdout.strip().startswith("<?xml"):
        stderr_clean = (proc.stderr or "Unknown Nmap execution error").strip()[:300]
        raise RuntimeError(f"Nmap exited with code {proc.returncode}: {stderr_clean}")

    if progress_callback:
        await progress_callback(
            80, "Parsing Nmap XML output into normalized asset and service records..."
        )

    parsed = parse_nmap_xml_output(proc.stdout)
    return {
        **parsed,
        "command_summary": cmd_summary,
        "is_demo": False,
        "execution_mode": "LIVE_NMAP",
    }
