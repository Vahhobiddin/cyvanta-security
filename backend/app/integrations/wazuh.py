"""
Wazuh SIEM / XDR Integration Module for CYVANTA SECURITY.

Implements the two-tier Wazuh 4.x architecture:
A. Wazuh Manager API (port 55000 by default):
   - Authenticates via POST /security/user/authenticate using:
     WAZUH_MANAGER_API_URL, WAZUH_MANAGER_USERNAME, WAZUH_MANAGER_PASSWORD
   - Queries agent inventory and connection status via GET /agents
   - Never converts agent status records into fake security alerts.

B. Wazuh Indexer API (OpenSearch port 9200 by default):
   - Authenticates using separate credentials:
     WAZUH_INDEXER_API_URL, WAZUH_INDEXER_USERNAME, WAZUH_INDEXER_PASSWORD
   - Queries actual security alerts from `wazuh-alerts*` using POST /wazuh-alerts*/_search
   - Parses actual alert fields: alert_id, rule.id, rule.level (severity),
     agent.id / agent.name / agent.ip, rule.mitre (ID & technique), rule.description,
     and timestamp.

CRITICAL REQUIREMENT:
If Wazuh is unavailable or unconfigured, clearly reports:
"WAZUH NOT CONNECTED"
Never fabricates alerts.
"""
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union
import httpx
from ..config import settings


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z"


def _normalize_timestamp(ts_val: Any) -> str:
    if not ts_val or not isinstance(ts_val, str):
        return _utc_now_iso()
    s = ts_val.strip()
    if s.endswith("Z"):
        return s
    if len(s) >= 5 and (s[-5] in ("+", "-")) and ":" not in s[-5:]:
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt.isoformat() + "Z"
    except ValueError:
        return s


def _map_wazuh_level_to_severity(level: int) -> str:
    if level >= 12:
        return "CRITICAL"
    if level >= 8:
        return "HIGH"
    if level >= 5:
        return "MEDIUM"
    return "LOW"


def _extract_mitre_info(rule: Dict[str, Any]) -> str:
    mitre = rule.get("mitre")
    if not isinstance(mitre, dict):
        return "Unmapped"

    raw_ids = mitre.get("id", [])
    if isinstance(raw_ids, str):
        ids = [raw_ids] if raw_ids.strip() else []
    elif isinstance(raw_ids, list):
        ids = [str(x).strip() for x in raw_ids if str(x).strip()]
    else:
        ids = []

    raw_techs = mitre.get("technique", [])
    if isinstance(raw_techs, str):
        techs = [raw_techs] if raw_techs.strip() else []
    elif isinstance(raw_techs, list):
        techs = [str(x).strip() for x in raw_techs if str(x).strip()]
    else:
        techs = []

    if ids and techs:
        return f"{ids[0]} {techs[0]}"[:120]
    if ids:
        return ", ".join(ids)[:120]
    if techs:
        return ", ".join(techs)[:120]
    return "Unmapped"


def parse_wazuh_indexer_hit(
    hit: Dict[str, Any], fallback_idx: int = 0
) -> Optional[Dict[str, Any]]:
    """
    Parses a single OpenSearch hit from `wazuh-alerts*/_search` into the
    canonical CYVANTA SecurityAlert schema.
    """
    if not isinstance(hit, dict):
        return None
    src = hit.get("_source")
    if not isinstance(src, dict):
        return None

    rule = src.get("rule") if isinstance(src.get("rule"), dict) else {}
    agent = src.get("agent") if isinstance(src.get("agent"), dict) else {}
    data_obj = src.get("data") if isinstance(src.get("data"), dict) else {}

    rule_id_raw = str(rule.get("id", "")).strip()
    if not rule_id_raw:
        return None

    try:
        severity_level = int(rule.get("level", 3))
    except (ValueError, TypeError):
        severity_level = 3

    severity = _map_wazuh_level_to_severity(severity_level)
    raw_alert_id = str(
        src.get("id") or hit.get("_id") or f"idx-{fallback_idx}"
    ).strip()
    alert_id = (
        raw_alert_id
        if raw_alert_id.upper().startswith("WAZUH-")
        else f"WAZUH-{raw_alert_id}"
    )[:64]

    agent_id = str(agent.get("id", "")).strip()
    agent_name = str(agent.get("name") or agent_id or "wazuh-manager").strip()[:120]
    agent_ip = str(
        agent.get("ip")
        or data_obj.get("srcip")
        or src.get("predecoder", {}).get("hostname")
        or ""
    ).strip()[:64]

    mitre_technique = _extract_mitre_info(rule)
    description = str(
        rule.get("description")
        or src.get("full_log")
        or f"Wazuh rule {rule_id_raw} triggered on {agent_name}."
    ).strip()

    event_timestamp = _normalize_timestamp(
        src.get("timestamp") or src.get("@timestamp")
    )

    return {
        "alert_id": alert_id,
        "source": "WAZUH",
        "rule_id": rule_id_raw[:64],
        "severity": severity,
        "severity_level": severity_level,
        "agent_id": agent_id[:64],
        "agent_name": agent_name,
        "agent_ip": agent_ip,
        "mitre_technique": mitre_technique,
        "description": description,
        "is_demo": False,
        "event_timestamp": event_timestamp,
    }


class WazuhIntegrationClient:
    def __init__(self):
        self.last_checked_at: str = _utc_now_iso()
        self.last_successful_sync_at: Optional[str] = None

        self.manager_status: str = "NOT_CONFIGURED"
        self.manager_error: str = ""
        self.agent_summary: Dict[str, Any] = {
            "total": 0,
            "active": 0,
            "disconnected": 0,
            "pending": 0,
            "never_connected": 0,
            "agents": [],
        }

        self.indexer_status: str = "NOT_CONFIGURED"
        self.indexer_error: str = ""

    @property
    def is_manager_configured(self) -> bool:
        return settings.is_wazuh_manager_configured

    @property
    def is_indexer_configured(self) -> bool:
        return settings.is_wazuh_indexer_configured

    @property
    def is_configured(self) -> bool:
        return bool(self.is_manager_configured or self.is_indexer_configured)

    def _resolve_ssl_verify(self) -> Union[bool, str]:
        if not settings.wazuh_verify_ssl:
            return False
        if settings.wazuh_ca_bundle_path:
            return settings.wazuh_ca_bundle_path
        return True

    def get_missing_env_vars(self) -> List[str]:
        missing: List[str] = []
        if not settings.wazuh_manager_api_url:
            missing.append("WAZUH_MANAGER_API_URL")
        if not settings.wazuh_manager_username:
            missing.append("WAZUH_MANAGER_USERNAME")
        if not settings.wazuh_manager_password:
            missing.append("WAZUH_MANAGER_PASSWORD")
        if not settings.wazuh_indexer_api_url:
            missing.append("WAZUH_INDEXER_API_URL")
        if not settings.wazuh_indexer_username:
            missing.append("WAZUH_INDEXER_USERNAME")
        if not settings.wazuh_indexer_password:
            missing.append("WAZUH_INDEXER_PASSWORD")
        return missing

    def get_status_summary(self) -> Dict[str, Any]:
        missing = self.get_missing_env_vars()
        manager_cfg = self.is_manager_configured
        indexer_cfg = self.is_indexer_configured

        mgr_status = self.manager_status if manager_cfg else "NOT_CONFIGURED"
        idx_status = self.indexer_status if indexer_cfg else "NOT_CONFIGURED"

        mgr_connected = bool(manager_cfg and mgr_status == "CONNECTED")
        idx_connected = bool(indexer_cfg and idx_status == "CONNECTED")

        overall_connected = (
            bool(mgr_connected and idx_connected) if manager_cfg else idx_connected
        )

        # Explicit display banner required by platform specification
        display_status = (
            "WAZUH CONNECTED" if overall_connected else "WAZUH NOT CONNECTED"
        )

        if not manager_cfg and not indexer_cfg:
            overall_status = "WAZUH NOT CONNECTED"
            overall_msg = (
                "WAZUH NOT CONNECTED — Wazuh Manager and Wazuh Indexer are not configured. "
                "Set WAZUH_MANAGER_API_URL, WAZUH_MANAGER_USERNAME, WAZUH_MANAGER_PASSWORD and "
                "WAZUH_INDEXER_API_URL, WAZUH_INDEXER_USERNAME, WAZUH_INDEXER_PASSWORD in .env."
            )
        elif manager_cfg and not indexer_cfg:
            overall_status = "INDEXER_NOT_CONFIGURED"
            overall_msg = (
                f"WAZUH NOT CONNECTED — Wazuh Manager status is {mgr_status}, but Wazuh Indexer is not configured "
                "(missing WAZUH_INDEXER_API_URL / credentials). Real security alerts require Wazuh Indexer."
            )
        elif indexer_cfg and not manager_cfg:
            overall_status = idx_status if idx_connected else f"INDEXER_{idx_status}"
            overall_msg = (
                f"Wazuh Indexer status is {idx_status}, while Wazuh Manager API is not configured "
                "(missing WAZUH_MANAGER_API_URL / credentials for agent status)."
            )
        elif mgr_connected and idx_connected:
            overall_status = "CONNECTED"
            overall_msg = (
                f"Connected to Wazuh Manager ({settings.wazuh_manager_api_url}) and "
                f"Wazuh Indexer ({settings.wazuh_indexer_api_url}, index={settings.wazuh_indexer_index_pattern})."
            )
        elif mgr_connected and not idx_connected:
            overall_status = f"INDEXER_{idx_status}"
            overall_msg = (
                f"WAZUH NOT CONNECTED (Indexer Unavailable) — Wazuh Manager is CONNECTED ({self.agent_summary.get('active', 0)} active agents), "
                f"but Wazuh Indexer is {idx_status}: {self.indexer_error or 'Unable to query wazuh-alerts*.'}"
            )
        elif not mgr_connected and idx_connected:
            overall_status = f"MANAGER_{mgr_status}"
            overall_msg = (
                f"Wazuh Indexer is CONNECTED, but Wazuh Manager API is unavailable ({mgr_status}): "
                f"{self.manager_error or 'Unable to query manager agent status.'}"
            )
        else:
            overall_status = (
                idx_status if idx_status != "NOT_CONFIGURED" else mgr_status
            )
            overall_msg = (
                f"WAZUH NOT CONNECTED — Manager: [{mgr_status}] {self.manager_error or 'N/A'} | "
                f"Indexer: [{idx_status}] {self.indexer_error or 'N/A'}"
            )

        return {
            "connected": overall_connected,
            "configured": bool(manager_cfg and indexer_cfg),
            "manager_connected": mgr_connected,
            "indexer_connected": idx_connected,
            "status": overall_status,
            "display_status": display_status,
            "verify_ssl": settings.wazuh_verify_ssl,
            "message": overall_msg,
            "missing_env_vars": missing,
            "api_url_masked": settings.wazuh_manager_api_url or None,
            "indexer_url_masked": settings.wazuh_indexer_api_url or None,
            "manager": {
                "configured": manager_cfg,
                "connected": mgr_connected,
                "status": mgr_status,
                "api_url": settings.wazuh_manager_api_url or None,
                "message": (
                    f"Connected to Wazuh Manager API ({self.agent_summary.get('total', 0)} agents registered)."
                    if mgr_connected
                    else (
                        self.manager_error
                        or (
                            "Wazuh Manager credentials configured; pending connection check."
                            if manager_cfg
                            else "WAZUH_MANAGER_API_URL, WAZUH_MANAGER_USERNAME, or WAZUH_MANAGER_PASSWORD not set."
                        )
                    )
                ),
                "agent_summary": self.agent_summary
                if mgr_connected
                else {
                    "total": 0,
                    "active": 0,
                    "disconnected": 0,
                    "pending": 0,
                    "never_connected": 0,
                    "agents": [],
                },
            },
            "indexer": {
                "configured": indexer_cfg,
                "connected": idx_connected,
                "status": idx_status,
                "api_url": settings.wazuh_indexer_api_url or None,
                "index_pattern": settings.wazuh_indexer_index_pattern,
                "message": (
                    f"Connected to Wazuh Indexer Search API ({settings.wazuh_indexer_index_pattern}/_search)."
                    if idx_connected
                    else (
                        self.indexer_error
                        or (
                            "Wazuh Indexer credentials configured; pending connection check."
                            if indexer_cfg
                            else "WAZUH_INDEXER_API_URL, WAZUH_INDEXER_USERNAME, or WAZUH_INDEXER_PASSWORD not set."
                        )
                    )
                ),
            },
            "last_checked_at": self.last_checked_at,
            "last_successful_sync_at": self.last_successful_sync_at,
        }

    @staticmethod
    def _classify_exception(
        exc: Exception, component_name: str, target_url: str
    ) -> Tuple[str, str]:
        if isinstance(exc, httpx.TimeoutException):
            return (
                "TIMEOUT",
                f"Connection to {component_name} ({target_url}) timed out after {settings.wazuh_timeout_seconds}s.",
            )
        if isinstance(exc, ssl.SSLError):
            return (
                "SSL_ERROR",
                f"TLS certificate verification failed for {component_name} ({target_url}). Provide WAZUH_CA_BUNDLE_PATH or trusted certs.",
            )
        if isinstance(exc, httpx.ConnectError):
            err_str = str(exc)
            if "SSL" in err_str.upper() or "CERTIFICATE" in err_str.upper():
                return (
                    "SSL_ERROR",
                    f"TLS certificate verification failed for {component_name} ({target_url}). Provide WAZUH_CA_BUNDLE_PATH.",
                )
            return (
                "UNREACHABLE",
                f"{component_name} unreachable at {target_url}: connection refused or host down.",
            )
        return (
            "UNREACHABLE",
            f"Could not communicate with {component_name} ({type(exc).__name__}): {str(exc)[:140]}",
        )

    async def check_manager_and_agents(self) -> Dict[str, Any]:
        """
        Authenticates with the Wazuh Manager API (/security/user/authenticate)
        and retrieves real agent connection statuses (/agents).
        Does NOT generate fake security alerts from agent status.
        """
        if not self.is_manager_configured:
            self.manager_status = "NOT_CONFIGURED"
            self.manager_error = (
                "Wazuh Manager API environment variables are not configured."
            )
            return self.agent_summary

        base = settings.wazuh_manager_api_url.rstrip("/")
        auth_url = f"{base}/security/user/authenticate"
        try:
            async with httpx.AsyncClient(
                verify=self._resolve_ssl_verify(),
                timeout=float(settings.wazuh_timeout_seconds),
            ) as client:
                resp = await client.post(
                    auth_url,
                    auth=(
                        settings.wazuh_manager_username,
                        settings.wazuh_manager_password,
                    ),
                )
                if resp.status_code == 401:
                    self.manager_status = "AUTH_ERROR"
                    self.manager_error = (
                        "Wazuh Manager authentication failed (HTTP 401). Check WAZUH_MANAGER_USERNAME and WAZUH_MANAGER_PASSWORD."
                    )
                    return self.agent_summary
                if resp.status_code == 403:
                    self.manager_status = "PERMISSION_DENIED"
                    self.manager_error = (
                        "Wazuh Manager user lacks RBAC permissions (HTTP 403)."
                    )
                    return self.agent_summary
                if resp.status_code != 200:
                    self.manager_status = "HTTP_ERROR"
                    self.manager_error = (
                        f"Wazuh Manager returned HTTP {resp.status_code} at {auth_url}."
                    )
                    return self.agent_summary

                body = resp.json() if resp.content else {}
                token = (body.get("data") or {}).get("token")
                if not token:
                    self.manager_status = "PROTOCOL_ERROR"
                    self.manager_error = (
                        "Wazuh Manager returned HTTP 200 without data.token."
                    )
                    return self.agent_summary

                self.manager_status = "CONNECTED"
                self.manager_error = ""

                headers = {"Authorization": f"Bearer {token}"}
                agents_resp = await client.get(
                    f"{base}/agents?limit=100", headers=headers
                )
                if agents_resp.status_code == 200:
                    items = (
                        (agents_resp.json().get("data") or {}).get("affected_items")
                        or []
                    )
                    summary = {
                        "total": len(items),
                        "active": 0,
                        "disconnected": 0,
                        "pending": 0,
                        "never_connected": 0,
                        "agents": [],
                    }
                    for item in items:
                        st = str(item.get("status", "unknown")).lower()
                        if st == "active":
                            summary["active"] += 1
                        elif st == "disconnected":
                            summary["disconnected"] += 1
                        elif st == "pending":
                            summary["pending"] += 1
                        elif st in ("never_connected", "never connected"):
                            summary["never_connected"] += 1
                        summary["agents"].append(
                            {
                                "id": str(item.get("id", "")),
                                "name": str(item.get("name", "unknown")),
                                "ip": str(item.get("ip", "")),
                                "status": st.upper(),
                                "os": (item.get("os") or {}).get("name", "Unknown OS")
                                if isinstance(item.get("os"), dict)
                                else "Unknown OS",
                                "last_keepalive": item.get("lastKeepAlive"),
                            }
                        )
                    self.agent_summary = summary
                return self.agent_summary
        except Exception as exc:
            status_code, err_msg = self._classify_exception(
                exc, "Wazuh Manager API", base
            )
            self.manager_status = status_code
            self.manager_error = err_msg
            return self.agent_summary

    async def query_indexer_alerts(self, limit: int = 25) -> List[Dict[str, Any]]:
        """
        Queries the Wazuh Indexer (OpenSearch) Search API (`/{index_pattern}/_search`)
        for real security alerts from `wazuh-alerts*`.
        """
        if not self.is_indexer_configured:
            self.indexer_status = "NOT_CONFIGURED"
            self.indexer_error = (
                "Wazuh Indexer API is not configured. Set WAZUH_INDEXER_API_URL, "
                "WAZUH_INDEXER_USERNAME, and WAZUH_INDEXER_PASSWORD."
            )
            return []

        base = settings.wazuh_indexer_api_url.rstrip("/")
        index_pattern = settings.wazuh_indexer_index_pattern.lstrip("/")
        search_url = f"{base}/{index_pattern}/_search"

        search_payload = {
            "size": max(1, min(limit, 200)),
            "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "query": {
                "bool": {
                    "must": [
                        {"exists": {"field": "rule.id"}},
                    ]
                }
            },
        }

        try:
            async with httpx.AsyncClient(
                verify=self._resolve_ssl_verify(),
                timeout=float(settings.wazuh_timeout_seconds),
            ) as client:
                resp = await client.post(
                    search_url,
                    auth=(
                        settings.wazuh_indexer_username,
                        settings.wazuh_indexer_password,
                    ),
                    json=search_payload,
                    headers={"Content-Type": "application/json"},
                )
                if resp.status_code == 401:
                    self.indexer_status = "AUTH_ERROR"
                    self.indexer_error = (
                        "Wazuh Indexer authentication failed (HTTP 401). Check WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD."
                    )
                    return []
                if resp.status_code == 403:
                    self.indexer_status = "PERMISSION_DENIED"
                    self.indexer_error = (
                        "Wazuh Indexer user lacks read permissions for wazuh-alerts* (HTTP 403)."
                    )
                    return []
                if resp.status_code == 404:
                    self.indexer_status = "INDEX_NOT_FOUND"
                    self.indexer_error = (
                        f"Wazuh Indexer returned HTTP 404 for index pattern '{index_pattern}'."
                    )
                    return []
                if resp.status_code != 200:
                    self.indexer_status = "HTTP_ERROR"
                    self.indexer_error = (
                        f"Wazuh Indexer returned unexpected HTTP {resp.status_code} from {search_url}."
                    )
                    return []

                body = resp.json() if resp.content else {}
                hits_container = body.get("hits")
                if not isinstance(hits_container, dict):
                    self.indexer_status = "PROTOCOL_ERROR"
                    self.indexer_error = (
                        "Wazuh Indexer response did not contain standard OpenSearch 'hits' structure."
                    )
                    return []

                raw_hits = hits_container.get("hits") or []
                parsed_alerts: List[Dict[str, Any]] = []
                for idx, hit in enumerate(raw_hits):
                    parsed = parse_wazuh_indexer_hit(hit, fallback_idx=idx)
                    if parsed:
                        parsed_alerts.append(parsed)

                self.indexer_status = "CONNECTED"
                self.indexer_error = ""
                self.last_successful_sync_at = _utc_now_iso()
                return parsed_alerts
        except Exception as exc:
            status_code, err_msg = self._classify_exception(
                exc, "Wazuh Indexer API", base
            )
            self.indexer_status = status_code
            self.indexer_error = err_msg
            return []

    async def test_connection(self) -> Dict[str, Any]:
        self.last_checked_at = _utc_now_iso()
        if self.is_manager_configured:
            await self.check_manager_and_agents()
        else:
            self.manager_status = "NOT_CONFIGURED"
            self.manager_error = "Wazuh Manager API is not configured."

        if self.is_indexer_configured:
            await self.query_indexer_alerts(limit=5)
        else:
            self.indexer_status = "NOT_CONFIGURED"
            self.indexer_error = "Wazuh Indexer API is not configured."

        return self.get_status_summary()

    async def fetch_live_alerts(self, limit: int = 25) -> List[Dict[str, Any]]:
        self.last_checked_at = _utc_now_iso()
        if self.is_manager_configured:
            await self.check_manager_and_agents()
        else:
            self.manager_status = "NOT_CONFIGURED"

        if not self.is_indexer_configured:
            self.indexer_status = "NOT_CONFIGURED"
            self.indexer_error = (
                "Wazuh Indexer is not configured; cannot retrieve live alerts from wazuh-alerts*."
            )
            return []

        return await self.query_indexer_alerts(limit=limit)


wazuh_client = WazuhIntegrationClient()
