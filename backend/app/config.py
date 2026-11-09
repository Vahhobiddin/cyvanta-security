import ipaddress
import os
import secrets
from dataclasses import dataclass, field
from typing import List

FORBIDDEN_EXAMPLE_SECRETS = {
    "",
    "CHANGE_ME_STRONG_DB_PASSWORD_2026",
    "CHANGE_ME_WITH_64_CHAR_HEX_RANDOM_SECRET_KEY_FOR_PRODUCTION",
    "ChangeMe!CyvantaAdmin2026",
    "CyvantaAdmin!2026",
    "CHANGE_ME_SENSOR_SHARED_TOKEN_2026",
    "YOUR_GEMINI_API_KEY_HERE",
    "changeme",
    "password",
    "admin",
    "secret",
}


def _parse_bool(val: str, default: bool = False) -> bool:
    if val is None or val == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _parse_csv(val: str, default: List[str]) -> List[str]:
    if not val:
        return list(default)
    return [item.strip() for item in val.split(",") if item.strip()]


@dataclass
class Settings:
    app_env: str = field(
        default_factory=lambda: os.getenv("APP_ENV", "development").strip().lower()
    )
    app_host: str = field(default_factory=lambda: os.getenv("APP_HOST", "127.0.0.1"))
    app_port: int = field(default_factory=lambda: int(os.getenv("APP_PORT", "8000")))
    cors_origins: List[str] = field(
        default_factory=lambda: _parse_csv(
            os.getenv("CORS_ORIGINS", ""),
            [
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:3000",
            ],
        )
    )

    # PostgreSQL Database URL (used consistently via SQLAlchemy ORM for all entities)
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg2://cyvanta_user:CHANGE_ME_STRONG_DB_PASSWORD_2026@localhost:5432/cyvanta_security",
        ).strip()
    )

    # Development-only Demo Mode (disabled by default; never enabled in production)
    demo_mode_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("DEMO_MODE_ENABLED", "false"), False)
    )

    # JWT & Password Hashing Settings
    jwt_secret_key: str = field(
        default_factory=lambda: os.getenv("JWT_SECRET_KEY", "").strip()
        or secrets.token_hex(32)
    )
    jwt_algorithm: str = field(
        default_factory=lambda: os.getenv("JWT_ALGORITHM", "HS256")
    )
    jwt_expire_minutes: int = field(
        default_factory=lambda: int(
            os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "120")
        )
    )

    # Bootstrap Admin Account & Default Organization
    admin_initial_username: str = field(
        default_factory=lambda: os.getenv("ADMIN_INITIAL_USERNAME", "admin").strip()
    )
    admin_initial_email: str = field(
        default_factory=lambda: os.getenv(
            "ADMIN_INITIAL_EMAIL", "admin@cyvanta.local"
        ).strip()
    )
    admin_initial_password: str = field(
        default_factory=lambda: os.getenv("ADMIN_INITIAL_PASSWORD", "").strip()
    )
    admin_initial_role: str = field(
        default_factory=lambda: os.getenv("ADMIN_INITIAL_ROLE", "superadmin").strip()
    )
    default_org_code: str = field(
        default_factory=lambda: os.getenv("DEFAULT_ORG_CODE", "CYV-ORG-DEFAULT").strip()
    )
    default_org_name: str = field(
        default_factory=lambda: os.getenv(
            "DEFAULT_ORG_NAME", "CYVANTA Authorized Security Lab"
        ).strip()
    )

    # Contact Form Rate Limiting
    contact_rate_limit_max: int = field(
        default_factory=lambda: int(
            os.getenv("CONTACT_RATE_LIMIT_MAX_REQUESTS", "5")
        )
    )
    contact_rate_limit_window: int = field(
        default_factory=lambda: int(
            os.getenv("CONTACT_RATE_LIMIT_WINDOW_SECONDS", "300")
        )
    )

    # Optional Outbound Email Notification Configuration (Disabled by default)
    smtp_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("SMTP_ENABLED", "false"), False)
    )
    smtp_host: str = field(default_factory=lambda: os.getenv("SMTP_HOST", "").strip())
    smtp_port: int = field(default_factory=lambda: int(os.getenv("SMTP_PORT", "587")))
    smtp_username: str = field(
        default_factory=lambda: os.getenv("SMTP_USERNAME", "").strip()
    )
    smtp_password: str = field(
        default_factory=lambda: os.getenv("SMTP_PASSWORD", "").strip()
    )
    smtp_use_tls: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("SMTP_USE_TLS", "true"), True)
    )
    smtp_from_email: str = field(
        default_factory=lambda: os.getenv("SMTP_FROM_EMAIL", "").strip()
    )
    contact_notification_email: str = field(
        default_factory=lambda: os.getenv("CONTACT_NOTIFICATION_EMAIL", "").strip()
    )

    # -----------------------------------------------------------------------
    # 1. Nmap Network Assessment Integration (Disabled by default until configured)
    # -----------------------------------------------------------------------
    nmap_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("NMAP_ENABLED", "false"), False)
    )
    nmap_binary_path: str = field(
        default_factory=lambda: os.getenv("NMAP_BINARY_PATH", "").strip()
    )
    nmap_allowed_cidrs: List[str] = field(
        default_factory=lambda: _parse_csv(
            os.getenv("NMAP_ALLOWED_CIDRS", ""),
            [
                "127.0.0.1/32",
                "10.20.0.0/16",
                "192.168.0.0/16",
                "172.16.0.0/12",
            ],
        )
    )
    nmap_scan_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("NMAP_SCAN_TIMEOUT_SECONDS", "120"))
    )
    nmap_max_targets_per_scan: int = field(
        default_factory=lambda: int(os.getenv("NMAP_MAX_TARGETS_PER_SCAN", "64"))
    )
    nmap_rate_limit_max: int = field(
        default_factory=lambda: int(os.getenv("NMAP_RATE_LIMIT_MAX_REQUESTS", "10"))
    )
    nmap_rate_limit_window: int = field(
        default_factory=lambda: int(os.getenv("NMAP_RATE_LIMIT_WINDOW_SECONDS", "300"))
    )

    # -----------------------------------------------------------------------
    # 2. Wireshark / TShark Passive Sensor Configuration (Disabled by default)
    # -----------------------------------------------------------------------
    sensor_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("SENSOR_ENABLED", "false"), False)
    )
    sensor_registration_token: str = field(
        default_factory=lambda: os.getenv("SENSOR_REGISTRATION_TOKEN", "").strip()
    )
    sensor_heartbeat_timeout_seconds: int = field(
        default_factory=lambda: int(
            os.getenv("SENSOR_HEARTBEAT_TIMEOUT_SECONDS", "120")
        )
    )
    sensor_allowed_interfaces: List[str] = field(
        default_factory=lambda: _parse_csv(
            os.getenv("SENSOR_ALLOWED_INTERFACES", ""),
            [
                "eth0",
                "Ethernet",
                "Wi-Fi",
                "lo",
                "Loopback",
                "1",
                "2",
                "3",
                "4",
                "any",
            ],
        )
    )

    # -----------------------------------------------------------------------
    # 3. Wazuh SIEM / XDR Integration (Manager API + Indexer API)
    # -----------------------------------------------------------------------
    wazuh_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("WAZUH_ENABLED", "true"), True)
    )
    wazuh_manager_api_url: str = field(
        default_factory=lambda: os.getenv(
            "WAZUH_MANAGER_API_URL", os.getenv("WAZUH_API_URL", "")
        ).strip()
    )
    wazuh_manager_username: str = field(
        default_factory=lambda: os.getenv(
            "WAZUH_MANAGER_USERNAME", os.getenv("WAZUH_USERNAME", "")
        ).strip()
    )
    wazuh_manager_password: str = field(
        default_factory=lambda: os.getenv(
            "WAZUH_MANAGER_PASSWORD", os.getenv("WAZUH_PASSWORD", "")
        ).strip()
    )

    wazuh_indexer_api_url: str = field(
        default_factory=lambda: os.getenv("WAZUH_INDEXER_API_URL", "").strip()
    )
    wazuh_indexer_username: str = field(
        default_factory=lambda: os.getenv("WAZUH_INDEXER_USERNAME", "").strip()
    )
    wazuh_indexer_password: str = field(
        default_factory=lambda: os.getenv("WAZUH_INDEXER_PASSWORD", "").strip()
    )
    wazuh_indexer_index_pattern: str = field(
        default_factory=lambda: os.getenv(
            "WAZUH_INDEXER_INDEX_PATTERN", "wazuh-alerts*"
        ).strip()
        or "wazuh-alerts*"
    )

    wazuh_verify_ssl: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("WAZUH_VERIFY_SSL", "true"), True)
    )
    wazuh_ca_bundle_path: str = field(
        default_factory=lambda: os.getenv("WAZUH_CA_BUNDLE_PATH", "").strip()
    )
    wazuh_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("WAZUH_TIMEOUT_SECONDS", "8"))
    )

    # -----------------------------------------------------------------------
    # 4. Google Gemini AI Security Analysis Integration (Backend-Only Key)
    # -----------------------------------------------------------------------
    gemini_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("GEMINI_ENABLED", "true"), True)
    )
    gemini_api_key: str = field(
        default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip()
    )
    gemini_model: str = field(
        default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
        or "gemini-2.5-flash"
    )
    gemini_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("GEMINI_TIMEOUT_SECONDS", "45"))
    )
    gemini_require_data_approval: bool = field(
        default_factory=lambda: _parse_bool(
            os.getenv("GEMINI_REQUIRE_DATA_APPROVAL", "true"), True
        )
    )
    gemini_rate_limit_max: int = field(
        default_factory=lambda: int(os.getenv("GEMINI_RATE_LIMIT_MAX_REQUESTS", "10"))
    )
    gemini_rate_limit_window: int = field(
        default_factory=lambda: int(
            os.getenv("GEMINI_RATE_LIMIT_WINDOW_SECONDS", "300")
        )
    )

    @property
    def is_wazuh_manager_configured(self) -> bool:
        return bool(
            self.wazuh_enabled
            and self.wazuh_manager_api_url
            and self.wazuh_manager_username
            and self.wazuh_manager_password
        )

    @property
    def is_wazuh_indexer_configured(self) -> bool:
        return bool(
            self.wazuh_enabled
            and self.wazuh_indexer_api_url
            and self.wazuh_indexer_username
            and self.wazuh_indexer_password
        )

    @property
    def is_wazuh_configured(self) -> bool:
        return bool(
            self.is_wazuh_manager_configured or self.is_wazuh_indexer_configured
        )

    @property
    def is_gemini_configured(self) -> bool:
        return bool(
            self.gemini_enabled
            and self.gemini_api_key
            and self.gemini_api_key not in FORBIDDEN_EXAMPLE_SECRETS
        )

    @property
    def is_email_configured(self) -> bool:
        return bool(
            self.smtp_enabled
            and self.smtp_host
            and self.smtp_from_email
            and self.contact_notification_email
        )

    def get_parsed_allowed_networks(
        self, extra_cidrs: List[str] | None = None
    ) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        networks: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        combined = list(self.nmap_allowed_cidrs) + (extra_cidrs or [])
        for raw in combined:
            token = raw.strip()
            if not token:
                continue
            try:
                net = ipaddress.ip_network(token, strict=False)
                # Never allow 0.0.0.0/0 or ::/0 internet-wide ranges
                if net.prefixlen == 0:
                    continue
                networks.append(net)
            except ValueError:
                continue
        return networks

    def validate_security_policy(self) -> List[str]:
        """
        Validates environment secret strength and scanning safety policies.
        In production mode (APP_ENV=production), raises RuntimeError if any example
        credentials, weak secrets, or internet-wide CIDRs are present.
        """
        issues: List[str] = []
        raw_jwt_env = os.getenv("JWT_SECRET_KEY", "").strip()

        if raw_jwt_env in FORBIDDEN_EXAMPLE_SECRETS or len(self.jwt_secret_key) < 32:
            issues.append(
                "JWT_SECRET_KEY is not set, uses an example value, or is shorter than 32 characters."
            )

        if (
            not self.admin_initial_password
            or self.admin_initial_password in FORBIDDEN_EXAMPLE_SECRETS
            or len(self.admin_initial_password) < 12
        ):
            issues.append(
                "ADMIN_INITIAL_PASSWORD is missing, set to an example credential, or shorter than 12 characters."
            )

        if self.sensor_enabled:
            if (
                self.sensor_registration_token in FORBIDDEN_EXAMPLE_SECRETS
                or len(self.sensor_registration_token) < 24
            ):
                issues.append(
                    "SENSOR_ENABLED=true requires a strong SENSOR_REGISTRATION_TOKEN (>= 24 characters, not an example value)."
                )

        if self.nmap_enabled and not self.get_parsed_allowed_networks():
            issues.append(
                "NMAP_ENABLED=true requires at least one valid private/lab subnet in NMAP_ALLOWED_CIDRS."
            )

        if self.app_env == "production" and self.demo_mode_enabled:
            issues.append("DEMO_MODE_ENABLED must be false when APP_ENV=production.")

        if self.app_env == "production" and issues:
            raise RuntimeError(
                "CRITICAL PRODUCTION SECURITY POLICY VIOLATION: " + " | ".join(issues)
            )
        return issues


settings = Settings()
