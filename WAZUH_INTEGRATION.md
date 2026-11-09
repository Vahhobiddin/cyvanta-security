# CYVANTA SECURITY — Wazuh Manager & Wazuh Indexer Integration Guide

This guide documents the architecture and configuration for integrating a real **Wazuh 4.x** deployment with the **CYVANTA SECURITY** backend.

---

## 1. Two-Tier Wazuh Architecture

Wazuh 4.x separates cluster/agent management from alert storage and search:

1. **Wazuh Manager API (`WAZUH_MANAGER_API_URL`, default port `55000`)**:
   - Used for REST API JWT authentication (`POST /security/user/authenticate`) and querying registered agent telemetry and connection states (`GET /agents`).
   - **Never** used to fabricate security alerts from agent status records.
2. **Wazuh Indexer API (`WAZUH_INDEXER_API_URL`, default port `9200`)**:
   - OpenSearch-powered indexing engine where Wazuh Filebeat writes real security alerts into `wazuh-alerts-*` indices.
   - CYVANTA queries `POST /wazuh-alerts*/_search` to retrieve actual alert documents (`_source`), parsing:
     - `rule.id` and `rule.level` (mapped to `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
     - `rule.description`
     - `rule.mitre.id` and `rule.mitre.technique`
     - `agent.id`, `agent.name`, and `agent.ip`
     - `timestamp` / `@timestamp`
   - Retrieved alerts are persisted into the PostgreSQL `security_alerts` table via SQLAlchemy ORM (`db_repo.upsert_security_alert`).

If the Wazuh Indexer is unconfigured or unreachable, CYVANTA reports an explicit disconnected or error status (`INDEXER_NOT_CONFIGURED`, `INDEXER_UNREACHABLE`, `AUTH_ERROR`, `SSL_ERROR`, or `TIMEOUT`) rather than synthesizing fake alerts.

---

## 2. Environment Variables (`.env`)

Configure the following variables in your `.env` file:

```env
# A. Wazuh Manager API (Authentication & Agent Status)
WAZUH_MANAGER_API_URL=https://host.docker.internal:55000
WAZUH_MANAGER_USERNAME=wazuh-wui
WAZUH_MANAGER_PASSWORD=MyS3cr37P450r.*-

# B. Wazuh Indexer API (OpenSearch Security Alerts via wazuh-alerts*/_search)
WAZUH_INDEXER_API_URL=https://host.docker.internal:9200
WAZUH_INDEXER_USERNAME=admin
WAZUH_INDEXER_PASSWORD=SecretPassword
WAZUH_INDEXER_INDEX_PATTERN=wazuh-alerts*

# C. TLS Certificate Verification (Enabled by default)
WAZUH_VERIFY_SSL=true
WAZUH_CA_BUNDLE_PATH=/app/certs/root-ca.pem
WAZUH_TIMEOUT_SECONDS=8
```

---

## 3. Deploying Wazuh Single-Node via Docker & Mounting the Root CA

1. Clone the official Wazuh Docker repository:
   ```bash
   git clone https://github.com/wazuh/wazuh-docker.git -b v4.9.2
   cd wazuh-docker/single-node
   docker compose -f generate-indexer-certs.yml run --rm generator
   docker compose up -d
   ```
2. Copy the generated Wazuh Root CA (`config/wazuh_indexer_ssl_certs/root-ca.pem`) into a local directory (for example `./certs/root-ca.pem`) and mount it into `cyvanta_backend` if using self-signed Wazuh certificates with `WAZUH_VERIFY_SSL=true`.
3. Restart the backend container:
   ```bash
   docker compose up -d backend
   ```
4. Sign in to the **Protected Admin Portal** (`http://localhost:5173`) and click **Test Wazuh Connection** (`POST /api/v1/admin/wazuh/test`) to verify both the Wazuh Manager API and Wazuh Indexer API.
