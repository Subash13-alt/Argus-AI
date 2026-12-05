# ARGUS AI – System Architecture

## High-Level Architecture

```text
+-----------------------------------+
|      React + Vite Dashboard       |
|  Overview | Monitor | Alerts      |
|  Approvals | Logs                 |
|  (REST + WebSocket + 5s Polling)  |
+-----------------+-----------------+
                  |
                  | HTTP / WS (127.0.0.1:8000)
                  v
+-----------------------------------+
|          FastAPI Backend          |
|  Routers -> Services -> Models    |
|  - /analyze, /execute, /actions   |
|  - /approvals, /approve, /reject  |
|  - /logs, /alerts, /stats         |
|  - /ws/events (WebSocket)         |
+--------+-----------------+--------+
         |                 |
         v                 v
+-----------------+  +------------------------------+
|  PostgreSQL DB  |  |  Security Engine Adapter     |
|  (SQLAlchemy +  |  |  (RealSecurityEngineAdapter) |
|   Psycopg 3 +   |  +--------------+---------------+
|   Alembic)      |                 |
|  - users        |                 v
|  - tool_perms   |  +------------------------------+
|  - actions      |  |  ARGUS Security Engine       |
|  - decisions    |  |  (security/* + services/*)   |
|  - approvals    |  |  - Permissions & Allowlist   |
|  - audit_logs   |  |  - Prompt Injection          |
|   (append-only) |  |  - Sensitive Data Redaction  |
+-----------------+  |  - Risk Scoring (0-100)      |
                     |  - Optional Ollama LLM       |
                     |  - Authoritative Policy      |
                     +------------------------------+
```

## Security & Control Invariants

1. **Backend Final Authority:** Client-supplied `decision`, `risk_score`, or `status` fields are never trusted.
2. **Pre-Execution Recheck:** `POST /execute` always re-reads `SecurityDecisionRecord`, `ApprovalRequest`, and `Action.is_executed` from the database before invoking `execute_simulated_tool()`.
3. **Duplicate Execution Prevention:** `Action.is_executed` + `409 Conflict` prevents double execution.
4. **Reviewer Authorization:** Self-approval is blocked (`403`), and only active `ADMIN` or `SECURITY_REVIEWER` users can approve or reject.
5. **Append-Only Audit Trail:** SQLAlchemy `before_update` and `before_delete` hooks prevent mutation/deletion of `AuditLog` records; sensitive values are redacted via `app.utils.redaction`.
6. **Simulated Execution Only:** `app/integrations/simulated_tools.py` performs safe in-memory mock operations for Email, File, and API tools.
