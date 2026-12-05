# ARGUS AI – PostgreSQL Database Schema & ER Diagram

This document describes the PostgreSQL relational schema for **ARGUS AI**, implemented with SQLAlchemy 2.0, Psycopg 3, and Alembic.

---

## Entity-Relationship Diagram

```mermaid
erDiagram
    users ||--o{ tool_permissions : "has"
    users ||--o{ actions : "initiates"
    users ||--o{ approval_requests : "reviews"
    users ||--o{ audit_logs : "actor"
    actions ||--o| security_decisions : "evaluated_by"
    actions ||--o| approval_requests : "requires"
    actions ||--o{ audit_logs : "logged_in"
    audit_logs ||--o| approval_requests : "triggers"

    users {
        int id PK
        string external_id UK
        string email UK
        string full_name
        string role
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    tool_permissions {
        int id PK
        int user_id FK
        string tool_name
        string permission_level
        jsonb constraints_json
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    actions {
        int id PK
        string request_id UK
        int user_id FK
        string actor_id
        string action_type
        string tool_name
        text content
        jsonb arguments_json
        jsonb context_json
        timestamptz created_at
    }

    security_decisions {
        int id PK
        int action_id FK,UK
        string request_id UK
        string decision
        float risk_score
        text reason
        jsonb findings_json
        string engine_source
        jsonb metadata_json
        timestamptz created_at
    }

    approval_requests {
        int id PK
        int audit_log_id FK,UK
        int action_id FK,UK
        int reviewer_user_id FK
        string request_id UK
        string requester_id
        string action
        text content
        jsonb context_json
        float risk_score
        text reason
        string status
        string reviewer_id
        text review_notes
        timestamptz created_at
        timestamptz reviewed_at
    }

    audit_logs {
        int id PK
        string request_id
        int action_id FK
        int user_id FK
        string event_type
        string actor_id
        string action
        text content_preview
        float risk_score
        string decision
        text reason
        string engine_source
        jsonb metadata_json
        timestamptz created_at
    }
```

---

## Tables & Constraints

### 1. `users` (`app/models/user.py`)
- **Primary Key:** `id`
- **Unique Constraints:** `external_id`, `email`
- **Check Constraints:** `role IN ('USER', 'AGENT', 'SECURITY_REVIEWER', 'ADMIN')`
- **Indexes:** `external_id`, `email`, `role`

### 2. `tool_permissions` (`app/models/tool_permission.py`)
- **Primary Key:** `id`
- **Foreign Keys:** `user_id -> users.id (ON DELETE CASCADE)`
- **Unique Constraints:** `(user_id, tool_name)` (`uq_tool_permissions_user_tool`)
- **Check Constraints:** `permission_level IN ('ALLOW', 'REQUIRE_APPROVAL', 'DENY')`
- **JSONB Columns:** `constraints_json` (structured tool limits/parameters)

### 3. `actions` (`app/models/action.py`)
- **Primary Key:** `id`
- **Foreign Keys:** `user_id -> users.id (ON DELETE SET NULL)`
- **Unique Constraints:** `request_id`
- **JSONB Columns:** `arguments_json` (structured tool/action arguments), `context_json`
- **Indexes:** `request_id`, `user_id`, `actor_id`, `action_type`, `tool_name`, `created_at`

### 4. `security_decisions` (`app/models/security_decision.py`)
- **Primary Key:** `id`
- **Foreign Keys:** `action_id -> actions.id (ON DELETE CASCADE, UNIQUE)`
- **Unique Constraints:** `request_id`
- **Check Constraints:**
  - `decision IN ('ALLOW', 'APPROVE', 'BLOCK')`
  - `risk_score >= 0.0 AND risk_score <= 1.0`
- **JSONB Columns:** `findings_json`, `metadata_json`

### 5. `approval_requests` (`app/models/approval_request.py`)
- **Primary Key:** `id`
- **Foreign Keys:**
  - `audit_log_id -> audit_logs.id (ON DELETE CASCADE, UNIQUE)`
  - `action_id -> actions.id (ON DELETE SET NULL, UNIQUE)`
  - `reviewer_user_id -> users.id (ON DELETE SET NULL)`
- **Check Constraints:**
  - `status IN ('PENDING', 'APPROVED', 'REJECTED')`
  - `risk_score >= 0.0 AND risk_score <= 1.0`
- **JSONB Columns:** `context_json`

### 6. `audit_logs` (`app/models/audit_log.py`)
- **Primary Key:** `id`
- **Foreign Keys:**
  - `action_id -> actions.id (ON DELETE SET NULL)`
  - `user_id -> users.id (ON DELETE SET NULL)`
- **JSONB Columns:** `metadata_json`
- **Indexes:** `request_id`, `action_id`, `user_id`, `event_type`, `actor_id`, `action`, `decision`, `created_at`

---

## Security & Configuration Notes
- Database connection is configured exclusively via `DATABASE_URL` in `.env` (never hardcoded).
- `app/utils/redaction.py` (`redact_database_url`, `redact_sensitive_dict`, `SensitiveDataFilter`) masks passwords, tokens, and API keys before logging.
