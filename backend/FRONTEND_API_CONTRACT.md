# ARGUS AI – Frontend-Backend API Contract

Base URL (local development): `http://127.0.0.1:8000`  
WebSocket URL (local development): `ws://127.0.0.1:8000/ws/events`

---

## 1. REST Endpoints

### System
- **`GET /`** — Service metadata (`service`, `version`, `status`, `docs`, `health`).
- **`GET /health`** — Returns `status` (`"ok"` | `"degraded"`), `database_connected`, `database_status`, `security_engine_mode`, `security_engine_source`.

### Actions
- **`POST /analyze`**
  - Request: `{ actor_id, action_type, tool_name?, content, arguments?, context? }`
  - Response (`200 OK`): `{ action_id, request_id, actor_id, action_type, tool_name, decision ("ALLOW"|"APPROVE"|"BLOCK"), risk_score (0.0–1.0), reason, findings, engine_source, audit_log_id, approval_id?, approval_status?, created_at }`
- **`POST /execute`**
  - Request: `{ action_id }` (or inline `{ actor_id, action_type, tool_name?, content, arguments?, context? }`)
  - Response (`200 OK`): `{ action_id, request_id, executed, decision, approval_status, message, execution_result, audit_log_id }`
  - Errors: `403` (blocked, pending approval, or rejected), `404` (action not found), `409` (duplicate execution).
- **`GET /actions?actor_id=&action_type=&tool_name=&decision=&limit=50&offset=0`**
  - Response (`200 OK`): `{ total, limit, offset, items: ActionRead[] }`
- **`GET /actions/{action_id}`**
  - Response (`200 OK`): `ActionRead` (`404` if missing).

### Approvals
- **`GET /approvals?status=&requester_id=&limit=50&offset=0`**
  - Response (`200 OK`): `{ total, items: ApprovalRead[] }`
- **`GET /approvals/{action_id}`**
  - Response (`200 OK`): `ApprovalRead` (`404` if missing).
- **`POST /approvals/{action_id}/approve`**
  - Request: `{ reviewer_id, review_notes? }`
  - Response (`200 OK`): `ApprovalRead` (`status: "APPROVED"`).
  - Errors: `403` (self-approval or unauthorized reviewer), `404` (not found), `409` (already finalized).
- **`POST /approvals/{action_id}/reject`**
  - Request: `{ reviewer_id, review_notes? }`
  - Response (`200 OK`): `ApprovalRead` (`status: "REJECTED"`).
  - Errors: `403`, `404`, `409`.

### Monitoring
- **`GET /logs?decision=&actor_id=&event_type=&action_id=&request_id=&search=&limit=50&offset=0`**
  - Response (`200 OK`): `{ total, items: AuditLogRead[] }`
- **`GET /alerts?min_risk_score=0.5&decision=&limit=50&offset=0`**
  - Response (`200 OK`): `{ total, limit, offset, items: AlertItem[] }`
- **`GET /stats`**
  - Response (`200 OK`): `{ total_actions, executed_actions, total_audit_logs, allow_count, approve_count, block_count, pending_approvals, approved_approvals, rejected_approvals, average_risk_score, event_counts }`

---

## 2. WebSocket Live Events (`/ws/events`)

Every server message is JSON:
```json
{
  "event_type": "action_analyzed | action_executed | approval_decided | connection_established | pong",
  "timestamp": "2026-12-04T18:30:00+00:00",
  "data": {}
}
```

### Client Resilience Requirements
1. **Reconnect Handling:** Reconnect with exponential backoff (e.g., `1s -> 2s -> 4s -> 8s`, capped at `15s`) whenever the WebSocket closes or errors.
2. **Polling Fallback:** Whenever the WebSocket is not in `OPEN` state, the frontend automatically falls back to polling `/stats`, `/actions`, `/approvals`, `/alerts`, and `/logs` every `5s`.
3. **Backend Authority:** The frontend never computes or overrides security decisions; it renders decisions returned by the backend and handles `403`, `404`, `409`, `422`, and `503` responses gracefully.
