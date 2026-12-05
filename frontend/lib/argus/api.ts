import { Database, FileText, Globe2, Mail, ShieldAlert } from 'lucide-react'
import type { ApprovalItem, SecurityEvent } from './demo-data'

function getApiBase(): string {
  const configured = process.env.NEXT_PUBLIC_ARGUS_API_URL?.trim()
  if (configured) return configured.replace(/\/$/, '')
  if (typeof window !== 'undefined') {
    return `${window.location.protocol}//${window.location.hostname}:8000`
  }
  return 'http://127.0.0.1:8000'
}

function getWsUrl(): string {
  const configured = process.env.NEXT_PUBLIC_ARGUS_WS_URL?.trim()
  if (configured) return configured
  if (typeof window !== 'undefined') {
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    return `${wsProto}//${window.location.hostname}:8000/ws/events`
  }
  return ''
}

export type BackendStats = {
  total_actions: number
  executed_actions: number
  total_audit_logs: number
  allow_count: number
  approve_count: number
  block_count: number
  pending_approvals: number
  approved_approvals: number
  rejected_approvals: number
  average_risk_score: number | null
  event_counts: Record<string, number>
}

export type AnalyzeActionPayload = {
  actor_id: string
  action_type: string
  tool_name?: string
  content: string
  arguments: Record<string, unknown>
  context: Record<string, unknown>
}

export type AnalyzeActionResult = {
  action_id: number
  request_id: string
  actor_id: string
  action_type: string
  tool_name?: string | null
  decision: 'ALLOW' | 'APPROVE' | 'BLOCK'
  risk_score: number
  reason: string
  findings: Array<Record<string, unknown>>
  engine_source: string
  audit_log_id: number
  approval_id?: number | null
  approval_status?: string | null
  created_at: string
}

export type ExecuteActionResult = {
  action_id: number
  request_id: string
  executed: boolean
  decision: string
  approval_status?: string | null
  message: string
  execution_result: Record<string, unknown>
  audit_log_id: number
}

export type DashboardResponse = {
  mode: 'api' | 'demo'
  events?: SecurityEvent[]
  approvals?: ApprovalItem[]
  stats?: BackendStats
  executedActionIds?: string[]
}

type BackendActionRead = {
  id: number
  request_id: string
  actor_id: string
  action_type: string
  tool_name?: string | null
  content: string
  arguments_json?: Record<string, unknown>
  context_json?: Record<string, unknown>
  is_executed?: boolean
  decision?: string | null
  risk_score?: number | null
  reason?: string | null
  approval_status?: string | null
  created_at: string
}

type BackendApprovalRead = {
  id: number
  action_id?: number | null
  request_id: string
  requester_id: string
  action: string
  content: string
  context_json?: Record<string, unknown>
  risk_score: number
  reason: string
  status: string
  created_at: string
}

type BackendAuditLogRead = {
  id: number
  request_id: string
  event_type: string
  actor_id: string
  action: string
  content_preview: string
  risk_score?: number | null
  decision: string
  reason: string
  engine_source: string
  created_at: string
}

function normalizeDecision(decision?: string | null): SecurityEvent['decision'] {
  const upper = (decision || '').toUpperCase()
  if (upper === 'ALLOW') return 'ALLOW'
  if (upper === 'BLOCK') return 'BLOCK'
  return 'APPROVAL REQUIRED'
}

function extractResource(args?: Record<string, unknown>, fallback = 'N/A'): string {
  if (!args) return fallback
  for (const key of ['path', 'recipient', 'url', 'query', 'message_id', 'target']) {
    const val = args[key]
    if (typeof val === 'string' && val.trim()) return val
  }
  return fallback
}

function formatTime(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleTimeString('en-IN', {
    timeZone: 'Asia/Kolkata',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

function pickToolIcon(toolName: string) {
  const lower = toolName.toLowerCase()
  if (lower.includes('mail')) return Mail
  if (lower.includes('file') || lower.includes('drive')) return FileText
  if (lower.includes('http') || lower.includes('api') || lower.includes('web')) return Globe2
  if (lower.includes('db') || lower.includes('sql')) return Database
  return ShieldAlert
}

function mapActionToEvent(item: BackendActionRead): SecurityEvent {
  const decision = normalizeDecision(item.decision)
  const risk = Math.round((item.risk_score ?? 0) * 100)
  const tool = item.tool_name || item.action_type
  const result = item.is_executed
    ? 'Executed'
    : decision === 'BLOCK'
      ? 'Prevented'
      : decision === 'APPROVAL REQUIRED'
        ? item.approval_status === 'APPROVED'
          ? 'Approved · ready to execute'
          : item.approval_status === 'REJECTED'
            ? 'Rejected'
            : 'Awaiting approval'
        : 'Evaluated'

  const reasonText = item.reason || `Backend decision: ${item.decision || 'PENDING'}`
  const lowerReason = reasonText.toLowerCase()

  return {
    id: String(item.id),
    time: formatTime(item.created_at),
    agent: item.actor_id,
    tool,
    action: item.content,
    resource: extractResource(item.arguments_json, item.request_id),
    risk,
    decision,
    result,
    reason: reasonText,
    permission:
      decision === 'BLOCK' || lowerReason.includes('denied') || lowerReason.includes('restricted')
        ? 'Violation · policy denied'
        : 'Verified · backend policy check',
    injection:
      lowerReason.includes('injection') || risk >= 50
        ? 'Detected · suspicious instruction signal'
        : 'Clear · no untrusted instructions found',
    dataCheck:
      lowerReason.includes('secret') || lowerReason.includes('sensitive') || lowerReason.includes('api_key') || lowerReason.includes('token')
        ? 'Sensitive · secret pattern exposed/redacted'
        : 'Clear · no restricted data exposed',
  }
}

function mapApprovalToItem(item: BackendApprovalRead): ApprovalItem {
  const args = (item.context_json?.arguments as Record<string, unknown> | undefined) ?? item.context_json
  const statusLower = item.status.toLowerCase() as ApprovalItem['status']
  return {
    id: String(item.action_id ?? item.id),
    agent: item.requester_id,
    tool: item.action,
    action: item.content,
    resource: extractResource(args, item.request_id),
    risk: Math.round(item.risk_score * 100),
    reason: item.reason,
    timestamp: formatTime(item.created_at),
    status: statusLower,
    icon: pickToolIcon(item.action),
  }
}

function mapAuditToEvent(item: BackendAuditLogRead): SecurityEvent {
  const decision = normalizeDecision(item.decision)
  const risk = Math.round((item.risk_score ?? 0) * 100)
  return {
    id: item.request_id || String(item.id),
    time: formatTime(item.created_at),
    agent: item.actor_id,
    tool: item.action,
    action: item.content_preview,
    resource: item.request_id,
    risk,
    decision,
    result: item.event_type,
    reason: item.reason,
    permission: decision === 'BLOCK' ? 'Violation · denied' : 'Verified',
    injection: risk >= 50 ? 'Detected · elevated risk' : 'Clear',
    dataCheck: 'Inspected · logged with redaction',
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${getApiBase()}${path}`, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...init?.headers },
    cache: 'no-store',
  })
  if (!response.ok) {
    let detail = `Security API responded ${response.status}`
    try {
      const errBody = (await response.json()) as { detail?: string; message?: string }
      if (errBody.detail) detail = errBody.detail
      else if (errBody.message) detail = errBody.message
    } catch {
      /* ignore */
    }
    throw new Error(detail)
  }
  return response.json() as Promise<T>
}

export const api = {
  async getDashboard(): Promise<DashboardResponse> {
    try {
      await request('/health')
      const [actionsRes, approvalsRes, statsRes] = await Promise.all([
        request<{ total: number; items: BackendActionRead[] }>('/actions?limit=50'),
        request<{ total: number; items: BackendApprovalRead[] }>('/approvals?limit=50'),
        request<BackendStats>('/stats'),
      ])
      return {
        mode: 'api',
        events: actionsRes.items.map(mapActionToEvent),
        approvals: approvalsRes.items.map(mapApprovalToItem),
        stats: statsRes,
        executedActionIds: actionsRes.items.filter((a) => a.is_executed).map((a) => String(a.id)),
      }
    } catch {
      return { mode: 'demo' }
    }
  },

  analyzeAction: (payload: AnalyzeActionPayload) =>
    request<AnalyzeActionResult>('/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  executeAction: (actionId: number) =>
    request<ExecuteActionResult>('/execute', {
      method: 'POST',
      body: JSON.stringify({ action_id: actionId }),
    }),

  async getEvents(): Promise<SecurityEvent[]> {
    const res = await request<{ total: number; items: BackendActionRead[] }>('/actions?limit=50')
    return res.items.map(mapActionToEvent)
  },

  async getApprovals(): Promise<ApprovalItem[]> {
    const res = await request<{ total: number; items: BackendApprovalRead[] }>('/approvals?limit=50')
    return res.items.map(mapApprovalToItem)
  },

  submitApproval: (
    id: string,
    decision: 'approved' | 'rejected',
    reviewerId = 'security-admin',
  ) =>
    request(`/approvals/${encodeURIComponent(id)}/${decision === 'approved' ? 'approve' : 'reject'}`, {
      method: 'POST',
      body: JSON.stringify({
        reviewer_id: reviewerId,
        review_notes: `Submitted from ARGUS AI dashboard (${decision})`,
      }),
    }),

  async getAuditLogs(): Promise<SecurityEvent[]> {
    const res = await request<{ total: number; items: BackendAuditLogRead[] }>('/logs?limit=50')
    return res.items.map(mapAuditToEvent)
  },

  connectEvents(onEvent: (event: SecurityEvent) => void) {
    const configuredUrl = getWsUrl()
    if (!configuredUrl) return () => undefined

    let closedByCaller = false
    let socket: WebSocket | null = null
    let reconnectTimer: number | null = null
    let backoffMs = 1000

    const connect = () => {
      if (closedByCaller) return
      socket = new WebSocket(configuredUrl)
      socket.addEventListener('open', () => {
        backoffMs = 1000
      })
      socket.addEventListener('message', (message) => {
        try {
          const parsed = JSON.parse(message.data) as {
            event_type?: string
            timestamp?: string
            data?: Record<string, unknown>
          }
          if (!parsed.event_type || parsed.event_type === 'connection_established' || parsed.event_type === 'pong') {
            return
          }
          const data = parsed.data || {}
          if (data.action_id !== undefined) {
            onEvent({
              id: String(data.action_id),
              time: formatTime(parsed.timestamp || new Date().toISOString()),
              agent: String(data.actor_id || 'agent'),
              tool: String(data.tool_name || 'tool_call'),
              action: parsed.event_type,
              resource: String(data.request_id || `action-${data.action_id}`),
              risk: Math.round(Number(data.risk_score ?? 0) * 100),
              decision: normalizeDecision(typeof data.decision === 'string' ? data.decision : undefined),
              result: data.executed ? 'Executed' : parsed.event_type,
              reason: `Live event: ${parsed.event_type}`,
              permission: 'Verified · backend event',
              injection: 'Inspected',
              dataCheck: 'Inspected',
            })
          }
        } catch {
          /* Ignore malformed upstream frames. */
        }
      })
      socket.addEventListener('close', () => {
        if (closedByCaller) return
        reconnectTimer = window.setTimeout(connect, backoffMs)
        backoffMs = Math.min(backoffMs * 2, 15000)
      })
    }

    connect()
    return () => {
      closedByCaller = true
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer)
      socket?.close()
    }
  },
}
