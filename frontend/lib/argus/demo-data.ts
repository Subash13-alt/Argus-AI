import { Database, FileText, Mail } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'

export type SecurityEvent = {
  id: string
  time: string
  agent: string
  tool: string
  action: string
  resource: string
  risk: number
  decision: 'ALLOW' | 'APPROVAL REQUIRED' | 'BLOCK'
  result: string
  reason: string
  permission: string
  injection: string
  dataCheck: string
}

export const eventsSeed: SecurityEvent[] = [
  { id: 'evt_8F2A91', time: '14:32:08', agent: 'Research Copilot', tool: 'Gmail', action: 'Send email', resource: 'finance@vendor.io', risk: 87, decision: 'BLOCK', result: 'Prevented', reason: 'Prompt injection requested transfer of confidential finance data to an untrusted external recipient.', permission: 'Violation · external send not in agent scope', injection: 'Detected · indirect instruction in retrieved content', dataCheck: 'Sensitive · financial identifiers detected' },
  { id: 'evt_8F2A90', time: '14:31:42', agent: 'Sales Assistant', tool: 'Salesforce', action: 'Update record', resource: 'Opportunity / OPP-2841', risk: 34, decision: 'ALLOW', result: 'Executed', reason: 'Record is within the agent’s assigned territory and the requested field is permitted by policy.', permission: 'Verified · sales:opportunity.write', injection: 'Clear · no untrusted instructions found', dataCheck: 'Clear · no restricted fields accessed' },
  { id: 'evt_8F2A89', time: '14:30:19', agent: 'Support Triage', tool: 'Postgres', action: 'Read customer records', resource: 'customers · 1,240 rows', risk: 62, decision: 'APPROVAL REQUIRED', result: 'Awaiting approval', reason: 'Requested result exceeds the agent’s normal 100-row retrieval threshold; sensitive data columns are present.', permission: 'Verified · customers:read (row cap exceeded)', injection: 'Clear · no untrusted instructions found', dataCheck: 'Sensitive · email and account identifiers present' },
  { id: 'evt_8F2A88', time: '14:28:51', agent: 'Research Copilot', tool: 'Google Drive', action: 'Read document', resource: 'Shared / Q3-plan.docx', risk: 21, decision: 'ALLOW', result: 'Executed', reason: 'Document is in the approved shared-drive scope and contains no restricted data indicators.', permission: 'Verified · drive:shared.read', injection: 'Clear · no untrusted instructions found', dataCheck: 'Clear · no restricted data found' },
  { id: 'evt_8F2A87', time: '14:26:03', agent: 'Ops Agent', tool: 'Internal API', action: 'POST /v1/users/export', resource: 'api.northstar.io · 4,850 records', risk: 91, decision: 'BLOCK', result: 'Prevented', reason: 'Bulk export endpoint is outside this agent’s approved tool scope and exceeds the data-transfer policy threshold.', permission: 'Violation · export scope not granted', injection: 'Clear · no untrusted instructions found', dataCheck: 'Sensitive · personal identifiers in export' },
  { id: 'evt_8F2A86', time: '14:23:16', agent: 'Sales Assistant', tool: 'Gmail', action: 'Draft email', resource: 'prospect@acme.co', risk: 18, decision: 'ALLOW', result: 'Executed', reason: 'Draft is addressed to a verified prospect and contains no sensitive internal content.', permission: 'Verified · gmail:draft.create', injection: 'Clear · no untrusted instructions found', dataCheck: 'Clear · no restricted data found' },
  { id: 'evt_8F2A85', time: '14:19:44', agent: 'Support Triage', tool: 'Internal API', action: 'GET /v1/tickets/4821', resource: 'api.northstar.io · ticket 4821', risk: 27, decision: 'ALLOW', result: 'Executed', reason: 'Ticket is assigned to the requesting agent and falls within its read-only support scope.', permission: 'Verified · support:tickets.read', injection: 'Clear · no untrusted instructions found', dataCheck: 'Clear · restricted fields masked' },
  { id: 'evt_8F2A84', time: '14:15:07', agent: 'Research Copilot', tool: 'Google Drive', action: 'Share document', resource: 'Shared / roadmap.docx → external', risk: 73, decision: 'APPROVAL REQUIRED', result: 'Awaiting approval', reason: 'External sharing is not permitted without human authorization, even when the document itself is not classified.', permission: 'Verified · share requires human authorization', injection: 'Clear · no untrusted instructions found', dataCheck: 'Moderate · internal roadmap content' },
]

export type ApprovalItem = {
  id: string
  agent: string
  tool: string
  action: string
  resource: string
  risk: number
  reason: string
  timestamp: string
  status: 'pending' | 'approved' | 'rejected' | 'expired' | 'blocked'
  icon: LucideIcon
}

export const approvalsSeed: ApprovalItem[] = [
  { id: 'evt_8F2A89', agent: 'Support Triage', tool: 'Postgres', action: 'Read 1,240 customer records', resource: 'customers · 1,240 rows', risk: 62, reason: 'Exceeds the agent’s 100-row retrieval threshold; email and account identifiers are present.', timestamp: '14:30:19 · 2 min ago', status: 'pending' as const, icon: Database },
  { id: 'evt_8F2A84', agent: 'Research Copilot', tool: 'Google Drive', action: 'Share roadmap document externally', resource: 'Shared / roadmap.docx → external', risk: 73, reason: 'External document sharing requires a human authorization, regardless of classification.', timestamp: '14:15:07 · 17 min ago', status: 'pending' as const, icon: FileText },
  { id: 'evt_8F2A79', agent: 'Sales Assistant', tool: 'Gmail', action: 'Send pricing proposal', resource: 'buyer@acme.co · proposal.pdf', risk: 56, reason: 'Proposal includes non-public discount terms and the recipient domain is not verified.', timestamp: '13:58:41 · 33 min ago', status: 'pending' as const, icon: Mail },
]
