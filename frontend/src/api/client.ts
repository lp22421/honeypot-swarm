import { clearAuth, token } from '../auth'
import type {
  AgentDef, AgentRun, AgentStatus, AgentSkill, AnalysisSummaryRecord, AnalyzeResult, ApiErrorBody, Attacker, AttackerAnalyzeResult, AuditEntry, FalsePositive, LlmConfig, LlmTestResult, McpServer, Disposition, EventDetail, EventItem, Health, MainSessionItem, MainSessionMessage, MainTask, Session, SessionStats, SystemConfig,
} from './types'

const BASE = import.meta.env.VITE_API_BASE ?? ''

export class ApiError extends Error {
  code: string
  requestId: string
  constructor(message: string, code = 'UNKNOWN', requestId = '') {
    super(message)
    this.code = code
    this.requestId = requestId
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (token.value) headers.Authorization = `Bearer ${token.value}`

  const res = await fetch(`${BASE}/api${path}`, { headers, ...init })

  if (res.status === 401 && path !== '/auth/login') {
    clearAuth()
    if (!location.hash.startsWith('#/login')) location.hash = '#/login'
  }

  if (!res.ok) {
    let body: ApiErrorBody | null = null
    try {
      body = (await res.json()) as ApiErrorBody
    } catch {
      /* 非 JSON 错误体 */
    }
    throw new ApiError(
      body?.error?.message ?? `请求失败（HTTP ${res.status}）`,
      body?.error?.code ?? `HTTP_${res.status}`,
      body?.request_id ?? '',
    )
  }
  return (await res.json()) as T
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') sp.set(k, String(v))
  }
  const s = sp.toString()
  return s ? `?${s}` : ''
}

export const api = {
  login: (username: string, password: string) =>
    request<{ token: string; user: { username: string; role: string; display_name: string } }>(
      '/auth/login',
      { method: 'POST', body: JSON.stringify({ username, password }) },
    ),

  me: () => request<{ username: string; role: string; display_name: string }>('/auth/me'),

  logout: () => request<{ ok: boolean }>('/auth/logout', { method: 'POST' }),
  health: () => request<Health>('/health'),

  sessions: () => request<Session[]>('/sessions'),
  session: (id: number) => request<Session>(`/sessions/${id}`),

  events: (sessionId: number, opts: { stage?: string; eventType?: string; severityMin?: number; q?: string; limit?: number } = {}) =>
    request<EventItem[]>(`/sessions/${sessionId}/events${qs({
      stage: opts.stage,
      severity_min: opts.severityMin,
      limit: opts.limit,
    })}`),

  traffic: (opts: { session_id?: number; src_ip?: string; src_ips?: string[]; start?: string; end?: string; classification?: string; q?: string; limit?: number } = {}) =>
    request<EventItem[]>(`/events${qs({
      session_id: opts.session_id,
      src_ip: opts.src_ip,
      src_ips: opts.src_ips?.join(','),
      start: opts.start,
      end: opts.end,
      classification: opts.classification,
      q: opts.q,
      limit: opts.limit,
    })}`),
  eventDetail: (id: number) => request<EventDetail>(`/events/${id}`),

  stats: (sessionId: number) => request<SessionStats>(`/sessions/${sessionId}/stats`),

  agents: (sessionId: number) => request<AgentStatus[]>(`/sessions/${sessionId}/agents`),

  analysis: (sessionId: number) => request<AgentRun[]>(`/sessions/${sessionId}/analysis`),

  dispositions: (sessionId: number) => request<Disposition[]>(`/sessions/${sessionId}/dispositions`),

  generateDispositions: (sessionId: number) =>
    request<Disposition[]>(`/sessions/${sessionId}/dispositions/generate`, { method: 'POST' }),

  approveDisposition: (id: number, actor = 'security-admin') =>
    request<Disposition>(`/dispositions/${id}/approve`, {
      method: 'POST', body: JSON.stringify({ actor }),
    }),

  rejectDisposition: (id: number, actor = 'security-admin', reason = '') =>
    request<Disposition>(`/dispositions/${id}/reject`, {
      method: 'POST', body: JSON.stringify({ actor, reason }),
    }),

  audit: (sessionId: number) => request<AuditEntry[]>(`/sessions/${sessionId}/audit`),

  falsePositives: () => request<FalsePositive[]>('/false-positives'),

  chat: (message: string, sessionId?: number, srcIp?: string) =>
    request<{ reply: string; provider: string }>('/chat', {
      method: 'POST', body: JSON.stringify({ message, session_id: sessionId, src_ip: srcIp }),
    }),

  dispatch: (payload: { session_id: number; src_ip?: string; agents?: string[]; command?: string }) =>
    request<{
      session_id: number
      src_ip: string | null
      command: string | null
      agents: string[]
      runs: { agent: string; status: string; summary: string; result: Record<string, any> | null }[]
    }>('/dispatch', { method: 'POST', body: JSON.stringify(payload) }),
  dispatchTraffic: (payload: { agents?: string[]; command?: string; session_id?: number; src_ips?: string[]; start?: string; end?: string }) =>
    request<{
      events: number
      agents: string[]
      command: string | null
      runs: { agent: string; status: string; summary: string; result: Record<string, any> | null }[]
    }>('/dispatch/traffic', { method: 'POST', body: JSON.stringify(payload) }),
  mainSessions: () => request<MainSessionItem[]>('/main-sessions'),

  mainSession: (id: number) =>
    request<{ session: MainSessionItem; target: any; messages: MainSessionMessage[] }>(`/main-sessions/${id}`),

  createMainSession: (title?: string) =>
    request<MainSessionItem>('/main-sessions', { method: 'POST', body: JSON.stringify({ title }) }),

  patchMainSession: (id: number, patch: { title?: string; target?: any }) =>
    request<MainSessionItem>(`/main-sessions/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),

  deleteMainSession: (id: number) =>
    request<{ ok: boolean; id: number }>(`/main-sessions/${id}`, { method: 'DELETE' }),

  createMainTask: (sid: number, payload: { agents?: string[]; command?: string; target: Record<string, any>; message?: string }) =>
    request<MainTask>(`/main-sessions/${sid}/tasks`, { method: 'POST', body: JSON.stringify(payload) }),

  mainTask: (taskId: number) => request<MainTask>(`/main-tasks/${taskId}`),

  mainTasks: (sid: number, limit = 10) => request<MainTask[]>(`/main-sessions/${sid}/tasks?limit=${limit}`),
  addMainMessage: (id: number, msg: { role: string; text: string; meta?: string }) =>
    request<MainSessionMessage>(`/main-sessions/${id}/messages`, { method: 'POST', body: JSON.stringify(msg) }),
  importTraffic: (payload: { source: string; content: string; session_id?: number; session_name?: string }) =>
    request<{ session_id: number; session_name: string; source: string; stats: Record<string, number> }>('/import/traffic', {
      method: 'POST', body: JSON.stringify(payload),
    }),

  agentDefs: () => request<AgentDef[]>('/agent-defs'),

  createAgent: (payload: { name: string; description?: string; prompt?: string; task?: string; model?: string; key?: string; skills?: number[]; mcps?: number[] }) =>
    request<AgentDef>('/agent-defs', { method: 'POST', body: JSON.stringify(payload) }),

  patchAgent: (key: string, patch: Partial<AgentDef> & { enabled?: boolean }) =>
    request<AgentDef>(`/agent-defs/${encodeURIComponent(key)}`, { method: 'PATCH', body: JSON.stringify(patch) }),

  deleteAgent: (key: string) =>
    request<{ ok: boolean }>(`/agent-defs/${encodeURIComponent(key)}`, { method: 'DELETE' }),

  restoreAgents: () =>
    request<{ ok: boolean; added: string[]; agents: AgentDef[] }>('/agent-defs/restore', { method: 'POST' }),

  mcpServers: () => request<McpServer[]>('/mcp-servers'),
  createMcpServer: (payload: {
    name: string; transport: string; endpoint: string; description?: string;
    options?: Record<string, any>; enabled?: boolean
  }) => request<McpServer>('/mcp-servers', { method: 'POST', body: JSON.stringify(payload) }),
  patchMcpServer: (id: number, patch: Partial<McpServer>) =>
    request<McpServer>(`/mcp-servers/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteMcpServer: (id: number) =>
    request<{ ok: boolean }>(`/mcp-servers/${id}`, { method: 'DELETE' }),

  skills: () => request<AgentSkill[]>('/skills'),
  createSkill: (payload: {
    name: string; description?: string; content: string; agents?: string[]; enabled?: boolean
  }) => request<AgentSkill>('/skills', { method: 'POST', body: JSON.stringify(payload) }),
  importSkillMarkdown: (payload: { filename: string; content: string }) =>
    request<AgentSkill>('/skills/import-markdown', { method: 'POST', body: JSON.stringify(payload) }),
  patchSkill: (id: number, patch: Partial<AgentSkill>) =>
    request<AgentSkill>(`/skills/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteSkill: (id: number) =>
    request<{ ok: boolean }>(`/skills/${id}`, { method: 'DELETE' }),
  site: () => request<{ site_name: string; timezone: string; version: string }>('/site'),

  getSystemSettings: () => request<{ settings: SystemConfig; info: { version: string; database: string; api_docs: string; python: string; platform: string } }>('/settings/system'),

  saveSystemSettings: (payload: Partial<SystemConfig>) =>
    request<{ settings: SystemConfig; info: { version: string; database: string; python: string; platform: string } }>('/settings/system', { method: 'PUT', body: JSON.stringify(payload) }),

  testPython: () =>
    request<{ ok: boolean; path: string; output: string }>('/settings/system/test-python', { method: 'POST' }),
  cleanupData: () => request<{ ok: boolean; deleted: number; retention_days: number }>('/settings/system/cleanup', { method: 'POST' }),

  testWebhook: () =>
    request<{ ok: boolean; status?: number; error?: string }>('/settings/system/test-webhook', { method: 'POST' }),

  changePassword: (oldPassword: string, newPassword: string) =>
    request<{ ok: boolean }>('/auth/change-password', {
      method: 'POST', body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
    }),

  getLlmSettings: () => request<LlmConfig>('/settings/llm'),

  saveLlmSettings: (payload: Partial<LlmConfig> & { api_key?: string }) =>
    request<LlmConfig>('/settings/llm', { method: 'PUT', body: JSON.stringify(payload) }),

  testLlm: () => request<LlmTestResult>('/settings/llm/test', { method: 'POST' }),

  allAttackers: () => request<Attacker[]>('/attackers'),
  analysisSummary: (limit = 20) => request<{ records: AnalysisSummaryRecord[] }>(`/analysis-summary?limit=${limit}`),

  attackers: (sessionId: number) => request<Attacker[]>(`/sessions/${sessionId}/attackers`),

  attackerAnalysis: (sessionId: number, ip: string) =>
    request<AgentRun[]>(`/sessions/${sessionId}/attackers/${encodeURIComponent(ip)}/analysis`),

  analyzeAttacker: (sessionId: number, ip: string, agents?: string[]) =>
    request<AttackerAnalyzeResult>(
      `/sessions/${sessionId}/attackers/${encodeURIComponent(ip)}/analyze`,
      { method: 'POST', body: JSON.stringify(agents ? { agents } : {}) },
    ),

  analyze: (sessionId: number, agent = 'all') =>
    request<AnalyzeResult>(`/sessions/${sessionId}/analyze`, {
      method: 'POST',
      body: JSON.stringify({ agent }),
    }),
}
























