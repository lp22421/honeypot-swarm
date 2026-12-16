export interface Health {
  status: string
  app: string
  version: string
  database: string
  uptime_seconds: number
  request_id: string
}

export interface Session {
  id: number
  name: string
  sensor: string
  status: string
  created_at: string
  updated_at: string
}

export interface SessionStats {
  events: number
  commands: number
  logins: number
  max_severity: number
  stages: Record<string, number>
}

export interface EventItem {
  id: number
  session_id: number
  source: string
  sensor: string
  session_key: string
  eventid: string
  event_type: string
  stage: string
  severity: number
  src_ip: string
  username: string
  command: string
  ts: string
}

export interface EventDetail extends EventItem {
  raw: string
}

export interface AgentStatus {
  agent: string
  status: string
  progress: number
  summary: string
}

export interface ApiErrorBody {
  error: { code: string; message: string; detail?: unknown }
  request_id?: string
}

export interface Evidence {
  event_id: number
  note: string
  command: string
  severity: number
}

export interface Finding {
  stage: string
  title: string
  detail: string
  severity: number
  evidence: Evidence[]
}

export interface ObserverResult {
  agent: string
  session_id: number
  stage_path: string[]
  stage_counts: Record<string, number>
  findings: Finding[]
  narrative: string
  confidence: number
  provider: string
  tokens: number
  generated_at: string
}

export interface AgentRun {
  id: number
  agent: string
  status: 'idle' | 'running' | 'done' | 'error'
  progress: number
  summary: string
  result: ObserverResult | null
}

export interface ProfileResult {
  agent: string
  session_id: number
  intent: string
  intent_label: string
  skill_level: string
  attacker_type: string
  attacker_type_label: string
  predicted_next: string[]
  confidence: number
  signals: Record<string, string | number>
  narrative: string
  evidence: Evidence[]
  provider: string
  tokens: number
  generated_at: string
  // 分析总结攻击链 Agent：合并复核 / 情报后的字段
  chain_summary?: string
  summary?: string
  risk_level?: string
  risk_label?: string
  iocs?: IOC[]
  ttps?: TTP[]
  actions?: DefenseAction[]
  verdict?: string
  issues?: CriticIssue[]
  original_confidence?: number
  adjusted_confidence?: number
  profile_narrative?: string
  attack_method?: string
  attack_method_principle?: string
  attack_techniques?: AttackTechnique[]
  skills_applied?: string[]
  mcp_calls?: McpCallRecord[]
  mcp_tools?: string[]
  mcp_errors?: { server?: string; error: string }[]
  mcp_servers?: string[]
}

export interface McpCallRecord {
  server_id?: number
  server: string
  tool: string
  arguments?: Record<string, any>
  reason?: string
  status: string
  result?: string
  error?: string
}

export interface AttackTechnique {
  code: string
  name: string
  principle: string
  priority?: number
  evidence_ids?: number[]
}

export interface AnalyzeResult {
  runs: AgentRun[]
  pipeline: string[]
}

export interface CriticIssue {
  code: string
  level: 'info' | 'warn' | 'critical'
  message: string
  evidence_ids: number[]
}

export interface VerdictResult {
  agent: string
  session_id: number
  verdict: 'pass' | 'warn' | 'reject'
  issues: CriticIssue[]
  original_confidence: number
  adjusted_confidence: number
  narrative: string
  provider: string
  tokens: number
  generated_at: string
}

export interface IOC {
  type: 'ip' | 'url' | 'username' | 'file' | 'hash'
  value: string
  note: string
}

export interface TTP {
  id: string
  name: string
  stage: string
}

export interface DefenseAction {
  priority: number
  action: string
  reason: string
}

export interface IntelReport {
  agent: string
  session_id: number
  risk_level: 'high' | 'medium' | 'low' | 'review'
  risk_label: string
  summary: string
  attacker: Record<string, string>
  iocs: IOC[]
  ttps: TTP[]
  actions: DefenseAction[]
  confidence: number
  narrative: string
  provider: string
  tokens: number
  generated_at: string
}

export interface GraphNode {
  id: string
  kind: 'source' | 'stage' | 'intent' | string
  stage: string
  label: string
  intent: string
  severity: number
  summary: string
  commands: string[]
}

export interface GraphEdge {
  source: string
  target: string
  label?: string
}

export interface AttackGraphResult {
  agent?: string
  session_id?: number
  title?: string
  source_ip?: string
  intent?: string
  intent_label?: string
  risk_level?: string
  risk_label?: string
  nodes: GraphNode[]
  edges: GraphEdge[]
  svg?: string
  narrative?: string
  confidence?: number
  provider?: string
  tokens?: number
}

export interface AnalysisSummaryAgent {
  agent: string
  name: string
  status: string
  narrative: string
  summary: string
}

export interface AnalysisSummaryRecord {
  task_id: number
  main_session_id: number
  main_session_title: string
  status: string
  command: string
  created_at: string | null
  finished_at: string | null
  label: string
  events: number
  session_id: number | null
  session_ids: number[]
  src_ips: string[]
  target: Record<string, any>
  agents: AnalysisSummaryAgent[]
  summary: {
    chain_summary: string
    intent_label: string
    risk_level: string
    risk_label: string
    iocs_count: number
    actions_count: number
    verdict: string
    issues_count: number
    attack_method: string
    attack_method_principle: string
    skills_applied: string[]
  }
  graph: AttackGraphResult | null
  legacy: boolean
  history_count: number
}

export interface Disposition {
  id: number
  session_id: number
  action_type: string
  action_text: string
  target: string
  reason: string
  priority: number
  risk_level: string
  status: 'pending' | 'approved' | 'rejected' | 'executed' | 'failed'
  executable: boolean
  result: string
  decided_by: string
  created_at: string | null
  decided_at: string | null
  executed_at: string | null
}

export interface AuditEntry {
  id: number
  session_id: number
  disposition_id: number
  actor: string
  action: string
  target: string
  result: string
  detail: string
  created_at: string | null
}

export interface BaitSpec {
  name: string
  kind: 'credential' | 'config' | 'data' | 'network' | 'document' | 'canary'
  path: string
  content_preview: string
  purpose: string
  priority: number
  risk_note: string
}

export interface BaitPlan {
  agent: string
  session_id: number
  strategy: string
  baits: BaitSpec[]
  deployable: boolean
  notes: string[]
  confidence: number
  narrative: string
  provider: string
  tokens: number
  generated_at: string
}

export interface ChainNode {
  stage: string
  label: string
  count: number
}

export interface AttackerStep {
  title: string
  stage: string
  count: number
  severity: number
  sample: string
}

export interface AttackerRecommendation {
  priority: number
  action: string
  reason: string
}

export interface Attacker {
  session_id: number
  src_ip: string
  attack_type: string
  attack_label: string
  session_name?: string
  family: string | null
  steps: AttackerStep[]
  recommendations: AttackerRecommendation[]
  risk: string
  events: number
  commands: number
  is_attack: boolean
  attack_events: number
  normal_events: number
  logins: number
  max_severity: number
  sessions: number
  stage_counts: Record<string, number>
  stage_path: string[]
  chain: ChainNode[]
  first_seen: string | null
  last_seen: string | null
}

export interface AttackerAnalyzeResult {
  attacker: string
  pipeline: string[]
  runs: AgentRun[]
}



export interface FalsePositive {
  session_id: number
  session_name: string
  src_ip: string
  attack_type: string
  attack_label: string
  risk: string
  events: number
  commands: number
  max_severity: number
  reason: string
  kind: string
  confidence: number
  evidence_event_ids: number[]
}

export interface LlmConfig {
  provider: string
  base_url: string
  has_key: boolean
  api_key_masked: string
  model_fast: string
  model_strong: string
  timeout: number
  retries: number
  agent_models: Record<string, string>
  effective: { provider: string; enabled: boolean; base_url: string }
}

export interface LlmTestResult {
  ok: boolean
  provider: string
  model: string
  latency_ms: number
  error: string | null
  text: string
}

export interface AgentDef {
  key: string
  name: string
  description: string
  kind: 'builtin' | 'custom'
  model: string
  enabled: boolean
  sort: number
  prompt: string
}

export interface McpServer {
  id: number
  name: string
  transport: string
  endpoint: string
  options: Record<string, any>
  description: string
  enabled: boolean
  created_at: string | null
}

export interface AgentSkill {
  id: number
  name: string
  description: string
  content: string
  agents: string[]
  enabled: boolean
  created_at: string | null
}

export interface SystemConfig {
  site_name: string
  timezone: string
  token_ttl_hours: number
  password_min_length: number
  login_max_failures: number
  login_lock_minutes: number
  data_retention_days: number
  webhook_url: string
  constraint_inject_builtin: boolean
  constraint_inject_custom: boolean
  traffic_capture: boolean
  experimental_auto_deps: boolean
  web_search_enabled: boolean
  web_search_provider: string
  auto_bind_traffic: boolean
  http_proxy: string
  python_interpreter: string
}

export interface MainSessionItem {
  id: number
  title: string
  created_by: string
  created_at: string
  updated_at: string
  message_count: number
  agents?: string[]
}

export interface MainSessionMessage {
  id: number
  role: string
  text: string
  meta: string
  created_at: string
}

export interface MainTaskRun {
  agent: string
  status: string
  progress: number
  summary: string
  result?: Record<string, any> | null
}

export interface MainTask {
  id: number
  main_session_id: number
  status: string
  command: string
  created_at: string
  started_at: string | null
  finished_at: string | null
  runs: MainTaskRun[]
}



