<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api/client'
import { canAnalyze, isAdmin, token } from '../auth'
import AttackChainGraph from '../components/AttackChainGraph.vue'
import type { AgentRun, AgentStatus, AttackGraphResult, Attacker, AuditEntry, Disposition, EventDetail, EventItem, IntelReport, ProfileResult, Session, SessionStats } from '../api/types'

const props = defineProps<{ id: string }>()
const route = useRoute()
const router = useRouter()

const session = ref<Session | null>(null)
const stats = ref<SessionStats | null>(null)
const events = ref<EventItem[]>([])
const agents = ref<AgentStatus[]>([])
const runs = ref<Record<string, AgentRun>>({})
const analyzing = ref(false)
const dispositions = ref<Disposition[]>([])
const auditLogs = ref<AuditEntry[]>([])
const disposing = ref(false)
const liveOn = ref(true)
const liveConnected = ref(false)
const reconnecting = ref(false)
const lastEventId = ref(0)
let es: EventSource | null = null
const loading = ref(true)
const error = ref('')
const initialTab = route.query.tab
const tab = ref<'events' | 'agents' | 'chain' | 'attackers' | 'disposition'>(
  initialTab === 'agents' ? 'agents'
    : initialTab === 'chain' ? 'chain'
      : initialTab === 'attackers' ? 'attackers'
        : initialTab === 'disposition' ? 'disposition'
          : 'events',
)
const stageFilter = ref<string>('')

// ---- 攻击者（按来源 IP 拆分的单次攻击）----
const attackers = ref<Attacker[]>([])
const attackerRuns = ref<Record<string, AgentRun[]>>({})
const attackerAnalyzing = ref('')

function attackerRun(ip: string, agent: string): AgentRun | undefined {
  return (attackerRuns.value[ip] ?? []).find((r) => r.agent === agent)
}
function attackerResult(ip: string, agent: string): Record<string, any> | null {
  const r = attackerRun(ip, agent)
  return (r?.result as unknown as Record<string, any>) ?? null
}
function attackerRiskClass(risk: string): string {
  return risk === 'high' ? 'p-red' : risk === 'medium' ? 'p-org' : risk === 'low' ? 'p-blu' : 'p-gry'
}

async function loadAttackers() {
  try {
    attackers.value = (await api.attackers(sessionId.value)).filter((a) => a.is_attack)
    const map: Record<string, AgentRun[]> = {}
    await Promise.all(attackers.value.map(async (a) => {
      try {
        map[a.src_ip] = await api.attackerAnalysis(sessionId.value, a.src_ip)
      } catch {
        map[a.src_ip] = []
      }
    }))
    attackerRuns.value = map
  } catch {
    /* 攻击者视图失败不影响主流程 */
  }
}

async function analyzeAttacker(ip: string) {
  attackerAnalyzing.value = ip
  error.value = ''
  try {
    const res = await api.analyzeAttacker(sessionId.value, ip)
    attackerRuns.value = { ...attackerRuns.value, [ip]: res.runs }
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    attackerAnalyzing.value = ''
  }
}

const detail = ref<EventDetail | null>(null)
const detailLoading = ref(false)

const observerRun = computed(() => runs.value['observer'])
const analystRun = computed(() => runs.value['profiler'])
const analysis = computed<ProfileResult | null>(
  () => (analystRun.value?.result as unknown as ProfileResult | null) ?? null)
const designerRun = computed(() => runs.value['designer'])
const designerResult = computed<Record<string, any> | null>(
  () => (designerRun.value?.result as unknown as Record<string, any> | null) ?? null)
const graphs = computed<AttackGraphResult[]>(() => {
  const r = designerResult.value
  return r && Array.isArray(r.nodes) && r.nodes.length > 0
    ? [r as unknown as AttackGraphResult] : []
})
const report = computed<IntelReport | null>(() => {
  const a = analysis.value
  if (!a || !a.actions || a.actions.length === 0) return null
  return {
    risk_level: (a.risk_level || 'low') as IntelReport['risk_level'],
    risk_label: a.risk_label || '低',
    summary: a.summary || '',
    iocs: a.iocs || [],
    ttps: a.ttps || [],
    actions: a.actions,
    confidence: a.confidence,
  } as IntelReport
})

async function loadDispositions() {
  dispositions.value = await api.dispositions(sessionId.value)
  auditLogs.value = await api.audit(sessionId.value)
}

async function generateDispositions() {
  disposing.value = true
  error.value = ''
  try {
    dispositions.value = await api.generateDispositions(sessionId.value)
    auditLogs.value = await api.audit(sessionId.value)
    tab.value = 'disposition'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    disposing.value = false
  }
}

async function decide(d: Disposition, approve: boolean) {
  try {
    if (approve) await api.approveDisposition(d.id)
    else await api.rejectDisposition(d.id, 'security-admin', '人工驳回')
    await loadDispositions()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

function statusClass(s: string): string {
  return s === 'executed' ? 'p-grn' : s === 'pending' ? 'p-org'
    : s === 'rejected' ? 'p-gry' : s === 'failed' ? 'p-red' : 'p-blu'
}
function statusLabel(s: string): string {
  return ({ pending: '待审批', approved: '已通过', rejected: '已驳回',
            executed: '已执行', failed: '失败' } as Record<string, string>)[s] ?? s
}

function disconnectStream() {
  es?.close()
  es = null
  liveConnected.value = false
  reconnecting.value = false
}

function connectStream() {
  if (!liveOn.value || !Number.isFinite(sessionId.value)) return
  disconnectStream()
  const t = token.value ? `&token=${encodeURIComponent(token.value)}` : ''
  es = new EventSource(`/api/sessions/${sessionId.value}/stream?last_id=${lastEventId.value}${t}`)
  // 乐观置为已连接：浏览器拿到响应头即建立流，出错时 onerror 会降级
  liveConnected.value = true
  reconnecting.value = false

  es.onopen = () => { liveConnected.value = true }
  es.addEventListener('ready', () => { liveConnected.value = true })

  es.addEventListener('event', (ev: MessageEvent) => {
    try {
      const item = JSON.parse(ev.data) as EventItem
      lastEventId.value = Math.max(lastEventId.value, item.id)
      if (events.value.some((e) => e.id === item.id)) return
      events.value.unshift(item)
      if (stats.value) {
        stats.value.events += 1
        if (item.event_type === 'command') stats.value.commands += 1
        if (item.event_type === 'auth_success') stats.value.logins += 1
        stats.value.max_severity = Math.max(stats.value.max_severity, item.severity)
      }
    } catch {
      /* 忽略坏帧 */
    }
  })

  es.onerror = () => {
    liveConnected.value = false
    reconnecting.value = true
    es?.close()
    es = null
    if (liveOn.value) window.setTimeout(connectStream, 3000)
  }
}

function toggleLive() {
  liveOn.value = !liveOn.value
  if (liveOn.value) connectStream()
  else disconnectStream()
}

async function runAnalysis() {
  analyzing.value = true
  error.value = ''
  try {
    const res = await api.analyze(sessionId.value, 'all')
    const map: Record<string, AgentRun> = { ...runs.value }
    for (const r of res.runs) map[r.agent] = r
    runs.value = map
    agents.value = await api.agents(sessionId.value)
    tab.value = 'agents'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    analyzing.value = false
  }
}

const sessionId = computed(() => Number(props.id))

const STAGE_LABEL: Record<string, string> = {
  recon: '侦察',
  brute_force: '暴力破解',
  initial_access: '初始访问',
  discovery: '环境发现',
  credential_access: '凭据访问',
  lateral: '横向移动',
  collection: '数据收集',
  evasion: '痕迹清理',
  execution: '命令执行',
  session: '会话',
  unknown: '未识别',
}
const STAGE_ORDER = [
  'recon', 'brute_force', 'initial_access', 'discovery',
  'credential_access', 'lateral', 'collection', 'execution', 'evasion',
]

const AGENT_LABEL: Record<string, { name: string; color: string }> = {
  observer: { name: '信息搜集', color: '#22d3ee' },
  profiler: { name: '分析总结', color: '#8b5cf6' },
  designer: { name: '意图绘图', color: '#f59e0b' },
}

const stages = computed(() => {
  const fromStats = stats.value?.stages ?? {}
  const list = Object.entries(fromStats)
    .filter(([k]) => k !== 'session')
    .sort((a, b) => b[1] - a[1])
  return list
})

const filtered = computed(() =>
  stageFilter.value ? events.value.filter((e) => e.stage === stageFilter.value) : events.value,
)

async function load() {
  if (!Number.isFinite(sessionId.value)) return
  loading.value = true
  error.value = ''
  try {
    const [s, st, ev, ag, an, dp, au] = await Promise.all([
      api.session(sessionId.value),
      api.stats(sessionId.value),
      api.events(sessionId.value, { limit: 1000 }),
      api.agents(sessionId.value),
      api.analysis(sessionId.value),
      api.dispositions(sessionId.value),
      api.audit(sessionId.value),
    ])
    session.value = s
    stats.value = st
    // 后端按时间正序返回，这里倒序展示（最新在上）
    events.value = [...ev].reverse()
    agents.value = ag
    const map: Record<string, AgentRun> = {}
    for (const r of an) map[r.agent] = r
    runs.value = map
    dispositions.value = dp
    auditLogs.value = au
    lastEventId.value = events.value.reduce((m, e) => Math.max(m, e.id), 0)
    loadAttackers()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
    // 首次数据就绪后再接实时流，游标从当前最大 id 开始
    if (liveOn.value) connectStream()
    // 从左侧子会话进入时，滚动到对应 Agent
    if (route.query.agent) window.setTimeout(scrollToAgent, 400)
  }
}

async function openDetail(ev: EventItem) {
  detailLoading.value = true
  try {
    detail.value = await api.eventDetail(ev.id)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    detailLoading.value = false
  }
}

function closeDetail() { detail.value = null }

function timeOnly(ts: string): string {
  return ts.slice(11, 19)
}
function sevClass(v: number): string {
  return v >= 80 ? 'p-red' : v >= 60 ? 'p-org' : v >= 40 ? 'p-blu' : 'p-gry'
}

function riskClass(v: string): string {
  return v === 'high' ? 'p-red' : v === 'medium' ? 'p-org' : v === 'review' ? 'p-pu' : 'p-grn'
}

function verdictClass(v: string): string {
  return v === 'pass' ? 'p-grn' : v === 'warn' ? 'p-org' : 'p-red'
}
function verdictLabel(v: string): string {
  return ({ pass: '复核通过', warn: '需注意', reject: '不通过' } as Record<string, string>)[v] ?? v
}
function levelLabel(l: string): string {
  return ({ info: '提示', warn: '警告', critical: '严重' } as Record<string, string>)[l] ?? l
}

function skillLabel(s: string): string {
  return ({ low: '低', mid: '中', high: '高' } as Record<string, string>)[s] ?? s
}

watch(() => props.id, () => { disconnectStream(); load() })

// 左侧子会话点击：滚到对应 Agent 的卡片并高亮
function scrollToAgent() {
  const a = String(route.query.agent || '')
  if (!a) return
  nextTick(() => {
    window.setTimeout(() => {
      const el = document.getElementById(`agent-${a}`)
      if (!el) return
      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
      el.classList.add('agent-hit')
      window.setTimeout(() => el.classList.remove('agent-hit'), 1800)
    }, 250)
  })
}
watch(() => route.query.agent, () => {
  if (route.query.agent) {
    tab.value = 'agents'
    scrollToAgent()
  }
})

// 地址栏里的 tab 变化时同步切换（组件复用时不会重新 mount）
watch(() => route.query.tab, (t) => {
  if (t === 'agents' || t === 'chain' || t === 'attackers' || t === 'disposition') tab.value = t
  else if (t === 'events' || !t) tab.value = 'events'
})
onMounted(load)
onUnmounted(disconnectStream)
</script>

<template>
  <div>
    <div class="hd">
      <button class="btn back" @click="router.push('/sessions')">← 返回</button>
      <div v-if="session" class="title">
        <h2>{{ session.name }}</h2>
        <p class="dim2 mono">#{{ session.id }} · {{ session.sensor }} · {{ session.created_at.replace('T',' ').slice(0,19) }}</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error" class="err">加载失败：{{ error }}</div>

    <template v-else>
      <div class="kpis">
        <div class="card kpi"><span>事件</span><b>{{ stats?.events ?? 0 }}</b></div>
        <div class="card kpi"><span>命令</span><b>{{ stats?.commands ?? 0 }}</b></div>
        <div class="card kpi"><span>登录成功</span><b>{{ stats?.logins ?? 0 }}</b></div>
        <div class="card kpi"><span>最高风险</span>
          <b :style="{ color: (stats?.max_severity ?? 0) >= 80 ? 'var(--rd)' : 'var(--tx)' }">
            {{ stats?.max_severity ?? 0 }}
          </b>
        </div>
      </div>

      <div class="tabs">
        <button :class="['tab', tab === 'events' ? 'on' : '']" @click="tab = 'events'">
          事件日志 <em>{{ events.length }}</em>
        </button>
        <button :class="['tab', tab === 'agents' ? 'on' : '']" @click="tab = 'agents'">
          Agent 状态 <em>{{ agents.length }}</em>
        </button>
        <button :class="['tab', tab === 'chain' ? 'on' : '']" @click="tab = 'chain'">
          攻击链
        </button>
        <button :class="['tab', tab === 'attackers' ? 'on' : '']" @click="tab = 'attackers'">
          攻击者 <em>{{ attackers.length }}</em>
        </button>
        <button :class="['tab', tab === 'disposition' ? 'on' : '']" @click="tab = 'disposition'">
          处置 <em>{{ dispositions.length }}</em>
        </button>
      </div>

      <!-- 事件日志 -->
      <div v-show="tab === 'events'" class="card" style="padding:0;overflow:hidden">
        <div class="filters">
          <button :class="['chip', stageFilter === '' ? 'on' : '']" @click="stageFilter = ''">
            全部 {{ events.length }}
          </button>
          <button
            v-for="[st, n] in stages" :key="st"
            :class="['chip', stageFilter === st ? 'on' : '']"
            @click="stageFilter = st"
          >
            {{ STAGE_LABEL[st] ?? st }} {{ n }}
          </button>
          <div class="grow"></div>
          <button :class="['live', liveOn && liveConnected ? 'on' : '']" @click="toggleLive">
            <i class="dot"></i>
            {{ liveOn ? (liveConnected ? '实时接收中' : (reconnecting ? '重连中…' : '连接中…')) : '已暂停' }}
          </button>
        </div>

        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th style="width:76px">时间</th>
                <th style="width:110px">阶段</th>
                <th style="width:110px">类型</th>
                <th style="width:130px">来源 IP</th>
                <th>命令 / 内容</th>
                <th style="width:60px">风险</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="e in filtered" :key="e.id" @click="openDetail(e)">
                <td class="mono dim">{{ timeOnly(e.ts) }}</td>
                <td><span class="pill p-gry">{{ STAGE_LABEL[e.stage] ?? e.stage }}</span></td>
                <td class="mono dim2" style="font-size:11px">{{ e.event_type }}</td>
                <td class="mono">{{ e.src_ip }}</td>
                <td class="mono cmd">{{ e.command || e.username || '—' }}</td>
                <td><span :class="['pill', sevClass(e.severity)]">{{ e.severity }}</span></td>
              </tr>
              <tr v-if="filtered.length === 0">
                <td colspan="6" class="empty">该筛选条件下没有事件</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Agent 状态 -->
      <div v-show="tab === 'agents'" class="agentpane">
        <div class="abar">
          <b>信息搜集 Agent</b>
          <span class="dim2" style="font-size:11px;margin-left:8px">
            {{ observerRun?.result ? '已生成结论' : '尚未分析' }}
          </span>
          <span v-if="observerRun?.result" class="pill p-gry" style="margin-left:10px">
            模型：{{ observerRun.result.provider === 'fake' ? '假模型（未配置 Key）' : observerRun.result.provider }}
          </span>
          <div class="grow"></div>
          <button class="btn pri" :disabled="analyzing || !canAnalyze()" @click="runAnalysis">
            {{ analyzing ? '分析中…' : observerRun?.result ? '重新分析' : '运行分析' }}
          </button>
        </div>

        <template v-if="observerRun?.result || analysis || designerResult">
          <template v-if="observerRun?.result">
          <div id="agent-observer" class="card">
            <div class="rh">
              <b>研判结论</b>
              <span :class="['pill', observerRun.result.confidence >= 0.8 ? 'p-grn' : 'p-org']">
                置信度 {{ observerRun.result.confidence }}
              </span>
            </div>
            <p class="narr">{{ observerRun.result.narrative }}</p>
            <div class="pathline">
              <template v-for="(s, i) in observerRun.result.stage_path" :key="s">
                <span class="step">{{ STAGE_LABEL[s] ?? s }}</span>
                <span v-if="i < observerRun.result.stage_path.length - 1" class="arrow">→</span>
              </template>
            </div>
          </div>

          <div class="card">
            <div class="rh">
              <b>关键发现</b>
              <span class="dim2" style="font-size:11px">{{ observerRun.result.findings.length }} 条</span>
            </div>
            <div v-for="f in observerRun.result.findings" :key="f.stage" class="finding">
              <div class="fh">
                <span class="pill p-gry">{{ STAGE_LABEL[f.stage] ?? f.stage }}</span>
                <b>{{ f.title }}</b>
                <div class="grow"></div>
                <span :class="['pill', sevClass(f.severity)]">{{ f.severity }}</span>
              </div>
              <div class="fd mono">{{ f.detail }}</div>
              <div class="fe">
                证据：
                <span v-for="ev in f.evidence" :key="ev.event_id" class="ev mono">#{{ ev.event_id }}</span>
              </div>
            </div>
          </div>

          </template>

          <div v-if="analysis" id="agent-profiler" class="card">
            <div class="rh">
              <b>分析总结攻击链</b>
              <span :class="['pill', analysis.confidence >= 0.8 ? 'p-grn' : 'p-org']">
                置信度 {{ analysis.confidence }}
              </span>
              <span v-if="analysis.risk_level" :class="['pill', riskClass(analysis.risk_level)]">
                风险 {{ analysis.risk_label }}
              </span>
              <div class="grow"></div>
              <span class="pill p-pu">{{ analysis.attacker_type_label }}</span>
            </div>

            <div class="pgrid">
              <div><span>意图</span><b>{{ analysis.intent_label }}</b></div>
              <div><span>技能</span><b>{{ skillLabel(analysis.skill_level) }}</b></div>
              <div><span>来源 IP</span><b class="mono">{{ analysis.signals?.primary_src_ip ?? '—' }}</b></div>
              <div><span>会话数</span><b class="mono">{{ analysis.signals?.sessions ?? '—' }}</b></div>
            </div>

            <div v-if="analysis.attack_method" class="method-box">
              <div class="mb-h">
                <span class="pill p-red">攻击手段</span>
                <b>{{ analysis.attack_method }}</b>
              </div>
              <div v-if="analysis.attack_method_principle" class="mb-p">
                <b>原理：</b>{{ analysis.attack_method_principle }}
              </div>
              <div v-if="analysis.attack_techniques?.length" class="mb-techs">
                <span
                  v-for="(t, idx) in analysis.attack_techniques" :key="t.code || idx"
                  class="tech" :title="t.principle"
                >{{ t.name }}</span>
              </div>
            </div>
            <div v-if="analysis.skills_applied?.length" class="skill-applied">
              <span class="pill p-pu">严格执行 Skill</span>
              <span v-for="n in analysis.skills_applied" :key="n" class="skill-chip">{{ n }}</span>
            </div>
            <div v-if="analysis.mcp_calls?.length || analysis.mcp_tools?.length" class="mcp-box">
              <div class="mcp-h">
                <span class="pill p-blu">MCP 工具</span>
                <span class="dim2" style="font-size: 11px">Agent 自主判断</span>
              </div>
              <div v-for="(c, idx) in analysis.mcp_calls || []" :key="idx" class="mcp-line">
                <span :class="['pill', c.status === 'done' ? 'p-grn' : 'p-red']">
                  {{ c.status === 'done' ? '已调用' : '失败' }}
                </span>
                <b class="mono">{{ c.server }} / {{ c.tool }}</b>
                <span v-if="c.reason" class="dim2" style="font-size: 10.5px">{{ c.reason }}</span>
              </div>
              <div v-if="!(analysis.mcp_calls?.length)" class="dim2" style="font-size: 11px">
                已检查可用工具，本次判断无需调用
              </div>
            </div>

            <p v-if="analysis.chain_summary" class="chain-sum"><b>{{ analysis.chain_summary }}</b></p>
            <p class="narr" style="margin-top:12px">{{ analysis.narrative }}</p>

            <div class="pred">
              <div class="dim2" style="font-size:11px;margin-bottom:6px">预测下一步</div>
              <div class="predlist">
                <span v-for="p in analysis.predicted_next" :key="p" class="step">{{ p }}</span>
              </div>
            </div>

            <div v-if="analysis.verdict" class="rh" style="margin-top:14px">
              <b>复核</b>
              <span :class="['pill', verdictClass(analysis.verdict)]">{{ verdictLabel(analysis.verdict) }}</span>
              <span class="dim2" style="font-size:11px">
                置信度 {{ analysis.original_confidence ?? analysis.confidence }}
                <span v-if="analysis.adjusted_confidence != null && analysis.adjusted_confidence !== analysis.original_confidence">
                  → {{ analysis.adjusted_confidence }}
                </span>
              </span>
            </div>
            <div v-if="(analysis.issues?.length ?? 0) > 0" class="issues">
              <div v-for="(i, idx) in analysis.issues" :key="idx" :class="['issue', i.level]">
                <span class="lv">{{ levelLabel(i.level) }}</span>
                <b class="code mono">{{ i.code }}</b>
                <span class="msg">{{ i.message }}</span>
              </div>
            </div>

            <template v-if="analysis.actions?.length">
              <div class="block">
                <div class="bt">处置建议</div>
                <div class="acts">
                  <div v-for="(a, idx) in analysis.actions" :key="idx" class="act">
                    <span :class="['prio', 'p' + a.priority]">P{{ a.priority }}</span>
                    <div>
                      <b>{{ a.action }}</b>
                      <div class="dim2" style="font-size:11px">{{ a.reason }}</div>
                    </div>
                  </div>
                </div>
              </div>
            </template>

            <template v-if="analysis.iocs?.length">
              <div class="block">
                <div class="bt">IOC（{{ analysis.iocs.length }}）</div>
                <div class="iocs">
                  <span v-for="(i, idx) in analysis.iocs" :key="idx" class="ioc mono">
                    <em>{{ i.type }}</em>{{ i.value }}
                  </span>
                </div>
              </div>
            </template>

            <template v-if="analysis.ttps?.length">
              <div class="block">
                <div class="bt">ATT&CK 技术点（{{ analysis.ttps.length }}）</div>
                <div class="ttps">
                  <span v-for="t in analysis.ttps" :key="t.id" class="ttp">
                    <b class="mono">{{ t.id }}</b>{{ t.name }}
                  </span>
                </div>
              </div>
            </template>

            <details v-if="analysis.signals" class="sig">
              <summary>判断依据（{{ Object.keys(analysis.signals).length }} 项信号）</summary>
              <div class="siglist">
                <div v-for="(v, k) in analysis.signals" :key="k">
                  <span class="dim2">{{ k }}</span><b class="mono">{{ v }}</b>
                </div>
              </div>
            </details>
          </div>

          <div v-if="designerResult" id="agent-designer" class="card">
            <div class="rh">
              <b>最终攻击链式意图绘图</b>
              <span v-if="designerResult.risk_label" :class="['pill', riskClass(designerResult.risk_level || 'low')]">
                风险 {{ designerResult.risk_label }}
              </span>
              <span v-if="designerResult.confidence != null" class="pill p-gry">置信度 {{ designerResult.confidence }}</span>
              <div class="grow"></div>
              <span class="dim2" style="font-size:11px">{{ graphs.length }} 张图</span>
            </div>

            <template v-for="g in graphs" :key="g.title">
              <AttackChainGraph :graph="g" style="margin-top: 8px" />
            </template>
            <p v-if="graphs.length === 0" class="narr">
              {{ designerResult.narrative || designerResult.strategy || '（无输出）' }}
            </p>
          </div>        </template>
        <div v-else class="card empty">还没有分析结果，点击右上角「运行分析」</div>

        <div class="agents">
          <div v-for="a in agents" :key="a.agent" class="card agent">
            <div class="arow">
              <div class="av" :style="{ background: AGENT_LABEL[a.agent]?.color ?? '#64748b' }">
                {{ (AGENT_LABEL[a.agent]?.name ?? a.agent).slice(0, 1) }}
              </div>
              <div>
                <b>{{ AGENT_LABEL[a.agent]?.name ?? a.agent }} Agent</b>
                <div class="dim2 mono" style="font-size:10px">{{ a.agent }}</div>
              </div>
              <div class="grow"></div>
              <span :class="['pill', a.status === 'done' ? 'p-grn' : a.status === 'running' ? 'p-org' : a.status === 'error' ? 'p-red' : 'p-gry']">
                {{ a.status }}
              </span>
            </div>
            <div class="bar"><i :style="{ width: a.progress + '%' }"></i></div>
            <div class="dim2" style="font-size:11px;margin-top:7px">{{ a.summary }}</div>
          </div>
        </div>
      </div>

      <!-- 攻击链 -->
      <div v-show="tab === 'chain'" class="card">
        <p class="dim" style="font-size:12px;margin-bottom:14px">
          该采集会话内全部攻击者合并的阶段路径；要看单个攻击者请切「攻击者」
        </p>
        <div class="chain">
          <div
            v-for="(st, i) in STAGE_ORDER.filter((s) => (stats?.stages ?? {})[s])" :key="st"
            class="node"
          >
            <div class="dot" :style="{ background: i === 0 ? '#22d3ee' : 'rgba(148,197,255,.35)' }"></div>
            <div>
              <b>{{ STAGE_LABEL[st] ?? st }}</b>
              <div class="dim2 mono" style="font-size:10.5px">
                {{ stats?.stages[st] }} 条事件
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- 攻击者（按来源 IP 拆分的单次攻击） -->
      <div v-show="tab === 'attackers'" class="attacker-pane">
        <div class="abar">
          <b>攻击者</b>
          <span class="dim2" style="font-size:11px;margin-left:8px">
            一次攻击 = 一个来源 IP，跨多次 SSH 会话合并
          </span>
        </div>

        <div v-if="attackers.length === 0" class="card empty">没有可识别的攻击者</div>

        <div v-for="a in attackers" :key="a.src_ip" class="card abox">
          <div class="ahead">
            <b class="mono">{{ a.src_ip }}</b>
            <span :class="['pill', attackerRiskClass(a.risk)]">{{ a.attack_label }}</span>
            <span class="dim2" style="font-size:11px">
              事件 {{ a.events }} · 命令 {{ a.commands }} · 登录 {{ a.logins }} · 会话 {{ a.sessions }}
            </span>
            <div class="grow"></div>
            <button
              v-if="canAnalyze()"
              class="btn"
              :disabled="attackerAnalyzing === a.src_ip"
              @click="analyzeAttacker(a.src_ip)"
            >
              {{ attackerAnalyzing === a.src_ip ? '分析中…' : (attackerRun(a.src_ip, 'observer') ? '重新分析' : '分析这个攻击者') }}
            </button>
          </div>

          <div class="achain">
            <template v-for="(n, i) in a.chain" :key="n.stage">
              <span class="anode">{{ n.label }}<em class="mono">{{ n.count }}</em></span>
              <span v-if="i < a.chain.length - 1" class="arrow">→</span>
            </template>
            <span v-if="a.chain.length === 0" class="dim2" style="font-size:12px">未识别到阶段</span>
          </div>

          <div v-if="a.family === 'fastjson' && a.steps.length" class="fsteps">
            <div class="fs-title">Fastjson 攻击链</div>
            <div class="fs-list">
              <div v-for="(s, i) in a.steps" :key="s.title" class="fstep">
                <span class="fnum">{{ i + 1 }}</span>
                <div class="fcontent">
                  <b>{{ s.title }}</b>
                  <em class="mono">{{ s.count }} 次</em>
                  <div v-if="s.sample" class="fsample mono">{{ s.sample }}</div>
                </div>
              </div>
            </div>
          </div>

          <div v-if="a.recommendations.length" class="frecs">
            <div class="fs-title">下一步安全操作</div>
            <div v-for="(r, i) in a.recommendations" :key="i" class="frec">
              <span :class="['prio', 'p' + r.priority]">P{{ r.priority }}</span>
              <div>
                <b>{{ r.action }}</b>
                <div class="dim2" style="font-size:11px">{{ r.reason }}</div>
              </div>
            </div>
          </div>

          <div v-if="attackerRun(a.src_ip, 'observer')" class="ares">
            <span>
              <i>信息</i>{{ (attackerResult(a.src_ip, 'observer')?.stage_path ?? []).join(' → ') || '—' }}
            </span>
            <span>
              <i>分析</i>{{ attackerResult(a.src_ip, 'profiler')?.intent_label ?? '—' }}
              · 风险 {{ attackerResult(a.src_ip, 'profiler')?.risk_label ?? '—' }}
            </span>
            <span>
              <i>绘图</i>{{ (attackerResult(a.src_ip, 'designer')?.nodes ?? []).length }} 个节点
            </span>
          </div>
        </div>
      </div>

      <!-- 处置 -->
      <div v-show="tab === 'disposition'" class="disp-pane">
        <div class="abar">
          <b>处置单</b>
          <span class="dim2" style="font-size:11px;margin-left:8px">
            由攻击链分析报告生成 · 需人工审批后执行
          </span>
          <div class="grow"></div>
          <button class="btn pri" :disabled="disposing || !report || !canAnalyze()" @click="generateDispositions">
            {{ disposing ? '生成中…' : '从报告生成处置单' }}
          </button>
        </div>

        <div v-if="!report" class="card empty">请先在「Agent 状态」运行分析并生成攻击链分析报告</div>
        <div v-else-if="dispositions.length === 0" class="card empty">
          还没有处置单，点击右上角生成
        </div>

        <div v-else class="card" style="padding:0;overflow:hidden">
          <div v-for="d in dispositions" :key="d.id" class="drow">
            <span :class="['prio', 'p' + d.priority]">P{{ d.priority }}</span>
            <div class="dmain">
              <div class="dtext">{{ d.action_text }}</div>
              <div class="dmeta dim2">
                <span class="mono">{{ d.action_type }}</span>
                <span v-if="d.target !== '—'">目标 <b class="mono">{{ d.target }}</b></span>
                <span>{{ d.reason }}</span>
              </div>
              <div v-if="d.result" class="dres dim2">{{ d.result }}</div>
            </div>
            <div class="dside">
              <span :class="['pill', statusClass(d.status)]">{{ statusLabel(d.status) }}</span>
              <template v-if="d.status === 'pending'">
                <button v-if="isAdmin()" class="btn sm" @click="decide(d, true)">通过</button>
                <button v-if="canAnalyze()" class="btn sm dan" @click="decide(d, false)">驳回</button>
                <span v-if="!canAnalyze()" class="dim2" style="font-size:10.5px">无审批权限</span>
              </template>
              <span v-else-if="d.decided_by" class="dim2" style="font-size:10.5px">
                {{ d.decided_by }}
              </span>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="rh"><b>审计记录</b>
            <span class="dim2" style="font-size:11px">{{ auditLogs.length }} 条</span></div>
          <div v-if="auditLogs.length === 0" class="dim2" style="font-size:11.5px">暂无记录</div>
          <div v-else class="auditlist">
            <div v-for="a in auditLogs" :key="a.id" class="auditrow">
              <span class="mono dim2">{{ a.created_at?.slice(11, 19) }}</span>
              <span class="pill p-gry">{{ a.action }}</span>
              <span class="dim">{{ a.actor }}</span>
              <span class="mono" style="font-size:11px">{{ a.target }}</span>
              <div class="grow"></div>
              <span :class="['pill', a.result === 'success' ? 'p-grn' : 'p-red']">{{ a.result }}</span>
            </div>
          </div>
        </div>
      </div>
    </template>

    <!-- 事件详情抽屉 -->
    <div v-if="detail" class="mask" @click.self="closeDetail">
      <aside class="drawer">
        <div class="dh">
          <b>事件 #{{ detail.id }}</b>
          <div class="grow"></div>
          <button class="btn" @click="closeDetail">关闭</button>
        </div>
        <div class="db">
          <div v-if="detailLoading" class="empty">加载中…</div>
          <dl class="kv">
            <dt>时间</dt><dd class="mono">{{ detail.ts.replace('T',' ') }}</dd>
            <dt>阶段</dt><dd>{{ STAGE_LABEL[detail.stage] ?? detail.stage }}</dd>
            <dt>类型</dt><dd class="mono">{{ detail.event_type }}</dd>
            <dt>来源 IP</dt><dd class="mono">{{ detail.src_ip }}</dd>
            <dt>会话</dt><dd class="mono">{{ detail.session_key }}</dd>
            <dt>风险</dt><dd><b class="mono">{{ detail.severity }}</b> / 100</dd>
            <dt>命令</dt><dd class="mono">{{ detail.command || '—' }}</dd>
          </dl>
          <div class="raw-title dim2">原始日志</div>
          <pre class="raw mono">{{ detail.raw }}</pre>
        </div>
      </aside>
    </div>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: center; gap: 12px; margin-bottom: 14px; }
.back { flex: 0 0 auto; }
.title h2 { font-size: 17px; font-weight: 650; }
.title p { font-size: 10.5px; margin-top: 2px; }
.grow { flex: 1; }

.kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 12px; }
.kpi { padding: 11px 14px; }
.kpi span { display: block; font-size: 10.5px; color: var(--mut2); }
.kpi b { font-family: var(--mono); font-size: 22px; font-weight: 600; }

.tabs { display: flex; gap: 6px; margin-bottom: 10px; }
.tab {
  background: transparent; border: 1px solid transparent; color: var(--mut);
  padding: 6px 12px; border-radius: 8px; font-size: 12.5px;
}
.tab em { font-style: normal; font-size: 10px; color: var(--mut2); margin-left: 4px; }
.tab:hover { color: var(--tx); background: rgba(148,197,255,.05); }
.tab.on { color: #c8f4fb; background: rgba(34,211,238,.12); border-color: rgba(34,211,238,.28); }

.filters { display: flex; flex-wrap: wrap; gap: 6px; padding: 10px 12px; border-bottom: 1px solid var(--line); }
.chip {
  background: rgba(255,255,255,.03); border: 1px solid var(--line); color: var(--mut);
  font-size: 11px; padding: 3px 9px; border-radius: 999px;
}
.chip:hover { color: var(--tx); }
.chip.on { color: #a5f3fc; border-color: rgba(34,211,238,.4); background: rgba(34,211,238,.12); }

.filters .grow { flex: 1; }
.live {
  display: inline-flex; align-items: center; gap: 6px;
  font-size: 11px; padding: 3px 10px; border-radius: 999px;
  background: rgba(255,255,255,.04); border: 1px solid var(--line); color: var(--mut);
}
.live .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--mut2); }
.live.on {
  color: #8ff0c8; border-color: rgba(16,185,129,.4); background: rgba(16,185,129,.1);
}
.live.on .dot { background: var(--gr); box-shadow: 0 0 8px var(--gr); animation: pulse 1.6s infinite; }
@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.25} }

.scroll { max-height: calc(100vh - 360px); overflow: auto; }
.cmd { max-width: 560px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

.agents { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 12px; }

.agentpane { display: grid; gap: 12px; }
.abar { display: flex; align-items: center; gap: 8px; }
.abar b { font-size: 13.5px; }
.rh { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
.rh b { font-size: 12.8px; }
.narr { font-size: 12.8px; line-height: 1.85; color: #d3e2f0; }
.pathline { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 12px; }
.step {
  font-size: 11px; padding: 3px 9px; border-radius: 999px; color: #a5f3fc;
  background: rgba(34,211,238,.1); border: 1px solid rgba(34,211,238,.28);
}
.arrow { color: var(--mut2); font-size: 11px; }

.finding { padding: 10px 0; border-top: 1px dashed rgba(148,197,255,.1); }
.finding:first-of-type { border-top: 0; padding-top: 0; }
.fh { display: flex; align-items: center; gap: 8px; }
.fh b { font-size: 12.6px; }
.fd { font-size: 11.5px; color: #a9c3d8; margin-top: 5px; }
.fe { font-size: 11px; color: var(--mut2); margin-top: 5px; }
.ev {
  display: inline-block; padding: 0 6px; margin-left: 4px; border-radius: 4px;
  background: rgba(148,197,255,.08); color: #a9c3d8; font-size: 10.5px;
}

.pgrid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
.pgrid div { background: rgba(255,255,255,.03); border: 1px solid var(--line); border-radius: 8px; padding: 7px 10px; }
.pgrid span { display: block; font-size: 10px; color: var(--mut2); }
.pgrid b { font-size: 12.5px; }

.pred { margin-top: 14px; }
.predlist { display: flex; flex-wrap: wrap; gap: 6px; }
.predlist .step {
  font-size: 11px; padding: 4px 10px; border-radius: 8px; color: #cdb6ff;
  background: rgba(139,92,246,.1); border: 1px solid rgba(139,92,246,.28);
}

.sig { margin-top: 12px; }
.sig summary { cursor: pointer; font-size: 11.5px; color: var(--mut); }
.siglist { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
           gap: 4px 14px; margin-top: 8px; font-size: 11.5px; }
.siglist div { display: flex; justify-content: space-between; gap: 10px;
               border-bottom: 1px dashed rgba(148,197,255,.07); padding: 3px 0; }

.issues { margin-top: 10px; display: grid; gap: 6px; }
.issue {
  display: flex; align-items: baseline; gap: 9px; font-size: 11.8px;
  padding: 7px 10px; border-radius: 8px; border: 1px solid;
}
.issue .lv { font-size: 10px; padding: 0 6px; border-radius: 4px; white-space: nowrap; }
.issue .code { font-size: 10.5px; opacity: .85; }
.issue .msg { color: #d3e2f0; }
.issue.info { background: rgba(148,197,255,.05); border-color: rgba(148,197,255,.18); }
.issue.info .lv { background: rgba(148,197,255,.14); color: #a9c3d8; }
.issue.warn { background: rgba(245,158,11,.07); border-color: rgba(245,158,11,.28); }
.issue.warn .lv { background: rgba(245,158,11,.18); color: #ffc78a; }
.issue.critical { background: rgba(239,68,68,.07); border-color: rgba(239,68,68,.3); }
.issue.critical .lv { background: rgba(239,68,68,.18); color: #ffb4b4; }

.block { margin-top: 14px; }
.bt { font-size: 11px; color: var(--mut2); margin-bottom: 7px; }

.iocs, .ttps { display: flex; flex-wrap: wrap; gap: 6px; }
.ioc {
  font-size: 11px; padding: 3px 8px; border-radius: 6px; color: #cfe0ec;
  background: rgba(148,197,255,.07); border: 1px solid rgba(148,197,255,.16);
}
.ioc em {
  font-style: normal; font-size: 9.5px; color: var(--mut2); margin-right: 6px;
  text-transform: uppercase; letter-spacing: .5px;
}
.ttp {
  font-size: 11.5px; padding: 3px 9px; border-radius: 6px; color: #cdb6ff;
  background: rgba(139,92,246,.1); border: 1px solid rgba(139,92,246,.26);
}
.ttp b { margin-right: 6px; font-size: 10.5px; }

.acts { display: grid; gap: 7px; }
.act { display: flex; gap: 10px; align-items: flex-start; font-size: 12.2px; }
.prio {
  flex: 0 0 auto; font-family: var(--mono); font-size: 10.5px; font-weight: 700;
  padding: 2px 7px; border-radius: 5px; margin-top: 1px;
}
.prio.p1 { background: rgba(239,68,68,.18); color: #ffb4b4; }
.prio.p2 { background: rgba(245,158,11,.18); color: #ffc78a; }
.prio.p3 { background: rgba(148,197,255,.14); color: #a9c3d8; }

.disp-pane { display: grid; gap: 12px; }

.attacker-pane { display: grid; gap: 12px; }
.abox { padding: 13px 15px; }
.ahead { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.achain { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 11px; }
.anode {
  font-size: 11.5px; padding: 3px 9px; border-radius: 7px;
  background: rgba(34,211,238,.07); border: 1px solid rgba(34,211,238,.22); color: #a5f3fc;
}
.anode em { font-style: normal; font-size: 10px; color: var(--mut2); margin-left: 5px; }
.ares {
  display: flex; flex-wrap: wrap; gap: 6px 18px; margin-top: 11px; padding-top: 10px;
  border-top: 1px dashed rgba(148,197,255,.1); font-size: 11px; color: var(--mut);
}
.ares i { font-style: normal; color: var(--mut2); margin-right: 5px; }

.card.agent-hit { border-color: rgba(34,211,238,.55); box-shadow: 0 0 0 1px rgba(34,211,238,.18) inset; transition: .3s; }

.fsteps, .frecs {
  margin-top: 12px; padding-top: 10px; border-top: 1px dashed rgba(148,197,255,.1);
}
.fs-title { font-size: 11px; color: var(--mut2); margin-bottom: 8px; letter-spacing: .3px; }
.fs-list { display: flex; flex-wrap: wrap; gap: 10px; }
.fstep { display: flex; gap: 7px; align-items: flex-start; min-width: 150px; }
.fnum {
  flex: 0 0 auto; width: 18px; height: 18px; border-radius: 50%; display: grid; place-items: center;
  font-size: 10px; font-family: var(--mono); color: #06121e; font-weight: 700;
  background: linear-gradient(140deg,#22d3ee,#3b82f6);
}
.fcontent { min-width: 0; }
.fcontent b { font-size: 11.5px; display: block; }
.fcontent em { font-style: normal; font-size: 10px; color: var(--mut2); }
.fsample {
  font-size: 10px; color: var(--mut); max-width: 300px; margin-top: 2px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.frecs { display: grid; gap: 6px; }
.frec { display: flex; gap: 9px; align-items: flex-start; font-size: 12px; }
.frec b { font-weight: 600; }
.drow {
  display: flex; align-items: flex-start; gap: 12px; padding: 12px 14px;
  border-bottom: 1px solid rgba(148,197,255,.06);
}
.drow:last-child { border-bottom: 0; }
.dmain { flex: 1; min-width: 0; }
.dtext { font-size: 12.8px; font-weight: 600; }
.dmeta { display: flex; flex-wrap: wrap; gap: 10px; font-size: 11px; margin-top: 5px; }
.dres { font-size: 11px; margin-top: 6px; color: #8ff0c8; }
.dside { display: flex; align-items: center; gap: 8px; flex: 0 0 auto; }

.auditlist { display: grid; gap: 5px; margin-top: 4px; }
.auditrow {
  display: flex; align-items: center; gap: 10px; font-size: 11.5px;
  padding: 5px 0; border-bottom: 1px dashed rgba(148,197,255,.07);
}
.auditrow:last-child { border-bottom: 0; }

.baits { display: grid; gap: 9px; }
.bait { display: flex; gap: 10px; align-items: flex-start; }
.bmain { flex: 1; min-width: 0; }
.bhead { display: flex; align-items: center; gap: 9px; flex-wrap: wrap; }
.bhead b { font-size: 12.5px; }
.bwhy { font-size: 11.5px; color: #a9c3d8; margin-top: 4px; }
.bprev { margin-top: 5px; }
.bprev summary { cursor: pointer; font-size: 11px; color: var(--mut); }
.bprev pre {
  margin-top: 6px; padding: 8px 10px; border-radius: 7px; font-size: 10.8px;
  background: #0a1420; border: 1px solid var(--line); color: #a9c3d8;
  white-space: pre-wrap; word-break: break-all;
}
.notes {
  margin-top: 12px; padding-top: 10px; border-top: 1px dashed rgba(148,197,255,.12);
  font-size: 11px; color: var(--mut2); display: grid; gap: 3px;
}
.agent { padding: 13px 15px; }
.arow { display: flex; align-items: center; gap: 10px; }
.av { width: 30px; height: 30px; border-radius: 9px; display: grid; place-items: center;
      font-weight: 700; font-size: 13px; color: #06121e; }
.arow b { font-size: 12.8px; }
.bar { height: 5px; border-radius: 4px; background: rgba(148,197,255,.1); margin-top: 11px; overflow: hidden; }
.bar i { display: block; height: 100%; background: linear-gradient(90deg,#22d3ee,#3b82f6); }

.chain { display: flex; flex-wrap: wrap; gap: 18px; }
.node { display: flex; align-items: center; gap: 9px; }
.node .dot { width: 9px; height: 9px; border-radius: 50%; box-shadow: 0 0 8px rgba(34,211,238,.6); }
.node b { font-size: 12.5px; }

.mask { position: fixed; inset: 0; background: rgba(3,7,12,.6); backdrop-filter: blur(2px); z-index: 50; }
.drawer {
  position: absolute; top: 0; right: 0; bottom: 0; width: 520px; max-width: 92vw;
  background: #0b1522; border-left: 1px solid var(--line2); display: flex; flex-direction: column;
}
.dh { padding: 14px 18px; border-bottom: 1px solid var(--line); display: flex; align-items: center; }
.dh b { font-size: 14px; }
.grow { flex: 1; }
.db { flex: 1; overflow-y: auto; padding: 16px 18px; }
.kv { display: grid; grid-template-columns: 72px 1fr; gap: 8px 12px; font-size: 12.2px; }
.kv dt { color: var(--mut2); }
.kv dd { margin: 0; color: #d3e2f0; word-break: break-all; }
.raw-title { font-size: 11px; margin: 16px 0 6px; }
.raw {
  background: #0a1420; border: 1px solid var(--line); border-radius: 8px;
  padding: 10px; font-size: 11px; color: #a9c3d8; white-space: pre-wrap; word-break: break-all;
}
.chain-sum { margin-top: 10px; font-size: 12px; color: var(--cy); line-height: 1.6; }
.method-box { margin-top: 10px; padding: 9px 11px; border-radius: 10px; border: 1px solid rgba(239,68,68,.3); background: rgba(239,68,68,.05); }
.mb-h { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.mb-h b { font-size: 12.5px; color: #ffd7d7; }
.mb-p { margin-top: 6px; font-size: 11.5px; line-height: 1.75; color: var(--mut); }
.mb-p b { color: #fca5a5; font-weight: 600; }
.mb-techs { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px; }
.tech { font-size: 10.5px; color: #a5f3fc; background: rgba(34,211,238,.07); border: 1px solid rgba(34,211,238,.22); border-radius: 999px; padding: 2px 8px; }
.skill-applied { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 8px; }
.skill-chip { font-size: 10.5px; color: #e9d5ff; background: rgba(139,92,246,.12); border: 1px solid rgba(139,92,246,.32); border-radius: 999px; padding: 2px 8px; }
.mcp-box { margin-top: 9px; padding: 8px 10px; border-radius: 10px; border: 1px solid rgba(34,211,238,.24); background: rgba(34,211,238,.03); }
.mcp-h { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.mcp-line { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 6px; font-size: 11.5px; }
.mcp-line b { font-size: 11px; color: #d7f3ff; }
</style>
























