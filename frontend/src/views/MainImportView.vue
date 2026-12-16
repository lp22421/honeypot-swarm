<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api/client'
import type { AgentDef, AttackGraphResult, Attacker, MainSessionItem, MainTask, MainTaskRun, McpCallRecord } from '../api/types'
import AttackChainGraph from '../components/AttackChainGraph.vue'

const router = useRouter()
const route = useRoute()

interface Msg {
  role: 'user' | 'ai'
  text: string
  meta?: string
}
const messages = ref<Msg[]>([])

// ---- 多会话管理 ----
const conversations = ref<MainSessionItem[]>([])
const currentConvId = ref<number | null>(null)
let persistChain: Promise<unknown> = Promise.resolve()

// ---- 会话列表：筛选 / 搜索 / 多选 ----
const agentFilter = ref('')
const convSearch = ref('')
const multiSelect = ref(false)
const selectedConvs = ref<number[]>([])
const menuForId = ref<number | null>(null)
const agentMenuOpen = ref(false)

const agentOptions = computed(() => {
  const map = new Map<string, string>()
  for (const a of agentsDef.value) map.set(a.key, a.name)
  for (const c of conversations.value) {
    for (const k of c.agents ?? []) {
      if (!map.has(k)) map.set(k, k)
    }
  }
  return [...map.entries()].map(([key, name]) => ({ key, name }))
})

const filteredConversations = computed(() => {
  const kw = convSearch.value.trim().toLowerCase()
  return conversations.value.filter((c) => {
    if (agentFilter.value && !(c.agents ?? []).includes(agentFilter.value)) return false
    if (kw && !c.title.toLowerCase().includes(kw)) return false
    return true
  })
})

function convTime(iso: string): number {
  if (!iso) return 0
  const d = new Date(iso.endsWith('Z') ? iso : iso + 'Z')
  return Number.isNaN(d.getTime()) ? 0 : d.getTime()
}

const groupedConversations = computed(() => {
  const now = new Date()
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime()
  const yesterday = today - 86400000
  const groups: { label: string; items: MainSessionItem[] }[] = [
    { label: '今天', items: [] },
    { label: '昨天', items: [] },
    { label: '更早', items: [] },
  ]
  for (const c of filteredConversations.value) {
    const t = convTime(c.updated_at)
    if (t >= today) groups[0].items.push(c)
    else if (t >= yesterday) groups[1].items.push(c)
    else groups[2].items.push(c)
  }
  return groups.filter((g) => g.items.length > 0)
})

const agentSummary = computed(() => {
  const total = enabledAgents.value.length
  const n = selectedDispatch.value.length
  if (n === 0) return '选择 Agent'
  if (n === total) return '全部 Agent'
  if (n === 1) return agentName(selectedDispatch.value[0])
  return `已选 ${n} 个 Agent`
})

// ---- 下发任务的流程进度 ----
const activeTask = ref<MainTask | null>(null)
const tasks = ref<MainTask[]>([])
const activeTab = ref<string>('main')
const showHistory = ref(false)
let pollTimer: number | undefined
const taskRunning = computed(() =>
  !!activeTask.value && (activeTask.value.status === 'running' || activeTask.value.status === 'queued'))

const mainMessages = computed(() =>
  messages.value.filter((m) => !/ · (done|error)$/.test(m.meta || '')))

const taskAgents = computed(() => {
  const seen = new Set<string>()
  const out: string[] = []
  for (const t of tasks.value) {
    for (const r of t.runs) {
      if (r.agent === 'critic' || r.agent === 'intel') continue
      if (!seen.has(r.agent)) {
        seen.add(r.agent)
        out.push(r.agent)
      }
    }
  }
  return out
})

function agentLatestStatus(agent: string): string {
  for (const t of tasks.value) {
    const r = t.runs.find((x) => x.agent === agent)
    if (r) return r.status
  }
  return 'idle'
}

function runsForAgent(agent: string): { task: MainTask; run: MainTaskRun }[] {
  const out: { task: MainTask; run: MainTaskRun }[] = []
  for (const t of tasks.value) {
    const run = t.runs.find((r) => r.agent === agent)
    if (run) out.push({ task: t, run })
  }
  return out
}

function visibleRunsForAgent(agent: string): { task: MainTask; run: MainTaskRun }[] {
  const all = runsForAgent(agent)
  return showHistory.value ? all : all.slice(0, 1)
}

function resultText(run: MainTaskRun): string {
  const result = run.result as Record<string, any> | null
  const text = result?.narrative || result?.summary || result?.strategy || run.summary
  if (text) return String(text)
  if (result?.error) return String(result.error)
  return run.status === 'error' ? '执行失败' : '（无输出）'
}

function graphsFor(run: MainTaskRun): AttackGraphResult[] {
  const r = run.result as Record<string, any> | null
  return r && Array.isArray(r.nodes) && r.nodes.length > 0 ? [r as unknown as AttackGraphResult] : []
}

function attackInfo(run: MainTaskRun): { method: string; principle: string } | null {
  const r = run.result as Record<string, any> | null
  if (!r || !r.attack_method) return null
  return { method: String(r.attack_method), principle: String(r.attack_method_principle || '') }
}

function skillsOf(run: MainTaskRun): string[] {
  const r = run.result as Record<string, any> | null
  return r && Array.isArray(r.skills_applied) ? r.skills_applied.map(String) : []
}

interface McpRunInfo {
  calls: McpCallRecord[]
  tools: string[]
  errors: { server?: string; error: string }[]
  servers: string[]
}

function mcpInfo(run: MainTaskRun): McpRunInfo | null {
  const r = run.result as Record<string, any> | null
  if (!r) return null
  if (!r.mcp_calls && !r.mcp_tools && !r.mcp_errors) return null
  return {
    calls: Array.isArray(r.mcp_calls) ? (r.mcp_calls as McpCallRecord[]) : [],
    tools: Array.isArray(r.mcp_tools) ? (r.mcp_tools as string[]) : [],
    errors: Array.isArray(r.mcp_errors) ? (r.mcp_errors as { server?: string; error: string }[]) : [],
    servers: Array.isArray(r.mcp_servers) ? (r.mcp_servers as string[]) : [],
  }
}

function runStatusClass(s: string): string {
  return s === 'done' ? 'p-grn' : s === 'running' ? 'p-org' : s === 'error' ? 'p-red' : 'p-gry'
}

function taskStatusLabel(s: string): string {
  return ({ queued: '排队中', running: '运行中', done: '已完成', error: '失败' } as Record<string, string>)[s] ?? s
}
function runStatusLabel(s: string): string {
  return ({ queued: '排队', running: '运行中', done: '完成', error: '失败', idle: '待命' } as Record<string, string>)[s] ?? s
}
function stopPolling() {
  if (pollTimer) {
    window.clearTimeout(pollTimer)
    pollTimer = undefined
  }
}

function startPolling(taskId: number) {
  stopPolling()
  const convId = currentConvId.value
  const tick = async () => {
    if (convId === null || currentConvId.value !== convId) {
      stopPolling()
      return
    }
    try {
      const t = await api.mainTask(taskId)
      if (currentConvId.value !== convId) {
        stopPolling()
        return
      }
      activeTask.value = t
      {
        const idx = tasks.value.findIndex((x) => x.id === t.id)
        if (idx >= 0) tasks.value = tasks.value.map((x) => (x.id === t.id ? t : x))
        else tasks.value = [t, ...tasks.value]
      }
      if (t.status === 'running' || t.status === 'queued') {
        pollTimer = window.setTimeout(tick, 600)
      } else {
        pollTimer = undefined
        if (currentConvId.value === convId) await openConversation(convId)
      }
    } catch {
      pollTimer = window.setTimeout(tick, 1500)
    }
  }
  void tick()
}

async function loadTasks(convId: number) {
  try {
    const list = await api.mainTasks(convId, 20)
    tasks.value = list
    const t = list.length ? list[0] : null
    activeTask.value = t
    if (t && (t.status === 'running' || t.status === 'queued')) startPolling(t.id)
    else stopPolling()
    if (activeTab.value !== 'main' && !taskAgents.value.includes(activeTab.value)) {
      activeTab.value = 'main'
    }
  } catch {
    tasks.value = []
    activeTask.value = null
    stopPolling()
  }
}
const plusOpen = ref(false)
const pickerLoading = ref(false)
const attackers = ref<Attacker[]>([])
const scroller = ref<HTMLElement | null>(null)
const currentSession = ref<{ id: number; name: string } | null>(null)
const currentAttacker = ref<Attacker | null>(null)

// ---- 从全流量选择（按 IP / 时间）----
interface TrafficSelection {
  session_id: number | null
  session_name: string
  src_ips: string[]
  start: string | null
  end: string | null
  count: number
  label: string
  event_ids?: number[]
}
const trafficSelection = ref<TrafficSelection | null>(null)

// ---- 给分支 Agent 下发工作命令 ----
const agentsDef = ref<AgentDef[]>([])
const enabledAgents = computed(() => agentsDef.value.filter((a) => a.enabled))
const selectedDispatch = ref<string[]>([])
const command = ref('')
const dispatching = ref(false)

function agentName(key: string): string {
  return agentsDef.value.find((a) => a.key === key)?.name || key
}
function toggleDispatchAgent(key: string) {
  selectedDispatch.value = selectedDispatch.value.includes(key)
    ? selectedDispatch.value.filter((k) => k !== key)
    : [...selectedDispatch.value, key]
}
function toggleAllDispatch() {
  selectedDispatch.value = selectedDispatch.value.length === enabledAgents.value.length
    ? []
    : enabledAgents.value.map((a) => a.key)
}

async function dispatchWork() {
  agentMenuOpen.value = false
  if (dispatching.value) return
  if (!currentAttacker.value && !trafficSelection.value) {
    push('ai', '请先点击左下角 + 选择数据：一条攻击记录，或在「全流量」里按 IP / 时间选择。')
    return
  }
  if (selectedDispatch.value.length === 0) {
    push('ai', '请至少选择一个分支 Agent。')
    return
  }
  if (!currentConvId.value) {
    push('ai', '会话尚未加载完成，请稍后重试。', undefined, false)
    return
  }
  if (taskRunning.value) {
    push('ai', '当前有任务正在运行，请等它完成。', undefined, false)
    return
  }
  const names = selectedDispatch.value.map(agentName).join('、')
  const cmd = command.value.trim()
  const trafficMode = !currentAttacker.value
  const message = `给 ${names} 下发工作命令：${cmd || '（无附加命令，执行常规分析）'}`
    + (trafficMode ? `（选中流量 ${trafficSelection.value!.count} 条）` : '')
  push('user', message, '任务执行中 · 在 Agent 页签查看进度与结果', false)
  command.value = ''
  dispatching.value = true
  try {
    let target: Record<string, any>
    if (currentAttacker.value) {
      target = {
        mode: 'attacker',
        session_id: currentSession.value?.id ?? currentAttacker.value.session_id,
        src_ip: currentAttacker.value.src_ip,
      }
    } else {
      const sel = trafficSelection.value!
      target = {
        mode: 'traffic',
        session_id: sel.session_id ?? undefined,
        src_ips: sel.src_ips.length ? sel.src_ips : undefined,
        event_ids: sel.event_ids?.length ? sel.event_ids : undefined,
        start: sel.start ?? undefined,
        end: sel.end ?? undefined,
      }
    }
    const task = await api.createMainTask(currentConvId.value, {
      agents: selectedDispatch.value,
      command: cmd,
      target,
      message,
    })
    activeTask.value = task
    tasks.value = [task, ...tasks.value.filter((x) => x.id !== task.id)]
    activeTab.value = task.runs.length ? task.runs[0].agent : 'main'
    showHistory.value = false
    startPolling(task.id)
  } catch (e) {
    push('ai', `下发失败：${e instanceof Error ? e.message : String(e)}`)
  } finally {
    dispatching.value = false
  }
}

function scrollBottom() {
  nextTick(() => {
    if (scroller.value) scroller.value.scrollTop = scroller.value.scrollHeight
  })
}
function push(role: Msg['role'], text: string, meta?: string, persist = true) {
  messages.value.push({ role, text, meta })
  scrollBottom()
  const cid = currentConvId.value
  if (persist && cid) persistMessage(cid, role, text, meta)
}

function persistMessage(cid: number, role: Msg['role'], text: string, meta?: string) {
  persistChain = persistChain.then(() =>
    api.addMainMessage(cid, { role, text, meta }).then(() => {
      const c = conversations.value.find((x) => x.id === cid)
      if (c) c.message_count += 1
    }).catch(() => undefined),
  )
}

function persistTarget() {
  const cid = currentConvId.value
  if (!cid) return
  let target: any = null
  if (currentAttacker.value) target = { mode: 'attacker', attacker: currentAttacker.value }
  else if (trafficSelection.value) target = { mode: 'traffic', selection: trafficSelection.value }
  api.patchMainSession(cid, { target }).catch(() => undefined)
}

function maybeAutoTitle(title: string) {
  const c = conversations.value.find((x) => x.id === currentConvId.value)
  if (!c || c.title !== '新会话') return
  const t = title.slice(0, 40)
  c.title = t
  api.patchMainSession(c.id, { title: t }).catch(() => undefined)
}

function fmtTime(iso: string): string {
  return iso ? iso.replace('T', ' ').slice(5, 16) : ''
}

function resetSelection() {
  currentAttacker.value = null
  trafficSelection.value = null
  currentSession.value = null
}

async function loadConversations(selectId?: number) {
  try {
    let list = await api.mainSessions()
    if (list.length === 0) {
      const created = await api.createMainSession()
      list = [{ ...created }]
    }
    conversations.value = list
    const id = selectId && list.some((c) => c.id === selectId) ? selectId : list[0].id
    await openConversation(id)
  } catch (e) {
    messages.value.push({ role: 'ai', text: `加载会话失败：${e instanceof Error ? e.message : String(e)}` })
  }
}

async function openConversation(id: number) {
  try {
    const data = await api.mainSession(id)
    currentConvId.value = id
    const stored: Msg[] = data.messages.map((m) => ({
      role: m.role === 'user' ? 'user' : 'ai',
      text: m.text,
      meta: m.meta || undefined,
    }))
    messages.value = stored
    resetSelection()
    const t = data.target
    if (t && t.mode === 'attacker' && t.attacker) {
      currentAttacker.value = t.attacker as Attacker
      currentSession.value = {
        id: currentAttacker.value.session_id,
        name: currentAttacker.value.session_name || `会话 ${currentAttacker.value.session_id}`,
      }
    } else if (t && t.mode === 'traffic' && t.selection) {
      trafficSelection.value = t.selection as TrafficSelection
      const sel = trafficSelection.value
      currentSession.value = sel.session_id
        ? { id: sel.session_id, name: sel.session_name || `会话 ${sel.session_id}` }
        : null
    }
    if ((currentAttacker.value || trafficSelection.value) && selectedDispatch.value.length === 0) {
      selectedDispatch.value = enabledAgents.value.map((x) => x.key)
    }
    await loadTasks(id)
    scrollBottom()
  } catch (e) {
    messages.value.push({ role: 'ai', text: `加载会话失败：${e instanceof Error ? e.message : String(e)}` })
  }
}

async function newConversation() {
  try {
    const created = await api.createMainSession()
    conversations.value = [{ ...created }, ...conversations.value]
    currentConvId.value = created.id
    messages.value = []
    resetSelection()
    command.value = ''
    stopPolling()
    activeTask.value = null
    tasks.value = []
    activeTab.value = 'main'
    showHistory.value = false
    scrollBottom()
  } catch (e) {
    messages.value.push({ role: 'ai', text: `新建会话失败：${e instanceof Error ? e.message : String(e)}` })
  }
}

async function switchConversation(c: MainSessionItem) {
  if (c.id === currentConvId.value) return
  activeTab.value = 'main'
  showHistory.value = false
  await openConversation(c.id)
}

async function removeConversation(c: MainSessionItem) {
  if (!window.confirm(`删除会话「${c.title}」？会话里的记录会一起删除。`)) return
  try {
    await api.deleteMainSession(c.id)
    conversations.value = conversations.value.filter((x) => x.id !== c.id)
    if (c.id === currentConvId.value) {
      currentConvId.value = null
      await loadConversations()
    }
  } catch (e) {
    messages.value.push({ role: 'ai', text: `删除会话失败：${e instanceof Error ? e.message : String(e)}` })
  }
}

function toggleMulti() {
  multiSelect.value = !multiSelect.value
  selectedConvs.value = []
  menuForId.value = null
}

function toggleConvSelect(id: number) {
  selectedConvs.value = selectedConvs.value.includes(id)
    ? selectedConvs.value.filter((x) => x !== id)
    : [...selectedConvs.value, id]
}

function onConvClick(c: MainSessionItem) {
  menuForId.value = null
  if (multiSelect.value) {
    toggleConvSelect(c.id)
    return
  }
  void switchConversation(c)
}

function openConvMenu(c: MainSessionItem) {
  menuForId.value = menuForId.value === c.id ? null : c.id
}

async function renameConversation(c: MainSessionItem) {
  menuForId.value = null
  const title = window.prompt('会话名称', c.title)
  if (title === null) return
  const t = title.trim()
  if (!t) return
  try {
    await api.patchMainSession(c.id, { title: t })
    c.title = t
  } catch (e) {
    messages.value.push({ role: 'ai', text: `重命名失败：${e instanceof Error ? e.message : String(e)}` })
  }
}

async function deleteSelected() {
  const ids = [...selectedConvs.value]
  if (!ids.length) return
  if (!window.confirm(`删除选中的 ${ids.length} 个会话？会话里的记录会一起删除。`)) return
  try {
    for (const id of ids) {
      await api.deleteMainSession(id)
    }
    conversations.value = conversations.value.filter((x) => !ids.includes(x.id))
    selectedConvs.value = []
    multiSelect.value = false
    if (currentConvId.value !== null && ids.includes(currentConvId.value)) {
      currentConvId.value = null
      await loadConversations()
    }
  } catch (e) {
    messages.value.push({ role: 'ai', text: `删除失败：${e instanceof Error ? e.message : String(e)}` })
  }
}

async function openPicker() {
  agentMenuOpen.value = false
  plusOpen.value = true
  pickerLoading.value = true
  try {
    attackers.value = (await api.allAttackers()).filter((a) => a.is_attack)
  } catch (e) {
    push('ai', `读取攻击数据失败：${e instanceof Error ? e.message : String(e)}`)
  } finally {
    pickerLoading.value = false
  }
}

function goTraffic() {
  plusOpen.value = false
  router.push('/traffic')
}

function pick(a: Attacker) {
  plusOpen.value = false
  currentSession.value = { id: a.session_id, name: a.session_name || `会话 ${a.session_id}` }
  currentAttacker.value = a
  trafficSelection.value = null
  persistTarget()
  maybeAutoTitle(`${a.src_ip} ${a.attack_label}`)

  if (selectedDispatch.value.length === 0) {
    selectedDispatch.value = enabledAgents.value.map((x) => x.key)
  }

  push('user', `导入全日志分析数据：${a.src_ip}（${a.attack_label}）`,
    `${a.session_name || `会话 ${a.session_id}`} · ${a.events} 条事件`)

  const chain = a.chain.map((c) => `${c.label} ${c.count}`).join(' → ') || '未识别到阶段'
  let text = `已载入这条攻击记录：${a.src_ip}，判定为「${a.attack_label}」，共 ${a.events} 条事件。\n攻击链：${chain}。`
  if (a.family === 'fastjson' && a.steps.length) {
    text += `\nFastjson 攻击链共 ${a.steps.length} 步。`
  }
  if (a.recommendations.length) {
    text += `\n已生成 ${a.recommendations.length} 条下一步安全操作建议。`
  }
  push('ai', text, '可勾选子 Agent 下发任务，或点右上角「打开会话」')
}

function clearTarget() {
  currentAttacker.value = null
  trafficSelection.value = null
  currentSession.value = null
  persistTarget()
}

onMounted(async () => {
  try {
    agentsDef.value = await api.agentDefs()
  } catch {
    /* ignore */
  }
  const convId = Number(route.query.conv || 0)
  await loadConversations(convId > 0 ? convId : undefined)
  const taskId = Number(route.query.task || 0)
  if (taskId) {
    const idx = tasks.value.findIndex((t) => t.id === taskId)
    if (idx > 0) {
      tasks.value = [tasks.value[idx], ...tasks.value.filter((t) => t.id !== taskId)]
    }
  }
  const ag = String(route.query.agent || '')
  if (ag && taskAgents.value.includes(ag)) activeTab.value = ag
  scrollBottom()
})

onUnmounted(() => stopPolling())
</script>

<template>
  <div class="main-page">
    <aside class="conv-side">
      <div class="conv-top">
        <button class="new-chat" @click="newConversation">＋ 新建对话</button>
        <select v-model="agentFilter" class="conv-filter">
          <option value="">全部 Agent</option>
          <option v-for="a in agentOptions" :key="a.key" :value="a.key">{{ a.name }}</option>
        </select>
        <input v-model="convSearch" class="conv-search" placeholder="搜索会话…" />
        <div class="conv-bar">
          <span>共 {{ filteredConversations.length }} 个</span>
          <button class="mini-link" @click="toggleMulti">{{ multiSelect ? '取消多选' : '多选' }}</button>
        </div>
      </div>

      <div class="conv-list">
        <template v-for="g in groupedConversations" :key="g.label">
          <div class="conv-group">{{ g.label }} <span>{{ g.items.length }}</span></div>
          <div
            v-for="c in g.items" :key="c.id"
            :class="['conv-item', { on: c.id === currentConvId, sel: selectedConvs.includes(c.id) }]"
            @click="onConvClick(c)"
          >
            <input
              v-if="multiSelect"
              class="conv-check"
              type="checkbox"
              :checked="selectedConvs.includes(c.id)"
              @click.stop="toggleConvSelect(c.id)"
            />
            <div class="conv-main">
              <div class="conv-title">{{ c.title }}</div>
              <div class="conv-meta">{{ fmtTime(c.updated_at) }} · #{{ c.id }}</div>
            </div>
            <button
              v-if="!multiSelect" class="conv-more" title="更多"
              @click.stop="openConvMenu(c)"
            >⋯</button>
            <div v-if="menuForId === c.id" class="conv-menu">
              <button @click.stop="renameConversation(c)">重命名</button>
              <button class="dan" @click.stop="removeConversation(c)">删除</button>
            </div>
          </div>
        </template>
        <div v-if="filteredConversations.length === 0" class="dim2" style="font-size:11px;padding:8px">暂无会话</div>
      </div>

      <div v-if="multiSelect" class="conv-bulk">
        <span>已选 {{ selectedConvs.length }} 个</span>
        <button class="btn sm dan" :disabled="selectedConvs.length === 0" @click="deleteSelected">删除</button>
      </div>
    </aside>

    <div class="chat-page">
    <div class="chat-head">
      <div>
        <h2>主会话</h2>
        <p class="dim">导入流量，给子 Agent 下发任务命令；分析由子 Agent 完成</p>
      </div>
      <div class="grow"></div>
      <span v-if="currentAttacker" class="pill p-grn">
        已导入 {{ currentAttacker.src_ip }} · {{ currentAttacker.attack_label }}
      </span>
      <span v-else-if="trafficSelection" class="pill p-grn">
        已选流量 {{ trafficSelection.count }} 条
      </span>
      <button
        v-if="currentSession" class="btn"
        @click="router.push(`/sessions/${currentSession.id}?tab=attackers`)"
      >打开会话</button>
    </div>

    <!-- 子 Agent 分页：主会话与各个 Agent 分开看 -->
    <div v-if="taskAgents.length > 0" class="subtabs">
      <button :class="['subtab', { on: activeTab === 'main' }]" @click="activeTab = 'main'; showHistory = false">主会话</button>
      <button
        v-for="ag in taskAgents" :key="ag"
        :class="['subtab', { on: activeTab === ag }]"
        @click="activeTab = ag; showHistory = false"
      >
        <span :class="['tdot', agentLatestStatus(ag)]"></span>{{ agentName(ag) }}
      </button>
    </div>

    <div v-if="activeTab === 'main'" ref="scroller" class="chat-body">
      <div v-if="mainMessages.length === 0" class="hero">
        <div class="hero-icon">◈</div>
        <h3>开始主会话</h3>
        <p>导入流量后，在下方选择子 Agent 并输入工作命令，按 Enter 或点发送箭头下发；各 Agent 的进度与结果会分到各自页签中。</p>
        <button class="btn pri" @click="openPicker">＋ 导入流量</button>
      </div>
      <template v-else>
        <div v-for="(m, i) in mainMessages" :key="i" :class="['msg', m.role]">
          <div class="avatar">{{ m.role === 'user' ? '我' : '◈' }}</div>
          <div class="bubble">
            <div class="mtext">{{ m.text }}</div>
            <div v-if="m.meta" class="mmeta">{{ m.meta }}</div>
          </div>
        </div>
      </template>
    </div>

    <div v-else ref="scroller" class="chat-body agent-pane">
      <div class="ap-head">
        <b>{{ agentName(activeTab) }}</b>
        <span class="dim2" style="font-size: 11px">该 Agent 的独立结果 · 与主会话分开</span>
        <div class="grow"></div>
        <span v-if="taskRunning" class="pill p-org">任务运行中</span>
        <button
          v-if="runsForAgent(activeTab).length > 1"
          class="mini-link" @click="showHistory = !showHistory"
        >{{ showHistory ? '仅看最新任务' : `历史任务（${runsForAgent(activeTab).length - 1} 条）` }}</button>
        <button class="mini-link" @click="activeTab = 'main'; showHistory = false">返回主会话</button>
      </div>
      <div v-if="runsForAgent(activeTab).length === 0" class="dim2" style="font-size: 12px">暂无结果</div>
      <div v-for="row in visibleRunsForAgent(activeTab)" :key="row.task.id" class="ap-run">
        <div class="ap-meta">
          <b>任务 #{{ row.task.id }}</b>
          <span :class="['pill', runStatusClass(row.run.status)]">{{ runStatusLabel(row.run.status) }}</span>
          <span class="dim2" style="font-size: 11px">命令：{{ row.task.command || '（无附加命令）' }}</span>
        </div>
        <div
          v-if="row.run.status === 'running' || row.run.status === 'queued'"
          class="ap-progress"
        >
          <div class="tp-bar"><i :class="row.run.status" :style="{ width: row.run.progress + '%' }"></i></div>
          <span class="mono dim2" style="font-size: 10.5px">{{ row.run.progress }}%</span>
        </div>
        <div v-if="attackInfo(row.run)" class="attack-box">
          <div class="attack-h">
            <span class="pill p-red">攻击手段</span>
            <b>{{ attackInfo(row.run)!.method }}</b>
          </div>
          <div v-if="attackInfo(row.run)!.principle" class="attack-p">
            <b>原理：</b>{{ attackInfo(row.run)!.principle }}
          </div>
        </div>
        <div v-if="skillsOf(row.run).length" class="skill-applied">
          <span class="pill p-pu">严格执行 Skill</span>
          <span v-for="n in skillsOf(row.run)" :key="n" class="skill-chip">{{ n }}</span>
        </div>
        <div v-if="mcpInfo(row.run)" class="mcp-box">
          <div class="mcp-h">
            <span class="pill p-blu">MCP 工具</span>
            <span class="dim2" style="font-size: 11px">Agent 自主判断</span>
            <div class="grow"></div>
            <span class="dim2" style="font-size: 10.5px">
              {{ mcpInfo(row.run)!.calls.length
                ? `已调用 ${mcpInfo(row.run)!.calls.length} 次`
                : `已检查 ${mcpInfo(row.run)!.tools.length} 个工具，本次无需调用` }}
            </span>
          </div>
          <div v-for="(c, idx) in mcpInfo(row.run)!.calls" :key="idx" class="mcp-call">
            <div class="mcp-line">
              <span :class="['pill', c.status === 'done' ? 'p-grn' : 'p-red']">
                {{ c.status === 'done' ? '已调用' : '失败' }}
              </span>
              <b class="mono">{{ c.server }} / {{ c.tool }}</b>
              <span v-if="c.reason" class="dim2" style="font-size: 10.5px">{{ c.reason }}</span>
            </div>
            <div v-if="c.status === 'done' && c.result" class="mcp-result">{{ c.result }}</div>
            <div v-if="c.error" class="mcp-error">{{ c.error }}</div>
          </div>
          <div v-for="(e, idx) in mcpInfo(row.run)!.errors" :key="'e' + idx" class="mcp-error">
            {{ e.server ? e.server + '：' : '' }}{{ e.error }}
          </div>
        </div>
        <template v-for="g in graphsFor(row.run)" :key="'g-' + g.title">
          <AttackChainGraph :graph="g" style="margin-top: 8px" />
        </template>
        <div
          v-if="!graphsFor(row.run).length && (row.run.status === 'done' || row.run.status === 'error' || row.run.result || row.run.summary)"
          class="ap-text"
        >{{ resultText(row.run) }}</div>
      </div>
    </div>
    <div class="composer-area">
      <div v-if="agentMenuOpen" class="agent-menu">
        <div class="am-head">
          <b>选择子 Agent</b>
          <div class="grow"></div>
          <button class="btn sm" @click="toggleAllDispatch">
            {{ selectedDispatch.length === enabledAgents.length ? '全不选' : '全选' }}
          </button>
        </div>
        <div class="am-list">
          <label
            v-for="a in enabledAgents" :key="a.key"
            :class="['chip', { on: selectedDispatch.includes(a.key) }]"
          >
            <input
              type="checkbox"
              :checked="selectedDispatch.includes(a.key)"
              @change="toggleDispatchAgent(a.key)"
            />
            {{ a.name }}
          </label>
          <span v-if="enabledAgents.length === 0" class="dim2" style="font-size: 11px">暂无启用的 Agent</span>
        </div>
      </div>

      <div class="composer">
        <button class="agent-btn" @click="agentMenuOpen = !agentMenuOpen">
          {{ agentSummary }} <span class="caret">▾</span>
        </button>
        <button class="plus" title="导入流量" @click="openPicker">＋</button>
        <input
          v-model="command"
          :disabled="dispatching"
          :placeholder="currentAttacker || trafficSelection ? '输入工作命令，Enter 下发' : '先点击 + 导入流量，再输入工作命令'"
          @keydown.enter.prevent="dispatchWork"
        />
        <button
          class="send up" title="下发"
          :disabled="dispatching || taskRunning || selectedDispatch.length === 0 || (!currentAttacker && !trafficSelection)"
          @click="dispatchWork"
        >↑</button>
      </div>

      <div class="composer-note">
        <template v-if="currentAttacker">
          当前：已导入 {{ currentAttacker.src_ip }} · {{ currentAttacker.attack_label }}
          <button class="mini-link" @click="clearTarget">清除</button>
        </template>
        <template v-else-if="trafficSelection">
          当前：已选流量 {{ trafficSelection.count }} 条（{{ trafficSelection.label }}）
          <button class="mini-link" @click="clearTarget">清除</button>
        </template>
        <template v-else>还没有导入流量</template>
        <span class="dot-sep">·</span>主会话只负责导入流量与下发任务；分析由子 Agent 完成
      </div>
    </div>
    <!-- 选择数据：攻击记录 / 全流量 -->
    <div v-if="plusOpen" class="mask" @click.self="plusOpen = false">
      <div class="picker">
        <div class="phead">
          <b>选择要分析的数据</b>
          <span class="dim2" style="font-size:11px">选择攻击记录；或点「全流量 →」去全流量页面挑选</span>
          <div class="grow"></div>
          <button class="btn" @click="plusOpen = false">取消</button>
        </div>

        <div class="ptabs">
          <button class="ptab on">攻击记录</button>
          <button class="ptab" @click="goTraffic">全流量 →</button>
        </div>

        <div v-if="pickerLoading" class="dim2" style="padding:16px">加载中…</div>
        <div v-else-if="attackers.length === 0" class="dim2" style="padding:16px">暂无数据</div>

        <div v-else class="plist">
          <button
            v-for="a in attackers" :key="`${a.session_id}:${a.src_ip}`"
            class="pitem" @click="pick(a)"
          >
            <span class="pdot" :class="'r-' + a.risk"></span>
            <div class="pmain">
              <div class="pl1">
                <b class="mono">{{ a.src_ip }}</b>
                <span :class="['pill', a.risk === 'high' ? 'p-red' : a.risk === 'medium' ? 'p-org' : 'p-gry']">
                  {{ a.attack_label }}
                </span>
                <span class="dim2" style="font-size:10.5px">{{ a.session_name || `会话 ${a.session_id}` }}</span>
              </div>
              <div class="pl2 dim2">
                事件 {{ a.events }} · 命令 {{ a.commands }} ·
                {{ a.chain.map((c) => c.label).join(' → ') || '未识别到阶段' }}
              </div>
            </div>
          </button>
        </div>
      </div>
    </div>
  </div>
  </div>
</template>

<style scoped>
.chat-page {
  display: flex; flex-direction: column;
  height: calc(100vh - 120px); min-height: 420px;
}
.chat-head { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; flex: 0 0 auto; }
.chat-head h2 { font-size: 17px; font-weight: 650; }
.chat-head p { font-size: 12px; margin-top: 2px; }
.grow { flex: 1; }

.chat-body {
  flex: 1; overflow-y: auto; padding: 14px 4px;
  background: linear-gradient(180deg, rgba(148,197,255,.02), transparent 25%);
  border-top: 1px solid var(--line);
}
.msg { display: flex; gap: 10px; margin: 0 0 14px; align-items: flex-start; }
.msg.user { flex-direction: row-reverse; }
.avatar {
  width: 28px; height: 28px; flex: 0 0 auto; border-radius: 9px; display: grid; place-items: center;
  font-size: 12px; font-weight: 700; color: #06121e;
  background: linear-gradient(150deg,#22d3ee,#3b82f6 55%,#8b5cf6);
}
.msg.user .avatar { background: #1e3a5f; color: #c8f4fb; }
.bubble {
  max-width: 72%; padding: 10px 13px; border-radius: 12px; font-size: 12.5px; line-height: 1.75;
  background: rgba(148,197,255,.06); border: 1px solid var(--line);
  white-space: pre-wrap; word-break: break-word;
}
.msg.user .bubble { background: rgba(34,211,238,.1); border-color: rgba(34,211,238,.28); }
.mmeta { font-size: 10.5px; color: var(--mut2); margin-top: 6px; }

.composer-area { flex: 0 0 auto; padding-top: 10px; border-top: 1px solid var(--line); }
.composer {
  display: flex; align-items: center; gap: 8px; padding: 8px;
  background: #0a1420; border: 1px solid var(--line2); border-radius: 14px;
}
.composer input {
  flex: 1; height: 34px; border: 0; outline: none; background: transparent;
  color: var(--tx); font-size: 12.5px;
}
.plus {
  width: 34px; height: 34px; flex: 0 0 auto; border-radius: 10px; cursor: pointer;
  background: rgba(148,197,255,.08); color: var(--tx); border: 1px solid var(--line2);
  font-size: 19px; line-height: 1;
}
.plus:hover { background: rgba(34,211,238,.14); border-color: rgba(34,211,238,.35); }
.send {
  height: 34px; padding: 0 16px; border-radius: 10px; border: 0; cursor: pointer;
  background: linear-gradient(135deg,#22d3ee,#3b82f6); color: #06121e; font-weight: 650; font-size: 12px;
}
.send:disabled { opacity: .45; cursor: not-allowed; }

.mask {
  position: fixed; inset: 0; background: rgba(3,7,12,.6); backdrop-filter: blur(2px);
  z-index: 60; display: grid; place-items: center;
}
.picker {
  width: 560px; max-width: 92vw; max-height: 76vh; overflow: auto;
  background: #0b1522; border: 1px solid var(--line2); border-radius: 14px; padding: 14px 14px 10px;
  box-shadow: 0 16px 40px rgba(0,0,0,.55);
}
.phead { display: flex; align-items: center; gap: 10px; padding: 2px 4px 12px; }
.phead b { font-size: 14px; }
.plist { display: grid; gap: 6px; padding-bottom: 6px; }
.pitem {
  display: flex; align-items: flex-start; gap: 10px; text-align: left; cursor: pointer;
  padding: 9px 10px; border-radius: 10px; background: rgba(255,255,255,.03);
  border: 1px solid var(--line); color: var(--tx);
}
.pitem:hover { border-color: rgba(34,211,238,.35); background: rgba(34,211,238,.06); }
.pdot { width: 8px; height: 8px; border-radius: 50%; margin-top: 6px; flex: 0 0 auto; background: var(--mut2); }
.pdot.r-high { background: var(--rd); }
.pdot.r-medium { background: var(--am); }
.pdot.r-low { background: #3b82f6; }
.pmain { flex: 1; min-width: 0; }
.pl1 { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.pl1 b { font-size: 12.5px; }
.pl2 { font-size: 11px; margin-top: 4px; }
.dispatch-bar {
  flex: 0 0 auto; display: grid; gap: 8px; margin-top: 8px; padding: 10px 12px;
  border: 1px solid var(--line2); border-radius: 12px; background: rgba(148,197,255,.03);
}
.db-head { display: flex; align-items: center; gap: 8px; }
.db-head b { font-size: 12px; }
.db-agents { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 7px;
  border: 1px solid var(--line); background: rgba(255,255,255,.02); font-size: 11px;
  color: var(--mut); cursor: pointer;
}
.chip.on { color: #c8f4fb; border-color: rgba(34,211,238,.35); background: rgba(34,211,238,.08); }
.chip input { width: auto; height: auto; margin: 0; }
.db-compose { display: flex; gap: 8px; align-items: center; }
.db-compose input {
  flex: 1; height: 32px; border: 1px solid var(--line2); border-radius: 8px; background: #0a1420;
  color: var(--tx); padding: 0 10px; font-size: 12px; outline: none;
}
.db-compose input:focus { border-color: rgba(34,211,238,.5); }
.btn.sm { height: 26px; padding: 0 9px; font-size: 11px; }
.ptabs { display: flex; gap: 6px; margin: 0 4px 12px; border-bottom: 1px solid var(--line); }
.ptab {
  background: transparent; border: 0; border-bottom: 2px solid transparent; color: var(--mut);
  padding: 7px 14px; font-size: 12px; cursor: pointer;
}
.ptab.on { color: #c8f4fb; border-bottom-color: var(--cy); }
.tform { padding: 0 4px 6px; display: grid; gap: 8px; }
.tabs2 { display: flex; gap: 6px; }
.tab2 {
  flex: 1; height: 30px; border-radius: 8px; border: 1px solid var(--line);
  background: rgba(255,255,255,.02); color: var(--mut); font-size: 11.5px; cursor: pointer;
}
.tab2.on { color: #c8f4fb; border-color: rgba(34,211,238,.35); background: rgba(34,211,238,.08); }
.iplist { display: flex; flex-wrap: wrap; gap: 6px; max-height: 180px; overflow-y: auto; }
.trow2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.tform label { display: block; font-size: 11px; color: var(--mut); margin: 4px 0 4px; }
.tform input, .tform select {
  width: 100%; height: 32px; padding: 0 10px; background: #0a1420;
  border: 1px solid var(--line2); border-radius: 8px; color: var(--tx); font-size: 12px; outline: none;
}
.pactions { display: flex; align-items: center; gap: 10px; margin-top: 6px; flex-wrap: wrap; }
.hint { font-size: 10.5px; color: var(--mut2); }
.composer-hint { flex: 1; font-size: 12px; color: var(--mut); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.composer-note { font-size: 10.5px; color: var(--mut2); margin-top: 6px; padding: 0 4px; }
.main-page { display: flex; gap: 12px; height: calc(100vh - 120px); min-height: 420px; }
.conv-side {
  width: 210px; flex: 0 0 210px; display: flex; flex-direction: column; overflow: hidden;
  border: 1px solid var(--line); border-radius: 12px; background: rgba(148,197,255,.02);
}
.conv-head { display: flex; align-items: center; justify-content: space-between; padding: 10px 10px 8px; border-bottom: 1px solid var(--line); }
.conv-head b { font-size: 12px; }
.conv-list { flex: 1; overflow-y: auto; padding: 6px; display: grid; gap: 4px; align-content: start; }
.conv-item { position: relative; padding: 8px 24px 8px 9px; border-radius: 8px; border: 1px solid transparent; cursor: pointer; }
.conv-item:hover { background: rgba(148,197,255,.05); }
.conv-item.on { background: rgba(34,211,238,.08); border-color: rgba(34,211,238,.25); }
.conv-title { font-size: 12px; color: var(--tx); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.conv-meta { font-size: 10px; color: var(--mut2); margin-top: 2px; }
.conv-del {
  position: absolute; right: 4px; top: 6px; width: 18px; height: 18px; border: 0; background: transparent;
  color: var(--mut2); cursor: pointer; font-size: 14px; line-height: 1; border-radius: 5px;
}
.conv-del:hover { color: #ffb4b4; background: rgba(239,68,68,.12); }
.chat-page { flex: 1; min-width: 0; height: 100%; min-height: 0; }
.task-panel {
  flex: 0 0 auto; display: grid; gap: 8px; margin-top: 8px; padding: 10px 12px;
  border: 1px solid var(--line2); border-radius: 12px; background: rgba(148,197,255,.03);
}
.tp-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.tp-head b { font-size: 12px; }
.tp-run { display: flex; align-items: center; gap: 8px; }
.tp-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--mut2); flex: 0 0 auto; }
.tp-dot.running { background: var(--am); }
.tp-dot.done { background: var(--gr); }
.tp-dot.error { background: var(--rd); }
.tp-name { width: 108px; flex: 0 0 auto; font-size: 11.5px; color: var(--mut); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tp-bar { flex: 1; height: 8px; border-radius: 5px; background: rgba(148,197,255,.08); overflow: hidden; }
.tp-bar i { display: block; height: 100%; background: linear-gradient(90deg,#22d3ee,#3b82f6); transition: width .3s; }
.tp-bar i.running { background: linear-gradient(90deg,#f59e0b,#22d3ee); }
.tp-bar i.error { background: #ef4444; }
.tp-pct { width: 40px; text-align: right; font-size: 10.5px; color: var(--mut); }
.tp-status { width: 46px; text-align: right; font-size: 10.5px; color: var(--mut2); }
.subtabs { flex: 0 0 auto; display: flex; gap: 6px; padding: 8px 2px 0; overflow-x: auto; }
.subtab {
  height: 30px; padding: 0 11px; border-radius: 9px; border: 1px solid var(--line); background: transparent;
  color: var(--mut); font-size: 11.5px; cursor: pointer; display: inline-flex; align-items: center;
  gap: 6px; white-space: nowrap;
}
.subtab:hover { color: var(--tx); border-color: var(--line2); }
.subtab.on { color: #c8f4fb; background: rgba(34,211,238,.14); border-color: rgba(34,211,238,.5); }
.tdot { width: 7px; height: 7px; border-radius: 50%; background: var(--mut2); display: inline-block; }
.tdot.running, .tdot.queued { background: var(--am); }
.tdot.done { background: var(--gr); }
.tdot.error { background: var(--rd); }
.agent-pane { display: flex; flex-direction: column; gap: 10px; }
.ap-head {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  padding-bottom: 9px; border-bottom: 1px dashed rgba(148,197,255,.14);
}
.ap-head b { font-size: 13px; }
.ap-run { border: 1px solid var(--line); border-radius: 12px; padding: 10px 12px; background: rgba(148,197,255,.02); }
.ap-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 11.5px; margin-bottom: 6px; }
.ap-meta b { font-size: 11.5px; color: var(--mut); font-weight: 600; }
.ap-progress { display: flex; align-items: center; gap: 8px; margin: 6px 0 8px; }
.ap-text { font-size: 12px; line-height: 1.75; color: var(--tx); white-space: pre-wrap; word-break: break-word; }
.attack-box {
  margin: 9px 0 2px; padding: 9px 11px; border-radius: 10px;
  border: 1px solid rgba(239,68,68,.3); background: rgba(239,68,68,.05);
}
.attack-h { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.attack-h b { font-size: 12.5px; color: #ffd7d7; }
.attack-p { margin-top: 6px; font-size: 11.5px; line-height: 1.75; color: var(--mut); }
.attack-p b { color: #fca5a5; font-weight: 600; }
.skill-applied { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 7px; }
.skill-chip { font-size: 10.5px; color: #e9d5ff; background: rgba(139,92,246,.12); border: 1px solid rgba(139,92,246,.32); border-radius: 999px; padding: 2px 8px; }
.mcp-box { margin: 9px 0 2px; padding: 9px 11px; border-radius: 10px; border: 1px solid rgba(34,211,238,.24); background: rgba(34,211,238,.03); }
.mcp-h { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.mcp-call { margin-top: 7px; padding-top: 7px; border-top: 1px dashed rgba(148,197,255,.1); }
.mcp-line { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 11.5px; }
.mcp-line b { font-size: 11px; color: #d7f3ff; }
.mcp-result { margin-top: 5px; font-size: 11px; line-height: 1.65; color: var(--mut); white-space: pre-wrap; word-break: break-word; max-height: 130px; overflow: auto; background: rgba(10,20,32,.75); border: 1px solid var(--line); border-radius: 7px; padding: 6px 8px; }
.mcp-error { margin-top: 5px; font-size: 11px; color: var(--rd); line-height: 1.6; }
.agent-btn {
  height: 34px; padding: 0 10px; border-radius: 9px; border: 1px solid var(--line2);
  background: rgba(255,255,255,.03); color: var(--tx); font-size: 12px; cursor: pointer;
  display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; max-width: 170px;
}
.agent-btn .caret { font-size: 10px; color: var(--mut2); }
.agent-btn:hover { border-color: rgba(34,211,238,.35); }
.agent-menu {
  position: absolute; left: 0; bottom: 66px; width: 320px; z-index: 30; background: #0b1522;
  border: 1px solid var(--line2); border-radius: 12px; padding: 10px; box-shadow: 0 14px 34px rgba(0,0,0,.5);
}
.composer-area { position: relative; }
.am-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
.am-head b { font-size: 12px; }
.am-list { display: flex; flex-wrap: wrap; gap: 6px; }
.send.up { padding: 0; width: 34px; border-radius: 50%; font-size: 16px; display: grid; place-items: center; }
.composer-note { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.mini-link { background: transparent; border: 0; color: var(--cy); font-size: 11px; cursor: pointer; padding: 0; }
.mini-link:hover { text-decoration: underline; }
.dot-sep { color: var(--mut2); }

.hero { height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 10px; text-align: center; padding: 30px; }
.hero-icon {
  width: 54px; height: 54px; border-radius: 16px; display: grid; place-items: center;
  font-size: 24px; color: #06121e; background: linear-gradient(150deg,#22d3ee,#3b82f6 55%,#8b5cf6);
}
.hero h3 { font-size: 16px; font-weight: 650; }
.hero p { font-size: 12px; color: var(--mut); max-width: 440px; line-height: 1.8; }

.conv-side { width: 250px; flex: 0 0 250px; }
.conv-top { display: grid; gap: 8px; padding: 10px; border-bottom: 1px solid var(--line); }
.new-chat {
  width: 100%; height: 34px; border-radius: 9px; border: 1px solid var(--line2);
  background: rgba(148,197,255,.08); color: var(--tx); font-size: 12px; cursor: pointer;
}
.new-chat:hover { border-color: rgba(34,211,238,.35); background: rgba(34,211,238,.12); }
.conv-filter, .conv-search {
  width: 100%; height: 32px; padding: 0 8px; background: #0a1420;
  border: 1px solid var(--line2); border-radius: 8px; color: var(--tx); font-size: 12px; outline: none;
}
.conv-filter:focus, .conv-search:focus { border-color: rgba(34,211,238,.5); }
.conv-bar { display: flex; align-items: center; justify-content: space-between; font-size: 11px; color: var(--mut2); }
.conv-group { font-size: 10.5px; color: var(--mut2); padding: 8px 6px 3px; display: flex; gap: 6px; align-items: center; }
.conv-item { display: flex; align-items: center; gap: 7px; padding: 8px 26px 8px 8px; }
.conv-item .conv-main { flex: 1; min-width: 0; }
.conv-item .conv-check { width: auto; height: auto; margin: 0; flex: 0 0 auto; }
.conv-more {
  position: absolute; right: 4px; top: 50%; transform: translateY(-50%); width: 22px; height: 22px;
  border: 0; border-radius: 6px; background: transparent; color: var(--mut2); font-size: 16px;
  line-height: 1; cursor: pointer;
}
.conv-more:hover { color: var(--tx); background: rgba(148,197,255,.08); }
.conv-menu {
  position: absolute; right: 6px; top: 34px; z-index: 20; min-width: 96px; background: #0b1522;
  border: 1px solid var(--line2); border-radius: 9px; padding: 4px; display: grid; gap: 2px;
  box-shadow: 0 10px 24px rgba(0,0,0,.5);
}
.conv-menu button {
  background: transparent; border: 0; border-radius: 6px; color: var(--tx); font-size: 11.5px;
  text-align: left; padding: 6px 8px; cursor: pointer;
}
.conv-menu button:hover { background: rgba(148,197,255,.08); }
.conv-menu button.dan { color: #ffb4b4; }
.conv-bulk {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 8px 10px; border-top: 1px solid var(--line); font-size: 11px; color: var(--mut);
}
.conv-del { display: none; }
</style>



















