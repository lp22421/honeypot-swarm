<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import { canAnalyze } from '../auth'
import DatePicker from '../components/DatePicker.vue'
import type { EventItem, Session } from '../api/types'

const router = useRouter()
const events = ref<EventItem[]>([])
const sessions = ref<Session[]>([])
const loading = ref(true)
const error = ref('')
const selectedIds = ref<number[]>([])
const creating = ref(false)
const actionMsg = ref('')

const filters = reactive({
  session_id: '' as number | '',
  src_ip: '',
  classification: '' as '' | 'attack' | 'normal',
  startDate: '',
  startTime: '',
  endDate: '',
  endTime: '',
  q: '',
})

function startInput(): string {
  if (!filters.startDate) return ''
  return `${filters.startDate}T${filters.startTime || '00:00'}`
}
function endInput(): string {
  if (!filters.endDate) return ''
  return `${filters.endDate}T${filters.endTime || '23:59:59'}`
}

const STAGE_LABEL: Record<string, string> = {
  recon: '侦察', brute_force: '暴力破解', initial_access: '初始访问', discovery: '环境发现',
  credential_access: '凭据访问', lateral: '横向移动', collection: '数据收集',
  execution: '命令执行', evasion: '痕迹清理', session: '会话', unknown: '未识别',
}
const ATTACK_STAGES = new Set([
  'brute_force', 'initial_access', 'discovery', 'credential_access',
  'lateral', 'collection', 'execution', 'evasion',
])
const ATTACK_TYPES = new Set([
  'exploit_attempt', 'webshell_access', 'command_exec',
  'auth_success', 'auth_failure', 'command', 'command_failed',
])
const ATTACK_PREFIX = ['http.fastjson', 'http.webshell', 'http.exec', 'http.cred']

function isAttack(e: EventItem): boolean {
  return ATTACK_STAGES.has(e.stage) || ATTACK_TYPES.has(e.event_type)
    || ATTACK_PREFIX.some((p) => (e.eventid || '').startsWith(p))
}
const attackCount = computed(() => events.value.filter(isAttack).length)
const normalCount = computed(() => events.value.length - attackCount.value)
const selectedEvents = computed(() => events.value.filter((e) => selectedIds.value.includes(e.id)))
const selectedAttackCount = computed(() => selectedEvents.value.filter(isAttack).length)
const allSelected = computed(() =>
  events.value.length > 0 && events.value.every((e) => selectedIds.value.includes(e.id)))

function toggleEvent(id: number) {
  selectedIds.value = selectedIds.value.includes(id)
    ? selectedIds.value.filter((x) => x !== id)
    : [...selectedIds.value, id]
}
function toggleAll() {
  selectedIds.value = allSelected.value ? [] : events.value.map((e) => e.id)
}

async function sendToMainSession() {
  if (!selectedIds.value.length) return
  if (!canAnalyze()) {
    actionMsg.value = '需要分析师及以上权限'
    return
  }
  creating.value = true
  actionMsg.value = ''
  try {
    const sel = selectedEvents.value
    const sname = filters.session_id !== '' ? sessionName(Number(filters.session_id)) : '全部会话'
    const parts: string[] = [sname]
    if (filters.src_ip.trim()) parts.push(`IP ${filters.src_ip.trim()}`)
    const startRaw = startInput()
    const endRaw = endInput()
    const startText = startRaw ? startRaw.replace('T', ' ') : ''
    const endText = endRaw ? endRaw.replace('T', ' ') : ''
    if (startText || endText) {
      parts.push(`${startText || '最早'} ~ ${endText || '最晚'}`)
    }
    if (filters.classification) parts.push(filters.classification === 'attack' ? '仅攻击行为' : '仅正常流量')
    if (filters.q.trim()) parts.push(`关键字 ${filters.q.trim()}`)
    const label = parts.join(' · ').slice(0, 120)
    const title = `全流量 · ${label} · ${sel.length} 条`.slice(0, 60)
    const selection = {
      session_id: filters.session_id === '' ? null : Number(filters.session_id),
      session_name: sname,
      src_ips: filters.src_ip.trim() ? [filters.src_ip.trim()] : [],
      start: toIso(startRaw) ?? null,
      end: toIso(endRaw) ?? null,
      count: sel.length,
      label,
      event_ids: sel.map((e) => e.id),
    }
    const created = await api.createMainSession(title)
    await api.patchMainSession(created.id, { target: { mode: 'traffic', selection } })
    router.push(`/import?conv=${created.id}`)
  } catch (e) {
    actionMsg.value = `创建主会话失败：${e instanceof Error ? e.message : String(e)}`
  } finally {
    creating.value = false
  }
}

function parseLocal(value: string): Date | null {
  const s = value.trim()
  if (!s) return null
  const norm = s.replace(/\//g, '-').replace(' ', 'T')
  const m = norm.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?$/)
  let d: Date
  if (m) {
    d = new Date(
      Number(m[1]), Number(m[2]) - 1, Number(m[3]),
      Number(m[4] || 0), Number(m[5] || 0), Number(m[6] || 0),
    )
  } else {
    d = new Date(s)
  }
  return Number.isNaN(d.getTime()) ? null : d
}

function toIso(local: string): string | undefined {
  const d = parseLocal(local)
  return d ? d.toISOString() : undefined
}

function sessionName(id: number): string {
  return sessions.value.find((s) => s.id === id)?.name || `会话 ${id}`
}

function timeOf(ts: string): string {
  if (!ts) return '—'
  // 后端入库的是 UTC（无时区后缀），这里按本地时区展示，与筛选输入保持一致
  const d = new Date(ts.endsWith('Z') ? ts : `${ts}Z`)
  if (Number.isNaN(d.getTime())) return ts.replace('T', ' ').slice(0, 19)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} `
    + `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

async function load() {
  loading.value = true
  error.value = ''
  const startRaw = startInput()
  const endRaw = endInput()
  const startDate = startRaw ? parseLocal(startRaw) : null
  const endDate = endRaw ? parseLocal(endRaw) : null
  if (startRaw && !startDate) {
    error.value = '开始日期无效'
    loading.value = false
    return
  }
  if (endRaw && !endDate) {
    error.value = '结束日期无效'
    loading.value = false
    return
  }
  if (startDate && endDate && startDate.getTime() > endDate.getTime()) {
    error.value = '开始时间不能晚于结束时间'
    loading.value = false
    return
  }
  try {
    events.value = await api.traffic({
      session_id: filters.session_id === '' ? undefined : Number(filters.session_id),
      src_ip: filters.src_ip.trim() || undefined,
      classification: filters.classification || undefined,
      start: startDate ? startDate.toISOString() : undefined,
      end: endDate ? endDate.toISOString() : undefined,
      q: filters.q.trim() || undefined,
      limit: 1000,
    })
    selectedIds.value = []
    actionMsg.value = ''
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function reset() {
  Object.assign(filters, {
    session_id: '', src_ip: '', classification: '',
    startDate: '', startTime: '', endDate: '', endTime: '', q: '',
  })
  load()
}

onMounted(async () => {
  try {
    sessions.value = await api.sessions()
  } catch {
    /* ignore */
  }
  await load()
})
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>全流量</h2>
        <p class="dim">全部原始流量（含正常与攻击行为）：可按时间 / IP / 分类 / 会话筛选并勾选；选好后直接创建主会话下发给子 Agent 分析</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div class="card">
      <div class="filters">
        <div>
          <label>开始时间（本地）</label>
          <div class="dt">
            <DatePicker v-model="filters.startDate" placeholder="选择开始日期" />
            <input v-model="filters.startTime" type="time" />
          </div>
        </div>
        <div>
          <label>结束时间（本地）</label>
          <div class="dt">
            <DatePicker v-model="filters.endDate" placeholder="选择结束日期" />
            <input v-model="filters.endTime" type="time" />
          </div>
        </div>
        <div>
          <label>来源 IP</label>
          <input v-model="filters.src_ip" placeholder="如 203.0.113.50" />
        </div>
        <div>
          <label>分类</label>
          <select v-model="filters.classification">
            <option value="">全部</option>
            <option value="attack">攻击行为</option>
            <option value="normal">正常 / 上下文</option>
          </select>
        </div>
        <div>
          <label>采集会话</label>
          <select v-model="filters.session_id">
            <option value="">全部会话</option>
            <option v-for="s in sessions" :key="s.id" :value="s.id">#{{ s.id }} {{ s.name }}</option>
          </select>
        </div>
        <div>
          <label>关键字</label>
          <input v-model="filters.q" placeholder="命令 / 原始日志包含…" @keydown.enter="load" />
        </div>
        <div class="fbtns">
          <button class="btn pri" @click="load">查询</button>
          <button class="btn" @click="reset">重置</button>
        </div>
      </div>
      <div class="hint" style="margin-top: 8px">
        选择日期（可选时间）；不填时间时开始默认 00:00、结束默认 23:59（本地时区）
        <button
          class="mini-link"
          @click="filters.startDate = ''; filters.startTime = ''; filters.endDate = ''; filters.endTime = ''"
        >清空时间</button>
      </div>
    </div>

    <div class="card" style="margin-top: 12px; padding: 0; overflow: hidden">
      <div class="sum">
        <span>共 <b class="mono">{{ events.length }}</b> 条（最多显示 1000 条）</span>
        <span class="pill p-red">攻击行为 {{ attackCount }}</span>
        <span class="pill p-gry">正常 / 上下文 {{ normalCount }}</span>
        <span class="dim2" style="font-size: 11px">时间按本地时区显示</span>
        <div class="grow"></div>
        <span class="selinfo">已选 <b class="mono">{{ selectedIds.length }}</b> 条（攻击行为 {{ selectedAttackCount }}）</span>
        <button class="btn sm" @click="toggleAll">{{ allSelected ? '取消全选' : '全选当前结果' }}</button>
        <button v-if="selectedIds.length" class="btn sm" @click="selectedIds = []">清空</button>
        <button
          class="btn pri"
          :disabled="!selectedIds.length || creating || !canAnalyze()"
          @click="sendToMainSession"
        >{{ creating ? '正在创建…' : '在主会话分析选中流量' }}</button>
        <span v-if="!canAnalyze()" class="dim2" style="font-size: 11px">需要分析师及以上权限</span>
      </div>
      <div v-if="actionMsg" class="action-msg">{{ actionMsg }}</div>

      <div v-if="loading" class="empty">加载中…</div>
      <div v-else-if="error" class="err empty">{{ error }}</div>
      <div v-else-if="events.length === 0" class="empty">没有匹配的流量</div>

      <div v-else class="tw">
        <table>
          <thead>
            <tr>
              <th class="ck"><input type="checkbox" :checked="allSelected" @change="toggleAll" /></th>
              <th>时间</th>
              <th>会话</th>
              <th>来源 IP</th>
              <th>分类</th>
              <th>阶段</th>
              <th>严重度</th>
              <th>事件</th>
              <th>命令 / 摘要</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="e in events" :key="e.id"
              :class="{ atk: isAttack(e), sel: selectedIds.includes(e.id) }"
              @click="toggleEvent(e.id)"
            >
              <td class="ck">
                <input
                  type="checkbox"
                  :checked="selectedIds.includes(e.id)"
                  @click.stop
                  @change="toggleEvent(e.id)"
                />
              </td>
              <td class="mono nowrap">{{ timeOf(e.ts) }}</td>
              <td class="nowrap">{{ sessionName(e.session_id) }}</td>
              <td class="mono nowrap">{{ e.src_ip || '—' }}</td>
              <td class="nowrap">
                <span :class="['pill', isAttack(e) ? 'p-red' : 'p-gry']">
                  {{ isAttack(e) ? '攻击' : '正常' }}
                </span>
              </td>
              <td class="nowrap">{{ STAGE_LABEL[e.stage] ?? e.stage }}</td>
              <td class="mono">{{ e.severity }}</td>
              <td class="mono nowrap">{{ e.event_type }}</td>
              <td class="mono cmd" :title="e.command">{{ e.command || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; gap: 8px; margin-bottom: 14px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; max-width: 720px; }
.grow { flex: 1; }
.filters { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px 12px; align-items: end; }
label { display: block; font-size: 11px; color: var(--mut); margin: 0 0 5px; }
input, select {
  width: 100%; height: 34px; padding: 0 10px; background: #0a1420;
  border: 1px solid var(--line2); border-radius: 8px; color: var(--tx); font-size: 12px; outline: none;
}
input:focus, select:focus { border-color: rgba(34,211,238,.5); }
.fbtns { display: flex; gap: 8px; }
.sum { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 12px 14px; border-bottom: 1px solid var(--line); font-size: 12px; }
.empty { padding: 22px; text-align: center; color: var(--mut2); font-size: 12px; }
.err { color: var(--rd); }
.tw { max-height: 62vh; overflow: auto; }
table { width: 100%; border-collapse: collapse; }
th {
  position: sticky; top: 0; background: #0d1826; text-align: left; font-size: 10.5px;
  color: var(--mut2); letter-spacing: .4px; font-weight: 600; padding: 9px 10px; z-index: 1;
}
td { padding: 7px 10px; font-size: 11.5px; color: var(--mut); border-top: 1px dashed rgba(148,197,255,.08); }
tr.atk td { color: #dbeafe; }
tbody tr:hover td { background: rgba(148,197,255,.04); }
.nowrap { white-space: nowrap; }
.cmd { color: var(--mut2); max-width: 380px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sum .grow { flex: 1; }
.selinfo { font-size: 11.5px; color: var(--mut); }
.sum .btn { height: 26px; padding: 0 9px; font-size: 11px; }
.action-msg { padding: 8px 14px; font-size: 12px; color: var(--rd); border-bottom: 1px solid var(--line); }
input[type="checkbox"] { width: auto; height: auto; padding: 0; }
th.ck, td.ck { width: 30px; padding-right: 2px; }
tbody tr { cursor: pointer; }
tr.sel td { background: rgba(34,211,238,.06); }
.hint { font-size: 10.5px; color: var(--mut2); }
.hint code { font-family: var(--mono); background: rgba(148,197,255,.08); padding: 1px 5px; border-radius: 4px; font-size: 10.5px; }
.mini-link { background: transparent; border: 0; color: var(--cy); font-size: 11px; cursor: pointer; padding: 0; margin-left: 8px; }
.dt { display: flex; gap: 6px; }
.dt input[type="date"] { flex: 1.15; min-width: 0; }
.dt input[type="time"] { flex: 0.9; min-width: 0; }
</style>





