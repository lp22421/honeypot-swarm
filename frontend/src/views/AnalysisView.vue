<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import { canAnalyze } from '../auth'
import type { AgentDef, Attacker, FalsePositive, Session, SessionStats } from '../api/types'

const router = useRouter()

// ---- 会话：主会话（一次攻击）→ 子会话（各 Agent 分工）----
const agentDefs = ref<AgentDef[]>([])
const enabledAgents = computed(() => agentDefs.value.filter((a) => a.enabled))
const expanded = ref<Record<string, boolean>>({})
const subs = ref<Record<string, Record<string, string>>>({})

function keyOf(a: Attacker): string {
  return `${a.session_id}:${a.src_ip}`
}
function subStatus(a: Attacker, agent: string): string {
  return subs.value[keyOf(a)]?.[agent] ?? 'idle'
}
async function refreshSubs(a: Attacker) {
  try {
    const runs = await api.attackerAnalysis(a.session_id, a.src_ip)
    const map: Record<string, string> = {}
    for (const r of runs) map[r.agent] = r.status
    subs.value = { ...subs.value, [keyOf(a)]: map }
  } catch {
    subs.value = { ...subs.value, [keyOf(a)]: {} }
  }
}
async function toggleAttack(a: Attacker) {
  const k = keyOf(a)
  expanded.value = { ...expanded.value, [k]: !expanded.value[k] }
  if (expanded.value[k] && !subs.value[k]) await refreshSubs(a)
}
function openAttacker(a: Attacker) {
  router.push(`/sessions/${a.session_id}/attackers/${encodeURIComponent(a.src_ip)}`)
}
function dispatchSubs(a: Attacker) {
  if (!canAnalyze()) return
  router.push(`/sessions/${a.session_id}/attackers/${encodeURIComponent(a.src_ip)}?dispatch=1`)
}

const STAGE_LABEL: Record<string, string> = {
  recon: '侦察', brute_force: '暴力破解', initial_access: '初始访问', discovery: '环境发现',
  credential_access: '凭据访问', lateral: '横向移动', collection: '数据收集',
  execution: '命令执行', evasion: '痕迹清理', session: '会话', unknown: '未识别',
}
const STAGE_ORDER = ['recon', 'brute_force', 'initial_access', 'discovery', 'credential_access', 'lateral', 'collection', 'execution', 'evasion']

const sessions = ref<Session[]>([])
const stats = ref<Record<number, SessionStats>>({})
const attackers = ref<Attacker[]>([])
const falsePositives = ref<FalsePositive[]>([])
const loading = ref(true)
const analyzing = ref(false)
const error = ref('')

const totalEvents = computed(() => Object.values(stats.value).reduce((n, s) => n + s.events, 0))
const attackAttackers = computed(() => attackers.value.filter((a) => a.is_attack))
const attackEvents = computed(() => attackers.value.reduce((n, a) => n + (a.attack_events ?? 0), 0))
const normalEvents = computed(() => attackers.value.reduce((n, a) => n + (a.normal_events ?? 0), 0))
const highRisk = computed(() => attackAttackers.value.filter((a) => a.risk === 'high').length)

const stageAgg = computed(() => {
  const out: Record<string, number> = {}
  for (const s of Object.values(stats.value)) {
    for (const [k, v] of Object.entries(s.stages ?? {})) out[k] = (out[k] ?? 0) + v
  }
  return STAGE_ORDER.filter((k) => out[k]).map((k) => ({ key: k, label: STAGE_LABEL[k] ?? k, count: out[k] }))
})
const stageMax = computed(() => Math.max(1, ...stageAgg.value.map((s) => s.count)))

const typeAgg = computed(() => {
  const out: Record<string, number> = {}
  for (const a of attackAttackers.value) out[a.attack_label] = (out[a.attack_label] ?? 0) + 1
  return Object.entries(out)
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count)
})
const typeMax = computed(() => Math.max(1, ...typeAgg.value.map((t) => t.count)))

const recent = computed(() => attackAttackers.value.slice(0, 5))

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [ss, atk, fps, defs] = await Promise.all([
      api.sessions(), api.allAttackers(), api.falsePositives(), api.agentDefs(),
    ])
    sessions.value = ss
    attackers.value = atk
    falsePositives.value = fps
    agentDefs.value = defs
    const map: Record<number, SessionStats> = {}
    await Promise.all(ss.map(async (s) => {
      try { map[s.id] = await api.stats(s.id) } catch { /* ignore */ }
    }))
    stats.value = map
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function analyzeAll() {
  if (!canAnalyze()) return
  analyzing.value = true
  error.value = ''
  try {
    for (const s of sessions.value) {
      try { await api.analyze(s.id, 'all') } catch { /* 单个失败继续 */ }
    }
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    analyzing.value = false
  }
}

function riskClass(r: string): string {
  return r === 'high' ? 'p-red' : r === 'medium' ? 'p-org' : r === 'low' ? 'p-blu' : 'p-gry'
}

onMounted(load)
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>全日志分析</h2>
        <p class="dim">先对流量分类（攻击行为 / 正常流量），再按攻击者把攻击行为整合成攻击链</p>
      </div>
      <div class="grow"></div>
      <button v-if="canAnalyze()" class="btn pri" :disabled="analyzing" @click="analyzeAll">
        {{ analyzing ? '分析中…' : '分析全部会话' }}
      </button>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error" class="err">{{ error }}</div>

    <template v-else>
      <div class="kpis">
        <div class="card kpi"><span>采集会话</span><b>{{ sessions.length }}</b></div>
        <div class="card kpi"><span>流量总数</span><b>{{ totalEvents }}</b></div>
        <div class="card kpi">
          <span>攻击行为</span>
          <b :style="{ color: attackEvents ? 'var(--rd)' : 'var(--tx)' }">{{ attackEvents }}</b>
        </div>
        <div class="card kpi"><span>正常 / 上下文</span><b>{{ normalEvents }}</b></div>
        <div class="card kpi"><span>攻击者</span><b>{{ attackAttackers.length }}</b></div>
        <div class="card kpi"><span>高风险攻击</span><b :style="{ color: highRisk ? 'var(--rd)' : 'var(--tx)' }">{{ highRisk }}</b></div>
        <div class="card kpi"><span>疑似误报</span><b :style="{ color: falsePositives.length ? 'var(--am)' : 'var(--tx)' }">{{ falsePositives.length }}</b></div>
      </div>

      <!-- 攻击链（先分类，再把攻击行为按攻击者整合） -->
      <div class="card" style="margin-bottom: 12px">
        <div class="rh">
          <b>攻击链（按攻击者整合）</b>
          <span class="dim2" style="font-size:11px">仅列出含攻击行为的 IP；正常流量见下方「疑似误报」；展开查看子 Agent</span>
          <div class="grow"></div>
          <RouterLink class="more" to="/sessions">全部 ›</RouterLink>
        </div>
        <div v-if="attackAttackers.length === 0" class="dim2" style="font-size:12px">暂无攻击</div>
        <div v-for="a in attackAttackers" :key="keyOf(a)" class="stree">
          <div class="mrow">
            <button
              class="caret"
              :title="expanded[keyOf(a)] ? '收起子会话' : '展开子会话'"
              @click.stop="toggleAttack(a)"
            >{{ expanded[keyOf(a)] ? '▾' : '▸' }}</button>
            <span
              class="mname"
              :title="`${a.session_name || '会话 ' + a.session_id} · ${a.src_ip}`"
              @click="openAttacker(a)"
            >{{ a.src_ip }} <em class="atk">{{ a.attack_label }}</em>
              <span class="sess">· {{ a.session_name || `会话 ${a.session_id}` }}</span></span>
            <span class="dim2 mono" style="font-size:10.5px;flex:0 0 auto">{{ a.events }} 事件</span>
            <button
              v-if="canAnalyze()"
              class="dispatch"
              title="下发子会话（只分析这次攻击；可选 Agent）"
              @click.stop="dispatchSubs(a)"
            >下发</button>
          </div>
          <div v-if="a.chain.length" class="chainline">
            <template v-for="(n, i) in a.chain" :key="n.stage">
              <span class="anode">{{ n.label }}<em class="mono">{{ n.count }}</em></span>
              <span v-if="i < a.chain.length - 1" class="arrow">→</span>
            </template>
          </div>
          <div v-if="expanded[keyOf(a)]" class="subtree">
            <RouterLink
              v-for="ag in enabledAgents" :key="ag.key"
              class="subitem"
              :to="`/sessions/${a.session_id}/attackers/${encodeURIComponent(a.src_ip)}?agent=${ag.key}`"
            >
              <span class="sdot" :class="subStatus(a, ag.key)"></span>
              <span>{{ ag.name }}</span>
              <em class="subst">{{ subStatus(a, ag.key) === 'done' ? '' : subStatus(a, ag.key) }}</em>
            </RouterLink>
          </div>
        </div>
      </div>

      <div class="grid2">
        <div class="card">
          <div class="ct">攻击类型分布</div>
          <div v-if="typeAgg.length === 0" class="dim2">暂无数据</div>
          <div v-for="t in typeAgg" :key="t.label" class="bar-row">
            <span class="bl">{{ t.label }}</span>
            <div class="bar"><i :style="{ width: (t.count / typeMax * 100) + '%' }"></i></div>
            <span class="bn mono">{{ t.count }}</span>
          </div>
        </div>

        <div class="card">
          <div class="ct">阶段分布（全部会话）</div>
          <div v-if="stageAgg.length === 0" class="dim2">暂无数据</div>
          <div v-for="s in stageAgg" :key="s.key" class="bar-row">
            <span class="bl">{{ s.label }}</span>
            <div class="bar"><i :style="{ width: (s.count / stageMax * 100) + '%' }"></i></div>
            <span class="bn mono">{{ s.count }}</span>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="rh">
          <b>最近异常行为</b>
          <div class="grow"></div>
          <RouterLink class="more" to="/behaviors">查看全部异常日志 ›</RouterLink>
        </div>
        <div v-if="recent.length === 0" class="dim2" style="font-size:12px">暂无数据</div>
        <div
          v-for="a in recent" :key="`${a.session_id}:${a.src_ip}`" class="brow"
          @click="router.push(`/sessions/${a.session_id}/attackers/${encodeURIComponent(a.src_ip)}`)"
        >
          <span class="mono ip">{{ a.src_ip }}</span>
          <span :class="['pill', riskClass(a.risk)]">{{ a.attack_label }}</span>
          <span class="dim2" style="font-size:11px">{{ a.session_name || `会话 ${a.session_id}` }}</span>
          <div class="grow"></div>
          <span class="dim2 mono" style="font-size:10.5px">{{ a.events }} 事件</span>
        </div>
      </div>

      <div class="card" style="margin-top: 12px">
        <div class="rh">
          <b>正常业务 · 疑似误报</b>
          <div class="grow"></div>
          <span class="dim2" style="font-size:11px">被阶段规则判为异常，但无攻击特征；建议人工复核</span>
        </div>
        <div v-if="falsePositives.length === 0" class="dim2" style="font-size:12px">暂无</div>
        <div
          v-for="f in falsePositives" :key="`${f.session_id}:${f.src_ip}`" class="fprow"
          @click="router.push(`/sessions/${f.session_id}/attackers/${encodeURIComponent(f.src_ip)}`)"
        >
          <div class="fpline">
            <span class="mono ip">{{ f.src_ip }}</span>
            <span class="pill p-org">{{ f.attack_label }}</span>
            <span class="dim2" style="font-size:11px">{{ f.session_name }}</span>
            <div class="grow"></div>
            <span class="dim2 mono" style="font-size:10.5px">{{ f.events }} 事件 · 置信度 {{ f.confidence }}</span>
          </div>
          <div class="fpreason">{{ f.reason }}</div>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; gap: 8px; margin-bottom: 14px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; }
.grow { flex: 1; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin-bottom: 12px; }
.kpi { padding: 11px 14px; }
.kpi span { display: block; font-size: 10.5px; color: var(--mut2); }
.kpi b { font-family: var(--mono); font-size: 22px; font-weight: 600; }

.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 12px; }
.ct { font-size: 12px; font-weight: 600; margin-bottom: 10px; }
.bar-row { display: flex; align-items: center; gap: 8px; margin-bottom: 7px; }
.bl { width: 96px; font-size: 11.5px; color: var(--mut); flex: 0 0 auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.bar { flex: 1; height: 8px; border-radius: 5px; background: rgba(148,197,255,.08); overflow: hidden; }
.bar i { display: block; height: 100%; background: linear-gradient(90deg,#22d3ee,#3b82f6); }
.bn { width: 36px; text-align: right; font-size: 11px; color: var(--mut); flex: 0 0 auto; }

.rh { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
.rh b { font-size: 12.5px; }
.more { font-size: 11.5px; color: var(--cy); text-decoration: none; }
.more:hover { text-decoration: underline; }
.brow { display: flex; align-items: center; gap: 10px; padding: 8px 0; border-top: 1px dashed rgba(148,197,255,.1); cursor: pointer; }
.brow:hover .ip { color: var(--cy); }
.fprow { padding: 8px 0; border-top: 1px dashed rgba(148,197,255,.1); cursor: pointer; }
.fpline { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.fpreason { font-size: 11.5px; color: var(--mut); margin-top: 4px; }
.ip { font-size: 12.5px; font-weight: 600; }

/* 会话树 */
.stree { border-top: 1px dashed rgba(148,197,255,.1); padding: 3px 0; }
.chainline { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; margin: 0 0 6px 20px; }
.anode {
  font-size: 10.5px; padding: 2px 7px; border-radius: 6px;
  background: rgba(34,211,238,.07); border: 1px solid rgba(34,211,238,.22); color: #a5f3fc;
}
.anode em { font-style: normal; font-size: 9px; color: var(--mut2); margin-left: 4px; }
.arrow { color: var(--mut2); font-size: 10px; }
.mrow {
  display: flex; align-items: center; gap: 6px; padding: 5px 4px; border-radius: 7px;
  color: var(--mut); font-size: 12px;
}
.mrow:hover { background: rgba(148,197,255,.05); }
.caret {
  width: 16px; height: 16px; padding: 0; border: 0; background: transparent; color: var(--mut2);
  font-size: 10px; line-height: 1; cursor: pointer; flex: 0 0 auto;
}
.mname { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; cursor: pointer; }
.atk { font-style: normal; font-size: 9.5px; color: var(--mut2); margin-left: 3px; }
.sess { font-size: 10px; color: var(--mut2); margin-left: 4px; }
.dispatch {
  flex: 0 0 auto; font-size: 10px; padding: 2px 7px; border-radius: 5px; cursor: pointer;
  color: #a5f3fc; background: rgba(34,211,238,.1); border: 1px solid rgba(34,211,238,.25);
}
.dispatch:hover { background: rgba(34,211,238,.18); }
.subtree { margin: 1px 0 6px 18px; display: grid; gap: 1px; border-left: 1px solid var(--line); padding-left: 6px; }
.subitem {
  display: flex; align-items: center; gap: 7px; padding: 4px 6px; border-radius: 6px;
  color: var(--mut); font-size: 11.5px; text-decoration: none;
}
.subitem:hover { background: rgba(148,197,255,.06); color: var(--tx); }
.sdot { width: 6px; height: 6px; border-radius: 50%; background: var(--mut2); flex: 0 0 auto; }
.sdot.done { background: var(--gr); }
.sdot.running { background: var(--am); }
.sdot.error { background: var(--rd); }
.subst { margin-left: auto; font-style: normal; font-size: 9.5px; color: var(--mut2); }
</style>





