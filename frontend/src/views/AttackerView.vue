<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api/client'
import { canAnalyze } from '../auth'
import AttackChainGraph from '../components/AttackChainGraph.vue'
import type { AgentDef, AgentRun, AttackGraphResult, Attacker, EventItem } from '../api/types'

const props = defineProps<{ id: string; ip: string }>()
const route = useRoute()
const router = useRouter()
const sessionId = computed(() => Number(props.id))

const STAGE_LABEL: Record<string, string> = {
  recon: '侦察', brute_force: '暴力破解', initial_access: '初始访问', discovery: '环境发现',
  credential_access: '凭据访问', lateral: '横向移动', collection: '数据收集',
  execution: '命令执行', evasion: '痕迹清理', session: '会话', unknown: '未识别',
}

const attacker = ref<Attacker | null>(null)
const events = ref<EventItem[]>([])
const runs = ref<Record<string, AgentRun>>({})
const loading = ref(true)
const analyzing = ref(false)
const error = ref('')

// ---- 下发时选择要调用的 Agent ----
const agentsDef = ref<AgentDef[]>([])
const displayAgents = computed(() => agentsDef.value.filter((a) => a.enabled))
const showDispatch = ref(false)
const selectedAgents = ref<string[]>([])

function openDispatch() {
  selectedAgents.value = agentsDef.value.filter((a) => a.enabled).map((a) => a.key)
  showDispatch.value = true
}
function toggleSelect(key: string) {
  selectedAgents.value = selectedAgents.value.includes(key)
    ? selectedAgents.value.filter((k) => k !== key)
    : [...selectedAgents.value, key]
}
function selectAll() {
  selectedAgents.value = agentsDef.value.filter((a) => a.enabled).map((a) => a.key)
}
function selectNone() {
  selectedAgents.value = []
}

function runOf(agent: string): AgentRun | undefined {
  return runs.value[agent]
}
function res(agent: string): Record<string, any> | null {
  return (runOf(agent)?.result as unknown as Record<string, any>) ?? null
}
function riskClass(r: string): string {
  return r === 'high' ? 'p-red' : r === 'medium' ? 'p-org' : r === 'low' ? 'p-blu' : 'p-gry'
}
function statusClass(s: string): string {
  return s === 'done' ? 'p-grn' : s === 'running' ? 'p-org' : s === 'error' ? 'p-red' : 'p-gry'
}
function statusLabel(s: string): string {
  return ({ idle: '待命', running: '运行中', done: '完成', error: '失败' } as Record<string, string>)[s] ?? s
}
function graphList(agent: string): AttackGraphResult[] {
  const r = res(agent)
  return r && Array.isArray(r.nodes) && r.nodes.length > 0 ? [r as unknown as AttackGraphResult] : []
}

function verdictClass(v: string): string {
  return v === 'pass' ? 'p-grn' : v === 'warn' ? 'p-org' : 'p-red'
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [list, ev, analysis] = await Promise.all([
      api.attackers(sessionId.value),
      api.events(sessionId.value, { limit: 1000 }),
      api.attackerAnalysis(sessionId.value, props.ip),
    ])
    attacker.value = list.find((a) => a.src_ip === props.ip) ?? null
    events.value = ev.filter((e) => e.src_ip === props.ip)
    const map: Record<string, AgentRun> = {}
    for (const r of analysis) map[r.agent] = r
    runs.value = map
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
    scrollToAgent()
  }
}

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

async function analyze() {
  if (selectedAgents.value.length === 0) {
    error.value = '至少选择一个 Agent'
    return
  }
  analyzing.value = true
  error.value = ''
  try {
    const r = await api.analyzeAttacker(sessionId.value, props.ip, selectedAgents.value)
    showDispatch.value = false
    const map: Record<string, AgentRun> = {}
    for (const run of r.runs) map[run.agent] = run
    runs.value = map
    const list = await api.attackers(sessionId.value)
    attacker.value = list.find((a) => a.src_ip === props.ip) ?? attacker.value
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    analyzing.value = false
  }
}

watch(() => route.query.agent, () => scrollToAgent())
watch(() => props.ip, load)
async function init() {
  try {
    agentsDef.value = await api.agentDefs()
  } catch {
    /* ignore */
  }
  await load()
  if (route.query.dispatch === '1') openDispatch()
}

onMounted(init)
</script>

<template>
  <div>
    <div class="hd">
      <button class="btn" @click="router.push(`/sessions/${sessionId}`)">← 返回会话</button>
      <div v-if="attacker" class="title">
        <h2 class="mono">{{ attacker.src_ip }}</h2>
        <p class="dim">
          <span :class="['pill', riskClass(attacker.risk)]">{{ attacker.attack_label }}</span>
          <span v-if="!attacker.is_attack" class="pill p-org" style="margin-left:6px">正常业务（未识别到攻击行为）</span>
          <span style="margin-left:8px">{{ attacker.session_name || `会话 ${sessionId}` }}</span>
          <span class="dim2"> · {{ attacker.events }} 事件 · {{ attacker.commands }} 命令</span>
        </p>
      </div>
      <div class="grow"></div>
      <button v-if="canAnalyze()" class="btn pri" :disabled="analyzing" @click="openDispatch">
        {{ analyzing ? '下发中…' : '下发子会话' }}
      </button>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error" class="err">{{ error }}</div>
    <div v-else-if="!attacker" class="card empty">找不到该攻击者</div>

    <template v-else>
      <!-- 攻击链 -->
      <div class="card">
        <div class="rh">
          <b>主会话 · 攻击链</b>
          <span class="dim2" style="font-size:11px">这次攻击下发的命令</span>
        </div>
        <div class="chain">
          <template v-for="(n, i) in attacker.chain" :key="n.stage">
            <span class="anode">{{ n.label }}<em class="mono">{{ n.count }}</em></span>
            <span v-if="i < attacker.chain.length - 1" class="arrow">→</span>
          </template>
          <span v-if="attacker.chain.length === 0" class="dim2">未识别到阶段</span>
        </div>

        <div v-if="attacker.family === 'fastjson' && attacker.steps.length" class="fsteps">
          <div class="fs-title">Fastjson 攻击链</div>
          <div class="fs-list">
            <div v-for="(s, i) in attacker.steps" :key="s.title" class="fstep">
              <span class="fnum">{{ i + 1 }}</span>
              <div class="fcontent">
                <b>{{ s.title }}</b>
                <em class="mono">{{ s.count }} 次</em>
                <div v-if="s.sample" class="fsample mono">{{ s.sample }}</div>
              </div>
            </div>
          </div>
        </div>

        <div v-if="attacker.recommendations.length" class="frecs">
          <div class="fs-title">下一步安全操作</div>
          <div v-for="(r, i) in attacker.recommendations" :key="i" class="frec">
            <span :class="['prio', 'p' + r.priority]">P{{ r.priority }}</span>
            <div>
              <b>{{ r.action }}</b>
              <div class="dim2" style="font-size:11px">{{ r.reason }}</div>
            </div>
          </div>
        </div>
      </div>

      <!-- 命令流 -->
      <div class="card" style="padding:0;overflow:hidden">
        <div class="chead">
          <b>命令流</b>
          <span class="dim2" style="font-size:11px">{{ events.length }} 条事件（只含本攻击者）</span>
        </div>
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th style="width:76px">时间</th>
                <th style="width:92px">阶段</th>
                <th style="width:100px">类型</th>
                <th>命令 / 载荷</th>
                <th style="width:56px">风险</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="e in events" :key="e.id">
                <td class="mono dim">{{ e.ts.slice(11, 19) }}</td>
                <td><span class="pill p-gry">{{ STAGE_LABEL[e.stage] ?? e.stage }}</span></td>
                <td class="mono dim2" style="font-size:10.5px">{{ e.event_type }}</td>
                <td class="mono cmd">{{ e.command || '—' }}</td>
                <td><span class="pill p-gry">{{ e.severity }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- 子会话 -->
      <div class="sub-head">
        <b>子会话（{{ displayAgents.length }} 个 Agent 分工）</b>
        <span class="dim2" style="font-size:11px">只针对这一次攻击</span>
      </div>

      <div v-for="a in displayAgents" :key="a.key" :id="`agent-${a.key}`" class="card subcard">
        <div class="rh">
          <b>{{ a.name }}</b>
          <span class="dim2" style="font-size:11px">{{ a.description }}</span>
          <div class="grow"></div>
          <span :class="['pill', statusClass(runOf(a.key)?.status ?? 'idle')]">
            {{ statusLabel(runOf(a.key)?.status ?? 'idle') }}
          </span>
        </div>

        <div v-if="!runOf(a.key)" class="dim2" style="font-size:12px">未分析，点击右上角「下发子会话」</div>

        <!-- 观测 -->
        <template v-else-if="a.key === 'observer' && res('observer')">
          <p class="narr">{{ res('observer')!.narrative }}</p>
          <div class="stage-path">
            <span v-for="s in (res('observer')!.stage_path as string[])" :key="s" class="step">{{ STAGE_LABEL[s] ?? s }}</span>
          </div>
          <div class="findings">
            <div v-for="f in (res('observer')!.findings as any[])" :key="f.title" class="finding">
              <div class="fh">
                <span class="pill p-gry">{{ STAGE_LABEL[f.stage] ?? f.stage }}</span>
                <b>{{ f.title }}</b>
                <div class="grow"></div>
                <span class="mono dim2">证据 {{ f.evidence.length }}</span>
              </div>
              <div class="fd mono">{{ f.detail }}</div>
            </div>
          </div>
        </template>

        <!-- 分析总结攻击链 -->
        <template v-else-if="a.key === 'profiler' && res('profiler')">
          <div class="kv-grid">
            <div><span>意图</span><b>{{ res('profiler')!.intent_label }}</b></div>
            <div><span>类型</span><b>{{ res('profiler')!.attacker_type_label }}</b></div>
            <div><span>技能</span><b>{{ res('profiler')!.skill_level }}</b></div>
            <div><span>置信度</span><b>{{ res('profiler')!.confidence }}</b></div>
          </div>
          <div v-if="res('profiler')!.attack_method" class="method-box">
            <div class="mb-h">
              <span class="pill p-red">攻击手段</span>
              <b>{{ res('profiler')!.attack_method }}</b>
            </div>
            <div v-if="res('profiler')!.attack_method_principle" class="mb-p">
              <b>原理：</b>{{ res('profiler')!.attack_method_principle }}
            </div>
            <div v-if="(res('profiler')!.attack_techniques as any[] | undefined)?.length" class="mb-techs">
              <span
                v-for="(t, idx) in (res('profiler')!.attack_techniques as any[])" :key="t.code || idx"
                class="tech" :title="t.principle"
              >{{ t.name }}</span>
            </div>
          </div>
          <div v-if="(res('profiler')!.skills_applied as string[] | undefined)?.length" class="skill-applied">
            <span class="pill p-pu">严格执行 Skill</span>
            <span v-for="n in (res('profiler')!.skills_applied as string[])" :key="n" class="skill-chip">{{ n }}</span>
          </div>
          <div
            v-if="(res('profiler')!.mcp_calls as any[] | undefined)?.length || (res('profiler')!.mcp_tools as string[] | undefined)?.length"
            class="mcp-box"
          >
            <div class="mcp-h">
              <span class="pill p-blu">MCP 工具</span>
              <span class="dim2" style="font-size: 11px">Agent 自主判断</span>
            </div>
            <div
              v-for="(c, idx) in ((res('profiler')!.mcp_calls as any[] | undefined) || [])"
              :key="idx" class="mcp-line"
            >
              <span :class="['pill', c.status === 'done' ? 'p-grn' : 'p-red']">
                {{ c.status === 'done' ? '已调用' : '失败' }}
              </span>
              <b class="mono">{{ c.server }} / {{ c.tool }}</b>
              <span v-if="c.reason" class="dim2" style="font-size: 10.5px">{{ c.reason }}</span>
            </div>
            <div v-if="!(res('profiler')!.mcp_calls as any[] | undefined)?.length" class="dim2" style="font-size: 11px">
              已检查可用工具，本次判断无需调用
            </div>
          </div>
          <p v-if="res('profiler')!.chain_summary" class="narr" style="margin-top:10px">
            <b>{{ res('profiler')!.chain_summary }}</b>
          </p>
          <p class="narr" style="margin-top:10px">{{ res('profiler')!.narrative }}</p>
          <div v-if="(res('profiler')!.predicted_next as string[]).length" class="pred">
            <span v-for="p in (res('profiler')!.predicted_next as string[])" :key="p" class="step">{{ p }}</span>
          </div>

          <div class="rh" style="margin-top:12px">
            <span v-if="res('profiler')!.risk_level" :class="['pill', riskClass(res('profiler')!.risk_level)]">
              风险 {{ res('profiler')!.risk_label }}
            </span>
            <span v-if="res('profiler')!.risk_level" class="dim2" style="font-size:11px">
              IOC {{ (res('profiler')!.iocs as any[] | undefined)?.length ?? 0 }} · TTP {{ (res('profiler')!.ttps as any[] | undefined)?.length ?? 0 }}
            </span>
          </div>

          <div v-if="(res('profiler')!.actions as any[] | undefined)?.length" class="block">
            <div class="bt">处置建议</div>
            <div class="acts">
              <div v-for="(act, idx) in (res('profiler')!.actions as any[])" :key="idx" class="act">
                <span :class="['prio', 'p' + act.priority]">P{{ act.priority }}</span>
                <div>
                  <b>{{ act.action }}</b>
                  <div class="dim2" style="font-size:11px">{{ act.reason }}</div>
                </div>
              </div>
            </div>
          </div>

          <div v-if="(res('profiler')!.iocs as any[] | undefined)?.length" class="block">
            <div class="bt">IOC</div>
            <div class="iocs">
              <span v-for="(ioc, idx) in (res('profiler')!.iocs as any[])" :key="idx" class="ioc mono">
                <em>{{ ioc.type }}</em>{{ ioc.value }}
              </span>
            </div>
          </div>

          <div v-if="(res('profiler')!.issues as any[] | undefined)?.length" class="issues">
            <div v-for="(i, idx) in (res('profiler')!.issues as any[])" :key="idx" :class="['issue', i.level]">
              <span class="lv">{{ i.level }}</span>
              <b class="code mono">{{ i.code }}</b>
              <span class="msg">{{ i.message }}</span>
            </div>
          </div>
        </template>

        <!-- 最终攻击链式意图绘图 -->
        <template v-else-if="a.key === 'designer' && res('designer')">
          <template v-for="g in graphList('designer')" :key="g.title">
            <AttackChainGraph :graph="g" style="margin-top: 4px" />
          </template>
          <p v-if="graphList('designer').length === 0" class="narr">
            {{ res('designer')!.narrative || res('designer')!.strategy || '（无输出）' }}
          </p>
        </template>
        <!-- 自定义 Agent / 其他 Agent：展示文本结论 -->
        <template v-else-if="res(a.key)">
          <p class="narr">{{ res(a.key)!.narrative || '（无输出）' }}</p>
        </template>
      </div>
    </template>

    <!-- 下发子会话：选择这次调用的 Agent -->
    <div v-if="showDispatch" class="mask" @click.self="showDispatch = false">
      <div class="dialog">
        <div class="dhead">
          <b>下发子会话</b>
          <span class="dim2" style="font-size:11px">选择这次要调用的 Agent</span>
          <div class="grow"></div>
          <button class="btn" @click="showDispatch = false">取消</button>
        </div>

        <div class="dsel">
          <button class="btn sm2" @click="selectAll">全选</button>
          <button class="btn sm2" @click="selectNone">全不选</button>
          <span class="dim2" style="font-size:11px">已选 {{ selectedAgents.length }} / {{ agentsDef.filter(a => a.enabled).length }}</span>
        </div>

        <div class="dlist">
          <label v-for="a in agentsDef" :key="a.key" :class="['ditem', { off: !a.enabled }]">
            <input
              type="checkbox" :disabled="!a.enabled"
              :checked="selectedAgents.includes(a.key)"
              @change="toggleSelect(a.key)"
            />
            <div>
              <b>{{ a.name }}</b>
              <span class="mono dim2" style="font-size:10px">{{ a.key }}</span>
              <span v-if="!a.enabled" class="dim2" style="font-size:10px">（已禁用）</span>
              <div class="dim2" style="font-size:11px">{{ a.description }}</div>
            </div>
          </label>
        </div>

        <div class="dfoot">
          <button class="btn pri" :disabled="analyzing" @click="analyze">
            {{ analyzing ? '下发中…' : `下发 ${selectedAgents.length} 个 Agent` }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: center; gap: 12px; margin-bottom: 14px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.title p { margin-top: 4px; font-size: 11.5px; }
.grow { flex: 1; }
.rh { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; flex-wrap: wrap; }
.rh b { font-size: 12.8px; }
.narr { font-size: 12.8px; line-height: 1.8; color: #d3e2f0; }
.chain { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.anode {
  font-size: 11.5px; padding: 3px 9px; border-radius: 7px;
  background: rgba(34,211,238,.07); border: 1px solid rgba(34,211,238,.22); color: #a5f3fc;
}
.anode em { font-style: normal; font-size: 10px; color: var(--mut2); margin-left: 5px; }
.arrow { color: var(--mut2); font-size: 11px; }

.fsteps, .frecs { margin-top: 12px; padding-top: 10px; border-top: 1px dashed rgba(148,197,255,.1); }
.fs-title { font-size: 11px; color: var(--mut2); margin-bottom: 8px; }
.fs-list { display: flex; flex-wrap: wrap; gap: 10px; }
.fstep { display: flex; gap: 7px; align-items: flex-start; min-width: 150px; }
.fnum {
  flex: 0 0 auto; width: 18px; height: 18px; border-radius: 50%; display: grid; place-items: center;
  font-size: 10px; font-family: var(--mono); color: #06121e; font-weight: 700;
  background: linear-gradient(140deg,#22d3ee,#3b82f6);
}
.fcontent b { font-size: 11.5px; display: block; }
.fcontent em { font-style: normal; font-size: 10px; color: var(--mut2); }
.fsample { font-size: 10px; color: var(--mut); max-width: 300px; margin-top: 2px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.frecs { display: grid; gap: 6px; }
.frec { display: flex; gap: 9px; align-items: flex-start; font-size: 12px; }

.chead { display: flex; align-items: center; gap: 10px; padding: 12px 14px; border-bottom: 1px solid var(--line); }
.scroll { max-height: 320px; overflow: auto; }
.cmd { max-width: 620px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

.sub-head { display: flex; align-items: center; gap: 10px; margin: 18px 0 10px; }
.subcard { margin-bottom: 12px; }
.agent-hit { border-color: rgba(34,211,238,.55); box-shadow: 0 0 0 1px rgba(34,211,238,.18) inset; transition: .3s; }

.stage-path { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.step {
  font-size: 11px; padding: 3px 9px; border-radius: 999px; color: #a5f3fc;
  background: rgba(34,211,238,.1); border: 1px solid rgba(34,211,238,.28);
}
.findings { margin-top: 10px; }
.finding { padding: 8px 0; border-top: 1px dashed rgba(148,197,255,.1); }
.fh { display: flex; align-items: center; gap: 8px; }
.fh b { font-size: 12.4px; }
.fd { font-size: 11.5px; color: #a9c3d8; margin-top: 4px; }

.kv-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
.kv-grid div { background: rgba(255,255,255,.03); border: 1px solid var(--line); border-radius: 8px; padding: 7px 10px; }
.kv-grid span { display: block; font-size: 10px; color: var(--mut2); }
.kv-grid b { font-size: 12.5px; }
.pred { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }

.issues { display: grid; gap: 6px; margin-top: 8px; }
.issue { display: flex; gap: 9px; align-items: baseline; font-size: 11.5px; padding: 6px 9px;
  border-radius: 8px; border: 1px solid; }
.issue .lv { font-size: 10px; text-transform: uppercase; }
.issue.info { background: rgba(148,197,255,.05); border-color: rgba(148,197,255,.18); }
.issue.warn { background: rgba(245,158,11,.07); border-color: rgba(245,158,11,.28); }
.issue.critical { background: rgba(239,68,68,.07); border-color: rgba(239,68,68,.3); }

.block { margin-top: 10px; }
.bt { font-size: 11px; color: var(--mut2); margin-bottom: 6px; }
.iocs { display: flex; flex-wrap: wrap; gap: 6px; }
.ioc { font-size: 11px; padding: 3px 8px; border-radius: 6px; color: #cfe0ec;
  background: rgba(148,197,255,.07); border: 1px solid rgba(148,197,255,.16); }
.ioc em { font-style: normal; font-size: 9.5px; color: var(--mut2); margin-right: 5px; text-transform: uppercase; }
.acts { display: grid; gap: 7px; }
.act { display: flex; gap: 9px; align-items: flex-start; font-size: 12px; }
.prio { flex: 0 0 auto; font-family: var(--mono); font-size: 10.5px; font-weight: 700;
  padding: 2px 7px; border-radius: 5px; }
.prio.p1 { background: rgba(239,68,68,.18); color: #ffb4b4; }
.prio.p2 { background: rgba(245,158,11,.18); color: #ffc78a; }
.prio.p3 { background: rgba(148,197,255,.14); color: #a9c3d8; }

.baits { display: grid; gap: 8px; margin-top: 8px; }
.bait { display: flex; gap: 9px; align-items: flex-start; }

.mask { position: fixed; inset: 0; background: rgba(3,7,12,.6); backdrop-filter: blur(2px); z-index: 50; display: grid; place-items: center; }
.dialog {
  width: 460px; max-width: 92vw; max-height: 80vh; overflow: auto; background: #0b1522;
  border: 1px solid var(--line2); border-radius: 14px; padding: 16px 18px;
}
.dhead { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
.dhead b { font-size: 14px; }
.dsel { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
.btn.sm2 { height: 26px; padding: 0 9px; font-size: 11px; }
.dlist { display: grid; gap: 8px; }
.ditem {
  display: flex; gap: 9px; align-items: flex-start; padding: 8px 10px;
  border: 1px solid var(--line); border-radius: 9px; cursor: pointer;
}
.ditem:hover { background: rgba(148,197,255,.04); }
.ditem.off { opacity: .5; cursor: not-allowed; }
.ditem input { margin-top: 2px; }
.ditem b { font-size: 12.5px; margin-right: 6px; }
.dfoot { margin-top: 14px; display: flex; justify-content: flex-end; }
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



