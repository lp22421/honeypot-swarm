<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import AttackChainGraph from '../components/AttackChainGraph.vue'
import type { AnalysisSummaryRecord, Attacker } from '../api/types'

const router = useRouter()
const rows = ref<Attacker[]>([])
const records = ref<AnalysisSummaryRecord[]>([])
const loading = ref(true)
const error = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [all, sum] = await Promise.all([api.allAttackers(), api.analysisSummary(20)])
    rows.value = all.filter((a) => a.is_attack)
    records.value = sum.records
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

const groups = computed(() => {
  const map = new Map<number, { session_id: number; session_name: string; attackers: Attacker[] }>()
  for (const a of rows.value) {
    if (!map.has(a.session_id)) {
      map.set(a.session_id, {
        session_id: a.session_id,
        session_name: a.session_name || `会话 ${a.session_id}`,
        attackers: [],
      })
    }
    map.get(a.session_id)!.attackers.push(a)
  }
  return [...map.values()]
})

function riskClass(r: string): string {
  return r === 'high' ? 'p-red' : r === 'medium' ? 'p-org' : r === 'low' ? 'p-blu' : 'p-gry'
}
function statusClass(s: string): string {
  return s === 'done' ? 'p-grn' : s === 'running' ? 'p-org' : s === 'error' ? 'p-red' : 'p-gry'
}
function statusLabel(s: string): string {
  return ({ queued: '排队中', running: '运行中', done: '完成', error: '失败' } as Record<string, string>)[s] ?? s
}
function verdictLabel(s: string): string {
  return ({ pass: '通过', warn: '警告', reject: '驳回' } as Record<string, string>)[s] ?? s
}
function timeOf(iso: string | null): string {
  return iso ? iso.replace('T', ' ').slice(0, 19) : '—'
}

function openMain(r: AnalysisSummaryRecord) {
  const hasGraph = !!r.graph && Array.isArray(r.graph.nodes) && r.graph.nodes.length > 0
  const agent = hasGraph ? 'designer'
    : r.agents.some((a) => a.agent === 'profiler') ? 'profiler' : ''
  const query = `conv=${r.main_session_id}&task=${r.task_id}` + (agent ? `&agent=${agent}` : '')
  router.push(`/import?${query}`)
}

function analysisFor(a: Attacker): AnalysisSummaryRecord | undefined {
  return records.value.find((r) => {
    const sessOk = (r.session_id != null && r.session_id === a.session_id)
      || r.session_ids.includes(a.session_id)
    return sessOk && r.src_ips.includes(a.src_ip)
  })
}

onMounted(load)
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>异常日志分析</h2>
        <p class="dim">汇总全流量 Agent 分析结果与每次攻击的行为链；点击可进入主会话或攻击者详情</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error" class="err">加载失败：{{ error }}</div>

    <template v-else>
      <!-- 全流量 Agent 分析汇总 -->
      <section class="sec">
        <div class="sechead">
          <b>全流量 Agent 分析汇总</b>
          <span class="dim2" style="font-size: 11px">{{ records.length }} 次分析</span>
          <div class="grow"></div>
          <span class="dim2" style="font-size: 11px">来自主会话里选择全流量下发给各 Agent 的结果</span>
        </div>

        <div v-if="records.length === 0" class="card empty">
          暂无全流量分析结果：在「主会话」导入流量并用各 Agent 分析后，结果会汇总到这里
        </div>

        <div v-for="r in records" :key="r.task_id" class="card ana">
          <div class="ahead">
            <span class="alabel">{{ r.label || `任务 #${r.task_id}` }}</span>
            <span :class="['pill', statusClass(r.status)]">{{ statusLabel(r.status) }}</span>
            <span v-if="r.legacy" class="pill p-org">旧版五 Agent 结果</span>
            <span v-if="r.history_count > 1" class="pill p-gry" title="同一会话、同一范围的历史分析次数，仅展示最新一次">
              同范围历史 {{ r.history_count }} 次
            </span>
            <span v-if="r.summary.risk_label" :class="['pill', riskClass(r.summary.risk_level || 'low')]">
              风险 {{ r.summary.risk_label }}
            </span>
            <div class="grow"></div>
            <span class="dim2" style="font-size: 11px">{{ timeOf(r.finished_at || r.created_at) }}</span>
            <button class="btn sm" @click="openMain(r)">打开主会话</button>
          </div>

          <div class="ameta dim2" style="font-size: 11px">
            会话：{{ r.main_session_title || `#${r.main_session_id}` }} · 流量 {{ r.events }} 条 ·
            {{ r.agents.length }} 个 Agent
            <span v-if="r.command"> · 命令：{{ r.command }}</span>
          </div>
          <div v-if="r.legacy" class="lgnote">
            这是三 Agent 合并前的旧版分析结果；重新用「信息搜集 / 分析总结攻击链 / 最终攻击链式意图绘图」下发一次，可获得攻击链摘要与意图图。
          </div>

          <div v-if="r.summary.chain_summary" class="achain">{{ r.summary.chain_summary }}</div>

          <div v-if="r.summary.attack_method" class="amethod">
            <div class="am-h">
              <span class="pill p-red">攻击手段</span>
              <b>{{ r.summary.attack_method }}</b>
            </div>
            <div v-if="r.summary.attack_method_principle" class="am-p">
              <b>原理：</b>{{ r.summary.attack_method_principle }}
            </div>
          </div>

          <div v-if="r.summary.intent_label || r.summary.verdict" class="apills dim2" style="font-size: 11px">
            <span v-if="r.summary.intent_label">意图：{{ r.summary.intent_label }}</span>
            <span v-if="r.summary.iocs_count"> · IOC {{ r.summary.iocs_count }}</span>
            <span v-if="r.summary.actions_count"> · 处置建议 {{ r.summary.actions_count }}</span>
            <span v-if="r.summary.verdict"> · 复核 {{ verdictLabel(r.summary.verdict) }}</span>
            <span v-if="r.summary.issues_count"> · 问题 {{ r.summary.issues_count }}</span>
            <span v-if="r.summary.skills_applied?.length"> · 严格执行 Skill：{{ r.summary.skills_applied.join('、') }}</span>
          </div>

          <div class="agrid">
            <div v-for="ag in r.agents" :key="ag.agent" class="agcard">
              <div class="aghead">
                <b>{{ ag.name }}</b>
                <div class="grow"></div>
                <span :class="['pill', statusClass(ag.status)]">{{ statusLabel(ag.status) }}</span>
              </div>
              <div class="agtext" :title="ag.narrative">{{ ag.narrative || ag.summary || '（无输出）' }}</div>
            </div>
          </div>

          <details v-if="r.graph && r.graph.nodes && r.graph.nodes.length" class="agraph">
            <summary>查看攻击链意图图（{{ r.graph.nodes.length }} 个节点）</summary>
            <AttackChainGraph :graph="r.graph" style="margin-top: 8px" />
          </details>
        </div>
      </section>

      <!-- 原有攻击行为汇总 -->
      <section class="sec">
        <div class="sechead">
          <b>异常攻击行为</b>
          <span class="dim2" style="font-size: 11px">{{ rows.length }} 次攻击</span>
          <div class="grow"></div>
          <span class="dim2" style="font-size: 11px">点击进入该攻击者的命令流 + 子 Agent 分析</span>
        </div>

        <div v-if="rows.length === 0" class="card empty">暂无异常行为</div>

        <div v-else class="list">
          <div v-for="g in groups" :key="g.session_id" class="group">
            <div class="gtitle">
              <b>{{ g.session_name }}</b>
              <span class="dim2" style="font-size: 11px">{{ g.attackers.length }} 次攻击</span>
              <div class="grow"></div>
              <span class="dim2" style="font-size: 11px">#{{ g.session_id }}</span>
            </div>

            <div
              v-for="a in g.attackers" :key="a.src_ip" class="card row"
              @click="router.push(`/sessions/${a.session_id}/attackers/${encodeURIComponent(a.src_ip)}`)"
            >
              <div class="l1">
                <span class="mono ip">{{ a.src_ip }}</span>
                <span :class="['pill', riskClass(a.risk)]">{{ a.attack_label }}</span>
                <span v-if="analysisFor(a)" class="pill p-pu">已用 Agent 分析</span>
                <div class="grow"></div>
                <span class="dim2" style="font-size: 11px">{{ timeOf(a.first_seen) }}</span>
              </div>
              <div class="l2">
                <template v-for="(n, i) in a.chain" :key="n.stage">
                  <span class="anode">{{ n.label }}<em class="mono">{{ n.count }}</em></span>
                  <span v-if="i < a.chain.length - 1" class="arrow">→</span>
                </template>
                <span v-if="a.chain.length === 0" class="dim2" style="font-size: 11px">未识别到阶段</span>
              </div>
              <div v-if="analysisFor(a)" class="aan" @click.stop="openMain(analysisFor(a)!)">
                <template v-if="analysisFor(a)!.summary.intent_label">
                  Agent 分析：{{ analysisFor(a)!.summary.intent_label }}
                </template>
                <template v-else>Agent 分析结果已汇总</template>
                <template v-if="analysisFor(a)!.summary.risk_label">
                  · 风险 {{ analysisFor(a)!.summary.risk_label }}
                </template>
                <template v-if="analysisFor(a)!.summary.chain_summary">
                  · {{ analysisFor(a)!.summary.chain_summary }}
                </template>
                <span class="go">查看 →</span>
              </div>
              <div class="l3 dim2" style="font-size: 11px">
                事件 {{ a.events }} · 命令 {{ a.commands }} · 登录 {{ a.logins }}
                <template v-if="a.family === 'fastjson'">· Fastjson 攻击链 {{ a.steps.length }} 步</template>
              </div>
            </div>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; margin-bottom: 14px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; }
.grow { flex: 1; }

.sec { margin-bottom: 22px; }
.sechead { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 0 2px 8px; }
.sechead b { font-size: 13.5px; }
.btn.sm { height: 27px; padding: 0 9px; font-size: 11px; }

/* 全流量分析汇总卡片 */
.ana { padding: 12px 14px; margin-bottom: 10px; }
.ahead { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.alabel { font-size: 12.5px; font-weight: 650; color: var(--tx); }
.ameta { margin-top: 6px; line-height: 1.6; }
.lgnote {
  margin-top: 6px; font-size: 10.5px; line-height: 1.6; color: #fcd34d;
  padding: 5px 8px; border-radius: 7px; background: rgba(245,158,11,.06);
  border: 1px dashed rgba(245,158,11,.28);
}
.achain { margin-top: 8px; font-size: 12px; color: var(--cy); font-weight: 600; line-height: 1.6; }
.amethod {
  margin-top: 8px; padding: 8px 10px; border-radius: 9px;
  border: 1px solid rgba(239,68,68,.3); background: rgba(239,68,68,.05);
}
.am-h { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.am-h b { font-size: 12px; color: #ffd7d7; }
.am-p { margin-top: 5px; font-size: 11px; line-height: 1.7; color: var(--mut); }
.am-p b { color: #fca5a5; font-weight: 600; }
.apills { margin-top: 6px; line-height: 1.6; }
.agrid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  gap: 8px; margin-top: 10px;
}
.agcard { border: 1px solid var(--line); border-radius: 10px; padding: 9px 10px; background: rgba(148,197,255,.02); }
.aghead { display: flex; align-items: center; gap: 8px; margin-bottom: 5px; }
.aghead b { font-size: 11.5px; color: var(--tx); }
.agtext {
  font-size: 11px; line-height: 1.65; color: var(--mut);
  display: -webkit-box; -webkit-line-clamp: 4; -webkit-box-orient: vertical; overflow: hidden;
  white-space: pre-wrap; word-break: break-word;
}
.agraph { margin-top: 9px; }
.agraph summary { cursor: pointer; font-size: 11.5px; color: var(--cy); }
.aan {
  margin-top: 8px; font-size: 11.5px; color: #a5f3fc; line-height: 1.6; cursor: pointer;
  padding: 6px 9px; border-radius: 8px; background: rgba(34,211,238,.05); border: 1px dashed rgba(34,211,238,.22);
}
.aan:hover { background: rgba(34,211,238,.1); }
.aan .go { color: var(--cy); white-space: nowrap; margin-left: 4px; }

/* 原有攻击行为 */
.list { display: grid; gap: 20px; }
.group { display: grid; gap: 8px; }
.gtitle { display: flex; align-items: center; gap: 10px; padding: 0 2px; }
.gtitle b { font-size: 13.5px; }
.row { cursor: pointer; transition: .15s; }
.row:hover { border-color: rgba(34,211,238,.35); background: #121e2e; }
.l1 { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.ip { font-size: 13px; font-weight: 600; }
.l2 { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 9px; }
.anode {
  font-size: 11.5px; padding: 3px 9px; border-radius: 7px;
  background: rgba(34,211,238,.07); border: 1px solid rgba(34,211,238,.22); color: #a5f3fc;
}
.anode em { font-style: normal; font-size: 10px; color: var(--mut2); margin-left: 5px; }
.arrow { color: var(--mut2); font-size: 11px; }
.l3 { margin-top: 8px; }
</style>
