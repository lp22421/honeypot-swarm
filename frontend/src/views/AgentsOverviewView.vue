<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import type { AgentDef, AgentRun, Session } from '../api/types'

const router = useRouter()

const agentDefs = ref<AgentDef[]>([])
const COLOR: Record<string, string> = {
  observer: '#22d3ee', profiler: '#8b5cf6', designer: '#f59e0b',
}
function colorOf(key: string): string {
  return COLOR[key] ?? '#94a3b8'
}

interface Row {
  session: Session
  runs: Record<string, AgentRun>
  events: number
}

const rows = ref<Row[]>([])
const loading = ref(true)
const error = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [sessions, defs] = await Promise.all([api.sessions(), api.agentDefs()])
    agentDefs.value = defs.filter((a) => a.enabled)
    const out: Row[] = []
    for (const s of sessions) {
      const [analysis, stats] = await Promise.all([api.analysis(s.id), api.stats(s.id)])
      const runs: Record<string, AgentRun> = {}
      for (const r of analysis) runs[r.agent] = r
      out.push({ session: s, runs, events: stats.events })
    }
    rows.value = out
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function statusLabel(s: string): string {
  return ({ idle: '待命', running: '运行中', done: '完成', error: '失败' } as Record<string, string>)[s] ?? s
}
function statusClass(s: string): string {
  return s === 'done' ? 'p-grn' : s === 'running' ? 'p-org' : s === 'error' ? 'p-red' : 'p-gry'
}

onMounted(load)
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>Agent 协作</h2>
        <p class="dim">各 Agent 在每个会话中的运行状态</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error" class="err">加载失败：{{ error }}</div>
    <div v-else-if="rows.length === 0" class="card empty">还没有会话</div>

    <div v-else class="list">
      <div
        v-for="row in rows" :key="row.session.id" class="card sess"
        @click="router.push(`/sessions/${row.session.id}?tab=agents`)"
      >
        <div class="top">
          <b>{{ row.session.name }}</b>
          <span class="pill p-gry">{{ row.events }} 事件</span>
          <div class="grow"></div>
          <span class="dim2" style="font-size:11px">点击查看完整分析 →</span>
        </div>

        <div class="agents">
          <div v-for="a in agentDefs" :key="a.key" class="agent">
            <span class="dot" :style="{ background: colorOf(a.key) }"></span>
            <b>{{ a.name }}</b>
            <span :class="['pill', statusClass(row.runs[a.key]?.status ?? 'idle')]">
              {{ statusLabel(row.runs[a.key]?.status ?? 'idle') }}
            </span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; margin-bottom: 14px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; }
.grow { flex: 1; }

.list { display: grid; gap: 12px; }
.sess { cursor: pointer; transition: .15s; }
.sess:hover { border-color: rgba(34,211,238,.35); background: #121e2e; }
.top { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.top b { font-size: 13.5px; }

.agents { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }
.agent {
  display: flex; align-items: center; gap: 7px; padding: 8px 10px;
  background: rgba(255,255,255,.03); border: 1px solid var(--line); border-radius: 8px;
}
.dot { width: 7px; height: 7px; border-radius: 50%; flex: 0 0 auto; }
.agent b { font-size: 12px; }
.agent .pill { margin-left: auto; }
</style>

