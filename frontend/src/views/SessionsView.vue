<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import type { Session, SessionStats } from '../api/types'

const router = useRouter()
const sessions = ref<Session[]>([])
const stats = ref<Record<number, SessionStats>>({})
const loading = ref(true)
const error = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    sessions.value = await api.sessions()
    // 逐个取统计（会话少，先串行；后续可加批量接口）
    const map: Record<number, SessionStats> = {}
    await Promise.all(
      sessions.value.map(async (s) => {
        try { map[s.id] = await api.stats(s.id) } catch { /* 忽略单个失败 */ }
      }),
    )
    stats.value = map
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

onMounted(load)

function fmt(ts: string): string {
  return ts.replace('T', ' ').slice(0, 19)
}
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>诱捕会话</h2>
        <p class="dim">点击会话进入事件日志与 Agent 分析</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error" class="err">加载失败：{{ error }}</div>
    <div v-else-if="sessions.length === 0" class="card empty">还没有会话</div>

    <div v-else class="grid">
      <div
        v-for="s in sessions" :key="s.id"
        class="card sess" @click="router.push(`/sessions/${s.id}`)"
      >
        <div class="row1">
          <b>{{ s.name }}</b>
          <span :class="['pill', s.status === 'running' ? 'p-grn' : 'p-gry']">{{ s.status }}</span>
        </div>
        <div class="meta mono dim2">#{{ s.id }} · {{ s.sensor }} · {{ fmt(s.created_at) }}</div>

        <div class="nums">
          <div><span>事件</span><b>{{ stats[s.id]?.events ?? '—' }}</b></div>
          <div><span>命令</span><b>{{ stats[s.id]?.commands ?? '—' }}</b></div>
          <div><span>登录</span><b>{{ stats[s.id]?.logins ?? '—' }}</b></div>
          <div>
            <span>最高风险</span>
            <b :style="{ color: (stats[s.id]?.max_severity ?? 0) >= 80 ? 'var(--rd)' : 'var(--tx)' }">
              {{ stats[s.id]?.max_severity ?? '—' }}
            </b>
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
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr)); gap: 12px; }
.sess { cursor: pointer; transition: .15s; }
.sess:hover { border-color: rgba(34,211,238,.35); background: #121e2e; }
.row1 { display: flex; align-items: center; gap: 10px; }
.row1 b { font-size: 13.5px; font-weight: 620; }
.meta { font-size: 10.5px; margin-top: 4px; }
.nums { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-top: 12px; }
.nums div { background: rgba(255,255,255,.03); border: 1px solid var(--line); border-radius: 8px; padding: 6px 8px; }
.nums span { display: block; font-size: 10px; color: var(--mut2); }
.nums b { font-family: var(--mono); font-size: 15px; font-weight: 600; }
</style>
