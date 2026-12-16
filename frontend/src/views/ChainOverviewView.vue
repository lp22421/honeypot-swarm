<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import type { Attacker, Session } from '../api/types'

const router = useRouter()

interface Row {
  session: Session
  attackers: Attacker[]
}

const rows = ref<Row[]>([])
const loading = ref(true)
const error = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    const sessions = await api.sessions()
    const out: Row[] = []
    for (const s of sessions) {
      out.push({ session: s, attackers: await api.attackers(s.id) })
    }
    rows.value = out
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function riskClass(risk: string): string {
  return risk === 'high' ? 'p-red' : risk === 'medium' ? 'p-org' : risk === 'low' ? 'p-blu' : 'p-gry'
}

onMounted(load)
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>攻击链</h2>
        <p class="dim">一次攻击 = 一个来源 IP；点击查看该攻击者的完整分析</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error" class="err">加载失败：{{ error }}</div>
    <div v-else-if="rows.length === 0" class="card empty">还没有会话</div>

    <div v-else class="list">
      <div v-for="row in rows" :key="row.session.id" class="sec">
        <div class="sectitle">
          <b>{{ row.session.name }}</b>
          <span class="dim2 mono">#{{ row.session.id }} · {{ row.session.sensor }}</span>
          <span class="dim2" style="font-size:11px">{{ row.attackers.length }} 个攻击者</span>
        </div>

        <div
          v-for="a in row.attackers" :key="a.src_ip" class="card abox"
          @click="router.push(`/sessions/${row.session.id}?tab=attackers`)"
        >
          <div class="ahead">
            <b class="mono">{{ a.src_ip }}</b>
            <span :class="['pill', riskClass(a.risk)]">{{ a.attack_label }}</span>
            <span class="dim2" style="font-size:11px">
              事件 {{ a.events }} · 命令 {{ a.commands }} · 登录 {{ a.logins }}
            </span>
            <div class="grow"></div>
            <span class="dim2" style="font-size:11px">查看分析 →</span>
          </div>
          <div class="chain">
            <template v-for="(n, i) in a.chain" :key="n.stage">
              <span class="anode">{{ n.label }}<em class="mono">{{ n.count }}</em></span>
              <span v-if="i < a.chain.length - 1" class="arrow">→</span>
            </template>
            <span v-if="a.chain.length === 0" class="dim2" style="font-size:11px">未识别到阶段</span>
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

.list { display: grid; gap: 18px; }
.sectitle { display: flex; align-items: center; gap: 10px; margin-bottom: 9px; }
.sectitle b { font-size: 13.5px; }

.abox { cursor: pointer; transition: .15s; margin-bottom: 8px; }
.abox:hover { border-color: rgba(34,211,238,.35); background: #121e2e; }
.ahead { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.chain { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 10px; }
.anode {
  font-size: 11.5px; padding: 3px 9px; border-radius: 7px;
  background: rgba(34,211,238,.07); border: 1px solid rgba(34,211,238,.22); color: #a5f3fc;
}
.anode em { font-style: normal; font-size: 10px; color: var(--mut2); margin-left: 5px; }
.arrow { color: var(--mut2); font-size: 11px; }
</style>
