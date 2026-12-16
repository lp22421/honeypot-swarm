<script setup lang="ts">
import { computed } from 'vue'
import type { AttackGraphResult, GraphNode } from '../api/types'

const props = defineProps<{ graph: AttackGraphResult }>()

const RISK: Record<string, string> = {
  high: 'p-red', medium: 'p-org', low: 'p-blu', review: 'p-gry',
}

const svg = computed(() => props.graph.svg || '')
const fileName = computed(() => {
  const title = (props.graph.title || '攻击链意图图').replace(/[\\/:*?"<>|]/g, '_')
  return title
})

const ordered = computed<GraphNode[]>(() => {
  const nodes = props.graph.nodes || []
  const edges = props.graph.edges || []
  if (edges.length === 0) return nodes
  const byId = new Map(nodes.map((n) => [n.id, n]))
  const next = new Map(edges.map((e) => [e.source, e.target]))
  const incoming = new Set(edges.map((e) => e.target))
  const start = nodes.find((n) => !incoming.has(n.id))
  const out: GraphNode[] = []
  const seen = new Set<string>()
  let cur = start?.id
  while (cur && !seen.has(cur)) {
    const n = byId.get(cur)
    if (n) out.push(n)
    seen.add(cur)
    cur = next.get(cur)
  }
  for (const n of nodes) {
    if (!seen.has(n.id)) out.push(n)
  }
  return out
})

function sevClass(n: GraphNode): string {
  if (n.kind === 'source') return 'g-src'
  if (n.kind === 'intent') return 'g-intent'
  return n.severity >= 80 ? 'g-hi' : n.severity >= 45 ? 'g-mid' : 'g-lo'
}

function downloadSvg() {
  if (!svg.value) return
  const blob = new Blob([svg.value], { type: 'image/svg+xml;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${fileName.value}.svg`
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function downloadPng() {
  if (!svg.value) return
  const svgBlob = new Blob([svg.value], { type: 'image/svg+xml;charset=utf-8' })
  const url = URL.createObjectURL(svgBlob)
  const img = new Image()
  img.onload = () => {
    const scale = 2
    const canvas = document.createElement('canvas')
    canvas.width = img.naturalWidth * scale
    canvas.height = img.naturalHeight * scale
    const ctx = canvas.getContext('2d')
    if (ctx) {
      ctx.fillStyle = '#0a1522'
      ctx.fillRect(0, 0, canvas.width, canvas.height)
      ctx.scale(scale, scale)
      ctx.drawImage(img, 0, 0)
    }
    URL.revokeObjectURL(url)
    canvas.toBlob((blob) => {
      if (!blob) return
      const pngUrl = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = pngUrl
      a.download = `${fileName.value}.png`
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.setTimeout(() => URL.revokeObjectURL(pngUrl), 1000)
    }, 'image/png')
  }
  img.onerror = () => URL.revokeObjectURL(url)
  img.src = url
}
</script>

<template>
  <div :class="['gwrap', { 'with-svg': !!svg }]">
    <template v-if="svg">
      <div class="gtoolbar">
        <span class="flowhint">攻击链意图流程图 · 由意图绘图 Agent 生成</span>
        <div class="grow"></div>
        <button class="btn sm" @click="downloadSvg">下载 SVG</button>
        <button class="btn sm" @click="downloadPng">下载 PNG</button>
      </div>
      <div class="flow" v-html="svg"></div>
    </template>

    <template v-else>
      <div class="ghead">
        <b>{{ graph.title || '攻击链意图图' }}</b>
        <span v-if="graph.intent_label" class="pill p-pu">意图 {{ graph.intent_label }}</span>
        <span v-if="graph.risk_label" :class="['pill', RISK[graph.risk_level || 'low'] || 'p-gry']">
          风险 {{ graph.risk_label }}
        </span>
        <span v-if="graph.confidence != null" class="dim2" style="font-size: 11px">
          置信度 {{ graph.confidence }}
        </span>
      </div>

      <div class="gchain">
        <template v-for="(n, i) in ordered" :key="n.id">
          <div :class="['gnode', sevClass(n)]">
            <div class="gk">{{ n.kind === 'source' ? '攻击来源' : n.kind === 'intent' ? '最终意图' : '阶段' }}</div>
            <div class="gl">{{ n.label }}</div>
            <div v-if="n.intent" class="gi">{{ n.intent }}</div>
            <div v-if="n.kind === 'source'" class="gm mono">{{ n.summary }}</div>
            <div v-else-if="n.summary" class="gm">{{ n.summary }}</div>
            <div v-if="n.commands && n.commands.length" class="gc mono">{{ n.commands[0] }}</div>
          </div>
          <div v-if="i < ordered.length - 1" class="garrow">→</div>
        </template>
      </div>

      <p v-if="graph.narrative" class="gnarr">{{ graph.narrative }}</p>
    </template>
  </div>
</template>

<style scoped>
.gwrap {
  border: 1px solid var(--line2); border-radius: 12px; padding: 12px 14px;
  background: linear-gradient(135deg, rgba(34,211,238,.04), rgba(139,92,246,.04));
}
.gwrap.with-svg { border: 0; border-radius: 0; padding: 0; background: transparent; }
.gtoolbar { display: flex; align-items: center; gap: 8px; padding: 2px 2px 8px; }
.grow { flex: 1; }
.flowhint { font-size: 10.5px; color: var(--mut2); }
.btn.sm { height: 27px; padding: 0 9px; font-size: 11px; }
.flow { overflow-x: auto; border-radius: 12px; }
.flow :deep(svg) { display: block; max-width: none; }

.ghead { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
.ghead b { font-size: 13px; }
.gchain { display: flex; align-items: stretch; overflow-x: auto; padding-bottom: 6px; }
.gnode {
  flex: 0 0 auto; width: 150px; min-height: 108px; border-radius: 11px; padding: 9px 10px;
  border: 1px solid var(--line2); background: #0b1522; display: flex; flex-direction: column;
}
.gnode.g-src { border-color: rgba(148,163,184,.35); }
.gnode.g-intent { border-color: rgba(139,92,246,.65); background: rgba(139,92,246,.08); }
.gnode.g-hi { border-color: rgba(239,68,68,.55); background: rgba(239,68,68,.06); }
.gnode.g-mid { border-color: rgba(245,158,11,.5); background: rgba(245,158,11,.05); }
.gnode.g-lo { border-color: rgba(34,211,238,.35); background: rgba(34,211,238,.04); }
.gk { font-size: 9px; letter-spacing: .4px; color: var(--mut2); }
.gl { font-size: 12px; font-weight: 650; margin: 3px 0; line-height: 1.35; word-break: break-word; }
.gi { font-size: 10.5px; color: var(--cy); line-height: 1.45; }
.gm { font-size: 10px; color: var(--mut2); margin-top: 4px; line-height: 1.5; word-break: break-word; }
.gc {
  margin-top: auto; padding-top: 5px; font-size: 9.5px; color: var(--mut);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.garrow { align-self: center; color: var(--mut2); padding: 0 7px; font-size: 14px; flex: 0 0 auto; }
.gnarr { margin: 8px 0 0; font-size: 11.5px; color: var(--mut); line-height: 1.7; }
</style>
