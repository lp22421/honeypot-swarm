<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'

const props = defineProps<{ modelValue: string; placeholder?: string }>()
const emit = defineEmits<{ (e: 'update:modelValue', v: string): void }>()

const root = ref<HTMLElement | null>(null)
const open = ref(false)
const month = ref(new Date())
const WEEK = ['日', '一', '二', '三', '四', '五', '六']

function fmt(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

const title = computed(() => `${month.value.getFullYear()} 年 ${month.value.getMonth() + 1} 月`)

const days = computed(() => {
  const y = month.value.getFullYear()
  const m = month.value.getMonth()
  const first = new Date(y, m, 1)
  const offset = first.getDay()
  const out: { key: string; day: number; date: string; inMonth: boolean }[] = []
  for (let i = 0; i < 42; i++) {
    const d = new Date(y, m, 1 - offset + i)
    out.push({ key: fmt(d), day: d.getDate(), date: fmt(d), inMonth: d.getMonth() === m })
  }
  return out
})

function toggle() {
  if (!open.value) {
    const base = props.modelValue ? new Date(`${props.modelValue}T00:00:00`) : new Date()
    month.value = new Date(base.getFullYear(), base.getMonth(), 1)
  }
  open.value = !open.value
}

function shift(n: number) {
  month.value = new Date(month.value.getFullYear(), month.value.getMonth() + n, 1)
}

function pick(date: string) {
  emit('update:modelValue', date)
  open.value = false
}

function today() {
  emit('update:modelValue', fmt(new Date()))
  open.value = false
}

function clear() {
  emit('update:modelValue', '')
  open.value = false
}

function onDocClick(e: MouseEvent) {
  if (root.value && !root.value.contains(e.target as Node)) open.value = false
}

onMounted(() => document.addEventListener('click', onDocClick))
onUnmounted(() => document.removeEventListener('click', onDocClick))
</script>

<template>
  <div ref="root" class="dp">
    <button type="button" class="dp-field" @click.stop="toggle">
      <span :class="{ ph: !modelValue }">{{ modelValue || placeholder || '选择日期' }}</span>
      <span class="dp-ic">▾</span>
    </button>

    <div v-if="open" class="dp-pop" @click.stop>
      <div class="dp-head">
        <button type="button" title="上个月" @click="shift(-1)">‹</button>
        <b>{{ title }}</b>
        <button type="button" title="下个月" @click="shift(1)">›</button>
      </div>
      <div class="dp-grid">
        <div v-for="w in WEEK" :key="w" class="dp-w">{{ w }}</div>
        <button
          v-for="d in days" :key="d.key" type="button"
          :class="['dp-day', { on: d.date === modelValue, out: !d.inMonth }]"
          :disabled="!d.inMonth"
          @click="pick(d.date)"
        >{{ d.day }}</button>
      </div>
      <div class="dp-foot">
        <button type="button" @click="today">今天</button>
        <button type="button" @click="clear">清除</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.dp { position: relative; flex: 1.1; min-width: 0; }
.dp-field {
  display: flex; align-items: center; justify-content: space-between; width: 100%; height: 34px;
  padding: 0 10px; background: #0a1420; border: 1px solid var(--line2); border-radius: 8px;
  color: var(--tx); font-size: 12px; cursor: pointer; text-align: left;
}
.dp-field:hover { border-color: rgba(34,211,238,.5); }
.dp-field .ph { color: var(--mut2); }
.dp-ic { color: var(--mut2); font-size: 11px; margin-left: 6px; }
.dp-pop {
  position: absolute; left: 0; top: 38px; z-index: 60; width: 252px; padding: 10px;
  background: #0b1522; border: 1px solid var(--line2); border-radius: 12px;
  box-shadow: 0 14px 34px rgba(0,0,0,.55);
}
.dp-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; }
.dp-head b { font-size: 12px; }
.dp-head button {
  width: 26px; height: 26px; border-radius: 7px; border: 1px solid var(--line);
  background: transparent; color: var(--mut); font-size: 15px; line-height: 1; cursor: pointer;
}
.dp-head button:hover { color: var(--tx); background: rgba(148,197,255,.06); }
.dp-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 3px; }
.dp-w { font-size: 10px; color: var(--mut2); text-align: center; padding: 3px 0; }
.dp-day {
  height: 28px; border-radius: 7px; border: 1px solid transparent; background: transparent;
  color: var(--tx); font-size: 11.5px; cursor: pointer;
}
.dp-day:hover { background: rgba(34,211,238,.1); border-color: rgba(34,211,238,.3); }
.dp-day.on { background: rgba(34,211,238,.22); border-color: rgba(34,211,238,.55); color: #c8f4fb; font-weight: 600; }
.dp-day.out { color: var(--mut2); opacity: .25; cursor: default; }
.dp-foot { display: flex; justify-content: space-between; margin-top: 8px; }
.dp-foot button {
  border: 0; background: transparent; color: var(--cy); font-size: 11px; cursor: pointer; padding: 2px 4px;
}
.dp-foot button:hover { text-decoration: underline; }
</style>
