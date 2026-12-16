<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '../api/client'
import type { AgentSkill } from '../api/types'

const skills = ref<AgentSkill[]>([])
const loading = ref(true)
const error = ref('')
const message = ref('')
const importing = ref(false)
const fileInput = ref<HTMLInputElement | null>(null)
const newSkill = reactive({ name: '', description: '', content: '' })

async function load() {
  loading.value = true
  error.value = ''
  try {
    skills.value = await api.skills()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function addSkill() {
  error.value = ''
  message.value = ''
  if (!newSkill.name.trim()) {
    error.value = '请填写 Skill 名称'
    return
  }
  if (!newSkill.content.trim()) {
    error.value = '请填写 Skill 内容'
    return
  }
  try {
    await api.createSkill({
      name: newSkill.name.trim(),
      description: newSkill.description.trim(),
      content: newSkill.content.trim(),
    })
    Object.assign(newSkill, { name: '', description: '', content: '' })
    await load()
    message.value = 'Skill 已添加'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function toggleSkill(s: AgentSkill) {
  error.value = ''
  message.value = ''
  try {
    await api.patchSkill(s.id, { enabled: !s.enabled })
    await load()
    message.value = `Skill「${s.name}」已${s.enabled ? '禁用' : '启用'}`
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function removeSkill(s: AgentSkill) {
  if (!window.confirm(`删除 Skill「${s.name}」？`)) return
  error.value = ''
  message.value = ''
  try {
    await api.deleteSkill(s.id)
    await load()
    message.value = `已删除 ${s.name}`
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function onImportFile(e: Event) {
  const input = e.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  error.value = ''
  message.value = ''
  importing.value = true
  try {
    if (!/\.(md|markdown)$/i.test(file.name)) {
      throw new Error('仅支持导入 .md / .markdown 文件')
    }
    if (file.size > 300 * 1024) throw new Error('Markdown 文件超过 300KB 上限')
    const text = await file.text()
    const created = await api.importSkillMarkdown({ filename: file.name, content: text })
    await load()
    message.value = `已导入 Markdown：${created.name}`
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  } finally {
    importing.value = false
    input.value = ''
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>Skill</h2>
        <p class="dim">Agent 配置子功能：导入 Markdown 或手写 Skill；启用后的 Skill 会以强制系统规范注入 Agent 并严格执行</p>
      </div>
      <div class="grow"></div>
      <input ref="fileInput" type="file" accept=".md,.markdown,text/markdown" style="display: none" @change="onImportFile" />
      <button class="btn" :disabled="importing" @click="fileInput?.click()">
        {{ importing ? '导入中…' : '导入 Markdown' }}
      </button>
      <RouterLink class="btn" to="/settings/agents">返回 Agent 配置</RouterLink>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else class="card">
      <div v-if="error" class="errmsg" style="margin-bottom: 8px">{{ error }}</div>
      <div v-if="message" class="okmsg" style="margin-bottom: 8px">{{ message }}</div>
      <div class="hint" style="margin-bottom: 10px">
        Markdown 支持 frontmatter：<code>name</code> / <code>description</code>；不写则用文件名作为 Skill 名称。
        Skill 与 Agent 的关联请在「Agent 配置」新建 Agent 时勾选。
      </div>
      <div v-if="skills.length === 0" class="dim2" style="font-size: 11.5px">尚未添加 Skill</div>

      <div v-for="s in skills" :key="s.id" class="skill-card">
        <div class="ext-row" style="border-top: 0; margin-bottom: 6px">
          <span :class="['pill', s.enabled ? 'p-grn' : 'p-gry']">{{ s.enabled ? '已启用' : '已禁用' }}</span>
          <span class="pill p-org">强制执行</span>
          <b class="ext-name">{{ s.name }}</b>
          <div class="grow"></div>
          <button class="btn sm" @click="toggleSkill(s)">{{ s.enabled ? '禁用' : '启用' }}</button>
          <button class="btn sm dan" @click="removeSkill(s)">删除</button>
        </div>
        <div v-if="s.description" class="dim2" style="font-size: 11px; margin-bottom: 4px">{{ s.description }}</div>
        <div class="skill-content">{{ s.content }}</div>
      </div>

      <div class="addrow">
        <input v-model="newSkill.name" placeholder="Skill 名称（如：报告格式化）" />
        <input v-model="newSkill.description" placeholder="描述（可选）" style="flex: 1.2" />
      </div>
      <div class="addrow">
        <textarea
          v-model="newSkill.content" rows="2"
          placeholder="Skill 内容 / 提示词：例如“输出结论时使用表格，并列出每条结论对应的证据事件 id”"
        ></textarea>
      </div>
      <div class="addrow">
        <span class="hint" style="margin: 0; align-self: center">添加后，在「Agent 配置」新建 Agent 时勾选此 Skill。</span>
        <button class="btn pri" style="margin-left: auto" @click="addSkill">添加 Skill</button>
      </div>
      <div class="hint">已启用的 Skill 会作为「强制 Skill 规范」注入 LLM 系统提示词并要求 Agent 严格执行；单个 Skill 正文上限 12000 字符；意图绘图 Agent 的图结构由规则生成，Skill 会强制约束其图注文字。</div>
    </div>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; margin-bottom: 14px; gap: 8px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; }
.grow { flex: 1; }
input, select, textarea {
  width: 100%; padding: 0 10px; background: #0a1420;
  border: 1px solid var(--line2); border-radius: 8px; color: var(--tx); font-size: 12px; outline: none;
}
input, select { height: 34px; }
textarea { min-height: 58px; resize: vertical; padding: 8px 10px; font-family: inherit; }
input:focus, select:focus, textarea:focus { border-color: rgba(34,211,238,.5); }
.hint { font-size: 10.5px; color: var(--mut2); margin-top: 6px; }
code { font-family: var(--mono); background: rgba(148,197,255,.08); padding: 1px 5px; border-radius: 4px; font-size: 10.5px; }
.errmsg { font-size: 12px; color: var(--rd); }
.okmsg { font-size: 12px; color: var(--gr); }
.addrow { display: flex; gap: 8px; margin-top: 8px; flex-wrap: wrap; }
.addrow input { flex: 1; min-width: 140px; height: 32px; }
.addrow textarea { flex: 1; }
.ext-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding: 7px 0; border-top: 1px dashed rgba(148,197,255,.08); }
.ext-name { font-size: 12px; color: var(--tx); }
.skill-card { padding: 8px 0; border-top: 1px dashed rgba(148,197,255,.08); }
.skill-content { font-size: 11.5px; color: var(--mut); line-height: 1.65; white-space: pre-wrap; word-break: break-word; background: #0a1420; border: 1px solid var(--line); border-radius: 8px; padding: 7px 9px; max-height: 92px; overflow: auto; }
.chip-row { align-items: center; gap: 6px; }
.chip { display: inline-flex; align-items: center; gap: 5px; height: 28px; padding: 0 9px; border-radius: 999px; border: 1px solid var(--line); background: rgba(148,197,255,.03); color: var(--mut); font-size: 11px; cursor: pointer; }
.chip.on { color: #c8f4fb; background: rgba(34,211,238,.12); border-color: rgba(34,211,238,.45); }
.chip input[type="checkbox"] { width: auto; height: auto; padding: 0; margin: 0; accent-color: #22d3ee; }
.btn.sm { height: 26px; padding: 0 9px; font-size: 11px; }
.btn.dan { color: #ffb4b4; border-color: rgba(239,68,68,.35); }
</style>
