<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '../api/client'
import type { McpServer } from '../api/types'

const servers = ref<McpServer[]>([])
const loading = ref(true)
const error = ref('')
const message = ref('')
const newMcp = reactive({ name: '', transport: 'http', endpoint: '', description: '', optionsText: '' })

async function load() {
  loading.value = true
  error.value = ''
  try {
    servers.value = await api.mcpServers()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function parseOptions(text: string): Record<string, any> {
  if (!text.trim()) return {}
  const value = JSON.parse(text)
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('高级选项必须是 JSON 对象，如 {"headers":{"Authorization":"Bearer ..."}}')
  }
  return value as Record<string, any>
}

async function addMcp() {
  error.value = ''
  message.value = ''
  if (!newMcp.name.trim()) {
    error.value = '请填写 MCP 名称'
    return
  }
  if (!newMcp.endpoint.trim()) {
    error.value = '请填写端点 URL / 启动命令'
    return
  }
  let options: Record<string, any>
  try {
    options = parseOptions(newMcp.optionsText)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
    return
  }
  try {
    await api.createMcpServer({
      name: newMcp.name.trim(),
      transport: newMcp.transport,
      endpoint: newMcp.endpoint.trim(),
      description: newMcp.description.trim(),
      options,
    })
    Object.assign(newMcp, { name: '', endpoint: '', description: '', optionsText: '' })
    await load()
    message.value = 'MCP 已添加'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function toggleMcp(m: McpServer) {
  error.value = ''
  message.value = ''
  try {
    await api.patchMcpServer(m.id, { enabled: !m.enabled })
    await load()
    message.value = `MCP「${m.name}」已${m.enabled ? '禁用' : '启用'}`
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function removeMcp(m: McpServer) {
  if (!window.confirm(`删除 MCP「${m.name}」？`)) return
  error.value = ''
  message.value = ''
  try {
    await api.deleteMcpServer(m.id)
    await load()
    message.value = `已删除 ${m.name}`
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>MCP</h2>
        <p class="dim">Agent 配置子功能：管理外部 MCP 服务器（http / sse / stdio），支持增删与启停</p>
      </div>
      <div class="grow"></div>
      <RouterLink class="btn" to="/settings/agents">返回 Agent 配置</RouterLink>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else class="card">
      <div v-if="error" class="errmsg" style="margin-bottom: 8px">{{ error }}</div>
      <div v-if="message" class="okmsg" style="margin-bottom: 8px">{{ message }}</div>
      <div v-if="servers.length === 0" class="dim2" style="font-size: 11.5px">尚未添加 MCP 服务器</div>

      <div v-for="m in servers" :key="m.id" class="ext-row">
        <span :class="['pill', m.enabled ? 'p-grn' : 'p-gry']">{{ m.enabled ? '已启用' : '已禁用' }}</span>
        <b class="ext-name">{{ m.name }}</b>
        <span class="pill p-blu">{{ m.transport }}</span>
        <span class="mono dim2 ext-endpoint" :title="m.endpoint">{{ m.endpoint }}</span>
        <span class="dim2 ext-desc">{{ m.description }}</span>
        <button class="btn sm" @click="toggleMcp(m)">{{ m.enabled ? '禁用' : '启用' }}</button>
        <button class="btn sm dan" @click="removeMcp(m)">删除</button>
      </div>

      <div class="addrow">
        <input v-model="newMcp.name" placeholder="MCP 名称（如：文件系统 MCP）" />
        <select v-model="newMcp.transport" style="width: 100px">
          <option value="http">http</option>
          <option value="sse">sse</option>
          <option value="stdio">stdio</option>
        </select>
        <input
          v-model="newMcp.endpoint" style="flex: 1.6"
          :placeholder="newMcp.transport === 'stdio' ? '启动命令，如 npx -y @modelcontextprotocol/server-filesystem /data' : '端点 URL，如 https://mcp.example.com/mcp'"
        />
        <button class="btn pri" @click="addMcp">添加 MCP</button>
      </div>
      <div class="addrow">
        <input v-model="newMcp.description" placeholder="描述（可选）" style="flex: 1" />
        <input v-model="newMcp.optionsText" placeholder='高级选项 JSON（可选，如 {"headers":{"Authorization":"Bearer ..."}}）' style="flex: 1.4" />
      </div>
      <div class="hint">支持 http / sse / stdio；高级选项会按原样保存为 JSON（headers / env / args 等）。Agent 收到主会话命令后会自主判断是否调用对应 MCP 工具。</div>
    </div>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; margin-bottom: 14px; gap: 8px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; }
.grow { flex: 1; }
input, select {
  width: 100%; height: 34px; padding: 0 10px; background: #0a1420;
  border: 1px solid var(--line2); border-radius: 8px; color: var(--tx); font-size: 12px; outline: none;
}
input:focus, select:focus { border-color: rgba(34,211,238,.5); }
.hint { font-size: 10.5px; color: var(--mut2); margin-top: 6px; }
.errmsg { font-size: 12px; color: var(--rd); }
.okmsg { font-size: 12px; color: var(--gr); }
.addrow { display: flex; gap: 8px; margin-top: 8px; flex-wrap: wrap; }
.addrow input { flex: 1; min-width: 140px; height: 32px; }
.ext-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding: 7px 0; border-top: 1px dashed rgba(148,197,255,.08); }
.ext-name { font-size: 12px; color: var(--tx); }
.ext-endpoint { flex: 1; min-width: 150px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 10.5px; }
.ext-desc { font-size: 11px; max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.btn.sm { height: 26px; padding: 0 9px; font-size: 11px; }
.btn.dan { color: #ffb4b4; border-color: rgba(239,68,68,.35); }
</style>
