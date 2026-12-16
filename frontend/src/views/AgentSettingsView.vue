<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '../api/client'
import type { AgentDef, AgentSkill, LlmConfig, LlmTestResult, McpServer } from '../api/types'

const AGENT_ROWS = [
  { key: 'observer', name: '信息搜集 Agent' },
  { key: 'profiler', name: '分析总结攻击链 Agent' },
  { key: 'designer', name: '最终攻击链式意图绘图 Agent' },
]

const loading = ref(true)
const saving = ref(false)
const testing = ref(false)
const error = ref('')
const message = ref('')
const testResult = ref<LlmTestResult | null>(null)
const current = ref<LlmConfig | null>(null)

// ---- Agent 管理 ----
const agents = ref<AgentDef[]>([])
const skillOptions = ref<AgentSkill[]>([])
const mcpOptions = ref<McpServer[]>([])
const newAgent = reactive({ name: '', key: '', task: '', prompt: '', model: 'fast', skills: [] as number[], mcps: [] as number[] })
const agentError = ref('')
const agentMsg = ref('')

async function loadAgents() {
  try {
    agents.value = await api.agentDefs()
  } catch {
    /* ignore */
  }
}

async function loadSkillOptions() {
  try {
    skillOptions.value = await api.skills()
  } catch {
    skillOptions.value = []
  }
}

async function loadMcpOptions() {
  try {
    mcpOptions.value = await api.mcpServers()
  } catch {
    mcpOptions.value = []
  }
}

function toggleNewAgentMcp(id: number) {
  newAgent.mcps = newAgent.mcps.includes(id)
    ? newAgent.mcps.filter((x) => x !== id)
    : [...newAgent.mcps, id]
}

function toggleNewAgentSkill(id: number) {
  newAgent.skills = newAgent.skills.includes(id)
    ? newAgent.skills.filter((x) => x !== id)
    : [...newAgent.skills, id]
}

async function toggleAgent(a: AgentDef) {
  try {
    await api.patchAgent(a.key, { enabled: !a.enabled })
    await loadAgents()
  } catch (e) {
    agentError.value = e instanceof Error ? e.message : String(e)
  }
}

async function removeAgent(a: AgentDef) {
  if (!window.confirm(`删除 Agent「${a.name}」？删除后不会再参与分析（内置的可点「恢复内置 Agent」加回）。`)) return
  try {
    await api.deleteAgent(a.key)
    await loadAgents()
    agentMsg.value = `已删除 ${a.name}`
  } catch (e) {
    agentError.value = e instanceof Error ? e.message : String(e)
  }
}

async function restoreAgents() {
  agentError.value = ''
  agentMsg.value = ''
  try {
    const r = await api.restoreAgents()
    await loadAgents()
    agentMsg.value = r.added.length
      ? `已恢复内置 Agent：${r.added.join('、')}`
      : '内置 Agent 都还在，无需恢复'
  } catch (e) {
    agentError.value = e instanceof Error ? e.message : String(e)
  }
}

async function addAgent() {
  agentError.value = ''
  agentMsg.value = ''
  if (!newAgent.name.trim()) {
    agentError.value = '请填写 Agent 名称'
    return
  }
  try {
    await api.createAgent({
      name: newAgent.name.trim(),
      key: newAgent.key.trim() || undefined,
      task: newAgent.task.trim() || newAgent.name.trim(),
      prompt: newAgent.prompt.trim() || undefined,
      model: newAgent.model,
      skills: [...newAgent.skills],
      mcps: [...newAgent.mcps],
    })
    newAgent.name = ''
    newAgent.key = ''
    newAgent.task = ''
    newAgent.prompt = ''
    newAgent.model = 'fast'
    newAgent.skills = []
    newAgent.mcps = []
    await loadAgents()
    agentMsg.value = 'Agent 已添加'
  } catch (e) {
    agentError.value = e instanceof Error ? e.message : String(e)
  }
}

const form = reactive({
  provider: 'fake',
  base_url: '',
  api_key: '',
  model_fast: '',
  model_strong: '',
  timeout: 30,
  retries: 2,
})
const agentModels = reactive<Record<string, string>>({
  observer: 'fast', profiler: 'strong', designer: 'strong',
})

function fill(cfg: LlmConfig) {
  form.provider = cfg.provider
  form.base_url = cfg.base_url
  form.model_fast = cfg.model_fast
  form.model_strong = cfg.model_strong
  form.timeout = cfg.timeout
  form.retries = cfg.retries
  form.api_key = ''
  Object.assign(agentModels, cfg.agent_models)
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const cfg = await api.getLlmSettings()
    current.value = cfg
    fill(cfg)
    await loadAgents()
    await loadSkillOptions()
    await loadMcpOptions()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function save() {
  saving.value = true
  message.value = ''
  error.value = ''
  try {
    const payload: Record<string, unknown> = {
      provider: form.provider,
      base_url: form.base_url,
      model_fast: form.model_fast,
      model_strong: form.model_strong,
      timeout: Number(form.timeout),
      retries: Number(form.retries),
      agent_models: { ...agentModels },
    }
    if (form.api_key.trim()) payload.api_key = form.api_key.trim()
    const cfg = await api.saveLlmSettings(payload as never)
    current.value = cfg
    form.api_key = ''
    message.value = '配置已保存，已即时生效（无需重启）'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    saving.value = false
  }
}

async function test() {
  testing.value = true
  testResult.value = null
  error.value = ''
  try {
    testResult.value = await api.testLlm()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    testing.value = false
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>Agent 配置</h2>
        <p class="dim">给各 Agent 配置要接入的 LLM API（任何 OpenAI 兼容接口）、增删与启停；保存后即时生效</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card empty">加载中…</div>
    <div v-else-if="error && !current" class="err">{{ error }}</div>

    <template v-else>
      <div v-if="current" class="card status">
        <span class="dim">当前生效：</span>
        <span class="pill p-gry">{{ current.effective.provider }}</span>
        <span :class="['pill', current.effective.enabled ? 'p-grn' : 'p-org']">
          {{ current.effective.enabled ? '真实模型已启用' : '当前为假模型（未启用真实调用）' }}
        </span>
        <span v-if="current.has_key" class="dim2" style="font-size:11px">Key：{{ current.api_key_masked }}</span>
        <span v-else class="dim2" style="font-size:11px">尚未配置 Key</span>
      </div>

      <div class="grid2">
        <div class="card">
          <div class="ct">API 接入</div>

          <label>提供商</label>
          <select v-model="form.provider">
            <option value="fake">fake（不联网，规则草稿）</option>
            <option value="openai">openai（任何 OpenAI 兼容接口）</option>
          </select>

          <label>Base URL</label>
          <input v-model="form.base_url" placeholder="https://api.deepseek.com/v1" />
          <div class="hint">可填 DeepSeek / 通义 DashScope / 豆包 / 智谱 / Moonshot 等兼容地址</div>

          <label>API Key</label>
          <input v-model="form.api_key" type="password" autocomplete="off"
                 :placeholder="current?.has_key ? `已配置 ${current.api_key_masked}，留空则不变` : 'sk-...'" />

          <div class="row2">
            <div>
              <label>轻量模型（fast）</label>
              <input v-model="form.model_fast" placeholder="deepseek-chat" />
            </div>
            <div>
              <label>强力模型（strong）</label>
              <input v-model="form.model_strong" placeholder="deepseek-chat" />
            </div>
          </div>

          <div class="row2">
            <div>
              <label>超时（秒）</label>
              <input v-model.number="form.timeout" type="number" min="1" max="300" />
            </div>
            <div>
              <label>失败重试次数</label>
              <input v-model.number="form.retries" type="number" min="0" max="5" />
            </div>
          </div>
        </div>

        <div class="card">
          <div class="ct">每个 Agent 用哪个模型</div>
          <p class="hint" style="margin-bottom:10px">填 fast / strong，或直接填模型名</p>
          <div v-for="a in AGENT_ROWS" :key="a.key" class="arow">
            <span class="aname">{{ a.name }}</span>
            <input v-model="agentModels[a.key]" placeholder="fast / strong / 模型名" />
          </div>
        </div>
      </div>

      <div class="actions">
        <button class="btn pri" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存配置' }}</button>
        <button class="btn" :disabled="testing" @click="test">{{ testing ? '测试中…' : '测试连接' }}</button>
        <span v-if="message" class="okmsg">{{ message }}</span>
        <span v-if="error" class="errmsg">{{ error }}</span>
      </div>

      <div v-if="testResult" class="card result">
        <b>测试结果：</b>
        <span :class="['pill', testResult.ok ? 'p-grn' : 'p-red']">{{ testResult.ok ? '成功' : '失败' }}</span>
        <span class="dim" style="margin-left:8px">
          provider={{ testResult.provider }} · model={{ testResult.model }} · {{ testResult.latency_ms }}ms
        </span>
        <div v-if="testResult.error" class="errmsg" style="margin-top:6px">{{ testResult.error }}</div>
        <div v-else-if="testResult.text" class="mono" style="margin-top:6px;font-size:11px;color:var(--mut)">
          响应：{{ testResult.text }}
        </div>
      </div>

      <div class="card tips">
        <div class="ct">接入真实模型示例</div>
        <div class="tip">DeepSeek：Base URL <code>https://api.deepseek.com/v1</code>，模型 <code>deepseek-chat</code>，获取 Key 后填在右侧再点保存。</div>
        <div class="tip">通义千问（DashScope 兼容模式）：<code>https://dashscope.aliyuncs.com/compatible-mode/v1</code>，模型如 <code>qwen-plus</code>。</div>
        <div class="tip">保存后不会重启容器；下次任何 Agent 调用就会走新配置。失败会自动回退到 fake 并记录日志。</div>
      </div>

      <!-- Agent 管理 -->
      <div class="card" style="margin-top: 12px">
        <div class="rh" style="display: flex; align-items: center; gap: 8px; margin-bottom: 10px">
          <div class="ct" style="margin: 0">Agent 管理（增删 / 启停）</div>
          <div class="grow"></div>
          <button class="btn sm" @click="restoreAgents">恢复内置 Agent</button>
        </div>
        <div v-if="agentError" class="errmsg" style="margin-bottom:8px">{{ agentError }}</div>
        <div v-if="agentMsg" class="okmsg" style="margin-bottom:8px">{{ agentMsg }}</div>

        <div v-for="a in agents" :key="a.key" class="arow">
          <span :class="['pill', a.kind === 'builtin' ? 'p-blu' : 'p-pu']">{{ a.kind === 'builtin' ? '内置' : '自定义' }}</span>
          <span class="aname">{{ a.name }}</span>
          <span class="dim2 mono" style="font-size:10.5px">{{ a.key }}</span>
          <span class="dim2" style="font-size:11px;flex:1">{{ a.description }}</span>
          <span class="dim2 mono" style="font-size:10.5px">模型 {{ a.model }}</span>
          <button class="btn sm" @click="toggleAgent(a)">{{ a.enabled ? '禁用' : '启用' }}</button>
          <button class="btn sm dan" @click="removeAgent(a)">删除</button>
        </div>

        <div class="addrow">
          <input v-model="newAgent.name" placeholder="新 Agent 名称（如：合规审查）" />
          <input v-model="newAgent.key" placeholder="key（可选，英文）" style="width:120px" />
          <select v-model="newAgent.model" style="width:110px">
            <option value="fast">fast</option>
            <option value="strong">strong</option>
          </select>
          <button class="btn pri" @click="addAgent">添加 Agent</button>
        </div>
        <div class="addrow">
          <input v-model="newAgent.task" placeholder="任务描述（用于生成提示词）" style="flex:1" />
        </div>
        <div class="addrow">
          <input v-model="newAgent.prompt" placeholder="自定义提示词（可选，留空用任务描述生成）" style="flex:1" />
        </div>
        <div class="addrow chip-row">
          <span class="dim2" style="font-size: 11px; align-self: center">选择 Skill（可多选）：</span>
          <label
            v-for="s in skillOptions" :key="s.id"
            :class="['chip', { on: newAgent.skills.includes(s.id) }]"
          >
            <input type="checkbox" :checked="newAgent.skills.includes(s.id)" @change="toggleNewAgentSkill(s.id)" />
            {{ s.name }}
          </label>
          <span v-if="skillOptions.length === 0" class="dim2" style="font-size: 11px">
            暂无 Skill，请先到 Skill 页面添加
          </span>
        </div>
        <div class="addrow chip-row">
          <span class="dim2" style="font-size: 11px; align-self: center">选择 MCP 工具（可多选）：</span>
          <label
            v-for="m in mcpOptions" :key="m.id"
            :class="['chip', { on: newAgent.mcps.includes(m.id) }]"
          >
            <input type="checkbox" :checked="newAgent.mcps.includes(m.id)" @change="toggleNewAgentMcp(m.id)" />
            {{ m.name }}
          </label>
          <span v-if="mcpOptions.length === 0" class="dim2" style="font-size: 11px">
            暂无 MCP 服务器，请先到 MCP 页面添加
          </span>
        </div>
      </div>

    </template>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; margin-bottom: 14px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; }
.grow { flex: 1; }
.status { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.ct { font-size: 12px; font-weight: 600; margin-bottom: 10px; }
label { display: block; font-size: 11px; color: var(--mut); margin: 10px 0 5px; }
input, select {
  width: 100%; height: 34px; padding: 0 10px; background: #0a1420;
  border: 1px solid var(--line2); border-radius: 8px; color: var(--tx); font-size: 12px; outline: none;
}
input:focus, select:focus { border-color: rgba(34,211,238,.5); }
.row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.hint { font-size: 10.5px; color: var(--mut2); margin-top: 4px; }
.arow { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: nowrap; }
.aname { width: 84px; flex: 0 0 auto; font-size: 12px; color: var(--mut); }
.arow input { height: 32px; }
.actions { display: flex; align-items: center; gap: 10px; margin: 12px 0; flex-wrap: wrap; }
.okmsg { font-size: 12px; color: var(--gr); }
.errmsg { font-size: 12px; color: var(--rd); }
.result { margin-bottom: 12px; }
.tips .tip { font-size: 11.5px; color: var(--mut); margin-bottom: 5px; }
code { font-family: var(--mono); background: rgba(148,197,255,.08); padding: 1px 5px; border-radius: 4px; font-size: 10.5px; }
.addrow { display: flex; gap: 8px; margin-top: 8px; flex-wrap: wrap; }
.addrow input { flex: 1; min-width: 140px; height: 32px; }
.btn.sm { height: 26px; padding: 0 9px; font-size: 11px; }
.btn.dan { color: #ffb4b4; border-color: rgba(239,68,68,.35); }
.chip-row { align-items: center; gap: 6px; }
.chip { display: inline-flex; align-items: center; gap: 5px; height: 28px; padding: 0 9px; border-radius: 999px; border: 1px solid var(--line); background: rgba(148,197,255,.03); color: var(--mut); font-size: 11px; cursor: pointer; }
.chip.on { color: #c8f4fb; background: rgba(34,211,238,.12); border-color: rgba(34,211,238,.45); }
.chip input[type="checkbox"] { width: auto; height: auto; padding: 0; margin: 0; accent-color: #22d3ee; }
</style>







