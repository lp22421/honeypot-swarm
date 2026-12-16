<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api/client'
import type { SystemConfig } from '../api/types'

const route = useRoute()
const router = useRouter()

const SYS_DEFAULTS: SystemConfig = {
  site_name: '蜜罐多Agent协作平台',
  timezone: 'Asia/Shanghai',
  token_ttl_hours: 12,
  password_min_length: 8,
  login_max_failures: 5,
  login_lock_minutes: 15,
  data_retention_days: 0,
  webhook_url: '',
  constraint_inject_builtin: true,
  constraint_inject_custom: true,
  traffic_capture: true,
  experimental_auto_deps: true,
  web_search_enabled: false,
  web_search_provider: 'duckduckgo',
  auto_bind_traffic: true,
  http_proxy: '',
  python_interpreter: '',
}

const sys = reactive<SystemConfig>({ ...SYS_DEFAULTS })
const info = ref<{ version: string; database: string; api_docs: string; python: string; platform: string } | null>(null)
const loading = ref(true)
const error = ref('')
const message = ref('')
const saving = ref(false)
const updateMsg = ref('')
const pythonMsg = ref('')
const pythonOk = ref<boolean | null>(null)

async function load() {
  loading.value = true
  error.value = ''
  try {
    const r = await api.getSystemSettings()
    Object.assign(sys, r.settings)
    info.value = r.info
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

async function patch(p: Partial<SystemConfig>, okMsg = '已保存，即时生效') {
  saving.value = true
  error.value = ''
  message.value = ''
  try {
    const r = await api.saveSystemSettings(p)
    Object.assign(sys, r.settings)
    info.value = { ...r.info, api_docs: info.value?.api_docs ?? '/docs' }
    message.value = okMsg
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
    await load()
  } finally {
    saving.value = false
  }
}

async function toggle(key: keyof SystemConfig) {
  const next = !sys[key]
  ;(sys as unknown as Record<string, unknown>)[key] = next
  await patch({ [key]: next } as Partial<SystemConfig>, next ? '已开启' : '已关闭')
}

function onProviderChange() {
  patch({ web_search_provider: sys.web_search_provider }, '搜索来源已保存')
}

async function saveText() {
  await patch({
    http_proxy: sys.http_proxy.trim(),
    python_interpreter: sys.python_interpreter.trim(),
  }, '已保存')
}

function checkUpdate() {
  updateMsg.value = `当前版本 v${info.value?.version || '-'}（${info.value?.platform || ''}）· 离线部署，暂无可用更新源；升级请使用部署脚本重新发布。`
}

async function testPython() {
  pythonMsg.value = '检测中…'
  pythonOk.value = null
  try {
    const r = await api.testPython()
    pythonOk.value = r.ok
    pythonMsg.value = r.ok ? `可用：${r.output || r.path}` : `不可用：${r.output}`
  } catch (e) {
    pythonOk.value = false
    pythonMsg.value = `检测失败：${e instanceof Error ? e.message : String(e)}`
  }
}

onMounted(() => {
  if (route.query.tab === 'agent') {
    router.replace('/settings/agents')
    return
  }
  load()
})
</script>

<template>
  <div>
    <div class="hd">
      <div>
        <h2>通用设置</h2>
        <p class="dim">全局运行时开关：约束注入、流量捕获、实验功能、网络搜索、代理与解释器</p>
      </div>
      <div class="grow"></div>
      <button class="btn" @click="load">刷新</button>
    </div>

    <div v-if="loading" class="card dim">加载中…</div>
    <template v-else>
      <div v-if="error" class="errmsg" style="margin-bottom: 10px">{{ error }}</div>
      <div v-if="message" class="okmsg" style="margin-bottom: 10px">{{ message }}</div>

      <div class="cards">
        <!-- 版本与更新 -->
        <div class="card">
          <div class="ct"><span class="ico">⤓</span> 版本与更新</div>
          <p class="desc">从部署脚本检查和升级版本；升级会重启服务，正在运行的任务会被中断。</p>
          <div class="kv-list">
            <div class="kv"><span>当前版本</span><b>v{{ info?.version || '—' }}</b></div>
            <div class="kv"><span>运行平台</span><b>{{ info?.platform || '—' }}</b></div>
            <div class="kv"><span>Python</span><b>{{ info?.python || '—' }}</b></div>
            <div class="kv"><span>数据库</span><b>{{ info?.database || '—' }}</b></div>
          </div>
          <div class="actions">
            <button class="btn" @click="checkUpdate">检查更新</button>
            <button class="btn" disabled title="离线部署，请通过部署脚本升级">立即更新</button>
          </div>
          <div v-if="updateMsg" class="hint">{{ updateMsg }}</div>
        </div>

        <!-- 操作约束注入 -->
        <div class="card">
          <div class="ct"><span class="ico">⛨</span> 操作约束注入</div>
          <p class="desc">开启后，把主会话下发的工作命令拼进对应子 Agent 的提示词，用来框定分析边界与探索范围。</p>
          <div class="set-row">
            <div>
              <b>注入内置子 Agent</b>
              <div class="desc">信息搜集 / 分析总结攻击链 / 最终攻击链式意图绘图 · {{ sys.constraint_inject_builtin ? '已开启' : '已关闭' }}</div>
            </div>
            <button
              type="button" :class="['switch', { on: sys.constraint_inject_builtin }]"
              @click="toggle('constraint_inject_builtin')"
            ><span></span></button>
          </div>
          <div class="set-row">
            <div>
              <b>注入自定义子 Agent</b>
              <div class="desc">自己新增的 Agent · {{ sys.constraint_inject_custom ? '已开启' : '已关闭' }}</div>
            </div>
            <button
              type="button" :class="['switch', { on: sys.constraint_inject_custom }]"
              @click="toggle('constraint_inject_custom')"
            ><span></span></button>
          </div>
        </div>

        <!-- 流量捕获 -->
        <div class="card">
          <div class="ct"><span class="ico">⇩</span> 流量捕获</div>
          <p class="desc">开启后，允许采集 / 导入新流量，并对选中的流量下发分析；关闭后只保留已有数据，导入接口与流量任务会被拒绝。</p>
          <div class="set-row">
            <div>
              <b>流量捕获 · {{ sys.traffic_capture ? '已开启' : '已关闭' }}</b>
              <div class="desc">影响采集器、流量导入与全流量任务下发</div>
            </div>
            <button
              type="button" :class="['switch', { on: sys.traffic_capture }]"
              @click="toggle('traffic_capture')"
            ><span></span></button>
          </div>
        </div>

        <!-- 实验功能 -->
        <div class="card">
          <div class="ct"><span class="ico">⚗</span> 实验功能</div>
          <p class="desc">开启后，对选中流量下发时，若只勾选下游 Agent，会自动补齐上游依赖 Agent（信息搜集 → 分析总结攻击链 → 最终攻击链式意图绘图）。</p>
          <div class="set-row">
            <div>
              <b>自动补齐依赖 · {{ sys.experimental_auto_deps ? '已开启' : '已关闭' }}</b>
              <div class="desc">关闭后只运行本次勾选的 Agent</div>
            </div>
            <button
              type="button" :class="['switch', { on: sys.experimental_auto_deps }]"
              @click="toggle('experimental_auto_deps')"
            ><span></span></button>
          </div>
        </div>

        <!-- 网络搜索 -->
        <div class="card">
          <div class="ct"><span class="ico">⌕</span> 网络搜索</div>
          <p class="desc">网络搜索总开关与来源配置（保存配置，供后续 Agent 工具调用）。</p>
          <div class="set-row">
            <div>
              <b>启用网络搜索 · {{ sys.web_search_enabled ? '已开启' : '已关闭' }}</b>
            </div>
            <button
              type="button" :class="['switch', { on: sys.web_search_enabled }]"
              @click="toggle('web_search_enabled')"
            ><span></span></button>
          </div>
          <div class="field">
            <label>搜索来源</label>
            <select v-model="sys.web_search_provider" @change="onProviderChange">
              <option value="duckduckgo">DuckDuckGo (ddgs)</option>
              <option value="brave">Brave（免费版）</option>
              <option value="tavily">Tavily</option>
              <option value="deepseek">DeepSeek</option>
            </select>
          </div>
          <div class="hint">当前版本仅保存配置，分析流程尚未接入搜索调用。</div>
        </div>

        <!-- Agent 自动绑定流量 -->
        <div class="card">
          <div class="ct"><span class="ico">⌁</span> Agent 自动绑定流量</div>
          <p class="desc">主会话导入流量后自动把流量绑定为任务目标；关闭后仍可在发起任务时手工选择流量。</p>
          <div class="set-row">
            <div>
              <b>自动绑定 · {{ sys.auto_bind_traffic ? '已开启' : '已关闭' }}</b>
            </div>
            <button
              type="button" :class="['switch', { on: sys.auto_bind_traffic }]"
              @click="toggle('auto_bind_traffic')"
            ><span></span></button>
          </div>
        </div>

        <!-- 全局代理 -->
        <div class="card">
          <div class="ct"><span class="ico">⇄</span> 全局代理</div>
          <p class="desc">所有 Agent 的模型请求与 Webhook 可经此代理出网，支持 http / https 代理地址；留空=直连。</p>
          <div class="field">
            <label>代理地址</label>
            <input v-model="sys.http_proxy" placeholder="如 http://127.0.0.1:7890（留空=直连）" />
          </div>
        </div>

        <!-- 自定义脚本 Python 解释器 -->
        <div class="card">
          <div class="ct"><span class="ico">⌘</span> 自定义脚本 · Python 解释器</div>
          <p class="desc">自定义脚本类工具用哪个 Python 运行；留空则自动检测（python3）。</p>
          <div class="field">
            <label>解释器路径</label>
            <input v-model="sys.python_interpreter" placeholder="留空自动检测，如 /usr/bin/python3" />
          </div>
          <div class="actions">
            <button class="btn" @click="testPython">检测解释器</button>
            <span
              v-if="pythonMsg" :class="pythonOk === false ? 'errmsg' : 'dim2'"
              style="font-size: 11.5px"
            >{{ pythonMsg }}</span>
          </div>
        </div>
      </div>

      <div class="actions">
        <button class="btn pri" :disabled="saving" @click="saveText">
          {{ saving ? '保存中…' : '保存代理与解释器' }}
        </button>
        <span class="hint">开关类选项点击后立即保存并生效；代理与解释器填写后点保存。</span>
      </div>
    </template>
  </div>
</template>

<style scoped>
.hd { display: flex; align-items: flex-end; margin-bottom: 14px; }
.hd h2 { font-size: 17px; font-weight: 650; }
.hd p { font-size: 12px; margin-top: 3px; }
.grow { flex: 1; }
.cards { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; align-items: start; }
.card { padding: 14px 16px; }
.ct { font-size: 12.5px; font-weight: 650; margin-bottom: 8px; display: flex; align-items: center; gap: 6px; }
.ico { opacity: .8; }
.desc { font-size: 11px; color: var(--mut2); line-height: 1.7; margin-top: 3px; }
.kv-list { display: grid; gap: 2px; margin-top: 8px; }
.kv { display: flex; justify-content: space-between; gap: 10px; font-size: 11.5px; color: var(--mut); padding: 5px 0; border-top: 1px dashed rgba(148,197,255,.08); }
.kv:first-child { border-top: 0; }
.kv b { color: var(--tx); font-weight: 500; }
.set-row { display: flex; align-items: center; gap: 10px; padding: 9px 0; border-top: 1px dashed rgba(148,197,255,.1); }
.set-row > div { flex: 1; min-width: 0; }
.set-row b { font-size: 12px; }
.switch {
  width: 42px; height: 24px; border-radius: 12px; border: 1px solid var(--line2);
  background: rgba(148,197,255,.08); position: relative; cursor: pointer; flex: 0 0 auto; padding: 0;
}
.switch span {
  position: absolute; top: 2px; left: 2px; width: 18px; height: 18px; border-radius: 50%;
  background: #94a3b8; transition: .15s;
}
.switch.on { background: rgba(34,211,238,.35); border-color: rgba(34,211,238,.6); }
.switch.on span { left: 20px; background: #c8f4fb; }
.field label { display: block; font-size: 11px; color: var(--mut); margin: 8px 0 5px; }
input, select {
  width: 100%; height: 34px; padding: 0 10px; background: #0a1420;
  border: 1px solid var(--line2); border-radius: 8px; color: var(--tx); font-size: 12px; outline: none;
}
input:focus, select:focus { border-color: rgba(34,211,238,.5); }
.actions { display: flex; align-items: center; gap: 10px; margin-top: 10px; flex-wrap: wrap; }
.hint { font-size: 10.5px; color: var(--mut2); }
.okmsg { font-size: 12px; color: var(--gr); }
.errmsg { font-size: 12px; color: var(--rd); }
.switch:disabled { opacity: .5; cursor: not-allowed; }
</style>

