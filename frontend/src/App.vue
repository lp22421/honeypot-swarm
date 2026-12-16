<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from './api/client'
import { ROLE_LABEL, clearAuth, token, user } from './auth'
import { loadSite, siteName } from './site'

const route = useRoute()
const router = useRouter()
const isLogin = computed(() => route.path === '/login')

const healthy = ref<boolean | null>(null)
const version = ref('')
let timer: number | undefined

async function probe() {
  try {
    const h = await api.health()
    healthy.value = h.status === 'ok'
    version.value = h.version
  } catch {
    healthy.value = false
  }
}

async function loadMe() {
  if (!token.value) return
  try {
    user.value = await api.me()
  } catch {
    clearAuth()
    router.replace('/login')
  }
}

async function doLogout() {
  try {
    await api.logout()
  } catch {
    /* 忽略 */
  }
  clearAuth()
  router.replace('/login')
}

onMounted(() => {
  loadSite()
  if (isLogin.value) return
  loadMe()
  probe()
  timer = window.setInterval(probe, 10000)
})
onUnmounted(() => { if (timer) window.clearInterval(timer) })
</script>

<template>
  <RouterView v-if="isLogin" />

  <div v-else class="app">
    <aside class="side">
      <div class="brand">
        <div class="logo">◈</div>
        <div>
          <b>{{ siteName }}</b>
          <small>Honeypot Multi-Agent</small>
        </div>
      </div>

      <nav class="nav">
        <RouterLink class="nv" to="/import">
          <span class="ic">＋</span><span>主会话</span>
        </RouterLink>
        <RouterLink class="nv" to="/traffic">
          <span class="ic">▤</span><span>全流量</span>
        </RouterLink>
        <RouterLink class="nv" to="/analysis">
          <span class="ic">◈</span><span>全日志分析</span>
        </RouterLink>
        <RouterLink class="nv" to="/behaviors">
          <span class="ic">◎</span><span>异常日志分析</span>
        </RouterLink>
        <RouterLink
          v-if="user?.role === 'admin'"
          class="nv"
          :class="{ 'router-link-active': route.path.startsWith('/settings') }"
          active-class="never"
          to="/settings"
        >
          <span class="ic">⚙</span><span>设置</span>
        </RouterLink>
        <div v-if="user?.role === 'admin'" class="nav-sub">
          <RouterLink
            class="subnav"
            :class="{ active: route.path === '/settings' }"
            active-class="never"
            to="/settings"
          >通用设置</RouterLink>
          <RouterLink
            class="subnav"
            :class="{ active: route.path.startsWith('/settings/agents') }"
            active-class="never"
            to="/settings/agents"
          >Agent 配置</RouterLink>
          <div class="subnav-children">
            <RouterLink
              class="subnav child"
              :class="{ active: route.path === '/settings/agents/mcp' }"
              active-class="never"
              to="/settings/agents/mcp"
            >MCP</RouterLink>
            <RouterLink
              class="subnav child"
              :class="{ active: route.path === '/settings/agents/skills' }"
              active-class="never"
              to="/settings/agents/skills"
            >Skill</RouterLink>
          </div>
        </div>
      </nav>

      <div class="foot">
        <div class="row">
          <span :class="['dot', healthy === true ? 'ok' : healthy === false ? 'bad' : 'wait']"></span>
          <span v-if="healthy === true">后端已连接</span>
          <span v-else-if="healthy === false">后端未连接</span>
          <span v-else>检查中…</span>
        </div>
        <div class="dim2 mono" style="font-size:10.5px">API v{{ version || '—' }}</div>
      </div>
    </aside>

    <div class="main">
      <header class="top">
        <div class="crumb"><b>蜜罐多Agent协作平台</b></div>
        <div class="grow"></div>
        <span v-if="user" class="who">
          <span class="pill p-gry">{{ ROLE_LABEL[user.role] ?? user.role }}</span>
          <b>{{ user.display_name || user.username }}</b>
        </span>
        <button v-if="user" class="btn" @click="doLogout">退出</button>
      </header>
      <main class="view"><RouterView /></main>
    </div>
  </div>
</template>

<style scoped>
.app { display: flex; height: 100%; }
.side {
  width: 208px; flex: 0 0 208px; background: #091220;
  border-right: 1px solid var(--line); display: flex; flex-direction: column;
}
.brand { height: 56px; display: flex; align-items: center; gap: 10px; padding: 0 15px; border-bottom: 1px solid var(--line); }
.logo {
  width: 28px; height: 28px; border-radius: 9px; display: grid; place-items: center;
  font-size: 14px; background: linear-gradient(150deg,#22d3ee,#3b82f6 55%,#8b5cf6);
  color: #06121e; font-weight: 800;
}
.brand b { display: block; font-size: 12px; letter-spacing: 0; white-space: nowrap; }
.brand small { display: block; font-size: 9px; color: var(--mut2); letter-spacing: 1.2px; margin-top: 2px; }

.nav { flex: 1; min-height: 0; overflow-y: auto; padding: 8px 0 4px; }
.nav-sub { margin: 0 8px 2px 30px; }
.subnav {
  display: block; padding: 6px 10px; border-radius: 7px; font-size: 11.5px;
  color: var(--mut); text-decoration: none; border: 1px solid transparent; transition: .14s;
}
.subnav:hover { background: rgba(148,197,255,.05); color: var(--tx); }
.subnav.router-link-active,
.subnav.active {
  color: #c8f4fb; background: rgba(34,211,238,.1); border-color: rgba(34,211,238,.22);
}
.subnav-children { margin-left: 12px; border-left: 1px dashed rgba(148,197,255,.14); padding-left: 4px; }
.subnav.child { padding: 5px 8px 5px 12px; font-size: 11px; }
.grp { padding: 12px 16px 5px; font-size: 9.5px; letter-spacing: 1.4px; color: var(--mut2); font-weight: 600; }
.grp-row { display: flex; align-items: center; justify-content: space-between; }
.grp-link { letter-spacing: 0; font-weight: 400; font-size: 10px; color: var(--mut2); text-decoration: none; }
.grp-link:hover { color: var(--cy); }

/* 主会话 → 子会话树 */
.session-tree { border-top: 1px dashed rgba(148,197,255,.1); margin-top: 4px; padding: 2px 0 6px; }
.mtree { margin: 0 8px; }
.mrow {
  display: flex; align-items: center; gap: 4px; padding: 5px 6px; border-radius: 7px;
  color: var(--mut); font-size: 12px;
}
.mrow:hover { background: rgba(148,197,255,.05); }
.mrow.on { background: rgba(34,211,238,.1); color: #c8f4fb; }
.caret {
  width: 16px; height: 16px; padding: 0; border: 0; background: transparent; color: var(--mut2);
  font-size: 10px; line-height: 1; cursor: pointer; flex: 0 0 auto;
}
.mname { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; cursor: pointer; }
.atk { font-style: normal; font-size: 9.5px; color: var(--mut2); margin-left: 3px; }
.dispatch {
  flex: 0 0 auto; font-size: 10px; padding: 2px 6px; border-radius: 5px; cursor: pointer;
  color: #a5f3fc; background: rgba(34,211,238,.1); border: 1px solid rgba(34,211,238,.25);
}
.dispatch:hover { background: rgba(34,211,238,.18); }
.subtree { margin: 1px 0 6px 18px; display: grid; gap: 1px; border-left: 1px solid var(--line); padding-left: 6px; }
.subitem {
  display: flex; align-items: center; gap: 7px; padding: 4px 6px; border-radius: 6px;
  color: var(--mut); font-size: 11.5px; text-decoration: none;
}
.subitem:hover { background: rgba(148,197,255,.06); color: var(--tx); }
.subitem.on { color: #c8f4fb; background: rgba(34,211,238,.08); }
.sdot { width: 6px; height: 6px; border-radius: 50%; background: var(--mut2); flex: 0 0 auto; }
.sdot.done { background: var(--gr); }
.sdot.running { background: var(--am); }
.sdot.error { background: var(--rd); }
.subst { margin-left: auto; font-style: normal; font-size: 9.5px; color: var(--mut2); }
.nv {
  display: flex; align-items: center; gap: 9px; margin: 1px 8px; padding: 8px 10px;
  border-radius: 8px; color: var(--mut); font-size: 12.5px; text-decoration: none;
  border: 1px solid transparent; transition: .14s;
}
.nv:hover { background: rgba(148,197,255,.05); color: var(--tx); }
.nv.router-link-active {
  background: linear-gradient(90deg, rgba(34,211,238,.14), rgba(34,211,238,.03));
  color: #c8f4fb; border-color: rgba(34,211,238,.22);
}
.nv .ic { width: 15px; text-align: center; opacity: .85; font-size: 12px; }
.nv.entry { color: #a5f3fc; background: rgba(34,211,238,.08); border-color: rgba(34,211,238,.25); margin-bottom: 2px; }
.nv.entry:hover { background: rgba(34,211,238,.14); }
.nv em { margin-left: auto; font-style: normal; font-size: 9px; color: var(--mut2); }
.nv.disabled { opacity: .45; cursor: not-allowed; }

.foot { border-top: 1px solid var(--line); padding: 10px 14px; display: grid; gap: 5px; }
.foot .row { display: flex; align-items: center; gap: 7px; font-size: 11.5px; color: var(--mut); }
.dot { width: 7px; height: 7px; border-radius: 50%; }
.dot.ok { background: var(--gr); box-shadow: 0 0 8px var(--gr); }
.dot.bad { background: var(--rd); box-shadow: 0 0 8px var(--rd); }
.dot.wait { background: var(--am); }

.main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.top {
  height: 56px; flex: 0 0 56px; display: flex; align-items: center; gap: 12px;
  padding: 0 18px; border-bottom: 1px solid var(--line); background: rgba(9,18,32,.92);
}
.crumb { font-size: 12px; color: var(--mut); }
.crumb b { color: var(--tx); font-weight: 600; }
.grow { flex: 1; }
.who { display: flex; align-items: center; gap: 8px; font-size: 12px; }
.who b { font-weight: 600; color: var(--tx); }
.view { flex: 1; overflow-y: auto; padding: 16px 18px 26px; }
</style>





















