<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import { setAuth } from '../auth'
import { siteName } from '../site'

const router = useRouter()
const username = ref('admin')
const password = ref('admin123')
const loading = ref(false)
const error = ref('')

async function submit() {
  if (!username.value || !password.value) {
    error.value = '请输入用户名和密码'
    return
  }
  loading.value = true
  error.value = ''
  try {
    const res = await api.login(username.value, password.value)
    setAuth(res.token, res.user)
    router.replace('/sessions')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function fill(u: string, p: string) {
  username.value = u
  password.value = p
}
</script>

<template>
  <div class="wrap">
    <div class="panel">
      <div class="brand">
        <div class="logo">◈</div>
        <div>
          <b>{{ siteName }}</b>
          <small>Honeypot Multi-Agent</small>
        </div>
      </div>

      <h1>登录</h1>
      <p class="dim">不同角色可见的操作不同，审批动作仅管理员可执行。</p>

      <form @submit.prevent="submit">
        <label>用户名</label>
        <input v-model="username" autocomplete="username" placeholder="admin" />

        <label>密码</label>
        <input v-model="password" type="password" autocomplete="current-password" placeholder="••••••" />

        <div v-if="error" class="err">{{ error }}</div>

        <button class="btn pri submit" :disabled="loading">
          {{ loading ? '登录中…' : '登录' }}
        </button>
      </form>

      <div class="demo">
        <div class="dt">演示账号</div>
        <div class="acc" @click="fill('admin', 'admin123')">
          <span class="pill p-red">管理员</span><b class="mono">admin / admin123</b>
        </div>
        <div class="acc" @click="fill('analyst', 'analyst123')">
          <span class="pill p-org">分析师</span><b class="mono">analyst / analyst123</b>
        </div>
        <div class="acc" @click="fill('viewer', 'viewer123')">
          <span class="pill p-gry">观察员</span><b class="mono">viewer / viewer123</b>
        </div>
        <div class="dim2 note">点一下即可填入</div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.wrap {
  min-height: 100vh; display: grid; place-items: center;
  background: radial-gradient(900px 500px at 50% -10%, rgba(34,211,238,.12), transparent 65%);
}
.panel {
  width: 380px; padding: 30px 30px 24px; border-radius: 16px;
  background: linear-gradient(180deg, rgba(148,197,255,.06), rgba(148,197,255,.02));
  border: 1px solid var(--line2); box-shadow: 0 24px 60px rgba(0,0,0,.45);
}
.brand { display: flex; align-items: center; gap: 10px; margin-bottom: 22px; }
.logo {
  width: 30px; height: 30px; border-radius: 9px; display: grid; place-items: center;
  font-size: 15px; background: linear-gradient(150deg,#22d3ee,#3b82f6 55%,#8b5cf6);
  color: #06121e; font-weight: 800;
}
.brand b { display: block; font-size: 14px; }
.brand small { display: block; font-size: 9px; color: var(--mut2); letter-spacing: 1.2px; }

h1 { font-size: 19px; font-weight: 650; }
p.dim { font-size: 11.5px; margin: 6px 0 18px; line-height: 1.6; }

label { display: block; font-size: 11px; color: var(--mut); margin-bottom: 5px; }
input {
  width: 100%; height: 36px; margin-bottom: 13px; padding: 0 11px;
  background: #0a1420; border: 1px solid var(--line2); border-radius: 8px;
  color: var(--tx); font-size: 12.5px; outline: none;
}
input:focus { border-color: rgba(34,211,238,.5); }
.submit { width: 100%; height: 36px; margin-top: 4px; }
.err { margin-bottom: 10px; }

.demo { margin-top: 20px; padding-top: 14px; border-top: 1px dashed var(--line2); }
.dt { font-size: 10px; color: var(--mut2); letter-spacing: 1px; margin-bottom: 8px; }
.acc {
  display: flex; align-items: center; gap: 8px; padding: 5px 7px; border-radius: 7px;
  cursor: pointer; font-size: 11px; color: var(--mut);
}
.acc:hover { background: rgba(148,197,255,.06); }
.acc b { font-weight: 400; color: #a9c3d8; }
.note { font-size: 10px; margin-top: 6px; }
</style>


