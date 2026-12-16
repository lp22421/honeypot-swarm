import { ref } from 'vue'

export interface AuthUser {
  username: string
  role: string
  display_name: string
}

const TOKEN_KEY = 'dops_token'

export const token = ref(localStorage.getItem(TOKEN_KEY) ?? '')
export const user = ref<AuthUser | null>(null)

export function setAuth(t: string, u: AuthUser) {
  token.value = t
  user.value = u
  localStorage.setItem(TOKEN_KEY, t)
}

export function clearAuth() {
  token.value = ''
  user.value = null
  localStorage.removeItem(TOKEN_KEY)
}

export function isAdmin(): boolean {
  return user.value?.role === 'admin'
}

export function canAnalyze(): boolean {
  return user.value?.role === 'admin' || user.value?.role === 'analyst'
}

export const ROLE_LABEL: Record<string, string> = {
  admin: '管理员',
  analyst: '分析师',
  viewer: '观察员',
}
