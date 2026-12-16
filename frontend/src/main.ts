import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import SessionsView from './views/SessionsView.vue'
import SessionView from './views/SessionView.vue'
import LoginView from './views/LoginView.vue'
import AgentsOverviewView from './views/AgentsOverviewView.vue'
import BehaviorsView from './views/BehaviorsView.vue'
import AnalysisView from './views/AnalysisView.vue'
import TrafficView from './views/TrafficView.vue'
import SettingsView from './views/SettingsView.vue'
import AgentSettingsView from './views/AgentSettingsView.vue'
import McpSettingsView from './views/McpSettingsView.vue'
import SkillSettingsView from './views/SkillSettingsView.vue'
import MainImportView from './views/MainImportView.vue'
import AttackerView from './views/AttackerView.vue'
import { token } from './auth'
import './styles.css'

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/login', name: 'login', component: LoginView },
    { path: '/', redirect: '/sessions' },
    { path: '/sessions', name: 'sessions', component: SessionsView },
    { path: '/agents', name: 'agents', component: AgentsOverviewView },
    { path: '/chain', redirect: '/behaviors' },
    { path: '/analysis', name: 'analysis', component: AnalysisView },
    { path: '/traffic', name: 'traffic', component: TrafficView },
    { path: '/import', name: 'import', component: MainImportView },
    { path: '/settings', name: 'settings', component: SettingsView },
    { path: '/settings/agents', name: 'agent-settings', component: AgentSettingsView },
    { path: '/settings/agents/mcp', name: 'mcp-settings', component: McpSettingsView },
    { path: '/settings/agents/skills', name: 'skill-settings', component: SkillSettingsView },
    { path: '/behaviors', name: 'behaviors', component: BehaviorsView },
    { path: '/sessions/:id/attackers/:ip', name: 'attacker', component: AttackerView, props: true },
    { path: '/sessions/:id', name: 'session', component: SessionView, props: true },
  ],
})

router.beforeEach((to) => {
  const authed = Boolean(token.value)
  if (to.path !== '/login' && !authed) return { path: '/login' }
  if (to.path === '/login' && authed) return { path: '/sessions' }
  return true
})

createApp(App).use(router).mount('#app')









