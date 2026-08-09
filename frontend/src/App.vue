<template>
  <div class="app-shell">
    <!-- ====== 左侧导航栏 ====== -->
    <aside class="sidebar">
      <div class="brand">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        </svg>
        <span class="brand-text">安全智能体</span>
      </div>
      <nav class="nav-list">
        <router-link v-for="item in navItems" :key="item.path" :to="item.path" class="nav-item" active-class="nav-active">
          <span class="nav-icon" v-html="item.icon" />
          <span class="nav-label">{{ item.label }}</span>
        </router-link>
      </nav>
    </aside>

    <!-- ====== 主区域 ====== -->
    <div class="main-area">
      <!-- 顶部状态栏 -->
      <header class="topbar">
        <span class="page-title">{{ currentTitle }}</span>
        <div class="topbar-right">
          <span class="soc-badge" :class="runModeBadgeClass">{{ runModeLabel }}</span>
          <span class="soc-badge" :class="llmModeBadgeClass">{{ llmModeLabel }}</span>
          <span class="soc-badge" :class="evolveBadgeClass">{{ evolveLabel }}</span>
          <span class="status-live">
            <span class="soc-dot soc-dot-live soc-pulse" />
            <span>系统运行中</span>
          </span>
          <span class="font-mono system-time">{{ currentTime }}</span>
        </div>
      </header>

      <!-- 页面内容 -->
      <main class="content">
        <router-view />
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRoute } from 'vue-router'
import { apiHealthCheck } from '@/api'

const route = useRoute()
const currentTime = ref('')
let timer: ReturnType<typeof setInterval>
let healthTimer: ReturnType<typeof setInterval>

// 运行状态（从后端 /api/health 动态获取）
const runMode = ref<string>('mock')
const llmMode = ref<string>('simulate')
const evolveReady = ref<boolean>(false)
const evolveSamples = ref<number>(0)

const runModeLabel = computed(() => ({
  mock: '演示模式',
  semi: '半自动模式',
  prod: '生产模式',
}[runMode.value] || runMode.value))

const runModeBadgeClass = computed(() => ({
  mock: 'soc-badge-info',
  semi: 'soc-badge-warning',
  prod: 'soc-badge-success',
}[runMode.value] || 'soc-badge-info'))

const llmModeLabel = computed(() => llmMode.value === 'real' ? 'LLM在线' : 'LLM内置')
const llmModeBadgeClass = computed(() => llmMode.value === 'real' ? 'soc-badge-success' : 'soc-badge-info')

const evolveLabel = computed(() => evolveReady.value
  ? `进化已就绪·${evolveSamples.value}样本`
  : `进化学习中·${evolveSamples.value}/50`)
const evolveBadgeClass = computed(() => evolveReady.value ? 'soc-badge-success' : 'soc-badge-warning')

async function fetchHealth() {
  try {
    const data = await apiHealthCheck()
    runMode.value = data.run_mode || 'mock'
    llmMode.value = data.llm_mode || 'simulate'
    evolveReady.value = Boolean(data.evolve_ready)
    evolveSamples.value = Number(data.evolve_samples) || 0
  } catch {
    // 静默失败，保持上次状态
  }
}

const navItems = [
  { path: '/', label: '态势总览', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></svg>' },
  { path: '/logs', label: '日志管理', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>' },
  { path: '/decision', label: '决策处置', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>' },
  { path: '/evolve', label: '模型进化', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/></svg>' },
  // 测试控制台: 最终交付时设置 VITE_SHOW_ADMIN=false 即可隐藏导航项
  ...(import.meta.env.VITE_SHOW_ADMIN !== 'false' ? [{
    path: '/admin', label: '测试控制台', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
  }] : []),
]

const titleMap: Record<string, string> = {
  Dashboard: '态势总览',
  LogManage: '日志管理',
  Decision: '决策处置',
  EvolveHub: '模型进化',
  Admin: '测试控制台',
}

const currentTitle = computed(() => titleMap[route.name as string] || '态势总览')

function updateTime() {
  const now = new Date()
  const pad = (n: number) => String(n).padStart(2, '0')
  currentTime.value = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`
}

onMounted(() => {
  updateTime()
  timer = setInterval(updateTime, 1000)
  fetchHealth()
  healthTimer = setInterval(fetchHealth, 5000)  // 每 5 秒刷新状态徽章
})

onUnmounted(() => {
  clearInterval(timer)
  clearInterval(healthTimer)
})
</script>

<style scoped>
.app-shell { display: flex; height: 100vh; overflow: hidden; background: var(--bg-base); }

/* ---- 侧边栏 ---- */
.sidebar {
  width: 200px; flex-shrink: 0;
  background: var(--bg-surface);
  border-right: 1px solid var(--border-subtle);
  display: flex; flex-direction: column;
}
.brand {
  display: flex; align-items: center; gap: 8px;
  padding: 16px;
  border-bottom: 1px solid var(--border-subtle);
  color: var(--brand-primary);
}
.brand-text { font-size: 16px; font-weight: 700; color: var(--text-primary); }
.nav-list { flex: 1; padding: 8px; display: flex; flex-direction: column; gap: 2px; }
.nav-item {
  display: flex; align-items: center; gap: 10px;
  padding: 10px 12px; border-radius: var(--radius-md);
  color: var(--text-secondary); text-decoration: none;
  font-size: 14px; transition: all 0.15s;
  border-left: 2px solid transparent;
}
.nav-item:hover { background: var(--bg-hover); color: var(--text-primary); }
.nav-active {
  background: var(--brand-primary-tint-2);
  color: var(--brand-primary) !important;
  border-left-color: var(--brand-primary);
}
.nav-icon { display: flex; align-items: center; }

/* ---- 主区域 ---- */
.main-area { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
.topbar {
  height: 56px; flex-shrink: 0;
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 24px;
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-subtle);
}
.page-title { font-size: 18px; font-weight: 700; color: var(--text-primary); }
.topbar-right { display: flex; align-items: center; gap: 16px; }
.status-live { display: flex; align-items: center; gap: 6px; font-size: 13px; color: var(--text-secondary); }
.system-time { font-size: 13px; color: var(--text-muted); }
.content { flex: 1; overflow-y: auto; padding: 24px; }
</style>
