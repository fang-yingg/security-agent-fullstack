<template>
  <div class="evolve-hub">
    <!-- Tab 导航 -->
    <div class="hub-tabs">
      <button
        v-for="tab in tabs"
        :key="tab.key"
        :class="['hub-tab', { active: activeTab === tab.key }]"
        @click="activeTab = tab.key"
      >
        <span class="tab-icon" v-html="tab.icon" />
        <span class="tab-label">{{ tab.label }}</span>
      </button>
    </div>

    <!-- Tab 内容 (动态组件, keep-alive 保持各页面状态) -->
    <keep-alive>
      <component :is="currentComponent" />
    </keep-alive>
  </div>
</template>

<script setup lang="ts">
import { ref, computed } from 'vue'
import Evolve from './Evolve.vue'
import DqnVisual from './DqnVisual.vue'
import EvolveVisual from './EvolveVisual.vue'

const tabs = [
  {
    key: 'evolve',
    label: '模型进化',
    icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/></svg>',
  },
  {
    key: 'dqn',
    label: 'DQN 决策可视化',
    icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><path d="M7 14l4-4 4 4 5-5"/></svg>',
  },
  {
    key: 'curve',
    label: '进化训练曲线',
    icon: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><rect x="7" y="10" width="3" height="7"/><rect x="13" y="6" width="3" height="11"/></svg>',
  },
]

const activeTab = ref<string>('evolve')

const currentComponent = computed(() => {
  switch (activeTab.value) {
    case 'dqn': return DqnVisual
    case 'curve': return EvolveVisual
    default: return Evolve
  }
})
</script>

<style scoped>
.evolve-hub {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

/* Tab 导航 */
.hub-tabs {
  display: flex;
  gap: 4px;
  padding: 4px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
}
.hub-tab {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 10px 16px;
  background: transparent;
  color: var(--text-secondary);
  border: none;
  border-radius: var(--radius-sm);
  font-size: 14px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s;
}
.hub-tab:hover {
  background: var(--bg-hover);
  color: var(--text-primary);
}
.hub-tab.active {
  background: var(--brand-primary);
  color: #fff;
  box-shadow: 0 2px 8px rgba(14, 165, 233, 0.25);
}
.tab-icon {
  display: flex;
  align-items: center;
}
</style>
