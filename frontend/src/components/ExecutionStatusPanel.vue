<template>
  <section class="soc-panel execution-status" aria-live="polite">
    <div class="status-heading">
      <span class="soc-label">执行状态</span>
      <span class="connection" :class="`connection-${connectionStatus}`">
        {{ connectionLabel }}
      </span>
    </div>
    <p v-if="statusWarning" class="warning">{{ statusWarning }}</p>
    <div v-else-if="latestStatus" class="status-body">
      <div>
        <strong>{{ phaseLabel }}</strong>
        <span class="attempt">
          {{ latestStatus.attempt }}/{{ latestStatus.max_attempts }}
        </span>
      </div>
      <div class="progress-track" aria-hidden="true">
        <span :style="{ width: `${latestStatus.progress}%` }"></span>
      </div>
      <p>{{ latestStatus.message }}</p>
    </div>
    <p v-else class="empty">等待执行事件</p>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import type { ConnectionStatus, ExecuteStatusEvent } from '@/api'

const props = defineProps<{
  latestStatus: ExecuteStatusEvent | null
  connectionStatus: ConnectionStatus
  statusWarning: string | null
}>()

const connectionLabel = computed(() => ({
  connected: '已连接', connecting: '连接中', disconnected: '未连接', error: '连接异常',
})[props.connectionStatus])

const phaseLabel = computed(() => ({
  started: '开始执行', retrying: '正在重试', succeeded: '执行成功',
  degraded: '已降级处理', failed: '执行失败',
})[props.latestStatus?.phase ?? 'started'])
</script>

<style scoped>
.execution-status { padding: 12px 16px; }
.status-heading, .status-body > div:first-child {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.connection { font-size: 12px; color: var(--text-muted); }
.connection-connected { color: var(--state-success); }
.connection-error, .warning { color: var(--state-error); }
.status-body { margin-top: 10px; }
.attempt, .empty { color: var(--text-muted); font: 12px var(--font-mono); }
.progress-track {
  height: 4px;
  margin: 8px 0;
  overflow: hidden;
  border-radius: 2px;
  background: var(--bg-surface-2);
}
.progress-track span {
  display: block;
  height: 100%;
  background: var(--brand-primary);
  transition: width 0.2s ease;
}
.status-body p, .warning, .empty { margin: 6px 0 0; font-size: 12px; }
@media (prefers-reduced-motion: reduce) {
  .progress-track span { transition: none; }
}
</style>
