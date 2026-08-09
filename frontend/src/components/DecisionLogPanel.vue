<template>
  <section class="soc-panel log-panel" aria-label="实时日志大屏">
    <!-- 头部: 标题 + 连接状态 + 控制按钮 -->
    <div class="log-header">
      <div class="log-title-group">
        <span class="soc-panel-title">实时日志大屏</span>
        <span class="connection-badge" :class="`conn-${connectionStatus}`">
          <span class="conn-dot"></span>{{ connectionLabel }}
        </span>
      </div>
      <div class="log-controls">
        <!-- 环节过滤 -->
        <div class="stage-filters">
          <button
            v-for="meta in stageList"
            :key="meta.stage"
            class="stage-filter-btn"
            :class="{ active: activeStages.has(meta.stage) }"
            :style="activeStages.has(meta.stage) ? { borderColor: meta.color, color: meta.color } : {}"
            @click="toggleStage(meta.stage)"
          >
            {{ meta.label }}
          </button>
        </div>
        <!-- 操作按钮 -->
        <button class="log-btn" :title="paused ? '继续滚动' : '暂停滚动'" @click="paused = !paused">
          {{ paused ? '▶ 继续' : '⏸ 暂停' }}
        </button>
        <button class="log-btn" title="清空日志" @click="clearLogs">🗑 清空</button>
        <button class="log-btn" title="切换自动滚动" @click="autoScroll = !autoScroll">
          {{ autoScroll ? ' ↓ 自动' : '↓ 手动' }}
        </button>
      </div>
    </div>

    <!-- 统计条 -->
    <div class="log-stats">
      <span class="log-stat">
        总事件 <strong>{{ totalCount }}</strong>
      </span>
      <span class="log-stat" v-for="meta in stageList" :key="meta.stage">
        <span class="stat-dot" :style="{ background: meta.color }"></span>
        {{ meta.label }} <strong>{{ stageCounts[meta.stage] || 0 }}</strong>
      </span>
    </div>

    <!-- 日志列表 -->
    <div class="log-body" ref="logBodyRef" @scroll="onScroll">
      <div v-if="filteredEntries.length === 0" class="log-empty">
        <span class="empty-icon">⏳</span>
        <span>{{ connectionStatus === 'connected' ? '等待五元闭环事件…' : '正在连接后端…' }}</span>
      </div>
      <div v-else class="virtual-spacer" :style="{ height: `${topSpacerHeight}px` }" aria-hidden="true"></div>
      <div
        v-for="entry in visibleEntries"
        :key="entry.id"
        class="log-entry"
        :class="[
          `level-${entry.event.level}`,
          `stage-${entry.event.stage}`,
          {
            'is-new': entry.id === newEventId,
            'is-high-risk': entry.highRisk,
            'is-expanded': entry.id === expandedId,
          },
        ]"
        @click="toggleExpand(entry.id)"
      >
        <span class="log-time">{{ formatTime(entry.event.timestamp) }}</span>
        <span
          class="log-stage"
          :style="{ color: stageMeta(entry.event.stage).color, borderColor: stageMeta(entry.event.stage).color }"
        >
          {{ stageMeta(entry.event.stage).label }}
        </span>
        <span class="log-message" :title="entry.event.message">{{ entry.event.message }}</span>
        <span v-if="entry.event.src_ip" class="log-meta">{{ entry.event.src_ip }}</span>
        <span v-if="entry.event.atck_code" class="log-meta atck">{{ entry.event.atck_code }}</span>
        <span v-if="entry.event.action" class="log-meta action">{{ entry.event.action }}</span>
        <span
          v-if="entry.decisionLayer"
          class="log-meta decision-layer"
          :class="`layer-${entry.decisionLayer.key}`"
        >
          {{ entry.decisionLayer.label }}
        </span>
        <span v-if="entry.qValue" class="log-meta q-value">Q {{ entry.qValue }}</span>
      </div>
      <div
        v-if="filteredEntries.length > 0"
        class="virtual-spacer"
        :style="{ height: `${bottomSpacerHeight}px` }"
        aria-hidden="true"
      ></div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount, nextTick, watch } from 'vue'
import {
  DECISION_LOG_CLIENT,
  STAGE_META,
  type DecisionLogEvent,
  type LogStage,
  type LogConnectionStatus,
} from '@/api'

type DecisionLayerKey = 'shallow' | 'llm' | 'dqn' | 'evolved'

interface DecisionLayerMeta {
  key: DecisionLayerKey
  label: string
}

interface LogEntry {
  id: number
  event: DecisionLogEvent
  decisionLayer: DecisionLayerMeta | null
  qValue: string | null
  highRisk: boolean
}

const DECISION_LAYERS: Record<DecisionLayerKey, DecisionLayerMeta> = {
  shallow: { key: 'shallow', label: '浅层规则' },
  llm: { key: 'llm', label: 'LLM 深层' },
  dqn: { key: 'dqn', label: 'DQN' },
  evolved: { key: 'evolved', label: '进化模型' },
}

// ====== 响应式状态 ======
const entries = ref<LogEntry[]>([])
const connectionStatus = ref<LogConnectionStatus>('disconnected')
const paused = ref(false)
const autoScroll = ref(true)
const activeStages = ref<Set<LogStage>>(new Set())
const logBodyRef = ref<HTMLElement | null>(null)
const newEventId = ref<number | null>(null)
const scrollTop = ref(0)
const viewportHeight = ref(280)
const MAX_EVENTS = 300 // 最多保留 300 条，防止内存溢出
const ROW_HEIGHT = 28
const VIRTUAL_OVERSCAN = 8
const expandedId = ref<number | null>(null) // 当前展开的日志条目 ID

function toggleExpand(entryId: number) {
  expandedId.value = expandedId.value === entryId ? null : entryId
}

// ====== 计算属性 ======
const connectionLabel = computed(() => ({
  connected: '已连接',
  connecting: '连接中',
  disconnected: '未连接',
  error: '连接异常',
}[connectionStatus.value]))

const stageList = computed(() =>
  (Object.keys(STAGE_META) as LogStage[]).map((stage) => ({
    stage,
    label: STAGE_META[stage].label,
    color: STAGE_META[stage].color,
  })),
)

const filteredEntries = computed(() => {
  if (activeStages.value.size === 0) return entries.value
  return entries.value.filter((entry) => activeStages.value.has(entry.event.stage))
})

const visibleRange = computed(() => {
  const total = filteredEntries.value.length
  const visibleCount = Math.max(1, Math.ceil(viewportHeight.value / ROW_HEIGHT))
  const requestedStart = Math.floor(scrollTop.value / ROW_HEIGHT) - VIRTUAL_OVERSCAN
  const maxStart = Math.max(0, total - visibleCount)
  const start = Math.min(Math.max(0, requestedStart), maxStart)
  const end = Math.min(total, start + visibleCount + VIRTUAL_OVERSCAN * 2)
  return { start, end }
})

const visibleEntries = computed(() =>
  filteredEntries.value.slice(visibleRange.value.start, visibleRange.value.end),
)

const topSpacerHeight = computed(() => visibleRange.value.start * ROW_HEIGHT)
const bottomSpacerHeight = computed(() =>
  Math.max(0, (filteredEntries.value.length - visibleRange.value.end) * ROW_HEIGHT),
)

const totalCount = computed(() => entries.value.length)

const stageCounts = computed(() => {
  const counts: Record<string, number> = {}
  for (const entry of entries.value) {
    const stage = entry.event.stage
    counts[stage] = (counts[stage] || 0) + 1
  }
  return counts
})

// ====== 方法 ======
function stageMeta(stage: LogStage) {
  return STAGE_META[stage] || { label: stage, color: '#8b949e' }
}

function toggleStage(stage: LogStage) {
  const next = new Set(activeStages.value)
  if (next.has(stage)) next.delete(stage)
  else next.add(stage)
  activeStages.value = next
}

function clearLogs() {
  entries.value = []
  newEventId.value = null
  scrollTop.value = 0
  if (logBodyRef.value) logBodyRef.value.scrollTop = 0
}

function getPolicyInfo(event: DecisionLogEvent): string {
  const policyInfo = event.extra?.policy_info
  return typeof policyInfo === 'string' && policyInfo.trim()
    ? policyInfo
    : event.message
}

function getDecisionLayer(policyInfo: string): DecisionLayerMeta | null {
  // 正常流量不含决策层信息, 跳过标签匹配 (避免 "无需 LLM 分析" 被误匹配为 "LLM 深层")
  if (policyInfo.includes('正常') || policyInfo.includes('正常流量')) return null
  if (/\bDQN\b/i.test(policyInfo)) return DECISION_LAYERS.dqn
  if (policyInfo.includes('浅层规则')) return DECISION_LAYERS.shallow
  if (policyInfo.includes('深层LLM推理') || policyInfo.includes('深层LLM')) return DECISION_LAYERS.llm
  if (policyInfo.includes('进化模型')) return DECISION_LAYERS.evolved
  return null
}

function getQValue(policyInfo: string): string | null {
  const match = policyInfo.match(/\bDQN:\s*q=(0(?:\.\d+)?|1(?:\.0+)?)(?![\d.])/i)
  return match ? Number(match[1]).toFixed(2) : null
}

function isHighRiskAction(event: DecisionLogEvent): boolean {
  const riskLevel = event.extra?.risk_level
  const highRisk = riskLevel === '高危' || event.event_type === '高危'
  return highRisk
    && typeof event.action === 'string'
    && /封禁|隔离/.test(event.action)
}

let nextEntryId = 0

function createLogEntry(event: DecisionLogEvent): LogEntry {
  const policyInfo = getPolicyInfo(event)
  nextEntryId += 1
  return {
    id: nextEntryId,
    event,
    // 仅对 decision 阶段事件计算决策层标签, 避免认知/感知阶段消息中的 "LLM" 字样被误匹配
    decisionLayer: event.stage === 'decision' ? getDecisionLayer(policyInfo) : null,
    qValue: event.stage === 'decision' ? getQValue(policyInfo) : null,
    highRisk: isHighRiskAction(event),
  }
}

function formatTime(ts: string): string {
  try {
    const d = new Date(ts)
    return d.toLocaleTimeString('zh-CN', { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0')
  } catch {
    return ts
  }
}

function onScroll() {
  const el = logBodyRef.value
  if (!el) return
  scrollTop.value = el.scrollTop
  // 用户向上滚动时关闭自动滚动
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40
  if (!atBottom && autoScroll.value) autoScroll.value = false
}

async function scrollToBottom() {
  await nextTick()
  const el = logBodyRef.value
  if (el && autoScroll.value && !paused.value) {
    el.scrollTop = el.scrollHeight
    scrollTop.value = el.scrollTop
  }
}

// ====== 生命周期 ======
let unsubscribeLog: (() => void) | null = null
let unsubscribeConn: (() => void) | null = null
let newEventTimer: number | null = null
let resizeObserver: ResizeObserver | null = null

onMounted(() => {
  unsubscribeLog = DECISION_LOG_CLIENT.subscribeLog((event) => {
    if (paused.value) return // 暂停时不接收新事件（但仍可查看历史）
    const entry = createLogEntry(event)
    entries.value = [...entries.value, entry].slice(-MAX_EVENTS)
    // 标记新事件用于高亮闪动
    newEventId.value = entry.id
    if (newEventTimer) window.clearTimeout(newEventTimer)
    newEventTimer = window.setTimeout(() => { newEventId.value = null }, 1200)
    scrollToBottom()
  })
  unsubscribeConn = DECISION_LOG_CLIENT.subscribeConnection((status) => {
    connectionStatus.value = status
  })
  DECISION_LOG_CLIENT.connect()
  const updateViewportHeight = () => {
    if (logBodyRef.value) viewportHeight.value = logBodyRef.value.clientHeight
  }
  updateViewportHeight()
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(updateViewportHeight)
    if (logBodyRef.value) resizeObserver.observe(logBodyRef.value)
  }
})

onBeforeUnmount(() => {
  if (unsubscribeLog) unsubscribeLog()
  if (unsubscribeConn) unsubscribeConn()
  if (newEventTimer) window.clearTimeout(newEventTimer)
  if (resizeObserver) resizeObserver.disconnect()
  DECISION_LOG_CLIENT.close()
})

// 自动滚动变化时立即滚到底部
watch(autoScroll, (val) => { if (val) scrollToBottom() })
watch(activeStages, () => {
  if (autoScroll.value) {
    scrollToBottom()
    return
  }
  nextTick(() => {
    const el = logBodyRef.value
    if (!el) return
    const maxScrollTop = Math.max(0, el.scrollHeight - el.clientHeight)
    if (el.scrollTop > maxScrollTop) el.scrollTop = maxScrollTop
    scrollTop.value = el.scrollTop
  })
})
</script>

<style scoped>
.log-panel {
  display: flex;
  flex-direction: column;
  padding: 16px 20px;
  min-height: 420px;
}

/* 头部 */
.log-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 12px;
}
.log-title-group {
  display: flex;
  align-items: center;
  gap: 12px;
}
.connection-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: 12px;
  font-size: 12px;
  font-weight: 600;
  background: var(--bg-surface-2, #161b22);
  color: var(--text-muted, #8b949e);
}
.conn-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--text-muted, #8b949e);
}
.conn-connected { color: #3fb950; }
.conn-connected .conn-dot { background: #3fb950; animation: pulse 1.5s infinite; }
.conn-connecting { color: #d29922; }
.conn-connecting .conn-dot { background: #d29922; animation: pulse 0.8s infinite; }
.conn-error { color: #f85149; }
.conn-error .conn-dot { background: #f85149; }

@keyframes pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.4; }
}

.log-controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.stage-filters {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
}
.stage-filter-btn {
  padding: 3px 8px;
  font-size: 11px;
  border: 1px solid var(--border-color, #30363d);
  border-radius: 4px;
  background: transparent;
  color: var(--text-muted, #8b949e);
  cursor: pointer;
  transition: all 0.15s;
}
.stage-filter-btn:hover { color: var(--text-primary, #e6edf3); }
.stage-filter-btn.active { background: rgba(255, 255, 255, 0.05); }

.log-btn {
  padding: 4px 10px;
  font-size: 12px;
  border: 1px solid var(--border-color, #30363d);
  border-radius: 4px;
  background: transparent;
  color: var(--text-primary, #e6edf3);
  cursor: pointer;
  transition: all 0.15s;
}
.log-btn:hover { border-color: var(--brand-primary, #2dd4bf); color: var(--brand-primary, #2dd4bf); }

/* 统计条 */
.log-stats {
  display: flex;
  gap: 16px;
  flex-wrap: wrap;
  padding: 8px 12px;
  margin-bottom: 8px;
  background: var(--bg-surface-2, #0d1117);
  border-radius: 6px;
  font-size: 12px;
  color: var(--text-muted, #8b949e);
}
.log-stat { display: inline-flex; align-items: center; gap: 5px; }
.log-stat strong { color: var(--text-primary, #e6edf3); font-weight: 600; }
.stat-dot { width: 8px; height: 8px; border-radius: 50%; }

/* 日志列表 */
.log-body {
  flex: 1;
  overflow-y: auto;
  min-height: 280px;
  max-height: 480px;
  padding: 8px 12px;
  background: #010409;
  border: 1px solid var(--border-color, #30363d);
  border-radius: 6px;
  font-family: 'SF Mono', 'Consolas', 'Monaco', monospace;
  font-size: 12.5px;
  line-height: 1.6;
}
.log-body::-webkit-scrollbar { width: 6px; }
.log-body::-webkit-scrollbar-track { background: transparent; }
.log-body::-webkit-scrollbar-thumb { background: var(--border-color, #30363d); border-radius: 3px; }

.log-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  height: 100%;
  min-height: 200px;
  color: var(--text-muted, #8b949e);
  font-size: 13px;
}
.empty-icon { font-size: 20px; animation: pulse 1.5s infinite; }
.virtual-spacer { width: 100%; flex-shrink: 0; }

/* 单条日志 */
.log-entry {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 28px;
  box-sizing: border-box;
  padding: 3px 0 3px 3px;
  border-left: 3px solid transparent;
  border-bottom: 1px solid rgba(48, 54, 61, 0.3);
  white-space: nowrap;
  overflow: hidden;
  cursor: pointer;
  transition: background 0.15s;
}
.log-entry:hover {
  background: rgba(110, 118, 129, 0.08);
}
/* 展开状态: 显示完整消息 */
.log-entry.is-expanded {
  height: auto;
  min-height: 28px;
  white-space: normal;
  background: rgba(167, 139, 250, 0.06);
  border-left-color: #a78bfa;
  padding: 6px 0 6px 3px;
}
.log-entry.is-expanded .log-message {
  white-space: pre-wrap;
  word-break: break-all;
  overflow: visible;
  text-overflow: unset;
  line-height: 1.5;
}
.log-entry.is-new {
  animation: highlight 1.2s ease-out;
}
@keyframes highlight {
  0% { background: rgba(45, 212, 191, 0.2); }
  100% { background: transparent; }
}
.log-entry.is-high-risk {
  border-left-color: #f85149;
  animation: critical-alert 0.55s ease-in-out 3;
}
@keyframes critical-alert {
  0%, 100% { background: transparent; }
  50% { background: rgba(248, 81, 73, 0.24); }
}

.log-time {
  color: #6e7681;
  font-size: 11px;
  flex-shrink: 0;
  min-width: 90px;
}
.log-stage {
  flex-shrink: 0;
  padding: 1px 6px;
  border: 1px solid;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 600;
  min-width: 56px;
  text-align: center;
}
.log-message {
  flex: 1;
  color: #c9d1d9;
  overflow: hidden;
  text-overflow: ellipsis;
}
.log-meta {
  flex-shrink: 0;
  padding: 1px 6px;
  border-radius: 3px;
  font-size: 11px;
  background: rgba(110, 118, 129, 0.15);
  color: #8b949e;
}
.log-meta.atck { color: #a78bfa; background: rgba(167, 139, 250, 0.1); }
.log-meta.action { color: #f59e0b; background: rgba(245, 158, 11, 0.1); }
.log-meta.decision-layer {
  border: 1px solid currentColor;
  font-weight: 600;
}
.layer-shallow { color: #3b82f6; background: rgba(59, 130, 246, 0.12); }
.layer-llm { color: #8b5cf6; background: rgba(139, 92, 246, 0.12); }
.layer-dqn { color: #f59e0b; background: rgba(245, 158, 11, 0.12); }
.layer-evolved { color: #22c55e; background: rgba(34, 197, 94, 0.12); }
.log-meta.q-value {
  color: #fbbf24;
  background: rgba(251, 191, 36, 0.14);
  border: 1px solid rgba(251, 191, 36, 0.45);
  font-weight: 700;
}

/* 级别颜色 */
.level-success .log-message { color: #3fb950; }
.level-warning .log-message { color: #d29922; }
.level-error .log-message { color: #f85149; }

@media (max-width: 768px) {
  .log-header { flex-direction: column; align-items: flex-start; }
  .log-controls { width: 100%; }
  .stage-filters { width: 100%; }
  .log-entry { white-space: nowrap; }
  .log-time { min-width: 70px; }
}

@media (prefers-reduced-motion: reduce) {
  .log-entry.is-high-risk { animation: none; }
}
</style>
