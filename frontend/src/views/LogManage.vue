<template>
  <div class="log-manage">
    <!-- ====== Section 1: 采集器状态栏 ====== -->
    <div class="status-bar">
      <!-- Card 1: 采集状态 -->
      <div class="soc-panel status-card">
        <div class="soc-label">采集状态</div>
        <div class="status-value">
          <span class="soc-dot" :class="statusInfo.dotClass"></span>
          <span class="status-text" :class="statusInfo.textClass">{{ statusInfo.text }}</span>
        </div>
      </div>
      <!-- Card 2: 采集器类型 -->
      <div class="soc-panel status-card">
        <div class="soc-label">采集器类型</div>
        <div class="soc-data status-value">{{ collector.collector_type || '--' }}</div>
      </div>
      <!-- Card 3: 采集速率 -->
      <div class="soc-panel status-card">
        <div class="soc-label">采集速率</div>
        <div class="soc-data status-value brand-color">{{ formatRate(collector.collect_rate) }} pkt/s</div>
      </div>
      <!-- Card 4: 日志入库 -->
      <div class="soc-panel status-card">
        <div class="soc-label">日志入库</div>
        <div class="soc-data status-value brand-color">{{ formatNumber(collector.total_logs) }} 条</div>
      </div>
    </div>

    <ExecutionStatusPanel
      :latest-status="latestStatus"
      :connection-status="connectionStatus"
      :status-warning="statusWarning"
    />

    <!-- ====== Section 2: 筛选工具栏 ====== -->
    <div class="soc-panel toolbar">
      <div class="toolbar-left">
        <!-- 事件类型 -->
        <div class="select-wrap">
          <select v-model="filters.eventType" class="form-control" aria-label="事件类型">
            <option value="all">全部事件</option>
            <option value="SSH暴力破解">SSH暴力破解</option>
            <option value="端口扫描">端口扫描</option>
            <option value="恶意外联">恶意外联</option>
            <option value="异常登录">异常登录</option>
            <option value="命令执行">命令执行</option>
          </select>
          <svg class="select-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="6 9 12 15 18 9" />
          </svg>
        </div>
        <!-- 风险等级 -->
        <div class="select-wrap">
          <select v-model="filters.riskLevel" class="form-control" aria-label="风险等级">
            <option value="all">全部等级</option>
            <option value="高危">高危</option>
            <option value="中危">中危</option>
            <option value="低危">低危</option>
          </select>
          <svg class="select-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="6 9 12 15 18 9" />
          </svg>
        </div>
        <!-- 搜索框 -->
        <div class="search-wrap">
          <svg class="search-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="8" />
            <line x1="21" y1="21" x2="16.65" y2="16.65" />
          </svg>
          <input
            v-model="filters.search"
            type="text"
            class="form-control search-input font-mono"
            placeholder="搜索源IP或目标IP..."
            aria-label="搜索源IP或目标IP"
          />
        </div>
      </div>
      <!-- 一键处置 -->
      <button class="cta-btn" :disabled="autoRunLoading" @click="handleAutoRun">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
        </svg>
        <span>{{ autoRunLoading ? '处理中...' : '一键处置' }}</span>
      </button>
    </div>

    <!-- ====== Section 3 + 4: 实时日志表格 + 分页 ====== -->
    <div class="soc-panel table-panel">
      <div class="table-scroll">
        <table class="log-table">
          <thead>
            <tr>
              <th class="soc-label">ID</th>
              <th class="soc-label">事件类型</th>
              <th class="soc-label">源IP</th>
              <th class="soc-label">目标IP</th>
              <th class="soc-label">等级</th>
              <th class="soc-label">时间</th>
              <th class="soc-label">ATT&amp;CK</th>
              <th class="soc-label">操作</th>
            </tr>
          </thead>
          <tbody>
            <template v-if="loading">
              <tr>
                <td colspan="8" class="empty-row">加载中...</td>
              </tr>
            </template>
            <template v-else>
              <tr v-for="log in pagedLogs" :key="log.id" class="log-row">
                <td class="font-mono cell-id">#{{ formatId(log.id) }}</td>
                <td class="cell-event">{{ log.event_type }}</td>
                <td class="font-mono cell-ip">{{ log.src_ip }}</td>
                <td class="font-mono cell-ip">{{ log.dst_ip }}</td>
                <td>
                  <span class="soc-badge" :class="levelBadgeClass(log.level)">{{ log.level }}</span>
                </td>
                <td class="font-mono cell-time">{{ log.event_time }}</td>
                <td>
                  <span class="soc-badge soc-badge-info">{{ log.atck_code }}</span>
                </td>
                <td>
                  <button class="dispose-btn" :disabled="activeAttackIds.has(log.id)" @click="handleDispose(log)">
                    <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                      <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
                    </svg>
                    <span>{{ activeAttackIds.has(log.id) ? '...' : '处置' }}</span>
                  </button>
                </td>
              </tr>
              <tr v-if="pagedLogs.length === 0">
                <td colspan="8" class="empty-row">暂无匹配的日志记录</td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      <!-- 分页 -->
      <div class="pagination">
        <span class="soc-caption">共 {{ filteredLogs.length }} 条记录</span>
        <div class="page-controls">
          <button class="page-btn" :disabled="currentPage === 1" @click="goPage(currentPage - 1)" aria-label="上一页">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="15 18 9 12 15 6" />
            </svg>
          </button>
          <template v-for="(p, idx) in pageList" :key="idx">
            <span v-if="p === '...'" class="page-ellipsis">...</span>
            <button v-else class="page-btn" :class="{ active: p === currentPage }" @click="goPage(p as number)">{{ p }}</button>
          </template>
          <button class="page-btn" :disabled="currentPage === totalPages" @click="goPage(currentPage + 1)" aria-label="下一页">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="9 18 15 12 9 6" />
            </svg>
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { apiGetLogs, apiCollectorStatus } from '@/api'
import type { LogItem, CollectorStatus } from '@/api'
import ExecutionStatusPanel from '@/components/ExecutionStatusPanel.vue'
import { useExecutionStatus } from '@/composables/useExecutionStatus'
import { useLogTable } from '@/composables/useLogTable'

// ====== 数据状态 ======
const logs = ref<LogItem[]>([])
const collector = ref<CollectorStatus>({
  status: 'stopped',
  collector_type: '--',
  collect_rate: undefined,
  total_logs: undefined,
})
const loading = ref(false)
const {
  filters, filteredLogs, currentPage, totalPages, pagedLogs, pageList, goPage,
} = useLogTable(logs)

async function refreshLogs(): Promise<void> {
  logs.value = await apiGetLogs()
}

function updateLogStatus(attackId: number, status: LogItem['status']): void {
  const log = logs.value.find((item) => item.id === attackId)
  if (log) log.status = status
}

const {
  latestStatus,
  connectionStatus,
  activeAttackIds,
  statusWarning,
  runExecution,
  connect,
  dispose,
} = useExecutionStatus({ refreshLogs, updateLogStatus })

// ====== 采集器状态展示 ======
const statusInfo = computed(() => {
  switch (collector.value.status) {
    case 'running':
      return { text: '运行中', dotClass: 'soc-dot-live soc-pulse', textClass: 'text-success' }
    case 'error':
      return { text: '异常', dotClass: 'soc-dot-error', textClass: 'text-error' }
    default:
      return { text: '已停止', dotClass: 'soc-dot-stopped', textClass: 'text-muted' }
  }
})

// ====== 辅助函数 ======
function levelBadgeClass(level: string) {
  if (level === '高危') return 'soc-badge-danger'
  if (level === '中危') return 'soc-badge-warning'
  return 'soc-badge-success'
}

function formatId(id: number) {
  return String(id).padStart(3, '0')
}

function formatNumber(n?: number) {
  if (n == null) return '--'
  return n.toLocaleString('en-US')
}

function formatRate(n?: number) {
  if (n == null) return '--'
  return String(n)
}

// ====== 处置操作 ======
const autoRunLoading = computed(() => activeAttackIds.value.size > 0)

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError'
}

/** 单行处置 — 调用全链路自动处理 */
async function handleDispose(log: LogItem) {
  try {
    await runExecution(log.id)
  } catch (e) {
    if (!isAbortError(e)) console.error('处置失败', e)
  }
}

/** 一键处置 — 处理第一条待处理或高危记录 */
async function handleAutoRun() {
  const target =
    filteredLogs.value.find((l) => l.status === '待处理' && !activeAttackIds.value.has(l.id)) ||
    filteredLogs.value.find((l) => l.level === '高危' && !activeAttackIds.value.has(l.id))
  if (!target) return

  try {
    await runExecution(target.id)
  } catch (e) {
    if (!isAbortError(e)) console.error('一键处置失败', e)
  }
}

// ====== 初始化 ======
onMounted(async () => {
  connect()
  loading.value = true
  try {
    const [, statusData] = await Promise.all([refreshLogs(), apiCollectorStatus()])
    collector.value = statusData
  } catch (e) {
    console.error('加载数据失败', e)
  } finally {
    loading.value = false
  }
})

onUnmounted(dispose)
</script>

<style scoped src="@/styles/log_manage.css"></style>
