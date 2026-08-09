<template>
  <div class="evolve">
    <!-- ====== Section 1: 模型指标卡片 ====== -->
    <div class="metric-row">
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-primary">{{ (metrics.accuracy * 100).toFixed(1) }}%</div>
        <div class="metric-foot">
          <span class="soc-label">模型准确率</span>
          <span class="trend up">↑ {{ (Math.abs(metrics.accuracyTrend) * 100).toFixed(1) }}%</span>
        </div>
      </div>

      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-info">{{ metrics.epochs.toLocaleString() }}</div>
        <div class="metric-foot">
          <span class="soc-label">训练轮次</span>
        </div>
      </div>

      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-success">{{ metrics.loss }}</div>
        <div class="metric-foot">
          <span class="soc-label">损失值</span>
          <span class="trend down">↓ {{ (Math.abs(metrics.lossTrend) * 100).toFixed(1) }}%</span>
        </div>
      </div>

      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-primary">{{ metrics.totalSamples }}</div>
        <div class="metric-foot">
          <span class="soc-label">样本总数</span>
          <span class="trend up">↑ {{ Math.abs(metrics.sampleTrend) }}</span>
        </div>
      </div>
    </div>

    <!-- ====== Section 2 + 3: 图表 + 训练面板 ====== -->
    <div class="panel-row">
      <!-- 样本统计图表 -->
      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">样本类型分布</span>
        </div>
        <div class="chart-body">
          <div v-if="loading" class="chart-loading">加载中…</div>
          <div ref="chartRef" class="chart-canvas"></div>
        </div>
      </div>

      <!-- 训练触发面板 -->
      <div class="soc-panel train-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">增量训练</span>
        </div>
        <div class="train-body">
          <!-- SVG 环形进度 -->
          <div class="progress-ring">
            <svg width="148" height="148" viewBox="0 0 148 148">
              <circle cx="74" cy="74" :r="RING_RADIUS" fill="none" stroke-width="12" class="ring-track" />
              <circle
                cx="74" cy="74" :r="RING_RADIUS" fill="none" stroke-width="12" stroke-linecap="round"
                class="ring-progress"
                :stroke-dasharray="ringCircumference"
                :stroke-dashoffset="ringDashOffset"
                transform="rotate(-90 74 74)"
              />
            </svg>
            <div class="ring-center">
              <div class="ring-value font-mono">
                {{ training.currentSamples }} <span class="ring-sep">/</span> {{ training.threshold || 50 }}
              </div>
              <div class="ring-label">样本进度</div>
            </div>
          </div>

          <!-- 训练状态 -->
          <div class="train-status">
            <span v-if="training.ready" class="soc-badge soc-badge-success">
              <span class="soc-dot soc-dot-live"></span>就绪
            </span>
            <span v-else class="soc-badge soc-badge-warning">
              <span class="soc-dot soc-dot-warn"></span>{{ training.status }}
            </span>
            <p class="status-text" v-if="training.ready">
              样本数已达训练阈值 (≥{{ training.threshold }})，可触发增量训练
            </p>
            <p class="status-text" v-else>
              样本数未达训练阈值 (需 ≥{{ training.threshold }})，暂不可训练
            </p>
            <p class="last-train">
              上次训练: <span class="font-mono">{{ training.lastTrainingTime || '—' }}</span>
            </p>
          </div>

          <!-- 操作按钮 -->
          <div class="train-actions">
            <button class="btn-primary" :disabled="trainDisabled" @click="handleTrain">
              <svg
                class="btn-icon" :class="{ spinning: trainLoading }" width="16" height="16"
                viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                stroke-linecap="round" stroke-linejoin="round"
              >
                <polyline points="23 4 23 10 17 10" />
                <polyline points="1 20 1 14 7 14" />
                <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
              </svg>
              <span>{{ trainLoading ? '训练中…' : '立即训练' }}</span>
            </button>
            <button class="btn-ghost" @click="handleHistory">训练历史</button>
          </div>

          <transition name="toast">
            <div v-if="trainMessage" class="train-toast" :class="trainMessage.type">
              <span class="toast-dot"></span>{{ trainMessage.text }}
            </div>
          </transition>
        </div>
      </div>
    </div>

    <!-- ====== Section 3.5: 模型评估 (混淆矩阵 + F1) ====== -->
    <div class="soc-panel eval-panel" v-if="evaluation.available">
      <div class="soc-panel-header">
        <span class="soc-panel-title">模型评估</span>
        <span class="eval-meta">训练集 {{ evaluation.train_count }} / 测试集 {{ evaluation.test_count }}</span>
      </div>
      <div class="eval-body">
        <!-- 混淆矩阵热力图 -->
        <div class="eval-chart">
          <div ref="heatmapRef" class="eval-chart-canvas"></div>
        </div>
        <!-- F1-Score 卡片 -->
        <div class="eval-f1">
          <div class="f1-card f1-macro">
            <div class="f1-value">{{ (evaluation.f1_macro * 100).toFixed(1) }}%</div>
            <div class="f1-label">Macro F1</div>
          </div>
          <div class="f1-card f1-weighted">
            <div class="f1-value">{{ (evaluation.f1_weighted * 100).toFixed(1) }}%</div>
            <div class="f1-label">Weighted F1</div>
          </div>
          <div class="f1-list">
            <div class="f1-item" v-for="(score, label) in evaluation.f1_per_class" :key="label">
              <span class="f1-item-label">{{ label }}</span>
              <span class="f1-item-bar"><span class="f1-bar-fill" :style="{ width: (score * 100) + '%' }"></span></span>
              <span class="f1-item-val">{{ (score * 100).toFixed(0) }}%</span>
            </div>
          </div>
        </div>
      </div>
    </div>
    <div class="soc-panel eval-panel" v-else>
      <div class="soc-panel-header">
        <span class="soc-panel-title">模型评估</span>
      </div>
      <div class="eval-empty">
        <span class="eval-empty-icon">📊</span>
        <span>{{ evaluation.reason || '评估数据暂不可用，请先完成训练' }}</span>
      </div>
    </div>

    <!-- ====== Section 4: 最近样本列表 ====== -->
    <div class="soc-panel samples-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">最近样本</span>
        <a class="link-ghost" href="javascript:void(0)">查看全部 ›</a>
      </div>
      <div class="table-wrap">
        <table class="sample-table">
          <colgroup>
            <col style="width: 110px" />
            <col style="width: 130px" />
            <col />
            <col style="width: 130px" />
          </colgroup>
          <thead>
            <tr>
              <th>样本ID</th>
              <th>标签</th>
              <th>内容摘要</th>
              <th>时间</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in samples" :key="s.id">
              <td class="font-mono cell-muted">{{ fmtId(s.id) }}</td>
              <td><span class="soc-badge" :class="labelBadgeClass(s.label)">{{ s.label }}</span></td>
              <td class="cell-content">{{ s.content }}</td>
              <td class="font-mono cell-muted">{{ s.create_time }}</td>
            </tr>
            <tr v-if="!samples.length">
              <td colspan="4" class="empty-cell">暂无样本数据</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import * as echarts from 'echarts'
import {
  apiGetModelMetrics,
  apiGetSampleStat,
  apiGetEvolveStat,
  apiGetTrainingStatus,
  apiTriggerTrain,
  apiGetModelEvaluation,
} from '@/api'
import type { ModelMetrics, SampleStat, EvolveSample, TrainingStatus, ModelEvaluation } from '@/api'

// ====== 常量 ======
/** 样本池容量（下一轮训练目标量） */
const RING_RADIUS = 56
const ringCircumference = 2 * Math.PI * RING_RADIUS

// ====== 响应式状态 ======
const metrics = ref<ModelMetrics>({
  accuracy: 0,
  epochs: 0,
  loss: 0,
  totalSamples: 0,
  accuracyTrend: 0,
  lossTrend: 0,
  sampleTrend: 0,
})
const sampleStat = ref<SampleStat>({ categories: [], values: [] })
const training = ref<TrainingStatus>({
  ready: false,
  currentSamples: 0,
  threshold: 0,
  lastTrainingTime: '',
  status: '未就绪',
})
const samples = ref<EvolveSample[]>([])

const evaluation = ref<ModelEvaluation>({
  available: false,
  labels: [],
  matrix: [],
  f1_per_class: {},
  f1_macro: 0,
  f1_weighted: 0,
  train_count: 0,
  test_count: 0,
})
const heatmapRef = ref<HTMLElement | null>(null)
let heatmapInstance: echarts.ECharts | null = null

const loading = ref(true)
const trainLoading = ref(false)
const trainMessage = ref<{ type: 'success' | 'error' | 'info'; text: string } | null>(null)
let toastTimer: ReturnType<typeof setTimeout> | null = null

// ====== 图表 ======
const chartRef = ref<HTMLElement | null>(null)
let chartInstance: echarts.ECharts | null = null

// ====== 计算属性 ======
const progressPercent = computed(() => {
  const cap = training.value.threshold || 50
  const ratio = training.value.currentSamples / cap
  return Math.min(1, ratio)
})
const ringDashOffset = computed(() => ringCircumference * (1 - progressPercent.value))
const trainDisabled = computed(() => trainLoading.value || !training.value.ready)

// ====== 工具函数 ======
function fmtId(id: number): string {
  return '#' + String(id).padStart(3, '0')
}

function labelBadgeClass(label: string): string {
  switch (label) {
    case '暴力破解':
    case '恶意外联':
    case '命令执行':
      return 'soc-badge-danger'
    case '端口扫描':
    case '异常登录':
      return 'soc-badge-warning'
    case '网络嗅探':
      return 'soc-badge-info'
    default:
      return 'soc-badge-info'
  }
}

function showToast(type: 'success' | 'error' | 'info', text: string) {
  if (toastTimer) clearTimeout(toastTimer)
  trainMessage.value = { type, text }
  toastTimer = setTimeout(() => {
    trainMessage.value = null
  }, 3500)
}

// ====== 事件处理 ======
async function handleTrain() {
  if (trainDisabled.value) return
  trainLoading.value = true
  trainMessage.value = null
  try {
    await apiTriggerTrain()
    showToast('success', '增量训练已触发，模型正在更新中')
    // 训练后刷新数据
    await refreshData()
  } catch (e) {
    console.error('触发训练失败', e)
    showToast('error', '训练触发失败，请稍后重试')
  } finally {
    trainLoading.value = false
  }
}

async function refreshData() {
  try {
    const [m, stat, evolve, t, ev] = await Promise.all([
      apiGetModelMetrics(),
      apiGetSampleStat(),
      apiGetEvolveStat(),
      apiGetTrainingStatus(),
      apiGetModelEvaluation(),
    ])
    metrics.value = m
    sampleStat.value = stat
    samples.value = evolve.samples
    training.value = t
    evaluation.value = ev
    updateChart()
    await nextTick()
    updateHeatmap()
  } catch (e) {
    console.error('刷新进化数据失败', e)
  }
}

function updateChart() {
  if (!chartInstance) return
  chartInstance.setOption({
    xAxis: { data: sampleStat.value.categories },
    series: [{ data: sampleStat.value.values }],
  })
}

function updateHeatmap() {
  if (!heatmapRef.value || !evaluation.value.available) return
  if (!heatmapInstance) {
    heatmapInstance = echarts.init(heatmapRef.value)
  }
  const { labels, matrix } = evaluation.value
  const data: [number, number, number][] = []
  let maxVal = 1
  for (let i = 0; i < matrix.length; i++) {
    for (let j = 0; j < matrix[i].length; j++) {
      data.push([j, i, matrix[i][j]])
      if (matrix[i][j] > maxVal) maxVal = matrix[i][j]
    }
  }
  heatmapInstance.setOption({
    grid: { left: 60, right: 30, top: 30, bottom: 60, containLabel: true },
    tooltip: {
      backgroundColor: '#0f1525', borderColor: '#233047',
      textStyle: { color: '#e2e8f0', fontSize: 12 },
      formatter: (p: any) => `真实: ${labels[p.data[1]]}<br/>预测: ${labels[p.data[0]]}<br/>数量: ${p.data[2]}`,
    },
    xAxis: {
      type: 'category', data: labels, position: 'bottom',
      axisLabel: { color: '#a3b1c6', fontSize: 10, rotate: 25 },
      name: '预测', nameTextStyle: { color: '#a3b1c6', fontSize: 11 },
    },
    yAxis: {
      type: 'category', data: labels,
      axisLabel: { color: '#a3b1c6', fontSize: 10 },
      name: '真实', nameTextStyle: { color: '#a3b1c6', fontSize: 11 },
    },
    visualMap: {
      min: 0, max: maxVal, calculable: false, orient: 'horizontal', right: 0, bottom: 10,
      inRange: { color: ['#0f1a2e', '#0c4a6e', '#0369a1', '#0ea5e9', '#38bdf8'] },
      textStyle: { color: '#a3b1c6', fontSize: 10 },
      itemWidth: 10, itemHeight: 80,
    },
    series: [{
      type: 'heatmap', data,
      label: { show: true, color: '#e2e8f0', fontSize: 11 },
      itemStyle: { borderColor: '#0a101c', borderWidth: 1 },
    }],
  })
}

function handleHistory() {
  showToast('info', '训练历史记录功能开发中')
}

// ====== 图表初始化 ======
function initChart() {
  if (!chartRef.value) return
  chartInstance = echarts.init(chartRef.value)
  const option: echarts.EChartsOption = {
    grid: { left: 44, right: 24, top: 24, bottom: 40 },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: '#0f1525',
      borderColor: '#233047',
      textStyle: { color: '#e2e8f0', fontSize: 12 },
    },
    xAxis: {
      type: 'category',
      data: sampleStat.value.categories,
      axisLine: { lineStyle: { color: '#1a2540' } },
      axisTick: { show: false },
      axisLabel: { color: '#a3b1c6', fontSize: 11, interval: 0 },
    },
    yAxis: {
      type: 'value',
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: '#a3b1c6', fontSize: 11 },
      splitLine: { lineStyle: { color: '#1a2540' } },
    },
    series: [
      {
        type: 'bar',
        data: sampleStat.value.values,
        barWidth: '46%',
        itemStyle: {
          borderRadius: [4, 4, 0, 0],
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: '#0ea5e9' },
            { offset: 1, color: 'rgba(14, 165, 233, 0.12)' },
          ]),
        },
        emphasis: {
          itemStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: '#38bdf8' },
              { offset: 1, color: 'rgba(56, 189, 248, 0.2)' },
            ]),
          },
        },
      },
    ],
  }
  chartInstance.setOption(option)
}

function handleResize() {
  chartInstance?.resize()
  heatmapInstance?.resize()
}

// ====== 生命周期 ======
onMounted(async () => {
  window.addEventListener('resize', handleResize)
  try {
    await refreshData()
    loading.value = false
    await nextTick()
    initChart()
  } catch (e) {
    console.error('获取进化数据失败', e)
    loading.value = false
  }
})

onUnmounted(() => {
  window.removeEventListener('resize', handleResize)
  if (toastTimer) clearTimeout(toastTimer)
  chartInstance?.dispose()
  chartInstance = null
  heatmapInstance?.dispose()
  heatmapInstance = null
})
</script>

<style scoped>
.evolve {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

/* ====== Section 1: 指标卡片 ====== */
.metric-row {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
}
.metric-card {
  flex: 1 1 200px;
  min-width: 0;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  transition: border-color 0.15s, transform 0.15s;
}
.metric-card:hover {
  border-color: var(--border-default);
  transform: translateY(-1px);
}
.kpi-primary { color: var(--brand-primary); }
.kpi-info { color: var(--state-info); }
.kpi-success { color: var(--state-success); }

.metric-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.trend {
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  line-height: 1.4;
  white-space: nowrap;
}
.trend.up { color: var(--state-success); background: var(--state-success-soft); }
.trend.down { color: var(--state-error); background: var(--state-error-soft); }

/* ====== Section 2 + 3 ====== */
.panel-row {
  display: flex;
  gap: 16px;
  align-items: stretch;
}
.chart-panel { flex: 55 0 0; min-width: 0; display: flex; flex-direction: column; }
.train-panel { flex: 45 0 0; min-width: 0; display: flex; flex-direction: column; }

/* 图表 */
.chart-body { position: relative; padding: 12px 16px 16px; flex: 1; }
.chart-canvas { width: 100%; height: 300px; }
.chart-loading {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--text-muted);
  font-size: 13px;
}

/* 训练面板 */
.train-body {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 24px 20px;
  gap: 18px;
}
.progress-ring {
  position: relative;
  width: 148px;
  height: 148px;
  display: flex;
  align-items: center;
  justify-content: center;
}
.ring-track { stroke: var(--bg-surface-3); }
.ring-progress {
  stroke: var(--brand-primary);
  transition: stroke-dashoffset 0.6s ease;
  filter: drop-shadow(0 0 6px rgba(14, 165, 233, 0.35));
}
.ring-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 4px;
}
.ring-value {
  font-size: 22px;
  font-weight: 700;
  color: var(--text-primary);
  letter-spacing: -0.02em;
  line-height: 1;
}
.ring-sep { color: var(--text-muted); margin: 0 2px; }
.ring-label {
  font-size: 11px;
  color: var(--text-muted);
  letter-spacing: 0.08em;
}

.train-status {
  width: 100%;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  text-align: center;
}
.soc-dot-warn { background: var(--state-warning); box-shadow: 0 0 0 3px rgba(245, 158, 11, 0.15); }
.status-text {
  font-size: 13px;
  color: var(--text-secondary);
  line-height: 1.5;
}
.last-train { font-size: 12px; color: var(--text-muted); }
.last-train .font-mono { color: var(--text-secondary); }

.train-actions {
  width: 100%;
  display: flex;
  gap: 10px;
  margin-top: auto;
}
.btn-primary {
  flex: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 11px 20px;
  background: var(--brand-primary);
  color: #fff;
  border: 1px solid var(--brand-primary);
  border-radius: var(--radius-md);
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 2px 10px rgba(14, 165, 233, 0.2);
  transition: background 0.15s, border-color 0.15s, box-shadow 0.15s, transform 0.1s;
}
.btn-primary:hover:not(:disabled) {
  background: var(--brand-primary-hover);
  border-color: var(--brand-primary-hover);
  box-shadow: 0 0 0 3px var(--brand-primary-tint-2), 0 2px 12px rgba(14, 165, 233, 0.3);
}
.btn-primary:active:not(:disabled) {
  background: var(--brand-primary-active);
  transform: translateY(1px);
}
.btn-primary:disabled {
  background: var(--bg-surface-3);
  border-color: var(--border-subtle);
  color: var(--text-disabled);
  cursor: not-allowed;
  box-shadow: none;
}
.btn-icon { transition: transform 0.15s; }
.btn-icon.spinning { animation: ev-spin 0.9s linear infinite; }
@keyframes ev-spin { to { transform: rotate(360deg); } }

.btn-ghost {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 11px 18px;
  background: transparent;
  color: var(--text-secondary);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  font-size: 14px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s;
}
.btn-ghost:hover {
  color: var(--text-primary);
  border-color: var(--border-strong);
  background: var(--bg-hover);
}

/* 提示条 */
.train-toast {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--radius-md);
  font-size: 13px;
  border: 1px solid;
}
.train-toast.success {
  color: var(--state-success);
  background: var(--state-success-soft);
  border-color: rgba(34, 197, 94, 0.3);
}
.train-toast.error {
  color: var(--state-error);
  background: var(--state-error-soft);
  border-color: rgba(239, 68, 68, 0.3);
}
.train-toast.info {
  color: var(--state-info);
  background: var(--state-info-soft);
  border-color: rgba(59, 130, 246, 0.3);
}
.toast-dot {
  width: 6px;
  height: 6px;
  border-radius: 9999px;
  background: currentColor;
  flex-shrink: 0;
}
.toast-enter-active,
.toast-leave-active {
  transition: opacity 0.25s, transform 0.25s;
}
.toast-enter-from,
.toast-leave-to {
  opacity: 0;
  transform: translateY(6px);
}

/* ====== Section 3.5: 模型评估 ====== */
.eval-panel { display: flex; flex-direction: column; }
.eval-meta {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  margin-left: auto;
}
.eval-body {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  padding: 12px 16px 16px;
}
.eval-chart { flex: 55 1 300px; min-width: 0; }
.eval-chart-canvas { width: 100%; height: 280px; }
.eval-f1 {
  flex: 45 1 240px;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.f1-card {
  background: var(--bg-surface-2);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 14px 16px;
  text-align: center;
}
.f1-value {
  font-family: var(--font-mono);
  font-size: 22px;
  font-weight: 700;
}
.f1-macro .f1-value { color: var(--state-success); }
.f1-weighted .f1-value { color: var(--brand-primary); }
.f1-label {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
}
.f1-list {
  background: var(--bg-surface-2);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 8px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 160px;
  overflow-y: auto;
}
.f1-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
}
.f1-item-label {
  width: 80px;
  flex-shrink: 0;
  color: var(--text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.f1-item-bar {
  flex: 1;
  height: 8px;
  background: var(--bg-surface-3);
  border-radius: 4px;
  overflow: hidden;
}
.f1-bar-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--brand-primary), var(--state-success));
  border-radius: 4px;
  transition: width 0.5s ease;
}
.f1-item-val {
  width: 36px;
  flex-shrink: 0;
  text-align: right;
  font-family: var(--font-mono);
  color: var(--text-muted);
  font-size: 11px;
}
.eval-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 36px 20px;
  color: var(--text-muted);
  font-size: 13px;
}
.eval-empty-icon { font-size: 28px; opacity: 0.5; }

/* ====== Section 4: 样本表 ====== */
.samples-panel { display: flex; flex-direction: column; }
.table-wrap {
  padding: 4px 8px 8px;
  overflow-x: auto;
}
.sample-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  table-layout: fixed;
}
.sample-table th {
  text-align: left;
  padding: 10px 12px;
  font-size: 11px;
  font-weight: 600;
  color: var(--text-muted);
  letter-spacing: 0.06em;
  background: var(--bg-surface-2);
  border-bottom: 1px solid var(--border-subtle);
  white-space: nowrap;
}
.sample-table td {
  padding: 11px 12px;
  border-bottom: 1px solid var(--border-subtle);
  color: var(--text-primary);
  vertical-align: middle;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.sample-table tbody tr {
  transition: background 0.12s;
}
.sample-table tbody tr:hover {
  background: var(--bg-hover);
}
.sample-table tbody tr:last-child td {
  border-bottom: none;
}
.cell-muted { color: var(--text-muted); }
.cell-content { color: var(--text-secondary); }
.empty-cell {
  text-align: center;
  color: var(--text-muted);
  padding: 28px 0 !important;
}
.link-ghost {
  font-size: 12px;
  color: var(--text-secondary);
  text-decoration: none;
  transition: color 0.15s;
}
.link-ghost:hover {
  color: var(--brand-primary);
}

/* ====== 响应式 ====== */
@media (max-width: 1100px) {
  .panel-row {
    flex-direction: column;
  }
  .chart-panel,
  .train-panel {
    flex: 1 1 auto;
    width: 100%;
  }
  .eval-chart,
  .eval-f1 {
    flex: 1 1 100%;
    width: 100%;
  }
}
@media (max-width: 720px) {
  .metric-card {
    flex: 1 1 calc(50% - 8px);
  }
}
</style>
