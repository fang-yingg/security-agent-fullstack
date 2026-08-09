<template>
  <div class="evolve-visual">
    <!-- ====== Section 1: KPI 指标卡片 ====== -->
    <div class="metric-row">
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-primary">{{ totalTrainings }}</div>
        <div class="metric-foot">
          <span class="soc-label">累计训练次数</span>
        </div>
      </div>
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-success">
          {{ latest ? (latest.accuracy * 100).toFixed(1) + '%' : '—' }}
        </div>
        <div class="metric-foot">
          <span class="soc-label">最新准确率</span>
        </div>
      </div>
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-info">
          {{ latest ? latest.f1_score.toFixed(4) : '—' }}
        </div>
        <div class="metric-foot">
          <span class="soc-label">最新 F1 分数</span>
        </div>
      </div>
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-warning">
          {{ latest ? latest.train_samples : '—' }}
        </div>
        <div class="metric-foot">
          <span class="soc-label">最新训练样本数</span>
        </div>
      </div>
    </div>

    <!-- ====== Section 2: 准确率 + F1 曲线 ====== -->
    <div class="panel-row">
      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">准确率变化曲线</span>
          <span class="soc-caption">每次训练后的训练集准确率</span>
        </div>
        <div class="chart-body">
          <div v-if="loading" class="chart-loading">加载中…</div>
          <div ref="accChartRef" class="chart-canvas"></div>
        </div>
      </div>

      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">F1 分数变化曲线</span>
          <span class="soc-caption">加权 F1 分数</span>
        </div>
        <div class="chart-body">
          <div v-if="loading" class="chart-loading">加载中…</div>
          <div ref="f1ChartRef" class="chart-canvas"></div>
        </div>
      </div>
    </div>

    <!-- ====== Section 3: 样本数 + 标签数曲线 ====== -->
    <div class="panel-row">
      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">训练样本数变化</span>
          <span class="soc-caption">每次训练使用的样本数</span>
        </div>
        <div class="chart-body">
          <div ref="sampleChartRef" class="chart-canvas"></div>
        </div>
      </div>

      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">标签类别数变化</span>
          <span class="soc-caption">每次训练覆盖的标签数</span>
        </div>
        <div class="chart-body">
          <div ref="labelChartRef" class="chart-canvas"></div>
        </div>
      </div>
    </div>

    <!-- ====== Section 4: 训练历史明细表 ====== -->
    <div class="soc-panel table-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">训练历史明细</span>
        <span class="soc-caption">共 {{ history.length }} 条记录</span>
      </div>
      <div class="table-wrap">
        <table class="soc-table">
          <thead>
            <tr>
              <th>#</th>
              <th>时间</th>
              <th>训练样本数</th>
              <th>测试集大小</th>
              <th>准确率</th>
              <th>F1 分数</th>
              <th>标签数</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(row, idx) in reversedHistory" :key="idx">
              <td class="font-mono">{{ history.length - idx }}</td>
              <td class="font-mono">{{ row.timestamp }}</td>
              <td class="font-mono">{{ row.train_samples }}</td>
              <td class="font-mono">{{ row.test_samples }}</td>
              <td class="font-mono acc">{{ (row.accuracy * 100).toFixed(2) }}%</td>
              <td class="font-mono">{{ row.f1_score.toFixed(4) }}</td>
              <td class="font-mono">{{ row.label_count }}</td>
            </tr>
            <tr v-if="history.length === 0">
              <td colspan="7" class="empty-row">暂无训练历史</td>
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
import axios from 'axios'

interface TrainingRecord {
  timestamp: string
  train_samples: number
  test_samples: number
  accuracy: number
  f1_score: number
  label_count: number
  model_file: string
}

const api = axios.create({ baseURL: '/api/v1', timeout: 10000 })

const loading = ref(true)
const history = ref<TrainingRecord[]>([])

const latest = computed(() => history.value[history.value.length - 1] || null)
const totalTrainings = computed(() => history.value.length)
const reversedHistory = computed(() => [...history.value].reverse())

const accChartRef = ref<HTMLElement | null>(null)
const f1ChartRef = ref<HTMLElement | null>(null)
const sampleChartRef = ref<HTMLElement | null>(null)
const labelChartRef = ref<HTMLElement | null>(null)
let accChart: echarts.ECharts | null = null
let f1Chart: echarts.ECharts | null = null
let sampleChart: echarts.ECharts | null = null
let labelChart: echarts.ECharts | null = null

async function refreshData() {
  try {
    const res = await api.get('/evolve/train-history')
    history.value = res.data?.data?.history || []
  } catch (e) {
    console.error('获取进化训练历史失败', e)
  }
}

function makeLineChart(
  el: HTMLElement, values: number[], name: string, color: string,
  yName: string, valueFormatter?: (v: number) => string,
) {
  const chart = echarts.init(el)
  const labels = history.value.map(r => r.timestamp)
  chart.setOption({
    grid: { left: 60, right: 20, top: 30, bottom: 50 },
    tooltip: {
      trigger: 'axis',
      valueFormatter: (v: any) => valueFormatter ? valueFormatter(v as number) : String(v),
    },
    xAxis: {
      type: 'category', data: labels,
      axisLabel: { color: '#a3b1c6', fontSize: 11, rotate: 30 },
      axisLine: { lineStyle: { color: '#1a2540' } },
    },
    yAxis: {
      type: 'value', name: yName,
      axisLabel: { color: '#a3b1c6' },
      splitLine: { lineStyle: { color: '#1a2540' } },
    },
    series: [{
      name, type: 'line', data: values, smooth: true,
      symbol: 'circle', symbolSize: 7,
      lineStyle: { width: 2, color },
      itemStyle: { color },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: color + '66' },
          { offset: 1, color: color + '05' },
        ]),
      },
    }],
  })
  return chart
}

function initCharts() {
  if (accChartRef.value) {
    accChart = makeLineChart(
      accChartRef.value,
      history.value.map(r => r.accuracy),
      '准确率', '#10b981', '准确率',
      (v: number) => (v * 100).toFixed(2) + '%',
    )
  }
  if (f1ChartRef.value) {
    f1Chart = makeLineChart(
      f1ChartRef.value,
      history.value.map(r => r.f1_score),
      'F1', '#0ea5e9', 'F1 分数',
      (v) => v.toFixed(4),
    )
  }
  if (sampleChartRef.value) {
    sampleChart = makeLineChart(
      sampleChartRef.value,
      history.value.map(r => r.train_samples),
      '样本数', '#a855f7', '样本数',
    )
  }
  if (labelChartRef.value) {
    labelChart = makeLineChart(
      labelChartRef.value,
      history.value.map(r => r.label_count),
      '标签数', '#f59e0b', '标签数',
    )
  }
}

function handleResize() {
  accChart?.resize()
  f1Chart?.resize()
  sampleChart?.resize()
  labelChart?.resize()
}

onMounted(async () => {
  window.addEventListener('resize', handleResize)
  await refreshData()
  loading.value = false
  await nextTick()
  initCharts()
})

onUnmounted(() => {
  window.removeEventListener('resize', handleResize)
  accChart?.dispose()
  f1Chart?.dispose()
  sampleChart?.dispose()
  labelChart?.dispose()
})
</script>

<style scoped>
.evolve-visual { padding: 16px; display: flex; flex-direction: column; gap: 16px; }

.metric-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }
.metric-card { padding: 20px; text-align: center; }
.soc-kpi { font-size: 32px; font-weight: 700; line-height: 1.2; }
.kpi-primary { color: #0ea5e9; }
.kpi-info { color: #a855f7; }
.kpi-success { color: #10b981; }
.kpi-warning { color: #f59e0b; }
.metric-foot { margin-top: 8px; }
.soc-label { color: #a3b1c6; font-size: 13px; }

.panel-row { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.chart-panel { display: flex; flex-direction: column; min-height: 320px; }
.chart-body { flex: 1; position: relative; min-height: 260px; }
.chart-canvas { width: 100%; height: 260px; }
.chart-loading {
  position: absolute; inset: 0;
  display: flex; align-items: center; justify-content: center;
  color: #a3b1c6; font-size: 14px;
}

.table-panel { display: flex; flex-direction: column; }
.table-wrap { overflow: auto; max-height: 400px; }
.soc-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.soc-table th {
  position: sticky; top: 0; background: #0f1525;
  color: #a3b1c6; font-weight: 500; text-align: left;
  padding: 10px; border-bottom: 1px solid #1a2540;
}
.soc-table td {
  padding: 10px; border-bottom: 1px solid #1a2540; color: #e2e8f0;
}
.soc-table tr:hover td { background: rgba(14, 165, 233, 0.05); }

.font-mono { font-family: 'JetBrains Mono', monospace; }
.acc { color: #10b981; }
.empty-row { text-align: center; color: #64748b; padding: 20px; }
</style>
