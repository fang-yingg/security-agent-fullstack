<template>
  <div class="dashboard">
    <!-- ====== Section 1: KPI 卡片行 ====== -->
    <section class="kpi-row">
      <div
        v-for="card in kpiCards"
        :key="card.label"
        class="soc-panel kpi-card"
        :style="{ borderLeftColor: card.color }"
      >
        <div class="soc-kpi" :style="{ color: card.color }">{{ card.value }}</div>
        <div class="soc-label">{{ card.label }}</div>
      </div>
      <button class="report-btn-top" @click="openReportModal">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
          <polyline points="14 2 14 8 20 8"/>
          <line x1="16" y1="13" x2="8" y2="13"/>
          <line x1="16" y1="17" x2="8" y2="17"/>
          <polyline points="10 9 9 9 8 9"/>
        </svg>
        生成复盘报告
      </button>
    </section>

    <!-- ====== Section 2: 图表 2x2 网格 ====== -->
    <section class="charts-grid">
      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">风险等级分布</span>
          <span class="soc-caption">单位: 起</span>
        </div>
        <div ref="riskChartRef" class="chart-box"></div>
      </div>

      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">封禁IP类型</span>
          <span class="soc-caption">合计 {{ banTotal }} 起</span>
        </div>
        <div ref="banChartRef" class="chart-box"></div>
      </div>

      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">24h 攻击趋势</span>
          <span class="soc-caption">近 24 小时</span>
        </div>
        <div ref="trendChartRef" class="chart-box"></div>
      </div>

      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">ATT&amp;CK 技术分布</span>
          <span class="soc-caption">{{ atckTechniques.length }} 类</span>
        </div>
        <div ref="atckChartRef" class="chart-box"></div>
      </div>
    </section>

    <!-- ====== Section 3: 五元闭环架构 ====== -->
    <section class="soc-panel loop-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">五元闭环架构</span>
        <span class="soc-badge soc-badge-success">
          <span class="soc-dot soc-dot-live"></span>
          闭环运行中
        </span>
      </div>
      <div class="loop-body">
        <div class="loop-step" v-for="(step, i) in loopSteps" :key="step.num">
          <div class="loop-step-num">{{ step.num }}</div>
          <div class="loop-step-title">{{ step.title }}</div>
          <div class="loop-step-desc">{{ step.desc }}</div>
          <span class="loop-arrow" v-if="i < loopSteps.length - 1">→</span>
        </div>
      </div>
      <div class="loop-feedback">
        <span class="loop-feedback-icon">↻</span> 闭环反馈 · 样本回流驱动模型持续进化
      </div>

      <!-- 复盘报告筛选弹窗 -->
      <div v-if="showReportModal" class="report-modal-overlay" @click.self="showReportModal = false">
        <div class="report-modal">
          <div class="modal-header">
            <h3>生成复盘报告</h3>
            <button class="modal-close" @click="showReportModal = false">×</button>
          </div>
          <div class="modal-body">
            <div class="form-row">
              <label>报告格式</label>
              <div class="radio-group">
                <label class="radio-item">
                  <input type="radio" v-model="reportForm.fmt" value="md" />
                  <span>Markdown</span>
                </label>
                <label class="radio-item">
                  <input type="radio" v-model="reportForm.fmt" value="html" />
                  <span>HTML</span>
                </label>
              </div>
            </div>
            <div class="form-row">
              <label>案例条数</label>
              <select v-model="reportForm.limit" class="form-select">
                <option :value="10">10 条</option>
                <option :value="20">20 条</option>
                <option :value="50">50 条</option>
                <option :value="100">100 条</option>
              </select>
            </div>
            <div class="form-row">
              <label>时间范围</label>
              <div class="time-range">
                <input type="datetime-local" v-model="reportForm.start_time" class="form-input" />
                <span>~</span>
                <input type="datetime-local" v-model="reportForm.end_time" class="form-input" />
              </div>
            </div>
            <div class="form-row">
              <label>事件类型</label>
              <div class="event-combobox">
                <input
                  type="text"
                  v-model="reportForm.event_types"
                  class="form-input"
                  placeholder="留空=全部, 输入关键字选择, 多个逗号分隔"
                  @input="onEventInput"
                  @blur="onEventBlur"
                  @focus="onEventInput"
                />
                <div v-if="showEventDropdown" class="event-dropdown">
                  <div
                    v-for="opt in filteredEventOptions"
                    :key="opt.name"
                    class="event-option"
                    @mousedown.prevent="pickEventType(opt.name)"
                  >
                    <span class="event-name">{{ opt.name }}</span>
                    <span class="event-count">{{ opt.count }} 条</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
          <div class="modal-footer">
            <button class="modal-btn cancel" @click="showReportModal = false" :disabled="reportLoading">取消</button>
            <button class="modal-btn confirm" @click="handleGenerateReport" :disabled="reportLoading">
              {{ reportLoading ? '生成中...' : '生成并下载' }}
            </button>
          </div>
        </div>
      </div>
    </section>

    <!-- ====== Section 4: 最新威胁列表 ====== -->
    <section class="soc-panel threat-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">最新威胁</span>
        <span class="soc-caption">共 {{ logs.length }} 条</span>
      </div>
      <div class="table-wrap">
        <table class="threat-table">
          <thead>
            <tr>
              <th>时间</th>
              <th>源IP</th>
              <th>攻击类型</th>
              <th>ATT&amp;CK</th>
              <th>风险等级</th>
              <th>状态</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in recentLogs" :key="row.id">
              <td class="font-mono">{{ row.event_time }}</td>
              <td class="font-mono src-ip">{{ row.src_ip }}</td>
              <td>{{ row.event_type }}</td>
              <td><span class="soc-badge soc-badge-info">{{ row.atck_code }}</span></td>
              <td><span :class="levelBadge(row.level)">{{ row.level }}</span></td>
              <td><span :class="statusBadge(row.status)">{{ row.status }}</span></td>
            </tr>
            <tr v-if="recentLogs.length === 0">
              <td colspan="6" class="empty-row">暂无威胁数据</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- ====== Section 5: 威胁预测 (仅数据就绪时展示) ====== -->
    <section v-if="threatPrediction" class="soc-panel predict-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">威胁预测</span>
        <div class="predict-header-right">
          <span class="soc-badge soc-badge-info">主动预判</span>
          <span class="predict-engine">
            <span class="soc-dot soc-dot-live soc-pulse"></span>
            <span>预测引擎运行中</span>
          </span>
        </div>
      </div>
      <div class="predict-body">
        <div class="predict-chart-col">
          <div ref="predictChartRef" class="chart-box predict-chart"></div>
        </div>
        <div class="predict-rank-col">
          <div class="predict-rank-head">
            <span class="predict-rank-title">Top 5 预测威胁</span>
            <span class="soc-caption">预计 {{ threatPrediction.estimatedCount }} 起</span>
          </div>
          <div class="predict-rank-list">
            <div class="threat-item" v-for="t in threatPrediction.threatRanking" :key="t.name">
              <div class="threat-item-head">
                <span class="threat-name">{{ t.name }}</span>
                <span class="threat-prob" :style="{ color: probColor(t.probability) }">{{ t.probability }}%</span>
              </div>
              <div class="threat-bar">
                <div
                  class="threat-bar-fill"
                  :style="{ width: t.probability + '%', background: probGradient(t.probability) }"
                ></div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import * as echarts from 'echarts'
import {
  apiGetSummary,
  apiGetLogs,
  apiGetRiskDistribution,
  apiGetBanIpTypes,
  apiGetAttackTrend,
  apiGetAtckTechniques,
  apiGetThreatPrediction,
  apiGenerateReport,
  apiGetEventTypes,
} from '@/api'
import type {
  DashboardSummary,
  LogItem,
  RiskDistribution,
  BanIpType,
  AttackTrendPoint,
  AtckTechnique,
  ThreatPrediction,
  EventTypeItem,
} from '@/api'

// ====== 响应式数据 ======
const summary = ref<DashboardSummary>({ total: 0, high: 0, mid: 0, ban: 0, chain: 0 })
const logs = ref<LogItem[]>([])
const riskDistribution = ref<RiskDistribution>({ categories: [], values: [] })
const banIpTypes = ref<BanIpType[]>([])
const attackTrend = ref<AttackTrendPoint[]>([])
const atckTechniques = ref<AtckTechnique[]>([])
const threatPrediction = ref<ThreatPrediction | null>(null)

// ====== 报告生成 ======
const reportLoading = ref(false)
const showReportModal = ref(false)
const reportForm = ref({
  fmt: 'md' as 'md' | 'html',
  limit: 20,
  start_time: '',
  end_time: '',
  event_types: '',
})

// 事件类型下拉建议
const eventTypeOptions = ref<EventTypeItem[]>([])
const showEventDropdown = ref(false)
const eventTypeLoaded = ref(false)
const filteredEventOptions = computed(() => {
  const kw = reportForm.value.event_types.split(',').pop()?.trim().toLowerCase() || ''
  if (!kw) return eventTypeOptions.value.slice(0, 8)
  return eventTypeOptions.value
    .filter((e) => e.name.toLowerCase().includes(kw))
    .slice(0, 8)
})

async function openReportModal() {
  showReportModal.value = true
  // 按需加载事件类型列表 (仅首次打开时加载)
  if (!eventTypeLoaded.value) {
    try {
      const list = await apiGetEventTypes()
      eventTypeOptions.value = list
      eventTypeLoaded.value = true
    } catch (e) {
      console.error('[Dashboard] 加载事件类型失败', e)
    }
  }
}

function onEventInput() {
  showEventDropdown.value = filteredEventOptions.value.length > 0
}

function pickEventType(name: string) {
  // 追加到当前输入 (支持多选, 逗号分隔)
  const parts = reportForm.value.event_types.split(',').map((s) => s.trim()).filter(Boolean)
  if (!parts.includes(name)) parts.push(name)
  reportForm.value.event_types = parts.join(',')
  showEventDropdown.value = false
}

function onEventBlur() {
  // 延迟关闭, 让点击事件先触发
  setTimeout(() => { showEventDropdown.value = false }, 200)
}

function _toApiTime(localStr: string): string {
  // datetime-local 格式 "YYYY-MM-DDTHH:MM" → "YYYY-MM-DD HH:MM:SS"
  if (!localStr) return ''
  return localStr.replace('T', ' ') + (localStr.length === 16 ? ':00' : '')
}

async function handleGenerateReport() {
  if (reportLoading.value) return
  reportLoading.value = true
  try {
    const result = await apiGenerateReport({
      fmt: reportForm.value.fmt,
      limit: reportForm.value.limit,
      start_time: _toApiTime(reportForm.value.start_time) || undefined,
      end_time: _toApiTime(reportForm.value.end_time) || undefined,
      event_types: reportForm.value.event_types.trim() || undefined,
    })
    // 用 fetch blob 下载, 避免相对路径问题
    const resp = await fetch(result.path)
    if (!resp.ok) throw new Error('下载失败')
    const blob = await resp.blob()
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = result.filename
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    URL.revokeObjectURL(url)
    showReportModal.value = false
  } catch (e) {
    console.error('[Dashboard] 报告生成失败', e)
    alert('报告生成失败，请检查后端服务')
  } finally {
    reportLoading.value = false
  }
}

// ====== 派生数据 ======
const kpiCards = computed(() => [
  { label: '总日志', value: summary.value.total, color: 'var(--brand-primary)' },
  { label: '高危告警', value: summary.value.high, color: 'var(--state-error)' },
  { label: '中危告警', value: summary.value.mid, color: 'var(--state-warning)' },
  { label: '封禁IP', value: summary.value.ban, color: 'var(--state-success)' },
  { label: '攻击链', value: summary.value.chain, color: 'var(--state-info)' },
])

const banTotal = computed(() => banIpTypes.value.reduce((s, i) => s + i.value, 0))
const recentLogs = computed(() => logs.value.slice(0, 6))

const loopSteps = [
  { num: '01', title: '感知', desc: '采集多源日志 · 实时威胁感知' },
  { num: '02', title: '认知', desc: 'LLM 分析 · ATT&CK 映射' },
  { num: '03', title: '决策', desc: 'DQN 推理 · 智能处置决策' },
  { num: '04', title: '执行', desc: '自动封禁 · 黑名单自动入库' },
  { num: '05', title: '进化', desc: '样本入库 · 模型增量训练' },
]

// ====== 图表实例与容器 ======
let riskChart: echarts.ECharts | null = null
let banChart: echarts.ECharts | null = null
let trendChart: echarts.ECharts | null = null
let atckChart: echarts.ECharts | null = null
let predictChart: echarts.ECharts | null = null

const riskChartRef = ref<HTMLDivElement | null>(null)
const banChartRef = ref<HTMLDivElement | null>(null)
const trendChartRef = ref<HTMLDivElement | null>(null)
const atckChartRef = ref<HTMLDivElement | null>(null)
const predictChartRef = ref<HTMLDivElement | null>(null)

// ====== 暗色主题基础 ======
const AXIS_LINE = '#1a2540'
const TEXT_COLOR = '#a3b1c6'
const TOOLTIP_BG = '#0f1525'

const BAR_COLORS = ['#ef4444', '#f59e0b', '#22c55e', '#3b82f6']
const CYAN_COLORS = ['#0ea5e9', '#06b6d4', '#22d3ee', '#67e8f9', '#0891b2']

// ====== 辅助函数 ======
function levelBadge(level: string): string {
  if (level === '高危') return 'soc-badge soc-badge-danger'
  if (level === '中危') return 'soc-badge soc-badge-warning'
  return 'soc-badge soc-badge-success'
}

function statusBadge(status: string): string {
  if (status === '已处置') return 'soc-badge soc-badge-success'
  if (status === '处理中') return 'soc-badge soc-badge-info'
  return 'soc-badge soc-badge-warning'
}

function probColor(p: number): string {
  if (p >= 70) return 'var(--state-error)'
  if (p >= 40) return 'var(--state-warning)'
  return 'var(--state-info)'
}

function probGradient(p: number): string {
  if (p >= 70) {
    return 'linear-gradient(90deg, rgba(239,68,68,0.5), rgba(239,68,68,0.95))'
  }
  if (p >= 40) {
    return 'linear-gradient(90deg, rgba(245,158,11,0.4), rgba(245,158,11,0.9))'
  }
  return 'linear-gradient(90deg, rgba(59,130,246,0.4), rgba(59,130,246,0.9))'
}

// ====== 图表配置构建器 ======
function buildRiskOption(): echarts.EChartsOption {
  const { categories, values } = riskDistribution.value
  return {
    backgroundColor: 'transparent',
    textStyle: { color: TEXT_COLOR, fontFamily: 'JetBrains Mono, monospace' },
    grid: { left: 44, right: 20, top: 24, bottom: 28 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: TOOLTIP_BG,
      borderColor: AXIS_LINE,
      textStyle: { color: '#e2e8f0' },
      axisPointer: { type: 'shadow', shadowStyle: { color: 'rgba(14,165,233,0.08)' } },
    },
    xAxis: {
      type: 'category',
      data: categories,
      axisLine: { lineStyle: { color: AXIS_LINE } },
      axisTick: { show: false },
      axisLabel: { color: TEXT_COLOR, fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: AXIS_LINE } },
      splitLine: { lineStyle: { color: AXIS_LINE } },
      axisLabel: { color: TEXT_COLOR, fontSize: 11 },
    },
    series: [
      {
        type: 'bar',
        barWidth: '46%',
        itemStyle: { borderRadius: [4, 4, 0, 0] },
        data: values.map((v, i) => ({
          value: v,
          itemStyle: { color: BAR_COLORS[i % BAR_COLORS.length] },
        })),
      },
    ],
  }
}

function buildBanOption(): echarts.EChartsOption {
  const data = banIpTypes.value
  return {
    backgroundColor: 'transparent',
    textStyle: { color: TEXT_COLOR, fontFamily: 'JetBrains Mono, monospace' },
    tooltip: {
      trigger: 'item',
      backgroundColor: TOOLTIP_BG,
      borderColor: AXIS_LINE,
      textStyle: { color: '#e2e8f0' },
    },
    legend: {
      bottom: 4,
      left: 'center',
      icon: 'circle',
      itemWidth: 8,
      itemHeight: 8,
      textStyle: { color: TEXT_COLOR, fontSize: 11 },
    },
    series: [
      {
        type: 'pie',
        radius: ['42%', '70%'],
        center: ['50%', '44%'],
        avoidLabelOverlap: true,
        itemStyle: { borderColor: '#0f1525', borderWidth: 2 },
        label: { show: false },
        emphasis: {
          label: { show: true, color: '#e2e8f0', fontWeight: 700 },
          itemStyle: { shadowBlur: 10, shadowColor: 'rgba(14,165,233,0.3)' },
        },
        data: data.map((d, i) => ({
          name: d.name,
          value: d.value,
          itemStyle: { color: CYAN_COLORS[i % CYAN_COLORS.length] },
        })),
      },
    ],
  }
}

function buildTrendOption(): echarts.EChartsOption {
  const points = attackTrend.value
  return {
    backgroundColor: 'transparent',
    textStyle: { color: TEXT_COLOR, fontFamily: 'JetBrains Mono, monospace' },
    grid: { left: 40, right: 20, top: 24, bottom: 28 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: TOOLTIP_BG,
      borderColor: AXIS_LINE,
      textStyle: { color: '#e2e8f0' },
    },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: points.map((p) => p.hour),
      axisLine: { lineStyle: { color: AXIS_LINE } },
      axisTick: { show: false },
      axisLabel: { color: TEXT_COLOR, fontSize: 10, interval: 3 },
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: AXIS_LINE } },
      splitLine: { lineStyle: { color: AXIS_LINE } },
      axisLabel: { color: TEXT_COLOR, fontSize: 11 },
    },
    series: [
      {
        type: 'line',
        smooth: true,
        symbol: 'circle',
        symbolSize: 5,
        showSymbol: false,
        data: points.map((p) => p.count),
        lineStyle: { color: '#0ea5e9', width: 2 },
        itemStyle: { color: '#0ea5e9' },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: 'rgba(14, 165, 233, 0.38)' },
            { offset: 1, color: 'rgba(14, 165, 233, 0.02)' },
          ]),
        },
      },
    ],
  }
}

function buildAtckOption(): echarts.EChartsOption {
  const techs = atckTechniques.value
  const maxCount = Math.max(1, ...techs.map((t) => t.count))
  const indicatorMax = Math.ceil(maxCount * 1.25)
  return {
    backgroundColor: 'transparent',
    textStyle: { color: TEXT_COLOR, fontFamily: 'JetBrains Mono, monospace' },
    tooltip: {
      backgroundColor: TOOLTIP_BG,
      borderColor: AXIS_LINE,
      textStyle: { color: '#e2e8f0' },
    },
    radar: {
      indicator: techs.map((t) => ({ name: t.code, max: indicatorMax })),
      center: ['50%', '52%'],
      radius: '66%',
      axisName: { color: TEXT_COLOR, fontSize: 11 },
      splitLine: { lineStyle: { color: AXIS_LINE } },
      splitArea: {
        areaStyle: {
          color: ['rgba(14,165,233,0.03)', 'rgba(14,165,233,0.06)'],
        },
      },
      axisLine: { lineStyle: { color: AXIS_LINE } },
    },
    series: [
      {
        type: 'radar',
        symbol: 'circle',
        symbolSize: 5,
        data: [
          {
            value: techs.map((t) => t.count),
            name: 'ATT&CK',
          },
        ],
        lineStyle: { color: '#0ea5e9', width: 2 },
        itemStyle: { color: '#0ea5e9' },
        areaStyle: { color: 'rgba(14, 165, 233, 0.22)' },
      },
    ],
  }
}

function buildPredictOption(): echarts.EChartsOption {
  const tp = threatPrediction.value
  if (!tp) return {}

  const histHours = tp.historical.map((p) => p.hour)
  const predHours = tp.predicted.map((p) => p.hour)
  const allHours = [...histHours, ...predHours]
  const histLen = histHours.length
  const predLen = predHours.length

  const histCounts = tp.historical.map((p) => p.count)
  const predCounts = tp.predicted.map((p) => p.count)
  const predUpper = tp.predictedUpper.map((p) => p.count)
  const predLower = tp.predictedLower.map((p) => p.count)
  const conn = histCounts[histLen - 1]

  // 置信区间下界 (基准线, 透明)
  const bandBase: (number | null)[] = [
    ...Array(histLen - 1).fill(null),
    conn,
    ...predLower,
  ]
  // 置信区间宽度 (上界 - 下界), 堆叠在基准上, 带填充
  const bandWidth: (number | null)[] = [
    ...Array(histLen - 1).fill(null),
    0,
    ...predUpper.map((u, i) => u - predLower[i]),
  ]
  // 历史折线
  const histLine: (number | null)[] = [...histCounts, ...Array(predLen).fill(null)]
  // 预测折线 (含连接点)
  const predLine: (number | null)[] = [
    ...Array(histLen - 1).fill(null),
    conn,
    ...predCounts,
  ]

  return {
    backgroundColor: 'transparent',
    textStyle: { color: TEXT_COLOR, fontFamily: 'JetBrains Mono, monospace' },
    grid: { left: 40, right: 20, top: 36, bottom: 32 },
    legend: {
      top: 4,
      right: 8,
      icon: 'roundRect',
      itemWidth: 14,
      itemHeight: 4,
      textStyle: { color: TEXT_COLOR, fontSize: 11 },
      data: ['历史趋势', '预测趋势', '置信区间'],
    },
    tooltip: {
      trigger: 'axis',
      backgroundColor: TOOLTIP_BG,
      borderColor: AXIS_LINE,
      textStyle: { color: '#e2e8f0' },
    },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: allHours,
      axisLine: { lineStyle: { color: AXIS_LINE } },
      axisTick: { show: false },
      axisLabel: { color: TEXT_COLOR, fontSize: 10, interval: 3 },
    },
    yAxis: {
      type: 'value',
      axisLine: { lineStyle: { color: AXIS_LINE } },
      splitLine: { lineStyle: { color: AXIS_LINE } },
      axisLabel: { color: TEXT_COLOR, fontSize: 11 },
    },
    series: [
      // 置信区间下界 (透明基准)
      {
        name: '置信区间',
        type: 'line',
        stack: 'band',
        symbol: 'none',
        data: bandBase,
        lineStyle: { opacity: 0 },
        showSymbol: false,
        silent: true,
      },
      // 置信区间宽度 (填充带)
      {
        name: '置信区间',
        type: 'line',
        stack: 'band',
        symbol: 'none',
        data: bandWidth,
        lineStyle: { opacity: 0 },
        showSymbol: false,
        areaStyle: { color: 'rgba(245, 158, 11, 0.16)' },
        emphasis: { disabled: true },
      },
      // 历史趋势 (青色实线)
      {
        name: '历史趋势',
        type: 'line',
        smooth: true,
        symbol: 'none',
        data: histLine,
        lineStyle: { color: '#0ea5e9', width: 2 },
        itemStyle: { color: '#0ea5e9' },
      },
      // 预测趋势 (琥珀虚线)
      {
        name: '预测趋势',
        type: 'line',
        smooth: true,
        symbol: 'circle',
        symbolSize: 5,
        data: predLine,
        lineStyle: { color: '#f59e0b', width: 2, type: 'dashed' },
        itemStyle: { color: '#f59e0b' },
      },
    ],
  }
}

// ====== 初始化 / 销毁 ======
function initChart(el: HTMLDivElement | null, option: echarts.EChartsOption): echarts.ECharts | null {
  if (!el) return null
  const chart = echarts.init(el)
  chart.setOption(option)
  return chart
}

function initAllCharts() {
  riskChart = initChart(riskChartRef.value, buildRiskOption())
  banChart = initChart(banChartRef.value, buildBanOption())
  trendChart = initChart(trendChartRef.value, buildTrendOption())
  atckChart = initChart(atckChartRef.value, buildAtckOption())
  if (threatPrediction.value) {
    predictChart = initChart(predictChartRef.value, buildPredictOption())
  }
}

function resizeAll() {
  riskChart?.resize()
  banChart?.resize()
  trendChart?.resize()
  atckChart?.resize()
  predictChart?.resize()
}

function disposeAll() {
  riskChart?.dispose()
  banChart?.dispose()
  trendChart?.dispose()
  atckChart?.dispose()
  predictChart?.dispose()
  riskChart = banChart = trendChart = atckChart = predictChart = null
}

// ====== 数据加载 ======
async function loadAllData() {
  const results = await Promise.allSettled([
    apiGetSummary(),
    apiGetLogs(),
    apiGetRiskDistribution(),
    apiGetBanIpTypes(),
    apiGetAttackTrend(),
    apiGetAtckTechniques(),
    apiGetThreatPrediction(),
  ])

  if (results[0].status === 'fulfilled') summary.value = results[0].value
  else console.error('[Dashboard] 加载 summary 失败', results[0].reason)

  if (results[1].status === 'fulfilled') logs.value = results[1].value
  else console.error('[Dashboard] 加载 logs 失败', results[1].reason)

  if (results[2].status === 'fulfilled') riskDistribution.value = results[2].value
  else console.error('[Dashboard] 加载 risk 失败', results[2].reason)

  if (results[3].status === 'fulfilled') banIpTypes.value = results[3].value
  else console.error('[Dashboard] 加载 ban 失败', results[3].reason)

  if (results[4].status === 'fulfilled') attackTrend.value = results[4].value
  else console.error('[Dashboard] 加载 trend 失败', results[4].reason)

  if (results[5].status === 'fulfilled') atckTechniques.value = results[5].value
  else console.error('[Dashboard] 加载 atck 失败', results[5].reason)

  if (results[6].status === 'fulfilled') threatPrediction.value = results[6].value
  else console.error('[Dashboard] 加载 prediction 失败', results[6].reason)
}

onMounted(async () => {
  await loadAllData()
  await nextTick()
  initAllCharts()
  window.addEventListener('resize', resizeAll)
})

onUnmounted(() => {
  window.removeEventListener('resize', resizeAll)
  disposeAll()
})
</script>

<style scoped>
.dashboard {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

/* ---- Section 1: KPI ---- */
.kpi-row {
  display: flex;
  gap: 16px;
  flex-wrap: wrap;
}
.kpi-card {
  flex: 1 1 0;
  min-width: 150px;
  padding: 20px;
  border-left: 3px solid var(--border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

/* ---- Section 2: 图表网格 ---- */
.charts-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}
.chart-panel {
  display: flex;
  flex-direction: column;
}
.chart-box {
  width: 100%;
  height: 280px;
}

.soc-caption {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
}

/* ---- Section 3: 五元闭环 ---- */
.loop-body {
  display: flex;
  align-items: stretch;
  padding: 20px 16px;
  gap: 8px;
}
.loop-step {
  flex: 1;
  position: relative;
  background: var(--bg-surface-2);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 16px 12px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
}
.loop-step-num {
  font-family: var(--font-mono);
  font-size: 24px;
  font-weight: 700;
  color: var(--brand-primary);
  line-height: 1;
}
.loop-step-title {
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary);
}
.loop-step-desc {
  font-size: 12px;
  color: var(--text-muted);
  line-height: 1.5;
}
.loop-arrow {
  position: absolute;
  right: -14px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--brand-primary);
  font-size: 18px;
  font-weight: 700;
  z-index: 1;
  background: var(--bg-surface);
  padding: 0 4px;
}
.loop-feedback {
  text-align: center;
  font-size: 12px;
  color: var(--text-muted);
  padding: 14px 0;
  border-top: 1px solid var(--border-subtle);
  margin: 0 16px;
}
.loop-feedback-icon {
  color: var(--brand-primary);
  font-size: 14px;
}
.report-btn {
  margin-left: 16px;
  padding: 6px 16px;
  border: 1px solid var(--brand-primary);
  border-radius: var(--radius-md);
  background: transparent;
  color: var(--brand-primary);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.2s;
}
.report-btn:hover:not(:disabled) {
  background: var(--brand-primary);
  color: #fff;
}
.report-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

/* ---- 报告筛选弹窗 ---- */
.report-modal-overlay {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.6);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}
.report-modal {
  background: var(--bg-panel, #161b22);
  border: 1px solid var(--border-color, #30363d);
  border-radius: 8px;
  width: 460px;
  max-width: 90vw;
  box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4);
}
.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 14px 20px;
  border-bottom: 1px solid var(--border-color, #30363d);
}
.modal-header h3 {
  margin: 0;
  font-size: 15px;
  color: var(--text-primary, #e6edf3);
}
.modal-close {
  background: none;
  border: none;
  color: var(--text-muted, #8b949e);
  font-size: 22px;
  cursor: pointer;
  line-height: 1;
  padding: 0 4px;
}
.modal-close:hover { color: var(--text-primary, #e6edf3); }
.modal-body {
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.form-row {
  display: flex;
  align-items: center;
  gap: 12px;
}
.form-row > label:first-child {
  width: 70px;
  font-size: 13px;
  color: var(--text-muted, #8b949e);
  flex-shrink: 0;
}
.radio-group {
  display: flex;
  gap: 16px;
}
.radio-item {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 13px;
  color: var(--text-primary, #e6edf3);
  cursor: pointer;
}
.form-select, .form-input {
  flex: 1;
  background: var(--bg-input, #0d1117);
  border: 1px solid var(--border-color, #30363d);
  border-radius: 4px;
  padding: 6px 10px;
  font-size: 13px;
  color: var(--text-primary, #e6edf3);
  outline: none;
}
.form-select:focus, .form-input:focus {
  border-color: var(--brand-primary, #2dd4bf);
}
.time-range {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1;
}
.time-range > span { color: var(--text-muted, #8b949e); }

/* 事件类型 combobox */
.event-combobox {
  position: relative;
  flex: 1;
}
.event-dropdown {
  position: absolute;
  top: 100%;
  left: 0;
  right: 0;
  margin-top: 4px;
  background: var(--bg-panel, #161b22);
  border: 1px solid var(--border-color, #30363d);
  border-radius: 4px;
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.4);
  max-height: 240px;
  overflow-y: auto;
  z-index: 10;
}
.event-option {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 8px 12px;
  cursor: pointer;
  font-size: 13px;
  border-bottom: 1px solid var(--border-color, #21262d);
}
.event-option:last-child { border-bottom: none; }
.event-option:hover {
  background: rgba(45, 212, 191, 0.1);
}
.event-name { color: var(--text-primary, #e6edf3); }
.event-count { color: var(--text-muted, #8b949e); font-size: 11px; }
.modal-footer {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  padding: 12px 20px;
  border-top: 1px solid var(--border-color, #30363d);
}
.modal-btn {
  padding: 6px 18px;
  font-size: 13px;
  border-radius: 4px;
  cursor: pointer;
  border: 1px solid var(--border-color, #30363d);
}
.modal-btn.cancel {
  background: transparent;
  color: var(--text-muted, #8b949e);
}
.modal-btn.cancel:hover:not(:disabled) {
  color: var(--text-primary, #e6edf3);
}
.modal-btn.confirm {
  background: var(--brand-primary, #2dd4bf);
  color: #0d1117;
  border-color: var(--brand-primary, #2dd4bf);
  font-weight: 600;
}
.modal-btn.confirm:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

/* 顶部报告按钮 */
.report-btn-top {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 22px;
  height: fit-content;
  align-self: center;
  background: linear-gradient(135deg, #2dd4bf 0%, #14b8a6 100%);
  color: #0d1117;
  border: none;
  border-radius: 8px;
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
  transition: all 0.2s;
  box-shadow: 0 4px 12px rgba(45, 212, 191, 0.35);
}
.report-btn-top svg {
  width: 18px;
  height: 18px;
}
.report-btn-top:hover {
  transform: translateY(-2px);
  box-shadow: 0 6px 18px rgba(45, 212, 191, 0.55);
}
.report-btn-top:disabled {
  opacity: 0.5;
  cursor: not-allowed;
  transform: none;
}

/* ---- Section 4: 威胁表格 ---- */
.table-wrap {
  padding: 8px 8px 12px;
}
.threat-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.threat-table thead th {
  text-align: left;
  padding: 10px 12px;
  background: var(--bg-surface-2);
  color: var(--text-muted);
  font-weight: 600;
  font-size: 12px;
  letter-spacing: 0.04em;
  border-bottom: 1px solid var(--border-subtle);
}
.threat-table tbody td {
  padding: 11px 12px;
  color: var(--text-primary);
  border-bottom: 1px solid var(--border-subtle);
}
.threat-table tbody tr {
  transition: background 0.15s;
}
.threat-table tbody tr:hover {
  background: var(--bg-hover);
}
.src-ip {
  color: var(--brand-primary);
}
.empty-row {
  text-align: center;
  color: var(--text-muted);
  padding: 28px 0;
}

/* ---- Section 5: 威胁预测 ---- */
.predict-header-right {
  display: flex;
  align-items: center;
  gap: 12px;
}
.predict-engine {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--text-secondary);
}
.predict-body {
  display: grid;
  grid-template-columns: 3fr 2fr;
  gap: 16px;
  padding: 16px;
}
.predict-chart {
  height: 320px;
}
.predict-rank-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 14px;
}
.predict-rank-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--text-primary);
}
.predict-rank-list {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.threat-item {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.threat-item-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.threat-name {
  font-size: 13px;
  color: var(--text-primary);
}
.threat-prob {
  font-family: var(--font-mono);
  font-size: 13px;
  font-weight: 700;
}
.threat-bar {
  height: 6px;
  background: var(--bg-surface-2);
  border-radius: 9999px;
  overflow: hidden;
}
.threat-bar-fill {
  height: 100%;
  border-radius: 9999px;
  transition: width 0.4s ease;
}

/* ---- 响应式 ---- */
@media (max-width: 1100px) {
  .charts-grid {
    grid-template-columns: 1fr;
  }
  .predict-body {
    grid-template-columns: 1fr;
  }
}
</style>
