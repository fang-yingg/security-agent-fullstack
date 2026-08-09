<template>
  <div class="dqn-visual">
    <!-- ====== Section 1: KPI 指标卡片 ====== -->
    <div class="metric-row">
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-primary">{{ stats.memory_size }}</div>
        <div class="metric-foot">
          <span class="soc-label">经验池大小</span>
        </div>
      </div>
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-info">{{ stats.total_experiences }}</div>
        <div class="metric-foot">
          <span class="soc-label">累计经验数</span>
        </div>
      </div>
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-success">{{ (stats.success_rate * 100).toFixed(1) }}%</div>
        <div class="metric-foot">
          <span class="soc-label">执行成功率</span>
        </div>
      </div>
      <div class="soc-panel metric-card">
        <div class="soc-kpi kpi-warning">{{ stats.avg_reward.toFixed(2) }}</div>
        <div class="metric-foot">
          <span class="soc-label">平均奖励值</span>
        </div>
      </div>
    </div>

    <!-- ====== Section 2: Q值柱状图 + 奖励曲线 ====== -->
    <div class="panel-row">
      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">DQN Q值分布</span>
          <span class="soc-caption">典型场景下4个动作的Q值对比</span>
        </div>
        <div class="chart-body">
          <div v-if="loading" class="chart-loading">加载中…</div>
          <div ref="qChartRef" class="chart-canvas"></div>
        </div>
      </div>

      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">奖励曲线</span>
          <span class="soc-caption">最近 100 次经验奖励</span>
        </div>
        <div class="chart-body">
          <div v-if="loading" class="chart-loading">加载中…</div>
          <div ref="rewardChartRef" class="chart-canvas"></div>
        </div>
      </div>
    </div>

    <!-- ====== Section 3: 动作分布 + 最近经验表 ====== -->
    <div class="panel-row">
      <div class="soc-panel chart-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">动作分布</span>
          <span class="soc-caption">累计经验按动作统计</span>
        </div>
        <div class="chart-body">
          <div ref="actionChartRef" class="chart-canvas"></div>
        </div>
      </div>

      <div class="soc-panel table-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">最近经验记录</span>
          <span class="soc-caption">共 {{ rewardHistory.length }} 条</span>
        </div>
        <div class="table-wrap">
          <table class="soc-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>时间</th>
                <th>事件类型</th>
                <th>风险等级</th>
                <th>动作</th>
                <th>奖励</th>
                <th>成功</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in recentRewards" :key="row.id">
                <td class="font-mono">#{{ row.id }}</td>
                <td class="font-mono">{{ row.create_time }}</td>
                <td>{{ row.event_type }}</td>
                <td>
                  <span :class="levelBadge(row.risk_level)">{{ row.risk_level }}</span>
                </td>
                <td>{{ row.action }}</td>
                <td class="font-mono" :class="row.reward >= 0 ? 'reward-pos' : 'reward-neg'">
                  {{ row.reward.toFixed(2) }}
                </td>
                <td>
                  <span :class="row.success ? 'soc-badge soc-badge-success' : 'soc-badge soc-badge-error'">
                    {{ row.success ? '成功' : '失败' }}
                  </span>
                </td>
              </tr>
              <tr v-if="recentRewards.length === 0">
                <td colspan="7" class="empty-row">暂无经验数据</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import * as echarts from 'echarts'
import axios from 'axios'

interface QValueScene {
  label: string
  state: number[]
  q_values: number[]
  best_action_idx: number
  best_action_name: string
}

interface DqnStats {
  memory_size: number
  total_experiences: number
  success_count: number
  success_rate: number
  avg_reward: number
  action_distribution: { action: string; count: number }[]
  online_exp_count_since_save: number
  recent_rewards: number[]
}

interface RewardHistoryItem {
  id: number
  event_type: string
  risk_level: string
  action: string
  reward: number
  success: boolean
  threat_eliminated: boolean
  create_time: string
}

const api = axios.create({ baseURL: '/api/v1', timeout: 10000 })

const loading = ref(true)
const qScenes = ref<QValueScene[]>([])
const actionNames = ref<string[]>([])
const stats = ref<DqnStats>({
  memory_size: 0,
  total_experiences: 0,
  success_count: 0,
  success_rate: 0,
  avg_reward: 0,
  action_distribution: [],
  online_exp_count_since_save: 0,
  recent_rewards: [],
})
const rewardHistory = ref<RewardHistoryItem[]>([])

const qChartRef = ref<HTMLElement | null>(null)
const rewardChartRef = ref<HTMLElement | null>(null)
const actionChartRef = ref<HTMLElement | null>(null)
let qChart: echarts.ECharts | null = null
let rewardChart: echarts.ECharts | null = null
let actionChart: echarts.ECharts | null = null

const recentRewards = computed(() => rewardHistory.value.slice(-10).reverse())

function levelBadge(level: string): string {
  if (level === '高危') return 'soc-badge soc-badge-error'
  if (level === '中危') return 'soc-badge soc-badge-warning'
  return 'soc-badge soc-badge-info'
}

async function refreshData() {
  try {
    const [qRes, statsRes, historyRes] = await Promise.all([
      api.get('/dqn/q-values'),
      api.get('/dqn/experience-stats'),
      api.get('/dqn/reward-history'),
    ])
    const qData = qRes.data?.data || {}
    qScenes.value = qData.scenes || []
    actionNames.value = qData.action_names || []
    stats.value = statsRes.data?.data || stats.value
    rewardHistory.value = historyRes.data?.data?.history || []
  } catch (e) {
    console.error('获取DQN可视化数据失败', e)
  }
}

function initQChart() {
  if (!qChartRef.value || qScenes.value.length === 0) return
  qChart = echarts.init(qChartRef.value)
  const labels = qScenes.value.map(s => s.label)
  const series = actionNames.value.map((name, idx) => ({
    name,
    type: 'bar',
    data: qScenes.value.map(s => s.q_values[idx] || 0),
    itemStyle: { borderRadius: [4, 4, 0, 0] },
  }))
  qChart.setOption({
    grid: { left: 50, right: 20, top: 50, bottom: 50 },
    legend: { top: 10, textStyle: { color: '#a3b1c6' } },
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    xAxis: {
      type: 'category', data: labels,
      axisLabel: { color: '#a3b1c6', fontSize: 11, rotate: 15 },
      axisLine: { lineStyle: { color: '#1a2540' } },
    },
    yAxis: {
      type: 'value', name: 'Q值',
      axisLabel: { color: '#a3b1c6' },
      splitLine: { lineStyle: { color: '#1a2540' } },
    },
    series,
  })
}

function initRewardChart() {
  if (!rewardChartRef.value) return
  rewardChart = echarts.init(rewardChartRef.value)
  const rewards = stats.value.recent_rewards
  rewardChart.setOption({
    grid: { left: 50, right: 20, top: 30, bottom: 40 },
    tooltip: { trigger: 'axis' },
    xAxis: {
      type: 'category', data: rewards.map((_, i) => i + 1),
      axisLabel: { color: '#a3b1c6' },
      axisLine: { lineStyle: { color: '#1a2540' } },
    },
    yAxis: {
      type: 'value', name: '奖励',
      axisLabel: { color: '#a3b1c6' },
      splitLine: { lineStyle: { color: '#1a2540' } },
    },
    series: [{
      type: 'line', data: rewards, smooth: true,
      symbol: 'circle', symbolSize: 6,
      lineStyle: { width: 2, color: '#0ea5e9' },
      itemStyle: { color: '#0ea5e9' },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(14, 165, 233, 0.4)' },
          { offset: 1, color: 'rgba(14, 165, 233, 0.02)' },
        ]),
      },
    }],
  })
}

function initActionChart() {
  if (!actionChartRef.value) return
  actionChart = echarts.init(actionChartRef.value)
  const dist = stats.value.action_distribution
  actionChart.setOption({
    grid: { left: 50, right: 20, top: 30, bottom: 40 },
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    xAxis: {
      type: 'category',
      data: dist.map(d => d.action),
      axisLabel: { color: '#a3b1c6', fontSize: 11, rotate: 15 },
      axisLine: { lineStyle: { color: '#1a2540' } },
    },
    yAxis: {
      type: 'value', name: '次数',
      axisLabel: { color: '#a3b1c6' },
      splitLine: { lineStyle: { color: '#1a2540' } },
    },
    series: [{
      type: 'bar', data: dist.map(d => d.count),
      barWidth: '46%',
      itemStyle: {
        borderRadius: [4, 4, 0, 0],
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: '#a855f7' },
          { offset: 1, color: 'rgba(168, 85, 247, 0.12)' },
        ]),
      },
    }],
  })
}

function handleResize() {
  qChart?.resize()
  rewardChart?.resize()
  actionChart?.resize()
}

onMounted(async () => {
  window.addEventListener('resize', handleResize)
  await refreshData()
  loading.value = false
  await nextTick()
  initQChart()
  initRewardChart()
  initActionChart()
})

onUnmounted(() => {
  window.removeEventListener('resize', handleResize)
  qChart?.dispose()
  rewardChart?.dispose()
  actionChart?.dispose()
})
</script>

<style scoped>
.dqn-visual { padding: 16px; display: flex; flex-direction: column; gap: 16px; }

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
.chart-panel { display: flex; flex-direction: column; min-height: 360px; }
.chart-body { flex: 1; position: relative; min-height: 300px; }
.chart-canvas { width: 100%; height: 300px; }
.chart-loading {
  position: absolute; inset: 0;
  display: flex; align-items: center; justify-content: center;
  color: #a3b1c6; font-size: 14px;
}

.table-panel { display: flex; flex-direction: column; min-height: 360px; }
.table-wrap { flex: 1; overflow: auto; max-height: 320px; }
.soc-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.soc-table th {
  position: sticky; top: 0; background: #0f1525;
  color: #a3b1c6; font-weight: 500; text-align: left;
  padding: 8px; border-bottom: 1px solid #1a2540;
}
.soc-table td {
  padding: 8px; border-bottom: 1px solid #1a2540; color: #e2e8f0;
}
.soc-table tr:hover td { background: rgba(14, 165, 233, 0.05); }

.font-mono { font-family: 'JetBrains Mono', monospace; }
.empty-row { text-align: center; color: #64748b; padding: 20px; }

.reward-pos { color: #10b981; }
.reward-neg { color: #ef4444; }

.soc-badge {
  display: inline-block; padding: 2px 8px; border-radius: 4px;
  font-size: 11px; font-weight: 500;
}
.soc-badge-success { background: rgba(16, 185, 129, 0.15); color: #10b981; }
.soc-badge-error { background: rgba(239, 68, 68, 0.15); color: #ef4444; }
.soc-badge-warning { background: rgba(245, 158, 11, 0.15); color: #f59e0b; }
.soc-badge-info { background: rgba(14, 165, 233, 0.15); color: #0ea5e9; }
</style>
