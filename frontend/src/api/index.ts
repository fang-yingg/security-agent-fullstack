/**
 * API 服务层
 *
 * 特性：
 * - 全部接口带 TypeScript 类型标注
 * - 通过环境变量 VITE_USE_MOCK 控制 mock/真实数据
 * - 后端联调时设 VITE_USE_MOCK=false 即可切换真实 API
 * - 统一错误处理 + 响应数据提取
 *
 * 用法：
 *   import { apiGetSummary, apiGetLogs } from '@/api'
 *   const summary = await apiGetSummary()  // 返回 DashboardSummary
 */

import axios from 'axios'
import type { AxiosResponse } from 'axios'
import { setupMockAdapter, isMockEnabled } from './mock-adapter'
import { EXECUTE_STATUS_CLIENT } from './execute-status'
import type {
  ApiResponse,
  DashboardSummary,
  LogItem,
  LogDetail,
  EventTypeItem,
  AttackChain,
  RiskDistribution,
  BanIpType,
  AttackTrendPoint,
  AtckTechnique,
  ThreatPrediction,
  CollectorStatus,
  CollectLogRequest,
  DecisionStats,
  ChainReplay,
  DecisionRecord,
  DecisionRollbackResult,
  AutoRunResult,
  ModelMetrics,
  SampleStat,
  TrainingStatus,
  EvolveStat,
  ModelEvaluation,
  HealthCheck,
} from './types'

// ====== Axios 实例 ======

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 10000,
})

const AUTO_RUN_TIMEOUT_MS = 120_000

// 安装 mock 适配器（仅 mock 模式生效）
setupMockAdapter(api)

// 请求拦截器
api.interceptors.request.use(
  (config) => {
    if (isMockEnabled()) {
      config.headers['X-Mock-Mode'] = 'true'
    }
    // 注入 Admin API Key (用于测试控制台鉴权)
    const apiKey = import.meta.env.VITE_ADMIN_API_KEY
    if (apiKey) {
      config.headers['X-API-Key'] = apiKey
    }
    return config
  },
  (error) => Promise.reject(error),
)

// 响应拦截器 — 统一提取 data
api.interceptors.response.use(
  (response: AxiosResponse<ApiResponse>) => {
    return response
  },
  (error) => {
    console.error('[API Error]', error.message)
    return Promise.reject(error)
  },
)

// ====== 辅助函数 ======

/** 从响应中提取业务数据 */
function extractData<T>(response: AxiosResponse<ApiResponse<T>>): T {
  const body = response.data
  if (body.code !== 200) {
    throw new Error(body.msg || 'API 返回错误')
  }
  return body.data as T
}

// ====== 大屏 / Dashboard ======

/** 态势总览 KPI 摘要 */
export async function apiGetSummary(): Promise<DashboardSummary> {
  const res = await api.get<ApiResponse<DashboardSummary>>('/dashboard/summary')
  return extractData(res)
}

/** 日志列表 */
export async function apiGetLogs(): Promise<LogItem[]> {
  const res = await api.get<ApiResponse<LogItem[]>>('/dashboard/logs')
  return extractData(res)
}

/** 日志详情列表 (含五元闭环完整数据) */
export async function apiGetLogsDetail(params?: {
  limit?: number
  event_type?: string
  level?: string
  keyword?: string
}): Promise<LogDetail[]> {
  const res = await api.get<ApiResponse<LogDetail[]>>('/dashboard/logs/detail', { params })
  return extractData(res)
}

/** 获取所有事件类型 (动态) */
export async function apiGetEventTypes(): Promise<EventTypeItem[]> {
  const res = await api.get<ApiResponse<EventTypeItem[]>>('/dashboard/event-types')
  return extractData(res)
}

/** 攻击链图数据 */
export async function apiGetAttackChain(): Promise<AttackChain> {
  const res = await api.get<ApiResponse<AttackChain>>('/dashboard/attack-chain')
  return extractData(res)
}

/** 风险等级分布 */
export async function apiGetRiskDistribution(): Promise<RiskDistribution> {
  const res = await api.get<ApiResponse<RiskDistribution>>('/dashboard/risk-distribution')
  return extractData(res)
}

/** 封禁 IP 类型统计 */
export async function apiGetBanIpTypes(): Promise<BanIpType[]> {
  const res = await api.get<ApiResponse<BanIpType[]>>('/dashboard/ban-ip-types')
  return extractData(res)
}

/** 24h 攻击趋势 */
export async function apiGetAttackTrend(): Promise<AttackTrendPoint[]> {
  const res = await api.get<ApiResponse<AttackTrendPoint[]>>('/dashboard/attack-trend')
  return extractData(res)
}

/** ATT&CK 技术分布 */
export async function apiGetAtckTechniques(): Promise<AtckTechnique[]> {
  const res = await api.get<ApiResponse<AtckTechnique[]>>('/dashboard/atck-techniques')
  return extractData(res)
}

/** 威胁预测 */
export async function apiGetThreatPrediction(): Promise<ThreatPrediction> {
  const res = await api.get<ApiResponse<ThreatPrediction>>('/dashboard/threat-prediction')
  return extractData(res)
}

// ====== 采集 / Collect ======

/** 采集器状态 */
export async function apiCollectorStatus(): Promise<CollectorStatus> {
  const res = await api.get<ApiResponse<CollectorStatus>>('/collect/status')
  return extractData(res)
}

/** 日志上报 */
export async function apiCollectLog(data: CollectLogRequest): Promise<{ received: boolean }> {
  const res = await api.post<ApiResponse<{ received: boolean }>>('/collect', data)
  return extractData(res)
}

// ====== 决策 / Decide ======

/** 决策统计 */
export async function apiGetDecisionStats(): Promise<DecisionStats> {
  const res = await api.get<ApiResponse<DecisionStats>>('/dashboard/decision-stats')
  return extractData(res)
}

/** 五元链路回放 */
export async function apiGetChainReplay(): Promise<ChainReplay> {
  const res = await api.get<ApiResponse<ChainReplay>>('/dashboard/chain-replay')
  return extractData(res)
}

/** 决策记录列表 */
export async function apiGetDecisionList(): Promise<DecisionRecord[]> {
  const res = await api.get<ApiResponse<DecisionRecord[]>>('/decide/list')
  return extractData(res)
}

/** 按决策记录撤销防火墙规则 */
export async function apiDecideRollback(
  decisionId: number,
): Promise<DecisionRollbackResult> {
  const res = await api.post<ApiResponse<DecisionRollbackResult>>(
    `/decide/rollback/${decisionId}`,
  )
  return extractData(res)
}

/** 全链路自动处理 */
export async function apiAutoRun(attackId: number): Promise<AutoRunResult> {
  const res = await api.get<ApiResponse<AutoRunResult>>(
    `/decide/run/${attackId}`,
    { timeout: AUTO_RUN_TIMEOUT_MS },
  )
  const result = extractData(res)
  if (isMockEnabled()) {
    await EXECUTE_STATUS_CLIENT.scheduleMockSequence({
      executionId: result.execution_id,
      attackId,
      action: result.decision.action,
    })
  }
  return result
}

// ====== 进化 / Evolve ======

/** 进化样本统计 */
export async function apiGetEvolveStat(): Promise<EvolveStat> {
  const res = await api.get<ApiResponse<EvolveStat>>('/evolve/stat')
  return extractData(res)
}

/** 模型指标 */
export async function apiGetModelMetrics(): Promise<ModelMetrics> {
  const res = await api.get<ApiResponse<ModelMetrics>>('/evolve/metrics')
  return extractData(res)
}

/** 样本类型统计 */
export async function apiGetSampleStat(): Promise<SampleStat> {
  const res = await api.get<ApiResponse<SampleStat>>('/evolve/sample-stat')
  return extractData(res)
}

/** 训练状态 */
export async function apiGetTrainingStatus(): Promise<TrainingStatus> {
  const res = await api.get<ApiResponse<TrainingStatus>>('/evolve/training-status')
  return extractData(res)
}

/** 触发增量训练 */
export async function apiTriggerTrain(): Promise<{ triggered: boolean }> {
  const res = await api.post<ApiResponse<{ triggered: boolean }>>('/evolve/train')
  return extractData(res)
}

/** 模型评估: 混淆矩阵 + F1-Score */
export async function apiGetModelEvaluation(): Promise<ModelEvaluation> {
  const res = await api.get<ApiResponse<ModelEvaluation>>('/evolve/evaluation')
  return extractData(res)
}

// ====== 系统 / System ======

/** 生成安全复盘报告 (支持筛选和格式选择) */
export async function apiGenerateReport(params?: {
  fmt?: 'md' | 'html'
  limit?: number
  start_time?: string
  end_time?: string
  event_types?: string
}): Promise<{ filename: string; path: string }> {
  const res = await api.post<ApiResponse<{ filename: string; path: string }>>(
    '/report/generate',
    null,
    { params, timeout: 120_000 },
  )
  return extractData(res)
}

/** 健康检查（/api/health 直接返回字段，无 ApiResponse 包装） */
export async function apiHealthCheck(): Promise<HealthCheck> {
  const res = await api.get<HealthCheck>('/api/health', { baseURL: '' })
  return res.data
}

// ====== 导出 ======

export { api }
export * from './types'
export * from './execute-status'
export * from './decision-log'
