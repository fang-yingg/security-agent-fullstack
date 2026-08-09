/**
 * 测试控制台 API 客户端
 * 仅用于测试/验收阶段：运行时配置切换、训练日志查询、环境重置
 */
import { api } from './index'
import type { ApiResponse } from './types'

// ====== 类型定义 ======

export interface RuntimeConfig {
  run_mode: string
  simulate_llm: boolean
  llm_mode_label: string
  llm_provider: string
  llm_model_name: string
  llm_api_key_configured: boolean
  llm_traffic_enabled: boolean
  llm_traffic_ratio: number
  evolve_train_threshold: number
  evolve_min_train_samples: number
  evolve_daily_train_time: string
  evolve_scheduler_interval: number
  model_ready: boolean
  model_samples: number
  model_last_trained: string
}

export interface ConfigUpdateRequest {
  simulate_llm?: boolean
  evolve_train_threshold?: number
  llm_traffic_enabled?: boolean
}

export interface TrainingLog {
  id: number
  source: string
  status: string
  scheduled_for: string
  total_samples: number
  new_samples: number
  sample_max_id: number
  started_at: string
  finished_at: string
  duration_ms: number
  message: string
}

export interface TrainingLogsResponse {
  logs: TrainingLog[]
  total: number
  stats: { success: number; failed: number; skipped: number; running: number }
  avg_duration_ms: number
}

// ====== API 函数 ======

export async function apiGetRuntimeConfig(): Promise<RuntimeConfig> {
  const res = await api.get<ApiResponse<RuntimeConfig>>('/admin/config')
  return res.data.data as RuntimeConfig
}

export async function apiUpdateRuntimeConfig(data: ConfigUpdateRequest): Promise<{ changed: string[] }> {
  const res = await api.post<ApiResponse<{ changed: string[] }>>('/admin/config', data)
  return res.data.data as { changed: string[] }
}

export async function apiGetTrainingLogs(limit = 50): Promise<TrainingLogsResponse> {
  const res = await api.get<ApiResponse<TrainingLogsResponse>>('/admin/training-logs', { params: { limit } })
  return res.data.data as TrainingLogsResponse
}

export async function apiResetSamples(): Promise<{ deleted_samples: number }> {
  const res = await api.post<ApiResponse<{ deleted_samples: number }>>('/admin/reset-samples', { confirm: true })
  return res.data.data as { deleted_samples: number }
}

export async function apiResetModel(): Promise<{ deleted_files: string[] }> {
  const res = await api.post<ApiResponse<{ deleted_files: string[] }>>('/admin/reset-model', { confirm: true })
  return res.data.data as { deleted_files: string[] }
}

// ====== 日志清理 ======

export interface LogTableStat {
  label: string
  count: number
}

export interface LogStatsResponse {
  tables: Record<string, LogTableStat>
  total: number
}

export interface ClearLogsResult {
  deleted: Record<string, { label: string; count?: number; error?: string }>
  total: number
}

export async function apiGetLogStats(): Promise<LogStatsResponse> {
  const res = await api.get<ApiResponse<LogStatsResponse>>('/admin/log-stats')
  return res.data.data as LogStatsResponse
}

export async function apiClearLogs(targets: string[]): Promise<ClearLogsResult> {
  const res = await api.post<ApiResponse<ClearLogsResult>>('/admin/clear-logs', { targets, confirm: true })
  return res.data.data as ClearLogsResult
}

// ====== LLM Provider 配置切换 ======

export interface LLMPreset {
  label: string
  llm_base_url: string
  llm_model_name: string
  llm_provider_type: string
  llm_api_key_masked: string
  llm_api_key_configured: boolean
}

export interface LLMPresetsResponse {
  presets: Record<string, LLMPreset>
  current: {
    llm_api_key: string
    llm_base_url: string
    llm_model_name: string
    llm_provider_type: string
    simulate_llm: boolean
    llm_api_key_masked: string
  }
}

export interface LLMSwitchResult {
  provider: string
  label: string
  llm_base_url: string
  llm_model_name: string
  llm_api_key_masked: string
  simulate_llm: boolean
}

export interface LLMTestResult {
  status: string
  model: string
  reply: string
  latency_ms: number
}

export async function apiGetLLMPresets(): Promise<LLMPresetsResponse> {
  const res = await api.get<ApiResponse<LLMPresetsResponse>>('/admin/llm-presets')
  return res.data.data as LLMPresetsResponse
}

export async function apiSwitchLLMProvider(provider: string, apiKey?: string): Promise<LLMSwitchResult> {
  const res = await api.post<ApiResponse<LLMSwitchResult>>('/admin/llm-switch-provider', {
    provider,
    api_key: apiKey || undefined,
  })
  return res.data.data as LLMSwitchResult
}

export async function apiTestLLMConnection(prompt: string): Promise<LLMTestResult> {
  const res = await api.post<ApiResponse<LLMTestResult>>('/admin/llm-test', { test_prompt: prompt })
  return res.data.data as LLMTestResult
}
