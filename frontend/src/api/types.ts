/**
 * API 类型定义
 * 对齐 docs/openapi.yaml 后端接口契约
 * 所有接口的请求/响应类型在此统一定义
 */

// ====== 通用响应包装 ======

/** 后端统一响应格式 */
export interface ApiResponse<T = unknown> {
  code: number
  msg?: string
  data?: T
}

// ====== 大屏 / Dashboard ======

/** 态势总览 KPI 摘要 */
export interface DashboardSummary {
  total: number
  high: number
  mid: number
  ban: number
  chain: number
}

/** 日志记录 */
export interface LogItem {
  id: number
  log_type: string
  event_type: string
  src_ip: string
  dst_ip: string
  level: '高危' | '中危' | '低危'
  event_time: string
  atck_code: string
  status: '已处置' | '处理中' | '待处理'
}

/** 日志详情 - 五元闭环单步状态 */
export interface PipelineStep {
  status: 'done' | 'waiting' | 'skipped'
  [key: string]: unknown
}

/** 日志详情 - 五元闭环完整数据 */
export interface LogDetail {
  id: number
  log_type: string
  raw_content: string
  src_ip: string
  dst_ip: string
  event_type: string
  level: '高危' | '中危' | '低危'
  event_time: string
  atck_code: string
  atck_name: string
  status: '已处置' | '已决策' | '待处理'
  pipeline: {
    perception: PipelineStep & {
      attack_tag: string
      level: string
      event_time: string
    }
    cognition: PipelineStep & {
      atck_code: string
      tactic: string
      llm_used: boolean
    }
    decision: PipelineStep & {
      action: string
      policy_info: string
      channel: string
      q_value: number
    }
    execution: PipelineStep & {
      action: string
      result: string
    }
    evolution: PipelineStep & {
      label: string
    }
  }
}

/** 事件类型统计 */
export interface EventTypeItem {
  name: string
  count: number
}

/** 攻击链节点 */
export interface AttackChainNode {
  id: string
  label: string
  ip: string
  attack_type: string
}

/** 攻击链边 */
export interface AttackChainEdge {
  source: string
  target: string
  label: string
}

/** 攻击链图数据 */
export interface AttackChain {
  nodes: AttackChainNode[]
  edges: AttackChainEdge[]
}

/** 风险等级分布 */
export interface RiskDistribution {
  categories: string[]
  values: number[]
}

/** 封禁 IP 类型统计 */
export interface BanIpType {
  name: string
  value: number
}

/** 24h 攻击趋势数据点 */
export interface AttackTrendPoint {
  hour: string
  count: number
}

/** ATT&CK 技术分布 */
export interface AtckTechnique {
  code: string
  name: string
  count: number
  level: '高危' | '中危' | '低危'
}

/** 威胁预测数据 */
export interface ThreatPrediction {
  historical: AttackTrendPoint[]
  predicted: AttackTrendPoint[]
  predictedUpper: AttackTrendPoint[]
  predictedLower: AttackTrendPoint[]
  threatRanking: { name: string; probability: number }[]
  estimatedCount: number
}

// ====== 采集 / Collect ======

/** 采集器状态 */
export interface CollectorStatus {
  status: 'running' | 'stopped' | 'error'
  collector_type: string
  collect_rate?: number
  total_logs?: number
}

/** 日志上报请求 */
export interface CollectLogRequest {
  log_type: string
  raw_content: string
  src_ip: string
  dst_ip: string
}

// ====== 决策 / Decide ======

/** 决策统计 */
export interface DecisionStats {
  total: number
  autoHandled: number
  manualIntervention: number
  successRate: number
}

/** 五元链路回放 — 感知步骤 */
export interface ChainStepPerception {
  step: '01'
  title: '感知'
  description: string
  src_ip: string
  dst_ip: string
  event_time: string
  status: string
}

/** 五元链路回放 — 认知步骤 */
export interface ChainStepCognition {
  step: '02'
  title: '认知'
  description: string
  atck_code: string
  attack_desc: string
  status: string
}

/** 五元链路回放 — 决策步骤 */
export interface ChainStepDecision {
  step: '03'
  title: '决策'
  description: string
  action: string
  risk_level: '高危' | '中危' | '低危'
  q_value: number
  status: string
}

/** 五元链路回放 — 执行步骤 */
export interface ChainStepExecution {
  step: '04'
  title: '执行'
  description: string
  result: string
  blacklisted: boolean
  status: string
}

/** 五元链路回放 — 进化步骤 */
export interface ChainStepEvolution {
  step: '05'
  title: '进化'
  description: string
  sample_id: number
  label: string
  status: string
}

/** 五元链路回放完整数据 */
export interface ChainReplay {
  caseId: string
  attackType: string
  perception: ChainStepPerception
  cognition: ChainStepCognition
  decision: ChainStepDecision
  execution: ChainStepExecution
  evolution: ChainStepEvolution
}

/** 决策记录 */
export interface DecisionRecord {
  id: number
  src_ip: string
  risk_level: '高危' | '中危' | '低危'
  suggest_action: string
  policy_info: string
  create_time: string
  status: '已撤销' | '未撤销'
  final_layer?: string
  dqn_used?: number
  evolved_used?: number
  shallow_hit?: number
  deep_used?: number
}

/** 决策回滚结果 */
export interface DecisionRollbackResult {
  decision_id: number
  snapshot_id: number | null
  status: string
  success: boolean
  changed: boolean
  message: string
}

/** 全链路自动处理结果 */
export interface AutoRunResult {
  execution_id: string
  attack_id: number
  cognition: {
    atck_code: string
    desc: string
  }
  decision: {
    action: string
    risk_level: string
  }
  execute: {
    result: string
    msg: string
    status: string
    snapshot_id: number | null
    changed: boolean
    attempt_count: number
    max_attempts: number
  }
}

// ====== 进化 / Evolve ======

/** 模型指标 */
export interface ModelMetrics {
  accuracy: number
  epochs: number
  loss: number
  totalSamples: number
  accuracyTrend: number
  lossTrend: number
  sampleTrend: number
}

/** 样本统计 */
export interface SampleStat {
  categories: string[]
  values: number[]
}

/** 训练状态 */
export interface TrainingStatus {
  ready: boolean
  currentSamples: number
  threshold: number
  lastTrainingTime: string
  status: '就绪' | '训练中' | '未就绪'
}

/** 进化样本 */
export interface EvolveSample {
  id: number
  label: string
  content: string
  create_time: string
}

/** 进化统计响应 */
export interface EvolveStat {
  total: number
  samples: EvolveSample[]
}

/** 模型评估 (混淆矩阵 + F1) */
export interface ModelEvaluation {
  available: boolean
  labels: string[]
  matrix: number[][]
  f1_per_class: Record<string, number>
  f1_macro: number
  f1_weighted: number
  train_count: number
  test_count: number
  reason?: string
}

// ====== 系统 / System ======

/** 健康检查 */
export interface HealthCheck {
  status: string
  run_mode: string
  llm_mode: string       // real 真实API / simulate 仿真
  evolve_ready: boolean   // 进化模型是否已就绪
  evolve_samples: number  // 当前样本数
}
