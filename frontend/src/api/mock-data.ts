/**
 * Mock 数据 — 全部端点的模拟返回
 * 数据与设计稿保持一致，后端联调时关闭 mock 即可切换真实数据
 */

import type {
  DashboardSummary,
  LogItem,
  AttackChain,
  RiskDistribution,
  BanIpType,
  AttackTrendPoint,
  AtckTechnique,
  ThreatPrediction,
  CollectorStatus,
  DecisionStats,
  ChainReplay,
  DecisionRecord,
  AutoRunResult,
  ModelMetrics,
  SampleStat,
  TrainingStatus,
  EvolveSample,
  HealthCheck,
} from './types'

// ====== 大屏 / Dashboard ======

export const mockDashboardSummary: DashboardSummary = {
  total: 121,
  high: 8,
  mid: 15,
  ban: 39,
  chain: 3,
}

export const mockLogs: LogItem[] = [
  { id: 1, log_type: 'auth', event_type: 'SSH暴力破解', src_ip: '192.168.1.100', dst_ip: '10.0.0.5', level: '高危', event_time: '15:28:42', atck_code: 'T1110', status: '已处置' },
  { id: 2, log_type: 'network', event_type: '端口扫描', src_ip: '10.0.0.23', dst_ip: '10.0.0.5', level: '中危', event_time: '15:25:18', atck_code: 'T1046', status: '已处置' },
  { id: 3, log_type: 'network', event_type: '恶意外联', src_ip: '172.16.0.8', dst_ip: '8.8.8.8', level: '高危', event_time: '15:22:05', atck_code: 'T1021', status: '处理中' },
  { id: 4, log_type: 'auth', event_type: '异常登录', src_ip: '192.168.1.55', dst_ip: '10.0.0.5', level: '中危', event_time: '15:18:33', atck_code: 'T1078', status: '已处置' },
  { id: 5, log_type: 'system', event_type: '命令执行', src_ip: '10.0.0.99', dst_ip: '10.0.0.5', level: '高危', event_time: '15:15:21', atck_code: 'T1059', status: '待处理' },
  { id: 6, log_type: 'network', event_type: '网络嗅探', src_ip: '172.16.0.3', dst_ip: '10.0.0.0/24', level: '低危', event_time: '15:12:47', atck_code: 'T1040', status: '已处置' },
  { id: 7, log_type: 'auth', event_type: 'SSH暴力破解', src_ip: '192.168.1.200', dst_ip: '10.0.0.5', level: '高危', event_time: '15:10:33', atck_code: 'T1110', status: '已处置' },
  { id: 8, log_type: 'network', event_type: '端口扫描', src_ip: '10.0.0.45', dst_ip: '10.0.0.5', level: '低危', event_time: '15:08:12', atck_code: 'T1046', status: '已处置' },
  { id: 9, log_type: 'auth', event_type: '异常登录', src_ip: '192.168.1.88', dst_ip: '10.0.0.5', level: '中危', event_time: '15:05:55', atck_code: 'T1078', status: '已处置' },
  { id: 10, log_type: 'network', event_type: '恶意外联', src_ip: '172.16.0.12', dst_ip: '185.220.101.1', level: '高危', event_time: '15:02:28', atck_code: 'T1021', status: '处理中' },
  { id: 11, log_type: 'system', event_type: '命令执行', src_ip: '10.0.0.77', dst_ip: '10.0.0.5', level: '中危', event_time: '14:58:44', atck_code: 'T1059', status: '已处置' },
  { id: 12, log_type: 'network', event_type: '网络嗅探', src_ip: '172.16.0.5', dst_ip: '10.0.0.0/24', level: '低危', event_time: '14:55:19', atck_code: 'T1040', status: '已处置' },
]

export const mockAttackChain: AttackChain = {
  nodes: [
    { id: 'n1', label: '攻击者', ip: '192.168.1.100', attack_type: 'SSH暴力破解' },
    { id: 'n2', label: '跳板机', ip: '10.0.0.5', attack_type: '命令执行' },
    { id: 'n3', label: '数据库', ip: '10.0.0.8', attack_type: '数据窃取' },
  ],
  edges: [
    { source: 'n1', target: 'n2', label: 'T1110' },
    { source: 'n2', target: 'n3', label: 'T1059' },
  ],
}

export const mockRiskDistribution: RiskDistribution = {
  categories: ['高危', '中危', '低危', '正常'],
  values: [8, 15, 23, 75],
}

export const mockBanIpTypes: BanIpType[] = [
  { name: 'SSH暴力破解', value: 18 },
  { name: '端口扫描', value: 12 },
  { name: '恶意外联', value: 6 },
  { name: '异常登录', value: 3 },
]

export const mockAttackTrend: AttackTrendPoint[] = Array.from({ length: 24 }, (_, i) => ({
  hour: `${String(i).padStart(2, '0')}:00`,
  count: Math.floor(Math.random() * 12) + 1,
}))

export const mockAtckTechniques: AtckTechnique[] = [
  { code: 'T1110', name: '暴力破解', count: 18, level: '高危' },
  { code: 'T1046', name: '端口扫描', count: 12, level: '中危' },
  { code: 'T1021', name: '远程服务', count: 6, level: '高危' },
  { code: 'T1078', name: '有效账户', count: 5, level: '中危' },
  { code: 'T1059', name: '命令执行', count: 4, level: '高危' },
  { code: 'T1040', name: '网络嗅探', count: 2, level: '低危' },
]

export const mockThreatPrediction: ThreatPrediction = {
  historical: [
    { hour: '20:00', count: 3 }, { hour: '21:00', count: 5 }, { hour: '22:00', count: 2 },
    { hour: '23:00', count: 4 }, { hour: '00:00', count: 6 }, { hour: '01:00', count: 8 },
    { hour: '02:00', count: 5 }, { hour: '03:00', count: 3 }, { hour: '04:00', count: 2 },
    { hour: '05:00', count: 1 }, { hour: '06:00', count: 3 }, { hour: '07:00', count: 5 },
    { hour: '08:00', count: 7 }, { hour: '09:00', count: 10 }, { hour: '10:00', count: 8 },
    { hour: '11:00', count: 6 }, { hour: '12:00', count: 4 }, { hour: '13:00', count: 5 },
    { hour: '14:00', count: 7 }, { hour: '15:00', count: 9 }, { hour: '16:00', count: 12 },
    { hour: '17:00', count: 8 }, { hour: '18:00', count: 6 }, { hour: '19:00', count: 5 },
  ],
  predicted: [
    { hour: '20:00', count: 7 }, { hour: '21:00', count: 9 }, { hour: '22:00', count: 14 },
    { hour: '23:00', count: 11 }, { hour: '00:00', count: 8 }, { hour: '01:00', count: 6 },
  ],
  predictedUpper: [
    { hour: '20:00', count: 9 }, { hour: '21:00', count: 12 }, { hour: '22:00', count: 18 },
    { hour: '23:00', count: 14 }, { hour: '00:00', count: 10 }, { hour: '01:00', count: 8 },
  ],
  predictedLower: [
    { hour: '20:00', count: 5 }, { hour: '21:00', count: 6 }, { hour: '22:00', count: 10 },
    { hour: '23:00', count: 8 }, { hour: '00:00', count: 6 }, { hour: '01:00', count: 4 },
  ],
  threatRanking: [
    { name: 'SSH暴力破解', probability: 87 },
    { name: '端口扫描', probability: 64 },
    { name: '恶意外联', probability: 52 },
    { name: '命令执行', probability: 38 },
    { name: '异常登录', probability: 29 },
  ],
  estimatedCount: 14,
}

// ====== 采集 / Collect ======

export const mockCollectorStatus: CollectorStatus = {
  status: 'running',
  collector_type: 'Scapy 流量探针',
  collect_rate: 12.5,
  total_logs: 1247,
}

// ====== 决策 / Decide ======

export const mockDecisionStats: DecisionStats = {
  total: 47,
  autoHandled: 39,
  manualIntervention: 8,
  successRate: 94.2,
}

export const mockChainReplay: ChainReplay = {
  caseId: '#001',
  attackType: 'SSH暴力破解',
  perception: {
    step: '01',
    title: '感知',
    description: '采集到 SSH 暴力破解日志',
    src_ip: '192.168.1.100',
    dst_ip: '10.0.0.5',
    event_time: '15:28:42',
    status: '已采集',
  },
  cognition: {
    step: '02',
    title: '认知',
    description: 'LLM 分析 + ATT&CK 映射',
    atck_code: 'T1110',
    attack_desc: '暴力破解认证凭证',
    status: '已识别',
  },
  decision: {
    step: '03',
    title: '决策',
    description: 'DQN 推理 → 封禁IP',
    action: '封禁IP',
    risk_level: '高危',
    q_value: 0.87,
    status: '已决策',
  },
  execution: {
    step: '04',
    title: '执行',
    description: '自动封禁 → 黑名单入库',
    result: 'success',
    blacklisted: true,
    status: '已执行',
  },
  evolution: {
    step: '05',
    title: '进化',
    description: '样本入库 → 增量训练池',
    sample_id: 156,
    label: 'brute_force',
    status: '已存档',
  },
}

export const mockDecisionRecords: DecisionRecord[] = [
  { id: 1, src_ip: '192.168.1.100', risk_level: '高危', suggest_action: '封禁IP', policy_info: 'DQN: q=0.87', create_time: '15:28:42', status: '未撤销' },
  { id: 2, src_ip: '10.0.0.23', risk_level: '中危', suggest_action: '限流监控', policy_info: 'DQN: q=0.62', create_time: '15:25:18', status: '未撤销' },
  { id: 3, src_ip: '172.16.0.8', risk_level: '高危', suggest_action: '隔离主机', policy_info: 'DQN: q=0.91', create_time: '15:22:05', status: '未撤销' },
  { id: 4, src_ip: '192.168.1.55', risk_level: '中危', suggest_action: '持续监控', policy_info: 'DQN: q=0.55', create_time: '15:18:33', status: '未撤销' },
  { id: 5, src_ip: '10.0.0.99', risk_level: '高危', suggest_action: '封禁IP', policy_info: 'DQN: q=0.83', create_time: '15:15:21', status: '未撤销' },
  { id: 6, src_ip: '172.16.0.3', risk_level: '低危', suggest_action: '仅记录', policy_info: '规则表', create_time: '15:12:47', status: '未撤销' },
  { id: 7, src_ip: '192.168.1.200', risk_level: '高危', suggest_action: '封禁IP', policy_info: 'DQN: q=0.89', create_time: '15:10:33', status: '未撤销' },
  { id: 8, src_ip: '10.0.0.45', risk_level: '低危', suggest_action: '仅记录', policy_info: '规则表', create_time: '15:08:12', status: '未撤销' },
]

export const mockAutoRunResult: AutoRunResult = {
  execution_id: 'mock-template',
  attack_id: 1,
  cognition: { atck_code: 'T1110', desc: '暴力破解认证凭证' },
  decision: { action: '封禁IP', risk_level: '高危' },
  execute: {
    result: 'success',
    msg: 'IP 已加入黑名单',
    status: 'completed',
    snapshot_id: null,
    changed: true,
    attempt_count: 1,
    max_attempts: 1,
  },
}

// ====== 进化 / Evolve ======

export const mockModelMetrics: ModelMetrics = {
  accuracy: 94.2,
  epochs: 5000,
  loss: 0.023,
  totalSamples: 156,
  accuracyTrend: 2.1,
  lossTrend: -0.004,
  sampleTrend: 12,
}

export const mockSampleStat: SampleStat = {
  categories: ['暴力破解', '端口扫描', '恶意外联', '异常登录', '命令执行', '网络嗅探'],
  values: [45, 38, 22, 28, 15, 8],
}

export const mockTrainingStatus: TrainingStatus = {
  ready: true,
  currentSamples: 156,
  threshold: 50,
  lastTrainingTime: '2026-07-12 14:30',
  status: '就绪',
}

export const mockEvolveSamples: EvolveSample[] = [
  { id: 156, label: '暴力破解', content: 'SSH暴力破解 root@10.0.0.5 from 192.168.1.100', create_time: '15:28:42' },
  { id: 155, label: '端口扫描', content: 'SYN scan detected on ports 1-1024', create_time: '15:25:18' },
  { id: 154, label: '恶意外联', content: 'Outbound connection to 185.220.101.1:443', create_time: '15:22:05' },
  { id: 153, label: '异常登录', content: 'Login from unusual location: 192.168.1.55', create_time: '15:18:33' },
  { id: 152, label: '命令执行', content: 'Suspicious PowerShell execution detected', create_time: '15:15:21' },
  { id: 151, label: '网络嗅探', content: 'Promiscuous mode detected on eth0', create_time: '15:12:47' },
  { id: 150, label: '暴力破解', content: 'RDP brute force from 192.168.1.200', create_time: '15:10:33' },
  { id: 149, label: '端口扫描', content: 'Connect scan on port 22, 80, 443', create_time: '15:08:12' },
  { id: 148, label: '异常登录', content: 'Multiple failed login attempts', create_time: '15:05:55' },
  { id: 147, label: '恶意外联', content: 'C2 beacon pattern detected', create_time: '15:02:28' },
]

export const mockEvolveStat = {
  total: 156,
  samples: mockEvolveSamples,
}

// ====== 系统 / System ======

export const mockHealthCheck: HealthCheck = {
  status: 'healthy',
  run_mode: 'mock',
  llm_mode: 'simulate',
  evolve_ready: false,
  evolve_samples: 0,
}
