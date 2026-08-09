import type { ApiResponse, AutoRunResult } from './types'
import {
  mockAtckTechniques, mockAttackChain, mockAttackTrend, mockAutoRunResult,
  mockBanIpTypes, mockChainReplay, mockCollectorStatus, mockDashboardSummary,
  mockDecisionRecords, mockDecisionStats, mockEvolveStat, mockHealthCheck,
  mockLogs, mockModelMetrics, mockRiskDistribution, mockSampleStat,
  mockThreatPrediction, mockTrainingStatus,
} from './mock-data'

type MockHandler = (
  params?: Record<string, string>,
  body?: Record<string, unknown>,
) => Promise<ApiResponse>

function ok<T>(data: T, msg = 'success'): ApiResponse<T> {
  return { code: 200, msg, data }
}

function delay(ms = 300): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms))
}

function autoRunResult(attackId: number): AutoRunResult {
  const retried = attackId % 3 !== 1
  const degraded = attackId % 3 === 0
  return {
    ...mockAutoRunResult,
    execution_id: crypto.randomUUID(),
    attack_id: attackId,
    execute: {
      ...mockAutoRunResult.execute,
      result: 'success',
      msg: degraded ? '真实执行失败，已降级仿真' : '处置完成',
      status: degraded ? 'degraded' : 'completed',
      attempt_count: retried ? 2 : 1,
      max_attempts: retried ? 2 : 1,
    },
  }
}

export const mockRoutes: Record<string, MockHandler> = {
  'GET:/api/v1/dashboard/summary': async () => { await delay(); return ok(mockDashboardSummary) },
  'GET:/api/v1/dashboard/logs': async () => { await delay(); return ok(mockLogs) },
  'GET:/api/v1/dashboard/attack-chain': async () => { await delay(); return ok(mockAttackChain) },
  'GET:/api/v1/dashboard/risk-distribution': async () => { await delay(); return ok(mockRiskDistribution) },
  'GET:/api/v1/dashboard/ban-ip-types': async () => { await delay(); return ok(mockBanIpTypes) },
  'GET:/api/v1/dashboard/attack-trend': async () => { await delay(); return ok(mockAttackTrend) },
  'GET:/api/v1/dashboard/atck-techniques': async () => { await delay(); return ok(mockAtckTechniques) },
  'GET:/api/v1/dashboard/threat-prediction': async () => { await delay(500); return ok(mockThreatPrediction) },
  'GET:/api/v1/dashboard/decision-stats': async () => { await delay(); return ok(mockDecisionStats) },
  'GET:/api/v1/dashboard/chain-replay': async () => { await delay(); return ok(mockChainReplay) },
  'GET:/api/v1/collect/status': async () => { await delay(200); return ok(mockCollectorStatus) },
  'POST:/api/v1/collect': async (_params, body) => {
    await delay(200)
    return ok({ received: true, ...body }, '日志接收完成')
  },
  'GET:/api/v1/decide/list': async () => { await delay(); return ok(mockDecisionRecords) },
  'POST:/api/v1/decide/rollback/:decision_id': async (params) => {
    await delay(300)
    const decisionId = Number(params?.decision_id)
    const record = mockDecisionRecords.find((item) => item.id === decisionId)
    if (!record) return { code: 404, msg: '决策记录不存在' }
    if (!['封禁攻击源IP', '隔离受害主机', '封禁IP', '隔离主机']
      .includes(record.suggest_action)) {
      return { code: 409, msg: '该决策动作不支持撤销' }
    }
    const changed = record.status !== '已撤销'
    record.status = '已撤销'
    return ok({
      decision_id: decisionId,
      snapshot_id: decisionId,
      status: 'rolled_back',
      changed,
      message: changed ? '防火墙规则已撤销' : '防火墙快照已经撤销',
    })
  },
  'GET:/api/v1/decide/run/:attack_id': async (params) => {
    await delay(800)
    return ok(autoRunResult(Number(params?.attack_id)))
  },
  'GET:/api/v1/evolve/stat': async () => { await delay(); return ok(mockEvolveStat) },
  'GET:/api/v1/evolve/metrics': async () => { await delay(); return ok(mockModelMetrics) },
  'GET:/api/v1/evolve/sample-stat': async () => { await delay(); return ok(mockSampleStat) },
  'GET:/api/v1/evolve/training-status': async () => { await delay(200); return ok(mockTrainingStatus) },
  'POST:/api/v1/evolve/train': async () => {
    await delay(1000)
    return ok({ triggered: true }, '训练触发成功')
  },
  'GET:/api/health': async () => { await delay(100); return ok(mockHealthCheck) },
}
