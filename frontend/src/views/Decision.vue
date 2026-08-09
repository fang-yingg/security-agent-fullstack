<template>
  <div class="decision">
    <!-- ====== Section 1: 决策统计卡片 ====== -->
    <section class="stats-grid" aria-label="决策统计">
      <div
        v-for="card in statCards"
        :key="card.label"
        class="soc-panel stat-card"
        :style="{ borderLeftColor: card.color }"
      >
        <div class="soc-kpi stat-value" :style="{ color: card.color }">{{ card.value }}</div>
        <div class="soc-label stat-label">{{ card.label }}</div>
      </div>
    </section>

    <!-- ====== Section 2 + 3: 五元链路回放 (60%) + ATT&CK技术映射 (40%) ====== -->
    <section class="chain-row" aria-label="链路回放与技术映射">
      <!-- Left: 五元链路回放 -->
      <div class="soc-panel chain-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">五元链路回放</span>
          <span v-if="chain" class="soc-caption font-mono nowrap">
            Case {{ chain.caseId }}: {{ chain.attackType }}
          </span>
        </div>
        <div class="chain-body">
          <div v-if="chain" class="chain-replay">
            <template v-for="(step, i) in chainSteps" :key="step.num">
              <div class="chain-step" tabindex="0">
                <div class="chain-step-num">{{ step.num }}</div>
                <div class="chain-step-title">{{ step.title }}</div>
                <div class="chain-step-desc">{{ step.desc }}</div>
                <div v-for="(line, j) in step.lines" :key="j" class="chain-step-data">{{ line }}</div>
                <div v-for="(line, j) in step.muted" :key="'m' + j" class="chain-step-data-muted">{{ line }}</div>
                <div class="chain-step-badge">
                  <span class="soc-badge nowrap" :class="step.badge">{{ step.status }}</span>
                </div>
              </div>
              <div v-if="i < chainSteps.length - 1" class="chain-arrow" aria-hidden="true">→</div>
            </template>
          </div>
          <div v-else class="loading-text">加载链路数据中…</div>

          <div v-if="chain" class="chain-return">
            <div class="chain-return-line"></div>
            <span class="chain-return-icon" aria-hidden="true">↻</span>
            <span class="chain-return-text">闭环反馈</span>
            <div class="chain-return-line"></div>
          </div>
        </div>
      </div>

      <!-- Right: ATT&CK 技术映射 -->
      <div class="soc-panel attack-panel">
        <div class="soc-panel-header">
          <span class="soc-panel-title">ATT&amp;CK 技术映射</span>
          <span class="soc-caption">共 {{ techniques.length }} 项技术</span>
        </div>
        <div class="attack-body">
          <div class="attack-grid">
            <div v-for="tech in techniques" :key="tech.code" class="attack-card">
              <span class="soc-badge nowrap" :class="atckBadgeClass(tech.level)">{{ tech.code }}</span>
              <span class="attack-name">{{ tech.name }}</span>
              <span class="attack-count">出现 {{ tech.count }} 次</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- ====== Section 3.5: 实时日志大屏 (五元闭环实时事件流) ====== -->
    <DecisionLogPanel />

    <!-- ====== Section 4: 决策记录列表 ====== -->
    <section class="soc-panel records-panel" aria-label="决策记录">
      <div class="soc-panel-header">
        <span class="soc-panel-title">决策记录</span>
        <span class="soc-caption">共 {{ records.length }} 条</span>
      </div>
      <div
        v-if="rollbackNotice"
        class="rollback-notice"
        :class="rollbackNotice.type"
        :role="rollbackNotice.type === 'error' ? 'alert' : 'status'"
      >
        {{ rollbackNotice.text }}
      </div>
      <div class="table-wrap">
        <table class="records-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>源IP</th>
              <th>风险等级</th>
              <th>建议动作</th>
              <th>决策层</th>
              <th>策略信息</th>
              <th>时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="record in pagedRecords" :key="record.id">
              <td class="font-mono nowrap cell-id">#{{ String(record.id).padStart(3, '0') }}</td>
              <td class="font-mono nowrap cell-ip">{{ record.src_ip }}</td>
              <td>
                <span class="soc-badge nowrap" :class="riskBadgeClass(record.risk_level)">{{ record.risk_level }}</span>
              </td>
              <td class="nowrap">{{ record.suggest_action }}</td>
              <td class="nowrap">
                <span v-if="record.final_layer === 'dqn'" class="layer-badge layer-dqn">DQN</span>
                <span v-else-if="record.final_layer === 'evolved'" class="layer-badge layer-evolved">进化模型</span>
                <span v-else-if="record.final_layer === 'shallow'" class="layer-badge layer-shallow">浅层规则</span>
                <span v-else-if="record.final_layer === 'deep'" class="layer-badge layer-deep">LLM深层</span>
                <span v-else-if="record.final_layer === 'fallback'" class="layer-badge layer-fallback">兜底</span>
                <span v-else class="cell-empty">—</span>
                <span v-if="record.dqn_used" class="layer-tag">DQN参与</span>
                <span v-if="record.evolved_used" class="layer-tag">进化参与</span>
              </td>
              <td class="font-mono nowrap cell-policy">{{ record.policy_info }}</td>
              <td class="font-mono nowrap cell-time">{{ record.create_time }}</td>
              <td class="nowrap">
                <button
                  v-if="isRollbackableAction(record.suggest_action)"
                  class="rollback-btn"
                  :disabled="record.status === '已撤销' || isRollbackPending(record.id)"
                  @click="rollbackDecision(record)"
                >
                  {{ record.status === '已撤销'
                    ? '已撤销'
                    : isRollbackPending(record.id) ? '撤销中…' : '撤销' }}
                </button>
                <span v-else class="cell-empty">—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <!-- 分页控件 -->
      <div class="pagination" v-if="totalPages > 1">
        <button class="page-btn" :disabled="currentPage <= 1" @click="currentPage = 1">«</button>
        <button class="page-btn" :disabled="currentPage <= 1" @click="currentPage--">‹</button>
        <span class="page-info">{{ currentPage }} / {{ totalPages }}</span>
        <button class="page-btn" :disabled="currentPage >= totalPages" @click="currentPage++">›</button>
        <button class="page-btn" :disabled="currentPage >= totalPages" @click="currentPage = totalPages">»</button>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import {
  apiDecideRollback,
  apiGetAtckTechniques,
  apiGetChainReplay,
  apiGetDecisionList,
  apiGetDecisionStats,
} from '@/api'
import type { DecisionStats, ChainReplay, DecisionRecord, AtckTechnique } from '@/api'
import DecisionLogPanel from '@/components/DecisionLogPanel.vue'

// ====== 响应式数据 ======
const stats = ref<DecisionStats>({ total: 0, autoHandled: 0, manualIntervention: 0, successRate: 0 })
const chain = ref<ChainReplay | null>(null)
const records = ref<DecisionRecord[]>([])
const techniques = ref<AtckTechnique[]>([])
const rollbackPendingIds = ref<number[]>([])
const rollbackNotice = ref<{ type: 'success' | 'error'; text: string } | null>(null)

// ====== 分页 ======
const PAGE_SIZE = 10
const currentPage = ref(1)
const totalPages = computed(() => Math.ceil(records.value.length / PAGE_SIZE))
const pagedRecords = computed(() => {
  const start = (currentPage.value - 1) * PAGE_SIZE
  return records.value.slice(start, start + PAGE_SIZE)
})

// ====== 统计卡片配置 ======
const statCards = computed(() => [
  { value: stats.value.total, label: '决策总数', color: 'var(--brand-primary)' },
  { value: stats.value.autoHandled, label: '自动处置', color: 'var(--state-success)' },
  { value: stats.value.manualIntervention, label: '人工干预', color: 'var(--state-warning)' },
  { value: `${stats.value.successRate}%`, label: '处置成功率', color: 'var(--state-info)' },
])

// ====== 五元链路步骤视图模型 ======
interface ChainStepView {
  num: string
  title: string
  desc: string
  lines: string[]
  muted: string[]
  status: string
  badge: string
}

const chainSteps = computed<ChainStepView[]>(() => {
  if (!chain.value) return []
  const c = chain.value
  return [
    {
      num: c.perception.step,
      title: c.perception.title,
      desc: c.perception.description,
      lines: [`src: ${c.perception.src_ip} → dst: ${c.perception.dst_ip}`],
      muted: [`time: ${c.perception.event_time}`],
      status: c.perception.status,
      badge: 'soc-badge-info',
    },
    {
      num: c.cognition.step,
      title: c.cognition.title,
      desc: c.cognition.description,
      lines: [`ATCK: ${c.cognition.atck_code} ${c.cognition.attack_desc}`],
      muted: [],
      status: c.cognition.status,
      badge: 'soc-badge-info',
    },
    {
      num: c.decision.step,
      title: c.decision.title,
      desc: c.decision.description,
      lines: [`action: ${c.decision.action} | risk: ${c.decision.risk_level}`],
      muted: [`Q-value: ${c.decision.q_value}`],
      status: c.decision.status,
      badge: 'soc-badge-warning',
    },
    {
      num: c.execution.step,
      title: c.execution.title,
      desc: c.execution.description,
      lines: [`result: ${c.execution.result}`],
      muted: [],
      status: c.execution.status,
      badge: 'soc-badge-success',
    },
    {
      num: c.evolution.step,
      title: c.evolution.title,
      desc: c.evolution.description,
      lines: [`sample: #${c.evolution.sample_id} | label: ${c.evolution.label}`],
      muted: [],
      status: c.evolution.status,
      badge: 'soc-badge-success',
    },
  ]
})

// ====== Badge 颜色映射 ======

/** 决策记录风险等级 → badge class (低危用 success) */
function riskBadgeClass(level: string): string {
  if (level === '高危') return 'soc-badge-danger'
  if (level === '中危') return 'soc-badge-warning'
  return 'soc-badge-success'
}

/** ATT&CK 技术等级 → badge class (低危用 info) */
function atckBadgeClass(level: string): string {
  if (level === '高危') return 'soc-badge-danger'
  if (level === '中危') return 'soc-badge-warning'
  return 'soc-badge-info'
}

/** 判断决策动作是否支持人工撤销。 */
function isRollbackableAction(action: string): boolean {
  return ['封禁攻击源IP', '隔离受害主机', '封禁IP', '隔离主机'].includes(action)
}

/** 判断指定决策是否正在提交撤销请求。 */
function isRollbackPending(decisionId: number): boolean {
  return rollbackPendingIds.value.includes(decisionId)
}

/** 撤销一条决策并在成功后同步当前表格行。 */
async function rollbackDecision(record: DecisionRecord): Promise<void> {
  if (record.status === '已撤销' || isRollbackPending(record.id)) return
  rollbackPendingIds.value.push(record.id)
  rollbackNotice.value = null
  try {
    const result = await apiDecideRollback(record.id)
    if (result.success) {
      record.status = '已撤销'
      rollbackNotice.value = { type: 'success', text: result.message || '撤销成功' }
    } else {
      // 后端返回了具体的失败原因 (如 "仿真快照不可执行真实回滚")
      rollbackNotice.value = { type: 'error', text: result.message || '撤销失败' }
    }
  } catch (error: unknown) {
    console.error('撤销决策失败', error)
    const msg = error instanceof Error ? error.message : '撤销失败，请稍后重试'
    rollbackNotice.value = { type: 'error', text: msg }
  } finally {
    rollbackPendingIds.value = rollbackPendingIds.value.filter(
      (decisionId) => decisionId !== record.id,
    )
  }
}

// ====== 数据加载 ======
onMounted(async () => {
  try {
    const [s, c, r, t] = await Promise.all([
      apiGetDecisionStats(),
      apiGetChainReplay(),
      apiGetDecisionList(),
      apiGetAtckTechniques(),
    ])
    stats.value = s
    chain.value = c
    records.value = r
    techniques.value = t
  } catch (e) {
    console.error('获取决策数据失败', e)
  }
})
</script>

<style scoped>
.decision {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

/* ====== Section 1: 统计卡片 ====== */
.stats-grid {
  display: flex;
  gap: 16px;
  flex-wrap: wrap;
}
.stat-card {
  flex: 1;
  min-width: 180px;
  padding: 20px;
  border-left: 3px solid transparent;
  transition: border-color 160ms cubic-bezier(.2, .8, .2, 1);
}
.stat-card:hover {
  border-color: var(--border-default);
}
.stat-value {
  font-size: 32px;
  white-space: nowrap;
}
.stat-label {
  margin-top: 8px;
}

/* ====== Section 2 + 3: 链路 + ATT&CK 行 ====== */
.chain-row {
  display: flex;
  gap: 16px;
  align-items: stretch;
}
.chain-panel {
  flex: 3;
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.attack-panel {
  flex: 2;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

/* ====== 五元链路回放 ====== */
.chain-body {
  padding: 20px;
  flex: 1;
  display: flex;
  flex-direction: column;
}
.chain-replay {
  display: flex;
  align-items: stretch;
  gap: 0;
  flex-wrap: wrap;
}
.chain-step {
  flex: 1;
  min-width: 120px;
  background: var(--bg-surface-2);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 16px 12px;
  text-align: center;
  transition: border-color 160ms cubic-bezier(.2, .8, .2, 1), background 160ms cubic-bezier(.2, .8, .2, 1);
  cursor: default;
}
.chain-step:hover {
  border-color: var(--brand-primary);
  background: var(--bg-surface-3);
}
.chain-step:focus-visible {
  outline: 2px solid var(--brand-primary);
  outline-offset: 2px;
}
.chain-step-num {
  font-family: var(--font-mono);
  font-size: 24px;
  font-weight: 700;
  color: var(--brand-primary);
  line-height: 1;
  letter-spacing: -0.02em;
}
.chain-step-title {
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary);
  margin-top: 8px;
}
.chain-step-desc {
  font-size: 12px;
  color: var(--text-muted);
  margin-top: 6px;
  line-height: 1.5;
  word-break: break-all;
}
.chain-step-data {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-secondary);
  margin-top: 8px;
  word-break: break-all;
  line-height: 1.4;
}
.chain-step-data-muted {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
  word-break: break-all;
  line-height: 1.4;
}
.chain-step-badge {
  margin-top: 10px;
}
.chain-arrow {
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--brand-primary);
  font-size: 20px;
  width: 24px;
  flex-shrink: 0;
}

/* 闭环反馈 */
.chain-return {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 12px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border-subtle);
}
.chain-return-line {
  flex: 1;
  height: 1px;
  background: linear-gradient(to right, transparent, var(--border-default), transparent);
  max-width: 180px;
}
.chain-return-icon {
  color: var(--brand-primary);
  font-size: 16px;
  font-family: var(--font-mono);
}
.chain-return-text {
  font-size: 12px;
  color: var(--text-secondary);
  white-space: nowrap;
}

/* ====== ATT&CK 技术卡片 ====== */
.attack-panel {
  overflow: hidden;
}
.attack-body {
  padding: 16px;
  flex: 1;
  overflow-y: auto;
  max-height: 320px;
}
.attack-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 8px;
}
.attack-card {
  background: var(--bg-surface-2);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  transition: border-color 160ms cubic-bezier(.2, .8, .2, 1);
}
.attack-card:hover {
  border-color: var(--border-default);
}
.attack-name {
  font-size: 14px;
  color: var(--text-primary);
}
.attack-count {
  font-size: 12px;
  color: var(--text-muted);
}

/* ====== 决策记录表格 ====== */
.records-panel {
  display: flex;
  flex-direction: column;
}
.table-wrap {
  overflow-x: auto;
}
.records-table {
  width: 100%;
  border-collapse: collapse;
}
.records-table thead th {
  padding: 10px 16px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
  text-align: left;
  background: var(--bg-surface-2);
  border-bottom: 1px solid var(--border-default);
  white-space: nowrap;
}
.records-table tbody td {
  padding: 10px 16px;
  font-size: 13px;
  color: var(--text-primary);
  border-bottom: 1px solid var(--border-subtle);
  vertical-align: middle;
}
.records-table tbody tr {
  transition: background 120ms cubic-bezier(.2, .8, .2, 1);
}
.records-table tbody tr:hover {
  background: var(--bg-hover);
}
.records-table tbody tr:last-child td {
  border-bottom: none;
}
.cell-id { color: var(--text-muted); }
.cell-ip { color: var(--brand-primary); }
.cell-policy { color: var(--text-secondary); }
.cell-time { color: var(--text-muted); }
.cell-empty { color: var(--text-muted); }

/* 决策层徽章 */
.layer-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  font-size: 12px;
  font-weight: 600;
  margin-right: 4px;
}
.layer-dqn { background: rgba(34, 197, 94, 0.15); color: #22c55e; border: 1px solid rgba(34, 197, 94, 0.3); }
.layer-evolved { background: rgba(168, 85, 247, 0.15); color: #a855f7; border: 1px solid rgba(168, 85, 247, 0.3); }
.layer-shallow { background: rgba(59, 130, 246, 0.15); color: #3b82f6; border: 1px solid rgba(59, 130, 246, 0.3); }
.layer-deep { background: rgba(6, 182, 212, 0.15); color: #06b6d4; border: 1px solid rgba(6, 182, 212, 0.3); }
.layer-fallback { background: rgba(148, 163, 184, 0.15); color: #94a3b8; border: 1px solid rgba(148, 163, 184, 0.3); }
.layer-tag {
  display: inline-block;
  padding: 1px 6px;
  margin-left: 2px;
  font-size: 11px;
  color: var(--text-muted);
  border: 1px dashed var(--border-color);
  border-radius: var(--radius-sm);
}
.rollback-notice {
  margin: 10px 16px 0;
  padding: 8px 12px;
  border: 1px solid currentColor;
  border-radius: var(--radius-sm);
  font-size: 12px;
}
.rollback-notice.success {
  color: var(--state-success);
  background: rgba(34, 197, 94, 0.08);
}
.rollback-notice.error {
  color: var(--state-error);
  background: rgba(239, 68, 68, 0.08);
}
.rollback-btn {
  min-width: 64px;
  padding: 6px 12px;
  border: 1px solid var(--state-error);
  border-radius: var(--radius-sm);
  background: rgba(239, 68, 68, 0.08);
  color: var(--state-error);
  font-size: 12px;
  cursor: pointer;
  transition: all 0.15s;
}
.rollback-btn:hover:not(:disabled) {
  background: rgba(239, 68, 68, 0.16);
}
.rollback-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

/* ====== 分页 ====== */
.pagination {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  padding: 12px 16px;
  border-top: 1px solid var(--border-subtle);
}
.page-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 32px;
  height: 32px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  background: var(--bg-surface-2);
  color: var(--text-secondary);
  font-size: 13px;
  cursor: pointer;
  transition: all 0.15s;
}
.page-btn:hover:not(:disabled) {
  border-color: var(--brand-primary);
  color: var(--brand-primary);
  background: var(--bg-surface-3);
}
.page-btn:disabled {
  opacity: 0.35;
  cursor: not-allowed;
}
.page-info {
  padding: 0 12px;
  font-size: 13px;
  color: var(--text-secondary);
  font-family: var(--font-mono);
  white-space: nowrap;
}

/* ====== 辅助类 ====== */
.soc-caption {
  font-family: var(--font-sans);
  font-size: 12px;
  font-weight: 400;
  color: var(--text-muted);
  line-height: 1.5;
}
.nowrap { white-space: nowrap; }
.loading-text {
  color: var(--text-muted);
  font-size: 13px;
  padding: 24px;
  text-align: center;
}

/* ====== 响应式 ====== */
@media (max-width: 1100px) {
  .chain-row {
    flex-direction: column;
  }
  .chain-panel,
  .attack-panel {
    flex: 1 1 auto;
  }
}

@media (prefers-reduced-motion: reduce) {
  .stat-card,
  .chain-step,
  .attack-card,
  .records-table tbody tr {
    transition: none;
  }
}
</style>
