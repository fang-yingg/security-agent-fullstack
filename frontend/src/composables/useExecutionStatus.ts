import { computed, reactive, ref } from 'vue'
import type { ComputedRef, Ref } from 'vue'

import { apiAutoRun, EXECUTE_STATUS_CLIENT } from '@/api'
import type {
  AutoRunResult,
  ConnectionStatus,
  ExecuteStatusEvent,
  LogItem,
} from '@/api'

const TERMINAL_PHASES = new Set(['succeeded', 'degraded', 'failed'])
const WATCHDOG_MS = 40_000
const HISTORY_LIMIT = 200

interface ExecutionWatchdog {
  attackId: number
  timer: number
}

interface ExecutionStatusOptions {
  refreshLogs: () => Promise<void>
  updateLogStatus: (attackId: number, status: LogItem['status']) => void
}

interface ExecutionStatusState {
  latestStatus: Ref<ExecuteStatusEvent | null>
  connectionStatus: Ref<ConnectionStatus>
  activeAttackIds: ComputedRef<ReadonlySet<number>>
  statusWarning: Ref<string | null>
  runExecution: (attackId: number) => Promise<AutoRunResult>
  connect: () => void
  dispose: () => void
}

function addLimited(set: Set<string>, value: string): void {
  if (set.has(value)) set.delete(value)
  set.add(value)
  while (set.size > HISTORY_LIMIT) {
    const oldest = set.values().next().value as string | undefined
    if (oldest === undefined) break
    set.delete(oldest)
  }
}

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError'
}

export function useExecutionStatus(
  options: ExecutionStatusOptions,
): ExecutionStatusState {
  const latestStatus = ref<ExecuteStatusEvent | null>(null)
  const connectionStatus = ref<ConnectionStatus>('disconnected')
  const statusWarning = ref<string | null>(null)
  const activeExecutionsByAttack = reactive(new Map<number, Set<string>>())
  const pendingManualAttackIds = reactive(new Set<number>())
  const executionAttackIds = new Map<string, number>()
  const completedExecutionIds = new Set<string>()
  const expiredExecutionIds = new Set<string>()
  const refreshedExecutionIds = new Set<string>()
  const inFlightRefreshes = new Map<string, Promise<void>>()
  const watchdogs = new Map<string, ExecutionWatchdog>()
  let disposed = false

  const activeAttackIds = computed<ReadonlySet<number>>(() => {
    const active = new Set<number>(pendingManualAttackIds)
    activeExecutionsByAttack.forEach((executions, attackId) => {
      if (executions.size > 0) active.add(attackId)
    })
    return active
  })

  function hasActiveExecution(attackId: number): boolean {
    return (activeExecutionsByAttack.get(attackId)?.size ?? 0) > 0
  }

  function addActiveExecution(attackId: number, executionId: string): void {
    const executions = activeExecutionsByAttack.get(attackId) ?? new Set<string>()
    executions.add(executionId)
    activeExecutionsByAttack.set(attackId, executions)
    executionAttackIds.set(executionId, attackId)
  }

  function removeActiveExecution(executionId: string): number | undefined {
    const attackId = executionAttackIds.get(executionId)
    if (attackId === undefined) return undefined
    const executions = activeExecutionsByAttack.get(attackId)
    executions?.delete(executionId)
    if (executions?.size === 0) activeExecutionsByAttack.delete(attackId)
    executionAttackIds.delete(executionId)
    return attackId
  }

  function clearWatchdog(executionId: string): void {
    const watchdog = watchdogs.get(executionId)
    if (watchdog) window.clearTimeout(watchdog.timer)
    watchdogs.delete(executionId)
  }

  async function refreshLogsOnce(executionId: string): Promise<void> {
    if (refreshedExecutionIds.has(executionId)) return
    const existing = inFlightRefreshes.get(executionId)
    if (existing) return existing
    const refresh = options.refreshLogs().then(() => {
      if (!disposed) refreshedExecutionIds.add(executionId)
    }).finally(() => inFlightRefreshes.delete(executionId))
    inFlightRefreshes.set(executionId, refresh)
    return refresh
  }

  async function expireExecution(executionId: string, attackId: number): Promise<void> {
    if (disposed || completedExecutionIds.has(executionId)) return
    addLimited(expiredExecutionIds, executionId)
    clearWatchdog(executionId)
    removeActiveExecution(executionId)
    try {
      await options.refreshLogs()
    } catch (error) {
      if (!disposed) console.warn('[execute-status] 看门狗刷新失败', error)
    }
    if (disposed) return
    if (!hasActiveExecution(attackId)) pendingManualAttackIds.delete(attackId)
    statusWarning.value = '执行状态未知，请检查日志'
  }

  function startWatchdog(executionId: string, attackId: number): void {
    clearWatchdog(executionId)
    const timer = window.setTimeout(
      () => { void expireExecution(executionId, attackId) },
      WATCHDOG_MS,
    )
    watchdogs.set(executionId, { attackId, timer })
  }

  async function finishTerminal(event: ExecuteStatusEvent): Promise<void> {
    try {
      await refreshLogsOnce(event.execution_id)
    } catch (error) {
      if (!disposed) statusWarning.value = `日志刷新失败：${String(error)}`
      return
    }
    if (disposed) return
    options.updateLogStatus(
      event.attack_id,
      hasActiveExecution(event.attack_id)
        ? '处理中'
        : event.phase === 'failed' ? '待处理' : '已处置',
    )
    pendingManualAttackIds.delete(event.attack_id)
  }

  function handleStatus(event: ExecuteStatusEvent): void {
    if (disposed) return
    const terminal = TERMINAL_PHASES.has(event.phase)
    if (!terminal && (
      completedExecutionIds.has(event.execution_id)
      || expiredExecutionIds.has(event.execution_id)
    )) return
    latestStatus.value = event
    statusWarning.value = null
    if (event.phase === 'started') {
      addActiveExecution(event.attack_id, event.execution_id)
      pendingManualAttackIds.delete(event.attack_id)
      startWatchdog(event.execution_id, event.attack_id)
      options.updateLogStatus(event.attack_id, '处理中')
      return
    }
    if (!terminal) return
    expiredExecutionIds.delete(event.execution_id)
    addLimited(completedExecutionIds, event.execution_id)
    clearWatchdog(event.execution_id)
    removeActiveExecution(event.execution_id)
    void finishTerminal(event)
  }

  async function runExecution(attackId: number): Promise<AutoRunResult> {
    pendingManualAttackIds.add(attackId)
    try {
      const result = await apiAutoRun(attackId)
      addLimited(completedExecutionIds, result.execution_id)
      expiredExecutionIds.delete(result.execution_id)
      clearWatchdog(result.execution_id)
      removeActiveExecution(result.execution_id)
      await refreshLogsOnce(result.execution_id)
      if (!disposed) {
        options.updateLogStatus(
          attackId,
          hasActiveExecution(attackId)
            ? '处理中'
            : result.execute.result === 'success' ? '已处置' : '待处理',
        )
      }
      return result
    } catch (error) {
      if (!disposed && !isAbortError(error)) {
        statusWarning.value = `处置失败：${String(error)}`
      }
      throw error
    } finally {
      if (!disposed) pendingManualAttackIds.delete(attackId)
    }
  }

  const unsubscribeStatus = EXECUTE_STATUS_CLIENT.subscribeStatus(handleStatus)
  const unsubscribeConnection = EXECUTE_STATUS_CLIENT.subscribeConnection(
    (status) => { if (!disposed) connectionStatus.value = status },
  )

  function connect(): void {
    if (!disposed) EXECUTE_STATUS_CLIENT.connect()
  }

  function dispose(): void {
    if (disposed) return
    disposed = true
    unsubscribeStatus()
    unsubscribeConnection()
    watchdogs.forEach((watchdog) => window.clearTimeout(watchdog.timer))
    watchdogs.clear()
    EXECUTE_STATUS_CLIENT.dispose()
  }

  return {
    latestStatus, connectionStatus, activeAttackIds, statusWarning,
    runExecution, connect, dispose,
  }
}
