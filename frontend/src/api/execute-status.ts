import { isMockEnabled } from './mock-adapter'

export type ExecutePhase = 'started' | 'retrying' | 'succeeded' | 'degraded' | 'failed'
export type ConnectionStatus = 'disconnected' | 'connecting' | 'connected' | 'error'

export interface ExecuteStatusEvent {
  type: 'execute_status'
  execution_id: string
  attack_id: number
  decision_id: number
  src_ip: string
  action: string
  phase: ExecutePhase
  progress: number
  attempt: number
  max_attempts: number
  message: string
  snapshot_id: number | null
  timestamp: string
}

export interface MockExecutionContext {
  executionId: string
  attackId: number
  action: string
  decisionId?: number
  srcIp?: string
}

export type ExecuteStatusListener = (event: ExecuteStatusEvent) => void
export type ConnectionStatusListener = (status: ConnectionStatus) => void

interface MockController {
  timers: number[]
  reject: (reason: DOMException) => void
}

const TERMINAL_PHASES = new Set<ExecutePhase>(['succeeded', 'degraded', 'failed'])

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function isExecutePhase(value: unknown): value is ExecutePhase {
  return typeof value === 'string' && (
    value === 'started' || value === 'retrying' || TERMINAL_PHASES.has(value as ExecutePhase)
  )
}

export function isExecuteStatusEvent(value: unknown): value is ExecuteStatusEvent {
  if (!isRecord(value) || value.type !== 'execute_status') return false
  return typeof value.execution_id === 'string'
    && typeof value.attack_id === 'number'
    && typeof value.decision_id === 'number'
    && typeof value.src_ip === 'string'
    && typeof value.action === 'string'
    && isExecutePhase(value.phase)
    && typeof value.progress === 'number'
    && typeof value.attempt === 'number'
    && typeof value.max_attempts === 'number'
    && typeof value.message === 'string'
    && (value.snapshot_id === null || typeof value.snapshot_id === 'number')
    && typeof value.timestamp === 'string'
}

export class ExecuteStatusClient {
  private socket: WebSocket | null = null
  private manuallyClosed = false
  private reconnectFailures = 0
  private reconnectTimer: number | null = null
  private stableTimer: number | null = null
  private statusListeners = new Set<ExecuteStatusListener>()
  private connectionListeners = new Set<ConnectionStatusListener>()
  private mockControllers = new Map<string, MockController>()

  connect(): void {
    if (isMockEnabled()) {
      this.manuallyClosed = false
      this.emitConnection('connected')
      return
    }
    if (this.socket && (
      this.socket.readyState === WebSocket.CONNECTING
      || this.socket.readyState === WebSocket.OPEN
    )) return
    this.manuallyClosed = false
    this.clearReconnectTimer()
    this.emitConnection('connecting')
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const socket = new WebSocket(`${protocol}//${window.location.host}/ws/execute-status`)
    this.socket = socket
    socket.onopen = () => this.handleOpen(socket)
    socket.onmessage = (event) => this.handleMessage(event)
    socket.onerror = () => this.emitConnection('error')
    socket.onclose = () => this.handleClose(socket)
  }

  close(): void {
    this.manuallyClosed = true
    this.clearReconnectTimer()
    this.clearStableTimer()
    const socket = this.socket
    this.socket = null
    if (socket && socket.readyState < WebSocket.CLOSING) socket.close()
    this.emitConnection('disconnected')
  }

  subscribeStatus(listener: ExecuteStatusListener): () => void {
    this.statusListeners.add(listener)
    return () => this.statusListeners.delete(listener)
  }

  subscribeConnection(listener: ConnectionStatusListener): () => void {
    this.connectionListeners.add(listener)
    return () => this.connectionListeners.delete(listener)
  }

  scheduleMockSequence(context: MockExecutionContext): Promise<void> {
    this.disposeMock(context.executionId)
    const phases: ExecutePhase[] = context.attackId % 3 === 1
      ? ['started', 'succeeded']
      : context.attackId % 3 === 2
        ? ['started', 'retrying', 'succeeded']
        : ['started', 'retrying', 'degraded']
    const maximum = phases.includes('retrying') ? 2 : 1
    return new Promise((resolve, reject) => {
      const controller: MockController = { timers: [], reject }
      this.mockControllers.set(context.executionId, controller)
      phases.forEach((phase, index) => {
        const timer = window.setTimeout(() => {
          if (!this.mockControllers.has(context.executionId)) return
          this.emitStatus(this.mockEvent(context, phase, maximum))
          if (TERMINAL_PHASES.has(phase)) {
            this.mockControllers.delete(context.executionId)
            resolve()
          }
        }, 120 * (index + 1))
        controller.timers.push(timer)
      })
    })
  }

  disposeMock(executionId?: string): void {
    const ids = executionId ? [executionId] : [...this.mockControllers.keys()]
    ids.forEach((id) => {
      const controller = this.mockControllers.get(id)
      if (!controller) return
      controller.timers.forEach((timer) => window.clearTimeout(timer))
      this.mockControllers.delete(id)
      controller.reject(new DOMException('Mock execution cancelled', 'AbortError'))
    })
  }

  dispose(): void {
    this.close()
    this.disposeMock()
    this.statusListeners.clear()
    this.connectionListeners.clear()
  }

  private handleOpen(socket: WebSocket): void {
    if (socket !== this.socket) return
    this.emitConnection('connected')
    this.clearStableTimer()
    this.stableTimer = window.setTimeout(() => { this.reconnectFailures = 0 }, 5000)
  }

  private handleMessage(message: MessageEvent<unknown>): void {
    try {
      const value: unknown = typeof message.data === 'string' ? JSON.parse(message.data) : message.data
      if (isExecuteStatusEvent(value)) this.emitStatus(value)
      else console.warn('[execute-status] 忽略非法消息', value)
    } catch (error) {
      console.warn('[execute-status] 消息解析失败', error)
    }
  }

  private handleClose(socket: WebSocket): void {
    if (socket !== this.socket) return
    this.socket = null
    this.clearStableTimer()
    this.emitConnection('disconnected')
    if (this.manuallyClosed) return
    const delays = [1000, 2000, 4000]
    const delay = delays[Math.min(this.reconnectFailures, delays.length - 1)]
    this.reconnectFailures += 1
    this.reconnectTimer = window.setTimeout(() => this.connect(), delay)
  }

  private mockEvent(
    context: MockExecutionContext,
    phase: ExecutePhase,
    maximum: number,
  ): ExecuteStatusEvent {
    const attempt = phase === 'retrying' || maximum === 2 && TERMINAL_PHASES.has(phase) ? 2 : 1
    return {
      type: 'execute_status', execution_id: context.executionId,
      attack_id: context.attackId, decision_id: context.decisionId ?? context.attackId,
      src_ip: context.srcIp ?? 'mock', action: context.action, phase,
      progress: TERMINAL_PHASES.has(phase) ? 100 : phase === 'retrying' ? 55 : 5,
      attempt, max_attempts: maximum, message: `Mock 执行阶段: ${phase}`,
      snapshot_id: null, timestamp: new Date().toISOString(),
    }
  }

  private emitStatus(event: ExecuteStatusEvent): void {
    this.statusListeners.forEach((listener) => listener(event))
  }

  private emitConnection(status: ConnectionStatus): void {
    this.connectionListeners.forEach((listener) => listener(status))
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) window.clearTimeout(this.reconnectTimer)
    this.reconnectTimer = null
  }

  private clearStableTimer(): void {
    if (this.stableTimer !== null) window.clearTimeout(this.stableTimer)
    this.stableTimer = null
  }
}

export const EXECUTE_STATUS_CLIENT = new ExecuteStatusClient()
