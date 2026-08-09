/**
 * 五元闭环实时日志 WebSocket 客户端
 *
 * 连接 /ws/decision-log，接收后端推送的结构化日志事件，
 * 用于决策处置页的日志大屏实时滚动展示。
 */

export type LogStage =
  | 'sim-gen'
  | 'perception'
  | 'cognition'
  | 'decision'
  | 'execute'
  | 'evolve'
  | 'system'
  | 'error'

export type LogLevel = 'info' | 'warning' | 'error' | 'success'
export type LogConnectionStatus = 'disconnected' | 'connecting' | 'connected' | 'error'

export interface DecisionLogEvent {
  type: 'decision_log'
  stage: LogStage
  level: LogLevel
  message: string
  timestamp: string
  attack_id: number | null
  src_ip: string | null
  dst_ip: string | null
  event_type: string | null
  atck_code: string | null
  action: string | null
  extra: Record<string, unknown>
}

// 各环节展示元数据（与后端 STAGE_META 对齐）
export const STAGE_META: Record<LogStage, { label: string; color: string }> = {
  'sim-gen':    { label: '感知生成', color: '#58a6ff' },
  perception:   { label: '数据清洗', color: '#2dd4bf' },
  cognition:    { label: '认知分析', color: '#a78bfa' },
  decision:     { label: '决策处置', color: '#f59e0b' },
  execute:      { label: '执行落地', color: '#3fb950' },
  evolve:       { label: '进化学习', color: '#ec4899' },
  system:       { label: '系统',     color: '#8b949e' },
  error:        { label: '异常',     color: '#f85149' },
}

export type DecisionLogListener = (event: DecisionLogEvent) => void
export type LogConnectionListener = (status: LogConnectionStatus) => void

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function isLogStage(value: unknown): value is LogStage {
  return typeof value === 'string' && value in STAGE_META
}

export function isDecisionLogEvent(value: unknown): value is DecisionLogEvent {
  if (!isRecord(value) || value.type !== 'decision_log') return false
  return isLogStage(value.stage)
    && typeof value.level === 'string'
    && typeof value.message === 'string'
    && typeof value.timestamp === 'string'
}

export class DecisionLogClient {
  private socket: WebSocket | null = null
  private manuallyClosed = false
  private reconnectFailures = 0
  private reconnectTimer: number | null = null
  private stableTimer: number | null = null
  private logListeners = new Set<DecisionLogListener>()
  private connectionListeners = new Set<LogConnectionListener>()

  connect(): void {
    if (this.socket && (
      this.socket.readyState === WebSocket.CONNECTING
      || this.socket.readyState === WebSocket.OPEN
    )) return
    this.manuallyClosed = false
    this.clearReconnectTimer()
    this.emitConnection('connecting')
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const socket = new WebSocket(`${protocol}//${window.location.host}/ws/decision-log`)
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

  subscribeLog(listener: DecisionLogListener): () => void {
    this.logListeners.add(listener)
    return () => this.logListeners.delete(listener)
  }

  subscribeConnection(listener: LogConnectionListener): () => void {
    this.connectionListeners.add(listener)
    return () => this.connectionListeners.delete(listener)
  }

  dispose(): void {
    this.close()
    this.logListeners.clear()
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
      if (isDecisionLogEvent(value)) this.emitLog(value)
      else console.warn('[decision-log] 忽略非法消息', value)
    } catch (error) {
      console.warn('[decision-log] 消息解析失败', error)
    }
  }

  private handleClose(socket: WebSocket): void {
    if (socket !== this.socket) return
    this.socket = null
    this.clearStableTimer()
    this.emitConnection('disconnected')
    if (this.manuallyClosed) return
    // 指数退避重连
    const delays = [1000, 2000, 4000]
    const delay = delays[Math.min(this.reconnectFailures, delays.length - 1)]
    this.reconnectFailures += 1
    this.reconnectTimer = window.setTimeout(() => this.connect(), delay)
  }

  private emitLog(event: DecisionLogEvent): void {
    this.logListeners.forEach((listener) => listener(event))
  }

  private emitConnection(status: LogConnectionStatus): void {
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

export const DECISION_LOG_CLIENT = new DecisionLogClient()
