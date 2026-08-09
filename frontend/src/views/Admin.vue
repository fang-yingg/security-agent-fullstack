<template>
  <div class="admin-page">
    <!-- ====== 顶部提示条 ====== -->
    <div class="admin-banner">
      <span class="banner-icon">⚙</span>
      <span class="banner-text">测试控制台 — 仅用于验收阶段运行时切换与调试，最终交付前可隐藏此页面</span>
    </div>

    <!-- ====== Section 1: 运行配置概览 ====== -->
    <div class="config-row" v-if="config">
      <div class="soc-panel config-card">
        <div class="config-label">运行模式</div>
        <div class="config-value">{{ runModeLabel }}</div>
        <div class="config-sub">{{ config.run_mode }}</div>
      </div>
      <div class="soc-panel config-card">
        <div class="config-label">LLM 模式</div>
        <div class="config-value" :class="{ 'text-success': !config.simulate_llm, 'text-info': config.simulate_llm }">
          {{ config.llm_mode_label }}
        </div>
        <div class="config-sub">{{ config.llm_model_name }}</div>
      </div>
      <div class="soc-panel config-card">
        <div class="config-label">进化模型</div>
        <div class="config-value" :class="{ 'text-success': config.model_ready, 'text-warning': !config.model_ready }">
          {{ config.model_ready ? '已就绪' : '未就绪' }}
        </div>
        <div class="config-sub">{{ config.model_samples }} 样本 · {{ config.model_last_trained || '未训练' }}</div>
      </div>
      <div class="soc-panel config-card">
        <div class="config-label">训练阈值</div>
        <div class="config-value">{{ config.evolve_train_threshold }}</div>
        <div class="config-sub">每日 {{ config.evolve_daily_train_time }} 定时训练</div>
      </div>
    </div>

    <!-- ====== Section 2: 运行时切换 ====== -->
    <div class="soc-panel control-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">运行时切换</span>
        <span class="panel-hint">无需重启后端，立即生效</span>
      </div>
      <div class="control-body">
        <!-- LLM 模式切换 -->
        <div class="control-item">
          <div class="control-info">
            <span class="control-name">LLM 分析模式</span>
            <span class="control-desc">
              内置=本地规则引擎（零API成本）｜ 在线=调用 {{ config?.llm_model_name || 'DeepSeek' }} API
            </span>
          </div>
          <div class="toggle-group">
            <button
              :class="['toggle-btn', !config?.simulate_llm && 'active']"
              :disabled="switching"
              @click="switchLlm(false)"
            >真实 API</button>
            <button
              :class="['toggle-btn', config?.simulate_llm && 'active']"
              :disabled="switching"
              @click="switchLlm(true)"
            >内置模式</button>
          </div>
        </div>

        <div class="control-divider"></div>

        <!-- 训练阈值调整 -->
        <div class="control-item">
          <div class="control-info">
            <span class="control-name">训练触发阈值</span>
            <span class="control-desc">每攒满 N 条新样本自动触发增量训练（当前 {{ config?.model_samples || 0 }} 样本）</span>
          </div>
          <div class="threshold-input">
            <input
              v-model.number="thresholdInput"
              type="number"
              min="1"
              max="100000"
              class="threshold-field"
              :disabled="switching"
            />
            <button
              class="btn-primary btn-sm"
              :disabled="switching || thresholdInput === config?.evolve_train_threshold"
              @click="saveThreshold"
            >保存</button>
          </div>
        </div>

        <div class="control-divider"></div>

        <!-- LLM 流量生成开关 -->
        <div class="control-item">
          <div class="control-info">
            <span class="control-name">LLM 流量生成</span>
            <span class="control-desc">
              开启后按 {{ Math.round((config?.llm_traffic_ratio || 0.2) * 100) }}% 比例调用 LLM 生成多样化日志，增强数据丰富度
            </span>
          </div>
          <div class="toggle-group">
            <button
              :class="['toggle-btn', !config?.llm_traffic_enabled && 'active']"
              :disabled="switching"
              @click="switchLlmTraffic(false)"
            >关闭</button>
            <button
              :class="['toggle-btn', config?.llm_traffic_enabled && 'active']"
              :disabled="switching"
              @click="switchLlmTraffic(true)"
            >开启</button>
          </div>
        </div>

        <div class="control-divider"></div>

        <!-- 手动触发训练 -->
        <div class="control-item">
          <div class="control-info">
            <span class="control-name">手动触发训练</span>
            <span class="control-desc">立即用当前样本库执行一次增量训练</span>
          </div>
          <button class="btn-primary" :disabled="training" @click="triggerTrain">
            {{ training ? '训练中…' : '立即训练' }}
          </button>
        </div>
      </div>

      <!-- 操作反馈 -->
      <transition name="toast">
        <div v-if="message" class="control-toast" :class="message.type">
          <span class="toast-dot"></span>{{ message.text }}
        </div>
      </transition>
    </div>

    <!-- ====== Section 2.5: LLM Provider 配置切换 ====== -->
    <div class="soc-panel llm-provider-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">LLM Provider 配置</span>
        <div class="provider-header-actions">
          <button class="btn-ghost btn-sm" :disabled="providerLoading" @click="loadLLMPresets">刷新</button>
          <button class="btn-primary btn-sm" :disabled="llmTesting" @click="testLLM">
            {{ llmTesting ? '测试中…' : '测试连接' }}
          </button>
        </div>
      </div>
      <div class="provider-hint">
        优先使用本地 GPU 推理（零成本），其次切换到 DeepSeek / OpenAI / 千问 在线 API。API Key 持久化存储，切换不丢失。
      </div>
      <div class="provider-grid" v-if="llmPresets">
        <div
          v-for="(preset, name) in llmPresets.presets"
          :key="name"
          :class="['provider-card', { active: isCurrentProvider(name as string) }]"
        >
          <div class="provider-card-header">
            <span class="provider-name">{{ preset.label }}</span>
            <span v-if="isCurrentProvider(name as string)" class="provider-badge">当前</span>
          </div>
          <div class="provider-detail">
            <span class="detail-label">模型:</span>
            <span class="detail-value">{{ preset.llm_model_name }}</span>
          </div>
          <div class="provider-detail">
            <span class="detail-label">API:</span>
            <span class="detail-value" :title="preset.llm_base_url">{{ preset.llm_base_url }}</span>
          </div>
          <div class="provider-detail">
            <span class="detail-label">Key:</span>
            <span :class="['detail-value', 'key-status', preset.llm_api_key_configured ? 'key-ok' : 'key-missing']">
              {{ preset.llm_api_key_masked || '未配置' }}
            </span>
          </div>
          <div class="provider-key-input">
            <input
              v-model="providerKeyInputs[name as string]"
              type="password"
              :placeholder="preset.llm_api_key_configured ? '输入新 Key 覆盖' : '输入 API Key'"
              class="key-field"
              :disabled="providerSwitching === name"
            />
            <button
              :class="['btn-primary', 'btn-sm', 'provider-switch-btn']"
              :disabled="providerSwitching === name || (name !== 'local' && !providerKeyInputs[name as string] && !preset.llm_api_key_configured)"
              @click="switchProvider(name as string)"
            >
              {{ providerSwitching === name ? '切换中…' : '切换' }}
            </button>
          </div>
        </div>
      </div>
      <div v-else class="loading-text">加载中…</div>

      <!-- LLM 测试结果 -->
      <transition name="toast">
        <div v-if="llmTestResult" class="llm-test-result" :class="llmTestResult.status">
          <div class="test-result-header">
            <span class="test-status">{{ llmTestResult.status === 'ok' ? '✓ 连接正常' : '✗ 连接失败' }}</span>
            <span class="test-latency" v-if="llmTestResult.latency_ms">{{ llmTestResult.latency_ms }}ms</span>
          </div>
          <div class="test-reply" v-if="llmTestResult.reply">回复: {{ llmTestResult.reply }}</div>
          <div class="test-detail" v-if="llmTestResult.detail">{{ llmTestResult.detail }}</div>
        </div>
      </transition>
    </div>

    <!-- ====== Section 3: 训练日志 ====== -->
    <div class="soc-panel logs-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">训练日志</span>
        <div class="logs-stats" v-if="logsData">
          <span class="stat-chip stat-success">成功 {{ logsData.stats.success }}</span>
          <span class="stat-chip stat-failed">失败 {{ logsData.stats.failed }}</span>
          <span class="stat-chip stat-skipped">跳过 {{ logsData.stats.skipped }}</span>
          <span class="stat-chip" v-if="logsData.avg_duration_ms">平均 {{ logsData.avg_duration_ms }}ms</span>
          <button class="btn-ghost btn-sm" @click="loadLogs">刷新</button>
        </div>
      </div>
      <div class="table-wrap">
        <div v-if="logsLoading" class="table-loading">加载中…</div>
        <table v-else class="logs-table">
          <colgroup>
            <col style="width: 60px" />
            <col style="width: 90px" />
            <col style="width: 80px" />
            <col style="width: 100px" />
            <col style="width: 100px" />
            <col style="width: 170px" />
            <col style="width: 90px" />
            <col />
          </colgroup>
          <thead>
            <tr>
              <th>ID</th>
              <th>来源</th>
              <th>状态</th>
              <th>总样本</th>
              <th>新增</th>
              <th>开始时间</th>
              <th>耗时</th>
              <th>消息</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!logsData?.logs?.length">
              <td colspan="8" class="empty-row">暂无训练记录</td>
            </tr>
            <tr v-for="log in logsData?.logs" :key="log.id">
              <td class="font-mono">{{ log.id }}</td>
              <td><span class="source-tag">{{ sourceLabel(log.source) }}</span></td>
              <td>
                <span :class="['status-tag', `status-${log.status}`]">{{ statusLabel(log.status) }}</span>
              </td>
              <td class="font-mono">{{ log.total_samples }}</td>
              <td class="font-mono">{{ log.new_samples }}</td>
              <td class="font-mono">{{ log.started_at }}</td>
              <td class="font-mono">{{ log.duration_ms ? log.duration_ms + 'ms' : '—' }}</td>
              <td class="msg-cell">{{ log.message }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- ====== Section 4: 日志清理 ====== -->
    <div class="soc-panel log-clean-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title">日志清理</span>
        <div class="log-clean-actions-top">
          <button class="btn-ghost-sm" @click="selectAllLogs">全选</button>
          <button class="btn-ghost-sm" @click="clearLogSelection">取消</button>
          <button class="btn-danger-sm" :disabled="clearing || selectedTables.length === 0" @click="doClearLogs">
            {{ clearing ? '清除中…' : `清除选中 (${selectedTables.length})` }}
          </button>
        </div>
      </div>
      <div class="log-clean-body" v-if="logStats">
        <div class="log-clean-summary">
          数据库总记录: <strong>{{ logStats.total.toLocaleString() }}</strong> 条
        </div>
        <div class="log-table-grid">
          <label
            v-for="(info, key) in logStats.tables"
            :key="key"
            class="log-table-item"
            :class="{ checked: selectedTables.includes(key as string) }"
          >
            <input type="checkbox" :checked="selectedTables.includes(key as string)" @change="toggleTable(key as string)" />
            <span class="log-table-label">{{ info.label }}</span>
            <span class="log-table-count">{{ info.count.toLocaleString() }}</span>
          </label>
        </div>
        <div class="log-clean-hint">
          系统已启用定期自动清理：原始/清洗日志保留 7 天，决策/执行日志保留 30 天，进化样本不自动清理。
        </div>
      </div>
      <div class="log-clean-body" v-else>
        <span class="loading-text">加载中…</span>
      </div>
    </div>

    <!-- ====== Section 5: 危险操作 ====== -->
    <div class="soc-panel danger-panel">
      <div class="soc-panel-header">
        <span class="soc-panel-title danger-title">危险操作</span>
        <span class="panel-hint danger-hint">以下操作不可撤销，仅用于重置测试环境</span>
      </div>
      <div class="danger-body">
        <div class="danger-item">
          <div class="danger-info">
            <span class="danger-name">清空样本库</span>
            <span class="danger-desc">删除全部 evolve_sample 记录及训练日志，模型文件保留</span>
          </div>
          <button class="btn-danger" :disabled="resetting !== null" @click="confirmResetSamples">
            {{ resetting === 'samples' ? '清空中…' : '清空样本' }}
          </button>
        </div>
        <div class="danger-divider"></div>
        <div class="danger-item">
          <div class="danger-info">
            <span class="danger-name">删除进化模型</span>
            <span class="danger-desc">删除 detect_model.pkl + vec.pkl，需重新训练才能恢复</span>
          </div>
          <button class="btn-danger" :disabled="resetting !== null" @click="confirmResetModel">
            {{ resetting === 'model' ? '删除中…' : '删除模型' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, computed } from 'vue'
import {
  apiGetRuntimeConfig, apiUpdateRuntimeConfig, apiGetTrainingLogs,
  apiResetSamples, apiResetModel, apiGetLogStats, apiClearLogs,
  apiGetLLMPresets, apiSwitchLLMProvider, apiTestLLMConnection,
  type RuntimeConfig, type TrainingLogsResponse, type LogStatsResponse,
  type LLMPresetsResponse, type LLMTestResult,
} from '@/api/admin'
import { apiTriggerTrain } from '@/api'

const config = ref<RuntimeConfig | null>(null)
const logsData = ref<TrainingLogsResponse | null>(null)
const logsLoading = ref(false)
const switching = ref(false)
const training = ref(false)
const resetting = ref<string | null>(null)
const thresholdInput = ref(50)

// LLM Provider 配置
const llmPresets = ref<LLMPresetsResponse | null>(null)
const providerKeyInputs = ref<Record<string, string>>({})
const providerSwitching = ref<string | null>(null)
const providerLoading = ref(false)
const llmTesting = ref(false)
const llmTestResult = ref<{ status: string; reply?: string; detail?: string; latency_ms?: number } | null>(null)

// 日志清理
const logStats = ref<LogStatsResponse | null>(null)
const selectedTables = ref<string[]>([])
const clearing = ref(false)

const message = ref<{ type: 'success' | 'error' | 'info'; text: string } | null>(null)

const runModeLabel = computed(() => ({
  mock: '演示模式',
  semi: '半自动',
  prod: '生产模式',
}[config.value?.run_mode || 'mock'] || config.value?.run_mode))

function showMessage(type: 'success' | 'error' | 'info', text: string) {
  message.value = { type, text }
  setTimeout(() => { message.value = null }, 4000)
}

// ====== LLM Provider 配置 ======

function isCurrentProvider(name: string): boolean {
  if (!llmPresets.value || !llmPresets.value.current) return false
  const current = llmPresets.value.current
  const preset = (llmPresets.value.presets as Record<string, any>)[name]
  if (!preset) return false
  return current.llm_base_url === preset.llm_base_url &&
         current.llm_model_name === preset.llm_model_name
}

async function loadLLMPresets() {
  providerLoading.value = true
  try {
    llmPresets.value = await apiGetLLMPresets()
    // 初始化 Key 输入框
    if (llmPresets.value?.presets) {
      for (const name of Object.keys(llmPresets.value.presets)) {
        if (!(name in providerKeyInputs.value)) {
          providerKeyInputs.value[name] = ''
        }
      }
    }
  } catch (e) {
    showMessage('error', '加载 LLM Provider 配置失败')
  } finally {
    providerLoading.value = false
  }
}

async function switchProvider(name: string) {
  const keyInput = providerKeyInputs.value[name]
  providerSwitching.value = name
  try {
    const result = await apiSwitchLLMProvider(name, keyInput || undefined)
    await loadLLMPresets()
    await loadConfig()
    llmTestResult.value = null
    // 清空已使用的输入框
    if (keyInput) providerKeyInputs.value[name] = ''
    showMessage('success', `已切换到 ${result.label}`)
  } catch (e: any) {
    const msg = e?.response?.data?.msg || 'Provider 切换失败'
    showMessage('error', msg)
  } finally {
    providerSwitching.value = null
  }
}

async function testLLM() {
  llmTesting.value = true
  llmTestResult.value = null
  try {
    const result = await apiTestLLMConnection('你好, 请回复"LLM连接正常"')
    llmTestResult.value = {
      status: result.status,
      reply: result.reply,
      latency_ms: result.latency_ms,
    }
  } catch (e: any) {
    const detail = e?.response?.data?.data?.detail || e?.response?.data?.msg || String(e)
    llmTestResult.value = {
      status: 'error',
      detail: detail.substring(0, 200),
    }
  } finally {
    llmTesting.value = false
  }
}

async function loadConfig() {
  try {
    config.value = await apiGetRuntimeConfig()
    thresholdInput.value = config.value.evolve_train_threshold
  } catch (e) {
    showMessage('error', '加载配置失败')
  }
}

async function loadLogs() {
  logsLoading.value = true
  try {
    logsData.value = await apiGetTrainingLogs(50)
  } catch (e) {
    showMessage('error', '加载训练日志失败')
  } finally {
    logsLoading.value = false
  }
}

async function switchLlm(simulate: boolean) {
  if (config.value?.simulate_llm === simulate) return
  switching.value = true
  try {
    await apiUpdateRuntimeConfig({ simulate_llm: simulate })
    await loadConfig()
    showMessage('success', `LLM 已切换为${simulate ? '内置模式' : '在线 API'}`)
  } catch (e) {
    showMessage('error', 'LLM 切换失败')
  } finally {
    switching.value = false
  }
}

async function switchLlmTraffic(enabled: boolean) {
  if (config.value?.llm_traffic_enabled === enabled) return
  switching.value = true
  try {
    await apiUpdateRuntimeConfig({ llm_traffic_enabled: enabled })
    await loadConfig()
    showMessage('success', `LLM 流量生成已${enabled ? '开启' : '关闭'}`)
  } catch (e) {
    showMessage('error', 'LLM 流量开关切换失败')
  } finally {
    switching.value = false
  }
}

async function saveThreshold() {
  if (!thresholdInput.value || thresholdInput.value < 1) {
    showMessage('error', '阈值必须为正整数')
    return
  }
  switching.value = true
  try {
    await apiUpdateRuntimeConfig({ evolve_train_threshold: thresholdInput.value })
    await loadConfig()
    showMessage('success', `训练阈值已更新为 ${thresholdInput.value}`)
  } catch (e) {
    showMessage('error', '阈值修改失败')
  } finally {
    switching.value = false
  }
}

async function triggerTrain() {
  training.value = true
  try {
    await apiTriggerTrain()
    showMessage('success', '训练已触发，请刷新日志查看结果')
    await loadConfig()
    await loadLogs()
  } catch (e) {
    showMessage('error', '训练触发失败')
  } finally {
    training.value = false
  }
}

function confirmResetSamples() {
  if (!confirm('确认清空全部进化样本？此操作不可撤销！')) return
  doResetSamples()
}

async function doResetSamples() {
  resetting.value = 'samples'
  try {
    const res = await apiResetSamples()
    showMessage('success', `已清空 ${res.deleted_samples} 条样本`)
    await loadConfig()
    await loadLogs()
  } catch (e) {
    showMessage('error', '清空失败')
  } finally {
    resetting.value = null
  }
}

function confirmResetModel() {
  if (!confirm('确认删除进化模型文件？需重新训练才能恢复！')) return
  doResetModel()
}

async function doResetModel() {
  resetting.value = 'model'
  try {
    const res = await apiResetModel()
    showMessage('success', `已删除 ${res.deleted_files.length} 个模型文件`)
    await loadConfig()
  } catch (e) {
    showMessage('error', '删除失败')
  } finally {
    resetting.value = null
  }
}

function sourceLabel(s: string): string {
  return { threshold: '阈值触发', scheduled: '定时', manual: '手动' }[s] || s
}

function statusLabel(s: string): string {
  return { success: '成功', failed: '失败', skipped: '跳过', running: '训练中' }[s] || s
}

// ====== 日志清理 ======

async function loadLogStats() {
  try {
    logStats.value = await apiGetLogStats()
  } catch (e) {
    showMessage('error', '加载日志统计失败')
  }
}

function toggleTable(key: string) {
  const idx = selectedTables.value.indexOf(key)
  if (idx >= 0) {
    selectedTables.value.splice(idx, 1)
  } else {
    selectedTables.value.push(key)
  }
}

function selectAllLogs() {
  if (!logStats.value) return
  selectedTables.value = Object.keys(logStats.value.tables)
}

function clearLogSelection() {
  selectedTables.value = []
}

async function doClearLogs() {
  if (selectedTables.value.length === 0) {
    showMessage('error', '请至少选择一种日志类型')
    return
  }
  const labels = selectedTables.value
    .map(k => logStats.value?.tables[k]?.label || k)
    .join('、')
  if (!confirm(`确认清除以下日志？此操作不可撤销！\n\n${labels}`)) return

  clearing.value = true
  try {
    const res = await apiClearLogs(selectedTables.value)
    showMessage('success', `已清除 ${res.total} 条记录`)
    selectedTables.value = []
    await loadLogStats()
  } catch (e) {
    showMessage('error', '清除失败')
  } finally {
    clearing.value = false
  }
}

onMounted(() => {
  loadConfig()
  loadLogs()
  loadLogStats()
  loadLLMPresets()
})
</script>

<style scoped>
.admin-page { display: flex; flex-direction: column; gap: 16px; }

/* ---- 顶部提示条 ---- */
.admin-banner {
  display: flex; align-items: center; gap: 8px;
  padding: 8px 14px;
  background: var(--brand-primary-tint-2);
  border: 1px solid var(--brand-primary-tint);
  border-radius: var(--radius-md);
  font-size: 13px; color: var(--text-secondary);
}
.banner-icon { font-size: 16px; }

/* ---- 配置概览卡片 ---- */
.config-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
.config-card { padding: 14px 16px; }
.config-label { font-size: 12px; color: var(--text-muted); margin-bottom: 6px; }
.config-value { font-size: 22px; font-weight: 700; color: var(--text-primary); }
.config-sub { font-size: 12px; color: var(--text-secondary); margin-top: 4px; }
.text-success { color: var(--color-success, #22c55e); }
.text-info { color: var(--color-info, #3b82f6); }
.text-warning { color: var(--color-warning, #f59e0b); }

/* ---- 控制面板 ---- */
.control-panel { padding: 16px 20px; }
.panel-hint { font-size: 12px; color: var(--text-muted); margin-left: auto; }
.control-body { display: flex; flex-direction: column; gap: 0; }
.control-item {
  display: flex; align-items: center; justify-content: space-between;
  padding: 14px 0;
}
.control-info { display: flex; flex-direction: column; gap: 4px; }
.control-name { font-size: 14px; font-weight: 600; color: var(--text-primary); }
.control-desc { font-size: 12px; color: var(--text-secondary); }
.control-divider { height: 1px; background: var(--border-subtle); }

.toggle-group { display: flex; gap: 0; border-radius: var(--radius-md); overflow: hidden; border: 1px solid var(--border-subtle); }
.toggle-btn {
  padding: 8px 16px; font-size: 13px; font-weight: 500;
  background: var(--bg-surface); color: var(--text-secondary);
  border: none; cursor: pointer; transition: all 0.15s;
}
.toggle-btn:hover { background: var(--bg-hover); }
.toggle-btn.active { background: var(--brand-primary); color: #fff; }
.toggle-btn:disabled { opacity: 0.6; cursor: not-allowed; }

.threshold-input { display: flex; gap: 8px; align-items: center; }
.threshold-field {
  width: 100px; padding: 8px 10px;
  border: 1px solid var(--border-subtle); border-radius: var(--radius-md);
  font-size: 14px; background: var(--bg-surface); color: var(--text-primary);
  font-family: var(--font-mono);
}
.btn-sm { padding: 6px 12px; font-size: 13px; }

.control-toast {
  margin-top: 12px; padding: 8px 14px; border-radius: var(--radius-md);
  font-size: 13px; display: flex; align-items: center; gap: 8px;
}
.control-toast.success { background: rgba(34,197,94,0.1); color: #22c55e; }
.control-toast.error { background: rgba(239,68,68,0.1); color: #ef4444; }
.control-toast.info { background: rgba(59,130,246,0.1); color: #3b82f6; }
.toast-dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex-shrink: 0; }

/* ---- 训练日志 ---- */
.logs-panel { padding: 16px 20px; }
.logs-stats { display: flex; gap: 8px; align-items: center; }
.stat-chip {
  font-size: 12px; padding: 3px 10px; border-radius: var(--radius-full);
  background: var(--bg-muted); color: var(--text-secondary);
}
.stat-success { background: rgba(34,197,94,0.1); color: #22c55e; }
.stat-failed { background: rgba(239,68,68,0.1); color: #ef4444; }
.stat-skipped { background: rgba(245,158,11,0.1); color: #f59e0b; }

.table-wrap { overflow-x: auto; margin-top: 12px; }
.table-loading { padding: 24px; text-align: center; color: var(--text-muted); font-size: 13px; }
.logs-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.logs-table th {
  text-align: left; padding: 8px 10px; font-weight: 600;
  color: var(--text-muted); border-bottom: 1px solid var(--border-subtle);
  font-size: 12px; white-space: nowrap;
}
.logs-table td {
  padding: 8px 10px; border-bottom: 1px solid var(--border-subtle);
  color: var(--text-primary); vertical-align: top;
}
.logs-table tr:hover td { background: var(--bg-hover); }
.empty-row { text-align: center; color: var(--text-muted); padding: 24px; }

.source-tag {
  font-size: 11px; padding: 2px 8px; border-radius: var(--radius-full);
  background: var(--bg-muted); color: var(--text-secondary);
}
.status-tag { font-size: 11px; padding: 2px 8px; border-radius: var(--radius-full); font-weight: 600; }
.status-success { background: rgba(34,197,94,0.1); color: #22c55e; }
.status-failed { background: rgba(239,68,68,0.1); color: #ef4444; }
.status-skipped { background: rgba(245,158,11,0.1); color: #f59e0b; }
.status-running { background: rgba(59,130,246,0.1); color: #3b82f6; }
.msg-cell { color: var(--text-secondary); max-width: 300px; word-break: break-all; }

/* ---- 日志清理 ---- */
.log-clean-panel { padding: 16px 20px; }
.log-clean-actions-top { display: flex; gap: 8px; align-items: center; margin-left: auto; }
.btn-ghost-sm {
  padding: 5px 10px; font-size: 12px;
  background: var(--bg-surface); color: var(--text-secondary);
  border: 1px solid var(--border-subtle); border-radius: var(--radius-md);
  cursor: pointer; transition: all 0.15s;
}
.btn-ghost-sm:hover { background: var(--bg-hover); }
.btn-danger-sm {
  padding: 5px 12px; font-size: 12px; font-weight: 600;
  background: rgba(239,68,68,0.1); color: #ef4444;
  border: 1px solid rgba(239,68,68,0.3); border-radius: var(--radius-md);
  cursor: pointer; transition: all 0.15s;
}
.btn-danger-sm:hover:not(:disabled) { background: rgba(239,68,68,0.2); }
.btn-danger-sm:disabled { opacity: 0.5; cursor: not-allowed; }
.log-clean-body { display: flex; flex-direction: column; gap: 12px; }
.log-clean-summary { font-size: 13px; color: var(--text-secondary); }
.log-clean-summary strong { color: var(--text-primary); font-size: 16px; }
.log-table-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 8px;
}
.log-table-item {
  display: flex; align-items: center; gap: 8px;
  padding: 10px 12px; border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md); cursor: pointer; transition: all 0.15s;
  background: var(--bg-surface);
}
.log-table-item:hover { background: var(--bg-hover); }
.log-table-item.checked { border-color: var(--brand-primary); background: var(--brand-primary-tint-2); }
.log-table-item input[type="checkbox"] { width: 14px; height: 14px; cursor: pointer; }
.log-table-label { font-size: 13px; color: var(--text-primary); flex: 1; }
.log-table-count {
  font-family: var(--font-mono); font-size: 12px; font-weight: 600;
  color: var(--text-muted);
}
.log-clean-hint {
  font-size: 12px; color: var(--text-muted);
  padding: 8px 12px; background: var(--bg-muted); border-radius: var(--radius-md);
}
.loading-text { color: var(--text-muted); font-size: 13px; padding: 24px; text-align: center; }

/* ---- 危险操作 ---- */
.danger-panel { padding: 16px 20px; border: 1px solid rgba(239,68,68,0.3); }
.danger-title { color: #ef4444; }
.danger-hint { color: rgba(239,68,68,0.7); }
.danger-body { display: flex; flex-direction: column; }
.danger-item {
  display: flex; align-items: center; justify-content: space-between;
  padding: 14px 0;
}
.danger-info { display: flex; flex-direction: column; gap: 4px; }
.danger-name { font-size: 14px; font-weight: 600; color: var(--text-primary); }
.danger-desc { font-size: 12px; color: var(--text-secondary); }
.danger-divider { height: 1px; background: var(--border-subtle); }
.btn-danger {
  padding: 8px 16px; font-size: 13px; font-weight: 600;
  background: rgba(239,68,68,0.1); color: #ef4444;
  border: 1px solid rgba(239,68,68,0.3); border-radius: var(--radius-md);
  cursor: pointer; transition: all 0.15s;
}
.btn-danger:hover { background: rgba(239,68,68,0.2); }
.btn-danger:disabled { opacity: 0.6; cursor: not-allowed; }

/* ---- toast 动画 ---- */
.toast-enter-active, .toast-leave-active { transition: all 0.25s ease; }
.toast-enter-from, .toast-leave-to { opacity: 0; transform: translateY(-6px); }

/* ---- LLM Provider 配置面板 ---- */
.llm-provider-panel { padding: 16px 20px; }
.provider-header-actions { display: flex; gap: 8px; margin-left: auto; }
.provider-hint {
  font-size: 12px; color: var(--text-muted);
  padding: 8px 12px; background: var(--bg-muted); border-radius: var(--radius-md);
  margin-bottom: 14px;
}
.provider-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px;
}
.provider-card {
  padding: 14px 16px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  background: var(--bg-surface);
  transition: all 0.15s;
}
.provider-card:hover { border-color: var(--brand-primary-tint); }
.provider-card.active {
  border-color: var(--brand-primary);
  background: var(--brand-primary-tint-2);
  box-shadow: 0 0 0 1px var(--brand-primary);
}
.provider-card-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 10px;
}
.provider-name { font-size: 15px; font-weight: 700; color: var(--text-primary); }
.provider-badge {
  font-size: 11px; padding: 2px 8px; border-radius: var(--radius-full);
  background: var(--brand-primary); color: #fff; font-weight: 600;
}
.provider-detail {
  display: flex; gap: 6px; font-size: 12px; margin-bottom: 4px;
  align-items: baseline;
}
.detail-label { color: var(--text-muted); flex-shrink: 0; min-width: 36px; }
.detail-value {
  color: var(--text-secondary); word-break: break-all;
  overflow: hidden; text-overflow: ellipsis;
}
.key-status { font-family: var(--font-mono); }
.key-ok { color: var(--color-success, #22c55e); }
.key-missing { color: var(--color-warning, #f59e0b); }
.provider-key-input {
  display: flex; gap: 8px; margin-top: 10px;
}
.key-field {
  flex: 1; padding: 6px 10px;
  border: 1px solid var(--border-subtle); border-radius: var(--radius-md);
  font-size: 13px; background: var(--bg-surface); color: var(--text-primary);
  font-family: var(--font-mono);
}
.key-field:focus { outline: none; border-color: var(--brand-primary); }
.key-field:disabled { opacity: 0.6; }
.provider-switch-btn { white-space: nowrap; }

/* ---- LLM 测试结果 ---- */
.llm-test-result {
  margin-top: 12px; padding: 10px 14px; border-radius: var(--radius-md);
  font-size: 13px; border: 1px solid;
}
.llm-test-result.ok {
  background: rgba(34,197,94,0.08); border-color: rgba(34,197,94,0.3); color: #22c55e;
}
.llm-test-result.error {
  background: rgba(239,68,68,0.08); border-color: rgba(239,68,68,0.3); color: #ef4444;
}
.test-result-header {
  display: flex; justify-content: space-between; align-items: center;
  font-weight: 600; margin-bottom: 4px;
}
.test-latency { font-family: var(--font-mono); font-size: 12px; }
.test-reply { font-size: 12px; color: var(--text-secondary); word-break: break-all; }
.test-detail { font-size: 12px; color: var(--text-secondary); word-break: break-all; margin-top: 4px; }
</style>
