# SecurityAgent · 通用网络安全智能体

> 五元闭环架构：感知 → 认知（ATT&CK + LLM）→ 决策（四通道分层）→ 执行（自主命令）→ 进化（增量训练）
>
> 技术栈：Python · FastAPI · PyTorch · scikit-learn · Vue 3 · ECharts · Docker

---

## 快速启动

### Docker 一键部署

在项目根目录执行。脚本会检查 Docker/Compose、Docker 守护进程、`RUN_MODE=mock`、5173/8001 端口和至少 5 GiB 可用磁盘空间，并在缺失时初始化本地配置与运行目录。

```bash
# Linux
bash deploy/scripts/setup.sh
```

```powershell
# Windows PowerShell 5.1
powershell.exe -ExecutionPolicy Bypass -File .\deploy\scripts\setup.ps1
```

也可手动启动：

```powershell
docker compose -f deploy/docker-compose.yml up -d --build
```

一键脚本仅允许解析后的后端 `RUN_MODE` 精确为 `mock`，并在 180 秒共享期限内等待容器健康和 HTTP 验证。启动后失败会保留现场，并输出 Compose 状态及最近 100 行前后端日志。

| 服务 | 地址 | 说明 |
| --- | --- | --- |
| 前端 | http://localhost:5173 | Vue 3 大屏 |
| 后端 | http://localhost:8001 | FastAPI 引擎 |

### 常用命令

| 命令 | 作用 |
| --- | --- |
| `docker compose -f deploy/docker-compose.yml ps` | 查看容器状态 |
| `docker compose -f deploy/docker-compose.yml logs -f backend` | 后端实时日志 |
| `docker compose -f deploy/docker-compose.yml logs -f frontend` | 前端实时日志 |
| `docker compose -f deploy/docker-compose.yml down` | 停止并移除容器 |
| `docker compose -f deploy/docker-compose.yml up -d --build` | 重新构建 + 启动 |

---

## 系统架构

```
┌─────────────────────────────────────────────────────┐
│                   Vue 3 大屏 (5173)                   │
│   态势总览 │ 日志管理 │ 决策处置 │ 模型进化 │ 测试控制台  │
└──────────────────────┬──────────────────────────────┘
                       │ REST API + WebSocket
┌──────────────────────▼──────────────────────────────┐
│                 FastAPI 后端 (8001)                   │
│  ┌──────────┬──────────┬──────────┬──────────┐      │
│  │ 感知层    │ 认知层    │ 决策层    │ 执行层    │      │
│  │ 日志清洗  │ ATT&CK   │ 浅层规则  │ 演示/半自动│     │
│  │ 归一化    │ LLM语义  │ 进化模型  │ /生产模式 │      │
│  │          │ 攻击链   │ 深层LLM  │ 自主命令  │      │
│  │          │          │ DQN      │          │      │
│  └──────────┴──────────┴──────────┴──────────┘      │
│  ┌──────────────────────────────────────────┐       │
│  │ 进化层: TF-IDF + LR 增量训练, 每50条触发   │       │
│  └──────────────────────────────────────────┘       │
└─────────────────────────────────────────────────────┘
```

### 决策层四通道优先级

| 优先级 | 通道 | 触发条件 | 说明 |
| --- | --- | --- | --- |
| 1 (最高) | 浅层规则 | 始终执行 | 策略表查表，已知威胁毫秒级匹配 |
| 2 | 进化模型 | 始终咨询 | 置信度 ≥ 0.75 且建议不同时覆盖浅层 |
| 3 | 深层 LLM | 浅层未命中时 | 调用 LLM API 推理未知威胁策略 |
| 4 | DQN 强化学习 | DECISION_MODE=dqn | 强化学习探索最优长期策略 |
| 5 (兜底) | 策略表默认值 | 以上均未命中 | 按风险等级返回默认动作 |

---

## 页面

| 页面 | 路径 | 对应闭环 | 功能 |
| --- | --- | --- | --- |
| 态势总览 | `/` | 全链路 | KPI卡片、风险分布、攻击趋势、ATT&CK技术分布、威胁预测、攻击链回放 |
| 日志管理 | `/logs` | 感知层 | 安全日志列表、处理状态跟踪 |
| 决策处置 | `/decision` | 决策+执行 | 决策统计、五元链路回放、实时日志大屏(WebSocket) |
| 模型进化 | `/evolve` | 进化层 | 训练状态、样本分布、模型指标、混淆矩阵评估 |
| 测试控制台 | `/admin` | 全局 | LLM模式热切换、训练阈值调整、手动训练、样本/模型重置 |

> 测试控制台通过 `VITE_SHOW_ADMIN` 环境变量控制显隐，最终交付时设为 `false` 即可隐藏。

---

## 运行模式

通过环境变量 `RUN_MODE` 切换：

| 模式 | 值 | 说明 |
| --- | --- | --- |
| 演示模式 | `mock` | 内置数据 + 内置LLM + 演示执行 |
| 半自动 | `semi` | 内置数据 + 内置LLM + 变更动作审计 + 只读巡检/监控 |
| 生产 | `prod` | 真实数据采集 + 在线LLM + 受支持防火墙命令 |

```yaml
# docker-compose.yml 中修改
environment:
  - RUN_MODE=mock
```

执行边界统一采用参数数组和 `shell=False`。当前生产模式支持 Linux 封禁、Windows 封禁与隔离；Linux 隔离及两平台限流会安全降级。`ROLLBACK_WINDOW_SECONDS`（默认 30 秒）控制 Linux/Windows 快照撤销窗口，未知或平台不匹配的快照不会启动系统命令。

---

## LLM 配置

支持任意 OpenAI 兼容 API（OpenAI / DeepSeek / 千问 / Ollama 等）。

编辑 `config/settings.yaml`：

```yaml
LLM_API_KEY: "your-api-key"
LLM_BASE_URL: "https://api.openai.com/v1"
LLM_MODEL_NAME: "gpt-3.5-turbo"
LLM_PROVIDER_TYPE: "openai"
```

未配置时自动降级为内置模式（本地规则引擎，零API成本）。可通过测试控制台或 API 在运行时热切换 LLM 模式，无需重启后端。

---

## 项目结构

```
security-agent/
├── backend/                         # FastAPI 后端
│   ├── main.py                      # 入口
│   ├── api/v1/                      # API 路由
│   │   ├── dashboard.py             # 大屏态势总览
│   │   ├── collect.py               # 日志采集
│   │   ├── decide.py                # 决策处置
│   │   ├── evolve.py                # 进化模型
│   │   ├── admin.py                 # 测试控制台
│   │   ├── decision_log.py          # WebSocket 决策日志
│   │   └── execute_status.py        # WebSocket 执行状态
│   ├── core/                        # 配置 + 数据库 + 编排器 + 认证
│   │   ├── config.py                # 配置加载
│   │   ├── database.py              # 数据库初始化 + 连接
│   │   ├── orchestrator.py          # 五元闭环编排
│   │   ├── auth.py                  # API 认证
│   │   ├── validator.py             # 输入校验
│   │   ├── rate_limit.py            # 速率限制
│   │   └── log_sanitizer.py         # 日志脱敏
│   └── services/                    # 感知/认知/决策/执行/进化
│       ├── perception.py            # 95条日志模板 + 82条清洗规则
│       ├── cognition.py             # LLM认知分析 + ATT&CK映射
│       ├── decision.py              # 四通道分层决策
│       ├── evolve.py                # TF-IDF + LR 进化模型 (含模糊标签匹配)
│       ├── evolve_scheduler.py      # 自动训练调度器
│       ├── evolve_training.py       # 训练编排
│       ├── execute.py               # 执行引擎入口
│       ├── execute_commands.py      # 执行命令定义
│       ├── execute_rollback.py      # 执行回滚
│       ├── execute_feedback.py      # 执行反馈 (进化样本)
│       ├── execute_report.py        # 复盘报告生成
│       ├── execute_status.py        # 执行状态跟踪
│       ├── decision_log_broker.py   # 实时日志推送
│       ├── attack_path.py           # 攻击链分析
│       ├── firewall.py              # 防火墙规则管理
│       └── firewall_*.py            # 防火墙回滚/持久化/校验
│
├── ai/                              # AI 算法
│   ├── llm/                         # LLM 适配 (兼容 OpenAI/DeepSeek/千问/Ollama)
│   │   ├── llm_base.py              # LLM 基类 + 多Provider适配
│   │   └── prompt_templates.py      # 认知分析提示词模板
│   ├── rl/                          # DQN 强化学习
│   │   ├── dqn_agent.py             # DQN 智能体
│   │   ├── environment.py           # 决策环境
│   │   ├── reward.py                # 奖励矩阵
│   │   └── train_dqn.py             # DQN 训练脚本
│   ├── detection/                   # 1D-CNN 异常检测
│   │   ├── anomaly_detect.py        # 异常检测模型
│   │   ├── data_loader.py           # 数据加载器
│   │   ├── train_anomaly.py         # 训练脚本
│   │   ├── prepare_data.py          # 数据预处理
│   │   └── download_cicids.py       # CICIDS2017 数据集下载
│   └── graph/                       # 图神经网络 (GNN)
│       └── attack_chain_gnn.py      # 攻击链 GNN 分析
│
├── frontend/                        # Vue 3 前端
│   └── src/
│       ├── views/                   # 页面组件
│       │   ├── Dashboard.vue        # 态势总览
│       │   ├── LogManage.vue        # 日志管理
│       │   ├── Decision.vue         # 决策处置
│       │   ├── Evolve.vue           # 模型进化
│       │   ├── Admin.vue            # 测试控制台
│       │   └── NotFound.vue         # 404 页面
│       ├── components/              # 通用组件
│       │   ├── DecisionLogPanel.vue # 五元链路回放面板
│       │   └── ExecutionStatusPanel.vue  # 执行状态面板
│       ├── api/                     # API 调用层
│       │   ├── index.ts             # 主 API 封装
│       │   ├── admin.ts             # 测试控制台 API
│       │   ├── types.ts             # 类型定义
│       │   ├── decision-log.ts      # 决策日志 WebSocket
│       │   ├── execute-status.ts    # 执行状态 WebSocket
│       │   ├── mock-adapter.ts      # 演示模式适配器
│       │   ├── mock-data.ts         # 演示数据生成
│       │   └── mock-routes.ts       # 演示路由
│       ├── composables/             # 组合式函数
│       │   ├── useExecutionStatus.ts
│       │   └── useLogTable.ts
│       ├── router/                  # 路由配置
│       ├── styles/                  # 样式文件
│       ├── App.vue                  # 主应用组件
│       └── main.ts                  # 入口
│
├── collector/                       # 真实数据采集器
│   ├── scapy_probe.py               # Scapy 流量探针
│   ├── syslog_server.py             # Syslog 服务器 (UDP 514/5140)
│   └── log_ingest.py                # 日志接入
│
├── data_collector/                  # 数据采集客户端
│   └── collector_client.py          # 采集客户端
│
├── deploy/                          # Docker 部署
│   ├── docker/                      # Dockerfile (前后端)
│   │   ├── Dockerfile.backend
│   │   ├── Dockerfile.frontend
│   │   └── nginx.conf               # Nginx 反向代理 (含 WebSocket)
│   ├── docker-compose.yml           # 标准编排
│   ├── docker-compose.prod.yml      # 生产编排
│   └── scripts/                     # 一键部署脚本
│       ├── setup.sh                 # Linux
│       └── setup.ps1                # Windows
│
├── config/                          # 配置文件
│   ├── settings.yaml                # 实际配置
│   └── settings.example.yaml        # 配置模板
│
├── docs/                            # 文档
│   ├── 技术方案.md                   # 技术方案
│   ├── 操作手册.md                   # 操作手册
│   ├── 用户手册.md                   # 用户手册
│   ├── 部署指南.md                   # 部署指南
│   ├── 模型训练文档.md               # 模型训练说明
│   ├── 编码规范指南.md               # 编码规范
│   ├── openapi.yaml                 # API 文档
│   ├── test-guide/                  # 测试指南
│   ├── system-review/               # 系统审查报告
│   └── week3-task-plan/             # 第三周任务计划
│
├── tests/                           # 测试套件
│   ├── integration_test.py          # 集成测试 (21项)
│   ├── conftest.py                  # 测试配置
│   ├── test_perception.py           # 感知层测试
│   ├── test_cognition.py            # 认知层测试
│   ├── test_decision.py             # 决策层测试
│   ├── test_execute.py              # 执行层测试
│   ├── test_evolve_filter.py        # 进化层过滤测试
│   ├── test_evolve_scheduler.py     # 进化层调度测试
│   ├── test_execute_status.py       # 执行状态测试
│   ├── test_firewall_rollback.py    # 防火墙回滚测试
│   ├── test_deploy_setup.py         # 部署脚本测试
│   └── ...                          # 更多测试文件
│
├── data/                            # 数据目录
│   ├── datasets/cicids2017/         # CICIDS2017 数据集
│   ├── models/                      # 模型持久化
│   └── processed/                   # 预处理数据
│
├── db/                              # 数据库
│   └── security.db                  # SQLite 业务数据
│
├── model/                           # 模型文件
│   ├── detect_model.pkl             # 进化模型 (TF-IDF + LogisticRegression)
│   ├── vec.pkl                      # TF-IDF 向量化器
│   ├── dqn_model.pth                # DQN 强化学习模型
│   └── anomaly_cnn.pth              # 1D-CNN 异常检测模型
│
├── report/                          # 复盘报告输出
├── sample_data/                     # 样本数据
├── web_platform/                    # Web 平台相关
├── security-agent-soc/              # SOC 主题配置
├── system-adjustment-report/        # 系统调整优化报告
├── security-agent-test-report/      # 系统测试报告
├── requirements.txt                 # Python 依赖
├── requirements-rl.txt              # 强化学习额外依赖
├── Dockerfile.rl                    # 强化学习 Dockerfile
├── init_db.py                       # 数据库初始化脚本
└── README.md
```

---

## 数据落盘

| 路径 | 内容 |
| --- | --- |
| `db/security.db` | SQLite 业务数据 (raw_log, clean_data, decision_log, evolve_sample 等) |
| `model/detect_model.pkl` | 进化模型 (TF-IDF + LogisticRegression) |
| `model/vec.pkl` | TF-IDF 向量化器 |
| `model/dqn_model.pth` | DQN 强化学习模型 |
| `model/anomaly_cnn.pth` | 1D-CNN 异常检测模型 |
| `data/datasets/` | 训练数据集 (CICIDS2017) |
| `data/processed/` | 预处理后的训练数据 |
| `report/` | 复盘报告 |

### 自动训练调度

- 每累计 50 条实际新样本自动训练；按 `id` 水位统计实际行数，ID 空洞不会被误计。
- 每日训练时间默认 `02:00`，可通过 `EVOLVE_DAILY_TRAIN_TIME` 配置；样本提交也会立即唤醒调度器，兜底检查最长 2 秒。
- 任意来源成功都会推进训练水位；失败快照会被抑制，只有出现更大样本 ID 后才允许阈值触发重试。
- 启动顺序为"恢复中断日志 → 当日定时任务 → 重新计算阈值"，训练日志持久化在 SQLite。
- 当前协调器仅支持单 Uvicorn worker；停止服务不会强制终止已开始的训练，模型与向量器仍为两个独立文件覆盖。

### 进化模型评估

模型使用 80/20 时间分割训练/测试集评估，指标包括：

- **Accuracy**：整体准确率
- **Macro F1 / Weighted F1**：不受类别不平衡影响的综合指标
- **各类别 Precision / Recall / F1**：混淆矩阵 + 热力图可视化
- **标签模糊匹配**：自动将未知标签通过子串匹配映射到白名单（89个标签），减少训练噪声

---

## Docker GPU 可选部署

LLM 微调推理服务（`llm-server`）通过 Compose profile 控制，默认不启动：

```bash
# 无 GPU 环境（默认）：仅启动 backend + frontend，认知层自动使用仿真模式
docker compose -f deploy/docker-compose.yml up -d --build

# 有 GPU 环境：额外启动 llm-server（vLLM/Qwen2-1.5B 推理）
docker compose -f deploy/docker-compose.yml --profile gpu up -d --build
```

无 GPU 时，`backend` 容器的 `LLM_FALLBACK_MODE=simulate` 会使认知层在无法连接 LLM 服务时自动降级为仿真响应，不影响五元闭环运转。

---

## 模型训练与测试

### DQN 强化学习模型

```bash
# 训练 DQN 模型（5000 episodes，含未知威胁样本占比≥20%）
python -m ai.rl.train_dqn
# 模型输出: model/dqn_model.pth
```

### 1D-CNN 异常检测模型

```bash
# 训练异常检测模型（CICIDS2017 数据集，30 epochs）
python -m ai.detection.train_anomaly
# 模型输出: model/anomaly_cnn.pth
# 验收阈值: test_acc ≥ 92%
```

### LLM 安全领域微调（可选）

基座模型 Qwen2-1.5B-Instruct + LoRA（rank=8, alpha=16），773 条安全日志配对样本。详见 [docs/LLM微调训练与部署指南.md](docs/LLM微调训练与部署指南.md)。

### 综合测试

```bash
# 五元闭环全面测试（感知→认知→决策→执行→进化）
python test_comprehensive.py
# 测试报告: docs/系统综合测试报告.md
```

---

## 健康验证

```powershell
curl http://localhost:8001/api/health
# → {"status":"healthy","run_mode":"mock","llm_mode":"simulate","evolve_ready":false}
```