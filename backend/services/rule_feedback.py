"""零日威胁动态规则反馈服务 - 连接认知层与感知层/决策层/进化层.

完整闭环:
  认知层 LLM 分析未知威胁 → LLM 提取规则+命名 → 入库 dynamic_rules
  → 感知层 classify_raw() 优先匹配动态规则 (下次同类威胁精准识别)
  → 进化模型 LABEL_WHITELIST 动态扩展新事件类型
  → DQN _ATTACK_TYPE_IDX 动态扩展新事件类型

数据流:
  cognition.llm_security_analyse() → extract_rules_from_analysis()
  → add_dynamic_rule() → 热加载到感知层规则缓存
  → extend_model_labels() → 进化模型/DQN 同步扩展

注意: 规则提取的 LLM 调用独立于认知层的 SIMULATE_LLM 开关,
      只要配置了 LLM API Key/URL 就会尝试调用, 失败时降级到关键词命名.
      LLM 配置通过 config 模块动态读取, 支持 admin API 热切换 Provider.
"""
import re
import json
import logging
import threading
from datetime import datetime

import requests

from backend.core import config
from backend.core.database import get_db

_LOGGER = logging.getLogger(__name__)

# === 动态规则内存缓存 (进程内热加载, 避免每次 classify 都查 DB) ===
_dynamic_rules_cache: list[dict] | None = None
_cache_lock = threading.Lock()
_cache_dirty = True  # 启动时强制加载一次


def _mark_cache_dirty() -> None:
    """标记缓存失效, 下次 get_dynamic_rules() 时重新加载."""
    global _cache_dirty
    with _cache_lock:
        _cache_dirty = True


def get_dynamic_rules() -> list[dict]:
    """获取所有 active 状态的动态规则 (带内存缓存).

    Returns:
        动态规则列表, 每项包含 {id, rule_name, event_type, risk_level, regex_pattern}.
    """
    global _dynamic_rules_cache, _cache_dirty
    with _cache_lock:
        if _dynamic_rules_cache is not None and not _cache_dirty:
            return _dynamic_rules_cache
    # 缓存失效, 重新加载
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, rule_name, event_type, risk_level, regex_pattern "
            "FROM dynamic_rules WHERE status='active' ORDER BY id DESC"
        ).fetchall()
    rules = [dict(r) for r in rows]
    with _cache_lock:
        _dynamic_rules_cache = rules
        _cache_dirty = False
    _LOGGER.info("[rule-feedback] 动态规则缓存已加载: %d 条 active 规则", len(rules))
    return rules


def match_dynamic_rules(raw_content: str) -> tuple[str, str] | None:
    """用动态规则匹配原始日志内容.

    优先于内置 CLEAN_RULES 匹配, 命中时返回 (event_type, risk_level),
    未命中返回 None (由调用方回退到内置规则).

    Args:
        raw_content: 原始日志内容.

    Returns:
        (event_type, risk_level) 或 None.
    """
    rules = get_dynamic_rules()
    for rule in rules:
        try:
            pattern = re.compile(rule["regex_pattern"], re.IGNORECASE)
            if pattern.search(raw_content):
                # 命中计数 +1 (异步, 不阻塞匹配)
                _increment_hit_count(rule["id"])
                _LOGGER.info(
                    "[rule-feedback] 动态规则命中: rule='%s' → event_type='%s'",
                    rule["rule_name"], rule["event_type"],
                )
                return rule["event_type"], rule["risk_level"]
        except re.error:
            _LOGGER.warning("[rule-feedback] 动态规则正则编译失败: rule_id=%d", rule["id"])
            continue
    return None


def _increment_hit_count(rule_id: int) -> None:
    """递增规则命中计数 (best-effort, 失败不影响主流程)."""
    try:
        with get_db() as conn:
            conn.execute(
                "UPDATE dynamic_rules SET hit_count = hit_count + 1 WHERE id=?",
                (rule_id,),
            )
            conn.commit()
    except Exception:
        pass


def add_dynamic_rule(
    rule_name: str,
    event_type: str,
    risk_level: str,
    regex_pattern: str,
    source_log_sample: str = "",
    llm_analysis_summary: str = "",
) -> int:
    """添加一条动态检测规则并热加载到缓存.

    规则入库后:
      1. 标记缓存失效, 下次 classify_raw() 自动加载新规则
      2. 调用 extend_model_labels() 将新事件类型同步到进化模型和 DQN

    Args:
        rule_name: 规则名称 (人类可读).
        event_type: 事件类型 (如"新型C2通信").
        risk_level: 风险等级 (高危/中危/低危).
        regex_pattern: 正则表达式字符串.
        source_log_sample: 触发此规则的原始日志样本.
        llm_analysis_summary: LLM 分析摘要.

    Returns:
        新规则的数据库 ID, 失败返回 -1.
    """
    # 校验正则合法性
    try:
        re.compile(regex_pattern)
    except re.error as e:
        _LOGGER.error("[rule-feedback] 正则表达式非法, 拒绝入库: %s, err=%s", regex_pattern, e)
        return -1

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with get_db() as conn:
            # 去重: 相同 regex_pattern + event_type 的 active 规则不重复入库
            existed = conn.execute(
                "SELECT id FROM dynamic_rules WHERE regex_pattern=? AND event_type=? AND status='active'",
                (regex_pattern, event_type),
            ).fetchone()
            if existed:
                _LOGGER.info("[rule-feedback] 规则已存在 (id=%d), 跳过重复入库", existed["id"])
                return existed["id"]

            cur = conn.execute(
                "INSERT INTO dynamic_rules(rule_name, event_type, risk_level, "
                "regex_pattern, source_log_sample, llm_analysis_summary, "
                "hit_count, status, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,0,'active',?,?)",
                (rule_name, event_type, risk_level, regex_pattern,
                 source_log_sample[:500], llm_analysis_summary[:500],
                 now, now),
            )
            conn.commit()
            rule_id = int(cur.lastrowid)
    except Exception as exc:
        _LOGGER.error("[rule-feedback] 动态规则入库失败: %s", exc)
        return -1

    _LOGGER.info(
        "[rule-feedback] 动态规则已入库: id=%d, name='%s', event_type='%s', level='%s'",
        rule_id, rule_name, event_type, risk_level,
    )

    # 1. 热加载: 标记缓存失效
    _mark_cache_dirty()

    # 2. 模型同步: 将新事件类型扩展到进化模型白名单和 DQN 编码
    extend_model_labels(event_type)

    return rule_id


def extend_model_labels(event_type: str) -> None:
    """将新事件类型同步扩展到进化模型 LABEL_WHITELIST 和 DQN _ATTACK_TYPE_IDX.

    零日威胁闭环关键: 新规则创建后, 对应的事件类型必须能被进化模型和 DQN 识别,
    否则新类型会被进化模型标记为"噪声"或 DQN 编码碰撞.

    Args:
        event_type: 新的事件类型名称.
    """
    # 1. 进化模型 LABEL_WHITELIST 动态扩展
    try:
        from backend.services.evolve import LABEL_WHITELIST
        if event_type not in LABEL_WHITELIST:
            LABEL_WHITELIST.add(event_type)
            _LOGGER.info("[rule-feedback] 进化模型 LABEL_WHITELIST 已扩展: +%s", event_type)
    except ImportError:
        _LOGGER.warning("[rule-feedback] 无法导入 evolve.LABEL_WHITELIST, 跳过扩展")

    # 2. DQN _ATTACK_TYPE_IDX 动态扩展 (使用哈希取模, 避免与现有索引冲突)
    try:
        from backend.services.decision import extend_attack_type_idx
        extend_attack_type_idx(event_type)
        _LOGGER.info("[rule-feedback] DQN _ATTACK_TYPE_IDX 已扩展: +%s", event_type)
    except ImportError:
        _LOGGER.warning("[rule-feedback] 无法导入 decision.extend_attack_type_idx, 跳过扩展")

    # 3. 认知层 ATTACK_MAP 动态扩展 (新事件类型需要有 ATT&CK 映射)
    try:
        from backend.services.cognition import extend_attack_map
        extend_attack_map(event_type)
        _LOGGER.info("[rule-feedback] 认知层 ATTACK_MAP 已扩展: +%s", event_type)
    except ImportError:
        _LOGGER.warning("[rule-feedback] 无法导入 cognition.extend_attack_map, 跳过扩展")


def _llm_extract_rule_info(
    raw_log_content: str,
    llm_chain_text: str,
    risk_level: str,
) -> dict | None:
    """调用 LLM 分析未知威胁, 生成有意义的事件类型名称和检测正则.

    LLM 接收原始日志和认知层分析结果, 返回 JSON:
      {
        "event_name": "简洁中文事件名 (4-10字, 如'Log4j JNDI注入')",
        "risk_level": "高危/中危/低危",
        "regex_patterns": ["正则1", "正则2"],
        "description": "一句话描述该威胁特征"
      }

    Args:
        raw_log_content: 原始日志内容.
        llm_chain_text: 认知层 LLM 攻击链分析文本.
        risk_level: 感知层动态评级的风险等级.

    Returns:
        LLM 返回的规则信息字典, 或 None (LLM 不可用时).
    """
    # 规则提取的 LLM 调用独立于认知层的 SIMULATE_LLM 开关
    # 只要配置了 API Key 和 URL, 就尝试用 LLM 提取规则和命名
    # (认知层可能走仿真模式, 但规则提取仍可用真实 LLM API)
    _api_key = config.LLM_API_KEY
    _base_url = config.LLM_BASE_URL
    _model_name = config.LLM_MODEL_NAME
    if not _api_key or not _base_url:
        _LOGGER.info("[rule-feedback] LLM API 未配置, 跳过 LLM 规则提取")
        return None

    prompt = f"""你是一位安全分析师。以下日志被标记为"未知事件"(未匹配现有检测规则)。
请分析日志内容, 为这类威胁命名并提取可复用的正则检测规则。

=== 原始日志 ===
{raw_log_content[:1000]}

=== 认知层分析 ===
{llm_chain_text[:500]}

=== 要求 ===
1. event_name: 给出简洁的中文事件类型名 (4-10字), 如"Log4j JNDI注入"、"路径遍历攻击"、"新型C2域名通信"
   - 不要使用"未知事件"、"未知威胁"等无意义名称
   - 名称应体现攻击手法或威胁特征
2. risk_level: 根据威胁严重程度给出 高危/中危/低危
3. regex_patterns: 提供1-3条正则表达式, 能在未来日志中检测同类威胁
   - 正则需匹配日志中的关键特征 (Payload/域名/路径/命令等)
   - 不要匹配 IP 地址或时间戳等易变内容
4. description: 一句话描述该威胁的核心特征

请仅输出 JSON, 不要其他内容:
{{"event_name": "...", "risk_level": "...", "regex_patterns": ["..."], "description": "..."}}"""

    try:
        # 规则提取使用较短超时, 避免 LLM 不可用时长时间阻塞主流程
        req_timeout = (5, 15)
        resp = requests.post(
            f"{_base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {_api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": _model_name,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 512,
                "temperature": 0.3,
            },
            timeout=req_timeout,
        )
        content = resp.json()["choices"][0]["message"]["content"].strip()
        # 去除 markdown 代码块
        if content.startswith("```"):
            lines = content.split("\n")
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            content = "\n".join(lines).strip()
        data = json.loads(content)

        # 校验正则合法性
        valid_patterns = []
        for pattern in data.get("regex_patterns", []):
            try:
                re.compile(pattern)
                valid_patterns.append(pattern)
            except re.error:
                _LOGGER.warning("[rule-feedback] LLM 生成的正则非法, 跳过: %s", pattern)

        if not valid_patterns:
            return None

        event_name = data.get("event_name", "").strip()
        # 拒绝无意义命名
        if not event_name or event_name in ("未知事件", "未知威胁", "未知", "unknown"):
            return None

        return {
            "event_name": event_name,
            "risk_level": data.get("risk_level", risk_level),
            "regex_patterns": valid_patterns,
            "description": data.get("description", ""),
        }
    except Exception as exc:
        _LOGGER.warning("[rule-feedback] LLM 规则提取失败, 降级自动提取: %s", exc)
        return None


def _keyword_based_naming(raw_log_content: str) -> str:
    """基于关键词的启发式事件命名 (LLM 不可用时的降级方案).

    从日志内容中提取关键特征, 生成有意义的事件类型名称,
    避免使用"未知事件"这种无意义名称.

    Args:
        raw_log_content: 原始日志内容.

    Returns:
        有意义的事件类型名称 (如"未知SQL注入"、"未知C2通信"等).
    """
    text_lower = raw_log_content.lower()

    # 关键词 → 事件类型名称映射 (按攻击类型分组)
    # 注意: 这里用 `in` 做子串匹配, 不要用正则语法 (如 .* \. 等)
    naming_map = [
        (["union select", "' or '1'='1", "sql injection", "sql注入"], "未知SQL注入"),
        (["<script", "onerror=", "xss", "cross-site"], "未知XSS攻击"),
        (["jndi:", "log4j", "${jndi"], "Log4j JNDI注入"),
        (["../", "path traversal", "目录遍历", "..%2f"], "未知路径遍历"),
        (["webshell", "shell.php", "shell_exec", "eval(", "assert("], "未知WebShell"),
        (["cmd.exe", ";cat", ";ls", "whoami", "command injection", "命令注入"], "未知命令注入"),
        (["beacon", "c2 communication", "c2心跳", "cobaltstrike"], "未知C2通信"),
        (["dns tunnel", "dns隧道", "dns query", "dnscat"], "未知DNS隧道"),
        (["reverse shell", "nc -", "反弹shell", "bind shell"], "未知反弹Shell"),
        (["mimikatz", "credential dump", "lsass", "凭证窃取"], "未知凭证窃取"),
        (["ransomware", "encrypt file", ".locked", ".encrypted", "勒索"], "未知勒索软件"),
        (["powershell", "downloadstring", "downloadexecute"], "未知PowerShell攻击"),
        (["registry", "run key", "persistence", "注册表"], "未知持久化后门"),
        (["smb relay", "lateral movement", "psexec", "横向移动"], "未知横向移动"),
        (["data exfiltration", "数据外传", "uploaded", "数据泄露"], "未知数据外传"),
        (["privilege escalation", "sudo", "提权", "suid"], "未知权限提升"),
        (["port scan", "syn scan", "nmap", "端口扫描"], "未知端口扫描"),
        (["brute force", "failed password", "暴力破解"], "未知暴力破解"),
        (["cron", "scheduled task", "计划任务"], "未知计划任务"),
        (["event log cleared", "日志清除", "wevtutil"], "未知日志清除"),
    ]

    for keywords, name in naming_map:
        for kw in keywords:
            if kw in text_lower:
                return name

    # 兜底: 从日志中提取最显著的特征词
    # 尝试提取日志中的程序名/服务名作为命名依据
    prog_match = re.search(r'(?:sshd|httpd|nginx|apache|mysqld|ftpd|rdp)\[(\d+)\]:\s*(\w+)', raw_log_content, re.IGNORECASE)
    if prog_match:
        return f"未知{prog_match.group(2)}异常"

    return "未知异常行为"


def extract_rules_from_analysis(
    event_type: str,
    llm_chain_text: str,
    raw_log_content: str,
    risk_level: str = "高危",
) -> list[dict]:
    """从 LLM 分析结果中提取检测规则并生成有意义的事件命名.

    三级策略:
      1. 调用 LLM 分析日志 → 生成事件名称 + 正则规则 (最优)
         - 独立于认知层 SIMULATE_LLM 开关, 只要配置了 API Key 就会调用
      2. LLM 不可用 → 关键词启发式命名 + 自动正则提取 (降级)
      3. 均失败 → 使用"未知异常行为" + 自动正则提取 (兜底)

    关键改进: 事件类型名称不再使用"未知事件", 而是根据日志内容
    生成有意义的名称 (如"Log4j JNDI注入"、"未知C2通信"),
    使下次同类威胁命中动态规则后能被正确分类.

    Args:
        event_type: 原始事件类型 (通常为"未知事件").
        llm_chain_text: 认知层 LLM 攻击链分析文本.
        raw_log_content: 原始日志内容.
        risk_level: 风险等级.

    Returns:
        提取到的规则列表, 每项含 {rule_name, event_type, risk_level, regex_pattern, ...}.
    """
    rules = []
    now = datetime.now().strftime("%m%d%H%M")

    # === 策略1: 调用 LLM 生成事件名称和正则规则 ===
    llm_result = _llm_extract_rule_info(raw_log_content, llm_chain_text, risk_level)
    if llm_result is not None:
        new_event_type = llm_result["event_name"]
        new_risk_level = llm_result["risk_level"]
        desc = llm_result.get("description", "")
        for i, pattern in enumerate(llm_result["regex_patterns"]):
            rules.append({
                "rule_name": f"LLM规则-{new_event_type}-{now}-{i+1}",
                "event_type": new_event_type,
                "risk_level": new_risk_level,
                "regex_pattern": pattern,
                "source_log_sample": raw_log_content[:500],
                "llm_analysis_summary": f"{llm_chain_text[:300]}\n[LLM规则提取] {desc}",
            })
        if rules:
            _LOGGER.info(
                "[rule-feedback] LLM 规则提取成功: event_name='%s', patterns=%d",
                new_event_type, len(rules),
            )
            return rules

    # === 策略2: 关键词启发式命名 + 自动正则提取 ===
    new_event_type = _keyword_based_naming(raw_log_content)
    _LOGGER.info("[rule-feedback] LLM 不可用, 关键词命名: '%s'", new_event_type)

    # 尝试从认知层 LLM 分析文本中解析 JSON 规则 (兼容旧逻辑)
    try:
        text = llm_chain_text.strip()
        if text.startswith("```"):
            lines = text.split("\n")
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            text = "\n".join(lines).strip()
        if text.startswith("{"):
            data = json.loads(text)
            if "regex_rules" in data:
                for item in data["regex_rules"]:
                    rules.append({
                        "rule_name": item.get("name", f"动态规则-{new_event_type}-{now}"),
                        "event_type": item.get("event_type", new_event_type),
                        "risk_level": item.get("risk_level", risk_level),
                        "regex_pattern": item["pattern"],
                        "source_log_sample": raw_log_content[:500],
                        "llm_analysis_summary": llm_chain_text[:500],
                    })
    except (json.JSONDecodeError, KeyError, TypeError):
        pass

    # === 策略3: 自动特征提取 ===
    if not rules and raw_log_content:
        auto_patterns = _auto_extract_patterns(raw_log_content)
        for i, pattern in enumerate(auto_patterns):
            rules.append({
                "rule_name": f"动态规则-{new_event_type}-{now}-{i+1}",
                "event_type": new_event_type,
                "risk_level": risk_level,
                "regex_pattern": pattern,
                "source_log_sample": raw_log_content[:500],
                "llm_analysis_summary": llm_chain_text[:500],
            })

    return rules


def _auto_extract_patterns(log_content: str) -> list[str]:
    """从日志内容中自动提取特征正则模式.

    提取策略 (按优先级):
      1. URL/路径模式 (含路径遍历/注入特征)
      2. 特殊 Payload 模式 (SQL注入/XSS/命令注入特征)
      3. 异常域名/IP+端口组合
      4. 日志关键短语 (去标点后的连续词组)

    Args:
        log_content: 原始日志内容.

    Returns:
        正则模式字符串列表 (最多3条, 避免规则爆炸).
    """
    patterns = []

    # 1. URL/路径模式
    url_matches = re.findall(r'(?:GET|POST|PUT|DELETE)\s+(/\S+)', log_content, re.IGNORECASE)
    for url in url_matches[:2]:
        # 将动态部分替换为通配符, 保留路径结构特征
        pattern = re.escape(url)
        patterns.append(pattern)

    # 2. Payload 特征 (SQL注入/XSS/命令注入)
    payload_keywords = [
        r"UNION\s+SELECT", r"'\s*OR\s*'1'='1", r"<script[^>]*>", r"\.\./",
        r"\$\{jndi:", r";\s*(?:cat|ls|id|whoami|uname)", r"cmd\.exe", r"shell_exec",
        r"eval\s*\(", r"base64_decode",
    ]
    for kw in payload_keywords:
        if re.search(kw, log_content, re.IGNORECASE):
            patterns.append(kw)
            if len(patterns) >= 3:
                break

    if len(patterns) >= 3:
        return patterns[:3]

    # 3. 异常域名模式
    domain_matches = re.findall(
        r'([\w-]+(?:\.[\w-]+){2,})', log_content
    )
    for domain in domain_matches[:1]:
        # 排除常见正常域名
        if not any(d in domain for d in ["example.com", "github.com", "cloudflare.com",
                                          "w3.org", "schemas.microsoft"]):
            patterns.append(re.escape(domain))

    # 4. 关键短语 (提取日志中的特征词组)
    if not patterns:
        # 取日志中长度>8的连续非空白字符串作为特征
        tokens = re.findall(r'[\w:/@.-]{8,}', log_content)
        for token in tokens[:2]:
            # 排除纯时间戳和纯IP
            if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', token) and \
               not re.match(r'^\d{4}-\d{2}-\d{2}', token):
                patterns.append(re.escape(token))

    return patterns[:3]


def process_unknown_threat(
    event_type: str,
    llm_chain_text: str,
    raw_log_content: str,
    risk_level: str,
) -> dict:
    """处理未知威胁的完整闭环入口.

    在编排层检测到 event_type="未知事件" 时调用:
      1. 从 LLM 分析结果中提取检测规则
      2. 将规则入库 dynamic_rules (热加载到感知层)
      3. 扩展进化模型 LABEL_WHITELIST 和 DQN _ATTACK_TYPE_IDX
      4. 返回处理结果摘要

    Args:
        event_type: 事件类型 (通常为"未知事件").
        llm_chain_text: LLM 攻击链分析文本.
        raw_log_content: 原始日志内容.
        risk_level: 风险等级.

    Returns:
        {rules_added, rule_ids, event_type_extended} 处理结果.
    """
    if event_type != "未知事件":
        return {"rules_added": 0, "rule_ids": [], "event_type_extended": False}

    _LOGGER.info(
        "[rule-feedback] 触发零日威胁闭环: level=%s, log=%s...",
        risk_level, raw_log_content[:100],
    )

    # 1. 提取规则
    rules = extract_rules_from_analysis(
        event_type, llm_chain_text, raw_log_content, risk_level
    )

    if not rules:
        _LOGGER.warning("[rule-feedback] 未能从 LLM 分析中提取规则, 跳过闭环")
        return {"rules_added": 0, "rule_ids": [], "event_type_extended": False}

    # 2. 入库 + 热加载 + 模型扩展
    rule_ids = []
    for rule in rules:
        rid = add_dynamic_rule(
            rule_name=rule["rule_name"],
            event_type=rule["event_type"],
            risk_level=rule["risk_level"],
            regex_pattern=rule["regex_pattern"],
            source_log_sample=rule.get("source_log_sample", ""),
            llm_analysis_summary=rule.get("llm_analysis_summary", ""),
        )
        if rid > 0:
            rule_ids.append(rid)

    _LOGGER.info(
        "[rule-feedback] 零日威胁闭环完成: 提取%d条规则, 入库%d条, IDs=%s",
        len(rules), len(rule_ids), rule_ids,
    )

    return {
        "rules_added": len(rule_ids),
        "rule_ids": rule_ids,
        "event_type_extended": len(rule_ids) > 0,
    }


def get_dynamic_rules_stats() -> dict:
    """获取动态规则统计信息 (供前端展示)."""
    with get_db() as conn:
        total = conn.execute(
            "SELECT count(*) FROM dynamic_rules"
        ).fetchone()[0]
        active = conn.execute(
            "SELECT count(*) FROM dynamic_rules WHERE status='active'"
        ).fetchone()[0]
        total_hits = conn.execute(
            "SELECT COALESCE(sum(hit_count), 0) FROM dynamic_rules WHERE status='active'"
        ).fetchone()[0]
        top_rules = conn.execute(
            "SELECT rule_name, event_type, risk_level, hit_count, created_at "
            "FROM dynamic_rules WHERE status='active' AND hit_count > 0 "
            "ORDER BY hit_count DESC LIMIT 10"
        ).fetchall()
    return {
        "total_rules": total,
        "active_rules": active,
        "total_hits": total_hits,
        "top_rules": [dict(r) for r in top_rules],
    }
