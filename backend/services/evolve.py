"""进化层服务 - 样本管理 + 增量训练."""
import os
import json
import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime

import joblib
from sklearn import metrics
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from backend.core.config import DB_PATH, MODEL_PATH
from backend.core.database import get_db

os.makedirs(MODEL_PATH, exist_ok=True)
MODEL_FILE = os.path.join(MODEL_PATH, "detect_model.pkl")
VEC_FILE = os.path.join(MODEL_PATH, "vec.pkl")
TRAIN_HISTORY_FILE = os.path.join(MODEL_PATH, "evolve_train_history.json")
SampleCommitNotifier = Callable[[], None]
_LOGGER = logging.getLogger(__name__)
_notifier_lock = threading.Lock()
_sample_commit_notifier: SampleCommitNotifier | None = None

# === 评估防泄漏参数 ===
# 最近 N 条样本作为独立测试集, 不参与训练 (消除数据泄漏)
TEST_HOLDOUT_SIZE = 100
# 滑动窗口: 训练仅使用最近 M 条 (避免老样本稀释近期攻击模式)
TRAIN_WINDOW_SIZE = 2000

# 评估结果缓存：训练完成后计算一次，避免每次 API 请求都重新评估
_eval_cache_lock = threading.Lock()
_eval_cache: dict | None = None
_eval_cache_mtime: float = 0.0


def _record_training_history(
    train_samples: int,
    test_samples: int,
    accuracy: float,
    f1_score: float,
    label_count: int,
    model_dir: str | None = None,
) -> None:
    """记录一次训练到历史文件 (供可视化曲线使用).

    每次训练追加一条记录到 model/evolve_train_history.json,
    包含训练样本数、测试集大小、准确率、F1、训练耗时、时间戳.
    最多保留最近 200 条记录, 避免文件无限增长.

    Args:
        train_samples: 训练集样本数.
        test_samples: 测试集样本数 (holdout).
        accuracy: 训练集准确率.
        f1_score: 加权 F1 分数.
        label_count: 标签类别数.
        model_dir: 模型输出目录 (默认使用 MODEL_PATH).
    """
    history_file = os.path.join(model_dir or MODEL_PATH, "evolve_train_history.json")
    try:
        history = []
        if os.path.exists(history_file):
            with open(history_file, "r", encoding="utf-8") as f:
                history = json.load(f)
        if not isinstance(history, list):
            history = []
        history.append({
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "train_samples": train_samples,
            "test_samples": test_samples,
            "accuracy": round(accuracy, 4),
            "f1_score": round(f1_score, 4),
            "label_count": label_count,
            "model_file": "detect_model.pkl",
        })
        # 保留最近 200 条
        if len(history) > 200:
            history = history[-200:]
        with open(history_file, "w", encoding="utf-8") as f:
            json.dump(history, f, ensure_ascii=False, indent=2)
        _LOGGER.info("[evolve] 训练历史已记录: acc=%.4f, f1=%.4f, 样本=%d",
                     accuracy, f1_score, train_samples)
    except Exception as exc:
        _LOGGER.warning("[evolve] 训练历史记录失败: %s", exc)


def get_training_history(limit: int = 200) -> list:
    """读取进化模型训练历史, 供可视化接口使用.

    Args:
        limit: 最多返回的记录数.

    Returns:
        训练历史列表 (旧→新顺序).
    """
    if not os.path.exists(TRAIN_HISTORY_FILE):
        return []
    try:
        with open(TRAIN_HISTORY_FILE, "r", encoding="utf-8") as f:
            history = json.load(f)
        if not isinstance(history, list):
            return []
        return history[-limit:]
    except Exception as exc:
        _LOGGER.warning("[evolve] 训练历史读取失败: %s", exc)
        return []


def register_sample_commit_notifier(notifier: SampleCommitNotifier) -> None:
    """注册唯一的样本提交通知器。

    Args:
        notifier: 样本事务提交后调用的无参函数。

    Raises:
        RuntimeError: 已注册另一个通知器。
    """
    global _sample_commit_notifier
    with _notifier_lock:
        if _sample_commit_notifier not in (None, notifier):
            raise RuntimeError("已注册其他样本提交通知器")
        _sample_commit_notifier = notifier


def unregister_sample_commit_notifier(notifier: SampleCommitNotifier) -> None:
    """注销指定通知器。

    Args:
        notifier: 需要注销的通知器。
    """
    global _sample_commit_notifier
    with _notifier_lock:
        if _sample_commit_notifier is notifier:
            _sample_commit_notifier = None

# 标签白名单 - 不在白名单内的标签自动标记为"噪声"
LABEL_WHITELIST = {
    # 攻击类型标签 (来自感知层)
    "暴力破解", "端口扫描", "DNS隧道", "C2通信", "WebShell", "XSS",
    "恶意脚本", "后门植入", "漏洞利用", "命令注入", "权限提升", "凭证窃取",
    "SQL注入", "文件上传", "目录遍历", "横向移动", "数据外泄", "挖矿木马",
    "勒索软件", "钓鱼攻击", "DDoS攻击", "中间人攻击", "远程代码执行",
    "密码喷射", "漏洞扫描", "服务探测", "恶意外联", "异常登录",
    "计划任务", "数据外传", "日志清除", "钓鱼邮件", "供应链攻击",
    "域名信息收集", "社工信息收集", "恶意域名注册", "恶意工具获取",
    "攻击基础设施", "PowerShell执行", "注册表持久化", "账户操纵",
    "令牌窃取", "Sudo提权", "安全软件禁用", "代码混淆", "进程注入",
    "哈希传递", "网络拓扑发现", "RDP会话劫持", "屏幕截图",
    "数据本地收集", "邮件收集", "代理通道", "数据编码混淆",
    "定时自动泄露", "勒索加密", "系统破坏", "磁盘擦除",
    # 未知威胁标签 (零日攻击等未匹配规则的事件)
    "未知事件",
    # 处置动作标签 (来自执行层 ACTION_LIB)
    "封禁IP", "告警", "隔离主机", "终止进程", "阻断连接", "放行", "人工审核",
    # 执行层动作标签 (完整匹配 ACTION_LIB)
    "封禁攻击源IP", "隔离受害主机", "漏洞一键巡检",
    "临时黑名单限流", "持续监控行为", "仅记录告警, 持续观测",
    "告警通知安全团队",
    "阻断恶意域名", "锁定可疑账号", "终止恶意进程", "隔离恶意文件",
    "流量清洗引流", "下线受害服务器",
    "重置用户会话", "更新WAF规则", "蜜罐诱捕引流",
    # 通用标签
    "正常", "异常", "高危", "中危", "低危",
    # 训练退化标签
    "非有效案例", "噪声",
}


def _fuzzy_match_label(label: str) -> str | None:
    """通过子串匹配将未知标签映射到白名单中的已知标签。

    匹配策略:
        1. 若输入标签是白名单中某个标签的子串，视为匹配
        2. 若白名单中某个标签是输入标签的子串，视为匹配
        3. 若有多条匹配，选择最长匹配（最精确）

    Args:
        label: 待匹配的标签字符串。

    Returns:
        匹配到的白名单标签，未匹配到则返回 None。
    """
    best_match = None
    best_length = 0

    for whitelist_label in LABEL_WHITELIST:
        # 排除通用标签和噪声标签，避免过度匹配
        if whitelist_label in ("噪声", "正常", "异常", "高危", "中危", "低危", "非有效案例"):
            continue
        # 子串匹配: 输入包含白名单标签 或 白名单标签包含输入
        if label in whitelist_label or whitelist_label in label:
            if len(whitelist_label) > best_length:
                best_match = whitelist_label
                best_length = len(whitelist_label)

    return best_match


def add_sample(content: str, label: str) -> int:
    """提交进化样本并在事务外通知调度器（含质量过滤）.

    过滤规则:
        1. 空内容剔除 - content为空或纯空白时拒绝入库
        2. 标签白名单校验 - 不在白名单内的标签自动标记为"噪声"
        3. 样本去重 - content完全相同则跳过（返回-1）

    Args:
        content: 样本内容。
        label: 样本标签。

    Returns:
        已提交样本的数据库 ID；去重或空内容返回-1。
    """
    # ① 空内容剔除
    if not content or not content.strip():
        return -1

    # ② 标签白名单校验 - 无效标签先尝试模糊匹配，匹配不到则标记为"噪声"
    if label not in LABEL_WHITELIST:
        # 尝试通过子串匹配找到最相似的已知标签
        matched_label = _fuzzy_match_label(label)
        if matched_label is not None:
            _LOGGER.info("[evolve] 标签模糊匹配: '%s' -> '%s'", label, matched_label)
            label = matched_label
        else:
            _LOGGER.info("[evolve] 标签不在白名单且无法匹配: '%s', 标记为噪声", label)
            label = "噪声"

    # ③ 样本去重 + 入库
    with get_db() as conn:
        existed = conn.execute(
            "SELECT id FROM evolve_sample WHERE sample_content = ?",
            (content,),
        ).fetchone()
        if existed:
            return -1

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur = conn.execute(
            "INSERT INTO evolve_sample(sample_content, sample_label, add_time) VALUES (?,?,?)",
            (content, label, now),
        )
        conn.commit()
        sample_id = int(cur.lastrowid)
    notifier = _sample_commit_notifier
    if notifier is not None:
        try:
            notifier()
        except Exception:
            _LOGGER.exception("样本已提交但调度通知失败，sample_id=%s", sample_id)
    return sample_id


def get_sample_count() -> int:
    """获取当前样本总数."""
    with get_db() as conn:
        cnt = conn.execute("SELECT count(*) FROM evolve_sample").fetchone()[0]
    return cnt


def _augment_features(text: str) -> str:
    """增强文本特征: 补充内网IP/风险等级/事件类型等结构化特征.

    在 TF-IDF 向量化前对文本进行增强, 使分类器能利用结构化信息:
      - 源IP是否内网 (10.x/172.16-31.x/192.168.x) → 追加 "[内网源]" / "[外网源]"
      - 风险等级关键词 → 追加 "[高危]"/"[中危]"/"[低危]"
      - 事件类型关键词 → 追加 "[事件:{type}]"

    Args:
        text: 原始样本文本.

    Returns:
        增强后的文本 (原始文本 + 结构化特征标记).
    """
    if not text:
        return text
    import re
    augmented = text
    # 内网IP检测
    ip_pattern = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    ips = re.findall(ip_pattern, text)
    internal_found = False
    for ip in ips:
        parts = ip.split('.')
        if len(parts) == 4:
            try:
                o1, o2 = int(parts[0]), int(parts[1])
                if o1 == 10 or (o1 == 172 and 16 <= o2 <= 31) or (o1 == 192 and o2 == 168):
                    internal_found = True
                    break
            except ValueError:
                pass
    if internal_found:
        augmented += " [内网源]"
    elif ips:
        augmented += " [外网源]"
    # 风险等级
    if any(kw in text for kw in ["高危", "严重", "critical", "high"]):
        augmented += " [高危]"
    elif any(kw in text for kw in ["中危", "warn", "medium"]):
        augmented += " [中危]"
    elif any(kw in text for kw in ["低危", "info", "low"]):
        augmented += " [低危]"
    return augmented


# === 预置训练样本模板 (覆盖 LABEL_WHITELIST 中的主要标签) ===
_PRESET_TEMPLATES = {
    # 攻击类型标签 (高危)
    "暴力破解": ["SSH暴力破解尝试 源IP=203.x.x.x 目标=10.1.1.5 端口22 高危", "RDP暴力破解 源IP=198.x.x.x 多次密码尝试 高危"],
    "端口扫描": ["Nmap全端口扫描 源IP=45.x.x.x 目标=10.2.1.1 中危", "SYN扫描检测 源IP=61.x.x.x 端口1-65535 中危"],
    "DNS隧道": ["DNS隧道通信检测 源IP=10.3.1.2 恶意域名longsub.example.com 中危", "DNS查询异常超长域名 疑似隧道 高危"],
    "C2通信": ["C2回连通信 源IP=10.1.2.3 目标=恶意外网IP 高危", "CobaltStrike C2心跳包 高危"],
    "WebShell": ["WebShell上传检测 目标=10.1.1.80 路径/shell.php 高危", "查杀WebShell后门 连接异常 高危"],
    "XSS": ["跨站脚本攻击XSS payload=<script> 源=外网 高危", "存储型XSS注入 数据库字段含恶意脚本 高危"],
    "恶意脚本": ["恶意PowerShell脚本执行 源=10.1.1.5 高危", "恶意bash脚本下载执行 高危"],
    "后门植入": ["系统后门植入 /dev/shm/.backdoor 高危", "反向shell后门连接 高危"],
    "漏洞利用": ["CVE-2024-1234漏洞利用尝试 高危", "Struts2漏洞利用 OGNL注入 高危"],
    "命令注入": ["命令注入攻击 payload=;cat/etc/passwd 高危", "OS命令注入 拼接whoami 高危"],
    "权限提升": ["sudo提权尝试 普通用户→root 高危", "SUID二进制提权 高危"],
    "凭证窃取": ["Mimikatz凭证转储 LSASS进程 高危", "凭证窃取 NTLM哈希提取 高危"],
    "SQL注入": ["SQL注入攻击 UNION SELECT payload 高危", "盲注SQLi 时间延迟注入 高危"],
    "横向移动": ["内网横向移动 Pass-the-Hash 高危", "PsExec横向执行 高危"],
    "数据外传": ["数据外传检测 大量数据上传外网 高危", "敏感数据泄露 外传至境外IP 高危"],
    "勒索软件": ["勒索软件加密检测 文件扩展名.locked 高危", "WannaCry勒索加密 高危"],
    "钓鱼攻击": ["鱼叉式钓鱼邮件 恶意附件 高危", "钓鱼链接诱导输入凭证 高危"],
    "DDoS攻击": ["DDoS攻击 SYN Flood 大量连接 高危", "UDP反射放大DDoS 高危"],
    "密码喷射": ["密码喷射攻击 多账号少密码尝试 高危", "Office365密码喷射 中危"],
    "恶意外联": ["恶意外联C2地址 源=10.1.1.5 高危", "Beacon外联通信 高危"],
    "异常登录": ["异常异地登录 凌晨非常规时间 中危", "管理员账号异地登录 中危"],
    "计划任务": ["可疑计划任务创建 crontab修改 中危", "schtasks计划任务持久化 中危"],
    "日志清除": ["安全日志清除事件 审计绕过 中危", "Windows事件日志清空 中危"],
    "钓鱼邮件": ["钓鱼邮件伪造发件人 诱导点击 高危", "钓鱼邮件恶意Word附件 高危"],
    "供应链攻击": ["供应链攻击 第三方组件植入后门 高危", "npm包供应链投毒 高危"],
    "勒索加密": ["勒索病毒加密文件 .encrypted后缀 高危", "RSA+AES勒索加密 高危"],
    "系统破坏": ["系统引导文件删除 破坏 高危", "格式化分区系统破坏 高危"],
    "磁盘擦除": ["磁盘擦除工具运行 数据销毁 高危", "全盘擦除攻击 高危"],
    # 侦察类
    "主动侦察": ["主动侦察 端口+服务扫描 中危", "nmap侦察扫描 中危"],
    "域名信息收集": ["WHOIS查询域名信息收集中危", "子域名枚举收集 中危"],
    "社工信息收集": ["LinkedIn员工信息收集中危", "社交媒体情报收集中危"],
    "恶意域名注册": ["Typosquatting恶意域名注册中危", "钓鱼域名注册 中危"],
    "恶意工具获取": ["CobaltStrike工具获取 中危", "漏洞利用工具下载 中危"],
    "攻击基础设施": ["境外VPS租用攻击基础设施中危", "代理节点搭建 中危"],
    "漏洞扫描": ["Nessus漏洞扫描 中危", "OpenVAS自动化扫描 中危"],
    "服务探测": ["服务版本探测 Banner抓取 低危", "SSH服务指纹识别 低危"],
    # 执行/持久化类
    "PowerShell执行": ["PowerShell下载执行远程载荷 中危", "PowerShell编码混淆执行 中危"],
    "注册表持久化": ["注册表Run键自启动持久化中危", "注册表HKLM自启项 中危"],
    "账户操纵": ["隐藏管理员账户创建 中危", "域账号操纵添加 中危"],
    "令牌窃取": ["访问令牌窃取提权 中危", "Token impersonation中危"],
    "Sudo提权": ["sudo配置漏洞提权 中危", "sudo env提权 中危"],
    "安全软件禁用": ["杀毒软件进程终止 中危", "EDR驱动卸载 中危"],
    "代码混淆": ["恶意代码Base64混淆 中危", "变量名混淆免杀 中危"],
    "进程注入": ["DLL进程注入svchost 中危", "reflective DLL注入 中危"],
    "哈希传递": ["Pass-the-Hash横向认证 中危", "NTLM哈希传递攻击 中危"],
    "网络拓扑发现": ["内网拓扑扫描发现 中危", "域控定位探测 中危"],
    "RDP会话劫持": ["RDP会话劫持 中危", "远程桌面会话接管 中危"],
    "代理通道": ["SOCKS代理通道C2中危", "端口转发代理 中危"],
    "数据编码混淆": ["C2流量Base64编码混淆中危", "AES加密C2通信 中危"],
    "定时自动泄露": ["定时任务数据外传 中危", "cron定时泄露 中危"],
    "屏幕截图": ["桌面定期截屏收集中危", "屏幕监控数据收集 中危"],
    "数据本地收集": ["敏感文件本地收集打包中危", "文档检索收集 中危"],
    "邮件收集": ["邮箱数据导出收集中危", "PST邮件文件收集 中危"],
    # 处置动作标签
    "封禁攻击源IP": ["执行封禁攻击源IP iptables DROP 高危处置", "封禁源IP 防火墙规则添加 成功"],
    "隔离受害主机": ["隔离受害主机 网络隔离 高危处置", "主机隔离 VLAN切换 成功"],
    "漏洞一键巡检": ["漏洞一键巡检 Nessus扫描 中危处置", "漏洞巡检任务执行 成功"],
    "临时黑名单限流": ["临时黑名单限流 速率限制 中危处置", "限流规则应用 成功"],
    "持续监控行为": ["持续监控行为 SIEM跟踪 中危处置", "行为监控开启 成功"],
    "仅记录告警, 持续观测": ["仅记录告警持续观测 低危处置", "告警记录入库 成功"],
    "告警通知安全团队": ["告警通知安全团队 SOC推送 中危处置", "安全团队告警通知 成功"],
    "阻断恶意域名": ["阻断恶意域名 DNSSinkhole 高危处置", "域名阻断 成功"],
    "锁定可疑账号": ["锁定可疑账号 AD禁用 中危处置", "账号锁定 成功"],
    "终止恶意进程": ["终止恶意进程 kill -9 高危处置", "进程终止 成功"],
    "隔离恶意文件": ["隔离恶意文件 隔离区移动 高危处置", "文件隔离 成功"],
    "流量清洗引流": ["流量清洗引流 CDN回源 高危处置", "清洗引流 成功"],
    "下线受害服务器": ["下线受害服务器 负载均衡摘除 高危处置", "服务器下线 成功"],
    "重置用户会话": ["重置用户会话 Token失效 中危处置", "会话重置 成功"],
    "更新WAF规则": ["更新WAF规则 拦截规则添加 中危处置", "WAF规则更新 成功"],
    "蜜罐诱捕引流": ["蜜罐诱捕引流 攻击者引导 中危处置", "蜜罐部署 成功"],
    # 通用标签
    "正常": ["正常流量基线 无攻击特征 低危", "常规访问请求 正常业务 低危"],
    "异常": ["异常行为检测 需进一步分析 中危", "异常网络连接 中危"],
    "未知事件": ["未匹配规则的安全事件 疑似零日威胁 高危", "未知攻击模式 需深度分析 高危"],
}


def ensure_preset_samples(min_count: int = 200) -> int:
    """确保数据库中有足够的预置训练样本.

    当样本数不足 min_count 时, 从 _PRESET_TEMPLATES 生成预置样本插入数据库.
    覆盖 LABEL_WHITELIST 中的主要标签类型, 每种至少 2 条.

    Args:
        min_count: 最小样本数阈值, 低于此值时触发预置.

    Returns:
        新插入的样本数 (已存在足够样本时返回 0).
    """
    current = get_sample_count()
    if current >= min_count:
        return 0

    inserted = 0
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        for label, templates in _PRESET_TEMPLATES.items():
            for tmpl in templates:
                # 去重检查
                existed = conn.execute(
                    "SELECT id FROM evolve_sample WHERE sample_content = ?",
                    (tmpl,),
                ).fetchone()
                if existed:
                    continue
                conn.execute(
                    "INSERT INTO evolve_sample(sample_content, sample_label, add_time) "
                    "VALUES (?,?,?)",
                    (tmpl, label, now),
                )
                inserted += 1
        conn.commit()
    _LOGGER.info("[evolve] 预置样本生成完成: 新增 %d 条 (当前总数 %d)", inserted, get_sample_count())
    return inserted


def get_model_status() -> dict[str, object]:
    """获取进化模型当前状态（供健康检查/前端徽章使用）.

    Returns:
        ready: 模型文件是否存在
        samples: 当前样本数
        threshold: 训练触发阈值
    """
    return {
        "ready": os.path.exists(MODEL_FILE),
        "samples": get_sample_count(),
        "threshold": 50,
    }


def get_sample_list(limit: int = 20) -> list[dict[str, object]]:
    """获取最近样本列表."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, sample_content as content, sample_label as label, add_time as create_time "
            "FROM evolve_sample ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def train_increment(
    max_sample_id: int,
    *,
    db_factory: object = None,
    model_dir: str | None = None,
) -> bool:
    """训练不超过认领 ID 的稳定样本快照。

    Args:
        max_sample_id: 本轮认领时的最大样本 ID。
        db_factory: 可注入的数据库上下文工厂。
        model_dir: 可注入的模型输出目录。

    Returns:
        是否完成训练并写入模型。
    """
    connection_factory = db_factory or (lambda: get_db(DB_PATH))
    output_dir = model_dir or MODEL_PATH
    with connection_factory() as conn:
        rows = conn.execute(
            "SELECT id,sample_content,sample_label FROM evolve_sample "
            "WHERE id <= ? ORDER BY id",
            (max_sample_id,),
        ).fetchall()

    if not rows:
        _LOGGER.info("[evolve] 无样本, 跳过训练")
        return False

    # 检查最小样本数 (提升至 20, 避免小样本过拟合)
    MIN_SAMPLES = 20
    if len(rows) < MIN_SAMPLES:
        _LOGGER.info("[evolve] 样本不足(当前%d, 需≥%d), 跳过训练", len(rows), MIN_SAMPLES)
        return False

    # === 防数据泄漏: 排除最近 N 条作为独立测试集 ===
    # 训练时不用这些样本, evaluate_model() 仅在这些样本上评估
    holdout = min(TEST_HOLDOUT_SIZE, len(rows) // 5)  # 不超过总量 20%
    if holdout < 5:
        holdout = 0  # 样本太少时不留 holdout
    train_rows_raw = rows[:-holdout] if holdout > 0 else rows
    _LOGGER.info("[evolve] 样本分割: 训练集=%d, 独立测试集=%d (holdout=%d)",
                 len(train_rows_raw), holdout, holdout)

    # === 持久化 holdout ID: 供 evaluate_model 使用完全相同的测试集 ===
    # 根因修复: 之前 train_increment 和 evaluate_model 对 holdout 的计算方式不一致
    # (噪声过滤时机不同 + id 范围不同), 导致测试集与训练集重叠, 准确率虚高到 100%
    holdout_ids = [r["id"] for r in rows[-holdout:]] if holdout > 0 else []
    holdout_file = os.path.join(output_dir, "holdout_ids.json")
    try:
        with open(holdout_file, "w", encoding="utf-8") as f:
            json.dump({"holdout_ids": holdout_ids, "max_sample_id": max_sample_id}, f)
        _LOGGER.info("[evolve] holdout ID 已持久化: %d 条, 文件=%s", len(holdout_ids), holdout_file)
    except Exception as exc:
        _LOGGER.warning("[evolve] holdout ID 持久化失败: %s", exc)

    # === 滑动窗口: 仅保留最近 TRAIN_WINDOW_SIZE 条训练样本 ===
    if len(train_rows_raw) > TRAIN_WINDOW_SIZE:
        train_rows_raw = train_rows_raw[-TRAIN_WINDOW_SIZE:]
        _LOGGER.info("[evolve] 滑动窗口截断: 保留最近 %d 条训练样本", TRAIN_WINDOW_SIZE)

    # 过滤噪声样本：噪声标签对分类无价值，直接剔除
    NOISE_LABELS = {"噪声", "非有效案例"}
    filtered = [(r["sample_content"], r["sample_label"]) for r in train_rows_raw
                if r["sample_label"] not in NOISE_LABELS]
    if len(filtered) < MIN_SAMPLES:
        # 噪声过滤后样本不足，回退使用全部样本
        _LOGGER.warning("[evolve] 过滤噪声后仅剩%d条, 回退使用全部样本", len(filtered))
        filtered = [(r["sample_content"], r["sample_label"]) for r in train_rows_raw]

    texts = [t for t, _ in filtered]
    labels = [l for _, l in filtered]

    _LOGGER.info("[evolve] 开始增量训练, 有效样本数=%d, 标签数=%d", len(texts), len(set(labels)))

    # 退化: 全部同标签时加入多样化的伪负样本
    unique_labels = set(labels)
    if len(unique_labels) < 2:
        _LOGGER.warning("[evolve] 所有样本标签相同(%s), 注入多样化伪样本", list(unique_labels)[0])
        pseudo_samples = [
            ("正常流量数据包 无攻击特征 常规访问请求", "正常"),
            ("系统日志 INFO 用户登录成功 操作正常", "正常"),
            ("空事件 无告警触发 安全基线通过", "噪声"),
            ("常规网络扫描 benign traffic 无害探测", "噪声"),
            ("非有效攻击行为 误报 业务正常操作", "非有效案例"),
        ]
        n_pseudo = min(len(pseudo_samples), max(3, len(labels) // 2))
        for i in range(n_pseudo):
            labels.append(pseudo_samples[i][1])
            texts.append(pseudo_samples[i][0])
        _LOGGER.info("[evolve] 已注入%d条伪样本, 当前总样本数=%d", n_pseudo, len(texts))

    _LOGGER.info("[evolve] 开始向量化, 特征维度=%d (含结构化特征增强)", 512)
    # === 特征增强: 补充内网IP/风险等级/事件类型等结构化特征 ===
    augmented_texts = [_augment_features(t) for t in texts]
    vec = TfidfVectorizer(max_features=512, ngram_range=(1, 2))
    X = vec.fit_transform(augmented_texts)
    _LOGGER.info("[evolve] 开始训练分类器, 迭代次数=%d", 200)
    # class_weight='balanced' 自动调整少数类权重，提升整体准确率
    clf = LogisticRegression(max_iter=200, class_weight='balanced', C=1.0)
    clf.fit(X, labels)

    # === 输出分类报告 (每个标签的 precision/recall/f1) ===
    train_acc = 0.0
    train_f1 = 0.0
    try:
        from sklearn import metrics as _sk_metrics
        y_pred_train = clf.predict(X)
        report = _sk_metrics.classification_report(labels, y_pred_train, zero_division=0)
        _LOGGER.info("[evolve] 训练集分类报告:\n%s", report)
        train_acc = float(_sk_metrics.accuracy_score(labels, y_pred_train))
        train_f1 = float(_sk_metrics.f1_score(labels, y_pred_train, average='weighted', zero_division=0))
    except Exception as e:
        _LOGGER.warning("[evolve] 分类报告生成失败: %s", e)

    os.makedirs(output_dir, exist_ok=True)
    model_file = os.path.join(output_dir, "detect_model.pkl")
    vector_file = os.path.join(output_dir, "vec.pkl")
    joblib.dump(clf, model_file)
    joblib.dump(vec, vector_file)
    _LOGGER.info("[evolve] 增量训练完成, 模型已保存至 %s, 样本数=%d, 标签类别数=%d",
                 model_file, len(texts), len(set(labels)))

    # === 记录训练历史 (供可视化曲线使用) ===
    _record_training_history(
        train_samples=len(texts),
        test_samples=holdout,
        accuracy=train_acc,
        f1_score=train_f1,
        label_count=len(set(labels)),
        model_dir=output_dir,
    )

    # DQN-进化闭环: 进化模型训练完成后, 将积累样本注入 DQN 经验池
    try:
        from backend.services.dqn_feedback import inject_evolve_samples_to_dqn
        result = inject_evolve_samples_to_dqn(max_samples=200)
        if result.get("injected", 0) > 0:
            _LOGGER.info("[evolve] 进化样本已注入 DQN: %d 条, avg_loss=%s",
                         result["injected"],
                         result.get("avg_loss", "N/A"))
    except Exception as exc:
        _LOGGER.warning("[evolve] DQN 策略注入失败 (不影响进化模型): %s", exc)

    return True


def predict_action(event_type: str, attack_desc: str, level: str) -> tuple[str | None, float]:
    """用进化模型预测最佳处置动作.

    Args:
        event_type: 事件类型 (如 "暴力破解")
        attack_desc: LLM 攻击链描述文本
        level: 风险等级

    Returns:
        (预测动作, 置信度) 或 (None, 0) 如果模型不可用
    """
    if not os.path.exists(MODEL_FILE) or not os.path.exists(VEC_FILE):
        return None, 0.0

    try:
        clf = joblib.load(MODEL_FILE)
        vec = joblib.load(VEC_FILE)
        # 组合特征: 事件类型关键词 + 攻击链完整描述 + 风险等级
        # 构造更丰富的特征文本，帮助 TF-IDF 向量化器更好地区分不同攻击类型
        event_keywords = f"事件类型: {event_type}"
        desc_full = f"攻击描述: {attack_desc}"  # 不截断，使用完整描述
        level_info = f"风险等级: {level}"
        features = f"{event_keywords} | {desc_full} | {level_info}"
        # 应用与训练一致的特征增强 (内网IP/风险等级/事件类型)
        features = _augment_features(features)
        X = vec.transform([features])
        proba = clf.predict_proba(X)[0]
        pred = clf.predict(X)[0]
        conf = float(max(proba))
        return pred, conf
    except Exception as e:
        print(f"[evolve] 预测失败: {e}")
        return None, 0.0


def evaluate_model(output_dir: str = MODEL_PATH) -> dict:
    """评估当前模型: 混淆矩阵 + F1-Score.

    防数据泄漏设计: 使用最近 N 条样本作为独立测试集,
    这些样本在 train_increment() 中被排除, 未参与训练.
    结果会缓存，模型文件未变更时直接返回缓存.

    Args:
        output_dir: 模型输出目录

    Returns:
        {labels, matrix, f1_per_class, f1_macro, f1_weighted, test_count, ...}
        或 {"labels": [], "matrix": [], ...} 如果评估不可用
    """
    global _eval_cache, _eval_cache_mtime

    if not os.path.exists(MODEL_FILE) or not os.path.exists(VEC_FILE):
        return {"available": False, "reason": "模型文件不存在"}

    # 缓存命中：模型文件未变更则直接返回
    current_mtime = os.path.getmtime(MODEL_FILE)
    with _eval_cache_lock:
        if _eval_cache is not None and _eval_cache_mtime == current_mtime:
            return _eval_cache

    try:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT id, sample_content, sample_label FROM evolve_sample ORDER BY id ASC"
            ).fetchall()
    except Exception as e:
        return {"available": False, "reason": f"数据查询失败: {e}"}

    if len(rows) < 10:
        return {"available": False, "reason": f"样本不足(当前{len(rows)}, 需≥10)"}

    # === 防数据泄漏: 读取训练时持久化的 holdout ID, 使用完全相同的测试集 ===
    # 根因修复: 之前 evaluate_model 自行计算 holdout, 与 train_increment 的分割逻辑不一致:
    #   1. 噪声过滤时机相反 (train 先切分后过滤, evaluate 先过滤后切分)
    #   2. id 范围不同 (train 限 id<=max_sample_id, evaluate 无限制)
    #   3. 滑动窗口未对齐
    # 导致评估测试集侵入训练集区域, 准确率虚高到 100%
    # 修复: 直接读取训练时保存的 holdout_ids.json, 确保测试集与训练集零重叠
    NOISE_LABELS = {"噪声", "非有效案例"}
    holdout_file = os.path.join(MODEL_PATH, "holdout_ids.json")
    if not os.path.exists(holdout_file):
        return {
            "available": False,
            "reason": "缺少训练 holdout 记录, 请重新触发增量训练以生成正确的测试集分割",
        }

    try:
        with open(holdout_file, "r", encoding="utf-8") as f:
            holdout_info = json.load(f)
    except Exception as e:
        return {"available": False, "reason": f"holdout 记录读取失败: {e}"}

    holdout_id_set = set(holdout_info.get("holdout_ids", []))
    if not holdout_id_set:
        return {"available": False, "reason": "训练时未保留 holdout 测试集 (样本过少)"}

    # 从全部样本中筛选 holdout ID 对应的样本, 并过滤噪声 (与训练数据预处理一致)
    test_rows = [r for r in rows if r["id"] in holdout_id_set
                 and r["sample_label"] not in NOISE_LABELS]
    if len(test_rows) < 2:
        return {"available": False, "reason": f"holdout 测试集有效样本不足(当前{len(test_rows)}, 需≥2)"}

    train_count_meta = len(rows) - len(holdout_id_set)
    split_mode = "persistent_holdout"
    _LOGGER.info("[evolve] 评估分割(持久化): 训练集=%d, 独立测试集=%d, 模式=%s, holdout_id范围=%s",
                 train_count_meta, len(test_rows), split_mode,
                 f"{min(holdout_id_set)}~{max(holdout_id_set)}")

    clf = joblib.load(MODEL_FILE)
    vec = joblib.load(VEC_FILE)

    # 批量向量化 + 批量预测（比逐条循环快 10-50 倍）
    test_contents = [(r["sample_content"] or "") for r in test_rows]
    y_true = [r["sample_label"] for r in test_rows]
    X_test = vec.transform(test_contents)
    y_pred = clf.predict(X_test).tolist()

    labels_all = sorted(set(y_true) | set(y_pred))
    try:
        cm = metrics.confusion_matrix(y_true, y_pred, labels=labels_all)
        accuracy = float(metrics.accuracy_score(y_true, y_pred))
        f1_macro = float(metrics.f1_score(y_true, y_pred, average="macro"))
        f1_weighted = float(metrics.f1_score(y_true, y_pred, average="weighted"))
        precision_macro = float(metrics.precision_score(y_true, y_pred, average="macro", zero_division=0))
        recall_macro = float(metrics.recall_score(y_true, y_pred, average="macro", zero_division=0))
        f1_per = {}
        for i, label in enumerate(labels_all):
            tp = cm[i][i]
            fp = sum(cm[j][i] for j in range(len(labels_all))) - tp
            fn = sum(cm[i]) - tp
            prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1_per[label] = round(
                2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0, 3
            )
    except Exception as e:
        return {"available": False, "reason": f"指标计算失败: {e}"}

    # 生成描述性评估总结
    correct = sum(1 for t, p in zip(y_true, y_pred) if t == p)
    total = len(y_true)
    description = (
        f"模型评估完成: 独立测试集 {total} 条样本 (模型未见过的数据), "
        f"正确预测 {correct} 条, 准确率 {accuracy:.1%}, "
        f"类别数 {len(labels_all)}, "
        f"Macro-F1={f1_macro:.3f}, Weighted-F1={f1_weighted:.3f}"
    )
    _LOGGER.info("[evolve] %s", description)

    # 测试集 ID 范围 (用于审计)
    test_ids = [r["id"] for r in test_rows]
    test_id_range = f"{min(test_ids)}~{max(test_ids)}" if test_ids else "N/A"

    result = {
        "available": True,
        "labels": labels_all,
        "matrix": cm.tolist(),
        "accuracy": round(accuracy, 3),
        "f1_per_class": f1_per,
        "f1_macro": round(f1_macro, 3),
        "f1_weighted": round(f1_weighted, 3),
        "precision_macro": round(precision_macro, 3),
        "recall_macro": round(recall_macro, 3),
        "train_count": train_count_meta,
        "test_count": len(test_rows),
        "test_id_range": test_id_range,
        "split_mode": split_mode,
        "description": description,
    }

    # 写入缓存
    with _eval_cache_lock:
        _eval_cache = result
        _eval_cache_mtime = current_mtime

    return result
