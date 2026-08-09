"""数据库管理 - SQLite 建表 + 初始化 + 连接获取."""
import os
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from contextlib import AbstractContextManager
from typing import TypeAlias

from backend.core.config import DB_PATH

DbContext: TypeAlias = AbstractContextManager[sqlite3.Connection]
DbFactory: TypeAlias = Callable[[], DbContext]

SCHEMA_SQL = [
    '''CREATE TABLE IF NOT EXISTS raw_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        log_type TEXT,
        raw_content TEXT,
        collect_time TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        status TEXT NOT NULL DEFAULT 'pending'
    )''',
    '''CREATE TABLE IF NOT EXISTS clean_data(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        log_type TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        event_type TEXT,
        level TEXT,
        event_time TEXT,
        attack_tag TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS attack_chain(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_desc TEXT,
        attack_src TEXT,
        attack_target TEXT,
        atck_code TEXT,
        create_time TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS decision_record(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        attack_id INTEGER,
        risk_level TEXT,
        suggest_action TEXT,
        policy_info TEXT,
        create_time TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS decision_audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        attack_id INTEGER,
        src_ip TEXT,
        event_type TEXT,
        risk_level TEXT,
        shallow_hit INTEGER DEFAULT 0,
        deep_used INTEGER DEFAULT 0,
        dqn_used INTEGER DEFAULT 0,
        evolved_used INTEGER DEFAULT 0,
        final_layer TEXT,
        final_action TEXT,
        create_time TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS execute_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        decision_id INTEGER,
        exec_action TEXT,
        exec_result TEXT,
        exec_time TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS black_ip(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_addr TEXT,
        ban_reason TEXT,
        ban_start TEXT,
        ban_end TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS firewall_rule_snapshot(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        decision_id INTEGER NOT NULL,
        attempt_no INTEGER NOT NULL DEFAULT 1,
        src_ip TEXT NOT NULL,
        table_name TEXT NOT NULL DEFAULT 'filter',
        chain_name TEXT NOT NULL DEFAULT 'INPUT',
        original_rules TEXT NOT NULL DEFAULT '',
        applied_rule TEXT NOT NULL DEFAULT '',
        rule_comment TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK (
            status IN (
                'prepared',
                'applied',
                'no_change',
                'apply_failed',
                'reconcile_required',
                'rolled_back'
            )
        ),
        created_at INTEGER NOT NULL,
        applied_at INTEGER,
        rollback_deadline INTEGER,
        rolled_back_at INTEGER,
        error_message TEXT,
        UNIQUE(decision_id, attempt_no)
    )''',
    '''CREATE TABLE IF NOT EXISTS evolve_sample(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_content TEXT,
        sample_label TEXT,
        add_time TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS evolve_training_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        trigger_source TEXT NOT NULL CHECK(trigger_source IN ('threshold','scheduled','manual')),
        status TEXT NOT NULL CHECK(status IN ('running','success','failed','skipped')),
        scheduled_for TEXT,
        total_sample_count INTEGER NOT NULL CHECK(total_sample_count >= 0),
        new_sample_count INTEGER NOT NULL CHECK(new_sample_count >= 0),
        sample_max_id INTEGER NOT NULL CHECK(sample_max_id >= 0),
        started_at TEXT NOT NULL,
        finished_at TEXT,
        duration_ms INTEGER CHECK(duration_ms IS NULL OR duration_ms >= 0),
        message TEXT NOT NULL DEFAULT '' CHECK(length(message) <= 500),
        CHECK((trigger_source = 'scheduled' AND scheduled_for IS NOT NULL)
           OR (trigger_source != 'scheduled' AND scheduled_for IS NULL))
    )''',
    '''CREATE TABLE IF NOT EXISTS atck_tech(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tech_code TEXT UNIQUE,
        name TEXT,
        tactic TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS dqn_experience_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type TEXT,
        risk_level TEXT,
        action TEXT,
        reward REAL,
        success INTEGER DEFAULT 1,
        threat_eliminated INTEGER DEFAULT 0,
        false_positive INTEGER DEFAULT 0,
        create_time TEXT
    )''',
    '''CREATE TABLE IF NOT EXISTS dynamic_rules(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_name TEXT NOT NULL,
        event_type TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        regex_pattern TEXT NOT NULL,
        source_log_sample TEXT,
        llm_analysis_summary TEXT,
        hit_count INTEGER DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','superseded','disabled')),
        created_at TEXT NOT NULL,
        updated_at TEXT
    )''',
]

INDEX_SQL = [
    '''CREATE UNIQUE INDEX IF NOT EXISTS uq_firewall_active_ip
    ON firewall_rule_snapshot(src_ip)
    WHERE status IN ('prepared', 'applied', 'reconcile_required')''',
    '''CREATE UNIQUE INDEX IF NOT EXISTS uq_black_ip_snapshot
    ON black_ip(firewall_snapshot_id)
    WHERE firewall_snapshot_id IS NOT NULL''',
    '''CREATE UNIQUE INDEX IF NOT EXISTS uq_execute_decision_snapshot
    ON execute_log(decision_id, firewall_snapshot_id)
    WHERE firewall_snapshot_id IS NOT NULL''',
    '''CREATE UNIQUE INDEX IF NOT EXISTS uq_evolve_training_running
    ON evolve_training_log(status) WHERE status = 'running' ''',
    '''CREATE UNIQUE INDEX IF NOT EXISTS uq_evolve_training_scheduled_for
    ON evolve_training_log(scheduled_for) WHERE trigger_source = 'scheduled' ''',
    # 性能索引：加速仪表盘查询
    '''CREATE INDEX IF NOT EXISTS idx_clean_data_level ON clean_data(level)''',
    '''CREATE INDEX IF NOT EXISTS idx_clean_data_event_time ON clean_data(event_time)''',
    '''CREATE INDEX IF NOT EXISTS idx_clean_data_attack_tag ON clean_data(attack_tag)''',
    '''CREATE INDEX IF NOT EXISTS idx_clean_data_src_dst ON clean_data(src_ip, dst_ip)''',
    '''CREATE INDEX IF NOT EXISTS idx_decision_record_attack_id ON decision_record(attack_id)''',
    '''CREATE INDEX IF NOT EXISTS idx_decision_record_policy_info ON decision_record(policy_info)''',
    '''CREATE INDEX IF NOT EXISTS idx_execute_log_decision_id ON execute_log(decision_id)''',
    '''CREATE INDEX IF NOT EXISTS idx_attack_chain_src_dst ON attack_chain(attack_src, attack_target)''',
    '''CREATE INDEX IF NOT EXISTS idx_dynamic_rules_active ON dynamic_rules(status) WHERE status = 'active' ''',
    '''CREATE INDEX IF NOT EXISTS idx_dynamic_rules_event_type ON dynamic_rules(event_type)''',
]

# ATT&CK 预置数据 (覆盖 MITRE ATT&CK 14种战术，50+种技术)
PRESET_ATTACK = [
    # ===== 初始访问 TA0001 =====
    ("T1566", "钓鱼邮件", "TA0001"),
    ("T1190", "漏洞利用", "TA0001"),
    ("T1133", "外部远程服务", "TA0001"),
    ("T1078", "有效账户", "TA0001"),
    ("T1189", "驱动程序妥协", "TA0001"),
    # ===== 执行 TA0002 =====
    ("T1059", "命令和脚本解释器", "TA0002"),
    ("T1106", "原生API", "TA0002"),
    ("T1047", "Windows管理规范(WMI)", "TA0002"),
    ("T1204", "用户执行", "TA0002"),
    ("T1072", "第三方软件部署", "TA0002"),
    # ===== 持久化 TA0003 =====
    ("T1547", "启动或登录自动启动", "TA0003"),
    ("T1053", "计划任务/作业", "TA0003"),
    ("T1505", "服务器软件组件(WebShell)", "TA0003"),
    ("T1136", "创建账户", "TA0003"),
    ("T1098", "账户操纵", "TA0003"),
    ("T1574", "劫持执行流", "TA0003"),
    # ===== 权限提升 TA0004 =====
    ("T1068", "漏洞利用权限提升", "TA0004"),
    ("T1548", "滥用提升控制机制", "TA0004"),
    ("T1055", "进程注入", "TA0004"),
    ("T1134", "访问令牌操纵", "TA0004"),
    # ===== 防御规避 TA0005 =====
    ("T1070", "痕迹清除/日志清除", "TA0005"),
    ("T1027", "混淆文件或信息", "TA0005"),
    ("T1562", "损害防御", "TA0005"),
    ("T1112", "修改注册表", "TA0005"),
    ("T1036", "伪装/masquerading", "TA0005"),
    ("T1564", "隐藏工件", "TA0005"),
    ("T1497", "虚拟化/沙箱规避", "TA0005"),
    # ===== 凭证访问 TA0006 =====
    ("T1110", "暴力破解", "TA0006"),
    ("T1003", "操作系统凭证转储", "TA0006"),
    ("T1555", "凭证来自密码库", "TA0006"),
    ("T1056", "输入捕获(键盘记录)", "TA0006"),
    ("T1558", "窃取Kerberos票据", "TA0006"),
    # ===== 发现 TA0007 =====
    ("T1046", "网络服务扫描", "TA0007"),
    ("T1087", "账户发现", "TA0007"),
    ("T1082", "系统信息发现", "TA0007"),
    ("T1595", "主动扫描/漏洞扫描", "TA0007"),
    ("T1049", "系统网络连接发现", "TA0007"),
    ("T1057", "进程发现", "TA0007"),
    # ===== 横向移动 TA0008 =====
    ("T1021", "远程服务/横向移动", "TA0008"),
    ("T1550", "使用替代认证材料", "TA0008"),
    ("T1080", "横向设备传输", "TA0008"),
    ("T1075", "传递哈希(PtH)", "TA0008"),
    # ===== 收集 TA0009 =====
    ("T1005", "来自本地系统的数据", "TA0009"),
    ("T1039", "来自网络共享的数据", "TA0009"),
    ("T1074", "数据暂存", "TA0009"),
    # ===== 数据渗出 TA0010 =====
    ("T1041", "通过C2通道渗出", "TA0010"),
    ("T1048", "通过替代协议渗出(DNS隧道)", "TA0010"),
    ("T1537", "传输加密后复制", "TA0010"),
    ("T1020", "自动渗出", "TA0010"),
    # ===== 命令与控制 TA0011 =====
    ("T1071", "应用层协议/C2通信", "TA0011"),
    ("T1571", "非标准端口", "TA0011"),
    ("T1572", "协议隧道", "TA0011"),
    ("T1001", "数据混淆", "TA0011"),
    ("T1095", "非应用层协议", "TA0011"),
    # ===== 影响 TA0040 =====
    ("T1486", "数据加密影响(勒索)", "TA0040"),
    ("T1489", "服务终止", "TA0040"),
    ("T1498", "网络拒绝服务(DDoS)", "TA0040"),
    ("T1499", "端点拒绝服务", "TA0040"),
    ("T1490", "抑制系统恢复", "TA0040"),
    # ===== Web攻击类型扩展 =====
    ("T1190-SQLI", "SQL注入攻击", "TA0001"),
    ("T1190-XSS", "跨站脚本攻击(XSS)", "TA0001"),
    ("T1190-RCE", "远程代码执行(RCE)", "TA0002"),
    ("T1190-LFI", "本地文件包含(LFI)", "TA0001"),
    ("T1190-RFI", "远程文件包含(RFI)", "TA0001"),
    ("T1190-CMD", "命令注入", "TA0002"),
    ("T1190-DESER", "反序列化漏洞", "TA0002"),
    # ===== 异常行为 =====
    ("T-ANOMALY", "异常流量/恶意外联", "TA0011"),
    ("T-BRUTE", "SSH/RDP暴力破解", "TA0006"),
    ("T-PORTSCAN", "端口扫描探测", "TA0007"),
    ("T-WEBSHELL", "WebShell后门", "TA0003"),
    ("T-MALWARE", "恶意软件/病毒", "TA0002"),
    ("T-PRIVESC", "本地权限提升", "TA0004"),
]

def init_db(db_path: str = DB_PATH) -> None:
    """初始化数据库: 建表 + 预置 ATT&CK 数据.

    Args:
        db_path: 数据库文件路径
    """
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=10.0)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        with closing(conn.cursor()) as cur:
            for sql in SCHEMA_SQL:
                cur.execute(sql)

            execute_columns = {
                row[1] for row in cur.execute("PRAGMA table_info(execute_log)")
            }
            if "firewall_snapshot_id" not in execute_columns:
                cur.execute(
                    "ALTER TABLE execute_log "
                    "ADD COLUMN firewall_snapshot_id INTEGER"
                )

            black_ip_columns = {
                row[1] for row in cur.execute("PRAGMA table_info(black_ip)")
            }
            if "firewall_snapshot_id" not in black_ip_columns:
                cur.execute(
                    "ALTER TABLE black_ip "
                    "ADD COLUMN firewall_snapshot_id INTEGER"
                )

            audit_cols = {row[1] for row in cur.execute("PRAGMA table_info(decision_audit)")}
            if "anomaly_score" not in audit_cols:
                cur.execute("ALTER TABLE decision_audit ADD COLUMN anomaly_score REAL DEFAULT 0.5")
            if "perception_time" not in audit_cols:
                cur.execute("ALTER TABLE decision_audit ADD COLUMN perception_time TEXT")
            if "decision_time" not in audit_cols:
                cur.execute("ALTER TABLE decision_audit ADD COLUMN decision_time TEXT")
            if "execute_time" not in audit_cols:
                cur.execute("ALTER TABLE decision_audit ADD COLUMN execute_time TEXT")

            # execute_log 增加 success 字段 (精确统计处置成功率)
            exec_cols = {row[1] for row in cur.execute("PRAGMA table_info(execute_log)")}
            if "success" not in exec_cols:
                cur.execute("ALTER TABLE execute_log ADD COLUMN success INTEGER DEFAULT 1")

            for sql in INDEX_SQL:
                cur.execute(sql)
            for code, name, tactic in PRESET_ATTACK:
                cur.execute(
                    "INSERT OR IGNORE INTO atck_tech(tech_code, name, tactic) "
                    "VALUES (?,?,?)",
                    (code, name, tactic),
                )
            conn.commit()
    print(f"[database] 数据库初始化完成: {db_path}")


def get_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    """获取数据库连接.

    Args:
        db_path: 数据库文件路径

    Returns:
        sqlite3.Connection 对象
    """
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.execute("PRAGMA busy_timeout=5000")
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def get_db(db_path: str = DB_PATH) -> Iterator[sqlite3.Connection]:
    """数据库连接上下文管理器, 用完自动关闭.

    Usage:
        with get_db() as conn:
            rows = conn.execute("SELECT ...").fetchall()
    """
    conn = get_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()
