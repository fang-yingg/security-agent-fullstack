"""感知层服务 - 仿真日志生成 + 数据清洗分类."""
import re
import random
from datetime import datetime

from backend.core.config import (
    DB_PATH, LOG_GEN_INTERVAL_MIN, LOG_GEN_INTERVAL_MAX,
    LLM_MODEL_NAME, LLM_API_KEY, LLM_BASE_URL,
)
from backend.core.database import get_db

# === 仿真日志模板 (覆盖安全运营/攻防演练/漏洞巡检/入侵防御/正常基线, 共96条) ===
LOG_TEMPLATES = [
    # ========== 暴力破解 (安全运营) ==========
    ("auth",  "Failed password for invalid user admin from {src}",          "暴力破解"),
    ("auth",  "Failed password for invalid user root from {src}",           "暴力破解"),
    ("auth",  "Multiple failed login attempts for user oracle from {src}",  "密码喷射"),
    ("auth",  "SSH brute force: 100+ failed attempts from {src}",           "暴力破解"),
    ("auth",  "FTP authentication failed for user admin from {src}",        "暴力破解"),
    ("auth",  "SMB login brute force detected from {src}",                  "暴力破解"),
    # ========== 端口扫描 (漏洞巡检) ==========
    ("scan",  "SYN scan detected from {src} -> ports 1-1024",               "端口扫描"),
    ("scan",  "Massive ICMP probe from {src}",                              "端口扫描"),
    ("scan",  "Nessus vulnerability scan detected from {src}",              "漏洞扫描"),
    ("scan",  "Service version probe: {src} fingerprinting Apache/2.4.49",  "服务探测"),
    ("scan",  "UDP scan detected: {src} probing DNS ports",                 "端口扫描"),
    ("scan",  "Full TCP port scan from {src} detected",                     "端口扫描"),
    ("scan",  "SSL/TLS version fingerprinting from {src}",                  "服务探测"),
    # ========== 恶意外联 (入侵防御) ==========
    ("egress","Process powershell.exe made outbound connection to {dst}",    "恶意外联"),
    ("egress","DNS query for suspicious domain xyz.malware.com from {src}",  "DNS隧道"),
    ("egress","C2 beacon detected: {src} -> {dst}:443 (HTTPS encrypted)",   "C2通信"),
    ("egress","Outbound connection to known malicious IP {dst} from {src}",  "恶意外联"),
    ("egress","Encrypted tunnel established from {src} to {dst}:9999",      "DNS隧道"),
    ("egress","Tor network connection attempt from {src}",                   "恶意外联"),
    # ========== 异常登录 (安全运营) ==========
    ("auth",  "User administrator login from {src} at unusual time",        "异常登录"),
    ("auth",  "RDP session from {src} to domain controller at 03:00 AM",    "异常登录"),
    ("auth",  "User root logged in from {src} via SSH outside working hours", "异常登录"),
    ("auth",  "VPN connection from unknown location {src}",                  "异常登录"),
    ("auth",  "Impossible travel: user logged in from {src} then {dst}",     "异常登录"),
    # ========== 权限提升 (攻防演练) ==========
    ("system","Privilege escalation: {src} user→root via CVE-2021-4034",    "权限提升"),
    ("system","Mimikatz credential dump detected on {src}",                 "凭证窃取"),
    ("system","UAC bypass attempt via trusted path from {src}",              "权限提升"),
    ("system","Token theft via lsass.exe injection on {src}",               "权限提升"),
    ("system","Pass-the-hash attack detected from {src}",                   "凭证窃取"),
    # ========== 漏洞利用 (入侵防御) ==========
    ("web",   "SQL injection attempt from {src}: UNION SELECT",             "命令注入"),
    ("web",   "Log4j JNDI injection: {src} -> ${{jndi:ldap://...}}",       "漏洞利用"),
    ("web",   "Remote code execution via struts2 from {src}",               "命令注入"),
    ("web",   "Buffer overflow exploit attempt from {src}",                 "漏洞利用"),
    ("web",   "Path traversal: {src} attempted /etc/passwd access",         "漏洞利用"),
    # ========== SQL注入 / XSS / WebShell (Web应用攻击) ==========
    ("web",   "SQL injection from {src}: ' OR '1'='1' bypass login",       "SQL注入"),
    ("web",   "XSS reflected from {src}: <script>alert('XSS')</script>",    "XSS"),
    ("web",   "WebShell upload detected from {src}: /var/www/shell.php",    "WebShell"),
    # ========== 钓鱼攻击 (攻防演练) ==========
    ("email", "Phishing email from {src}: fake O365 login page",            "钓鱼邮件"),
    ("email", "Malicious attachment .docm from {src} executed macros",      "恶意脚本"),
    ("email", "Spear phishing email targeting CEO from {src}",              "钓鱼邮件"),
    ("email", "Credential harvesting page accessed from {src}",             "钓鱼邮件"),
    # ========== 持久化 (入侵防御) ==========
    ("system","Scheduled task created: updater.exe from {src}",             "计划任务"),
    ("system","Registry run key persistence detected on {src}",             "后门植入"),
    ("system","Startup folder modification by {src}",                       "后门植入"),
    ("system","Windows service created for persistence: {src}",             "后门植入"),
    ("system","CRON job created for persistence on {src}",                  "计划任务"),
    # ========== 横向移动 (攻防演练) ==========
    ("auth",  "PsExec lateral movement from {src} to {dst}",                "横向移动"),
    ("auth",  "RDP lateral movement: {src} -> {dst}",                       "横向移动"),
    ("auth",  "SMB relay attack detected: {src} -> {dst}",                  "横向移动"),
    ("auth",  "WinRM lateral movement from {src} to {dst}",                 "横向移动"),
    # ========== 数据窃取 (入侵防御) ==========
    ("egress","Large data exfiltration: {src} uploaded 500MB to {dst}",     "数据外传"),
    ("egress","Database dump detected: {src} exported 1GB to {dst}",        "数据外传"),
    ("egress","Cloud storage upload anomaly from {src}",                    "数据外传"),
    # ========== 日志清除 (攻防演练) ==========
    ("system","Windows event log cleared by {src} via wevtutil",            "日志清除"),
    ("system","Linux audit logs deleted by {src}",                          "日志清除"),
    ("system","Syslog service stopped by {src}",                            "日志清除"),
    # ========== EDR格式 (终端检测) ==========
    ("edr",   "EDR: Suspicious process injection detected from {src}",      "恶意脚本"),
    ("edr",   "EDR: Ransomware file encryption detected on {src}",          "恶意脚本"),
    ("edr",   "EDR: Memory dump of lsass.exe from {src}",                   "凭证窃取"),
    ("edr",   "EDR: Fileless malware execution via PowerShell from {src}",  "恶意脚本"),
    ("edr",   "EDR: USB device blocked - malicious payload from {src}",     "恶意脚本"),
    # ========== WAF格式 (Web防护) ==========
    ("waf",   "WAF: SQL injection blocked from {src} against /login",      "命令注入"),
    ("waf",   "WAF: XSS attack blocked from {src} against /comment",        "命令注入"),
    ("waf",   "WAF: Rate limiting triggered for {src}",                     "暴力破解"),
    ("waf",   "WAF: Directory traversal blocked from {src}",               "漏洞利用"),
    ("waf",   "WAF: Remote file inclusion blocked from {src}",              "漏洞利用"),
    ("waf",   "WAF: WebShell upload attempt blocked from {src}",            "WebShell"),
    # ========== HIDS格式 (主机检测) ==========
    ("hids",  "HIDS: Integrity violation on /etc/passwd from {src}",        "后门植入"),
    ("hids",  "HIDS: Suspicious crontab modification on {src}",             "计划任务"),
    ("hids",  "HIDS: New SUID binary created on {src}",                     "权限提升"),
    ("hids",  "HIDS: Unauthorized SSH key added on {src}",                  "后门植入"),
    ("hids",  "HIDS: SELinux policy violation from {src}",                  "权限提升"),
    # ========== 远程桌面爆破 ==========
    ("rdp",   "RDP brute force: 50+ failed attempts from {src}",            "暴力破解"),
    ("rdp",   "RDP connection attempt from {src} using weak cipher",        "暴力破解"),
    ("rdp",   "RDP man-in-the-middle attack detected from {src}",           "暴力破解"),
    # ========== 正常流量基线 (用于模型区分攻击与正常行为) ==========
    ("auth",  "Accepted password for user wangwei from {src} port 22",       "正常"),
    ("auth",  "session opened for user admin from {src}",                    "正常"),
    ("auth",  "User dev login successful from {src} via SSH",               "正常"),
    ("auth",  "pam_unix(sshd:session): session closed for user deploy",      "正常"),
    ("web",   "GET /index.html HTTP/1.1 200 OK from {src}",                 "正常"),
    ("web",   "POST /api/login HTTP/1.1 302 redirect from {src}",           "正常"),
    ("web",   "GET /static/css/style.css HTTP/1.1 304 from {src}",          "正常"),
    ("scan",  "Routine health check from {src} -> port 443",                "正常"),
    ("scan",  "Internal monitoring poll from {src} to 10.0.0.1",            "正常"),
    ("egress","DNS query for www.example.com from {src}",                     "正常"),
    ("egress","HTTPS connection to api.github.com from {src}",              "正常"),
    ("egress","NTP sync to time.cloudflare.com from {src}",                 "正常"),
    ("system","systemd[1]: Started Daily apt upgrade",                       "正常"),
    ("system","CRON[1234]: job completed successfully on {src}",             "正常"),
    ("system","Service nginx restart completed",                             "正常"),
    ("hids",  "HIDS: File integrity check passed on /usr/bin/ssh",           "正常"),
    ("edr",   "EDR: Process scan completed, no threats found on {src}",     "正常"),
    ("waf",   "WAF: Normal traffic from {src}, rate within limit",           "正常"),
    ("rdp",   "RDP session established from {src} to 10.2.1.5 (user liwei)", "正常"),
    ("email", "Email delivered: user notification from {src}",               "正常"),
]

# === 清洗规则: 正则 → 事件类型 + 风险等级 (共83条) ===
CLEAN_RULES = [
    # ========== 暴力破解类 ==========
    (re.compile(r"Failed password|invalid user"),                    "暴力破解", "高危"),
    (re.compile(r"Multiple failed login|密码喷射"),                   "密码喷射", "高危"),
    (re.compile(r"SSH brute force|\d+\+ failed attempts"),           "暴力破解", "高危"),
    (re.compile(r"FTP authentication failed"),                      "暴力破解", "高危"),
    (re.compile(r"SMB login brute force"),                          "暴力破解", "高危"),
    (re.compile(r"Rate limiting triggered"),                        "暴力破解", "中危"),
    # ========== 远程桌面爆破类 ==========
    (re.compile(r"RDP brute force"),                                 "暴力破解", "高危"),
    (re.compile(r"RDP connection.*weak cipher"),                    "暴力破解", "高危"),
    (re.compile(r"RDP man-in-the-middle"),                          "暴力破解", "高危"),
    # ========== 扫描探测类 ==========
    (re.compile(r"SYN scan|ICMP probe|ports 1-"),                    "端口扫描", "中危"),
    (re.compile(r"Nessus|vulnerability scan|漏洞扫描"),               "漏洞扫描", "中危"),
    (re.compile(r"fingerprinting|version probe|服务探测"),            "服务探测", "低危"),
    (re.compile(r"UDP scan|UDP probing"),                            "端口扫描", "中危"),
    (re.compile(r"Full TCP port scan"),                             "端口扫描", "中危"),
    (re.compile(r"SSL/TLS version fingerprinting"),                  "服务探测", "低危"),
    # ========== 外联/通信类 ==========
    (re.compile(r"outbound connection|powershell.exe made outbound"),"恶意外联", "高危"),
    (re.compile(r"DNS query.*suspicious|DNS隧道"),                   "DNS隧道",  "中危"),
    (re.compile(r"C2 beacon|beacon detected"),                       "C2通信",   "高危"),
    (re.compile(r"Outbound connection.*malicious IP"),               "恶意外联", "高危"),
    (re.compile(r"Encrypted tunnel established"),                    "DNS隧道",  "中危"),
    (re.compile(r"Tor network connection"),                          "恶意外联", "高危"),
    # ========== 登录异常类 ==========
    (re.compile(r"unusual time|异地登陆|异常登录|03:00"),             "异常登录", "中危"),
    (re.compile(r"outside working hours"),                           "异常登录", "中危"),
    (re.compile(r"VPN connection.*unknown location"),                "异常登录", "中危"),
    (re.compile(r"Impossible travel"),                              "异常登录", "高危"),
    # ========== 权限提升/凭证类 ==========
    (re.compile(r"Privilege escalation|权限提升|sudo|root via"),      "权限提升", "高危"),
    (re.compile(r"Mimikatz|credential dump|凭证窃取"),                "凭证窃取", "高危"),
    (re.compile(r"UAC bypass"),                                      "权限提升", "高危"),
    (re.compile(r"Token theft|lsass.exe injection"),                 "权限提升", "高危"),
    (re.compile(r"Pass-the-hash|PtH"),                               "凭证窃取", "高危"),
    (re.compile(r"New SUID binary"),                                 "权限提升", "高危"),
    (re.compile(r"SELinux policy violation"),                        "权限提升", "中危"),
    # ========== EDR/HIDS检测类 ==========
    (re.compile(r"EDR.*process injection", re.IGNORECASE),           "恶意脚本", "高危"),
    (re.compile(r"EDR.*ransomware|file encryption", re.IGNORECASE),  "恶意脚本", "高危"),
    (re.compile(r"EDR.*memory dump", re.IGNORECASE),                 "凭证窃取", "高危"),
    (re.compile(r"EDR.*fileless malware", re.IGNORECASE),           "恶意脚本", "高危"),
    (re.compile(r"HIDS.*integrity violation", re.IGNORECASE),        "后门植入", "高危"),
    (re.compile(r"HIDS.*unauthorized SSH key", re.IGNORECASE),       "后门植入", "高危"),
    # ========== 漏洞利用类 ==========
    (re.compile(r"SQL injection|UNION SELECT|命令注入"),              "命令注入", "高危"),
    (re.compile(r"Log4j|JNDI|struts2|remote code execution|CVE"),    "漏洞利用", "高危"),
    (re.compile(r"Buffer overflow"),                                 "漏洞利用", "高危"),
    (re.compile(r"Path traversal|\.\./.*etc/passwd"),                "漏洞利用", "高危"),
    (re.compile(r"Directory traversal"),                             "漏洞利用", "高危"),
    (re.compile(r"Remote file inclusion"),                           "漏洞利用", "高危"),
    # ========== SQL注入/XSS类 ==========
    (re.compile(r"SQL注入|' OR '|' OR 1=1|-- -"),                    "SQL注入",  "高危"),
    (re.compile(r"XSS attack|Cross-Site Scripting"),                 "XSS", "高危"),
    (re.compile(r"XSS|cross.?site.?script|<script>|onerror="),       "XSS",      "高危"),
    # ========== WebShell类 ==========
    (re.compile(r"WebShell|webshell|shell\.php|system\(|cmd\.exe|shell_exec"),"WebShell", "高危"),
    (re.compile(r"Shell upload|webshell upload"),                    "WebShell", "高危"),
    (re.compile(r"PHP backdoor|eval\(|assert\("),                    "WebShell", "高危"),
    (re.compile(r"ASPX shell|JSP shell"),                            "WebShell", "高危"),
    # ========== 钓鱼类 ==========
    (re.compile(r"Phishing|钓鱼邮件|fake.*login"),                    "钓鱼邮件", "高危"),
    (re.compile(r"Malicious attachment|恶意脚本|macro"),              "恶意脚本", "高危"),
    (re.compile(r"Spear phishing"),                                  "钓鱼邮件", "高危"),
    (re.compile(r"Credential harvesting"),                           "钓鱼邮件", "高危"),
    # ========== 持久化类 ==========
    (re.compile(r"Scheduled task|计划任务"),                          "计划任务", "中危"),
    (re.compile(r"Registry.*persistence|后门|backdoor"),              "后门植入", "高危"),
    (re.compile(r"Startup folder modification"),                     "后门植入", "高危"),
    (re.compile(r"Windows service created.*persistence"),            "后门植入", "高危"),
    (re.compile(r"CRON job created"),                                "计划任务", "中危"),
    (re.compile(r"Suspicious crontab modification"),                 "计划任务", "中危"),
    # ========== 横向移动类 ==========
    (re.compile(r"PsExec|lateral movement|横向移动"),                 "横向移动", "高危"),
    (re.compile(r"RDP lateral movement"),                            "横向移动", "高危"),
    (re.compile(r"SMB relay attack"),                                "横向移动", "高危"),
    (re.compile(r"WinRM lateral movement"),                          "横向移动", "高危"),
    # ========== 数据窃取类 ==========
    (re.compile(r"data exfiltration|数据外传|uploaded \d+MB"),        "数据外传", "高危"),
    (re.compile(r"Database dump|exported \d+GB"),                    "数据外传", "高危"),
    (re.compile(r"Cloud storage upload anomaly"),                    "数据外传", "中危"),
    # ========== 日志清除类 ==========
    (re.compile(r"event log cleared|日志清除|wevtutil"),              "日志清除", "中危"),
    (re.compile(r"audit logs deleted"),                              "日志清除", "中危"),
    (re.compile(r"Syslog service stopped"),                          "日志清除", "中危"),
    # ========== 正常流量基线 (低优先级, 放最后避免误判) ==========
    (re.compile(r"Accepted password|login successful|session opened"),"正常",    "低危"),
    (re.compile(r"session closed for user"),                        "正常",    "低危"),
    (re.compile(r"HTTP/1\.1 (200|302|304)"),                        "正常",    "低危"),
    (re.compile(r"health check|monitoring poll|NTP sync"),         "正常",    "低危"),
    (re.compile(r"DNS query for www\.|HTTPS connection to api\."),  "正常",    "低危"),
    (re.compile(r"systemd\[|Started Daily|job completed successfully"),"正常","低危"),
    (re.compile(r"Service.*restart completed"),                    "正常",    "低危"),
    (re.compile(r"integrity check passed|no threats found"),      "正常",    "低危"),
    (re.compile(r"Normal traffic.*rate within limit"),             "正常",    "低危"),
    (re.compile(r"RDP session established.*user "),                "正常",    "低危"),
    (re.compile(r"Email delivered"),                               "正常",    "低危"),
]


# === IP 池: 多样化源/目标 IP 地址 ===
# 攻击源 IP: 模拟公网攻击 (多种网段, 避免全部 192.168)
_ATTACKER_IP_POOL = [
    "45.132.{0}.{1}",    # 欧洲扫描器
    "91.214.{0}.{1}",   # 亚洲僵尸网络
    "185.220.{0}.{1}",   # Tor 出口节点
    "193.32.{0}.{1}",    # 东欧勒索组织
    "203.0.{0}.{1}",     # 东南亚 Botnet
    "51.91.{0}.{1}",     # 法国 VPS
    "157.230.{0}.{1}",   # 云主机滥用
    "94.232.{0}.{1}",    # 俄罗斯扫描器
    "192.168.{0}.{1}",   # 内网横向 (少数)
]
# 目标 IP: 内网资产 (多网段)
_TARGET_IP_POOL = [
    "10.1.{0}.{1}",      # Web 生产区
    "10.2.{0}.{1}",      # 域控区
    "10.3.{0}.{1}",      # 数据库区
    "10.4.{0}.{1}",      # 应用区
    "10.5.{0}.{1}",      # DMZ 区
    "172.16.{0}.{1}",    # 办公网
    "192.168.{0}.{1}",   # 管理网
]


def _random_src_ip() -> str:
    """生成多样化攻击源 IP (公网为主, 少量内网)."""
    template = random.choice(_ATTACKER_IP_POOL)
    return template.format(random.randint(1, 254), random.randint(1, 254))


def _random_dst_ip() -> str:
    """生成多样化目标 IP (内网多网段)."""
    template = random.choice(_TARGET_IP_POOL)
    return template.format(random.randint(1, 254), random.randint(1, 254))


def _time_aware_now() -> tuple:
    """生成时间感知的时间戳 (工作时段正常流量多, 非工作时段攻击比例升高)."""
    now = datetime.now()
    hour = now.hour
    # 非工作时段 (22:00-06:00): 攻击日志为主 (95%)
    # 工作时段 (09:00-18:00): 正常流量更多 (40%)
    # 其他时段: 混合
    if 22 <= hour or hour < 6:
        # 夜间: 主要选攻击模板
        attack_templates = [t for t in LOG_TEMPLATES if t[2] != "正常"]
        tpl, raw, evt = random.choice(attack_templates)
    elif 9 <= hour <= 18:
        # 工作时间: 40% 概率选正常流量
        if random.random() < 0.4:
            normal_templates = [t for t in LOG_TEMPLATES if t[2] == "正常"]
            tpl, raw, evt = random.choice(normal_templates)
        else:
            tpl, raw, evt = random.choice(LOG_TEMPLATES)
    else:
        # 其他时段: 随机
        tpl, raw, evt = random.choice(LOG_TEMPLATES)
    return tpl, raw, evt


def generate_simulated_log() -> dict:
    """生成一条仿真攻击日志, 写入 raw_log 表."""
    src = _random_src_ip()
    dst = _random_dst_ip()
    tpl, raw, evt = _time_aware_now()
    # 安全格式化: 只传模板实际需要的占位符
    if "{dst}" in raw:
        raw = raw.format(src=src, dst=dst)
    elif "{src}" in raw:
        raw = raw.format(src=src)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_db() as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(raw_log)")}
        if "source" not in cols:
            conn.execute("ALTER TABLE raw_log ADD COLUMN source TEXT DEFAULT 'template'")
        conn.execute(
            "INSERT INTO raw_log(log_type, raw_content, collect_time, src_ip, dst_ip, source) "
            "VALUES (?,?,?,?,?,'template')",
            (tpl, raw, now, src, dst),
        )
        conn.commit()
    return {"event_type": evt, "log_type": tpl, "raw_content": raw,
            "src_ip": src, "dst_ip": dst, "collect_time": now, "source": "template"}


# === LLM 流量生成缓存 ===
_LLM_LOG_CACHE: list[dict] = []
_LLM_CACHE_TS: float = 0.0
_LLM_CACHE_TTL = 600  # 缓存有效期 10 分钟 (LLM API 调用慢, 需较长 TTL 确保缓存被充分利用)

# LLM 流量 prompt 随机化素材池
_LLM_SRC_SEGMENTS = ["45.132", "91.214", "185.220", "193.32.162", "51.91", "139.59", "167.94", "23.129"]
_LLM_DST_SEGMENTS = ["10.2", "10.3", "192.168.1", "192.168.10", "172.16.5", "172.16.20"]
_LLM_DEVICE_STYLES = ["syslog", "waf日志", "EDR告警", "HIDS事件", "Apache access log", "Nginx error log"]
_LLM_ATTACK_TYPES = [
    "暴力破解", "端口扫描", "恶意外联", "异常登录", "SQL注入", "XSS", "WebShell",
    "C2通信", "权限提升", "横向移动", "数据外传", "钓鱼邮件", "后门植入", "计划任务",
    "日志清除", "DNS隧道", "漏洞利用", "命令注入", "勒索软件", "挖矿木马",
]
_LLM_LOG_TYPES = ["auth", "scan", "egress", "web", "system", "edr", "waf", "hids", "rdp", "email"]

# 真实设备日志格式模板 (LLM 生成时随机选用, 确保与固定模板日志风格迥异)
_LLM_LOG_FORMATS = [
    # syslog 标准格式: <PRI>Month Day HH:MM:SS hostname program[pid]: message
    "syslog",
    # CEF (Common Event Format): CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension
    "CEF",
    # Apache/Nginx combined log: IP - user [time] "method URI proto" status size "referer" "UA"
    "apache",
    # JSON 结构化日志
    "json",
    # Windows Event Log XML 格式
    "winevt",
]


def _build_randomized_llm_prompt() -> str:
    """构建带随机要素的 LLM 日志生成 prompt.

    每次调用注入不同的 IP 段、攻击类型组合、设备风格和时间上下文,
    确保即使 temperature 较低, LLM 输出也具有足够多样性.

    关键改进: 要求 LLM 使用真实设备日志格式 (syslog/CEF/Apache/JSON/WinEvent),
    而非简单文本, 确保与内置模板日志有明显风格差异.
    """
    import random as _r

    # 随机选 2 个源 IP 段和 2 个目标 IP 段
    src_segs = _r.sample(_LLM_SRC_SEGMENTS, min(3, len(_LLM_SRC_SEGMENTS)))
    dst_segs = _r.sample(_LLM_DST_SEGMENTS, min(2, len(_LLM_DST_SEGMENTS)))

    # 随机选 5-7 种攻击类型
    n_types = _r.randint(5, 7)
    attack_types = _r.sample(_LLM_ATTACK_TYPES, min(n_types, len(_LLM_ATTACK_TYPES)))

    # 随机选 2-3 种日志格式 (混用, 模拟多设备环境)
    n_formats = _r.randint(2, 3)
    log_formats = _r.sample(_LLM_LOG_FORMATS, min(n_formats, len(_LLM_LOG_FORMATS)))

    # 随机选设备风格
    device_style = _r.choice(_LLM_DEVICE_STYLES)

    # 时间上下文
    hour = datetime.now().hour
    if 0 <= hour < 6:
        time_ctx = "凌晨时段, 攻击者倾向于隐蔽操作 (低频慢速扫描, 加密隧道保活)"
    elif 6 <= hour < 9:
        time_ctx = "清晨上班前, 疑似自动化脚本批量扫描 (大量探测集中在短时间内)"
    elif 9 <= hour < 18:
        time_ctx = "工作时段, 混杂正常流量和攻击 (需区分正常业务访问与恶意请求)"
    elif 18 <= hour < 22:
        time_ctx = "下班时段, 疑似持久化操作 (计划任务创建, 注册表修改, 后门保活)"
    else:
        time_ctx = "夜间时段, 高危操作高发期 (数据外传, 日志清除, 权限提升)"

    # 随机 batch size
    batch_size = _r.randint(8, 10)

    # 生成格式说明
    format_examples = {
        "syslog": '例: <134>Oct 25 14:32:01 web-srv01 sshd[18472]: Failed password for invalid user admin from 45.132.161.57 port 51842 ssh2',
        "CEF": '例: CEF:0|Fortinet|FortiGate|7.2|32768|SQL Injection|9|src=45.132.161.57 dst=10.3.107.238 act=drop msg=UNION SELECT pattern detected',
        "apache": "例: 45.132.161.57 - - [25/Oct/2026:14:32:01 +0800] \"GET /search?q=' OR '1'='1 HTTP/1.1\" 403 2871 \"-\" \"sqlmap/1.7\"",
        "json": '例: {"ts":"2026-10-25T14:32:01+08:00","src":"45.132.161.57","dst":"10.3.107.238","port":3306,"action":"block","rule":"sqli_v2","severity":"high"}',
        "winevt": '例: <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><TimeCreated SystemTime="2026-10-25T14:32:01"/></System><EventData><Data Name="TargetUserName">admin</Data><Data Name="IpAddress">45.132.161.57</Data></EventData></Event>',
    }
    format_instructions = "\n".join(
        f"  - {fmt}: {format_examples[fmt]}" for fmt in log_formats
    )

    prompt = f"""生成 {batch_size} 条多样化的网络安全日志, 模拟真实安全设备原始输出.

要求:
1. 每行一条日志, 格式: log_type|raw_content|event_type
2. log_type 从以下选择: {", ".join(_LLM_LOG_TYPES)}
3. event_type 仅从以下选择: {", ".join(attack_types)}
4. raw_content 必须使用以下真实设备日志格式 (混用, 不要全部用同一种):
{format_instructions}
5. 每条日志的 raw_content 要求:
   - 源 IP 使用公网段: {", ".join(src_segs)}.x.x (末两段随机)
   - 目标 IP 使用内网段: {", ".join(dst_segs)}.x (末段随机)
   - 包含真实端口号 (22/80/443/3306/3389/5432/6379/8080 等)
   - 时间戳使用当前时间附近, 每条日志的时间不同
   - 设备主机名/程序名/进程ID 随机化 (web-srv01, db-proxy02, fw-edge01 等)
   - 措辞模拟 {device_style} 风格, 每条日志结构完全不同
   - 时间上下文: {time_ctx}
   - 包含丰富的上下文字段 (user-agent, session-id, rule-id, severity 等)
   - 每条日志必须独特, 不得使用固定模板句式
6. 不要输出其他内容, 只输出 {batch_size} 行日志

重要: raw_content 必须是真实设备格式的原始日志, 不是简单的事件描述.
例如不要输出 "检测到SQL注入从45.132.161.57", 而要输出 Apache access log 或 CEF 格式的原始日志."""
    return prompt


def _call_llm_api(prompt: str) -> str:
    """直接调用 OpenAI 兼容 API 生成日志 (绕过 SIMULATE_LLM).

    LLM 流量生成与认知层 LLM 分析完全独立:
    - 认知层: 由 SIMULATE_LLM 控制, True 时用内置规则快速分析
    - 流量生成: 只要有 LLM_API_KEY 就直接调真实 API, 生成多样化日志

    优先使用 LangChain, 不可用时降级 requests.
    """
    import logging
    _logger = logging.getLogger(__name__)

    # 优先: LangChain
    try:
        from langchain_openai import ChatOpenAI
        from langchain_core.messages import HumanMessage
        llm = ChatOpenAI(
            model=LLM_MODEL_NAME,
            api_key=LLM_API_KEY,
            base_url=LLM_BASE_URL,
            temperature=0.7,  # 较高温度增加多样性
            max_tokens=3000,
            timeout=180,  # DeepSeek 生成 10 条日志需 60-90 秒
        )
        resp = llm.invoke([HumanMessage(content=prompt)])
        return resp.content
    except ImportError:
        pass  # LangChain 不可用, 降级 requests
    except Exception as e:
        _logger.warning("[LLM流量] LangChain 调用失败, 降级 requests: %s", e)

    # 降级: requests 直连
    import requests
    resp = requests.post(
        f"{LLM_BASE_URL}/chat/completions",
        headers={
            "Authorization": f"Bearer {LLM_API_KEY}",
            "Content-Type": "application/json",
        },
        json={
            "model": LLM_MODEL_NAME,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.7,
            "max_tokens": 3000,
        },
        timeout=180,  # 与 LangChain 一致
    )
    if resp.status_code != 200:
        _logger.error("[LLM流量] API 返回 %d: %s", resp.status_code, resp.text[:300])
        return ""
    return resp.json()["choices"][0]["message"]["content"]


def pop_llm_cache() -> dict | None:
    """尝试从 LLM 缓存中取一条日志 (不调用 API).

    用于 orchestrator 优先消费缓存: 有缓存时直接返回, 无缓存才走模板.
    这样一次 LLM 批量生成 10 条, 会在后续 10 个周期内陆续展示,
    而不是每 5 次才出现 1 次 LLM 日志.
    """
    import time
    if _LLM_LOG_CACHE and (time.time() - _LLM_CACHE_TS) < _LLM_CACHE_TTL:
        cached = _LLM_LOG_CACHE.pop(0)
        return _write_log_to_db(cached, source="llm")
    return None


def generate_llm_log() -> dict:
    """调用 LLM 生成一条多样化安全日志, 写入 raw_log 表.

    LLM 生成的日志比固定模板更丰富: 措辞多变、IP/端口/时间戳随机化、
    接近真实设备日志风格. 失败时自动回退到 generate_simulated_log().

    改进: 每次调用构建带随机要素的 prompt (随机IP段/攻击类型/设备风格/时间上下文),
    确保即使低 temperature 下 LLM 输出也具有足够多样性, 避免与模板日志同质化.
    """
    global _LLM_LOG_CACHE, _LLM_CACHE_TS
    import time
    import logging
    _logger = logging.getLogger(__name__)

    # 1. 尝试从缓存中取 (减少 LLM 调用频率)
    now_ts = time.time()
    if _LLM_LOG_CACHE and (now_ts - _LLM_CACHE_TS) < _LLM_CACHE_TTL:
        cached = _LLM_LOG_CACHE.pop(0)
        _logger.info("[LLM流量] 从缓存取日志 (剩余%d条): %s | %s",
                     len(_LLM_LOG_CACHE), cached.get("event_type"), cached.get("src_ip"))
        return _write_log_to_db(cached, source="llm")

    # 2. 直接调用 LLM API (独立于 SIMULATE_LLM, 后者仅控制认知层)
    if not LLM_API_KEY:
        _logger.warning("[LLM流量] LLM_API_KEY 未配置, 无法生成 LLM 日志, 回退模板. "
                        "请在 config/settings.yaml 或环境变量中配置 LLM_API_KEY")
        return generate_simulated_log()

    try:
        _logger.info("[LLM流量] 正在调用 LLM 生成日志 (model=%s, base_url=%s)...",
                     LLM_MODEL_NAME, LLM_BASE_URL)

        # 构建带随机要素的 prompt
        prompt = _build_randomized_llm_prompt()

        # 直接调用 OpenAI 兼容 API (绕过 SIMULATE_LLM 检查)
        response = _call_llm_api(prompt)
        if not response or not response.strip():
            _logger.warning("[LLM流量] LLM 返回空, 回退模板")
            return generate_simulated_log()

        _logger.info("[LLM流量] LLM 返回 %d 字, 开始解析", len(response))

        # 解析 LLM 输出
        lines = [l.strip() for l in response.strip().split("\n") if "|" in l and l.strip()]
        parsed = []
        for line in lines[:10]:  # 最多取 10 条
            parts = line.split("|", 2)
            if len(parts) == 3:
                log_type, raw_content, event_type = parts
                # 提取 IP
                import re as _re
                ips = _re.findall(r'\d+\.\d+\.\d+\.\d+', raw_content)
                src_ip = ips[0] if ips else _random_src_ip()
                dst_ip = ips[1] if len(ips) > 1 else _random_dst_ip()
                parsed.append({
                    "log_type": log_type.strip(),
                    "raw_content": raw_content.strip(),
                    "event_type": event_type.strip(),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                })

        if not parsed:
            _logger.warning("[LLM流量] LLM 输出解析失败 (无有效行), 回退模板. 原始输出前200字: %s", response[:200])
            return generate_simulated_log()

        # 缓存多余的日志 (下次直接用, 不重复调 LLM)
        # 注意: 必须在 API 返回后重新取时间戳, 否则 88 秒的 API 调用时间
        # 会导致缓存一创建就过期 (TTL=120s - 88s = 32s 有效期)
        _LLM_LOG_CACHE = parsed[1:]
        _LLM_CACHE_TS = time.time()

        result = _write_log_to_db(parsed[0], source="llm")
        _logger.info("[LLM流量] LLM 日志生成成功 (批量%d条, 缓存%d条): %s | %s → %s",
                     len(parsed), len(_LLM_LOG_CACHE),
                     parsed[0].get("event_type"), parsed[0].get("src_ip"), parsed[0].get("dst_ip"))
        return result

    except Exception as e:
        _logger.error("[LLM流量] LLM 生成异常, 回退模板: %s", e, exc_info=True)
        return generate_simulated_log()


def _write_log_to_db(log_data: dict, source: str = "template") -> dict:
    """将日志数据写入 raw_log 表.

    Args:
        log_data: 日志数据字典.
        source: 日志来源 — template(模板) / llm(大模型生成) / multi_source(多源采集).
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        # 幂等添加 source 列 (旧数据库兼容)
        cols = {row[1] for row in conn.execute("PRAGMA table_info(raw_log)")}
        if "source" not in cols:
            conn.execute("ALTER TABLE raw_log ADD COLUMN source TEXT DEFAULT 'template'")
            conn.execute("UPDATE raw_log SET source='template' WHERE source IS NULL")
        conn.execute(
            "INSERT INTO raw_log(log_type, raw_content, collect_time, src_ip, dst_ip, source) "
            "VALUES (?,?,?,?,?,?)",
            (log_data.get("log_type", "unknown"),
             log_data.get("raw_content", ""),
             now,
             log_data.get("src_ip", "0.0.0.0"),
             log_data.get("dst_ip", "0.0.0.0"),
             source),
        )
        conn.commit()
    return {
        "event_type": log_data.get("event_type", ""),
        "log_type": log_data.get("log_type", ""),
        "raw_content": log_data.get("raw_content", ""),
        "src_ip": log_data.get("src_ip", ""),
        "dst_ip": log_data.get("dst_ip", ""),
        "collect_time": now,
        "source": source,
    }


def classify_raw(raw_content: str) -> tuple:
    """根据正则规则对原始日志分类.

    匹配优先级:
      1. 动态规则 (零日威胁闭环生成的规则, 优先匹配以实现快速识别)
      2. 内置清洗规则 (83条正则)
      3. 未匹配 → "未知事件" + 动态风险评级

    未知事件动态评级:
    - 包含高危关键词 (exploit/shell/reverse/payload 等) → 高危
    - 包含中危关键词 (scan/probe/failed/denied 等) → 中危
    - 默认 → 中危 (未知威胁不降级为低危, 避免零日攻击被忽视)
    """
    # 1. 优先匹配动态规则 (零日威胁闭环: LLM 提取的规则在此生效)
    try:
        from backend.services.rule_feedback import match_dynamic_rules
        dynamic_match = match_dynamic_rules(raw_content)
        if dynamic_match is not None:
            return dynamic_match
    except ImportError:
        pass  # rule_feedback 模块未加载, 回退到内置规则

    # 2. 内置清洗规则
    for pat, evt, lvl in CLEAN_RULES:
        if pat.search(raw_content):
            return evt, lvl
    # 3. 未知事件动态评级: 基于内容关键词推断风险
    text_lower = raw_content.lower()
    _HIGH_RISK_KW = [
        "exploit", "shell", "reverse", "payload", "backdoor", "malware",
        "ransomware", "encrypt", "exfil", "injection", "overflow",
        "privilege", "credential", "mimikatz", "webshell", "c2", "beacon",
        "rm -rf", "chmod 777", "nc -", "wget", "curl",
    ]
    _MID_RISK_KW = [
        "scan", "probe", "failed", "denied", "reject", "block",
        "alert", "warning", "suspicious", "unauthorized", "anomal",
        "brute", "attempt", "attack", "intrusion", "malicious",
    ]
    if any(kw in text_lower for kw in _HIGH_RISK_KW):
        return "未知事件", "高危"
    if any(kw in text_lower for kw in _MID_RISK_KW):
        return "未知事件", "中危"
    return "未知事件", "中危"


def clean_single_log(raw_id: int, log_type: str, raw_content: str,
                     collect_time: str, src_ip: str, dst_ip: str) -> bool:
    """清洗单条日志: raw_log → clean_data (幂等).
    
    返回 True 表示清洗成功或已存在（均视为成功，可继续后续流程），
    返回 False 表示清洗失败（不应继续处理）。
    """
    evt, level = classify_raw(raw_content)
    with get_db() as conn:
        existed = conn.execute(
            "SELECT id FROM clean_data WHERE src_ip=? AND event_time=?",
            (src_ip, collect_time),
        ).fetchone()
        if existed:
            return True  # 已清洗，视为成功
        conn.execute(
            "INSERT INTO clean_data(log_type, src_ip, dst_ip, event_type, level, event_time, attack_tag) "
            "VALUES (?,?,?,?,?,?,?)",
            # attack_tag 存储事件类型（如"XSS","暴力破解"），而非原始日志内容
            (log_type, src_ip, dst_ip, evt, level, collect_time, evt),
        )
        conn.commit()
    return True


def clean_all_pending() -> int:
    """批量清洗 raw_log 中所有未清洗的记录."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, log_type, raw_content, collect_time, src_ip, dst_ip FROM raw_log"
        ).fetchall()
    count = 0
    for r in rows:
        if clean_single_log(r["id"], r["log_type"], r["raw_content"],
                            r["collect_time"], r["src_ip"], r["dst_ip"]):
            count += 1
    return count


def get_latest_raw_log() -> dict | None:
    """获取最近一条 raw_log."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, log_type, raw_content, collect_time, src_ip, dst_ip "
            "FROM raw_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if row:
        return dict(row)
    return None


def get_latest_clean_data() -> dict | None:
    """获取最近一条 clean_data."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, src_ip, dst_ip, event_type, attack_tag, level "
            "FROM clean_data ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if row:
        return dict(row)
    return None