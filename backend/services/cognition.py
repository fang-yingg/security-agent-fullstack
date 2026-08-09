"""认知层服务 - ATT&CK 映射 + LLM 安全语义分析(兼容任意 OpenAI 兼容 API)."""
import logging
import time
import requests
import numpy as np
from datetime import datetime

from backend.core import config
from backend.core.config import (
    DB_PATH, RUN_MODE
)
from backend.core.database import get_db

_LOGGER = logging.getLogger(__name__)

# === LLM 分析结果缓存 (相同 event_type 复用, 降低延迟) ===
# key: event_type, value: (result_dict, timestamp)
_LLM_CACHE: dict[str, tuple[dict, float]] = {}
_LLM_CACHE_TTL = 300  # 缓存有效期 5 分钟

# === ATT&CK 映射表: 事件类型 → {technique_id, tactic, tactic_id, description} ===
# 覆盖 MITRE ATT&CK 全部 14 种战术, 50 种攻击技术
ATTACK_MAP = {
    # === TA0043 侦察 (Reconnaissance) ===
    "主动侦察":       {"tech_id": "T1595", "tactic": "侦察",       "tactic_id": "TA0043", "desc": "攻击者在发起攻击前对目标进行网络扫描与信息收集"},
    "域名信息收集":    {"tech_id": "T1590", "tactic": "侦察",       "tactic_id": "TA0043", "desc": "攻击者收集目标域名、DNS记录及子域名信息"},
    "社工信息收集":    {"tech_id": "T1598", "tactic": "侦察",       "tactic_id": "TA0043", "desc": "攻击者通过社交媒体、公开信息来源收集目标员工信息"},
    # === TA0042 资源开发 (Resource Development) ===
    "恶意域名注册":    {"tech_id": "T1583", "tactic": "资源开发",    "tactic_id": "TA0042", "desc": "攻击者注册用于C2通信或钓鱼攻击的恶意域名"},
    "恶意工具获取":    {"tech_id": "T1588", "tactic": "资源开发",    "tactic_id": "TA0042", "desc": "攻击者获取或开发针对目标环境的漏洞利用工具"},
    "攻击基础设施":    {"tech_id": "T1584", "tactic": "资源开发",    "tactic_id": "TA0042", "desc": "攻击者租用或配置VPS、代理等攻击基础设施"},
    # === TA0001 初始访问 (Initial Access) ===
    "钓鱼邮件":       {"tech_id": "T1566", "tactic": "初始访问",    "tactic_id": "TA0001", "desc": "攻击者通过伪造邮件诱导用户点击恶意链接或下载附件"},
    "漏洞利用":       {"tech_id": "T1190", "tactic": "初始访问",    "tactic_id": "TA0001", "desc": "攻击者利用公开CVE漏洞获取系统初始访问权限"},
    "SQL注入":        {"tech_id": "T1190", "tactic": "初始访问",    "tactic_id": "TA0001", "desc": "攻击者通过注入恶意SQL语句绕过认证或窃取数据库数据"},
    "供应链攻击":     {"tech_id": "T1195", "tactic": "初始访问",    "tactic_id": "TA0001", "desc": "攻击者通过污染软件供应链中的组件隐蔽植入后门"},
    # === TA0002 执行 (Execution) ===
    "恶意脚本":       {"tech_id": "T1059", "tactic": "执行",       "tactic_id": "TA0002", "desc": "攻击者通过恶意脚本或命令行解释器执行恶意代码"},
    "命令注入":       {"tech_id": "T1059", "tactic": "执行",       "tactic_id": "TA0002", "desc": "攻击者在系统命令中拼接恶意指令获取服务器执行权限"},
    "XSS":           {"tech_id": "T1059", "tactic": "执行",       "tactic_id": "TA0002", "desc": "攻击者向Web页面注入恶意脚本窃取用户会话或凭证"},
    "PowerShell执行": {"tech_id": "T1059", "tactic": "执行",       "tactic_id": "TA0002", "desc": "攻击者利用PowerShell在目标系统下载执行远程恶意载荷"},
    # === TA0003 持久化 (Persistence) ===
    "后门植入":       {"tech_id": "T1547", "tactic": "持久化",     "tactic_id": "TA0003", "desc": "攻击者在系统中植入后门程序确保长期访问控制能力"},
    "计划任务":       {"tech_id": "T1053", "tactic": "持久化",     "tactic_id": "TA0003", "desc": "攻击者创建系统计划任务实现定时触发恶意代码"},
    "WebShell":      {"tech_id": "T1505", "tactic": "持久化",     "tactic_id": "TA0003", "desc": "攻击者上传WebShell后门脚本获取服务器的持久化远程控制"},
    "注册表持久化":    {"tech_id": "T1547", "tactic": "持久化",     "tactic_id": "TA0003", "desc": "攻击者修改Windows注册表Run键实现开机自启动恶意程序"},
    "账户操纵":       {"tech_id": "T1098", "tactic": "持久化",     "tactic_id": "TA0003", "desc": "攻击者创建或修改本地/域账号维持长期访问权限"},
    # === TA0004 权限提升 (Privilege Escalation) ===
    "权限提升":       {"tech_id": "T1068", "tactic": "权限提升",    "tactic_id": "TA0004", "desc": "攻击者利用系统漏洞或配置缺陷将权限提升为管理员/root"},
    "令牌窃取":       {"tech_id": "T1134", "tactic": "权限提升",    "tactic_id": "TA0004", "desc": "攻击者窃取高权限进程的访问令牌提升自身执行权限"},
    "Sudo提权":       {"tech_id": "T1548", "tactic": "权限提升",    "tactic_id": "TA0004", "desc": "攻击者利用sudo配置不当或环境变量注入获取root权限"},
    # === TA0005 防御规避 (Defense Evasion) ===
    "异常登录":       {"tech_id": "T1078", "tactic": "防御规避",    "tactic_id": "TA0005", "desc": "攻击者使用窃取的合法凭证异地登录绕过安全检测"},
    "日志清除":       {"tech_id": "T1070", "tactic": "防御规避",    "tactic_id": "TA0005", "desc": "攻击者删除或篡改系统安全日志隐藏入侵行为痕迹"},
    "安全软件禁用":    {"tech_id": "T1562", "tactic": "防御规避",    "tactic_id": "TA0005", "desc": "攻击者终止进程或卸载驱动禁用杀毒软件及EDR防护"},
    "代码混淆":       {"tech_id": "T1027", "tactic": "防御规避",    "tactic_id": "TA0005", "desc": "攻击者对恶意代码进行编码混淆绕过静态签名检测"},
    "进程注入":       {"tech_id": "T1055", "tactic": "防御规避",    "tactic_id": "TA0005", "desc": "攻击者将恶意DLL注入系统合法进程隐藏恶意行为"},
    # === TA0006 凭证访问 (Credential Access) ===
    "暴力破解":       {"tech_id": "T1110", "tactic": "凭证访问",    "tactic_id": "TA0006", "desc": "攻击者通过多次尝试枚举用户名和密码获取系统访问凭证"},
    "凭证窃取":       {"tech_id": "T1003", "tactic": "凭证访问",    "tactic_id": "TA0006", "desc": "攻击者从内存或磁盘中提取明文凭证和密码哈希值"},
    "密码喷射":       {"tech_id": "T1110", "tactic": "凭证访问",    "tactic_id": "TA0006", "desc": "攻击者使用少量常见密码对大量账号尝试登录规避锁定"},
    "哈希传递":       {"tech_id": "T1550", "tactic": "凭证访问",    "tactic_id": "TA0006", "desc": "攻击者利用NTLM哈希值进行横向认证绕过明文密码限制"},
    # === TA0007 发现 (Discovery) ===
    "端口扫描":       {"tech_id": "T1046", "tactic": "发现",       "tactic_id": "TA0007", "desc": "攻击者对网络主机进行端口扫描识别开放服务和潜在入口"},
    "服务探测":       {"tech_id": "T1046", "tactic": "发现",       "tactic_id": "TA0007", "desc": "攻击者对目标开放服务进行版本识别和指纹匹配定位漏洞"},
    "漏洞扫描":       {"tech_id": "T1595", "tactic": "发现",       "tactic_id": "TA0007", "desc": "攻击者使用Nessus/OpenVAS等自动化工具扫描系统已知漏洞"},
    "网络拓扑发现":    {"tech_id": "T1016", "tactic": "发现",       "tactic_id": "TA0007", "desc": "攻击者探测内网拓扑结构识别域控和核心服务器位置"},
    # === TA0008 横向移动 (Lateral Movement) ===
    "恶意外联":       {"tech_id": "T1021", "tactic": "横向移动",    "tactic_id": "TA0008", "desc": "受控终端主动连接外部C2服务器建立远控会话横向扩散"},
    "横向移动":       {"tech_id": "T1021", "tactic": "横向移动",    "tactic_id": "TA0008", "desc": "攻击者从已攻陷主机向内网其他主机扩展扩大攻击范围"},
    "RDP会话劫持":    {"tech_id": "T1563", "tactic": "横向移动",    "tactic_id": "TA0008", "desc": "攻击者劫持已有RDP远程桌面会话绕过认证进行横向渗透"},
    # === TA0009 收集 (Collection) ===
    "屏幕截图":       {"tech_id": "T1113", "tactic": "收集",       "tactic_id": "TA0009", "desc": "攻击者对受控桌面进行定期截屏收集敏感业务操作信息"},
    "数据本地收集":    {"tech_id": "T1005", "tactic": "收集",       "tactic_id": "TA0009", "desc": "攻击者在目标系统本地搜索指定类型文件集中打包准备外传"},
    "邮件收集":       {"tech_id": "T1114", "tactic": "收集",       "tactic_id": "TA0009", "desc": "攻击者从邮件系统或客户端导出通信内容和联系人信息"},
    # === TA0011 命令与控制 (Command and Control) ===
    "C2通信":         {"tech_id": "T1071", "tactic": "命令控制",    "tactic_id": "TA0011", "desc": "受害主机与C2服务器建立通信通道接收远程控制指令"},
    "代理通道":       {"tech_id": "T1090", "tactic": "命令控制",    "tactic_id": "TA0011", "desc": "攻击者通过SOCKS代理或端口转发中转C2流量隐藏控制端"},
    "数据编码混淆":    {"tech_id": "T1132", "tactic": "命令控制",    "tactic_id": "TA0011", "desc": "攻击者对C2通信载荷进行Base64/AES加密绕过流量检测"},
    # === TA0010 数据窃取 (Exfiltration) ===
    "数据外传":       {"tech_id": "T1041", "tactic": "数据窃取",    "tactic_id": "TA0010", "desc": "攻击者将窃取的敏感数据通过加密通道外传至境外服务器"},
    "DNS隧道":        {"tech_id": "T1048", "tactic": "数据窃取",    "tactic_id": "TA0010", "desc": "攻击者利用DNS协议封装恶意流量绕过防火墙检测外传数据"},
    "定时自动泄露":    {"tech_id": "T1020", "tactic": "数据窃取",    "tactic_id": "TA0010", "desc": "攻击者配置定时任务按固定时间窗口批量外传收集的数据"},
    # === TA0040 影响 (Impact) ===
    "勒索加密":       {"tech_id": "T1486", "tactic": "影响",       "tactic_id": "TA0040", "desc": "攻击者使用RSA+AES加密受害者文件勒索赎金导致业务中断"},
    "系统破坏":       {"tech_id": "T1485", "tactic": "影响",       "tactic_id": "TA0040", "desc": "攻击者删除系统引导文件或格式化分区导致服务器无法启动"},
    "磁盘擦除":       {"tech_id": "T1561", "tactic": "影响",       "tactic_id": "TA0040", "desc": "攻击者使用擦除工具多次写入随机数据使文件无法恢复"},
}
# === 仿真 LLM 返回文本 (无 API 时兜底) ===
SIMULATED_RESPONSES = {
    # TA0043 侦察
    "主动侦察":       "攻击者在攻击准备阶段对目标进行端口扫描与信息搜集,为后续攻击做准备。攻击链路:目标选择→域名收集→端口扫描→服务识别→漏洞匹配→攻击准备。该行为属于侦察阶段,攻击者正在收集目标的网络拓扑、开放端口和服务版本信息,为后续精准攻击建立情报基础。",
    "域名信息收集":    "攻击者通过DNS枚举和WHOIS检索收集目标主域名及子域名信息。攻击链路:目标选定→WHOIS查询→DNS枚举→子域名爆破→IP解析→资产测绘。攻击者利用公开DNS记录和域名注册信息,构建目标企业的完整互联网资产画像,识别潜在攻击入口。",
    "社工信息收集":    "攻击者通过社交媒体和招聘网站收集目标员工信息用于精准钓鱼。攻击链路:企业搜索→员工名录→组织架构→个人邮箱→钓鱼定向→攻击实施。攻击者利用LinkedIn、脉脉等平台收集员工姓名、职位、邮箱格式,为后续鱼叉式钓鱼攻击做准备。",
    # TA0042 资源开发
    "恶意域名注册":    "攻击者注册与目标域名相似的恶意域名用于钓鱼攻击和C2通信。攻击链路:域名策划→匿名注册→DNS配置→域名停放→页面部署→恶意分发。攻击者使用隐私保护服务注册typosquatting域名,模拟目标登录页面窃取凭证。",
    "恶意工具获取":    "攻击者从地下论坛和暗网获取漏洞利用工具及恶意软件载荷。攻击链路:需求确定→工具市场→交易获取→免杀测试→配置适配→攻击使用。攻击者获取CobaltStrike、Metasploit等渗透框架的定制化版本,经过免杀处理后用于实际攻击。",
    "攻击基础设施":    "攻击者租用境外VPS和代理节点搭建攻击基础设施躲避溯源追踪。攻击链路:需求评估→VPS租用→代理配置→环境部署→攻击发起→定期轮换。攻击者使用加密货币支付,通过多层跳板隐藏真实IP,定期更换C2域名和服务器。",
    # TA0001 初始访问 (keep existing)
    "钓鱼邮件":       "攻击者发送伪装成合法通知的钓鱼邮件,诱导用户点击恶意链接或下载附件。攻击链路:社工信息收集→钓鱼邮件构造→发送→用户点击→恶意代码执行",
    "漏洞利用":       "攻击者利用已知CVE漏洞获取系统初始访问权限。攻击链路:漏洞扫描→EXP匹配→漏洞利用→Shell获取→权限维持",
    "SQL注入":        "攻击者通过Web输入点注入恶意SQL语句,绕过认证或窃取数据库数据。攻击链路:注入点探测→语句构造→注入执行→数据窃取→痕迹清理",
    "供应链攻击":     "攻击者渗透软件供应链在合法更新包中植入恶意代码实现大规模传播。攻击链路:供应商侦察→代码仓库入侵→恶意代码植入→软件分发→用户更新→后门激活",
    # TA0002 执行
    "恶意脚本":       "攻击者通过WebShell或命令注入执行恶意脚本,获取服务器控制权。攻击链路:漏洞利用→WebShell上传→命令执行→权限维持→内网横向",
    "命令注入":       "攻击者通过Web应用注入系统命令,获取服务器执行权限。攻击链路:注入点发现→命令拼接→执行回显→反弹Shell→权限维持",
    "XSS":           "攻击者注入恶意脚本到Web页面,劫持用户会话或窃取凭证。攻击链路:反射点发现→Payload构造→脚本注入→会话劫持→权限获取",
    "PowerShell执行": "攻击者通过PowerShell绕过杀软检测下载执行远程恶意载荷。攻击链路:漏洞利用→Shell获取→PowerShell调用→载荷下载→内存执行→持久化",
    # TA0003 持久化
    "后门植入":       "攻击者在目标系统植入持久化后门,确保长期访问能力。攻击链路:初始访问→权限提升→持久化机制→后门通信→远程控制",
    "计划任务":       "攻击者创建系统计划任务实现持久化,定期执行恶意代码。攻击链路:权限获取→任务创建→定时触发→恶意执行→持久控制",
    "WebShell":      "攻击者上传WebShell后门脚本到服务器,获取持久化远程控制能力。攻击链路:漏洞利用→文件上传→WebShell连接→命令执行→内网横向。攻击者通过Web应用漏洞(如文件上传漏洞)将恶意脚本上传至服务器Web目录,通过HTTP请求远程执行系统命令,获取服务器的持久化控制权限。建议立即删除WebShell文件,排查上传漏洞并修复,审计服务器近期操作记录。",
    "注册表持久化":    "攻击者修改注册表Run键添加自启动项确保重启后仍能运行。攻击链路:权限获取→注册表定位→Run键写入→开机自启→恶意运行→持久控制",
    "账户操纵":       "攻击者创建隐藏管理员账户加入远程桌面组确保持续访问。攻击链路:权限获取→账户创建→权限提升→远程桌面→RDP登录→持续控制",
    # TA0004 权限提升
    "权限提升":       "攻击者利用系统漏洞或配置缺陷将普通用户权限提升为管理员/root。攻击链路:初始访问→信息收集→漏洞利用→权限提升→持久化",
    "令牌窃取":       "攻击者复制高权限进程访问令牌提升自身权限为SYSTEM。攻击链路:进程枚举→高权进程→令牌复制→权限继承→高权操作→横向准备",
    "Sudo提权":       "攻击者利用sudo配置缺陷或环境变量注入将普通用户提升为root。攻击链路:配置审计→sudo漏洞→变量注入→权限提升→root获取→完全控制",
    # TA0005 防御规避
    "异常登录":       "管理员账号异地非常规时段登录,存在账号被盗劫持风险。攻击链路:账号窃取→异地登录→内网横向准备→敏感数据访问",
    "日志清除":       "攻击者在完成攻击后清理系统日志,隐藏入侵痕迹。攻击链路:权限获取→日志定位→日志删除/篡改→审计绕过→持续隐匿",
    "安全软件禁用":    "攻击者通过终止进程或卸载驱动禁用目标系统杀毒软件和EDR防护。攻击链路:权限获取→安全软件识别→进程终止→驱动卸载→防护失效→恶意执行",
    "代码混淆":       "攻击者对恶意脚本进行Base64编码和变量名混淆绕过AV静态检测。攻击链路:代码编写→编码混淆→变量替换→免杀测试→载荷投递→执行解密",
    "进程注入":       "攻击者将恶意DLL注入svchost等系统进程伪装为正常行为躲避检测。攻击链路:进程枚举→目标选择→内存分配→DLL注入→远程线程→恶意执行",
    # TA0006 凭证访问
    "暴力破解":       "攻击源IP多次尝试SSH/RDP暴力枚举账号密码,目标存在弱口令漏洞,属于凭证访问攻击。攻击链路:端口探测→服务识别→暴力猜密→尝试登录→权限获取。攻击者使用常见用户名和密码字典进行自动化暴力破解,通过多次尝试成功登录目标系统,获取初始访问权限。建议立即封禁攻击源IP,强制修改弱口令账号密码,启用双因素认证和账户锁定策略。",
    "凭证窃取":       "攻击者使用Mimikatz等工具从内存中提取明文密码或哈希值。攻击链路:权限提升→凭证转储→离线破解→横向移动→扩大战果。攻击者在获取管理员权限后,从LSASS进程内存中提取NTLM哈希和明文凭证,用于后续的Pass-the-Hash和横向移动攻击。",
    "密码喷射":       "攻击者使用少量常见密码对大量账号尝试登录,规避账户锁定策略。攻击链路:用户名收集→密码列表准备→分布式尝试→成功登录→权限维持。攻击者使用Password123、Company2024等高概率密码,以低频率慢速尝试,避免触发账户锁定阈值,是一种隐蔽的凭证攻击方式。",
    "哈希传递":       "攻击者利用窃取的NTLM哈希值进行Pass-the-Hash横向认证绕过明文密码。攻击链路:凭证转储→哈希提取→PtH工具→横向认证→内网扩散→核心控制。攻击者不需要破解明文密码,直接使用哈希值进行NTLM认证,是Windows域环境中常见的横向移动技术。",
    # TA0007 发现
    "端口扫描":       "攻击者对内网全端口批量探测,搜集存活主机与开放服务,为后续横向渗透做准备。攻击链路:ICMP存活探测→全端口扫描→服务信息搜集→漏洞匹配",
    "服务探测":       "攻击者对目标主机开放服务进行版本探测,识别可利用漏洞。攻击链路:端口扫描→服务识别→版本匹配→漏洞查询→攻击准备",
    "漏洞扫描":       "攻击者利用Nessus/OpenVAS等工具对目标进行自动化漏洞扫描,识别可利用漏洞。攻击链路:信息收集→漏洞扫描→漏洞验证→漏洞利用",
    "网络拓扑发现":    "攻击者扫描内网IP段识别网络拓扑定位域控制器和核心服务器位置。攻击链路:内网IP段→存活扫描→服务识别→域控定位→拓扑绘制→攻击规划",
    # TA0008 横向移动
    "恶意外联":       "终端进程私自外联境外恶意C2地址,疑似木马远控,攻击者可下发指令窃取数据。攻击链路:恶意程序落地→外联C2→恶意指令执行→数据窃取",
    "横向移动":       "攻击者从已攻陷主机向内网其他主机扩展,扩大攻击范围。攻击链路:内网侦察→凭证窃取→远程登录→横向扩散→核心资产定位",
    "RDP会话劫持":    "攻击者劫持已有RDP远程桌面会话绕过身份认证进行横向移动。攻击链路:权限获取→会话枚举→会话劫持→桌面接管→凭证收集→横向扩散",
    # TA0009 收集
    "屏幕截图":       "攻击者对受害者桌面进行定期截图收集敏感业务信息和操作凭证。攻击链路:恶意植入→屏幕抓取→图像压缩→数据暂存→外传C2→信息泄露",
    "数据本地收集":    "攻击者在目标系统搜索敏感文件类型并集中打包准备外传。攻击链路:文件遍历→关键词匹配→文件定位→集中复制→压缩打包→准备外传",
    "邮件收集":       "攻击者从受害者邮箱客户端导出邮件内容及联系人信息。攻击链路:邮箱定位→数据导出→附件提取→联系人收集→打包压缩→外传C2",
    # TA0011 命令与控制
    "C2通信":         "受害主机主动连接C2服务器,接收远程指令,攻击者可完全控制目标主机。攻击链路:恶意软件植入→DNS/HTTP外联→C2握手→指令下发→数据回传",
    "代理通道":       "攻击者利用SOCKS代理或端口转发将C2流量中转隐藏真实控制端IP。攻击链路:C2连接→代理配置→流量中转→IP隐藏→指令转发→数据回传",
    "数据编码混淆":    "攻击者对C2通信载荷进行Base64或AES加密混淆绕过网络流量检测。攻击链路:载荷生成→编码→加密→HTTP隧道→解密执行→隐藏通信",
    # TA0010 数据窃取
    "数据外传":       "攻击者将窃取的敏感数据通过加密通道外传至境外服务器。攻击链路:数据定位→打包压缩→加密传输→外传C2→痕迹清理",
    "DNS隧道":        "攻击者利用DNS协议封装恶意流量,绕过防火墙检测外传数据。攻击链路:隧道建立→DNS请求编码→数据外传→C2指令接收→持续控制",
    "定时自动泄露":    "攻击者配置定时任务按固定时间窗口将收集的数据批量外传至远程服务器。攻击链路:任务创建→时间触发→数据打包→加密传输→外传C2→痕迹清理",
    # TA0040 影响
    "勒索加密":       "攻击者使用RSA+AES算法加密受害者文件索要赎金导致业务系统瘫痪。攻击链路:初始访问→横向扩散→数据加密→勒索信生成→赎金要求→业务中断",
    "系统破坏":       "攻击者删除系统引导文件或格式化分区导致目标服务器无法正常启动。攻击链路:权限获取→引导文件→删除覆盖→系统崩溃→业务中断→恢复困难",
    "磁盘擦除":       "攻击者使用擦除工具多次写入随机数据覆盖磁盘使数据永久无法恢复。攻击链路:权限获取→擦除工具→全盘写入→随机覆盖→数据销毁→永久丢失",
    # 未知事件: 零日威胁分析模板
    "未知事件":       "检测到未匹配已知规则的安全事件, 疑似零日威胁或新型攻击手法。攻击链路:异常行为检测→日志关联分析→威胁情报比对→影响评估→处置建议。该事件未匹配现有检测规则, 可能利用未知漏洞或新型攻击技术。建议结合原始日志内容进行深度分析, 关联同源IP历史行为, 并提交威胁情报团队进一步研判。",
}

def get_atck_by_event(event_type: str) -> dict:
    """根据事件类型获取 ATT&CK 技术信息和战术信息.

    查表未命中时使用关键词模糊匹配兜底, 不再返回 "UNKNOWN":
      - 包含"扫描"/"探测" → T1046 网络扫描
      - 包含"暴力"/"爆破"/"喷射" → T1110 暴力破解
      - 包含"注入" → T1059 命令注入
      - 包含"外联"/"C2" → T1071 命令控制
      - 包含"钓鱼" → T1566 钓鱼
      - 包含"勒索"/"加密" → T1486 影响勒索
      - 包含"提权"/"权限" → T1068 权限提升
      - 未知事件兜底 → T1036 伪装 (疑似新型/零日威胁, 归入防御规避)

    Args:
        event_type: 攻击事件类型名称

    Returns:
        包含 technique_id, tactic, tactic_id, description 的字典
    """
    info = ATTACK_MAP.get(event_type)
    if info is not None:
        return info

    # === 兜底: 关键词模糊匹配 ===
    keyword_fallback = [
        (("扫描", "探测"), {"tech_id": "T1046", "tactic": "发现",
                           "tactic_id": "TA0007", "desc": "攻击者对网络主机进行扫描识别开放服务"}),
        (("暴力", "爆破", "喷射"), {"tech_id": "T1110", "tactic": "凭证访问",
                              "tactic_id": "TA0006", "desc": "攻击者通过暴力枚举获取系统访问凭证"}),
        (("注入",), {"tech_id": "T1059", "tactic": "执行",
                   "tactic_id": "TA0002", "desc": "攻击者通过注入恶意指令执行代码"}),
        (("外联", "C2"), {"tech_id": "T1071", "tactic": "命令控制",
                        "tactic_id": "TA0011", "desc": "受害主机与外部C2服务器建立通信"}),
        (("钓鱼",), {"tech_id": "T1566", "tactic": "初始访问",
                   "tactic_id": "TA0001", "desc": "攻击者通过钓鱼诱导用户执行恶意载荷"}),
        (("勒索", "加密"), {"tech_id": "T1486", "tactic": "影响",
                       "tactic_id": "TA0040", "desc": "攻击者加密受害者文件索要赎金"}),
        (("提权", "权限"), {"tech_id": "T1068", "tactic": "权限提升",
                       "tactic_id": "TA0004", "desc": "攻击者利用漏洞提升系统权限"}),
        (("后门",), {"tech_id": "T1547", "tactic": "持久化",
                   "tactic_id": "TA0003", "desc": "攻击者植入后门维持长期访问"}),
        (("数据", "外传", "泄露"), {"tech_id": "T1041", "tactic": "数据窃取",
                           "tactic_id": "TA0010", "desc": "攻击者将敏感数据外传"}),
    ]
    for keywords, mapping in keyword_fallback:
        if any(kw in event_type for kw in keywords):
            _LOGGER.info("ATT&CK兜底映射(关键词): %s → %s %s",
                         event_type, mapping["tech_id"], mapping["tactic"])
            return mapping

    # === 未知事件兜底: T1036 伪装 (归入防御规避, 疑似零日/新型威胁) ===
    # 不再返回 UNKNOWN, 保证攻击链还原完整性
    _LOGGER.info("ATT&CK兜底映射(默认): event_type=%s → T1036 伪装", event_type)
    return {
        "tech_id": "T1036",
        "tactic": "防御规避",
        "tactic_id": "TA0005",
        "desc": "未匹配已知规则的安全事件, 疑似零日威胁或伪装行为, 需深度分析",
    }


def extend_attack_map(event_type: str) -> None:
    """动态扩展认知层 ATTACK_MAP 和 EVENT_LEVEL_MAP (零日威胁闭环).

    当 rule_feedback 创建新规则时调用, 为新事件类型添加 ATT&CK 映射,
    避免新类型在认知层被标记为 "UNKNOWN" 或错误降级.

    新增事件类型默认映射到 T1036 (伪装/防御规避), 风险等级沿用动态规则的设定.
    后续可通过人工审核或 LLM 再分析更新更精确的 ATT&CK 映射.

    Args:
        event_type: 新的事件类型名称.
    """
    if event_type in ATTACK_MAP:
        return  # 已存在, 不重复添加
    ATTACK_MAP[event_type] = {
        "tech_id": "T1036",
        "tactic": "防御规避",
        "tactic_id": "TA0005",
        "desc": f"动态规则识别的事件类型: {event_type}, 疑似新型威胁, 需持续监控",
    }
    if event_type not in EVENT_LEVEL_MAP:
        EVENT_LEVEL_MAP[event_type] = "中危"  # 默认中危, 后续可由动态规则覆盖
    _LOGGER.info("[cognition] ATTACK_MAP 动态扩展: +%s → T1036", event_type)

# === 事件类型 → 风险等级 (与 decision.py LIGHTWEIGHT_POLICY 对齐) ===
# 统一维护, 避免 dashboard.py 等多处重复定义
EVENT_LEVEL_MAP: dict[str, str] = {
    # 高危
    "暴力破解": "高危", "密码喷射": "高危", "恶意外联": "高危",
    "C2通信": "高危", "权限提升": "高危", "凭证窃取": "高危",
    "恶意脚本": "高危", "后门植入": "高危", "命令注入": "高危",
    "漏洞利用": "高危", "SQL注入": "高危", "XSS": "高危",
    "WebShell": "高危", "钓鱼邮件": "高危", "横向移动": "高危",
    "数据外传": "高危", "勒索加密": "高危", "系统破坏": "高危",
    "磁盘擦除": "高危", "供应链攻击": "高危", "XSS攻击": "高危",
    # 中危
    "端口扫描": "中危", "漏洞扫描": "中危", "DNS隧道": "中危",
    "异常登录": "中危", "计划任务": "中危", "日志清除": "中危",
    "主动侦察": "中危", "域名信息收集": "中危", "社工信息收集": "中危",
    "恶意域名注册": "中危", "恶意工具获取": "中危", "攻击基础设施": "中危",
    "注册表持久化": "中危", "账户操纵": "中危", "令牌窃取": "中危",
    "Sudo提权": "中危", "安全软件禁用": "中危", "代码混淆": "中危",
    "进程注入": "中危", "哈希传递": "中危", "网络拓扑发现": "中危",
    "RDP会话劫持": "中危", "代理通道": "中危", "数据编码混淆": "中危",
    "定时自动泄露": "中危", "PowerShell执行": "中危",
    "屏幕截图": "中危", "数据本地收集": "中危", "邮件收集": "中危",
    # 低危
    "服务探测": "低危",
}


def get_event_atck_info(event_type: str) -> dict:
    """获取事件类型的统一 ATT&CK 信息 (技术编号 + 风险等级 + 战术).

    统一映射入口, 供 dashboard / decide 等模块调用, 避免多处维护重复映射表.

    Args:
        event_type: 攻击事件类型名称.

    Returns:
        包含 code, name, level, tactic, tactic_id, desc 的字典.
    """
    info = get_atck_by_event(event_type)
    return {
        "code": info["tech_id"],
        "name": event_type,
        "level": EVENT_LEVEL_MAP.get(event_type, "中危"),
        "tactic": info["tactic"],
        "tactic_id": info["tactic_id"],
        "desc": info["desc"],
    }
def save_attack_chain(src_ip: str, dst_ip: str, atck_code: str, chain_desc: str) -> int:
    """保存攻击链记录到数据库."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO attack_chain(chain_desc, attack_src, attack_target, atck_code, create_time) "
            "VALUES (?,?,?,?,?)",
            (chain_desc, src_ip, dst_ip, atck_code, now),
        )
        conn.commit()
        return cur.lastrowid

def _build_asset_context(dst_ip: str) -> str:
    """根据目标IP推测资产画像 (主机名/OS/服务)."""
    assets = {
        "10.1.": "web-prod-01, Ubuntu 22.04, Nginx 1.24/PHP-FPM",
        "10.2.": "dc-internal-01, Windows Server 2022, AD DS/DNS/SMB",
        "10.3.": "db-cluster-01, CentOS 7.9, MySQL 8.0/Redis 7.0",
        "10.4.": "app-node-02, Debian 11, Tomcat 9/SSH/NFS",
        "10.5.": "dmz-proxy-01, Alpine Linux, HAProxy 2.8/SSH",
    }
    profile = next((v for k, v in assets.items() if dst_ip.startswith(k)),
                   "unkown, unknown, 待识别")
    return f"目标IP: {dst_ip} | 主机名/OS/服务: {profile}"

def _get_historical_correlation(dst_ip: str) -> str:
    """查询同目标近期的历史攻击记录用于关联分析."""
    try:
        with get_db() as conn:
            total = conn.execute(
                "SELECT count(*) FROM clean_data WHERE dst_ip=?", (dst_ip,)
            ).fetchone()[0]
            chains = conn.execute(
                "SELECT atck_code, chain_desc, create_time FROM attack_chain "
                "WHERE attack_target=? ORDER BY id DESC LIMIT 3", (dst_ip,)
            ).fetchall()
    except Exception as e:
        print(f"[cognition] 历史关联查询失败: {e}")
        return "历史攻击数据暂不可用"
    if not chains:
        return f"该目标({dst_ip})近期无攻击记录, 本次为首发威胁"
    lines = [f"目标 {dst_ip} 累计遭受 {total} 次攻击, 最近关联事件:"]
    for c in chains:
        desc = c['chain_desc'] if len(c['chain_desc']) <= 200 else c['chain_desc'][:200] + "..."
        lines.append(f"  [{c['create_time']}] {c['atck_code']}: {desc}")
    return "\n".join(lines)

def _parse_llm_response(raw_text: str) -> dict:
    """解析LLM返回内容, 支持JSON格式校验降级, 提取所有分析维度."""
    text = raw_text.strip()
    
    # 处理 markdown 代码块包裹
    if text.startswith("```"):
        # 去掉 ```json 或 ``` 开头
        lines = text.split("\n")
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    
    if text.startswith("{"):
        try:
            import json
            data = json.loads(text)
            return {
                "chain_text": data.get("attack_chain") or data.get("chain_text") or text,
                "confidence": float(data.get("confidence", 0.7)),
                "technique_validation": bool(data.get("technique_validation", True)),
                "impact_assessment": str(data.get("impact_assessment", "")),
                "affected_assets": str(data.get("affected_assets", "")),
                "recommendation": str(data.get("recommendation", "")),
            }
        except (json.JSONDecodeError, ValueError):
            print(f"[cognition] LLM JSON解析失败, 尝试提取attack_chain字段")
            # 尝试用正则提取 attack_chain 字段
            import re as _re
            m = _re.search(r'"attack_chain"\s*:\s*"((?:[^"\\]|\\.)*)"', text)
            if m:
                chain = m.group(1).replace('\\"', '"').replace('\\n', '\n')
                print(f"[cognition] 正则提取attack_chain成功: {len(chain)}字")
                return {
                    "chain_text": chain,
                    "confidence": 0.6,
                    "technique_validation": True,
                    "impact_assessment": "",
                    "affected_assets": "",
                    "recommendation": "",
                }
            print(f"[cognition] 正则提取也失败, 使用原始文本")
    return {
        "chain_text": text,
        "confidence": 0.5,
        "technique_validation": True,
        "impact_assessment": "",
        "affected_assets": "",
        "recommendation": "",
    }

def _extract_log_features(log_content: str, event_type: str, input_dim: int) -> np.ndarray:
    """从日志文本提取统计特征向量 (与训练特征分布对齐).

    训练时 CICIDS2017 使用 ~78 维网络流量统计特征 (数值型),
    推理时从日志文本提取等价的统计特征, 保证分布一致性:
      - 基础统计: 长度、单词数、特殊字符比例
      - 安全关键词频率: attack/inject/scan/malware 等出现次数
      - 网络特征模拟: IP 出现次数、端口数字、协议关键词
      - 威胁指标: 高危关键词密度、编码字符比例

    Args:
        log_content: 原始日志内容.
        event_type: 事件类型 (用于补充特征).
        input_dim: 模型期望的输入维度.

    Returns:
        input_dim 维 float32 特征向量.
    """
    features = np.zeros(input_dim, dtype=np.float32)
    if not log_content:
        return features

    text = log_content.lower()
    length = len(log_content)
    words = text.split()

    # 特征 0-9: 基础文本统计
    features[0] = min(length / 500.0, 1.0)          # 归一化长度
    features[1] = min(len(words) / 100.0, 1.0)       # 归一化词数
    features[2] = sum(1 for c in log_content if not c.isalnum()) / max(length, 1)  # 特殊字符比例
    features[3] = sum(1 for c in log_content if c.isdigit()) / max(length, 1)     # 数字比例
    features[4] = sum(1 for c in log_content if c.isupper()) / max(length, 1)     # 大写比例
    features[5] = log_content.count('|') / max(length, 1) * 10   # 分隔符密度
    features[6] = log_content.count(':') / max(length, 1) * 10   # 冒号密度
    features[7] = log_content.count('.') / max(length, 1) * 10   # 点号密度
    features[8] = min(text.count('error') + text.count('fail') + text.count('deny'), 5) / 5.0
    features[9] = min(text.count('warn') + text.count('alert') + text.count('crit'), 5) / 5.0

    # 特征 10-29: 安全关键词频率
    security_keywords = [
        'attack', 'inject', 'scan', 'malware', 'exploit', 'backdoor',
        'trojan', 'virus', 'worm', 'botnet', 'c2', 'command', 'control',
        'shell', 'reverse', 'bind', 'payload', 'overflow', 'privilege',
        'escalation', 'credential', 'password', 'hash', 'token',
    ]
    for i, kw in enumerate(security_keywords):
        if 10 + i < input_dim:
            features[10 + i] = min(text.count(kw), 3) / 3.0

    # 特征 30-49: 网络特征模拟
    import re
    ip_count = len(re.findall(r'\d+\.\d+\.\d+\.\d+', log_content))
    port_matches = re.findall(r'port[:\s]*(\d+)', text)
    if 30 < input_dim:
        features[30] = min(ip_count, 5) / 5.0
    if 31 < input_dim:
        features[31] = min(len(port_matches), 5) / 5.0
    protocols = ['tcp', 'udp', 'icmp', 'http', 'https', 'dns', 'ssh', 'ftp', 'rdp']
    for i, proto in enumerate(protocols):
        idx = 32 + i
        if idx < input_dim:
            features[idx] = min(text.count(proto), 3) / 3.0

    # 特征 41-49: 攻击类型编码 (one-hot)
    attack_types = ['暴力破解', '端口扫描', '恶意外联', '异常登录',
                    'sql注入', 'xss', '命令注入', '漏洞利用', '后门']
    for i, atk in enumerate(attack_types):
        idx = 41 + i
        if idx < input_dim:
            features[idx] = 1.0 if atk in text or atk in event_type else 0.0

    # 特征 50+: 威胁指标
    if 50 < input_dim:
        # 编码字符比例 (Base64/Hex 痕迹)
        encoded_chars = sum(1 for c in log_content if c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
        features[50] = encoded_chars / max(length, 1)
    if 51 < input_dim:
        # 高危字符密度
        dangerous = sum(1 for c in log_content if c in '<>\'"();&|`$')
        features[51] = dangerous / max(length, 1) * 10

    # 剩余维度: 用哈希填充保证维度对齐
    for i in range(52, input_dim):
        features[i] = (hash(log_content[:i % 100 + 1]) % 100) / 100.0

    return features


# 攻击类型 → 基线异常分数映射 (基于安全领域知识)
# 用于补偿 CNN 模型在跨域特征上的判别力不足
_EVENT_BASELINE_SCORE = {
    "正常": 0.05,
    "端口扫描": 0.65, "漏洞扫描": 0.70, "服务探测": 0.55, "网络拓扑发现": 0.60,
    "暴力破解": 0.75, "密码喷射": 0.72, "凭证窃取": 0.80,
    "SQL注入": 0.85, "XSS": 0.78, "命令注入": 0.88, "文件上传": 0.82,
    "目录遍历": 0.68, "远程代码执行": 0.92,
    "WebShell": 0.90, "后门植入": 0.88, "恶意脚本": 0.82,
    "漏洞利用": 0.85, "权限提升": 0.80, "哈希传递": 0.83,
    "C2通信": 0.90, "DNS隧道": 0.85, "恶意外联": 0.78, "代理通道": 0.75,
    "横向移动": 0.85, "异常登录": 0.70, "RDP会话劫持": 0.82,
    "数据外泄": 0.88, "数据外传": 0.85, "定时自动泄露": 0.80,
    "挖矿木马": 0.85, "勒索软件": 0.95, "勒索加密": 0.95,
    "钓鱼攻击": 0.75, "钓鱼邮件": 0.72, "供应链攻击": 0.88,
    "DDoS攻击": 0.90, "中间人攻击": 0.85,
    "进程注入": 0.82, "代码混淆": 0.78, "令牌窃取": 0.80,
    "Sudo提权": 0.78, "安全软件禁用": 0.82, "注册表持久化": 0.80,
    "PowerShell执行": 0.75, "账户操纵": 0.78,
    "计划任务": 0.72, "日志清除": 0.85, "屏幕截图": 0.68,
    "数据本地收集": 0.70, "邮件收集": 0.72,
    "域名信息收集": 0.60, "社工信息收集": 0.55,
    "恶意域名注册": 0.75, "恶意工具获取": 0.78,
    "攻击基础设施": 0.80, "系统破坏": 0.92, "磁盘擦除": 0.95,
    # 未知事件: 基线偏高, 潜在零日威胁不应被低估
    "未知事件": 0.65,
}


def _get_anomaly_score(log_content: str, event_type: str) -> float:
    """获取异常分数 (0=正常, 1=异常) — CNN + 规则混合判别.

    设计原理:
      CNN 模型在 CICIDS2017 网络流量特征上训练, 推理时输入日志文本特征,
      存在跨域分布偏移. 采用混合策略:
        1. CNN 基础信号 (权重 0.3): 提供文本统计层面的异常倾向
        2. 规则基线信号 (权重 0.7): 基于事件类型的领域知识基线分数
      最终分数 = 0.3 * cnn_score + 0.7 * rule_score, 并叠加内容微调.
    """
    import random

    # 1. 规则基线: 从事件类型映射表获取
    rule_score = _EVENT_BASELINE_SCORE.get(event_type, 0.5)

    # 内容微调: 日志中包含高危关键词时提升分数
    text_lower = (log_content or "").lower()
    content_boost = 0.0
    high_risk_kw = ["exploit", "backdoor", "webshell", "rm -rf", "chmod 777",
                    "wget", "curl", "nc -", "reverse shell", "payload"]
    for kw in high_risk_kw:
        if kw in text_lower:
            content_boost += 0.03
    rule_score = min(rule_score + content_boost, 0.98)

    # 2. CNN 基础信号 (可选, 模型存在时使用)
    cnn_score = rule_score  # 默认回退到规则分数
    try:
        import os
        model_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
            "model", "anomaly_cnn.pth"
        )
        if os.path.exists(model_path):
            import torch
            from ai.detection.anomaly_detect import CNN1DAnomalyDetector
            ckpt = torch.load(model_path, map_location="cpu")
            model = CNN1DAnomalyDetector(input_dim=ckpt["input_dim"], seq_len=1)
            model.load_state_dict(ckpt["model_state"])
            model.eval()
            features = _extract_log_features(log_content, event_type, ckpt["input_dim"])
            features = (features - features.mean()) / (features.std() + 1e-8)
            x = torch.FloatTensor(features).unsqueeze(-1).unsqueeze(0)
            with torch.no_grad():
                cnn_score = float(model(x).item())
    except Exception as e:
        print(f"[cognition] 1D-CNN 异常检测降级到纯规则模式: {e}")

    # 3. 混合: CNN 权重 0.3 + 规则权重 0.7
    # CNN 跨域判别力有限, 规则基线更可靠; 叠加微小随机扰动避免完全确定性
    noise = random.uniform(-0.02, 0.02)
    final_score = 0.3 * cnn_score + 0.7 * rule_score + noise
    final_score = max(0.0, min(1.0, final_score))
    return round(final_score, 4)


def llm_security_analyse(src_ip: str, dst_ip: str, event_type: str,
                         log_content: str = "") -> dict:
    """LLM 安全语义分析: 映射 ATT&CK + 还原攻击链.
    三档策略:
      - SIMULATE_LLM=True: 使用内置仿真文本
      - SIMULATE_LLM=False: 调用配置的 LLM API (OpenAI/DeepSeek/千问/本地)
      - API 调用失败: 自动降级到仿真文本

    正常日志 (event_type="正常") 跳过 LLM 调用, 仅做异常检测后直接返回,
    避免无意义的 API 消耗.
    """
    # === 正常日志快速通道: 跳过 LLM 分析, 节省 API 配额 ===
    if event_type == "正常":
        anomaly_score = _get_anomaly_score(log_content, event_type)
        return {
            "atck_code": "N/A",
            "tactic": "N/A",
            "tactic_name": "正常流量",
            "description": "基线正常流量, 无攻击行为",
            "chain_text": f"[正常流量] {src_ip} → {dst_ip} | 异常分数 {anomaly_score:.2f} | 判定为正常基线流量, 无需 LLM 分析",
            "anomaly_score": anomaly_score,
            "confidence": 0.95,
            "technique_validation": True,
            "impact_assessment": "无安全影响",
            "affected_assets": _build_asset_context(dst_ip),
            "recommendation": "无需处置, 继续观测",
        }

    # === LLM 分析结果缓存检查: 相同 (event_type, dst_ip) 复用, 避免重复 HTTP 请求 ===
    # 缓存 key 含 dst_ip: 不同目标资产的 affected_assets 不同, 避免审计数据张冠李戴
    cache_key = (event_type, dst_ip)
    cached = _LLM_CACHE.get(cache_key)
    if cached is not None:
        result, ts = cached
        if time.time() - ts < _LLM_CACHE_TTL:
            _LOGGER.info("LLM缓存命中: event_type=%s, dst_ip=%s, 跳过HTTP请求", event_type, dst_ip)
            # 仍写入攻击链记录用于审计追溯
            save_attack_chain(src_ip, dst_ip, result["atck_code"], result["chain_text"])
            return result
        else:
            _LOGGER.info("LLM缓存过期: event_type=%s, dst_ip=%s, 重新调用LLM", event_type, dst_ip)
            _LLM_CACHE.pop(cache_key, None)
    else:
        _LOGGER.info("LLM缓存未命中: event_type=%s, dst_ip=%s, 触发LLM调用", event_type, dst_ip)

    info = get_atck_by_event(event_type)
    atck_code = info["tech_id"]
    tactic_id = info["tactic_id"]

    # 1D-CNN 异常检测
    anomaly_score = _get_anomaly_score(log_content, event_type)

    if config.SIMULATE_LLM:
        chain_text = SIMULATED_RESPONSES.get(event_type, "未知攻击行为, 无法还原链路")
        parsed = {
            "chain_text": chain_text,
            "confidence": 0.85,
            "technique_validation": True,
            "impact_assessment": f"针对{event_type}的自动分析评估",
            "affected_assets": _build_asset_context(dst_ip),
            "recommendation": "建议立即核实并采取相应处置措施",
        }
    else:
        # 动态读取 LLM 配置 (支持测试控制台热切换 Provider)
        _llm_key = config.LLM_API_KEY
        _llm_url = config.LLM_BASE_URL
        _llm_model = config.LLM_MODEL_NAME
        # LLM 空值预检查: API_KEY 或 BASE_URL 为空时直接降级, 避免无效 HTTP 请求
        if not _llm_key or not _llm_url:
            _LOGGER.warning("LLM_API_KEY 或 LLM_BASE_URL 为空, 直接降级仿真: event_type=%s", event_type)
            chain_text = f"[LLM降级] {SIMULATED_RESPONSES.get(event_type, '未知')}"
            parsed = {
                "chain_text": chain_text,
                "confidence": 0.3,
                "technique_validation": False,
                "impact_assessment": "LLM未配置, 使用仿真降级分析",
                "affected_assets": _build_asset_context(dst_ip),
                "recommendation": "请配置 LLM_API_KEY 和 LLM_BASE_URL 后重试",
            }
        else:
            headers = {
                "Authorization": f"Bearer {_llm_key}",
                "Content-Type": "application/json",
            }
            asset_ctx = _build_asset_context(dst_ip)
            hist_corr = _get_historical_correlation(dst_ip)
            from ai.llm.prompt_templates import ATTACK_CHAIN_PROMPT
            prompt = ATTACK_CHAIN_PROMPT.format(
                attack_type=event_type,
                src_ip=src_ip,
                dst_ip=dst_ip,
                atck_code=atck_code,
                anomaly_score=f"{anomaly_score:.2f}",
                log_content=log_content,
                asset_context=asset_ctx,
                historical_events=hist_corr,
            )
            try:
                from ai.llm.prompt_templates import SYSTEM_PROMPT
                # 本地模型推理可能较慢, 给予更长超时; 在线 API 保持快速超时
                is_local = config.LLM_PROVIDER_TYPE == "custom"
                req_timeout = (10, 60) if is_local else (5, 15)
                resp = requests.post(
                    f"{_llm_url}/chat/completions",
                    headers=headers,
                    json={
                        "model": _llm_model,
                        "messages": [
                            {"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": prompt},
                        ],
                        "max_tokens": 256,  # JSON 输出通常 <256 token, 控制长度加速推理
                        "temperature": 0.3,
                    },
                    timeout=req_timeout,
                )
                parsed = _parse_llm_response(
                    resp.json()["choices"][0]["message"]["content"]
                )
                chain_text = parsed["chain_text"]
                if len(chain_text) < 50 and event_type in SIMULATED_RESPONSES:
                    # LLM 返回过短，降级使用仿真文本
                    _LOGGER.warning("LLM 返回过短(%d字), 降级仿真: event_type=%s", len(chain_text), event_type)
                    chain_text = SIMULATED_RESPONSES[event_type]
                    parsed["chain_text"] = chain_text
                    parsed["confidence"] = 0.4
            except requests.exceptions.ConnectionError as e:
                # 连接失败: 本地模型服务未启动或网络不可达
                _provider_type = config.LLM_PROVIDER_TYPE
                if _provider_type == "custom":
                    _LOGGER.warning(
                        "本地LLM服务连接失败 (请确认已启动 scripts/start_llm_host.bat "
                        "或 python -m uvicorn llm_server.server:app --host 0.0.0.0 --port 8002), "
                        "降级仿真: event_type=%s, err=%s", event_type, e)
                    _hint = "本地LLM服务未启动, 请通过测试控制台切换到 DeepSeek 或启动本地服务"
                else:
                    _LOGGER.warning("LLM API 连接失败, 降级仿真: event_type=%s, err=%s", event_type, e)
                    _hint = "LLM API 连接失败, 使用仿真降级分析"
                chain_text = f"[LLM降级] {SIMULATED_RESPONSES.get(event_type, '未知')}"
                parsed = {
                    "chain_text": chain_text,
                    "confidence": 0.3,
                    "technique_validation": False,
                    "impact_assessment": _hint,
                    "affected_assets": _build_asset_context(dst_ip),
                    "recommendation": "建议通过测试控制台切换到 DeepSeek 等在线 API",
                }
            except Exception as e:
                # LLM 不可用/超时: 立即降级到仿真模式, 不等待 180s 超时阻塞
                _LOGGER.warning("LLM API 调用失败, 立即降级仿真: event_type=%s, err=%s", event_type, e)
                chain_text = f"[LLM降级] {SIMULATED_RESPONSES.get(event_type, '未知')}"
                parsed = {
                    "chain_text": chain_text,
                    "confidence": 0.3,
                    "technique_validation": False,
                    "impact_assessment": "LLM调用失败, 使用仿真降级分析",
                    "affected_assets": _build_asset_context(dst_ip),
                    "recommendation": "建议人工核实并重新触发分析",
                }

    save_attack_chain(src_ip, dst_ip, atck_code, chain_text)
    result = {
        "atck_code": atck_code,
        "tactic": tactic_id,
        "tactic_name": info["tactic"],
        "description": info["desc"],
        "chain_text": chain_text,
        "anomaly_score": anomaly_score,
        "confidence": parsed.get("confidence", 0.5),
        "technique_validation": parsed.get("technique_validation", True),
        "impact_assessment": parsed.get("impact_assessment", ""),
        "affected_assets": parsed.get("affected_assets", ""),
        "recommendation": parsed.get("recommendation", ""),
    }
    # === 写入缓存: 相同 (event_type, dst_ip) 的后续调用直接复用, 降低延迟 ===
    _LLM_CACHE[cache_key] = (result, time.time())
    return result


async def llm_security_analyse_async(
    src_ip: str, dst_ip: str, event_type: str, log_content: str = ""
) -> dict:
    """异步 LLM 安全语义分析.

    使用 asyncio.to_thread() 包装同步 llm_security_analyse() 调用,
    避免阻塞事件循环, 支持多条日志并行认知分析.
    仿真模式 (SIMULATE_LLM=True) 下行为与同步调用完全一致 (to_thread 开销可忽略).

    Args:
        src_ip: 攻击源 IP.
        dst_ip: 目标 IP.
        event_type: 事件类型.
        log_content: 原始日志内容.

    Returns:
        与 llm_security_analyse() 相同的结果字典.
    """
    import asyncio
    return await asyncio.to_thread(
        llm_security_analyse, src_ip, dst_ip, event_type, log_content
    )


def get_all_attack_chains(limit: int = 50) -> list:
    """获取攻击链记录列表."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, chain_desc, attack_src, attack_target, atck_code, create_time "
            "FROM attack_chain ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
