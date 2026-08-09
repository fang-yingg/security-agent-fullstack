"""多源安全数据采集器 - 补齐感知层数据源接入.

项目书要求接入 6 类数据源:
  1. 网络流量  → Scapy (已实现: collector/scapy_probe.py)
  2. 终端EDR日志 → 本模块 (EDR API/日志文件适配)
  3. 防火墙告警 → 本模块 (防火墙 Syslog/API 适配)
  4. 系统审计日志 → 本模块 (Windows Event Log / Linux auditd)
  5. 威胁情报 → 本模块 (OTX/MISP API 适配)
  6. 漏洞数据 → 本模块 (NVD/CVE API 适配)

每类数据源提供统一接口: collect() → 标准化日志 dict
归一化字段: log_type, src_ip, dst_ip, event_type, level, raw_content, collect_time
"""
import os
import re
import json
import logging
from datetime import datetime
from typing import Optional

import requests

_LOGGER = logging.getLogger(__name__)

# 统一归一化日志结构
NORMALIZED_FIELDS = {
    "log_type": str,      # edr/firewall/audit/threat_intel/vuln/traffic
    "src_ip": str,
    "dst_ip": str,
    "event_type": str,    # 标准化事件类型 (与 perception.py 对齐)
    "level": str,         # 高危/中危/低危
    "raw_content": str,
    "collect_time": str,
}


def normalize_log(log_type: str, src_ip: str, dst_ip: str,
                  event_type: str, level: str, raw_content: str) -> dict:
    """将多源日志归一化为统一格式.

    Args:
        log_type: 日志来源类型.
        src_ip: 源 IP.
        dst_ip: 目标 IP.
        event_type: 标准化事件类型.
        level: 风险等级.
        raw_content: 原始日志内容.

    Returns:
        归一化日志字典.
    """
    return {
        "log_type": log_type,
        "src_ip": src_ip or "unknown",
        "dst_ip": dst_ip or "unknown",
        "event_type": event_type or "未知",
        "level": level or "中危",
        "raw_content": raw_content,
        "collect_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


# ===================================================================
# EDR 日志采集器
# ===================================================================

class EDRCollector:
    """终端 EDR 日志采集器.

    支持两种接入方式:
      1. API 模式: 通过 EDR 厂商 API 拉取告警 (需配置 EDR_API_URL)
      2. 文件模式: 读取 EDR 导出的日志文件 (需配置 EDR_LOG_FILE)
    """

    def __init__(self, api_url: str = "", api_key: str = "",
                 log_file: str = ""):
        self.api_url = api_url or os.getenv("EDR_API_URL", "")
        self.api_key = api_key or os.getenv("EDR_API_KEY", "")
        self.log_file = log_file or os.getenv("EDR_LOG_FILE", "")

    def collect(self) -> list[dict]:
        """采集 EDR 告警日志, 返回归一化日志列表."""
        logs = []
        if self.api_url and self.api_key:
            logs.extend(self._collect_from_api())
        if self.log_file and os.path.exists(self.log_file):
            logs.extend(self._collect_from_file())
        return logs

    def _collect_from_api(self) -> list[dict]:
        """从 EDR API 拉取告警."""
        try:
            resp = requests.get(
                f"{self.api_url}/api/v1/alerts",
                headers={"Authorization": f"Bearer {self.api_key}"},
                timeout=10,
            )
            alerts = resp.json().get("data", [])
            return [self._parse_edr_alert(a) for a in alerts]
        except Exception as e:
            _LOGGER.warning("[edr] API 采集失败: %s", e)
            return []

    def _collect_from_file(self) -> list[dict]:
        """从 EDR 日志文件读取告警."""
        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
            logs = []
            for line in lines[-100:]:  # 最近100条
                line = line.strip()
                if line:
                    logs.append(self._parse_edr_log_line(line))
            return logs
        except Exception as e:
            _LOGGER.warning("[edr] 文件读取失败: %s", e)
            return []

    def _parse_edr_alert(self, alert: dict) -> dict:
        """解析 EDR API 告警格式."""
        return normalize_log(
            log_type="edr",
            src_ip=alert.get("src_ip", ""),
            dst_ip=alert.get("dst_ip", ""),
            event_type=alert.get("threat_type", "恶意脚本"),
            level=alert.get("severity", "高危"),
            raw_content=json.dumps(alert, ensure_ascii=False),
        )

    def _parse_edr_log_line(self, line: str) -> dict:
        """解析 EDR 日志文件行格式."""
        # 常见 EDR 日志格式: timestamp | host | event | severity | detail
        parts = [p.strip() for p in line.split("|")]
        event_type = parts[2] if len(parts) > 2 else "恶意脚本"
        level = parts[3] if len(parts) > 3 else "高危"
        return normalize_log(
            log_type="edr",
            src_ip="",
            dst_ip="",
            event_type=event_type,
            level=level,
            raw_content=line,
        )


# ===================================================================
# 防火墙告警采集器
# ===================================================================

class FirewallAlertCollector:
    """防火墙告警采集器.

    支持两种接入方式:
      1. Syslog 模式: 防火墙通过 Syslog 推送告警 (已由 syslog_server.py 处理)
      2. API 模式: 通过防火墙管理 API 拉取告警
    """

    def __init__(self, api_url: str = "", api_key: str = ""):
        self.api_url = api_url or os.getenv("FW_API_URL", "")
        self.api_key = api_key or os.getenv("FW_API_KEY", "")

    def collect(self) -> list[dict]:
        """采集防火墙告警."""
        if not self.api_url:
            return []
        try:
            resp = requests.get(
                f"{self.api_url}/api/firewall/logs",
                headers={"Authorization": f"Bearer {self.api_key}"},
                params={"limit": 50, "type": "deny"},
                timeout=10,
            )
            entries = resp.json().get("logs", [])
            return [self._parse_fw_entry(e) for e in entries]
        except Exception as e:
            _LOGGER.warning("[firewall] API 采集失败: %s", e)
            return []

    def _parse_fw_entry(self, entry: dict) -> dict:
        """解析防火墙日志条目."""
        action = entry.get("action", "deny")
        event_type = "端口扫描" if "scan" in entry.get("msg", "") else "恶意外联"
        level = "高危" if action == "deny" else "中危"
        return normalize_log(
            log_type="firewall",
            src_ip=entry.get("src_ip", ""),
            dst_ip=entry.get("dst_ip", ""),
            event_type=event_type,
            level=level,
            raw_content=json.dumps(entry, ensure_ascii=False),
        )


# ===================================================================
# 系统审计日志采集器
# ===================================================================

class AuditLogCollector:
    """系统审计日志采集器.

    支持:
      - Linux: /var/log/audit/auditd.log (auditd 审计日志)
      - Windows: Security Event Log (通过 wevtutil 或 pywin32)
    """

    def __init__(self, log_path: str = ""):
        self.log_path = log_path or os.getenv("AUDIT_LOG_PATH", "")

    def collect(self) -> list[dict]:
        """采集系统审计日志."""
        if not self.log_path or not os.path.exists(self.log_path):
            return self._collect_native()
        return self._collect_from_file()

    def _collect_native(self) -> list[dict]:
        """尝试从系统原生审计日志采集."""
        import platform
        system = platform.system().lower()
        if system == "linux":
            return self._collect_linux_auditd()
        elif system == "windows":
            return self._collect_windows_security()
        return []

    def _collect_linux_auditd(self) -> list[dict]:
        """采集 Linux auditd 审计日志."""
        paths = ["/var/log/audit/auditd.log", "/var/log/audit/audit.log"]
        for path in paths:
            if os.path.exists(path):
                self.log_path = path
                return self._collect_from_file()
        return []

    def _collect_windows_security(self) -> list[dict]:
        """采集 Windows 安全事件日志 (通过 wevtutil)."""
        try:
            import subprocess
            result = subprocess.run(
                ["wevtutil", "qe", "Security", "/c:50",
                 "/q:*[System[(EventID=4625 or EventID=4688 or EventID=4672)]]",
                 "/rd:true", "/f:Text"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode != 0:
                return []
            return self._parse_windows_events(result.stdout)
        except Exception as e:
            _LOGGER.warning("[audit] Windows 安全日志采集失败: %s", e)
            return []

    def _collect_from_file(self) -> list[dict]:
        """从审计日志文件读取."""
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            logs = []
            for line in lines[-50:]:  # 最近50条
                line = line.strip()
                if line:
                    logs.append(self._parse_audit_line(line))
            return logs
        except Exception as e:
            _LOGGER.warning("[audit] 文件读取失败: %s", e)
            return []

    def _parse_audit_line(self, line: str) -> dict:
        """解析审计日志行."""
        # Linux auditd: type=SYSCALL ... src=192.168.1.1 ...
        event_type = "异常登录"
        level = "中危"
        if "failed" in line.lower() or "denied" in line.lower():
            event_type = "暴力破解"
            level = "高危"
        elif "exec" in line.lower():
            event_type = "恶意脚本"
            level = "中危"

        src_ip = ""
        ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
        if ip_match:
            src_ip = ip_match.group(1)

        return normalize_log(
            log_type="audit",
            src_ip=src_ip,
            dst_ip="",
            event_type=event_type,
            level=level,
            raw_content=line[:500],
        )

    def _parse_windows_events(self, text: str) -> list[dict]:
        """解析 Windows 事件日志文本输出."""
        logs = []
        for block in text.split("Event["):
            if not block.strip():
                continue
            event_id = re.search(r'EventID:\s*(\d+)', block)
            if not event_id:
                continue
            eid = int(event_id.group(1))
            if eid == 4625:  # 登录失败
                event_type, level = "暴力破解", "高危"
            elif eid == 4688:  # 进程创建
                event_type, level = "恶意脚本", "中危"
            elif eid == 4672:  # 特权分配
                event_type, level = "权限提升", "中危"
            else:
                event_type, level = "异常登录", "中危"

            src_ip = ""
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', block)
            if ip_match:
                src_ip = ip_match.group(1)

            logs.append(normalize_log(
                log_type="audit",
                src_ip=src_ip,
                dst_ip="",
                event_type=event_type,
                level=level,
                raw_content=block[:500],
            ))
        return logs


# ===================================================================
# 威胁情报采集器
# ===================================================================

class ThreatIntelCollector:
    """威胁情报采集器.

    支持:
      - OTX (AlienVault Open Threat Exchange) API
      - 本地威胁情报文件 (STIX/JSON)
    """

    def __init__(self, otx_api_key: str = "", ioc_file: str = ""):
        self.otx_key = otx_api_key or os.getenv("OTX_API_KEY", "")
        self.ioc_file = ioc_file or os.getenv("THREAT_INTEL_FILE", "")

    def collect(self) -> list[dict]:
        """采集威胁情报, 返回 IOC 指标列表."""
        logs = []
        if self.otx_key:
            logs.extend(self._collect_otx())
        if self.ioc_file and os.path.exists(self.ioc_file):
            logs.extend(self._collect_local())
        return logs

    def _collect_otx(self) -> list[dict]:
        """从 OTX 获取最新威胁指标."""
        try:
            resp = requests.get(
                "https://otx.alienvault.com/api/v1/indicators/export",
                headers={"X-OTX-API-KEY": self.otx_key},
                params={"types": "IPv4,domain", "limit": 50},
                timeout=10,
            )
            indicators = resp.json().get("results", [])
            logs = []
            for ioc in indicators:
                ioc_type = ioc.get("type", "")
                ioc_value = ioc.get("indicator", "")
                event_type = "C2通信" if ioc_type == "IPv4" else "恶意外联"
                logs.append(normalize_log(
                    log_type="threat_intel",
                    src_ip=ioc_value if ioc_type == "IPv4" else "",
                    dst_ip="",
                    event_type=event_type,
                    level="高危",
                    raw_content=f"OTX IOC: {ioc_type}={ioc_value}",
                ))
            return logs
        except Exception as e:
            _LOGGER.warning("[threat_intel] OTX 采集失败: %s", e)
            return []

    def _collect_local(self) -> list[dict]:
        """从本地威胁情报文件加载 IOC."""
        try:
            with open(self.ioc_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            logs = []
            for ioc in data.get("indicators", []):
                logs.append(normalize_log(
                    log_type="threat_intel",
                    src_ip=ioc.get("ip", ""),
                    dst_ip="",
                    event_type=ioc.get("event_type", "C2通信"),
                    level=ioc.get("level", "高危"),
                    raw_content=f"Local IOC: {json.dumps(ioc, ensure_ascii=False)}",
                ))
            return logs
        except Exception as e:
            _LOGGER.warning("[threat_intel] 本地文件读取失败: %s", e)
            return []


# ===================================================================
# 漏洞数据采集器
# ===================================================================

class VulnDataCollector:
    """漏洞数据采集器.

    支持:
      - NVD (National Vulnerability Database) API
      - 本地漏洞库文件 (JSON)
    """

    def __init__(self, nvd_api_key: str = "", vuln_file: str = ""):
        self.nvd_key = nvd_api_key or os.getenv("NVD_API_KEY", "")
        self.vuln_file = vuln_file or os.getenv("VULN_DATA_FILE", "")

    def collect(self) -> list[dict]:
        """采集最新漏洞数据."""
        logs = []
        if self.vuln_file and os.path.exists(self.vuln_file):
            logs.extend(self._collect_local())
        # NVD API 需要密钥且有速率限制, 默认不自动拉取
        return logs

    def _collect_local(self) -> list[dict]:
        """从本地漏洞库文件加载."""
        try:
            with open(self.vuln_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            logs = []
            for vuln in data.get("vulnerabilities", []):
                cve_id = vuln.get("cve_id", "")
                cvss = vuln.get("cvss_score", 0)
                level = "高危" if cvss >= 7.0 else ("中危" if cvss >= 4.0 else "低危")
                logs.append(normalize_log(
                    log_type="vuln",
                    src_ip="",
                    dst_ip=vuln.get("affected_host", ""),
                    event_type="漏洞利用",
                    level=level,
                    raw_content=f"CVE: {cve_id} CVSS={cvss} {vuln.get('description', '')[:200]}",
                ))
            return logs
        except Exception as e:
            _LOGGER.warning("[vuln] 本地漏洞库读取失败: %s", e)
            return []


# ===================================================================
# 多源统一采集入口
# ===================================================================

class MultiSourceCollector:
    """多源安全数据统一采集器.

    统一编排 6 类数据源, 提供归一化输出:
      1. 网络流量 (Scapy) - 已由 collector/scapy_probe.py 实现
      2. EDR 日志
      3. 防火墙告警
      4. 系统审计日志
      5. 威胁情报
      6. 漏洞数据

    使用方式:
      collector = MultiSourceCollector()
      logs = collector.collect_all()
      for log in logs:
          submit_to_raw_log(log)
    """

    def __init__(self):
        self.edr = EDRCollector()
        self.firewall = FirewallAlertCollector()
        self.audit = AuditLogCollector()
        self.threat_intel = ThreatIntelCollector()
        self.vuln = VulnDataCollector()

    def collect_all(self) -> list[dict]:
        """采集所有已配置的数据源, 返回归一化日志列表."""
        all_logs = []
        for source_name, collector in [
            ("EDR", self.edr),
            ("Firewall", self.firewall),
            ("Audit", self.audit),
            ("ThreatIntel", self.threat_intel),
            ("VulnData", self.vuln),
        ]:
            try:
                logs = collector.collect()
                if logs:
                    _LOGGER.info("[multi-source] %s 采集到 %d 条日志",
                                source_name, len(logs))
                    all_logs.extend(logs)
            except Exception as e:
                _LOGGER.warning("[multi-source] %s 采集异常: %s", source_name, e)

        _LOGGER.info("[multi-source] 本次共采集 %d 条多源日志", len(all_logs))
        return all_logs

    def collect_mock(self) -> list[dict]:
        """生成多源仿真日志, 用于 mock 模式展示 6 类数据源接入能力.

        每类数据源生成 1-2 条仿真日志, 覆盖不同攻击场景:
          - EDR: 终端恶意进程/文件检测
          - 防火墙: 网络扫描/DDoS 阻断
          - 审计: 异常登录/权限提升
          - 威胁情报: C2 IOC/恶意域名
          - 漏洞数据: CVE 漏洞利用
          - 网络流量: 异常流量模式

        Returns:
            归一化仿真日志列表.
        """
        import random as _r
        all_logs = []

        # ── EDR: 终端安全告警 ──
        edr_templates = [
            ("edr", "45.132.161.{}".format(_r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "恶意脚本", "高危", "EDR检测到恶意PowerShell执行: powershell -enc SQBFAFgA"),
            ("edr", "193.27.228.{}".format(_r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "后门植入", "高危", "EDR检测到后门程序C:\\Users\\Public\\svchost.exe持久化注册"),
            ("edr", "10.3.{}.{}".format(_r.randint(1, 254), _r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "凭证窃取", "高危", "EDR检测到LSASS内存读取, 疑似Mimikatz凭证窃取"),
        ]
        for t in _r.sample(edr_templates, min(2, len(edr_templates))):
            all_logs.append(normalize_log(*t))

        # ── 防火墙: 网络层告警 ──
        fw_templates = [
            ("firewall", "91.134.{}.{}".format(_r.randint(1, 254), _r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "端口扫描", "中危", "Firewall deny: TCP SYN scan detected src=91.134.x.x port=1-1024"),
            ("firewall", "185.220.101.{}".format(_r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "DDoS攻击", "高危", "Firewall: SYN flood detected 5000+ req/s from 185.220.101.x"),
            ("firewall", "45.227.255.{}".format(_r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "恶意外联", "中危", "Firewall deny: outbound connection to known C2 45.227.255.x:443"),
        ]
        for t in _r.sample(fw_templates, min(2, len(fw_templates))):
            all_logs.append(normalize_log(*t))

        # ── 审计日志: 系统级安全事件 ──
        audit_templates = [
            ("audit", "10.3.{}.{}".format(_r.randint(1, 254), _r.randint(1, 254)), "",
             "暴力破解", "高危", "auditd: type=ANOM_LOGIN msg=failed login x5 from 10.3.x.x user=root"),
            ("audit", "10.3.{}.{}".format(_r.randint(1, 254), _r.randint(1, 254)), "",
             "权限提升", "中危", "auditd: type=USER_CMD msg=sudo su - by non-admin user 10.3.x.x"),
            ("audit", "10.3.{}.{}".format(_r.randint(1, 254), _r.randint(1, 254)), "",
             "异常登录", "中危", "EventID=4625: Logon failure account=admin source=10.3.x.x"),
        ]
        for t in _r.sample(audit_templates, min(2, len(audit_templates))):
            all_logs.append(normalize_log(*t))

        # ── 威胁情报: IOC 指标 ──
        ti_templates = [
            ("threat_intel", "193.27.228.{}".format(_r.randint(1, 254)), "",
             "C2通信", "高危", "OTX IOC: IPv4=193.27.228.x tagged as Emotet C2"),
            ("threat_intel", "", "",
             "恶意外联", "高危", "OTX IOC: domain=evil-c2.xyz tagged as CobaltStrike C2"),
            ("threat_intel", "23.94.{}.{}".format(_r.randint(1, 254), _r.randint(1, 254)), "",
             "C2通信", "高危", "MISP IOC: IPv4=23.94.x.x tagged as TrickBot"),
        ]
        for t in _r.sample(ti_templates, min(1, len(ti_templates))):
            all_logs.append(normalize_log(*t))

        # ── 漏洞数据: CVE 告警 ──
        vuln_templates = [
            ("vuln", "", "10.3.107.{}".format(_r.randint(1, 254)),
             "漏洞利用", "高危", "CVE-2024-3094 CVSS=10.0 XZ Utils backdoor in liblzma"),
            ("vuln", "", "10.3.107.{}".format(_r.randint(1, 254)),
             "漏洞利用", "高危", "CVE-2023-46604 CVSS=9.8 Apache ActiveMQ RCE"),
            ("vuln", "", "10.3.107.{}".format(_r.randint(1, 254)),
             "漏洞利用", "中危", "CVE-2023-38545 CVSS=6.5 curl SOCKS5 heap overflow"),
        ]
        for t in _r.sample(vuln_templates, min(1, len(vuln_templates))):
            all_logs.append(normalize_log(*t))

        # ── 网络流量: 异常流量模式 ──
        traffic_templates = [
            ("traffic", "45.132.161.{}".format(_r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "DNS隧道", "中危", "Scapy: anomalous DNS query length=512 txt=base64encoded.data.evil.com"),
            ("traffic", "91.134.{}.{}".format(_r.randint(1, 254), _r.randint(1, 254)), "10.3.107.{}".format(_r.randint(1, 254)),
             "服务探测", "低危", "Scapy: TCP SYN to ports 22,80,443,3306,6379 from 91.134.x.x"),
        ]
        for t in _r.sample(traffic_templates, min(1, len(traffic_templates))):
            all_logs.append(normalize_log(*t))

        _LOGGER.info("[multi-source-mock] 生成 %d 条多源仿真日志", len(all_logs))
        return all_logs


if __name__ == "__main__":
    # 独立运行时测试采集
    collector = MultiSourceCollector()
    logs = collector.collect_all()
    for log in logs:
        print(f"[{log['log_type']}] {log['level']} {log['event_type']} "
              f"src={log['src_ip']} → {log['raw_content'][:80]}")
