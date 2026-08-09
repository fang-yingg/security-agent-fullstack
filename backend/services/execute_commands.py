"""执行层跨平台 argv 命令模板。"""

COMMAND_TEMPLATES: dict[str, dict[str, dict[str, object]]] = {
    "封禁攻击源IP": {
        "linux": {
            "argv": ["iptables", "-A", "INPUT", "-s", "{ip}", "-j", "DROP",
                     "-m", "comment", "--comment", "SecurityAgent-AutoBlock"],
            "retry_policy": "verify", "verifier_name": "iptables",
        },
        "windows": {
            "argv": ["netsh", "advfirewall", "firewall", "add", "rule",
                     "name=Block_{ip}", "dir=in", "action=block", "remoteip={ip}"],
            "retry_policy": "verify", "verifier_name": "windows_firewall",
        },
    },
    "隔离受害主机": {
        "windows": {
            "argv": ["netsh", "advfirewall", "firewall", "add", "rule",
                     "name=Isolate_{ip}", "dir=out", "action=block", "remoteip={ip}"],
            "retry_policy": "verify", "verifier_name": "windows_firewall",
        },
    },
    "漏洞一键巡检": {
        "linux": {
            "argv": ["nmap", "-sV", "--script=vuln", "{ip}"],
            "retry_policy": "idempotent",
        },
        "windows": {
            "argv": ["ping", "-n", "1", "{ip}"],
            "retry_policy": "idempotent",
        },
    },
    "持续监控行为": {
        "linux": {
            "argv": ["ping", "-c", "2", "{ip}"],
            "retry_policy": "idempotent",
        },
        "windows": {
            "argv": ["ping", "-n", "3", "{ip}"],
            "retry_policy": "idempotent",
        },
    },
}
