"""采集器包 - 网络流量/系统日志/多源数据采集."""

# 可选导入: scapy/syslog 仅在生产模式需要, mock 模式下不强依赖
try:
    from .syslog_server import start_syslog_server
except ImportError:
    start_syslog_server = None

try:
    from .scapy_probe import start_scapy_probe
except ImportError:
    start_scapy_probe = None

__all__ = ['start_syslog_server', 'start_scapy_probe']
