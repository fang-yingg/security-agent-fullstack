"""Syslog 实时接收服务 - UDP 514端口监听，支持多源并发"""
import socket
import threading
import re
from datetime import datetime
from backend.core.database import get_db
from backend.core.config import DB_PATH

SYSLOG_PORT = 514
BUFFER_SIZE = 4096
MAX_WORKERS = 10

_thread_local = threading.local()

def _get_db():
    if not hasattr(_thread_local, 'db_conn'):
        _thread_local.db_conn = get_db()
    return _thread_local.db_conn

def parse_syslog_message(raw_msg: bytes) -> dict:
    """解析标准syslog消息格式"""
    msg = raw_msg.decode('utf-8', errors='replace').strip()
    
    result = {
        'log_type': 'syslog',
        'raw_content': msg,
        'src_ip': '',
        'dst_ip': '',
    }
    
    # RFC 5424格式: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID MSG
    rfc5424_pattern = re.compile(
        r'<(\d+)>(\d+) (\S+) (\S+) (\S+) (\S+) (\S+) (.*)'
    )
    
    # RFC 3164格式: <PRI>Mmm dd hh:mm:ss HOSTNAME TAG: MSG
    rfc3164_pattern = re.compile(
        r'<(\d+)>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+):\s*(.*)'
    )
    
    # 尝试RFC 5424
    match = rfc5424_pattern.match(msg)
    if match:
        result['src_ip'] = match.group(4)
        result['raw_content'] = match.group(8)
        return result
    
    # 尝试RFC 3164
    match = rfc3164_pattern.match(msg)
    if match:
        result['src_ip'] = match.group(3)
        result['raw_content'] = match.group(5)
        return result
    
    return result

def process_syslog_packet(data: bytes, client_addr: tuple):
    """处理单个syslog数据包"""
    parsed = parse_syslog_message(data)
    parsed['src_ip'] = parsed['src_ip'] or client_addr[0]
    parsed['collect_time'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    with get_db() as conn:
        conn.execute(
            "INSERT INTO raw_log(log_type, raw_content, collect_time, src_ip, dst_ip) "
            "VALUES (?,?,?,?,?)",
            (parsed['log_type'], parsed['raw_content'], parsed['collect_time'], 
             parsed['src_ip'], parsed['dst_ip']),
        )
        conn.commit()

def worker_thread(sock: socket.socket):
    """工作线程：处理syslog消息"""
    while True:
        try:
            data, addr = sock.recvfrom(BUFFER_SIZE)
            process_syslog_packet(data, addr)
        except Exception as e:
            continue

def start_syslog_server(port: int = SYSLOG_PORT, workers: int = MAX_WORKERS):
    """启动syslog服务器"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        sock.bind(('0.0.0.0', port))
        print(f"[syslog] 服务器已启动，监听 UDP:{port}")
    except PermissionError:
        print(f"[syslog] 权限不足，尝试使用非特权端口...")
        sock.bind(('0.0.0.0', 5140))
        print(f"[syslog] 服务器已启动，监听 UDP:5140")
        port = 5140
    
    threads = []
    for _ in range(workers):
        t = threading.Thread(target=worker_thread, args=(sock,), daemon=True)
        t.start()
        threads.append(t)
    
    for t in threads:
        t.join()

if __name__ == "__main__":
    start_syslog_server()