"""Scapy流量探针 - 基础抓包，五元组提取，协议特征识别"""
import json
import threading
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR
from backend.core.database import get_db

DEFAULT_INTERFACE = None
SNIFF_TIMEOUT = 300
MAX_PACKETS = 0

def extract_five_tuple(packet) -> dict:
    """提取网络五元组"""
    result = {
        'src_ip': '',
        'dst_ip': '',
        'src_port': 0,
        'dst_port': 0,
        'protocol': 'unknown',
    }
    
    if IP in packet:
        result['src_ip'] = packet[IP].src
        result['dst_ip'] = packet[IP].dst
        
        if TCP in packet:
            result['protocol'] = 'TCP'
            result['src_port'] = packet[TCP].sport
            result['dst_port'] = packet[TCP].dport
        elif UDP in packet:
            result['protocol'] = 'UDP'
            result['src_port'] = packet[UDP].sport
            result['dst_port'] = packet[UDP].dport
        elif ICMP in packet:
            result['protocol'] = 'ICMP'
    
    return result

def detect_protocol_feature(packet) -> tuple:
    """协议特征识别"""
    feature = ''
    event_type = '未知流量'
    risk_level = '低危'
    
    if TCP in packet:
        flags = packet[TCP].flags
        if 'S' in flags and not 'A' in flags:
            feature = 'TCP SYN'
            event_type = '端口扫描'
            risk_level = '中危'
        elif 'F' in flags:
            feature = 'TCP FIN'
        elif 'R' in flags:
            feature = 'TCP RST'
    
    elif ICMP in packet:
        icmp_type = packet[ICMP].type
        if icmp_type == 8:
            feature = 'ICMP Echo Request (Ping)'
            event_type = '端口扫描'
            risk_level = '低危'
        elif icmp_type == 3:
            feature = 'ICMP Destination Unreachable'
    
    elif DNS in packet and DNSQR in packet:
        qname = packet[DNSQR].qname.decode()
        feature = f'DNS Query: {qname}'
        
        suspicious_keywords = ['malware', 'botnet', 'c2.', '.xyz', '.top']
        if any(kw in qname for kw in suspicious_keywords):
            event_type = 'DNS隧道'
            risk_level = '高危'
        else:
            event_type = 'DNS查询'
            risk_level = '低危'
    
    return feature, event_type, risk_level

def packet_handler(packet):
    """处理捕获的数据包"""
    five_tuple = extract_five_tuple(packet)
    feature, event_type, risk_level = detect_protocol_feature(packet)
    
    if not five_tuple['src_ip']:
        return
    
    log_content = json.dumps({
        'five_tuple': five_tuple,
        'protocol_feature': feature,
        'event_type': event_type,
        'risk_level': risk_level,
    }, ensure_ascii=False)
    
    collect_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO raw_log(log_type, raw_content, collect_time, src_ip, dst_ip) "
                "VALUES (?,?,?,?,?)",
                ('scapy', log_content, collect_time, 
                 five_tuple['src_ip'], five_tuple['dst_ip']),
            )
            conn.commit()
    except Exception:
        pass

def start_scapy_probe(interface=None, timeout=SNIFF_TIMEOUT, max_packets=MAX_PACKETS):
    """启动Scapy流量探针"""
    iface = interface or DEFAULT_INTERFACE
    print(f"[scapy] 流量探针启动，接口: {iface or 'default'}，超时: {timeout}s")
    
    try:
        sniff(
            iface=iface,
            prn=packet_handler,
            timeout=timeout,
            count=max_packets,
            store=0,
        )
    except PermissionError:
        print("[scapy] 需要管理员权限，请以管理员身份运行")
    except ImportError:
        print("[scapy] 未安装scapy，请执行: pip install scapy")
    except Exception as e:
        print(f"[scapy] 探针异常: {e}")

if __name__ == "__main__":
    start_scapy_probe()