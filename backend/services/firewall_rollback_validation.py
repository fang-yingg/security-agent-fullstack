"""防火墙撤销快照字段校验."""
import ipaddress
from collections.abc import Mapping
from typing import cast


def valid_time(value: object) -> bool:
    """判断时间是否为非负 Python 整数."""
    return type(value) is int and value >= 0


def integrity_error(snapshot: Mapping[str, object]) -> str | None:
    """返回首个快照完整性损坏字段."""
    try:
        normalized = str(ipaddress.IPv4Address(cast(str, snapshot["src_ip"])))
    except (ipaddress.AddressValueError, TypeError):
        return "src_ip"
    if normalized != snapshot["src_ip"]:
        return "src_ip"
    snapshot_id = int(snapshot["id"])
    expected = f"SecurityAgent-AutoBlock-{snapshot_id}"
    if snapshot["rule_comment"] == "":
        return "rule_comment(empty)"
    if snapshot["rule_comment"] != expected:
        return "rule_comment"
    if snapshot["table_name"] != "filter":
        return "table_name"
    if snapshot["chain_name"] != "INPUT":
        return "chain_name"
    return None
