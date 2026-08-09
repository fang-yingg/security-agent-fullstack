"""认知层 - 攻击路径多跳还原: 时间窗口聚合 + 有向图 + 最长路径."""
from datetime import datetime, timedelta
from collections import defaultdict

from backend.core.database import get_db


def _fetch_edges(time_window_minutes: int) -> list[dict]:
    """获取时间窗口内的攻击链边 (src→dst)."""
    cutoff = (datetime.now() - timedelta(minutes=time_window_minutes)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    with get_db() as conn:
        rows = conn.execute(
            "SELECT attack_src, attack_target, atck_code, chain_desc, create_time "
            "FROM attack_chain WHERE create_time >= ? ORDER BY create_time ASC",
            (cutoff,),
        ).fetchall()
    return [dict(r) for r in rows]


def _build_graph(edges: list[dict]) -> dict[str, list[tuple[str, str]]]:
    """构建有向邻接表 {src: [(dst, atck_code), ...]}."""
    graph: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for e in edges:
        graph[e["attack_src"]].append((e["attack_target"], e["atck_code"]))
    return dict(graph)


def _find_longest_path(graph: dict) -> tuple[list[str], int]:
    """DFS枚举所有路径, 返回最长路径及跳数."""
    nodes = set(graph.keys())
    for dsts in graph.values():
        for d, _ in dsts:
            nodes.add(d)

    best_path: list[str] = []

    def dfs(current: str, path: list[str], visited: set[str]) -> None:
        nonlocal best_path
        visited.add(current)
        path.append(current)
        for neighbor, _ in graph.get(current, []):
            if neighbor not in visited:
                dfs(neighbor, path, visited)
        if len(path) > len(best_path):
            best_path = path[:]
        path.pop()
        visited.discard(current)

    for start in graph:
        dfs(start, [], set())

    return best_path, len(best_path) - 1


def _path_to_steps(path: list[str], edges: list[dict]) -> list[dict]:
    """将节点路径转换为带攻击描述的跳步列表."""
    steps = []
    ip_to_codes: dict[tuple, list[str]] = defaultdict(list)
    for e in edges:
        key = (e["attack_src"], e["attack_target"])
        ip_to_codes[key].append(e["atck_code"])
    for i in range(len(path) - 1):
        src, dst = path[i], path[i + 1]
        codes = ip_to_codes.get((src, dst), ["UNKNOWN"])
        steps.append({"step": i + 1, "from": src, "to": dst, "atck_code": codes[0]})
    return steps


def reconstruct_multi_hop(time_window_minutes: int = 30,
                          min_hops: int = 3) -> dict:
    """多跳攻击路径还原.

    基于时间窗口内 attack_chain 数据, 构建 IP 间有向图,
    DFS 搜索最长攻击路径, 返回多跳链描述.

    Args:
        time_window_minutes: 时间窗口 (分钟)
        min_hops: 最低跳数阈值, 满足才返回有效路径

    Returns:
        {"path": [...], "hops": N, "description": "A→B→C→D",
         "steps": [...], "edge_count": N, "window_minutes": M}
    """
    edges = _fetch_edges(time_window_minutes)
    if len(edges) < min_hops:
        return {
            "path": [], "hops": 0,
            "description": f"窗口内仅 {len(edges)} 条边, 不足 {min_hops} 跳",
            "steps": [], "edge_count": len(edges),
            "window_minutes": time_window_minutes,
        }

    graph = _build_graph(edges)
    path, hops = _find_longest_path(graph)

    if hops < min_hops:
        return {
            "path": path, "hops": hops,
            "description": f"最长路径仅 {hops} 跳, 不满足 {min_hops} 跳阈值",
            "steps": [], "edge_count": len(edges),
            "window_minutes": time_window_minutes,
        }

    steps = _path_to_steps(path, edges)
    return {
        "path": path,
        "hops": hops,
        "description": " → ".join(path),
        "steps": steps,
        "edge_count": len(edges),
        "window_minutes": time_window_minutes,
    }
