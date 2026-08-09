"""防火墙撤销状态机内部类型."""
from dataclasses import dataclass
from collections.abc import Mapping
from typing import Protocol, cast

from backend.services.firewall_runtime import DbFactory


class RollbackCursor(Protocol):
    """撤销数据库游标所需的最小接口."""

    rowcount: int

    def fetchone(self) -> object:
        """读取单行结果."""


class RollbackConnection(Protocol):
    """撤销状态机所需的数据库连接接口."""

    def execute(
        self, sql: str, parameters: tuple[object, ...] = ()
    ) -> RollbackCursor:
        """执行参数化 SQL."""

    def commit(self) -> None:
        """提交事务."""

    def rollback(self) -> None:
        """回滚事务."""


@dataclass(frozen=True)
class CachedBlackIp:
    """撤销开始时缓存的黑名单业务字段."""

    ip_addr: str | None
    ban_reason: str | None
    ban_start: str | None
    ban_end: str | None
    firewall_snapshot_id: int


def cache_black_ip(row: object) -> CachedBlackIp | None:
    """缓存真实黑名单业务字段，不包含自增主键."""
    if row is None:
        return None
    values = cast(Mapping[str, object], row)
    return CachedBlackIp(
        cast(str | None, values["ip_addr"]),
        cast(str | None, values["ban_reason"]),
        cast(str | None, values["ban_start"]),
        cast(str | None, values["ban_end"]),
        int(values["firewall_snapshot_id"]),
    )


@dataclass(frozen=True)
class RollbackRecoveryContext:
    """提交不确定恢复及后续精确补偿所需上下文."""

    snapshot_id: int
    candidate_changed: bool
    cached_black_ip: CachedBlackIp | None
    db_factory: DbFactory
    src_ip: str
    rule_comment: str
    table_name: str
    chain_name: str


@dataclass(frozen=True)
class RecoveryDecision:
    """提交不确定恢复的内部决策."""

    status: str
    message: str
    changed: bool = False
