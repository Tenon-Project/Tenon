"""SDK 数据客户端的宿主入口。

插件不会传入目标插件 ID，也不会得到 ORM、QuerySet 或事务对象；当前调用方的
可信身份与已审批模型授权均由 ``PluginCapabilityGateway`` 注入。
"""

from __future__ import annotations

from collections.abc import Iterable

from django.db import InterfaceError, OperationalError

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import PluginModelGrant
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.data_transactions import (
    assert_data_transaction_owner,
    begin_plugin_data_transaction,
    finish_plugin_data_transaction,
)
from src.apps.plugin.core.database_errors import plugin_data_error
from src.plugin_sdk.errors import PluginValidationError


class PluginDataGateway:
    """SDK 数据客户端网关：分发仓储操作并桥接声明式数据事务。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        identity: PluginInvocationIdentity,
        grants: Iterable[PluginModelGrant],
    ):
        """构造数据仓储并注入调用身份与模型授权。

        Args:
            plugin_id: 数据访问归属的插件 ID。
            identity: 当前调用的可信身份契约。
            grants: 已审批的模型授权集合。
        """
        self._repository = PluginDataRepository(
            plugin_id=plugin_id,
            identity=identity,
            grants=tuple(grants),
        )

    def call(self, repository: str, operation: str, request: object) -> object:
        """分发一次数据请求：事务控制信号或仓储操作。

        Args:
            repository: 目标仓储名；``_transaction`` 表示事务控制信号。
            operation: 操作名；事务信号仅支持 begin/commit/rollback。
            request: 仓储操作请求对象；事务信号必须为 None。

        Returns:
            仓储操作的结果对象；事务信号返回 None。

        Raises:
            PluginValidationError: 事务请求非 None、操作名非法。
            PluginConflictError: 事务调用身份不匹配，或数据库瞬时并发冲突。
            PluginUnavailableError: 插件数据存储暂时不可用。
        """
        if repository == "_transaction":
            if request is not None:
                raise PluginValidationError("数据事务请求无效")
            try:
                if operation == "begin":
                    begin_plugin_data_transaction(self._repository.plugin_id, self._repository.identity)
                    return None
                if operation in {"commit", "rollback"}:
                    finish_plugin_data_transaction(
                        self._repository.plugin_id, self._repository.identity,
                        rollback=operation == "rollback",
                    )
                    return None
                raise PluginValidationError("数据事务操作无效")
            except (InterfaceError, OperationalError) as exc:
                raise plugin_data_error(exc) from exc
        assert_data_transaction_owner(self._repository.plugin_id, self._repository.identity)
        return self._repository.dispatch(repository, operation, request)


__all__ = ["PluginDataGateway"]
