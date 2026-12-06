"""SDK 数据客户端的宿主入口。

插件不会传入目标插件 ID，也不会得到 ORM、QuerySet 或事务对象；当前调用方的
可信身份与已审批模型授权均由 ``PluginCapabilityGateway`` 注入。
"""

from __future__ import annotations

from collections.abc import Iterable

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import PluginModelGrant
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.data_transactions import (
    assert_data_transaction_owner,
    begin_plugin_data_transaction,
    finish_plugin_data_transaction,
)
from src.plugin_sdk.errors import PluginValidationError


class PluginDataGateway:
    def __init__(
        self,
        *,
        plugin_id: str,
        identity: PluginInvocationIdentity,
        grants: Iterable[PluginModelGrant],
    ):
        self._repository = PluginDataRepository(
            plugin_id=plugin_id,
            identity=identity,
            grants=tuple(grants),
        )

    def call(self, repository: str, operation: str, request: object) -> object:
        if repository == "_transaction":
            if request is not None:
                raise PluginValidationError("数据事务请求无效")
            if operation == "begin":
                begin_plugin_data_transaction(self._repository.plugin_id, self._repository.identity)
                return None
            if operation == "commit":
                finish_plugin_data_transaction(
                    self._repository.plugin_id, self._repository.identity, rollback=False,
                )
                return None
            if operation == "rollback":
                finish_plugin_data_transaction(
                    self._repository.plugin_id, self._repository.identity, rollback=True,
                )
                return None
            raise PluginValidationError("数据事务操作无效")
        assert_data_transaction_owner(self._repository.plugin_id, self._repository.identity)
        return self._repository.dispatch(repository, operation, request)


__all__ = ["PluginDataGateway"]
