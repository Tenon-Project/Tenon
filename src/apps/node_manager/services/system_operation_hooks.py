"""节点受控系统操作的插件工作负载保护边界。"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass


PRECHECK_HOOK_NAME = "node.system_operation.precheck"
RESERVE_HOOK_NAME = "node.system_operation.reserve"
RELEASE_HOOK_NAME = "node.system_operation.release"


@dataclass(frozen=True)
class SystemOperationPrecheckPayload:
    """节点系统操作工作负载预检 Hook 载荷。"""

    node_uuid: str
    operation: str

    def to_data(self) -> dict[str, str]:
        """转换为 Hook 调用参数字典。"""
        return {"node_uuid": self.node_uuid, "operation": self.operation}


@dataclass(frozen=True)
class SystemOperationReservationPayload:
    """节点系统操作工作负载保留/释放 Hook 载荷。"""

    operation_id: str
    node_uuid: str
    operation: str

    def to_data(self) -> dict[str, str]:
        """转换为 Hook 调用参数字典。"""
        return {
            "operation_id": self.operation_id,
            "node_uuid": self.node_uuid,
            "operation": self.operation,
        }


class SystemOperationHookError(RuntimeError):
    """插件工作负载保护 Hook 调用失败异常。"""

    pass


class SystemOperationHookService:
    """调用已注册插件的节点工作负载保护 Hook。"""

    @staticmethod
    def _targets(hook_name: str) -> tuple[str, ...]:
        """查询声明了指定 Hook 的插件 ID 排序列表。"""
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
        return tuple(sorted(
            plugin_id
            for plugin_id, hooks in registry.get_all_plugin_hooks().items()
            if hook_name in hooks
        ))

    @classmethod
    def active_workloads(cls, *, node_uuid: str, operation: str) -> int:
        """经预检 Hook 汇总节点上的活动工作负载数量。

        Args:
            node_uuid: 目标节点 UUID。
            operation: 操作类型（如 reboot）。

        Returns:
            各插件上报的活动工作负载总数。

        Raises:
            SystemOperationHookError: 插件抛异常、拒绝操作或返回非法数量。
        """
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
        payload = SystemOperationPrecheckPayload(node_uuid=node_uuid, operation=operation).to_data()
        active_workloads = 0
        for plugin_id in cls._targets(PRECHECK_HOOK_NAME):
            try:
                result = registry.trigger_plugin_hook("system", plugin_id, PRECHECK_HOOK_NAME, payload)
            except Exception as exc:
                raise SystemOperationHookError(f"插件 {plugin_id} 工作负载预检失败") from exc
            if not isinstance(result, dict) or not bool(result.get("ok", False)):
                raise SystemOperationHookError(f"插件 {plugin_id} 拒绝节点系统操作")
            count = result.get("active_workloads", result.get("related_workloads", 0))
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                raise SystemOperationHookError(f"插件 {plugin_id} 返回的工作负载数量非法")
            active_workloads += count
        return active_workloads

    @classmethod
    def reservation_participants(cls) -> tuple[str, ...]:
        """返回完整声明预检/保留/释放三类 Hook 的插件排序集合。

        Returns:
            排序后的插件 ID。

        Raises:
            SystemOperationHookError: 三类 Hook 的声明插件集合不一致。
        """
        precheck_targets = set(cls._targets(PRECHECK_HOOK_NAME))
        reserve_targets = set(cls._targets(RESERVE_HOOK_NAME))
        release_targets = set(cls._targets(RELEASE_HOOK_NAME))
        if precheck_targets != reserve_targets or reserve_targets != release_targets:
            raise SystemOperationHookError("插件工作负载保护 Hook 声明不完整")
        return tuple(sorted(reserve_targets))

    @classmethod
    def precheck_node(
        cls,
        *,
        node_uuid: str,
        operation: str,
        participant_ids: tuple[str, ...],
    ) -> int:
        """对指定参与者插件执行工作负载预检。

        Args:
            node_uuid: 目标节点 UUID。
            operation: 操作类型。
            participant_ids: 参与者插件 ID；须与当前 Hook 声明一致。

        Returns:
            各插件上报的活动工作负载总数。

        Raises:
            SystemOperationHookError: 参与者集合发生变化、插件抛异常、拒绝
                操作或返回非法数量。
        """
        from src.apps.plugin.core.registry import PluginRegistry

        if tuple(participant_ids) != cls.reservation_participants():
            raise SystemOperationHookError("插件工作负载保护 Hook 在预检期间发生变化")
        registry = PluginRegistry()
        payload = SystemOperationPrecheckPayload(node_uuid=node_uuid, operation=operation).to_data()
        active_workloads = 0
        for plugin_id in participant_ids:
            try:
                result = registry.trigger_plugin_hook("system", plugin_id, PRECHECK_HOOK_NAME, payload)
            except Exception as exc:
                raise SystemOperationHookError(f"插件 {plugin_id} 工作负载预检失败") from exc
            if not isinstance(result, dict) or not bool(result.get("ok", False)):
                raise SystemOperationHookError(f"插件 {plugin_id} 拒绝节点系统操作")
            count = result.get("active_workloads", result.get("related_workloads", 0))
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                raise SystemOperationHookError(f"插件 {plugin_id} 返回的工作负载数量非法")
            active_workloads += count
        return active_workloads

    @classmethod
    def reserve_node(
        cls,
        *,
        operation_id: str,
        node_uuid: str,
        operation: str,
        participant_ids: tuple[str, ...],
        on_reserved: Callable[[str], None],
    ) -> int:
        """对参与者插件执行工作负载保留。

        每个插件保留成功后调用 ``on_reserved`` 记录参与者。

        Args:
            operation_id: 系统操作 ID。
            node_uuid: 目标节点 UUID。
            operation: 操作类型。
            participant_ids: 参与者插件 ID；须与当前 Hook 声明一致。
            on_reserved: 记录保留成功参与者的回调。

        Returns:
            各插件上报的活动工作负载总数。

        Raises:
            SystemOperationHookError: 参与者集合发生变化、插件抛异常、拒绝
                操作或返回非法数量。
        """
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
        if tuple(participant_ids) != cls.reservation_participants():
            raise SystemOperationHookError("插件工作负载保护 Hook 在保留期间发生变化")
        payload = SystemOperationReservationPayload(operation_id, node_uuid, operation).to_data()
        active_workloads = 0
        for plugin_id in participant_ids:
            try:
                result = registry.trigger_plugin_hook("system", plugin_id, RESERVE_HOOK_NAME, payload)
            except Exception as exc:
                raise SystemOperationHookError(f"插件 {plugin_id} 工作负载保留失败") from exc
            if not isinstance(result, dict) or not bool(result.get("ok", False)):
                raise SystemOperationHookError(f"插件 {plugin_id} 拒绝节点系统操作")
            on_reserved(plugin_id)
            count = result.get("active_workloads", 0)
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                raise SystemOperationHookError(f"插件 {plugin_id} 返回的工作负载数量非法")
            active_workloads += count
        return active_workloads

    @classmethod
    def release_node(
        cls,
        *,
        operation_id: str,
        node_uuid: str,
        operation: str,
        participant_ids: tuple[str, ...],
    ) -> None:
        """释放指定参与者插件的工作负载保留。

        每个插件须返回 ``ok`` 且以 ``idempotent`` 显式确认幂等。

        Args:
            operation_id: 系统操作 ID。
            node_uuid: 目标节点 UUID。
            operation: 操作类型。
            participant_ids: 待释放的插件 ID。

        Raises:
            SystemOperationHookError: 插件未声明释放 Hook、抛异常或未确认
                幂等释放。
        """
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
        payload = SystemOperationReservationPayload(operation_id, node_uuid, operation).to_data()
        for plugin_id in participant_ids:
            if plugin_id not in cls._targets(RELEASE_HOOK_NAME):
                raise SystemOperationHookError(f"插件 {plugin_id} 的工作负载保留释放 Hook 当前不可用")
            try:
                result = registry.trigger_plugin_hook("system", plugin_id, RELEASE_HOOK_NAME, payload)
            except Exception as exc:
                raise SystemOperationHookError(f"插件 {plugin_id} 工作负载保留释放失败") from exc
            if (
                not isinstance(result, dict)
                or not bool(result.get("ok", False))
                or result.get("idempotent") is not True
            ):
                raise SystemOperationHookError(f"插件 {plugin_id} 未确认幂等释放节点工作负载保留")
