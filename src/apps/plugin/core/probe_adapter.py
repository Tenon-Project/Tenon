"""宿主侧对外探测端口实现（ProbePortAdapter）。

插件不能自己建套接字，所有探测经此适配器交给
``apps.core.probe.execute_probe`` 执行。适配器负责：

- 强制 ``plugin.probe.execute`` 权限，并信任宿主注入的 ``plugin_id``；
- 解析插件在 manifest 中声明的网络出口，叠加 host/port 白名单；
- 校验初始目标能否解析，宿主探测不按 IP 归属过滤；
- 把任何探测异常收敛为结构化 ``ProbeResult``，不让插件拿到回溯。

本模块不出现任何具体业务插件标识符。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from src.apps.plugin.core.sandbox import host_runtime_context

if TYPE_CHECKING:
    from src.apps.plugin.ports.probe import ProbeOptions, ProbeResult, ProbeTarget

#: 单次探测调用允许的最大并发目标数；批量探测由调用方循环提交。
MAX_PROBES_PER_PLUGIN_CALL = 50


class _PermissionChecking(Protocol):
    """探测适配器需要的插件权限接口。"""

    plugin_id: str

    def has_permission(self, capability: str) -> bool:
        """判断插件是否拥有指定能力。"""


class ProbePortAdapter:
    """宿主探测端口（ProbePort）实现：校验出口声明后交由中立执行器探测。"""

    def __init__(
        self,
        *,
        permissions: "_PermissionChecking | None" = None,
        egress_definition: "object | None" = None,
    ) -> None:
        """保存权限检查器与网络出口定义，供探测时校验使用。

        Args:
            permissions: 插件权限检查器（可为 None）。
            egress_definition: 网络出口定义（可为 None）。
        """
        self._permissions = permissions
        self._egress_definition = egress_definition

    def _has_permission(self, permission: str) -> bool:
        """判断当前插件是否声明了目标权限。"""
        checker = self._permissions
        if checker is None:
            return False
        try:
            return bool(checker.has_permission(permission))
        except AttributeError:
            return False

    def _egress_limits(self) -> tuple[bool, tuple[str, ...], tuple[int, ...]]:
        """读取网络出口的 (允许私网, host 白名单, port 白名单)。

        ``NetworkEgressGrant`` 是冻结 dataclass，按 AGENTS.md 必须直接属性访问；
        manifest 原始映射形态单独分支，不做运行时反射。
        """
        definition = self._egress_definition
        if definition is None:
            return True, (), ()
        if type(definition) is dict:
            return (
                bool(definition.get("allow_private_network", True)),
                tuple(definition.get("hosts") or ()),
                tuple(definition.get("ports") or ()),
            )
        return (
            bool(definition.allow_private_network),
            tuple(definition.hosts or ()),
            tuple(definition.ports or ()),
        )

    def probe(
        self,
        plugin_id: str,
        target: "ProbeTarget",
        options: "ProbeOptions | None" = None,
        *,
        egress: str = "",
    ) -> "ProbeResult":
        """执行单次探测。

        Args:
            plugin_id (str): 宿主注入的调用插件 ID。
            target (ProbeTarget): ``ProbeTarget``。
            options (ProbeOptions | None): ``ProbeOptions`` 或 ``None``。
            egress (str): 网络出口名，实际限制由构造时注入的出口定义提供。

        Returns:
            ``ProbeResult``。

        Raises:
            PermissionError: 插件缺少 ``plugin.probe.execute`` 权限。
        """
        from src.apps.core.probe import execute_probe, validate_target_for_egress
        from src.apps.plugin.ports.probe import ProbeOptions, ProbeResult, ProbeTarget

        if not self._has_permission("plugin.probe.execute"):
            raise PermissionError(f"插件 {plugin_id} 缺少权限: plugin.probe.execute")
        if not isinstance(target, ProbeTarget):
            raise TypeError("target 必须是 ProbeTarget")
        resolved_options = options if options is not None else ProbeOptions()
        if not isinstance(resolved_options, ProbeOptions):
            raise TypeError("options 必须是 ProbeOptions 或 None")

        allow_private, hosts, ports = self._egress_limits()
        with host_runtime_context():
            from src.apps.core.validation.network_rules import SSRFBlockedError

            try:
                validate_target_for_egress(
                    target,
                    allow_private_network=allow_private,
                    hosts=hosts,
                    ports=ports,
                )
            except SSRFBlockedError as exc:
                return ProbeResult(
                    ok=False,
                    kind=target.kind,
                    error_kind="target_blocked",
                    error_message=str(exc)[:500],
                )
            return execute_probe(
                target,
                resolved_options,
                allow_private_network=allow_private,
            )


def default_probe_port_adapter(*, permissions=None, egress_definition=None) -> ProbePortAdapter:
    """构造探测端口适配器。"""
    return ProbePortAdapter(
        permissions=permissions,
        egress_definition=egress_definition,
    )


__all__ = [
    "MAX_PROBES_PER_PLUGIN_CALL",
    "ProbePortAdapter",
    "default_probe_port_adapter",
]
