"""插件向宿主 Agent 贡献工具模块的固定系统服务客户端。

为什么走系统服务而不是插件间 plugin_api：Agent 运行时是宿主能力，插件
之间不应存在「向某个 Agent 插件注册」的耦合。系统服务的调用身份由宿主
注入，插件无法自报来源，因此只能操作自己的模块。

用法（插件 backend 的 lifecycle 里）::

    from src.plugin_sdk.system.agent_tools import (
        AgentToolModuleDeclaration,
        AgentToolOperationDeclaration,
    )

    def on_load(self):
        self.ctx.agent_tools.register(AgentToolModuleDeclaration(
            module_id="my-plugin",
            display_name="我的工具",
            hook_name="invoke_operation",
            operations=(
                AgentToolOperationDeclaration(
                    operation_id="my_plugin_action",
                    description="做某件事",
                    risk_level="danger",
                    requires_approval=True,
                    parameters_schema={"type": "object", "properties": {}},
                ),
            ),
        ))

    def on_unload(self):
        self.ctx.agent_tools.unregister("my-plugin")

执行时宿主通过 `hook_name` 回调插件；插件需在 `plugin.yaml` 声明同名
Hook。manifest 的 `system_services` 需包含::

    system_services:
      agent_tools:
        - operation: module.register
          purpose: {zh-CN: 注册本插件的 Agent 工具模块, en: ...}
        - operation: module.unregister
          purpose: {zh-CN: 注销本插件的 Agent 工具模块, en: ...}
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from src.plugin_sdk.system._base import FixedSystemClient


@dataclass(frozen=True)
class AgentToolOperationDeclaration:
    """一个可由 LLM 调用的操作声明。

    Attributes
    ----------
    operation_id:
        操作标识；LLM 看到的工具名即此值，需全局唯一。
    description:
        给 LLM 看的能力说明。
    name:
        展示名称（工具卡标题兜底）。
    parameters_schema:
        入参 JSON Schema。
    risk_level:
        `read` / `write` / `danger` / `system`；未知值在宿主侧按最高风险处理。
    required_permission:
        执行所需宿主权限码。
    category:
        业务分类。
    timeout_seconds:
        执行超时（秒）。
    requires_approval:
        是否强制审批。
    requires_2fa:
        审批时是否要求二次验证。
    system_service:
        执行该操作时会调用的宿主系统服务名（如 `node_install`）。
        委托型系统服务要求委托绑定里写它，否则逐字段比对必然失败。
    system_operation:
        对应的系统服务操作名（如 `repair_command.execute`）。
    """

    operation_id: str
    description: str = ""
    name: str = ""
    parameters_schema: Mapping[str, object] = field(default_factory=dict)
    risk_level: str = "read"
    required_permission: str = ""
    resource_scope: str = ""  # "" | "node" | "node_group"
    resource_param: str = ""  # 缺省按 scope 推断 node_uuid / group_id
    category: str = "plugin"
    timeout_seconds: int = 60
    requires_approval: bool = False
    requires_2fa: bool = False
    system_service: str = ""
    system_operation: str = ""


@dataclass(frozen=True)
class AgentToolModuleDeclaration:
    """工具模块注册请求。

    Attributes
    ----------
    module_id:
        模块标识，全局唯一；重复注册视为覆盖。
    operations:
        该模块提供的操作。
    display_name:
        展示名称。
    description:
        模块说明。
    hook_name:
        宿主要回调的 Hook 名；插件必须在 plugin.yaml 声明同名 Hook。
    """

    module_id: str
    operations: tuple[AgentToolOperationDeclaration, ...] = ()
    display_name: str = ""
    description: str = ""
    hook_name: str = "invoke_operation"


@dataclass(frozen=True)
class AgentToolModuleResult:
    """注册结果回执。

    Attributes
    ----------
    module_id:
        模块标识。
    source_plugin_id:
        宿主认定的提供方。
    operation_count:
        注册的操作数。
    version:
        模块版本号。
    """

    module_id: str
    source_plugin_id: str
    operation_count: int
    version: int


def _result(raw: object) -> AgentToolModuleResult:
    """校验并返回宿主的注册回执。

    宿主与 SDK 共用同一个 DTO 类（宿主 `apps.agent.plugin_services` 直接
    import 本模块），因此正常路径下 `raw` 就是这个类型；不做 dict 兜底，
    结构不符要立刻报错而不是猜测字段。
    """
    if not isinstance(raw, AgentToolModuleResult):
        raise ValueError("宿主返回的 Agent 工具模块注册结果结构非法")
    return raw


@dataclass(frozen=True)
class AgentToolUnregisterRequest:
    """注销请求。

    Attributes
    ----------
    module_id:
        模块标识。
    """

    module_id: str


@dataclass(frozen=True)
class AgentToolUnregisterResult:
    """注销结果。

    Attributes
    ----------
    module_id:
        模块标识。
    deleted:
        是否确实删除（注销别人的模块为 False）。
    """

    module_id: str
    deleted: bool


class AgentToolClient(FixedSystemClient):
    """注册/注销本插件向宿主 Agent 贡献的工具模块。"""

    __slots__ = ()

    def register(self, declaration: AgentToolModuleDeclaration) -> AgentToolModuleResult:
        """登记或覆盖一个工具模块，宿主随即投影成 LLM 可见工具。

        Parameters
        ----------
        declaration:
            模块声明。

        Returns
        -------
        AgentToolModuleResult
            注册回执。
        """
        return _result(self._dispatch("agent_tools", "module.register", declaration))

    def unregister(self, module_id: str) -> bool:
        """注销本插件的工具模块，宿主同时撤掉它贡献的工具。

        Parameters
        ----------
        module_id:
            模块标识。

        Returns
        -------
        bool
            是否确实删除（注销别人的模块会返回 False）。
        """
        raw = self._dispatch(
            "agent_tools",
            "module.unregister",
            AgentToolUnregisterRequest(module_id=str(module_id)),
        )
        # dispatcher 已按 response_type 校验过类型，直接属性访问即可；
        # 宿主与 SDK 共用同一个 DTO 类，不会出现结构不符。
        if not isinstance(raw, AgentToolUnregisterResult):
            raise ValueError("宿主返回的 Agent 工具模块注销结果结构非法")
        return bool(raw.deleted)


__all__ = [
    "AgentToolClient",
    "AgentToolModuleDeclaration",
    "AgentToolModuleResult",
    "AgentToolOperationDeclaration",
]