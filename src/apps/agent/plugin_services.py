"""Agent 工具模块对插件公开的系统服务。

插件向宿主 Agent 贡献工具的正确姿势是**在 `plugin.yaml` 里声明**：

.. code-block:: yaml

    system_services:
      agent_tools:
        - operation: module.register
          purpose:
            zh-CN: 注册本插件的 Agent 工具模块
            en: Register this plugin's Agent tool module
        - operation: module.unregister
          purpose:
            zh-CN: 注销本插件的 Agent 工具模块
            en: Unregister this plugin's Agent tool module

    agent_tools:
      - module_id: my-plugin
        hook_name: invoke_operation
        operations: [...]

为什么用系统服务而不是插件间 plugin_api：Agent 运行时已是宿主能力，
插件之间不应存在「向某个 Agent 插件注册」的耦合。系统服务的调用身份由
宿主注入（`PluginInvocationIdentity`），插件无法自报来源，因此只能操作
自己的模块。
"""
from __future__ import annotations

from dataclasses import dataclass

from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationSpec,
    SystemServiceSpec,
)
# DTO 必须与 SDK 侧是**同一个类**：dispatcher 用 `isinstance(request,
# spec.request_type)` 严格校验，宿主再定义一份副本会让插件的调用永远
# 被判为「请求类型不符合契约」。与 user_manager / node_manager /
# message / approval 的既有写法保持一致。
from src.plugin_sdk.system.agent_tools import (
    AgentToolModuleDeclaration,
    AgentToolModuleResult,
    AgentToolOperationDeclaration,
    AgentToolUnregisterRequest,
    AgentToolUnregisterResult,
)


def register_agent_tool_module(
    identity: PluginInvocationIdentity,
    request: AgentToolModuleDeclaration,
) -> AgentToolModuleResult:
    """登记或覆盖本插件的工具模块，并立刻接进 Agent 工具注册表。

    Parameters
    ----------
    identity:
        宿主注入的调用身份；模块归属只认这里，不认请求自报值。
    request:
        模块声明。

    Returns
    -------
    AgentToolModuleResult
        注册结果。

    Raises
    ------
    ValueError
        调用方身份缺失或模块声明非法时抛出。
    PermissionError
        试图覆盖其它插件登记的模块时抛出。
    """
    from src.apps.agent.repositories.catalog import (
        get_operation_module,
        register_operation_module,
    )

    caller = str(identity.caller_plugin_id or "").strip()
    if not caller:
        raise ValueError("注册 Agent 工具模块需要明确的插件身份")
    if not request.operations:
        raise ValueError("Agent 工具模块至少需要一个操作")

    # 归属校验：已存在的模块只允许原提供方覆盖。没有这道检查，任何插件都能
    # 用同一个 module_id 把别人的工具整条替换成自己的实现（连同风险等级），
    # 这是「调用身份由宿主注入因此只能操作自己的模块」的实际落点。
    existing = get_operation_module(request.module_id)
    if existing is not None and str(existing.source_plugin_id or "") != caller:
        raise PermissionError(
            f"操作模块 {request.module_id} 归属于其他插件，不能覆盖",
        )

    record = register_operation_module(
        module_id=request.module_id,
        source_plugin_id=caller,
        display_name=request.display_name or request.module_id,
        description=request.description,
        operations=tuple(
            {
                "operation_id": operation.operation_id,
                "name": operation.name or operation.operation_id,
                "description": operation.description,
                "parameters_schema": dict(operation.parameters_schema or {}),
                "risk_level": operation.risk_level,
                "required_permission": operation.required_permission,
                # 资源范围声明必须原样透传：限制型 API Key 执行插件工具时，宿主
                # 靠这两个字段解析工具的目标资源参数并做范围交集；丢失会让受限
                # key 拿到一个「无目标资源」的工具，从而绕过执行范围。
                "resource_scope": str(operation.resource_scope or "").strip(),
                "resource_param": str(operation.resource_param or "").strip(),
                "category": operation.category,
                "timeout_seconds": operation.timeout_seconds,
                "requires_approval": bool(operation.requires_approval),
                "requires_2fa": bool(operation.requires_2fa),
                "system_service": str(operation.system_service or ""),
                "system_operation": str(operation.system_operation or ""),
                "source_plugin_id": caller,
            }
            for operation in request.operations
        ),
        # hook_name 存在 metadata：模块的其它列都有明确语义，不为一个字段加列。
        metadata={"hook_name": request.hook_name},
    )

    # 立刻投影成工具，避免"注册了但 Agent 看不到"。
    from src.apps.agent.tools.plugin_tools import sync_plugin_agent_tools

    sync_plugin_agent_tools()

    return AgentToolModuleResult(
        module_id=record.module_id,
        source_plugin_id=caller,
        operation_count=len(request.operations),
        version=int(record.version or 1),
    )


def unregister_agent_tool_module(
    identity: PluginInvocationIdentity,
    request: AgentToolUnregisterRequest,
) -> AgentToolUnregisterResult:
    """注销本插件的工具模块，并撤掉它贡献的工具。

    Parameters
    ----------
    identity:
        宿主注入的调用身份，用于确保只能注销自己的模块。
    request:
        注销请求。

    Returns
    -------
    AgentToolUnregisterResult
        注销结果。
    """
    from src.apps.agent.repositories.catalog import unregister_operation_module

    caller = str(identity.caller_plugin_id or "").strip()
    if not caller:
        return AgentToolUnregisterResult(module_id=request.module_id, deleted=False)

    deleted = unregister_operation_module(request.module_id, source_plugin_id=caller)
    if deleted:
        from src.apps.agent.tools.plugin_tools import unregister_plugin_agent_tools

        unregister_plugin_agent_tools(caller)
    return AgentToolUnregisterResult(module_id=request.module_id, deleted=bool(deleted))


AGENT_TOOLS_PLUGIN_SERVICE = SystemServiceSpec(
    name="agent_tools",
    operations=(
        SystemOperationSpec(
            "module.register",
            AgentToolModuleDeclaration,
            AgentToolModuleResult,
            register_agent_tool_module,
            "write",
            "write",
            30,
            60,
        ),
        SystemOperationSpec(
            "module.unregister",
            AgentToolUnregisterRequest,
            AgentToolUnregisterResult,
            unregister_agent_tool_module,
            "write",
            "write",
            30,
            60,
        ),
    ),
)


__all__ = [
    "AGENT_TOOLS_PLUGIN_SERVICE",
    "AgentToolModuleDeclaration",
    "AgentToolModuleResult",
    "AgentToolOperationDeclaration",
    "AgentToolUnregisterRequest",
    "AgentToolUnregisterResult",
    "register_agent_tool_module",
    "unregister_agent_tool_module",
]