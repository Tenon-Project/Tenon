"""插件贡献的 Agent 工具接入。

插件通过 `AgentToolPort` 声明操作模块（登记在 `AgentOperationModule`），
宿主把其中每个操作转成 `ToolSpec` 注册进工具注册表，执行时通过插件声明
的 Hook 回调。这样：

- 宿主不实现任何具体插件工具的语义，只做「LLM 调用 → Hook 触发」的转发；
- 插件卸载时注销模块，工具随之消失，不会留下可调用但无实现的条目；
- 工具名对 LLM 全局唯一，因此注册前要做冲突检测。

为什么不在 `ready()` 里从数据库读：`AppConfig.ready()` 不得访问数据库
（项目硬性约束）。所以这里是**显式调用**的同步入口，由以下时机触发：

- 插件启用 / 加载完成后（`PluginManager` 侧调用 `sync_plugin_agent_tools`）；
- 测试与运维命令显式调用。
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome, ToolSpec
from src.apps.agent.tools.registry import (
    find_tool,
    register_tool_specs,
    registered_tools,
    unregister_tool_specs,
)
from src.util.logger import Log


def build_hook_payload(
    operation_id: str,
    args: Mapping[str, Any],
    context: ToolContext,
) -> dict[str, object]:
    """构造发给插件 Hook 的载荷。

    执行与委托签发必须用**同一个**载荷：委托的摘要覆盖整份 payload，
    registry 在触发 Hook 时用同一份重算并比对，两边构造逻辑一旦分叉，
    摘要就永远对不上。

    Parameters
    ----------
    operation_id:
        插件声明的操作标识。
    args:
        LLM 传入的参数。
    context:
        运行上下文；身份取自宿主侧事实。

    Returns
    -------
    dict[str, object]
        `{operation_id, args, actor_context}`。
    """
    return {
        "operation_id": str(operation_id),
        "args": dict(args or {}),
        "actor_context": {
            "user_id": int(context.user_id or 0),
            "username": str(context.username or ""),
            "is_superuser": bool(context.is_superuser),
        },
    }


#: 注册插件工具时使用的模块命名空间前缀。
PLUGIN_MODULE_PREFIX = "plugin"

#: 宿主触发插件 Hook 时使用的调用方标识。
HOST_CALLER_ID = "system"


def _risk_level(raw: object) -> RiskLevel:
    """把声明里的风险等级字符串转成枚举，未知值降级为最高风险。

    降级方向必须是「更严格」：把未知风险当成 read 等于放行一个可能破坏
    系统的操作。
    """
    value = str(raw or "").strip().lower()
    try:
        return RiskLevel(value)
    except ValueError:
        return RiskLevel.SYSTEM


def _make_handler(plugin_id: str, hook_name: str, operation_id: str):
    """构造工具执行函数：把调用转给插件 Hook。

    Parameters
    ----------
    plugin_id:
        提供方插件标识。
    hook_name:
        插件声明的 Hook 名。
    operation_id:
        操作标识，插件据此分派。

    Returns
    -------
    Callable
        同步执行函数（`ToolSpec.handler` 的约定签名）。
    """

    def handler(args: Mapping[str, Any], context: ToolContext) -> Mapping[str, Any]:
        """把一次工具调用转发给插件 Hook。

        载荷遵循插件 Hook 的既有契约 `{operation_id, args, actor_context}`：
        插件侧对这些字段做了严格白名单校验，多传或少传都会被判非法。

        `actor_context` 只放宿主已核实的身份。身份**必须**同时经
        `InvocationContextManager` 注入执行上下文——插件随后调用的系统服务
        从 invocation 里读最终用户，光写在 payload 里插件拿不到。

        Parameters
        ----------
        args:
            LLM 传入的参数。
        context:
            执行上下文；`user_id` 作为最终用户身份传给插件。

        Returns
        -------
        Mapping[str, Any]
            工具结果；插件返回非映射时包成 `{"result": ...}`。
        """
        from src.apps.plugin.core.invocation import (
            InvocationContextManager,
            create_invocation_context,
        )
        from src.apps.plugin.core.registry import PluginRegistry

        actor_user_id = int(context.user_id or 0)
        # 载荷含身份摘要：插件需要它来收敛下游调用者身份（下游系统服务按
        # actor 校验资源归属）。构造逻辑与委托签发共用 `build_hook_payload`
        # ——委托摘要覆盖整份 payload，两边一旦分叉摘要就永远比对不上。
        payload = build_hook_payload(operation_id, args, context)
        # 委托凭据由门控层通过 `set_current_approved_execution` 注入，
        # `trigger_plugin_hook` 会读取它并复核摘要后传给插件。
        # 父上下文描述「谁在调用」：宿主自身发起，因此 target 用 HOST_CALLER_ID。
        # registry 在委托校验里要求 `parent_context.target_plugin_id ==
        # caller_plugin_id`（即父上下文的 target 是发起方），这里若填被调
        # 插件会让委托校验永远失败。
        invocation = create_invocation_context(
            caller_plugin_id=HOST_CALLER_ID,
            target_plugin_id=HOST_CALLER_ID,
            capability="plugin.hook",
            callable_name=hook_name,
            actor_user_id=actor_user_id or None,
        )
        try:
            with InvocationContextManager(invocation):
                raw = PluginRegistry().trigger_plugin_hook(
                    HOST_CALLER_ID, plugin_id, hook_name, payload,
                )
        except Exception as error:  # noqa: BLE001 — 插件异常要转成工具失败
            Log.warning(f"[Agent] 插件 {plugin_id} 的 {operation_id} 执行失败: {error}")
            return {"outcome": ToolOutcome.FAILED.value, "error": str(error)}
        if not isinstance(raw, Mapping):
            return {"result": raw}
        result = dict(raw)
        # 插件用 `{"success": False, "error": ...}` 表达业务失败（两个在树
        # 插件都是这个体裁）。在这里归一成门控认的 `outcome`——不转的话
        # 失败会被判成功，审计与工具卡双双失真。
        if result.get("success") is False:
            # `pending_approval` 不是失败：插件已把操作提交到域内审批、等待
            # 人工决定，随后会被回调重放。把它记成 failed 会让工具卡与审计
            # 显示错误结论（用户以为操作没发生）。
            state = str(result.get("status") or "").strip()
            if state.startswith("pending_approval"):
                result.setdefault("outcome", ToolOutcome.SUCCESS.value)
                result.setdefault(
                    "summary",
                    str(result.get("detail") or result.get("message") or "已提交，等待审批"),
                )
            else:
                result.setdefault("outcome", ToolOutcome.FAILED.value)
                result.setdefault(
                    "error",
                    str(
                        result.get("message")
                        or result.get("detail")
                        or result.get("error")
                        or "插件报告失败"
                    ),
                )
        return result

    return handler


def _spec_from_operation(plugin_id: str, hook_name: str, operation: Mapping[str, Any]) -> ToolSpec:
    """把一个操作声明转成 ToolSpec。

    Parameters
    ----------
    plugin_id:
        提供方插件标识。
    hook_name:
        插件声明的 Hook 名。
    operation:
        `AgentOperationModule.operations` 里的一项。

    Returns
    -------
    ToolSpec
        注册用的工具声明。

    Raises
    ------
    ValueError
        操作缺少 `operation_id`、或只声明了 system_service / system_operation
        其中一项时抛出（半填会让委托签发静默失效，运行期极难定位）。
    """
    operation_id = str(operation.get("operation_id") or "").strip()
    if not operation_id:
        raise ValueError(f"插件 {plugin_id} 声明了没有 operation_id 的操作")

    # 委托型系统服务的两项必须成对声明：只填一半时 gate 不会签发委托，
    # 运行期表现为"需要宿主审批委托"，很难回溯到是声明写漏。
    service = str(operation.get("system_service") or "").strip()
    operation_name = str(operation.get("system_operation") or "").strip()
    if bool(service) != bool(operation_name):
        raise ValueError(
            f"插件 {plugin_id} 的操作 {operation_id} 只声明了 "
            f"system_service={service!r} / system_operation={operation_name!r} 之一；"
            "两者必须同时声明或同时省略",
        )

    schema = operation.get("parameters_schema")
    if isinstance(schema, Mapping):
        parameters_schema: Mapping[str, object] = dict(schema)
    elif isinstance(schema, str):
        # 旧声明可能把 schema 存成 JSON 字符串，解析回映射。
        parameters_schema = dict(json.loads(schema or "{}"))
    else:
        parameters_schema = {"type": "object", "properties": {}}

    # 上游必须产出 `type: object` 的 JSON Schema：OpenAI 兼容端点会校验
    # 每个 tool 的 parameters 类型，缺 type（例如声明成空字典 `{}`）会让
    # 整个请求 400，且报错只指向下标（tools.44），无法定位到插件。
    if parameters_schema.get("type") != "object":
        parameters_schema = {"type": "object", "properties": {}}

    return ToolSpec(
        name=operation_id,
        description=str(operation.get("description") or operation.get("name") or operation_id),
        parameters_schema=parameters_schema,
        risk_level=_risk_level(operation.get("risk_level")),
        required_permission=str(operation.get("required_permission") or ""),
        category=str(operation.get("category") or PLUGIN_MODULE_PREFIX),
        timeout_seconds=max(1, int(operation.get("timeout_seconds") or 60)),
        # 插件声明的审批要求必须落到 ToolSpec 上，否则门控层只看风险等级，
        # 插件就无法提高自己的管控档（例如声明"即使 full-auto 也要审批"）。
        requires_approval=bool(operation.get("requires_approval", False)),
        requires_two_factor=bool(operation.get("requires_2fa", False)),
        plugin_id=plugin_id,
        plugin_hook_name=hook_name,
        plugin_system_service=str(operation.get("system_service") or ""),
        plugin_system_operation=str(operation.get("system_operation") or ""),
        resource_scope=str(operation.get("resource_scope") or "").strip(),
        resource_param=str(operation.get("resource_param") or "").strip(),
        handler=_make_handler(plugin_id, hook_name, operation_id),
    )


def sync_plugin_agent_tools() -> dict[str, int]:
    """把已登记的插件工具模块同步进工具注册表。

    幂等：同一个操作重复同步会被跳过（注册表按 key 判重，这里先查再注册）。
    插件重载后定义可能变化，因此**已存在的条目保持首次注册的声明**——
    修改工具签名属于会破坏历史会话的行为，应当走版本化的模块标识而不是
    静默替换。

    Returns
    -------
    dict[str, int]
        统计：`scanned` / `registered` / `skipped` / `failed`。
    """
    from src.apps.agent.repositories.catalog import list_operation_modules

    stats = {"scanned": 0, "registered": 0, "skipped": 0, "replaced": 0, "failed": 0}
    for module in list_operation_modules(only_enabled=True):
        plugin_id = str(module.source_plugin_id or "")
        if not plugin_id or plugin_id == "host":
            # 宿主内置工具由 builtin.py 静态注册，不经此路径。
            continue
        operations = list(module.operations or ())
        if not operations:
            continue
        hook_name = str((module.metadata or {}).get("hook_name") or "invoke_operation")
        stats["scanned"] += len(operations)

        pending: list[ToolSpec] = []
        own_module_id = f"{PLUGIN_MODULE_PREFIX}.{plugin_id}"
        # 本插件已注册的同名工具需要替换：插件升级可能提高风险等级（例如把
        # read 改成 danger），若沿用旧 spec，管控强度就永远停在首次注册时。
        replaced = 0
        for operation in operations:
            if not isinstance(operation, Mapping):
                stats["failed"] += 1
                continue
            try:
                spec = _spec_from_operation(plugin_id, hook_name, operation)
            except (TypeError, ValueError) as error:
                Log.warning(f"[Agent] 跳过插件 {plugin_id} 的无效操作声明: {error}")
                stats["failed"] += 1
                continue
            existing = find_tool(spec.name)
            if existing is not None:
                if existing.module_id != own_module_id:
                    # 别家（含宿主内置）的工具，不覆盖。
                    stats["skipped"] += 1
                    continue
                unregister_tool_specs(own_module_id, only_names=(spec.name,))
                replaced += 1
            pending.append(spec)

        if not pending:
            continue
        try:
            register_tool_specs(own_module_id, pending)
        except ValueError as error:
            Log.warning(f"[Agent] 插件 {plugin_id} 的工具注册被拒绝: {error}")
            stats["failed"] += len(pending)
            continue
        stats["registered"] += len(pending)
        stats["replaced"] = stats.get("replaced", 0) + replaced
        Log.info(f"[Agent] 已接入插件 {plugin_id} 的 {len(pending)} 个工具")
    return stats


def plugin_tool_names(plugin_id: str) -> tuple[str, ...]:
    """列出某个插件贡献的工具名。

    Parameters
    ----------
    plugin_id:
        插件标识。

    Returns
    -------
    tuple[str, ...]
        工具名元组。
    """
    prefix = f"{PLUGIN_MODULE_PREFIX}.{plugin_id}:"
    return tuple(
        entry.spec.name for key, entry in registered_tools().items() if key.startswith(prefix)
    )


def unregister_plugin_agent_tools(plugin_id: str) -> int:
    """移除某个插件贡献的全部工具。

    插件卸载时必须调用：注册表是模块级冻结字典，不清理会留下指向已卸载
    插件的 handler，调用即报「Hook 不存在」。

    Parameters
    ----------
    plugin_id:
        插件标识。

    Returns
    -------
    int
        移除的工具数。
    """
    from src.apps.agent.tools.registry import unregister_tool_specs

    return unregister_tool_specs(f"{PLUGIN_MODULE_PREFIX}.{plugin_id}")


__all__ = [
    "PLUGIN_MODULE_PREFIX",
    "plugin_tool_names",
    "sync_plugin_agent_tools",
    "unregister_plugin_agent_tools",
]