"""MCP 工具目录投影（``tools/list`` 数据源）。

口径：
- 目录 = ``available_tools(subject, "full_access")``（宿主内置 + 已加载插件
  贡献工具，按 subject 实际权限过滤）；
- **防枚举**：风险档高于 token scope 档的工具对低档 token **不出现**
  （list 与 call 前同一函数拦截——看不到返回 404 语义，够不到返回 403 语义）；
- 声明 ``requires_approval`` 的 WRITE 工具投影档升为 danger（人工确认档）；
- 300s 缓存，键 = ``subject_user_id + token 档 + key 风险上限``；插件
  启停 / 权限变更经事件订阅清缓存（``services.events``）。

返回 :class:`McpTool`（冻结 dataclass）：MCP ``tools/list`` 与执行门禁
共用的投影行，避免两处口径漂移。
"""
from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import files
from typing import Mapping

from django.core.cache import cache

from src.apps.agent.tools.base import ToolSpec
from src.apps.core.api_key.models import _RiskMax
from src.util.cache_keys import (
    CACHE_KEY_MCP_CATALOG_EPOCH,
    CACHE_PREFIX_MCP_TOOLCATALOG,
    CACHE_TTL_MCP_TOOLCATALOG,
)
from src.util.logger import Log


def _catalog_epoch() -> int:
    """获取工具目录缓存代次（全量失效降级路径的键空间开关）。

    正常路径全量失效 = Redis SCAN 精确清前缀；SCAN 客户端不可用时（恰是
    故障时刻）递增代次**换键空间**，旧代分片靠 300s TTL 自然过期——不做
    ``cache.clear()``，避免惊扰共享默认缓存中其它模块的键。

    Returns:
        当前目录缓存代次整数；缓存不可用时回退为 0。
    """
    try:
        return int(cache.get(CACHE_KEY_MCP_CATALOG_EPOCH) or 0)
    except Exception:  # noqa: BLE001 - 缓存不可用时按第 0 代
        return 0


def _advance_catalog_epoch() -> None:
    """递增目录缓存代次（SCAN 不可用的降级路径；旧代键 300s 自然过期）。"""
    try:
        current = int(cache.get(CACHE_KEY_MCP_CATALOG_EPOCH) or 0)
        cache.set(CACHE_KEY_MCP_CATALOG_EPOCH, current + 1)
    except Exception as exc:  # noqa: BLE001
        Log.warning(f"[mcp] 目录缓存代次递增失败（忽略）: {exc}")

#: MCP 协议 version（initialize 响应声明；低层 SDK 按协商回授）。
MCP_PROTOCOL_VERSION = "2025-06-18"
#: 服务端对外名（initialize.serverInfo 与 metadata）。
SERVER_NAME = "tenon-mcp"
#: serverInfo.instructions：MCP 客户端接入说明（step-up / 异步任务语义）。
SERVER_INSTRUCTIONS = files("src.apps.mcp").joinpath("prompt_templates/server.md").read_text(encoding="utf-8").strip()


@dataclass(frozen=True)
class McpTool:
    """一条 MCP 可见工具投影。"""

    name: str
    description: str
    input_schema: Mapping[str, object]
    risk_level: str
    required_scope: str
    category: str
    timeout_seconds: int
    plugin_id: str
    requires_approval: bool


def _project_spec(spec: ToolSpec) -> McpTool:
    """将宿主 ``ToolSpec`` 投影为 MCP 目录行（风险档映射至所需 scope）。

    ``description`` 为原始能力说明附加确定性风险标注（面向外部 Agent/LLM
    保持英文；UI 侧的 i18n 展示归 consent 页与凭据管理页）。

    Args:
        spec: 宿主或插件注册的 ``ToolSpec`` 声明。

    Returns:
        投影后的 ``McpTool`` 实例。
    """
    from src.apps.mcp.services.auth import required_scope_for

    risk = str(spec.risk_level.value).lower()
    description = str(spec.model_description or "")
    approval = bool(spec.requires_approval or spec.requires_two_factor)
    needed_scope = required_scope_for(risk, approval)
    if risk in ("danger", "system"):
        suffix = (
            f"[risk={risk}; step-up authorization required, scope={needed_scope}]"
        )
    elif approval:
        # WRITE（或声明审批的 READ）升 danger 档：人工兜底经 step-up
        # consent 的 2FA 验证承接。description 保留 risk 标注供投影断言。
        suffix = f"[risk={risk}; human approval enforced, scope={needed_scope}]"
    else:
        suffix = ""
    if suffix:
        description = f"{description}\n\n{suffix}" if description else suffix
    return McpTool(
        name=str(spec.name),
        description=description,
        input_schema=dict(spec.parameters_schema or {}),
        risk_level=risk,
        required_scope=needed_scope,
        category=str(spec.category or "general"),
        timeout_seconds=int(spec.timeout_seconds or 30),
        plugin_id=str(spec.plugin_id or ""),
        requires_approval=approval,
    )


def _cache_key(subject_user_id: int, token_level: int, risk_max_level: int) -> str:
    """生成工具目录分片缓存键。

    Args:
        subject_user_id: 执行主体用户 ID。
        token_level: 令牌当前最高风险档序号。
        risk_max_level: 凭据允许的最高风险档序号。

    Returns:
        含代次、主体与有效档位上限的缓存键。
    """
    # 缓存按 (代次, 主体, token 档, 凭据上限) 分片：一份缓存只供同一档位
    # token 读，防枚举判定在「投影」阶段即切成不同结果集；代次随全量失效
    # 降级路径轮换（旧代键 300s 自然过期）。
    return f"{CACHE_PREFIX_MCP_TOOLCATALOG}{_catalog_epoch()}:{subject_user_id}:{min(token_level, risk_max_level)}"


_RUN_TOOLS = frozenset({
    "workspace_view_image", "ask_user", "compact_context", "spawn_subagent", "steer_subagent", "list_subagents",
    "interrupt_subagent", "wait_subagent",
})


def lookup_tool(name):
    from src.apps.agent.tools.registry import find_tool
    from src.apps.mcp.services.delegation import OPERATIONS

    return None if name in _RUN_TOOLS else OPERATIONS.get(name) or find_tool(name)


def list_tools(
    *,
    subject_user_id: int,
    token_level: int,
    risk_max_level: int,
) -> tuple[McpTool, ...]:
    """返回该令牌档可见的工具目录（同步，service 层在线程池调用）。

    ``token_level`` 取令牌实际最高档；与 ``risk_max_level``（凭据上限）
    的最小值作为投影过滤线：低档令牌看不到高档工具（防枚举）。

    Args:
        subject_user_id: 执行主体用户 ID。
        token_level: 令牌当前最高风险档序号。
        risk_max_level: 凭据允许的最高风险档序号。

    Returns:
        可见工具投影元组。
    """
    from src.apps.agent.services.tool_catalog import available_tools
    from src.apps.user_manager.models import User

    user = User.objects.filter(pk=subject_user_id, disable=False).first()
    if user is None:
        return ()
    ceiling = min(int(token_level), int(risk_max_level))
    try:
        specs = available_tools(user, "full_access")
    except PermissionError:
        # subject 未持有 useAgent：目录恒空（调用侧同样 403/404，不泄漏工具名）。
        return ()
    from src.apps.mcp.services.delegation import OPERATIONS

    visible: list[McpTool] = []
    specs = tuple(spec for spec in specs if spec.name not in OPERATIONS and spec.name not in _RUN_TOOLS)
    for spec in (*specs, *(item.spec for item in OPERATIONS.values())):
        if spec.handler is None:
            continue
        row = _project_spec(spec)
        required = row.required_scope.removeprefix("mcp:")
        if required in _RiskMax.ALL and _RiskMax.level(required) <= ceiling:
            visible.append(row)
    return tuple(visible)


def cached_list_tools(
    *,
    subject_user_id: int,
    token_level: int,
    risk_max_level: int,
) -> tuple[McpTool, ...]:
    """带 300s 缓存读取工具目录；缓存内容为**序列化行**。

    Args:
        subject_user_id: 执行主体用户 ID。
        token_level: 令牌当前最高风险档序号。
        risk_max_level: 凭据允许的最高风险档序号。

    Returns:
        可见工具投影元组。
    """
    key = _cache_key(subject_user_id, token_level, risk_max_level)
    raw = cache.get(key)
    if isinstance(raw, list):
        return tuple(McpTool(**row) for row in raw)
    rows = list(list_tools(
        subject_user_id=subject_user_id,
        token_level=token_level,
        risk_max_level=risk_max_level,
    ))
    payload = [
        {
            "name": row.name,
            "description": row.description,
            "input_schema": dict(row.input_schema),
            "risk_level": row.risk_level,
            "required_scope": row.required_scope,
            "category": row.category,
            "timeout_seconds": row.timeout_seconds,
            "plugin_id": row.plugin_id,
            "requires_approval": row.requires_approval,
        }
        for row in rows
    ]
    try:
        cache.set(key, payload, timeout=CACHE_TTL_MCP_TOOLCATALOG)
    except Exception as exc:  # noqa: BLE001 - 缓存不可用降级直算
        Log.warning(f"[mcp] 目录缓存写入失败（降级直算）: {exc}")
    return tuple(McpTool(**row) for row in payload)


def find_tool_row(
    rows: tuple[McpTool, ...],
    tool_name: str,
) -> McpTool | None:
    """按工具名线性查找投影行（目录规模通常低于数百条，无需索引）。

    Args:
        rows: 工具投影元组。
        tool_name: 目标工具名称。

    Returns:
        匹配的 ``McpTool`` 行；未找到返回 ``None``。
    """
    for row in rows:
        if row.name == tool_name:
            return row
    return None


def invalidate_catalog_cache(subject_user_id: int) -> None:
    """失效某主体的全部档位分片缓存（插件启停或权限变更时由事件订阅调用）。

    Args:
        subject_user_id: 目标执行主体用户 ID。
    """
    for level in range(_RiskMax.level(_RiskMax.SYSTEM) + 1):
        cache.delete(_cache_key(subject_user_id, level, _RiskMax.level(_RiskMax.SYSTEM)))


def invalidate_all_catalog_cache() -> None:
    """全量失效（批量权限变更/插件卸载）。

    优先 Redis 后端经 ``util.redis_client.get_redis_client`` 走 SCAN 前缀
    精清（仅本模块键）；客户端不可用（恰是故障时刻）时递增缓存代次换
    键空间——旧代分片靠 300s TTL 自然过期，**不做 ``cache.clear()``**
    （那会清空共享默认缓存里其它模块的全部键，冲击面远超本模块目录）。
    """
    try:
        from src.util.redis_client import get_redis_client

        pattern = cache.make_key(f"{CACHE_PREFIX_MCP_TOOLCATALOG}*")
        client = get_redis_client(None)
        for raw_key in client.scan_iter(match=pattern, count=100):
            client.delete(raw_key)
        return
    except Exception as exc:  # noqa: BLE001 - SCAN 故障降级为代次轮换（不做全清）
        Log.warning(f"[mcp] 目录缓存 SCAN 失效失败，降为代次轮换: {exc}")
    _advance_catalog_epoch()


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SERVER_INSTRUCTIONS",
    "SERVER_NAME",
    "McpTool",
    "cached_list_tools",
    "find_tool_row",
    "invalidate_all_catalog_cache",
    "invalidate_catalog_cache",
    "list_tools",
]
