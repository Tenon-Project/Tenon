"""开发域数据访问：单节点文件与命令操作。

这套能力在插件时代由 `agent-dev-module` 的适配器通过宿主
`HostOpsPortAdapter.dispatch_node_file_action` 调用，中间隔着插件 SDK 与
`plugin_api` 白名单。这里直接走 `NodeCommandBus`（`dispatch_node_file_action`
的底层）：少两层转发，且审计里的调用方是真实用户而不是插件身份。

设计约束（与原实现一致，都是安全边界）：
- 目标节点必须属于用户的可见范围（`node_data.visible_nodes`）
- 派发前把最终用户 id 写进消息，节点侧据此做二次校验
- 结果通过 `response_cache_key` 异步取回，同步接口拿不到就返回 pending
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from django.core.cache import cache

from src.apps.agent.tools import node_data
from src.util.logger import Log


#: 节点动作结果的缓存有效期（秒）。
RESULT_CACHE_TTL_SECONDS = 300

#: 结果缓存的键前缀；与插件端口用不同前缀，避免互相读到对方的结果。
RESULT_KEY_PREFIX = "agent:node_result"

#: request_id → response_cache_key 的索引前缀。
INDEX_KEY_PREFIX = "agent:node_result_index"

#: 允许的文件操作白名单。只放节点侧真实支持的 file_manager action；
#: 传其他值会被节点拒绝，但在这里先拦一道能给出更清楚的错误。
ALLOWED_FILE_OPERATIONS = frozenset({
    "list", "read", "write", "delete", "mkdir", "rename", "chmod", "stat",
})


@dataclass(frozen=True)
class DispatchResult:
    """一次节点派发的结果。

    Attributes
    ----------
    request_id:
        请求标识，用于后续取结果。
    status:
        `dispatched`、`completed` 或 `pending`。
    result:
        节点返回的数据；未完成时为 None。
    message:
        状态说明。
    """

    request_id: str
    status: str
    result: dict | None = None
    message: str = ""


def require_visible_node(user, node_uuid: str) -> str:
    """校验节点可见并返回规范化的 UUID。

    Parameters
    ----------
    user:
        最终用户。
    node_uuid:
        节点 UUID。

    Returns
    -------
    str
        规范化的 UUID。

    Raises
    ------
    PermissionError
        节点不可见时抛出。
    ValueError
        缺少 UUID 时抛出。
    """
    normalized = str(node_uuid or "").strip()
    if not normalized:
        raise ValueError("必须提供 node_uuid")
    # 用详情查询做归属校验：它内部按可见范围过滤，不可见会抛 PermissionError。
    node_data.get_node_detail(user, normalized)
    return normalized


def dispatch_node_message(
    user,
    node_uuid: str,
    *,
    event_type: str,
    action: str,
    payload: dict,
) -> str:
    """向节点派发一条消息并返回 request_id。

    Parameters
    ----------
    user:
        最终用户；写进消息供节点侧二次校验。
    node_uuid:
        目标节点。
    event_type:
        消息类型（`file_manager_action` / `node_shell` 等）。
    action:
        具体动作名。
    payload:
        动作参数。

    Returns
    -------
    str
        request_id。
    """
    from src.apps.core.realtime.node_command_bus import default_node_command_bus
    from src.apps.core.realtime.node_command_bus import NodeChannelMessage

    request_id = str(uuid.uuid4())
    response_cache_key = f"{RESULT_KEY_PREFIX}:{node_uuid}:{request_id}"
    default_node_command_bus.send_channel_message_sync(NodeChannelMessage(
        node_uuid=node_uuid,
        event_type=event_type,
        action=action,
        payload={"request_id": request_id, **dict(payload or {})},
        payload_key="data",
        request_id=request_id,
        response_cache_key=response_cache_key,
        request_user_id=int(user.pk),
    ))
    cache.set(
        f"{INDEX_KEY_PREFIX}:{request_id}", response_cache_key,
        timeout=RESULT_CACHE_TTL_SECONDS,
    )
    return request_id


def dispatch_file_action(
    user,
    node_uuid: str,
    *,
    operation: str,
    payload: dict,
) -> DispatchResult:
    """在单个节点上执行文件操作。

    Parameters
    ----------
    user:
        最终用户。
    node_uuid:
        目标节点。
    operation:
        文件操作名，见 `ALLOWED_FILE_OPERATIONS`。
    payload:
        操作参数（path 等）。

    Returns
    -------
    DispatchResult
        派发结果；若节点已快速响应则直接带上结果。

    Raises
    ------
    ValueError
        操作名不在白名单时抛出。
    PermissionError
        节点不可见时抛出。
    """
    normalized_operation = str(operation or "").strip()
    if normalized_operation not in ALLOWED_FILE_OPERATIONS:
        raise ValueError(
            f"不支持的文件操作 {normalized_operation}，可选："
            f"{', '.join(sorted(ALLOWED_FILE_OPERATIONS))}"
        )
    normalized_node = require_visible_node(user, node_uuid)
    request_id = dispatch_node_message(
        user,
        normalized_node,
        event_type="file_manager_action",
        action=f"file_manager:{normalized_operation}",
        payload=payload,
    )
    Log.info(
        f"[Agent] 节点文件操作已派发 node={normalized_node} "
        f"op={normalized_operation} request={request_id}"
    )
    return DispatchResult(request_id=request_id, status="dispatched")


def dispatch_node_command(
    user,
    node_uuid: str,
    *,
    command: str,
    base_path: str = "",
    timeout_seconds: int = 60,
    max_output_lines: int = 10_000,
) -> DispatchResult:
    """在单个节点上执行一条 Shell 命令。

    走节点真实注册的单次签名命令 action ``node:exec_shell_single``（节点侧
    解析字段：request_id/shell/base_path/timeout_seconds/capture_stdout/
    max_output_lines；回传走 ``panel:exec_shell_single_output/completed``，
    由 node_client 直接落 ``sm:command_handle:{request_id}``）。通道事件名
    用已绑定的通用转发器 ``send.message``——写入非法通道事件名（历史上是
    ``node_shell``）会让 node_client consumer 因找不到绑定方法抛
    ``ValueError`` 直接断开节点连接。

    Parameters
    ----------
    user:
        最终用户。
    node_uuid:
        目标节点。
    command:
        命令内容。
    base_path:
        执行目录。
    timeout_seconds:
        节点侧超时。
    max_output_lines:
        节点侧输出行数上限。

    Returns
    -------
    DispatchResult
        派发结果。

    Raises
    ------
    ValueError
        命令为空时抛出。
    PermissionError
        节点不可见时抛出。
    """
    normalized_command = str(command or "").strip()
    if not normalized_command:
        raise ValueError("必须提供 command")
    normalized_node = require_visible_node(user, node_uuid)

    from src.apps.core.realtime.node_command_bus import NodeChannelMessage, default_node_command_bus
    from src.apps.plugin.core.port_adapters import (
        COMMAND_HANDLE_TTL,
        _command_handle_cache_key,
        CommandPortAdapter,
    )

    request_id = str(uuid.uuid4())
    started_at = int(time.time())
    # 预建命令句柄状态（与插件命令端口同一存储 ``sm:command_handle:{request_id}``）。
    # 节点回传由 node_client 的 exec_shell_single_output/completed handler 更新
    # 这一中性存储；agent 只读它做结果投影，不再维护第二份缓存，避免两套键漂移。
    cache.set(
        _command_handle_cache_key(request_id),
        {
            "handle_id": request_id,
            "node_uuid": normalized_node,
            "owner_user_id": int(user.pk),
            "started_at": started_at,
            "status": "running",
            "exit_code": None,
            "finished_at": None,
            "truncated": False,
            "stdout": "",
            "stderr": "",
            "error": "",
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "capture_stdout": True,
            "timeout_seconds": max(1, min(int(timeout_seconds), 3600)),
            "base_path": str(base_path or "/"),
            "max_output_lines": max(1, min(int(max_output_lines), 100_000)),
            "shell_digest": CommandPortAdapter._shell_digest(normalized_command),
        },
        COMMAND_HANDLE_TTL,
    )
    # 索引指向中性命令句柄存储，fetch_result 据此区分「shell 命令」与
    # 「file/docker 操作」两种结果形态。
    cache.set(
        f"{INDEX_KEY_PREFIX}:{request_id}",
        _command_handle_cache_key(request_id),
        timeout=RESULT_CACHE_TTL_SECONDS,
    )
    default_node_command_bus.send_channel_message_sync(NodeChannelMessage(
        node_uuid=normalized_node,
        event_type="send.message",
        action="node:exec_shell_single",
        payload={
            "request_id": request_id,
            "shell": normalized_command,
            "base_path": str(base_path or "/"),
            "timeout_seconds": max(1, min(int(timeout_seconds), 3600)),
            "capture_stdout": True,
            "max_output_lines": max(1, min(int(max_output_lines), 100_000)),
        },
        payload_key="inline",
        request_id=request_id,
        request_user_id=int(user.pk),
    ))
    Log.info(
        f"[Agent] 节点命令已派发 node={normalized_node} request={request_id}"
    )
    return DispatchResult(request_id=request_id, status="dispatched")


def fetch_result(request_id: str) -> DispatchResult:
    """读取一次派发的结果。

    Parameters
    ----------
    request_id:
        派发时返回的标识。

    Returns
    -------
    DispatchResult
        `completed` 带数据；未完成时 `pending` 且 `result` 为 None。
    """
    normalized = str(request_id or "").strip()
    if not normalized:
        raise ValueError("必须提供 request_id")

    response_cache_key = cache.get(f"{INDEX_KEY_PREFIX}:{normalized}")
    if not response_cache_key:
        # 索引已过期或 request_id 从未派发过。
        return DispatchResult(
            request_id=normalized,
            status="unknown",
            message="找不到该请求的派发记录（可能已过期）",
        )

    cached = cache.get(str(response_cache_key))
    if not isinstance(cached, dict):
        return DispatchResult(
            request_id=normalized,
            status="pending",
            message="节点尚未返回结果",
        )

    # shell 命令走中性的 ``sm:command_handle:{request_id}`` 存储（与插件
    # 命令端口同一句柄结构：status/exit_code/stdout/stderr/truncated），
    # 这里按句柄形态投影。
    if "exit_code" in cached or "stdout" in cached:
        status = str(cached.get("status") or "").strip().lower()
        if status != "running":
            exit_code = cached.get("exit_code")
            error = str(cached.get("error") or "")
            succeeded = status == "completed" or (status == "" and exit_code == 0)
            result = {
                "exit_code": exit_code,
                "stdout": str(cached.get("stdout") or ""),
                "stderr": str(cached.get("stderr") or ""),
                "truncated": bool(cached.get("truncated", False)),
            }
            if succeeded:
                return DispatchResult(
                    request_id=normalized,
                    status="completed",
                    result=result,
                )
            return DispatchResult(
                request_id=normalized,
                status="failed",
                message=error or f"命令退出码: {exit_code}",
                result=result,
            )
        return DispatchResult(
            request_id=normalized,
            status="pending",
            message="命令执行中",
        )

    status = str(cached.get("status") or "").strip().lower()
    result = cached.get("result")
    # 节点结果桥（file_manager_bridge.handle_result 等）写入的结构是
    # ``{request_id, node_uuid, result: {request_id, action, ok, ...}}``——
    # 完成标志在内层 ``ok``，没有外层 ``status``。两种结构都要认：
    # 有 ``status`` 按状态机判，否则看内层 ``ok``。
    if status in {"completed", "success", "ok"}:
        return DispatchResult(
            request_id=normalized,
            status="completed",
            result=result if isinstance(result, dict) else {"data": result},
        )
    if status in {"failed", "error"}:
        return DispatchResult(
            request_id=normalized,
            status="failed",
            message=str(cached.get("error") or cached.get("message") or "节点执行失败"),
        )
    if not status and isinstance(result, dict) and "ok" in result:
        if result.get("ok"):
            return DispatchResult(
                request_id=normalized,
                status="completed",
                result=result,
            )
        return DispatchResult(
            request_id=normalized,
            status="failed",
            message=str(result.get("error") or "节点执行失败"),
        )
    return DispatchResult(
        request_id=normalized,
        status="pending",
        message=f"节点状态: {status or 'unknown'}",
    )


__all__ = [
    "ALLOWED_FILE_OPERATIONS",
    "DispatchResult",
    "INDEX_KEY_PREFIX",
    "RESULT_CACHE_TTL_SECONDS",
    "RESULT_KEY_PREFIX",
    "dispatch_file_action",
    "dispatch_node_command",
    "dispatch_node_message",
    "fetch_result",
    "require_visible_node",
]