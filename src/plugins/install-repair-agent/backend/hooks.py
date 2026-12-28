"""安装修复 Agent 的 SDK Hook。

本插件只描述已获批准的修复意图。凭据、Node ORM、审计、命令白名单、SSH 和
Worker 调度均由 ``node_install`` 宿主服务负责，插件代码不得导入宿主内部模块。
"""
from __future__ import annotations

from src.plugin_sdk.errors import PluginError
from src.plugin_sdk.logger import Log
from . import plugin


#: 允许的载荷字段。`actor_context` 是宿主注入的身份摘要（可选）：它不参与
#: 委托摘要计算，但同一份契约要与其它 Agent 工具插件保持一致，否则宿主
#: 只能发一种形态、必然有一边被判非法。
_ALLOWED_PAYLOAD_FIELDS = frozenset({"operation_id", "args", "actor_context"})
_ARGUMENT_FIELDS = frozenset({"task_id", "command", "idempotency_key"})


def _invalid(message: str) -> dict:
    """构造参数校验失败的统一响应。

    Args:
        message: 面向调用方的失败说明。

    Returns:
        含 ``success``/``error``/``message`` 的失败字典。
    """
    return {"success": False, "error": "invalid_args", "message": message}


@plugin.plugin_hook("invoke_operation", description="提交已批准的节点安装修复命令")
@plugin.handler("invoke_operation")
def invoke_operation(ctx, payload: dict) -> dict:
    """将严格校验后的修复请求交给固定 ``ctx.node_install`` 客户端。"""
    if not isinstance(payload, dict):
        return _invalid("操作载荷字段无效")
    unknown = set(payload) - _ALLOWED_PAYLOAD_FIELDS
    if unknown or "operation_id" not in payload or "args" not in payload:
        return _invalid("操作载荷字段无效")
    if payload.get("operation_id") != "execute_ssh_command":
        return {"success": False, "error": "unknown_operation", "message": "未知操作"}
    args = payload.get("args")
    if not isinstance(args, dict) or set(args) != _ARGUMENT_FIELDS:
        return _invalid("修复命令参数字段无效")
    task_id = str(args.get("task_id") or "").strip()
    command = str(args.get("command") or "").strip()
    idempotency_key = str(args.get("idempotency_key") or "").strip()
    if not task_id or not command or not idempotency_key:
        return _invalid("task_id、command 和 idempotency_key 不能为空")

    try:
        result = ctx.node_install.execute_repair_command(
            task_id=task_id,
            command=command,
            parameters={},
            idempotency_key=idempotency_key,
        )
    except PluginError as exc:
        Log.warning(f"install-repair-agent 修复请求被宿主拒绝: {exc.code}")
        return {"success": False, "error": exc.code, "message": exc.message}
    except Exception:
        Log.error("install-repair-agent 修复请求失败")
        return {"success": False, "error": "service_unavailable", "message": "修复服务暂时不可用"}
    return {
        "success": result.state in {"queued", "running", "succeeded"},
        "operation_id": "execute_ssh_command",
        "result": {
            "request_id": result.request_id,
            "state": result.state,
            "summary": result.summary,
            "exit_status": result.exit_status,
            "output": result.log,
            "duration_ms": result.duration_ms,
        },
    }
