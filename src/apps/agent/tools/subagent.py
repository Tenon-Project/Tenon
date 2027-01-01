"""会话内的子代理委派、纠偏、等待和中断。"""
from __future__ import annotations

from asgiref.sync import async_to_sync
from typing import Mapping

from src.apps.agent.prompt_templates import PARAMETERS
from src.apps.agent.services import subagent_runner
from src.apps.agent.subagents import BUILTIN_ROLES
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.subagent"
CATEGORY = "subagent"

#: 递归深度标记：子代理工具不注册给子代理（见 SUBAGENT_FORBIDDEN_TOOLS），
#: 因此这里的 depth 恒为 1。
_SUBAGENT_DEPTH = 1


def _tool_spawn(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """委派一个子代理。

    Raises
    ------
    ValueError
        缺少任务描述或角色未知时抛出。
    PermissionError
        父会话或运行不可访问。
    """
    task = str(args.get("task") or "")
    role_key = str(args.get("role_key") or "general")
    run_in_background = bool(args.get("run_in_background") is True)
    if not context.model:
        raise ValueError("当前上下文没有可用的模型对象，无法委派子代理")
    if context.session_id is None:
        raise ValueError("当前上下文没有会话，无法委派子代理")

    if run_in_background:
        outcome = async_to_sync(subagent_runner.spawn_background)(
            context.user, context.session_id, context.run_id,
            role_key=role_key, task=task, workspace=str(args.get("workspace", "private")),
            budget_tokens=int(args.get("budget_tokens") or 0),
            parent_profile=context.parent_profile, model=context.model,
        )
        return {
            "subagent_id": outcome.subagent_id,
            "status": outcome.status,
            "message": "子代理已在后台运行，用 wait_subagent 收割结果",
        }

    outcome = async_to_sync(subagent_runner.spawn_and_wait)(
        context.user, context.session_id, context.run_id,
        role_key=role_key, task=task, workspace=str(args.get("workspace", "private")),
        budget_tokens=int(args.get("budget_tokens") or 0),
        parent_profile=context.parent_profile, model=context.model,
    )
    payload: dict[str, object] = {
        "subagent_id": outcome.subagent_id,
        "status": outcome.status,
        "result": outcome.result,
    }
    if outcome.status != "completed":
        payload["note"] = "子代理未正常完成，请阅读 result/error 后决定重试或改派"
    return payload


def _owned_subagent(args: Mapping[str, object], context: ToolContext) -> int:
    from src.apps.agent.models import AgentSubagent

    identifier = args.get("subagent_id")
    if type(identifier) is not int or not 0 < identifier < 2**63:
        raise ValueError("子代理编号无效")
    if not context.session_id or not AgentSubagent.objects.filter(
        pk=identifier, parent_session_id=context.session_id,
        parent_session__user_id=context.user_id, parent_session__state="open",
    ).exists():
        raise PermissionError("子代理不存在或无权访问")
    return identifier


def _tool_wait(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """收割一个子代理的结果。"""
    subagent_id = async_to_sync(subagent_runner.checkpoint_io)(_owned_subagent, args, context)
    outcome = async_to_sync(subagent_runner.wait_subagent)(
        int(subagent_id),
        timeout_seconds=float(args.get("timeout_seconds") or subagent_runner.DEFAULT_WAIT_SECONDS),
    )
    payload: dict[str, object] = {
        "subagent_id": outcome.subagent_id,
        "status": outcome.status,
    }
    if outcome.result:
        payload["result"] = outcome.result
    if outcome.status == "running":
        payload["note"] = "仍在运行，稍后再次调用本工具收割"
    return payload


def _tool_list(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出本会话的子代理及状态。"""
    if context.session_id is None:
        return {"list": [], "total": 0}
    records = subagent_runner.list_subagents(context.session_id, user_id=context.user_id)
    return {"list": records, "total": len(records)}


def _tool_steer(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    return subagent_runner.steer_child(
        _owned_subagent(args, context), context.user_id, context.session_id,
        content=args["content"], request_id=args["request_id"],
    )


def _tool_interrupt(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """中断一个在跑的子代理。"""
    subagent_id = _owned_subagent(args, context)
    cancelled = async_to_sync(subagent_runner.interrupt_subagent)(subagent_id)
    return {
        "subagent_id": int(subagent_id),
        "interrupted": cancelled,
        "message": (
            "已发送中断" if cancelled
            else "子代理已结束或中断未生效，请查询最新状态"
        ),
    }


_ROLE_LIST = "、".join(
    f"{key}（{role.display_name}）" for key, role in sorted(BUILTIN_ROLES.items())
)


def _tool_profiles(args:Mapping[str,object],context:ToolContext)->Mapping[str,object]:
    """列出当前用户可委派的系统和个人子智能体。"""
    from src.apps.agent.services.configuration import list_profiles

    return {"list":[{key:item[key] for key in ("role_key","scope","name","description","provider_key","model_name","thinking_mode")} for item in list_profiles(context.user,only_enabled=True)]}


SUBAGENT_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(name="list_subagent_profiles",description="查询当前用户可使用的系统和个人子智能体配置。委派自定义角色前读取 role_key；停用、删除或其他用户的配置不会返回。",parameters_schema={"type":"object","properties":{},"additionalProperties":False},risk_level=RiskLevel.READ,required_permission="agent.use",category=CATEGORY,handler=_tool_profiles,plan_mode_allowed=True),
    ToolSpec(
        name="spawn_subagent",
        description=(
            "委派一个**独立子代理**去完成具体任务，可选阻塞等结果或后台运行。\n"
            "适用：可独立交付的调查、分析、开发或复核子任务；简单问题直接处理，避免重复委派。\n"
            "**task 必须自包含**——子代理看不到你们的对话历史，请写清目标、"
            "范围、必要背景、约束与完成标准（例如：对象、已有证据、允许/禁止的操作、"
            "交付什么）。\n"
            "可选角色：" + _ROLE_LIST + "。子代理权限不会高于当前会话。\n"
            "run_in_background=true 时立即返回，用 wait_subagent 收割；"
            "默认等待结果。后台启动不代表任务完成，汇总前核对状态和结果；并行任务避免修改同一对象。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "enum": ["private", "shared_read", "shared_write"], "default": "private"},
                "task": {
                    "type": "string",
                    "description": PARAMETERS["assignment"],
                    "minLength": 1,
                    "maxLength": 20000,
                },
                "role_key": {
                    "type": "string",
                    "description": PARAMETERS["role"],
                    "maxLength":100,
                    "default": "general",
                },
                "run_in_background": {
                    "type": "boolean",
                    "description": PARAMETERS["background"],
                    "default": False,
                },
                "budget_tokens": {
                    "type": "integer",
                    "description": PARAMETERS["child_tokens"],
                    "default": 0,
                    "minimum": 0,
                },
            },
            "required": ["task"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="",
        category=CATEGORY,
        timeout_seconds=int(subagent_runner.MAX_WAIT_SECONDS),
        handler=_tool_spawn,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="wait_subagent",
        description=(
            "等待后台子代理结束并收割结果摘要。仍在运行时返回当前状态，"
            "稍后再调。等待有下限（防紧轮询）。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "subagent_id": {
                    "type": "integer",
                    "description": PARAMETERS["child_id"],
                    "minimum": 1,
                },
                "timeout_seconds": {
                    "type": "integer",
                    "description": PARAMETERS["wait_limit"],
                    "default": 300,
                    "minimum": 5,
                    "maximum": 3600,
                },
            },
            "required": ["subagent_id"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="",
        category=CATEGORY,
        timeout_seconds=int(subagent_runner.MAX_WAIT_SECONDS) + 30,
        handler=_tool_wait,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="list_subagents",
        description="列出本会话派过的全部子代理及状态，用于确认哪些还在跑、哪些已完成。",
        parameters_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_list,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="steer_subagent", description="向本会话正在执行或排队的子代理补充指令。",
        parameters_schema={
            "type": "object", "additionalProperties": False,
            "properties": {
                "subagent_id": {"type": "integer", "minimum": 1},
                "content": {"type": "string", "minLength": 1, "maxLength": 20000},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "required": ["subagent_id", "content", "request_id"],
        },
        risk_level=RiskLevel.READ, required_permission="agent.use", category=CATEGORY,
        handler=_tool_steer, plan_mode_allowed=True,
    ),
    ToolSpec(
        name="interrupt_subagent",
        description="中断一个仍在运行的子代理（比如它跑偏了或卡住了）。",
        parameters_schema={
            "type": "object",
            "properties": {
                "subagent_id": {
                    "type": "integer",
                    "description": PARAMETERS["interrupt_id"],
                    "minimum": 1,
                },
            },
            "required": ["subagent_id"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_interrupt,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "MODULE_ID", "SUBAGENT_TOOLS"]
