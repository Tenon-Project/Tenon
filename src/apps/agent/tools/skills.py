"""个人技能创建与当前运行的技能选择工具。"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.agent.models import AgentSkill, AgentToolCall, ToolCallStatus
from src.apps.agent.security.sanitizer import sanitize_text
from src.apps.agent.serializers import AgentSkillCreateSerializer
from src.apps.agent.services import extensions
from src.apps.agent.services import skills as service
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
from src.apps.user_manager.models import User

MODULE_ID = "host.skills"


def _list(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """只发现当前用户有权使用的技能元数据。"""
    if not isinstance(context.user, User) or context.user.pk != context.user_id:
        raise PermissionError("缺少最终用户身份")
    query = str(args.get("query") or "").casefold()
    records = [record for record in extensions.available_skills(context.user) if not query or query in (record.display_name + " " + record.skill_key + " " + record.description).casefold()]
    offset, limit = int(args.get("offset", 0)), int(args.get("limit", 20))
    return {"skills": [{**service.skill_payload(record), "description": record.description[:300]} for record in records[offset:offset + limit]], "total": len(records), "next_offset": offset + limit if offset + limit < len(records) else None}


def _load(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取实际技能内容并激活当前会话选择。"""
    return service.load_skill(context, str(args["skill_id"]))


def _unload(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """取消当前技能，不改变账号本身的权限。"""
    return service.unload_skill(context)


def _evidence(context: ToolContext, names: list[str]) -> list[int]:
    if not names:
        return []
    if not context.run_id or not context.session_id:
        raise ValueError("流程依据必须来自当前会话的运行记录")
    calls = AgentToolCall.objects.filter(
        user_id=context.user_id, session_id=context.session_id, run_id=context.run_id,
        run__session_id=context.session_id, session__user_id=context.user_id,
        status=ToolCallStatus.COMPLETED, tool_name__in=names,
    ).order_by("pk").values_list("pk", "tool_name", "result_redacted")
    matched = []
    for pk, name, result in calls.iterator():
        if name != names[len(matched)] or not isinstance(result, dict):
            continue
        if result.get("error") or result.get("success") is False or result.get("ok") is False:
            continue
        if str(result.get("status", "")).lower() in {
            "queued", "pending", "running", "waiting_approval", "failed", "cancelled", "denied", "timeout",
        }:
            continue
        matched.append(pk)
        if len(matched) == len(names):
            return matched
    raise ValueError("当前运行缺少对应的成功调用，请核对执行顺序和最终结果")


def _create(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """创建个人范围技能，不提供全局或 owner 参数。"""
    if not isinstance(context.user, User) or context.user.pk != context.user_id:
        raise PermissionError("缺少最终用户身份")
    evidence = _evidence(context, args.get("evidence_tools", []))
    for field in ("instructions", "description", "display_name", "name"):
        value = args.get(field, "")
        if sanitize_text(value) != value:
            raise ValueError("请先将技能中的凭据替换为参数引用")
    serializer = AgentSkillCreateSerializer(data={"scope": "user", "skill_key": args["name"], "display_name": args.get("display_name") or args["name"], "description": args.get("description", ""), "prompt_template": args["instructions"], "allowed_tools": args.get("allowed_tools", []), "idempotency_key": args["idempotency_key"]})
    serializer.is_valid(raise_exception=True)
    payload = dict(serializer.validated_data)
    if evidence:
        payload["procedure_source"] = {"run_id": context.run_id, "tool_call_ids": evidence}
    record = extensions.create_extension(context.user, "skill", payload)
    if not isinstance(record, AgentSkill):
        raise ValueError("技能类型无效")
    return {**service.skill_payload(record), "created": True}


SKILL_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(name="list_skills", description="查询当前用户可用的个人和全局技能。先发现技能，再用 load_skill 读取正文；此工具不执行技能。", parameters_schema={"type": "object", "properties": {"query": {"type": "string", "maxLength": 100}, "offset": {"type": "integer", "minimum": 0, "maximum": 10000}, "limit": {"type": "integer", "minimum": 1, "maximum": 50}}, "additionalProperties": False}, risk_level=RiskLevel.READ, required_permission="agent.use", category="skills", handler=_list),
    ToolSpec(name="load_skill", description="读取有权技能的当前指令并在当前会话中选择它。skill_id 来自技能目录；工具范围与账号、档位和父代理权限取交集。", parameters_schema={"type": "object", "properties": {"skill_id": {"type": "integer", "minimum": 1}}, "required": ["skill_id"], "additionalProperties": False}, risk_level=RiskLevel.READ, required_permission="agent.use", category="skills", handler=_load),
    ToolSpec(name="unload_skill", description="取消当前会话的技能选择，停止应用技能指令，恢复本来已有的工具范围。", parameters_schema={"type": "object", "properties": {}, "additionalProperties": False}, risk_level=RiskLevel.READ, required_permission="agent.use", category="skills", handler=_unload),
    ToolSpec(name="create_skill", description="将可复用的工作方法保存为自己的 Skill。只保存指令和工具范围，不读写面板文件，也不执行脚本；不创建全局技能。", parameters_schema={"type": "object", "properties": {"name": {"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,99}$"}, "display_name": {"type": "string", "maxLength": 200}, "description": {"type": "string", "maxLength": 4000}, "instructions": {"type": "string", "minLength": 1, "maxLength": 32000}, "evidence_tools": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 100}, "minItems": 1}, "allowed_tools": {"type": "array", "items": {"type": "string"}, "maxItems": 100}, "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128}}, "required": ["name", "instructions", "idempotency_key"], "additionalProperties": False}, risk_level=RiskLevel.WRITE, required_permission="agent.use", category="skills", handler=_create),
)
