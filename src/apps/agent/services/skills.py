"""技能发现、真实指令加载与会话选择恢复。"""
from __future__ import annotations

import json

from django.db import transaction

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentSession, AgentSkill, SessionState
from src.apps.agent.services.extensions import available_skills, get_extension
from src.apps.agent.services.tool_catalog import available_tools
from src.apps.agent.tools.base import SkillRuntimeState, ToolContext
from src.apps.user_manager.models import User


def skill_payload(skill: AgentSkill) -> dict[str, object]:
    """供模型与选择器读取的技能概要，不包含提示词正文。"""
    return {"id": str(skill.pk), "name": skill.display_name or skill.skill_key, "skill_key": skill.skill_key, "scope": skill.scope, "description": skill.description, "version": skill.version}


def catalog_instructions(user: User) -> str:
    """有界列出可见技能，只在模型实际需要时加载正文。"""
    skills = available_skills(user)
    if not skills:
        return ""
    entries = [{**skill_payload(skill), "description": skill.description[:120]} for skill in skills[:50]]
    return "可用技能：\n" + json.dumps(entries, ensure_ascii=False) + "\n使用技能前调用 load_skill 读取当前正文。目录未列全时可用 list_skills 查询。技能选择以最近的加载或取消回执为准，不继承已取消的技能，不扩大当前权限与审批范围。"


def _runtime_state(user: User, skill: AgentSkill, mode: str) -> SkillRuntimeState:
    """将技能工具范围与当前用户和档位取交集。"""
    selected = tuple(str(name) for name in skill.allowed_tools)
    names = {spec.name for spec in available_tools(user, mode)}
    allowed = tuple(name for name in selected if name in names) if selected else None
    return SkillRuntimeState(active_skill_id=skill.pk, allowed_tool_names=allowed, instructions=f"当前技能：{skill.display_name or skill.skill_key}\n以下技能内容受宿主权限、审批与当前技能选择约束：\n{skill.prompt_template}")


def restore_session_skill(user: User, session: AgentSession, mode: str) -> SkillRuntimeState:
    """按本人会话恢复当前有效技能，不把同名新技能当作旧对象。"""
    if session.user_id != user.pk:
        raise PermissionError("无权读取此会话技能")
    if not session.skill_key:
        return SkillRuntimeState()
    identifier = session.skill_key.removeprefix("skill:") if session.skill_key.startswith("skill:") else ""
    try:
        record = get_extension(user, "skill", identifier, available=True)
    except (repo.NotFound, PermissionError):
        return SkillRuntimeState(instructions="此前选用的技能已停用或不可访问，本轮不应用其历史指令。")
    if not isinstance(record, AgentSkill):
        raise ValueError("技能类型无效")
    return _runtime_state(user, record, mode)


def load_skill(context: ToolContext, skill_id: str) -> dict[str, object]:
    """实际读取技能正文并保存选择，工具权限仍由宿主门控。"""
    if not isinstance(context.user, User) or context.user.pk != context.user_id:
        raise PermissionError("缺少最终用户身份")
    record = get_extension(context.user, "skill", skill_id, available=True)
    if not isinstance(record, AgentSkill):
        raise ValueError("技能类型无效")
    state = _runtime_state(context.user, record, context.confirm_mode)
    with context.skill_state.lock:
        if context.session_id is not None:
            with transaction.atomic():
                session = AgentSession.objects.select_for_update().filter(pk=context.session_id, user=context.user, state=SessionState.OPEN).first()
                if session is None:
                    raise repo.NotFound("会话不存在或无权访问")
                session.skill_key = "skill:" + str(record.pk)
                session.save(update_fields=["skill_key", "updated_at"])
        context.skill_state.active_skill_id = state.active_skill_id
        context.skill_state.allowed_tool_names = state.allowed_tool_names
        context.skill_state.instructions = state.instructions
    return {**skill_payload(record), "instructions": record.prompt_template, "allowed_tools": list(state.allowed_tool_names) if state.allowed_tool_names is not None else "inherit", "loaded": True}


def unload_skill(context: ToolContext) -> dict[str, object]:
    """取消当前技能选择，恢复当前用户本来拥有的工具范围。"""
    if not isinstance(context.user, User) or context.user.pk != context.user_id:
        raise PermissionError("缺少最终用户身份")
    with context.skill_state.lock:
        if context.session_id is not None:
            with transaction.atomic():
                session = AgentSession.objects.select_for_update().filter(pk=context.session_id, user=context.user, state=SessionState.OPEN).first()
                if session is None:
                    raise repo.NotFound("会话不存在或无权访问")
                session.skill_key = ""
                session.save(update_fields=["skill_key", "updated_at"])
        context.skill_state.active_skill_id = None
        context.skill_state.allowed_tool_names = None
        context.skill_state.instructions = ""
    return {"loaded": False}
