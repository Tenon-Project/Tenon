"""根据本轮权限、角色和可用工具组装模型指令。"""
from __future__ import annotations

import json

from src.apps.agent import prompt_templates as templates
from src.apps.agent.tools.base import SKILL_CONTROL_TOOLS
from src.apps.agent.tools.modes import PermissionMode


STABLE_RULES = templates.SYSTEM + "\n\n" + templates.EXECUTION
STABLE_RULES_PLAN = templates.SYSTEM + "\n\n" + templates.PLANNING
STABLE_RULES_READ_ONLY = templates.SYSTEM + "\n\n" + templates.READ_ONLY

MODE_DESCRIPTIONS = {mode: templates.TEXT[mode] for mode in PermissionMode.ALL}
_MODE_RULES = {
    PermissionMode.READ_ONLY: STABLE_RULES_READ_ONLY,
    PermissionMode.PLAN: STABLE_RULES_PLAN,
    PermissionMode.ACCEPT_EDITS: STABLE_RULES,
    PermissionMode.FULL_ACCESS: STABLE_RULES,
}
_SEPARATOR = "\n\n---\n\n"


def _capability_instructions(profile, names):
    if profile.discovery_enabled:
        yield templates.DISCOVERY
    if {"update_plan", "read_plan"} <= names:
        yield templates.COORDINATION
    if "create_skill" in names and not profile.role_prompt and profile.mode in PermissionMode.WRITE_ALLOWED:
        yield templates.SYNTHESIS
    if "ask_user" in names:
        yield templates.QUESTIONS
    if "spawn_subagent" in names and not profile.role_prompt:
        yield templates.DELEGATION
    if names.intersection({"command_status", "task_output", "dev_result", "maintenance_detail", "panel_operation_status"}):
        yield templates.OPERATIONS
    if names.intersection({"workspace_read", "dev_file_read", "panel_read_file", "file_inspect"}):
        yield templates.WORKSPACE


def _data(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def render_system_prompt(profile) -> str:
    mode = profile.mode if profile.mode in _MODE_RULES else PermissionMode.READ_ONLY
    names = set(profile.tool_catalog or ())
    with profile.skill_state.lock:
        selected = profile.skill_state.allowed_tool_names
        skill = profile.skill_state.instructions
    if selected is not None:
        names.intersection_update(set(selected) | SKILL_CONTROL_TOOLS)
    parts = [_MODE_RULES[mode]]
    if profile.role_prompt:
        parts.append(templates.TEXT["assignment"] + "\n" + profile.role_prompt.strip())
    parts.extend(_capability_instructions(profile, names))
    parts.append(templates.SESSION.format(
        language=_data(profile.language or "zh-CN"), mode=mode, description=MODE_DESCRIPTIONS[mode],
    ))
    if profile.configuration_instructions:
        parts.append(profile.configuration_instructions)
    if profile.persona_instructions:
        parts.append(profile.persona_instructions)
    if profile.skill_catalog and "load_skill" in names:
        parts.append(profile.skill_catalog)
    if skill:
        parts.append(skill)
    runtime = [templates.RUNTIME.format(
        username=_data(profile.username or "unknown"),
        account=templates.TEXT["admin" if profile.is_superuser else "member"],
        nodes=len(profile.allowed_nodes), tools=len(names) if profile.tool_catalog is not None else profile.tool_count,
    )]
    if profile.pending_answers:
        runtime.extend((templates.TEXT["answers"], _data(profile.pending_answers)))
    if profile.steering_seq:
        runtime.append(templates.STEERING)
    parts.append("\n".join(runtime))
    return _SEPARATOR.join(parts)


def stable_prefix_length(prompt: str) -> int:
    index = prompt.find(_SEPARATOR)
    return index + len(_SEPARATOR) if index >= 0 else 0
