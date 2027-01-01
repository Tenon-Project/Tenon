"""Agent 个性化设置：归属、校验与提示词注入文案。

个性化设置是「每用户一行」的低敏偏好：回答风格注入系统提示词的运行时段
（见 `prompts.py` 的分层说明），悬浮按钮显隐等界面偏好由前端读取。写入永远
来自当前请求用户，不存在跨用户读写路径；`user` 唯一约束兜底并发首建。

为什么全默认时 `build_persona_instructions` 必须返回空串：系统提示词按
前缀缓存优化分层，任何字节变化都会让该用户当轮缓存失效——默认态必须与
未开启个性化时逐字节一致。
"""
from __future__ import annotations

from src.apps.agent import prompt_templates as templates

from typing import Mapping

from django.db import IntegrityError
from django.utils import timezone
from rest_framework import serializers

from src.apps.agent.models import (
    AGENT_BASE_STYLES,
    AGENT_BASE_STYLE_DEFAULT,
    AGENT_HEADER_LIST_STYLES,
    AGENT_PREFERENCE_LEVEL_DEFAULT,
    AGENT_PREFERENCE_LEVELS,
    AgentUserPreference,
)
from src.apps.agent.services.planning import require_agent_user
from src.apps.user_manager.models import User
from src.util.drf_serializers import RejectUnknownFieldsMixin
from src.util.logger import Log


class AgentPreferenceSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """个性化设置的全量载荷。

    PUT 语义是全量替换：全部字段必填，不接受默认回退——部分字段的
    局部载荷会把未携带的项静默重置成默认值，这是设置类接口的经典事故。
    """

    base_style=serializers.ChoiceField(choices=AGENT_BASE_STYLES)
    warmth=serializers.ChoiceField(choices=AGENT_PREFERENCE_LEVELS)
    enthusiasm=serializers.ChoiceField(choices=AGENT_PREFERENCE_LEVELS)
    emoji_usage=serializers.ChoiceField(choices=AGENT_PREFERENCE_LEVELS)
    visual_answers=serializers.ChoiceField(choices=AGENT_PREFERENCE_LEVELS)
    headers_lists=serializers.ChoiceField(choices=AGENT_HEADER_LIST_STYLES)
    custom_instructions=serializers.CharField(max_length=2000,allow_blank=True,trim_whitespace=False)
    show_dock=serializers.BooleanField()


#: 各基础风格对应的提示词行；`default` 不附加，键集合与模型 choices 对齐。
BASE_STYLE_PROMPTS:dict[str,str]={
    "professional": templates.TEXT["professional"],
    "friendly": templates.TEXT["friendly"],
    "blunt": templates.TEXT["blunt"],
    "whimsical": templates.TEXT["whimsical"],
    "efficient": templates.TEXT["efficient"],
    "sarcastic": templates.TEXT["sarcastic"],
}

#: 三档强度各自的提示词行；`default` 不附加。键是（字段名，取值）。
LEVEL_PROMPTS:dict[tuple[str,str],str]={
    ("warmth","enhanced"): templates.TEXT["warmth_enhanced"],
    ("warmth","reduced"): templates.TEXT["warmth_reduced"],
    ("enthusiasm","enhanced"): templates.TEXT["enthusiasm_enhanced"],
    ("enthusiasm","reduced"): templates.TEXT["enthusiasm_reduced"],
    ("emoji_usage","enhanced"): templates.TEXT["emoji_usage_enhanced"],
    ("emoji_usage","reduced"): templates.TEXT["emoji_usage_reduced"],
    ("visual_answers","enhanced"): templates.TEXT["visual_answers_enhanced"],
    ("visual_answers","reduced"): templates.TEXT["visual_answers_reduced"],
    ("headers_lists","concise"): templates.TEXT["headers_lists_concise"],
}

#: 强度类字段清单（不含基础风格与自定义指令）。
LEVEL_FIELDS:tuple[str,...]=("warmth","enthusiasm","emoji_usage","visual_answers","headers_lists")


def get_for_user(user:User)->AgentUserPreference:
    """取得当前用户的偏好行，首访自动创建默认行。

    并发首建说明：`get_or_create` 在双开标签页/多设备同时首访时，两请求
    可能同时查不到行再同时 create——唯一约束保证库里只落一行，但败方的
    create 会抛 `IntegrityError`（Django 官方文档明确承认此竞态语义）。
    这里兜底重取，把竞态收敛成「读到对方建好的行」，不向接口泄漏 500。

    Args:
        user: 当前请求用户。

    Returns:
        AgentUserPreference：该用户的偏好行（可能是新建的默认行）。
    """
    require_agent_user(user)
    try:
        record,_created=AgentUserPreference.objects.get_or_create(user=user)
    except IntegrityError:
        record=AgentUserPreference.objects.get(user=user)
    return record


def preference_payload(record:AgentUserPreference)->dict[str,object]:
    """公开偏好字段，不暴露内部主键与时间戳。

    Args:
        record: 偏好行。

    Returns:
        dict[str, object]：序列化后的偏好载荷（与 `AgentPreferenceSerializer` 字段一致）。
    """
    return {
        "base_style":record.base_style,
        "warmth":record.warmth,
        "enthusiasm":record.enthusiasm,
        "emoji_usage":record.emoji_usage,
        "visual_answers":record.visual_answers,
        "headers_lists":record.headers_lists,
        "custom_instructions":record.custom_instructions,
        "show_dock":record.show_dock,
    }


def _audit(user:User,record:AgentUserPreference)->None:
    """提交后发布变更摘要，不把自定义指令原文写进全局审计。"""
    from src.apps.core.audit.publisher import default_audit_publisher

    default_audit_publisher.write(
        action_id="agent.config.change",
        actor=user,
        payload={"kind":"user_preference","scope":"user","version":record.pk},
        target_type="user_preference",
        target_id=str(record.pk),
        content_params={"kind":"user_preference","scope":"user"},
    )


def update_for_user(user:User,payload:Mapping[str,object])->dict[str,object]:
    """全量保存当前用户的偏好；同值重复提交不产生副作用（幂等）。

    Args:
        user: 当前请求用户。
        payload: 已进入视图校验链路的请求体；此处再做一次全字段白名单校验。

    Returns:
        dict[str, object]：保存后的完整偏好载荷。

    Raises:
        rest_framework.exceptions.ValidationError: 字段缺失、枚举非法或自定义指令超长时抛出。
    """
    serializer=AgentPreferenceSerializer(data=dict(payload));serializer.is_valid(raise_exception=True)
    data=serializer.validated_data
    record=get_for_user(user)
    before=preference_payload(record)
    AgentUserPreference.objects.filter(pk=record.pk).update(
        base_style=str(data["base_style"]),
        warmth=str(data["warmth"]),
        enthusiasm=str(data["enthusiasm"]),
        emoji_usage=str(data["emoji_usage"]),
        visual_answers=str(data["visual_answers"]),
        headers_lists=str(data["headers_lists"]),
        custom_instructions=str(data["custom_instructions"]),
        show_dock=bool(data["show_dock"]),
        updated_at=timezone.now(),
    )
    record.refresh_from_db()
    # 只读默认行的用户不该在审计里刷存在感：同值重放直接返回，不记变更。
    if before!=preference_payload(record):
        _audit(user,record)
        Log.info(f"[Agent] 用户 {user.pk} 更新个性化设置")
    return preference_payload(record)


def build_persona_instructions(user:User)->str:
    """把非默认个性化设置合成注入系统提示词的短段。

    只读不写：本函数在每次聊天运行时都会被调用，缺行按默认处理，
    绝不在这里 `get_or_create`——提示词构建路径不应产生数据库写入。

    Args:
        user: 会话所属用户。

    Returns:
        str：个性化指令段；全默认（含无行）返回空串，提示词保持逐字节不变。
    """
    require_agent_user(user)
    record=AgentUserPreference.objects.filter(user=user).first()
    if record is None:
        return ""
    lines: list[str] = []
    style_prompt=BASE_STYLE_PROMPTS.get(record.base_style,"")
    if style_prompt:
        lines.append(f"- {style_prompt}.")
    for field_name,value in (
        ("warmth",record.warmth),
        ("enthusiasm",record.enthusiasm),
        ("emoji_usage",record.emoji_usage),
        ("visual_answers",record.visual_answers),
        ("headers_lists",record.headers_lists),
    ):
        level_prompt=LEVEL_PROMPTS.get((field_name,value),"")
        if level_prompt:
            lines.append(f"- {level_prompt}.")
    custom=record.custom_instructions.strip()
    if custom:
        lines.append(templates.TEXT["custom"]+"\n"+custom)
    if not lines:
        return ""
    return templates.TEXT["preferences"]+"\n"+"\n".join(lines)


__all__=[
    "AGENT_BASE_STYLE_DEFAULT",
    "AGENT_PREFERENCE_LEVEL_DEFAULT",
    "AgentPreferenceSerializer",
    "build_persona_instructions",
    "get_for_user",
    "preference_payload",
    "update_for_user",
]
