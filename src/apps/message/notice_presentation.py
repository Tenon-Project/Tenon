"""已安装插件历史消息的纯数据格式化展示规则。

数据库中存储的标题与正文始终是权威来源。规则仅按字面量将正文拆分为带类型的字段，
不允许提供 HTML、链接、权限、代码或正则。无法识别或存在歧义的文本始终回退显示完整原文。
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_OWNER = re.compile(r"[a-z][a-z0-9_.-]{0,99}")
_ICON = re.compile(r"mdi-[a-z0-9-]{1,64}")
_UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
_DECIMAL = re.compile(r"(?:[-+]?\d+(?:\.\d+)?|\?)", re.ASCII)
_LOCALES = frozenset(("zh-CN", "zh-TW", "en", "ja"))


def _plain(value: object, limit: int) -> bool:
    """检查值是否为非空、长度合规且不含控制字符的纯文本字符串。

    Args:
        value: 待检查的值。
        limit: 允许的最大字符长度。

    Returns:
        符合纯文本约束时返回 ``True``，否则返回 ``False``。
    """
    return isinstance(value, str) and 0 < len(value) <= limit and not any(
        ord(char) < 32 for char in value
    )


def _split_rule(body: str, title: str, rule: object) -> dict[str, Any] | None:
    """尝试使用单条清单规则将消息正文拆分为带类型的结构化字段。

    Args:
        body: 原始消息正文文本。
        title: 原始消息标题文本。
        rule: 来自插件清单的候选规则映射。

    Returns:
        包含剩余 ``body`` 和提取出的 ``facts`` 的字典，不匹配时返回 ``None``。
    """
    if not isinstance(rule, Mapping) or set(rule) - {"title", "prefix", "fields", "require_end"}:
        return None
    if "title" in rule and (not _plain(rule["title"], 200) or rule["title"] != title):
        return None
    prefix = rule.get("prefix")
    fields = rule.get("fields")
    require_end = rule.get("require_end", False)
    if (not _plain(prefix, 200) or not body.startswith(prefix) or
            not isinstance(fields, list) or not 1 <= len(fields) <= 8 or
            not isinstance(require_end, bool)):
        return None
    rest = body[len(prefix):]
    facts = []
    for field in fields:
        if not isinstance(field, Mapping) or set(field) - {"kind", "until", "labels", "unit"}:
            return None
        delimiter = field.get("until")
        kind = field.get("kind")
        labels = field.get("labels")
        unit = field.get("unit", "")
        if (not _plain(delimiter, 200) or not isinstance(labels, Mapping) or
                not labels or not set(labels) <= _LOCALES or
                not all(_plain(label, 100) for label in labels.values()) or
                not isinstance(unit, str) or (unit and not _plain(unit, 40))):
            return None
        value, matched, rest = rest.partition(delimiter)
        if not matched or not _plain(value, 4096):
            return None
        if kind == "uuid":
            valid = _UUID.fullmatch(value)
        elif kind == "decimal_or_unknown":
            valid = len(value) <= 64 and _DECIMAL.fullmatch(value)
        elif kind == "line":
            valid = bool(value.strip())
        else:
            return None
        if not valid:
            return None
        facts.append({"labels": dict(labels), "value": value + unit})
    if require_end and rest:
        return None
    return {"body": rest, "facts": facts}


def format_plugin_notice(message: Mapping[str, Any], manifest: object, owner: str) -> dict[str, Any] | None:
    """使用插件清单中的展示配置将插件通知格式化为结构化详情。

    Args:
        message: 序列化后的消息映射。
        manifest: 插件清单映射。
        owner: 消息所属的预期插件 ID。

    Returns:
        包含 ``body``、``facts`` 与 ``icon`` 的格式化字典，不匹配时返回 ``None``。
    """
    if (not isinstance(manifest, Mapping) or not _OWNER.fullmatch(owner) or
            manifest.get("id") != owner or message.get("source") != "plugin:" + owner):
        return None
    profile = manifest.get("notice_presentation")
    if not isinstance(profile, Mapping) or set(profile) != {"icon", "rules"}:
        return None
    icon, rules = profile["icon"], profile["rules"]
    body, title = message.get("content"), message.get("title")
    if (not isinstance(icon, str) or not _ICON.fullmatch(icon) or
            not isinstance(rules, list) or not 1 <= len(rules) <= 12 or
            not isinstance(body, str) or len(body) > 50_000 or not isinstance(title, str)):
        return None
    for rule in rules:
        result = _split_rule(body, title, rule)
        if result is not None:
            return {**result, "icon": icon}
    return None


def decorate_plugin_notice(message: dict[str, Any]) -> dict[str, Any]:
    """当插件展示规则匹配时，向序列化消息附加 ``noticePresentation`` 字段。

    Args:
        message: 可变的序列化消息字典。

    Returns:
        原消息字典；若命中有效规则则已附带 ``noticePresentation``。
    """
    source = message.get("source", "")
    if not isinstance(source, str) or not source.startswith("plugin:"):
        return message
    owner = source.removeprefix("plugin:")
    if not _OWNER.fullmatch(owner):
        return message
    from src.apps.plugin.models import Plugin
    manifest = Plugin.objects.filter(
        name=owner, validation_status="valid", status__in=("enabled", "disabled"),
    ).values_list("manifest", flat=True).first()
    formatted = format_plugin_notice(message, manifest, owner)
    if formatted is not None:
        message["noticePresentation"] = formatted
    return message
