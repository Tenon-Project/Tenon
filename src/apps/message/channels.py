"""消息发送渠道注册与插件 Hook 适配。"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Any, Iterable

from django.apps import apps
from django.utils import timezone

from src.util.logger import Log


SITE_CHANNEL_ID = "site"
EMAIL_CHANNEL_ID = "email"
MESSAGE_CHANNEL_HOOK = "message_channel"
LEGACY_SMS_CHANNEL_ID = "SMS"
ALIYUN_SMS_CHANNEL_ID = "aliyun_sms"

_CHANNEL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")


class MessageChannelDeliveryError(RuntimeError):
    """消息渠道发送失败异常。"""


@dataclass(frozen=True)
class MessageRecipientSnapshot:
    """传递给插件投递载荷的收件人联系信息不可变快照。"""

    id: int
    username: str
    real_name: str
    email: str
    display_name: str
    phone: str = ""


@dataclass(frozen=True)
class MessageChannelDefinition:
    """描述内置或插件提供的消息投递渠道元数据。"""

    id: str
    name: str
    plugin_id: str = ""
    description: str = ""
    enabled: bool = True
    configured: bool = True
    order: int = 100
    icon: str = "mdi-bell-outline"
    requires_phone: bool = False

    def to_option(self) -> dict:
        """将当前渠道定义转换为前端选择器选项字典。

        Returns:
            适用于系统设置与消息编写页面的选项字典。
        """
        option = {
            "title": self.name,
            "label": self.name,
            "value": self.id,
            "plugin_id": self.plugin_id,
            "description": self.description,
            "enabled": self.enabled,
            "configured": self.configured,
            "icon": self.icon,
            "requires_phone": self.requires_phone,
        }
        if not self.enabled:
            option["disabled"] = True
            option["disabled_reason"] = "渠道已禁用"
        elif not self.configured:
            option["disabled"] = True
            option["disabled_reason"] = "渠道未完成配置"
        return option


def builtin_message_channels() -> list[MessageChannelDefinition]:
    """返回内置消息渠道列表，其中邮件渠道状态反映真实可用性。

    邮件渠道的 ``configured`` 必须反映真实可用链路：存在已启用且已配置的邮件渠道插件，
    或宿主 SMTP 已配置。历史实现固定 ``configured=True``，SMTP 未配置时每条通知都会入队
    执行失败并积压死信。

    Returns:
        内置 ``MessageChannelDefinition`` 对象列表。
    """
    email_configured = get_enabled_smtp_plugin_id() is not None
    if not email_configured:
        email_configured = bool(apps.get_app_config("setting").get_config().message.email_host)
    return [
        MessageChannelDefinition(
            id=SITE_CHANNEL_ID,
            name="站内信",
            description="写入系统站内信并通过实时通道推送未读数。",
            order=10,
            icon="mdi-email-outline",
        ),
        MessageChannelDefinition(
            id=EMAIL_CHANNEL_ID,
            name="邮件",
            description="使用系统 SMTP 设置发送邮件通知。",
            order=20,
            icon="mdi-email-fast-outline",
            configured=email_configured,
        ),
    ]


def normalize_message_channel_ids(raw_value: Any, *, external_only: bool = False) -> list[str]:
    """兼容旧单选值并归一化为渠道 ID 列表。

    Args:
        raw_value: 原始渠道配置值（字符串、集合或 ``None``）。
        external_only: 是否排除内置站内信渠道。

    Returns:
        去重并归一化后的渠道 ID 列表。
    """
    if raw_value is None:
        values: list[Any] = [SITE_CHANNEL_ID, EMAIL_CHANNEL_ID]
    elif isinstance(raw_value, str):
        raw = raw_value.strip()
        if raw in ("", "none"):
            values = []
        elif raw == EMAIL_CHANNEL_ID:
            values = [SITE_CHANNEL_ID, EMAIL_CHANNEL_ID]
        elif raw == LEGACY_SMS_CHANNEL_ID:
            values = [ALIYUN_SMS_CHANNEL_ID]
        else:
            values = [raw]
    elif isinstance(raw_value, (list, tuple, set)):
        values = list(raw_value)
    else:
        values = [raw_value]

    normalized: list[str] = []
    for value in values:
        channel_id = str(value or "").strip()
        if not channel_id or channel_id == "none":
            continue
        if channel_id == LEGACY_SMS_CHANNEL_ID:
            channel_id = ALIYUN_SMS_CHANNEL_ID
        if external_only and channel_id == SITE_CHANNEL_ID:
            continue
        if channel_id not in normalized:
            normalized.append(channel_id)
    return normalized


def _is_enabled_plugin(plugin_id: str) -> bool:
    """检查指定插件是否存在且处于启用状态。

    Args:
        plugin_id: 待检查的插件标识。

    Returns:
        在数据库中处于启用状态时返回 ``True``，否则返回 ``False``。
    """
    try:
        from src.apps.plugin.models import Plugin

        return Plugin.objects.filter(name=plugin_id, status="enabled").exists()
    except Exception:
        return False


def _normalize_plugin_channel(plugin_id: str, payload: Any) -> MessageChannelDefinition | None:
    """校验并将插件 Hook 响应转换为消息渠道定义对象。

    Args:
        plugin_id: 提供该渠道的插件标识。
        payload: 插件 ``describe`` Hook 返回的原始字典。

    Returns:
        归一化后的 ``MessageChannelDefinition``，若非法或与内置渠道冲突则返回 ``None``。
    """
    if not isinstance(payload, dict):
        return None
    channel_id = str(payload.get("id") or "").strip()
    if not channel_id or not _CHANNEL_ID_RE.match(channel_id):
        Log.warning(f"插件 {plugin_id} 返回了无效消息渠道 ID: {channel_id}")
        return None
    if channel_id in {SITE_CHANNEL_ID, EMAIL_CHANNEL_ID}:
        Log.warning(f"插件 {plugin_id} 消息渠道 ID 与内置渠道冲突: {channel_id}")
        return None
    name = str(payload.get("name") or payload.get("title") or channel_id).strip()
    return MessageChannelDefinition(
        id=channel_id,
        name=name or channel_id,
        plugin_id=plugin_id,
        description=str(payload.get("description") or ""),
        enabled=bool(payload.get("enabled", True)),
        configured=bool(payload.get("configured", True)),
        order=int(payload.get("order") or 100),
        icon=str(payload.get("icon") or "mdi-bell-outline"),
        requires_phone=bool(payload.get("requires_phone", channel_id in {ALIYUN_SMS_CHANNEL_ID, "wecom"})),
    )


def _discover_plugin_message_channels() -> list[MessageChannelDefinition]:
    """发现当前已启用插件所声明的全部消息渠道。

    Returns:
        来自插件的有效 ``MessageChannelDefinition`` 实例列表。
    """
    try:
        from src.apps.plugin.core.registry import PluginRegistry
    except Exception:
        return []

    registry = PluginRegistry()
    discovered: list[MessageChannelDefinition] = []
    hooks = registry.get_all_plugin_hooks()
    for plugin_id, plugin_hooks in hooks.items():
        if MESSAGE_CHANNEL_HOOK not in plugin_hooks:
            continue
        if not _is_enabled_plugin(plugin_id):
            continue
        try:
            payload = registry.trigger_plugin_hook(
                "system",
                plugin_id,
                MESSAGE_CHANNEL_HOOK,
                {"action": "describe"},
            )
        except Exception as exc:
            Log.warning(f"读取插件 {plugin_id} 消息渠道定义失败: {exc}")
            continue
        channel = _normalize_plugin_channel(plugin_id, payload)
        if channel is not None:
            discovered.append(channel)
    return discovered


def get_enabled_smtp_plugin_id() -> str | None:
    """检测是否存在已启用且已配置的 SMTP 消息渠道插件（如 ``message-smtp``）。

    Returns:
        找到时返回插件 ID 字符串，否则返回 ``None``。
    """
    try:
        from src.apps.plugin.core.registry import PluginRegistry
    except Exception:
        return None
    registry = PluginRegistry()
    for plugin_id, plugin_hooks in registry.get_all_plugin_hooks().items():
        if MESSAGE_CHANNEL_HOOK not in plugin_hooks:
            continue
        if not _is_enabled_plugin(plugin_id):
            continue
        try:
            payload = registry.trigger_plugin_hook(
                "system",
                plugin_id,
                MESSAGE_CHANNEL_HOOK,
                {"action": "describe"},
            )
        except Exception:
            continue
        if (
            isinstance(payload, dict)
            and str(payload.get("id") or "").strip() == EMAIL_CHANNEL_ID
            and bool(payload.get("enabled", True))
            and bool(payload.get("configured", False))
        ):
            return plugin_id
    return None


def get_registered_message_channels(*, include_unconfigured: bool = True) -> list[MessageChannelDefinition]:
    """返回所有已注册的内置与插件消息渠道，并按展示顺序排列。

    Args:
        include_unconfigured: 是否包含已禁用或未完成配置的渠道。

    Returns:
        去重并排序后的 ``MessageChannelDefinition`` 对象列表。
    """
    channels: list[MessageChannelDefinition] = []
    seen: set[str] = set()
    for channel in [*builtin_message_channels(), *_discover_plugin_message_channels()]:
        if channel.id in seen:
            Log.warning(f"消息渠道 ID 重复，已忽略: {channel.id}")
            continue
        if not include_unconfigured and (not channel.enabled or not channel.configured):
            continue
        seen.add(channel.id)
        channels.append(channel)
    channels.sort(key=lambda item: (item.order, item.name, item.id))
    return channels


def get_message_channel_options() -> list[dict]:
    """返回适用于前端展示的所有已注册渠道选项字典列表。

    Returns:
        由 ``MessageChannelDefinition.to_option()`` 生成的选项字典列表。
    """
    return [channel.to_option() for channel in get_registered_message_channels()]


def is_phone_binding_enabled() -> bool:
    """仅当存在已启用且声明需要手机号的外部消息渠道插件（如短信/企业微信）时启用手机号绑定。

    Returns:
        至少存在一个需要手机号的已启用插件渠道时返回 ``True``。
    """
    return any(
        channel.enabled and channel.requires_phone
        for channel in _discover_plugin_message_channels()
    )


def get_available_message_channel_ids(*, deliverable_only: bool = False) -> set[str]:
    """返回已注册的消息渠道 ID 集合。

    Args:
        deliverable_only: 是否仅返回已启用且已完成配置的渠道。

    Returns:
        可用渠道 ID 字符串集合。
    """
    return {
        channel.id
        for channel in get_registered_message_channels(include_unconfigured=not deliverable_only)
        if not deliverable_only or (channel.enabled and channel.configured)
    }


def selected_message_channel_ids(*, external_only: bool = False, deliverable_only: bool = False) -> list[str]:
    """返回系统配置中已选中且当前可用的消息渠道 ID 列表。

    Args:
        external_only: 是否排除内置站内信渠道。
        deliverable_only: 是否仅返回已启用且已完成配置的渠道。

    Returns:
        当前生效的已选渠道 ID 列表。
    """
    config = apps.get_app_config("setting").get_config()
    selected = normalize_message_channel_ids(
        config.message.message_send_type,
        external_only=external_only,
    )
    available = get_available_message_channel_ids(deliverable_only=deliverable_only)
    return [channel_id for channel_id in selected if channel_id in available]


def is_message_channel_registered(channel_id: str) -> bool:
    """判断指定渠道 ID 当前是否已注册。

    Args:
        channel_id: 待校验的渠道标识。

    Returns:
        已注册返回 ``True``，否则返回 ``False``。
    """
    return channel_id in get_available_message_channel_ids()


def sanitize_message_channel_ids(raw_value: Any, *, external_only: bool = False) -> list[str]:
    """归一化原始渠道 ID 并过滤掉未注册的渠道。

    Args:
        raw_value: 原始渠道配置值或集合。
        external_only: 是否排除内置站内信渠道。

    Returns:
        归一化且已注册的渠道 ID 列表。
    """
    selected = normalize_message_channel_ids(raw_value, external_only=external_only)
    available = get_available_message_channel_ids()
    return [channel_id for channel_id in selected if channel_id in available]


def build_recipient_snapshots(users: Iterable) -> list[MessageRecipientSnapshot]:
    """根据用户模型实例构造不可变的收件人快照列表。

    Args:
        users: 用户对象可迭代集合。

    Returns:
        ``MessageRecipientSnapshot`` 记录列表。
    """
    from src.apps.message.utils.message_util import byUserGetUsername

    snapshots: list[MessageRecipientSnapshot] = []
    for user in users or []:
        snapshots.append(MessageRecipientSnapshot(
            id=int(user.id or 0),
            username=str(user.userName or ""),
            real_name=str(user.realName or ""),
            email=str(user.email or ""),
            display_name=str(byUserGetUsername(user) or ""),
            phone=str(getattr(user, "phone", "") or ""),
        ))
    return snapshots


def _build_action_url(site_url: str, link_url: str) -> str:
    """根据站点基址与相对或绝对链接生成完整操作 URL。

    Args:
        site_url: 系统配置的站点基址。
        link_url: 站内相对路径或绝对 HTTP(S) 地址。

    Returns:
        解析后的绝对 URL 字符串；无效时返回空字符串。
    """
    base = str(site_url or "").strip().rstrip("/")
    rel = str(link_url or "").strip()
    if not rel:
        return ""
    if rel.startswith("http://") or rel.startswith("https://"):
        return rel
    if base and rel.startswith("/"):
        return f"{base}{rel}"
    return ""


def render_channel_template_context(
    channel_id: str,
    message_obj,
    *,
    site_name: str,
    site_url: str,
    recipient_count: int = 0,
    recipient_name: str = "",
    template_key: str = "",
    variables: dict | None = None,
    created_at_str: str = "",
) -> dict:
    """为指定外部渠道渲染模板上下文（支持通用/渠道覆写、可视化邮件 HTML、短信模板映射）。

    Args:
        channel_id: 目标投递渠道标识。
        message_obj: 消息模型实例或命名空间对象。
        site_name: 系统配置的站点名称。
        site_url: 系统配置的站点基址。
        recipient_count: 当前批次收件人总数。
        recipient_name: 单收件人展示名称。
        template_key: 可选显式模板标识覆写。
        variables: 可选附加模板变量字典。
        created_at_str: 预格式化的本地时间字符串。

    Returns:
        渲染后的模板上下文字典，若渠道模板已禁用则返回 ``{"key": ..., "disabled": True}``。
    """
    from src.apps.message.email_builder import (
        GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY,
        compile_visual_email_html,
        default_email_design_schema,
        render_custom_email_html,
    )
    from src.apps.message.registry import MessageTemplateRegistry
    from src.apps.message.template_engine import render_param_mapping, render_safe_template

    title = str(getattr(message_obj, "title", "") or "")
    content = str(getattr(message_obj, "content", "") or "")
    category = str(getattr(message_obj, "category", "system") or "system")
    level = str(getattr(message_obj, "level", "info") or "info")
    link_url = str(getattr(message_obj, "link_url", "") or "")
    link_label = str(getattr(message_obj, "link_label", "") or "") or "查看详情"
    action_url = _build_action_url(site_url, link_url)

    merged_vars = {
        "site_name": site_name,
        "site_url": site_url,
        "title": title,
        "content": content,
        "category": category,
        "level": level,
        "link_url": link_url,
        "link_label": link_label,
        "action_url": action_url,
        "recipient_count": recipient_count,
        "recipient_name": recipient_name or "用户",
        "created_at": created_at_str,
        **(variables if isinstance(variables, dict) else {}),
    }

    tpl_key = str(template_key or getattr(message_obj, "template_key", "") or "").strip()
    resolved_tpl = MessageTemplateRegistry.get_template(tpl_key) if tpl_key else None
    channel_tpl = resolved_tpl.channel_templates.get(channel_id) if resolved_tpl else None

    if channel_tpl and not channel_tpl.enabled:
        return {"key": tpl_key, "disabled": True}

    fmt = channel_tpl.format if channel_tpl else ("visual" if channel_id == EMAIL_CHANNEL_ID else "text")
    rendered_title = (
        render_safe_template(channel_tpl.title_template, merged_vars)
        if (channel_tpl and channel_tpl.title_template)
        else title
    )
    rendered_content = (
        render_safe_template(channel_tpl.content_template, merged_vars)
        if (channel_tpl and channel_tpl.content_template)
        else content
    )

    rendered_html = ""
    if channel_id == EMAIL_CHANNEL_ID:
        if channel_tpl and channel_tpl.format == "html" and channel_tpl.content_template:
            rendered_html = render_custom_email_html(channel_tpl.content_template, merged_vars)
        elif channel_tpl and channel_tpl.format == "visual" and channel_tpl.design_schema:
            rendered_html = compile_visual_email_html(channel_tpl.design_schema, merged_vars, level=level)
        else:
            global_email = MessageTemplateRegistry.get_template(GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY)
            global_ch = global_email.channel_templates.get(EMAIL_CHANNEL_ID) if global_email else None
            if global_ch and global_ch.format == "html" and global_ch.content_template:
                rendered_html = render_custom_email_html(global_ch.content_template, merged_vars)
            else:
                schema = global_ch.design_schema if (global_ch and global_ch.design_schema) else default_email_design_schema()
                rendered_html = compile_visual_email_html(schema, merged_vars, level=level)

    external_template_code = channel_tpl.external_template_code if channel_tpl else ""
    sign_name = channel_tpl.sign_name if channel_tpl else ""
    template_params = (
        render_param_mapping(channel_tpl.param_mapping, merged_vars)
        if (channel_tpl and channel_tpl.param_mapping)
        else {}
    )

    return {
        "key": tpl_key,
        "variables": merged_vars,
        "format": fmt,
        "rendered_title": rendered_title,
        "rendered_content": rendered_content,
        "rendered_html": rendered_html,
        "external_template_code": external_template_code,
        "sign_name": sign_name,
        "template_params": template_params,
        "disabled": False,
    }


def build_plugin_delivery_payload(
    message_obj,
    users: Iterable,
    *,
    channel_id: str = "",
    template_key: str = "",
    variables: dict | None = None,
) -> dict:
    """构造发送给插件消息渠道 Hook 的投递载荷。

    Args:
        message_obj: 消息模型实例或命名空间对象。
        users: 收件人用户对象可迭代集合。
        channel_id: 可选目标渠道 ID，用于附带渲染后的模板上下文。
        template_key: 可选显式模板标识。
        variables: 可选模板渲染变量字典。

    Returns:
        包含消息、站点信息、收件人快照与可选模板数据的 Hook 载荷字典。
    """
    config = apps.get_app_config("setting").get_config()
    created_at = timezone.now()
    created_at_iso = created_at.isoformat()
    site_name = str(config.base.website_name or "")
    site_url = str(config.base.website_url or "")
    snapshots = build_recipient_snapshots(users)
    recipient_name = snapshots[0].display_name if len(snapshots) == 1 else "用户"
    payload = {
        "action": "send",
        "message": {
            "id": getattr(message_obj, "id", None),
            "title": str(getattr(message_obj, "title", "") or ""),
            "content": str(getattr(message_obj, "content", "") or ""),
            "category": str(getattr(message_obj, "category", "system") or "system"),
            "level": str(getattr(message_obj, "level", "info") or "info"),
            "source": str(getattr(message_obj, "source", "") or ""),
            "link_url": str(getattr(message_obj, "link_url", "") or ""),
            "link_label": str(getattr(message_obj, "link_label", "") or ""),
            "created_at": created_at_iso,
        },
        "site": {
            "name": site_name,
            "url": site_url,
        },
        "recipients": [asdict(item) for item in snapshots],
    }
    if channel_id:
        payload["template"] = render_channel_template_context(
            channel_id,
            message_obj,
            site_name=site_name,
            site_url=site_url,
            recipient_count=len(snapshots),
            recipient_name=recipient_name,
            template_key=template_key,
            variables=variables,
            created_at_str=timezone.localtime(created_at).strftime("%Y-%m-%d %H:%M:%S")
            if timezone.is_aware(created_at)
            else created_at.strftime("%Y-%m-%d %H:%M:%S"),
        )
    return payload


def deliver_plugin_message_channels(
    channel_ids: Iterable[str],
    message_obj,
    users: Iterable,
    *,
    template_key: str = "",
    variables: dict | None = None,
) -> None:
    """向一个或多个已配置的插件消息渠道投递消息。

    Args:
        channel_ids: 目标插件渠道 ID 可迭代集合。
        message_obj: 消息模型实例或命名空间对象。
        users: 收件人用户对象可迭代集合。
        template_key: 可选显式模板标识。
        variables: 可选模板渲染变量字典。

    Raises:
        MessageChannelDeliveryError: 插件注册表不可用或任意渠道投递失败时抛出。
    """
    plugin_channels = {
        channel.id: channel
        for channel in get_registered_message_channels(include_unconfigured=False)
        if channel.plugin_id
    }
    try:
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
    except Exception as exc:
        raise MessageChannelDeliveryError(f"插件系统不可用: {exc}") from exc

    user_list = list(users or [])
    errors: list[str] = []
    for channel_id in channel_ids:
        channel = plugin_channels.get(channel_id)
        if channel is None:
            continue
        payload = build_plugin_delivery_payload(
            message_obj,
            user_list,
            channel_id=channel.id,
            template_key=template_key,
            variables=variables,
        )
        if isinstance(payload.get("template"), dict) and payload["template"].get("disabled"):
            continue
        try:
            result = registry.trigger_plugin_hook(
                "system",
                channel.plugin_id,
                MESSAGE_CHANNEL_HOOK,
                {**payload, "channel_id": channel.id},
            )
        except Exception as exc:
            errors.append(f"{channel.name}: {exc}")
            continue
        if isinstance(result, dict) and result.get("ok") is False:
            errors.append(f"{channel.name}: {result.get('error') or '发送失败'}")
    if errors:
        raise MessageChannelDeliveryError("; ".join(errors))
