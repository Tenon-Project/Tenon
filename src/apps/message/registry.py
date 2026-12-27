"""消息分类与模板的动态聚合注册表。

聚合来源：
1. 宿主模块在本地 ``manifest.py`` 声明的 ``MessageCategorySpec`` / ``MessageTemplateSpec``
   （经 Core ``ModuleManifestRegistry`` 校验）；
2. 已启用插件在 ``manifest`` 中声明的 ``message_categories`` / ``message_templates``
   （强制 ``<plugin_id>.*`` 命名空间隔离）；
3. 管理员在数据库中保存的模板覆写（``MessageTemplateConfig`` / ``MessageChannelTemplate``）
   与自定义模板。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

from src.apps.core.modules.registry import default_module_registry
from src.apps.message.email_builder import (
    GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY,
    default_email_design_schema,
    normalize_email_design_schema,
)
from src.util.logger import Log

_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_VALID_COLORS = frozenset({"primary", "secondary", "info", "success", "warning", "error"})
_VALID_LEVELS = frozenset({"info", "success", "warning", "error"})
PLUGIN_DEFAULT_CATEGORY_ID = "plugin"


@dataclass(frozen=True)
class ResolvedMessageCategory:
    """从宿主模块、插件或内置兜底聚合归一化后的消息分类。"""

    id: str
    owner_type: Literal["module", "plugin", "builtin"]
    owner_id: str
    label: str = ""
    label_key: str = ""
    description: str = ""
    description_key: str = ""
    icon: str = "mdi-bell-outline"
    color: str = "primary"
    order: int = 100
    allow_admin_compose: bool = False

    def to_dict(self) -> dict[str, Any]:
        """将当前分类序列化为驼峰命名 API 字典。

        Returns:
            解析后消息分类的字典表示。
        """
        return {
            "id": self.id,
            "ownerType": self.owner_type,
            "ownerId": self.owner_id,
            "label": self.label,
            "labelKey": self.label_key,
            "description": self.description,
            "descriptionKey": self.description_key,
            "icon": self.icon,
            "color": self.color,
            "order": self.order,
            "allowAdminCompose": self.allow_admin_compose,
        }


@dataclass(frozen=True)
class ResolvedChannelTemplate:
    """解析后的按渠道模板配置及可选数据库覆写状态。"""

    channel_id: str
    enabled: bool = True
    format: str = "text"
    title_template: str = ""
    content_template: str = ""
    design_schema: dict[str, Any] = field(default_factory=dict)
    external_template_code: str = ""
    sign_name: str = ""
    param_mapping: dict[str, Any] = field(default_factory=dict)
    overridden: bool = False

    def to_dict(self) -> dict[str, Any]:
        """将当前渠道模板序列化为驼峰命名 API 字典。

        Returns:
            解析后渠道模板的字典表示。
        """
        return {
            "channelId": self.channel_id,
            "enabled": self.enabled,
            "format": self.format,
            "titleTemplate": self.title_template,
            "contentTemplate": self.content_template,
            "designSchema": self.design_schema,
            "externalTemplateCode": self.external_template_code,
            "signName": self.sign_name,
            "paramMapping": self.param_mapping,
            "overridden": self.overridden,
        }


@dataclass(frozen=True)
class ResolvedMessageTemplate:
    """合并了代码/插件声明与数据库覆写后的消息模板。"""

    key: str
    owner_type: Literal["module", "plugin", "custom", "builtin"]
    owner_id: str
    category: str
    level: str
    name: str
    name_key: str
    description: str
    description_key: str
    title_template: str
    content_template: str
    link_label_template: str
    enabled: bool
    channels: tuple[str, ...]
    variables: tuple[dict[str, Any], ...]
    channel_templates: dict[str, ResolvedChannelTemplate]
    is_custom: bool = False
    has_override: bool = False

    def to_dict(self) -> dict[str, Any]:
        """将当前消息模板序列化为驼峰命名 API 字典。

        Returns:
            解析后消息模板的字典表示。
        """
        return {
            "key": self.key,
            "ownerType": self.owner_type,
            "ownerId": self.owner_id,
            "category": self.category,
            "level": self.level,
            "name": self.name,
            "nameKey": self.name_key,
            "description": self.description,
            "descriptionKey": self.description_key,
            "titleTemplate": self.title_template,
            "contentTemplate": self.content_template,
            "linkLabelTemplate": self.link_label_template,
            "enabled": self.enabled,
            "channels": list(self.channels),
            "variables": list(self.variables),
            "channelTemplates": {
                cid: tpl.to_dict() for cid, tpl in self.channel_templates.items()
            },
            "isCustom": self.is_custom,
            "hasOverride": self.has_override,
        }


def _enabled_plugins():
    """仅读取清单字段查询所有已启用的插件记录。

    Returns:
        已启用 ``Plugin`` 实例列表；异常时返回空列表。
    """
    try:
        from src.apps.plugin.models import Plugin

        return list(Plugin.objects.filter(status="enabled").only("name", "manifest").order_by("name"))
    except Exception:
        return []


def _namespace_plugin_id(plugin_id: str, raw_id: str) -> str | None:
    """校验并为插件声明的分类或模板标识添加命名空间前缀。

    Args:
        plugin_id: 所属插件标识。
        raw_id: 插件清单中声明的原始标识。

    Returns:
        ``<plugin_id>.`` 前缀下的合法标识；非法或冒用他方命名空间时返回 ``None``。
    """
    clean = str(raw_id or "").strip().lower()
    if not clean or not _ID_RE.match(clean):
        return None
    prefix = f"{plugin_id.lower()}."
    if clean.startswith(prefix):
        return clean if len(clean) <= 64 else None
    if "." in clean:
        # 禁止插件冒用其它命名空间前缀。
        return None
    full = f"{prefix}{clean}"
    return full if len(full) <= 64 and _ID_RE.match(full) else None


class MessageCategoryRegistry:
    """动态消息分类注册表（宿主 ModuleManifest + 已启用插件 manifest + 内置兜底）。"""

    @classmethod
    def list_categories(cls) -> list[ResolvedMessageCategory]:
        """列出全部已注册消息分类并按展示顺序排列。

        Returns:
            去重并排序后的 ``ResolvedMessageCategory`` 实例列表。
        """
        result: list[ResolvedMessageCategory] = []
        seen: set[str] = set()

        for spec in default_module_registry.message_categories():
            if spec.id in seen:
                continue
            seen.add(spec.id)
            result.append(ResolvedMessageCategory(
                id=spec.id,
                owner_type="module",
                owner_id=spec.module_id,
                label_key=spec.label_key,
                description_key=spec.description_key,
                icon=spec.icon or "mdi-bell-outline",
                color=spec.color if spec.color in _VALID_COLORS else "primary",
                order=spec.order,
                allow_admin_compose=spec.allow_admin_compose,
            ))

        if PLUGIN_DEFAULT_CATEGORY_ID not in seen:
            seen.add(PLUGIN_DEFAULT_CATEGORY_ID)
            result.append(ResolvedMessageCategory(
                id=PLUGIN_DEFAULT_CATEGORY_ID,
                owner_type="builtin",
                owner_id="plugin",
                label_key="messages.categories.plugin",
                icon="mdi-puzzle-outline",
                color="secondary",
                order=80,
                allow_admin_compose=False,
            ))

        for plugin in _enabled_plugins():
            manifest = plugin.manifest if isinstance(plugin.manifest, Mapping) else {}
            raw_categories = manifest.get("message_categories")
            if not isinstance(raw_categories, list):
                continue
            for item in raw_categories:
                if not isinstance(item, Mapping):
                    continue
                full_id = _namespace_plugin_id(plugin.name, item.get("id"))
                if not full_id or full_id in seen:
                    continue
                seen.add(full_id)
                color = str(item.get("color") or "info").strip()
                try:
                    order = int(item.get("order", 200))
                except (TypeError, ValueError):
                    order = 200
                result.append(ResolvedMessageCategory(
                    id=full_id,
                    owner_type="plugin",
                    owner_id=plugin.name,
                    label=str(item.get("label") or item.get("name") or full_id)[:64],
                    description=str(item.get("description") or "")[:200],
                    icon=str(item.get("icon") or "mdi-puzzle-outline")[:64],
                    color=color if color in _VALID_COLORS else "info",
                    order=order,
                    allow_admin_compose=False,
                ))

        result.sort(key=lambda item: (item.order, item.id))
        return result

    @classmethod
    def get_category(cls, category_id: str) -> ResolvedMessageCategory | None:
        """按标识查找单个已注册消息分类。

        Args:
            category_id: 消息分类标识。

        Returns:
            匹配的 ``ResolvedMessageCategory``，不存在时返回 ``None``。
        """
        target = str(category_id or "").strip()
        if not target:
            return None
        for item in cls.list_categories():
            if item.id == target:
                return item
        return None

    @classmethod
    def resolve_plugin_category(cls, plugin_id: str, raw_category: str) -> str:
        """校验并规范化插件请求发送的分类 ID，防止插件冒充宿主或其它插件分类。

        Args:
            plugin_id: 调用插件标识。
            raw_category: 请求使用的分类 ID 字符串。

        Returns:
            授权后的带命名空间分类 ID（或 ``PLUGIN_DEFAULT_CATEGORY_ID``）。

        Raises:
            ValueError: 分类越权或插件未声明该分类时抛出。
        """
        clean = str(raw_category or "").strip()
        if not clean or clean == PLUGIN_DEFAULT_CATEGORY_ID:
            return PLUGIN_DEFAULT_CATEGORY_ID
        namespaced = _namespace_plugin_id(plugin_id, clean)
        if not namespaced:
            raise ValueError(f"插件 {plugin_id} 无权使用消息分类: {clean}")
        category = cls.get_category(namespaced)
        if category is None or category.owner_type != "plugin" or category.owner_id != plugin_id:
            raise ValueError(f"插件 {plugin_id} 未声明消息分类: {clean}")
        return namespaced


class MessageTemplateRegistry:
    """消息模板聚合注册表（代码声明 + 插件声明 + 数据库覆写/自定义）。"""

    @classmethod
    def _load_db_overrides(cls):
        """从数据库加载模板及按渠道覆写记录。

        Returns:
            ``(configs_by_key, channel_rows_by_key_and_channel)`` 二元组。
        """
        try:
            from src.apps.message.models import MessageChannelTemplate, MessageTemplateConfig

            configs = {row.template_key: row for row in MessageTemplateConfig.objects.all()}
            channel_rows: dict[str, dict[str, Any]] = {}
            for row in MessageChannelTemplate.objects.all():
                channel_rows.setdefault(row.template_key, {})[row.channel_id] = row
            return configs, channel_rows
        except Exception as exc:
            Log.debug(f"读取消息模板数据库覆写跳过: {exc}")
            return {}, {}

    @classmethod
    def _merge_channel_templates(
        cls,
        template_key: str,
        defaults: Mapping[str, ResolvedChannelTemplate],
        db_channels: Mapping[str, Any],
    ) -> dict[str, ResolvedChannelTemplate]:
        """将数据库中的渠道模板覆写叠加到声明默认值上。

        Args:
            template_key: 所属模板标识。
            defaults: 渠道 ID 到默认渠道模板的映射。
            db_channels: 渠道 ID 到数据库覆写记录的映射。

        Returns:
            合并后的渠道 ID 到 ``ResolvedChannelTemplate`` 映射。
        """
        merged = dict(defaults)
        for cid, row in db_channels.items():
            merged[cid] = ResolvedChannelTemplate(
                channel_id=cid,
                enabled=bool(row.enabled),
                format=str(row.format or "text"),
                title_template=str(row.title_template or ""),
                content_template=str(row.content_template or ""),
                design_schema=dict(row.design_schema) if isinstance(row.design_schema, Mapping) else {},
                external_template_code=str(row.external_template_code or ""),
                sign_name=str(row.sign_name or ""),
                param_mapping=dict(row.param_mapping) if isinstance(row.param_mapping, Mapping) else {},
                overridden=True,
            )
        return merged

    @classmethod
    def list_templates(cls) -> list[ResolvedMessageTemplate]:
        """聚合列出内置、模块、插件与自定义来源的全部消息模板。

        Returns:
            ``ResolvedMessageTemplate`` 对象列表。
        """
        configs, channel_rows = cls._load_db_overrides()
        templates: dict[str, ResolvedMessageTemplate] = {}

        # 0. 内置全局默认邮件外观模板（可在可视化邮件编辑器中直接定制）。
        email_default_db = channel_rows.get(GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY, {})
        email_row = email_default_db.get("email")
        email_default_channel = ResolvedChannelTemplate(
            channel_id="email",
            enabled=bool(email_row.enabled) if email_row else True,
            format=str(email_row.format or "visual") if email_row else "visual",
            title_template=str(email_row.title_template or "【{site_name}】{title}") if email_row else "【{site_name}】{title}",
            content_template=str(email_row.content_template or "") if email_row else "",
            design_schema=normalize_email_design_schema(email_row.design_schema) if (email_row and email_row.design_schema) else default_email_design_schema(),
            overridden=bool(email_row),
        )
        templates[GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY] = ResolvedMessageTemplate(
            key=GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY,
            owner_type="builtin",
            owner_id="message",
            category="system",
            level="info",
            name="全局默认邮件外观",
            name_key="messages.templates.globalEmailDefault",
            description="所有未单独定制邮件外观的通知都会继承此可视化布局。",
            description_key="messages.templates.globalEmailDefaultDesc",
            title_template="【{site_name}】{title}",
            content_template="{content}",
            link_label_template="{link_label}",
            enabled=True,
            channels=("email",),
            variables=(
                {"name": "site_name", "example": "Tenon", "required": False},
                {"name": "recipient_name", "example": "管理员", "required": False},
                {"name": "title", "example": "系统通知标题", "required": True},
                {"name": "content", "example": "这是一条示例通知正文内容。", "required": True},
                {"name": "link_label", "example": "查看详情", "required": False},
                {"name": "action_url", "example": "https://panel.example.com/message", "required": False},
                {"name": "created_at", "example": "2026-11-28 22:00:00", "required": False},
            ),
            channel_templates={"email": email_default_channel},
            is_custom=False,
            has_override=bool(email_row),
        )

        # 1. 宿主模块声明模板。
        for spec in default_module_registry.message_templates():
            override = configs.get(spec.key)
            default_channels_map = {
                ch.channel_id: ResolvedChannelTemplate(
                    channel_id=ch.channel_id,
                    enabled=True,
                    format=ch.format or "text",
                    title_template=ch.title_template or "",
                    content_template=ch.content_template or "",
                    external_template_code=ch.external_template_code or "",
                    sign_name=ch.sign_name or "",
                    param_mapping=dict(ch.param_mapping),
                    overridden=False,
                )
                for ch in spec.channel_defaults
            }
            merged_channels = cls._merge_channel_templates(
                spec.key, default_channels_map, channel_rows.get(spec.key, {})
            )
            templates[spec.key] = ResolvedMessageTemplate(
                key=spec.key,
                owner_type="module",
                owner_id=spec.module_id,
                category=override.category if override and override.category else spec.category,
                level=(override.level if override and override.level in _VALID_LEVELS else spec.default_level),
                name=override.name if override and override.name else "",
                name_key=spec.name_key,
                description=override.description if override and override.description else "",
                description_key=spec.description_key,
                title_template=override.title_template if override and override.title_template else spec.title_template,
                content_template=override.content_template if override and override.content_template else spec.content_template,
                link_label_template=(
                    override.link_label_template
                    if override and override.link_label_template
                    else spec.link_label_template
                ),
                enabled=bool(override.enabled) if override is not None else True,
                channels=tuple(override.channels) if override and isinstance(override.channels, list) and override.channels else tuple(spec.default_channels),
                variables=tuple(
                    {
                        "name": v.name,
                        "labelKey": v.label_key,
                        "example": v.example,
                        "required": v.required,
                    }
                    for v in spec.variables
                ),
                channel_templates=merged_channels,
                is_custom=False,
                has_override=override is not None or bool(channel_rows.get(spec.key)),
            )

        # 2. 已启用插件声明模板。
        for plugin in _enabled_plugins():
            manifest = plugin.manifest if isinstance(plugin.manifest, Mapping) else {}
            raw_templates = manifest.get("message_templates")
            if not isinstance(raw_templates, list):
                continue
            for item in raw_templates:
                if not isinstance(item, Mapping):
                    continue
                full_key = _namespace_plugin_id(plugin.name, item.get("key"))
                if not full_key or full_key in templates:
                    continue
                override = configs.get(full_key)
                raw_cat = str(item.get("category") or "").strip()
                try:
                    resolved_cat = MessageCategoryRegistry.resolve_plugin_category(plugin.name, raw_cat)
                except ValueError:
                    resolved_cat = PLUGIN_DEFAULT_CATEGORY_ID
                merged_channels = cls._merge_channel_templates(full_key, {}, channel_rows.get(full_key, {}))
                raw_vars = item.get("variables") if isinstance(item.get("variables"), list) else []
                vars_tuple = tuple(
                    {
                        "name": str(v.get("name") or "").strip(),
                        "label": str(v.get("label") or ""),
                        "example": str(v.get("example") or ""),
                        "required": bool(v.get("required", False)),
                    }
                    for v in raw_vars
                    if isinstance(v, Mapping) and str(v.get("name") or "").strip()
                )
                templates[full_key] = ResolvedMessageTemplate(
                    key=full_key,
                    owner_type="plugin",
                    owner_id=plugin.name,
                    category=resolved_cat,
                    level=(
                        override.level
                        if override and override.level in _VALID_LEVELS
                        else (str(item.get("level") or "info") if str(item.get("level") or "info") in _VALID_LEVELS else "info")
                    ),
                    name=override.name if override and override.name else str(item.get("name") or full_key)[:100],
                    name_key="",
                    description=override.description if override and override.description else str(item.get("description") or "")[:255],
                    description_key="",
                    title_template=override.title_template if override and override.title_template else str(item.get("title_template") or ""),
                    content_template=override.content_template if override and override.content_template else str(item.get("content_template") or ""),
                    link_label_template=override.link_label_template if override and override.link_label_template else str(item.get("link_label_template") or ""),
                    enabled=bool(override.enabled) if override is not None else True,
                    channels=tuple(override.channels) if override and isinstance(override.channels, list) and override.channels else (),
                    variables=vars_tuple,
                    channel_templates=merged_channels,
                    is_custom=False,
                    has_override=override is not None or bool(channel_rows.get(full_key)),
                )

        # 3. 管理员自定义模板。
        for key, row in configs.items():
            if key in templates or not row.is_custom:
                continue
            merged_channels = cls._merge_channel_templates(key, {}, channel_rows.get(key, {}))
            templates[key] = ResolvedMessageTemplate(
                key=key,
                owner_type="custom",
                owner_id="admin",
                category=row.category or "system",
                level=row.level if row.level in _VALID_LEVELS else "info",
                name=row.name or key,
                name_key="",
                description=row.description or "",
                description_key="",
                title_template=row.title_template or "",
                content_template=row.content_template or "",
                link_label_template=row.link_label_template or "",
                enabled=bool(row.enabled),
                channels=tuple(row.channels) if isinstance(row.channels, list) else (),
                variables=tuple(row.variables) if isinstance(row.variables, list) else (),
                channel_templates=merged_channels,
                is_custom=True,
                has_override=True,
            )

        return list(templates.values())

    @classmethod
    def get_template(cls, template_key: str) -> ResolvedMessageTemplate | None:
        """按模板标识查找单个已解析消息模板。

        Args:
            template_key: 唯一消息模板标识。

        Returns:
            匹配的 ``ResolvedMessageTemplate``，不存在时返回 ``None``。
        """
        target = str(template_key or "").strip()
        if not target:
            return None
        for item in cls.list_templates():
            if item.key == target:
                return item
        return None

    @classmethod
    def resolve_plugin_template(cls, plugin_id: str, raw_key: str) -> ResolvedMessageTemplate:
        """校验插件只能使用自身声明的模板，禁止冒充宿主或其它插件模板。

        Args:
            plugin_id: 调用插件标识。
            raw_key: 插件请求的模板标识。

        Returns:
            归属于 ``plugin_id`` 的已授权 ``ResolvedMessageTemplate``。

        Raises:
            ValueError: 模板标识越权或插件未声明该模板时抛出。
        """
        namespaced = _namespace_plugin_id(plugin_id, raw_key)
        if not namespaced:
            raise ValueError(f"插件 {plugin_id} 无权使用消息模板: {raw_key}")
        tpl = cls.get_template(namespaced)
        if tpl is None or tpl.owner_type != "plugin" or tpl.owner_id != plugin_id:
            raise ValueError(f"插件 {plugin_id} 未声明消息模板: {raw_key}")
        return tpl


__all__ = [
    "PLUGIN_DEFAULT_CATEGORY_ID",
    "MessageCategoryRegistry",
    "MessageTemplateRegistry",
    "ResolvedChannelTemplate",
    "ResolvedMessageCategory",
    "ResolvedMessageTemplate",
]
