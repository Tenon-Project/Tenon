"""Hook 注册表收集器 — 收集通过 @plugin.* 装饰器注册的所有业务定义。

本模块负责：
1. 扫描已加载模块中所有带 ``_plugin_hook`` 标记的可调用对象 / 类；
2. 按 type 分类汇总到 :class:`HookDefinitions`（frozen dataclass）；
3. 提供 :meth:`HookRegistry.to_manifest_dict` 将收集结果转换为与
   plugin.yaml manifest 字段名兼容的 dict，供 loader 消费。

用法:
    from src.plugin_sdk.hook_registry import HookRegistry

    defs = HookRegistry.collect(my_module)
    manifest_overlay = HookRegistry.to_manifest_dict(defs)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from src.plugin_sdk.hooks import declared_hooks_for_module


# Hook 类型 → HookDefinitions 字段名
_HOOK_TYPE_TO_FIELD: Dict[str, str] = {
    "route": "routes",
    "ws_route": "ws_routes",
    "audit_action": "audit_actions",
    "model": "models",
    "node_action": "node_actions",
    "event": "events",
    "scheduler_job": "scheduler_jobs",
    "plugin_api": "plugin_apis",
    "plugin_hook": "plugin_hooks",
    "frontend_component": "frontend_components",
}

# HookDefinitions 字段名 → manifest dict 键
_FIELD_TO_MANIFEST_KEY: Dict[str, str] = {
    "routes": "api_routes",
    "ws_routes": "websocket_routes",
    "audit_actions": "audit_actions",
    "models": "database_models",
    "node_actions": "node_actions",
    "events": "events",
    "scheduler_jobs": "scheduler_jobs",
    "plugin_apis": "plugin_apis",
    "plugin_hooks": "plugin_hooks",
    "frontend_components": "frontend",
}


@dataclass(frozen=True)
class HookDefinitions:
    """一个模块中所有 Hook 声明的集合。"""

    routes: List[dict] = field(default_factory=list)
    ws_routes: List[dict] = field(default_factory=list)
    audit_actions: List[dict] = field(default_factory=list)
    models: List[dict] = field(default_factory=list)
    node_actions: List[dict] = field(default_factory=list)
    events: List[dict] = field(default_factory=list)
    scheduler_jobs: List[dict] = field(default_factory=list)
    plugin_apis: List[dict] = field(default_factory=list)
    plugin_hooks: List[dict] = field(default_factory=list)
    frontend_components: List[dict] = field(default_factory=list)

    def count(self) -> int:
        """返回全部类别 Hook 声明的总数。"""
        return (
            len(self.routes)
            + len(self.ws_routes)
            + len(self.audit_actions)
            + len(self.models)
            + len(self.node_actions)
            + len(self.events)
            + len(self.scheduler_jobs)
            + len(self.plugin_apis)
            + len(self.plugin_hooks)
            + len(self.frontend_components)
        )

    def is_empty(self) -> bool:
        """是否没有任何 Hook 声明。"""
        return self.count() == 0


class HookRegistry:
    """收集和管理 Hook 声明。"""

    @staticmethod
    def _public_entry(entry: dict, *, exclude: set[str] | None = None) -> dict:
        """复制 Hook 元数据，去掉内部字段，保留 manifest 原有扩展字段。"""
        excluded = {"handler_name", "type"}
        if exclude:
            excluded.update(exclude)
        return {key: value for key, value in entry.items() if key not in excluded}

    @staticmethod
    def collect(module: Any) -> HookDefinitions:
        """读取 *module* 对应显式登记的 Hook 定义。

        Args:
            module: 已加载的 Python 模块对象。

        Returns:
            :class:`HookDefinitions` 实例。
        """
        collected: Dict[str, List[dict]] = {
            field_name: [] for field_name in _HOOK_TYPE_TO_FIELD.values()
        }
        for hook_entry in declared_hooks_for_module(module.__name__):
            hook_type = hook_entry.get("type")
            if not hook_type:
                continue
            field_name = _HOOK_TYPE_TO_FIELD.get(hook_type)
            if field_name is None:
                continue
            definition = dict(hook_entry)
            definition.pop("type", None)
            collected[field_name].append(definition)

        return HookDefinitions(**collected)

    @staticmethod
    def to_manifest_dict(defs: HookDefinitions) -> dict:
        """将 :class:`HookDefinitions` 转换为 loader 可消费的 manifest 兼容格式。

        返回的 dict 结构与 plugin.yaml 中的业务定义字段对齐：

        - ``api_routes``: [...]
        - ``websocket_routes``: [...]
        - ``audit_actions``: [...]
        - ``database_models``: [...]
        - ``node_actions``: [...]
        - ``events``: [...]
        - ``scheduler_jobs``: [...]
        - ``plugin_apis``: [...]
        - ``plugin_hooks``: [...]
        - ``frontend``: [...]

        每个条目保留 handler 的 callable 引用。loader 在解析时会优先使用
        callable 而非字符串路径解析。

        字段名会从 Hook 内部命名映射到 manifest 命名（如 ``action`` → ``name``，
        ``permission`` → ``required_permission``）。
        """
        result: dict = {}

        if defs.routes:
            routes = []
            for e in defs.routes:
                item = HookRegistry._public_entry(e, exclude={"permission", "required_permission"})
                item["path"] = e.get("path", "")
                item["methods"] = e.get("methods", ["GET"])
                item["handler"] = e.get("handler")
                required_permission = e.get("permission") or e.get("required_permission")
                if required_permission:
                    item["required_permission"] = required_permission
                routes.append(item)
            result["api_routes"] = routes

        if defs.ws_routes:
            routes = []
            for e in defs.ws_routes:
                item = HookRegistry._public_entry(
                    e,
                    exclude={"permission", "required_permission", "handler"},
                )
                item["path"] = e.get("path", "")
                item["consumer"] = e.get("consumer") or e.get("handler")
                item["required_permission"] = (
                    e.get("permission") or e.get("required_permission") or ""
                )
                routes.append(item)
            result["websocket_routes"] = routes

        if defs.audit_actions:
            actions = []
            for e in defs.audit_actions:
                item = HookRegistry._public_entry(e, exclude={"handler"})
                action = e.get("action") or e.get("name") or ""
                item["action"] = action
                item["name"] = action
                item["module"] = e.get("module", "")
                actions.append(item)
            result["audit_actions"] = actions

        if defs.models:
            models = []
            for e in defs.models:
                item = HookRegistry._public_entry(e, exclude={"handler"})
                item["name"] = e.get("name", "")
                item.setdefault("fields", e.get("fields", {}))
                models.append(item)
            result["database_models"] = models

        if defs.node_actions:
            actions = []
            for e in defs.node_actions:
                item = HookRegistry._public_entry(e)
                item["name"] = e.get("name", "")
                item["handler"] = e.get("handler")
                item["needs_signature"] = e.get("needs_signature", False)
                actions.append(item)
            result["node_actions"] = actions

        if defs.events:
            events = []
            for e in defs.events:
                item = HookRegistry._public_entry(e)
                item["name"] = e.get("name", "")
                item["handler"] = e.get("handler")
                events.append(item)
            result["events"] = events

        if defs.scheduler_jobs:
            jobs = []
            for e in defs.scheduler_jobs:
                item = HookRegistry._public_entry(e, exclude={"handler"})
                item["schedule"] = e.get("schedule", "")
                jobs.append(item)
            result["scheduler_jobs"] = jobs

        if defs.plugin_apis:
            apis = []
            for e in defs.plugin_apis:
                item = HookRegistry._public_entry(e)
                item["name"] = e.get("name", "")
                item["handler"] = e.get("handler")
                apis.append(item)
            result["plugin_apis"] = apis

        if defs.plugin_hooks:
            hooks = []
            for e in defs.plugin_hooks:
                item = HookRegistry._public_entry(e)
                item["name"] = e.get("name", "")
                item["handler"] = e.get("handler")
                hooks.append(item)
            result["plugin_hooks"] = hooks

        if defs.frontend_components:
            components = []
            for e in defs.frontend_components:
                item = HookRegistry._public_entry(
                    e,
                    exclude={"component_type", "permission", "required_permission", "handler"},
                )
                item["name"] = e.get("name", "")
                item["type"] = e.get("component_type") or e.get("type") or "widget"
                item["entry"] = e.get("entry", "")
                item["required_permission"] = (
                    e.get("permission") or e.get("required_permission") or ""
                )
                components.append(item)
            result["frontend"] = components

        return result

    @staticmethod
    def merge_with_yaml(hook_defs: HookDefinitions, yaml_manifest: dict,
                        plugin_id: str = "") -> dict:
        """将 Hook 声明与 YAML manifest 合并，Hook 优先。

        对于每个业务定义字段：
        - 如果 Hook 中有声明，则使用 Hook 版本（完全覆盖 YAML 同字段）。
        - 如果 Hook 中没有但 YAML 中有，仍使用 YAML（兜底）。

        Args:
            hook_defs: Hook 收集结果。
            yaml_manifest: 原始 YAML manifest dict。
            plugin_id: 插件 ID，用于日志。

        Returns:
            合并后的 manifest dict（新 dict，不修改原始对象）。
        """
        import warnings

        merged = dict(yaml_manifest)
        hook_manifest = HookRegistry.to_manifest_dict(hook_defs)

        business_fields = set(_FIELD_TO_MANIFEST_KEY.values())

        for manifest_key in business_fields:
            yaml_value = yaml_manifest.get(manifest_key)
            hook_value = hook_manifest.get(manifest_key)

            # API v2 的数据模型不仅是建表描述，还承载经过加载前校验的
            # 作用域、字段、关系、并发与缓存边界。旧 ``@model`` 装饰器只
            # 保存模型字段，若在这里覆盖 YAML，就会在插件代码导入后丢失
            # 已批准的数据访问契约。路由等业务 Hook 仍可覆盖 YAML；只有
            # 这个安全契约必须保持加载前验证的原样。
            if (
                manifest_key == "database_models"
                and yaml_manifest.get("api_version") == 2
                and yaml_value is not None
            ):
                merged[manifest_key] = yaml_value
                continue

            if hook_value is not None:
                if manifest_key == "node_actions" and isinstance(yaml_value, list):
                    merged_actions: dict[str, dict] = {}
                    for item in yaml_value:
                        if isinstance(item, dict) and str(item.get("name") or "").strip():
                            merged_actions[str(item["name"])] = dict(item)
                    for item in hook_value:
                        if isinstance(item, dict) and str(item.get("name") or "").strip():
                            merged_actions[str(item["name"])] = dict(item)
                    merged[manifest_key] = list(merged_actions.values())
                    continue
                merged[manifest_key] = hook_value
                if yaml_value is not None and yaml_value:
                    warnings.warn(
                        f"Plugin '{plugin_id}': YAML field '{manifest_key}' is "
                        f"deprecated and overridden by Python Hook decorators. "
                        f"Migrate to Python Hook decorators. "
                        f"See docs/PLUGIN_DEVELOPMENT_GUIDE.md",
                        DeprecationWarning,
                        stacklevel=2,
                    )
            elif yaml_value is not None and yaml_value:
                # YAML 兜底：Hook 中没有，但 YAML 中有
                warnings.warn(
                    f"Plugin '{plugin_id}': YAML field '{manifest_key}' is "
                    f"deprecated. Migrate to Python Hook decorators. "
                    f"See docs/PLUGIN_DEVELOPMENT_GUIDE.md",
                    DeprecationWarning,
                    stacklevel=2,
                )
                # 保持 YAML 原值（已在 merged 中）

        return merged


__all__ = [
    "HookDefinitions",
    "HookRegistry",
]
