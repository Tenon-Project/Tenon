"""LLM 连接器注册表。

从原 plugins/llm-core/backend/__init__.py 迁移：
- 连接器注册/注销/发现/模型构建/模型列表
- 纯内存态（无 ORM 模型）
- build_model / list_models 通过 PluginRegistry.trigger_plugin_hook 调用连接器插件的 hook
"""
from __future__ import annotations

from typing import Any, Iterable

from src.util.logger import Log


DEFAULT_CONNECTOR = "openai-compatible"


class ConnectorRegistry:
    """LLM 连接器注册表（单例）。

    维护内存中的连接器定义字典。
    连接器插件通过 src.plugin_sdk.services.llm.register_connector 注册自己。
    build_model / list_models 通过 PluginRegistry.trigger_plugin_hook 调度到连接器插件。
    """

    _instance: "ConnectorRegistry | None" = None

    def __new__(cls) -> "ConnectorRegistry":
        """单例构造：首次创建时初始化连接器字典。"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._connectors = {}
        return cls._instance

    @property
    def connectors(self) -> dict[str, dict]:
        """返回内部连接器定义字典（未拷贝）。"""
        return self._connectors

    def register(self, payload: dict) -> dict:
        """注册 LLM 连接器定义。"""
        connector = self._normalize_connector(payload)
        status = "updated" if connector["id"] in self._connectors else "registered"
        self._connectors[connector["id"]] = connector
        Log.info(f"LLM 连接器已注册: {connector['id']}")
        return {"status": status, "connector_id": connector["id"]}

    def unregister(self, connector_id: str) -> dict:
        """注销 LLM 连接器定义。"""
        removed_id = self._find_connector_id(connector_id)
        if removed_id:
            self._connectors.pop(removed_id, None)
        Log.info(f"LLM 连接器已注销: {connector_id}")
        return {"status": "unregistered", "connector_id": connector_id}

    def get(self, connector_id: str) -> dict | None:
        """获取单个连接器定义。"""
        connector = self._connector_by_id(connector_id)
        return dict(connector) if connector else None

    def list_all(self, include_disabled: bool = False) -> list[dict]:
        """获取连接器列表。

        读取前按当前持久化设置重算 ``configured`` / ``missing_config``：
        注册表里的定义是插件加载时的快照，管理员之后保存的 API 地址与密钥
        不会自动回填，否则界面会一直提示「未配置」。
        """
        self._ensure_loaded_connectors()
        self.refresh_configuration_state()
        connectors = []
        for connector in self._sorted_connectors():
            if not include_disabled and not connector.get("enabled", True):
                continue
            connectors.append(self._public_connector(connector))
        return connectors

    def refresh_configuration_state(self) -> int:
        """按当前设置值重算每个连接器的配置完成状态，返回更新数量。

        必需的设置键来自注册表定义里的 ``required_settings``（插件清单声明，
        随定义一起注册）。缺失判断只读设置读取服务，不加载插件代码，
        因此可以安全地放在请求路径上。
        """
        if not self._connectors:
            return 0
        updated = 0
        for connector in self._connectors.values():
            required = [_clean(item) for item in (connector.get("required_settings") or []) if _clean(item)]
            if not required:
                continue
            plugin_id = _clean(connector.get("plugin_id"))
            if not plugin_id:
                continue
            settings = _read_connector_setting_values(plugin_id, required)
            missing = [key for key in required if not _setting_has_value(settings.get(key))]
            if connector.get("missing_config") == missing and bool(connector.get("configured")) == (not missing):
                continue
            connector["missing_config"] = missing
            connector["configured"] = not missing
            updated += 1
        return updated
    def list_response(self, include_disabled: bool = False) -> dict:
        """获取连接器列表响应（兼容原 llm-core 响应格式）。"""
        connectors = self.list_all(include_disabled=include_disabled)
        return {
            "connectors": connectors,
            "items": connectors,
            "options": [_connector_option(item) for item in connectors],
        }

    def build_model(self, payload: dict | None = None) -> Any:
        """根据 connector_id 和 model_name 构建 pydantic-ai 模型对象。"""
        payload = payload or {}
        self._ensure_loaded_connectors()
        # 用当前设置重算配置状态，避免插件加载时的旧快照误报「尚未配置完成」
        self.refresh_configuration_state()
        purpose = _purpose(payload)
        connector_id = _connector_id_from_payload(payload)
        model_name = _model_name_from_payload(payload)
        if not connector_id:
            raise RuntimeError("未选择 LLM 连接器，请在调用模块中配置连接器")
        if not model_name:
            raise RuntimeError("未指定模型名称，请在调用模块中配置模型")
        connector = self._select_connector(connector_id)
        if not connector:
            raise self._connector_error(connector_id)
        if not connector.get("configured", True):
            missing = ", ".join(connector.get("missing_config") or [])
            suffix = f"，缺少配置: {missing}" if missing else ""
            raise RuntimeError(f"LLM 连接器 {connector.get('id')} 尚未配置完成{suffix}")

        hook_payload = {
            **payload,
            "purpose": purpose,
            "connector_id": connector["id"],
            "model_name": model_name,
        }
        return self._trigger_connector_hook(
            connector["plugin_id"],
            connector.get("build_hook") or "build_llm_model",
            hook_payload,
        )

    def list_models(self, payload: dict | None = None) -> dict:
        """通过指定连接器获取模型列表。"""
        payload = payload or {}
        self._ensure_loaded_connectors()
        self.refresh_configuration_state()
        connector_id = _connector_id_from_payload(payload)
        if not connector_id:
            return _failure("connector_required", "请先选择 LLM 连接器")
        connector = self._select_connector(connector_id)
        if not connector:
            return _failure("connector_missing", str(self._connector_error(connector_id)))
        if not connector.get("models_hook"):
            return _failure("models_hook_missing", "该 LLM 连接器未提供模型列表 Hook，请手动输入模型名称")
        if not connector.get("configured", True):
            missing = ", ".join(connector.get("missing_config") or [])
            suffix = f"，缺少配置: {missing}" if missing else ""
            return _failure("connector_not_configured", f"LLM 连接器 {connector.get('id')} 尚未配置完成{suffix}")

        hook_payload = {
            **payload,
            "purpose": _purpose(payload),
            "connector_id": connector["id"],
        }
        result = self._trigger_connector_hook(
            connector["plugin_id"],
            connector.get("models_hook") or "list_models",
            hook_payload,
        )
        if isinstance(result, dict):
            return result
        return {"ok": False, "code": "invalid_models_result", "message": "连接器返回的模型列表格式无效", "models": []}

    def _trigger_connector_hook(self, plugin_id: str, hook_name: str, payload: dict) -> Any:
        """通过 PluginRegistry 调用连接器插件的 hook。

        使用 "system" 作为调用者 ID（与核心审批 hook 调度一致）。
        """
        from src.apps.plugin.core.registry import PluginRegistry
        return PluginRegistry().trigger_plugin_hook("system", plugin_id, hook_name, payload)

    def _ensure_loaded_connectors(self) -> None:
        """从已加载插件的声明 Hook 轻量重放 LLM 连接器注册。

        这里不加载插件、不安装依赖，只读取 PluginRegistry 中已经存在的
        describe_llm_connector Hook，避免管理命令、测试或运行时注册表重置后
        看到空连接器列表。
        """
        if self._connectors:
            return
        self.refresh_from_loaded_plugins()
        if self._connectors:
            return
        self.refresh_from_enabled_plugin_manifests()

    def refresh_from_loaded_plugins(self) -> int:
        """从已加载的连接器插件刷新注册表，返回成功注册数量。"""
        try:
            from src.apps.plugin.core.registry import PluginRegistry
            plugin_registry = PluginRegistry()
            hooks_by_plugin = plugin_registry.get_all_plugin_hooks()
        except Exception as exc:
            Log.warning(f"刷新 LLM 连接器注册表失败: {exc}")
            return 0

        registered = 0
        for plugin_id, hooks in hooks_by_plugin.items():
            if "describe_llm_connector" not in hooks:
                continue
            try:
                definition = plugin_registry.trigger_plugin_hook(
                    "system",
                    plugin_id,
                    "describe_llm_connector",
                    {"source": "core.llm.refresh"},
                )
                if isinstance(definition, dict):
                    self.register(definition)
                    registered += 1
            except Exception as exc:
                Log.warning(f"刷新 LLM 连接器 {plugin_id} 失败: {exc}")
        return registered

    def refresh_from_enabled_plugin_manifests(self) -> int:
        """从已启用插件清单恢复 LLM 连接器列表。

        该兜底只读数据库中已同步的插件 manifest 和 Settings，不加载插件代码，
        避免在 HTTP 请求路径触发依赖安装或插件启动副作用。
        """
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            enabled_plugins = PluginModel.objects.filter(status="enabled", error_message="")
        except Exception as exc:
            Log.warning(f"读取已启用 LLM 连接器插件失败: {exc}")
            return 0

        registered = 0
        for plugin in enabled_plugins:
            plugin_id = _clean(plugin.name)
            manifest = plugin.manifest or {}
            if not plugin_id or not isinstance(manifest, dict):
                continue
            for definition in _manifest_connector_definitions(plugin_id, manifest):
                try:
                    self.register(definition)
                    registered += 1
                except Exception as exc:
                    Log.warning(f"从插件清单恢复 LLM 连接器 {plugin_id} 失败: {exc}")
        return registered

    def _normalize_connector(self, payload: dict) -> dict:
        """校验并归一化连接器定义：补全默认 Hook、别名、排序与配置状态字段。"""
        if not isinstance(payload, dict):
            raise ValueError("LLM 连接器定义必须是对象")

        connector_id = _clean(payload.get("id") or payload.get("connector_id"))
        plugin_id = _clean(payload.get("plugin_id"))
        if not connector_id:
            raise ValueError("LLM 连接器缺少 id")
        if not plugin_id:
            raise ValueError("LLM 连接器缺少 plugin_id")

        aliases = _aliases(payload.get("aliases"), connector_id)
        missing_config = list(payload.get("missing_config") or [])
        configured = payload.get("configured")
        if configured is None:
            configured = not missing_config

        normalized = dict(payload)
        normalized.update({
            "id": connector_id,
            "connector_id": connector_id,
            "plugin_id": plugin_id,
            "build_hook": _clean(payload.get("build_hook")) or "build_llm_model",
            "models_hook": _clean(payload.get("models_hook") or payload.get("list_models_hook")),
            "aliases": aliases,
            "name": _clean(payload.get("name")) or connector_id,
            "icon": _clean(payload.get("icon")),
            "order": _int(payload.get("order"), 100),
            "enabled": bool(payload.get("enabled", True)),
            "configured": bool(configured) and not missing_config,
            "missing_config": missing_config,
            # 必填设置键随定义保存，供 refresh_configuration_state() 每次读取时重算配置状态
            "required_settings": [
                _clean(item) for item in (payload.get("required_settings") or []) if _clean(item)
            ],
            "supports_model_override": bool(payload.get("supports_model_override", True)),
            "i18n": payload.get("i18n") if isinstance(payload.get("i18n"), dict) else {},
        })
        return normalized

    def _public_connector(self, connector: dict) -> dict:
        """构造对外公开的连接器字段子集（不含内部 Hook 与必填设置）。"""
        return {
            "id": connector["id"],
            "connector_id": connector["id"],
            "name": connector.get("name") or connector["id"],
            "plugin_id": connector.get("plugin_id", ""),
            "icon": connector.get("icon", ""),
            "order": connector.get("order", 100),
            "enabled": bool(connector.get("enabled", True)),
            "configured": bool(connector.get("configured", True)),
            "missing_config": list(connector.get("missing_config") or []),
            "aliases": list(connector.get("aliases") or []),
            "supports_model_override": bool(connector.get("supports_model_override", True)),
            "i18n": connector.get("i18n") if isinstance(connector.get("i18n"), dict) else {},
        }

    def _sorted_connectors(self) -> list[dict]:
        """按 order、名称、id 排序返回连接器定义副本列表。"""
        return sorted(
            (dict(connector) for connector in self._connectors.values()),
            key=lambda item: (item.get("order", 100), item.get("name", ""), item.get("id", "")),
        )

    def _find_connector_id(self, connector_id: str) -> str:
        """按 id 或别名查找连接器规范 id，未找到返回空串。"""
        if connector_id in self._connectors:
            return connector_id
        for candidate_id, connector in self._connectors.items():
            if connector_id in (connector.get("aliases") or []):
                return candidate_id
        return ""

    def _connector_by_id(self, connector_id: str) -> dict | None:
        """按 id 或别名获取连接器定义，未找到返回 None。"""
        found_id = self._find_connector_id(connector_id)
        return self._connectors.get(found_id) if found_id else None

    def _select_connector(self, connector_id: str) -> dict | None:
        """选择生效连接器：指定 id/别名优先，否则唯一启用项或默认偏好项。"""
        enabled = [connector for connector in self._sorted_connectors() if connector.get("enabled", True)]
        if connector_id:
            for connector in enabled:
                if connector_id == connector.get("id") or connector_id in (connector.get("aliases") or []):
                    return connector
            return None
        if len(enabled) == 1:
            return enabled[0]
        for candidate in (DEFAULT_CONNECTOR, "anthropic-compatible"):
            for connector in enabled:
                if candidate == connector.get("id") or candidate in (connector.get("aliases") or []):
                    if connector.get("configured", True):
                        return connector
        return enabled[0] if enabled else None

    def _connector_error(self, connector_id: str) -> RuntimeError:
        """构造连接器不可用的错误信息，附带可用连接器列表。"""
        connectors = self.list_all(include_disabled=False)
        if not connectors:
            return RuntimeError("未发现已注册的 LLM 连接器，请启用并配置一个 LLM 连接器插件。")
        available = ", ".join(connector.get("id", "") for connector in connectors if connector.get("id"))
        if connector_id:
            return RuntimeError(f"LLM 连接器未注册或已禁用: {connector_id}。可用连接器: {available}")
        return RuntimeError(f"未选择 LLM 连接器。可用连接器: {available}")


def _manifest_connector_definitions(plugin_id: str, manifest: dict) -> list[dict]:
    """把插件清单中的 LLM 连接器声明转换为注册表定义。"""
    specs = []
    single_spec = manifest.get("llm_connector")
    if isinstance(single_spec, dict):
        specs.append(single_spec)
    list_spec = manifest.get("llm_connectors")
    if isinstance(list_spec, list):
        specs.extend(item for item in list_spec if isinstance(item, dict))

    if not specs:
        return []

    defaults = _manifest_setting_defaults(manifest)
    settings = _plugin_setting_values(plugin_id, specs, defaults)
    definitions = []
    for spec in specs:
        definition = dict(spec)
        definition["plugin_id"] = plugin_id
        definition.setdefault("build_hook", "build_llm_model")
        definition.setdefault("models_hook", "list_models")

        enabled_setting = _clean(spec.get("enabled_setting") or "enabled")
        if enabled_setting:
            default_enabled = _bool_value(defaults.get(enabled_setting), default=True)
            definition["enabled"] = _bool_value(settings.get(enabled_setting), default=default_enabled)

        required_settings = [
            _clean(item)
            for item in (spec.get("required_settings") or [])
            if _clean(item)
        ]
        manifest_missing = [_clean(item) for item in (spec.get("missing_config") or []) if _clean(item)]
        missing = list(dict.fromkeys([
            *manifest_missing,
            *[
                setting_key
                for setting_key in required_settings
                if not _setting_has_value(settings.get(setting_key, defaults.get(setting_key)))
            ],
        ]))
        definition["missing_config"] = missing
        definition["configured"] = bool(spec.get("configured", True)) and not missing
        definitions.append(definition)
    return definitions


def _manifest_setting_defaults(manifest: dict) -> dict[str, Any]:
    """读取插件清单中的设置默认值，用于未落库时判断配置状态。"""
    defaults: dict[str, Any] = {}
    for item in manifest.get("settings") or []:
        if not isinstance(item, dict):
            continue
        key = _clean(item.get("key"))
        if key:
            defaults[key] = item.get("default", "")
    return defaults


def _plugin_setting_values(plugin_id: str, specs: list[dict], defaults: dict[str, Any]) -> dict[str, Any]:
    """批量读取 LLM 连接器声明关心的插件设置值。"""
    setting_names = set(defaults.keys())
    for spec in specs:
        enabled_setting = _clean(spec.get("enabled_setting") or "enabled")
        if enabled_setting:
            setting_names.add(enabled_setting)
        setting_names.update(_clean(item) for item in (spec.get("required_settings") or []) if _clean(item))
    if not setting_names:
        return {}

    values = dict(defaults)
    try:
        full_keys = [f"plugin.{plugin_id}.{name}" for name in setting_names]
        from src.apps.setting.services import get_settings_values
        rows = get_settings_values(full_keys)
        prefix = f"plugin.{plugin_id}."
        for full_key, value in rows.items():
            key = str(full_key or "")
            if key.startswith(prefix):
                values[key[len(prefix):]] = value
    except Exception as exc:
        Log.warning(f"读取插件 {plugin_id} LLM 连接器设置失败: {exc}")
    return values


def _setting_has_value(value: Any) -> bool:
    """判断设置值是否非空（去空白后非空串即视为已配置）。"""
    return bool(str(value or "").strip())


def _read_connector_setting_values(plugin_id: str, setting_names: Iterable[str]) -> dict[str, Any]:
    """读取连接器声明的必填设置当前值。

    只走设置读取服务，不加载插件代码，因此可安全用于请求路径上的
    配置状态重算。读取失败时返回空字典，让调用方把该项视为缺失。
    """
    names = [str(name) for name in setting_names if str(name or "").strip()]
    if not names:
        return {}
    try:
        from src.apps.setting.services import get_settings_values
        rows = get_settings_values([f"plugin.{plugin_id}.{name}" for name in names])
    except Exception as exc:
        Log.warning(f"读取插件 {plugin_id} LLM 连接器设置失败: {exc}")
        return {}
    prefix = f"plugin.{plugin_id}."
    values: dict[str, Any] = {}
    for full_key, value in rows.items():
        key = str(full_key or "")
        if key.startswith(prefix):
            values[key[len(prefix):]] = value
    return values


def _bool_value(value: Any, *, default: bool = False) -> bool:
    """把多种真值写法（bool/字符串 1/true/yes/on 等）解析为布尔值。"""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


connector_registry = ConnectorRegistry()


def _connector_id_from_payload(payload: Any) -> str:
    """从请求载荷的多个兼容键中提取连接器 id。"""
    if isinstance(payload, dict):
        return _clean(
            payload.get("id")
            or payload.get("connector_id")
            or payload.get("llm_connector")
            or payload.get("yolo_connector")
            or payload.get("ai_safety_llm_connector")
        )
    return _clean(payload)


def _model_name_from_payload(payload: dict) -> str:
    """从请求载荷的多个兼容键中提取模型名称。"""
    return _clean(
        payload.get("model_name")
        or payload.get("model")
        or payload.get("llm_model")
        or payload.get("yolo_model")
        or payload.get("ai_safety_llm_model")
    )


def _connector_option(connector: dict) -> dict:
    """把连接器定义转换为下拉选项形态（标题附禁用/未配置状态后缀）。"""
    connector_id = _clean(connector.get("id") or connector.get("connector_id"))
    name = _clean(connector.get("name")) or connector_id
    status_parts = []
    if not connector.get("enabled", True):
        status_parts.append("已禁用")
    if not connector.get("configured", True):
        status_parts.append("未配置")
    suffix = f"（{' / '.join(status_parts)}）" if status_parts else ""
    return {
        "title": f"{name}{suffix}",
        "value": connector_id,
        "id": connector_id,
        "name": name,
        "plugin_id": connector.get("plugin_id", ""),
        "enabled": bool(connector.get("enabled", True)),
        "configured": bool(connector.get("configured", True)),
        "missing_config": list(connector.get("missing_config") or []),
    }


def _aliases(values, connector_id: str) -> list[str]:
    """整理别名列表：去空去重，并把连接器 id 置于首位。"""
    aliases: list[str] = []
    for value in values or []:
        alias = _clean(value)
        if alias and alias not in aliases:
            aliases.append(alias)
    if connector_id not in aliases:
        aliases.insert(0, connector_id)
    return aliases


def _purpose(payload: dict) -> str:
    """从载荷解析用途标记：yolo 或默认 chat。"""
    return "yolo" if _clean((payload or {}).get("purpose")).lower() == "yolo" else "chat"


def _clean(value: Any) -> str:
    """把任意值安全转为去空白字符串。"""
    return str(value or "").strip()


def _int(value: Any, default: int) -> int:
    """尽力转整数，失败时返回默认值。"""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _failure(code: str, message: str) -> dict:
    """构造模型列表查询失败的统一响应结构。"""
    return {"ok": False, "code": code, "message": message, "models": []}
