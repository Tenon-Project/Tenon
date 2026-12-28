"""系统二次验证核心注册表：聚合适配器并统一调度验证 / 绑定 Hook。

内置 2FA 服务商由插件适配器注册进来；本模块只做注册、选择与 Hook
编排，具体验证逻辑归属各服务商适配器插件。
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any

from django.apps import apps

from src.util.logger import Log


MESSAGES = {
    "disabled": "二次验证未启用",
    "provider_registered": "二次验证服务商已注册",
    "provider_missing": "二次验证服务商不可用",
    "provider_error": "二次验证服务商配置或审批错误",
    "required": "需要完成二次验证",
    "invalid": "二次验证失败",
    "not_bound": "当前用户未绑定二次验证方式",
}

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_ALLOWED_LAYOUTS = frozenset({"inline", "page", "drawer", "card", "dialog", "hidden", "compact"})
_MAX_VERIFIER_STYLES = 20
_MAX_JSON_DEPTH = 4
_MAX_JSON_ITEMS = 80


@dataclass(frozen=True)
class TwoFactorVerifierStyle:
    """前端可嵌入的二次验证器样式声明。"""

    id: str
    style: str
    component: str
    layout: str
    title: str = ""
    description: str = ""
    icon: str = ""
    order: int = 100
    scopes: tuple[str, ...] = field(default_factory=tuple)
    input_config: dict[str, Any] = field(default_factory=dict)
    challenge: dict[str, Any] = field(default_factory=dict)
    props: dict[str, Any] = field(default_factory=dict)
    component_meta: dict[str, Any] = field(default_factory=dict)
    i18n: dict[str, Any] = field(default_factory=dict)

    def to_public(self) -> dict[str, Any]:
        """转换为对外公开的样式字典（``input_config`` 重命名为 ``input``）。"""
        data = asdict(self)
        data["scopes"] = list(self.scopes)
        data["input"] = data.pop("input_config")
        return data


class TwoFactorRegistry:
    """系统二次验证核心注册表，负责聚合适配器并调度插件 Hook。"""

    _instance: "TwoFactorRegistry | None" = None

    def __new__(cls):
        """进程级单例构造，首次创建时初始化服务商字典。"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._providers = {}
        return cls._instance

    def register_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        """注册二次验证服务商（同 ID 幂等覆盖）。

        Args:
            provider: 服务商定义字典。

        Returns:
            含公开服务商信息的统一响应字典。

        Raises:
            ValueError: 定义不是对象或 ID 为空时抛出。
        """
        normalized = self._normalize_provider(provider)
        self._providers[normalized["id"]] = normalized
        Log.info(f"二次验证服务商已注册: {normalized['id']}")
        return {
            "status": 1,
            "msg": MESSAGES["provider_registered"],
            "data": self._public_provider(normalized),
        }

    def unregister_provider(self, provider_id: str) -> dict[str, Any]:
        """注销指定 ID 的服务商；不存在时静默忽略。"""
        provider_id = str(provider_id or "").strip()
        self._providers.pop(provider_id, None)
        Log.info(f"二次验证服务商已注销: {provider_id}")
        return {"status": 1}

    def get_provider(self, provider_id: str) -> dict[str, Any] | None:
        """按 ID 获取服务商公开视图，未注册返回 ``None``。"""
        provider = self._providers.get(str(provider_id or "").strip())
        if not provider:
            return None
        item = dict(provider)
        item["verifier_styles"] = [
            style.to_public() if isinstance(style, TwoFactorVerifierStyle) else style
            for style in item.get("verifier_styles", [])
        ]
        return item

    def list_providers(
        self,
        payload: dict[str, Any] | None = None,
        include_disabled: bool = False,
    ) -> list[dict[str, Any]]:
        """列出服务商公开视图，按 order 排序。

        Args:
            payload: 可选请求载荷（可携带 ``include_disabled``）。
            include_disabled: 是否包含已禁用服务商。

        Returns:
            服务商公开视图列表。
        """
        if isinstance(payload, dict):
            include_disabled = bool(payload.get("include_disabled", include_disabled))
        providers = []
        for provider in self._providers.values():
            if not include_disabled and not provider.get("enabled", True):
                continue
            providers.append(self._public_provider(provider))
        providers.sort(key=lambda item: item.get("order", 100))
        return providers

    def user_state(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """汇总当前用户的二次验证绑定状态与可用方式。

        Args:
            payload: 查询载荷（可携带 ``force_required`` 等）。

        Returns:
            含 enabled / bound / required / methods 等字段的状态字典。
        """
        payload = payload or {}
        if not self._is_enabled():
            return {
                "enabled": False,
                "bound": False,
                "required": False,
                "methods": [],
                "available_methods": [],
                "preferred_method": "",
            }

        available = self.list_providers(include_disabled=False)
        bound_methods = []
        ready_providers = self._ready_providers()
        # Distinguish a positively checked absence from a provider error or
        # unconfigured provider; Guard must not downgrade on an unknown state.
        enrollment_checked = bool(ready_providers) and len(ready_providers) == len(available)
        for provider in ready_providers:
            state = self._provider_user_state(provider, payload)
            if not isinstance(state, dict) or type(state.get("bound")) is not bool:
                enrollment_checked = False
                state = {}
            if state.get("bound"):
                method = self._public_provider(provider)
                method.update(state.get("method") or {})
                method["bound"] = True
                bound_methods.append(method)

        preferred = self._preferred_provider()
        if not preferred and available:
            preferred = available[0]["id"]

        return {
            "enabled": True,
            "bound": bool(bound_methods),
            "required": bool(bound_methods) or bool(payload.get("force_required", False)),
            "methods": bound_methods,
            "available_methods": available,
            "preferred_method": str(preferred or ""),
            "enrollment_checked": enrollment_checked,
        }

    def batch_user_methods(
        self,
        users_with_payloads: list[tuple[int, dict[str, Any]]],
    ) -> dict[int, list[dict[str, Any]]]:
        """批量查询多用户已绑定二次验证方式，复用全局配置与服务商清单。"""
        result: dict[int, list[dict[str, Any]]] = {uid: [] for uid, _ in users_with_payloads}
        if not users_with_payloads or not self._is_enabled():
            return result
        ready_providers = self._ready_providers()
        if not ready_providers:
            return result

        from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context

        public_providers = [(provider, self._public_provider(provider)) for provider in ready_providers]
        for uid, payload in users_with_payloads:
            if not isinstance(uid, int) or uid <= 0:
                continue
            invocation = create_invocation_context(
                caller_plugin_id="system",
                target_plugin_id="two-factor",
                capability="plugin.hook",
                callable_name="user_state",
                actor_user_id=uid,
            )
            with InvocationContextManager(invocation):
                bound_methods = result[uid]
                for provider, public_base in public_providers:
                    state = self._provider_user_state(provider, payload)
                    if isinstance(state, dict) and state.get("bound"):
                        method = dict(public_base)
                        method.update(state.get("method") or {})
                        method["bound"] = True
                        bound_methods.append(method)
        return result

    def invoke_for_user(
        self, hook_name: str, payload: dict[str, Any], *, actor_user_id: int | None,
    ) -> dict[str, Any] | None:
        """以宿主已确认的最终用户身份调用二次验证适配器。"""
        from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context

        handlers = {
            "user_state": self.user_state,
            "verify": self.verify,
            "bind_start": self.bind_start,
            "bind_confirm": self.bind_confirm,
            "unbind": self.unbind,
            "challenge": self.challenge,
        }
        handler = handlers.get(hook_name)
        if handler is None:
            return None
        if actor_user_id is not None and (type(actor_user_id) is not int or actor_user_id <= 0):
            raise ValueError("二次验证用户身份无效")
        invocation = create_invocation_context(
            caller_plugin_id="system",
            target_plugin_id="two-factor",
            capability="plugin.hook",
            callable_name=hook_name,
            actor_user_id=actor_user_id,
        )
        with InvocationContextManager(invocation):
            result = handler(payload)
        return result if isinstance(result, dict) else None

    def verify(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """校验当前用户的二次验证码。

        Args:
            payload: 校验载荷（含验证码或 ``method``）。

        Returns:
            含 success / required / code 等字段的校验结果字典。
        """
        payload = payload or {}
        if not self._is_enabled():
            return {"success": True, "required": False}

        state = self.user_state(payload)
        required = bool(payload.get("force_required", False)) or bool(state.get("bound"))
        if not required:
            return {"success": True, "required": False}

        provider = self._select_provider_for_verify(payload, state)
        if not provider:
            return {
                "success": False,
                "required": True,
                "code": "2FA_NOT_BOUND",
                "msg": MESSAGES["not_bound"],
                "methods": state.get("methods", []),
            }

        code = self._extract_code(payload)
        if not code:
            return {
                "success": False,
                "required": True,
                "code": "2FA_REQUIRED",
                "msg": MESSAGES["required"],
                "methods": state.get("methods", []),
            }

        result = self._call_provider_hook(provider, "verify_hook", payload)
        if isinstance(result, dict) and result.get("success"):
            return {"success": True, "required": True, "method": provider["id"]}
        return {
            "success": False,
            "required": True,
            "code": (result or {}).get("code") or "INVALID_2FA",
            "msg": (result or {}).get("msg") or MESSAGES["invalid"],
            "method": provider["id"],
        }

    def bind_start(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """发起绑定流程：调用服务商的 bind_start Hook。"""
        payload = payload or {}
        provider = self._provider_for_method(payload.get("method")) or self._active_provider()
        if not provider:
            return self._provider_missing()
        return self._provider_result(provider, "bind_start_hook", payload)

    def bind_confirm(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """确认绑定流程：调用服务商的 bind_confirm Hook。"""
        payload = payload or {}
        provider = self._provider_for_method(payload.get("method")) or self._active_provider()
        if not provider:
            return self._provider_missing()
        return self._provider_result(provider, "bind_confirm_hook", payload)

    def unbind(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """解绑流程：调用服务商的 unbind Hook。"""
        payload = payload or {}
        provider = self._provider_for_method(payload.get("method")) or self._provider_for_bound_user(payload)
        if not provider:
            return self._provider_missing()
        return self._provider_result(provider, "unbind_hook", payload)

    def challenge(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """挑战流程：调用服务商的 challenge Hook。"""
        payload = payload or {}
        provider = self._provider_for_method(payload.get("method")) or self._provider_for_bound_user(payload)
        if not provider:
            return self._provider_missing()
        return self._provider_result(provider, "challenge_hook", payload)

    def clear(self) -> None:
        """清空全部已注册服务商（测试 / 重载场景）。"""
        self._providers.clear()

    def _normalize_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        """归一化服务商定义：补齐默认值并生成验证器样式。"""
        if not isinstance(provider, dict):
            raise ValueError("二次验证服务商定义必须是对象")
        provider_id = str(provider.get("id") or "").strip()
        if not provider_id:
            raise ValueError("二次验证服务商 ID 不能为空")
        normalized = {
            "id": provider_id,
            "name": str(provider.get("name") or provider_id).strip(),
            "type": str(provider.get("type") or provider_id).strip(),
            "icon": str(provider.get("icon") or "mdi-two-factor-authentication").strip(),
            "order": int(provider.get("order") or 100),
            "enabled": bool(provider.get("enabled", True)),
            "configured": provider.get("configured"),
            "missing_config": list(provider.get("missing_config") or []),
            "plugin_id": str(provider.get("plugin_id") or provider.get("adapter_plugin_id") or "").strip(),
            "user_state_hook": str(provider.get("user_state_hook") or "user_state").strip(),
            "verify_hook": str(provider.get("verify_hook") or "verify").strip(),
            "bind_start_hook": str(provider.get("bind_start_hook") or "bind_start").strip(),
            "bind_confirm_hook": str(provider.get("bind_confirm_hook") or "bind_confirm").strip(),
            "unbind_hook": str(provider.get("unbind_hook") or "unbind").strip(),
            "challenge_hook": str(provider.get("challenge_hook") or "challenge").strip(),
            "client_config": provider.get("client_config") if isinstance(provider.get("client_config"), dict) else {},
            "verifier_styles": (),
            "i18n": provider.get("i18n") if isinstance(provider.get("i18n"), dict) else {},
        }
        styles = self._normalize_verifier_styles({**provider, **normalized})
        normalized["verifier_styles"] = styles
        normalized["default_verifier_style"] = self._normalize_default_verifier_style(
            {**provider, **normalized},
            styles,
        )
        return normalized

    def _public_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        """构造服务商的对外公开视图（收敛内部字段）。"""
        missing = list(dict.fromkeys(provider.get("missing_config") or []))
        configured = provider.get("configured")
        if configured is None:
            configured = not missing
        return {
            "id": provider["id"],
            "name": provider.get("name") or provider["id"],
            "type": provider.get("type") or provider["id"],
            "icon": provider.get("icon"),
            "order": int(provider.get("order") or 100),
            "enabled": bool(provider.get("enabled", True)),
            "configured": bool(provider.get("enabled", True)) and bool(configured) and not missing,
            "missing_config": missing,
            "client_config": provider.get("client_config") or {},
            "verifier_styles": [
                style.to_public() if isinstance(style, TwoFactorVerifierStyle) else style
                for style in provider.get("verifier_styles", [])
            ],
            "default_verifier_style": provider.get("default_verifier_style") or "",
        }

    def _is_enabled(self) -> bool:
        """总开关开启且至少存在一个就绪服务商时返回 ``True``。"""
        return bool(_setting("two_factor.enabled", True, bool)) and len(self._ready_providers()) > 0

    def _preferred_provider(self) -> str:
        """返回系统配置的首选服务商 ID。"""
        return str(_setting("two_factor.preferred_provider", "totp", str)).strip()

    def _ready_providers(self) -> list[dict[str, Any]]:
        """返回已启用且配置完整的服务商，按 order 排序。"""
        ready = []
        for provider in self._providers.values():
            public = self._public_provider(provider)
            if public.get("enabled") and public.get("configured"):
                ready.append(provider)
        ready.sort(key=lambda item: int(item.get("order") or 100))
        return ready

    def _active_provider(self) -> dict[str, Any] | None:
        """返回当前生效服务商：首选可用时优先，否则取首个就绪项。"""
        preferred = self._provider_for_method(self._preferred_provider())
        if preferred and self._public_provider(preferred).get("configured"):
            return preferred
        ready = self._ready_providers()
        return ready[0] if ready else None

    def _provider_for_method(self, method: Any) -> dict[str, Any] | None:
        """按方式 ID 查找可用服务商；不可用返回 ``None``。"""
        method = str(method or "").strip()
        if not method:
            return None
        provider = self._providers.get(method)
        if not provider:
            return None
        public = self._public_provider(provider)
        if not public.get("enabled") or not public.get("configured"):
            return None
        return provider

    def _provider_for_bound_user(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        """查找当前用户已绑定的服务商；未绑定返回 ``None``。"""
        for provider in self._ready_providers():
            state = self._provider_user_state(provider, payload)
            if isinstance(state, dict) and state.get("bound"):
                return provider
        return None

    def _select_provider_for_verify(
        self,
        payload: dict[str, Any],
        state: dict[str, Any],
    ) -> dict[str, Any] | None:
        """为校验选择服务商：显式 method 优先，其次首个已绑定方式。"""
        requested = self._provider_for_method(payload.get("method"))
        if requested:
            return requested
        methods = state.get("methods") or []
        if methods:
            return self._provider_for_method(methods[0].get("id"))
        return self._provider_for_bound_user(payload)

    def _provider_user_state(self, provider: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        """调用服务商 user_state Hook 并把结果收敛为字典。"""
        result = self._call_provider_hook(provider, "user_state_hook", payload)
        return result if isinstance(result, dict) else {}

    def _provider_result(
        self,
        provider: dict[str, Any],
        hook_key: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """调用服务商 Hook 并补齐 method / 客户端配置等默认字段。"""
        result = self._call_provider_hook(provider, hook_key, payload)
        if isinstance(result, dict):
            result.setdefault("method", provider["id"])
            method = self._public_provider(provider)
            result.setdefault("client_config", method.get("client_config") or {})
            result.setdefault("verifier_styles", method.get("verifier_styles") or [])
            result.setdefault("default_verifier_style", method.get("default_verifier_style") or "")
            return result
        return {
            "success": False,
            "code": "2FA_PROVIDER_ERROR",
            "msg": MESSAGES["provider_error"],
            "method": provider["id"],
        }

    def _call_provider_hook(
        self,
        provider: dict[str, Any],
        hook_key: str,
        payload: dict[str, Any],
    ) -> Any:
        """经插件 Hook 总线调用服务商 Hook；异常时返回错误字典。"""
        target_plugin_id = self._provider_plugin_id(provider)
        hook_name = provider.get(hook_key) or hook_key.replace("_hook", "")
        try:
            from src.apps.plugin.core.manager import plugin_manager

            return plugin_manager.registry.trigger_plugin_hook(
                "system",
                target_plugin_id,
                hook_name,
                payload or {},
            )
        except Exception as exc:
            Log.warning(f"二次验证服务商 {provider['id']} Hook {hook_name} 执行失败: {exc}")
            return {
                "success": False,
                "code": "2FA_PROVIDER_ERROR",
                "msg": f"{MESSAGES['provider_error']}: {exc}",
            }

    def _provider_plugin_id(self, provider: dict[str, Any]) -> str:
        """解析服务商归属插件 ID，缺省按 ``2fa-<id>`` 推导。"""
        plugin_id = str(provider.get("plugin_id") or "").strip()
        if plugin_id:
            return plugin_id
        return f"2fa-{provider.get('id')}"

    def _extract_code(self, payload: dict[str, Any]) -> str:
        """从载荷中提取二次验证码（兼容多种历史字段名）。"""
        if payload.get("code"):
            return str(payload.get("code") or "")
        request_data = payload.get("request_data") or {}
        if not isinstance(request_data, dict):
            return ""
        two_factor = request_data.get("two_factor") or {}
        if isinstance(two_factor, dict) and two_factor.get("code"):
            return str(two_factor.get("code") or "")
        return str(
            request_data.get("two_factor_code")
            or request_data.get("otp_code")
            or request_data.get("code")
            or ""
        )

    @staticmethod
    def _provider_missing() -> dict[str, Any]:
        """构造服务商不可用的统一错误字典。"""
        return {
            "success": False,
            "code": "2FA_PROVIDER_MISSING",
            "msg": MESSAGES["provider_missing"],
        }

    def _normalize_verifier_styles(self, provider: dict[str, Any]) -> list[TwoFactorVerifierStyle]:
        """归一化验证器样式列表；未声明时生成默认样式。"""
        raw_styles = provider.get("verifier_styles") or provider.get("verifiers")
        if raw_styles is None:
            return [self._default_verifier_style(provider)]
        if not isinstance(raw_styles, list):
            raise ValueError("二次验证器样式 verifier_styles 必须是列表")
        if len(raw_styles) > _MAX_VERIFIER_STYLES:
            raise ValueError("二次验证器样式数量超出限制")

        seen: set[str] = set()
        styles: list[TwoFactorVerifierStyle] = []
        for index, raw_style in enumerate(raw_styles):
            if not isinstance(raw_style, dict):
                raise ValueError("二次验证器样式必须是对象")
            style = self._normalize_verifier_style(provider, raw_style, index)
            if style.id in seen:
                raise ValueError(f"二次验证器样式 ID 重复: {style.id}")
            seen.add(style.id)
            styles.append(style)
        styles.sort(key=lambda item: item.order)
        return styles

    def _normalize_verifier_style(
        self,
        provider: dict[str, Any],
        raw_style: dict[str, Any],
        index: int,
    ) -> TwoFactorVerifierStyle:
        """归一化单个验证器样式声明并校验字段合法性。"""
        provider_id = str(provider.get("id") or "two_factor").strip()
        style_id = raw_style.get("id") or f"{provider_id}.style.{index + 1}"
        style_id = _safe_token(style_id, "二次验证器样式 ID")
        style = _safe_token(raw_style.get("style") or raw_style.get("type") or "code_input", "二次验证器样式类型").lower()
        component = _safe_token(raw_style.get("component") or "builtin:two-factor-code", "二次验证器组件")
        layout = str(raw_style.get("layout") or "inline").strip().lower()
        if layout not in _ALLOWED_LAYOUTS:
            raise ValueError(f"二次验证器布局不支持: {layout}")
        return TwoFactorVerifierStyle(
            id=style_id,
            style=style,
            component=component,
            layout=layout,
            title=str(raw_style.get("title") or "")[:80],
            description=str(raw_style.get("description") or "")[:240],
            icon=str(raw_style.get("icon") or provider.get("icon") or ""),
            order=_bounded_int(raw_style.get("order"), 100, 0, 10000),
            scopes=tuple(_normalize_string_list(raw_style.get("scopes") or raw_style.get("scenes") or ["login", "operation"])),
            input_config=_public_json_dict(raw_style.get("input") or raw_style.get("input_config") or {}),
            challenge=_public_json_dict(raw_style.get("challenge") or {}),
            props=_public_json_dict(raw_style.get("props") or {}),
            component_meta=_component_meta(raw_style),
            i18n=_public_json_dict(raw_style.get("i18n") or {}),
        )

    def _default_verifier_style(self, provider: dict[str, Any]) -> TwoFactorVerifierStyle:
        """按服务商 client_config 生成默认验证码输入样式。"""
        provider_id = str(provider.get("id") or "two_factor").strip()
        client_config = provider.get("client_config") if isinstance(provider.get("client_config"), dict) else {}
        length = _bounded_int(client_config.get("code_length"), 6, 1, 64)
        mode = str(client_config.get("input_mode") or "text")[:32]
        return TwoFactorVerifierStyle(
            id=f"{provider_id}.default",
            style="code_input",
            component="builtin:two-factor-code",
            layout="inline",
            title=str(provider.get("name") or "")[:80],
            description="",
            icon=str(provider.get("icon") or "mdi-two-factor-authentication"),
            order=100,
            scopes=("login", "operation", "unbind"),
            input_config={
                "name": "code",
                "mode": mode,
                "length": length,
                "autocomplete": "one-time-code",
            },
            challenge={"required": False},
            props=_public_json_dict(provider.get("props") or {}),
            component_meta={},
            i18n=_public_json_dict(provider.get("i18n") or {}),
        )

    @staticmethod
    def _normalize_default_verifier_style(
        provider: dict[str, Any],
        styles: list[TwoFactorVerifierStyle],
    ) -> str:
        """解析默认验证器样式 ID；未匹配时回退首个样式。"""
        requested = str(
            provider.get("default_verifier_style")
            or provider.get("default_verifier")
            or provider.get("default_style")
            or ""
        ).strip()
        if requested:
            for style in styles:
                if style.id == requested:
                    return requested
        return styles[0].id if styles else ""


def _safe_token(value: Any, label: str) -> str:
    """校验并返回安全的标识符 token；格式不合法时抛出 ``ValueError``。"""
    token = str(value or "").strip()
    if not token or not _SAFE_TOKEN_RE.match(token):
        raise ValueError(f"{label} 格式不合法")
    return token


def _bounded_int(value: Any, default: int, min_value: int, max_value: int) -> int:
    """把值收敛为 ``[min_value, max_value]`` 内的整数，非法时取默认值。"""
    try:
        number = int(value)
    except Exception:
        number = default
    return max(min_value, min(max_value, number))


def _normalize_string_list(value: Any) -> list[str]:
    """归一化字符串列表：去空、去非法 token、去重。"""
    raw_items = value if isinstance(value, list) else [value]
    items: list[str] = []
    for item in raw_items:
        token = str(item or "").strip()
        if not token:
            continue
        if not _SAFE_TOKEN_RE.match(token):
            continue
        if token not in items:
            items.append(token)
    return items


def _public_json_dict(value: Any) -> dict[str, Any]:
    """把值收敛为可公开的安全 JSON 字典；非字典返回空字典。"""
    if not isinstance(value, dict):
        return {}
    normalized = _public_json_value(value, depth=0)
    return normalized if isinstance(normalized, dict) else {}


def _public_json_value(value: Any, depth: int = 0) -> Any:
    """递归收敛 JSON 值：限深度、限条数、过滤非法键。"""
    if depth > _MAX_JSON_DEPTH:
        return None
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_JSON_ITEMS:
                return result
            key_text = str(key or "").strip()
            if not _SAFE_KEY_RE.match(key_text):
                continue
            result[key_text] = _public_json_value(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_public_json_value(item, depth + 1) for item in list(value)[:_MAX_JSON_ITEMS]]
    return str(value)[:240]


def _component_meta(raw_style: dict[str, Any]) -> dict[str, Any]:
    """合并组件元数据与旧版顶层样式字段（styles / scripts 等）。"""
    meta = _public_json_dict(raw_style.get("component_meta") or {})
    for key in ("styles", "scripts", "frontend_dependencies", "frontend_version", "i18n_locales"):
        if key in raw_style and key not in meta:
            meta[key] = _public_json_value(raw_style.get(key), depth=0)
    return meta


def _setting(key: str, default: Any, value_type: type) -> Any:
    """读取系统配置。"""
    try:
        from src.apps.setting.models import Settings

        row = Settings.objects.filter(key=key).first()
        if row is None:
            return default
        return Settings.cast_to_type(row.value, value_type)
    except Exception:
        try:
            config = apps.get_app_config("setting").get_config_entity()
            return config.get_item(key).unwrap()
        except Exception:
            return default


two_factor_registry = TwoFactorRegistry()
