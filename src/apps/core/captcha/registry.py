"""系统验证码核心注册表：服务商注册管理、登录验证码触发策略与适配器 Hook 调度。"""
from __future__ import annotations

from typing import Any

from django.apps import apps

from src.util.Request import RequestLoadJson, RequestLoadQuery, getClientIp
from src.util.logger import Log
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text


MESSAGES = {
    "zh-hans": {
        "disabled": "验证码未启用",
        "provider_missing": "验证码服务商不可用",
        "provider_disabled": "验证码服务商未启用",
        "captcha_required": "请先完成验证码验证",
        "invalid_captcha": "验证码错误，请重新输入",
        "unsupported_provider": "验证码服务商不支持此操作",
        "provider_registered": "验证码服务商已注册",
        "provider_error": "验证码服务商配置或审批错误",
    },
    "en": {
        "disabled": "Captcha is disabled",
        "provider_missing": "Captcha provider is unavailable",
        "provider_disabled": "Captcha provider is disabled",
        "captcha_required": "Complete captcha verification first",
        "invalid_captcha": "Captcha verification failed. Try again.",
        "unsupported_provider": "The captcha provider does not support this operation",
        "provider_registered": "Captcha provider registered",
        "provider_error": "Captcha provider configuration or approval error",
    },
}


def _message(key, lang="zh-hans"):
    """按语言取提示文案，语言缺失回退简体中文，键缺失原样返回 key。

    Args:
        key: 文案键名。
        lang: 目标语言标识。

    Returns:
        对应语言的文案字符串。
    """
    return MESSAGES.get(lang, MESSAGES["zh-hans"]).get(key, key)


def _json_response(status, code, lang="zh-hans", data=None, http_status=200):
    """构造统一格式的 JSON 响应，文案优先取 i18n 词条并以内置文案兜底。

    Args:
        status: 业务状态：1 成功、-1 失败（错误）、其它为一般失败。
        code: 业务码，同时作为 i18n 词条与兜底文案键。
        lang: 响应语言。
        data: 附加数据。
        http_status: HTTP 状态码。

    Returns:
        统一响应对象。
    """
    fallback = _message(code, lang)
    if status == 1:
        return api_success(
            data=data or {},
            message=i18n_text(f"api.auth.{code}", fallback=fallback),
            http_status=http_status,
        )
    if status == -1:
        return api_error(
            message=i18n_text(f"api.auth.{code}", fallback=fallback),
            code=code.upper(),
            http_status=http_status,
            data=data or {},
        )
    return api_fail(
        message=i18n_text(f"api.auth.{code}", fallback=fallback),
        code=code.upper(),
        http_status=http_status,
        data=data or {},
    )


def _is_provider_error_code(code) -> bool:
    """判断错误码是否属于服务商配置/审批类错误（CAPTCHA_PROVIDER_ 前缀）。"""
    return str(code or "").startswith("CAPTCHA_PROVIDER_")


def _preferred_language(request) -> str:
    """从请求中解析首选前端语言。

    Args:
        request: HTTP 请求对象，依次读取 lang 查询参数与 Accept-Language 头。

    Returns:
        en 或 zh-hans（默认）。
    """
    query = RequestLoadQuery(request)
    lang = str(query.get("lang") or request.headers.get("Accept-Language", "")).lower()
    if lang.startswith("en"):
        return "en"
    return "zh-hans"


class CaptchaRegistry:
    """系统验证码核心注册表，负责登录验证码策略和适配器 Hook 调度。"""

    _instance: "CaptchaRegistry | None" = None

    def __new__(cls):
        """创建单例实例，首次实例化时初始化服务商字典。"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._providers = {}
        return cls._instance

    def register_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        """注册（或覆盖）一个验证码服务商。

        Args:
            provider: 服务商定义字典。

        Returns:
            含状态码与公开服务商信息的响应字典。
        """
        normalized = self._normalize_provider(provider)
        self._providers[normalized["id"]] = normalized
        Log.info(f"验证码服务商已注册: {normalized['id']}")
        return {
            "status": 1,
            "msg": _message("provider_registered"),
            "data": self._public_provider(normalized),
        }

    def unregister_provider(self, provider_id: str) -> dict[str, Any]:
        """注销指定服务商，不存在时静默忽略。

        Args:
            provider_id: 服务商 ID。

        Returns:
            含状态码的响应字典。
        """
        provider_id = str(provider_id or "").strip()
        self._providers.pop(provider_id, None)
        Log.info(f"验证码服务商已注销: {provider_id}")
        return {"status": 1}

    def get_provider(self, provider_id: str) -> dict[str, Any] | None:
        """按 ID 获取服务商定义。

        Args:
            provider_id: 服务商 ID。

        Returns:
            服务商定义字典副本；不存在时返回 None。
        """
        provider = self._providers.get(str(provider_id or "").strip())
        return dict(provider) if provider else None

    def list_providers(self, lang="zh-hans", include_disabled=False) -> list[dict[str, Any]]:
        """列出公开信息形态的服务商，按 order 升序排列。

        Args:
            lang: 展示语言。
            include_disabled: 是否包含已禁用的服务商。

        Returns:
            公开服务商信息列表。
        """
        providers = []
        for provider in self._providers.values():
            if not include_disabled and not provider.get("enabled", True):
                continue
            providers.append(self._public_provider(provider, lang))
        providers.sort(key=lambda item: item.get("order", 100))
        return providers

    def before_login_password_verify(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """登录密码校验前的验证码策略钩子：按失败次数阈值决定是否要求验证码。

        Args:
            payload: 上下文字典，可含 failed_count 与 request_data（内含验证码作答字段）。

        Returns:
            含 required/verified 的策略结果；需要作答且未通过时附 code、msg 与新 challenge。
        """
        payload = payload or {}
        threshold = self._threshold()
        failed_count = int(payload.get("failed_count") or 0)
        if not self._is_enabled() or failed_count < threshold:
            return {"required": False, "verified": True}

        provider = self._active_provider()
        if not provider:
            return {"required": False, "verified": True}

        request_data = payload.get("request_data") or {}
        token_payload = request_data.get("captcha") or {
            "provider": request_data.get("captcha_provider"),
            "token": request_data.get("captcha_token"),
            "challenge_id": request_data.get("captcha_challenge_id"),
            "answer": request_data.get("captcha_answer"),
            "ticket": request_data.get("captcha_ticket"),
            "randstr": request_data.get("captcha_randstr"),
        }
        if not self._has_captcha_response(token_payload):
            return self._captcha_required(provider)

        result = self._verify_with_provider(provider, token_payload, payload)
        if result.get("success"):
            return {"required": True, "verified": True, "provider": provider["id"]}

        code = result.get("code") or "INVALID_CAPTCHA"
        captcha_error = "provider_error" if _is_provider_error_code(code) else "invalid"
        return {
            "required": True,
            "verified": False,
            "code": code,
            "msg": self._login_failure_message(code, result),
            "captcha": self._public_challenge(provider, error=captcha_error),
        }

    def api_state(self, request):
        """API 入口：返回验证码功能状态（是否启用、触发阈值与当前服务商）。

        Args:
            request: HTTP 请求对象。

        Returns:
            统一 JSON 响应；未启用或无可用服务商时返回对应错误码。
        """
        lang = _preferred_language(request)
        if not self._is_enabled():
            return _json_response(0, "disabled", lang, http_status=403)
        provider = self._active_provider()
        if not provider:
            return _json_response(0, "provider_missing", lang, http_status=404)
        return api_success(
            data={
                "enabled": True,
                "threshold": self._threshold(),
                "provider": self._public_provider(provider, lang),
            }
        )

    def api_challenge(self, request):
        """API 入口：获取当前服务商的验证码 challenge。

        Args:
            request: HTTP 请求对象。

        Returns:
            含 challenge 数据的成功响应；服务商错误时返回失败响应。
        """
        lang = _preferred_language(request)
        if not self._is_enabled():
            return _json_response(0, "disabled", lang, http_status=403)
        provider = self._active_provider()
        if not provider:
            return _json_response(0, "provider_missing", lang, http_status=404)
        challenge = self._public_challenge(provider)
        if challenge.get("provider_error"):
            return self._provider_error_response(challenge, lang)
        return api_success(data=challenge)

    def api_providers(self, request):
        """API 入口：返回已注册的验证码服务商列表。

        Args:
            request: HTTP 请求对象，查询参数可含 include_disabled。

        Returns:
            统一成功响应。
        """
        query = RequestLoadQuery(request)
        lang = _preferred_language(request)
        include_disabled = str(query.get("include_disabled") or "").lower() in ("1", "true", "yes")
        return api_success(data=self.list_providers(lang, include_disabled=include_disabled))

    def api_verify(self, request):
        """API 入口：校验验证码作答。

        Args:
            request: 含验证码作答字段的 JSON 请求。

        Returns:
            校验通过返回成功响应；服务商错误返回失败响应；作答错误返回 401。
        """
        lang = _preferred_language(request)
        if not self._is_enabled():
            return _json_response(0, "disabled", lang, http_status=403)
        provider = self._active_provider()
        if not provider:
            return _json_response(0, "provider_missing", lang, http_status=404)
        payload = RequestLoadJson(request)
        result = self._verify_with_provider(
            provider,
            payload,
            {
                "ip": getClientIp(request),
                "request_data": payload,
                "headers": {},
            },
        )
        if result.get("success"):
            return api_success(data={"provider": provider["id"]})
        if _is_provider_error_code(result.get("code")):
            return self._provider_error_response(result, lang)
        return _json_response(0, "invalid_captcha", lang, result, http_status=401)

    def clear(self) -> None:
        """清空所有已注册的服务商。"""
        self._providers.clear()

    def _normalize_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        """校验并归一化服务商定义，补齐默认值。

        Args:
            provider: 原始服务商定义。

        Returns:
            归一化后的服务商字典。

        Raises:
            ValueError: provider 不是字典或缺少 id。
        """
        if not isinstance(provider, dict):
            raise ValueError("验证码服务商定义必须是对象")
        provider_id = str(provider.get("id") or "").strip()
        if not provider_id:
            raise ValueError("验证码服务商 ID 不能为空")
        return {
            "id": provider_id,
            "name": str(provider.get("name") or provider_id).strip(),
            "type": str(provider.get("type") or provider_id).strip(),
            "icon": str(provider.get("icon") or "mdi-shield-check-outline").strip(),
            "order": int(provider.get("order") or 100),
            "enabled": bool(provider.get("enabled", True)),
            "plugin_id": str(provider.get("plugin_id") or provider.get("adapter_plugin_id") or "").strip(),
            "challenge_hook": str(provider.get("challenge_hook") or "challenge").strip(),
            "verify_hook": str(provider.get("verify_hook") or "verify").strip(),
            "configured": provider.get("configured"),
            "missing_config": list(provider.get("missing_config") or []),
            "site_key": str(provider.get("site_key") or "").strip(),
            "client_config": provider.get("client_config") if isinstance(provider.get("client_config"), dict) else {},
            "required_fields": list(provider.get("required_fields") or []),
            "i18n": provider.get("i18n") if isinstance(provider.get("i18n"), dict) else {},
        }

    def _public_provider(self, provider: dict[str, Any], lang="zh-hans") -> dict[str, Any]:
        """构造可对外暴露的服务商信息，不含敏感字段。

        Args:
            provider: 归一化后的服务商定义。
            lang: 展示语言。

        Returns:
            公开服务商信息字典；未配置完整时 configured 为 False 并列出缺失项。
        """
        localized = (provider.get("i18n") or {}).get(lang) or {}
        missing = list(provider.get("missing_config") or [])
        if provider.get("type") != "traditional" and not provider.get("site_key"):
            missing.append("site_key")
        missing = list(dict.fromkeys(missing))
        configured = provider.get("configured")
        if configured is None:
            configured = not missing
        return {
            "id": provider["id"],
            "name": localized.get("name") or provider.get("name") or provider["id"],
            "description": localized.get("description") or "",
            "type": provider.get("type"),
            "icon": provider.get("icon"),
            "order": provider.get("order", 100),
            "enabled": bool(provider.get("enabled", True)),
            "configured": bool(provider.get("enabled", True)) and bool(configured) and not missing,
            "missing_config": missing,
            "site_key": provider.get("site_key") or "",
            "client_config": provider.get("client_config") or {},
        }

    def _public_challenge(self, provider: dict[str, Any], error="") -> dict[str, Any]:
        """构造对外返回的 challenge 数据。

        Args:
            provider: 服务商定义。
            error: 需要携带的错误标识。

        Returns:
            traditional 类型委托服务商插件生成；其它类型返回公开服务商信息并附 required/error。
        """
        provider_type = provider.get("type")
        if provider_type == "traditional":
            return self._challenge_with_provider(provider, error=error)
        public_provider = self._public_provider(provider)
        public_provider.update({"required": True, "error": error})
        return public_provider

    def _challenge_with_provider(self, provider: dict[str, Any], error="") -> dict[str, Any]:
        """调用服务商插件的 challenge Hook 生成验证码 challenge。

        Args:
            provider: 服务商定义。
            error: 错误标识，透传给插件。

        Returns:
            合并插件返回与必填标记的 challenge 字典；插件异常时返回服务商错误结构。
        """
        target_plugin_id = self._provider_plugin_id(provider)
        hook_name = provider.get("challenge_hook") or "challenge"
        try:
            from src.apps.plugin.core.manager import plugin_manager

            result = plugin_manager.registry.trigger_plugin_hook(
                "system",
                target_plugin_id,
                hook_name,
                self._public_provider(provider),
                {
                    "error": error,
                    "provider": dict(provider),
                },
            )
        except Exception as exc:
            Log.warning(f"验证码服务商 {provider['id']} 生成 Challenge 失败: {exc}")
            result = self._provider_error(provider, exc)
        if not isinstance(result, dict):
            result = {}
        public_provider = self._public_provider(provider)
        public_provider.update(result)
        public_provider.update(
            {
                "id": provider["id"],
                "type": provider.get("type"),
                # 插件可用 required=False 声明本次无需作答（例如测试环境跳过
                # 校验），此时不得再被宿主覆盖成必填，否则登录页仍会拦人。
                "required": bool(result.get("required", True)),
                "error": result.get("error", error),
            }
        )
        if _is_provider_error_code(result.get("code")):
            public_provider["provider_error"] = True
        return public_provider

    def _verify_with_provider(
        self,
        provider: dict[str, Any],
        token_payload: dict[str, Any],
        context: dict[str, Any],
    ) -> dict[str, Any]:
        """调用服务商插件的 verify Hook 校验验证码作答。

        Args:
            provider: 服务商定义。
            token_payload: 作答载荷；其 provider 字段与当前服务商不符时直接判失败。
            context: 调用上下文（ip、request_data、headers）。

        Returns:
            插件返回的校验结果字典；插件异常时返回服务商错误结构。
        """
        if (token_payload or {}).get("provider") and token_payload.get("provider") != provider["id"]:
            return {"success": False, "code": "INVALID_CAPTCHA", "msg": "provider mismatch"}
        target_plugin_id = self._provider_plugin_id(provider)
        hook_name = provider.get("verify_hook") or "verify"
        try:
            from src.apps.plugin.core.manager import plugin_manager

            return plugin_manager.registry.trigger_plugin_hook(
                "system",
                target_plugin_id,
                hook_name,
                token_payload or {},
                context or {},
            )
        except Exception as exc:
            Log.warning(f"验证码服务商 {provider['id']} 验证失败: {exc}")
            return self._provider_error(provider, exc)

    @staticmethod
    def _provider_error(provider: dict[str, Any], exc: Exception) -> dict[str, Any]:
        """构造服务商配置/审批错误的统一结果结构。

        Args:
            provider: 服务商定义。
            exc: 捕获的异常对象。

        Returns:
            含 code=CAPTCHA_PROVIDER_ERROR 的结果字典。
        """
        return {
            "success": False,
            "code": "CAPTCHA_PROVIDER_ERROR",
            "msg": f"验证码服务商 {provider.get('id') or ''} 配置或审批错误: {exc}",
            "error": "provider_error",
        }

    def _provider_error_response(self, result: dict[str, Any], lang="zh-hans"):
        """构造服务商错误对应的统一失败响应。

        Args:
            result: 含错误信息的字典。
            lang: 响应语言。

        Returns:
            HTTP 500 的失败响应。
        """
        return api_fail(
            message=i18n_text(
                "api.auth.captchaProviderError",
                fallback=result.get("msg") or _message("provider_error", lang),
            ),
            code="CAPTCHA_PROVIDER_ERROR",
            http_status=500,
            data=result,
        )

    def _login_failure_message(self, code: str, result: dict[str, Any]) -> str:
        """按错误码选择登录失败提示文案。

        Args:
            code: 错误码。
            result: 校验结果字典。

        Returns:
            提示文案字符串。
        """
        if _is_provider_error_code(code):
            return (result or {}).get("msg") or _message("provider_error")
        if code == "CAPTCHA_REQUIRED":
            return _message("captcha_required")
        return _message("invalid_captcha")

    def _provider_plugin_id(self, provider: dict[str, Any]) -> str:
        """推导服务商对应的适配插件 ID，未声明时按 captcha-<id> 兜底。

        Args:
            provider: 服务商定义。

        Returns:
            插件 ID 字符串。
        """
        plugin_id = str(provider.get("plugin_id") or "").strip()
        if plugin_id:
            return plugin_id
        return f"captcha-{provider.get('id')}"

    def _active_provider(self) -> dict[str, Any] | None:
        """解析当前生效的服务商：优先配置指定项，未就绪时按 order 回退到首个可用服务商。

        Returns:
            服务商定义；无可用服务商时返回 None。
        """
        provider_id = _setting("captcha.provider", "traditional", str)
        provider = self._providers.get(provider_id)
        if not self._provider_ready(provider):
            ready = [item for item in self._providers.values() if self._provider_ready(item)]
            ready.sort(key=lambda item: item.get("order", 100))
            provider = ready[0] if ready else None
        return provider

    def _provider_ready(self, provider: dict[str, Any] | None) -> bool:
        """判断服务商是否已启用且配置完整。

        Args:
            provider: 服务商定义，可为 None。

        Returns:
            是否可用。
        """
        if not provider or not provider.get("enabled", True):
            return False
        public = self._public_provider(provider)
        return bool(public.get("configured"))

    def _is_enabled(self) -> bool:
        """判断验证码功能是否整体可用：总开关开启且存在可用服务商。"""
        return bool(_setting("captcha.enabled", True, bool)) and self._active_provider() is not None

    def _threshold(self) -> int:
        """读取触发验证码的失败次数阈值，最小 1，读取失败时回退 1。"""
        try:
            return max(
                1,
                int(
                    _setting(
                        "captcha.trigger_after_failures",
                        1,
                        int,
                    )
                ),
            )
        except Exception:
            return 1

    @staticmethod
    def _has_captcha_response(token_payload: dict[str, Any] | None) -> bool:
        """判断作答载荷中是否携带任一验证码作答字段。"""
        if not isinstance(token_payload, dict):
            return False
        return any(token_payload.get(key) for key in ("token", "answer", "ticket", "challenge_id"))

    def _captcha_required(self, provider: dict[str, Any]) -> dict[str, Any]:
        """构造要求完成验证码的策略结果。

        Args:
            provider: 当前服务商。

        Returns:
            策略结果字典；分服务商错误、插件声明无需作答、正常要求作答三种分支。
        """
        captcha = self._public_challenge(provider)
        if captcha.get("provider_error"):
            return {
                "required": True,
                "verified": False,
                "code": "CAPTCHA_PROVIDER_ERROR",
                "msg": captcha.get("msg") or _message("invalid_captcha"),
                "captcha": captcha,
            }
        if captcha.get("required") is False:
            # 插件声明本次无需作答（如测试环境跳过校验），登录不应被拦。
            return {"required": False, "verified": True, "provider": provider["id"]}
        return {
            "required": True,
            "verified": False,
            "code": "CAPTCHA_REQUIRED",
            "msg": _message("captcha_required"),
            "captcha": captcha,
        }


def _setting(key, default, value_type):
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


captcha_registry = CaptchaRegistry()
