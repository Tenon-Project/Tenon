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
    return MESSAGES.get(lang, MESSAGES["zh-hans"]).get(key, key)


def _json_response(status, code, lang="zh-hans", data=None, http_status=200):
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
    return str(code or "").startswith("CAPTCHA_PROVIDER_")


def _preferred_language(request) -> str:
    query = RequestLoadQuery(request)
    lang = str(query.get("lang") or request.headers.get("Accept-Language", "")).lower()
    if lang.startswith("en"):
        return "en"
    return "zh-hans"


class CaptchaRegistry:
    """系统验证码核心注册表，负责登录验证码策略和适配器 Hook 调度。"""

    _instance: "CaptchaRegistry | None" = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._providers = {}
        return cls._instance

    def register_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        normalized = self._normalize_provider(provider)
        self._providers[normalized["id"]] = normalized
        Log.info(f"验证码服务商已注册: {normalized['id']}")
        return {
            "status": 1,
            "msg": _message("provider_registered"),
            "data": self._public_provider(normalized),
        }

    def unregister_provider(self, provider_id: str) -> dict[str, Any]:
        provider_id = str(provider_id or "").strip()
        self._providers.pop(provider_id, None)
        Log.info(f"验证码服务商已注销: {provider_id}")
        return {"status": 1}

    def get_provider(self, provider_id: str) -> dict[str, Any] | None:
        provider = self._providers.get(str(provider_id or "").strip())
        return dict(provider) if provider else None

    def list_providers(self, lang="zh-hans", include_disabled=False) -> list[dict[str, Any]]:
        providers = []
        for provider in self._providers.values():
            if not include_disabled and not provider.get("enabled", True):
                continue
            providers.append(self._public_provider(provider, lang))
        providers.sort(key=lambda item: item.get("order", 100))
        return providers

    def before_login_password_verify(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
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
        query = RequestLoadQuery(request)
        lang = _preferred_language(request)
        include_disabled = str(query.get("include_disabled") or "").lower() in ("1", "true", "yes")
        return api_success(data=self.list_providers(lang, include_disabled=include_disabled))

    def api_verify(self, request):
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
        self._providers.clear()

    def _normalize_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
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
        provider_type = provider.get("type")
        if provider_type == "traditional":
            return self._challenge_with_provider(provider, error=error)
        public_provider = self._public_provider(provider)
        public_provider.update({"required": True, "error": error})
        return public_provider

    def _challenge_with_provider(self, provider: dict[str, Any], error="") -> dict[str, Any]:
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
        return {
            "success": False,
            "code": "CAPTCHA_PROVIDER_ERROR",
            "msg": f"验证码服务商 {provider.get('id') or ''} 配置或审批错误: {exc}",
            "error": "provider_error",
        }

    def _provider_error_response(self, result: dict[str, Any], lang="zh-hans"):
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
        if _is_provider_error_code(code):
            return (result or {}).get("msg") or _message("provider_error")
        if code == "CAPTCHA_REQUIRED":
            return _message("captcha_required")
        return _message("invalid_captcha")

    def _provider_plugin_id(self, provider: dict[str, Any]) -> str:
        plugin_id = str(provider.get("plugin_id") or "").strip()
        if plugin_id:
            return plugin_id
        return f"captcha-{provider.get('id')}"

    def _active_provider(self) -> dict[str, Any] | None:
        provider_id = _setting("captcha.provider", "traditional", str)
        provider = self._providers.get(provider_id)
        if not self._provider_ready(provider):
            ready = [item for item in self._providers.values() if self._provider_ready(item)]
            ready.sort(key=lambda item: item.get("order", 100))
            provider = ready[0] if ready else None
        return provider

    def _provider_ready(self, provider: dict[str, Any] | None) -> bool:
        if not provider or not provider.get("enabled", True):
            return False
        public = self._public_provider(provider)
        return bool(public.get("configured"))

    def _is_enabled(self) -> bool:
        return bool(_setting("captcha.enabled", True, bool)) and self._active_provider() is not None

    def _threshold(self) -> int:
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
        if not isinstance(token_payload, dict):
            return False
        return any(token_payload.get(key) for key in ("token", "answer", "ticket", "challenge_id"))

    def _captcha_required(self, provider: dict[str, Any]) -> dict[str, Any]:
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
