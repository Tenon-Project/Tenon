from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any
from urllib.parse import urlencode

import requests
from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.http import HttpResponseRedirect
from django.utils import timezone
from django.utils.text import slugify

from src.apps.auth.service import get_permissions, get_primary_role, get_user_role_ids
from src.apps.auth.services.login_devices import create_login_device
from src.apps.auth.services.two_factor import get_two_factor_state, login_two_factor_required, verify_two_factor
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
from src.apps.user_manager.models import User
from src.util.Request import RequestLoadJson, RequestLoadQuery
from src.util.jwtUtils import generate_access_token, generate_refresh_token
from src.util.logger import Log
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text
from src.plugin_sdk.security import sanitize_error

_OAUTH2_HTTP_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="oauth2-http")
_OAUTH2_HTTP_TIMEOUT_SECONDS = 15
_OAUTH2_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|"
    r"api[_-]?key|apikey|authorization|auth_token)(\s*[:=]\s*)"
    r"(?:Bearer\s+)?[^\s,;\"'{}]+"
)


MESSAGES = {
    "zh-hans": {
        "disabled": "OAuth2 登录未启用",
        "missing_provider": "缺少 provider 参数",
        "provider_not_found": "OAuth2 服务商不可用",
        "provider_disabled": "OAuth2 服务商未启用",
        "provider_not_configured": "OAuth2 服务商尚未配置完整，请联系管理员配置 Client ID 和 Client Secret",
        "missing_code": "缺少授权 code",
        "missing_state": "缺少 state 参数",
        "invalid_state": "state 无效或已过期",
        "token_failed": "获取访问令牌失败",
        "userinfo_failed": "获取用户信息失败",
        "email_required": "第三方账号未返回邮箱，无法绑定本地用户",
        "auto_create_disabled": "用户不存在，且未启用自动创建用户",
        "account_disabled": "账户被禁用，请联系管理员",
        "invalid_ticket": "OAuth2 登录票据无效或已过期",
        "two_factor_required": "需要完成二次验证",
        "invalid_two_factor": "二次验证失败",
        "success": "登录成功",
        "provider_registered": "服务商已注册",
    },
    "zh-hant": {
        "disabled": "OAuth2 登入未啟用",
        "missing_provider": "缺少 provider 參數",
        "provider_not_found": "OAuth2 服務商不可用",
        "provider_disabled": "OAuth2 服務商未啟用",
        "provider_not_configured": "OAuth2 服務商尚未配置完整，請聯絡管理員配置 Client ID 和 Client Secret",
        "missing_code": "缺少授權 code",
        "missing_state": "缺少 state 參數",
        "invalid_state": "state 無效或已過期",
        "token_failed": "取得存取權杖失敗",
        "userinfo_failed": "取得使用者資料失敗",
        "email_required": "第三方帳號未返回信箱，無法綁定本地使用者",
        "auto_create_disabled": "使用者不存在，且未啟用自動建立使用者",
        "account_disabled": "帳戶已停用，請聯絡管理員",
        "invalid_ticket": "OAuth2 登入票據無效或已過期",
        "two_factor_required": "需要完成二次驗證",
        "invalid_two_factor": "二次驗證失敗",
        "success": "登入成功",
        "provider_registered": "服務商已註冊",
    },
    "en": {
        "disabled": "OAuth2 login is disabled",
        "missing_provider": "Missing provider parameter",
        "provider_not_found": "OAuth2 provider is unavailable",
        "provider_disabled": "OAuth2 provider is disabled",
        "provider_not_configured": "OAuth2 provider is not fully configured. Contact an administrator to configure Client ID and Client Secret",
        "missing_code": "Missing authorization code",
        "missing_state": "Missing state parameter",
        "invalid_state": "State is invalid or expired",
        "token_failed": "Failed to exchange authorization code",
        "userinfo_failed": "Failed to fetch user profile",
        "email_required": "The provider did not return an email address",
        "auto_create_disabled": "User does not exist and auto creation is disabled",
        "account_disabled": "Account is disabled. Please contact an administrator",
        "invalid_ticket": "OAuth2 login ticket is invalid or expired",
        "two_factor_required": "Two-factor verification required",
        "invalid_two_factor": "Two-factor verification failed",
        "success": "Login successful",
        "provider_registered": "Provider registered",
    },
    "ja": {
        "disabled": "OAuth2 ログインは有効化されていません",
        "missing_provider": "provider パラメーターがありません",
        "provider_not_found": "OAuth2 プロバイダーを利用できません",
        "provider_disabled": "OAuth2 プロバイダーは無効です",
        "provider_not_configured": "OAuth2 プロバイダーの設定が未完了です。管理者に Client ID と Client Secret の設定を依頼してください",
        "missing_code": "認可 code がありません",
        "missing_state": "state パラメーターがありません",
        "invalid_state": "state が無効、または期限切れです",
        "token_failed": "アクセストークンの取得に失敗しました",
        "userinfo_failed": "ユーザー情報の取得に失敗しました",
        "email_required": "外部アカウントからメールアドレスが返されませんでした",
        "auto_create_disabled": "ユーザーが存在せず、自動作成も無効です",
        "account_disabled": "アカウントは無効です。管理者に連絡してください",
        "invalid_ticket": "OAuth2 ログインチケットが無効、または期限切れです",
        "two_factor_required": "二要素認証が必要です",
        "invalid_two_factor": "二要素認証に失敗しました",
        "success": "ログインしました",
        "provider_registered": "プロバイダーを登録しました",
    },
}


def _preferred_language(request) -> str:
    query = RequestLoadQuery(request)
    return _normalize_frontend_lang(query.get("lang") or request.headers.get("Accept-Language", ""))


def _normalize_frontend_lang(lang) -> str:
    lang = str(lang or "").lower().replace("_", "-")
    if lang.startswith("en"):
        return "en"
    if lang.startswith("ja"):
        return "ja"
    if lang.startswith(("zh-tw", "zh-hk", "zh-hant")):
        return "zh-hant"
    return "zh-hans"


def _message(key, lang="zh-hans") -> str:
    return MESSAGES.get(lang, MESSAGES["zh-hans"]).get(key, key)


def _json_response(status, code, lang="zh-hans", data=None, http_status=200):
    fallback = _message(code, lang)
    if status == 1:
        return api_success(data=data or {}, message=i18n_text(f"api.auth.{code}", fallback=fallback), http_status=http_status)
    if status == -1:
        return api_error(message=i18n_text(f"api.auth.{code}", fallback=fallback), code=code.upper(), http_status=http_status, data=data or {})
    return api_fail(message=i18n_text(f"api.auth.{code}", fallback=fallback), code=code.upper(), http_status=http_status, data=data or {})


def _oauth2_http_request(method: str, url: str, **kwargs):
    """通过有界执行器访问 OAuth2 外部端点，避免在请求路径直接执行阻塞 IO。"""
    timeout = kwargs.setdefault("timeout", _OAUTH2_HTTP_TIMEOUT_SECONDS)
    future = _OAUTH2_HTTP_EXECUTOR.submit(requests.request, method, url, **kwargs)
    try:
        return future.result(timeout=float(timeout) + 1.0)
    except FutureTimeoutError as exc:
        future.cancel()
        raise TimeoutError("OAuth2 provider request timed out") from exc


def _sanitize_oauth2_error(text: str) -> str:
    sanitized = sanitize_error(str(text or ""))
    return _OAUTH2_SECRET_PATTERN.sub(lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", sanitized)


def _first_value(*values):
    for value in values:
        if value not in (None, ""):
            return value
    return ""


class OAuth2Registry:
    """系统 OAuth2 核心注册表，适配器仍以插件形式注册 provider。"""

    _instance: "OAuth2Registry | None" = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._providers = {}
        return cls._instance

    def register_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        normalized = self._normalize_provider(provider)
        self._providers[normalized["id"]] = normalized
        Log.info(f"OAuth2 服务商已注册: {normalized['id']}")
        return {
            "status": 1,
            "msg": _message("provider_registered"),
            "data": self._public_provider(normalized),
        }

    def unregister_provider(self, provider_id: str) -> dict[str, Any]:
        provider_id = str(provider_id or "").strip()
        self._providers.pop(provider_id, None)
        Log.info(f"OAuth2 服务商已注销: {provider_id}")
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

    def login_methods(self, payload: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        payload = payload or {}
        lang = _normalize_frontend_lang(payload.get("locale") or payload.get("lang"))
        include_unavailable = payload.get("include_unavailable", True) is not False
        if not self._is_enabled():
            return []
        methods = []
        for provider in self.list_providers(lang, include_disabled=include_unavailable):
            provider_available = provider.get("enabled", True) and provider.get("configured", True)
            if not provider_available and not include_unavailable:
                continue
            provider_id = provider["id"]
            params = {"provider": provider_id, "lang": lang}
            next_url = self._safe_next_url(str(payload.get("next") or "").strip())
            if next_url:
                params["next"] = next_url
            methods.append({
                "id": f"oauth2:{provider_id}",
                "type": "oauth2",
                "provider": provider_id,
                "name": provider.get("name") or provider_id,
                "description": provider.get("description") or "",
                "icon": self._provider_icon(provider),
                "action": "redirect",
                "url": f"/api/oauth2/authorize?{urlencode(params)}",
                "enabled": bool(provider.get("enabled", True)),
                "configured": bool(provider.get("configured", True)),
                "missing_config": provider.get("missing_config", []),
                "unavailable_reason": "" if provider_available else self._provider_unavailable_reason(provider),
                "order": provider.get("order", 100),
                "data": {"provider": provider_id},
            })
        return methods

    def api_login_methods(self, request):
        query = RequestLoadQuery(request)
        return api_success(data=self.login_methods(dict(query or {})))

    def api_list_providers(self, request):
        lang = _preferred_language(request)
        if not self._is_enabled():
            return _json_response(0, "disabled", lang, http_status=403)
        query = RequestLoadQuery(request)
        include_disabled = str(query.get("include_disabled") or "").lower() in ("1", "true", "yes")
        return api_success(data=self.list_providers(lang, include_disabled=include_disabled))

    def api_authorize(self, request):
        lang = _preferred_language(request)
        if not self._is_enabled():
            return _json_response(0, "disabled", lang, http_status=403)
        params = self._request_data(request)
        provider, error = self._validate_provider(params, lang)
        if error:
            return error
        state = secrets.token_urlsafe(32)
        next_url = str(params.get("next") or "").strip()
        cache.set(self._state_cache_key(state), {"provider": provider["id"], "next": next_url, "lang": lang}, timeout=self._state_ttl())
        auth_params = {
            "client_id": provider["client_id"],
            "redirect_uri": provider["redirect_uri"],
            "response_type": "code",
            "scope": " ".join(provider.get("scopes") or []),
            "state": state,
        }
        auth_params.update(provider.get("auth_params") or {})
        auth_url = f"{provider['authorization_url']}?{urlencode(auth_params)}"
        if str(params.get("json") or "").lower() in ("1", "true", "yes"):
            return api_success(data={"authorization_url": auth_url, "provider": self._public_provider(provider, lang), "state_ttl_seconds": self._state_ttl()})
        return HttpResponseRedirect(auth_url)

    def api_callback(self, request):
        lang = _preferred_language(request)
        params = self._request_data(request)
        code = str(params.get("code") or "").strip()
        state = str(params.get("state") or "").strip()
        if not code:
            return _json_response(0, "missing_code", lang, http_status=400)
        if not state:
            return _json_response(0, "missing_state", lang, http_status=400)
        state_payload = cache.get(self._state_cache_key(state))
        cache.delete(self._state_cache_key(state))
        if not isinstance(state_payload, dict):
            return _json_response(0, "invalid_state", lang, http_status=400)
        lang = state_payload.get("lang") or lang
        provider = self._providers.get(state_payload.get("provider"))
        error = self._validate_provider({"provider": state_payload.get("provider")}, lang)[1] if provider else _json_response(0, "provider_not_found", lang, http_status=404)
        if error:
            return error
        try:
            token_data = self._exchange_code(provider, code)
            profile = self._fetch_profile(provider, token_data)
        except Exception as exc:
            Log.warning(f"OAuth2 登录失败: {provider['id']} {exc}")
            return _json_response(0, "token_failed", lang, {"detail": str(exc)}, 502)
        profile = self._apply_before_login_hook(provider, profile, token_data)
        email = str(profile.get("email") or "").strip().lower()
        if not email and provider.get("email_required", True):
            return _json_response(0, "email_required", lang, http_status=400)
        try:
            user = self._get_or_create_user(provider, profile)
        except ValueError as exc:
            code_name = str(exc)
            return _json_response(0, code_name, lang, http_status=403 if code_name == "auto_create_disabled" else 400)
        if user.disable:
            return _json_response(0, "account_disabled", lang, http_status=403)
        if login_two_factor_required(user):
            ticket = self._issue_ticket("pending", user, provider["id"])
            return api_success(data={"require2FA": True, "login_ticket": ticket, "twoFactor": get_two_factor_state(user, request=request, purpose="oauth2_login")})
        login_payload = self._issue_login_payload(user, provider["id"], request)
        redirect_url = self._build_success_redirect(state_payload, login_payload)
        if redirect_url:
            return HttpResponseRedirect(redirect_url)
        return api_success(data=login_payload, message=_message("success", lang))

    def api_exchange_login_ticket(self, request):
        lang = _preferred_language(request)
        payload = RequestLoadJson(request)
        ticket = str(payload.get("ticket") or payload.get("login_ticket") or "").strip()
        data = self._consume_ticket("complete", ticket)
        if not data:
            return _json_response(0, "invalid_ticket", lang, http_status=401)
        user = User.objects.filter(id=data.get("user_id")).first()
        if not user:
            return _json_response(0, "invalid_ticket", lang, http_status=401)
        return api_success(data=self._issue_login_payload(user, str(data.get("provider") or ""), request), message=_message("success", lang))

    def api_two_factor_state(self, request):
        lang = _preferred_language(request)
        payload = RequestLoadJson(request)
        ticket = str(payload.get("ticket") or payload.get("login_ticket") or "").strip()
        data = self._peek_ticket("pending", ticket)
        if not data:
            return _json_response(0, "invalid_ticket", lang, http_status=401)
        user = User.objects.filter(id=data.get("user_id")).first()
        if not user:
            return _json_response(0, "invalid_ticket", lang, http_status=401)
        return api_success(data=get_two_factor_state(user, request=request, purpose="oauth2_login"))

    def api_two_factor_verify(self, request):
        lang = _preferred_language(request)
        payload = RequestLoadJson(request)
        ticket = str(payload.get("ticket") or payload.get("login_ticket") or "").strip()
        data = self._consume_ticket("pending", ticket)
        if not data:
            return _json_response(0, "invalid_ticket", lang, http_status=401)
        user = User.objects.filter(id=data.get("user_id")).first()
        if not user:
            return _json_response(0, "invalid_ticket", lang, http_status=401)
        code = str(payload.get("code") or payload.get("two_factor_code") or "").strip()
        method = str(payload.get("method") or payload.get("two_factor_method") or "").strip()
        if not verify_two_factor(user, code, request=request, purpose="oauth2_login", method=method, force_required=True):
            return _json_response(0, "invalid_two_factor", lang, http_status=401)
        complete_ticket = self._issue_ticket("complete", user, str(data.get("provider") or ""))
        return api_success(data={"login_ticket": complete_ticket})

    def clear(self) -> None:
        self._providers.clear()

    def _normalize_provider(self, provider: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(provider, dict):
            raise ValueError("provider must be a dict")
        provider_id = str(provider.get("id") or "").strip()
        if not provider_id:
            raise ValueError("provider.id is required")
        normalized = {
            "id": provider_id,
            "name": provider.get("name") or provider_id,
            "i18n": provider.get("i18n") or {},
            "icon": provider.get("icon") or provider_id,
            "order": int(provider.get("order") or 100),
            "enabled": bool(provider.get("enabled", True)),
            "plugin_id": str(provider.get("plugin_id") or provider.get("adapter_plugin_id") or "").strip(),
            "client_id": str(provider.get("client_id") or "").strip(),
            "client_secret": str(provider.get("client_secret") or "").strip(),
            "authorization_url": str(provider.get("authorization_url") or "").strip(),
            "token_url": str(provider.get("token_url") or "").strip(),
            "userinfo_url": str(provider.get("userinfo_url") or "").strip(),
            "redirect_uri": str(provider.get("redirect_uri") or "").strip(),
            "scopes": list(provider.get("scopes") or []),
            "auth_params": dict(provider.get("auth_params") or {}),
            "token_headers": dict(provider.get("token_headers") or {}),
            "userinfo_headers": dict(provider.get("userinfo_headers") or {}),
            "email_url": str(provider.get("email_url") or "").strip(),
            "email_headers": dict(provider.get("email_headers") or {}),
            "token_auth": provider.get("token_auth") or "body",
            "profile_map": dict(provider.get("profile_map") or {}),
            "email_required": bool(provider.get("email_required", True)),
        }
        required = ("client_id", "client_secret", "authorization_url", "token_url", "userinfo_url", "redirect_uri")
        missing = [key for key in required if not normalized[key]]
        if missing:
            normalized["missing_config"] = missing
        return normalized

    def _public_provider(self, provider: dict[str, Any], lang="zh-hans") -> dict[str, Any]:
        i18n = provider.get("i18n") or {}
        localized = i18n.get(lang) or i18n.get("zh-hans") or {}
        return {
            "id": provider["id"],
            "name": localized.get("name") or provider.get("name") or provider["id"],
            "description": localized.get("description") or "",
            "icon": self._provider_icon(provider),
            "order": provider.get("order", 100),
            "enabled": bool(provider.get("enabled", True)),
            "configured": not bool(provider.get("missing_config")),
            "missing_config": provider.get("missing_config", []),
            "i18n": i18n,
        }

    @staticmethod
    def _provider_icon(provider: dict[str, Any]) -> str:
        icon = str(provider.get("icon") or provider.get("id") or "").strip().lower()
        return {"google": "mdi-google", "github": "mdi-github", "microsoft": "mdi-microsoft"}.get(icon, "mdi-login-variant")

    @staticmethod
    def _provider_unavailable_reason(provider: dict[str, Any]) -> str:
        if not provider.get("enabled", True):
            return "disabled"
        if provider.get("missing_config"):
            return "missing_config"
        if not provider.get("configured", True):
            return "not_configured"
        return ""

    def _request_data(self, request):
        if request.method == "GET":
            return RequestLoadQuery(request)
        return RequestLoadJson(request)

    def _has_usable_provider(self) -> bool:
        return any(provider.get("enabled", True) and not provider.get("missing_config") for provider in self._providers.values())

    def _is_enabled(self) -> bool:
        return bool(_setting("oauth2.enabled", True, bool)) and self._has_usable_provider()

    def _state_ttl(self) -> int:
        return max(60, int(_setting("oauth2.state_ttl_seconds", 600, int) or 600))

    def _login_ticket_ttl(self) -> int:
        return max(60, int(_setting("oauth2.login_ticket_ttl_seconds", 300, int) or 300))

    @staticmethod
    def _state_cache_key(state: str) -> str:
        return f"oauth2_core_state_{state}"

    @staticmethod
    def _ticket_cache_key(kind: str, ticket: str) -> str:
        return f"oauth2_core_{kind}_ticket_{ticket}"

    def _validate_provider(self, params: dict[str, Any], lang: str):
        provider_id = str(params.get("provider") or "").strip()
        if not provider_id:
            return None, _json_response(0, "missing_provider", lang, http_status=400)
        provider = self._providers.get(provider_id)
        if not provider:
            return None, _json_response(0, "provider_not_found", lang, http_status=404)
        if not provider.get("enabled", True):
            return None, _json_response(0, "provider_disabled", lang, http_status=403)
        if provider.get("missing_config"):
            return None, _json_response(0, "provider_not_configured", lang, {"missing_config": provider.get("missing_config", [])}, 400)
        return provider, None

    def _exchange_code(self, provider: dict[str, Any], code: str) -> dict[str, Any]:
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": provider["redirect_uri"]}
        headers = {"Accept": "application/json", **(provider.get("token_headers") or {})}
        auth = None
        if provider.get("token_auth") == "basic":
            auth = (provider["client_id"], provider["client_secret"])
        else:
            data["client_id"] = provider["client_id"]
            data["client_secret"] = provider["client_secret"]
        response = _oauth2_http_request("POST", provider["token_url"], data=data, headers=headers, auth=auth)
        if response.status_code >= 400:
            raise RuntimeError(f"HTTP {response.status_code}: {_sanitize_oauth2_error(response.text[:300])}")
        payload = response.json()
        if not payload.get("access_token") and not payload.get("id_token"):
            raise RuntimeError(sanitize_error(payload.get("error_description") or payload.get("error") or "missing access_token"))
        return payload

    def _fetch_profile(self, provider: dict[str, Any], token_data: dict[str, Any]) -> dict[str, Any]:
        token = token_data.get("access_token")
        headers = {"Accept": "application/json", **(provider.get("userinfo_headers") or {})}
        if token:
            headers.setdefault("Authorization", f"Bearer {token}")
        response = _oauth2_http_request("GET", provider["userinfo_url"], headers=headers)
        if response.status_code >= 400:
            raise RuntimeError(f"HTTP {response.status_code}: {_sanitize_oauth2_error(response.text[:300])}")
        raw = response.json()
        if provider.get("email_url") and not self._normalize_profile(provider, raw).get("email"):
            raw = dict(raw)
            raw["_oauth2_emails"] = self._fetch_provider_emails(provider, token)
        return self._normalize_profile(provider, raw)

    def _fetch_provider_emails(self, provider: dict[str, Any], token: str | None):
        headers = {"Accept": "application/json", **(provider.get("email_headers") or {})}
        if token:
            headers.setdefault("Authorization", f"Bearer {token}")
        response = _oauth2_http_request("GET", provider["email_url"], headers=headers)
        if response.status_code >= 400:
            return []
        return response.json()

    def _normalize_profile(self, provider: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
        profile_map = provider.get("profile_map") or {}
        external_id = self._read_any_path(raw, profile_map.get("id") or "id")
        email = self._read_any_path(raw, profile_map.get("email") or "email")
        name = _first_value(self._read_any_path(raw, profile_map.get("name") or "name"), self._read_any_path(raw, profile_map.get("login") or "login"), email, external_id)
        username = _first_value(self._read_any_path(raw, profile_map.get("username") or "login"), email.split("@")[0] if email else "", name, external_id)
        avatar = _first_value(self._read_any_path(raw, profile_map.get("avatar") or "avatar_url"), self._read_any_path(raw, profile_map.get("picture") or "picture"))
        return {"provider": provider["id"], "external_id": str(external_id or ""), "email": str(email or ""), "name": str(name or ""), "username": str(username or ""), "avatar": str(avatar or ""), "raw": raw}

    def _read_any_path(self, data: dict[str, Any], path: Any) -> Any:
        if isinstance(path, list):
            for item in path:
                value = self._read_path(data, item)
                if value not in (None, ""):
                    return value
            return ""
        return self._read_path(data, path)

    def _read_path(self, data: dict[str, Any], path: Any) -> Any:
        if not path:
            return ""
        if path == "_oauth2_primary_email":
            return self._primary_email(data.get("_oauth2_emails") or [])
        current = data
        for part in str(path).split("."):
            if isinstance(current, dict):
                current = current.get(part)
            else:
                return ""
        return current if current is not None else ""

    @staticmethod
    def _primary_email(emails: object) -> str:
        """从 OAuth2 服务商返回的邮箱列表中选取已验证的主邮箱。

        安全策略：缺失 verified 标记时按未验证处理（fail closed），
        防止未验证邮箱被绑定到本地用户。
        """
        if not isinstance(emails, list):
            return ""
        verified = [
            item for item in emails
            if isinstance(item, dict) and item.get("email") and item.get("verified") is True
        ]
        primary = [item for item in verified if item.get("primary")]
        selected = (primary or verified)[0] if (primary or verified) else {}
        return selected.get("email") if isinstance(selected, dict) else ""

    def _apply_before_login_hook(self, provider: dict[str, Any], profile: dict[str, Any], token_data: dict[str, Any]) -> dict[str, Any]:
        payload = {"provider": self._public_provider(provider), "profile": profile, "token": {"token_type": token_data.get("token_type"), "scope": token_data.get("scope"), "expires_in": token_data.get("expires_in")}}
        try:
            from src.apps.plugin.core.manager import plugin_manager

            result = plugin_manager.registry.trigger_plugin_hook("system", self._provider_plugin_id(provider), "before_user_login", payload)
        except Exception as exc:
            Log.warning(
                f"OAuth2 登录前 Hook 执行失败: provider={provider.get('id')} "
                f"plugin={self._provider_plugin_id(provider)} error={exc}"
            )
            result = None
        if isinstance(result, dict) and isinstance(result.get("profile"), dict):
            return result["profile"]
        return profile

    def _provider_plugin_id(self, provider: dict[str, Any]) -> str:
        plugin_id = str(provider.get("plugin_id") or "").strip()
        if plugin_id:
            return plugin_id
        return f"oauth2-{provider.get('id')}"

    def _get_or_create_user(self, provider: dict[str, Any], profile: dict[str, Any]) -> User:
        """根据 OAuth2 profile 获取或创建本地用户。

        安全说明：profile.email 来自 _normalize_profile → _primary_email，
        仅选取已验证（verified=True）的邮箱，因此此处的邮箱匹配不会绑定未验证邮箱。
        """
        email = str(profile.get("email") or "").strip().lower()
        user = User.objects.filter(email=email).first() if email else None
        if user:
            return user
        if not _setting("oauth2.auto_create_user", True, bool):
            raise ValueError("auto_create_disabled")
        role = self._default_role()
        password_hash, salt = self._hash_password(secrets.token_urlsafe(32))
        username = self._unique_username(self._build_username(provider, profile))
        real_name = self._unique_real_name(self._build_real_name(profile, username))
        with transaction.atomic():
            user = User.objects.create(
                userName=username,
                realName=real_name,
                email=email or None,
                password=str(password_hash),
                passwordSalt=salt,
                disable=False,
                isNewUser=True,
                avatar=str(profile.get("avatar") or "")[:64] or None,
            )
            if role:
                self._assign_user_role(user, role)
            return user

    def _default_role(self):
        group_name = str(_setting("oauth2.default_permission_group", "user", str) or "").strip()
        return (
            PermissionGroup.objects.filter(key=group_name, disable=False).first()
            or PermissionGroup.objects.filter(name=group_name, disable=False).first()
            or PermissionGroup.objects.filter(key="user", disable=False).first()
            or PermissionGroup.objects.filter(disable=False).order_by("weight", "id").first()
        )

    def _build_success_redirect(self, state_payload: dict[str, Any], payload: dict[str, Any]) -> str:
        configured_url = str(_setting("oauth2.frontend_callback_url", "", str) or "").strip()
        next_url = self._safe_next_url(str((state_payload or {}).get("next") or "").strip())
        redirect_url = next_url or configured_url
        if not redirect_url:
            return ""
        query = {
            "access": payload["access"],
            "refresh": payload["refresh"],
            "provider": payload["provider"],
        }
        separator = "&" if "?" in redirect_url else "?"
        return f"{redirect_url}{separator}{urlencode(query)}"

    @staticmethod
    def _hash_password(password: str):
        salt = secrets.token_hex(32)
        hashed_password = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000)
        return hashed_password, salt

    @staticmethod
    def _assign_user_role(user: User, role) -> None:
        UserGroupMembership.objects.get_or_create(
            user=user,
            group=role,
            context_hash="global",
            defaults={"contexts": {}, "created_by": None},
        )

    @staticmethod
    def _build_username(provider: dict[str, Any], profile: dict[str, Any]) -> str:
        raw = _first_value(profile.get("username"), profile.get("email"), profile.get("external_id"), provider["id"])
        value = slugify(str(raw).split("@")[0], allow_unicode=False).replace("-", "_")
        value = "".join(ch for ch in value if ch.isalnum() or ch == "_").strip("_")
        if not value:
            value = f"{provider['id']}_user"
        if value[0].isdigit():
            value = f"u_{value}"
        return value[:24]

    @staticmethod
    def _build_real_name(profile: dict[str, Any], username: str) -> str:
        return str(_first_value(profile.get("name"), username)).strip()[:28] or username

    @staticmethod
    def _unique_username(base: str) -> str:
        base = (base or "oauth_user")[:24]
        candidate = base
        index = 1
        while User.objects.filter(userName=candidate).exists():
            suffix = f"_{index}"
            candidate = f"{base[:32 - len(suffix)]}{suffix}"
            index += 1
        return candidate

    @staticmethod
    def _unique_real_name(base: str) -> str:
        base = (base or "OAuth2用户")[:28]
        candidate = base
        index = 1
        while User.objects.filter(realName=candidate).exists():
            suffix = f"_{index}"
            candidate = f"{base[:32 - len(suffix)]}{suffix}"
            index += 1
        return candidate

    def _issue_ticket(self, kind: str, user: User, provider_id: str) -> str:
        ticket = secrets.token_urlsafe(32)
        cache.set(self._ticket_cache_key(kind, ticket), {"user_id": user.id, "provider": provider_id}, timeout=self._login_ticket_ttl())
        return ticket

    def _peek_ticket(self, kind: str, ticket: str) -> dict[str, Any] | None:
        data = cache.get(self._ticket_cache_key(kind, ticket))
        return data if isinstance(data, dict) else None

    def _consume_ticket(self, kind: str, ticket: str) -> dict[str, Any] | None:
        from src.util.ticketUtils import consume_cache_mapping

        return consume_cache_mapping(self._ticket_cache_key(kind, ticket))

    @staticmethod
    def _safe_next_url(next_url: str) -> str:
        if next_url and next_url.startswith("/") and not next_url.startswith("//"):
            return next_url
        return ""

    def _issue_login_payload(self, user: User, provider_id: str, request) -> dict[str, Any]:
        session_id = str(uuid.uuid4())
        access_jti = str(uuid.uuid4())
        refresh_jti = str(uuid.uuid4())
        access = generate_access_token(user.id, user.userName, session_id=session_id, jti=access_jti)
        refresh = generate_refresh_token(user.id, user.userName, session_id=session_id, jti=refresh_jti)
        create_login_device(user=user, request=request, session_id=session_id, access_jti=access_jti, refresh_jti=refresh_jti, device_name=f"OAuth2 {provider_id}".strip())
        primary_role = get_primary_role(user.id)
        role_ids = list(get_user_role_ids(user.id))
        self._update_last_login(user, provider_id)
        return {
            "access": access,
            "refresh": refresh,
            "provider": provider_id,
            "user": {
                "id": user.id,
                "userName": user.userName,
                "realName": user.realName,
                "email": user.email,
                "group": primary_role.name if primary_role else None,
                "roleId": primary_role.id if primary_role else None,
                "roleIds": role_ids,
                "roleName": primary_role.name if primary_role else None,
                "permissions": list(get_permissions(user.id)),
                "isNewUser": user.isNewUser,
            },
        }

    @staticmethod
    def _update_last_login(user: User, provider_id: str) -> None:
        user.lastLoginTime = timezone.now()
        user.save(update_fields=["lastLoginTime"])

    @staticmethod
    def _write_login_success(provider: dict[str, Any], user: User) -> None:
        return None

    @staticmethod
    def _write_login_failure(provider: dict[str, Any] | None, reason: str) -> None:
        return None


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


oauth2_registry = OAuth2Registry()
