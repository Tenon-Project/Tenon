"""OAuth Authorization Server 端点逻辑（MCP 资源专用）。

流程（MCP 规范 2025-11-25 + RFC 8252 风格 PKCE）：

1. MCP 客户端（持有效 MCP access token）为"提权"请求浏览器 consent：
   ``POST /api/oauth/mcp/stepup/ticket``（JWT，登录用户必须是该凭据的
   subject）→ 得到短效会话票据。客户端把
   ``/mcp/stepup?ticket=...`` 交给真人（聊天/邮件/复制）。
2. 真人在浏览器打开该链接（面板 SPA 自动处理登录）→
   ``GET /api/oauth/mcp/stepup/check?ticket=`` 返回 consent 载荷
   （凭据名称、申请 scope、风险说明）。
3. 真人输入 TOTP 码 → ``POST /api/oauth/mcp/stepup/approve``
   签发 60s 一次性 authorization_code（绑定 PKCE challenge / scope /
   subject / redirect_uri）→ 浏览器 302 到 redirect_uri?code=...
4. MCP 客户端 ``POST /api/oauth/token``（authorization_code + PKCE
   verifier）兑换 step-up access token（10 分钟）+ step-up ToolGrant
   （单次用途，执行侧消费）。

错误编码遵循 RFC 6749（invalid_client/invalid_grant/...），**不区分
脱敏细节**（不会出现"凭据不存在/已过期"的区分，防枚举）。
本 AS 不提供 refresh token（step-up 重走 consent 是有意的安全设计）。
全通道 metadata 走 ``/.well-known/*``（见 ``apps.mcp.well_known``）。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time

from django.core.cache import cache
from django.utils import timezone

from src.apps.core.api_key.models import _RiskMax, ApiKey
from src.apps.core.api_key.services import grants as grant_service
from src.apps.core.api_key.services import keys as key_service
from src.apps.core.api_key.services import mcp_tokens as tokens
from src.util.cache_keys import CACHE_PREFIX_APIKEY_STEPUP_CODE
from src.util.logger import Log
from src.util.ticketUtils import consume_cache_mapping, issue_ticket

# Step-up 会话票据（浏览器到 approve 之前）TTL：覆盖一次登录+填码流程。
STEPUP_SESSION_TTL = 600
# authorization_code TTL：浏览器回跳→客户端兑换的时间窗。
STEPUP_CODE_TTL = 60
# PKCE verifier 约束（OAuth2.1 §4.2 / RFC7636）。
_CODE_VERIFIER_MIN, _CODE_VERIFIER_MAX = 43, 128
_CODE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]+$")
_CODE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
#: redirect_uri 白名单容器（模块级常量）：允许回环 host 与面板自身基址，
#: 路径必须精确匹配（防 code 注入任意 host）。
#: urlsplit().hostname 会去掉 IPv6 字面量方括号，因此登记 "::1" 而非 "[::1]"。
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class OAuthError(Exception):
    """RFC 6749 错误；``http_status``：400=bad request/invalid parameter，
    401=invalid client，403=insufficient/forbidden。"""

    def __init__(self, code: str, description: str, http_status: int = 400) -> None:
        """记录错误码、描述与对应 HTTP 状态码。"""
        self.code = code
        self.description = description
        self.http_status = http_status
        super().__init__(f"{code}: {description}")


def _invalid_grant(detail: str = "") -> OAuthError:
    """构造 invalid_grant 错误，可附带脱敏细节。"""
    return OAuthError("invalid_grant", f"authorization_code 无效或已过期（{detail}）" if detail else "authorization_code 无效或已过期")


def _invalid_client() -> OAuthError:
    """构造 invalid_client 错误（401）。"""
    return OAuthError("invalid_client", "客户端凭据无效", http_status=401)


def _require_user(request) -> int:
    """从 JWT 附着字段取登录用户 id，并拒绝 download_ticket / node 身份。"""
    principal = getattr(request, "principal", None)
    if principal is not None and getattr(principal, "principal_type", "user") != "user":
        raise OAuthError("unauthorized", "需要登录后才能发起授权", http_status=401)
    user_id = int(getattr(request, "user_id") or 0)
    if user_id <= 0:
        raise OAuthError("unauthorized", "需要登录后才能发起授权", http_status=401)
    return user_id


def _is_allowed_redirect_uri(value: str, request, registered: str = "") -> bool:
    """redirect_uri 白名单：回环地址 + 面板自身 Host + 凭据登记地址；路径豁免。

    ``registered`` 为凭据 ``ApiKey.redirect_uri``（创建时登记的 step-up 回跳
    地址）：非空时**完整 URL 精确匹配**即放行——允许管理员把 step-up 回调
    指向非同域/非回环的受控地址（如 127.0.0.1:8473 之外的调试后端）。精确
    形态匹配（含 scheme+host+path+query）防 code 被注入攻击者地址；注册值为
    空时回退到回环 + 请求同域两档。
    """
    try:
        from urllib.parse import urlsplit
    except ImportError:  # pragma: no cover
        raise OAuthError("unsupported_uri", "redirect_uri 参数非法")
    raw = str(value or "").strip()
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise OAuthError("unsupported_uri", "redirect_uri 参数非法")
    # 凭据登记的回跳地址（优先且最严格：完整形态相等才放行）。
    reg = str(registered or "").strip()
    if reg and raw == reg:
        return True
    host = (parts.hostname or "").lower()
    if host in _LOOPBACK_HOSTS:
        return True
    # 与请求过来的面板 host 一致（SPA 同域回调，兼容带端口的 Host 头）：
    req_host = str(getattr(request, "get_host", lambda: "")() or "").lower()
    req_parsed = urlsplit(f"http://{req_host}") if req_host else None
    req_hostname = (req_parsed.hostname or "").lower() if req_parsed else ""
    return bool(req_host and (parts.netloc.lower() == req_host or (req_hostname and host == req_hostname)))


def create_stepup_session_ticket(
    *,
    request,
    client_id: str,
    scope_requested: str,
    code_challenge: str,
    redirect_uri: str,
    user_id: int,
) -> str:
    """步骤 1：签发 step-up 会话票据（绑定 subject/scope/challenge/redirect）。

    校验：凭据可用（非验证存在与否）→ scope 请求档 ≤ key.risk_max（失败
    收窄到 key 上限，**不越权抬升**）→ PKCE challenge 形态合法 →
    redirect_uri 白名单 → 登录用户必须是凭据的 subject（他人代同意
    直接拒绝且不泄漏"该凭据 subject 是谁"）。
    """
    key = ApiKey.objects.filter(client_id=client_id).select_related("subject_user",).first()
    if key is None or not key.is_usable:
        raise OAuthError("invalid_request", "client_id 参数无效")
    requested_levels = [s for s in str(scope_requested or "").split(" ") if s in tokens.SCOPES]
    if not requested_levels:
        raise OAuthError("invalid_scope", "缺少有效 scope")
    # 单调收紧：取请求 scope 中最高目标档，与 key.risk_max 取 min（失败
    # 收窄到 key 上限，**不越权抬升**）。
    target = max(tokens._token_level(tuple(requested_levels)), _RiskMax.level(_RiskMax.READ))
    cap = _RiskMax.level(key.risk_max)
    if target < _RiskMax.level(_RiskMax.DANGER):
        raise OAuthError("invalid_scope", "step-up 至少需要 danger 档 scope")
    effective_level = _RiskMax.ORDER[min(target, cap)]
    if _RiskMax.level(effective_level) < _RiskMax.level(_RiskMax.DANGER):
        # key 上限不足（如只到 write）：consent 无意义，fail-safe 拒绝。
        raise OAuthError("insufficient_scope", "该凭据未授权危险级 scope")
    # key 上限不足时收窄到上限，不报错（客户端拿到的 token 即上限档；
    # 若请求的 target 上限被截断，consent 页会展示"实际授予档"）。
    if not _CODE_CHALLENGE_RE.match(str(code_challenge or "")):
        raise OAuthError("invalid_request", "code_challenge 参数非法（须 S256，base64url 43-128）")
    if not _is_allowed_redirect_uri(redirect_uri, request, registered=str(key.redirect_uri or "")):
        raise OAuthError("redirect_uri_mismatch", "redirect_uri 不在允许列表")
    if int(key.subject_user_id) != int(user_id):
        raise OAuthError("forbidden", "仅凭据绑定的用户可发起授权", http_status=403)

    ticket = issue_ticket(
        "mcp_stepup",
        {
            "client_id": key.client_id,
            "credential_id": str(key.pk),
            "subject_user_id": int(key.subject_user_id),
            "account_username": key.subject_user.userName,
            "scope_level": effective_level,
            "code_challenge": code_challenge,
            "redirect_uri": redirect_uri,
            "user_id": int(user_id),
            "issued_at": time.time(),
        },
        STEPUP_SESSION_TTL,
    )
    Log.info(f"[oauth] step-up 会话票据签发 client={key.client_id} subject={user_id} level={effective_level}")
    return ticket


def check_stepup_session(ticket: str, request) -> dict[str, object]:
    """步骤 2：浏览器打开 consent 页后校验票据 + 当前登录身份 == subject。

    不消费票据（approve 才消费），允许 consesent 页多次 check（登录重定向
    可能需要）。
    """
    if not ticket:
        raise OAuthError("invalid_request", "缺少 ticket")
    from src.util.ticketUtils import peek_ticket

    payload = peek_ticket("mcp_stepup", ticket)
    if not isinstance(payload, dict):
        raise OAuthError("invalid_request", "授权会话无效或已过期，请重新发起")
    user_id = _require_user(request)
    if int(payload.get("user_id") or 0) != user_id:
        raise OAuthError("forbidden", "请登录凭据绑定的用户", http_status=403)
    key = ApiKey.objects.filter(pk=payload.get("credential_id")).first()
    if key is None:
        # 票据对应的凭据在会话中被吊销：直接清票据。
        from src.util.ticketUtils import discard_ticket

        discard_ticket("mcp_stepup", ticket)
        raise OAuthError("invalid_request", "凭据已失效")
    from src.apps.auth.services import two_factor as _twofactor
    from src.apps.user_manager.models import User

    bound = _twofactor.user_has_two_factor(User.objects.filter(pk=user_id).first())
    return {
        "client_id": str(payload["client_id"]),
        "credential_id": str(payload["credential_id"]),
        "credential_name": key.name,
        "scope_level": str(payload["scope_level"]),
        "has_two_factor": bool(bound),
        "key_risk_max": key.risk_max,
    }


def approve_stepup_session(
    *,
    ticket: str,
    code: str,
    code_verifier: str | None = None,
    request=None,
) -> dict[str, str]:
    """步骤 3：subject 输入 TOTP 码批准后签发 authorization_code。

    校验：票据 atomic 消费 → 登录身份 == subject → TOTP 码
    （**allow_trust_window=False**：不允许信任窗口通过）→ 凭据当期
    可用（吊销后立即无效）→ 生成 60s 一次性 authorization_code。
    返回 ``{code, redirect, instruction}`` 供服务端 302 / 前端拼接。
    """
    from src.util.ticketUtils import consume_ticket, peek_ticket
    from src.apps.auth.utils.otpUtils import verify_otp_for_request

    ticket_str = str(ticket or "")
    # 先非破坏性校验票据、当前登录主体与 TOTP，全部通过后再原子消费票据：
    # 避免他人凭 ticket 提前作废受害者会话，也避免用户输错一次验证码即被迫重走全流程。
    preview = peek_ticket("mcp_stepup", ticket_str) if ticket_str else None
    if not isinstance(preview, dict):
        raise OAuthError("invalid_request", "授权会话无效或已过期")
    user_id = _require_user(request)
    if int(preview.get("user_id") or 0) != user_id:
        raise OAuthError("forbidden", "仅凭据绑定的用户能批准授权", http_status=403)
    if not verify_otp_for_request(request, str(code or ""), allow_trust_window=False):
        raise OAuthError("mfa_required", "二次验证失败", http_status=403)
    payload = consume_ticket("mcp_stepup", ticket_str)
    if not isinstance(payload, dict) or int(payload.get("user_id") or 0) != user_id:
        raise OAuthError("invalid_request", "授权会话无效或已过期")
    key = ApiKey.objects.filter(pk=payload.get("credential_id")).first()
    if key is None or not key.is_usable:
        raise OAuthError("invalid_request", "凭据已失效，授权终止")
    # subject 当前仍需持有 2FA（consent 时与批准时都查，防止绑定被移除
    # 后旧会话仍能签出 code）：
    from src.apps.auth.services import two_factor as _twofactor
    from src.apps.user_manager.models import User

    if not _twofactor.user_has_two_factor(User.objects.filter(pk=user_id).first()):
        raise OAuthError("mfa_required", "用户已无二次验证绑定", http_status=403)

    scope_level: str = str(payload.get("scope_level") or "")
    if scope_level not in ("danger", "system"):
        raise OAuthError("invalid_scope", "scope 非法")
    nonce = f"code_{secrets.token_urlsafe(24)}"
    cache.set(
        f"{CACHE_PREFIX_APIKEY_STEPUP_CODE}{key.client_id}:{nonce}",
        {
            "issued_at": time.time(),
            "subject_user_id": user_id,
            "scope_level": scope_level,
            "code_challenge": str(payload.get("code_challenge") or ""),
            "redirect_uri": str(payload.get("redirect_uri") or ""),
        },
        timeout=STEPUP_CODE_TTL,
        version=1,
    )
    Log.info(f"[oauth] authorization_code 签发 client={key.client_id} subject={user_id} level={scope_level}")
    redirect = str(payload.get("redirect_uri") or "")
    separator = "&" if "?" in redirect else "?"
    return {"code": nonce, "redirect": f"{redirect}{separator}code={nonce}"}


def exchange_authorization_code(
    *,
    client_id: str,
    code: str,
    redirect_uri: str,
    code_verifier: str | None,
) -> dict[str, object]:
    """步骤 4：兑换 step-up access token（+ step-up ToolGrant）。

    校验：code atomic 消费（conda）→ redirect_uri 完全匹配 → PKCE S256
    verify（verifier 形态 + sha256 哈希匹配）→ 凭据仍可用 →
    签发短效 token + ToolGrant（单次用途）。
    """
    if _CODE_VERIFIER_MIN <= len(str(code_verifier or "")) <= _CODE_VERIFIER_MAX and not _CODE_VERIFIER_RE.match(code_verifier or ""):
        raise OAuthError("invalid_grant", "code_verifier 参数非法")
    code_key = f"{CACHE_PREFIX_APIKEY_STEPUP_CODE}{client_id}:{code}" if client_id and code else None
    if code_key is None:
        raise _invalid_grant()
    data = consume_cache_mapping(code_key)
    if not isinstance(data, dict):
        raise _invalid_grant()
    if time.time() - float(data.get("issued_at") or 0) > STEPUP_CODE_TTL + 5:
        raise _invalid_grant("code 已过期")
    if str(data.get("redirect_uri") or "") != str(redirect_uri or ""):
        raise OAuthError("redirect_uri_mismatch", "redirect_uri 与签发不一致", http_status=400)
    # PKCE：S256(verifier) == challenge（RFC7636 base64url，无 padding）。
    verifier = str(code_verifier or "")
    if not _CODE_VERIFIER_RE.match(verifier) or len(verifier) < _CODE_VERIFIER_MIN or len(verifier) > _CODE_VERIFIER_MAX:
        raise OAuthError("invalid_request", "code_verifier 参数非法")
    expected = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(expected, str(data.get("code_challenge") or "")):
        raise OAuthError("invalid_grant", "PKCE 校验失败")

    key = ApiKey.objects.filter(client_id=client_id).first()
    if key is None or not key.is_usable:
        raise _invalid_client()
    subject_id = int(data["subject_user_id"])
    scope_level = str(data["scope_level"])
    # 防御：凭据 risk_max 被收窄后不得签发超档 token（code 旧 scope 退化使用时
    # 上限取 min）。
    eff_level = _RiskMax.ORDER[min(_RiskMax.level(scope_level), _RiskMax.level(key.risk_max))]
    if _RiskMax.level(eff_level) < _RiskMax.level(_RiskMax.DANGER):
        # 收窄后实际档低于 danger：step-up 失去意义，拒绝签发。
        raise OAuthError("insufficient_scope", "凭据上限不支持该 scope")

    scope_str = tokens.scopes_for_level(eff_level, key.risk_max)
    token = tokens.issue_token(
        client_id=key.client_id,
        subject_user_id=subject_id,
        username=key.subject_user.userName,
        scope_str=scope_str,
        ttl_minutes=tokens.STEP_UP_TOKEN_TTL_MINUTES,
        key_version=key.version,
    )
    grant_service.issue_step_up_grant(
        subject_user_id=subject_id,
        client_id=key.client_id,
        api_key_id=key.pk,
        scope_level=eff_level,
        issued_by_user_id=subject_id,
        metadata={"channel": "mcp_stepup"},
    )
    Log.info(f"[oauth] step-up token 兑换 client={key.client_id} subject={subject_id} level={eff_level}")
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": tokens.STEP_UP_TOKEN_TTL_MINUTES * 60,
        "scope": scope_str,
    }


def client_credentials_token(
    *, client_id: str, client_secret: str, scope_requested: str,
) -> dict[str, object]:
    """grant_type=client_credentials：以 API Key 自身作 client 凭据，
    签发 base token（scope 最高到 mcp:write，**永不高于 write**——危险档
    只可经 step-up 提升到单个 token）。"""
    cred = key_service.authenticate(client_secret)
    if cred is None or cred.client_id != client_id:
        raise _invalid_client()
    # 客户端请求的 scope 与 write 档取**交集**，默认 mcp:read mcp:write。
    requested = [s for s in str(scope_requested or "").split(" ") if s in tokens.SCOPES]
    write_level = _RiskMax.level(tokens.BASE_SCOPE_LEVEL)
    if requested:
        target = max(tokens._token_level(tuple(requested)), _RiskMax.level(_RiskMax.READ))
    else:
        target = write_level
    eff = min(target, write_level)
    eff_level = _RiskMax.ORDER[max(eff, _RiskMax.level(_RiskMax.READ))]
    scope_str = tokens.scopes_for_level(eff_level, tokens.BASE_SCOPE_LEVEL)
    token = tokens.issue_token(
        client_id=cred.client_id,
        subject_user_id=cred.subject_user_id,
        username=cred.subject_username,
        scope_str=scope_str,
        ttl_minutes=tokens.BASE_TOKEN_TTL_MINUTES,
        key_version=cred.version,
    )
    Log.info(f"[oauth] client_credentials base token 签发 client={cred.client_id} scope={scope_str}")
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": tokens.BASE_TOKEN_TTL_MINUTES * 60,
        "scope": scope_str,
    }


__all__ = [
    "OAuthError",
    "approve_stepup_session",
    "check_stepup_session",
    "client_credentials_token",
    "create_stepup_session_ticket",
    "exchange_authorization_code",
]
