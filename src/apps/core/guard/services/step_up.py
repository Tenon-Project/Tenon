"""与确认挑战绑定的身份再验证（step-up），不能替代策略强制要求的 MFA。"""
from __future__ import annotations

import json
import secrets
from collections.abc import Mapping

from django.core import signing
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.auth.services.two_factor import get_two_factor_state, verify_two_factor_for_request
from src.apps.core.crypto.password_kem import decrypt_password_envelope
from src.apps.core.guard.contracts import ConfirmStrength, ConfirmationStatus, GuardDenied, Risk
from src.apps.core.guard.models import GuardConfirmation, GuardDecisionLog
from src.apps.core.guard.registry import default_guard_registry
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.core.guard.services.policy import resolve_policy
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.passwordUtils import verify_password

_SALT = "guard.confirmation.password-step-up.v1"
_MAX_TOKEN_AGE = 3600
_RATE_SECONDS = 300


def _force_required() -> bool:
    """Guard 的凭据降级边界有意 fail-closed：读取失败或类型异常时强制要求 MFA。"""
    from django.apps import apps
    try:
        value = apps.get_app_config("setting").get_config().security.force_otp_bind
        value = value.unwrap() if hasattr(value, "unwrap") else value
        return value if type(value) is bool else True
    except Exception:
        return True


def personal_approval_password_available() -> bool:
    """判断个人审批是否允许使用密码作为 step-up 验证方式。

    Returns:
        未强制要求 MFA 且系统设置允许密码降级时为 True。
    """
    from src.apps.core.guard.config import personal_approval_password_allowed

    return not _force_required() and personal_approval_password_allowed()


class StepUpDenied(GuardDenied):
    """step-up 验证失败时抛出的拒绝异常，携带机器可读错误码。"""

    def __init__(self, code: str, message: str):
        """保存错误码与提示消息。"""
        super().__init__(message)
        self.code = code


def _requires_step_up(row: GuardConfirmation) -> bool:
    """判断确认行是否要求 step-up 身份再验证。"""
    return bool(row.step_up_required or row.strength == ConfirmStrength.STEP_UP.value)


def _mfa_required(row: GuardConfirmation) -> bool:
    """判断确认行是否强制要求多因素验证（而非密码降级）。"""
    if _force_required() or row.mfa_required is True:
        return True
    if row.personal_approval_password_fallback:
        return row.mfa_required is not False or not personal_approval_password_available()
    if row.mfa_required is False:
        return False
    # 已签发的旧行没有策略字段。绝不放宽降级或语义含糊的旧挑战。
    # 仅当旧 personal 预设的精确通用挑战与当前匹配策略一致时，才允许再验证放行。
    if row.actor_kind != "user" or row.degraded_from_request_id or row.strength == ConfirmStrength.STEP_UP.value:
        return True
    if GuardDecisionLog.objects.filter(kind_id=row.kind_id, actor_user_id=row.actor_user_id,
            payload_hash=row.payload_hash, risk=row.risk, degraded_from="approval").exists():
        return True
    try:
        kind = default_guard_registry().get_kind(row.kind_id)
        policy = resolve_policy(kind, Risk.parse(row.risk), GuardEntry._scope_from_row(row.scope_kind, row.scope_id))
        return (policy.outcome != "confirm" or policy.mfa_required or
                policy.confirm_strength.value != row.strength or policy.step_up_required != row.step_up_required or
                policy.cooldown_seconds != row.cooldown_seconds)
    except (TypeError, ValueError, LookupError):
        return True


def _session(request) -> str:
    """提取请求所属会话标识（session_id 或 jti），用于绑定 step-up 票据。"""
    payload = getattr(request, "jwt_payload", None)
    return str(getattr(payload, "session_id", None) or getattr(payload, "jti", None) or "")[:191]


def _user(request):
    """重新加载请求对应的用户，用户不存在或被禁用时拒绝。

    Raises:
        GuardDenied: 当前用户不可用。
    """
    user = get_user_by_id(int(request.user.id))
    if user is None or user.disable:
        raise GuardDenied("当前用户不可用")
    return user


def _methods(row: GuardConfirmation, request) -> tuple[list[str], bool]:
    """计算该确认行可用的 step-up 验证方式列表及是否要求先绑定。

    Returns:
        (可用方式列表, 是否需要先绑定 MFA) 二元组；方式含 "password" 表示允许密码降级。
    """
    if not _requires_step_up(row):
        return [], False
    user = _user(request)
    state = get_two_factor_state(user, request=request, purpose="operation")
    methods = [item.get("id") for item in state.get("methods", [])
               if isinstance(item, Mapping) and item.get("bound") is True and type(item.get("id")) is str
               and item.get("id") != "password"]
    if methods:
        return list(dict.fromkeys(methods)), False
    if state.get("bound") or state.get("enrollment_checked") is not True or not _session(request):
        return [], False
    if state.get("required") or _mfa_required(row):
        return [], True
    return ["password"], False


def _token_data(row: GuardConfirmation, request) -> dict:
    """构造绑定挑战的身份令牌字段（挑战 ID、修订、属主、会话、载荷哈希）。"""
    return {"challenge_id": str(row.id), "revision": row.revision, "owner": int(request.user.id),
            "session": _session(request), "payload_hash": row.payload_hash}


def step_up_info(row: GuardConfirmation, request) -> dict[str, object]:
    """返回确认页所需的 step-up 信息：可用方式、是否需先绑定、密码令牌。"""
    methods, enrollment = _methods(row, request)
    active = row.status == ConfirmationStatus.CHALLENGED.value and not row.receipt_consumed_at and (
        row.challenge_expires_at is None or row.challenge_expires_at > timezone.now())
    token = None
    if "password" in methods and active:
        token = signing.dumps({**_token_data(row, request), "nonce": secrets.token_urlsafe(24)}, salt=_SALT)
    return {"step_up_methods": methods, "step_up_enrollment_required": enrollment, "step_up_password_token": token}


def _rate_limit(row: GuardConfirmation, user_id: int) -> None:
    """对密码 step-up 验证按用户与挑战两级限流。

    Raises:
        StepUpDenied: 超过限流阈值或限流存储不可用。
    """
    try:
        for key, limit in ((f"guard:password-step-up:user:{user_id}", 10),
                           (f"guard:password-step-up:challenge:{row.id}:{row.revision}", 5)):
            if not cache.add(key, 1, timeout=_RATE_SECONDS) and int(cache.incr(key)) > limit:
                raise StepUpDenied("GUARD_STEP_UP_RATE_LIMITED", "验证次数过多，请五分钟后重试")
    except StepUpDenied:
        raise
    except Exception:
        raise StepUpDenied("GUARD_STEP_UP_RATE_LIMITED", "验证限流暂不可用，请稍后重试") from None


def _password(row: GuardConfirmation, request, envelope: str) -> None:
    """校验加密密码信封：解密、核对签名令牌绑定关系并验证账户密码。

    Raises:
        StepUpDenied: 令牌无效/过期、密码错误或触发限流。
    """
    user = _user(request)
    _rate_limit(row, int(user.id))
    try:
        proof = json.loads(decrypt_password_envelope(envelope))
        if (type(proof) is not dict or set(proof) != {"token", "password"} or type(proof["token"]) is not str
                or type(proof["password"]) is not str or not 1 <= len(proof["password"]) <= 1024):
            raise ValueError()
        signed = signing.loads(proof["token"], salt=_SALT, max_age=_MAX_TOKEN_AGE)
        expected = _token_data(row, request)
        if (type(signed) is not dict or set(signed) != set(expected) | {"nonce"}
                or any(signed.get(key) != value for key, value in expected.items())
                or type(signed["nonce"]) is not str or not 16 <= len(signed["nonce"]) <= 128):
            raise ValueError()
    except (ValueError, TypeError, signing.BadSignature):
        raise StepUpDenied("GUARD_STEP_UP_TOKEN_INVALID", "身份验证请求已失效，请重新打开确认页") from None
    if not verify_password(user.password, proof["password"], user.passwordSalt):
        raise StepUpDenied("GUARD_STEP_UP_PASSWORD_INVALID", "账户密码验证失败")


def confirm_for_request(request, challenge_id: str, data: Mapping, *, confirmed_via: str, ticket_revision: int | None = None):
    """在签发回执的同一行锁下校验属主、修订与挑战，完成确认后签发回执。

    密码验证成功绝不跨挑战复用。

    Args:
        request: 当前 HTTP 请求（携带已认证用户）。
        challenge_id: 确认挑战 ID。
        data: 确认请求数据（step_up_method、step_up_code、phrase 等）。
        confirmed_via: 确认渠道标识。
        ticket_revision: 可选的票据修订号，用于校验修订一致性。

    Returns:
        签发的确认回执。

    Raises:
        GuardDenied: 挑战不存在/不属于当前用户、已失效或已使用、验证方式不合法、
            二次验证失败。
        StepUpDenied: 需要 step-up 但验证方式不可用、需先绑定 MFA 或密码验证失败。
    """
    row = None
    password_attempt = data.get("step_up_method") == "password" or bool(data.get("step_up_encrypted_password"))
    try:
        with transaction.atomic():
            row = GuardConfirmation.objects.select_for_update().filter(id=challenge_id).first()
            if row is None or row.owner_user_id != int(request.user.id):
                raise GuardDenied("确认挑战不存在或不属于当前用户")
            if (row.status != ConfirmationStatus.CHALLENGED.value or row.receipt_consumed_at
                    or (ticket_revision is not None and row.revision != ticket_revision)
                    or (row.challenge_expires_at is not None and row.challenge_expires_at <= timezone.now())):
                raise GuardDenied("确认挑战已失效或已使用")
            method = str(data.get("step_up_method") or "")
            code = str(data.get("step_up_code") or "").strip()
            envelope = str(data.get("step_up_encrypted_password") or "")
            if _requires_step_up(row):
                methods, enrollment = _methods(row, request)
                if enrollment:
                    raise StepUpDenied("GUARD_STEP_UP_ENROLLMENT_REQUIRED", "该操作需要已配置的多因素验证，请先绑定可用验证方式")
                if not methods:
                    raise StepUpDenied("GUARD_STEP_UP_UNAVAILABLE", "身份验证暂不可用，请稍后重试或检查验证方式")
                if method == "password":
                    if "password" not in methods or code or not envelope or data.get("trust_seconds"):
                        raise GuardDenied("该操作不允许使用密码代替多因素验证")
                    _password(row, request, envelope)
                else:
                    if envelope or not code or not methods or "password" in methods:
                        raise GuardDenied("请完成有效的身份验证")
                    method = method or methods[0]
                    if method not in methods or not verify_two_factor_for_request(request, code, purpose="operation",
                            method=method, trust_seconds=int(data.get("trust_seconds") or 0) or None,
                            allow_trust_window=not (row.personal_approval_password_fallback or _mfa_required(row)),
                            strict=True):
                        raise GuardDenied("二次验证失败")
            else:
                if password_attempt:
                    raise GuardDenied("该操作不需要密码身份验证")
                method = ""
            receipt = GuardEntry().confirm(str(row.id), actor_user_id=int(request.user.id),
                phrase=str(data.get("phrase") or ""), step_up_method=method, confirmed_via=confirmed_via,
                ticket_revision=ticket_revision)
            if password_attempt:
                GuardEntry._audit("guard.password_step_up", int(request.user.id),
                    {"confirmation_id": str(row.id), "kind_id": row.kind_id, "outcome": "success"})
            return receipt
    except GuardDenied:
        if password_attempt and row is not None and row.owner_user_id == int(request.user.id):
            GuardEntry._audit("guard.password_step_up", int(request.user.id),
                {"confirmation_id": str(row.id), "kind_id": row.kind_id, "outcome": "denied"})
        raise
