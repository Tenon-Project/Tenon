"""Challenge-bound identity reauthentication, not a substitute for required MFA."""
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
    """Guard's credential downgrade boundary deliberately fails closed."""
    from django.apps import apps
    try:
        value = apps.get_app_config("setting").get_config().security.force_otp_bind
        value = value.unwrap() if hasattr(value, "unwrap") else value
        return value if type(value) is bool else True
    except Exception:
        return True


def personal_approval_password_available() -> bool:
    from src.apps.core.guard.config import personal_approval_password_allowed

    return not _force_required() and personal_approval_password_allowed()


class StepUpDenied(GuardDenied):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _requires_step_up(row: GuardConfirmation) -> bool:
    return bool(row.step_up_required or row.strength == ConfirmStrength.STEP_UP.value)


def _mfa_required(row: GuardConfirmation) -> bool:
    if _force_required() or row.mfa_required is True:
        return True
    if row.personal_approval_password_fallback:
        return row.mfa_required is not False or not personal_approval_password_available()
    if row.mfa_required is False:
        return False
    # Already-issued rows lack a policy field. Never relax a degraded or
    # ambiguous legacy challenge. For the old personal preset's exact generic
    # challenge, the current matching policy can authorize reauthentication.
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
    payload = getattr(request, "jwt_payload", None)
    return str(getattr(payload, "session_id", None) or getattr(payload, "jti", None) or "")[:191]


def _user(request):
    user = get_user_by_id(int(request.user.id))
    if user is None or user.disable:
        raise GuardDenied("当前用户不可用")
    return user


def _methods(row: GuardConfirmation, request) -> tuple[list[str], bool]:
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
    return {"challenge_id": str(row.id), "revision": row.revision, "owner": int(request.user.id),
            "session": _session(request), "payload_hash": row.payload_hash}


def step_up_info(row: GuardConfirmation, request) -> dict[str, object]:
    methods, enrollment = _methods(row, request)
    active = row.status == ConfirmationStatus.CHALLENGED.value and not row.receipt_consumed_at and (
        row.challenge_expires_at is None or row.challenge_expires_at > timezone.now())
    token = None
    if "password" in methods and active:
        token = signing.dumps({**_token_data(row, request), "nonce": secrets.token_urlsafe(24)}, salt=_SALT)
    return {"step_up_methods": methods, "step_up_enrollment_required": enrollment, "step_up_password_token": token}


def _rate_limit(row: GuardConfirmation, user_id: int) -> None:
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
    """Validate only this owner, revision and challenge under the same row lock
    as receipt issuance; password success is never reusable across challenges.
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
