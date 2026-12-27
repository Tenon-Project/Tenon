"""通用 step-up 必须要求真实的、一次性且与 challenge 绑定的身份证明。"""
from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from django.core.cache.backends.locmem import LocMemCache
from django.utils import timezone

from src.apps.core.crypto.password_kem import encrypt_password_envelope
from src.apps.core.guard.contracts import ActorKind, GuardActor, GuardDenied, GuardIntent
from src.apps.core.guard.models import GuardConfirmation
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.core.guard.services import step_up
from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password
from .test_entry_paths import _registry

pytestmark = pytest.mark.django_db


@pytest.fixture
def challenge(monkeypatch):
    """构造带密码用户的挑战夹具：返回请求、明文密码与确认记录工厂。"""
    monkeypatch.setattr(step_up, "cache", LocMemCache(f"guard-step-up-test-{uuid4()}", {}))
    registry, kind = _registry()
    monkeypatch.setattr(step_up, "default_guard_registry", lambda: registry)
    monkeypatch.setattr("src.apps.core.guard.services.entry.default_guard_registry", lambda: registry)
    monkeypatch.setattr("src.apps.core.guard.api.views.default_guard_registry", lambda: registry)
    monkeypatch.setattr(step_up, "_force_required", lambda: False)
    monkeypatch.setattr(step_up, "get_two_factor_state", lambda *_a, **_k: {
        "enabled": True, "bound": False, "required": False, "methods": [], "enrollment_checked": True,
    })
    password = "Example-passphrase-123!"
    hashed, salt = encrypt_password(password)
    user = User.objects.create(userName="guard-password-proof", password=hashed, passwordSalt=salt, disable=False)
    request = SimpleNamespace(user=user, jwt_payload=SimpleNamespace(session_id="session-a", jti="jwt-a"))
    entry = GuardEntry(registry)

    def create(name="demo-name"):
        """预检一次并返回对应确认记录。"""
        preflight = entry.preflight(GuardIntent(kind_id=kind.id, payload={"name": name}),
                                    GuardActor(kind=ActorKind.USER, user_id=user.id))
        return GuardConfirmation.objects.get(pk=preflight.challenge_id)

    return request, password, create


def _data(token, password, phrase="demo-name"):
    """构造密码 step-up 确认请求载荷（加密信封携带 token 与密码）。"""
    return {"phrase": phrase, "step_up_method": "password", "step_up_encrypted_password":
            encrypt_password_envelope(json.dumps({"token":token,"password":password}))}


def _confirm(request, row, data):
    """通过离线链路提交确认。"""
    return step_up.confirm_for_request(request, str(row.id), data, confirmed_via="offline_link", ticket_revision=row.revision)


def test_legacy_generic_challenge_wrong_password_phrase_replay_and_cooldown(challenge):
    """验证旧版通用挑战：错误密码/确认词被拒、确认后进入冷却且不可重放。"""
    request, password, create = challenge
    row = create()
    row.mfa_required = None  # 已存在的待处理生产挑战
    row.save(update_fields=["mfa_required"])
    info = step_up.step_up_info(row, request)
    assert info["step_up_methods"] == ["password"] and not info["step_up_enrollment_required"]
    token = info["step_up_password_token"]
    with pytest.raises(step_up.StepUpDenied, match="密码验证失败"):
        _confirm(request, row, _data(token, "wrong-password"))
    with pytest.raises(GuardDenied, match="确认词"):
        _confirm(request, row, _data(token, password, "wrong"))
    row.refresh_from_db()
    assert row.status == "challenged" and row.confirmed_at is None
    proof = _data(token, password)
    receipt = _confirm(request, row, proof)
    assert receipt.guard_id == str(row.id)
    row.refresh_from_db()
    assert row.status == "confirmed" and row.step_up_method == "password"
    assert row.cooldown_until > timezone.now()
    with pytest.raises(GuardDenied, match="失效或已使用"):
        _confirm(request, row, proof)


def test_wrong_challenge_session_and_fake_otp_never_satisfy_generic_step_up(challenge):
    """验证跨挑战/跨会话确认与伪造 OTP 均无法满足通用 step-up。"""
    request, password, create = challenge
    row, other = create(), create("other")
    token = step_up.step_up_info(row, request)["step_up_password_token"]
    with pytest.raises(step_up.StepUpDenied, match="请求已失效"):
        _confirm(request, other, _data(token, password, "other"))
    request.jwt_payload.session_id = "different-session"
    with pytest.raises(step_up.StepUpDenied, match="请求已失效"):
        _confirm(request, row, _data(token, password))
    with pytest.raises(GuardDenied):
        _confirm(request, row, {"phrase":"demo-name","step_up_method":"totp","step_up_code":"123456"})
    row.refresh_from_db()
    assert row.status == "challenged"


def test_enrolled_and_explicit_mfa_refuse_password_fallback(challenge, monkeypatch):
    """验证已绑定 MFA 或显式要求 MFA 时拒绝密码回退。"""
    request, password, create = challenge
    row = create()
    token = step_up.step_up_info(row, request)["step_up_password_token"]
    monkeypatch.setattr(step_up,"get_two_factor_state",lambda *_a,**_k:{"enabled":True,"bound":True,"required":True,
        "methods":[{"id":"totp","bound":True}],"enrollment_checked":True})
    assert step_up.step_up_info(row, request)["step_up_methods"] == ["totp"]
    with pytest.raises(GuardDenied):
        _confirm(request,row,_data(token,password))
    calls=[]
    monkeypatch.setattr(step_up,"verify_two_factor_for_request", lambda *_a,**kw: calls.append(kw) or True)
    _confirm(request,row,{"phrase":"demo-name","step_up_method":"totp","step_up_code":"123456"})
    assert calls[0]["strict"] is True
    explicit = create("explicit")
    explicit.mfa_required = True
    explicit.save(update_fields=["mfa_required"])
    monkeypatch.setattr(step_up,"get_two_factor_state",lambda *_a,**_k:{"enabled":True,"bound":False,"required":False,
        "methods":[],"enrollment_checked":True})
    assert step_up.step_up_info(explicit,request)=={"step_up_methods":[],"step_up_enrollment_required":True,"step_up_password_token":None}
    with pytest.raises(step_up.StepUpDenied) as exc:
        _confirm(request,explicit,_data(token,password,"explicit"))
    assert exc.value.code=="GUARD_STEP_UP_ENROLLMENT_REQUIRED"


def test_unknown_provider_and_password_rate_limit_fail_closed(challenge, monkeypatch):
    """验证提供方未知时失败关闭，密码错误触发限流。"""
    request,password,create=challenge
    row=create()
    monkeypatch.setattr(step_up,"get_two_factor_state",lambda *_a,**_k:{"enabled":True,"bound":False,"required":False,
        "methods":[],"enrollment_checked":False})
    assert step_up.step_up_info(row,request)["step_up_methods"]==[]
    monkeypatch.setattr(step_up,"get_two_factor_state",lambda *_a,**_k:{"enabled":True,"bound":False,"required":False,
        "methods":[],"enrollment_checked":True})
    token=step_up.step_up_info(row,request)["step_up_password_token"]
    for _ in range(5):
        with pytest.raises(step_up.StepUpDenied) as exc:
            _confirm(request,row,_data(token,"wrong"))
        assert exc.value.code=="GUARD_STEP_UP_PASSWORD_INVALID"
    with pytest.raises(step_up.StepUpDenied) as exc:
        _confirm(request,row,_data(token,password))
    assert exc.value.code=="GUARD_STEP_UP_RATE_LIMITED"


@pytest.mark.parametrize("personal_approval", [False, True])
def test_actual_offline_api_password_roundtrip_and_owner_scope(challenge, monkeypatch, personal_approval):
    """验证真实离线 API 的密码确认往返与收件人作用域校验。"""
    from rest_framework.test import APIClient
    from src.util.jwtUtils import generate_access_token

    request,password,create=challenge
    if personal_approval:
        _personal_approval_policy()
    row=create()
    assert row.personal_approval_password_fallback is personal_approval
    ticket={"guard_id":str(row.id),"recipient_user_id":request.user.id,"revision":row.revision}
    consumed=[]
    monkeypatch.setattr("src.apps.core.guard.api.views.load_ticket",lambda _ticket:ticket)
    monkeypatch.setattr("src.apps.core.guard.api.views.consume_ticket",lambda t:consumed.append(t))
    client=APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer "+generate_access_token(request.user.id,request.user.userName))
    info=client.get("/api/guard/act/test-ticket").json()["data"]
    assert info["step_up_methods"]==["password"]
    bad=client.post("/api/guard/act/test-ticket",_data(info["step_up_password_token"],"wrong"),format="json")
    assert bad.status_code==403 and bad.json()["code"]=="GUARD_STEP_UP_PASSWORD_INVALID"
    assert consumed==[]
    good=client.post("/api/guard/act/test-ticket",_data(info["step_up_password_token"],password),format="json")
    assert good.status_code==200 and consumed==["test-ticket"]
    assert client.get("/api/guard/confirm/"+str(row.id)).status_code==403


def _personal_approval_policy(*, explicit_mfa=False):
    """写入个人审批的策略覆盖（高风险、可选显式 MFA）。"""
    from src.apps.core.guard.contracts import Risk, RiskPolicy
    from src.apps.core.guard.models import GuardPolicyOverride
    from src.apps.core.guard.services.policy import policy_to_dict

    GuardPolicyOverride.objects.create(
        kind_id="demo.confirm", risk=int(Risk.HIGH),
        policy=policy_to_dict(RiskPolicy(
            outcome="approval", step_up_required=explicit_mfa, mfa_required=explicit_mfa,
        )),
    )


def _setting(key, value, user):
    """写入或更新系统设置项。"""
    from src.apps.setting.models import Settings
    Settings.objects.update_or_create(key=key, defaults={"value": value, "lastModifiedUser_id": user.id})


def test_personal_approval_password_defaults_off_and_requires_phrase_and_challenge(challenge, monkeypatch):
    """验证个人审批默认开启密码回退，且仍需确认词与正确密码。"""
    request, password, create = challenge
    _personal_approval_policy()
    row = create()
    assert row.personal_approval_password_fallback is True
    assert row.mfa_required is False and row.step_up_required and row.strength == "type_phrase"
    token = step_up.step_up_info(row, request)["step_up_password_token"]
    assert token
    with pytest.raises(step_up.StepUpDenied, match="密码验证失败"):
        _confirm(request, row, _data(token, "wrong"))
    with pytest.raises(GuardDenied, match="确认词"):
        _confirm(request, row, _data(token, password, "wrong"))
    with pytest.raises(GuardDenied, match="不允许"):
        _confirm(request, row, {**_data(token, password), "trust_seconds": 3600})
    verify_calls = []
    monkeypatch.setattr(step_up, "verify_two_factor_for_request", lambda *_a, **kw: verify_calls.append(kw) or True)
    _confirm(request, row, _data(token, password))
    row.refresh_from_db()
    assert row.status == "confirmed" and row.step_up_method == "password"
    assert not verify_calls


@pytest.mark.parametrize("setting", ["switch", "force", "force_database", "explicit", "team", "unknown", "legacy"])
def test_personal_approval_never_relaxes_stronger_or_ambiguous_requirements(challenge, monkeypatch, setting):
    """验证个人审批不会放宽更强的 MFA 要求或歧义配置。"""
    request, password, create = challenge
    _personal_approval_policy(explicit_mfa=setting == "explicit")
    if setting == "switch":
        _setting("guard.personal_approval_force_mfa", "true", request.user)
    elif setting == "force":
        monkeypatch.setattr(step_up, "_force_required", lambda: True)
    elif setting == "force_database":
        _setting("security.force_otp_bind", "true", request.user)
    elif setting == "team":
        _setting("guard.preset", "standard", request.user)
    elif setting == "unknown":
        _setting("guard.personal_approval_force_mfa", "malformed", request.user)
    row = create()
    if setting == "legacy":
        row.personal_approval_password_fallback = False
        row.mfa_required = None
        row.save(update_fields=["personal_approval_password_fallback", "mfa_required"])
    else:
        assert not row.personal_approval_password_fallback and row.mfa_required is True
    assert step_up.step_up_info(row, request)["step_up_methods"] == []
    with pytest.raises(step_up.StepUpDenied) as exc:
        _confirm(request, row, _data("invalid", password))
    assert exc.value.code == "GUARD_STEP_UP_ENROLLMENT_REQUIRED"


def test_personal_approval_bound_mfa_and_config_tightening_never_accept_password(challenge, monkeypatch):
    """验证已绑定 MFA 或配置收紧后个人审批不再接受密码。"""
    request, password, create = challenge
    _personal_approval_policy()
    row = create()
    token = step_up.step_up_info(row, request)["step_up_password_token"]
    _setting("guard.personal_approval_force_mfa", "true", request.user)
    with pytest.raises(step_up.StepUpDenied) as exc:
        _confirm(request, row, _data(token, password))
    assert exc.value.code == "GUARD_STEP_UP_ENROLLMENT_REQUIRED"
    _setting("guard.personal_approval_force_mfa", "false", request.user)
    _setting("guard.preset", "standard", request.user)
    assert step_up.step_up_info(row, request)["step_up_methods"] == []
    _setting("guard.preset", "personal", request.user)
    monkeypatch.setattr(step_up, "get_two_factor_state", lambda *_a, **_k: {
        "enabled": True, "bound": True, "required": False,
        "methods": [{"id": "totp", "bound": True}], "enrollment_checked": True,
    })
    assert step_up.step_up_info(row, request)["step_up_methods"] == ["totp"]
    with pytest.raises(GuardDenied):
        _confirm(request, row, _data(token, password))
    calls = []
    monkeypatch.setattr(step_up, "verify_two_factor_for_request", lambda *_a, **kw: calls.append(kw) or True)
    _confirm(request, row, {"phrase": "demo-name", "step_up_method": "totp", "step_up_code": "123456"})
    assert calls[0]["strict"] is True and calls[0]["allow_trust_window"] is False



def test_old_image_insert_uses_database_default_for_personal_approval_flag(challenge):
    """验证旧镜像插入走数据库默认值（个人审批标志为 False）。"""
    from django.db import connection

    request, _password, create = challenge
    _personal_approval_policy()
    row = create()
    assert row.personal_approval_password_fallback is True
    legacy_id = uuid4()
    quote = connection.ops.quote_name
    id_field = GuardConfirmation._meta.get_field("id")
    fields = ", ".join(
        quote(field.column) for field in GuardConfirmation._meta.concrete_fields
        if field.name not in {"id", "personal_approval_password_fallback"}
    )
    table = quote(GuardConfirmation._meta.db_table)
    with connection.cursor() as cursor:
        cursor.execute(
            f"INSERT INTO {table} ({quote(id_field.column)}, {fields}) "
            f"SELECT %s, {fields} FROM {table} WHERE {quote(id_field.column)} = %s",
            [id_field.get_db_prep_save(legacy_id, connection), id_field.get_db_prep_save(row.id, connection)],
        )
    legacy = GuardConfirmation.objects.get(id=legacy_id)
    assert legacy.personal_approval_password_fallback is False
