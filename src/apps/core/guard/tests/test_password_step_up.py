"""Generic step-up must require a real one-time challenge-bound identity proof."""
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
        preflight = entry.preflight(GuardIntent(kind_id=kind.id, payload={"name": name}),
                                    GuardActor(kind=ActorKind.USER, user_id=user.id))
        return GuardConfirmation.objects.get(pk=preflight.challenge_id)

    return request, password, create


def _data(token, password, phrase="demo-name"):
    return {"phrase": phrase, "step_up_method": "password", "step_up_encrypted_password":
            encrypt_password_envelope(json.dumps({"token":token,"password":password}))}


def _confirm(request, row, data):
    return step_up.confirm_for_request(request, str(row.id), data, confirmed_via="offline_link", ticket_revision=row.revision)


def test_legacy_generic_challenge_wrong_password_phrase_replay_and_cooldown(challenge):
    request, password, create = challenge
    row = create()
    row.mfa_required = None  # existing pending production challenge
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


def test_actual_offline_api_password_roundtrip_and_owner_scope(challenge, monkeypatch):
    from rest_framework.test import APIClient
    from src.util.jwtUtils import generate_access_token

    request,password,create=challenge
    row=create()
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
