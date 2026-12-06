"""回执签发、签名校验与核销失败路径测试。"""
from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest

from src.apps.core.guard.contracts import ReceiptInvalid, ScopeRef
from src.apps.core.guard.models import GuardDecisionLog
from src.apps.core.guard.services import receipts
from src.apps.core.guard.services.receipts import (
    consume_receipt,
    issue_receipt,
    verify_token,
)

pytestmark = pytest.mark.django_db


def _issue(**overrides: object):
    """签发测试回执。"""
    params = {
        "guard_id": str(uuid.uuid4()),
        "kind_id": "demo.action",
        "payload_hash": receipts.compute_payload_hash({}),
        "revision": 1,
        "actor_user_id": 1,
        "subsystem": "approval",
        "ttl_seconds": 300,
    }
    params.update(overrides)
    return issue_receipt(**params)


def test_issue_receipt_rejects_non_positive_ttl() -> None:
    """有效期必须大于 0。"""
    with pytest.raises(ValueError):
        _issue(ttl_seconds=0)


def test_derive_key_requires_secret(monkeypatch) -> None:
    """空 SECRET_KEY 不得签发或校验回执。"""
    monkeypatch.setattr(receipts, "settings", SimpleNamespace(SECRET_KEY=""))

    with pytest.raises(ReceiptInvalid):
        receipts._derive_key()


def test_verify_rejects_malformed_tokens() -> None:
    """格式、签名与内容非法时都失败关闭。"""
    with pytest.raises(ReceiptInvalid):
        verify_token("bad-token")
    with pytest.raises(ReceiptInvalid):
        verify_token("v2.a.b")

    body = receipts._b64encode(b"not-json")
    signed = f"v1.{body}.{receipts._sign(body)}"
    with pytest.raises(ReceiptInvalid):
        verify_token(signed)

    non_object = receipts._b64encode(b"[]")
    with pytest.raises(ReceiptInvalid):
        verify_token(f"v1.{non_object}.{receipts._sign(non_object)}")

    token = _issue().token
    parts = token.split(".")
    tampered = f"{parts[0]}.{parts[1]}.{'0' * 64}"
    with pytest.raises(ReceiptInvalid):
        verify_token(tampered)

    short_signature = f"{parts[0]}.{parts[1]}.abc"
    with pytest.raises(ReceiptInvalid):
        verify_token(short_signature)


def test_consume_rejects_kind_and_scope_mismatch() -> None:
    """回执绑定操作类型与范围。"""
    token = _issue(scope=ScopeRef(kind="group", id="1")).token

    with pytest.raises(ReceiptInvalid):
        consume_receipt(
            token,
            kind_id="other.action",
            payload={},
            user_id=1,
        )
    with pytest.raises(ReceiptInvalid):
        consume_receipt(
            token,
            kind_id="demo.action",
            payload={},
            user_id=1,
        )
    with pytest.raises(ReceiptInvalid):
        consume_receipt(
            token,
            kind_id="demo.action",
            payload={},
            user_id=1,
            scope=ScopeRef(kind="group", id="2"),
        )


def test_consume_missing_confirmation_and_decision() -> None:
    """确认记录与放行记录不存在时拒绝。"""
    confirm_token = _issue(subsystem="confirm").token
    with pytest.raises(ReceiptInvalid):
        consume_receipt(
            confirm_token,
            kind_id="demo.action",
            payload={},
            user_id=1,
        )

    approval_token = _issue(subsystem="approval").token
    with pytest.raises(ReceiptInvalid):
        consume_receipt(
            approval_token,
            kind_id="demo.action",
            payload={},
            user_id=1,
        )


def test_consume_non_pass_decision_and_replay() -> None:
    """非放行记录拒绝，放行回执只能核销一次。"""
    decision = GuardDecisionLog.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        risk=1,
        outcome="confirm",
        payload_hash=receipts.compute_payload_hash({}),
    )
    token = _issue(guard_id=str(decision.id)).token
    with pytest.raises(ReceiptInvalid):
        consume_receipt(token, kind_id="demo.action", payload={}, user_id=1)

    decision.outcome = "pass"
    decision.save(update_fields=["outcome"])

    first = consume_receipt(token, kind_id="demo.action", payload={}, user_id=1)
    assert first.guard_id == str(decision.id)
    with pytest.raises(ReceiptInvalid):
        consume_receipt(token, kind_id="demo.action", payload={}, user_id=1)
