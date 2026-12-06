"""回执签发与核销。

回执格式 ``v1.<base64url(json)>.<HMAC-SHA256>``；密钥由 ``SECRET_KEY``
经 HKDF 派生，不新增环境变量。核销在数据库中以条件更新原子完成，不依赖
Redis，保证多 worker 并发下仍只放行一次。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TypeAlias

from django.conf import settings
from django.utils import timezone

from src.apps.core.guard.canonical import payload_hash as compute_payload_hash
from src.apps.core.guard.contracts import GuardReceipt, ReceiptInvalid, ScopeRef
from src.apps.core.guard.models import (
    GuardConfirmation,
    GuardDecisionLog,
)

ReceiptClaims: TypeAlias = dict[str, object]

_HKDF_SALT = b"tenon.guard.receipt.v1"
_HKDF_INFO = b"guard-receipt"


def _derive_key() -> bytes:
    """从 SECRET_KEY 派生回执签名密钥。"""
    secret = str(settings.SECRET_KEY or "").encode("utf-8")
    if not secret:
        raise ReceiptInvalid("回执密钥不可用")
    pseudo_random = hmac.new(_HKDF_SALT, secret, hashlib.sha256).digest()
    return hmac.new(pseudo_random, _HKDF_INFO, hashlib.sha256).digest()


def _b64encode(data: bytes) -> str:
    """无填充 base64url 编码。"""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    """无填充 base64url 解码。"""
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except Exception as exc:
        raise ReceiptInvalid("回执编码无效") from exc


def _sign(body: str) -> str:
    """计算签名。"""
    return hmac.new(_derive_key(), body.encode("ascii"), hashlib.sha256).hexdigest()


def scope_fingerprint(scope: ScopeRef | None) -> str:
    """返回资源范围的稳定指纹，用于回执绑定。"""
    if scope is None:
        return ""
    chain: list[dict[str, object]] = []
    current: ScopeRef | None = scope
    while current is not None:
        chain.append({"kind": current.kind, "id": current.id})
        current = current.parent
    encoded = json.dumps(chain, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def issue_receipt(
    *,
    guard_id: str,
    kind_id: str,
    payload_hash: str,
    revision: int,
    actor_user_id: int | None,
    subsystem: str,
    ttl_seconds: int,
    scope: ScopeRef | None = None,
    now: datetime | None = None,
) -> GuardReceipt:
    """签发回执。"""
    if ttl_seconds < 1:
        raise ValueError("回执有效期必须大于 0")
    issued_at = now or timezone.now()
    expires_at = issued_at + timedelta(seconds=ttl_seconds)
    claims: ReceiptClaims = {
        "gid": str(guard_id),
        "kid": str(kind_id),
        "ph": str(payload_hash),
        "rev": int(revision),
        "uid": int(actor_user_id) if actor_user_id is not None else None,
        "sch": scope_fingerprint(scope),
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
        "nonce": secrets.token_urlsafe(12),
        "sub": subsystem,
    }
    body = _b64encode(
        json.dumps(claims, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    )
    token = f"v1.{body}.{_sign(body)}"
    return GuardReceipt(
        guard_id=str(guard_id),
        kind_id=str(kind_id),
        payload_hash=str(payload_hash),
        revision=int(revision),
        actor_user_id=actor_user_id,
        issued_at=issued_at,
        expires_at=expires_at,
        token=token,
    )


def verify_token(token: str, now: datetime | None = None) -> ReceiptClaims:
    """校验签名与有效期并返回 claims。"""
    parts = str(token or "").split(".")
    if len(parts) != 3 or parts[0] != "v1":
        raise ReceiptInvalid("回执格式无效")
    body, signature = parts[1], parts[2]
    if len(signature) != 64 or any(character not in "0123456789abcdef" for character in signature):
        raise ReceiptInvalid("回执签名无效")
    expected = _sign(body)
    if not hmac.compare_digest(expected, signature):
        raise ReceiptInvalid("回执签名无效")
    try:
        claims = json.loads(_b64decode(body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ReceiptInvalid("回执内容无效") from exc
    if not isinstance(claims, dict):
        raise ReceiptInvalid("回执内容无效")
    moment = int((now or timezone.now()).timestamp())
    expires = claims.get("exp")
    if not isinstance(expires, int) or expires < moment:
        raise ReceiptInvalid("回执已过期")
    return claims


def consume_receipt(
    token: str,
    *,
    kind_id: str,
    payload: Mapping[str, object],
    user_id: int | None,
    scope: ScopeRef | None = None,
    now: datetime | None = None,
) -> GuardReceipt:
    """核销回执；失败时抛出 :class:`ReceiptInvalid`。"""
    moment = now or timezone.now()
    claims = verify_token(token, moment)
    if str(claims.get("kid") or "") != str(kind_id):
        raise ReceiptInvalid("回执与操作类型不匹配")
    actual_hash = compute_payload_hash(payload)
    if str(claims.get("ph") or "") != actual_hash:
        raise ReceiptInvalid("回执与操作内容不匹配")
    if claims.get("uid") != user_id:
        raise ReceiptInvalid("回执不属于当前用户")
    if (
        scope is not None
        and claims.get("sch") is not None
        and str(claims.get("sch") or "") != scope_fingerprint(scope)
    ):
        raise ReceiptInvalid("回执与操作范围不匹配")
    guard_id = str(claims.get("gid") or "")
    subsystem = str(claims.get("sub") or "")

    if subsystem == "confirm":
        confirmation = GuardConfirmation.objects.filter(id=guard_id).first()
        if confirmation is None:
            raise ReceiptInvalid("确认记录不存在")
        if confirmation.status not in {"confirmed", "dispatched"}:
            raise ReceiptInvalid("确认记录已失效")
        if confirmation.cooldown_until is not None and moment < confirmation.cooldown_until:
            raise ReceiptInvalid("冷静期尚未结束")
        updated = GuardConfirmation.objects.filter(
            id=guard_id,
            status__in=("confirmed", "dispatched"),
            receipt_consumed_at__isnull=True,
        ).update(
            receipt_consumed_at=moment,
            status="dispatched",
            dispatch_status="dispatched",
            updated_at=moment,
        )
        if not updated:
            raise ReceiptInvalid("回执已核销")
        return _receipt_from_claims(claims, confirmation.actor_user_id)

    decision = GuardDecisionLog.objects.filter(id=guard_id).first()
    if decision is None:
        raise ReceiptInvalid("放行记录不存在")
    if decision.outcome != "pass":
        raise ReceiptInvalid("该记录不是放行回执")
    updated = GuardDecisionLog.objects.filter(
        id=guard_id,
        receipt_consumed_at__isnull=True,
    ).update(receipt_consumed_at=moment)
    if not updated:
        raise ReceiptInvalid("回执已核销")
    return _receipt_from_claims(claims, decision.actor_user_id)


def _receipt_from_claims(claims: ReceiptClaims, actor_user_id: int | None) -> GuardReceipt:
    """把 claims 还原为回执对象。"""
    return GuardReceipt(
        guard_id=str(claims["gid"]),
        kind_id=str(claims["kid"]),
        payload_hash=str(claims["ph"]),
        revision=int(claims["rev"]),
        actor_user_id=actor_user_id,
        issued_at=datetime.fromtimestamp(int(claims["iat"]), tz=UTC),
        expires_at=datetime.fromtimestamp(int(claims["exp"]), tz=UTC),
        token="",
    )
