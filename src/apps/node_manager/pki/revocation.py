"""节点 mTLS 证书吊销与 Redis CRL（ZSet + Pub/Sub）同步服务。"""
from __future__ import annotations

import json
import time
import uuid as _uuid
from collections.abc import Callable
from datetime import datetime

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, NodeCertificate
from src.util.cache_keys import CACHE_CHANNEL_PKI_CRL_NOTIFY, CACHE_KEY_PKI_CRL
from src.util.logger import Log
from src.util.redis_client import get_redis_client

_LOCMEM_CRL_KEY = f"{CACHE_KEY_PKI_CRL}:locmem"
_GATEWAY_DISCONNECT_HOOK: Callable[[str, str], None] | None = None


def register_gateway_disconnect_hook(hook: Callable[[str, str], None] | None) -> None:
    """注册证书吊销后的网关节点踢下线钩子（供 Gateway 控制客户端挂载）。"""
    global _GATEWAY_DISCONNECT_HOOK
    _GATEWAY_DISCONNECT_HOOK = hook


def _write_crl_entries_to_redis(
    entries: list[tuple[str, float]],
    *,
    now_ts: float,
    notify_payload: dict | None = None,
) -> None:
    """把吊销条目写入 Redis ZSet CRL，清理过期项并按需广播通知。"""
    try:
        client = get_redis_client(key=CACHE_KEY_PKI_CRL, write=True)
        client.zremrangebyscore(CACHE_KEY_PKI_CRL, "-inf", now_ts)
        if entries:
            mapping = {serial: float(exp_ts) for serial, exp_ts in entries}
            client.zadd(CACHE_KEY_PKI_CRL, mapping)
        if notify_payload is not None:
            client.publish(
                CACHE_CHANNEL_PKI_CRL_NOTIFY,
                json.dumps(notify_payload, separators=(",", ":"), ensure_ascii=False),
            )
    except ImproperlyConfigured:
        # 单元测试在 LocMemCache 下仍保持可观测 CRL 行为
        existing = cache.get(_LOCMEM_CRL_KEY) or {}
        cleaned = {s: float(exp) for s, exp in existing.items() if float(exp) > now_ts}
        for serial, exp_ts in entries:
            if float(exp_ts) > now_ts:
                cleaned[serial] = float(exp_ts)
        cache.set(_LOCMEM_CRL_KEY, cleaned, timeout=None)
    except Exception as exc:
        Log.warning(f"[NodePKI] 同步 CRL 到 Redis 失败: {exc}")


def is_certificate_revoked_in_crl(serial_number: str, *, now_ts: float | None = None) -> bool:
    """检查证书序列号是否存在于 Redis CRL 中（未过期）。"""
    serial = str(serial_number or "").strip().lower()
    if not serial:
        return False
    current_ts = time.time() if now_ts is None else float(now_ts)
    try:
        client = get_redis_client(key=CACHE_KEY_PKI_CRL, write=False)
        score = client.zscore(CACHE_KEY_PKI_CRL, serial)
        return score is not None and float(score) > current_ts
    except ImproperlyConfigured:
        existing = cache.get(_LOCMEM_CRL_KEY) or {}
        score = existing.get(serial)
        return score is not None and float(score) > current_ts
    except Exception:
        return False


def _on_revocation_committed(
    node_uuid: str,
    entries: list[tuple[str, float]],
    reason: str,
    *,
    notify_gateway: bool,
    actor_id: int | None,
) -> None:
    """吊销提交后的副作用：写 CRL、通知网关踢下线并写审计。"""
    now_ts = time.time()
    notify_payload = {
        "node_uuid": node_uuid,
        "serial_numbers": [serial for serial, _ in entries],
        "reason": reason,
        "revoked_at": int(now_ts),
    }
    _write_crl_entries_to_redis(entries, now_ts=now_ts, notify_payload=notify_payload)

    if notify_gateway and _GATEWAY_DISCONNECT_HOOK is not None:
        try:
            _GATEWAY_DISCONNECT_HOOK(node_uuid, reason)
        except Exception as exc:
            Log.warning(f"[NodePKI] 通知网关踢下线失败 node={node_uuid}: {exc}")

    try:
        from src.apps.core.audit.publisher import default_audit_publisher

        if actor_id is not None:
            default_audit_publisher.write_audit(
                actor_id,
                "吊销节点 mTLS 证书",
                "节点管理",
                f"UUID: {node_uuid} Serials: {len(entries)} Reason: {reason}",
            )
        else:
            default_audit_publisher.write_system_log(
                1,
                "节点管理",
                f"吊销节点 mTLS 证书 UUID: {node_uuid} Serials: {len(entries)} Reason: {reason}",
            )
    except Exception as exc:
        Log.warning(f"[NodePKI] 吊销审计记录失败: {exc}")


def publish_revoked_certificates(
    node_uuid: str,
    entries: list[tuple[str, float]],
    reason: str,
    *,
    notify_gateway: bool = True,
    actor_id: int | None = None,
) -> None:
    """在数据库事务提交后同步 CRL、通知网关并写审计。"""
    _on_revocation_committed(
        node_uuid,
        entries,
        reason,
        notify_gateway=notify_gateway,
        actor_id=actor_id,
    )


def revoke_node_certificates(
    node_uuid: str,
    reason: str = "revoked",
    *,
    actor_id: int | None = None,
    notify_gateway: bool = True,
) -> list[str]:
    """吊销指定节点全部未吊销证书；事务提交后写入 Redis ZSet CRL 并广播通知。"""
    try:
        parsed_uuid = _uuid.UUID(str(node_uuid))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("node_uuid 格式无效") from exc

    clean_reason = str(reason or "revoked").strip()[:128] or "revoked"
    now = timezone.now()

    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=parsed_uuid).first()
        if node is None:
            raise LookupError("节点不存在")

        certs = list(
            NodeCertificate.objects.select_for_update()
            .filter(node=node, revoked_at__isnull=True)
        )
        for cert in certs:
            cert.revoked_at = now
            cert.revoke_reason = clean_reason
        if certs:
            NodeCertificate.objects.bulk_update(certs, ["revoked_at", "revoke_reason"])

        if node.tls_client_cert_sha256:
            node.tls_client_cert_sha256 = ""
            node.save(update_fields=["tls_client_cert_sha256"])

        entries = [(cert.serial_number, cert.expires_at.timestamp()) for cert in certs]
        _node_uuid = str(node.uuid)
        transaction.on_commit(
            lambda: _on_revocation_committed(
                _node_uuid,
                entries,
                clean_reason,
                notify_gateway=notify_gateway,
                actor_id=actor_id,
            )
        )

    return [cert.serial_number for cert in certs]


def sync_crl_to_redis(*, now: datetime | None = None) -> int:
    """启动同步：将数据库中所有未过期已吊销证书回填到 Redis ZSet ``sm:pki:crl``。"""
    current_now = now or timezone.now()
    rows = list(
        NodeCertificate.objects.filter(
            revoked_at__isnull=False,
            expires_at__gt=current_now,
        ).values_list("serial_number", "expires_at")
    )
    entries = [(serial, exp.timestamp()) for serial, exp in rows]
    _write_crl_entries_to_redis(entries, now_ts=current_now.timestamp(), notify_payload=None)
    return len(entries)


__all__ = [
    "is_certificate_revoked_in_crl",
    "publish_revoked_certificates",
    "register_gateway_disconnect_hook",
    "revoke_node_certificates",
    "sync_crl_to_redis",
]
