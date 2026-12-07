from __future__ import annotations

import base64
import hashlib
import secrets
import uuid
from dataclasses import dataclass

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from src.apps.node_manager.utils.nodeUtil import encrypt_node_token_secret

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import default_event_bus
from src.apps.group.events import ClusterEventTypes
from src.apps.node_manager.models import Node
from src.apps.node_manager.repositories.node_repository import NodeRepository
from src.util.passwordUtils import encrypt_password

NODE_TOKEN_CACHE_TTL_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class CreateNodeCommand:
    name: str
    description: str
    tags: list[str]
    group_id: int | None
    auth_enable: bool
    auth_method: int | None
    auth_value: str | None
    tls_client_cert_sha256: str = ""


@dataclass(frozen=True)
class CreateNodeResult:
    node_uuid: str
    node_name: str
    token: str
    server_host: str


@dataclass(frozen=True)
class UpdateNodeCommand:
    node_uuid: str
    name: str | None
    description: str | None
    group_id: int | None
    group_provided: bool
    tags: list[str] | None
    auth_enable: bool | None
    auth_method: int | None
    auth_value: str | None
    tls_client_cert_sha256: str | None = None


@dataclass(frozen=True)
class ResetNodeTokenCommand:
    node_uuid: str


@dataclass(frozen=True)
class ResetNodeTokenResult:
    token: str


@dataclass(frozen=True)
class DeleteNodeCommand:
    node_uuid: str


def _generate_token() -> tuple[str, str, str]:
    """返回 (明文token, hash, salt)"""
    token = secrets.token_hex(32)
    hashed, salt = encrypt_password(token)
    return token, hashed, salt


def _save_token_secret(node: Node, token: str) -> None:
    """保存 token 密文到 DB，明文到 Redis cache"""
    ciphertext = encrypt_node_token_secret(token)
    NodeRepository.save_token_ciphertext(node, ciphertext)
    node_uuid = str(node.uuid)
    transaction.on_commit(
        lambda: cache.set(
            f"node_token_{node_uuid}",
            token,
            timeout=NODE_TOKEN_CACHE_TTL_SECONDS,
        )
    )


def _tag_names(node: Node) -> list[str]:
    return list(node.tags.order_by("id").values_list("tag_name", flat=True))


def publish_node_tags_changed(
    *,
    node_uuid: str,
    node_name: str,
    old_tags: list[str],
    new_tags: list[str],
    actor_id: int | None,
) -> None:
    actor = None
    if actor_id is not None:
        actor = AuthPrincipal.from_user(int(actor_id), username="")
    payload = {
        "uuid": str(node_uuid),
        "node_name": str(node_name or ""),
        "old_tags": list(old_tags or []),
        "new_tags": list(new_tags or []),
        "actor_id": actor_id,
        "timestamp": timezone.now().isoformat(),
    }
    event = DomainEvent(
        event_id=str(uuid.uuid4()),
        event_type=ClusterEventTypes.NODE_TAGS_CHANGED,
        occurred_at=timezone.now(),
        actor=actor,
        payload=payload,
        aggregate_type="Node",
        aggregate_id=str(node_uuid),
    )
    default_event_bus.publish(event)


def _publish_tags_changed(
    *,
    node_uuid: str,
    node_name: str,
    old_tags: list[str],
    new_tags: list[str],
    actor_id: int | None,
) -> None:
    publish_node_tags_changed(
        node_uuid=node_uuid,
        node_name=node_name,
        old_tags=old_tags,
        new_tags=new_tags,
        actor_id=actor_id,
    )


class NodeLifecycleService:

    @staticmethod
    def create_node(cmd: CreateNodeCommand, *, creator, server_host: str) -> CreateNodeResult:
        """
        创建节点：Node + group + tags + token + alarm setting 全部在一个事务内完成。
        外部副作用（审计、screen cache）通过 on_commit 触发。
        """
        if NodeRepository.exists_by_name(cmd.name):
            raise ValueError("节点已存在")
        if cmd.group_id and not NodeRepository.group_exists(cmd.group_id):
            raise ValueError("节点组不存在")

        token, token_hash, token_salt = _generate_token()

        with transaction.atomic():
            node = NodeRepository.create_node(
                name=cmd.name,
                description=cmd.description,
                token_hash=token_hash,
                token_salt=token_salt,
                creator=creator,
                auth_restrictions_enable=cmd.auth_enable,
                auth_restrictions_method=cmd.auth_method if cmd.auth_enable else None,
                auth_restrictions_value=cmd.auth_value if cmd.auth_enable else None,
                tls_client_cert_sha256=cmd.tls_client_cert_sha256,
            )

            if cmd.group_id:
                group = NodeRepository.get_group_by_id(cmd.group_id)
                NodeRepository.set_primary_group(node, group)

            if cmd.tags:
                NodeRepository.replace_tags(node, cmd.tags)

            _save_token_secret(node, token)
            NodeRepository.create_alarm_setting(node)

            # 注册 on_commit 副作用：审计、screen cache
            from src.apps.core.audit.publisher import default_audit_publisher
            from src.apps.screen.utils import screenUtil

            _node_uuid = str(node.uuid)
            _node_name = node.name
            _creator_id = creator.id if creator else None
            _new_tags = list(cmd.tags or [])

            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                _creator_id, "创建节点", "节点管理",
                f"UUID: {_node_uuid} 节点名：{_node_name}"
            ))
            transaction.on_commit(screenUtil.reset_cache)
            if _new_tags:
                transaction.on_commit(lambda: _publish_tags_changed(
                    node_uuid=_node_uuid,
                    node_name=_node_name,
                    old_tags=[],
                    new_tags=_new_tags,
                    actor_id=_creator_id,
                ))

        return CreateNodeResult(
            node_uuid=str(node.uuid),
            node_name=node.name,
            token=token,
            server_host=server_host,
        )

    @staticmethod
    def update_node(cmd: UpdateNodeCommand, *, actor_id: int) -> None:
        """
        编辑节点：select_for_update 锁行，一个事务内更新所有字段。
        """
        old_tags = None
        new_tags = None

        with transaction.atomic():
            node = NodeRepository.get_by_uuid_for_update(cmd.node_uuid)
            NodeRepository.update_basic_info(node, name=cmd.name, description=cmd.description)

            if cmd.group_provided:
                if cmd.group_id in (None, 0):
                    NodeRepository.set_primary_group(node, None)
                elif NodeRepository.group_exists(cmd.group_id):
                    group = NodeRepository.get_group_by_id(cmd.group_id)
                    NodeRepository.set_primary_group(node, group)

            if cmd.tags is not None:
                old_tags = _tag_names(node)
                NodeRepository.replace_tags(node, cmd.tags)
                new_tags = list(cmd.tags or [])

            if cmd.auth_enable is not None:
                NodeRepository.update_auth_restrictions(
                    node,
                    enable=cmd.auth_enable,
                    method=cmd.auth_method,
                    value=cmd.auth_value,
                )

            if cmd.tls_client_cert_sha256 is not None:
                NodeRepository.update_tls_client_certificate(
                    node,
                    cmd.tls_client_cert_sha256,
                )

            from src.apps.core.audit.publisher import default_audit_publisher
            from src.apps.screen.utils import screenUtil

            _node_uuid = str(node.uuid)
            _node_name = node.name
            _old_tags = old_tags
            _new_tags = new_tags

            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id, "编辑节点", "节点管理",
                f"节点名：{_node_name}({_node_uuid})"
            ))
            transaction.on_commit(screenUtil.reset_cache)
            if _old_tags is not None and _new_tags is not None:
                transaction.on_commit(lambda: _publish_tags_changed(
                    node_uuid=_node_uuid,
                    node_name=_node_name,
                    old_tags=_old_tags,
                    new_tags=_new_tags,
                    actor_id=actor_id,
                ))

    @staticmethod
    def reset_node_token(cmd: ResetNodeTokenCommand, *, actor_id: int) -> ResetNodeTokenResult:
        """
        重置节点 token：事务内更新 hash/salt/ciphertext。
        失败时旧 token 仍然有效。
        """
        token, token_hash, token_salt = _generate_token()

        with transaction.atomic():
            node = NodeRepository.get_by_uuid_for_update(cmd.node_uuid)
            from src.apps.node_manager.pki.revocation import revoke_node_certificates

            revoke_node_certificates(
                str(node.uuid),
                reason="credential_reset",
                actor_id=actor_id,
                notify_gateway=True,
            )
            NodeRepository.update_token(node, token_hash=token_hash, token_salt=token_salt)
            _save_token_secret(node, token)

            from src.apps.core.audit.publisher import default_audit_publisher

            _node_uuid = str(node.uuid)
            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id, "重置节点Token", "节点管理",
                f"UUID: {_node_uuid}"
            ))

        return ResetNodeTokenResult(token=token)

    @staticmethod
    def delete_node(cmd: DeleteNodeCommand, *, actor_id: int) -> None:
        """
        删除节点：事务内删除。
        on_commit 清理 Redis 缓存和写审计。
        """
        with transaction.atomic():
            node = NodeRepository.get_by_uuid_for_update(cmd.node_uuid)
            _node_uuid = str(node.uuid)
            from src.apps.node_manager.pki.revocation import revoke_node_certificates

            revoke_node_certificates(
                _node_uuid,
                reason="node_deleted",
                actor_id=actor_id,
                notify_gateway=True,
            )
            NodeRepository.delete_node(node)

            from src.apps.core.audit.publisher import default_audit_publisher
            from src.apps.screen.utils import screenUtil

            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id, "删除节点", "节点管理",
                f"UUID: {_node_uuid}"
            ))
            transaction.on_commit(screenUtil.reset_cache)
            from src.apps.node_manager.utils.node_cache import delete_node_usage
            from src.util.cache_keys import CACHE_PREFIX_NODE_CAPABILITIES, CACHE_PREFIX_NODE_SAFE_FLAGS
            transaction.on_commit(lambda: cache.delete(f"node_token_{_node_uuid}"))
            transaction.on_commit(lambda: delete_node_usage(_node_uuid))
            transaction.on_commit(lambda: cache.delete(f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{_node_uuid}"))
            transaction.on_commit(lambda: cache.delete(f"{CACHE_PREFIX_NODE_CAPABILITIES}{_node_uuid}"))
