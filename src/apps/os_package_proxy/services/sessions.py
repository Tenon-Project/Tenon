"""任务短期凭证、节点长期凭证及逐次双重校验。"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import timedelta
from functools import partial
from uuid import UUID
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from redis.exceptions import RedisError

from src.apps.os_package_proxy.models import NodeRepoBinding, OsProxySession, RepoGroup, RepoGroupMembership
from src.apps.node_manager.models import Node

PREFIX = "os_pkg_lease:"
NODE_LEASE = 300


@dataclass(frozen=True)
class Issued:
    """明文只交付调用者一次。"""

    username: str
    password: str = field(repr=False)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _grant(label: str, ttl: int) -> tuple[str,str]:
    raw=label+"_"+secrets.token_urlsafe(32)
    digest=_digest(raw)
    transaction.on_commit(partial(cache.set,PREFIX+digest,label,timeout=min(NODE_LEASE,ttl)))
    return raw,digest


@transaction.atomic
def issue_session(group: RepoGroup, *, node: Node, actor: str, task: str, ttl: int=300,
                  repositories: tuple[str,...]=(), plugin: str="") -> Issued:
    """由已鉴权的维护入口签发，仅可缩小单节点现有仓库范围。"""
    group=RepoGroup.objects.select_for_update().get(pk=group.pk,enabled=True)
    if not actor or not task or not 1<=ttl<=86400 or len(repositories)>128:
        raise ValueError("任务授权参数无效")
    if repositories and set(repositories)-set(group.memberships.filter(enabled=True).values_list("repository__repo_slug",flat=True)):
        raise ValueError("任务包含未授权仓库")
    token,digest=_grant("task",ttl)
    row=OsProxySession.objects.create(group=group,node_id=str(node.pk),actor_id=actor,task_id=task,
        token_digest=digest,plugin_id=plugin,allowed_repositories=list(repositories),expires_at=timezone.now()+timedelta(seconds=ttl))
    return Issued("tenon-session",token)


@transaction.atomic
def revoke_task(task: str) -> int:
    """先失效权威数据库记录，提交后清除 Redis 租约。"""
    sessions=OsProxySession.objects.select_for_update().filter(task_id=task,revoked_at__isnull=True)
    digests=list(sessions.values_list("token_digest",flat=True))
    if not digests:
        return 0
    changed=sessions.update(revoked_at=timezone.now())
    transaction.on_commit(partial(cache.delete_many,[PREFIX+d for d in digests]))
    return changed


@transaction.atomic
def rotate_binding(binding_id: UUID) -> Issued:
    """仅为受管或正在接管的节点轮换，旧凭证立即失效。"""
    row=NodeRepoBinding.objects.select_for_update().select_related("group").get(pk=binding_id)
    if not row.group.enabled or row.config_state not in ("applying","active"):
        raise ValueError("节点不在受管状态")
    if row.token_digest:
        transaction.on_commit(partial(cache.delete,PREFIX+row.token_digest))
    token,digest=_grant("node",NODE_LEASE)
    row.token_digest=digest
    row.credential_version+=1
    row.rotated_at=timezone.now()
    row.revoked_at=None
    row.save(update_fields=("token_digest","credential_version","rotated_at","revoked_at"))
    return Issued("tenon-node",token)


@transaction.atomic
def revoke_binding(binding_id: UUID) -> None:
    """撤销指定节点，不影响同一源组的其他节点。"""
    row=NodeRepoBinding.objects.select_for_update().get(pk=binding_id)
    if row.token_digest:
        transaction.on_commit(partial(cache.delete,PREFIX+row.token_digest))
    row.revoked_at=timezone.now()
    row.token_digest=None
    row.save(update_fields=("revoked_at","token_digest"))


def authorize(token: str, repo: str, fmt: str, username: str="") -> RepoGroupMembership | None:
    """每个请求必须同时通过 Redis 租约、DB 事实和仓库范围检查。"""
    if not token.isascii() or len(token)!=48 or not token.startswith(("task_","node_")):
        return None
    digest=_digest(token)
    try:
        lease=cache.get(PREFIX+digest)
    except (RedisError,OSError):
        return None
    label=token.partition("_")[0]
    if lease is not None and lease!=label:
        return None
    if label=="task":
        row=OsProxySession.objects.filter(token_digest=digest,revoked_at__isnull=True,expires_at__gt=timezone.now()).first()
        if row is None or row.allowed_repositories and repo not in row.allowed_repositories:
            return None
        from src.apps.user_manager.models import User
        try:
            if not Node.objects.filter(pk=UUID(row.node_id),delete_state=Node.DeleteState.NONE).exists() or not User.objects.filter(pk=int(row.actor_id),disable=False).exists():
                return None
        except (ValueError,TypeError):
            return None
        if row.plugin_id:
            from src.apps.plugin.models import Plugin
            from src.apps.node_manager.models import NodeMaintenanceOperation
            plugin=Plugin.objects.filter(name=row.plugin_id,status="enabled").only("approved_permissions","permissions").first()
            if not plugin or "package.os.session" not in (plugin.approved_permissions or []) or "package.os.session" not in (plugin.permissions or []):
                return None
            if not NodeMaintenanceOperation.objects.filter(pk=row.task_id,node_id=row.node_id,requested_by_id=row.actor_id,status="running").exists():
                return None
    else:
        row=NodeRepoBinding.objects.filter(token_digest=digest,revoked_at__isnull=True,node__delete_state=Node.DeleteState.NONE,config_state__in=("applying","active")).first()
        if row is None:
            return None
    if username and username!=("tenon-session" if label=="task" else "tenon-node"):
        return None
    member=RepoGroupMembership.objects.select_related("repository","group").filter(group_id=row.group_id,
        group__enabled=True,enabled=True,repository__repo_slug=repo,repository__format=fmt).first()
    if member is not None and lease is None:
        # 缓存驱逐不是撤销。重建前验证 DB 的凭证、节点、用户和组，在每次读取上仍校验 DB。
        try:cache.set(PREFIX+digest,label,timeout=min(NODE_LEASE,max(1,int((row.expires_at-timezone.now()).total_seconds()))) if label=="task" else NODE_LEASE)
        except (RedisError,OSError):return None
    return member
