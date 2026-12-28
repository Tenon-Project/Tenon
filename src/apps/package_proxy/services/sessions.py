"""pip 中央代理任务会话：短期授权签发、续租与撤销。

T04 契约：Django 按任务、调用方、项目、源组、操作和有效期签发授权；
执行端在任务仍有效时自动续租，旧任务不得借续期扩权；网关对每次索引
和文件请求校验短时授权与撤销状态。凭证只存摘要——Redis 中保存的是
会话标识的 SHA-256 摘要与会话事实，日志与审计排除凭证本体。

会话事实（绑定对象、权限、撤销态）持久层为数据库（PipSession 表），
Redis 只存有期限的租约视图；Redis 丢失时以数据库为准重建租约，
不丢失授权事实。
"""

from __future__ import annotations

import hashlib
import secrets
import dataclasses
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from src.apps.package_proxy.models import SourceGroup

SESSION_LEASE_SECONDS = 300
"""单次租约时长：执行端在到期前经认证通道续租。"""

SESSION_MAX_LIFETIME = timedelta(hours=24)
"""会话最长总寿命：超过后不得再续租（防长期凭证漂移）。"""

_REDIS_PREFIX = "pip_session:lease:"


def _digest(session_token: str) -> str:
    """会话令牌摘要（Redis/日志侧只出现摘要，不存令牌本体）。"""
    return hashlib.sha256(session_token.encode("utf-8")).hexdigest()


@dataclasses.dataclass(frozen=True)
class SessionSpec:
    """签发入参：绑定对象与范围（actor 等来自已认证上下文，不信任请求体）。"""

    actor_id: str
    task_id: str
    group_id: str
    project_id: str | None = None
    node_id: str | None = None
    plugin_id: str | None = None
    operations: tuple[str, ...] = ("index", "files")


@dataclasses.dataclass(frozen=True)
class IssuedSession:
    """签发结果：令牌只出现一次，调用方负责受控交付。"""

    token: str
    session_id: str
    lease_seconds: int


def issue_session(spec: SessionSpec) -> IssuedSession:
    """签发一个 pip 任务会话并写入首个租约。

    Args:
        spec: 绑定对象与操作范围。

    Returns:
        含一次性明文令牌的签发结果。

    Raises:
        ValueError: 源组不存在或已禁用；任务标识为空。
    """
    if not spec.task_id or spec.task_id.startswith("runtime-pip:"):
        raise ValueError("会话缺少任务标识")
    group = SourceGroup.objects.filter(group_id=spec.group_id).first()
    if group is None:
        raise ValueError("会话绑定的源组不存在")
    if not group.enabled:
        raise ValueError("会话绑定的源组已禁用")

    from src.apps.package_proxy.models import PipSession

    token = secrets.token_urlsafe(32)
    now = timezone.now()
    with transaction.atomic():
        session = PipSession.objects.create(
            actor_id=spec.actor_id,
            task_id=spec.task_id,
            group=group,
            # 可空绑定对象统一归一为空串（SQLite 可空列禁写 None 的项目约定）
            project_id=spec.project_id or "",
            node_id=spec.node_id or "",
            plugin_id=spec.plugin_id or "",
            operations=sorted(spec.operations),
            token_digest=_digest(token),
            expires_at=now + timedelta(seconds=SESSION_LEASE_SECONDS),
        )
    _write_lease(session, SESSION_LEASE_SECONDS)
    return IssuedSession(token=token, session_id=str(session.id), lease_seconds=SESSION_LEASE_SECONDS)


@dataclasses.dataclass(frozen=True)
class SessionCheck:
    """网关/续租侧的会话校验结果。"""

    session_id: str
    task_id: str
    group_id: str
    operations: tuple[str, ...]
    revoked: bool = False


def check_session(token: str, operation: str) -> SessionCheck | None:
    """校验令牌当前有效性（网关逐请求调用，幂等只读）。

    Args:
        token: 执行端持有的会话令牌。
        operation: 请求的操作名（index/files）。

    Returns:
        有效会话的校验事实；令牌不存在、租约过期、已撤销或操作越权
        时返回 None（拒绝原因由调用方按稳定业务码报出）。
    """
    from django.core.cache import cache
    from src.apps.package_proxy.models import PipSession

    digest = _digest(token)
    lease_key = _REDIS_PREFIX + digest
    session_id: str | None = cache.get(lease_key)
    if session_id is None:
        # 租约过期或 Redis 丢失：以数据库为准重建（不拒绝活跃任务）
        session = PipSession.objects.filter(token_digest=digest, revoked_at__isnull=True).first()
        if session is None:
            return None
        if timezone.now() > session.expires_at:
            return None
        _write_lease(session, SESSION_LEASE_SECONDS)
    else:
        session = PipSession.objects.filter(id=session_id).first()
        if session is None:
            return None

    if session.revoked_at is not None or not session.group.enabled:
        return None
    if timezone.now() > session.expires_at:
        return None
    if session.task_id.startswith("runtime-pip:"):
        from src.apps.package_proxy.services.runtime_sessions import runtime_session_active
        if not runtime_session_active(session):
            return None
    if operation not in session.operations:
        return None
    return SessionCheck(
        session_id=str(session.id),
        task_id=session.task_id,
        group_id=session.group.group_id,
        operations=tuple(session.operations),
    )


def renew_session(token: str, *, renewal_window: int = SESSION_LEASE_SECONDS) -> bool:
    """执行端续租：任务仍有效且获授权时延长租约。

    旧任务不得借续期扩权——续租只延长租约时长，不改绑定对象、
    操作范围与总寿命上限。

    Returns:
        续租成功 True；会话不存在、已撤销、超总寿命或操作不合法 False。
    """
    from django.core.cache import cache
    from src.apps.package_proxy.models import PipSession

    digest = _digest(token)
    session = PipSession.objects.filter(token_digest=digest).first()
    if session is None or session.task_id.startswith("runtime-pip:"):
        return False
    now = timezone.now()
    if session.revoked_at is not None or now > session.expires_at:
        _write_lease(session, 0)  # 清理残留租约
        return False
    expiry = min(now + timedelta(seconds=min(SESSION_LEASE_SECONDS, renewal_window)),
                 session.created_at + SESSION_MAX_LIFETIME)
    if expiry <= now or not PipSession.objects.filter(
        pk=session.pk, revoked_at=None, expires_at__gt=now, group__enabled=True,
    ).update(expires_at=expiry):
        return False
    _write_lease(session, int((expiry-now).total_seconds()))
    return True


def revoke_session(task_id: str) -> int:
    """按任务撤销全部会话（任务取消、结束或授权撤销时调用）。

    Returns:
        撤销的会话数（已撤销的不重复计）。
    """
    from django.core.cache import cache
    from src.apps.package_proxy.models import PipSession

    now = timezone.now()
    with transaction.atomic():
        updated = PipSession.objects.filter(task_id=task_id, revoked_at__isnull=True).update(revoked_at=now)
        digests = list(
            PipSession.objects.filter(task_id=task_id).values_list("token_digest", flat=True)
        )
    for digest in digests:
        cache.delete(_REDIS_PREFIX + digest)
    return updated


def _write_lease(session: "PipSession", seconds: int) -> None:
    """把会话租约写入 Redis（0 秒等价删除）。"""
    from django.core.cache import cache

    key = _REDIS_PREFIX + session.token_digest
    if seconds <= 0:
        cache.delete(key)
        return
    cache.set(key, str(session.id), timeout=seconds)
