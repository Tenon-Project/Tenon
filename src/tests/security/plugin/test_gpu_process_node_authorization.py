"""按进程加速器采样端口的节点授权交叉校验测试。

插件自报的 ``user_id`` 与 ``allowed_nodes`` 都只是"申请"，不能作为授权
依据。授权以宿主 invocation 的可信最终用户为准，并要求：

- 自报 user_id 与可信身份完全一致；
- 目标节点在该用户真实可见集合内（超管要求节点真实存在）；
- 节点标识是合法 UUID。

否则任何声明了 enable 权限的插件填一个超管 id 就能对任意节点开启采样。
"""
from __future__ import annotations

import secrets
import uuid

import pytest

from src.apps.plugin.core.sdk_adapter import (
    _authorize_gpu_process_node,
    _coerce_gpu_process_actor,
    _require_gpu_process_node_exists,
)
from src.apps.plugin.ports.command import ActorContext


def _make_user(*, superuser: bool = False):
    """创建测试用户；超管通过绑定 ``all`` 权限码实现。"""
    from src.apps.user_manager.models import User

    suffix = uuid.uuid4().hex[:8]
    user = User.objects.create(
        userName=f'gpu-auth-{suffix}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )
    if superuser:
        _grant_all(user)
    return user


def _grant_all(user) -> None:
    """让用户在宿主 authz 中被判定为超级管理员。

    ``is_superuser`` 由是否绑定内置 ``super_admin`` 权限组推导，而不是模型字段。
    """
    from src.tests.security.fixtures import make_user_super_admin

    make_user_super_admin(user)


def _make_node(*, creator=None):
    """创建测试节点，可指定创建者以影响可见性判定。"""
    from src.apps.node_manager.models import Node

    suffix = uuid.uuid4().hex
    return Node.objects.create(
        uuid=str(uuid.uuid4()),
        name=f'node-{suffix[:8]}',
        token_hash=f'hash-{suffix}',
        token_salt=f'salt-{suffix}',
        creator=creator,
    )


def _actor(user_id: int, node_uuid: str) -> ActorContext:
    """构造插件自报的执行者上下文（is_superuser 恒为 False）。"""
    return _coerce_gpu_process_actor({
        'user_id': user_id,
        'is_superuser': False,
        'allowed_nodes': [node_uuid],
    })


@pytest.mark.django_db(transaction=True)
def test_anonymous_cleanup_requires_existing_node():
    """Worker 清理路径只能操作真实存在的节点。"""
    node = _make_node()
    _require_gpu_process_node_exists(str(node.uuid))

    with pytest.raises(PermissionError):
        _require_gpu_process_node_exists(str(uuid.uuid4()))
    with pytest.raises(PermissionError):
        _require_gpu_process_node_exists("not-a-uuid")


@pytest.mark.django_db(transaction=True)
def test_claimed_node_outside_visibility_is_rejected():
    """插件把任意节点塞进 allowed_nodes 也必须被真实可见集合拒绝。"""
    user = _make_user()
    foreign_node = _make_node()
    actor = _actor(user.id, str(foreign_node.uuid))

    with pytest.raises(PermissionError):
        _authorize_gpu_process_node(
            actor, str(foreign_node.uuid), trusted_user_id=user.id,
        )


@pytest.mark.django_db(transaction=True)
def test_creator_visible_node_is_accepted():
    """节点创建者在持有基础读权限时对该节点可见，授权应通过。"""
    from src.tests.security.fixtures import grant_user_codes

    user = _make_user()
    grant_user_codes(user, 'node.view', 'node.telemetry.read')
    own_node = _make_node(creator=user)
    actor = _actor(user.id, str(own_node.uuid))

    _authorize_gpu_process_node(actor, str(own_node.uuid), trusted_user_id=user.id)


@pytest.mark.django_db(transaction=True)
def test_claiming_superuser_id_is_rejected():
    """自报其他用户（含超管）身份必须被可信身份校验拦下。"""
    admin = _make_user(superuser=True)
    attacker = _make_user()
    node = _make_node()

    # 插件把 user_id 伪造成超管 id，但宿主可信身份是攻击者自己。
    claimed = _actor(admin.id, str(node.uuid))
    with pytest.raises(PermissionError):
        _authorize_gpu_process_node(claimed, str(node.uuid), trusted_user_id=attacker.id)


@pytest.mark.django_db(transaction=True)
def test_missing_trusted_identity_is_rejected():
    """没有可信 invocation 身份时必须拒绝，不能回退到自报值。"""
    user = _make_user()
    own_node = _make_node(creator=user)
    actor = _actor(user.id, str(own_node.uuid))

    with pytest.raises(PermissionError):
        _authorize_gpu_process_node(actor, str(own_node.uuid), trusted_user_id=None)


@pytest.mark.django_db(transaction=True)
def test_superuser_requires_existing_node():
    """超管可见全量，但目标节点必须真实存在。"""
    admin = _make_user(superuser=True)
    existing = _make_node()
    actor = _actor(admin.id, str(existing.uuid))
    _authorize_gpu_process_node(actor, str(existing.uuid), trusted_user_id=admin.id)

    missing_uuid = str(uuid.uuid4())
    missing_actor = _actor(admin.id, missing_uuid)
    with pytest.raises(PermissionError):
        _authorize_gpu_process_node(
            missing_actor, missing_uuid, trusted_user_id=admin.id,
        )


@pytest.mark.django_db(transaction=True)
def test_malformed_node_identifier_raises_permission_error():
    """非法 UUID 必须归为权限拒绝，而不是漏出框架校验异常。"""
    admin = _make_user(superuser=True)
    actor = _coerce_gpu_process_actor({
        'user_id': admin.id,
        'allowed_nodes': ['arbitrary-node'],
    })

    with pytest.raises(PermissionError):
        _authorize_gpu_process_node(
            actor, 'arbitrary-node', trusted_user_id=admin.id,
        )


@pytest.mark.django_db(transaction=True)
def test_uppercase_uuid_is_accepted():
    """UUID 大小写不应影响授权结论。"""
    admin = _make_user(superuser=True)
    node = _make_node()
    upper = str(node.uuid).upper()
    actor = _coerce_gpu_process_actor({
        'user_id': admin.id,
        'allowed_nodes': [upper],
    })

    _authorize_gpu_process_node(actor, upper, trusted_user_id=admin.id)


@pytest.mark.django_db(transaction=True)
def test_inactive_user_is_rejected():
    """被禁用的用户不得通过授权。"""
    user = _make_user()
    node = _make_node(creator=user)
    user.disable = True
    user.save(update_fields=['disable'])
    actor = _actor(user.id, str(node.uuid))

    with pytest.raises(PermissionError):
        _authorize_gpu_process_node(actor, str(node.uuid), trusted_user_id=user.id)


@pytest.mark.django_db(transaction=True)
def test_nonexistent_user_is_rejected():
    """不存在的用户 ID 必须拒绝，防止服务身份借采样越权。"""
    node = _make_node()
    missing_id = 10**9
    actor = _actor(missing_id, str(node.uuid))

    with pytest.raises(PermissionError):
        _authorize_gpu_process_node(
            actor, str(node.uuid), trusted_user_id=missing_id,
        )