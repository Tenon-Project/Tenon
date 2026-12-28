"""节点敏感写操作的事务边界测试：事务内加锁与失败全量回滚。"""
from uuid import uuid4

import pytest
from django.core.cache import caches
from django.db import connection

from src.apps.node_manager.models import Node
from src.apps.node_manager.repositories.node_repository import NodeRepository
from src.apps.node_manager.services import node_lifecycle as lifecycle

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def node(monkeypatch):
    """创建带 TLS 证书的节点并旁路审计、大屏与缓存副作用。"""
    monkeypatch.setattr(
        'src.apps.core.audit.publisher.default_audit_publisher.write_audit',
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr('src.apps.screen.utils.screenUtil.reset_cache', lambda: None)
    monkeypatch.setattr(caches['default'], 'delete', lambda *_: None)
    value = uuid4().hex
    return Node.objects.create(name=value, token_hash=value, token_salt=value,
        tls_client_cert_sha256='1' * 64)


def perform(operation, node):
    """按操作类型执行节点更新、令牌重置或删除。"""
    if operation == 'update':
        lifecycle.NodeLifecycleService.update_node(lifecycle.UpdateNodeCommand(
            node_uuid=str(node.uuid), name='renamed', description=None, group_id=None,
            group_provided=False, tags=None, auth_enable=None, auth_method=None, auth_value=None,
            tls_client_cert_sha256='2' * 64), actor_id=1)
    elif operation == 'reset':
        lifecycle.NodeLifecycleService.reset_node_token(lifecycle.ResetNodeTokenCommand(node_uuid=str(node.uuid)), actor_id=1)
    else:
        lifecycle.NodeLifecycleService.delete_node(lifecycle.DeleteNodeCommand(node_uuid=str(node.uuid)), actor_id=1)


@pytest.mark.parametrize('operation', ['update', 'reset', 'delete'])
def test_sensitive_node_writes_lock_inside_transaction(node, monkeypatch, operation):
    """敏感节点写必须在事务块内完成行级加锁。"""
    original = NodeRepository.get_by_uuid_for_update
    calls = []
    def locked(key):
        """断言加锁发生在原子块内并记录被锁节点。"""
        assert connection.in_atomic_block
        calls.append(key)
        return original(key)
    monkeypatch.setattr(NodeRepository, 'get_by_uuid_for_update', locked)
    perform(operation, node)
    assert calls == [str(node.uuid)]
    if operation == 'delete':
        assert not Node.objects.filter(pk=node.pk).exists()
    else:
        node.refresh_from_db()
        if operation == 'update':
            assert node.name == 'renamed'
            assert node.tls_client_cert_sha256 == '2' * 64
        else:
            assert node.token_ciphertext


@pytest.mark.parametrize('operation', ['update', 'reset', 'delete'])
def test_failed_sensitive_write_rolls_back_all_node_fields(node, monkeypatch, operation):
    """仓库写入失败时节点字段、审计、缓存与大屏副作用全部回滚。"""
    effects = []
    monkeypatch.setattr(
        'src.apps.core.audit.publisher.default_audit_publisher.write_audit',
        lambda *_args, **_kwargs: effects.append('audit'),
    )
    monkeypatch.setattr('src.apps.screen.utils.screenUtil.reset_cache', lambda: effects.append('screen'))
    monkeypatch.setattr(caches['default'], 'delete', lambda *_: effects.append('cache'))
    before = Node.objects.filter(pk=node.pk).values().get()
    method = {'update': 'update_tls_client_certificate', 'reset': 'update_token', 'delete': 'delete_node'}[operation]
    original = vars(NodeRepository)[method].__func__
    def fail(*args, **kwargs):
        """先执行原始写入再抛出失败，验证回滚。"""
        original(*args, **kwargs)
        raise RuntimeError('write failure')
    monkeypatch.setattr(NodeRepository, method, fail)
    with pytest.raises(RuntimeError, match='write failure'):
        perform(operation, node)
    assert Node.objects.filter(pk=node.pk).values().get() == before
    assert effects == []
