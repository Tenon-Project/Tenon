"""Runtime 启动/取消请求的类型严格性与字段白名单测试。"""

from uuid import uuid4

import pytest

from src.apps.plugin.ports.runtime import RuntimeCancelStartRequest


def payload():
    """构造一份字段完整的取消请求载荷。"""
    return {'plugin_id': 'sample-plugin', 'resource_id': str(uuid4()),
        'request_id': str(uuid4()), 'idempotency_key': 'cancel-boundary'}


@pytest.mark.parametrize('changed', [
    {'plugin_id': '../other'}, {'resource_id': True}, {'request_id': 'not-a-uuid'},
    {'actor_user_id': True}, {'actor_user_id': -1}, {'idempotency_key': 'key\nother'},
    {'idempotency_key': ''}, {'idempotency_key': 'x' * 129},
])
def test_runtime_cancellation_identity_is_strictly_typed(changed):
    """标识与幂等键必须严格类型化，越界或畸形取值直接拒绝。"""
    with pytest.raises((ValueError, TypeError)):
        RuntimeCancelStartRequest(**{**payload(), **changed})


@pytest.mark.parametrize('extra', ['host_id', 'host_instance_id', 'lease_id', 'fencing_epoch', 'pool_id', 'project_id', 'upstream'])
def test_runtime_cancellation_cannot_select_a_host_or_substitute_lease(extra):
    """调用方不能指定主机、租约或池等宿主侧字段。"""
    with pytest.raises(TypeError):
        RuntimeCancelStartRequest(**{**payload(), extra: str(uuid4())})
