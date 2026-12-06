from uuid import uuid4

import pytest

from src.apps.plugin.ports.runtime import RuntimeCancelStartRequest


def payload():
    return {'plugin_id': 'sample-plugin', 'resource_id': str(uuid4()),
        'request_id': str(uuid4()), 'idempotency_key': 'cancel-boundary'}


@pytest.mark.parametrize('changed', [
    {'plugin_id': '../other'}, {'resource_id': True}, {'request_id': 'not-a-uuid'},
    {'actor_user_id': True}, {'actor_user_id': -1}, {'idempotency_key': 'key\nother'},
    {'idempotency_key': ''}, {'idempotency_key': 'x' * 129},
])
def test_runtime_cancellation_identity_is_strictly_typed(changed):
    with pytest.raises((ValueError, TypeError)):
        RuntimeCancelStartRequest(**{**payload(), **changed})


@pytest.mark.parametrize('extra', ['host_id', 'host_instance_id', 'lease_id', 'fencing_epoch', 'pool_id', 'project_id', 'upstream'])
def test_runtime_cancellation_cannot_select_a_host_or_substitute_lease(extra):
    with pytest.raises(TypeError):
        RuntimeCancelStartRequest(**{**payload(), extra: str(uuid4())})
