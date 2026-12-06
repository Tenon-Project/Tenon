from types import SimpleNamespace

import pytest

from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway


def gateway(allowed):
    value = object.__new__(PluginCapabilityGateway)
    value._plugin = SimpleNamespace(plugin_id='sample', context=SimpleNamespace(has_permission=lambda _: allowed))
    value._object_storage_port = lambda: pytest.fail('invalid call reached storage')
    return value


def test_batch_gateway_requires_declared_write_permission():
    with pytest.raises(PermissionError):
        gateway(False)._object_storage_presigned_put_many([{'key': 'a', 'content_type': 'text/plain', 'max_size_bytes': 1}])


@pytest.mark.parametrize('payload,ttl', [([], 900), ([{'key': 'a'}], 900),
    ([{'key': 'a', 'content_type': 'text/plain', 'max_size_bytes': True}], 900),
    ([{'key': 'a', 'content_type': 'text/plain', 'max_size_bytes': 1, 'owner': 'other'}], 900),
    ([{'key': 'a', 'content_type': 'text/plain', 'max_size_bytes': 1}], True)])
def test_batch_gateway_rejects_unknown_fields_and_loose_types(payload, ttl):
    with pytest.raises(ValueError):
        gateway(True)._object_storage_presigned_put_many(payload, expires_seconds=ttl)
