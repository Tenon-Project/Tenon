"""插件HTTP入口拒绝非对象JSON，并保留标准错误结构。"""
from __future__ import annotations

import pytest
from src.apps.plugin.serializers import PluginRoutePayloadSerializer


@pytest.mark.parametrize('payload', [[], [1], 'invalid', 2, False])
def test_plugin_payload_errors_are_a_field_mapping(payload: object) -> None:
    """错误结构可序列化，不能因根数组错误转为宿主500。"""
    serializer = PluginRoutePayloadSerializer(data=payload)
    assert not serializer.is_valid()
    assert list(serializer.errors) == ['non_field_errors']
    assert str(serializer.errors['non_field_errors'][0]) == '请求数据必须是对象'


def test_plugin_payload_retains_object_fields() -> None:
    """通用入口只检查对象形态，字段校验继续归属模块。"""
    serializer = PluginRoutePayloadSerializer(data={'value': 1})
    assert serializer.is_valid()
    assert serializer.validated_data == {'value': 1}
