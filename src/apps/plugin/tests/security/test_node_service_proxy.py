"""插件节点服务代理端口安全测试。"""

from __future__ import annotations

from unittest.mock import Mock
from uuid import uuid4

import pytest


class _MemoryCache:
    """测试用内存缓存替身，实现 get/set 接口以替代真实缓存后端。"""

    def __init__(self) -> None:
        """初始化空存储字典。"""
        self._values: dict[str, object] = {}

    def get(self, key: str):
        """按键读取缓存值，缺失时返回 None。"""
        return self._values.get(key)

    def set(self, key: str, value: object, timeout: int | None = None) -> None:
        """写入缓存值（忽略 timeout 参数）。"""
        self._values[key] = value


@pytest.mark.django_db
def test_node_service_proxy_rejects_unknown_or_offline_node(monkeypatch) -> None:
    """插件不得把节点服务端口当成任意 SSRF 目标。"""
    from src.apps.plugin.core.port_adapters import NodeServicePortAdapter

    monkeypatch.setattr('src.apps.plugin.core.port_adapters.cache', _MemoryCache())
    adapter = NodeServicePortAdapter()
    with pytest.raises(PermissionError, match='节点服务端点不可用'):
        adapter.resolve_target('sample-plugin', 'missing-node', 31000)


@pytest.mark.django_db
def test_node_service_proxy_uses_authenticated_peer_only(monkeypatch) -> None:
    """经 HTTP 代理转发的目标必须来自当前在线节点的认证 WebSocket 对端。"""
    from src.apps.plugin.core.port_adapters import NodeServicePortAdapter
    from src.util.cache_keys import CACHE_PREFIX_NODE_SERVICE_ENDPOINT

    node_uuid = str(uuid4())
    channel_name = 'node-channel-1'
    monkeypatch.setattr(
        'src.apps.node_manager.utils.node_cache.get_node_gateway_route',
        lambda _uuid: {'internal_grpc_addr': 'gateway:9443'},
    )
    cache = _MemoryCache()
    cache.set(
        f'{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{node_uuid}',
        {'channel_name': channel_name, 'host': '192.168.100.10'},
        timeout=60,
    )
    monkeypatch.setattr('src.apps.plugin.core.port_adapters.cache', cache)

    response = Mock()
    response.status = 200
    response.getheaders.return_value = [('Content-Type', 'text/plain')]
    response.read.return_value = b'ok'
    connection = Mock()
    connection.getresponse.return_value = response
    connection_factory = Mock(return_value=connection)
    monkeypatch.setattr('src.apps.plugin.core.port_adapters.http.client.HTTPConnection', connection_factory)

    adapter = NodeServicePortAdapter()
    result = adapter.request(
        'sample-plugin',
        node_uuid,
        31000,
        method='GET',
        path='/health',
    )

    connection_factory.assert_called_once_with('192.168.100.10', 31000, timeout=15.0)
    connection.request.assert_called_once_with('GET', '/health', body=b'', headers={})
    assert result.status_code == 200
    assert result.content == b'ok'


@pytest.mark.django_db
def test_node_service_proxy_rejects_path_traversal_and_oversized_body() -> None:
    """代理请求必须拒绝路径穿越和超大请求体。"""
    from src.apps.plugin.core.port_adapters import NodeServicePortAdapter

    adapter = NodeServicePortAdapter()
    with pytest.raises(ValueError, match='路径'):
        adapter._validate_path('/../../etc/passwd')
    with pytest.raises(ValueError, match='请求体'):
        adapter._validate_body(b'x' * (16 * 1024 * 1024 + 1))
