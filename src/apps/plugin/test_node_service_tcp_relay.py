"""插件通用节点 TCP relay 端口测试。"""

from __future__ import annotations

import socket
import socketserver
import threading
from unittest import TestCase
from unittest.mock import patch

from django.test import override_settings

from src.apps.plugin.core.port_adapters import NodeServicePortAdapter
from src.apps.plugin.ports.node_service import NodeServiceTarget


class _FakeProcess:
    """记录宿主 relay 子进程生命周期的测试替身。"""

    def __init__(self, pid: int = 4567) -> None:
        """初始化运行中的假进程。"""
        self.pid = pid
        self.return_code: int | None = None
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        """返回当前退出码。"""
        return self.return_code

    def terminate(self) -> None:
        """记录优雅终止请求。"""
        self.terminated = True
        self.return_code = 0

    def kill(self) -> None:
        """记录强制终止请求。"""
        self.killed = True
        self.return_code = -9

    def wait(self, timeout: float | None = None) -> int:
        """返回假进程退出码。"""
        _ = timeout
        return int(self.return_code or 0)


class NodeServiceTcpRelayTests(TestCase):
    """验证节点 TCP relay 的目标、幂等和清理边界。"""

    def test_start_tcp_relay_uses_resolved_node_target_and_is_idempotent(self) -> None:
        """插件不能提供目标主机，重复启动同一 relay 不得创建新进程。"""
        calls: list[tuple[str, ...]] = []
        process = _FakeProcess()

        def fake_popen(arguments: list[str], **kwargs: object) -> _FakeProcess:
            """记录 relay 子进程参数。"""
            _ = kwargs
            calls.append(tuple(arguments))
            return process

        adapter = NodeServicePortAdapter(
            popen_factory=fake_popen,
            relay_port_allocator=lambda: 22041,
            relay_health_probe=lambda _port: True,
        )
        target = NodeServiceTarget(
            plugin_id='sample-plugin',
            node_uuid='node-1',
            host='192.0.2.41',
            port=3022,
        )
        with patch.object(adapter, 'resolve_target', return_value=target):
            first = adapter.start_tcp_relay(
                'sample-plugin',
                'resource-1',
                'node-1',
                3022,
            )
            second = adapter.start_tcp_relay(
                'sample-plugin',
                'resource-1',
                'node-1',
                3022,
            )

        self.assertEqual(first, second)
        self.assertEqual(first.bind_port, 22041)
        self.assertEqual(first.target_node_uuid, 'node-1')
        self.assertEqual(len(calls), 1)
        command = calls[0]
        self.assertTrue(command[1].endswith('apps/plugin/core/tcp_relay_runtime.py'))
        self.assertIn('192.0.2.41', command)
        self.assertIn('3022', command)

    def test_stop_tcp_relay_is_owned_by_plugin(self) -> None:
        """插件只能停止自己命名空间内的 relay。"""
        process = _FakeProcess()
        adapter = NodeServicePortAdapter(
            popen_factory=lambda *_args, **_kwargs: process,
            relay_port_allocator=lambda: 22042,
            relay_health_probe=lambda _port: True,
        )
        target = NodeServiceTarget(
            plugin_id='sample-plugin',
            node_uuid='node-2',
            host='192.0.2.42',
            port=3022,
        )
        with patch.object(adapter, 'resolve_target', return_value=target):
            adapter.start_tcp_relay(
                'sample-plugin',
                'resource-2',
                'node-2',
                3022,
            )

        self.assertFalse(adapter.stop_tcp_relay('other-plugin', 'resource-2'))
        self.assertTrue(adapter.stop_tcp_relay('sample-plugin', 'resource-2'))
        self.assertTrue(process.terminated)
        self.assertFalse(adapter.stop_tcp_relay('sample-plugin', 'resource-2'))

    @override_settings(
        PLUGIN_NODE_TCP_RELAY_BIND_HOST='127.0.0.1',
        PLUGIN_NODE_TCP_RELAY_PUBLIC_HOST='',
    )
    def test_tcp_relay_forwards_real_byte_stream(self) -> None:
        """真实 relay 子进程必须把客户端字节流双向转发到固定节点目标。"""

        class EchoHandler(socketserver.BaseRequestHandler):
            """回显收到的全部字节。"""

            def handle(self) -> None:
                """读取一次并回写相同内容。"""
                payload = self.request.recv(4096)
                if payload:
                    self.request.sendall(payload)

        with socketserver.ThreadingTCPServer(('127.0.0.1', 0), EchoHandler) as target_server:
            target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
            target_thread.start()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port_probe:
                port_probe.bind(('127.0.0.1', 0))
                relay_port = int(port_probe.getsockname()[1])
            adapter = NodeServicePortAdapter(relay_port_allocator=lambda: relay_port)
            target = NodeServiceTarget(
                plugin_id='sample-plugin',
                node_uuid='node-echo',
                host='127.0.0.1',
                port=int(target_server.server_address[1]),
            )
            try:
                with patch.object(adapter, 'resolve_target', return_value=target):
                    handle = adapter.start_tcp_relay(
                        'sample-plugin',
                        'resource-echo',
                        'node-echo',
                        target.port,
                    )
                with socket.create_connection(
                    ('127.0.0.1', handle.bind_port),
                    timeout=3.0,
                ) as client:
                    client.sendall(b'tenon-relay')
                    self.assertEqual(client.recv(4096), b'tenon-relay')
            finally:
                adapter.stop_all_tcp_relays('sample-plugin')
                target_server.shutdown()
                target_thread.join(timeout=3.0)
