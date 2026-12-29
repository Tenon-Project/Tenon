"""内部 gRPC GatewayGrpcClient 路由、签名、背压与通道池单元测试。"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from django.test import SimpleTestCase, override_settings
from grpclib import GRPCError, Status

from src.apps.core.realtime.gateway_client import (
    HEADER_GATEWAY_SECRET,
    GatewayGrpcClient,
    GatewayRpcError,
    map_grpc_status_code,
    register_node_signing_secret_provider,
)
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2
from src.gen.tenon_proto.tenon.node.v1 import files_pb2
from src.util.proto_signing import verify_proto_envelope


class _SecretProvider:
    """测试用节点签名密钥提供者，记录被请求的节点 UUID。"""

    def __init__(self, secret: str) -> None:
        """初始化固定密钥与请求记录列表。"""
        self.secret = secret
        self.requested: list[str] = []

    def get_signing_secret(self, node_uuid: str) -> str:
        """记录节点 UUID 并返回固定密钥。"""
        self.requested.append(node_uuid)
        return self.secret


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class GatewayGrpcClientTest(SimpleTestCase):
    """验证 GatewayGrpcClient 的路由解析、签名、背压与通道池行为。"""

    def test_map_grpc_status_code_covers_stream_tail_frame_rejections(self):
        """流式尾帧携带 gRPC 状态码时，映射口径必须与 unary 路径一致。

        节点侧拦截器（如 safe flag 闸门）以带错误码的尾帧表达拒绝，
        流式消费方依赖本函数把 PERMISSION_DENIED 等映射为面板内部错误码。
        """
        self.assertEqual(
            map_grpc_status_code(7, "Operation disabled by safe flag: process_list"),
            "PERMISSION_DENIED",
        )
        self.assertEqual(map_grpc_status_code(14, "unavailable"), "NODE_OFFLINE")
        self.assertEqual(map_grpc_status_code(4, "deadline exceeded"), "NODE_RPC_TIMEOUT")
        self.assertEqual(map_grpc_status_code(16, "unauthenticated"), "GATEWAY_AUTH_FAILED")
        self.assertEqual(map_grpc_status_code(3, "invalid argument"), "INVALID_ARGUMENT")
        self.assertEqual(map_grpc_status_code(12, "unimplemented"), "UNIMPLEMENTED")

    def test_missing_route_fails_fast_with_node_offline(self):
        """Redis 中无路由且无回退地址时应快速失败并返回 NODE_OFFLINE。"""
        client = GatewayGrpcClient(internal_secret="sec", fallback_addr="")
        with patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value=None):
            with self.assertRaises(GatewayRpcError) as ctx:
                asyncio.run(client.resolve_gateway_addr("ABCD-1234"))
        self.assertEqual(ctx.exception.code, "NODE_OFFLINE")

    def test_redis_hash_route_resolution_prefers_internal_grpc_addr(self):
        """从 Redis hash 路由解析地址时应优先取 internal_grpc_addr。"""
        fake_redis = MagicMock()
        fake_redis.hgetall.return_value = {b"internal_grpc_addr": b"10.10.1.5:9443"}
        client = GatewayGrpcClient(internal_secret="sec")
        with patch("src.apps.core.realtime.gateway_client.get_redis_client", return_value=fake_redis):
            addr = asyncio.run(client.resolve_gateway_addr("NODE-ABC"))
        self.assertEqual(addr, "10.10.1.5:9443")
        fake_redis.hgetall.assert_called_once_with("sm:gw:route:node-abc")

    def test_fallback_addr_verifies_gateway_stats_connection(self):
        """回退地址需经 Gateway stats 校验节点连接，节点未连接该网关时拒绝。"""
        client = GatewayGrpcClient(internal_secret="sec", fallback_addr="127.0.0.1:9443")
        connected_stats = SimpleNamespace(nodes=[SimpleNamespace(node_uuid="node-1")])
        disconnected_stats = SimpleNamespace(nodes=[SimpleNamespace(node_uuid="other-node")])

        with (
            patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value=None),
            patch.object(client, "get_gateway_stats", new=AsyncMock(return_value=connected_stats)),
        ):
            self.assertEqual(asyncio.run(client.resolve_gateway_addr("NODE-1")), "127.0.0.1:9443")

        with (
            patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value=None),
            patch.object(client, "get_gateway_stats", new=AsyncMock(return_value=disconnected_stats)),
        ):
            with self.assertRaises(GatewayRpcError) as ctx:
                asyncio.run(client.resolve_gateway_addr("NODE-1"))
        self.assertEqual(ctx.exception.code, "NODE_OFFLINE")

    def test_critical_rpc_attaches_hmac_headers_and_gateway_secret(self):
        """关键 RPC 应附加 HMAC 签名头与网关密钥，并通过背压计数校验。"""
        provider = _SecretProvider("node-secret-xyz")
        bp = MagicMock()
        bp.try_acquire.return_value = True
        client = GatewayGrpcClient(internal_secret="gw-secret-1", backpressure_enforcer=bp, signing_secret_provider=provider)

        captured: dict[str, object] = {}
        ok_ack = common_pb2.Ack(ok=True, message="done")

        class FakeStub:
            """假 stub：捕获请求与 metadata，返回固定成功 Ack。"""

            def __init__(self, _channel):
                """接收并忽略通道参数。"""
                pass

            async def InvokeNodeUnary(self, req, timeout=None, metadata=None):
                """捕获请求与 metadata 后返回成功 Ack 响应。"""
                captured["req"] = req
                captured["metadata"] = metadata
                return SimpleNamespace(
                    ok=True,
                    grpc_code=0,
                    error_message="",
                    response_protobuf=ok_ack.SerializeToString(),
                    latency_ms=4,
                )

        req_msg = files_pb2.FileDeleteRequest(path="/tmp/test.txt", recursive=False)
        fake_channel = MagicMock()
        with (
            patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value={"internal_grpc_addr": "10.0.0.2:9443"}),
            patch("src.apps.core.realtime.gateway_client.Channel", return_value=fake_channel),
            patch("src.apps.core.realtime.gateway_client.GatewayInternalServiceStub", FakeStub),
        ):
            res = asyncio.run(
                client.invoke_unary(
                    "node-sig-1",
                    "/tenon.node.v1.FileService/Delete",
                    req_msg,
                    response_cls=common_pb2.Ack,
                    actor_user_id=7,
                )
            )

        self.assertTrue(res.ok)
        self.assertEqual(res.message.message, "done")
        self.assertEqual(captured["metadata"], [(HEADER_GATEWAY_SECRET, "gw-secret-1")])
        req_sent = captured["req"]
        fwd = dict(req_sent.forward_metadata)
        self.assertEqual(fwd["x-tenon-actor-user-id"], "7")
        self.assertIn("x-tenon-sign-ts", fwd)
        self.assertIn("x-tenon-sign-nonce", fwd)
        self.assertIn("x-tenon-sign-hmac", fwd)
        self.assertTrue(
            verify_proto_envelope(
                "node-secret-xyz",
                "/tenon.node.v1.FileService/Delete",
                req_msg.SerializeToString(deterministic=True),
                fwd,
                "node-sig-1",
            )
        )
        bp.try_acquire.assert_called_once_with("node-sig-1")
        bp.decrement_pending.assert_called_once_with("node-sig-1")

    def test_non_critical_rpc_skips_hmac_headers_and_checks_registered_provider(self):
        """非关键 RPC 不附加 HMAC 签名头，也不查询已注册的密钥提供者。"""
        provider = _SecretProvider("unused")
        register_node_signing_secret_provider(provider)
        try:
            bp = MagicMock()
            bp.try_acquire.return_value = True
            client = GatewayGrpcClient(internal_secret="gw-secret", backpressure_enforcer=bp)
            captured: dict[str, object] = {}

            class FakeStub:
                """假 stub：捕获请求并返回空成功响应。"""

                def __init__(self, _channel):
                    """接收并忽略通道参数。"""
                    pass

                async def InvokeNodeUnary(self, req, timeout=None, metadata=None):
                    """捕获请求后返回空响应体。"""
                    captured["req"] = req
                    return SimpleNamespace(ok=True, grpc_code=0, error_message="", response_protobuf=b"", latency_ms=1)

            with (
                patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value={"internal_grpc_addr": "10.0.0.2:9443"}),
                patch("src.apps.core.realtime.gateway_client.Channel", return_value=MagicMock()),
                patch("src.apps.core.realtime.gateway_client.GatewayInternalServiceStub", FakeStub),
            ):
                asyncio.run(
                    client.invoke_unary(
                        "node-ping-1",
                        "/tenon.gateway.v1.NodeLifecycleService/Heartbeat",
                        lifecycle_pb2.HeartbeatRequest(),
                    )
                )
            fwd = dict(captured["req"].forward_metadata)
            self.assertNotIn("x-tenon-sign-hmac", fwd)
            self.assertEqual(provider.requested, [])
        finally:
            register_node_signing_secret_provider(None)

    def test_backpressure_rejection_and_channel_eviction_on_unavailable(self):
        """背压拒绝时快速失败；连接不可用时剔除通道并释放背压计数。"""
        bp_denied = MagicMock()
        bp_denied.try_acquire.return_value = False
        client_denied = GatewayGrpcClient(internal_secret="sec", backpressure_enforcer=bp_denied)
        with patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value={"internal_grpc_addr": "10.0.0.3:9443"}):
            with self.assertRaises(GatewayRpcError) as ctx:
                asyncio.run(client_denied.invoke_unary("node-bp", "/tenon.gateway.v1.NodeLifecycleService/Heartbeat", b""))
        self.assertEqual(ctx.exception.code, "NODE_BACKPRESSURE_LIMIT_EXCEEDED")
        bp_denied.decrement_pending.assert_not_called()

        bp_ok = MagicMock()
        bp_ok.try_acquire.return_value = True
        client = GatewayGrpcClient(internal_secret="sec", backpressure_enforcer=bp_ok)
        fake_channel = MagicMock()

        class FailingStub:
            """失败 stub：始终抛 UNAVAILABLE 模拟连接故障。"""

            def __init__(self, _channel):
                """接收并忽略通道参数。"""
                pass

            async def InvokeNodeUnary(self, req, timeout=None, metadata=None):
                """抛出 UNAVAILABLE gRPC 错误。"""
                raise GRPCError(Status.UNAVAILABLE, "connection broken")

        with (
            patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value={"internal_grpc_addr": "10.0.0.3:9443"}),
            patch("src.apps.core.realtime.gateway_client.Channel", return_value=fake_channel),
            patch("src.apps.core.realtime.gateway_client.GatewayInternalServiceStub", FailingStub),
        ):
            with self.assertRaises(GatewayRpcError) as err_ctx:
                asyncio.run(client.invoke_unary("node-unavail", "/tenon.gateway.v1.NodeLifecycleService/Heartbeat", b""))

        self.assertEqual(err_ctx.exception.code, "NODE_OFFLINE")
        self.assertEqual(client._pool._entries, {})
        fake_channel.close.assert_called_once()
        bp_ok.decrement_pending.assert_called_once_with("node-unavail")

    def test_channel_pool_reuses_same_loop_host_port_and_closes_all(self):
        """相同地址复用同一通道，不同地址新建通道，close_all 全部关闭。"""
        client = GatewayGrpcClient(internal_secret="sec")
        created_channels = [MagicMock(), MagicMock()]

        async def scenario():
            """在单一事件循环内验证通道复用与 close_all 关闭行为。"""
            with patch("src.apps.core.realtime.gateway_client.Channel", side_effect=created_channels):
                ch1, key1 = client._acquire_channel("10.0.0.1:9443")
                ch2, key2 = client._acquire_channel("10.0.0.1:9443")
                ch3, key3 = client._acquire_channel("10.0.0.2:9443")
                self.assertIs(ch1, ch2)
                self.assertEqual(key1, key2)
                self.assertIsNot(ch1, ch3)
                self.assertNotEqual(key1, key3)
            closed = await client.close_all()
            self.assertEqual(closed, 2)
            self.assertEqual(client._pool._entries, {})

        asyncio.run(scenario())
        created_channels[0].close.assert_called_once()
        created_channels[1].close.assert_called_once()

    def test_invoke_server_stream_yields_chunks_and_releases_backpressure(self):
        """服务端流式调用应逐帧产出响应并在结束时释放背压计数。"""
        bp = MagicMock()
        bp.try_acquire.return_value = True
        client = GatewayGrpcClient(internal_secret="gw-sec", backpressure_enforcer=bp)
        ack_bytes = common_pb2.Ack(ok=True, message="frame-1").SerializeToString()

        class FakeStream:
            """假服务端流：仅产出一帧 eof 响应。"""

            async def __aenter__(self):
                """返回自身以支持异步上下文管理器用法。"""
                return self

            async def __aexit__(self, exc_type, exc, tb):
                """无需清理，恒返回 False。"""
                return False

            async def send_message(self, req, end=True):
                """记录请求消息。"""
                self.req = req

            def __aiter__(self):
                """返回产出固定帧的异步迭代器。"""
                async def _gen():
                    """产出单帧 eof 的 Ack 响应。"""
                    yield SimpleNamespace(seq=1, response_protobuf=ack_bytes, eof=True, grpc_code=0, error_message="")
                return _gen()

        class FakeStub:
            """假 stub：提供返回 FakeStream 的服务端流方法。"""

            def __init__(self, _ch):
                """挂载返回 FakeStream 的服务端流打开器。"""
                self.InvokeNodeServerStream = SimpleNamespace(open=lambda **kwargs: FakeStream())

        async def collect():
            """在补丁依赖下收集全部流帧并返回。"""
            chunks = []
            with (
                patch("src.apps.core.realtime.gateway_client._read_gateway_route_from_redis", return_value={"internal_grpc_addr": "10.0.0.5:9443"}),
                patch("src.apps.core.realtime.gateway_client.Channel", return_value=MagicMock()),
                patch("src.apps.core.realtime.gateway_client.GatewayInternalServiceStub", FakeStub),
            ):
                async for item in client.invoke_server_stream(
                    "node-stream",
                    "/tenon.gateway.v1.NodeLifecycleService/Heartbeat",
                    b"",
                    response_cls=common_pb2.Ack,
                ):
                    chunks.append(item)
            return chunks

        chunks = asyncio.run(collect())
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0].seq, 1)
        self.assertTrue(chunks[0].eof)
        self.assertEqual(chunks[0].message.message, "frame-1")
        bp.decrement_pending.assert_called_once_with("node-stream")
