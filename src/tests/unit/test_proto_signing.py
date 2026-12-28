"""Protobuf gRPC 信封 HMAC-SHA512 签验与防重放单元测试。"""
from __future__ import annotations

import time
from unittest.mock import patch

import pytest
from django.test import override_settings

from src.util.proto_signing import (
    META_HMAC_HEADER,
    META_NONCE_HEADER,
    META_TS_HEADER,
    sign_proto_envelope,
    verify_proto_envelope,
)


class _FakeRedis:
    """内存键值 Redis 替身，仅支持 set 语义。"""

    def __init__(self) -> None:
        """初始化空键值存储。"""
        self.kv: dict[str, tuple[str, int | None]] = {}

    def set(self, key: str, value: str, *, ex: int | None = None, nx: bool = False):
        """写入键值；nx 模式下键已存在时返回 False。"""
        if nx and key in self.kv:
            return False
        self.kv[key] = (value, ex)
        return True


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
def test_proto_envelope_sign_verify_and_replay_blocked():
    """验证信封签验通过且同 nonce_scope 重放被拦截。"""
    fake_redis = _FakeRedis()
    token = "node-secret-token-for-grpc"
    method = "/tenon.node.v1.FileService/List"
    wire = b"\x0a\x04test\x10\x01"

    with patch("src.util.proto_signing.get_redis_client", return_value=fake_redis):
        meta = sign_proto_envelope(token, method, wire)
        assert set(meta.keys()) == {META_TS_HEADER, META_NONCE_HEADER, META_HMAC_HEADER}
        assert len(meta[META_HMAC_HEADER]) == 128

        # 首次验证通过（支持大小写无关的 header 映射）
        mixed_case = {k.upper(): v for k, v in meta.items()}
        assert verify_proto_envelope(token, method, wire, mixed_case, "gw-1:node-1") is True

        # 同 nonce_scope 重放必须被拦截
        assert verify_proto_envelope(token, method, wire, meta, "gw-1:node-1") is False

        # 不同 nonce_scope 允许独立防重放窗口
        assert verify_proto_envelope(token, method, wire, meta, "gw-2:node-1") is True


def test_proto_envelope_rejects_tampering_wrong_token_and_drift():
    """验证篡改载荷、错误密钥、时间漂移与 Redis 故障均被拒绝。"""
    fake_redis = _FakeRedis()
    token = "node-secret-token-for-grpc"
    method = "/tenon.node.v1.CommandExecutionService/RunShell"
    wire = b"proto-payload-bytes"

    with patch("src.util.proto_signing.get_redis_client", return_value=fake_redis):
        meta = sign_proto_envelope(token, method, wire)

        # 载荷被篡改
        assert verify_proto_envelope(token, method, b"tampered-bytes", meta, "scope-a") is False
        # 方法名被篡改
        assert verify_proto_envelope(token, "/other/Method", wire, meta, "scope-a") is False
        # 密钥错误
        assert verify_proto_envelope("wrong-token", method, wire, meta, "scope-a") is False
        # 缺字段
        assert verify_proto_envelope(token, method, wire, {META_TS_HEADER: meta[META_TS_HEADER]}, "scope-a") is False

        # 过期时间戳 (> 300s)
        stale_ts = str(int(time.time()) - 305)
        with patch("src.util.proto_signing.time.time", return_value=float(stale_ts)):
            stale_meta = sign_proto_envelope(token, method, wire)
        assert verify_proto_envelope(token, method, wire, stale_meta, "scope-b") is False

        # 未来超窗时间戳 (> 300s)
        future_ts = str(int(time.time()) + 305)
        with patch("src.util.proto_signing.time.time", return_value=float(future_ts)):
            future_meta = sign_proto_envelope(token, method, wire)
        assert verify_proto_envelope(token, method, wire, future_meta, "scope-c") is False

        # Redis 不可用时 fail-closed
        with patch("src.util.proto_signing.get_redis_client", side_effect=RuntimeError("redis down")):
            fresh_meta = sign_proto_envelope(token, method, wire)
            assert verify_proto_envelope(token, method, wire, fresh_meta, "scope-d") is False
