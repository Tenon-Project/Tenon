"""宿主并行传输端口的边界与恢复行为测试。"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.apps.plugin.core import transfer_adapter
from src.apps.plugin.core.transfer_adapter import ParallelTransferAdapter, TransferError
from src.apps.plugin.core.network_policy import policy_from_egress
from src.plugin_sdk.transfer import TransferRequest, TransferSource


@pytest.fixture(autouse=True)
def _skip_dns_validation(monkeypatch):
    """跳过真实 DNS 解析：测试域名不对应任何真实主机。

    出口白名单与 SSRF 拒绝由 ``test_network_policy_local_guard`` 单独覆盖，
    这里只验证传输编排本身。
    """
    monkeypatch.setattr(transfer_adapter, 'validate_url', lambda method, url, policy: None)


class _MemoryStorage:
    """最小内存对象存储，模拟 head / write / sha256 / compose / delete。"""

    def __init__(self) -> None:
        """初始化对象存储、写入记录、合成记录与删除记录。"""
        self.objects: dict[str, bytes] = {}
        self.writes: list[str] = []
        self.composed: list[tuple[str, tuple[str, ...]]] = []
        self.deleted: list[str] = []

    def head_object(self, plugin_id: str, key: str):
        """返回对象元数据或 None。"""
        payload = self.objects.get(key)
        if payload is None:
            return None
        return SimpleNamespace(key=key, size_bytes=len(payload))

    def write_object(self, plugin_id: str, key: str, data: bytes, *, content_type: str):
        """写入对象并记录调用。"""
        self.objects[key] = bytes(data)
        self.writes.append(key)
        return SimpleNamespace(key=key, size_bytes=len(data))

    def sha256_object(self, plugin_id: str, key: str) -> str:
        """计算对象摘要。"""
        import hashlib

        return hashlib.sha256(self.objects[key]).hexdigest()

    def compose_object(self, plugin_id: str, target_key: str, sources, *, content_type: str):
        """按顺序拼接分块。"""
        keys = tuple(item.key for item in sources)
        self.composed.append((target_key, keys))
        self.objects[target_key] = b"".join(self.objects[key] for key in keys)
        return SimpleNamespace(key=target_key, size_bytes=len(self.objects[target_key]))

    def delete_object(self, plugin_id: str, key: str) -> None:
        """删除对象。"""
        self.deleted.append(key)
        self.objects.pop(key, None)


class _ChunkedResponse:
    """模拟 requests 的流式响应。"""

    def __init__(self, payload: bytes, status_code: int = 200, headers=None) -> None:
        """按给定内容、状态码与响应头初始化假响应。"""
        self._payload = payload
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.is_redirect = 300 <= status_code < 400
        self.is_permanent_redirect = status_code == 301
        self.closed = False

    def iter_content(self, chunk_size: int = 1024):
        """按块产出内容。"""
        for offset in range(0, len(self._payload), chunk_size):
            yield self._payload[offset:offset + chunk_size]

    def close(self) -> None:
        """标记关闭。"""
        self.closed = True


class _RangeSession:
    """按 Range 头返回对应字节的会话替身。"""

    def __init__(self, content: bytes, *, fail_first: int = 0) -> None:
        """绑定固定内容、前置失败次数与调用记录列表。"""
        self.content = content
        self.fail_first = fail_first
        self.calls: list[dict[str, str]] = []

    def request(self, method, url, *, headers=None, stream=False, timeout=None, allow_redirects=False):
        """解析 Range 并返回响应。"""
        normalized = dict(headers or {})
        self.calls.append(normalized)
        if self.fail_first > 0:
            self.fail_first -= 1
            return _ChunkedResponse(b"", status_code=503)
        range_header = normalized.get("Range", "")
        if range_header.startswith("bytes="):
            spec = range_header[len("bytes="):]
            start_text, _, end_text = spec.partition("-")
            start = int(start_text)
            end = int(end_text)
            return _ChunkedResponse(
                self.content[start:end + 1],
                headers={"Content-Length": str(end - start + 1)},
            )
        return _ChunkedResponse(self.content, headers={"Content-Length": str(len(self.content))})

    def close(self) -> None:
        """无状态会话。"""


_SEGMENT_BYTES = 1024 * 1024


def _egress_definition(**overrides) -> dict[str, object]:
    """构造命名出口声明，与真实清单结构一致。

    Args:
        **overrides: 需要覆盖的字段。

    Returns:
        出口定义字典。
    """
    definition: dict[str, object] = {
        "schemes": ["https"],
        "hosts": ["*"],
        "ports": [443],
        "methods": ["GET"],
        "timeout_seconds": 5.0,
        "max_response_bytes": 64 * 1024 * 1024,
        "allow_private_network": False,
    }
    definition.update(overrides)
    return definition


def _adapter(storage, session, *, secret=None):
    """构造被测适配器。"""
    definition = _egress_definition()
    return ParallelTransferAdapter(
        egress_resolver=lambda name: definition if name == "hf" else None,
        storage=storage,
        secret_resolver=(lambda ref: secret) if secret is not None else None,
        session_factory=lambda: session,
    )


def _request(**overrides) -> TransferRequest:
    """构造默认传输请求。"""
    base = {
        "egress": "hf",
        "sources": [{"url": "https://example.test/data.bin", "destination_key": "cas/ab/data"}],
        "segment_bytes": _SEGMENT_BYTES,
    }
    base.update(overrides)
    return TransferRequest.parse(base, plugin_id="training-core")


def test_segment_bytes_minimum_is_enforced_by_contract():
    """分块大小不得低于契约下限，避免过度切片压垮存储。"""
    with pytest.raises(ValueError):
        TransferRequest.parse(
            {
                "egress": "hf",
                "sources": [{"url": "https://example.test/a", "destination_key": "cas/a"}],
                "segment_bytes": 1,
            },
            plugin_id="training-core",
        )


def test_download_composes_segments_and_verifies_digest():
    """多分块必须合成完整对象并通过摘要校验。"""
    content = bytes(range(256)) * 8192  # 2 MiB，跨两个分块
    storage = _MemoryStorage()
    session = _RangeSession(content)
    request = _request(
        sources=[{
            "url": "https://example.test/data.bin",
            "destination_key": "cas/ab/data",
            "size_bytes": len(content),
        }],
    )
    result = _adapter(storage, session).download(request)

    assert result.failed_count == 0
    assert storage.objects["cas/ab/data"] == content
    assert storage.composed, "多分块必须走服务端合成"
    assert result.payload()["bytes_written"] == len(content)


def test_download_rejects_digest_mismatch():
    """摘要不符时不得发布目标对象。"""
    content = b"payload"
    storage = _MemoryStorage()
    request = _request(
        sources=[{
            "url": "https://example.test/data.bin",
            "destination_key": "cas/ab/data",
            "size_bytes": len(content),
            "sha256": "0" * 64,
        }],
    )
    result = _adapter(storage, _RangeSession(content)).download(request)

    assert result.failed_count == 1
    assert result.outcomes[0].error == "transfer_digest_mismatch"


def test_download_resumes_existing_segments_without_refetch():
    """已存在的分块必须跳过，实现断点续传。"""
    content = bytes(range(256)) * 8192  # 2 MiB，两个分块
    storage = _MemoryStorage()
    storage.objects["cas/ab/data.segment.00000"] = content[:_SEGMENT_BYTES]
    session = _RangeSession(content)
    request = _request(
        sources=[{
            "url": "https://example.test/data.bin",
            "destination_key": "cas/ab/data",
            "size_bytes": len(content),
        }],
    )
    result = _adapter(storage, session).download(request)

    assert result.failed_count == 0
    ranges = [call.get("Range") for call in session.calls]
    assert not any(value and value.startswith("bytes=0-") for value in ranges), (
        "已存在的首块不得重新下载"
    )
    assert any(value and value.startswith(f"bytes={_SEGMENT_BYTES}-") for value in ranges)


def test_download_retries_transient_failures():
    """5xx 必须按退避重试后成功。"""
    content = bytes(range(256)) * 8192
    storage = _MemoryStorage()
    session = _RangeSession(content, fail_first=2)
    request = _request(
        sources=[{
            "url": "https://example.test/data.bin",
            "destination_key": "cas/ab/data",
            "size_bytes": len(content),
        }],
    )
    result = _adapter(storage, session).download(request)

    assert result.failed_count == 0
    assert storage.objects["cas/ab/data"] == content
    assert result.outcomes[0].attempts >= 2


def test_download_does_not_retry_client_errors():
    """4xx 不得重试，避免放大鉴权失败。"""
    storage = _MemoryStorage()

    class _DeniedSession(_RangeSession):
        """会话替身：一律返回 403。"""

        def request(self, method, url, **kwargs):
            """记录请求头并返回 403 响应。"""
            self.calls.append(dict(kwargs.get("headers") or {}))
            return _ChunkedResponse(b"", status_code=403)

    session = _DeniedSession(b"")
    request = _request(
        sources=[{
            "url": "https://example.test/data.bin",
            "destination_key": "cas/ab/data",
            "size_bytes": _SEGMENT_BYTES,
        }],
    )
    result = _adapter(storage, session).download(request)

    assert result.failed_count == 1
    assert len(session.calls) == 1, "4xx 只能尝试一次"


def test_download_isolates_failures_per_source():
    """单个来源失败不得影响同批其它来源。"""
    content = bytes(range(256)) * 8192
    storage = _MemoryStorage()
    storage.objects["cas/ab/second"] = content

    class _PartialSession(_RangeSession):
        """会话替身：对 missing 端点返回 404，其余走父类。"""

        def request(self, method, url, **kwargs):
            """按 URL 分派：missing 返回 404，其余委托父类。"""
            if url.endswith("missing"):
                self.calls.append(dict(kwargs.get("headers") or {}))
                return _ChunkedResponse(b"", status_code=404)
            return super().request(method, url, **kwargs)

    request = _request(
        sources=[
            {
                "url": "https://example.test/missing",
                "destination_key": "cas/ab/first",
                "size_bytes": _SEGMENT_BYTES,
            },
            {
                "url": "https://example.test/data.bin",
                "destination_key": "cas/ab/second",
                "size_bytes": len(content),
            },
        ],
    )
    result = _adapter(storage, _PartialSession(content)).download(request)

    assert result.failed_count == 1
    assert result.outcomes[0].state == "failed"
    assert result.outcomes[1].state == "skipped"


def test_download_injects_authorization_only_for_same_origin():
    """认证头不得随跨源重定向泄漏。"""
    storage = _MemoryStorage()
    seen: list[dict[str, str]] = []

    class _RedirectSession:
        """会话替身：对 origin.test 返回 302 重定向。"""

        def request(self, method, url, *, headers=None, **kwargs):
            """记录请求头，按 URL 返回重定向或数据响应。"""
            seen.append(dict(headers or {}))
            if "origin.test" in url:
                return _ChunkedResponse(
                    b"", status_code=302, headers={"Location": "https://cdn.test/x"},
                )
            return _ChunkedResponse(
                b"0" * _SEGMENT_BYTES,
                headers={"Content-Length": str(_SEGMENT_BYTES)},
            )

        def close(self) -> None:
            """无状态会话。"""

    definition = _egress_definition()
    adapter = ParallelTransferAdapter(
        egress_resolver=lambda name: definition,
        storage=storage,
        secret_resolver=lambda ref: "token",
        session_factory=lambda: _RedirectSession(),
    )
    request = _request(
        sources=[{
            "url": "https://origin.test/data.bin",
            "destination_key": "cas/ab/data",
            "size_bytes": _SEGMENT_BYTES,
        }],
        secret_ref="plugin-secret://training-core/project/hf",
    )
    adapter.download(request)

    assert seen[0].get("Authorization") == "Bearer token"
    assert "Authorization" not in seen[1], "跨源重定向必须剥离认证头"


def test_download_requires_declared_egress():
    """未声明的出口必须拒绝。"""
    adapter = ParallelTransferAdapter(
        egress_resolver=lambda name: None,
        storage=_MemoryStorage(),
        session_factory=lambda: _RangeSession(b""),
    )
    with pytest.raises(PermissionError):
        adapter.download(_request(egress="unknown"))


def test_policy_limits_come_from_egress_definition():
    """策略必须来自出口声明，而不是请求自报。"""
    definition = _egress_definition(timeout_seconds=1.0, max_response_bytes=1024)
    policy = policy_from_egress(definition)
    assert policy.timeout_seconds == 1.0
    assert policy.max_response_bytes == 1024
