"""S3 清单读取端口的安全边界测试。

覆盖 XML 声明与实体拒绝、错误信息脱敏、跨插件密钥拒绝、
上传消失后的一次重启、重复分片号拒绝、安全矩阵声明，
以及传输层的重定向拒绝、响应与编码上限、只读约束。
"""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from src.apps.plugin.core.s3_inventory_adapter import (
    NoRedirectS3Transport,
    S3InventoryPortAdapter,
    S3InventoryProtocolError,
    S3InventoryUnavailable,
)
from src.apps.plugin.ports.s3_inventory import S3InventoryReadRequest


FIXED_NOW = datetime(2026, 7, 20, tzinfo=timezone.utc)
SECRET_JSON = '{"access_key":"access-key","secret_key":"do-not-leak"}'


def _response(status, xml):
    """构造预置的 (状态码, 响应体字节) 元组。"""
    return status, xml.encode("utf-8")


class _ScriptedTransport:
    """按脚本顺序返回预置响应的假传输层。"""

    def __init__(self, responses):
        """保存预置响应脚本与请求记录列表。"""
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, *, headers):
        """记录请求并弹出下一个预置响应。"""
        self.calls.append((method, url, dict(headers)))
        status, content = self.responses.pop(0)
        return SimpleNamespace(status_code=status, headers={}, content=content)


class _SecretPort:
    """假密钥端口，返回指定属主与值的密钥。"""

    def __init__(self, *, owner="sample-plugin", value=SECRET_JSON):
        """记录密钥属主与返回值。"""
        self.owner = owner
        self.value = value

    def resolve(self, _request):
        """返回解析后的密钥对象。"""
        return SimpleNamespace(plugin_id=self.owner, value=self.value)


def _request(**changes):
    """构造清单读取请求，可按字段覆盖默认值。"""
    values = {
        "plugin_id": "sample-plugin",
        "egress": "inventory",
        "bucket": "bucket-one",
        "region": "us-east-1",
        "secret_ref": "plugin-secret://sample-plugin/storage/s3",
        "prefix": "private/repository/",
        "max_pages": 16,
        "max_items": 100,
    }
    values.update(changes)
    return S3InventoryReadRequest(**values)


def _adapter(responses, *, secret_port=None):
    """构造被测清单适配器与对应的假传输层。"""
    transport = _ScriptedTransport(responses)
    return S3InventoryPortAdapter(
        endpoint_url="https://s3.example.test",
        secret_port=secret_port or _SecretPort(),
        transport=transport,
        now=lambda: FIXED_NOW,
    ), transport


def test_s3_inventory_rejects_doctype_and_entity_xml():
    """含 DOCTYPE 与外部实体的 XML 响应被拒绝。"""
    adapter, _transport = _adapter([
        _response(200, """<!DOCTYPE x [<!ENTITY leak SYSTEM 'file:///etc/passwd'>]><VersioningConfiguration>&leak;</VersioningConfiguration>"""),
    ])

    with pytest.raises(S3InventoryProtocolError, match="s3_xml_declaration_rejected"):
        adapter.read(_request())


def test_s3_inventory_error_never_includes_response_key_or_secret():
    """错误信息不含对象 key、前缀或密钥明文。"""
    adapter, transport = _adapter([
        _response(403, """
          <Error><Code>AccessDenied</Code>
            <Message>private/repository/sensitive-object do-not-leak</Message>
          </Error>
        """),
    ])

    with pytest.raises(S3InventoryUnavailable) as captured:
        adapter.read(_request())

    message = str(captured.value)
    assert "private/repository" not in message
    assert "sensitive-object" not in message
    assert "do-not-leak" not in message
    assert "do-not-leak" not in repr(transport.calls)


def test_s3_inventory_rejects_cross_plugin_resolved_secret():
    """密钥解析结果属主不是本插件时拒绝读取。"""
    adapter, _transport = _adapter([], secret_port=_SecretPort(owner="other-plugin"))

    with pytest.raises(PermissionError, match="s3_secret_owner_mismatch"):
        adapter.read(_request())


def test_s3_inventory_restarts_once_when_upload_disappears():
    """分片上传中途消失时只重启一次扫描。"""
    adapter, transport = _adapter([
        _response(200, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"),
        _response(200, "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>"),
        _response(200, """
          <ListMultipartUploadsResult>
            <Upload><Key>private/repository/pending</Key><UploadId>gone-upload</UploadId></Upload>
            <IsTruncated>false</IsTruncated>
          </ListMultipartUploadsResult>
        """),
        _response(404, "<Error><Code>NoSuchUpload</Code></Error>"),
        _response(200, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"),
        _response(200, "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>"),
        _response(200, "<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>"),
    ])

    result = adapter.read(_request())

    assert result.multipart_upload_count == 0
    assert result.request_count == 7
    assert len(transport.calls) == 7


def test_s3_inventory_rejects_duplicate_part_numbers():
    """分片号重复或非递增的响应被判为协议错误。"""
    adapter, _transport = _adapter([
        _response(200, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"),
        _response(200, "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>"),
        _response(200, """
          <ListMultipartUploadsResult>
            <Upload><Key>private/repository/pending</Key><UploadId>upload-one</UploadId></Upload>
            <IsTruncated>false</IsTruncated>
          </ListMultipartUploadsResult>
        """),
        _response(200, """
          <ListPartsResult><Key>private/repository/pending</Key><UploadId>upload-one</UploadId>
            <Part><PartNumber>1</PartNumber><Size>10</Size></Part>
            <Part><PartNumber>1</PartNumber><Size>20</Size></Part>
            <IsTruncated>false</IsTruncated>
          </ListPartsResult>
        """),
    ])

    with pytest.raises(S3InventoryProtocolError, match="s3_part_order_invalid"):
        adapter.read(_request())


def test_s3_inventory_security_matrix_declares_release_blockers():
    """安全矩阵声明了本端口的必需权限与必测项。"""
    from scripts.generate_security_matrix import security_matrix

    entry = next(
        item
        for item in security_matrix()
        if item["id"] == "plugin_s3_inventory.sigv4_read_only_accounting"
    )
    assert entry["required_permissions"] == ["plugin.s3.inventory.read"]
    assert any("redirect" in item for item in entry["must_cover"])
    assert any("credentials" in item for item in entry["must_cover"])


class _RawResponse:
    """可迭代内容的原始响应替身，用于校验流式读取行为。"""

    def __init__(self, status_code, *, headers=None, chunks=()):
        """保存状态码、响应头与可迭代内容块。"""
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._chunks = tuple(chunks)
        self.closed = False

    def iter_content(self, chunk_size):
        """按固定分块大小迭代内容，块大小不符即断言失败。"""
        assert chunk_size == 64 * 1024
        yield from self._chunks

    def close(self):
        """标记响应已关闭。"""
        self.closed = True


class _Session:
    """记录请求调用的假会话。"""

    def __init__(self, response):
        """保存固定响应与调用记录列表。"""
        self.response = response
        self.calls = []

    def request(self, *args, **kwargs):
        """记录调用并返回固定响应。"""
        self.calls.append((args, kwargs))
        return self.response


def _transport_for(response):
    """构造禁重定向的 S3 传输层及其假会话。"""
    session = _Session(response)
    transport = NoRedirectS3Transport(
        egress_definition={
            "name": "inventory",
            "url": "https://127.0.0.1:9443",
            "schemes": ["https"],
            "hosts": ["127.0.0.1"],
            "methods": ["GET"],
            "allow_private_network": True,
            "max_response_bytes": 64,
        },
        session=session,
    )
    return transport, session


def test_s3_transport_rejects_redirect_without_following_location():
    """重定向被拒绝且不跟随 Location，响应被及时关闭。"""
    response = _RawResponse(307, headers={"Location": "https://attacker.test/steal"})
    transport, session = _transport_for(response)

    with pytest.raises(S3InventoryUnavailable, match="s3_redirect_rejected"):
        transport.request(
            "GET",
            "https://127.0.0.1:9443/bucket-one?versioning=",
            headers={"Authorization": "sensitive-signature"},
        )

    assert len(session.calls) == 1
    assert session.calls[0][1]["allow_redirects"] is False
    assert session.calls[0][1]["stream"] is True
    assert response.closed is True


@pytest.mark.parametrize(
    "response, expected_error",
    (
        (_RawResponse(200, headers={"content-length": "65"}), "s3_response_too_large"),
        (_RawResponse(200, headers={"content-encoding": "gzip"}), "s3_content_encoding_rejected"),
        (_RawResponse(200, headers={"Content-Length": "-1"}), "s3_content_length_invalid"),
        (_RawResponse(200, chunks=(b"a" * 40, b"b" * 40)), "s3_response_too_large"),
    ),
)
def test_s3_transport_enforces_response_and_encoding_limits(response, expected_error):
    """响应体积与内容编码受限，超限即报协议错误并关闭响应。"""
    transport, _session = _transport_for(response)

    with pytest.raises(S3InventoryProtocolError, match=expected_error):
        transport.request(
            "GET",
            "https://127.0.0.1:9443/bucket-one?versions=",
            headers={},
        )

    assert response.closed is True


def test_s3_transport_is_read_only():
    """传输层只允许读方法，写操作被拒绝且不发请求。"""
    transport, session = _transport_for(_RawResponse(200))

    with pytest.raises(PermissionError, match="s3_read_only_transport"):
        transport.request(
            "PUT",
            "https://127.0.0.1:9443/bucket-one/object",
            headers={},
        )

    assert session.calls == []
