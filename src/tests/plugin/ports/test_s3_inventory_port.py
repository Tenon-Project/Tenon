"""S3 清单读取端口的分页聚合、签名与权限门测试。"""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.s3_inventory_adapter import (
    S3InventoryLimitError,
    S3InventoryPortAdapter,
    S3InventoryProtocolError,
)
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.ports.s3_inventory import S3InventoryReadRequest
from src.plugin_sdk.service import PluginService
from src.plugin_sdk.testing.fake_host import FakeHost


FIXED_NOW = datetime(2026, 7, 20, 3, 4, 5, tzinfo=timezone.utc)
SECRET_VALUE = (
    '{"access_key":"inventory-access","secret_key":"inventory-secret",'
    '"session_token":"inventory-session"}'
)


def _xml(value: str) -> bytes:
    """把 XML 文本编码为请求响应所需的字节串。"""
    return value.encode("utf-8")


class _ScriptedTransport:
    """按预设脚本依次返回响应的假 S3 传输层。"""

    def __init__(self, responses):
        """绑定响应脚本与调用记录列表。"""
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, *, headers):
        """记录一次请求并弹出下一条预设响应；脚本耗尽即断言失败。"""
        self.calls.append((method, url, dict(headers)))
        if not self.responses:
            raise AssertionError("unexpected S3 request")
        status_code, content = self.responses.pop(0)
        return SimpleNamespace(status_code=status_code, headers={}, content=content)


class _SecretPort:
    """返回固定清单凭据的假 Secret 端口。"""

    def __init__(self, *, owner="sample-plugin", value=SECRET_VALUE):
        """绑定凭据归属插件、凭据值与请求记录列表。"""
        self.owner = owner
        self.value = value
        self.requests = []

    def resolve(self, request):
        """记录一次解析请求并返回固定凭据。"""
        self.requests.append(request)
        return SimpleNamespace(plugin_id=self.owner, value=self.value)


def _request(**changes):
    """构造一份字段合法的 S3 清单读取请求，可通过关键字参数覆盖默认值。"""
    values = {
        "plugin_id": "sample-plugin",
        "egress": "s3_inventory",
        "bucket": "gitea-data",
        "region": "us-east-1",
        "secret_ref": "plugin-secret://sample-plugin/storage/inventory",
        "prefix": "repo/",
        "max_pages": 16,
        "max_items": 100,
    }
    values.update(changes)
    return S3InventoryReadRequest(**values)


def _adapter(responses, *, secret_port=None):
    """构造接入预设响应脚本与固定时钟的清单端口适配器。"""
    transport = _ScriptedTransport(responses)
    adapter = S3InventoryPortAdapter(
        endpoint_url="https://s3.example.test:9443",
        secret_port=secret_port or _SecretPort(),
        transport=transport,
        now=lambda: FIXED_NOW,
    )
    return adapter, transport


def test_inventory_aggregates_versions_latest_objects_and_multipart_parts():
    """验证跨分页聚合版本、最新对象与分片部件的统计，且签名头不含明文密钥。"""
    responses = [
        (200, _xml("""<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>""")),
        (200, _xml("""
            <ListVersionsResult>
              <Version><Key>repo/a</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest><Size>7</Size></Version>
              <Version><Key>repo/a</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest><Size>5</Size></Version>
              <DeleteMarker><Key>repo/deleted</Key><VersionId>d1</VersionId><IsLatest>true</IsLatest></DeleteMarker>
              <IsTruncated>true</IsTruncated>
              <NextKeyMarker>repo/a</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker>
            </ListVersionsResult>
        """)),
        (200, _xml("""
            <ListVersionsResult>
              <KeyMarker>repo/a</KeyMarker><VersionIdMarker>v1</VersionIdMarker>
              <Version><Key>repo/b</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest><Size>11</Size></Version>
              <IsTruncated>false</IsTruncated>
            </ListVersionsResult>
        """)),
        (200, _xml("""
            <ListMultipartUploadsResult>
              <Upload><Key>repo/pending</Key><UploadId>upload-private-id</UploadId></Upload>
              <IsTruncated>false</IsTruncated>
            </ListMultipartUploadsResult>
        """)),
        (200, _xml("""
            <ListPartsResult>
              <Key>repo/pending</Key><UploadId>upload-private-id</UploadId>
              <Part><PartNumber>1</PartNumber><Size>13</Size></Part>
              <IsTruncated>true</IsTruncated><NextPartNumberMarker>1</NextPartNumberMarker>
            </ListPartsResult>
        """)),
        (200, _xml("""
            <ListPartsResult>
              <Key>repo/pending</Key><UploadId>upload-private-id</UploadId>
              <PartNumberMarker>1</PartNumberMarker>
              <Part><PartNumber>2</PartNumber><Size>17</Size></Part>
              <IsTruncated>false</IsTruncated>
            </ListPartsResult>
        """)),
    ]
    adapter, transport = _adapter(responses)

    snapshot = adapter.read(_request())

    assert snapshot.versioning_status == "enabled"
    assert snapshot.object_count == 2
    assert snapshot.current_object_bytes == 18
    assert snapshot.version_count == 3
    assert snapshot.version_bytes == 23
    assert snapshot.delete_marker_count == 1
    assert snapshot.multipart_upload_count == 1
    assert snapshot.multipart_part_count == 2
    assert snapshot.multipart_bytes == 30
    assert snapshot.accounted_bytes == 53
    assert snapshot.request_count == 6
    assert transport.responses == []
    assert "prefix=repo%2F" in transport.calls[1][1]
    assert "key-marker=repo%2Fa" in transport.calls[2][1]
    assert "uploadId=upload-private-id" in transport.calls[4][1]
    assert "part-number-marker=1" in transport.calls[5][1]

    first_headers = transport.calls[0][2]
    assert first_headers["Host"] == "s3.example.test:9443"
    assert first_headers["x-amz-date"] == "20260720T030405Z"
    assert "Credential=inventory-access/20260720/us-east-1/s3/aws4_request" in first_headers["Authorization"]
    assert first_headers["Authorization"].endswith(
        "Signature=fde4fc824f9320b31af8121f69384b0119310143ae70396123f66f0ddc61f0e8"
    )
    assert "inventory-secret" not in repr(transport.calls)


@pytest.mark.parametrize(
    "changes",
    (
        {"plugin_id": ""},
        {"egress": ""},
        {"bucket": "Bad_Bucket"},
        {"region": "bad region"},
        {"secret_ref": "plugin-secret://other-plugin/storage/inventory"},
        {"prefix": "bad\nkey"},
        {"max_pages": 65},
        {"max_items": 0},
    ),
)
def test_inventory_request_rejects_invalid_inputs(changes):
    """验证清单请求拒绝空标识、非法桶名/区域、跨插件引用与越界上限。"""
    with pytest.raises((TypeError, ValueError)):
        _request(**changes)


def test_inventory_request_repr_does_not_expose_prefix():
    """验证请求 repr 不暴露前缀路径与凭据明文。"""
    request = _request(prefix="tenant/private/repository")

    assert "tenant/private/repository" not in repr(request)
    assert "inventory-secret" not in repr(request)


def test_inventory_rejects_non_advancing_version_cursor():
    """验证版本游标不前进时按协议错误终止，避免无限翻页。"""
    responses = [
        (200, _xml("<VersioningConfiguration/>")),
        (200, _xml("""
          <ListVersionsResult><IsTruncated>true</IsTruncated>
            <NextKeyMarker>repo/a</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker>
          </ListVersionsResult>
        """)),
        (200, _xml("""
          <ListVersionsResult><KeyMarker>repo/a</KeyMarker><VersionIdMarker>v1</VersionIdMarker>
            <IsTruncated>true</IsTruncated>
            <NextKeyMarker>repo/a</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker>
          </ListVersionsResult>
        """)),
    ]
    adapter, _transport = _adapter(responses)

    with pytest.raises(S3InventoryProtocolError, match="s3_cursor_invalid"):
        adapter.read(_request())


def test_inventory_enforces_total_request_budget_without_partial_result():
    """验证请求预算耗尽时直接报错，不返回部分统计结果。"""
    adapter, _transport = _adapter([
        (200, _xml("<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")),
    ])

    with pytest.raises(S3InventoryLimitError, match="s3_request_limit_exceeded"):
        adapter.read(_request(max_pages=1))


def test_plugin_service_uses_exact_permission_and_s3_inventory_capability():
    """验证 SDK 包装器要求精确权限，通配权限不放行。"""
    host = FakeHost(plugin_id="sample-plugin").grant("plugin.s3.inventory.read")
    service = PluginService("sample-plugin")
    service.set_context(host.context())

    service.host_read_s3_inventory(
        egress="s3_inventory",
        bucket="gitea-data",
        region="us-east-1",
        secret_ref="plugin-secret://sample-plugin/storage/inventory",
        prefix="repo/",
    )

    operation, args, _kwargs = host.gateway.calls[-1]
    assert operation == "s3_inventory.read"
    assert args[0].plugin_id == "sample-plugin"

    denied = PluginService("sample-plugin")
    denied.set_context(FakeHost(plugin_id="sample-plugin").grant("plugin.*").context())
    with pytest.raises(PermissionError, match="plugin.s3.inventory.read"):
        denied.host_read_s3_inventory(
            egress="s3_inventory",
            bucket="gitea-data",
            region="us-east-1",
            secret_ref="plugin-secret://sample-plugin/storage/inventory",
        )


def test_runtime_gateway_binds_s3_inventory_to_declared_egress():
    """验证运行时网关把清单读取绑定到清单声明的网络出口。"""
    manifest = {
        "network": {
            "egress": [{
                "name": "s3_inventory",
                "url": "https://s3.example.test",
                "schemes": ["https"],
                "hosts": ["s3.example.test"],
                "methods": ["GET"],
            }],
        },
    }
    permissions = ["plugin.s3.inventory.read"]
    capabilities = build_runtime_capability_set("sample-plugin", manifest, permissions)
    context = SimpleNamespace(
        capability_set=capabilities,
        permissions=permissions,
        has_permission=capabilities.has_permission,
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-plugin", context=context),
        manifest,
    )

    with patch.object(
        S3InventoryPortAdapter,
        "read",
        return_value={"accounted_bytes": 42},
    ) as read_call:
        result = gateway.call("s3_inventory.read", _request())

    assert result == {"accounted_bytes": 42}
    assert read_call.call_args.args[0].plugin_id == "sample-plugin"


def test_runtime_gateway_rejects_wildcard_and_undeclared_egress():
    """验证通配权限与未声明网络出口的调用均被拒绝。"""
    wildcard_context = SimpleNamespace(
        capability_set=build_runtime_capability_set("sample-plugin", {}, ["plugin.*"]),
        permissions=["plugin.*"],
        has_permission=lambda _permission: True,
    )
    wildcard_gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-plugin", context=wildcard_context),
        {},
    )
    with pytest.raises(PermissionError, match="显式权限"):
        wildcard_gateway.call("s3_inventory.read", _request())

    permissions = ["plugin.s3.inventory.read"]
    capability_set = build_runtime_capability_set("sample-plugin", {}, permissions)
    denied_gateway = PluginCapabilityGateway(
        SimpleNamespace(
            plugin_id="sample-plugin",
            context=SimpleNamespace(
                capability_set=capability_set,
                permissions=permissions,
                has_permission=capability_set.has_permission,
            ),
        ),
        {},
    )
    with pytest.raises(PermissionError, match="未声明网络出口"):
        denied_gateway.call("s3_inventory.read", _request())
