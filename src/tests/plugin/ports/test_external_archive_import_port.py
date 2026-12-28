"""外部归档导入端口的租约绑定、内容去重与权限分离测试。"""

from __future__ import annotations

import io
import zipfile
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.apps.plugin.core.external_archive_import_adapter import ExternalArchiveImportPortAdapter
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.ports.external_archive_import import (
    ExternalArchiveImportRequest,
    ExternalArchiveLeaseRequest,
)
from src.plugin_sdk.service import PluginService
from src.plugin_sdk.testing.fake_host import FakeHost


class _BytesDownloader:
    """记录下载参数的假下载器，返回固定字节内容。"""

    def __init__(self, content: bytes):
        """绑定预置内容与调用记录列表。"""
        self.content = content
        self.calls = []

    def get(self, url: str, *, egress: str, authorization_header: str = ""):
        """记录一次下载请求并返回预置内容。"""
        self.calls.append((url, egress, authorization_header))
        return self.content


class _SecretPort:
    """记录解析请求的假 Secret 端口，返回固定明文值。"""

    def __init__(self, value: str = "secret-token"):
        """绑定固定值与请求记录列表。"""
        self.value = value
        self.requests = []

    def resolve(self, request):
        """记录一次 secret 解析请求并按请求上下文回显结果。"""
        self.requests.append(request)
        return SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            value=self.value,
        )


class _MemoryStorage:
    """基于字典的内存对象存储，用于统计实际写入次数。"""

    def __init__(self):
        """初始化对象存储与写入计数。"""
        self.objects = {}
        self.write_count = 0

    def head(self, key: str):
        """返回对象的字节大小元信息，不存在时返回 None。"""
        return {"size_bytes": len(self.objects[key])} if key in self.objects else None

    def write(self, key: str, data: bytes, *, content_type: str):
        """写入对象并累加写入计数。"""
        self.write_count += 1
        self.objects[key] = bytes(data)
        return {"key": key, "size_bytes": len(data), "content_type": content_type}


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    """把给定的文件名到内容的映射打包为 ZIP 字节流。"""
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return output.getvalue()


def _lease_request(**changes) -> ExternalArchiveLeaseRequest:
    """构造一份字段合法的归档租约申请，可通过关键字参数覆盖默认值。"""
    values = {
        "issuer_plugin_id": "dataset-owner",
        "caller_plugin_id": "sample-connector",
        "target_plugin_id": "dataset-owner",
        "project_id": "project-p1",
        "egress": "private_api",
        "target_prefix": "cas",
        "expires_at": 2_000,
        "max_archive_bytes": 1024 * 1024,
        "max_files": 10,
        "max_single_file_bytes": 1024,
        "max_uncompressed_bytes": 4096,
        "max_compression_ratio": 100.0,
    }
    values.update(changes)
    return ExternalArchiveLeaseRequest(**values)


def test_external_archive_import_writes_each_content_hash_once(tmp_path):
    """验证相同内容只写一次对象存储，且临时目录在用例结束后被清理。"""
    archive_bytes = _zip_bytes({"data/a.txt": b"same", "data/b.txt": b"same"})
    storage = _MemoryStorage()
    adapter = ExternalArchiveImportPortAdapter(
        downloader=_BytesDownloader(archive_bytes),
        storage=storage,
        signing_key=b"test-signing-key",
        temp_root=tmp_path,
        clock=lambda: 1_000,
    )
    lease = adapter.issue_lease(_lease_request())
    request = ExternalArchiveImportRequest(
        caller_plugin_id="sample-connector",
        lease_token=lease.token,
        download_url="https://service.example/export/archive.zip",
    )

    first = adapter.import_archive(request)
    second_lease = adapter.issue_lease(_lease_request())
    second = adapter.import_archive(ExternalArchiveImportRequest(
        caller_plugin_id="sample-connector",
        lease_token=second_lease.token,
        download_url="https://service.example/export/archive.zip",
    ))

    assert first.content_hash == second.content_hash
    assert [entry.path for entry in first.entries] == ["data/a.txt", "data/b.txt"]
    assert first.entries[0].object_key == first.entries[1].object_key
    assert storage.write_count == 1
    assert list(tmp_path.iterdir()) == []


def test_external_archive_import_injects_caller_project_secret(tmp_path):
    """验证按调用方项目命名空间注入 Secret 构造认证头，命名空间不被篡改。"""
    downloader = _BytesDownloader(_zip_bytes({"data/a.txt": b"x"}))
    secret_port = _SecretPort()
    adapter = ExternalArchiveImportPortAdapter(
        downloader=downloader,
        storage=_MemoryStorage(),
        secret_port=secret_port,
        signing_key=b"test-signing-key",
        temp_root=tmp_path,
        clock=lambda: 1_000,
    )
    lease = adapter.issue_lease(_lease_request())

    adapter.import_archive(ExternalArchiveImportRequest(
        caller_plugin_id="sample-connector",
        lease_token=lease.token,
        download_url="https://service.example/export/archive.zip",
        secret_ref="plugin-secret://sample-connector/project-project-p1/connection-1",
        authorization_scheme="Token",
    ))

    assert downloader.calls == [(
        "https://service.example/export/archive.zip",
        "private_api",
        "Token secret-token",
    )]
    assert secret_port.requests[0].plugin_id == "sample-connector"
    assert secret_port.requests[0].namespace == "project-project-p1"


def test_external_archive_lease_binds_caller_and_expiry(tmp_path):
    """验证租约绑定调用方插件并受有效期约束，错调用方或过期均被拒绝。"""
    adapter = ExternalArchiveImportPortAdapter(
        downloader=_BytesDownloader(_zip_bytes({"a.txt": b"x"})),
        storage=_MemoryStorage(),
        signing_key=b"test-signing-key",
        temp_root=tmp_path,
        clock=lambda: 1_000,
    )
    lease = adapter.issue_lease(_lease_request())

    with pytest.raises(PermissionError, match="lease_caller_mismatch"):
        adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="other-plugin",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.zip",
        ))

    expired_adapter = ExternalArchiveImportPortAdapter(
        downloader=_BytesDownloader(_zip_bytes({"a.txt": b"x"})),
        storage=_MemoryStorage(),
        signing_key=b"test-signing-key",
        temp_root=tmp_path,
        clock=lambda: 3_000,
    )
    with pytest.raises(PermissionError, match="lease_expired"):
        expired_adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="sample-connector",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.zip",
        ))


@pytest.mark.parametrize(
    "changes",
    (
        {"caller_plugin_id": ""},
        {"target_prefix": "../escape"},
        {"expires_at": 0},
        {"max_archive_bytes": -1},
        {"max_files": 0},
        {"max_compression_ratio": 0},
    ),
)
def test_external_archive_lease_request_rejects_invalid_inputs(changes):
    """验证租约申请拒绝空调用方、前缀穿越、非正数上限等非法入参。"""
    with pytest.raises(ValueError):
        _lease_request(**changes)


def test_plugin_service_external_archive_wrappers_use_separate_permissions():
    """验证签发租约与导入归档由不同权限分别门控，且导入只接受本插件的 secret 引用。"""
    host = FakeHost(plugin_id="dataset-owner").grant(
        "plugin.external_archive.lease.issue",
        "plugin.external_archive.import",
    )
    service = PluginService("dataset-owner")
    service.set_context(host.context())

    lease = service.host_issue_external_archive_lease(
        caller_plugin_id="sample-connector",
        project_id="project-p1",
        egress="private_api",
        target_prefix="cas",
        expires_at=2_000,
        max_archive_bytes=1024,
        max_files=5,
        max_single_file_bytes=100,
        max_uncompressed_bytes=200,
        max_compression_ratio=20.0,
    )
    assert lease["caller_plugin_id"] == "sample-connector"
    assert host.gateway.calls[-1][0] == "external_archive.lease.issue"

    caller_host = FakeHost(plugin_id="sample-connector").grant(
        "plugin.external_archive.import"
    )
    caller = PluginService("sample-connector")
    caller.set_context(caller_host.context())
    caller.host_import_external_archive(
        lease_token="signed-lease-token",
        download_url="https://service.example/export/archive.zip",
        secret_ref="plugin-secret://sample-connector/project-project-p1/connection-1",
        authorization_scheme="Token",
    )
    assert caller_host.gateway.calls[-1][0] == "external_archive.import"
    import_request = caller_host.gateway.calls[-1][1][0]
    assert import_request.secret_ref.startswith("plugin-secret://sample-connector/")
    assert import_request.authorization_scheme == "Token"


def test_runtime_gateway_binds_archive_issue_and_import_to_current_plugin():
    """验证运行时网关把租约签发与归档导入绑定到当前插件身份。"""
    permissions = {
        "plugin.external_archive.lease.issue",
        "plugin.external_archive.import",
    }
    context = SimpleNamespace(
        permissions=permissions,
        capability_set=None,
        has_permission=lambda permission: permission in permissions,
    )
    plugin = SimpleNamespace(plugin_id="dataset-owner", context=context)
    gateway = PluginCapabilityGateway(plugin, {})
    adapter = MagicMock()
    adapter.issue_lease.return_value = {"token": "signed"}
    adapter.import_archive.return_value = {"content_hash": "a" * 64}
    gateway._external_archive_port_instance = adapter
    lease_request = _lease_request(caller_plugin_id="dataset-owner")

    assert gateway.call(
        "external_archive.lease.issue",
        lease_request,
    ) == {"token": "signed"}
    import_request = ExternalArchiveImportRequest(
        caller_plugin_id="dataset-owner",
        lease_token="signed",
        download_url="https://service.example/export/archive.zip",
    )
    assert gateway.call(
        "external_archive.import",
        import_request,
    ) == {"content_hash": "a" * 64}
