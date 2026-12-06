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
    def __init__(self, content: bytes):
        self.content = content
        self.calls = []

    def get(self, url: str, *, egress: str, authorization_header: str = ""):
        self.calls.append((url, egress, authorization_header))
        return self.content


class _SecretPort:
    def __init__(self, value: str = "secret-token"):
        self.value = value
        self.requests = []

    def resolve(self, request):
        self.requests.append(request)
        return SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            value=self.value,
        )


class _MemoryStorage:
    def __init__(self):
        self.objects = {}
        self.write_count = 0

    def head(self, key: str):
        return {"size_bytes": len(self.objects[key])} if key in self.objects else None

    def write(self, key: str, data: bytes, *, content_type: str):
        self.write_count += 1
        self.objects[key] = bytes(data)
        return {"key": key, "size_bytes": len(data), "content_type": content_type}


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return output.getvalue()


def _lease_request(**changes) -> ExternalArchiveLeaseRequest:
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
    with pytest.raises(ValueError):
        _lease_request(**changes)


def test_plugin_service_external_archive_wrappers_use_separate_permissions():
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
