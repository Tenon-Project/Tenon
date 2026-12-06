from __future__ import annotations

import io
import stat
import tarfile
import warnings
import zipfile
from unittest.mock import patch

import pytest

from src.apps.plugin.core.external_archive_import_adapter import (
    DownloadedArchive,
    ExternalArchiveImportError,
    ExternalArchiveImportPortAdapter,
    PolicyStreamingDownloader,
)
from src.apps.plugin.ports.external_archive_import import (
    ExternalArchiveResultVerification,
    ExternalArchiveImportRequest,
    ExternalArchiveLeaseRequest,
)


class _Downloader:
    def __init__(self, content: bytes):
        self.content = content

    def get(self, url: str, *, egress: str, authorization_header: str = ""):
        return self.content


class _SecretPort:
    def resolve(self, request):
        return type("ResolvedSecret", (), {
            "plugin_id": request.plugin_id,
            "namespace": request.namespace,
            "key": request.key,
            "value": "sensitive-token",
        })()


class _Storage:
    def __init__(self, *, fail_write: bool = False):
        self.fail_write = fail_write

    def head(self, key: str):
        return None

    def write(self, key: str, data: bytes, *, content_type: str):
        if self.fail_write:
            raise RuntimeError("sensitive backend detail")
        return {"key": key}


def _archive(member_name: str) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(member_name, b"x")
    return output.getvalue()


def _adapter(tmp_path, content: bytes, *, storage=None, secret_port=None):
    return ExternalArchiveImportPortAdapter(
        downloader=_Downloader(content),
        storage=storage or _Storage(),
        secret_port=secret_port,
        signing_key=b"test-signing-key",
        temp_root=tmp_path,
        clock=lambda: 1_000,
    )


def _lease(adapter):
    return adapter.issue_lease(ExternalArchiveLeaseRequest(
        issuer_plugin_id="dataset-owner",
        caller_plugin_id="sample-connector",
        target_plugin_id="dataset-owner",
        project_id="project-p1",
        egress="private_api",
        target_prefix="cas",
        expires_at=2_000,
        max_archive_bytes=1024,
        max_files=5,
        max_single_file_bytes=100,
        max_uncompressed_bytes=200,
        max_compression_ratio=20.0,
    ))


def test_import_receipt_binds_actual_bytes_scope_and_survives_adapter_restart(tmp_path):
    import dataclasses
    import hashlib
    import json
    adapter = _adapter(tmp_path, _archive('images/a.txt'))
    lease = _lease(adapter)
    imported = adapter.import_archive(ExternalArchiveImportRequest(caller_plugin_id='sample-connector',
        lease_token=lease.token, download_url='https://example.test/archive.zip'))
    def digest(value):
        return hashlib.sha256(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
    request = ExternalArchiveResultVerification(target_plugin_id='dataset-owner',
        caller_plugin_id='sample-connector', project_id='project-p1', lease_id=lease.lease_id,
        receipt=imported.receipt,
        entries_digest=digest([[item.path, item.sha256, item.size_bytes, item.object_key] for item in imported.entries]),
        created_hashes_digest=digest(sorted(imported.created_blob_hashes)))
    assert _adapter(tmp_path, b'').verify_result(request) is True
    for change in ({'target_plugin_id': 'other'}, {'caller_plugin_id': 'other'},
        {'project_id': 'other'}, {'lease_id': 'other'}, {'entries_digest': 'a' * 64},
        {'created_hashes_digest': 'b' * 64}, {'receipt': lease.token}):
        with pytest.raises(PermissionError):
            adapter.verify_result(dataclasses.replace(request, **change))
    adapter._clock = lambda: 2001
    assert adapter.verify_result(request) is True


@pytest.mark.parametrize("member_name", ("../escape.txt", "/absolute.txt", "a/../../b.txt"))
def test_archive_rejects_path_traversal(member_name, tmp_path):
    adapter = _adapter(tmp_path, _archive(member_name))
    lease = _lease(adapter)

    with pytest.raises(ExternalArchiveImportError, match="unsafe_archive_path"):
        adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="sample-connector",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.zip",
        ))

    assert list(tmp_path.iterdir()) == []


def test_archive_rejects_zip_symlink(tmp_path):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        info = zipfile.ZipInfo("data/link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "../../secret")
    adapter = _adapter(tmp_path, output.getvalue())
    lease = _lease(adapter)

    with pytest.raises(ExternalArchiveImportError, match="archive_link_not_allowed"):
        adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="sample-connector",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.zip",
        ))


def test_archive_rejects_duplicate_normalized_path(tmp_path):
    output = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("data/a.txt", b"one")
            archive.writestr("data/a.txt", b"two")
    adapter = _adapter(tmp_path, output.getvalue())
    lease = _lease(adapter)

    with pytest.raises(ExternalArchiveImportError, match="duplicate_archive_path"):
        adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="sample-connector",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.zip",
        ))


def test_archive_cleanup_removes_tempfile_when_storage_write_fails(tmp_path):
    adapter = _adapter(
        tmp_path,
        _archive("data/a.txt"),
        storage=_Storage(fail_write=True),
    )
    lease = _lease(adapter)

    with pytest.raises(ExternalArchiveImportError, match="storage_write_failed") as exc:
        adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="sample-connector",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.zip?signature=private",
        ))

    assert "signature=private" not in str(exc.value)
    assert "sensitive backend detail" not in str(exc.value)
    assert list(tmp_path.iterdir()) == []


def test_archive_rejects_tar_link(tmp_path):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        info = tarfile.TarInfo("data/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../secret"
        archive.addfile(info)
    adapter = _adapter(tmp_path, output.getvalue())
    lease = _lease(adapter)

    with pytest.raises(ExternalArchiveImportError, match="archive_link_not_allowed"):
        adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="sample-connector",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.tar.gz",
        ))


@pytest.mark.parametrize(
    "secret_ref, error_code",
    (
        (
            "plugin-secret://other-plugin/project-project-p1/connection-1",
            "archive_secret_owner_mismatch",
        ),
        (
            "plugin-secret://sample-connector/project-other/connection-1",
            "archive_secret_project_mismatch",
        ),
    ),
)
def test_authenticated_archive_rejects_cross_owner_or_project_secret(
    secret_ref,
    error_code,
    tmp_path,
):
    adapter = _adapter(
        tmp_path,
        _archive("data/a.txt"),
        secret_port=_SecretPort(),
    )
    lease = _lease(adapter)

    with pytest.raises(PermissionError, match=error_code) as exc:
        adapter.import_archive(ExternalArchiveImportRequest(
            caller_plugin_id="sample-connector",
            lease_token=lease.token,
            download_url="https://service.example/export/archive.zip",
            secret_ref=secret_ref,
            authorization_scheme="Token",
        ))

    assert "sensitive-token" not in str(exc.value)


def test_authenticated_archive_rejects_cross_origin_redirect():
    class _RedirectResponse:
        status_code = 302
        is_redirect = True
        is_permanent_redirect = False
        headers = {"Location": "https://other.example/archive.zip"}

        def close(self):
            return None

    class _Session:
        def __init__(self):
            self.calls = []

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, dict(kwargs.get("headers") or {})))
            return _RedirectResponse()

    session = _Session()
    with patch("src.apps.plugin.core.network_policy.validate_url", lambda *args: None):
        downloader = PolicyStreamingDownloader(
            egress_resolver=lambda _name: {
                "name": "private_api",
                "schemes": ["https"],
                "hosts": ["service.example", "other.example"],
                "methods": ["GET"],
                "timeout_seconds": 5,
                "max_response_bytes": 1024,
            },
            session_factory=lambda: session,
        )

        with pytest.raises(
            ExternalArchiveImportError,
            match="archive_authenticated_redirect_cross_origin",
        ):
            downloader.get(
                "https://service.example/archive.zip",
                egress="private_api",
                authorization_header="Token sensitive-token",
            )

    assert session.calls == [(
        "GET",
        "https://service.example/archive.zip",
        {"Authorization": "Token sensitive-token"},
    )]


def test_policy_downloader_returns_stream_with_declared_response_limit():
    class _SuccessResponse:
        status_code = 200
        is_redirect = False
        is_permanent_redirect = False

        def iter_content(self, chunk_size):
            return (b"archive",)

        def close(self):
            return None

    class _Session:
        def request(self, method, url, **kwargs):
            return _SuccessResponse()

    with patch("src.apps.plugin.core.network_policy.validate_url", lambda *args: None):
        downloader = PolicyStreamingDownloader(
            egress_resolver=lambda _name: {
                "name": "private_api",
                "schemes": ["https"],
                "hosts": ["service.example"],
                "methods": ["GET"],
                "timeout_seconds": 5,
                "max_response_bytes": 1024,
            },
            session_factory=_Session,
        )

        downloaded = downloader.get(
            "https://service.example/archive.zip",
            egress="private_api",
        )

    assert isinstance(downloaded, DownloadedArchive)
    assert downloaded.max_response_bytes == 1024
    assert tuple(downloaded.stream.iter_content(chunk_size=1024)) == (b"archive",)
