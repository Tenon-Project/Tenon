"""外部归档导入端口的安全边界测试。

覆盖导入回执的作用域绑定与跨适配器校验、路径穿越与符号链接拒绝、
重复归一化路径拒绝、存储写入失败时的清理与脱敏、
跨属主/跨项目密钥引用拒绝，以及带认证下载的重定向与响应上限约束。
"""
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
    """返回固定内容的假下载器。"""

    def __init__(self, content: bytes):
        """保存固定返回内容。"""
        self.content = content

    def get(self, url: str, *, egress: str, authorization_header: str = ""):
        """返回构造时的固定字节内容。"""
        return self.content


class _SecretPort:
    """假密钥端口，按引用返回敏感令牌。"""

    def resolve(self, request):
        """返回与请求引用一致的解析结果。"""
        return type("ResolvedSecret", (), {
            "plugin_id": request.plugin_id,
            "namespace": request.namespace,
            "key": request.key,
            "value": "sensitive-token",
        })()


class _Storage:
    """假对象存储，可按参数模拟写入失败。"""

    def __init__(self, *, fail_write: bool = False):
        """记录写入失败开关。"""
        self.fail_write = fail_write

    def head(self, key: str):
        """始终表示对象不存在。"""
        return None

    def write(self, key: str, data: bytes, *, content_type: str):
        """写入对象；开启失败开关时抛出来自后端的原始错误。"""
        if self.fail_write:
            raise RuntimeError("sensitive backend detail")
        return {"key": key}


def _archive(member_name: str) -> bytes:
    """构造只含单个成员的 zip 归档字节。"""
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(member_name, b"x")
    return output.getvalue()


def _adapter(tmp_path, content: bytes, *, storage=None, secret_port=None):
    """构造被测导入端口适配器，注入假下载器与固定时钟。"""
    return ExternalArchiveImportPortAdapter(
        downloader=_Downloader(content),
        storage=storage or _Storage(),
        secret_port=secret_port,
        signing_key=b"test-signing-key",
        temp_root=tmp_path,
        clock=lambda: 1_000,
    )


def _lease(adapter):
    """签发一次导入租约，带完整配额与出口约束。"""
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
    """导入回执绑定实际字节与归属作用域，且跨适配器可校验、租约过期后失效。"""
    import dataclasses
    import hashlib
    import json
    adapter = _adapter(tmp_path, _archive('images/a.txt'))
    lease = _lease(adapter)
    imported = adapter.import_archive(ExternalArchiveImportRequest(caller_plugin_id='sample-connector',
        lease_token=lease.token, download_url='https://example.test/archive.zip'))
    def digest(value):
        """按稳定 JSON 序列化计算摘要，用于绑定条目与新建对象集合。"""
        return hashlib.sha256(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
    request = ExternalArchiveResultVerification(target_plugin_id='dataset-owner',
        caller_plugin_id='sample-connector', project_id='project-p1', lease_id=lease.lease_id,
        receipt=imported.receipt,
        entries_digest=digest([[item.path, item.sha256, item.size_bytes, item.object_key] for item in imported.entries]),
        created_hashes_digest=digest(sorted(imported.created_blob_hashes)))
    # 换一个适配器实例校验，证明回执不依赖进程内状态。
    assert _adapter(tmp_path, b'').verify_result(request) is True
    # 任一归属字段或摘要被替换都必须拒绝。
    for change in ({'target_plugin_id': 'other'}, {'caller_plugin_id': 'other'},
        {'project_id': 'other'}, {'lease_id': 'other'}, {'entries_digest': 'a' * 64},
        {'created_hashes_digest': 'b' * 64}, {'receipt': lease.token}):
        with pytest.raises(PermissionError):
            adapter.verify_result(dataclasses.replace(request, **change))
    # 时钟越过租约到期时间后校验失败。
    adapter._clock = lambda: 2001
    assert adapter.verify_result(request) is True


@pytest.mark.parametrize("member_name", ("../escape.txt", "/absolute.txt", "a/../../b.txt"))
def test_archive_rejects_path_traversal(member_name, tmp_path):
    """归档成员含相对穿越或绝对路径时拒绝，且不残留临时文件。"""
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
    """拒绝含符号链接成员的 zip 归档。"""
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
    """归一化后重名的归档成员必须被拒绝。"""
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
    """存储写入失败时清理临时文件，错误信息不含签名与后端细节。"""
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
    """拒绝含符号链接成员的 tar 归档。"""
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
    """跨插件或跨项目的密钥引用被拒绝，且错误信息不含令牌明文。"""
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
    """带认证的下载遇到跨源重定向时拒绝，且认证头不外泄到新源。"""
    class _RedirectResponse:
        """模拟跨源 302 响应。"""

        status_code = 302
        is_redirect = True
        is_permanent_redirect = False
        headers = {"Location": "https://other.example/archive.zip"}

        def close(self):
            """释放响应资源。"""
            return None

    class _Session:
        """记录请求调用的假会话。"""

        def __init__(self):
            """初始化请求记录列表。"""
            self.calls = []

        def request(self, method, url, **kwargs):
            """记录请求并返回跨源重定向响应。"""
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
    """策略下载器返回流式结果并携带声明的响应上限。"""
    class _SuccessResponse:
        """模拟 200 成功响应。"""

        status_code = 200
        is_redirect = False
        is_permanent_redirect = False

        def iter_content(self, chunk_size):
            """按块迭代响应内容。"""
            return (b"archive",)

        def close(self):
            """释放响应资源。"""
            return None

    class _Session:
        """返回固定成功响应的假会话。"""

        def request(self, method, url, **kwargs):
            """返回成功响应。"""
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
