"""安全下载、检查并将归档成员写入目标插件单份 CAS。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import stat
import tarfile
import tempfile
import time
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

from src.apps.plugin.ports.external_archive_import import (
    ExternalArchiveImportRequest,
    ExternalArchiveImportResult,
    ExternalArchiveResultVerification,
    ExternalArchiveLease,
    ExternalArchiveLeaseRequest,
    ImportedTreeEntry,
)


class ExternalArchiveImportError(RuntimeError):
    """只暴露稳定错误码，避免 URL、Token 或归档内容进入异常。"""


@dataclass(frozen=True)
class DownloadedArchive:
    """受策略约束的归档下载流。"""

    stream: object
    max_response_bytes: int


class PolicyStreamingDownloader:
    """按命名出口逐跳校验 URL/DNS，并返回受控流式响应。"""

    def __init__(self, *, egress_resolver, setting_reader=None, session_factory=None):
        """保存出口解析器、设置读取器与会话工厂依赖。

        Args:
            egress_resolver: 按名称解析出口策略定义的回调。
            setting_reader: 可选的系统设置读取器。
            session_factory: 可选的 requests 会话工厂。
        """
        self._egress_resolver = egress_resolver
        self._setting_reader = setting_reader
        self._session_factory = session_factory

    def get(self, url: str, *, egress: str, authorization_header: str = ""):
        """按出口策略逐跳校验并下载 URL，返回受控流式响应。

        Args:
            url: 待下载的归档 URL。
            egress: 出口策略名称，必须已声明。
            authorization_header: 可选的 Authorization 请求头。

        Returns:
            携带响应流与响应体上限的 DownloadedArchive。

        Raises:
            PermissionError: 出口未声明。
            ExternalArchiveImportError: 重定向非法/跨源携带凭据、HTTP 状态异常或重定向超限。
        """
        import requests
        from src.apps.plugin.core.network_policy import (
            MAX_REDIRECTS,
            policy_from_egress,
            validate_url,
        )

        definition = self._egress_resolver(str(egress or "").strip())
        if definition is None:
            raise PermissionError("archive_egress_not_declared")
        policy = policy_from_egress(definition)
        session = self._session_factory() if self._session_factory else requests.Session()
        current_url = str(url or "").strip()
        initial_origin = self._origin(current_url)
        for _redirect_index in range(MAX_REDIRECTS + 1):
            validate_url("GET", current_url, policy)
            headers = {"Authorization": authorization_header} if authorization_header else {}
            response = session.request(
                "GET",
                current_url,
                headers=headers,
                timeout=policy.timeout_seconds,
                allow_redirects=False,
                stream=True,
            )
            is_redirect = bool(
                response.is_redirect
                or response.is_permanent_redirect
            )
            if is_redirect:
                location = response.headers.get("Location")
                response.close()
                if not location:
                    raise ExternalArchiveImportError("archive_redirect_invalid")
                current_url = requests.compat.urljoin(current_url, location)
                if authorization_header and self._origin(current_url) != initial_origin:
                    raise ExternalArchiveImportError("archive_authenticated_redirect_cross_origin")
                continue
            status_code = int(response.status_code or 0)
            if status_code < 200 or status_code >= 300:
                response.close()
                raise ExternalArchiveImportError("archive_download_http_error")
            return DownloadedArchive(
                stream=response,
                max_response_bytes=int(policy.max_response_bytes),
            )
        raise ExternalArchiveImportError("archive_redirect_limit_exceeded")

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        """解析 URL 的协议、主机与端口（含默认端口补全）。

        Args:
            url: 待解析的 URL 字符串。

        Returns:
            (协议, 主机名, 端口) 三元组。

        Raises:
            ExternalArchiveImportError: URL 端口非法。
        """
        parsed = urlsplit(str(url or ""))
        default_port = 443 if parsed.scheme.lower() == "https" else 80
        try:
            port = parsed.port or default_port
        except ValueError as exc:
            raise ExternalArchiveImportError("archive_url_invalid") from exc
        return parsed.scheme.lower(), str(parsed.hostname or "").lower(), port


def _b64encode(value: bytes) -> str:
    """Base64 urlsafe 编码并去除末尾填充。"""
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    """Base64 urlsafe 解码并自动补齐填充位。"""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _safe_member_path(raw_path: str) -> str:
    """校验归档成员路径安全，拒绝绝对路径与穿越。

    Args:
        raw_path: 归档内成员的原始路径字符串。

    Returns:
        规范化后的 POSIX 风格相对路径。

    Raises:
        ExternalArchiveImportError: 路径为空、绝对路径、包含 ``..`` 或空路径段。
    """
    normalized = str(raw_path or "").replace("\\", "/")
    path = PurePosixPath(normalized)
    if (
        not normalized
        or normalized.startswith("/")
        or path.is_absolute()
        or ".." in path.parts
        or any(not part or part == "." for part in path.parts)
    ):
        raise ExternalArchiveImportError("unsafe_archive_path")
    return path.as_posix()


class _LeaseCodec:
    """基于 HMAC-SHA256 的租约令牌编解码器。"""

    def __init__(self, signing_key: bytes):
        """校验并保存签名密钥。

        Args:
            signing_key: 至少 8 字节的 HMAC 签名密钥。

        Raises:
            ValueError: 密钥不是 bytes 或长度不足 8 字节。
        """
        if not isinstance(signing_key, bytes) or len(signing_key) < 8:
            raise ValueError("signing_key 至少需要 8 字节")
        self._key = signing_key

    def encode(self, payload: dict[str, object]) -> str:
        """把载荷编码为「base64 载荷.base64 签名」格式令牌。"""
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._key, body, hashlib.sha256).digest()
        return f"{_b64encode(body)}.{_b64encode(signature)}"

    def decode(self, token: str) -> dict[str, object]:
        """解码并验签令牌，返回载荷字典。

        Args:
            token: 由 encode 生成的令牌字符串。

        Returns:
            验签通过的载荷字典。

        Raises:
            PermissionError: 令牌格式非法、签名不匹配或载荷不是字典。
        """
        try:
            body_part, signature_part = token.split(".", 1)
            body = _b64decode(body_part)
            signature = _b64decode(signature_part)
        except Exception as exc:
            raise PermissionError("lease_invalid") from exc
        expected = hmac.new(self._key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise PermissionError("lease_invalid")
        try:
            payload = json.loads(body)
        except Exception as exc:
            raise PermissionError("lease_invalid") from exc
        if not isinstance(payload, dict):
            raise PermissionError("lease_invalid")
        return payload


class ExternalArchiveImportPortAdapter:
    """外部归档导入 Port 适配器：租约签发、受控下载、CAS 写入与回执。"""

    def __init__(
        self,
        *,
        downloader,
        storage,
        signing_key: bytes,
        clock,
        secret_port=None,
        temp_root: str | os.PathLike[str] | None = None,
    ):
        """组装下载器、对象存储、签名密钥、时钟与 Secret 端口依赖。

        Args:
            downloader: 受策略约束的归档下载器。
            storage: 对象存储写入端口。
            signing_key: 租约与回执签名的根密钥。
            clock: 返回当前 Unix 时间戳的时钟。
            secret_port: 可选的 Secret 解析端口，用于下载凭据。
            temp_root: 可选的临时文件目录。
        """
        self._downloader = downloader
        self._storage = storage
        self._secret_port = secret_port
        self._codec = _LeaseCodec(signing_key)
        self._result_codec = _LeaseCodec(hmac.new(signing_key, b'external-archive-result-v1', hashlib.sha256).digest())
        self._temp_root = Path(temp_root) if temp_root is not None else None
        self._clock = clock
        self._consumed_lease_ids: set[str] = set()

    def verify_result(self, request: ExternalArchiveResultVerification) -> bool:
        """验签导入回执并核对载荷字段与本次验证请求一致。

        Args:
            request: 携带回执与期望字段的验证请求。

        Returns:
            验签与核对全部通过时返回 True。

        Raises:
            PermissionError: 回执字段集合不匹配或过期时间非法。
        """
        proof = self._result_codec.decode(request.receipt)
        expected = {'purpose': 'external-archive-result-v1', 'target_plugin_id': request.target_plugin_id,
            'caller_plugin_id': request.caller_plugin_id, 'project_id': request.project_id,
            'lease_id': request.lease_id, 'entries_digest': request.entries_digest,
            'created_hashes_digest': request.created_hashes_digest}
        if (set(proof) != set(expected) | {'expires_at'}
                or any(proof[key] != value for key, value in expected.items())
                or type(proof['expires_at']) is not int or proof['expires_at'] <= 0):
            raise PermissionError('archive_result_invalid')
        return True

    def _download_to_temp(
        self,
        request: ExternalArchiveImportRequest,
        lease: dict[str, object],
    ) -> Path:
        """按租约限额流式下载归档到临时文件。

        Args:
            request: 携带下载地址与 Secret 引用的导入请求。
            lease: 已验签的租约载荷字典。

        Returns:
            临时归档文件路径。

        Raises:
            ExternalArchiveImportError: 下载失败、体积超限、空文件或响应流非法。
        """
        try:
            downloaded = self._downloader.get(
                request.download_url,
                egress=str(lease["egress"]),
                authorization_header=self._authorization_header(request, lease),
            )
        except (ExternalArchiveImportError, PermissionError):
            raise
        except Exception as exc:
            raise ExternalArchiveImportError("archive_download_failed") from exc
        stream = downloaded
        policy_limit = int(lease["max_archive_bytes"])
        if isinstance(downloaded, DownloadedArchive):
            stream = downloaded.stream
            policy_limit = downloaded.max_response_bytes
        max_bytes = min(int(lease["max_archive_bytes"]), policy_limit)
        self._temp_root.mkdir(parents=True, exist_ok=True) if self._temp_root else None
        handle = tempfile.NamedTemporaryFile(
            prefix="sm-external-archive-",
            suffix=".archive",
            dir=str(self._temp_root) if self._temp_root else None,
            delete=False,
        )
        temp_path = Path(handle.name)
        total = 0
        try:
            if isinstance(stream, (bytes, bytearray, memoryview)):
                chunks = (bytes(stream),)
            elif isinstance(downloaded, DownloadedArchive):
                chunks = stream.iter_content(chunk_size=1024 * 1024)
            else:
                raise ExternalArchiveImportError("archive_download_invalid")
            for chunk in chunks:
                payload = bytes(chunk or b"")
                if not payload:
                    continue
                total += len(payload)
                if total > max_bytes:
                    raise ExternalArchiveImportError("archive_download_size_exceeded")
                handle.write(payload)
            handle.flush()
            if total <= 0:
                raise ExternalArchiveImportError("archive_download_size_exceeded")
            return temp_path
        except Exception:
            temp_path.unlink(missing_ok=True)
            raise
        finally:
            handle.close()
            if isinstance(downloaded, DownloadedArchive):
                downloaded.stream.close()

    def _authorization_header(
        self,
        request: ExternalArchiveImportRequest,
        lease: dict[str, object],
    ) -> str:
        """按 Secret 引用解析下载凭据并构造 Authorization 头。

        Args:
            request: 携带 Secret 引用与认证方案的导入请求。
            lease: 已验签的租约载荷字典。

        Returns:
            形如「scheme 值」的认证头；无 Secret 引用时返回空串。

        Raises:
            PermissionError: Secret 属主或项目命名空间不匹配、解析结果不一致。
            ExternalArchiveImportError: Secret 端口不可用。
        """
        if not request.secret_ref:
            return ""
        parsed = urlsplit(request.secret_ref)
        parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
        owner = parsed.netloc
        namespace, key = parts
        if owner != request.caller_plugin_id:
            raise PermissionError("archive_secret_owner_mismatch")
        expected_namespace = f"project-{lease['project_id']}"
        if namespace != expected_namespace:
            raise PermissionError("archive_secret_project_mismatch")
        if self._secret_port is None:
            raise ExternalArchiveImportError("archive_secret_port_unavailable")
        from src.apps.plugin.ports.secrets import SecretLookupRequest

        resolved = self._secret_port.resolve(SecretLookupRequest(
            plugin_id=owner,
            namespace=namespace,
            key=key,
        ))
        if (
            resolved.plugin_id != owner
            or resolved.namespace != namespace
            or resolved.key != key
            or not isinstance(resolved.value, str)
            or not resolved.value
        ):
            raise PermissionError("archive_secret_resolution_mismatch")
        return f"{request.authorization_scheme} {resolved.value}"

    def issue_lease(self, request: ExternalArchiveLeaseRequest) -> ExternalArchiveLease:
        """签发一次性的归档导入租约令牌。

        Args:
            request: 租约签发请求，声明调用方、目标、限额与过期时间。

        Returns:
            携带令牌与租约标识的 ExternalArchiveLease。

        Raises:
            ValueError: 过期时间不晚于当前时间。
        """
        if not isinstance(request, ExternalArchiveLeaseRequest):
            request = ExternalArchiveLeaseRequest(**dict(request or {}))
        if request.expires_at <= int(self._clock()):
            raise ValueError("expires_at 必须晚于当前时间")
        lease_id = request.lease_id or str(uuid.uuid4())
        payload = {
            "lease_id": lease_id,
            "caller_plugin_id": request.caller_plugin_id,
            "target_plugin_id": request.target_plugin_id,
            "project_id": request.project_id,
            "egress": request.egress,
            "target_prefix": request.target_prefix,
            "expires_at": request.expires_at,
            "max_archive_bytes": request.max_archive_bytes,
            "max_files": request.max_files,
            "max_single_file_bytes": request.max_single_file_bytes,
            "max_uncompressed_bytes": request.max_uncompressed_bytes,
            "max_compression_ratio": float(request.max_compression_ratio),
        }
        token = self._codec.encode(payload)
        return ExternalArchiveLease(
            token=token,
            lease_id=lease_id,
            caller_plugin_id=request.caller_plugin_id,
            target_plugin_id=request.target_plugin_id,
            project_id=request.project_id,
            expires_at=request.expires_at,
        )

    def discard_lease(self, lease: ExternalArchiveLease) -> None:
        """作废租约：记录 lease_id 使其后续不可再用。"""
        self._consumed_lease_ids.add(str(lease.lease_id))

    def _verify_lease(self, request: ExternalArchiveImportRequest) -> dict[str, object]:
        """验签并校验导入请求中的租约令牌。

        Args:
            request: 携带租约令牌的导入请求。

        Returns:
            验签通过的租约载荷字典。

        Raises:
            PermissionError: 租约已消费、调用方不匹配或已过期。
        """
        payload = self._codec.decode(request.lease_token)
        lease_id = str(payload.get("lease_id") or "")
        if not lease_id or lease_id in self._consumed_lease_ids:
            raise PermissionError("lease_consumed")
        if str(payload.get("caller_plugin_id") or "") != request.caller_plugin_id:
            raise PermissionError("lease_caller_mismatch")
        if int(payload.get("expires_at") or 0) <= int(self._clock()):
            raise PermissionError("lease_expired")
        return payload

    @staticmethod
    def _read_member(handle, max_bytes: int) -> bytes:
        """读取归档成员内容，超出单文件上限即拒绝。

        Args:
            handle: 已打开的成员文件句柄。
            max_bytes: 单文件允许的最大字节数。

        Returns:
            成员内容字节串。

        Raises:
            ExternalArchiveImportError: 内容超过单文件上限。
        """
        data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ExternalArchiveImportError("archive_member_too_large")
        return data

    def _zip_entries(self, archive_path: Path, lease: dict[str, object]):
        """逐项校验并产出 ZIP 归档成员的路径与内容。

        Args:
            archive_path: 本地 ZIP 归档路径。
            lease: 已验签的租约载荷字典。

        Yields:
            (成员相对路径, 成员内容字节串) 二元组。

        Raises:
            ExternalArchiveImportError: 路径不安全、重复、链接成员、超限或压缩比过高。
        """
        with zipfile.ZipFile(archive_path) as archive:
            infos = [item for item in archive.infolist() if not item.is_dir()]
            if len(infos) > int(lease["max_files"]):
                raise ExternalArchiveImportError("archive_file_limit_exceeded")
            seen: set[str] = set()
            for info in infos:
                path = _safe_member_path(info.filename)
                if path in seen:
                    raise ExternalArchiveImportError("duplicate_archive_path")
                seen.add(path)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise ExternalArchiveImportError("archive_link_not_allowed")
                if info.file_size > int(lease["max_single_file_bytes"]):
                    raise ExternalArchiveImportError("archive_member_too_large")
                ratio = info.file_size / max(1, info.compress_size)
                if ratio > float(lease["max_compression_ratio"]):
                    raise ExternalArchiveImportError("archive_compression_ratio_exceeded")
                with archive.open(info, "r") as handle:
                    yield path, self._read_member(handle, int(lease["max_single_file_bytes"]))

    def _tar_entries(self, archive_path: Path, lease: dict[str, object]):
        """逐项校验并产出 tar 归档成员的路径与内容。

        Args:
            archive_path: 本地 tar 归档路径。
            lease: 已验签的租约载荷字典。

        Yields:
            (成员相对路径, 成员内容字节串) 二元组。

        Raises:
            ExternalArchiveImportError: 路径不安全、重复、链接/硬链接成员、超限或不可读。
        """
        with tarfile.open(archive_path, mode="r:*") as archive:
            members = [item for item in archive.getmembers() if not item.isdir()]
            if len(members) > int(lease["max_files"]):
                raise ExternalArchiveImportError("archive_file_limit_exceeded")
            seen: set[str] = set()
            for member in members:
                path = _safe_member_path(member.name)
                if path in seen:
                    raise ExternalArchiveImportError("duplicate_archive_path")
                seen.add(path)
                if not member.isfile() or member.issym() or member.islnk():
                    raise ExternalArchiveImportError("archive_link_not_allowed")
                if member.size > int(lease["max_single_file_bytes"]):
                    raise ExternalArchiveImportError("archive_member_too_large")
                handle = archive.extractfile(member)
                if handle is None:
                    raise ExternalArchiveImportError("archive_member_unreadable")
                with handle:
                    yield path, self._read_member(handle, int(lease["max_single_file_bytes"]))

    def _entries(self, archive_path: Path, lease: dict[str, object]):
        """按归档格式分派成员枚举，产出路径与内容。

        Args:
            archive_path: 本地归档文件路径。
            lease: 已验签的租约载荷字典。

        Yields:
            (成员相对路径, 成员内容字节串) 二元组。

        Raises:
            ExternalArchiveImportError: 归档格式不是 ZIP 或 tar。
        """
        if zipfile.is_zipfile(archive_path):
            yield from self._zip_entries(archive_path, lease)
            return
        if tarfile.is_tarfile(archive_path):
            yield from self._tar_entries(archive_path, lease)
            return
        raise ExternalArchiveImportError("unsupported_archive_format")

    def import_archive(self, request: ExternalArchiveImportRequest) -> ExternalArchiveImportResult:
        """执行完整导入：验租约、受控下载、写 CAS 并生成回执。

        Args:
            request: 携带下载地址、租约令牌与 Secret 引用的导入请求。

        Returns:
            包含条目清单、内容哈希与验签回执的导入结果。

        Raises:
            PermissionError: 租约非法、已消费或已过期。
            ExternalArchiveImportError: 下载失败、体积/数量超限、空归档或存储写入失败。
        """
        if not isinstance(request, ExternalArchiveImportRequest):
            request = ExternalArchiveImportRequest(**dict(request or {}))
        lease = self._verify_lease(request)
        lease_id = str(lease["lease_id"])
        temp_path: Path | None = None
        self._consumed_lease_ids.add(lease_id)
        try:
            temp_path = self._download_to_temp(request, lease)

            imported: list[ImportedTreeEntry] = []
            created: list[str] = []
            total_size = 0
            for path, data in self._entries(temp_path, lease):
                total_size += len(data)
                if total_size > int(lease["max_uncompressed_bytes"]):
                    raise ExternalArchiveImportError("archive_uncompressed_size_exceeded")
                digest = hashlib.sha256(data).hexdigest()
                object_key = (
                    f"plugin/{lease['target_plugin_id']}/{lease['target_prefix']}/"
                    f"{digest[:2]}/{digest}"
                )
                try:
                    exists = self._storage.head(object_key) is not None
                    if not exists:
                        self._storage.write(
                            object_key,
                            data,
                            content_type="application/octet-stream",
                        )
                        created.append(digest)
                except Exception as exc:
                    raise ExternalArchiveImportError("storage_write_failed") from exc
                imported.append(ImportedTreeEntry(
                    path=path,
                    sha256=digest,
                    size_bytes=len(data),
                    object_key=object_key,
                ))
            if not imported:
                raise ExternalArchiveImportError("archive_empty")
            archive_size = max(1, temp_path.stat().st_size)
            if total_size / archive_size > float(lease["max_compression_ratio"]):
                raise ExternalArchiveImportError("archive_compression_ratio_exceeded")
            imported.sort(key=lambda item: item.path)
            content_digest = hashlib.sha256()
            for item in imported:
                content_digest.update(item.path.encode("utf-8"))
                content_digest.update(b"\0")
                content_digest.update(item.sha256.encode("ascii"))
                content_digest.update(b"\0")
                content_digest.update(str(item.size_bytes).encode("ascii"))
                content_digest.update(b"\n")
            entries_payload = [[item.path, item.sha256, item.size_bytes, item.object_key] for item in imported]
            def digest(value):
                """对 JSON 序列化后的载荷计算 SHA-256 摘要。"""
                return hashlib.sha256(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
            receipt = self._result_codec.encode({'purpose': 'external-archive-result-v1',
                'lease_id': lease_id, 'caller_plugin_id': lease['caller_plugin_id'],
                'target_plugin_id': lease['target_plugin_id'], 'project_id': lease['project_id'],
                'expires_at': lease['expires_at'], 'entries_digest': digest(entries_payload),
                'created_hashes_digest': digest(sorted(set(created)))})
            return ExternalArchiveImportResult(
                lease_id=lease_id,
                content_hash=content_digest.hexdigest(),
                total_size_bytes=total_size,
                entries=tuple(imported),
                created_blob_hashes=tuple(created),
                receipt=receipt,
            )
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)


def default_external_archive_signing_key() -> bytes:
    """派生外部归档租约签名密钥（环境变量优先，回落 Django SECRET_KEY）。"""
    import os
    from django.conf import settings

    seed = os.environ.get("PLUGIN_EXTERNAL_ARCHIVE_LEASE_KEY") or settings.SECRET_KEY
    return hashlib.sha256(
        f"external-archive-lease:v1:{seed}".encode("utf-8")
    ).digest()


__all__ = [
    "DownloadedArchive",
    "ExternalArchiveImportError",
    "ExternalArchiveImportPortAdapter",
    "PolicyStreamingDownloader",
    "default_external_archive_signing_key",
]
