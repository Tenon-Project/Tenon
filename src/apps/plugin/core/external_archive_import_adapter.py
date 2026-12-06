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
        self._egress_resolver = egress_resolver
        self._setting_reader = setting_reader
        self._session_factory = session_factory

    def get(self, url: str, *, egress: str, authorization_header: str = ""):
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
        parsed = urlsplit(str(url or ""))
        default_port = 443 if parsed.scheme.lower() == "https" else 80
        try:
            port = parsed.port or default_port
        except ValueError as exc:
            raise ExternalArchiveImportError("archive_url_invalid") from exc
        return parsed.scheme.lower(), str(parsed.hostname or "").lower(), port


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _safe_member_path(raw_path: str) -> str:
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
    def __init__(self, signing_key: bytes):
        if not isinstance(signing_key, bytes) or len(signing_key) < 8:
            raise ValueError("signing_key 至少需要 8 字节")
        self._key = signing_key

    def encode(self, payload: dict[str, object]) -> str:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._key, body, hashlib.sha256).digest()
        return f"{_b64encode(body)}.{_b64encode(signature)}"

    def decode(self, token: str) -> dict[str, object]:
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
        self._downloader = downloader
        self._storage = storage
        self._secret_port = secret_port
        self._codec = _LeaseCodec(signing_key)
        self._result_codec = _LeaseCodec(hmac.new(signing_key, b'external-archive-result-v1', hashlib.sha256).digest())
        self._temp_root = Path(temp_root) if temp_root is not None else None
        self._clock = clock
        self._consumed_lease_ids: set[str] = set()

    def verify_result(self, request: ExternalArchiveResultVerification) -> bool:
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
        self._consumed_lease_ids.add(str(lease.lease_id))

    def _verify_lease(self, request: ExternalArchiveImportRequest) -> dict[str, object]:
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
        data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ExternalArchiveImportError("archive_member_too_large")
        return data

    def _zip_entries(self, archive_path: Path, lease: dict[str, object]):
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
        if zipfile.is_zipfile(archive_path):
            yield from self._zip_entries(archive_path, lease)
            return
        if tarfile.is_tarfile(archive_path):
            yield from self._tar_entries(archive_path, lease)
            return
        raise ExternalArchiveImportError("unsupported_archive_format")

    def import_archive(self, request: ExternalArchiveImportRequest) -> ExternalArchiveImportResult:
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
