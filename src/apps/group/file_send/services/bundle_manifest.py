"""V2 文件分发清单的 S3存储 制品准备。"""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

from src.util.s3Utils import absolute_url, get_presigned_url, upload_bytes_to_s3


FILE_DOWNLOAD_URL_TTL_SECONDS = 3600
MANIFEST_URL_TTL_SECONDS = 900
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_FILES = 5000
ALLOWED_FILE_MODES = frozenset(("0600", "0644", "0664", "0700", "0755", "0775"))
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class BundleManifestEntry:
    """文件分发清单条目。"""

    rel_path: str
    file_hash: str
    mode: str


@dataclass(frozen=True)
class PreparedBundleManifest:
    """已准备好的文件分发清单制品。"""

    manifest_url: str
    manifest_hash: str
    object_name: str


class BundleManifestPreparationError(RuntimeError):
    """可安全持久化的清单准备错误，不包含预签名 URL 或密钥。"""

    _MESSAGES = {
        "INVALID_TASK_UUID": "分发任务标识非法",
        "MANIFEST_EMPTY": "文件分发清单为空",
        "MANIFEST_FILE_LIMIT_EXCEEDED": "文件分发清单文件数超限",
        "INVALID_MANIFEST_ENTRY": "文件分发清单条目非法",
        "PRESIGNED_URL_FAILED": "文件分发预签名地址生成失败",
        "PRESIGNED_URL_INVALID": "文件分发预签名地址不符合 HTTPS 契约",
        "MANIFEST_TOO_LARGE": "文件分发清单超出大小上限",
        "MANIFEST_UPLOAD_FAILED": "文件分发清单上传失败",
    }

    def __init__(self, code: str):
        """初始化清单准备错误。"""
        self.code = code
        super().__init__(self._MESSAGES.get(code, "文件分发清单准备失败"))


class BundleManifestService:
    """为 Node 端 `parse_deploy_bundle` 准备短期 HTTPS 清单制品。"""

    def __init__(
        self,
        *,
        max_manifest_bytes: int = MAX_MANIFEST_BYTES,
        max_manifest_files: int = MAX_MANIFEST_FILES,
    ):
        """初始化文件分发清单服务。"""
        self._max_manifest_bytes = max_manifest_bytes
        self._max_manifest_files = max_manifest_files

    def prepare(
        self,
        *,
        task_uuid: str,
        entries: tuple[BundleManifestEntry, ...],
    ) -> PreparedBundleManifest:
        """准备文件分发清单制品并上传到 S3 存储。"""
        try:
            normalized_task_uuid = str(UUID(str(task_uuid)))
        except (TypeError, ValueError) as error:
            raise BundleManifestPreparationError("INVALID_TASK_UUID") from error

        if not entries:
            raise BundleManifestPreparationError("MANIFEST_EMPTY")
        if len(entries) > self._max_manifest_files:
            raise BundleManifestPreparationError("MANIFEST_FILE_LIMIT_EXCEEDED")

        manifest: list[dict[str, object]] = []
        for entry in entries:
            self._validate_entry(entry)
            try:
                download_url = get_presigned_url(
                    entry.file_hash,
                    expires=FILE_DOWNLOAD_URL_TTL_SECONDS,
                )
            except Exception as error:
                raise BundleManifestPreparationError("PRESIGNED_URL_FAILED") from error
            # 清单由节点下载：票据相对路径必须绝对化。
            download_url = absolute_url(download_url)
            download_url = self._validate_https_url(download_url)
            manifest.append(
                {
                    "rel_path": entry.rel_path,
                    "file_hash": entry.file_hash,
                    "download_url": download_url,
                    "mode": entry.mode,
                }
            )

        manifest_bytes = json.dumps(
            manifest,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(manifest_bytes) > self._max_manifest_bytes:
            raise BundleManifestPreparationError("MANIFEST_TOO_LARGE")

        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        object_name = (
            "file-distribution/v2/manifests/"
            f"{normalized_task_uuid}.json"
        )
        try:
            uploaded = upload_bytes_to_s3(
                manifest_bytes,
                object_name,
                content_type="application/json",
            )
        except Exception as error:
            raise BundleManifestPreparationError("MANIFEST_UPLOAD_FAILED") from error
        if not uploaded:
            raise BundleManifestPreparationError("MANIFEST_UPLOAD_FAILED")

        try:
            manifest_url = get_presigned_url(
                object_name,
                expires=MANIFEST_URL_TTL_SECONDS,
            )
        except Exception as error:
            raise BundleManifestPreparationError("PRESIGNED_URL_FAILED") from error
        # 清单本身由节点下载：票据相对路径必须绝对化。
        manifest_url = absolute_url(manifest_url)
        manifest_url = self._validate_https_url(manifest_url)
        return PreparedBundleManifest(
            manifest_url=manifest_url,
            manifest_hash=manifest_hash,
            object_name=object_name,
        )

    @staticmethod
    def _validate_https_url(url: object) -> str:
        """校验清单/文件下载地址。

        生产契约要求 HTTPS；本地存储模式（S3 未配置或降级）下由 Panel
        签发票据代理 URL，其 scheme 跟随 Panel 对外基址。此时放行与本机
        公网基址同源的代理 URL——票据自身绑定对象且短 TTL，安全性由票据
        而非传输层单独保证；DEBUG 本机 http 同样放行（dev 无 TLS）。
        """
        normalized_url = str(url or "").strip()
        parsed = urlsplit(normalized_url)
        if (
            len(normalized_url) > 4096
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise BundleManifestPreparationError("PRESIGNED_URL_INVALID")
        if parsed.scheme.lower() == "https":
            return normalized_url
        from src.apps.s3_storage import state
        from src.util.request_context import current_request_base_url

        if state.current_mode().use_local:
            try:
                base = urlsplit(current_request_base_url())
            except ValueError:
                base = None
            if (
                base is not None
                and parsed.scheme.lower() == base.scheme.lower()
                and parsed.hostname == base.hostname
                and (parsed.port or 0) == (base.port or 0)
            ):
                return normalized_url
        raise BundleManifestPreparationError("PRESIGNED_URL_INVALID")

    @staticmethod
    def _validate_entry(entry: BundleManifestEntry) -> None:
        """校验清单条目合法性。"""
        rel_path = str(entry.rel_path or "")
        normalized_path = posixpath.normpath(rel_path)
        if (
            not rel_path
            or len(rel_path) > 1024
            or rel_path.startswith("/")
            or normalized_path in (".", "..")
            or normalized_path.startswith("../")
            or "\x00" in rel_path
            or "\\" in rel_path
            or not SHA256_PATTERN.fullmatch(str(entry.file_hash or ""))
            or entry.mode not in ALLOWED_FILE_MODES
        ):
            raise BundleManifestPreparationError("INVALID_MANIFEST_ENTRY")


default_bundle_manifest_service = BundleManifestService()


__all__ = [
    "ALLOWED_FILE_MODES",
    "BundleManifestEntry",
    "BundleManifestPreparationError",
    "BundleManifestService",
    "PreparedBundleManifest",
    "default_bundle_manifest_service",
]
