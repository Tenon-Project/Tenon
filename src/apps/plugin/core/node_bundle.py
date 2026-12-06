"""Panel 管理的节点插件 bundle 构建与预签名交付。"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import tarfile
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from src.apps.plugin.core.node_bundle_signing import NodePluginBundleSigner


_PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_EXCLUDED_PARTS = frozenset({"__pycache__", "data", "tests", "venv"})
_MAX_BUNDLE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class NodePluginBundleSyncTask:
    """Worker 执行节点插件分发的严格任务契约。"""

    plugin_id: str
    node_uuids: tuple[str, ...]


def parse_node_plugin_bundle_sync_task(payload: object) -> NodePluginBundleSyncTask:
    """严格解析通用节点插件分发任务。"""
    if not isinstance(payload, Mapping):
        raise ValueError("节点插件分发任务必须是对象")
    unknown_fields = set(str(key) for key in payload) - {"plugin_id", "node_uuids"}
    if unknown_fields:
        raise ValueError(f"节点插件分发任务包含未知字段: {sorted(unknown_fields)}")
    plugin_id = str(payload.get("plugin_id") or "").strip()
    if not _PLUGIN_ID_RE.fullmatch(plugin_id) or ".." in plugin_id:
        raise ValueError("节点插件分发任务 plugin_id 非法")
    raw_node_uuids = payload.get("node_uuids")
    if not isinstance(raw_node_uuids, (list, tuple)):
        raise ValueError("节点插件分发任务 node_uuids 必须是列表")
    node_uuids = tuple(dict.fromkeys(
        str(node_uuid).strip()
        for node_uuid in raw_node_uuids
        if str(node_uuid).strip()
    ))
    if not node_uuids or len(node_uuids) > 10000:
        raise ValueError("节点插件分发任务 node_uuids 非法")
    return NodePluginBundleSyncTask(plugin_id=plugin_id, node_uuids=node_uuids)


class NodePluginBundleService:
    """把 Panel 插件内的 node bundle 发布为节点可校验制品。"""

    def __init__(
        self,
        *,
        repository_root: Path,
        upload_bytes: Callable[[bytes, str, str], bool] | None = None,
        presign: Callable[[str, int], str | None] | None = None,
        signer: NodePluginBundleSigner | None = None,
    ) -> None:
        """初始化 bundle 服务及可替换的对象存储适配器。"""
        self._repository_root = repository_root.resolve()
        self._upload_bytes = upload_bytes or self._default_upload
        self._presign = presign or self._default_presign
        self._signer = signer

    def publish(
        self,
        plugin_id: str,
        manifest: Mapping[str, object],
        *,
        plugin_root: Path | None = None,
        expires_seconds: int = 3600,
    ) -> dict[str, object] | None:
        """构建并发布节点 bundle；纯 Panel 插件返回 ``None``。"""
        owner = self._validate_plugin_id(plugin_id)
        bundle_config = manifest.get("node_bundle")
        if bundle_config in (None, {}):
            return None
        if not isinstance(bundle_config, Mapping):
            raise ValueError("node_bundle 必须是对象")
        unknown = set(str(key) for key in bundle_config) - {
            "path",
            "permissions",
            "runtime_capabilities",
        }
        if unknown:
            raise ValueError(f"node_bundle 包含未知字段: {sorted(unknown)}")
        relative_path = str(bundle_config.get("path") or "node").strip()
        source_root = self._resolve_source_root(owner, relative_path, plugin_root=plugin_root)
        node_manifest = self._read_node_manifest(source_root, owner)
        declared_permissions = self._string_list(
            bundle_config.get("permissions"),
            "node_bundle.permissions",
        )
        node_permissions = self._string_list(
            node_manifest.get("permissions"),
            "node plugin permissions",
        )
        if node_permissions != declared_permissions:
            raise ValueError("节点 bundle permissions 必须在 Panel manifest 中完整声明")
        declared_capabilities = self._string_list(
            bundle_config.get("runtime_capabilities", []),
            "node_bundle.runtime_capabilities",
        )
        node_capabilities = self._string_list(
            node_manifest.get("runtime_capabilities", []),
            "node plugin runtime_capabilities",
        )
        if node_capabilities != declared_capabilities:
            raise ValueError("节点 bundle runtime_capabilities 必须在 Panel manifest 中完整声明")
        panel_version = str(manifest.get("version") or "").strip()
        node_version = str(node_manifest.get("version") or "").strip()
        if not panel_version or node_version != panel_version:
            raise ValueError("Panel 插件与节点 bundle version 不一致")
        bundle = self._build_archive(source_root)
        digest = hashlib.sha256(bundle).hexdigest()
        object_key = f"plugin-runtime/{owner}/{panel_version}/{digest}.tar.gz"
        sync_request_id = str(uuid.uuid4())
        signer = self._signer or NodePluginBundleSigner.from_environment()
        signature = signer.sign(
            plugin_id=owner,
            version=panel_version,
            sha256=digest,
            size_bytes=len(bundle),
            archive_format="tar.gz",
            sync_request_id=sync_request_id,
            lifetime_seconds=int(expires_seconds),
        )
        if not self._upload_bytes(bundle, object_key, "application/gzip"):
            raise RuntimeError("节点插件 bundle 上传失败")
        bundle_url = self._presign(object_key, int(expires_seconds))
        if not bundle_url:
            raise RuntimeError("节点插件 bundle 预签名失败")
        return {
            "plugin_id": owner,
            "version": panel_version,
            "bundle_url": str(bundle_url),
            "sha256": digest,
            "size_bytes": len(bundle),
            "archive_format": "tar.gz",
            "sync_request_id": sync_request_id,
            **signature,
        }

    def _iter_plugin_roots(self) -> tuple[Path, ...]:
        """返回插件双根目录（内置根在前）。

        与 ``PluginManager.iter_plugin_roots`` 的语义保持一致：内置根
        ``<repository>/src/plugins`` 支持 ``根/<plugin-id>`` 与
        ``根/<group>/<plugin-id>`` 两种目录形态；外置根
        ``<repository>/plugins`` 只承载平铺的运行时安装目录。锚定
        ``repository_root`` 而非直接读 settings，便于测试以临时仓库注入。
        """
        return (
            self._repository_root.joinpath("src", "plugins").resolve(),
            self._repository_root.joinpath("plugins").resolve(),
        )

    def _is_inside_any_plugin_root(self, candidate: Path) -> bool:
        """判断候选目录是否位于任一插件根（内置根或外置根）之内。"""
        for plugins_root in self._iter_plugin_roots():
            if candidate == plugins_root or plugins_root in candidate.parents:
                return True
        return False

    def _resolve_plugin_root(self, plugin_id: str, plugin_root: Path | None) -> Path:
        """在双插件根下解析插件目录；两个根都不存在该目录时报越界。"""
        if plugin_root is not None:
            resolved = Path(plugin_root).resolve()
            if not self._is_inside_any_plugin_root(resolved):
                raise ValueError("插件目录越界")
            return resolved
        # 内置根允许平铺与一层分组嵌套两种形态，依次探测；外置根只看平铺。
        for plugins_root in self._iter_plugin_roots():
            if not plugins_root.is_dir():
                continue
            flat_candidate = plugins_root.joinpath(plugin_id)
            if flat_candidate.is_dir():
                return flat_candidate.resolve()
            try:
                entries = sorted(plugins_root.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_dir():
                    continue
                nested_candidate = entry / plugin_id
                if nested_candidate.is_dir():
                    return nested_candidate.resolve()
        raise ValueError("插件目录越界")

    def _resolve_source_root(
        self,
        plugin_id: str,
        relative_path: str,
        *,
        plugin_root: Path | None,
    ) -> Path:
        """解析插件自有 node bundle 路径（支持内置/外置双插件根）。"""
        resolved_plugin_root = self._resolve_plugin_root(plugin_id, plugin_root)
        path = Path(relative_path)
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise ValueError("node_bundle.path 非法")
        source_root = resolved_plugin_root.joinpath(path).resolve()
        if source_root != resolved_plugin_root and resolved_plugin_root not in source_root.parents:
            raise ValueError("node_bundle.path 越界")
        if not source_root.is_dir():
            raise ValueError(f"node bundle 目录不存在: {relative_path}")
        return source_root

    @staticmethod
    def _read_node_manifest(source_root: Path, plugin_id: str) -> dict[str, object]:
        """读取并校验节点插件 manifest。"""
        manifest_path = source_root / "plugin.json"
        handler_path = source_root / "handler.py"
        if not manifest_path.is_file() or not handler_path.is_file():
            raise ValueError("node bundle 必须包含 plugin.json 和 handler.py")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("节点 plugin.json 必须是对象")
        if str(manifest.get("id") or "").strip() != plugin_id:
            raise ValueError("节点 bundle owner 与 Panel 插件不一致")
        return {str(key): value for key, value in manifest.items()}

    def _build_archive(self, source_root: Path) -> bytes:
        """构建元数据稳定且不含测试/运行数据的 tar.gz。"""
        files: list[Path] = []
        total_size = 0
        for candidate in sorted(path for path in source_root.rglob("*") if path.is_file()):
            relative = candidate.relative_to(source_root)
            if any(part in _EXCLUDED_PARTS or part.startswith(".") for part in relative.parts):
                continue
            if candidate.is_symlink():
                raise ValueError(f"node bundle 不允许符号链接: {relative}")
            total_size += candidate.stat().st_size
            if total_size > _MAX_BUNDLE_BYTES:
                raise ValueError("node bundle 超过大小限制")
            files.append(candidate)
        output = io.BytesIO()
        with gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for candidate in files:
                    relative = candidate.relative_to(source_root).as_posix()
                    payload = candidate.read_bytes()
                    info = tarfile.TarInfo(relative)
                    info.size = len(payload)
                    info.mode = 0o755 if os.access(candidate, os.X_OK) else 0o644
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    archive.addfile(info, io.BytesIO(payload))
        bundle = output.getvalue()
        if len(bundle) > _MAX_BUNDLE_BYTES:
            raise ValueError("node bundle 压缩后超过大小限制")
        return bundle

    @staticmethod
    def _validate_plugin_id(value: str) -> str:
        """校验插件 owner ID。"""
        plugin_id = str(value or "").strip()
        if not _PLUGIN_ID_RE.fullmatch(plugin_id) or plugin_id in {".", ".."} or ".." in plugin_id:
            raise ValueError(f"插件 ID 非法: {value!r}")
        return plugin_id

    @staticmethod
    def _string_list(value: object, field: str) -> tuple[str, ...]:
        """规范化安全声明列表并拒绝重复、空值和非字符串。"""
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise ValueError(f"{field} 必须是字符串列表")
        normalized = tuple(str(item).strip() for item in value)
        if any(not item for item in normalized) or len(normalized) != len(set(normalized)):
            raise ValueError(f"{field} 包含空值或重复项")
        return normalized

    @staticmethod
    def _default_upload(payload: bytes, object_key: str, content_type: str) -> bool:
        """使用宿主 S3存储 上传节点 bundle。"""
        from src.util.s3Utils import upload_bytes_to_s3

        return bool(upload_bytes_to_s3(payload, object_key, content_type))

    @staticmethod
    def _default_presign(object_key: str, expires_seconds: int) -> str | None:
        """使用宿主 S3存储 生成下载 URL（bundle 由节点下载，回绝对地址）。"""
        from src.util.s3Utils import absolute_url, get_presigned_url

        return absolute_url(get_presigned_url(object_key, expires=expires_seconds))


__all__ = [
    "NodePluginBundleService",
    "NodePluginBundleSyncTask",
    "parse_node_plugin_bundle_sync_task",
]
