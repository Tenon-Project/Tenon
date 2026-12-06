"""节点插件 bundle 的 Ed25519 发布签名。"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


BUNDLE_SIGNATURE_SCHEMA = "tenon.node-plugin-bundle.v1"
BUNDLE_SIGNATURE_SCHEME = "ed25519"
MAX_SIGNATURE_LIFETIME_SECONDS = 24 * 60 * 60
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def canonical_bundle_signature_payload(
    *,
    plugin_id: str,
    version: str,
    sha256: str,
    size_bytes: int,
    archive_format: str,
    sync_request_id: str,
    issued_at: int,
    expires_at: int,
) -> bytes:
    """构建跨 Panel/Node 一致的签名消息。"""
    statement = {
        "archive_format": str(archive_format),
        "expires_at": int(expires_at),
        "issued_at": int(issued_at),
        "plugin_id": str(plugin_id),
        "schema": BUNDLE_SIGNATURE_SCHEMA,
        "sha256": str(sha256).lower(),
        "size_bytes": int(size_bytes),
        "sync_request_id": str(sync_request_id),
        "version": str(version),
    }
    return json.dumps(
        statement,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


@dataclass(frozen=True)
class NodePluginBundleSigner:
    """持有 Panel 发布私钥并生成可轮换签名。"""

    private_key: Ed25519PrivateKey
    key_id: str

    @classmethod
    def from_environment(cls) -> "NodePluginBundleSigner":
        """加载发布私钥。

        优先级：显式环境变量 → 私钥文件 → 安装流程写入的 ``data/config.json``
        → Django SECRET_KEY 派生兜底。安装流程会在 security 节生成并加密持久化
        Ed25519 种子，因此生产环境无需额外注入环境变量即可完成节点安装。
        """
        configured_key = str(os.environ.get("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY") or "").strip()
        key_file = str(os.environ.get("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE") or "").strip()
        if configured_key and key_file:
            raise RuntimeError("插件 bundle 签名私钥只能配置一种来源")
        if key_file:
            private_key = cls._load_private_key_file(key_file)
        elif configured_key:
            private_key = cls._load_private_key(configured_key.encode("ascii"))
        else:
            installed_key = cls._load_from_install_config()
            if installed_key:
                private_key = cls._load_private_key(installed_key.encode("ascii"))
            else:
                from django.conf import settings

                seed = hashlib.sha256(
                    b"tenon/node-plugin-bundle/ed25519/v1\x00"
                    + settings.SECRET_KEY.encode("utf-8")
                ).digest()
                private_key = Ed25519PrivateKey.from_private_bytes(seed)
        requested_key_id = str(os.environ.get("PLUGIN_BUNDLE_SIGNING_KEY_ID") or "").strip()
        key_id = requested_key_id or cls._derived_key_id(private_key)
        if not _KEY_ID_RE.fullmatch(key_id):
            raise RuntimeError("插件 bundle signing key id 非法")
        return cls(private_key=private_key, key_id=key_id)

    @staticmethod
    def _load_from_install_config() -> str:
        """读取安装流程持久化到 ``data/config.json`` 的 bundle 签名私钥明文。

        ``read_config()`` 已对敏感字段完成解密，返回的是明文字符串，因此这里
        不再重复解密。若配置里确有该字段却解不出明文（例如自举根密钥或
        SECRET_KEY 被替换），记录告警后用空串回落，避免无声地切换到另一把
        签名密钥、让已安装节点集体拒签。
        """
        from src.util.logger import Log

        try:
            from src.apps.install.api.config_manager import read_config

            config = read_config()
            raw_value = str(config.security.bundle_signing_private_key or "").strip()
            if raw_value:
                return raw_value
            if config.installed:
                Log.warning(
                    "[NodeBundleSigning] 安装配置中未读取到插件 bundle 签名私钥，将回落到 SECRET_KEY 派生；"
                    "若此前已完成节点安装，节点可能拒绝新的插件 bundle"
                )
            return ""
        except Exception as exc:
            Log.warning(f"[NodeBundleSigning] 读取安装配置中的插件 bundle 签名私钥失败: {exc}")
            return ""

    @classmethod
    def from_seed(cls, seed: bytes, *, key_id: str = "") -> "NodePluginBundleSigner":
        """从 32 字节种子构建签名器，供测试和密钥管理适配器使用。"""
        if len(seed) != 32:
            raise ValueError("Ed25519 seed 必须是 32 字节")
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        resolved_key_id = key_id or cls._derived_key_id(private_key)
        if not _KEY_ID_RE.fullmatch(resolved_key_id):
            raise ValueError("插件 bundle signing key id 非法")
        return cls(private_key=private_key, key_id=resolved_key_id)

    def sign(
        self,
        *,
        plugin_id: str,
        version: str,
        sha256: str,
        size_bytes: int,
        archive_format: str,
        sync_request_id: str,
        lifetime_seconds: int,
        now: int | None = None,
    ) -> dict[str, object]:
        """签署一个短时有效的 bundle 身份声明。"""
        lifetime = int(lifetime_seconds)
        if lifetime < 60 or lifetime > MAX_SIGNATURE_LIFETIME_SECONDS:
            raise ValueError("插件 bundle 签名有效期必须在 60 秒至 24 小时之间")
        issued_at = int(time.time()) if now is None else int(now)
        expires_at = issued_at + lifetime
        message = canonical_bundle_signature_payload(
            plugin_id=plugin_id,
            version=version,
            sha256=sha256,
            size_bytes=size_bytes,
            archive_format=archive_format,
            sync_request_id=sync_request_id,
            issued_at=issued_at,
            expires_at=expires_at,
        )
        signature = self.private_key.sign(message)
        return {
            "signature_schema": BUNDLE_SIGNATURE_SCHEMA,
            "signature_scheme": BUNDLE_SIGNATURE_SCHEME,
            "signing_key_id": self.key_id,
            "bundle_signature": base64.b64encode(signature).decode("ascii"),
            "signature_issued_at": issued_at,
            "signature_expires_at": expires_at,
        }

    def public_key_descriptor(self) -> str:
        """返回可写入节点信任配置的 ``key_id:base64`` 描述。"""
        public_bytes = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return f"{self.key_id}:{base64.b64encode(public_bytes).decode('ascii')}"

    @staticmethod
    def _load_private_key(raw_value: bytes) -> Ed25519PrivateKey:
        """加载 PEM 或 base64 编码的 Ed25519 私钥。"""
        value = raw_value.strip()
        if value.startswith(b"-----BEGIN"):
            loaded = serialization.load_pem_private_key(value, password=None)
            if not isinstance(loaded, Ed25519PrivateKey):
                raise RuntimeError("插件 bundle 私钥必须是 Ed25519")
            return loaded
        try:
            seed = base64.b64decode(value, validate=True)
        except ValueError as exc:
            raise RuntimeError("插件 bundle 私钥必须是 PEM 或 base64") from exc
        if len(seed) != 32:
            raise RuntimeError("插件 bundle Ed25519 私钥种子必须是 32 字节")
        return Ed25519PrivateKey.from_private_bytes(seed)

    @classmethod
    def _load_private_key_file(cls, path_value: str) -> Ed25519PrivateKey:
        """从权限收紧的普通文件加载私钥。"""
        path = Path(path_value).expanduser()
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("插件 bundle 签名私钥文件必须是普通文件且不得为符号链接")
        resolved = path.resolve()
        if os.name != "nt":
            mode = stat.S_IMODE(resolved.stat().st_mode)
            if mode & 0o077:
                raise RuntimeError("插件 bundle 签名私钥文件权限必须不宽于 0600")
        return cls._load_private_key(resolved.read_bytes())

    @staticmethod
    def _derived_key_id(private_key: Ed25519PrivateKey) -> str:
        """从公钥指纹生成稳定且不泄露私钥的 key id。"""
        public_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return f"ed25519:{hashlib.sha256(public_bytes).hexdigest()[:24]}"


def get_node_plugin_signing_public_key_descriptor() -> str:
    """返回当前 Panel 节点插件发布公钥描述。"""
    return NodePluginBundleSigner.from_environment().public_key_descriptor()


__all__ = [
    "BUNDLE_SIGNATURE_SCHEMA",
    "BUNDLE_SIGNATURE_SCHEME",
    "MAX_SIGNATURE_LIFETIME_SECONDS",
    "NodePluginBundleSigner",
    "canonical_bundle_signature_payload",
    "get_node_plugin_signing_public_key_descriptor",
]
