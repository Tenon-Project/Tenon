"""Panel 节点插件 bundle 交付服务测试。"""
from __future__ import annotations

import base64
import io
import json
import tarfile
from pathlib import Path

import pytest
from django.test import override_settings

from src.apps.plugin.core.node_bundle import NodePluginBundleService
from src.apps.plugin.core.node_bundle_signing import (
    NodePluginBundleSigner,
    canonical_bundle_signature_payload,
)


_SIGNER = NodePluginBundleSigner.from_seed(bytes(range(32)), key_id="test-publisher")


def _create_bundle_source(root: Path, plugin_id: str = "sample-runtime") -> dict[str, object]:
    """创建测试节点插件源目录。"""
    plugin_root = root / "plugins" / plugin_id
    node_root = plugin_root / "node"
    node_root.mkdir(parents=True)
    (node_root / "plugin.json").write_text(json.dumps({
        "id": plugin_id,
        "name": "Sample Runtime",
        "version": "1.2.3",
        "permissions": ["node.action"],
        "node_actions": [],
    }), encoding="utf-8")
    (node_root / "handler.py").write_text("VALUE = 1\n", encoding="utf-8")
    tests_root = node_root / "tests"
    tests_root.mkdir()
    (tests_root / "test_not_shipped.py").write_text("assert True\n", encoding="utf-8")
    return {
        "id": plugin_id,
        "version": "1.2.3",
        "node_bundle": {
            "path": "node",
            "permissions": ["node.action"],
            "runtime_capabilities": [],
        },
    }


def test_publish_builds_hashed_presigned_bundle(tmp_path: Path) -> None:
    """Panel 应打包、上传并返回带哈希的节点同步 payload。"""
    uploaded: dict[str, object] = {}

    def upload_bytes(payload: bytes, object_key: str, content_type: str) -> bool:
        uploaded.update(payload=payload, object_key=object_key, content_type=content_type)
        return True

    manifest = _create_bundle_source(tmp_path)
    service = NodePluginBundleService(
        repository_root=tmp_path,
        upload_bytes=upload_bytes,
        presign=lambda key, expires: f"https://objects.invalid/{key}?expires={expires}",
        signer=_SIGNER,
    )

    sync_payload = service.publish("sample-runtime", manifest)

    assert sync_payload["plugin_id"] == "sample-runtime"
    assert sync_payload["version"] == "1.2.3"
    assert len(sync_payload["sha256"]) == 64
    assert sync_payload["bundle_url"].startswith("https://objects.invalid/")
    assert sync_payload["signing_key_id"] == "test-publisher"
    assert sync_payload["signature_scheme"] == "ml-dsa-87"
    assert sync_payload["signature_schema"] == "tenon.node-plugin-bundle.v2"
    signature = base64.b64decode(sync_payload["bundle_signature"])
    assert len(signature) == 4627
    _SIGNER.private_key.public_key().verify(signature, canonical_bundle_signature_payload(
        plugin_id=str(sync_payload["plugin_id"]),
        version=str(sync_payload["version"]),
        sha256=str(sync_payload["sha256"]),
        size_bytes=int(sync_payload["size_bytes"]),
        archive_format=str(sync_payload["archive_format"]),
        sync_request_id=str(sync_payload["sync_request_id"]),
        issued_at=int(sync_payload["signature_issued_at"]),
        expires_at=int(sync_payload["signature_expires_at"]),
    ))
    assert uploaded["object_key"].startswith("plugin-runtime/sample-runtime/1.2.3/")
    with tarfile.open(fileobj=io.BytesIO(uploaded["payload"]), mode="r:gz") as archive:
        names = set(archive.getnames())
    assert names == {"handler.py", "plugin.json"}


def test_publish_rejects_node_manifest_id_mismatch(tmp_path: Path) -> None:
    """Panel 插件和节点 bundle 的 owner 必须一致。"""
    manifest = _create_bundle_source(tmp_path)
    node_manifest = tmp_path / "plugins" / "sample-runtime" / "node" / "plugin.json"
    node_manifest.write_text(json.dumps({
        "id": "other-runtime",
        "version": "1.2.3",
        "permissions": [],
        "node_actions": [],
    }), encoding="utf-8")
    service = NodePluginBundleService(
        repository_root=tmp_path,
        upload_bytes=lambda payload, key, content_type: True,
        presign=lambda key, expires: "https://objects.invalid/bundle",
        signer=_SIGNER,
    )

    with pytest.raises(ValueError, match="owner"):
        service.publish("sample-runtime", manifest)


def test_publish_skips_plugin_without_node_bundle(tmp_path: Path) -> None:
    """纯 Panel 插件不产生节点同步 payload。"""
    service = NodePluginBundleService(
        repository_root=tmp_path,
        upload_bytes=lambda payload, key, content_type: True,
        presign=lambda key, expires: "https://objects.invalid/bundle",
        signer=_SIGNER,
    )
    assert service.publish("panel-only", {"id": "panel-only", "version": "1.0.0"}) is None


def test_publish_uses_manager_resolved_plugin_directory(tmp_path: Path) -> None:
    """插件 ID 与目录名不同时必须使用管理器已解析的 owner 目录。"""
    manifest = _create_bundle_source(tmp_path, plugin_id="sample-runtime")
    original_root = tmp_path / "plugins" / "sample-runtime"
    renamed_root = tmp_path / "plugins" / "installed-directory"
    original_root.rename(renamed_root)
    service = NodePluginBundleService(
        repository_root=tmp_path,
        upload_bytes=lambda payload, key, content_type: True,
        presign=lambda key, expires: "https://objects.invalid/bundle",
        signer=_SIGNER,
    )

    payload = service.publish(
        "sample-runtime",
        manifest,
        plugin_root=renamed_root,
    )

    assert payload["plugin_id"] == "sample-runtime"


def test_production_falls_back_to_secret_key_when_no_key_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """生产环境未显式配置私钥时不再硬失败，而是回落到 SECRET_KEY 派生。

    安装流程会生成 ML-DSA-87 种子写入 data/config.json；本用例覆盖该配置缺失
    （例如老部署未重装）时的兜底路径，避免节点安装直接 RuntimeError。
    """
    from src.apps.install.api.config_manager import InstallConfig

    monkeypatch.setattr(
        "src.apps.install.api.config_manager.read_config",
        lambda *args, **kwargs: InstallConfig(),
    )
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE", raising=False)
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_KEY_ID", raising=False)
    with override_settings(DEBUG=False):
        signer = NodePluginBundleSigner.from_environment()
    descriptor = signer.public_key_descriptor()
    key_id, _, public_b64 = descriptor.rpartition(":")
    assert key_id
    assert len(base64.b64decode(public_b64)) == 2592


def test_install_config_signing_key_takes_precedence_over_secret_key_derivation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """安装流程写入 data/config.json 的私钥应优先于 SECRET_KEY 派生。"""
    from src.apps.install.api.config_manager import (
        InstallConfig,
        SecurityConfig,
        generate_bundle_signing_private_key,
    )

    seed = generate_bundle_signing_private_key()
    # read_config() 对敏感字段已完成解密，返回的是明文；这里直接构造明文配置。
    config = InstallConfig(security=SecurityConfig(bundle_signing_private_key=seed))

    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE", raising=False)
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_KEY_ID", raising=False)
    monkeypatch.setattr(
        "src.apps.install.api.config_manager.read_config",
        lambda: config,
    )

    from src.apps.plugin.core.node_bundle_signing import NodePluginBundleSigner as Signer

    installed_signer = Signer.from_environment()
    expected_signer = Signer.from_seed(base64.b64decode(seed))
    assert installed_signer.public_key_descriptor() == expected_signer.public_key_descriptor()


def test_install_config_signing_key_missing_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """配置文件存在但未含签名私钥时，应回落到 SECRET_KEY 派生而不是抛错。"""
    from src.apps.install.api.config_manager import InstallConfig

    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE", raising=False)
    monkeypatch.setattr(
        "src.apps.install.api.config_manager.read_config",
        lambda: InstallConfig(),
    )

    from src.apps.plugin.core.node_bundle_signing import NodePluginBundleSigner as Signer

    assert Signer.from_environment().public_key_descriptor()


def test_generate_bundle_signing_private_key_returns_32_byte_base64_seed() -> None:
    """安装流程生成的私钥种子必须是 32 字节的 base64 文本。"""
    from src.apps.install.api.config_manager import generate_bundle_signing_private_key

    value = generate_bundle_signing_private_key()
    assert isinstance(value, str)
    assert len(base64.b64decode(value)) == 32
    assert generate_bundle_signing_private_key() != value


def test_environment_key_takes_precedence_over_install_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """显式环境变量必须优先于 config.json，便于运维覆盖或轮换。"""
    from src.apps.install.api.config_manager import (
        InstallConfig,
        SecurityConfig,
        generate_bundle_signing_private_key,
    )

    config_seed = base64.b64decode(generate_bundle_signing_private_key())
    env_seed = bytes(range(32))
    monkeypatch.setenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY", base64.b64encode(env_seed).decode("ascii"))
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE", raising=False)
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_KEY_ID", raising=False)
    monkeypatch.setattr(
        "src.apps.install.api.config_manager.read_config",
        lambda: InstallConfig(
            security=SecurityConfig(
                bundle_signing_private_key=base64.b64encode(config_seed).decode("ascii")
            )
        ),
    )

    from src.apps.plugin.core.node_bundle_signing import NodePluginBundleSigner as Signer

    assert (
        Signer.from_environment().public_key_descriptor()
        == Signer.from_seed(env_seed).public_key_descriptor()
    )


def test_key_file_takes_precedence_over_install_config(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """私钥文件必须优先于 config.json，便于挂载独立密钥卷。"""
    from src.apps.install.api.config_manager import (
        InstallConfig,
        SecurityConfig,
        generate_bundle_signing_private_key,
    )

    file_seed = bytes(range(32))
    key_path = tmp_path / "signing.key"
    key_path.write_text(base64.b64encode(file_seed).decode("ascii"), encoding="ascii")
    key_path.chmod(0o600)

    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY", raising=False)
    monkeypatch.setenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_KEY_ID", raising=False)
    monkeypatch.setattr(
        "src.apps.install.api.config_manager.read_config",
        lambda: InstallConfig(
            security=SecurityConfig(bundle_signing_private_key=generate_bundle_signing_private_key())
        ),
    )

    from src.apps.plugin.core.node_bundle_signing import NodePluginBundleSigner as Signer

    assert (
        Signer.from_environment().public_key_descriptor()
        == Signer.from_seed(file_seed).public_key_descriptor()
    )


def test_bundle_signing_key_file_rejects_symlink_and_wide_permissions(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """发布私钥文件必须是权限收紧的普通文件。"""
    private_key = tmp_path / "plugin-signing.key"
    private_key.write_text(base64.b64encode(bytes(range(32))).decode("ascii"), encoding="ascii")
    private_key.chmod(0o644)
    monkeypatch.setenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE", str(private_key))
    monkeypatch.delenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY", raising=False)
    with pytest.raises(RuntimeError, match="0600"):
        NodePluginBundleSigner.from_environment()

    private_key.chmod(0o600)
    symlink = tmp_path / "plugin-signing-link.key"
    symlink.symlink_to(private_key)
    monkeypatch.setenv("PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE", str(symlink))
    with pytest.raises(RuntimeError, match="符号链接"):
        NodePluginBundleSigner.from_environment()
