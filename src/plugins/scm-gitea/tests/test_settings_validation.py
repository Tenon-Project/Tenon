"""scm-gitea 插件公开端点设置校验测试：SSH 端口、known_hosts 与公开 URL。"""

from __future__ import annotations

import base64
import struct

import pytest

from backend.settings_validation import validate_public_endpoint_settings


def _key_data() -> str:
    """构造测试用 ed25519 公钥的 base64 数据。"""
    algorithm = b"ssh-ed25519"
    return base64.b64encode(
        struct.pack(">I", len(algorithm))
        + algorithm
        + struct.pack(">I", 32)
        + bytes(range(32))
    ).decode("ascii")


def _request(**changes):
    """构造设置校验请求，支持按关键字覆盖默认配置。"""
    values = {
        "public_url": "https://panel.example.test/",
        "public_url_style": "base_path",
        "public_base_path": "/plugins/training",
        "ssh_domain": "panel.example.test",
        "ssh_port": 443,
        "ssh_known_hosts": "",
    }
    values.update(changes)
    if not values["ssh_known_hosts"]:
        # 主机键条目随配置端口生成，与插件校验的期望形状保持一致。
        values["ssh_known_hosts"] = (
            f"[{values['ssh_domain']}]:{values['ssh_port']} ssh-ed25519 {_key_data()}\n"
        )
    return {
        "values": values,
        "changed_keys": sorted(changes or {"ssh_port": 443}),
        "actor_user_id": 7,
    }


def test_public_endpoint_settings_accept_configured_ssh_port() -> None:
    """验证公开端点设置接受已配置的 SSH 端口。"""
    assert validate_public_endpoint_settings(_request()) == {"valid": True}
    assert validate_public_endpoint_settings(_request(ssh_port=2222)) == {"valid": True}
    assert validate_public_endpoint_settings(_request(ssh_port=18443)) == {"valid": True}


def test_public_endpoint_settings_reject_out_of_range_ssh_port() -> None:
    """验证公开端点设置拒绝超出范围的 SSH 端口。"""
    for invalid in (0, 65536):
        with pytest.raises(ValueError, match="1..65535"):
            validate_public_endpoint_settings(_request(ssh_port=invalid))


def test_public_endpoint_settings_reject_non_integer_ssh_port() -> None:
    """验证公开端点设置拒绝非整数类型的 SSH 端口。"""
    for invalid in ("443", True, None):
        with pytest.raises(ValueError, match="1..65535"):
            validate_public_endpoint_settings(_request(ssh_port=invalid))


def test_public_endpoint_settings_uses_deployment_path_when_base_path_is_blank(
    monkeypatch,
) -> None:
    """验证基础路径为空时使用部署路径。"""
    monkeypatch.setenv("GITEA_PUBLIC_BASE_PATH", "/plugins/training")

    assert validate_public_endpoint_settings(
        _request(public_base_path="")
    ) == {"valid": True}


def test_public_endpoint_settings_reject_known_host_identity_drift() -> None:
    """验证公开端点设置拒绝 known_hosts 身份漂移。"""
    with pytest.raises(ValueError, match="主机公钥"):
        validate_public_endpoint_settings(_request(
            ssh_known_hosts=(
                f"[other.example.test]:443 ssh-ed25519 {_key_data()}\n"
            )
        ))


def test_public_endpoint_settings_reject_known_host_on_wrong_port() -> None:
    """验证公开端点设置拒绝错误端口上的 known_hosts 条目。

    主机键条目必须与配置端口一致：OpenSSH 对非默认端口使用 [host]:port。
    """
    with pytest.raises(ValueError, match="主机公钥"):
        validate_public_endpoint_settings(_request(
            ssh_port=2222,
            ssh_known_hosts=f"[panel.example.test]:443 ssh-ed25519 {_key_data()}\n",
        ))


@pytest.mark.parametrize(
    "public_url",
    (
        "http://panel.example.test/",
        "https://user@panel.example.test/",
        "https://panel.example.test/path",
    ),
)
def test_public_endpoint_settings_reject_unsafe_public_url(public_url: str) -> None:
    """验证公开端点设置拒绝不安全的公开 URL。"""
    with pytest.raises(ValueError):
        validate_public_endpoint_settings(_request(public_url=public_url))
