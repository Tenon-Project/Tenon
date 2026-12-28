"""Panel 信任链安全测试：CA 固定、下载源限制与 SSH 主机指纹校验。"""

import asyncio
import ssl
import tomllib
from unittest.mock import AsyncMock
from uuid import uuid4

import certifi
import pytest

from src.apps.node_manager.services.node_installer import platform_linux, platform_windows
from src.apps.node_manager.services.node_installer.config_writer import render_config_toml
from src.apps.node_manager.services.node_installer.contracts import (
    InstallArtifact, InstallArtifactBundle, InstallPlan, InstallStepResult, PlainSshCredential, TargetPlatform,
)
from src.apps.node_manager.services.node_installer.panel_trust import download_ca, panel_trust_pem


def test_explicit_trust_fails_closed(tmp_path, monkeypatch):
    """显式配置的 CA 文件缺失或内容非法时失败关闭，跨源 CA 下载被拒绝。"""
    path = tmp_path / "ca.pem"
    monkeypatch.setenv("TENON_PANEL_CA_FILE", str(path))
    with pytest.raises(FileNotFoundError):
        panel_trust_pem("https://panel")
    assert not panel_trust_pem("http://panel")
    pem = ssl.DER_cert_to_PEM_cert(ssl.create_default_context(cafile=certifi.where()).get_ca_certs(binary_form=True)[0])
    path.write_text(pem)
    assert panel_trust_pem("https://panel") == pem
    path.write_text(pem + "-----BEGIN PRIVATE KEY-----")
    with pytest.raises(ValueError):
        panel_trust_pem("https://panel")
    for url in ("http://panel/a", "https://panel.example/a", "https://panel@other/a"):
        assert not download_ca(url, "https://panel", "ca")


@pytest.mark.parametrize("os_name", ["linux", "windows"])
def test_install_stages_panel_trust_before_download(os_name):
    """安装流程先落盘 Panel CA，再以其校验下载与安装脚本，禁用 --insecure。"""
    windows = os_name == "windows"
    item = InstallArtifact("a", "https://panel/a", "a" * 64)
    plan = InstallPlan(
        task_id="t", node_uuid=str(uuid4()), node_name="test", action=1, website_url="https://panel",
        node_token="test", credential=PlainSshCredential("host", 22, "user", 1),
        allow_unknown_host=False, use_saved_credential=False, enable_docker=True, python_version="3.11",
        platform=TargetPlatform(os_name, "x86_64"), artifacts=InstallArtifactBundle(item, item, item, item, item, item),
        config_toml="config", panel_ca_pem="cert", install_dir=r"C:\Program Files\TenonNode" if windows else "/opt/node-client",
    )
    config = tomllib.loads(render_config_toml(
        website_url=plan.website_url, node_uuid=plan.node_uuid, node_name="test",
        node_token="test", panel_ca_file=plan.panel_ca_path,
    ))["server"]
    assert config["panel_tls_ca_file"] == plan.panel_ca_path
    assert config["tls_ca_file"] == ""
    session = AsyncMock()
    session.elevated = False
    session.run.return_value = session.put_text.return_value = InstallStepResult("ok", True, "")
    asyncio.run((platform_windows if windows else platform_linux).install(plan, session, AsyncMock()))
    assert session.mock_calls[1].args[:2] == (plan.panel_ca_path, "cert")
    commands = {call.args[0]: call.args[1] for call in session.run.await_args_list}
    for key, cmd in commands.items():
        if key.startswith("download_"):
            assert "--cacert" in cmd and plan.panel_ca_path in cmd
            assert "--insecure" not in cmd
    assert "verify_install_script" in commands
    if not windows:
        assert "--install-docker auto" in commands["run_install_script"]
        assert "TENON_SOURCE_CA=" in commands["run_install_script"]
        assert "TENON_WHEELHOUSE_CA=" in commands["run_install_script"]


def test_presigned_node_artifact_routes_only_same_origin(monkeypatch, settings):
    """预签名制品 URL 仅在同源时直连对象存储，跨源与错端口一律走 Panel 代理。"""
    from src.apps.node_manager.services.node_installer import artifacts

    settings.S3 = {"PUBLIC_BASE": "https://panel:18443"}
    for base, prefix in (("https://panel:18443", "/s3"), ("https://storage", ""), ("https://panel:443", "")):
        path = "/bucket/a%20b?X-Amz-Signature=abc%2B123"
        monkeypatch.setattr(artifacts, "get_presigned_url", lambda *a, **kw: base + path)
        assert artifacts.presign_existing_artifact("key") == base + prefix + path


def test_ssh_host_fingerprint_rejects_mismatch():
    """SSH 主机密钥指纹支持 SHA256 与十六进制两种形式，且不匹配时拒绝。"""
    import base64
    import hashlib
    from src.apps.node_manager.services.node_installer.ssh_executor import _matches_host_key

    key = b"node-host-key"
    digest = hashlib.sha256(key)
    fingerprint = "SHA256:" + base64.b64encode(digest.digest()).decode().rstrip("=")
    for expected in (fingerprint, digest.hexdigest()):
        assert _matches_host_key(expected, key)
        assert not _matches_host_key(expected, b"another-host")
