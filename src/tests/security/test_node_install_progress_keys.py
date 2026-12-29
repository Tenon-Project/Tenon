"""节点安装进度通道授权与登录密钥下发安全测试。

覆盖安装事件流对非授权节点与空标识的拒绝、安装请求序列化的口令与开关校验，
以及登录密钥下发在各失败环节的回滚与私钥隔离。
"""

import asyncio
import os
import shlex
import subprocess
from unittest.mock import AsyncMock, Mock

import pytest

from src.apps.node_manager.install.event_stream import authorized_install_channel
from src.apps.node_manager.install.serializers import NodeInstallStartSerializer
from src.apps.node_manager.services.node_installer.contracts import InstallStepResult, PlainSshCredential
from src.apps.node_manager.services.node_installer.login_key import provision_login_key


def test_stream_denies_wrong_node(monkeypatch):
    """节点访问校验失败或标识为空时，安装事件流授权被拒绝。"""
    def denied(*args, **kwargs):
        """模拟节点访问校验失败。"""
        raise PermissionError
    monkeypatch.setattr("src.apps.node_manager.services.node_installer.installer_service.NodeInstallerService.require_node_access", denied)
    assert not authorized_install_channel({"user_id": 7}, "0123456789abcdef" * 2)
    assert not authorized_install_channel(None, "0123456789abcdef" * 2)
    assert not authorized_install_channel({"user_id": 7}, "")


def test_install_opt_in_and_password_whitespace():
    """安装序列化保留口令原始空格，且拒绝非法的密钥下发开关。"""
    data = dict(ssh=dict(host="example.invalid", auth_method="password", password=" secret "))
    request = NodeInstallStartSerializer(data=data)
    assert request.is_valid(), request.errors
    assert request.validated_data["ssh"]["password"] == " secret "
    assert not request.validated_data["provision_ssh_key"]
    assert not NodeInstallStartSerializer(data=dict(data, provision_ssh_key="invalid")).is_valid()


@pytest.mark.parametrize("failure", ["", "connect", "save", "fingerprint"])
def test_key_update_rollback_and_isolation(tmp_path, failure):
    """密钥下发失败时回滚 authorized_keys 且不落凭据；成功时凭据不含明文口令。"""
    home = tmp_path / "home"
    directory = home / ".ssh"
    directory.mkdir(parents=True)
    keys = directory / "authorized_keys"
    keys.write_text("existing-key\n")
    credential = PlainSshCredential("example.invalid", 22, "example", 1, password="test")
    session = Mock()
    session.host_fingerprint.return_value = "pinned"
    async def run(step, command, **kwargs):
        """在临时 HOME 下真实执行命令，并断言命令中不含私钥。"""
        assert "PRIVATE KEY" not in command
        result = subprocess.run(shlex.split(command), env=dict(os.environ, HOME=str(home)), timeout=5)
        return InstallStepResult(step, result.returncode == 0, "")
    session.run = run
    probe = Mock(close=AsyncMock())
    probe.host_fingerprint.return_value = "wrong" if failure == "fingerprint" else "pinned"
    executor = Mock(connect=AsyncMock(return_value=probe))
    save = AsyncMock()
    if failure == "connect":
        executor.connect.side_effect = PermissionError
    if failure == "save":
        save.side_effect = RuntimeError
    async def invoke():
        """执行登录密钥下发流程。"""
        await provision_login_key(session, executor, credential, "node-a", save)
    if failure:
        with pytest.raises(RuntimeError):
            asyncio.run(invoke())
        assert keys.read_text() == "existing-key\n"
        if failure != "save":
            save.assert_not_awaited()
    else:
        asyncio.run(invoke())
        candidate = save.await_args.args[0]
        assert not candidate.password and candidate.host_key_sha256 == "pinned"
        assert candidate.auth_method == 2 and "OPENSSH PRIVATE KEY" in candidate.private_key
        executor.connect.assert_awaited_once_with(candidate, allow_unknown_host=False)
        assert keys.read_text().startswith("existing-key\nssh-ed25519 ")
        assert keys.stat().st_mode & 0o777 == 0o600
