"""节点凭证与会话隔离测试：修复命令的会话签发/撤销、netrc 隔离与旧节点升级拒绝。"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

from django.test import SimpleTestCase

from src.apps.node_manager.rpc.lifecycle_control import LifecycleControlRpcClient
from src.apps.node_manager.services.node_installer import plugin_service
from src.apps.package_proxy.services import sessions


class NodeCredentialTests(SimpleTestCase):
    """节点凭证与受控 pip 会话行为。"""

    async def test_repair_isolated_index_and_revocation_on_error(self):
        """修复命令异常时：会话按 node_id 签发、出错即撤销，netrc 仅用户可读且不含令牌明文。"""
        from src.apps.node_manager.models import NodeRepairCommand

        task = SimpleNamespace(node_id=uuid4(), node=object())
        command = SimpleNamespace(task=task, request_id="repair-id", command="pip3 install --force-reinstall --no-deps node-client")
        ssh = MagicMock()
        ssh.close = AsyncMock()
        ssh.run = AsyncMock(side_effect=TimeoutError)
        sftp = ssh.conn.start_sftp_client.return_value.__aenter__.return_value
        handle = MagicMock()
        handle.write = AsyncMock()
        sftp.open = AsyncMock(return_value=handle)
        sftp.remove = AsyncMock()
        issued = sessions.IssuedSession(token="secret-token", session_id="id", lease_seconds=300)
        group = SimpleNamespace(group_id="public")
        with patch.object(NodeRepairCommand.objects, "select_related") as query, \
                patch("src.apps.node_manager.services.node_installer.credential_store.read_plain_credential", return_value=SimpleNamespace(host_key_sha256="trusted")), \
                patch("src.apps.node_manager.services.node_installer.ssh_executor.SshExecutor.connect", new=AsyncMock(return_value=ssh)), \
                patch("src.apps.node_manager.services.node_installer.installer_service._website_url", return_value="https://panel.example"), \
                patch("src.apps.package_proxy.models.SourceGroup.objects.get", return_value=group), \
                patch.object(sessions, "issue_session", return_value=issued) as issue, \
                patch.object(sessions, "revoke_session") as revoke:
            query.return_value.aget = AsyncMock(return_value=command)
            with self.assertRaises(TimeoutError):
                await plugin_service._execute_remote(1)
        self.assertEqual(issue.call_args.args[0].node_id, str(task.node_id))
        revoke.assert_called_once_with("repair:repair-id")
        args = ssh.run.await_args.args[1]
        self.assertIn("https://panel.example/pip/simple/", args)
        self.assertIn("PIP_CONFIG_FILE=/dev/null", args)
        self.assertNotIn(issued.token, args)
        self.assertEqual(sftp.open.await_args.kwargs["attrs"].permissions, 0o600)
        self.assertIn(issued.token, handle.write.await_args.args[0])
        sftp.remove.assert_awaited_once_with(sftp.open.await_args.args[0])
        ssh.close.assert_awaited_once()

    def test_legacy_node_never_receives_online_upgrade(self):
        """旧节点（无 capabilities）不接收在线升级。"""
        client = MagicMock()
        with patch("src.apps.node_manager.models.Node.objects.only") as query:
            query.return_value.get.return_value.capabilities = []
            result = LifecycleControlRpcClient.trigger_agent_upgrade(client, str(uuid4()), {"request_id": str(uuid4())})
        self.assertEqual(result["status"], "failed")
        client._unary_sync.assert_not_called()
