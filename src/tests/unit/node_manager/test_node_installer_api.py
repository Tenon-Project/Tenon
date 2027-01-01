"""节点安装器 API 与提权部署流程的单元测试。

覆盖安装配置渲染、安装任务创建与 OTP 校验、凭据加密暂存、批量安装、
自动提权探测、sudo 密码状态机与提交端点的安全契约。
"""
from __future__ import annotations

import tomllib
import unittest
from unittest.mock import patch

from src.tests.base import BaseTestCase


class QuotaMountCheckTests(unittest.IsolatedAsyncioTestCase):
    """quota 挂载检查步骤的告警行为测试。"""

    async def test_service_capability_warning_does_not_fail_installation(self):
        """服务能力探测告警只记录警告，不导致安装步骤失败。"""
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.platform_linux import _check_quota_mount

        for mask, warning in (("a80425fb", True), ("000001ffffffffff", False), ("invalid", True)):
            session = AsyncMock()
            session.run.return_value = InstallStepResult("check_quota_mount", True, mask)
            result = await _check_quota_mount(session, "node-client.service")
            self.assertTrue(result.success)
            self.assertEqual(result.step == "quota_mount_warning", warning)
            self.assertIn("MainPID", session.run.call_args.args[1])


class NodeInstallerApiTests(BaseTestCase):
    """节点安装 API 的配置渲染、任务创建与权限校验测试。"""


    def setUp(self):
        super().setUp()
        from src.apps.node_manager.tests.registered_agent_release import register_ordinary_release
        register_ordinary_release(self)

    def test_render_config_rejects_display_name_as_uuid(self):
        """节点显示名不是合法 UUID 时配置渲染必须拒绝。"""
        from src.apps.node_manager.services.node_installer.config_writer import render_config_toml

        with self.assertRaises(ValueError):
            render_config_toml(
                website_url="https://panel.example.com",
                node_name="gpu-node",
                node_uuid="gpu-node",
                node_token="test-token",
            )

    def test_render_config_with_docker_uses_unique_toml_keys(self) -> None:
        """启用 Docker 的节点配置必须可解析且每个安全键只声明一次。"""
        from src.apps.node_manager.services.node_installer.config_writer import render_config_toml

        content = render_config_toml(
            website_url="https://panel.example.com",
            node_name="gpu-node",
            node_uuid="bcc158a4-7bd2-4512-bae1-58d084a99325",
            node_token="secret-token",
            enable_docker=True,
            trusted_plugin_signing_keys=("key-id:public-key",),
        )

        parsed = tomllib.loads(content)
        self.assertEqual(parsed["server"]["node_uuid"], "bcc158a4-7bd2-4512-bae1-58d084a99325")
        self.assertTrue(parsed["safe"]["docker_manager"])
        self.assertTrue(parsed["safe"]["docker_image_manage"])
        self.assertTrue(parsed["safe"]["docker_container_manage"])
        self.assertEqual(content.count("docker_image_manage ="), 1)
        self.assertEqual(content.count("docker_container_manage ="), 1)

    def test_render_config_defaults_enable_read_only_batch(self) -> None:
        """新节点默认开启一批基础只读功能（进程列表/文件浏览），写与逃逸类保持关闭。"""
        from src.apps.node_manager.services.node_installer.config_writer import render_config_toml

        content = render_config_toml(
            website_url="https://panel.example.com",
            node_name="gpu-node",
            node_uuid="bcc158a4-7bd2-4512-bae1-58d084a99325",
            node_token="secret-token",
        )
        safe = tomllib.loads(content)["safe"]
        # 只读批次：默认开启。
        self.assertTrue(safe["process_list"])
        self.assertTrue(safe["file_manager"])
        self.assertTrue(safe["file_manager_read"])
        # 写/破坏性操作与宿主逃逸开关：保持关闭。
        self.assertFalse(safe["process_kill"])
        self.assertFalse(safe["execute_command"])
        self.assertFalse(safe["connect_terminal"])
        self.assertFalse(safe["download_file"])
        self.assertFalse(safe["remote_desktop"])
        self.assertFalse(safe["docker_manager"])
        self.assertFalse(safe["file_manager_write"])
        self.assertFalse(safe["file_manager_delete"])
        self.assertFalse(safe["file_manager_upload"])
        self.assertFalse(safe["file_manager_chmod"])
        self.assertFalse(safe["allow_file_manager_host_path"])
        self.assertFalse(safe["allow_custom_file_manager_root"])
        # 文件管理器默认限定在节点工作区内，避免默认即可读宿主任意路径。
        self.assertEqual(safe["file_manager_root"], "data/file_manager")

    def _ssh_payload(self, *, password: str = "ssh-secret") -> dict:
        """构造安装请求使用的 SSH 凭据载荷。"""
        return {
            "host": "192.0.2.10",
            "port": 22,
            "username": "root",
            "auth_method": "password",
            "password": password,
        }

    def _post_start(self, node_uuid: str, payload: dict | None = None):
        """向安装启动端点发送请求，可覆盖默认载荷字段。"""
        body = {
            "action": "install",
            "code": "123456",
            "allow_unknown_host": True,
            "ssh": self._ssh_payload(),
        }
        if payload:
            body.update(payload)
        return self.client.post(f"/api/nodes/{node_uuid}/install", body, format="json")

    def test_create_node_response_includes_uuid_for_auto_install_flow(self):
        """创建节点响应必须携带 node_uuid 供后续自动安装流程使用。"""
        self.auth_client()

        response = self.client.post("/api/nodes/", {
            "node_name": "auto-install-node",
            "node_description": "created by test",
            "node_tags": [],
            "node_group": None,
            "node_auth_restrictions": {"enable": False},
        }, format="json")

        payload = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], 1)
        self.assertTrue(payload["data"]["node_uuid"])
        self.assertEqual(payload["data"]["node_name"], "auto-install-node")

    def test_start_install_creates_encrypted_credential_task_and_worker_job(self):
        """启动安装应创建任务与 worker 作业，凭据仅加密暂存待验证后落库。"""
        from src.apps.node_manager.models import NodeInstallTask, NodeInstallTaskLog, NodeSshCredential
        from src.apps.node_manager.services.node_installer.credential_store import (
            load_ephemeral_ssh_credential,
            read_plain_credential,
        )
        from src.apps.node_manager.services.node_installer.installer_service import _persist_verified_credential

        node = self.create_node("install-node")
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-1") as enqueue:
            response = self._post_start(str(node.uuid))

        payload = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], 1)
        task_id = payload["data"]["task_id"]
        task = NodeInstallTask.objects.get(task_id=task_id)
        # SSH 鉴权成功前不污染数据库凭据表，仅加密暂存于 Redis 短期凭据存储。
        self.assertFalse(NodeSshCredential.objects.filter(node=node).exists())
        staged = load_ephemeral_ssh_credential(task.task_id)
        self.assertIsNotNone(staged)
        self.assertEqual(staged.password, "ssh-secret")
        self.assertEqual(int(task.status), int(NodeInstallTask.Status.PENDING))
        self.assertEqual(task.worker_task_id, "worker-1")
        self.assertEqual(task.target_host, "192.0.2.10")
        self.assertEqual(NodeInstallTaskLog.objects.filter(task=task).count(), 1)
        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.kwargs["queue"], "node-install")
        self.assertEqual(enqueue.call_args.kwargs["task_type"], "node.install")

        # 模拟 SSH 鉴权成功回调：此时正式加密落库并可被查询。
        _persist_verified_credential(task, staged, "SHA256:verified-fp")
        credential = NodeSshCredential.objects.get(node=node)
        self.assertNotIn("ssh-secret", credential.secret_ciphertext)
        self.assertEqual(read_plain_credential(node).password, "ssh-secret")
        self.assertEqual(credential.host_key_sha256, "SHA256:verified-fp")

        credential_response = self.client.get(f"/api/nodes/{node.uuid}/install/credential")
        credential_payload = credential_response.json()
        self.assertEqual(credential_payload["status"], 1)
        self.assertTrue(credential_payload["data"]["exists"])
        self.assertNotIn("secret", credential_payload["data"])

    def test_start_install_rejects_invalid_otp_before_creating_task(self):
        """OTP 校验失败时拒绝安装且不创建任务、不 enqueue。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("otp-denied-node")
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=False), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue") as enqueue:
            response = self._post_start(str(node.uuid))

        payload = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], 0)
        self.assertEqual(payload.get("code"), "OTP_VERIFY_FAILED")
        self.assertFalse(NodeInstallTask.objects.exists())
        enqueue.assert_not_called()

    def test_start_install_accepts_blank_otp_when_account_has_no_two_factor(self):
        """账户未绑定二次验证时空验证码应原样交给免验判定。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("no-two-factor-node")
        self.auth_client()

        with patch(
            "src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request",
            return_value=True,
        ) as verify, patch(
            "src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit",
            side_effect=lambda fn: fn(),
        ), patch(
            "src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue",
            return_value="worker-no-2fa",
        ):
            response = self._post_start(str(node.uuid), {"code": ""})

        payload = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], 1)
        self.assertTrue(payload["data"]["task_id"])
        self.assertEqual(verify.call_args.args[1], "", "未绑定二次验证的账户应把空验证码原样交给免验判定")
        self.assertTrue(NodeInstallTask.objects.filter(node=node).exists())

    def test_start_install_rejects_blank_otp_when_account_requires_two_factor(self):
        """账户要求二次验证时空验证码应被拒绝。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("two-factor-required-node")
        self.auth_client()

        with patch(
            "src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request",
            return_value=False,
        ), patch(
            "src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue",
        ) as enqueue:
            response = self._post_start(str(node.uuid), {"code": ""})

        payload = response.json()
        self.assertEqual(payload["status"], 0)
        self.assertEqual(payload.get("code"), "OTP_VERIFY_FAILED")
        self.assertFalse(NodeInstallTask.objects.filter(node=node).exists())
        enqueue.assert_not_called()

    def test_regular_user_cannot_start_install(self):
        """普通用户无权限启动节点安装。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("regular-denied-node")
        self.auth_client(self.regular_token)

        response = self._post_start(str(node.uuid))

        payload = response.json()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(payload["status"], 0)
        self.assertFalse(NodeInstallTask.objects.exists())

    def test_start_install_blocked_when_node_has_waiting_sudo_task(self):
        """有等待 sudo 密码任务的节点同样视为有安装任务在进行：禁止并发二次安装同一台主机。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("sudo-waiting-guard-node")
        NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.WAITING_SUDO_PASSWORD,
        )
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue") as enqueue:
            response = self._post_start(str(node.uuid))

        payload = response.json()
        self.assertEqual(payload["status"], 0)
        self.assertEqual(payload.get("code"), "INVALID_PARAMS")
        self.assertIn("该节点已有安装任务正在执行", payload["message"])
        self.assertEqual(NodeInstallTask.objects.filter(node=node).count(), 1, "不得创建第二个安装任务")
        enqueue.assert_not_called()

    def test_list_detail_cancel_and_delete_credential_endpoints(self):
        """安装任务列表、详情、取消与凭据删除端点的完整流程。"""
        from src.apps.node_manager.models import NodeInstallTask, NodeInstallTaskLog, NodeSshCredential
        from src.apps.node_manager.services.node_installer.contracts import SshCredentialInput
        from src.apps.node_manager.services.node_installer.credential_store import upsert_credential

        node = self.create_node("install-manage-node")
        upsert_credential(node, SshCredentialInput(
            host="192.0.2.20",
            port=22,
            username="root",
            auth_method="password",
            password="stored-secret",
        ))
        task = NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.PENDING,
            target_host="192.0.2.20",
            initiator=self.admin_user,
        )
        NodeInstallTaskLog.objects.create(task=task, sequence=1, step="queued", level="info", message="queued")
        self.auth_client()

        list_response = self.client.get(f"/api/nodes/{node.uuid}/install/tasks", {"page": 1, "pageSize": 20})
        list_payload = list_response.json()
        self.assertEqual(list_payload["status"], 1)
        self.assertEqual(list_payload["data"]["total"], 1)
        self.assertEqual(list_payload["data"]["list"][0]["task_id"], task.task_id)

        detail_response = self.client.get(f"/api/nodes/{node.uuid}/install/tasks/{task.task_id}")
        detail_payload = detail_response.json()
        self.assertEqual(detail_payload["status"], 1)
        self.assertEqual(len(detail_payload["data"]["logs"]), 1)

        cancel_response = self.client.post(f"/api/nodes/{node.uuid}/install/cancel", {"task_id": task.task_id}, format="json")
        cancel_payload = cancel_response.json()
        self.assertEqual(cancel_payload["status"], 1)
        task.refresh_from_db()
        self.assertEqual(int(task.status), int(NodeInstallTask.Status.CANCELED))

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True):
            delete_response = self.client.delete(f"/api/nodes/{node.uuid}/install/credential", {"code": "123456"}, format="json")
        delete_payload = delete_response.json()
        self.assertEqual(delete_payload["status"], 1)
        self.assertFalse(NodeSshCredential.objects.filter(node=node).exists())

    def test_batch_install_creates_nodes_and_tasks(self):
        """批量安装应创建节点、安装任务与暂存凭据。"""
        from src.apps.node_manager.models import Node, NodeInstallTask, NodeSshCredential

        self.auth_client()
        payload = {
            "code": "123456",
            "nodes": [{
                "node_name": "batch-install-node",
                "description": "batch",
                "node_tags": [],
                "node_group": None,
                "ssh": self._ssh_payload(password="batch-secret"),
                "allow_unknown_host": True,
                "enable_docker": True,
            }],
        }

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-batch"):
            response = self.client.post("/api/nodes/install/batch", payload, format="json")

        response_payload = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response_payload["status"], 1)
        result = response_payload["data"]["tasks"][0]
        self.assertEqual(result["status"], "queued")
        node = Node.objects.get(name="batch-install-node")
        task = NodeInstallTask.objects.get(node=node)
        self.assertEqual(task.worker_task_id, "worker-batch")
        self.assertTrue(task.enable_docker)
        from src.apps.node_manager.services.node_installer.credential_store import load_ephemeral_ssh_credential
        self.assertIsNotNone(load_ephemeral_ssh_credential(task.task_id))
        self.assertFalse(NodeSshCredential.objects.filter(node=node).exists())

    def test_start_install_persists_auto_elevate_root_flag_and_detail_response(self):
        """auto_elevate_root 标志应持久化并在任务详情中返回。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("elevate-node")
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-elevate"):
            response = self._post_start(str(node.uuid), {"auto_elevate_root": True})

        payload = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], 1)
        task = NodeInstallTask.objects.get(node=node)
        self.assertTrue(task.auto_elevate_root)

        detail = self.client.get(f"/api/nodes/{node.uuid}/install/tasks/{task.task_id}").json()
        self.assertEqual(detail["data"]["auto_elevate_root"], True)

    def test_start_install_defaults_auto_elevate_root_off(self):
        """显式传 auto_elevate_root=False 时任务应保持关闭。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("elevate-off-node")
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-elevate-off"):
            response = self._post_start(str(node.uuid), {"auto_elevate_root": False})

        self.assertEqual(response.json()["status"], 1)
        task = NodeInstallTask.objects.get(node=node)
        self.assertFalse(task.auto_elevate_root)

    def test_start_install_defaults_auto_elevate_root_off_when_field_omitted(self):
        """省略 auto_elevate_root 字段时走 serializer 默认值 False，而不是报错。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("elevate-omit-node")
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-elevate-omit"):
            response = self._post_start(str(node.uuid))

        self.assertEqual(response.json()["status"], 1)
        task = NodeInstallTask.objects.get(node=node)
        self.assertFalse(task.auto_elevate_root)

    def test_start_install_rejects_unknown_fields(self):
        """安装启动端点应拒绝未知字段。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("elevate-unknown-node")
        self.auth_client()

        response = self._post_start(str(node.uuid), {"unexpected_param": 1})

        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeInstallTask.objects.filter(node=node).exists())

    def test_batch_install_persists_auto_elevate_root_flag(self):
        """批量安装应持久化 auto_elevate_root 标志。"""
        from src.apps.node_manager.models import Node, NodeInstallTask

        self.auth_client()
        payload = {
            "code": "123456",
            "nodes": [{
                "node_name": "batch-elevate-node",
                "ssh": self._ssh_payload(password="batch-secret"),
                "auto_elevate_root": True,
            }],
        }

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-batch-elevate"):
            response = self.client.post("/api/nodes/install/batch", payload, format="json")

        self.assertEqual(response.json()["status"], 1)
        node = Node.objects.get(name="batch-elevate-node")
        task = NodeInstallTask.objects.get(node=node)
        self.assertTrue(task.auto_elevate_root)

    def test_worker_handler_delegates_and_task_error_is_redacted(self):
        """worker handler 应委托服务执行，任务错误信息必须脱敏。"""
        from src.apps.node_manager.models import NodeInstallTask, NodeInstallTaskLog
        from src.apps.node_manager.services.node_installer.installer_service import _update_task_error
        from src.apps.workers.task_queue import get_handler

        import src.apps.workers.handlers  # noqa: F401

        node = self.create_node("worker-failure-node")
        task = NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.PENDING,
            target_host="192.0.2.30",
            initiator=self.admin_user,
        )

        handler = get_handler("node.install")
        self.assertTrue(callable(handler))
        with patch(
            "src.apps.node_manager.services.node_installer.installer_service.NodeInstallerService.run_worker_task",
            return_value={"success": False, "task_id": task.task_id},
        ) as run_worker:
            result = handler({"task_id": task.task_id, "node_uuid": str(node.uuid), "initiator_id": self.admin_user.id})
        run_worker.assert_called_once()
        self.assertFalse(result["success"])

        _update_task_error(task, 'password = "super-secret"')
        task.refresh_from_db()
        self.assertEqual(int(task.status), int(NodeInstallTask.Status.FAILED))
        self.assertNotIn("super-secret", task.error_message)
        logs = list(NodeInstallTaskLog.objects.filter(task=task).values_list("message", flat=True))
        self.assertFalse(any("super-secret" in item for item in logs))


class NodeInstallerWebsiteUrlTests(unittest.TestCase):
    """站点地址解析必须同时支持配置项与裸值两种形态。

    真实缺陷：``setting`` 的配置代理在已加载时直接返回裸 ``str``，旧实现
    无条件调用 ``.unwrap()`` 会抛 ``AttributeError`` 并被 ``except`` 吞掉，
    导致远程节点安装拿到不可达的 ``127.0.0.1:8000``，而且错误信息里看不到
    任何线索。
    """

    def test_config_value_accepts_bare_value_and_config_item(self) -> None:
        """配置读取同时接受裸值与配置项两种形态。"""
        from src.apps.node_manager.services.node_installer.installer_service import _config_value

        class _Item:
            """配置项测试替身：模拟带 unwrap 方法的配置包装对象。"""

            def unwrap(self):
                """返回裸值形式的配置内容。"""
                return "https://panel.example.com"

        self.assertEqual(_config_value("https://bare.example.com"), "https://bare.example.com")
        self.assertEqual(_config_value(_Item()), "https://panel.example.com")

    def test_website_url_uses_bare_value_from_config_proxy(self) -> None:
        """配置代理返回裸字符串时站点地址应直接采用。"""
        from src.apps.node_manager.services.node_installer import installer_service

        class _Base:
            """站点配置测试替身：持有裸值 website_url。"""

            website_url = "https://panel.example.com"

        class _Config:
            """配置容器测试替身：通过 base 属性暴露站点配置。"""

            base = _Base()

        class _AppConfig:
            """应用配置测试替身：提供 get_config 静态方法。"""

            @staticmethod
            def get_config():
                """返回配置容器测试替身。"""
                return _Config()

        with patch.object(
            installer_service.apps, "get_app_config", return_value=_AppConfig(),
        ):
            self.assertEqual(installer_service._website_url(), "https://panel.example.com")

    def test_website_url_reloads_from_database_when_cached_value_is_empty(self) -> None:
        """``ready()`` 期间装到空值时，必须主动从数据库重载再判定。

        真实缺陷：``AppConfig.ready()`` 在数据库可用前装载配置，把
        ``base.website_url`` 缓存成空串且永不刷新，导致远程安装一直回落到
        ``127.0.0.1:8000``。
        """
        from src.apps.node_manager.services.node_installer import installer_service
        from src.apps.setting.util import ConfigService as config_service_module

        class _StaleBase:
            """过期站点配置测试替身：website_url 为空串。"""

            website_url = ""

        class _StaleConfig:
            """过期配置容器测试替身。"""

            base = _StaleBase()

        class _FreshBase:
            """重载后的站点配置测试替身：携带有效 website_url。"""

            website_url = "https://panel.reloaded.example"

        class _FreshConfig:
            """重载后的配置容器测试替身。"""

            base = _FreshBase()

        class _AppConfig:
            """应用配置测试替身：记录 update_config 回写的配置。"""

            updated: object = None

            @staticmethod
            def get_config_entity():
                """返回过期的配置容器测试替身。"""
                return _StaleConfig()

            @classmethod
            def update_config(cls, config) -> None:
                """记录回写的配置供断言检查。"""
                cls.updated = config

        class _Loader:
            """配置加载器测试替身：返回重载后的配置。"""

            def load(self):
                """返回重载后的配置容器测试替身。"""
                return _FreshConfig()

        with patch.object(
            installer_service.apps, "get_app_config", return_value=_AppConfig(),
        ), patch.object(
            config_service_module, "ConfigLoader", _Loader,
        ):
            self.assertEqual(
                installer_service._website_url(), "https://panel.reloaded.example",
            )
        self.assertIsNotNone(_AppConfig.updated, "重载结果必须回写到 AppConfig")

    def test_website_url_warns_and_falls_back_when_reload_also_empty(self) -> None:
        """重载后仍为空时告警并回退到本地默认地址。"""
        from src.apps.node_manager.services.node_installer import installer_service
        from src.apps.setting.util import ConfigService as config_service_module

        class _Base:
            """站点配置测试替身：website_url 为空串。"""

            website_url = ""

        class _Config:
            """配置容器测试替身。"""

            base = _Base()

        class _AppConfig:
            """应用配置测试替身：重载结果仍为空。"""

            @staticmethod
            def get_config_entity():
                """返回空配置容器测试替身。"""
                return _Config()

            @staticmethod
            def update_config(config) -> None:
                """空操作，不记录回写内容。"""
                return None

        class _Loader:
            """配置加载器测试替身：重载后仍返回空配置。"""

            def load(self):
                """返回空配置容器测试替身。"""
                return _Config()

        with patch.object(
            installer_service.apps, "get_app_config", return_value=_AppConfig(),
        ), patch.object(
            config_service_module, "ConfigLoader", _Loader,
        ), patch.object(installer_service, "Log") as log:
            self.assertEqual(installer_service._website_url(), "http://127.0.0.1:8000")
        self.assertTrue(log.warning.called, "站点地址缺失必须留下可诊断告警")


class _FakeConnResult:
    """模拟异步 SSH 连接执行结果的测试替身。"""

    def __init__(self, stdout: str = "", stderr: str = "", exit_status: int = 0):
        """保存标准输出、标准错误与退出状态。"""
        self.stdout = stdout
        self.stderr = stderr
        self.exit_status = exit_status


class RootElevationTests(unittest.IsolatedAsyncioTestCase):
    """自动提权探测与 sudo 前缀行为。"""

    def _session(self) -> tuple:
        """构造绑定 mock 连接的 SSH 会话。"""
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.ssh_executor import SshSession

        conn = AsyncMock()
        return SshSession(conn), conn

    def _linux(self):
        """构造 Linux x86_64 目标平台。"""
        from src.apps.node_manager.services.node_installer.contracts import TargetPlatform
        return TargetPlatform(os_name="linux", arch="x86_64")

    def _windows(self):
        """构造 Windows amd64 目标平台。"""
        from src.apps.node_manager.services.node_installer.contracts import TargetPlatform
        return TargetPlatform(os_name="windows", arch="amd64")

    async def test_run_prefixes_sudo_only_when_elevated(self):
        """仅在已提权状态下命令才附加 sudo 前缀。"""
        from src.apps.node_manager.services.node_installer.ssh_executor import SUDO_ELEVATE_PREFIX

        session, conn = self._session()
        conn.run.return_value = _FakeConnResult("0")
        await session.run("probe", "id -u")
        self.assertEqual(conn.run.call_args.args[0], "id -u")
        session.elevated = True
        await session.run("probe", "id -u")
        self.assertEqual(conn.run.call_args.args[0], SUDO_ELEVATE_PREFIX + "sh -c 'id -u'")

    async def test_linux_root_user_needs_no_elevation(self):
        """Linux root 用户无需提权。"""
        from src.apps.node_manager.services.node_installer.ssh_executor import ensure_root_elevation

        session, conn = self._session()
        conn.run.return_value = _FakeConnResult("0")
        await ensure_root_elevation(session, self._linux(), "root")
        self.assertFalse(session.elevated)
        self.assertEqual(conn.run.call_count, 1)

    async def test_linux_non_root_with_passwordless_sudo_elevates(self):
        """非 root 且免密 sudo 可用时自动提权。"""
        from src.apps.node_manager.services.node_installer.ssh_executor import ensure_root_elevation

        session, conn = self._session()
        conn.run.side_effect = [_FakeConnResult("1000"), _FakeConnResult("")]
        await ensure_root_elevation(session, self._linux(), "deploy")
        self.assertTrue(session.elevated)
        self.assertEqual(conn.run.call_args.args[0], "sudo -n true")

    async def test_linux_non_root_without_passwordless_sudo_fails_fast(self):
        """非 root 且免密 sudo 不可用时快速失败并给出可诊断错误。"""
        from src.apps.node_manager.services.node_installer.ssh_executor import ensure_root_elevation

        session, conn = self._session()
        conn.run.side_effect = [_FakeConnResult("1000"), _FakeConnResult("sudo: a password is required", "", 1)]
        with self.assertRaises(RuntimeError) as ctx:
            await ensure_root_elevation(session, self._linux(), "deploy")
        self.assertIn("免密 sudo", str(ctx.exception))
        self.assertIn("deploy", str(ctx.exception))
        self.assertFalse(session.elevated)

    async def test_windows_non_admin_fails_with_clear_error(self):
        """Windows 非管理员账户提权失败并给出明确错误。"""
        from src.apps.node_manager.services.node_installer.ssh_executor import ensure_root_elevation

        session, conn = self._session()
        conn.run.return_value = _FakeConnResult("", "", 1)
        with self.assertRaises(RuntimeError) as ctx:
            await ensure_root_elevation(session, self._windows(), "admin")
        self.assertIn("管理员", str(ctx.exception))
        self.assertFalse(session.elevated)

    async def test_windows_admin_passes_without_elevation(self):
        """Windows 管理员账户无需额外提权步骤。"""
        from src.apps.node_manager.services.node_installer.ssh_executor import ensure_root_elevation

        session, conn = self._session()
        conn.run.return_value = _FakeConnResult("", "", 0)
        await ensure_root_elevation(session, self._windows(), "admin")
        self.assertFalse(session.elevated)

    async def test_non_root_with_password_sudo_success_elevates(self):
        """非 root 且免密 sudo 不可用时，提供的 sudo 密码经 stdin 校验通过则提权。"""
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.ssh_executor import ensure_root_elevation

        session, conn = self._session()
        conn.run.side_effect = [_FakeConnResult("1000"), _FakeConnResult("sudo: a password is required", "", 1)]
        stdin_calls: list = []

        async def fake_run_stdin(step, command, stdin_text, *, timeout=None, check=False):
            """记录 stdin 调用并模拟 sudo 密码校验成功。"""
            stdin_calls.append((step, command, stdin_text))
            return InstallStepResult(step=step, success=True, log="")

        session.run_stdin = fake_run_stdin
        await ensure_root_elevation(session, self._linux(), "deploy", sudo_password="sudo-pw")
        self.assertTrue(session.elevated)
        self.assertEqual(session.sudo_password, "sudo-pw")
        self.assertEqual(len(stdin_calls), 1)
        self.assertEqual(stdin_calls[0][0], "privilege_check_sudo_password")
        self.assertEqual(stdin_calls[0][1], "sudo -S -p '' true")
        self.assertEqual(stdin_calls[0][2], "sudo-pw")

    async def test_non_root_with_wrong_password_raises_rejected(self):
        """sudo 密码被拒绝时抛 SudoPasswordRequiredError，并提示重新输入。"""
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.ssh_executor import (
            SudoPasswordRequiredError,
            ensure_root_elevation,
        )

        session, conn = self._session()
        conn.run.side_effect = [_FakeConnResult("1000"), _FakeConnResult("sudo: a password is required", "", 1)]

        async def fake_run_stdin(step, command, stdin_text, *, timeout=None, check=False):
            """模拟 sudo 密码校验失败。"""
            return InstallStepResult(step=step, success=False, log="sudo: password incorrect")

        session.run_stdin = fake_run_stdin
        with self.assertRaises(SudoPasswordRequiredError) as ctx:
            await ensure_root_elevation(session, self._linux(), "deploy", sudo_password="wrong")
        self.assertIn("被拒绝", str(ctx.exception))
        self.assertFalse(session.elevated)
        self.assertIsNone(session.sudo_password)

    async def test_non_root_without_password_raises_enter_hint(self):
        """无密码可尝试（密钥登录）时抛 SudoPasswordRequiredError，并提示输入密码。"""
        from src.apps.node_manager.services.node_installer.ssh_executor import (
            SudoPasswordRequiredError,
            ensure_root_elevation,
        )

        session, conn = self._session()
        conn.run.side_effect = [_FakeConnResult("1000"), _FakeConnResult("sudo: a password is required", "", 1)]
        with self.assertRaises(SudoPasswordRequiredError) as ctx:
            await ensure_root_elevation(session, self._linux(), "deploy")
        self.assertIn("请输入", str(ctx.exception))
        self.assertFalse(session.elevated)

    async def test_run_with_password_elevation_feeds_password_via_stdin(self):
        """提权且持 sudo 密码时，命令走 stdin 通道，密码不出现在命令行。"""
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.ssh_executor import SUDO_PASSWORD_PREFIX, SshSession

        conn = AsyncMock()
        session = SshSession(conn)
        session.elevated = True
        session.sudo_password = "secret-pw"
        session.run_stdin = AsyncMock(return_value=InstallStepResult("s", True, ""))
        await session.run("probe", "whoami")
        session.run_stdin.assert_called_once()
        args, _ = session.run_stdin.call_args
        self.assertEqual(args[1], SUDO_PASSWORD_PREFIX + "sh -c 'exec </dev/null; whoami'")
        self.assertEqual(args[2], "secret-pw")
        self.assertNotIn("secret-pw", args[1], "密码不得出现在命令行中")
        conn.run.assert_not_called()


class LinuxElevatedDeployTests(unittest.IsolatedAsyncioTestCase):
    """提权模式下 Linux 部署：文件经临时路径 + sudo install，CA 变量经 env 注入。"""

    def _plan(self, *, with_ca: bool):
        """构造含或不含面板 CA 的安装计划。"""
        from src.apps.node_manager.services.node_installer.contracts import (
            InstallArtifact,
            InstallArtifactBundle,
            InstallPlan,
            PlainSshCredential,
            TargetPlatform,
        )

        bundle = InstallArtifactBundle(
            install_script=InstallArtifact("install.sh", "https://panel.example/a/install.sh", "sha-install"),
            source=InstallArtifact("src.tar.gz", "https://panel.example/a/src.tar.gz", "sha-source"),
            requirements=InstallArtifact("requirements.txt", "https://panel.example/a/requirements.txt", "sha-req"),
        )
        return InstallPlan(
            task_id="task-abc",
            node_uuid="node-1",
            node_name="node",
            action=1,
            website_url="https://panel.example",
            node_token="tok",
            credential=PlainSshCredential(host="192.0.2.1", port=22, username="deploy", auth_method=1),
            allow_unknown_host=False,
            use_saved_credential=False,
            enable_docker=False,
            auto_elevate_root=with_ca,
            python_version="3.11",
            platform=TargetPlatform(os_name="linux", arch="x86_64"),
            artifacts=bundle,
            config_toml='server = {}\n',
            panel_ca_pem="PEM" if with_ca else "",
        )

    @staticmethod
    def _run_commands(session) -> dict:
        """提取会话执行过的命令映射（步骤名到命令）。"""
        return {call.args[0]: call.args[1] for call in session.run.call_args_list}

    @staticmethod
    async def _no_op_emit(result) -> None:
        """空进度回调，忽略安装步骤事件。"""
        return None

    async def test_elevated_mode_deploys_files_via_tmp_and_sudo_install(self):
        """提权模式经临时路径与 sudo install 部署文件，禁止 SFTP 直写系统目录。"""
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.platform_linux import install as install_linux

        session = AsyncMock()
        session.elevated = True
        session.run.return_value = InstallStepResult("s", True, "")
        await install_linux(self._plan(with_ca=True), session, self._no_op_emit)

        calls = self._run_commands(session)
        self.assertEqual(
            calls["install_config"],
            "install -m 600 /tmp/.tenon-task-abc-config.toml /opt/node-client/config.toml && rm -f /tmp/.tenon-task-abc-config.toml",
        )
        self.assertTrue(calls["install_panel_ca"].startswith("install -m 644 /tmp/.tenon-task-abc-panel-ca.pem"))
        put_targets = [call.args[0] for call in session.put_text.call_args_list]
        self.assertIn("/tmp/.tenon-task-abc-config.toml", put_targets)
        self.assertIn("/tmp/.tenon-task-abc-panel-ca.pem", put_targets)
        self.assertNotIn("/opt/node-client/config.toml", put_targets, "提权模式禁止 SFTP 直写系统目录")
        run_script = calls["run_install_script"]
        self.assertTrue(run_script.startswith("env TENON_SOURCE_CA="), run_script)
        self.assertNotIn("env env", run_script)

    async def test_non_elevated_mode_writes_final_paths_directly(self):
        """非提权模式直接写最终路径，不走 sudo install。"""
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.platform_linux import install as install_linux

        session = AsyncMock()
        session.elevated = False
        session.run.return_value = InstallStepResult("s", True, "")
        await install_linux(self._plan(with_ca=False), session, self._no_op_emit)

        calls = self._run_commands(session)
        self.assertNotIn("install_config", calls)
        self.assertNotIn("install_panel_ca", calls)
        put_targets = [call.args[0] for call in session.put_text.call_args_list]
        self.assertEqual(put_targets, ["/opt/node-client/config.toml"])
        self.assertTrue(calls["run_install_script"].startswith("bash /tmp/tenon-task-abc-install.sh"), calls["run_install_script"])

    async def test_pip_index_url_env_propagated_to_install_script(self):
        """T15 新契约：面板进程 PIP_INDEX_URL 不再透传；受控入口
        （TENON_PIP_PROXY_INDEX_URL）已配置时安装命令显式携带。"""
        import os
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.platform_linux import install as install_linux

        session = AsyncMock()
        session.elevated = False
        session.run.return_value = InstallStepResult("s", True, "")
        env = {key: value for key, value in os.environ.items() if key not in ("PIP_INDEX_URL", "TENON_PIP_PROXY_INDEX_URL")}
        with patch.dict(os.environ, {
            **env,
            "PIP_INDEX_URL": "https://legacy-env.example/simple",
            "TENON_PIP_PROXY_INDEX_URL": "https://proxy.example/pip/simple",
        }, clear=True):
            await install_linux(self._plan(with_ca=False), session, self._no_op_emit)
        run_script = self._run_commands(session)["run_install_script"]
        self.assertIn("--pip-index-url", run_script, run_script)
        self.assertIn("https://proxy.example/pip/simple", run_script, run_script)
        # 旧环境变量语义已退役：不得透传面板进程 PIP_INDEX_URL
        self.assertNotIn("legacy-env.example", run_script, run_script)

    async def test_no_pip_index_arg_when_env_unset(self):
        """受控入口未配置且无默认源组时不传 --pip-index-url，由脚本内置镜像兜底。"""
        import os
        from unittest.mock import AsyncMock
        from src.apps.node_manager.services.node_installer.contracts import InstallStepResult
        from src.apps.node_manager.services.node_installer.platform_linux import install as install_linux

        session = AsyncMock()
        session.elevated = False
        session.run.return_value = InstallStepResult("s", True, "")
        env = {key: value for key, value in os.environ.items() if key not in ("PIP_INDEX_URL", "TENON_PIP_PROXY_INDEX_URL")}
        with patch.dict(os.environ, env, clear=True):
            await install_linux(self._plan(with_ca=False), session, self._no_op_emit)
        run_script = self._run_commands(session)["run_install_script"]
        self.assertNotIn("--pip-index-url", run_script, run_script)


class SudoPasswordStoreTests(BaseTestCase):
    """sudo 密码短时效暂存的加密、归属与一次性消费契约。"""

    def test_store_consume_roundtrip_and_consume_once(self):
        """存入后可消费一次，二次消费返回 None。"""
        from src.apps.node_manager.services.node_installer.sudo_password_store import (
            consume_sudo_password,
            store_sudo_password,
        )

        store_sudo_password("task-1", "s3cret-pw")
        self.assertEqual(consume_sudo_password("task-1"), "s3cret-pw")
        # 消费一次后即失效
        self.assertIsNone(consume_sudo_password("task-1"))

    def test_consume_isolated_per_task(self):
        """密码暂存按任务隔离，跨任务消费不误删他人票据。"""
        from src.apps.node_manager.services.node_installer.sudo_password_store import (
            consume_sudo_password,
            store_sudo_password,
        )

        store_sudo_password("task-a", "pw-a")
        # 其他任务取不到，且不会误删 task-a 的票据
        self.assertIsNone(consume_sudo_password("task-b"))
        self.assertEqual(consume_sudo_password("task-a"), "pw-a")

    def test_missing_task_returns_none(self):
        """未存入过密码的任务消费时返回 None。"""
        from src.apps.node_manager.services.node_installer.sudo_password_store import consume_sudo_password

        self.assertIsNone(consume_sudo_password("never-stored"))

    def test_store_rejects_blank_and_overlong(self):
        """空白密码、超长密码与空任务 ID 均被拒绝。"""
        from src.apps.node_manager.services.node_installer.sudo_password_store import store_sudo_password

        with self.assertRaises(ValueError):
            store_sudo_password("task-1", "   ")
        with self.assertRaises(ValueError):
            store_sudo_password("task-1", "x" * 513)
        with self.assertRaises(ValueError):
            store_sudo_password("", "pw")


class SudoStateTransitionTests(BaseTestCase):
    """WAITING_SUDO_PASSWORD 状态机的原子转换与序列化标记。"""

    def _task(self, status):
        """创建指定状态的节点安装任务。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node()
        return NodeInstallTask.objects.create(node=node, action=NodeInstallTask.Action.INSTALL, status=status)

    def test_mark_waiting_sudo_only_from_running(self):
        """仅 RUNNING 状态可转入等待 sudo 密码，其他状态拒绝。"""
        from src.apps.node_manager.models import NodeInstallTask
        from src.apps.node_manager.services.node_installer.installer_service import _mark_task_waiting_sudo

        running = self._task(NodeInstallTask.Status.RUNNING)
        self.assertTrue(_mark_task_waiting_sudo(running, "需要 sudo 密码"))
        running.refresh_from_db()
        self.assertEqual(running.status, NodeInstallTask.Status.WAITING_SUDO_PASSWORD)
        self.assertTrue(running.logs.filter(step="waiting_sudo_password").exists())

        canceled = self._task(NodeInstallTask.Status.CANCELED)
        self.assertFalse(_mark_task_waiting_sudo(canceled, "需要 sudo 密码"))
        canceled.refresh_from_db()
        self.assertEqual(canceled.status, NodeInstallTask.Status.CANCELED)

    def test_mark_running_resume_keeps_started_at(self):
        """从等待 sudo 恢复运行时保留原开始时间并记录日志。"""
        from django.utils import timezone

        from src.apps.node_manager.models import NodeInstallTask
        from src.apps.node_manager.services.node_installer.installer_service import _mark_task_running

        waiting = self._task(NodeInstallTask.Status.WAITING_SUDO_PASSWORD)
        original_start = timezone.now()
        waiting.started_at = original_start
        waiting.save(update_fields=["started_at"])
        self.assertTrue(_mark_task_running(waiting))
        waiting.refresh_from_db()
        self.assertEqual(waiting.status, NodeInstallTask.Status.RUNNING)
        self.assertEqual(waiting.started_at, original_start, "重入不应重置开始时间")
        self.assertTrue(waiting.logs.filter(message__contains="sudo 密码已接收").exists())

    def test_mark_running_from_pending_sets_started_at(self):
        """从 PENDING 转入运行时设置开始时间。"""
        from src.apps.node_manager.models import NodeInstallTask
        from src.apps.node_manager.services.node_installer.installer_service import _mark_task_running

        pending = self._task(NodeInstallTask.Status.PENDING)
        self.assertTrue(_mark_task_running(pending))
        pending.refresh_from_db()
        self.assertIsNotNone(pending.started_at)

    def test_mark_running_rejects_terminal(self):
        """终态任务不允许再转入运行状态。"""
        from src.apps.node_manager.models import NodeInstallTask
        from src.apps.node_manager.services.node_installer.installer_service import _mark_task_running

        finished = self._task(NodeInstallTask.Status.SUCCESS)
        self.assertFalse(_mark_task_running(finished))
        finished.refresh_from_db()
        self.assertEqual(finished.status, NodeInstallTask.Status.SUCCESS)

    def test_serialize_task_marks_needs_sudo_password(self):
        """序列化时仅等待 sudo 密码状态标记 needs_sudo_password。"""
        from src.apps.node_manager.models import NodeInstallTask
        from src.apps.node_manager.services.node_installer.installer_service import _serialize_task

        waiting = self._task(NodeInstallTask.Status.WAITING_SUDO_PASSWORD)
        self.assertTrue(_serialize_task(waiting)["needs_sudo_password"])
        running = self._task(NodeInstallTask.Status.RUNNING)
        self.assertFalse(_serialize_task(running)["needs_sudo_password"])


class NodeInstallSudoPasswordApiTests(BaseTestCase):
    """提交 sudo 密码端点的权限、状态守卫、幂等与密码安全。"""

    def _waiting_task(self, name="sudo-api-node"):
        """创建节点与等待 sudo 密码的安装任务。"""
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node(name)
        task = NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.WAITING_SUDO_PASSWORD,
            target_host="192.0.2.30",
            initiator=self.admin_user,
        )
        return node, task

    def _post_sudo(self, node_uuid, task_id, body):
        """向 sudo 密码提交端点发送请求。"""
        return self.client.post(
            f"/api/nodes/{node_uuid}/install/tasks/{task_id}/sudo-password", body, format="json"
        )

    def test_submit_happy_path_stores_password_and_requeues(self):
        """正常提交 sudo 密码应暂存密码并重新入队任务。"""
        from unittest.mock import patch

        from src.apps.node_manager.models import NodeInstallTask
        from src.apps.node_manager.services.node_installer.sudo_password_store import consume_sudo_password

        node, task = self._waiting_task()
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-sudo-1") as enqueue:
            response = self._post_sudo(str(node.uuid), task.task_id, {"password": "sudo-pw"})

        payload = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], 1)
        self.assertTrue(payload["data"]["needs_sudo_password"])
        task.refresh_from_db()
        self.assertEqual(task.worker_task_id, "worker-sudo-1")
        enqueue.assert_called_once()
        kwargs = enqueue.call_args.kwargs
        self.assertEqual(kwargs["queue"], "node-install")
        self.assertEqual(kwargs["task_type"], "node.install")
        self.assertTrue(kwargs["idempotency_key"].startswith(f"node-install:{task.task_id}:sudo:"))
        self.assertEqual(consume_sudo_password(task.task_id), "sudo-pw")

    def test_submit_rejects_non_waiting_status(self):
        """非等待 sudo 密码状态的任务拒绝提交密码。"""
        from unittest.mock import patch

        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("sudo-bad-status-node")
        task = NodeInstallTask.objects.create(node=node, action=NodeInstallTask.Action.INSTALL, status=NodeInstallTask.Status.RUNNING)
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue") as enqueue:
            response = self._post_sudo(str(node.uuid), task.task_id, {"password": "sudo-pw"})

        payload = response.json()
        self.assertEqual(payload["status"], 0)
        self.assertEqual(payload.get("code"), "INVALID_PARAMS")
        task.refresh_from_db()
        self.assertEqual(task.status, NodeInstallTask.Status.RUNNING)
        enqueue.assert_not_called()

    def test_submit_rejects_unknown_field(self):
        """sudo 密码提交端点拒绝未知字段。"""
        node, task = self._waiting_task()
        self.auth_client()

        response = self._post_sudo(str(node.uuid), task.task_id, {"password": "p", "evil": 1})

        self.assertEqual(response.status_code, 400)

    def test_submit_requires_otp(self):
        """提交 sudo 密码必须通过 OTP 校验。"""
        from unittest.mock import patch

        node, task = self._waiting_task()
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=False), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue") as enqueue:
            response = self._post_sudo(str(node.uuid), task.task_id, {"password": "sudo-pw"})

        payload = response.json()
        self.assertEqual(payload["status"], 0)
        self.assertEqual(payload.get("code"), "OTP_VERIFY_FAILED")
        enqueue.assert_not_called()

    def test_submit_rejects_blank_password(self):
        """空白 sudo 密码被拒绝。"""
        from unittest.mock import patch

        node, task = self._waiting_task()
        self.auth_client()

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue") as enqueue:
            response = self._post_sudo(str(node.uuid), task.task_id, {"password": "   "})

        payload = response.json()
        self.assertEqual(payload["status"], 0)
        self.assertEqual(payload.get("code"), "INVALID_PARAMS")
        enqueue.assert_not_called()

    def test_regular_user_cannot_submit_sudo_password(self):
        """普通用户无权限提交 sudo 密码。"""
        node, task = self._waiting_task()
        self.auth_client(self.regular_token)

        response = self._post_sudo(str(node.uuid), task.task_id, {"password": "sudo-pw"})

        self.assertEqual(response.status_code, 403)

    def test_task_not_found(self):
        """任务不存在时返回 INVALID_PARAMS。"""
        node, _ = self._waiting_task()
        self.auth_client()

        response = self._post_sudo(str(node.uuid), "missing-task", {"password": "sudo-pw"})

        payload = response.json()
        self.assertEqual(payload["status"], 0)
        self.assertEqual(payload.get("code"), "INVALID_PARAMS")
