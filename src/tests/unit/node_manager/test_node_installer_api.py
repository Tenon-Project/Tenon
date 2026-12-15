from __future__ import annotations

import tomllib
import unittest
from unittest.mock import patch

from src.tests.base import BaseTestCase


class QuotaMountCheckTests(unittest.IsolatedAsyncioTestCase):
    async def test_service_capability_warning_does_not_fail_installation(self):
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
    def test_render_config_rejects_display_name_as_uuid(self):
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

    def _ssh_payload(self, *, password: str = "ssh-secret") -> dict:
        return {
            "host": "192.0.2.10",
            "port": 22,
            "username": "root",
            "auth_method": "password",
            "password": password,
        }

    def _post_start(self, node_uuid: str, payload: dict | None = None):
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
        from src.apps.node_manager.models import NodeInstallTask, NodeInstallTaskLog, NodeSshCredential
        from src.apps.node_manager.services.node_installer.credential_store import read_plain_credential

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
        credential = NodeSshCredential.objects.get(node=node)
        self.assertEqual(int(task.status), int(NodeInstallTask.Status.PENDING))
        self.assertEqual(task.worker_task_id, "worker-1")
        self.assertEqual(task.target_host, "192.0.2.10")
        self.assertNotIn("ssh-secret", credential.secret_ciphertext)
        self.assertEqual(read_plain_credential(node).password, "ssh-secret")
        self.assertEqual(NodeInstallTaskLog.objects.filter(task=task).count(), 1)
        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.kwargs["queue"], "node-install")
        self.assertEqual(enqueue.call_args.kwargs["task_type"], "node.install")

        credential_response = self.client.get(f"/api/nodes/{node.uuid}/install/credential")
        credential_payload = credential_response.json()
        self.assertEqual(credential_payload["status"], 1)
        self.assertTrue(credential_payload["data"]["exists"])
        self.assertNotIn("secret", credential_payload["data"])

    def test_start_install_rejects_invalid_otp_before_creating_task(self):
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

    def test_regular_user_cannot_start_install(self):
        from src.apps.node_manager.models import NodeInstallTask

        node = self.create_node("regular-denied-node")
        self.auth_client(self.regular_token)

        response = self._post_start(str(node.uuid))

        payload = response.json()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(payload["status"], 0)
        self.assertFalse(NodeInstallTask.objects.exists())

    def test_list_detail_cancel_and_delete_credential_endpoints(self):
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
        self.assertTrue(NodeSshCredential.objects.filter(node=node).exists())

    def test_worker_handler_delegates_and_task_error_is_redacted(self):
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
        from src.apps.node_manager.services.node_installer.installer_service import _config_value

        class _Item:
            def unwrap(self):
                return "https://panel.example.com"

        self.assertEqual(_config_value("https://bare.example.com"), "https://bare.example.com")
        self.assertEqual(_config_value(_Item()), "https://panel.example.com")

    def test_website_url_uses_bare_value_from_config_proxy(self) -> None:
        from src.apps.node_manager.services.node_installer import installer_service

        class _Base:
            website_url = "https://panel.example.com"

        class _Config:
            base = _Base()

        class _AppConfig:
            @staticmethod
            def get_config():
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
            website_url = ""

        class _StaleConfig:
            base = _StaleBase()

        class _FreshBase:
            website_url = "https://panel.reloaded.example"

        class _FreshConfig:
            base = _FreshBase()

        class _AppConfig:
            updated: object = None

            @staticmethod
            def get_config_entity():
                return _StaleConfig()

            @classmethod
            def update_config(cls, config) -> None:
                cls.updated = config

        class _Loader:
            def load(self):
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
        from src.apps.node_manager.services.node_installer import installer_service
        from src.apps.setting.util import ConfigService as config_service_module

        class _Base:
            website_url = ""

        class _Config:
            base = _Base()

        class _AppConfig:
            @staticmethod
            def get_config_entity():
                return _Config()

            @staticmethod
            def update_config(config) -> None:
                return None

        class _Loader:
            def load(self):
                return _Config()

        with patch.object(
            installer_service.apps, "get_app_config", return_value=_AppConfig(),
        ), patch.object(
            config_service_module, "ConfigLoader", _Loader,
        ), patch.object(installer_service, "Log") as log:
            self.assertEqual(installer_service._website_url(), "http://127.0.0.1:8000")
        self.assertTrue(log.warning.called, "站点地址缺失必须留下可诊断告警")
