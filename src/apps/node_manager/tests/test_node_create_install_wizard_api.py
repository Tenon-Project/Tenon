"""节点创建/安装重构（阶段 1）后端 API、配置渲染、权限边界与安全测试。"""
from __future__ import annotations

import json
import tomllib
from unittest.mock import AsyncMock, patch

from django.core.cache import cache

from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.node_manager.models import Node, NodeInstallTask, Node_AlarmSetting
from src.apps.node_manager.services.node_installer.config_writer import render_config_toml
from src.apps.node_manager.services.node_installer.contracts import InstallArtifact, InstallArtifactBundle, InstallStepResult, TargetPlatform
from src.apps.node_manager.services.node_installer.safe_config import (
    SAFE_CONFIG_DEFAULTS,
    SAFE_CONFIG_PRESETS,
    normalize_safe_config,
    validate_safe_config_overrides,
)
from src.tests.base import BaseTestCase


class SafeConfigAndRenderTests(BaseTestCase):
    """安全配置白名单校验、依赖归一化与统一 config.toml 渲染测试。"""

    def test_validate_safe_config_rejects_unknown_keys_and_path_traversal(self) -> None:
        """未知安全开关、非布尔类型和含 .. 的根目录均必须被拒绝。"""
        with self.assertRaises(ValueError):
            validate_safe_config_overrides({"arbitrary_flag": True})
        with self.assertRaises(ValueError):
            validate_safe_config_overrides({"execute_command": "yes"})
        with self.assertRaises(ValueError):
            validate_safe_config_overrides({"file_manager_root": "../etc/passwd"})
        with self.assertRaises(ValueError):
            validate_safe_config_overrides({"file_manager_root": "/tmp/\x00bad"})

    def test_normalize_safe_config_enforces_parent_child_dependencies(self) -> None:
        """关闭父开关时自动清零子开关；未开启自定义根目录时回落默认路径。"""
        normalized = normalize_safe_config({
            "file_manager": False,
            "file_manager_write": True,
            "allow_custom_file_manager_root": True,
            "file_manager_root": "/srv/custom",
            "docker_manager": False,
            "docker_container_manage": True,
            "load_plugins": False,
            "load_plugin_dependencies": True,
        })
        self.assertFalse(normalized["file_manager_write"])
        self.assertFalse(normalized["allow_custom_file_manager_root"])
        self.assertEqual(normalized["file_manager_root"], "data/file_manager")
        self.assertFalse(normalized["docker_container_manage"])
        self.assertFalse(normalized["load_plugin_dependencies"])

    def test_render_config_toml_supports_presets_and_keeps_security_baseline(self) -> None:
        """渲染结果始终合法可解析，保留 mTLS / 插件签名公钥与安全基线。"""
        content = render_config_toml(
            website_url="https://panel.example.com:8443",
            node_name="ops-node-01",
            node_uuid="bcc158a4-7bd2-4512-bae1-58d084a99325",
            node_token="token-abc",
            safe_config=SAFE_CONFIG_PRESETS["standard_ops"],
            trusted_plugin_signing_keys=("kid-1:pubkey",),
            gateway_endpoint="gw.example.com:9443",
            panel_ca_file="/opt/node-client/panel-ca.pem",
        )
        parsed = tomllib.loads(content)
        self.assertTrue(parsed["server"]["require_mtls"])
        self.assertEqual(parsed["server"]["gateway_grpc_endpoint"], "gw.example.com:9443")
        self.assertEqual(parsed["server"]["panel_tls_ca_file"], "/opt/node-client/panel-ca.pem")
        self.assertTrue(parsed["safe"]["execute_command"])
        self.assertTrue(parsed["safe"]["connect_terminal"])
        self.assertTrue(parsed["safe"]["strict_command_policy"])
        self.assertTrue(parsed["safe"]["node_upgrade"])
        self.assertEqual(parsed["plugin_runtime"]["trusted_signing_keys"], ["kid-1:pubkey"])


class NodeWizardApiTests(BaseTestCase):
    """创建向导新增与增强 API（名称预检、SSH 预检、手动部署引导、批量安装与权限边界）测试。"""

    def setUp(self) -> None:
        """清理缓存中的速率计数器，确保测试互不干扰。"""
        super().setUp()
        cache.clear()
        from src.apps.node_manager.tests.registered_agent_release import register_ordinary_release
        register_ordinary_release(self)

    def _create_role_user(self, username: str, permissions: list[str]):
        """创建带指定权限码列表的测试用户并返回 (user, access_token)。"""
        from src.util.jwtUtils import generate_access_token

        group = self.create_permission_group(f"grp_{username}", permissions=permissions)
        user = self.create_user(username, permission_group=group)
        return user, generate_access_token(user.id, user.userName)

    def test_previous_install_task_writer_can_insert_after_safe_config_migration(self) -> None:
        """回滚旧镜像时，历史 ORM 不认识新字段也必须还能创建安装任务。"""
        from django.db import connection
        from django.db.migrations.executor import MigrationExecutor

        node = self.create_node("old-image-writer")
        historical = MigrationExecutor(connection).loader.project_state([
            ("node_manager", "0076_node_delete_requested_at_node_delete_requested_by_and_more"),
        ]).apps.get_model("node_manager", "NodeInstallTask")
        old_task = historical.objects.create(node_id=node.pk)
        self.assertEqual(NodeInstallTask.objects.get(pk=old_task.pk).safe_config, {})

    def test_validate_node_names_detects_db_duplicates_batch_duplicates_and_invalid(self) -> None:
        """名称预检识别库内重名、批次内重名与非法格式，并拒绝未知字段。"""
        self.create_node("existing-node")
        self.auth_client()

        too_long = "n" * 101
        resp = self.client.post(
            "/api/nodes/validate-names",
            {"names": ["existing-node", "fresh-node", "fresh-node", too_long]},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertIn("existing-node", data["duplicates"])
        self.assertIn("fresh-node", data["duplicates"])
        self.assertIn(too_long, data["invalid"])

        bad = self.client.post(
            "/api/nodes/validate-names",
            {"names": ["ok"], "extra": 1},
            format="json",
        )
        self.assertEqual(bad.status_code, 400)

    def test_operator_with_only_node_edit_cannot_create_import_or_batch_install(self) -> None:
        """仅拥有 node.edit（无 node.create）的运维用户必须被全部创建/导入/批量安装接口 403 拒绝。"""
        _, op_token = self._create_role_user("op-no-create", ["node.view", "node.edit"])
        self.auth_client(op_token)

        r1 = self.client.post("/api/nodes/validate-names", {"names": ["n1"]}, format="json")
        self.assertEqual(r1.status_code, 403)

        r2 = self.client.post(
            "/api/nodes/import/save",
            {"code": "123456", "nodes": [{"node_name": "op-imported"}]},
            format="json",
        )
        self.assertEqual(r2.status_code, 403)
        self.assertFalse(Node.objects.filter(name="op-imported").exists())

        r3 = self.client.post(
            "/api/nodes/install/batch",
            {
                "code": "123456",
                "nodes": [{
                    "node_name": "op-batch-node",
                    "ssh": {
                        "host": "192.0.2.10",
                        "port": 22,
                        "username": "root",
                        "auth_method": "password",
                        "password": "secret",
                    },
                }],
            },
            format="json",
        )
        self.assertEqual(r3.status_code, 403)
        self.assertFalse(Node.objects.filter(name="op-batch-node").exists())

    def test_create_only_admin_cannot_batch_install_but_can_use_manual_guide_via_deploy_ticket(self) -> None:
        """仅拥有 node.create（无 node.edit）的管理员不可发起批量 SSH 安装，但可用新建返回的 deploy_ticket 获取手动部署引导。"""
        _, creator_token = self._create_role_user("creator-only", ["node.view", "node.create"])
        _, other_token = self._create_role_user("other-viewer", ["node.view"])
        self.auth_client(creator_token)

        # 不能发起批量 SSH 安装（缺 node.edit）
        batch_resp = self.client.post(
            "/api/nodes/install/batch",
            {
                "code": "123456",
                "nodes": [{
                    "node_name": "creator-batch",
                    "ssh": {
                        "host": "192.0.2.11",
                        "port": 22,
                        "username": "root",
                        "auth_method": "password",
                        "password": "secret",
                    },
                }],
            },
            format="json",
        )
        self.assertEqual(batch_resp.status_code, 403)

        # 可以创建节点并收到 deploy_ticket
        create_resp = self.client.post(
            "/api/nodes/",
            {"node_name": "manual-wizard-node", "node_description": "desc", "node_tags": ["gpu"]},
            format="json",
        )
        self.assertEqual(create_resp.status_code, 200)
        created = create_resp.json()["data"]
        node_uuid = created["node_uuid"]
        deploy_ticket = created["deploy_ticket"]
        self.assertTrue(deploy_ticket)

        # 使用自己的 deploy_ticket 多次切换平台与安全配置渲染手动引导（免 OTP）
        bundle = InstallArtifactBundle(
            install_script=InstallArtifact("install.sh", "https://panel.example.com/s3/install.sh", "a" * 64),
            source=InstallArtifact("node-source.tar.gz", "https://panel.example.com/s3/source.tar.gz", "b" * 64),
            requirements=InstallArtifact("requirements.txt", "https://panel.example.com/s3/req.txt", "c" * 64),
        )
        with patch("src.apps.node_manager.services.node_installer.manual_guide.resolve_install_artifact_version", return_value="1.2.3"), \
                patch("src.apps.node_manager.services.node_installer.manual_guide.resolve_artifacts", return_value=bundle), \
                patch("src.apps.node_manager.services.node_installer.installer_service._website_url", return_value="https://panel.example.com"):
            guide_resp = self.client.post(
                f"/api/nodes/{node_uuid}/install/manual-guide",
                {
                    "target_os": "linux",
                    "target_arch": "x86_64",
                    "safe_config": {"execute_command": True, "connect_terminal": True},
                    "deploy_ticket": deploy_ticket,
                },
                format="json",
            )
        self.assertEqual(guide_resp.status_code, 200)
        guide = guide_resp.json()["data"]
        parsed = tomllib.loads(guide["config_toml"])
        self.assertTrue(parsed["server"]["require_mtls"])
        self.assertTrue(parsed["safe"]["execute_command"])
        self.assertTrue(parsed["safe"]["connect_terminal"])
        self.assertTrue(guide["artifacts_available"])
        self.assertIn("sha256sum -c -", guide["commands"]["install"])
        # 命令中绝不包含明文 client_token
        self.assertNotIn(created["token"], guide["commands"]["install"])
        self.assertNotIn(created["token"], guide["commands"]["write_config"])

        # 跨用户盗用该 deploy_ticket 必须被 403 拒绝
        self.auth_client(other_token)
        stolen = self.client.post(
            f"/api/nodes/{node_uuid}/install/manual-guide",
            {"deploy_ticket": deploy_ticket},
            format="json",
        )
        self.assertEqual(stolen.status_code, 403)

    def test_manual_guide_without_ticket_requires_credential_reset_and_otp(self) -> None:
        """无短期票据访问已有节点的手动部署引导，需要 node.credential.reset 且校验 OTP。"""
        from src.apps.node_manager.utils.nodeUtil import save_node_token_secret

        node = self.create_node("existing-manual-node")
        save_node_token_secret(node, "existing-secret-token")
        _, op_token = self._create_role_user("op-no-reset", ["node.view", "node.edit"])
        self.auth_client(op_token)

        denied = self.client.post(
            f"/api/nodes/{node.uuid}/install/manual-guide",
            {"target_os": "linux", "target_arch": "x86_64", "code": "123456"},
            format="json",
        )
        self.assertEqual(denied.status_code, 403)

        self.auth_client(self.admin_token)
        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=False):
            otp_fail = self.client.post(
                f"/api/nodes/{node.uuid}/install/manual-guide",
                {"target_os": "linux", "target_arch": "x86_64", "code": "bad"},
                format="json",
            )
        self.assertEqual(otp_fail.json()["status"], 0)
        self.assertEqual(otp_fail.json()["code"], "OTP_VERIFY_FAILED")

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.manual_guide.resolve_install_artifact_version", side_effect=FileNotFoundError("no artifacts")):
            ok = self.client.post(
                f"/api/nodes/{node.uuid}/install/manual-guide",
                {"target_os": "windows", "target_arch": "x86_64", "code": "123456"},
                format="json",
            )
        self.assertEqual(ok.status_code, 200)
        data = ok.json()["data"]
        self.assertFalse(data["artifacts_available"])
        self.assertIn("artifacts_missing", data["warnings"])
        self.assertIn("client_token =", data["config_toml"])

    def test_probe_ssh_returns_platform_fingerprint_privilege_and_enforces_rate_limit(self) -> None:
        """创建前 SSH 预检返回平台、指纹、提权状态与制品可用性，超限时返回 429。"""
        self.auth_client()

        class FakeSession:
            """替身 SSH 会话：脚本化指纹与各步执行结果。"""

            def host_fingerprint(self) -> str:
                """替身指纹读取：返回固定伪指纹。"""
                return "SHA256:fakefingerprint123"

            async def run(self, step: str, command: str, timeout: int = 10) -> InstallStepResult:
                """替身命令执行：提权步骤返回可预期的成功与失败结果。"""
                if step == "privilege_check_uid":
                    return InstallStepResult(step, True, "1000")
                if step == "privilege_check_sudo":
                    return InstallStepResult(step, False, "sudo: a password is required")
                return InstallStepResult(step, True, "")

            async def run_stdin(self, step: str, command: str, stdin_text: str, timeout: int = 10) -> InstallStepResult:
                """替身标准输入执行：固定返回口令错误。"""
                return InstallStepResult(step, False, "incorrect password")

            async def close(self) -> None:
                """替身关闭：无副作用。"""
                return None

        fake_session = FakeSession()
        with patch("src.apps.node_manager.services.node_installer.installer_service.SshExecutor.connect", new=AsyncMock(return_value=fake_session)), \
                patch("src.apps.node_manager.services.node_installer.installer_service.detect_target_platform", new=AsyncMock(return_value=TargetPlatform("linux", "x86_64"))), \
                patch("src.apps.node_manager.services.node_installer.installer_service._check_artifact_availability", return_value=(True, "1.5.0")):
            resp = self.client.post(
                "/api/nodes/install/probe-ssh",
                {
                    "ssh": {
                        "host": "192.0.2.20",
                        "port": 22,
                        "username": "ubuntu",
                        "auth_method": "password",
                        "password": "ssh-password",
                    },
                    "allow_unknown_host": True,
                    "auto_elevate_root": True,
                },
                format="json",
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertTrue(data["ok"])
        self.assertEqual(data["os"], "linux")
        self.assertEqual(data["arch"], "x86_64")
        self.assertEqual(data["host_key_sha256"], "SHA256:fakefingerprint123")
        self.assertEqual(data["privilege_status"], "sudo_password_required")
        self.assertTrue(data["artifact_available"])
        self.assertEqual(data["artifact_version"], "1.5.0")

        # 拒绝未知字段
        bad = self.client.post(
            "/api/nodes/install/probe-ssh",
            {"ssh": {"host": "192.0.2.20", "auth_method": "password", "password": "x"}, "bogus": True},
            format="json",
        )
        self.assertEqual(bad.status_code, 400)

        # 触发速率限制 -> 429
        with patch("src.apps.node_manager.services.node_installer.installer_service._increment_probe_rate_counter", return_value=25):
            limited = self.client.post(
                "/api/nodes/install/probe-ssh",
                {
                    "ssh": {
                        "host": "192.0.2.20",
                        "port": 22,
                        "username": "root",
                        "auth_method": "password",
                        "password": "x",
                    },
                },
                format="json",
            )
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.json()["code"], "RATE_LIMITED")

    def test_batch_install_accepts_save_credential_safe_config_and_returns_sse_metadata(self) -> None:
        """批量安装接受 save_credential 与 safe_config，正确绑定集群、登录限制并返回批量 SSE 信息。"""
        self.auth_client()
        group = Node_Group.objects.create(name="gpu-cluster")
        payload = {
            "code": "123456",
            "nodes": [{
                "node_name": "batch-fixed-01",
                "description": "gpu rack",
                "node_tags": ["gpu", "prod"],
                "node_group": group.id,
                "node_auth_restrictions": {"enable": True, "method": 2, "value": "10.0.0.10"},
                "ssh": {
                    "host": "10.0.0.10",
                    "port": 22,
                    "username": "root",
                    "auth_method": "password",
                    "password": "secret",
                },
                "allow_unknown_host": True,
                "save_credential": False,
                "enable_docker": False,
                "safe_config": {"execute_command": True, "connect_terminal": True},
                "auto_elevate_root": True,
            }],
        }
        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="worker-b1"):
            resp = self.client.post("/api/nodes/install/batch", payload, format="json")

        self.assertEqual(resp.status_code, 200)
        body = resp.json()["data"]
        self.assertTrue(body["batch_id"])
        self.assertEqual(body["sse_path"], "/api/nodes/installs/streams/tasks/sse")
        self.assertEqual(body["sse_purpose"], "node_install_tasks")
        node = Node.objects.get(name="batch-fixed-01")
        self.assertTrue(node.auth_restrictions_enable)
        self.assertEqual(node.auth_restrictions_method, 2)
        self.assertEqual(node.auth_restrictions_value, "10.0.0.10")
        self.assertTrue(NodeGroupMembership.objects.filter(node=node, group=group, primary=True).exists())
        task = NodeInstallTask.objects.get(node=node)
        self.assertFalse(task.save_credential)
        self.assertEqual(task.safe_config, {"execute_command": True, "connect_terminal": True})

    def test_structured_import_save_creates_membership_alarm_and_backend_rendered_toml(self) -> None:
        """结构化批量创建走 NodeLifecycleService，生成主组、告警默认配置及后端同源 config_toml。"""
        self.auth_client()
        group = Node_Group.objects.create(name="manual-cluster")

        with patch("src.apps.node_manager.api.node_manager.verify_otp_for_request", return_value=True):
            save_resp = self.client.post(
                "/api/nodes/import/save",
                data=json.dumps({
                    "code": "123456",
                    "safe_config": {"docker_manager": True, "docker_container_manage": True},
                    "nodes": [{
                        "node_name": "structured-import-01",
                        "description": "from wizard",
                        "node_tags": ["edge"],
                        "node_group": group.id,
                        "node_auth_restrictions": {"enable": True, "method": 2, "value": "10.1.0.5"},
                    }],
                }),
                content_type="application/json",
            )
        self.assertEqual(save_resp.status_code, 200)
        ticket = save_resp.json()["data"]["config_ticket"]
        node = Node.objects.get(name="structured-import-01")
        self.assertTrue(NodeGroupMembership.objects.filter(node=node, group=group, primary=True).exists())
        self.assertTrue(Node_AlarmSetting.objects.filter(node=node).exists())

        cfg_resp = self.client.post(
            "/api/nodes/import/config",
            data=json.dumps({"config_ticket": ticket}),
            content_type="application/json",
        )
        self.assertEqual(cfg_resp.status_code, 200)
        item = cfg_resp.json()["data"]["node_data_list"][0]
        parsed = tomllib.loads(item["config_toml"])
        self.assertTrue(parsed["server"]["require_mtls"])
        self.assertTrue(parsed["safe"]["docker_manager"])
        self.assertTrue(parsed["safe"]["docker_container_manage"])

    def test_batch_sse_channel_authorization_blocks_cross_user_access(self) -> None:
        """批量安装 SSE 频道只允许批次发起人或拥有 node.view_all 的编辑者订阅。"""
        from src.apps.node_manager.install.event_stream import authorized_batch_channel

        owner, _ = self._create_role_user("batch-owner", ["node.view", "node.edit"])
        stranger, _ = self._create_role_user("batch-stranger", ["node.view", "node.edit"])
        node = self.create_node("batch-sse-node")
        batch_id = "a" * 32
        NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.PENDING,
            batch_id=batch_id,
            initiator=owner,
        )

        self.assertTrue(authorized_batch_channel({"user_id": owner.id}, batch_id))
        self.assertEqual(authorized_batch_channel({"user_id": stranger.id}, batch_id), "")
        self.assertTrue(authorized_batch_channel({"user_id": self.admin_user.id}, batch_id))

    def test_safe_config_schema_endpoint_returns_defaults_and_presets(self) -> None:
        """安全配置 schema 接口返回默认值与预设且与后端常量一致。"""
        self.auth_client()
        resp = self.client.get("/api/nodes/install/safe-config-schema")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["defaults"]["process_list"], SAFE_CONFIG_DEFAULTS["process_list"])
        self.assertIn("minimal", data["presets"])
        self.assertIn("standard_ops", data["presets"])
        self.assertIn("docker_host", data["presets"])

    def test_manual_guide_rejects_path_traversal_and_invalid_uuid_and_fixes_windows_slash(self) -> None:
        """手动部署接口拒绝 install_dir 路径穿越与非法 UUID，且 Windows 写配置命令为单反斜杠。"""
        self.auth_client()
        created = self.client.post(
            "/api/nodes/",
            data=json.dumps({"node_name": "win-dir-node"}),
            content_type="application/json",
        ).json()["data"]
        node_uuid = created["node_uuid"]
        deploy_ticket = created["deploy_ticket"]

        for bad_dir in ("/opt/tenon-node/../../etc", "relative/dir", "/etc"):
            resp = self.client.post(
                f"/api/nodes/{node_uuid}/install/manual-guide",
                data=json.dumps({"deploy_ticket": deploy_ticket, "target_os": "linux", "install_dir": bad_dir}),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["status"], 0)
            self.assertEqual(resp.json()["code"], "INVALID_PARAMS")

        bad_uuid_resp = self.client.post(
            "/api/nodes/not-a-valid-uuid/install/manual-guide",
            data=json.dumps({"deploy_ticket": deploy_ticket}),
            content_type="application/json",
        )
        self.assertEqual(bad_uuid_resp.status_code, 200)
        self.assertEqual(bad_uuid_resp.json()["status"], 0)
        self.assertEqual(bad_uuid_resp.json()["code"], "INVALID_PARAMS")

        win_resp = self.client.post(
            f"/api/nodes/{node_uuid}/install/manual-guide",
            data=json.dumps({
                "deploy_ticket": deploy_ticket,
                "target_os": "windows",
                "target_arch": "x86_64",
                "install_dir": r"C:\Program Files\TenonNode\\",
            }),
            content_type="application/json",
        )
        self.assertEqual(win_resp.status_code, 200)
        win_write = win_resp.json()["data"]["commands"]["write_config"]
        self.assertIn(r"C:\Program Files\TenonNode\config.toml", win_write)
        self.assertNotIn(r"TenonNode\\config.toml", win_write)

    def test_add_node_and_batch_install_strict_validation_and_empty_import_ticket(self) -> None:
        """创建节点拒绝未知字段、批量安装拒绝非法限制/超上限，全失败导入不签发空票据。"""
        self.auth_client()
        unknown_resp = self.client.post(
            "/api/nodes/",
            data=json.dumps({"node_name": "unknown-field-node", "extra_injected": True}),
            content_type="application/json",
        )
        self.assertEqual(unknown_resp.status_code, 400)

        bad_auth_resp = self.client.post(
            "/api/nodes/install/batch",
            data=json.dumps({
                "code": "",
                "nodes": [{
                    "node_name": "bad-auth-node",
                    "node_auth_restrictions": {"enable": True, "method": 2, "value": "not-an-ip"},
                    "ssh": {"host": "10.0.0.1", "port": 22, "username": "root", "auth_method": "password", "password": "pw"},
                }],
            }),
            content_type="application/json",
        )
        self.assertEqual(bad_auth_resp.status_code, 400)

        # 全失败批量导入不签发空票据
        self.create_node("dup-import-node")
        save_resp = self.client.post(
            "/api/nodes/import/save",
            data=json.dumps({
                "code": "",
                "nodes": [{"node_name": "dup-import-node"}],
            }),
            content_type="application/json",
        )
        self.assertEqual(save_resp.status_code, 200)
        self.assertEqual(save_resp.json()["data"]["node_count"], 0)
        self.assertEqual(save_resp.json()["data"]["config_ticket"], "")

    @patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="wk-retry-1")
    def test_start_install_preserves_owned_batch_id_and_blocks_foreign_batch_id(self, _mock_enqueue) -> None:
        """单节点重试可沿用本人原 batch_id，但禁止关联他人批量安装 batch_id。"""
        owner, owner_token = self._create_role_user("batch-retry-owner", ["node.view", "node.edit"])
        stranger, stranger_token = self._create_role_user("batch-retry-stranger", ["node.view", "node.view_all", "node.edit"])
        node = self.create_node("batch-retry-node")
        other_node = self.create_node("batch-retry-other")
        batch_id = "b" * 32
        NodeInstallTask.objects.create(
            node=other_node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.FAILED,
            batch_id=batch_id,
            initiator=owner,
        )

        # 他人尝试附着到 owner 的 batch_id 被 403 拒绝
        self.auth_client(stranger_token)
        denied = self.client.post(
            f"/api/nodes/{node.uuid}/install",
            data=json.dumps({
                "action": "install",
                "batch_id": batch_id,
                "ssh": {"host": "10.0.0.8", "port": 22, "username": "root", "auth_method": "password", "password": "pw"},
            }),
            content_type="application/json",
        )
        self.assertEqual(denied.status_code, 403)

        # 本人重试附着到自己的 batch_id 成功保留 batch_id
        self.auth_client(owner_token)
        node.creator = owner
        node.save(update_fields=["creator"])
        allowed = self.client.post(
            f"/api/nodes/{node.uuid}/install",
            data=json.dumps({
                "action": "install",
                "batch_id": batch_id,
                "ssh": {"host": "10.0.0.8", "port": 22, "username": "root", "auth_method": "password", "password": "pw"},
            }),
            content_type="application/json",
        )
        self.assertEqual(allowed.status_code, 200)
        task_id = allowed.json()["data"]["task_id"]
        created_task = NodeInstallTask.objects.get(task_id=task_id)
        self.assertEqual(created_task.batch_id, batch_id)

        # 他人传入大写形式的 batch_id 同样必须被 403 拒绝（防止大小写绕过注入他人 SSE 频道）
        self.auth_client(stranger_token)
        denied_upper = self.client.post(
            f"/api/nodes/{other_node.uuid}/install",
            data=json.dumps({
                "action": "install",
                "batch_id": batch_id.upper(),
                "ssh": {"host": "10.0.0.8", "port": 22, "username": "root", "auth_method": "password", "password": "pw"},
            }),
            content_type="application/json",
        )
        self.assertEqual(denied_upper.status_code, 403)

        # 非 hex 格式 batch_id 返回 INVALID_PARAMS
        bad_fmt = self.client.post(
            f"/api/nodes/{other_node.uuid}/install",
            data=json.dumps({
                "action": "install",
                "batch_id": "not-hex-batch-id!",
                "ssh": {"host": "10.0.0.8", "port": 22, "username": "root", "auth_method": "password", "password": "pw"},
            }),
            content_type="application/json",
        )
        self.assertEqual(bad_fmt.status_code, 200)
        self.assertEqual(bad_fmt.json()["code"], "INVALID_PARAMS")

    def test_manual_guide_prevents_uuid_enumeration_oracle_for_unprivileged_user(self) -> None:
        """零权限用户访问不存在的合法 UUID 与存在节点均返回 403，无法枚举节点 UUID。"""
        import uuid as _uuid

        _viewer, viewer_token = self._create_role_user("oracle-tester", [])
        existing = self.create_node("oracle-existing-node")
        non_existent_uuid = str(_uuid.uuid4())

        self.auth_client(viewer_token)
        resp_existing = self.client.post(
            f"/api/nodes/{existing.uuid}/install/manual-guide",
            data=json.dumps({"target_os": "linux", "target_arch": "x86_64"}),
            content_type="application/json",
        )
        resp_missing = self.client.post(
            f"/api/nodes/{non_existent_uuid}/install/manual-guide",
            data=json.dumps({"target_os": "linux", "target_arch": "x86_64"}),
            content_type="application/json",
        )
        self.assertEqual(resp_existing.status_code, 403)
        self.assertEqual(resp_missing.status_code, 403)

    def test_excel_bool_string_false_is_not_treated_as_enabled(self) -> None:
        """Excel 文本 'False' / '否' 不会被 bool() 误判为启用登录限制。"""
        from src.apps.node_manager.api.node_manager import _parse_excel_bool

        self.assertFalse(_parse_excel_bool("False"))
        self.assertFalse(_parse_excel_bool("false"))
        self.assertFalse(_parse_excel_bool("否"))
        self.assertFalse(_parse_excel_bool("0"))
        self.assertTrue(_parse_excel_bool("True"))
        self.assertTrue(_parse_excel_bool("是"))

        self.auth_client()
        resp = self.client.post(
            "/api/nodes/import/save",
            data=json.dumps({
                "code": "",
                "node_list": [["excel-false-node", "", "", "", "False", None, None]],
            }),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["data"]["node_count"], 1)
        node = Node.objects.get(name="excel-false-node")
        self.assertFalse(node.auth_restrictions_enable)

    def test_render_config_toml_escapes_control_chars_and_create_endpoints_reject_invalid_node_name(self) -> None:
        """render_config_toml 完整转义控制字符且创建/导入/批量安装接口均拒绝含控制字符或超长 node_name。"""
        import tomllib
        from src.apps.node_manager.services.node_installer.config_writer import render_config_toml

        tricky_name = 'bad\n\r\t\x00\x7f"\\name'
        rendered = render_config_toml(
            website_url="https://panel.example.test",
            node_name=tricky_name,
            node_uuid="11111111-2222-3333-4444-555555555555",
            node_token="tok-control-test",
        )
        parsed = tomllib.loads(rendered)
        self.assertEqual(parsed["server"]["client_name"], tricky_name)

        self.auth_client()
        for bad_name in ("bad\nname", "bad\rname", "bad\x00name", "bad\x7fname", "a" * 101):
            create_resp = self.client.post(
                "/api/nodes/",
                data=json.dumps({"node_name": bad_name}),
                content_type="application/json",
            )
            self.assertEqual(create_resp.status_code, 400, f"POST /api/nodes/ 应拒绝 {bad_name!r}")

            import_resp = self.client.post(
                "/api/nodes/import/save",
                data=json.dumps({"code": "", "nodes": [{"node_name": bad_name}]}),
                content_type="application/json",
            )
            self.assertEqual(import_resp.status_code, 400, f"POST /api/nodes/import/save(nodes) 应拒绝 {bad_name!r}")

            batch_resp = self.client.post(
                "/api/nodes/install/batch",
                data=json.dumps({
                    "code": "",
                    "nodes": [{
                        "node_name": bad_name,
                        "ssh": {"host": "10.0.0.1", "port": 22, "username": "root", "auth_method": "password", "password": "pw"},
                    }],
                }),
                content_type="application/json",
            )
            self.assertEqual(batch_resp.status_code, 400, f"POST /api/nodes/install/batch 应拒绝 {bad_name!r}")

        legacy_resp = self.client.post(
            "/api/nodes/import/save",
            data=json.dumps({"code": "", "node_list": [["bad\nlegacy", "", "", "", False, None, None]]}),
            content_type="application/json",
        )
        self.assertEqual(legacy_resp.status_code, 200)
        self.assertEqual(legacy_resp.json()["data"]["node_count"], 0)
        self.assertEqual(legacy_resp.json()["data"]["failed_count"], 1)
        self.assertFalse(Node.objects.filter(name__contains="bad").exists())

        validate_resp = self.client.post(
            "/api/nodes/validate-names",
            data=json.dumps({"names": ["bad\n", "\tbad", "\rbad", "bad"]}),
            content_type="application/json",
        )
        self.assertEqual(validate_resp.status_code, 200)
        vdata = validate_resp.json()["data"]
        self.assertEqual(vdata["duplicates"], [])
        self.assertIn("bad\n", vdata["invalid"])
        self.assertIn("\tbad", vdata["invalid"])
        self.assertIn("\rbad", vdata["invalid"])
        self.assertNotIn("bad", vdata["invalid"])

    def test_import_save_rejects_empty_or_malformed_auth_restriction_values(self) -> None:
        """POST /api/nodes/import/save 拒绝空值或非法格式的启用登录限制（结构化 nodes 与兼容 node_list）。"""
        self.auth_client()

        for bad_auth in (
            {"enable": True, "method": 2, "value": "not-an-ip"},
            {"enable": True, "method": 2, "value": ""},
            {"enable": True, "method": 1, "value": "not-a-cidr"},
            {"enable": True, "method": 3, "value": "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ"},
            {"enable": True, "method": 99, "value": "10.0.0.1"},
        ):
            resp = self.client.post(
                "/api/nodes/import/save",
                data=json.dumps({
                    "code": "",
                    "nodes": [{
                        "node_name": "invalid-auth-structured",
                        "node_auth_restrictions": bad_auth,
                    }],
                }),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 400, f"应拒绝非法限制 {bad_auth!r}")

        self.assertFalse(Node.objects.filter(name="invalid-auth-structured").exists())

        # 兼容二维 node_list 路径：非法限制值记录在 failed_items 中且不创建损坏节点
        legacy_resp = self.client.post(
            "/api/nodes/import/save",
            data=json.dumps({
                "code": "",
                "node_list": [
                    ["legacy-empty-auth", "", "", "", True, "限制IP", ""],
                    ["legacy-bad-ip-auth", "", "", "", True, "限制IP", "not-an-ip"],
                    ["legacy-valid-ip-auth", "", "", "", True, "限制IP", "10.0.0.9"],
                ],
            }),
            content_type="application/json",
        )
        self.assertEqual(legacy_resp.status_code, 200)
        data = legacy_resp.json()["data"]
        self.assertEqual(data["node_count"], 1)
        self.assertEqual(data["failed_count"], 2)
        self.assertFalse(Node.objects.filter(name="legacy-empty-auth").exists())
        self.assertFalse(Node.objects.filter(name="legacy-bad-ip-auth").exists())
        valid_node = Node.objects.get(name="legacy-valid-ip-auth")
        self.assertTrue(valid_node.auth_restrictions_enable)
        self.assertEqual(valid_node.auth_restrictions_method, 2)
        self.assertEqual(valid_node.auth_restrictions_value, "10.0.0.9")

    def test_add_node_rejects_malformed_auth_restriction_method_or_value(self) -> None:
        """POST /api/nodes/ 启用认证限制时拒绝非法 method 或不合法 CIDR/IP/MAC 值。"""
        self.auth_client()
        for bad_auth in (
            {"enable": True, "method": 99, "value": "10.0.0.1"},
            {"enable": True, "method": 1, "value": "not-a-cidr"},
            {"enable": True, "method": 2, "value": "not-an-ip"},
            {"enable": True, "method": 3, "value": "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ"},
        ):
            resp = self.client.post(
                "/api/nodes/",
                data=json.dumps({
                    "node_name": "bad-single-auth-node",
                    "node_auth_restrictions": bad_auth,
                }),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["status"], 0, f"POST /api/nodes/ 应拒绝 {bad_auth!r}")

        self.assertFalse(Node.objects.filter(name="bad-single-auth-node").exists())

    def test_manual_guide_otp_issues_reusable_deploy_ticket_for_platform_switches(self) -> None:
        """手动部署引导在 OTP 鉴权通过后返回短期 deploy_ticket，后续切平台无需重放一次性 OTP。"""
        self.auth_client()
        create_resp = self.client.post(
            "/api/nodes/",
            data=json.dumps({"node_name": "manual-ticket-refresh-node"}),
            content_type="application/json",
        )
        self.assertEqual(create_resp.status_code, 200)
        node_uuid = create_resp.json()["data"]["node_uuid"]

        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True) as mock_otp:
            first_resp = self.client.post(
                f"/api/nodes/{node_uuid}/install/manual-guide",
                data=json.dumps({"target_os": "linux", "target_arch": "x86_64", "code": "654321"}),
                content_type="application/json",
            )
            self.assertEqual(first_resp.status_code, 200)
            self.assertEqual(first_resp.json()["status"], 1)
            session_ticket = first_resp.json()["data"].get("deploy_ticket", "")
            self.assertTrue(session_ticket)
            self.assertEqual(mock_otp.call_count, 1)

        # 后续切平台携带返回的 deploy_ticket，即使单次 OTP 已消费也不再要求重新验 OTP
        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=False) as mock_otp_second:
            second_resp = self.client.post(
                f"/api/nodes/{node_uuid}/install/manual-guide",
                data=json.dumps({
                    "target_os": "windows",
                    "target_arch": "x86_64",
                    "deploy_ticket": session_ticket,
                }),
                content_type="application/json",
            )
            self.assertEqual(second_resp.status_code, 200)
            self.assertEqual(second_resp.json()["status"], 1)
            self.assertEqual(second_resp.json()["data"]["target_os"], "windows")
            self.assertEqual(second_resp.json()["data"]["deploy_ticket"], session_ticket)
            mock_otp_second.assert_not_called()

    def test_ssh_and_manual_config_toml_parity_for_partial_docker_safe_config(self) -> None:
        """enable_docker=False 且仅传入 safe_config={'docker_manager': True} 时，SSH 与手动部署渲染的 config.toml 完全一致，不静默提权子开关。"""
        import tomllib
        from src.apps.node_manager.services.node_installer.config_writer import render_config_toml
        from src.apps.node_manager.services.node_installer.manual_guide import build_manual_deploy_guide

        self.auth_client()
        create_resp = self.client.post(
            "/api/nodes/",
            data=json.dumps({"node_name": "docker-parity-node"}),
            content_type="application/json",
        )
        self.assertEqual(create_resp.status_code, 200)
        created = create_resp.json()["data"]
        node = Node.objects.get(uuid=created["node_uuid"])

        partial_safe = {"docker_manager": True}
        manual = build_manual_deploy_guide(
            node,
            website_url="https://panel.example.test",
            target_os="linux",
            target_arch="x86_64",
            safe_config=partial_safe,
            enable_docker=False,
        )
        ssh_toml = render_config_toml(
            website_url="https://panel.example.test",
            node_uuid=str(node.uuid),
            node_name=node.name,
            node_token=created["token"],
            enable_docker=False,
            safe_config=partial_safe,
        )

        manual_safe = tomllib.loads(manual["config_toml"])["safe"]
        ssh_safe = tomllib.loads(ssh_toml)["safe"]
        self.assertEqual(manual_safe, ssh_safe)
        self.assertTrue(ssh_safe["docker_manager"])
        self.assertFalse(ssh_safe["docker_image_manage"])
        self.assertFalse(ssh_safe["docker_container_manage"])
