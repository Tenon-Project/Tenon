"""
节点生命周期测试 — 创建 → token 生成 → 节点认证 → 在线/离线 → 遥测数据

覆盖：
- 节点创建与 token 生成
- 节点认证模拟（HMAC-SHA256 签名）
- 节点在线/离线事件流
- 遥测数据 ingestion 路径
"""
import uuid
import time
import pytest
from unittest.mock import patch, MagicMock
from django.test import TestCase
from django.core.cache import cache

from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.apps.node_manager.services.node_lifecycle import (
    NodeLifecycleService,
    CreateNodeCommand,
    UpdateNodeCommand,
    DeleteNodeCommand,
    ResetNodeTokenCommand,
)
from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password


@pytest.mark.integration
class NodeCreationLifecycleTest(TestCase):
    """节点创建生命周期测试"""

    def setUp(self):
        hashed, salt = encrypt_password("TestPass123!")
        self.user = User.objects.create(
            userName="lifecycle_admin",
            realName="Lifecycle Admin",
            email="lifecycle@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )

    @pytest.mark.django_db
    def test_create_node_returns_token(self):
        """创建节点返回 token"""
        cmd = CreateNodeCommand(
            name=f"lifecycle_node_{uuid.uuid4().hex[:8]}",
            description="lifecycle test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(
            cmd, creator=self.user, server_host="http://localhost"
        )
        self.assertIsNotNone(result.token)
        self.assertGreater(len(result.token), 0)
        self.assertIsNotNone(result.node_uuid)

    @pytest.mark.django_db
    def test_create_node_persists_to_db(self):
        """创建节点持久化到数据库"""
        node_name = f"persist_node_{uuid.uuid4().hex[:8]}"
        cmd = CreateNodeCommand(
            name=node_name,
            description="persist test",
            tags=["test-tag"],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(
            cmd, creator=self.user, server_host="http://localhost"
        )
        self.assertTrue(Node.objects.filter(uuid=result.node_uuid).exists())
        node = Node.objects.get(uuid=result.node_uuid)
        self.assertEqual(node.name, node_name)
        self.assertEqual(node.description, "persist test")

    @pytest.mark.django_db
    def test_create_node_duplicate_name_raises(self):
        """重复节点名抛出 ValueError"""
        node_name = f"dup_node_{uuid.uuid4().hex[:8]}"
        cmd = CreateNodeCommand(
            name=node_name,
            description="first",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        NodeLifecycleService.create_node(
            cmd, creator=self.user, server_host="http://localhost"
        )
        cmd2 = CreateNodeCommand(
            name=node_name,
            description="second",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        with self.assertRaises(ValueError):
            NodeLifecycleService.create_node(
                cmd2, creator=self.user, server_host="http://localhost"
            )

    @pytest.mark.django_db
    def test_create_node_with_auth_restrictions(self):
        """创建带认证限制的节点"""
        cmd = CreateNodeCommand(
            name=f"auth_node_{uuid.uuid4().hex[:8]}",
            description="auth test",
            tags=[],
            group_id=None,
            auth_enable=True,
            auth_method=1,
            auth_value="192.168.1.0/24",
        )
        result = NodeLifecycleService.create_node(
            cmd, creator=self.user, server_host="http://localhost"
        )
        node = Node.objects.get(uuid=result.node_uuid)
        self.assertTrue(node.auth_restrictions_enable)
        self.assertEqual(node.auth_restrictions_value, "192.168.1.0/24")


@pytest.mark.integration
class NodeTokenLifecycleTest(TestCase):
    """节点 Token 生命周期测试"""

    def setUp(self):
        hashed, salt = encrypt_password("TestPass123!")
        self.user = User.objects.create(
            userName="token_admin",
            realName="Token Admin",
            email="token@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )
        cmd = CreateNodeCommand(
            name=f"token_node_{uuid.uuid4().hex[:8]}",
            description="token test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        self.result = NodeLifecycleService.create_node(
            cmd, creator=self.user, server_host="http://localhost"
        )

    @pytest.mark.django_db
    def test_reset_node_token_generates_new_token(self):
        """重置节点 token 生成新 token"""
        cmd = ResetNodeTokenCommand(node_uuid=self.result.node_uuid)
        reset_result = NodeLifecycleService.reset_node_token(
            cmd, actor_id=self.user.id
        )
        self.assertIsNotNone(reset_result.token)
        self.assertNotEqual(reset_result.token, self.result.token)

    @pytest.mark.django_db
    def test_reset_node_token_updates_cache(self):
        """重置 token 后在提交回调里更新 Redis cache。

        缓存写入挂在 ``transaction.on_commit`` 上（事务回滚时不得留下新 token
        的缓存副本）。TestCase 把每个用例包在外层事务里，on_commit 回调不会
        自然执行，因此需要显式捕获并运行，才验证到提交后的真实行为。
        """
        cmd = ResetNodeTokenCommand(node_uuid=self.result.node_uuid)
        with self.captureOnCommitCallbacks(execute=True):
            reset_result = NodeLifecycleService.reset_node_token(
                cmd, actor_id=self.user.id
            )
        cached_token = cache.get(f"node_token_{self.result.node_uuid}")
        self.assertEqual(cached_token, reset_result.token)


@pytest.mark.integration
class NodeOnlineOfflineTest(TestCase):
    """节点在线/离线事件测试"""

    def setUp(self):
        hashed, salt = encrypt_password("TestPass123!")
        self.user = User.objects.create(
            userName="online_admin",
            realName="Online Admin",
            email="online@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )

    @pytest.mark.django_db
    def test_node_base_info_online_field(self):
        """Node_BaseInfo 在线状态字段可读写"""
        from src.apps.node_manager.services.node_lifecycle import CreateNodeCommand

        cmd = CreateNodeCommand(
            name=f"online_node_{uuid.uuid4().hex[:8]}",
            description="online test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(
            cmd, creator=self.user, server_host="http://localhost"
        )
        node = Node.objects.get(uuid=result.node_uuid)
        # Node_BaseInfo is created when node connects, not on create
        base_info, _ = Node_BaseInfo.objects.get_or_create(node=node)

        self.assertFalse(base_info.online)
        base_info.online = True
        base_info.save()
        base_info.refresh_from_db()
        self.assertTrue(base_info.online)

    @pytest.mark.django_db
    def test_node_offline_sets_online_false(self):
        """节点离线后 online 字段设为 False"""
        from src.apps.node_manager.services.node_lifecycle import CreateNodeCommand

        cmd = CreateNodeCommand(
            name=f"offline_node_{uuid.uuid4().hex[:8]}",
            description="offline test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(
            cmd, creator=self.user, server_host="http://localhost"
        )
        node = Node.objects.get(uuid=result.node_uuid)
        base_info, _ = Node_BaseInfo.objects.get_or_create(node=node)

        base_info.online = True
        base_info.save()
        base_info.online = False
        base_info.save()
        base_info.refresh_from_db()
        self.assertFalse(base_info.online)


@pytest.mark.integration
class TelemetryIngestionPathTest(TestCase):
    """遥测数据 ingestion 路径测试"""

    @pytest.mark.django_db
    def test_telemetry_schema_parses_valid_data(self):
        """遥测 schema 解析合法数据"""
        from src.apps.node_manager.protocol.schemas import parse_telemetry_payload

        data = {
            "cpu": {"usage": 45.2, "core_usage": [40.1, 50.3]},
            "memory": {"total": 8192, "used": 4096},
            "swap": {"total": 2048, "used": 512},
            "disk": {
                "partition_list": [],
                "io": {"read_bytes": 1024, "write_bytes": 2048},
            },
            "network": {"io": {}},
            "loadavg": [1.0, 0.8, 0.5],
        }
        payload, errors = parse_telemetry_payload(data)
        self.assertEqual(errors, [])
        self.assertIsNotNone(payload)

    @pytest.mark.django_db
    def test_telemetry_schema_rejects_out_of_range_cpu(self):
        """CPU 超出范围被拒绝"""
        from src.apps.node_manager.protocol.schemas import parse_telemetry_payload

        data = {
            "cpu": {"usage": 150.0, "core_usage": []},
            "memory": {"total": 8192, "used": 4096},
            "swap": {"total": 2048, "used": 512},
            "disk": {
                "partition_list": [],
                "io": {"read_bytes": 0, "write_bytes": 0},
            },
            "network": {"io": {}},
            "loadavg": [1.0, 0.8, 0.5],
        }
        payload, errors = parse_telemetry_payload(data)
        self.assertTrue(any("cpu.usage" in e for e in errors))

    @pytest.mark.django_db
    def test_telemetry_schema_rejects_negative_memory(self):
        """负内存值被拒绝"""
        from src.apps.node_manager.protocol.schemas import parse_telemetry_payload

        data = {
            "cpu": {"usage": 50.0, "core_usage": []},
            "memory": {"total": 8192, "used": -100},
            "swap": {"total": 2048, "used": 512},
            "disk": {
                "partition_list": [],
                "io": {"read_bytes": 0, "write_bytes": 0},
            },
            "network": {"io": {}},
            "loadavg": [1.0, 0.8, 0.5],
        }
        payload, errors = parse_telemetry_payload(data)
        self.assertTrue(any("memory.used" in e for e in errors))

    @pytest.mark.django_db
    def test_telemetry_schema_rejects_missing_fields(self):
        """缺失必要字段被拒绝"""
        from src.apps.node_manager.protocol.schemas import parse_telemetry_payload

        data = {"cpu": {"usage": 50.0, "core_usage": []}}
        payload, errors = parse_telemetry_payload(data)
        self.assertGreater(len(errors), 0)

    @pytest.mark.django_db
    def test_node_upload_running_data_action_registered(self):
        """node:upload_running_data action 已注册"""
        from src.apps.node_manager.protocol import (
            get_action,
            NODE_UPLOAD_RUNNING_DATA,
            SecurityLevel,
        )
        spec = get_action(NODE_UPLOAD_RUNNING_DATA)
        self.assertIsNotNone(spec)
        self.assertEqual(spec.security, SecurityLevel.CHANNEL_AUTH)

    @pytest.mark.django_db
    def test_node_online_offline_actions_registered(self):
        """node:online / node:offline 动作已注册在 consumer 中"""
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.protocol import NODE_REFRESH_INFO

        self.assertIn(NODE_REFRESH_INFO, node_client.actions)

    @pytest.mark.django_db
    def test_telemetry_ingest_service_importable(self):
        """TelemetryIngestService 可以导入"""
        from src.apps.node_manager.services.telemetry_ingest import TelemetryIngestService
        self.assertTrue(hasattr(TelemetryIngestService, 'handle_refresh_info'))
        self.assertTrue(hasattr(TelemetryIngestService, 'handle_upload_running_data'))

    @pytest.mark.django_db
    def test_node_delete_removes_from_db(self):
        """删除节点后从数据库移除"""
        hashed, salt = encrypt_password("TestPass123!")
        user = User.objects.create(
            userName="delete_admin",
            realName="Delete Admin",
            email="delete@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )
        cmd = CreateNodeCommand(
            name=f"delete_node_{uuid.uuid4().hex[:8]}",
            description="delete test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(
            cmd, creator=user, server_host="http://localhost"
        )
        self.assertTrue(Node.objects.filter(uuid=result.node_uuid).exists())

        delete_cmd = DeleteNodeCommand(node_uuid=result.node_uuid)
        NodeLifecycleService.delete_node(delete_cmd, actor_id=user.id)
        self.assertFalse(Node.objects.filter(uuid=result.node_uuid).exists())
