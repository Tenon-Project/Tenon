"""节点标签变更事件发布测试

验证 NODE_TAGS_CHANGED 事件在所有标签变异路径上正确发布，
非标签变更不触发，验证失败/回滚时不触发。
"""
import pytest
from unittest.mock import patch, MagicMock
from django.test import TestCase, TransactionTestCase, override_settings

from src.apps.node_manager.models import Node, Node_Tag
from src.apps.node_manager.services.node_lifecycle import (
    NodeLifecycleService,
    CreateNodeCommand,
    UpdateNodeCommand,
)
from src.apps.node_manager.services.node_lifecycle import _publish_tags_changed, publish_node_tags_changed
from src.apps.core.events.bus import default_event_bus
from src.apps.core.contracts.events import DomainEvent
from src.apps.group.events import ClusterEventTypes
from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password


@pytest.mark.unit
class PublishTagsChangedUnitTest(TestCase):
    """_publish_tags_changed / publish_node_tags_changed 单元测试"""

    def test_publishes_node_tags_changed_event(self):
        """发布 NODE_TAGS_CHANGED 事件，payload 包含完整字段"""
        subscriber = MagicMock()
        default_event_bus.subscribe(ClusterEventTypes.NODE_TAGS_CHANGED, subscriber)

        publish_node_tags_changed(
            node_uuid="test-uuid-1234",
            node_name="测试节点",
            old_tags=["old1"],
            new_tags=["new1", "new2"],
            actor_id=42,
        )

        subscriber.assert_called_once()
        event: DomainEvent = subscriber.call_args[0][0]
        self.assertEqual(event.event_type, ClusterEventTypes.NODE_TAGS_CHANGED)
        self.assertEqual(event.aggregate_type, "Node")
        self.assertEqual(event.aggregate_id, "test-uuid-1234")
        payload = event.payload
        self.assertEqual(payload["uuid"], "test-uuid-1234")
        self.assertEqual(payload["node_name"], "测试节点")
        self.assertEqual(payload["old_tags"], ["old1"])
        self.assertEqual(payload["new_tags"], ["new1", "new2"])
        self.assertEqual(payload["actor_id"], 42)
        self.assertIn("timestamp", payload)

    def test_actor_is_none_when_no_actor_id(self):
        """actor_id 为 None 时 actor 字段为 None"""
        subscriber = MagicMock()
        default_event_bus.subscribe(ClusterEventTypes.NODE_TAGS_CHANGED, subscriber)

        publish_node_tags_changed(
            node_uuid="no-actor",
            node_name="无操作者",
            old_tags=[],
            new_tags=["t1"],
            actor_id=None,
        )

        event: DomainEvent = subscriber.call_args[0][0]
        self.assertIsNone(event.actor)
        self.assertIsNone(event.payload["actor_id"])

    def test_actor_is_auth_principal_when_actor_id_provided(self):
        """actor_id 存在时 actor 为 AuthPrincipal"""
        from src.apps.core.contracts.auth import AuthPrincipal

        subscriber = MagicMock()
        default_event_bus.subscribe(ClusterEventTypes.NODE_TAGS_CHANGED, subscriber)

        publish_node_tags_changed(
            node_uuid="with-actor",
            node_name="有操作者",
            old_tags=[],
            new_tags=["t1"],
            actor_id=99,
        )

        event: DomainEvent = subscriber.call_args[0][0]
        self.assertIsInstance(event.actor, AuthPrincipal)
        self.assertEqual(event.actor.user_id, 99)


@pytest.mark.django_db
@pytest.mark.integration
class NodeLifecycleTagsEventTest(TransactionTestCase):
    """NodeLifecycleService 标签变更事件集成测试

    使用 TransactionTestCase 以支持 transaction.on_commit 回调执行。
    """

    def setUp(self):
        """创建测试用户并订阅标签变更事件。"""
        hashed, salt = encrypt_password("TestPass123!")
        self.user = User.objects.create(
            userName="tags_event_user",
            realName="tags_event_user",
            email="tags_event@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )
        self.subscriber = MagicMock()
        default_event_bus.subscribe(ClusterEventTypes.NODE_TAGS_CHANGED, self.subscriber)

    def tearDown(self):
        """清除本用例的订阅者，避免影响其他测试。"""
        # 清除订阅者避免影响其他测试
        subs = default_event_bus._subscribers.get(ClusterEventTypes.NODE_TAGS_CHANGED, [])
        if self.subscriber in subs:
            subs.remove(self.subscriber)

    def test_create_node_with_tags_publishes_event(self):
        """创建节点带标签时发布 NODE_TAGS_CHANGED 事件"""
        cmd = CreateNodeCommand(
            name="tags_create_node",
            description="test",
            tags=["tag1", "tag2"],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(cmd, creator=self.user, server_host="http://localhost")

        self.subscriber.assert_called_once()
        event: DomainEvent = self.subscriber.call_args[0][0]
        self.assertEqual(event.event_type, ClusterEventTypes.NODE_TAGS_CHANGED)
        self.assertEqual(event.payload["uuid"], result.node_uuid)
        self.assertEqual(event.payload["old_tags"], [])
        self.assertEqual(event.payload["new_tags"], ["tag1", "tag2"])
        self.assertEqual(event.payload["actor_id"], self.user.id)

    def test_create_node_without_tags_does_not_publish_event(self):
        """创建节点无标签时不发布 NODE_TAGS_CHANGED 事件"""
        cmd = CreateNodeCommand(
            name="no_tags_create_node",
            description="test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        NodeLifecycleService.create_node(cmd, creator=self.user, server_host="http://localhost")

        self.subscriber.assert_not_called()

    def test_update_node_tags_publishes_event(self):
        """更新节点标签时发布事件，payload 含 old_tags 和 new_tags"""
        cmd = CreateNodeCommand(
            name="tags_update_node",
            description="test",
            tags=["old_tag"],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(cmd, creator=self.user, server_host="http://localhost")
        self.subscriber.reset_mock()

        update_cmd = UpdateNodeCommand(
            node_uuid=result.node_uuid,
            name=None,
            description=None,
            group_id=None,
            group_provided=False,
            tags=["new_tag1", "new_tag2"],
            auth_enable=None,
            auth_method=None,
            auth_value=None,
        )
        NodeLifecycleService.update_node(update_cmd, actor_id=self.user.id)

        self.subscriber.assert_called_once()
        event: DomainEvent = self.subscriber.call_args[0][0]
        self.assertEqual(event.payload["old_tags"], ["old_tag"])
        self.assertEqual(event.payload["new_tags"], ["new_tag1", "new_tag2"])
        self.assertEqual(event.payload["actor_id"], self.user.id)

    def test_update_node_without_tags_change_does_not_publish_event(self):
        """更新节点但 tags=None 时不发布标签变更事件"""
        cmd = CreateNodeCommand(
            name="no_tags_change_node",
            description="test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(cmd, creator=self.user, server_host="http://localhost")

        update_cmd = UpdateNodeCommand(
            node_uuid=result.node_uuid,
            name=None,
            description="new desc",
            group_id=None,
            group_provided=False,
            tags=None,
            auth_enable=None,
            auth_method=None,
            auth_value=None,
        )
        self.subscriber.reset_mock()
        NodeLifecycleService.update_node(update_cmd, actor_id=self.user.id)

        self.subscriber.assert_not_called()

    def test_update_node_tags_same_value_does_publish_event(self):
        """更新标签为相同值仍发布事件（标签已被替换，系统无法判断语义是否变化）"""
        cmd = CreateNodeCommand(
            name="same_tags_node",
            description="test",
            tags=["same_tag"],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        result = NodeLifecycleService.create_node(cmd, creator=self.user, server_host="http://localhost")
        self.subscriber.reset_mock()

        update_cmd = UpdateNodeCommand(
            node_uuid=result.node_uuid,
            name=None,
            description=None,
            group_id=None,
            group_provided=False,
            tags=["same_tag"],
            auth_enable=None,
            auth_method=None,
            auth_value=None,
        )
        NodeLifecycleService.update_node(update_cmd, actor_id=self.user.id)

        # tags 非 None 即触发 replace_tags，事件必然发布
        self.subscriber.assert_called_once()
        event: DomainEvent = self.subscriber.call_args[0][0]
        self.assertEqual(event.payload["old_tags"], ["same_tag"])
        self.assertEqual(event.payload["new_tags"], ["same_tag"])

    def test_validation_failure_does_not_publish_event(self):
        """创建节点验证失败（名称重复）时不发布事件"""
        cmd1 = CreateNodeCommand(
            name="dup_name_node",
            description="test",
            tags=["tag1"],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        NodeLifecycleService.create_node(cmd1, creator=self.user, server_host="http://localhost")
        self.subscriber.reset_mock()

        cmd2 = CreateNodeCommand(
            name="dup_name_node",
            description="test",
            tags=["tag2"],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        with self.assertRaises(ValueError):
            NodeLifecycleService.create_node(cmd2, creator=self.user, server_host="http://localhost")

        self.subscriber.assert_not_called()
