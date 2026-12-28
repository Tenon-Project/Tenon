"""节点事务回滚测试"""
import pytest
from unittest.mock import patch, MagicMock
from django.test import TestCase
from django.db import transaction

from src.apps.node_manager.models import Node, Node_Tag
from src.apps.node_manager.services.node_lifecycle import (
    NodeLifecycleService, CreateNodeCommand, UpdateNodeCommand, DeleteNodeCommand,
)
from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password


@pytest.mark.integration
class NodeTransactionTest(TestCase):
    """节点创建/编辑/删除事务回滚测试"""

    def setUp(self):
        """创建事务测试用用户。"""
        hashed, salt = encrypt_password("TestPass123!")
        self.user = User.objects.create(
            userName="txn_test_user",
            realName="txn_test_user",
            email="txn@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )

    @pytest.mark.django_db
    def test_create_node_rolls_back_on_tag_failure(self):
        """标签写入失败时节点不残留"""
        cmd = CreateNodeCommand(
            name="txn_rollback_tag_node",
            description="test",
            tags=["valid_tag"],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        with patch(
            "src.apps.node_manager.repositories.node_repository.NodeRepository.replace_tags",
            side_effect=RuntimeError("tag write failed"),
        ):
            with self.assertRaises(RuntimeError):
                NodeLifecycleService.create_node(cmd, creator=self.user, server_host="http://localhost")

        self.assertFalse(Node.objects.filter(name="txn_rollback_tag_node").exists())

    @pytest.mark.django_db
    def test_create_node_rolls_back_on_token_failure(self):
        """token 保存失败时全部回滚"""
        cmd = CreateNodeCommand(
            name="txn_rollback_token_node",
            description="test",
            tags=[],
            group_id=None,
            auth_enable=False,
            auth_method=None,
            auth_value=None,
        )
        with patch(
            "src.apps.node_manager.services.node_lifecycle._save_token_secret",
            side_effect=RuntimeError("redis down"),
        ):
            with self.assertRaises(RuntimeError):
                NodeLifecycleService.create_node(cmd, creator=self.user, server_host="http://localhost")

        self.assertFalse(Node.objects.filter(name="txn_rollback_token_node").exists())

    @pytest.mark.django_db
    def test_edit_node_uses_select_for_update(self):
        """编辑节点使用行锁 — 验证 get_by_uuid_for_update 被调用"""
        node = Node.objects.create(
            name="txn_edit_node",
            description="before",
            token_hash="hash",
            token_salt="salt",
            creator=self.user,
        )
        cmd = UpdateNodeCommand(
            node_uuid=str(node.uuid),
            name="txn_edit_node_updated",
            description="after",
            group_id=None,
            group_provided=False,
            tags=None,
            auth_enable=None,
            auth_method=None,
            auth_value=None,
        )
        with patch(
            "src.apps.node_manager.repositories.node_repository.NodeRepository.get_by_uuid_for_update",
            wraps=lambda uuid: Node.objects.select_for_update().get(uuid=uuid),
        ) as mock_for_update:
            NodeLifecycleService.update_node(cmd, actor_id=self.user.id)
            mock_for_update.assert_called_once_with(str(node.uuid))

        node.refresh_from_db()
        self.assertEqual(node.name, "txn_edit_node_updated")
        self.assertEqual(node.description, "after")
