"""节点 API 集成测试"""
import pytest
from django.test import TestCase, RequestFactory
from unittest.mock import patch, MagicMock


class NodeAPITest(TestCase):
    """节点 API 基础集成测试"""

    def test_node_lifecycle_service_exists(self):
        """NodeLifecycleService 可以导入"""
        from src.apps.node_manager.services.node_lifecycle import NodeLifecycleService
        assert hasattr(NodeLifecycleService, 'create_node')
        assert hasattr(NodeLifecycleService, 'update_node')
        assert hasattr(NodeLifecycleService, 'delete_node')
        assert hasattr(NodeLifecycleService, 'reset_node_token')

    def test_node_repository_exists(self):
        """NodeRepository 可以导入"""
        from src.apps.node_manager.repositories.node_repository import NodeRepository
        assert hasattr(NodeRepository, 'create_node')
        assert hasattr(NodeRepository, 'get_by_uuid')
        assert hasattr(NodeRepository, 'exists_by_name')

    def test_create_node_command_frozen(self):
        """CreateNodeCommand 是 frozen dataclass"""
        from src.apps.node_manager.services.node_lifecycle import CreateNodeCommand
        cmd = CreateNodeCommand(
            name="test", description="", tags=[], group_id=None,
            auth_enable=False, auth_method=None, auth_value=None
        )
        assert cmd.name == "test"
        with pytest.raises(AttributeError):
            cmd.name = "changed"

    def test_node_serializer_validates(self):
        """NodeCreateSerializer 校验正常工作"""
        from src.apps.node_manager.serializers import NodeCreateSerializer
        ser = NodeCreateSerializer(data={"node_name": "test-node"})
        assert ser.is_valid(), ser.errors

    def test_update_node_command_frozen(self):
        """UpdateNodeCommand 是 frozen dataclass"""
        from src.apps.node_manager.services.node_lifecycle import UpdateNodeCommand
        cmd = UpdateNodeCommand(
            node_uuid="test-uuid",
            name="new-name",
            description=None,
            group_id=None,
            group_provided=False,
            tags=None,
            auth_enable=None,
            auth_method=None,
            auth_value=None,
        )
        assert cmd.node_uuid == "test-uuid"
        assert cmd.name == "new-name"
        with pytest.raises(AttributeError):
            cmd.node_uuid = "changed"

    def test_delete_node_command_frozen(self):
        """DeleteNodeCommand 是 frozen dataclass"""
        from src.apps.node_manager.services.node_lifecycle import DeleteNodeCommand
        cmd = DeleteNodeCommand(node_uuid="test-uuid")
        assert cmd.node_uuid == "test-uuid"
        with pytest.raises(AttributeError):
            cmd.node_uuid = "changed"

    def test_reset_node_token_command_frozen(self):
        """ResetNodeTokenCommand 是 frozen dataclass"""
        from src.apps.node_manager.services.node_lifecycle import ResetNodeTokenCommand
        cmd = ResetNodeTokenCommand(node_uuid="test-uuid")
        assert cmd.node_uuid == "test-uuid"
        with pytest.raises(AttributeError):
            cmd.node_uuid = "changed"

    def test_create_node_result_frozen(self):
        """CreateNodeResult 是 frozen dataclass"""
        from src.apps.node_manager.services.node_lifecycle import CreateNodeResult
        result = CreateNodeResult(
            node_uuid="uuid-1",
            node_name="test",
            token="tok-123",
            server_host="localhost",
        )
        assert result.node_uuid == "uuid-1"
        assert result.token == "tok-123"
        with pytest.raises(AttributeError):
            result.node_name = "changed"

    def test_node_update_serializer_validates(self):
        """NodeUpdateSerializer 校验正常工作"""
        from src.apps.node_manager.serializers import NodeUpdateSerializer
        ser = NodeUpdateSerializer(data={"node_uuid": "test-uuid", "node_name": "updated"})
        assert ser.is_valid(), ser.errors

    def test_node_repository_exists_by_uuid(self):
        """NodeRepository.exists_by_uuid 可以调用"""
        from src.apps.node_manager.repositories.node_repository import NodeRepository
        assert hasattr(NodeRepository, 'exists_by_uuid')
        assert hasattr(NodeRepository, 'get_by_uuid_for_update')
