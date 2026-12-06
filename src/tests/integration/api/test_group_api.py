"""节点组访问集成测试"""
from django.test import TestCase


class GroupAccessTest(TestCase):
    """节点组访问集成测试"""

    def test_group_access_repository_exists(self):
        """GroupAccessRepository 可以导入"""
        from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
        assert hasattr(GroupAccessRepository, 'visible_node_uuids_for_user')
        assert hasattr(GroupAccessRepository, 'can_access_node')
        assert hasattr(GroupAccessRepository, 'filter_visible_nodes')

    def test_group_models_exist(self):
        """v1 节点组模型存在"""
        from src.apps.group.manager.models import NodeGroupMembership, GroupAccessPolicy
        assert NodeGroupMembership is not None
        assert GroupAccessPolicy is not None

    def test_group_service_exists(self):
        """GroupService 可以导入"""
        from src.apps.group.manager.services.group_service import GroupService
        assert hasattr(GroupService, 'create_group')

    def test_group_access_repository_membership_methods(self):
        """GroupAccessRepository membership 方法存在"""
        from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
        assert hasattr(GroupAccessRepository, 'get_primary_group')
        assert hasattr(GroupAccessRepository, 'get_node_groups')
        assert hasattr(GroupAccessRepository, 'set_primary_membership')
        assert hasattr(GroupAccessRepository, 'add_membership')
        assert hasattr(GroupAccessRepository, 'remove_membership')

    def test_legacy_group_models_exist(self):
        """旧节点组模型仍然存在（向后兼容）"""
        from src.apps.group.manager.models import Node_Group, Group_User_Permission
        assert Node_Group is not None
        assert Group_User_Permission is not None

    def test_group_service_methods_exist(self):
        """GroupService 方法存在"""
        from src.apps.group.manager.services.group_service import GroupService
        assert hasattr(GroupService, 'get_group_list')
        assert hasattr(GroupService, 'create_group')
        assert hasattr(GroupService, 'delete_group')
        assert hasattr(GroupService, 'update_group')
        assert hasattr(GroupService, 'get_group_detail')

    def test_group_service_crud_methods_are_real(self):
        """GroupService CRUD 方法执行真实节点组逻辑，而不是仅占位。"""
        from src.apps.group.manager.models import Node_Group, NodeGroupMembership
        from src.apps.group.manager.services.group_service import GroupService
        from src.apps.node_manager.models import Node
        from src.apps.user_manager.models import User

        leader = User.objects.create(
            userName="group-leader",
            realName="group-leader",
            email="group-leader@example.com",
            password="x",
            passwordSalt="salt-group-leader",
        )
        node_one = Node.objects.create(name="group-node-1", token_hash="group-node-1-hash", token_salt="group-node-1-salt")
        node_two = Node.objects.create(name="group-node-2", token_hash="group-node-2-hash", token_salt="group-node-2-salt")

        group = GroupService.create_group(
            name="service-group",
            description="created by service",
            leader_id=leader.id,
            node_ids=[str(node_one.uuid)],
            rules=[],
            actor_id=leader.id,
        )

        assert NodeGroupMembership.objects.filter(group=group, node=node_one, primary=True).exists()
        page = GroupService.get_group_list(search="service", page=1, page_size=20)
        assert page["list"][0]["group_name"] == "service-group"

        detail = GroupService.get_group_detail(group_id=group.id, actor_id=leader.id)
        assert detail["group_leader"]["userName"] == "group-leader"
        assert detail["node_list"][0]["uuid"] == node_one.uuid

        updated = GroupService.update_group(
            group_id=group.id,
            name="service-group-updated",
            description="updated by service",
            leader_id=leader.id,
            node_ids=[{"uuid": str(node_two.uuid)}],
            rules=[],
            actor_id=leader.id,
        )
        assert updated.name == "service-group-updated"
        assert not NodeGroupMembership.objects.filter(group=updated, node=node_one).exists()
        assert NodeGroupMembership.objects.filter(group=updated, node=node_two, primary=True).exists()

        assert GroupService.delete_group(group_id=updated.id, actor_id=leader.id) is True
        assert not Node_Group.objects.filter(id=updated.id).exists()

    def test_node_group_membership_model_fields(self):
        """NodeGroupMembership 模型字段正确"""
        from src.apps.group.manager.models import NodeGroupMembership
        field_names = [f.name for f in NodeGroupMembership._meta.get_fields()]
        assert 'node' in field_names
        assert 'group' in field_names
        assert 'primary' in field_names

    def test_group_access_policy_model_fields(self):
        """GroupAccessPolicy 模型字段正确"""
        from src.apps.group.manager.models import GroupAccessPolicy
        field_names = [f.name for f in GroupAccessPolicy._meta.get_fields()]
        assert 'group' in field_names
        assert 'user' in field_names
