"""受限管理员提权回归测试（C-1 / C-2）。

覆盖两类边界：
- 权限组：非超管不得授予超出自身权限的权限节点、不得编辑自身所在权限组、
  不得修改/禁用持有全局通配符 ``*`` 的权限组，并支持显式清空节点与重名拒绝。
- 账户：普通管理员不得修改超管或更高权限账户的密码/邮箱/禁用/权限组，也不得
  审批其密码重置请求；但仍可修改同级或更低权限账户的普通资料（非一刀切）。
"""
from types import SimpleNamespace

import pytest

from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User
from src.tests.security.fixtures import (
    create_security_fixtures,
    get_or_create_test_group,
    invalidate_all,
    make_user_super_admin,
)


def _fake_request(user: User, validated: dict | None = None, query: dict | None = None):
    """构造 API 函数可接受的轻量请求对象（principal 提供调用者身份）。"""
    return SimpleNamespace(
        jwt_payload=None,
        principal=SimpleNamespace(user_id=user.id),
        validated_data=validated or {},
        query_params=query or {},
        META={},
    )


def _create_group(name: str, nodes: list[str], *, weight: int = 10) -> PermissionGroup:
    """直接落库构造权限组（测试装配，不经过防提权校验）。

    Args:
        name (str): 权限组名称
        nodes (list[str]): 权限节点集合
        weight (int): 权限组权重

    Returns:
        权限组实例
    """
    group = get_or_create_test_group(name.lower().replace(" ", "_"), name=name)
    group.weight = weight
    group.disable = False
    group.save(update_fields=["weight", "disable"])
    GroupPermissionNode.objects.filter(group=group).delete()
    for node in nodes:
        GroupPermissionNode.objects.create(
            group=group,
            node=node,
            context_hash="global",
            value=True,
            contexts={},
        )
    invalidate_all()
    return group


def _group_nodes(group: PermissionGroup) -> set[str]:
    """读取权限组在全局上下文下的权限节点集合。"""
    return set(
        GroupPermissionNode.objects.filter(group=group, context_hash="global").values_list("node", flat=True)
    )


def _create_second_super_admin(username: str = "sec_builtin_super") -> User:
    """创建一个额外绑定内置 ``super_admin`` 权限组的超级管理员账户。

    Args:
        username (str): 账户名

    Returns:
        超级管理员账户
    """
    from src.util.passwordUtils import encrypt_password

    hashed, salt = encrypt_password("TestPass123!")
    user, _ = User.objects.get_or_create(
        userName=username,
        defaults={
            "realName": username,
            "email": f"{username}@test.local",
            "password": hashed,
            "passwordSalt": salt,
            "isNewUser": False,
        },
    )
    make_user_super_admin(user)
    invalidate_all()
    return user


def _user_group_ids(user: User) -> set[int]:
    """读取用户当前所处的全局上下文权限组 ID 集合。"""
    return set(
        UserGroupMembership.objects.filter(user=user, context_hash="global").values_list("group_id", flat=True)
    )


@pytest.mark.security
@pytest.mark.django_db
class TestPermissionGroupEscalation:
    """权限组接口的提权防线。"""

    def setup_method(self):
        """准备安全夹具用户与权限组，并清空权限缓存。"""
        users, groups = create_security_fixtures()
        self.users = users
        self.groups = groups
        invalidate_all()

    def test_limited_admin_cannot_grant_beyond_own_permissions(self):
        """受限管理员不能把自身没有的权限节点授予其他权限组。"""
        from src.apps.permission_manager.api import permission as permission_api

        limited_admin = self.users["sec_admin_limited"]
        target = _create_group("escalation_target", ["node.view"])

        response = permission_api.update_group_nodes_api.__wrapped__(
            _fake_request(
                limited_admin,
                {"upsert": [{"node": "plugin.manage", "value": True}], "replaceAll": True},
            ),
            group_id=target.id,
        )
        payload = response.data

        assert response.status_code == 403, payload
        assert payload["code"] == "PERMISSION_ESCALATION_DENIED"
        assert "plugin.manage" not in _group_nodes(target)
        assert _group_nodes(target) == {"node.view"}

    def test_limited_admin_cannot_edit_own_role_permissions(self):
        """受限管理员不能修改自身所在权限组的节点（防自我提权）。"""
        from src.apps.permission_manager.api import permission as permission_api

        limited_admin = self.users["sec_admin_limited"]
        own_group = self.groups["test_admin_limited"]

        response = permission_api.update_group_nodes_api.__wrapped__(
            _fake_request(
                limited_admin,
                {
                    "upsert": [{"node": "plugin.manage", "value": True}, {"node": "node.view", "value": True}],
                    "replaceAll": True,
                },
            ),
            group_id=own_group.id,
        )

        assert response.status_code == 403, response.data
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"
        assert "plugin.manage" not in _group_nodes(own_group)

    def test_limited_admin_cannot_create_role_with_all(self):
        """非超管创建含全局通配符的权限组被拒绝。"""
        from src.apps.permission_manager.api import permission as permission_api

        limited_admin = self.users["sec_admin_limited"]
        response = permission_api.create_group_api.__wrapped__(
            _fake_request(
                limited_admin,
                {"name": "escalated_all", "weight": 10, "nodes": [{"node": "*", "value": True}]},
            ),
        )

        assert response.status_code == 403, response.data
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"
        assert not PermissionGroup.objects.filter(name="escalated_all").exists()

    def test_limited_admin_cannot_create_role_with_beyond_own(self):
        """非超管创建包含自身不具备权限节点的权限组被拒绝。"""
        from src.apps.permission_manager.api import permission as permission_api

        limited_admin = self.users["sec_admin_limited"]
        response = permission_api.create_group_api.__wrapped__(
            _fake_request(
                limited_admin,
                {"name": "escalated_manage", "weight": 10, "nodes": [{"node": "plugin.manage", "value": True}]},
            ),
        )

        assert response.status_code == 403
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"
        assert not PermissionGroup.objects.filter(name="escalated_manage").exists()

    def test_limited_admin_cannot_disable_role_with_all(self):
        """非超管不能禁用持有全局通配符的自定义权限组。"""
        from src.apps.permission_manager.api import permission as permission_api

        limited_admin = self.users["sec_admin_limited"]
        all_group = _create_group("custom_super_role", ["*"])

        response = permission_api.update_group_api.__wrapped__(
            _fake_request(limited_admin, {"disable": True}),
            group_id=all_group.id,
        )

        assert response.status_code == 403, response.data
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"
        all_group.refresh_from_db()
        assert all_group.disable is False

    def test_super_admin_can_create_role_with_all(self):
        """超管仍可创建含全局通配符的权限组。"""
        from src.apps.permission_manager.api import permission as permission_api

        super_admin = self.users["sec_super_admin"]
        make_user_super_admin(super_admin)
        response = permission_api.create_group_api.__wrapped__(
            _fake_request(
                super_admin,
                {"name": "super_created_role", "weight": 500, "nodes": [{"node": "*", "value": True}]},
            ),
        )

        assert response.data["status"] == 1, response.data
        created = PermissionGroup.objects.filter(name="super_created_role").first()
        assert created is not None and "*" in _group_nodes(created)

    def test_empty_permission_list_clears_role(self):
        """显式传入空节点列表应清空权限组节点（不再被 truthiness 吞掉）。"""
        from src.apps.permission_manager.api import permission as permission_api

        super_admin = self.users["sec_super_admin"]
        make_user_super_admin(super_admin)
        target = _create_group("clearable_role", ["node.view", "node.edit"])
        assert _group_nodes(target) == {"node.view", "node.edit"}

        response = permission_api.update_group_api.__wrapped__(
            _fake_request(super_admin, {"nodes": []}),
            group_id=target.id,
        )

        assert response.data["status"] == 1, response.data
        assert _group_nodes(target) == set()

    def test_rename_to_existing_name_returns_error(self):
        """重命名撞名返回业务错误而不是 500 IntegrityError。"""
        from src.apps.permission_manager.api import permission as permission_api

        super_admin = self.users["sec_super_admin"]
        make_user_super_admin(super_admin)
        group_a = _create_group("rename_role_a", ["node.view"])
        _create_group("rename_role_b", ["node.view"])

        response = permission_api.update_group_api.__wrapped__(
            _fake_request(super_admin, {"name": "rename_role_b"}),
            group_id=group_a.id,
        )

        assert response.data["status"] == 0, response.data
        assert response.data["code"] == "GROUP_EXISTS"
        group_a.refresh_from_db()
        assert group_a.name == "rename_role_a"


@pytest.mark.security
@pytest.mark.django_db
class TestAccountPrivilegeGuard:
    """账户管理接口的提权防线（C-1 口径）。"""

    def setup_method(self):
        """准备安全夹具用户与权限组，并清空权限缓存。"""
        users, groups = create_security_fixtures()
        self.users = users
        self.groups = groups
        invalidate_all()

    def test_limited_admin_cannot_disable_super_admin(self):
        """普通管理员不能禁用超管账户。"""
        from src.apps.user_manager.api import user_manager

        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]

        response = user_manager.setUserInfo.__wrapped__(
            _fake_request(limited_admin, {"data": {"disable": True}}),
            user_id=super_admin.id,
        )

        assert response.status_code == 403
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"
        super_admin.refresh_from_db()
        assert super_admin.disable is False

    def test_limited_admin_cannot_change_super_admin_role(self):
        """普通管理员不能变更超管账户的权限组。"""
        from src.apps.user_manager.api import user_manager

        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]
        ordinary_group = self.groups["test_ordinary_user"]

        response = user_manager.setUserInfo.__wrapped__(
            _fake_request(limited_admin, {"data": {"groupIds": [ordinary_group.id]}}),
            user_id=super_admin.id,
        )

        assert response.status_code == 403, response.data
        assert response.data["status"] == 0
        super_admin.refresh_from_db()
        assert self.groups["test_super_admin"].id in _user_group_ids(super_admin)
        assert ordinary_group.id not in _user_group_ids(super_admin)

    def test_limited_admin_cannot_change_own_role(self):
        """非超管不能修改自身权限组。"""
        from src.apps.user_manager.api import user_manager

        limited_admin = self.users["sec_admin_limited"]
        ordinary_group = self.groups["test_ordinary_user"]

        response = user_manager.setUserInfo.__wrapped__(
            _fake_request(limited_admin, {"data": {"groupIds": [ordinary_group.id]}}),
            user_id=limited_admin.id,
        )

        assert response.status_code == 403
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"
        assert ordinary_group.id not in _user_group_ids(limited_admin)

    def test_limited_admin_can_edit_lower_privilege_profile(self):
        """非一刀切：普通管理员仍可修改低权限账户的普通资料。"""
        from src.apps.user_manager.api import user_manager

        limited_admin = self.users["sec_admin_limited"]
        ordinary = self.users["sec_ordinary_user"]

        response = user_manager.setUserInfo.__wrapped__(
            _fake_request(limited_admin, {"data": {"realName": "改名后的普通用户"}}),
            user_id=ordinary.id,
        )

        assert response.data["status"] == 1
        ordinary.refresh_from_db()
        assert ordinary.realName == "改名后的普通用户"

    def test_limited_admin_cannot_delete_higher_privilege_user(self):
        """普通管理员不能删除超管账户。"""
        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]
        ordinary = self.users["sec_ordinary_user"]
        builtin_super = _create_second_super_admin()

        # deleteUser 需要二次验证；直接校验守卫函数的分支语义。
        from src.apps.user_manager.services.admin_guard import target_exceeds_operator

        assert target_exceeds_operator(limited_admin, super_admin) is True
        assert target_exceeds_operator(limited_admin, builtin_super) is True
        assert target_exceeds_operator(builtin_super, limited_admin) is False
        assert target_exceeds_operator(builtin_super, ordinary) is False

    def test_password_reset_approval_denied_for_super_admin(self):
        """普通管理员不能审批超管账户的密码重置请求。"""
        from datetime import timedelta

        from django.utils import timezone

        from src.apps.auth.models import PasswordResetRequest
        from src.apps.auth.services.password_reset import approve_password_reset_request

        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]
        reset_request = PasswordResetRequest.objects.create(
            user=super_admin,
            status=PasswordResetRequest.STATUS_PENDING,
            expires_at=timezone.now() + timedelta(hours=1),
        )

        result = approve_password_reset_request(str(reset_request.id), limited_admin.id)

        assert result["success"] is False
        assert result["code"] == "PERMISSION_ESCALATION_DENIED"
        reset_request.refresh_from_db()
        assert reset_request.status == PasswordResetRequest.STATUS_PENDING

    def test_admin_guard_compares_permission_sets(self):
        """守卫按权限集合比较，而不是只看是否超管。"""
        from src.apps.user_manager.services.admin_guard import (
            permission_set_exceeds_operator,
            role_exceeds_operator,
            target_exceeds_operator,
        )

        limited_admin = self.users["sec_admin_limited"]
        ordinary = self.users["sec_ordinary_user"]
        super_admin = self.users["sec_super_admin"]
        builtin_super = _create_second_super_admin()
        lower_group = self.groups["test_node_viewer"]

        assert target_exceeds_operator(limited_admin, ordinary) is False
        assert target_exceeds_operator(limited_admin, builtin_super) is True
        assert target_exceeds_operator(builtin_super, limited_admin) is False
        # 内置 super_admin 组在 LP 模型下是真正的天花板（全局通配符），不存在「超出超管」的目标。
        assert target_exceeds_operator(super_admin, limited_admin) is False
        assert role_exceeds_operator(limited_admin, lower_group.id) is False
        assert role_exceeds_operator(limited_admin, self.groups["test_admin_limited"].id) is True
        assert permission_set_exceeds_operator(limited_admin, {"node.view"}) is False
        assert permission_set_exceeds_operator(limited_admin, {"node.view", "plugin.manage"}) is True
        assert permission_set_exceeds_operator(limited_admin, {"plugin.manage"}) is True
        assert permission_set_exceeds_operator(limited_admin, {"*"}) is True
