"""
E2E dual-stack 测试 fixtures

提供：
- 测试数据库 setup（pytest-django 自动处理）
- Mock 外部服务（Redis cache, S3存储, TDengine）
- 测试用户/权限组/节点创建
"""
import uuid
import pytest
from unittest.mock import patch, MagicMock

from django.core.cache import cache

from src.apps.user_manager.models import User
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.util.passwordUtils import encrypt_password
from src.util.jwtUtils import generate_access_token


@pytest.fixture(autouse=True)
def _mock_tdengine(monkeypatch):
    """自动 mock TDengine REST 调用，避免测试依赖外部 TDengine。"""
    mock_write = MagicMock()
    mock_query = MagicMock(return_value={"data": [], "rows": 0})
    monkeypatch.setattr(
        "src.apps.tdengine.query.TDengineQuery.write_node_usage", mock_write
    )
    monkeypatch.setattr(
        "src.apps.tdengine.client.tdengine_client.query", mock_query
    )
    yield mock_write


@pytest.fixture(autouse=True)
def _mock_s3(monkeypatch):
    """自动 mock S3存储调用。"""
    mock_exists = MagicMock(return_value=True)
    mock_presign = MagicMock(return_value="http://mock-s3/presigned")
    monkeypatch.setattr(
        "src.util.s3Utils.file_exists_in_s3", mock_exists
    )
    monkeypatch.setattr(
        "src.util.s3Utils.get_presigned_url", mock_presign
    )
    yield mock_exists


@pytest.fixture
def _clear_cache():
    """测试前后清空 Django cache。"""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def admin_user(db):
    """创建管理员用户（拥有全部权限）。"""
    hashed, salt = encrypt_password("AdminPass123!")
    user = User.objects.create(
        userName="test_admin",
        realName="Test Admin",
        email="admin@test.local",
        password=hashed,
        passwordSalt=salt,
        isNewUser=False,
    )
    return user


@pytest.fixture
def normal_user(db):
    """创建普通用户（无特殊权限）。"""
    hashed, salt = encrypt_password("UserPass123!")
    user = User.objects.create(
        userName="test_user",
        realName="Test User",
        email="user@test.local",
        password=hashed,
        passwordSalt=salt,
        isNewUser=False,
    )
    return user


@pytest.fixture
def admin_token(admin_user):
    """管理员 JWT access token。"""
    return generate_access_token(admin_user.id, admin_user.userName)


@pytest.fixture
def normal_token(normal_user):
    """普通用户 JWT access token。"""
    return generate_access_token(normal_user.id, normal_user.userName)


@pytest.fixture
def admin_auth_header(admin_token):
    """管理员 Authorization header。"""
    return {"HTTP_AUTHORIZATION": f"Bearer {admin_token}"}


@pytest.fixture
def normal_auth_header(normal_token):
    """普通用户 Authorization header。"""
    return {"HTTP_AUTHORIZATION": f"Bearer {normal_token}"}


@pytest.fixture
def node_permission(db):
    """创建节点管理权限项。"""
    perm, _ = PermissionCode.objects.get_or_create(
        code="node_manager",
        defaults={
            "module_id": "node_manager",
            "category_id": "node",
            "label_key": "node.manager",
            "description_key": "node.manager.desc",
            "risk_level": "read",
            "active": True,
        },
    )
    return perm


@pytest.fixture
def node_permission(db):
    """创建节点管理权限项（LP 点分权限码）。"""
    perm, _ = PermissionCode.objects.get_or_create(
        code="node.view",
        defaults={
            "module_id": "node_manager",
            "category_id": "node",
            "label_key": "permission.node.view",
            "description_key": "permission.node.view.desc",
            "risk_level": "read",
            "active": True,
        },
    )
    return perm


@pytest.fixture
def admin_role(db, admin_user, node_permission):
    """创建测试管理员权限组、绑定节点查看节点并把用户纳入该组。"""
    group, _ = PermissionGroup.objects.get_or_create(
        key="test_admin_group",
        defaults={"name": "测试管理员", "weight": 200, "builtin": True},
    )
    GroupPermissionNode.objects.get_or_create(
        group=group,
        node=node_permission.code,
        context_hash="global",
        defaults={"value": True, "contexts": {}},
    )
    UserGroupMembership.objects.get_or_create(
        user=admin_user,
        group=group,
        context_hash="global",
        defaults={"contexts": {}},
    )
    return group


@pytest.fixture
def test_node(db, admin_user):
    """创建测试节点。"""
    token_hash, token_salt = encrypt_password("test-node-token-secret")
    node = Node.objects.create(
        name=f"test_node_{uuid.uuid4().hex[:8]}",
        description="E2E test node",
        token_hash=token_hash,
        token_salt=token_salt,
        creator=admin_user,
    )
    Node_BaseInfo.objects.create(
        node=node,
        online=False,
        system="Linux",
        hostname="test-host",
    )
    return node


@pytest.fixture
def node_token(test_node):
    """生成节点 JWT token（模拟 node auth 成功后获得的 token）。"""
    return generate_access_token(
        user_id=0,
        username=test_node.name,
        is_node=True,
        node_uuid=str(test_node.uuid),
    )


@pytest.fixture
def node_auth_header(node_token):
    """节点 Authorization header。"""
    return {"HTTP_AUTHORIZATION": f"Bearer {node_token}"}


@pytest.fixture
def api_client():
    """DRF test client。"""
    from rest_framework.test import APIClient
    return APIClient()


@pytest.fixture
def admin_client(api_client, admin_auth_header):
    """已认证管理员的 DRF test client。"""
    api_client.credentials(**admin_auth_header)
    return api_client


@pytest.fixture
def normal_client(api_client, normal_auth_header):
    """已认证普通用户的 DRF test client。"""
    api_client.credentials(**normal_auth_header)
    return api_client
