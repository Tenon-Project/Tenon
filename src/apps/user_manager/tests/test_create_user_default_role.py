"""用户创建的角色默认值契约。

创建用户时若调用方不传 ``permission``，早期实现会把角色留空，导致新用户
解析出的权限集为空——登录后所有业务模块（含训练）全部不可见，与「新建
普通用户」的预期不符。这里固化「未指定角色 → 内置普通用户角色」的行为。

直接调用视图函数，并用 Mock 去掉密码传输 / 密码强度这两条与角色无关的
前置校验（它们需要 RSA 密文等 HTTP 层输入）。
"""
from __future__ import annotations

from unittest.mock import Mock, patch

import pytest
from django.test import RequestFactory
from rest_framework.parsers import JSONParser
from rest_framework.request import Request as DrfRequest

from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


@pytest.fixture
def default_user_role() -> PermissionGroup:
    """确保内置『普通用户』权限组存在（安装流程会播种它）。"""
    group, _ = PermissionGroup.objects.get_or_create(
        key='user',
        defaults={'name': '普通用户(user)', 'weight': 200},
    )
    return group


@pytest.fixture
def superuser() -> User:
    """创建一个具备全部权限的超级用户。"""
    user, _ = User.objects.get_or_create(
        userName='role_probe_admin',
        defaults={
            'realName': 'Role Probe Admin',
            'email': 'role_probe_admin@example.com',
            'password': 'x',
            'passwordSalt': 'x',
            'isNewUser': False,
        },
    )
    super_group, _ = PermissionGroup.objects.get_or_create(
        key='super_admin',
        defaults={
            'name': '超级管理员(super_admin)',
            'weight': 1000,
            'builtin': True,
        },
    )
    UserGroupMembership.objects.get_or_create(
        user=user, group=super_group, context_hash='global', defaults={'contexts': {}}
    )
    return user


def _drf_request(payload: dict, principal: object) -> DrfRequest:
    """构造带 validated_data 与 principal 的 DRF 请求。

    ``@api_permission`` 装饰器读 ``request.principal`` 做能力判定，
    ``addUser`` 读 ``request.validated_data`` 取业务字段。
    """
    raw = RequestFactory().post('/api/users/', data=payload, content_type='application/json')
    request = DrfRequest(raw, parsers=[JSONParser()])
    request.validated_data = payload
    request.principal = principal
    return request


def test_created_user_without_permission_gets_default_user_role(
    default_user_role: PermissionGroup, superuser: User
) -> None:
    """不传 permission 时，新用户必须被分配到内置「普通用户」角色。"""
    from src.apps.user_manager.api import user_manager as api

    from src.apps.core.contracts.auth import AuthPrincipal

    principal = AuthPrincipal(
        principal_type='user',
        user_id=int(superuser.id),
        username=superuser.userName,
        is_superuser=True,
        permission_codes=('all',),
    )
    request = _drf_request(
        {
            'userName': 'default_role_probe',
            'password': 'Probe#Passw0rd2026',
            'realName': 'Default Role Probe',
            'email': 'default_role_probe@example.com',
        },
        principal,
    )

    with patch.object(api, 'read_transport_password', return_value='Probe#Passw0rd2026'), \
            patch.object(api, 'verifyPasswordRules', return_value=(True, '')), \
            patch.object(api, 'encrypt_password', return_value=('h', 's')), \
            patch.object(api, 'resolve_current_user', return_value=(superuser, None)), \
            patch.object(api, 'authz') as mock_authz, \
            patch.object(api, 'default_audit_publisher', Mock()), \
            patch.object(api, 'screenUtil', Mock()), \
            patch.object(api, '_publish_user_event', Mock()), \
            patch.object(api, '_invalidate_disabled_user_cache', Mock()):
        mock_authz.is_group_superuser.return_value = False
        mock_authz.is_superuser.return_value = True
        response = api.addUser(request)

    assert response.status_code == 200, getattr(response, 'content', response)
    user = User.objects.get(userName='default_role_probe')
    membership = UserGroupMembership.objects.filter(user=user).select_related('group').first()
    assert membership is not None, '新用户没有任何权限组，解析出的权限集为空'
    assert membership.group.key == 'user'


def test_admin_password_reset_clears_new_user_flag(
    default_user_role: PermissionGroup, superuser: User
) -> None:
    """管理员代为设置密码后，用户不应再被强制走首次初始化向导。

    ``isNewUser=True`` 会让前端落到 ``/init_user``，那里要求重新设置密码。
    用户刚用管理员给的密码登录成功，却被要求「再设一次密码」，只能理解成
    系统出错。管理员设密码即视为初始化完成。
    """
    from src.apps.core.contracts.auth import AuthPrincipal
    from src.apps.user_manager.api import user_manager as api

    target = User.objects.create(
        userName='reset_probe',
        realName='Reset Probe',
        email='reset_probe@example.com',
        password='x',
        passwordSalt='reset-probe-salt',
        isNewUser=True,
    )
    UserGroupMembership.objects.get_or_create(
        user=target, group=default_user_role, context_hash='global', defaults={'contexts': {}}
    )

    principal = AuthPrincipal(
        principal_type='user',
        user_id=int(superuser.id),
        username=superuser.userName,
        is_superuser=True,
        permission_codes=('all',),
    )
    request = _drf_request(
        {'data': {'encrypted_password': 'cipher'}},
        principal,
    )

    with patch.object(api, 'read_transport_password', return_value='NewPass#2026'), \
            patch.object(api, 'verifyPasswordRules', return_value=(True, '')), \
            patch.object(api, 'resolve_current_user', return_value=(superuser, None)), \
            patch.object(api, 'authz') as mock_authz, \
            patch.object(api, 'default_audit_publisher', Mock()), \
            patch.object(api, 'revoke_all_user_sessions', Mock()), \
            patch.object(api, 'record_user_sessions_revoked', Mock()), \
            patch.object(api, '_publish_user_event', Mock()), \
            patch.object(api, 'write_user_new_password_to_database', Mock()):
        mock_authz.is_group_superuser.return_value = False
        mock_authz.is_superuser.return_value = True
        mock_authz.get_group_name.return_value = '普通用户(user)'
        response = api.setUserInfo(request, user_id=target.id)

    assert response.status_code == 200, getattr(response, 'content', response)
    target.refresh_from_db()
    assert target.isNewUser is False, (
        '管理员已设置密码，仍标记为新用户会强制用户重设密码'
    )
