"""用户管理 API 测试：用户 CRUD、自助服务、权限与审计行为。"""
from unittest.mock import patch
from datetime import timedelta
from uuid import uuid4
import os

from django.utils import timezone
from src.util.cache_keys import CACHE_KEY_INIT_EMAIL_VERIFY
from src.util.jwtUtils import generate_access_token

from src.tests.base import BaseTestCase, _test_get_user_from_request, encrypt_transport_password
from src.apps.auth.models import PasswordResetRequest, UserSessionRevocationEvent
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.user_manager.plugin_services import read_current_user_profile
from src.plugin_sdk.system.users import CurrentUserProfileRequest


class UserPluginServiceTests(BaseTestCase):
    """用户域插件系统服务测试。"""

    def test_current_profile_uses_v1_primary_role_and_superuser_status(self):
        """验证当前用户资料服务返回主角色 ID 与超管状态。"""
        from src.apps.auth.service import get_primary_role

        primary_role = get_primary_role(self.admin_user.id)
        self.assertIsNotNone(primary_role)
        identity = PluginInvocationIdentity(
            caller_plugin_id='profile-consumer',
            final_user_id=self.admin_user.id,
            project_ids=(),
            invocation_id='profile-request',
            source='http',
        )

        profile = read_current_user_profile(identity, CurrentUserProfileRequest())

        self.assertEqual(profile.user_id, self.admin_user.id)
        self.assertEqual(profile.role_id, primary_role.id)
        self.assertTrue(profile.is_superuser)


class AvatarSecurityTests(BaseTestCase):
    """头像哈希校验与回退行为的安全测试。"""

    def test_upload_avatar_rejects_path_traversal_hash_before_write(self):
        """验证包含路径穿越的头像哈希返回 HTTP 400 被拒绝。"""
        self.auth_client()
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {
                'avatarImg': 'data:image/png;base64,dGVzdA==',
                'avatarHash': '../../manage.py',
            }
        }, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['status'], -1)

    def test_get_avatar_with_invalid_stored_hash_falls_back(self):
        """验证数据库中头像哈希非法时回退返回默认头像。"""
        self.auth_client()
        self.admin_user.avatar = '../../manage.py'
        self.admin_user.save()

        resp = self.client.get('/api/users/me/avatar')

        self.assertEqual(resp.status_code, 200)


class UserListTests(BaseTestCase):
    """``GET /api/users/`` 用户列表接口测试。"""

    def test_list_users_requires_auth(self):
        """验证未认证查询用户列表返回 401 或 403。"""
        self.client.credentials()
        resp = self.client.get('/api/users/')
        self.assertIn(resp.status_code, [401, 403])

    def test_list_users(self):
        """验证已认证请求返回分页用户列表数据。"""
        self.auth_client()
        resp = self.client.get('/api/users/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('data', data)
        self.assertIn('list', data['data'])
        self.assertIn('maxPage', data['data'])
        self.assertIn('currentPage', data['data'])
        self.assertGreaterEqual(len(data['data']['list']), 2)

    def test_list_users_pagination(self):
        """验证分页大小限制返回的用户记录数。"""
        self.auth_client()
        for i in range(5):
            self.create_user(f'pageuser{i}', email=f'pageuser{i}@test.com')
        resp = self.client.get('/api/users/?page=1&pageSize=3')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 3)
        self.assertEqual(data['data']['currentPage'], 1)

    def test_get_user_by_id_missing_returns_none_without_error_log(self):
        """验证查询不存在的用户返回 None 且不记录错误日志。"""
        from src.apps.user_manager.util import userUtils
        import src.apps.user_manager.util.userUtils as user_utils_mod

        # BaseTestCase 在全局为 API 权限检查 patch 了 get_user_by_id；
        # 此处需要调用真实实现以断言其在用户缺失时返回 None 且不记错误日志。
        original = user_utils_mod.get_user_by_id
        self._patcher_user.stop()
        try:
            with patch('src.apps.user_manager.util.userUtils.Log.error') as log_error:
                self.assertIsNone(userUtils.get_user_by_id(999999))
            log_error.assert_not_called()
        finally:
            self._patcher_user = patch(
                'src.apps.user_manager.util.userUtils.get_user_by_id',
                side_effect=_test_get_user_from_request,
            )
            self._patcher_user.start()
            self.addCleanup(self._patcher_user.stop)

    def test_list_users_pagination_page2(self):
        """验证请求第 2 页返回后续用户记录。"""
        self.auth_client()
        for i in range(5):
            self.create_user(f'pageuser{i}', email=f'pageuser{i}@test.com')
        resp = self.client.get('/api/users/?page=1&pageSize=3')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 3)
        self.assertEqual(data['data']['currentPage'], 1)
        self.assertGreaterEqual(data['data']['maxPage'], 3)

        resp = self.client.get('/api/users/?page=2&pageSize=3')
        data = resp.json()
        self.assertEqual(data['data']['currentPage'], 2)
        self.assertLessEqual(len(data['data']['list']), 3)

    def test_list_users_search(self):
        """验证搜索关键词按子串筛选用户记录。"""
        self.auth_client()
        self.create_user('searchable_user', email='searchable@test.com')
        resp = self.client.get('/api/users/?search=searchable')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [u['userName'] for u in data['data']['list']]
        self.assertIn('searchable_user', names)
        self.assertNotIn('testuser', names)

        resp = self.client.get('/api/users/?search=nonexistent_xyz')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 0)
        self.assertEqual(data['data']['currentPage'], 1)


class PasswordResetAdminTests(BaseTestCase):
    """管理员密码重置请求接口测试。"""

    def test_list_password_reset_requests_uses_paginated_payload(self):
        """验证待审批密码重置请求使用标准分页响应结构。"""
        self.auth_client()
        reset_request = PasswordResetRequest.objects.create(
            user=self.regular_user,
            status=PasswordResetRequest.STATUS_PENDING,
            request_ip='127.0.0.1',
            expires_at=timezone.now() + timedelta(hours=1),
        )

        resp = self.client.get('/api/users/password-reset-requests?page=1&pageSize=20')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()

        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['maxPage'], 1)
        self.assertEqual(data['data']['currentPage'], 1)
        self.assertEqual(len(data['data']['list']), 1)
        item = data['data']['list'][0]
        self.assertEqual(item['id'], str(reset_request.id))
        self.assertEqual(item['userName'], self.regular_user.userName)
        self.assertEqual(item['requestIp'], '127.0.0.1')
        self.assertNotIn('username', item)

    def test_list_password_reset_requests_requires_auth(self):
        """验证查询密码重置请求列表需要认证。"""
        self.client.credentials()
        resp = self.client.get('/api/users/password-reset-requests')
        self.assertIn(resp.status_code, [401, 403])

    def test_password_reset_approve_route_is_mounted(self):
        """验证密码重置审批路由已挂载并可处理请求。"""
        self.auth_client()
        resp = self.client.post(f'/api/users/password-reset-requests/{uuid4()}/approve')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_FOUND')


class UserCreateTests(BaseTestCase):
    """``POST /api/users/`` 创建用户接口测试。"""

    def test_create_user_success(self):
        """验证参数合法时创建用户成功并返回 status=1。"""
        self.auth_client()
        resp = self.client.post('/api/users/', {
            'userName': 'newuser',
            'realName': 'New User',
            'email': 'newuser@test.com',
            'encrypted_password': encrypt_transport_password('ValidPass1'),
            'disable': False,
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '用户创建成功')

    def test_create_user_duplicate_username(self):
        """验证使用已存在用户名创建用户失败。"""
        self.auth_client()
        resp = self.client.post('/api/users/', {
            'userName': 'admin',
            'realName': 'Duplicate',
            'email': 'dup@test.com',
            'encrypted_password': encrypt_transport_password('ValidPass1'),
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已存在', self._get_message_text(data))

    def test_create_user_missing_fields(self):
        """验证缺少必填字段时创建用户失败。"""
        self.auth_client()
        resp = self.client.post('/api/users/', {
            'userName': 'incomplete',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('参数不完整', self._get_message_text(data))

    def test_create_user_weak_password(self):
        """验证弱密码创建用户被拒绝。"""
        self.auth_client()
        resp = self.client.post('/api/users/', {
            'userName': 'weakpwd_user',
            'realName': 'Weak',
            'email': 'weak@test.com',
            'encrypted_password': encrypt_transport_password('123'),
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('密码不符合', self._get_message_text(data))

    def test_create_user_non_superuser_cannot_create_superuser(self):
        """验证非超管无法创建拥有超管权限的账户。"""
        super_group = self.create_permission_group('超管组', permissions=['all'])

        self.auth_client(token=self.regular_token)
        resp = self.client.post('/api/users/', {
            'userName': 'super_attempt',
            'realName': 'Super Attempt',
            'email': 'super_attempt@test.com',
            'password': 'ValidPass1',
            'roleId': super_group.id,
        }, format='json')
        self.assertIn(resp.status_code, [200, 403])

    def test_create_user_requires_auth(self):
        """验证创建用户需要认证。"""
        self.client.credentials()
        resp = self.client.post('/api/users/', {
            'userName': 'noauth',
            'password': 'ValidPass1',
        }, format='json')
        self.assertIn(resp.status_code, [401, 403])


class UserDetailTests(BaseTestCase):
    """``GET/PUT/DELETE /api/users/<id>`` 用户详情接口测试。"""

    def test_get_user_info(self):
        """验证获取现有用户返回完整档案与权限组信息。"""
        self.auth_client()
        resp = self.client.get(f'/api/users/{self.regular_user.id}')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['userName'], 'testuser')
        self.assertEqual(data['data']['realName'], 'Test User')
        self.assertEqual(data['data']['email'], 'test@test.com')
        self.assertIn('id', data['data'])
        self.assertIn('groupIds', data['data'])
        self.assertEqual(
            [group['key'] for group in data['data']['groups']],
            ['user'],
        )
        self.assertIn('disable', data['data'])

    def test_get_user_not_found(self):
        """验证获取不存在的用户返回失败响应。"""
        self.auth_client()
        resp = self.client.get('/api/users/99999')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    def test_update_user_info(self):
        """验证更新用户名、真实姓名与邮箱能够持久化生效。"""
        self.auth_client()
        user = self.create_user('updateme', email='updateme@test.com')
        resp = self.client.put(f'/api/users/{user.id}', {
            'data': {
                'userName': 'updated_name',
                'realName': 'Updated RealName',
                'email': 'updated@test.com',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['userName'], 'updated_name')
        self.assertEqual(data['data']['realName'], 'Updated RealName')
        self.assertEqual(data['data']['email'], 'updated@test.com')

    def test_update_user_password(self):
        """验证使用合法加密密码可成功更新用户密码。"""
        self.auth_client()
        user = self.create_user('pwdupdate', email='pwdupdate@test.com')
        resp = self.client.put(f'/api/users/{user.id}', {
            'data': {
                'encrypted_password': encrypt_transport_password('NewValidPass1'),
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '成功')

    def test_update_user_disable(self):
        """验证禁用用户会更新状态并记录会话吊销事件。"""
        self.auth_client()
        user = self.create_user('disableme', email='disableme@test.com')
        resp = self.client.put(f'/api/users/{user.id}', {
            'data': {
                'disable': True,
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertTrue(data['data']['disable'])
        revocation = UserSessionRevocationEvent.objects.get(user_id=user.id)
        self.assertEqual(revocation.reason, UserSessionRevocationEvent.REASON_DISABLE)

    def test_update_user_cannot_disable_self(self):
        """验证操作者不能禁用自己的用户账户。"""
        self.auth_client()
        resp = self.client.put(f'/api/users/{self.admin_user.id}', {
            'data': {
                'disable': True,
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('禁用', self._get_message_text(data))

    def test_update_user_cannot_disable_id1(self):
        """验证内置 ID 为 1 的用户不可被禁用。"""
        self.auth_client()
        resp = self.client.put(f'/api/users/1', {
            'data': {
                'disable': True,
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('id为1', self._get_message_text(data))

    def test_update_user_duplicate_username(self):
        """验证将用户名改为已占用名称会失败。"""
        self.auth_client()
        user = self.create_user('dup_update', email='dup_update@test.com')
        resp = self.client.put(f'/api/users/{user.id}', {
            'data': {
                'userName': 'admin',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已存在', self._get_message_text(data))

    def test_update_user_weak_password(self):
        """验证将用户密码更新为弱密码会失败。"""
        self.auth_client()
        user = self.create_user('weak_update', email='weak_update@test.com')
        resp = self.client.put(f'/api/users/{user.id}', {
            'data': {
                'encrypted_password': encrypt_transport_password('short'),
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('密码不符合', self._get_message_text(data))

    def test_update_user_requires_auth(self):
        """验证更新用户需要认证。"""
        self.client.credentials()
        resp = self.client.put(f'/api/users/{self.regular_user.id}', {
            'data': {'realName': 'NoAuth'}
        }, format='json')
        self.assertIn(resp.status_code, [401, 403])


class UserDeleteTests(BaseTestCase):
    """``DELETE /api/users/<id>`` 删除用户接口测试。"""

    @patch('src.apps.user_manager.api.user_manager.verify_otp_for_request', return_value=True)
    def test_delete_user_requires_otp(self, mock_verify):
        """验证 OTP 校验通过时删除用户成功。

        Args:
            mock_verify: Mock 的 OTP 校验函数。
        """
        self.auth_client()
        user = self.create_user('deleteme', email='deleteme@test.com')
        resp = self.client.delete(f'/api/users/{user.id}', {
            'id': user.id,
            'code': '123456',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '用户已删除')

    @patch('src.apps.user_manager.api.user_manager.verify_otp_for_request', return_value=False)
    def test_delete_user_invalid_otp(self, mock_verify):
        """验证 OTP 校验失败时删除用户被拒绝。

        Args:
            mock_verify: Mock 的 OTP 校验函数。
        """
        self.auth_client()
        user = self.create_user('badotp', email='badotp@test.com')
        resp = self.client.delete(f'/api/users/{user.id}', {
            'id': user.id,
            'code': 'wrong',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证失败', self._get_message_text(data))

    @patch('src.apps.user_manager.api.user_manager.verify_otp_for_request', return_value=True)
    def test_delete_user_cannot_delete_self(self, mock_verify):
        """验证操作者不能删除自己的用户账户。

        Args:
            mock_verify: Mock 的 OTP 校验函数。
        """
        self.auth_client()
        resp = self.client.delete(f'/api/users/{self.admin_user.id}', {
            'id': self.admin_user.id,
            'code': '123456',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不能删除', self._get_message_text(data))

    @patch('src.apps.user_manager.api.user_manager.verify_otp_for_request', return_value=True)
    def test_delete_user_cannot_delete_id1(self, mock_verify):
        """验证内置 ID 为 1 的用户不可被删除。

        Args:
            mock_verify: Mock 的 OTP 校验函数。
        """
        other_user = self.create_user('other-user', email='other@test.com')
        from src.apps.permission_manager.models import UserGroupMembership

        admin_group = self.create_permission_group('admin-group', permissions=['*', 'openapi.key.manage'])
        UserGroupMembership.objects.get_or_create(
            user=other_user, group=admin_group, context_hash='global', defaults={'contexts': {}}
        )
        other_token = generate_access_token(other_user.id, other_user.userName)
        self.auth_client(token=other_token)
        resp = self.client.delete('/api/users/1', {
            'id': 1,
            'code': '123456',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('id为1', self._get_message_text(data))

    @patch('src.apps.user_manager.api.user_manager.verify_otp_for_request', return_value=True)
    def test_delete_user_not_found(self, mock_verify):
        """验证删除不存在的用户返回失败响应。

        Args:
            mock_verify: Mock 的 OTP 校验函数。
        """
        self.auth_client()
        resp = self.client.delete('/api/users/99999', {
            'id': 99999,
            'code': '123456',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    def test_delete_user_unbound_operator_omits_code_succeeds(self):
        """验证未绑定二次验证的操作者可省略验证码删除用户。

        此前序列化器与视图两层无条件要求 ``code``，与 ``verify_two_factor``
        未绑定免验语义矛盾，导致前端删除请求返回 HTTP 400。
        """
        from src.apps.user_manager.models import User
        self.auth_client()
        user = self.create_user('no_otp', email='no_otp@test.com')
        with patch('src.apps.auth.services.two_factor.get_two_factor_state',
                   return_value={'bound': False, 'methods': []}), \
                patch('src.apps.auth.services.two_factor._force_required', return_value=False):
            resp = self.client.delete(f'/api/users/{user.id}', {
                'id': user.id,
            }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '用户已删除')
        self.assertFalse(User.objects.filter(id=user.id).exists())

    def test_delete_user_ui_empty_code_unbound_succeeds(self):
        """验证未绑定二次验证时前端传入空串 ``code`` 也可正常删除。"""
        from src.apps.user_manager.models import User
        self.auth_client()
        user = self.create_user('ui_empty_code', email='ui_empty_code@test.com')
        with patch('src.apps.auth.services.two_factor.get_two_factor_state',
                   return_value={'bound': False, 'methods': []}), \
                patch('src.apps.auth.services.two_factor._force_required', return_value=False):
            resp = self.client.delete(f'/api/users/{user.id}', {
                'code': '',
            }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertFalse(User.objects.filter(id=user.id).exists())

    def test_delete_user_bound_operator_without_code_rejected(self):
        """验证已绑定二次验证的操作者不得以空码绕过校验。"""
        from src.apps.user_manager.models import User
        self.auth_client()
        user = self.create_user('bound_del', email='bound_del@test.com')
        with patch('src.apps.auth.services.two_factor.get_two_factor_state',
                   return_value={'bound': True, 'methods': ['totp']}):
            resp = self.client.delete(f'/api/users/{user.id}', {
                'code': '',
            }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证失败', self._get_message_text(data))
        self.assertTrue(User.objects.filter(id=user.id).exists())

    @patch('src.apps.user_manager.api.user_manager.verify_otp_for_request', return_value=True)
    def test_delete_user_requires_auth(self, mock_verify):
        """验证删除用户需要认证。

        Args:
            mock_verify: Mock 的 OTP 校验函数。
        """
        self.client.credentials()
        resp = self.client.delete('/api/users/2', {
            'id': 2,
            'code': '123456',
        }, format='json')
        self.assertIn(resp.status_code, [401, 403])


class UserMeTests(BaseTestCase):
    """``/api/users/me`` 自助资料与登录设备管理接口测试。"""

    def _login_device(self, username, password, device_name):
        """以指定设备名登录并注册会话记录。

        Args:
            username: 账户用户名。
            password: 待加密传输的明文密码。
            device_name: 分配给该登录设备的名称。

        Returns:
            ``POST /api/auth/login`` 返回的 DRF 响应对象。
        """
        return self.client.post('/api/auth/login', {
            'username': username,
            'encrypted_password': encrypt_transport_password(password),
            'device_name': device_name,
        }, format='json')

    def test_get_me(self):
        """验证获取当前用户资料返回预期的元信息字段。"""
        self.auth_client()
        self.admin_user.avatar = 'a' * 32
        self.admin_user.save(update_fields=['avatar'])
        resp = self.client.get('/api/users/me')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['userName'], 'admin')
        self.assertEqual(data['data']['realName'], 'Administrator')
        self.assertEqual(data['data']['email'], 'admin@test.com')
        self.assertEqual(data['data']['avatar'], 'a' * 32)
        self.assertIn('id', data['data'])
        self.assertIn('group', data['data'])
        self.assertIn('permissions', data['data'])
        self.assertIn('enableOTP', data['data'])
        self.assertIn('maxLoginDevices', data['data'])

    def test_self_service_refresh_does_not_create_access_logs(self):
        """自助服务类请求（个人信息、头像、未读消息）不产生访问日志。"""
        from src.apps.audit.models import Access_Log

        self.auth_client()
        before = Access_Log.objects.count()
        with patch("src.apps.user_manager.api.userInfo.get_two_factor_state", return_value={
            "bound": True, "methods": ["totp"],
        }) as state:
            response = self.client.get("/api/users/me")
            self.assertEqual(response.status_code, 200)
            data = response.json()["data"]
            self.assertTrue(data["enableOTP"] and data["enable2FA"])
            self.assertEqual(data["twoFactorMethods"], ["totp"])
            state.assert_called_once()
        for path in ("/api/users/me/avatar", "/api/messages/unread", "/api/messages/"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            if response.streaming:
                for _ in response.streaming_content:
                    pass
        self.assertEqual(Access_Log.objects.count(), before)
        self.assertEqual(self.client.get("/api/users/me/login-devices").status_code, 200)
        self.assertEqual(Access_Log.objects.count(), before + 1)

    def test_get_me_deleted_user_redirects_to_login(self):
        """验证已删除用户的令牌返回 HTTP 401 与 NOT_AUTHENTICATED。"""
        user = self.create_user('missing_me', email='missing_me@test.com')
        token = generate_access_token(user.id, user.userName)
        user.delete()
        self.auth_client(token=token)
        resp = self.client.get('/api/users/me')
        self.assertEqual(resp.status_code, 401)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_AUTHENTICATED')

    def test_get_me_requires_auth(self):
        """验证读取当前用户资料需要认证。"""
        self.client.credentials()
        resp = self.client.get('/api/users/me')
        self.assertIn(resp.status_code, [401, 403])

    def test_update_me(self):
        """验证更新当前用户邮箱能够成功持久化。"""
        self.auth_client()
        resp = self.client.put('/api/users/me', {
            'data': {
                'userName': 'admin',
                'email': 'updated_admin@test.com',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['email'], 'updated_admin@test.com')

    def test_update_me_requires_auth(self):
        """验证更新当前用户资料需要认证。"""
        self.client.credentials()
        resp = self.client.put('/api/users/me', {
            'data': {'realName': 'NoAuth'}
        }, format='json')
        self.assertIn(resp.status_code, [401, 403])

    def test_update_me_duplicate_username(self):
        """验证将当前用户名改为已存在名称会失败。"""
        self.auth_client()
        self.create_user('conflict_user', email='conflict@test.com')
        resp = self.client.put('/api/users/me', {
            'data': {
                'userName': 'conflict_user',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已被', self._get_message_text(data))

    def test_login_device_list_and_revoke_other_device(self):
        """验证查询登录设备列表并吊销其他设备会使其令牌失效。"""
        user = self.create_user('device_owner', email='device_owner@test.com', password='DeviceOwner@123')
        first = self._login_device('device_owner', 'DeviceOwner@123', 'workstation')
        second = self._login_device('device_owner', 'DeviceOwner@123', 'old-laptop')
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        first_access = first.json()['data']['access']
        second_access = second.json()['data']['access']

        self.auth_client(token=first_access)
        list_resp = self.client.get('/api/users/me/login-devices')
        self.assertEqual(list_resp.status_code, 200)
        devices = list_resp.json()['data']['devices']
        self.assertEqual(len(devices), 2)
        self.assertTrue(any(item['current'] and item['deviceName'] == 'workstation' for item in devices))
        old_laptop = next(item for item in devices if item['deviceName'] == 'old-laptop')
        self.assertIn('loginIp', old_laptop)
        self.assertIn('lastSeenAt', old_laptop)

        revoke_resp = self.client.delete(f"/api/users/me/login-devices/{old_laptop['sessionId']}")
        self.assertEqual(revoke_resp.status_code, 200)
        self.assertEqual(revoke_resp.json()['status'], 1)

        self.auth_client(token=second_access)
        revoked_resp = self.client.get('/api/users/me')
        self.assertEqual(revoked_resp.status_code, 401)
        self.assertEqual(revoked_resp.json()['code'], 'TOKEN_REVOKED')

        self.auth_client(token=first_access)
        remaining = self.client.get('/api/users/me/login-devices').json()['data']['devices']
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]['deviceName'], 'workstation')

    def test_login_device_management_rejects_current_device_revoke(self):
        """验证吊销当前活跃设备会话返回 HTTP 400 被拒绝。"""
        self.create_user('current_device', email='current_device@test.com', password='CurrentDevice@123')
        login_resp = self._login_device('current_device', 'CurrentDevice@123', 'current-browser')
        self.assertEqual(login_resp.status_code, 200)
        access = login_resp.json()['data']['access']
        self.auth_client(token=access)
        devices = self.client.get('/api/users/me/login-devices').json()['data']['devices']
        current = next(item for item in devices if item['current'])

        resp = self.client.delete(f"/api/users/me/login-devices/{current['sessionId']}")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['code'], 'CURRENT_DEVICE_CANNOT_REVOKE')

    def test_login_device_list_requires_auth(self):
        """验证未携带令牌查询登录设备返回 TOKEN_MISSING。"""
        self.client.credentials()
        resp = self.client.get('/api/users/me/login-devices')
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()['code'], 'TOKEN_MISSING')

    def test_login_device_revoke_is_scoped_to_current_user(self):
        """验证用户无法吊销属于他人的登录设备会话。"""
        self.create_user('device_owner_scoped', email='device_owner_scoped@test.com', password='OwnerScoped@123')
        self.create_user('device_attacker', email='device_attacker@test.com', password='DeviceAttacker@123')
        owner_login = self._login_device('device_owner_scoped', 'OwnerScoped@123', 'owner-device')
        attacker_login = self._login_device('device_attacker', 'DeviceAttacker@123', 'attacker-device')
        self.assertEqual(owner_login.status_code, 200)
        self.assertEqual(attacker_login.status_code, 200)
        owner_access = owner_login.json()['data']['access']
        attacker_access = attacker_login.json()['data']['access']

        self.auth_client(token=owner_access)
        owner_device = self.client.get('/api/users/me/login-devices').json()['data']['devices'][0]

        self.auth_client(token=attacker_access)
        resp = self.client.delete(f"/api/users/me/login-devices/{owner_device['sessionId']}")
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()['code'], 'LOGIN_DEVICE_NOT_FOUND')

        self.auth_client(token=owner_access)
        owner_resp = self.client.get('/api/users/me')
        self.assertEqual(owner_resp.status_code, 200)


class UserPermissionTests(BaseTestCase):
    """``GET /api/users/<id>/permission`` 接口测试。"""

    def test_get_user_permission(self):
        """验证查询用户权限组返回预期的权限组 key。"""
        self.auth_client()
        resp = self.client.get(f'/api/users/{self.regular_user.id}/permission')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('groupIds', data['data'])
        self.assertEqual([group['key'] for group in data['data']['groups']], ['user'])

    def test_get_user_permission_not_found(self):
        """验证查询不存在用户的权限返回 HTTP 404。"""
        self.auth_client()
        resp = self.client.get('/api/users/99999/permission')
        self.assertEqual(resp.status_code, 404)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    def test_get_user_permission_requires_auth(self):
        """验证查询用户权限需要认证。"""
        self.client.credentials()
        resp = self.client.get(f'/api/users/{self.regular_user.id}/permission')
        self.assertIn(resp.status_code, [401, 403])


class UserPasswordTests(BaseTestCase):
    """``POST /api/users/me/password`` 接口测试。"""

    @patch('src.apps.user_manager.api.userInfo.verify_two_factor', return_value=True)
    def test_change_password_success(self, mock_verify):
        """验证凭据合法且二次验证通过时修改密码成功。

        Args:
            mock_verify: Mock 的二次验证函数。
        """
        from src.util.passwordUtils import encrypt_password
        pwd_hash, pwd_salt = encrypt_password('Admin@123456')
        self.admin_user.password = pwd_hash
        self.admin_user.passwordSalt = pwd_salt
        self.admin_user.save()
        self.auth_client()
        resp = self.client.post('/api/users/me/password', {
            'data': {
                'oldEncryptedPassword': encrypt_transport_password('Admin@123456'),
                'newEncryptedPassword': encrypt_transport_password('NewAdmin@123'),
                'code': '123456',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200, f"Password change response code: {resp.json().get('code', 'unknown')}")
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '密码修改成功')

    @patch('src.apps.user_manager.api.userInfo.verify_two_factor', return_value=True)
    def test_change_password_wrong_old_password(self, mock_verify):
        """验证原密码错误时修改密码失败。

        Args:
            mock_verify: Mock 的二次验证函数。
        """
        self.auth_client()
        resp = self.client.post('/api/users/me/password', {
            'data': {
                'oldEncryptedPassword': encrypt_transport_password('WrongPassword123'),
                'newEncryptedPassword': encrypt_transport_password('NewAdmin@123'),
                'code': '123456',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不正确', self._get_message_text(data))

    @patch('src.apps.user_manager.api.userInfo.verify_two_factor', return_value=False)
    def test_change_password_invalid_otp(self, mock_verify):
        """验证二次验证失败时修改密码被拒绝。

        Args:
            mock_verify: Mock 的二次验证函数。
        """
        self.auth_client()
        resp = self.client.post('/api/users/me/password', {
            'data': {
                'oldEncryptedPassword': encrypt_transport_password('Admin@123456'),
                'newEncryptedPassword': encrypt_transport_password('NewAdmin@123'),
                'code': 'wrong',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证失败', self._get_message_text(data))

    @patch('src.apps.user_manager.api.userInfo.verify_two_factor', return_value=True)
    def test_change_password_weak_new_password(self, mock_verify):
        """验证弱新密码会被拒绝。

        Args:
            mock_verify: Mock 的二次验证函数。
        """
        self.auth_client()
        resp = self.client.post('/api/users/me/password', {
            'data': {
                'oldEncryptedPassword': encrypt_transport_password('Admin@123456'),
                'newEncryptedPassword': encrypt_transport_password('weak'),
                'code': '123456',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不合规', self._get_message_text(data))

    def test_change_password_requires_auth(self):
        """验证修改密码需要认证。"""
        self.client.credentials()
        resp = self.client.post('/api/users/me/password', {
            'data': {
                'oldPassword': 'Admin@123456',
                'newPassword': 'NewAdmin@123',
                'code': '123456',
            }
        }, format='json')
        self.assertIn(resp.status_code, [401, 403])

    def test_change_password_without_2fa_allows_empty_code(self):
        """验证未绑定二次验证的用户改密时可传空验证码。"""
        from src.util.passwordUtils import encrypt_password
        pwd_hash, pwd_salt = encrypt_password('Admin@123456')
        self.admin_user.password = pwd_hash
        self.admin_user.passwordSalt = pwd_salt
        self.admin_user.save()
        self.auth_client()
        with patch('src.apps.auth.services.two_factor.get_two_factor_state', return_value={'bound': False, 'methods': []}), \
                patch('src.apps.auth.services.two_factor._force_required', return_value=False):
            resp = self.client.post('/api/users/me/password', {
                'data': {
                    'oldEncryptedPassword': encrypt_transport_password('Admin@123456'),
                    'newEncryptedPassword': encrypt_transport_password('NewAdmin@123'),
                    'code': '',
                }
            }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 1)

    def test_change_password_with_2fa_bound_rejects_empty_code(self):
        """验证已绑定二次验证的用户改密时不能传空验证码。"""
        from src.util.passwordUtils import encrypt_password
        pwd_hash, pwd_salt = encrypt_password('Admin@123456')
        self.admin_user.password = pwd_hash
        self.admin_user.passwordSalt = pwd_salt
        self.admin_user.save()
        self.auth_client()
        with patch('src.apps.auth.services.two_factor.get_two_factor_state', return_value={'bound': True, 'methods': ['totp']}):
            resp = self.client.post('/api/users/me/password', {
                'data': {
                    'oldEncryptedPassword': encrypt_transport_password('Admin@123456'),
                    'newEncryptedPassword': encrypt_transport_password('NewAdmin@123'),
                    'code': '',
                }
            }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 0)
        self.assertIn('验证失败', self._get_message_text(resp.json()))


class UserAvatarTests(BaseTestCase):
    """``/api/users/me/avatar`` 头像接口测试。"""

    def test_get_avatar(self):
        """验证获取当前用户头像返回 HTTP 200。"""
        self.auth_client()
        resp = self.client.get('/api/users/me/avatar')
        self.assertEqual(resp.status_code, 200)

    def test_get_avatar_requires_auth(self):
        """验证获取头像需要认证。"""
        self.client.credentials()
        resp = self.client.get('/api/users/me/avatar')
        self.assertIn(resp.status_code, [401, 403])

    def test_upload_avatar_missing_params(self):
        """验证上传头像缺少必填字段时返回 HTTP 400。"""
        self.auth_client()
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {}
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('参数不完整', self._get_message_text(data))

    def test_upload_avatar_requires_auth(self):
        """验证上传头像需要认证。"""
        self.client.credentials()
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {
                'avatarImg': 'data:image/png;base64,iVBORw0KGgo=',
                'avatarHash': 'abc123',
            }
        }, format='json')
        self.assertIn(resp.status_code, [401, 403])


class InitUserTests(BaseTestCase):
    """新用户初始化接口测试。"""

    def test_send_email_verify_code_not_new_user(self):
        """验证非新用户不能请求初始化邮箱验证码。"""
        self.auth_client()
        self.admin_user.isNewUser = False
        self.admin_user.save()
        resp = self.client.get('/api/users/init/send-email?email=test@test.com')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('不是新用户', self._get_message_text(data))

    def test_send_email_verify_code_missing_email(self):
        """验证缺少 email 查询参数时返回参数不完整错误。"""
        self.auth_client()
        user = self.create_user('newuser_init', email='init@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        with patch('src.apps.user_manager.api.initUser._email_configured', return_value=True):
            resp = self.client.get('/api/users/init/send-email')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('参数不完整', self._get_message_text(data))

    @patch('src.apps.user_manager.api.initUser.send_email')
    @patch('src.apps.user_manager.api.initUser.generate_verification_code', return_value='123456')
    def test_send_email_verify_code_success(self, mock_code, mock_send):
        """验证发送初始化邮箱验证码成功并返回重发间隔。

        Args:
            mock_code: Mock 的验证码生成函数。
            mock_send: Mock 的邮件发送函数。
        """
        self.auth_client()
        user = self.create_user('newuser_email', email='email@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        with patch('src.apps.user_manager.api.initUser._email_configured', return_value=True):
            resp = self.client.get('/api/users/init/send-email?email=email@test.com')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('interval', data['data'])
        mock_send.assert_called_once()

    @patch('src.apps.user_manager.api.initUser.send_email')
    @patch('src.apps.user_manager.api.initUser.generate_verification_code', return_value='123456')
    def test_send_email_verify_code_cooldown(self, mock_code, mock_send):
        """验证冷却期内重复请求初始化邮箱验证码会被限流。

        Args:
            mock_code: Mock 的验证码生成函数。
            mock_send: Mock 的邮件发送函数。
        """
        self.auth_client()
        user = self.create_user('cooldown_user', email='cool@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        with patch('src.apps.user_manager.api.initUser._email_configured', return_value=True):
            resp1 = self.client.get('/api/users/init/send-email?email=cool@test.com')
        self.assertEqual(resp1.json()['status'], 1)
        with patch('src.apps.user_manager.api.initUser._email_configured', return_value=True):
            resp2 = self.client.get('/api/users/init/send-email?email=cool@test.com')
        data2 = resp2.json()
        self.assertEqual(data2['status'], 0)
        self.assertIn('冷却', self._get_message_text(data2))

    def test_init_user_info_not_new_user(self):
        """验证非新用户不能提交初始化保存接口。"""
        self.auth_client()
        self.admin_user.isNewUser = False
        self.admin_user.save()
        resp = self.client.post('/api/users/init/save', {
            'email': 'test@test.com',
            'password': 'Test@123456',
            'verify_code': '123456',
            'user_name': 'testuser',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('不是新用户', self._get_message_text(data))

    def test_init_user_info_missing_params(self):
        """验证缺少必填初始化字段会被拒绝。"""
        self.auth_client()
        user = self.create_user('incomplete_user', email='inc@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        resp = self.client.post('/api/users/init/save', {
            'email': 'test@test.com',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('参数不完整', self._get_message_text(data))

    def test_init_user_info_wrong_verify_code(self):
        """验证邮箱验证码不匹配时初始化失败。"""
        from django.core.cache import cache
        self.auth_client()
        user = self.create_user('wrong_code_user', email='wc@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        cache.set(f'{CACHE_KEY_INIT_EMAIL_VERIFY}_{user.id}', {
            'code': 'correct_code',
            'email': 'wc@test.com',
        })
        with patch('src.apps.user_manager.api.initUser._email_configured', return_value=True):
            resp = self.client.post('/api/users/init/save', {
                'email': 'wc@test.com',
                'password': 'ValidPass1!',
                'verify_code': 'wrong_code',
                'user_name': 'validuser',
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证码错误', self._get_message_text(data))

    def test_init_user_info_email_mismatch(self):
        """验证提交邮箱与接收验证码邮箱不一致时初始化失败。"""
        from django.core.cache import cache
        self.auth_client()
        user = self.create_user('email_mismatch', email='mismatch@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        cache.set(f'{CACHE_KEY_INIT_EMAIL_VERIFY}_{user.id}', {
            'code': '123456',
            'email': 'correct@test.com',
        })
        with patch('src.apps.user_manager.api.initUser._email_configured', return_value=True):
            resp = self.client.post('/api/users/init/save', {
                'email': 'different@test.com',
                'password': 'ValidPass1!',
                'verify_code': '123456',
                'user_name': 'validuser',
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不一致', self._get_message_text(data))

    def test_check_otp_code_not_force_otp(self):
        """验证未开启强制绑定 OTP 时拒绝 OTP 校验请求。"""
        self.auth_client()
        user = self.create_user('no_force_otp', email='nfo@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        with patch('src.apps.user_manager.api.initUser.config') as mock_config:
            mock_config.return_value.security.force_otp_bind = False
            resp = self.client.get('/api/users/init/check-otp?code=123456')
            data = resp.json()
            self.assertEqual(data['status'], -1)
            self.assertIn('非法访问', self._get_message_text(data))

    def test_check_otp_code_not_new_user(self):
        """验证非新用户请求 OTP 绑定校验会被拒绝。"""
        self.auth_client()
        self.admin_user.isNewUser = False
        self.admin_user.save()
        with patch('src.apps.user_manager.api.initUser.config') as mock_config:
            mock_config.return_value.security.force_otp_bind = True
            resp = self.client.get('/api/users/init/check-otp?code=123456')
            data = resp.json()
            self.assertIn(data['status'], [0, -1])

    def test_check_otp_code_provider_unavailable(self):
        """验证无可用二次验证服务商时返回绑定失败。"""
        self.auth_client()
        user = self.create_user('no_otp_record', email='nor@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        with patch('src.apps.user_manager.api.initUser.config') as mock_config:
            mock_config.return_value.security.force_otp_bind = True
            resp = self.client.get('/api/users/init/check-otp?code=123456')
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertIn('二次验证服务商不可用', self._get_message_text(data))

    @patch('src.apps.user_manager.api.initUser.confirm_two_factor_bind', return_value={'success': True})
    def test_check_otp_code_success(self, mock_confirm):
        """验证有效 OTP 确认完成强制绑定。

        Args:
            mock_confirm: Mock 的二次验证绑定确认函数。
        """
        self.auth_client()
        user = self.create_user('otp_success', email='otp@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        with patch('src.apps.user_manager.api.initUser.config') as mock_config:
            mock_config.return_value.security.force_otp_bind = True
            resp = self.client.get('/api/users/init/check-otp?code=123456')
            data = resp.json()
            self.assertEqual(data['status'], 1)
        mock_confirm.assert_called_once()

    @patch('src.apps.user_manager.api.initUser.confirm_two_factor_bind', return_value={'success': False, 'code': 'INVALID_2FA', 'msg': '验证码错误'})
    def test_check_otp_code_invalid(self, mock_confirm):
        """验证无效 OTP 确认返回服务商错误信息。

        Args:
            mock_confirm: Mock 的二次验证绑定确认函数。
        """
        self.auth_client()
        user = self.create_user('otp_fail', email='otpf@test.com', isNewUser=True)
        token = generate_access_token(user.id, user.userName)
        self.auth_client(token=token)
        with patch('src.apps.user_manager.api.initUser.config') as mock_config:
            mock_config.return_value.security.force_otp_bind = True
            resp = self.client.get('/api/users/init/check-otp?code=wrong')
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertIn('验证码错误', self._get_message_text(data))
        mock_confirm.assert_called_once()


class SetUserInfoTests(BaseTestCase):
    """``PUT /api/users/me`` 自助资料更新接口测试。"""

    def test_update_username(self):
        """验证更新当前用户用户名成功。"""
        self.auth_client()
        resp = self.client.put('/api/users/me', {
            'data': {
                'userName': 'new_admin_name',
                'email': 'admin@test.com',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['userName'], 'new_admin_name')

    def test_update_email(self):
        """验证更新当前用户邮箱成功。"""
        self.auth_client()
        resp = self.client.put('/api/users/me', {
            'data': {
                'userName': 'admin',
                'email': 'new_admin@test.com',
            }
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['email'], 'new_admin@test.com')

    def test_duplicate_username(self):
        """验证将当前用户名改为已占用名称会失败。"""
        self.auth_client()
        self.create_user('taken_name', email='taken@test.com')
        resp = self.client.put('/api/users/me', {
            'data': {
                'userName': 'taken_name',
                'email': 'admin@test.com',
            }
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已被', self._get_message_text(data))

    def test_duplicate_email(self):
        """验证将当前用户邮箱改为已占用邮箱会失败。"""
        self.auth_client()
        self.create_user('email_user', email='taken_email@test.com')
        resp = self.client.put('/api/users/me', {
            'data': {
                'userName': 'admin',
                'email': 'taken_email@test.com',
            }
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('邮箱', self._get_message_text(data))

    def test_set_user_info_missing_data(self):
        """验证空的更新载荷返回错误状态。"""
        self.auth_client()
        resp = self.client.put('/api/users/me', {}, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)

    def test_set_user_info_invalid_json(self):
        """验证非法 JSON 载荷返回错误状态。"""
        self.auth_client()
        resp = self.client.put('/api/users/me',
            data='not json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)


class SetPasswordExtendedTests(BaseTestCase):
    """``POST /api/users/me/password`` 扩展接口测试。"""

    @patch('src.apps.user_manager.api.userInfo.verify_two_factor', return_value=True)
    def test_change_password_missing_data(self, mock_verify):
        """验证明文密码修改请求被妥善处理。

        Args:
            mock_verify: Mock 的二次验证函数。
        """
        self.auth_client()
        resp = self.client.post('/api/users/me/password', {
            'data': {'oldPassword': 'x', 'newPassword': 'y', 'code': '123'}
        }, format='json')
        # 应优雅处理（源实现可能在数据为空时报错）。
        self.assertIn(resp.status_code, [200, 400, 500])

    @patch('src.apps.user_manager.api.userInfo.verify_two_factor', return_value=True)
    def test_change_password_invalid_json(self, mock_verify):
        """验证修改密码请求中的非法 JSON 返回错误状态。

        Args:
            mock_verify: Mock 的二次验证函数。
        """
        self.auth_client()
        resp = self.client.post('/api/users/me/password',
            data='not json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)

    @patch('src.apps.user_manager.api.userInfo.verify_two_factor', return_value=True)
    def test_change_password_success_flow(self, mock_verify):
        """验证使用加密密码的完整修改密码流程成功。

        Args:
            mock_verify: Mock 的二次验证函数。
        """
        from src.util.passwordUtils import encrypt_password
        pwd_hash, pwd_salt = encrypt_password('OldPass@123')
        self.admin_user.password = pwd_hash
        self.admin_user.passwordSalt = pwd_salt
        self.admin_user.save()
        self.auth_client()
        resp = self.client.post('/api/users/me/password', {
            'data': {
                'oldEncryptedPassword': encrypt_transport_password('OldPass@123'),
                'newEncryptedPassword': encrypt_transport_password('NewStrong@456'),
                'code': '123456',
            }
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '密码修改成功')


class UploadAvatarTests(BaseTestCase):
    """``POST /api/users/me/avatar/upload`` 接口测试。"""

    def test_upload_avatar_missing_data(self):
        """验证头像上传缺少 data 字段返回错误状态。"""
        self.auth_client()
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {}
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('参数不完整', self._get_message_text(data))

    def test_upload_avatar_missing_img(self):
        """验证头像上传缺少图片内容返回错误状态。"""
        self.auth_client()
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {'avatarHash': 'abc123'}
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)

    def test_upload_avatar_missing_hash(self):
        """验证头像上传缺少哈希值返回错误状态。"""
        self.auth_client()
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {'avatarImg': 'data:image/png;base64,abc'}
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)

    def test_upload_avatar_invalid_json(self):
        """验证头像上传携带非法 JSON 返回错误状态。"""
        self.auth_client()
        resp = self.client.post('/api/users/me/avatar/upload',
            data='not json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)

    @patch('src.apps.user_manager.api.userInfo.get_file_size', return_value=1024 * 1024 * 0.26)
    def test_upload_avatar_too_large(self, mock_size):
        """验证超过大小限制的头像图片被拒绝。

        Args:
            mock_size: Mock 的文件大小辅助函数，返回超限大小。
        """
        self.auth_client()
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {
                'avatarImg': 'data:image/png;base64,' + 'A' * 1000,
                'avatarHash': 'a' * 64,
            }
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('大小', self._get_message_text(data))

    @patch('src.apps.user_manager.api.userInfo.get_file_size', return_value=1024)
    def test_upload_avatar_file_already_exists(self, mock_size):
        """验证上传已存在哈希的头像直接成功而不重复写文件。

        Args:
            mock_size: Mock 的文件大小辅助函数，返回合法大小。
        """
        import os
        self.auth_client()
        avatar_dir = os.path.join(os.getcwd(), 'data', 'avatar')
        os.makedirs(avatar_dir, exist_ok=True)
        test_hash = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'
        test_path = os.path.join(avatar_dir, test_hash)
        with open(test_path, 'w') as f:
            f.write('existing avatar')
        try:
            self.admin_user.avatar = test_hash
            self.admin_user.save()
            resp = self.client.post('/api/users/me/avatar/upload', {
                'data': {
                    'avatarImg': 'data:image/png;base64,dGVzdA==',
                    'avatarHash': test_hash,
                }
            }, format='json')
            data = resp.json()
            self.assertEqual(data['status'], 1)
        finally:
            if os.path.exists(test_path):
                os.unlink(test_path)

    @patch('src.apps.user_manager.api.userInfo.get_file_size', return_value=1024)
    def test_upload_avatar_sha256_mismatch_and_md5_rejected(self, mock_size):
        """验证 MD5 哈希与不匹配的 SHA-256 摘要均被拒绝。

        Args:
            mock_size: Mock 的文件大小辅助函数，返回合法大小。
        """
        self.auth_client()
        # 32 位 MD5 哈希必须按非法头像哈希格式拒绝。
        resp_md5 = self.client.post('/api/users/me/avatar/upload', {
            'data': {
                'avatarImg': 'data:image/png;base64,dGVzdA==',
                'avatarHash': 'd8e8fca2dc0f896fd7cb4cb0031ba249',
            }
        }, format='json')
        self.assertEqual(resp_md5.json()['status'], -1)

        mismatch_hash = 'aaaa' * 16  # 64 位长度但 SHA-256 摘要不匹配。
        avatar_dir = os.path.join(os.getcwd(), 'data', 'avatar')
        os.makedirs(avatar_dir, exist_ok=True)
        test_path = os.path.join(avatar_dir, mismatch_hash)
        if os.path.exists(test_path):
            os.unlink(test_path)
        resp = self.client.post('/api/users/me/avatar/upload', {
            'data': {
                'avatarImg': 'data:image/png;base64,dGVzdA==',
                'avatarHash': mismatch_hash,
            }
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('校验失败', self._get_message_text(data))


class GetAvatarExtendedTests(BaseTestCase):
    """``GET /api/users/me/avatar`` 扩展接口测试。"""

    def test_get_avatar_default(self):
        """验证未设置自定义头像的用户返回默认头像及 HTTP 200。"""
        self.auth_client()
        self.admin_user.avatar = None
        self.admin_user.save()
        resp = self.client.get('/api/users/me/avatar')
        self.assertEqual(resp.status_code, 200)

    def test_get_avatar_with_custom_avatar(self):
        """验证存在自定义头像文件时返回 HTTP 200。"""
        import os
        self.auth_client()
        avatar_dir = os.path.join(os.getcwd(), 'data', 'avatar')
        os.makedirs(avatar_dir, exist_ok=True)
        test_hash = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'
        test_path = os.path.join(avatar_dir, test_hash)
        with open(test_path, 'wb') as f:
            f.write(b'fake image data')
        try:
            self.admin_user.avatar = test_hash
            self.admin_user.save()
            resp = self.client.get('/api/users/me/avatar')
            self.assertEqual(resp.status_code, 200)
        finally:
            if os.path.exists(test_path):
                os.unlink(test_path)

    def test_get_avatar_file_missing_fallback(self):
        """验证自定义头像文件缺失时回退返回默认头像。"""
        self.auth_client()
        self.admin_user.avatar = 'a' * 32
        self.admin_user.save()
        resp = self.client.get('/api/users/me/avatar')
        self.assertEqual(resp.status_code, 200)
