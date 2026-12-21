import base64
import json
import hmac
import hashlib
import time
import uuid
from unittest.mock import patch
from django.test import override_settings, TransactionTestCase
from src.util.cache_keys import CACHE_KEY_BIND_OTP_EMAIL, CACHE_KEY_UNBIND_OTP_EMAIL
from src.util.jwtUtils import generate_access_token, generate_refresh_token
from src.util.passwordUtils import encrypt_password
from src.tests.base import BaseTestCase, TransactionBaseTestCase, encrypt_transport_password


def run_async(coro):
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()
        asyncio.set_event_loop(asyncio.new_event_loop())


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthPublicTests(BaseTestCase):
    def test_public_key_returns_mlkem_bundle(self):
        resp = self.client.get('/api/auth/public-key')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), 'success')
        bundle = data['data']
        self.assertEqual(bundle['algorithm'], 'ML-KEM-1024+HKDF-SHA384+AES-256-GCM')
        self.assertEqual(bundle['envelope_version'], 'pqc1')
        self.assertTrue(bundle['key_id'])
        decoded = base64.b64decode(bundle['public_key'], validate=True)
        # ML-KEM-1024 公钥固定 1568 字节；PEM 头尾不再是接口契约。
        self.assertEqual(len(decoded), 1568)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthLoginTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        from src.apps.user_manager.models import User
        from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
        group, _ = PermissionGroup.objects.get_or_create(
            key='login_test_group',
            defaults={'name': '登录测试组', 'disable': False, 'builtin': False, 'weight': 200},
        )
        pwd_hash, pwd_salt = encrypt_password('LoginTest@123')
        self.login_user = User.objects.create(
            userName='logintest',
            realName='Login Test',
            email='logintest@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.login_user, group=group, context_hash='global', defaults={'contexts': {}},
        )
        disabled_hash, disabled_salt = encrypt_password('Disabled@123')
        self.disabled_user = User.objects.create(
            userName='disableduser',
            realName='Disabled User',
            email='disabled@test.com',
            password=disabled_hash,
            passwordSalt=disabled_salt,
            disable=True,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.disabled_user, group=group, context_hash='global', defaults={'contexts': {}},
        )

    def test_login_success(self):
        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '登录成功')
        self.assertIn('access', data['data'])
        self.assertIn('refresh', data['data'])
        self.assertIn('user', data['data'])
        self.assertEqual(data['data']['user']['userName'], 'logintest')

    def test_login_wrong_password(self):
        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('WrongPassword@123'),
        }, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'INVALID_CREDENTIALS')

    def test_login_empty_fields(self):
        resp = self.client.post('/api/auth/login', {
            'username': '',
            'password': '',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'MISSING_FIELDS')

        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'MISSING_FIELDS')

    def test_login_disabled_user(self):
        resp = self.client.post('/api/auth/login', {
            'username': 'disableduser',
            'encrypted_password': encrypt_transport_password('Disabled@123'),
        }, format='json')
        self.assertEqual(resp.status_code, 403)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'ACCOUNT_DISABLED')

    def test_login_over_device_limit_revokes_oldest_device(self):
        from src.apps.auth.models import UserLoginDevice

        self.login_user.maxLoginDevices = 1
        self.login_user.save()
        first = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'first-device',
        }, format='json', REMOTE_ADDR='10.0.0.1')
        second = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'second-device',
        }, format='json', REMOTE_ADDR='10.0.0.2')

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        first_access = first.json()['data']['access']
        second_access = second.json()['data']['access']
        self.assertEqual(UserLoginDevice.objects.filter(user=self.login_user, revoked_at__isnull=True).count(), 1)
        self.assertEqual(UserLoginDevice.objects.filter(user=self.login_user, revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT).count(), 1)
        self.assertEqual(UserLoginDevice.objects.get(user=self.login_user, revoked_at__isnull=True).device_name, 'second-device')

        self.auth_client(token=first_access)
        revoked_resp = self.client.get('/api/users/me')
        self.assertEqual(revoked_resp.status_code, 401)
        self.assertEqual(revoked_resp.json()['code'], 'TOKEN_REVOKED')

    def test_login_same_ip_two_accounts_do_not_kick_each_other(self):
        """同一 IP 上两个账户先后登录，互不撤销对方会话。"""
        from src.apps.user_manager.models import User
        from src.apps.auth.models import UserLoginDevice

        pwd_hash, pwd_salt = encrypt_password('SecondUser@123')
        second_user = User.objects.create(
            userName='sameipsecond',
            realName='Same IP Second',
            email='sameipsecond@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        first = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'first-account-device',
        }, format='json', REMOTE_ADDR='10.0.0.9')
        second = self.client.post('/api/auth/login', {
            'username': 'sameipsecond',
            'encrypted_password': encrypt_transport_password('SecondUser@123'),
            'device_name': 'second-account-device',
        }, format='json', REMOTE_ADDR='10.0.0.9')

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        first_access = first.json()['data']['access']

        self.assertEqual(
            UserLoginDevice.objects.filter(user=self.login_user, revoked_at__isnull=True).count(), 1,
        )
        self.assertEqual(
            UserLoginDevice.objects.filter(user=second_user, revoked_at__isnull=True).count(), 1,
        )
        self.assertEqual(
            UserLoginDevice.objects.filter(revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT).count(), 0,
        )

        # 前一个账户的会话在另一账户登录后依然可用。
        self.auth_client(token=first_access)
        still_valid = self.client.get('/api/users/me')
        self.assertEqual(still_valid.status_code, 200)

    def test_login_clears_stale_sessions_before_limit_check(self):
        """上限内新登录时，超过宽限期的僵尸会话按 expired 清出且不触发 limit 踢出。"""
        from datetime import timedelta
        from django.utils import timezone as dj_timezone
        from src.apps.auth.models import UserLoginDevice

        stale_at = dj_timezone.now() - timedelta(hours=3)
        zombie_session = uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.login_user,
            session_id=zombie_session,
            device_name='zombie-device',
            user_agent='',
            access_jti='zombie-a',
            refresh_jti='zombie-r',
            login_at=stale_at,
            last_seen_at=stale_at,
        )

        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'fresh-device',
        }, format='json', REMOTE_ADDR='10.0.0.9')
        self.assertEqual(resp.status_code, 200)

        self.assertEqual(
            UserLoginDevice.objects.filter(
                user=self.login_user, revoked_reason=UserLoginDevice.REVOKED_BY_EXPIRED,
            ).count(), 1,
        )
        self.assertEqual(
            UserLoginDevice.objects.filter(
                user=self.login_user, revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT,
            ).count(), 0,
        )
        active = UserLoginDevice.objects.filter(user=self.login_user, revoked_at__isnull=True)
        self.assertEqual(active.count(), 1)
        self.assertEqual(active.get().device_name, 'fresh-device')

        # 僵尸会话的访问令牌在清理后立即失效。
        self.auth_client(token=generate_access_token(
            self.login_user.id, self.login_user.userName, session_id=str(zombie_session), jti='zombie-a',
        ))
        zombie_resp = self.client.get('/api/users/me')
        self.assertEqual(zombie_resp.status_code, 401)

        # 僵尸会话的刷新令牌同样被拉黑，无法轮换出新访问令牌。
        self.client.credentials()
        zombie_refresh = self.client.post('/api/auth/refresh', {
            'refresh': generate_refresh_token(
                self.login_user.id, self.login_user.userName, session_id=str(zombie_session), jti='zombie-r',
            ),
        }, format='json')
        self.assertEqual(zombie_refresh.status_code, 401)


class AuthCaptchaHookTests(BaseTestCase):
    def test_enforce_login_captcha_reports_provider_error_as_server_error(self):
        from django.test import RequestFactory
        from src.apps.core.captcha.auth_hooks import enforce_login_captcha

        factory = RequestFactory()
        request = factory.post('/api/auth/login', data={}, content_type='application/json')
        with patch('src.apps.core.captcha.auth_hooks._run_login_captcha_check', return_value={
            'required': True,
            'verified': False,
            'code': 'CAPTCHA_PROVIDER_ERROR',
            'msg': '验证码服务商配置或审批错误',
            'captcha': {'provider_error': True},
        }):
            resp = enforce_login_captcha(request, 'logintest', 1)

        self.assertEqual(resp.status_code, 500)
        data = json.loads(resp.content)
        self.assertEqual(data['code'], 'CAPTCHA_PROVIDER_ERROR')

    def test_auth_captcha_challenge_reports_provider_error_as_failure(self) -> None:
        """验证码 Challenge 接口遇到服务商错误时返回失败响应。"""
        with patch('src.apps.auth.api.password_reset.get_required_captcha_challenge', return_value={
            'requireCaptcha': True,
            'captcha': {
                'id': 'traditional',
                'required': True,
                'provider_error': True,
                'msg': '目标插件 captcha-traditional 未加载',
            },
        }):
            resp = self.client.get('/api/auth/captcha/challenge')

        self.assertEqual(resp.status_code, 500)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'CAPTCHA_PROVIDER_ERROR')
        self.assertTrue(data['requireCaptcha'])
        self.assertTrue(data['captcha']['provider_error'])


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthLogoutTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        from src.apps.user_manager.models import User
        from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
        group, _ = PermissionGroup.objects.get_or_create(
            key='logout_test_group',
            defaults={'name': '退出登录测试组', 'disable': False, 'builtin': False, 'weight': 200},
        )
        pwd_hash, pwd_salt = encrypt_password('LogoutTest@123')
        self.logout_user = User.objects.create(
            userName='logouttest',
            realName='Logout Test',
            email='logouttest@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.logout_user, group=group, context_hash='global', defaults={'contexts': {}},
        )

    def test_logout_success(self):
        self.auth_client()
        resp = self.client.post('/api/auth/logout')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '登出成功')

    def test_logout_blacklists_token(self):
        self.auth_client()
        resp = self.client.post('/api/auth/logout')
        self.assertEqual(resp.status_code, 200)

        resp = self.client.get('/api/auth/status')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_AUTHENTICATED')

    def test_logout_without_token(self):
        self.client.credentials()
        resp = self.client.post('/api/auth/logout')
        self.assertEqual(resp.status_code, 200)

    def test_logout_repeat_is_idempotent(self):
        from src.apps.auth.models import UserSessionRevocationEvent

        self.auth_client()
        first = self.client.post('/api/auth/logout')
        second = self.client.post('/api/auth/logout')

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(
            UserSessionRevocationEvent.objects.filter(
                user_id=self.admin_user.id,
                reason=UserSessionRevocationEvent.REASON_LOGOUT,
            ).count(),
            1,
        )

    def test_logout_revokes_device_refresh_token(self):
        from src.apps.auth.models import UserSessionRevocationEvent

        resp = self.client.post('/api/auth/login', {
            'username': 'logouttest',
            'encrypted_password': encrypt_transport_password('LogoutTest@123'),
            'device_name': 'logout-device',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        access = resp.json()['data']['access']
        refresh = resp.json()['data']['refresh']

        self.auth_client(token=access)
        logout_resp = self.client.post('/api/auth/logout')
        self.assertEqual(logout_resp.status_code, 200)
        revocation = UserSessionRevocationEvent.objects.get(user_id=self.logout_user.id)
        self.assertEqual(revocation.reason, UserSessionRevocationEvent.REASON_LOGOUT)
        self.assertTrue(revocation.idempotency_key.startswith("logout-access-token:"))

        self.client.credentials()
        refresh_resp = self.client.post('/api/auth/refresh', {'refresh': refresh}, format='json')
        self.assertEqual(refresh_resp.status_code, 401)
        self.assertEqual(refresh_resp.json()['code'], 'REFRESH_TOKEN_REVOKED')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthStatusTests(BaseTestCase):
    def test_status_authenticated(self):
        self.auth_client()
        resp = self.client.get('/api/auth/status')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '已登录')
        self.assertTrue(data['data']['authenticated'])
        self.assertEqual(data['data']['user_id'], self.admin_user.id)

    def test_status_unauthenticated(self):
        self.client.credentials()
        resp = self.client.get('/api/auth/status')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_AUTHENTICATED')

    def test_http_query_token_is_not_accepted(self):
        self.client.credentials()
        resp = self.client.get('/api/users/me', {'token': self.admin_token})
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['code'], 'TOKEN_MISSING')

    def test_download_ticket_allows_short_lived_url_download(self):
        self.auth_client()
        ticket_resp = self.client.post('/api/auth/download-ticket')
        self.assertEqual(ticket_resp.status_code, 200)
        ticket = ticket_resp.json()['data']['ticket']

        self.client.credentials()
        resp = self.client.get('/api/users/me/avatar', {'download_ticket': ticket})

        self.assertEqual(resp.status_code, 200)

    def test_download_ticket_is_one_time(self):
        self.auth_client()
        ticket = self.client.post('/api/auth/download-ticket').json()['data']['ticket']
        self.client.credentials()

        first = self.client.get('/api/users/me/avatar', {'download_ticket': ticket})
        second = self.client.get('/api/users/me/avatar', {'download_ticket': ticket})

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 401)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class DeletedUserAuthTests(BaseTestCase):
    def test_deleted_user_is_forced_back_to_login(self):
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password

        pwd_hash, pwd_salt = encrypt_password('Deleted@123')
        user = User.objects.create(
            userName='deleted_user',
            realName='Deleted User',
            email='deleted@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        token = generate_access_token(user.id, user.userName)
        user.delete()

        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {token}')
        resp = self.client.get('/api/users/me')

        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_AUTHENTICATED')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthRefreshTests(BaseTestCase):
    def test_refresh_success(self):
        refresh = generate_refresh_token(self.admin_user.id, self.admin_user.userName)
        resp = self.client.post('/api/auth/refresh', {'refresh': refresh}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '刷新成功')
        self.assertIn('access', data['data'])
        self.assertIn('refresh', data['data'])

    def test_refresh_rejects_disabled_user(self):
        refresh = generate_refresh_token(self.admin_user.id, self.admin_user.userName)
        self.admin_user.disable = True
        self.admin_user.save(update_fields=['disable'])

        resp = self.client.post('/api/auth/refresh', {'refresh': refresh}, format='json')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['code'], 'ACCOUNT_DISABLED')

    def test_refresh_expired_token(self):
        expired_refresh = generate_refresh_token(self.admin_user.id, self.admin_user.userName)
        from src.util.jwtUtils import JWT_SECRET, JWT_ALGORITHM
        import jwt
        payload = jwt.decode(expired_refresh, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        payload['exp'] = time.time() - 100
        payload['iat'] = time.time() - 200
        expired_token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

        resp = self.client.post('/api/auth/refresh', {'refresh': expired_token}, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'REFRESH_TOKEN_EXPIRED')

    def test_refresh_empty_token(self):
        resp = self.client.post('/api/auth/refresh', {'refresh': ''}, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'MISSING_REFRESH_TOKEN')

        resp = self.client.post('/api/auth/refresh', {}, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)

    def test_refresh_invalid_token(self):
        resp = self.client.post('/api/auth/refresh', {'refresh': 'invalid.token.here'}, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'REFRESH_TOKEN_INVALID')

    def test_refresh_access_token_as_refresh(self):
        access = generate_access_token(self.admin_user.id, self.admin_user.userName)
        resp = self.client.post('/api/auth/refresh', {'refresh': access}, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'TOKEN_TYPE_MISMATCH')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeAuthTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        from src.apps.node_manager.models import Node
        token_hash, token_salt = encrypt_password('correct_node_token')
        self.test_node = Node.objects.create(
            name='test-node-auth',
            token_hash=token_hash,
            token_salt=token_salt,
            description='Test node for auth',
            creator=self.admin_user,
            auth_restrictions_enable=False,
        )
        from src.apps.node_manager.utils.nodeUtil import save_node_token_secret
        save_node_token_secret(self.test_node, 'correct_node_token')

    def test_node_login_success(self):
        timestamp = str(time.time())
        nonce = str(uuid.uuid4())
        signature = hmac.new(
            b'correct_node_token',
            f'test-node-auth:{timestamp}:{nonce}'.encode('utf-8'),
            hashlib.sha512,
        ).hexdigest()
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'test-node-auth',
            'timestamp': timestamp,
            'signature': signature,
            'nonce': nonce,
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '节点认证成功')
        self.assertIn('access', data['data'])
        self.assertIn('refresh', data['data'])
        # 节点登录响应只下发本节点 JWT，不得回吐任何共享密钥字段。
        self.assertNotIn('server_token', data['data'])
        self.assertNotIn('node_token', data['data'])

    def test_node_login_wrong_token(self):
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'test-node-auth',
            'node_token': 'wrong_token',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertNotIn('access', data.get('data') or {})

    def test_node_login_plaintext_token_is_rejected_even_if_correct(self):
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'test-node-auth',
            'node_token': 'correct_node_token',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertNotIn('access', data.get('data') or {})

    def test_node_login_nonexistent_node(self):
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'nonexistent-node',
            'timestamp': str(time.time()),
            'signature': 'bad',
            'nonce': str(uuid.uuid4()),
        }, format='json')
        self.assertEqual(resp.status_code, 404)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_node_login_missing_fields(self):
        resp = self.client.post('/api/auth/node-login', {
            'node_name': '',
            'node_token': '',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPTests(BaseTestCase):
    def test_otp_verify_invalid(self):
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp.verify_2fa', return_value=False):
            resp = self.client.get('/api/auth/otp/verify', {'code': '000000'})
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)

    def test_otp_verify_missing_code(self):
        self.auth_client()
        resp = self.client.get('/api/auth/otp/verify')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], -1)

    def test_otp_verify_unauthenticated(self):
        self.client.credentials()
        resp = self.client.get('/api/auth/otp/verify', {'code': '123456'})
        self.assertIn(resp.status_code, [401, 403, 500])


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPUtilsTests(BaseTestCase):
    def test_hasOTPBound_true(self):
        from src.apps.auth.utils.otpUtils import hasOTPBound
        with patch('src.apps.auth.utils.otpUtils.user_has_two_factor', return_value=True):
            self.assertTrue(hasOTPBound(self.admin_user))

    def test_hasOTPBound_false_no_record(self):
        from src.apps.auth.utils.otpUtils import hasOTPBound
        self.assertFalse(hasOTPBound(self.admin_user))

    def test_hasOTPBound_false_when_service_reports_unbound(self):
        from src.apps.auth.utils.otpUtils import hasOTPBound
        with patch('src.apps.auth.utils.otpUtils.user_has_two_factor', return_value=False):
            self.assertFalse(hasOTPBound(self.admin_user))

    def test_verify_otp_valid_code(self):
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=True):
            self.assertTrue(verify_otp(self.admin_user, '123456'))

    def test_verify_otp_invalid_code(self):
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=False):
            self.assertFalse(verify_otp(self.admin_user, '000000'))

    def test_verify_otp_returns_service_result_true(self):
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=True):
            self.assertTrue(verify_otp(self.admin_user, '123456'))

    def test_verify_otp_returns_service_result_false(self):
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=False):
            self.assertFalse(verify_otp(self.admin_user, '123456'))

    def test_verify_otp_for_request(self):
        from src.apps.auth.utils.otpUtils import verify_otp_for_request
        from django.test import RequestFactory
        factory = RequestFactory()
        request = factory.get('/test')
        request.META['HTTP_AUTHORIZATION'] = f'Bearer {self.admin_token}'
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor_for_request', return_value=True):
            self.assertTrue(verify_otp_for_request(request, '123456'))

    def test_get_user_otp_token_does_not_expose_adapter_secret(self):
        from src.apps.auth.utils.otpUtils import getUserOTP_Token

        with self.assertRaises(RuntimeError):
            getUserOTP_Token(self.admin_user)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthCodeUtilsTests(BaseTestCase):
    def test_generate_verification_code_default_length(self):
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        code = generate_verification_code()
        self.assertEqual(len(code), 8)
        self.assertTrue(code.isdigit())

    def test_generate_verification_code_custom_length(self):
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        for length in [4, 6, 10, 12]:
            code = generate_verification_code(length)
            self.assertEqual(len(code), length)
            self.assertTrue(code.isdigit())

    def test_generate_verification_code_length_zero(self):
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        code = generate_verification_code(0)
        self.assertEqual(code, '')

    def test_generate_verification_code_randomness(self):
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        codes = {generate_verification_code() for _ in range(20)}
        self.assertGreater(len(codes), 1)

    def test_user_otp_is_binding_true(self):
        from src.apps.auth.utils.authCodeUtils import user_otp_is_binding
        with patch('src.apps.auth.utils.authCodeUtils.user_has_two_factor', return_value=True):
            self.assertTrue(user_otp_is_binding(self.admin_user))

    def test_user_otp_is_binding_false_no_record(self):
        from src.apps.auth.utils.authCodeUtils import user_otp_is_binding
        self.assertFalse(user_otp_is_binding(self.admin_user))

    def test_user_otp_is_binding_false_when_service_reports_unbound(self):
        from src.apps.auth.utils.authCodeUtils import user_otp_is_binding
        with patch('src.apps.auth.utils.authCodeUtils.user_has_two_factor', return_value=False):
            self.assertFalse(user_otp_is_binding(self.admin_user))

    def test_check_bind_otp_email_code_valid(self):
        from src.apps.auth.utils.authCodeUtils import check_bind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertTrue(check_bind_otp_email_code(self.admin_user, '123456'))

    def test_check_bind_otp_email_code_invalid(self):
        from src.apps.auth.utils.authCodeUtils import check_bind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertFalse(check_bind_otp_email_code(self.admin_user, '000000'))

    def test_check_bind_otp_email_code_no_cache(self):
        from src.apps.auth.utils.authCodeUtils import check_bind_otp_email_code
        self.assertFalse(check_bind_otp_email_code(self.admin_user, '123456'))

    def test_check_unbind_otp_email_code_valid(self):
        from src.apps.auth.utils.authCodeUtils import check_unbind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '654321',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertTrue(check_unbind_otp_email_code(self.admin_user, '654321'))

    def test_check_unbind_otp_email_code_invalid(self):
        from src.apps.auth.utils.authCodeUtils import check_unbind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '654321',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertFalse(check_unbind_otp_email_code(self.admin_user, '000000'))


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPBindTests(BaseTestCase):
    @patch('src.apps.auth.api.otp.otp_bind.send_bind_otp_email', return_value=True)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_send_email_code_success(self, mock_is_binding, mock_send):
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('发件成功', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=True)
    def test_send_email_code_already_bound(self, mock_is_binding):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_send_email_code_cooldown(self, mock_is_binding):
        from django.core.cache import cache
        import time
        cache.set(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': time.time(),
            'end_time': time.time() + 300,
        }, 300)
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('冷却中', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.send_bind_otp_email', return_value=False)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_send_email_code_send_failure(self, mock_is_binding, mock_send):
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('发件失败', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=True)
    def test_check_email_code_already_bound(self, mock_is_binding):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/verify-email', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.check_bind_otp_email_code', return_value=False)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_check_email_code_invalid(self, mock_is_binding, mock_check):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/verify-email', {
            'code': 'wrong'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证码不正确', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.check_bind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_check_email_code_starts_two_factor_bind(self, mock_is_binding, mock_check):
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.start_two_factor_bind', return_value={
            'success': True,
            'qrcode': 'otpauth://totp/test',
            'method': 'totp',
            'secret': 'SECRET',
        }) as mock_start:
            resp = self.client.post('/api/auth/otp/bind/verify-email', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('qrcode', data['data'])
        mock_start.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.check_bind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_check_email_code_reports_bind_state_error(self, mock_is_binding, mock_check):
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.start_two_factor_bind', return_value={
            'success': False,
            'code': '2FA_BIND_STATE_INVALID',
            'msg': '绑定错误，请尝试重新绑定',
        }) as mock_start:
            resp = self.client.post('/api/auth/otp/bind/verify-email', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('绑定错误', self._get_message_text(data))
        mock_start.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=True)
    def test_bind_otp_check_already_bound(self, mock_is_binding):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_missing_code(self, mock_is_binding):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind', {}, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_no_otp_record(self, mock_is_binding):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('二次验证服务商不可用', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_bind_state_invalid(self, mock_is_binding):
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.confirm_two_factor_bind', return_value={
            'success': False,
            'code': '2FA_BIND_STATE_INVALID',
            'msg': '绑定错误，请尝试重新绑定',
        }) as mock_confirm:
            resp = self.client.post('/api/auth/otp/bind', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('绑定错误', self._get_message_text(data))
        mock_confirm.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_invalid_code(self, mock_is_binding):
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.confirm_two_factor_bind', return_value={
            'success': False,
            'code': 'INVALID_2FA',
            'msg': '验证码错误',
        }) as mock_confirm:
            resp = self.client.post('/api/auth/otp/bind', {
                'code': '000000'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证码错误', self._get_message_text(data))
        mock_confirm.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_success(self, mock_is_binding):
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.confirm_two_factor_bind', return_value={'success': True}) as mock_confirm:
            resp = self.client.post('/api/auth/otp/bind', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('绑定成功', self._get_message_text(data))
        mock_confirm.assert_called_once()


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPUnbindTests(BaseTestCase):
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=False)
    def test_unbind_send_code_not_bound(self, mock_is_binding):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('未绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_send_code_cooldown(self, mock_is_binding):
        from django.core.cache import cache
        import time
        cache.set(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': time.time(),
            'end_time': time.time() + 300,
        }, 300)
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('冷却中', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.send_unbind_otp_email', return_value=True)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_send_code_success(self, mock_is_binding, mock_send):
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('发件成功', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.send_unbind_otp_email', return_value=False)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_send_code_failure(self, mock_is_binding, mock_send):
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('发件失败', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=False)
    def test_unbind_otp_not_bound(self, mock_is_binding):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('未绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.check_unbind_otp_email_code', return_value=False)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_otp_invalid_code(self, mock_is_binding, mock_check):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind', {
            'code': 'wrong'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证码不正确', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.check_unbind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_otp_success(self, mock_is_binding, mock_check):
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_unbind.unbind_two_factor', return_value={'success': True}) as mock_unbind:
            resp = self.client.post('/api/auth/otp/unbind', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('已解绑', self._get_message_text(data))
        mock_unbind.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_unbind.check_unbind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_otp_missing_code(self, mock_is_binding, mock_check):
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind', {}, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        # Missing code raises KeyError, caught by exception handler as server error
        self.assertIn('服务器内部错误', self._get_message_text(data))


class AuthMiddlewarePluginRouteTests(BaseTestCase):
    @patch('src.middleware.AuthMiddleware.verify_token')
    def test_protected_route_returns_503_when_token_revocation_backend_is_down(
        self,
        verify_token_mock,
    ):
        from src.middleware.AuthMiddleware import AuthMiddleware
        from src.util.jwtUtils import TokenBackendUnavailable

        verify_token_mock.side_effect = TokenBackendUnavailable()
        request = self.client.get(
            '/api/plugins/sample-plugin/jobs/job-1',
            HTTP_AUTHORIZATION='Bearer signed-token',
        ).wsgi_request

        response = AuthMiddleware(lambda req: None).process_request(request)

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.data['code'], 'AUTH_BACKEND_UNAVAILABLE')

    def test_allow_any_dynamic_plugin_route_skips_jwt_auth(self):
        from src.middleware.AuthMiddleware import AuthMiddleware
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
        registry._api_routes = {}
        registry.register_api_route(
            'public-plugin',
            'challenge/<str:provider>',
            lambda request, provider: None,
            methods=['GET'],
            required_permission='allowAny',
        )
        request = self.client.get('/api/plugins/public-plugin/challenge/default').wsgi_request

        self.assertIsNone(AuthMiddleware(lambda req: None).process_request(request))

    def test_signed_webhook_dynamic_plugin_route_skips_jwt_auth(self):
        """只有显式强签名 Webhook 路由可在无用户 JWT 时进入插件验签逻辑。"""
        from src.middleware.AuthMiddleware import AuthMiddleware
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
        registry._api_routes = {}
        registry.register_api_route(
            'webhook-plugin',
            'webhooks/repository',
            lambda request: None,
            methods=['POST'],
            authentication='signed_webhook',
            max_body_bytes=1024,
            webhook_verifier=lambda request: True,
        )
        request = self.client.post(
            '/api/plugins/webhook-plugin/webhooks/repository',
            data=b'{}',
            content_type='application/json',
        ).wsgi_request

        self.assertIsNone(AuthMiddleware(lambda req: None).process_request(request))

    def test_plugin_sse_ticket_route_skips_bearer_authentication(self):
        """EventSource 无法设置 Authorization，插件 SSE 由一次性票据认证。"""
        from src.middleware.AuthMiddleware import AuthMiddleware

        request = self.client.get(
            '/api/plugins/sample-plugin/streams/jobs/job-1/stdout/sse',
            {'ws_ticket': 'one-time-ticket'},
        ).wsgi_request

        self.assertIsNone(AuthMiddleware(lambda req: None).process_request(request))

    def test_other_plugin_route_cannot_use_ws_ticket_as_bearer_token(self):
        """仅插件 SSE 订阅路径可进入票据验证视图。"""
        from src.middleware.AuthMiddleware import AuthMiddleware

        request = self.client.get(
            '/api/plugins/sample-plugin/jobs/job-1',
            {'ws_ticket': 'one-time-ticket'},
        ).wsgi_request

        response = AuthMiddleware(lambda req: None).process_request(request)

        self.assertIsNotNone(response)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data['code'], 'TOKEN_MISSING')


class WsTicketPathTests(BaseTestCase):
    def test_ws_ticket_allows_registered_realtime_paths(self):
        self.auth_client()
        allowed_paths = [
            "/ws/node/terminal/node-1/",
            "/api/plugins/example-extension/streams/jobs/sse",
            "/api/container-images/streams/tasks/sse",
            "/api/dashboard/stream",
            "/api/messages/stream/sse",
            "/api/nodes/installs/streams/tasks/sse",
            "/api/screen/stream",
        ]

        for ticket_path in allowed_paths:
            resp = self.client.post("/api/auth/ws-ticket", {"path": ticket_path}, format="json")
            self.assertEqual(resp.status_code, 200, ticket_path)
            data = resp.json()
            self.assertEqual(data["status"], 1, ticket_path)
            self.assertTrue(data["data"]["ticket"], ticket_path)

    def test_ws_ticket_rejects_unknown_http_path(self):
        self.auth_client()

        resp = self.client.post("/api/auth/ws-ticket", {"path": "/api/audit/operations"}, format="json")

        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data["code"], "INVALID_PATH")

    def test_ws_ticket_for_install_task_stream_requires_node_edit(self):
        """安装任务流与任务接口同权限：能看节点但不能编辑节点的用户取不到票。"""
        stream_path = "/api/nodes/installs/streams/tasks/sse"
        viewer = self.create_user(
            "install-stream-viewer",
            permission_group=self.create_role("install-stream-viewer", permissions=["node.view", "node.create"]),
        )
        editor = self.create_user(
            "install-stream-editor",
            permission_group=self.create_role("install-stream-editor", permissions=["node.view", "node.edit"]),
        )

        self.auth_client(generate_access_token(viewer.id, viewer.userName))
        resp = self.client.post("/api/auth/ws-ticket", {"path": stream_path}, format="json")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "PERMISSION_DENIED")

        self.auth_client(generate_access_token(editor.id, editor.userName))
        resp = self.client.post("/api/auth/ws-ticket", {"path": stream_path}, format="json")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], 1)
        self.assertTrue(data["data"]["ticket"])

        # 其他实时通道不受这条映射影响。
        self.auth_client(generate_access_token(viewer.id, viewer.userName))
        resp = self.client.post("/api/auth/ws-ticket", {"path": "/api/dashboard/stream"}, format="json")
        self.assertEqual(resp.status_code, 200)


class WebSocketAuthMiddlewareTests(TransactionBaseTestCase):
    def test_missing_websocket_auth_closes_connection(self):
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        sent = []

        async def inner(scope, receive, send):
            sent.append({'type': 'inner'})

        async def send(message):
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b''},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])

    def test_ws_ticket_parameter_does_not_authenticate(self):
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        sent = []

        async def inner(scope, receive, send):
            sent.append({'type': 'inner'})

        async def send(message):
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b'ticket=legacy-ticket'},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])

    def test_ws_jwt_query_token_authenticates(self):
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import generate_access_token

        token = generate_access_token(self.admin_user.id, self.admin_user.userName)
        scopes = []

        async def inner(scope, receive, send):
            scopes.append(scope)

        async def send(message):
            return None

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': f'token={token}'.encode()},
            lambda: None,
            send,
        ))

        self.assertEqual(len(scopes), 1)
        self.assertEqual(scopes[0]['user_id'], self.admin_user.id)

    def test_ws_jwt_authorization_header_can_be_reused(self):
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import generate_access_token

        token = generate_access_token(self.admin_user.id, self.admin_user.userName)
        scopes = []

        async def inner(scope, receive, send):
            scopes.append(scope)

        async def send(message):
            return None

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b'', 'headers': [(b'authorization', f'Bearer {token}'.encode())]},
            lambda: None,
            send,
        ))
        run_async(middleware(
            {'query_string': b'', 'headers': [(b'authorization', f'Bearer {token}'.encode())]},
            lambda: None,
            send,
        ))

        self.assertEqual(len(scopes), 2)
        self.assertEqual(scopes[0]['user_id'], self.admin_user.id)

    def test_ws_jwt_invalid_token_closes_connection(self):
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        sent = []

        async def inner(scope, receive, send):
            sent.append({'type': 'inner'})

        async def send(message):
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b'token=invalid-token'},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])

    def test_ws_jwt_expired_token_closes_connection(self):
        import time
        import uuid
        import jwt
        from django.conf import settings
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import JWT_ALGORITHM

        sent = []

        async def inner(scope, receive, send):
            sent.append({'type': 'inner'})

        async def send(message):
            sent.append(message)

        expired_token = jwt.encode({
            'sub': str(uuid.uuid4()),
            'user_id': self.admin_user.id,
            'username': self.admin_user.userName,
            'type': 'access',
            'is_node': False,
            'iat': time.time() - 120,
            'exp': time.time() - 60,
        }, settings.SECRET_KEY, algorithm=JWT_ALGORITHM)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': f'token={expired_token}'.encode()},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class WebSocketAuthMiddlewareThreadedTests(TransactionTestCase):
    def test_ws_jwt_session_token_authenticates_without_async_orm_warning(self):
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import generate_access_token

        session_id = 'ws-session-async-safety'
        access_jti = 'ws-session-async-safety-access'
        token = generate_access_token(
            1,
            'admin',
            session_id=session_id,
            jti=access_jti,
        )

        scopes = []

        async def inner(scope, receive, send):
            scopes.append(scope)

        async def send(message):
            return None

        middleware = JWTAuthMiddleware(inner)

        def validate_token_session_side_effect(payload):
            from src.apps.user_manager.models import User
            User.objects.count()

        with patch('src.util.jwtUtils.Log.warning') as mock_warning, patch.object(
            JWTAuthMiddleware,
            '_check_user_disabled',
            return_value=False,
        ), patch(
            'src.apps.auth.services.login_devices.validate_token_session',
            side_effect=validate_token_session_side_effect,
        ) as mock_validate:
            run_async(middleware(
                {'query_string': f'token={token}'.encode()},
                lambda: None,
                send,
            ))

        self.assertEqual(len(scopes), 1)
        self.assertEqual(scopes[0]['user_id'], 1)
        self.assertEqual(scopes[0]['jwt_payload'].session_id, session_id)
        # 握手与入站消息刷新都会重验 token 会话，至少一次即满足契约。
        self.assertGreaterEqual(mock_validate.call_count, 1)
        mock_warning.assert_not_called()
