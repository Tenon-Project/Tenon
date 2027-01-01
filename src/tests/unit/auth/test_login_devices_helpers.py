"""login_devices 辅助方法分支覆盖测试。

覆盖分支：
1. _clean_text: None/空 → ""; 正常文本; 超长截断; 多空白合并; 不可打印字符移除
2. _normalize_ip: None → None; 空 → None; 合法 IP; 非法 IP → None
3. _browser_from_user_agent: Edge, Firefox, Chrome, Safari, 其他
4. _platform_from_user_agent: Windows, macOS, iPhone, iPad, Android, Linux, 未知
5. resolve_device_name: 显式名 → 用显式名; 空 UA → "未知设备"; UA 解析
6. create_login_device: 无溢出; 有溢出（maxLoginDevices 限制）
7. validate_token_session: session 不存在 → TokenBlacklisted; session 已撤销 → TokenBlacklisted;
    JTI 不匹配 → TokenBlacklisted; access token → touch; refresh token → 不 touch
8. touch_login_device: 缓存已存在 → 跳过; 缓存不存在 → 更新 last_seen_at
9. rotate_login_device_tokens: 正常更新; 不存在/已撤销 → TokenBlacklisted
10. revoke_payload_device: is_node → 直接返回; 无 session_id → 直接返回; session 不存在 → 返回;
    正常撤销
11. list_user_login_devices: 返回列表; current 标记
12. revoke_user_login_device: 当前会话 → "current"; 不存在 → "not_found"; 正常撤销 → "revoked"
"""
import uuid as _uuid
from unittest.mock import patch, MagicMock

from django.test import TestCase, override_settings
from django.core.cache import cache
from django.utils import timezone

from src.util.jwtUtils import TokenBlacklisted, TokenPayload


class TestCleanText(TestCase):
    """_clean_text 分支覆盖。"""

    def test_none_returns_empty(self):
        """None 输入应返回空字符串。"""
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text(None, 128), "")

    def test_empty_returns_empty(self):
        """空字符串输入应返回空字符串。"""
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("", 128), "")

    def test_normal_text(self):
        """正常文本应原样保留。"""
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("hello world", 128), "hello world")

    def test_whitespace_collapse(self):
        """连续空白应被合并为单个空格。"""
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("hello   world", 128), "hello world")

    def test_truncation(self):
        """超出长度上限的文本应被截断。"""
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("a" * 200, 10), "a" * 10)

    def test_non_printable_removed(self):
        """不可打印字符应被移除。"""
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("hello\x00world", 128), "helloworld")

    def test_leading_trailing_whitespace_stripped(self):
        """首尾空白应被去除。"""
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("  hello  ", 128), "hello")


class TestNormalizeIp(TestCase):
    """_normalize_ip 分支覆盖。"""

    def test_none_returns_none(self):
        """None 输入应返回 None。"""
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertIsNone(_normalize_ip(None))

    def test_empty_returns_none(self):
        """空字符串应返回 None。"""
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertIsNone(_normalize_ip(""))

    def test_valid_ipv4(self):
        """合法 IPv4 地址应原样返回。"""
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertEqual(_normalize_ip("192.168.1.1"), "192.168.1.1")

    def test_valid_ipv6(self):
        """合法 IPv6 地址应原样返回。"""
        from src.apps.auth.services.login_devices import _normalize_ip
        result = _normalize_ip("::1")
        self.assertEqual(result, "::1")

    def test_invalid_ip_returns_none(self):
        """非法地址应返回 None。"""
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertIsNone(_normalize_ip("not-an-ip"))

    def test_whitespace_stripped(self):
        """地址两侧空白应被去除后再校验。"""
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertEqual(_normalize_ip("  10.0.0.1  "), "10.0.0.1")


class TestBrowserFromUserAgent(TestCase):
    """_browser_from_user_agent 分支覆盖。"""

    def test_edge(self):
        """Edge 浏览器标识应被识别。"""
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Edg/120.0"), "Microsoft Edge")

    def test_firefox(self):
        """Firefox 浏览器标识应被识别。"""
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Firefox/120.0"), "Firefox")

    def test_chrome(self):
        """Chrome 浏览器标识应被识别。"""
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Chrome/120.0"), "Chrome")

    def test_chrome_with_chromium(self):
        """同时含 Chromium 与 Chrome 的标识不应判定为 Chrome。"""
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertNotEqual(_browser_from_user_agent("Mozilla/5.0 Chromium Chrome/120.0"), "Chrome")

    def test_safari(self):
        """Safari 浏览器标识应被识别。"""
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Safari/600"), "Safari")

    def test_safari_with_chrome(self):
        """同时含 Safari 与 Chrome 的标识不应判定为 Safari。"""
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertNotEqual(_browser_from_user_agent("Safari/600 Chrome/120"), "Safari")

    def test_unknown(self):
        """无法识别的 UA 应返回默认浏览器名称。"""
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("curl/7.0"), "浏览器")


class TestPlatformFromUserAgent(TestCase):
    """_platform_from_user_agent 分支覆盖。"""

    def test_windows(self):
        """Windows 平台标识应被识别。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Windows NT 10.0"), "Windows")

    def test_macos(self):
        """macOS 平台标识应被识别。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Mac OS X 10_15"), "macOS")

    def test_iphone(self):
        """iPhone 平台标识应被识别。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("iPhone OS 16_0"), "iPhone")

    def test_ipad(self):
        """iPad 平台标识应被识别。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("iPad OS 16_0"), "iPad")

    def test_android(self):
        """Android 平台标识应被识别。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Android 13"), "Android")

    def test_linux(self):
        """Linux 平台标识应被识别。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Linux x86_64"), "Linux")

    def test_unknown(self):
        """无法识别的平台应返回未知设备。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("unknown"), "未知设备")

    def test_macos_mobile_excluded(self):
        """移动端 Mac UA 不应判定为桌面 macOS。"""
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        result = _platform_from_user_agent("Mac OS X Mobile")
        self.assertNotEqual(result, "macOS")


class TestResolveDeviceName(TestCase):
    """resolve_device_name 分支覆盖。"""

    def test_explicit_name_used(self):
        """存在显式设备名时应优先使用显式名称。"""
        from src.apps.auth.services.login_devices import resolve_device_name
        request = MagicMock()
        request.META = {}
        self.assertEqual(resolve_device_name(request, "My Device"), "My Device")

    def test_empty_ua_returns_unknown(self):
        """UA 为空时应返回未知设备。"""
        from src.apps.auth.services.login_devices import resolve_device_name
        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": ""}
        self.assertEqual(resolve_device_name(request), "未知设备")

    def test_ua_parsed_to_browser_platform(self):
        """应从 UA 中解析出浏览器与平台并组合设备名。"""
        from src.apps.auth.services.login_devices import resolve_device_name
        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0 Windows NT 10.0"}
        result = resolve_device_name(request)
        self.assertIn("Chrome", result)
        self.assertIn("Windows", result)


def _seed_admin_user():
    """种入管理员用户；重复调用保持幂等。"""
    from src.apps.user_manager.models import User
    from src.apps.permission_manager.services import PermissionSeedService
    from src.tests.security.fixtures import make_user_super_admin

    PermissionSeedService().sync_tables(apply_default_groups=True)
    user, _ = User.objects.update_or_create(
        id=1,
        defaults={
            'userName': 'admin', 'realName': 'Admin', 'email': 'a@b.com',
            'password': 'x', 'passwordSalt': 's', 'disable': False, 'isNewUser': False,
            'maxLoginDevices': 5,
        },
    )
    make_user_super_admin(user)
    return user


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestTouchLoginDevice(TestCase):
    """touch_login_device 分支覆盖。"""

    def setUp(self):
        """清空缓存并准备管理员用户。"""
        cache.clear()
        self.user = _seed_admin_user()

    def test_first_touch_updates_last_seen(self):
        """首次 touch 应刷新最后活跃时间。"""
        from src.apps.auth.services.login_devices import touch_login_device
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="a-jti",
            refresh_jti="r-jti",
        )
        old_seen = UserLoginDevice.objects.get(session_id=sid).last_seen_at
        touch_login_device(str(sid))
        new_seen = UserLoginDevice.objects.get(session_id=sid).last_seen_at
        self.assertGreaterEqual(new_seen, old_seen)

    def test_second_touch_within_throttle_skips_update(self):
        """节流窗口内的第二次 touch 应跳过更新。"""
        from src.apps.auth.services.login_devices import touch_login_device
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="a-jti-2",
            refresh_jti="r-jti-2",
        )
        touch_login_device(str(sid))
        first_seen = UserLoginDevice.objects.get(session_id=sid).last_seen_at
        touch_login_device(str(sid))
        second_seen = UserLoginDevice.objects.get(session_id=sid).last_seen_at
        self.assertEqual(first_seen, second_seen)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestValidateTokenSession(TestCase):
    """validate_token_session 分支覆盖。"""

    def setUp(self):
        """清空缓存并准备管理员用户。"""
        cache.clear()
        self.user = _seed_admin_user()

    def test_session_not_found_raises(self):
        """会话记录不存在时应抛出 TokenBlacklisted。"""
        from src.apps.auth.services.login_devices import validate_token_session
        sid = str(_uuid.uuid4())
        payload = TokenPayload(
            jti="jti", user_id=1, username="admin", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=sid,
        )
        with self.assertRaises(TokenBlacklisted):
            validate_token_session(payload)

    def test_revoked_session_raises(self):
        """会话已撤销时应抛出 TokenBlacklisted。"""
        from src.apps.auth.services.login_devices import validate_token_session
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="a-jti",
            refresh_jti="r-jti",
            revoked_at=timezone.now(),
            revoked_reason="logout",
        )
        payload = TokenPayload(
            jti="jti", user_id=1, username="admin", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=str(sid),
        )
        with self.assertRaises(TokenBlacklisted):
            validate_token_session(payload)

    def test_jti_mismatch_raises(self):
        """JTI 与会话记录不匹配时应抛出 TokenBlacklisted。"""
        from src.apps.auth.services.login_devices import validate_token_session
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="correct-jti",
            refresh_jti="r-jti",
        )
        payload = TokenPayload(
            jti="wrong-jti", user_id=1, username="admin", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=str(sid),
        )
        with self.assertRaises(TokenBlacklisted):
            validate_token_session(payload)

    def test_access_token_validates(self):
        """合法的 access token 应通过会话校验。"""
        from src.apps.auth.services.login_devices import validate_token_session
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="valid-a-jti",
            refresh_jti="valid-r-jti",
        )
        payload = TokenPayload(
            jti="valid-a-jti", user_id=1, username="admin", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=str(sid),
        )
        validate_token_session(payload)

    def test_http_session_and_user_status_share_one_authoritative_query(self):
        from django.db import connection
        from django.test import RequestFactory
        from django.test.utils import CaptureQueriesContext
        from src.apps.auth.models import UserLoginDevice
        from src.apps.core.contracts.auth import AuthPrincipal
        from src.apps.user_manager.models import User
        from src.middleware.AuthMiddleware import AuthMiddleware
        from src.util.jwtUtils import generate_access_token

        session_id = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user, session_id=session_id, device_name="test",
            access_jti="joined-jti", refresh_jti="refresh",
        )
        token = generate_access_token(
            self.user.pk, self.user.userName,
            session_id=str(session_id), jti="joined-jti",
        )

        def authenticate(path):
            request = RequestFactory().get(path, HTTP_AUTHORIZATION=f"Bearer {token}")
            request.request_id = "joined-session"
            request._log_context_tokens = []
            middleware = AuthMiddleware(lambda req: None)
            with (
                patch.object(AuthMiddleware, "_is_public_plugin_route", return_value=False),
                patch("src.apps.auth.services.login_devices.touch_login_device"),
                patch("src.apps.auth.service.build_principal_from_payload",
                      return_value=AuthPrincipal.from_user(user_id=self.user.pk, username="admin")),
                CaptureQueriesContext(connection) as queries,
            ):
                response = middleware.process_request(request)
            assert len(queries) == 1, queries.captured_queries
            assert "JOIN" in queries.captured_queries[0]["sql"].upper()
            return response

        paths = ("/api/dashboard/statistics", "/api/plugins/test/static/dist/test.js")
        for path in paths:
            assert authenticate(path) is None
        # Direct DB changes simulate an independent process without a cache hook.
        User.objects.filter(pk=self.user.pk).update(disable=True)
        for path in paths:
            assert authenticate(path).status_code == 403
        User.objects.filter(pk=self.user.pk).update(disable=False)
        UserLoginDevice.objects.filter(session_id=session_id).update(revoked_at=timezone.now())
        for path in paths:
            assert authenticate(path).status_code == 401

    def test_refresh_token_no_touch(self):
        """refresh token 校验不应触发设备活跃时间更新。"""
        from src.apps.auth.services.login_devices import validate_token_session
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="a-jti-r",
            refresh_jti="valid-r-jti",
        )
        payload = TokenPayload(
            jti="valid-r-jti", user_id=1, username="admin", token_type="refresh",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=str(sid),
        )
        with patch("src.apps.auth.services.login_devices.touch_login_device") as mock_touch:
            validate_token_session(payload)
            mock_touch.assert_not_called()


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestRotateLoginDeviceTokens(TestCase):
    """rotate_login_device_tokens 分支覆盖。"""

    def setUp(self):
        """清空缓存并准备管理员用户。"""
        cache.clear()
        self.user = _seed_admin_user()

    def test_normal_rotation(self):
        """正常轮换应写入新的 access/refresh JTI。"""
        from src.apps.auth.services.login_devices import rotate_login_device_tokens
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="old-a",
            refresh_jti="old-r",
        )
        rotate_login_device_tokens(
            session_id=str(sid), user_id=1,
            access_jti="new-a", refresh_jti="new-r",
        )
        session = UserLoginDevice.objects.get(session_id=sid)
        self.assertEqual(session.access_jti, "new-a")
        self.assertEqual(session.refresh_jti, "new-r")

    def test_revoked_session_raises(self):
        """会话已撤销时轮换 JTI 应抛出 TokenBlacklisted。"""
        from src.apps.auth.services.login_devices import rotate_login_device_tokens
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="a",
            refresh_jti="r",
            revoked_at=timezone.now(),
            revoked_reason="logout",
        )
        with self.assertRaises(TokenBlacklisted):
            rotate_login_device_tokens(
                session_id=str(sid), user_id=1,
                access_jti="new-a", refresh_jti="new-r",
            )

    def test_nonexistent_session_raises(self):
        """会话不存在时轮换 JTI 应抛出 TokenBlacklisted。"""
        from src.apps.auth.services.login_devices import rotate_login_device_tokens
        with self.assertRaises(TokenBlacklisted):
            rotate_login_device_tokens(
                session_id=str(_uuid.uuid4()), user_id=1,
                access_jti="new-a", refresh_jti="new-r",
            )


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestRevokePayloadDevice(TestCase):
    """revoke_payload_device 分支覆盖。"""

    def setUp(self):
        """清空缓存并准备管理员用户。"""
        cache.clear()
        self.user = _seed_admin_user()

    def test_is_node_returns_early(self):
        """节点身份载荷应直接返回，不做设备撤销。"""
        from src.apps.auth.services.login_devices import revoke_payload_device
        payload = TokenPayload(
            jti="jti", user_id=1, username="node", token_type="access",
            is_node=True, node_uuid="uuid", iat=0, exp=0, session_id=str(_uuid.uuid4()),
        )
        revoke_payload_device(payload)

    def test_no_session_id_returns_early(self):
        """载荷缺少 session_id 时应直接返回。"""
        from src.apps.auth.services.login_devices import revoke_payload_device
        payload = TokenPayload(
            jti="jti", user_id=1, username="user", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=None,
        )
        revoke_payload_device(payload)

    def test_session_not_found_returns(self):
        """会话记录不存在时应安全返回而不报错。"""
        from src.apps.auth.services.login_devices import revoke_payload_device
        payload = TokenPayload(
            jti="jti", user_id=1, username="user", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=str(_uuid.uuid4()),
        )
        revoke_payload_device(payload)

    def test_normal_revoke(self):
        """正常撤销应写入撤销时间。"""
        from src.apps.auth.services.login_devices import revoke_payload_device
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="a-jti",
            refresh_jti="r-jti",
        )
        payload = TokenPayload(
            jti="a-jti", user_id=1, username="admin", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=str(sid),
        )
        revoke_payload_device(payload)
        session = UserLoginDevice.objects.get(session_id=sid)
        self.assertIsNotNone(session.revoked_at)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestListUserLoginDevices(TestCase):
    """list_user_login_devices 分支覆盖。"""

    def setUp(self):
        """清空缓存并准备管理员用户。"""
        cache.clear()
        self.user = _seed_admin_user()

    def test_returns_active_sessions(self):
        """应返回用户名下的全部活跃登录设备。"""
        from src.apps.auth.services.login_devices import list_user_login_devices
        from src.apps.auth.models import UserLoginDevice

        UserLoginDevice.objects.create(
            user=self.user,
            session_id=_uuid.uuid4(),
            device_name="Device 1",
            user_agent="",
            access_jti="a1",
            refresh_jti="r1",
        )
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=_uuid.uuid4(),
            device_name="Device 2",
            user_agent="",
            access_jti="a2",
            refresh_jti="r2",
        )
        result = list_user_login_devices(user_id=1)
        self.assertEqual(len(result), 2)

    def test_current_session_marked(self):
        """当前会话应在结果中被标记为 current。"""
        from src.apps.auth.services.login_devices import list_user_login_devices
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="Current",
            user_agent="",
            access_jti="a1",
            refresh_jti="r1",
        )
        result = list_user_login_devices(user_id=1, current_session_id=str(sid))
        current_items = [d for d in result if d["current"]]
        self.assertEqual(len(current_items), 1)

    def test_no_current_session(self):
        """未指定当前会话时所有设备都不应标记为 current。"""
        from src.apps.auth.services.login_devices import list_user_login_devices
        from src.apps.auth.models import UserLoginDevice

        UserLoginDevice.objects.create(
            user=self.user,
            session_id=_uuid.uuid4(),
            device_name="Test",
            user_agent="",
            access_jti="a1",
            refresh_jti="r1",
        )
        result = list_user_login_devices(user_id=1, current_session_id=None)
        for d in result:
            self.assertFalse(d["current"])


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestRevokeUserLoginDevice(TestCase):
    """revoke_user_login_device 分支覆盖。"""

    def setUp(self):
        """清空缓存并准备管理员用户。"""
        cache.clear()
        self.user = _seed_admin_user()

    def test_revoke_current_session_returns_current(self):
        """撤销当前会话应返回 current 提示而非直接撤销。"""
        from src.apps.auth.services.login_devices import revoke_user_login_device
        sid = str(_uuid.uuid4())
        result = revoke_user_login_device(
            user_id=1, session_id=sid, current_session_id=sid,
        )
        self.assertEqual(result, "current")

    def test_revoke_nonexistent_returns_not_found(self):
        """撤销不存在的会话应返回 not_found。"""
        from src.apps.auth.services.login_devices import revoke_user_login_device
        result = revoke_user_login_device(
            user_id=1, session_id=str(_uuid.uuid4()), current_session_id=str(_uuid.uuid4()),
        )
        self.assertEqual(result, "not_found")

    def test_revoke_active_session(self):
        """撤销活跃会话应返回 revoked 并写入撤销时间。"""
        from src.apps.auth.services.login_devices import revoke_user_login_device
        from src.apps.auth.models import UserLoginDevice

        sid = _uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=sid,
            device_name="test",
            user_agent="",
            access_jti="a1",
            refresh_jti="r1",
        )
        result = revoke_user_login_device(
            user_id=1, session_id=str(sid), current_session_id=str(_uuid.uuid4()),
        )
        self.assertEqual(result, "revoked")
        session = UserLoginDevice.objects.get(session_id=sid)
        self.assertIsNotNone(session.revoked_at)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestCreateLoginDevice(TestCase):
    """create_login_device 分支覆盖 — 溢出和正常路径。"""

    def setUp(self):
        """清空缓存并种入限制登录设备数为 2 的管理员用户。"""
        cache.clear()
        from src.apps.user_manager.models import User
        from src.apps.permission_manager.services import PermissionSeedService
        from src.tests.security.fixtures import make_user_super_admin

        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.user, _ = User.objects.update_or_create(
            id=1,
            defaults={
                'userName': 'admin', 'realName': 'Admin', 'email': 'a@b.com',
                'password': 'x', 'passwordSalt': 's', 'disable': False, 'isNewUser': False,
                'maxLoginDevices': 2,
            },
        )
        make_user_super_admin(self.user)

    def test_create_without_overflow(self):
        """未达设备上限时应正常创建设备记录。"""
        from src.apps.auth.services.login_devices import create_login_device

        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": "Chrome/120 Windows NT 10.0", "REMOTE_ADDR": "10.0.0.1"}

        with patch("src.apps.auth.services.login_devices.getClientIp", return_value="10.0.0.1"):
            session = create_login_device(
                user=self.user,
                request=request,
                session_id=str(_uuid.uuid4()),
                access_jti="a-jti",
                refresh_jti="r-jti",
            )
        self.assertIsNotNone(session)
        self.assertEqual(session.access_jti, "a-jti")

    def test_create_with_overflow_revokes_oldest(self):
        """超出设备上限时应撤销最旧的设备记录。"""
        from src.apps.auth.services.login_devices import create_login_device
        from src.apps.auth.models import UserLoginDevice

        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": "Chrome/120", "REMOTE_ADDR": "10.0.0.1"}

        with patch("src.apps.auth.services.login_devices.getClientIp", return_value="10.0.0.1"):
            create_login_device(
                user=self.user, request=request,
                session_id=str(_uuid.uuid4()), access_jti="a1", refresh_jti="r1",
            )
            create_login_device(
                user=self.user, request=request,
                session_id=str(_uuid.uuid4()), access_jti="a2", refresh_jti="r2",
            )
            create_login_device(
                user=self.user, request=request,
                session_id=str(_uuid.uuid4()), access_jti="a3", refresh_jti="r3",
            )

        active = UserLoginDevice.objects.filter(user=self.user, revoked_at__isnull=True)
        self.assertEqual(active.count(), 2)

    def test_create_clears_stale_sessions_without_consuming_limit(self):
        """僵尸会话在上限判定前被按 expired 清理，不触发 limit 踢出。"""
        from datetime import timedelta
        from src.apps.auth.services.login_devices import create_login_device
        from src.apps.auth.models import UserLoginDevice

        stale_cutoff = timezone.now() - timedelta(hours=3)
        for index in range(3):
            UserLoginDevice.objects.create(
                user=self.user,
                session_id=_uuid.uuid4(),
                device_name=f"stale-{index}",
                user_agent="",
                access_jti=f"stale-a{index}",
                refresh_jti=f"stale-r{index}",
                login_at=stale_cutoff,
                last_seen_at=stale_cutoff,
            )

        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": "Chrome/120", "REMOTE_ADDR": "10.0.0.1"}
        with patch("src.apps.auth.services.login_devices.getClientIp", return_value="10.0.0.1"):
            create_login_device(
                user=self.user, request=request,
                session_id=str(_uuid.uuid4()), access_jti="fresh-a", refresh_jti="fresh-r",
            )

        self.assertEqual(
            UserLoginDevice.objects.filter(user=self.user, revoked_reason=UserLoginDevice.REVOKED_BY_EXPIRED).count(),
            3,
        )
        active = UserLoginDevice.objects.filter(user=self.user, revoked_at__isnull=True)
        self.assertEqual(active.count(), 1)
        self.assertEqual(
            UserLoginDevice.objects.filter(user=self.user, revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT).count(),
            0,
        )

    def test_create_prefers_clearing_stale_over_kicking_active(self):
        """僵尸与活跃并存时：先清僵尸，活跃设备即使达上限也不被踢。"""
        from datetime import timedelta
        from src.apps.auth.services.login_devices import create_login_device
        from src.apps.auth.models import UserLoginDevice

        stale_cutoff = timezone.now() - timedelta(hours=5)
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=_uuid.uuid4(),
            device_name="stale-device",
            user_agent="",
            access_jti="stale-a",
            refresh_jti="stale-r",
            login_at=stale_cutoff,
            last_seen_at=stale_cutoff,
        )
        fresh_at = timezone.now() - timedelta(minutes=5)
        UserLoginDevice.objects.create(
            user=self.user,
            session_id=_uuid.uuid4(),
            device_name="active-device",
            user_agent="",
            access_jti="active-a",
            refresh_jti="active-r",
            login_at=fresh_at,
            last_seen_at=fresh_at,
        )

        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": "Chrome/120", "REMOTE_ADDR": "10.0.0.1"}
        with patch("src.apps.auth.services.login_devices.getClientIp", return_value="10.0.0.1"):
            create_login_device(
                user=self.user, request=request,
                session_id=str(_uuid.uuid4()), access_jti="a3", refresh_jti="r3",
            )

        active = UserLoginDevice.objects.filter(user=self.user, revoked_at__isnull=True)
        self.assertEqual(active.count(), 2)
        active_names = set(active.values_list("device_name", flat=True))
        self.assertIn("active-device", active_names)
        self.assertEqual(
            UserLoginDevice.objects.filter(user=self.user, revoked_reason=UserLoginDevice.REVOKED_BY_EXPIRED).count(),
            1,
        )
        self.assertEqual(
            UserLoginDevice.objects.filter(user=self.user, revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT).count(),
            0,
        )
