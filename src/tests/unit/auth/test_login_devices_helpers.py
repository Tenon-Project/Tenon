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
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text(None, 128), "")

    def test_empty_returns_empty(self):
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("", 128), "")

    def test_normal_text(self):
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("hello world", 128), "hello world")

    def test_whitespace_collapse(self):
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("hello   world", 128), "hello world")

    def test_truncation(self):
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("a" * 200, 10), "a" * 10)

    def test_non_printable_removed(self):
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("hello\x00world", 128), "helloworld")

    def test_leading_trailing_whitespace_stripped(self):
        from src.apps.auth.services.login_devices import _clean_text
        self.assertEqual(_clean_text("  hello  ", 128), "hello")


class TestNormalizeIp(TestCase):
    """_normalize_ip 分支覆盖。"""

    def test_none_returns_none(self):
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertIsNone(_normalize_ip(None))

    def test_empty_returns_none(self):
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertIsNone(_normalize_ip(""))

    def test_valid_ipv4(self):
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertEqual(_normalize_ip("192.168.1.1"), "192.168.1.1")

    def test_valid_ipv6(self):
        from src.apps.auth.services.login_devices import _normalize_ip
        result = _normalize_ip("::1")
        self.assertEqual(result, "::1")

    def test_invalid_ip_returns_none(self):
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertIsNone(_normalize_ip("not-an-ip"))

    def test_whitespace_stripped(self):
        from src.apps.auth.services.login_devices import _normalize_ip
        self.assertEqual(_normalize_ip("  10.0.0.1  "), "10.0.0.1")


class TestBrowserFromUserAgent(TestCase):
    """_browser_from_user_agent 分支覆盖。"""

    def test_edge(self):
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Edg/120.0"), "Microsoft Edge")

    def test_firefox(self):
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Firefox/120.0"), "Firefox")

    def test_chrome(self):
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Chrome/120.0"), "Chrome")

    def test_chrome_with_chromium(self):
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertNotEqual(_browser_from_user_agent("Mozilla/5.0 Chromium Chrome/120.0"), "Chrome")

    def test_safari(self):
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("Mozilla/5.0 Safari/600"), "Safari")

    def test_safari_with_chrome(self):
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertNotEqual(_browser_from_user_agent("Safari/600 Chrome/120"), "Safari")

    def test_unknown(self):
        from src.apps.auth.services.login_devices import _browser_from_user_agent
        self.assertEqual(_browser_from_user_agent("curl/7.0"), "浏览器")


class TestPlatformFromUserAgent(TestCase):
    """_platform_from_user_agent 分支覆盖。"""

    def test_windows(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Windows NT 10.0"), "Windows")

    def test_macos(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Mac OS X 10_15"), "macOS")

    def test_iphone(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("iPhone OS 16_0"), "iPhone")

    def test_ipad(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("iPad OS 16_0"), "iPad")

    def test_android(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Android 13"), "Android")

    def test_linux(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("Linux x86_64"), "Linux")

    def test_unknown(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        self.assertEqual(_platform_from_user_agent("unknown"), "未知设备")

    def test_macos_mobile_excluded(self):
        from src.apps.auth.services.login_devices import _platform_from_user_agent
        result = _platform_from_user_agent("Mac OS X Mobile")
        self.assertNotEqual(result, "macOS")


class TestResolveDeviceName(TestCase):
    """resolve_device_name 分支覆盖。"""

    def test_explicit_name_used(self):
        from src.apps.auth.services.login_devices import resolve_device_name
        request = MagicMock()
        request.META = {}
        self.assertEqual(resolve_device_name(request, "My Device"), "My Device")

    def test_empty_ua_returns_unknown(self):
        from src.apps.auth.services.login_devices import resolve_device_name
        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": ""}
        self.assertEqual(resolve_device_name(request), "未知设备")

    def test_ua_parsed_to_browser_platform(self):
        from src.apps.auth.services.login_devices import resolve_device_name
        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": "Mozilla/5.0 Chrome/120.0 Windows NT 10.0"}
        result = resolve_device_name(request)
        self.assertIn("Chrome", result)
        self.assertIn("Windows", result)


def _seed_admin_user():
    """Seed admin user; idempotent."""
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
        cache.clear()
        self.user = _seed_admin_user()

    def test_first_touch_updates_last_seen(self):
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
        cache.clear()
        self.user = _seed_admin_user()

    def test_session_not_found_raises(self):
        from src.apps.auth.services.login_devices import validate_token_session
        sid = str(_uuid.uuid4())
        payload = TokenPayload(
            jti="jti", user_id=1, username="admin", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=sid,
        )
        with self.assertRaises(TokenBlacklisted):
            validate_token_session(payload)

    def test_revoked_session_raises(self):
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

    def test_refresh_token_no_touch(self):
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
        cache.clear()
        self.user = _seed_admin_user()

    def test_normal_rotation(self):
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
        cache.clear()
        self.user = _seed_admin_user()

    def test_is_node_returns_early(self):
        from src.apps.auth.services.login_devices import revoke_payload_device
        payload = TokenPayload(
            jti="jti", user_id=1, username="node", token_type="access",
            is_node=True, node_uuid="uuid", iat=0, exp=0, session_id=str(_uuid.uuid4()),
        )
        revoke_payload_device(payload)

    def test_no_session_id_returns_early(self):
        from src.apps.auth.services.login_devices import revoke_payload_device
        payload = TokenPayload(
            jti="jti", user_id=1, username="user", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=None,
        )
        revoke_payload_device(payload)

    def test_session_not_found_returns(self):
        from src.apps.auth.services.login_devices import revoke_payload_device
        payload = TokenPayload(
            jti="jti", user_id=1, username="user", token_type="access",
            is_node=False, node_uuid=None, iat=0, exp=0, session_id=str(_uuid.uuid4()),
        )
        revoke_payload_device(payload)

    def test_normal_revoke(self):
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
        cache.clear()
        self.user = _seed_admin_user()

    def test_returns_active_sessions(self):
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
        cache.clear()
        self.user = _seed_admin_user()

    def test_revoke_current_session_returns_current(self):
        from src.apps.auth.services.login_devices import revoke_user_login_device
        sid = str(_uuid.uuid4())
        result = revoke_user_login_device(
            user_id=1, session_id=sid, current_session_id=sid,
        )
        self.assertEqual(result, "current")

    def test_revoke_nonexistent_returns_not_found(self):
        from src.apps.auth.services.login_devices import revoke_user_login_device
        result = revoke_user_login_device(
            user_id=1, session_id=str(_uuid.uuid4()), current_session_id=str(_uuid.uuid4()),
        )
        self.assertEqual(result, "not_found")

    def test_revoke_active_session(self):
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
