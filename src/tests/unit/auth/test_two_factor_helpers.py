"""two_factor 辅助方法分支覆盖测试。

覆盖分支：
1. _user_snapshot: user=None → {}; user 有值 → 正常快照
2. _request_snapshot: request=None → 空 IP; request 有值 → 正常快照
3. _request_data: request=None → {}; validated_data 有值; data 有值; data 不是 dict → {}
4. _config_value: 有 unwrap 方法; 无 unwrap 方法
5. _site_name: 正常; 异常 → "Tenon"
6. _force_required: 正常; 异常 → False
7. _trigger_core_hook: 未知 Hook → None; 非 dict 结果 → None; 正常返回
8. get_two_factor_state: hook 返回 None → 默认值; hook 返回值 → setdefault
9. user_has_two_factor: bound=True → True; bound=False → False
10. user_two_factor_methods: methods 为 list → 返回; methods 非 list → []
11. login_two_factor_required: enabled+bound → True; 否则 → False
12. verify_two_factor: 不需要 → True; code 为空 → False; 主验证成功 → True;
    主验证失败+恢复码成功 → True; 全失败 → False
13. start_two_factor_bind: 服务不可用 → 默认响应; 可用 → hook 结果
14. confirm_two_factor_bind: 服务不可用 → 默认响应; 可用 → hook 结果
15. unbind_two_factor: 服务不可用 → 默认响应; 可用 → hook 结果
16. send_two_factor_challenge: 服务不可用 → 默认响应; 可用 → hook 结果
17. verify_two_factor_for_request: user 不存在 → False; 正常 → 委托
"""
from unittest.mock import patch, MagicMock

from django.test import TestCase, override_settings


class TestUserSnapshot(TestCase):
    """_user_snapshot 分支覆盖。"""

    def test_none_user_returns_empty(self):
        """user 为 None 时应返回空快照。"""
        from src.apps.auth.services.two_factor import _user_snapshot
        self.assertEqual(_user_snapshot(None), {})

    def test_normal_user_snapshot(self):
        """正常用户应生成包含身份字段的快照。"""
        from src.apps.auth.services.two_factor import _user_snapshot
        user = MagicMock()
        user.id = 1
        user.userName = "admin"
        user.realName = "Admin"
        user.email = "a@b.com"
        user.isNewUser = False
        result = _user_snapshot(user)
        self.assertEqual(result["id"], 1)
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["is_new_user"], False)

    def test_user_with_none_fields(self):
        """字段为 None 的用户应回退到零值快照。"""
        from src.apps.auth.services.two_factor import _user_snapshot
        user = MagicMock()
        user.id = None
        user.userName = None
        user.realName = None
        user.email = None
        user.isNewUser = None
        result = _user_snapshot(user)
        self.assertEqual(result["id"], 0)
        self.assertEqual(result["username"], "")


class TestRequestSnapshot(TestCase):
    """_request_snapshot 分支覆盖。"""

    def test_none_request(self):
        """request 为 None 时 IP 应为空且保留用途。"""
        from src.apps.auth.services.two_factor import _request_snapshot
        result = _request_snapshot(None, "test")
        self.assertEqual(result["ip"], "")
        self.assertEqual(result["purpose"], "test")

    def test_normal_request(self):
        """正常请求应采集客户端 IP 与用途。"""
        from src.apps.auth.services.two_factor import _request_snapshot
        request = MagicMock()
        request.META = {"HTTP_USER_AGENT": "Chrome"}
        request.path = "/api/test"
        with patch("src.apps.auth.services.two_factor.getClientIp", return_value="10.0.0.1"):
            result = _request_snapshot(request, "login")
        self.assertEqual(result["ip"], "10.0.0.1")
        self.assertEqual(result["purpose"], "login")


class TestRequestData(TestCase):
    """_request_data 分支覆盖。"""

    def test_none_request(self):
        """request 为 None 时应返回空字典。"""
        from src.apps.auth.services.two_factor import _request_data
        self.assertEqual(_request_data(None), {})

    def test_validated_data_present(self):
        """存在 validated_data 时应优先返回它且不触碰 data。"""
        from src.apps.auth.services.two_factor import _request_data
        request = MagicMock()
        request.validated_data = {"key": "val"}
        del request.data  # 确保 .data 未被访问
        result = _request_data(request)
        self.assertEqual(result, {"key": "val"})

    def test_fallback_to_data(self):
        """无 validated_data 时应回退到 data。"""
        from src.apps.auth.services.two_factor import _request_data
        request = MagicMock(spec=["data"])
        request.data = {"key": "val2"}
        result = _request_data(request)
        self.assertEqual(result, {"key": "val2"})

    def test_non_dict_data(self):
        """data 不是字典时应返回空字典。"""
        from src.apps.auth.services.two_factor import _request_data
        request = MagicMock(spec=["data"])
        request.data = "not a dict"
        result = _request_data(request)
        self.assertEqual(result, {})


class TestConfigValue(TestCase):
    """_config_value 分支覆盖。"""

    def test_with_unwrap(self):
        """带 unwrap 方法的配置值应解包后返回。"""
        from src.apps.auth.services.two_factor import _config_value
        value = MagicMock()
        value.unwrap.return_value = "unwrapped"
        self.assertEqual(_config_value(value), "unwrapped")

    def test_without_unwrap(self):
        """不带 unwrap 方法的配置值应原样返回。"""
        from src.apps.auth.services.two_factor import _config_value
        self.assertEqual(_config_value("plain"), "plain")


class TestSiteName(TestCase):
    """_site_name 分支覆盖。"""

    def test_normal(self):
        """正常配置应返回站点名称。"""
        from src.apps.auth.services.two_factor import _site_name
        with patch("src.apps.auth.services.two_factor._config") as mock_config:
            val = MagicMock()
            val.unwrap.return_value = "MyApp"
            mock_config.return_value.base.website_name = val
            self.assertEqual(_site_name(), "MyApp")

    def test_exception_fallback(self):
        """读取配置异常时应回退到默认名称。"""
        from src.apps.auth.services.two_factor import _site_name
        with patch("src.apps.auth.services.two_factor._config", side_effect=Exception("no config")):
            self.assertEqual(_site_name(), "Tenon")

    def test_none_value_fallback(self):
        """配置值为 None 时应回退到默认名称。"""
        from src.apps.auth.services.two_factor import _site_name
        with patch("src.apps.auth.services.two_factor._config") as mock_config:
            val = MagicMock()
            val.unwrap.return_value = None
            mock_config.return_value.base.website_name = val
            self.assertEqual(_site_name(), "Tenon")


class TestForceRequired(TestCase):
    """_force_required 分支覆盖。"""

    def test_normal_true(self):
        """配置为真时应返回强制二次验证。"""
        from src.apps.auth.services.two_factor import _force_required
        with patch("src.apps.auth.services.two_factor._config") as mock_config:
            val = MagicMock()
            val.unwrap.return_value = True
            mock_config.return_value.security.force_otp_bind = val
            self.assertTrue(_force_required())

    def test_exception_fallback(self):
        """读取配置异常时应回退为不强制。"""
        from src.apps.auth.services.two_factor import _force_required
        with patch("src.apps.auth.services.two_factor._config", side_effect=Exception("err")):
            self.assertFalse(_force_required())


class TestTriggerCoreHook(TestCase):
    """系统二次验证核心调度分支覆盖。"""

    def test_unknown_hook(self):
        """未知 Hook 名称应返回 None。"""
        from src.apps.auth.services.two_factor import _trigger_core_hook
        self.assertIsNone(_trigger_core_hook("missing", {}))

    def test_non_dict_result(self):
        """Hook 返回非字典结果时应归一为 None。"""
        from src.apps.auth.services.two_factor import _trigger_core_hook
        with patch("src.apps.auth.services.two_factor.two_factor_registry.verify", return_value="not a dict"):
            self.assertIsNone(_trigger_core_hook("verify", {}))

    def test_dict_result(self):
        """Hook 返回字典结果时应原样透出。"""
        from src.apps.auth.services.two_factor import _trigger_core_hook
        with patch("src.apps.auth.services.two_factor.two_factor_registry.verify", return_value={"success": True}):
            result = _trigger_core_hook("verify", {})
            self.assertEqual(result, {"success": True})


class TestGetTwoFactorState(TestCase):
    """get_two_factor_state 分支覆盖。"""

    def test_no_result_returns_defaults(self):
        """Hook 无结果时应返回默认状态。"""
        from src.apps.auth.services.two_factor import get_two_factor_state
        user = MagicMock()
        with patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None):
            state = get_two_factor_state(user)
        self.assertFalse(state["enabled"])
        self.assertFalse(state["bound"])
        self.assertEqual(state["methods"], [])

    def test_result_with_setdefaults(self):
        """Hook 有结果时应补全缺失字段。"""
        from src.apps.auth.services.two_factor import get_two_factor_state
        user = MagicMock()
        with patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value={"bound": True}):
            state = get_two_factor_state(user)
        self.assertTrue(state["enabled"])
        self.assertTrue(state["bound"])
        self.assertTrue(state["required"])


class TestUserHasTwoFactor(TestCase):
    """user_has_two_factor 分支覆盖。"""

    def test_bound_true(self):
        """已绑定二次验证时应返回 True。"""
        from src.apps.auth.services.two_factor import user_has_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}):
            self.assertTrue(user_has_two_factor(MagicMock()))

    def test_bound_false(self):
        """未绑定二次验证时应返回 False。"""
        from src.apps.auth.services.two_factor import user_has_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": False}):
            self.assertFalse(user_has_two_factor(MagicMock()))


class TestUserTwoFactorMethods(TestCase):
    """user_two_factor_methods 分支覆盖。"""

    def test_list_methods(self):
        """methods 为列表时应原样返回。"""
        from src.apps.auth.services.two_factor import user_two_factor_methods
        with patch("src.apps.auth.services.two_factor.get_two_factor_state",
                   return_value={"methods": [{"id": "totp"}]}):
            result = user_two_factor_methods(MagicMock())
            self.assertEqual(len(result), 1)

    def test_non_list_methods(self):
        """methods 非列表时应返回空列表。"""
        from src.apps.auth.services.two_factor import user_two_factor_methods
        with patch("src.apps.auth.services.two_factor.get_two_factor_state",
                   return_value={"methods": "not a list"}):
            result = user_two_factor_methods(MagicMock())
            self.assertEqual(result, [])


class TestLoginTwoFactorRequired(TestCase):
    """login_two_factor_required 分支覆盖。"""

    def test_enabled_and_bound(self):
        """启用且已绑定时登录需要二次验证。"""
        from src.apps.auth.services.two_factor import login_two_factor_required
        with patch("src.apps.auth.services.two_factor.get_two_factor_state",
                   return_value={"enabled": True, "bound": True}):
            self.assertTrue(login_two_factor_required(MagicMock()))

    def test_enabled_not_bound(self):
        """启用但未绑定时不要求二次验证。"""
        from src.apps.auth.services.two_factor import login_two_factor_required
        with patch("src.apps.auth.services.two_factor.get_two_factor_state",
                   return_value={"enabled": True, "bound": False}):
            self.assertFalse(login_two_factor_required(MagicMock()))

    def test_not_enabled(self):
        """未启用时即使已绑定也不要求二次验证。"""
        from src.apps.auth.services.two_factor import login_two_factor_required
        with patch("src.apps.auth.services.two_factor.get_two_factor_state",
                   return_value={"enabled": False, "bound": True}):
            self.assertFalse(login_two_factor_required(MagicMock()))


class TestVerifyTwoFactor(TestCase):
    """verify_two_factor 分支覆盖。"""

    def test_not_required_returns_true(self):
        """不需要二次验证时应直接返回 True。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": False}), \
             patch("src.apps.auth.services.two_factor._force_required", return_value=False):
            self.assertTrue(verify_two_factor(MagicMock(), "123456"))

    def test_required_no_code_returns_false(self):
        """需要验证但验证码为 None 时应返回 False。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}):
            self.assertFalse(verify_two_factor(MagicMock(), None))

    def test_required_empty_code_returns_false(self):
        """需要验证但验证码为空字符串时应返回 False。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}):
            self.assertFalse(verify_two_factor(MagicMock(), ""))

    def test_primary_verification_succeeds(self):
        """主验证方式成功时应返回 True。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}), \
             patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value={"success": True}):
            self.assertTrue(verify_two_factor(MagicMock(), "123456"))

    def test_primary_fails_recovery_succeeds(self):
        """主验证失败但恢复码有效时应返回 True。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}), \
             patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None), \
             patch("src.apps.auth.models.TwoFactorRecoveryCode") as mock_rc:
            mock_rc.verify_and_consume.return_value = True
            self.assertTrue(verify_two_factor(MagicMock(), "recovery-code"))

    def test_primary_fails_recovery_fails(self):
        """主验证与恢复码均失败时应返回 False。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}), \
             patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None), \
             patch("src.apps.auth.models.TwoFactorRecoveryCode") as mock_rc:
            mock_rc.verify_and_consume.return_value = False
            self.assertFalse(verify_two_factor(MagicMock(), "wrong-code"))

    def test_primary_fails_recovery_exception(self):
        """恢复码校验抛异常时应安全返回 False。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}), \
             patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None), \
             patch("src.apps.auth.models.TwoFactorRecoveryCode") as mock_rc:
            mock_rc.verify_and_consume.side_effect = Exception("db error")
            self.assertFalse(verify_two_factor(MagicMock(), "code"))

    def test_force_required_overrides(self):
        """显式强制要求应覆盖系统状态判定。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": False}), \
             patch("src.apps.auth.services.two_factor._force_required", return_value=True), \
             patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value={"success": True}):
            self.assertTrue(verify_two_factor(MagicMock(), "123456", force_required=True))

    def test_force_required_false_parameter(self):
        """显式关闭强制要求只影响系统强制项，已绑定用户仍需校验。"""
        from src.apps.auth.services.two_factor import verify_two_factor
        # force_required=False 仅覆盖系统强制要求（_force_required），已绑定用户仍需校验：
        # bound=True 触发验证，_trigger_core_hook 未通过 → 返回 False
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"bound": True}), \
             patch("src.apps.auth.services.two_factor._force_required", return_value=True), \
             patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None), \
             patch("src.apps.auth.models.TwoFactorRecoveryCode") as mock_rc:
            mock_rc.verify_and_consume.return_value = False
            self.assertFalse(verify_two_factor(MagicMock(), "123456", force_required=False))


class TestVerifyTwoFactorForRequest(TestCase):
    """verify_two_factor_for_request 分支覆盖。"""

    def test_no_user_id(self):
        """请求中解析不到用户 id 时应返回 False。"""
        from src.apps.auth.services.two_factor import verify_two_factor_for_request
        request = MagicMock()
        with patch("src.apps.auth.services.two_factor.get_user_id_from_request", return_value=None):
            self.assertFalse(verify_two_factor_for_request(request, "123456"))

    def test_no_user(self):
        """用户不存在时应返回 False。"""
        from src.apps.auth.services.two_factor import verify_two_factor_for_request
        request = MagicMock()
        with patch("src.apps.auth.services.two_factor.get_user_id_from_request", return_value=999), \
             patch("src.apps.user_manager.util.userUtils.get_user_by_id", return_value=None):
            self.assertFalse(verify_two_factor_for_request(request, "123456"))

    def test_delegates_to_verify(self):
        """用户存在时应委托给 verify_two_factor 并透传结果。"""
        from src.apps.auth.services.two_factor import verify_two_factor_for_request
        request = MagicMock()
        user = MagicMock()
        with patch("src.apps.auth.services.two_factor.get_user_id_from_request", return_value=1), \
             patch("src.apps.user_manager.util.userUtils.get_user_by_id", return_value=user), \
             patch("src.apps.auth.services.two_factor.verify_two_factor", return_value=True) as mock_verify:
            result = verify_two_factor_for_request(request, "123456", purpose="login")
            self.assertTrue(result)
            mock_verify.assert_called_once()


class TestStartTwoFactorBind(TestCase):
    """start_two_factor_bind 分支覆盖。"""

    def test_unavailable_returns_default(self):
        """核心服务不可用时应返回 2FA_UNAVAILABLE 默认响应。"""
        from src.apps.auth.services.two_factor import start_two_factor_bind
        with patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None):
            result = start_two_factor_bind(MagicMock())
            self.assertFalse(result["success"])
            self.assertEqual(result["code"], "2FA_UNAVAILABLE")

    def test_available_returns_hook_result(self):
        """核心服务可用时应返回 Hook 给出的绑定信息。"""
        from src.apps.auth.services.two_factor import start_two_factor_bind
        with patch("src.apps.auth.services.two_factor._trigger_core_hook",
                   return_value={"success": True, "secret": "ABC"}):
            result = start_two_factor_bind(MagicMock(), method="totp")
            self.assertTrue(result["success"])
            self.assertIn("secret", result)


class TestConfirmTwoFactorBind(TestCase):
    """confirm_two_factor_bind 分支覆盖。"""

    def test_unavailable_returns_default(self):
        """核心服务不可用时应返回失败默认响应。"""
        from src.apps.auth.services.two_factor import confirm_two_factor_bind
        with patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None):
            result = confirm_two_factor_bind(MagicMock(), "123456")
            self.assertFalse(result["success"])

    def test_available_returns_hook_result(self):
        """核心服务可用时应返回 Hook 给出的确认结果。"""
        from src.apps.auth.services.two_factor import confirm_two_factor_bind
        with patch("src.apps.auth.services.two_factor._trigger_core_hook",
                   return_value={"success": True}):
            result = confirm_two_factor_bind(MagicMock(), "123456")
            self.assertTrue(result["success"])


class TestUnbindTwoFactor(TestCase):
    """unbind_two_factor 分支覆盖。"""

    def test_unavailable_returns_default(self):
        """核心服务不可用时应返回失败默认响应。"""
        from src.apps.auth.services.two_factor import unbind_two_factor
        with patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None):
            result = unbind_two_factor(MagicMock())
            self.assertFalse(result["success"])

    def test_available_returns_hook_result(self):
        """核心服务可用时应返回 Hook 给出的解绑结果。"""
        from src.apps.auth.services.two_factor import unbind_two_factor
        with patch("src.apps.auth.services.two_factor._trigger_core_hook",
                   return_value={"success": True}):
            result = unbind_two_factor(MagicMock())
            self.assertTrue(result["success"])


class TestSendTwoFactorChallenge(TestCase):
    """send_two_factor_challenge 分支覆盖。"""

    def test_unavailable_returns_default(self):
        """核心服务不可用时应返回失败默认响应。"""
        from src.apps.auth.services.two_factor import send_two_factor_challenge
        with patch("src.apps.auth.services.two_factor._trigger_core_hook", return_value=None):
            result = send_two_factor_challenge(MagicMock())
            self.assertFalse(result["success"])

    def test_available_returns_hook_result(self):
        """核心服务可用时应返回 Hook 给出的挑战标识。"""
        from src.apps.auth.services.two_factor import send_two_factor_challenge
        with patch("src.apps.auth.services.two_factor._trigger_core_hook",
                   return_value={"success": True, "challenge_id": "xyz"}):
            result = send_two_factor_challenge(MagicMock(), method="sms")
            self.assertTrue(result["success"])
