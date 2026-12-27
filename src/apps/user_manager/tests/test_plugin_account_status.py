"""``account_status.read`` 插件系统服务的宿主侧契约测试。

该服务是用户域唯一不带最终用户身份守卫的系统操作，供匿名上下文中的插件
（如无法携带 JWT 的 iframe 代理）校验票据归属。本测试锁定用户不存在与禁用时
的 fail-closed 语义。
"""
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.user_manager.plugin_services import read_user_account_status
from src.plugin_sdk.system.users import UserAccountStatusRequest

from src.tests.base import BaseTestCase


def _anonymous_identity() -> PluginInvocationIdentity:
    """构造不包含最终用户 ID 的插件调用身份。

    Returns:
        匿名的 ``PluginInvocationIdentity`` 实例。
    """
    return PluginInvocationIdentity(
        caller_plugin_id='account-status-consumer',
        final_user_id=None,
        project_ids=(),
        invocation_id='account-status-request',
        source='http',
    )


class ReadUserAccountStatusTests(BaseTestCase):
    """``account_status.read`` 匿名调用、fail-closed 与参数校验契约测试。"""

    def test_callable_without_final_user_identity(self):
        """验证匿名调用不被拒绝且对活跃用户返回活跃态与邮箱。"""
        user = self.create_user('acct-status-active')
        response = read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=user.id))
        self.assertEqual(response.user_id, user.id)
        self.assertTrue(response.is_active)
        self.assertEqual(response.email, user.email)

    def test_missing_user_reports_inactive(self):
        """验证用户不存在时返回 ``is_active=False`` 且不抛异常。"""
        response = read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=999999))
        self.assertEqual(response.user_id, 999999)
        self.assertFalse(response.is_active)
        self.assertEqual(response.email, '')

    def test_disabled_user_reports_inactive_without_email(self):
        """验证禁用用户返回 ``is_active=False`` 且邮箱为空字符串。"""
        user = self.create_user('acct-status-disabled', disable=True)
        response = read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=user.id))
        self.assertFalse(response.is_active)
        self.assertEqual(response.email, '')

    def test_invalid_user_id_rejected(self):
        """验证非正整数 ``user_id`` 抛出 ValueError。"""
        for bad in (0, -1):
            with self.assertRaises(ValueError):
                read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=bad))

    def test_non_request_type_rejected(self):
        """验证请求类型不匹配时抛出 ValueError。"""
        with self.assertRaises(ValueError):
            read_user_account_status(_anonymous_identity(), 'not-a-request')
