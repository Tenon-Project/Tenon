"""用户域最小账户状态系统服务（account_status.read）宿主侧契约测试。

该服务是用户域唯一无最终用户身份（actor）守卫的系统服务，专为插件在匿名
上下文校验会话票据归属账户设计（如 TensorBoard iframe 代理无法携带 JWT）。
「不存在用户 / 禁用用户」两形态的 fail-closed 语义是那条代理路径的安全
基础，须由宿主侧测试直接钉住（插件 fake 只能间接覆盖）。
"""
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.user_manager.plugin_services import read_user_account_status
from src.plugin_sdk.system.users import UserAccountStatusRequest

from src.tests.base import BaseTestCase


def _anonymous_identity() -> PluginInvocationIdentity:
    """构造无最终用户身份的调用身份（匿名上下文）。"""
    return PluginInvocationIdentity(
        caller_plugin_id='account-status-consumer',
        final_user_id=None,
        project_ids=(),
        invocation_id='account-status-request',
        source='http',
    )


class ReadUserAccountStatusTests(BaseTestCase):
    """account_status.read 的最小契约：可匿名调用、fail-closed、非法输入拒绝。"""

    def test_callable_without_final_user_identity(self):
        """匿名上下文调用不被 actor 守卫拒绝，正常用户返回活跃态与邮箱。"""
        user = self.create_user('acct-status-active')
        response = read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=user.id))
        self.assertEqual(response.user_id, user.id)
        self.assertTrue(response.is_active)
        self.assertEqual(response.email, user.email)

    def test_missing_user_reports_inactive(self):
        """不存在的用户返回 is_active=False（fail-closed），不抛错。"""
        response = read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=999999))
        self.assertEqual(response.user_id, 999999)
        self.assertFalse(response.is_active)
        self.assertEqual(response.email, '')

    def test_disabled_user_reports_inactive_without_email(self):
        """禁用用户返回 is_active=False，且不再返回邮箱。"""
        user = self.create_user('acct-status-disabled', disable=True)
        response = read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=user.id))
        self.assertFalse(response.is_active)
        self.assertEqual(response.email, '')

    def test_invalid_user_id_rejected(self):
        """非正 user_id 拒绝。"""
        for bad in (0, -1):
            with self.assertRaises(ValueError):
                read_user_account_status(_anonymous_identity(), UserAccountStatusRequest(user_id=bad))

    def test_non_request_type_rejected(self):
        """请求类型不匹配拒绝（类型化契约，未知字段默认拒绝）。"""
        with self.assertRaises(ValueError):
            read_user_account_status(_anonymous_identity(), 'not-a-request')
