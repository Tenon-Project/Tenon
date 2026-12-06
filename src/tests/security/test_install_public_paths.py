"""首次安装向导的公开端点契约。

安装向导在系统里还没有任何账号时必须可用，因此它读取安装状态的端点必须在
鉴权中间件的公开白名单内。前端实际调用的是 ``/api/install/state``（``status``
的别名视图），只登记 ``status`` 会让全新部署的第一次访问卡在 401。
"""
from src.tests.base import BaseTestCase


class InstallPublicPathTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.client.credentials()

    def assertNotTokenMissing(self, response):
        try:
            data = response.json()
        except ValueError:
            data = {}
        self.assertNotEqual(data.get('code'), 'TOKEN_MISSING')

    def test_install_state_alias_is_public_before_first_install(self):
        response = self.client.get('/api/install/state', {'lang': 'zh-CN'})

        self.assertNotTokenMissing(response)

    def test_install_status_and_state_share_the_same_public_contract(self):
        status_response = self.client.get('/api/install/status', {'lang': 'zh-CN'})
        state_response = self.client.get('/api/install/state', {'lang': 'zh-CN'})

        self.assertNotTokenMissing(status_response)
        self.assertNotTokenMissing(state_response)
        self.assertEqual(status_response.status_code, state_response.status_code)
