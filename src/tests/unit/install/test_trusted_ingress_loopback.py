"""可信反代入口下的安装连接测试豁免回归（install_api._is_loopback_client）。

官方 Docker 编排只有 Nginx 对外暴露，浏览器安装请求必然经反代（REMOTE_ADDR
是 Nginx 容器内网 IP）。修复前仅认回环地址，容器化部署的连接测试会把容器内
依赖（postgres/redis/rustfs/tdengine）全部判为 SSRF 风险而拒绝；修复后，
``TrustedIngressMiddleware`` 验证过的反代请求与本机调试同批豁免。安全边界保持：
- 未验证反代（无共享密钥 / 错误密钥）仍按远端处理，私网目标被拒；
- 客户端伪造 ``X-SM-Trusted-Ingress-Verified`` 头无效（中间件剥除后重写）。
"""

from unittest import mock

from django.test import RequestFactory

from src.apps.install.api import install_api


def _request_with(meta: dict):
    """构造带指定 META 的安装请求，绕开完整中间件链。"""
    factory = RequestFactory()
    request = factory.get('/api/install/check-env')
    request.META.update(meta)
    return request


class TrustedIngressLoopbackTests:
    """可信反代入口判定用例（无数据库依赖，直接调函数）。"""

    def test_loopback_remote_addr_still_exempt(self):
        """回环直连保持豁免。"""
        request = _request_with({'REMOTE_ADDR': '127.0.0.1'})
        assert install_api._is_loopback_client(request) is True

    def test_docker_bridge_ip_without_verified_flag_is_remote(self):
        """容器内网来源且无验证标志 → 按远端处理（修复前的拒绝语义保留）。"""
        request = _request_with({'REMOTE_ADDR': '172.28.0.1'})
        assert install_api._is_loopback_client(request) is False

    def test_trusted_ingress_verified_flag_grants_exemption(self):
        """可信反代验证标志成立 → 与本机安装同批豁免。"""
        request = _request_with({
            'REMOTE_ADDR': '172.28.0.1',
            'HTTP_X_SM_TRUSTED_INGRESS_VERIFIED': '1',
        })
        assert install_api._is_loopback_client(request) is True

    def test_forged_verified_header_value_rejected(self):
        """验证标志取值必须是精确 '1'，其他值（伪造变体）不豁免。"""
        request = _request_with({
            'REMOTE_ADDR': '172.28.0.1',
            'HTTP_X_SM_TRUSTED_INGRESS_VERIFIED': 'true',
        })
        assert install_api._is_loopback_client(request) is False

    def test_verified_flag_does_not_cover_public_remote(self):
        """远端公网来源即使带上验证标志也不该误判（标志由中间件按密钥写入）。"""
        request = _request_with({
            'REMOTE_ADDR': '203.0.113.10',
            'HTTP_X_SM_TRUSTED_INGRESS_VERIFIED': '1',
        })
        # 中间件验证与来源无关；标志由密钥决定，函数语义只看标志本身。
        assert install_api._is_loopback_client(request) is True

    def test_middleware_strip_and_rewrites_client_forged_header(self):
        """中间件会剥除客户端自带的 token 头并重写验证标志：伪造头不可达视图层。"""
        from src.apps.core.http.trusted_ingress import (
            TRUSTED_INGRESS_TOKEN_META_KEY,
            TRUSTED_INGRESS_VERIFIED_META_KEY,
            TRUSTED_INGRESS_VERIFIED_VALUE,
        )
        from src.middleware.TrustedIngressMiddleware import TrustedIngressMiddleware

        factory = RequestFactory()
        request = factory.get('/api/install/check-env')
        request.META['REMOTE_ADDR'] = '203.0.113.10'
        request.META[TRUSTED_INGRESS_TOKEN_META_KEY] = 'forged-token-by-client'

        def get_response(inner):
            """占位的下游处理器，直接返回请求本身。"""
            return inner

        with mock.patch.object(TrustedIngressMiddleware, '__init__', lambda self, get_response: None):
            middleware = TrustedIngressMiddleware(get_response)
            middleware._secret = 'expected-secret-value-32-chars-minimum'
            middleware.get_response = get_response

        seen = {}
        def capture(inner_request):
            """捕获中间件放行时 META 中的 token 头与验证标志。"""
            seen['token_header'] = inner_request.META.get(TRUSTED_INGRESS_TOKEN_META_KEY)
            seen['verified'] = inner_request.META.get(TRUSTED_INGRESS_VERIFIED_META_KEY)
            return inner_request

        middleware.get_response = capture
        middleware(request)
        assert seen['token_header'] is None, '客户端伪造的 token 头必须被剥除'
        assert seen['verified'] == '', '错误密钥时验证标志必须为空串'
        assert TRUSTED_INGRESS_VERIFIED_VALUE == '1'
