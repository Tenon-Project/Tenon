from __future__ import annotations

import os

from src.apps.core.http.trusted_ingress import (
    TRUSTED_INGRESS_SECRET_FILE_ENVIRONMENT,
    TRUSTED_INGRESS_TOKEN_META_KEY,
    TRUSTED_INGRESS_VERIFIED_META_KEY,
    TRUSTED_INGRESS_VERIFIED_VALUE,
    read_trusted_ingress_secret,
    verify_trusted_ingress_token,
)


class TrustedIngressMiddleware:
    """在应用代码执行前校验并移除代理共享密钥请求头。"""

    def __init__(self, get_response):
        """初始化中间件，并在配置了密钥文件时加载可信入口共享密钥。

        Args:
            get_response: 下游 Django 中间件或视图可调用对象。
        """
        self.get_response = get_response
        secret_file = os.getenv(TRUSTED_INGRESS_SECRET_FILE_ENVIRONMENT, "")
        self._secret = read_trusted_ingress_secret(secret_file) if secret_file else ""

    def __call__(self, request):
        """校验并剥离入口令牌头，将校验结果写入 ``META``。

        Args:
            request: 传入的 Django HTTP 请求。

        Returns:
            ``get_response`` 返回的 HTTP 响应。
        """
        meta = request.META
        token = meta.pop(TRUSTED_INGRESS_TOKEN_META_KEY, "")
        meta[TRUSTED_INGRESS_VERIFIED_META_KEY] = (
            TRUSTED_INGRESS_VERIFIED_VALUE
            if verify_trusted_ingress_token(self._secret, token)
            else ""
        )
        return self.get_response(request)
