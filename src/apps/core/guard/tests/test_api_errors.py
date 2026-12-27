"""Guard API 错误响应与脱敏测试。"""
from __future__ import annotations

from rest_framework.test import APIRequestFactory

from src.apps.core.guard.api.views import guard_api


def test_value_error_detail_is_redacted() -> None:
    """参数错误不得把异常原文透传给调用方。"""

    @guard_api
    def view(request):
        """伪造抛 ValueError 的视图，验证错误脱敏。"""
        raise ValueError("secret=abc")

    response = view(APIRequestFactory().get("/api/guard/test"))

    assert response.status_code == 400
    assert response.data == {"code": "GUARD_INVALID", "detail": "请求参数无效"}


def test_type_error_detail_is_redacted() -> None:
    """类型错误同样只返回固定文案。"""

    @guard_api
    def view(request):
        """伪造抛 TypeError 的视图，验证错误脱敏。"""
        raise TypeError("bad value 123")

    response = view(APIRequestFactory().get("/api/guard/test"))

    assert response.status_code == 400
    assert response.data == {"code": "GUARD_INVALID", "detail": "请求参数无效"}
