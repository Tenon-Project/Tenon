"""验证插件 SDK SSO 相关 HTTP 响应辅助函数的安全属性。"""

from __future__ import annotations

import pytest

from src.plugin_sdk.response import empty_response, redirect_with_host_cookie


def test_empty_response_allows_safe_auth_subrequest_headers():
    """验证 204 空响应允许携带安全认证子请求头且响应体为空。"""
    response = empty_response(
        status=204,
        headers={"X-WEBAUTH-USER": "sm-u-42", "X-WEBAUTH-EMAIL": "user@example.test"},
    )

    assert response.status_code == 204
    assert response["X-WEBAUTH-USER"] == "sm-u-42"
    assert response.content == b""


def test_redirect_response_sets_only_secure_host_cookie():
    """验证重定向响应仅设置 Secure/HttpOnly/SameSite 的 __Host 前缀 cookie。"""
    response = redirect_with_host_cookie(
        location="/org/demo",
        cookie_name="__Host-sm-gitea-sso",
        cookie_value="opaque-assertion",
        max_age=30,
    )

    assert response.status_code == 303
    assert response["Location"] == "/org/demo"
    cookie = response.cookies["__Host-sm-gitea-sso"]
    assert cookie["secure"] is True
    assert cookie["httponly"] is True
    assert cookie["samesite"] == "Lax"
    assert not cookie["domain"]


@pytest.mark.parametrize("location", ["https://evil.example/", "//evil.example/", "javascript:alert(1)"])
def test_redirect_response_rejects_external_locations(location):
    """验证外部或危险协议的跳转地址被拒绝。"""
    with pytest.raises(ValueError, match="location"):
        redirect_with_host_cookie(
            location=location,
            cookie_name="__Host-sm-gitea-sso",
            cookie_value="opaque-assertion",
            max_age=30,
        )
