"""Provider bootstrap 客户端的出口固定与凭据脱敏安全测试。"""
from __future__ import annotations

import base64

import pytest


def test_basic_bootstrap_client_uses_fixed_egress_and_redacts_upstream_errors():
    """校验基础 bootstrap 客户端使用固定出口并对上游错误脱敏。"""
    from backend.client import GiteaApiError
    from backend.services.bootstrap import GiteaBasicClient

    calls = []

    class Response:
        """模拟 Gitea 返回 403 的固定响应桩。"""

        status_code = 403

        @staticmethod
        def json():
            """返回固定的拒绝响应体，用于验证错误信息脱敏。"""
            return {"message": "denied admin-password-must-not-leak"}

    client = GiteaBasicClient(
        request=lambda *args, **kwargs: calls.append((args, kwargs)) or Response(),
        username="sm-bootstrap-admin",
        password="admin-password-must-not-leak",
        base_url="http://gitea:3000/api/v1",
    )

    with pytest.raises(GiteaApiError) as exc_info:
        client.request("GET", "/users/sm-bootstrap-admin/tokens")

    assert str(exc_info.value) == "Gitea bootstrap request failed: HTTP 403"
    assert "admin-password-must-not-leak" not in str(exc_info.value)
    args, kwargs = calls[0]
    assert args == (
        "GET",
        "http://gitea:3000/api/v1/users/sm-bootstrap-admin/tokens",
    )
    assert kwargs["egress"] == "gitea_api"
    scheme, encoded = kwargs["headers"]["Authorization"].split(" ", 1)
    assert scheme == "Basic"
    assert base64.b64decode(encoded).decode() == (
        "sm-bootstrap-admin:admin-password-must-not-leak"
    )


@pytest.mark.parametrize(
    "path",
    (
        "http://evil.invalid/api/v1/admin/users",
        "//evil.invalid/api/v1/admin/users",
        "/admin/../users",
        "/admin/%2e%2e/users",
    ),
)
def test_basic_bootstrap_client_rejects_cross_host_and_traversal(path):
    """校验基础 bootstrap 客户端拒绝跨主机与路径穿越请求。"""
    from backend.services.bootstrap import GiteaBasicClient

    client = GiteaBasicClient(
        request=lambda *args, **kwargs: pytest.fail("request must not run"),
        username="sm-bootstrap-admin",
        password="admin-password-must-not-leak",
        base_url="http://gitea:3000/api/v1",
    )
    with pytest.raises(ValueError):
        client.request("GET", path)
