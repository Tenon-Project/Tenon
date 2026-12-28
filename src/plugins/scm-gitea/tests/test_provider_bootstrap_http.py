"""scm-gitea 插件 Provider 引导 HTTP 路由测试：权限、确认与密码不回传。"""

from __future__ import annotations

import json

from src.plugin_sdk.request import PluginRequest, PluginRequestIdentity
from src.plugin_sdk.testing import FakeRequest


def _json(response):
    """将响应内容解析为 JSON。"""
    return json.loads(response.content.decode("utf-8"))


def _request(*, method="POST", data=None, user_id=1):
    """构造指向引导端点的插件请求对象。"""
    raw = FakeRequest(
        method=method,
        path="/provider/bootstrap",
        data=data or {},
        user_id=user_id,
    )
    return PluginRequest(
        raw=raw,
        method=method,
        identity=PluginRequestIdentity(user_id=user_id or None),
    )


def test_provider_bootstrap_route_is_admin_only_and_supports_status():
    """验证引导路由仅管理员可用且支持状态查询。"""
    from backend import hooks
    from src.plugin_sdk.hook_registry import HookRegistry

    routes = {
        item["path"]: item
        for item in HookRegistry.to_manifest_dict(HookRegistry.collect(hooks))["api_routes"]
    }
    assert routes["provider/bootstrap"]["methods"] == ["GET", "POST"]
    assert routes["provider/bootstrap"]["required_permission"] == (
        "plugin.scm-gitea.admin"
    )


def test_provider_bootstrap_http_requires_confirmation_and_never_returns_password(monkeypatch):
    """验证引导请求需要显式确认，且响应永不回传密码。"""
    import backend

    calls = []

    class ControlPlane:
        """测试替身：记录引导请求并返回预置状态。"""

        @staticmethod
        def status():
            """返回预置的未就绪状态。"""
            return {"ready": False, "operation": None}

        @staticmethod
        def request(**kwargs):
            """记录请求参数并返回预置的排队结果。"""
            calls.append(kwargs)
            return {
                "operation_id": "11111111-1111-4111-8111-111111111111",
                "state": "queued",
                "ready": False,
                "attempts": 0,
                "error_code": "",
            }

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_provider_bootstrap_control_plane", lambda: ControlPlane())
    monkeypatch.setattr(plugin, "write_audit", lambda *args, **kwargs: None)

    status = plugin.api_provider_bootstrap(_request(method="GET", user_id=1))
    rejected = plugin.api_provider_bootstrap(_request(
        data={
            "confirm": "WRONG",
            "password": "one-time-bootstrap-password-32",
            "idempotency_key": "bootstrap-install-0001",
        },
        user_id=1,
    ))
    accepted = plugin.api_provider_bootstrap(_request(
        data={
            "confirm": "BOOTSTRAP",
            "password": "one-time-bootstrap-password-32",
            "idempotency_key": "bootstrap-install-0001",
        },
        user_id=1,
    ))

    assert _json(status)["data"] == {"ready": False, "operation": None}
    assert rejected.status_code == 400
    assert calls == [{
        "requested_by_user_id": 1,
        "password": "one-time-bootstrap-password-32",
        "confirm": "BOOTSTRAP",
        "idempotency_key": "bootstrap-install-0001",
    }]
    response_body = accepted.content.decode("utf-8")
    assert "one-time-bootstrap-password-32" not in response_body
    assert "plugin-secret" not in response_body
    assert accepted["Cache-Control"] == "no-store, max-age=0"
