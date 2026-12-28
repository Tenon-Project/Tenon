"""scm-gitea 插件 Gitea 客户端出口约束与仓库 Webhook 校验测试。"""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest


class _Response:
    """测试替身：模拟 Gitea API 的 HTTP 响应对象。"""

    def __init__(self, status_code=200, payload=None, text=""):
        """构造响应替身：记录状态码、JSON 载荷与原始文本。"""
        self.status_code = status_code
        self._payload = payload
        self.text = text or json.dumps(payload or {})

    def json(self):
        """返回构造时传入的 JSON 载荷。"""
        return self._payload


def test_client_uses_declared_egress_bearer_secret_and_relative_api_paths_only():
    """验证客户端仅走声明的出口通道，携带 Bearer 服务令牌并使用相对 API 路径。"""
    from backend.client import GiteaClient

    calls = []

    def request(method, url, **kwargs):
        """记录请求参数并返回固定成功响应。"""
        calls.append((method, url, kwargs))
        return _Response(payload={"id": 7})

    client = GiteaClient(request=request, token_provider=lambda: "service-token")
    result = client.request("GET", "/user")

    assert result == {"id": 7}
    assert calls == [
        (
            "GET",
            "http://gitea:3000/api/v1/user",
            {
                "egress": "gitea_api",
                "headers": {
                    "Authorization": "token service-token",
                    "Accept": "application/json",
                },
                "timeout": 15,
            },
        )
    ]


@pytest.mark.parametrize(
    "base_url",
    [
        "http://gitea:3000/api/v1",
        "http://localhost:33000/api/v1",
        "http://127.0.0.1:33000/api/v1",
    ],
)
def test_client_allows_only_the_declared_gitea_api_origins(base_url):
    """验证仅声明的 Gitea API 源站地址被允许拼接请求。"""
    from backend.client import GiteaClient

    calls = []
    client = GiteaClient(
        request=lambda *args, **kwargs: calls.append((args, kwargs)) or _Response(payload={}),
        token_provider=lambda: "service-token",
        base_url=base_url,
    )

    client.request("GET", "/user")

    assert calls[0][0][1] == f"{base_url}/user"


@pytest.mark.parametrize(
    "base_url",
    [
        "http://localhost:33001/api/v1",
        "http://localhost.localdomain:33000/api/v1",
        "http://127.0.0.1:3000/api/v1",
        "http://[::1]:33000/api/v1",
    ],
)
def test_client_rejects_loopback_origins_outside_the_declared_egress(base_url):
    """验证声明出口之外的回环源站地址被拒绝。"""
    from backend.client import GiteaClient

    with pytest.raises(ValueError, match="base_url"):
        GiteaClient(
            request=lambda *args, **kwargs: _Response(),
            token_provider=lambda: "service-token",
            base_url=base_url,
        )


def test_client_resolves_service_token_once_for_its_ephemeral_operation_scope():
    """验证临时操作作用域内服务令牌只解析一次。"""
    from backend.client import GiteaClient

    resolved = []
    client = GiteaClient(
        request=lambda *args, **kwargs: _Response(payload={"ok": True}),
        token_provider=lambda: resolved.append("resolve") or "service-token",
    )

    client.request("GET", "/user")
    client.request("GET", "/orgs/example/teams")

    assert resolved == ["resolve"]


@pytest.mark.parametrize(
    "path",
    [
        "http://gitea:3000/api/v1/user",
        "https://evil.invalid/api/v1/user",
        "//evil.invalid/user",
        "/../admin/users",
        "/repos/a/../../admin",
        "/user?redirect=http://evil.invalid",
    ],
)
def test_client_rejects_absolute_cross_host_traversal_and_inline_query_paths(path):
    """验证绝对地址、跨主机跳转、路径穿越与内联查询串路径被拒绝。"""
    from backend.client import GiteaClient

    client = GiteaClient(request=lambda *args, **kwargs: None, token_provider=lambda: "x")
    with pytest.raises(ValueError, match="path"):
        client.request("GET", path)


def test_client_rejects_unknown_methods_empty_tokens_and_error_responses():
    """验证未知 HTTP 方法、空令牌与错误响应被拒绝，且错误信息不泄漏令牌。"""
    from backend.client import GiteaApiError, GiteaClient

    client = GiteaClient(request=lambda *args, **kwargs: _Response(), token_provider=lambda: "")
    with pytest.raises(GiteaApiError, match="token"):
        client.request("GET", "/user")
    with pytest.raises(ValueError, match="method"):
        client.request("TRACE", "/user")

    client = GiteaClient(
        request=lambda *args, **kwargs: _Response(403, {"message": "denied service-token"}),
        token_provider=lambda: "service-token",
    )
    with pytest.raises(GiteaApiError) as exc_info:
        client.request("GET", "/user")
    assert "service-token" not in str(exc_info.value)
    assert "HTTP 403" in str(exc_info.value)


def _signed_headers(body: bytes, secret: bytes, event="push", delivery="delivery-1"):
    """构造带 HMAC-SHA256 签名的 Webhook 请求头。"""
    return {
        "X-Gitea-Delivery": delivery,
        "X-Gitea-Event": event,
        "X-Gitea-Event-Type": event,
        "X-Gitea-Signature": hmac.new(secret, body, hashlib.sha256).hexdigest(),
    }


def test_webhook_verifier_uses_raw_body_hmac_and_local_repository_mapping_key():
    """验证 Webhook 校验使用原始报文 HMAC 与本地仓库映射键。"""
    from backend.services.webhook import verify_repository_webhook

    secret = b"repo-hook-secret"
    body = json.dumps(
        {"repository": {"id": 123, "full_name": "sm-p-1/demo"}, "after": "a" * 40},
        separators=(",", ":"),
    ).encode()

    verified = verify_repository_webhook(
        headers=_signed_headers(body, secret),
        body=body,
        secret=secret,
    )

    assert verified.delivery_id == "delivery-1"
    assert verified.event == "push"
    assert verified.repository_id == 123
    assert verified.payload_sha256 == hashlib.sha256(body).hexdigest()
    assert verified.payload["after"] == "a" * 40


@pytest.mark.parametrize("event", ["membership", "issues", "pull_request", "workflow_run"])
def test_webhook_verifier_rejects_events_outside_metadata_allowlist(event):
    """验证元数据白名单之外的事件被拒绝。"""
    from backend.services.webhook import WebhookVerificationError, verify_repository_webhook

    secret = b"repo-hook-secret"
    body = b'{"repository":{"id":123}}'
    with pytest.raises(WebhookVerificationError, match="event"):
        verify_repository_webhook(
            headers=_signed_headers(body, secret, event=event),
            body=body,
            secret=secret,
        )


def test_webhook_verifier_rejects_tampering_missing_repository_and_oversized_body():
    """验证签名篡改、缺少仓库字段与超大报文被拒绝。"""
    from backend.services.webhook import WebhookVerificationError, verify_repository_webhook

    secret = b"repo-hook-secret"
    body = b'{"repository":{"id":123}}'
    headers = _signed_headers(body, secret)

    with pytest.raises(WebhookVerificationError, match="signature"):
        verify_repository_webhook(headers=headers, body=body + b" ", secret=secret)
    with pytest.raises(WebhookVerificationError, match="repository"):
        verify_repository_webhook(
            headers=_signed_headers(b"{}", secret), body=b"{}", secret=secret
        )
    with pytest.raises(WebhookVerificationError, match="large"):
        verify_repository_webhook(
            headers=headers,
            body=body,
            secret=secret,
            max_body_bytes=len(body) - 1,
        )


def test_repository_webhook_receiver_resolves_only_the_mapped_repository_secret():
    """验证接收器只解析映射仓库对应的密钥。"""
    from backend.services.webhook import RepositoryWebhookReceiver

    secret = b"repo-hook-secret"
    body = json.dumps(
        {"repository": {"id": 900}, "after": "a" * 40},
        separators=(",", ":"),
    ).encode()

    class Store:
        """测试替身：提供仓库绑定查询与投递落库。"""

        def get_repository_binding_by_gitea_id(self, repository_id):
            """按 Gitea 仓库 ID 返回绑定记录。"""
            assert repository_id == 900
            return {
                "gitea_repository_id": 900,
                "webhook_secret_ref": "plugin-secret://scm-gitea/repository-webhooks/repo-900",
                "state": "active",
            }

        def apply_webhook_delivery(self, verified):
            """应用一次已校验的 Webhook 投递。"""
            return {"created": True, "binding": {"last_commit": verified.payload["after"]}}

    resolved = []
    receiver = RepositoryWebhookReceiver(
        store=Store(),
        resolve_secret=lambda namespace, key: (
            resolved.append((namespace, key)) or type("Secret", (), {"value": secret.decode()})()
        ),
    )

    result = receiver.receive(headers=_signed_headers(body, secret), body=body)

    assert result == {"accepted": True, "duplicate": False}
    assert resolved == [("repository-webhooks", "repo-900")]


def test_repository_webhook_receiver_rejects_unknown_repository_before_secret_resolution():
    """验证未知仓库在密钥解析之前即被拒绝。"""
    from backend.services.webhook import RepositoryWebhookReceiver

    body = b'{"repository":{"id":901},"after":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
    resolved = []
    receiver = RepositoryWebhookReceiver(
        store=type(
            "Store",
            (),
            {"get_repository_binding_by_gitea_id": lambda self, repository_id: None},
        )(),
        resolve_secret=lambda namespace, key: resolved.append((namespace, key)),
    )

    with pytest.raises(LookupError, match="binding"):
        receiver.receive(headers={}, body=body)

    assert resolved == []
