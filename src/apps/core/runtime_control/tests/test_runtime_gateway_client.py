"""GatewayManagementClient 单元测试：HMAC 签名、内部端点路由与错误传播。"""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest


class FakeResponse:
    """假 HTTP 响应：固定状态码与 JSON 载荷。"""

    def __init__(self, status: int, payload: object):
        """初始化响应状态码并把载荷序列化为 JSON 字节。"""
        self.status = status
        self._body = json.dumps(payload, separators=(",", ":")).encode()

    def read(self, amount: int = -1) -> bytes:
        """读取响应体；amount 为负时返回全部字节。"""
        return self._body if amount < 0 else self._body[:amount]


class FakeConnection:
    """假 HTTP 连接：记录请求并在调用后返回预设响应。"""

    def __init__(self, response: FakeResponse):
        """初始化连接，绑定预设响应并准备请求记录列表。"""
        self.response = response
        self.requests = []
        self.closed = False

    def request(self, method, path, *, body, headers):
        """记录一次请求的方法、路径、请求体与头部。"""
        self.requests.append((method, path, body, headers))

    def getresponse(self):
        """返回预设的假响应。"""
        return self.response

    def close(self):
        """标记连接已关闭。"""
        self.closed = True


def test_gateway_management_client_signs_exact_body_and_accepts_only_expected_result():
    """验证客户端对精确请求体做 HMAC 签名，并只接受预期结果。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    secret = b"c" * 32
    connection = FakeConnection(FakeResponse(200, {"status": "running"}))
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=secret,
        clock=lambda: 1_752_355_200,
        nonce_factory=lambda: "nonce-client-control-0000000001",
        connection_factory=lambda host, port, timeout: connection,
    )
    payload = {
        "command": {"request_id": "request"},
        "route": {"route_id": "route"},
        "secret_values_base64": {"plugin-secret://p/n/k": "c2VjcmV0"},
    }

    assert client.start(payload) == {"status": "running"}
    method, path, body, headers = connection.requests[0]
    assert (method, path) == ("POST", "/_internal/runtime/start")
    digest = hashlib.sha256(body).hexdigest()
    canonical = (
        "v1\nPOST\n/_internal/runtime/start\n1752355200\n"
        f"nonce-client-control-0000000001\n{digest}"
    ).encode()
    assert headers["X-SM-Control-Signature"] == hmac.new(
        secret, canonical, hashlib.sha256
    ).hexdigest()
    assert json.loads(body) == payload
    assert connection.closed is True


def test_gateway_management_client_renews_only_through_signed_internal_endpoint():
    """验证续租仅通过签名的内部端点 /_internal/runtime/renew 进行。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    secret = b"c" * 32
    connection = FakeConnection(FakeResponse(200, {"status": "renewed"}))
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=secret,
        clock=lambda: 1_752_355_200,
        nonce_factory=lambda: "nonce-client-renew-00000000001",
        connection_factory=lambda host, port, timeout: connection,
    )
    payload = {
        "resource_id": "123e4567-e89b-12d3-a456-426614174000",
        "lease_id": "123e4567-e89b-12d3-a456-426614174001",
        "fencing_epoch": 7,
        "placement_version": 3,
        "previous_expires_at": 1_752_355_320,
        "expires_at": 1_752_355_380,
    }

    assert client.renew(payload) == {"status": "renewed"}
    method, path, body, headers = connection.requests[0]
    assert (method, path) == ("POST", "/_internal/runtime/renew")
    assert json.loads(body) == payload
    digest = hashlib.sha256(body).hexdigest()
    canonical = (
        "v1\nPOST\n/_internal/runtime/renew\n1752355200\n"
        f"nonce-client-renew-00000000001\n{digest}"
    ).encode()
    assert headers["X-SM-Control-Signature"] == hmac.new(
        secret, canonical, hashlib.sha256
    ).hexdigest()


def test_gateway_management_client_preserves_forced_stop_risk_status():
    """验证客户端保留强制停止时的未保存风险状态字段。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    connection = FakeConnection(FakeResponse(200, {
        "status": "stopped",
        "forced_with_unsaved_risk": True,
    }))
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        nonce_factory=lambda: "nonce-client-stop-risk-000000001",
        connection_factory=lambda host, port, timeout: connection,
    )

    assert client.stop({"command": {}, "route": {}}) == {
        "status": "stopped",
        "forced_with_unsaved_risk": True,
    }


def test_gateway_management_client_uses_signed_volume_operation_endpoints():
    """验证卷操作（恢复点创建/迁移/恢复/删除）走各自签名的内部端点。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    resource_id = "123e4567-e89b-12d3-a456-426614174000"
    volume_ref = f"resource-volume://{resource_id}"
    recovery_ref = f"resource-recovery://{resource_id}/upgrade-v2"
    cases = (
        (
            lambda client, payload: client.create_recovery_point(payload),
            "/_internal/runtime/volume/recovery",
            {
                "status": "recovery_ready",
                "resource_id": resource_id,
                "recovery_ref": recovery_ref,
                "volume_ref": volume_ref,
                "git_head": "a" * 40,
                "dirty_hash": "sha256:" + "b" * 64,
                "extensions": [],
            },
        ),
        (
            lambda client, payload: client.migrate_volume(payload),
            "/_internal/runtime/volume/migrate",
            {
                "status": "migration_ready",
                "resource_id": resource_id,
                "recovery_ref": recovery_ref,
                "volume_ref": volume_ref,
                "target_config_schema_version": 2,
                "target_volume_schema_version": 3,
                "healthcheck_passed": True,
            },
        ),
        (
            lambda client, payload: client.restore_recovery_point(payload),
            "/_internal/runtime/volume/restore",
            {
                "status": "restored",
                "resource_id": resource_id,
                "recovery_ref": recovery_ref,
                "volume_ref": volume_ref,
                "restored": True,
            },
        ),
        (
            lambda client, payload: client.delete_recovery_point(payload),
            "/_internal/runtime/volume/delete",
            {
                "status": "recovery_deleted",
                "resource_id": resource_id,
                "recovery_ref": recovery_ref,
                "volume_ref": volume_ref,
                "deleted": True,
            },
        ),
    )
    for request_method, expected_path, response_payload in cases:
        connection = FakeConnection(FakeResponse(200, response_payload))
        client = GatewayManagementClient(
            base_url="http://runtime_gateway:8080",
            secret=b"c" * 32,
            nonce_factory=lambda: "nonce-client-volume-00000000001",
            connection_factory=lambda host, port, timeout, item=connection: item,
        )
        request_payload = {
            "host_id": "123e4567-e89b-12d3-a456-426614174010",
            "host_instance_id": "123e4567-e89b-12d3-a456-426614174011",
            "placement_version": 1,
            "command": {"resource_id": resource_id},
        }

        assert request_method(client, request_payload) == response_payload
        assert connection.requests[0][0:2] == ("POST", expected_path)


def test_gateway_management_client_uses_signed_runtime_absence_endpoint():
    """验证运行时缺席确认走签名的 /_internal/runtime/reconcile/absence 端点。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    resource_id = "123e4567-e89b-12d3-a456-426614174000"
    response = {
        "status": "absent",
        "resource_id": resource_id,
        "maximum_fencing_epoch": 7,
        "absent": True,
    }
    connection = FakeConnection(FakeResponse(200, response))
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        nonce_factory=lambda: "nonce-client-absence-0000000001",
        connection_factory=lambda host, port, timeout: connection,
    )
    payload = {
        "host_id": "123e4567-e89b-12d3-a456-426614174010",
        "host_instance_id": "123e4567-e89b-12d3-a456-426614174011",
        "command": {
            "schema_version": 1,
            "request_id": "123e4567-e89b-12d3-a456-426614174012",
            "resource_id": resource_id,
            "lease_id": "123e4567-e89b-12d3-a456-426614174013",
            "maximum_fencing_epoch": 7,
            "placement_version": 3,
            "reason": "lease_expired",
        },
    }

    assert client.ensure_runtime_absent(payload) == response
    assert connection.requests[0][0:2] == (
        "POST",
        "/_internal/runtime/reconcile/absence",
    )


def test_gateway_management_client_uses_signed_host_quarantine_endpoint():
    """验证宿主隔离走签名的 /_internal/runtime/hosts/quarantine 端点。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    response = {
        "status": "quarantined",
        "host_id": "123e4567-e89b-12d3-a456-426614174010",
        "host_instance_id": "123e4567-e89b-12d3-a456-426614174011",
        "revoked_route_count": 2,
    }
    connection = FakeConnection(FakeResponse(200, response))
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        nonce_factory=lambda: "nonce-client-host-quarantine-0001",
        connection_factory=lambda host, port, timeout: connection,
    )
    payload = {
        "schema_version": 1,
        "request_id": "123e4567-e89b-12d3-a456-426614174012",
        "host_id": response["host_id"],
        "host_instance_id": response["host_instance_id"],
        "reason": "admin_forced",
    }

    assert client.quarantine_host_instance(payload) == response
    assert connection.requests[0][0:2] == (
        "POST",
        "/_internal/runtime/hosts/quarantine",
    )


def test_gateway_management_client_uses_signed_host_trust_lifecycle_endpoints():
    """验证宿主证书信任/撤销走各自签名的内部端点。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    host_id = "123e4567-e89b-12d3-a456-426614174010"
    host_instance_id = "123e4567-e89b-12d3-a456-426614174011"
    payload = {
        "schema_version": 1,
        "host_id": host_id,
        "host_instance_id": host_instance_id,
        "certificate_fingerprint_sha256": "a" * 64,
        "certificate_serial": "42",
        "status": "ready",
    }
    cases = (
        (
            lambda client, payload: client.trust_host_certificate(payload),
            payload,
            "/_internal/runtime/hosts/trust",
            {
                "status": "trusted",
                "host_id": host_id,
                "host_instance_id": host_instance_id,
            },
        ),
        (
            lambda client, payload: client.revoke_host_certificate(payload),
            {key: value for key, value in payload.items() if key != "status"},
            "/_internal/runtime/hosts/revoke-certificate",
            {
                "status": "revoked",
                "host_id": host_id,
                "host_instance_id": host_instance_id,
            },
        ),
    )
    for request_method, request_payload, expected_path, response_payload in cases:
        connection = FakeConnection(FakeResponse(200, response_payload))
        client = GatewayManagementClient(
            base_url="http://runtime_gateway:8080",
            secret=b"c" * 32,
            nonce_factory=lambda: "nonce-client-host-trust-000000001",
            connection_factory=lambda host, port, timeout, item=connection: item,
        )

        assert request_method(client, request_payload) == response_payload
        assert connection.requests[0][0:2] == ("POST", expected_path)


def test_gateway_management_client_routes_signed_stop_notice_and_validates_response():
    """验证停止通知走签名的 /_internal/runtime/stop-notice 端点并校验响应体。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    resource_id = "123e4567-e89b-12d3-a456-426614174000"
    lease_id = "123e4567-e89b-12d3-a456-426614174001"
    response_payload = {
        "status": "notified",
        "notified": True,
        "resource_id": resource_id,
        "lease_id": lease_id,
        "fencing_epoch": 7,
        "placement_version": 3,
    }
    connection = FakeConnection(FakeResponse(200, response_payload))
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        nonce_factory=lambda: "nonce-client-stop-notice-000000001",
        connection_factory=lambda host, port, timeout: connection,
    )
    request_payload = {
        "host_id": "123e4567-e89b-12d3-a456-426614174010",
        "host_instance_id": "123e4567-e89b-12d3-a456-426614174011",
        "command": {
            "request_id": "123e4567-e89b-12d3-a456-426614174012",
            "idempotency_key": "gateway-stop-notice-0001",
            "lease_id": lease_id,
            "resource_id": resource_id,
            "placement_version": 3,
            "fencing_epoch": 7,
            "countdown_seconds": 120,
            "reason": "idle_timeout",
            "cancellable": True,
        },
    }

    assert client.stop_notice(request_payload) == response_payload
    method, path, body, headers = connection.requests[0]
    assert (method, path) == ("POST", "/_internal/runtime/stop-notice")
    assert json.loads(body) == request_payload


def test_gateway_management_client_rejects_invalid_stop_notice_and_propagates_errors():
    """验证客户端拒绝非法停止通知响应，并把网关错误状态向上传播。"""
    from src.apps.core.runtime_control.gateway_client import (
        GatewayControlError,
        GatewayManagementClient,
    )

    resource_id = "123e4567-e89b-12d3-a456-426614174000"
    lease_id = "123e4567-e89b-12d3-a456-426614174001"
    request_payload = {
        "host_id": "123e4567-e89b-12d3-a456-426614174010",
        "host_instance_id": "123e4567-e89b-12d3-a456-426614174011",
        "command": {
            "request_id": "123e4567-e89b-12d3-a456-426614174012",
            "idempotency_key": "gateway-stop-notice-invalid-0001",
            "lease_id": lease_id,
            "resource_id": resource_id,
            "placement_version": 3,
            "fencing_epoch": 7,
            "countdown_seconds": 120,
            "reason": "max_runtime",
            "cancellable": False,
        },
    }

    invalid_connection = FakeConnection(
        FakeResponse(200, {
            "status": "notified",
            "notified": "true",
            "resource_id": resource_id,
            "lease_id": lease_id,
            "fencing_epoch": 7,
            "placement_version": 3,
        })
    )
    invalid_client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        nonce_factory=lambda: "nonce-client-stop-notice-invalid-0001",
        connection_factory=lambda host, port, timeout: invalid_connection,
    )
    with pytest.raises(GatewayControlError, match="invalid"):
        invalid_client.stop_notice(request_payload)

    error_connection = FakeConnection(
        FakeResponse(503, {"code": "runtime_stop_notice_failed"})
    )
    error_client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        nonce_factory=lambda: "nonce-client-stop-notice-error-0001",
        connection_factory=lambda host, port, timeout: error_connection,
    )
    with pytest.raises(GatewayControlError, match="status 503"):
        error_client.stop_notice(request_payload)


def test_gateway_management_client_rejects_untrusted_url_and_error_response():
    """验证客户端拒绝带凭据的不可信 base URL，并向上传播网关错误响应。"""
    from src.apps.core.runtime_control.gateway_client import (
        GatewayControlError,
        GatewayManagementClient,
    )

    with pytest.raises(ValueError, match="base URL"):
        GatewayManagementClient(base_url="https://user:pass@example.com/control", secret=b"c" * 32)

    connection = FakeConnection(
        FakeResponse(503, {"code": "runtime_start_failed_absent"})
    )
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        connection_factory=lambda host, port, timeout: connection,
    )
    with pytest.raises(GatewayControlError, match="status 503") as captured:
        client.start({"command": {}, "route": {}, "secret_values_base64": {}})
    assert captured.value.status == 503
    assert captured.value.code == "runtime_start_failed_absent"


def test_gateway_management_client_propagates_only_bounded_gateway_validation_metadata():
    """验证客户端只传播有界的网关校验元数据（状态码、错误码与原因）。"""
    from src.apps.core.runtime_control.gateway_client import (
        GatewayControlError,
        GatewayManagementClient,
    )

    connection = FakeConnection(
        FakeResponse(
            400,
            {
                "code": "invalid_control_request",
                "reason": "runtime_spec.environment Panel URL is invalid",
            },
        )
    )
    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        nonce_factory=lambda: "nonce-client-control-validation-001",
        connection_factory=lambda host, port, timeout: connection,
    )

    with pytest.raises(
        GatewayControlError,
        match=(
            "status 400 \\(invalid_control_request\\): "
            "runtime_spec.environment Panel URL is invalid"
        ),
    ):
        client.start({"command": {}, "route": {}, "secret_values_base64": {}})


def test_gateway_management_client_allows_runtime_start_health_window():
    """验证客户端允许配置较长的运行时启动健康窗口超时。"""
    from src.apps.core.runtime_control.gateway_client import GatewayManagementClient

    client = GatewayManagementClient(
        base_url="http://runtime_gateway:8080",
        secret=b"c" * 32,
        timeout_seconds=90,
    )

    assert client._timeout == 90


def test_gateway_management_secret_loader_rejects_symlink_and_whitespace(tmp_path):
    """验证密钥加载器拒绝符号链接与含空白字符的密钥文件。"""
    from src.apps.core.runtime_control.gateway_client import load_control_secret

    valid = tmp_path / "control-hmac"
    valid.write_bytes(b"k" * 32 + b"\n")
    assert load_control_secret(valid) == b"k" * 32

    linked = tmp_path / "linked"
    linked.symlink_to(valid)
    with pytest.raises(ValueError, match="regular file"):
        load_control_secret(linked)

    valid.write_bytes(b"k" * 31 + b" ")
    with pytest.raises(ValueError, match="invalid"):
        load_control_secret(valid)
