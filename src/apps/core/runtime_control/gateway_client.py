from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import re
import secrets
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from urllib.parse import urlsplit


class GatewayControlError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str = "",
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


_NONCE = re.compile(r"^[A-Za-z0-9._:-]{24,128}$")


def load_control_secret(path: str | Path) -> bytes:
    candidate = Path(path)
    if not candidate.is_file() or candidate.is_symlink():
        raise ValueError("Runtime control secret must be a regular file")
    if candidate.stat().st_size > 512:
        raise ValueError("Runtime control secret exceeds the hard size limit")
    value = candidate.read_bytes().strip()
    if not 32 <= len(value) <= 256 or any(
        byte <= 32 or byte == 127 for byte in value
    ):
        raise ValueError("Runtime control secret is invalid")
    return value


class GatewayManagementClient:
    def __init__(
        self,
        *,
        base_url: str,
        secret: bytes,
        timeout_seconds: float = 180.0,
        clock: Callable[[], int] | None = None,
        nonce_factory: Callable[[], str] | None = None,
        connection_factory=None,
    ) -> None:
        parsed = urlsplit(str(base_url or ""))
        if (
            parsed.scheme != "http"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or parsed.port is None
        ):
            raise ValueError("Runtime Gateway base URL is invalid")
        if not isinstance(secret, bytes) or not 32 <= len(secret) <= 256:
            raise ValueError("Runtime Gateway control secret is invalid")
        if timeout_seconds <= 0 or timeout_seconds > 180:
            raise ValueError("Runtime Gateway timeout is invalid")
        self._host = parsed.hostname
        self._port = parsed.port
        self._secret = bytes(secret)
        self._timeout = float(timeout_seconds)
        self._clock = clock or (lambda: int(time.time()))
        self._nonce_factory = nonce_factory or (lambda: secrets.token_urlsafe(32))
        self._connection_factory = connection_factory or (
            lambda host, port, timeout: http.client.HTTPConnection(
                host, port, timeout=timeout
            )
        )

    def prepare_image(self, payload: Mapping[str, object]) -> dict[str, object]:
        identity = {"host_id", "host_instance_id", "request_id", "image_digest", "architecture"}
        if not isinstance(payload, Mapping) or set(payload) != identity:
            raise ValueError("Runtime image preparation request fields invalid")
        result = self._request("/_internal/runtime/images/prepare", payload, expected_status="image_preparation",
                               expected_extra_fields=identity | {"state", "error_code"}, request_timeout=20.0)
        if (any(result[key] != payload[key] for key in identity)
                or type(result["state"]) is not str or result["state"] not in {"ready", "pulling", "busy", "failed"}
                or (result["state"] == "failed" and (type(result["error_code"]) is not str
                     or not re.fullmatch(r"image_prepare_[a-z0-9_]{1,48}", result["error_code"])))
                or (result["state"] != "failed" and result["error_code"] is not None)):
            raise GatewayControlError("Runtime Gateway image preparation response is invalid")
        return result

    def start(self, payload: Mapping[str, object]) -> dict[str, object]:
        return self._request(
            "/_internal/runtime/start",
            payload,
            expected_status="running",
        )

    def stop(self, payload: Mapping[str, object]) -> dict[str, object]:
        result = self._request(
            "/_internal/runtime/stop",
            payload,
            expected_status="stopped",
            expected_extra_fields={"forced_with_unsaved_risk"},
        )
        if not isinstance(result["forced_with_unsaved_risk"], bool):
            raise GatewayControlError("Runtime Gateway stop risk status is invalid")
        return result

    def stop_notice(self, payload: Mapping[str, object]) -> dict[str, object]:
        """向 Gateway 发送 stop-notice 请求。

        :param payload: 包含 host_id/host_instance_id/command 的请求体。
        :returns: Gateway 响应字典，含 notified 布尔值。
        """
        result = self._request(
            "/_internal/runtime/stop-notice",
            payload,
            expected_status="notified",
            expected_extra_fields={
                "notified",
                "resource_id",
                "lease_id",
                "fencing_epoch",
                "placement_version",
            },
        )
        if not isinstance(result["notified"], bool):
            raise GatewayControlError(
                "Runtime Gateway stop notice status is invalid"
            )
        return result

    def renew(self, payload: Mapping[str, object]) -> dict[str, object]:
        return self._request(
            "/_internal/runtime/renew",
            payload,
            expected_status="renewed",
        )

    def ensure_runtime_absent(
        self,
        payload: Mapping[str, object],
    ) -> dict[str, object]:
        result = self._request(
            "/_internal/runtime/reconcile/absence",
            payload,
            expected_status="absent",
            expected_extra_fields={
                "resource_id",
                "maximum_fencing_epoch",
                "absent",
            },
        )
        if (
            result["absent"] is not True
            or isinstance(result["maximum_fencing_epoch"], bool)
            or not isinstance(result["maximum_fencing_epoch"], int)
            or result["maximum_fencing_epoch"] < 1
        ):
            raise GatewayControlError(
                "Runtime Gateway Runtime absence status is invalid"
            )
        return result

    def quarantine_host_instance(
        self,
        payload: Mapping[str, object],
    ) -> dict[str, object]:
        result = self._request(
            "/_internal/runtime/hosts/quarantine",
            payload,
            expected_status="quarantined",
            expected_extra_fields={
                "host_id",
                "host_instance_id",
                "revoked_route_count",
            },
        )
        if (
            isinstance(result["revoked_route_count"], bool)
            or not isinstance(result["revoked_route_count"], int)
            or result["revoked_route_count"] < 0
        ):
            raise GatewayControlError(
                "Runtime Gateway quarantine route count is invalid"
            )
        return result

    def trust_host_certificate(
        self, payload: Mapping[str, object]
    ) -> dict[str, object]:
        return self._request(
            "/_internal/runtime/hosts/trust",
            payload,
            expected_status="trusted",
            expected_extra_fields={"host_id", "host_instance_id"},
        )

    def revoke_host_certificate(
        self, payload: Mapping[str, object]
    ) -> dict[str, object]:
        return self._request(
            "/_internal/runtime/hosts/revoke-certificate",
            payload,
            expected_status="revoked",
            expected_extra_fields={"host_id", "host_instance_id"},
        )

    def create_recovery_point(
        self,
        payload: Mapping[str, object],
    ) -> dict[str, object]:
        return self._request(
            "/_internal/runtime/volume/recovery",
            payload,
            expected_status="recovery_ready",
            expected_extra_fields={
                "resource_id",
                "recovery_ref",
                "volume_ref",
                "git_head",
                "dirty_hash",
                "extensions",
            },
        )

    def migrate_volume(self, payload: Mapping[str, object]) -> dict[str, object]:
        return self._request(
            "/_internal/runtime/volume/migrate",
            payload,
            expected_status="migration_ready",
            expected_extra_fields={
                "resource_id",
                "recovery_ref",
                "volume_ref",
                "target_config_schema_version",
                "target_volume_schema_version",
                "healthcheck_passed",
            },
        )

    def restore_recovery_point(
        self,
        payload: Mapping[str, object],
    ) -> dict[str, object]:
        result = self._request(
            "/_internal/runtime/volume/restore",
            payload,
            expected_status="restored",
            expected_extra_fields={
                "resource_id",
                "recovery_ref",
                "volume_ref",
                "restored",
            },
        )
        if result["restored"] is not True:
            raise GatewayControlError(
                "Runtime Gateway recovery restore status is invalid"
            )
        return result

    def delete_recovery_point(
        self,
        payload: Mapping[str, object],
    ) -> dict[str, object]:
        result = self._request(
            "/_internal/runtime/volume/delete",
            payload,
            expected_status="recovery_deleted",
            expected_extra_fields={
                "resource_id",
                "recovery_ref",
                "volume_ref",
                "deleted",
            },
        )
        if result["deleted"] is not True:
            raise GatewayControlError(
                "Runtime Gateway recovery deletion status is invalid"
            )
        return result

    def delete_volume(self, payload: Mapping[str, object]) -> dict[str, object]:
        result = self._request("/_internal/runtime/volume/purge", payload, expected_status="volume_deleted", expected_extra_fields={"resource_id", "volume_ref", "deleted"})
        if result["deleted"] is not True:
            raise GatewayControlError("Runtime Gateway volume deletion status is invalid")
        return result

    def _request(
        self,
        path: str,
        payload: Mapping[str, object],
        *,
        expected_status: str,
        expected_extra_fields: set[str] | None = None,
        request_timeout: float | None = None,
    ) -> dict[str, object]:
        if not isinstance(payload, Mapping):
            raise TypeError("Gateway control payload must be an object")
        body = json.dumps(
            dict(payload),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        if not body or len(body) > 96 * 1024:
            raise ValueError("Gateway control payload exceeds the hard size limit")
        timestamp = int(self._clock())
        nonce = str(self._nonce_factory() or "")
        if not _NONCE.fullmatch(nonce):
            raise ValueError("Gateway control nonce is invalid")
        digest = hashlib.sha256(body).hexdigest()
        canonical = f"v1\nPOST\n{path}\n{timestamp}\n{nonce}\n{digest}".encode()
        signature = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "X-SM-Control-Timestamp": str(timestamp),
            "X-SM-Control-Nonce": nonce,
            "X-SM-Control-Signature": signature,
        }
        connection = self._connection_factory(
            self._host,
            self._port,
            min(self._timeout, request_timeout) if request_timeout is not None else self._timeout,
        )
        try:
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read(16 * 1024 + 1)
        except OSError as exc:
            raise GatewayControlError("Runtime Gateway control request failed") from exc
        finally:
            connection.close()
        if len(response_body) > 16 * 1024:
            raise GatewayControlError("Runtime Gateway response exceeded hard limit")
        if response.status != 200:
            code = _gateway_error_code(response_body)
            raise GatewayControlError(
                _gateway_error_message(response.status, response_body),
                status=response.status,
                code=code,
            )
        try:
            result = json.loads(response_body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GatewayControlError("Runtime Gateway response is invalid") from exc
        expected_fields = {"status", *(expected_extra_fields or set())}
        if (
            not isinstance(result, dict)
            or set(result) != expected_fields
            or result.get("status") != expected_status
        ):
            raise GatewayControlError("Runtime Gateway response fields are invalid")
        return result


def _gateway_error_message(status: int, body: bytes) -> str:
    """Return only Gateway-authored machine-safe error metadata.

    Management requests carry short-lived capability and credential material.
    Never include a raw response body in errors: the only accepted diagnostic
    fields are the fixed error ``code`` and Gateway's bounded validation
    ``reason`` for a rejected start contract.
    """
    message = f"Runtime Gateway returned status {status}"
    try:
        parsed = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return message
    if not isinstance(parsed, dict):
        return message
    code = parsed.get("code")
    if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9_]{1,64}", code):
        return message
    message = f"{message} ({code})"
    reason = parsed.get("reason")
    if (
        code == "invalid_control_request"
        and isinstance(reason, str)
        and 1 <= len(reason) <= 256
        and reason == " ".join(reason.split())
        and not any(ord(character) < 32 or ord(character) == 127 for character in reason)
    ):
        return f"{message}: {reason}"
    return message


def _gateway_error_code(body: bytes) -> str:
    try:
        parsed = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ""
    if not isinstance(parsed, dict):
        return ""
    code = parsed.get("code")
    if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", code):
        return code
    return ""


__all__ = [
    "GatewayControlError",
    "GatewayManagementClient",
    "load_control_secret",
]
