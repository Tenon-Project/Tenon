from __future__ import annotations

from urllib.parse import unquote, urlsplit

from src.apps.plugin.ports.secrets import SecretLookupRequest
from src.apps.plugin.ports.runtime import (
    RuntimeCancelStartRequest,
    RuntimePrepareRequest,
    RuntimeRenewRequest,
    RuntimeStartRequest,
    RuntimeStopNoticeRequest,
    RuntimeStopRequest,
    RuntimeVolumeOperationRequest,
)


def _parse_plugin_secret_ref(secret_ref: str) -> tuple[str, str, str]:
    parsed = urlsplit(secret_ref)
    parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
    if parsed.scheme != "plugin-secret" or not parsed.netloc or len(parts) != 2:
        raise ValueError("runtime_secret_ref_invalid")
    return parsed.netloc, parts[0], parts[1]


class RuntimeControlPortAdapter:
    def __init__(self, *, control_service=None, secret_port=None) -> None:
        if secret_port is None:
            from src.apps.plugin.core.port_adapters import SecretPortAdapter

            secret_port = SecretPortAdapter()
        if control_service is None:
            control_service = self._default_control_service()
        self._control = control_service
        self._secrets = secret_port

    @staticmethod
    def _default_control_service():
        from django.conf import settings

        from src.apps.core.runtime_control.control_plane import (
            RuntimeControlService,
        )
        from src.apps.core.runtime_control.gateway_client import (
            GatewayManagementClient,
            load_control_secret,
        )

        return RuntimeControlService(
            gateway_client=GatewayManagementClient(
                base_url=settings.RUNTIME_GATEWAY_CONTROL_URL,
                secret=load_control_secret(
                    settings.RUNTIME_CONTROL_SECRET_FILE
                ),
                timeout_seconds=settings.RUNTIME_GATEWAY_CONTROL_TIMEOUT,
            ),
            image_preparation_enabled=getattr(settings, "RUNTIME_SAFE_IMAGE_PREPARATION_ENABLED", False),
        )

    def cancel_start(self, request: RuntimeCancelStartRequest) -> dict[str, object]:
        """将类型化取消请求交给中性运行时控制服务。"""
        if type(request) is not RuntimeCancelStartRequest:
            raise TypeError('request must be RuntimeCancelStartRequest')
        return self._control.cancel_start(owner_plugin_id=request.plugin_id, resource_id=request.resource_id,
            request_id=request.request_id, idempotency_key=request.idempotency_key, actor_user_id=request.actor_user_id)

    def prepare(self, request: RuntimePrepareRequest):
        if not isinstance(request, RuntimePrepareRequest):
            raise TypeError("request must be RuntimePrepareRequest")
        return self._control.prepare(
            owner_plugin_id=request.plugin_id,
            pool_id=request.pool_id,
            request_id=request.request_id,
            idempotency_key=request.idempotency_key,
            spec_value=dict(request.spec),
        ).to_dict()

    def start(self, request: RuntimeStartRequest):
        if not isinstance(request, RuntimeStartRequest):
            raise TypeError("request must be RuntimeStartRequest")

        def resolve(secret_ref: str) -> bytes:
            owner, namespace, key = _parse_plugin_secret_ref(secret_ref)
            if owner != request.plugin_id:
                raise PermissionError("runtime_secret_owner_mismatch")
            result = self._secrets.resolve(
                SecretLookupRequest(
                    plugin_id=request.plugin_id,
                    namespace=namespace,
                    key=key,
                )
            )
            if result.plugin_id != request.plugin_id or result.secret_ref != secret_ref:
                raise PermissionError("runtime_secret_owner_mismatch")
            return result.value.encode("utf-8")

        return self._control.start(
            owner_plugin_id=request.plugin_id,
            pool_id=request.pool_id,
            request_id=request.request_id,
            idempotency_key=request.idempotency_key,
            spec_value=dict(request.spec),
            resolve_secret=resolve,
        ).to_dict()

    def stop(self, request: RuntimeStopRequest):
        if not isinstance(request, RuntimeStopRequest):
            raise TypeError("request must be RuntimeStopRequest")
        return self._control.stop(
            owner_plugin_id=request.plugin_id,
            request_id=request.request_id,
            idempotency_key=request.idempotency_key,
            resource_id=request.resource_id,
            lease_id=request.lease_id,
            fencing_epoch=request.fencing_epoch,
            placement_version=request.placement_version,
            grace_seconds=request.grace_seconds,
            reason=request.reason,
        ).to_dict()

    def notify_stop_imminent(self, request: RuntimeStopNoticeRequest):
        """向扩展端推送 120 秒倒计时预警。

        :param request: ``RuntimeStopNoticeRequest`` 实例。
        :returns: ``{"notified": bool}`` 字典。
        """
        if not isinstance(request, RuntimeStopNoticeRequest):
            raise TypeError("request must be RuntimeStopNoticeRequest")
        notified = self._control.notify_stop_imminent(
            owner_plugin_id=request.plugin_id,
            request_id=request.request_id,
            idempotency_key=request.idempotency_key,
            resource_id=request.resource_id,
            lease_id=request.lease_id,
            fencing_epoch=request.fencing_epoch,
            placement_version=request.placement_version,
            reason=request.reason,
            countdown_seconds=request.countdown_seconds,
        )
        return {"notified": bool(notified)}

    def renew(self, request: RuntimeRenewRequest):
        if not isinstance(request, RuntimeRenewRequest):
            raise TypeError("request must be RuntimeRenewRequest")
        return self._control.renew(
            owner_plugin_id=request.plugin_id,
            resource_id=request.resource_id,
            lease_id=request.lease_id,
            fencing_epoch=request.fencing_epoch,
            placement_version=request.placement_version,
        ).to_dict()


class RuntimeVolumeControlPortAdapter:
    def __init__(self, *, control_service=None) -> None:
        if control_service is None:
            from src.apps.core.runtime_control.volume_control import (
                RuntimeVolumeControlService,
            )

            control_service = RuntimeVolumeControlService.default()
        self._control = control_service

    @staticmethod
    def _request(request: RuntimeVolumeOperationRequest):
        if not isinstance(request, RuntimeVolumeOperationRequest):
            raise TypeError(
                "request must be RuntimeVolumeOperationRequest"
            )
        return request.plugin_id, dict(request.value)

    def create_recovery_point(self, request: RuntimeVolumeOperationRequest):
        plugin_id, value = self._request(request)
        return self._control.create_recovery_point(
            owner_plugin_id=plugin_id,
            value=value,
        )

    def migrate_volume(self, request: RuntimeVolumeOperationRequest):
        plugin_id, value = self._request(request)
        return self._control.migrate_volume(
            owner_plugin_id=plugin_id,
            value=value,
        )

    def restore_recovery_point(
        self,
        request: RuntimeVolumeOperationRequest,
    ):
        plugin_id, value = self._request(request)
        return self._control.restore_recovery_point(
            owner_plugin_id=plugin_id,
            value=value,
        )

    def delete_recovery_point(
        self,
        request: RuntimeVolumeOperationRequest,
    ):
        plugin_id, value = self._request(request)
        return self._control.delete_recovery_point(
            owner_plugin_id=plugin_id,
            value=value,
        )

    def delete_volume(self, request: RuntimeVolumeOperationRequest):
        plugin_id, value = self._request(request)
        return self._control.delete_volume(owner_plugin_id=plugin_id, value=value)


__all__ = [
    "RuntimeControlPortAdapter",
    "RuntimeVolumeControlPortAdapter",
]
