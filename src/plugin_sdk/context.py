"""Capability-only context exposed to SDK plugins."""

from __future__ import annotations

import inspect
import os
import tempfile
from collections.abc import AsyncIterable
from contextlib import contextmanager
from dataclasses import InitVar, dataclass, field
from pathlib import Path
from typing import Any
import urllib.parse
import urllib.request
from weakref import WeakKeyDictionary

from src.plugin_sdk.definition import normalize_event_name
from src.plugin_sdk.container_images import ContainerImageSummary
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginError,
    PluginPermissionError,
    PluginRateLimitError,
    PluginUnavailableError,
    PluginValidationError,
)
from src.plugin_sdk.events import EventSubscription, PluginEvent
from src.plugin_sdk.cache_namespace import CacheClient
from src.plugin_sdk.data import DataClient
from src.plugin_sdk.git_push import (
    GitPushIssueRequest,
    GitPushStatusRequest,
)
from src.plugin_sdk.sftp import (
    SftpUploadIssueRequest,
    SftpUploadRevokeRequest,
    SftpUploadStatusRequest,
)
from src.plugin_sdk.system import NodeInstallClient, NodesClient, UsersClient
from src.plugin_sdk.system.smtp import SmtpClient


_CONTEXT_GATEWAYS: WeakKeyDictionary["PluginContext", Any] = WeakKeyDictionary()


def _is_api_v2_gateway(gateway: Any) -> bool:
    try:
        return bool(gateway.is_api_v2)
    except AttributeError:
        return False


@dataclass(frozen=True)
class CommandOutputChunk:
    handle_id: str
    stream: str
    seq: int
    bytes: bytes

    @property
    def text(self) -> str:
        return self.bytes.decode("utf-8", errors="replace")


class _SettingsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def get(self, key: str, default: Any = None) -> Any:
        return self._gateway.call("settings.get", key, default)

    def set(self, key: str, value: Any) -> Any:
        return self._gateway.call("settings.set", key, value)

    def initialize_if_empty(self, key: str, value: Any) -> Any:
        """原子初始化空配置，并返回最终存储的值。"""
        return self._gateway.call("settings.initialize_if_empty", key, value)


class _PermissionsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def check(self, user_id: int, permission: str | list[str]) -> bool:
        return bool(self._gateway.call("permissions.check", int(user_id), permission))


class _CapabilitiesApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def available(self, name: str, version: str | None = None) -> bool:
        result = self._gateway.call("capabilities.available", str(name or ""), version=version)
        if isinstance(result, dict):
            return bool(result.get("available"))
        return bool(result)

    def require(self, name: str, version: str | None = None) -> None:
        if not self.available(name, version):
            raise PluginUnavailableError(
                f"宿主能力不可用: {name}",
                details={"capability": name, "version": version},
            )


class _ErrorsApi:
    PluginError = PluginError
    PluginPermissionError = PluginPermissionError
    PluginValidationError = PluginValidationError
    PluginConflictError = PluginConflictError
    PluginRateLimitError = PluginRateLimitError
    PluginUnavailableError = PluginUnavailableError

    @staticmethod
    def permission(message: str = "插件权限不足", **kwargs) -> PluginPermissionError:
        return PluginPermissionError(message, **kwargs)

    @staticmethod
    def validation(message: str = "插件参数校验失败", **kwargs) -> PluginValidationError:
        return PluginValidationError(message, **kwargs)

    @staticmethod
    def conflict(message: str = "插件资源冲突", **kwargs) -> PluginConflictError:
        return PluginConflictError(message, **kwargs)

    @staticmethod
    def rate_limit(message: str = "插件调用被限流", **kwargs) -> PluginRateLimitError:
        return PluginRateLimitError(message, **kwargs)

    @staticmethod
    def unavailable(message: str = "插件能力不可用", **kwargs) -> PluginUnavailableError:
        return PluginUnavailableError(message, **kwargs)


class _NetworkApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def request(self, method: str, egress: str, **kwargs):
        return self._gateway.call("network.request", method, egress, **kwargs)

    def get(self, egress: str, **kwargs):
        return self.request("GET", egress, **kwargs)

    def post(self, egress: str, **kwargs):
        return self.request("POST", egress, **kwargs)


class _ProbeApi:
    """宿主侧受控外部探测。

    插件沙箱没有 socket/subprocess/threading，HTTP/TCP/ICMP/DNS/TLS 探测只能
    委托宿主执行；插件拿到的是判定结论，不是套接字。
    """

    def __init__(self, gateway):
        self._gateway = gateway

    def execute(
        self,
        kind: str,
        host: str,
        *,
        port: int | None = None,
        path: str = "/",
        scheme: str = "https",
        egress: str = "",
        **options,
    ):
        """执行一次探测并返回宿主给出的结构化结论。"""
        payload = {
            "kind": str(kind or ""),
            "host": str(host or ""),
            "path": str(path or "/"),
            "scheme": str(scheme or "https"),
            "egress": str(egress or ""),
        }
        if port is not None:
            payload["port"] = int(port)
        payload.update(options)
        return self._gateway.call("probe.execute", payload)


class _PluginsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def call_api(self, target_plugin_id: str, api_name: str, *args, **kwargs):
        return self._gateway.call("plugins.call_api", target_plugin_id, api_name, *args, **kwargs)

    def call_api_delegated(
        self,
        target_plugin_id: str,
        api_name: str,
        delegation_reference: str,
        expected_purpose: str,
        *args,
        **kwargs,
    ):
        return self._gateway.call(
            "plugins.call_api_delegated",
            target_plugin_id,
            api_name,
            delegation_reference,
            expected_purpose,
            *args,
            **kwargs,
        )

    async def call_api_async(self, target_plugin_id: str, api_name: str, *args, **kwargs):
        return await self._gateway.call_async("plugins.call_api", target_plugin_id, api_name, *args, **kwargs)

    def trigger_hook(self, target_plugin_id: str, hook_name: str, *args, **kwargs):
        return self._gateway.call("plugins.trigger_hook", target_plugin_id, hook_name, *args, **kwargs)

    def list_hook_providers(self, hook_name: str):
        return self._gateway.call("plugins.list_hook_providers", hook_name)

    async def trigger_hook_async(self, target_plugin_id: str, hook_name: str, *args, **kwargs):
        return await self._gateway.call_async("plugins.trigger_hook", target_plugin_id, hook_name, *args, **kwargs)


class _ScmApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def register_provider(self, definition: dict):
        return self._gateway.call("scm.provider.register", definition)

    def unregister_provider(self):
        return self._gateway.call("scm.provider.unregister")

    def call(self, operation: str, payload: object):
        return self._gateway.call("scm.provider.call", operation, payload)


class _RunnersApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def resolve(self, kind: str) -> str | None:
        result = self._gateway.call("runners.resolve", str(kind or ""))
        return str(result) if result else None


class _EventsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    @staticmethod
    def _normalize_event(event: Any, default_name: str = "") -> PluginEvent:
        return PluginEvent.from_any(event, default_name=default_name)

    def publish(self, event_name: str, data: Any = None):
        event_name = normalize_event_name(event_name)
        return self._gateway.call("events.publish", event_name, data)

    def publish_strict(self, event_name: str, data: Any = None):
        event_name = normalize_event_name(event_name)
        return self._gateway.call("events.publish_strict", event_name, data)

    async def publish_async(self, event_name: str, data: Any = None, *, strict: bool = False):
        operation = "events.publish_strict" if strict else "events.publish"
        return await self._gateway.call_async(operation, normalize_event_name(event_name), data)

    def _build_handler(self, event_name: str, handler, *, close_callback=None):
        async def wrapped(event, *args, **kwargs):
            normalized = self._normalize_event(event, default_name=event_name)
            if close_callback is not None:
                close_callback()
            if handler is None:
                return None
            result = handler(normalized, *args, **kwargs)
            if inspect.isawaitable(result):
                return await result
            return result

        return wrapped

    def subscribe(self, event_name: str, handler=None):
        event_name = normalize_event_name(event_name)
        wrapped = self._build_handler(event_name, handler)
        result = self._gateway.call("events.subscribe", event_name, wrapped if handler is not None else None)
        return EventSubscription(
            event_name=event_name,
            _close_callback=lambda: self.unsubscribe(event_name),
            handle=result,
        )

    def subscribe_once(self, event_name: str, handler=None):
        event_name = normalize_event_name(event_name)
        subscription_ref: dict[str, EventSubscription | None] = {"subscription": None}

        async def once_handler(event, *args, **kwargs):
            subscription = subscription_ref.get("subscription")
            if subscription is not None:
                subscription.close()
            normalized = self._normalize_event(event, default_name=event_name)
            if handler is None:
                return None
            result = handler(normalized, *args, **kwargs)
            if inspect.isawaitable(result):
                return await result
            return result

        result = self._gateway.call("events.subscribe_once", event_name, once_handler)
        subscription = EventSubscription(
            event_name=event_name,
            _close_callback=lambda: self.unsubscribe(event_name),
            handle=result,
        )
        subscription_ref["subscription"] = subscription
        return subscription

    def unsubscribe(self, event_name: str):
        event_name = normalize_event_name(event_name)
        return self._gateway.call("events.unsubscribe", event_name)


class _AuditApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def write(self, user, action: str, module: str = "", content: str = ""):
        return self._gateway.call("audit.write", user, action, module, content)


class _HttpApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def success(self, data=None, message=None, **kwargs):
        return self._gateway.call("http.success", data, message, **kwargs)

    def fail(self, message=None, **kwargs):
        return self._gateway.call("http.fail", message, **kwargs)

    def error(self, message=None, **kwargs):
        return self._gateway.call("http.error", message, **kwargs)

    def file_response(self, filename: str, **kwargs):
        return self._gateway.call("http.file_response", filename, **kwargs)


class _ResourcesApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def read_text(self, filename: str) -> str:
        return self._gateway.call("resources.read_text", filename)

    def read_bytes(self, filename: str) -> bytes:
        return self._gateway.call("resources.read_bytes", filename)


class _StorageApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def read(self, filename: str, mode: str = "r"):
        return self._gateway.call("storage.read", filename, mode)

    def write(self, filename: str, content, mode: str = "w"):
        return self._gateway.call("storage.write", filename, content, mode)

    def write_private(self, filename: str, content: str, *, managed_reader: bool = False):
        return self._gateway.call("storage.write_private", filename, content, managed_reader=managed_reader)

    def ensure_managed_dir(self, dirname: str):
        return self._gateway.call("storage.ensure_managed_dir", dirname)

    def exists(self, filename: str) -> bool:
        return self._gateway.call("storage.exists", filename)

    def ensure_dir(self, dirname: str = "") -> str:
        return self._gateway.call("storage.ensure_dir", dirname)


PLUGIN_TEMP_DIRECTORY = ".plugin-tmp"
#: 对象下载到临时文件时的分块大小与总上限（流式写入，避免大对象 OOM）。
PLUGIN_TEMP_DOWNLOAD_CHUNK_BYTES = 1024 * 1024
PLUGIN_TEMP_DOWNLOAD_MAX_BYTES = 4 * 1024 * 1024 * 1024


class _PluginTempStorageApi:
    def __init__(self, gateway):
        self._gateway = gateway

    @contextmanager
    def tempdir(self, prefix: str = ""):
        root = self._gateway.call("storage.ensure_dir", PLUGIN_TEMP_DIRECTORY)
        with tempfile.TemporaryDirectory(prefix=prefix, dir=str(root)) as tmpdir:
            yield tmpdir


class _ObjectStorageApi:
    def __init__(self, gateway):
        self._gateway = gateway

    @staticmethod
    def _coerce_bytes(data) -> bytes:
        if isinstance(data, bytes):
            return data
        if isinstance(data, bytearray):
            return bytes(data)
        if isinstance(data, str):
            return data.encode("utf-8")
        return bytes(data)

    def presigned_get(self, key: str, *, expires_seconds: int = 900, absolute: bool = False):
        """签发下载地址，供远端进程使用时可返回绝对地址。"""
        options = {"absolute": True} if absolute else {}
        return self._gateway.call("object_storage.presigned_get", key, expires_seconds=expires_seconds, **options)

    def presigned_put(
        self,
        key: str,
        *,
        expires_seconds: int = 900,
        content_type: str = "application/octet-stream",
        max_size_bytes: int | None = None,
        absolute: bool = False,
    ):
        """签发上传地址，供远端进程使用时可返回绝对地址。"""
        options = {"absolute": True} if absolute else {}
        return self._gateway.call(
            "object_storage.presigned_put",
            key,
            expires_seconds=expires_seconds,
            content_type=content_type,
            max_size_bytes=max_size_bytes,
            **options,
        )

    def presigned_put_many(self, specifications: list[dict], *, expires_seconds: int = 900):
        return self._gateway.call('object_storage.presigned_put_many', specifications, expires_seconds=expires_seconds)

    def temporary_credentials(
        self,
        prefix: str,
        *,
        expires_seconds: int = 3600,
        content_type: str = "application/octet-stream",
        max_size_bytes: int | None = None,
        actions: tuple[str, ...] = (),
    ):
        return self._gateway.call(
            "object_storage.temporary_credentials",
            prefix,
            expires_seconds=expires_seconds,
            content_type=content_type,
            max_size_bytes=max_size_bytes,
            actions=actions,
        )

    def head(self, key: str):
        return self._gateway.call("object_storage.head", key)

    def read(self, key: str, mode: str = "rb", *, max_bytes: int | None = None):
        return self._gateway.call(
            "object_storage.read",
            key,
            mode,
            max_bytes=max_bytes,
        )

    def read_range(self, key: str, *, offset: int, length: int):
        """按字节区间读取对象，用于流式消费大对象。

        Args:
            key: 对象键。
            offset: 起始字节偏移。
            length: 读取字节数。

        Returns:
            区间内的字节内容。
        """
        return self._gateway.call(
            "object_storage.read_range",
            key,
            offset=offset,
            length=length,
        )

    def write(self, key: str, data, *, content_type: str = "application/octet-stream"):
        return self._gateway.call("object_storage.write", key, self._coerce_bytes(data), content_type=content_type)

    def write_immutable(self, key: str, data: bytes, *, expected_sha256: str, content_type: str = "application/octet-stream"):
        return self._gateway.call("object_storage.write_immutable", key, self._coerce_bytes(data),
            expected_sha256=expected_sha256, content_type=content_type)

    def read_immutable(self, key: str, *, expected_sha256: str, expected_size: int):
        return self._gateway.call("object_storage.read_immutable", key,
            expected_sha256=expected_sha256, expected_size=expected_size)

    def read_immutable_many(self, specifications, *, timeout_seconds: float):
        """Read ordered exact (key, SHA256, size) tuples or fail the whole batch."""
        return self._gateway.call("object_storage.read_immutable_many", specifications,
            timeout_seconds=timeout_seconds)

    def tombstone_immutable(self, key: str, *, expected_sha256: str, expected_size: int):
        return self._gateway.call("object_storage.tombstone_immutable", key,
            expected_sha256=expected_sha256, expected_size=expected_size)

    def compose(self, destination_key: str, sources, *, content_type: str = "application/octet-stream"):
        return self._gateway.call("object_storage.compose", destination_key, sources, content_type=content_type)

    def sha256(self, key: str):
        return self._gateway.call("object_storage.sha256", key)

    def delete(self, key: str):
        return self._gateway.call("object_storage.delete", key)

    def list(self, prefix: str = ""):
        return self._gateway.call("object_storage.list", prefix)

    def upload_file(self, source_path: str, key: str, **kwargs):
        content_type = str(kwargs.get("content_type") or "application/octet-stream")
        payload = Path(source_path).read_bytes()
        return self.write(key, payload, content_type=content_type)

    def download_to_tempfile(self, key: str, *, suffix: str = "", expires_seconds: int = 900, timeout_seconds: int = 30):
        """把对象下载到插件临时目录并返回本地路径。

        采用分块流式写入，避免大对象一次性读入内存（OOM）；同时限制单次
        下载总字节数，防止异常端点无限回传。

        地址必须取绝对形式：对象存储降级到本地文件系统时，后端签发的是
        Panel 内的相对票据路径（``/api/s3/storage/object/<ticket>``），
        直接交给 ``urlopen`` 会以「unknown url type」失败。
        """
        root = self._gateway.call("storage.ensure_dir", PLUGIN_TEMP_DIRECTORY)
        url = self.presigned_get(key, expires_seconds=expires_seconds, absolute=True)
        if urllib.parse.urlsplit(url).scheme not in {"http", "https"}:
            raise ValueError("对象下载地址必须使用 HTTP(S)")
        fd, temp_path = tempfile.mkstemp(prefix="object-", suffix=suffix, dir=str(root))
        os.close(fd)
        written = 0
        try:
            # 地址来自宿主存储适配器，上一行已拒绝非 HTTP(S) scheme。
            with urllib.request.urlopen(url, timeout=timeout_seconds) as response, open(temp_path, "wb") as handle:  # nosemgrep
                while True:
                    chunk = response.read(PLUGIN_TEMP_DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > PLUGIN_TEMP_DOWNLOAD_MAX_BYTES:
                        raise ValueError("对象下载超过大小上限")
                    handle.write(chunk)
        except Exception:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
        return temp_path


class _CommandApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def execute_on_node(self, actor_context, node_uuid: str, shell: str, **kwargs):
        return self._gateway.call("command.execute_on_node", actor_context, node_uuid, shell, **kwargs)

    def get_command_handle(
        self,
        handle_id: str,
        owner_user_id: int | None = None,
        owner=None,
    ):
        return self._gateway.call(
            "command.get_command_handle",
            handle_id,
            owner_user_id=owner_user_id,
            owner=owner,
        )
    async def stream_command_output(self, handle_id: str):
        result = await self._gateway.call_async("command.stream_command_output", handle_id)
        if result is None:
            return
        if isinstance(result, AsyncIterable):
            async for item in result:
                yield item
            return
        if isinstance(result, dict):
            for item in result.get("chunks") or ():
                if isinstance(item, dict):
                    payload = item.get("bytes")
                    if isinstance(payload, str):
                        payload = payload.encode("utf-8", errors="replace")
                    elif not isinstance(payload, (bytes, bytearray)):
                        payload = b""
                    yield CommandOutputChunk(
                        handle_id=str(item.get("handle_id") or handle_id),
                        stream=str(item.get("stream") or "stdout"),
                        seq=int(item.get("seq") or 0),
                        bytes=bytes(payload),
                    )
            if result.get("done") or result.get("status") in {"completed", "failed", "cancelled"}:
                return

    def read_command_output(
        self,
        handle_id: str,
        wait_seconds: int = 2,
        max_bytes: int = 65536,
        owner_user_id: int | None = None,
        owner=None,
    ):
        return self._gateway.call(
            "command.read_command_output",
            handle_id,
            wait_seconds,
            max_bytes,
            owner_user_id=owner_user_id,
            owner=owner,
        )


class _WebhooksApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def validate_url(self, url: str) -> str:
        return self._gateway.call("webhooks.validate_url", url)

    def deliver(self, url: str, payload: dict, **kwargs):
        return self._gateway.call("webhooks.deliver", url, payload, **kwargs)


class _MessagesApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def send(self, payload: dict):
        return self._gateway.call("messages.send", payload)

    def send_email(self, payload: dict):
        """通过宿主已配置的外部邮件通道发送，不向插件暴露通道或凭证。"""
        return self._gateway.call("messages.send_email", payload)


class _NotificationsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def send(self, payload: dict):
        return self._gateway.call("messages.send", payload)

    def toast(self, user_id: int, message: str, *, level: str = "info", **kwargs):
        return self.send({"user_id": int(user_id), "message": message, "level": level, **kwargs})


class _RealtimeApi:
    def __init__(self, gateway):
        self._gateway = gateway

    async def send_group(self, group_name: str, event: dict):
        return await self._gateway.call_async("realtime.send_group", group_name, event)

    def send_group_sync(self, group_name: str, event: dict):
        return self._gateway.call("realtime.send_group_sync", group_name, event)


class _StreamApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def open(self, stream_id: str, *, owner_user_id: int, transport: str = "ws", metadata: dict | None = None, shared: bool = False):
        """声明实时流；``shared=True`` 时订阅授权由插件在签票前自行完成。"""
        return self._gateway.call(
            "stream.open",
            stream_id,
            owner_user_id=int(owner_user_id),
            transport=transport,
            metadata=dict(metadata or {}),
            shared=bool(shared),
        )

    def push(self, stream_id: str, event_type: str, data: dict, *, seq: int = 0):
        return self._gateway.call("stream.push", stream_id, event_type, dict(data or {}), seq=int(seq))

    def close(self, stream_id: str):
        return self._gateway.call("stream.close", stream_id)

    def ticket(self, stream_id: str, requester_user_id: int):
        return self._gateway.call("stream.ticket", stream_id, requester_user_id=int(requester_user_id))


class _PaginationApi:
    @staticmethod
    def paginate(queryset, request, *, default_size: int = 20, max_size: int = 100):
        from src.plugin_sdk.helpers import paginate_queryset
        return paginate_queryset(queryset, request, default_size=default_size, max_size=max_size)


class _UserPreferencesApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def list(self, user_id: int, *, namespace: str = "", key: str = ""):
        return self._gateway.call("user_preferences.list", int(user_id), namespace=namespace, key=key)

    def get(self, user_id: int, key: str, default: Any = None, *, namespace: str = "default"):
        rows = self.list(user_id, namespace=namespace, key=key)
        if rows:
            return rows[0].get("value")
        return default

    def set(self, user_id: int, key: str, value: Any, *, namespace: str = "default", version: int | None = None):
        item = {"namespace": namespace, "key": key, "value": value}
        if version is not None:
            item["version"] = int(version)
        return self._gateway.call("user_preferences.upsert", int(user_id), [item])

    def delete(self, user_id: int, key: str, *, namespace: str = "default"):
        return self._gateway.call("user_preferences.delete", int(user_id), [{"namespace": namespace, "key": key}])


class _TasksApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def enqueue(self, queue: str, task_type: str, payload: dict, idempotency_key: str | None = None, *, delay_seconds: int = 0, coalesce_key: str | None = None):
        return self._gateway.call(
            "workers.enqueue",
            queue,
            task_type,
            payload,
            idempotency_key=idempotency_key,
            delay_seconds=delay_seconds,
            **({"coalesce_key": coalesce_key} if coalesce_key is not None else {}),
        )

    def status(self, task_id: str):
        return self._gateway.call("tasks.status", task_id)

    def cancel(self, task_id: str, *, reason: str = ""):
        return self._gateway.call("tasks.cancel", task_id, reason=reason)


class _FilesApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def read(self, filename: str, mode: str = "rb"):
        return self._gateway.call("storage.read", filename, mode)

    def write(self, filename: str, content, mode: str = "wb"):
        return self._gateway.call("storage.write", filename, content, mode)

    def exists(self, filename: str) -> bool:
        return bool(self._gateway.call("storage.exists", filename))

    def request_download(self, key: str, *, expires_seconds: int = 900):
        return self._gateway.call("object_storage.presigned_get", key, expires_seconds=expires_seconds)

    def request_upload(self, key: str, *, expires_seconds: int = 900, content_type: str = "application/octet-stream", max_size_bytes: int | None = None):
        return self._gateway.call(
            "object_storage.presigned_put",
            key,
            expires_seconds=expires_seconds,
            content_type=content_type,
            max_size_bytes=max_size_bytes,
        )


class _DebugApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def event(self, event_type: str, data: dict | None = None):
        return self._gateway.call("debug.event", event_type, dict(data or {}))

    def source_index_for_exception(self, exc: Exception):
        return self._gateway.call("debug.source_index_for_exception", exc)


class _LifecycleApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def record(self, lifecycle: str, status: str, *, idempotency_key: str = "", metadata: dict | None = None, error_message: str = ""):
        return self._gateway.call(
            "lifecycle.record",
            lifecycle,
            status,
            idempotency_key=idempotency_key,
            metadata=dict(metadata or {}),
            error_message=error_message,
        )


class _WorkersApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def enqueue(self, queue: str, task_type: str, payload: dict, idempotency_key: str | None = None, *, delay_seconds: int = 0, coalesce_key: str | None = None):
        return self._gateway.call(
            "workers.enqueue",
            queue,
            task_type,
            payload,
            idempotency_key=idempotency_key,
            delay_seconds=delay_seconds,
            **({"coalesce_key": coalesce_key} if coalesce_key is not None else {}),
        )

    def register_handler(self, task_type: str, handler, timeout_seconds: int | None = None):
        return self._gateway.call(
            "workers.register_handler",
            task_type,
            handler,
            timeout_seconds=timeout_seconds,
        )

    def register_terminal_failure_handler(self, task_type: str, handler):
        return self._gateway.call(
            "workers.register_terminal_failure_handler",
            task_type,
            handler,
        )

    def unregister_handler(self, task_type: str):
        return self._gateway.call("workers.unregister_handler", task_type)

    def list_handlers(self):
        return self._gateway.call("workers.list_handlers")


class _TelemetryApi:
    """本插件声明的高频指标流写入与受控查询。

    宿主自动绑定 plugin_id 与调用权限，插件无法写入他人命名空间。
    """

    def __init__(self, gateway):
        self._gateway = gateway

    def write_metrics(self, stream: str, samples, *, project_id: str = ""):
        """把不可变指标样本写入已声明流。"""
        return self._gateway.call(
            "telemetry.write_metrics",
            str(stream or ""),
            tuple(samples or ()),
            project_id=str(project_id or ""),
        )

    def query(self, super_table: str, *, filters=(), time_range=None, aggregation=None, actor_context=None):
        """按 manifest 白名单查询时序超级表。"""
        return self._gateway.call(
            "telemetry.query",
            str(super_table or ""),
            tuple(filters or ()),
            time_range=time_range,
            aggregation=aggregation,
            actor_context=actor_context,
        )


class _PerProcessGpuApi:
    """节点按进程加速器采样的启用、停止与配置读取。

    宿主负责节点访问范围校验、下发签名动作与审计；插件只提交采样参数，
    不能提高节点侧上限，也拿不到进程环境或命令行。
    """

    def __init__(self, gateway):
        self._gateway = gateway

    def enable(
        self,
        actor_context,
        node_uuid: str,
        *,
        sample_interval_seconds: int = 5,
        batch_seconds: int = 30,
        max_samples_per_batch: int = 60,
    ):
        """启用节点的按进程加速器采样。"""
        return self._gateway.call(
            "gpu_process.enable",
            actor_context,
            str(node_uuid or ""),
            sample_interval_seconds=int(sample_interval_seconds),
            batch_seconds=int(batch_seconds),
            max_samples_per_batch=int(max_samples_per_batch),
        )

    def disable(self, actor_context, node_uuid: str):
        """停止节点的按进程加速器采样。"""
        return self._gateway.call(
            "gpu_process.disable",
            actor_context,
            str(node_uuid or ""),
        )

    def configure(self, actor_context, node_uuid: str, config):
        """改写节点的按进程加速器采样配置。"""
        return self._gateway.call(
            "gpu_process.configure",
            actor_context,
            str(node_uuid or ""),
            config,
        )

    def get_config(self, actor_context, node_uuid: str):
        """读取节点的按进程加速器采样配置。"""
        return self._gateway.call(
            "gpu_process.read",
            actor_context,
            str(node_uuid or ""),
        )


class _SchedulerApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def list_jobs(self):
        return self._gateway.call("scheduler.list_jobs")

    def register_job(self, spec):
        return self._gateway.call("scheduler.register_job", spec)

    def unregister_job(self, job_id: str):
        return self._gateway.call("scheduler.unregister_job", job_id)


class _ContainerImagesApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def list_ready(
        self,
        *,
        search: str = "",
        architecture: str = "",
        limit: int = 100,
    ) -> tuple[ContainerImageSummary, ...]:
        return self._gateway.call(
            "container_images.list_ready",
            search,
            architecture,
            limit,
        )


class _AuthApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def issue_tokens(self, user_id: int, username: str):
        return self._gateway.call("auth.issue_tokens", user_id, username)

    def has_two_factor(self, user_id: int):
        return self._gateway.call("auth.has_two_factor", user_id)

    def two_factor_state(self, user_id: int, purpose: str = "login"):
        return self._gateway.call("auth.two_factor_state", user_id, purpose)

    def verify_two_factor(self, user_id: int, code: str, purpose: str = "login", method: str = "totp"):
        return self._gateway.call("auth.verify_two_factor", user_id, code, purpose, method)


class _GroupsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def get(self, group_id: str):
        return self._gateway.call("groups.get", group_id)

    def list(self, **kwargs):
        return self._gateway.call("groups.list", **kwargs)

    def nodes(self, group_id: str):
        return self._gateway.call("groups.nodes", group_id)


class _ArtifactsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def request_upload(self, actor_context, node_uuid: str, local_path: str, namespace_key: str, **kwargs):
        return self._gateway.call("artifacts.request_upload", actor_context, node_uuid, local_path, namespace_key, **kwargs)

    def get_upload_status(self, request_id: str, requesting_user_id: int):
        return self._gateway.call("artifacts.get_upload_status", request_id, requesting_user_id)


class _PackagesApi:
    """pip 依赖能力：wheelhouse 构建与中央代理预热（声明 package.install 的插件专用）。"""

    def __init__(self, gateway):
        self._gateway = gateway

    def build_wheelhouse(self, **kwargs):
        """构建离线 wheelhouse（既有契约：本地离线目录模式保留）。"""
        return self._gateway.call("packages.build_wheelhouse", **kwargs)

    def preheat(self, **kwargs):
        """创建预热任务（异步返回 job_id；幂等键由调用方提供）。"""
        return self._gateway.call("packages.preheat", **kwargs)

    def preheat_status(self, job_id: str, **kwargs):
        """查询预热任务详情与逐文件进度。"""
        return self._gateway.call("packages.preheat_status", job_id, **kwargs)

    def preheat_cancel(self, job_id: str, **kwargs):
        """请求取消预热任务（幂等；终态拒绝）。"""
        return self._gateway.call("packages.preheat_cancel", job_id, **kwargs)

    def lock_artifact(self, artifact_id: str, **kwargs):
        """锁定缓存文件（锁定期间免于自动清理）。"""
        return self._gateway.call("packages.lock_artifact", artifact_id, **kwargs)

    def unlock_artifact(self, artifact_id: str, **kwargs):
        """解除自己持有的锁。"""
        return self._gateway.call("packages.unlock_artifact", artifact_id, **kwargs)


class _SecretsApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def store_many(self, namespace: str, key: str, items: tuple, *, expires_at=None):
        return self._gateway.call('secrets.store_many', namespace, key, items, expires_at=expires_at)

    def resolve_many(self, namespace: str, key: str, keys: tuple[str, ...]):
        return self._gateway.call('secrets.resolve_many', namespace, key, keys)

    def delete_many(self, namespace: str, key: str, keys: tuple[str, ...]):
        return self._gateway.call('secrets.delete_many', namespace, key, keys)

    def store(
        self,
        namespace: str,
        key: str,
        value: str,
        *,
        metadata: dict | None = None,
        expires_at=None,
    ):
        return self._gateway.call(
            "secrets.store",
            namespace,
            key,
            value,
            metadata={} if metadata is None else metadata,
            expires_at=expires_at,
        )

    def claim(
        self,
        namespace: str,
        key: str,
        value: str,
        claim_token: str,
        *,
        metadata: dict | None = None,
        expires_at=None,
        allow_reclaim: bool = True,
    ):
        """认领密钥，可禁止已撤销位置重新激活。"""
        return self._gateway.call(
            "secrets.claim",
            namespace,
            key,
            value,
            claim_token,
            metadata={} if metadata is None else metadata,
            expires_at=expires_at,
            allow_reclaim=allow_reclaim,
        )

    def describe(self, namespace: str, key: str):
        return self._gateway.call("secrets.describe", namespace, key)

    def resolve(self, namespace: str, key: str):
        return self._gateway.call("secrets.resolve", namespace, key)

    def delete(self, namespace: str, key: str):
        return self._gateway.call("secrets.delete", namespace, key)

    def delete_claim(
        self,
        namespace: str,
        key: str,
        claim_token: str,
        claim_id: str,
        claim_generation: int,
    ):
        return self._gateway.call(
            "secrets.delete_claim",
            namespace,
            key,
            claim_token,
            claim_id,
            claim_generation,
        )


class _LogApi:
    def __init__(self, gateway):
        self._gateway = gateway

    def debug(self, message: str, **fields):
        return self._gateway.call("log.debug", message, fields)

    def info(self, message: str, **fields):
        return self._gateway.call("log.info", message, fields)

    def warning(self, message: str, **fields):
        return self._gateway.call("log.warning", message, fields)

    def error(self, message: str, **fields):
        return self._gateway.call("log.error", message, fields)

    def exception(self, message: str, **fields):
        return self._gateway.call("log.exception", message, fields)


class _OpsApi:
    """提供 ctx.ops 接口，将宿主操作委托到 gateway。

    这些方法供插件 SDK 的 host_* 方法调用，实际实现由宿主 gateway 提供。
    如果 gateway 未注册对应能力，返回 None 并记录警告。
    """

    def __init__(self, gateway):
        self._gateway = gateway

    def _call(self, op: str, *args, **kwargs):
        return self._gateway.call(f"ops.{op}", *args, **kwargs)

    def execute_cluster_command(self, group_id: str, shell: str, base_path: str = "/", user_id: int | None = None):
        return self._call("execute_cluster_command", group_id, shell, base_path, user_id)

    def execute_command(self, actor_context, group_id: int, shell: str, base_path: str = ""):
        return self._call("execute_command", actor_context, group_id, shell, base_path)

    def get_command_result(self, actor_context, task_uuid: str, max_lines: int = 100):
        return self._call("get_command_result", actor_context, task_uuid, max_lines)

    def list_command_history(self, actor_context, group_id: int | None = None, limit: int = 20):
        return self._call("list_command_history", actor_context, group_id, limit)

    def create_node(self, actor_context, **kwargs):
        return self._call("create_node", actor_context, **kwargs)

    def update_node(self, actor_context, **kwargs):
        return self._call("update_node", actor_context, **kwargs)

    def set_node_auth_restrictions(self, actor_context, node_uuid: str, auth_restrictions: dict):
        return self._call("set_node_auth_restrictions", actor_context, node_uuid, auth_restrictions)

    def reset_node_token(self, actor_context, node_uuid: str):
        return self._call("reset_node_token", actor_context, node_uuid)

    def delete_node(self, actor_context, node_uuid: str):
        return self._call("delete_node", actor_context, node_uuid)

    def create_file_distribution(self, actor_context, group_id: int, object_name: str, remote_path: str):
        return self._call("create_file_distribution", actor_context, group_id, object_name, remote_path)

    def distribute_artifact(self, actor_context, artifact: dict, remote_path: str, **kwargs):
        return self._call("distribute_artifact", actor_context, artifact, remote_path, **kwargs)

    def dispatch_node_file_action(self, actor_context, node_uuid: str, operation: str, payload: dict):
        return self._call("dispatch_node_file_action", actor_context, node_uuid, operation, payload)

    def dispatch_docker_action(self, actor_context, node_uuid: str, resource: str, operation: str, payload: dict):
        return self._call("dispatch_docker_action", actor_context, node_uuid, resource, operation, payload)

    def dispatch_node_action(self, actor_context, node_uuid: str, action: str, payload: dict):
        return self._call("dispatch_node_action", actor_context, node_uuid, action, payload)

    def get_node_operation_result(self, actor_context, request_id: str):
        return self._call("get_node_operation_result", actor_context, request_id)

    def complete_node_operation(self, actor_context, request_id: str, status: str, result: dict, error: str = ""):
        """完成当前插件此前派发的节点 operation。"""
        return self._call("complete_node_operation", actor_context, request_id, status, result, error)


class _HelpApi:
    """提供权限感知的系统与插件帮助检索。"""

    def __init__(self, gateway):
        self._gateway = gateway

    def search(
        self,
        user_id: int,
        query: str,
        *,
        language: str = "zh-CN",
        limit: int = 5,
    ):
        """按最终用户权限检索已注册帮助文档。"""

        return self._gateway.call(
            "help.search",
            int(user_id),
            str(query),
            language=str(language),
            limit=int(limit),
        )


class _HostProcessApi:
    """宿主侧受控子进程托管接口（需要 ``host.process.managed`` 权限）。"""

    def __init__(self, gateway):
        self._gateway = gateway

    def register_runtime(self, request):
        """注册并校验运行时包（tar.gz + manifest.json）。"""
        return self._gateway.call("host.process.managed.register_runtime", request)

    def list_runtimes(self, *, name: str = ""):
        """列出本插件已注册的运行时包。"""
        return self._gateway.call("host.process.managed.list_runtimes", {"name": name})

    def start(self, request):
        """声明或启动托管子进程（只写期望状态，由 worker supervisor 协调）。"""
        return self._gateway.call("host.process.managed.start", request)

    def stop(self, process_name: str):
        """停止指定的托管子进程。"""
        return self._gateway.call("host.process.managed.stop", {"process_name": process_name})

    def restart(self, process_name: str):
        """重启指定的托管子进程。"""
        return self._gateway.call("host.process.managed.restart", {"process_name": process_name})

    def status(self, process_name: str):
        """查询托管子进程期望状态与实时状态。"""
        return self._gateway.call("host.process.managed.status", {"process_name": process_name})

    def list(self, *, runtime_name: str = ""):
        """列出本插件全部托管子进程。"""
        return self._gateway.call("host.process.managed.list", {"runtime_name": runtime_name})

    def logs(self, process_name: str, *, stream: str = "all", tail_lines: int = 100):
        """读取托管子进程的有界 stdout/stderr 日志尾部。"""
        return self._gateway.call(
            "host.process.managed.logs",
            {"process_name": process_name, "stream": stream, "tail_lines": int(tail_lines)},
        )

    def remove(self, process_name: str):
        """移除已停止的托管子进程声明。"""
        return self._gateway.call("host.process.managed.remove", {"process_name": process_name})

    def loopback_tcp_exchange(self, request):
        """向本机回环 TCP 端口顺序发送命令并读取单行或块状响应。"""
        return self._gateway.call("host.process.managed.loopback_tcp_exchange", request)

    def exec_once(self, request):
        """在宿主侧受控执行一次已校验运行时包内的可执行文件。"""
        return self._gateway.call("host.process.managed.exec_once", request)

    def send_wol(self, request):
        """在宿主侧发送标准 102 字节网络唤醒 UDP 魔术包。"""
        return self._gateway.call("host.process.managed.send_wol", request)

    def ipmi_power(self, request):
        """在宿主 worker 路径执行受控 IPMI 电源状态查询或开机操作。"""
        return self._gateway.call("host.process.managed.ipmi_power", request)


class _GitPushApi:
    """宿主 Git 推送数据面的 Grant 接口（需要 ``host.git.push`` 权限）。"""

    def __init__(self, gateway) -> None:
        self._gateway = gateway

    def issue(self, request: GitPushIssueRequest) -> dict[str, object]:
        """签发绑定插件、最终用户与仓库路径的短期推送 Token。"""
        return self._gateway.call("host.git.push.issue", request)

    def status(self, request: GitPushStatusRequest) -> dict[str, object]:
        """查询某仓库的推送状态与成功回执。"""
        return self._gateway.call("host.git.push.status", request)


class _SftpApi:
    """宿主托管 SFTPGo 的临时上传凭据接口（需要 ``host.sftp.upload`` 权限）。"""

    def __init__(self, gateway) -> None:
        self._gateway = gateway

    def issue_upload(self, request: SftpUploadIssueRequest):
        """为插件对象前缀签发短期 SFTP 上传凭据。"""
        return self._gateway.call("host.sftp.upload.issue", request)

    def revoke_upload(self, request: SftpUploadRevokeRequest):
        """按插件对象前缀吊销当前活跃 SFTP 凭据。"""
        return self._gateway.call("host.sftp.upload.revoke", request)

    def status(self, request: SftpUploadStatusRequest):
        """查询宿主 SFTP 能力状态（可用性、公网端口与原因码）。"""
        return self._gateway.call("host.sftp.upload.status", request)


@dataclass(eq=False)
class PluginContext:
    """Stable SDK facade. The injected gateway is an implementation detail."""

    plugin_id: str
    _gateway: InitVar[Any] = field(repr=False)

    def __post_init__(self, gateway: Any):
        _CONTEXT_GATEWAYS[self] = gateway
        self.settings = _SettingsApi(gateway)
        self.permissions = _PermissionsApi(gateway)
        self.capabilities = _CapabilitiesApi(gateway)
        self.errors = _ErrorsApi()
        self.network = _NetworkApi(gateway)
        self.probe = _ProbeApi(gateway)
        self.telemetry = _TelemetryApi(gateway)
        self.gpu_process = _PerProcessGpuApi(gateway)
        self.plugins = _PluginsApi(gateway)
        self.scm = _ScmApi(gateway)
        self.runners = _RunnersApi(gateway)
        self.events = _EventsApi(gateway)
        self.audit = _AuditApi(gateway)
        self.http = _HttpApi(gateway)
        self.storage = _StorageApi(gateway)
        self.resources = _ResourcesApi(gateway)
        self.temp_storage = _PluginTempStorageApi(gateway)
        self.object_storage = _ObjectStorageApi(gateway)
        self.smtp = SmtpClient(gateway)
        self.scheduler = _SchedulerApi(gateway)
        self.users = UsersClient(gateway)
        self.container_images = _ContainerImagesApi(gateway)
        self.auth = _AuthApi(gateway)
        from src.plugin_sdk.system.authz import AuthzClient
        self.authz = AuthzClient(gateway)
        self.realtime = _RealtimeApi(gateway)
        self.stream = _StreamApi(gateway)
        self.pagination = _PaginationApi()
        self.user_preferences = _UserPreferencesApi(gateway)
        self.tasks = _TasksApi(gateway)
        self.workers = _WorkersApi(gateway)
        self.cache = CacheClient(gateway)
        self.nodes = NodesClient(gateway)
        self.groups = _GroupsApi(gateway)
        self.packages = _PackagesApi(gateway)
        self.command = _CommandApi(gateway)
        self.artifacts = _ArtifactsApi(gateway)
        self.webhooks = _WebhooksApi(gateway)
        self.messages = _MessagesApi(gateway)
        self.notifications = _NotificationsApi(gateway)
        self.secrets = _SecretsApi(gateway)
        self.files = _FilesApi(gateway)
        self.debug = _DebugApi(gateway)
        self.lifecycle = _LifecycleApi(gateway)
        self.log = _LogApi(gateway)
        self.ops = _OpsApi(gateway)
        self.help = _HelpApi(gateway)
        self.host_process = _HostProcessApi(gateway)
        self.sftp = _SftpApi(gateway)
        self.git_push = _GitPushApi(gateway)
        self.plugin_dir = str(gateway.plugin_dir or "")
        self.data = DataClient(gateway)
        from src.plugin_sdk.system.approval_execution import ApprovalExecutionClient
        self.approval_execution = ApprovalExecutionClient(gateway)
        from src.plugin_sdk.services.business_approval import BusinessApprovalClient
        # 插件自有业务审批的 Guard 入口（plugin:<id>/<kind> 类型）。
        self.business_approval = BusinessApprovalClient()
        self.node_install = NodeInstallClient(gateway)
        from src.plugin_sdk.system.node_maintenance import NodeMaintenanceClient
        from src.plugin_sdk.system.node_system_operations import NodeSystemOperationClient
        self.node_maintenance = NodeMaintenanceClient(gateway)
        self.node_system_operations = NodeSystemOperationClient(gateway)
        from src.plugin_sdk.system.node_system_management import NodeSystemManagementClient
        self.node_system_management = NodeSystemManagementClient(gateway)
        from src.plugin_sdk.system.llm_relay import LLMRelayTicketClient
        self.llm_relay = LLMRelayTicketClient(gateway)
        from src.plugin_sdk.system.llm_generate import LLMGenerateClient
        # 宿主内插件生成单轮短文本的中性入口（标题/摘要/命名建议）。
        self.llm = LLMGenerateClient(gateway)
        from src.plugin_sdk.system.agent_tools import AgentToolClient
        # 插件向宿主 Agent 贡献工具模块的唯一入口（取代旧插件间 plugin_api）。
        self.agent_tools = AgentToolClient(gateway)

    def _bound_gateway(self) -> Any:
        return _CONTEXT_GATEWAYS[self]

    @property
    def is_api_v2(self) -> bool:
        return _is_api_v2_gateway(self._bound_gateway())

    def call_capability(self, operation: str, *args: object) -> object:
        return self._bound_gateway().call(operation, *args)

    # 便捷工具方法 — 委托给 helpers 模块，无需 gateway

    @staticmethod
    def db_paginator(queryset, request, *, default_size: int = 20, max_size: int = 100):
        """分页快捷方法 — 委托给 :func:`helpers.paginate_queryset`。"""
        from src.plugin_sdk.helpers import paginate_queryset
        return paginate_queryset(queryset, request, default_size=default_size, max_size=max_size)

    @staticmethod
    def param_validator(request, schema: dict):
        """参数校验快捷方法 — 委托给 :func:`helpers.validate_params`。"""
        from src.plugin_sdk.helpers import validate_params
        return validate_params(request, schema)

    def has_permission(self, permission: str) -> bool:
        gateway = self._bound_gateway()
        try:
            if gateway.has_permission(permission):
                return True
        except AttributeError:
            pass
        try:
            permissions = gateway.permissions
        except AttributeError:
            return False
        if isinstance(permissions, str):
            permissions = [permissions]
        try:
            values = [str(item) for item in permissions]
        except TypeError:
            return False
        if "*" in values or permission in values:
            return True
        return any(item.endswith(".*") and permission.startswith(item[:-1]) for item in values)

    @property
    def explicit_permissions(self) -> frozenset[str]:
        gateway = self._bound_gateway()
        try:
            values = gateway.permissions
        except AttributeError:
            return frozenset()
        if isinstance(values, str):
            return frozenset({values})
        try:
            return frozenset(str(item) for item in values)
        except TypeError:
            return frozenset()

    def register_screen_hook(self, hook_type: str, config: object) -> None:
        """向数据大屏注册 Hook（需要 ``screen.hook`` 及按类型的细粒度权限）。

        ``hook_type`` 取值与宿主大屏契约一致：``transform_data`` /
        ``inject_panel`` / ``inject_stat``。权限门由宿主按精确权限判定，
        插件仅负责声明与注册；宿主在插件卸载/禁用时统一反注册。
        """
        return self._bound_gateway().call("screen.hook.register", hook_type, config)
