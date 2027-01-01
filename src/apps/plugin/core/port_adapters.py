"""
Port Adapters — 插件能力接口的具体实现

连接 Port Protocol 到系统内部实现（ORM、Redis、TDengine 等）。
"""
from __future__ import annotations

from src.plugin_sdk.optional_member import has_optional_member, read_optional_member
import asyncio
import base64
import datetime
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import posixpath
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, IO, Iterator, List, Optional, Protocol, TYPE_CHECKING

if TYPE_CHECKING:
    from src.apps.plugin.ports.secrets import SecretClaimReference, SecretClaimRequest, SecretLookupRequest

from django.core.cache import cache
from django.conf import settings

from src.util.cache_keys import (
    CACHE_PREFIX_LOCAL_SERVICE_REGISTRY,
    CACHE_TTL_LOCAL_SERVICE_REGISTRY,
)

from src.apps.node_manager.rpc import (
    default_docker_rpc,
    default_file_rpc,
    default_plugin_rpc,
    default_process_rpc,
)
from src.apps.plugin.ports.artifact import ArtifactUploadHandle, ArtifactUploadResult
from src.apps.plugin.ports.command import (
    ActorContext,
    CommandActor,
    CommandHandle,
    CommandOutputChunk,
    CommandResult,
    SystemActorContext,
)
from src.apps.plugin.ports.per_process_gpu import PerProcessGpuConfig, PerProcessGpuEnableSpec
from src.apps.plugin.ports.local_service import (
    LocalServiceHandle,
    LocalServiceHttpResponse,
    LocalServiceStartSpec,
)
from src.apps.plugin.ports.node_service import NodeServiceHttpResponse, NodeServiceTarget
from src.apps.plugin.ports.scheduler import CronSchedule, IntervalSchedule, SchedulerJobSpec
from src.apps.plugin.ports.storage import (
    ComposeSourceSpec,
    ObjectMetadata,
    ObjectListPage,
    PresignedPutResult,
    PresignedPutSpec,
    StorageQuotaConfig,
    StorageQuotaExceededError,
    TemporaryCredentialsResult,
    build_plugin_namespace,
)
from src.apps.plugin.ports.telemetry import (
    TelemetryAccessDenied,
    TelemetryAccessSpec,
    TelemetryAggregation,
    TelemetryFilter,
    TelemetryRow,
    TelemetryTimeRange,
    TelemetryMetricSample,
    TelemetryWriteSpec,
)
from src.util.logger import Log
from src.util.cache_keys import (
    CACHE_PREFIX_NODE_SERVICE_ENDPOINT,
    CACHE_PREFIX_PLUGIN_ARTIFACT_UPLOAD,
    CACHE_PREFIX_PLUGIN_ARTIFACT_VERIFY_LOCK,
    CACHE_TTL_PLUGIN_ARTIFACT_UPLOAD,
)
from src.util.datetime_utils import parse_datetime_as_aware
from src.plugin_sdk.node_service import NodeTcpRelayHandle


class ContainerImageCatalogPortAdapter:
    """宿主已发布容器镜像的只读目录端口。"""

    def list_ready(
        self,
        *,
        search: str = "",
        architecture: str = "",
        limit: int = 100,
    ):
        """列出已就绪的宿主容器镜像（可按名称与架构过滤）。"""
        from src.apps.container_image.services.catalog import list_ready_container_images

        return list_ready_container_images(
            search=search,
            architecture=architecture,
            limit=limit,
        )


class NodePortAdapter:
    """NodePort 实现"""

    @staticmethod
    def _node_base_info(node):
        """返回节点的 node_baseinfo 关联对象。"""
        return node.node_baseinfo

    def list(self, online_only: bool = False):
        """列出全部节点摘要；``online_only`` 时仅返回在线节点。"""
        from src.apps.node_manager.models import Node
        from src.apps.node_manager.services.online_state import is_node_online
        nodes = Node.objects.select_related('group', 'node_baseinfo').all()
        from src.apps.plugin.ports.node import NodeSummary
        result = []
        for n in nodes:
            base_info = self._node_base_info(n)
            online = is_node_online(
                str(n.uuid),
                persisted_online=bool(base_info.online),
            )
            result.append(
                NodeSummary(
                    uuid=str(n.uuid),
                    name=n.name,
                    ip=str(base_info.hostname or ""),
                    online=online,
                    group_name=n.group.name if n.group else "",
                    protocol_version=int(n.protocol_version or 1),
                    capabilities=tuple(
                        str(item)
                        for item in (n.capabilities or ())
                        if str(item).strip()
                    ),
                    safe_flags=dict(n.safe_flags or {}),
                )
            )
        if online_only:
            return [item for item in result if item.online]
        return result

    def get(self, uuid: str):
        """按 UUID 返回节点详情；节点不存在时返回 ``None``。"""
        from src.apps.node_manager.models import Node
        from src.apps.node_manager.services.online_state import is_node_online
        from src.apps.plugin.ports.node import NodeDetail
        try:
            n = Node.objects.select_related('group', 'node_baseinfo').get(uuid=uuid)
            bi = self._node_base_info(n)
            return NodeDetail(
                uuid=str(n.uuid),
                name=n.name,
                ip=str(bi.hostname or ""),
                online=is_node_online(
                    str(n.uuid),
                    persisted_online=bool(bi.online),
                ),
                os=str(bi.system or ""),
                cpu_count=int(bi.core_count or 0),
                memory_total=int(bi.memory_total or 0),
                protocol_version=int(n.protocol_version or 1),
                capabilities=tuple(
                    str(item)
                    for item in (n.capabilities or ())
                    if str(item).strip()
                ),
                safe_flags=dict(n.safe_flags or {}),
            )
        except Node.DoesNotExist:
            return None

    def get_usage(self, uuid: str):
        """读取节点实时使用率（Redis 原生 JSON / Django cache 兼容）。"""
        from src.apps.node_manager.utils.node_cache import get_node_usage
        from src.apps.plugin.ports.node import NodeUsage

        data = get_node_usage(uuid)
        if not isinstance(data, dict):
            return None

        def _num(value: object) -> float:
            """把遥测值收敛为 float；布尔或非法值归零。"""
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return 0.0
            return float(value)

        disk_io = data.get('disk_io')
        if not isinstance(disk_io, dict):
            disk_io = {}

        memory_total = 0
        try:
            from src.apps.node_manager.models import Node
            bi = Node.objects.select_related('node_baseinfo').get(uuid=uuid).node_baseinfo
            memory_total = int(bi.memory_total or 0)
        except Exception:
            memory_total = 0

        return NodeUsage(
            cpu_usage=_num(data.get('cpu_usage')),
            memory_used=int(_num(data.get('memory'))),
            memory_total=memory_total,
            swap_used=int(_num(data.get('swap'))),
            disk_io_read=int(_num(disk_io.get('read'))),
            disk_io_write=int(_num(disk_io.get('write'))),
        )

    def send_action(self, uuid: str, action: str, data: dict) -> bool:
        """通过强类型 PluginService.Invoke RPC 向节点派发插件动作。"""
        act = str(action or "").strip()
        if not act.startswith("plugin:"):
            Log.error(f"[PluginNodeActionPort] 不支持的节点动作: {act}")
            return False
        parts = act.split(":", 2)
        plugin_id = parts[1] if len(parts) > 1 else ""
        from src.apps.plugin.core.registry import PluginRegistry
        spec=PluginRegistry().get_node_action(act)
        if spec and spec.get('guarded_input') is not None:
            raise PermissionError('declared guarded input requires protected host delivery')
        try:
            res = default_plugin_rpc.invoke(
                uuid,
                plugin_id=plugin_id,
                action=act,
                payload=data or {},
            )
            return bool(res.get("ok", True))
        except Exception as e:
            Log.error(f"[PluginNodeActionPort] 发送节点动作 RPC 失败: {e}")
            return False


class CommandPortAdapter:
    """CommandPort 实现。"""

    MAX_OUTPUT_LINES = 10_000
    MAX_CAPTURE_BYTES = 64 * 1024
    HANDLE_TTL_SECONDS = 3600
    STREAM_BLOCK_MS = 1000

    def execute(self, group_id: str, command: str, timeout: int = 30) -> str:
        """向节点组派发集群命令执行任务并返回结果。"""
        from src.apps.group.commandExecution.api.execute import create_task_and_dispatch
        result = create_task_and_dispatch(group_id, command, timeout=timeout)
        return result

    @staticmethod
    def _handle_cache_key(handle_id: str) -> str:
        """构造命令句柄状态的缓存键。"""
        return f"sm:command_handle:{handle_id}"

    def _load_handle_state(self, handle_id: str) -> dict | None:
        """读取命令句柄状态；不存在或类型非法时返回 ``None``。"""
        value = cache.get(self._handle_cache_key(handle_id))
        return dict(value) if isinstance(value, dict) else None

    def _save_handle_state(self, handle_id: str, **updates) -> dict | None:
        """合并更新命令句柄状态并刷新 TTL；句柄不存在时返回 ``None``。"""
        state = self._load_handle_state(handle_id)
        if state is None:
            return None
        state.update(updates)
        cache.set(self._handle_cache_key(handle_id), state, self.HANDLE_TTL_SECONDS)
        return state

    @staticmethod
    def _normalize_actor_context(
        actor_context: CommandActor | dict,
    ) -> CommandActor:
        """校验执行身份类型；仅接受冻结的 ActorContext / SystemActorContext。"""
        if isinstance(actor_context, (ActorContext, SystemActorContext)):
            return actor_context
        raise ValueError("actor_context 必须是 ActorContext 或 SystemActorContext")

    @staticmethod
    def _check_system_actor_access(
        actor_context: SystemActorContext,
        node_uuid: str,
        *,
        plugin_id: str,
        plugin_capabilities=None,
    ) -> str:
        """校验后台系统执行身份并返回可信插件标识。

        Args:
            actor_context: 插件声明的后台系统身份。
            node_uuid: 目标节点 UUID。
            plugin_id: 宿主可信调用方插件标识（由网关注入，插件不可控）。
            plugin_capabilities: 调用方插件的权限码集合。

        Returns:
            通过校验的插件标识。

        Raises:
            PermissionError: 非后台来源、插件标识不一致或节点不可达。
        """
        from src.apps.core.authz.service import AuthorizationDenied
        from src.apps.plugin.core.invocation import trusted_plugin_invocation_identity
        from src.apps.plugin.core.resource_guard import PluginResourceGuard

        if not plugin_id:
            raise PermissionError("后台系统身份只能由宿主插件入口发起")
        if str(actor_context.plugin_id) != str(plugin_id):
            raise PermissionError("后台系统身份的插件标识与宿主可信调用方不一致")
        identity = trusted_plugin_invocation_identity(plugin_id)
        if identity.final_user_id is not None:
            raise PermissionError("后台系统身份仅限无最终用户的后台调用")
        try:
            PluginResourceGuard.authorize_node(
                plugin_id,
                node_uuid,
                "node.terminal.connect",
                plugin_capabilities=plugin_capabilities,
                background_capability="command.execute",
            )
        except AuthorizationDenied as exc:
            raise PermissionError(f"插件 {plugin_id} 无权在节点 {node_uuid} 执行后台命令") from exc
        return plugin_id

    def _check_node_access(
        self,
        actor_context: CommandActor,
        node_uuid: str,
        *,
        plugin_id: str = "",
        plugin_capabilities=None,
    ) -> None:
        """按调用来源校验节点命令访问权限。

        插件入口以宿主可信 invocation 身份为唯一权威；宿主内部直接调用
        必须查库并走资源授权服务，绝不盲信自报身份。

        Raises:
            PermissionError: 身份不可信、用户不存在或无节点权限时抛出。
        """
        from src.apps.core.authz.resource import default_resource_authz_service
        from src.apps.core.authz.service import AuthorizationDenied
        from src.apps.plugin.core.invocation import trusted_plugin_invocation_identity
        from src.apps.plugin.core.resource_guard import PluginResourceGuard
        from src.apps.user_manager.models import User

        # 后台系统身份：无最终用户，因此不能、也不需要伪造 user_id。
        if isinstance(actor_context, SystemActorContext):
            self._check_system_actor_access(
                actor_context,
                node_uuid,
                plugin_id=plugin_id,
                plugin_capabilities=plugin_capabilities,
            )
            return

        # 插件调用必须以宿主可信 invocation 身份为唯一权威，禁止插件自报/伪造其他 user_id
        if plugin_id:
            identity = trusted_plugin_invocation_identity(plugin_id)
            trusted_uid = identity.final_user_id
            if trusted_uid is not None:
                if actor_context.user_id is not None and int(actor_context.user_id) != int(trusted_uid):
                    raise PermissionError("actor_context.user_id 与宿主可信身份不一致，拒绝执行")
            else:
                if actor_context.user_id is not None:
                    raise PermissionError("无用户身份上下文的插件调用禁止指定 actor_context.user_id")
            try:
                PluginResourceGuard.authorize_node(
                    plugin_id,
                    node_uuid,
                    "node.terminal.connect",
                    plugin_capabilities=plugin_capabilities,
                    background_capability="command.execute",
                )
            except AuthorizationDenied as exc:
                raise PermissionError(f"用户无权在节点 {node_uuid} 执行命令") from exc
            return

        # 宿主内部直接调用（非插件入口）：必须查 DB + ResourceAuthzService，绝不盲信自报 is_superuser / allowed_nodes
        if actor_context.user_id is not None:
            user = User.objects.filter(id=int(actor_context.user_id), disable=False).first()
            if user is None:
                raise PermissionError(f"用户不存在或已禁用: {actor_context.user_id}")
            if default_resource_authz_service.can_node(user, node_uuid, "node.terminal.connect"):
                return
            raise PermissionError(f"用户无权在节点 {node_uuid} 执行命令")

        raise PermissionError(f"actor 无权访问节点: {node_uuid}")

    @staticmethod
    def _node_supports_command(node) -> bool:
        """判断节点是否声明单节点命令能力且 execute_command 安全开关开启。"""
        capabilities = {
            str(item).strip()
            for item in (node.capabilities or ())
            if str(item).strip()
        }
        safe_flags = node.safe_flags or {}
        return (
            "node:exec_shell_single" in capabilities
            and isinstance(safe_flags, dict)
            and safe_flags.get("execute_command") is True
        )

    def _check_node_command_support(self, node_uuid: str) -> None:
        """校验节点存在且启用通用单节点命令能力。

        Raises:
            ValueError: 节点不存在时抛出。
            PermissionError: 节点未启用命令能力时抛出。
        """
        from src.apps.node_manager.models import Node

        node = Node.objects.only("capabilities", "safe_flags").filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError(f"节点不存在: {node_uuid}")
        if not self._node_supports_command(node):
            raise PermissionError(
                f"节点未启用通用单节点命令能力: {node_uuid}"
            )

    @staticmethod
    def _shell_digest(shell: str) -> str:
        """计算 shell 命令的 SHA-256 摘要（审计与句柄防篡改用）。"""
        return hashlib.sha256(shell.encode("utf-8")).hexdigest()

    @staticmethod
    def _append_text(existing: str, chunk: str, limit_bytes: int) -> str:
        """拼接输出文本并按字节上限保留尾部内容。"""
        combined = (existing or "") + (chunk or "")
        encoded = combined.encode("utf-8", errors="replace")
        if len(encoded) <= limit_bytes:
            return combined
        return encoded[-limit_bytes:].decode("utf-8", errors="replace")

    def execute_on_node(
        self,
        actor_context: CommandActor,
        node_uuid: str,
        shell: str,
        **kwargs,
    ) -> CommandHandle:
        """在节点上异步执行 shell 命令并返回命令句柄。

        Args:
            actor_context: 调用方执行身份（用户或后台系统）。
            node_uuid: 目标节点 UUID。
            shell: 待执行命令。
            **kwargs: timeout_seconds / base_path / capture_stdout 等可选项。

        Returns:
            含 handle_id 的命令句柄。

        Raises:
            ValueError: 必填参数缺失或取值越界时抛出。
            PermissionError: 节点访问或命令能力校验失败时抛出。
        """
        actor = self._normalize_actor_context(actor_context)
        node_uuid = str(node_uuid or "").strip()
        shell = str(shell or "").strip()
        if not node_uuid:
            raise ValueError("node_uuid 必填")
        if not shell:
            raise ValueError("shell 必填")
        plugin_id = str(kwargs.pop("_plugin_id", "") or "").strip()
        plugin_capabilities = kwargs.pop("_plugin_capabilities", None)
        self._check_node_access(
            actor,
            node_uuid,
            plugin_id=plugin_id,
            plugin_capabilities=plugin_capabilities,
        )
        self._check_node_command_support(node_uuid)

        timeout_value = kwargs.get("timeout_seconds", 30)
        timeout_seconds = int(timeout_value)
        if timeout_seconds < 1 or timeout_seconds > 3600:
            raise ValueError("timeout_seconds 必须在 1..3600")
        base_path = str(kwargs.get("base_path") or "/")
        capture_stdout = bool(kwargs.get("capture_stdout", True))
        max_output_lines = int(kwargs.get("max_output_lines") or self.MAX_OUTPUT_LINES)
        if max_output_lines < 1:
            raise ValueError("max_output_lines 必须是正整数")

        request_id = str(uuid.uuid4())
        started_at = int(time.time())
        # owner_ref 用 "user:<id>" / "plugin:<id>" 表达句柄归属，让无用户的后台
        # 调用也有可校验的归属，而不是共享一个伪造的 user_id。
        # handle_id 本身为 UUID，已具备不可猜测性，owner 校验在此基础上额外阻断越权读取。
        state = {
            "handle_id": request_id,
            "node_uuid": node_uuid,
            "owner_ref": actor.owner_ref,
            "owner_user_id": (
                int(actor.user_id) if isinstance(actor, ActorContext) else None
            ),
            "started_at": started_at,
            "status": "running",
            "exit_code": None,
            "finished_at": None,
            "truncated": False,
            "stdout": "",
            "stderr": "",
            "error": "",
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "capture_stdout": capture_stdout,
            "timeout_seconds": timeout_seconds,
            "base_path": base_path,
            "max_output_lines": max_output_lines,
            "shell_digest": self._shell_digest(shell),
        }
        cache.set(self._handle_cache_key(request_id), state, self.HANDLE_TTL_SECONDS)

        audit_content = (
            f"handle_id={request_id} node_uuid={node_uuid} "
            f"shell_digest={state['shell_digest']} timeout_seconds={timeout_seconds} "
            f"base_path={base_path} capture_stdout={capture_stdout} "
            f"max_output_lines={max_output_lines} actor_ref={actor.owner_ref}"
        )
        try:
            if isinstance(actor, ActorContext):
                write_registered_audit(
                    actor=actor.user_id,
                    action_id="plugin.command.execute_node",
                    content=audit_content,
                )
            else:
                write_registered_audit(
                    actor=None,
                    action_id="plugin.command.execute_node_background",
                    content=audit_content,
                    payload={
                        "plugin_id": actor.plugin_id,
                        "actor_ref": actor.owner_ref,
                        "reason": actor.reason,
                        "handle_id": request_id,
                        "node_uuid": node_uuid,
                        "shell_digest": state["shell_digest"],
                    },
                )
        except Exception as exc:
            Log.warning(f"[PluginCommandPort] 写入节点命令审计失败 handle_id={request_id}: {exc}")

        from src.apps.workers.task_queue import TaskQueue

        TaskQueue.enqueue(
            "default",
            "node_manager.exec_shell_single",
            {
                "request_id": request_id,
                "node_uuid": node_uuid,
                "shell": shell,
                "base_path": base_path,
                "timeout_seconds": timeout_seconds,
                "capture_stdout": capture_stdout,
                "max_output_lines": max_output_lines,
                "actor_user_id": (
                    actor.user_id if isinstance(actor, ActorContext) else None
                ),
            },
        )
        return CommandHandle(
            handle_id=request_id,
            node_uuid=node_uuid,
            started_at=started_at,
            status="running",
        )

    @staticmethod
    def _owner_ref_of_state(state: dict) -> str | None:
        """返回句柄记录里的归属引用（兼容只有 ``owner_user_id`` 的旧状态）。

        Args:
            state: 句柄状态字典。

        Returns:
            归属引用；无任何归属信息时返回 None。
        """
        stored = state.get("owner_ref")
        if isinstance(stored, str) and stored.strip():
            return stored
        legacy = state.get("owner_user_id")
        if legacy is None:
            return None
        return f"user:{int(legacy)}"

    @classmethod
    def _owner_matches(
        cls,
        state: dict,
        owner_user_id: int | None,
        owner: CommandActor | None,
    ) -> bool:
        """校验句柄归属。

        Args:
            state: 句柄状态字典。
            owner_user_id: 调用方用户 ID（旧参数，仅比对用户归属）。
            owner: 调用方执行身份（用户或后台系统身份），优先于 ``owner_user_id``。

        Returns:
            通过校验返回 True。
        """
        if owner is not None:
            return cls._owner_ref_of_state(state) == owner.owner_ref
        if owner_user_id is not None:
            stored_owner = state.get("owner_user_id")
            return stored_owner is not None and int(stored_owner) == int(owner_user_id)
        return True

    def get_command_handle(
        self,
        handle_id: str,
        owner_user_id: int | None = None,
        *,
        owner: CommandActor | None = None,
    ) -> CommandResult | None:
        """根据 handle_id 读取命令结果。

        Args:
            handle_id: 命令句柄 ID（由 ``execute_on_node`` 返回）。
            owner_user_id: 调用方用户 ID。非 None 时与句柄中记录的 owner 校验，
                不匹配返回 None，防止越权读取其它用户的命令状态。
            owner: 调用方执行身份；后台（无用户）调用靠它校验收割归属。

        Returns:
            命令结果对象；句柄不存在或归属不匹配时返回 None。
        """
        handle_id = str(handle_id or "").strip()
        if not handle_id:
            return None
        state = self._load_handle_state(handle_id)
        if state is None:
            return None
        if not self._owner_matches(state, owner_user_id, owner):
            return None
        return CommandResult(
            handle_id=str(state.get("handle_id") or handle_id),
            node_uuid=str(state.get("node_uuid") or ""),
            started_at=int(state.get("started_at") or 0),
            exit_code=state.get("exit_code"),
            finished_at=state.get("finished_at"),
            truncated=bool(state.get("truncated", False)),
            stdout=str(state.get("stdout") or ""),
            stderr=str(state.get("stderr") or ""),
            status=str(state.get("status") or "running"),
            error=str(state.get("error") or ""),
        )

    def _stream_key(self, handle_id: str) -> str:
        """构造命令输出 Redis Stream 的键。"""
        from src.apps.core.realtime.pending_result import STREAM_PREFIX
        return f"{STREAM_PREFIX}{handle_id}"

    def _read_stream_batch(self, handle_id: str, last_id: str) -> list[tuple[str, dict]]:
        """从输出 Stream 读取一批事件；Redis 不可用时返回空列表。"""
        try:
            from src.apps.core.realtime.pending_result import get_redis_client
            client = get_redis_client(write=False)
        except Exception:
            return []
        try:
            result = client.xread({self._stream_key(handle_id): last_id}, count=64, block=self.STREAM_BLOCK_MS)
        except Exception:
            return []
        if not result:
            return []
        _, messages = result[0]
        batch: list[tuple[str, dict]] = []
        for msg_id, fields in messages:
            payload = fields.get("data") or fields.get(b"data")
            if isinstance(payload, bytes):
                payload = payload.decode("utf-8", errors="replace")
            if not isinstance(payload, str):
                continue
            try:
                event = json.loads(payload)
            except Exception:
                continue
            batch.append((str(msg_id), event))
        return batch

    @staticmethod
    def _event_to_chunk(handle_id: str, event: dict) -> CommandOutputChunk | None:
        """把 Stream 事件转换为输出分块；非法或非输出事件返回 ``None``。"""
        if not isinstance(event, dict):
            return None
        event_type = str(event.get("type") or "").strip()
        if event_type == "completed":
            return CommandOutputChunk(handle_id=handle_id, stream="_done", seq=0, bytes=b"")
        if event_type != "output":
            return None
        stream = str(event.get("stream") or "stdout")
        seq = int(event.get("seq") or 0)
        payload_b64 = event.get("chunk_b64") or event.get("bytes_b64")
        if isinstance(payload_b64, str) and payload_b64:
            payload = base64.b64decode(payload_b64)
        else:
            raw = event.get("chunk", event.get("line", ""))
            if isinstance(raw, bytes):
                payload = raw
            else:
                payload = str(raw or "").encode("utf-8", errors="replace")
        return CommandOutputChunk(handle_id=handle_id, stream=stream, seq=seq, bytes=payload)

    async def stream_command_output(self, handle_id: str):
        """异步流式读取命令输出分块，直到完成哨兵或句柄终态。"""
        handle_id = str(handle_id or "").strip()
        if not handle_id:
            return
        last_id = "0"
        while True:
            batch = await asyncio.to_thread(self._read_stream_batch, handle_id, last_id)
            if not batch:
                state = self._load_handle_state(handle_id)
                if state and str(state.get("status") or "") in {"completed", "failed", "cancelled"}:
                    yield CommandOutputChunk(handle_id=handle_id, stream="_done", seq=0, bytes=b"")
                    return
                await asyncio.sleep(0.1)
                continue
            for msg_id, event in batch:
                last_id = msg_id
                chunk = self._event_to_chunk(handle_id, event)
                if chunk is None:
                    continue
                yield chunk
                if chunk.stream == "_done":
                    return

    def read_command_output(
        self,
        handle_id: str,
        wait_seconds: int = 2,
        max_bytes: int = 65536,
        owner_user_id: int | None = None,
        *,
        owner: CommandActor | None = None,
    ) -> dict:
        """读取命令输出流。

        Args:
            handle_id: 命令句柄 ID。
            wait_seconds: 最长等待秒数。
            max_bytes: 最大读取字节数。
            owner_user_id: 调用方用户 ID。非 None 时与句柄 owner 校验，
                不匹配抛出 ``PermissionError``，防止越权读取其它用户的命令输出。
            owner: 调用方执行身份；后台（无用户）调用靠它校验收割归属。

        Returns:
            包含 chunks / stdout / stderr / status 等字段的字典。
        """
        handle_id = str(handle_id or "").strip()
        if not handle_id:
            raise ValueError("handle_id 必填")
        if isinstance(wait_seconds, bool) or not isinstance(wait_seconds, int) or wait_seconds < 0:
            raise ValueError("wait_seconds 必须是非负整数")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("max_bytes 必须是正整数")
        if owner is not None or owner_user_id is not None:
            state = self._load_handle_state(handle_id)
            if state is None:
                raise ValueError("handle 不存在")
            if not self._owner_matches(state, owner_user_id, owner):
                raise PermissionError(f"越权读取命令输出 handle_id={handle_id}")

        deadline = time.monotonic() + wait_seconds
        chunks: list[dict[str, Any]] = []
        total_bytes = 0
        done = False
        last_id = "0"
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []

        while time.monotonic() <= deadline:
            batch = self._read_stream_batch(handle_id, last_id)
            if not batch:
                state = self._load_handle_state(handle_id)
                if state and str(state.get("status") or "") in {"completed", "failed", "cancelled"}:
                    done = True
                    break
                if wait_seconds == 0:
                    break
                time.sleep(0.05)
                continue
            for msg_id, event in batch:
                last_id = msg_id
                chunk = self._event_to_chunk(handle_id, event)
                if chunk is None:
                    continue
                if chunk.stream == "_done":
                    done = True
                    break
                payload = bytes(chunk.bytes)
                total_bytes += len(payload)
                text = payload.decode("utf-8", errors="replace")
                chunks.append({
                    "stream": chunk.stream,
                    "seq": chunk.seq,
                    "bytes": payload,
                    "text": text,
                })
                if chunk.stream == "stdout":
                    stdout_parts.append(text)
                elif chunk.stream == "stderr":
                    stderr_parts.append(text)
                if total_bytes >= max_bytes:
                    done = True
                    break
            if done or total_bytes >= max_bytes:
                break

        state = self._load_handle_state(handle_id) or {}
        status = str(state.get("status") or "")
        if done and status == "running":
            status = "completed"
        if not status:
            status = "completed" if done else "running"
        return {
            "handle_id": handle_id,
            "node_uuid": str(state.get("node_uuid") or ""),
            "done": done or str(state.get("status") or "") in {"completed", "failed", "cancelled"},
            "bytes": total_bytes,
            "chunks": chunks,
            "stdout": "".join(stdout_parts) or str(state.get("stdout") or ""),
            "stderr": "".join(stderr_parts) or str(state.get("stderr") or ""),
            "exit_code": state.get("exit_code"),
            "finished_at": state.get("finished_at"),
            "truncated": bool(state.get("truncated", False)) or total_bytes >= max_bytes,
            "status": status,
            "error": str(state.get("error") or ""),
        }


COMMAND_HANDLE_PREFIX = "sm:command_handle:"
COMMAND_HANDLE_TTL = 3600


def _command_handle_cache_key(handle_id: str) -> str:
    """构造命令句柄状态的模块级缓存键。"""
    return f"{COMMAND_HANDLE_PREFIX}{handle_id}"


def _load_command_handle_state(handle_id: str) -> dict | None:
    """读取命令句柄状态；不存在或类型非法时返回 ``None``。"""
    value = cache.get(_command_handle_cache_key(handle_id))
    return dict(value) if isinstance(value, dict) else None


def _save_command_handle_state(handle_id: str, **updates) -> dict | None:
    """合并更新命令句柄状态并刷新 TTL；句柄不存在时返回 ``None``。"""
    state = _load_command_handle_state(handle_id)
    if state is None:
        return None
    state.update(updates)
    cache.set(_command_handle_cache_key(handle_id), state, COMMAND_HANDLE_TTL)
    return state


def _update_command_output_state(handle_id: str, stream: str, payload: bytes, seq: int) -> dict | None:
    """把一段命令输出追加进句柄状态（按字节上限截断并记录最大序号）。"""
    state = _load_command_handle_state(handle_id)
    if state is None:
        return None
    text = payload.decode("utf-8", errors="replace")
    if stream == "stderr":
        state["stderr"] = CommandPortAdapter._append_text(str(state.get("stderr") or ""), text, CommandPortAdapter.MAX_CAPTURE_BYTES)
        state["stderr_bytes"] = int(state.get("stderr_bytes") or 0) + len(payload)
    else:
        state["stdout"] = CommandPortAdapter._append_text(str(state.get("stdout") or ""), text, CommandPortAdapter.MAX_CAPTURE_BYTES)
        state["stdout_bytes"] = int(state.get("stdout_bytes") or 0) + len(payload)
    state["last_seq"] = max(int(state.get("last_seq") or -1), int(seq or 0))
    cache.set(_command_handle_cache_key(handle_id), state, COMMAND_HANDLE_TTL)
    return state


def publish_command_output_chunk(handle_id: str, *, stream: str, seq: int, payload: bytes | str) -> dict:
    """发布一段命令输出：更新句柄状态并向待处理结果存储推送事件。"""
    from src.apps.core.realtime.pending_result import pending_result_store

    data = payload if isinstance(payload, bytes) else str(payload or "").encode("utf-8", errors="replace")
    event = {
        "type": "output",
        "request_id": str(handle_id),
        "stream": str(stream or "stdout"),
        "seq": int(seq or 0),
        "chunk_b64": base64.b64encode(data).decode("ascii"),
    }
    _update_command_output_state(str(handle_id), event["stream"], data, int(seq or 0))
    pending_result_store.resolve(str(handle_id), event)
    return event


def publish_command_completion_sentinel(
    handle_id: str,
    *,
    exit_code: int | None = None,
    finished_at: int | None = None,
    truncated: bool = False,
    error: str = "",
) -> dict:
    """发布命令完成哨兵事件，结束所有等待中的输出流。"""
    from src.apps.core.realtime.pending_result import pending_result_store

    event = {
        "type": "completed",
        "request_id": str(handle_id),
        "status": "completed" if exit_code in (None, 0) else "failed",
        "exit_code": exit_code,
        "finished_at": finished_at if finished_at is not None else int(time.time()),
        "truncated": bool(truncated),
        "error": str(error or ""),
    }
    pending_result_store.resolve(str(handle_id), event)
    return event


def update_command_handle_completion(
    handle_id: str,
    *,
    exit_code: int | None = None,
    finished_at: int | None = None,
    truncated: bool = False,
    error: str = "",
) -> dict | None:
    """把命令句柄状态推进到终态（completed / failed）。"""
    state = _load_command_handle_state(str(handle_id))
    if state is None:
        return None
    if exit_code is not None:
        state["exit_code"] = exit_code
    if finished_at is not None:
        state["finished_at"] = finished_at
    state["truncated"] = bool(truncated)
    state["error"] = str(error or "")
    if exit_code is None:
        status = "completed" if not error else "failed"
    elif exit_code == 0:
        status = "completed"
    else:
        status = "failed"
    state["status"] = status
    if not state.get("finished_at"):
        state["finished_at"] = int(time.time())
    cache.set(_command_handle_cache_key(str(handle_id)), state, COMMAND_HANDLE_TTL)
    return state


ARTIFACT_UPLOAD_STATUS_PREFIX = CACHE_PREFIX_PLUGIN_ARTIFACT_UPLOAD
ARTIFACT_UPLOAD_STATUS_TTL = CACHE_TTL_PLUGIN_ARTIFACT_UPLOAD
ARTIFACT_UPLOAD_VERIFICATION_LOCK_PREFIX = CACHE_PREFIX_PLUGIN_ARTIFACT_VERIFY_LOCK
ARTIFACT_UPLOAD_ALLOWED_RESULT_FIELDS = {
    "request_id",
    "status",
    "checksum_hex",
    "size_bytes",
    "error",
    "completed_at",
}


def artifact_upload_status_cache_key(request_id: str) -> str:
    """构造制品上传状态的缓存键。"""
    return f"{ARTIFACT_UPLOAD_STATUS_PREFIX}{request_id}"


def artifact_upload_verification_lock_key(request_id: str) -> str:
    """构造制品校验锁的缓存键（去重重复回包）。"""
    return f"{ARTIFACT_UPLOAD_VERIFICATION_LOCK_PREFIX}{request_id}"


def _read_artifact_upload_status(request_id: str) -> dict | None:
    """读取制品上传状态；不存在或类型非法时返回 ``None``。"""
    value = cache.get(artifact_upload_status_cache_key(request_id))
    return dict(value) if isinstance(value, dict) else None


def update_artifact_upload_status(request_id: str, **updates) -> dict | None:
    """合并更新制品上传状态并刷新 TTL；状态不存在时返回 ``None``。"""
    state = _read_artifact_upload_status(request_id)
    if state is None:
        return None
    state.update(updates)
    cache.set(artifact_upload_status_cache_key(request_id), state, ARTIFACT_UPLOAD_STATUS_TTL)
    return state


def _artifact_checksum_is_valid(value: object, algorithm: object) -> bool:
    """校验摘要值是否为指定算法（sha256/sha512）的合法十六进制串。"""
    normalized_algorithm = str(algorithm or "").strip().lower()
    expected_length = {"sha256": 64, "sha512": 128}.get(normalized_algorithm)
    return (
        isinstance(value, str)
        and expected_length is not None
        and bool(re.fullmatch(rf"[0-9a-fA-F]{{{expected_length}}}", value))
    )


def begin_artifact_upload_verification(
    request_id: str,
    *,
    node_uuid: str,
    reported_checksum_hex: object,
) -> dict | None:
    """原子领取一次制品校验，并把状态推进到 ``verifying``。

    节点上报的 ``completed`` 只能表达“已结束上传”，不能直接使制品变为
    ``completed``。缓存锁将重复回包收敛为一个 Worker 校验任务；真正的
    大小与摘要均由 Worker 从对象存储重新读取。
    """
    normalized_request_id = str(request_id or "").strip()
    state = _read_artifact_upload_status(normalized_request_id)
    if state is None:
        return None
    if str(state.get("node_uuid") or "") != str(node_uuid or ""):
        return None
    if state.get("status") not in {"pending", "uploading"}:
        return None
    algorithm = str(state.get("checksum_algo") or "sha256").lower()
    if not _artifact_checksum_is_valid(reported_checksum_hex, algorithm):
        return fail_artifact_upload_verification(
            normalized_request_id,
            "节点制品摘要格式非法",
        )
    lock_key = artifact_upload_verification_lock_key(normalized_request_id)
    if not cache.add(lock_key, "1", timeout=ARTIFACT_UPLOAD_STATUS_TTL):
        return None
    state = _read_artifact_upload_status(normalized_request_id)
    if state is None or state.get("status") not in {"pending", "uploading"}:
        cache.delete(lock_key)
        return None
    state = update_artifact_upload_status(
        normalized_request_id,
        status="verifying",
        reported_checksum_hex=str(reported_checksum_hex).lower(),
        error=None,
        completed_at=None,
    )
    return state


def fail_artifact_upload_verification(request_id: str, error: str) -> dict | None:
    """将未终态的制品上传统一标记失败并释放校验锁。"""
    normalized_request_id = str(request_id or "").strip()
    state = _read_artifact_upload_status(normalized_request_id)
    if state is None:
        return None
    if state.get("status") in {"completed", "failed"}:
        return state
    state = update_artifact_upload_status(
        normalized_request_id,
        status="failed",
        error=str(error or "制品对象校验失败")[:512],
        completed_at=int(time.time()),
    )
    if state is not None:
        _emit_artifact_audit(
            state,
            "plugin.artifact.upload_failed",
            "failed",
            str(state.get("error") or ""),
        )
    cache.delete(artifact_upload_verification_lock_key(normalized_request_id))
    return state


def verify_artifact_upload_worker(payload: dict[str, object]) -> dict[str, object]:
    """在 Worker 中独立验证节点直传的制品对象。

    Worker 重新 ``stat`` 并流式计算对象摘要，绝不以 Node 回包的
    ``size_bytes`` / ``checksum_hex`` 作为完成依据。摘要比对完成后，将
    Panel 计算出的值写回状态，供后续分发路径再次复核。
    """
    if not isinstance(payload, dict) or set(payload) != {"request_id"}:
        raise ValueError("artifact upload 校验任务载荷无效")
    request_id = str(payload.get("request_id") or "").strip()
    state = _read_artifact_upload_status(request_id)
    if state is None:
        return {"status": "missing", "request_id": request_id}
    if state.get("status") != "verifying":
        return {"status": "skipped", "request_id": request_id, "current_status": state.get("status")}

    try:
        from src.util.s3Utils import calculate_s3_object_digest, get_s3_object_info

        object_key = str(state.get("namespace_key") or "")
        max_size = int(state.get("max_size_bytes") or 0)
        algorithm = str(state.get("checksum_algo") or "sha256").lower()
        reported_checksum = state.get("reported_checksum_hex")
        if not object_key or not _artifact_checksum_is_valid(reported_checksum, algorithm):
            failed = fail_artifact_upload_verification(request_id, "制品校验上下文无效")
            return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}

        info_before = get_s3_object_info(object_key)
        if info_before is None:
            failed = fail_artifact_upload_verification(request_id, "制品对象不存在或无法读取")
            return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}
        actual_size = int(info_before.size)
        if actual_size < 0 or (max_size and actual_size > max_size):
            failed = fail_artifact_upload_verification(request_id, "制品对象大小超过上传上限")
            return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}

        actual_checksum = calculate_s3_object_digest(object_key, algorithm)
        if not actual_checksum:
            failed = fail_artifact_upload_verification(request_id, "无法计算制品对象摘要")
            return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}
        info_after = get_s3_object_info(object_key)
        if info_after is None or int(info_after.size) != actual_size:
            failed = fail_artifact_upload_verification(request_id, "制品对象在校验期间发生变化")
            return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}
        try:
            before_etag = str(info_before.etag or "")
        except AttributeError:
            before_etag = ""
        try:
            after_etag = str(info_after.etag or "")
        except AttributeError:
            after_etag = ""
        if before_etag and after_etag and not hmac.compare_digest(before_etag, after_etag):
            failed = fail_artifact_upload_verification(request_id, "制品对象在校验期间发生变化")
            return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}
        if not hmac.compare_digest(str(reported_checksum).lower(), actual_checksum.lower()):
            failed = fail_artifact_upload_verification(request_id, "节点上报摘要与对象实际摘要不一致")
            return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}

        current = _read_artifact_upload_status(request_id)
        if current is None or current.get("status") != "verifying":
            return {"status": "skipped", "request_id": request_id, "current_status": (current or {}).get("status")}
        completed = update_artifact_upload_status(
            request_id,
            status="completed",
            checksum_hex=actual_checksum.lower(),
            expected_checksum_hex=str(reported_checksum).lower(),
            size_bytes=actual_size,
            error=None,
            completed_at=int(time.time()),
        )
        if completed is None:
            return {"status": "missing", "request_id": request_id}
        _emit_artifact_audit(completed, "plugin.artifact.upload_completed", "completed")
        return {
            "status": "completed",
            "request_id": request_id,
            "size_bytes": actual_size,
            "checksum_hex": actual_checksum.lower(),
        }
    except Exception as exc:
        Log.error(f"[PluginArtifactPort] 制品对象校验失败 request_id={request_id}: {type(exc).__name__}")
        failed = fail_artifact_upload_verification(request_id, "制品对象独立校验失败")
        return {"status": "failed", "request_id": request_id, "error": (failed or {}).get("error")}
    finally:
        cache.delete(artifact_upload_verification_lock_key(request_id))


def _emit_artifact_audit(state: dict, action_id: str, status: str, error: str = "") -> None:
    """写入制品上传生命周期的注册审计；失败仅告警不阻断主流程。"""
    try:
        from src.apps.plugin.core.port_adapters import write_registered_audit

        write_registered_audit(
            plugin_id=state.get("plugin_id"),
            actor=state.get("request_user_id"),
            action_id=action_id,
            content=(
                f"request_id={state.get('request_id')} "
                f"namespace_key={state.get('namespace_key')} "
                f"status={status} error={error[:256]}"
            ),
        )
    except Exception as exc:
        Log.warning(f"[PluginArtifactPort] 写入对象上传审计失败 request_id={state.get('request_id')}: {exc}")


def write_registered_audit(**kwargs) -> None:
    """写入注册审计动作（插件侧薄转发）；失败仅告警不抛出。"""
    plugin_id = str(kwargs.pop("plugin_id", "") or "")
    payload = dict(kwargs.pop("payload", None) or {})
    if plugin_id:
        payload.setdefault("plugin_id", plugin_id)
    try:
        from src.apps.core.audit.actions import write_registered_audit as core_write_registered_audit

        core_write_registered_audit(payload=payload, **kwargs)
    except Exception as exc:
        Log.warning(
            f"[PluginAudit] failed to write registered audit "
            f"action_id={kwargs.get('action_id')} actor={kwargs.get('actor')}: {exc}"
        )


IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TELEMETRY_TAG_FIELDS = {
    "node_uuid",
    "core_index",
    "port_name",
    "plugin_id",
    "project_id",
    "accelerator_id",
    "pid",
    "container_id",
    "process_start_time_ns",
    "stream",
    "entity_id",
}


def _validate_identifier(value: str, label: str = "标识符") -> str:
    """校验标识符形状（字母/下划线开头）并返回去空白后的值。

    Raises:
        ValueError: 标识符非法时抛出。
    """
    value = str(value or "").strip()
    if not IDENTIFIER_RE.match(value):
        raise ValueError(f"无效的{label}标识符: {value}")
    return value


class TelemetryPortAdapter:
    """TelemetryPort 实现：按 manifest allowlist 查询 TDengine 超级表。"""

    _default: "TelemetryPortAdapter | None" = None

    def __init__(
        self,
        *,
        client=None,
        metric_writer=None,
        manifest_lookup=None,
        project_access_check=None,
    ):
        """初始化遥测查询适配器并登记为默认实例。"""
        self._client = client
        self._metric_writer = metric_writer
        self._manifest_lookup = manifest_lookup or (lambda plugin_id: ())
        self._project_access_check = project_access_check
        TelemetryPortAdapter._default = self

    @classmethod
    def reset(cls):
        """清除默认实例（测试与重载场景）。"""
        cls._default = None

    @classmethod
    def default(cls) -> "TelemetryPortAdapter":
        """返回默认遥测适配器；未创建时按 manifest 查询惰性构造。"""
        if cls._default is None:
            cls._default = cls(manifest_lookup=_manifest_telemetry_access)
        return cls._default

    def _client_or_default(self):
        """返回注入的 TDengine 客户端，缺省回落到全局客户端。"""
        if self._client is not None:
            return self._client
        from src.apps.tdengine.client import tdengine_client
        return tdengine_client

    def _metric_writer_or_default(self):
        """返回实现通用插件指标批量写入契约的 TDengine 门面。"""
        if self._metric_writer is not None:
            return self._metric_writer
        from src.apps.tdengine.query import TDengineQuery
        return TDengineQuery

    @staticmethod
    def _normalize_access_specs(specs) -> tuple[TelemetryAccessSpec, ...]:
        """把 manifest 遥测访问声明转换为不可变 DTO 元组。"""
        normalized = []
        for item in specs or ():
            if isinstance(item, TelemetryAccessSpec):
                normalized.append(item)
            elif isinstance(item, dict):
                normalized.append(TelemetryAccessSpec(
                    super_table=str(item.get("super_table") or "").strip(),
                    scope=str(item.get("scope") or "").strip(),
                ))
        return tuple(normalized)

    def _resolve_access_spec(self, plugin_id: str, super_table: str) -> TelemetryAccessSpec:
        """确认插件已声明该超级表的遥测访问并返回对应 spec。

        Raises:
            TelemetryAccessDenied: 插件未声明该超级表时抛出。
        """
        _validate_identifier(super_table, "super_table")
        for spec in self._normalize_access_specs(self._manifest_lookup(plugin_id)):
            _validate_identifier(spec.super_table, "super_table")
            if spec.super_table == super_table:
                return spec
        raise TelemetryAccessDenied(f"插件 {plugin_id} 未声明 telemetry_access: {super_table}")

    @staticmethod
    def _normalize_write_specs(specs) -> tuple[TelemetryWriteSpec, ...]:
        """将 manifest 写入流声明转换为不可变 DTO。"""
        normalized: list[TelemetryWriteSpec] = []
        for item in specs or ():
            if isinstance(item, TelemetryWriteSpec):
                normalized.append(item)
            elif isinstance(item, dict):
                normalized.append(TelemetryWriteSpec(stream=str(item.get('stream') or '').strip()))
        return tuple(normalized)

    def _resolve_write_spec(self, plugin_id: str, stream: str) -> TelemetryWriteSpec:
        """确认插件已在 manifest 中声明待写入的指标流。"""
        safe_stream = _validate_identifier(stream, 'telemetry stream')
        for spec in self._normalize_write_specs(_manifest_telemetry_write(plugin_id)):
            if _validate_identifier(spec.stream, 'telemetry stream') == safe_stream:
                return spec
        raise TelemetryAccessDenied(f'插件 {plugin_id} 未声明 telemetry_write: {safe_stream}')

    @staticmethod
    def _quote_value(value: object) -> str:
        """把过滤值转换为可安全嵌入 SQL 的字面量。"""
        if isinstance(value, bool):
            return "1" if value else "0"
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        if isinstance(value, float):
            return repr(value)
        if isinstance(value, str):
            return "'" + value.replace("'", "''") + "'"
        raise ValueError("TelemetryFilter.value 类型不受支持")

    @staticmethod
    def _field_identifier(field: str) -> str:
        """返回 TDengine 可用字段标识符，并引用已知保留字。"""
        safe_field = _validate_identifier(field, "过滤字段")
        if safe_field.lower() in {'partition', 'stream'}:
            return f'`{safe_field}`'
        return safe_field

    @classmethod
    def _filter_sql(cls, item: TelemetryFilter) -> str:
        """把单个过滤条件渲染为 TDengine WHERE 子句片段。"""
        field = cls._field_identifier(item.field)
        if item.op == "eq":
            return f"{field} = {cls._quote_value(item.value)}"
        if item.op == "ge":
            return f"{field} >= {cls._quote_value(item.value)}"
        if item.op == "le":
            return f"{field} <= {cls._quote_value(item.value)}"
        if item.op == "in":
            values = ", ".join(cls._quote_value(value) for value in tuple(item.value))
            return f"{field} IN ({values})"
        if item.op == "between":
            lower, upper = tuple(item.value)
            return f"{field} >= {cls._quote_value(lower)} AND {field} <= {cls._quote_value(upper)}"
        raise ValueError(f"不支持的过滤操作: {item.op}")

    @staticmethod
    def _find_filter(filters: tuple[TelemetryFilter, ...], field: str) -> TelemetryFilter | None:
        """按字段名查找过滤条件；未找到返回 ``None``。"""
        for item in filters:
            if item.field == field:
                return item
        return None

    def _apply_scope(
        self,
        *,
        plugin_id: str,
        actor_context: ActorContext | None,
        spec: TelemetryAccessSpec,
        filters: tuple[TelemetryFilter, ...],
    ) -> tuple[TelemetryFilter, ...]:
        """按 spec.scope 校验并补全查询过滤条件。

        Raises:
            TelemetryAccessDenied: scope 不支持、越权查询或身份缺失时抛出。
        """
        if spec.scope == "all_nodes":
            return filters
        if spec.scope == "own_plugin":
            plugin_filter = self._find_filter(filters, "plugin_id")
            if plugin_filter is None:
                return (*filters, TelemetryFilter("plugin_id", "eq", plugin_id))
            if plugin_filter.op != "eq" or str(plugin_filter.value) != str(plugin_id):
                raise TelemetryAccessDenied("own_plugin scope 禁止查询其他插件数据")
            return filters
        if spec.scope == "project_scoped":
            # 无最终用户的后台调用没有项目权限可依，不能拿伪造的 user_id 混过去。
            if actor_context is None:
                raise TelemetryAccessDenied("project_scoped telemetry 需要明确的最终用户身份")
            project_filter = self._find_filter(filters, "project_id")
            if project_filter is None or project_filter.op != "eq":
                raise TelemetryAccessDenied("project_scoped telemetry 必须携带 project_id eq 过滤")
            checker = self._project_access_check
            allowed = actor_context.is_superuser if checker is None else bool(checker(actor_context, project_filter.value))
            if not allowed:
                raise TelemetryAccessDenied("actor 无权访问该项目 telemetry")
            return filters
        raise TelemetryAccessDenied(f"不支持的 telemetry scope: {spec.scope}")

    @staticmethod
    def _select_expr(aggregation: TelemetryAggregation | None) -> str:
        """生成 SELECT 表达式；无聚合时返回 ``*``。"""
        if aggregation is None or aggregation.function == "none":
            return "*"
        return f"{aggregation.function.upper()}(*)"

    @staticmethod
    def _timestamp_to_milliseconds(value: object) -> int:
        """将 TDengine REST 返回的整数或 ISO-8601 时间统一为毫秒时间戳。"""
        if isinstance(value, bool):
            raise ValueError("TelemetryRow.ts 不允许布尔值")
        if isinstance(value, (int, float)):
            return int(value)
        if isinstance(value, datetime.datetime):
            timestamp = value
        elif isinstance(value, str):
            text = value.strip()
            if not text:
                return 0
            try:
                return int(text)
            except ValueError:
                timestamp = parse_datetime_as_aware(text)
                if timestamp is None:
                    raise ValueError(f"TelemetryRow.ts 格式非法: {text}")
        elif value is None:
            return 0
        else:
            raise ValueError("TelemetryRow.ts 类型不受支持")
        return int(parse_datetime_as_aware(timestamp).timestamp() * 1000)

    @classmethod
    def _row_from_mapping(cls, row: dict, *, from_fallback: bool = False) -> TelemetryRow:
        """把 TDengine 返回的行映射转换为 TelemetryRow（tag 与值分流）。"""
        ts = cls._timestamp_to_milliseconds(row.get("ts"))
        tags = []
        values = []
        for key, value in row.items():
            if key == "ts":
                continue
            target = tags if key in TELEMETRY_TAG_FIELDS else values
            target.append((key, value))
        return TelemetryRow(ts=ts, tags=tuple(tags), values=tuple(values), from_fallback=from_fallback)

    def query(
        self,
        plugin_id: str,
        actor_context: ActorContext | None,
        super_table: str,
        filters: tuple[TelemetryFilter, ...],
        time_range: TelemetryTimeRange,
        aggregation: TelemetryAggregation | None = None,
    ) -> tuple[TelemetryRow, ...]:
        """按插件 manifest 授权查询遥测超级表。

        Args:
            plugin_id: 发起查询的插件标识。
            actor_context: 最终用户身份（project_scoped scope 必需）。
            super_table: 目标超级表。
            filters: 过滤条件元组。
            time_range: 查询时间范围。
            aggregation: 可选聚合（含分桶秒数）。

        Returns:
            遥测行元组，按时间升序。

        Raises:
            TelemetryAccessDenied: 插件未声明访问或 scope 校验失败时抛出。
        """
        spec = self._resolve_access_spec(plugin_id, super_table)
        filters = tuple(filters or ())
        filters = self._apply_scope(
            plugin_id=str(plugin_id),
            actor_context=actor_context,
            spec=spec,
            filters=filters,
        )
        from src.apps.plugin.core.sandbox import host_runtime_context

        with host_runtime_context():
            from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
            from src.apps.tdengine import degradation, fallback
            from src.apps.tdengine.client import TDengineHistoryBusyError, TDengineHistoryTimeoutError
            from src.apps.tdengine.exceptions import TDengineQueryError
            from src.plugin_sdk.errors import PluginUnavailableError
            from src.apps.tdengine.query import _is_connection_failure
            from src.apps.tdengine.schema import PLUGIN_METRIC_COLUMNS, PLUGIN_METRIC_SAMPLES_TABLE

            assert_external_side_effect_allowed('telemetry.query')
            mode = degradation.current_mode()
            if mode.use_fallback:
                return self._query_fallback(super_table, filters, time_range, aggregation, degraded=mode.degraded)

            predicates = [
                f"ts >= {int(time_range.start_ts) * 1000}",
                f"ts <= {int(time_range.end_ts) * 1000}",
            ]
            predicates.extend(self._filter_sql(item) for item in filters)
            where = ' AND '.join(predicates)
            metric_table = super_table == 'st_plugin_metric'
            aggregating = aggregation is not None and aggregation.function != 'none'
            selection = '*' if metric_table else self._select_expr(aggregation)
            dimension_tables = not aggregating and super_table in ('st_node_network', 'st_node_accelerator')
            if dimension_tables:
                selection += ', TBNAME AS storage_table'
            legacy_sql = f"SELECT {selection} FROM {super_table} WHERE {where}"
            sql = legacy_sql
            if metric_table:
                sql = (
                    f'SELECT {selection} FROM ('
                    f'SELECT {PLUGIN_METRIC_COLUMNS}, 0 AS sample_revision FROM {super_table} WHERE {where} UNION ALL '
                    f'SELECT {PLUGIN_METRIC_COLUMNS}, 1 AS sample_revision FROM {PLUGIN_METRIC_SAMPLES_TABLE} WHERE {where})'
                )
            if not metric_table and aggregation and aggregation.bucket_seconds:
                interval = f" INTERVAL({int(aggregation.bucket_seconds)}s)"
                sql += interval
                legacy_sql += interval
            sql += ' ORDER BY ts ASC'
            legacy_sql += ' ORDER BY ts ASC'

            try:
                client = self._client_or_default()
                try:
                    remote_rows = client.query(sql)
                except TDengineQueryError as exc:
                    if not metric_table or PLUGIN_METRIC_SAMPLES_TABLE not in str(exc) or 'not exist' not in str(exc).lower():
                        raise
                    remote_rows = client.query(legacy_sql)
                if metric_table:
                    remote_rows = sorted(remote_rows or (), key=lambda row: row.get('sample_revision', 0))
                if dimension_tables:
                    remote_rows = sorted(remote_rows or (), key=lambda row: len(row.get('storage_table') or ''))
                rows = tuple(self._row_from_mapping({key: value for key, value in row.items()
                                                    if key not in ('sample_revision', 'storage_table')})
                             for row in remote_rows or ())
            except (TDengineHistoryBusyError, TDengineHistoryTimeoutError) as exc:
                raise PluginUnavailableError("历史遥测查询繁忙或超时，请稍后重试", retry_after=2) from exc
            except Exception as exc:
                if _is_connection_failure(exc):
                    degradation.mark_degraded(f"插件遥测查询失败: {exc}")
                return self._query_fallback(super_table, filters, time_range, aggregation)

            fallback_rows = ()
            try:
                fallback_rows = self._query_fallback(super_table, filters, time_range, None if metric_table else aggregation)
            except (RuntimeError, ValueError):
                pass
            except Exception as exc:
                Log.warning(f"插件遥测查询主库副本失败: {exc}")

        identity = fallback.TELEMETRY_SERIES_FIELDS.get(super_table)
        if identity is None or (not metric_table and aggregating):
            return rows
        merged: dict[tuple[object, ...], TelemetryRow] = {}
        for row in (*rows, *fallback_rows):
            fields = dict((*row.tags, *row.values))
            merged[(row.ts, *(fields.get(field) for field in identity))] = row
        ordered = tuple(sorted(merged.values(), key=lambda row: row.ts))
        if metric_table and aggregation is not None and aggregating:
            return self._aggregate_metrics(ordered, aggregation)
        return ordered

    @staticmethod
    def _aggregate_metrics(rows: tuple[TelemetryRow, ...], aggregation: TelemetryAggregation) -> tuple[TelemetryRow, ...]:
        """对已按样本身份合并的插件数值计算聚合。"""
        width = (aggregation.bucket_seconds or 0) * 1000
        buckets: dict[int, list[float]] = {}
        fallback_buckets: set[int] = set()
        for row in rows:
            value = dict(row.values).get('numeric_value')
            if isinstance(value, (int, float)):
                bucket = row.ts // width * width if width else 0
                buckets.setdefault(bucket, []).append(value)
                if row.from_fallback:
                    fallback_buckets.add(bucket)
        functions = {
            'avg': lambda values: sum(values) / len(values), 'max': max, 'min': min,
            'sum': sum, 'count': len, 'first': lambda values: values[0], 'last': lambda values: values[-1],
        }
        aggregate = functions[aggregation.function]
        return tuple(
            TelemetryRow(ts, (), (('numeric_value', aggregate(values)),), from_fallback=ts in fallback_buckets)
            for ts, values in buckets.items()
        )

    def _query_fallback(
        self,
        super_table: str,
        filters: tuple[TelemetryFilter, ...],
        time_range: TelemetryTimeRange,
        aggregation: TelemetryAggregation | None,
        *,
        degraded: bool = True,
    ) -> tuple[TelemetryRow, ...]:
        """按授权后的全部筛选条件查询主库降级数据。"""
        from src.apps.tdengine import fallback

        if aggregation is not None and aggregation.function != "none":
            raise RuntimeError(f'TDengine 降级期间不支持 {super_table} 聚合查询')
        rows = fallback.query_telemetry(
            super_table,
            tuple((item.field, item.op, item.value) for item in filters),
            time_range.start_ts * 1000,
            time_range.end_ts * 1000,
        )
        return tuple(self._row_from_mapping(row, from_fallback=degraded) for row in rows)

    def _metric_records(
        self, plugin_id: str, project_id: str, stream: str,
        samples: tuple[TelemetryMetricSample, ...],
    ) -> list[dict[str, object]]:
        self._resolve_write_spec(plugin_id, stream)
        records: list[dict[str, object]] = []
        for sample in tuple(samples or ()):
            if not isinstance(sample, TelemetryMetricSample):
                raise TypeError('samples 必须由 TelemetryMetricSample 组成')
            records.append({
                'plugin_id': str(plugin_id),
                'project_id': str(project_id),
                'stream': str(stream),
                'entity_id': sample.entity_id,
                'metric_name': sample.metric_name,
                'sequence': sample.sequence,
                'numeric_value': sample.numeric_value,
                'source': sample.source,
                'partition': sample.partition,
                'timestamp_ms': sample.timestamp_ms,
            })
        return records

    def write_metrics(
        self, plugin_id: str, project_id: str, stream: str,
        samples: tuple[TelemetryMetricSample, ...],
    ) -> int:
        """以宿主绑定的插件身份批量写入已声明的数值指标流。"""
        records = self._metric_records(plugin_id, project_id, stream, samples)
        if not records:
            return 0
        from src.apps.plugin.core.sandbox import host_runtime_context
        with host_runtime_context():
            from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
            assert_external_side_effect_allowed('telemetry.write_metrics')
            return int(self._metric_writer_or_default().insert_plugin_metrics(records))

    def write_history_metrics(
        self, plugin_id: str, project_id: str, stream: str,
        samples: tuple[TelemetryMetricSample, ...],
    ) -> int:
        """同步写入可选历史；不以入队成功作为写入结果。"""
        records = self._metric_records(plugin_id, project_id, stream, samples)
        from src.apps.plugin.core.sandbox import host_runtime_context
        with host_runtime_context():
            from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
            from src.apps.plugin.core.historical_metrics import historical_metrics
            assert_external_side_effect_allowed('telemetry.write_metrics')
            return historical_metrics.write_now(records)

    def enqueue_metrics(
        self, plugin_id: str, project_id: str, stream: str,
        samples: tuple[TelemetryMetricSample, ...],
    ) -> int:
        """提交已声明的历史数值指标；不等待持久化。"""
        records = self._metric_records(plugin_id, project_id, stream, samples)
        from src.apps.plugin.core.sandbox import host_runtime_context
        with host_runtime_context():
            from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
            from src.apps.plugin.core.historical_metrics import historical_metrics
            assert_external_side_effect_allowed('telemetry.write_metrics')
            return historical_metrics.submit(records)


def _manifest_telemetry_access(plugin_id: str) -> tuple[TelemetryAccessSpec, ...]:
    """读取插件清单中的遥测访问声明并归一化为 DTO 元组。"""
    try:
        from src.apps.plugin.models import Plugin
        plugin = Plugin.objects.filter(name=plugin_id).first()
        manifest = plugin.manifest if plugin is not None else {}
    except Exception as exc:
        Log.warning(f"[PluginTelemetryPort] 读取插件 {plugin_id} telemetry_access 清单失败: {exc}")
        manifest = {}
    return TelemetryPortAdapter._normalize_access_specs((manifest or {}).get("telemetry_access") or ())


def _manifest_telemetry_write(plugin_id: str) -> tuple[TelemetryWriteSpec, ...]:
    """读取插件清单中的通用指标写入流声明。"""
    try:
        from src.apps.plugin.models import Plugin
        plugin = Plugin.objects.filter(name=plugin_id).first()
        manifest = plugin.manifest if plugin is not None else {}
    except Exception as exc:
        Log.warning(f"[PluginTelemetryPort] 读取插件 {plugin_id} telemetry_write 清单失败: {exc}")
        manifest = {}
    return TelemetryPortAdapter._normalize_write_specs((manifest or {}).get('telemetry_write') or ())


def default_telemetry_port_adapter() -> TelemetryPortAdapter:
    """返回进程级默认遥测端口适配器。"""
    return TelemetryPortAdapter.default()


class _ManagedLocalProcess(Protocol):
    """本地服务进程句柄的最小协议。"""

    pid: int

    def poll(self) -> int | None:
        """返回退出码；运行中返回 None。"""
        ...

    def terminate(self) -> None:
        """请求进程优雅退出。"""
        ...

    def kill(self) -> None:
        """强制终止进程。"""
        ...

    def wait(self, timeout: float | None = None) -> int:
        """等待进程退出。"""
        ...


@dataclass
class _LocalServiceRuntime:
    """宿主保存的本地服务运行态。"""

    plugin_id: str
    service_id: str
    port: int
    process: _ManagedLocalProcess
    log_handle: BinaryIO


class LocalServicePortAdapter:
    """受控插件本地 HTTP 服务端口实现。

    仅允许执行插件自身 ``venv/bin`` 下的入口文件，工作目录必须位于插件
    数据目录。代理目标取自跨进程注册表，而注册主机只由宿主解析（部署
    环境变量或监听接口推导），插件无法注入对端地址，因此不会成为通用
    命令执行或 SSRF 通道。
    """

    _default: "LocalServicePortAdapter | None" = None
    _SERVICE_ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,100}$')
    _ENTRY_POINT_RE = re.compile(r'^[A-Za-z0-9._-]{1,100}$')
    _ENV_KEY_RE = re.compile(r'^[A-Z][A-Z0-9_]{0,63}$')
    _SENSITIVE_ENV_PARTS = ('TOKEN', 'SECRET', 'PASSWORD', 'CREDENTIAL', 'AUTH', 'PRIVATE_KEY')
    _FORWARDED_REQUEST_HEADERS = frozenset({
        'accept', 'accept-encoding', 'accept-language', 'content-type',
        'if-modified-since', 'if-none-match', 'range', 'user-agent',
    })
    _HOP_BY_HOP_HEADERS = frozenset({
        'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
        'te', 'trailer', 'transfer-encoding', 'upgrade',
    })
    _FORWARDED_RESPONSE_HEADERS = frozenset({
        'accept-ranges', 'cache-control', 'content-disposition', 'content-range',
        'content-type', 'etag', 'expires', 'last-modified', 'location',
        'x-content-type-options', 'x-frame-options', 'content-security-policy',
    })
    _MAX_REQUEST_BYTES = 8 * 1024 * 1024
    _MAX_RESPONSE_BYTES = 32 * 1024 * 1024
    # 跨进程注册与主机名校验：地址必须是合法主机名/域名/IP，防止注册值
    # 被用于拼出越界代理目标（SSRF）。
    _HOSTNAME_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$')
    _WILDCARD_BIND_HOSTS = frozenset({'0.0.0.0', '::'})
    # 跨进程停止任务：请求方进程未持有子进程运行时，入队给 worker 终结。
    LOCAL_SERVICE_STOP_TASK = 'plugin.local_service.stop'
    # 跨容器部署的中性宿主环境变量（对全部使用本地服务的插件同等生效）：
    # 服务预期监听接口与其他进程代理地址。注册（代理）地址仅由宿主环境
    # 变量或监听接口推导，插件 spec 中声明的对端值一律忽略。
    BIND_HOST_ENV = 'TENON_LOCAL_SERVICE_BIND_HOST'
    REGISTRATION_HOST_ENV = 'TENON_LOCAL_SERVICE_REGISTRATION_HOST'
    # 跨进程注册地址的存活探测超时（秒）。
    _REGISTRY_PROBE_TIMEOUT_SECONDS = 0.25

    def __init__(
        self,
        *,
        popen_factory: Callable[..., _ManagedLocalProcess] | None = None,
        http_client: object | None = None,
        port_allocator: Callable[[], int] | None = None,
        health_probe: Callable[[int, str], bool] | None = None,
    ) -> None:
        """初始化本地服务端口适配器（注入工厂与探测回调，登记默认实例）。"""
        self._popen_factory = popen_factory or subprocess.Popen
        self._http_client = http_client
        self._port_allocator = port_allocator or self._allocate_port
        self._health_probe = health_probe or self._probe_port
        self._services: dict[tuple[str, str], _LocalServiceRuntime] = {}
        self._lock = threading.RLock()
        LocalServicePortAdapter._default = self

    @classmethod
    def default(cls) -> "LocalServicePortAdapter":
        """返回进程级默认本地服务端口。"""
        if cls._default is None:
            cls._default = cls()
        return cls._default

    @classmethod
    def reset(cls) -> None:
        """停止默认实例中的全部服务并清空单例。"""
        instance = cls._default
        if instance is not None:
            for plugin_id, _service_id in tuple(instance._services.keys()):
                instance.stop_all(plugin_id)
        cls._default = None

    @staticmethod
    def _allocate_port() -> int:
        """从环回地址分配临时 TCP 端口。"""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(('127.0.0.1', 0))
            return int(probe.getsockname()[1])

    @staticmethod
    def _probe_port(port: int, _health_path: str) -> bool:
        """检查本地服务端口是否开始监听。"""
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=0.25):
                return True
        except OSError:
            return False

    @classmethod
    def _validate_host(cls, value: str, *, field_name: str) -> str:
        """校验服务监听/代理地址（主机名、域名或 IP），防越界代理目标。"""
        normalized = str(value or '').strip()
        if not normalized or len(normalized) > 253:
            raise ValueError(f'本地服务 {field_name} 必须为不超过 253 字符的地址')
        if not cls._HOSTNAME_RE.fullmatch(normalized):
            raise ValueError(f'本地服务 {field_name} 格式非法')
        return normalized

    @classmethod
    def _resolve_bind_host(cls, spec: LocalServiceStartSpec) -> str:
        """解析服务监听接口：spec 显式值 > 宿主环境变量 > 环回。"""
        if spec.bind_host:
            return cls._validate_host(spec.bind_host, field_name='bind_host')
        return cls._validate_host(
            os.environ.get(cls.BIND_HOST_ENV, '') or '127.0.0.1',
            field_name='bind_host',
        )

    @classmethod
    def _resolve_registration_host(cls, spec: LocalServiceStartSpec, bind_host: str) -> str:
        """解析其他进程的代理地址：宿主环境变量 > 监听接口推导。

        注册（代理）地址必须与真实进程的监听位置对应，属宿主部署关注；
        spec 中声明的对端值一律忽略并记录告警——若允许插件指定任意主机名，
        宿主进程会被当作出站代理拨号该目标（SSRF/沙箱出口策略绕过）。
        通配监听地址（0.0.0.0/::）没有可直接代理的具体地址，回退环回；
        跨容器部署由环境变量显式给出对端可达地址（如容器服务名）。
        """
        if spec.registration_host:
            Log.warning(
                f"[LocalServicePort] 忽略插件声明的 registration_host="
                f"{spec.registration_host!r}（代理地址仅由宿主解析，插件不能注入对端）"
            )
        environment_host = str(os.environ.get(cls.REGISTRATION_HOST_ENV, '') or '').strip()
        if environment_host:
            return cls._validate_host(environment_host, field_name='registration_host')
        if bind_host in cls._WILDCARD_BIND_HOSTS:
            return '127.0.0.1'
        return bind_host

    @staticmethod
    def _probe_target_host(bind_host: str) -> str:
        """解析健康探测地址：通配绑定按环回探测（0.0.0.0 含环回）。"""
        if bind_host in LocalServicePortAdapter._WILDCARD_BIND_HOSTS:
            return '127.0.0.1'
        return bind_host

    @staticmethod
    def _probe_host_port(host: str, port: int) -> bool:
        """探测跨进程注册地址是否仍在监听。"""
        try:
            with socket.create_connection((str(host), int(port)), timeout=LocalServicePortAdapter._REGISTRY_PROBE_TIMEOUT_SECONDS):
                return True
        except OSError:
            return False

    @staticmethod
    def _registry_key(plugin_id: str, service_id: str) -> str:
        """构造本地服务跨进程注册键。"""
        return f'{CACHE_PREFIX_LOCAL_SERVICE_REGISTRY}{plugin_id}:{service_id}'

    @classmethod
    def _read_registry(cls, plugin_id: str, service_id: str) -> dict[str, object] | None:
        """读取跨进程服务注册；异常或值非法按未注册处理（失败关闭）。"""
        try:
            value = cache.get(cls._registry_key(plugin_id, service_id))
        except Exception as exc:
            Log.debug(f"[LocalServicePort] 读取服务注册失败 {plugin_id}/{service_id}: {type(exc).__name__}")
            return None
        if not isinstance(value, dict):
            return None
        host = str(value.get('host') or '').strip()
        port = value.get('port')
        pid = value.get('pid')
        if not host or isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
            return None
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None
        # 读取侧复核主机格式：注册值仅允许合法主机名/域名/IP，防止异常
        # Redis 内容被拼出越界代理目标。
        try:
            cls._validate_host(host, field_name='registration_host')
        except ValueError:
            return None
        return {'host': host, 'port': int(port), 'pid': int(pid)}

    def _write_registry(self, plugin_id: str, service_id: str, host: str, port: int, pid: int) -> None:
        """启动成功后登记观测态；登记失败仅降级为单进程可见，不阻断服务。"""
        try:
            cache.set(
                self._registry_key(plugin_id, service_id),
                {
                    'host': host,
                    'port': int(port),
                    'pid': int(pid),
                    'owner_pid': os.getpid(),
                    'started_at': time.time(),
                },
                timeout=CACHE_TTL_LOCAL_SERVICE_REGISTRY,
            )
        except Exception as exc:
            Log.warning(
                f"[LocalServicePort] 服务注册写入失败 {plugin_id}/{service_id}: {type(exc).__name__}"
            )

    def _renew_registry(self, plugin_id: str, service_id: str, host: str, port: int, pid: int) -> None:
        """存活探测命中后续写 TTL，避免长任务超过 TTL 被误判停止。"""
        self._write_registry(plugin_id, service_id, host, port, pid)

    def _delete_registry(self, plugin_id: str, service_id: str) -> None:
        """删除跨进程服务注册（幂等，失败容忍）。"""
        try:
            cache.delete(self._registry_key(plugin_id, service_id))
        except Exception as exc:
            Log.debug(f"[LocalServicePort] 删除服务注册失败 {plugin_id}/{service_id}: {type(exc).__name__}")

    def _registered_handle(self, plugin_id: str, service_id: str, registration: dict[str, object]) -> LocalServiceHandle:
        """把跨进程注册转换为公开句柄。"""
        return LocalServiceHandle(
            plugin_id=plugin_id,
            service_id=service_id,
            port=int(registration['port']),
            pid=int(registration['pid']),
            running=True,
        )

    @classmethod
    def _validate_identifier(cls, value: str, *, field_name: str, pattern: re.Pattern[str]) -> str:
        """校验插件服务标识符。"""
        normalized = str(value or '').strip()
        if not pattern.fullmatch(normalized):
            raise ValueError(f'{field_name} 格式非法')
        return normalized

    @staticmethod
    def _assert_within(root: str, candidate: str, *, message: str) -> str:
        """确保路径位于指定根目录内。"""
        root_path = Path(root).resolve()
        candidate_path = Path(candidate).resolve()
        try:
            candidate_path.relative_to(root_path)
        except ValueError as exc:
            raise PermissionError(message) from exc
        return str(candidate_path)

    @classmethod
    def _safe_environment(
        cls,
        executable_dir: Path,
        data_dir: str,
        entries: tuple[tuple[str, str], ...],
    ) -> dict[str, str]:
        """构造不继承宿主 Secret 的最小进程环境。"""
        environment = {
            'PATH': f'{executable_dir}:/usr/local/bin:/usr/bin:/bin',
            'HOME': str(Path(data_dir).resolve()),
            'TMPDIR': str(Path(data_dir).resolve()),
            'PYTHONUNBUFFERED': '1',
        }
        for raw_key, raw_value in entries:
            key = str(raw_key or '').strip().upper()
            value = str(raw_value or '')
            if not cls._ENV_KEY_RE.fullmatch(key):
                raise ValueError(f'本地服务环境变量名非法: {raw_key!r}')
            if any(part in key for part in cls._SENSITIVE_ENV_PARTS):
                raise PermissionError(f'本地服务禁止直接注入敏感环境变量: {key}')
            if '\x00' in value or len(value) > 4096:
                raise ValueError(f'本地服务环境变量值非法: {key}')
            environment[key] = value
        return environment

    @staticmethod
    def _handle(runtime: _LocalServiceRuntime) -> LocalServiceHandle:
        """把内部运行态转换为公开句柄。"""
        return LocalServiceHandle(
            plugin_id=runtime.plugin_id,
            service_id=runtime.service_id,
            port=runtime.port,
            pid=int(runtime.process.pid),
            running=runtime.process.poll() is None,
        )

    def start(
        self,
        plugin_id: str,
        plugin_dir: str,
        data_dir: str,
        spec: LocalServiceStartSpec,
    ) -> LocalServiceHandle:
        """启动插件 venv 内入口并等待端口就绪，成功后登记跨进程观测态。

        监听接口与跨进程代理地址由 spec / 宿主环境变量解析（见
        ``_resolve_bind_host`` / ``_resolve_registration_host``）；``args`` 中的
        ``{host}`` 占位符替换为监听接口。本地表未命中但跨进程注册仍存活时
        直接复用（幂等），避免重复拉起子进程。
        """
        safe_plugin_id = self._validate_identifier(plugin_id, field_name='plugin_id', pattern=self._SERVICE_ID_RE)
        service_id = self._validate_identifier(spec.service_id, field_name='service_id', pattern=self._SERVICE_ID_RE)
        entry_point = self._validate_identifier(
            spec.entry_point,
            field_name='entry_point',
            pattern=self._ENTRY_POINT_RE,
        )
        key = (safe_plugin_id, service_id)
        from .sandbox import host_runtime_context

        # 本地服务是宿主能力：入口 stat、日志文件与子进程都必须脱离插件
        # 沙箱上下文执行，否则持久化 venv 与 /dev/null 会被文件守卫拒绝。
        # 部署环境变量解析（bind_host / registration_host）同属宿主侧关注，
        # 必须放在 host_runtime_context 内：从插件 handler 帧调用时沙箱的
        # 环境守卫对全进程生效，os.environ.get 会静默落回默认值，使跨容器
        # 部署退化为环回监听。
        with self._lock, host_runtime_context():
            bind_host = self._resolve_bind_host(spec)
            registration_host = self._resolve_registration_host(spec, bind_host)
            existing = self._services.get(key)
            if existing is not None and existing.process.poll() is None:
                return self._handle(existing)
            if existing is not None:
                self._close_runtime(existing)
                self._services.pop(key, None)

            # 本地表未命中时回查跨进程注册：其他进程（如 worker）拉起且仍存活
            # 的服务直接复用；注册已陈旧则清理后重新拉起。
            registration = self._read_registry(safe_plugin_id, service_id)
            if registration is not None:
                reg_host = str(registration['host'])
                reg_port = int(registration['port'])
                if self._probe_host_port(reg_host, reg_port):
                    self._renew_registry(safe_plugin_id, service_id, reg_host, reg_port, int(registration['pid']))
                    return self._registered_handle(safe_plugin_id, service_id, registration)
                self._delete_registry(safe_plugin_id, service_id)

            safe_data_dir = self._assert_within(data_dir, data_dir, message='插件数据目录非法')
            safe_cwd = self._assert_within(
                safe_data_dir,
                spec.cwd,
                message='本地服务工作目录必须位于插件数据目录',
            )
            from .venv_manager import PluginVenvManager

            venv_dir = Path(PluginVenvManager().get_venv_dir(plugin_dir))
            executable_dir = venv_dir / 'bin'
            executable = executable_dir / entry_point
            if not executable.is_file() or not os.access(executable, os.X_OK):
                raise FileNotFoundError(f'插件 venv 入口不存在或不可执行: {entry_point}')
            if len(spec.args) > 128:
                raise ValueError('本地服务参数过多')
            port = int(self._port_allocator())
            if port < 1024 or port > 65535:
                raise ValueError('本地服务端口非法')
            arguments: list[str] = []
            for raw_arg in spec.args:
                argument = str(raw_arg).replace('{port}', str(port)).replace('{host}', bind_host)
                if '\x00' in argument or len(argument) > 4096:
                    raise ValueError('本地服务参数非法')
                arguments.append(argument)
            environment = self._safe_environment(executable_dir, safe_data_dir, spec.env)
            log_path = Path(safe_data_dir) / f'local-service-{service_id}.log'
            log_handle = open(log_path, 'ab', buffering=0)
            try:
                process = self._popen_factory(
                    [str(executable), *arguments],
                    cwd=safe_cwd,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            except Exception:
                log_handle.close()
                raise
            runtime = _LocalServiceRuntime(
                plugin_id=safe_plugin_id,
                service_id=service_id,
                port=port,
                process=process,
                log_handle=log_handle,
            )
            self._services[key] = runtime

        timeout = max(0.1, min(float(spec.startup_timeout_seconds), 120.0))
        # 通配/环回绑定沿用注入的健康探测（默认探环回）；具体 IP 绑定直接
        # 探测该地址，避免探错接口误判未就绪。
        probe_host = self._probe_target_host(bind_host)
        if probe_host == '127.0.0.1':
            live_probe = lambda: self._health_probe(port, spec.health_path)  # noqa: E731
        else:
            live_probe = lambda: self._probe_host_port(probe_host, port)  # noqa: E731
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.stop(safe_plugin_id, service_id)
                raise RuntimeError(f'本地服务启动失败，退出码: {process.poll()}')
            if live_probe():
                self._write_registry(safe_plugin_id, service_id, registration_host, port, int(process.pid))
                return self._handle(runtime)
            time.sleep(0.1)
        self.stop(safe_plugin_id, service_id)
        raise TimeoutError(f'本地服务启动超时: {service_id}')

    @classmethod
    def _safe_proxy_path(cls, path: str) -> str:
        """校验只能代理到当前环回服务的相对 URL。"""
        from urllib.parse import unquote, urlsplit

        raw = str(path or '')
        parsed = urlsplit(raw)
        decoded_path = unquote(parsed.path)
        if parsed.scheme or parsed.netloc or not raw.startswith('/'):
            raise ValueError('本地服务代理路径必须是绝对路径片段')
        if '\x00' in decoded_path or '\\' in decoded_path:
            raise ValueError('本地服务代理路径非法')
        if any(segment == '..' for segment in decoded_path.split('/')):
            raise ValueError('本地服务代理路径禁止路径穿越')
        return raw

    def request(
        self,
        plugin_id: str,
        service_id: str,
        *,
        method: str,
        path: str,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes = b'',
        timeout_seconds: float = 15.0,
    ) -> LocalServiceHttpResponse:
        """代理到插件拥有的本地服务并限制头、请求体和响应体。

        优先使用本进程运行态（环回）；本进程未持有时回查跨进程注册，代理
        到注册的对端地址（支持 worker 容器内服务被 django 容器代理）。对端
        连接失败视为服务已停止：清理陈旧注册并按「本地服务未运行」处理。
        """
        safe_path = self._safe_proxy_path(path)
        safe_method = str(method or '').upper()
        if safe_method not in {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'}:
            raise ValueError('本地服务代理方法不受支持')
        payload = bytes(body or b'')
        if len(payload) > self._MAX_REQUEST_BYTES:
            raise ValueError('本地服务代理请求体过大')
        key = (str(plugin_id), str(service_id))
        with self._lock:
            runtime = self._services.get(key)
        via_registry = False
        registration: dict[str, object] | None = None
        target_host = '127.0.0.1'
        target_port: int
        if runtime is not None and runtime.process.poll() is None:
            target_port = runtime.port
        else:
            if runtime is not None:
                with self._lock:
                    if self._services.get(key) is runtime:
                        self._close_runtime(runtime)
                        self._services.pop(key, None)
            registration = self._read_registry(*key)
            if registration is None:
                raise RuntimeError('本地服务未运行')
            via_registry = True
            target_host = str(registration['host'])
            target_port = int(registration['port'])
        forwarded_headers = {
            str(name): str(value)
            for name, value in headers
            if str(name).lower() in self._FORWARDED_REQUEST_HEADERS
        }
        client = self._http_client
        if client is None:
            import requests
            client = requests
        try:
            response = client.request(
                safe_method,
                f'http://{target_host}:{target_port}{safe_path}',
                headers=forwarded_headers,
                data=payload,
                timeout=max(0.1, min(float(timeout_seconds), 30.0)),
                allow_redirects=False,
                stream=True,
            )
        except OSError as exc:
            # 仅对跨进程对端把连接失败判定为服务停止；本进程环回失败
            # 保持原样抛出，避免掩盖代理实现错误。
            if via_registry:
                self._delete_registry(*key)
                raise RuntimeError('本地服务未运行') from exc
            raise
        try:
            content = self._read_limited_response(response)
            response_headers = tuple(
                (str(name), str(value))
                for name, value in dict(response.headers or {}).items()
                if (
                    str(name).lower() not in self._HOP_BY_HOP_HEADERS
                    and str(name).lower() in self._FORWARDED_RESPONSE_HEADERS
                )
            )
            if via_registry and registration is not None:
                self._renew_registry(*key, target_host, target_port, int(registration['pid']))
            return LocalServiceHttpResponse(
                status_code=int(response.status_code),
                headers=response_headers,
                content=content,
            )
        finally:
            close_response = response.close
            if callable(close_response):
                close_response()

    @classmethod
    def _read_limited_response(cls, response: object) -> bytes:
        """流式读取第三方 HTTP 响应，并在分配前执行大小限制。"""
        iter_content = response.iter_content
        if not callable(iter_content):
            content = bytes(response.content or b'')
            if len(content) > cls._MAX_RESPONSE_BYTES:
                raise ValueError('本地服务代理响应体过大')
            return content

        chunks: list[bytes] = []
        total_bytes = 0
        for raw_chunk in iter_content(chunk_size=64 * 1024):
            chunk = bytes(raw_chunk or b'')
            total_bytes += len(chunk)
            if total_bytes > cls._MAX_RESPONSE_BYTES:
                raise ValueError('本地服务代理响应体过大')
            chunks.append(chunk)
        return b''.join(chunks)

    @staticmethod
    def _close_runtime(runtime: _LocalServiceRuntime) -> None:
        """关闭运行态持有的日志句柄。"""
        if not runtime.log_handle.closed:
            runtime.log_handle.close()

    def stop(self, plugin_id: str, service_id: str) -> bool:
        """幂等停止插件拥有的单个服务。

        本进程持有运行态时直接终止子进程；本进程未持有但跨进程注册仍存在
        时，入队停止任务由持有进程（worker）终结子进程，并立即清理注册
        （失败关闭：后续 status/request 按未运行处理）。
        """
        key = (str(plugin_id), str(service_id))
        with self._lock:
            runtime = self._services.pop(key, None)
        if runtime is None:
            registration = self._read_registry(*key)
            if registration is None:
                return False
            return self._dispatch_cross_process_stop(key, int(registration['pid']))
        try:
            if runtime.process.poll() is None:
                runtime.process.terminate()
                try:
                    runtime.process.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    runtime.process.kill()
                    runtime.process.wait(timeout=2.0)
        finally:
            self._close_runtime(runtime)
            self._delete_registry(*key)
        return True

    def _dispatch_cross_process_stop(self, key: tuple[str, str], pid: int) -> bool:
        """把停止请求入队给持有子进程的 worker 进程。"""
        from src.apps.workers.task_queue import TaskQueue

        try:
            TaskQueue.enqueue(
                'default',
                self.LOCAL_SERVICE_STOP_TASK,
                {
                    'plugin_id': key[0],
                    'service_id': key[1],
                    'pid': int(pid),
                },
                idempotency_key=f'local-service-stop:{key[0]}:{key[1]}',
            )
        except Exception as exc:
            Log.error(
                f"[LocalServicePort] 跨进程停止任务入队失败 {key[0]}/{key[1]}: {type(exc).__name__}: {exc}"
            )
            return False
        self._delete_registry(*key)
        return True

    def stop_all(self, plugin_id: str) -> int:
        """停止指定插件的全部本地服务（含跨进程注册项，尽力而为）。"""
        owner_plugin_id = str(plugin_id)
        service_ids = [
            service_id
            for owner_plugin_id_, service_id in tuple(self._services.keys())
            if owner_plugin_id_ == owner_plugin_id
        ]
        for service_id in self._registered_service_ids(owner_plugin_id):
            if service_id not in service_ids:
                service_ids.append(service_id)
        return sum(1 for service_id in service_ids if self.stop(owner_plugin_id, service_id))

    def _registered_service_ids(self, plugin_id: str) -> list[str]:
        """列出指定插件在跨进程注册表中的服务 ID；后端非 Redis 或不可用时返回空。"""
        from src.util.redis_client import get_redis_client

        try:
            client = get_redis_client(write=False)
        except Exception:
            return []
        try:
            service_ids: list[str] = []
            for raw_key in client.scan_iter(
                match=f'{CACHE_PREFIX_LOCAL_SERVICE_REGISTRY}{plugin_id}:*', count=100,
            ):
                key_str = raw_key.decode('utf-8', 'replace') if isinstance(raw_key, bytes) else str(raw_key)
                service_id = key_str.rsplit(':', 1)[-1]
                if service_id:
                    service_ids.append(service_id)
            return service_ids
        except Exception as exc:
            Log.debug(f"[LocalServicePort] 扫描服务注册失败 {plugin_id}: {type(exc).__name__}")
            return []

    def status(self, plugin_id: str, service_id: str) -> LocalServiceHandle:
        """查询插件本地服务状态，未注册时返回停止态句柄。

        本进程未持有时回查跨进程注册：注册地址仍可连接则视为运行中并续写
        TTL；连接失败说明服务已停（启动进程崩溃/已退出），清理陈旧注册。
        """
        key = (str(plugin_id), str(service_id))
        runtime = self._services.get(key)
        if runtime is not None and runtime.process.poll() is None:
            return self._handle(runtime)
        if runtime is not None:
            with self._lock:
                if self._services.get(key) is runtime:
                    self._close_runtime(runtime)
                    self._services.pop(key, None)
        registration = self._read_registry(*key)
        if registration is not None:
            if self._probe_host_port(str(registration['host']), int(registration['port'])):
                self._renew_registry(*key, str(registration['host']), int(registration['port']), int(registration['pid']))
                return self._registered_handle(*key, registration)
            self._delete_registry(*key)
        return LocalServiceHandle(
            plugin_id=key[0],
            service_id=key[1],
            port=0,
            pid=0,
            running=False,
        )


def default_local_service_port_adapter() -> LocalServicePortAdapter:
    """返回进程级默认本地服务端口。"""
    return LocalServicePortAdapter.default()


class NodeServicePortAdapter:
    """把插件请求限制到当前在线节点的认证连接对端。"""

    _default: "NodeServicePortAdapter | None" = None
    _RELAY_ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,100}$')
    _MAX_RELAYS_PER_PLUGIN = 64

    MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024
    MAX_RESPONSE_BODY_BYTES = 64 * 1024 * 1024
    MAX_HEADERS = 64
    ALLOWED_METHODS = frozenset({'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'})
    HOP_BY_HOP_HEADERS = frozenset({
        'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
        'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length',
    })

    @dataclass
    class _TcpRelayRuntime:
        """宿主保存的单个节点 TCP relay 运行态。"""

        plugin_id: str
        relay_id: str
        bind_host: str
        bind_port: int
        public_host: str
        target_node_uuid: str
        target_host: str
        target_port: int
        process: _ManagedLocalProcess

    def __init__(
        self,
        *,
        popen_factory: Callable[..., _ManagedLocalProcess] | None = None,
        relay_port_allocator: Callable[[], int] | None = None,
        relay_health_probe: Callable[[int], bool] | None = None,
    ) -> None:
        """初始化 HTTP 代理与 TCP relay 的进程级运行态。"""
        self._popen_factory = popen_factory or subprocess.Popen
        self._relay_port_allocator = relay_port_allocator or self._allocate_relay_port
        self._relay_health_probe = relay_health_probe or self._probe_relay_port
        self._tcp_relays: dict[tuple[str, str], NodeServicePortAdapter._TcpRelayRuntime] = {}
        self._relay_lock = threading.RLock()
        NodeServicePortAdapter._default = self

    @classmethod
    def default(cls) -> "NodeServicePortAdapter":
        """返回进程级默认节点服务端口。"""
        if cls._default is None:
            cls._default = cls()
        return cls._default

    @classmethod
    def reset(cls) -> None:
        """停止默认实例中的全部 TCP relay 并清空单例。"""
        instance = cls._default
        if instance is not None:
            plugin_ids = {plugin_id for plugin_id, _relay_id in instance._tcp_relays}
            for plugin_id in plugin_ids:
                instance.stop_all_tcp_relays(plugin_id)
        cls._default = None

    @staticmethod
    def _relay_bind_host() -> str:
        """读取并校验 relay 监听地址，只允许环回或任意地址。"""
        configured = str(settings.PLUGIN_NODE_TCP_RELAY_BIND_HOST or '').strip()
        try:
            address = ipaddress.ip_address(configured)
        except ValueError as exc:
            raise ValueError('PLUGIN_NODE_TCP_RELAY_BIND_HOST 必须是 IP 地址') from exc
        if not (address.is_loopback or address.is_unspecified):
            raise ValueError('节点 TCP relay 仅允许监听环回或任意地址')
        return configured

    @staticmethod
    def _relay_public_host() -> str:
        """返回可选的固定外部访问主机名。"""
        return str(settings.PLUGIN_NODE_TCP_RELAY_PUBLIC_HOST or '').strip()

    @classmethod
    def _allocate_relay_port(cls) -> int:
        """从配置的固定端口范围中选择当前可监听端口。"""
        start = int(settings.PLUGIN_NODE_TCP_RELAY_PORT_START)
        end = int(settings.PLUGIN_NODE_TCP_RELAY_PORT_END)
        if start < 1024 or end > 65535 or start > end or end - start + 1 > 1024:
            raise ValueError('节点 TCP relay 端口范围非法')
        bind_host = cls._relay_bind_host()
        for port in range(start, end + 1):
            family = socket.AF_INET6 if ':' in bind_host else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                try:
                    probe.bind((bind_host, port))
                except OSError:
                    continue
                return port
        raise RuntimeError('节点 TCP relay 可用端口已耗尽')

    @staticmethod
    def _probe_relay_port(port: int) -> bool:
        """检查 relay 是否已经开始监听。"""
        bind_host = NodeServicePortAdapter._relay_bind_host()
        probe_host = '::1' if ':' in bind_host else '127.0.0.1'
        try:
            with socket.create_connection((probe_host, int(port)), timeout=0.25):
                return True
        except OSError:
            return False

    @classmethod
    def _relay_handle(cls, runtime: _TcpRelayRuntime) -> NodeTcpRelayHandle:
        """把内部 relay 运行态转换为公开不可变句柄。"""
        return NodeTcpRelayHandle(
            plugin_id=runtime.plugin_id,
            relay_id=runtime.relay_id,
            bind_host=runtime.bind_host,
            bind_port=runtime.bind_port,
            public_host=runtime.public_host,
            target_node_uuid=runtime.target_node_uuid,
            target_port=runtime.target_port,
            pid=int(runtime.process.pid),
            running=runtime.process.poll() is None,
        )

    @staticmethod
    def _close_tcp_relay_runtime(runtime: _TcpRelayRuntime) -> None:
        """幂等终止 relay 子进程。"""
        if runtime.process.poll() is None:
            runtime.process.terminate()
            try:
                runtime.process.wait(timeout=5.0)
            except Exception:
                runtime.process.kill()
                runtime.process.wait(timeout=2.0)

    def start_tcp_relay(
        self,
        plugin_id: str,
        relay_id: str,
        node_uuid: str,
        port: int,
    ) -> NodeTcpRelayHandle:
        """启动只指向宿主解析在线节点目标的 TCP relay。"""
        safe_plugin_id = str(plugin_id or '').strip()
        safe_relay_id = str(relay_id or '').strip()
        if not safe_plugin_id or not self._RELAY_ID_RE.fullmatch(safe_relay_id):
            raise ValueError('节点 TCP relay 标识非法')
        target = self.resolve_target(safe_plugin_id, str(node_uuid), port)
        key = (safe_plugin_id, safe_relay_id)
        with self._relay_lock:
            existing = self._tcp_relays.get(key)
            if (
                existing is not None
                and existing.process.poll() is None
                and existing.target_node_uuid == target.node_uuid
                and existing.target_host == target.host
                and existing.target_port == target.port
            ):
                return self._relay_handle(existing)
            if existing is not None:
                self._close_tcp_relay_runtime(existing)
                self._tcp_relays.pop(key, None)
            owned_count = sum(1 for owner, _relay in self._tcp_relays if owner == safe_plugin_id)
            if owned_count >= self._MAX_RELAYS_PER_PLUGIN:
                raise RuntimeError('插件节点 TCP relay 数量已达上限')

            bind_host = self._relay_bind_host()
            bind_port = int(self._relay_port_allocator())
            command = [
                sys.executable,
                str(Path(__file__).with_name('tcp_relay_runtime.py').resolve()),
                '--bind-host',
                bind_host,
                '--bind-port',
                str(bind_port),
                '--target-host',
                target.host,
                '--target-port',
                str(target.port),
            ]
            try:
                process = self._popen_factory(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except Exception:
                raise
            runtime = self._TcpRelayRuntime(
                plugin_id=safe_plugin_id,
                relay_id=safe_relay_id,
                bind_host=bind_host,
                bind_port=bind_port,
                public_host=self._relay_public_host(),
                target_node_uuid=target.node_uuid,
                target_host=target.host,
                target_port=target.port,
                process=process,
            )
            self._tcp_relays[key] = runtime

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.stop_tcp_relay(safe_plugin_id, safe_relay_id)
                raise RuntimeError(f'节点 TCP relay 启动失败，退出码: {process.poll()}')
            if self._relay_health_probe(bind_port):
                return self._relay_handle(runtime)
            time.sleep(0.05)
        self.stop_tcp_relay(safe_plugin_id, safe_relay_id)
        raise TimeoutError('节点 TCP relay 启动超时')

    def stop_tcp_relay(self, plugin_id: str, relay_id: str) -> bool:
        """幂等停止插件拥有的单个 TCP relay。"""
        key = (str(plugin_id or '').strip(), str(relay_id or '').strip())
        with self._relay_lock:
            runtime = self._tcp_relays.pop(key, None)
        if runtime is None:
            return False
        self._close_tcp_relay_runtime(runtime)
        return True

    def stop_all_tcp_relays(self, plugin_id: str) -> int:
        """停止插件拥有的全部 TCP relay。"""
        safe_plugin_id = str(plugin_id or '').strip()
        relay_ids = tuple(
            relay_id
            for owner, relay_id in tuple(self._tcp_relays)
            if owner == safe_plugin_id
        )
        return sum(
            1
            for relay_id in relay_ids
            if self.stop_tcp_relay(safe_plugin_id, relay_id)
        )

    @staticmethod
    def _validate_port(port: int) -> int:
        """校验节点公开端口。"""
        if isinstance(port, bool):
            raise ValueError('节点服务端口必须是整数')
        try:
            normalized = int(port)
        except (TypeError, ValueError) as exc:
            raise ValueError('节点服务端口必须是整数') from exc
        if normalized < 1 or normalized > 65535:
            raise ValueError('节点服务端口必须在 1 到 65535 之间')
        return normalized

    @staticmethod
    def _validate_path(path: str) -> str:
        """校验代理 URL 路径，拒绝穿越和请求拆分。"""
        normalized = str(path or '/')
        if not normalized.startswith('/'):
            raise ValueError('节点服务代理路径必须以 / 开头')
        if len(normalized) > 8192 or '\x00' in normalized or '\r' in normalized or '\n' in normalized:
            raise ValueError('节点服务代理路径非法')
        path_only = normalized.split('?', 1)[0]
        if '..' in path_only.split('/'):
            raise ValueError('节点服务代理路径禁止路径穿越')
        return normalized

    @classmethod
    def _validate_body(cls, body: bytes) -> bytes:
        """校验并复制有界请求体。"""
        if not isinstance(body, (bytes, bytearray)):
            raise ValueError('节点服务代理请求体必须是 bytes')
        normalized = bytes(body)
        if len(normalized) > cls.MAX_REQUEST_BODY_BYTES:
            raise ValueError('节点服务代理请求体超过 16 MiB 限制')
        return normalized

    @classmethod
    def _request_headers(cls, headers: tuple[tuple[str, str], ...]) -> dict[str, str]:
        """过滤逐跳头和危险头，并限制头数量与长度。"""
        if not isinstance(headers, tuple) or len(headers) > cls.MAX_HEADERS:
            raise ValueError('节点服务代理请求头数量非法')
        result: dict[str, str] = {}
        for raw_name, raw_value in headers:
            name = str(raw_name or '').strip()
            value = str(raw_value or '').strip()
            if not name or name.lower() in cls.HOP_BY_HOP_HEADERS:
                continue
            if len(name) > 128 or len(value) > 8192 or '\r' in value or '\n' in value:
                raise ValueError('节点服务代理请求头非法')
            result[name] = value
        return result

    def resolve_target(
        self,
        plugin_id: str,
        node_uuid: str,
        port: int,
    ) -> NodeServiceTarget:
        """从网关在线路由与认证端点缓存解析节点目标。"""
        from src.apps.node_manager.utils.node_cache import is_node_gateway_online

        safe_plugin_id = str(plugin_id or '').strip()
        safe_node_uuid = str(node_uuid or '').strip()
        safe_port = self._validate_port(port)
        if not safe_plugin_id or not safe_node_uuid:
            raise PermissionError('节点服务端点不可用')
        if not is_node_gateway_online(safe_node_uuid):
            raise PermissionError('节点服务端点不可用')
        endpoint = cache.get(f'{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{safe_node_uuid}')
        if isinstance(endpoint, dict):
            host = str(endpoint.get('host') or '').strip()
        else:
            from src.apps.node_manager.models import Node
            node = Node.objects.filter(uuid=safe_node_uuid).only('ip').first()
            host = str(node.ip or '').strip() if node is not None else ''
        if not host:
            raise PermissionError('节点服务端点不可用')
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise PermissionError('节点服务端点地址非法') from exc
        if address.is_multicast or address.is_unspecified:
            raise PermissionError('节点服务端点地址非法')
        return NodeServiceTarget(
            plugin_id=safe_plugin_id,
            node_uuid=safe_node_uuid,
            host=host,
            port=safe_port,
        )

    def request(
        self,
        plugin_id: str,
        node_uuid: str,
        port: int,
        *,
        method: str,
        path: str,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes = b'',
        timeout_seconds: float = 15.0,
    ) -> NodeServiceHttpResponse:
        """向受控节点目标发送有界 HTTP 请求。"""
        safe_method = str(method or '').upper()
        if safe_method not in self.ALLOWED_METHODS:
            raise ValueError('节点服务代理 HTTP 方法不允许')
        safe_path = self._validate_path(path)
        safe_body = self._validate_body(body)
        safe_headers = self._request_headers(headers)
        timeout = max(1.0, min(float(timeout_seconds), 60.0))
        target = self.resolve_target(plugin_id, node_uuid, port)
        connection = http.client.HTTPConnection(target.host, target.port, timeout=timeout)
        try:
            connection.request(safe_method, safe_path, body=safe_body, headers=safe_headers)
            response = connection.getresponse()
            content = response.read(self.MAX_RESPONSE_BODY_BYTES + 1)
            if len(content) > self.MAX_RESPONSE_BODY_BYTES:
                raise ValueError('节点服务代理响应体超过 64 MiB 限制')
            response_headers = tuple(
                (str(name), str(value))
                for name, value in response.getheaders()
                if str(name).lower() not in self.HOP_BY_HOP_HEADERS
            )
            return NodeServiceHttpResponse(
                status_code=int(response.status),
                headers=response_headers,
                content=bytes(content),
            )
        finally:
            connection.close()


def default_node_service_port_adapter() -> NodeServicePortAdapter:
    """返回节点服务代理端口适配器。"""
    return NodeServicePortAdapter.default()


class SchedulerPortAdapter:
    """SchedulerPort 实现：插件 job 只入队 worker，不内联执行。"""

    _default: "SchedulerPortAdapter | None" = None

    PLUGIN_SCHEDULER_QUEUE = "plugin-scheduler"
    def __init__(self, *, runner=None, task_queue_cls=None, queue_grant_resolver=None):
        """初始化调度端口适配器（注入 runner / 任务队列 / 专用队列授权解析）。"""
        self._runner = runner or _InProcessSchedulerRunner()
        if task_queue_cls is None:
            from src.apps.workers.task_queue import TaskQueue
            task_queue_cls = TaskQueue
        if queue_grant_resolver is None:
            from src.apps.plugin.core.dedicated_queue import scheduler_queue_grant
            queue_grant_resolver = scheduler_queue_grant
        self._queue_grant_resolver = queue_grant_resolver
        self._task_queue_cls = task_queue_cls
        self._jobs: dict[str, SchedulerJobSpec] = {}
        self._job_lanes: dict[str, str | None] = {}
        self._last_dispatch: dict[tuple[str, str, str], float] = {}
        SchedulerPortAdapter._default = self

    @classmethod
    def reset(cls):
        """清除默认实例（测试与重载场景）。"""
        cls._default = None

    @classmethod
    def default(cls) -> "SchedulerPortAdapter":
        """返回进程级默认调度端口适配器。"""
        if cls._default is None:
            cls._default = SchedulerPortAdapter()
        return cls._default

    @staticmethod
    def _namespaced_job_id(plugin_id: str, job_id: str) -> str:
        """构造插件命名空间化的 job ID。"""
        return f"plugin:{plugin_id}:{job_id}"

    @staticmethod
    def _idempotency_key(spec: SchedulerJobSpec, tick_ts: int) -> str:
        """构造单次触发的幂等键（同秒重复触发自动去重）。"""
        return f"sched:{spec.plugin_id}:{spec.job_id}:{tick_ts}"

    def _tick(self, spec: SchedulerJobSpec, dedicated: str | None = None) -> None:
        """把一次调度触发入队到 worker（专用队列时先复核授权）。"""
        tick_ts = int(time.time())
        if dedicated is not None and self._queue_grant_resolver(spec) != dedicated:
            raise PermissionError("Dedicated scheduler queue grant changed")
        key = (spec.plugin_id, spec.job_id, spec.task_type)
        eligible = dedicated is None and not spec.payload and isinstance(spec.schedule, IntervalSchedule) and spec.schedule.seconds == 1
        if eligible:
            from src.plugin_sdk.schedule_demand import MAX_IDLE_SECONDS
            from .schedule_demand import verified_idle
            now = time.monotonic()
            previous = self._last_dispatch.get(key)
            if (previous is not None and 0 <= now - previous < MAX_IDLE_SECONDS
                    and verified_idle(spec.plugin_id, spec.job_id, now_ms=int(time.time() * 1000))):
                return
        options = ({"coalesce_key": f"sched:{spec.plugin_id}:{spec.job_id}"}
                   if (dedicated or eligible) and spec.single_instance else {})
        self._task_queue_cls.enqueue(
            queue=dedicated or self.PLUGIN_SCHEDULER_QUEUE,
            task_type=spec.task_type,
            payload=dict(spec.payload or {}),
            idempotency_key=self._idempotency_key(spec, tick_ts),
            **options,
        )
        if eligible:
            self._last_dispatch[key] = now

    def start(self) -> bool:
        """启动内部调度器（驱动已注册的 interval/cron 任务）。

        • 嵌入式 worker 模式下：由 ``start_embedded_worker_if_needed``
          调用，与 worker 线程同进程运行。
        • 独立 scheduler 模式下：由 ``run_scheduler`` 命令显式调用。
        ``AppConfig.ready()`` 永远不调用此方法（遵守 AGENTS.md 约束）。
        """
        return self._runner.start()

    def stop(self) -> None:
        """停止内部调度器。"""
        self._runner.stop()

    def register_job(self, spec: SchedulerJobSpec, *, replace: bool = False) -> None:
        """注册插件调度任务。

        默认拒绝重复注册（API 契约的一部分）。插件重载路径显式传入
        ``replace=True``：宿主会以新定义替换同一命名空间下的旧 job，使
        重载幂等，同时保留跨插件占用同名 job 的拒绝语义。

        替换是「先注册新定义、成功后再移除旧定义」：若新 schedule 不被支持
        或 APScheduler 抛错，旧 job 仍然可用，不会出现"插件失去定时任务"
        的空窗。
        """
        namespaced = self._namespaced_job_id(spec.plugin_id, spec.job_id)
        # Resolve only during registration for ordinary jobs. Dedicated
        # producers also recheck the exact live grant before each dispatch.
        dedicated = self._queue_grant_resolver(spec)
        existing = self._jobs.get(namespaced)
        old_lane = self._job_lanes.get(namespaced)
        if existing is not None:
            if existing.plugin_id != spec.plugin_id:
                raise PermissionError("无权注册其他插件的调度任务")
            if not replace:
                raise ValueError(f"调度任务已存在: {namespaced}")
            # 先摘除旧触发器但保留 spec 以便失败回滚，再注册新定义。
            self._runner.remove_job(namespaced)
            self._jobs.pop(namespaced, None)
            self._job_lanes.pop(namespaced, None)

        def tick(spec=spec, dedicated=dedicated):
            """APScheduler 触发回调：把本次触发入队 worker。"""
            self._tick(spec, dedicated)

        try:
            if isinstance(spec.schedule, IntervalSchedule):
                self._runner.add_interval_job(
                    tick,
                    namespaced,
                    spec.schedule.seconds,
                    owner=spec.plugin_id,
                )
            elif isinstance(spec.schedule, CronSchedule):
                self._runner.add_cron_job(
                    tick,
                    namespaced,
                    hour=spec.schedule.hour,
                    minute=spec.schedule.minute,
                    day_of_week=spec.schedule.day_of_week,
                    owner=spec.plugin_id,
                )
            else:
                raise ValueError("不支持的调度类型")
        except Exception:
            # 回滚：把旧定义放回 runner，避免重载失败后插件彻底失去该 job。
            if existing is not None:
                self._restore_job(existing, namespaced, old_lane)
            raise
        self._jobs[namespaced] = spec
        self._job_lanes[namespaced] = dedicated
        self._last_dispatch.pop((spec.plugin_id, spec.job_id, spec.task_type), None)

    def _restore_job(self, spec: SchedulerJobSpec, namespaced: str, dedicated: str | None) -> None:
        """把先前被替换掉的 job 定义重新挂到 runner 上（尽力而为）。"""
        def tick(spec=spec, dedicated=dedicated):
            """APScheduler 触发回调：把本次触发入队 worker。"""
            self._tick(spec, dedicated)

        try:
            if isinstance(spec.schedule, IntervalSchedule):
                self._runner.add_interval_job(
                    tick, namespaced, spec.schedule.seconds, owner=spec.plugin_id,
                )
            elif isinstance(spec.schedule, CronSchedule):
                self._runner.add_cron_job(
                    tick, namespaced,
                    hour=spec.schedule.hour,
                    minute=spec.schedule.minute,
                    day_of_week=spec.schedule.day_of_week,
                    owner=spec.plugin_id,
                )
            else:
                return
        except Exception:
            return
        self._jobs[namespaced] = spec
        self._job_lanes[namespaced] = dedicated

    def unregister_job(self, plugin_id: str, job_id: str) -> None:
        """注销指定插件的调度任务；同名 job 属于其他插件时拒绝。

        Raises:
            PermissionError: job 属于其他插件时抛出。
        """
        namespaced = self._namespaced_job_id(plugin_id, job_id)
        if namespaced not in self._jobs:
            if any(spec.job_id == job_id for spec in self._jobs.values()):
                raise PermissionError("无权注销其他插件的调度任务")
            return
        self._runner.remove_job(namespaced)
        spec = self._jobs.pop(namespaced)
        self._last_dispatch.pop((spec.plugin_id, spec.job_id, spec.task_type), None)
        self._job_lanes.pop(namespaced, None)

    def unregister_plugin_jobs(self, plugin_id: str) -> tuple[str, ...]:
        """幂等地移除一个插件名下的全部调度任务。"""
        owner = str(plugin_id or "").strip()
        namespaced_ids = tuple(
            namespaced
            for namespaced, spec in tuple(self._jobs.items())
            if spec.plugin_id == owner
        )
        for namespaced in namespaced_ids:
            self._runner.remove_job(namespaced)
            spec = self._jobs.pop(namespaced)
            self._last_dispatch.pop((spec.plugin_id, spec.job_id, spec.task_type), None)
            self._job_lanes.pop(namespaced, None)
        return namespaced_ids

    def list_jobs(self, plugin_id: str) -> tuple[SchedulerJobSpec, ...]:
        """列出指定插件已注册的全部调度任务 spec。"""
        return tuple(spec for spec in self._jobs.values() if spec.plugin_id == plugin_id)


class _InProcessSchedulerRunner:
    """使用 APScheduler BackgroundScheduler 驱动插件定时任务。

    真正调用 ``SchedulerPortAdapter._tick``，将任务入队到 worker
    ``plugin-scheduler`` 队列；由独立 / 嵌入式 worker 消费后调用已注册
    的 ``host_register_worker_handler`` 处理器。

    严格遵守 AGENTS.md：

    • ``AppConfig.ready()`` 不会构造此对象（只在 worker / scheduler
      runtime 中构造）。
    • 自身持有 Redis 单实例锁；即使部署多个 scheduler 或误启动多个
      runtime，也只允许一个进程生产插件定时任务。
    """

    def __init__(
        self,
        *,
        lock=None,
        lock_ttl: int = 120,
        refresh_interval_seconds: float = 30.0,
    ):
        """初始化进程内调度 runner（Redis 单实例锁 + APScheduler）。"""
        from apscheduler.schedulers.background import BackgroundScheduler
        from src.apps.scheduler.locks import SchedulerLock

        self._scheduler: BackgroundScheduler | None = None
        self._jobs: dict[str, str] = {}
        self._started = False
        self._lock = lock or SchedulerLock("plugin_scheduler_port", ttl=lock_ttl)
        self._lock_acquired = False
        self._refresh_interval_seconds = max(1.0, float(refresh_interval_seconds))
        self._refresh_stop_event = threading.Event()
        self._refresh_thread: threading.Thread | None = None
        self._state_lock = threading.RLock()

    def _ensure_scheduler(self):
        """惰性构造 BackgroundScheduler（UTC、合并触发、单实例）。"""
        if self._scheduler is None:
            from apscheduler.schedulers.background import BackgroundScheduler
            self._scheduler = BackgroundScheduler(
                timezone="UTC",
                job_defaults={
                    "coalesce": True,
                    "max_instances": 1,
                    "misfire_grace_time": 60,
                },
            )
        return self._scheduler

    def start(self) -> bool:
        """获取单实例锁并启动调度器；锁被其他实例持有时跳过。"""
        with self._state_lock:
            if self._started:
                return True
            if not self._lock.acquire():
                # 锁实现可能只提供 acquire/release（轻量锁与测试替身）；
                # 持有者信息属可选诊断能力，缺失时退化为「未知」而不是崩溃。
                current_owner = read_optional_member(self._lock, lambda member: member.current_owner, None)
                holder = current_owner() if callable(current_owner) else None
                Log.info(
                    "[SchedulerPortAdapter] 另一实例持有单实例锁，跳过启动"
                    f"（持有者={holder or '未知'}，本进程={read_optional_member(self._lock, lambda member: member.owner, '')}）"
                )
                return False
            self._lock_acquired = True
            sched = self._ensure_scheduler()
            if not sched.running:
                try:
                    sched.start()
                except Exception as exc:
                    Log.error(f"[SchedulerPortAdapter] BackgroundScheduler 启动失败: {exc}")
                    self._release_lock()
                    return False
            self._started = True
            self._record_jobs()
            self._refresh_stop_event.clear()
            self._refresh_thread = threading.Thread(
                target=self._refresh_lock_loop,
                name="plugin-scheduler-lock-refresh",
                daemon=True,
            )
            self._refresh_thread.start()
        Log.info(
            f"[SchedulerPortAdapter] 调度器已持单实例锁启动，驱动 {len(self._jobs)} 个插件定时任务"
        )
        return True

    def stop(self) -> None:
        """停止续期线程与调度器并释放单实例锁。"""
        with self._state_lock:
            self._refresh_stop_event.set()
            refresh_thread = self._refresh_thread
            self._refresh_thread = None
            scheduler = self._scheduler
            was_started = self._started
            self._started = False
        if refresh_thread is not None and refresh_thread is not threading.current_thread():
            refresh_thread.join(timeout=1.0)
        if was_started and scheduler is not None:
            try:
                scheduler.shutdown(wait=False)
            except Exception as exc:
                Log.warning(f"[SchedulerPortAdapter] 调度器停止失败: {exc}")
        self._release_lock()

    def _release_lock(self) -> None:
        """释放已持有的单实例锁（未持有时为空操作）。"""
        if not self._lock_acquired:
            return
        self._lock_acquired = False
        self._lock.release()

    def _refresh_lock_loop(self) -> None:
        """周期性续期单实例锁；续期失败即停止本进程调度生产。"""
        while not self._refresh_stop_event.wait(self._refresh_interval_seconds):
            with self._state_lock:
                if not self._started:
                    return
            if self._lock.refresh():
                self._record_jobs()
                continue
            Log.warning("[SchedulerPortAdapter] 单实例锁续期失败，停止插件调度生产器")
            with self._state_lock:
                self._lock_acquired = False
            self.stop()
            return

    def _record_jobs(self) -> None:
        """把当前 job 及其触发器快照写入分布式锁记录（诊断用）。"""
        from src.apps.scheduler.locks import SchedulerLock

        scheduler = self._scheduler
        if scheduler is not None and isinstance(self._lock, SchedulerLock):
            self._lock.record_jobs({job.id: str(job.trigger) for job in scheduler.get_jobs()})

    def add_interval_job(self, func, job_id, seconds, *, owner="scheduler"):
        """注册间隔触发的 APScheduler 任务（同 ID 覆盖）。"""
        from apscheduler.triggers.interval import IntervalTrigger
        sched = self._ensure_scheduler()
        sched.add_job(
            func,
            IntervalTrigger(seconds=int(seconds)),
            id=job_id,
            replace_existing=True,
            coalesce=True,
            max_instances=1,
            misfire_grace_time=60,
        )
        self._jobs[job_id] = owner
        if self._started and not sched.running:
            sched.start()

    def add_cron_job(self, func, job_id, *, hour="*", minute="0", day_of_week="*", owner="scheduler"):
        """注册 cron 触发的 APScheduler 任务（同 ID 覆盖）。"""
        from apscheduler.triggers.cron import CronTrigger
        sched = self._ensure_scheduler()
        sched.add_job(
            func,
            CronTrigger(hour=hour, minute=minute, day_of_week=day_of_week),
            id=job_id,
            replace_existing=True,
            coalesce=True,
            max_instances=1,
            misfire_grace_time=60,
        )
        self._jobs[job_id] = owner
        if self._started and not sched.running:
            sched.start()

    def remove_job(self, job_id):
        """移除指定 job；返回是否确实存在过。"""
        existed = self._jobs.pop(job_id, None) is not None
        if self._scheduler is not None:
            from apscheduler.jobstores.base import JobLookupError
            try:
                self._scheduler.remove_job(job_id)
                existed = True
            except JobLookupError:
                pass
        return existed


def default_scheduler_port_adapter() -> SchedulerPortAdapter:
    """返回进程级默认调度端口适配器。"""
    return SchedulerPortAdapter.default()


class PerProcessGpuPortAdapter:
    """按进程 GPU 采样端口实现：节点级开关、参数配置与审计。"""

    CONFIG_TTL_SECONDS = 7 * 24 * 3600

    def __init__(self, *, process_rpc=None, audit_publisher=None, cache_backend=None):
        """初始化按进程 GPU 采样端口适配器（注入 RPC / 审计 / 缓存）。"""
        self._process_rpc = process_rpc or default_process_rpc
        self._audit_publisher = audit_publisher
        self._cache = cache_backend or cache

    @staticmethod
    def _check_node_access(actor_context: ActorContext, node_uuid: str) -> None:
        """校验 actor 是否有权操作该节点的采样。

        ``is_superuser`` 由插件自报，不能作为放行依据；否则任何声明了
        ``plugin.gpu_process.enable`` 的插件都能对任意节点下发采集动作。
        因此这里只认显式的节点授权列表，超管身份也必须先被宿主折算成
        具体的可见节点。
        """
        if str(node_uuid) in tuple(actor_context.allowed_nodes or ()):
            return
        raise PermissionError(f"actor 无权访问节点: {node_uuid}")

    @staticmethod
    def _config_key(node_uuid: str) -> str:
        """构造节点级采样配置的缓存键。"""
        return f"per_process_gpu:config:{node_uuid}"

    @staticmethod
    def _payload_from_config(config: PerProcessGpuConfig) -> dict:
        """把冻结配置对象转换为可缓存的普通字典。"""
        return {
            "enabled": config.enabled,
            "sample_interval_seconds": config.sample_interval_seconds,
            "batch_seconds": config.batch_seconds,
            "max_samples_per_batch": config.max_samples_per_batch,
            "disabled_reason": config.disabled_reason,
            "owner_plugin_id": config.owner_plugin_id,
        }

    def _save_config(self, node_uuid: str, config: PerProcessGpuConfig) -> None:
        """把采样配置写入缓存（带 TTL）。"""
        self._cache.set(self._config_key(node_uuid), self._payload_from_config(config), timeout=self.CONFIG_TTL_SECONDS)

    def _dispatch(self, actor_context: ActorContext, node_uuid: str, mode: str, config: PerProcessGpuConfig) -> None:
        """把采样配置变更下发到节点。"""
        self._process_rpc.configure_per_proc_gpu(
            node_uuid,
            mode=mode,
            enabled=bool(config.enabled),
            sample_interval_seconds=int(config.sample_interval_seconds),
            batch_seconds=int(config.batch_seconds),
            max_samples_per_batch=int(config.max_samples_per_batch),
            actor_user_id=actor_context.user_id,
        )

    def _audit(self, user_id: int | None, action: str, node_uuid: str) -> None:
        """写入采样开关审计（优先注入的审计发布器）。"""
        if self._audit_publisher is not None:
            self._audit_publisher.write_audit(user_id, action, "per_process_gpu", f"node_uuid={node_uuid}")
            return
        write_registered_audit(actor=user_id, action_id=action, content=f"node_uuid={node_uuid}")

    def enable(
        self,
        actor_context: ActorContext,
        spec: PerProcessGpuEnableSpec | str,
        *,
        owner_plugin_id: str = "",
        **kwargs,
    ) -> None:
        """启用节点按进程 GPU 采样并写配置、下发、审计。"""
        if not isinstance(spec, PerProcessGpuEnableSpec):
            spec = PerProcessGpuEnableSpec(
                node_uuid=str(spec or ""),
                sample_interval_seconds=int(kwargs.get("sample_interval_seconds") or 5),
                batch_seconds=int(kwargs.get("batch_seconds") or 30),
                max_samples_per_batch=int(kwargs.get("max_samples_per_batch") or 60),
            )
        self._check_node_access(actor_context, spec.node_uuid)
        config = PerProcessGpuConfig(
            enabled=True,
            sample_interval_seconds=spec.sample_interval_seconds,
            batch_seconds=spec.batch_seconds,
            max_samples_per_batch=spec.max_samples_per_batch,
            owner_plugin_id=str(owner_plugin_id or ""),
        )
        self._save_config(spec.node_uuid, config)
        self._dispatch(actor_context, spec.node_uuid, "enable", config)
        self._audit(actor_context.user_id, "plugin.per_process_gpu.enable", spec.node_uuid)

    def disable(
        self,
        actor_context: ActorContext,
        node_uuid: str,
        *,
        owner_plugin_id: str = "",
        allow_anonymous: bool = False,
    ) -> None:
        """关闭节点采样。

        ``allow_anonymous`` 仅供宿主在无可信最终用户的插件 Worker 清理路径
        使用：此时不按 actor 的可见节点校验，而是要求缓存中的配置归属与
        调用插件一致，避免任意插件关闭其他插件开启的采样。
        """
        node_uuid = str(node_uuid or "").strip()
        if allow_anonymous:
            import uuid as uuid_module

            try:
                uuid_module.UUID(node_uuid)
            except (TypeError, ValueError) as exc:
                raise PermissionError(f"节点标识非法: {node_uuid}") from exc
            current = self._cached_config(node_uuid)
            if current is None or not current.enabled:
                return
            if not owner_plugin_id or current.owner_plugin_id != owner_plugin_id:
                raise PermissionError(f"插件无权关闭其他来源开启的采样: {node_uuid}")
        else:
            self._check_node_access(actor_context, node_uuid)
            current = self.get_node_config(actor_context, node_uuid)
        config = PerProcessGpuConfig(
            enabled=False,
            sample_interval_seconds=(current.sample_interval_seconds if current else 5),
            batch_seconds=(current.batch_seconds if current else 30),
            max_samples_per_batch=(current.max_samples_per_batch if current else 60),
            disabled_reason="disabled_by_host",
            owner_plugin_id=(current.owner_plugin_id if current else str(owner_plugin_id or "")),
        )
        self._save_config(node_uuid, config)
        self._dispatch(actor_context, node_uuid, "disable", config)
        self._audit(actor_context.user_id, "plugin.per_process_gpu.disable", node_uuid)

    def configure(
        self,
        actor_context: ActorContext,
        node_uuid: str,
        config: PerProcessGpuConfig | dict,
        *,
        owner_plugin_id: str = "",
    ) -> None:
        """更新节点采样配置（重建冻结对象以保证范围约束生效）。"""
        node_uuid = str(node_uuid or "").strip()
        # 即便入参已是配置实例也重建一次：冻结 dataclass 可被 object.__setattr__
        # 绕过校验，重建才能保证范围约束生效。
        config = PerProcessGpuConfig(
            enabled=config.enabled,
            sample_interval_seconds=config.sample_interval_seconds,
            batch_seconds=config.batch_seconds,
            max_samples_per_batch=config.max_samples_per_batch,
            disabled_reason=config.disabled_reason,
            owner_plugin_id=(
                str(owner_plugin_id or "") or config.owner_plugin_id
            ),
        ) if isinstance(config, PerProcessGpuConfig) else PerProcessGpuConfig(**dict(config or {}))
        self._check_node_access(actor_context, node_uuid)
        self._save_config(node_uuid, config)
        self._dispatch(actor_context, node_uuid, "configure", config)
        self._audit(actor_context.user_id, "plugin.per_process_gpu.configure", node_uuid)

    def _cached_config(self, node_uuid: str) -> PerProcessGpuConfig | None:
        """读取缓存配置，不执行 actor 节点授权（仅限内部/匿名归属校验）。"""
        value = self._cache.get(self._config_key(node_uuid))
        if not isinstance(value, dict):
            return None
        return PerProcessGpuConfig(
            enabled=bool(value.get("enabled", False)),
            sample_interval_seconds=_clamp_int(
                value.get("sample_interval_seconds"), 5, 1, 300,
            ),
            batch_seconds=_clamp_int(value.get("batch_seconds"), 30, 1, 600),
            max_samples_per_batch=_clamp_int(
                value.get("max_samples_per_batch"), 60, 1, 10000,
            ),
            disabled_reason=str(value.get("disabled_reason") or ""),
            owner_plugin_id=str(value.get("owner_plugin_id") or ""),
        )

    def get_node_config(self, actor_context: ActorContext, node_uuid: str) -> PerProcessGpuConfig | None:
        """读取缓存的采样配置，对历史越界值做钳制而不抛错。

        旧版本可能写入过超出当前上限的采样参数；升级后这些缓存仍存活
        （TTL 7 天）。若直接重建配置对象会抛 ValueError，导致 `disable`
        永久失败、节点采样关不掉。因此这里按上限钳制后返回。
        """
        node_uuid = str(node_uuid or "").strip()
        self._check_node_access(actor_context, node_uuid)
        return self._cached_config(node_uuid)

    def get_config(self, actor_context: ActorContext, node_uuid: str) -> PerProcessGpuConfig | None:
        """读取节点采样配置（与 ``get_node_config`` 等价的兼容入口）。"""
        return self.get_node_config(actor_context, node_uuid)


def default_per_process_gpu_port_adapter() -> PerProcessGpuPortAdapter:
    """返回按进程加速器采样端口的宿主默认实例。"""
    return PerProcessGpuPortAdapter()


def _clamp_int(value: object, default: int, minimum: int, maximum: int) -> int:
    """把缓存值钳制到合法区间，非法或缺省时回落到默认值。"""
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    if number < minimum:
        return minimum
    if number > maximum:
        return maximum
    return number


# These exact fixed Node guard errors contain no resource path or source bytes.
# Unknown, malformed and attacker-controlled text is never returned or cached.
_GUARDED_ARTIFACT_NODE_FAILURE_CODES = {
    "guarded artifact requires exact stopped current workload": "workload_not_stopped",
    "workload already closed; late action refused": "workload_closed",
    "guarded artifact directory differs from workload output root": "output_root_mismatch",
    "guarded artifact transfer plan changed": "plan_changed",
    "guarded artifact plan identity mismatch": "plan_changed",
    "guarded artifact chunk outside immutable plan": "range_rejected",
    "guarded artifact identity changed": "source_changed",
    "guarded artifact changed while reading": "source_changed",
    "guarded artifact archive changed": "source_changed",
    "guarded artifact archive changed while reading": "source_changed",
    "guarded artifact source unavailable": "source_unavailable",
    "previous host operation is still draining; retry after completion": "owner_busy",
    "guarded artifact collection retired": "owner_retired",
}


def _guarded_artifact_node_failure(res, plugin_id, action, request_id):
    """把节点守卫制品失败响应映射为固定错误码（不透传原始文本）。"""
    if (type(res) is dict and res.get("ok") is False and res.get("plugin_id") == plugin_id
            and res.get("action") == action and res.get("request_id") == request_id):
        detail = res.get("error")
        if type(detail) is str:
            return _GUARDED_ARTIFACT_NODE_FAILURE_CODES.get(detail, "node_action_unavailable")
    return "node_action_unavailable"


class HostOpsPortAdapter:
    """宿主节点操作端口实现：文件 / Docker / 插件 action 派发与结果缓存。"""

    OPERATION_CACHE_INDEX_PREFIX = "plugin_node_operation"
    OPERATION_CACHE_TTL_SECONDS = 120

    def __init__(self, plugin_id: str):
        """绑定插件标识（action 派发命名空间校验用）。"""
        self.plugin_id = str(plugin_id or "").strip()

    @staticmethod
    def _validate_remote_file_path(path: str) -> str:
        """校验远端文件路径：绝对、规范化且含文件名。

        Raises:
            ValueError: 路径不满足安全要求时抛出。
        """
        path = str(path or "").strip()
        if not path.startswith("/"):
            raise ValueError("remote path 必须是绝对路径")
        normalized = posixpath.normpath(path)
        if normalized != path or path.endswith("/"):
            raise ValueError("remote path 不安全")
        if not posixpath.basename(path):
            raise ValueError("remote path 必须包含文件名")
        return path

    def dispatch_node_file_action(self, actor_context, node_uuid: str, operation: str, payload: dict) -> dict:
        """派发节点文件操作并缓存响应，返回 request_id 与状态。"""
        request_id = str(uuid.uuid4())
        request_user_id = int((actor_context or {}).get("user_id") or 0) if isinstance(actor_context, dict) else actor_context.user_id
        response_cache_key = f"node_file_action:{node_uuid}:{request_id}"
        result = default_file_rpc.dispatch_file_action(
            str(node_uuid),
            operation,
            {"request_id": request_id, **dict(payload or {})},
            actor_user_id=request_user_id,
        )
        status = "completed" if result.get("ok") else "failed"
        cache.set(response_cache_key, {"status": status, "result": result, "error": result.get("error") or ""}, timeout=300)
        self._index_operation_cache_key(request_id, response_cache_key)
        return {"request_id": request_id, "status": status, "result": result}

    def dispatch_docker_action(self, actor_context, node_uuid: str, resource: str, operation: str, payload: dict) -> dict:
        """派发节点 Docker 资源操作并缓存响应。"""
        request_id = str(uuid.uuid4())
        resource = str(resource or "").strip()
        operation = str(operation or "").strip()
        request_user_id = int((actor_context or {}).get("user_id") or 0) if isinstance(actor_context, dict) else actor_context.user_id
        response_cache_key = f"docker_action:{node_uuid}:{request_id}"
        result = default_docker_rpc.dispatch_action(
            str(node_uuid),
            resource,
            operation,
            {"request_id": request_id, **dict(payload or {})},
            actor_user_id=request_user_id,
        )
        status = "completed" if result.get("ok") else "failed"
        cache.set(response_cache_key, {"status": status, "result": result, "error": result.get("error") or result.get("message") or ""}, timeout=300)
        self._index_operation_cache_key(request_id, response_cache_key)
        return {
            "request_id": request_id,
            "status": status,
            "resource": resource,
            "operation": operation,
            "result": result,
        }

    @staticmethod
    def _node_supports_output_batch(node_uuid: str) -> str | None:
        from asgiref.sync import async_to_sync
        from src.apps.core.realtime.gateway_client import default_gateway_client

        try:
            return async_to_sync(default_gateway_client.output_batch_gateway)(node_uuid)
        except Exception:
            return None

    @staticmethod
    def _node_supports_output_gap(node_uuid: str) -> str | None:
        from asgiref.sync import async_to_sync
        from src.apps.core.realtime.gateway_client import default_gateway_client
        try:
            return async_to_sync(default_gateway_client.output_batch_gateway)(node_uuid,minimum_protocol=32)
        except Exception:
            return None

    @staticmethod
    def _gap_probe_route(node_uuid,job_id,handle):
        from asgiref.sync import async_to_sync
        from src.apps.core.realtime.gateway_client import default_gateway_client,_read_gateway_route_from_redis
        try:
            route = _read_gateway_route_from_redis(node_uuid)
            epoch = route.get("conn_epoch") if isinstance(route,dict) else None
            address = route.get("internal_grpc_addr") if isinstance(route,dict) else None
            if (type(epoch) is not str or re.fullmatch(r"[0-9]{1,16}-[0-9]{1,20}-[0-9a-f]{8}",epoch) is None
                    or not isinstance(address,str) or not address):
                return None
            key = "plugin_node_operation:output-gap-probe:" + hashlib.sha256(
                f"{node_uuid}\0{job_id}\0{handle}\0{epoch}".encode()).hexdigest()
            if not cache.add(key,"pending",timeout=10):
                return None
            gateway = async_to_sync(default_gateway_client.output_batch_gateway)(
                node_uuid,minimum_protocol=32,probe_guard=True)
            return (gateway,epoch,key) if gateway == address else None
        except Exception:
            return None

    def dispatch_node_action(self, actor_context, node_uuid: str, action: str, payload: dict) -> dict:
        """派发插件自身命名空间的节点 action。

        仅允许 ``plugin:<本插件>:`` 前缀且已声明 Panel 下发方向的 action；
        受保护输入与输出信封键只能由宿主注入。

        Raises:
            ValueError: action 为空时抛出。
            PermissionError: 命名空间、声明或签名校验失败时抛出。
        """
        action = str(action or "").strip()
        if not action:
            raise ValueError("action 必填")
        expected_prefix = f"plugin:{self.plugin_id}:"
        if not action.startswith(expected_prefix):
            raise PermissionError("插件只能派发自身命名空间的节点 action")
        from src.apps.plugin.core.registry import PluginRegistry

        action_info = PluginRegistry().get_node_action(action)
        if not action_info or action_info.get('direction') not in {'panel_to_node', 'bidirectional'}:
            raise PermissionError("插件未声明该 Panel 下发节点 action")
        payload = dict(payload or {})
        if set(payload) & {"output_envelope_key","output_batch_protocol","output_gap_protocol","output_gap_conn_epoch"}:
            raise PermissionError("output envelope key is supplied only by the authenticated host")
        suffix = action.removeprefix(expected_prefix)
        if "artifact_envelope_key" in payload:
            raise PermissionError("artifact envelope key is supplied only by the authenticated host")
        guarded_chunk = suffix == "collect_chunk"
        if guarded_chunk:
            if not action_info.get("needs_signature"):
                raise PermissionError("guarded artifact chunk requires signed node action")
            from django.conf import settings
            from src.apps.node_manager.services.artifact_chunk_envelope import host_public_key
            try:
                payload["artifact_envelope_key"] = host_public_key(str(node_uuid), action, payload,
                                                                  secret=settings.SECRET_KEY)
            except Exception:
                raise PermissionError("invalid guarded artifact request scope") from None
        from src.apps.plugin.core.guarded_artifact_input_delivery import REQUEST_PHASES, wire_action, safe_result, save_begin_proof
        guarded_input=suffix in REQUEST_PHASES
        if guarded_input:
            payload=wire_action(self,PluginRegistry(),cache,actor_context,str(node_uuid),suffix,payload,action_info)
        candidate_output = PluginRegistry().get_node_action(expected_prefix + "output_frame")
        batch_gateway = None
        probe_authorization = None
        wants_output = (suffix == "launch" and payload.get("reliable_output") is True) or (
            suffix == "follow" and bool(candidate_output))
        if wants_output:
            output_action = expected_prefix + "output_frame"
            ack_action = expected_prefix + "output_ack"
            output_spec = PluginRegistry().get_node_action(output_action)
            ack_spec = PluginRegistry().get_node_action(ack_action)
            if (not action_info.get("needs_signature") or not output_spec or not output_spec.get("needs_signature")
                    or output_spec.get("direction") != "node_to_panel" or not ack_spec or not ack_spec.get("needs_signature")
                    or ack_spec.get("direction") != "panel_to_node"):
                raise PermissionError("signed reliable output contract missing")
            from src.apps.node_manager.services.output_envelope import settings_public_key
            handle = payload.get("request_id")
            if suffix == "launch":
                if type(handle) is not str or not handle.endswith("-launch"):
                    raise PermissionError("reliable output launch identity missing")
                handle = handle.removesuffix("-launch")
                if payload.get("attempt_id") != handle:
                    raise PermissionError("reliable output attempt identity mismatch")
            payload["output_envelope_key"] = settings_public_key(str(node_uuid),output_action,payload.get("job_id"),handle)
            batch = PluginRegistry().get_node_action(expected_prefix + "output_batch")
            from src.apps.core.business_logs.execution_binding import BINDING, RUNNERS
            if (self.plugin_id in RUNNERS and batch
                    and batch.get("direction") == "node_to_panel" and batch.get("needs_signature") is True
                    and batch.get("protocol_version") == 8
                    and PluginRegistry().get_plugin_api(BINDING.owner, BINDING.commit_batch)):
                from src.apps.node_manager.services.output_envelope import registered_output_gap_capable
                if registered_output_gap_capable(self.plugin_id):
                    batch_gateway = self._node_supports_output_gap(str(node_uuid))
                    if batch_gateway:
                        payload["output_gap_protocol"] = 1
                if not batch_gateway:
                    batch_gateway = self._node_supports_output_batch(str(node_uuid))
                if batch_gateway:
                    payload["output_batch_protocol"] = 1
        from src.apps.core.business_logs.execution_binding import is_gap_runner
        if (suffix == "probe" and is_gap_runner(self.plugin_id)
                and action_info.get("needs_signature") is True and action_info.get("protocol_version") == 8
                and type(payload.get("handle_id")) is str
                and re.fullmatch(r"dispatch-[0-9a-f]{64}",payload["handle_id"])):
            from src.apps.node_manager.services.output_envelope import registered_output_gap_capable,settings_public_key
            if registered_output_gap_capable(self.plugin_id):
                probe_authorization = self._gap_probe_route(str(node_uuid),payload.get("job_id"),payload["handle_id"])
                if probe_authorization:
                    try:
                        public_key = settings_public_key(str(node_uuid),expected_prefix+"output_frame",
                                                         payload.get("job_id"),payload["handle_id"])
                    except Exception:
                        probe_authorization = None
                    else:
                        batch_gateway,epoch,_ = probe_authorization
                        payload.update(output_envelope_key=public_key,output_batch_protocol=1,
                                       output_gap_protocol=1,output_gap_conn_epoch=epoch)
        request_id = str((payload or {}).get("request_id") or uuid.uuid4())
        request_user_id = int((actor_context or {}).get("user_id") or 0) if isinstance(actor_context, dict) else actor_context.user_id
        response_cache_key = f"node_action:{node_uuid}:{request_id}"
        from src.apps.core.realtime.gateway_client import GatewayRpcError

        def invoke(output_batch_gateway=None):
            extra = {"output_batch_gateway": output_batch_gateway} if output_batch_gateway else {}
            return default_plugin_rpc.invoke(
                str(node_uuid),
                plugin_id=self.plugin_id,
                action=action,
                request_id=request_id,
                payload=dict(payload or {}),
                timeout_seconds=action_info.get('timeout_seconds', 30),
                actor_user_id=request_user_id,
                **extra,
            )

        try:
            res = invoke(batch_gateway)
        except GatewayRpcError as exc:
            if not batch_gateway or exc.code != "OUTPUT_BATCH_PROTOCOL_MISMATCH_BEFORE_SEND":
                raise
            payload.pop("output_batch_protocol")
            payload.pop("output_gap_protocol",None)
            if probe_authorization:
                payload.pop("output_gap_conn_epoch",None)
                payload.pop("output_envelope_key",None)
                probe_authorization = None
            res = invoke()
        if (probe_authorization and res.get("ok") is True and
                isinstance(res.get("result"),dict) and res["result"].get("ok") is True):
            try:
                cache.set(probe_authorization[2],"authorized",timeout=300)
            except Exception:
                pass
        if suffix == "collect_manifest" and (
                type(res) is not dict or res.get("ok") is not True
                or res.get("plugin_id") != self.plugin_id or res.get("action") != action
                or res.get("request_id") != request_id
                or (type(res.get("result")) is dict and res["result"].get("ok") is False)):
            # A manifest is metadata-only, but its error can contain arbitrary
            # filesystem text. Only fixed classifications cross this boundary.
            return {"request_id": request_id, "status": "failed", "action": action,
                    "result": {"ok": False, "error": "guarded artifact manifest unavailable",
                               "error_code": _guarded_artifact_node_failure(res,self.plugin_id,action,request_id)}}
        if guarded_chunk:
            # This signed operation is synchronous. Never put source bytes
            # (including decrypted base64) into the general operation cache,
            # Redis indexes, asynchronous events, or diagnostic error values.
            if (not isinstance(res, dict) or res.get("ok") is not True or res.get("plugin_id") != self.plugin_id
                    or res.get("action") != action or res.get("request_id") != request_id):
                return {"request_id": request_id, "status": "failed", "action": action,
                        "result": {"ok": False, "error": "guarded artifact chunk unavailable",
                                   "error_code": _guarded_artifact_node_failure(res,self.plugin_id,action,request_id)}}
            from src.apps.node_manager.services.artifact_chunk_envelope import open_chunk
            try:
                chunk = open_chunk(str(node_uuid),action,payload,res.get("result"),
                    secrets=(settings.SECRET_KEY,*tuple(read_optional_member(settings, lambda member: member.SECRET_KEY_FALLBACKS, ()))))
            except Exception:
                return {"request_id": request_id, "status": "failed", "action": action,
                        "result": {"ok": False, "error": "guarded artifact response authentication failed"}}
            return {"request_id": request_id, "status": "completed", "action": action,
                    "result": {"ok": True, "plugin_id": self.plugin_id, "action": action,
                               "request_id": request_id, "result": chunk}}
        if guarded_input:
            from src.apps.plugin.core.guarded_artifact_input_envelope import BINDING_FIELDS
            common={key:payload[key] for key in BINDING_FIELDS}
            res=safe_result(self.plugin_id,common,suffix.removeprefix('stage_input_'),request_id,res)
            if suffix=='stage_input_begin' and res.get('ok') is True:
                save_begin_proof(cache,self.plugin_id,common,request_id,res)
        inner_result = res.get("result")
        inner_rejected = isinstance(inner_result, dict) and inner_result.get("ok") is False
        status = "completed" if (res.get("ok") and not inner_rejected) else "failed"
        error_text = str(
            res.get("error")
            or (
                (inner_result.get("error") or inner_result.get("message") or "")
                if isinstance(inner_result, dict)
                else ""
            )
            or ""
        )
        cache.set(response_cache_key, {"status": status, "result": res, "error": error_text}, timeout=300)
        self._index_operation_cache_key(request_id, response_cache_key)
        return {
            "request_id": request_id,
            "status": status,
            "action": action,
            "result": res,
        }

    @classmethod
    def _operation_cache_index_key(cls, request_id: str) -> str:
        """构造 request_id 到响应缓存键的索引键。"""
        return f"{cls.OPERATION_CACHE_INDEX_PREFIX}:{request_id}"

    @classmethod
    def _index_operation_cache_key(cls, request_id: str, response_cache_key: str) -> None:
        """登记 request_id 索引（短 TTL，供结果轮询反查）。"""
        request_id = str(request_id or "").strip()
        response_cache_key = str(response_cache_key or "").strip()
        if not request_id or not response_cache_key:
            return
        cache.set(
            cls._operation_cache_index_key(request_id),
            response_cache_key,
            timeout=cls.OPERATION_CACHE_TTL_SECONDS,
        )

    def get_node_operation_result(self, actor_context, request_id: str) -> dict:
        """读取节点操作结果：优先缓存索引，缺失时回退命令输出流。

        Raises:
            ValueError: request_id 为空时抛出。
        """
        request_id = str(request_id or "").strip()
        if not request_id:
            raise ValueError("request_id 必填")
        response_cache_key = cache.get(self._operation_cache_index_key(request_id))
        if response_cache_key:
            cached = cache.get(str(response_cache_key))
            if isinstance(cached, dict):
                cached_status = str(cached.get("status") or "").strip().lower()
                result = cached.get("result")
                if isinstance(result, dict):
                    inner = result.get("result")
                    inner_rejected = isinstance(inner, dict) and inner.get("ok") is False
                    status = cached_status or (
                        "completed"
                        if (result.get("ok", True) is not False and not inner_rejected)
                        else "failed"
                    )
                    payload_out: dict[str, Any] = {"status": status, "result": result}
                    if cached.get("error"):
                        payload_out["error"] = cached["error"]
                    return payload_out
                return {"status": cached_status or "completed", "result": cached}
            return {"status": "pending"}

        command_port = CommandPortAdapter()
        return command_port.read_command_output(request_id, wait_seconds=5, max_bytes=65536)

    def complete_node_operation(
        self,
        actor_context,
        request_id: str,
        status: str,
        result: dict,
        error: str = "",
    ) -> dict:
        """由插件节点回传处理器完成此前派发的 pending operation。"""
        del actor_context
        request_id = str(request_id or "").strip()
        normalized_status = str(status or "").strip().lower()
        if not request_id:
            raise ValueError("request_id 必填")
        if normalized_status not in {"pending", "running", "completed", "failed"}:
            raise ValueError("status 非法")
        response_cache_key = cache.get(self._operation_cache_index_key(request_id))
        if not response_cache_key:
            return {"request_id": request_id, "updated": False, "reason": "operation_not_found"}
        payload = {
            "request_id": request_id,
            "status": normalized_status,
            "result": dict(result or {}),
            "updated_at": int(time.time()),
        }
        if error:
            payload["error"] = str(error)[:2000]
        cache.set(str(response_cache_key), payload, timeout=self.OPERATION_CACHE_TTL_SECONDS)
        return {"request_id": request_id, "updated": True, "status": normalized_status}

    def _create_group_file_distribution(
        self,
        actor_context,
        *,
        group_id: int,
        file_name: str,
        file_hash: str,
        receive_directory: str,
    ) -> dict:
        """创建集群文件分发任务（事务内建任务 / 进度 / 文件清单）。"""
        from django.db import transaction

        from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
        from src.apps.group.manager.models import Node_Group
        from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
        from src.apps.group.manager.utils.groupUtil import GroupUtil
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.user_manager.models import User

        if isinstance(actor_context, dict):
            user_id = int((actor_context or {}).get("user_id") or 0)
            actor_is_superuser = bool((actor_context or {}).get("is_superuser"))
        else:
            user_id = int(actor_context.user_id or 0)
            actor_is_superuser = actor_context.is_superuser
        user = User.objects.filter(id=user_id).first()
        if user is None:
            raise ValueError("actor 用户不存在")
        group = Node_Group.objects.filter(id=int(group_id)).first()
        if group is None:
            raise ValueError("集群不存在")
        if not actor_is_superuser and not GroupAccessRepository.can_access_group(user, group):
            raise PermissionError("无权访问目标集群")

        with transaction.atomic():
            task = File_DistributionTask.objects.create(
                group=group,
                receive_directory=receive_directory,
                creator=user,
            )
            gutil = GroupUtil(group)
            for node in gutil.get_node_list():
                node_info = Node_BaseInfo.objects.filter(node=node)
                status = "Activity"
                if not node_info.exists():
                    status = "Failure"
                elif not node_info.first().online:
                    status = "Offline"
                task.progress.add(File_DistributionTask.Progress.objects.create(node=node, status=status))

            file_row = FileDistribution_FileList.objects.filter(file_hash=file_hash).first()
            file_name_row = FileDistribution_FileList.FileName.objects.create(name=file_name, task=task)
            if file_row is None:
                file_row = FileDistribution_FileList.objects.create(file_hash=file_hash, uploader=user)
            file_row.file_name.add(file_name_row)
            file_row.save()
            task.files.add(file_row)

        GroupUtil(group).send_event_to_all_nodes(
            "download_files",
            {
                "task": str(task.uuid),
                "files": [{"hash": file_hash, "file_name": file_name}],
                "save_path": receive_directory,
            },
        )
        write_registered_audit(
            actor=user_id,
            action_id="plugin.file_distribution.create",
            content=f"plugin_id={self.plugin_id} group_id={group_id} task_uuid={task.uuid} file_hash={file_hash}",
        )
        return {
            "task_uuid": str(task.uuid),
            "status": "queued",
            "group_id": int(group_id),
            "receive_directory": receive_directory,
            "file_name": file_name,
            "hash": file_hash,
        }

    def create_file_distribution(self, actor_context, group_id: int, object_name: str, remote_path: str) -> dict:
        """按 S3 object 创建集群文件分发任务（含 hash 对象复制）。"""
        from src.util import s3Utils as s3_utils

        remote_path = self._validate_remote_file_path(remote_path)
        object_name = str(object_name or "").strip()
        if not object_name:
            raise ValueError("object_name 必填")
        if not s3_utils.file_exists_in_s3(object_name):
            raise FileNotFoundError(object_name)
        digest = s3_utils.calculate_s3_object_sha256(object_name)
        if not digest:
            raise RuntimeError("计算 object sha256 失败")
        if not s3_utils.file_exists_in_s3(digest) and not s3_utils.copy_s3_object(object_name, digest):
            raise RuntimeError("复制 object 到 hash 对象失败")
        return self._create_group_file_distribution(
            actor_context,
            group_id=int(group_id),
            file_name=posixpath.basename(remote_path),
            file_hash=digest,
            receive_directory=posixpath.dirname(remote_path),
        )

    def distribute_artifact(self, actor_context, artifact: dict, remote_path: str, *, node_uuid: str = "", group_id: int | None = None) -> dict:
        """把插件制品分发到单节点或整个集群（命名空间与摘要校验）。

        Raises:
            ValueError: 目标二选一缺失或摘要不匹配时抛出。
            PermissionError: object_key 不属于声明插件命名空间时抛出。
            FileNotFoundError: 源 object 不存在时抛出。
        """
        from src.util import s3Utils as s3_utils

        remote_path = self._validate_remote_file_path(remote_path)
        has_node = bool(str(node_uuid or "").strip())
        has_group = group_id not in (None, "")
        if has_node == has_group:
            raise ValueError("node_uuid 和 group_id 必须且只能提供一个")
        artifact = dict(artifact or {})
        source_plugin_id = str(artifact.get("source_plugin_id") or "").strip()
        source_key = str(artifact.get("object_key") or "").strip()
        expected_prefix = build_plugin_namespace(source_plugin_id)
        if not source_plugin_id or not source_key.startswith(expected_prefix):
            raise PermissionError("artifact object_key 不属于声明的插件命名空间")
        if not s3_utils.file_exists_in_s3(source_key):
            raise FileNotFoundError(source_key)
        expected_sha = str(artifact.get("sha256") or "").strip()
        actual_sha = s3_utils.calculate_s3_object_sha256(source_key)
        if expected_sha and actual_sha and expected_sha != actual_sha:
            raise ValueError("artifact sha256 不匹配")
        digest = actual_sha or expected_sha or hashlib.sha256(source_key.encode("utf-8")).hexdigest()
        target_key = f"{build_plugin_namespace(self.plugin_id)}artifacts/{artifact.get('artifact_id') or uuid.uuid4()}/{posixpath.basename(remote_path)}"
        if not s3_utils.copy_s3_object(source_key, target_key):
            raise RuntimeError("复制 artifact 到分发命名空间失败")
        info = s3_utils.get_s3_object_info(target_key)
        size_bytes = int(info.size or artifact.get("size_bytes") or 0)
        if not s3_utils.file_exists_in_s3(digest) and not s3_utils.copy_s3_object(target_key, digest):
            raise RuntimeError("复制 artifact 到 hash 对象失败")
        if has_group:
            return {
                **self._create_group_file_distribution(
                    actor_context,
                    group_id=int(group_id),
                    file_name=posixpath.basename(remote_path),
                    file_hash=digest,
                    receive_directory=posixpath.dirname(remote_path),
                ),
                "object_key": target_key,
                "sha256": digest,
                "size_bytes": size_bytes,
            }
        # 下载 URL 经节点文件 action 由节点独立进程消费，降级本地的票据
        # 相对路径须绝对化（与 nodes/file_manager 下载出口口径一致）。
        download_url = s3_utils.absolute_url(s3_utils.get_presigned_url(target_key, expires=3600))
        if not download_url:
            raise RuntimeError("生成 artifact 下载授权失败")
        result = self.dispatch_node_file_action(
            actor_context,
            str(node_uuid),
            "upload",
            {
                "object_key": target_key,
                "download_url": download_url,
                "target_dir": posixpath.dirname(remote_path),
                "file_name": posixpath.basename(remote_path),
                "size_bytes": size_bytes,
                "hash": digest,
                "sha256": digest,
            },
        )
        return {**result, "object_key": target_key, "sha256": digest, "size_bytes": size_bytes}


class ArtifactUploadPortAdapter:
    """制品上传端口实现：预签名直传 + Worker 独立校验。"""

    def __init__(
        self,
        *,
        storage_adapter_factory,
        node_access_check,
        file_rpc=None,
        clock=None,
    ):
        """初始化制品上传适配器（注入存储工厂与节点访问校验）。"""
        self._storage_adapter_factory = storage_adapter_factory
        self._node_access_check = node_access_check
        self._file_rpc = file_rpc or default_file_rpc
        self._clock = clock or (lambda: int(time.time()))

    def request_upload(self, actor_context, request) -> ArtifactUploadHandle:
        """签发预签名 PUT 并把节点直传请求入队，返回上传句柄。"""
        self._node_access_check(actor_context, request.node_uuid)
        storage = self._storage_adapter_factory(request.plugin_id)
        namespace_key = request.namespace_key.strip().lstrip("/")
        if not namespace_key or namespace_key.startswith("plugin/") or ".." in namespace_key.split("/"):
            raise PermissionError(f"invalid namespace key: {request.namespace_key!r}")
        put = storage.presigned_put_url(
            request.plugin_id,
            namespace_key,
            expires_seconds=request.expires_seconds,
            content_type=request.content_type,
            max_size_bytes=request.max_size_bytes,
        )
        issued_at = int(self._clock())
        request_id = str(uuid.uuid4())
        state = {
            "request_id": request_id,
            "plugin_id": request.plugin_id,
            "node_uuid": request.node_uuid,
            "namespace_key": put.object_key,
            "request_user_id": actor_context.user_id,
            "status": "pending",
            "checksum_hex": None,
            "expected_checksum_hex": None,
            "size_bytes": None,
            "error": None,
            "completed_at": None,
            "max_size_bytes": request.max_size_bytes,
            "checksum_algo": request.checksum_algo,
            "content_type": request.content_type,
        }
        cache.set(artifact_upload_status_cache_key(request_id), state, ARTIFACT_UPLOAD_STATUS_TTL)
        self._file_rpc.artifact_upload(
            request.node_uuid,
            request_id=request_id,
            local_path=request.local_path,
            presigned_url=put.url,
            headers=dict(put.headers),
            max_size_bytes=request.max_size_bytes,
            checksum_algo=request.checksum_algo,
            actor_user_id=actor_context.user_id,
        )
        _emit_artifact_audit(state, "plugin.artifact.upload_requested", "pending")
        return ArtifactUploadHandle(
            request_id=request_id,
            plugin_id=request.plugin_id,
            node_uuid=request.node_uuid,
            namespace_key=put.object_key,
            issued_at=issued_at,
        )

    def get_status(self, plugin_id: str, requesting_user_id: int, request_id: str) -> Optional[ArtifactUploadResult]:
        """查询上传状态；校验请求归属插件与发起人。

        Raises:
            ValueError: 发起人 ID 非正整数时抛出。
            PermissionError: 上传不属于该插件或无权查看时抛出。
        """
        if not isinstance(requesting_user_id, int) or requesting_user_id <= 0:
            raise ValueError("requesting_user_id 必须是正整数")
        state = _read_artifact_upload_status(request_id)
        if state is None:
            return None
        if state.get("plugin_id") != plugin_id:
            raise PermissionError("artifact upload 不属于插件")
        if int(state.get("request_user_id") or 0) != requesting_user_id:
            raise PermissionError("无权查看 artifact upload 状态")
        return ArtifactUploadResult(
            request_id=request_id,
            status=state.get("status", "pending"),
            checksum_hex=state.get("checksum_hex"),
            expected_checksum_hex=state.get("expected_checksum_hex"),
            size_bytes=state.get("size_bytes"),
            error=state.get("error"),
            completed_at=state.get("completed_at"),
        )


class _SdkClientFacade:
    """把 minio SDK 客户端适配为 util.s3Utils 门面接口。

    仅供测试注入的 SDK 客户端使用（``s3_client_factory`` 路径）；真实
    运行走 util.s3Utils 门面，不经过本类。bucket 由注入方指定，缺省
    取 ``settings.S3['BUCKET']``。
    """

    def __init__(self, client_factory, bucket: str | None = None):
        """记录 SDK 客户端工厂与可选 bucket。"""
        self._client_factory = client_factory
        self._bucket = bucket

    @property
    def _client(self):
        """按需构造底层 minio SDK 客户端。"""
        return self._client_factory()

    def _bucket_name(self) -> str:
        """返回注入的 bucket（拒绝守卫 bucket），缺省取全局配置。"""
        from src.util.s3Utils import assert_not_guarded_bucket, get_s3_bucket
        if self._bucket:
            return assert_not_guarded_bucket(self._bucket)
        return get_s3_bucket()

    def get_presigned_put_url(self, object_name: str, expires: int = 900, *, max_size: int | None = None) -> str | None:
        """为注入的远端 SDK 签发上传 URL。"""
        from datetime import timedelta

        return self._client.get_presigned_url(
            "PUT", self._bucket_name(), object_name, expires=timedelta(seconds=expires),
        )

    def get_presigned_url(self, object_name: str, expires: int = 3600) -> str | None:
        """为注入的远端 SDK 签发下载 URL。"""
        from datetime import timedelta

        return self._client.presigned_get_object(
            self._bucket_name(), object_name, expires=timedelta(seconds=expires),
        )

    def get_s3_object_info(self, object_name: str):
        """stat 对象并适配为门面 SimpleNamespace；失败返回 ``None``。"""
        try:
            stat = self._client.stat_object(self._bucket_name(), object_name)
        except Exception:
            return None
        from types import SimpleNamespace

        try:
            last_modified = stat.last_modified
        except AttributeError:
            last_modified = None
        return SimpleNamespace(
            size=stat.size, etag=stat.etag, content_type=stat.content_type, last_modified=last_modified,
        )

    def namespace_usage_bytes(self, prefix: str) -> int:
        return sum(item.size for item in self._client.list_objects(self._bucket_name(), prefix=prefix, recursive=True))

    def list_s3_objects(self, prefix: str, *, recursive: bool = False, max_objects: int = 1000):
        """列举对象并适配为门面条目字典列表（限量截断）。"""
        entries = []
        for item in self._client.list_objects(self._bucket_name(), prefix=prefix, recursive=recursive):
            entries.append({
                "name": str(item.object_name or ""),
                "is_dir": str(item.object_name or "").endswith("/"),
                "size": int(item.size or 0),
                "last_modified": item.last_modified,
            })
            if len(entries) >= max_objects:
                break
        return entries

    def list_s3_objects_page(self, prefix: str, *, start_after: str = "", max_objects: int):
        """Use the same strict keyset contract for an injected S3 client."""
        from src.util.s3Utils import strict_remote_objects_page

        return strict_remote_objects_page(
            self._client, self._bucket_name(), prefix,
            start_after=start_after, max_objects=max_objects,
        )

    def open_s3_read_stream(self, object_name: str, length: int = 0):
        """打开对象读流并包装为响应守卫。"""
        response = self._client.get_object(self._bucket_name(), object_name)
        return _SdkResponseGuard(response)

    def upload_bytes_to_s3(self, data: bytes, object_name: str, content_type: str = "application/octet-stream") -> bool:
        """上传字节串到对象存储。"""
        import io

        self._client.put_object(
            self._bucket_name(), object_name, io.BytesIO(data), length=len(data), content_type=content_type,
        )
        return True

    def delete_file_from_s3(self, object_name: str) -> bool:
        """删除指定对象。"""
        self._client.remove_object(self._bucket_name(), object_name)
        return True

    def compose_s3_object(self, object_name: str, source_objects: list[str], *, content_type: str = "application/octet-stream", expected_sources=None) -> bool:
        """把多个源对象合并为单个目标对象。"""
        # SDK compose 接受源对象名序列（minio.commonconfig.ComposeSource 的
        # 兼容形态亦为带 object_name 的命名空间），此处传裸对象名。
        self._client.compose_object(
            self._bucket_name(), object_name, list(source_objects), metadata={"Content-Type": content_type},
        )
        return True


class _SdkResponseGuard:
    """minio SDK 响应句柄的上下文管理器包装。

    ``read`` 优先走原生 read；fake/替身仅实现 ``stream`` 时退化为一次性
    流迭代（读尽后返回空，与原生 read 的 EOF 语义一致），保持调用方
    统一的 ``read`` 消费形态。
    """

    def __init__(self, response):
        """包装 SDK 响应句柄并初始化流迭代器。"""
        self._response = response
        self._stream_iter = None

    def read(self, size: int = -1) -> bytes:
        """读取响应内容；原生 read 缺失时退化为流迭代单块。"""
        try:
            reader = self._response.read
        except AttributeError:
            reader = None
        if callable(reader):
            return reader(size)
        if self._stream_iter is None:
            self._stream_iter = self._response.stream(size if size and size > 0 else 1024 * 1024)
        for chunk in self._stream_iter:
            return bytes(chunk)
        return b""

    def stream(self, chunk_size: int):
        """按块迭代响应内容。"""
        return self._response.stream(chunk_size)

    def __enter__(self):
        """进入上下文时返回自身。"""
        return self

    def __exit__(self, *exc_info):
        """退出时释放连接并清理迭代器（异常不吞）。"""
        self._stream_iter = None
        try:
            self._response.close()
            self._response.release_conn()
        except Exception:
            pass
        return False


class StoragePortAdapter:
    """StoragePort 实现：插件数据目录文件操作与对象存储访问。"""

    MAX_PRESIGN_EXPIRES_SECONDS = 7 * 24 * 3600
    def __init__(
        self,
        plugin_id: str,
        plugin_dir: str,
        *,
        quota_config: StorageQuotaConfig | None = None,
        s3_client_factory=None,
        presign_client_factory=None,
        bucket: str | None = None,
        clock=None,
        s3_facade=None,
    ):
        """初始化存储适配器：绑定插件、校验数据目录并注入可选项。"""
        self._plugin_id = self._clean_plugin_id(plugin_id)
        resolved_dir = str(plugin_dir or '').strip()
        if not resolved_dir:
            # 空目录会让数据落到进程 CWD，多插件共用同一个 data/ 且无告警；
            # 这里直接拒绝，把「宿主没注入目录」变成显式失败。
            raise ValueError("StoragePortAdapter 需要非空的 plugin_dir")
        from src.apps.plugin.core.file_paths import check_data_dir
        self._data_dir = str(check_data_dir(self._plugin_id))
        self._quota_config = quota_config
        self._s3_client_factory = s3_client_factory
        self._presign_client_factory = presign_client_factory or s3_client_factory
        self._bucket = bucket
        self._clock = clock or (lambda: int(time.time()))
        self._client_cache = None
        self._client_cache_key = None
        self._presign_cache = None
        self._presign_cache_key = None
        # 对象操作统一经 util.s3Utils 门面（S3/本地模式分流）；s3_facade
        # 仅供测试注入替身，生产为 None 时逐方法 import 真实门面。
        self._s3_facade = s3_facade

    def _s3(self):
        """返回对象存储门面（测试替身、client 工厂适配或真实 util.s3Utils）。

        解析顺序：显式 ``s3_facade`` 注入 → 将 ``s3_client_factory`` 注入的
        minio SDK 客户端适配为门面接口（存量测试零修改）→ 真实门面。
        """
        if self._s3_facade is not None:
            return self._s3_facade
        if self._s3_client_factory is not None:
            return _SdkClientFacade(self._s3_client_factory, bucket=self._bucket_name())
        from src.util import s3Utils

        return s3Utils

    def _resolve(self, path: str) -> str:
        """把插件相对路径解析为数据目录内的绝对路径（拒绝越界）。"""
        from src.apps.plugin.core.file_paths import check_data_dir, child_path
        try:
            return str(child_path(check_data_dir(self._plugin_id), path))
        except PermissionError as exc:
            raise ValueError(f"路径越界: {path}") from exc

    def open_data_file(self, path: str, mode: str = 'r') -> IO:
        """以指定模式打开插件数据文件（写模式自动建目录）。"""
        target = self._resolve(path)
        if any(flag in mode for flag in "wax"):
            os.makedirs(self._data_dir, mode=0o700, exist_ok=True)
        return open(target, mode)

    def list_data_dir(self, path: str = '.') -> List[str]:
        """列出插件数据目录内容；目录不存在返回空列表。"""
        target = self._resolve(path)
        if not os.path.isdir(target):
            return []
        return os.listdir(target)

    def data_path(self, *parts: str) -> str:
        """拼接路径段并解析为数据目录内绝对路径。"""
        return self._resolve("/".join(parts))

    def ensure_data_dir(self, path: str = '.') -> str:
        """确保目录存在（含数据根，0o700）并返回绝对路径。"""
        target = self._resolve(path)
        os.makedirs(self._data_dir, mode=0o700, exist_ok=True)
        os.makedirs(target, exist_ok=True)
        return target

    def ensure_dir(self, path: str = '.') -> str:
        """``ensure_data_dir`` 的兼容别名。"""
        return self.ensure_data_dir(path)

    def _bucket_name(self) -> str:
        """返回注入的 bucket（拒绝守卫 bucket），缺省取全局配置。"""
        from src.util.s3Utils import assert_not_guarded_bucket, get_s3_bucket
        if self._bucket:
            return assert_not_guarded_bucket(self._bucket)
        return get_s3_bucket()

    def _client(self):
        """返回缓存的 S3 客户端（注入工厂优先，缓存键变化时重建）。"""
        if self._s3_client_factory is not None:
            return self._s3_client_factory()
        from src.util.s3Utils import get_s3_client
        key = self._storage_client_key()
        if self._client_cache is None or self._client_cache_key != key:
            self._client_cache = get_s3_client()
            self._client_cache_key = key
        return self._client_cache

    def _presign_client(self):
        """返回预签名专用 S3 客户端（缓存键变化时重建）。"""
        if self._presign_client_factory is not None:
            return self._presign_client_factory()
        from src.util.s3Utils import get_s3_presign_client
        key = self._storage_client_key()
        if self._presign_cache is None or self._presign_cache_key != key:
            self._presign_cache = get_s3_presign_client()
            self._presign_cache_key = key
        return self._presign_cache

    @staticmethod
    def _storage_client_key():
        """构造 S3 客户端缓存键（进程 + 连接配置指纹）。"""
        config = settings.S3
        return (os.getpid(), config['ENDPOINT'], config['ACCESS_KEY'], config['SECRET_KEY'],
            config['SECURE'], config.get('PUBLIC_ENDPOINT'), config.get('PUBLIC_SECURE'), config.get('BUCKET'))

    def _quota(self) -> StorageQuotaConfig:
        """返回注入的配额配置，缺省使用宿主默认配额。"""
        if self._quota_config is not None:
            return self._quota_config
        return StorageQuotaConfig(
            bucket_quota_bytes=10 * 1024 * 1024 * 1024,
            max_object_bytes=1 * 1024 * 1024 * 1024,
            allowed_content_types=("application/octet-stream", "application/gzip", "application/json", "text/plain"),
            retention_days=365,
        )

    @staticmethod
    def _clean_plugin_id(plugin_id: str) -> str:
        """校验插件 ID 形状（借助数据目录解析）并原样返回。"""
        from src.apps.plugin.core.file_paths import plugin_data_dir
        plugin_data_dir(plugin_id)
        return plugin_id

    def _assert_plugin_scope(self, plugin_id: str) -> str:
        """校验调用插件与本适配器命名空间一致。

        Raises:
            PermissionError: 插件不匹配时抛出。
        """
        caller_plugin_id = self._clean_plugin_id(plugin_id)
        if caller_plugin_id != self._plugin_id:
            raise PermissionError(f"调用插件 {caller_plugin_id} 与当前存储命名空间 {self._plugin_id} 不匹配")
        return caller_plugin_id

    @classmethod
    def _normalize_object_key(cls, plugin_id: str, key: str) -> str:
        """把对象 key 归一化到插件命名空间并拒绝回溯片段。

        Raises:
            ValueError: key 为空或含非法路径片段时抛出。
            PermissionError: 绝对路径或跨命名空间时抛出。
        """
        plugin_id = cls._clean_plugin_id(plugin_id)
        key = str(key or "").strip()
        namespace = build_plugin_namespace(plugin_id)
        if not key:
            raise ValueError("object key 不能为空")
        if key.startswith("/"):
            raise PermissionError("object key 不允许使用绝对路径")
        if key.startswith(namespace):
            normalized = key
        elif key.startswith("plugin/"):
            raise PermissionError(f"plugin/ 对象不属于当前插件命名空间: {key}")
        else:
            normalized = f"{namespace}{key}"
        parts = normalized.split("/")
        if any(part == ".." for part in parts):
            raise PermissionError("object key 包含路径回溯片段")
        if any(part in ("", ".") for part in parts):
            raise ValueError("object key 包含非法路径片段")
        if not normalized.startswith(namespace):
            raise PermissionError(f"plugin/ 对象不属于当前插件命名空间: {normalized}")
        return normalized

    @classmethod
    def _normalize_object_prefix(cls, plugin_id: str, prefix: str) -> str:
        """把前缀归一化为插件命名空间下的规范前缀（含结尾斜杠）。"""
        cleaned = str(prefix or "").strip().lstrip("/")
        if not cleaned:
            raise ValueError("object prefix 不能为空")
        marker = f"{cleaned.rstrip('/')}/__scope__"
        normalized_marker = cls._normalize_object_key(plugin_id, marker)
        return normalized_marker.rsplit("/", 1)[0] + "/"

    @staticmethod
    def _last_modified_epoch(value) -> int:
        """把 last_modified 统一为 epoch 秒；空值返回 0。"""
        if value is None:
            return 0
        if isinstance(value, (int, float)):
            return int(value)
        if value.tzinfo is None:
            from datetime import timezone
            value = value.replace(tzinfo=timezone.utc)
        return int(value.timestamp())

    @classmethod
    def _metadata_from_stat(cls, key: str, stat) -> ObjectMetadata:
        """从原生 stat 结果构造对象元数据 DTO。"""
        return ObjectMetadata(
            key=key,
            size_bytes=int(stat.size or 0),
            content_type=str(stat.content_type or ""),
            etag=str(stat.etag or ""),
            last_modified=cls._last_modified_epoch(stat.last_modified),
        )

    @classmethod
    def _metadata_from_info(cls, key: str, info) -> ObjectMetadata:
        """从门面对象信息（SimpleNamespace：size/etag/content_type/last_modified）构造元数据。"""
        try:
            last_modified = info.last_modified
        except AttributeError:
            last_modified = None
        return ObjectMetadata(
            key=key,
            size_bytes=int(info.size or 0),
            content_type=str(info.content_type or ""),
            etag=str(info.etag or ""),
            last_modified=cls._last_modified_epoch(last_modified),
        )

    def _validate_write_constraints(self, *, content_type: str, max_size_bytes: int) -> tuple[str, int]:
        """校验写入约束：大小上限与 content_type 白名单（支持通配）。

        Raises:
            ValueError: max_size_bytes / content_type 非法时抛出。
            PermissionError: 超出单对象大小或类型不在白名单时抛出。
        """
        quota = self._quota()
        try:
            max_size = int(max_size_bytes)
        except (TypeError, ValueError) as exc:
            raise ValueError("max_size_bytes 必须是正整数") from exc
        if max_size <= 0:
            raise ValueError("max_size_bytes 必须是正整数")
        if max_size > quota.max_object_bytes:
            raise PermissionError("单对象大小超出插件限制")
        normalized_content_type = str(content_type or "").strip().lower()
        if not normalized_content_type:
            raise ValueError("content_type 不能为空")
        allowed = {str(item or "").strip().lower() for item in quota.allowed_content_types}
        # ``*`` / ``*/*`` 是显式的「接受任意类型」声明：适用于类型不可枚举的
        # 通用附件工作区（安全边界由配额、大小与保留期承担，而非 MIME 枚举）。
        # 未声明通配的插件仍按精确白名单匹配，行为不变。
        if "*" not in allowed and "*/*" not in allowed and normalized_content_type not in allowed:
            raise PermissionError("content_type 不在插件允许列表")
        return normalized_content_type, max_size

    def _validate_expires_seconds(self, expires_seconds: int) -> int:
        """校验预签名有效期（正整数且不超过 7 天）。"""
        try:
            expires = int(expires_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("expires_seconds 必须是正整数") from exc
        if expires <= 0:
            raise ValueError("expires_seconds 必须是正整数")
        if expires > self.MAX_PRESIGN_EXPIRES_SECONDS:
            raise ValueError("expires_seconds 不能超过 7 天")
        return expires

    def _namespace_usage_bytes(self, plugin_id: str) -> int:
        """统计插件命名空间下全部对象的字节总量。"""
        prefix = build_plugin_namespace(self._clean_plugin_id(plugin_id))
        total = self._s3().namespace_usage_bytes(prefix)
        if type(total) is not int or total < 0:
            raise StorageQuotaExceededError("插件存储用量不可用")
        return total

    def remaining_bucket_bytes(self, plugin_id: str) -> int | None:
        """返回插件命名空间当前剩余的桶配额字节数（不小于 0）。

        Args:
            plugin_id: 插件 ID。

        Returns:
            剩余字节数；宿主配额已耗尽时为 0；未设总容量限制时为 None。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        limit = self._quota().bucket_quota_bytes
        if limit is None:
            return None
        from django.utils import timezone
        from src.apps.s3_storage.reservations import outstanding, scope_id

        scope = scope_id(self._bucket_name(), build_plugin_namespace(plugin_id))
        observed_at = timezone.now()
        used = self._namespace_usage_bytes(plugin_id)
        return max(0, limit - used - outstanding(scope, observed_at))

    @contextmanager
    def _reserve_upload(self, plugin_id: str, entries: tuple[tuple[str, int], ...], lifetime: int):
        from datetime import timedelta
        from django.utils import timezone

        limit = self._quota().bucket_quota_bytes
        if limit is None:
            deadline = timezone.now() + timedelta(seconds=60)
            yield
            if timezone.now() > deadline:
                raise StorageQuotaExceededError("上传凭证签发超时")
            return
        from src.apps.s3_storage.reservations import AdmissionDenied, measure_once, reserve_uploads, scope_id

        scope = scope_id(self._bucket_name(), build_plugin_namespace(plugin_id))
        if self._s3_facade is None and self._s3_client_factory is None:
            from src.util.s3Utils import _batch_presign_config_identity
            identity = _batch_presign_config_identity()
            observed_at, used = measure_once((scope, identity), lambda: self._namespace_usage_bytes(plugin_id))
            if identity != _batch_presign_config_identity():
                raise StorageQuotaExceededError("存储配置已变化")
        else:
            observed_at = timezone.now()
            used = self._namespace_usage_bytes(plugin_id)
        try:
            deadline = reserve_uploads(
                scope=scope, entries=entries, observed_at=observed_at, used=used,
                limit=limit, lifetime=lifetime,
            )
        except AdmissionDenied as exc:
            raise StorageQuotaExceededError(str(exc)) from exc
        yield
        if timezone.now() > deadline:
            raise StorageQuotaExceededError("上传凭证签发超时")

    @contextmanager
    def _admit_synchronous_write(self, plugin_id: str, key: str, size: int):
        limit = self._quota().bucket_quota_bytes
        if limit is None:
            yield
            return
        from django.utils import timezone
        from src.apps.s3_storage.reservations import AdmissionDenied, admit_synchronous_write, scope_id

        identity = None
        if self._s3_facade is None and self._s3_client_factory is None:
            from src.util.s3Utils import _batch_presign_config_identity
            identity = _batch_presign_config_identity()
        observed_at = timezone.now()
        previous = self.head_object(plugin_id, key)
        previous_size = previous.size_bytes if previous is not None else 0
        used = self._namespace_usage_bytes(plugin_id)
        scope = scope_id(self._bucket_name(), build_plugin_namespace(plugin_id))
        if identity is not None and identity != _batch_presign_config_identity():
            raise StorageQuotaExceededError("存储配置已变化")
        try:
            with admit_synchronous_write(scope=scope, binding=key, observed_at=observed_at,
                                         used=used, previous_size=previous_size, size=size, limit=limit):
                if identity is not None and identity != _batch_presign_config_identity():
                    raise StorageQuotaExceededError("存储配置已变化")
                yield
        except AdmissionDenied as exc:
            raise StorageQuotaExceededError(str(exc)) from exc

    def presigned_put_url(
        self,
        plugin_id: str,
        key: str,
        *,
        expires_seconds: int,
        content_type: str,
        max_size_bytes: int,
    ) -> PresignedPutResult:
        """签发单个对象的预签名上传 URL（含配额与约束校验）。"""
        plugin_id = self._assert_plugin_scope(plugin_id)
        content_type, max_size_bytes = self._validate_write_constraints(
            content_type=content_type,
            max_size_bytes=max_size_bytes,
        )
        expires_seconds = self._validate_expires_seconds(expires_seconds)
        object_key = self._normalize_object_key(plugin_id, key)
        with self._reserve_upload(plugin_id, ((object_key, max_size_bytes),), expires_seconds):
            return self._presigned_put_result(object_key, expires_seconds, content_type, max_size_bytes)

    def presigned_put_urls(self, plugin_id: str, specifications: tuple[PresignedPutSpec, ...], *, expires_seconds: int) -> tuple[PresignedPutResult, ...]:
        """批量签发预签名上传 URL（1-128 个，路径不可重复）。"""
        plugin_id = self._assert_plugin_scope(plugin_id)
        if type(specifications) is not tuple or not 1 <= len(specifications) <= 128:
            raise ValueError('批量上传对象数量必须在 1 到 128 之间')
        expires_seconds = self._validate_expires_seconds(expires_seconds)
        normalized = []
        for spec in specifications:
            if not isinstance(spec, PresignedPutSpec):
                raise ValueError('批量上传对象参数无效')
            content_type, size = self._validate_write_constraints(content_type=spec.content_type, max_size_bytes=spec.max_size_bytes)
            normalized.append((self._normalize_object_key(plugin_id, spec.key), content_type, size))
        if len({item[0] for item in normalized}) != len(normalized):
            raise ValueError('批量上传对象路径不能重复')
        entries = tuple((key, size) for key, _, size in normalized)
        with self._reserve_upload(plugin_id, entries, expires_seconds):
            facade = self._s3()
            batch_sign = getattr(facade, "get_presigned_put_urls", None)
            if not callable(batch_sign):
                # 测试注入的旧门面保持兼容。真实宿主统一使用批签发入口。
                return tuple(self._presigned_put_result(key, expires_seconds, content_type, size)
                    for key, content_type, size in normalized)
            urls = batch_sign(tuple((key, size) for key, _, size in normalized), expires=expires_seconds)
            if type(urls) is not tuple or len(urls) != len(normalized) or any(type(url) is not str or not url for url in urls):
                raise RuntimeError("批量上传凭证结果无效")
            return tuple(self._presigned_put_result_from_url(key, expires_seconds, content_type, size, url)
                for (key, content_type, size), url in zip(normalized, urls))

    def _presigned_put_result(self, object_key: str, expires_seconds: int, content_type: str, max_size_bytes: int) -> PresignedPutResult:
        """签发上传 URL：S3 模式走预签名，本地模式走 Panel 票据代理 URL。

        插件经 SDK 上传与浏览器直传同链路：本地模式下预签名不可用，
        门面返回票据代理 URL（调用方 SDK 前端助手识别 mode=panel 后
        跳过 SigV4 校验直传），否则插件上传在降级窗口必然失败。
        """
        s3Utils = self._s3()

        url = s3Utils.get_presigned_put_url(object_key, expires=expires_seconds, max_size=max_size_bytes)
        return self._presigned_put_result_from_url(object_key, expires_seconds, content_type, max_size_bytes, url)

    def _presigned_put_result_from_url(self, object_key, expires_seconds, content_type, max_size_bytes, url):
        """沿用原本地票据 TTL 与逐 key 元数据契约。"""
        if url and url.startswith('/'):
            from src.apps.s3_storage.tickets import MAX_TICKET_TTL

            expires_seconds = min(expires_seconds, MAX_TICKET_TTL)
        return PresignedPutResult(
            url=url,
            headers=(("Content-Type", content_type),),
            fields=(),
            expires_at=int(self._clock()) + expires_seconds,
            object_key=object_key,
            max_size_bytes=max_size_bytes,
            content_type=content_type,
        )

    def temporary_credentials(
        self,
        plugin_id: str,
        prefix: str,
        *,
        expires_seconds: int,
        content_type: str = "application/octet-stream",
        max_size_bytes: int = 1,
        actions: tuple[str, ...] = (),
    ) -> TemporaryCredentialsResult:
        """签发限定插件前缀的 STS 临时凭据（最小动作集）。"""
        plugin_id = self._assert_plugin_scope(plugin_id)
        content_type, max_size_bytes = self._validate_write_constraints(
            content_type=content_type,
            max_size_bytes=max_size_bytes,
        )
        expires_seconds = self._validate_expires_seconds(expires_seconds)

        object_prefix = self._normalize_object_prefix(plugin_id, prefix)
        bucket = self._bucket_name()
        allowed_actions = {
            "s3:PutObject",
            "s3:GetObject",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
            "s3:ListBucket",
            "s3:GetBucketLocation",
        }
        requested = tuple(str(item or "").strip() for item in (actions or ()) if str(item or "").strip())
        if requested:
            selected_actions = tuple(action for action in requested if action in allowed_actions)
        else:
            selected_actions = (
                "s3:PutObject",
                "s3:GetObject",
                "s3:AbortMultipartUpload",
                "s3:ListMultipartUploadParts",
                "s3:ListBucket",
                "s3:GetBucketLocation",
            )
        object_actions = tuple(
            action for action in selected_actions
            if action not in {"s3:ListBucket", "s3:GetBucketLocation"}
        )
        statements = []
        if object_actions:
            statements.append({
                "Effect": "Allow",
                "Action": list(object_actions),
                "Resource": [f"arn:aws:s3:::{bucket}/{object_prefix}*"],
            })
        if "s3:ListBucket" in selected_actions:
            statements.append({
                "Effect": "Allow",
                "Action": ["s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}"],
                "Condition": {"StringLike": {"s3:prefix": [f"{object_prefix}*"]}},
            })
        if "s3:GetBucketLocation" in selected_actions:
            statements.append({
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}"],
            })
        policy = {
            "Version": "2012-10-17",
            "Statement": statements,
        }
        from src.util.s3Utils import get_s3_public_base_url, get_s3_sts_credentials
        encoded_policy = json.dumps(policy, separators=(",", ":"))
        if "s3:PutObject" in selected_actions:
            binding = f"sts:{object_prefix}:{uuid.uuid4()}"
            with self._reserve_upload(plugin_id, ((binding, max_size_bytes),), max(3600, expires_seconds)):
                credentials = get_s3_sts_credentials(encoded_policy, expires=expires_seconds)
        else:
            credentials = get_s3_sts_credentials(encoded_policy, expires=expires_seconds)
        if not credentials:
            raise RuntimeError("S3 STS 临时凭据签发失败")
        endpoint = get_s3_public_base_url() or ""
        return TemporaryCredentialsResult(
            endpoint=endpoint,
            bucket=bucket,
            prefix=object_prefix,
            access_key=str(credentials.get("access_key") or ""),
            secret_key=str(credentials.get("secret_key") or ""),
            session_token=str(credentials.get("session_token") or ""),
            expiration=str(credentials.get("expiration") or ""),
            expires_at=int(self._clock()) + expires_seconds,
            actions=tuple(sorted(set(selected_actions))),
        )

    def presigned_get_url(self, plugin_id: str, key: str, *, expires_seconds: int = 600) -> str:
        """签发对象下载预签名 URL。"""
        plugin_id = self._assert_plugin_scope(plugin_id)
        expires_seconds = self._validate_expires_seconds(expires_seconds)
        object_key = self._normalize_object_key(plugin_id, key)
        s3Utils = self._s3()

        return s3Utils.get_presigned_url(object_key, expires=expires_seconds)

    def head_object(self, plugin_id: str, key: str) -> ObjectMetadata | None:
        """读取对象元数据；对象不存在返回 ``None``。"""
        plugin_id = self._assert_plugin_scope(plugin_id)
        object_key = self._normalize_object_key(plugin_id, key)
        s3Utils = self._s3()

        info = s3Utils.get_s3_object_info(object_key)
        if info is None:
            return None
        return self._metadata_from_info(object_key, info)

    def list_objects(self, plugin_id: str, prefix: str = "") -> tuple[ObjectMetadata, ...]:
        """Legacy complete-list contract, explicitly failing above 1000 objects."""
        page = self.list_objects_page(plugin_id, prefix, limit=1000)
        if page.next_cursor is not None:
            raise RuntimeError("对象数量超过完整列表上限，请使用 list_page 分页")
        return page.items

    def list_objects_page(
        self, plugin_id: str, prefix: str = "", *, cursor: str | None = None, limit: int = 1000,
    ) -> ObjectListPage:
        """List scoped objects with an exclusive key cursor and bounded response."""
        plugin_id = self._assert_plugin_scope(plugin_id)
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("对象分页大小必须在 1 到 1000 之间")
        namespace = build_plugin_namespace(plugin_id)
        prefix = str(prefix or "").strip()
        object_prefix = namespace
        if prefix:
            if prefix.endswith("/"):
                object_prefix = f"{self._normalize_object_key(plugin_id, prefix[:-1])}/"
            else:
                object_prefix = self._normalize_object_key(plugin_id, prefix)
        start_after = ""
        if cursor is not None:
            if type(cursor) is not str or not cursor.startswith(object_prefix):
                raise PermissionError("对象分页游标越界或无效")
            start_after = self._normalize_object_key(plugin_id, cursor)
            if start_after != cursor:
                raise ValueError("对象分页游标无效")
        entries = self._s3().list_s3_objects_page(
            object_prefix, start_after=start_after, max_objects=limit + 1,
        )
        if not isinstance(entries, list) or len(entries) > limit + 1:
            raise RuntimeError("对象分页返回无效或不完整")
        rows = []
        previous = start_after
        for item in entries:
            key = item.get("name")
            if type(key) is not str or not key.startswith(object_prefix) or key <= previous:
                raise RuntimeError("对象分页顺序或前缀无效")
            # Names which cannot be used by this capability must not produce a
            # successful listing/cleanup that silently omits them.
            if self._normalize_object_key(plugin_id, key) != key:
                raise RuntimeError("对象列表含非法对象键")
            size = item.get("size")
            if type(size) is not int or size < 0:
                raise RuntimeError("对象列表大小无效")
            rows.append(ObjectMetadata(
                key=key, size_bytes=size, content_type="", etag="",
                last_modified=self._last_modified_epoch(item.get("last_modified")),
            ))
            previous = key
        next_cursor = rows[limit - 1].key if len(rows) > limit else None
        return ObjectListPage(tuple(rows[:limit]), next_cursor)

    def read_object(
        self,
        plugin_id: str,
        key: str,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        """读取对象内容（受读取上限与单对象配额约束）。

        Raises:
            ValueError: max_bytes 非法时抛出。
            PermissionError: 读取上限或对象大小越界时抛出。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        object_key = self._normalize_object_key(plugin_id, key)
        quota_limit = self._quota().max_object_bytes
        if max_bytes is None:
            read_limit = quota_limit
        else:
            if isinstance(max_bytes, bool):
                raise ValueError("max_bytes 必须是正整数")
            try:
                read_limit = int(max_bytes)
            except (TypeError, ValueError) as exc:
                raise ValueError("max_bytes 必须是正整数") from exc
            if read_limit <= 0:
                raise ValueError("max_bytes 必须是正整数")
            if read_limit > quota_limit:
                raise PermissionError("max_bytes 超出插件单对象读取限制")
        metadata = self.head_object(plugin_id, object_key)
        if metadata is not None and metadata.size_bytes > read_limit:
            raise PermissionError("对象大小超出本次读取限制")
        s3Utils = self._s3()

        with s3Utils.open_s3_read_stream(object_key) as handle:
            chunks = []
            total_bytes = 0
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                payload = bytes(chunk)
                total_bytes += len(payload)
                if total_bytes > read_limit:
                    raise PermissionError("对象大小超出本次读取限制")
                chunks.append(payload)
            return b"".join(chunks)

    def read_range(
        self,
        plugin_id: str,
        key: str,
        *,
        offset: int,
        length: int,
    ) -> bytes:
        """按字节区间读取对象。

        归档打包需要顺序消费 GB 级对象；整对象读取会撞内存与配额上限，而
        分块读取可以做到内存占用恒等于单次区间大小。

        Args:
            plugin_id: 插件归属。
            key: 对象键（未归一化）。
            offset: 起始字节偏移。
            length: 读取字节数。

        Returns:
            区间内的字节内容。

        Raises:
            ValueError: 参数非法。
            PermissionError: 区间越界。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        object_key = self._normalize_object_key(plugin_id, key)
        for name, value in (("offset", offset), ("length", length)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} 必须是整数")
        if offset < 0 or length <= 0:
            raise ValueError("offset 必须非负且 length 必须为正")
        quota_limit = self._quota().max_object_bytes
        if length > quota_limit:
            raise PermissionError("读取区间超出插件单对象读取限制")
        metadata = self.head_object(plugin_id, object_key)
        if metadata is not None and offset + length > metadata.size_bytes:
            raise PermissionError("读取区间超出对象实际大小")
        s3Utils = self._s3()

        with s3Utils.open_s3_read_stream(object_key, length, offset) as handle:
            payload = handle.read(length)
        data = bytes(payload or b"")
        if len(data) < length:
            raise PermissionError("读取区间超出对象实际大小")
        return data

    def iter_object(
        self,
        plugin_id: str,
        key: str,
        *,
        chunk_bytes: int = 1024 * 1024,
        max_bytes: int | None = None,
    ) -> Iterator[bytes]:
        """按块流式读取对象内容。

        与 ``read_object`` 的差别是内存占用恒定为 ``chunk_bytes``：归档打包这类
        需要读取远超单对象内存上限的数据（数 GB 数据集）只能走本接口。
        累计字节超过 ``max_bytes`` 时中止，避免无界读取。

        Args:
            plugin_id: 插件归属。
            key: 对象键（未归一化）。
            chunk_bytes: 单次产出的字节数。
            max_bytes: 允许读取的总字节上限；None 表示按插件单对象配额。

        Yields:
            对象内容的连续分块。

        Raises:
            ValueError: 参数非法。
            PermissionError: 超出读取上限。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        object_key = self._normalize_object_key(plugin_id, key)
        if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int) or chunk_bytes <= 0:
            raise ValueError("chunk_bytes 必须是正整数")
        quota_limit = self._quota().max_object_bytes
        if max_bytes is None:
            read_limit = quota_limit
        else:
            if isinstance(max_bytes, bool):
                raise ValueError("max_bytes 必须是正整数")
            read_limit = int(max_bytes)
            if read_limit <= 0:
                raise ValueError("max_bytes 必须是正整数")
            if read_limit > quota_limit:
                raise PermissionError("max_bytes 超出插件单对象读取限制")
        metadata = self.head_object(plugin_id, object_key)
        if metadata is not None and metadata.size_bytes > read_limit:
            raise PermissionError("对象大小超出本次读取限制")
        s3Utils = self._s3()

        with s3Utils.open_s3_read_stream(object_key) as handle:
            total_bytes = 0
            for chunk in iter(lambda: handle.read(chunk_bytes), b""):
                payload = bytes(chunk)
                total_bytes += len(payload)
                if total_bytes > read_limit:
                    raise PermissionError("对象大小超出本次读取限制")
                yield payload

    def write_object(self, plugin_id: str, key: str, data: bytes, *, content_type: str) -> ObjectMetadata:
        """写入对象到 S3。

        Args:
            plugin_id: 插件归属。
            key: 对象键（未归一化）。
            data: 对象内容。
            content_type: MIME 类型。

        Returns:
            ObjectMetadata: 写入后的对象元数据。

        Raises:
            RuntimeError: 上传失败。必须显式失败——早期实现忽略 upload 返回
                值、再用一个伪造的元数据（空 etag/sha）返回成功，插件被告知
                "写好了"而对象其实不存在。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        payload = bytes(data or b"")
        content_type, _ = self._validate_write_constraints(content_type=content_type, max_size_bytes=len(payload) or 1)
        object_key = self._normalize_object_key(plugin_id, key)
        s3Utils = self._s3()

        with self._admit_synchronous_write(plugin_id, object_key, len(payload)):
            uploaded = s3Utils.upload_bytes_to_s3(payload, object_key, content_type=content_type)
            if not uploaded:
                raise RuntimeError(f'S3 对象写入失败: {object_key}')
            meta = self.head_object(plugin_id, object_key)
            if meta is None or meta.size_bytes != len(payload):
                raise RuntimeError(f'S3 对象写入后不可确认: {object_key}')
        return meta

    def sha256_object(self, plugin_id: str, key: str) -> str:
        """流式计算对象内容的 SHA-256 摘要。

        Args:
            plugin_id: 插件归属。
            key: 对象键（未归一化）。

        Returns:
            对象内容的十六进制 SHA-256 摘要。

        Raises:
            ValueError: 参数非法。
            PermissionError: 对象大小超出插件单对象读取限制。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        object_key = self._normalize_object_key(plugin_id, key)
        limit = self._quota().max_object_bytes
        metadata = self.head_object(plugin_id, object_key)
        if metadata is not None and metadata.size_bytes > limit:
            raise PermissionError('对象大小超出本次读取限制')
        s3Utils = self._s3()

        with s3Utils.open_s3_read_stream(object_key) as handle:
            digest, total = hashlib.sha256(), 0
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                total += len(chunk)
                if total > limit:
                    raise PermissionError('对象大小超出本次读取限制')
                digest.update(chunk)
            return digest.hexdigest()

    def delete_object(self, plugin_id: str, key: str) -> None:
        """删除插件命名空间下的单个对象。

        Args:
            plugin_id: 插件归属。
            key: 对象键（未归一化）。

        Raises:
            ValueError: 参数非法。
            RuntimeError: 删除失败。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        object_key = self._normalize_object_key(plugin_id, key)
        s3Utils = self._s3()

        if s3Utils.delete_file_from_s3(object_key) is False:
            raise RuntimeError('对象删除失败')

    def compose_object(
        self,
        plugin_id: str,
        target_key: str,
        sources: tuple[ComposeSourceSpec, ...],
        *,
        content_type: str,
    ) -> ObjectMetadata:
        """校验源对象存在且大小匹配后，按序合成目标对象。

        Args:
            plugin_id: 插件归属。
            target_key: 目标对象键（未归一化）。
            sources: 源对象规格（键与声明大小）。
            content_type: 目标对象 MIME 类型。

        Returns:
            ObjectMetadata: 合成后的目标对象元数据。

        Raises:
            ValueError: 参数非法、源对象缺失或大小不符、源列表为空或合成失败。
        """
        plugin_id = self._assert_plugin_scope(plugin_id)
        content_type = self._validate_write_constraints(content_type=content_type, max_size_bytes=1)[0]
        object_key = self._normalize_object_key(plugin_id, target_key)
        source_keys = []
        source_metadata = []
        for source in sources or ():
            source_key = self._normalize_object_key(plugin_id, source.key)
            meta = self.head_object(plugin_id, source_key)
            if meta is None:
                raise ValueError(f"源对象不存在: {source.key}")
            if meta.size_bytes != int(source.size_bytes):
                raise ValueError("源对象大小不匹配")
            source_keys.append(source_key)
            source_metadata.append((meta.size_bytes, meta.etag))
        if not source_keys:
            raise ValueError("compose sources 不能为空")
        total_size = sum(size for size, _ in source_metadata)
        self._validate_write_constraints(content_type=content_type, max_size_bytes=total_size or 1)

        s3Utils = self._s3()
        with self._admit_synchronous_write(plugin_id, object_key, total_size):
            # Only the production facade and SDK compatibility facade accept
            # checked source metadata; older explicitly injected test facades
            # retain their original call shape.
            kwargs = {"content_type": content_type}
            if self._s3_facade is None or isinstance(s3Utils, _SdkClientFacade):
                kwargs["expected_sources"] = tuple(source_metadata)
            if not s3Utils.compose_s3_object(object_key, source_keys, **kwargs):
                raise ValueError("compose 失败")
            meta = self.head_object(plugin_id, object_key)
            if meta is None or meta.size_bytes != total_size:
                raise ValueError("compose 完成后无法确认目标对象大小")
        return meta


class SettingsPortAdapter:
    """SettingsPort 实现：读写 ``plugin.<id>.<key>`` 命名空间下的设置项。"""

    def __init__(self, plugin_id: str):
        """记录插件归属，后续所有设置键都限定在该命名空间内。"""
        self._plugin_id = plugin_id

    def get(self, key: str, default: Any = None) -> Any:
        """读取插件设置项；不存在时返回 ``default``。"""
        from src.apps.setting.models import Settings
        full_key = f"plugin.{self._plugin_id}.{key}"
        try:
            row = Settings.objects.get(key=full_key)
            return row.value
        except Settings.DoesNotExist:
            return default

    def set(self, key: str, value: Any) -> None:
        """写入插件设置项（值统一转为字符串存储）。"""
        from src.apps.setting.models import Settings
        from django.utils import timezone
        full_key = f"plugin.{self._plugin_id}.{key}"
        Settings.objects.update_or_create(
            key=full_key,
            defaults={'value': str(value), 'lastModifiedTime': timezone.now()}
        )

    def initialize_if_empty(self, key: str, value: Any) -> Any:
        """设置项不存在时以默认值初始化；已存在则返回当前值。"""
        from src.apps.plugin.core.definitions import initialize_plugin_setting_if_empty

        return initialize_plugin_setting_if_empty(
            self._plugin_id,
            key,
            value,
            permissions=['setting.write'],
        )


class AuditPortAdapter:
    """AuditPort 实现：插件系统日志与声明式审计动作的统一写入入口。"""

    def __init__(self, plugin_id: str):
        """记录插件归属，作为审计记录的动作前缀。"""
        self._plugin_id = plugin_id

    def log(self, event_type: str, message: str, data: dict = None) -> None:
        """写入一条插件系统日志（事件类型与消息组合为展示文案）。"""
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write_system_log(1, f"插件[{self._plugin_id}]", f"[{event_type}] {message}")

    def write(self, user_id: int, action: str, module: str = '', content: str = '') -> object:
        """通过统一 AuditPublisher 写入插件已声明的审计动作。"""
        from src.apps.core.audit.plugin_action_ids import encode_plugin_audit_action_id
        from src.apps.core.audit.publisher import default_audit_publisher
        from src.apps.plugin.core.definitions import normalize_audit_module

        normalized_module = normalize_audit_module(self._plugin_id, module)

        return default_audit_publisher.write(
            action_id=encode_plugin_audit_action_id(
                self._plugin_id,
                normalized_module,
                str(action),
            ),
            actor=int(user_id),
            content=str(content or ''),
            payload={
                'plugin_id': self._plugin_id,
                'module': normalized_module,
            },
        )


class AuthPortAdapter:
    """AuthPort 实现：为插件签发宿主用户 JWT 并代理双因素状态与校验。"""

    @staticmethod
    def _user(user_id: int):
        """按主键查询用户，不存在返回 ``None``。"""
        from src.apps.user_manager.models import User
        return User.objects.filter(id=int(user_id)).first()

    def issue_user_token(self, user_id: int, extra_claims: dict = None) -> str:
        """为宿主用户签发访问令牌；用户不存在时抛出 ``ValueError``。"""
        from src.util.jwtUtils import generate_access_token
        from src.apps.user_manager.models import User
        try:
            user = User.objects.get(id=user_id)
            return generate_access_token(user.id, user.userName)
        except User.DoesNotExist:
            raise ValueError(f"用户 {user_id} 不存在")

    def issue_tokens(self, user_id: int, username: str = "") -> dict:
        """同时签发访问与刷新令牌；用户不存在时抛出 ``ValueError``。"""
        from src.util.jwtUtils import generate_access_token, generate_refresh_token

        user = self._user(user_id)
        if user is None:
            raise ValueError(f"用户 {user_id} 不存在")
        resolved_username = username or user.userName
        return {
            "access": generate_access_token(user.id, resolved_username),
            "refresh": generate_refresh_token(user.id, resolved_username),
        }

    def has_two_factor(self, user_id: int) -> bool:
        """判断用户是否已绑定任意双因素方式。"""
        from src.apps.auth.services.two_factor import user_has_two_factor

        user = self._user(user_id)
        return bool(user and user_has_two_factor(user))

    def two_factor_state(self, user_id: int, purpose: str = "operation") -> dict:
        """返回用户双因素绑定状态；用户不存在时返回全空状态。"""
        from src.apps.auth.services.two_factor import get_two_factor_state

        user = self._user(user_id)
        if user is None:
            return {
                "enabled": False,
                "bound": False,
                "required": False,
                "methods": [],
                "available_methods": [],
            }
        return get_two_factor_state(user, purpose=purpose)

    def verify_two_factor(self, user_id: int, code: str, purpose: str = "operation", method: str = "") -> bool:
        """校验用户双因素码；用户不存在或校验失败返回 ``False``。"""
        from src.apps.auth.services.two_factor import verify_two_factor

        user = self._user(user_id)
        if user is None:
            return False
        return bool(verify_two_factor(user, code, purpose=purpose, method=method))


def _url_origin(url: str) -> tuple[str, str, int | None]:
    """返回 (scheme, host, port)，用于判断重定向是否跨源。"""
    from urllib.parse import urlparse

    parsed = urlparse(str(url or ''))
    scheme = parsed.scheme.lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == 'https' else 80 if scheme == 'http' else None
    return scheme, (parsed.hostname or '').lower(), port


_SENSITIVE_HEADERS = frozenset({
    'authorization',
    'proxy-authorization',
    'cookie',
    'x-api-key',
    'api-key',
    'x-auth-token',
    'x-access-token',
    'x-goog-api-key',
})

# 允许透传给 requests 的参数：都不改变「连到哪」，只影响报文内容。
_ALLOWED_REQUEST_KWARGS = frozenset({
    'headers',
    'params',
    'json',
    'data',
    'files',
    'stream',
})


def _strip_authorization(kwargs: dict) -> dict:
    """跨源重定向时复制请求参数并移除全部凭据。

    第三方源不该拿到插件的任何凭据。除了显式的 ``authorization``，还要清理
    各家常见的 API key 头（如 Anthropic 用的 ``x-api-key``），以及 ``cookies``、
    ``auth``、``params`` 这三处独立的 requests 参数——短信等适配器会把签名与
    ``AccessKeyId`` 放在 query 参数里。
    """
    headers = {
        name: value
        for name, value in dict(kwargs.get('headers') or {}).items()
        if name.lower() not in _SENSITIVE_HEADERS
    }
    stripped = {**kwargs, 'headers': headers}
    for key in ('cookies', 'auth', 'params'):
        stripped.pop(key, None)
    return stripped


class NetworkPortAdapter:
    """NetworkPort 实现（带 SSRF 防护）：插件出口 HTTP 请求的统一通道。"""

    def __init__(self, egress_definition=None, setting_reader=None, *, host_tls_policy=None):
        """记录出口定义、设置读取器与可选的托管构建 TLS 策略。"""
        self._egress_definition = egress_definition
        self._setting_reader = setting_reader
        self._host_tls_policy = host_tls_policy

    def request(self, method: str, url: str = '', **kwargs):
        """按出口策略执行一次 HTTP 请求，手动跟随重定向并逐跳校验。

        Args:
            method: HTTP 方法（自动大写）。
            url: 目标地址；与 ``path`` 二选一，由出口定义拼接基址。
            **kwargs: 仅允许白名单参数（headers/params/json/data/files/stream）。

        Returns:
            HttpResponse: 状态码、响应头与正文。

        Raises:
            PermissionError: 出口策略不允许的目标、非法参数、禁止重定向或超限。
        """
        import requests
        from urllib.parse import urlsplit
        from src.apps.plugin.ports.network import HttpResponse
        from src.apps.plugin.core.network_policy import (
            MAX_REDIRECTS,
            enforce_response_limits,
            policy_from_egress,
            url_from_egress,
            validate_url,
        )

        method = str(method or '').upper()
        path = kwargs.pop('path', '')
        url = url_from_egress(self._egress_definition, self._setting_reader, url=url, path=path)
        policy = policy_from_egress(self._egress_definition)
        requested_timeout = kwargs.pop('timeout', policy.timeout_seconds)
        try:
            timeout = min(float(requested_timeout or policy.timeout_seconds), policy.timeout_seconds)
        except (TypeError, ValueError):
            timeout = policy.timeout_seconds
        kwargs.pop('allow_redirects', None)
        reject_redirects = kwargs.pop('reject_redirects', False)
        if type(reject_redirects) is not bool:
            raise PermissionError('网络请求重定向策略无效')
        # 只放行不影响连接目标的参数：``proxies`` 会把请求导到任意地址（含云元数据），
        # ``verify``/``cert`` 可降级 TLS，``hooks`` 能注入回调，均不允许透传。
        unexpected = set(kwargs) - _ALLOWED_REQUEST_KWARGS
        if unexpected:
            raise PermissionError(
                f"网络请求不支持参数: {', '.join(sorted(unexpected))}"
            )

        session = requests.Session()
        # 环境代理同样能改写连接目标，插件出口必须走自己的策略。
        session.trust_env = False
        if self._host_tls_policy is not None:
            parsed = urlsplit(url)
            if f"{parsed.scheme}://{parsed.netloc}" != self._host_tls_policy.builder_origin:
                raise PermissionError("managed builder TLS origin mismatch")
            # The private CA is selected by host policy, never a plugin arg.
            if self._host_tls_policy.ca_file is not None:
                session.verify = self._host_tls_policy.ca_file
            reject_redirects = True
        origin = _url_origin(url)
        for _redirect_index in range(MAX_REDIRECTS + 1):
            validate_url(method, url, policy)
            current_origin = _url_origin(url)
            if current_origin != origin:
                # 跨源重定向必须丢弃认证头与已建立的会话 cookie，否则上游可把
                # 插件凭据引到第三方（cookie jar 会按域自动重放）。
                kwargs = _strip_authorization(kwargs)
                session.cookies.clear()
                origin = current_origin
            resp = session.request(method, url, timeout=timeout, allow_redirects=False, **kwargs)
            is_redirect = resp.is_redirect is True or resp.is_permanent_redirect is True
            if is_redirect:
                if reject_redirects:
                    resp.close()
                    raise PermissionError('网络请求禁止重定向')
                location = resp.headers.get('Location')
                if not location:
                    break
                url = requests.compat.urljoin(url, location)
                # 301/302/303 按 RFC 7231 应改为 GET 并丢弃请求体；307/308 才保留。
                if resp.status_code in {301, 302, 303} and method.upper() != 'HEAD':
                    method = 'GET'
                    for key in ('json', 'data', 'files'):
                        kwargs.pop(key, None)
                    headers = dict(kwargs.get('headers') or {})
                    headers.pop('Content-Type', None)
                    headers.pop('content-type', None)
                    kwargs = {**kwargs, 'headers': headers}
                continue
            enforce_response_limits(resp, policy)
            return HttpResponse(
                status_code=resp.status_code,
                headers=dict(resp.headers),
                text=resp.text,
                content=resp.content,
            )
        raise PermissionError('网络请求重定向次数超过插件出口限制')

    def get(self, url: str, **kwargs):
        """发送 GET 请求。"""
        return self.request('GET', url, **kwargs)

    def post(self, url: str, **kwargs):
        """发送 POST 请求。"""
        return self.request('POST', url, **kwargs)


class WebhookPortAdapter:
    """WebhookPort 实现：系统托管的插件 Webhook 投递（仅 HTTPS、拒绝私网）。"""

    def __init__(self, *, http_client=None):
        """记录可选的 HTTP 客户端；缺省时直接使用 ``requests``。"""
        self._http_client = http_client

    def validate_url(self, url: str) -> str:
        """校验 Webhook 目标 URL 仅指向公网 HTTPS 地址并返回规范形式。

        Raises:
            PermissionError: 协议、主机或私网限制不满足。
        """
        from urllib.parse import urlparse

        from src.apps.plugin.core.network_policy import (
            NetworkRequestPolicy,
            _assert_host_is_public,
            validate_url,
        )

        policy = NetworkRequestPolicy(
            schemes=("https",),
            hosts=(),
            methods=("POST",),
            timeout_seconds=30.0,
            max_response_bytes=1024 * 1024,
            allow_private_network=False,
        )
        validated = validate_url("POST", str(url or "").strip(), policy)
        host = (urlparse(validated).hostname or "").lower()
        _assert_host_is_public(host, allow_private_network=False, policy=policy)
        return validated

    def deliver(self, request):
        """投递一次 Webhook 请求，异常归一化为失败的投递结果。

        Args:
            request: WebhookDeliveryRequest 或其等价字典。

        Returns:
            WebhookDeliveryResult: 成功与否、状态码、响应摘要与错误信息。
        """
        import json
        import requests
        from src.apps.plugin.core.network_policy import (
            NetworkRequestPolicy,
            _assert_host_is_public,
            enforce_response_limits,
            validate_url,
        )
        from src.apps.plugin.ports.webhooks import WebhookDeliveryRequest, WebhookDeliveryResult

        if not isinstance(request, WebhookDeliveryRequest):
            request = WebhookDeliveryRequest(**dict(request or {}))
        policy = NetworkRequestPolicy(
            schemes=("https",),
            hosts=(),
            methods=("POST",),
            timeout_seconds=min(float(request.timeout_seconds or 10.0), 30.0),
            max_response_bytes=1024 * 1024,
            allow_private_network=False,
        )
        url = validate_url("POST", request.url, policy)
        from urllib.parse import urlparse

        _assert_host_is_public(
            (urlparse(url).hostname or "").lower(),
            allow_private_network=False,
            policy=policy,
        )
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"Tenon-Webhook/{request.plugin_id}",
            **{str(k): str(v) for k, v in dict(request.headers or {}).items()},
        }
        data = json.dumps(dict(request.payload), ensure_ascii=False, default=str).encode("utf-8")
        client = self._http_client or requests
        try:
            response = client.post(
                url,
                data=data,
                headers=headers,
                timeout=policy.timeout_seconds,
                allow_redirects=False,
            )
            enforce_response_limits(response, policy)
            status_code = int(response.status_code or 0)
            response_text = str(response.text or "")[:1000]
            if 200 <= status_code < 300:
                return WebhookDeliveryResult(True, status_code, response_text, "")
            return WebhookDeliveryResult(False, status_code, response_text, f"HTTP {status_code}")
        except Exception as exc:
            return WebhookDeliveryResult(False, 0, "", str(exc)[:1000])


class _NotificationPortRateLimitError(PermissionError):
    """插件通知调用超过速率限制；附带首次上报标志与审计占位对象。"""

    def __init__(self, message: str, *, audit_event: bool, audit_claim=None):
        """记录限速消息、是否需要产生审计事件及关联的审计占位。"""
        super().__init__(message)
        self.audit_event = audit_event
        self.audit_claim = audit_claim


@dataclass(frozen=True, slots=True, eq=False)
class _NotificationRateAuditClaim:
    """限速审计去重占位：同一插件窗口内只首次触发限速审计事件。"""

    pass


@dataclass(frozen=True, slots=True, eq=False)
class _NotificationAttemptPermit:
    """一次通知调用的尝试凭据，用于在 send 前完成速率预检。"""

    plugin_id: str


class NotificationPortAdapter:
    """NotificationPort 实现：系统托管的插件站内通知投递（限速、幂等、审计）。"""

    _rate_lock = threading.RLock()
    _rate_windows: dict[str, list[float]] = {}
    _rate_limit_reported: dict[str, _NotificationRateAuditClaim] = {}
    _issued_attempt_permits: dict[_NotificationAttemptPermit, tuple[str, float]] = {}

    @classmethod
    def _check_attempt_rate(cls, plugin_id: str) -> None:
        """滑动窗口限速检查：10 秒内最多 20 次调用，超限抛限速异常。"""
        with cls._rate_lock:
            now = time.monotonic()
            bucket = cls._rate_windows.setdefault(plugin_id, [])
            cutoff = now - 10.0
            while bucket and bucket[0] < cutoff:
                bucket.pop(0)
            if len(bucket) >= 20:
                audit_claim = cls._rate_limit_reported.get(plugin_id)
                audit_event = audit_claim is None
                if audit_claim is None:
                    audit_claim = _NotificationRateAuditClaim()
                    cls._rate_limit_reported[plugin_id] = audit_claim
                raise _NotificationPortRateLimitError(
                    "插件调用 messages.send 超过速率限制（20/10.0s）",
                    audit_event=audit_event,
                    audit_claim=audit_claim if audit_event else None,
                )
            bucket.append(now)
            cls._rate_limit_reported.pop(plugin_id, None)

    @classmethod
    def _begin_attempt(cls, plugin_id: str) -> _NotificationAttemptPermit:
        """预检速率并签发一次性尝试凭据；超期未消费的凭据会被清理。"""
        cls._check_attempt_rate(plugin_id)
        with cls._rate_lock:
            cutoff = time.monotonic() - 10.0
            for stale_permit, binding in tuple(cls._issued_attempt_permits.items()):
                _issued_plugin_id, issued_at = binding
                if issued_at < cutoff:
                    cls._issued_attempt_permits.pop(stale_permit, None)
            permit = _NotificationAttemptPermit(plugin_id=plugin_id)
            cls._issued_attempt_permits[permit] = (plugin_id, time.monotonic())
            return permit

    @classmethod
    def _consume_attempt_permit(cls, permit: object) -> str:
        """核销尝试凭据并返回绑定的插件 ID；凭据无效或过期抛 ``PermissionError``。"""
        with cls._rate_lock:
            if type(permit) is not _NotificationAttemptPermit:
                raise PermissionError("通知调用尝试凭据无效")
            binding = cls._issued_attempt_permits.pop(permit, None)
            if binding is None:
                raise PermissionError("通知调用尝试凭据无效")
            plugin_id, issued_at = binding
            if issued_at < time.monotonic() - 10.0:
                raise PermissionError("通知调用尝试凭据无效")
            return plugin_id

    @classmethod
    def _discard_attempt_permit(cls, permit: object) -> None:
        """丢弃未消费的尝试凭据（静默，不做类型校验）。"""
        with cls._rate_lock:
            if type(permit) is _NotificationAttemptPermit:
                cls._issued_attempt_permits.pop(permit, None)

    @classmethod
    def _release_rate_limit_audit_claim(cls, plugin_id: str, audit_claim: object) -> None:
        """释放限速审计占位，使该插件下次限速时可再次产生审计事件。"""
        with cls._rate_lock:
            if (
                type(audit_claim) is _NotificationRateAuditClaim
                and cls._rate_limit_reported.get(plugin_id) is audit_claim
            ):
                cls._rate_limit_reported.pop(plugin_id, None)

    @staticmethod
    def _canonical_project_scope(identity) -> tuple[str, ...]:
        """把调用方项目范围规范为排序去重元组；类型非法抛 ``PermissionError``。"""
        project_ids = identity.project_ids
        if type(project_ids) is not tuple or any(
            type(project_id) is not str or not project_id
            for project_id in project_ids
        ):
            raise PermissionError("插件调用项目范围无效")
        return tuple(sorted(set(project_ids)))

    @staticmethod
    def _canonical_final_user_id(identity) -> int | None:
        """规范最终用户 ID；非正整数抛 ``PermissionError``，``None`` 原样返回。"""
        final_user_id = identity.final_user_id
        if final_user_id is None:
            return None
        if type(final_user_id) is not int or final_user_id <= 0:
            raise PermissionError("插件调用最终用户身份无效")
        return final_user_id

    @staticmethod
    def _payload_digest(request) -> str:
        """对通知请求全部影响投递的字段计算规范化 SHA-256 摘要（幂等键绑定用）。"""
        payload = {
            "digest_version": 3,
            "plugin_id": request.plugin_id,
            "user_ids": list(request.user_ids),
            "title": request.title,
            "content": request.content,
            "level": request.level,
            "category": read_optional_member(request, lambda member: member.category, '') or "",
            "template_key": read_optional_member(request, lambda member: member.template_key, '') or "",
            "variables": request.variables_payload() if has_optional_member(request, lambda member: member.variables_payload) else {},
            "link_url": request.link_url,
            "link_label": request.link_label,
            "metadata": request.metadata_payload(),
        }
        return hashlib.sha256(
            json.dumps(
                payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()

    @staticmethod
    def _legacy_payload_digest(request) -> str:
        """旧版本摘要口径：仅对未携带新增分类/模板/变量的旧请求生效，避免模板请求产生伪重放。"""
        if (
            read_optional_member(request, lambda member: member.category, '')
            or read_optional_member(request, lambda member: member.template_key, '')
            or read_optional_member(request, lambda member: member.variables, None)
        ):
            return ""
        payload = {
            "digest_version": 2,
            "plugin_id": request.plugin_id,
            "user_ids": list(request.user_ids),
            "title": request.title,
            "content": request.content,
            "level": request.level,
            "link_url": request.link_url,
            "link_label": request.link_label,
            "metadata": request.metadata_payload(),
        }
        return hashlib.sha256(
            json.dumps(
                payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()

    @staticmethod
    def _replay_result(
        row,
        *,
        payload_digest: str,
        project_scope: tuple[str, ...],
        final_user_id: int | None,
        legacy_payload_digest: str = "",
    ):
        """校验已落库幂等事实与新请求是否一致，一致则返回重放结果。

        Raises:
            PluginConflictError: 摘要、项目范围或最终用户与已存事实不一致。
        """
        from src.apps.plugin.ports.notifications import NotificationSendResult
        from src.plugin_sdk.errors import PluginConflictError

        # 兼容跳转字段引入前落库的摘要；旧事实携带相同 idempotency_key
        # 且载荷完全一致时仍按重放处理，避免升级瞬间产生伪冲突。
        accepted_digests = {payload_digest}
        if legacy_payload_digest:
            accepted_digests.add(legacy_payload_digest)
        if row.payload_digest not in accepted_digests:
            raise PluginConflictError("通知幂等键已绑定不同投递事实")
        stored_project_ids = row.project_ids
        if type(stored_project_ids) is not list or any(
            type(project_id) is not str or not project_id
            for project_id in stored_project_ids
        ):
            raise PluginConflictError("通知幂等键的项目范围事实无效")
        canonical_stored_scope = sorted(set(stored_project_ids))
        if stored_project_ids != canonical_stored_scope:
            raise PluginConflictError("通知幂等键的项目范围事实无效")
        stored_final_user_id = row.final_user_id
        if (
            stored_final_user_id is not None
            and (type(stored_final_user_id) is not int or stored_final_user_id <= 0)
        ):
            raise PluginConflictError("通知幂等键的最终用户事实无效")
        if stored_final_user_id != final_user_id:
            raise PluginConflictError("通知幂等键已绑定不同最终用户")
        if tuple(canonical_stored_scope) != project_scope:
            raise PluginConflictError("通知幂等键已绑定不同项目范围")
        return NotificationSendResult(
            delivered_count=int(row.delivered_count),
            skipped_count=int(row.skipped_count),
            replayed=True,
        )

    @staticmethod
    def _audit_success(request, result, identity, *, payload_digest: str) -> None:
        """写入通知投递成功审计（不发布实时事件）。"""
        from src.apps.audit.repositories.audit_repository import AuditRepository
        from src.apps.core.audit.actions import write_registered_audit

        record = write_registered_audit(
            action_id="plugin.notification.send",
            actor=identity.final_user_id,
            content=(
                f"plugin={request.plugin_id} recipients={len(request.user_ids)} "
                f"delivered={result.delivered_count} skipped={result.skipped_count} "
                f"replayed={str(result.replayed).lower()}"
            ),
            payload={
                "caller_plugin_id": identity.caller_plugin_id,
                "final_user_id": identity.final_user_id,
                "project_ids": list(
                    NotificationPortAdapter._canonical_project_scope(identity)
                ),
                "invocation_id": identity.invocation_id,
                "source": identity.source,
                "recipient_count": len(request.user_ids),
                "delivered_count": result.delivered_count,
                "skipped_count": result.skipped_count,
                "replayed": result.replayed,
                "result": "succeeded",
            },
            target_type="plugin_notification",
            target_id=payload_digest,
            related_user_id=identity.final_user_id,
            publish=False,
        )
        AuditRepository.create_operation(record)

    @staticmethod
    def _audit_failure(
        request,
        identity,
        exc: Exception,
        *,
        payload_digest: str,
    ) -> None:
        """写入通知投递失败审计；限速类异常归一为 ``PermissionError`` 类型。"""
        from src.apps.audit.repositories.audit_repository import AuditRepository
        from src.apps.core.audit.actions import write_registered_audit

        failure_type = (
            "PermissionError"
            if isinstance(exc, _NotificationPortRateLimitError)
            else type(exc).__name__
        )
        record = write_registered_audit(
            action_id="plugin.notification.send",
            actor=identity.final_user_id,
            content=(
                f"plugin={request.plugin_id} recipients={len(request.user_ids)} "
                f"result=failed failure_type={failure_type}"
            ),
            payload={
                "caller_plugin_id": identity.caller_plugin_id,
                "final_user_id": identity.final_user_id,
                "project_ids": list(
                    NotificationPortAdapter._canonical_project_scope(identity)
                ),
                "invocation_id": identity.invocation_id,
                "source": identity.source,
                "recipient_count": len(request.user_ids),
                "result": "failed",
                "failure_type": failure_type,
            },
            target_type="plugin_notification",
            target_id=payload_digest,
            related_user_id=identity.final_user_id,
            publish=False,
        )
        AuditRepository.create_operation(record)

    def send(self, request, *, _attempt_permit=None):
        """投递插件站内通知：限速、可信调用身份校验、失败审计后原样抛出异常。

        Args:
            request: NotificationSendRequest 或其等价字典。
            _attempt_permit: 可选的预检尝试凭据（宿主内部调用路径）。

        Returns:
            NotificationSendResult: 投递、跳过与重放计数。

        Raises:
            PermissionError: 凭据无效或超过速率限制。
            Exception: 投递过程中的其他失败（审计后原样上抛）。
        """
        from django.db import transaction

        from src.apps.plugin.core.invocation import trusted_plugin_invocation_identity
        from src.apps.plugin.ports.notifications import NotificationSendRequest

        permitted_plugin_id = None
        if _attempt_permit is not None:
            permitted_plugin_id = self._consume_attempt_permit(_attempt_permit)
        if type(request) is not NotificationSendRequest:
            request = NotificationSendRequest(**dict(request or {}))
        payload_digest = self._payload_digest(request)
        identity = None
        try:
            identity = trusted_plugin_invocation_identity(request.plugin_id)
            if permitted_plugin_id is None:
                self._check_attempt_rate(request.plugin_id)
            elif permitted_plugin_id != request.plugin_id:
                raise PermissionError("通知调用尝试凭据无效")
            return self._deliver(
                request,
                identity,
                payload_digest=payload_digest,
            )
        except Exception as exc:
            if identity is None:
                from src.apps.core.plugin_services.contracts import PluginInvocationIdentity

                identity = PluginInvocationIdentity(
                    caller_plugin_id=request.plugin_id,
                    final_user_id=None,
                    project_ids=(),
                    invocation_id=str(uuid.uuid4()),
                    source="event",
                )
            if (
                not isinstance(exc, _NotificationPortRateLimitError)
                or exc.audit_event
            ):
                try:
                    with transaction.atomic():
                        self._audit_failure(
                            request,
                            identity,
                            exc,
                            payload_digest=payload_digest,
                        )
                except Exception:
                    if (
                        isinstance(exc, _NotificationPortRateLimitError)
                        and exc.audit_event
                    ):
                        self._release_rate_limit_audit_claim(
                            request.plugin_id,
                            exc.audit_claim,
                        )
                    Log.exception(
                        f"[PluginMessagePort] plugin notification failure audit unavailable "
                        f"plugin={request.plugin_id}"
                    )
            raise

    def _deliver(self, request, identity, *, payload_digest: str):
        """执行实际投递：模板渲染、幂等键落库与并发冲突重放。

        Args:
            request: 已规范化的通知发送请求。
            identity: 可信调用身份（项目范围、最终用户）。
            payload_digest: 请求载荷摘要（幂等事实绑定值）。

        Returns:
            NotificationSendResult: 投递结果（含重放标志）。
        """
        from django.db import IntegrityError, transaction

        from src.apps.message.registry import MessageCategoryRegistry, MessageTemplateRegistry
        from src.apps.message.services.notification_service import NotificationService
        from src.apps.message.template_engine import render_safe_template
        from src.apps.plugin.models import Plugin, PluginNotificationDelivery
        from src.apps.plugin.ports.notifications import NotificationSendResult

        plugin = Plugin.objects.only("id").get(name=request.plugin_id)
        project_scope = self._canonical_project_scope(identity)
        final_user_id = self._canonical_final_user_id(identity)

        resolved_category = MessageCategoryRegistry.resolve_plugin_category(
            request.plugin_id,
            read_optional_member(request, lambda member: member.category, ''),
        )
        resolved_title = request.title
        resolved_content = request.content
        resolved_level = request.level
        resolved_link_label = request.link_label
        resolved_template_key = ""
        req_template_key = read_optional_member(request, lambda member: member.template_key, '') or ""
        req_variables = dict(read_optional_member(request, lambda member: member.variables, None) or {})
        if req_template_key:
            tpl = MessageTemplateRegistry.resolve_plugin_template(request.plugin_id, req_template_key)
            if not tpl.enabled:
                result = NotificationSendResult(
                    delivered_count=0,
                    skipped_count=len(request.user_ids),
                    replayed=False,
                )
                self._audit_success(
                    request,
                    result,
                    identity,
                    payload_digest=payload_digest,
                )
                return result
            resolved_template_key = tpl.key
            if not read_optional_member(request, lambda member: member.category, ''):
                resolved_category = tpl.category
            rendered_title = render_safe_template(tpl.title_template, req_variables)
            rendered_content = render_safe_template(tpl.content_template, req_variables)
            if rendered_title.strip():
                resolved_title = rendered_title
            if rendered_content:
                resolved_content = rendered_content
            if not resolved_link_label and tpl.link_label_template:
                resolved_link_label = render_safe_template(tpl.link_label_template, req_variables)
            if resolved_level == "info" and tpl.level:
                resolved_level = tpl.level

        source_tag = f"plugin:{request.plugin_id}"[:64]

        with transaction.atomic():
            if not request.idempotency_key:
                delivered = NotificationService.send_messages_bulk(
                    title=resolved_title,
                    content=resolved_content,
                    recipient_ids=request.user_ids,
                    category=resolved_category,
                    level=resolved_level,
                    source=source_tag,
                    template_key=resolved_template_key,
                    variables=req_variables,
                    link_url=request.link_url,
                    link_label=resolved_link_label,
                )
                result = NotificationSendResult(
                    delivered_count=delivered,
                    skipped_count=len(request.user_ids) - delivered,
                    replayed=False,
                )
                self._audit_success(
                    request,
                    result,
                    identity,
                    payload_digest=payload_digest,
                )
                return result
            existing = PluginNotificationDelivery.objects.select_for_update().filter(
                plugin=plugin,
                idempotency_key=request.idempotency_key,
            ).first()
            if existing is not None:
                result = self._replay_result(
                    existing,
                    payload_digest=payload_digest,
                    project_scope=project_scope,
                    final_user_id=final_user_id,
                    legacy_payload_digest=self._legacy_payload_digest(request),
                )
                self._audit_success(
                    request,
                    result,
                    identity,
                    payload_digest=payload_digest,
                )
                return result
            try:
                with transaction.atomic():
                    delivered = NotificationService.send_messages_bulk(
                        title=resolved_title,
                        content=resolved_content,
                        recipient_ids=request.user_ids,
                        category=resolved_category,
                        level=resolved_level,
                        source=source_tag,
                        template_key=resolved_template_key,
                        variables=req_variables,
                        link_url=request.link_url,
                        link_label=resolved_link_label,
                    )
                    skipped = len(request.user_ids) - delivered
                    PluginNotificationDelivery.objects.create(
                        plugin=plugin,
                        idempotency_key=request.idempotency_key,
                        payload_digest=payload_digest,
                        delivered_count=delivered,
                        skipped_count=skipped,
                        final_user_id=final_user_id,
                        project_ids=list(project_scope),
                        invocation_id=identity.invocation_id,
                        source=identity.source,
                    )
            except IntegrityError:
                existing = PluginNotificationDelivery.objects.filter(
                    plugin=plugin,
                    idempotency_key=request.idempotency_key,
                ).first()
                if existing is None:
                    raise
                result = self._replay_result(
                    existing,
                    payload_digest=payload_digest,
                    project_scope=project_scope,
                    final_user_id=final_user_id,
                    legacy_payload_digest=self._legacy_payload_digest(request),
                )
                self._audit_success(
                    request,
                    result,
                    identity,
                    payload_digest=payload_digest,
                )
                return result
            result = NotificationSendResult(
                delivered_count=delivered,
                skipped_count=skipped,
                replayed=False,
            )
            self._audit_success(
                request,
                result,
                identity,
                payload_digest=payload_digest,
            )
            return result


@dataclass(frozen=True, slots=True)
class _PreparedSecretResolution:
    """resolve 的预取快照：事务外解密的结果及其一致性校验字段。"""

    row_id: str
    plugin_instance_id: str
    plugin_id: str
    namespace: str
    key: str
    encrypted_value: str = field(repr=False)
    value: str = field(repr=False)
    key_version: int = 0
    claim_token: str = field(default="", repr=False)
    claim_id: str = field(default="", repr=False)
    claim_generation: int = field(default=0, repr=False)
    expires_at: object = None


class SecretPortAdapter:
    """SecretPort 实现：插件加密 Secret 的存储、认领、解析与撤销。"""

    @staticmethod
    def _secret_ref(plugin_id: str, namespace: str, key: str) -> str:
        """构造 ``plugin-secret://`` 引用地址（不含明文）。"""
        return f"plugin-secret://{plugin_id}/{namespace}/{key}"

    @staticmethod
    def _database_datetime(value):
        """把请求中的到期时间解析为带时区 datetime；非法值抛 ``ValueError``。"""
        if value is None:
            return None
        parsed = parse_datetime_as_aware(value)
        if parsed is None:
            raise ValueError("expires_at 必须是有效 datetime")
        return parsed

    def _to_reference(self, row, *, masked_value: str = "***ENCRYPTED***"):
        """把 Secret 数据行转换为脱敏的 ``SecretReference``（不含明文值）。"""
        from src.apps.plugin.ports.secrets import SecretReference

        return SecretReference(
            plugin_id=row.plugin.name,
            namespace=row.namespace,
            key=row.key,
            secret_ref=self._secret_ref(row.plugin.name, row.namespace, row.key),
            key_version=int(row.key_version or 0),
            masked_value=masked_value,
            metadata=dict(row.metadata or {}),
            expires_at=row.expires_at,
            revoked=bool(row.revoked_at),
        )

    @staticmethod
    def _write_request(request, request_type):
        """请求为指定类型时原样返回，否则按关键字参数重建该类型。"""
        if type(request) is request_type:
            return request
        return request_type(**dict(request or {}))

    def prepare_write(self, request):
        """在事务外校验并加密待写入的 Secret 明文，返回预处理值。

        Raises:
            TypeError: 请求类型既非 ``SecretWriteRequest`` 也非 ``SecretClaimRequest``。
        """
        from src.apps.plugin.core.secrets import get_secret_service
        from src.apps.plugin.models import Plugin
        from src.apps.plugin.ports.secrets import SecretClaimRequest, SecretWriteRequest

        if type(request) not in {SecretWriteRequest, SecretClaimRequest}:
            raise TypeError("Secret 写入请求类型无效")
        plugin = Plugin.objects.only("id", "name").get(name=request.plugin_id)
        return get_secret_service().prepare_value(
            str(plugin.id),
            request.namespace,
            request.key,
            request.value,
        )

    def store(self, request, *, prepared_value=None):
        """写入或覆盖 legacy Secret；原子声明（claim）占用的行拒绝覆盖。

        Args:
            request: SecretWriteRequest 或其等价字典。
            prepared_value: 可选的预处理加密值（跳过重复加密）。

        Returns:
            SecretReference: 写入后的脱敏引用。

        Raises:
            PluginConflictError: 行已被原子 claim 占用。
        """
        from django.db import IntegrityError, transaction

        from src.apps.plugin.core.secrets import get_secret_service
        from src.apps.plugin.models import Plugin, PluginSecret
        from src.apps.plugin.ports.secrets import SecretWriteRequest
        from src.plugin_sdk.errors import PluginConflictError

        request = self._write_request(request, SecretWriteRequest)
        if prepared_value is None:
            prepared_value = self.prepare_write(request)
        plugin = Plugin.objects.get(name=request.plugin_id)
        secret_service = get_secret_service()
        prepared = secret_service.validate_prepared_value(
            prepared_value,
            plugin_instance_id=str(plugin.id),
            namespace=request.namespace,
            key=request.key,
            plaintext=request.value,
        )
        encrypted = prepared.encrypted_value
        key_version = prepared.key_version
        value_fingerprint = prepared.value_fingerprint
        expires_at = self._database_datetime(request.expires_at)
        metadata = dict(request.metadata or {})
        with transaction.atomic():
            row = PluginSecret.objects.select_for_update().filter(
                plugin=plugin,
                namespace=request.namespace,
                key=request.key,
            ).first()
            created = row is None
            if row is None:
                try:
                    with transaction.atomic():
                        row = PluginSecret.objects.create(
                            plugin=plugin,
                            namespace=request.namespace,
                            key=request.key,
                            encrypted_value=encrypted,
                            key_version=key_version,
                            claim_token="",
                            claim_generation=0,
                            value_fingerprint=value_fingerprint,
                            metadata=metadata,
                            expires_at=expires_at,
                            revoked_at=None,
                            created_by_id=request.actor_id,
                            updated_by_id=request.actor_id,
                        )
                except IntegrityError:
                    row = PluginSecret.objects.select_for_update().get(
                        plugin=plugin,
                        namespace=request.namespace,
                        key=request.key,
                    )
                    created = False
            if not created:
                if row.claim_token:
                    raise PluginConflictError("原子声明的 Secret 不允许通过 legacy store 覆盖")
                row.encrypted_value = encrypted
                row.key_version = key_version
                row.claim_generation = 0
                row.value_fingerprint = value_fingerprint
                row.metadata = metadata
                row.expires_at = expires_at
                row.revoked_at = None
                row.updated_by_id = request.actor_id
                row.save(update_fields=[
                    "encrypted_value",
                    "key_version",
                    "claim_generation",
                    "value_fingerprint",
                    "metadata",
                    "expires_at",
                    "revoked_at",
                    "updated_by",
                    "updated_at",
                ])
        if request.actor_id and not row.created_by_id:
            PluginSecret.objects.filter(pk=row.pk, created_by_id__isnull=True).update(created_by_id=request.actor_id)
            row.created_by_id = request.actor_id
        return self._to_reference(row, masked_value=prepared.masked_value)

    def claim(self, request, *, prepared_value=None):
        """以 claim_token 原子认领 Secret 所有权；重复认领须完全同事实。

        Args:
            request: SecretClaimRequest 或其等价字典。
            prepared_value: 可选的预处理加密值。

        Returns:
            SecretClaimReference: 引用与认领元数据（是否新建、代次）。

        Raises:
            ValueError: 认领期限不在未来。
            PluginConflictError: 已被不同事实占用或不允许重新激活。
        """
        from django.db import IntegrityError, transaction
        from django.utils import timezone

        from src.apps.plugin.core.secrets import get_secret_service
        from src.apps.plugin.models import Plugin, PluginSecret
        from src.apps.plugin.ports.secrets import SecretClaimReference, SecretClaimRequest
        from src.plugin_sdk.errors import PluginConflictError

        request = self._write_request(request, SecretClaimRequest)
        if prepared_value is None:
            prepared_value = self.prepare_write(request)
        plugin = Plugin.objects.get(name=request.plugin_id)
        metadata = dict(request.metadata or {})
        expires_at = self._database_datetime(request.expires_at)
        if expires_at is not None and expires_at <= timezone.now():
            raise ValueError("Secret claim 期限必须在未来")
        secret_service = get_secret_service()
        prepared = secret_service.validate_prepared_value(
            prepared_value,
            plugin_instance_id=str(plugin.id),
            namespace=request.namespace,
            key=request.key,
            plaintext=request.value,
        )
        value_fingerprint = prepared.value_fingerprint
        encrypted = prepared.encrypted_value
        key_version = prepared.key_version

        def exact_replay(row) -> bool:
            """判断行是否与本次认领事实完全一致（同 token、指纹、元数据与期限）。"""
            return (
                row.claim_token == request.claim_token
                and type(row.claim_generation) is int
                and row.claim_generation >= 1
                and row.value_fingerprint == value_fingerprint
                and dict(row.metadata or {}) == metadata
                and row.expires_at == expires_at
                and row.revoked_at is None
            )

        with transaction.atomic():
            row = PluginSecret.objects.select_for_update().filter(
                plugin=plugin,
                namespace=request.namespace,
                key=request.key,
            ).first()
            created = row is None
            if row is None:
                try:
                    with transaction.atomic():
                        row = PluginSecret.objects.create(
                            plugin=plugin,
                            namespace=request.namespace,
                            key=request.key,
                            encrypted_value=encrypted,
                            key_version=key_version,
                            claim_token=request.claim_token,
                            claim_generation=1,
                            value_fingerprint=value_fingerprint,
                            metadata=metadata,
                            expires_at=expires_at,
                            revoked_at=None,
                            created_by_id=request.actor_id,
                            updated_by_id=request.actor_id,
                        )
                except IntegrityError:
                    row = PluginSecret.objects.select_for_update().get(
                        plugin=plugin,
                        namespace=request.namespace,
                        key=request.key,
                    )
                    created = False
            locked_now = timezone.now()
            if expires_at is not None and expires_at <= locked_now:
                raise ValueError("Secret claim 期限必须在未来")
            if not created:
                active = row.revoked_at is None and (
                    row.expires_at is None or row.expires_at > locked_now
                )
                if active:
                    if not exact_replay(row):
                        raise PluginConflictError("Secret claim 已由不同事实占用")
                else:
                    if not request.allow_reclaim:
                        raise PluginConflictError('Secret claim 不允许重新激活')
                    if (
                        type(row.claim_generation) is not int
                        or not 0 <= row.claim_generation < 2**63 - 1
                    ):
                        raise PluginConflictError("Secret claim generation 已耗尽")
                    row.encrypted_value = encrypted
                    row.key_version = key_version
                    row.claim_token = request.claim_token
                    row.claim_generation += 1
                    row.value_fingerprint = value_fingerprint
                    row.metadata = metadata
                    row.expires_at = expires_at
                    row.revoked_at = None
                    row.last_used_at = None
                    row.created_by_id = request.actor_id
                    row.updated_by_id = request.actor_id
                    row.save(update_fields=[
                        "encrypted_value",
                        "key_version",
                        "claim_token",
                        "claim_generation",
                        "value_fingerprint",
                        "metadata",
                        "expires_at",
                        "revoked_at",
                        "last_used_at",
                        "created_by",
                        "updated_by",
                        "updated_at",
                    ])
                    created = True
        return SecretClaimReference(
            reference=self._to_reference(
                row,
                masked_value=prepared.masked_value,
            ),
            claim_token=request.claim_token,
            claim_id=str(row.id),
            claim_generation=row.claim_generation,
            created=created,
        )

    def claim_from(self, request: "SecretClaimRequest", source: "SecretLookupRequest") -> "SecretClaimReference":
        """在事务外准备加密，在锁定源版本后原子认领副本。"""
        from dataclasses import replace
        from django.db import transaction

        from src.apps.plugin.models import PluginSecret
        from src.apps.plugin.ports.secrets import SecretClaimRequest, SecretLookupRequest

        request = self._write_request(request, SecretClaimRequest)
        source = self._write_request(source, SecretLookupRequest)
        prepared_source = self.prepare_resolve(source)
        source_expiry = self._database_datetime(prepared_source.expires_at)
        target_expiry = self._database_datetime(request.expires_at)
        if target_expiry is None or source_expiry is not None and target_expiry > source_expiry:
            raise PermissionError('secret_delegation_source_expiry_changed')
        request = replace(request, value=prepared_source.value)
        prepared_target = self.prepare_write(request)
        with transaction.atomic():
            if PluginSecret.objects.select_for_update().filter(pk=prepared_source.row_id).first() is None:
                raise KeyError('secret source disappeared')
            self.resolve(source, prepared_resolution=prepared_source)
            return self.claim(request, prepared_value=prepared_target)

    def describe(self, request):
        """返回 Secret 元数据引用；不存在抛 ``KeyError``，撤销或过期以掩码标注。"""
        from django.core.exceptions import ObjectDoesNotExist
        from django.utils import timezone

        from src.apps.plugin.models import PluginSecret
        from src.apps.plugin.ports.secrets import SecretLookupRequest

        if not isinstance(request, SecretLookupRequest):
            request = SecretLookupRequest(**dict(request or {}))
        try:
            row = PluginSecret.objects.select_related("plugin").get(
                plugin__name=request.plugin_id,
                namespace=request.namespace,
                key=request.key,
            )
        except ObjectDoesNotExist as exc:
            # Port 的查找契约统一使用 KeyError 表示资源不存在；否则
            # 委托/幂等适配器会把 ORM 的 DoesNotExist 当成基础设施故障。
            raise KeyError("secret not found") from exc
        revoked = bool(row.revoked_at)
        expired = bool(row.expires_at and row.expires_at <= timezone.now())
        return self._to_reference(row, masked_value="***REVOKED***" if revoked or expired else "***ENCRYPTED***")

    def prepare_resolve(self, request):
        """事务外解密未撤销且未到期的 Secret，返回带校验字段的预处理快照。

        Raises:
            KeyError: Secret 不存在或已过期。
        """
        from django.core.exceptions import ObjectDoesNotExist
        from django.utils import timezone

        from src.apps.plugin.core.secrets import get_secret_service
        from src.apps.plugin.models import PluginSecret
        from src.apps.plugin.ports.secrets import SecretLookupRequest

        request = self._write_request(request, SecretLookupRequest)
        try:
            row = PluginSecret.objects.select_related("plugin").get(
                plugin__name=request.plugin_id,
                namespace=request.namespace,
                key=request.key,
                revoked_at__isnull=True,
            )
        except ObjectDoesNotExist as exc:
            raise KeyError("secret not found") from exc
        if row.expires_at and row.expires_at <= timezone.now():
            raise KeyError("secret expired")
        value = get_secret_service().decrypt(row.encrypted_value, int(row.key_version or 0))
        return _PreparedSecretResolution(
            row_id=str(row.id),
            plugin_instance_id=str(row.plugin_id),
            plugin_id=row.plugin.name,
            namespace=row.namespace,
            key=row.key,
            encrypted_value=row.encrypted_value,
            value=value,
            key_version=int(row.key_version or 0),
            claim_token=str(row.claim_token or ""),
            claim_id=str(row.id),
            claim_generation=int(row.claim_generation or 0),
            expires_at=row.expires_at,
        )

    def resolve(self, request, *, prepared_resolution=None):
        """解析 Secret 明文并原子更新最近使用时间；行变化时抛 ``KeyError``。

        Args:
            request: SecretLookupRequest 或其等价字典。
            prepared_resolution: 可选的预取快照（跳过重复解密）。

        Returns:
            SecretResolveResult: 明文及认领元数据。

        Raises:
            ValueError: 快照与请求不匹配。
            KeyError: Secret 不存在、已撤销或在解析期间被改动。
        """
        from django.core.exceptions import ObjectDoesNotExist
        from django.db import transaction
        from django.utils import timezone

        from src.apps.plugin.models import PluginSecret
        from src.apps.plugin.ports.secrets import SecretLookupRequest, SecretResolveResult

        request = self._write_request(request, SecretLookupRequest)
        if prepared_resolution is None:
            prepared_resolution = self.prepare_resolve(request)
        if (
            type(prepared_resolution) is not _PreparedSecretResolution
            or prepared_resolution.plugin_id != request.plugin_id
            or prepared_resolution.namespace != request.namespace
            or prepared_resolution.key != request.key
        ):
            raise ValueError("预处理 Secret resolve 与请求不匹配")
        try:
            row = PluginSecret.objects.select_related("plugin").get(
                pk=prepared_resolution.row_id,
                plugin__name=request.plugin_id,
                namespace=request.namespace,
                key=request.key,
                revoked_at__isnull=True,
            )
            if (
                str(row.id) != prepared_resolution.claim_id
                or str(row.plugin_id) != prepared_resolution.plugin_instance_id
                or row.encrypted_value != prepared_resolution.encrypted_value
                or int(row.key_version or 0) != prepared_resolution.key_version
                or str(row.claim_token or "") != prepared_resolution.claim_token
                or int(row.claim_generation or 0) != prepared_resolution.claim_generation
                or row.expires_at != prepared_resolution.expires_at
                or (row.expires_at and row.expires_at <= timezone.now())
            ):
                raise KeyError("secret changed during resolve")
            now = timezone.now()
            validity_filters = {
                "pk": row.pk,
                "plugin__name": request.plugin_id,
                "namespace": request.namespace,
                "key": request.key,
                "revoked_at__isnull": True,
                "encrypted_value": prepared_resolution.encrypted_value,
                "key_version": prepared_resolution.key_version,
                "claim_token": prepared_resolution.claim_token,
                "claim_generation": prepared_resolution.claim_generation,
            }
            if prepared_resolution.expires_at is None:
                validity_filters["expires_at__isnull"] = True
            else:
                validity_filters["expires_at"] = prepared_resolution.expires_at
            with transaction.atomic():
                updated = PluginSecret.objects.filter(**validity_filters).update(
                    last_used_at=now,
                )
            if updated != 1:
                raise KeyError("secret changed during resolve")
        except ObjectDoesNotExist as exc:
            raise KeyError("secret not found") from exc
        return SecretResolveResult(
            plugin_id=prepared_resolution.plugin_id,
            namespace=prepared_resolution.namespace,
            key=prepared_resolution.key,
            secret_ref=self._secret_ref(
                prepared_resolution.plugin_id,
                prepared_resolution.namespace,
                prepared_resolution.key,
            ),
            value=prepared_resolution.value,
            key_version=prepared_resolution.key_version,
            claim_token=prepared_resolution.claim_token,
            claim_id=prepared_resolution.claim_id,
            claim_generation=prepared_resolution.claim_generation,
        )

    def delete_many(self, request):
        """批量撤销未被认领占用的 Secret，返回逐键删除结果。

        Raises:
            TypeError: 请求非 ``SecretBatchRequest`` 或仍携带明文值。
        """
        from django.db import transaction
        from django.utils import timezone
        from src.apps.plugin.models import PluginSecret
        from src.apps.plugin.ports.secret_batches import SecretBatchRequest

        if type(request) is not SecretBatchRequest or request.values is not None:
            raise TypeError('Secret 批量删除请求无效')
        with transaction.atomic():
            rows = tuple(PluginSecret.objects.select_for_update().filter(
                plugin__name=request.plugin_id, namespace=request.namespace,
                key__in=request.keys, claim_token='', revoked_at__isnull=True,
            ).order_by('key').values_list('id', 'key'))
            if rows:
                PluginSecret.objects.filter(id__in=[row_id for row_id, _key in rows]).update(
                    revoked_at=timezone.now(), updated_by_id=request.actor_id)
        deleted = {key for _row_id, key in rows}
        return tuple(key in deleted for key in request.keys)

    def delete(self, request):
        """撤销单个未被认领占用的 Secret；返回是否有行被更新。"""
        from django.utils import timezone

        from src.apps.plugin.models import PluginSecret
        from src.apps.plugin.ports.secrets import SecretDeleteRequest

        if not isinstance(request, SecretDeleteRequest):
            request = SecretDeleteRequest(**dict(request or {}))
        updated = PluginSecret.objects.filter(
            plugin__name=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            claim_token="",
            revoked_at__isnull=True,
        ).update(revoked_at=timezone.now(), updated_by_id=request.actor_id)
        return bool(updated)

    def delete_claim(self, request):
        """按认领元组比对撤销 Secret；区分删除、重放与过期三种结果。"""
        from django.db import transaction
        from django.utils import timezone

        from src.apps.plugin.models import PluginSecret
        from src.apps.plugin.ports.secrets import (
            SecretCompareDeleteRequest,
            SecretCompareDeleteResult,
        )

        if not isinstance(request, SecretCompareDeleteRequest):
            request = SecretCompareDeleteRequest(**dict(request or {}))
        with transaction.atomic():
            row = PluginSecret.objects.select_for_update().filter(
                plugin__name=request.plugin_id,
                namespace=request.namespace,
                key=request.key,
            ).first()
            if (
                row is None
                or row.claim_token != request.claim_token
                or str(row.id) != request.claim_id
                or row.claim_generation != request.claim_generation
            ):
                return SecretCompareDeleteResult(
                    deleted=False,
                    replayed=False,
                    stale=True,
                )
            if row.revoked_at is not None:
                return SecretCompareDeleteResult(
                    deleted=False,
                    replayed=True,
                    stale=False,
                )
            row.revoked_at = timezone.now()
            row.updated_by_id = request.actor_id
            row.save(update_fields=["revoked_at", "updated_by", "updated_at"])
        return SecretCompareDeleteResult(
            deleted=True,
            replayed=False,
            stale=False,
        )


class GatewayPortAdapter:
    """插件网关转发宿主端口适配器：桥接 SDK 命令与 ``services.gateway`` 事务服务。"""

    def bind_endpoint(self, attestation):
        """登记来自可信启动器的受管端点证明。"""
        from src.apps.plugin.services.gateway.endpoints import bind_endpoint

        return bind_endpoint(attestation)

    def invalidate_endpoint(self, instance_id: str, generation: int | None = None, *, node_uuid: str | None = None) -> int:
        """使指定实例与代次的受管端点立即失效并撤销关联路由。"""
        from src.apps.plugin.services.gateway.endpoints import invalidate_endpoint

        return invalidate_endpoint(instance_id, generation, node_uuid=node_uuid)

    def resolve_endpoint(self, command):
        """为插件解析受管实例或策略授权端点引用。"""
        from src.apps.plugin.services.gateway.endpoints import resolve_endpoint

        return resolve_endpoint(command)

    def register(self, command):
        """注册新的动态路由实例。"""
        from src.apps.plugin.services.gateway.routes import register_route

        return register_route(command)

    def update(self, command):
        """按期望版本切换路由端点并换发租约。"""
        from src.apps.plugin.services.gateway.routes import update_route

        return update_route(command)

    def renew(self, command):
        """按期望版本与租约 ID 延长路由有效期。"""
        from src.apps.plugin.services.gateway.routes import renew_route

        return renew_route(command)

    def revoke(self, command):
        """按期望版本撤销路由并释放入口占用。"""
        from src.apps.plugin.services.gateway.routes import revoke_route

        return revoke_route(command)

    def get_status(self, query):
        """查询本插件路由的发布状态、副本确认水位与可用性。"""
        from src.apps.plugin.services.gateway.routes import get_route_status

        return get_route_status(query)

    def revoke_access(self, command):
        """提高本插件指定资源与主体的授权代次以使既有会话断连。"""
        from src.apps.plugin.services.gateway.routes import revoke_resource_access

        return revoke_resource_access(command)


_DEFAULT_GATEWAY_PORT_ADAPTER = GatewayPortAdapter()


def default_gateway_port_adapter() -> GatewayPortAdapter:
    """返回默认的插件网关端口适配器单例。"""
    return _DEFAULT_GATEWAY_PORT_ADAPTER
