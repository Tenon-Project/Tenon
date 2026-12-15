from __future__ import annotations

import asyncio
import uuid
from dataclasses import asdict
from typing import Any

from asgiref.sync import sync_to_async
from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.db.models import Max
from django.utils import timezone
from rest_framework import serializers

from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.apps.core.audit.actions import write_registered_audit
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.install.event_stream import (
    NODE_INSTALL_TASK_STREAM_PATH,
    NODE_INSTALL_TASK_STREAM_PURPOSE,
    schedule_install_task_event,
)
from src.apps.node_manager.models import Node, Node_BaseInfo, NodeInstallTask, NodeInstallTaskLog, NodeSshCredential
from src.apps.node_manager.services.node_installer.artifacts import resolve_artifacts, resolve_install_artifact_version
from src.apps.node_manager.services.node_installer.config_writer import render_config_toml
from src.apps.node_manager.pki.enrollment import resolve_gateway_grpc_endpoint
from src.apps.plugin.core.node_bundle_signing import get_node_plugin_signing_public_key_descriptor
from src.apps.node_manager.services.node_installer.contracts import (
    BatchInstallCommand,
    BatchInstallItem,
    BatchInstallResult,
    InstallPlan,
    InstallStepResult,
    NodeInstallWorkerPayload,
    PlainSshCredential,
    SshCredentialInput,
    StartInstallCommand,
    StartInstallResult,
)
from src.apps.node_manager.services.node_installer.credential_store import (
    credential_snapshot,
    delete_credential,
    load_credential,
    mask_credential,
    read_plain_credential,
    upsert_credential,
)
from src.apps.node_manager.services.node_installer.platform_linux import install as install_linux
from src.apps.node_manager.services.node_installer.platform_windows import install as install_windows
from src.apps.node_manager.services.node_installer.ssh_executor import SshExecutor, detect_target_platform, redact_remote_log
from src.apps.node_manager.utils.nodeUtil import get_node_token_secret, is_node_available_for_user
from src.apps.node_manager.utils.node_cache import is_node_gateway_online
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log
from src.util.permissions import PERM_EDIT_NODE, PERM_VIEW_ALL_NODE
from src.util.requestUtils import get_user_id_from_request


_WAIT_ONLINE_TIMEOUT = 180
_WAIT_ONLINE_INTERVAL = 5


class _StrictSerializer(serializers.Serializer):
    """拒绝未知字段，避免远程安装请求体静默丢弃高危参数。"""

    def to_internal_value(self, data):
        if isinstance(data, dict):
            unknown = sorted(set(data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError({key: "未知字段" for key in unknown})
        return super().to_internal_value(data)


class _WorkerPayloadSerializer(_StrictSerializer):
    task_id = serializers.CharField(required=True, allow_blank=False)
    node_uuid = serializers.CharField(required=True, allow_blank=False)
    initiator_id = serializers.IntegerField(required=False, allow_null=True)


def _config_value(value):
    """取出配置项的裸值。

    ``setting`` 的配置代理对已加载的配置组会直接返回裸值（``str`` 等），只有
    未加载时才返回 ``ConfigItem``；两种形态都要支持，否则 ``.unwrap()`` 在
    代理路径上会抛 ``AttributeError``，被上层 ``except`` 吞掉后静默回落到
    默认站点地址，让远程节点安装下载到不可达的 ``127.0.0.1``。
    """
    unwrap = getattr(value, "unwrap", None)
    if callable(unwrap):
        return unwrap()
    return value


def _website_url() -> str:
    """返回节点安装脚本与配置使用的对外站点地址。

    该地址会被**目标主机**（而不是面板）访问，因此必须是在目标主机视角下
    可达的地址；缺失时显式告警，避免排障时只能看到空错误信息。

    配置实体在 ``AppConfig.ready()`` 期间装载：此时数据库可能尚未迁移完成，
    ``base.website_url`` 会是默认空串并被长期缓存，之后即使设置里已有真实
    地址也不会刷新。因此取到空值时必须主动从数据库重载一次配置实体，而不是
    直接回落到 ``127.0.0.1:8000``——后者会让远程主机安装下载到不可达地址。
    """
    def _read(app_config) -> str:
        entity_reader = getattr(app_config, "get_config_entity", None)
        config = entity_reader() if callable(entity_reader) else app_config.get_config()
        return str(_config_value(config.base.website_url) or "").strip()

    resolved = ""
    app_config = None
    try:
        app_config = apps.get_app_config("setting")
        resolved = _read(app_config)
    except Exception as exc:
        Log.warning(f"[NodeInstall] 读取站点地址失败: {exc}")
    if not resolved and app_config is not None:
        try:
            from src.apps.setting.util.ConfigService import ConfigLoader

            fresh = ConfigLoader().load()
            updater = getattr(app_config, "update_config", None)
            if callable(updater):
                updater(fresh)
            resolved = str(_config_value(fresh.base.website_url) or "").strip()
        except Exception as exc:
            Log.warning(f"[NodeInstall] 从数据库重载站点地址失败: {exc}")
    if not resolved:
        Log.warning(
            "[NodeInstall] 站点地址 base.website_url 未配置，回落到 127.0.0.1:8000；"
            "远程主机安装将无法下载安装脚本，请先在系统设置中填写目标主机可达的面板地址"
        )
        return "http://127.0.0.1:8000"
    return resolved



def _normalize_action(value: int | str | None) -> int:
    if value in (None, "", "install", "1", 1, NodeInstallTask.Action.INSTALL):
        return int(NodeInstallTask.Action.INSTALL)
    if value in ("reinstall", "2", 2, NodeInstallTask.Action.REINSTALL):
        return int(NodeInstallTask.Action.REINSTALL)
    if value in ("uninstall", "3", 3, NodeInstallTask.Action.UNINSTALL):
        return int(NodeInstallTask.Action.UNINSTALL)
    raise ValueError("不支持的安装动作")


def _normalize_auth_method(value: int | str | None) -> int:
    if value in ("password", "1", 1, NodeSshCredential.AuthMethod.PASSWORD):
        return int(NodeSshCredential.AuthMethod.PASSWORD)
    if value in ("private_key", "2", 2, NodeSshCredential.AuthMethod.PRIVATE_KEY):
        return int(NodeSshCredential.AuthMethod.PRIVATE_KEY)
    raise ValueError("不支持的 SSH 认证方式")


def _credential_from_mapping(data: dict | None) -> SshCredentialInput | None:
    if not data:
        return None
    auth_method = _normalize_auth_method(data.get("auth_method"))
    return SshCredentialInput(
        host=str(data.get("host") or "").strip(),
        port=int(data.get("port") or 22),
        username=str(data.get("username") or "root").strip() or "root",
        auth_method=auth_method,
        password=str(data.get("password") or ""),
        private_key=str(data.get("private_key") or ""),
        passphrase=str(data.get("passphrase") or ""),
        host_key_sha256=str(data.get("host_key_sha256") or ""),
    )


def _validate_credential_input(credential: SshCredentialInput | None) -> None:
    if credential is None:
        raise ValueError("SSH 凭据不能为空")
    if not credential.host:
        raise ValueError("SSH 主机不能为空")
    if not (1 <= int(credential.port) <= 65535):
        raise ValueError("SSH 端口非法")
    if not credential.username:
        raise ValueError("SSH 用户名不能为空")
    if credential.auth_method == int(NodeSshCredential.AuthMethod.PASSWORD) and not credential.password:
        raise ValueError("SSH 密码不能为空")
    if credential.auth_method == int(NodeSshCredential.AuthMethod.PRIVATE_KEY) and not credential.private_key.strip():
        raise ValueError("SSH 私钥不能为空")


def _get_actor(request) -> User | None:
    uid = get_user_id_from_request(request)
    return User.objects.filter(id=uid).first() if uid else None


def _require_edit_permission(user: User | None) -> None:
    if not user or not authz.check_user_permission(user, PERM_EDIT_NODE):
        raise PermissionError("当前无权限操作节点安装")


def _require_node_access(user: User | None, node: Node) -> None:
    _require_edit_permission(user)
    if authz.check_user_permission(user, PERM_VIEW_ALL_NODE):
        return
    if not is_node_available_for_user(user, node):
        raise PermissionError("当前无权限操作该节点")


def _audit(action_id: str, actor: User | int | None, content: str, payload: dict | None = None, request=None) -> None:
    try:
        write_registered_audit(
            action_id=action_id,
            actor=actor,
            request=request,
            content=content,
            payload=payload or {},
        )
    except Exception as exc:
        Log.warning(f"节点安装审计写入失败（非致命）: {type(exc).__name__}: {exc}")


def _status_label(status: int) -> str:
    try:
        return NodeInstallTask.Status(status).label
    except Exception:
        return str(status)


def _serialize_log(record: NodeInstallTaskLog) -> dict:
    return {
        "sequence": record.sequence,
        "step": record.step,
        "level": record.level,
        "message": record.message,
        "progress_current": record.progress_current,
        "progress_total": record.progress_total,
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


def _serialize_task(task: NodeInstallTask, *, include_logs: bool = False) -> dict:
    logs = list(task.logs.all()) if include_logs else []
    data = {
        "task_id": task.task_id,
        "node_uuid": str(task.node_id),
        "node_name": task.node.name,
        "action": task.action,
        "status": task.status,
        "status_label": _status_label(task.status),
        "allow_unknown_host": task.allow_unknown_host,
        "use_saved_credential": task.use_saved_credential,
        "enable_docker": task.enable_docker,
        "target_host": task.target_host,
        "target_arch": task.target_arch,
        "target_os": task.target_os,
        "error_message": task.error_message,
        "worker_task_id": task.worker_task_id,
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "finished_at": task.finished_at.isoformat() if task.finished_at else None,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "progress": {
            "current": task.progress_current,
            "total": task.progress_total,
        },
        "log": _serialize_log(logs[-1]) if logs else None,
    }
    if include_logs:
        data["logs"] = [_serialize_log(item) for item in logs]
    return data


def _event_payload(task: NodeInstallTask, *, log: NodeInstallTaskLog | None = None) -> dict:
    payload = _serialize_task(task, include_logs=False)
    if log is not None:
        payload["log"] = _serialize_log(log)
    return payload


def _publish_task(task: NodeInstallTask, *, log: NodeInstallTaskLog | None = None) -> None:
    schedule_install_task_event(task.task_id, data=_event_payload(task, log=log))


def _append_task_log(task: NodeInstallTask, *, step: str, level: str, message: str, progress_current: int = 0, progress_total: int = 0) -> NodeInstallTaskLog:
    max_sequence = task.logs.aggregate(max_sequence=Max("sequence")).get("max_sequence") or 0
    record = NodeInstallTaskLog.objects.create(
        task=task,
        sequence=int(max_sequence) + 1,
        step=str(step or ""),
        level=str(level or "info"),
        message=redact_remote_log(str(message or ""))[:12000],
        progress_current=int(progress_current or 0),
        progress_total=int(progress_total or 0),
    )
    if progress_total:
        task.progress_current = int(progress_current or 0)
        task.progress_total = int(progress_total or 0)
        task.save(update_fields=["progress_current", "progress_total", "updated_at"])
    _publish_task(task, log=record)
    return record


def _mark_task_running(task: NodeInstallTask) -> None:
    task.status = NodeInstallTask.Status.RUNNING
    task.started_at = timezone.now()
    task.error_message = ""
    task.save(update_fields=["status", "started_at", "error_message", "updated_at"])
    _append_task_log(task, step="prepare", level="info", message="安装任务开始", progress_current=1, progress_total=6)
    _publish_task(task)


def _mark_task_waiting_online(task: NodeInstallTask) -> None:
    task.status = NodeInstallTask.Status.WAITING_ONLINE
    task.save(update_fields=["status", "updated_at"])
    _append_task_log(task, step="waiting_online", level="info", message="安装脚本已执行，等待节点上线", progress_current=5, progress_total=6)
    _publish_task(task)


def _mark_task_finished(task: NodeInstallTask, *, success: bool, error_message: str = "") -> None:
    safe_error = redact_remote_log(str(error_message or "安装失败"))
    task.status = NodeInstallTask.Status.SUCCESS if success else NodeInstallTask.Status.FAILED
    task.finished_at = timezone.now()
    task.error_message = "" if success else safe_error
    task.progress_current = 6 if success else task.progress_current
    task.progress_total = max(task.progress_total, 6)
    task.save(update_fields=["status", "finished_at", "error_message", "progress_current", "progress_total", "updated_at"])
    _append_task_log(
        task,
        step="complete" if success else "failed",
        level="info" if success else "error",
        message="安装完成" if success else task.error_message,
        progress_current=task.progress_current,
        progress_total=task.progress_total,
    )
    _publish_task(task)


def _update_task_error(task: NodeInstallTask, message: str) -> None:
    task.status = NodeInstallTask.Status.FAILED
    task.error_message = redact_remote_log(str(message or "安装失败"))
    task.finished_at = timezone.now()
    task.save(update_fields=["status", "error_message", "finished_at", "updated_at"])
    _append_task_log(task, step="failed", level="error", message=task.error_message)
    _publish_task(task)


def _cancel_task(task: NodeInstallTask, reason: str = "canceled") -> None:
    task.status = NodeInstallTask.Status.CANCELED
    task.error_message = reason
    task.finished_at = timezone.now()
    task.save(update_fields=["status", "error_message", "finished_at", "updated_at"])
    _append_task_log(task, step="cancel", level="warn", message=reason)
    _publish_task(task)


def _update_task_platform(task: NodeInstallTask, os_name: str, arch: str) -> None:
    task.target_os = os_name
    task.target_arch = arch
    task.save(update_fields=["target_os", "target_arch", "updated_at"])
    _publish_task(task)


def _update_worker_task_id(task_id: str, worker_task_id: str) -> None:
    NodeInstallTask.objects.filter(task_id=task_id).update(worker_task_id=worker_task_id, updated_at=timezone.now())


def _is_task_canceled(task_id: str) -> bool:
    return NodeInstallTask.objects.filter(task_id=task_id, status=NodeInstallTask.Status.CANCELED).exists()


def _load_task_credential(task: NodeInstallTask) -> PlainSshCredential:
    return read_plain_credential(task.node)


def _load_node_token(node: Node) -> str:
    token = get_node_token_secret(node)
    if not token:
        raise RuntimeError("节点 Token 不存在，无法生成安装配置")
    return token


def _load_artifacts(os_name: str, arch: str, version: str | None = None):
    resolved_version = resolve_install_artifact_version(version)
    return resolve_artifacts(os_name, arch, version=resolved_version)


def _persist_host_key(task: NodeInstallTask, credential: PlainSshCredential, host_key_sha256: str) -> None:
    if not host_key_sha256:
        return
    upsert_credential(task.node, credential, host_key_sha256=host_key_sha256)


def _is_node_online(node_uuid: str) -> bool:
    if is_node_gateway_online(node_uuid):
        return True
    return Node_BaseInfo.objects.filter(node__uuid=node_uuid, online=True).exists()


async def _wait_node_online(node_uuid: str, timeout: int = _WAIT_ONLINE_TIMEOUT) -> bool:
    deadline = timezone.now().timestamp() + timeout
    while timezone.now().timestamp() < deadline:
        if await sync_to_async(_is_node_online, thread_sensitive=True)(node_uuid):
            return True
        await asyncio.sleep(_WAIT_ONLINE_INTERVAL)
    return False


async def _call_db(func, *args, **kwargs):
    return await sync_to_async(func, thread_sensitive=True)(*args, **kwargs)


class NodeInstallerService:
    @staticmethod
    def _generate_task_id() -> str:
        return uuid.uuid4().hex

    @staticmethod
    def task_to_dict(task: NodeInstallTask, *, include_logs: bool = False) -> dict:
        return _serialize_task(task, include_logs=include_logs)

    @staticmethod
    def credential_to_dict(credential: NodeSshCredential | None) -> dict:
        return mask_credential(credential)

    @staticmethod
    def require_node_access(node_uuid: str, *, request=None) -> Node:
        actor = _get_actor(request)
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        _require_node_access(actor, node)
        return node

    @staticmethod
    def list_tasks(node_uuid: str, *, page: int = 1, page_size: int = 20) -> tuple[list[dict], int, int]:
        page = max(int(page or 1), 1)
        page_size = min(max(int(page_size or 20), 1), 100)
        queryset = NodeInstallTask.objects.select_related("node").filter(node__uuid=node_uuid).order_by("-created_at")
        total = queryset.count()
        start = (page - 1) * page_size
        sliced = list(queryset[start:start + page_size])
        max_page = max((total + page_size - 1) // page_size, 1)
        return [NodeInstallerService.task_to_dict(item) for item in sliced], total, max_page

    @staticmethod
    def get_task(node_uuid: str, task_id: str) -> dict:
        task = NodeInstallTask.objects.select_related("node").prefetch_related("logs").filter(node__uuid=node_uuid, task_id=task_id).first()
        if task is None:
            raise ValueError("安装任务不存在")
        return NodeInstallerService.task_to_dict(task, include_logs=True)

    @staticmethod
    def get_credential(node_uuid: str) -> dict:
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        return credential_snapshot(node)

    @staticmethod
    def _start_install_sync(command: StartInstallCommand, *, request=None, actor: User | None = None, otp_verified: bool = False, batch_id: str = "") -> StartInstallResult:
        if not otp_verified and not verify_otp_for_request(request, command.code):
            raise PermissionError("操作验证失败，请检查您的手机令牌")

        action = _normalize_action(command.action)
        if not command.use_saved_credential:
            _validate_credential_input(command.ssh)

        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=command.node_uuid).first()
            if node is None:
                raise ValueError("节点不存在")
            _require_node_access(actor, node)
            if command.use_saved_credential:
                credential = load_credential(node)
                if credential is None:
                    raise ValueError("未保存 SSH 凭据")
                target_host = credential.host
            else:
                credential = upsert_credential(node, command.ssh)
                target_host = credential.host

            task = NodeInstallTask.objects.create(
                task_id=NodeInstallerService._generate_task_id(),
                node=node,
                action=action,
                status=NodeInstallTask.Status.PENDING,
                allow_unknown_host=bool(command.allow_unknown_host),
                use_saved_credential=bool(command.use_saved_credential),
                enable_docker=bool(command.enable_docker),
                python_version=str(command.python_version or "3.11"),
                target_host=target_host,
                batch_id=batch_id,
                initiator=actor,
            )
            _append_task_log(task, step="queued", level="info", message="安装任务已创建，等待 Worker 执行", progress_current=0, progress_total=6)

            payload = NodeInstallWorkerPayload(task_id=task.task_id, node_uuid=str(node.uuid), initiator_id=actor.id if actor else None)

            def _enqueue():
                try:
                    worker_task_id = TaskQueue.enqueue(
                        queue="node-install",
                        task_type="node.install",
                        payload=asdict(payload),
                        idempotency_key=f"node-install:{task.task_id}",
                    )
                    _update_worker_task_id(task.task_id, worker_task_id)
                    fresh = NodeInstallTask.objects.select_related("node").get(task_id=task.task_id)
                    _publish_task(fresh)
                except Exception as exc:
                    fresh = NodeInstallTask.objects.select_related("node").get(task_id=task.task_id)
                    _update_task_error(fresh, f"安装任务入队失败: {exc}")

            transaction.on_commit(_enqueue)
            transaction.on_commit(lambda: _audit(
                "node_manager.node.install.start",
                actor,
                f"节点远程安装任务已创建: {node.name}",
                {"node_uuid": str(node.uuid), "task_id": task.task_id, "action": action},
                request,
            ))

        return StartInstallResult(
            task_id=task.task_id,
            sse_path=NODE_INSTALL_TASK_STREAM_PATH,
            sse_purpose=NODE_INSTALL_TASK_STREAM_PURPOSE,
        )

    @staticmethod
    def start_install(command: StartInstallCommand, *, request=None) -> StartInstallResult:
        actor = _get_actor(request)
        return NodeInstallerService._start_install_sync(command, request=request, actor=actor)

    @staticmethod
    def cancel_install(node_uuid: str, task_id: str, *, request=None) -> dict:
        actor = _get_actor(request)
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        _require_node_access(actor, node)
        task = NodeInstallTask.objects.select_related("node").filter(node=node, task_id=task_id).first()
        if task is None:
            raise ValueError("安装任务不存在")
        if task.status in (NodeInstallTask.Status.SUCCESS, NodeInstallTask.Status.FAILED, NodeInstallTask.Status.CANCELED):
            return NodeInstallerService.task_to_dict(task, include_logs=True)
        _cancel_task(task)
        _audit("node_manager.node.install.cancel", actor, f"节点远程安装任务已取消: {node.name}", {"node_uuid": str(node.uuid), "task_id": task.task_id}, request)
        return NodeInstallerService.task_to_dict(task, include_logs=True)

    @staticmethod
    def delete_saved_credential(node_uuid: str, *, request=None, code: str = "") -> dict:
        actor = _get_actor(request)
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        _require_node_access(actor, node)
        if not verify_otp_for_request(request, code):
            raise PermissionError("操作验证失败，请检查您的手机令牌")
        deleted = delete_credential(node)
        _audit(
            "node_manager.node.install.credential.delete",
            actor,
            f"节点 SSH 凭据已删除: {node.name}",
            {"node_uuid": str(node.uuid), "deleted": deleted},
            request,
        )
        return {"deleted": deleted}

    @staticmethod
    def batch_install(command: BatchInstallCommand, *, request=None) -> BatchInstallResult:
        actor = _get_actor(request)
        _require_edit_permission(actor)
        if not verify_otp_for_request(request, command.code):
            raise PermissionError("操作验证失败，请检查您的手机令牌")

        from src.apps.node_manager.services.node_lifecycle import CreateNodeCommand, NodeLifecycleService

        batch_id = uuid.uuid4().hex
        results: list[dict] = []
        for item in command.nodes:
            try:
                _validate_credential_input(item.ssh)
                create_result = NodeLifecycleService.create_node(
                    CreateNodeCommand(
                        name=item.node_name,
                        description=item.description,
                        tags=item.tags,
                        group_id=item.group_id,
                        auth_enable=item.auth_enable,
                        auth_method=item.auth_method,
                        auth_value=item.auth_value,
                    ),
                    creator=actor,
                    server_host=_website_url(),
                )
                start_result = NodeInstallerService._start_install_sync(
                    StartInstallCommand(
                        node_uuid=create_result.node_uuid,
                        action=NodeInstallTask.Action.INSTALL,
                        code=command.code,
                        ssh=item.ssh,
                        allow_unknown_host=item.allow_unknown_host,
                        use_saved_credential=False,
                        enable_docker=item.enable_docker,
                        python_version=command.python_version,
                    ),
                    request=request,
                    actor=actor,
                    otp_verified=True,
                    batch_id=batch_id,
                )
                results.append({
                    "node_name": item.node_name,
                    "node_uuid": create_result.node_uuid,
                    "task_id": start_result.task_id,
                    "status": "queued",
                    "error": "",
                })
            except Exception as exc:
                results.append({
                    "node_name": item.node_name,
                    "node_uuid": "",
                    "task_id": "",
                    "status": "error",
                    "error": str(exc),
                })
        _audit("node_manager.node.batch_install", actor, "批量节点远程安装已提交", {"batch_id": batch_id, "total": len(command.nodes)}, request)
        return BatchInstallResult(batch_id=batch_id, tasks=results)

    @staticmethod
    def run_worker_task(payload: dict[str, Any]) -> dict[str, Any]:
        serializer = _WorkerPayloadSerializer(data=payload)
        if not serializer.is_valid():
            return {"success": False, "error": serializer.errors}
        validated = serializer.validated_data

        async def _run() -> dict[str, Any]:
            task = await _call_db(lambda: NodeInstallTask.objects.select_related("node").get(task_id=validated["task_id"]))
            if await _call_db(_is_task_canceled, task.task_id):
                return {"success": False, "canceled": True, "task_id": task.task_id}
            await _call_db(_mark_task_running, task)
            try:
                credential = await _call_db(_load_task_credential, task)
                node_token = await _call_db(_load_node_token, task.node)
                executor = SshExecutor()
                session = await executor.connect(credential, allow_unknown_host=task.allow_unknown_host)
                conn = session.conn
                server_key = conn.get_server_host_key() if conn else None
                remote_fingerprint = ""
                if server_key is not None:
                    remote_fingerprint = server_key.get_fingerprint().hex()
                if remote_fingerprint:
                    await _call_db(_persist_host_key, task, credential, remote_fingerprint)

                platform = await detect_target_platform(session)
                await _call_db(_update_task_platform, task, platform.os_name, platform.arch)
                artifacts = await _call_db(_load_artifacts, platform.os_name, platform.arch)
                config_toml = render_config_toml(
                    website_url=_website_url(),
                    node_uuid=str(task.node_id),
                    node_name=task.node.name,
                    node_token=node_token,
                    enable_docker=task.enable_docker,
                    trusted_plugin_signing_keys=(get_node_plugin_signing_public_key_descriptor(),),
                    gateway_endpoint=resolve_gateway_grpc_endpoint(),
                )
                install_dir = "C:\\Program Files\\TenonNode" if platform.is_windows else "/opt/node-client"
                plan = InstallPlan(
                    task_id=task.task_id,
                    node_uuid=str(task.node_id),
                    node_name=task.node.name,
                    action=task.action,
                    website_url=_website_url(),
                    node_token=node_token,
                    credential=credential,
                    allow_unknown_host=task.allow_unknown_host,
                    use_saved_credential=task.use_saved_credential,
                    enable_docker=task.enable_docker,
                    python_version=task.python_version or "3.11",
                    platform=platform,
                    artifacts=artifacts,
                    config_toml=config_toml,
                    install_dir=install_dir,
                    venv_dir=f"{install_dir}/venv" if platform.is_linux else f"{install_dir}\\venv",
                    service_name="TenonNode" if platform.is_windows else "node-client",
                )

                async def _emit_step(result: InstallStepResult) -> None:
                    await _call_db(
                        _append_task_log,
                        task,
                        step=result.step,
                        level="warn" if result.step == "quota_mount_warning" else ("info" if result.success else "error"),
                        message=result.log,
                        progress_current=result.progress_current,
                        progress_total=result.progress_total,
                    )

                if platform.is_linux:
                    await install_linux(plan, session, _emit_step)
                elif platform.is_windows:
                    await install_windows(plan, session, _emit_step)
                else:
                    raise RuntimeError(f"不支持的目标系统: {platform.os_name}")

                await _call_db(_mark_task_waiting_online, task)
                node_online = await _wait_node_online(str(task.node_id))
                await _call_db(_mark_task_finished, task, success=node_online, error_message="" if node_online else "安装脚本完成，但节点未在超时时间内上线")
                return {"success": node_online, "task_id": task.task_id}
            except Exception as exc:
                Log.error(f"[NodeInstallWorker] task {task.task_id} failed: {exc}")
                await _call_db(_update_task_error, task, str(exc))
                return {
                    "success": False,
                    "task_id": task.task_id,
                    "error": str(exc),
                    "repair_hint": "可使用安装修复 Agent 基于已保存 SSH 凭据执行诊断命令",
                }

        return asyncio.run(_run())


__all__ = [
    "BatchInstallCommand",
    "BatchInstallItem",
    "BatchInstallResult",
    "NodeInstallerService",
    "StartInstallCommand",
    "StartInstallResult",
]
