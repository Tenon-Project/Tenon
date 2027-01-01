"""节点远程安装服务：任务编排、SSH 凭据管理与 Worker 执行入口。

提供安装/重装/卸载任务的创建、取消、批量提交、sudo 密码交互、凭据保存
与连通性测试，以及 Worker 侧经 SSH 在目标主机执行安装的主流程。
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import re
import secrets
import threading
import uuid
from collections.abc import Mapping
from dataclasses import asdict, replace

from asgiref.sync import sync_to_async
from django.apps import apps
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.db.models import Max
from django.utils import timezone
from rest_framework import serializers

from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.apps.core.audit.actions import write_registered_audit
from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.install.event_stream import (
    NODE_INSTALL_TASK_STREAM_PATH,
    NODE_INSTALL_TASK_STREAM_PURPOSE,
    schedule_install_task_event,
)
from src.apps.node_manager.models import Node, Node_BaseInfo, NodeInstallTask, NodeInstallTaskLog, NodeSshCredential
from src.apps.node_manager.services.node_installer.artifacts import (
    list_available_agent_releases,
    require_ordinary_agent_release,
    resolve_artifacts,
    resolve_install_artifact_version,
)
from src.apps.node_manager.services.node_installer.config_writer import render_config_toml
from src.apps.node_manager.services.node_installer.contracts import panel_ca_path
from src.apps.node_manager.services.node_installer.manual_guide import (
    build_manual_deploy_guide,
    issue_node_deploy_ticket,
    verify_node_deploy_ticket,
)
from src.apps.node_manager.services.node_installer.panel_trust import panel_trust_pem
from src.apps.node_manager.services.node_installer.safe_config import validate_safe_config_overrides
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
    clear_ephemeral_ssh_credential,
    credential_snapshot,
    delete_credential,
    load_credential,
    load_ephemeral_ssh_credential,
    mask_credential,
    read_plain_credential,
    store_ephemeral_ssh_credential,
    upsert_credential,
)
from src.apps.node_manager.services.node_installer.login_key import provision_login_key
from src.apps.node_manager.services.node_installer.platform_linux import (
    install as install_linux,
    uninstall as uninstall_linux,
)
from src.apps.node_manager.services.node_installer.platform_windows import (
    install as install_windows,
    uninstall as uninstall_windows,
)
from src.apps.node_manager.services.node_installer.ssh_executor import (
    SshExecutor,
    SudoPasswordRequiredError,
    _WINDOWS_ADMIN_PROBE,
    detect_target_platform,
    ensure_root_elevation,
    redact_remote_log,
)
from src.apps.node_manager.services.node_installer.sudo_password_store import (
    consume_sudo_password,
    store_sudo_password,
)
from src.apps.node_manager.utils.nodeUtil import get_node_token_secret, is_node_available_for_user
from src.apps.node_manager.utils.node_cache import is_node_gateway_online
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue
from src.util.cache_keys import CACHE_PREFIX_INSTALL_SSH_PROBE_RATE, CACHE_TTL_INSTALL_SSH_PROBE_RATE
from src.util.logger import Log
from src.util.permissions import (
    PERM_EDIT_NODE,
    PERM_NODE_CREATE,
    PERM_NODE_CREDENTIAL_RESET,
    PERM_VIEW_ALL_NODE,
)
from src.util.redis_client import get_redis_client
from src.util.requestUtils import get_user_id_from_request


_WAIT_ONLINE_TIMEOUT = 180
_WAIT_ONLINE_INTERVAL = 5
_SSH_PROBE_MAX_WORKERS = 8
_SSH_PROBE_TOTAL_TIMEOUT = 25.0
_SSH_PROBE_RATE_LIMIT_PER_USER = 20
_SSH_PROBE_RATE_LIMIT_PER_IP = 40
_SSH_PROBE_EXECUTOR_LOCK = threading.Lock()
_SSH_PROBE_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None


class SshProbeRateLimitError(RuntimeError):
    """创建前 SSH 连通性预检触发速率限制。"""


def _increment_probe_rate_counter(key: str, ttl: int) -> int:
    """递增 SSH 预检速率计数器并设置过期时间。"""
    try:
        client = get_redis_client(key=key, write=True)
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.expire(key, ttl, nx=True)
        count, _ = pipe.execute()
        return int(count)
    except ImproperlyConfigured:
        if cache.add(key, 1, timeout=ttl):
            return 1
        return int(cache.incr(key))


def _enforce_ssh_probe_rate_limit(actor: User, request) -> None:
    """按用户与来源 IP 限制创建前 SSH 连通性预检频率，防止端口扫描滥用。"""
    ttl = CACHE_TTL_INSTALL_SSH_PROBE_RATE
    user_count = _increment_probe_rate_counter(
        f"{CACHE_PREFIX_INSTALL_SSH_PROBE_RATE}user:{actor.id}",
        ttl,
    )
    if user_count > _SSH_PROBE_RATE_LIMIT_PER_USER:
        raise SshProbeRateLimitError("SSH 连通性测试过于频繁，请稍后再试")
    meta = getattr(request, "META", None) if request is not None else None
    client_ip = str(meta.get("REMOTE_ADDR") or "").strip() if isinstance(meta, Mapping) else ""
    if client_ip:
        ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:24]
        ip_count = _increment_probe_rate_counter(
            f"{CACHE_PREFIX_INSTALL_SSH_PROBE_RATE}ip:{ip_hash}",
            ttl,
        )
        if ip_count > _SSH_PROBE_RATE_LIMIT_PER_IP:
            raise SshProbeRateLimitError("SSH 连通性测试过于频繁，请稍后再试")


def _check_artifact_availability(os_name: str, arch: str) -> tuple[bool, str]:
    """检查本地制品目录是否包含指定平台（os/arch）的安装制品。"""
    releases = list_available_agent_releases()
    if not releases:
        return False, ""
    latest = releases[0]
    version = str(latest.get("version") or "")
    targets = latest.get("targets")
    if not isinstance(targets, list):
        return False, version
    for item in targets:
        if isinstance(item, dict) and item.get("os") == os_name and item.get("arch") == arch:
            return True, version
    return False, version


async def _detect_privilege_status(
    session,
    platform,
    credential: PlainSshCredential,
    *,
    auto_elevate_root: bool,
    sudo_password: str,
) -> str:
    """只读探测目标主机当前 SSH 账号的提权状态，不改动远端系统。"""
    if platform.is_windows:
        probe = await session.run("privilege_check_admin", _WINDOWS_ADMIN_PROBE, timeout=10)
        return "admin" if probe.success else "not_admin"
    uid_probe = await session.run("privilege_check_uid", "id -u", timeout=10)
    if not uid_probe.success:
        return "unknown"
    uid_text = next((line.strip() for line in str(uid_probe.log or "").splitlines() if line.strip()), "")
    if uid_text == "0":
        return "root"
    if not auto_elevate_root:
        return "non_root"
    sudo_probe = await session.run("privilege_check_sudo", "sudo -n true", timeout=10)
    if sudo_probe.success:
        return "passwordless_sudo"
    candidate = sudo_password or (
        credential.password
        if credential.auth_method == int(NodeSshCredential.AuthMethod.PASSWORD)
        else ""
    )
    if candidate:
        pw_probe = await session.run_stdin("privilege_check_sudo_password", "sudo -S -p '' true", candidate, timeout=10)
        if pw_probe.success:
            return "sudo_password_verified" if sudo_password else "sudo_with_ssh_password"
    return "sudo_password_required"


def _get_ssh_probe_executor() -> concurrent.futures.ThreadPoolExecutor:
    """惰性创建共享的 SSH 探测线程池（双重检查加锁）。"""
    global _SSH_PROBE_EXECUTOR
    if _SSH_PROBE_EXECUTOR is None:
        with _SSH_PROBE_EXECUTOR_LOCK:
            if _SSH_PROBE_EXECUTOR is None:
                _SSH_PROBE_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
                    max_workers=_SSH_PROBE_MAX_WORKERS,
                    thread_name_prefix="node-ssh-probe",
                )
    return _SSH_PROBE_EXECUTOR


def _run_ssh_probe_bounded(coro_factory, *, total_timeout: float = _SSH_PROBE_TOTAL_TIMEOUT) -> dict[str, object]:
    """在有界线程池的独立事件循环中执行 SSH 探测，避免在请求线程直接 asyncio.run 或无界阻塞。"""
    def _worker() -> dict[str, object]:
        """在独立事件循环中运行探测协程，结束后清理未完成任务并关闭循环。"""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(asyncio.wait_for(coro_factory(), timeout=total_timeout))
        finally:
            pending = asyncio.all_tasks(loop)
            for pending_task in pending:
                pending_task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    future = _get_ssh_probe_executor().submit(_worker)
    try:
        return future.result(timeout=total_timeout + 5.0)
    except (concurrent.futures.TimeoutError, asyncio.TimeoutError) as exc:
        future.cancel()
        raise ValueError("SSH 连通性测试超时") from exc


def _resolve_previous_target_version(worker_task_id: str) -> str:
    """从上一轮 WorkerTask 的 payload 中取回 target_version，供 sudo 密码重入时沿用。"""
    if not worker_task_id:
        return ""
    try:
        from src.apps.workers.models import WorkerTask

        prev = WorkerTask.objects.filter(task_id=worker_task_id).values_list("payload", flat=True).first()
        if isinstance(prev, dict):
            return str(prev.get("target_version") or "").strip()
    except Exception:
        pass
    return ""


class _StrictSerializer(serializers.Serializer):
    """拒绝未知字段，避免远程安装请求体静默丢弃高危参数。"""

    def to_internal_value(self, data):
        """校验请求体字段，拒绝声明之外的未知字段。"""
        if isinstance(data, dict):
            unknown = sorted(set(data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError({key: "未知字段" for key in unknown})
        return super().to_internal_value(data)


class _WorkerPayloadSerializer(_StrictSerializer):
    """Worker 安装任务 payload 的严格校验器。"""

    task_id = serializers.CharField(required=True, allow_blank=False)
    node_uuid = serializers.CharField(required=True, allow_blank=False)
    initiator_id = serializers.IntegerField(required=False, allow_null=True)
    target_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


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
        """从应用配置读取 base.website_url 裸值。"""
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
    """把安装动作输入归一化为 NodeInstallTask.Action 枚举值。

    Args:
        value: 原始动作值（枚举、字符串或整数）。

    Returns:
        对应的动作枚举整数值。

    Raises:
        ValueError: 动作值不受支持。
    """
    if value in (None, "", "install", "1", 1, NodeInstallTask.Action.INSTALL):
        return int(NodeInstallTask.Action.INSTALL)
    if value in ("reinstall", "2", 2, NodeInstallTask.Action.REINSTALL):
        return int(NodeInstallTask.Action.REINSTALL)
    if value in ("uninstall", "3", 3, NodeInstallTask.Action.UNINSTALL):
        return int(NodeInstallTask.Action.UNINSTALL)
    raise ValueError("不支持的安装动作")


def _normalize_auth_method(value: int | str | None) -> int:
    """把 SSH 认证方式输入归一化为 NodeSshCredential.AuthMethod 枚举值。

    Raises:
        ValueError: 认证方式不受支持。
    """
    if value in ("password", "1", 1, NodeSshCredential.AuthMethod.PASSWORD):
        return int(NodeSshCredential.AuthMethod.PASSWORD)
    if value in ("private_key", "2", 2, NodeSshCredential.AuthMethod.PRIVATE_KEY):
        return int(NodeSshCredential.AuthMethod.PRIVATE_KEY)
    raise ValueError("不支持的 SSH 认证方式")


def _credential_from_mapping(data: dict | None) -> SshCredentialInput | None:
    """把原始字典转换为 SshCredentialInput；空输入返回 None。"""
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
    """校验 SSH 凭据输入的完整性与合法性。

    Raises:
        ValueError: 凭据为空、主机/端口/用户名缺失或对应认证材料缺失。
    """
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
    """从请求中解析操作者用户，解析不到返回 None。"""
    uid = get_user_id_from_request(request)
    return User.objects.filter(id=uid).first() if uid else None


def _require_edit_permission(user: User | None) -> None:
    """校验操作者拥有节点编辑权限。

    Raises:
        PermissionError: 用户缺失或无节点编辑权限。
    """
    if not user or not authz.check_user_permission(user, PERM_EDIT_NODE):
        raise PermissionError("当前无权限操作节点安装")


def _require_create_and_edit_permission(user: User | None) -> None:
    """校验操作者同时拥有节点创建与编辑权限（用于批量创建并远程安装）。

    Raises:
        PermissionError: 用户缺失或缺少任一权限。
    """
    if not user or not authz.check_user_permission(user, [PERM_NODE_CREATE, PERM_EDIT_NODE], mode="all"):
        raise PermissionError("当前无权限执行批量创建并远程安装节点")


def _require_probe_permission(user: User | None) -> None:
    """校验操作者拥有节点创建或编辑权限（用于创建前 SSH 连通性预检）。

    Raises:
        PermissionError: 用户缺失或无相关权限。
    """
    if not user or not authz.check_user_permission(user, [PERM_NODE_CREATE, PERM_EDIT_NODE], mode="any"):
        raise PermissionError("当前无权限测试节点 SSH 连通性")


def _require_node_access(user: User | None, node: Node) -> None:
    """校验操作者对该节点的操作权限（超管放行，普通用户需节点可见）。

    Raises:
        PermissionError: 无编辑权限或对目标节点无访问权。
    """
    _require_edit_permission(user)
    if authz.check_user_permission(user, PERM_VIEW_ALL_NODE):
        return
    if not is_node_available_for_user(user, node):
        raise PermissionError("当前无权限操作该节点")


def _audit(action_id: str, actor: User | int | None, content: str, payload: dict | None = None, request=None) -> None:
    """写入节点安装审计记录，失败仅告警不影响主流程。"""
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
    """返回任务状态的中文标签，未知状态回退为字符串原值。"""
    try:
        return NodeInstallTask.Status(status).label
    except Exception:
        return str(status)


def _serialize_log(record: NodeInstallTaskLog) -> dict:
    """把安装任务日志行序列化为响应字典。"""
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
    """把安装任务序列化为 API/SSE 响应字典，可选携带日志。"""
    logs = list(task.logs.all()) if include_logs else []
    data = {
        "task_id": task.task_id,
        "node_uuid": str(task.node_id),
        "node_name": task.node.name,
        "action": task.action,
        "status": task.status,
        "status_label": _status_label(task.status),
        "needs_sudo_password": task.status == NodeInstallTask.Status.WAITING_SUDO_PASSWORD,
        "allow_unknown_host": task.allow_unknown_host,
        "use_saved_credential": task.use_saved_credential,
        "save_credential": task.save_credential,
        "delete_node_on_success": task.delete_node_on_success,
        "enable_docker": task.enable_docker,
        "safe_config": dict(task.safe_config or {}),
        "auto_elevate_root": task.auto_elevate_root,
        "provision_ssh_key": task.provision_ssh_key,
        "batch_id": task.batch_id,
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
    """构造任务状态事件载荷，可附带最新一条日志。"""
    payload = _serialize_task(task, include_logs=False)
    if log is not None:
        payload["log"] = _serialize_log(log)
    return payload


def _publish_task(task: NodeInstallTask, *, log: NodeInstallTaskLog | None = None) -> None:
    """经 SSE 事件流推送任务状态变更。"""
    schedule_install_task_event(task.task_id, data=_event_payload(task, log=log))


def _append_task_log(task: NodeInstallTask, *, step: str, level: str, message: str, progress_current: int = 0, progress_total: int = 0) -> NodeInstallTaskLog:
    """追加安装任务日志行。

    ``step``/``level`` 是 varchar(64)/varchar(16) 列：调用方传入的 step 可能
    携带动态内容（历史上曾把完整远程路径拼进 step，PostgreSQL 直接
    DataError 拖垮整个安装任务），这里在落库边界按列宽截断兜底。
    """
    max_sequence = task.logs.aggregate(max_sequence=Max("sequence")).get("max_sequence") or 0
    record = NodeInstallTaskLog.objects.create(
        task=task,
        sequence=int(max_sequence) + 1,
        step=str(step or "")[:64],
        level=str(level or "info")[:16],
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


@transaction.atomic
def _mark_task_running(task: NodeInstallTask) -> bool:
    """原子地把任务置为 RUNNING；状态不符（已被取消或已结束）返回 False。"""
    resumed = task.status == NodeInstallTask.Status.WAITING_SUDO_PASSWORD
    if not NodeInstallTask.objects.filter(
        pk=task.pk,
        status__in=[NodeInstallTask.Status.PENDING, NodeInstallTask.Status.WAITING_SUDO_PASSWORD],
    ).update(status=NodeInstallTask.Status.RUNNING):
        return False
    task.status = NodeInstallTask.Status.RUNNING
    if not resumed:
        task.started_at = timezone.now()
    task.error_message = ""
    task.save(update_fields=["status", "started_at", "error_message", "updated_at"])
    _append_task_log(
        task,
        step="prepare",
        level="info",
        message="sudo 密码已接收，继续安装" if resumed else "安装任务开始",
        progress_current=1,
        progress_total=6,
    )
    return True


def _mark_task_waiting_sudo(task: NodeInstallTask, hint: str = "") -> bool:
    """把运行中的安装任务转入等待 sudo 密码状态并释放 worker。

    仅在任务仍为 ``RUNNING`` 时原子转换（防止与取消/并发重入竞争）；转入后 worker
    关闭 SSH 连接并结束本轮，由用户经 API 提交密码后重新入队重入。
    """
    if not NodeInstallTask.objects.filter(pk=task.pk, status=NodeInstallTask.Status.RUNNING).update(
        status=NodeInstallTask.Status.WAITING_SUDO_PASSWORD
    ):
        return False
    task.status = NodeInstallTask.Status.WAITING_SUDO_PASSWORD
    task.save(update_fields=["status", "updated_at"])
    _append_task_log(
        task,
        step="waiting_sudo_password",
        level="warn",
        message=hint or "SSH 用户需要 sudo 密码才能提权安装，请输入后继续",
        progress_current=task.progress_current,
        progress_total=task.progress_total,
    )
    _publish_task(task)
    return True


def _mark_task_waiting_online(task: NodeInstallTask) -> None:
    """把任务置为等待节点上线状态并推送日志。"""
    task.status = NodeInstallTask.Status.WAITING_ONLINE
    task.save(update_fields=["status", "updated_at"])
    _append_task_log(task, step="waiting_online", level="info", message="安装脚本已执行，等待节点上线", progress_current=5, progress_total=6)
    _publish_task(task)


def _mark_task_finished(task: NodeInstallTask, *, success: bool, error_message: str = "", success_message: str = "安装完成") -> None:
    """把任务标记为成功或失败终态，落日志、推送事件并清理临时凭据。"""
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
        message=success_message if success else task.error_message,
        progress_current=task.progress_current,
        progress_total=task.progress_total,
    )
    _publish_task(task)
    clear_ephemeral_ssh_credential(task.task_id)


def _update_task_error(task: NodeInstallTask, message: str) -> None:
    """把任务标记为失败终态，必要时回退节点的删除中状态并清理临时凭据。"""
    task.status = NodeInstallTask.Status.FAILED
    task.error_message = redact_remote_log(str(message or "安装失败"))
    task.finished_at = timezone.now()
    task.save(update_fields=["status", "error_message", "finished_at", "updated_at"])
    if task.delete_node_on_success:
        Node.objects.filter(uuid=task.node_id, delete_task_id=task.task_id).update(
            delete_state=Node.DeleteState.UNINSTALL_FAILED
        )
    _append_task_log(task, step="failed", level="error", message=task.error_message)
    _publish_task(task)
    clear_ephemeral_ssh_credential(task.task_id)


def _cancel_task(task: NodeInstallTask, reason: str = "canceled") -> None:
    """把任务标记为已取消终态并清理临时凭据。"""
    task.status = NodeInstallTask.Status.CANCELED
    task.error_message = reason
    task.finished_at = timezone.now()
    task.save(update_fields=["status", "error_message", "finished_at", "updated_at"])
    if task.delete_node_on_success:
        Node.objects.filter(uuid=task.node_id, delete_task_id=task.task_id).update(
            delete_state=Node.DeleteState.UNINSTALL_FAILED
        )
    _append_task_log(task, step="cancel", level="warn", message=reason)
    _publish_task(task)
    clear_ephemeral_ssh_credential(task.task_id)


def _update_task_platform(task: NodeInstallTask, os_name: str, arch: str) -> None:
    """把探测到的目标系统信息写回任务并推送事件。"""
    task.target_os = os_name
    task.target_arch = arch
    task.save(update_fields=["target_os", "target_arch", "updated_at"])
    _publish_task(task)


def _update_worker_task_id(task_id: str, worker_task_id: str) -> None:
    """把 Worker 队列任务 id 记录到安装任务上。"""
    NodeInstallTask.objects.filter(task_id=task_id).update(worker_task_id=worker_task_id, updated_at=timezone.now())


def _is_task_canceled(task_id: str) -> bool:
    """判断安装任务是否已被取消。"""
    return NodeInstallTask.objects.filter(task_id=task_id, status=NodeInstallTask.Status.CANCELED).exists()


def _load_task_credential(task: NodeInstallTask) -> PlainSshCredential:
    """加载任务执行所需的明文 SSH 凭据（临时凭据优先于已保存凭据）。"""
    if not task.use_saved_credential:
        ephemeral = load_ephemeral_ssh_credential(task.task_id)
        if ephemeral is not None:
            return ephemeral
    return read_plain_credential(task.node)


def _persist_verified_credential(task: NodeInstallTask, credential: PlainSshCredential, host_key_sha256: str) -> None:
    """SSH 鉴权成功后：新凭据按 save_credential 落库，已保存凭据只补充主机指纹。"""
    if not task.use_saved_credential:
        if task.save_credential:
            upsert_credential(task.node, credential, host_key_sha256=host_key_sha256)
        return
    if host_key_sha256:
        _persist_host_key(task, credential, host_key_sha256)


def _load_node_token(node: Node) -> str:
    """读取节点 Token；缺失时抛出运行时错误。

    Raises:
        RuntimeError: 节点 Token 不存在。
    """
    token = get_node_token_secret(node)
    if not token:
        raise RuntimeError("节点 Token 不存在，无法生成安装配置")
    return token


def _load_artifacts(os_name: str, arch: str, version: str | None = None):
    """解析目标系统与版本对应的安装包集合。"""
    resolved_version = resolve_install_artifact_version(version)
    require_ordinary_agent_release(resolved_version)
    return resolve_artifacts(os_name, arch, version=resolved_version)


def _persist_host_key(task: NodeInstallTask, credential: PlainSshCredential, host_key_sha256: str) -> None:
    """凭据一致时把主机指纹写入已保存凭据；凭据已变更则抛错。

    Raises:
        RuntimeError: 已保存凭据与当前执行凭据不一致。
    """
    if not host_key_sha256:
        return
    with transaction.atomic():
        current = NodeSshCredential.objects.select_for_update().get(node=task.node)
        if read_plain_credential(task.node) != credential:
            raise RuntimeError("SSH 凭据已变更")
        current.host_key_sha256 = host_key_sha256
        current.save(update_fields=["host_key_sha256", "updated_at"])


@transaction.atomic
def _save_verified_key(task: NodeInstallTask, previous: PlainSshCredential, candidate: PlainSshCredential) -> None:
    """验证通过后用候选凭据替换已保存凭据；任务已停止或凭据变更则抛错。

    Raises:
        RuntimeError: 任务非 RUNNING、未启用密钥配置或已保存凭据已变更。
    """
    current = NodeInstallTask.objects.select_for_update().get(pk=task.pk)
    if current.status != NodeInstallTask.Status.RUNNING or not current.provision_ssh_key:
        raise RuntimeError("安装任务已停止")
    NodeSshCredential.objects.select_for_update().get(node=task.node)
    if read_plain_credential(task.node) != replace(previous, host_key_sha256=candidate.host_key_sha256):
        raise RuntimeError("SSH 凭据已变更")
    upsert_credential(task.node, candidate, host_key_sha256=candidate.host_key_sha256)


def _is_node_online(node_uuid: str) -> bool:
    """判断节点是否在线（网关路由或基础信息任一命中）。"""
    if is_node_gateway_online(node_uuid):
        return True
    return Node_BaseInfo.objects.filter(node__uuid=node_uuid, online=True).exists()


async def _wait_node_online(node_uuid: str, timeout: int = _WAIT_ONLINE_TIMEOUT) -> bool:
    """轮询等待节点上线，超时返回 False。"""
    deadline = timezone.now().timestamp() + timeout
    while timezone.now().timestamp() < deadline:
        if await sync_to_async(_is_node_online, thread_sensitive=True)(node_uuid):
            return True
        await asyncio.sleep(_WAIT_ONLINE_INTERVAL)
    return False


async def _call_db(func, *args, **kwargs):
    """在独立线程中同步执行数据库操作，供异步 Worker 主流程调用。"""
    return await sync_to_async(func, thread_sensitive=True)(*args, **kwargs)


class NodeInstallerService:
    """节点远程安装服务门面：任务生命周期、凭据管理与 Worker 执行。"""

    @staticmethod
    def _generate_task_id() -> str:
        """生成十六进制任务 id。"""
        return uuid.uuid4().hex

    @staticmethod
    def task_to_dict(task: NodeInstallTask, *, include_logs: bool = False) -> dict:
        """把安装任务序列化为响应字典。"""
        return _serialize_task(task, include_logs=include_logs)

    @staticmethod
    def credential_to_dict(credential: NodeSshCredential | None) -> dict:
        """返回脱敏后的凭据快照。"""
        return mask_credential(credential)

    @staticmethod
    def require_node_access(node_uuid: str, *, request=None, actor_id: int | None = None) -> Node:
        """校验操作者对节点的访问权并返回节点实例。

        Raises:
            ValueError: 节点不存在。
            PermissionError: 操作者无该节点操作权限。
        """
        actor = _get_actor(request) if actor_id is None else User.objects.filter(id=actor_id).first()
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        _require_node_access(actor, node)
        return node

    @staticmethod
    def list_tasks(node_uuid: str, *, page: int = 1, page_size: int = 20) -> tuple[list[dict], int, int]:
        """分页返回节点的安装任务列表。

        Returns:
            (任务字典列表, 总数, 最大页数)。
        """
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
        """返回指定安装任务详情（含日志）。

        Raises:
            ValueError: 任务不存在。
        """
        task = NodeInstallTask.objects.select_related("node").prefetch_related("logs").filter(node__uuid=node_uuid, task_id=task_id).first()
        if task is None:
            raise ValueError("安装任务不存在")
        return NodeInstallerService.task_to_dict(task, include_logs=True)

    @staticmethod
    def get_credential(node_uuid: str) -> dict:
        """返回节点已保存凭据的脱敏快照。

        Raises:
            ValueError: 节点不存在。
        """
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        return credential_snapshot(node)

    @staticmethod
    def _start_install_sync(command: StartInstallCommand, *, request=None, actor: User | None = None, otp_verified: bool = False, batch_id: str = "") -> StartInstallResult:
        """校验权限与前置条件后创建安装任务并在事务提交后入队。

        Raises:
            PermissionError: OTP 校验失败或无节点操作权限。
            ValueError: 节点不存在、已有进行中任务、凭据缺失或配置矛盾。
        """
        if not otp_verified and not verify_otp_for_request(request, command.code):
            raise PermissionError("操作验证失败，请检查您的手机令牌")

        action = _normalize_action(command.action)
        validated_safe_config = validate_safe_config_overrides(command.safe_config)
        save_credential = (
            (action != NodeInstallTask.Action.UNINSTALL)
            if command.save_credential is None
            else bool(command.save_credential)
        )
        if not command.use_saved_credential:
            _validate_credential_input(command.ssh)
            ssh_auth_method = (
                int(NodeSshCredential.AuthMethod.PASSWORD)
                if str(command.ssh.auth_method) in {"password", "1"}
                else int(NodeSshCredential.AuthMethod.PRIVATE_KEY)
            )
        else:
            ssh_auth_method = 0

        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=command.node_uuid).first()
            if node is None:
                raise ValueError("节点不存在")
            _require_node_access(actor, node)
            resolved_version = ""
            if action != NodeInstallTask.Action.UNINSTALL:
                resolved_version = resolve_install_artifact_version(command.target_version or None)
                require_ordinary_agent_release(resolved_version)
            if node.delete_state == Node.DeleteState.UNINSTALLING and not command.delete_node_on_success:
                raise ValueError("该节点正在卸载删除中，无法发起新任务")
            if NodeInstallTask.objects.filter(node=node, status__in=[
                NodeInstallTask.Status.PENDING, NodeInstallTask.Status.RUNNING, NodeInstallTask.Status.WAITING_ONLINE,
                NodeInstallTask.Status.WAITING_SUDO_PASSWORD,
            ]).exists():
                raise ValueError("该节点已有安装任务正在执行")
            if command.use_saved_credential:
                credential = load_credential(node)
                if credential is None:
                    raise ValueError("未保存 SSH 凭据")
                target_host = credential.host
                effective_auth_method = int(credential.auth_method)
            else:
                target_host = str(command.ssh.host or "").strip()
                effective_auth_method = ssh_auth_method

            if command.provision_ssh_key and (
                action == NodeInstallTask.Action.UNINSTALL
                or effective_auth_method != int(NodeSshCredential.AuthMethod.PASSWORD)
            ):
                raise ValueError("仅密码认证的安装或重装任务可以配置登录密钥")
            if command.provision_ssh_key and not command.use_saved_credential and not save_credential:
                raise ValueError("启用自动配置 SSH 登录密钥时需开启保存登录凭据")

            task = NodeInstallTask.objects.create(
                task_id=NodeInstallerService._generate_task_id(),
                node=node,
                action=action,
                status=NodeInstallTask.Status.PENDING,
                allow_unknown_host=bool(command.allow_unknown_host),
                use_saved_credential=bool(command.use_saved_credential),
                save_credential=bool(save_credential) if not command.use_saved_credential else True,
                delete_node_on_success=bool(command.delete_node_on_success),
                enable_docker=bool(command.enable_docker),
                safe_config=validated_safe_config,
                auto_elevate_root=bool(command.auto_elevate_root),
                provision_ssh_key=command.provision_ssh_key,
                python_version=str(command.python_version or "3.11"),
                target_host=target_host,
                batch_id=batch_id,
                initiator=actor,
            )
            if command.delete_node_on_success:
                node.delete_state = Node.DeleteState.UNINSTALLING
                node.delete_task_id = task.task_id
                node.delete_requested_by = actor
                node.delete_requested_at = timezone.now()
                node.save(update_fields=["delete_state", "delete_task_id", "delete_requested_by", "delete_requested_at"])

            queue_msg = "卸载任务已创建，等待 Worker 执行" if action == NodeInstallTask.Action.UNINSTALL else "安装任务已创建，等待 Worker 执行"
            _append_task_log(task, step="queued", level="info", message=queue_msg, progress_current=0, progress_total=6)

            payload = NodeInstallWorkerPayload(
                task_id=task.task_id,
                node_uuid=str(node.uuid),
                initiator_id=actor.id if actor else None,
                target_version=resolved_version,
            )
            ephemeral_ssh = None if command.use_saved_credential else command.ssh
            initial_sudo_password = str(command.sudo_password or "")

            def _enqueue():
                """事务提交后暂存临时凭据、sudo 密码并入队 Worker 任务。"""
                try:
                    if ephemeral_ssh is not None:
                        store_ephemeral_ssh_credential(task.task_id, ephemeral_ssh)
                    if initial_sudo_password.strip():
                        store_sudo_password(task.task_id, initial_sudo_password)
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
                    clear_ephemeral_ssh_credential(task.task_id)
                    fresh = NodeInstallTask.objects.select_related("node").get(task_id=task.task_id)
                    _update_task_error(fresh, f"安装任务入队失败: {exc}")

            transaction.on_commit(_enqueue)
            transaction.on_commit(lambda: _audit(
                "node_manager.node.install.start",
                actor,
                f"节点远程安装任务已创建: {node.name}",
                {"node_uuid": str(node.uuid), "task_id": task.task_id, "action": action, "provision_ssh_key": task.provision_ssh_key},
                request,
            ))

        return StartInstallResult(
            task_id=task.task_id,
            sse_path=NODE_INSTALL_TASK_STREAM_PATH,
            sse_purpose=NODE_INSTALL_TASK_STREAM_PURPOSE,
        )

    @staticmethod
    def _resolve_retry_batch_id(raw_batch_id: str, *, actor: User | None) -> str:
        """校验单节点安装请求透传的可选 batch_id，统一小写 hex 格式并防止越权关联他人批量安装频道。"""
        cleaned = str(raw_batch_id or "").strip().lower()
        if not cleaned:
            return ""
        if not re.fullmatch(r"[0-9a-f]{16,64}", cleaned):
            raise ValueError("batch_id 格式非法")
        existing = NodeInstallTask.objects.filter(batch_id__iexact=cleaned)
        if existing.exists():
            if actor is None or not existing.filter(initiator_id=actor.id).exists():
                raise PermissionError("无权关联该批量安装批次")
        return cleaned

    @staticmethod
    def start_install(command: StartInstallCommand, *, request=None) -> StartInstallResult:
        """从请求发起安装/重装/卸载任务。"""
        actor = _get_actor(request)
        resolved_batch_id = NodeInstallerService._resolve_retry_batch_id(command.batch_id, actor=actor)
        return NodeInstallerService._start_install_sync(command, request=request, actor=actor, batch_id=resolved_batch_id)

    @staticmethod
    def cancel_install(node_uuid: str, task_id: str, *, request=None) -> dict:
        """取消进行中的安装任务；已结束任务直接返回现状。

        Raises:
            ValueError: 节点或任务不存在。
            PermissionError: 无节点操作权限。
        """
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
        """经 OTP 校验后删除节点已保存的 SSH 凭据。

        Raises:
            PermissionError: OTP 校验失败或无节点操作权限。
            ValueError: 节点不存在。
        """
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
    def save_saved_credential(
        node_uuid: str,
        ssh: SshCredentialInput,
        *,
        request=None,
        code: str = "",
        verify_before_save: bool = False,
        allow_unknown_host: bool = False,
    ) -> dict:
        """经 OTP 校验后保存（更新）节点 SSH 凭据，可选先做连通性验证。

        Raises:
            PermissionError: OTP 校验失败。
            ValueError: 节点不存在或凭据非法。
        """
        actor = _get_actor(request)
        _validate_credential_input(ssh)
        if not verify_otp_for_request(request, code):
            raise PermissionError("操作验证失败，请检查您的手机令牌")
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        _require_node_access(actor, node)

        verified_fingerprint = ""
        if verify_before_save:
            probe = NodeInstallerService.test_credential(
                node_uuid,
                use_saved_credential=False,
                ssh=ssh,
                allow_unknown_host=allow_unknown_host,
                request=request,
            )
            verified_fingerprint = str(probe.get("host_key_sha256") or "")

        with transaction.atomic():
            locked = Node.objects.select_for_update().get(uuid=node.uuid)
            record = upsert_credential(locked, ssh, host_key_sha256=verified_fingerprint)
            transaction.on_commit(lambda: _audit(
                "node_manager.node.install.credential.save",
                actor,
                f"节点 SSH 凭据已保存: {locked.name}",
                {"node_uuid": str(locked.uuid), "host": record.host, "port": record.port, "auth_method": record.auth_method},
                request,
            ))
        return mask_credential(record)

    @staticmethod
    def test_credential(
        node_uuid: str,
        *,
        use_saved_credential: bool = True,
        ssh: SshCredentialInput | None = None,
        allow_unknown_host: bool = False,
        request=None,
    ) -> dict:
        """对节点执行 SSH 连通性测试，返回探测结果（含主机指纹与延迟）。

        Raises:
            ValueError: 节点不存在、凭据非法或探测超时。
            PermissionError: 无节点操作权限。
        """
        actor = _get_actor(request)
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        _require_node_access(actor, node)

        if use_saved_credential:
            credential = read_plain_credential(node)
        else:
            _validate_credential_input(ssh)
            auth_method = (
                int(NodeSshCredential.AuthMethod.PASSWORD)
                if str(ssh.auth_method) in {"password", "1"}
                else int(NodeSshCredential.AuthMethod.PRIVATE_KEY)
            )
            credential = PlainSshCredential(
                host=str(ssh.host or "").strip(),
                port=int(ssh.port or 22),
                username=str(ssh.username or "root").strip() or "root",
                auth_method=auth_method,
                password=str(ssh.password or ""),
                private_key=str(ssh.private_key or ""),
                passphrase=str(ssh.passphrase or ""),
                host_key_sha256=str(ssh.host_key_sha256 or "").strip(),
            )

        async def _probe() -> dict[str, object]:
            """建立 SSH 连接并探测目标系统与主机指纹。"""
            started = timezone.now().timestamp()
            executor = SshExecutor()
            session = None
            try:
                session = await asyncio.wait_for(
                    executor.connect(credential, allow_unknown_host=allow_unknown_host),
                    timeout=15,
                )
                fingerprint = session.host_fingerprint()
                platform = await asyncio.wait_for(detect_target_platform(session), timeout=15)
                latency_ms = max(1, int((timezone.now().timestamp() - started) * 1000))
                return {
                    "ok": True,
                    "host": credential.host,
                    "port": credential.port,
                    "username": credential.username,
                    "os": platform.os_name,
                    "arch": platform.arch,
                    "host_key_sha256": fingerprint,
                    "latency_ms": latency_ms,
                }
            finally:
                if session is not None:
                    await session.close()

        return _run_ssh_probe_bounded(_probe)

    @staticmethod
    def probe_ssh_credential(
        ssh: SshCredentialInput | None,
        *,
        allow_unknown_host: bool = True,
        auto_elevate_root: bool = True,
        sudo_password: str = "",
        request=None,
    ) -> dict[str, object]:
        """创建节点前的 SSH 连通性预检：返回系统/架构、主机指纹、延迟、提权状态与制品可用性。

        Raises:
            PermissionError: 无节点创建/编辑权限。
            SshProbeRateLimitError: 超出预检频率上限。
            ValueError: SSH 凭据非法、连接失败或超时。
        """
        actor = _get_actor(request)
        _require_probe_permission(actor)
        assert actor is not None
        _enforce_ssh_probe_rate_limit(actor, request)
        _validate_credential_input(ssh)
        assert ssh is not None
        auth_method = _normalize_auth_method(ssh.auth_method)
        credential = PlainSshCredential(
            host=str(ssh.host or "").strip(),
            port=int(ssh.port or 22),
            username=str(ssh.username or "root").strip() or "root",
            auth_method=auth_method,
            password=str(ssh.password or ""),
            private_key=str(ssh.private_key or ""),
            passphrase=str(ssh.passphrase or ""),
            host_key_sha256=str(ssh.host_key_sha256 or "").strip(),
        )

        async def _probe() -> dict[str, object]:
            """连接目标机并只读探测平台、指纹与提权状态。"""
            started = timezone.now().timestamp()
            executor = SshExecutor()
            session = None
            try:
                session = await asyncio.wait_for(
                    executor.connect(credential, allow_unknown_host=allow_unknown_host),
                    timeout=15,
                )
                fingerprint = session.host_fingerprint()
                platform = await asyncio.wait_for(detect_target_platform(session), timeout=15)
                privilege_status = await asyncio.wait_for(
                    _detect_privilege_status(
                        session,
                        platform,
                        credential,
                        auto_elevate_root=auto_elevate_root,
                        sudo_password=sudo_password,
                    ),
                    timeout=15,
                )
                latency_ms = max(1, int((timezone.now().timestamp() - started) * 1000))
                artifact_available, artifact_version = _check_artifact_availability(
                    platform.os_name,
                    platform.arch,
                )
                return {
                    "ok": True,
                    "host": credential.host,
                    "port": credential.port,
                    "username": credential.username,
                    "os": platform.os_name,
                    "arch": platform.arch,
                    "host_key_sha256": fingerprint,
                    "latency_ms": latency_ms,
                    "privilege_status": privilege_status,
                    "artifact_available": artifact_available,
                    "artifact_version": artifact_version,
                }
            finally:
                if session is not None:
                    await session.close()

        try:
            result = _run_ssh_probe_bounded(_probe)
        except Exception as exc:
            _audit(
                "node_manager.node.install.probe_ssh",
                actor,
                f"创建前 SSH 预检失败: {credential.username}@{credential.host}:{credential.port}",
                {
                    "host": credential.host,
                    "port": credential.port,
                    "username": credential.username,
                    "ok": False,
                    "error": redact_remote_log(str(exc))[:300],
                },
                request,
            )
            raise

        _audit(
            "node_manager.node.install.probe_ssh",
            actor,
            f"创建前 SSH 预检通过: {credential.username}@{credential.host}:{credential.port}",
            {
                "host": credential.host,
                "port": credential.port,
                "username": credential.username,
                "os": result["os"],
                "arch": result["arch"],
                "privilege_status": result["privilege_status"],
                "ok": True,
            },
            request,
        )
        return result

    @staticmethod
    def get_manual_deploy_guide(
        node_uuid: str,
        *,
        target_os: str = "linux",
        target_arch: str = "x86_64",
        safe_config: Mapping[str, object] | None = None,
        enable_docker: bool = False,
        install_dir: str = "",
        target_version: str = "",
        python_version: str = "3.11",
        deploy_ticket: str = "",
        code: str = "",
        request=None,
    ) -> dict[str, object]:
        """生成节点手动部署引导（支持新建短期票据或 node.credential.reset + OTP 双路径鉴权）。

        Raises:
            PermissionError: 无权访问节点或 OTP 校验失败。
            ValueError: 节点不存在、参数非法或令牌缺失。
        """
        actor = _get_actor(request)
        if actor is None:
            raise PermissionError("账户未登录")
        try:
            normalized_uuid = uuid.UUID(str(node_uuid))
        except (TypeError, ValueError) as exc:
            raise ValueError("节点不存在") from exc

        # 先鉴权再查库，避免无权用户通过 403 与「节点不存在」响应差异枚举节点 UUID
        ticket_valid = verify_node_deploy_ticket(deploy_ticket, node_uuid=str(normalized_uuid), user_id=actor.id)
        if not ticket_valid:
            if not default_resource_authz_service.can_node(actor, normalized_uuid, PERM_NODE_CREDENTIAL_RESET):
                raise PermissionError("当前无权限查看该节点部署凭证配置")
            if not verify_otp_for_request(request, code):
                raise PermissionError("操作验证失败，请检查您的手机令牌")

        node = Node.objects.filter(uuid=normalized_uuid).first()
        if node is None:
            raise ValueError("节点不存在")

        guide = build_manual_deploy_guide(
            node,
            website_url=_website_url(),
            target_os=target_os,
            target_arch=target_arch,
            safe_config=safe_config,
            enable_docker=enable_docker,
            install_dir=install_dir,
            target_version=target_version,
            python_version=python_version,
        )
        # OTP 路径首次鉴权通过后签发短期非破坏性票据，避免前端切平台/调预设时重复发送一次性验证码
        guide["deploy_ticket"] = (
            str(deploy_ticket).strip()
            if ticket_valid
            else issue_node_deploy_ticket(node_uuid=str(node.uuid), user_id=actor.id)
        )
        _audit(
            "node_manager.node.install.manual_guide",
            actor,
            f"生成节点手动部署引导: {node.name}",
            {
                "node_uuid": str(node.uuid),
                "target_os": guide["target_os"],
                "target_arch": guide["target_arch"],
                "via_deploy_ticket": ticket_valid,
            },
            request,
        )
        return guide

    @staticmethod
    def submit_sudo_password(node_uuid: str, task_id: str, *, password: str, code: str = "", request=None) -> dict:
        """提交安装任务等待中的 sudo 密码，并重新入队让 worker 重入继续安装。

        仅当任务处于 ``WAITING_SUDO_PASSWORD`` 时可提交；密码经 AES-256-GCM 短时效
        暂存于 Redis，由 worker 重入时消费一次。权限与 OTP 在事务内校验，外部副作用
        （Redis 写入 + 重新入队）在事务提交后按序执行，避免未落库即被 worker 读取。
        并发与幂等由原子状态守卫 + 独立幂等键保证，重复提交覆盖密码且只重入一次。
        """
        actor = _get_actor(request)
        if not verify_otp_for_request(request, code):
            raise PermissionError("操作验证失败，请检查您的手机令牌")
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=node_uuid).first()
            if node is None:
                raise ValueError("节点不存在")
            _require_node_access(actor, node)
            task = NodeInstallTask.objects.select_for_update().filter(node=node, task_id=task_id).first()
            if task is None:
                raise ValueError("安装任务不存在")
            if task.status != NodeInstallTask.Status.WAITING_SUDO_PASSWORD:
                raise ValueError("任务当前不处于等待 sudo 密码状态")
            if not password or not password.strip():
                raise ValueError("sudo 密码不能为空")
            if len(password) > 512:
                raise ValueError("sudo 密码过长")
            payload = NodeInstallWorkerPayload(
                task_id=task.task_id,
                node_uuid=str(node.uuid),
                initiator_id=actor.id if actor else None,
                target_version=_resolve_previous_target_version(task.worker_task_id),
            )
            idempotency_key = f"node-install:{task.task_id}:sudo:{secrets.token_hex(8)}"

            def _submit_sudo() -> None:
                """事务提交后暂存 sudo 密码、重新入队任务并推送状态。"""
                store_sudo_password(task.task_id, password)
                try:
                    worker_task_id = TaskQueue.enqueue(
                        queue="node-install",
                        task_type="node.install",
                        payload=asdict(payload),
                        idempotency_key=idempotency_key,
                    )
                except Exception as exc:
                    Log.error(f"[NodeInstall] task {task.task_id} 提交 sudo 密码后入队失败: {type(exc).__name__}: {exc}")
                    fresh = NodeInstallTask.objects.select_related("node").get(task_id=task.task_id)
                    _append_task_log(fresh, step="sudo_password", level="error", message="sudo 密码已接收，但任务重新入队失败，请重试提交")
                    raise
                _update_worker_task_id(task.task_id, worker_task_id)
                fresh = NodeInstallTask.objects.select_related("node").get(task_id=task.task_id)
                _publish_task(fresh)

            transaction.on_commit(_submit_sudo)
            transaction.on_commit(lambda: _audit(
                "node_manager.node.install.sudo_password",
                actor,
                f"节点安装 sudo 密码已提交: {node.name}",
                {"node_uuid": str(node.uuid), "task_id": task.task_id},
                request,
            ))
        return NodeInstallerService.task_to_dict(task)

    @staticmethod
    def batch_install(command: BatchInstallCommand, *, request=None) -> BatchInstallResult:
        """批量创建节点并逐个发起安装任务，逐项记录成功或失败。

        Raises:
            PermissionError: OTP 校验失败或缺少节点创建/编辑权限。
        """
        actor = _get_actor(request)
        _require_create_and_edit_permission(actor)
        if not verify_otp_for_request(request, command.code):
            raise PermissionError("操作验证失败，请检查您的手机令牌")

        from src.apps.node_manager.services.node_lifecycle import CreateNodeCommand, NodeLifecycleService

        batch_id = uuid.uuid4().hex
        results: list[dict[str, object]] = []
        for item in command.nodes:
            created_node_uuid = ""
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
                created_node_uuid = create_result.node_uuid
                start_result = NodeInstallerService._start_install_sync(
                    StartInstallCommand(
                        node_uuid=create_result.node_uuid,
                        action=NodeInstallTask.Action.INSTALL,
                        code=command.code,
                        ssh=item.ssh,
                        allow_unknown_host=item.allow_unknown_host,
                        use_saved_credential=False,
                        save_credential=item.save_credential,
                        enable_docker=item.enable_docker,
                        safe_config=dict(item.safe_config or {}),
                        auto_elevate_root=item.auto_elevate_root,
                        provision_ssh_key=item.provision_ssh_key,
                        python_version=command.python_version,
                        sudo_password=item.sudo_password,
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
                    "node_uuid": created_node_uuid,
                    "task_id": "",
                    "status": "error",
                    "error": str(exc),
                })
        _audit("node_manager.node.batch_install", actor, "批量节点远程安装已提交", {"batch_id": batch_id, "total": len(command.nodes)}, request)
        return BatchInstallResult(
            batch_id=batch_id,
            tasks=results,
            sse_path=NODE_INSTALL_TASK_STREAM_PATH,
            sse_purpose=NODE_INSTALL_TASK_STREAM_PURPOSE,
        )

    @staticmethod
    def run_worker_task(payload: dict[str, object]) -> dict[str, object]:
        """Worker 侧安装主入口：校验 payload 后经 SSH 在目标主机执行安装/卸载。

        Returns:
            含 success 标志的执行结果字典，失败时附带脱敏错误信息与修复提示。
        """
        serializer = _WorkerPayloadSerializer(data=payload)
        if not serializer.is_valid():
            return {"success": False, "error": serializer.errors}
        validated = serializer.validated_data

        async def _run() -> dict[str, object]:
            """Worker 异步主流程：SSH 连接、平台探测、安装/卸载执行与状态收口。"""
            task = await _call_db(lambda: NodeInstallTask.objects.select_related("node").get(task_id=validated["task_id"]))
            if await _call_db(_is_task_canceled, task.task_id):
                return {"success": False, "canceled": True, "task_id": task.task_id}
            was_waiting_sudo = task.status == NodeInstallTask.Status.WAITING_SUDO_PASSWORD
            if not await _call_db(_mark_task_running, task):
                return {"success": False, "skipped": True, "task_id": task.task_id}
            session = None
            try:
                if task.action != NodeInstallTask.Action.UNINSTALL:
                    requested_version = str(validated.get("target_version") or "").strip() or None
                    resolved_version = await _call_db(resolve_install_artifact_version, requested_version)
                    await _call_db(require_ordinary_agent_release, resolved_version)
                credential = await _call_db(_load_task_credential, task)
                node_token = await _call_db(_load_node_token, task.node)
                async def report(message: str) -> None:
                    """把执行进度消息写入任务日志。"""
                    await _call_db(_append_task_log, task, step="prepare", level="info", message=message)

                await report("正在连接 SSH 服务")
                executor = SshExecutor()
                session = await executor.connect(credential, allow_unknown_host=task.allow_unknown_host)
                remote_fingerprint = session.host_fingerprint()
                await _call_db(_persist_verified_credential, task, credential, remote_fingerprint)

                await report("SSH 认证成功，正在识别目标系统")
                platform = await detect_target_platform(session)
                await _call_db(_update_task_platform, task, platform.os_name, platform.arch)
                if task.provision_ssh_key and task.action != NodeInstallTask.Action.UNINSTALL:
                    if not platform.is_linux:
                        raise RuntimeError("自动配置 SSH 登录密钥仅支持 Linux")
                    await report("正在配置并验证 SSH 登录密钥")
                    await provision_login_key(
                        session, executor, credential, str(task.node_id),
                        lambda candidate: _call_db(_save_verified_key, task, credential, candidate),
                    )
                    await report("SSH 密钥登录验证成功，已替换保存的密码")
                if task.auto_elevate_root:
                    await report("正在检查操作权限")
                    if was_waiting_sudo:
                        # 交互接管重入：取用户已提交的 sudo 密码（消费一次）
                        sudo_password = await _call_db(consume_sudo_password, task.task_id)
                        if not sudo_password:
                            await _call_db(_mark_task_waiting_sudo, task, "sudo 密码已过期或失效，请重新提交")
                            await session.close()
                            session = None
                            return {"success": False, "waiting_sudo_password": True, "task_id": task.task_id}
                    else:
                        # 首次运行：优先使用用户预填的 sudo 密码，否则自动尝试用 SSH 登录密码（仅密码登录）
                        sudo_password = (await _call_db(consume_sudo_password, task.task_id)) or credential.password or None
                    try:
                        await ensure_root_elevation(session, platform, credential.username, sudo_password=sudo_password)
                    except SudoPasswordRequiredError as exc:
                        # 需要（或重新需要）sudo 密码：转入等待态并释放 worker，
                        # 由用户经 API 提交密码后重新入队重入
                        await _call_db(_mark_task_waiting_sudo, task, str(exc))
                        await session.close()
                        session = None
                        return {"success": False, "waiting_sudo_password": True, "task_id": task.task_id}

                install_dir = "C:\\Program Files\\TenonNode" if platform.is_windows else "/opt/node-client"
                service_name = "TenonNode" if platform.is_windows else "node-client"

                if task.action == NodeInstallTask.Action.UNINSTALL:
                    from src.apps.node_manager.services.node_installer.contracts import InstallArtifactBundle

                    uninstall_plan = InstallPlan(
                        task_id=task.task_id,
                        node_uuid=str(task.node_id),
                        node_name=task.node.name,
                        action=task.action,
                        website_url="",
                        node_token="",
                        credential=credential,
                        allow_unknown_host=task.allow_unknown_host,
                        use_saved_credential=task.use_saved_credential,
                        enable_docker=False,
                        auto_elevate_root=task.auto_elevate_root,
                        python_version=task.python_version or "3.11",
                        platform=platform,
                        artifacts=InstallArtifactBundle(),
                        config_toml="",
                        install_dir=install_dir,
                        venv_dir=f"{install_dir}/venv" if platform.is_linux else f"{install_dir}\\venv",
                        service_name=service_name,
                    )

                    async def _emit_uninstall_step(result: InstallStepResult) -> None:
                        """把卸载步骤结果写入任务日志。"""
                        await _call_db(
                            _append_task_log,
                            task,
                            step=result.step,
                            level="info" if result.success else "error",
                            message=result.log or f"{result.step} 完成",
                            progress_current=result.progress_current or 4,
                            progress_total=result.progress_total or 6,
                        )

                    await _call_db(
                        _append_task_log,
                        task,
                        step="stop_service",
                        level="info",
                        message="开始保守卸载节点客户端（保留 config.toml 与 data/）",
                        progress_current=3,
                        progress_total=6,
                    )
                    session.on_output = _emit_uninstall_step
                    if platform.is_linux:
                        await uninstall_linux(uninstall_plan, session, _emit_uninstall_step)
                    elif platform.is_windows:
                        await uninstall_windows(uninstall_plan, session, _emit_uninstall_step)
                    else:
                        raise RuntimeError(f"不支持的目标系统: {platform.os_name}")
                    await session.close()
                    session = None
                    await _call_db(_mark_task_finished, task, success=True, success_message="节点客户端卸载完成（已保留 config.toml 与 data/）")
                    if task.delete_node_on_success:
                        from src.apps.node_manager.services.node_lifecycle import NodeLifecycleService
                        await _call_db(
                            NodeLifecycleService.complete_deferred_delete,
                            str(task.node_id),
                            task_id=task.task_id,
                            actor_id=task.initiator_id or 0,
                        )
                    return {"success": True, "task_id": task.task_id, "uninstalled": True}

                await _call_db(_append_task_log, task, step="prepare", level="info", message="正在准备安装包", progress_current=2, progress_total=6)
                artifacts = await _call_db(_load_artifacts, platform.os_name, platform.arch, resolved_version)
                website_url = await _call_db(_website_url)
                trust = await _call_db(panel_trust_pem, website_url)
                effective_enable_docker = bool(task.enable_docker or (task.safe_config or {}).get("docker_manager"))
                config_toml = render_config_toml(
                    website_url=website_url,
                    panel_ca_file=panel_ca_path(install_dir, platform.is_windows) if trust else "",
                    node_uuid=str(task.node_id),
                    node_name=task.node.name,
                    node_token=node_token,
                    enable_docker=task.enable_docker,
                    safe_config=task.safe_config or None,
                    trusted_plugin_signing_keys=(get_node_plugin_signing_public_key_descriptor(),),
                    gateway_endpoint=resolve_gateway_grpc_endpoint(),
                )
                plan = InstallPlan(
                    task_id=task.task_id,
                    node_uuid=str(task.node_id),
                    node_name=task.node.name,
                    action=task.action,
                    website_url=website_url,
                    panel_ca_pem=trust,
                    node_token=node_token,
                    credential=credential,
                    allow_unknown_host=task.allow_unknown_host,
                    use_saved_credential=task.use_saved_credential,
                    enable_docker=effective_enable_docker,
                    auto_elevate_root=task.auto_elevate_root,
                    python_version=task.python_version or "3.11",
                    platform=platform,
                    artifacts=artifacts,
                    config_toml=config_toml,
                    install_dir=install_dir,
                    venv_dir=f"{install_dir}/venv" if platform.is_linux else f"{install_dir}\\venv",
                    service_name=service_name,
                )

                async def _emit_step(result: InstallStepResult) -> None:
                    """把安装步骤结果写入任务日志并脱敏节点 Token。"""
                    await _call_db(
                        _append_task_log,
                        task,
                        step=result.step,
                        level="warn" if result.step == "quota_mount_warning" else ("info" if result.success else "error"),
                        message=(result.log or f"{result.step} 完成").replace(node_token, "***") if node_token else result.log,
                        progress_current=result.progress_current,
                        progress_total=result.progress_total,
                    )

                await _call_db(_append_task_log, task, step="prepare_install_dir", level="info", message="开始部署节点客户端", progress_current=3, progress_total=6)
                session.on_output = _emit_step
                if platform.is_linux:
                    from .pip_session import node_pip_session
                    from .os_repo_session import installer_package_session
                    async with node_pip_session(plan, session) as pip_plan:
                        async with installer_package_session(pip_plan, session) as managed_plan:
                            await install_linux(managed_plan, session, _emit_step)
                elif platform.is_windows:
                    await install_windows(plan, session, _emit_step)
                else:
                    raise RuntimeError(f"不支持的目标系统: {platform.os_name}")

                await session.close()
                session = None
                await _call_db(_mark_task_waiting_online, task)
                node_online = await _wait_node_online(str(task.node_id))
                await _call_db(_mark_task_finished, task, success=node_online, error_message="" if node_online else "安装脚本完成，但节点未在超时时间内上线")
                return {"success": node_online, "task_id": task.task_id}
            except Exception as exc:
                reason = redact_remote_log(str(exc) or type(exc).__name__)
                Log.exception(f"[NodeInstallWorker] task {task.task_id} failed: {reason}")
                await _call_db(_update_task_error, task, reason)
                return {
                    "success": False,
                    "task_id": task.task_id,
                    "error": reason,
                    "repair_hint": "可使用安装修复 Agent 基于已保存 SSH 凭据执行诊断命令",
                }

            finally:
                if session is not None:
                    await session.close()

        return asyncio.run(_run())


__all__ = [
    "BatchInstallCommand",
    "BatchInstallItem",
    "BatchInstallResult",
    "NodeInstallerService",
    "SshProbeRateLimitError",
    "StartInstallCommand",
    "StartInstallResult",
]
