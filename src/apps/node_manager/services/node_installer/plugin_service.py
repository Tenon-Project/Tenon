"""节点安装域向插件公开的修复服务。

此模块是唯一可以为插件修复请求读取 SSH 凭据、执行 SSH 或写入修复会话的
位置。插件只会收到冻结 DTO 和脱敏后的执行结果，所有实际网络 IO 均由 Worker
执行，绝不能在插件 Hook / HTTP / WebSocket 请求线程内发生。
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import threading
import uuid

from django.db import transaction

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.node_manager.repair_policy import validate_repair_command
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginValidationError,
)
from src.plugin_sdk.system.node_install import (
    RepairCommandRequest,
    RepairCommandResult,
    RepairContext,
    RepairContextRequest,
    RepairSession,
    RepairSessionRequest,
)
from src.plugin_sdk.system.approval_execution import canonical_hook_payload


_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,127}$")


def _actor(identity: PluginInvocationIdentity):
    """解析插件调用上下文中的最终用户。

    Args:
        identity: 插件调用身份；必须携带最终用户 ID。

    Returns:
        未禁用的 User 实例。

    Raises:
        PluginPermissionError: 缺少最终用户身份或用户不可用。
    """
    if identity.final_user_id is None:
        raise PluginPermissionError("修复操作缺少最终用户身份")
    from src.apps.user_manager.models import User

    actor = User.objects.filter(id=identity.final_user_id, disable=False).first()
    if actor is None:
        raise PluginPermissionError("最终用户不可用")
    return actor


def _get_visible_task(identity: PluginInvocationIdentity, task_id: str):
    """校验最终用户对安装任务的可见性与修复权限。

    Args:
        identity: 插件调用身份。
        task_id: 安装任务 ID。

    Returns:
        (最终用户, 安装任务) 二元组。

    Raises:
        PluginPermissionError: 最终用户不可用或没有节点修复权限。
        PluginNotFoundError: 任务不存在、不在用户范围内或用户被禁用。
    """
    from src.apps.core.authz.service import default_authorization_service
    from src.apps.node_manager.models import NodeInstallTask
    from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
    from src.util.permissions import PERM_EDIT_NODE

    task = NodeInstallTask.objects.select_related("node", "initiator").filter(task_id=str(task_id)).first()
    if task is None:
        raise PluginNotFoundError("安装任务不存在或不在当前用户范围内")
    actor = _actor(identity)
    if not default_authorization_service.check_user_permission(actor, PERM_EDIT_NODE):
        raise PluginPermissionError("最终用户没有节点修复权限")
    if not default_authorization_service.is_superuser(actor) and not is_node_available_for_user(actor, task.node):
        raise PluginNotFoundError("安装任务不存在或不在当前用户范围内")
    return actor, task


def _require_approved_delegation(identity: PluginInvocationIdentity) -> None:
    """危险 SSH 操作必须由宿主建立的、已审批委托调用。

    SDK 请求对象不包含 approval/delegation 字段，插件因此无法伪造。宿主在
    完成审批后会把受信 delegation_id 写入调用上下文；没有该值时此服务明确
    拒绝，而不是退化为仅相信插件 payload。
    """
    if not identity.delegation_id:
        raise PluginPermissionError("危险修复操作需要已审批的宿主委托")


def _delegation_hook_payload(request: RepairCommandRequest | RepairSessionRequest, operation_id: str) -> dict[str, object]:
    """构造用于计算委托 payload 摘要的规范化参数字典。

    Args:
        request: 修复命令或修复会话请求。
        operation_id: 委托绑定的系统操作 ID。

    Returns:
        含 operation_id 与 args 的参数字典。

    Raises:
        PluginValidationError: 请求类型不是已支持的修复请求。
    """
    if isinstance(request, RepairCommandRequest):
        args = {
            "task_id": request.task_id,
            "command": request.command,
            "idempotency_key": request.idempotency_key,
        }
    elif isinstance(request, RepairSessionRequest):
        args = {
            "task_id": request.task_id,
            "request_id": request.request_id,
            "expected_task_version": request.expected_task_version,
            "idempotency_key": request.idempotency_key,
        }
    else:  # pragma: no cover - callers are statically typed and dispatcher checked.
        raise PluginValidationError("审批委托请求类型无效")
    return {"operation_id": operation_id, "args": args}


def _lock_approved_delegation(
    identity: PluginInvocationIdentity,
    request: RepairCommandRequest | RepairSessionRequest,
    *,
    expected_system_operation: str,
):
    """锁定并全量校验宿主侧的已批准委托。

    委托来源是 Guard（``plugin.delegated.execute``）；旧 ApprovalRequest
    仅在迁移期作为只读回退。返回绑定上下文与消费时间，调用方在同一事务内
    完成幂等判断与消费标记。
    """
    _require_approved_delegation(identity)
    from src.apps.plugin.guard_delegation import (
        DELEGATION_SCHEMA,
        DELEGATION_SUBJECT_TYPE,
        delegation_consumed_at,
        resolve_approved_delegation,
    )

    binding = resolve_approved_delegation(str(identity.delegation_id), for_update=True)
    if binding is None:
        raise PluginPermissionError("宿主审批委托不存在或尚未通过")
    operation_id = binding.get("operation_id")
    if type(operation_id) is not str or not operation_id:
        raise PluginPermissionError("宿主审批委托 operation 无效")
    payload_digest = hashlib.sha256(
        canonical_hook_payload(_delegation_hook_payload(request, operation_id)).encode("utf-8")
    ).hexdigest()
    execution_task_uuid = binding.get("execution_task_uuid")
    if (
        binding.get("kind") != DELEGATION_SUBJECT_TYPE
        or binding.get("schema") != DELEGATION_SCHEMA
        or binding.get("requester_user_id") != identity.final_user_id
        or binding.get("final_user_id") != identity.final_user_id
        or binding.get("target_plugin_id") != identity.caller_plugin_id
        or binding.get("hook_name") != "invoke_operation"
        or binding.get("system_service") != "node_install"
        or binding.get("system_operation") != expected_system_operation
        or binding.get("hook_payload_digest") != payload_digest
        or type(execution_task_uuid) is not str
        or not execution_task_uuid
    ):
        raise PluginPermissionError("宿主审批委托与修复请求不匹配")
    return binding, delegation_consumed_at(str(identity.delegation_id))


def _result(command) -> RepairCommandResult:
    """把 NodeRepairCommand 记录映射为插件侧冻结结果 DTO。

    Args:
        command: NodeRepairCommand 实例。

    Returns:
        含状态、摘要、退出码、脱敏日志与耗时的结果 DTO。
    """
    return RepairCommandResult(
        request_id=str(command.request_id),
        state=str(command.status),
        summary="修复命令已完成" if command.status == "succeeded" else "修复命令已排队或失败",
        exit_status=command.exit_status,
        log=str(command.redacted_log or "")[:8000],
        duration_ms=int(command.duration_ms or 0),
    )


def read_repair_context(
    identity: PluginInvocationIdentity,
    request: RepairContextRequest,
) -> RepairContext:
    """读取失败安装任务的修复上下文与允许命令白名单。

    Args:
        identity: 插件调用身份。
        request: 含 task_id 的上下文请求。

    Returns:
        含节点信息、允许命令、审批要求与任务版本的修复上下文。

    Raises:
        PluginNotFoundError: 任务不存在或不在用户范围内。
        PluginPermissionError: 最终用户不可用或没有节点修复权限。
        PluginConflictError: 任务状态不是失败，不允许进入修复流程。
    """
    _, task = _get_visible_task(identity, request.task_id)
    from src.apps.node_manager.models import NodeInstallTask

    if task.status != NodeInstallTask.Status.FAILED:
        raise PluginConflictError("仅失败的安装任务可进入 SSH 修复流程")
    return RepairContext(
        task_id=str(task.task_id),
        node_id=str(task.node.uuid),
        node_name=str(task.node.name),
        allowed_commands=(
            "systemctl restart node-client",
            "journalctl -u node-client -n 100",
            "pip3 install --force-reinstall --no-deps node-client",
        ),
        requires_approval=True,
        task_version=int(task.repair_version),
    )


def execute_repair_command(
    identity: PluginInvocationIdentity,
    request: RepairCommandRequest,
) -> RepairCommandResult:
    """持久化并在提交后入队，绝不在请求路径中执行 SSH。"""
    if request.parameters:
        raise PluginValidationError("修复命令不支持未声明的动态参数")
    if not _IDEMPOTENCY_KEY.fullmatch(str(request.idempotency_key or "")):
        raise PluginValidationError("修复命令幂等键无效")
    validate_repair_command(request.command)

    actor, visible_task = _get_visible_task(identity, request.task_id)
    from src.apps.node_manager.models import NodeInstallTask, NodeRepairCommand
    from src.apps.workers.task_queue import TaskQueue

    if visible_task.status != NodeInstallTask.Status.FAILED:
        raise PluginConflictError("安装任务当前状态不允许 SSH 修复")
    with transaction.atomic():
        _, consumed_at = _lock_approved_delegation(
            identity,
            request,
            expected_system_operation="repair_command.execute",
        )
        task = NodeInstallTask.objects.select_for_update().select_related("node").get(pk=visible_task.pk)
        if task.status != NodeInstallTask.Status.FAILED:
            raise PluginConflictError("安装任务当前状态不允许 SSH 修复")
        existing = NodeRepairCommand.objects.select_for_update().filter(
            task=task,
            idempotency_key=str(request.idempotency_key),
        ).first()
        if existing is not None:
            if consumed_at is None or existing.command != str(request.command):
                raise PluginConflictError("修复命令幂等键已被其他请求占用")
            return _result(existing)
        if consumed_at is not None:
            raise PluginConflictError("已消费审批缺少原修复命令")
        command = NodeRepairCommand.objects.create(
            task=task,
            request_id=uuid.uuid4().hex,
            idempotency_key=str(request.idempotency_key),
            command=str(request.command),
        )
        from src.apps.plugin.guard_delegation import mark_delegation_consumed

        mark_delegation_consumed(str(identity.delegation_id))

        def _enqueue() -> None:
            """事务提交后把修复命令入队；入队失败则把命令标记为失败。"""
            try:
                worker_task_id = TaskQueue.enqueue(
                    queue="node-install",
                    task_type="node.repair.execute",
                    payload={"request_id": command.request_id},
                    idempotency_key=f"node-repair:{task.task_id}:{command.idempotency_key}",
                )
                NodeRepairCommand.objects.filter(pk=command.pk, status=NodeRepairCommand.Status.QUEUED).update(
                    worker_task_id=worker_task_id,
                )
            except Exception:
                NodeRepairCommand.objects.filter(pk=command.pk, status=NodeRepairCommand.Status.QUEUED).update(
                    status=NodeRepairCommand.Status.FAILED,
                    redacted_log="修复命令入队失败",
                )

        transaction.on_commit(_enqueue)
        transaction.on_commit(lambda: _write_audit(actor, task, command, "queued"))
    return _result(command)


def attach_repair_session(
    identity: PluginInvocationIdentity,
    request: RepairSessionRequest,
) -> RepairSession:
    """为失败的安装任务关联修复会话，幂等并校验宿主委托。

    Args:
        identity: 插件调用身份。
        request: 含 task_id、request_id、expected_task_version 与
            idempotency_key 的会话请求。

    Returns:
        状态为 attached 的修复会话 DTO。

    Raises:
        PluginValidationError: 幂等键或请求 ID 非法。
        PluginConflictError: 任务状态不允许关联、修复版本已变化、已关联其他
            会话或缺少审批消费记录。
        PluginPermissionError: 最终用户不可用、缺少节点修复权限或委托无效。
    """
    if not _IDEMPOTENCY_KEY.fullmatch(str(request.idempotency_key or "")):
        raise PluginValidationError("修复会话幂等键无效")
    if not str(request.request_id or "").strip() or len(str(request.request_id)) > 64:
        raise PluginValidationError("修复会话请求 ID 无效")
    _, visible_task = _get_visible_task(identity, request.task_id)
    from src.apps.node_manager.models import NodeInstallTask

    with transaction.atomic():
        _, consumed_at = _lock_approved_delegation(
            identity,
            request,
            expected_system_operation="repair_session.attach",
        )
        task = NodeInstallTask.objects.select_for_update().get(pk=visible_task.pk)
        if task.status != NodeInstallTask.Status.FAILED:
            raise PluginConflictError("安装任务当前状态不允许关联修复会话")
        if task.repair_session_id == str(request.request_id):
            if consumed_at is None:
                raise PluginConflictError("修复会话幂等状态缺少审批消费记录")
            return RepairSession(
                session_id=str(task.repair_session_id),
                request_id=str(request.request_id),
                state="attached",
            )
        if int(request.expected_task_version) != int(task.repair_version):
            raise PluginConflictError("安装任务修复版本已变化")
        if task.repair_session_id and task.repair_session_id != str(request.request_id):
            raise PluginConflictError("安装任务已关联其他修复会话")
        if consumed_at is not None:
            raise PluginConflictError("已消费审批缺少原修复会话")
        task.repair_session_id = str(request.request_id)
        task.repair_version = int(task.repair_version) + 1
        task.save(update_fields=["repair_session_id", "repair_version", "updated_at"])
        from src.apps.plugin.guard_delegation import mark_delegation_consumed

        mark_delegation_consumed(str(identity.delegation_id))
    return RepairSession(
        session_id=str(task.repair_session_id),
        request_id=str(request.request_id),
        state="attached",
    )


def _run_awaitable_sync(awaitable):
    """在同步上下文中运行异步可等待对象，必要时借助独立线程与事件循环。

    无运行中的事件循环时直接用 ``asyncio.run``；否则在守护线程中新建事件
    循环执行并同步等待，避免在已有循环内重入。

    Args:
        awaitable: 待执行的异步可等待对象。

    Returns:
        异步对象的执行结果。

    Raises:
        Exception: 异步对象在执行中抛出的原始异常。
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)

    result: dict[str, object] = {}

    def _runner() -> None:
        """在新事件循环中运行 awaitable 并捕获异常供主线程重新抛出。"""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result["value"] = loop.run_until_complete(awaitable)
        except Exception as exc:  # pragma: no cover - exact transport failure varies
            result["error"] = exc
        finally:
            loop.close()

    thread = threading.Thread(target=_runner, name="node-repair-ssh", daemon=True)
    thread.start()
    thread.join()
    if "error" in result:
        raise result["error"]
    return result.get("value")


async def _execute_remote(command_id: int) -> tuple[bool, int, str, int]:
    """连接节点执行修复命令并返回脱敏结果。

    仅使用安装时记录的主机指纹连接；pip 类命令经受限索引与净化环境执行。

    Args:
        command_id: NodeRepairCommand 主键。

    Returns:
        (是否成功, 退出码, 截断脱敏日志, 耗时毫秒) 四元组。

    Raises:
        PluginPermissionError: 节点未记录 SSH 主机指纹，拒绝修复连接。
    """
    from src.apps.node_manager.models import NodeRepairCommand
    from src.apps.node_manager.services.node_installer.credential_store import read_plain_credential
    from src.apps.node_manager.services.node_installer.ssh_executor import SshExecutor, redact_remote_log

    import shlex
    from asgiref.sync import sync_to_async

    command = await NodeRepairCommand.objects.select_related("task", "task__node").aget(pk=command_id)
    validate_repair_command(command.command)
    credential = await sync_to_async(read_plain_credential)(command.task.node)
    # 修复阶段不接受未知主机：必须使用安装时记录的指纹，避免修复流程变成 MITM 绕过。
    if not credential.host_key_sha256:
        raise PluginPermissionError("节点未记录 SSH 主机指纹，拒绝修复连接")
    session = await SshExecutor().connect(credential, allow_unknown_host=False)
    try:
        parts = shlex.split(command.command)
        if parts[0] in {"pip", "pip3"}:
            from .installer_service import _website_url
            from .pip_session import remote_credentials

            website = await sync_to_async(_website_url)()
            async with remote_credentials(
                session, website, f"repair:{command.request_id}", str(command.task.node_id),
            ) as (index, path):
                invocation = shlex.join([
                    "env", "PIP_CONFIG_FILE=/dev/null", "PIP_EXTRA_INDEX_URL=", "PIP_FIND_LINKS=",
                    "PIP_TRUSTED_HOST=", "PIP_NO_INPUT=1", "PIP_DISABLE_PIP_VERSION_CHECK=1",
                    "PIP_NO_INDEX=0", f"NETRC={path}", *parts, "--index-url", index,
                ])
                result = await session.run("repair_command", invocation, timeout=120)
        else:
            result = await session.run("repair_command", command.command, timeout=120)
    finally:
        await session.close()
    return bool(result.success), 0 if result.success else 1, redact_remote_log(result.log)[:8000], int(result.duration_ms)


def run_repair_worker(payload: dict[str, object]) -> dict[str, object]:
    """Worker 入口；唯一允许执行凭据解密和 SSH IO 的路径。"""
    request_id = str((payload or {}).get("request_id") or "").strip()
    if not request_id:
        raise ValueError("修复 Worker 缺少 request_id")
    from src.apps.node_manager.models import NodeRepairCommand

    with transaction.atomic():
        command = NodeRepairCommand.objects.select_for_update().select_related("task", "task__node").filter(
            request_id=request_id,
        ).first()
        if command is None:
            raise LookupError("修复命令不存在")
        if command.status in {
            NodeRepairCommand.Status.RUNNING,
            NodeRepairCommand.Status.SUCCEEDED,
            NodeRepairCommand.Status.FAILED,
        }:
            return {"request_id": command.request_id, "state": command.status, "idempotent": True}
        command.status = NodeRepairCommand.Status.RUNNING
        command.save(update_fields=["status", "updated_at"])

    try:
        success, exit_status, redacted_log, duration_ms = _run_awaitable_sync(_execute_remote(command.pk))
    except Exception:
        success, exit_status, redacted_log, duration_ms = False, 1, "修复命令执行失败", 0

    with transaction.atomic():
        command = NodeRepairCommand.objects.select_for_update().select_related("task", "task__node", "task__initiator").get(pk=command.pk)
        command.status = NodeRepairCommand.Status.SUCCEEDED if success else NodeRepairCommand.Status.FAILED
        command.exit_status = exit_status
        command.redacted_log = str(redacted_log)[:8000]
        command.duration_ms = duration_ms
        command.save(update_fields=["status", "exit_status", "redacted_log", "duration_ms", "updated_at"])
        _write_audit(command.task.initiator, command.task, command, command.status)
    return {
        "request_id": command.request_id,
        "state": command.status,
        "exit_status": command.exit_status,
        "duration_ms": command.duration_ms,
    }


def _write_audit(actor, task, command, state: str) -> None:
    """审计只保留任务/请求/结果摘要；不记录凭据、完整输出或 payload。"""
    from src.apps.core.audit.actions import write_registered_audit

    write_registered_audit(
        action_id="node_manager.node.install.repair_command",
        actor=actor,
        content=f"节点 SSH 修复命令 {state}: {task.task_id}",
        payload={
            "task_id": str(task.task_id),
            "node_id": str(task.node.uuid),
            "request_id": str(command.request_id),
            "state": str(state),
            "exit_status": command.exit_status,
            "duration_ms": int(command.duration_ms or 0),
        },
    )


__all__ = [
    "attach_repair_session",
    "execute_repair_command",
    "read_repair_context",
    "run_repair_worker",
    "validate_repair_command",
]
