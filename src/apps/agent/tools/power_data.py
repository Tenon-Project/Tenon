"""电源域数据访问：节点重启与关机。

直接调宿主 `NodeSystemOperationService.submit`——它承载状态机（pending →
dispatched → confirmed/failed）、幂等键、审批联动与审计。原插件的
`SystemOperationAdapter` 最终也走这条路径，中间多一层插件端口转发。

风险等级是 **SYSTEM**：这两件事会让节点失联，必须审批 + 二次验证。
门控（`apps.agent.tools.modes.decide_for_mode`）在用户未绑 TOTP 时会
**抛错拒绝**，而不是"因为没绑就跳过验证"。
"""
from __future__ import annotations

from dataclasses import dataclass

from src.apps.agent.tools import node_data
from src.util.logger import Log


#: 只允许这两种电源操作，不接受客户端传来的任意字符串。
ALLOWED_OPERATIONS = frozenset({"reboot", "shutdown"})


@dataclass(frozen=True)
class PowerOperationResult:
    """一次电源操作提交的结果。

    Attributes
    ----------
    operation_id:
        操作主键，用于后续查询状态。
    node_uuid:
        目标节点。
    operation:
        `reboot` / `shutdown`。
    status:
        宿主状态机里的当前状态。
    """

    operation_id: str
    node_uuid: str
    operation: str
    status: str


def submit_power_operation(
    user,
    *,
    node_uuid: str,
    operation: str,
    idempotency_key: str,
    reason: str = "",
) -> PowerOperationResult:
    """提交一次节点电源操作。

    Parameters
    ----------
    user:
        最终用户；宿主的权限校验与审计都以它为准。
    node_uuid:
        目标节点。
    operation:
        `reboot` 或 `shutdown`。
    idempotency_key:
        幂等键；重复提交同一键返回既有操作，不会重启两次。
        这是必需参数而非可选：电源操作重复执行会造成真实的服务中断。
    reason:
        操作原因，写入审计。

    Returns
    -------
    PowerOperationResult
        提交结果。

    Raises
    ------
    ValueError
        操作名不在白名单，或缺少幂等键时抛出。
    PermissionError
        节点不可见或用户无电源操作权限时抛出。
    """
    normalized = str(operation or "").strip().lower()
    if normalized not in ALLOWED_OPERATIONS:
        raise ValueError(
            f"不支持的电源操作 {normalized!r}，可选：{', '.join(sorted(ALLOWED_OPERATIONS))}"
        )
    key = str(idempotency_key or "").strip()
    if not key:
        # 没有幂等键就无法保证"重复提交不重启两次"，必须拒绝。
        raise ValueError("必须提供 idempotency_key（电源操作不可重复执行）")

    # 先校验可见性：宿主的 submit 也会校验，但那是在建行之前之后不确定，
    # 提前拦能给出更明确的错误。
    node_data.get_node_detail(user, node_uuid)

    from src.apps.node_manager.services.system_operations import (
        NodeSystemOperationService,
        SubmitSystemOperation,
    )

    operation_record = NodeSystemOperationService.submit(
        SubmitSystemOperation(
            node_uuid=str(node_uuid),
            operation=normalized,
            idempotency_key=key,
            reason=str(reason or ""),
            source="agent",
        ),
        actor=user,
    )
    Log.info(
        f"[Agent] 电源操作已提交 node={node_uuid} op={normalized} "
        f"user={user.pk} operation_id={operation_record.operation_id}"
    )
    return PowerOperationResult(
        operation_id=str(operation_record.operation_id),
        node_uuid=str(node_uuid),
        operation=normalized,
        status=str(operation_record.status),
    )


def read_power_operation(user, operation_id: str) -> dict[str, object]:
    """读取一次电源操作的状态。

    Parameters
    ----------
    user:
        最终用户；归属校验在这里显式做（只有超管或操作发起人可读）。
    operation_id:
        操作主键。

    Returns
    -------
    dict[str, object]
        状态、节点、错误信息。

    Raises
    ------
    ValueError
        操作不存在或不属于该用户时抛出。
    """
    from django.core.exceptions import ValidationError

    from src.apps.core.authz.service import default_authorization_service
    from src.apps.node_manager.models import NodeSystemOperation

    # `operation_id` 是 UUIDField：非法格式会抛 ValidationError 而不是
    # 返回空集。这里统一转成"不存在"，既不泄露内部类型也不把
    # Django 异常穿透给模型。
    try:
        record = NodeSystemOperation.objects.select_related("node").filter(
            operation_id=str(operation_id),
        ).first()
    except (ValidationError, ValueError):
        raise ValueError(f"电源操作 {operation_id} 不存在") from None
    if record is None:
        raise ValueError(f"电源操作 {operation_id} 不存在")

    is_owner = record.requested_by_id is not None and int(record.requested_by_id) == int(user.pk)
    if not is_owner and not default_authorization_service.is_superuser(user):
        # 他人操作按不存在处理，不泄露存在性。
        raise ValueError(f"电源操作 {operation_id} 不存在")

    return {
        "operation_id": str(record.operation_id),
        "node_uuid": str(record.node.uuid) if record.node_id else "",
        "operation": str(record.operation),
        "status": str(record.status),
        "error_code": str(record.error_code or ""),
        "error_message": str(record.error_message or ""),
        "submitted_at": record.submitted_at.isoformat() if record.submitted_at else "",
    }


__all__ = [
    "ALLOWED_OPERATIONS",
    "PowerOperationResult",
    "read_power_operation",
    "submit_power_operation",
]