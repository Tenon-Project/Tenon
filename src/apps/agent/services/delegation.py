"""把 Agent 审批结论转换成插件可用的委托凭据。

背景：插件贡献的工具往往在内部调用宿主的委托型系统服务（例如
`node_install.repair_command.execute` 要求 `requires_delegation=True`）。
那类服务不接受"插件自己说已批准"，而是要求 `delegation_id` 指向一条已批准
的 `plugin_delegated_operation` 审批，且审批里带 hook payload 摘要与
目标插件、系统服务/操作等绑定字段。

Agent 侧有自己的审批（`AgentApproval`），两者原本互不相通，于是插件的
写操作在真实环境里必然被拒。本模块负责在 Agent 审批通过后补登记一条符合
插件契约的委托审批，并把绑定注入执行上下文。

安全要点：
- 摘要用 SDK 的 `canonical_hook_payload`，对**实际发出的完整 payload**
  （含 actor_context）计算——`apps/plugin/core/registry.py` 的
  `_approved_hook_delegation_id` 就是这么重算的，口径不一致摘要永远不匹配。
- 绑定字段（final_user_id / target_plugin_id / hook_name / 系统服务与
  操作）全部取自宿主侧事实，不接受插件自报。
- 必须声明 system_service / system_operation：委托型服务会逐字段比对，
  留空等于签一条永远匹配不上的委托。
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Mapping

from src.util.logger import Log


#: 委托审批的 subject 类型，插件侧按它校验。
DELEGATION_SUBJECT_TYPE = "plugin_delegated_operation"

#: 委托绑定的 schema 版本。
DELEGATION_SCHEMA = 1


@dataclass(frozen=True)
class DelegationIssued:
    """一次签发结果。

    Attributes
    ----------
    approval_id:
        委托审批 uuid；插件侧作为 `delegation_id` 校验。
    binding:
        可注入执行上下文的绑定对象；`trigger_plugin_hook` 依赖它把
        delegation_id 传给插件。
    """

    approval_id: str
    binding: object


def create_delegation(
    *,
    user_id: int,
    tool_name: str,
    target_plugin_id: str,
    hook_name: str,
    operation_id: str,
    args: Mapping[str, object],
    system_service: str,
    system_operation: str,
    run_id: int | None = None,
    tool_call_id: int | None = None,
    requires_step_up: bool = False,
) -> DelegationIssued:
    """为一次已批准的插件工具调用登记委托审批。

    Parameters
    ----------
    user_id:
        最终用户主键（必须是已认证的真实用户）。
    tool_name:
        Agent 工具名，写进审批主体便于审计追溯。
    target_plugin_id:
        被调用的插件。
    hook_name:
        插件侧承接执行的 Hook 名。
    operation_id:
        插件声明的操作标识。
    args:
        本次调用参数；参与摘要计算（`actor_context` 不参与）。
    system_service / system_operation:
        插件将调用的宿主系统服务与操作；必须非空。
    run_id / tool_call_id:
        Agent 运行与工具调用标识，用于回溯。
    requires_step_up:
        是否要求二次验证（与 Agent 审批结论一致）。

    Returns
    -------
    DelegationIssued
        委托 uuid 与可注入上下文的绑定。

    Raises
    ------
    ValueError
        用户身份缺失、系统服务未声明或摘要计算失败时抛出——失败关闭，
        不签发无主委托。
    """
    from django.utils import timezone

    from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus, DangerLevel
    from src.apps.plugin.core.invocation import ApprovedExecutionBinding
    from src.plugin_sdk.system.approval_execution import canonical_hook_payload

    if not user_id or int(user_id) <= 0:
        raise ValueError("创建插件委托需要最终用户身份")
    if not system_service or not system_operation:
        raise ValueError("委托型系统服务必须声明 system_service 与 system_operation")

    # 摘要只覆盖 `{operation_id, args}`：业务侧（如 node_install 的
    # `_delegation_hook_payload`）就是这样重算的。`actor_context` 是宿主
    # 附加的身份摘要，不参与——把它算进去会让两侧摘要永远不相等。
    hook_payload = {
        "operation_id": str(operation_id),
        "args": {str(key): value for key, value in dict(args or {}).items()},
    }
    try:
        digest = hashlib.sha256(
            canonical_hook_payload(hook_payload).encode("utf-8"),
        ).hexdigest()
    except (TypeError, ValueError) as error:
        raise ValueError(f"插件委托 payload 无法规范化: {error}") from error

    subject_id = f"{run_id or 0}:{tool_call_id or 0}"
    # execution_task_uuid 有唯一约束：LLM 重试同一工具调用、或用户在超时边界
    # 重试时会命中同一条 subject。用 subject + 随机后缀保证每次签发都是独立
    # 委托（否则第二次直接撞唯一约束，工具表现为"随机失败"）。
    execution_task_uuid = f"agent:{subject_id}:{uuid.uuid4().hex[:12]}"
    pending_context = {
        "schema": DELEGATION_SCHEMA,
        "kind": DELEGATION_SUBJECT_TYPE,
        "caller_plugin_id": "",
        "final_user_id": int(user_id),
        "run_id": str(run_id or ""),
        "tool_call_id": str(tool_call_id or ""),
        "tool_name": str(tool_name),
        "target_plugin_id": str(target_plugin_id),
        "hook_name": str(hook_name),
        "operation_id": str(operation_id),
        "hook_payload_digest": digest,
        "system_service": str(system_service),
        "system_operation": str(system_operation),
        "requires_step_up": bool(requires_step_up),
        "execution_task_uuid": execution_task_uuid,
    }
    # Agent 审批已经由宿主完成，这里登记的是"已批准"的委托记录本身。
    # 审批模型已废除过期语义（core_approval 0003 删除 expires_at），
    # 委托的一次性消费由 execution_task_uuid 唯一约束与摘要比对保证。
    approval = ApprovalRequest.objects.create(
        subject_type=DELEGATION_SUBJECT_TYPE,
        subject_id=subject_id,
        status=ApprovalStatus.APPROVED,
        requester_id=int(user_id),
        reason="Agent 工具审批已通过，授权插件执行",
        danger_level=DangerLevel.CRITICAL if requires_step_up else DangerLevel.HIGH,
        detection_source="agent_tool_approval",
        pending_context=json.dumps(pending_context, ensure_ascii=False, sort_keys=True),
        execution_task_uuid=execution_task_uuid,
        resolved_at=timezone.now(),
        required_reviewers=1,
        self_approval_allowed=True,
        requires_step_up=bool(requires_step_up),
    )
    binding = ApprovedExecutionBinding(
        approval_id=str(approval.pk),
        # registry 比对的是触发方的 caller 标识；Agent 触发 Hook 用的是
        # `HOST_CALLER_ID`（"system"），这里必须与之一致。
        caller_plugin_id="system",
        final_user_id=int(user_id),
        target_plugin_id=str(target_plugin_id),
        hook_name=str(hook_name),
        operation_id=str(operation_id),
        hook_payload_digest=digest,
        system_service=str(system_service),
        system_operation=str(system_operation),
        execution_task_uuid=execution_task_uuid,
    )
    Log.info(
        f"[Agent] 插件委托已签发 tool={tool_name} plugin={target_plugin_id} "
        f"operation={operation_id} service={system_service}.{system_operation} "
        f"approval={approval.pk}"
    )
    return DelegationIssued(approval_id=str(approval.pk), binding=binding)


__all__ = [
    "DELEGATION_SCHEMA",
    "DELEGATION_SUBJECT_TYPE",
    "DelegationIssued",
    "create_delegation",
]