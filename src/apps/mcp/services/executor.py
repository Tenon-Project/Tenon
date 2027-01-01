"""MCP 工具执行编排（同步路径 + 异步任务路径）。

职责边界（MCP 回调 / HTTP 层 / worker 调用本模块，不直接碰 gate）：

**同步路径**（``prepare_sync_execution`` → ``execute_call``）
- 目录投影行 + 参数 → 宿主 ``ToolSpec`` + ``ToolContext``（身份服务端派生，
  **不信参数内任何身份字段**）；
- scope 门禁：token scope 档 < 工具所需 scope → :class:`McpAuthError(403)`；
- DANGER/SYSTEM 档：原子消费 step-up ``ToolGrant``（单次用途 + 10min TTL +
  client/subject 双绑定 + required_level 档校验），重放/并发双重消费天然拒绝。
  grant 消费在**预落审计行之前**完成——grant 没了后面全失败关闭。

**事件循环契约**：``execute_call`` 是普通 async 函数——
- MCP ``on_call_tool`` 回调里直接 ``await``（回调本身在 SDK 的事件循环上）；
- worker 线程里 ``asyncio.run(execute_call(...))``（无运行中循环）。
``gate.execute_tool`` 内部用 ``sync_to_async(thread_sensitive=False)`` 把同步
handler 挪进 Django 线程池执行 ORM——与外层循环无耦合。

**审计事实**：复用 agent 的 ``AgentToolCall`` 投影——prepare 阶段建
``planned`` 行；DANGER/SYSTEM 建 ``AgentApproval(APPROVED, otp_verified=True)``
（gate 的非 READ 复查即通过，与 agent 会话同一门控面、零侵入）；gate
收尾把行推到终态。``metadata.mcp_client_id`` 是管理面调用记录过滤键。
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Mapping

from src.apps.agent.models import AgentApproval, AgentToolCall, ApprovalStatus, ToolCallStatus
from src.apps.agent.tools.base import ToolContext, ToolSpec
from src.apps.agent.tools.gate import ExecutionResult
from src.apps.agent.tools.modes import KeyResourceScope, resolve_key_resource_scope
from src.apps.agent.security.sanitizer import sanitize_payload
from src.apps.core.api_key.models import _GrantKind, ToolGrant, _RiskMax
from src.apps.core.api_key.services import grants as grant_service
from src.apps.mcp.services import catalog as catalog_service
from src.apps.mcp.services.auth import (
    McpAuthError,
    McpGuardPending,
    required_scope_for,
    scope_not_met,
)
from src.apps.user_manager.models import User
from src.util.async_utils import owned_database_sync_to_async
from src.util.logger import Log

#: 同步直执行的超时上限（秒）：spec.timeout_seconds 超过此阈值的工具
#: 由调用侧改走 TaskQueue 异步路径（HTTP/MCP 路径零长任务硬约束）。
SYNC_INLINE_SECONDS = 60


class ToolExecutionError(Exception):
    """编排层错误（工具级错误经 gate 结果路径返回，不走异常）。"""

    def __init__(self, code: str, message: str) -> None:
        """初始化编排层错误。

        Args:
            code: 机器可读错误码。
            message: 面向调用方的中文错误说明。
        """
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass(frozen=True)
class PreparedCall:
    """一次同步执行的编排事实。

    ``key_scope`` 是 API Key / MCP 实例声明的资源范围（未限制时 ``restricted``
    为 False）。它在 prepare 阶段解析一次，后续上下文构建与结果收口都用同一
    份，避免多次读取仓库行产生口径漂移。
    """

    request_id: str
    tool_name: str
    args: Mapping[str, object]
    risk_level: str
    grant_id: str | None
    subject_user_id: int
    client_id: str
    spec: ToolSpec
    token_jti: str = ""
    token_scopes: tuple[str, ...] = ()
    key_scope: KeyResourceScope = KeyResourceScope()


#: 声明了资源枚举的工具类型（与 ``ToolSpec.resource_enumeration`` 对齐）。
_ENUMERATION_NODE = "node"
_ENUMERATION_NODE_GROUP = "node_group"


def _key_binding_of(spec: ToolSpec, args: Mapping[str, object]) -> str:
    """判断一次调用能否被资源范围收口。

    Args:
        spec: 目标工具声明。
        args: 工具调用参数字典。

    Returns:
        ``"node_uuids"``（批量目标）、``"target"``（单目标参数）或工具声明的
        枚举类型；返回 ``""`` 表示既无目标也无法枚举结果，受限调用必须拒绝。
    """
    batch = args.get("node_uuids")
    if isinstance(batch, (list, tuple)) and batch:
        return "node_uuids"
    if spec.resource_scope and str(spec.resource_scope).strip():
        param = str(spec.resource_param or "").strip() or (
            "node_uuid" if spec.resource_scope == _ENUMERATION_NODE else "group_id"
        )
        value = args.get(param)
        if value is not None and str(value).strip():
            return "target"
    if "node_uuid" in args and str(args.get("node_uuid") or "").strip():
        return "target"
    if "group_id" in args and str(args.get("group_id") or "").strip():
        return "target"
    return str(spec.resource_enumeration or "").strip()


def _scope_allowed_node_uuids(user, key_scope: KeyResourceScope) -> tuple[str, ...] | None:
    """将资源范围展开为允许访问的节点 UUID 元组。

    未声明限制时返回 ``None``（未收口）；声明了限制但无命中时返回空元组，
    下游查询因此得到空集，而不是退回全量。

    Args:
        user: 执行主体用户实例。
        key_scope: 解析后的 API Key 资源范围约束。

    Returns:
        排序后的允许节点 UUID 元组；未受限时返回 ``None``。
    """
    if not key_scope.restricted:
        return None

    from django.db.models import Q

    from src.apps.agent.tools.node_data import visible_nodes
    from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution
    from src.apps.node_manager.models import Node

    # 旧集合交集仅匹配 canonical UUID 字符串，保留非法或非规范拼写不命中的语义。
    direct_ids = []
    for value in key_scope.node_uuids:
        try:
            parsed = uuid.UUID(value)
        except (TypeError, ValueError, AttributeError):
            continue
        if str(parsed) == value:
            direct_ids.append(parsed)
    predicate = Q(pk__in=direct_ids)

    group_ids = [int(value) for value in key_scope.group_ids if str(value).isdigit()]
    if group_ids:
        predicate |= Q(pk__in=NodeGroupMembership.objects.filter(
            group_id__in=group_ids,
        ).values("node_id"))
        predicate |= Q(pk__in=NodeGroupResolution.objects.filter(
            group_id__in=group_ids,
        ).values("node_id"))

    tag_ids = [int(value) for value in key_scope.tag_ids if str(value).isdigit()]
    if tag_ids:
        predicate |= Q(pk__in=Node.tags.through.objects.filter(
            node_tag_id__in=tag_ids,
        ).values("node_id"))

    # ACL 与令牌范围在同一 SQL 中求交；只物化允许结果，不将全集加载后回灌。
    allowed = visible_nodes(user).filter(predicate).values_list("uuid", flat=True)
    return tuple(sorted(str(value) for value in allowed))


def _scope_allowed_group_ids(
    key_scope: KeyResourceScope,
    allowed_node_uuids: tuple[str, ...] | None,
) -> tuple[str, ...] | None:
    """将资源范围展开为允许访问的集群 ID 元组。

    未声明限制时返回 ``None``；声明了限制时至少包含显式声明且含允许节点的
    集群，避免 ``group_list`` 退回全量清单。

    Args:
        key_scope: 解析后的 API Key 资源范围约束。
        allowed_node_uuids: 已展开的允许节点 UUID 元组（未受限时为 ``None``）。

    Returns:
        排序后的允许集群 ID 元组；未受限时返回 ``None``。
    """
    if not key_scope.restricted:
        return None

    from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution

    allowed: set[str] = set(key_scope.group_ids)
    nodes = list(allowed_node_uuids or ())
    if nodes:
        allowed |= {
            str(group_id)
            for group_id in NodeGroupMembership.objects.filter(node__uuid__in=nodes).values_list(
                "group_id", flat=True
            )
        }
        allowed |= {
            str(group_id)
            for group_id in NodeGroupResolution.objects.filter(node__uuid__in=nodes).values_list(
                "group_id", flat=True
            )
        }
    return tuple(sorted(allowed))


def _enforce_result_scope(
    payload: Mapping[str, object],
    *,
    allowed_node_uuids: tuple[str, ...] | None,
    allowed_group_ids: tuple[str, ...] | None,
) -> Mapping[str, object]:
    """在结果层执行二次收口：丢弃越界行，顶层单资源越界即拒绝。

    构造性收口已在工具内部（``scope_node_uuids`` / ``scope_group_ids``）生效，
    这里是双保险：防止某条工具路径绕过上下文直接读取全量数据。

    Args:
        payload: 工具返回的载荷映射。
        allowed_node_uuids: 允许的节点 UUID 元组；未受限时为 ``None``。
        allowed_group_ids: 允许的集群 ID 元组；未受限时为 ``None``。

    Returns:
        经过范围过滤后的载荷映射。

    Raises:
        McpAuthError: 结果的顶层目标不在资源范围内（403）时抛出。
    """
    if not isinstance(payload, Mapping):
        return payload
    cleaned = dict(payload)
    if allowed_node_uuids is not None and isinstance(cleaned.get("nodes"), list):
        allowed_nodes = set(allowed_node_uuids)
        rows = [
            row
            for row in cleaned["nodes"]
            if isinstance(row, Mapping)
            and str(row.get("uuid") or row.get("node_uuid") or "") in allowed_nodes
        ]
        cleaned["nodes"] = rows
        cleaned["total"] = len(rows)
    if allowed_group_ids is not None and isinstance(cleaned.get("groups"), list):
        allowed_groups = set(allowed_group_ids)
        rows = [
            row
            for row in cleaned["groups"]
            if isinstance(row, Mapping) and str(row.get("group_id") or "") in allowed_groups
        ]
        cleaned["groups"] = rows
        cleaned["total"] = len(rows)
    top_uuid = str(cleaned.get("uuid") or "").strip()
    if top_uuid and allowed_node_uuids is not None and top_uuid not in set(allowed_node_uuids):
        raise McpAuthError(403, description="结果不在 API Key 资源范围内")
    return cleaned


def _find_pending_step_up_grant(
    *,
    client_id: str,
    subject_user_id: int,
    required_level: str,
) -> ToolGrant | None:
    """获取指定 ``(client, subject)`` 最新一条未消费的 step-up grant。

    consent 一次签发一条；若存在多条候选则取最新一条。到期与消费判定交给
    ``validate_and_consume`` 原子化处理，这里只做**存在性**预判（决定 403 与
    错误语义）。

    Args:
        client_id: API Key 的 ``client_id``。
        subject_user_id: 执行主体用户 ID。
        required_level: 目标工具所需的最低风险档位（由 ``validate_and_consume`` 复核）。

    Returns:
        最新一条未消费的 ``ToolGrant``；不存在时返回 ``None``。
    """
    return (
        ToolGrant.objects.filter(
            kind=_GrantKind.STEP_UP,
            client_id=client_id,
            subject_user_id=subject_user_id,
            consumed_at__isnull=True,
        )
        .order_by("-issued_at")
        .first()
    )


def needs_async_execution(tool_name: str) -> bool:
    """判断指定工具是否必须走 worker 异步执行路径（边缘层与回调共用）。

    DANGER/SYSTEM 无条件异步；READ/WRITE 按 ``spec.timeout_seconds`` 是否超过
    同步上限（:data:`SYNC_INLINE_SECONDS`）判定。未知工具返回 ``False``（让
    同步分支统一返回 ``tool_not_found``）。

    Args:
        tool_name: 目标工具名称。

    Returns:
        需要异步执行时返回 ``True``，否则返回 ``False``。
    """
    found = catalog_service.lookup_tool(str(tool_name or "").strip())
    if found is None:
        return False
    spec = found.spec
    risk = str(spec.risk_level.value).lower()
    if risk in (_RiskMax.DANGER, _RiskMax.SYSTEM):
        return True
    return int(spec.timeout_seconds or 30) > SYNC_INLINE_SECONDS


async def reject_mcp_arguments(identity, spec, args, error, request_id=""):
    from src.apps.agent.tools.gate import reject_arguments

    context = ToolContext(user=None, user_id=identity.subject_user_id,
                          audit_extra={"channel": "mcp", "mcp_client_id": identity.client_id})
    return await reject_arguments(spec, args, context, error, call_id=request_id or str(uuid.uuid4()))


async def prepare_sync_execution(
    *,
    identity,
    rows: tuple,
    name: str,
    args: Mapping[str, object],
    resume_approval_id: int | None = None,
    request_id: str | None = None,
) -> PreparedCall:
    """执行门禁校验、参数规范化与 step-up grant 原子消费。

    Args:
        identity: 当前请求的 MCP 认证身份。
        rows: 当前身份可见的工具目录投影元组。
        name: 目标工具名称。
        args: 工具调用参数字典。
        resume_approval_id: 团队审批通过后恢复执行时的审批记录 ID。
        request_id: 可选的显式请求 ID；缺省生成 UUID。

    Returns:
        完成门禁校验与授权消费后的 ``PreparedCall`` 实例。

    Raises:
        McpAuthError: 403 语义——scope 不足、资源范围拒绝或 step-up grant
            缺失/校验失败时抛出。
        ToolExecutionError: 工具不可见（防枚举 404 语义）、无实现或主体无效时抛出。
    """
    tool_name = str(name or "").strip()
    tool_args = dict(args or {})
    row = catalog_service.find_tool_row(rows, tool_name)
    if row is None:
        # 防枚举：不可见工具 = Not Found（与"目录里没有这条"不可区分）。
        raise ToolExecutionError("tool_not_found", f"工具 {tool_name} 不可用")

    required_scope = required_scope_for(row.risk_level, row.requires_approval)
    if scope_not_met(identity, required_scope):
        raise McpAuthError(403, required_scope=required_scope)

    def _check_mcp_resource_scope():
        """在同一数据库线程内依次校验主体、工具实现及资源范围交集。"""
        from src.apps.agent.tools.modes import check_tool_resource_permission
        from src.apps.core.api_key.models import ApiKey

        subject = User.objects.filter(pk=identity.subject_user_id, disable=False).first()
        if subject is None:
            raise ToolExecutionError("subject_invalid", "执行主体不可用")
        found = catalog_service.lookup_tool(tool_name)
        spec = found.spec if found is not None else None
        if spec is None or spec.handler is None:
            raise ToolExecutionError("tool_unavailable", f"工具 {tool_name} 暂无可用实现")
        from src.apps.agent.tools.gate import validate_arguments
        validate_arguments(spec, tool_args)
        key_obj = ApiKey.objects.filter(client_id=identity.client_id).only("scope_restrictions").first()
        restrictions = (key_obj.scope_restrictions if key_obj else None) or {}
        key_scope = resolve_key_resource_scope(restrictions)
        allowed, reason = check_tool_resource_permission(
            spec,
            tool_args,
            subject,
            key_scope=key_scope,
        )
        return spec, allowed, reason, key_scope

    spec, res_allowed, res_reason, key_scope = await owned_database_sync_to_async(
        _check_mcp_resource_scope, thread_sensitive=False
    )()
    if not res_allowed:
        raise McpAuthError(403, required_scope=required_scope, description=res_reason)

    if key_scope.restricted and not _key_binding_of(spec, tool_args):
        # 受限 Key 不允许调用“既无资源目标、又无法枚举结果”的工具：那类工具
        # 的结果无法按范围收口，放行等于让白名单失效。
        raise McpAuthError(
            403,
            required_scope=required_scope,
            description=f"工具 {tool_name} 无法按 API Key 资源范围限制结果",
        )

    # 高危档：先确认存在未消费候选（决定 403 语义），再原子消费。
    # 本函数运行在事件循环线程（MCP 回调 / worker 的 asyncio.run），
    # ORM 必须与其余 DB 触点一样收进 sync_to_async 工作线程。
    grant_id: str | None = None
    if resume_approval_id is None and _RiskMax.level(row.risk_level) >= _RiskMax.level(_RiskMax.DANGER):
        level = _RiskMax.SYSTEM if row.risk_level == _RiskMax.SYSTEM else _RiskMax.DANGER
        def consume_grant():
            candidate = _find_pending_step_up_grant(
                client_id=identity.client_id,
                subject_user_id=identity.subject_user_id,
                required_level=level,
            )
            if candidate is None:
                raise McpAuthError(
                    403, required_scope=required_scope, description="step-up grant 缺失或已消费"
                )
            # 保留原有的原子消费及失败关闭，不扩大事务范围。
            grant_service.validate_and_consume(
                candidate.pk,
                kind=_GrantKind.STEP_UP,
                client_id=identity.client_id,
                subject_user_id=identity.subject_user_id,
                tool_name=spec.name,
                required_level=level,
            )
            return str(candidate.pk)

        try:
            grant_id = await owned_database_sync_to_async(consume_grant, thread_sensitive=False)()
        except grant_service.GrantError as error:
            Log.info(
                f"[mcp] step-up grant 消费失败 client={identity.client_id} "
                f"tool={tool_name}: {error.code}"
            )
            raise McpAuthError(403, required_scope=required_scope) from error

    return PreparedCall(
        request_id=request_id or str(uuid.uuid4()),
        tool_name=spec.name,
        args=tool_args,
        risk_level=row.risk_level,
        grant_id=grant_id,
        subject_user_id=identity.subject_user_id,
        client_id=identity.client_id,
        spec=spec,
        token_jti=str(identity.token.jti),
        token_scopes=tuple(identity.token.scopes),
        key_scope=key_scope,
    )


def _client_session(user, call: PreparedCall):
    from src.apps.agent.models import AgentSession, SessionState
    from src.apps.agent.tools.registry import find_tool
    from src.apps.core.api_key.models import ApiKey

    tool = find_tool(call.tool_name)
    if not tool or tool.module_id not in {"host.workspace", "host.todo", "host.goal", "host.session_link", "host.context", "host.skills"}:
        return None
    key = ApiKey.objects.select_for_update().filter(client_id=call.client_id, subject_user=user).first()
    if not key or not key.is_usable or call.key_scope.restricted:
        raise ToolExecutionError("credential_inactive", "凭据不可用于该会话")
    session = AgentSession.objects.filter(
        user=user, state=SessionState.OPEN, metadata__mcp_workspace_key=str(key.pk),
    ).order_by("-pk").first()
    if session is None:
        session = AgentSession.objects.create(
            user=user, title=f"MCP · {key.name}", metadata={"mcp_workspace_key": str(key.pk)},
        )
    return session.pk


def _build_context(identity, call: PreparedCall) -> ToolContext:
    """构建服务端派生的 ``ToolContext``（不信任调用参数中的身份字段）。

    Args:
        identity: 当前请求的 MCP 认证身份。
        call: 已通过门禁校验的编排调用事实。

    Returns:
        绑定执行主体与资源范围的 ``ToolContext``。

    Raises:
        ToolExecutionError: 执行主体不存在或已禁用时抛出。
    """
    from src.apps.agent.tools.node_data import visible_node_uuids
    from src.apps.auth.service import is_super_admin_user
    from src.apps.auth.services import two_factor as _twofactor

    user = User.objects.filter(pk=identity.subject_user_id, disable=False).first()
    if user is None:
        raise ToolExecutionError("subject_invalid", "执行主体不可用")
    scope_node_uuids = _scope_allowed_node_uuids(user, call.key_scope)
    scope_group_ids = _scope_allowed_group_ids(call.key_scope, scope_node_uuids)
    return ToolContext(
        user=user,
        user_id=int(user.pk),
        session_id=_client_session(user, call),
        run_id=None,
        username=str(user.userName),
        is_superuser=bool(is_super_admin_user(user.pk)),
        # 受限 MCP 上下文的可见节点就是已获 ACL 授权的 Key 范围。
        allowed_nodes=scope_node_uuids if scope_node_uuids is not None else visible_node_uuids(user),
        scope_node_uuids=scope_node_uuids,
        scope_group_ids=scope_group_ids,
        confirm_mode="full_access",
        has_two_factor=bool(_twofactor.user_has_two_factor(user)),
        model=None,
        audit_extra={
            "mcp_client_id": identity.client_id,
            "mcp_request_id": call.request_id,
            "grant_id": call.grant_id,
            "channel": "mcp",
        },
    )


def _pre_create_tool_call(
    context: ToolContext,
    call: PreparedCall,
) -> int:
    """在 prepare 阶段写入 ``planned`` 审计投影行（幂等键为 ``request_id``）。

    gate 收尾（成功/失败/拒绝/超时）都会把同一行推进至终态；失败路径同样
    落审计行（被拦截的尝试也进入审计）。

    Args:
        context: 服务端派生的工具执行上下文。
        call: 已通过门禁校验的编排调用事实。

    Returns:
        新创建或已存在的 ``AgentToolCall`` 主键 ID。
    """
    from src.apps.agent import repositories as repo

    sanitized = sanitize_payload(dict(call.args or {}))
    record = repo.create_tool_call(
        None,  # MCP 调用不属于某个 AgentRun（身份与审计独立于会话）
        tool_name=call.tool_name,
        operation_id=call.tool_name,
        args_redacted=sanitized if isinstance(sanitized, dict) else {},
        risk_level=call.risk_level,
        source_plugin_id=(call.spec.plugin_id or "host"),
        user_id=context.user_id,
        session_id=context.session_id,
        call_id=call.request_id,
        metadata={
            "mcp_client_id": call.client_id,
            "mcp_request_id": call.request_id,
            "channel": "mcp",
        },
        status=ToolCallStatus.PLANNED,
        idempotency_key=f"mcp:{call.request_id}",
    )
    return int(record.pk)


def _submit_mcp_guard(
    approval: AgentApproval,
    call: PreparedCall,
    context: ToolContext,
) -> tuple[str, str]:
    """将 MCP 预批准登记到 Guard，返回 ``(outcome, guard_id)``。

    团队审批（APPROVAL）分支会先把恢复上下文与 task 结果落盘再抛出
    :class:`McpGuardPending`；调用方的授权事务已在此前提交，记录不会随
    异常回滚。

    Args:
        approval: 预创建的 ``AgentApproval`` 记录。
        call: 已通过门禁校验的编排调用事实。
        context: 服务端派生的工具执行上下文。

    Returns:
        二元组 ``(outcome, guard_id)``。

    Raises:
        McpGuardPending: 需要团队审批挂起等待时抛出。
        McpAuthError: Guard 判定结果不允许通过且非团队审批时抛出。
    """
    from src.apps.core.guard.contracts import (
        ActorKind,
        GuardActor,
        GuardIntent,
        Outcome,
        Risk,
        ScopeRef,
    )
    from src.apps.core.guard.presentation import confirmation_phrase
    from src.apps.core.guard.registry import default_guard_registry
    from src.apps.core.guard.services.entry import GuardEntry
    from src.apps.mcp.services.guard_pending import compute_mcp_args_digest

    args_digest = compute_mcp_args_digest(call.args)
    guard_payload = {
        "approval_id": int(approval.pk),
        "run_id": int(context.run_id or 0),
        "session_id": int(context.session_id or 0),
        "tool_name": call.tool_name,
        "risk_level": call.risk_level,
        "requires_step_up": True,
        "args_digest": args_digest,
    }
    result = GuardEntry().submit(
        GuardIntent(
            kind_id="agent.tool.call",
            payload=guard_payload,
            scope=ScopeRef(kind="system", id="agent"),
            # MCP 高危工具已经过 OAuth consent + 2FA；将风险抬到极高，让
            # 团队预设进入团队审批，个人预设仍是本人确认。
            declared_risk=Risk.CRITICAL,
        ),
        GuardActor(
            kind=ActorKind.AGENT,
            user_id=int(context.user_id),
            session_ref=str(context.session_id or ""),
        ),
        idempotency_key=f"mcp-tool:{call.request_id}",
    )
    if result.outcome is Outcome.CONFIRM:
        kind = default_guard_registry().get_kind("agent.tool.call")
        GuardEntry().confirm(
            result.guard_id,
            actor_user_id=int(context.user_id),
            phrase=confirmation_phrase(kind, guard_payload),
            step_up_method="mcp_oauth_consent",
            confirmed_via="mcp_step_up_consent",
        )
        return Outcome.PASS.value, result.guard_id
    if result.outcome is Outcome.PASS:
        return Outcome.PASS.value, result.guard_id
    if result.outcome is Outcome.APPROVAL:
        from src.apps.mcp.services.guard_pending import store_pending_call

        store_pending_call(
            {
                "guard_id": str(result.guard_id),
                "request_id": call.request_id,
                "client_id": call.client_id,
                "subject_user_id": call.subject_user_id,
                "token_jti": call.token_jti,
                "token_scopes": list(call.token_scopes),
                "tool_name": call.tool_name,
                "arguments": dict(call.args or {}),
                "approval_id": int(approval.pk),
            }
        )
        AgentToolCall.objects.filter(pk=approval.tool_call_id).update(
            status=ToolCallStatus.WAITING_APPROVAL
        )
        raise McpGuardPending(
            guard_id=str(result.guard_id),
            confirm_url=f"/guard?request={result.guard_id}",
            request_id=call.request_id,
        )
    raise McpAuthError(
        403,
        description="MCP consent 不能替代团队审批，请改用会话内审批",
    )


def _ensure_pending_approval(
    context: ToolContext,
    call: PreparedCall,
    tool_call_id: int,
) -> AgentApproval:
    """创建或复用 MCP 预批准行（PENDING），审批状态由 Guard 决定。

    Args:
        context: 服务端派生的工具执行上下文。
        call: 已通过门禁校验的编排调用事实。
        tool_call_id: 关联的 ``AgentToolCall`` 主键 ID。

    Returns:
        新建或复用的 ``AgentApproval`` 记录。
    """
    record = AgentApproval.objects.filter(
        idempotency_key=f"mcp-appr:{call.request_id}"
    ).first()
    if record is not None:
        return record
    user = User.objects.filter(pk=context.user_id).first()
    return AgentApproval.objects.create(
        tool_call_id=tool_call_id,
        approver=user,
        status=ApprovalStatus.PENDING,
        otp_verified=True,
        reason="MCP step-up consent（OAuth 2FA 已通过）",
        metadata={"grant_id": call.grant_id, "channel": "mcp"},
        idempotency_key=f"mcp-appr:{call.request_id}",
    )


def _mark_approval_approved(record: AgentApproval, guard_id: str) -> None:
    """将 MCP 审批行推进为 ``APPROVED``（幂等）。

    Args:
        record: 目标 ``AgentApproval`` 记录。
        guard_id: 关联的 Guard 审批单 ID。
    """
    record.status = ApprovalStatus.APPROVED
    record.otp_verified = True
    record.metadata = {**(record.metadata or {}), "guard_id": guard_id}
    record.save(update_fields=["status", "otp_verified", "metadata"])


async def execute_call(
    *,
    identity,
    rows: tuple,
    name: str,
    args: Mapping[str, object],
    resume_approval_id: int | None = None,
    request_id: str | None = None,
) -> ExecutionResult:
    """执行一次 MCP 工具调用（同步路径主体，普通异步函数）。

    事件循环契约：MCP ``on_call_tool`` 回调内直接 ``await``（回调在 SDK 事件
    循环上）；worker 线程内 ``asyncio.run(...)``。``gate.execute_tool`` 全程
    使用 ``sync_to_async(thread_sensitive=False)``，与外层事件循环解耦。

    Args:
        identity: 当前请求的 MCP 认证身份。
        rows: 当前身份可见的工具目录投影元组。
        name: 目标工具名称。
        args: 工具调用参数字典。
        resume_approval_id: 团队审批通过后恢复执行时的审批记录 ID。
        request_id: 可选的显式请求 ID。

    Returns:
        经资源范围二次过滤后的 ``ExecutionResult``。

    Raises:
        McpAuthError: 403 语义（scope 不足 / step-up grant 缺失或消费失败 /
            结果越界）。
        ToolExecutionError: 404 语义（工具不可见 / 无实现 / 主体无效 / 审批失效）。
    """
    from src.apps.agent.tools.gate import ToolArgumentError, execute_tool

    try:
        call = await prepare_sync_execution(
            identity=identity,
            rows=rows,
            name=name,
            args=args,
            resume_approval_id=resume_approval_id,
            request_id=request_id,
        )
    except ToolArgumentError as error:
        found = catalog_service.lookup_tool(name)
        if found is None:
            raise ToolExecutionError("tool_not_found", "工具不可用") from error
        return await reject_mcp_arguments(identity, found.spec, args, error, request_id)

    def _authorization_rows():
        """门禁相关的多表写入收口在单一事务边界内。

        ``_build_context``（User 读取）、``_pre_create_tool_call``（planned
        审计行）、``_ensure_pending_approval``（PENDING 审批行，幂等）是同一
        授权事实的三个投影——项目硬约束要求多步 DB 写入落在同一
        ``transaction.atomic`` 内，任一失败整体回滚。Guard 提交在事务外，
        团队审批挂起时的异常不会回滚这里的审批行与审计行。
        """
        from django.db import transaction

        with transaction.atomic():
            context = _build_context(identity, call)
            tool_call_id = _pre_create_tool_call(context, call)
            if resume_approval_id is not None:
                approval_record = AgentApproval.objects.filter(
                    pk=resume_approval_id,
                    status=ApprovalStatus.APPROVED,
                ).first()
                if approval_record is None:
                    raise ToolExecutionError(
                        "approval_missing",
                        "审批已失效，无法恢复 MCP 调用",
                    )
            elif call.grant_id is not None:
                approval_record = _ensure_pending_approval(context, call, tool_call_id)
            else:
                approval_record = None
        return context, tool_call_id, approval_record

    _context, tool_call_id, approval_record = await owned_database_sync_to_async(
        _authorization_rows, thread_sensitive=False
    )()
    if resume_approval_id is None and approval_record is not None:
        outcome, guard_id = await owned_database_sync_to_async(
            _submit_mcp_guard, thread_sensitive=False
        )(approval_record, call, _context)
        await owned_database_sync_to_async(_mark_approval_approved, thread_sensitive=False)(
            approval_record, guard_id
        )
    try:
        result = await execute_tool(
            call.spec,
            call.args,
            _context,
            approval_record=approval_record,
            call_id=call.request_id,
            tool_call_id=tool_call_id,
        )
        cleaned = _enforce_result_scope(
            result.payload,
            allowed_node_uuids=_context.scope_node_uuids,
            allowed_group_ids=_context.scope_group_ids,
        )
        return ExecutionResult(
            outcome=result.outcome,
            payload=cleaned,
            tool_call_id=result.tool_call_id,
        )
    except Exception:
        # gate 自身故障安全（超时/权限/参数/异常均转为 ExecutionResult，不外抛）；
        # 能走到这里意味着 gate 外路径崩溃——兜底把审计行推到 failed，防止永远
        # 停在 planned，然后让异常继续冒（worker/MCP 外层各自处理）。
        # 注意：兜底写入也必须在 sync_to_async 线程里做（本函数运行在事件
        # 循环线程，直接 ORM 会命中 SynchronousOnlyOperation）。
        try:
            await owned_database_sync_to_async(
                lambda: AgentToolCall.objects.filter(pk=tool_call_id).update(
                    status=ToolCallStatus.FAILED,
                    error_message="MCP 编排层非预期异常",
                ),
                thread_sensitive=False,
            )()
        except Exception as fallback_error:  # noqa: BLE001
            Log.warning(f"[mcp] 失败回退审计写入 tool_call 出错: {fallback_error}")
        raise


__all__ = [
    "SYNC_INLINE_SECONDS",
    "PreparedCall",
    "ToolExecutionError",
    "execute_call",
    "needs_async_execution",
    "prepare_sync_execution",
]
