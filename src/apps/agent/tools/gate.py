"""工具执行执行器。

审批判定已迁到 `apps/agent/tools/modes.py`（四档权限模型）——那里是
"能不能做"的**唯一**权威。本模块只负责"怎么执行"：

1. 把同步 handler 挪到线程池（Django ORM 需要）
2. 施加超时
3. 把异常映射成 `ExecutionResult`（工具失败不应炸掉整个运行）

为什么权限校验不在这里：权限用最终用户身份校验，而"最终用户"与
"档位"都在 `ToolContext` 里。把它放在执行器里会让同一个判定有两份实现
（`modes.decide_for_mode` 与这里），迟早漂移。
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Mapping

from rest_framework.exceptions import ValidationError

from src.apps.agent.models import AgentApproval, ApprovalStatus, ToolCallStatus
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome, ToolSpec
from src.util.async_utils import owned_database_sync_to_async
from src.util.logger import Log


@dataclass(frozen=True)
class ExecutionResult:
    """一次工具执行的结果。

    Attributes:
        outcome: 粗分类结果。
        payload: 工具返回的数据；失败时可能含错误说明。
        tool_call_id: 审计用的工具调用主键；创建失败时为 None。
    """

    outcome: ToolOutcome
    payload: Mapping[str, object]
    tool_call_id: int | None = None


class ToolArgumentError(ValueError):
    def __init__(self, message, code="invalid_arguments", **details):
        super().__init__(message)
        self.payload = {"error": message, "failure_code": code, **details}


def _field_issues(errors, path=()):
    if isinstance(errors, Mapping):
        for name, nested in errors.items():
            yield from _field_issues(nested, path if name == "non_field_errors" else (*path, name))
    elif isinstance(errors, list):
        for index, nested in enumerate(errors):
            yield from _field_issues(nested, (*path, index) if isinstance(nested, (dict, list)) else path)
    else:
        yield {"path": list(path), "rule": "field", "reason": errors}


def _violation(error):
    path = list(error.absolute_path)
    rule = error.validator
    value = error.instance
    issue = {"path": path, "rule": rule}
    if error.context:
        issue["branches"] = [
            {"branch": child.schema_path[0], **_violation(child)} for child in error.context
        ]
    if rule == "required":
        issue["missing"] = [name for name in error.validator_value if name not in value]
        properties = error.schema.get("properties", {})
        issue["expected"] = {
            name: {key: constraint for key, constraint in properties[name].items()
                   if key in ("type", "enum", "const", "format", "minimum", "maximum", "minLength", "maxLength")}
            for name in issue["missing"] if isinstance(properties.get(name), dict)
        }
    elif rule == "additionalProperties":
        import re
        schema = error.schema
        issue["unexpected"] = [name for name in value if name not in schema.get("properties", {})
                               and not any(re.search(pattern, name) for pattern in schema.get("patternProperties", {}))]
        issue["allowed"] = list(schema.get("properties", {}))
    elif rule in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "type", "enum",
                  "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties", "pattern", "const"):
        issue["expected"] = error.validator_value
    if rule == "type":
        issue["actual_type"] = {str: "string", dict: "object", list: "array", bool: "boolean", int: "integer",
                                float: "number", type(None): "null"}.get(type(value), "unknown")
    elif rule in ("minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"):
        issue["actual_size"] = len(value)
    return issue


def _validation_nodes(value: object, limit: int) -> int:
    """有界统计有限 JSON 的校验规模。"""
    count = 0
    pending = [value]
    while pending:
        count += 1
        if count > limit:
            raise ToolArgumentError("工具参数校验规模超出限制，请拆分请求", "validation_budget")
        item = pending.pop()
        if isinstance(item, Mapping):
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return count


def validate_arguments(spec: ToolSpec, args: Mapping[str, object]) -> None:
    from jsonschema import Draft202012Validator
    from referencing import Registry
    import json

    try:
        encoded=json.dumps(dict(args),allow_nan=False,ensure_ascii=False)
    except (ValueError,TypeError,RecursionError) as error:
        raise ToolArgumentError("工具参数必须是有限 JSON", "invalid_json") from error
    if len(encoded.encode())>65536:
        raise ToolArgumentError("工具参数过大", "arguments_too_large", max_bytes=65536)
    if spec.validation_work_limit:
        schema_nodes = _validation_nodes(spec.parameters_schema, spec.validation_work_limit)
        _validation_nodes(args, max(1, spec.validation_work_limit // schema_nodes))
    validator = Draft202012Validator(spec.parameters_schema, registry=Registry())
    violations = []
    seen = set()
    for error in validator.iter_errors(dict(args)):
        key = (tuple(error.absolute_path), tuple(error.absolute_schema_path))
        if key not in seen:
            seen.add(key)
            violations.append(_violation(error))
    if violations:
        first = violations[0]
        field = ".".join(map(str, first["path"] + first.get("missing", []))) or "parameters"
        raise ToolArgumentError(f"工具参数不符合声明: {field} ({first['rule']})", violations=violations)


def _run_handler_with_delegation(
    spec: ToolSpec,
    args: Mapping[str, object],
    context: ToolContext,
    approval_record: AgentApproval | None,
) -> Mapping[str, object]:
    """为插件工具签发委托凭据后执行 handler。

    插件贡献的工具通常会在内部调用宿主的委托型系统服务（例如
    `node_install.repair_command.execute`）。那类服务要求 `delegation_id`
    指向一条已批准、且 hook payload 摘要匹配的 `plugin_delegated_operation`
    审批。Agent 审批本身不是插件委托，因此这里在**审批已通过**后补签一条，
    并把 uuid 放进 contextvar 供 handler 读取。

    只在插件工具 + 审批已通过时签发：
    - 宿主内置工具不走插件系统服务，无需委托；
    - 未审批的调用不该拿到任何委托（失败关闭）。

    Args:
        spec: 工具声明。
        args: 参数。
        context: 运行上下文。
        approval_record: 已批准的审批记录；`None` 表示该工具不需要审批。

    Returns:
        handler 返回值。
    """
    if spec.handler is None:
        return {}

    issued = None
    # 委托只在「插件声明了委托型系统服务」时签发。
    #
    # 三个条件都要看：
    # 是插件工具（宿主内置工具不走插件系统服务）；
    # 这次调用确实经过了宿主审批（`approval_record` 非空）——免审批或
    # 只读的调用不该拿到任何委托；
    # 声明了 system_service / system_operation——没声明说明插件不调委托型
    # 服务，硬签一条空绑定只会让 create_delegation 报错，把本来能成功的
    # 工具判成拒绝。
    #
    # 不用 `spec.requires_approval` 判断是否"需要审批"：SYSTEM 等级在未显式
    # 声明时也会被 decide_for_mode 强制审批，按声明猜会漏掉这类工具。
    needs_delegation = bool(
        spec.plugin_id
        and spec.plugin_system_service
        and spec.plugin_system_operation
        and approval_record is not None
        and approval_record.status == ApprovalStatus.APPROVED
    )
    if needs_delegation:
        from src.apps.agent.services.delegation import create_delegation

        try:
            issued = create_delegation(
                user_id=int(context.user_id or 0),
                tool_name=spec.name,
                target_plugin_id=spec.plugin_id,
                hook_name=spec.plugin_hook_name or "invoke_operation",
                operation_id=spec.name,
                args=args,
                # 委托型系统服务会逐字段比对这些绑定项；不传就等于签一条
                # 永远匹配不上的委托。
                system_service=spec.plugin_system_service,
                system_operation=spec.plugin_system_operation,
                run_id=context.run_id,
                # Django 外键自动提供 `<field>_id`，这里取的是工具调用主键。
                tool_call_id=approval_record.tool_call_id,
                requires_step_up=bool(spec.requires_two_factor),
            )
        except ValueError as error:
            # 签发失败要明确报错：让插件在缺委托的情况下调系统服务只会得到
            # 更难定位的「需要宿主审批委托」。
            raise PermissionError(f"无法签发插件执行委托: {error}") from error

    from src.apps.plugin.core.invocation import (
        reset_current_approved_execution,
        set_current_approved_execution,
    )

    # 委托凭据必须走 registry 读取的那个 contextvar：`trigger_plugin_hook`
    # 用 `get_current_approved_execution()` 取绑定并复核摘要，自建一个通道
    # 会让 delegation_id 在插件侧永远是空。
    token = set_current_approved_execution(issued.binding) if issued else None
    try:
        return spec.handler(args, context)
    finally:
        if token is not None:
            reset_current_approved_execution(token)


def _run_handler_in_worker(
    spec: ToolSpec,
    args: Mapping[str, object],
    context: ToolContext,
    approval_record: AgentApproval | None,
) -> Mapping[str, object]:
    """在线程池执行 handler 前后关闭线程本地 DB 连接，避免连接池外的旧事务占锁。"""
    from django.db import close_old_connections

    close_old_connections()
    try:
        return _run_handler_with_delegation(spec, args, context, approval_record)
    finally:
        close_old_connections()


def _reserve_write(spec, args, context, call_id):
    from hashlib import sha256
    import json
    from django.db import transaction
    from src.apps.agent.models import AgentRun, AgentToolCall, RunStatus
    from src.apps.agent.security.sanitizer import sanitize_payload

    identity = sha256(f"{context.run_id}:{call_id}".encode()).hexdigest()
    digest = sha256(json.dumps(dict(args), sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    with transaction.atomic():
        run = AgentRun.objects.select_for_update().filter(
            pk=context.run_id, session_id=context.session_id, session__user_id=context.user_id,
        ).first()
        if run is None or run.status != RunStatus.RUNNING:
            raise PermissionError("任务已结束或运行归属不符")
        record, created = AgentToolCall.objects.get_or_create(
            idempotency_key="write:" + identity,
            defaults={
                "run_id": run.pk, "user_id": context.user_id, "session_id": context.session_id,
                "call_id": call_id[:100], "operation_id": spec.name, "tool_name": spec.name,
                "args_redacted": sanitize_payload(dict(args)), "source_plugin_id": spec.plugin_id or "host",
                "risk_level": spec.risk_level.value, "status": ToolCallStatus.EXECUTING,
                "metadata": {"category": spec.category, "arguments_hash": digest},
            },
        )
        if created:
            return record.pk, None
        if (record.tool_name != spec.name or record.metadata.get("arguments_hash") != digest
                or record.user_id != context.user_id or record.source_plugin_id != (spec.plugin_id or "host")):
            raise PermissionError("工具调用编号已绑定其他操作")
        if record.status == ToolCallStatus.COMPLETED:
            return record.pk, ExecutionResult(ToolOutcome.SUCCESS, record.result_redacted or {}, record.pk)
        return record.pk, ExecutionResult(ToolOutcome.FAILED, {
            "error": "操作已登记，请核对原始执行结果后再决定是否重试",
            "failure_code": "already_recorded", "status": record.status, "tool_call_id": record.pk,
        }, record.pk)


async def reject_arguments(spec, args, context, error, *, call_id, approval_record=None, tool_call_id=None):
    return await _finalize(
        spec, args, context, approval_record, ToolOutcome.FAILED, error.payload, str(error),
        call_id=call_id, tool_call_id=tool_call_id,
    )


async def execute_tool(
    spec: ToolSpec,
    args: Mapping[str, object],
    context: ToolContext,
    *,
    approval_record: AgentApproval | None = None,
    call_id: str = "",
    tool_call_id: int | None = None,
) -> ExecutionResult:
    """执行一个工具（已通过审批时由调用方传入 `approval_record`）。

    Args:
        spec: 工具声明。
        args: 已校验的参数。
        context: 运行上下文。
        approval_record: 已批准的审批记录；未审批的写操作不应走到这里。
        call_id: 模型侧的调用标识；写入消息内联结构后前端据此与实时事件对齐。
        tool_call_id: 审计投影行主键；由门控层在创建工具调用记录后传入，收尾时推进状态。

    Returns:
        执行结果。

    Notes:
        超时用 `asyncio.wait_for` 而不是工具内部自己计时：工具可能阻塞在
        同步 IO 里，只有外层强制超时才能真正中断。
    """
    if spec.handler is None:
        return ExecutionResult(
            outcome=ToolOutcome.FAILED,
            payload={"error": f"工具 {spec.name} 未实现", "failure_code": "unavailable"},
        )

    if (
        spec.risk_level is not RiskLevel.READ
        and approval_record is not None
        and approval_record.status != ApprovalStatus.APPROVED
    ):
        return ExecutionResult(
            outcome=ToolOutcome.DENIED,
            payload={"error": "审批未通过", "failure_code": "approval_denied"},
        )

    try:
        validate_arguments(spec, args)
        # 统一资源级权限门禁（覆盖直接执行、审批后恢复执行与子 Agent）：
        # 在实际执行 handler 之前由宿主 ResourceAuthzService 校验目标节点/集群权限。
        def _check_resource_gate() -> tuple[bool, str]:
            """校验执行主体对目标资源的访问权。

            必须在 handler 执行前完成：权限拒绝要落审计投影，而投影在
            `_finalize` 里写，届时已经拿不到拒绝原因的分类。

            Returns:
                tuple[bool, str]: 是否放行与拒绝原因。
            """
            from src.apps.agent.tools.modes import check_tool_resource_permission
            from src.apps.user_manager.models import User

            uid = getattr(context, "user_id", None)
            if not uid:
                return False, "缺少执行主体用户身份"
            actor = User.objects.filter(id=int(uid), disable=False).first()
            if actor is None:
                return False, "执行主体用户不存在或已禁用"
            return check_tool_resource_permission(spec, args, actor)

        res_allowed, res_reason = await owned_database_sync_to_async(_check_resource_gate, thread_sensitive=True)()
        if not res_allowed:
            return await _finalize(
                spec,
                args,
                context,
                approval_record,
                ToolOutcome.DENIED,
                {"error": res_reason or "无权访问目标资源", "required_permission": spec.required_permission},
                res_reason or "无权访问目标资源",
                call_id=call_id,
                tool_call_id=tool_call_id,
            )

        if (context.run_id and call_id and spec.risk_level is not RiskLevel.READ
                and tool_call_id is None and approval_record is None):
            tool_call_id, replay = await owned_database_sync_to_async(_reserve_write, thread_sensitive=True)(
                spec, args, context, call_id,
            )
            if replay is not None:
                return replay

        # 工具执行由 pydantic_ai 在**异步上下文**里调用，而工具内部几乎都要
        # 走 ORM。Django 在事件循环线程里直连同步 ORM 会抛
        # `SynchronousOnlyOperation`，因此统一用 `sync_to_async` 把 handler
        # 挪到线程池执行。handler 必须是同步函数——若它是 async，
        # `sync_to_async` 仍会在新线程里建事件循环，检测照样命中。
        #
        # 注意 `wait_for` 只能放弃**等待**，无法中断已在线程池里跑的同步
        # handler：超时返回时 handler 可能仍在继续并产生副作用。因此超时
        # 一律按"结果未知、不可自动重试"处理（见下面的告警）。
        result = await asyncio.wait_for(
            owned_database_sync_to_async(_run_handler_in_worker, thread_sensitive=False)(
                spec, args, context, approval_record,
            ),
            timeout=max(1, int(spec.timeout_seconds)),
        )
    except asyncio.TimeoutError:
        Log.warning(
            f"[Agent] 工具超时 {spec.name}（{spec.timeout_seconds}s）；"
            "同步 handler 无法被中断，副作用可能仍在进行，禁止自动重试",
        )
        return await _finalize(
            spec, args, context, approval_record, ToolOutcome.TIMEOUT,
            {
                "error": f"执行超时（{spec.timeout_seconds} 秒）", "timeout_seconds": spec.timeout_seconds,
                # 结果未知且可能已有副作用：调用方（LLM）不应自动重试。
                "retryable": False,
            },
            "执行超时",
            call_id=call_id, tool_call_id=tool_call_id,
        )
    except ValidationError as error:
        invalid = ToolArgumentError("工具参数不符合声明", violations=list(_field_issues(error.get_codes())))
        return await reject_arguments(spec, args, context, invalid, call_id=call_id,
                                      approval_record=approval_record, tool_call_id=tool_call_id)
    except ToolArgumentError as error:
        return await reject_arguments(spec, args, context, error, call_id=call_id,
                                      approval_record=approval_record, tool_call_id=tool_call_id)
    except PermissionError as error:
        # 工具内部的对象级权限拒绝：这是正常结果，不是系统错误。
        return await _finalize(
            spec, args, context, approval_record, ToolOutcome.DENIED,
            {"error": str(error)}, str(error),
            call_id=call_id, tool_call_id=tool_call_id,
        )
    except Exception as error:  # noqa: BLE001 - 工具失败要转成结果而不是炸掉运行
        from src.apps.agent.security.sanitizer import sanitize_payload

        message=str(sanitize_payload(str(error)))
        Log.error(f"[Agent] 工具执行失败 {spec.name} ({type(error).__name__}): {message}")
        return await _finalize(
            spec, args, context, approval_record, ToolOutcome.FAILED,
            {"error": message, "exception_type": type(error).__name__}, message,
            call_id=call_id, tool_call_id=tool_call_id,
        )

    # handler 可以用返回值里的 `outcome` 表达失败（插件工具就是这么做的：
    # 异常被包成 {"outcome": "failed", ...} 返回）。不认这个字段会把失败
    # 记成成功，审计与前端状态双双失真。
    payload = dict(result or {})
    reported = str(payload.get("outcome") or "").strip().lower()
    if reported == ToolOutcome.FAILED.value:
        return await _finalize(
            spec, args, context, approval_record, ToolOutcome.FAILED,
            payload, str(payload.get("error") or "工具报告失败"),
            call_id=call_id, tool_call_id=tool_call_id,
        )
    if reported == ToolOutcome.DENIED.value:
        return await _finalize(
            spec, args, context, approval_record, ToolOutcome.DENIED,
            payload, str(payload.get("error") or "工具报告拒绝"),
            call_id=call_id, tool_call_id=tool_call_id,
        )

    return await _finalize(
        spec, args, context, approval_record, ToolOutcome.SUCCESS, payload, "",
        call_id=call_id, tool_call_id=tool_call_id,
    )


async def _finalize(
    spec: ToolSpec,
    args: Mapping[str, object],
    context: ToolContext,
    approval_record: AgentApproval | None,
    outcome: ToolOutcome,
    payload: Mapping[str, object],
    error_message: str,
    *,
    call_id: str = "",
    tool_call_id: int | None = None,
) -> ExecutionResult:
    """收尾一次工具执行：落审计投影 + 推进工具调用状态。

    两件事都是旁路（失败不影响结果），但都必须做：
    - 审计投影是审计页的数据来源；
    - `AgentToolCall` 状态不推进会永远停在 `approved`，前端工具卡与
      "已结束任务仍显示运行中" 的缺陷都源于此。

    Args:
        spec: 工具声明。
        args: 本次参数。
        context: 运行上下文。
        approval_record: 已批准的审批记录；未走审批时为 None。
        outcome: 执行结果分类。
        payload: 返回给调用方的载荷。
        error_message: 失败原因；成功时为空串。
        call_id: 模型侧调用标识。
        tool_call_id: 已存在的审计投影行主键；None 时本函数负责补建一行。

    Returns:
        归一后的执行结果。
    """
    from src.apps.agent.security.sanitizer import sanitize_payload

    payload = sanitize_payload(dict(payload or {}))
    error_message = str(sanitize_payload(error_message))
    record_id = tool_call_id or (approval_record.tool_call_id if approval_record else None)
    settled_id = await _settle_audit(
        spec, args, context, outcome, payload, error_message,
        call_id=call_id, tool_call_id=record_id,
    )
    return ExecutionResult(
        outcome=outcome,
        payload=dict(payload or {}),
        tool_call_id=settled_id or record_id,
    )


async def _settle_audit(
    spec: ToolSpec,
    args: Mapping[str, object],
    context: ToolContext,
    outcome: ToolOutcome,
    payload: Mapping[str, object],
    error_message: str,
    *,
    call_id: str = "",
    tool_call_id: int | None = None,
) -> int | None:
    """落一次工具调用的审计投影（含结果），并推进状态。

    审计是**所有**工具调用的唯一投影：成功、拒绝、超时、失败四条路径都
    要记，否则"做了什么"只有一半；权限拒绝与档位拒绝也走这里（由门控层
    预建行后传入 `tool_call_id`），否则安全排查看不到"被挡住的尝试"。

    无既有行时补建一行（只读与免审批工具的正常路径），保证审计页不因
    "这个工具没走审批"而漏记录。

    记审计失败不能影响工具结果——审计是旁路，不是主链路。

    Args:
        spec: 工具声明。
        args: 本次参数（脱敏后落库）。
        context: 运行上下文。
        outcome: 执行结果分类。
        payload: 返回给调用方的载荷（脱敏后作为结果落库）。
        error_message: 失败原因；成功时为空串。
        call_id: 模型侧调用标识。
        tool_call_id: 已存在的投影行主键；None 时补建。

    Returns:
        int | None：实际写入的投影行主键；写入失败时为 None。
    """
    def _write() -> int | None:
        """写入或更新审计投影行。

        Returns:
            int | None: 投影行主键；写入失败时为 None。
        """
        try:
            from src.apps.agent import repositories as repo
            from src.apps.agent.security.sanitizer import sanitize_payload

            sanitized_args = sanitize_payload(dict(args or {}))
            sanitized_result = sanitize_payload(dict(payload or {}))
            status = tool_call_status_for(outcome)
            result_value = (
                sanitized_result if isinstance(sanitized_result, dict)
                else {"value": sanitized_result}
            )
            record_id = tool_call_id
            if record_id is None:
                record = repo.create_tool_call(
                    context.run_id,
                    tool_name=spec.name,
                    operation_id=spec.name,
                    args_redacted=sanitized_args if isinstance(sanitized_args, dict) else {},
                    risk_level=str(spec.risk_level.value),
                    source_plugin_id=spec.plugin_id or "host",
                    user_id=int(context.user_id or 0),
                    session_id=context.session_id,
                    call_id=call_id,
                    metadata={"category": spec.category, **({
                        "channel": "mcp", "mcp_client_id": context.audit_extra.get("mcp_client_id"),
                        "mcp_request_id": call_id,
                    } if context.audit_extra.get("channel") == "mcp" else {})},
                    status=status,
                    error=str(error_message or "")[:2000],
                )
                # 补建行的结果必须在这里写入：直接终态建行（只读工具、
                # 免审批工具）不会经过 `set_tool_call_status`，漏了这步
                # 审计就只有"调用了什么"没有"返回了什么"。
                repo.set_tool_call_status(record.pk, status=status, result=result_value)
                record_id = int(record.pk)
            else:
                repo.set_tool_call_status(
                    record_id,
                    status=status,
                    result=result_value,
                    error=str(error_message or ""),
                )
            return record_id
        except Exception as error:  # noqa: BLE001 — 审计旁路失败不应影响工具结果
            Log.warning(f"[Agent] 写工具审计失败 {spec.name}: {error}")
            return None

    return await owned_database_sync_to_async(_write, thread_sensitive=False)()


def tool_call_status_for(outcome: ToolOutcome) -> str:
    """把执行结果映射为 `AgentToolCall` 状态。

    Args:
        outcome: 执行结果。

    Returns:
        str：`ToolCallStatus` 中的值。
    """
    if outcome is ToolOutcome.SUCCESS:
        return ToolCallStatus.COMPLETED
    if outcome is ToolOutcome.DENIED:
        return ToolCallStatus.DENIED
    if outcome is ToolOutcome.TIMEOUT:
        # 超时与失败分开：超时的结果是"未知"且可能有副作用，禁止自动重试，
        # 与"确定失败"的处置方式不同。
        return ToolCallStatus.TIMEOUT
    return ToolCallStatus.FAILED


__all__ = [
    "ExecutionResult",
    "execute_tool",
    "tool_call_status_for",
]
