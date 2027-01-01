"""Agent 组装。

工具接入方式：从宿主工具注册表按当前画像筛选可用工具，再用 pydantic_ai
的 `tools` 声明注册。筛选规则：
- 计划模式只给只读工具（`RiskLevel.READ`）
- 构建模式给全部工具，但写操作在**执行时**再过权限与审批门（`tools/gate.py`）

为什么权限与审批不在注册时做：注册是静态的（同一进程服务多个用户），
而权限与确认模式是每次运行都不同的（用户画像）。注册时过滤会让同一份
Agent 无法复用，也会把"没权限"误报成"工具不存在"。
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field, replace
from typing import Any, Awaitable, Callable, Mapping, Sequence

from asgiref.sync import sync_to_async
from pydantic_ai import Agent, RunContext
from pydantic_ai.messages import BinaryContent, ToolReturn
from pydantic_ai.tools import ToolDefinition

from src.apps.agent import prompt_templates as templates
from src.apps.agent.prompts import render_system_prompt
from src.apps.agent.security.sanitizer import sanitize_payload
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec, SkillRuntimeState, SKILL_CONTROL_TOOLS
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.modes import ModeDecision, PermissionMode, decide_for_mode
from src.apps.agent.tools.registry import all_tool_specs
from src.util.logger import Log


@dataclass(frozen=True)
class AgentProfile:
    """一次运行的用户画像与权限摘要。

    只放模型生成提示词需要的信息；不包含任何凭据或内部标识。
    """

    username: str = ""
    language: str = "zh-CN"
    is_superuser: bool = False
    mode: str = PermissionMode.PLAN
    allowed_nodes: tuple[str, ...] = ()
    tool_catalog: tuple[str, ...] | None = None
    discovery_enabled: bool = False
    discovered_tools: set[str] = field(default_factory=set, repr=False, compare=False)
    configuration_instructions:str=field(default="",repr=False)
    skill_catalog: str = field(default="", repr=False)
    skill_state: SkillRuntimeState = field(default_factory=SkillRuntimeState, repr=False)
    #: 用户个性化设置合成的风格指令（个性化偏好 + 自定义指令）。与
    #: configuration_instructions 同属每用户稳定内容，渲染进运行时段；
    #: 全默认为空串，提示词逐字节不变，前缀缓存不受影响。
    persona_instructions:str=field(default="",repr=False)
    #: 最终用户对象与主键；工具执行与审计需要真实身份。
    user: Any = None
    user_id: int = 0
    session_id: int | None = None
    run_id: int | None = None
    shared_workspace_id: int | None = None
    context_window: int = 0
    steering_seq: int = 0
    tool_authorizer: Callable[[ToolSpec], bool] | None = field(default=None, repr=False)
    has_two_factor: bool = False
    #: 用户对之前异步提问的回答（还没被消费的）。渲染进提示词让模型能
    #: 按新信息修正已做的决定。
    pending_answers: tuple[dict[str, object], ...] = ()
    #: 本次运行使用的模型对象；子代理委派时透传，避免子代理重新解析供应商。
    model: Any = None
    #: 本次注册的工具数量。渲染进提示词的「运行时段」——放在最后，
    #: 它变化不会让稳定段失效。
    tool_count: int = 0
    #: 角色提示词（子代理用）。**放在稳定段之前**：同一角色的子代理共享
    #: 完全相同的提示词开头，这是子代理场景最重要的一处缓存收益。
    role_prompt: str = field(default="",repr=False)
    #: 本次运行期间的工具调用记录（含参数、结果、状态），运行结束时一次性
    #: 写进助手消息的 `tool_calls` 字段。用 `field(default_factory=list)`
    #: 而不是 tuple：`frozen=True` 只挡属性重新赋值，列表内部追加仍允许，
    #: 而工具调用发生在运行中途、数量在开始时不可知。
    tool_call_log: list[dict[str, object]] = field(default_factory=list)
    #: 实时事件出口：`async (event_type, payload) -> None`。
    #:
    #: 只有顶层聊天 run 会注入它（`services.chat` 构建 profile 时塞入）；
    #: 子代理画像不携带——子代理轨迹落自己的子会话，往父会话时间线广播
    #: 会把内部工具调用漏进主时间线。没有 sink 时工具调用照样落库
    #: （`tool_call_log`），只是没有实时事件，刷新后仍能从历史投影恢复。
    event_sink: Callable[[str, Mapping[str, object]], Awaitable[None]] | None = None

    def record_tool_call(self, entry: dict[str, object]) -> None:
        """登记一条工具调用，供运行结束时内联进助手消息。

        Args:
            entry: 内联工具调用记录（见 `_tool_call_entry`）。
        """
        self.tool_call_log.append(dict(entry))

    def drain_tool_calls(self) -> list[dict[str, object]]:
        """取出并清空已登记的工具调用。

        取出后清空：同一次运行的落库只应发生一次，重复写入会把同一批
        工具卡在消息里复制成两份。

        Returns:
            list[dict[str, object]]：本次累积的工具调用记录。
        """
        entries = [dict(item) for item in self.tool_call_log]
        self.tool_call_log.clear()
        return entries

    async def emit_tool_event(self, event_type: str, payload: Mapping[str, object]) -> None:
        """把一条工具实时事件发给本次运行的事件出口。

        没有注入 sink（子代理、测试、未接实时通道的调用方）时直接返回：
        工具调用仍会落进 `tool_call_log`，只是没有实时事件。

        失败只记日志、不向上传播：实时事件是体验增强，不能因为一次广播
        失败就打断工具执行本身。

        Args:
            event_type: 事件类型（`EventType.TOOL_CALL_STARTED` / `TOOL_CALL_FINISHED`）。
            payload: 事件载荷；字段与前端 `tool_call` 事件对齐。
        """
        sink = self.event_sink
        if sink is None:
            return
        try:
            await sink(event_type, dict(payload or {}))
        except Exception as error:  # noqa: BLE001 - 事件投递失败不影响工具执行
            Log.warning(f"[Agent] 工具实时事件投递失败 type={event_type}: {error}")

    @classmethod
    def of(
        cls,
        *,
        username: str,
        language: str = "zh-CN",
        is_superuser: bool = False,
        mode: str = PermissionMode.PLAN,
        allowed_nodes: Sequence[str] = (),
        tool_catalog: Sequence[str] | None = None,
        configuration_instructions:str="",
        skill_catalog: str = "",
        skill_state: SkillRuntimeState | None = None,
        persona_instructions:str="",
        user: Any = None,
        user_id: int = 0,
        session_id: int | None = None,
        run_id: int | None = None,
        has_two_factor: bool = False,
        pending_answers: Sequence[dict[str, object]] = (),
        model: Any = None,
        event_sink: Callable[[str, Mapping[str, object]], Awaitable[None]] | None = None,
    ) -> "AgentProfile":
        """构造画像。"""
        normalized_mode = mode if mode in PermissionMode.ALL else PermissionMode.PLAN
        return cls(
            username=str(username or ""),
            language=str(language or ""),
            is_superuser=is_superuser,
            mode=normalized_mode,
            allowed_nodes=tuple(str(item) for item in allowed_nodes),
            tool_catalog=None if tool_catalog is None else tuple(str(item) for item in tool_catalog),
            configuration_instructions=configuration_instructions,
            skill_catalog=skill_catalog,
            skill_state=skill_state if skill_state is not None else SkillRuntimeState(),
            persona_instructions=persona_instructions,
            user=user,
            user_id=int(user_id or 0),
            session_id=session_id,
            run_id=run_id,
            has_two_factor=has_two_factor,
            pending_answers=tuple(dict(item) for item in pending_answers),
            model=model,
            event_sink=event_sink,
        )

    def to_tool_context(self) -> ToolContext:
        """转换成工具执行上下文。

        Returns:
            工具可用的上下文；用户对象缺失时 `user` 为 None，工具内部
            的权限过滤会因查不到数据而拒绝，不会误放行。
        """
        return ToolContext(
            user=self.user,
            user_id=self.user_id,
            session_id=self.session_id,
            run_id=self.run_id,
            username=self.username,
            is_superuser=self.is_superuser,
            allowed_nodes=self.allowed_nodes,
            confirm_mode=self.mode,
            has_two_factor=self.has_two_factor,
            model=self.model,
            parent_profile=self,
            skill_state=self.skill_state,
        )


#: 提示词渲染器在 `apps/agent/prompts.py`。
#:
#: 为什么拆出去：前缀缓存要求稳定内容在前、易变值在后。旧模板把
#: `用户: {username}` 放第一行，导致不同用户之间稳定前缀只有 14.5%
#: （实测），缓存几乎不命中。新渲染器按「角色 → 稳定规则 → 会话属性 →
#: 运行时值」排序，工具数等易变值全部后置。


def select_tools(*, mode: str) -> tuple[ToolSpec, ...]:
    """按权限档位挑选可用工具。

    只读档位与计划档位只给只读工具。区别在于**行为约束而非工具集**：
    计划档位的提示词要求"只出方案不执行"，但两者能用同一批只读工具看清
    现状——没有只读工具的计划模式只能凭空猜。

    Args:
        mode: 权限档位。

    Returns:
        可用工具声明。
    """
    from src.apps.agent.tools.modes import policy_for

    # MCP 桥接惰性同步：声明表很小（管理员维护），每 run 一次同步保证
    # 多进程（panel/worker）注册表一致；失败仅告警不阻塞工具挑选。
    try:
        from src.apps.agent.tools.mcp_bridge import sync_mcp_tools

        sync_mcp_tools()
    except Exception as _mcp_sync_error:  # noqa: BLE001
        from src.util.logger import Log

        Log.warning(f"[Agent] MCP 工具桥接同步失败: {_mcp_sync_error}")

    specs = all_tool_specs()
    policy = policy_for(mode)
    if policy.allows_write:
        return specs
    return tuple(spec for spec in specs if spec.risk_level is RiskLevel.READ)


def _permission_denial(spec: ToolSpec, profile: AgentProfile) -> Mapping[str, object] | None:
    """校验工具声明的宿主权限码。

    工具声明里的 `required_permission` 是执行该操作所需的最小权限。此前它
    只被写进声明、从未在任何执行路径上校验，等于权限声明形同虚设——
    插件贡献的工具尤其需要这道检查，否则插件可以在声明里写权限但在宿主
    侧完全不生效。

    Args:
        spec: 工具声明。
        profile: 当前运行画像（含最终用户）。

    Returns:
        拒绝载荷；有权限或无需权限时返回 None。
    """
    if profile.tool_authorizer is not None and not profile.tool_authorizer(spec):
        return {"error": "委托权限已失效或工具超出范围", "tool": spec.name, "denied_by_permission": "delegation"}
    if profile.skill_state.allowed_tool_names is not None and spec.name not in profile.skill_state.allowed_tool_names and spec.name not in SKILL_CONTROL_TOOLS:
        return {"error": "当前技能不允许使用此工具，可先切换技能或取消技能选择", "tool": spec.name, "denied_by_permission": "skill"}
    if spec.owner_user_id is not None and spec.owner_user_id != profile.user_id:
        return {"error": "无权使用此个人工具", "tool": spec.name, "denied_by_permission": "owner"}
    if spec.superuser_only:
        from src.apps.auth.service import is_super_admin_user

        if not profile.user_id or not is_super_admin_user(profile.user_id):
            return {"error": "此操作仅限超级管理员", "tool": spec.name, "denied_by_permission": "super_admin"}
    required = str(spec.required_permission or "").strip()
    if not required:
        return None
    if profile.is_superuser:
        return None
    user = profile.user
    if user is None:
        return {
            "error": f"操作 {spec.name} 需要权限 {required}，但当前运行缺少用户身份",
            "denied_by_permission": required,
            "tool": spec.name,
        }
    from src.apps.core.authz.service import default_authorization_service

    if default_authorization_service.check_user_permission(user, required):
        return None
    return {
        "error": f"当前用户没有执行 {spec.name} 所需的权限（{required}）",
        "denied_by_permission": required,
        "tool": spec.name,
    }


async def _record_denial(
    spec: ToolSpec,
    args: Mapping[str, object],
    context: ToolContext,
    denial: Mapping[str, object],
    *,
    call_id: str = "",
) -> None:
    """记录一次被拒绝的工具调用并返回投影行主键。

    拒绝分两类（无权限 / 档位不允许），都发生在 `execute_tool` 之外，
    因此需要单独补一条投影——否则安全审计看不到"谁尝试了什么但被挡住"。

    Args:
        spec: 工具声明。
        args: 本次参数（脱敏后落库）。
        context: 运行上下文。
        denial: 拒绝载荷，含 `error` 说明。
        call_id: 模型侧调用标识。

    Returns:
        int | None：投影行主键；写入失败时为 None。
    """
    from asgiref.sync import sync_to_async

    def _write() -> int | None:
        """补写一条被拒绝调用的审计投影行。

        Returns:
            int | None: 投影行主键；写入失败时为 None。
        """
        try:
            from src.apps.agent import repositories as repo
            from src.apps.agent.models import ToolCallStatus
            from src.apps.agent.security.sanitizer import sanitize_payload

            sanitized = sanitize_payload(dict(args or {}))
            record = repo.create_tool_call(
                context.run_id,
                tool_name=spec.name,
                operation_id=spec.name,
                args_redacted=sanitized if isinstance(sanitized, dict) else {},
                risk_level=str(spec.risk_level.value),
                source_plugin_id=spec.plugin_id or "host",
                user_id=int(context.user_id or 0),
                session_id=context.session_id,
                call_id=call_id,
                metadata={"category": spec.category},
                status=ToolCallStatus.DENIED,
                error=str(denial.get("error") or "")[:2000],
            )
            return int(record.pk)
        except Exception as error:  # noqa: BLE001 — 审计旁路失败不影响主流程
            Log.warning(f"[Agent] 写拒绝审计失败 {spec.name}: {error}")
            return None

    return await sync_to_async(_write, thread_sensitive=False)()


def _tool_call_entry(
    spec: ToolSpec,
    call_id: str,
    args: Mapping[str, object],
    *,
    status: str,
    result: Mapping[str, object] | None = None,
    error: str = "",
    started_at: str = "",
    finished_at: str = "",
) -> dict[str, object]:
    """组装一条内联工具调用记录。

    结构与前端历史投影（`eventAdapter` 的 `pushToolCall`）和实时 WS 事件
    对齐：`tool_call_id` / `tool_name` / `args` / `result` / `status` /
    `risk_level` / `source_plugin_id`。三处字段名一致，前端才能用同一个
    渲染路径处理"刷新恢复"与"实时增量"。

    `started_at` / `finished_at` 是调用发生的真实时刻：历史投影按
    `started_at` 把卡片放回它被调用的位置（而不是统一排在答案末尾），
    实时流与刷新恢复因此呈现同一份时间线。

    Args:
        spec: 工具声明。
        call_id: 模型侧调用标识。
        args: 调用参数（已脱敏）。
        status: 结果状态（completed / denied / failed / timeout）。
        result: 结果载荷；不传时不写该键。
        error: 错误说明。
        started_at: 调用开始时刻（ISO 8601）；缺省不写。
        finished_at: 调用结束时刻（ISO 8601）；缺省不写。

    Returns:
        dict[str, object]：供消息 `tool_calls` 字段使用的内联记录。
    """
    entry: dict[str, object] = {
        "tool_call_id": call_id,
        "tool_name": spec.name,
        "args": sanitize_payload(dict(args or {})),
        "status": status,
        "risk_level": str(spec.risk_level.value),
        "source_plugin_id": spec.plugin_id or "host",
    }
    if result is not None:
        entry["result"] = sanitize_payload(dict(result))
    if error:
        entry["error"] = sanitize_payload(str(error))
    if started_at:
        entry["started_at"] = started_at
    if finished_at:
        entry["finished_at"] = finished_at
    return entry


async def _record_and_emit_tool_call(
    profile: AgentProfile,
    spec: ToolSpec,
    call_id: str,
    args: Mapping[str, object],
    *,
    status: str,
    result: Mapping[str, object] | None = None,
    error: str = "",
    started_at: str = "",
) -> None:
    """登记一条工具调用并广播对应的实时「结束」事件。

    落库（`record_tool_call`）与实时事件（`emit_tool_event`）必须成对：
    前者供运行结束写进消息、刷新后恢复，后者让前端在调用发生的当下就更新
    卡片状态。放一个函数里保证两者用同一份状态与载荷，不会漂移。

    Args:
        profile: 本次运行的画像（事件出口挂在上面）。
        spec: 工具声明。
        call_id: 模型侧调用标识；前端按它把 started / finished / 落库记录串成一张卡。
        args: 调用参数。
        status: 终态（`ToolCallStatus.*` 常量）。
        result: 结果载荷；不传时不写。
        error: 错误说明。
        started_at: 调用开始时刻；写进落库记录供历史投影定位卡片位置。
    """
    from datetime import datetime as dt_datetime, timezone as dt_timezone

    from src.apps.agent.contracts import EventType

    finished_at = dt_datetime.now(dt_timezone.utc).isoformat()
    profile.record_tool_call(
        _tool_call_entry(
            spec, call_id, args, status=status, result=result, error=error,
            started_at=started_at, finished_at=finished_at,
        ),
    )
    payload: dict[str, object] = {
        "call_id": call_id,
        "tool_name": spec.name,
        "args": sanitize_payload(dict(args or {})),
        "status": status,
        "risk_level": str(spec.risk_level.value),
        "source_plugin_id": spec.plugin_id or "host",
        "run_id": int(profile.run_id) if profile.run_id else None,
    }
    if result is not None:
        payload["result"] = sanitize_payload(dict(result))
    if error:
        payload["error"] = sanitize_payload(error)
    await profile.emit_tool_event(EventType.TOOL_CALL_FINISHED, payload)


def _make_tool_function(spec: ToolSpec):
    """把一个 ToolSpec 包装成 pydantic_ai 可注册的工具函数。

    pydantic_ai 通过函数的类型注解生成参数的 JSON Schema。为了保留工具
    声明里手写的 schema（它是给 LLM 看的权威描述），这里让函数接受单个
    `**kwargs` 并在内部按声明的属性名取值。

    Args:
        spec: 工具声明。

    Returns:
        供 `Agent(tools=[...])` 使用的函数。
    """
    async def _invoke(ctx: RunContext[AgentProfile], **kwargs) -> Mapping[str, object] | ToolReturn | str:
        """执行工具并返回结构化结果。

        门控（审批判定 + 权限）与审计在这里完成，执行本身交给
        `execute_tool`。返回给 LLM 的内容**不含**内部字段（如 tool_call_id），
        只给可读结果，避免模型把内部标识当事实复述。
        """
        from src.apps.agent.models import ToolCallStatus
        from src.apps.agent.tools import approval_flow
        from src.apps.agent.services.tool_feedback import feedback_message, model_feedback

        profile = ctx.deps
        context = profile.to_tool_context()
        if profile.shared_workspace_id and spec.category == "workspace" and not spec.plugin_id:
            context = replace(context, shared_workspace_id=profile.shared_workspace_id)
        call_id = str(getattr(ctx, "tool_call_id", "") or "")

        def feedback(payload, status):
            if status == "success":
                return payload
            receipt = model_feedback(spec.name, payload, status=status, call_id=call_id,
                                     risk=spec.risk_level.value, source=spec.plugin_id or "host")
            return feedback_message(receipt)
        # 实时「开始」事件：工具一被调用就让前端在**调用发生处**插一张
        # 运行中的卡（而不是等运行结束才批量出现）。前端按 `toolCallId`
        # 与随后的 finished 事件原地合并，因此这里的状态是 running。
        # `started_at` 同时写进落库记录，刷新后的历史投影用它把卡片放回
        # 被调用的位置。
        from datetime import datetime as dt_datetime, timezone as dt_timezone

        from src.apps.agent.contracts import EventType

        started_at = dt_datetime.now(dt_timezone.utc).isoformat()
        await profile.emit_tool_event(EventType.TOOL_CALL_STARTED, {
            "call_id": call_id,
            "tool_name": spec.name,
            "args": sanitize_payload(dict(kwargs or {})),
            "status": "running",
            "risk_level": str(spec.risk_level.value),
            "source_plugin_id": spec.plugin_id or "host",
            "run_id": int(profile.run_id) if profile.run_id else None,
        })
        # 门控与执行的主体。抽成嵌套函数是为了让调用点用 try/except 兜住
        # **未捕获异常**：started 事件已在上面发出，若主体直接上抛（权限
        # 查询、审批流程、执行委托等任何环节崩溃），终态事件就丢了，前端
        # 卡片永远停在 running。
        async def _execute_gated() -> Mapping[str, object] | ToolReturn | str:
            """执行门控与工具的完整主体，返回给模型的结构化结果。"""
            # 权限先于审批判定：没有权限的操作不该弹审批框让用户白点一次。
            # `required_permission` 是工具声明里的宿主权限码，插件贡献的工具
            # 尤其需要它——否则插件声明的权限边界形同虚设。
            #
            # 必须走 sync_to_async：_invoke 在事件循环里跑，而权限校验要查 ORM。
            # 直接在异步上下文里调同步 ORM 会抛 SynchronousOnlyOperation。
            denied = await sync_to_async(
                _permission_denial, thread_sensitive=False,
            )(spec, profile)
            if denied is not None:
                # 权限拒绝也要落审计：只记成功/失败会把"被拒绝的尝试"整段抹掉，
                # 而那恰恰是安全排查最需要的信息。
                await _record_denial(spec, kwargs, context, denied, call_id=call_id)
                await _record_and_emit_tool_call(
                    profile, spec, call_id, kwargs,
                    status=ToolCallStatus.DENIED,
                    result=denied, error=str(denied.get("error") or ""),
                    started_at=started_at,
                )
                return feedback(denied, ToolCallStatus.DENIED)

            if profile.run_id and profile.session_id:
                from src.apps.agent.services.workflow import pending_instructions

                if await pending_instructions(profile.run_id, profile.steering_seq).aexists():
                    reason = "用户已调整任务，本次工具未执行。请结束当前步骤，等待新指令。"
                    await _record_and_emit_tool_call(
                        profile, spec, call_id, kwargs, status=ToolCallStatus.CANCELLED,
                        error=reason, started_at=started_at,
                    )
                    return {"interrupted": True, "message": templates.TEXT["steering"]}

            try:
                decision = decide_for_mode(
                    spec, mode=profile.mode, has_two_factor=profile.has_two_factor,
                )
            except PermissionError as error:
                payload = {"error": str(error), "failure_code": "two_factor_required"}
                await _record_denial(spec, kwargs, context, payload, call_id=call_id)
                await _record_and_emit_tool_call(
                    profile, spec, call_id, kwargs, status=ToolCallStatus.DENIED,
                    result=payload, error=str(error), started_at=started_at,
                )
                return feedback(payload, ToolCallStatus.DENIED)
            if not decision.allowed:
                # 档位不允许：直接拒绝，**不弹审批框**。
                # 反序（先审批再告知不许）会让用户白点一次确认。
                await _record_denial(
                    spec, kwargs, context,
                    {"error": decision.reason, "denied_by_mode": profile.mode},
                    call_id=call_id,
                )
                payload = {
                    "error": decision.reason,
                    "denied_by_mode": profile.mode,
                    "tool": spec.name,
                    "risk_level": str(spec.risk_level.value),
                }
                await _record_and_emit_tool_call(
                    profile, spec, call_id, kwargs,
                    status=ToolCallStatus.DENIED,
                    result=payload, error=str(decision.reason or ""),
                    started_at=started_at,
                )
                return feedback(payload, ToolCallStatus.DENIED)

            approval_record = None
            if decision.requires_approval:
                from src.apps.agent.tools.gate import ToolArgumentError, reject_arguments, validate_arguments

                try:
                    validate_arguments(spec, kwargs)
                except ToolArgumentError as error:
                    result = await reject_arguments(spec, kwargs, context, error, call_id=call_id)
                    await _record_and_emit_tool_call(
                        profile, spec, call_id, kwargs, status=ToolCallStatus.FAILED,
                        result=result.payload, error=str(error), started_at=started_at,
                    )
                    return feedback(result.payload, ToolCallStatus.FAILED)
                # 会话记忆：用户在审批卡上选择"本会话内允许"后，同一工具+同一
                # 参数的后续调用不再弹框。系统级操作不适用（见 has_approval）。
                remembered = await sync_to_async(
                    approval_flow.has_approval, thread_sensitive=False,
                )(spec, kwargs, context)
                if remembered:
                    Log.info(f"[Agent] 工具会话记忆命中，跳过审批 tool={spec.name}")
                else:
                    # 挂起：创建审批后立即返回"待审批"，本轮正常结束。
                    # 审批**无限等待**（对齐 coding agent 的权限确认——不因
                    # 用户离开而失败）；批准后由 `services/approval_resume.py`
                    # 续跑，把真实结果喂回模型。
                    outcome = await approval_flow.request_approval(
                        spec,
                        kwargs,
                        context,
                        requires_two_factor=decision.requires_two_factor,
                        call_id=call_id,
                    )
                    if outcome.approved:
                        approval_record = await sync_to_async(
                            approval_flow.load_approved_record,
                            thread_sensitive=False,
                        )(outcome.approval_id)
                        if approval_record is None:
                            payload = {"error": "审批记录不可用，已拒绝执行", "failure_code": "approval_unavailable"}
                            await _record_and_emit_tool_call(
                                profile, spec, call_id, kwargs, status=ToolCallStatus.DENIED, result=payload,
                                error=payload["error"], started_at=started_at,
                            )
                            return feedback(payload, ToolCallStatus.DENIED)
                    else:
                        payload = approval_flow.approval_outcome_payload(outcome, spec)
                        # 待审批不是拒绝：工具卡显示"等待确认"，运行可以收尾。
                        await _record_and_emit_tool_call(
                            profile, spec, call_id, kwargs,
                            status=ToolCallStatus.WAITING_APPROVAL,
                            error="",
                            started_at=started_at,
                        )
                        return feedback(payload, ToolCallStatus.WAITING_APPROVAL)

            result = await execute_tool(
                spec, kwargs, context,
                approval_record=approval_record,
                call_id=call_id,
                tool_call_id=(
                    int(approval_record.tool_call_id)
                    if approval_record is not None and approval_record.tool_call_id
                    else None
                ),
            )
            payload = dict(result.payload)
            # 只读工具的结果直接给模型；失败要带出错误文本，不能静默返回空。
            if result.outcome.value != "success":
                payload.setdefault("error", "工具执行失败")
            await _record_and_emit_tool_call(
                profile, spec, call_id, kwargs,
                # ToolCallStatus 是字符串常量类（非 Enum），取值直接用常量本身；
                # 误加 .value 会在每次工具执行后抛 AttributeError，导致工具结果
                # 无法回传模型，表现为"调了工具却没查到"。
                status=ToolCallStatus.COMPLETED
                if result.outcome.value == "success"
                else (
                    ToolCallStatus.DENIED if result.outcome.value == "denied"
                    else (
                        ToolCallStatus.TIMEOUT if result.outcome.value == "timeout"
                        else ToolCallStatus.FAILED
                    )
                ),
                result=payload,
                error=str(payload.get("error") or ""),
                started_at=started_at,
            )
            if (result.outcome.value == "success" and "workspace_render" in profile.tool_catalog
                    and spec.name in {"workspace_create", "workspace_edit", "workspace_replace", "workspace_python"}):
                target = kwargs.get("output" if spec.name == "workspace_python" else "path")
                if isinstance(target, str) and target.lower().endswith(
                    (".html", ".htm", ".pdf", ".pptx", ".docx", ".odp", ".odt")
                ):
                    profile.discovered_tools.add("workspace_render")
            if context.model_images and result.outcome.value == "success":
                return ToolReturn(return_value=payload, content=[
                    BinaryContent(data=data, media_type=mime) for mime, data in context.model_images
                ])
            return feedback(payload, result.outcome.value)

        try:
            return await _execute_gated()
        except Exception as error:
            # 异常兜底：主体未捕获异常时补发一条 failed 终态事件，再把
            # **原始异常重抛**——不改主链路的错误语义，只是不让前端丢终态。
            # emit_tool_event 自身吞掉出口故障，这里不会二次爆炸。
            await _record_and_emit_tool_call(
                profile, spec, call_id, kwargs,
                status=ToolCallStatus.FAILED,
                error=str(error),
                started_at=started_at,
            )
            raise

    _invoke.__name__ = spec.name
    _invoke.__doc__ = spec.model_description
    return _invoke


def _prepare_tool_definition(spec: ToolSpec, deferred: set[str] | None = None):
    """每次模型请求按当前技能选择准备可见工具。"""
    async def prepare(
        ctx: RunContext[AgentProfile], tool_definition: ToolDefinition,
    ) -> ToolDefinition | None:
        """动态收窄技能工具，不改变账号原有授权。"""
        selected = ctx.deps.skill_state.allowed_tool_names
        if selected is not None and spec.name not in selected and spec.name not in SKILL_CONTROL_TOOLS:
            return None
        if selected is None and deferred and spec.name in deferred and spec.name not in ctx.deps.discovered_tools:
            return None
        tool_definition.parameters_json_schema = deepcopy(dict(spec.parameters_schema))
        return tool_definition

    return prepare


def _register_tools(agent: Agent, specs: Sequence[ToolSpec]) -> bool:
    """把工具注册到 Agent。

    Args:
        agent: 目标 Agent。
        specs: 要注册的工具。
    """
    deferred = {
        spec.name for spec in specs if spec.handler is not None and (
            spec.plugin_id or spec.owner_user_id is not None or spec.name == "present_ui"
            or spec.category in {"docker", "host_panel", "file", "workspace", "power", "dev", "mcp", "maintenance"}
        )
    }
    if deferred and not any(spec.name == "search_tools" for spec in specs):
        @agent.tool(description=templates.TEXT["search_tools"])
        async def search_tools(ctx: RunContext[AgentProfile], query: str = "", page: int = 1) -> dict[str, object]:
            selected = ctx.deps.skill_state.allowed_tool_names
            terms = query.casefold().split()
            matches = []
            for item in specs:
                if item.handler is None or (selected is not None and item.name not in selected
                                            and item.name not in SKILL_CONTROL_TOOLS):
                    continue
                haystack = f"{item.name} {item.category} {item.description} {item.model_description}".casefold()
                if all(term in haystack for term in terms):
                    matches.append(item)
            matches.sort(key=lambda item: (item.name.casefold() != query.strip().casefold(), item.name))
            offset = (max(1, page) - 1) * 10
            rows = matches[offset:offset + 10]
            ctx.deps.discovered_tools.update(item.name for item in rows)
            return {
                "tools": [{"name": item.name, "category": item.category, "description": item.model_description,
                           "risk": item.risk_level.value} for item in rows],
                "total": len(matches), "next_page": max(1, page) + 1 if offset + 10 < len(matches) else None,
            }
    else:
        deferred.clear()

    for spec in specs:
        if spec.handler is None:
            Log.warning(f"[Agent] 工具 {spec.name} 没有执行函数，跳过注册")
            continue
        # 发送前自检：上游端点只按数组下标报错（`tools.44`），原样透传
        # 用户根本无法定位是哪个工具。这里用名字把问题钉死。
        schema = spec.parameters_schema
        if not isinstance(schema, dict) or schema.get("type") != "object":
            raise ValueError(
                f"工具 {spec.name} 的 parameters_schema 不是 type: object 的 "
                f"JSON Schema（实际为 {type(schema).__name__}），上游会以 400 拒绝；"
                "请修正该工具的声明",
            )
        # 用 `agent.tool` 而不是 `tool_plain`：门控需要 `RunContext` 拿画像
        # （确认模式、二次验证状态、可见节点）。`tool_plain` 会直接报
        # "RunContext annotations can only be used with tools that take context"。
        agent.tool(_make_tool_function(spec), prepare=_prepare_tool_definition(spec, deferred))
    return bool(deferred)


def build_agent(
    model: Any,
    profile: AgentProfile,
    *,
    role_prompt: str = "",
    allowed_tool_names: Sequence[str] | None = None,
) -> tuple[Agent[AgentProfile, str], AgentProfile]:
    """构建一个带工具的 Agent。

    Args:
        model: 已由网关构建并套好横切能力的模型对象。
        profile: 用户画像，含权限档位，供提示词渲染与工具门控使用。
        role_prompt: 角色提示词（子代理用）。**只改变视角，不改变权限**：权限仍由
            `profile.mode` 与工具声明决定。
        allowed_tool_names: 允许注册的工具名子集；None 表示按档位给全部。用于把子代理限制在
            角色允许的分类内（`subagents.allowed_tools_for` 的结果）。

    Returns:
        Agent 与**应当传给 `run_stream(deps=...)` 的画像**。第二个返回值
        带上了构建期才知道的输入（工具数、角色提示词），调用方必须用它
        而不是原始 profile——否则渲染出的提示词会缺这两项。
    """
    specs = select_tools(mode=profile.mode)
    specs = tuple(spec for spec in specs if spec.owner_user_id is None or spec.owner_user_id == profile.user_id)
    if not profile.is_superuser:
        specs = tuple(spec for spec in specs if not spec.superuser_only)
    if profile.tool_catalog is not None:
        specs=tuple(spec for spec in specs if spec.name in profile.tool_catalog)
    if allowed_tool_names is not None:
        allowed = set(str(item) for item in allowed_tool_names)
        specs = tuple(spec for spec in specs if spec.name in allowed)
    from pydantic_ai.capabilities.process_history import ProcessHistory
    from src.apps.agent.services.live_history import fold_tool_history

    agent = Agent(
        capabilities=[ProcessHistory(fold_tool_history)],
        model=model,
        deps_type=AgentProfile,
        output_type=str,
        system_prompt="",  # 实际提示词在 dynamic_instructions 里渲染
    )
    discovery_enabled = _register_tools(agent, specs)
    profile = replace(profile, tool_catalog=tuple(spec.name for spec in specs if spec.handler is not None),
                      discovery_enabled=discovery_enabled, discovered_tools=set())
    tool_count = len([spec for spec in specs if spec.handler is not None])
    # 工具数与角色提示词写进画像：渲染器从画像读，不再闭包捕获——
    # 闭包捕获会让同一 Agent 多次复用时拿到旧值，也妨碍缓存前缀稳定。
    rendered = _profile_with_render_inputs(profile, tool_count=tool_count, role_prompt=role_prompt)

    @agent.instructions
    async def dynamic_instructions(ctx: RunContext[AgentProfile]) -> str:
        """按用户画像渲染系统提示词。

        做成动态指令而不是静态字符串：同一进程会服务多个用户，
        提示词必须按当次运行的画像渲染，不能复用上一个用户的上下文。

        分段顺序见 `apps/agent/prompts.py`：稳定规则在前、运行时值在后，
        这是前缀缓存能命中的前提。
        """
        return render_system_prompt(ctx.deps)

    return agent, rendered


def _profile_with_render_inputs(
    profile: AgentProfile,
    *,
    tool_count: int,
    role_prompt: str,
) -> AgentProfile:
    """把渲染所需但来自构建期的输入并进画像。

    Args:
        profile: 原始画像。
        tool_count: 本次注册的工具数。
        role_prompt: 角色提示词（子代理用）。

    Returns:
        带渲染输入的画像；用于替换 `run_stream(..., deps=...)` 的取值。
    """
    return replace(profile, tool_count=tool_count, role_prompt=role_prompt)


def build_plan_agent(model: Any, profile: AgentProfile) -> Agent[AgentProfile, str]:
    """构建计划模式 Agent（只给只读工具，只出方案）。

    Args:
        model: 模型对象。
        profile: 用户画像；档位会被强制为 `plan`。

    Returns:
        计划模式 Agent 与应传给 `run_stream(deps=...)` 的画像。
    """
    return build_agent(model, replace(profile, mode=PermissionMode.PLAN))


def build_agent_for_mode(
    mode: str,
    model: Any,
    profile: AgentProfile,
) -> tuple[Agent[AgentProfile, str], AgentProfile]:
    """按会话模式选择 Agent。

    Args:
        mode: build / plan。
        model: 模型对象。
        profile: 用户画像。

    Returns:
        对应模式的 Agent 与应传给 `run_stream(deps=...)` 的画像。
    """
    if str(mode or "").strip() == "plan":
        return build_plan_agent(model, profile)
    return build_agent(model, profile)


__all__ = [
    "AgentProfile",
    "build_agent",
    "build_agent_for_mode",
    "build_plan_agent",
    "select_tools",
]
