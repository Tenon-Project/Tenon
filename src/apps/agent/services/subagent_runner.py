"""子代理的创建、运行与收割。

一次委派的生命周期：
1. `spawn` 建子代理记录（AgentSubagent）+ 独立子会话（AgentSession）
2. 用角色提示词 + 收紧后的工具集构建 Agent，跑委派任务
3. 结果摘要写回记录；父代理用 `wait_subagent` 收割

为什么子代理要有**独立会话**：子代理的消息、事件、工具调用都落它自己的
session，父会话的时间线不被污染。父代理只看到最终摘要——把子代理的全部
中间过程塞回父上下文，正是"用子代理省上下文"这件事的反面。

并发约束（来自调研中四个实现的共同参数）：
- 单次最多并行 8 个（pi 的 MAX_PARALLEL_TASKS）
- 同一会话的子代理按可用执行位排队
- `wait` 的超时下限 5 秒（Codex：`MIN_WAIT_TIMEOUT_MS`，防止紧轮询烧 CPU）

结果截断 50KB（pi 的 PER_TASK_OUTPUT_CAP）：子代理输出超长会让"省上下文"
变成"换个大上下文"。
"""
from __future__ import annotations

import asyncio
from contextvars import Context
from dataclasses import dataclass, replace
from hashlib import sha256

from asgiref.sync import sync_to_async
from django.db import OperationalError, transaction
from django.db.models import F
from django.utils import timezone
from weakref import WeakValueDictionary

from pydantic_ai.usage import UsageLimits

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage, AgentSubagent, RunStatus, SubagentStatus
from src.apps.agent.security.sanitizer import sanitize_text
from src.apps.agent.subagents import (
    SubagentSpec,
    allowed_tools_for,
    BUILTIN_ROLES,
)
from src.util.logger import Log


#: 单次委派的并行上限。
MAX_PARALLEL_SUBAGENTS = 8

#: 单个会话可同时执行的子任务数。
MAX_RUNNING_SUBAGENTS = 4

#: wait 的超时下限（秒）：低于它说明调用方在做紧轮询。
MIN_WAIT_SECONDS = 5.0

#: wait 的默认与最大超时（秒）。
DEFAULT_WAIT_SECONDS = 300.0
MAX_WAIT_SECONDS = 3600.0

#: 单个子代理的结果摘要上限（字符）。
MAX_RESULT_CHARS = 50_000

#: 进程内在跑的子代理任务表：subagent_id → asyncio.Task。
_running: dict[int, asyncio.Task] = {}


@dataclass(frozen=True)
class SpawnOutcome:
    """一次 spawn 的结果。

    Attributes:
        subagent_id: 子代理记录主键。
        status: `completed`（阻塞模式且已出结果）或 `running`（后台模式）。
        result: 结果摘要；后台模式为空串。
    """

    subagent_id: int
    status: str
    result: str = ""


def spawn_sync(
    user,
    parent_session_id: int,
    parent_run_id: int | None,
    *,
    role_key: str,
    task: str,
    parent_profile,
    model,
    budget_tokens: int = 0,
    workspace: str = "private",
) -> int:
    """创建子代理记录（同步，供线程池调用）。

    Args:
        user: 父会话所属用户对象（子会话与子代理记录都归属它）。
        parent_session_id: 父会话主键。
        parent_run_id: 父运行主键；可为 None（用户直接发起的委派）。
        role_key: 角色标识。
        task: 委派任务。
        parent_profile: 父代理画像（决定权限上限）。
        model: 已构建的模型对象（子代理复用父的模型配置，权限不受影响）。
        budget_tokens: 子代理 token 上限。

    Returns:
        int：子代理记录主键。

    Raises:
        ValueError: 任务描述为空或角色未知时抛出。
        PermissionError: 父会话或运行无权访问。
    """
    spec = SubagentSpec(
        role_key=str(role_key or "general"),
        task=str(task or ""),
        budget_tokens=max(0, int(budget_tokens)),
    )
    from src.apps.agent.services.configuration import execution_profile
    from src.apps.agent.subagents import SubagentRole
    from src.apps.agent.tools.workspace import WORKSPACE_TOOLS

    if workspace not in ("private", "shared_read", "shared_write"):
        raise ValueError("工作区共享方式无效")

    configured=execution_profile(user,spec.role_key)
    role = BUILTIN_ROLES.get(str(configured["role_key"])) or SubagentRole(
        key=str(configured["role_key"]), display_name=str(configured["name"]),
        prompt=str(configured["system_prompt"]), max_risk_level="write",
        description=str(configured["description"]),
    )
    allowed_names = allowed_tools_for(role, parent_mode=parent_profile.mode)
    if configured["tool_mode"]=="custom": allowed_names=tuple(name for name in allowed_names if name in configured["allowed_tools"])
    if parent_profile.tool_catalog is not None: allowed_names=tuple(name for name in allowed_names if name in parent_profile.tool_catalog)
    if parent_profile.skill_state.allowed_tool_names is not None:
        allowed_names = tuple(name for name in allowed_names if name in parent_profile.skill_state.allowed_tool_names)

    from src.apps.agent.models import AgentSession

    if workspace != "private":
        excluded = {
            tool.name for tool in WORKSPACE_TOOLS
            if tool.name == "workspace_share" or workspace == "shared_read" and tool.risk_level.value != "read"
        }
        allowed_names = tuple(name for name in allowed_names if name not in excluded)

    with transaction.atomic():
        parent = AgentSession.objects.select_for_update().filter(pk=parent_session_id, user=user, state="open").first()
        if parent is None:
            raise PermissionError("父会话不存在或无权访问")
        if parent_run_id is not None and not parent.runs.filter(pk=parent_run_id).exists():
            raise PermissionError("运行不属于当前会话")

        # 子代理有自己的会话：它的全部轨迹落在那里，父会话时间线不被污染。
        child_session = repo.create_session(
            user,
            title=f"[子代理:{role.display_name}] {spec.task[:40]}",
            mode="build",
        )
        record = AgentSubagent.objects.create(
            parent_run_id=parent_run_id,
            parent_session_id=parent_session_id,
            child_session=child_session,
            role_key=role.key,
            role_prompt=str(configured["system_prompt"]),
            task=spec.task,
            status=SubagentStatus.PENDING,
            budget_tokens=spec.budget_tokens,
            metadata={
                "profile":{"provider_key":configured["provider_key"],"model_name":configured["model_name"],"thinking_mode":configured["thinking_mode"],"inject_instructions":configured["inject_instructions"],"version":configured["version"]},
                "allowed_tools": list(allowed_names),
                "parent_mode": parent_profile.mode,
                "workspace": workspace,
            },
        )
    Log.info(
        f"[Agent] 子代理已创建 id={record.pk} role={role.key} "
        f"child_session={child_session.pk} tools={len(allowed_names)}"
    )
    return int(record.pk)


#: Agent 构建函数的引用点。默认延迟导入真实实现；
#: 测试通过替换它来注入假 Agent（不替换则行为与直接导入一致）。
build_agent_ref = None


def _builder():
    """取当前生效的 Agent 构建函数。"""
    if build_agent_ref is not None:
        return build_agent_ref
    from src.apps.agent.agents import build_agent

    return build_agent


_slots: WeakValueDictionary[tuple[asyncio.AbstractEventLoop, int], asyncio.Semaphore] = WeakValueDictionary()


async def run_subagent(subagent_id: int, *, model, parent_profile) -> None:
    record = await _load_record(subagent_id)
    if record is None or record.status != SubagentStatus.PENDING:
        return
    key = (asyncio.get_running_loop(), record.parent_session_id)
    slots = _slots.setdefault(key, asyncio.Semaphore(MAX_RUNNING_SUBAGENTS))
    try:
        async with slots:
            await _execute_subagent(subagent_id, model=model, parent_profile=parent_profile)
    except asyncio.CancelledError:
        await _finish(subagent_id, SubagentStatus.CANCELLED, "")
        raise
    except Exception as error:
        await _finish(subagent_id, SubagentStatus.FAILED, "", error=str(error))


async def _execute_subagent(subagent_id: int, *, model, parent_profile) -> None:
    """执行一个子代理任务并把结果写回记录。

    Args:
        subagent_id: 子代理记录主键。
        model: 模型对象。
        parent_profile: 父代理画像（权限上限的来源）。

    Notes:
        失败不向上抛：子代理失败要落到记录里让父代理收割时看到，而不是炸掉
        父代理的整次运行。
    """
    from src.apps.agent.agents import AgentProfile

    record = await _load_record(subagent_id)
    if record is None:
        return
    child_session_id = record.child_session_id

    if not await checkpoint_io(_claim, record):
        return

    allowed_names = tuple(
        str(item) for item in (record.metadata or {}).get("allowed_tools", ())
    )
    cursor = 0
    try:
        # 子代理复用父代理的模型与权限上限，但角色提示词与工具集是自己的。
        # 模型对象必须由调用方传入：子代理与父代理共用同一供应商配置，
        # 自己再解析一次会引入"父用 A、子用 B"的口径漂移。
        if model is None:
            raise ValueError("子代理运行缺少模型对象（调用方必须传入）")
        window = parent_profile.context_window if isinstance(parent_profile, AgentProfile) else 0
        configured=record.metadata.get("profile",{})
        if configured.get("provider_key"):
            from src.apps.agent.llm import resolve_model
            from src.apps.agent.services.model_access import ensure_model_allowed

            # 子代理覆盖模型同样要走授权校验：配置快照里的供应商不能
            # 绕过当前用户在主对话里本就无法使用的模型。
            await asyncio.to_thread(
                ensure_model_allowed,
                int(parent_profile.user_id or 0),
                str(configured["provider_key"]),
                str(configured.get("model_name") or ""),
            )
            resolved=await asyncio.to_thread(resolve_model,str(configured["provider_key"]),str(configured["model_name"]),purpose="subagent",options={"thinking_mode":str(configured["thinking_mode"])})
            window = resolved.context_window
            model = resolved.model
        instructions=parent_profile.configuration_instructions if configured.get("inject_instructions",True) else ""
        from src.apps.agent.tools.modes import PermissionMode
        from src.apps.agent.tools.registry import find_tool
        from src.apps.agent.tools.base import RiskLevel

        effective_mode = parent_profile.mode
        if effective_mode in PermissionMode.WRITE_ALLOWED and not any(
            (registered := find_tool(name)) and registered.spec.risk_level != RiskLevel.READ
            for name in allowed_names
        ):
            effective_mode = PermissionMode.READ_ONLY
        profile = AgentProfile.of(
            tool_catalog=parent_profile.tool_catalog,
            configuration_instructions=instructions,
            username=parent_profile.username,
            language=parent_profile.language,
            persona_instructions=parent_profile.persona_instructions,
            is_superuser=parent_profile.is_superuser,
            mode=effective_mode,
            allowed_nodes=parent_profile.allowed_nodes,
            user=parent_profile.user,
            user_id=parent_profile.user_id,
            session_id=child_session_id,
            has_two_factor=False,  # 子代理不持有二次验证状态：系统级操作必拒
            model=model,
        )
        def authorize(tool):
            if not _active_child(record.pk, parent_profile.user_id).exists():
                return False
            if _corrections(record, cursor).exists():
                return False
            parent_check = parent_profile.tool_authorizer if isinstance(parent_profile, AgentProfile) else None
            return parent_check is None or parent_check(tool)

        shared = record.metadata.get("workspace", "private") != "private"
        profile = replace(profile, tool_authorizer=authorize, context_window=window,
                          shared_workspace_id=record.parent_session_id if shared else None)
        # `_builder()` 返回 (agent, profile)：后者带上构建期输入（工具数、
        # 角色提示词）。必须用它作为 deps，否则子代理的提示词缺角色段。
        agent, profile = _builder()(
            model,
            profile,
            role_prompt=record.role_prompt,
            allowed_tool_names=allowed_names,
        )
        # 子代理的 token 消耗必须记到它自己的子会话上（`purpose="subagent"`）：
        # 否则子代理的开销会算到父会话头上，或者因缺归属（user_id 为 NULL）
        # 在按用户过滤的用量页里完全查不到。
        from src.apps.agent.services.usage import usage_context

        with usage_context(
            user_id=int(parent_profile.user_id or 0) or None,
            session_id=int(child_session_id) if child_session_id else None,
            purpose="subagent",
        ):
            usage = None
            history = []
            prompt = record.task
            while True:
                if not await _active_child(record.pk, parent_profile.user_id).aexists():
                    await _finish(record.pk, SubagentStatus.CANCELLED, "")
                    return
                changes = [item async for item in _corrections(record, cursor)]
                if changes:
                    cursor = changes[-1].seq
                    prompt = "\n\n".join([prompt, *(item.content_redacted for item in changes)]).strip()
                    profile = replace(profile, steering_seq=cursor)
                options = {"message_history": history, "usage": usage} if history else {}
                result = await agent.run(
                    prompt, deps=profile, **options,
                    usage_limits=UsageLimits(total_tokens_limit=record.budget_tokens or None),
                )
                text = sanitize_text(str(result.output or ""))
                if await checkpoint_io(_complete_or_continue, record, cursor, text, profile.tool_call_log):
                    return
                usage = result.usage
                history = result.all_messages()
                prompt = ""
    except asyncio.CancelledError:
        Log.info(f"[Agent] 子代理被中断 id={subagent_id}")
        raise
    except Exception as error:  # noqa: BLE001 - 失败要落记录而不是炸父代理
        Log.error(f"[Agent] 子代理失败 id={subagent_id}: {sanitize_text(str(error))}")
        await _finish(
            record.pk, SubagentStatus.FAILED, "",
            error=str(error),
        )


async def _load_record(subagent_id: int) -> AgentSubagent | None:
    """加载子代理记录。"""
    return await checkpoint_io(
        AgentSubagent.objects.select_related("parent_session").filter(pk=subagent_id).first,
    )


async def checkpoint_io(operation, *args):
    for delay in (0.01, 0.03, 0.1, None):
        try:
            return await sync_to_async(operation)(*args)
        except OperationalError as error:
            if delay is None or "locked" not in str(error).lower():
                raise
            await asyncio.sleep(delay)


@transaction.atomic
def _claim(record):
    if not AgentSubagent.objects.filter(pk=record.pk, status=SubagentStatus.PENDING).update(
        status=SubagentStatus.RUNNING, version=F("version") + 1, updated_at=timezone.now(),
    ):
        return False
    repo.append_message(record.child_session_id, role="user", content=record.task)
    return True


def _active_child(child_id, user_id):
    return AgentSubagent.objects.filter(
        pk=child_id, status=SubagentStatus.RUNNING, parent_session__user_id=user_id,
        parent_session__state="open", child_session__state="open", child_session__user_id=user_id,
    ).exclude(parent_run__status__in=(RunStatus.CANCELLED, RunStatus.FAILED))


def _corrections(record, cursor):
    return AgentMessage.objects.filter(
        session_id=record.child_session_id, role="user", metadata__child_steer=True, seq__gt=cursor,
    ).order_by("seq")


@transaction.atomic
def steer_child(child_id, user_id, session_id, *, content, request_id):
    record = AgentSubagent.objects.select_for_update().filter(
        pk=child_id, parent_session_id=session_id, parent_session__user_id=user_id,
        parent_session__state="open", child_session__user_id=user_id, child_session__state="open",
    ).first()
    if not record:
        raise PermissionError("子代理不存在或无权访问")
    text = sanitize_text(content.strip())
    if not text or not request_id.strip():
        raise ValueError("指令和请求编号不能为空")
    key = "child:" + sha256(f"{child_id}:{request_id}".encode()).hexdigest()
    message = AgentMessage.objects.filter(session_id=record.child_session_id, idempotency_key=key).first()
    if message:
        if message.content_redacted != text:
            raise repo.VersionConflict("请求编号已用于另一条指令")
    else:
        if record.status not in (SubagentStatus.PENDING, SubagentStatus.RUNNING):
            raise repo.VersionConflict("子代理已结束")
        message = repo.append_message(record.child_session_id, role="user", content=text,
                                      idempotency_key=key, metadata={"child_steer": True})
    return {"subagent_id": child_id, "seq": message.seq}


@transaction.atomic
def _complete_or_continue(record, cursor, text, calls):
    current = AgentSubagent.objects.select_for_update().filter(pk=record.pk).first()
    if not current or current.status != SubagentStatus.RUNNING:
        return True
    if _corrections(current, cursor).exists():
        return False
    if not _active_child(current.pk, record.parent_session.user_id).exists():
        current.status = SubagentStatus.CANCELLED
    else:
        current.status = SubagentStatus.COMPLETED
        current.result_redacted = text[:MAX_RESULT_CHARS]
        repo.append_message(current.child_session_id, role="assistant", content=text, tool_calls=calls)
    current.version += 1
    current.save(update_fields=["status", "result_redacted", "version", "updated_at"])
    return True


async def _finish(
    subagent_id: int,
    status: str,
    result: str,
    *,
    error: str = "",
) -> None:
    """写终态。**不允许抛错**。

    为什么必须吞掉异常：本函数在 `run_subagent` 的 except 分支里被调用。
    若它自己失败（DB 抖动、连接断），外层 except 已被消费，记录就会永远
    停在 RUNNING——而 `_running` 表已被 done_callback 清掉，之后
    `wait_subagent` 走到"没有本地任务"分支返回 RUNNING，父代理永远等不到
    终态。因此这里失败时降级重试一次，再失败只记日志（记录停在 RUNNING
    由 `reclaim_stale_runs` 类任务兜底，但至少父代理不会静默卡死）。

    Args:
        subagent_id: 子代理主键。
        status: 目标终态。
        result: 结果摘要（会按 `MAX_RESULT_CHARS` 截断）。
        error: 错误信息。
    """
    payload = {
        "status": status,
        "result_redacted": str(result or "")[:MAX_RESULT_CHARS],
        "error_message": sanitize_text(str(error or "")),
    }

    def _update():
        """执行更新，返回受影响行数。"""
        return AgentSubagent.objects.filter(
            pk=subagent_id, status__in=(SubagentStatus.RUNNING, SubagentStatus.PENDING),
        ).update(**payload, version=F("version") + 1, updated_at=timezone.now())

    for attempt in range(2):
        try:
            updated = await asyncio.to_thread(_update)
            if updated:
                return
            # 行不存在：记录已被删除，无需重试。
            Log.warning(f"[Agent] 子代理记录不存在 id={subagent_id}，无法写终态")
            return
        except Exception as exc:  # noqa: BLE001 - 写终态失败不能向上抛
            Log.warning(
                f"[Agent] 子代理终态写入失败 id={subagent_id} "
                f"第 {attempt + 1} 次: {exc}"
            )
    Log.error(
        f"[Agent] 子代理终态写入连续失败 id={subagent_id} status={status}："
        "记录可能停在 RUNNING，需由回收任务收敛"
    )


async def spawn_and_wait(
    user,
    parent_session_id: int,
    parent_run_id: int | None,
    *,
    role_key: str,
    task: str,
    parent_profile,
    model,
    budget_tokens: int = 0,
    workspace: str = "private",
) -> SpawnOutcome:
    """创建并阻塞等待子代理完成。

    Args:
        user: 父会话所属用户。
        parent_session_id: 父会话主键。
        parent_run_id: 父运行主键。
        role_key / task / budget_tokens: 委派参数。
        parent_profile: 父画像。
        model: 模型对象。

    Returns:
        SpawnOutcome：含最终结果摘要。
    """
    subagent_id = await asyncio.to_thread(
        spawn_sync,
        user,
        parent_session_id,
        parent_run_id,
        role_key=role_key,
        task=task,
        parent_profile=parent_profile,
        model=model,
        budget_tokens=budget_tokens, workspace=workspace,
    )
    task_handle = Context().run(
        asyncio.create_task, run_subagent(subagent_id, model=model, parent_profile=parent_profile),
    )
    _running[subagent_id] = task_handle
    task_handle.add_done_callback(lambda _t: _running.pop(subagent_id, None))
    try:
        await task_handle
    except asyncio.CancelledError:
        if asyncio.current_task().cancelling():
            raise
    record = await _load_record(subagent_id)
    status = record.status if record else SubagentStatus.FAILED
    result = record.result_redacted if record else ""
    return SpawnOutcome(subagent_id=subagent_id, status=status, result=result)


async def spawn_background(
    user,
    parent_session_id: int,
    parent_run_id: int | None,
    *,
    role_key: str,
    task: str,
    parent_profile,
    model,
    budget_tokens: int = 0,
    workspace: str = "private",
) -> SpawnOutcome:
    """创建并后台执行。

    Returns:
        SpawnOutcome：status=`running`，结果为空；用 `wait_subagent` 收割。
    """
    subagent_id = await asyncio.to_thread(
        spawn_sync,
        user,
        parent_session_id,
        parent_run_id,
        role_key=role_key,
        task=task,
        parent_profile=parent_profile,
        model=model,
        budget_tokens=budget_tokens, workspace=workspace,
    )
    task_handle = Context().run(
        asyncio.create_task, run_subagent(subagent_id, model=model, parent_profile=parent_profile),
    )
    _running[subagent_id] = task_handle
    task_handle.add_done_callback(lambda _t: _running.pop(subagent_id, None))
    return SpawnOutcome(subagent_id=subagent_id, status=SubagentStatus.RUNNING)


async def wait_subagent(
    subagent_id: int,
    *,
    timeout_seconds: float = DEFAULT_WAIT_SECONDS,
) -> SpawnOutcome:
    """等待一个子代理结束并收割结果。

    Args:
        subagent_id: 子代理记录主键。
        timeout_seconds: 等待上限；低于 `MIN_WAIT_SECONDS` 会被抬升——更短的等待说明调用方
            在紧轮询，会烧 CPU（Codex 对 `wait_agent` 的下限做了同样的事）。

    Returns:
        SpawnOutcome：当前状态与结果摘要。
    """
    effective = min(
        max(float(timeout_seconds), MIN_WAIT_SECONDS),
        MAX_WAIT_SECONDS,
    )
    record = await _load_record(subagent_id)
    if record is None:
        return SpawnOutcome(subagent_id=subagent_id, status="unknown", result="")

    if record.status in SubagentStatus.TERMINAL:
        return SpawnOutcome(
            subagent_id=subagent_id, status=record.status, result=record.result_redacted,
        )

    task_handle = _running.get(subagent_id)
    if task_handle is None or task_handle.get_loop() is not asyncio.get_running_loop():
        # 没有本地任务：记录存在但未在跑（进程重启过）。按记录状态返回。
        return SpawnOutcome(
            subagent_id=subagent_id, status=record.status, result=record.result_redacted,
        )

    try:
        await asyncio.wait_for(asyncio.shield(task_handle), timeout=effective)
    except asyncio.CancelledError:
        if asyncio.current_task().cancelling():
            raise
    except asyncio.TimeoutError:
        refreshed = await _load_record(subagent_id)
        return SpawnOutcome(
            subagent_id=subagent_id,
            status=refreshed.status if refreshed else SubagentStatus.RUNNING,
            result=refreshed.result_redacted if refreshed else "",
        )

    refreshed = await _load_record(subagent_id)
    return SpawnOutcome(
        subagent_id=subagent_id,
        status=refreshed.status if refreshed else SubagentStatus.FAILED,
        result=refreshed.result_redacted if refreshed else "",
    )


def list_subagents(parent_session_id, *, user_id: int) -> list[dict[str, object]]:
    """列出某会话的全部子代理及状态。

    Args:
        parent_session_id: 父会话主键。

    Returns:
        list[dict[str, object]]：每项含 id / role / status / 任务摘要 / 结果摘要。
    """
    records = AgentSubagent.objects.filter(
        parent_session_id=parent_session_id, parent_session__user_id=user_id,
    ).order_by("-id")[:50]
    return [
        {
            "subagent_id": int(record.pk),
            "role": record.role_key,
            "status": record.status,
            "task": record.task[:200],
            "result": (record.result_redacted or "")[:500],
            "error": (record.error_message or "")[:300],
        }
        for record in records
    ]


async def interrupt_subagent(subagent_id: int) -> bool:
    updated = await AgentSubagent.objects.filter(
        pk=subagent_id, status__in=(SubagentStatus.PENDING, SubagentStatus.RUNNING),
    ).aupdate(status=SubagentStatus.CANCELLED, version=F("version") + 1, updated_at=timezone.now())
    task_handle = _running.get(int(subagent_id))
    if updated and task_handle and not task_handle.done() and not task_handle.get_loop().is_closed():
        task_handle.get_loop().call_soon_threadsafe(task_handle.cancel)
    return bool(updated)


__all__ = [
    "DEFAULT_WAIT_SECONDS",
    "MAX_PARALLEL_SUBAGENTS",
    "MAX_RESULT_CHARS",
    "MAX_RUNNING_SUBAGENTS",
    "MAX_WAIT_SECONDS",
    "MIN_WAIT_SECONDS",
    "SpawnOutcome",
    "interrupt_subagent",
    "list_subagents",
    "run_subagent",
    "spawn_and_wait",
    "spawn_background",
    "spawn_sync",
    "wait_subagent",
]
