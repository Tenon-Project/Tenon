"""Agent 聊天业务服务。

从插件的 1533 行 consumer 中抽出的业务逻辑。consumer 只负责连接与分派，
这里负责"发一条消息之后发生什么"。

职责边界：
- 校验入参、解析模型、组装上下文、发起流式运行
- 事件通过 consumer 的 `send_envelope` 与 channel layer 发出
- 不直接接触 ORM：数据访问统一走 `apps.agent.repositories`

为什么保留 `database_sync_to_async`：Channels 的消费者是异步上下文，
而 Django ORM 是同步的。项目已验证这是正确做法（原实现同样如此），
改成 async ORM 会牵动整个数据层，收益不足。
"""
from __future__ import annotations

from src.apps.agent import prompt_templates as templates
from src.apps.agent.services.tool_feedback import feedback_message, model_feedback

import asyncio
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any, Mapping, TYPE_CHECKING

from channels.db import database_sync_to_async
from django.utils import timezone
from rest_framework.exceptions import ValidationError

if TYPE_CHECKING:
    from src.apps.agent.consumer import AgentChatConsumer

from src.apps.agent import repositories as repo
from src.apps.agent.contracts import MAX_CONTENT_LENGTH, ErrorCode, EventType
from src.apps.agent.llm import resolve_model, split_model_selection
# 模块级导入而非函数内局部导入：续跑路径曾因 `timezone` 只在
# `_stream_run` 内部导入而抛 `NameError`，导致"工具已执行、运行永久停在
# running、界面无下文"（实测复现）。这类基础依赖放模块级，任何函数都能用。
from src.apps.agent.services.model_access import ensure_model_allowed
from src.apps.agent.services.run_failure import record_run_failure
from src.util.logger import Log

#: 同一会话同时只允许一个进行中的流式任务。
_running_tasks: dict[str, asyncio.Task] = {}

#: 续跑前等待挂起轮收敛的上限（秒）。
#:
#: 审批可能先于挂起轮的收尾消息到达（用户点得快，模型收尾还要一次 LLM
#: 往返）。此时续跑会与收尾轮交错，因此先等 originating run 到终态。
#: 模块级常量便于测试把等待缩短到毫秒级——真实值 60s 远大于一次收尾。
_RESUME_RUN_WAIT_SECONDS = 60.0

#: 续跑等待期间的轮询间隔（秒）。
_RESUME_RUN_POLL_SECONDS = 0.5

#: 已经产出终态、但协程尚未退出的会话。
#:
#: 判断"能否再收一条指令"不能只看 `task.done()`：`_stream_run` 在发送
#: `run.completed` 之后还有收尾代码（用量、状态标记），这期间 task 仍是
#: 未完成状态。用户看到回答结束就立刻编辑/追问时会被误判为"运行中"而拒绝
#: ——实测编辑被静默拒绝就是这个原因。写入终态时把会话记到这里，作为
#: "本轮已经结束"的权威信号。
_finished_runs: set[str] = set()


class _TextSegmentTracker:
    """把一轮回答的流式文本按工具调用切段，落库供历史投影交错还原。

    为什么需要：一条助手消息的正文是**一整块**，工具调用内联在它的
    `tool_calls` 字段里。历史投影若只能看到"整块正文 + 一串工具"，没有
    位置信息，就只能把工具全部排在正文之后——前端实时流里工具卡明明
    穿插在正文之间，刷新后却全挤到末尾，体验不一致。

    做法：跟踪累计下发的正文字符数；每次工具调用开始时记下"此刻正文
    写到第几个字符"。运行结束把正文按这些偏移切成 `text_segments` 存进
    消息 metadata，历史投影按"段 → 段前工具 → 段"交错还原，和实时流
    呈现同一份时间线。

    只按 `started` 偏移切段（不在 finished 处切）：调用发生在"段与段
    之间"，一个调用对应它开始时刻的边界，足够定位；在结束处再切一次
    会引入"工具耗时期间无正文"的额外空段，无益。
    """

    #: 正文累计长度（流式 delta 的拼接长度）。
    cursor: int = 0
    #: 各次工具调用开始时的正文偏移，按调用发生顺序追加。
    #: 正文游标单调不减，因此实践中也是升序的，但 `split` 不依赖这一点
    #: （不重排），倒挂即数据异常，应由上游排查而不是在这里静默抹平。
    tool_offsets: list[int]

    def __init__(self) -> None:
        """初始化正文游标与工具偏移列表。"""
        self.tool_offsets = []

    def note_tool_start(self) -> None:
        """记录一次工具调用的开始位置（当前正文写到的字符数）。"""
        self.tool_offsets.append(self.cursor)

    def advance_text(self, delta: str) -> None:
        """正文流式增量到达时推进游标。"""
        self.cursor += len(delta)

    def split(self, full_text: str) -> list[str] | None:
        """把完整正文按工具偏移切成段。

        段数恒等于「工具调用数 + 1」：每次工具调用贡献一个边界，对应
        "该次调用之前已写下的正文段"。前端历史投影按「段 i → 第 i 个
        工具卡 → 段 i+1」还原，因此边界个数必须与工具调用数一一对应。

        边界**不去重**：多次调用可以落在同一偏移（例如两个只读工具都在
        正文开始前并发触发），它们仍是两次独立调用、两张卡，若合并成一个
        边界会让段数少于「工具数 + 1」，前端按段序插卡时后一张卡就漂到了
        正文之后——正是刷新后工具卡堆到末尾的根因。

        偏移夹取到 ``[0, length]``：``0`` 表示"正文尚未开始就调用了工具"
        （首段为空串，前端据此把卡片放在正文前）；越界（正文被截断等异常）
        夹取到合法端点，不产生空段崩溃。

        Args:
            full_text: 本轮完整正文。

        Returns:
            list[str] | None：切段结果；没有任何工具调用时返回 None（不写 metadata）。
        """
        if not self.tool_offsets:
            return None
        length = len(full_text)
        # 只夹取、不重排：`note_tool_start` 按调用发生顺序追加，而正文游标
        # 单调不减，偏移天然单调——排序会掩盖"偏移倒挂"这类真正的异常。
        # 夹取本身是防御：正文被截断等异常下越界值归位到合法端点。
        boundaries = [max(0, min(offset, length)) for offset in self.tool_offsets]
        segments: list[str] = []
        previous = 0
        for offset in boundaries:
            segments.append(full_text[previous:offset])
            previous = offset
        segments.append(full_text[previous:])
        return segments


def _is_run_active(session_id: str) -> bool:
    """该会话是否仍有一轮未产出终态的流式任务。

    Args:
        session_id: 会话主键（字符串形态，与 consumer 一致）。

    Returns:
        bool：仍有进行中的轮次返回 True。
    """
    task = _running_tasks.get(str(session_id))
    if task is None or task.done():
        return False
    # task 还活着，但若本轮已经发出终态，则视为可接受新指令。
    return str(session_id) not in _finished_runs


def _release_run(session_id, finished):
    if _running_tasks.get(session_id) is finished:
        _running_tasks.pop(session_id, None)
        _finished_runs.discard(session_id)


def _mark_run_started(session_id: str) -> None:
    """登记一轮新运行开始，清除上一次的终态标记。

    Args:
        session_id: 会话主键。
    """
    _finished_runs.discard(str(session_id))


def _mark_run_finished(session_id: str) -> None:
    """登记本轮已产出终态（完成 / 失败 / 取消）。

    必须在把终态事件发给用户的**同一处**调用：早于此调用会让用户还在
    看流式增量时就能发新指令，晚于此调用（协程退出时）则回到原来的
    误判——"回答已经显示完了，编辑却被拒绝"。

    Args:
        session_id: 会话主键。
    """
    if str(session_id) in _running_tasks:
        _finished_runs.add(str(session_id))


async def _broadcast_session_event(session_id: str, event_type: str, payload: Mapping[str, Any]) -> None:
    """把会话事件广播到会话组，让**所有**连接同步。

    `consumer.send_envelope` 只发给持有运行的那条连接；多开浮窗 / 多标签
    / 刷新后的新连接都收不到运行终态，侧栏会永远停在"处理中"。广播走
    channel layer 的会话组，由各连接的 `agent_session_event` 处理器转发。

    持有连接会收到同一事件的两份（直发 + 组播）：前端按 `(会话, seq)` 去重，
    因此载荷必须带 `seq`。

    Args:
        session_id: 会话主键。
        event_type: 事件类型（`EventType`）。
        payload: 已带 `seq` 的事件载荷。
    """
    from src.apps.core.realtime.channels_adapter import default_channels_node_adapter

    try:
        # 组名构造与 group_send 统一收敛在 core 适配器：业务代码不得直连
        # channel layer（架构边界测试会拦截）。
        await default_channels_node_adapter.send_to_group(
            f"agent_session_{session_id}",
            {
                "type": "agent_session_event",
                "payload": {
                    "type": event_type,
                    "session_id": str(session_id),
                    "payload": dict(payload or {}),
                },
            },
        )
    except Exception as error:  # noqa: BLE001 - 广播失败不阻断主链路
        Log.warning(f"[Agent] 会话事件广播失败 session={session_id} type={event_type}: {error}")


def _default_title_from_prompt(prompt: str) -> str:
    """从首条用户消息截取兜底标题。

    Args:
        prompt: 用户消息原文。

    Returns:
        str：去掉空白与 Markdown 标记后的短标题。
    """
    text = " ".join(str(prompt or "").split())
    for marker in ("#", "*", "`", ">"):
        text = text.replace(marker, "")
    text = text.strip()
    if not text:
        return ""
    return text[:20]


async def _generate_session_title(
    session_id: str, run_id: int, prompt: str, model, *, user_id: int | None = None,
) -> None:
    """为无标题会话生成标题并广播 `chat:title`。

    生成走一个小号 LLM 子代理（无工具、输出为短文本）；失败时回退为
    用户消息截断，保证"标题不生成"不会变成静默无标题。生成放在独立任务
    里，不阻塞 `run.completed` 的送达。

    Args:
        session_id: 会话主键。
        run_id: 触发生成的运行主键（日志用）。
        prompt: 首条用户消息。
        model: 本次运行已解析的 pydantic_ai 模型对象。
    """
    from pydantic_ai import Agent as PydanticAgent

    fallback = _default_title_from_prompt(prompt)
    title = ""
    try:
        title_agent = PydanticAgent(
            model,
            output_type=str,
            instructions=templates.TITLE,
        )
        # 标题生成也耗 token：记进会话归属（`purpose="chat"` 与主回答同档），
        # 否则这部分开销在用量页完全看不到。
        from src.apps.agent.services.usage import usage_context

        with usage_context(user_id=user_id, session_id=int(session_id), run_id=int(run_id)):
            result = await title_agent.run(str(prompt or "")[:400])
        title = str(result.output or "").strip().strip('"“”\'「」')
        if len(title) > 24:
            title = title[:24]
    except Exception as error:  # noqa: BLE001 - 标题生成失败走兜底
        Log.warning(f"[Agent] 会话标题生成失败 session={session_id} run={run_id}: {error}")
    if not title:
        title = fallback
    if not title:
        return

    updated = await database_sync_to_async(repo.rename_session_if_untitled)(
        session_id, title,
    )
    if not updated:
        # 用户在生成期间已手动改名：尊重用户输入，不再广播。
        return
    # 标题水位用当前消息序号：标题本身不占序号（它不是消息），但前端
    # 按 `seq` 去重与推进水位，缺它可以被误判成旧事件丢弃。
    seq = await database_sync_to_async(repo.latest_message_seq)(session_id)
    await _broadcast_session_event(
        session_id,
        EventType.SESSION_TITLE,
        {"title": title, "seq": int(seq)},
    )


def _log_title_task_failure(task: "asyncio.Task[None]") -> None:
    """记录标题生成任务的未捕获异常。

    Args:
        task: 已完成的任务。
    """
    if task.cancelled():
        return
    error = task.exception()
    if error is not None:
        Log.warning(f"[Agent] 会话标题生成任务异常退出: {error}")


def _build_profile(owner, session_id, run_id, model=None, event_sink=None) -> "AgentProfile":
    """构造本次运行的用户画像。

    为什么必须在同步线程里做：需要读角色权限、二次验证绑定与可见节点，
    全是 ORM 查询。异步上下文直连 ORM 会抛 `SynchronousOnlyOperation`。

    Args:
        owner: 会话所属用户对象。
        session_id: 会话主键。
        run_id: 运行主键。
        model: 本次运行的模型对象；透传给画像供子代理委派使用。

    Returns:
        AgentProfile：含真实用户对象与权限摘要的画像。
    """
    from src.apps.agent.agents import AgentProfile
    from src.apps.agent.tools.modes import PermissionMode, from_legacy_confirm_mode
    from src.apps.agent.tools.node_data import visible_node_uuids
    from src.apps.auth.service import is_super_admin_user

    is_super = bool(is_super_admin_user(int(owner.pk)))
    # 会话的 `mode` 字段（build / plan）映射到权限档位：
    # - plan → 计划档（只出方案）
    # - build → 自动执行档（写操作直接生效，系统级仍需审批）
    #
    # 为什么 build 默认给「自动执行」而不是「每步审批」：运维助手的常见诉求
    # 是"帮我做，别每步问我"。安全边界由危险/系统级操作的门控保证，而不是
    # 靠频繁打断用户——频繁打断会让用户养成无脑点确认的习惯。
    session = repo.get_session(owner, session_id)
    from src.apps.agent.tools.modes import session_permission_mode
    mode = session_permission_mode(str(session.mode or "build"), session.metadata)
    from src.apps.agent.services.tool_catalog import available_tools
    from src.apps.agent.services.configuration import instruction_context
    from src.apps.agent.services.user_preferences import build_persona_instructions
    from src.apps.agent.services.skills import catalog_instructions, restore_session_skill
    # 异步提问的闭环最后一环：用户几小时前对 deferred 提问的回答，在这一轮
    # 原子领取并注入画像。领取即消费，下一轮不会重复注入——模型由此能在
    # 新信息到达后修正此前按假设做出的决定。
    from src.apps.agent.tools.ask import pending_answers

    answers = pending_answers(int(session_id))
    pending: tuple[dict[str, object], ...] = tuple(
        {request_id:dict(answer)} for request_id,answer in answers.items()
    )
    # 实时工具事件出口：让工具调用在**发生当下**就推给前端（而不是等运行
    # 结束批量补发）。默认走模块级 `_broadcast_session_event`（channel
    # layer 会话组，所有连接同步）；调用方也可传入组合出口（例如先记
    # 正文偏移再广播）。只有这条顶层 run 画像携带 sink；子代理画像不带
    # （轨迹落自己子会话，不能漏进父会话时间线）。
    async def _emit_session_event(event_type: str, payload: Mapping[str, object]) -> None:
        """把工具实时事件交给本次运行的事件出口。

        Args:
            event_type: 事件类型。
            payload: 事件载荷；必须已脱敏。
        """
        sink = event_sink or (lambda t, p: _broadcast_session_event(str(session_id), t, p))
        await sink(event_type, payload)

    return AgentProfile.of(
        username=str(owner.userName or ""),
        is_superuser=is_super,
        mode=mode,
        tool_catalog=tuple(spec.name for spec in available_tools(owner,mode)),
        configuration_instructions=instruction_context(owner),
        persona_instructions=build_persona_instructions(owner),
        skill_catalog=catalog_instructions(owner),
        skill_state=restore_session_skill(owner, session, mode),
        allowed_nodes=visible_node_uuids(owner),
        user=owner,
        user_id=int(owner.pk),
        session_id=int(session_id),
        run_id=int(run_id),
        has_two_factor=_has_two_factor(owner),
        model=model,
        pending_answers=pending,
        event_sink=_emit_session_event,
    )


def _has_two_factor(user) -> bool:
    """用户是否已绑定二次验证。

    **必须走 `apps.auth.services.two_factor` 的统一入口**：registry 的插件
    Hook 契约要求 payload 带 `user` 快照（插件从 `payload["user"]["id"]`
    取归属）。此前这里直接拼 `{"user_id": N}`——插件解出 0，`bound` 恒为
    False，系统级工具永远报"请先绑定二次验证"，即使 TOTP 已绑定（真机
    实测踩到）。委托给 auth 服务即复用正确 payload，也符合"2FA 唯一入口"
    的项目约定。

    Args:
        user: 会话所属用户对象。

    Returns:
        bool：已绑定返回 True；registry 不可用或未启用时按未绑定处理（失败关闭）。
    """
    try:
        from src.apps.auth.services.two_factor import user_has_two_factor

        return bool(user_has_two_factor(user))
    except Exception as error:  # noqa: BLE001 - 查询失败必须失败关闭
        Log.warning(f"[Agent] 查询二次验证状态失败 user={getattr(user, 'id', '?')}: {error}")
        return False


def abort_running(session_id: str) -> bool:
    """取消会话在**本进程**内进行中的流式任务。

    Args:
        session_id: 会话主键。

    Returns:
        bool：取消成功返回 True；没有进行中的任务返回 False。

    Notes:
        多进程部署下任务只存在于持有该连接的那个 worker，因此调用方（工具卡
        端点）需要先广播、再自行回退改状态——广播到没有任务的进程会返回
        False，这是预期行为而不是错误。
    """
    task = _running_tasks.get(str(session_id))
    if task is None or task.done():
        return False
    task.cancel()
    return True


def _validate_content(data: Mapping[str, Any]) -> str:
    """校验并收紧用户消息。

    Args:
        data: 客户端载荷。

    Returns:
        str：去空白后的内容。

    Raises:
        ValueError: 内容为空或超长时抛出。
    """
    content = str(data.get("content") or "").strip()
    if len(content) > MAX_CONTENT_LENGTH:
        raise ValueError(f"消息过长（上限 {MAX_CONTENT_LENGTH} 字符）")
    return content


def _parse_message_id(raw: Any) -> int:
    """解析消息标识，容忍前端的事件 id 前缀。

    前端渲染用的是事件 id（`message:1170`，与 `eventId` 同源），而数据库
    主键是整数。直接用 `int()` 会抛 `ValueError`，被上层通用异常处理吞掉，
    表现为"点了保存但什么都没发生"。这里统一剥掉非数字前缀。

    Args:
        raw: 客户端传来的标识，可能是 `1170`、`"1170"` 或 `"message:1170"`。

    Returns:
        int：数字主键；无法解析时返回 0。
    """
    text = str(raw or "").strip()
    if not text:
        return 0
    # 取最后一段数字：`message:1170` → `1170`。
    digits = text.rsplit(":", 1)[-1].strip()
    return int(digits) if digits.isdigit() else 0


async def _load_owner(_consumer) -> Any:
    """取会话所属用户。

    Returns:
        User | None：用户实例；不存在时 None。
    """

    def load():
        """按连接身份读取用户行。

        Returns:
            User | None: 用户实例；不存在时 None。
        """
        from src.apps.user_manager.models import User

        return User.objects.filter(pk=_consumer.user_id).first()

    return await database_sync_to_async(load)()


async def handle_resume(consumer, data: Mapping[str, Any]) -> None:
    from src.apps.agent.serializers import AgentResumeSerializer

    serializer = AgentResumeSerializer(data=data)
    if not serializer.is_valid():
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_REQUEST, "message": "恢复任务参数无效",
        })
        return
    await handle_send(consumer, {}, resume_id=serializer.validated_data["run_id"])


async def handle_send(consumer, data: Mapping[str, Any], *, resume_id: int | None = None) -> None:
    """处理一条用户消息。

    Args:
        consumer: `AgentChatConsumer` 实例；服务通过它发事件。
        data: 客户端载荷（content / attachments / provider_key）。
    """
    try:
        content = _validate_content(data)
    except ValueError as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_CONTENT,
            "message": str(error),
        })
        return
    if not content and resume_id is None:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.EMPTY_CONTENT,
            "message": "消息内容不能为空",
        })
        return

    session_id = consumer.session_id
    if _is_run_active(session_id):
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.RUN_IN_PROGRESS,
            "message": "上一条回答还在生成中，请等待完成或先中止",
        })
        return

    owner = await _load_owner(consumer)
    if owner is None:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.USER_UNAVAILABLE,
            "message": "当前用户不可用，请重新登录",
        })
        return

    session = await database_sync_to_async(repo.get_session)(owner, session_id)

    # 客户端可在消息里临时切换模型；切换结果写回会话，保持与选择器一致。
    requested = str(data.get("provider_key") or "").strip()
    if requested:
        provider_key, model_name = split_model_selection(requested)
        try:
            session = await database_sync_to_async(repo.update_session)(
                owner,
                session_id,
                expected_version=session.version,
                provider_key=provider_key,
                model_name=model_name,
            )
        except (repo.VersionConflict, repo.NotFound) as error:
            await consumer.send_envelope(EventType.ERROR, {
                "code": ErrorCode.MODEL_SWITCH_FAILED,
                "message": str(error),
            })
            return

    # 解析模型：失败（无供应商 / 未配置 / 停用 / 未授权）要明确告知，不能静默换模型。
    try:
        await database_sync_to_async(ensure_model_allowed)(
            int(owner.id), session.provider_key, session.model_name,
        )
        resolved = await database_sync_to_async(resolve_model)(
            session.provider_key,
            session.model_name,
            purpose="chat",
        )
    except PermissionError as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.MODEL_FORBIDDEN,
            "message": str(error),
        })
        return
    except ValueError as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.MODEL_UNAVAILABLE,
            "message": str(error),
        })
        return

    from src.apps.agent.services.workflow import prepare_turn

    try:
        run_id, prompt, seq = await database_sync_to_async(prepare_turn)(
            owner, session_id, content, resume_id=resume_id,
        )
    except (repo.VersionConflict, repo.NotFound, PermissionError) as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_REQUEST, "message": str(error),
        })
        return
    await _launch_prepared_run(consumer, owner, session, run_id, resolved, prompt, seq)


async def _launch_prepared_run(consumer, owner, session, run_id: int, resolved, content: str, sequence: int) -> None:
    """复用已保存的用户消息启动运行，不重复追加消息。"""
    session_id=str(session.pk)
    started_payload = {
        "run_id": str(run_id),
        "model": resolved.display_name,
        "context_window": resolved.context_window,
        # 消息序号取代了事件序号：客户端按它去重与推进重连水位。
        "seq": sequence,
    }

    try:
        await consumer.send_envelope(EventType.RUN_STARTED, started_payload)
    except Exception as delivery_error:
        Log.warning(f"[Agent] 运行开始直发中断 session={session_id}: {delivery_error}")
    # 组播给同会话的其它连接（浮窗 / 多标签 / 刷新后的新连接）：
    # 它们收不到直发事件，没有终态就永远显示"处理中"。
    try:
        await _broadcast_session_event(session_id, EventType.RUN_STARTED, started_payload)
    except Exception as delivery_error:
        Log.warning(f"[Agent] 运行开始广播中断 session={session_id}: {delivery_error}")

    task = asyncio.create_task(
                _stream_run(consumer, owner, session_id, run_id, resolved, content, session.title),
    )
    _mark_run_started(session_id)
    _running_tasks[session_id] = task
    task.add_done_callback(lambda finished: _release_run(session_id, finished))


async def handle_edit(consumer, data: Mapping[str, Any]) -> None:
    """编辑最新一条用户消息并重新运行。

    语义是"回到那一轮重新提问"：删除该轮的助手回复及其后所有消息与运行，
    再用新内容发起一次运行。只允许编辑最后一条用户消息——编辑中间某条会
    连带丢弃其后整段对话，破坏性远超"改个错字"。

    Args:
        consumer: `AgentChatConsumer` 实例；服务通过它发事件。
        data: 客户端载荷：`content`（新内容）、`message_id`（目标用户消息主键）。
    """
    try:
        content = _validate_content(data)
    except ValueError as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_CONTENT,
            "message": str(error),
        })
        return
    if not content:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.EMPTY_CONTENT,
            "message": "消息内容不能为空",
        })
        return

    session_id = consumer.session_id
    if _is_run_active(session_id):
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.RUN_IN_PROGRESS,
            "message": "回答还在生成中，请等待完成或先中止再编辑",
        })
        return

    owner = await _load_owner(consumer)
    if owner is None:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.USER_UNAVAILABLE,
            "message": "当前用户不可用，请重新登录",
        })
        return

    message_id = _parse_message_id(data.get("message_id"))
    if not message_id:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_CONTENT,
            "message": "缺少要编辑的消息标识",
        })
        return

    # 只允许编辑最后一条用户消息：范围用查询钉死，避免前端传任意 id。
    try:
        latest = await database_sync_to_async(repo.latest_user_message)(owner, session_id)
    except repo.NotFound as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_CONTENT,
            "message": str(error),
        })
        return
    if latest is None or int(latest.pk) != message_id:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_CONTENT,
            "message": "只能编辑最新一条消息",
        })
        return

    session = await database_sync_to_async(repo.get_session)(owner, session_id)
    try:
        await database_sync_to_async(ensure_model_allowed)(
            int(owner.id), session.provider_key, session.model_name,
        )
        resolved = await database_sync_to_async(resolve_model)(
            session.provider_key,
            session.model_name,
            purpose="chat",
        )
    except PermissionError as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.MODEL_FORBIDDEN,
            "message": str(error),
        })
        return
    except ValueError as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.MODEL_UNAVAILABLE,
            "message": str(error),
        })
        return

    # 截断该轮及其后内容；返回的裁剪起点让其它连接同步丢弃本地渲染。
    from src.apps.agent.services.ui_responses import truncate_ui_history

    try:
        truncated = await database_sync_to_async(truncate_ui_history)(
            owner, session_id, message_id=message_id,
        )
    except (repo.NotFound,repo.VersionConflict) as error:
        await consumer.send_envelope(EventType.ERROR,{"code":ErrorCode.INVALID_CONTENT,"message":str(error)})
        return
    truncated_payload = {
        "ui_revisions":truncated.get("ui_revisions",[]),
        "from_seq": int(truncated.get("truncated_from_seq") or 0),
        "deleted_messages": int(truncated.get("deleted_messages") or 0),
        "seq": await database_sync_to_async(repo.latest_message_seq)(session_id),
    }
    await consumer.send_envelope(EventType.SESSION_TRUNCATED, truncated_payload)
    await _broadcast_session_event(session_id, EventType.SESSION_TRUNCATED, truncated_payload)

    run = await database_sync_to_async(repo.create_run)(
        session_id,
        user_message=content,
    )
    user_message = await database_sync_to_async(repo.append_message)(
        session_id, role="user", content=content, run_id=run.pk,
    )
    started_payload = {
        "run_id": str(run.pk),
        "model": resolved.display_name,
        "context_window": resolved.context_window,
        "seq": int(user_message.seq or 0),
    }
    await consumer.send_envelope(EventType.RUN_STARTED, started_payload)
    await _broadcast_session_event(session_id, EventType.RUN_STARTED, started_payload)

    task = asyncio.create_task(
        _stream_run(consumer, owner, session_id, run.pk, resolved, content, session.title),
    )
    _mark_run_started(session_id)
    _running_tasks[session_id] = task
    task.add_done_callback(lambda finished: _release_run(session_id, finished))


def _load_history(owner, session_id: str, run_id: int):
    """读取并重建本次运行要投喂的历史。

    同步函数：全程走的都是 ORM，必须由 `sync_to_async` 放进线程池。
    当前用户消息已经落库（`handle_send` 先写消息再起任务），因此这里读
    历史会**包含**本轮的用户消息。为避免同一句话出现两次（一次在历史里、
    一次作为 `run_stream(prompt)`），把最后一条 user 消息排除在历史之外，
    由 prompt 参数携带。

    Args:
        owner: 会话所属用户（归属校验）。
        session_id: 会话主键。
        run_id: 本次运行主键。

    Returns:
        ContextWindow：投喂窗口（消息序列 + 来源统计）。
    """
    from src.apps.agent.services.context_builder import build_message_history

    history=repo.context_history(owner,session_id)
    trimmed = [item for item in history.messages if not (
        item.run_id == run_id and (item.metadata or {}).get("steering")
    )]
    for index in range(len(trimmed) - 1, -1, -1):
        item = trimmed[index]
        if (item.metadata or {}).get("compaction_summary"):
            continue
        if item.role == "user" and int(item.run_id or 0) == int(run_id):
            trimmed.pop(index)
        break
    window = build_message_history(trimmed, session_metadata=history.metadata)
    if window.summarized_count:
        Log.debug(
            f"[Agent] 历史已按压缩边界裁剪 session={session_id} "
            f"投喂 {window.source_count} 条，折叠 {window.summarized_count} 条",
        )
    return window


async def _maybe_auto_compact(consumer, owner, session_id: str, resolved) -> None:
    """在构建历史前根据当前模型的可用窗口整理上下文。"""
    from src.apps.agent.llm import DEFAULT_CONTEXT_WINDOW
    from src.apps.agent.services import compaction

    try:
        total = 0
        boundary = 0
        while True:
            result = await compaction.compact(
                owner, consumer, session_id=int(session_id), model=resolved.model,
                window_tokens=resolved.context_window or DEFAULT_CONTEXT_WINDOW, automatic=True,
            )
            if result is None or result.boundary_seq <= boundary:
                return
            boundary = result.boundary_seq
            total += result.summarized_count
            Log.info(
                f"[Agent] 自动压缩完成 session={session_id} "
                f"折叠 {result.summarized_count} 条至 seq={result.boundary_seq}",
            )
            # 必须告知前端：压缩后历史会变短，界面若不说明，用户会以为
            # 消息被删了（"我刚才说的怎么不见了"）。手动压缩走
            # `handle_compact`，自动压缩此前**没有任何通知**——这是缺口。
            try:
                seq = await database_sync_to_async(repo.latest_message_seq)(session_id)
                await _broadcast_session_event(session_id, "compaction.completed", {
                    "boundary_seq": result.boundary_seq,
                    "summarized_count": total,
                    "summary": result.summary[:2000],
                    "automatic": True,
                    "seq": int(seq),
                })
            except Exception as error:  # noqa: BLE001 — 通知失败不影响压缩结果
                Log.warning(f"[Agent] 自动压缩通知投递失败 session={session_id}: {error}")
            if result.summarized_count < 500:
                return
    except Exception as error:  # noqa: BLE001 — 压缩失败不阻断对话
        Log.warning(f"[Agent] 自动压缩失败（继续本轮） session={session_id}: {error}")


def _continuation_prompt(tool_name: str, payload: Mapping[str, object], *, approved: bool) -> str:
    """构造"审批决策已落地"的续跑提示词。

    措辞上必须明确这是**系统回执**而不是用户发言：工具返回值若伪装成用户
    输入，模型会把观测结果归因给人（"用户告诉我有 3 台节点在线"），
    后续推理的事实来源就错了。

    同时要求它**接着把这一轮说完**：续跑的意义就是补上被审批打断的下文，
    只说"已执行"会让用户仍然看不到结论。

    Args:
        tool_name: 被决策的工具名。
        payload: 工具执行结果（批准）或拒绝说明。
        approved: 是否批准。

    Returns:
        str：续跑提示词。
    """
    import json

    if payload.get("error") or not approved or payload.get("outcome") in ("failed", "timeout", "denied"):
        feedback = model_feedback(tool_name, payload, status=str(payload.get("outcome") or "failed"))
        body = feedback_message(feedback)
    else:
        body = json.dumps(dict(payload), ensure_ascii=False, default=str)
    if len(body) > 8000:
        body = body[:8000] + "… [truncated]"
    return templates.RECEIPT.format(
        tool=tool_name, decision=templates.TEXT["approved" if approved else "denied"], body=body,
    )


def _close_inline_tool_call(run_id: int, call_id: str, outcome: str, payload: dict) -> None:
    """把挂起轮消息里"等待审批"的内联工具卡更新为执行结果。

    Args:
        run_id: 挂起轮的运行主键（定位其助手消息）。
        call_id: 模型侧调用标识（内联条目的键）。
        outcome: 执行结果分类（completed / failed / denied / timeout）。
        payload: 执行结果载荷。
    """
    import json as _json

    from src.apps.agent.models import AgentMessage

    message = (
        AgentMessage.objects.filter(run_id=run_id, role="assistant")
        .order_by("-seq")
        .only("id", "tool_calls")
        .first()
    )
    if message is None or not isinstance(message.tool_calls, list):
        return
    changed = False
    for entry in message.tool_calls:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("tool_call_id") or "") != str(call_id):
            continue
        entry["status"] = "completed" if outcome == "success" else str(outcome)
        entry["result"] = dict(payload or {})
        if payload and isinstance(payload, dict) and payload.get("error"):
            entry["error"] = str(payload["error"])
        changed = True
    if changed:
        message.save(update_fields=["tool_calls"])
        Log.debug(f"[Agent] 已同步挂起轮内联工具卡 run={run_id} call={call_id} -> {outcome}")


async def _resume_suspended_tool(context: dict, spec, *, consumer, owner):
    """执行已决策的挂起工具，并让模型接着把这一轮说完。

    **为什么不走 pydantic_ai 的 deferred_tool_results**（实测结论）：
    `deferred_tool_results` 要求历史里存在"未被处理的 deferred tool call"
    （即声明了 `requires_approval=True` 或 external 的工具产生的调用）。
    本项目的审批是**在工具包装器里内联完成**的（`_invoke` 直接返回"待审批"
    作为普通 tool-return），历史里没有未处理的调用——引擎会直接报
    `UserError: message history does not contain any unprocessed tool calls`。
    真机与隔离实验都证实：给它 `deferred_tool_results` 根本不会被消费。

    改用与架构相容的方式续跑：把这次决策的**真实结果**作为一条上下文消息
    追加进历史，再发起一轮正常的 `run_stream`。模型看到"你之前申请的操作
    已被批准并执行，结果是 X"就能接着把回答写完；工具返回值不伪装成用户
    发言（措辞上明确标注这是系统回执），避免模型把工具输出归因给人。

    Args:
        context: `approval_resume._load_resume_context` 的结果。
        spec: 工具声明。
        consumer: 可选的 consumer（WS 决策路径提供）；为 None 时只落库。
        owner: 会话所属用户。

    Returns:
        ResumeOutcome：续跑结果。
    """
    from src.apps.agent.agents import build_agent
    from src.apps.agent.services.approval_resume import ResumeOutcome
    from src.apps.agent.tools.base import ToolContext
    from src.apps.agent.tools.gate import execute_tool

    session_id = int(context["session_id"])
    run_id = int(context["run_id"])
    call_id = str(context["call_id"])
    approved = bool(context["approved"])
    tool_context = await database_sync_to_async(
        _build_tool_context_for_resume, thread_sensitive=False,
    )(context)
    if tool_context is None:
        return ResumeOutcome(resumed=False, reason="用户不存在")

    # 批准 → 真实执行；拒绝 → 构造拒绝结果。两者都要让模型知道结果，
    # 它才能给出下一步或替代方案，而不是留下一句没有下文的半截回答。
    if approved:
        approval_record = await database_sync_to_async(
            _load_approved_for_resume, thread_sensitive=False,
        )(context["approval"].pk)
        if approval_record is None:
            return ResumeOutcome(resumed=False, reason="审批记录不可用，已拒绝执行")
        result = await execute_tool(
            spec, context["args"], tool_context,
            approval_record=approval_record,
            call_id=call_id,
            tool_call_id=(
                int(approval_record.tool_call_id)
                if approval_record is not None and approval_record.tool_call_id else None
            ),
        )
        outcome_value = result.outcome.value
        tool_payload = dict(result.payload)
        if outcome_value != "success":
            tool_payload["outcome"] = outcome_value
    else:
        outcome_value = "denied"
        tool_payload = {"error": "用户拒绝了该操作", "approved": False}
        if context["approval"].tool_call_id:
            await database_sync_to_async(repo.set_tool_call_status, thread_sensitive=False)(
                context["approval"].tool_call_id,
                status="denied", error="用户拒绝了该操作",
            )

    # 同步挂起轮消息里的内联卡片状态：该调用已决策并执行完毕，前端
    # 刷新后从历史投影恢复的卡片若仍显示"等待审批"，会与审计事实矛盾
    # （卡片永远转圈）。按 tool_call_id 原地更新状态与结果。
    await database_sync_to_async(
        _close_inline_tool_call, thread_sensitive=False,
    )(run_id, call_id, outcome_value, tool_payload)

    # 续跑前重新加载并解析模型：可能与挂起时不同（用户改过模型选择），
    # 用当前配置更符合预期，也与"本轮用哪个模型"的展示一致。
    session = await database_sync_to_async(repo.get_session)(owner, session_id)
    try:
        await database_sync_to_async(ensure_model_allowed)(
            int(owner.id), session.provider_key, session.model_name,
        )
        resolved = await database_sync_to_async(resolve_model)(
            session.provider_key, session.model_name, purpose="chat",
        )
    except PermissionError as error:
        return ResumeOutcome(resumed=False, reason=str(error))
    except ValueError as error:
        return ResumeOutcome(resumed=False, reason=str(error))

    new_run = await database_sync_to_async(repo.create_run)(
        session_id, user_message="", request_id=f"resume:{call_id}",
    )
    accumulated: list[str] = []
    profile = None
    heartbeat = asyncio.create_task(_heartbeat(new_run.pk))
    try:
        history = await database_sync_to_async(_load_history_for_resume)(
            owner, session_id, run_id, {call_id: tool_payload},
        )
        profile = await database_sync_to_async(_build_profile)(
            owner, session_id, new_run.pk, resolved.model,
        )
        agent, profile = build_agent(resolved.model, profile)
        continuation = _continuation_prompt(spec.name, tool_payload, approved=approved)
        run_started_at = timezone.now().isoformat()
        # 续跑同样要设用量归属：否则这一轮的 token 消耗记不到会话上，
        # 用户看到"继续执行了但没计费"，成本统计漏掉审批恢复的部分。
        from src.apps.agent.services.usage import usage_context

        with usage_context(
            user_id=int(owner.pk),
            session_id=int(session_id),
            run_id=int(new_run.pk),
        ):
            async with agent.run_stream(
                continuation, deps=profile, message_history=history,
            ) as streamed:
                async for chunk in streamed.stream_text(delta=True):
                    if not chunk:
                        continue
                    accumulated.append(chunk)
                    if consumer is not None:
                        await consumer.send_envelope(EventType.ASSISTANT_DELTA, {
                            "run_id": str(new_run.pk), "delta": chunk,
                        })
                final = await streamed.get_output()
        text = str(final or "".join(accumulated))
        completed_at = timezone.now()
        await database_sync_to_async(repo.append_message)(
            session_id, role="assistant", content=text, run_id=new_run.pk,
            tool_calls=profile.drain_tool_calls() or None,
            metadata={
                "run_started_at": run_started_at,
                "run_completed_at": completed_at.isoformat(),
                "run_status": "completed",
            },
        )
        await database_sync_to_async(repo.complete_run)(new_run.pk)
        if consumer is not None:
            await _broadcast_session_event(session_id, EventType.RUN_COMPLETED, {
                "run_id": str(new_run.pk),
                "snapshot": text,
                "chars": len(text),
                "resumed_from_call": call_id,
            })
        Log.info(
            f"[Agent] 审批续跑完成 approval={context['approval'].pk} "
            f"call={call_id} outcome={outcome_value} run={new_run.pk}",
        )
        return ResumeOutcome(resumed=True, run_id=int(new_run.pk))
    except Exception as error:  # noqa: BLE001 - 续跑失败必须收敛状态
        Log.exception(f"[Agent] 续跑失败 approval={context['approval'].pk}: {error}")
        # 续跑期间新完成的工具调用也要落：否则失败刷新后这几张卡消失。
        receipt = await database_sync_to_async(record_run_failure)(
            new_run.pk, error=str(error), response="".join(accumulated),
            tool_calls=profile.drain_tool_calls() or None if profile is not None else None,
        )
        if consumer is not None and receipt is not None:
            await consumer.send_envelope(EventType.RUN_FAILED, {
                "run_id": str(new_run.pk),
                "message": receipt.message,
                "seq": receipt.sequence,
            })
        return ResumeOutcome(resumed=False, run_id=int(new_run.pk), reason=str(error))
    finally:
        heartbeat.cancel()
        await asyncio.gather(heartbeat, return_exceptions=True)


def _build_tool_context_for_resume(context: dict):
    """构造续跑用的工具上下文。

    Args:
        context: 审批上下文。

    Returns:
        ToolContext | None：工具上下文；用户不存在时返回 None。
    """
    from src.apps.agent.tools.base import ToolContext

    from src.apps.agent.services import approval_resume

    return approval_resume._build_tool_context(context)


def _load_approved_for_resume(approval_id: int):
    """取已批准的审批记录（失败关闭）。

    Args:
        approval_id: 审批主键。

    Returns:
        AgentApproval | None：已批准记录；否则 None（拿不到就不签发任何委托）。
    """
    from src.apps.agent.models import AgentApproval, ApprovalStatus

    return AgentApproval.objects.filter(
        pk=approval_id, status=ApprovalStatus.APPROVED,
    ).first()


def _load_history_for_resume(
    owner, session_id: int, resume_from_run_id: int, pending_results: dict | None = None,
):
    """加载续跑要投喂的历史（含挂起那一轮），并闭合挂起的工具调用。

    Args:
        owner: 会话所属用户。
        session_id: 会话主键。
        resume_from_run_id:
            挂起时那一轮的主键；其助手消息已落库（带 tool_calls），其中被审批
            挡住的调用**没有返回值**——用决策结果闭合，否则 pydantic_ai 拒绝
            整段历史（unprocessed tool calls，实测 400）。
        pending_results: 决策结果表（`call_id → 结果载荷`）。

    Returns:
        list：pydantic_ai 历史消息序列。
    """
    from src.apps.agent.services.context_builder import build_message_history

    history=repo.context_history(owner,session_id)
    records=list(history.messages)
    window = build_message_history(
        records, session_metadata=history.metadata,
        pending_results=dict(pending_results or {}),
    )
    return list(window.messages)


async def _heartbeat(run_id: int) -> None:
    from src.apps.agent.models import AgentRun, RunStatus

    while True:
        await asyncio.sleep(60)
        try:
            changed = await AgentRun.objects.filter(pk=run_id, status=RunStatus.RUNNING).aupdate(
                updated_at=timezone.now(),
            )
            if not changed:
                return
        except Exception as error:
            Log.warning(f"[Agent] 运行心跳更新失败 run={run_id}: {type(error).__name__}")


async def _stream_run(consumer, owner, session_id: str, run_id: int, resolved, prompt: str, session_title: str = "", *, configure_profile=None, on_completed=None) -> None:
    """执行一次流式运行并把增量推给客户端。

    Args:
        consumer: 消费者实例，用于发送事件。
        owner: 会话所属用户，用于归属校验。
        session_id: 会话主键。
        run_id: 运行主键。
        resolved: `ResolvedModel`，含已套横切的模型对象。
        prompt: 用户消息。
        session_title: 发起运行时的会话标题；为空或默认值时运行结束后自动生成标题。
    """
    from src.apps.agent.agents import AgentProfile, build_agent
    from django.utils import timezone

    run_started_at = timezone.now().isoformat()
    accumulated: list[str] = []
    # 正文按工具调用切段的跟踪器：让刷新后的历史投影也能把工具卡放在
    # 被调用的位置（而不是全挤在正文之后），与实时流呈现同一份时间线。
    segment_tracker = _TextSegmentTracker()
    # 画像在 try 内构建：前置异常（压缩、加载历史等）发生时它还没赋值，
    # 失败分支读它必须先容忍 None。
    profile = None
    heartbeat = asyncio.create_task(_heartbeat(run_id))
    try:
        # 投喂历史之前先尝试自动压缩：长会话不压缩会撞上下文窗口上限，
        # 而压缩产物（摘要消息）必须在重建历史之前落库，本轮就能看到它。
        await _maybe_auto_compact(consumer, owner, session_id, resolved)
        history = await database_sync_to_async(_load_history)(
            owner, session_id, run_id,
        )

        async def _emit_with_offset(event_type: str, payload: Mapping[str, object]) -> None:
            """组合事件出口：工具开始先记正文偏移，再广播实时事件。

            工具开始是"正文写到哪里就切段"的边界点，必须在广播的同一处
            记录，否则切段偏移与实时卡的位置会漂移。
            """
            if event_type == EventType.TOOL_CALL_STARTED:
                segment_tracker.note_tool_start()
            await _broadcast_session_event(session_id, event_type, payload)

        profile = await database_sync_to_async(_build_profile)(
            owner, session_id, run_id, resolved.model,
            event_sink=_emit_with_offset,
        )
        # 档位已由 `_build_profile` 从会话模式映射得到，不再重复查会话。
        # `build_agent` 返回的 profile 带上了构建期输入（工具数等），
        # 必须用它作为 deps，否则渲染出的提示词缺那几项。
        if configure_profile is not None:
            profile = await database_sync_to_async(configure_profile)(profile)
        profile = replace(profile, context_window=resolved.context_window or 0)
        agent, profile = build_agent(resolved.model, profile)
        # 用量归属：计量出口（`governance`）在模型层，它只知道 provider /
        # model，不知道"哪个用户、哪个会话、哪个运行"。contextvar 是唯一
        # 让费用记到具体会话上的方式——不设置它，活动行的 user_id 与
        # session_id 全是 NULL，用量页按用户过滤自然一条都查不到。
        from src.apps.agent.services.usage import usage_context

        with usage_context(
            user_id=int(owner.pk),
            session_id=int(session_id),
            run_id=int(run_id),
        ):
            from src.apps.agent.services.context_usage import snapshot_from_messages
            from src.apps.agent.services.workflow import finish_or_continue

            previous = list(history.messages)
            next_prompt = prompt
            steering_seq = 0
            while True:
                async with agent.run_stream(next_prompt, deps=profile, message_history=previous) as result:
                    async for chunk in result.stream_text(delta=True):
                        if not chunk:
                            continue
                        accumulated.append(chunk)
                        segment_tracker.advance_text(chunk)
                        try:
                            await consumer.send_envelope(EventType.ASSISTANT_DELTA, {
                                "run_id": str(run_id), "delta": chunk,
                            })
                        except (OSError, RuntimeError):
                            await _broadcast_session_event(session_id, EventType.ASSISTANT_DELTA, {
                                "run_id": str(run_id), "delta": chunk,
                            })
                    final = await result.get_output()
                    new_messages = result.new_messages()
                    context_usage = snapshot_from_messages(
                        new_messages, window_tokens=resolved.context_window, model_name=resolved.display_name,
                    )
                text = str(final or "".join(accumulated))
                completed_at = timezone.now()
                text_segments = segment_tracker.split(text)
                assistant_message, updates = await database_sync_to_async(finish_or_continue)(
                    session_id, run_id, steering_seq, text=text, on_completed=on_completed,
                    tool_calls=list(profile.tool_call_log),
                    metadata={
                        "run_started_at": run_started_at, "run_completed_at": completed_at.isoformat(),
                        "run_status": "completed",
                        **({"text_segments": text_segments} if text_segments else {}),
                    },
                    token_usage={"context": context_usage.payload()} if context_usage is not None else None,
                )
                if assistant_message is not None:
                    profile.drain_tool_calls()
                    break
                if not updates:
                    _mark_run_finished(session_id)
                    return
                previous.extend(new_messages)
                steering_seq = updates[-1][0]
                profile = replace(profile, steering_seq=steering_seq)
                next_prompt = "\n\n".join(content for _, content in updates)
        message_seq = int(assistant_message.seq or 0)
        if context_usage is not None:
            try:
                context_payload = {"context": context_usage.payload()}
                await _broadcast_session_event(session_id, EventType.CONTEXT_USAGE, {
                    **context_payload,
                    "seq": message_seq,
                    "run_id": str(run_id),
                })
            except Exception as error:
                Log.warning(f"Agent 上下文用量投递失败 session={session_id}: {error}")
        # 终态载荷带正文快照：前端据此把流式消息收尾（isStreaming=false）。
        # 不带正文时前端没有"结束这条流式文本"的依据，光标会一直闪、
        # isBusy 恒真，表现为"回答完了还显示运行中"。
        # `text_segments` 随快照一起给：终态快照是把整轮正文**一次性**重发的，
        # 若前端把它当一整块收尾，流式期间已按工具调用分出的段会被合并回
        # 一大段、工具卡又跑到末尾。带切段让终态快照与实时流呈现一致。
        completed_payload = {
            "run_id": str(run_id),
            "chars": len(text),
            "snapshot": text,
            "seq": message_seq,
        }
        if text_segments:
            completed_payload["text_segments"] = text_segments
        # 必须在发出终态事件**之前**标记完成：客户端收到 run.completed 就会
        # 解锁编辑/追问，若标记排在发送之后（哪怕只差一次 broadcast 往返），
        # 极快的新指令会被误判为"运行中"而拒绝（实测能稳定复现）。
        _mark_run_finished(session_id)
        try:
            await consumer.send_envelope(EventType.RUN_COMPLETED, completed_payload)
        except (RuntimeError, OSError):
            Log.debug(f"[Agent] 运行完成时原连接已关闭 session={session_id}")
        await _broadcast_session_event(session_id, EventType.RUN_COMPLETED, completed_payload)
        # 首次会话结束后自动生成标题（不阻塞运行终态的送达）。
        if str(session_title or "").strip() in ("", "新会话"):
            title_task = asyncio.create_task(
                _generate_session_title(
                    session_id, run_id, prompt, resolved.model, user_id=int(owner.pk),
                ),
            )
            # create_task 的异常不会有人 await：不挂回调就只剩一条
            # "Task exception was never retrieved"，问题会被彻底吞掉。
            title_task.add_done_callback(_log_title_task_failure)
    except asyncio.CancelledError:
        # 用户主动中止：写一条取消事件，不要把运行标成失败。
        #
        # 中止可能由两处触发：本 consumer 的 `handle_abort`，或工具卡 HTTP
        # 端点（它先广播再直接收敛状态）。`cancel_run` 是幂等的，只有真正
        # 推进了状态的那一方写消息，避免前端收到重复的 run.cancelled。
        advanced = await database_sync_to_async(repo.cancel_run)(run_id, reason="用户中止")
        if advanced:
            partial = "".join(accumulated)
            # 取消路径同样落正文切段：否则带工具调用的运行被中止后刷新，
            # 历史投影拿不到 text_segments，工具卡又全堆到正文末尾。
            cancelled_segments = segment_tracker.split(partial)
            # profile 可能还是 None：取消若落在 `_build_profile` 完成前的
            # await 点（自动压缩/加载历史），没有画像就没有工具调用可落。
            cancelled_message = await database_sync_to_async(repo.append_message)(
                session_id, role="assistant", content=partial, run_id=run_id,
                tool_calls=(profile.drain_tool_calls() if profile is not None else []) or None,
                metadata={
                    "run_started_at": run_started_at,
                    "run_completed_at": timezone.now().isoformat(),
                    "run_status": "cancelled",
                    **({"text_segments": cancelled_segments} if cancelled_segments else {}),
                },
                idempotency_key=f"run-cancelled:{run_id}",
            )
            cancelled_payload = {
                "run_id": str(run_id),
                "seq": int(cancelled_message.seq or 0),
            }
            await consumer.send_envelope(EventType.RUN_CANCELLED, cancelled_payload)
            await _broadcast_session_event(
                session_id, EventType.RUN_CANCELLED, cancelled_payload,
            )
        else:
            await consumer.send_envelope(EventType.RUN_CANCELLED, {"run_id": str(run_id)})
        _mark_run_finished(session_id)
        raise
    except Exception as error:  # noqa: BLE001 - 运行失败要落库并告知用户
        Log.exception(f"[Agent] 运行失败 session={session_id} run={run_id}: {error}")
        from src.apps.agent.services.run_failure import record_run_failure

        # 失败前已完成的工具调用与正文切段一并落库：实时流里用户已经看到
        # 过这些工具卡，若失败路径不落，刷新后历史投影就把它们整段丢掉，
        # 与成功/取消路径不一致。
        failed_tool_calls = profile.drain_tool_calls() if profile is not None else []
        failed_segments = segment_tracker.split("".join(accumulated))
        receipt = await database_sync_to_async(record_run_failure)(
            run_id, error=str(error), response="".join(accumulated),
            tool_calls=failed_tool_calls or None,
            text_segments=failed_segments,
        )
        if receipt is None:
            _mark_run_finished(session_id)
            return
        failed_payload = {
            "run_id": str(run_id),
            "message": receipt.message,
            "seq": receipt.sequence,
        }
        _mark_run_finished(session_id)
        try:
            await consumer.send_envelope(EventType.RUN_FAILED, failed_payload)
        except Exception as delivery_error:
            Log.warning(f"[Agent] 失败回执直发中断 session={session_id}: {delivery_error}")
        await _broadcast_session_event(session_id, EventType.RUN_FAILED, failed_payload)
    finally:
        heartbeat.cancel()
        await asyncio.gather(heartbeat, return_exceptions=True)


async def handle_abort(consumer, data: Mapping[str, Any]) -> None:
    """中止当前会话正在进行的运行。"""
    task = _running_tasks.get(consumer.session_id)
    if task is None or task.done():
        from src.apps.agent.services.workflow import cancel_delegation

        payload = await database_sync_to_async(cancel_delegation)(consumer.user_id, consumer.session_id)
        if payload:
            await consumer.send_envelope(EventType.RUN_CANCELLED, payload)
            return
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.NO_RUNNING_TASK,
            "message": "当前没有进行中的回答",
        })
        return
    task.cancel()
    await consumer.send_envelope(EventType.RUN_ABORTING, {"session_id": consumer.session_id})


def _guard_requires_step_up(guard_id: str) -> bool:
    """按 Guard 快照判断当前决策是否需要二次验证。"""
    from src.apps.core.guard.models import GuardConfirmation, GuardRequest

    try:
        request = GuardRequest.objects.filter(id=guard_id).only("policy_snapshot").first()
        if request is not None:
            return bool((request.policy_snapshot or {}).get("step_up_required"))
        confirmation = GuardConfirmation.objects.filter(id=guard_id).only(
            "step_up_required"
        ).first()
    except (TypeError, ValueError):
        return False
    return bool(confirmation is not None and confirmation.step_up_required)


def _decide_guard_for_approval(
    approval_id: int,
    owner_id: int,
    decision: str,
    step_up_method: str,
) -> str:
    """把审批决策提交给 Guard；返回空字符串表示通过，否则为错误码。"""
    from src.apps.agent.models import AgentApproval, ApprovalStatus
    from src.apps.core.guard.services.entry import GuardEntry

    approval = AgentApproval.objects.filter(pk=approval_id).only(
        "id", "status", "metadata"
    ).first()
    if approval is None:
        return "approval_not_found"
    if approval.status != ApprovalStatus.PENDING:
        return ""
    guard_id = str((approval.metadata or {}).get("guard_id") or "")
    if not guard_id:
        return "guard_binding_missing"
    entry = GuardEntry()
    status = entry.get_status(guard_id)
    if status.status in {
        "rejected",
        "cancelled",
        "expired",
        "invalidated",
        "failed",
        "errored",
    }:
        return "guard_denied"
    if status.status in {"approved", "confirmed", "dispatched", "succeeded", "cooling"}:
        # 已经由 Guard 定案；本地审批与续跑统一交给 outbox 执行器，
        # 避免在冷静期结束前提前批准旧审批记录。
        return ""
    try:
        if status.subsystem == "approval":
            from src.apps.core.guard.approval.service import vote

            vote(
                guard_id,
                user_id=owner_id,
                decision="approve" if decision == "approve" else "reject",
                step_up_method=step_up_method,
            )
        elif decision == "approve":
            entry.confirm(
                guard_id,
                actor_user_id=owner_id,
                phrase="",
                step_up_method=step_up_method,
                confirmed_via="agent_approval",
            )
        else:
            entry.cancel_confirmation(guard_id, actor_user_id=owner_id)
    except Exception as exc:
        Log.warning(f"[Agent] Guard 审批决策失败 approval={approval_id}: {exc}")
        return "guard_decision_failed"
    return ""


_REMEMBER_GRANT_LIFETIMES = frozenset({"session", "until", "forever"})


def _is_superuser(user) -> bool:
    """判断用户是否为未禁用的超级管理员。"""
    from src.apps.core.authz.service import default_authorization_service as authz

    try:
        if user is not None and user.pk:
            return bool(authz.is_superuser(user))
    except Exception:
        return False
    return False


async def handle_confirm(consumer, data: Mapping[str, Any]) -> None:
    """处理审批决策，含服务端 step-up 校验。

    载荷：`approval_id` / `decision`（approve|reject）/ `otp_code`（可选）/
    `remember`（可选）/ `grant_lifetime`（可选：session|until|forever）。

    为什么 step-up 必须在服务端做：此前 OTP 只由前端先调 REST 校验、再把
    `otp_verified` 布尔值发过来，后端直接采信——一个伪造的 WebSocket 帧
    即可让系统级操作在未验证的情况下通过。现在按"信任窗 → OTP 实核"的
    顺序在服务端判定，前端传的布尔值不再有权威。

    Args:
        consumer: 消费者实例。
        data: 客户端载荷。
    """
    approval_id = data.get("approval_id")
    decision = str(data.get("decision") or "").strip().lower()
    if approval_id is None:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_REQUEST,
            "message": "缺少 approval_id",
        })
        return
    if decision not in ("approve", "reject"):
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_DECISION,
            "message": "decision 必须是 approve 或 reject",
        })
        return

    owner = await _load_owner(consumer)
    if owner is None:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.USER_UNAVAILABLE,
            "message": "当前用户不可用",
        })
        return

    from src.apps.agent.models import ApprovalStatus

    target_status = (
        ApprovalStatus.APPROVED if decision == "approve" else ApprovalStatus.REJECTED
    )
    remember = bool(data.get("remember"))
    grant_lifetime = "session"
    if target_status == ApprovalStatus.APPROVED and remember:
        raw_lifetime = data.get("grant_lifetime")
        grant_lifetime = (
            str(raw_lifetime).strip().lower()
            if raw_lifetime is not None and str(raw_lifetime).strip()
            else "session"
        )
        if grant_lifetime not in _REMEMBER_GRANT_LIFETIMES:
            await consumer.send_envelope(EventType.ERROR, {
                "code": ErrorCode.INVALID_REQUEST,
                "message": "grant_lifetime 必须是 session、until 或 forever",
            })
            return
        if grant_lifetime == "forever":
            is_super = await database_sync_to_async(_is_superuser)(owner)
            if not is_super:
                Log.warning(
                    f"[Agent] 非超管用户 user={owner.pk} 尝试授予 forever 预授权，已拒绝"
                )
                await consumer.send_envelope(EventType.ERROR, {
                    "code": ErrorCode.APPROVAL_FAILED,
                    "message": "只有超级管理员可以授予永久预授权",
                })
                return
            from src.apps.core.guard.config import get_preset

            is_strict = await database_sync_to_async(lambda: get_preset() == "strict")()
            if is_strict:
                Log.warning(
                    f"[Agent] 严格预设下禁止授予 forever 预授权 user={owner.pk}"
                )
                await consumer.send_envelope(EventType.ERROR, {
                    "code": ErrorCode.APPROVAL_FAILED,
                    "message": "严格预设下不允许授予永久预授权",
                })
                return

    # 只有批准才需要 step-up：拒绝是"什么都不做"，不该被验证码挡住。
    otp_verified = False
    if target_status == ApprovalStatus.APPROVED:
        outcome = await database_sync_to_async(_verify_approval_step_up)(
            owner,
            approval_id,
            str(data.get("otp_code") or ""),
            data.get("trust_seconds"),
        )
        if outcome.denial_code:
            await consumer.send_envelope(EventType.ERROR, {
                "code": outcome.denial_code,
                "message": outcome.message,
            })
            return
        otp_verified = outcome.verified

    from src.apps.agent.models import AgentApproval

    approval_meta = await database_sync_to_async(
        lambda: AgentApproval.objects.filter(
            pk=approval_id, approver=owner,
        ).values("status", "metadata").first()
    )()
    if approval_meta is None:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.APPROVAL_FAILED,
            "message": "审批不存在",
        })
        return
    already_approved = approval_meta.get("status") == ApprovalStatus.APPROVED
    metadata = approval_meta.get("metadata") or {}
    guard_id = str(metadata.get("guard_id") or "")
    guard_error = await database_sync_to_async(_decide_guard_for_approval)(
        approval_id,
        owner.pk,
        decision,
        "otp" if otp_verified else "",
    )
    if guard_error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.APPROVAL_FAILED,
            "message": (
                "审批已失效或已取消"
                if guard_error == "guard_denied"
                else "审批决策未通过 Guard 校验"
            ),
        })
        return

    if guard_id:
        # Guard 绑定存在时，本地批准/拒绝与续跑统一由 outbox 执行器完成。
        # 这里只反馈当前真实状态；执行器回写后会通过广播事件收敛前端。
        approval = await database_sync_to_async(
            lambda: AgentApproval.objects.filter(pk=approval_id, approver=owner).first()
        )()
        if approval is None:
            await consumer.send_envelope(EventType.ERROR, {
                "code": ErrorCode.APPROVAL_FAILED,
                "message": "审批不存在",
            })
            return
        local_status = str(approval.status)
        if local_status == ApprovalStatus.APPROVED:
            from src.apps.agent.services.approvals import broadcast_approval_decision

            await database_sync_to_async(broadcast_approval_decision)(
                approval.session_id, approval.pk, approval.status,
            )
        remembered = False
        if target_status == ApprovalStatus.APPROVED and remember:
            remembered = await database_sync_to_async(_remember_approval)(
                approval.pk,
                grant_lifetime=grant_lifetime,
                allow_guard_confirmed=True,
            )
        await consumer.send_envelope(EventType.APPROVAL_RESOLVED, {
            "approval_id": str(approval.pk),
            "status": local_status or ApprovalStatus.PENDING,
            "remembered": remembered,
        })
        return

    try:
        approval = await database_sync_to_async(repo.decide_approval)(
            approver=owner,
            approval_id=approval_id,
            status=target_status,
            otp_verified=otp_verified,
            reason=str(data.get("reason") or ""),
        )
    except repo.VersionConflict:
        # Guard 投票可能已由 outbox 执行器落库；同一决策的并发回写按幂等处理。
        approval = await database_sync_to_async(
            lambda: AgentApproval.objects.filter(pk=approval_id, approver=owner).first()
        )()
        if approval is None or approval.status != target_status:
            await consumer.send_envelope(EventType.ERROR, {
                "code": ErrorCode.APPROVAL_FAILED,
                "message": "该审批已被决策",
            })
            return
    except repo.NotFound as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.APPROVAL_FAILED,
            "message": str(error),
        })
        return

    # 跨 worker 唤醒：决策可能落在任意一个 worker，持有等待者的那个必须
    # 被广播叫醒。只写数据库不够——等待方不会主动去重读。
    from src.apps.agent.services.approvals import broadcast_approval_decision

    await database_sync_to_async(broadcast_approval_decision)(
        approval.session_id, approval.pk, approval.status,
    )

    # 预授权记忆：用户显式勾选时按指定作用域登记（session / until / forever），
    # 后续同工具同参数的调用不再弹框。系统级操作不登记（`has_approval` 侧也会拒绝命中）。
    remembered = False
    if target_status == ApprovalStatus.APPROVED and remember:
        remembered = await database_sync_to_async(_remember_approval)(
            approval.pk, grant_lifetime=grant_lifetime,
        )

    await consumer.send_envelope(EventType.APPROVAL_RESOLVED, {
        "approval_id": str(approval.pk),
        "status": approval.status,
        "remembered": remembered,
    })

    # 续跑：审批决策后把断掉的那一轮接上。唯一流程——工具需要审批时挂起
    # （本轮正常收尾），批准后在这里恢复执行。拒绝不续跑（没有工具要执行）。
    # 若 Guard outbox 已先一步批准并续跑，本路径不再重复执行。
    if not already_approved:
        await _resume_after_decision(consumer, owner, approval)


async def _resume_after_decision(consumer, owner, approval) -> None:
    """已批准的审批 → 恢复它挂起的那一轮工具执行。

    竞态处理：审批可能在挂起轮**尚未写完最终消息**时就被批准（用户点得
    快，而模型收尾还需要一次 LLM 往返）。此时直接续跑会与收尾轮交错，
    因此先等 originating run 到达终态（有界），再续跑。

    为什么不能像旧实现那样"run 未结束就静默跳过"：跳过意味着用户批准了
    却永远没有下文——审批被消费、工具永远不执行。这是正确性要求，不是
    优化。

    Args:
        consumer: consumer 实例。
        owner: 会话所属用户。
        approval: 已决策的审批记录。
    """
    from src.apps.agent.models import AgentRun, ApprovalStatus, RunStatus
    from src.apps.agent.services import approval_resume

    if approval.status != ApprovalStatus.APPROVED:
        # 拒绝/取消/过期都不需要执行任何工具。
        return

    async def _wait_run_terminal() -> bool:
        """等待 originating run 到达终态；超时返回 False。"""
        deadline = asyncio.get_event_loop().time() + _RESUME_RUN_WAIT_SECONDS
        while asyncio.get_event_loop().time() < deadline:
            def _status() -> str:
                """读 originating run 的当前状态。"""
                run = AgentRun.objects.filter(pk=approval.run_id).only("id", "status").first()
                return str(run.status) if run is not None else ""

            if await database_sync_to_async(_status, thread_sensitive=False)() in RunStatus.TERMINAL:
                return True
            await asyncio.sleep(_RESUME_RUN_POLL_SECONDS)
        return False

    if not await _wait_run_terminal():
        Log.error(
            f"[Agent] 审批 {approval.pk} 的挂起轮 {approval.run_id} 未在限时内收敛，"
            "续跑放弃——请检查该运行是否卡死",
        )
        # 放弃必须让用户知道：审批已批准却迟迟没有下文，静默等于
        # "批准了却没下文"。发 error 信封让前端把状态收敛并提示重试。
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.COMMAND_FAILED,
            "message": "审批已批准，但对应的运行未能收敛，无法恢复执行；请重试或新建会话",
        })
        return
    try:
        await approval_resume.resume_after_approval(
            approval.pk, consumer=consumer, owner=owner,
        )
    except Exception as error:  # noqa: BLE001 - 续跑失败不能吞掉决策本身
        Log.exception(f"[Agent] 审批续跑异常 approval={approval.pk}: {error}")
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.COMMAND_FAILED,
            "message": f"审批已记录，但恢复执行失败：{error}",
        })


def _remember_approval(
    approval_id: int,
    grant_lifetime: str = "session",
    *,
    allow_guard_confirmed: bool = False,
) -> bool:
    """把一次已批准调用登记为 Guard 预授权（系统级操作跳过，非超管禁止 forever）。"""
    from src.apps.agent.guard_handlers import build_agent_tool_call_kind
    from src.apps.agent.models import AgentApproval, ApprovalStatus
    from src.apps.agent.tools.base import RiskLevel
    from src.apps.auth.service import is_super_admin_user
    from src.apps.core.guard.contracts import GrantLifetime, Risk, ScopeRef
    from src.apps.core.guard.models import GuardGrant
    from src.apps.core.guard.services.grants import (
        grant_fingerprint,
        issue_grant,
        models_q_expiry,
    )

    lifetime = str(grant_lifetime or GrantLifetime.SESSION.value).strip().lower()
    if lifetime not in _REMEMBER_GRANT_LIFETIMES:
        Log.warning(f"[Agent] 非法预授权有效期类型 lifetime={lifetime!r}")
        return False

    query = AgentApproval.objects.select_related("tool_call").filter(pk=approval_id)
    if not allow_guard_confirmed:
        query = query.filter(status=ApprovalStatus.APPROVED)
    else:
        query = query.filter(
            status__in=(ApprovalStatus.PENDING, ApprovalStatus.APPROVED)
        )
    approval = query.first()
    if approval is None or approval.tool_call is None:
        return False
    if approval.status != ApprovalStatus.APPROVED:
        guard_id = str((approval.metadata or {}).get("guard_id") or "")
        if not guard_id:
            return False
        from src.apps.core.guard.models import GuardConfirmation, GuardRequest

        guard_ok = (
            GuardConfirmation.objects.filter(
                id=guard_id,
                status__in=("confirmed", "dispatched", "succeeded"),
            ).exists()
            or GuardRequest.objects.filter(
                id=guard_id,
                status__in=("approved", "dispatched", "succeeded"),
            ).exists()
        )
        if not guard_ok:
            return False
    tool_call = approval.tool_call
    if str(tool_call.risk_level) in {
        str(RiskLevel.DANGER.value),
        str(RiskLevel.SYSTEM.value),
    }:
        Log.info(
            f"[Agent] 高危/系统级操作不登记预授权 tool={tool_call.tool_name} risk={tool_call.risk_level}",
        )
        return False
    if lifetime == GrantLifetime.FOREVER.value:
        from src.apps.core.guard.config import get_preset

        if not approval.approver_id or not is_super_admin_user(int(approval.approver_id)):
            Log.warning(
                f"[Agent] 非超管用户 user={approval.approver_id} 不允许登记 forever 预授权"
            )
            return False
        if get_preset() == "strict":
            Log.warning(
                f"[Agent] 严格预设下禁止登记 forever 预授权 user={approval.approver_id}"
            )
            return False
    metadata = dict(approval.metadata or {})
    args_digest = str(metadata.get("args_digest") or "")
    if not args_digest:
        from src.apps.agent.tools.approval_flow import _args_digest

        args_digest = _args_digest(dict(tool_call.args_redacted or {}))
    if not args_digest or not approval.approver_id:
        return False
    if lifetime == GrantLifetime.SESSION.value and not approval.session_id:
        return False
    kind = build_agent_tool_call_kind()
    fingerprint = grant_fingerprint(
        kind,
        {"tool_name": str(tool_call.tool_name), "args_digest": args_digest},
    )
    existing = GuardGrant.objects.filter(
        kind_id=kind.id,
        grantee_user_id=approval.approver_id,
        lifetime=lifetime,
        match_fingerprint=fingerprint,
        revoked_at__isnull=True,
    )
    if lifetime == GrantLifetime.SESSION.value:
        existing = existing.filter(session_ref=str(approval.session_id))
    elif lifetime == GrantLifetime.UNTIL.value:
        existing = existing.filter(models_q_expiry(timezone.now()))
    if existing.exists():
        return True
    risk = {
        str(RiskLevel.READ.value): Risk.LOW,
        str(RiskLevel.WRITE.value): Risk.MEDIUM,
        str(RiskLevel.DANGER.value): Risk.HIGH,
        str(RiskLevel.SYSTEM.value): Risk.CRITICAL,
    }.get(str(tool_call.risk_level), Risk.LOW)
    expires_at = (
        timezone.now() + timedelta(hours=24)
        if lifetime == GrantLifetime.UNTIL.value
        else None
    )
    issue_grant(
        kind_id=kind.id,
        scope=ScopeRef(kind="system", id="agent"),
        grantee_user_id=int(approval.approver_id),
        lifetime=lifetime,
        max_risk=risk,
        issued_by=int(approval.approver_id),
        issued_via="agent_session_memory",
        session_ref=(
            str(approval.session_id)
            if lifetime == GrantLifetime.SESSION.value
            else ""
        ),
        expires_at=expires_at,
        match_fingerprint=fingerprint,
    )
    return True


@dataclass(frozen=True)
class StepUpOutcome:
    """一次审批 step-up 校验的结果。

    Attributes:
        verified: 是否已完成二次验证（或命中信任窗）。
        denial_code: 拒绝时的错误码；None 表示通过。
        message: 拒绝说明。
    """

    verified: bool
    denial_code: str | None = None
    message: str = ""


def _verify_approval_step_up(
    owner,
    approval_id,
    otp_code: str,
    trust_seconds=None,
) -> StepUpOutcome:
    """服务端校验审批所需的二次验证。

    顺序（先便宜后昂贵，先信任后实核）：
    1. 读审批记录，判断它是否本来就需要 step-up（`metadata.requires_step_up`）；
       不需要的直接通过——普通写操作的审批不该被验证码挡住。
    2. 命中信任窗则跳过输码（窗口由用户此前显式选择时长）。
    3. 否则实核 OTP；成功后按本次请求登记的时长延长窗口。

    Args:
        owner: 审批人（会话所属用户）。
        approval_id: 审批主键。
        otp_code: 用户输入的验证码；空串表示没输。
        trust_seconds: 本次验证成功后要登记的窗口时长；None 表示用默认窗口，0 表示仅本次。

    Returns:
        StepUpOutcome：校验结果。
    """
    from src.apps.agent.models import AgentApproval
    from src.apps.core.two_factor.trust import trust_active

    approval = AgentApproval.objects.filter(
        pk=approval_id, approver=owner,
    ).only("id", "metadata").first()
    if approval is None:
        # 归属不符按"不存在"处理，与决策路径同一口径。
        return StepUpOutcome(
            verified=False,
            denial_code=ErrorCode.APPROVAL_FAILED,
            message="审批不存在",
        )
    metadata = dict(approval.metadata or {})
    guard_id = str(metadata.get("guard_id") or "")
    if not bool(metadata.get("requires_step_up")) and not (
        guard_id and _guard_requires_step_up(guard_id)
    ):
        return StepUpOutcome(verified=True)

    user_id = int(getattr(owner, "pk", 0) or 0)
    if trust_active(user_id):
        # 窗内免输码：这是刻意的可用性设计（见 apps/core/two_factor/trust.py）。
        Log.debug(f"[Agent] 审批 step-up 命中信任窗 user={user_id} approval={approval_id}")
        return StepUpOutcome(verified=True)

    if not otp_code:
        return StepUpOutcome(
            verified=False,
            denial_code=ErrorCode.APPROVAL_FAILED,
            message="该操作需要二次验证：请在信任窗过期后输入验证码",
        )
    from src.apps.auth.services.two_factor import verify_two_factor

    if not verify_two_factor(
        owner, otp_code, purpose="operation",
        method="", trust_seconds=(
            trust_seconds if trust_seconds is not None else None
        ),
    ):
        return StepUpOutcome(
            verified=False,
            denial_code=ErrorCode.APPROVAL_FAILED,
            message="二次验证未通过，请检查验证码",
        )
    return StepUpOutcome(verified=True)


async def handle_mode_switch(consumer, data: Mapping[str, Any]) -> None:
    """切换会话模式（build / plan）。"""
    mode = str(data.get("mode") or "").strip()
    from src.apps.agent.models import SessionMode

    if mode not in SessionMode.ALL:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.INVALID_MODE,
            "message": f"不支持的模式: {mode or '(空)'}",
        })
        return

    owner = await _load_owner(consumer)
    if owner is None:
        return
    session = await database_sync_to_async(repo.get_session)(owner, consumer.session_id)
    updated = await database_sync_to_async(repo.update_session)(
        owner, consumer.session_id, expected_version=session.version, mode=mode,
    )
    await consumer.send_envelope(EventType.SESSION_MODE_CHANGED, {
        "session_id": consumer.session_id,
        "mode": updated.mode,
    })


async def handle_compact(consumer, data: Mapping[str, Any]) -> None:
    """手动触发上下文压缩。

    摘要由模型生成（规则截断会把因果链拦腰斩断），完成后旧消息不再投喂。
    失败必须明确回报——静默失败会让用户以为上下文已经压缩过。
    """
    from src.apps.agent.models import AgentRun,RunStatus

    if set(data)-{"type"}:
        await consumer.send_envelope(EventType.ERROR,{"code":ErrorCode.COMMAND_FAILED,"message":"压缩命令包含未知参数"})
        return
    active=await database_sync_to_async(AgentRun.objects.filter(session_id=consumer.session_id,status__in=(RunStatus.RUNNING,RunStatus.QUEUED,RunStatus.WAITING_APPROVAL)).exists)()
    if _is_run_active(consumer.session_id) or active:
        await consumer.send_envelope(EventType.ERROR,{"code":ErrorCode.COMMAND_FAILED,"message":"当前会话正在处理消息，请结束后再整理上下文"})
        return
    owner = await _load_owner(consumer)
    if owner is None:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.USER_UNAVAILABLE,
            "message": "当前用户不可用",
        })
        return

    from src.apps.agent.services import compaction

    from src.apps.agent.llm import DEFAULT_CONTEXT_WINDOW

    session = await database_sync_to_async(repo.get_session)(owner, consumer.session_id)
    try:
        await database_sync_to_async(ensure_model_allowed)(
            int(owner.id), session.provider_key, session.model_name,
        )
        resolved = await database_sync_to_async(resolve_model)(
            session.provider_key, session.model_name, purpose="compact",
        )
    except PermissionError as error:
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.MODEL_FORBIDDEN,
            "message": f"压缩需要模型生成摘要：{error}",
        })
        return

    try:
        result = await compaction.compact(
            owner, consumer,
            session_id=consumer.session_id,
            model=resolved.model,
            window_tokens=resolved.context_window or DEFAULT_CONTEXT_WINDOW,
        )
    except Exception as error:  # noqa: BLE001 - 压缩失败要如实回报
        Log.exception(f"[Agent] 压缩失败 session={consumer.session_id}: {error}")
        await consumer.send_envelope(EventType.ERROR, {
            "code": ErrorCode.COMMAND_FAILED,
            "message": f"压缩失败：{error}",
        })
        return
    if result is None:
        return  # skipped 事件已由 compact 发出

    await consumer.send_envelope("compaction.completed", {
        "boundary_seq": result.boundary_seq,
        "summarized_count": result.summarized_count,
        "summary": result.summary[:2000],
    })


async def handle_answer(consumer: AgentChatConsumer, data: Mapping[str, object]) -> None:
    """校验当前用户与会话的提问归属，持久化回答后广播回执。"""
    from src.apps.agent.services.questions import submit_answer

    try:
        receipt = await database_sync_to_async(submit_answer)(
            consumer.user_id, consumer.session_id, data,
        )
    except (ValueError, PermissionError, ValidationError) as error:
        await consumer.send_envelope(EventType.FORM_RESPONSE, {"client_request_id":str(data.get("client_request_id") or "")[:64],"kind":"question","ok":False,"error":str(error)})
        return
    payload={"client_request_id":str(data.get("client_request_id") or ""),"kind":"question","ok":True,"receipt":{"request_id":receipt.request_id,"answered":True,"status":"answered","answers":receipt.answers,"run_id":str(receipt.run_id or ""),"version":1}}
    await _broadcast_form_response(consumer,payload)


async def _broadcast_form_response(consumer: AgentChatConsumer, payload: Mapping[str, object]) -> None:
    """提交结果独立于消息序号，在各会话窗口间同步。"""
    try:
        await consumer.send_envelope(EventType.FORM_RESPONSE,payload)
    except Exception as error:
        Log.warning(f"[Agent] 表单结果直发中断 session={consumer.session_id}: {error}")
    try:
        await _broadcast_session_event(consumer.session_id,EventType.FORM_RESPONSE,payload)
    except Exception as error:
        Log.warning(f"[Agent] 表单结果广播中断 session={consumer.session_id}: {error}")


async def handle_ui_response(consumer: AgentChatConsumer, data: Mapping[str, object]) -> None:
    """保存受控界面回答，再从同一用户消息开始后续运行。"""
    from src.apps.agent.services.ui_responses import UiResponseSerializer,prepare_ui_response,claim_ui_run

    request_id=str(data.get("client_request_id") or "")[:64]
    try:
        serializer=UiResponseSerializer(data=dict(data))
        serializer.is_valid(raise_exception=True)
        owner=await _load_owner(consumer)
        if owner is None:
            raise ValueError("当前用户不可用")
        session=await database_sync_to_async(repo.get_session)(owner,consumer.session_id)
        receipt=await database_sync_to_async(prepare_ui_response)(int(owner.pk),consumer.session_id,data)
        claimed=await database_sync_to_async(claim_ui_run)(int(owner.pk),consumer.session_id,receipt.run_id)
        if claimed:
            try:
                # 与挂起续跑同口径：授权可能在表单填写期间被撤销，先校验
                # 模型授权再解析，否则这一轮会用未授权模型跑完并记账。
                await database_sync_to_async(ensure_model_allowed)(
                    int(owner.pk),session.provider_key,session.model_name,
                )
                resolved=await database_sync_to_async(resolve_model)(session.provider_key,session.model_name,purpose="chat")
                await _launch_prepared_run(consumer,owner,session,receipt.run_id,resolved,receipt.prompt,receipt.sequence)
            except Exception as error:
                failure=await database_sync_to_async(record_run_failure)(receipt.run_id,error=str(error))
                if failure is not None:
                    failed={"run_id":str(receipt.run_id),"message":failure.message,"seq":failure.sequence}
                    try:
                        await consumer.send_envelope(EventType.RUN_FAILED,failed)
                    except Exception:
                        pass
                    try:
                        await _broadcast_session_event(consumer.session_id,EventType.RUN_FAILED,failed)
                    except Exception as delivery_error:
                        Log.warning(f"[Agent] 失败结果广播中断 session={consumer.session_id}: {delivery_error}")
    except (ValueError,PermissionError,ValidationError,repo.NotFound,repo.VersionConflict) as error:
        message="提交内容无效，请检查必填项和选择项" if isinstance(error,ValidationError) else str(error)
        await consumer.send_envelope(EventType.FORM_RESPONSE,{"client_request_id":request_id,"kind":"ui","ok":False,"error":message})
        return
    await _broadcast_form_response(consumer,{"client_request_id":request_id,"kind":"ui","ok":True,"receipt":receipt.payload()})


async def handle_form_state(consumer:AgentChatConsumer,data:Mapping[str,object])->None:
    """恢复已加载表单在连接空隙期间发生的状态变化。"""
    from src.apps.agent.services.ui_responses import read_form_state

    request_id=str(data.get("client_request_id") or "")[:64]
    try:
        state=await database_sync_to_async(read_form_state)(consumer.user_id,consumer.session_id,data)
    except (ValueError,PermissionError,ValidationError,repo.NotFound) as error:
        await consumer.send_envelope(EventType.FORM_RESPONSE,{"client_request_id":request_id,"kind":"state","ok":False,"error":str(error)})
        return
    await consumer.send_envelope(EventType.FORM_RESPONSE,{"client_request_id":request_id,"kind":"state","ok":True,"receipt":state})


__all__ = [
    "abort_running",
    "handle_abort",
    "handle_answer",
    "handle_ui_response",
    "handle_form_state",
    "handle_compact",
    "handle_confirm",
    "handle_mode_switch",
    "handle_send",
]
