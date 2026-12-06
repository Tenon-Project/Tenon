"""向用户提问工具（阻塞与异步双模式）。

用户的两类诉求需要两种模式，缺一不可：

**阻塞模式**（`deferred=False`）：Agent 停下来等答案。
  适合"要操作哪台节点"——不定就没法继续。返回时带答案。

**异步模式**（`deferred=True`）：Agent 先按当前最佳判断继续做，用户回答后
  再回头修正那一处。用户明确要求的能力：「无论用户是否回答，都先做，
  用户回答了再反过来修改那一处」。
  适合"这个超时值你想设 30 还是 60"——先选个合理的往下走，用户改主意了
  再调整。返回时带 `assumed_answer` 让模型知道自己先假设了什么。

为什么异步模式必须落库：答案可能几小时后才到，那时原 run 已结束。只有
`AgentQuestion` 表能在后续 run 里让 Agent 读到"用户当时怎么答的"，并据此
修正已做的决定。

跨线程唤醒的坑：工具 handler 在 `execute_tool` 里被 `asyncio.run` 到独立
线程执行，而答案由 consumer 在事件循环线程填入。`asyncio.Event` 不能跨
线程 set——用它会导致答案永远唤不醒等待方。这里用 `threading.Event`。
"""
from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass, field
from typing import Mapping

from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
from src.util.logger import Log


MODULE_ID = "host.ask"
CATEGORY = "planning"

#: 单次提问的数量上限。再多用户没耐心读完。
MAX_QUESTIONS = 4

#: 单问题的选项上限。
MAX_OPTIONS = 4

#: 阻塞模式下等待用户回答的默认超时（秒）。
ANSWER_TIMEOUT_SECONDS = 300

#: 异步提问的答案回收窗口（秒）。超时后按"用户不打算回答"处理。
DEFERRED_EXPIRY_SECONDS = 24 * 3600

#: 进程内等待信号：request_id → 答案容器。仅阻塞模式使用。
_pending: dict[str, "AnswerBox"] = {}


@dataclass
class AnswerBox:
    """一个等待中的提问（阻塞模式）。

    **用 `threading.Event` 而不是 `asyncio.Event`**：工具 handler 在
    `execute_tool` 里被 `asyncio.run` 到独立线程执行（见 gate.py），而
    `resolve_answer` 由 consumer 在事件循环线程里调用。`asyncio.Event`
    不能跨线程 set，用它会导致答案永远唤不醒等待方。

    Attributes
    ----------
    event:
        答案到达时置位（线程安全）。
    answers:
        用户回答；未回答时为空 dict。
    """

    event: threading.Event = field(default_factory=threading.Event)
    answers: dict[str, str] = field(default_factory=dict)

    def resolve(self, answers: dict[str, str]) -> None:
        """填入答案并唤醒等待方。"""
        self.answers = {str(key): str(value) for key, value in answers.items()}
        self.event.set()


def resolve_answer(request_id: str, answers: Mapping[str, str]) -> dict[str, object]:
    """填入答案并唤醒等待方（供 WS 命令调用）。

    同时处理两种模式：
    - 阻塞：唤醒进程内等待者
    - 异步：把答案落库（`AgentQuestion.status → answered`），供后续 run 读取

    Parameters
    ----------
    request_id:
        提问标识。
    answers:
        问题 id → 用户回答。

    Returns
    -------
    dict[str, object]
        含 `delivered`（是否唤醒了等待者）与 `mode`（`blocking` / `deferred`）。
    """
    normalized = {str(key): str(value) for key, value in answers.items()}

    # 异步模式：答案只需要落库，没有等待者。
    persisted = _persist_deferred_answer(request_id, normalized)
    if persisted is not None:
        return {"delivered": True, "mode": "deferred"}

    box = _pending.get(str(request_id))
    if box is None:
        return {"delivered": False, "mode": ""}
    box.resolve(normalized)
    return {"delivered": True, "mode": "blocking"}


def deliver_recorded_answer(request_id: str, answers: Mapping[str, str]) -> None:
    """数据库提交后唤醒同进程的等待者，不再次写入业务状态。"""
    box = _pending.get(request_id)
    if box is not None and not box.event.is_set():
        box.resolve(answers)


def _new_request_id() -> str:
    """生成提问标识。"""
    import uuid

    return str(uuid.uuid4())


def _validate_questions(raw: object) -> list[dict[str, object]]:
    """校验问题结构。

    Parameters
    ----------
    raw:
        模型传来的 `questions` 数组。

    Returns
    -------
    list[dict[str, object]]
        规范化后的问题。

    Raises
    ------
    ValueError
        结构不合法时抛出。
    """
    if not isinstance(raw, list) or not raw:
        raise ValueError("必须提供至少 1 个问题")
    if len(raw) > MAX_QUESTIONS:
        raise ValueError(f"一次最多提问 {MAX_QUESTIONS} 个问题")

    normalized: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ValueError("问题必须是对象")
        question_id = str(item.get("id") or f"q{index + 1}").strip()
        question_text = str(item.get("question") or "").strip()
        header = str(item.get("header") or "").strip()
        if not question_text:
            raise ValueError(f"问题 {question_id} 缺少 question 文本")
        if question_id in seen_ids:
            raise ValueError(f"问题 id 重复: {question_id}")
        seen_ids.add(question_id)

        options_raw = item.get("options")
        options: list[dict[str, str]] = []
        if isinstance(options_raw, list):
            if len(options_raw) > MAX_OPTIONS:
                raise ValueError(
                    f"问题 {question_id} 的选项超过 {MAX_OPTIONS} 个"
                )
            for option in options_raw:
                if not isinstance(option, Mapping):
                    continue
                label = str(option.get("label") or "").strip()
                if not label:
                    continue
                options.append({
                    "label": label,
                    "description": str(option.get("description") or "").strip(),
                })

        normalized.append({
            "id": question_id,
            "question": question_text,
            "header": header[:40],
            "options": options,
            "multi_select": bool(item.get("multi_select") is True),
        })
    return normalized


def _next_inline_option(question: Mapping[str, object]) -> str:
    """异步模式下给出"先按这个走"的默认假设。

    优先取第一个选项：模型给的选项顺序通常已按推荐度排列。没有选项时
    返回空串——此时模型应自己写一个假设。

    Parameters
    ----------
    question:
        规范化后的问题。

    Returns
    -------
    str
        默认假设；无选项时为空串。
    """
    options = question.get("options")
    if isinstance(options, list) and options:
        first = options[0]
        if isinstance(first, Mapping):
            return str(first.get("label") or "")
    return ""


def _persist_deferred_answer(request_id: str, answers: dict[str, str]) -> object | None:
    """把异步提问的答案落库。

    Parameters
    ----------
    request_id:
        提问标识。
    answers:
        回答。

    Returns
    -------
    object | None
        落库成功返回记录；不是异步提问或已结算时返回 None。
    """
    from django.utils import timezone

    from src.apps.agent.models import AgentQuestion, QuestionStatus

    try:
        record = AgentQuestion.objects.filter(
            request_id=str(request_id), deferred=True,
        ).exclude(status__in=QuestionStatus.SETTLED).first()
    except Exception as error:  # noqa: BLE001 - 表未就绪时退化为阻塞路径
        Log.warning(f"[Agent] 异步提问答案落库失败 request={request_id}: {error}")
        return None
    if record is None:
        return None
    record.answers = answers
    record.status = QuestionStatus.ANSWERED
    record.answered_at = timezone.now()
    record.save(update_fields=["answers", "status", "answered_at"])
    return record


def _record_question(
    context: ToolContext,
    *,
    request_id: str,
    questions: list[dict[str, object]],
    deferred: bool,
    assumed: dict[str, str],
) -> None:
    """把提问写入 `AgentQuestion` 表。

    阻塞与异步都落库：阻塞的用于审计（谁在什么时候问了什么、答了什么），
    异步的用于后续 run 读取答案。

    Parameters
    ----------
    context:
        运行上下文。
    request_id:
        提问标识。
    questions:
        规范化后的问题。
    deferred:
        是否异步。
    assumed:
        异步模式下的先行假设。
    """
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.agent.models import AgentQuestion, QuestionStatus

    if context.session_id is None:
        return
    try:
        AgentQuestion.objects.create(
            session_id=context.session_id,
            run_id=context.run_id,
            request_id=str(request_id),
            questions=questions,
            deferred=bool(deferred),
            status=QuestionStatus.DEFERRED if deferred else QuestionStatus.PENDING,
            assumed_answer=dict(assumed),
            expires_at=timezone.now() + timedelta(
                seconds=DEFERRED_EXPIRY_SECONDS if deferred else ANSWER_TIMEOUT_SECONDS,
            ),
        )
    except Exception as error:  # noqa: BLE001 - 记录失败不应阻断提问
        Log.warning(f"[Agent] 提问落库失败 request={request_id}: {error}")


async def _run_sync(func, /, *args, **kwargs):
    """在线程池里执行同步函数。

    本模块需要同时支持两种调用环境：
    - 生产：工具 handler 被 `execute_tool` 放进线程池，内部 `asyncio.run`
    - 测试/其它：直接 `await ask_user(...)`

    同步的 ORM 调用与 `send_to_group_sync` 在事件循环线程里都会报错。
    统一走 `sync_to_async` 让两种环境行为一致。

    Parameters
    ----------
    func:
        同步函数。
    *args / **kwargs:
        转发给 `func` 的参数。

    Returns
    -------
    object
        `func` 的返回值。
    """
    from asgiref.sync import sync_to_async

    return await sync_to_async(_invoke, thread_sensitive=False)(func, args, kwargs)


def _invoke(func, args: tuple, kwargs: dict):
    """在目标线程里真正调用函数（避免 sync_to_async 的参数限制）。"""
    return func(*args, **kwargs)


async def ask_user(
    context: ToolContext,
    questions: object,
    *,
    deferred: bool = False,
    timeout_seconds: float = ANSWER_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """向用户提问。

    阻塞模式等答案；异步模式立即返回并给出先行假设。

    Parameters
    ----------
    context:
        运行上下文；需要 session_id 才能广播到正确的会话。
    questions:
        `questions` 数组。
    deferred:
        True 为异步模式（不等答案）。
    timeout_seconds:
        阻塞模式的等待上限。

    Returns
    -------
    dict[str, object]
        阻塞：`answered` / `answers` / `unanswered`。
        异步：`answered=False` / `deferred=True` / `assumed_answer` 与
        `note`（告诉模型可以继续，用户回答后需回来修正）。
    """
    normalized = _validate_questions(questions)
    if context.session_id is None:
        return {
            "answered": False,
            "reason": "当前上下文没有会话，无法向用户提问",
            "questions": normalized,
        }

    request_id = _new_request_id()
    broadcast_payload: dict[str, object] = {
        "request_id": request_id,
        "questions": normalized,
        "deferred": bool(deferred),
    }

    if deferred:
        assumed = {
            str(item["id"]): _next_inline_option(item) for item in normalized
        }
        broadcast_payload["assumed_answer"] = assumed
        # 落库与广播都是同步调用：`ask_user` 是 async 函数，直接在这里调
        # ORM 会抛 `SynchronousOnlyOperation`，调 `send_to_group_sync` 会抛
        # "AsyncToSync in the same thread as an async event loop"。统一挪到
        # 线程池，这样无论调用方是线程池里的 handler 还是直接 await 的
        # 测试，行为都一致。
        await _run_sync(
            _record_question,
            context,
            request_id=request_id,
            questions=normalized,
            deferred=True,
            assumed=assumed,
        )
        await _run_sync(_broadcast, context.session_id, "question_asked", broadcast_payload)
        return {
            "answered": False,
            "deferred": True,
            "request_id": request_id,
            "assumed_answer": assumed,
            "questions": normalized,
            "note": (
                "问题已发给用户，尚未收到回答。assumed_answer 仅是候选假设，不是用户决定或审批。"
                "可继续不依赖答案的工作；仅在已授权范围内对可逆的偏好使用假设，后续收到回答时核对调整。"
            ),
        }

    box = AnswerBox()
    _pending[request_id] = box
    await _run_sync(
        _record_question,
        context,
        request_id=request_id,
        questions=normalized,
        deferred=False,
        assumed={},
    )
    await _run_sync(_broadcast, context.session_id, "question_asked", broadcast_payload)

    try:
        # 等待线程事件：`asyncio.to_thread` 把阻塞等待挪到线程池，
        # 事件循环仍能处理其它请求。
        #
        # 注意 `threading.Event.wait(timeout)` 超时返回 False 而不是抛错，
        # 因此必须检查**事件是否真的置位**——否则会把"超时"误判成
        # "有答案"，让模型拿到空答案继续瞎猜。
        signaled = await asyncio.wait_for(
            asyncio.to_thread(box.event.wait, float(timeout_seconds)),
            timeout=float(timeout_seconds) + 5,
        )
    except asyncio.TimeoutError:
        signaled = False

    if not signaled or not box.event.is_set():
        _pending.pop(request_id, None)
        await _run_sync(_expire_question, request_id)
        return {
            "answered": False,
            "reason": f"等待用户回答超时（{int(timeout_seconds)} 秒）",
            "request_id": request_id,
            "questions": normalized,
        }
    _pending.pop(request_id, None)

    # 校验回答覆盖了所有问题：缺答的问题明确标出，不要静默补默认值。
    missing = [
        item["id"] for item in normalized if item["id"] not in box.answers
    ]
    payload: dict[str, object] = {
        "answered": True,
        "request_id": request_id,
        "answers": box.answers,
    }
    if missing:
        payload["unanswered"] = missing
    return payload


def _expire_question(request_id: str) -> None:
    """把超时的提问标记为过期。"""
    from django.utils import timezone

    from src.apps.agent.models import AgentQuestion, QuestionStatus

    try:
        AgentQuestion.objects.filter(
            request_id=str(request_id), status=QuestionStatus.PENDING,
        ).update(status=QuestionStatus.EXPIRED, answered_at=timezone.now())
    except Exception as error:  # noqa: BLE001 - 标记失败不影响超时返回
        Log.warning(f"[Agent] 提问过期标记失败 request={request_id}: {error}")


def _broadcast(session_id, command: str, payload: dict[str, object]) -> None:
    """把提问推到会话广播组。"""
    try:
        from src.apps.core.realtime.channels_adapter import default_channels_node_adapter

        default_channels_node_adapter.send_to_group_sync(
            f"agent_session_{session_id}",
            {"type": "agent_session_control", "payload": {"command": command, **payload}},
        )
    except Exception as error:  # noqa: BLE001 - 广播失败仍有轮询/超时兜底
        Log.warning(f"[Agent] 提问广播失败 session={session_id}: {error}")


def pending_answers(session_id: int | None) -> dict[str, dict[str, str]]:
    """原子领取会话"用户已回答、但还没被消费"的异步提问答案。

    工具在每轮开始前调用它，把答案注入上下文：这样用户几小时前回答的
    问题，Agent 在下一轮就能看到并按需修正。

    **领取发生在读取时**：在行锁内判断"未消费"并立即置位。两个并发 run
    同时领取同一条答案时，后到的会看到 `consumed=True` 而跳过——先到的
    拿到答案，后到的看到空集。若改为"读出来再标记"，两个 run 都会注入
    同一答案，用户会看到同一条回答被重复采纳。

    用行锁而不是 JSON 键查询：`metadata__consumed` 这类 JSON 路径比较在
    SQLite 与 PostgreSQL 上对布尔值的序列化行为不一致（"键不存在"与
    "值为 false"的匹配结果不同），行锁 + Python 判断在两种后端语义一致。

    Parameters
    ----------
    session_id:
        会话主键；None 表示没有会话上下文，返回空。

    Returns
    -------
    dict[str, dict[str, str]]
        request_id → 答案。空的表示没有可领取的答案。
    """
    from django.db import transaction

    from src.apps.agent.models import AgentQuestion, QuestionStatus

    if session_id is None:
        return {}
    result: dict[str, dict[str, str]] = {}
    candidate_ids = list(
        AgentQuestion.objects.filter(
            session_id=session_id,
            deferred=True,
            status=QuestionStatus.ANSWERED,
        ).order_by("id").values_list("id", flat=True)[:20]
    )
    for record_id in candidate_ids:
        with transaction.atomic():
            record = (
                AgentQuestion.objects.select_for_update()
                .filter(pk=record_id)
                .first()
            )
            if record is None:
                continue
            metadata = record.metadata if isinstance(record.metadata, dict) else {}
            if metadata.get("consumed") is True:
                continue
            if not (isinstance(record.answers, dict) and record.answers):
                continue
            AgentQuestion.objects.filter(pk=record.pk).update(
                metadata={**metadata, "consumed": True},
            )
        result[str(record.request_id)] = {
            str(key): str(value) for key, value in record.answers.items()
        }
    return result


def _tool_ask_user(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """工具层入口。

    注意：这是同步 handler，但需要 await 等待答案。同步 handler 在
    `execute_tool` 里被放进线程池执行（见 gate.py），因此这里
    `asyncio.run` 不冲突。

    Raises
    ------
    ValueError
        问题结构不合法时抛出。
    """
    return asyncio.run(ask_user(
        context,
        args.get("questions"),
        deferred=bool(args.get("deferred") is True),
    ))


ASK_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="ask_user",
        description=(
            "向用户确认工具无法查明的目标、范围或关键取舍。问题应自包含，一次集中询问相关事项。\n"
            "给 2-4 个选项比让用户自由输入更省事；选项要写清后果差异。\n"
            "不要用它问本来能从工具查到的东西——先去查。\n"
            "\n"
            "`deferred=false`（默认）：停下来等答案。适合不定就没法继续的情况。\n"
            "`deferred=true`：立即返回，仅适用于不阻塞任务的可逆偏好；"
            "assumed_answer 来自首个选项，不是用户已回答。可继续独立工作，必要决定仍须等待回答。"
            "不要用本工具替代宿主审批；超时或 unanswered 不代表同意。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "questions": {
                    "type": "array",
                    "description": "要问的问题（1-4 个）",
                    "minItems": 1,
                    "maxItems": MAX_QUESTIONS,
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {
                                "type": "string",
                                "description": "问题标识，回答里按它对应",
                                "maxLength": 32,
                            },
                            "question": {
                                "type": "string",
                                "description": "完整问题文本",
                                "minLength": 1,
                                "maxLength": 1000,
                            },
                            "header": {
                                "type": "string",
                                "description": "简短标题（最多 40 字符），用于标签",
                                "maxLength": 40,
                            },
                            "options": {
                                "type": "array",
                                "description": "选项（2-4 个）；留空表示要用户自由输入",
                                "maxItems": MAX_OPTIONS,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "label": {
                                            "type": "string",
                                            "description": "选项文案",
                                            "minLength": 1,
                                            "maxLength": 200,
                                        },
                                        "description": {
                                            "type": "string",
                                            "description": "这个选项的效果或代价",
                                            "maxLength": 500,
                                        },
                                    },
                                    "required": ["label"],
                                    "additionalProperties": False,
                                },
                            },
                            "multi_select": {
                                "type": "boolean",
                                "description": "是否允许多选",
                                "default": False,
                            },
                        },
                        "required": ["id", "question"],
                        "additionalProperties": False,
                    },
                },
                "deferred": {
                    "type": "boolean",
                    "description": (
                        "true 仅用于可逆的非阻塞偏好，立即返回候选假设；"
                        "false（默认）等待回答。目标、范围或必要决定不明确时使用 false。"
                    ),
                    "default": False,
                },
            },
            "required": ["questions"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="",
        category=CATEGORY,
        timeout_seconds=ANSWER_TIMEOUT_SECONDS + 30,
        handler=_tool_ask_user,
        plan_mode_allowed=True,
    ),
)


__all__ = [
    "ANSWER_TIMEOUT_SECONDS",
    "ASK_TOOLS",
    "CATEGORY",
    "DEFERRED_EXPIRY_SECONDS",
    "MAX_OPTIONS",
    "MAX_QUESTIONS",
    "MODULE_ID",
    "ask_user",
    "pending_answers",
    "pending_answers",
    "resolve_answer",
]
