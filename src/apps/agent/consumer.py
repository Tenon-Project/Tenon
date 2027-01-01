"""Agent 聊天的 WebSocket 消费者。

与插件时代的关键差异：**继承 `AsyncBaseConsumer`**，因此每条入站消息都会
先经 `refresh_authentication()` 重验身份。原实现继承的是裸
`AsyncJsonWebsocketConsumer`，建连后身份快照在整个连接生命周期内不再刷新
——被禁用的用户、被撤销的 token 都能继续操作。

本类刻意保持薄：只做连接管理、动作分派、序列化与错误上报。所有业务逻辑
（会话、运行、审批、压缩）在 `apps.agent.services`，数据访问在
`apps.agent.repositories`。
"""
from __future__ import annotations

import json
from collections import deque
from types import MappingProxyType
from typing import Any, Mapping

from channels.db import database_sync_to_async

from src.apps.agent import repositories as repo
from src.apps.agent.contracts import COMMAND_TYPES, CommandType, ErrorCode, EventType
from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
from src.util.logger import Log


#: 入站的业务动作。外层 `agent:command` 再用 `type` 字段细分。
INBOUND_ACTIONS = frozenset({
    "agent:command",
    # 早期版本直接用 `chat.*` 作为外层 action，保留兼容。
    "chat:send",
    "chat:confirm",
    "chat:abort",
    "chat:mode_switch",
    "chat:edit",
    "ping",
})


class AgentChatConsumer(AsyncBaseConsumer):
    """单个会话的聊天通道。

    路径：``/ws/agent/chat/<session_id>``

    授权模型（与原实现一致，但由基类强制重验）：
    - 建连时校验会话归属，不属于本人直接 4003 关闭
    - 每条入站消息由基类重验 JWT，禁用/撤销即时生效
    """

    #: 显式冻结的动作表；不做运行时反射扫描。
    #:
    #: 注意 Channels/`AsyncBaseConsumer` 的调用形式是
    #: ``await actions[action](self, payload)`` 或 ``(self)``——payload 为
    #: None 时只传 self。因此这里统一用具名方法而不是 lambda，方法自己
    #: 接受可选 payload，避免参数个数不匹配。
    actions = MappingProxyType({
        "agent:command": lambda self, payload: self._handle_command(payload),
        "chat:send": lambda self, payload: self._handle_command(
            {"type": CommandType.SEND, **dict(payload or {})},
        ),
        "chat:confirm": lambda self, payload: self._handle_command(
            {"type": CommandType.CONFIRM, **dict(payload or {})},
        ),
        "chat:abort": lambda self, payload: self._handle_command(
            {"type": CommandType.ABORT, **dict(payload or {})},
        ),
        "chat:mode_switch": lambda self, payload: self._handle_command(
            {"type": CommandType.MODE_SWITCH, **dict(payload or {})},
        ),
        "chat:edit": lambda self, payload: self._handle_command(
            {"type": CommandType.EDIT, **dict(payload or {})},
        ),
        "ping": lambda self, payload=None: self._handle_ping(),
    })

    #: 聊天消息体量大（含代码片段），签名校验只覆盖需要它的动作；
    #: 这里保持与原实现一致的「不签名」策略，靠 JWT 身份 + 会话归属授权。
    verify_incoming_signatures = False
    sign_outgoing_actions = False

    def __init__(self, *args, **kwargs) -> None:
        """初始化连接级身份与广播组字段。"""
        super().__init__(*args, **kwargs)
        self.user_id: int = 0
        self.username: str = ""
        self.session_id: str = ""
        self.group_name: str = ""
        self._sent_runs = deque(maxlen=32)

    async def connect(self) -> None:
        """校验身份与会话归属后接受连接。"""
        self.user_id = int(self.scope.get("user_id") or 0)
        self.username = str(self.scope.get("username") or "")
        if not self.user_id:
            await self.close(code=4001)
            return

        route_kwargs = (self.scope.get("url_route") or {}).get("kwargs") or {}
        self.session_id = str(route_kwargs.get("session_id") or "").strip()
        if not self.session_id:
            await self.close(code=4003)
            return

        owned = await self._session_belongs_to_user()
        if not owned:
            # 不属于本人与不存在都返回同一个关闭码，避免探测会话存在性。
            await self.close(code=4003)
            return

        self.group_name = f"agent_session_{self.session_id}"
        await self.channel_layer.group_add(self.group_name, self.channel_name)
        await self.accept()

        last_seq = self._requested_last_seq()
        await self.send_envelope(EventType.SESSION_READY, {
            "session_id": self.session_id,
            "last_seq": await self._latest_seq(),
        })
        # 补发断线期间的消息：客户端带 `last_seq`（已处理水位），服务端把
        # 之后落库的消息按序重放。没有这一步，重连后"运行结束"这类终态
        # 事件就永远到不了前端——会话会一直显示"处理中"。
        replayed = await self._replay_events_after(last_seq)
        if replayed:
            Log.debug(
                f"[Agent] 重连重放 {replayed} 条消息 session={self.session_id} "
                f"last_seq={last_seq}"
            )
        # 重放待审批：审批**无限等待**（刷新/断线不取消它），重连后必须把
        # 待办重新交给前端，否则审批卡消失——用户既没法批准也不知道有什么
        # 在等。历史消息走 REST，待审批不在消息流里，只能在这里补发。
        from src.apps.agent.services import approvals as approval_service

        restored = await database_sync_to_async(approval_service.pending_approvals)(
            self.session_id,
        )
        for payload in restored:
            await self.send_envelope(EventType.APPROVAL_REQUIRED, payload)
        if restored:
            Log.debug(
                f"[Agent] 重连重放 {len(restored)} 条待审批 session={self.session_id}"
            )
        Log.debug(f"[Agent] 用户 {self.username}({self.user_id}) 连接会话 {self.session_id}")

    async def disconnect(self, close_code) -> None:
        """离开广播组。"""
        if self.group_name and getattr(self, "channel_layer", None) is not None:
            try:
                await self.channel_layer.group_discard(self.group_name, self.channel_name)
            except Exception as exc:  # noqa: BLE001 - 断开阶段不应再抛错
                Log.warning(f"[Agent] 离开广播组失败: {exc}")

    async def _handle_command(self, payload: Mapping[str, Any] | None) -> None:
        """按内层 `type` 分派 `agent:command`。"""
        data = dict(payload or {})
        command = str(data.get("type") or "").strip()
        if command not in COMMAND_TYPES:
            await self.send_envelope(EventType.ERROR, {
                "code": ErrorCode.UNKNOWN_COMMAND,
                "message": f"未知命令: {command or '(空)'}",
            })
            return

        # 延迟导入：业务服务依赖 pydantic_ai 等重依赖，只在真正发消息时加载。
        from src.apps.agent.services import chat as chat_service

        try:
            if command == CommandType.SEND:
                await chat_service.handle_send(self, data)
            elif command == CommandType.RESUME:
                await chat_service.handle_resume(self, data)
            elif command == CommandType.CONFIRM:
                await chat_service.handle_confirm(self, data)
            elif command == CommandType.ABORT:
                await chat_service.handle_abort(self, data)
            elif command == CommandType.MODE_SWITCH:
                await chat_service.handle_mode_switch(self, data)
            elif command == CommandType.COMPACT:
                await chat_service.handle_compact(self, data)
            elif command == CommandType.ANSWER:
                await chat_service.handle_answer(self, data)
            elif command == CommandType.UI_RESPONSE:
                await chat_service.handle_ui_response(self, data)
            elif command == CommandType.FORM_STATE:
                await chat_service.handle_form_state(self, data)
            elif command == CommandType.EDIT:
                await chat_service.handle_edit(self, data)
        except Exception as exc:  # noqa: BLE001 - 单条命令失败不能断开连接
            Log.exception(f"[Agent] 命令 {command} 执行失败: {exc}")
            await self.send_envelope(EventType.ERROR, {
                "code": ErrorCode.COMMAND_FAILED,
                "message": str(exc),
            })

    async def _handle_ping(self) -> None:
        """心跳。"""
        await self.send_envelope(EventType.PONG, {})

    async def send_envelope(self, event_type: str, payload: Mapping[str, Any] | None = None) -> None:
        """向客户端发送一条统一信封的事件。

        Args:
            event_type: 事件类型，前端按它分派渲染。
            payload: 事件载荷；必须已脱敏。
        """
        if payload and payload.get("run_id") and event_type in {
            EventType.RUN_STARTED, EventType.RUN_COMPLETED, EventType.RUN_FAILED, EventType.RUN_CANCELLED,
        }:
            key = (event_type, str(payload["run_id"]), payload.get("seq"))
            if key in self._sent_runs:
                return
            self._sent_runs.append(key)
        await self.send(json.dumps({
            "action": "agent:event",
            "data": {
                "type": event_type,
                "session_id": self.session_id,
                "payload": dict(payload or {}),
            },
        }, ensure_ascii=False, default=str))

    async def agent_session_event(self, message: Mapping[str, Any]) -> None:
        """转发来自 channel layer 的同会话事件。

        Channels 会按方法名 `agent_session_event` 调用本方法（对应 group_send
        的 `type` 字段）。
        """
        payload = message.get("payload") or {}
        if payload.get("type") in {
            EventType.RUN_STARTED, EventType.RUN_COMPLETED, EventType.RUN_FAILED, EventType.RUN_CANCELLED,
        }:
            await self.send_envelope(payload["type"], payload.get("payload"))
            return
        await self.send(json.dumps({
            "action": "agent:event",
            "data": payload,
        }, ensure_ascii=False, default=str))

    async def agent_session_control(self, message: Mapping[str, Any]) -> None:
        """处理来自 channel layer 的控制消息。

        两类控制：
        - `abort`：工具卡"停止任务"走 HTTP 端点，而真正的流式任务在本
          consumer 的 asyncio 任务里。只改数据库状态不会中断生成中的回答，
          因此必须把中止指令送到持有任务的那个连接。
        - `approval_decided`：审批决策可能落在任意一个 worker，持有等待者
          的那个需要被叫醒。这里只是把消息转给前端，实际唤醒由
          `services.approvals.wait_for_decision` 的数据库轮询完成——广播
          丢失时不会卡住，也不会因伪造广播误放行。

        Args:
            message: channel layer 消息，`payload` 含 `command`。
        """
        payload = message.get("payload") or {}
        command = str(payload.get("command") or "")

        if command == "abort":
            from src.apps.agent.services import chat as chat_service

            if not chat_service.abort_running(self.session_id):
                # 没有本地任务说明运行已结束或由别的连接持有；状态收敛由
                # 发出方负责，这里不再重复改库。
                Log.debug(f"[Agent] 控制消息无本地任务可中止 session={self.session_id}")
            return

        if command == "approval_decided":
            # 把决策同步给同会话的所有前端页签。决策的执行侧（续跑）由
            # `handle_confirm` 直接驱动，不依赖这里的广播——广播只服务
            # "其它页签也要看到审批卡翻面"。
            status = str(payload.get("status") or "")
            if status == "pending":
                # `pending` 的语义是"刚刚需要一个审批"，不是"已决定"。
                # 当成 resolved 发会生成一张空工具卡，前端永远看不到审批
                # 按钮——用户感知就是"卡死"。
                await self.send_envelope(EventType.APPROVAL_REQUIRED, dict(
                    payload.get("approval") or {},
                ))
                return

            await self.send_envelope(EventType.APPROVAL_RESOLVED, {
                "approval_id": str(payload.get("approval_id") or ""),
                "status": status,
            })
            return

        if command == "question_asked":
            # 结构化提问同样需要用户交互；不转发就是静默等待。
            await self.send_envelope(EventType.QUESTION_ASKED, dict(payload.get("question") or {}))
            return

        Log.warning(f"[Agent] 未知控制命令 {command!r} session={self.session_id}")

    async def _session_belongs_to_user(self) -> bool:
        """会话是否属于当前连接用户。"""

        def check() -> bool:
            """校验会话存在且属于当前用户。

            Returns:
                bool: 归属成立返回 True；用户不存在或会话不可见返回 False。
            """
            from src.apps.user_manager.models import User

            user = User.objects.filter(pk=self.user_id).first()
            if user is None:
                return False
            try:
                repo.get_session(user, self.session_id)
            except repo.NotFound:
                return False
            return True

        return await database_sync_to_async(check)()

    async def _latest_seq(self) -> int:
        """会话当前最大消息序号，供客户端重放定位。"""
        return await database_sync_to_async(repo.latest_message_seq)(self.session_id)

    def _requested_last_seq(self) -> int:
        """读取查询串里的重放水位；缺省 0 表示从头补齐。"""
        query = self.scope.get("query_string") or b""
        if isinstance(query, bytes):
            query = query.decode("utf-8", errors="ignore")
        for part in str(query or "").split("&"):
            key, _, value = part.partition("=")
            if key.strip() != "last_seq":
                continue
            try:
                return max(0, int(value))
            except (TypeError, ValueError):
                return 0
        return 0

    async def _replay_events_after(self, last_seq: int) -> int:
        """把 `last_seq` 之后落库的消息按序补发给本连接。

        事件表已并入消息表：生命周期事实（运行开始/完成/失败）由消息行
        加运行状态表达，因此重放就是补发消息。这里只补**消息**——流式
        增量本身不落库，断了就断了，由随后的终态（含正文快照）兜底收敛。

        Args:
            last_seq: 客户端已处理的消息序号水位。

        Returns:
            int：实际补发的消息数。
        """
        messages = await database_sync_to_async(repo.messages_after)(
            self.user_id, self.session_id, last_seq=max(0, int(last_seq or 0)),
        )
        for message in messages[-200:]:
            await self._send_replayed_message(message)
        return len(messages[-200:])

    async def _send_replayed_message(self, message) -> None:
        """把一条已落库消息投影成重放事件发给客户端。

        投影规则与前端历史恢复保持一致，且只覆盖**真实运行的生命周期**：

        - 没有 `run_id` 的孤立消息跳过——它们不属于任何运行，投影成
          `run.started` 只会让前端误以为有新运行开始；
        - 进行中的助手消息（无终态元数据）跳过——它的正文还在流里，
          没落库就没有可重放的内容；
        - 带 `run_status` 的助手消息投影成对应终态并带正文与工具调用。

        缺这层投影，重连后运行终态永远到不了前端，会话会一直显示
        "处理中"。

        Args:
            message: 待投影的消息行。
        """
        metadata = dict(message.metadata or {})
        run_status = str(metadata.get("run_status") or "")
        run_id = str(message.run_id or "")
        if not run_id:
            return
        payload: dict[str, object] = {
            "seq": int(message.seq or 0),
            "run_id": run_id,
        }
        if message.role == "user":
            # 运行已开始但还没有终态消息（断线发生在运行中途）：补一条
            # `run.started` 让前端进入"处理中"，否则界面看起来像空闲。
            await self.send_envelope(EventType.RUN_STARTED, {
                **payload,
                "content": message.content_redacted,
            })
            return
        if message.role != "assistant" or not run_status:
            return

        payload["snapshot"] = message.content_redacted
        payload["chars"] = len(message.content_redacted or "")
        tool_calls = message.tool_calls if isinstance(message.tool_calls, list) else []
        if tool_calls:
            payload["tool_calls"] = tool_calls
        # 断线重放同样要带正文切段：正常路径的 `run.completed` 带
        # `text_segments`，前端据此把终态快照按段收尾（与流式分段对齐）。
        # 重放投影若只带整块 snapshot，前端会把整轮全文写进段 0，而断线前
        # 已渲染的段 1..N 切片仍在，正文重复。
        text_segments = metadata.get("text_segments")
        if isinstance(text_segments, list) and text_segments:
            payload["text_segments"] = text_segments
        if run_status == "failed":
            payload["message"] = str(metadata.get("run_error") or "")
            await self.send_envelope(EventType.RUN_FAILED, payload)
            return
        if run_status == "cancelled":
            await self.send_envelope(EventType.RUN_CANCELLED, payload)
            return
        await self.send_envelope(EventType.RUN_COMPLETED, payload)


__all__ = ["AgentChatConsumer", "INBOUND_ACTIONS"]
