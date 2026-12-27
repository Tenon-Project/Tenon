"""集群命令执行接口 CommandPort。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncIterator, Protocol

ACTOR_REF_USER_PREFIX = "user:"
ACTOR_REF_PLUGIN_PREFIX = "plugin:"


@dataclass(frozen=True)
class ActorContext:
    """最终用户的命令执行身份（含超管标记与可访问节点集合）。"""

    user_id: int
    is_superuser: bool = False
    allowed_nodes: tuple[str, ...] = ()

    def __post_init__(self):
        """校验用户身份字段的类型与取值约束。"""
        if isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id <= 0:
            raise ValueError("ActorContext.user_id 必须是正整数")
        if not isinstance(self.is_superuser, bool):
            raise ValueError("ActorContext.is_superuser 必须是 bool")
        if not isinstance(self.allowed_nodes, tuple):
            raise ValueError("ActorContext.allowed_nodes 必须是 tuple")
        for node_uuid in self.allowed_nodes:
            if not isinstance(node_uuid, str) or not node_uuid.strip():
                raise ValueError("ActorContext.allowed_nodes 元素必须是非空 str")

    @property
    def owner_ref(self) -> str:
        """返回可用于命令句柄归属比对的稳定引用。

        Returns:
            形如 ``user:<id>`` 的归属引用。
        """
        return f"{ACTOR_REF_USER_PREFIX}{self.user_id}"


@dataclass(frozen=True)
class SystemActorContext:
    """后台（无最终用户）插件调用的系统执行身份。

    worker / scheduler / 事件订阅等后台路径没有最终用户，宿主不允许它们伪造
    ``ActorContext.user_id``；此时插件改用本 DTO 声明“以某个插件的后台身份执行”。
    宿主会把它与 ``trusted_plugin_invocation_identity`` 的可信调用方、来源与
    后台服务能力逐一比对，插件无法借它冒充其它插件或提权到某个用户。

    Attributes:
        plugin_id: 发起调用的插件标识，必须等于宿主可信调用方。
        reason: 后台执行原因，仅用于审计留痕。
    """

    plugin_id: str
    reason: str = ""

    def __post_init__(self):
        """校验插件标识与执行原因的取值约束。"""
        if not isinstance(self.plugin_id, str) or not self.plugin_id.strip():
            raise ValueError("SystemActorContext.plugin_id 必填")
        if self.plugin_id != self.plugin_id.strip():
            raise ValueError("SystemActorContext.plugin_id 不允许首尾空白")
        if not isinstance(self.reason, str):
            raise ValueError("SystemActorContext.reason 必须是 str")

    @property
    def owner_ref(self) -> str:
        """返回可用于命令句柄归属比对的稳定引用。

        Returns:
            形如 ``plugin:<plugin_id>`` 的归属引用。
        """
        return f"{ACTOR_REF_PLUGIN_PREFIX}{self.plugin_id}"


CommandActor = ActorContext | SystemActorContext


@dataclass(frozen=True)
class CommandHandle:
    """单节点命令的执行句柄（命令尚在运行或刚下发时的轻量凭证）。"""

    handle_id: str
    node_uuid: str
    started_at: int
    stdout: str = ""
    stderr: str = ""
    status: str = "running"

    def __post_init__(self):
        """校验句柄字段的类型与取值约束。"""
        if not isinstance(self.handle_id, str) or not self.handle_id.strip():
            raise ValueError("CommandHandle.handle_id 必填")
        if not isinstance(self.node_uuid, str) or not self.node_uuid.strip():
            raise ValueError("CommandHandle.node_uuid 必填")
        if isinstance(self.started_at, bool) or not isinstance(self.started_at, int) or self.started_at < 0:
            raise ValueError("CommandHandle.started_at 必须是非负整数")
        if not isinstance(self.stdout, str):
            raise ValueError("CommandHandle.stdout 必须是 str")
        if not isinstance(self.stderr, str):
            raise ValueError("CommandHandle.stderr 必须是 str")
        if not isinstance(self.status, str) or not self.status.strip():
            raise ValueError("CommandHandle.status 必须是非空 str")


@dataclass(frozen=True)
class CommandResult:
    """单节点命令的最终执行结果（含退出码、输出与截断标记）。"""

    handle_id: str
    node_uuid: str
    started_at: int
    exit_code: int | None = None
    finished_at: int | None = None
    truncated: bool = False
    stdout: str = ""
    stderr: str = ""
    status: str = "running"
    error: str = ""

    def __post_init__(self):
        """校验结果字段的类型与取值约束。"""
        if not isinstance(self.handle_id, str) or not self.handle_id.strip():
            raise ValueError("CommandResult.handle_id 必填")
        if not isinstance(self.node_uuid, str) or not self.node_uuid.strip():
            raise ValueError("CommandResult.node_uuid 必填")
        if isinstance(self.started_at, bool) or not isinstance(self.started_at, int) or self.started_at < 0:
            raise ValueError("CommandResult.started_at 必须是非负整数")
        if self.exit_code is not None and (isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int)):
            raise ValueError("CommandResult.exit_code 必须是 int 或 None")
        if self.finished_at is not None and (isinstance(self.finished_at, bool) or not isinstance(self.finished_at, int) or self.finished_at < 0):
            raise ValueError("CommandResult.finished_at 必须是非负整数或 None")
        if not isinstance(self.truncated, bool):
            raise ValueError("CommandResult.truncated 必须是 bool")
        if not isinstance(self.stdout, str):
            raise ValueError("CommandResult.stdout 必须是 str")
        if not isinstance(self.stderr, str):
            raise ValueError("CommandResult.stderr 必须是 str")
        if not isinstance(self.status, str) or not self.status.strip():
            raise ValueError("CommandResult.status 必须是非空 str")
        if not isinstance(self.error, str):
            raise ValueError("CommandResult.error 必须是 str")


@dataclass(frozen=True)
class CommandOutputChunk:
    """命令输出的流式分片（stdout/stderr/_done 三种流）。"""

    handle_id: str
    stream: str
    seq: int
    bytes: bytes

    def __post_init__(self):
        """校验分片字段的类型与取值约束。"""
        if not isinstance(self.handle_id, str) or not self.handle_id.strip():
            raise ValueError("CommandOutputChunk.handle_id 必填")
        if not isinstance(self.stream, str) or not self.stream.strip():
            raise ValueError("CommandOutputChunk.stream 必填")
        if self.stream not in {"stdout", "stderr", "_done"}:
            raise ValueError("CommandOutputChunk.stream 必须是 stdout/stderr/_done")
        if isinstance(self.seq, bool) or not isinstance(self.seq, int) or self.seq < 0:
            raise ValueError("CommandOutputChunk.seq 必须是非负整数")
        if not isinstance(self.bytes, (bytes, bytearray)):
            raise ValueError("CommandOutputChunk.bytes 必须是 bytes")

    @property
    def text(self) -> str:
        """按 UTF-8 解码分片内容，非法字节以替换符呈现。"""
        if self.stream == "_done":
            return ""
        return bytes(self.bytes).decode("utf-8", errors="replace")


class CommandPort(Protocol):
    """集群命令执行接口。"""

    def execute(self, group_id: str, command: str, timeout: int = 30) -> str:
        """向集群下发 Shell 命令，返回 command_task_id。"""
        ...

    def execute_on_node(
        self,
        actor_context: CommandActor,
        node_uuid: str,
        shell: str,
        **kwargs,
    ) -> CommandHandle:
        """向指定节点下发单节点命令，返回 CommandHandle。"""
        ...

    def get_command_handle(
        self,
        handle_id: str,
        owner_user_id: int | None = None,
        *,
        owner: CommandActor | None = None,
    ) -> CommandResult | None:
        """查询单节点命令最终状态。"""
        ...

    async def stream_command_output(self, handle_id: str) -> AsyncIterator[CommandOutputChunk]:
        """异步流式读取单节点命令输出。"""
        ...

    def read_command_output(
        self,
        handle_id: str,
        wait_seconds: int = 2,
        max_bytes: int = 65536,
        owner_user_id: int | None = None,
        *,
        owner: CommandActor | None = None,
    ) -> dict:
        """同步读取单节点命令输出。"""
        ...


__all__ = [
    "ACTOR_REF_PLUGIN_PREFIX",
    "ACTOR_REF_USER_PREFIX",
    "ActorContext",
    "CommandActor",
    "CommandHandle",
    "CommandOutputChunk",
    "CommandPort",
    "CommandResult",
    "SystemActorContext",
]
