"""节点终端会话的共享状态容器。"""
from __future__ import annotations

from typing import TYPE_CHECKING

from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.node_manager.node_client.consumer import node_client


class TerminalBridge:
    """在同一节点的 control/terminal_stream consumer 间共享终端状态。

    实例归属于 ``NodeSession``，因此状态随 control 会话创建和清理，不使用
    进程级终端映射。协议收发仍由 ``node_client.terminal`` 的显式 handler
    负责；这里仅拥有 per-node 状态及文件句柄生命周期。
    """

    def __init__(self, consumer: node_client, node_uuid: str):
        self._node_uuid = node_uuid
        self._init_tty_queue: dict[str, str] = {}
        self._tty_uuid: dict[str, str] = {}
        self._terminal_record_fd: dict[str, object] = {}
        self.bind_consumer_state(consumer)

    def bind_consumer_state(self, consumer: node_client) -> None:
        """把 consumer 的旧私有字段绑定到本 NodeSession 的唯一状态。"""
        consumer._node_client__init_tty_queue = self._init_tty_queue
        consumer._node_client__tty_uuid = self._tty_uuid
        consumer._node_client__terminal_record_fd = self._terminal_record_fd

    async def close_all(self):
        """关闭所有终端录制文件"""
        for session_id, fd in self._terminal_record_fd.items():
            try:
                fd.close()
            except Exception as exc:
                Log.warning(f"终端录制文件关闭失败 session={session_id}: {exc}")
        self._terminal_record_fd.clear()
        self._tty_uuid.clear()
        self._init_tty_queue.clear()
