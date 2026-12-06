"""Guard 审批中心用户实时通道。

前端顶栏角标与审批中心通过 ``/ws/guard/user/`` 订阅 `guard.user.<uid>`
组；Guard 事件在事务提交后把状态变化推给相关用户，避免只靠轮询或点击
刷新。本通道只下行，不接收任何业务动作。
"""
from __future__ import annotations

from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer

from src.util.logger import Log

GUARD_USER_GROUP_PREFIX = "guard.user."


class GuardUserConsumer(AsyncBaseConsumer):
    """按登录用户加入 Guard 实时用户组的只读消费者。"""

    verify_incoming_signatures = False
    sign_outgoing_actions = False
    group_name: str = ""

    async def connect(self) -> None:
        """校验登录身份并加入用户组。"""
        user_id = self.scope.get("user_id")
        if not user_id:
            Log.warning("Guard 实时通道拒绝未认证连接")
            await self.close(4001)
            return
        self.group_name = f"{GUARD_USER_GROUP_PREFIX}{int(user_id)}"
        await self.channel_layer.group_add(self.group_name, self.channel_name)
        await self.accept()

    async def disconnect(self, close_code) -> None:
        """离开用户组。"""
        if self.group_name:
            await self.channel_layer.group_discard(self.group_name, self.channel_name)

    async def guard_event(self, event: dict) -> None:
        """把 Guard 变更推送给浏览器。"""
        await self.send_json(
            {
                "action": "guard.changed",
                "data": dict(event.get("data") or {}),
            }
        )


__all__ = ["GUARD_USER_GROUP_PREFIX", "GuardUserConsumer"]
