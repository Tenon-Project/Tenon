"""SDK 内部使用的、固定宿主系统服务网关契约。"""

from __future__ import annotations

from typing import Protocol


class SystemGateway(Protocol):
    """由宿主注入；插件业务代码不应直接使用此协议。"""

    def call_system(self, service: str, operation: str, request: object) -> object:
        """调用已声明的系统服务操作。"""


class FixedSystemClient:
    """专用客户端的内部基类，故意不提供通用 ``call`` 方法。"""

    __slots__ = ("_FixedSystemClient__gateway",)

    def __init__(self, gateway: SystemGateway):
        """保存宿主注入的系统服务网关。"""
        self.__gateway = gateway

    def _dispatch(self, service: str, operation: str, request: object) -> object:
        """把声明的服务与操作名派发到网关注入调用。"""
        return self.__gateway.call_system(service, operation, request)
