"""LocalServicePort — 插件受控本地 HTTP 服务端口。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class LocalServiceStartSpec:
    """插件本地服务启动契约。"""

    service_id: str
    entry_point: str
    args: tuple[str, ...]
    cwd: str
    env: tuple[tuple[str, str], ...] = ()
    health_path: str = '/'
    startup_timeout_seconds: float = 30.0


@dataclass(frozen=True)
class LocalServiceHandle:
    """已启动本地服务的不可变句柄。"""

    plugin_id: str
    service_id: str
    port: int
    pid: int
    running: bool


@dataclass(frozen=True)
class LocalServiceHttpResponse:
    """本地服务代理响应。"""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    content: bytes


class LocalServicePort(Protocol):
    """受控启动、代理和停止插件本地 HTTP 服务。"""

    def start(
        self,
        plugin_id: str,
        plugin_dir: str,
        data_dir: str,
        spec: LocalServiceStartSpec,
    ) -> LocalServiceHandle:
        """启动插件 venv 内声明的本地服务。"""
        ...

    def request(
        self,
        plugin_id: str,
        service_id: str,
        *,
        method: str,
        path: str,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes = b'',
        timeout_seconds: float = 15.0,
    ) -> LocalServiceHttpResponse:
        """向已启动服务发送 localhost HTTP 请求。"""
        ...

    def stop(self, plugin_id: str, service_id: str) -> bool:
        """停止单个本地服务。"""
        ...

    def stop_all(self, plugin_id: str) -> int:
        """停止插件拥有的全部本地服务。"""
        ...

    def status(self, plugin_id: str, service_id: str) -> LocalServiceHandle:
        """查询本地服务状态。"""
        ...
