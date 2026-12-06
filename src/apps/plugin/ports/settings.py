"""SettingsPort — 系统设置访问接口"""
from __future__ import annotations

from typing import Any, Protocol


class SettingsPort(Protocol):
    """系统设置访问接口"""

    def get(self, key: str, default: Any = None) -> Any:
        """读取配置值（如 'node.timeout'）"""
        ...

    def set(self, key: str, value: Any) -> None:
        """写入配置值"""
        ...

    def initialize_if_empty(self, key: str, value: Any) -> Any:
        """仅当配置尚未初始化时原子写入，并返回最终保存的值。"""
        ...
