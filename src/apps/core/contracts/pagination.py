"""分页契约：分页请求与分页结果的不可变类型定义。"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PageRequest:
    """分页请求：页码与每页条数。"""

    page: int = 1
    page_size: int = 20


@dataclass(frozen=True)
class PageResult:
    """分页结果：页码、每页条数、总数与当前页数据。"""

    page: int
    page_size: int
    total: int
    items: tuple[object, ...]

