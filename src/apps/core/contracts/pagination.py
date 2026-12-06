from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PageRequest:
    page: int = 1
    page_size: int = 20


@dataclass(frozen=True)
class PageResult:
    page: int
    page_size: int
    total: int
    items: tuple[object, ...]

