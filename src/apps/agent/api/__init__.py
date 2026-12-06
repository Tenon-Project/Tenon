"""API 视图函数包。

与 `views.py` 的分工：视图类只做 serializer / permission / 响应装配，
真正的业务判断在这里（与 `apps.message.api.message` 同构）。

为什么保留「视图类薄、api 模块厚」：视图类要继承 `SerializerAPIView` 才能
拿到统一的入参校验与 OpenAPI 文档，而业务分支（幂等、乐观锁、状态机）
写成普通函数更好读也更好测。
"""
from __future__ import annotations

__all__: list[str] = []