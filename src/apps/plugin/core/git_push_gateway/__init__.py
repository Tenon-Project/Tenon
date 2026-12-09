"""宿主中性的数据集 Git Smart HTTP 推送网关。

数据面以独立进程运行（uvicorn 流式 ASGI），只依赖 Redis 与对象存储；
控制面通过 ``host.git.push`` 能力签发短期 Grant 并读取上传回执。
"""
from __future__ import annotations

__all__ = []
