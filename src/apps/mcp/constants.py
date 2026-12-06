"""MCP 应用级共享常量。

放这里（而不是散在各服务模块）的原因：这些值被多个互相引用的服务
（asgi_router / callbacks / tasks / executor）共同消费，归属放**无
依赖边**的小模块，避免为共享一个数而引入新的 import 边（本应用内部
的 import 图保持：asgi_router → callbacks → tasks → executor → auth/
catalog，常量为全图公共叶子）。
"""
from __future__ import annotations

#: 错误文本对外截断上限（字符）。边缘层 4xx 响应体、worker 终态结果
#: 摘要回传、JSON-RPC error message 统一用这个上限——服务端内部日志
#: 脱敏不需要它，越短对外越好（防上游异常把整棵堆栈带进响应体）。
MAX_ERROR_TEXT_CHARS: int = 500


__all__ = ["MAX_ERROR_TEXT_CHARS"]
