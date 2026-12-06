"""MCP 包内服务包。

- ``auth``       —— Bearer 解析 + scope 门禁 + 401/403 响应构造（身份 contextvar）；
- ``catalog``    —— tools/list 目录投影（防枚举档分片 + 300s 缓存 + 事件失效）；
- ``callbacks``  —— 低层 MCP Server 回调（list/call 分路 sync→worker）；
- ``executor``   —— sync 路径编排（上下文 + grant 原子消费 + agent 审计投影）；
- ``tasks``      —— ``mcp.call_tool`` worker handler（复核→消费→gate）；
- ``events``     —— 缓存失效 / 审计 事件订阅。
"""
from __future__ import annotations

__all__ = ["auth", "catalog", "callbacks", "executor", "tasks", "events"]
