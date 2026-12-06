"""MCP Server 模块。

面向外部 Agent 的 MCP(Protocol)服务端：以 API Key 签发的 MCP access token
作为 Bearer 凭据，将宿主/插件注册的工具能力经 ``gate.execute_tool`` 频道
执行，执行身份为凭据绑定的系统用户（subject）。

三层结构：
- 认证 —— ``apps.core.api_key``（token 解析、吊销失效、限流）；
- 授权 —— 高危/系统档工具需 step-up：MCP 通道走 OAuth Step-up consent
  签发的 :class:`~apps.core.api_key.models.ToolGrant`(kind=step_up)；
- 执行 —— ``apps.agent.tools.gate.execute_tool``（统一 schema/超时/审计），
  本模块只负责「把已批准的上下文喂给它」。

设计取舍见 ``docs/mcp-open-api.md``。依赖方向：mcp → agent/gate + core.api_key。
"""
from __future__ import annotations

__all__ = []
