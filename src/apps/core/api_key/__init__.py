"""外部 API 凭据核心模块（API Key + 高危工具授权 Grant）。

职责边界：
- ``ApiKey``：面向外部 Agent / 自动化系统的长期凭据，绑定一个系统用户作为
  执行主体（subject）。MCP 通道（apps.mcp）用它完成 OAuth client 认证与
  资源授权；未来 CLI / REST 通道复用同一凭据与 Grant 模型。
- ``ToolGrant``：高危工具（DANGER/SYSTEM 及声明 requires_approval 的
  WRITE）的人工验证授权凭据。两种签发方式：
  * ``step_up``：MCP 通道，OAuth Step-up Authorization（规范 2025-11-25）
    consent 通过 2FA 验证后签发；
  * ``two_factor``：其他通道（管理 API / 预留 CLI），请求体携带 TOTP 码
    校验通过后签发。
- OAuth 授权服务器端点（/api/oauth/authorize 与 /api/oauth/token）只服务
  MCP 资源（Bearer token 仅 ``type=mcp``，不被任何 Web 会话 / 节点路径接受）。
"""
