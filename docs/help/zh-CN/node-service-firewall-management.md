# 节点服务与防火墙管理

节点控制页的“服务与防火墙”页签由 Node Agent 上报的能力决定。Panel 不会假定 Linux 使用 systemd，也不会因为系统中存在多个防火墙命令就同时写入规则。

## 使用前提

- 部署者必须在节点安全配置中显式启用 `system_service_management` 或 `system_firewall_management`，并授予 Agent 最小系统权限；产品不会尝试 sudo/UAC 交互提权。
- Agent 每五分钟重新使用只读探针识别平台、发行版、服务管理器、防火墙管理面、容器限制与实际权限。探测无法证明后端归属时，仅返回原因，不提供写操作。
- 所有写请求均使用幂等键、签名 action、严格字段校验和审计记录；服务名、端口、IP/CIDR、接口与规则字段不接受 Shell、PowerShell 或原始规则文本。

## 安全流程

先使用“变更预览”检查规范化差异。可能影响 SSH、Agent 或控制连接的防火墙规则会进入既有审批流程；只有 Agent 能保存并自动恢复快照的后端才允许继续。若 60 秒内未收到连通性确认，Agent 会尝试本地回滚。

不支持或无法完整表达的后端能力会在页面中隐藏。例如 macOS Application Firewall 是应用准入资源，不等同于 PF 网络包规则；不能用端口或 CIDR 表单伪造它的能力。

## API

- `GET /api/nodes/{node_uuid}/system-management/capabilities`
- `POST /api/nodes/{node_uuid}/system-management/capabilities/refresh`
- `GET|POST /api/nodes/{node_uuid}/system-management/operations`
- `GET /api/nodes/{node_uuid}/system-management/operations/{operation_id}`
- `POST /api/nodes/{node_uuid}/system-management/operations/{operation_id}/rollback-confirm`

写操作要求 `idempotency_key`。未知字段、未上报的能力、跨节点资源和缺少权限均会被拒绝。
