# Node service and firewall management

The node-control **Services and firewall** tab is driven by the capability report from the Node Agent. The Panel does not assume systemd on Linux or write to every firewall tool that happens to be installed.

Enable `system_service_management` and/or `system_firewall_management` explicitly and pre-provision least-privilege system authorization for the Agent. The product never attempts interactive sudo or UAC elevation. Detection is cached for five minutes and reports an explicit reason instead of writing when backend ownership cannot be established.

All writes use signed actions, idempotency keys, strict structured validation, approval for connection-risk changes, and audit records. A risky firewall write is allowed only when the Agent can save and automatically restore a local snapshot; it attempts rollback after 60 seconds without connectivity confirmation.

Available endpoints are under `/api/nodes/{node_uuid}/system-management/`: `capabilities`, `capabilities/refresh`, `operations`, operation detail, and `rollback-confirm`.
