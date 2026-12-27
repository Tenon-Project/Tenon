"""旧版权限码到新版 LP 点分权限节点的权威映射表（仅用于一次性存量数据迁移）。"""
from __future__ import annotations

#: 旧权限码 → 新点分节点元组（拆分后的权限映射为等价通配符或细粒度集合，确保升级后权限零丢失）。
LEGACY_TO_LP_NODES: dict[str, tuple[str, ...]] = {
    # 系统与权限、用户
    "all": ("*",),
    "managePermissionGroup": ("permission.*",),
    "manageUser": ("user.*",),
    "changeSettings": ("setting.*", "llm.provider.*"),
    "viewAudit": ("audit.*",),
    "viewDataScreen": ("screen.*",),
    "managePlugins": ("plugin.read", "plugin.manage", "system.worker.*", "system.scheduler.read"),
    "developPlugins": ("plugin.develop",),
    "manageContainerImage": ("container_image.read", "container_image.write", "container_image.manage"),
    "manageRegistryAccount": ("container_image.registry.*",),
    "manageOpenApi": ("openapi.key.*",),
    "approval.review": ("guard.review", "guard.center.access", "guard.history.read_all"),
    "runtime.manage": ("runtime.manage",),
    "runtime.force_release": ("runtime.force_release",),
    # 节点
    "viewAllNode": ("node.view", "node.view_all", "node.telemetry.read", "node.process.read"),
    "editNode": ("node.create", "node.edit", "node.delete", "node.credential.reset", "node.alarm.read", "node.alarm.manage"),
    "rebootNode": ("node.power.reboot",),
    "shutdownNode": ("node.power.shutdown",),
    "remoteDesktop": ("node.remote_desktop",),
    "terminal": ("node.terminal.connect",),
    "terminal.pivot": ("node.terminal.pivot",),
    "killNodeProcess": ("node.process.kill",),
    "manageNodeDocker": ("node.docker.read",),
    "manageNodeDockerWrite": ("node.docker.write",),
    "manageNodeFile": ("node.file.list",),
    "manageNodeFileRead": ("node.file.read",),
    "manageNodeFileWrite": ("node.file.write",),
    "manageNodeFileDelete": ("node.file.delete",),
    "manageNodeFileChmod": ("node.file.chmod",),
    "manageNodeFileUpload": ("node.file.upload",),
    "viewNodeSystemMaintenance": ("node.maintenance.read",),
    "executeNodeSystemMaintenance": ("node.maintenance.execute",),
    "manageNodeSystemMaintenance": ("node.maintenance.manage",),
    "manageGlobalMaintenanceProtection": ("node.maintenance.protection.manage",),
    "viewNodeDiagnostics": ("node.diagnostics.read",),
    "executeNodeDiagnostics": ("node.diagnostics.execute",),
    "downloadNodeDiagnostics": ("node.diagnostics.download",),
    "viewNodeLogs": ("node.logs.read",),
    "exportNodeLogs": ("node.logs.export",),
    "viewNodeInventory": ("node.inventory.read",),
    "collectNodeInventory": ("node.inventory.collect",),
    "viewNodePatchAssessment": ("node.patch.read",),
    "manageNodePatchBaseline": ("node.patch.manage",),
    "viewNodeVulnerabilities": ("node.vulnerability.read",),
    "executeNodeVulnerabilityScan": ("node.vulnerability.scan",),
    "manageNodeVulnerabilitySources": ("node.vulnerability.source.manage",),
    "viewNodeServiceManagement": ("node.service.read",),
    "manageNodeService": ("node.service.manage",),
    "viewNodeFirewall": ("node.firewall.read",),
    "manageNodeFirewall": ("node.firewall.manage",),
    # 集群 / 节点组 / Playbook / 漂移
    "cluster.group.read": ("cluster.group.read",),
    "editNodeGroup": ("cluster.group.edit",),
    "group.rule.edit": ("cluster.group.rule.edit",),
    "cluster.action.execute": ("cluster.action.execute",),
    "command.read": ("cluster.command.read",),
    "command.execute": ("cluster.command.execute",),
    "clusterFileSend": ("cluster.file_send.*",),
    "clusterTask": ("cluster.task.*",),
    "viewClusterMaintenance": ("cluster.maintenance.read",),
    "executeClusterMaintenance": ("cluster.maintenance.execute",),
    "releaseClusterMaintenance": ("cluster.maintenance.release",),
    "federation.read": ("cluster.federation.read",),
    "federation.write": ("cluster.federation.write",),
    "federation.execute": ("cluster.federation.execute",),
    "playbook.read": ("playbook.read",),
    "playbook.edit": ("playbook.edit",),
    "playbook.run": ("playbook.run",),
    "drift.read": ("drift.read",),
    "drift.write": ("drift.write",),
    # Agent 相关
    "useAgent": ("agent.use",),
    "manageAgent": ("agent.manage", "agent.provider.manage", "agent.audit.read"),
    "executeAgentOperation": ("agent.operation.execute",),
    "useAgentSkill": ("agent.skill.use",),
    "manageAgentSkill": ("agent.skill.manage",),
    "invokeAgentMcpTool": ("agent.mcp.invoke",),
    "manageAgentMcpServer": ("agent.mcp.manage",),
    "managePanelHost": ("agent.panel_host.manage",),
    "manageAgentSubagent": ("agent.subagent.manage",),
    "manageAgentInstructions": ("agent.instructions.manage",),
}


def map_legacy_permission_code(code: str) -> tuple[str, ...]:
    """将旧版权限码转换为新版 LP 权限节点元组。

    插件权限与已是点分码的权限原样保留。

    Args:
        code: 旧版或点分格式的权限码。

    Returns:
        映射后的 LP 权限节点表达式元组。
    """
    raw = str(code or "").strip()
    if not raw:
        return ()
    if raw in LEGACY_TO_LP_NODES:
        return LEGACY_TO_LP_NODES[raw]
    if raw.startswith("plugin.") or "." in raw or raw == "*":
        return (raw,)
    return (raw,)
