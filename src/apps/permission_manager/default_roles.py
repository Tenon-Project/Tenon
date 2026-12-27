"""内置预置权限组与晋升轨道蓝图。"""
from __future__ import annotations

from dataclasses import dataclass

DEFAULT_USER_GROUP_KEY = "user"
SUPER_ADMIN_GROUP_KEY = "super_admin"


@dataclass(frozen=True)
class GroupBlueprint:
    """定义内置权限组及其初始节点的蓝图。"""

    key: str
    name: str
    label_key: str
    weight: int
    badge_color: str = ""
    parents: tuple[str, ...] = ()
    nodes: tuple[tuple[str, bool], ...] = ()
    include_all: bool = False


@dataclass(frozen=True)
class TrackBlueprint:
    """定义内置晋升轨道的蓝图。"""

    key: str
    name: str
    label_key: str
    description: str
    group_keys: tuple[str, ...]


@dataclass(frozen=True)
class ResourceRoleTemplateBlueprint:
    """定义内置节点或集群资源角色模板的蓝图。"""

    key: str
    name: str
    name_key: str
    description: str
    scope_kind: str  # 取值："node" | "node_group"
    permission_codes: tuple[str, ...]
    implied_node_role_key: str = ""


DEFAULT_GROUPS: tuple[GroupBlueprint, ...] = (
    GroupBlueprint(
        key="user",
        name="普通用户(user)",
        label_key="permission.group.user",
        weight=100,
        badge_color="default",
        nodes=(
            ("screen.read", True),
            ("agent.use", True),
            ("agent.skill.use", True),
            ("guard.center.access", True),
            ("node.view", True),
            ("node.telemetry.read", True),
            ("cluster.group.read", True),
            ("playbook.read", True),
            ("drift.read", True),
        ),
    ),
    GroupBlueprint(
        key="operator",
        name="运维人员(operator)",
        label_key="permission.group.operator",
        weight=300,
        badge_color="info",
        parents=("user",),
        nodes=(
            ("node.edit", True),
            ("node.alarm.read", True),
            ("node.service.proxy", True),
            ("node.file.list", True),
            ("node.file.read", True),
            ("node.file.write", True),
            ("node.file.upload", True),
            ("node.docker.read", True),
            ("node.logs.read", True),
            ("node.diagnostics.read", True),
            ("node.diagnostics.execute", True),
            ("node.inventory.*", True),
            ("node.patch.read", True),
            ("node.vulnerability.read", True),
            ("node.vulnerability.scan", True),
            ("node.service.read", True),
            ("node.firewall.read", True),
            ("node.maintenance.read", True),
            ("node.maintenance.execute", True),
            ("node.process.read", True),
            ("cluster.command.read", True),
            ("cluster.file_send.*", True),
            ("cluster.task.*", True),
            ("cluster.maintenance.read", True),
            ("playbook.*", True),
            ("drift.*", True),
            ("container_image.read", True),
            ("container_image.write", True),
            ("audit.read", True),
        ),
    ),
    GroupBlueprint(
        key="admin",
        name="管理员(admin)",
        label_key="permission.group.admin",
        weight=500,
        badge_color="warning",
        parents=("operator",),
        nodes=(
            ("node.*", True),
            ("node.terminal.pivot", False),
            ("node.maintenance.protection.manage", False),
            ("cluster.*", True),
            ("container_image.*", True),
            ("audit.*", True),
            ("guard.center.access", True),
            ("guard.review", True),
            ("guard.history.read_all", True),
            ("guard.grant.manage", True),
            ("agent.*", True),
            ("agent.panel_host.manage", False),
            ("screen.*", True),
            ("system.worker.read", True),
            ("system.scheduler.read", True),
            ("plugin.read", True),
            ("user.read", True),
            ("permission.read", True),
            ("permission.inspect", True),
        ),
    ),
    GroupBlueprint(
        key="super_admin",
        name="超级管理员(super_admin)",
        label_key="permission.group.superAdmin",
        weight=1000,
        badge_color="error",
        nodes=(("*", True),),
        include_all=True,
    ),
)

DEFAULT_TRACKS: tuple[TrackBlueprint, ...] = (
    TrackBlueprint(
        key="default_staff",
        name="默认成员晋升轨道",
        label_key="permission.track.defaultStaff",
        description="普通用户 → 运维人员 → 管理员 → 超级管理员",
        group_keys=("user", "operator", "admin", "super_admin"),
    ),
)

_NODE_VIEWER_CODES: tuple[str, ...] = (
    "node.view",
    "node.telemetry.read",
    "node.alarm.read",
    "node.process.read",
    "node.docker.read",
    "node.file.list",
    "node.file.read",
    "node.maintenance.read",
    "node.diagnostics.read",
    "node.logs.read",
    "node.inventory.read",
    "node.patch.read",
    "node.vulnerability.read",
    "node.service.read",
    "node.firewall.read",
)

_NODE_OPERATOR_CODES: tuple[str, ...] = _NODE_VIEWER_CODES + (
    "node.edit",
    "node.service.proxy",
    "node.file.write",
    "node.file.upload",
    "node.maintenance.execute",
    "node.diagnostics.execute",
    "node.inventory.collect",
    "node.vulnerability.scan",
)

_NODE_ADMIN_CODES: tuple[str, ...] = _NODE_OPERATOR_CODES + (
    "node.delete",
    "node.credential.reset",
    "node.access.manage",
    "node.alarm.manage",
    "node.power.reboot",
    "node.power.shutdown",
    "node.remote_desktop",
    "node.terminal.connect",
    "node.process.kill",
    "node.docker.write",
    "node.file.delete",
    "node.file.chmod",
    "node.maintenance.manage",
    "node.diagnostics.download",
    "node.logs.export",
    "node.patch.manage",
    "node.service.manage",
    "node.firewall.manage",
)

_CLUSTER_VIEWER_CODES: tuple[str, ...] = (
    "cluster.group.read",
    "cluster.command.read",
    "cluster.file_send.read",
    "cluster.task.read",
    "cluster.maintenance.read",
    "playbook.read",
    "drift.read",
)

_CLUSTER_OPERATOR_CODES: tuple[str, ...] = _CLUSTER_VIEWER_CODES + (
    "cluster.command.execute",
    "cluster.action.execute",
    "cluster.file_send.execute",
    "cluster.task.manage",
    "cluster.maintenance.execute",
    "playbook.run",
    "drift.write",
)

_CLUSTER_ADMIN_CODES: tuple[str, ...] = _CLUSTER_OPERATOR_CODES + (
    "cluster.group.edit",
    "cluster.group.rule.edit",
    "cluster.access.manage",
    "cluster.maintenance.release",
    "playbook.edit",
)

DEFAULT_RESOURCE_ROLE_TEMPLATES: tuple[ResourceRoleTemplateBlueprint, ...] = (
    ResourceRoleTemplateBlueprint(
        key="node_viewer",
        name="节点只读(node_viewer)",
        name_key="permission.resourceRole.nodeViewer",
        description="查看节点基础信息、遥测监控与各功能域只读数据",
        scope_kind="node",
        permission_codes=_NODE_VIEWER_CODES,
    ),
    ResourceRoleTemplateBlueprint(
        key="node_operator",
        name="节点运维(node_operator)",
        name_key="permission.resourceRole.nodeOperator",
        description="具备节点日常编辑、文件读写上传、诊断采集与常规维护执行能力",
        scope_kind="node",
        permission_codes=_NODE_OPERATOR_CODES,
    ),
    ResourceRoleTemplateBlueprint(
        key="node_admin",
        name="节点管理员(node_admin)",
        name_key="permission.resourceRole.nodeAdmin",
        description="具备节点完整运维、终端/Docker/电源控制与单节点访问控制管理能力（不含超管跳板与全局保护）",
        scope_kind="node",
        permission_codes=_NODE_ADMIN_CODES,
    ),
    ResourceRoleTemplateBlueprint(
        key="cluster_viewer",
        name="集群只读(cluster_viewer)",
        name_key="permission.resourceRole.clusterViewer",
        description="查看集群概览、命令历史、任务、Playbook 与漂移报告，隐含成员节点只读能力",
        scope_kind="node_group",
        permission_codes=_CLUSTER_VIEWER_CODES,
        implied_node_role_key="node_viewer",
    ),
    ResourceRoleTemplateBlueprint(
        key="cluster_operator",
        name="集群运维(cluster_operator)",
        name_key="permission.resourceRole.clusterOperator",
        description="执行集群命令、文件分发、计划任务与 Playbook，隐含成员节点运维能力",
        scope_kind="node_group",
        permission_codes=_CLUSTER_OPERATOR_CODES,
        implied_node_role_key="node_operator",
    ),
    ResourceRoleTemplateBlueprint(
        key="cluster_admin",
        name="集群管理员(cluster_admin)",
        name_key="permission.resourceRole.clusterAdmin",
        description="完整管理集群配置、动态规则、成员与访问控制，隐含成员节点管理员能力",
        scope_kind="node_group",
        permission_codes=_CLUSTER_ADMIN_CODES,
        implied_node_role_key="node_admin",
    ),
)
