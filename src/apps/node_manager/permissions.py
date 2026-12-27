"""节点管理模块的权限定义：声明权限分类与具体权限项，供模块 manifest 聚合到全局权限注册表。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "node_manager"

# 权限可绑定的作用域：全局、节点组、单节点。
_NODE_SCOPES = ("global", "node_group", "node")
# 仅允许全局作用域的权限（如跨节点查看、创建节点）。
_GLOBAL_ONLY = ("global",)

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="nodes", module_id=MODULE_ID, label_key="permission.category.nodes", order=20),
    PermissionCategorySpec(id="nodes.control", module_id=MODULE_ID, label_key="permission.category.nodes.control", parent_id="nodes", order=30),
    PermissionCategorySpec(id="nodes.files", module_id=MODULE_ID, label_key="permission.category.nodes.files", parent_id="nodes", order=40),
    PermissionCategorySpec(id="nodes.docker", module_id=MODULE_ID, label_key="permission.category.nodes.docker", parent_id="nodes", order=50),
    PermissionCategorySpec(id="nodes.system", module_id=MODULE_ID, label_key="permission.category.nodes.system", parent_id="nodes", order=60),
    PermissionCategorySpec(id="nodes.assets", module_id=MODULE_ID, label_key="permission.category.nodes.assets", parent_id="nodes", order=70),
    PermissionCategorySpec(id="nodes.storage", module_id=MODULE_ID, label_key="permission.category.nodes.storage", parent_id="nodes", order=80),
)

PERMISSIONS = (
    PermissionSpec("node.view", MODULE_ID, "permission.node.view", "permission.node.view.desc", "nodes", "read", ("super_admin", "admin", "operator", "user"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.view_all", MODULE_ID, "permission.node.view_all", "permission.node.view_all.desc", "nodes", "read", ("super_admin", "admin"), scopes=_GLOBAL_ONLY),
    PermissionSpec("node.telemetry.read", MODULE_ID, "permission.node.telemetry.read", "permission.node.telemetry.read.desc", "nodes", "read", ("super_admin", "admin", "operator", "user"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.create", MODULE_ID, "permission.node.create", "permission.node.create.desc", "nodes", "write", ("super_admin", "admin"), scopes=_GLOBAL_ONLY),
    PermissionSpec("node.edit", MODULE_ID, "permission.node.edit", "permission.node.edit.desc", "nodes", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.delete", MODULE_ID, "permission.node.delete", "permission.node.delete.desc", "nodes", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.credential.reset", MODULE_ID, "permission.node.credential.reset", "permission.node.credential.reset.desc", "nodes", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.access.manage", MODULE_ID, "permission.node.access.manage", "permission.node.access.manage.desc", "nodes", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.alarm.read", MODULE_ID, "permission.node.alarm.read", "permission.node.alarm.read.desc", "nodes", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.alarm.manage", MODULE_ID, "permission.node.alarm.manage", "permission.node.alarm.manage.desc", "nodes", "write", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.service.proxy", MODULE_ID, "permission.node.service.proxy", "permission.node.service.proxy.desc", "nodes.control", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.power.reboot", MODULE_ID, "permission.node.power.reboot", "permission.node.power.reboot.desc", "nodes.control", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.power.shutdown", MODULE_ID, "permission.node.power.shutdown", "permission.node.power.shutdown.desc", "nodes.control", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.remote_desktop", MODULE_ID, "permission.node.remote_desktop", "permission.node.remote_desktop.desc", "nodes.control", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.terminal.connect", MODULE_ID, "permission.node.terminal.connect", "permission.node.terminal.connect.desc", "nodes.control", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.terminal.pivot", MODULE_ID, "permission.node.terminal.pivot", "permission.node.terminal.pivot.desc", "nodes.control", "danger", ("super_admin",), scopes=_NODE_SCOPES),
    PermissionSpec("node.process.read", MODULE_ID, "permission.node.process.read", "permission.node.process.read.desc", "nodes.control", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.process.kill", MODULE_ID, "permission.node.process.kill", "permission.node.process.kill.desc", "nodes.control", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.docker.read", MODULE_ID, "permission.node.docker.read", "permission.node.docker.read.desc", "nodes.docker", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.docker.write", MODULE_ID, "permission.node.docker.write", "permission.node.docker.write.desc", "nodes.docker", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.file.list", MODULE_ID, "permission.node.file.list", "permission.node.file.list.desc", "nodes.files", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.file.read", MODULE_ID, "permission.node.file.read", "permission.node.file.read.desc", "nodes.files", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.file.write", MODULE_ID, "permission.node.file.write", "permission.node.file.write.desc", "nodes.files", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.file.upload", MODULE_ID, "permission.node.file.upload", "permission.node.file.upload.desc", "nodes.files", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.file.delete", MODULE_ID, "permission.node.file.delete", "permission.node.file.delete.desc", "nodes.files", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.file.chmod", MODULE_ID, "permission.node.file.chmod", "permission.node.file.chmod.desc", "nodes.files", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.maintenance.read", MODULE_ID, "permission.node.maintenance.read", "permission.node.maintenance.read.desc", "nodes.control", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.maintenance.execute", MODULE_ID, "permission.node.maintenance.execute", "permission.node.maintenance.execute.desc", "nodes.control", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.maintenance.manage", MODULE_ID, "permission.node.maintenance.manage", "permission.node.maintenance.manage.desc", "nodes.control", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.maintenance.protection.manage", MODULE_ID, "permission.node.maintenance.protection.manage", "permission.node.maintenance.protection.manage.desc", "nodes.control", "danger", ("super_admin",), scopes=_NODE_SCOPES),
    PermissionSpec("node.diagnostics.read", MODULE_ID, "permission.node.diagnostics.read", "permission.node.diagnostics.read.desc", "nodes.system", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.diagnostics.execute", MODULE_ID, "permission.node.diagnostics.execute", "permission.node.diagnostics.execute.desc", "nodes.system", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.diagnostics.download", MODULE_ID, "permission.node.diagnostics.download", "permission.node.diagnostics.download.desc", "nodes.system", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.logs.read", MODULE_ID, "permission.node.logs.read", "permission.node.logs.read.desc", "nodes.system", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.logs.export", MODULE_ID, "permission.node.logs.export", "permission.node.logs.export.desc", "nodes.system", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.inventory.read", MODULE_ID, "permission.node.inventory.read", "permission.node.inventory.read.desc", "nodes.system", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.inventory.collect", MODULE_ID, "permission.node.inventory.collect", "permission.node.inventory.collect.desc", "nodes.system", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.patch.read", MODULE_ID, "permission.node.patch.read", "permission.node.patch.read.desc", "nodes.assets", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.patch.manage", MODULE_ID, "permission.node.patch.manage", "permission.node.patch.manage.desc", "nodes.assets", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.vulnerability.read", MODULE_ID, "permission.node.vulnerability.read", "permission.node.vulnerability.read.desc", "nodes.assets", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.vulnerability.scan", MODULE_ID, "permission.node.vulnerability.scan", "permission.node.vulnerability.scan.desc", "nodes.assets", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.vulnerability.source.manage", MODULE_ID, "permission.node.vulnerability.source.manage", "permission.node.vulnerability.source.manage.desc", "nodes.assets", "danger", ("super_admin", "admin"), scopes=_GLOBAL_ONLY),
    PermissionSpec("node.service.read", MODULE_ID, "permission.node.service.read", "permission.node.service.read.desc", "nodes.system", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.service.manage", MODULE_ID, "permission.node.service.manage", "permission.node.service.manage.desc", "nodes.system", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.firewall.read", MODULE_ID, "permission.node.firewall.read", "permission.node.firewall.read.desc", "nodes.system", "read", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.firewall.manage", MODULE_ID, "permission.node.firewall.manage", "permission.node.firewall.manage.desc", "nodes.system", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.storage.read", MODULE_ID, "permission.node.storage.read", "permission.node.storage.read.desc", "nodes.storage", "read", ("super_admin", "admin", "operator", "user"), scopes=_NODE_SCOPES, default_resource_roles=("node_viewer", "node_operator", "node_admin")),
    PermissionSpec("node.storage.manage", MODULE_ID, "permission.node.storage.manage", "permission.node.storage.manage.desc", "nodes.storage", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.storage.destructive", MODULE_ID, "permission.node.storage.destructive", "permission.node.storage.destructive.desc", "nodes.storage", "danger", ("super_admin",), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.storage.configure", MODULE_ID, "permission.node.storage.configure", "permission.node.storage.configure.desc", "nodes.storage", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.storage.reserve", MODULE_ID, "permission.node.storage.reserve", "permission.node.storage.reserve.desc", "nodes.storage", "write", ("super_admin", "admin", "operator"), scopes=_NODE_SCOPES, default_resource_roles=("node_operator", "node_admin")),
    PermissionSpec("node.system_user.view", MODULE_ID, "permission.node.system_user.view", "permission.node.system_user.view.desc", "nodes.system", "read", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
    PermissionSpec("node.system_user.manage", MODULE_ID, "permission.node.system_user.manage", "permission.node.system_user.manage.desc", "nodes.system", "danger", ("super_admin", "admin"), scopes=_NODE_SCOPES, default_resource_roles=("node_admin",)),
)
