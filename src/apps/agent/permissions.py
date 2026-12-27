"""智能体模块的权限项与权限分类声明。"""
from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "agent"
MANAGE_SUBAGENTS = "agent.subagent.manage"
MANAGE_INSTRUCTIONS = "agent.instructions.manage"

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="agent", module_id=MODULE_ID, label_key="permission.category.agent", order=130),
    PermissionCategorySpec(id="agent.catalog", module_id=MODULE_ID, label_key="permission.category.agent.catalog", parent_id="agent", order=135),
)

PERMISSIONS = (
    PermissionSpec(MANAGE_SUBAGENTS, MODULE_ID, "permission.agent.subagentManage", "permission.agent.subagentManageDescription", "agent.catalog", "write", ("super_admin", "admin")),
    PermissionSpec(MANAGE_INSTRUCTIONS, MODULE_ID, "permission.agent.instructionsManage", "permission.agent.instructionsManageDescription", "agent.catalog", "write", ("super_admin", "admin")),
    PermissionSpec("agent.use", MODULE_ID, "permission.agent.use", "permission.agent.use.desc", "agent", "read", ("super_admin", "admin", "operator", "user")),
    PermissionSpec("agent.manage", MODULE_ID, "permission.agent.manage", "permission.agent.manage.desc", "agent", "write", ("super_admin", "admin")),
    PermissionSpec("agent.operation.execute", MODULE_ID, "permission.agent.operation.execute", "permission.agent.operation.execute.desc", "agent", "danger", ("super_admin", "admin")),
    PermissionSpec("agent.skill.use", MODULE_ID, "permission.agent.skill.use", "permission.agent.skill.use.desc", "agent.catalog", "read", ("super_admin", "admin", "operator", "user")),
    PermissionSpec("agent.skill.manage", MODULE_ID, "permission.agent.skill.manage", "permission.agent.skill.manage.desc", "agent.catalog", "write", ("super_admin", "admin")),
    PermissionSpec("agent.mcp.invoke", MODULE_ID, "permission.agent.mcp.invoke", "permission.agent.mcp.invoke.desc", "agent.catalog", "write", ("super_admin", "admin")),
    PermissionSpec("agent.mcp.manage", MODULE_ID, "permission.agent.mcp.manage", "permission.agent.mcp.manage.desc", "agent.catalog", "danger", ("super_admin", "admin")),
    PermissionSpec("agent.provider.manage", MODULE_ID, "permission.agent.provider.manage", "permission.agent.provider.manage.desc", "agent", "admin", ("super_admin", "admin")),
    PermissionSpec("agent.audit.read", MODULE_ID, "permission.agent.audit.read", "permission.agent.audit.read.desc", "agent", "read", ("super_admin", "admin")),
    PermissionSpec("agent.panel_host.manage", MODULE_ID, "permission.agent.panel_host.manage", "permission.agent.panel_host.manage.desc", "agent", "danger", ("super_admin",)),
)
