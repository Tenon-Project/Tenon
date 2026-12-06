"""按最终用户和当前档位提供实际工具目录。"""
from __future__ import annotations

from src.apps.agent.agents import select_tools
from src.apps.agent.services.planning import require_agent_user
from src.apps.agent.tools.base import ToolSpec
from src.apps.auth.service import get_permissions,is_super_admin_user
from src.apps.user_manager.models import User


def live_tools(mode:str)->tuple[ToolSpec,...]:
    """仅返回有活跃提供方的工具声明。"""
    from src.apps.plugin.core.manager import plugin_manager

    specs=select_tools(mode=mode)
    owners={spec.plugin_id for spec in specs if spec.plugin_id}
    loaded={owner for owner in owners if plugin_manager.get_plugin_summary(owner) is not None}
    return tuple(spec for spec in specs if spec.handler is not None and (not spec.plugin_id or spec.plugin_id in loaded))


def available_tools(user:User,mode:str)->tuple[ToolSpec,...]:
    """过滤缺少操作权限的工具，不以卡片映射代替工具注册表。"""
    require_agent_user(user)
    return _authorized_tools(user, mode)


def configuration_tools(user: User) -> tuple[ToolSpec, ...]:
    """设置目录同样按实际权限过滤，不扩大私人连接的可见范围。"""
    from src.apps.core.authz.service import default_authorization_service

    default_authorization_service.require_user_permission(
        user,
        [
            "agent.use",
            "agent.manage",
            "agent.skill.manage",
            "agent.subagent.manage",
            "agent.instructions.manage",
            "agent.mcp.manage",
        ],
    )
    return _authorized_tools(user, "full_access")


def _authorized_tools(user: User, mode: str) -> tuple[ToolSpec, ...]:
    """过滤非本人工具、超管专属工具和缺少权限的声明。"""
    permissions=get_permissions(user.pk)
    superuser=is_super_admin_user(user.pk)
    return tuple(spec for spec in live_tools(mode) if (spec.owner_user_id is None or spec.owner_user_id == user.pk) and (superuser or not spec.superuser_only) and (superuser or not spec.required_permission or spec.required_permission in permissions))
