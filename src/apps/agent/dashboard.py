"""Agent 仪表盘模块注册。

Agent 审计概览原本由 agent-core 插件以 `dashboard` 前端组件形式下发，
插件删除后需要宿主自己注册。数据由前端组件自取（`/api/agent/audits`），
因此这里不提供 provider —— 注册的只是"在仪表盘里出现这张卡"。
"""
from __future__ import annotations

from src.util.logger import Log


def register_dashboard() -> None:
    """注册 Agent 审计仪表盘卡片。

    纯内存操作（往仪表盘注册表填一个定义），不读数据库、不起线程，
    可以在 `AppConfig.ready()` 里安全调用。
    """
    from src.apps.dashboard.hooks import register_custom_dashboard_module

    register_custom_dashboard_module(
        module_type="builtin.agent_audit",
        title="Agent 审计",
        icon="mdi-robot-outline",
        color="primary",
        category="agent",
        # 相对 src/components/dashboard/modules/ 的路径。
        component_path="agent/AgentAuditDashboardCard",
        # 只有能用 Agent 的人才看得到这张卡：它显示的是自己的会话记录。
        permission="agent.use",
        layout_constraints={"minW": 3, "minH": 3, "maxW": 12, "maxH": 8, "defaultW": 4, "defaultH": 4},
    )
    Log.info("[Agent] 已注册仪表盘审计卡片")


__all__ = ["register_dashboard"]