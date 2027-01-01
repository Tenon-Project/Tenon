"""Agent 运行时 app 配置。

Agent 是本产品的核心功能，因此作为宿主原生 app 承载，而不是插件：
- 协议实现收敛到 `apps.core.llm.adapters`，不存在跨 venv 依赖冲突
- 数据模型是标准 Django ORM，可建真外键与唯一约束
- 前端是普通源码，享受 Vite 构建与类型检查

`ready()` 里不启动调度、不写数据库、不起线程（项目硬规定）；
周期任务统一在 `apps/scheduler/registration.py` 注册。
"""
from django.apps import AppConfig

from src.util.logger import Log


class AgentConfig(AppConfig):
    """Agent 运行时。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.agent"
    label = "agent"
    verbose_name = "AI Agent"

    def ready(self) -> None:
        """挂记账出口、注册内置工具与仪表盘卡片。

        这些都是**纯内存操作**（设一个回调、往冻结注册表里填条目），
        不读数据库、不起线程、不注册调度任务，因此符合 `ready()` 的约束。

        为什么要在这里挂而不是懒加载：它们都是进程级注册表，晚注册会让
        第一次请求之前的那批调用漏记或看不到工具。
        """
        from src.apps.agent.services import mcp_discovery
        from src.apps.agent.services.usage import apply_governance_hook
        from src.apps.agent.tool_cards_builtin import register_builtin_tool_cards
        from src.apps.agent.tools.builtin import register_builtin_tools

        apply_governance_hook()
        register_builtin_tools()
        register_builtin_tool_cards()
        self._register_dashboard()

    def _register_dashboard(self) -> None:
        """注册 Agent 审计仪表盘卡片（原本由已删除的插件下发）。"""
        try:
            from src.apps.agent.dashboard import register_dashboard

            register_dashboard()
        except Exception as error:  # noqa: BLE001 — 注册失败不应阻断启动
            Log.warning(f"[Agent] 注册仪表盘组件失败: {error}")
