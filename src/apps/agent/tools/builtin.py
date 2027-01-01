"""内置工具的注册入口。

单一注册点：`register_builtin_tools()` 由 `apps/agent/apps.py` 的 `ready()`
调用一次，把所有宿主域的工具装进注册表。

为什么在 `ready()` 里注册：注册是**纯内存操作**（往冻结字典里填条目），
不读数据库、不起线程、不注册调度任务，符合项目对 `ready()` 的约束。
如果不在这里注册，每个调用方（consumer / 测试 / 未来 API）都要自己记得
调一次，漏掉就变成"工具列表为空但没有任何报错"。
"""
from __future__ import annotations

from src.apps.agent.tools import (
    ask,
    command,
    context,
    dev,
    docker,
    goal,
    host_ops,
    maintenance,
    memory,
    monitor,
    node,
    power,
    skills,
    presentation,
    session_link_tools,
    subagent,
    task,
    todo,
    workspace,
)
from src.apps.agent.tools import help as help_tools
from src.apps.agent.tools.registry import register_tool_specs
from src.util.logger import Log


#: 内置工具模块清单。新增域只需把它的 `MODULE_ID` 与 `TOOLS` 加进来。
#:
#: 用显式清单而不是扫描 `apps/agent/tools/*.py`：项目禁止运行时反射注册，
#: 且显式清单让"到底有哪些工具被启用"一目了然。
_BUILTIN_MODULES = (
    (skills.MODULE_ID, skills.SKILL_TOOLS),
    (presentation.MODULE_ID, presentation.PRESENTATION_TOOLS),
    (node.MODULE_ID, node.NODE_TOOLS),
    (maintenance.MODULE_ID, maintenance.TOOLS),
    (monitor.MODULE_ID, monitor.MONITOR_TOOLS),
    (command.MODULE_ID, command.COMMAND_TOOLS),
    (dev.MODULE_ID, dev.DEV_TOOLS),
    (docker.MODULE_ID, docker.DOCKER_TOOLS),
    # 文件域与 Docker 域同模块声明（共用 dispatch 形态），但用独立
    # MODULE_ID 注册，便于审计按域归类。
    ("host.file", docker.FILE_TOOLS),
    (power.MODULE_ID, power.POWER_TOOLS),
    # 面板宿主操作：文件/命令/配置/重启，作用于面板所在服务器本体。
    (host_ops.MODULE_ID, host_ops.HOST_OPS_TOOLS),
    # 任务清单是运行期工作记忆，不属于任何业务域。
    (todo.MODULE_ID, todo.TODO_TOOLS),
    (context.MODULE_ID, context.CONTEXT_TOOLS),
    # 向用户提问：消除歧义用，避免模型瞎猜。
    (ask.MODULE_ID, ask.ASK_TOOLS),
    # 子代理：委派、收割、中断。
    (subagent.MODULE_ID, subagent.SUBAGENT_TOOLS),
    # 跨会话协作：发消息、读上下文、收件箱。
    (session_link_tools.MODULE_ID, session_link_tools.SESSION_LINK_TOOLS),
    # 会话工作区：虚拟文件系统、打包、临时签名下载链接。
    (workspace.MODULE_ID, workspace.WORKSPACE_TOOLS),
    # 持久目标与预算：跨轮次追踪。
    (goal.MODULE_ID, goal.GOAL_TOOLS),
    # 后台长任务：启动/增量输出/中止。
    (task.MODULE_ID, task.TASK_TOOLS),
    # 跨会话记忆：用户级事实/偏好/纠正。
    (memory.MODULE_ID, memory.MEMORY_TOOLS),
    # 帮助文档检索：回答"在哪配/怎么用"类问题，按用户权限过滤。
    (help_tools.MODULE_ID, help_tools.HELP_TOOLS),
)


def register_builtin_tools() -> int:
    """注册全部内置工具。

    幂等：重复调用不会重复注册（注册表按 key 判重，重复时会跳过而不是抛错）。
    幂等很重要——`ready()` 在测试里会被多次触发，Django 也可能在多进程
    模式下重复加载。

    Returns
    -------
    int
        本次新注册的工具数。
    """
    from src.apps.agent.tools.registry import registered_tools

    registered = 0
    existing = registered_tools()
    for module_id, specs in _BUILTIN_MODULES:
        pending = tuple(
            spec for spec in specs
            if f"{module_id}:{spec.name}" not in existing
        )
        if not pending:
            continue
        register_tool_specs(module_id, pending)
        registered += len(pending)
    if registered:
        Log.info(f"[Agent] 已注册 {registered} 个内置工具")
    return registered


__all__ = ["register_builtin_tools"]
