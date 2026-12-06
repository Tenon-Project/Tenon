"""安装修复 Agent 的 API-v2 SDK 声明。"""
from __future__ import annotations

from src.plugin_sdk import Plugin


plugin = Plugin("install-repair-agent")


@plugin.lifecycle("load")
def on_load(ctx):
    """向宿主 Agent 注册只接受任务 ID 的受控修复工具。"""
    from .definitions import build_repair_operation_module

    ctx.agent_tools.register(build_repair_operation_module())


@plugin.lifecycle("unload")
def on_unload(ctx):
    """撤销工具模块，避免卸载后残留可调用但无实现的工具。"""
    from .definitions import MODULE_ID

    ctx.agent_tools.unregister(MODULE_ID)


from . import hooks as _hooks  # noqa: E402,F401