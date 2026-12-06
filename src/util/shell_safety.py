"""Shell 命令安全工具。"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from src.apps.user_manager.models import User


def validate_cluster_shell_command(shell: str, user: "User", *, enforce_for_agent: bool = False) -> None:
    """校验集群 Shell 命令是否允许执行。

    Parameters
    ----------
    shell:
        待执行的 Shell 命令。
    user:
        当前执行用户。
    enforce_for_agent:
        Agent 工具派发路径传 True：此时禁用命令列表对超级管理员同样
        生效——Agent 执行的唯一合法身份就是超管，若沿用终端侧的超管
        豁免，列表会形同虚设，而模型驱动的命令比人工终端更不可预期。

    Raises
    ------
    ValueError
        命令为空或命中禁用命令列表。
    """
    if not isinstance(shell, str) or not shell.strip():
        raise ValueError("参数不完整")

    from src.apps.core.authz.service import default_authorization_service as authz
    from src.apps.group.group_task.utils.group_task_util import command_legal
    from src.apps.setting.entity.Config import config

    disabled_commands = config().terminal_audit.disable_command_list
    command_list = str(disabled_commands or "").split("\n")
    if enforce_for_agent or not authz.is_superuser(user):
        if not command_legal(shell, command_list):
            raise ValueError("禁用命令不可执行")


def shell_fingerprint(shell: str) -> str:
    """命令指纹（sha256 前 16 位），供事件载荷关联命令而不广播原文。

    域事件载荷会经 plugin_bridge 原样透传到插件 EventBus 并分发给全部
    订阅插件；命令属配置态敏感内容，载荷只可携带指纹（可关联、可去重，
    不可还原）。同一命令跨事件/跨任务得到稳定指纹。

    Args:
        shell: 待指纹化的 Shell 命令。

    Returns:
        形如 ``sha256:<16 hex>`` 的指纹串；空命令返回空指纹前缀串。
    """
    import hashlib

    digest = hashlib.sha256(shell.encode("utf-8")).hexdigest()
    return f"sha256:{digest[:16]}"
