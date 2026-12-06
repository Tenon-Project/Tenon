"""安装修复工具模块声明。

`execute_ssh_command` 是安装失败场景专用工具：节点客户端未安装或异常时，
通过 SSH 直连目标机执行 LLM 生成的修复命令。命令经宿主 Agent 的风险扫描
与审批门控，命中危险模式升 system 级强制人工 + 二次验证。
"""
from __future__ import annotations

from src.plugin_sdk.system.agent_tools import (
    AgentToolModuleDeclaration,
    AgentToolOperationDeclaration,
)


MODULE_ID = "install-repair-agent"


def build_repair_operation_module() -> AgentToolModuleDeclaration:
    """构造向宿主 Agent 注册的工具模块声明。

    Returns
    -------
    AgentToolModuleDeclaration
        模块声明；执行经 `invoke_operation` Hook 回到本插件。
    """
    return AgentToolModuleDeclaration(
        module_id=MODULE_ID,
        display_name="安装修复 Agent",
        description="提供 SSH 直连修复工具，用于节点客户端安装失败时的诊断与修复",
        hook_name="invoke_operation",
        operations=(
            AgentToolOperationDeclaration(
                operation_id="execute_ssh_command",
                name="执行 SSH 修复命令",
                description="针对已有失败安装任务提交 SSH 修复命令，须经过宿主审批；不是任意节点的通用 Shell。先根据安装错误确认原因和最小修复命令，不索取 SSH 凭据。返回 queued/running 仅表示已受理，只有 succeeded 且结果验证符合目标才可报告修复成功；结果未知时不要换幂等键重复提交。",
                risk_level="danger",
                # 必须是宿主**用户权限码**（util/permissions.py）。此前写的
                # `node.command` 是插件平台作用域权限，不在用户权限码表里，
                # 会让该工具对所有非超管恒被拒。
                required_permission="node.edit",
                category="repair",
                timeout_seconds=120,
                requires_approval=True,
                # 声明执行时会调用的宿主系统服务：宿主据此签发审批委托，
                # 委托型服务会逐字段比对这两项。
                system_service="node_install",
                system_operation="repair_command.execute",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "task_id": {
                            "type": "string",
                            "description": "用户提供或当前安装上下文中的失败安装任务 ID，不是节点 UUID，不可猜测",
                            "minLength": 1,
                        },
                        "command": {
                            "type": "string",
                            "description": "要执行的修复命令（禁止 rm -rf/curl|sh 等危险模式）",
                            "minLength": 1,
                            "maxLength": 4096,
                        },
                        "idempotency_key": {
                            "type": "string",
                            "description": "本次修复请求的唯一标识（8-128 字符）；相同任务和命令的重试复用同一键，不代表审批凭证",
                            "minLength": 8,
                            "maxLength": 128,
                        },
                    },
                    "required": ["task_id", "command", "idempotency_key"],
                    "additionalProperties": False,
                },
            ),
        ),
    )


__all__ = ["MODULE_ID", "build_repair_operation_module"]
