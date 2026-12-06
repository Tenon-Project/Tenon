"""集群动作提供者插件系统 — 合约层定义。

所有集群动作 provider 必须实现 ClusterActionProvider ABC，
通过 ModuleManifestRegistry 注册后供 API 和前端调用。
"""
from __future__ import annotations

import enum
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal


class ActionEventType(str, enum.Enum):
    """动作执行事件类型，用于流式进度推送。"""
    STARTED = "started"
    PROGRESS = "progress"
    OUTPUT = "output"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True)
class ActionEvent:
    """单次动作执行事件。"""
    event_type: ActionEventType
    node_uuid: str = ""
    message: str = ""
    progress: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ActionParam:
    """动作参数定义。

    Attributes:
        name: 参数名
        type: 参数类型 (str/string, int, float, bool, path, choice)
        required: 是否必填
        default: 默认值
        description: 参数描述
        choices: 可选值列表（空表示不限）
        shell_safe: 是否需要 shell 安全转义（shlex.quote）
    """
    name: str
    type: Literal["str", "string", "int", "float", "bool", "path", "choice"] = "str"
    required: bool = False
    default: Any = None
    description: str = ""
    choices: tuple[str, ...] = ()
    shell_safe: bool = False


@dataclass(frozen=True)
class ClusterActionSpec:
    """集群动作规格描述。

    Attributes:
        action_id: 动作唯一 ID（格式: provider_id.action_name）
        label: 前端展示标签
        description: 动作描述
        params: 参数定义元组
        risk_level: 风险等级 (low, medium, high)
        required_permission: 执行所需权限码
        provider_id: 所属 provider ID
    """
    action_id: str
    label: str
    description: str = ""
    params: tuple[ActionParam, ...] = ()
    icon: str = ""
    risk_level: Literal["low", "medium", "high"] = "low"
    required_permission: str = ""
    provider_id: str = ""


class ClusterActionProvider(ABC):
    """集群动作提供者抽象基类。

    每个 provider 注册一组相关动作，并负责执行逻辑。
    provider_id 必须在子类中定义。
    """

    @property
    @abstractmethod
    def provider_id(self) -> str:
        """提供者唯一标识。"""
        ...

    @abstractmethod
    def get_actions(self) -> tuple[ClusterActionSpec, ...]:
        """返回此 provider 注册的所有动作规格。"""
        ...

    @abstractmethod
    def execute(
        self,
        action_id: str,
        group_id: int,
        node_uuids: list[str],
        params: dict[str, Any],
        user_id: int,
    ) -> dict[str, Any]:
        """执行动作，返回包含 task_id 等信息的字典。

        Args:
            action_id: 动作 ID
            group_id: 目标集群 ID
            node_uuids: 目标节点 UUID 列表
            params: 已验证的参数
            user_id: 执行用户 ID

        Returns:
            包含 task_id 等执行结果的字典
        """
        ...
