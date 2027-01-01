"""Agent 工具的声明式契约。

工具从「插件注册表 + SDK host 端口」改为「宿主 app 内直接声明」后，需要一个
统一的结构描述每个工具：名称、参数 schema、风险等级、所需权限、是否需要
审批、超时。

设计取舍：
- **参数用 JSON Schema 字符串**而不是 pydantic 模型：工具会被 pydantic_ai
  直接注册成 LLM 可见的 tool，schema 是它的原生入参形式；用 pydantic 模型
  再转换会多一层，且转换规则（union / 可选字段）与 LLM 实际行为不一致时
  很难定位。
- **风险等级与审批绑定在声明上**，不写在执行函数里：执行函数只关心"怎么
  做"，"能不能做"是门控层的事。这样加一个工具不需要重复实现门控。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock
from enum import Enum
from typing import Callable, Mapping


class RiskLevel(str, Enum):
    """工具风险等级，决定是否需要审批。

    Attributes:
        READ: 只读，不需要审批。
        WRITE: 写操作，`approve` 模式下需要审批。
        DANGER: 危险操作（删除、停止），`full-auto` 模式下仍需审批。
        SYSTEM: 系统级操作（关机、重启、格式化），必须审批且要求二次验证。
    """

    READ = "read"
    WRITE = "write"
    DANGER = "danger"
    SYSTEM = "system"


#: 无论哪种确认模式都必须审批的等级。
ALWAYS_APPROVAL: frozenset[RiskLevel] = frozenset({RiskLevel.SYSTEM})

#: `full-auto` 模式下仍需审批的等级。
FULL_AUTO_APPROVAL: frozenset[RiskLevel] = frozenset({RiskLevel.DANGER, RiskLevel.SYSTEM})


class ToolOutcome(str, Enum):
    """工具执行结果的粗分类，供前端渲染与审计使用。"""

    SUCCESS = "success"
    FAILED = "failed"
    DENIED = "denied"
    TIMEOUT = "timeout"


@dataclass(frozen=True)
class ToolSpec:
    """一个 Agent 工具的声明。

    Attributes:
        name: 工具名，全局唯一；LLM 按它调用。约定 `<域>_<动作>`，如
            `node_list`、`command_execute`。
        description: 给 LLM 看的能力说明。写清楚"能做什么"与"需要什么参数"，
            不要写实现细节。
        parameters_schema: 入参 JSON Schema。
        risk_level: 风险等级，决定审批策略。
        required_permission: 执行所需的宿主权限码；为空表示不需要额外权限（仍需 `useAgent`）。
        category: 业务分类，供前端分组与工具卡匹配。
        timeout_seconds: 执行超时。
        handler: 执行函数。**必须是同步函数**，签名
            ``(args: Mapping, context: ToolContext) -> Mapping``。

            为什么要求同步：工具内部几乎都要走 ORM，而 pydantic_ai 在异步上下文
            里调用工具。若 handler 是 async，`sync_to_async` 会把它扔进线程池却
            仍创建事件循环，Django 的 `SynchronousOnlyOperation` 检测就会命中
            "运行中的事件循环 + 同步 ORM"。同步 handler 由门控层整体挪进线程池
            执行，ORM 才能正常工作。工具确实需要异步 IO 时应在 handler 内部显式
            处理，而不是让整个执行路径变成 async。
    """

    name: str
    description: str
    parameters_schema: Mapping[str, object]
    risk_level: RiskLevel
    required_permission: str = ""
    resource_scope: str = ""  # "" | "node" | "node_group"
    resource_param: str = ""  # 默认按 scope 推断 node_uuid / group_id
    #: 工具结果返回的资源枚举类型（"" | "node" | "node_group"）。
    #: 声明后表示该工具返回的是该类型资源的集合，门控层可对结果逐行收口；
    #: 受限 API Key / MCP 实例调用未声明枚举且无显式目标参数的工具时不得放行。
    resource_enumeration: str = ""
    category: str = "general"
    timeout_seconds: int = 30
    #: 无论档位如何都必须审批。风险等级只表达"多危险"，这个字段表达
    #: "插件/业务要求必须人工确认"，两者取并集。插件声明的
    #: `requires_approval` 落到这里；忽略它等于让插件无法提高自己的管控档。
    requires_approval: bool = False
    #: 审批时是否必须完成二次验证（与风险等级取并集）。
    requires_two_factor: bool = False
    handler: Callable[[Mapping[str, object], "ToolContext"], Mapping[str, object]] | None = None
    #: 该工具是否可被计划模式使用（只读工具才允许）。
    plan_mode_allowed: bool = False
    #: 提供方插件标识；宿主内置工具为空。插件工具执行时需要它签发审批委托
    #: 并把委托凭据注入 invocation。
    plugin_id: str = ""
    #: 插件侧承接执行的 Hook 名；只在 `plugin_id` 非空时有意义。
    plugin_hook_name: str = ""
    #: 插件将要调用的宿主系统服务与操作。插件工具签发委托时需要写进委托
    #: 绑定——委托型系统服务会逐字段比对，缺这两项必然被判「不匹配」。
    plugin_system_service: str = ""
    plugin_system_operation: str = ""
    superuser_only: bool = False
    validation_work_limit: int = 0
    owner_user_id: int | None = None

    @property
    def model_description(self) -> str:
        from src.apps.agent.prompt_templates import TOOLS

        if self.plugin_id or self.owner_user_id is not None or self.category == "mcp":
            return self.description
        return TOOLS.get(self.name, self.description)

    def __post_init__(self) -> None:
        """校验声明自洽性。

        Raises:
            ValueError: 只读工具未标 `plan_mode_allowed`、或非只读工具标了它时抛出——
                计划模式必须严格只读，标错会让计划模式真的执行写操作。
        """
        if self.risk_level is RiskLevel.READ and self.handler is not None:
            # 只读工具在计划模式下可用是安全的；这里不强制，由调用方决定。
            return
        if self.plan_mode_allowed and self.risk_level is not RiskLevel.READ:
            raise ValueError(
                f"工具 {self.name}: 只有只读工具允许在计划模式使用"
            )


SKILL_CONTROL_TOOLS = frozenset({"list_skills", "load_skill", "unload_skill"})


@dataclass
class SkillRuntimeState:
    """单次运行选中的技能及其工具限制。"""

    active_skill_id: int | None = None
    allowed_tool_names: tuple[str, ...] | None = None
    instructions: str = ""
    lock: Lock = field(default_factory=Lock, repr=False, compare=False)


@dataclass(frozen=True)
class ToolContext:
    """工具执行时的运行上下文。

    Attributes:
        user: 最终用户对象；工具内部做数据查询时必须用它过滤，不能信任参数里的
            任何身份字段。
        user_id: 最终用户主键。
        session_id: 会话主键。
        run_id: 运行主键。
        username: 用户名，供日志与提示词使用。
        is_superuser: 是否超级管理员。
        allowed_nodes: 当前用户可见的节点 UUID 列表；由门控层预计算，避免每个工具各算一遍。
        scope_node_uuids: 调用方声明的节点级收口（如 API Key / MCP 实例资源范围）。``None``
            表示未收口；空 tuple 表示无可访问节点。与 ``allowed_nodes`` 取交集，
            使工具的下游查询从一开始就带上范围。
        scope_group_ids: 调用方声明的集群级收口，语义同上。
        confirm_mode: 当前确认模式。
        has_two_factor: 用户是否已绑定二次验证。
        model: 本次运行使用的 pydantic_ai 模型对象。子代理委派需要它——子代理与
            父代理共用同一供应商配置，若由工具自己再解析会引入口径漂移。
        parent_profile: 父代理画像（`AgentProfile` 实例）。子代理继承它的用户、档位与可见
            节点；工具自身不再单独传身份字段。
    """

    user: object
    user_id: int
    session_id: int | None = None
    run_id: int | None = None
    username: str = ""
    is_superuser: bool = False
    allowed_nodes: tuple[str, ...] = ()
    scope_node_uuids: tuple[str, ...] | None = None
    scope_group_ids: tuple[str, ...] | None = None
    confirm_mode: str = "approve"
    has_two_factor: bool = False
    model: object = None
    parent_profile: object = None
    shared_workspace_id: int | None = None
    model_images: list[tuple[str, bytes]] = field(default_factory=list, repr=False, compare=False)
    skill_state: SkillRuntimeState = field(default_factory=SkillRuntimeState)
    #: 工具执行期间额外的审计上下文（如目标节点、目标集群）。
    audit_extra: dict[str, object] = field(default_factory=dict)


def tool_registry_key(module_id: str, name: str) -> str:
    """工具在全局注册表里的键。

    Args:
        module_id: 提供工具的模块标识。
        name: 工具名。

    Returns:
        str：全局唯一键 ``<module_id>:<name>``。
    """
    return f"{str(module_id)}:{str(name)}"


__all__ = [
    "ALWAYS_APPROVAL",
    "FULL_AUTO_APPROVAL",
    "RiskLevel",
    "ToolContext",
    "ToolOutcome",
    "ToolSpec",
    "tool_registry_key",
]
