"""子代理：独立角色、独立上下文、受限权限。

设计取自四个成熟 Agent 实现的共同收敛点，以及它们各自踩过的坑：

**1. 权限只能收紧，不能提升**（Codex `agent/role.rs`：`Roles may customize the
child or reduce its capabilities, but never replace the parent session's authority`）
子代理的角色改变的是**视角与提示词**，不是权限。审查者不能因为"它在审查"
就获得父代理没有的写权限。

**2. 子代理不能再创建子代理**（ZCode `subagent-compatibility.md`：子 runtime
"禁止继续递归创建 subagent"；Codex 用 `max_depth` 限深）
递归委派会指数级放大 token 消耗，而每一层都以为自己在"节约上下文"。

**3. 子代理不暴露向用户提问与 plan 工具**（ZCode 同一文档：子 runtime 不暴露
`EnterPlanMode`/`ExitPlanMode`，"subagent 没有可靠的用户审批恢复面；一旦子模型
进入 plan mode，ExitPlanMode 会请求用户确认并可能让父 turn 永久等待"）
父 turn 在等子代理返回；子代理若转头去等用户，两者互等就是死锁。

**4. 子代理默认**不继承父对话历史**（MiniMax `LocalTaskSchema`：`The child has no
parent conversation history. Provide a self-contained prompt`；Codex 用
`fork_turns` 显式控制，默认 all）
本实现取"显式可继承"：默认不继承（强制父代理写清任务），需要时用
`inherit_history=True`。理由是不继承能逼出清晰的任务描述——那正是子代理
最容易失败的地方。

角色是数据而不是代码：审查者要挑错、执行者要动手、调研者要广搜。硬编码
一种视角等于只有一种视角。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from src.apps.agent.models import SubagentStatus


@dataclass(frozen=True)
class SubagentRole:
    """一个子代理角色。

    Attributes
    ----------
    key:
        角色标识；写入 `AgentSubagent.role_key`。
    display_name:
        展示名。
    prompt:
        角色提示词。这是子代理与父代理**唯一的视角差异来源**——它改变子代理
        关注什么、如何判断，但不改变它能做什么。
    allowed_tool_categories:
        允许使用的工具分类；空表示不限。用于把"调研者"限制在只读分类。
    max_risk_level:
        允许的最高风险等级。子代理的风险上限**只能 ≤ 父代理**。
    description:
        给父代理看的说明：什么时候该派这个角色。
    """

    key: str
    display_name: str
    prompt: str
    allowed_tool_categories: tuple[str, ...] = ()
    max_risk_level: str = "read"
    description: str = ""


#: 内置角色。角色提示词刻意写"要挑错""要动手"这类视角差异，
#: 而不是重复通用指令——通用指令在父代理的提示词里已经有了。
BUILTIN_ROLES: dict[str, SubagentRole] = {
    "general": SubagentRole(
        key="general",
        display_name="通用执行",
        description="需要独立完成一件具体工作时使用。",
        prompt=(
            "你是一个独立执行单元，负责完成委派给你的具体任务。\n"
            "你有自己的上下文，看不到父代理的完整对话——任务描述就是你的全部输入。\n"
            "先确认任务边界：交付什么、涉及哪些对象、有哪些约束、完成标准是什么。\n"
            "做完后用简短的结构化结论汇报：做了什么、结果如何、有什么遗留。\n"
        ),
    ),
    "explore": SubagentRole(
        key="explore",
        display_name="调研勘察",
        description="需要广泛搜索代码/配置/文档、摸清现状时使用。只读。",
        allowed_tool_categories=("node", "monitor", "dev", "file", "planning"),
        max_risk_level="read",
        prompt=(
            "你负责**只读勘察**：查清现状并如实汇报。你不能修改任何东西。\n"
            "查得广一点：相关文件、配置、上下游依赖都要看，不要只查一个地方\n"
            "就下结论。\n"
            "汇报时区分「看到的」与「推断的」——推断要标注不确定。\n"
            "如果找不到某样东西，明确说找不到，不要用猜测填补。\n"
        ),
    ),
    "reviewer": SubagentRole(
        key="reviewer",
        display_name="审查复核",
        description="需要独立核对已做的工作是否真的达标时使用。只读。",
        allowed_tool_categories=("node", "monitor", "dev", "file", "planning"),
        max_risk_level="read",
        prompt=(
            "你负责**独立复核**别人做的工作。你的价值在于挑错，不在于确认。\n"
            "逐条核对原始要求与实际结果：要求说要做什么、实际做了什么、\n"
            "有没有漏项、有没有做了但没说的。\n"
            "发现问题时给出具体位置与复现方式，不要只说「可能有问题」。\n"
            "没发现问题也要说明你实际核对过哪些点——「没问题」不等于「没查」。\n"
        ),
    ),
    "executor": SubagentRole(
        key="executor",
        display_name="受控执行",
        description="需要按明确要求完成有实际变更的子任务时使用。",
        max_risk_level="write",
        prompt=(
            "你负责按明确指令执行变更。指令没有写清的地方**不要自行发挥**——\n"
            "停下来汇报「指令在这里不明确」，让父代理补充。\n"
            "按任务要求执行并核对结果，汇报交付内容、验证证据与未完成项。\n"
            "失败时报告脱敏后的错误与已生效部分，不盲目重复写入，也不要绕过权限或审批。\n"
        ),
    ),
}


def role_for(key: str) -> SubagentRole:
    """取角色定义。

    Parameters
    ----------
    key:
        角色标识。

    Returns
    -------
    SubagentRole
        对应的内置角色；未知名称抛出 ValueError。
    """
    value=str(key or "").strip()
    if value not in BUILTIN_ROLES:
        raise ValueError("未知的子智能体角色")
    return BUILTIN_ROLES[value]


#: 子代理一律禁止使用的工具。这些工具需要父 turn 的活跃等待面。
SUBAGENT_FORBIDDEN_TOOLS: frozenset[str] = frozenset({
    # 向用户提问会让父 turn 与子代理互等：父在等子返回，子在等用户回答。
    "ask_user",
    # 子代理不能创建/管理其他子代理：递归委派指数级放大消耗。
    "spawn_subagent",
    "list_subagent_profiles",
    "wait_subagent",
    "list_subagents",
    "interrupt_subagent",
    # 跨会话消息需要用户身份与审批面，子代理没有。
    "send_session_message",
    "read_session_context",
})


@dataclass(frozen=True)
class SubagentSpec:
    """一次委派的规格。

    Attributes
    ----------
    role_key:
        角色。
    task:
        委派任务。**必须自包含**：子代理看不到父对话，任务描述就是它的全部
        输入。
    inherit_history:
        是否继承父会话的历史消息。默认 False（见模块 docstring 第 4 条）。
    budget_tokens:
        token 上限；0 表示不限。
    metadata:
        附加信息。
    """

    role_key: str
    task: str
    inherit_history: bool = False
    budget_tokens: int = 0
    metadata: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """校验任务描述与元数据。

        Raises
        ------
        ValueError
            任务为空或过短、或 metadata 不可 JSON 序列化时抛出。

        Notes
        -----
        metadata 会写进 `AgentSubagent.metadata`（JSONField）。若父代理传入
        不可序列化的值（如异常对象），错误会在落库时才爆发并中断整次委派；
        在这里提前试探能把错误归到"参数不合法"，而不是半路失败。
        """
        task = str(self.task or "").strip()
        if len(task) < 16:
            raise ValueError(
                "委派任务描述过短：子代理看不到父对话，任务描述就是它的全部输入，"
                "请写清目标、范围、约束与完成标准"
            )
        try:
            import json

            # 刻意**不带** default=str：它会静默把任何对象转成字符串，
            # 让校验永远不触发。真正的序列化错误要在参数阶段暴露。
            json.dumps(dict(self.metadata), ensure_ascii=False)
        except (TypeError, ValueError) as error:
            raise ValueError(f"委派元数据不可序列化: {error}") from error


def allowed_tools_for(
    role: SubagentRole,
    *,
    parent_mode: str,
) -> tuple[str, ...]:
    """计算子代理可用的工具名。

    三重收紧：
    1. 排除 `SUBAGENT_FORBIDDEN_TOOLS`
    2. 按角色的 `max_risk_level` 收紧风险上限
    3. **不因为角色而放宽父代理的权限**——子代理最多只能和父代理一样宽

    Parameters
    ----------
    role:
        角色定义。
    parent_mode:
        父代理的权限档位。

    Returns
    -------
    tuple[str, ...]
        允许的工具名。
    """
    from src.apps.agent.tools.modes import policy_for
    from src.apps.agent.tools.registry import all_tool_specs

    risk_order = {"read": 0, "write": 1, "danger": 2, "system": 3}
    role_ceiling = risk_order.get(str(role.max_risk_level), 0)
    parent_policy = policy_for(parent_mode)
    # 父代理不能写时，子代理最多也只能读；父能写时，子按角色上限收紧。
    parent_ceiling = risk_order["write"] if parent_policy.allows_write else risk_order["read"]
    ceiling = min(role_ceiling, parent_ceiling)

    allowed: list[str] = []
    for spec in all_tool_specs():
        if spec.name in SUBAGENT_FORBIDDEN_TOOLS:
            continue
        if risk_order.get(str(spec.risk_level.value), 3) > ceiling:
            continue
        if role.allowed_tool_categories and spec.category not in role.allowed_tool_categories:
            continue
        allowed.append(spec.name)
    return tuple(allowed)


def subagent_status_transition(
    current: str,
    target: str,
    *,
    depth: int,
    max_depth: int,
) -> str:
    """校验子代理状态迁移与递归深度。

    Parameters
    ----------
    current:
        当前状态。
    target:
        目标状态。
    depth:
        该子代理所处的递归深度（父代理为 0 时子代理为 1）。
    max_depth:
        允许的最大深度。

    Returns
    -------
    str
        校验通过的目标状态。

    Raises
    ------
    ValueError
        状态迁移非法时抛出。
    PermissionError
        超过递归深度时抛出。
    """
    if depth > max_depth:
        raise PermissionError(
            f"子代理递归深度超过上限 {max_depth}：递归委派会指数级放大消耗"
        )
    if target not in SubagentStatus.ALL:
        raise ValueError(f"未知的子代理状态: {target}")
    if current in SubagentStatus.TERMINAL and target not in SubagentStatus.TERMINAL:
        raise ValueError(f"终态 {current} 不能回到 {target}")
    return target


__all__ = [
    "BUILTIN_ROLES",
    "SUBAGENT_FORBIDDEN_TOOLS",
    "SubagentRole",
    "SubagentSpec",
    "allowed_tools_for",
    "role_for",
    "subagent_status_transition",
]
