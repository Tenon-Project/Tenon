"""Agent 执行模型（权限档位）。

成熟 Agent 产品（Codex / Claude Code / Minimax Code）都收敛到同一套结构：
**几档权限，从"什么都不许"到"全部放行"，每档有明确的边界定义**。这套结构
解决的问题是：用户不想每次都点确认，但也不想让 Agent 无约束地改生产环境。

本模块定义四档：

| 档位 | 只读 | 读节点数据 | 写操作 | 系统级（重启/关机） |
|---|---|---|---|---|
| `read_only`（只读） | ✅ | ✅ | ❌ 拒绝 | ❌ 拒绝 |
| `plan`（计划） | ✅ | ✅ | ❌ 只出方案 | ❌ 只出方案 |
| `accept_edits`（自动执行） | ✅ | ✅ | ✅ 免审批 | ⚠️ 仍需审批+2FA |
| `full_access`（完全访问） | ✅ | ✅ | ✅ 免审批 | ⚠️ 仍需审批+2FA |

关键设计：**系统级操作在任何档位都不能免审批**。理由不是"保守"，而是
这类操作不可逆：重启生产节点、关机让节点离线到人工开机。用户开"完全
访问"是为了少点确认，不是为了允许不加验证地关机器。

与旧 `confirm_mode` 的关系：旧的三档（`approve` / `full-auto` / `yolo`）
语义含糊（`yolo` 曾是"尝试自动审批"），且没有"只读"和"计划"档。
新模型是它的超集，映射见 `from_legacy_confirm_mode`。
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping

from src.apps.agent.tools.base import RiskLevel, ToolSpec


class PermissionMode:
    """权限档位标识。

    Attributes
    ----------
    READ_ONLY:
        只读。只允许读操作，任何写与系统级操作直接拒绝。
        用于"看现状"的巡检场景。
    PLAN:
        计划模式。允许只读工具了解现状，但**不执行**任何写操作——
        输出方案让人决定。这是"变更前确认"的实现方式。
    ACCEPT_EDITS:
        自动执行编辑。写操作免审批（用户已通过选档位表达"我接受"），
        但系统级操作仍需审批 + 二次验证。
    FULL_ACCESS:
        完全访问。同上，但语义上表示用户明确接受所有**可撤销**操作。
        系统级操作依然要审批——它们不可撤销。
    """

    READ_ONLY = "read_only"
    PLAN = "plan"
    ACCEPT_EDITS = "accept_edits"
    FULL_ACCESS = "full_access"

    ALL = frozenset({READ_ONLY, PLAN, ACCEPT_EDITS, FULL_ACCESS})

    #: 允许执行写操作的档位。
    WRITE_ALLOWED = frozenset({ACCEPT_EDITS, FULL_ACCESS})

    #: 免审批的档位（仅对写操作；系统级始终要审批）。
    WRITE_AUTO_APPROVED = frozenset({ACCEPT_EDITS, FULL_ACCESS})


@dataclass(frozen=True)
class ModePolicy:
    """一个档位的执行策略。

    Attributes
    ----------
    mode:
        档位标识。
    allows_write:
        是否允许执行写操作（False 表示拒绝而非审批）。
    auto_approve_writes:
        写操作是否免审批。
    allows_system_operation:
        是否允许执行系统级操作。**所有档位都是 False**——系统级操作
        允许执行，但必须审批；这个字段表示"能否免审批执行"。
    requires_reason:
        是否要求调用方提供执行理由（写入审计）。
    """

    mode: str
    allows_write: bool
    auto_approve_writes: bool
    allows_system_operation: bool = False
    requires_reason: bool = False


#: 档位 → 策略。显式冻结表，不做运行时推断。
POLICIES: dict[str, ModePolicy] = {
    PermissionMode.READ_ONLY: ModePolicy(
        mode=PermissionMode.READ_ONLY,
        allows_write=False,
        auto_approve_writes=False,
    ),
    PermissionMode.PLAN: ModePolicy(
        mode=PermissionMode.PLAN,
        allows_write=False,
        auto_approve_writes=False,
    ),
    PermissionMode.ACCEPT_EDITS: ModePolicy(
        mode=PermissionMode.ACCEPT_EDITS,
        allows_write=True,
        auto_approve_writes=True,
    ),
    PermissionMode.FULL_ACCESS: ModePolicy(
        mode=PermissionMode.FULL_ACCESS,
        allows_write=True,
        auto_approve_writes=True,
    ),
}


def session_permission_mode(mode: str, metadata: Mapping[str, object] | None = None) -> str:
    """读取会话实际策略；历史执行会话沿用自动执行，未知值失败关闭。"""
    if mode == "plan":
        return PermissionMode.PLAN
    value = (metadata or {}).get("permission_mode")
    if value is None or value == PermissionMode.PLAN:
        return PermissionMode.ACCEPT_EDITS
    return value if isinstance(value, str) and value in PermissionMode.ALL else PermissionMode.READ_ONLY


def policy_for(mode: str) -> ModePolicy:
    """取档位策略。

    Parameters
    ----------
    mode:
        档位标识。

    Returns
    -------
    ModePolicy
        对应策略；未知档位按最保守的只读处理（失败关闭）。
    """
    return POLICIES.get(str(mode or "").strip(), POLICIES[PermissionMode.READ_ONLY])


def from_legacy_confirm_mode(confirm_mode: str) -> str:
    """把旧的 `confirm_mode` 映射到新档位。

    旧值：
    - `approve`：所有写操作都要审批 → 映射到 `plan`（最接近的"每步确认"）
    - `full-auto`：写操作免审批、危险操作要审批 → `accept_edits`
    - `yolo`：语义含糊（曾是"尝试自动审批"），按 `accept_edits` 处理，
      不映射到 `full_access`——旧值不该被解读成"用户授权了一切"

    Parameters
    ----------
    confirm_mode:
        旧值。

    Returns
    -------
    str
        新档位。
    """
    mapping = {
        "approve": PermissionMode.PLAN,
        "full-auto": PermissionMode.ACCEPT_EDITS,
        "yolo": PermissionMode.ACCEPT_EDITS,
    }
    return mapping.get(str(confirm_mode or "").strip(), PermissionMode.PLAN)


@dataclass(frozen=True)
class ModeDecision:
    """一次"这个工具在该档位下能否执行"的判定。

    Attributes
    ----------
    allowed:
        是否允许执行（False 表示直接拒绝，不进审批）。
    requires_approval:
        允许执行但需要审批。
    requires_two_factor:
        是否需要二次验证。
    reason:
        判定理由，写入审计与前端提示。
    """

    allowed: bool
    requires_approval: bool
    requires_two_factor: bool
    reason: str = ""


def decide_for_mode(
    spec: ToolSpec,
    *,
    mode: str,
    has_two_factor: bool,
) -> ModeDecision:
    """按权限档位判定工具能否执行。

    判定顺序：**先看是否允许，再看是否需要审批**。反序会让"不允许"的
    操作先弹审批框，用户批准后才被告知不能做。

    Parameters
    ----------
    spec:
        工具声明。
    mode:
        权限档位。
    has_two_factor:
        用户是否已绑定二次验证。

    Returns
    -------
    ModeDecision
        判定结果。

    Raises
    ------
    PermissionError
        系统级操作但用户未绑定二次验证时抛出——失败关闭。
    """
    policy = policy_for(mode)
    level = spec.risk_level
    # 声明层面的强制审批与风险等级取并集：插件/业务可以要求"即使档位允许
    # 也必须人工确认"，这个要求不能被档位策略覆盖掉。
    forced_approval = bool(spec.requires_approval)
    forced_two_factor = bool(spec.requires_two_factor)

    if level is RiskLevel.READ and not forced_approval:
        return ModeDecision(
            allowed=True,
            requires_approval=False,
            requires_two_factor=False,
            reason="只读操作",
        )

    if level is RiskLevel.SYSTEM:
        # 系统级：任何档位都必须审批 + 二次验证。
        if not has_two_factor:
            raise PermissionError(
                f"操作 {spec.name} 属于系统级操作，需要先绑定二次验证（TOTP）"
            )
        return ModeDecision(
            allowed=True,
            requires_approval=True,
            requires_two_factor=True,
            reason="系统级操作在任何档位都必须审批并验证二次验证",
        )

    # 写操作：取决于档位。
    if not policy.allows_write:
        return ModeDecision(
            allowed=False,
            requires_approval=False,
            requires_two_factor=False,
            reason=f"当前档位 {mode} 不允许执行写操作",
        )

    if forced_two_factor and not has_two_factor:
        raise PermissionError(
            f"操作 {spec.name} 要求二次验证，请先绑定 TOTP",
        )

    if policy.auto_approve_writes and not forced_approval:
        return ModeDecision(
            allowed=True,
            requires_approval=False,
            requires_two_factor=False,
            reason=f"档位 {mode} 下写操作免审批",
        )

    # 走到这里有两种情况：档位要求审批，或工具自身声明必须审批。
    return ModeDecision(
        allowed=True,
        requires_approval=True,
        requires_two_factor=forced_two_factor,
        reason=(
            "该工具声明必须审批"
            if forced_approval and policy.auto_approve_writes
            else f"档位 {mode} 下写操作需审批"
        ),
    )


@dataclass(frozen=True)
class KeyResourceScope:
    """API Key / MCP 实例的资源范围收口。

    属性为空集表示该维度未收口；三个维度全空时 :attr:`restricted` 为 False，
    调用方按“不限制”处理。非空时下游查询、结果过滤与工具选择都必须按它
    收口，不允许退化成“只要工具没有显式目标就放行全部”。

    Attributes
    ----------
    node_uuids:
        允许的节点 UUID。
    group_ids:
        允许的节点组 ID。
    tag_ids:
        允许的节点标签 ID。
    """

    node_uuids: frozenset[str] = frozenset()
    group_ids: frozenset[str] = frozenset()
    tag_ids: frozenset[str] = frozenset()

    @property
    def restricted(self) -> bool:
        """是否声明了任一维度的资源限制。"""
        return bool(self.node_uuids or self.group_ids or self.tag_ids)


def resolve_key_resource_scope(
    restrictions: Mapping[str, object] | None,
) -> KeyResourceScope:
    """把仓库行的 ``scope_restrictions`` 归一为不可变的资源范围。

    Parameters
    ----------
    restrictions:
        API Key / MCP 实例声明的资源范围字典；非 Mapping 或空值视为未限制。

    Returns
    -------
    KeyResourceScope
        规范化后的范围；所有维度均为空表示未限制。
    """

    raw = restrictions if isinstance(restrictions, Mapping) else {}

    def _values(key: str) -> frozenset[str]:
        """把某个维度的列表值规整成非空字符串集合。"""
        items = raw.get(key) or ()
        if isinstance(items, (str, bytes)) or not isinstance(items, (list, tuple, set, frozenset)):
            return frozenset()
        return frozenset(str(item).strip() for item in items if str(item or "").strip())

    return KeyResourceScope(
        node_uuids=_values("node_uuids"),
        group_ids=_values("group_ids"),
        tag_ids=_values("tag_ids"),
    )


def _node_matches_api_key_restrictions(
    node_uuid: str,
    allowed_nodes: set[str],
    allowed_groups: set[str],
    allowed_tags: set[str],
) -> bool:
    """判断节点是否落在 API Key 声明的资源范围内。

    三个维度任一命中即放行：节点直接命中、静态或动态归属命中集群、命中标签。
    集群维度同时查静态成员表与动态解析表——只查静态表会让规则集群下的节点
    被误判为越权。

    Args:
        node_uuid: 待判定的节点标识。
        allowed_nodes: 允许的节点标识集合。
        allowed_groups: 允许的节点组标识集合。
        allowed_tags: 允许的节点标签标识集合。

    Returns:
        bool: 命中任一维度返回 True；全部未命中返回 False。
    """
    if node_uuid in allowed_nodes:
        return True
    if allowed_groups:
        from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution

        static_gids = {
            str(g)
            for g in NodeGroupMembership.objects.filter(node_id=node_uuid).values_list("group_id", flat=True)
        }
        if static_gids & allowed_groups:
            return True
        dynamic_gids = {
            str(g)
            for g in NodeGroupResolution.objects.filter(node_id=node_uuid).values_list("group_id", flat=True)
        }
        if dynamic_gids & allowed_groups:
            return True
    if allowed_tags:
        from src.apps.node_manager.models import Node

        node_tag_ids = {
            str(tid)
            for tid in Node.objects.filter(uuid=node_uuid, tags__isnull=False).values_list("tags__id", flat=True)
            if tid is not None
        }
        if node_tag_ids & allowed_tags:
            return True
    return False


def check_tool_resource_permission(
    spec: ToolSpec,
    args: Mapping[str, object] | None,
    user,
    *,
    api_key_scope_restrictions: Mapping[str, object] | None = None,
    key_scope: KeyResourceScope | None = None,
) -> tuple[bool, str]:
    """校验 LLM 工具（内置 + 插件注册 + MCP）对目标节点/集群的资源级权限。

    取 主体用户 ResourceAuthzService 权限 ∩ ApiKey.scope_restrictions 的最小交集，
    防止 LLM 幻觉或提示词注入传入无权节点/集群 ID。

    Parameters
    ----------
    spec:
        工具声明。
    args:
        工具参数。
    user:
        最终用户对象。
    api_key_scope_restrictions:
        API Key / MCP 实例声明的资源范围原始字典。
    key_scope:
        已经解析好的资源范围；传入时不再重算 ``api_key_scope_restrictions``。

    Returns
    -------
    tuple[bool, str]
        是否放行与拒绝原因。
    """
    from src.apps.core.authz.resource import default_resource_authz_service

    tool_args = args or {}
    declared_scope = str(spec.resource_scope or "").strip()
    declared_param = str(spec.resource_param or "").strip()

    resolved_scope = key_scope or resolve_key_resource_scope(api_key_scope_restrictions)
    allowed_nodes = set(resolved_scope.node_uuids)
    allowed_groups = set(resolved_scope.group_ids)
    allowed_tags = set(resolved_scope.tag_ids)
    has_restrictions = resolved_scope.restricted

    required_perm = str(spec.required_permission or "").strip()

    # 1. 批量 node_uuids 参数校验（逐个校验用户权限与 API Key 白名单）
    raw_batch = tool_args.get("node_uuids")
    if isinstance(raw_batch, (list, tuple)) and raw_batch:
        node_perm = required_perm or "node.view"
        for item in raw_batch:
            target_str = str(item or "").strip()
            if not target_str:
                return False, "批量节点参数包含空值"
            if has_restrictions and not _node_matches_api_key_restrictions(
                target_str, allowed_nodes, allowed_groups, allowed_tags
            ):
                return False, f"API Key 资源范围限制拒绝访问节点 {target_str}"
            if not default_resource_authz_service.can_node(user, target_str, node_perm):
                return False, f"无权对节点 {target_str} 执行 {node_perm}"

    # 2. 解析单资源目标（声明式优先，未声明时回退标准参数名推断）
    scope = declared_scope
    param = declared_param
    if not scope:
        if "node_uuid" in tool_args and tool_args.get("node_uuid") is not None:
            scope = "node"
            param = "node_uuid"
        elif "group_id" in tool_args and tool_args.get("group_id") is not None:
            scope = "node_group"
            param = "group_id"

    if not scope:
        return True, ""

    param_name = param or ("node_uuid" if scope == "node" else "group_id")
    target_val = tool_args.get(param_name)
    if target_val is None or str(target_val).strip() == "":
        # 显式声明了 resource_scope 但未传目标参数时必须 fail-closed
        if declared_scope:
            return False, f"缺少目标资源参数: {param_name}"
        return True, ""
    target_str = str(target_val).strip()

    # 3. API Key / MCP 资源作用域白名单交集校验（跨类型同样 fail-closed）
    if has_restrictions:
        if scope == "node":
            if not _node_matches_api_key_restrictions(
                target_str, allowed_nodes, allowed_groups, allowed_tags
            ):
                return False, f"API Key 资源范围限制拒绝访问节点 {target_str}"
        elif scope == "node_group":
            if target_str not in allowed_groups:
                return False, f"API Key 资源范围限制拒绝访问集群 {target_str}"

    # 4. 主体用户 ResourceAuthzService 权威校验
    if scope == "node":
        perm = required_perm or "node.view"
        if not default_resource_authz_service.can_node(user, target_str, perm):
            return False, f"无权对节点 {target_str} 执行 {perm}"
    elif scope == "node_group":
        perm = required_perm or "cluster.group.read"
        if not default_resource_authz_service.can_group(user, target_str, perm):
            return False, f"无权对集群 {target_str} 执行 {perm}"

    return True, ""


__all__ = [
    "KeyResourceScope",
    "ModeDecision",
    "ModePolicy",
    "POLICIES",
    "PermissionMode",
    "check_tool_resource_permission",
    "decide_for_mode",
    "from_legacy_confirm_mode",
    "policy_for",
    "resolve_key_resource_scope",
]
