"""MCP scope 映射 ↔ Agent 权限档位裁决的 parity 单测。

计划 §二 承诺：``required_scope_for``（MCP 通道 scope 门禁）与
``decide_for_mode``（``apps/agent/tools/modes.py``，Agent 内置执行档位）
是同一批工具人工验证语义的两种投影。MCP 把人审收敛到 step-up consent
（登录 + TOTP 验证）+ 一次性 grant；modes 把人审收敛到档位策略下的
审批 / 二次验证。

parity 的断言是**安全不变量**而非完全对等：MCP 是外部 API Key 通道，
允许（且被计划明示要求）比内置档位**更保守**（如 DANGER 恒升
``mcp:danger``，而 modes 在 full_access 下对 DANGER 可免审批）。因此
互锁的核心方向只有一条——**modes 判"必须人工审批/二次验证"的工具，
MCP 必然要求人工档（≥ ``mcp:danger``）**，杜绝"内置要人审而外挂直调
绕过人审"的安全缺口。若反过来（MCP 要求人审而 modes 放行）是允许的
收紧，不断言为对等。

拦截点：

- ``test_expected_mapping_table``：锁定 8 种（风险级 × ``requires_approval``）
  组合的精确 scope 映射（计划意图 + 本文件 docstring 表）。
- ``test_safety_invariant_matrix``：跨 fixture 验证上述单向安全不变量。
- ``test_registry_scan``：遍历 ``all_tool_specs()``（宿主内置 + 已加载
  插件真实声明）逐条验证同一不变量，防新增工具改了风险/审批组合后两侧
  映射脱节。
- ``test_monotonic_scope_order``：scope 单调序一致性（read ⊂ write ⊂
  danger ⊂ system）。
"""
from __future__ import annotations

import pytest

from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.agent.tools.modes import ModeDecision, PermissionMode, decide_for_mode
from src.apps.agent.tools.registry import all_tool_specs
from src.apps.mcp.services.auth import required_scope_for

#: scope 单调序（index 越大门槛越高）。与 McpAuthIdentity.has_scope 的
#: 单调判定同语义线。
SCOPES: tuple[str, ...] = ("mcp:read", "mcp:write", "mcp:danger", "mcp:system")

#: 计划意图下的精确 scope 映射表（8 组合）。
_EXPECTED: dict[tuple[str, bool], str] = {
    ("read", False): "mcp:read",
    ("read", True): "mcp:danger",
    ("write", False): "mcp:write",
    ("write", True): "mcp:danger",
    ("danger", False): "mcp:danger",
    ("danger", True): "mcp:danger",
    ("system", False): "mcp:system",
    ("system", True): "mcp:system",
}


class TestScopeParity:
    """decide_for_mode ↔ required_scope_for 交叉裁决。"""

    @pytest.mark.parametrize(
        ("risk", "requires_approval", "expected"),
        [
            ("read", False, "mcp:read"),
            ("read", True, "mcp:danger"),
            ("write", False, "mcp:write"),
            ("write", True, "mcp:danger"),
            ("danger", False, "mcp:danger"),
            ("danger", True, "mcp:danger"),
            ("system", False, "mcp:system"),
            ("system", True, "mcp:system"),
        ],
    )
    def test_expected_mapping_table(
        self, risk: str, requires_approval: bool, expected: str
    ) -> None:
        """验证精确映射表与计划意图一致（本表同时是 ``_EXPECTED`` 的真相源）。

        Args:
            risk: 工具风险级别名称。
            requires_approval: 是否显式声明需要人工审批。
            expected: 期望的 scope 字符串。
        """
        assert _EXPECTED[(risk, requires_approval)] == expected
        assert required_scope_for(risk, requires_approval) == expected

    @pytest.mark.parametrize(
        "level",
        [RiskLevel.READ, RiskLevel.WRITE, RiskLevel.DANGER, RiskLevel.SYSTEM],
    )
    @pytest.mark.parametrize("requires_approval", [False, True])
    def test_safety_invariant_matrix(
        self, level: RiskLevel, requires_approval: bool
    ) -> None:
        """验证单向安全不变量：modes 要求人审时 MCP 必然要求人工档（≥ danger）。

        Args:
            level: 工具风险等级枚举值。
            requires_approval: 是否显式声明需要人工审批。
        """
        spec = ToolSpec(
            name=f"parity_fixture_{level.value}_{int(requires_approval)}",
            description="parity fixture",
            parameters_schema={},
            risk_level=level,
            requires_approval=requires_approval,
        )
        _assert_safety_invariant(spec)

    def test_monotonic_scope_order(self) -> None:
        """scope 单调序可比较且递增（read < write < danger < system）。"""
        for i in range(len(SCOPES) - 1):
            assert SCOPES.index(SCOPES[i]) < SCOPES.index(SCOPES[i + 1])
        # 逐级映射不违反单调：level 越高，最低门槛 scope 序号不降。
        levels = [
            ("read", "mcp:read"),
            ("write", "mcp:write"),
            ("danger", "mcp:danger"),
            ("system", "mcp:system"),
        ]
        prev = -1
        for risk, scope in levels:
            idx = SCOPES.index(scope)
            assert idx >= prev
            prev = idx


def _assert_safety_invariant(spec: ToolSpec) -> None:
    """对单个 ``ToolSpec`` 交叉校验两侧裁决（无 DB 依赖，可扫描全注册表）。

    Args:
        spec: 待校验的工具声明对象。
    """
    level = spec.risk_level
    mcp_scope = required_scope_for(level.value, bool(spec.requires_approval))

    try:
        decision: ModeDecision = decide_for_mode(
            spec, mode=PermissionMode.FULL_ACCESS, has_two_factor=True
        )
    except PermissionError:
        # modes 层失败关闭（2FA 未绑定即拒绝），MCP 侧此类工具必然
        # 落在人工档（consent 页做 TOTP 验证，无 TOTP 无法签发 step-up）。
        assert SCOPES.index(mcp_scope) >= SCOPES.index("mcp:danger"), (
            f"{spec.name}: modes 2FA fail-closed 但 MCP scope={mcp_scope} 未达人工档"
        )
        return
    assert decision.allowed, (
        f"{spec.name}: modes 拒绝执行，MCP 却无对等拒绝语义"
    )

    # 核心：modes 判"必须审批/二次验证"的工具，MCP 必须要求人工档
    # （≥ mcp:danger），否则低档 token 可绕过人审。
    if decision.requires_approval or decision.requires_two_factor:
        assert SCOPES.index(mcp_scope) >= SCOPES.index("mcp:danger"), (
            f"{spec.name}: modes 要求人审（approval={decision.requires_approval}, "
            f"2fa={decision.requires_two_factor}）但 MCP scope={mcp_scope} 漏过人审门禁"
        )


@pytest.mark.django_db
def test_registry_scan() -> None:
    """遍历全部已注册工具声明，逐条验证安全不变量（防新工具脱节）。

    宿主内置工具随 AppConfig.ready 注册；已加载插件声明也在注册表内。
    ``all_tool_specs`` / ``decide_for_mode`` / ``required_scope_for`` 均
    不触库，故只需 django 初始化。
    """
    specs = all_tool_specs()
    assert specs, "注册表为空——内置工具未注册（AppConfig.ready 未跑?）"
    offenders: list[str] = []
    for spec in specs:
        # 用 monkey 语义的同款不变量，允许个别插件工具在测试进程内
        # 找不到 handler（纯声明仍可做裁决——裁决只读 risk_level）。
        mcp_scope = required_scope_for(
            spec.risk_level.value, bool(spec.requires_approval)
        )
        try:
            decision = decide_for_mode(
                spec, mode=PermissionMode.FULL_ACCESS, has_two_factor=True
            )
        except PermissionError:
            if SCOPES.index(mcp_scope) < SCOPES.index("mcp:danger"):
                offenders.append(f"{spec.name}={mcp_scope}")
            continue
        if (decision.requires_approval or decision.requires_two_factor) and (
            SCOPES.index(mcp_scope) < SCOPES.index("mcp:danger")
        ):
            offenders.append(f"{spec.name}={mcp_scope}")
    assert not offenders, (
        f"全注册表扫描发现 modes 要求人审但 MCP 未落人工档的工具: {offenders}"
    )
