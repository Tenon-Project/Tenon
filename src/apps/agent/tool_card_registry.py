"""工具卡的宿主注册表。

插件时代工具卡走 `plugin_api` 的组件下发 + `vue3-sfc-loader` 运行时编译，
有三个问题：
1. 卡片渲染依赖插件前端的 placement 白名单，漏一处就整体退化；
2. SFC 运行时编译不在 type-check 范围内，模板错误只在运行时暴露；
3. 卡片样式经 `:global()` 注入，容易污染页面（`vue3-sfc-loader` 会把
   `:global(X) Y` 的后半段丢掉，导致选择器命中全页）。

静态化的做法：各业务 app 在自己的 `tool_cards.py` 里用
`register_agent_tool_card()` 声明「工具名 → 卡片标识」，宿主聚合后经
`GET /api/agent/tool-cards` 下发给前端。前端用
`import.meta.glob` 建立卡片标识 → Vue 组件的映射，卡片是编译期资源。

注册表是**显式冻结**的（模块级 dict + 冻结视图），不做运行时反射扫描。
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping


#: 内容卡：绑工具或动作标识，参与主匹配。
CARD_KIND_CONTENT = "content"

#: 状态卡：只绑状态（审批中/协议未支持/网络错误），仅在内容卡未命中时兜底。
CARD_KIND_STATUS = "status"


@dataclass(frozen=True)
class ToolCardSpec:
    """一张工具卡的声明。

    Attributes
    ----------
    card_key:
        卡片标识，对应前端 `components/agent/toolCards/<card_key>.vue`。
    tool_names:
        适用的工具名；一个卡片可以覆盖多个工具（如所有节点类操作）。
    operation_ids:
        适用的 operation module 动作标识，优先级低于 `tool_names`。
    priority:
        匹配优先级；多个卡片都能匹配时取最大者。默认 0。
    label_key:
        卡片标题的 i18n key，由前端渲染。
    statuses:
        按工具状态匹配的卡片（如"审批中"、"协议未支持"、"网络错误"）。
        这类卡不绑具体工具，而是绑状态，用于工具处于特殊状态时的专用展示。
    """

    card_key: str
    tool_names: tuple[str, ...] = ()
    operation_ids: tuple[str, ...] = ()
    priority: int = 0
    label_key: str = ""
    statuses: tuple[str, ...] = ()

    @property
    def has_matcher(self) -> bool:
        """是否有任何匹配条件。"""
        return bool(self.tool_names or self.operation_ids or self.statuses)

    @property
    def kind(self) -> str:
        """卡片类型。

        前端按它决定匹配策略，不必靠「statuses 非空」之类的隐式约定推断：
        - `content`：绑工具或动作，是内容卡，参与主匹配
        - `status`：只绑状态，是兜底卡，仅在内容卡未命中时使用

        Returns
        -------
        str
            `content` 或 `status`。
        """
        if self.tool_names or self.operation_ids:
            return CARD_KIND_CONTENT
        return CARD_KIND_STATUS


_REGISTRY: dict[str, ToolCardSpec] = {}


def register_agent_tool_card(
    *,
    card_key: str,
    tool_names: tuple[str, ...] = (),
    operation_ids: tuple[str, ...] = (),
    priority: int = 0,
    label_key: str = "",
    statuses: tuple[str, ...] = (),
) -> ToolCardSpec:
    """登记一张工具卡。

    Parameters
    ----------
    card_key:
        卡片标识（前端文件名，不含扩展名）。
    tool_names:
        适用的工具名。
    operation_ids:
        适用的动作标识。
    priority:
        匹配优先级。
    label_key:
        标题 i18n key。
    statuses:
        按状态匹配（如"审批中"）。

    Returns
    -------
    ToolCardSpec
        登记后的声明。

    Raises
    ------
    ValueError
        既没有 tool_names、operation_ids 也没有 statuses 时抛出——这种卡片
        永远不会被匹配到，属于写错了。
    """
    spec = ToolCardSpec(
        card_key=str(card_key),
        tool_names=tuple(str(item) for item in tool_names),
        operation_ids=tuple(str(item) for item in operation_ids),
        priority=int(priority),
        label_key=str(label_key or ""),
        statuses=tuple(str(item) for item in statuses),
    )
    if not spec.has_matcher:
        raise ValueError(f"工具卡 {card_key} 必须声明工具名、动作标识或状态")
    _REGISTRY[spec.card_key] = spec
    return spec


def registered_tool_cards() -> MappingProxyType[str, ToolCardSpec]:
    """已登记的工具卡（只读视图）。

    Returns
    -------
    MappingProxyType[str, ToolCardSpec]
        卡片标识 → 声明。
    """
    return MappingProxyType(dict(_REGISTRY))


def describe_tool_cards() -> list[dict[str, object]]:
    """下发给前端的元数据。

    **不含文件路径**：卡片位置由前端的 glob 注册表决定。让后端指定路径
    等于允许后端把任意文件当组件加载。

    Returns
    -------
    list[dict[str, object]]
        每项含 `card_key` / `tool_names` / `operation_ids` / `priority` /
        `label_key`，按优先级倒序。
    """
    items = [
        {
            "card_key": spec.card_key,
            "kind": spec.kind,
            "tool_names": list(spec.tool_names),
            "operation_ids": list(spec.operation_ids),
            "statuses": list(spec.statuses),
            "priority": spec.priority,
            "label_key": spec.label_key,
        }
        for spec in _REGISTRY.values()
    ]
    return sorted(items, key=lambda item: (-int(item["priority"]), str(item["card_key"])))


def resolve_card_key(*, tool_name: str = "", operation_id: str = "") -> str:
    """按工具名或动作标识解析卡片标识。

    匹配顺序：先按 `tool_names` 精确匹配，再按 `operation_ids` 匹配；
    同类匹配里取 `priority` 最高者。

    `statuses` 型卡片（审批中、协议未支持、网络错误）不参与这里的解析：
    它们由前端按工具状态二次筛选，优先级低于内容卡。若这里也纳入，会导致
    "任意工具在 pending 状态都命中审批卡"，把内容卡覆盖掉。

    Parameters
    ----------
    tool_name:
        工具名。
    operation_id:
        动作标识。

    Returns
    -------
    str
        卡片标识；没有匹配时返回空串（前端退回通用卡片）。
    """
    candidates = _matching_candidates(tool_name=tool_name, operation_id=operation_id)
    if not candidates:
        return ""
    best = max(candidates, key=lambda spec: (spec.priority, spec.card_key))
    return best.card_key


def _matching_candidates(*, tool_name: str = "", operation_id: str = "") -> list[ToolCardSpec]:
    """按工具名/动作标识收集候选卡（不含 statuses 型）。

    Parameters
    ----------
    tool_name:
        工具名。
    operation_id:
        动作标识。

    Returns
    -------
    list[ToolCardSpec]
        候选卡片。
    """
    by_tool: list[ToolCardSpec] = []
    by_operation: list[ToolCardSpec] = []
    for spec in _REGISTRY.values():
        if tool_name and tool_name in spec.tool_names:
            by_tool.append(spec)
        elif operation_id and operation_id in spec.operation_ids:
            by_operation.append(spec)
    # 工具名匹配优先于动作标识匹配：前者是当前口径，后者只为兼容历史载荷。
    return by_tool or by_operation


def status_cards(statuses: tuple[str, ...] = ()) -> list[str]:
    """按状态解析可用的兜底卡。

    这类卡不绑具体工具，前端在内容卡都未命中、或工具处于特定状态时使用。

    Parameters
    ----------
    statuses:
        工具当前状态；空表示不按状态筛。

    Returns
    -------
    list[str]
        匹配的卡片标识，按优先级倒序。
    """
    matches = [
        spec for spec in _REGISTRY.values()
        if spec.statuses and (not statuses or set(spec.statuses) & set(statuses))
    ]
    matches.sort(key=lambda spec: (-spec.priority, spec.card_key))
    return [spec.card_key for spec in matches]


def clear_registry() -> None:
    """清空注册表（仅测试使用）。

    生产代码不需要它：注册表在 import 时填充，进程生命周期内不变。
    """
    _REGISTRY.clear()


def restore_registry(snapshot: Mapping[str, ToolCardSpec]) -> None:
    """把注册表还原到给定快照（仅测试使用）。

    与 `clear_registry` 配对：注册表是进程全局字典，测试里「清空 + 塞桩」
    之后不还原，会让字母序靠后的测试文件看到被篡改的卡片集合——典型表现是
    「单独跑全绿、组合跑失败」的顺序依赖。用快照还原把影响限制在单个用例内。

    Parameters
    ----------
    snapshot:
        由 `registered_tool_cards()` 取得的只读视图（或其 dict 副本）。
    """
    _REGISTRY.clear()
    _REGISTRY.update(snapshot)


__all__ = [
    "CARD_KIND_CONTENT",
    "CARD_KIND_STATUS",
    "ToolCardSpec",
    "clear_registry",
    "describe_tool_cards",
    "register_agent_tool_card",
    "registered_tool_cards",
    "resolve_card_key",
    "restore_registry",
    "status_cards",
]