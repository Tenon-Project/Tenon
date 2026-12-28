"""测试点依赖图：参数流自动推边 + 显式 depends、传递闭包与独立执行集扩展。

边规则
======

- **自动边（参数流）**：点 A 的 ``produces`` 与点 B 的 ``requires`` 有交集
  （A≠B）⇒ B 依赖 A——资源生产方与消费方由参数语义连接，无需人工维护；
- **显式边**：B 的 ``depends`` 点名 A（非参数流依赖，如降级操作→降级 UI
  页面断言：状态由运维动作制造，不流经参数）。

顺序契约：前置点必须**声明在先**（声明序 = 执行序，调度器不重排）。
该契约使「环」在构建期即被拒绝（环必然存在某条向后指边），无需独立环检测。

独立执行集（``expand_selection``）
==================================

``run --points b`` 只点名 b 时，前置链按以下规则自动并入：

- 显式 depends 边：前置**恒并入**（前置 op 制造环境状态，跳过则断言对象
  不存在）；
- 参数流边：前置的 produces 参数**当前不可解析**（环境里尚无该资源）时并入；
  资源已存在（探测/显式来源已提供）则前置链自然裁剪——不重复建资源。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

from src.acceptance.suites import Suite


@dataclass(frozen=True)
class DependencyGraph:
    """套件测试点依赖图（点 ID → 直接前置点 ID 元组）。"""

    suite_id: str
    order: tuple[str, ...]  # 声明序（执行序）
    edges: Mapping[str, tuple[str, ...]]

    def transitive_deps(self, point_id: str) -> frozenset[str]:
        """点的全部直接/间接前置（不含自身）。"""
        seen: set[str] = set()
        stack = list(self.edges.get(point_id, ()))
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(self.edges.get(current, ()))
        return frozenset(seen)

    def dependents_closure(self, point_id: str) -> frozenset[str]:
        """直接/间接依赖该点的所有点（不含自身；用于传递跳过）。"""
        out: set[str] = set()
        for candidate in self.order:
            if candidate != point_id and point_id in self.transitive_deps(candidate):
                out.add(candidate)
        return frozenset(out)


def build_graph(suite: Suite) -> DependencyGraph:
    """构建依赖图（方向校验在 :func:`src.acceptance.suites.validate_suite`
    已完成：前置声明在先、无未知引用；此处汇总边集）。"""
    index_of = {point.id: i for i, point in enumerate(suite.points)}
    edges: dict[str, list[str]] = {point.id: [] for point in suite.points}
    for point in suite.points:
        for dep in point.depends:
            edges[point.id].append(dep)
        for other in suite.points:
            if other is point:
                continue
            if set(other.produces) & set(point.requires) and \
                    index_of[other.id] < index_of[point.id]:
                edges[point.id].append(other.id)
    normalized = {name: tuple(dict.fromkeys(items)) for name, items in edges.items()}
    return DependencyGraph(suite.id, tuple(point.id for point in suite.points),
                           normalized)


def expand_selection(suite: Suite, wanted: Sequence[str],
                     resolvable: set[str]) -> tuple[str, ...]:
    """扩展独立执行集：显式点名 + 前置传递闭包（按声明序返回）。

    Args:
        wanted (Sequence[str]): 显式点名的点 ID（已校验为套件内已知点）。
        resolvable (set[str]): 当前环境可解析的参数名集合（值非空且不在 missing）；
            用于参数流前置裁剪。

    Raises:
        ValueError: 点名含未知 ID。
    """
    graph = build_graph(suite)
    unknown = [item for item in wanted if item not in set(graph.order)]
    if unknown:
        raise ValueError(f'未知测试点 ID：{", ".join(unknown)}'
                         f'（可用：{", ".join(graph.order)}）')
    selected: set[str] = set()
    stack: list[str] = list(wanted)
    while stack:
        current = stack.pop()
        if current in selected:
            continue
        selected.add(current)
        for dep in graph.edges.get(current, ()):
            if _skip_param_flow_dep(suite, current, dep, resolvable):
                continue
            stack.append(dep)
    order_index = {item: i for i, item in enumerate(graph.order)}
    return tuple(sorted(selected, key=lambda item: order_index[item]))


def _skip_param_flow_dep(suite: Suite, point_id: str, dep: str,
                         resolvable: set[str]) -> bool:
    """参数流前置在资源已可解析时裁剪；显式 depends 前置恒并入。"""
    if dep in _explicit_deps(suite, point_id):
        return False
    producer = _producer_params(suite, dep)
    return bool(producer) and set(producer) <= resolvable


def _explicit_deps(suite: Suite, point_id: str) -> tuple[str, ...]:
    """读取测试点显式声明的依赖列表。

    Args:
        suite: 所属套件。
        point_id: 测试点 ID。

    Returns:
        依赖的测试点 ID 元组；未找到时返回空元组。
    """
    for point in suite.points:
        if point.id == point_id:
            return point.depends
    return ()


def _producer_params(suite: Suite, point_id: str) -> tuple[str, ...]:
    """读取测试点声明的产出参数列表。

    Args:
        suite: 所属套件。
        point_id: 测试点 ID。

    Returns:
        产出参数名元组；未找到时返回空元组。
    """
    for point in suite.points:
        if point.id == point_id:
            return point.produces
    return ()
