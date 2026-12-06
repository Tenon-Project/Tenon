"""工具注册表。

按域注册（`apps/agent/tools/node.py`、`tools/dev/`、`tools/cluster.py` …），
各域只声明自己的工具，聚合由本模块完成。

为什么不走运行时反射扫描：项目明确禁止用属性扫描做注册（`hasattr(func,
"_action")`、`getattr(self, handler_name)`）。这里用显式的
`register_tool_specs(module_id, specs)` 调用，注册表在 import 完成后冻结。
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from threading import RLock
from typing import Iterable, Mapping

from src.apps.agent.tools.base import RiskLevel, ToolSpec, tool_registry_key


@dataclass(frozen=True)
class RegisteredTool:
    """注册后的工具：声明 + 提供方。

    Attributes
    ----------
    module_id:
        提供工具的模块（如 `host.node`）。
    spec:
        工具声明。
    """

    module_id: str
    spec: ToolSpec

    @property
    def key(self) -> str:
        """全局注册键。"""
        return tool_registry_key(self.module_id, self.spec.name)


_TOOLS: dict[str, RegisteredTool] = {}
_REGISTRY_LOCK = RLock()


def register_tool_specs(module_id: str, specs: Iterable[ToolSpec]) -> tuple[RegisteredTool, ...]:
    """注册一组工具。

    Parameters
    ----------
    module_id:
        模块标识；用于命名空间隔离与审计归属。
    specs:
        工具声明。

    Returns
    -------
    tuple[RegisteredTool, ...]
        注册后的条目。

    Raises
    ------
    ValueError
        工具名为空、或同模块内重名时抛出。
    """
    with _REGISTRY_LOCK:
        return _register_tool_specs(module_id, tuple(specs))


def _register_tool_specs(module_id: str, specs: tuple[ToolSpec, ...]) -> tuple[RegisteredTool, ...]:
    """在写锁内验证整批声明后发布新快照。"""
    global _TOOLS
    registered: list[RegisteredTool] = []
    names={entry.spec.name for entry in _TOOLS.values()}
    for spec in specs:
        if not spec.name:
            raise ValueError(f"模块 {module_id} 声明了无名工具")
        entry = RegisteredTool(module_id=str(module_id), spec=spec)
        if entry.key in _TOOLS:
            raise ValueError(f"工具重复注册: {entry.key}")
        if spec.name in names:
            raise ValueError(f"工具名称必须全局唯一: {spec.name}")
        names.add(spec.name)
        registered.append(entry)
    _TOOLS = {**_TOOLS, **{entry.key: entry for entry in registered}}
    return tuple(registered)


def replace_tool_namespace(namespace: str, modules: Mapping[str, tuple[ToolSpec, ...]]) -> int:
    """原子替换动态提供方的整份目录，校验失败保留原快照。"""
    global _TOOLS
    prefix = namespace + ":"
    with _REGISTRY_LOCK:
        replacement = {key: entry for key, entry in _TOOLS.items() if not entry.module_id.startswith(prefix)}
        names = {entry.spec.name for entry in replacement.values()}
        count = 0
        for module_id, specs in modules.items():
            if not module_id.startswith(prefix):
                raise ValueError("工具模块不属于指定命名空间")
            for spec in specs:
                if not spec.name or spec.name in names:
                    raise ValueError(f"工具名称必须全局唯一: {spec.name}")
                names.add(spec.name)
                entry = RegisteredTool(module_id=module_id, spec=spec)
                replacement[entry.key] = entry
                count += 1
        _TOOLS = replacement
        return count


def registered_tools() -> MappingProxyType[str, RegisteredTool]:
    """全部已注册工具（只读视图）。"""
    return MappingProxyType(dict(_TOOLS))


def unregister_tool_specs(
    module_id: str,
    *,
    only_names: tuple[str, ...] = (),
) -> int:
    """移除某个模块注册的工具。

    插件卸载时必须调用：注册表是模块级字典，不清理会留下指向已卸载插件
    的 handler，一经调用就报「Hook 不存在」。宿主内置工具不应走这条路径，
    因此调用方（`tools/plugin_tools.py`）只对 `plugin.*` 命名空间使用它。

    Parameters
    ----------
    module_id:
        模块标识（与注册时一致）。
    only_names:
        只移除这些工具名；为空表示移除该模块的全部工具。重新注册单个工具
        （例如插件升级提高了风险等级）时用它做定点替换。

    Returns
    -------
    int
        实际移除的工具数。
    """
    global _TOOLS
    targets = tuple(str(name) for name in only_names)
    with _REGISTRY_LOCK:
        remaining = {key: entry for key, entry in _TOOLS.items() if not (
            entry.module_id == module_id and (not targets or entry.spec.name in targets)
        )}
        count = len(_TOOLS) - len(remaining)
        _TOOLS = remaining
        return count


def all_tool_specs() -> tuple[ToolSpec, ...]:
    """全部工具声明。"""
    return tuple(entry.spec for entry in _TOOLS.values())


def find_tool(name: str) -> RegisteredTool | None:
    """按工具名查找。

    工具名在跨模块间也应当唯一（LLM 只看到 name，不带命名空间），因此这里
    不是按 `<module>:<name>` 查，而是线性比对所有条目的 `spec.name`。

    Parameters
    ----------
    name:
        工具名。

    Returns
    -------
    RegisteredTool | None
        找到的条目；不存在时 None。
    """
    for entry in _TOOLS.values():
        if entry.spec.name == str(name):
            return entry
    return None


def tools_by_category() -> dict[str, tuple[ToolSpec, ...]]:
    """按业务分类分组，供前端工具清单展示。"""
    grouped: dict[str, list[ToolSpec]] = {}
    for entry in _TOOLS.values():
        grouped.setdefault(entry.spec.category, []).append(entry.spec)
    return {category: tuple(specs) for category, specs in grouped.items()}


def read_only_tool_names() -> tuple[str, ...]:
    """只读工具名清单（计划模式用）。"""
    return tuple(
        entry.spec.name
        for entry in _TOOLS.values()
        if entry.spec.risk_level is RiskLevel.READ
    )


def clear_registry() -> None:
    """清空注册表（仅测试使用）。"""
    global _TOOLS
    with _REGISTRY_LOCK:
        _TOOLS = {}


def restore_registry(snapshot: Mapping[str, RegisteredTool]) -> None:
    """把注册表还原到给定快照（仅测试使用）。

    与 `clear_registry` 配对：注册表是进程全局字典，测试里"清空 + 塞桩"
    之后不还原，会让后续测试文件看到被篡改的工具集合——典型表现是
    「单独跑全绿、组合跑失败」的顺序依赖。用快照还原把影响限制在单个
    用例内。

    Parameters
    ----------
    snapshot:
        由 `registered_tools()` 取得（或保留的 `dict` 副本）。
    """
    global _TOOLS
    with _REGISTRY_LOCK:
        _TOOLS = dict(snapshot)


__all__ = [
    "RegisteredTool",
    "all_tool_specs",
    "clear_registry",
    "find_tool",
    "read_only_tool_names",
    "register_tool_specs",
    "replace_tool_namespace",
    "registered_tools",
    "restore_registry",
    "tools_by_category",
]
