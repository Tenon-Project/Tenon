"""退役插件的通用声明式契约：发现、校验与升级清理。

宿主不内建任何具体插件 ID 或领域前缀：一个插件可以在自己的 ``plugin.yaml``
中声明它接替了哪些已退役插件的历史数据与身份，宿主按该声明执行一次性、
幂等的升级清理：

.. code-block:: yaml

    retired_plugin_contracts:
      - retired_plugin_ids: [some-retired-plugin]
        legacy_table_prefixes:
          - old: plugin_some_retired_
            new: plugin_current_
        permission_node_prefix_rewrites:
          - old: plugin.some-retired-plugin.
            new: plugin.current-plugin.
        guard_kind_prefix_rewrites:
          - old: plugin:some-retired-plugin/
            new: plugin:current-plugin/

清理步骤（全部幂等，可随每次启动执行）：

1. 旧表数据按前缀映射搬入新表，成功后删除旧表（仅当目标表存在）；
2. 权限节点（用户直授 + 权限组）按前缀改写，撞唯一约束时删除旧行；
3. Guard 记录的 ``kind_id`` 前缀改写；
4. 退役插件登记的 Agent 工具模块行删除（接替插件启用后会重新注册）；
5. 删除退役插件行与按插件名索引的生命周期/开发任务记录。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from django.db import connection
from django.db.models import Q

from src.util.logger import Log


RETIRED_CONTRACTS_KEY = "retired_plugin_contracts"
_MAX_CONTRACTS = 16
_MAX_RETIRED_IDS = 32
_MAX_REWRITES = 64
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-:/]{0,159}$")


@dataclass(frozen=True)
class RetiredPluginContract:
    """一个接替声明：退役插件集合与其历史数据/身份的前缀映射。"""

    retired_plugin_ids: tuple[str, ...]
    legacy_table_prefixes: tuple[tuple[str, str], ...]
    permission_node_prefix_rewrites: tuple[tuple[str, str], ...]
    guard_kind_prefix_rewrites: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class RetiredPluginCleanupResult:
    """一次清理的统计（重复执行时各计数为 0）。"""

    scheduler_tables_migrated: int
    scheduler_tables_dropped: int
    permission_nodes_rewritten: int
    guard_kind_rows_rewritten: int
    agent_tool_modules_removed: int
    plugin_rows_removed: int
    lifecycle_rows_removed: int

    def is_empty(self) -> bool:
        """是否完全没有发生任何改动。"""
        return not any(
            (
                self.scheduler_tables_migrated,
                self.scheduler_tables_dropped,
                self.permission_nodes_rewritten,
                self.guard_kind_rows_rewritten,
                self.agent_tool_modules_removed,
                self.plugin_rows_removed,
                self.lifecycle_rows_removed,
            )
        )


def _checked_identifier(value: object, *, field: str) -> str:
    text = str(value or "").strip()
    if not text or not _IDENTIFIER_PATTERN.match(text):
        raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 {field} 非法: {value!r}")
    return text


def _checked_rewrites(value: object, *, field: str) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > _MAX_REWRITES:
        raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 {field} 必须是列表且不超过 {_MAX_REWRITES} 项")
    rewrites: list[tuple[str, str]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"old", "new"}:
            raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 {field} 条目必须只含 old/new")
        rewrites.append((
            _checked_identifier(item["old"], field=f"{field}.old"),
            _checked_identifier(item["new"], field=f"{field}.new"),
        ))
    return tuple(rewrites)


def normalize_retired_contracts(manifest: object) -> tuple[RetiredPluginContract, ...]:
    """校验并规范化清单中的退役接替声明。

    Args:
        manifest: 插件清单映射。

    Returns:
        冻结的接替声明元组；未声明时返回空元组。

    Raises:
        ValueError: 声明结构或取值非法。
    """
    if not isinstance(manifest, dict):
        return ()
    raw = manifest.get(RETIRED_CONTRACTS_KEY)
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > _MAX_CONTRACTS:
        raise ValueError(f"{RETIRED_CONTRACTS_KEY} 必须是列表且不超过 {_MAX_CONTRACTS} 项")
    contracts: list[RetiredPluginContract] = []
    for entry in raw:
        allowed = {
            "retired_plugin_ids",
            "legacy_table_prefixes",
            "permission_node_prefix_rewrites",
            "guard_kind_prefix_rewrites",
        }
        if not isinstance(entry, dict) or set(entry) - allowed:
            raise ValueError(f"{RETIRED_CONTRACTS_KEY} 条目包含未知字段")
        retired_ids_raw = entry.get("retired_plugin_ids")
        if (
            not isinstance(retired_ids_raw, list)
            or not retired_ids_raw
            or len(retired_ids_raw) > _MAX_RETIRED_IDS
        ):
            raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 retired_plugin_ids 必须是非空列表")
        retired_ids = tuple(
            _checked_identifier(item, field="retired_plugin_ids")
            for item in retired_ids_raw
        )
        contracts.append(RetiredPluginContract(
            retired_plugin_ids=retired_ids,
            legacy_table_prefixes=_checked_rewrites(
                entry.get("legacy_table_prefixes"), field="legacy_table_prefixes",
            ),
            permission_node_prefix_rewrites=_checked_rewrites(
                entry.get("permission_node_prefix_rewrites"),
                field="permission_node_prefix_rewrites",
            ),
            guard_kind_prefix_rewrites=_checked_rewrites(
                entry.get("guard_kind_prefix_rewrites"),
                field="guard_kind_prefix_rewrites",
            ),
        ))
    return tuple(contracts)


def discover_retired_contracts() -> tuple[RetiredPluginContract, ...]:
    """扫描内置与外置插件根的全部清单，汇总退役接替声明。"""
    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.manager import plugin_manager

    loader = PluginLoader()
    roots: list[str] = []
    try:
        roots.extend(plugin_manager.get_builtin_plugins_dirs())
    except Exception as exc:  # pragma: no cover - 配置缺失时退化为外置根
        Log.warning(f"读取内置插件根失败: {exc}")
    try:
        roots.append(plugin_manager.get_plugins_dir())
    except Exception as exc:  # pragma: no cover
        Log.warning(f"读取外置插件根失败: {exc}")

    contracts: list[RetiredPluginContract] = []
    seen_dirs: set[Path] = set()
    for root in roots:
        for plugin_dir in loader.discover_plugin_dirs(root):
            path = Path(plugin_dir).resolve()
            if path in seen_dirs:
                continue
            seen_dirs.add(path)
            try:
                manifest = loader.load_manifest(str(path))
            except Exception as exc:
                Log.warning(f"退役接替声明扫描跳过 {path}: {exc}")
                continue
            contracts.extend(normalize_retired_contracts(manifest))
    return tuple(contracts)


def _collect_legacy_table_prefixes(
    contracts: tuple[RetiredPluginContract, ...],
) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for contract in contracts:
        pairs.extend(contract.legacy_table_prefixes)
    return tuple(dict.fromkeys(pairs))


def _collect_permission_prefixes(
    contracts: tuple[RetiredPluginContract, ...],
) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for contract in contracts:
        pairs.extend(contract.permission_node_prefix_rewrites)
    return tuple(dict.fromkeys(pairs))


def _collect_guard_kind_prefixes(
    contracts: tuple[RetiredPluginContract, ...],
) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for contract in contracts:
        pairs.extend(contract.guard_kind_prefix_rewrites)
    return tuple(dict.fromkeys(pairs))


def _collect_retired_ids(contracts: tuple[RetiredPluginContract, ...]) -> tuple[str, ...]:
    ids: list[str] = []
    for contract in contracts:
        ids.extend(contract.retired_plugin_ids)
    return tuple(dict.fromkeys(ids))


def migrate_legacy_tables(
    contracts: tuple[RetiredPluginContract, ...],
) -> tuple[int, int]:
    """按前缀映射把旧表数据搬入新表并删除旧表。

    Returns:
        ``(复制表数, 删除表数)``。
    """
    prefix_pairs = _collect_legacy_table_prefixes(contracts)
    if not prefix_pairs:
        return 0, 0
    with connection.cursor() as cursor:
        tables = set(connection.introspection.table_names(cursor))
        migrated = 0
        dropped = 0
        for legacy_prefix, target_prefix in prefix_pairs:
            for legacy in sorted(table for table in tables if table.startswith(legacy_prefix)):
                target = target_prefix + legacy[len(legacy_prefix):]
                if target not in tables:
                    Log.warning(f"退役插件清理：目标表 {target} 不存在，暂不迁移 {legacy}")
                    continue
                quoted_legacy = connection.ops.quote_name(legacy)
                quoted_target = connection.ops.quote_name(target)
                cursor.execute(f"SELECT COUNT(*) FROM {quoted_target}")
                if int(cursor.fetchone()[0] or 0) == 0:
                    legacy_columns = [
                        column.name
                        for column in connection.introspection.get_table_description(cursor, legacy)
                    ]
                    target_columns = {
                        column.name
                        for column in connection.introspection.get_table_description(cursor, target)
                    }
                    shared = [name for name in legacy_columns if name in target_columns]
                    if shared:
                        column_sql = ", ".join(connection.ops.quote_name(name) for name in shared)
                        cursor.execute(
                            f"INSERT INTO {quoted_target} ({column_sql}) "
                            f"SELECT {column_sql} FROM {quoted_legacy}"
                        )
                        migrated += 1
                cursor.execute(f"DROP TABLE {quoted_legacy}")
                dropped += 1
        return migrated, dropped


def _mapped(prefixes: tuple[tuple[str, str], ...], value: str) -> str:
    for old_prefix, new_prefix in prefixes:
        if value.startswith(old_prefix):
            return new_prefix + value[len(old_prefix):]
    return value


def remap_permission_nodes(contracts: tuple[RetiredPluginContract, ...]) -> int:
    """把用户直授与权限组上的退役插件权限节点改写到接替插件前缀码。"""
    from src.apps.permission_manager.models import GroupPermissionNode, UserPermissionNode

    prefixes = _collect_permission_prefixes(contracts)
    if not prefixes:
        return 0
    node_query = Q()
    for old_prefix, _new_prefix in prefixes:
        node_query |= Q(node__startswith=old_prefix)

    def _apply(row, model, lookup: dict[str, object]) -> None:
        new_node = _mapped(prefixes, row.node)
        if model.objects.filter(**lookup, node=new_node).exists():
            row.delete()
        else:
            row.node = new_node
            row.save(update_fields=["node"])

    group_rewritten = 0
    for group_row in GroupPermissionNode.objects.filter(node_query).iterator():
        _apply(
            group_row,
            GroupPermissionNode,
            {"group": group_row.group, "context_hash": group_row.context_hash},
        )
        group_rewritten += 1

    user_rewritten = 0
    for user_row in UserPermissionNode.objects.filter(node_query).iterator():
        _apply(
            user_row,
            UserPermissionNode,
            {"user": user_row.user, "context_hash": user_row.context_hash},
        )
        user_rewritten += 1

    return group_rewritten + user_rewritten


def rewrite_guard_kind_ids(contracts: tuple[RetiredPluginContract, ...]) -> int:
    """改写 Guard 记录中的退役插件 kind 前缀。"""
    from src.apps.core.guard.models import (
        GuardConfirmation,
        GuardDecisionLog,
        GuardGrant,
        GuardOutbox,
        GuardPolicyOverride,
        GuardRequest,
    )

    prefixes = _collect_guard_kind_prefixes(contracts)
    if not prefixes:
        return 0
    kind_query = Q()
    for old_prefix, _new_prefix in prefixes:
        kind_query |= Q(kind_id__startswith=old_prefix)
    rewritten = 0
    for model in (
        GuardDecisionLog,
        GuardGrant,
        GuardOutbox,
        GuardPolicyOverride,
        GuardConfirmation,
        GuardRequest,
    ):
        for row in model.objects.filter(kind_query).iterator():
            new_kind = _mapped(prefixes, str(row.kind_id or ""))
            row.kind_id = new_kind
            row.save(update_fields=["kind_id"])
            rewritten += 1
    return rewritten


def remove_agent_tool_modules(contracts: tuple[RetiredPluginContract, ...]) -> int:
    """删除退役插件登记的 Agent 工具模块行。"""
    from src.apps.agent.models import AgentOperationModule

    retired_ids = _collect_retired_ids(contracts)
    if not retired_ids:
        return 0
    removed, _ = AgentOperationModule.objects.filter(
        Q(source_plugin_id__in=retired_ids) | Q(module_id__in=retired_ids),
    ).delete()
    return int(removed)


def delete_retired_plugin_rows(contracts: tuple[RetiredPluginContract, ...]) -> tuple[int, int]:
    """删除退役插件行与按插件名索引的生命周期/开发任务记录。"""
    from src.apps.plugin.models import Plugin, PluginDevtoolsJob, PluginLifecycleHistory

    retired_ids = _collect_retired_ids(contracts)
    if not retired_ids:
        return 0, 0
    lifecycle_rows = PluginLifecycleHistory.objects.filter(
        plugin_name__in=retired_ids,
    ).delete()[0]
    lifecycle_rows += PluginDevtoolsJob.objects.filter(
        plugin_name__in=retired_ids,
    ).delete()[0]
    plugin_rows = Plugin.objects.filter(name__in=retired_ids).delete()[0]
    return int(plugin_rows), int(lifecycle_rows)


def apply_retired_contracts(
    contracts: tuple[RetiredPluginContract, ...] | None = None,
) -> RetiredPluginCleanupResult:
    """执行全部退役接替步骤（幂等，每次启动可安全执行）。"""
    if contracts is None:
        contracts = discover_retired_contracts()
    migrated, dropped = migrate_legacy_tables(contracts)
    nodes = remap_permission_nodes(contracts)
    guard_rows = rewrite_guard_kind_ids(contracts)
    modules = remove_agent_tool_modules(contracts)
    plugin_rows, lifecycle_rows = delete_retired_plugin_rows(contracts)
    result = RetiredPluginCleanupResult(
        scheduler_tables_migrated=migrated,
        scheduler_tables_dropped=dropped,
        permission_nodes_rewritten=nodes,
        guard_kind_rows_rewritten=guard_rows,
        agent_tool_modules_removed=modules,
        plugin_rows_removed=plugin_rows,
        lifecycle_rows_removed=lifecycle_rows,
    )
    if not result.is_empty():
        Log.info(
            "退役插件接替清理完成: "
            f"表迁移 {migrated}/删除 {dropped}, 权限节点 {nodes}, "
            f"Guard 记录 {guard_rows}, Agent 工具模块 {modules}, "
            f"插件行 {plugin_rows}, 生命周期 {lifecycle_rows}"
        )
    return result


__all__ = (
    "RETIRED_CONTRACTS_KEY",
    "RetiredPluginCleanupResult",
    "RetiredPluginContract",
    "apply_retired_contracts",
    "delete_retired_plugin_rows",
    "discover_retired_contracts",
    "migrate_legacy_tables",
    "normalize_retired_contracts",
    "remap_permission_nodes",
    "remove_agent_tool_modules",
    "rewrite_guard_kind_ids",
)
