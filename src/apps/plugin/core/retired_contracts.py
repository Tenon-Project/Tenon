"""发现并执行内置插件的数据接替声明。"""

from __future__ import annotations

import re
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path

from django.db import connection, transaction
from django.db.backends.utils import CursorWrapper
from django.db.models import Q
from django.utils import timezone

from Tenon.table_prefix import prefixed_name
from src.util.logger import Log


RETIRED_CONTRACTS_KEY = "retired_plugin_contracts"
_MAX_CONTRACTS = 16
_MAX_RETIRED_IDS = 32
_MAX_REWRITES = 64
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-:/]{0,159}$")
_PLUGIN_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]+")
_COLUMN_IDENTIFIER_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_]*")


@dataclass(frozen=True)
class RetiredPluginContract:
    """一个接替声明：退役插件集合与其历史数据/身份的前缀映射。

    Attributes:
        declared_by: 声明该契约的接替插件 ID。
        retired_plugin_ids: 被接替的退役插件 ID 集合。
        legacy_table_prefixes: 旧表前缀 → 新表前缀映射。
        permission_node_prefix_rewrites: 权限节点前缀改写映射。
        guard_kind_prefix_rewrites: Guard kind 前缀改写映射。
    """

    declared_by: str
    retired_plugin_ids: tuple[str, ...]
    legacy_table_prefixes: tuple[tuple[str, str], ...]
    permission_node_prefix_rewrites: tuple[tuple[str, str], ...]
    guard_kind_prefix_rewrites: tuple[tuple[str, str], ...]
    legacy_secret_ref_columns: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class RetiredPluginCleanupResult:
    """一次清理的统计（重复执行时各计数为 0）。"""

    legacy_tables_migrated: int
    legacy_tables_dropped: int
    legacy_tables_pending: int
    permission_nodes_rewritten: int
    guard_kind_rows_rewritten: int
    agent_tool_modules_removed: int
    plugin_rows_removed: int
    lifecycle_rows_removed: int

    def is_empty(self) -> bool:
        """是否完全没有发生任何改动。"""
        return not any(
            (
                self.legacy_tables_migrated,
                self.legacy_tables_dropped,
                self.legacy_tables_pending,
                self.permission_nodes_rewritten,
                self.guard_kind_rows_rewritten,
                self.agent_tool_modules_removed,
                self.plugin_rows_removed,
                self.lifecycle_rows_removed,
            )
        )


def _checked_identifier(value: object, *, field: str) -> str:
    """校验声明中的标识符取值，非法时抛出 ValueError。"""
    if not isinstance(value, str) or not _IDENTIFIER_PATTERN.fullmatch(value):
        raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 {field} 非法: {value!r}")
    return value


def _normalized_plugin_token(plugin_id: str) -> str:
    """把插件 ID 归一化为标识符 token（连字符转下划线）。"""
    return plugin_id.replace("-", "_")


def _checked_rewrites(
    value: object,
    *,
    field: str,
) -> tuple[tuple[str, str], ...]:
    """校验并规范化 old/new 前缀改写列表。

    Raises:
        ValueError: 类型、条目结构或前缀重叠非法时抛出。
    """
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > _MAX_REWRITES:
        raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 {field} 必须是列表且不超过 {_MAX_REWRITES} 项")
    rewrites: list[tuple[str, str]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"old", "new"}:
            raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 {field} 条目必须只含 old/new")
        old = _checked_identifier(item["old"], field=f"{field}.old")
        new = _checked_identifier(item["new"], field=f"{field}.new")
        rewrites.append((old, new))
    return _validate_rewrite_overlaps(tuple(rewrites))


def _validate_rewrite_overlaps(pairs: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    """校验改写对不存在 old==new、互为前缀或旧前缀重叠。

    Raises:
        ValueError: 任一重叠规则被违反时抛出。
    """
    for index, (old, _) in enumerate(pairs):
        for _, new in pairs:
            if old == new:
                raise ValueError(f"{RETIRED_CONTRACTS_KEY} 不允许 old == new")
            if old.startswith(new) or new.startswith(old):
                raise ValueError(f"{RETIRED_CONTRACTS_KEY} 不允许 old/new 互为前缀")
        for other, _ in pairs[index + 1:]:
            if old.startswith(other) or other.startswith(old):
                raise ValueError(f"{RETIRED_CONTRACTS_KEY} 旧前缀重叠: {old!r}/{other!r}")
    return pairs


def _validate_table_prefixes(
    pairs: tuple[tuple[str, str], ...],
    *,
    retired_ids: tuple[str, ...],
    declared_by: str,
) -> tuple[tuple[str, str], ...]:
    """校验旧表前缀属于退役插件、新前缀属于声明插件。

    Raises:
        ValueError: 前缀命名空间不符时抛出。
    """
    retired_tokens = tuple(
        f"plugin_{_normalized_plugin_token(retired_id)}_"
        for retired_id in retired_ids
    )
    declaring_token = f"plugin_{_normalized_plugin_token(declared_by)}_"
    for old, new in pairs:
        if old not in retired_tokens:
            raise ValueError(
                f"{RETIRED_CONTRACTS_KEY} 的 legacy_table_prefixes.old 不属于退役插件命名空间: {old!r}"
            )
        if new != declaring_token:
            raise ValueError(
                f"{RETIRED_CONTRACTS_KEY} 的 legacy_table_prefixes.new 必须属于声明插件 {declared_by!r}: {new!r}"
            )
    return pairs


def _checked_secret_ref_columns(value: object) -> tuple[tuple[str, str], ...]:
    """校验旧密钥引用列声明（table/column）并去重。

    Raises:
        ValueError: 声明结构或标识符非法时抛出。
    """
    if not isinstance(value, list) or len(value) > _MAX_REWRITES:
        raise ValueError(f"{RETIRED_CONTRACTS_KEY} 的 legacy_secret_ref_columns 必须是列表")
    columns: list[tuple[str, str]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"table", "column"}:
            raise ValueError("旧密钥引用列必须声明 table 和 column")
        table, column = item["table"], item["column"]
        if not all(isinstance(name, str) and _COLUMN_IDENTIFIER_PATTERN.fullmatch(name) for name in (table, column)):
            raise ValueError("旧密钥引用表名或列名非法")
        columns.append((table, column))
    return tuple(dict.fromkeys(columns))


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
    declared_by = _checked_identifier(manifest.get("id"), field="id")
    contracts: list[RetiredPluginContract] = []
    for entry in raw:
        allowed = {
            "retired_plugin_ids",
            "legacy_table_prefixes",
            "permission_node_prefix_rewrites",
            "guard_kind_prefix_rewrites",
            "legacy_secret_ref_columns",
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
        if not all(_PLUGIN_ID_PATTERN.fullmatch(value) for value in (declared_by, *retired_ids)):
            raise ValueError(f"{RETIRED_CONTRACTS_KEY} 包含非法插件 ID")
        if declared_by in retired_ids:
            raise ValueError(f"{RETIRED_CONTRACTS_KEY} 不允许声明插件退役自身: {declared_by!r}")
        contracts.append(RetiredPluginContract(
            declared_by=declared_by,
            retired_plugin_ids=retired_ids,
            legacy_table_prefixes=_validate_table_prefixes(
                _checked_rewrites(
                    entry.get("legacy_table_prefixes"),
                    field="legacy_table_prefixes",
                ),
                retired_ids=retired_ids,
                declared_by=declared_by,
            ),
            permission_node_prefix_rewrites=_checked_rewrites(
                entry.get("permission_node_prefix_rewrites"),
                field="permission_node_prefix_rewrites",
            ),
            guard_kind_prefix_rewrites=_checked_rewrites(
                entry.get("guard_kind_prefix_rewrites"),
                field="guard_kind_prefix_rewrites",
            ),
            legacy_secret_ref_columns=_checked_secret_ref_columns(entry.get("legacy_secret_ref_columns", [])),
        ))
    result = tuple(contracts)
    for field in ("legacy_table_prefixes", "permission_node_prefix_rewrites", "guard_kind_prefix_rewrites"):
        _collect_prefixes(result, field)
    for contract in result:
        if contract.legacy_secret_ref_columns and (
            len(contract.legacy_table_prefixes) != 1 or len(contract.retired_plugin_ids) != 1
        ):
            raise ValueError("旧密钥引用列应关联单个退役方和表前缀映射")
        for old, new in contract.permission_node_prefix_rewrites:
            if not old.endswith(".") or not new.startswith(f"plugin.{declared_by}.") or not new.endswith("."):
                raise ValueError(f"{RETIRED_CONTRACTS_KEY} 权限前缀必须映射到接替插件")
            if old.startswith("plugin.") and old not in {f"plugin.{value}." for value in contract.retired_plugin_ids}:
                raise ValueError(f"{RETIRED_CONTRACTS_KEY} 权限前缀不属于退役插件")
        for old, new in contract.guard_kind_prefix_rewrites:
            if old not in {f"plugin:{value}/" for value in contract.retired_plugin_ids} or new != f"plugin:{declared_by}/":
                raise ValueError(f"{RETIRED_CONTRACTS_KEY} Guard 前缀必须属于接替方与退役方")
    return result


def discover_retired_contracts(plugin_dir: str) -> tuple[RetiredPluginContract, ...]:
    """只执行内置插件源码下的声明，并保护仍在磁盘上的插件。"""
    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.manager import plugin_manager

    loader = PluginLoader()
    discovered = plugin_manager.discover_all_plugin_dirs()
    path = Path(plugin_dir).absolute()
    if not any(is_builtin and Path(directory).absolute() == path for directory, _, is_builtin in discovered):
        return ()
    manifest_path = (path / "plugin.yaml").resolve()
    if not any(manifest_path.is_relative_to(Path(root).resolve()) for root in plugin_manager.get_builtin_plugins_dirs()):
        raise ValueError("退役接替声明必须位于内置插件目录")
    contracts = normalize_retired_contracts(loader.load_manifest(plugin_dir))
    retired_ids = set(_collect_retired_ids(contracts))
    present_ids: set[str] = set()
    for directory, name, _ in discovered:
        present_ids.add(name)
        try:
            present_ids.add(str(loader.load_manifest(directory)["id"]))
        except (OSError, ValueError, KeyError):
            continue
    if retired_ids & present_ids:
        raise ValueError(f"退役插件目录仍存在: {sorted(retired_ids & present_ids)}")
    return contracts


def _enabled_contracts(
    contracts: tuple[RetiredPluginContract, ...],
) -> tuple[RetiredPluginContract, ...]:
    """只保留声明方已在数据库中启用的契约（失败关闭）。"""
    from src.apps.plugin.models import Plugin

    declared_by = {contract.declared_by for contract in contracts}
    if not declared_by:
        return ()
    enabled = set(
        Plugin.objects.filter(name__in=declared_by, status="enabled")
        .values_list("name", flat=True)
    )
    active = tuple(contract for contract in contracts if contract.declared_by in enabled)
    skipped = tuple(contract for contract in contracts if contract.declared_by not in enabled)
    for contract in skipped:
        Log.info(f"退役接替清理暂缓（声明插件未启用）: declared_by={contract.declared_by}")
    return active


def _collect_prefixes(
    contracts: tuple[RetiredPluginContract, ...],
    field: str,
) -> tuple[tuple[str, str], ...]:
    """从契约集合中收集指定字段的前缀改写对并去重校验。"""
    pairs: list[tuple[str, str]] = []
    for contract in contracts:
        if field == "legacy_table_prefixes":
            pairs.extend(contract.legacy_table_prefixes)
        elif field == "permission_node_prefix_rewrites":
            pairs.extend(contract.permission_node_prefix_rewrites)
        elif field == "guard_kind_prefix_rewrites":
            pairs.extend(contract.guard_kind_prefix_rewrites)
        else:  # pragma: no cover - 内部调用只会传三个字段名
            raise ValueError(f"未知前缀字段: {field}")
    return _validate_rewrite_overlaps(tuple(dict.fromkeys(pairs)))


def _collect_retired_ids(contracts: tuple[RetiredPluginContract, ...]) -> tuple[str, ...]:
    """收集契约中全部退役插件 ID 并去重。"""
    ids: list[str] = []
    for contract in contracts:
        ids.extend(contract.retired_plugin_ids)
    return tuple(dict.fromkeys(ids))


def _table_columns(cursor: CursorWrapper, table: str) -> list[str]:
    """读取指定表的列名列表。"""
    return [
        column.name
        for column in connection.introspection.get_table_description(cursor, table)
    ]


def _fk_targets(cursor: CursorWrapper, table: str) -> set[str]:
    """返回指定表外键指向的表名集合。"""
    constraints = connection.introspection.get_constraints(cursor, table)
    return {
        str(constraint["foreign_key"][0])
        for constraint in constraints.values()
        if constraint.get("foreign_key")
    }


def _drop_order(cursor: CursorWrapper, tables: set[str]) -> list[str]:
    """按外键依赖给出 child-before-parent 的删除顺序。"""
    ordered: list[str] = []
    remaining = {table: _fk_targets(cursor, table) & tables for table in tables}
    while remaining:
        # 仅当没有其它剩余表引用本表时才可删除（先删子表，再删被引用的父表）。
        referenced = {
            target
            for _table, targets in remaining.items()
            for target in targets
            if target != _table
        }
        ready = sorted(table for table in remaining if table not in referenced)
        if not ready:
            raise ValueError(f"退役插件表存在循环外键: {sorted(remaining)}")
        for table in ready:
            ordered.append(table)
            del remaining[table]
    return ordered


def migrate_legacy_tables(
    contracts: tuple[RetiredPluginContract, ...],
    *,
    target_tables: frozenset[str] | None = None,
) -> tuple[int, int, int]:
    """迁移退役插件历史表：复制数据、删除旧表，返回 (迁移数, 删除数, 待处理数)。"""
    with (transaction.atomic() if connection.features.can_rollback_ddl else nullcontext()):
        with transaction.atomic():
            migrated, drop_order, pending = _copy_legacy_tables(contracts, target_tables)
        _drop_tables(drop_order)
    return migrated, len(drop_order), pending


def _copy_legacy_tables(
    contracts: tuple[RetiredPluginContract, ...], target_tables: frozenset[str] | None,
) -> tuple[int, list[str], int]:
    """把旧前缀表复制到新前缀表，返回 (迁移数, 删除顺序, 待处理数)。

    目标表不在允许集合内时整体暂缓，返回待处理计数。
    """
    prefix_pairs = _collect_prefixes(contracts, "legacy_table_prefixes")
    if not prefix_pairs:
        return 0, [], 0
    with connection.cursor() as cursor:
        tables = set(connection.introspection.table_names(cursor))
        mapping: dict[str, str] = {}
        for old_prefix, new_prefix in prefix_pairs:
            old, new = prefixed_name(old_prefix), prefixed_name(new_prefix)
            mapping.update({
                legacy: new + legacy[len(old):] for legacy in tables if legacy.startswith(old)
            })
        if not mapping:
            return 0, [], 0
        if len(set(mapping.values())) != len(mapping):
            raise ValueError("多张退役插件表映射到同一目标表")
        allowed = tables if target_tables is None else tables & target_tables
        pending = set(mapping.values()) - allowed
        if pending:
            return 0, [], len(pending)
        if connection.vendor == "postgresql":
            table_sql = ", ".join(connection.ops.quote_name(table) for table in sorted(set(mapping) | set(mapping.values())))
            cursor.execute(f"LOCK TABLE {table_sql} IN ACCESS EXCLUSIVE MODE")
        for table in sorted(tables - mapping.keys()):
            if _fk_targets(cursor, table) & mapping.keys():
                raise ValueError(f"退役插件表仍被 {table} 引用")
        drop_order = _drop_order(cursor, set(mapping))
        copy_order = reversed(_drop_order(cursor, set(mapping.values())))
        source_by_target = {target: source for source, target in mapping.items()}
        secret_refs = _legacy_secret_ref_maps(contracts)
        migrated = sum(
            _copy_table(cursor, source_by_target[target], target, secret_refs.get(source_by_target[target], {}))
            for target in copy_order
        )
    return migrated, drop_order, 0


def _drop_tables(tables: list[str]) -> None:
    """按给定顺序删除表。"""
    if tables:
        with connection.cursor() as cursor:
            for legacy in tables:
                cursor.execute(f"DROP TABLE {connection.ops.quote_name(legacy)}")


def _legacy_secret_ref_maps(
    contracts: tuple[RetiredPluginContract, ...],
) -> dict[str, dict[str, tuple[str, str]]]:
    """构造旧表 → {列 → (旧 Secret 引用前缀, 新引用前缀)} 的改写映射。"""
    result: dict[str, dict[str, tuple[str, str]]] = {}
    for contract in contracts:
        if contract.legacy_secret_ref_columns:
            prefix = prefixed_name(contract.legacy_table_prefixes[0][0])
            old_ref = f"plugin-secret://{contract.retired_plugin_ids[0]}/"
            new_ref = f"plugin-secret://{contract.declared_by}/"
            for table, column in contract.legacy_secret_ref_columns:
                result.setdefault(prefix + table, {})[column] = old_ref, new_ref
    return result


def _copy_table(
    cursor: CursorWrapper, legacy: str, target: str, secret_refs: dict[str, tuple[str, str]],
) -> int:
    """把单张退役表按主键幂等复制到目标表，并改写密钥引用列。

    Raises:
        ValueError: 表结构不匹配或存在冲突记录时抛出。
    """
    quote = connection.ops.quote_name
    columns = _table_columns(cursor, legacy)
    pk = connection.introspection.get_primary_key_column(cursor, legacy)
    target_pk = connection.introspection.get_primary_key_column(cursor, target)
    if not pk or pk != target_pk or set(columns) - set(_table_columns(cursor, target)):
        raise ValueError(f"退役插件表结构不匹配: {legacy} → {target}")
    if pk in secret_refs or set(secret_refs) - set(columns):
        raise ValueError(f"退役插件密钥引用列不匹配: {legacy}")

    destination = quote(target)
    key = quote(pk)
    column_list = ", ".join(quote(name) for name in columns)
    selection = ", ".join(f"src.{quote(name)}" for name in columns)
    projection = []
    params: list[int | str] = []
    for name in columns:
        column = quote(name)
        if name not in secret_refs:
            projection.append(column)
            continue
        old_ref, new_ref = secret_refs[name]
        tail = f"SUBSTR({column}, %s)"
        swapped = f"%s || {tail}" if connection.vendor == "sqlite" else f"CONCAT(%s, {tail})"
        projection.append(f"CASE WHEN SUBSTR({column}, 1, %s) = %s THEN {swapped} ELSE {column} END AS {column}")
        params.extend((len(old_ref), old_ref, new_ref, len(old_ref) + 1))
    source = f"(SELECT {', '.join(projection)} FROM {quote(legacy)})"
    key_match = f"dst.{key} = src.{key}"
    cursor.execute(
        f"INSERT INTO {destination} ({column_list}) SELECT {selection} FROM {source} src "
        f"WHERE NOT EXISTS (SELECT 1 FROM {destination} dst WHERE {key_match})",
        params,
    )
    inserted = cursor.rowcount
    equality_operator = {
        "sqlite": "IS",
        "mysql": "<=>",
        "postgresql": "IS NOT DISTINCT FROM",
    }[connection.vendor]
    matches = []
    for name in columns:
        left, right = f"dst.{quote(name)}", f"src.{quote(name)}"
        if connection.vendor == "mysql":
            left, right = f"CAST({left} AS BINARY)", f"CAST({right} AS BINARY)"
        elif connection.vendor == "sqlite":
            left = f"{left} COLLATE BINARY"
        matches.append(f"{left} {equality_operator} {right}")
    values_match = " AND ".join(matches)
    match = f"{key_match} AND {values_match}" if values_match else key_match
    cursor.execute(
        f"SELECT 1 FROM {source} src WHERE NOT EXISTS "
        f"(SELECT 1 FROM {destination} dst WHERE {match}) LIMIT 1",
        params,
    )
    if cursor.fetchone() is not None:
        raise ValueError(f"退役插件表存在冲突记录: {legacy} → {target}")
    return int(inserted > 0)


def _mapped(prefixes: tuple[tuple[str, str], ...], value: str) -> str:
    """按前缀改写映射替换取值前缀，无命中时原样返回。"""
    for old_prefix, new_prefix in prefixes:
        if value.startswith(old_prefix):
            return new_prefix + value[len(old_prefix):]
    return value


def remap_permission_nodes(contracts: tuple[RetiredPluginContract, ...]) -> int:
    """把用户直授与权限组上的退役插件权限节点改写到接替插件前缀码。"""
    from src.apps.permission_manager.models import GroupPermissionNode, UserPermissionNode

    prefixes = _collect_prefixes(contracts, "permission_node_prefix_rewrites")
    if not prefixes:
        return 0
    node_query = Q()
    for old_prefix, _new_prefix in prefixes:
        node_query |= Q(node__startswith=old_prefix)
    now = timezone.now()

    def _apply_rows(model, rows, lookup) -> int:
        """改写单类权限节点行，处理与既有授权合并的冲突情形。"""
        rewritten = 0
        for row in rows:
            new_node = _mapped(prefixes, row.node)
            existing = model.objects.filter(**lookup(row), node=new_node).first()
            if existing is not None:
                old_is_active = row.expires_at is None or row.expires_at > now
                existing_is_expired = existing.expires_at is not None and existing.expires_at <= now
                old_outlasts = existing.expires_at is not None and (
                    row.expires_at is None or row.expires_at > existing.expires_at
                )
                if old_is_active and (
                    existing_is_expired or (row.value == existing.value and old_outlasts)
                    or (not row.value and existing.value)
                ):
                    existing.value = row.value
                    existing.expires_at = row.expires_at
                    existing.save(update_fields=["value", "expires_at"])
                    rewritten += 1
                row.delete()
            else:
                row.node = new_node
                row.save(update_fields=["node"])
                rewritten += 1
        return rewritten

    group_rows = list(GroupPermissionNode.objects.filter(node_query))
    user_rows = list(UserPermissionNode.objects.filter(node_query))
    return _apply_rows(
        GroupPermissionNode,
        group_rows,
        lambda row: {"group_id": row.group_id, "context_hash": row.context_hash},
    ) + _apply_rows(
        UserPermissionNode,
        user_rows,
        lambda row: {"user_id": row.user_id, "context_hash": row.context_hash},
    )


def rewrite_guard_kind_ids(contracts: tuple[RetiredPluginContract, ...]) -> int:
    """改写 Guard 记录；冲突时回滚，保留原审批记录和引用。"""
    from src.apps.core.guard.models import (
        GuardConfirmation,
        GuardDecisionLog,
        GuardGrant,
        GuardOutbox,
        GuardPolicyOverride,
        GuardRequest,
    )

    prefixes = _collect_prefixes(contracts, "guard_kind_prefix_rewrites")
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
        rows = list(model.objects.filter(kind_query))
        for row in rows:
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
        source_plugin_id__in=retired_ids,
    ).delete()
    return int(removed)


def delete_retired_plugin_rows(contracts: tuple[RetiredPluginContract, ...]) -> tuple[int, int]:
    """删除退役插件行与按插件名索引的生命周期/开发任务记录。"""
    from src.apps.permission_manager.models import PermissionCode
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
    if PermissionCode.objects.filter(module_id__in=retired_ids, active=True).update(active=False):
        from src.apps.auth.service import bump_global_permission_version_in_tx, invalidate_all

        bump_global_permission_version_in_tx()
        transaction.on_commit(invalidate_all)
    _, deleted = Plugin.objects.filter(name__in=retired_ids, is_builtin=True).delete()
    plugin_rows = deleted.get(Plugin._meta.label, 0)
    return int(plugin_rows), int(lifecycle_rows)


@contextmanager
def _migration_lock(declared_by: str):
    """在 MySQL 后端下用 GET_LOCK 串行化同一接替插件的清理流程。"""
    from hashlib import sha256

    if connection.vendor != "mysql":
        yield
        return
    name = sha256(f"tenon:plugin-retirement:{connection.settings_dict['NAME']}:{declared_by}".encode()).hexdigest()
    with connection.cursor() as cursor:
        cursor.execute("SELECT GET_LOCK(%s, 30)", [name])
        if cursor.fetchone() != (1,):
            raise RuntimeError(f"无法锁定退役插件清理: {declared_by}")
        try:
            yield
        finally:
            cursor.execute("SELECT RELEASE_LOCK(%s)", [name])


def apply_retired_contracts(
    contracts: tuple[RetiredPluginContract, ...],
    *,
    target_tables: frozenset[str] | None = None,
    allow_disabled: bool = False,
) -> RetiredPluginCleanupResult:
    """执行退役插件接替清理：表迁移、权限改写、Guard 改写与行删除。

    Raises:
        ValueError: 清理前提不满足（外置插件、有效密钥、多声明方）时抛出。
        RuntimeError: 无法取得清理锁或在外层事务中执行时抛出。
    """
    from src.apps.plugin.models import Plugin, PluginSecret

    active = contracts if allow_disabled else _enabled_contracts(contracts)
    if not active:
        return RetiredPluginCleanupResult(0, 0, 0, 0, 0, 0, 0, 0)
    declared_by = active[0].declared_by
    if any(contract.declared_by != declared_by for contract in active):
        raise ValueError("退役清理必须按接替插件执行")
    retired_ids = _collect_retired_ids(active)
    if connection.vendor == "mysql" and connection.in_atomic_block:
        raise RuntimeError("退役插件清理不能在外层事务中执行")
    with _migration_lock(declared_by), (transaction.atomic() if connection.features.can_rollback_ddl else nullcontext()):
        with transaction.atomic():
            Plugin.objects.select_for_update().get(name=declared_by, is_builtin=True)
            if Plugin.objects.filter(name__in=retired_ids, is_builtin=False).exists():
                raise ValueError("外置插件不能由接替声明清理")
            if PluginSecret.objects.filter(
                plugin__name__in=retired_ids, revoked_at__isnull=True,
            ).filter(Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now())).exists():
                raise ValueError("退役插件仍有有效密钥，请在旧版本结束关联作业后再升级")
            migrated, drop_order, pending = _copy_legacy_tables(active, target_tables)
            if pending:
                return RetiredPluginCleanupResult(0, 0, pending, 0, 0, 0, 0, 0)
            nodes = remap_permission_nodes(active)
            guard_rows = rewrite_guard_kind_ids(active)
            modules = remove_agent_tool_modules(active)
            if _collect_prefixes(active, "permission_node_prefix_rewrites"):
                from src.apps.permission_manager.services import PermissionSeedService
                transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
        _drop_tables(drop_order)
        with transaction.atomic():
            plugin_rows, lifecycle_rows = delete_retired_plugin_rows(active)
    dropped = len(drop_order)
    result = RetiredPluginCleanupResult(
        legacy_tables_migrated=migrated,
        legacy_tables_dropped=dropped,
        legacy_tables_pending=pending,
        permission_nodes_rewritten=nodes,
        guard_kind_rows_rewritten=guard_rows,
        agent_tool_modules_removed=modules,
        plugin_rows_removed=plugin_rows,
        lifecycle_rows_removed=lifecycle_rows,
    )
    if not result.is_empty():
        Log.info(
            "退役插件接替清理完成: "
            f"表迁移 {migrated}/删除 {dropped}/待处理 {pending}, 权限节点 {nodes}, "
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
