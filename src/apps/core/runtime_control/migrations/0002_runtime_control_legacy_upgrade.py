"""将旧版通用 Runtime 控制面表迁移到中性表名。

这条迁移只处理框架曾经使用过的通用 Runtime 控制面表，不包含任何插件
模型或插件业务字段。新安装没有旧表时不会产生副作用。
"""

from django.db import migrations


_LEGACY_TABLES = (
    ("workspace_runtime_epoch_counter", "runtime_epoch_counter", {"workspace_id": "resource_id"}),
    ("workspace_runtime_host", "runtime_host", {}),
    ("workspace_runtime_pool", "runtime_pool", {}),
    ("workspace_runtime_pool_host", "runtime_pool_host", {}),
    ("workspace_runtime_placement", "runtime_placement", {"workspace_id": "resource_id"}),
    ("workspace_runtime_lease", "runtime_lease", {"workspace_id": "resource_id"}),
    ("workspace_runtime_host_recovery_operation", "runtime_host_recovery_operation", {}),
    ("workspace_runtime_enrollment_token", "runtime_enrollment_token", {}),
    ("workspace_runtime_host_certificate", "runtime_host_certificate", {}),
)


def _copy_legacy_runtime_tables(apps, schema_editor) -> None:
    """把旧版 workspace_runtime_* 表中的数据拷贝到新的中性表名。"""
    connection = schema_editor.connection
    table_names = set(connection.introspection.table_names())
    quote = connection.ops.quote_name

    for old_table, new_table, renamed_columns in _LEGACY_TABLES:
        if old_table not in table_names or new_table not in table_names:
            continue
        old_columns = {
            column.name
            for column in connection.introspection.get_table_description(
                connection.cursor(), old_table
            )
        }
        new_columns = {
            column.name
            for column in connection.introspection.get_table_description(
                connection.cursor(), new_table
            )
        }
        pairs = []
        for target in sorted(new_columns):
            source = next(
                (
                    candidate
                    for candidate, renamed in renamed_columns.items()
                    if renamed == target and candidate in old_columns
                ),
                target if target in old_columns else None,
            )
            if source is not None:
                pairs.append((source, target))
        if not pairs:
            continue
        target_sql = ", ".join(quote(target) for _, target in pairs)
        source_sql = ", ".join(quote(source) for source, _ in pairs)
        if connection.vendor == "sqlite":
            insert_prefix = "INSERT OR IGNORE"
            conflict_suffix = ""
        else:
            insert_prefix = "INSERT"
            conflict_suffix = " ON CONFLICT DO NOTHING"
        with connection.cursor() as cursor:
            cursor.execute(
                f"{insert_prefix} INTO {quote(new_table)} ({target_sql}) "
                f"SELECT {source_sql} FROM {quote(old_table)}{conflict_suffix}"
            )


class Migration(migrations.Migration):
    """将旧版通用 Runtime 控制面表数据迁移到中性表名。"""

    dependencies = [("runtime", "0001_initial")]
    operations = [migrations.RunPython(_copy_legacy_runtime_tables, migrations.RunPython.noop)]
