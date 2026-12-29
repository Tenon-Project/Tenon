"""数据迁移：为文件包条目补充 rel_path_hash 列并回填哈希，唯一约束切换为 (bundle, rel_path_hash)。"""
import hashlib

from django.db import migrations, models


def align_file_bundle_entry_constraint(apps, schema_editor):
    """对齐文件包条目路径唯一约束：补列、回填哈希并替换旧约束。

    Args:
        apps: 提供历史模型访问的应用注册表。
        schema_editor: 数据库结构编辑器，用于增删列与约束。
    """
    FileBundleEntry = apps.get_model("file_send", "FileBundleEntry")
    connection = schema_editor.connection
    table = FileBundleEntry._meta.db_table
    quote = connection.ops.quote_name

    with connection.cursor() as cursor:
        columns = {
            column.name
            for column in connection.introspection.get_table_description(cursor, table)
        }
    if "rel_path_hash" not in columns:
        schema_editor.add_field(FileBundleEntry, FileBundleEntry._meta.get_field("rel_path_hash"))

    with connection.cursor() as cursor:
        cursor.execute(
            f"SELECT id, rel_path FROM {quote(table)} WHERE rel_path_hash = %s",
            [""],
        )
        rows = cursor.fetchall()
        for entry_id, rel_path in rows:
            cursor.execute(
                f"UPDATE {quote(table)} SET rel_path_hash = %s WHERE id = %s",
                [hashlib.sha256(str(rel_path).encode("utf-8")).hexdigest(), entry_id],
            )

    with connection.cursor() as cursor:
        constraints = connection.introspection.get_constraints(cursor, table)
    if "uniq_bundle_entry" in constraints:
        schema_editor.remove_constraint(
            FileBundleEntry,
            models.UniqueConstraint(fields=("bundle", "rel_path"), name="uniq_bundle_entry"),
        )

    with connection.cursor() as cursor:
        constraints = connection.introspection.get_constraints(cursor, table)
    if "uniq_bundle_entry_path" not in constraints:
        schema_editor.add_constraint(
            FileBundleEntry,
            models.UniqueConstraint(fields=("bundle", "rel_path_hash"), name="uniq_bundle_entry_path"),
        )


class Migration(migrations.Migration):
    """补 rel_path_hash 列并回填，唯一约束切换为按路径哈希（非原子执行）。"""

    atomic = False

    dependencies = [
        ("file_send", "0006_distributiontaskv2_dispatch_recovery"),
    ]

    operations = [
        migrations.RunPython(align_file_bundle_entry_constraint, migrations.RunPython.noop),
    ]
