"""迁移旧 OTP 绑定到 2fa-totp 插件表并删除 auth.OTP 模型。"""
from django.db import migrations


def migrate_otp_to_plugin_table(apps, schema_editor):
    """把旧 ``otp`` 表中的有效绑定逐行搬入插件绑定表（已存在则跳过）。"""
    from Tenon.table_prefix import prefixed_name

    otp_table = prefixed_name("otp")
    plugin_table = prefixed_name("plugin_2fa_totp_bindings")
    connection = schema_editor.connection

    existing_tables = set(connection.introspection.table_names())

    with connection.cursor() as cursor:
        if otp_table not in existing_tables:
            return

        cursor.execute(f"SELECT COUNT(*) FROM {connection.ops.quote_name(otp_table)}")
        count = cursor.fetchone()[0]
        if count == 0:
            return

        if plugin_table not in existing_tables:
            return

        cursor.execute(
            f"SELECT user_id, token, scanned FROM {connection.ops.quote_name(otp_table)}"
        )
        rows = cursor.fetchall()

        for user_id, token, scanned in rows:
            if not user_id or not token:
                continue
            confirmed = bool(scanned)
            cursor.execute(
                f"SELECT COUNT(*) FROM {connection.ops.quote_name(plugin_table)} WHERE user_id = %s",
                [user_id],
            )
            if cursor.fetchone()[0] > 0:
                continue
            cursor.execute(
                f"INSERT INTO {connection.ops.quote_name(plugin_table)} (user_id, secret, confirmed, created_at) VALUES (%s, %s, %s, NOW())",
                [user_id, token, confirmed],
            )


def reverse_migrate(apps, schema_editor):
    """逆操作为空：搬移后的绑定不回写旧表。"""
    pass


class Migration(migrations.Migration):
    """迁移 OTP 数据到插件 2FA 绑定表并删除旧模型。"""

    dependencies = [
        ("app_auth", "0003_userlogindevice"),
    ]

    operations = [
        migrations.RunPython(migrate_otp_to_plugin_table, reverse_migrate),
        migrations.DeleteModel(
            name="OTP",
        ),
    ]
