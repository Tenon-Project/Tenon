"""将 settings 表的 Settings 字段在模型状态层重命名为 key。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """仅状态重命名（SeparateDatabaseAndState），数据库列保持 Settings。"""

    dependencies = [
        ("setting", "0014_alter_settings_lastmodifieduser"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[],
            state_operations=[
                migrations.RenameField(
                    model_name="settings",
                    old_name="Settings",
                    new_name="key",
                ),
                migrations.AlterField(
                    model_name="settings",
                    name="key",
                    field=models.CharField(
                        "设置项名",
                        db_column="Settings",
                        max_length=120,
                        unique=True,
                    ),
                ),
            ],
        ),
    ]
