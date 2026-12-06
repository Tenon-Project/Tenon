from django.db import migrations, models


class Migration(migrations.Migration):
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
