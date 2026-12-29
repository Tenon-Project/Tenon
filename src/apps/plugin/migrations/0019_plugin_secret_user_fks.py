import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    """将 PluginSecret 的创建人/更新人列重命名为用户外键并允许为空（数据库与状态分离执行）。"""

    dependencies = [
        ("plugin", "0018_remove_auth_core_plugin_records"),
        ("user_manager", "0005_user_nullable_identity_constraints"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[
                migrations.AlterField(
                    model_name="pluginsecret",
                    name="created_by_id",
                    field=models.ForeignKey(
                        blank=True,
                        db_column="created_by_id",
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="user_manager.user",
                        verbose_name="创建人",
                    ),
                ),
                migrations.AlterField(
                    model_name="pluginsecret",
                    name="updated_by_id",
                    field=models.ForeignKey(
                        blank=True,
                        db_column="updated_by_id",
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="user_manager.user",
                        verbose_name="更新人",
                    ),
                ),
            ],
            state_operations=[
                migrations.RenameField(
                    model_name="pluginsecret",
                    old_name="created_by_id",
                    new_name="created_by",
                ),
                migrations.RenameField(
                    model_name="pluginsecret",
                    old_name="updated_by_id",
                    new_name="updated_by",
                ),
                migrations.AlterField(
                    model_name="pluginsecret",
                    name="created_by",
                    field=models.ForeignKey(
                        blank=True,
                        db_column="created_by_id",
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="user_manager.user",
                        verbose_name="创建人",
                    ),
                ),
                migrations.AlterField(
                    model_name="pluginsecret",
                    name="updated_by",
                    field=models.ForeignKey(
                        blank=True,
                        db_column="updated_by_id",
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="user_manager.user",
                        verbose_name="更新人",
                    ),
                ),
            ],
        ),
    ]
