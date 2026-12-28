"""创建受管镜像准入表，登记构建产物与放行范围。"""
import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 runtime_managed_image_admission 准入记录表。"""

    dependencies = [("runtime", "0003_runtime_start_fence")]

    operations = [
        migrations.CreateModel(
            name="RuntimeManagedImageAdmission",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("owner_plugin_id", models.CharField(max_length=100, validators=[django.core.validators.RegexValidator("^[a-z0-9][a-z0-9._-]{0,99}$", "必须是规范的插件 ID")])),
                ("architecture", models.CharField(max_length=32)),
                ("repository", models.CharField(max_length=255)),
                ("builder_origin", models.CharField(max_length=255)),
                ("image_digest", models.CharField(max_length=71, validators=[django.core.validators.RegexValidator("^sha256:[0-9a-f]{64}$", "必须是固定 sha256 digest")])),
                ("builder_job_id", models.CharField(max_length=160)),
                ("builder_finished_at", models.DateTimeField()),
                ("recipe_hash", models.CharField(max_length=64, validators=[django.core.validators.RegexValidator("^[0-9a-f]{64}$", "必须是 64 位小写 SHA-256")])),
                ("admitted_at", models.DateTimeField(auto_now_add=True)),
                ("revoked_at", models.DateTimeField(null=True, blank=True)),
            ],
            options={
                "db_table": "runtime_managed_image_admission",
                "constraints": [models.UniqueConstraint(fields=("owner_plugin_id", "builder_origin", "repository", "architecture", "image_digest"), name="runtime_managed_image_scope_uq")],
                "indexes": [models.Index(fields=["owner_plugin_id", "architecture", "image_digest"], name="runtime_managed_image_lookup")],
            },
        ),
    ]
