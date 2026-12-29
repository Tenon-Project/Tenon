from django.db import migrations, models


class Migration(migrations.Migration):
    """初始迁移：创建 WorkerExecution 执行记录模型。"""

    initial = True

    dependencies = [
    ]

    operations = [
        migrations.CreateModel(
            name='WorkerExecution',
            fields=[
                ('fingerprint', models.CharField(max_length=64, primary_key=True, serialize=False)),
                ('task_id', models.UUIDField(db_index=True)),
                ('owner', models.UUIDField()),
                ('started_at', models.DateTimeField(auto_now_add=True)),
                ('completed_at', models.DateTimeField(db_index=True, null=True)),
                ('plugin_id', models.CharField(blank=True, db_index=True, max_length=255)),
            ],
        ),
    ]
