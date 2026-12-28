"""创建 Runtime 启动围栏表，防止重复派发启动请求。"""

import uuid

import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 RuntimeStartFence 表：按 owner+request/idempotency 双唯一约束防重。"""

    dependencies = [('runtime', '0002_runtime_control_legacy_upgrade')]

    operations = [
        migrations.CreateModel(
            name='RuntimeStartFence',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('owner_plugin_id', models.CharField(max_length=100, validators=[django.core.validators.RegexValidator('^[a-z0-9][a-z0-9._-]{0,99}$', '必须是规范的插件 ID')])),
                ('request_id', models.UUIDField()),
                ('resource_id', models.UUIDField(db_index=True)),
                ('idempotency_key', models.CharField(max_length=128)),
                ('cancelled', models.BooleanField(default=False)),
                ('start_dispatched', models.BooleanField(default=False)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={
                'db_table': 'runtime_start_fence',
                'constraints': [
                    models.UniqueConstraint(fields=('owner_plugin_id', 'request_id'), name='runtime_start_owner_request_uq'),
                    models.UniqueConstraint(fields=('owner_plugin_id', 'idempotency_key'), name='runtime_start_owner_key_uq'),
                ],
            },
        ),
    ]
