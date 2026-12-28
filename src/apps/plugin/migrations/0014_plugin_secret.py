"""创建插件宿主密钥表，按命名空间存储加密 Secret。"""

import uuid

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 PluginSecret 表及唯一约束与索引。"""

    dependencies = [
        ('plugin', '0013_plugin_icon'),
    ]
    operations = [
        migrations.CreateModel(
            name='PluginSecret',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('namespace', models.CharField(default='default', max_length=120, verbose_name='命名空间')),
                ('key', models.CharField(max_length=160, verbose_name='密钥名称')),
                ('encrypted_value', models.TextField(verbose_name='加密值')),
                ('key_version', models.PositiveIntegerField(default=0, verbose_name='密钥版本')),
                ('metadata', models.JSONField(blank=True, default=dict, verbose_name='元数据')),
                ('created_by_id', models.IntegerField(blank=True, null=True, verbose_name='创建人ID')),
                ('updated_by_id', models.IntegerField(blank=True, null=True, verbose_name='更新人ID')),
                ('expires_at', models.DateTimeField(blank=True, null=True, verbose_name='过期时间')),
                ('revoked_at', models.DateTimeField(blank=True, null=True, verbose_name='吊销时间')),
                ('last_used_at', models.DateTimeField(blank=True, null=True, verbose_name='最后使用时间')),
                ('created_at', models.DateTimeField(auto_now_add=True, verbose_name='创建时间')),
                ('updated_at', models.DateTimeField(auto_now=True, verbose_name='更新时间')),
                ('plugin', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='secrets', to='plugin.plugin')),
            ],
            options={
                'db_table': 'plugin_secret',
                'db_table_comment': '插件宿主密钥',
            },
        ),
        migrations.AddConstraint(
            model_name='pluginsecret',
            constraint=models.UniqueConstraint(fields=('plugin', 'namespace', 'key'), name='uniq_plugin_secret_key'),
        ),
        migrations.AddIndex(
            model_name='pluginsecret',
            index=models.Index(fields=['plugin', 'namespace'], name='plugin_secret_ns_idx'),
        ),
        migrations.AddIndex(
            model_name='pluginsecret',
            index=models.Index(fields=['plugin', 'revoked_at'], name='plugin_secret_revoked_idx'),
        ),
    ]
