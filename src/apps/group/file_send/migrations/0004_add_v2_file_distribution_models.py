"""新增 V2 文件分发模型：文件包、条目与分发任务。"""

# Generated manually for V2 file distribution models

import uuid

from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """创建 FileBundle / FileBundleEntry / FileDistribution 等 V2 模型。"""

    dependencies = [
        ('file_send', '0003_initial'),
        ('manager', '0001_initial'),
        ('node_manager', '0001_initial'),
        ('user_manager', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='FileBundle',
            fields=[
                ('uuid', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('name', models.CharField(max_length=255, verbose_name='包名称')),
                ('bundle_type', models.CharField(choices=[('file', '单文件'), ('dir', '目录'), ('archive', '压缩包')], default='file', max_length=16, verbose_name='类型')),
                ('total_size', models.BigIntegerField(default=0, verbose_name='总大小(bytes)')),
                ('file_count', models.IntegerField(default=0, verbose_name='文件数')),
                ('manifest_hash', models.CharField(blank=True, default='', max_length=64, verbose_name='清单hash')),
                ('created_at', models.DateTimeField(auto_now_add=True, verbose_name='创建时间')),
                ('creator', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='file_bundles', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'db_table': 'file_bundle',
            },
        ),
        migrations.CreateModel(
            name='FileBundleEntry',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('rel_path', models.CharField(max_length=1024, verbose_name='相对路径')),
                ('rel_path_hash', models.CharField(default='', editable=False, max_length=64, verbose_name='相对路径hash')),
                ('file_hash', models.CharField(max_length=64, verbose_name='文件hash')),
                ('size', models.BigIntegerField(default=0, verbose_name='文件大小(bytes)')),
                ('mode', models.CharField(blank=True, default='0644', max_length=16, verbose_name='文件权限')),
                ('bundle', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='entries', to='file_send.filebundle')),
            ],
            options={
                'db_table': 'file_bundle_entry',
            },
        ),
        migrations.AddConstraint(
            model_name='filebundleentry',
            constraint=models.UniqueConstraint(fields=('bundle', 'rel_path_hash'), name='uniq_bundle_entry_path'),
        ),
        migrations.CreateModel(
            name='DistributionTaskV2',
            fields=[
                ('uuid', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('receive_directory', models.CharField(max_length=1024, verbose_name='目标目录')),
                ('strategy', models.JSONField(blank=True, default=dict, verbose_name='分发策略')),
                ('status', models.CharField(choices=[('pending', '待执行'), ('running', '执行中'), ('completed', '已完成'), ('partial', '部分完成'), ('failed', '失败')], default='pending', max_length=16, verbose_name='状态')),
                ('created_at', models.DateTimeField(auto_now_add=True, verbose_name='创建时间')),
                ('completed_at', models.DateTimeField(blank=True, null=True, verbose_name='完成时间')),
                ('bundle', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='tasks', to='file_send.filebundle')),
                ('creator', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL)),
                ('group', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='manager.node_group')),
            ],
            options={
                'db_table': 'file_distribution_task_v2',
            },
        ),
        migrations.CreateModel(
            name='DistributionNodeProgress',
            fields=[
                ('uuid', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('status', models.CharField(choices=[('pending', '待分发'), ('downloading', '下载中'), ('deploying', '部署中'), ('success', '成功'), ('failure', '失败'), ('rolled_back', '已回滚')], default='pending', max_length=16, verbose_name='状态')),
                ('downloaded_files', models.IntegerField(default=0, verbose_name='已下载文件数')),
                ('total_files', models.IntegerField(default=0, verbose_name='总文件数')),
                ('error_message', models.TextField(blank=True, default='', verbose_name='错误信息')),
                ('backup_manifest_hash', models.CharField(blank=True, default='', max_length=64, verbose_name='备份清单根hash')),
                ('updated_at', models.DateTimeField(auto_now=True, verbose_name='更新时间')),
                ('node', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='node_manager.node')),
                ('task', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='node_progress', to='file_send.distributiontaskv2')),
            ],
            options={
                'db_table': 'file_distribution_node_progress',
            },
        ),
        migrations.AddConstraint(
            model_name='distributionnodeprogress',
            constraint=models.UniqueConstraint(fields=('task', 'node'), name='uniq_dist_node_progress'),
        ),
    ]
