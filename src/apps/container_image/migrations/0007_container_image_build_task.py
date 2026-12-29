"""创建容器镜像构建任务模型并调整镜像来源类型字段。"""
from django.db import migrations, models
import django.db.models.deletion
import uuid


class Migration(migrations.Migration):
    """创建 ContainerImageBuildTask 并调整 ContainerImage.source_type。"""

    dependencies = [
        ('container_image', '0007_remove_containerimage_uniq_image_repo_tag_arch_and_more'),
        ('user_manager', '0004_ensure_user_max_login_devices_column'),
    ]

    operations = [
        migrations.AlterField(
            model_name='containerimage',
            name='source_type',
            field=models.CharField(choices=[('manual', '手动上传'), ('public_pull', '公网拉取'), ('docker_push', 'Docker Push'), ('docker_build', 'Docker Build')], default='manual', max_length=32, verbose_name='来源类型'),
        ),
        migrations.CreateModel(
            name='ContainerImageBuildTask',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False, verbose_name='任务ID')),
                ('context_url', models.URLField(max_length=2048, verbose_name='Build Context URL')),
                ('dockerfile', models.CharField(default='Dockerfile', max_length=255, verbose_name='Dockerfile路径')),
                ('target_repository', models.CharField(max_length=255, verbose_name='目标仓库')),
                ('target_tag', models.CharField(default='latest', max_length=128, verbose_name='目标标签')),
                ('architecture', models.CharField(choices=[('x86_64', 'X86_64'), ('loongarch64', 'LoongArch64'), ('multi', '多架构'), ('other', '其他')], default='multi', max_length=32, verbose_name='目标架构')),
                ('runner', models.CharField(choices=[('panel', '面板服务器'), ('node', '指定节点'), ('cluster', '指定集群')], default='panel', max_length=16, verbose_name='运行位置')),
                ('node_uuid', models.CharField(blank=True, default='', max_length=64, verbose_name='节点UUID')),
                ('group_id', models.IntegerField(blank=True, null=True, verbose_name='集群ID')),
                ('status', models.CharField(choices=[('pending', '等待中'), ('running', '构建中'), ('success', '已完成'), ('failed', '失败')], default='pending', max_length=20, verbose_name='状态')),
                ('progress', models.JSONField(blank=True, default=dict, verbose_name='进度')),
                ('error_message', models.TextField(blank=True, default='', verbose_name='错误信息')),
                ('created_at', models.DateTimeField(auto_now_add=True, verbose_name='创建时间')),
                ('started_at', models.DateTimeField(blank=True, null=True, verbose_name='开始时间')),
                ('finished_at', models.DateTimeField(blank=True, null=True, verbose_name='完成时间')),
                ('creator', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='container_image_build_tasks', to='user_manager.user')),
                ('image', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='build_tasks', to='container_image.containerimage')),
            ],
            options={
                'db_table': 'container_image_build_task',
                'db_table_comment': '容器镜像Docker Build任务',
                'ordering': ['-created_at'],
            },
        ),
    ]
