"""为集群执行记录增加策略、阶段、节点计数、起止时间与中止原因字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """为 ClusterExecute 增加策略阶段计数器与执行时间字段。"""

    dependencies = [
        ('commandExecution', '0003_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='cluster_execute',
            name='strategy',
            field=models.JSONField(blank=True, default=dict, verbose_name='执行策略'),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='phase',
            field=models.CharField(
                choices=[
                    ('pending', '待执行'),
                    ('canary', '金丝雀'),
                    ('running', '执行中'),
                    ('paused', '已暂停'),
                    ('completed', '已完成'),
                    ('aborted', '已中止'),
                ],
                default='pending',
                max_length=16,
                verbose_name='执行阶段',
            ),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='total_nodes',
            field=models.IntegerField(default=0, verbose_name='总节点数'),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='succeeded',
            field=models.IntegerField(default=0, verbose_name='成功数'),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='failed',
            field=models.IntegerField(default=0, verbose_name='失败数'),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='skipped',
            field=models.IntegerField(default=0, verbose_name='跳过数'),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='started_at',
            field=models.DateTimeField(blank=True, null=True, verbose_name='开始执行时间'),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='completed_at',
            field=models.DateTimeField(blank=True, null=True, verbose_name='完成时间'),
        ),
        migrations.AddField(
            model_name='cluster_execute',
            name='abort_reason',
            field=models.TextField(blank=True, default='', verbose_name='中止原因'),
        ),
    ]
