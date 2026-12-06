from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('group_task', '0010_grouptask_owner'),
    ]

    operations = [
        migrations.AddField(
            model_name='grouptask',
            name='schedule_version',
            field=models.PositiveIntegerField(default=1, help_text='每次创建、更新、启停或负责人变更递增；用于计划下发幂等与失效检查', verbose_name='计划版本'),
        ),
        migrations.AddField(
            model_name='grouptask',
            name='suspend_reason',
            field=models.CharField(blank=True, default='', help_text='负责人失效、确认被拒或下发失败时记录；非空表示任务已暂停', max_length=64, verbose_name='暂停原因'),
        ),
    ]
