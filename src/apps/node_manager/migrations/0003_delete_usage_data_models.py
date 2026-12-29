"""删除已废弃的用量数据模型（Node_UsageData、CpuCoreUsage、Loadavg、NetworkUsage）。"""
from django.db import migrations


class Migration(migrations.Migration):
    """用量数据模型删除迁移。"""

    dependencies = [
        ('node_manager', '0002_initial'),
    ]

    operations = [
        migrations.RemoveField(
            model_name='node_usagedata',
            name='cpu_core_usage',
        ),
        migrations.RemoveField(
            model_name='node_usagedata',
            name='network_usage',
        ),
        migrations.RemoveField(
            model_name='node_usagedata',
            name='node',
        ),
        migrations.RemoveField(
            model_name='node_usagedata',
            name='system_loadavg',
        ),
        migrations.DeleteModel(
            name='CpuCoreUsage',
        ),
        migrations.DeleteModel(
            name='Loadavg',
        ),
        migrations.DeleteModel(
            name='NetworkUsage',
        ),
        migrations.DeleteModel(
            name='Node_UsageData',
        ),
    ]
