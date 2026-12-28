"""把 plugin 各模型的 unique_together 转换为 UniqueConstraint（Django 5.2 兼容）。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """用命名 UniqueConstraint 替换 unique_together 旧式约束。"""

    dependencies = [
        ('plugin', '0014_plugin_secret'),
    ]

    operations = [
        migrations.AlterUniqueTogether(
            name='pluginevent',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='pluginevent',
            constraint=models.UniqueConstraint(fields=('plugin', 'event_name'), name='uniq_plugin_event'),
        ),
        migrations.AlterUniqueTogether(
            name='plugineventhandler',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='plugineventhandler',
            constraint=models.UniqueConstraint(fields=('plugin', 'event_name'), name='uniq_plugin_event_handler'),
        ),
        migrations.AlterUniqueTogether(
            name='pluginnodeaction',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='pluginnodeaction',
            constraint=models.UniqueConstraint(fields=('plugin', 'action_name'), name='uniq_plugin_node_action'),
        ),
        migrations.AlterUniqueTogether(
            name='pluginfrontendcomponent',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='pluginfrontendcomponent',
            constraint=models.UniqueConstraint(fields=('plugin', 'component_name'), name='uniq_plugin_frontend_component'),
        ),
        migrations.AlterUniqueTogether(
            name='pluginsettingdefinition',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='pluginsettingdefinition',
            constraint=models.UniqueConstraint(fields=('plugin', 'key'), name='uniq_plugin_setting_def'),
        ),
        migrations.AlterUniqueTogether(
            name='pluginpermissiondefinition',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='pluginpermissiondefinition',
            constraint=models.UniqueConstraint(fields=('plugin', 'permission'), name='uniq_plugin_permission_def'),
        ),
        migrations.AlterUniqueTogether(
            name='pluginauditactiondefinition',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='pluginauditactiondefinition',
            constraint=models.UniqueConstraint(fields=('plugin', 'action', 'module'), name='uniq_plugin_audit_action'),
        ),
    ]
