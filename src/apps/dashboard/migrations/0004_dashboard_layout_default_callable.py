"""把仪表盘布局字段的默认值改为可调用工厂函数。"""

import src.apps.dashboard.models
from django.db import migrations, models


class Migration(migrations.Migration):
    """dashboardconfig.layout 默认值改用 default_dashboard_layout。"""

    dependencies = [
        ("dashboard", "0003_remove_dashboardconfig_uniq_dashboard_user_name_and_more"),
    ]

    operations = [
        migrations.AlterField(
            model_name="dashboardconfig",
            name="layout",
            field=models.JSONField(
                blank=True,
                default=src.apps.dashboard.models.default_dashboard_layout,
                verbose_name="仪表盘布局",
            ),
        ),
    ]
