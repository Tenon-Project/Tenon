"""将 unique_together 转换为 UniqueConstraint（Django 5.2 兼容）。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """仪表盘配置唯一约束转换迁移。"""

    dependencies = [
        ('dashboard', '0001_initial'),
    ]

    operations = [
        migrations.AlterUniqueTogether(
            name='dashboardconfig',
            unique_together=set(),
        ),
        migrations.AddConstraint(
            model_name='dashboardconfig',
            constraint=models.UniqueConstraint(fields=('user', 'name'), name='uniq_dashboard_user_name'),
        ),
    ]
