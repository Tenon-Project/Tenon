"""确保用户最大登录设备数列的占位迁移（无额外 schema 操作）。"""
from django.db import migrations


class Migration(migrations.Migration):
    """用户最大登录设备数列占位迁移。"""

    dependencies = [
        ('user_manager', '0003_user_max_login_devices'),
    ]
    operations = []
