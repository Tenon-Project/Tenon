from django.db import migrations


class Migration(migrations.Migration):
    """认证邮箱验证码设置迁移至插件（本迁移无操作，仅保留依赖链）。"""

    dependencies = [
        ('setting', '0004_migrate_smtp_settings_to_plugin'),
    ]
    operations = []
