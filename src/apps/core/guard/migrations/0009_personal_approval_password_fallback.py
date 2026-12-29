"""为守卫确认记录增加个人审批密码回退开关字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """个人审批密码回退迁移。"""

    dependencies = [("core_guard", "0008_guardconfirmation_mfa_required")]

    operations = [
        migrations.AddField(
            model_name="guardconfirmation",
            name="personal_approval_password_fallback",
            field=models.BooleanField(default=False, db_default=False),
        ),
    ]
