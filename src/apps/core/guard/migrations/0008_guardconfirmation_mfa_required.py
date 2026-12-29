"""迁移：GuardConfirmation 增加 mfa_required 标志字段。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """AddField：guardconfirmation.mfa_required 三态布尔。"""

    dependencies = [("core_guard", "0007_archive_agent_approvals")]

    operations = [
        migrations.AddField(
            model_name="guardconfirmation",
            name="mfa_required",
            field=models.BooleanField(null=True, default=None),
        ),
    ]
