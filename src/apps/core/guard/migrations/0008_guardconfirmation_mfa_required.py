from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("core_guard", "0007_archive_agent_approvals")]

    operations = [
        migrations.AddField(
            model_name="guardconfirmation",
            name="mfa_required",
            field=models.BooleanField(null=True, default=None),
        ),
    ]
