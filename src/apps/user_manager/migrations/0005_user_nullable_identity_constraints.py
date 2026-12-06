from django.db import migrations, models
from django.db.models import Q


def normalize_blank_identity_fields(apps, schema_editor):
    User = apps.get_model("user_manager", "User")
    User.objects.filter(realName="").update(realName=None)
    User.objects.filter(email="").update(email=None)


class Migration(migrations.Migration):
    dependencies = [
        ("user_manager", "0004_ensure_user_max_login_devices_column"),
    ]

    operations = [
        migrations.RunPython(normalize_blank_identity_fields, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="user",
            name="realName",
            field=models.CharField(blank=True, max_length=32, null=True, verbose_name="姓名"),
        ),
        migrations.AlterField(
            model_name="user",
            name="email",
            field=models.EmailField(blank=True, max_length=100, null=True, verbose_name="电子邮箱"),
        ),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.UniqueConstraint(
                condition=Q(realName__isnull=False) & ~Q(realName=""),
                fields=("realName",),
                name="uniq_user_real_name_when_present",
            ),
        ),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.UniqueConstraint(
                condition=Q(email__isnull=False) & ~Q(email=""),
                fields=("email",),
                name="uniq_user_email_when_present",
            ),
        ),
    ]
