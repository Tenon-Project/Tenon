from django.db import migrations, models
from django.db.models import Q


class Migration(migrations.Migration):
    dependencies = [("core_approval", "0001_initial")]

    operations = [
        migrations.AddField(
            model_name="approvalrequest",
            name="requires_step_up",
            field=models.BooleanField(default=False, verbose_name="需要二次验证"),
        ),
        migrations.AddField(
            model_name="approvalrequest",
            name="self_approval_allowed",
            field=models.BooleanField(default=False, verbose_name="允许请求者自确认"),
        ),
        migrations.AddConstraint(
            model_name="approvalrequest",
            constraint=models.UniqueConstraint(
                condition=~Q(execution_task_uuid=""),
                fields=("execution_task_uuid",),
                name="uniq_approval_execution_task",
            ),
        ),
    ]
