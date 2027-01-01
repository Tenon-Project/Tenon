from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("container_image", "0016_docker_hub_proxy")]
    operations = [
        migrations.AddField("containerimagepushsession", "auto_scope", models.BooleanField(default=False, db_default=False)),
        migrations.AddField("containerimagepushsession", "pending_pushes", models.JSONField(default=dict, blank=True, db_default={})),
        migrations.AddField("containerimagepushsession", "published_pushes", models.JSONField(default=dict, blank=True, db_default={})),
        migrations.AddField("containerimagepushsession", "last_reconcile_at", models.DateTimeField(null=True, blank=True, db_default=None)),
    ]
