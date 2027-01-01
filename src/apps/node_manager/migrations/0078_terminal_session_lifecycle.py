from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("node_manager", "0077_nodeinstalltask_safe_config")]
    operations = [
        migrations.AddField(model_name="node_terminalrecord",name="opened_at",
                            field=models.DateTimeField(null=True,blank=True)),
        migrations.AddField(model_name="node_terminalrecord",name="ended_at",
                            field=models.DateTimeField(null=True,blank=True)),
    ]
