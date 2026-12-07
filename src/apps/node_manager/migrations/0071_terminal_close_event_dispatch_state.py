from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("node_manager", "0070_nodecertificateauthority_nodebootstraptoken_and_more"),
    ]

    operations = [
        migrations.AddField(
            model_name="node_terminalrecord",
            name="close_event_dispatch_claimed_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="node_terminalrecord",
            name="close_event_dispatched_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
