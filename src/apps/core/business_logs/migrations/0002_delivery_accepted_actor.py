"""Project immutable acceptance-time and actor metadata for bounded staged reads."""
from datetime import datetime
import json

from django.db import migrations, models


def backfill(apps, schema_editor):
    Delivery = apps.get_model("core_business_logs", "LogDelivery")
    Payload = apps.get_model("core_business_logs", "LogPendingPayload")
    alias = schema_editor.connection.alias
    last = None
    while True:
        qs = Delivery.objects.using(alias).filter(accepted_at__isnull=True)
        if last is not None:
            qs = qs.filter(pk__gt=last)
        rows = list(qs.order_by("pk")[:32])
        if not rows:
            return
        bodies = dict(Payload.objects.using(alias).filter(delivery_id__in=[r.pk for r in rows])
                      .values_list("delivery_id", "payload"))
        for row in rows:
            try:
                envelope = json.loads(bytes(bodies[row.pk]))
                stamp = datetime.fromisoformat(envelope["accepted_at"])
                actor = envelope.get("actor_ref")
                if stamp.tzinfo is None or actor is not None and (not isinstance(actor,str) or len(actor)>96):
                    raise ValueError("invalid pending metadata")
            except (KeyError, ValueError, TypeError, UnicodeError):
                row.state = "quarantined"
                row.last_error_code = "PAYLOAD_MISSING" if row.pk not in bodies else "PAYLOAD_CORRUPTED"
                row.lease_id = row.lease_until = None
            else:
                row.accepted_at, row.actor_ref = stamp, actor
        Delivery.objects.using(alias).bulk_update(rows, ["accepted_at","actor_ref","state","last_error_code","lease_id","lease_until"])
        last = rows[-1].pk


class Migration(migrations.Migration):
    dependencies = [("core_business_logs", "0001_initial")]
    operations = [
        migrations.AddField("logdelivery", "accepted_at", models.DateTimeField(null=True)),
        migrations.AddField("logdelivery", "actor_ref", models.CharField(max_length=96, null=True, blank=True)),
        migrations.RunPython(backfill, migrations.RunPython.noop),
    ]
