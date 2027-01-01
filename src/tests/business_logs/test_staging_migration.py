"""Old pending entries keep their true accepted timestamp and actor on upgrade."""
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
import pytest


@pytest.mark.django_db(transaction=True)
def test_existing_pending_payload_and_quarantined_orphan_upgrade():
    app = "core_business_logs"
    old = [(app, "0001_initial")]
    target = [(app, "0002_delivery_accepted_actor")]
    MigrationExecutor(connection).migrate(old)
    try:
        apps = MigrationExecutor(connection).loader.project_state(old).apps
        old_row, old_payload = apps.get_model(app, "LogDelivery"), apps.get_model(app, "LogPendingPayload")
        created = datetime.now(timezone.utc)
        accepted = created + timedelta(seconds=15)
        args = dict(owner="training-core", scope_id="project",kind="output", resource_type="job",
                    resource_id="job",occurred_at=created,next_retry_at=created,target_epoch=1,
                    reason="offline",digest="1"*64)
        ids = []
        for body in (json.dumps({"accepted_at":accepted.isoformat(),"actor_ref":"7"}).encode(), b"not JSON", None):
            obj = old_row.objects.create(event_id=uuid4(), **args)
            ids.append(obj.pk)
            if body is not None:
                old_payload.objects.create(delivery_id=obj.pk, payload=body, byte_len=len(body))
        fresh = MigrationExecutor(connection)
        fresh.migrate(target)
        model = fresh.loader.project_state(target).apps.get_model(app, "LogDelivery")
        values = [model.objects.filter(pk=pk).values_list("accepted_at","actor_ref","state","last_error_code").get() for pk in ids]
        assert values == [(accepted,"7","pending",None), (None,None,"quarantined","PAYLOAD_CORRUPTED"),
                          (None,None,"quarantined","PAYLOAD_MISSING")]
    finally:
        MigrationExecutor(connection).migrate(target)
