from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.db import connection, models

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import (
    AtomicUpdateGrant,
    ConcurrencyGrant,
    ModelScopeGrant,
    PluginModelGrant,
)
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.database import PluginModelRegistry
from src.plugin_sdk.data import (
    AtomicUpdate,
    CreateRecord,
    RecordKey,
    UpdateRecord,
    _RecordOperation,
)
from src.plugin_sdk.errors import PluginConflictError, PluginValidationError


pytestmark = pytest.mark.security


class _AutoNowRecord(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    project_id = models.CharField(max_length=64)
    status = models.CharField(max_length=32)
    metadata = models.JSONField(default=dict)
    counter = models.BigIntegerField(default=0)
    version = models.BigIntegerField(default=1)
    idempotency_key = models.CharField(max_length=128, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "plugin_data_auto_now_security"
        db_table = "test_plugin_data_auto_now"


def _repository() -> PluginDataRepository:
    grant = PluginModelGrant(
        name="AutoNowRecord",
        table="auto_now_record",
        declared_fields=frozenset({
            "id",
            "project_id",
            "status",
            "metadata",
            "counter",
            "version",
            "idempotency_key",
            "created_at",
            "updated_at",
        }),
        operations=frozenset({"create", "update"}),
        readable_fields=frozenset({
            "id",
            "project_id",
            "status",
            "metadata",
            "counter",
            "version",
            "created_at",
            "updated_at",
        }),
        writable_fields=frozenset({"project_id", "status", "metadata"}),
        filters=(),
        ordering=("id",),
        max_page_size=100,
        scope=ModelScopeGrant(kind="project", project_field="project_id"),
        concurrency=ConcurrencyGrant(
            version_field="version",
            idempotency_field="idempotency_key",
        ),
        atomic_updates=(AtomicUpdateGrant(
            name="increment_counter",
            target_field="counter",
            operation="increment",
            input_fields=("amount",),
        ),),
    )
    identity = PluginInvocationIdentity(
        caller_plugin_id="auto-now-sample",
        final_user_id=7,
        project_ids=("project-a",),
        invocation_id=str(uuid4()),
        source="http",
    )
    return PluginDataRepository(
        plugin_id="auto-now-sample",
        identity=identity,
        grants=(grant,),
    )


@pytest.fixture
def auto_now_table(transactional_db):
    PluginModelRegistry.unregister_plugin("auto-now-sample")
    PluginModelRegistry.register(
        "auto-now-sample",
        "AutoNowRecord",
        _AutoNowRecord,
    )
    with connection.schema_editor() as editor:
        editor.create_model(_AutoNowRecord)
    try:
        yield
    finally:
        with connection.schema_editor() as editor:
            editor.delete_model(_AutoNowRecord)
        PluginModelRegistry.unregister_plugin("auto-now-sample")


def test_repository_updates_auto_now_for_regular_and_atomic_writes(auto_now_table):
    repository = _repository()
    created = repository.dispatch(
        "AutoNowRecord",
        "create",
        _RecordOperation(
            key=RecordKey("new"),
            payload=CreateRecord({
                "project_id": "project-a",
                "status": "queued",
                "metadata": {},
            }),
            idempotency_key="auto-now-1",
        ),
    )
    regular_time = datetime.now(timezone.utc) + timedelta(minutes=1)
    with patch("django.db.models.fields.timezone.now", return_value=regular_time):
        updated = repository.dispatch(
            "AutoNowRecord",
            "update",
            _RecordOperation(
                key=created.key,
                payload=UpdateRecord({"status": "ready"}),
                expected_version=created.version,
            ),
        )
    atomic_time = regular_time + timedelta(minutes=1)
    with (
        patch("django.db.models.fields.timezone.now", return_value=atomic_time),
        patch.object(
            PluginDataRepository,
            "_locked_row",
            side_effect=AssertionError("atomic_update must use one conditional UPDATE"),
        ),
    ):
        incremented = repository.dispatch(
            "AutoNowRecord",
            "atomic_update",
            _RecordOperation(
                key=created.key,
                payload=AtomicUpdate("increment_counter", {"amount": 1}),
                expected_version=updated.version,
            ),
        )

    assert updated.fields["updated_at"] == regular_time.isoformat()
    assert created.fields["metadata"] == {}
    assert incremented.fields["updated_at"] == atomic_time.isoformat()
    assert incremented.fields["counter"] == 1

    with pytest.raises(PluginConflictError, match="记录版本已变化"):
        repository.dispatch(
            "AutoNowRecord",
            "atomic_update",
            _RecordOperation(
                key=created.key,
                payload=AtomicUpdate("increment_counter", {"amount": 1}),
                expected_version=updated.version,
            ),
        )


def test_repository_create_accepts_only_canonical_explicit_uuid_key(auto_now_table):
    repository = _repository()
    explicit_id = str(uuid4())
    request = _RecordOperation(
        key=RecordKey(explicit_id),
        payload=CreateRecord({
            "project_id": "project-a",
            "status": "queued",
            "metadata": {},
        }),
        idempotency_key="explicit-uuid-1",
    )

    created = repository.dispatch("AutoNowRecord", "create", request)
    replayed = repository.dispatch("AutoNowRecord", "create", request)

    assert str(created.key.id) == explicit_id
    assert replayed.key == created.key
    with pytest.raises(PluginValidationError, match="主键无效"):
        repository.dispatch(
            "AutoNowRecord",
            "create",
            _RecordOperation(
                key=RecordKey(explicit_id.upper()),
                payload=CreateRecord({
                    "project_id": "project-a",
                    "status": "queued",
                    "metadata": {},
                }),
                idempotency_key="explicit-uuid-2",
            ),
        )
