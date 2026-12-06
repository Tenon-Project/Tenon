from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass

import pytest
from django.db import OperationalError

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core import data_repository
from src.apps.plugin.core.data_contracts import ConcurrencyGrant, ModelScopeGrant, PluginModelGrant
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.database import PluginModelRegistry
from src.plugin_sdk.data import CreateRecord, RecordKey, UpdateRecord, _RecordOperation
from src.plugin_sdk.errors import (
    PluginConflictError, PluginUnavailableError, PluginValidationError,
)


@dataclass
class _Row:
    pk: int
    project_id: str
    status: str
    version: int = 1
    idempotency_key: str = ""

    def save(self, **_kwargs):
        return None

    def delete(self):
        return None


def _row_value(row: _Row, field_name: str):
    if field_name in {"id", "pk"}:
        return row.pk
    if field_name == "project_id":
        return row.project_id
    if field_name == "status":
        return row.status
    if field_name == "version":
        return row.version
    if field_name == "idempotency_key":
        return row.idempotency_key
    raise KeyError(field_name)


def _assign_row_value(row: _Row, field_name: str, value) -> None:
    if field_name == "project_id":
        row.project_id = value
        return
    if field_name == "status":
        row.status = value
        return
    if field_name == "version":
        row.version = value
        return
    if field_name == "idempotency_key":
        row.idempotency_key = value
        return
    raise KeyError(field_name)


class _Field:
    def __init__(self, name, *, unique=False):
        self.name = name
        self.unique = unique

    def get_internal_type(self):
        return "IntegerField" if self.name == "version" else "CharField"

    def clean(self, value, _instance):
        return value

    def to_python(self, value):
        return value

    def value_from_object(self, row):
        return _row_value(row, self.name)

    def save_form_data(self, row, value):
        _assign_row_value(row, self.name, value)


class _Meta:
    unique_together = ()
    constraints = ()

    def __init__(self):
        self.fields = {
            "project_id": _Field("project_id"), "status": _Field("status"),
            "version": _Field("version"), "idempotency_key": _Field("idempotency_key", unique=True),
        }

    def get_field(self, name):
        return self.fields[name]


class _QuerySet:
    def __init__(self, rows, manager):
        self.rows = rows
        self.manager = manager

    def filter(self, **filters):
        rows = self.rows
        for name, value in filters.items():
            if name.endswith("__in"):
                field_name = name[:-4]
                rows = [row for row in rows if _row_value(row, field_name) in value]
            else:
                rows = [row for row in rows if _row_value(row, name) == value]
        return _QuerySet(rows, self.manager)

    def first(self):
        return self.rows[0] if self.rows else None

    def select_for_update(self):
        self.manager.select_for_update_calls += 1
        return self


class _Manager:
    def __init__(self):
        self.rows = []
        self.select_for_update_calls = 0

    def all(self):
        return _QuerySet(self.rows, self)

    def create(self, **values):
        row = _Row(pk=len(self.rows) + 1, **values)
        self.rows.append(row)
        return row


class _Model:
    _meta = _Meta()
    _default_manager = _Manager()


@pytest.fixture(autouse=True)
def _model_registry():
    _Model._default_manager = _Manager()
    PluginModelRegistry.unregister_plugin("sample")
    PluginModelRegistry.register("sample", "Record", _Model)
    original_atomic = data_repository.transaction.atomic
    data_repository.transaction.atomic = nullcontext
    try:
        yield
    finally:
        data_repository.transaction.atomic = original_atomic
        PluginModelRegistry.unregister_plugin("sample")


def _repository():
    grant = PluginModelGrant(
        name="Record", table="records",
        declared_fields=frozenset({"id", "project_id", "status", "version", "idempotency_key"}),
        operations=frozenset({"create", "update", "upsert", "delete"}),
        readable_fields=frozenset({"id", "project_id", "status", "version"}),
        writable_fields=frozenset({"project_id", "status"}), filters=(), ordering=(), max_page_size=100,
        scope=ModelScopeGrant(kind="project", project_field="project_id"),
        concurrency=ConcurrencyGrant(version_field="version", idempotency_field="idempotency_key"),
    )
    identity = PluginInvocationIdentity(
        caller_plugin_id="sample", final_user_id=1, project_ids=("project-a",),
        invocation_id="request-1", source="event",
    )
    return PluginDataRepository(plugin_id="sample", identity=identity, grants=(grant,))


def test_create_is_idempotent_and_conflicts_on_reused_key_with_different_payload():
    repository = _repository()
    request = _RecordOperation(
        key=RecordKey("new"), payload=CreateRecord({"project_id": "project-a", "status": "queued"}),
        idempotency_key="record-1",
    )

    first = repository.dispatch("Record", "create", request)
    second = repository.dispatch("Record", "create", request)

    assert first.key == second.key
    with pytest.raises(PluginConflictError):
        repository.dispatch(
            "Record", "create",
            _RecordOperation(
                key=RecordKey("new"), payload=CreateRecord({"project_id": "project-a", "status": "ready"}),
                idempotency_key="record-1",
            ),
        )


def test_create_rejects_composite_unique_key_with_unscoped_extra_field():
    previous_unique = _Model._meta.fields["idempotency_key"].unique
    previous_together = _Model._meta.unique_together
    _Model._meta.fields["idempotency_key"].unique = False
    _Model._meta.unique_together = (("project_id", "idempotency_key", "status"),)
    try:
        with pytest.raises(PluginValidationError, match="唯一约束"):
            _repository().dispatch(
                "Record",
                "create",
                _RecordOperation(
                    key=RecordKey("new"),
                    payload=CreateRecord({"project_id": "project-a", "status": "queued"}),
                    idempotency_key="record-composite",
                ),
            )
    finally:
        _Model._meta.fields["idempotency_key"].unique = previous_unique
        _Model._meta.unique_together = previous_together


def test_update_rejects_stale_version_before_mutating_record():
    repository = _repository()
    created = repository.dispatch(
        "Record", "create",
        _RecordOperation(
            key=RecordKey("new"), payload=CreateRecord({"project_id": "project-a", "status": "queued"}),
            idempotency_key="record-1",
        ),
    )

    with pytest.raises(PluginConflictError):
        repository.dispatch(
            "Record", "update",
            _RecordOperation(
                key=created.key, payload=UpdateRecord({"status": "ready"}), expected_version=0,
            ),
        )

    assert _Model._default_manager.rows[0].status == "queued"


def test_upsert_locks_existing_idempotency_row_before_applying_payload():
    repository = _repository()
    first = repository.dispatch(
        "Record",
        "upsert",
        _RecordOperation(
            key=RecordKey("new"),
            payload=CreateRecord({"project_id": "project-a", "status": "queued"}),
            idempotency_key="record-upsert-lock",
        ),
    )
    _Model._default_manager.select_for_update_calls = 0

    updated = repository.dispatch(
        "Record",
        "upsert",
        _RecordOperation(
            key=RecordKey("new"),
            payload=CreateRecord({"project_id": "project-a", "status": "ready"}),
            idempotency_key="record-upsert-lock",
        ),
    )

    assert first.created is True
    assert updated.created is False
    assert updated.fields["status"] == "ready"
    assert _Model._default_manager.rows[0].status == "ready"
    assert _Model._default_manager.select_for_update_calls == 1


def test_transient_database_lock_is_mapped_to_stable_conflict():
    from unittest.mock import patch

    def fail_locked(_self, _grant, _request):
        raise OperationalError("database table is locked: secret_table")

    with patch.object(PluginDataRepository, "_get", fail_locked):
        with pytest.raises(PluginConflictError) as captured:
            _repository().dispatch("Record", "get", RecordKey("1"))
    assert "secret_table" not in str(captured.value)


def test_non_transient_database_error_is_mapped_to_stable_unavailable():
    from unittest.mock import patch

    def fail_storage(_self, _grant, _request):
        raise OperationalError("disk I/O error: /private/database.sqlite3")

    with patch.object(PluginDataRepository, "_get", fail_storage):
        with pytest.raises(PluginUnavailableError) as captured:
            _repository().dispatch("Record", "get", RecordKey("1"))
    assert "/private/database.sqlite3" not in str(captured.value)
