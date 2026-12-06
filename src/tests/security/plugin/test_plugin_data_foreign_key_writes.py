from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

import pytest
from django.db import connection, models

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import (
    ConcurrencyGrant,
    ModelScopeGrant,
    PluginModelGrant,
    RelationGrant,
)
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.database import PluginModelRegistry
from src.plugin_sdk.data import CreateRecord, RecordKey, UpdateRecord, _RecordOperation
from src.plugin_sdk.errors import PluginPermissionError, PluginValidationError


pytestmark = pytest.mark.security


class _ForeignParent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    project_id = models.CharField(max_length=64)

    class Meta:
        app_label = "plugin_fk_security"
        db_table = "test_plugin_data_fk_parent"


class _ForeignChild(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    project_id = models.CharField(max_length=64)
    parent = models.ForeignKey(
        _ForeignParent,
        on_delete=models.CASCADE,
        null=True,
        related_name="children",
    )
    peers = models.ManyToManyField(_ForeignParent, related_name="+")
    label = models.CharField(max_length=64)
    version = models.BigIntegerField(default=1)
    idempotency_key = models.CharField(max_length=128, unique=True)

    class Meta:
        app_label = "plugin_fk_security"
        db_table = "test_plugin_data_fk_child"


def _grants(*, declare_relation: bool = True) -> tuple[PluginModelGrant, ...]:
    parent = PluginModelGrant(
        name="Parent",
        table="parent",
        declared_fields=frozenset({"id", "project_id"}),
        operations=frozenset({"get"}),
        readable_fields=frozenset({"id", "project_id"}),
        writable_fields=frozenset(),
        filters=(),
        ordering=("id",),
        max_page_size=100,
        scope=ModelScopeGrant(kind="project", project_field="project_id"),
        concurrency=ConcurrencyGrant(),
    )
    relations = (
        RelationGrant(
            name="parent",
            target="Parent",
            direction="forward",
            local_field="parent",
            remote_field="id",
            cardinality="one",
            operations=frozenset({"read"}),
            max_page_size=1,
        ),
    ) if declare_relation else ()
    child = PluginModelGrant(
        name="Child",
        table="child",
        declared_fields=frozenset({
            "id", "project_id", "parent", "label", "version", "idempotency_key",
        }),
        operations=frozenset({"create", "update"}),
        readable_fields=frozenset({"id", "project_id", "parent", "label", "version"}),
        writable_fields=frozenset({"project_id", "parent", "label"}),
        filters=(),
        ordering=("id",),
        max_page_size=100,
        scope=ModelScopeGrant(kind="project", project_field="project_id"),
        concurrency=ConcurrencyGrant(
            version_field="version",
            idempotency_field="idempotency_key",
        ),
        relations=relations,
    )
    return parent, child


def _repository(
    *,
    declare_relation: bool = True,
    grants: tuple[PluginModelGrant, ...] | None = None,
) -> PluginDataRepository:
    identity = PluginInvocationIdentity(
        caller_plugin_id="fk-sample",
        final_user_id=7,
        project_ids=("project-a",),
        invocation_id=str(uuid4()),
        source="http",
    )
    return PluginDataRepository(
        plugin_id="fk-sample",
        identity=identity,
        grants=grants or _grants(declare_relation=declare_relation),
    )


@pytest.fixture
def foreign_key_tables(transactional_db):
    PluginModelRegistry.unregister_plugin("fk-sample")
    PluginModelRegistry.register("fk-sample", "Parent", _ForeignParent)
    PluginModelRegistry.register("fk-sample", "Child", _ForeignChild)
    with connection.schema_editor() as editor:
        editor.create_model(_ForeignParent)
        editor.create_model(_ForeignChild)
    try:
        yield
    finally:
        with connection.schema_editor() as editor:
            editor.delete_model(_ForeignChild)
            editor.delete_model(_ForeignParent)
        PluginModelRegistry.unregister_plugin("fk-sample")


def _create_request(parent: object, *, key: str = "child-1") -> _RecordOperation:
    return _RecordOperation(
        key=RecordKey("new"),
        payload=CreateRecord({
            "project_id": "project-a",
            "parent": parent,
            "label": "queued",
        }),
        idempotency_key=key,
    )


def test_declared_forward_fk_accepts_typed_id_for_create_and_update(
    foreign_key_tables,
) -> None:
    first = _ForeignParent.objects.create(project_id="project-a")
    second = _ForeignParent.objects.create(project_id="project-a")
    repository = _repository()

    created = repository.dispatch("Child", "create", _create_request(str(first.pk)))
    updated = repository.dispatch(
        "Child",
        "update",
        _RecordOperation(
            key=created.key,
            payload=UpdateRecord({"parent": str(second.pk)}),
            expected_version=created.version,
        ),
    )

    child = _ForeignChild.objects.get(pk=created.key.id)
    assert child.parent_id == second.pk
    assert created.fields["parent"] == str(first.pk)
    assert updated.fields["parent"] == str(second.pk)
    assert updated.version == created.version + 1


def test_declared_nullable_forward_fk_accepts_none_for_create_and_update(
    foreign_key_tables,
) -> None:
    parent = _ForeignParent.objects.create(project_id="project-a")
    repository = _repository()

    created = repository.dispatch("Child", "create", _create_request(None))
    updated_to_parent = repository.dispatch(
        "Child",
        "update",
        _RecordOperation(
            key=created.key,
            payload=UpdateRecord({"parent": str(parent.pk)}),
            expected_version=created.version,
        ),
    )
    updated_to_none = repository.dispatch(
        "Child",
        "update",
        _RecordOperation(
            key=created.key,
            payload=UpdateRecord({"parent": None}),
            expected_version=updated_to_parent.version,
        ),
    )

    child = _ForeignChild.objects.get(pk=created.key.id)
    assert child.parent_id is None
    assert created.fields["parent"] is None
    assert updated_to_parent.fields["parent"] == str(parent.pk)
    assert updated_to_none.fields["parent"] is None


@pytest.mark.parametrize("invalid_parent", ("not-a-uuid", 7, object(), "model-instance"))
def test_declared_forward_fk_rejects_invalid_or_model_instance_payload(
    foreign_key_tables,
    invalid_parent: object,
) -> None:
    repository = _repository()
    value = (
        _ForeignParent.objects.create(project_id="project-a")
        if invalid_parent == "model-instance"
        else invalid_parent
    )

    with pytest.raises(PluginValidationError):
        repository.dispatch("Child", "create", _create_request(value))

    assert _ForeignChild.objects.count() == 0


def test_declared_forward_fk_rejects_cross_scope_target(foreign_key_tables) -> None:
    foreign_parent = _ForeignParent.objects.create(project_id="project-b")
    repository = _repository()

    with pytest.raises(PluginPermissionError):
        repository.dispatch("Child", "create", _create_request(str(foreign_parent.pk)))

    assert _ForeignChild.objects.count() == 0


def test_fk_field_without_declared_forward_relation_is_rejected(
    foreign_key_tables,
) -> None:
    parent = _ForeignParent.objects.create(project_id="project-a")
    repository = _repository(declare_relation=False)

    with pytest.raises(PluginPermissionError):
        repository.dispatch("Child", "create", _create_request(str(parent.pk)))

    assert _ForeignChild.objects.count() == 0


def test_nullable_fk_without_declared_forward_relation_is_rejected(
    foreign_key_tables,
) -> None:
    repository = _repository(declare_relation=False)

    with pytest.raises(PluginPermissionError):
        repository.dispatch("Child", "create", _create_request(None))

    assert _ForeignChild.objects.count() == 0


def test_fk_attname_cannot_bypass_declared_writable_field_boundary(
    foreign_key_tables,
) -> None:
    parent = _ForeignParent.objects.create(project_id="project-a")
    repository = _repository()
    request = _RecordOperation(
        key=RecordKey("new"),
        payload=CreateRecord({
            "project_id": "project-a",
            "parent_id": str(parent.pk),
            "label": "queued",
        }),
        idempotency_key="child-parent-id-bypass",
    )

    with pytest.raises(PluginPermissionError):
        repository.dispatch("Child", "create", request)

    assert _ForeignChild.objects.count() == 0


def test_reverse_many_relation_is_rejected_even_if_malicious_grant_marks_it_writable(
    foreign_key_tables,
) -> None:
    parent = _ForeignParent.objects.create(project_id="project-a")
    parent_grant, child_grant = _grants()
    parent_grant = replace(
        parent_grant,
        declared_fields=parent_grant.declared_fields | {"children"},
        operations=parent_grant.operations | {"update"},
        readable_fields=parent_grant.readable_fields | {"children"},
        writable_fields=frozenset({"children"}),
    )
    repository = _repository(grants=(parent_grant, child_grant))

    with pytest.raises(PluginValidationError, match="清单字段与已注册模型不一致"):
        repository.dispatch(
            "Parent",
            "update",
            _RecordOperation(
                key=RecordKey(str(parent.pk)),
                payload=UpdateRecord({"children": ()}),
            ),
        )

    assert _ForeignParent.objects.filter(pk=parent.pk).exists()
    assert _ForeignChild.objects.count() == 0


def test_many_to_many_relation_is_rejected_even_if_malicious_grant_marks_it_writable(
    foreign_key_tables,
) -> None:
    parent = _ForeignParent.objects.create(project_id="project-a")
    parent_grant, child_grant = _grants()
    child_grant = replace(
        child_grant,
        declared_fields=child_grant.declared_fields | {"peers"},
        writable_fields=child_grant.writable_fields | {"peers"},
    )
    repository = _repository(grants=(parent_grant, child_grant))
    created = repository.dispatch("Child", "create", _create_request(None))

    with pytest.raises(PluginPermissionError, match="forward-to-one"):
        repository.dispatch(
            "Child",
            "update",
            _RecordOperation(
                key=created.key,
                payload=UpdateRecord({"peers": (str(parent.pk),)}),
                expected_version=created.version,
            ),
        )

    child = _ForeignChild.objects.get(pk=created.key.id)
    assert child.version == created.version
    assert child.peers.count() == 0
