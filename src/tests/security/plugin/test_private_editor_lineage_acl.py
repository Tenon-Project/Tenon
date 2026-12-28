from __future__ import annotations

from uuid import uuid4

import pytest

from src.plugin_sdk.data import PageDTO, RecordDTO, RecordKey
from src.tests.plugin_modules import load_plugin_module


@pytest.mark.unit
def test_private_editor_lineage_rejects_foreign_owner_and_missing_same_repository_binding():
    module = load_plugin_module("training-workspace", "repositories/private_editor_lineage", exec_package_init=True)
    project, repository, other_repository, workspace = (str(uuid4()) for _ in range(4))
    model_rows = {"Workspace": (), "WorkspaceGitBinding": ()}

    class ScopedData:
        def repository(self, name):
            class Repo:
                def list(self, query):
                    rows = model_rows[name]
                    return PageDTO(rows, len(rows), query.page, query.page_size)
            return Repo()

    def identity(repo=repository):
        return module.private_editor_create_identity(ScopedData(), project_id=project,
            owner_user_id=7, repository_id=repo)

    key, name, rows = identity()
    assert rows == ()
    fields = {"project_id": project, "owner_user_id": 7, "name": name,
              "resource_class": "private-editor-default", "state": "deleted", "deleted_at": "2026-12-26T12:00:00+00:00",
              "idempotency_key": "workspace:" + key}
    model_rows["Workspace"] = (RecordDTO(RecordKey(workspace), {**fields, "owner_user_id": 8}),)
    with pytest.raises(ValueError, match="scope differs"):
        identity()
    model_rows["Workspace"] = (RecordDTO(RecordKey(workspace), {**fields, "project_id": str(uuid4())}),)
    with pytest.raises(ValueError, match="scope differs"):
        identity()
    model_rows["Workspace"] = (RecordDTO(RecordKey(workspace), fields),)
    with pytest.raises(ValueError, match="Git binding is unavailable"):
        identity()
    other_key, _, other_rows = identity(other_repository)
    assert other_rows == () and other_key != key
    # A corrupted cross-repository binding may not manufacture a new matching
    # lineage for a different repository than the immutable v2 name records.
    model_rows["WorkspaceGitBinding"] = (RecordDTO(RecordKey(str(uuid4())),
        {"workspace_id": workspace, "project_id": project, "code_repository_id": other_repository}),)
    with pytest.raises(ValueError, match="repository name differs"):
        identity(other_repository)
