from __future__ import annotations

import pytest


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
REPOSITORY_ID = "11111111-1111-4111-8111-111111111111"


def binding(**changes):
    return {
        "owner_plugin_id": "training-workspace", "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID, "state": "active",
        "organization_name": "sm-p-123", "repository_name": "classifier",
        **changes,
    }


class Store:
    def __init__(self, rows):
        self.rows = list(rows)
        self.calls = []

    def list_repository_bindings(self, *, owner_plugin_id, project_id):
        self.calls.append((owner_plugin_id, project_id))
        return list(self.rows)


def test_project_web_entry_is_caller_scoped_and_uses_configured_project_path():
    from backend.services.project_entry import ProjectWebEntryService

    store = Store([binding()])
    result = ProjectWebEntryService(
        caller_plugin_id="training-workspace",
        store=store,
        public_url="http://localhost",
        public_base_path="/plugins/training",
    ).resolve({"project_id": PROJECT_ID})

    assert result == {
        "url": f"http://localhost/plugins/training/{PROJECT_ID}/gitea/sm-p-123/classifier",
    }
    assert store.calls == [("training-workspace", PROJECT_ID)]


def test_project_web_entry_rejects_unknown_fields_and_missing_binding():
    from backend.services.project_entry import ProjectWebEntryService

    service = ProjectWebEntryService(
        caller_plugin_id="training-workspace",
        store=Store([]),
        public_url="http://localhost",
        public_base_path="/plugins/training",
    )
    with pytest.raises(ValueError, match="fields"):
        service.resolve({"project_id": PROJECT_ID, "next": "/admin"})
    with pytest.raises(LookupError, match="binding"):
        service.resolve({"project_id": PROJECT_ID})


@pytest.mark.parametrize("caller", ["", "system", "scm-gitea", "INVALID"])
def test_project_web_entry_rejects_untrusted_callers(caller):
    from backend.services.project_entry import ProjectWebEntryService

    with pytest.raises(PermissionError, match="trusted caller"):
        ProjectWebEntryService(
            caller_plugin_id=caller,
            store=Store([]),
            public_url="http://localhost",
            public_base_path="/plugins/training",
        )


def test_project_web_entry_supports_administrator_selected_subdomain():
    from backend.services.project_entry import ProjectWebEntryService

    result = ProjectWebEntryService(
        caller_plugin_id="training-workspace",
        store=Store([binding()]),
        public_url="https://gitea.localhost",
        public_url_style="subdomain",
        public_base_path="/plugins/training",
    ).resolve({"project_id": PROJECT_ID})

    assert result == {"url": "https://gitea.localhost/sm-p-123/classifier"}


def service(rows):
    from backend.services.project_entry import ProjectWebEntryService
    return ProjectWebEntryService(
        caller_plugin_id="training-workspace", store=Store(rows),
        public_url="http://localhost", public_base_path="/gitea",
    )


def test_project_entry_opens_project_organization_or_selected_repository():
    rows = [binding(), binding(code_repository_id=PROJECT_ID, repository_name="second")]
    assert service(rows).resolve({"project_id": PROJECT_ID}) == {
        "url": f"http://localhost/gitea/{PROJECT_ID}/gitea/sm-p-123",
    }
    assert service(rows).resolve({"project_id": PROJECT_ID, "code_repository_id": PROJECT_ID}) == {
        "url": f"http://localhost/gitea/{PROJECT_ID}/gitea/sm-p-123/second",
    }


@pytest.mark.parametrize("change", [
    {"project_id": REPOSITORY_ID}, {"owner_plugin_id": "other-plugin"},
])
def test_project_entry_rejects_repository_scope_mismatch(change):
    with pytest.raises(PermissionError, match="scope"):
        service([binding(**change)]).resolve({"project_id": PROJECT_ID})


@pytest.mark.parametrize("repository_id", [None, 12, True, "", "not-a-uuid", REPOSITORY_ID.replace("-", "")])
def test_project_entry_rejects_noncanonical_selected_repository(repository_id):
    with pytest.raises(ValueError, match="UUID"):
        service([binding()]).resolve({"project_id": PROJECT_ID, "code_repository_id": repository_id})


def test_project_entry_does_not_select_archived_or_unbound_repositories():
    with pytest.raises(LookupError):
        service([binding(state="archived")]).resolve({"project_id": PROJECT_ID})
    with pytest.raises(LookupError):
        service([binding()]).resolve({"project_id": PROJECT_ID, "code_repository_id": PROJECT_ID})


@pytest.mark.parametrize("name", [".", "..", "../admin", "a/b", "a?next=other", "a#fragment", "a%2fb", "a\\b"])
def test_project_entry_rejects_unsafe_repository_path(name):
    with pytest.raises(ValueError):
        service([binding(repository_name=name)]).resolve({"project_id": PROJECT_ID})


def test_project_entry_rejects_duplicate_binding_identities():
    with pytest.raises(ValueError, match="duplicate"):
        service([binding(), binding()]).resolve({"project_id": PROJECT_ID})


def test_project_entry_rejects_mixed_project_organizations():
    with pytest.raises(ValueError, match="organizations"):
        service([binding(), binding(code_repository_id=PROJECT_ID, organization_name="other")]).resolve({"project_id": PROJECT_ID})
